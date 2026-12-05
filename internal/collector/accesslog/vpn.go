package accesslog

import (
	"encoding/csv"
	"errors"
	"io"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"scanit.local/scanit/internal/collector/flow"
	"scanit.local/scanit/internal/collector/hygiene"
)

// parseOpenVPNStatus reads an OpenVPN status file, version 1 (sections
// "OpenVPN CLIENT LIST" and "ROUTING TABLE"), 2 (comma) or 3 (tab), using
// the HEADER lines of versions 2 and 3 so that column order is not assumed.
func parseOpenVPNStatus(r io.Reader, o *Options) []session {
	lines := readLines(r)
	now := o.now()
	at := now
	var out []session
	vip := map[string]netip.Addr{} // real address -> virtual (version 1)
	headers := map[string][]string{}
	section := ""
	var v1cols []string
	for _, line := range lines {
		sep := ","
		if strings.Contains(line, "\t") && !strings.Contains(line, ",") {
			sep = "\t"
		}
		f := strings.Split(line, sep)
		switch {
		case line == "OpenVPN CLIENT LIST":
			section = "clients"
			continue
		case line == "ROUTING TABLE":
			section = "routes"
			v1cols = nil
			continue
		case line == "GLOBAL STATS" || line == "END":
			section = ""
			continue
		case f[0] == "Updated" && len(f) >= 2:
			if t, err := parseTime(f[1], now); err == nil {
				at = t
			}
			continue
		case f[0] == "TIME" && len(f) >= 2:
			if len(f) >= 3 {
				if t, err := parseTime(f[2], now); err == nil {
					at = t
					continue
				}
			}
			if t, err := parseTime(f[1], now); err == nil {
				at = t
			}
			continue
		case f[0] == "HEADER" && len(f) >= 3:
			if _, known := headers[f[1]]; known || len(headers) < 64 {
				headers[f[1]] = f[2:min(len(f), 66)]
			}
			continue
		}
		get := func(cols []string, row []string, name string) string {
			for i, c := range cols {
				if c == name && i < len(row) {
					return row[i]
				}
			}
			return ""
		}
		switch {
		case f[0] == "CLIENT_LIST" && headers["CLIENT_LIST"] != nil: // v2, v3
			cols, row := headers["CLIENT_LIST"], f[1:]
			s := session{tool: "openvpn", proto: flow.ProtoUDP, at: at}
			s.remote, _ = parseAddrPort(get(cols, row, "Real Address"))
			s.assigned = addrOnly(get(cols, row, "Virtual Address"))
			s.account = firstUseful(get(cols, row, "Username"), get(cols, row, "Common Name"))
			s.rx, s.tx = parseUint(get(cols, row, "Bytes Received")), parseUint(get(cols, row, "Bytes Sent"))
			if s.remote.IsValid() {
				out = append(out, s)
			}
		case section == "clients" && v1cols == nil:
			v1cols = f
		case section == "clients":
			s := session{tool: "openvpn", proto: flow.ProtoUDP, at: at}
			s.remote, _ = parseAddrPort(get(v1cols, f, "Real Address"))
			s.account = get(v1cols, f, "Common Name")
			s.rx, s.tx = parseUint(get(v1cols, f, "Bytes Received")), parseUint(get(v1cols, f, "Bytes Sent"))
			if s.remote.IsValid() {
				out = append(out, s)
			}
		case section == "routes" && v1cols == nil:
			v1cols = f
		case section == "routes":
			if a := addrOnly(get(v1cols, f, "Virtual Address")); a.IsValid() && len(vip) < maxSessions {
				vip[get(v1cols, f, "Real Address")] = a
			}
		}
		if len(out) >= maxSessions {
			break
		}
	}
	for i := range out {
		if !out[i].assigned.IsValid() {
			out[i].assigned = vip[out[i].remote.String()]
		}
	}
	return out
}

func addrOnly(s string) netip.Addr {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "/@"); i >= 0 { // 10.8.0.0/24 routes, C2:...@... MAC routes
		s = s[:i]
	}
	if a, ok := hygiene.ParseAddr(s); ok {
		return a
	}
	return netip.Addr{}
}

func firstUseful(vals ...string) string {
	for _, v := range vals {
		if v = strings.TrimSpace(v); v != "" && v != "UNDEF" {
			return v
		}
	}
	return ""
}

var (
	ovpnPeerRe = regexp.MustCompile(`(\S+) \[([^\]]*)\] Peer Connection Initiated with (\S+)`)
	ovpnPoolRe = regexp.MustCompile(`(\S+)/(\S+) MULTI_sva: pool returned IPv4=([0-9.]+)`)
)

// openVPNLog keeps the state of an OpenVPN log between lines: a peer seen
// connecting, waiting for its pool address.
type openVPNLog struct {
	pending map[string]session // "cn/real" -> session
}

func (l *openVPNLog) line(line string, o *Options) (session, bool) {
	if l.pending == nil {
		l.pending = map[string]session{}
	}
	at, _ := syslogPrefix(line, o.now())
	if at.IsZero() {
		at = o.now()
	}
	if m := ovpnPeerRe.FindStringSubmatch(line); m != nil {
		remote, ok := parseAddrPort(m[3])
		if !ok {
			return session{}, false
		}
		s := session{remote: remote, account: m[2], tool: "openvpn", proto: flow.ProtoUDP, at: at}
		if o.Gateway.IsValid() {
			return s, true // the gateway is known: no need to wait for the pool address
		}
		if len(l.pending) >= maxPending {
			clear(l.pending)
		}
		l.pending[m[2]+"/"+remote.String()] = s
		return session{}, false
	}
	if m := ovpnPoolRe.FindStringSubmatch(line); m != nil && !o.Gateway.IsValid() {
		remote, ok := parseAddrPort(m[2])
		if !ok {
			return session{}, false
		}
		k := m[1] + "/" + remote.String()
		s, ok := l.pending[k]
		if !ok {
			s = session{remote: remote, account: m[1], tool: "openvpn", proto: flow.ProtoUDP, at: at}
		}
		delete(l.pending, k)
		s.assigned = addrOnly(m[3])
		return s, true
	}
	return session{}, false
}

// parseWireGuardDump reads `wg show all dump` (interface first) or
// `wg show <if> dump`. Private and preshared keys are skipped by position.
func parseWireGuardDump(r io.Reader, o *Options) []session {
	var out []session
	ports := map[string]uint16{}
	for _, line := range readLines(r) {
		f := strings.Split(line, "\t")
		var iface string
		switch len(f) {
		case 5: // all: interface, private-key, public-key, listen-port, fwmark
			ports[f[0]] = uint16(min(parseUint(f[3]), 65535))
			continue
		case 4: // one interface: private-key, public-key, listen-port, fwmark
			ports[""] = uint16(min(parseUint(f[2]), 65535))
			continue
		case 9: // all: interface, public-key, preshared-key, endpoint, allowed-ips, handshake, rx, tx, keepalive
			iface, f = f[0], f[1:]
		case 8:
		default:
			continue
		}
		// public-key, preshared-key, endpoint, allowed-ips, latest-handshake, rx, tx, keepalive
		remote, ok := parseAddrPort(f[2])
		hs := parseUint(f[4])
		if !ok || hs == 0 {
			continue // no endpoint, or never connected
		}
		s := session{
			remote: remote, account: f[0], tool: "wireguard", proto: flow.ProtoUDP, at: time.Unix(int64(min(hs, 1<<40)), 0).UTC(),
			rx: parseUint(f[5]), tx: parseUint(f[6]),
		}
		if allowed := strings.Split(f[3], ","); len(allowed) > 0 {
			s.assigned = addrOnly(allowed[0])
		}
		if p := ports[iface]; p != 0 && o.Gateway.IsValid() {
			s.gateway = netip.AddrPortFrom(o.Gateway, p)
		}
		out = append(out, s)
		if len(out) >= maxSessions {
			break
		}
	}
	return out
}

var (
	swanEstRe = regexp.MustCompile(`IKE_SA \S+\[\d+\] established between ([^\[\s]+)\[(.*?)\]\.\.\.([^\[\s]+)\[(.*)\]\s*$`)
	swanVIPRe = regexp.MustCompile(`assigning virtual IP (\S+) to peer '(.*)'`)
)

// strongSwanLog pairs the virtual IP assigned to a peer identity with the
// IKE_SA established for it.
type strongSwanLog struct {
	vips map[string]netip.Addr
}

func (l *strongSwanLog) line(line string, o *Options) (session, bool) {
	if l.vips == nil {
		l.vips = map[string]netip.Addr{}
	}
	at, msg := syslogPrefix(line, o.now())
	if at.IsZero() {
		at = o.now()
	}
	if m := swanVIPRe.FindStringSubmatch(msg); m != nil {
		if len(l.vips) >= maxPending {
			clear(l.vips)
		}
		l.vips[m[2]] = addrOnly(m[1])
		return session{}, false
	}
	m := swanEstRe.FindStringSubmatch(msg)
	if m == nil {
		return session{}, false
	}
	local, ok1 := parseAddrPort(m[1])
	remote, ok2 := parseAddrPort(m[3])
	if !ok1 || !ok2 {
		return session{}, false
	}
	s := session{remote: remote, gateway: local, account: m[4], tool: "ipsec", proto: flow.ProtoUDP, at: at, assigned: l.vips[m[4]]}
	delete(l.vips, m[4])
	return s, true
}

// vpnCSV reads the generic VPN CSV (header row required).
func vpnCSV(r io.Reader, o *Options, emit func(session)) (skipped int) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	cr.TrimLeadingSpace = true
	header, err := cr.Read()
	if err != nil {
		return 0
	}
	col := map[string]int{}
	for i, h := range header {
		col[strings.ToLower(strings.TrimSpace(strings.TrimPrefix(h, "\ufeff")))] = i
	}
	get := func(row []string, k string) string {
		if i, ok := col[k]; ok && i < len(row) {
			return strings.TrimSpace(row[i])
		}
		return ""
	}
	for n := 0; n < MaxLines; n++ {
		row, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			skipped++
			if pe := (*csv.ParseError)(nil); errors.As(err, &pe) {
				continue
			}
			break
		}
		at, err := parseTime(get(row, "time"), o.now())
		remote, ok := parseAddrPort(get(row, "remote_address"))
		if err != nil || !ok {
			skipped++
			continue
		}
		tool := strings.ToLower(hygiene.CleanString(get(row, "tool"), 64))
		if tool == "" {
			tool = "vpn"
		}
		s := session{
			remote: remote, assigned: addrOnly(get(row, "assigned_address")), account: get(row, "account"), tool: tool, at: at,
			rx: parseUint(get(row, "bytes_in")), tx: parseUint(get(row, "bytes_out")),
		}
		if gw, ok := parseAddrPort(get(row, "gateway")); ok {
			s.gateway = gw
		}
		emit(s)
	}
	return skipped
}
