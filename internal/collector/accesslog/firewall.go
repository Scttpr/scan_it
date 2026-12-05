package accesslog

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"

	"scanit.local/scanit/internal/collector/flow"
	"scanit.local/scanit/internal/collector/hygiene"
)

// conn is one permitted connection from a firewall log.
type conn struct {
	src, dst          netip.Addr
	sport, dport      uint16
	proto             uint8
	at                time.Time
	bytesOut, bytesIn uint64
	account, tool     string
}

func (o *Options) fwRecord(c conn) (flow.Record, bool) {
	if !hygiene.Usable(c.src) || !hygiene.Usable(c.dst) {
		return flow.Record{}, false
	}
	r := flow.Record{Src: c.src, Dst: c.dst, Proto: c.proto, Oriented: true, End: c.at, Bytes: c.bytesOut, RevBytes: c.bytesIn}
	if c.proto == flow.ProtoTCP || c.proto == flow.ProtoUDP {
		r.SrcPort, r.DstPort = c.sport, c.dport
	}
	if c.tool != "" {
		r.RemoteTool = strings.ToLower(hygiene.CleanString(c.tool, 64))
		r.RemoteEvidence = scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_LOG
	}
	if o.accounts() {
		r.RemoteAccount = hygiene.CleanString(c.account, maxAccountLen)
	}
	return r, true
}

// permitted reads an action word; ok is false for an unknown word.
func permitted(action string) (allow, ok bool) {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "pass", "allow", "allowed", "accept", "accepted", "permit", "permitted":
		return true, true
	case "block", "blocked", "deny", "denied", "drop", "dropped", "reject", "rejected":
		return false, true
	}
	return false, false
}

func protoNumber(s string) (uint8, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "tcp", "6":
		return flow.ProtoTCP, true
	case "udp", "17":
		return flow.ProtoUDP, true
	case "icmp", "1":
		return 1, true
	}
	if n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 8); err == nil {
		return uint8(n), true
	}
	return 0, false
}

func port(s string) uint16 { return uint16(min(parseUint(s), 65535)) }

// fwFields builds a connection from generic named fields; drop says the
// line is a refused connection, bad that it could not be read.
func fwFields(get func(string) string, o *Options) (c conn, drop, bad bool) {
	allow, ok := permitted(get("action"))
	if get("action") != "" && !ok {
		return c, false, true
	}
	if get("action") != "" && !allow {
		return c, true, false
	}
	src, ok1 := hygiene.ParseAddr(get("src"))
	dst, ok2 := hygiene.ParseAddr(get("dst"))
	proto, ok3 := protoNumber(firstUseful(get("proto"), "tcp"))
	at, err := parseTime(get("time"), o.now())
	if !ok1 || !ok2 || !ok3 || err != nil {
		return c, false, true
	}
	return conn{
		src: src, dst: dst, sport: port(get("src_port")), dport: port(get("dst_port")), proto: proto, at: at,
		bytesOut: parseUint(get("bytes_out")), bytesIn: parseUint(get("bytes_in")), account: get("account"), tool: get("tool"),
	}, false, false
}

// firewallCSV reads the generic firewall CSV.
func firewallCSV(r io.Reader, o *Options, emit func(conn)) (dropped, skipped int) {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	cr.TrimLeadingSpace = true
	header, err := cr.Read()
	if err != nil {
		return 0, 0
	}
	col := map[string]int{}
	for i, h := range header {
		col[strings.ToLower(strings.TrimSpace(strings.TrimPrefix(h, "\ufeff")))] = i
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
		c, drop, bad := fwFields(func(k string) string {
			if i, ok := col[k]; ok && i < len(row) {
				return strings.TrimSpace(row[i])
			}
			return ""
		}, o)
		switch {
		case drop:
			dropped++
		case bad:
			skipped++
		default:
			emit(c)
		}
	}
	return dropped, skipped
}

// firewallJSON reads one JSON line of the generic firewall format.
func firewallJSON(line string, o *Options) (c conn, drop, bad bool) {
	var m map[string]any
	if json.Unmarshal([]byte(line), &m) != nil || len(m) > 64 {
		return c, false, true
	}
	return fwFields(func(k string) string {
		switch v := m[k].(type) {
		case string:
			return v
		case float64:
			return strconv.FormatFloat(v, 'f', -1, 64)
		}
		return ""
	}, o)
}

// filterlogLine reads a pfSense/OPNsense filterlog line (Netgate "Filter
// Log Format"):
//
//	rule,sub-rule,anchor,tracker,interface,reason,action,direction,ip-version,
//	IPv4: tos,ecn,ttl,id,offset,flags,proto-id,proto-text,length,src,dst
//	IPv6: class,flow-label,hop-limit,proto-text,proto-id,length,src,dst
//	then for tcp and udp: src-port,dst-port,data-length[,...]
func filterlogLine(line string, o *Options) (c conn, drop, bad bool) {
	at, msg := syslogPrefix(line, o.now())
	if i := strings.Index(msg, "filterlog"); i >= 0 {
		if j := strings.Index(msg[i:], ": "); j >= 0 {
			msg = msg[i+j+2:]
		}
	}
	f := strings.Split(strings.TrimSpace(msg), ",")
	if len(f) < 9 {
		return c, false, true
	}
	allow, ok := permitted(f[6])
	if !ok {
		return c, false, true
	}
	if !allow {
		return c, true, false
	}
	var rest []string
	var protoText, src, dst string
	switch f[8] {
	case "4":
		if len(f) < 20 {
			return c, false, true
		}
		protoText, src, dst, rest = f[16], f[18], f[19], f[20:]
	case "6":
		if len(f) < 17 {
			return c, false, true
		}
		protoText, src, dst, rest = f[12], f[15], f[16], f[17:]
	default:
		return c, false, true
	}
	proto, ok := protoNumber(protoText)
	sa, ok1 := hygiene.ParseAddr(src)
	da, ok2 := hygiene.ParseAddr(dst)
	if !ok || !ok1 || !ok2 {
		return c, false, true
	}
	if at.IsZero() {
		at = o.now()
	}
	c = conn{src: sa, dst: da, proto: proto, at: at}
	if (proto == flow.ProtoTCP || proto == flow.ProtoUDP) && len(rest) >= 2 {
		c.sport, c.dport = port(rest[0]), port(rest[1])
	}
	return c, false, false
}

// cefLine reads an ArcSight CEF line:
//
//	CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
//
// The header escapes '|' and '\' with a backslash; the extension is
// space-separated key=value pairs whose values may contain spaces and
// escape '=' and '\'.
func cefLine(line string, o *Options) (c conn, drop, bad bool) {
	i := strings.Index(line, "CEF:")
	if i < 0 {
		return c, false, true
	}
	prefixTime, _ := syslogPrefix(line[:i], o.now())
	body := line[i+4:]
	// Split the seven header fields on unescaped pipes.
	fields := 0
	ext := ""
	for j := 0; j < len(body); j++ {
		switch body[j] {
		case '\\':
			j++
		case '|':
			if fields++; fields == 7 {
				ext = body[j+1:]
			}
		}
		if fields == 7 {
			break
		}
	}
	if fields < 7 {
		return c, false, true
	}
	kv := cefExtension(ext)
	if act := kv["act"]; act != "" {
		allow, ok := permitted(act)
		if ok && !allow {
			return c, true, false
		}
	}
	src, ok1 := hygiene.ParseAddr(kv["src"])
	dst, ok2 := hygiene.ParseAddr(kv["dst"])
	if !ok1 || !ok2 {
		return c, false, true
	}
	proto, ok := protoNumber(firstUseful(kv["proto"], "tcp"))
	if !ok {
		return c, false, true
	}
	at := prefixTime
	for _, k := range []string{"rt", "end", "start"} {
		if t, err := parseTime(kv[k], o.now()); err == nil {
			at = t
			break
		}
	}
	if at.IsZero() {
		at = o.now()
	}
	return conn{
		src: src, dst: dst, sport: port(kv["spt"]), dport: port(kv["dpt"]), proto: proto, at: at,
		account: firstUseful(kv["suser"], kv["duser"]),
	}, false, false
}

// cefExtension parses "k1=v1 k2=v two k3=v3".
func cefExtension(s string) map[string]string {
	out := map[string]string{}
	var key strings.Builder
	var val strings.Builder
	inVal := false
	commit := func() {
		if key.Len() > 0 && len(out) < 128 {
			out[key.String()] = strings.TrimSpace(val.String())
		}
		key.Reset()
		val.Reset()
	}
	isKey := func(rest string) bool { // does rest start with "key=" ?
		for k := 0; k < len(rest) && k < 64; k++ {
			ch := rest[k]
			switch {
			case ch == '=':
				return k > 0
			case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z', ch >= '0' && ch <= '9', ch == '_', ch == '.':
			default:
				return false
			}
		}
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case !inVal && ch == '=':
			inVal = true
		case !inVal:
			if ch != ' ' {
				key.WriteByte(ch)
			}
		case ch == '\\' && i+1 < len(s):
			i++
			switch s[i] {
			case 'n':
				val.WriteByte(' ')
			case 'r':
			default:
				val.WriteByte(s[i])
			}
		case ch == ' ' && isKey(s[i+1:]):
			commit()
			inVal = false
		default:
			if val.Len() < 4096 {
				val.WriteByte(ch)
			}
		}
	}
	commit()
	return out
}
