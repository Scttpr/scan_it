// Package accesslog turns VPN and firewall logs into conversation
// sightings: who reached the site from where, through which access path.
// Everything here is passive: files are read, nothing is contacted.
//
// # VPN formats (Source VPN_LOG, class_hint THIRD_PARTY)
//
//	openvpn-status   the status file (--status, versions 1, 2 and 3)
//	openvpn-log      the server log: "Peer Connection Initiated" and
//	                 "MULTI_sva: pool returned" lines
//	wireguard-dump   the output of `wg show all dump` or `wg show <if> dump`
//	                 (private and preshared keys are skipped, never kept)
//	strongswan-log   charon log lines: "IKE_SA ... established between" and
//	                 "assigning virtual IP ... to peer"
//	vpn-csv          a documented generic CSV for any other concentrator:
//	                 time, account, remote_address, assigned_address, tool,
//	                 and optionally gateway, bytes_in, bytes_out
//
// A session becomes a conversation from the remote (public) address to the
// gateway given with --access-gateway, or, without one, to the address the
// VPN assigned to the session. remote_access_tool is the VPN ("openvpn",
// "wireguard", "ipsec", or the tool column). Byte counts are used when the
// format has them (session totals in a file; deltas between two readings
// when a status file is followed).
//
// # Firewall formats (Source FIREWALL_LOG)
//
//	firewall-csv     a documented generic CSV: time, src, dst, proto,
//	firewall-jsonl   src_port, dst_port, action, and optionally bytes_out,
//	                 bytes_in, account, tool (JSON lines use the same keys)
//	filterlog        pfSense and OPNsense filterlog lines (the CSV format in
//	                 Netgate's "Filter Log Format" documentation), with or
//	                 without the syslog prefix
//	cef              ArcSight Common Event Format lines (src, dst, spt, dpt,
//	                 proto, act, suser, rt, start, end), with or without a
//	                 syslog prefix
//
// Only permitted connections become conversations (pass, allow, accept,
// permit); blocked ones are counted and dropped. A firewall line carries no
// class hint of its own; the remote-access signatures may add one.
//
// # Privacy
//
// Accounts (VPN user names, certificate names, WireGuard peer keys,
// firewall user fields) are personal data: they are only sent with
// --collect-access-accounts (off by default); otherwise the tool is sent
// without the account.
package accesslog

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"time"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/flow"
	"scanit.local/scanit/internal/collector/hygiene"
)

// File types.
const (
	OpenVPNStatus = "openvpn-status"
	OpenVPNLog    = "openvpn-log"
	WireGuardDump = "wireguard-dump"
	StrongSwanLog = "strongswan-log"
	VPNCSV        = "vpn-csv"
	FirewallCSV   = "firewall-csv"
	FirewallJSONL = "firewall-jsonl"
	Filterlog     = "filterlog"
	CEF           = "cef"
)

// Types lists every file type, in documentation order.
var Types = []string{OpenVPNStatus, OpenVPNLog, WireGuardDump, StrongSwanLog, VPNCSV, FirewallCSV, FirewallJSONL, Filterlog, CEF}

// IsVPN reports whether a type is a VPN format.
func IsVPN(t string) bool {
	switch t {
	case OpenVPNStatus, OpenVPNLog, WireGuardDump, StrongSwanLog, VPNCSV:
		return true
	}
	return false
}

// snapshotType reports whether the file is rewritten as a whole (a status
// file) rather than appended to (a log).
func snapshotType(t string) bool { return t == OpenVPNStatus || t == WireGuardDump }

// Bounds.
const (
	MaxLine       = 64 << 10
	MaxFileBytes  = 4 << 30
	MaxLines      = 50_000_000
	maxPending    = 1 << 14
	maxSessions   = 1 << 16
	maxAccountLen = 128
)

// Options shape what is extracted.
type Options struct {
	// Gateway is the VPN concentrator's address: sessions go to it.
	Gateway netip.Addr
	// Accounts sends account names (off by default: personal data).
	Accounts bool
	// AccountsAllowed is the server half of the account switch
	// (Policy.collect_access_accounts), read for every record; nil (offline
	// paths) means the local flag alone decides.
	AccountsAllowed func() bool
	// Now is the clock (for syslog times without a year, and for snapshot
	// formats without a time); nil means time.Now.
	Now func() time.Time
}

func (o *Options) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// session is one VPN session read from any format.
type session struct {
	remote   netip.AddrPort
	assigned netip.Addr
	gateway  netip.AddrPort // from the log itself (strongSwan), else invalid
	account  string
	tool     string
	proto    uint8
	rx, tx   uint64 // bytes from and to the client
	at       time.Time
}

// key identifies a session across two readings of a status file.
func (s session) key() string {
	return s.tool + "|" + s.remote.String() + "|" + s.account + "|" + s.assigned.String()
}

func (o *Options) vpnRecord(s session) (flow.Record, bool) {
	r := flow.Record{
		Src: s.remote.Addr(), SrcPort: s.remote.Port(), Proto: s.proto, Oriented: true, End: s.at,
		Bytes: s.rx, RevBytes: s.tx, RemoteTool: s.tool, ClassHint: scanitv1.FlowClass_FLOW_CLASS_THIRD_PARTY,
		RemoteEvidence: scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_LOG,
	}
	switch {
	case o.Gateway.IsValid():
		r.Dst = o.Gateway
		if s.gateway.IsValid() && s.gateway.Addr() == o.Gateway {
			r.DstPort = s.gateway.Port()
		}
	case s.gateway.IsValid():
		r.Dst, r.DstPort = s.gateway.Addr(), s.gateway.Port()
	case s.assigned.IsValid():
		r.Dst = s.assigned
	default:
		return r, false
	}
	if r.Proto != flow.ProtoTCP && r.Proto != flow.ProtoUDP {
		r.SrcPort, r.DstPort = 0, 0
	}
	if o.accounts() {
		r.RemoteAccount = hygiene.CleanString(s.account, maxAccountLen)
	}
	if !hygiene.Usable(r.Src) || !hygiene.Usable(r.Dst) {
		return r, false
	}
	return r, true
}

// parseAddrPort reads "198.51.100.7:51234", "[2001:db8::1]:51234",
// "udp4:198.51.100.7:51234", "tcp4-server:..." or a bare address.
func parseAddrPort(s string) (netip.AddrPort, bool) {
	s = strings.TrimSpace(s)
	for _, p := range []string{"udp4:", "udp6:", "tcp4-server:", "tcp6-server:", "tcp4:", "tcp6:", "udp:", "tcp:", "[AF_INET]", "[AF_INET6]"} {
		s = strings.TrimPrefix(s, p)
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
	}
	if a, ok := hygiene.ParseAddr(s); ok {
		return netip.AddrPortFrom(a, 0), true
	}
	return netip.AddrPort{}, false
}

func parseUint(s string) uint64 {
	v, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return 0
	}
	return v
}

var errNoTime = errors.New("no time")

// timeLayouts are the explicit layouts accepted for times.
var timeLayouts = []string{
	time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02 15:04:05", "2006-01-02 15:04:05.000",
	"Mon Jan _2 15:04:05 2006", "Jan _2 2006 15:04:05", "Jan _2 2006 15:04:05.000",
}

// parseTime reads the times found in these logs: the layouts above, Unix
// seconds or milliseconds, and syslog's "Jan _2 15:04:05" (no year: the
// most recent such date not in the future).
func parseTime(s string, now time.Time) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, errNoTime
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		switch {
		case n > 1e11 && n < 1e14:
			return time.UnixMilli(n).UTC(), nil
		case n > 9e8 && n < 1e11:
			return time.Unix(n, 0).UTC(), nil
		}
		return time.Time{}, errNoTime
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil && f > 9e8 && f < 1e11 {
		return time.Unix(int64(f), 0).UTC(), nil
	}
	for _, l := range timeLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return t, nil
		}
	}
	if t, err := time.Parse(time.Stamp, s); err == nil {
		t = t.AddDate(now.Year(), 0, 0)
		if t.After(now.Add(24 * time.Hour)) {
			t = t.AddDate(-1, 0, 0)
		}
		return t, nil
	}
	return time.Time{}, errNoTime
}

// syslogPrefix splits a leading syslog timestamp ("Dec  5 10:00:01 host
// prog[pid]: ") or an ISO one from the message.
func syslogPrefix(line string, now time.Time) (time.Time, string) {
	if len(line) >= 15 {
		if t, err := parseTime(line[:15], now); err == nil {
			return t, line[15:]
		}
	}
	if i := strings.IndexByte(line, ' '); i > 0 {
		if t, err := parseTime(line[:i], now); err == nil {
			return t, line[i+1:]
		}
		if j := strings.IndexByte(line[i+1:], ' '); j > 0 {
			if t, err := parseTime(line[:i+1+j], now); err == nil {
				return t, line[i+2+j:]
			}
		}
	}
	return time.Time{}, line
}

// accounts reports whether accounts may be sent now.
func (o *Options) accounts() bool {
	return o.Accounts && (o.AccountsAllowed == nil || o.AccountsAllowed())
}
