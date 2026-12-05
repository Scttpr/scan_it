// Package hygiene canonicalises and bounds everything a collector is about to
// send. Every string that reaches this package came from a scanned device, a
// file or the network and is treated as hostile: it is made valid UTF-8,
// stripped of control characters and truncated.
package hygiene

import (
	"encoding/hex"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"google.golang.org/protobuf/types/known/timestamppb"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

// Size bounds applied to outgoing observations.
const (
	MaxBanner      = 512
	MaxAttrKey     = 64
	MaxAttrValue   = 1024
	MaxName        = 255
	MaxIdentifier  = 255
	MaxIdentifiers = 64
	MaxAttributes  = 128
	MaxInterfaces  = 4096
	MaxInterfaceIP = 64
	MaxServices    = 2048
	MaxSoftware    = 20000
	MaxProcesses   = 20000
	MaxListening   = 1024

	// MaxConversationAge is how old a conversation bucket may be.
	MaxConversationAge = 400 * 24 * time.Hour
)

// CleanString returns s as valid UTF-8 without control or format characters,
// with white space collapsed to single spaces, trimmed, and cut to at most
// maxBytes bytes on a rune boundary.
func CleanString(s string, maxBytes int) string {
	if s == "" {
		return ""
	}
	// Bound the work on absurdly large inputs before doing anything else.
	if limit := maxBytes*4 + 64; len(s) > limit {
		s = s[:limit]
	}
	var b strings.Builder
	b.Grow(len(s))
	space := false
	for _, r := range s {
		switch {
		case r == utf8.RuneError:
			continue
		case r == '\t' || r == '\n' || r == '\r' || unicode.IsSpace(r):
			space = true
			continue
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Co, r):
			continue
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteRune(r)
	}
	return Truncate(b.String(), maxBytes)
}

// Truncate cuts s to at most maxBytes bytes without splitting a rune.
func Truncate(s string, maxBytes int) string {
	if maxBytes < 0 {
		maxBytes = 0
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strings.TrimRight(s[:cut], " ")
}

// CanonMAC parses the usual MAC spellings (aa:bb:cc:dd:ee:ff,
// AA-BB-CC-DD-EE-FF, aabb.ccdd.eeff, aabbccddeeff) and returns the lower-case
// colon form. Zero, broadcast and multicast addresses are refused.
func CanonMAC(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 12 || len(s) > 17 {
		return "", false
	}
	var hexDigits [12]byte
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == ':' || c == '-' || c == '.':
			continue
		case (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'):
			if n == 12 {
				return "", false
			}
			hexDigits[n] = c
			n++
		default:
			return "", false
		}
	}
	if n != 12 {
		return "", false
	}
	var raw [6]byte
	if _, err := hex.Decode(raw[:], hexDigits[:]); err != nil {
		return "", false
	}
	return MACFromBytes(raw[:])
}

// MACFromBytes formats a 6-byte hardware address, applying the same filters
// as CanonMAC.
func MACFromBytes(raw []byte) (string, bool) {
	if len(raw) != 6 {
		return "", false
	}
	zero, ones := true, true
	for _, c := range raw {
		if c != 0 {
			zero = false
		}
		if c != 0xff {
			ones = false
		}
	}
	if zero || ones || raw[0]&0x01 != 0 {
		return "", false
	}
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 17)
	for i, c := range raw {
		if i > 0 {
			out = append(out, ':')
		}
		out = append(out, digits[c>>4], digits[c&0x0f])
	}
	return string(out), true
}

// ParseAddr parses an IP address leniently (surrounding space, an IPv6 zone
// and an IPv4-mapped form are accepted) without filtering by class.
func ParseAddr(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 64 {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.WithZone("").Unmap(), true
}

// Usable reports whether an address identifies a device: not unspecified,
// loopback, multicast or the IPv4 limited broadcast address.
func Usable(a netip.Addr) bool {
	if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() {
		return false
	}
	if a.Is4() && a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return false
	}
	return true
}

// CanonIP returns the canonical text form of a usable device address.
func CanonIP(s string) (string, bool) {
	a, ok := ParseAddr(s)
	if !ok || !Usable(a) {
		return "", false
	}
	return a.String(), true
}

// CanonAnyIP canonicalises an address without filtering by class; used for
// bind addresses of listening sockets where 0.0.0.0 and 127.0.0.1 are facts.
func CanonAnyIP(s string) (string, bool) {
	a, ok := ParseAddr(s)
	if !ok {
		return "", false
	}
	return a.String(), true
}

// CanonIPMaybePrefix canonicalises "addr" or "addr/len" as used for
// interface addresses. The address part must be usable.
func CanonIPMaybePrefix(s string) (string, bool) {
	s = strings.TrimSpace(s)
	addr, bits, hasPrefix := strings.Cut(s, "/")
	a, ok := ParseAddr(addr)
	if !ok || !Usable(a) {
		return "", false
	}
	if !hasPrefix {
		return a.String(), true
	}
	p, err := netip.ParsePrefix(a.String() + "/" + strings.TrimSpace(bits))
	if err != nil {
		return a.String(), true
	}
	return p.String(), true
}

// CanonHostname lower-cases a host name and removes the trailing dot. Names
// that are empty, are an IP address, contain white space or are a well-known
// placeholder ("localhost") are refused.
func CanonHostname(s string) (string, bool) {
	s = CleanString(s, MaxIdentifier+1)
	s = strings.ToLower(strings.TrimRight(s, "."))
	if s == "" || len(s) > 253 {
		return "", false
	}
	if strings.ContainsAny(s, " /\\\"'<>,;()[]{}|`$&*?!=#%@:") {
		return "", false
	}
	if strings.HasPrefix(s, "-") || strings.HasPrefix(s, ".") || strings.Contains(s, "..") {
		return "", false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", false
	}
	switch s {
	case "localhost", "localhost.localdomain", "localhost6", "localhost6.localdomain6",
		"ip6-localhost", "ip6-loopback", "unknown", "none", "(none)":
		return "", false
	}
	return s, true
}

// HostnameKind picks FQDN for dotted names and HOSTNAME otherwise.
func HostnameKind(canonical string) scanitv1.IdentifierKind {
	if strings.Contains(canonical, ".") {
		return scanitv1.IdentifierKind_IDENTIFIER_KIND_FQDN
	}
	return scanitv1.IdentifierKind_IDENTIFIER_KIND_HOSTNAME
}

// CanonIdentifier canonicalises one identifier; ok is false when it must be
// dropped.
func CanonIdentifier(kind scanitv1.IdentifierKind, value string) (string, bool) {
	switch kind {
	case scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC:
		return CanonMAC(value)
	case scanitv1.IdentifierKind_IDENTIFIER_KIND_IP:
		return CanonIP(value)
	case scanitv1.IdentifierKind_IDENTIFIER_KIND_FQDN, scanitv1.IdentifierKind_IDENTIFIER_KIND_HOSTNAME:
		return CanonHostname(value)
	case scanitv1.IdentifierKind_IDENTIFIER_KIND_SERIAL:
		v := CleanString(value, MaxIdentifier)
		if !plausibleSerial(v) {
			return "", false
		}
		return v, true
	case scanitv1.IdentifierKind_IDENTIFIER_KIND_AGENT_ID:
		v := strings.ToLower(CleanString(value, MaxIdentifier))
		if len(v) < 8 || strings.Contains(v, " ") {
			return "", false
		}
		return v, true
	default:
		return "", false
	}
}

// plausibleSerial rejects the placeholder serials that firmware vendors ship
// and that would otherwise merge unrelated devices on a "strong" identifier.
func plausibleSerial(v string) bool {
	if len(v) < 4 {
		return false
	}
	switch strings.ToLower(v) {
	case "none", "n/a", "na", "unknown", "default", "default string", "not specified",
		"to be filled by o.e.m.", "system serial number", "serial", "0123456789",
		"123456789", "1234567890", "xxxxxxxxxx", "not available", "unspecified", "null":
		return false
	}
	first := v[0]
	same := true
	for i := 1; i < len(v); i++ {
		if v[i] != first {
			same = false
			break
		}
	}
	return !same
}

// Identifiers canonicalises, de-duplicates and bounds a list of identifiers.
func Identifiers(in []*scanitv1.Identifier) []*scanitv1.Identifier {
	out := make([]*scanitv1.Identifier, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, id := range in {
		if id == nil {
			continue
		}
		v, ok := CanonIdentifier(id.GetKind(), id.GetValue())
		if !ok {
			continue
		}
		kind := id.GetKind()
		if kind == scanitv1.IdentifierKind_IDENTIFIER_KIND_HOSTNAME || kind == scanitv1.IdentifierKind_IDENTIFIER_KIND_FQDN {
			kind = HostnameKind(v)
		}
		key := kind.String() + "\x00" + v
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, &scanitv1.Identifier{Kind: kind, Value: v})
		if len(out) == MaxIdentifiers {
			break
		}
	}
	return out
}

// Sanitize canonicalises an observation in place. It returns false when
// nothing worth sending remains (for example a device with no usable
// identifier).
func Sanitize(o *scanitv1.Observation, now time.Time) bool {
	if o == nil {
		return false
	}
	// MANUAL is the server's own source (operator edits): a collector never
	// sends it, even when a bundle file claims it.
	if o.GetSource() == scanitv1.Source_SOURCE_UNSPECIFIED || o.GetSource() == scanitv1.Source_SOURCE_MANUAL {
		return false
	}
	if ts := o.GetObservedAt(); ts == nil || !ts.IsValid() || ts.AsTime().Year() < 2000 || ts.AsTime().After(now.Add(24*time.Hour)) {
		o.ObservedAt = timestamppb.New(now)
	}
	o.Zone = CleanString(o.GetZone(), MaxName)
	switch k := o.GetKind().(type) {
	case *scanitv1.Observation_Device:
		return sanitizeDevice(k.Device)
	case *scanitv1.Observation_Link:
		return sanitizeLink(k.Link)
	case *scanitv1.Observation_External:
		return sanitizeExternal(k.External)
	case *scanitv1.Observation_Conversation:
		return sanitizeConversation(k.Conversation, now)
	default:
		return false
	}
}

func sanitizeDevice(d *scanitv1.DeviceSighting) bool {
	if d == nil {
		return false
	}
	d.Identifiers = Identifiers(d.GetIdentifiers())
	if len(d.Identifiers) == 0 {
		return false
	}

	attrs := make([]*scanitv1.Attribute, 0, len(d.GetAttributes()))
	for _, a := range d.GetAttributes() {
		if a == nil {
			continue
		}
		key := AttrKey(a.GetKey())
		val := CleanString(a.GetValue(), MaxAttrValue)
		if key == "" || val == "" {
			continue
		}
		attrs = append(attrs, &scanitv1.Attribute{Key: key, Value: val, Confidence: min(a.GetConfidence(), 100)})
		if len(attrs) == MaxAttributes {
			break
		}
	}
	d.Attributes = attrs

	ifaces := make([]*scanitv1.InterfaceSighting, 0, len(d.GetInterfaces()))
	for _, in := range d.GetInterfaces() {
		if in == nil {
			continue
		}
		in.Name = CleanString(in.GetName(), MaxName)
		in.Description = CleanString(in.GetDescription(), MaxName)
		if in.GetMac() != "" {
			in.Mac, _ = CanonMAC(in.GetMac())
		}
		ips := make([]string, 0, len(in.GetIps()))
		for _, ip := range in.GetIps() {
			if c, ok := CanonIPMaybePrefix(ip); ok {
				ips = append(ips, c)
			}
			if len(ips) == MaxInterfaceIP {
				break
			}
		}
		in.Ips = ips
		if in.GetVlan() > 4094 {
			in.Vlan = 0
		}
		if in.Name == "" && in.Mac == "" && len(in.Ips) == 0 {
			continue
		}
		ifaces = append(ifaces, in)
		if len(ifaces) == MaxInterfaces {
			break
		}
	}
	d.Interfaces = ifaces

	svcs := make([]*scanitv1.ServiceSighting, 0, len(d.GetServices()))
	for _, s := range d.GetServices() {
		if s == nil || s.GetPort() > 65535 {
			continue
		}
		if s.GetIp() != "" {
			s.Ip, _ = CanonIP(s.GetIp())
		}
		s.Name = CleanString(s.GetName(), MaxName)
		s.Product = CleanString(s.GetProduct(), MaxName)
		s.Version = CleanString(s.GetVersion(), MaxName)
		s.Banner = CleanString(s.GetBanner(), MaxBanner)
		svcs = append(svcs, s)
		if len(svcs) == MaxServices {
			break
		}
	}
	d.Services = svcs

	sw := make([]*scanitv1.SoftwareSighting, 0, len(d.GetSoftware()))
	for _, s := range d.GetSoftware() {
		if s == nil {
			continue
		}
		s.Vendor = CleanString(s.GetVendor(), MaxName)
		s.Product = CleanString(s.GetProduct(), MaxName)
		s.Version = CleanString(s.GetVersion(), MaxName)
		s.Cpe = CleanString(s.GetCpe(), MaxName)
		s.Purl = CleanString(s.GetPurl(), MaxAttrValue)
		if s.Product == "" {
			continue
		}
		sw = append(sw, s)
		if len(sw) == MaxSoftware {
			break
		}
	}
	d.Software = sw

	procs := make([]*scanitv1.ProcessSighting, 0, len(d.GetProcesses()))
	for _, p := range d.GetProcesses() {
		if p == nil {
			continue
		}
		p.Name = CleanString(p.GetName(), MaxName)
		p.Path = CleanString(p.GetPath(), MaxAttrValue)
		p.User = CleanString(p.GetUser(), MaxName)
		socks := make([]*scanitv1.ListeningSocket, 0, len(p.GetListening()))
		for _, l := range p.GetListening() {
			if l == nil || l.GetPort() > 65535 {
				continue
			}
			if l.GetIp() != "" {
				l.Ip, _ = CanonAnyIP(l.GetIp())
			}
			socks = append(socks, l)
			if len(socks) == MaxListening {
				break
			}
		}
		p.Listening = socks
		if p.Name == "" {
			continue
		}
		procs = append(procs, p)
		if len(procs) == MaxProcesses {
			break
		}
	}
	d.Processes = procs
	return true
}

func sanitizeEndpoint(e *scanitv1.Endpoint) bool {
	if e == nil {
		return false
	}
	e.Identifiers = Identifiers(e.GetIdentifiers())
	e.InterfaceName = CleanString(e.GetInterfaceName(), MaxName)
	return len(e.Identifiers) > 0
}

func sanitizeLink(l *scanitv1.LinkSighting) bool {
	if l == nil || l.GetKind() == scanitv1.LinkKind_LINK_KIND_UNSPECIFIED {
		return false
	}
	if !sanitizeEndpoint(l.GetA()) || !sanitizeEndpoint(l.GetB()) {
		return false
	}
	if l.GetVlan() > 4094 {
		l.Vlan = 0
	}
	return true
}

func sanitizeConversation(c *scanitv1.ConversationSighting, now time.Time) bool {
	if c == nil {
		return false
	}
	if !sanitizeEndpoint(c.GetSrc()) || !sanitizeConversationDst(c.GetDst()) {
		return false
	}
	if c.GetDstPort() > 65535 {
		return false
	}
	// The server refuses buckets in the future or older than 400 days.
	bs := c.GetBucketStart()
	if bs == nil || !bs.IsValid() || bs.AsTime().After(now) || bs.AsTime().Before(now.Add(-MaxConversationAge)) {
		return false
	}
	c.AppProto = strings.ToLower(CleanString(c.GetAppProto(), 64))
	if c.GetDstDomain() != "" {
		c.DstDomain, _ = CanonHostname(c.GetDstDomain())
	}
	c.SrcProcess = CleanString(c.GetSrcProcess(), MaxName)
	c.DstProcess = CleanString(c.GetDstProcess(), MaxName)
	return true
}

// AttrKey normalises an attribute key to lower-case snake form
// ("Serial Number" -> "serial_number"). A dot separates a namespace from a
// field ("s7.module", "enip.product_code"); it is kept between two
// non-empty segments and wins over a neighbouring separator. Empty when
// nothing usable remains.
func AttrKey(s string) string {
	s = strings.ToLower(CleanString(s, MaxAttrKey*2))
	var b strings.Builder
	under, dot := false, false
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r > unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r)):
			switch {
			case dot && b.Len() > 0:
				b.WriteByte('.')
			case under && b.Len() > 0:
				b.WriteByte('_')
			}
			under, dot = false, false
			b.WriteRune(r)
		case r == '.':
			dot = true
		default:
			under = true
		}
	}
	return strings.TrimRight(Truncate(b.String(), MaxAttrKey), "._")
}

// DeviceKindValue is the attribute value used for the well-known key
// "device_kind": the enum name without its prefix, lower-case
// (DEVICE_KIND_ACCESS_POINT -> "access_point").
func DeviceKindValue(k scanitv1.DeviceKind) string {
	if k == scanitv1.DeviceKind_DEVICE_KIND_UNSPECIFIED {
		return ""
	}
	return strings.ToLower(strings.TrimPrefix(k.String(), "DEVICE_KIND_"))
}

// ParseDeviceKind is the inverse of DeviceKindValue and also accepts a few
// everyday spellings found in spreadsheets.
func ParseDeviceKind(s string) scanitv1.DeviceKind {
	key := strings.ToUpper(strings.NewReplacer(" ", "_", "-", "_").Replace(strings.TrimSpace(s)))
	key = strings.TrimPrefix(key, "DEVICE_KIND_")
	switch key {
	case "AP", "WAP", "WIFI", "WIRELESS_AP":
		key = "ACCESS_POINT"
	case "PC", "DESKTOP", "LAPTOP":
		key = "WORKSTATION"
	case "SRV":
		key = "SERVER"
	case "FW":
		key = "FIREWALL"
	case "PHONE", "SMARTPHONE", "TABLET":
		key = "MOBILE"
	case "CAMERA", "SENSOR":
		key = "IOT"
	case "EWS":
		key = "ENGINEERING_STATION"
	case "VIP":
		key = "VIRTUAL_IP"
	}
	if v, ok := scanitv1.DeviceKind_value["DEVICE_KIND_"+key]; ok {
		return scanitv1.DeviceKind(v)
	}
	return scanitv1.DeviceKind_DEVICE_KIND_UNSPECIFIED
}

// sanitizeExternal cleans enrichment about an address outside every zone.
func sanitizeExternal(e *scanitv1.ExternalSighting) bool {
	if e == nil {
		return false
	}
	ip, ok := CanonIP(e.GetIp())
	if !ok {
		return false
	}
	e.Ip = ip
	if e.GetDomain() != "" {
		e.Domain, _ = CanonHostname(e.GetDomain())
	}
	e.AsOrg = CleanString(e.GetAsOrg(), MaxName)
	e.Category = strings.ToLower(CleanString(e.GetCategory(), 64))
	cc := strings.ToUpper(CleanString(e.GetCountry(), 8))
	if len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
		cc = ""
	}
	e.Country = cc
	return true
}

// sanitizeConversationDst is sanitizeEndpoint, except that the responder of
// a conversation may be a multicast or broadcast address: there it is a
// fact about traffic, not the identity of a device. Collectors drop such
// conversations by default and only send them when asked to keep them.
func sanitizeConversationDst(e *scanitv1.Endpoint) bool {
	if e == nil {
		return false
	}
	if ids := e.GetIdentifiers(); len(ids) == 1 && ids[0].GetKind() == scanitv1.IdentifierKind_IDENTIFIER_KIND_IP {
		if a, ok := ParseAddr(ids[0].GetValue()); ok && (a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255})) {
			ids[0].Value = a.String()
			e.InterfaceName = ""
			return true
		}
	}
	return sanitizeEndpoint(e)
}
