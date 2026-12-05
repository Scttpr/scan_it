// Package ident canonicalises device identifiers and decides which values are
// usable for identity resolution. It is pure (no I/O) so the rules can be
// tested exhaustively.
package ident

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Kind is the kind of an identifier, as stored in identifiers.kind.
type Kind string

// Identifier kinds, strongest first.
const (
	AgentID Kind = "agent_id"
	Serial  Kind = "serial"
	// PassiveSerial is a serial decoded from traffic by the passive sensor:
	// frames can be forged, so it is a good identifier like a MAC, not a
	// strong one (F-40). It is never sent on the wire as a kind of its own.
	PassiveSerial Kind = "passive_serial"
	MAC           Kind = "mac"
	FQDN          Kind = "fqdn"
	Hostname      Kind = "hostname"
	IP            Kind = "ip"
)

// ErrUnusable is returned for values that are syntactically fine but must
// never identify a device (broadcast MAC, link-local IP, "localhost", ...).
var ErrUnusable = errors.New("identifier is not usable for identity")

// MaxValueLen bounds the length of any identifier value.
const MaxValueLen = 253

// ID is a canonical identifier.
type ID struct {
	Kind  Kind
	Value string
}

// Rank orders kinds from strongest (0) to weakest.
func (k Kind) Rank() int {
	switch k {
	case AgentID:
		return 0
	case Serial:
		return 1
	case MAC, PassiveSerial:
		return 2
	case FQDN:
		return 3
	case Hostname:
		return 4
	case IP:
		return 5
	}
	return 6
}

// Valid reports whether k is a known kind.
func (k Kind) Valid() bool { return k.Rank() < 6 }

// Anchor reports whether the kind is strong or MAC: such an identifier is
// site-wide, makes a device non-provisional and may trigger an automatic merge.
func (k Kind) Anchor() bool { return k == AgentID || k == Serial || k == MAC || k == PassiveSerial }

// Weak reports whether the kind is only unique within a zone.
func (k Kind) Weak() bool { return k == FQDN || k == Hostname || k == IP }

// CanonicalMAC returns the lower-case colon separated form of a 48-bit MAC
// written with ':', '-', '.' or no separators.
func CanonicalMAC(s string) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) > 17 {
		return "", fmt.Errorf("invalid MAC address")
	}
	var hex [12]byte
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f':
		case c >= 'A' && c <= 'F':
			c += 'a' - 'A'
		case c == ':' || c == '-' || c == '.':
			continue
		default:
			return "", fmt.Errorf("invalid MAC address")
		}
		if n == 12 {
			return "", fmt.Errorf("invalid MAC address")
		}
		hex[n] = c
		n++
	}
	if n != 12 {
		return "", fmt.Errorf("invalid MAC address")
	}
	var b strings.Builder
	b.Grow(17)
	for i := 0; i < 12; i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteByte(hex[i])
		b.WriteByte(hex[i+1]) //nolint:gosec // i+1 <= 11: the loop steps by two over a [12]byte
	}
	return b.String(), nil
}

// UsableMAC reports whether a canonical MAC may identify a device. Zero,
// broadcast, multicast and well-known shared virtual MACs (VRRP, HSRP) may not.
func UsableMAC(mac string) bool {
	if len(mac) != 17 {
		return false
	}
	if mac == "00:00:00:00:00:00" || mac == "ff:ff:ff:ff:ff:ff" {
		return false
	}
	// Group bit (least significant bit of the first octet) set = multicast.
	switch mac[1] {
	case '1', '3', '5', '7', '9', 'b', 'd', 'f':
		return false
	}
	for _, p := range []string{"00:00:5e:00:01:", "00:00:5e:00:02:", "00:00:0c:07:ac:", "00:00:0c:9f:f"} {
		if strings.HasPrefix(mac, p) {
			return false
		}
	}
	return true
}

// ParseIP parses an address with an optional prefix length and returns the
// canonical address (IPv4-mapped IPv6 unmapped, no zone).
func ParseIP(s string) (netip.Addr, error) {
	s = strings.TrimSpace(s)
	if len(s) > 64 {
		return netip.Addr{}, fmt.Errorf("invalid IP address")
	}
	if i := strings.IndexByte(s, '/'); i >= 0 {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Addr{}, fmt.Errorf("invalid IP address")
		}
		return p.Addr().Unmap().WithZone(""), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid IP address")
	}
	return a.Unmap().WithZone(""), nil
}

// UsableIP reports whether an address may identify a device: unspecified,
// loopback, link-local, multicast and broadcast addresses may not.
func UsableIP(a netip.Addr) bool {
	if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() {
		return false
	}
	return a != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

var junkHosts = map[string]bool{
	"localhost": true, "localhost.localdomain": true, "unknown": true, "none": true,
	"(none)": true, "null": true, "n/a": true, "default": true,
}

// CanonicalHost lower-cases a host name and removes trailing dots.
func CanonicalHost(s string) (string, error) {
	s = strings.ToLower(strings.TrimRight(strings.TrimSpace(s), "."))
	if s == "" || len(s) > MaxValueLen {
		return "", fmt.Errorf("invalid host name")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.'
		if !ok {
			return "", fmt.Errorf("invalid host name")
		}
	}
	if junkHosts[s] {
		return "", ErrUnusable
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", ErrUnusable // an address is not a name
	}
	return s, nil
}

var junkSerials = map[string]bool{
	"0": true, "NONE": true, "N/A": true, "NA": true, "UNKNOWN": true, "DEFAULT STRING": true,
	"TO BE FILLED BY O.E.M.": true, "SYSTEM SERIAL NUMBER": true, "NOT SPECIFIED": true,
	"NOT AVAILABLE": true, "0123456789": true, "123456789": true, "1234567890": true,
	"NULL": true, "CHASSIS SERIAL NUMBER": true, "NOT APPLICABLE": true, "INVALID": true,
}

func canonicalOpaque(s string, upper bool) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 128 {
		return "", fmt.Errorf("invalid identifier value")
	}
	for _, r := range s {
		if r < 0x21 && r != ' ' || r == 0x7f || r == 0xfffd {
			return "", fmt.Errorf("invalid identifier value")
		}
	}
	if upper {
		return strings.ToUpper(s), nil
	}
	return strings.ToLower(s), nil
}

// Canonical validates and canonicalises one identifier. It returns
// ErrUnusable (wrapped) when the value is well formed but must be ignored.
func Canonical(kind Kind, value string) (ID, error) {
	switch kind {
	case AgentID:
		v, err := canonicalOpaque(value, false)
		if err != nil {
			return ID{}, err
		}
		return ID{kind, v}, nil
	case Serial, PassiveSerial:
		v, err := canonicalOpaque(value, true)
		if err != nil {
			return ID{}, err
		}
		if junkSerials[v] || len(v) < 4 || strings.Trim(v, "0") == "" || strings.Trim(v, "X") == "" ||
			strings.Trim(v, "F") == "" {
			return ID{}, fmt.Errorf("serial %q: %w", v, ErrUnusable)
		}
		return ID{kind, v}, nil
	case MAC:
		v, err := CanonicalMAC(value)
		if err != nil {
			return ID{}, err
		}
		if !UsableMAC(v) {
			return ID{}, fmt.Errorf("mac %s: %w", v, ErrUnusable)
		}
		return ID{kind, v}, nil
	case FQDN, Hostname:
		v, err := CanonicalHost(value)
		if err != nil {
			return ID{}, err
		}
		return ID{kind, v}, nil
	case IP:
		a, err := ParseIP(value)
		if err != nil {
			return ID{}, err
		}
		if !UsableIP(a) {
			return ID{}, fmt.Errorf("ip %s: %w", a, ErrUnusable)
		}
		return ID{kind, a.String()}, nil
	}
	return ID{}, fmt.Errorf("unknown identifier kind %q", kind)
}

// ParseCIDR parses a prefix and normalises it: host bits cleared and an
// IPv4-mapped IPv6 prefix (::ffff:10.0.0.0/104) turned into the IPv4 prefix
// it denotes. A mapped prefix left as IPv6 would never overlap the IPv4
// targets it is meant to cover, which silently disables safety checks.
func ParseCIDR(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(s))
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("%q is not a CIDR", s)
	}
	return NormalizePrefix(p)
}

// NormalizePrefix is ParseCIDR for an already parsed prefix.
func NormalizePrefix(p netip.Prefix) (netip.Prefix, error) {
	if p.Addr().Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("%s: a CIDR cannot carry a zone", p)
	}
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}, fmt.Errorf("%s: an IPv4-mapped prefix must be at least /96", p)
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}
