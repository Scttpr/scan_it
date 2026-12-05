package ident

import (
	"errors"
	"testing"
)

func TestCanonical(t *testing.T) {
	tests := []struct {
		kind     Kind
		in       string
		want     string
		unusable bool
		invalid  bool
	}{
		{MAC, "AA-BB-CC-DD-EE-0F", "aa:bb:cc:dd:ee:0f", false, false},
		{MAC, "aabb.ccdd.ee0f", "aa:bb:cc:dd:ee:0f", false, false},
		{MAC, "AABBCCDDEE0F", "aa:bb:cc:dd:ee:0f", false, false},
		{MAC, " 00:1b:1b:00:00:01 ", "00:1b:1b:00:00:01", false, false},
		{MAC, "02:42:ac:11:00:02", "02:42:ac:11:00:02", false, false}, // locally administered is fine
		{MAC, "ff:ff:ff:ff:ff:ff", "", true, false},
		{MAC, "00:00:00:00:00:00", "", true, false},
		{MAC, "01:00:5e:00:00:fb", "", true, false}, // IPv4 multicast
		{MAC, "33:33:00:00:00:01", "", true, false}, // IPv6 multicast
		{MAC, "01:80:c2:00:00:0e", "", true, false}, // LLDP group address
		{MAC, "00:00:5e:00:01:0a", "", true, false}, // VRRP
		{MAC, "00:00:0c:07:ac:01", "", true, false}, // HSRP
		{MAC, "aa:bb:cc:dd:ee", "", false, true},
		{MAC, "aa:bb:cc:dd:ee:ff:00", "", false, true},
		{MAC, "zz:bb:cc:dd:ee:ff", "", false, true},
		{MAC, "", "", false, true},
		{IP, "10.0.0.1", "10.0.0.1", false, false},
		{IP, "10.0.0.1/24", "10.0.0.1", false, false},
		{IP, "::ffff:10.0.0.1", "10.0.0.1", false, false},
		{IP, "2001:DB8::0001", "2001:db8::1", false, false},
		{IP, "0.0.0.0", "", true, false},
		{IP, "::", "", true, false},
		{IP, "169.254.3.4", "", true, false},
		{IP, "fe80::1%eth0", "", true, false},
		{IP, "127.0.0.1", "", true, false},
		{IP, "224.0.0.251", "", true, false},
		{IP, "ff02::1", "", true, false},
		{IP, "255.255.255.255", "", true, false},
		{IP, "10.0.0.256", "", false, true},
		{IP, "not-an-ip", "", false, true},
		{Hostname, "PLC-01.", "plc-01", false, false},
		{FQDN, "Srv1.Corp.Example.COM.", "srv1.corp.example.com", false, false},
		{Hostname, "localhost", "", true, false},
		{Hostname, "10.0.0.1", "", true, false},
		{Hostname, "bad name", "", false, true},
		{Hostname, "", "", false, true},
		{Hostname, "x\x00y", "", false, true},
		{Serial, " s7c-12345 ", "S7C-12345", false, false},
		{Serial, "To be filled by O.E.M.", "", true, false},
		{Serial, "0000000", "", true, false},
		{Serial, "abc", "", true, false},
		{Serial, "", "", false, true},
		{AgentID, " 6F1C-AA ", "6f1c-aa", false, false},
		{AgentID, "a\nb", "", false, true},
		{Kind("bogus"), "x", "", false, true},
	}
	for _, tc := range tests {
		got, err := Canonical(tc.kind, tc.in)
		switch {
		case tc.unusable:
			if !errors.Is(err, ErrUnusable) {
				t.Errorf("%s %q: want ErrUnusable, got %v (%v)", tc.kind, tc.in, err, got)
			}
		case tc.invalid:
			if err == nil || errors.Is(err, ErrUnusable) {
				t.Errorf("%s %q: want invalid, got %v (%v)", tc.kind, tc.in, err, got)
			}
		default:
			if err != nil || got.Value != tc.want || got.Kind != tc.kind {
				t.Errorf("%s %q: got %v, %v; want %q", tc.kind, tc.in, got, err, tc.want)
			}
		}
	}
}

func TestKindProperties(t *testing.T) {
	order := []Kind{AgentID, Serial, MAC, FQDN, Hostname, IP}
	for i, k := range order {
		if k.Rank() != i || !k.Valid() {
			t.Errorf("%s: rank %d, want %d", k, k.Rank(), i)
		}
		if k.Anchor() == k.Weak() {
			t.Errorf("%s: anchor and weak must be exclusive", k)
		}
	}
	if Kind("x").Valid() {
		t.Error("unknown kind must be invalid")
	}
}

func TestParseCIDR(t *testing.T) {
	for in, want := range map[string]string{
		"10.9.0.7/16":            "10.9.0.0/16",
		"::ffff:10.9.0.0/112":    "10.9.0.0/16", // F-05: mapped prefixes are IPv4
		"::ffff:192.168.1.5/128": "192.168.1.5/32",
		"::ffff:0.0.0.0/96":      "0.0.0.0/0",
		"2001:db8::1/64":         "2001:db8::/64",
		" 10.0.0.0/8 ":           "10.0.0.0/8",
	} {
		got, err := ParseCIDR(in)
		if err != nil || got.String() != want {
			t.Errorf("ParseCIDR(%q) = %v, %v; want %s", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "10.0.0.1", "10.0.0.0/33", "::ffff:10.0.0.0/80", "fe80::1%eth0/64", "x/8"} {
		if _, err := ParseCIDR(bad); err == nil {
			t.Errorf("ParseCIDR(%q) accepted", bad)
		}
	}
}
