package hygiene

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

func TestCanonMAC(t *testing.T) {
	tests := []struct {
		in   string
		want string
		ok   bool
	}{
		{"00:1B:21:3C:4D:5E", "00:1b:21:3c:4d:5e", true},
		{"00-1b-21-3c-4d-5e", "00:1b:21:3c:4d:5e", true},
		{"001b.213c.4d5e", "00:1b:21:3c:4d:5e", true},
		{"001B213C4D5E", "00:1b:21:3c:4d:5e", true},
		{"  00:1b:21:3c:4d:5e ", "00:1b:21:3c:4d:5e", true},
		{"00:00:00:00:00:00", "", false},                 // zero
		{"ff:ff:ff:ff:ff:ff", "", false},                 // broadcast
		{"01:00:5e:00:00:fb", "", false},                 // IPv4 multicast
		{"33:33:00:00:00:01", "", false},                 // IPv6 multicast
		{"01:80:c2:00:00:0e", "", false},                 // LLDP group address
		{"00:1b:21:3c:4d", "", false},                    // short
		{"00:1b:21:3c:4d:5e:6f", "", false},              // long
		{"00:1b:21:3c:4d:zz", "", false},                 // not hex
		{"", "", false},                                  // empty
		{"001b213c4d5e00", "", false},                    // 14 digits
		{"02:42:ac:11:00:02", "02:42:ac:11:00:02", true}, // locally administered is kept
	}
	for _, tt := range tests {
		got, ok := CanonMAC(tt.in)
		if got != tt.want || ok != tt.ok {
			t.Errorf("CanonMAC(%q) = %q, %v; want %q, %v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}

func TestCanonIP(t *testing.T) {
	tests := []struct {
		in   string
		want string
		ok   bool
	}{
		{"192.168.1.10", "192.168.1.10", true},
		{" 10.0.0.1 ", "10.0.0.1", true},
		{"2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1", true},
		{"::ffff:10.1.2.3", "10.1.2.3", true}, // IPv4-mapped is unmapped
		{"fe80::1%eth0", "fe80::1", true},     // zone stripped
		{"0.0.0.0", "", false},
		{"::", "", false},
		{"127.0.0.1", "", false},
		{"127.255.255.254", "", false},
		{"::1", "", false},
		{"224.0.0.251", "", false},
		{"ff02::1", "", false},
		{"255.255.255.255", "", false},
		{"192.168.1.256", "", false},
		{"192.168.1", "", false},
		{"010.0.0.1", "", false}, // ambiguous octal form
		{"example.com", "", false},
		{"", "", false},
	}
	for _, tt := range tests {
		got, ok := CanonIP(tt.in)
		if got != tt.want || ok != tt.ok {
			t.Errorf("CanonIP(%q) = %q, %v; want %q, %v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}

func TestCanonIPMaybePrefix(t *testing.T) {
	tests := []struct {
		in, want string
		ok       bool
	}{
		{"10.0.0.5/24", "10.0.0.5/24", true},
		{"2001:DB8::5/64", "2001:db8::5/64", true},
		{"10.0.0.5", "10.0.0.5", true},
		{"10.0.0.5/99", "10.0.0.5", true}, // nonsense prefix: keep the address
		{"127.0.0.1/8", "", false},
		{"/24", "", false},
	}
	for _, tt := range tests {
		got, ok := CanonIPMaybePrefix(tt.in)
		if got != tt.want || ok != tt.ok {
			t.Errorf("CanonIPMaybePrefix(%q) = %q, %v; want %q, %v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}

func TestCanonHostname(t *testing.T) {
	tests := []struct {
		in, want string
		ok       bool
	}{
		{"SW-Core-01.Example.COM.", "sw-core-01.example.com", true},
		{"plc_line3", "plc_line3", true},
		{" host ", "host", true},
		{"host\x00name", "hostname", true}, // control characters are stripped
		{"localhost", "", false},
		{"localhost.localdomain", "", false},
		{"192.168.1.1", "", false},
		{"::1", "", false},
		{"", "", false},
		{".", "", false},
		{"a b", "", false},
		{"-rf", "", false},
		{"host;rm", "", false},
		{"<script>", "", false},
		{"a..b", "", false},
		{strings.Repeat("a", 254), "", false},
	}
	for _, tt := range tests {
		got, ok := CanonHostname(tt.in)
		if got != tt.want || ok != tt.ok {
			t.Errorf("CanonHostname(%q) = %q, %v; want %q, %v", tt.in, got, ok, tt.want, tt.ok)
		}
	}
}

func TestCleanString(t *testing.T) {
	tests := []struct {
		name string
		in   string
		max  int
		want string
	}{
		{"plain", "OpenSSH 8.9", 512, "OpenSSH 8.9"},
		{"control chars", "a\x00b\x07c\x1b[31md\x7f", 512, "abc[31md"},
		{"newlines become spaces", "line1\r\nline2\tend", 512, "line1 line2 end"},
		{"trim", "  x  ", 512, "x"},
		{"invalid utf8", "ab\xff\xfecd", 512, "abcd"},
		{"bidi override", "evil\u202egnp.exe", 512, "evilgnp.exe"},
		{"zero width", "a\u200bb", 512, "ab"},
		{"c1 controls", "a\u0085b\u009bc", 512, "a bc"},
		{"truncate ascii", "abcdefgh", 4, "abcd"},
		{"truncate on rune boundary", "ééééé", 5, "éé"},
		{"zero max", "abc", 0, ""},
	}
	for _, tt := range tests {
		got := CleanString(tt.in, tt.max)
		if got != tt.want {
			t.Errorf("%s: CleanString(%q, %d) = %q, want %q", tt.name, tt.in, tt.max, got, tt.want)
		}
		if !utf8.ValidString(got) {
			t.Errorf("%s: result is not valid UTF-8", tt.name)
		}
	}
}

func TestCleanStringHugeInput(t *testing.T) {
	in := strings.Repeat("A\x00é\xff", 5<<20)
	got := CleanString(in, MaxBanner)
	if len(got) > MaxBanner || !utf8.ValidString(got) {
		t.Fatalf("len %d valid %v", len(got), utf8.ValidString(got))
	}
}

func TestSerialPlaceholders(t *testing.T) {
	for _, s := range []string{"", "N/A", "None", "0000000000", "To be filled by O.E.M.", "abc", "XXXXXXXX", "Default string"} {
		if _, ok := CanonIdentifier(scanitv1.IdentifierKind_IDENTIFIER_KIND_SERIAL, s); ok {
			t.Errorf("serial %q should be refused", s)
		}
	}
	if v, ok := CanonIdentifier(scanitv1.IdentifierKind_IDENTIFIER_KIND_SERIAL, " FOC1932X0K7 "); !ok || v != "FOC1932X0K7" {
		t.Errorf("got %q %v", v, ok)
	}
}

func id(kind scanitv1.IdentifierKind, v string) *scanitv1.Identifier {
	return &scanitv1.Identifier{Kind: kind, Value: v}
}

func TestSanitizeDevice(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	o := &scanitv1.Observation{
		Source: scanitv1.Source_SOURCE_NMAP,
		Zone:   "cell-1\x00",
		Kind: &scanitv1.Observation_Device{Device: &scanitv1.DeviceSighting{
			Identifiers: []*scanitv1.Identifier{
				id(scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, "192.168.001.010"), // invalid: dropped
				id(scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, "192.168.1.10"),
				id(scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, "192.168.1.10"), // duplicate
				id(scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, "127.0.0.1"),
				id(scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, "224.0.0.1"),
				id(scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, "AA-BB-CC-00-11-22"),
				id(scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, "FF:FF:FF:FF:FF:FF"),
				id(scanitv1.IdentifierKind_IDENTIFIER_KIND_HOSTNAME, "PLC-7.Plant.Example."),
				id(scanitv1.IdentifierKind_IDENTIFIER_KIND_FQDN, "localhost"),
				id(scanitv1.IdentifierKind_IDENTIFIER_KIND_UNSPECIFIED, "x"),
				nil,
			},
			Attributes: []*scanitv1.Attribute{
				{Key: "Vendor Name", Value: "Siemens\x1b[0m", Confidence: 250},
				{Key: "", Value: "x"},
				{Key: "empty", Value: "\x00"},
				nil,
			},
			Interfaces: []*scanitv1.InterfaceSighting{
				{Name: "eth0", Mac: "AABB.CC00.1122", Ips: []string{"192.168.1.10/24", "127.0.0.1/8", "bogus"}, Vlan: 5000},
				{},
			},
			Services: []*scanitv1.ServiceSighting{
				{Ip: "192.168.1.10", Port: 22, Transport: scanitv1.Transport_TRANSPORT_TCP, Banner: strings.Repeat("B", 4000) + "\x00"},
				{Ip: "127.0.0.1", Port: 80},
				{Port: 70000},
			},
		}},
	}
	if !Sanitize(o, now) {
		t.Fatal("Sanitize refused a valid device")
	}
	d := o.GetDevice()
	want := []*scanitv1.Identifier{
		id(scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, "192.168.1.10"),
		id(scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, "aa:bb:cc:00:11:22"),
		id(scanitv1.IdentifierKind_IDENTIFIER_KIND_FQDN, "plc-7.plant.example"),
	}
	if len(d.Identifiers) != len(want) {
		t.Fatalf("identifiers = %v", d.Identifiers)
	}
	for i := range want {
		if !proto.Equal(d.Identifiers[i], want[i]) {
			t.Errorf("identifier %d = %v, want %v", i, d.Identifiers[i], want[i])
		}
	}
	if o.GetZone() != "cell-1" {
		t.Errorf("zone = %q", o.GetZone())
	}
	if !o.GetObservedAt().AsTime().Equal(now) {
		t.Errorf("observed_at not defaulted: %v", o.GetObservedAt().AsTime())
	}
	if len(d.Attributes) != 1 || d.Attributes[0].Key != "vendor_name" || d.Attributes[0].Value != "Siemens[0m" || d.Attributes[0].Confidence != 100 {
		t.Errorf("attributes = %v", d.Attributes)
	}
	if len(d.Interfaces) != 1 || d.Interfaces[0].Mac != "aa:bb:cc:00:11:22" || len(d.Interfaces[0].Ips) != 1 || d.Interfaces[0].Ips[0] != "192.168.1.10/24" || d.Interfaces[0].Vlan != 0 {
		t.Errorf("interfaces = %v", d.Interfaces)
	}
	if len(d.Services) != 2 {
		t.Fatalf("services = %v", d.Services)
	}
	if got := len(d.Services[0].Banner); got != MaxBanner {
		t.Errorf("banner length = %d, want %d", got, MaxBanner)
	}
	if d.Services[1].Ip != "" {
		t.Errorf("loopback service ip kept: %q", d.Services[1].Ip)
	}
}

func TestSanitizeDrops(t *testing.T) {
	now := time.Now()
	dev := func(ids ...*scanitv1.Identifier) *scanitv1.Observation {
		return &scanitv1.Observation{Source: scanitv1.Source_SOURCE_NMAP, Kind: &scanitv1.Observation_Device{Device: &scanitv1.DeviceSighting{Identifiers: ids}}}
	}
	link := func(a, b []*scanitv1.Identifier, kind scanitv1.LinkKind) *scanitv1.Observation {
		return &scanitv1.Observation{Source: scanitv1.Source_SOURCE_LLDP, Kind: &scanitv1.Observation_Link{Link: &scanitv1.LinkSighting{
			A: &scanitv1.Endpoint{Identifiers: a}, B: &scanitv1.Endpoint{Identifiers: b}, Kind: kind,
		}}}
	}
	mac := []*scanitv1.Identifier{id(scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, "00:1b:21:3c:4d:5e")}
	bcast := []*scanitv1.Identifier{id(scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, "ff:ff:ff:ff:ff:ff")}
	tests := []struct {
		name string
		o    *scanitv1.Observation
		keep bool
	}{
		{"nil", nil, false},
		{"no kind", &scanitv1.Observation{Source: scanitv1.Source_SOURCE_NMAP}, false},
		{"no source", &scanitv1.Observation{Kind: dev(mac...).Kind}, false},
		{"device without identifiers", dev(), false},
		{"device with only loopback", dev(id(scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, "127.0.0.1"), id(scanitv1.IdentifierKind_IDENTIFIER_KIND_HOSTNAME, "localhost")), false},
		{"device with only a broadcast mac", dev(bcast...), false},
		{"device ok", dev(mac...), true},
		{"link ok", link(mac, []*scanitv1.Identifier{id(scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, "10.0.0.1")}, scanitv1.LinkKind_LINK_KIND_LLDP), true},
		{"link with an unusable end", link(mac, bcast, scanitv1.LinkKind_LINK_KIND_LLDP), false},
		{"link without kind", link(mac, mac, scanitv1.LinkKind_LINK_KIND_UNSPECIFIED), false},
		{"link with a nil end", &scanitv1.Observation{Source: scanitv1.Source_SOURCE_LLDP, Kind: &scanitv1.Observation_Link{Link: &scanitv1.LinkSighting{Kind: scanitv1.LinkKind_LINK_KIND_LLDP}}}, false},
		{"nil device", &scanitv1.Observation{Source: scanitv1.Source_SOURCE_NMAP, Kind: &scanitv1.Observation_Device{}}, false},
	}
	for _, tt := range tests {
		if got := Sanitize(tt.o, now); got != tt.keep {
			t.Errorf("%s: Sanitize = %v, want %v", tt.name, got, tt.keep)
		}
	}
}

func TestSanitizedObservationAlwaysMarshals(t *testing.T) {
	// Invalid UTF-8 in a proto string field makes Marshal fail; hygiene must
	// leave nothing of the sort behind.
	bad := "x\xff\xc0\x80y"
	o := &scanitv1.Observation{
		Source: scanitv1.Source_SOURCE_SNMP,
		Zone:   bad,
		Kind: &scanitv1.Observation_Device{Device: &scanitv1.DeviceSighting{
			Identifiers: []*scanitv1.Identifier{id(scanitv1.IdentifierKind_IDENTIFIER_KIND_SERIAL, "SN123"+bad)},
			Attributes:  []*scanitv1.Attribute{{Key: bad, Value: bad}},
			Interfaces:  []*scanitv1.InterfaceSighting{{Name: bad, Description: bad, Mac: bad, Ips: []string{bad}}},
			Services:    []*scanitv1.ServiceSighting{{Ip: bad, Name: bad, Product: bad, Version: bad, Banner: bad}},
			Software:    []*scanitv1.SoftwareSighting{{Vendor: bad, Product: bad, Version: bad, Cpe: bad, Purl: bad}},
			Processes:   []*scanitv1.ProcessSighting{{Name: bad, Path: bad, User: bad, Listening: []*scanitv1.ListeningSocket{{Ip: bad}}}},
		}},
	}
	if !Sanitize(o, time.Now()) {
		t.Fatal("dropped")
	}
	if _, err := proto.Marshal(o); err != nil {
		t.Fatalf("marshal after sanitize: %v", err)
	}
}

func TestAttrKeyAndDeviceKind(t *testing.T) {
	for in, want := range map[string]string{
		"Serial Number": "serial_number", "os-family": "os_family", "  Rack/Unit ": "rack_unit",
		"été": "été", "!!!": "", "a__b": "a_b",
		"s7.module": "s7.module", "ENIP.Product Code": "enip.product_code", ".a..b.": "a.b", "a_.b": "a.b",
		"ot. protocols": "ot.protocols", "...": "",
	} {
		if got := AttrKey(in); got != want {
			t.Errorf("AttrKey(%q) = %q, want %q", in, got, want)
		}
	}
	if got := DeviceKindValue(scanitv1.DeviceKind_DEVICE_KIND_ACCESS_POINT); got != "access_point" {
		t.Errorf("DeviceKindValue = %q", got)
	}
	for in, want := range map[string]scanitv1.DeviceKind{
		"switch": scanitv1.DeviceKind_DEVICE_KIND_SWITCH, "Access Point": scanitv1.DeviceKind_DEVICE_KIND_ACCESS_POINT,
		"PLC": scanitv1.DeviceKind_DEVICE_KIND_PLC, "engineering-station": scanitv1.DeviceKind_DEVICE_KIND_ENGINEERING_STATION,
		"toaster": scanitv1.DeviceKind_DEVICE_KIND_UNSPECIFIED, "": scanitv1.DeviceKind_DEVICE_KIND_UNSPECIFIED,
	} {
		if got := ParseDeviceKind(in); got != want {
			t.Errorf("ParseDeviceKind(%q) = %v, want %v", in, got, want)
		}
	}
}

func FuzzSanitizeStrings(f *testing.F) {
	for _, s := range []string{"", "host", "00:11:22:33:44:55", "10.0.0.1", "\xff\xfe", strings.Repeat("\x00", 100), "a\u202eb"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, kind := range []scanitv1.IdentifierKind{1, 2, 3, 4, 5, 6} {
			if v, ok := CanonIdentifier(kind, s); ok && (!utf8.ValidString(v) || v == "" || len(v) > MaxIdentifier) {
				t.Fatalf("kind %v: bad canonical value %q", kind, v)
			}
		}
		if out := CleanString(s, MaxBanner); len(out) > MaxBanner || !utf8.ValidString(out) {
			t.Fatalf("CleanString produced %q", out)
		}
		_ = AttrKey(s)
	})
}

func TestSanitizeConversationBucket(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	conv := func(at time.Time, set bool) *scanitv1.Observation {
		c := &scanitv1.ConversationSighting{
			Src:     &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{id(scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, "10.0.0.1")}},
			Dst:     &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{id(scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, "10.0.0.2")}},
			DstPort: 502, Transport: scanitv1.Transport_TRANSPORT_TCP,
		}
		if set {
			c.BucketStart = timestamppb.New(at)
		}
		return &scanitv1.Observation{Source: scanitv1.Source_SOURCE_FLOW, Kind: &scanitv1.Observation_Conversation{Conversation: c}}
	}
	tests := []struct {
		name string
		o    *scanitv1.Observation
		keep bool
	}{
		{"a minute ago", conv(now.Add(-time.Minute), true), true},
		{"399 days ago", conv(now.Add(-399*24*time.Hour), true), true},
		{"401 days ago", conv(now.Add(-401*24*time.Hour), true), false},
		{"in the future", conv(now.Add(time.Minute), true), false},
		{"missing", conv(time.Time{}, false), false},
	}
	for _, tt := range tests {
		if got := Sanitize(tt.o, now); got != tt.keep {
			t.Errorf("%s: kept = %v, want %v", tt.name, got, tt.keep)
		}
	}
}

func TestSanitizeExternal(t *testing.T) {
	now := time.Now()
	ext := func(e *scanitv1.ExternalSighting) *scanitv1.Observation {
		return &scanitv1.Observation{Source: scanitv1.Source_SOURCE_FLOW, Kind: &scanitv1.Observation_External{External: e}}
	}
	o := ext(&scanitv1.ExternalSighting{Ip: " 2001:DB8::1 ", Domain: "Updates.Vendor.Example.", AsOrg: "Vendor\x00 Inc", Country: "fr", Category: "Update"})
	if !Sanitize(o, now) {
		t.Fatal("dropped")
	}
	e := o.GetExternal()
	if e.GetIp() != "2001:db8::1" || e.GetDomain() != "updates.vendor.example" || e.GetAsOrg() != "Vendor Inc" || e.GetCountry() != "FR" || e.GetCategory() != "update" {
		t.Errorf("external = %v", e)
	}
	if o := ext(&scanitv1.ExternalSighting{Ip: "8.8.8.8", Country: "France", Domain: "not a domain"}); !Sanitize(o, now) || o.GetExternal().GetCountry() != "" || o.GetExternal().GetDomain() != "" {
		t.Errorf("bad country or domain kept: %v", o.GetExternal())
	}
	for _, ip := range []string{"", "127.0.0.1", "example.com", "224.0.0.1"} {
		if Sanitize(ext(&scanitv1.ExternalSighting{Ip: ip}), now) {
			t.Errorf("external with ip %q kept", ip)
		}
	}
	if Sanitize(ext(nil), now) {
		t.Error("nil external kept")
	}
}

func TestManualSourceNeverSent(t *testing.T) {
	o := &scanitv1.Observation{Source: scanitv1.Source_SOURCE_MANUAL, Kind: &scanitv1.Observation_Device{Device: &scanitv1.DeviceSighting{
		Identifiers: []*scanitv1.Identifier{{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, Value: "192.0.2.1"}},
	}}}
	if Sanitize(o, time.Now()) {
		t.Error("SOURCE_MANUAL passed hygiene")
	}
}
