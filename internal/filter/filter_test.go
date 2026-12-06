package filter

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func v(text string, pos int) Value { return Value{Text: text, Pos: pos} }

func TestParse(t *testing.T) {
	tests := []struct {
		in   string
		want []Term
	}{
		{"", nil},
		{"   ", nil},
		{"zone:ot", []Term{{Key: "zone", Values: []Value{v("ot", 5)}}}},
		{"ZONE:ot kind:plc,hmi", []Term{
			{Key: "zone", Values: []Value{v("ot", 5)}},
			{Key: "kind", Values: []Value{v("plc", 13), v("hmi", 17)}, Pos: 8},
		}},
		{"!kind:plc -vendor:siemens", []Term{
			{Key: "kind", Values: []Value{v("plc", 6)}, Negate: true},
			{Key: "vendor", Values: []Value{v("siemens", 18)}, Negate: true, Pos: 10},
		}},
		{`vendor:"Rockwell Automation",siemens*`, []Term{
			{Key: "vendor", Values: []Value{v("Rockwell Automation", 7), {Text: "siemens", Prefix: true, Pos: 29}}},
		}},
		{`name:"a \"b\" \\c"*`, []Term{{Key: "name", Values: []Value{{Text: `a "b" \c`, Prefix: true, Pos: 5}}}}},
		{"plc-01", []Term{{Values: []Value{v("plc-01", 0)}}}},
		{`"two words" x`, []Term{{Values: []Value{v("two words", 0)}}, {Values: []Value{v("x", 12)}, Pos: 12}}},
		{"-printer", []Term{{Values: []Value{v("printer", 1)}, Negate: true}}},
		{"aa:bb:cc:dd:ee:ff", []Term{{Values: []Value{v("aa:bb:cc:dd:ee:ff", 0)}}}},
		{"00:1b:1b*", []Term{{Values: []Value{{Text: "00:1b:1b", Prefix: true}}}}},
		{"fe80::1", []Term{{Values: []Value{v("fe80::1", 0)}}}},
		{"mac:00:1b:1b*", []Term{{Key: "mac", Values: []Value{{Text: "00:1b:1b", Prefix: true, Pos: 4}}}}},
		{"ip:10.0.0.0/8 seen:<7d", []Term{
			{Key: "ip", Values: []Value{v("10.0.0.0/8", 3)}},
			{Key: "seen", Values: []Value{v("<7d", 19)}, Pos: 14},
		}},
		{"domain:*.example.com", []Term{{Key: "domain", Values: []Value{{Text: ".example.com", Suffix: true, Pos: 7}}}}},
	}
	for _, tc := range tests {
		q, err := Parse(tc.in)
		if err != nil {
			t.Errorf("Parse(%q): %v", tc.in, err)
			continue
		}
		if !reflect.DeepEqual(q.Terms, tc.want) {
			t.Errorf("Parse(%q)\n got %+v\nwant %+v", tc.in, q.Terms, tc.want)
		}
	}
}

func TestParseErrors(t *testing.T) {
	tests := []struct {
		in  string
		pos int
		msg string
	}{
		{"colour:red", 0, `unknown key "colour"`},
		{"zone:ot colour:red", 8, `unknown key "colour"`},
		{"zone:ot !colour:red", 9, `unknown key "colour"`},
		{"http://example.com", 0, `unknown key "http"`},
		{"zone:", 5, "empty value"},
		{"zone:a,", 7, "empty value"},
		{"zone:,a", 5, "empty value"},
		{`name:"abc`, 5, "unterminated quote"},
		{`name:"abc"def`, 10, "unexpected character"},
		{`name:ab"c`, 7, "unexpected quote"},
		{"1x:foo", 0, "invalid key"},
		// Boolean syntax is refused with the way to say it, not searched as text.
		{"NOT kind:plc", 0, "NOT is not supported: exclude with a minus (-kind:plc) and list alternatives with a comma (kind:plc,hmi)"},
		{"kind:plc OR kind:hmi", 9, "OR is not supported: exclude with a minus (-kind:plc)"},
		{"kind:plc || kind:hmi", 9, "|| is not supported"},
		{"kind:plc AND vendor:siemens", 9, "AND is not needed: terms are always combined with AND"},
		{"(((", 0, "parentheses are not supported: exclude with a minus (-kind:plc)"},
		{"(kind:plc", 0, "parentheses are not supported"},
		{"kind:(plc,hmi)", 0, "parentheses are not supported"},
		{"zone:ot plc)", 8, "parentheses are not supported"},
		{strings.Repeat("a ", MaxTerms+1), MaxTerms * 2, "more than"},
		{"kind:" + strings.Repeat("a,", MaxValues) + "a", 5 + 2*MaxValues, "more than"},
		{strings.Repeat("a", MaxLength+1), MaxLength, "longer than"},
	}
	for _, tc := range tests {
		_, err := Parse(tc.in)
		var fe *Error
		if !errors.As(err, &fe) {
			t.Errorf("Parse(%.30q): want *Error, got %v", tc.in, err)
			continue
		}
		if fe.Pos != tc.pos || !strings.Contains(fe.Msg, tc.msg) {
			t.Errorf("Parse(%.30q): got %q at %d, want %q at %d", tc.in, fe.Msg, fe.Pos, tc.msg, tc.pos)
		}
	}
}

func TestCheckSyntax(t *testing.T) {
	for word, want := range map[string]string{
		"NOT": "NOT is not supported", "OR": "OR is not supported", "&&": "&& is not needed",
		"(((": "parentheses", "(kind:plc": "parentheses", "kind:(plc": "parentheses", "-(x": "parentheses",
		"kind:plc": "", "-kind:plc": "", "-NOT": "", `"(x)"`: "", `zone:"a (b)"`: "",
	} {
		err := CheckSyntax(word, 3)
		var fe *Error
		if want == "" {
			if err != nil {
				t.Errorf("%q: %v", word, err)
			}
		} else if !errors.As(err, &fe) || fe.Pos != 3 || !strings.Contains(fe.Msg, want) {
			t.Errorf("%q: got %v, want %q at 3", word, err, want)
		}
	}
}

var now = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

func TestBooleanWordsStaySearchableWhenQuotedOrLowercase(t *testing.T) {
	for _, in := range []string{`"OR"`, `or`, `name:"(lab)"`, `"plc (old)"`, `-NOT`} {
		if _, err := Parse(in); err != nil {
			t.Errorf("Parse(%q): %v", in, err)
		}
	}
}

func TestCheckZones(t *testing.T) {
	names := []string{"office", "cell-a", "DMZ-North"}
	for _, in := range []string{"zone:office", "zone:CELL-A", "zone:dmz-north", "zone:ot,it", "zone:nope*", "kind:plc", "zone:guest"} {
		q, err := Parse(in)
		if err != nil {
			t.Fatal(err)
		}
		if err := q.CheckZones(names); err != nil {
			t.Errorf("CheckZones(%q): %v", in, err)
		}
	}
	q, _ := Parse("kind:plc zone:office,nope")
	err := q.CheckZones(names)
	var fe *Error
	if !errors.As(err, &fe) || fe.Pos != 21 || !strings.HasPrefix(fe.Msg, `unknown zone "nope" (zones: office, cell-a, DMZ-North; or a kind: it, ot, dmz, guest)`) {
		t.Fatalf("got %v", err)
	}
	if !q.HasZoneTerms() {
		t.Error("HasZoneTerms is false")
	}
	if fe := UnknownZone(Value{Text: "x"}, nil); fe.Msg != `unknown zone "x" (or a kind: it, ot, dmz, guest)` {
		t.Errorf("no zones: %q", fe.Msg)
	}
}

func TestCompile(t *testing.T) {
	tests := []struct {
		in     string
		device string
		flow   string
		args   []any
	}{
		{"", "", "", nil},
		{"kind:plc", "(d.kind = $3)", "", []any{"plc"}},
		{
			"kind:PLC,hmi !vendor:siemens*", "((d.kind = $3 or d.kind = $4) and not lower(d.vendor) like $5)", "",
			[]any{"plc", "hmi", "siemens%"},
		},
		{"model:50%_x*", "(lower(d.model) like $3)", "", []any{`50\%\_x%`}},
		{`os:"Windows 11"`, "(lower(d.os) = $3)", "", []any{"windows 11"}},
		{"zone:OT", "(d.zone_id in (select z.id from zones z where z.site_id = d.site_id and " +
			"(lower(z.name) = $3 or z.kind = $4)))", "", []any{"ot", "ot"}},
		{"ip:10.1.2.3", "(exists (select 1 from identifiers i where i.device_id = d.id and i.kind = 'ip' " +
			"and case when i.kind = 'ip' then i.value::inet end <<= $3::inet))", "", []any{"10.1.2.3"}},
		{"ip:10.1.2.3/16", "(exists (select 1 from identifiers i where i.device_id = d.id and i.kind = 'ip' " +
			"and case when i.kind = 'ip' then i.value::inet end <<= $3::inet))", "", []any{"10.1.0.0/16"}},
		{"ip:10.1.*", "(exists (select 1 from identifiers i where i.device_id = d.id and i.kind = 'ip' " +
			"and i.value like $3))", "", []any{"10.1.%"}},
		{"mac:AA-BB-CC-00-11-22", "(exists (select 1 from identifiers i where i.device_id = d.id and " +
			"i.kind = 'mac' and i.value = $3))", "", []any{"aa:bb:cc:00:11:22"}},
		{"mac:AA:BB*", "(exists (select 1 from identifiers i where i.device_id = d.id and i.kind = 'mac' " +
			"and i.value like $3))", "", []any{"aa:bb%"}},
		{"source:mac_table", "($3 = any(d.sources))", "", []any{"mac_table"}},
		{"provisional:yes", "(d.provisional = $3)", "", []any{true}},
		{"seen:<7d", "(d.last_seen >= $3)", "", []any{now.Add(-7 * 24 * time.Hour)}},
		{"seen:>12h", "(d.last_seen < $3)", "", []any{now.Add(-12 * time.Hour)}},
		{"seen:2w", "(d.last_seen >= $3)", "", []any{now.Add(-14 * 24 * time.Hour)}},
		{
			"proto:Modbus port:502 kind:plc", "(d.kind = $6)", "((c.transport = $3 or c.app_proto = $3) and c.dst_port = $4)",
			nil,
		},
		{"port:1-1024", "", "(c.dst_port between $3 and $4)", []any{int32(1), int32(1024)}},
		{
			"class:third_party external:true", "", "(c.flow_class = $3 and c.dst_external is not null)",
			[]any{"third_party"},
		},
		{"!external:true", "", "(not c.dst_external is not null)", nil},
		{
			"device:3F2504E0-4F89-11D3-9A0C-0305E82C3301 port:22", "", "(c.id in (select x.id from conversations x where x.src_device = $3 union all select x.id from conversations x where x.dst_device = $3) and c.dst_port = $4)",
			[]any{"3f2504e0-4f89-11d3-9a0c-0305e82c3301", int32(22)},
		},
		{"country:us asn:AS15169", "", "(exists (select 1 from external_endpoints e where e.id = c.dst_external " +
			"and upper(e.country) = $3) and exists (select 1 from external_endpoints e where e.id = c.dst_external " +
			"and e.asn = $4))", []any{"US", int64(15169)}},
	}
	for _, tc := range tests {
		q, err := Parse(tc.in)
		if err != nil {
			t.Errorf("Parse(%q): %v", tc.in, err)
			continue
		}
		got, err := Compile(q, ScopeGraph, Options{ArgOffset: 2, Now: now})
		if err != nil {
			t.Errorf("Compile(%q): %v", tc.in, err)
			continue
		}
		if tc.in == "proto:Modbus port:502 kind:plc" {
			// the same placeholder is reused for both sides of proto:
			tc.args = []any{"modbus", int32(502), "plc"}
			tc.flow = "((c.transport = $3 or c.app_proto = $3) and c.dst_port = $4)"
			tc.device = "(d.kind = $5)"
		}
		if got.Device != tc.device || got.Flow != tc.flow {
			t.Errorf("Compile(%q)\n device %s\n   want %s\n   flow %s\n   want %s", tc.in, got.Device, tc.device, got.Flow, tc.flow)
		}
		if tc.args != nil && !reflect.DeepEqual(got.Args, tc.args) {
			t.Errorf("Compile(%q) args %#v, want %#v", tc.in, got.Args, tc.args)
		}
	}
}

// Values must never appear in the SQL text, whatever they contain.
func TestCompileNeverInterpolates(t *testing.T) {
	hostile := `x'); drop table devices; --`
	for key := range keys {
		in := key + `:"` + hostile + `"`
		q, err := Parse(in)
		if err != nil {
			t.Fatalf("Parse(%q): %v", in, err)
		}
		got, err := Compile(q, ScopeGraph, Options{Now: now})
		if err != nil {
			continue // rejected by validation is fine
		}
		if strings.Contains(got.Device+got.Flow, "drop table") {
			t.Errorf("%s: value leaked into SQL: %s %s", key, got.Device, got.Flow)
		}
	}
	q, _ := Parse(`"` + hostile + `" ` + hostile + `*`)
	got, err := Compile(q, ScopeDevices, Options{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got.Device, "drop table") {
		t.Errorf("free text leaked into SQL: %s", got.Device)
	}
}

func TestCompileErrors(t *testing.T) {
	tests := []struct {
		in    string
		scope Scope
		pos   int
		msg   string
	}{
		{"kind:toaster", ScopeDevices, 5, "unknown device kind"},
		{"kind:unspecified", ScopeDevices, 5, "unknown device kind"},
		{"zone:ot source:telepathy", ScopeDevices, 15, "unknown source"},
		{"ip:999.1.1.1", ScopeDevices, 3, "invalid IP"},
		{"ip:10.0.0.0/33", ScopeDevices, 3, "invalid IP"},
		{"mac:xx:yy", ScopeDevices, 4, "invalid MAC"},
		{"provisional:maybe", ScopeDevices, 12, "expected true or false"},
		{"seen:<7y", ScopeDevices, 5, "invalid duration unit"},
		{"seen:<d", ScopeDevices, 5, "invalid duration"},
		{"seen:soon", ScopeDevices, 5, "invalid duration"},
		{"port:70000", ScopeGraph, 5, "invalid port"},
		{"port:90-80", ScopeGraph, 5, "invalid port range"},
		{"class:weird", ScopeGraph, 6, "unknown class"},
		{"country:usa", ScopeGraph, 8, "two-letter"},
		{"asn:google", ScopeGraph, 4, "invalid AS number"},
		{"external:perhaps", ScopeGraph, 9, "expected true or false"},
		{"kind:plc port:502", ScopeDevices, 9, "only valid in graph filters"},
		{"device:plc-01", ScopeGraph, 7, "must be a device id"},
		{"device:3f2504e0-4f89-11d3-9a0c-0305e82c3301*", ScopeDevices, 7, "must be a device id"},
	}
	for _, tc := range tests {
		q, err := Parse(tc.in)
		if err != nil {
			t.Errorf("Parse(%q): %v", tc.in, err)
			continue
		}
		_, err = Compile(q, tc.scope, Options{Now: now})
		var fe *Error
		if !errors.As(err, &fe) {
			t.Errorf("Compile(%q): want *Error, got %v", tc.in, err)
			continue
		}
		if fe.Pos != tc.pos || !strings.Contains(fe.Msg, tc.msg) {
			t.Errorf("Compile(%q): got %q at %d, want %q at %d", tc.in, fe.Msg, fe.Pos, tc.msg, tc.pos)
		}
	}
}

func TestTermClasses(t *testing.T) {
	q, _ := Parse("kind:plc")
	if q.HasFlowTerms() || !q.HasDeviceTerms() {
		t.Error("kind:plc is a device term")
	}
	q, _ = Parse("port:502")
	if !q.HasFlowTerms() || q.HasDeviceTerms() {
		t.Error("port:502 is a flow term")
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{"zone:ot kind:plc", `name:"a b"*`, "!x -y", "a:b:c", `"`, "seen:<7d", "ip:1.2.3.4/8,::1"} {
		f.Add(s)
	}
	f.Fuzz(func(_ *testing.T, s string) {
		q, err := Parse(s)
		if err != nil {
			return
		}
		_, _ = Compile(q, ScopeGraph, Options{Now: now})
	})
}

func TestDeviceKeyInDeviceScope(t *testing.T) {
	q, err := Parse("device:3f2504e0-4f89-11d3-9a0c-0305e82c3301 kind:plc")
	if err != nil {
		t.Fatal(err)
	}
	got, err := Compile(q, ScopeDevices, Options{Now: now})
	if err != nil || got.Device != "(d.id = $1 and d.kind = $2)" || got.Flow != "" {
		t.Fatalf("%+v %v", got, err)
	}
	dev, flow := q.Split()
	if len(dev.Terms) != 1 || len(flow.Terms) != 1 || flow.Terms[0].Key != "device" {
		t.Fatalf("split: %+v %+v", dev, flow)
	}
}

func TestRoundThreeKeys(t *testing.T) {
	q, err := Parse("speaks:Modbus endpoint:3F2504E0-4F89-11D3-9A0C-0305E82C3301")
	if err != nil {
		t.Fatal(err)
	}
	got, err := Compile(q, ScopeGraph, Options{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	wantDev := "((exists (select 1 from conversations x where x.src_device = d.id and x.app_proto = $1)" +
		" or exists (select 1 from conversations x where x.dst_device = d.id and x.app_proto = $1)" +
		" or exists (select 1 from attributes a where a.device_id = d.id and (a.key = 'ot.protocols'" +
		" and $1 = any(string_to_array(a.value, ',')) or a.key like $2))))"
	if got.Device != wantDev || got.Flow != "(c.dst_external = $3::uuid)" ||
		!reflect.DeepEqual(got.Args, []any{"modbus", "modbus.%", "3f2504e0-4f89-11d3-9a0c-0305e82c3301"}) {
		t.Fatalf("got %q / %q / %v", got.Device, got.Flow, got.Args)
	}
	// speaks: is a device key, usable in a device list
	if _, err := Compile(q, ScopeDevices, Options{Now: now}); err == nil {
		t.Fatal("endpoint: must stay a graph key")
	}
	dq, _ := Parse("speaks:s7comm")
	if _, err := Compile(dq, ScopeDevices, Options{Now: now}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"speaks:mod*", "endpoint:plc-01", "endpoint:3f2504e0-4f89-11d3-9a0c-0305e82c3301*"} {
		q, err := Parse(bad)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Compile(q, ScopeGraph, Options{Now: now}); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
}

func TestCheckSummary(t *testing.T) {
	for in, ok := range map[string]bool{
		"zone:ot proto:modbus class:internet": true,
		"!zone:guest endpoint:3f2504e0-4f89-11d3-9a0c-0305e82c3301 device:3f2504e0-4f89-11d3-9a0c-0305e82c3301": true,
		"kind:plc":      false,
		"plc-01":        false,
		"speaks:modbus": false,
		"vendor:x":      false,
	} {
		q, err := Parse(in)
		if err != nil {
			t.Fatal(err)
		}
		err = q.CheckSummary()
		var fe *Error
		if ok != (err == nil) || (err != nil && !errors.As(err, &fe)) {
			t.Errorf("%q: %v", in, err)
		}
	}
}

func TestSpeaksAttributePrefix(t *testing.T) {
	q, _ := Parse("speaks:ethernet-ip,s7comm_plus")
	got, err := Compile(q, ScopeDevices, Options{Now: now})
	if err != nil || !reflect.DeepEqual(got.Args, []any{"ethernet-ip", "enip.%", "s7comm_plus", `s7comm\_plus.%`}) {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"speaks:a%b", "speaks:x.y", "speaks:\"a b\""} {
		q, err := Parse(bad)
		if err != nil {
			continue
		}
		if _, err := Compile(q, ScopeDevices, Options{Now: now}); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

// new: is the first sighting: of the device in a device list, of the
// conversation in graph and conversation filters.
func TestNewKey(t *testing.T) {
	q, err := Parse("new:<7d")
	if err != nil {
		t.Fatal(err)
	}
	got, err := Compile(q, ScopeDevices, Options{Now: now})
	if err != nil || got.Device != "(d.first_seen >= $1)" || got.Flow != "" || got.Args[0] != now.Add(-7*24*time.Hour) {
		t.Fatalf("devices: %+v %v", got, err)
	}
	got, err = Compile(q, ScopeGraph, Options{Now: now})
	if err != nil || got.Flow != "(c.first_seen >= $1)" || got.Device != "" {
		t.Fatalf("graph: %+v %v", got, err)
	}
	q, _ = Parse("new:>30d")
	if got, err = Compile(q, ScopeDevices, Options{Now: now}); err != nil || got.Device != "(d.first_seen < $1)" {
		t.Fatalf("older than: %+v %v", got, err)
	}
	q, _ = Parse("new:soon")
	if _, err := Compile(q, ScopeDevices, Options{Now: now}); err == nil {
		t.Fatal("invalid duration accepted")
	}
}

func TestNoZone(t *testing.T) {
	q, err := Parse("zone:none")
	if err != nil {
		t.Fatal(err)
	}
	if err := q.CheckZones([]string{"office"}); err != nil {
		t.Errorf("zone:none refused: %v", err)
	}
	if !q.HasNoZoneTerms() {
		t.Error("HasNoZoneTerms is false")
	}
	s, err := Compile(q, ScopeDevices, Options{ArgOffset: 2})
	if err != nil {
		t.Fatal(err)
	}
	want := "((d.zone_id is null or d.zone_id in (select z.id from zones z where z.site_id = d.site_id and " +
		"(lower(z.name) = $3 or z.kind = $4))))"
	if s.Device != want {
		t.Errorf("device\n got %s\nwant %s", s.Device, want)
	}
	q, _ = Parse("!zone:NONE")
	if s, err = Compile(q, ScopeDevices, Options{ArgOffset: 2}); err != nil || !strings.HasPrefix(s.Device, "(not (d.zone_id is null or ") {
		t.Errorf("negated: %v %q", err, s.Device)
	}
	for _, in := range []string{"zone:none*", "zone:*none", "zone:office", "kind:none"} {
		q, _ := Parse(in)
		if q.HasNoZoneTerms() {
			t.Errorf("%q: HasNoZoneTerms", in)
		}
		if s, err := Compile(q, ScopeDevices, Options{ArgOffset: 2}); err == nil && strings.Contains(s.Device, "is null") {
			t.Errorf("%q compiles to a no-zone test: %s", in, s.Device)
		}
	}
}
