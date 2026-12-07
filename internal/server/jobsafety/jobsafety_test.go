package jobsafety

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/window"
)

func pfx(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

func nmapJob(targets ...string) *scanitv1.Job {
	return &scanitv1.Job{Kind: scanitv1.JobKind_JOB_KIND_NMAP_SCAN, Spec: &scanitv1.Job_NmapScan{
		NmapScan: &scanitv1.NmapScanSpec{Targets: targets},
	}}
}

func snmpJob(ref string, targets ...string) *scanitv1.Job {
	return &scanitv1.Job{Kind: scanitv1.JobKind_JOB_KIND_SNMP_WALK, Spec: &scanitv1.Job_SnmpWalk{
		SnmpWalk: &scanitv1.SnmpWalkSpec{Targets: targets, CredentialRef: ref},
	}}
}

var (
	office = Zone{
		ID: "1", Name: "office", CIDRs: pfx("10.10.0.0/16", "2001:db8:10::/64"),
		Allowed: pfx("10.10.0.0/20", "2001:db8:10::/112"), Denied: pfx("10.10.5.0/24"),
	}
	servers = Zone{ID: "2", Name: "servers", CIDRs: pfx("10.20.0.0/24"), Allowed: pfx("10.20.0.0/24")}
	noOptIn = Zone{ID: "3", Name: "lab", CIDRs: pfx("10.30.0.0/24")}
	cellA   = Zone{ID: "4", Name: "cell-a", PassiveOnly: true, CIDRs: pfx("192.168.10.0/24"), Allowed: pfx("192.168.10.0/24")}
	cellB   = Zone{ID: "5", Name: "cell-b", PassiveOnly: true, CIDRs: pfx("192.168.10.0/24")}
	// a non-passive zone whose range contains / reuses a passive one
	plant   = Zone{ID: "6", Name: "plant", CIDRs: pfx("192.168.0.0/16"), Allowed: pfx("192.168.0.0/16")}
	shadow  = Zone{ID: "7", Name: "shadow", CIDRs: pfx("192.168.10.0/24"), Allowed: pfx("192.168.10.0/24")}
	siteAll = []Zone{office, servers, noOptIn, cellA, cellB, plant, shadow}
)

func TestSafetyRule(t *testing.T) {
	tests := []struct {
		name string
		job  *scanitv1.Job
		own  *Zone
		want string // "" = allowed, otherwise a fragment of the refusal
	}{
		{"opted-in subnet", nmapJob("10.10.1.0/24"), &office, ""},
		{"single opted-in address", nmapJob("10.10.1.7"), &office, ""},
		{"part of the opted-in range", nmapJob("10.10.0.0/22"), &office, ""},
		{"opted-in range containing a denied subnet", nmapJob("10.10.0.0/20"), &office, "denied subnet"},
		{"ipv6 opted in", nmapJob("2001:db8:10::/112"), &office, ""},
		{"snmp in opted-in subnet", snmpJob("core-ro", "10.20.0.1", "10.20.0.2"), &servers, ""},

		{"zone is passive only", nmapJob("192.168.10.5"), &cellA, "passive only"},
		{"snmp walk in a passive zone", snmpJob("ro", "192.168.10.5"), &cellA, "passive only"},
		{"passive zone without opt-in", nmapJob("192.168.10.5"), &cellB, "passive only"},
		{"other zone's collector targets a passive range", nmapJob("192.168.10.5"), &office, "passive-only zone"},
		{"containing zone reaches into a passive range", nmapJob("192.168.10.0/24"), &plant, "passive-only zone"},
		{"wide target swallowing a passive range", nmapJob("192.168.0.0/16"), &plant, "passive-only zone"},
		{"one address of a passive range from a containing zone", nmapJob("192.168.10.200"), &plant, "passive-only zone"},
		{"zone reusing a passive range", nmapJob("192.168.10.5"), &shadow, "passive-only zone"},
		{"same-size range elsewhere in the containing zone is fine", nmapJob("192.168.20.0/24"), &plant, ""},
		{"mixed targets: one passive is enough to refuse", nmapJob("192.168.20.1", "192.168.10.1"), &plant, "passive-only zone"},

		{"outside the zone", nmapJob("10.20.0.5"), &office, "outside the subnets"},
		{"another zone's opted-in subnet", nmapJob("10.10.1.1"), &servers, "outside the subnets"},
		{"internet address", nmapJob("8.8.8.8"), &office, "outside the subnets"},
		{"partly outside", nmapJob("10.20.0.0/23"), &servers, "outside the subnets"},
		{"in zone but not opted in", nmapJob("10.10.200.1"), &office, "not inside a subnet opted in"},
		{"wider than the opt-in", nmapJob("10.10.0.0/16"), &office, "denied subnet"},
		{"zone with no opt-in at all", nmapJob("10.30.0.1"), &noOptIn, "not inside a subnet opted in"},
		{"denied subnet", nmapJob("10.10.5.9"), &office, "denied subnet"},
		{"range overlapping a denied subnet", nmapJob("10.10.4.0/23"), &office, "denied subnet"},
		{"ipv6 outside opt-in", nmapJob("2001:db8:10::1:0/112"), &office, "not inside a subnet opted in"},
		{"collector without a zone", nmapJob("10.10.1.1"), nil, "not bound to a zone"},

		{"host inventory is not active", &scanitv1.Job{Kind: scanitv1.JobKind_JOB_KIND_HOST_INVENTORY}, &cellA, ""},
		{"host inventory without a zone", &scanitv1.Job{Kind: scanitv1.JobKind_JOB_KIND_HOST_INVENTORY}, nil, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := Check(tc.job, tc.own, siteAll)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			var se *Error
			if !errors.As(err, &se) || !se.Safety || !strings.Contains(se.Msg, tc.want) {
				t.Fatalf("got %v, want a safety refusal containing %q", err, tc.want)
			}
		})
	}
}

func TestSpecValidation(t *testing.T) {
	bad := map[string]*scanitv1.Job{
		"nil":                nil,
		"no kind":            {},
		"kind without spec":  {Kind: scanitv1.JobKind_JOB_KIND_NMAP_SCAN},
		"mismatched spec":    {Kind: scanitv1.JobKind_JOB_KIND_SNMP_WALK, Spec: nmapJob("10.10.1.1").Spec},
		"inventory w/ spec":  {Kind: scanitv1.JobKind_JOB_KIND_HOST_INVENTORY, Spec: nmapJob("10.10.1.1").Spec},
		"no targets":         nmapJob(),
		"host name":          nmapJob("plc-1.example.com"),
		"nmap range":         nmapJob("10.10.1.1-50"),
		"nmap octet range":   nmapJob("10.10.1-3.*"),
		"option injection":   nmapJob("--script=evil"),
		"option after space": nmapJob("10.10.1.1 -oN /tmp/x"),
		"input file":         nmapJob("-iL/etc/passwd"),
		"leading space":      nmapJob(" 10.10.1.1"),
		"ipv6 zone":          nmapJob("fe80::1%eth0"),
		"mapped ipv4":        nmapJob("::ffff:10.10.1.1"),
		"bad prefix":         nmapJob("10.10.1.0/33"),
		"too wide":           nmapJob("10.0.0.0/8"),
		"too wide v6":        nmapJob("2001:db8:10::/64"),
		"everything":         nmapJob("0.0.0.0/0"),
		"multicast":          nmapJob("224.0.0.1"),
		"loopback":           nmapJob("127.0.0.1"),
		"leading zeros":      nmapJob("010.010.001.001"),
		"empty target":       nmapJob(""),
		"too many":           nmapJob(make([]string, MaxTargets+1)...),
		"snmp no credential": snmpJob("", "10.20.0.1"),
		"snmp secret-like":   snmpJob("public community!", "10.20.0.1"),
		"snmp upper case":    snmpJob("Core", "10.20.0.1"),
		"snmp path":          snmpJob("../../etc/shadow", "10.20.0.1"),
		"snmp too long":      snmpJob(strings.Repeat("a", 65), "10.20.0.1"),
	}
	timing := nmapJob("10.10.1.1")
	timing.GetNmapScan().Timing = 6
	bad["timing"] = timing
	for name, job := range bad {
		err := Check(job, &office, siteAll)
		var se *Error
		if !errors.As(err, &se) || se.Safety {
			t.Errorf("%s: got %v, want a validation error", name, err)
		}
	}
	// A non-canonical CIDR (host bits set) is accepted and masked.
	if got, err := ParseTargets([]string{"10.10.1.7/24"}); err != nil || got[0].String() != "10.10.1.0/24" {
		t.Errorf("host bits: %v %v", got, err)
	}
}

func TestPortsGrammar(t *testing.T) {
	good := []string{"", "22", "0", "65535", "1-1024", "22,80,443", "T:80", "U:53,T:21-25,8080", "U:161-162"}
	for _, p := range good {
		if err := ValidatePorts(p); err != nil {
			t.Errorf("%q refused: %v", p, err)
		}
	}
	bad := []string{
		"-", "22,", ",22", "22,,80", "65536", "100-1", "1-", "-5", "T:", "t:80", "X:80", "22 ", " 22", "22;id", "22 --script x",
		"1-2-3", "http", "-p-", "*", "[80]", "80/tcp", "1e3", "+80", "000080", "22\n80", strings.Repeat("1,", 300) + "1",
	}
	for _, p := range bad {
		if err := ValidatePorts(p); err == nil {
			t.Errorf("%q accepted", p)
		}
	}
}

func TestCredentialRef(t *testing.T) {
	for _, ok := range []string{"a", "core-ro", "snmp_v3_1", strings.Repeat("z", 64)} {
		if err := ValidateCredentialRef(ok); err != nil {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", "A", "a b", "a.b", "a/b", "é", "a\x00", strings.Repeat("z", 65)} {
		if err := ValidateCredentialRef(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestTimingCap(t *testing.T) {
	fast := office
	fast.MaxTiming = 4
	for _, tc := range []struct {
		zone   Zone
		timing uint32
		ok     bool
	}{
		{office, 0, true},
		{office, 3, true},
		{office, 4, false},
		{office, 5, false},
		{fast, 4, true},
		{fast, 5, false},
	} {
		job := nmapJob("10.10.1.1")
		job.GetNmapScan().Timing = tc.timing
		err := Check(job, &tc.zone, siteAll)
		var se *Error
		if tc.ok != (err == nil) || (!tc.ok && (!errors.As(err, &se) || !se.Safety)) {
			t.Errorf("timing %d with zone maximum %d: %v", tc.timing, tc.zone.MaxTiming, err)
		}
	}
}

func TestIntrusiveProbesAreOptIn(t *testing.T) {
	open := office
	open.AllowServiceDetection, open.AllowOSDetection = true, true
	sv, os := nmapJob("10.10.1.1"), nmapJob("10.10.1.1")
	sv.GetNmapScan().ServiceDetection = true
	os.GetNmapScan().OsDetection = true
	for name, tc := range map[string]struct {
		job  *scanitv1.Job
		zone Zone
		want string
	}{
		"-sV refused by default": {sv, office, "service detection"},
		"-O refused by default":  {os, office, "OS detection"},
		"-sV allowed by policy":  {sv, open, ""},
		"-O allowed by policy":   {os, open, ""},
	} {
		err := Check(tc.job, &tc.zone, siteAll)
		var se *Error
		if tc.want == "" && err != nil || tc.want != "" && (!errors.As(err, &se) || !se.Safety || !strings.Contains(se.Msg, tc.want)) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// F-05: an IPv4-mapped CIDR of a passive-only zone must still protect it.
// Zones are normalised when loaded (ident.ParseCIDR); this shows why.
func TestMappedPrefixWouldNotOverlap(t *testing.T) {
	raw := netip.MustParsePrefix("::ffff:192.168.10.0/120")
	if raw.Overlaps(netip.MustParsePrefix("192.168.10.5/32")) {
		t.Skip("netip now treats mapped prefixes as IPv4")
	}
	passive := Zone{ID: "9", Name: "mapped", PassiveOnly: true, CIDRs: pfx("192.168.10.0/24")} // as loaded after normalisation
	err := Check(nmapJob("192.168.10.5"), &plant, []Zone{plant, passive})
	var se *Error
	if !errors.As(err, &se) || !se.Safety {
		t.Fatalf("normalised passive zone must refuse the target: %v", err)
	}
}

func TestWindowRule(t *testing.T) {
	now := time.Date(2026, 12, 8, 1, 30, 0, 0, time.UTC) // Tuesday 02:30 in Paris
	paris, _ := time.LoadLocation("Europe/Paris")
	tue := window.Window{Label: "weekly", Days: window.DayMask(time.Tuesday), StartMinute: 120, Duration: 2 * time.Hour, Location: paris}
	wed := window.Window{Label: "weekly", Days: window.DayMask(time.Wednesday), StartMinute: 120, Duration: 2 * time.Hour, Location: paris}
	tests := []struct {
		name string
		zone *Zone
		at   time.Time
		want string
	}{
		{"not required", &Zone{Name: "office"}, now, ""},
		{"required and open", &Zone{Name: "cell", RequiresWindow: true, Windows: []window.Window{tue}}, now, ""},
		{"required, none defined", &Zone{Name: "cell", RequiresWindow: true}, now, "no maintenance window is defined"},
		{"required, closed", &Zone{Name: "cell", RequiresWindow: true, Windows: []window.Window{wed}}, now, "no maintenance window is open"},
		{
			"required, inside the start margin", &Zone{Name: "cell", RequiresWindow: true, Windows: []window.Window{tue}},
			time.Date(2026, 12, 8, 1, 1, 0, 0, time.UTC), "no maintenance window is open",
		},
		{
			"required, inside the end margin", &Zone{Name: "cell", RequiresWindow: true, Windows: []window.Window{tue}},
			time.Date(2026, 12, 8, 2, 59, 0, 0, time.UTC), "no maintenance window is open",
		},
		{"no zone", nil, now, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckWindow(nil, tc.zone, nil, tc.at)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			var se *Error
			if !errors.As(err, &se) || !se.Safety || !strings.Contains(se.Msg, tc.want) {
				t.Fatalf("got %v, want a safety refusal containing %q", err, tc.want)
			}
		})
	}
	// The refusal names the next window.
	err := CheckWindow(nil, &Zone{Name: "cell", RequiresWindow: true, Windows: []window.Window{wed}}, nil, now)
	if err == nil || !strings.Contains(err.Error(), "next") {
		t.Fatalf("refusal should name the next window: %v", err)
	}
}

// F-55: the window rule of every zone whose ranges overlap a target applies,
// not only the collector's own zone. Here an OT zone that requires a window
// (10.1.0.0/16) is nested inside an IT zone that does not (10.0.0.0/8).
func TestWindowRuleOverlappingZones(t *testing.T) {
	now := time.Date(2026, 12, 8, 1, 30, 0, 0, time.UTC) // Tuesday 02:30 in Paris
	paris, _ := time.LoadLocation("Europe/Paris")
	tue := window.Window{Label: "tue", Days: window.DayMask(time.Tuesday), StartMinute: 120, Duration: 2 * time.Hour, Location: paris}
	wed := window.Window{Label: "wed", Days: window.DayMask(time.Wednesday), StartMinute: 120, Duration: 2 * time.Hour, Location: paris}
	endsSoon := window.Window{Label: "ends soon", Start: now.Add(-time.Hour), End: now.Add(time.Minute)}
	it := Zone{ID: "it", Name: "it", CIDRs: pfx("10.0.0.0/8"), Allowed: pfx("10.0.0.0/8")}
	itWindowed := it
	itWindowed.RequiresWindow, itWindowed.Windows = true, []window.Window{tue}
	ot := func(ws ...window.Window) Zone {
		return Zone{ID: "ot", Name: "ot", CIDRs: pfx("10.1.0.0/16"), Allowed: pfx("10.1.0.0/16"), RequiresWindow: true, Windows: ws}
	}
	tests := []struct {
		name    string
		own     Zone
		ot      Zone
		targets []string
		want    string
	}{
		{"IT target outside the OT range", it, ot(), []string{"10.2.0.1/32"}, ""},
		{"OT target, no OT window defined", it, ot(), []string{"10.1.2.3/32"}, "no maintenance window is defined"},
		{"OT target, OT window closed", it, ot(wed), []string{"10.1.2.3/32"}, "no maintenance window is open"},
		{"OT target, OT window open", it, ot(tue), []string{"10.1.2.3/32"}, ""},
		{"wide target swallowing the OT range", it, ot(wed), []string{"10.0.0.0/15"}, "no maintenance window is open"},
		{"one OT target among IT ones", it, ot(wed), []string{"10.2.0.1/32", "10.1.0.9/32"}, "no maintenance window is open"},
		{"own and OT windows both open", itWindowed, ot(tue), []string{"10.1.2.3/32"}, ""},
		{"own window open, OT window closed", itWindowed, ot(wed), []string{"10.1.2.3/32"}, "no maintenance window is open"},
		{"OT window ends inside the margin", it, ot(endsSoon), []string{"10.1.2.3/32"}, "no maintenance window is open"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			site := []Zone{tc.own, tc.ot}
			err := CheckWindow(pfx(tc.targets...), &site[0], site, now)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			var se *Error
			if !errors.As(err, &se) || !se.Safety || !strings.Contains(se.Msg, tc.want) || !strings.Contains(se.Msg, `"ot"`) {
				t.Fatalf("got %v, want a safety refusal naming zone ot and containing %q", err, tc.want)
			}
		})
	}

	// Both windows open, each with its own margins: the effective window is
	// their intersection.
	a := window.Window{Label: "a", Start: now.Add(-time.Hour), End: now.Add(5 * time.Minute)}
	b := window.Window{Label: "b", Start: now.Add(-time.Minute), End: now.Add(time.Hour)}
	own := it
	own.RequiresWindow, own.Windows = true, []window.Window{a}
	site := []Zone{own, ot(b)}
	target := pfx("10.1.2.3/32")
	for at, ok := range map[time.Duration]bool{0: false, 2 * time.Minute: true, 4 * time.Minute: false} {
		if err := CheckWindow(target, &site[0], site, now.Add(at)); (err == nil) != ok {
			t.Fatalf("at now+%s: %v, want allowed=%v", at, err, ok)
		}
	}

	// The collector receives the windowed zones its allowed ranges reach.
	elsewhere := Zone{ID: "far", Name: "far", CIDRs: pfx("172.16.0.0/16"), RequiresWindow: true}
	notRequired := Zone{ID: "lab", Name: "lab", CIDRs: pfx("10.3.0.0/16")}
	site = []Zone{it, ot(), elsewhere, notRequired}
	got := WindowedZones(&site[0], site)
	if len(got) != 1 || got[0].ID != "ot" {
		t.Fatalf("windowed zones %v", got)
	}
	if got := WindowedZones(nil, site); got != nil {
		t.Fatalf("no zone: %v", got)
	}
}

// F-55: denied subnets of every zone apply, whichever zone the collector is
// bound to.
func TestDeniedSubnetsOfOverlappingZones(t *testing.T) {
	it := Zone{ID: "it", Name: "it", CIDRs: pfx("10.0.0.0/8"), Allowed: pfx("10.0.0.0/8")}
	ot := Zone{ID: "ot", Name: "ot", CIDRs: pfx("10.1.0.0/16"), Allowed: pfx("10.1.0.0/16"), Denied: pfx("10.1.5.0/24")}
	site := []Zone{it, ot}
	err := Check(nmapJob("10.1.5.7"), &site[0], site)
	var se *Error
	if !errors.As(err, &se) || !se.Safety || !strings.Contains(se.Msg, `denied subnet 10.1.5.0/24 of zone "ot"`) {
		t.Fatalf("got %v, want the OT zone's denied subnet to refuse", err)
	}
	if err := Check(nmapJob("10.1.6.7"), &site[0], site); err != nil {
		t.Fatalf("outside the denied subnet: %v", err)
	}
}

// F-62: an active target inside another zone's ranges must also be inside
// that zone's own opt-in; the collector's zone cannot opt in for it.
func TestOverlappingZoneOptIn(t *testing.T) {
	it := Zone{ID: "it", Name: "it", CIDRs: pfx("10.0.0.0/8"), Allowed: pfx("10.0.0.0/8")}
	otNone := Zone{ID: "ot", Name: "ot", CIDRs: pfx("10.1.0.0/16")}
	otPart := Zone{ID: "ot", Name: "ot", CIDRs: pfx("10.1.0.0/16"), Allowed: pfx("10.1.2.0/24")}
	tests := []struct {
		name   string
		ot     Zone
		target string
		want   string
	}{
		{"outside the OT range", otNone, "10.2.0.1", ""},
		{"inside an OT range with no opt-in", otNone, "10.1.2.3", `not opted in to active scanning by zone "ot"`},
		{"target equal to an OT range with no opt-in", otNone, "10.1.0.0/16", `zone "ot"`},
		{"wide target swallowing a small OT range", Zone{ID: "ot", Name: "ot", CIDRs: pfx("10.3.4.0/28")}, "10.3.0.0/16", `reaches 10.3.4.0/28`},
		{"inside the OT opt-in", otPart, "10.1.2.3", ""},
		{"inside the OT range, outside its opt-in", otPart, "10.1.3.3", `zone "ot"`},
		{"OT range partly opted in, target covers all of it", otPart, "10.1.0.0/16", `zone "ot"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			site := []Zone{it, tc.ot}
			err := Check(nmapJob(tc.target), &site[0], site)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			var se *Error
			if !errors.As(err, &se) || !se.Safety || !strings.Contains(se.Msg, tc.want) {
				t.Fatalf("got %v, want a safety refusal containing %q", err, tc.want)
			}
		})
	}

	// The collector receives the overlapping zones with their opt-in.
	far := Zone{ID: "far", Name: "far", CIDRs: pfx("172.16.0.0/16")}
	passive := Zone{ID: "p", Name: "p", PassiveOnly: true, CIDRs: pfx("10.9.0.0/16")}
	site := []Zone{it, otPart, far, passive}
	got := OverlappingZones(&site[0], site)
	if len(got) != 1 || got[0].ID != "ot" {
		t.Fatalf("overlapping zones %v", got)
	}
	if got := OverlappingZones(nil, site); got != nil {
		t.Fatalf("no zone: %v", got)
	}
}
