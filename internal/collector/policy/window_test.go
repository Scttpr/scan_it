package policy

import (
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

// Fixed clock: Tuesday 2026-12-08 01:30 UTC (02:30 in Paris).
var tuesday = time.Date(2026, 12, 8, 1, 30, 0, 0, time.UTC)

func withClock(t *testing.T, at time.Time) {
	t.Helper()
	prev := now
	now = func() time.Time { return at }
	t.Cleanup(func() { now = prev })
}

func openServer(start, end time.Time) *scanitv1.Policy {
	return &scanitv1.Policy{
		AllowedCidrs:         []string{"10.0.0.0/8"},
		ActiveRequiresWindow: true,
		ActiveWindows:        []*scanitv1.ActiveWindow{{Start: timestamppb.New(start), End: timestamppb.New(end), Label: "weekly"}},
	}
}

var openLocal = &Local{AllowedCIDRs: []string{"10.0.0.0/8"}}

func TestWindowServerLayer(t *testing.T) {
	withClock(t, tuesday)
	h := time.Hour
	cases := []struct {
		name   string
		server *scanitv1.Policy
		want   string // "" = allowed
	}{
		{"open window", openServer(tuesday.Add(-h), tuesday.Add(h)), ""},
		{"window not yet open", openServer(tuesday.Add(h), tuesday.Add(2*h)), "maintenance window"},
		{"window closed", openServer(tuesday.Add(-2*h), tuesday.Add(-h)), "maintenance window"},
		{"inside the start margin", openServer(tuesday.Add(-time.Minute), tuesday.Add(h)), "maintenance window"},
		{"inside the end margin", openServer(tuesday.Add(-h), tuesday.Add(time.Minute)), "maintenance window"},
		{"required with no window at all", &scanitv1.Policy{AllowedCidrs: []string{"10.0.0.0/8"}, ActiveRequiresWindow: true}, "maintenance window"},
		{"windows sent but not required", &scanitv1.Policy{
			AllowedCidrs:  []string{"10.0.0.0/8"},
			ActiveWindows: openServer(tuesday.Add(h), tuesday.Add(2*h)).ActiveWindows,
		}, ""},
		{"malformed occurrence narrows", &scanitv1.Policy{
			AllowedCidrs: []string{"10.0.0.0/8"}, ActiveRequiresWindow: true,
			ActiveWindows: []*scanitv1.ActiveWindow{{Start: timestamppb.New(tuesday.Add(h)), End: timestamppb.New(tuesday.Add(-h))}},
		}, "maintenance window"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := Combine(tc.server, openLocal)
			for _, job := range []*scanitv1.Job{nmapJob("10.1.1.1"), snmpJob("ro", "10.1.1.1")} {
				d := e.CheckJob(job)
				if tc.want == "" && !d.Allowed {
					t.Fatalf("refused: %s", d.Reason)
				}
				if tc.want != "" && (d.Allowed || !strings.Contains(d.Reason, tc.want)) {
					t.Fatalf("got allowed=%v %q, want a refusal with %q", d.Allowed, d.Reason, tc.want)
				}
			}
		})
	}
}

func TestWindowEndIsTheDeadline(t *testing.T) {
	withClock(t, tuesday)
	end := tuesday.Add(30 * time.Minute)
	e := Combine(openServer(tuesday.Add(-time.Hour), end), openLocal)
	d := e.CheckJob(nmapJob("10.1.1.1"))
	if !d.Allowed || !d.WindowEnd.Equal(end.Add(-WindowMargin())) {
		t.Fatalf("decision %+v, want a deadline at the window end minus the margin", d)
	}
	// Without a requirement there is no deadline.
	d = Combine(&scanitv1.Policy{AllowedCidrs: []string{"10.0.0.0/8"}}, openLocal).CheckJob(nmapJob("10.1.1.1"))
	if !d.Allowed || !d.WindowEnd.IsZero() {
		t.Fatalf("decision %+v", d)
	}
}

// F-55: a zone that requires a window, nested in this collector's zone,
// arrives as a windowed range; an active job touching it needs that window
// open too, and stops at the end of the intersection.
func TestWindowedRangeOfAnOverlappingZone(t *testing.T) {
	withClock(t, tuesday)
	h := time.Hour
	aw := func(start, end time.Time) []*scanitv1.ActiveWindow {
		return []*scanitv1.ActiveWindow{{Start: timestamppb.New(start), End: timestamppb.New(end)}}
	}
	server := func(own []*scanitv1.ActiveWindow, ot []*scanitv1.ActiveWindow, cidr string) *scanitv1.Policy {
		return &scanitv1.Policy{
			AllowedCidrs: []string{"10.0.0.0/8"}, ActiveRequiresWindow: own != nil, ActiveWindows: own,
			WindowedRanges: []*scanitv1.WindowedRange{{ZoneName: "press", Cidrs: []string{cidr}, ActiveWindows: ot}},
		}
	}
	cases := []struct {
		name   string
		server *scanitv1.Policy
		target string
		want   string
		end    time.Time
	}{
		{"target outside the windowed range", server(nil, nil, "10.1.0.0/16"), "10.2.0.1", "", time.Time{}},
		{"no occurrence", server(nil, nil, "10.1.0.0/16"), "10.1.2.3", `zone "press"`, time.Time{}},
		{"closed", server(nil, aw(tuesday.Add(h), tuesday.Add(2*h)), "10.1.0.0/16"), "10.1.2.3", `zone "press"`, time.Time{}},
		{"wide target covering the range", server(nil, aw(tuesday.Add(h), tuesday.Add(2*h)), "10.1.0.0/16"), "10.0.0.0/15", `zone "press"`, time.Time{}},
		{"open", server(nil, aw(tuesday.Add(-h), tuesday.Add(h)), "10.1.0.0/16"), "10.1.2.3", "", tuesday.Add(h - WindowMargin())},
		{
			"own and range open: the earlier end wins", server(aw(tuesday.Add(-h), tuesday.Add(30*time.Minute)), aw(tuesday.Add(-h), tuesday.Add(h)), "10.1.0.0/16"),
			"10.1.2.3", "", tuesday.Add(30*time.Minute - WindowMargin()),
		},
		{"own open, range closed", server(aw(tuesday.Add(-h), tuesday.Add(h)), nil, "10.1.0.0/16"), "10.1.2.3", `zone "press"`, time.Time{}},
		{"unreadable range refuses everything", server(nil, aw(tuesday.Add(-h), tuesday.Add(h)), "10.1.0.0/99"), "10.2.0.1", "cannot be enforced", time.Time{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := Combine(tc.server, openLocal).CheckJob(nmapJob(tc.target))
			if tc.want == "" {
				if !d.Allowed {
					t.Fatalf("refused: %s", d.Reason)
				}
				if !d.WindowEnd.Equal(tc.end) {
					t.Fatalf("deadline %v, want %v", d.WindowEnd, tc.end)
				}
				return
			}
			if d.Allowed || !strings.Contains(d.Reason, tc.want) {
				t.Fatalf("got allowed=%v %q, want a refusal with %q", d.Allowed, d.Reason, tc.want)
			}
		})
	}
}

// A collector whose clock is further from the server's than the window
// margin refuses active jobs a window applies to; others still run.
func TestClockSkewRefusesWindowedJobs(t *testing.T) {
	withClock(t, tuesday)
	e := Combine(openServer(tuesday.Add(-time.Hour), tuesday.Add(time.Hour)), openLocal)
	e.ClockSkew = WindowMargin() + time.Second
	if d := e.CheckJob(nmapJob("10.1.1.1")); d.Allowed || !strings.Contains(d.Reason, "clock") {
		t.Fatalf("skewed clock: %+v", d)
	}
	e.ClockSkew = -WindowMargin() - time.Second
	if d := e.CheckJob(nmapJob("10.1.1.1")); d.Allowed {
		t.Fatal("negative skew accepted")
	}
	e.ClockSkew = WindowMargin() / 2
	if d := e.CheckJob(nmapJob("10.1.1.1")); !d.Allowed {
		t.Fatalf("small skew refused: %s", d.Reason)
	}
	free := Combine(&scanitv1.Policy{AllowedCidrs: []string{"10.0.0.0/8"}}, openLocal)
	free.ClockSkew = time.Hour
	if d := free.CheckJob(nmapJob("10.1.1.1")); !d.Allowed {
		t.Fatalf("no window applies, skew is irrelevant: %s", d.Reason)
	}
}

func TestPassiveJobsIgnoreWindows(t *testing.T) {
	withClock(t, tuesday)
	e := Combine(&scanitv1.Policy{ActiveRequiresWindow: true}, &Local{ActiveWindows: []LocalWindow{}})
	d := e.CheckJob(&scanitv1.Job{Id: "j", Kind: scanitv1.JobKind_JOB_KIND_HOST_INVENTORY})
	if !d.Allowed {
		t.Fatalf("host inventory refused: %s", d.Reason)
	}
}

func localWeekly(days []string, start string, minutes uint32) LocalWindow {
	return LocalWindow{Label: "plant", Days: days, StartTime: start, DurationMinutes: minutes, TimeZone: "Europe/Paris"}
}

func TestWindowLocalLayerOnlyTightens(t *testing.T) {
	withClock(t, tuesday) // 02:30 in Paris
	h := time.Hour
	noReq := &scanitv1.Policy{AllowedCidrs: []string{"10.0.0.0/8"}}
	open := openServer(tuesday.Add(-h), tuesday.Add(h))
	cases := []struct {
		name   string
		server *scanitv1.Policy
		local  []LocalWindow
		want   string
		end    time.Time
	}{
		{"local window open, server requires none", noReq, []LocalWindow{localWeekly([]string{"tue"}, "02:00", 120)}, "", tuesday.Add(90*time.Minute - WindowMargin())},
		{"local window closed, server requires none", noReq, []LocalWindow{localWeekly([]string{"wed"}, "02:00", 120)}, "local policy file", time.Time{}},
		{"empty local list allows nothing", noReq, []LocalWindow{}, "local policy file", time.Time{}},
		{"absent local list adds nothing", noReq, nil, "", time.Time{}},
		{"both open: the earlier end wins", open, []LocalWindow{localWeekly([]string{"tue"}, "02:00", 45)}, "", tuesday.Add(15*time.Minute - WindowMargin())},
		{"server open, local closed", open, []LocalWindow{localWeekly([]string{"mon"}, "02:00", 120)}, "local policy file", time.Time{}},
		{"local open, server closed", openServer(tuesday.Add(h), tuesday.Add(2*h)), []LocalWindow{localWeekly([]string{"tue"}, "02:00", 120)}, "server", time.Time{}},
		{"one-off local window", noReq, []LocalWindow{{Label: "shutdown", StartsAt: "2026-12-08T00:00:00Z", EndsAt: "2026-12-08T03:00:00Z"}}, "", time.Date(2026, 12, 8, 3, 0, 0, 0, time.UTC).Add(-WindowMargin())},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := Combine(tc.server, &Local{AllowedCIDRs: []string{"10.0.0.0/8"}, ActiveWindows: tc.local})
			d := e.CheckJob(nmapJob("10.1.1.1"))
			if tc.want == "" {
				if !d.Allowed {
					t.Fatalf("refused: %s", d.Reason)
				}
				if !d.WindowEnd.Equal(tc.end) {
					t.Fatalf("deadline %v, want %v", d.WindowEnd, tc.end)
				}
				return
			}
			if d.Allowed || !strings.Contains(d.Reason, tc.want) {
				t.Fatalf("got allowed=%v %q, want a refusal with %q", d.Allowed, d.Reason, tc.want)
			}
		})
	}
}

func TestParseLocalWindows(t *testing.T) {
	good := `{"allowed_cidrs":["10.0.0.0/8"],"active_windows":[
		{"label":"weekly","days":["tue","thu"],"start_time":"02:00","duration_minutes":120,"time_zone":"Europe/Paris"},
		{"label":"shutdown","starts_at":"2026-12-24T06:00:00+01:00","ends_at":"2026-12-24T18:00:00+01:00"}]}`
	l, err := ParseLocal([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if len(l.ActiveWindows) != 2 {
		t.Fatalf("windows %v", l.ActiveWindows)
	}
	bad := map[string]string{
		"unknown day":        `{"active_windows":[{"label":"x","days":["tues"],"start_time":"02:00","duration_minutes":60,"time_zone":"UTC"}]}`,
		"no time zone":       `{"active_windows":[{"label":"x","days":["tue"],"start_time":"02:00","duration_minutes":60}]}`,
		"Local time zone":    `{"active_windows":[{"label":"x","days":["tue"],"start_time":"02:00","duration_minutes":60,"time_zone":"Local"}]}`,
		"bad clock":          `{"active_windows":[{"label":"x","days":["tue"],"start_time":"2am","duration_minutes":60,"time_zone":"UTC"}]}`,
		"zero duration":      `{"active_windows":[{"label":"x","days":["tue"],"start_time":"02:00","time_zone":"UTC"}]}`,
		"reversed one-off":   `{"active_windows":[{"label":"x","starts_at":"2026-12-24T18:00:00Z","ends_at":"2026-12-24T06:00:00Z"}]}`,
		"weekly and one-off": `{"active_windows":[{"label":"x","days":["tue"],"start_time":"02:00","duration_minutes":60,"time_zone":"UTC","starts_at":"2026-12-24T06:00:00Z","ends_at":"2026-12-24T18:00:00Z"}]}`,
		"unknown field":      `{"active_windows":[{"label":"x","day":["tue"]}]}`,
		"bad timestamp":      `{"active_windows":[{"label":"x","starts_at":"tomorrow","ends_at":"2026-12-24T18:00:00Z"}]}`,
	}
	for name, raw := range bad {
		if _, err := ParseLocal([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestOfflineHonoursLocalWindows(t *testing.T) {
	withClock(t, tuesday)
	l := &Local{AllowedCIDRs: []string{"10.0.0.0/8"}, ActiveWindows: []LocalWindow{localWeekly([]string{"wed"}, "02:00", 60)}}
	if d := Offline(l).CheckJob(nmapJob("10.1.1.1")); d.Allowed {
		t.Fatal("offline work ignored the local window")
	}
}
