package window

import (
	"strings"
	"testing"
	"time"
)

func mustLoc(t *testing.T, name string) *time.Location {
	t.Helper()
	l, err := time.LoadLocation(name)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func at(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// Tuesday and Thursday 02:00-04:00 in Paris.
func tueThu(t *testing.T) Window {
	return Window{
		Label: "weekly", Days: DayMask(time.Tuesday, time.Thursday), StartMinute: 120,
		Duration: 2 * time.Hour, Location: mustLoc(t, "Europe/Paris"),
	}
}

func TestWeeklyOccurrences(t *testing.T) {
	w := tueThu(t)
	// 2026-12-08 is a Tuesday; Paris is UTC+1 in December.
	from, to := at(t, "2026-12-07T00:00:00Z"), at(t, "2026-12-14T00:00:00Z")
	got := w.Occurrences(from, to)
	if len(got) != 2 {
		t.Fatalf("got %d occurrences, want 2: %v", len(got), got)
	}
	if !got[0].Start.Equal(at(t, "2026-12-08T01:00:00Z")) || !got[0].End.Equal(at(t, "2026-12-08T03:00:00Z")) {
		t.Fatalf("first occurrence %v", got[0])
	}
	if !got[1].Start.Equal(at(t, "2026-12-10T01:00:00Z")) {
		t.Fatalf("second occurrence %v", got[1])
	}
}

func TestWeeklyOccurrenceAlreadyOpenAtFrom(t *testing.T) {
	w := tueThu(t)
	got := w.Occurrences(at(t, "2026-12-08T02:00:00Z"), at(t, "2026-12-08T02:30:00Z"))
	if len(got) != 1 || !got[0].Start.Equal(at(t, "2026-12-08T01:00:00Z")) {
		t.Fatalf("an occurrence open at from must be returned with its true start: %v", got)
	}
}

func TestWeeklyAcrossMidnight(t *testing.T) {
	w := Window{Days: DayMask(time.Saturday), StartMinute: 22 * 60, Duration: 6 * time.Hour, Location: time.UTC}
	// Sunday 01:00 is inside Saturday's window.
	ivs := Expand([]Window{w}, at(t, "2026-12-13T01:00:00Z"), at(t, "2026-12-13T01:00:01Z"))
	if _, ok := OpenAt(ivs, at(t, "2026-12-13T01:00:00Z"), 0); !ok {
		t.Fatalf("Sunday 01:00 should be inside Saturday 22:00+6h: %v", ivs)
	}
}

func TestWeeklyDST(t *testing.T) {
	// Spring forward in Paris: 2027-03-28 02:00 local does not exist. The
	// window starts at the normalised time and lasts its elapsed duration.
	w := Window{Days: DayMask(time.Sunday), StartMinute: 150, Duration: time.Hour, Location: mustLoc(t, "Europe/Paris")}
	got := w.Occurrences(at(t, "2027-03-27T00:00:00Z"), at(t, "2027-03-29T00:00:00Z"))
	if len(got) != 1 || got[0].End.Sub(got[0].Start) != time.Hour {
		t.Fatalf("DST occurrence %v", got)
	}
	// Autumn: 2026-10-25, Paris goes from UTC+2 to UTC+1; 05:00 local is 04:00Z.
	w2 := Window{Days: DayMask(time.Sunday), StartMinute: 300, Duration: time.Hour, Location: mustLoc(t, "Europe/Paris")}
	got = w2.Occurrences(at(t, "2026-10-25T00:00:00Z"), at(t, "2026-10-26T00:00:00Z"))
	if len(got) != 1 || !got[0].Start.Equal(at(t, "2026-10-25T04:00:00Z")) {
		t.Fatalf("autumn occurrence %v", got)
	}
}

func TestOneOff(t *testing.T) {
	w := Window{Start: at(t, "2026-12-24T06:00:00Z"), End: at(t, "2026-12-24T18:00:00Z")}
	if got := w.Occurrences(at(t, "2026-12-01T00:00:00Z"), at(t, "2026-12-02T00:00:00Z")); len(got) != 0 {
		t.Fatalf("out of range: %v", got)
	}
	if got := w.Occurrences(at(t, "2026-12-24T12:00:00Z"), at(t, "2026-12-25T00:00:00Z")); len(got) != 1 {
		t.Fatalf("in range: %v", got)
	}
}

func TestOpenAtMargin(t *testing.T) {
	ivs := []Interval{{Start: at(t, "2026-12-08T01:00:00Z"), End: at(t, "2026-12-08T03:00:00Z")}}
	m := 2 * time.Minute
	cases := map[string]bool{
		"2026-12-08T00:59:00Z": false,
		"2026-12-08T01:00:00Z": false, // inside the start margin
		"2026-12-08T01:02:00Z": true,
		"2026-12-08T02:57:59Z": true,
		"2026-12-08T02:58:00Z": false, // inside the end margin
		"2026-12-08T03:00:00Z": false,
	}
	for s, want := range cases {
		iv, ok := OpenAt(ivs, at(t, s), m)
		if ok != want {
			t.Errorf("%s: open=%v, want %v", s, ok, want)
		}
		if ok && !iv.End.Equal(at(t, "2026-12-08T02:58:00Z")) {
			t.Errorf("%s: effective end %v, want the window end minus the margin", s, iv.End)
		}
	}
}

func TestExpandMergesAdjacent(t *testing.T) {
	a := Window{Start: at(t, "2026-12-08T01:00:00Z"), End: at(t, "2026-12-08T02:00:00Z")}
	b := Window{Start: at(t, "2026-12-08T02:00:00Z"), End: at(t, "2026-12-08T03:00:00Z")}
	got := Expand([]Window{b, a}, at(t, "2026-12-08T00:00:00Z"), at(t, "2026-12-09T00:00:00Z"))
	if len(got) != 1 || !got[0].End.Equal(at(t, "2026-12-08T03:00:00Z")) {
		t.Fatalf("adjacent windows should merge: %v", got)
	}
}

func TestIntersect(t *testing.T) {
	a := []Interval{
		{Start: at(t, "2026-12-08T01:00:00Z"), End: at(t, "2026-12-08T03:00:00Z")},
		{Start: at(t, "2026-12-09T01:00:00Z"), End: at(t, "2026-12-09T03:00:00Z")},
	}
	b := []Interval{{Start: at(t, "2026-12-08T02:00:00Z"), End: at(t, "2026-12-09T02:00:00Z")}}
	got := Intersect(a, b)
	if len(got) != 2 ||
		!got[0].Start.Equal(at(t, "2026-12-08T02:00:00Z")) || !got[0].End.Equal(at(t, "2026-12-08T03:00:00Z")) ||
		!got[1].Start.Equal(at(t, "2026-12-09T01:00:00Z")) || !got[1].End.Equal(at(t, "2026-12-09T02:00:00Z")) {
		t.Fatalf("intersection %v", got)
	}
	if got := Intersect(a, nil); len(got) != 0 {
		t.Fatalf("intersection with nothing must be nothing: %v", got)
	}
}

func TestNext(t *testing.T) {
	w := tueThu(t)
	now := at(t, "2026-12-08T05:00:00Z") // Tuesday after the window
	iv, ok := Next([]Window{w}, now)
	if !ok || !iv.Start.Equal(at(t, "2026-12-10T01:00:00Z")) || iv.Location.String() != "Europe/Paris" {
		t.Fatalf("next %v %v", iv, ok)
	}
	if _, ok := Next(nil, now); ok {
		t.Fatal("no window, no next")
	}
}

func TestValidate(t *testing.T) {
	good := []Window{tueThu(t), {Start: at(t, "2026-12-24T06:00:00Z"), End: at(t, "2026-12-24T18:00:00Z")}}
	for _, w := range good {
		if err := w.Validate(); err != nil {
			t.Errorf("%+v: %v", w, err)
		}
	}
	bad := map[string]Window{
		"nothing":            {},
		"weekly without tz":  {Days: 1, StartMinute: 0, Duration: time.Hour},
		"weekly zero length": {Days: 1, Duration: 0, Location: time.UTC},
		"weekly too long":    {Days: 1, Duration: 8 * 24 * time.Hour, Location: time.UTC},
		"start minute":       {Days: 1, StartMinute: 1440, Duration: time.Hour, Location: time.UTC},
		"reversed one-off":   {Start: at(t, "2026-12-24T18:00:00Z"), End: at(t, "2026-12-24T06:00:00Z")},
		"one-off too long":   {Start: at(t, "2026-01-01T00:00:00Z"), End: at(t, "2026-03-01T00:00:00Z")},
		"both":               {Days: 1, Duration: time.Hour, Location: time.UTC, Start: at(t, "2026-12-24T06:00:00Z"), End: at(t, "2026-12-24T18:00:00Z")},
		"bad days":           {Days: 0x80, Duration: time.Hour, Location: time.UTC},
	}
	for name, w := range bad {
		if err := w.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseHelpers(t *testing.T) {
	m, err := ParseDays([]string{"tue", "Thu"})
	if err != nil || m != DayMask(time.Tuesday, time.Thursday) {
		t.Fatalf("days %v %v", m, err)
	}
	if _, err := ParseDays([]string{"tues"}); err == nil {
		t.Fatal("unknown day accepted")
	}
	if got := strings.Join(DayNames(m), ","); got != "tue,thu" {
		t.Fatalf("names %q", got)
	}
	if mm, err := ParseClock("02:30"); err != nil || mm != 150 {
		t.Fatalf("clock %v %v", mm, err)
	}
	for _, s := range []string{"2:30", "24:00", "02:60", "0230", ""} {
		if _, err := ParseClock(s); err == nil {
			t.Errorf("clock %q accepted", s)
		}
	}
	if _, err := LoadLocation(""); err == nil {
		t.Fatal("empty time zone accepted")
	}
	if _, err := LoadLocation("Local"); err == nil {
		t.Fatal("Local accepted: the zone must be explicit")
	}
	if _, err := LoadLocation("Europe/Paris"); err != nil {
		t.Fatal(err)
	}
}
