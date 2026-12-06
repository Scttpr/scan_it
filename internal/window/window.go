// Package window evaluates maintenance windows: the agreed times during
// which active jobs (nmap scans, SNMP walks) may run in a zone that requires
// one (docs/ot-safety.md#maintenance-windows). The server and the collector
// both use it, each against its own clock, so the rule is evaluated twice
// with the same code. The package is pure apart from the embedded time zone
// database, which makes evaluation independent of the host's tzdata.
package window

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	_ "time/tzdata" // explicit IANA zones must resolve on hosts without tzdata
)

// Limits and the clock-skew margin.
const (
	// Margin is subtracted at both ends of a window before an active job may
	// start or must stop: a job never starts in the first Margin of a window
	// and is stopped Margin before it ends. It absorbs clock skew between the
	// server, the collector and the plant's own clocks. Collector and server
	// clocks should be NTP-synchronised; the margin is not a substitute.
	Margin = 2 * time.Minute
	// Horizon is how far ahead the server computes window occurrences for a
	// collector. A collector that cannot reach the server for longer runs
	// out of windows and refuses active jobs (fail closed).
	Horizon = 8 * 24 * time.Hour
	// MaxWeeklyDuration bounds one occurrence of a weekly window.
	MaxWeeklyDuration = 7 * 24 * time.Hour
	// MaxOneOffDuration bounds a one-off window.
	MaxOneOffDuration = 31 * 24 * time.Hour
	// MaxIntervals bounds the occurrences a peer may send.
	MaxIntervals = 1000
)

// Window is one maintenance window, either weekly (Days set) or one-off
// (Start and End set), never both.
type Window struct {
	Label string
	// Weekly: a bit per time.Weekday (bit 0 Sunday), a start time in minutes
	// after local midnight, an elapsed duration, an explicit time zone.
	Days        uint8
	StartMinute int
	Duration    time.Duration
	Location    *time.Location
	// One-off: an absolute interval.
	Start, End time.Time
}

// Interval is a concrete occurrence [Start, End).
type Interval struct {
	Start, End time.Time
	Label      string
	// Location is the time zone of the weekly window it comes from (nil
	// for a one-off), for display.
	Location *time.Location
}

// Weekly reports whether w recurs.
func (w Window) Weekly() bool { return w.Days != 0 }

// DayMask builds the Days bit set.
func DayMask(days ...time.Weekday) uint8 {
	var m uint8
	for _, d := range days {
		m |= 1 << uint(d)
	}
	return m
}

var dayNames = [7]string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

// ParseDays reads day names ("mon", "tue", ...; case-insensitive).
func ParseDays(names []string) (uint8, error) {
	var m uint8
	for _, n := range names {
		i := slices.Index(dayNames[:], strings.ToLower(strings.TrimSpace(n)))
		if i < 0 {
			return 0, fmt.Errorf("unknown day %q (use mon, tue, wed, thu, fri, sat, sun)", n)
		}
		m |= 1 << uint(i)
	}
	return m, nil
}

// DayNames lists the days of a mask, Monday first.
func DayNames(m uint8) []string {
	var out []string
	for _, d := range []int{1, 2, 3, 4, 5, 6, 0} {
		if m&(1<<uint(d)) != 0 {
			out = append(out, dayNames[d])
		}
	}
	return out
}

// ParseClock reads "HH:MM" (24-hour) into minutes after midnight.
func ParseClock(s string) (int, error) {
	if len(s) != 5 || s[2] != ':' {
		return 0, fmt.Errorf("start time %q must be HH:MM", s)
	}
	digit := func(c byte) (int, bool) { return int(c - '0'), c >= '0' && c <= '9' }
	h1, ok1 := digit(s[0])
	h2, ok2 := digit(s[1])
	m1, ok3 := digit(s[3])
	m2, ok4 := digit(s[4])
	h, m := h1*10+h2, m1*10+m2
	if !ok1 || !ok2 || !ok3 || !ok4 || h > 23 || m > 59 {
		return 0, fmt.Errorf("start time %q must be HH:MM between 00:00 and 23:59", s)
	}
	return h*60 + m, nil
}

// FormatClock renders minutes after midnight as "HH:MM".
func FormatClock(m int) string { return fmt.Sprintf("%02d:%02d", m/60, m%60) }

// LoadLocation resolves an explicit IANA time zone name. "Local" and the
// empty name are refused: a window must not depend on a host's settings.
func LoadLocation(name string) (*time.Location, error) {
	if name == "" || name == "Local" || len(name) > 64 {
		return nil, errors.New("an explicit IANA time zone is required (for example Europe/Paris or UTC)")
	}
	l, err := time.LoadLocation(name)
	if err != nil {
		return nil, fmt.Errorf("unknown time zone %q", name)
	}
	return l, nil
}

// Validate checks that w is well formed.
func (w Window) Validate() error {
	oneOff := !w.Start.IsZero() || !w.End.IsZero()
	switch {
	case w.Weekly() && oneOff:
		return errors.New("a window is either weekly or one-off, not both")
	case w.Weekly():
		if w.Days&0x80 != 0 {
			return errors.New("invalid days")
		}
		if w.Location == nil {
			return errors.New("a weekly window needs an explicit time zone")
		}
		if w.StartMinute < 0 || w.StartMinute >= 24*60 {
			return errors.New("start time must be between 00:00 and 23:59")
		}
		if w.Duration < time.Minute || w.Duration > MaxWeeklyDuration {
			return fmt.Errorf("duration must be between 1 minute and %s", MaxWeeklyDuration)
		}
	case oneOff:
		if w.Start.IsZero() || w.End.IsZero() || !w.End.After(w.Start) {
			return errors.New("a one-off window needs a start before its end")
		}
		if w.End.Sub(w.Start) > MaxOneOffDuration {
			return fmt.Errorf("a one-off window may last at most %s", MaxOneOffDuration)
		}
	default:
		return errors.New("a window needs days, a start time and a duration, or a start and an end")
	}
	return nil
}

// Occurrences returns the occurrences of w that overlap [from, to), with
// their true start (which may be before from). A weekly occurrence starts at
// its local wall-clock time, as normalised by time.Date on a DST change, and
// lasts its elapsed duration.
func (w Window) Occurrences(from, to time.Time) []Interval {
	if w.Validate() != nil || !to.After(from) {
		return nil
	}
	if !w.Weekly() {
		if w.Start.Before(to) && w.End.After(from) {
			return []Interval{{Start: w.Start, End: w.End, Label: w.Label}}
		}
		return nil
	}
	var out []Interval
	// Start early enough to catch an occurrence still open at from.
	first := from.Add(-w.Duration).In(w.Location)
	day := time.Date(first.Year(), first.Month(), first.Day()-1, 0, 0, 0, 0, w.Location)
	for !day.After(to) {
		if w.Days&(1<<uint(day.Weekday())) != 0 {
			s := time.Date(day.Year(), day.Month(), day.Day(), w.StartMinute/60, w.StartMinute%60, 0, 0, w.Location)
			e := s.Add(w.Duration)
			if s.Before(to) && e.After(from) {
				out = append(out, Interval{Start: s.UTC(), End: e.UTC(), Label: w.Label, Location: w.Location})
			}
		}
		day = time.Date(day.Year(), day.Month(), day.Day()+1, 0, 0, 0, 0, w.Location)
	}
	return out
}

// Expand returns the occurrences of all windows overlapping [from, to),
// sorted and with overlapping or touching occurrences merged.
func Expand(ws []Window, from, to time.Time) []Interval {
	var all []Interval
	for _, w := range ws {
		all = append(all, w.Occurrences(from, to)...)
	}
	return Merge(all)
}

// Merge sorts intervals and merges the ones that overlap or touch. Invalid
// intervals (end not after start) are dropped.
func Merge(in []Interval) []Interval {
	ivs := make([]Interval, 0, len(in))
	for _, iv := range in {
		if iv.End.After(iv.Start) {
			ivs = append(ivs, iv)
		}
	}
	slices.SortFunc(ivs, func(a, b Interval) int { return a.Start.Compare(b.Start) })
	var out []Interval
	for _, iv := range ivs {
		if n := len(out); n > 0 && !iv.Start.After(out[n-1].End) {
			if iv.End.After(out[n-1].End) {
				out[n-1].End = iv.End
			}
			if out[n-1].Label != iv.Label && iv.Label != "" {
				out[n-1].Label = joinLabel(out[n-1].Label, iv.Label)
			}
			continue
		}
		out = append(out, iv)
	}
	return out
}

func joinLabel(a, b string) string {
	if a == "" {
		return b
	}
	if len(a)+len(b) > 200 {
		return a
	}
	return a + " + " + b
}

// Intersect returns the times covered by both sets. The result is what the
// collector enforces: a window the server sends and a window in the local
// policy file must both be open.
func Intersect(a, b []Interval) []Interval {
	a, b = Merge(a), Merge(b)
	var out []Interval
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		s := maxTime(a[i].Start, b[j].Start)
		e := minTime(a[i].End, b[j].End)
		if e.After(s) {
			out = append(out, Interval{Start: s, End: e, Label: a[i].Label})
		}
		if a[i].End.Before(b[j].End) {
			i++
		} else {
			j++
		}
	}
	return out
}

// OpenAt returns the interval open at now, shrunk by margin at both ends,
// and whether there is one. The returned End is when a running job must stop.
func OpenAt(ivs []Interval, now time.Time, margin time.Duration) (Interval, bool) {
	for _, iv := range Merge(ivs) {
		s, e := iv.Start.Add(margin), iv.End.Add(-margin)
		if !now.Before(s) && now.Before(e) {
			return Interval{Start: s, End: e, Label: iv.Label, Location: iv.Location}, true
		}
	}
	return Interval{}, false
}

// Next returns the next occurrence that starts after now, within Horizon.
func Next(ws []Window, now time.Time) (Interval, bool) {
	for _, iv := range Expand(ws, now, now.Add(Horizon)) {
		if iv.Start.After(now) {
			return iv, true
		}
	}
	return Interval{}, false
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
