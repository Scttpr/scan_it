package policy

import (
	"errors"
	"fmt"
	"time"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/window"
)

// now is the clock of the window check; tests replace it.
var now = time.Now

const maxLocalWindows = 256

// LocalWindow is one entry of the local policy file's active_windows: weekly
// (days, start_time, duration_minutes, time_zone) or one-off (starts_at,
// ends_at, RFC 3339).
type LocalWindow struct {
	Label           string   `json:"label"`
	Days            []string `json:"days"`
	StartTime       string   `json:"start_time"`
	DurationMinutes uint32   `json:"duration_minutes"`
	TimeZone        string   `json:"time_zone"`
	StartsAt        string   `json:"starts_at"`
	EndsAt          string   `json:"ends_at"`
}

func (lw LocalWindow) parse() (window.Window, error) {
	w := window.Window{Label: lw.Label}
	weekly := len(lw.Days) > 0 || lw.StartTime != "" || lw.DurationMinutes != 0 || lw.TimeZone != ""
	oneOff := lw.StartsAt != "" || lw.EndsAt != ""
	if weekly && oneOff {
		return w, errors.New("a window is either weekly (days, start_time, duration_minutes, time_zone) or one-off (starts_at, ends_at), not both")
	}
	if weekly {
		days, err := window.ParseDays(lw.Days)
		if err != nil {
			return w, err
		}
		if days == 0 {
			return w, errors.New("a weekly window needs days")
		}
		start, err := window.ParseClock(lw.StartTime)
		if err != nil {
			return w, err
		}
		loc, err := window.LoadLocation(lw.TimeZone)
		if err != nil {
			return w, err
		}
		w.Days, w.StartMinute, w.Location = days, start, loc
		w.Duration = time.Duration(lw.DurationMinutes) * time.Minute
	} else {
		var err error
		if w.Start, err = time.Parse(time.RFC3339, lw.StartsAt); err != nil {
			return w, fmt.Errorf("starts_at %q is not an RFC 3339 time", lw.StartsAt)
		}
		if w.End, err = time.Parse(time.RFC3339, lw.EndsAt); err != nil {
			return w, fmt.Errorf("ends_at %q is not an RFC 3339 time", lw.EndsAt)
		}
	}
	return w, w.Validate()
}

func parseLocalWindows(in []LocalWindow) ([]window.Window, error) {
	if len(in) > maxLocalWindows {
		return nil, fmt.Errorf("too many active_windows (%d, at most %d)", len(in), maxLocalWindows)
	}
	out := make([]window.Window, 0, len(in))
	for i, lw := range in {
		w, err := lw.parse()
		if err != nil {
			return nil, fmt.Errorf("active_windows[%d]: %w", i, err)
		}
		out = append(out, w)
	}
	return out, nil
}

// WindowMargin is the clock-skew margin applied at both ends of a window.
func WindowMargin() time.Duration { return window.Margin }

// windowsFromServer reads the occurrences the server sent. A malformed one
// is skipped, which only narrows the policy.
func windowsFromServer(p *scanitv1.Policy) []window.Interval {
	var out []window.Interval
	for i, aw := range p.GetActiveWindows() {
		if i >= window.MaxIntervals {
			break
		}
		if aw.GetStart().CheckValid() != nil || aw.GetEnd().CheckValid() != nil {
			continue
		}
		out = append(out, window.Interval{Start: aw.GetStart().AsTime(), End: aw.GetEnd().AsTime(), Label: aw.GetLabel()})
	}
	return window.Merge(out)
}

// RequiresWindow reports whether active jobs need an open maintenance
// window: the server requires one for the zone, or the local policy file
// lists active_windows.
func (e *Effective) RequiresWindow() bool { return e.serverWindowed || e.localWindowed }

// WindowsString describes the window layers for `status` and `policy check`.
func (e *Effective) WindowsString() string {
	switch {
	case e.serverWindowed && e.localWindowed:
		return fmt.Sprintf("required by the server (%d occurrences) and the local policy file (%d windows)", len(e.serverWindows), len(e.localWindows))
	case e.serverWindowed:
		return fmt.Sprintf("required by the server (%d occurrences in the next 8 days)", len(e.serverWindows))
	case e.localWindowed:
		return fmt.Sprintf("required by the local policy file (%d windows)", len(e.localWindows))
	}
	return "not required"
}

// checkWindow returns the time a job starting at t must stop (zero when no
// window is required), or a refusal reason.
func (e *Effective) checkWindow(t time.Time) (time.Time, string) {
	if !e.RequiresWindow() {
		return time.Time{}, ""
	}
	var layers [][]window.Interval
	if e.serverWindowed {
		if _, ok := window.OpenAt(e.serverWindows, t, window.Margin); !ok {
			return time.Time{}, "outside a maintenance window: the server's windows for this zone are closed (active jobs may only start inside one)"
		}
		layers = append(layers, e.serverWindows)
	}
	if e.localWindowed {
		local := window.Expand(e.localWindows, t, t.Add(window.Horizon))
		if _, ok := window.OpenAt(local, t, window.Margin); !ok {
			return time.Time{}, "outside a maintenance window: the local policy file's active_windows are closed"
		}
		layers = append(layers, local)
	}
	eff := layers[0]
	for _, l := range layers[1:] {
		eff = window.Intersect(eff, l)
	}
	iv, ok := window.OpenAt(eff, t, window.Margin)
	if !ok {
		return time.Time{}, "outside a maintenance window: the server's and the local policy file's windows do not overlap long enough now"
	}
	return iv.End, ""
}
