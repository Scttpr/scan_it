package api

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/store"
	mw "scanit.local/scanit/internal/window"
)

// maintenanceService serves maintenance windows for active jobs
// (proto/scanit/v1/maintenance.proto, docs/ot-safety.md#maintenance-windows).
// Writes are admin-only and audited in their own transaction.
type maintenanceService struct{ a *API }

// requiresWindowExpr is a zone's effective requirement: explicit, or by kind.
const requiresWindowExpr = `coalesce(active_requires_window, kind = 'ot')`

// MaxWindowsPerSite bounds the windows of one site (a variable for tests).
var MaxWindowsPerSite = 500

const windowColumns = `id, site_id, coalesce(zone_id::text, ''), label, days, coalesce(start_minute, 0),
	coalesce(duration_minutes, 0), coalesce(time_zone, ''), starts_at, ends_at, created_by, created_at, updated_at`

// windowRow is a stored window, as the API shows it and as the rule uses it.
type windowRow struct {
	pb *scanitv1.MaintenanceWindow
	w  mw.Window
}

func scanWindow(r pgx.CollectableRow) (windowRow, error) {
	pb := &scanitv1.MaintenanceWindow{}
	var days int16
	var startMinute, duration int32
	var tz string
	var starts, ends *time.Time
	var created, updated time.Time
	if err := r.Scan(&pb.Id, &pb.SiteId, &pb.ZoneId, &pb.Label, &days, &startMinute, &duration, &tz, &starts, &ends,
		&pb.CreatedBy, &created, &updated); err != nil {
		return windowRow{}, err
	}
	pb.CreatedAt, pb.UpdatedAt = ts(created), ts(updated)
	w := mw.Window{Label: pb.GetLabel()}
	if days > 0 {
		w.Days = uint8(days & 0x7f) //nolint:gosec // 0..127 by the column check
		w.StartMinute = int(startMinute)
		w.Duration = time.Duration(duration) * time.Minute
		// A zone that no longer resolves leaves Location nil: the window is
		// then invalid and never open (fail closed).
		w.Location, _ = mw.LoadLocation(tz)
		weekly := &scanitv1.WeeklySchedule{
			StartTime: mw.FormatClock(int(startMinute)), DurationMinutes: uint32(max(duration, 0)), TimeZone: tz, //nolint:gosec // non-negative
		}
		for _, d := range []time.Weekday{time.Monday, time.Tuesday, time.Wednesday, time.Thursday, time.Friday, time.Saturday, time.Sunday} {
			if w.Days&mw.DayMask(d) != 0 {
				weekly.Days = append(weekly.Days, protoWeekday(d))
			}
		}
		pb.Schedule = &scanitv1.MaintenanceWindow_Weekly{Weekly: weekly}
	} else if starts != nil && ends != nil {
		w.Start, w.End = *starts, *ends
		pb.Schedule = &scanitv1.MaintenanceWindow_OneOff{OneOff: &scanitv1.OneOffWindow{StartsAt: ts(*starts), EndsAt: ts(*ends)}}
	}
	return windowRow{pb: pb, w: w}, nil
}

func protoWeekday(d time.Weekday) scanitv1.Weekday {
	if d == time.Sunday {
		return scanitv1.Weekday_WEEKDAY_SUNDAY
	}
	return scanitv1.Weekday(d) //nolint:gosec // G115: 1..6 here
}

func loadSiteWindows(ctx context.Context, q querier, site string) ([]windowRow, error) {
	rows, err := q.Query(ctx, "select "+windowColumns+` from maintenance_windows where site_id = $1
		order by zone_id nulls first, label, id limit $2`, site, MaxWindowsPerSite)
	if err != nil {
		return nil, fmt.Errorf("load maintenance windows: %w", err)
	}
	return pgx.CollectRows(rows, scanWindow)
}

// windowsForZone returns the windows that apply to a zone: its own and the
// site-wide ones.
func windowsForZone(rows []windowRow, zone string) []mw.Window {
	var out []mw.Window
	for _, r := range rows {
		if r.pb.GetZoneId() == "" || r.pb.GetZoneId() == zone {
			out = append(out, r.w)
		}
	}
	return out
}

// activeWindows lists the occurrences a collector receives in its policy.
func activeWindows(ws []mw.Window, now time.Time) []*scanitv1.ActiveWindow {
	ivs := mw.Expand(ws, now, now.Add(mw.Horizon))
	out := make([]*scanitv1.ActiveWindow, 0, min(len(ivs), mw.MaxIntervals))
	for _, iv := range ivs {
		if len(out) == mw.MaxIntervals {
			break
		}
		out = append(out, &scanitv1.ActiveWindow{Start: ts(iv.Start), End: ts(iv.End), Label: iv.Label})
	}
	return out
}

func zoneState(zone string, requires, isDefault bool, ws []mw.Window, now time.Time) *scanitv1.ZoneWindowState {
	st := &scanitv1.ZoneWindowState{ZoneId: zone, RequiresWindow: requires, RequirementIsDefault: isDefault}
	if open, ok := mw.OpenAt(mw.Expand(ws, now, now.Add(mw.Horizon)), now, mw.Margin); ok {
		st.OpenUntil, st.OpenLabel, st.OpenTimeZone = ts(open.End), open.Label, locName(open.Location)
	}
	if next, ok := mw.Next(ws, now); ok {
		st.NextStart, st.NextEnd, st.NextLabel, st.NextTimeZone = ts(next.Start), ts(next.End), next.Label, locName(next.Location)
	}
	return st
}

func (s maintenanceService) ListMaintenanceWindows(ctx context.Context, req *connect.Request[scanitv1.ListMaintenanceWindowsRequest]) (*connect.Response[scanitv1.ListMaintenanceWindowsResponse], error) {
	a := s.a
	site, err := parseID("site_id", req.Msg.GetSiteId())
	if err != nil {
		return nil, err
	}
	windows, err := loadSiteWindows(ctx, a.pool, site)
	if err != nil {
		return nil, a.internal(ctx, "list maintenance windows", err)
	}
	rows, err := a.pool.Query(ctx, `select id, `+requiresWindowExpr+`, active_requires_window is null
		from zones where site_id = $1 order by name, id`, site)
	if err != nil {
		return nil, a.internal(ctx, "list maintenance windows", err)
	}
	now := time.Now()
	zones, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*scanitv1.ZoneWindowState, error) {
		var id string
		var requires, isDefault bool
		if err := r.Scan(&id, &requires, &isDefault); err != nil {
			return nil, err
		}
		return zoneState(id, requires, isDefault, windowsForZone(windows, id), now), nil
	})
	if err != nil {
		return nil, a.internal(ctx, "list maintenance windows", err)
	}
	resp := &scanitv1.ListMaintenanceWindowsResponse{
		Zones: zones, MarginSeconds: uint32(mw.Margin.Seconds()), ServerTime: ts(now),
	}
	for _, w := range windows {
		resp.Windows = append(resp.Windows, w.pb)
	}
	return connect.NewResponse(resp), nil
}

// parseWindowInput validates a window from a request into the rule's form
// and the column values.
type windowInput struct {
	w        mw.Window
	days     int16
	start    *int16
	duration *int32
	tz       *string
	starts   *time.Time
	ends     *time.Time
}

func parseWindowInput(m *scanitv1.MaintenanceWindow) (windowInput, error) {
	var in windowInput
	in.w.Label = cleanText(m.GetLabel(), 128)
	if in.w.Label == "" {
		return in, invalidArg("window.label is required: say why the window exists")
	}
	switch sch := m.GetSchedule().(type) {
	case *scanitv1.MaintenanceWindow_Weekly:
		wk := sch.Weekly
		for _, d := range wk.GetDays() {
			if d < scanitv1.Weekday_WEEKDAY_MONDAY || d > scanitv1.Weekday_WEEKDAY_SUNDAY {
				return in, invalidArg("window.weekly.days holds an unknown day")
			}
			in.w.Days |= mw.DayMask(time.Weekday(int(d) % 7))
		}
		if in.w.Days == 0 {
			return in, invalidArg("window.weekly.days is required")
		}
		start, err := mw.ParseClock(wk.GetStartTime())
		if err != nil {
			return in, invalidArg("window.weekly.start_time: %v", err)
		}
		loc, err := mw.LoadLocation(wk.GetTimeZone())
		if err != nil {
			return in, invalidArg("window.weekly.time_zone: %v", err)
		}
		in.w.StartMinute, in.w.Location = start, loc
		in.w.Duration = time.Duration(wk.GetDurationMinutes()) * time.Minute
		s16, d32, tz := int16(start), int32(min(wk.GetDurationMinutes(), 1<<20)), loc.String() //nolint:gosec // bounded
		in.days, in.start, in.duration, in.tz = int16(in.w.Days), &s16, &d32, &tz
	case *scanitv1.MaintenanceWindow_OneOff:
		o := sch.OneOff
		if o.GetStartsAt().CheckValid() != nil || o.GetEndsAt().CheckValid() != nil {
			return in, invalidArg("window.one_off needs starts_at and ends_at")
		}
		in.w.Start, in.w.End = o.GetStartsAt().AsTime(), o.GetEndsAt().AsTime()
		in.starts, in.ends = &in.w.Start, &in.w.End
	default:
		return in, invalidArg("window needs a weekly or a one_off schedule")
	}
	if err := in.w.Validate(); err != nil {
		return in, invalidArg("window: %v", err)
	}
	return in, nil
}

func describeWindow(w mw.Window) string {
	if w.Weekly() {
		return fmt.Sprintf("weekly %s %s for %s (%s)", strings.Join(mw.DayNames(w.Days), ","),
			mw.FormatClock(w.StartMinute), w.Duration, w.Location)
	}
	return fmt.Sprintf("one-off %s to %s", w.Start.UTC().Format(time.RFC3339), w.End.UTC().Format(time.RFC3339))
}

func (s maintenanceService) UpsertMaintenanceWindow(ctx context.Context, req *connect.Request[scanitv1.UpsertMaintenanceWindowRequest]) (*connect.Response[scanitv1.UpsertMaintenanceWindowResponse], error) {
	a, m := s.a, req.Msg.GetWindow()
	if m == nil {
		return nil, invalidArg("window is required")
	}
	id, err := optionalID("window.id", m.GetId())
	if err != nil {
		return nil, err
	}
	zone, err := optionalID("window.zone_id", m.GetZoneId())
	if err != nil {
		return nil, err
	}
	in, err := parseWindowInput(m)
	if err != nil {
		return nil, err
	}
	err = store.InTx(ctx, a.pool, func(tx pgx.Tx) error {
		detail := map[string]any{"label": in.w.Label, "zone_id": zone, "schedule": describeWindow(in.w)}
		var site string
		if id == "" {
			if site, err = parseID("window.site_id", m.GetSiteId()); err != nil {
				return err
			}
			// Serialise window creation per site so the count holds.
			if _, err := tx.Exec(ctx, "select 1 from sites where id = $1 for no key update", site); err != nil {
				return err
			}
			var n int
			if err := tx.QueryRow(ctx, "select count(*) from maintenance_windows where site_id = $1", site).Scan(&n); err != nil {
				return err
			}
			if n >= MaxWindowsPerSite {
				return connect.NewError(connect.CodeResourceExhausted, fmt.Errorf("a site may have at most %d maintenance windows", MaxWindowsPerSite))
			}
		} else {
			// The site of an existing window never changes.
			var before string
			err := tx.QueryRow(ctx, "select site_id, label from maintenance_windows where id = $1 for update", id).Scan(&site, &before)
			if errors.Is(err, pgx.ErrNoRows) {
				return notFound("maintenance window")
			}
			if err != nil {
				return err
			}
			detail["label_before"] = before
		}
		var ok bool
		if err := tx.QueryRow(ctx, `select exists (select 1 from sites where id = $1)
			and ($2::uuid is null or exists (select 1 from zones where id = $2 and site_id = $1))`, site, nullable(zone)).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return notFound("site or zone")
		}
		if id == "" {
			if err := tx.QueryRow(ctx, `insert into maintenance_windows (site_id, zone_id, label, days, start_minute, duration_minutes,
					time_zone, starts_at, ends_at, created_by) values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) returning id`,
				site, nullable(zone), in.w.Label, in.days, in.start, in.duration, in.tz, in.starts, in.ends, userFrom(ctx).Subject).Scan(&id); err != nil {
				return err
			}
			detail["created"] = true
		} else if _, err := tx.Exec(ctx, `update maintenance_windows set zone_id = $2, label = $3, days = $4, start_minute = $5,
				duration_minutes = $6, time_zone = $7, starts_at = $8, ends_at = $9, updated_at = now() where id = $1`,
			id, nullable(zone), in.w.Label, in.days, in.start, in.duration, in.tz, in.starts, in.ends); err != nil {
			return err
		}
		return a.audit(ctx, tx, id, detail)
	})
	if err != nil {
		return nil, a.internal(ctx, "upsert maintenance window", err)
	}
	rows, err := a.pool.Query(ctx, "select "+windowColumns+" from maintenance_windows where id = $1", id)
	if err != nil {
		return nil, a.internal(ctx, "upsert maintenance window", err)
	}
	row, err := pgx.CollectExactlyOneRow(rows, scanWindow)
	if err != nil {
		return nil, a.internal(ctx, "upsert maintenance window", err)
	}
	return connect.NewResponse(&scanitv1.UpsertMaintenanceWindowResponse{Window: row.pb}), nil
}

func (s maintenanceService) DeleteMaintenanceWindow(ctx context.Context, req *connect.Request[scanitv1.DeleteMaintenanceWindowRequest]) (*connect.Response[scanitv1.DeleteMaintenanceWindowResponse], error) {
	a := s.a
	id, err := parseID("id", req.Msg.GetId())
	if err != nil {
		return nil, err
	}
	err = store.InTx(ctx, a.pool, func(tx pgx.Tx) error {
		var label, zone string
		err := tx.QueryRow(ctx, "delete from maintenance_windows where id = $1 returning label, coalesce(zone_id::text, '')", id).Scan(&label, &zone)
		if errors.Is(err, pgx.ErrNoRows) {
			return notFound("maintenance window")
		}
		if err != nil {
			return err
		}
		return a.audit(ctx, tx, id, map[string]any{"label": label, "zone_id": zone})
	})
	if err != nil {
		return nil, a.internal(ctx, "delete maintenance window", err)
	}
	return connect.NewResponse(&scanitv1.DeleteMaintenanceWindowResponse{}), nil
}

func (s maintenanceService) SetZoneWindowRequirement(ctx context.Context, req *connect.Request[scanitv1.SetZoneWindowRequirementRequest]) (*connect.Response[scanitv1.SetZoneWindowRequirementResponse], error) {
	a, m := s.a, req.Msg
	id, err := parseID("zone_id", m.GetZoneId())
	if err != nil {
		return nil, err
	}
	var value *bool
	switch m.GetRequirement() {
	case scanitv1.WindowRequirement_WINDOW_REQUIREMENT_DEFAULT:
	case scanitv1.WindowRequirement_WINDOW_REQUIREMENT_REQUIRED:
		value = new(bool)
		*value = true
	case scanitv1.WindowRequirement_WINDOW_REQUIREMENT_NOT_REQUIRED:
		value = new(bool)
	default:
		return nil, invalidArg("requirement must be default, required or not_required")
	}
	var site string
	var requires, isDefault bool
	err = store.InTx(ctx, a.pool, func(tx pgx.Tx) error {
		var before bool
		err := tx.QueryRow(ctx, "select site_id, "+requiresWindowExpr+" from zones where id = $1 for update", id).Scan(&site, &before)
		if errors.Is(err, pgx.ErrNoRows) {
			return notFound("zone")
		}
		if err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, "update zones set active_requires_window = $2 where id = $1 returning "+requiresWindowExpr+
			", active_requires_window is null", id, value).Scan(&requires, &isDefault); err != nil {
			return err
		}
		// Turning the requirement off is the sensitive direction: both
		// values are recorded.
		return a.audit(ctx, tx, id, map[string]any{
			"requires_window_before": before, "requires_window": requires,
			"requirement": strings.ToLower(strings.TrimPrefix(m.GetRequirement().String(), "WINDOW_REQUIREMENT_")),
		})
	})
	if err != nil {
		return nil, a.internal(ctx, "set zone window requirement", err)
	}
	windows, err := loadSiteWindows(ctx, a.pool, site)
	if err != nil {
		return nil, a.internal(ctx, "set zone window requirement", err)
	}
	return connect.NewResponse(&scanitv1.SetZoneWindowRequirementResponse{
		Zone: zoneState(id, requires, isDefault, windowsForZone(windows, id), time.Now()),
	}), nil
}

func locName(l *time.Location) string {
	if l == nil {
		return ""
	}
	return l.String()
}
