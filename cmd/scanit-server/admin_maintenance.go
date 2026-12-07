package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jackc/pgx/v5"

	"scanit.local/scanit/internal/server/store"
	"scanit.local/scanit/internal/window"
)

const maintenanceUsage = `usage:
  scanit-server admin maintenance-window list    --site S [--zone Z]
  scanit-server admin maintenance-window add     --site S [--zone Z] --label TEXT
        (--days tue,thu --start 02:00 --duration 2h --time-zone Europe/Paris | --from RFC3339 --until RFC3339)
  scanit-server admin maintenance-window delete  --id UUID
  scanit-server admin maintenance-window require --site S --zone Z --requirement default|required|not-required`

// cmdMaintenanceWindow manages maintenance windows for active jobs, like
// MaintenanceService. Changes are audited with the actor "cli".
func cmdMaintenanceWindow(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New(maintenanceUsage)
	}
	if isHelp(args[0]) {
		return showUsage(maintenanceUsage)
	}
	switch args[0] {
	case "list":
		return cmdWindowList(ctx, args[1:])
	case "add":
		return cmdWindowAdd(ctx, args[1:])
	case "delete":
		return cmdWindowDelete(ctx, args[1:])
	case "require":
		return cmdWindowRequire(ctx, args[1:])
	}
	return fmt.Errorf("unknown maintenance-window subcommand %q\n%s", args[0], maintenanceUsage)
}

func cmdWindowList(ctx context.Context, args []string) error {
	c := newFlags("admin maintenance-window list")
	site := c.fs.String("site", "", "site name")
	zone := c.fs.String("zone", "", "only this zone's windows (and the site-wide ones)")
	if err := c.parse(args); err != nil {
		return err
	}
	pool, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	return store.InTx(ctx, pool, func(tx pgx.Tx) error {
		siteID, zoneID, err := siteAndZone(ctx, tx, *site, *zone, false, createElsewhere)
		if err != nil {
			return err
		}
		now := time.Now()
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(w, "ZONE\tREQUIRES WINDOW\tSTATE")
		zrows, err := tx.Query(ctx, `select z.id, z.name, coalesce(z.active_requires_window, z.kind = 'ot'), z.active_requires_window is null
			from zones z where z.site_id = $1 and ($2::uuid is null or z.id = $2) order by z.name`, siteID, zoneID)
		if err != nil {
			return err
		}
		type zrow struct {
			id, name           string
			requires, implicit bool
		}
		zones, err := pgx.CollectRows(zrows, func(r pgx.CollectableRow) (zrow, error) {
			var z zrow
			return z, r.Scan(&z.id, &z.name, &z.requires, &z.implicit)
		})
		if err != nil {
			return err
		}
		wrows, err := tx.Query(ctx, `select w.id, coalesce(w.zone_id::text, ''), coalesce(z.name, '(all zones)'), w.label, w.days,
				coalesce(w.start_minute, 0), coalesce(w.duration_minutes, 0), coalesce(w.time_zone, ''), w.starts_at, w.ends_at, w.created_by
			from maintenance_windows w left join zones z on z.id = w.zone_id
			where w.site_id = $1 and ($2::uuid is null or w.zone_id is null or w.zone_id = $2)
			order by w.zone_id nulls first, w.label, w.id`, siteID, zoneID)
		if err != nil {
			return err
		}
		type wrow struct {
			id, zone, zoneName, label, by string
			w                             window.Window
		}
		windows, err := pgx.CollectRows(wrows, func(r pgx.CollectableRow) (wrow, error) {
			var x wrow
			var days int16
			var start, dur int32
			var tz string
			var from, until *time.Time
			if err := r.Scan(&x.id, &x.zone, &x.zoneName, &x.label, &days, &start, &dur, &tz, &from, &until, &x.by); err != nil {
				return x, err
			}
			x.w = window.Window{Label: x.label, Days: uint8(days & 0x7f), StartMinute: int(start), Duration: time.Duration(dur) * time.Minute} //nolint:gosec // 0..127
			x.w.Location, _ = window.LoadLocation(tz)
			if from != nil && until != nil {
				x.w.Start, x.w.End = *from, *until
			}
			return x, nil
		})
		if err != nil {
			return err
		}
		for _, z := range zones {
			var ws []window.Window
			for _, x := range windows {
				if x.zone == "" || x.zone == z.id {
					ws = append(ws, x.w)
				}
			}
			req := map[bool]string{true: "yes", false: "no"}[z.requires]
			if z.implicit {
				req += " (by zone kind)"
			}
			state := "closed"
			if iv, ok := window.OpenAt(window.Expand(ws, now, now.Add(window.Horizon)), now, window.Margin); ok {
				state = "open until " + iv.End.Local().Format("Mon 15:04 MST")
			} else if next, ok := window.Next(ws, now); ok {
				state = "closed, next " + next.Start.Local().Format("Mon 2006-01-02 15:04 MST")
			}
			_, _ = fmt.Fprintf(w, "%s\t%s\t%s\n", z.name, req, state)
		}
		_, _ = fmt.Fprintln(w, "\nID\tZONE\tLABEL\tSCHEDULE\tCREATED BY")
		for _, x := range windows {
			_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", x.id, x.zoneName, x.label, describe(x.w), x.by)
		}
		return w.Flush()
	})
}

func describe(w window.Window) string {
	if w.Weekly() {
		loc := "?"
		if w.Location != nil {
			loc = w.Location.String()
		}
		return fmt.Sprintf("%s %s for %s (%s)", strings.Join(window.DayNames(w.Days), ","), window.FormatClock(w.StartMinute), w.Duration, loc)
	}
	return fmt.Sprintf("%s to %s", w.Start.UTC().Format(time.RFC3339), w.End.UTC().Format(time.RFC3339))
}

func cmdWindowAdd(ctx context.Context, args []string) error {
	c := newFlags("admin maintenance-window add")
	site := c.fs.String("site", "", "site name")
	zone := c.fs.String("zone", "", "zone name (empty: every zone of the site)")
	label := c.fs.String("label", "", "required: why the window exists (at most 128 characters)")
	days := c.fs.String("days", "", "weekly: comma separated days (mon,tue,wed,thu,fri,sat,sun)")
	start := c.fs.String("start", "", "weekly: local start time HH:MM")
	duration := c.fs.Duration("duration", 0, "weekly: length of each occurrence (1m to 168h)")
	tz := c.fs.String("time-zone", "", "weekly: IANA time zone, required (for example Europe/Paris)")
	from := c.fs.String("from", "", "one-off: start, RFC 3339")
	until := c.fs.String("until", "", "one-off: end, RFC 3339")
	if err := c.parse(args); err != nil {
		return err
	}
	l := strings.TrimSpace(*label)
	if l == "" || len(l) > 128 {
		return errors.New("--label is required (at most 128 characters)")
	}
	w := window.Window{Label: l}
	var (
		dbDays          int16
		startMin        *int16
		durMin          *int32
		zoneName        *string
		fromAt, untilAt *time.Time
	)
	switch {
	case *days != "" && *from == "":
		mask, err := window.ParseDays(strings.Split(*days, ","))
		if err != nil {
			return fmt.Errorf("--days: %w", err)
		}
		m, err := window.ParseClock(*start)
		if err != nil {
			return fmt.Errorf("--start: %w", err)
		}
		loc, err := window.LoadLocation(*tz)
		if err != nil {
			return fmt.Errorf("--time-zone: %w", err)
		}
		if *duration%time.Minute != 0 {
			return errors.New("--duration must be a whole number of minutes")
		}
		w.Days, w.StartMinute, w.Duration, w.Location = mask, m, *duration, loc
		s16, d32, name := int16(m), int32(*duration/time.Minute), loc.String() //nolint:gosec // bounded by Validate below
		dbDays, startMin, durMin, zoneName = int16(mask), &s16, &d32, &name
	case *from != "" && *days == "":
		f, err := time.Parse(time.RFC3339, *from)
		if err != nil {
			return errors.New("--from must be an RFC 3339 time, for example 2026-12-24T06:00:00+01:00")
		}
		u, err := time.Parse(time.RFC3339, *until)
		if err != nil {
			return errors.New("--until must be an RFC 3339 time")
		}
		w.Start, w.End = f, u
		fromAt, untilAt = &f, &u
	default:
		return errors.New("give either --days, --start, --duration and --time-zone (weekly) or --from and --until (one-off)")
	}
	if err := w.Validate(); err != nil {
		return err
	}
	pool, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	return store.InTx(ctx, pool, func(tx pgx.Tx) error {
		siteID, zoneID, err := siteAndZone(ctx, tx, *site, *zone, false, createElsewhere)
		if err != nil {
			return err
		}
		var id string
		if err := tx.QueryRow(ctx, `insert into maintenance_windows (site_id, zone_id, label, days, start_minute, duration_minutes,
				time_zone, starts_at, ends_at, created_by) values ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'cli') returning id`,
			siteID, zoneID, l, dbDays, startMin, durMin, zoneName, fromAt, untilAt).Scan(&id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ('cli', 'UpsertMaintenanceWindow', $1, $2)`,
			id, map[string]any{"created": true, "label": l, "zone": *zone, "schedule": describe(w)}); err != nil {
			return err
		}
		fmt.Println(id)
		return nil
	})
}

func cmdWindowDelete(ctx context.Context, args []string) error {
	c := newFlags("admin maintenance-window delete")
	id := c.fs.String("id", "", "id of the window (from list)")
	if err := c.parse(args); err != nil {
		return err
	}
	if *id == "" {
		return errors.New("--id is required")
	}
	if _, err := parseUUID("--id", *id); err != nil {
		return err
	}
	pool, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	return store.InTx(ctx, pool, func(tx pgx.Tx) error {
		var label string
		err := tx.QueryRow(ctx, "delete from maintenance_windows where id::text = $1 returning label", *id).Scan(&label)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("no maintenance window with id %q", *id)
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ('cli', 'DeleteMaintenanceWindow', $1, $2)`,
			*id, map[string]any{"label": label})
		return err
	})
}

func cmdWindowRequire(ctx context.Context, args []string) error {
	c := newFlags("admin maintenance-window require")
	site := c.fs.String("site", "", "site name")
	zone := c.fs.String("zone", "", "zone name")
	requirement := c.fs.String("requirement", "", "default (OT zones: required), required or not-required")
	if err := c.parse(args); err != nil {
		return err
	}
	var value *bool
	switch *requirement {
	case "default":
	case "required", "not-required":
		v := *requirement == "required"
		value = &v
	default:
		return errors.New("--requirement must be default, required or not-required")
	}
	if *zone == "" {
		return errors.New("--zone is required")
	}
	pool, err := c.open(ctx)
	if err != nil {
		return err
	}
	defer pool.Close()
	return store.InTx(ctx, pool, func(tx pgx.Tx) error {
		_, zoneID, err := siteAndZone(ctx, tx, *site, *zone, false, createElsewhere)
		if err != nil {
			return err
		}
		var before, after bool
		if err := tx.QueryRow(ctx, "select coalesce(active_requires_window, kind = 'ot') from zones where id = $1 for update", *zoneID).Scan(&before); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, "update zones set active_requires_window = $2 where id = $1 returning coalesce(active_requires_window, kind = 'ot')",
			*zoneID, value).Scan(&after); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ('cli', 'SetZoneWindowRequirement', $1, $2)`,
			*zoneID, map[string]any{"requires_window_before": before, "requires_window": after, "requirement": *requirement}); err != nil {
			return err
		}
		fmt.Printf("zone %s: active jobs require a maintenance window: %v\n", *zone, after)
		return nil
	})
}
