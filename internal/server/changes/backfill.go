package changes

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// BackfillResult counts what Backfill wrote, per site.
type BackfillResult struct {
	Sites  int
	Events int64
}

// Backfill writes the appearance and identity events of the last
// BackfillDays days for every site not yet backfilled (§12), then moves
// every user's cursor of the site to the newest event, so nobody starts
// with thousands of unseen events. The device_history baseline is written
// by migration 0011 itself. Each site is done in one transaction under the
// site lock and marked (sites.changes_backfilled_at), so running it again
// does nothing. Events are flagged backfilled, recorded now, and occur at
// the first sighting.
//
// It runs in Go rather than in the migration so that it uses the same
// severity rules, volume rule and digests as ingest.
func Backfill(ctx context.Context, pool *pgxpool.Pool, log *slog.Logger, now time.Time) (BackfillResult, error) {
	var res BackfillResult
	rows, err := pool.Query(ctx, "select id::text from sites where changes_backfilled_at is null order by name")
	if err != nil {
		return res, fmt.Errorf("backfill: %w", err)
	}
	sites, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return res, fmt.Errorf("backfill: %w", err)
	}
	for _, site := range sites {
		var n int64
		started := time.Now()
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			var err error
			n, err = backfillSite(ctx, tx, site, now)
			return err
		})
		if err != nil {
			return res, fmt.Errorf("backfill site %s: %w", site, err)
		}
		res.Sites++
		res.Events += n
		if log != nil {
			log.Info("change history backfilled", "site_id", site, "events", n, "took", time.Since(started).Round(time.Millisecond))
		}
	}
	return res, nil
}

func backfillSite(ctx context.Context, tx pgx.Tx, site string, now time.Time) (int64, error) {
	if err := LockSite(ctx, tx, site); err != nil {
		return 0, err
	}
	var done bool
	if err := tx.QueryRow(ctx, "select changes_backfilled_at is not null from sites where id = $1", site).Scan(&done); err != nil || done {
		return 0, err
	}
	var before int64
	if err := tx.QueryRow(ctx, "select coalesce(max(id), 0) from change_events").Scan(&before); err != nil {
		return 0, err
	}
	cutoff := now.AddDate(0, 0, -BackfillDays)
	em := &Emitter{SiteID: site, Actor: "backfill", Backfilled: true, Limit: 1 << 30}

	// device.appeared: devices first seen in the window that ingest has not
	// announced already.
	rows, err := tx.Query(ctx, `select d.id::text, coalesce(d.zone_id::text, ''), coalesce(z.kind, ''), d.kind, d.first_seen
		from devices d left join zones z on z.id = d.zone_id
		where d.site_id = $1 and d.first_seen >= $2 and not d.placeholder and d.merged_into is null
			and not exists (select 1 from change_events e where e.device_id = d.id and e.kind = 'device.appeared')
		order by d.first_seen, d.id`, site, cutoff)
	if err != nil {
		return 0, err
	}
	type dev struct {
		id, zone, zoneKind, kind string
		first                    time.Time
	}
	devs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (dev, error) {
		var d dev
		err := r.Scan(&d.id, &d.zone, &d.zoneKind, &d.kind, &d.first)
		return d, err
	})
	if err != nil {
		return 0, err
	}
	for _, d := range devs {
		sev, why := Rate("device.appeared", Subject{ZoneKind: d.zoneKind, DeviceKind: d.kind})
		em.Add(Event{
			OccurredAt: d.first, ZoneID: d.zone, Kind: "device.appeared", Severity: sev, Explain: why,
			DeviceID: d.id, NewValue: d.kind,
		}, true, "")
	}

	// conversation.appeared and external.appeared. An external end is new
	// when no conversation of the site reached it before the window.
	rows, err = tx.Query(ctx, fmt.Sprintf(convSelect,
		`c.dst_external is not null and not exists (select 1 from conversations o where o.dst_external = c.dst_external and o.first_seen < $2)`,
		`c.site_id = $1 and c.first_seen >= $2
			and not exists (select 1 from change_events x where x.conversation_id = c.id and x.kind = 'conversation.appeared')`), site, cutoff)
	if err != nil {
		return 0, err
	}
	convs, err := pgx.CollectRows(rows, scanConv)
	if err != nil {
		return 0, err
	}
	em.Conversations(convs)

	if err := em.links(ctx, tx, `l.site_id = $1 and l.first_seen >= $2`, site, cutoff); err != nil {
		return 0, err
	}
	if _, err := em.Flush(ctx, tx); err != nil {
		return 0, err
	}

	// identity.* from the decision log.
	rows, err = tx.Query(ctx, `select m.id, m.action, m.device_a::text, coalesce(m.device_b::text, ''), m.decided_by, m.created_at, m.detail
		from merge_decisions m join devices d on d.id = m.device_a
		where d.site_id = $1 and m.created_at >= $2 and m.action in ('merge', 'split', 'move')
		order by m.created_at, m.id`, site, cutoff)
	if err != nil {
		return 0, err
	}
	type decision struct {
		id               int64
		action, a, b, by string
		at               time.Time
		detail           []byte
	}
	decisions, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (decision, error) {
		var d decision
		err := r.Scan(&d.id, &d.action, &d.a, &d.b, &d.by, &d.at, &d.detail)
		return d, err
	})
	if err != nil {
		return 0, err
	}
	for _, d := range decisions {
		ev := IdentityEvent{DecisionID: d.id, DeviceID: d.a, PeerID: d.b, DecidedBy: d.by, At: d.at}
		switch d.action {
		case "merge":
			ev.Kind = "identity.merged"
		case "split":
			ev.Kind = "identity.split"
		case "move":
			ev.Kind = "identity.moved"
			var mv struct {
				Kind     string `json:"kind"`
				Value    string `json:"value"`
				FromZone string `json:"from_zone_id"`
			}
			_ = json.Unmarshal(d.detail, &mv)
			ev.Field, ev.Value = mv.Kind, mv.Value
			if mv.Kind == "zone" {
				if _, err := uuid.Parse(mv.FromZone); err == nil {
					ev.FromZoneID = mv.FromZone
				}
			}
		}
		if err := identityBackfilled(ctx, tx, ev); err != nil {
			return 0, err
		}
	}

	// zone.policy_changed: only passive_only before and after is reliable
	// in the audit log (UpsertZone).
	if _, err := tx.Exec(ctx, `insert into change_events (occurred_at, site_id, zone_id, kind, severity, field, old_value, new_value,
			actor, detail, backfilled)
		select a.at, z.site_id, z.id, 'zone.policy_changed',
			case when (a.detail->>'passive_only_before')::boolean and not (a.detail->>'passive_only')::boolean then 3 else 0 end,
			'passive_only', a.detail->>'passive_only_before', a.detail->>'passive_only', left(a.actor, 128),
			jsonb_build_object('audit_id', a.id, 'explain', case when (a.detail->>'passive_only_before')::boolean
				and not (a.detail->>'passive_only')::boolean then $3::text else 'Zone policy changed.' end), true
		from audit_log a join zones z on z.id::text = a.target
		where a.action = 'UpsertZone' and z.site_id = $1 and a.at >= $2
			and a.detail ? 'passive_only_before' and a.detail ? 'passive_only'
			and a.detail->>'passive_only_before' in ('true', 'false') and a.detail->>'passive_only' in ('true', 'false')
			and a.detail->>'passive_only_before' <> a.detail->>'passive_only'
		order by a.at, a.id`, site, cutoff, passiveClearedExplain()); err != nil {
		return 0, err
	}

	var after int64
	if err := tx.QueryRow(ctx, "select coalesce(max(id), 0) from change_events where site_id = $1", site).Scan(&after); err != nil {
		return 0, err
	}
	var written int64
	if err := tx.QueryRow(ctx, "select count(*) from change_events where site_id = $1 and id > $2", site, before).Scan(&written); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `insert into change_cursors (user_id, site_id, seen_through)
		select u.id, $1, $2 from users u
		on conflict (user_id, site_id) do update set seen_through = greatest(change_cursors.seen_through, excluded.seen_through), updated_at = now()`,
		site, after); err != nil {
		return 0, err
	}
	_, err = tx.Exec(ctx, "update sites set changes_backfilled_at = now() where id = $1", site)
	return written, err
}

func passiveClearedExplain() string {
	_, why := Rate("zone.policy_changed", Subject{Field: "passive_only", NewValue: "false"})
	return why
}

func identityBackfilled(ctx context.Context, db DB, ev IdentityEvent) error {
	return identity(ctx, db, ev, "backfill", true)
}
