package changes

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// DB is what the writers need: a transaction (pgx.Tx) in practice. Every
// writer runs under the site lock (LockSite), which makes change_events.id
// increase in commit order within a site: the cursor relies on it.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	CopyFrom(ctx context.Context, table pgx.Identifier, columns []string, src pgx.CopyFromSource) (int64, error)
}

// Limits on materialised events (§5, mirroring the F-06 caps): per batch and
// per site and hour. What is over goes into a digest.
const (
	MaxPerBatch = 2000
	MaxPerHour  = 20000
	// BackfillDays is how far back the backfill materialises appearances.
	BackfillDays = 30
	maxValue     = 256
)

// Event is one change_events row about to be written.
type Event struct {
	OccurredAt     time.Time
	SiteID         string
	ZoneID         string
	Kind           string
	Severity       Severity
	Explain        string
	DeviceID       string
	PeerDeviceID   string
	ConversationID string
	ExternalID     string
	LinkID         string
	CollectorID    string
	Field          string
	OldValue       string
	NewValue       string
	Actor          string
	Detail         map[string]any // ids, flags and counts only
	Backfilled     bool
}

func optUUID(s string) pgtype.UUID {
	var u pgtype.UUID
	if s != "" {
		_ = u.Scan(s)
	}
	return u
}

// capText keeps at most 256 bytes, on a rune boundary; empty is null.
func capText(s string) *string {
	if s == "" {
		return nil
	}
	if len(s) > maxValue {
		n := maxValue
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		s = s[:n]
	}
	return &s
}

var eventColumns = []string{
	"occurred_at", "site_id", "zone_id", "kind", "severity", "device_id", "peer_device_id",
	"conversation_id", "external_id", "link_id", "collector_id", "field", "old_value", "new_value", "actor", "detail", "backfilled",
}

// Insert writes events, in the given order (ids follow it).
func Insert(ctx context.Context, db DB, evs []Event) error {
	if len(evs) == 0 {
		return nil
	}
	rows := make([][]any, 0, len(evs))
	for _, e := range evs {
		detail := map[string]any{}
		for k, v := range e.Detail {
			detail[k] = v
		}
		if e.Explain != "" {
			detail["explain"] = e.Explain
		}
		raw, err := json.Marshal(detail)
		if err != nil {
			return fmt.Errorf("encode change detail: %w", err)
		}
		actor := e.Actor
		if actor == "" {
			actor = "ingest"
		}
		rows = append(rows, []any{
			e.OccurredAt, optUUID(e.SiteID), optUUID(e.ZoneID), e.Kind, int16(e.Severity),
			optUUID(e.DeviceID), optUUID(e.PeerDeviceID), optUUID(e.ConversationID), optUUID(e.ExternalID),
			optUUID(e.LinkID), optUUID(e.CollectorID), e.Field, capText(e.OldValue), capText(e.NewValue), actor, raw, e.Backfilled,
		})
	}
	if _, err := db.CopyFrom(ctx, pgx.Identifier{"change_events"}, eventColumns, pgx.CopyFromRows(rows)); err != nil {
		return fmt.Errorf("record changes: %w", err)
	}
	return nil
}

// LockSite takes the per-site advisory lock (the same key as
// ingest.LockSite) for the rest of the transaction.
func LockSite(ctx context.Context, db DB, siteID string) error {
	if _, err := db.Exec(ctx, "select pg_advisory_xact_lock(hashtextextended($1, 7226))", siteID); err != nil {
		return fmt.Errorf("lock site: %w", err)
	}
	return nil
}

type digestKey struct {
	zone, class, kind string
	hour              time.Time
}

// Emitter collects the events of one write (a batch flush, a backfill
// step), applies the volume caps and writes them.
type Emitter struct {
	SiteID     string
	Actor      string
	Backfilled bool
	// Limit is how many events may still be materialised; what is over is
	// counted in digests, least severe first.
	Limit int

	events  []Event
	digests map[digestKey]int
	extSeen map[string]bool
}

// Add queues an event. materialise=false counts it in the digest of its
// zone, flow class and hour instead.
func (e *Emitter) Add(ev Event, materialise bool, flowClass string) {
	ev.SiteID, ev.Backfilled = e.SiteID, e.Backfilled
	if ev.Actor == "" {
		ev.Actor = e.Actor
	}
	if materialise {
		if ev.Detail == nil {
			ev.Detail = map[string]any{}
		}
		if flowClass != "" {
			ev.Detail["flow_class"] = flowClass
		}
		e.events = append(e.events, ev)
		return
	}
	e.count(ev, flowClass, 1)
}

func (e *Emitter) count(ev Event, flowClass string, n int) {
	if e.digests == nil {
		e.digests = map[digestKey]int{}
	}
	e.digests[digestKey{zone: ev.ZoneID, class: flowClass, kind: ev.Kind, hour: ev.OccurredAt.UTC().Truncate(time.Hour)}] += n
}

// Len is the number of events queued for materialisation.
func (e *Emitter) Len() int { return len(e.events) }

// Flush writes what was queued and returns how many events were
// materialised.
func (e *Emitter) Flush(ctx context.Context, db DB) (int, error) {
	evs := e.events
	e.events = nil
	if len(evs) > e.Limit {
		// keep the most severe; the rest are counted
		sort.SliceStable(evs, func(i, j int) bool { return evs[i].Severity > evs[j].Severity })
		for _, ev := range evs[max(e.Limit, 0):] {
			class, _ := ev.Detail["flow_class"].(string)
			e.count(ev, class, 1)
		}
		evs = evs[:max(e.Limit, 0)]
	}
	sort.SliceStable(evs, func(i, j int) bool { return evs[i].OccurredAt.Before(evs[j].OccurredAt) })
	if err := Insert(ctx, db, evs); err != nil {
		return 0, err
	}
	keys := make([]digestKey, 0, len(e.digests))
	for k := range e.digests {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if !a.hour.Equal(b.hour) {
			return a.hour.Before(b.hour)
		}
		return a.zone+a.class+a.kind < b.zone+b.class+b.kind
	})
	for _, k := range keys {
		if err := e.addDigest(ctx, db, k, e.digests[k]); err != nil {
			return 0, err
		}
	}
	e.digests = nil
	e.Limit -= len(evs)
	return len(evs), nil
}

// addDigest adds n to the digest row of (site, zone, flow class, kind,
// hour). The row is replaced, not updated: the new row has a new id, so a
// digest that grew rises to the top of the feed and is unseen again.
func (e *Emitter) addDigest(ctx context.Context, db DB, k digestKey, n int) error {
	_, explain := Rate("digest", Subject{})
	_, err := db.Exec(ctx, `with old as (
			delete from change_events where site_id = $1 and kind = 'digest' and occurred_at = $2 and field = $3
				and zone_id is not distinct from $4::uuid and coalesce(detail->>'flow_class', '') = $5
				and backfilled = $8 and recorded_at >= now() - interval '2 days'
			returning (detail->>'count')::bigint as n)
		insert into change_events (occurred_at, site_id, zone_id, kind, severity, field, actor, detail, backfilled)
		select $2, $1, $4::uuid, 'digest', 0, $3, $6,
			jsonb_build_object('count', $7::bigint + coalesce((select sum(n) from old), 0), 'flow_class', $5, 'explain', $9::text), $8`,
		optUUID(e.SiteID), k.hour, k.kind, optUUID(k.zone), k.class, e.Actor, int64(n), e.Backfilled, explain)
	if err != nil {
		return fmt.Errorf("record change digest: %w", err)
	}
	return nil
}
