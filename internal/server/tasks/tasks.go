// Package tasks holds the server's background maintenance: monthly
// partitions, flow roll-ups and retention.
package tasks

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"scanit.local/scanit/internal/server/store"
)

// partitioned lists the range-partitioned tables with how far around the
// current month their partitions are kept ready. The names are compile-time
// constants; nothing else is ever spliced into DDL. observations is
// partitioned by arrival time, so only the present and the future matter;
// flow_stats is partitioned by bucket time and collectors may deliver
// buckets up to 400 days old.
var partitioned = [...]struct {
	table       string
	back, ahead int
}{
	{"observations", 1, 2},
	{"flow_stats", 14, 2},
	// partitioned by recording time, like observations
	{"change_events", 1, 2},
}

func partitionName(table string, month time.Time) string {
	return fmt.Sprintf("%s_y%04dm%02d", table, month.Year(), int(month.Month()))
}

func monthStart(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// EnsurePartitions creates the monthly partitions of observations and
// flow_stats ahead of time (two months ahead, and back as far as data may
// still arrive), so the default partitions stay empty in normal operation.
// Rows that nevertheless sit in the default partition for a month being
// created are moved into the new partition (both tables).
func EnsurePartitions(ctx context.Context, pool *pgxpool.Pool, now time.Time) error {
	var errs []error
	for _, p := range partitioned {
		for m := -p.back; m <= p.ahead; m++ {
			from := monthStart(now).AddDate(0, m, 0)
			if err := createPartition(ctx, pool, p.table, from); err != nil {
				errs = append(errs, fmt.Errorf("partition %s: %w", partitionName(p.table, from), err))
			}
		}
	}
	return errors.Join(errs...)
}

// partitionDDL builds the CREATE statement. DDL takes no bind parameters:
// the identifiers come from the constant table list and integers, and the
// bounds are dates formatted here.
func partitionDDL(table string, from time.Time) string {
	return fmt.Sprintf("create table if not exists %s partition of %s for values from ('%s') to ('%s')",
		pgx.Identifier{partitionName(table, from)}.Sanitize(), pgx.Identifier{table}.Sanitize(),
		from.Format("2006-01-02 15:04:05+00"), from.AddDate(0, 1, 0).Format("2006-01-02 15:04:05+00"))
}

// partitionKeys is the partition key column of each partitioned table.
var partitionKeys = map[string]string{"observations": "received_at", "flow_stats": "bucket", "change_events": "recorded_at"}

func createPartition(ctx context.Context, pool *pgxpool.Pool, table string, from time.Time) error {
	_, err := pool.Exec(ctx, partitionDDL(table, from))
	column, known := partitionKeys[table]
	if err == nil || !store.IsCode(err, "23514") || !known {
		return err
	}
	// The default partition holds rows of this month (data that arrived
	// while the partition was missing). Take it out, create the partition,
	// route its rows again, put it back: one transaction. Identifiers come
	// from the constant tables above only.
	parent, def := pgx.Identifier{table}.Sanitize(), pgx.Identifier{table + "_default"}.Sanitize()
	col := pgx.Identifier{column}.Sanitize()
	return store.InTx(ctx, pool, func(tx pgx.Tx) error {
		for _, q := range []string{
			"lock table " + parent + " in access exclusive mode",
			"alter table " + parent + " detach partition " + def,
			partitionDDL(table, from),
		} {
			if _, err := tx.Exec(ctx, q); err != nil {
				return err
			}
		}
		// observations and change_events have an identity column: keep the ids.
		insert := "insert into " + parent + " select * from moved"
		if table == "observations" || table == "change_events" {
			insert = "insert into " + parent + " overriding system value select * from moved"
		}
		if _, err := tx.Exec(ctx, "with moved as (delete from "+def+" where "+col+" >= $1 and "+col+" < $2 returning *) "+insert,
			from, from.AddDate(0, 1, 0)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "alter table "+parent+" attach partition "+def+" default")
		return err
	})
}

// Rollup recomputes the hourly buckets from the 60 s buckets at or after
// hourSince, then the daily buckets from the hourly ones at or after
// daySince. It is idempotent: totals are replaced, not incremented. Data
// that arrives later than the look-back the caller uses is not rolled up.
func Rollup(ctx context.Context, pool *pgxpool.Pool, hourSince, daySince time.Time) error {
	const q = `insert into flow_stats as f (conversation_id, bucket, granularity, bytes_out, bytes_in, packets, flows, sampled)
		select conversation_id, date_trunc($1, bucket, 'UTC'), $2::integer,
			sum(bytes_out), sum(bytes_in), sum(packets), sum(flows), bool_or(sampled)
		from flow_stats where granularity = $3::integer and bucket >= $4
		group by 1, 2
		on conflict (conversation_id, granularity, bucket) do update set
			bytes_out = excluded.bytes_out, bytes_in = excluded.bytes_in,
			packets = excluded.packets, flows = excluded.flows, sampled = excluded.sampled
		-- only rows whose totals changed: ingest keeps the roll-ups exact, so
		-- this reconciliation normally writes nothing (no churn every minute)
		where (f.bytes_out, f.bytes_in, f.packets, f.flows, f.sampled)
			is distinct from (excluded.bytes_out, excluded.bytes_in, excluded.packets, excluded.flows, excluded.sampled)`
	if _, err := pool.Exec(ctx, q, "hour", 3600, 60, hourSince.UTC().Truncate(time.Hour)); err != nil {
		return fmt.Errorf("hourly roll-up: %w", err)
	}
	if _, err := pool.Exec(ctx, q, "day", 86400, 3600, daySince.UTC().Truncate(24*time.Hour)); err != nil {
		return fmt.Errorf("daily roll-up: %w", err)
	}
	return nil
}

// Retention enforces the retention table and returns how many rows (or
// partitions) each class removed.
func Retention(ctx context.Context, pool *pgxpool.Pool, now time.Time) (map[string]int64, error) {
	rows, err := pool.Query(ctx, "select data_class, days from retention")
	if err != nil {
		return nil, fmt.Errorf("read retention: %w", err)
	}
	days := map[string]int{}
	var class string
	var n int
	if _, err := pgx.ForEachRow(rows, []any{&class, &n}, func() error { days[class] = n; return nil }); err != nil {
		return nil, fmt.Errorf("read retention: %w", err)
	}
	cutoff := func(class string) (time.Time, bool) {
		d, ok := days[class]
		return now.AddDate(0, 0, -d), ok && d > 0
	}
	removed := map[string]int64{}
	var errs []error
	exec := func(class, query string, args ...any) {
		tag, err := pool.Exec(ctx, query, args...)
		if err != nil {
			errs = append(errs, fmt.Errorf("retention %s: %w", class, err))
			return
		}
		removed[class] += tag.RowsAffected()
	}

	if c, ok := cutoff("observations"); ok {
		dropped, err := dropPartitions(ctx, pool, "observations", c)
		if err != nil {
			errs = append(errs, err)
		}
		removed["observations_partitions"] = dropped
		exec("observations", "delete from observations where received_at < $1", c)
	}
	oldest := now
	for _, g := range [...]struct {
		class string
		gran  int
	}{{"flow_stats_60", 60}, {"flow_stats_3600", 3600}, {"flow_stats_86400", 86400}} {
		c, ok := cutoff(g.class)
		if !ok {
			oldest = time.Time{} // a class without a limit keeps every partition
			continue
		}
		if c.Before(oldest) {
			oldest = c
		}
		exec(g.class, "delete from flow_stats where granularity = $1 and bucket < $2", g.gran, c)
		if g.gran == 60 { // the per-source reports are minutes too
			exec("flow_stats_src", "delete from flow_stats_src where bucket < $1", c)
		}
	}
	if !oldest.IsZero() {
		dropped, err := dropPartitions(ctx, pool, "flow_stats", oldest)
		if err != nil {
			errs = append(errs, err)
		}
		removed["flow_stats_partitions"] = dropped
	}
	if c, ok := cutoff("audit_log"); ok {
		exec("audit_log", "delete from audit_log where at < $1", c)
	}
	// flow_stats has no foreign key (it is partitioned): remove the buckets
	// of conversations that are about to go, explicitly.
	if c, ok := cutoff("stale_devices"); ok {
		exec("flow_stats_src_of_stale", `delete from flow_stats_src where conversation_id in (
			select c.id from conversations c join devices d on d.id in (c.src_device, c.dst_device)
			where d.last_seen < $1)`, c)
		exec("flow_stats_of_stale", `delete from flow_stats where conversation_id in (
			select c.id from conversations c join devices d on d.id in (c.src_device, c.dst_device)
			where d.last_seen < $1)`, c)
		// change_events is partitioned too: a deleted device's events go
		// with it (its device_history and device_coverage go by foreign key).
		exec("change_events_of_stale", `delete from change_events where device_id in (select id from devices where last_seen < $1)`, c)
		exec("change_events_of_stale", `delete from change_events where peer_device_id in (select id from devices where last_seen < $1)`, c)
		exec("stale_devices", "delete from devices where last_seen < $1", c)
	}
	if c, ok := cutoff("change_events"); ok {
		dropped, err := dropPartitions(ctx, pool, "change_events", c)
		if err != nil {
			errs = append(errs, err)
		}
		removed["change_events_partitions"] = dropped
		exec("change_events", "delete from change_events where recorded_at < $1", c)
		exec("change_triage", `delete from change_triage where event_recorded_at < $1`, c)
	}
	if c, ok := cutoff("device_history"); ok {
		exec("device_history", "delete from device_history where valid_to < $1", c) // the open row stays
	}
	if c, ok := cutoff("device_coverage"); ok {
		exec("device_coverage", "delete from device_coverage where last_seen < $1", c)
	}
	// Merge and move decisions age out (privacy G7); a human split or pin
	// stays, because it stops the two devices from being merged again.
	if c, ok := cutoff("merge_decisions"); ok {
		exec("merge_decisions", "delete from merge_decisions where action in ('merge', 'move') and created_at < $1", c)
	}
	exec("change_expectations", "delete from change_expectations where ends_at < $1", now.AddDate(0, 0, -30))
	if c, ok := cutoff("stale_conversations"); ok {
		exec("flow_stats_src_of_stale", "delete from flow_stats_src where conversation_id in (select id from conversations where last_seen < $1)", c)
		exec("flow_stats_of_stale", "delete from flow_stats where conversation_id in (select id from conversations where last_seen < $1)", c)
		exec("stale_conversations", "delete from conversations where last_seen < $1", c)
	}
	for _, t := range [...]struct{ class, query string }{
		{"stale_processes", "delete from processes where last_seen < $1"},
		{"stale_services", "delete from services where last_seen < $1"},
		{"stale_software", "delete from software where last_seen < $1"},
		{"stale_external_endpoints", `delete from external_endpoints e where e.last_seen < $1
			and not exists (select 1 from conversations c where c.dst_external = e.id)`},
	} {
		if c, ok := cutoff(t.class); ok {
			exec(t.class, t.query, c)
		}
	}
	// Sightings waiting for review hold raw evidence (the sighting itself):
	// they go with their last repeat, whether resolved or not.
	if c, ok := cutoff("quarantined_sightings"); ok {
		exec("quarantined_sightings", "delete from quarantined_sightings where last_seen < $1", c)
	}
	// Housekeeping without a class of its own.
	exec("sessions", "delete from sessions where expires_at < $1 or revoked_at < $1", now.AddDate(0, 0, -1))
	exec("enrolment_tokens", "delete from enrolment_tokens where expires_at < $1", now.AddDate(0, 0, -30))
	exec("known_devices", "delete from known_devices where expires_at < $1", now)
	return removed, errors.Join(errs...)
}

// dropPartitions drops the monthly partitions of table that end at or before cutoff.
func dropPartitions(ctx context.Context, pool *pgxpool.Pool, table string, cutoff time.Time) (int64, error) {
	rows, err := pool.Query(ctx, `select c.relname from pg_inherits i
		join pg_class c on c.oid = i.inhrelid join pg_class p on p.oid = i.inhparent
		where p.relname = $1 and p.relnamespace = 'public'::regnamespace`, table)
	if err != nil {
		return 0, fmt.Errorf("list partitions of %s: %w", table, err)
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, fmt.Errorf("list partitions of %s: %w", table, err)
	}
	var dropped int64
	for _, name := range names {
		var year, month int
		if n, _ := fmt.Sscanf(name, table+"_y%04dm%02d", &year, &month); n != 2 || month < 1 || month > 12 {
			continue // the default partition, or something we did not create
		}
		if name != partitionName(table, time.Date(year, time.Month(month), 1, 0, 0, 0, 0, time.UTC)) {
			continue
		}
		end := time.Date(year, time.Month(month), 1, 0, 0, 0, 0, time.UTC).AddDate(0, 1, 0)
		if end.After(cutoff) {
			continue
		}
		if _, err := pool.Exec(ctx, "drop table "+pgx.Identifier{name}.Sanitize()); err != nil {
			return dropped, fmt.Errorf("drop partition %s: %w", name, err)
		}
		dropped++
	}
	return dropped, nil
}

// Run performs the maintenance tasks until ctx is cancelled: partitions at
// start and daily, roll-up every minute, retention at start and hourly.
func Run(ctx context.Context, pool *pgxpool.Pool, log *slog.Logger) {
	// timed runs a task under its timeout and logs how long it took: at debug
	// level normally, as a warning past half of its timeout.
	timed := func(name string, timeout time.Duration, fn func(context.Context) error) {
		c, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		started := time.Now()
		err := fn(c)
		took := time.Since(started)
		switch {
		case err != nil && ctx.Err() == nil:
			log.Warn(name+" failed", "error", err, "took", took.Round(time.Millisecond), "timeout", timeout)
		case took > timeout/2:
			log.Warn(name+" slow", "took", took.Round(time.Millisecond), "timeout", timeout)
		default:
			log.Debug(name+" done", "took", took.Round(time.Millisecond))
		}
	}
	partitions := func() {
		timed("partition maintenance", time.Minute, func(c context.Context) error { return EnsurePartitions(c, pool, time.Now()) })
	}
	rollup := func() {
		timed("flow roll-up", 5*time.Minute, func(c context.Context) error {
			now := time.Now()
			if err := Rollup(c, pool, now.Add(-6*time.Hour), now.AddDate(0, 0, -2)); err != nil && !store.IsCode(err, "57014") {
				return err
			}
			return nil
		})
	}
	retention := func() {
		timed("retention", 30*time.Minute, func(c context.Context) error {
			removed, err := Retention(c, pool, time.Now())
			attrs := make([]any, 0, 2*len(removed))
			for class, n := range removed {
				if n > 0 {
					attrs = append(attrs, class, n)
				}
			}
			if len(attrs) > 0 {
				log.Info("retention removed data", attrs...)
			}
			return err
		})
	}
	partitions()
	rollup()
	retention()
	minute, hour, day := time.NewTicker(time.Minute), time.NewTicker(time.Hour), time.NewTicker(24*time.Hour)
	defer minute.Stop()
	defer hour.Stop()
	defer day.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-minute.C:
			rollup()
		case <-hour.C:
			retention()
		case <-day.C:
			partitions()
		}
	}
}

// ScrubPayloads removes from stored observations what the privacy switches
// of their zone do not allow: process account names (collect_usernames),
// the SNMP contact (collect_snmp_contact) and remote-access accounts
// (collect_access_accounts, also from conversations: ScrubAccounts). Since the fix of F-07 ingest
// scrubs before storing; this cleans evidence stored earlier. It is
// idempotent and returns the number of observations rewritten.
func ScrubPayloads(ctx context.Context, pool *pgxpool.Pool) (int64, error) {
	var total int64
	for _, q := range [...]string{
		`update observations o set payload = jsonb_set(o.payload, '{device,processes}',
				(select jsonb_agg(p - 'user') from jsonb_array_elements(o.payload->'device'->'processes') as p))
			where o.kind = 'device' and jsonb_typeof(o.payload->'device'->'processes') = 'array'
				and jsonb_path_exists(o.payload, '$.device.processes[*].user')
				and not coalesce((select z.collect_usernames from zones z where z.id = o.zone_id), false)`,
		`update observations o set payload = jsonb_set(o.payload, '{device,attributes}',
				(select coalesce(jsonb_agg(a), '[]') from jsonb_array_elements(o.payload->'device'->'attributes') as a
					where a->>'key' <> 'contact'))
			where o.kind = 'device' and o.source = 'snmp' and jsonb_typeof(o.payload->'device'->'attributes') = 'array'
				and jsonb_path_exists(o.payload, '$.device.attributes[*] ? (@.key == "contact")')
				and not coalesce((select z.collect_snmp_contact from zones z where z.id = o.zone_id), false)`,
	} {
		tag, err := pool.Exec(ctx, q)
		if err != nil {
			return total, fmt.Errorf("scrub stored observations: %w", err)
		}
		total += tag.RowsAffected()
	}
	n, err := ScrubAccounts(ctx, pool, "")
	return total + n, err
}

// Execer runs a statement: a pool or a transaction.
type Execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// ScrubAccounts removes remote-access account names from stored evidence
// and conversations where the zone does not allow them
// (collect_access_accounts, F-43): of one zone (switched off by an admin),
// or of every zone that does not allow them when zoneID is empty (at
// migrate time; evidence without a zone counts as not allowed). The
// conversation's zone is its source device's. It returns the rows changed.
func ScrubAccounts(ctx context.Context, q Execer, zoneID string) (int64, error) {
	var zone *string
	if zoneID != "" {
		zone = &zoneID
	}
	var total int64
	for _, s := range [...]string{
		`update observations o set payload = o.payload #- '{conversation,remoteAccessAccount}'
			where o.kind = 'conversation' and o.payload->'conversation' ? 'remoteAccessAccount'
				and case when $1::uuid is null
					then not coalesce((select z.collect_access_accounts from zones z where z.id = o.zone_id), false)
					else o.zone_id = $1 end`,
		`update conversations c set remote_access_account = '' from devices d
			where d.id = c.src_device and c.remote_access_account <> ''
				and case when $1::uuid is null
					then not coalesce((select z.collect_access_accounts from zones z where z.id = d.zone_id), false)
					else d.zone_id = $1 end`,
	} {
		tag, err := q.Exec(ctx, s, zone)
		if err != nil {
			return total, fmt.Errorf("scrub stored accounts: %w", err)
		}
		total += tag.RowsAffected()
	}
	return total, nil
}
