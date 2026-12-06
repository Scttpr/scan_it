package tasks

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"scanit.local/scanit/internal/server/ingest"
	"scanit.local/scanit/internal/server/store"
)

// RetentionClass is one row of the retention table: its default period,
// the bounds an admin may set, and what the retention task removes once a
// row is older than the period.
type RetentionClass struct {
	Name     string
	Default  int // days
	Min, Max int // days, inclusive
	Prunes   string
}

// RetentionClasses lists every class in the order the retention task runs
// them. The defaults are those inserted by the migrations; the bounds keep a
// period long enough for what depends on it (an audit trail of at least six
// months, a merge undoable for a month, a batch resent after a short outage
// not counted twice) and short enough to be a retention at all.
var RetentionClasses = []RetentionClass{
	{"observations", 30, 1, 400, "raw evidence, by arrival time (monthly partitions are dropped)"},
	{"flow_stats_60", 7, 1, 90, "one-minute volumes and the per-collector reports behind them"},
	{"flow_stats_3600", 90, 7, 1095, "hourly volumes"},
	{"flow_stats_86400", 730, 30, 3650, "daily volumes"},
	{"audit_log", 365, 180, 3650, "audit rows; each pruning writes an audit row with the count"},
	{"stale_devices", 365, 30, 3650, "devices not seen since, with everything attached to them"},
	{"stale_conversations", 180, 7, 3650, "conversations not seen since, with their volumes"},
	{"stale_processes", 30, 1, 3650, "processes not seen since"},
	{"stale_services", 180, 7, 3650, "services not seen since"},
	{"stale_software", 180, 7, 3650, "software not seen since"},
	{"stale_external_endpoints", 180, 7, 3650, "external endpoints not seen since that no conversation refers to"},
	{"quarantined_sightings", 30, 1, 365, "sightings held for review, after their last repeat"},
	{"change_events", 180, 7, 3650, "change feed events and their triage"},
	{"device_history", 365, 30, 3650, "closed device state records, after they closed"},
	{"device_coverage", 30, 1, 365, "per-collector freshness rows not refreshed since"},
	{"merge_decisions", 180, 30, 3650, "merges and address moves (with their undo copies); any decision about a device that no longer exists"},
	{"jobs", 180, 7, 3650, "finished jobs, after they finished"},
	{"ingest_batches", 30, 7, 365, "idempotency records of collector batches"},
	{"stale_attributes", 180, 7, 3650, "attribute values not reported since that are not the current value of their key"},
	{"stale_identifiers", 180, 30, 3650, "addresses and names of a device not seen since, except its latest of each kind"},
	{"stale_interfaces", 180, 7, 3650, "interfaces not seen since"},
	{"stale_links", 180, 7, 3650, "physical links not seen since"},
	{"sessions", 1, 1, 90, "sessions, after expiry or revocation"},
	{"known_devices", 1, 1, 90, "known browsers, after expiry"},
	{"enrolment_tokens", 30, 1, 365, "enrolment tokens, after expiry"},
	{"change_expectations", 30, 1, 3650, "change expectations, after their end"},
	{"maintenance_windows", 30, 1, 3650, "one-off maintenance windows, after their end"},
}

// LookupRetentionClass returns the class named name.
func LookupRetentionClass(name string) (RetentionClass, bool) {
	for _, c := range RetentionClasses {
		if c.Name == name {
			return c, true
		}
	}
	return RetentionClass{}, false
}

// ErrRetention is wrapped by the errors of SetRetention a caller can show
// as they are (unknown class, period out of bounds).
var ErrRetention = errors.New("invalid retention")

// ParsePeriod reads a period in days: "30", "30d" or "4w".
func ParsePeriod(s string) (int, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	mult := 1
	switch {
	case strings.HasSuffix(s, "d"):
		s = strings.TrimSuffix(s, "d")
	case strings.HasSuffix(s, "w"):
		s, mult = strings.TrimSuffix(s, "w"), 7
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 || n > 100000 {
		return 0, fmt.Errorf("%w: period %q: give a number of days (30, 30d) or weeks (4w)", ErrRetention, s)
	}
	return n * mult, nil
}

// SetRetention changes the period of a class within its bounds and returns
// the previous one. The caller audits the change.
func SetRetention(ctx context.Context, tx pgx.Tx, class string, days int) (old int, err error) {
	c, ok := LookupRetentionClass(class)
	if !ok {
		return 0, fmt.Errorf("%w: unknown class %q", ErrRetention, class)
	}
	if days < c.Min || days > c.Max {
		return 0, fmt.Errorf("%w: %s must be between %d and %d days", ErrRetention, class, c.Min, c.Max)
	}
	err = tx.QueryRow(ctx, "select days from retention where data_class = $1 for update", class).Scan(&old)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return 0, fmt.Errorf("set retention: %w", err)
	}
	if _, err := tx.Exec(ctx, `insert into retention (data_class, days) values ($1, $2)
		on conflict (data_class) do update set days = excluded.days`, class, days); err != nil {
		return 0, fmt.Errorf("set retention: %w", err)
	}
	return old, nil
}

// RetentionStatus is a class with its current period and what the last run
// of the retention task removed.
type RetentionStatus struct {
	RetentionClass
	Days           int
	LastRun        *time.Time
	LastRemoved    int64
	LastPartitions int64
}

// Querier runs a query: a pool or a transaction.
type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// ListRetention returns every class in run order. A class missing from the
// table (it should not be) is listed with its default and no run.
func ListRetention(ctx context.Context, q Querier) ([]RetentionStatus, error) {
	rows, err := q.Query(ctx, "select data_class, days, last_run, last_removed, last_partitions from retention")
	if err != nil {
		return nil, fmt.Errorf("read retention: %w", err)
	}
	type row struct {
		days    int
		lastRun *time.Time
		removed int64
		parts   int64
	}
	byClass := map[string]row{}
	var class string
	var r row
	if _, err := pgx.ForEachRow(rows, []any{&class, &r.days, &r.lastRun, &r.removed, &r.parts}, func() error {
		byClass[class] = r
		return nil
	}); err != nil {
		return nil, fmt.Errorf("read retention: %w", err)
	}
	out := make([]RetentionStatus, 0, len(RetentionClasses))
	for _, c := range RetentionClasses {
		s := RetentionStatus{RetentionClass: c, Days: c.Default}
		if r, ok := byClass[c.Name]; ok {
			s.Days, s.LastRun, s.LastRemoved, s.LastPartitions = r.days, r.lastRun, r.removed, r.parts
		}
		out = append(out, s)
	}
	return out, nil
}

// Pruned is what one class removed in a run: rows, and monthly partitions
// dropped whole (their rows are not counted).
type Pruned struct {
	Rows       int64
	Partitions int64
}

const (
	// batchRows bounds the rows one statement deletes: each statement is its
	// own short transaction, so retention never holds locks for long.
	batchRows = 5000
	// batchDevices is smaller: every device row cascades to its facts.
	batchDevices = 500
)

// deleteBatched deletes the rows of table that match cond ($1... are args),
// at most batchRows per statement, until none is left. key addresses a row:
// "ctid" for an ordinary table, the primary key of a partitioned one. Only
// constant SQL from this file is passed.
func deleteBatched(ctx context.Context, pool *pgxpool.Pool, table, key, cond string, args ...any) (int64, error) {
	limit := "$" + strconv.Itoa(len(args)+1)
	var q string
	if key == "ctid" {
		q = "delete from " + table + " where ctid = any(array(select ctid from " + table + " where " + cond + " limit " + limit + "))"
	} else {
		q = "delete from " + table + " where (" + key + ") in (select " + key + " from " + table + " where " + cond + " limit " + limit + ")"
	}
	args = append(args, batchRows)
	var total int64
	for {
		tag, err := pool.Exec(ctx, q, args...)
		if err != nil {
			return total, fmt.Errorf("delete from %s: %w", table, err)
		}
		total += tag.RowsAffected()
		if tag.RowsAffected() < batchRows {
			return total, nil
		}
	}
}

// inBatches runs fn, each time in its own transaction, on the next ids that
// sel returns (sel takes args and then a limit), until sel returns fewer
// than n. fn must remove what sel selected. It returns the sum of fn's counts.
func inBatches(ctx context.Context, pool *pgxpool.Pool, sel string, n int, args []any,
	fn func(ctx context.Context, tx pgx.Tx, ids []string) (int64, error),
) (int64, error) {
	args = append(append([]any{}, args...), n)
	var total int64
	for {
		var got int
		err := store.InTx(ctx, pool, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, sel, args...)
			if err != nil {
				return err
			}
			ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil || len(ids) == 0 {
				return err
			}
			got = len(ids)
			c, err := fn(ctx, tx, ids)
			total += c
			return err
		})
		if err != nil {
			return total, err
		}
		if got < n {
			return total, nil
		}
	}
}

// retentionRun removes what one class keeps no longer than cutoff.
type retentionRun func(ctx context.Context, pool *pgxpool.Pool, cutoff time.Time) (Pruned, error)

// expire is a run that deletes the rows of one ordinary table matching cond
// ($1 is the cutoff).
func expire(table, cond string) retentionRun {
	return func(ctx context.Context, pool *pgxpool.Pool, cutoff time.Time) (Pruned, error) {
		n, err := deleteBatched(ctx, pool, table, "ctid", cond, cutoff)
		return Pruned{Rows: n}, err
	}
}

// retentionRuns maps each class to what it removes. Partitions of
// flow_stats are dropped after the three granularities (Retention).
var retentionRuns = map[string]retentionRun{
	"observations": func(ctx context.Context, pool *pgxpool.Pool, c time.Time) (Pruned, error) {
		parts, err := dropPartitions(ctx, pool, "observations", c)
		if err != nil {
			return Pruned{Partitions: parts}, err
		}
		n, err := deleteBatched(ctx, pool, "observations", "received_at, id", "received_at < $1", c)
		return Pruned{Rows: n, Partitions: parts}, err
	},
	"flow_stats_60": func(ctx context.Context, pool *pgxpool.Pool, c time.Time) (Pruned, error) {
		n, err := deleteBatched(ctx, pool, "flow_stats", "conversation_id, granularity, bucket", "granularity = 60 and bucket < $1", c)
		if err != nil {
			return Pruned{Rows: n}, err
		}
		// the per-collector reports are minutes too
		m, err := deleteBatched(ctx, pool, "flow_stats_src", "conversation_id, bucket, source_class, collector_id", "bucket < $1", c)
		return Pruned{Rows: n + m}, err
	},
	"flow_stats_3600": func(ctx context.Context, pool *pgxpool.Pool, c time.Time) (Pruned, error) {
		n, err := deleteBatched(ctx, pool, "flow_stats", "conversation_id, granularity, bucket", "granularity = 3600 and bucket < $1", c)
		return Pruned{Rows: n}, err
	},
	"flow_stats_86400": func(ctx context.Context, pool *pgxpool.Pool, c time.Time) (Pruned, error) {
		n, err := deleteBatched(ctx, pool, "flow_stats", "conversation_id, granularity, bucket", "granularity = 86400 and bucket < $1", c)
		return Pruned{Rows: n}, err
	},
	// The audit log is never pruned silently: the pruning itself is audited.
	"audit_log": func(ctx context.Context, pool *pgxpool.Pool, c time.Time) (Pruned, error) {
		n, err := deleteBatched(ctx, pool, "audit_log", "ctid", "at < $1", c)
		if n > 0 {
			if _, aerr := pool.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ('retention', 'retention.audit_pruned', 'audit_log', $1)`,
				map[string]any{"removed": n, "before": c.UTC().Format(time.RFC3339)}); aerr != nil {
				err = errors.Join(err, fmt.Errorf("audit the pruning: %w", aerr))
			}
		}
		return Pruned{Rows: n}, err
	},
	"stale_devices": func(ctx context.Context, pool *pgxpool.Pool, c time.Time) (Pruned, error) {
		n, err := inBatches(ctx, pool, "select id::text from devices where last_seen < $1 limit $2", batchDevices, []any{c},
			func(ctx context.Context, tx pgx.Tx, ids []string) (int64, error) {
				r, err := ingest.DeleteDevices(ctx, tx, ids)
				return r.Devices, err
			})
		return Pruned{Rows: n}, err
	},
	"change_events": func(ctx context.Context, pool *pgxpool.Pool, c time.Time) (Pruned, error) {
		parts, err := dropPartitions(ctx, pool, "change_events", c)
		if err != nil {
			return Pruned{Partitions: parts}, err
		}
		n, err := deleteBatched(ctx, pool, "change_events", "recorded_at, id", "recorded_at < $1", c)
		if err != nil {
			return Pruned{Rows: n, Partitions: parts}, err
		}
		m, err := deleteBatched(ctx, pool, "change_triage", "ctid", "event_recorded_at < $1", c)
		return Pruned{Rows: n + m, Partitions: parts}, err
	},
	"device_history":  expire("device_history", "valid_to < $1"), // the open row stays
	"device_coverage": expire("device_coverage", "last_seen < $1"),
	// Merges and address moves age out (privacy G7), with the copies of
	// attribute values an undo needs. A human split or pin stays while both
	// devices exist, because it stops them from being merged again; any
	// decision about a device that no longer exists goes.
	"merge_decisions": func(ctx context.Context, pool *pgxpool.Pool, c time.Time) (Pruned, error) {
		n, err := deleteBatched(ctx, pool, "merge_decisions", "ctid", "action in ('merge', 'move') and created_at < $1", c)
		if err != nil {
			return Pruned{Rows: n}, err
		}
		m, err := deleteBatched(ctx, pool, "merge_decisions", "ctid", `not exists (select 1 from devices d where d.id = merge_decisions.device_a)
			or (device_b is not null and not exists (select 1 from devices d where d.id = merge_decisions.device_b))`)
		return Pruned{Rows: n + m}, err
	},
	"stale_conversations": func(ctx context.Context, pool *pgxpool.Pool, c time.Time) (Pruned, error) {
		n, err := inBatches(ctx, pool, "select id::text from conversations where last_seen < $1 limit $2", 1000, []any{c},
			func(ctx context.Context, tx pgx.Tx, ids []string) (int64, error) {
				r, err := ingest.DeleteConversations(ctx, tx, ids)
				return r.Conv, err
			})
		return Pruned{Rows: n}, err
	},
	"stale_processes":          expire("processes", "last_seen < $1"),
	"stale_services":           expire("services", "last_seen < $1"),
	"stale_software":           expire("software", "last_seen < $1"),
	"stale_external_endpoints": expire("external_endpoints", "last_seen < $1 and not exists (select 1 from conversations c where c.dst_external = external_endpoints.id)"),
	// Sightings waiting for review hold raw evidence (the sighting itself):
	// they go with their last repeat, whether resolved or not.
	"quarantined_sightings": expire("quarantined_sightings", "last_seen < $1"),
	"jobs":                  expire("jobs", "finished_at < $1 and status in ('succeeded', 'failed', 'rejected')"),
	"ingest_batches":        expire("ingest_batches", "received_at < $1"),
	"stale_attributes":      perSite("attributes", "t.observed_at < $2", pruneAttributes),
	"stale_identifiers":     perSite("identifiers", "t.last_seen < $2 and t.kind in ('ip', 'hostname', 'fqdn')", pruneIdentifiers),
	"stale_interfaces":      expire("interfaces", "last_seen < $1"),
	"stale_links":           expire("physical_links", "last_seen < $1"),
	"sessions":              expire("sessions", "expires_at < $1 or revoked_at < $1"),
	"known_devices":         expire("known_devices", "expires_at < $1"),
	"enrolment_tokens":      expire("enrolment_tokens", "expires_at < $1"),
	"change_expectations":   expire("change_expectations", "ends_at < $1"),
	"maintenance_windows":   expire("maintenance_windows", "days = 0 and ends_at < $1"), // weekly windows never end
}

// siteBatch is how many devices one batch of perSite looks at.
const siteBatch = 500

// perSite walks, site by site and in device id order, the devices that have
// a row matching stale in table (a per-device table aliased t; $2 is the
// cutoff), siteBatch devices per transaction, under the site lock
// (ingest.LockSite) so the facts compared cannot change underneath. prune
// removes what it must from those devices and returns the count.
func perSite(table, stale string, prune func(ctx context.Context, tx pgx.Tx, devices []string, cutoff time.Time) (int64, error)) retentionRun {
	return func(ctx context.Context, pool *pgxpool.Pool, c time.Time) (Pruned, error) {
		rows, err := pool.Query(ctx, "select id::text from sites order by id")
		if err != nil {
			return Pruned{}, err
		}
		sites, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return Pruned{}, err
		}
		next := `select distinct t.device_id::text from ` + table + ` t join devices d on d.id = t.device_id
			where d.site_id = $1 and ` + stale + ` and t.device_id > $3::uuid order by 1 limit $4`
		var total int64
		for _, site := range sites {
			after := "00000000-0000-0000-0000-000000000000"
			for after != "" {
				err := store.InTx(ctx, pool, func(tx pgx.Tx) error {
					if err := ingest.LockSite(ctx, tx, site); err != nil {
						return err
					}
					devices, err := ids(ctx, tx, next, site, c, after, siteBatch)
					if err != nil || len(devices) == 0 {
						after = ""
						return err
					}
					after = ""
					if len(devices) == siteBatch {
						after = devices[len(devices)-1]
					}
					n, err := prune(ctx, tx, devices, c)
					total += n
					return err
				})
				if err != nil {
					return Pruned{Rows: total}, err
				}
			}
		}
		return Pruned{Rows: total}, nil
	}
}

func ids(ctx context.Context, tx pgx.Tx, q string, args ...any) ([]string, error) {
	rows, err := tx.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// pruneAttributes removes the attribute values of devices not reported
// since cutoff that are not the current value of their key (the first by
// ingest.FactRankSQL, which the device row shows): a superseded or outvoted
// value. The current value stays with the device, however old, so the
// inventory is unchanged and the device needs no refresh.
func pruneAttributes(ctx context.Context, tx pgx.Tx, devices []string, cutoff time.Time) (int64, error) {
	tag, err := tx.Exec(ctx, `delete from attributes t using (
		select device_id, key, source, collector_id from (
			select a.device_id, a.key, a.source, a.collector_id, a.observed_at,
				row_number() over (partition by a.device_id, a.key order by `+ingest.FactRankSQL+`) as rn
			from attributes a join devices d on d.id = a.device_id left join collectors c on c.id = a.collector_id
			where a.device_id = any($1::uuid[])
		) r where rn > 1 and observed_at < $2
	) x where (t.device_id, t.key, t.source, t.collector_id) = (x.device_id, x.key, x.source, x.collector_id)
		and t.observed_at < $2`, devices, cutoff)
	if err != nil {
		return 0, fmt.Errorf("prune attributes: %w", err)
	}
	return tag.RowsAffected(), nil
}

// pruneIdentifiers removes the addresses, host names and FQDNs of devices
// not seen since cutoff, except the latest of each kind (the one the device
// row shows). Strong identifiers (agent id, serial, MAC) stay with the
// device. The devices are refreshed: their search text drops the old values.
func pruneIdentifiers(ctx context.Context, tx pgx.Tx, devices []string, cutoff time.Time) (int64, error) {
	rows, err := tx.Query(ctx, `delete from identifiers where id in (
		select id from (
			select id, last_seen, row_number() over (partition by device_id, kind order by last_seen desc, id desc) as rn
			from identifiers where device_id = any($1::uuid[]) and kind in ('ip', 'hostname', 'fqdn')
		) r where rn > 1 and last_seen < $2)
		returning device_id::text`, devices, cutoff)
	if err != nil {
		return 0, fmt.Errorf("prune identifiers: %w", err)
	}
	gone, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, fmt.Errorf("prune identifiers: %w", err)
	}
	changed := map[string]struct{}{}
	refresh := make([]string, 0, len(gone))
	for _, d := range gone {
		if _, ok := changed[d]; !ok {
			changed[d] = struct{}{}
			refresh = append(refresh, d)
		}
	}
	if err := ingest.RefreshDevices(ctx, tx, refresh); err != nil {
		return 0, err
	}
	return int64(len(gone)), nil
}

// Retention enforces the retention table and returns what each class
// removed. Each class that ran without error records its run in the table
// (last_run, last_removed, last_partitions); a failing class does not stop
// the others.
func Retention(ctx context.Context, pool *pgxpool.Pool, now time.Time) (map[string]Pruned, error) {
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
	pruned := map[string]Pruned{}
	failed := map[string]bool{}
	var errs []error
	for _, c := range RetentionClasses {
		d, ok := days[c.Name]
		run := retentionRuns[c.Name]
		if !ok || d <= 0 || run == nil {
			continue
		}
		p, err := run(ctx, pool, now.AddDate(0, 0, -d))
		pruned[c.Name] = p
		if err != nil {
			failed[c.Name] = true
			errs = append(errs, fmt.Errorf("retention %s: %w", c.Name, err))
		}
	}
	// flow_stats partitions go once every granularity has expired them; a
	// granularity without a period keeps them all. They count for the class
	// with the longest period.
	oldest, longest := now, ""
	for _, g := range [...]string{"flow_stats_60", "flow_stats_3600", "flow_stats_86400"} {
		d, ok := days[g]
		if !ok || d <= 0 {
			longest = ""
			break
		}
		if c := now.AddDate(0, 0, -d); !c.After(oldest) {
			oldest, longest = c, g
		}
	}
	if longest != "" {
		dropped, err := dropPartitions(ctx, pool, "flow_stats", oldest)
		p := pruned[longest]
		p.Partitions += dropped
		pruned[longest] = p
		if err != nil {
			failed[longest] = true
			errs = append(errs, err)
		}
	}
	for class, p := range pruned {
		if failed[class] {
			continue
		}
		if _, err := pool.Exec(ctx, "update retention set last_run = $2, last_removed = $3, last_partitions = $4 where data_class = $1",
			class, now, p.Rows, p.Partitions); err != nil {
			errs = append(errs, fmt.Errorf("record retention run of %s: %w", class, err))
		}
	}
	return pruned, errors.Join(errs...)
}
