// Package purge deletes what one collector contributed, or one device with
// its evidence (right to erasure).
//
// A purge is planned first, from one consistent snapshot: the plan's counts
// are what a dry run shows and what the execution removes when nothing
// changes in between. The execution works in batches, each in its own short
// transaction under the site lock (ingest.LockSite), so ingest keeps
// running; every batch checks its rows again, so a row another collector
// reported in the meantime is kept.
package purge

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"scanit.local/scanit/internal/server/ingest"
	"scanit.local/scanit/internal/server/store"
)

// Counts is what a purge removes (or would remove), per class. Classes
// ending in "_kept" are rows that stay but lose the purged contribution.
type Counts map[string]int64

// Classes is the order in which counts are shown.
var Classes = []string{
	"observations", "flow_reports", "flow_buckets", "conversations", "conversations_kept",
	"physical_links", "physical_links_kept", "attributes", "interfaces", "services", "software", "processes",
	"external_facts", "external_endpoints", "quarantined_sightings", "device_coverage", "jobs", "ingest_batches",
	"change_events", "merge_decisions", "merge_candidates", "device_history", "identifiers", "devices", "devices_kept",
}

// Total is the number of rows removed (the "_kept" classes excluded).
func (c Counts) Total() int64 {
	var n int64
	for k, v := range c {
		if len(k) < 5 || k[len(k)-5:] != "_kept" {
			n += v
		}
	}
	return n
}

const (
	chunk      = 500
	chunkRows  = 5000
	obsWindow  = 24 * time.Hour
	snapshotTx = pgx.RepeatableRead
)

// ErrNotRevoked is returned for a collector that is not revoked: it would
// send its data again.
var ErrNotRevoked = errors.New("the collector is not revoked")

// ErrMerged is returned for a device that was merged into another: its
// data lives on the survivor.
var ErrMerged = errors.New("the device was merged into another")

// ErrNotFound is returned for an unknown collector or device.
var ErrNotFound = errors.New("not found")

// readOnly runs fn in one repeatable-read, read-only transaction.
func readOnly(ctx context.Context, pool *pgxpool.Pool, fn func(pgx.Tx) error) error {
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: snapshotTx, AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	return fn(tx)
}

// ids collects one text column.
func ids(ctx context.Context, tx pgx.Tx, q string, args ...any) ([]string, error) {
	rows, err := tx.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// count runs a count(*) query.
func count(ctx context.Context, tx pgx.Tx, q string, args ...any) (int64, error) {
	var n int64
	err := tx.QueryRow(ctx, q, args...).Scan(&n)
	return n, err
}

// chunks calls fn on consecutive slices of at most n ids.
func chunks(list []string, n int, fn func([]string) error) error {
	for len(list) > 0 {
		k := min(n, len(list))
		if err := fn(list[:k]); err != nil {
			return err
		}
		list = list[k:]
	}
	return nil
}

// locked runs fn in a transaction holding the site lock.
func locked(ctx context.Context, pool *pgxpool.Pool, site string, fn func(pgx.Tx) error) error {
	return store.InTx(ctx, pool, func(tx pgx.Tx) error {
		if err := ingest.LockSite(ctx, tx, site); err != nil {
			return err
		}
		return fn(tx)
	})
}

// repeatLocked runs a delete (or update) under the site lock until it
// affects fewer than chunkRows rows; q takes args and then a limit.
func repeatLocked(ctx context.Context, pool *pgxpool.Pool, site, q string, args ...any) (int64, error) {
	args = append(args, chunkRows)
	var total int64
	for {
		var n int64
		err := locked(ctx, pool, site, func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, q, args...)
			n = tag.RowsAffected()
			return err
		})
		total += n
		if err != nil || n < chunkRows {
			return total, err
		}
	}
}

// withMerged adds the devices merged into the given ones (one level:
// merges are flattened).
func withMerged(ctx context.Context, tx pgx.Tx, devices []string) ([]string, error) {
	var all []string
	err := tx.QueryRow(ctx, `select ($1::uuid[] || coalesce(array_agg(id), '{}'))::text[] from devices
		where merged_into = any($1::uuid[])`, devices).Scan(&all)
	return all, err
}

// deleteConversations removes conversations (with their volumes and change
// events) in batches under the site lock; keep is an optional extra
// condition each batch checks again ($2 is the collector).
func deleteConversations(ctx context.Context, pool *pgxpool.Pool, site string, convs []string, keep string, arg any, c Counts) error {
	return chunks(convs, chunk, func(part []string) error {
		return locked(ctx, pool, site, func(tx pgx.Tx) error {
			q, args := "select id::text from conversations where id = any($1::uuid[])", []any{part}
			if keep != "" {
				q, args = q+" and "+keep, append(args, arg)
			}
			still, err := ids(ctx, tx, q, args...)
			if err != nil || len(still) == 0 {
				return err
			}
			r, err := ingest.DeleteConversations(ctx, tx, still)
			c["change_events"] += r.ChangeEvents
			c["flow_reports"] += r.FlowReports
			c["flow_buckets"] += r.FlowBuckets
			c["conversations"] += r.Conv
			return err
		})
	})
}
