package ingest

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Removed counts the rows a removal deleted, per table.
type Removed struct {
	Devices      int64 // device rows, including those merged into them
	ChangeEvents int64
	FlowReports  int64 // flow_stats_src
	FlowBuckets  int64 // flow_stats, every granularity
	Conv         int64 // conversations
}

// DeleteDevices removes devices with the rows that have no foreign key to
// them (the volumes of their conversations, change events) and the rows of
// the devices merged into them, which would otherwise come back to life
// (the foreign key sets merged_into to null). Everything else attached to a
// device goes by foreign key. Merges are flattened (MergeDevices redirects
// earlier merges), so one level finds every merged row. The caller holds
// the site lock when ingest may be running.
func DeleteDevices(ctx context.Context, tx pgx.Tx, ids []string) (Removed, error) {
	var r Removed
	if len(ids) == 0 {
		return r, nil
	}
	if err := tx.QueryRow(ctx, `select ($1::uuid[] || coalesce(array_agg(id), '{}'))::text[] from devices
		where merged_into = any($1::uuid[])`, ids).Scan(&ids); err != nil {
		return r, fmt.Errorf("delete devices: %w", err)
	}
	convs := `select id from conversations where src_device = any($1::uuid[]) or dst_device = any($1::uuid[])`
	for _, s := range [...]struct {
		q string
		n *int64
	}{
		{`delete from change_events where device_id = any($1::uuid[]) or peer_device_id = any($1::uuid[])
			or conversation_id in (` + convs + `)`, &r.ChangeEvents},
		{`delete from flow_stats_src where conversation_id in (` + convs + `)`, &r.FlowReports},
		{`delete from flow_stats where conversation_id in (` + convs + `)`, &r.FlowBuckets},
		{`delete from conversations where src_device = any($1::uuid[]) or dst_device = any($1::uuid[])`, &r.Conv},
		{`delete from devices where id = any($1::uuid[])`, &r.Devices},
	} {
		tag, err := tx.Exec(ctx, s.q, ids)
		if err != nil {
			return r, fmt.Errorf("delete devices: %w", err)
		}
		*s.n = tag.RowsAffected()
	}
	return r, nil
}

// DeleteConversations removes conversations with their volumes (flow_stats
// has no foreign key: it is partitioned) and their change events.
func DeleteConversations(ctx context.Context, tx pgx.Tx, ids []string) (Removed, error) {
	var r Removed
	for _, s := range [...]struct {
		q string
		n *int64
	}{
		{"delete from change_events where conversation_id = any($1::uuid[])", &r.ChangeEvents},
		{"delete from flow_stats_src where conversation_id = any($1::uuid[])", &r.FlowReports},
		{"delete from flow_stats where conversation_id = any($1::uuid[])", &r.FlowBuckets},
		{"delete from conversations where id = any($1::uuid[])", &r.Conv},
	} {
		tag, err := tx.Exec(ctx, s.q, ids)
		if err != nil {
			return r, fmt.Errorf("delete conversations: %w", err)
		}
		*s.n = tag.RowsAffected()
	}
	return r, nil
}

// RederiveVolumes derives the chosen volumes of the given (conversation,
// minute) keys again after source reports were removed: a minute with
// reports left is derived from them, a minute without any loses its row, and
// the hourly and daily roll-ups follow either way. The caller holds the site
// lock.
func RederiveVolumes(ctx context.Context, tx pgx.Tx, convs []string, buckets []time.Time) error {
	if len(convs) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `with k as (
			select distinct id, bucket from unnest($1::uuid[], $2::timestamptz[]) as k(id, bucket)
		), gone as (
			delete from flow_stats f using k
			where f.conversation_id = k.id and f.granularity = 60 and f.bucket = k.bucket
				and not exists (select 1 from flow_stats_src s where s.conversation_id = k.id and s.bucket = k.bucket)
			returning f.conversation_id, f.bucket, f.bytes_out, f.bytes_in, f.packets, f.flows
		), up as (
			select conversation_id, date_trunc('hour', bucket, 'UTC') as bucket, 3600 as granularity,
				sum(bytes_out)::bigint as bo, sum(bytes_in)::bigint as bi, sum(packets)::bigint as pk, sum(flows)::bigint as fl
			from gone group by 1, 2
			union all
			select conversation_id, date_trunc('day', bucket, 'UTC'), 86400,
				sum(bytes_out)::bigint, sum(bytes_in)::bigint, sum(packets)::bigint, sum(flows)::bigint
			from gone group by 1, 2
		)
		update flow_stats f set bytes_out = greatest(f.bytes_out - up.bo, 0), bytes_in = greatest(f.bytes_in - up.bi, 0),
			packets = greatest(f.packets - up.pk, 0), flows = greatest(f.flows - up.fl, 0)
		from up where f.conversation_id = up.conversation_id and f.granularity = up.granularity and f.bucket = up.bucket`,
		convs, buckets); err != nil {
		return fmt.Errorf("drop flow buckets: %w", err)
	}
	if _, err := tx.Exec(ctx, resolveVolumesSQL, convs, buckets); err != nil {
		return fmt.Errorf("derive flow buckets: %w", err)
	}
	return nil
}

// RederiveExternals derives the shown values of external endpoints again
// from the facts that remain (after facts were removed): unlike the refresh
// on ingest, a value no fact supports any more is cleared, not kept.
func RederiveExternals(ctx context.Context, tx pgx.Tx, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	field := func(col, cond string) string {
		return `(select f.` + col + ` from external_facts f left join collectors c on c.id = f.collector_id
			where f.external_id = e.id and ` + cond + ` order by ` + externalRankSQL + ` limit 1)`
	}
	if _, err := tx.Exec(ctx, `update external_endpoints e set
			domain = coalesce(`+field("domain", "f.domain <> ''")+`, ''),
			asn = `+field("asn", "f.asn is not null")+`,
			as_org = coalesce(`+field("as_org", "f.as_org <> ''")+`, ''),
			country = coalesce(`+field("country", "f.country <> ''")+`, ''),
			category = coalesce(`+field("category", "f.category <> ''")+`, 'unknown')
		where e.id = any($1::uuid[])`, ids); err != nil {
		return fmt.Errorf("derive external endpoints: %w", err)
	}
	return nil
}
