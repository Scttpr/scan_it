package ingest

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// Source classes of volumes, best first. When several sources report the
// same traffic, each minute shows the volume of the best class present;
// within it, among the collectors with authority over the zone of an
// internal end of the conversation (all of them when none has), the median
// report (the lower one of an even count), so that one collector cannot
// inflate a minute (F-46). Volumes are never added up across sources (flow
// export and the sensor seeing the same packets).
const (
	classDecoded = 1 // a passive sensor or a host agent: counted from the packets or sockets
	classExport  = 2 // unsampled flow export, firewall and VPN logs, imports
	classSampled = 3 // estimates scaled from sampled traffic
)

// volumeClass is the class of a conversation sighting's counters. It
// depends on what the collector was enrolled as, not on what it claims: a
// collector reports a decoded sensor count only with the sensor mode (zeek)
// or the agent mode (agent); anything sampled is an estimate whatever else.
func (c Collector) volumeClass(source string, sampled, presenceOnly bool) int16 {
	if sampled || presenceOnly { // estimates, and "seen at least once" without counters
		return classSampled
	}
	modes := c.allowedModes()
	switch source {
	case "zeek":
		if modes == nil || slices.Contains(modes, "sensor") {
			return classDecoded
		}
	case "agent":
		if modes == nil || slices.Contains(modes, "agent") {
			return classDecoded
		}
	}
	return classExport
}

// resolveVolumesSQL derives the flow_stats minutes of the given
// (conversation, minute) keys from flow_stats_src and carries the change of
// each minute into the hourly and daily roll-ups, so these stay the sum of
// the chosen minutes. All CTEs read the rows as they were before the
// statement: "old" is the previous chosen value.
const resolveVolumesSQL = `with k as (
		select distinct id, bucket from unnest($1::uuid[], $2::timestamptz[]) as k(id, bucket)
	), cand as (
		-- the reports of the best class present; auth: the collector has
		-- authority over the zone of an internal end (or is site-wide)
		select * from (
			select s.conversation_id as id, s.bucket, s.source_class, s.collector_id,
				s.bytes_out as bo, s.bytes_in as bi, s.packets as pk, s.flows as fl,
				(col.zone_id is null or col.zone_id = sd.zone_id or col.zone_id = dd.zone_id) as auth,
				min(s.source_class) over (partition by s.conversation_id, s.bucket) as best_class
			from flow_stats_src s join k on k.id = s.conversation_id and k.bucket = s.bucket
			left join collectors col on col.id = s.collector_id
			left join conversations cv on cv.id = s.conversation_id
			left join devices sd on sd.id = cv.src_device
			left join devices dd on dd.id = cv.dst_device) x
		where source_class = best_class
	), ranked as (
		-- the collectors with authority when there are any, otherwise all;
		-- among them the (lower) median report: one collector cannot inflate
		-- a minute alone (F-46)
		select *, row_number() over w as rn, count(*) over (partition by id, bucket) as n
		from (select *, bool_or(auth) over (partition by id, bucket) as any_auth from cand) y
		where auth or not any_auth
		window w as (partition by id, bucket order by bo + bi, collector_id)
	), best as (
		select id, bucket, source_class = 3 as sampled, bo, bi, pk, fl from ranked where rn = (n + 1) / 2
	), d as (
		select b.id, b.bucket, b.sampled,
			b.bo - coalesce(o.bytes_out, 0) as bo, b.bi - coalesce(o.bytes_in, 0) as bi,
			b.pk - coalesce(o.packets, 0) as pk, b.fl - coalesce(o.flows, 0) as fl
		from best b left join flow_stats o on o.conversation_id = b.id and o.granularity = 60 and o.bucket = b.bucket
	), minute as (
		insert into flow_stats as f (conversation_id, bucket, granularity, bytes_out, bytes_in, packets, flows, sampled)
		select id, bucket, 60, bo, bi, pk, fl, sampled from best
		on conflict (conversation_id, granularity, bucket) do update set
			bytes_out = excluded.bytes_out, bytes_in = excluded.bytes_in, packets = excluded.packets, flows = excluded.flows,
			sampled = excluded.sampled
	)
	insert into flow_stats as f (conversation_id, bucket, granularity, bytes_out, bytes_in, packets, flows, sampled)
	select id, date_trunc('hour', bucket, 'UTC'), 3600, sum(bo)::bigint, sum(bi)::bigint, sum(pk)::bigint, sum(fl)::bigint, bool_or(sampled)
	from d group by 1, 2
	union all
	select id, date_trunc('day', bucket, 'UTC'), 86400, sum(bo)::bigint, sum(bi)::bigint, sum(pk)::bigint, sum(fl)::bigint, bool_or(sampled)
	from d group by 1, 2
	on conflict (conversation_id, granularity, bucket) do update set
		bytes_out = f.bytes_out + excluded.bytes_out, bytes_in = f.bytes_in + excluded.bytes_in,
		packets = f.packets + excluded.packets, flows = f.flows + excluded.flows, sampled = f.sampled or excluded.sampled`

// flushVolumes stores what this collector reported per class and minute
// (added to its earlier reports of the same minute) and re-derives the
// chosen volumes of those minutes.
func (b *batch) flushVolumes(ctx context.Context) error {
	if len(b.flows) == 0 {
		return nil
	}
	n := len(b.flows)
	ids, buckets, classes := make([]string, 0, n), make([]time.Time, 0, n), make([]int16, 0, n)
	bo, bi, pk, fl := make([]int64, 0, n), make([]int64, 0, n), make([]int64, 0, n), make([]int64, 0, n)
	for k, f := range b.flows {
		ids, buckets, classes = append(ids, k.conv), append(buckets, time.Unix(k.bucket, 0).UTC()), append(classes, k.class)
		bo, bi, pk, fl = append(bo, f.bytesOut), append(bi, f.bytesIn), append(pk, f.packets), append(fl, f.flows)
	}
	if _, err := b.tx.Exec(ctx, `insert into flow_stats_src as s (conversation_id, bucket, source_class, collector_id, bytes_out, bytes_in, packets, flows)
		select id, bucket, class, $7, bo, bi, pk, fl
		from unnest($1::uuid[], $2::timestamptz[], $8::smallint[], $3::bigint[], $4::bigint[], $5::bigint[], $6::bigint[])
			as t(id, bucket, class, bo, bi, pk, fl)
		on conflict (conversation_id, bucket, source_class, collector_id) do update set
			bytes_out = s.bytes_out + excluded.bytes_out, bytes_in = s.bytes_in + excluded.bytes_in,
			packets = s.packets + excluded.packets, flows = s.flows + excluded.flows`,
		ids, buckets, bo, bi, pk, fl, b.col.ID, classes); err != nil {
		return fmt.Errorf("store flow reports: %w", err)
	}
	if _, err := b.tx.Exec(ctx, resolveVolumesSQL, ids, buckets); err != nil {
		return fmt.Errorf("derive flow buckets: %w", err)
	}
	b.flows = map[flowKey]*flowAgg{}
	return nil
}

// ResolveConversationVolumes re-derives every minute of a conversation that
// still has source reports (after a merge moved reports onto it).
func ResolveConversationVolumes(ctx context.Context, tx pgx.Tx, conv string) error {
	rows, err := tx.Query(ctx, "select distinct bucket from flow_stats_src where conversation_id = $1", conv)
	if err != nil {
		return fmt.Errorf("resolve volumes: %w", err)
	}
	buckets, err := pgx.CollectRows(rows, pgx.RowTo[time.Time])
	if err != nil {
		return fmt.Errorf("resolve volumes: %w", err)
	}
	if len(buckets) == 0 {
		return nil
	}
	ids := make([]string, len(buckets))
	for i := range ids {
		ids[i] = conv
	}
	if _, err := tx.Exec(ctx, resolveVolumesSQL, ids, buckets); err != nil {
		return fmt.Errorf("resolve volumes: %w", err)
	}
	return nil
}
