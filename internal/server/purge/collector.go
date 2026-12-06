package purge

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"scanit.local/scanit/internal/server/ingest"
)

// CollectorInfo is one collector to purge.
type CollectorInfo struct {
	ID, Name, Site string
}

// FindCollector resolves a collector by id, or by name (within site when
// given). A name used by several collectors is an error that lists them.
func FindCollector(ctx context.Context, pool *pgxpool.Pool, idOrName, site string) (CollectorInfo, bool, error) {
	rows, err := pool.Query(ctx, `select c.id::text, c.name, c.site_id::text, c.revoked_at is not null from collectors c
		join sites s on s.id = c.site_id
		where (c.id::text = $1 or c.name = $1) and ($2 = '' or s.name = $2) order by c.enrolled_at`, idOrName, site)
	if err != nil {
		return CollectorInfo{}, false, err
	}
	type row struct {
		c       CollectorInfo
		revoked bool
	}
	found, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
		var x row
		return x, r.Scan(&x.c.ID, &x.c.Name, &x.c.Site, &x.revoked)
	})
	if err != nil {
		return CollectorInfo{}, false, err
	}
	switch len(found) {
	case 0:
		return CollectorInfo{}, false, fmt.Errorf("collector %q: %w", idOrName, ErrNotFound)
	case 1:
		return found[0].c, found[0].revoked, nil
	}
	list := ""
	for _, f := range found {
		list += "\n  " + f.c.ID
	}
	return CollectorInfo{}, false, fmt.Errorf("%d collectors are named %q; give the id (or --site):%s", len(found), idOrName, list)
}

// collectorPlan is what a collector purge touches, read from one snapshot.
type collectorPlan struct {
	col CollectorInfo
	// conversations and links only this collector reported, and those
	// others reported too
	convs, sharedConvs, links, sharedLinks []string
	// conversations that keep volume reports of this collector
	reportConvs []string
	// live devices with something of this collector, and those of them
	// left without any other evidence
	affected, doomed []string
	// doomed devices with the devices merged into them
	doomedAll []string
	externals []string // external endpoints it described or talked to
	sources   []string // source names it reported
	counts    Counts
}

// noOtherEvidenceSQL keeps the devices of $1 (live ones) that have nothing
// but what collector $2 reported: no fact, inventory row, edge or raw
// evidence from anyone else. Identifiers carry no provenance and do not
// count; neither do edges of unknown provenance (recorded before migration
// 0015): those keep their devices.
const noOtherEvidenceSQL = `select d.id::text from devices d where d.id = any($1::uuid[]) and d.merged_into is null
	and not exists (select 1 from attributes x where x.device_id = d.id and x.collector_id <> $2)
	and not exists (select 1 from interfaces x where x.device_id = d.id and x.collector_id is distinct from $2)
	and not exists (select 1 from services x where x.device_id = d.id and x.collector_id is distinct from $2)
	and not exists (select 1 from software x where x.device_id = d.id and x.collector_id is distinct from $2)
	and not exists (select 1 from processes x where x.device_id = d.id and x.collector_id is distinct from $2)
	and not exists (select 1 from physical_links l where (l.a_device = d.id or l.b_device = d.id) and l.collectors <> array[$2::uuid])
	and not exists (select 1 from conversations c where (c.src_device = d.id or c.dst_device = d.id) and c.collectors <> array[$2::uuid])
	and not exists (select 1 from observations o where o.device_id = d.id and o.collector_id <> $2)`

// inventoryTables are the per-device tables whose rows carry the collector
// that reported them last.
var inventoryTables = [...]string{"interfaces", "services", "software", "processes"}

func planCollector(ctx context.Context, tx pgx.Tx, col CollectorInfo) (*collectorPlan, error) {
	p := &collectorPlan{col: col, counts: Counts{}}
	x := col.ID
	var err error
	if p.convs, err = ids(ctx, tx, "select id::text from conversations where collectors = array[$1::uuid] order by id", x); err != nil {
		return nil, err
	}
	if p.sharedConvs, err = ids(ctx, tx, "select id::text from conversations where $1::uuid = any(collectors) and collectors <> array[$1::uuid] order by id", x); err != nil {
		return nil, err
	}
	if p.reportConvs, err = ids(ctx, tx, `select distinct s.conversation_id::text from flow_stats_src s
		where s.collector_id = $1 and not exists (select 1 from conversations c where c.id = s.conversation_id and c.collectors = array[$1::uuid])`, x); err != nil {
		return nil, err
	}
	if p.links, err = ids(ctx, tx, "select id::text from physical_links where collectors = array[$1::uuid] order by id", x); err != nil {
		return nil, err
	}
	if p.sharedLinks, err = ids(ctx, tx, "select id::text from physical_links where $1::uuid = any(collectors) and collectors <> array[$1::uuid] order by id", x); err != nil {
		return nil, err
	}
	if p.affected, err = ids(ctx, tx, `select distinct coalesce(d.merged_into, d.id)::text from devices d where d.id in (
			select device_id from attributes where collector_id = $1
			union select device_id from interfaces where collector_id = $1
			union select device_id from services where collector_id = $1
			union select device_id from software where collector_id = $1
			union select device_id from processes where collector_id = $1
			union select device_id from observations where collector_id = $1 and device_id is not null
			union select src_device from conversations where collectors = array[$1::uuid]
			union select dst_device from conversations where collectors = array[$1::uuid] and dst_device is not null
			union select a_device from physical_links where collectors = array[$1::uuid]
			union select b_device from physical_links where collectors = array[$1::uuid])`, x); err != nil {
		return nil, err
	}
	if p.doomed, err = ids(ctx, tx, noOtherEvidenceSQL, p.affected, x); err != nil {
		return nil, err
	}
	if p.doomedAll, err = withMerged(ctx, tx, p.doomed); err != nil {
		return nil, err
	}
	if p.externals, err = ids(ctx, tx, `select external_id::text from external_facts where collector_id = $1
		union select dst_external::text from conversations where id = any($2::uuid[]) and dst_external is not null`, x, p.convs); err != nil {
		return nil, err
	}
	if p.sources, err = ids(ctx, tx, `select distinct source from observations where collector_id = $1
		union select source from attributes where collector_id = $1
		union select source from interfaces where collector_id = $1
		union select source from services where collector_id = $1
		union select source from software where collector_id = $1`, x); err != nil {
		return nil, err
	}
	c := p.counts
	c["conversations"], c["conversations_kept"] = int64(len(p.convs)), int64(len(p.sharedConvs))
	c["physical_links"], c["physical_links_kept"] = int64(len(p.links)), int64(len(p.sharedLinks))
	c["devices"], c["devices_kept"] = int64(len(p.doomedAll)), int64(len(p.affected)-len(p.doomed))
	for class, q := range map[string]string{
		"observations":          "select count(*) from observations where collector_id = $1",
		"flow_reports":          "select count(*) from flow_stats_src where collector_id = $1 or conversation_id = any($2::uuid[])",
		"flow_buckets":          "select count(*) from flow_stats where conversation_id = any($2::uuid[])",
		"attributes":            "select count(*) from attributes where collector_id = $1",
		"interfaces":            "select count(*) from interfaces where collector_id = $1",
		"services":              "select count(*) from services where collector_id = $1",
		"software":              "select count(*) from software where collector_id = $1",
		"processes":             "select count(*) from processes where collector_id = $1",
		"external_facts":        "select count(*) from external_facts where collector_id = $1",
		"quarantined_sightings": "select count(*) from quarantined_sightings where collector_id = $1",
		"device_coverage":       "select count(*) from device_coverage where collector_id = $1 or device_id = any($4::uuid[])",
		"jobs":                  "select count(*) from jobs where collector_id = $1",
		"ingest_batches":        "select count(*) from ingest_batches where collector_id = $1",
		"change_events": `select count(*) from change_events where collector_id = $1 or conversation_id = any($2::uuid[])
			or link_id = any($3::uuid[]) or device_id = any($4::uuid[]) or peer_device_id = any($4::uuid[])`,
		"merge_decisions": "select count(*) from merge_decisions where device_a = any($4::uuid[]) or device_b = any($4::uuid[])",
		"identifiers":     "select count(*) from identifiers where device_id = any($4::uuid[])",
		"external_endpoints": `select count(*) from external_endpoints e where e.id = any($5::uuid[])
			and not exists (select 1 from conversations c where c.dst_external = e.id and not c.id = any($2::uuid[]))
			and not exists (select 1 from external_facts f where f.external_id = e.id and f.collector_id <> $1)`,
	} {
		// every query takes the five parameters (the unused CTE types them)
		q = "with params as (select $1::uuid, $2::uuid[], $3::uuid[], $4::uuid[], $5::uuid[]) " + q
		if c[class], err = count(ctx, tx, q, x, p.convs, p.links, p.doomedAll, p.externals); err != nil {
			return nil, fmt.Errorf("count %s: %w", class, err)
		}
	}
	return p, nil
}

// Collector removes everything only the collector contributed: its
// raw evidence, volume reports, facts and inventory rows, external facts,
// quarantined sightings, jobs and batch records, the conversations and
// links only it reported, and the devices left without any other evidence
// (with their identifiers, change events and merge decisions). Edges others
// reported too lose it from their provenance and their volumes are derived
// again from the other reports; the devices it described that keep other
// evidence have their facts derived again from what remains. The collector
// must be revoked to execute (a dry run is allowed before); its row stays
// (revoked) as the record of its enrolment.
// With execute false nothing changes and the counts are what would go.
func Collector(ctx context.Context, pool *pgxpool.Pool, col CollectorInfo, execute bool) (Counts, error) {
	var revoked bool
	if err := pool.QueryRow(ctx, "select revoked_at is not null from collectors where id = $1", col.ID).Scan(&revoked); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("collector %s: %w", col.ID, ErrNotFound)
		}
		return nil, err
	}
	if execute && !revoked {
		return nil, ErrNotRevoked
	}
	var p *collectorPlan
	if err := readOnly(ctx, pool, func(tx pgx.Tx) error {
		var err error
		p, err = planCollector(ctx, tx, col)
		return err
	}); err != nil {
		return nil, fmt.Errorf("plan the purge: %w", err)
	}
	if !execute {
		return p.counts, nil
	}
	c := Counts{}
	err := p.execute(ctx, pool, c)
	return c, err
}

func (p *collectorPlan) execute(ctx context.Context, pool *pgxpool.Pool, c Counts) error {
	site, x := p.col.Site, p.col.ID
	// 1. Edges only it reported (a batch keeps one another collector joined).
	if err := deleteConversations(ctx, pool, site, p.convs, "collectors = array[$2::uuid]", x, c); err != nil {
		return fmt.Errorf("conversations: %w", err)
	}
	trim := func(table string, list []string) error {
		return chunks(list, chunk, func(part []string) error {
			return locked(ctx, pool, site, func(tx pgx.Tx) error {
				tag, err := tx.Exec(ctx, `update `+table+` set collectors = array_remove(collectors, $2::uuid)
					where id = any($1::uuid[]) and $2::uuid = any(collectors) and collectors <> array[$2::uuid]`, part, x)
				c[table+"_kept"] += tag.RowsAffected()
				return err
			})
		})
	}
	if err := trim("conversations", p.sharedConvs); err != nil {
		return fmt.Errorf("conversations: %w", err)
	}
	// 2. Its volume reports on the edges that stay; their minutes, hours and
	// days are derived again from the other reports.
	if err := chunks(p.reportConvs, 100, func(part []string) error {
		return locked(ctx, pool, site, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `delete from flow_stats_src where collector_id = $1 and conversation_id = any($2::uuid[])
				returning conversation_id::text, bucket`, x, part)
			if err != nil {
				return err
			}
			var convs []string
			var buckets []time.Time
			var conv string
			var bucket time.Time
			if _, err := pgx.ForEachRow(rows, []any{&conv, &bucket}, func() error {
				convs, buckets = append(convs, conv), append(buckets, bucket)
				return nil
			}); err != nil {
				return err
			}
			c["flow_reports"] += int64(len(convs))
			return ingest.RederiveVolumes(ctx, tx, convs, buckets)
		})
	}); err != nil {
		return fmt.Errorf("volume reports: %w", err)
	}
	if err := chunks(p.links, chunk, func(part []string) error {
		return locked(ctx, pool, site, func(tx pgx.Tx) error {
			still, err := ids(ctx, tx, "select id::text from physical_links where id = any($1::uuid[]) and collectors = array[$2::uuid]", part, x)
			if err != nil || len(still) == 0 {
				return err
			}
			tag, err := tx.Exec(ctx, "delete from change_events where link_id = any($1::uuid[])", still)
			if err != nil {
				return err
			}
			c["change_events"] += tag.RowsAffected()
			tag, err = tx.Exec(ctx, "delete from physical_links where id = any($1::uuid[])", still)
			c["physical_links"] += tag.RowsAffected()
			return err
		})
	}); err != nil {
		return fmt.Errorf("links: %w", err)
	}
	if err := trim("physical_links", p.sharedLinks); err != nil {
		return fmt.Errorf("links: %w", err)
	}
	// 3. Its facts, inventory rows and external facts.
	for _, table := range append([]string{"attributes", "external_facts"}, inventoryTables[:]...) {
		n, err := repeatLocked(ctx, pool, site, `delete from `+table+` where ctid = any(array(
			select ctid from `+table+` where collector_id = $1 limit $2))`, x)
		c[table] += n
		if err != nil {
			return fmt.Errorf("%s: %w", table, err)
		}
	}
	if err := chunks(p.externals, chunk, func(part []string) error {
		return locked(ctx, pool, site, func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, `delete from external_endpoints e where e.id = any($1::uuid[])
				and not exists (select 1 from conversations c where c.dst_external = e.id)
				and not exists (select 1 from external_facts f where f.external_id = e.id)`, part)
			if err != nil {
				return err
			}
			c["external_endpoints"] += tag.RowsAffected()
			return ingest.RederiveExternals(ctx, tx, part)
		})
	}); err != nil {
		return fmt.Errorf("external endpoints: %w", err)
	}
	// 4. Its operational records and raw evidence (nothing else writes them
	// once it is revoked: no site lock needed).
	for _, table := range [...]string{"quarantined_sightings", "device_coverage", "jobs", "ingest_batches"} {
		n, err := repeat(ctx, pool, `delete from `+table+` where ctid = any(array(select ctid from `+table+` where collector_id = $1 limit $2))`, x)
		c[table] += n
		if err != nil {
			return fmt.Errorf("%s: %w", table, err)
		}
	}
	n, err := deleteObservations(ctx, pool, "collector_id = $1", x)
	c["observations"] += n
	if err != nil {
		return fmt.Errorf("observations: %w", err)
	}
	n, err = repeat(ctx, pool, `delete from change_events where (recorded_at, id) in (
		select recorded_at, id from change_events where collector_id = $1 limit $2)`, x)
	c["change_events"] += n
	if err != nil {
		return fmt.Errorf("change events: %w", err)
	}
	// 5. Devices left without evidence (checked again in each batch).
	if err := chunks(p.doomed, 200, func(part []string) error {
		return locked(ctx, pool, site, func(tx pgx.Tx) error {
			still, err := ids(ctx, tx, noOtherEvidenceSQL, part, x)
			if err != nil || len(still) == 0 {
				return err
			}
			return deleteDevices(ctx, tx, still, c)
		})
	}); err != nil {
		return fmt.Errorf("devices: %w", err)
	}
	// 6. The devices that stay: facts and sources derived again.
	if err := chunks(p.affected, 200, func(part []string) error {
		return locked(ctx, pool, site, func(tx pgx.Tx) error {
			live, err := ids(ctx, tx, "select id::text from devices where id = any($1::uuid[]) and merged_into is null", part)
			if err != nil || len(live) == 0 {
				return err
			}
			c["devices_kept"] += int64(len(live))
			if _, err := tx.Exec(ctx, dropSourcesSQL, live, p.sources); err != nil {
				return err
			}
			return ingest.RefreshDevices(ctx, tx, live)
		})
	}); err != nil {
		return fmt.Errorf("derive devices: %w", err)
	}
	return nil
}

// dropSourcesSQL removes from devices $1 the source names $2 (those the
// purged collector reported) that no remaining evidence of the device
// carries.
const dropSourcesSQL = `update devices d set sources = array(select s from unnest(d.sources) as u(s)
	where not s = any($2::text[])
		or exists (select 1 from attributes a where a.device_id = d.id and a.source = s)
		or exists (select 1 from interfaces x where x.device_id = d.id and x.source = s)
		or exists (select 1 from services x where x.device_id = d.id and x.source = s)
		or exists (select 1 from software x where x.device_id = d.id and x.source = s)
		or exists (select 1 from physical_links l where (l.a_device = d.id or l.b_device = d.id) and l.source = s)
		or exists (select 1 from conversations c where (c.src_device = d.id or c.dst_device = d.id) and s = any(c.sources))
		or exists (select 1 from observations o where o.device_id = d.id and o.source = s))
	where d.id = any($1::uuid[])`

// deleteDevices removes devices (with those merged into them), counting
// what goes with them.
func deleteDevices(ctx context.Context, tx pgx.Tx, devices []string, c Counts) error {
	all, err := withMerged(ctx, tx, devices)
	if err != nil {
		return err
	}
	for class, q := range map[string]string{
		"identifiers":     "delete from identifiers where device_id = any($1::uuid[])",
		"device_coverage": "delete from device_coverage where device_id = any($1::uuid[])",
		"merge_decisions": "delete from merge_decisions where device_a = any($1::uuid[]) or device_b = any($1::uuid[])",
	} {
		tag, err := tx.Exec(ctx, q, all)
		if err != nil {
			return fmt.Errorf("%s: %w", class, err)
		}
		c[class] += tag.RowsAffected()
	}
	r, err := ingest.DeleteDevices(ctx, tx, devices)
	c["devices"] += r.Devices
	c["change_events"] += r.ChangeEvents
	c["flow_reports"] += r.FlowReports
	c["flow_buckets"] += r.FlowBuckets
	c["conversations"] += r.Conv
	return err
}

// repeat runs a delete that takes a limit as its last argument until it
// deletes fewer rows than the limit.
func repeat(ctx context.Context, pool *pgxpool.Pool, q string, args ...any) (int64, error) {
	args = append(args, chunkRows)
	var total int64
	for {
		tag, err := pool.Exec(ctx, q, args...)
		total += tag.RowsAffected()
		if err != nil || tag.RowsAffected() < chunkRows {
			return total, err
		}
	}
}

// deleteObservations deletes the raw evidence matching cond ($1 is arg) one
// day of arrival at a time, so each statement reads one day of one
// partition.
func deleteObservations(ctx context.Context, pool *pgxpool.Pool, cond string, arg any) (int64, error) {
	var first, last *time.Time
	if err := pool.QueryRow(ctx, "select min(received_at), max(received_at) from observations where "+cond, arg).Scan(&first, &last); err != nil {
		return 0, err
	}
	if first == nil {
		return 0, nil
	}
	var total int64
	for from := first.Truncate(obsWindow); !from.After(*last); from = from.Add(obsWindow) {
		tag, err := pool.Exec(ctx, "delete from observations where "+cond+" and received_at >= $2 and received_at < $3", arg, from, from.Add(obsWindow))
		total += tag.RowsAffected()
		if err != nil {
			return total, err
		}
	}
	return total, nil
}
