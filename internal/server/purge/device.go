package purge

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// devicePlan is what erasing one device touches, read from one snapshot.
type devicePlan struct {
	site      string
	all       []string // the device and the devices merged into it
	convs     []string // its conversations
	externals []string // external endpoints only its conversations reach
	counts    Counts
}

// perDevice are the tables erased with a device, by the column naming it.
var perDevice = [...]struct{ class, cond string }{
	{"attributes", "device_id = any($1::uuid[])"},
	{"interfaces", "device_id = any($1::uuid[])"},
	{"services", "device_id = any($1::uuid[])"},
	{"software", "device_id = any($1::uuid[])"},
	{"processes", "device_id = any($1::uuid[])"},
	{"identifiers", "device_id = any($1::uuid[])"},
	{"physical_links", "a_device = any($1::uuid[]) or b_device = any($1::uuid[])"},
	{"quarantined_sightings", "device_id = any($1::uuid[])"},
	{"device_history", "device_id = any($1::uuid[])"},
	{"device_coverage", "device_id = any($1::uuid[])"},
	{"merge_candidates", "device_a = any($1::uuid[]) or device_b = any($1::uuid[])"},
	{"merge_decisions", "device_a = any($1::uuid[]) or device_b = any($1::uuid[])"},
	{"change_events", "device_id = any($1::uuid[]) or peer_device_id = any($1::uuid[])"},
}

func planDevice(ctx context.Context, tx pgx.Tx, device string) (*devicePlan, error) {
	p := &devicePlan{counts: Counts{}}
	var merged *string
	err := tx.QueryRow(ctx, "select site_id::text, merged_into::text from devices where id = $1", device).Scan(&p.site, &merged)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("device %s: %w", device, ErrNotFound)
	}
	if err != nil {
		return nil, err
	}
	if merged != nil {
		return nil, fmt.Errorf("%w (%s): undo the merge, or purge that device", ErrMerged, *merged)
	}
	if p.all, err = withMerged(ctx, tx, []string{device}); err != nil {
		return nil, err
	}
	if p.convs, err = ids(ctx, tx, `select id::text from conversations where src_device = any($1::uuid[]) or dst_device = any($1::uuid[])
		order by id`, p.all); err != nil {
		return nil, err
	}
	if p.externals, err = ids(ctx, tx, `select distinct dst_external::text from conversations c where c.id = any($1::uuid[])
		and dst_external is not null and not exists (
			select 1 from conversations o where o.dst_external = c.dst_external and not o.id = any($1::uuid[]))`, p.convs); err != nil {
		return nil, err
	}
	c := p.counts
	c["devices"] = int64(len(p.all))
	c["conversations"] = int64(len(p.convs))
	c["external_endpoints"] = int64(len(p.externals))
	queries := map[string]string{
		"observations":  "select count(*) from observations where device_id = any($1::uuid[])",
		"flow_reports":  "select count(*) from flow_stats_src where conversation_id = any($2::uuid[])",
		"flow_buckets":  "select count(*) from flow_stats where conversation_id = any($2::uuid[])",
		"change_events": "select count(*) from change_events where device_id = any($1::uuid[]) or peer_device_id = any($1::uuid[]) or conversation_id = any($2::uuid[])",
	}
	for _, t := range perDevice {
		if _, ok := queries[t.class]; !ok {
			queries[t.class] = "select count(*) from " + t.class + " where " + t.cond
		}
	}
	for class, q := range queries {
		q = "with params as (select $1::uuid[], $2::uuid[]) " + q // every query takes both parameters
		if c[class], err = count(ctx, tx, q, p.all, p.convs); err != nil {
			return nil, fmt.Errorf("count %s: %w", class, err)
		}
	}
	return p, nil
}

// Device erases one device (right to erasure): the device row and the
// rows merged into it, its identifiers, facts, inventory, physical links,
// conversations with their volumes, raw evidence, state history, change
// events, merge decisions and review pairs, and the external endpoints only
// its conversations reached. The audit log keeps who read or changed it
// (by id). A device still on the network comes back as a new device at its
// next sighting. With execute false nothing changes.
func Device(ctx context.Context, pool *pgxpool.Pool, device string, execute bool) (Counts, error) {
	var p *devicePlan
	if err := readOnly(ctx, pool, func(tx pgx.Tx) error {
		var err error
		p, err = planDevice(ctx, tx, device)
		return err
	}); err != nil {
		return nil, err
	}
	if !execute {
		return p.counts, nil
	}
	c := Counts{}
	if err := deleteConversations(ctx, pool, p.site, p.convs, "", nil, c); err != nil {
		return c, fmt.Errorf("conversations: %w", err)
	}
	n, err := deleteObservations(ctx, pool, "device_id = any($1::uuid[])", p.all)
	c["observations"] += n
	if err != nil {
		return c, fmt.Errorf("observations: %w", err)
	}
	err = locked(ctx, pool, p.site, func(tx pgx.Tx) error {
		// the endpoints only its conversations reached, unless another
		// conversation reached them since
		tag, err := tx.Exec(ctx, `delete from external_endpoints e where e.id = any($1::uuid[])
			and not exists (select 1 from conversations c where c.dst_external = e.id)`, p.externals)
		if err != nil {
			return err
		}
		c["external_endpoints"] += tag.RowsAffected()
		all, err := withMerged(ctx, tx, []string{device})
		if err != nil {
			return err
		}
		for _, t := range perDevice {
			tag, err := tx.Exec(ctx, "delete from "+t.class+" where "+t.cond, all)
			if err != nil {
				return fmt.Errorf("%s: %w", t.class, err)
			}
			c[t.class] += tag.RowsAffected()
		}
		return deleteDevices(ctx, tx, []string{device}, c)
	})
	return c, err
}
