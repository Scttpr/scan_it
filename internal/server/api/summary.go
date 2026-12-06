package api

import (
	"context"
	"errors"
	"fmt"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/filter"
	"scanit.local/scanit/internal/server/model"
	"scanit.local/scanit/internal/server/store"
)

const (
	defaultSummaryRows = 500
	maxSummaryRows     = 5000
	maxThirdParty      = 2000
)

// ZoneFlow is one row of the aggregated map: all conversations of one class
// and direction from one zone to another zone, or to one external
// organisation (AS organisation, AS number, country).
type ZoneFlow struct {
	SrcZoneID         string
	DstZoneID         string // empty when the destination is external
	DstOrg            string // AS organisation of the external destination
	DstASN            int64
	DstCountry        string
	FlowClass         string
	Inbound           bool // the external end initiated
	Conversations     int64
	SrcDevices        int64
	DstEndpoints      int64
	BytesOut, BytesIn int64
	Flows             int64
	TopProtocols      []string // by volume, at most 5
	TopDecoded        []bool   // whether each of TopProtocols was decoded
	Sampled           bool     // a volume used is an estimate
	Writes            bool     // a conversation of the group wrote to an industrial device
}

// summaryQuery is the compiled form of a summary request. Every value
// travels as a bind argument; the SQL text is built from constants and the
// fragments of the filter compiler, which emits placeholders only.
type summaryQuery struct {
	site     string
	gran     int
	from, to time.Time
	flow     *filter.SQL // flow terms, over conversations c
	zone     *filter.SQL // zone terms, over devices d
	hasFlow  bool
}

func compileSummary(q *filter.Query, now time.Time, viewer bool) (flow, zone *filter.SQL, err error) {
	if err := q.CheckSummary(); err != nil {
		return nil, nil, err
	}
	zoneQ, flowQ := q.Split()
	if flow, err = filter.Compile(flowQ, filter.ScopeGraph, filter.Options{ArgOffset: 4, Now: now, Viewer: viewer}); err != nil {
		return nil, nil, err
	}
	if zone, err = filter.Compile(zoneQ, filter.ScopeDevices, filter.Options{ArgOffset: 4 + len(flow.Args), Now: now}); err != nil {
		return nil, nil, err
	}
	return flow, zone, nil
}

// conditions returns the WHERE fragment shared by the flow summary and the
// third-party list, and its arguments after $1..$4 (site, granularity,
// window). A zone term matches a conversation when either end is in a
// matching zone (the same rule as device terms in ListConversations).
func (sq *summaryQuery) conditions() (string, []any) {
	cond := "c.site_id = $1"
	if sq.flow.Flow != "" {
		cond += " and " + sq.flow.Flow
	}
	if sq.zone.Device != "" {
		cond += " and (exists (select 1 from devices d where d.id = c.src_device and " + sq.zone.Device +
			") or exists (select 1 from devices d where d.id = c.dst_device and " + sq.zone.Device + "))"
	}
	args := []any{sq.site, sq.gran, sq.from.Truncate(time.Duration(sq.gran) * time.Second), sq.to}
	args = append(args, sq.flow.Args...)
	return cond, append(args, sq.zone.Args...)
}

// flowSQL groups in the database: volumes per conversation over the window
// first, then per zone pair or organisation (keys as uuid and "C" text, so
// the grouping does not pay for collation; sums stay bigint). Third-party
// conversations are not folded: they are listed one by one.
func (sq *summaryQuery) flowSQL(limit int) (string, []any) {
	cond, args := sq.conditions()
	args = append(args, limit)
	const keys = "sz, dz, org, asn, country, flow_class, inbound"
	return fmt.Sprintf(`with s as (
		select f.conversation_id, sum(f.bytes_out)::bigint as bo, sum(f.bytes_in)::bigint as bi, sum(f.flows)::bigint as fl,
			bool_or(f.sampled) as sm
		from flow_stats f where f.granularity = $2 and f.bucket >= $3 and f.bucket < $4
		group by f.conversation_id
	), base as materialized (
		select coalesce(sd.zone_id, '00000000-0000-0000-0000-000000000000') as sz,
			coalesce(dd.zone_id, '00000000-0000-0000-0000-000000000000') as dz,
			coalesce(e.as_org, '') collate "C" as org, coalesce(e.asn, 0)::bigint as asn,
			coalesce(e.country, '') collate "C" as country, c.flow_class collate "C" as flow_class, c.inbound,
			c.src_device, coalesce(c.dst_device, c.dst_external) as dst, c.app_proto collate "C" as app_proto,
			s.bo, s.bi, s.fl, s.sm, c.writes_observed as wr, c.app_proto_decoded as dec
		from s join conversations c on c.id = s.conversation_id
		join devices sd on sd.id = c.src_device
		left join devices dd on dd.id = c.dst_device
		left join external_endpoints e on e.id = c.dst_external
		where c.flow_class <> 'third_party' and %[1]s
	), groups as materialized (
		select %[2]s, count(*) as srcs, sum(n)::bigint as n, sum(bo)::bigint as bo, sum(bi)::bigint as bi, sum(fl)::bigint as fl,
			bool_or(sm) as sm, bool_or(wr) as wr
		from (select %[2]s, src_device, count(*) as n, sum(bo) as bo, sum(bi) as bi, sum(fl) as fl, bool_or(sm) as sm, bool_or(wr) as wr
			from base group by %[2]s, src_device) x
		group by %[2]s
	), dsts as materialized (
		select %[2]s, count(*) as dsts from (select distinct %[2]s, dst from base) x group by %[2]s
	), protos as materialized (
		select %[2]s, array_agg(app_proto order by vol desc, app_proto) filter (where rn <= 5) as top,
			array_agg(dec order by vol desc, app_proto) filter (where rn <= 5) as topdec
		from (
			select %[2]s, app_proto, sum(bo + bi) as vol, bool_or(dec) as dec,
				row_number() over (partition by %[2]s order by sum(bo + bi) desc, app_proto) as rn
			from base where app_proto <> '' group by %[2]s, app_proto
		) x
		group by %[2]s
	)
	select coalesce(nullif(g.sz, '00000000-0000-0000-0000-000000000000')::text, ''),
		coalesce(nullif(g.dz, '00000000-0000-0000-0000-000000000000')::text, ''),
		g.org, g.asn, g.country, g.flow_class, g.inbound, g.n, g.srcs, d.dsts, g.bo, g.bi, g.fl, coalesce(p.top, '{}'),
		coalesce(p.topdec, '{}'), coalesce(g.sm, false), g.wr
	from groups g join dsts d using (%[2]s) left join protos p using (%[2]s)
	order by g.bo + g.bi desc, g.sz, g.dz, g.org, g.asn, g.country, g.flow_class, g.inbound
	limit $%[3]d`, cond, keys, len(args)), args
}

func scanZoneFlow(r pgx.CollectableRow) (ZoneFlow, error) {
	var z ZoneFlow
	err := r.Scan(&z.SrcZoneID, &z.DstZoneID, &z.DstOrg, &z.DstASN, &z.DstCountry, &z.FlowClass, &z.Inbound,
		&z.Conversations, &z.SrcDevices, &z.DstEndpoints, &z.BytesOut, &z.BytesIn, &z.Flows, &z.TopProtocols, &z.TopDecoded, &z.Sampled, &z.Writes)
	return z, err
}

// summaryTx runs fn in a read transaction that may use more memory for the
// aggregation than a plain query (the groups stay off the disk).
func summaryTx(ctx context.Context, a *API, fn func(tx pgx.Tx) error) error {
	return store.InTx(ctx, a.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "set local work_mem = '64MB'"); err != nil {
			return err
		}
		return fn(tx)
	})
}

// GetGraphSummary returns the map at overview level: flows grouped
// zone-to-zone and zone-to-organisation, cabling counted between zones, and
// every third-party conversation with its ends. The filter accepts flow keys
// and zone:. Physical links are left out when the filter has flow terms.
func (s queryService) GetGraphSummary(ctx context.Context, req *connect.Request[scanitv1.GetGraphSummaryRequest]) (*connect.Response[scanitv1.GetGraphSummaryResponse], error) {
	a, m := s.a, req.Msg
	site, err := parseID("site_id", m.GetSiteId())
	if err != nil {
		return nil, err
	}
	now := time.Now()
	from, to, err := window(m.GetWindow(), now)
	if err != nil {
		return nil, err
	}
	q, err := filter.Parse(m.GetFilter())
	if err != nil {
		return nil, filterError(err)
	}
	if err := gateFilter(ctx, q); err != nil {
		return nil, err
	}
	if err := s.a.checkFilterZones(ctx, site, q); err != nil {
		return nil, err
	}
	flowSQL, zoneSQL, err := compileSummary(q, now, !privileged(ctx))
	if err != nil {
		return nil, filterError(err)
	}
	limit := int(m.GetMaxRows())
	if limit == 0 {
		limit = defaultSummaryRows
	}
	limit = min(limit, maxSummaryRows)
	retention, err := retentionDays(ctx, a.pool)
	if err != nil {
		return nil, a.internal(ctx, "graph summary", err)
	}
	sq := &summaryQuery{
		site: site, gran: totalsGranularity(from, to, now, retention), from: from, to: to,
		flow: flowSQL, zone: zoneSQL, hasFlow: q.HasFlowTerms(),
	}
	resp := &scanitv1.GetGraphSummaryResponse{}
	var third []graphConv
	err = summaryTx(ctx, a, func(tx pgx.Tx) error {
		var err error
		if resp.Zones, err = listZones(ctx, tx, site); err != nil {
			return err
		}
		// device counts by kind, per zone, for the zone boxes of the overview
		if resp.ZoneKinds, err = zoneKinds(ctx, tx, site); err != nil {
			return err
		}
		flows, err := sq.flows(ctx, a, tx, q, now, limit)
		if err != nil {
			return err
		}
		if len(flows) > limit {
			flows, resp.Truncated = flows[:limit], true
		}
		for _, z := range flows {
			resp.Flows = append(resp.Flows, &scanitv1.FlowSummary{
				SrcZoneId: z.SrcZoneID, DstZoneId: z.DstZoneID, DstAsOrg: z.DstOrg,
				DstAsn: uint32(max(min(z.DstASN, 1<<32-1), 0)), DstCountry: z.DstCountry, //nolint:gosec // clamped
				FlowClass: model.ParseFlowClass(z.FlowClass), Inbound: z.Inbound,
				Conversations: uint32(min(z.Conversations, 1<<31)), SrcDevices: uint32(min(z.SrcDevices, 1<<31)), //nolint:gosec // bounded
				DstEndpoints: uint32(min(z.DstEndpoints, 1<<31)),                                                             //nolint:gosec // bounded
				BytesOut:     uint64(max(z.BytesOut, 0)), BytesIn: uint64(max(z.BytesIn, 0)), Flows: uint64(max(z.Flows, 0)), //nolint:gosec // non-negative
				TopAppProtos: z.TopProtocols, TopAppProtosDecoded: z.TopDecoded, Sampled: z.Sampled, WritesObserved: z.Writes,
			})
		}

		// Third-party paths, one by one.
		cond, args := sq.conditions()
		n := len(args)
		rows, err := tx.Query(ctx, fmt.Sprintf(`select %s,
				sum(f.bytes_out)::bigint, sum(f.bytes_in)::bigint, sum(f.packets)::bigint, sum(f.flows)::bigint
			from conversations c
			join flow_stats f on f.conversation_id = c.id and f.granularity = $2 and f.bucket >= $3 and f.bucket < $4
			where c.flow_class = 'third_party' and %s
			group by c.id
			order by sum(f.bytes_out) + sum(f.bytes_in) desc, c.id limit $%d`, conversationColumnsWindow, cond, n+1),
			append(args, maxThirdParty+1)...)
		if err != nil {
			return err
		}
		if third, err = pgx.CollectRows(rows, scanConversation); err != nil {
			return err
		}
		if len(third) > maxThirdParty {
			third, resp.Truncated = third[:maxThirdParty], true
		}

		// Cabling between zones (zone terms only; none when flows are filtered).
		if sq.hasFlow {
			return nil
		}
		zoneQ, _ := q.Split()
		zl, err := filter.Compile(zoneQ, filter.ScopeDevices, filter.Options{ArgOffset: 1, Now: now})
		if err != nil {
			return err
		}
		lcond := "l.site_id = $1"
		if zl.Device != "" {
			lcond += " and (exists (select 1 from devices d where d.id = l.a_device and " + zl.Device +
				") or exists (select 1 from devices d where d.id = l.b_device and " + zl.Device + "))"
		}
		largs := append([]any{site}, zl.Args...)
		rows, err = tx.Query(ctx, fmt.Sprintf(`select least(za, zb), greatest(za, zb), count(*) from (
				select coalesce(a.zone_id::text, '') as za, coalesce(b.zone_id::text, '') as zb
				from physical_links l join devices a on a.id = l.a_device join devices b on b.id = l.b_device
				where %s) x
			group by 1, 2 order by 3 desc, 1, 2 limit $%d`, lcond, len(largs)+1), append(largs, limit+1)...)
		if err != nil {
			return err
		}
		resp.Links, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (*scanitv1.LinkSummary, error) {
			l := &scanitv1.LinkSummary{}
			var n int64
			err := r.Scan(&l.AZoneId, &l.BZoneId, &n)
			l.Links = uint32(min(n, 1<<31)) //nolint:gosec // bounded by the min
			return l, err
		})
		if len(resp.Links) > limit {
			resp.Links, resp.Truncated = resp.Links[:limit], true
		}
		return err
	})
	if err != nil {
		return nil, a.internal(ctx, "graph summary", err)
	}
	devs, exts := map[string]bool{}, map[string]bool{}
	for _, c := range third {
		resp.ThirdParty = append(resp.ThirdParty, c.c)
		devs[c.src] = true
		if c.dst != "" {
			devs[c.dst] = true
		} else {
			exts[c.dstExt] = true
		}
	}
	if resp.ThirdPartyDevices, err = devicesByID(ctx, a.pool, setKeys(devs)); err != nil {
		return nil, a.internal(ctx, "graph summary", err)
	}
	if resp.ThirdPartyExternals, err = externalsByID(ctx, a.pool, setKeys(exts)); err != nil {
		return nil, a.internal(ctx, "graph summary", err)
	}
	if err := a.finishConversations(ctx, resp.ThirdParty); err != nil {
		return nil, a.internal(ctx, "graph summary", err)
	}
	if _, err := redactExternals(ctx, a.pool, resp.ThirdPartyExternals); err != nil {
		return nil, a.internal(ctx, "graph summary", err)
	}
	return connect.NewResponse(resp), nil
}

// ZoneFlowSummary runs the flow part of GetGraphSummary without a filter
// for `scanit-server admin zone-summary`. With explain set it returns the
// plan of the statement (EXPLAIN ANALYZE) instead of rows.
func ZoneFlowSummary(ctx context.Context, q interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}, siteID string, from, to time.Time, limit int, explain bool,
) ([]ZoneFlow, []string, error) {
	gran := totalsGranularity(from, to, to, nil)
	sq := &summaryQuery{site: siteID, gran: gran, from: from, to: to, flow: &filter.SQL{}, zone: &filter.SQL{}}
	text, args := sq.flowSQL(limit)
	if explain {
		rows, err := q.Query(ctx, "explain (analyze, buffers) "+text, args...)
		if err != nil {
			return nil, nil, fmt.Errorf("explain zone summary: %w", err)
		}
		plan, err := pgx.CollectRows(rows, pgx.RowTo[string])
		return nil, plan, err
	}
	rows, err := q.Query(ctx, text, args...)
	if err != nil {
		return nil, nil, fmt.Errorf("zone summary: %w", err)
	}
	out, err := pgx.CollectRows(rows, scanZoneFlow)
	return out, nil, err
}

// flows returns at most limit+1 summary rows. A live window filtered by
// class:, zone:, port: and proto: terms only (the overview and its usual
// drill-downs) is grouped in memory from the
// conversation ranking (ranking.go), which already holds the volume of every
// conversation over the window; anything else is grouped by flowSQL.
func (sq *summaryQuery) flows(ctx context.Context, a *API, tx pgx.Tx, q *filter.Query, now time.Time, limit int) ([]ZoneFlow, error) {
	var rank *rankEntry
	match, ok := summaryTerms(q)
	if ok && !sq.to.Before(now.Add(-rankLive)) && !sq.to.After(now.Add(time.Minute)) {
		rank = a.peekRanking(sq.site, sq.gran, sq.from, sq.to, now) // nil while it is computed: SQL meanwhile
	}
	if rank != nil {
		var zones map[string]bool
		if sq.zone.Device != "" {
			// The zones a device must be in to match the zone terms: the
			// compiled terms evaluated against each zone of the site.
			zq, _ := q.Split()
			zc, err := filter.Compile(zq, filter.ScopeDevices, filter.Options{ArgOffset: 1, Now: now})
			if err != nil {
				return nil, err
			}
			rows, err := tx.Query(ctx, `select zz.id::text from zones zz
				cross join lateral (select zz.id as zone_id, zz.site_id as site_id) d
				where zz.site_id = $1 and `+zc.Device, append([]any{sq.site}, zc.Args...)...)
			if err != nil {
				return nil, err
			}
			ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return nil, err
			}
			zones = make(map[string]bool, len(ids))
			for _, id := range ids {
				zones[id] = true
			}
		}
		return rank.summary(func(r *rankRow) bool {
			if !match(rank, r) {
				return false
			}
			return zones == nil || zones[rank.zones[r.sz]] || (r.dz != 0 && zones[rank.zones[r.dz]])
		}, limit), nil
	}
	text, args := sq.flowSQL(limit + 1)
	warming := ok && rank == nil && !sq.to.Before(now.Add(-rankLive)) && !sq.to.After(now.Add(time.Minute))
	if warming {
		// the ranking of this window is being computed: SQL meanwhile, within
		// a bounded time (otherwise the caller says "warming", retry)
		if _, err := tx.Exec(ctx, fmt.Sprintf("set local statement_timeout = %d", warmingBudget.Milliseconds())); err != nil {
			return nil, err
		}
	}
	rows, err := tx.Query(ctx, text, args...)
	if err != nil {
		return nil, warmingErr(warming, err)
	}
	out, err := pgx.CollectRows(rows, scanZoneFlow)
	if err != nil {
		return nil, warmingErr(warming, err)
	}
	if warming {
		if _, err := tx.Exec(ctx, "set local statement_timeout = 60000"); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// warmingBudget bounds the SQL answer to a request that a warm ranking
// would serve, while that ranking is computed (after a start).
const warmingBudget = 2 * time.Second

// errWarming: the request needs the ranking being computed; retry soon.
func errWarming() error {
	return connect.NewError(connect.CodeUnavailable,
		errors.New("the flow ranking is being prepared after a start; retry in a few seconds (healthz reports ranking: warming)"))
}

// warmingErr turns a timeout of a bounded SQL fallback into errWarming.
func warmingErr(warming bool, err error) error {
	if warming && (store.IsCode(err, "57014") || errors.Is(err, context.DeadlineExceeded)) {
		return errWarming()
	}
	return err
}

// zoneKinds counts the live devices of a site by zone and kind.
func zoneKinds(ctx context.Context, q querier, site string) ([]*scanitv1.ZoneKinds, error) {
	rows, err := q.Query(ctx, `select coalesce(zone_id::text, ''), kind, count(*) from devices
		where site_id = $1 and merged_into is null group by 1, 2 order by 1, 3 desc, 2`, site)
	if err != nil {
		return nil, err
	}
	var out []*scanitv1.ZoneKinds
	byZone := map[string]*scanitv1.ZoneKinds{}
	var zone, kind string
	var n int64
	_, err = pgx.ForEachRow(rows, []any{&zone, &kind, &n}, func() error {
		z := byZone[zone]
		if z == nil {
			z = &scanitv1.ZoneKinds{ZoneId: zone}
			byZone[zone] = z
			out = append(out, z)
		}
		z.Kinds = append(z.Kinds, &scanitv1.KindCount{Kind: model.ParseDeviceKind(kind), Count: uint32(min(n, 1<<31))}) //nolint:gosec // bounded
		return nil
	})
	return out, err
}
