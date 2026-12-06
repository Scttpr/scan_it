package api

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/filter"
	"scanit.local/scanit/internal/server/ingest"
	"scanit.local/scanit/internal/server/model"
)

const (
	defaultMaxNodes = 5000
	hardMaxNodes    = 20000
	maxSeriesPoints = 5000
)

// window returns the requested time range, defaulting to the last 24 hours.
func window(r *scanitv1.TimeRange, now time.Time) (from, to time.Time, err error) {
	to = now
	if t := r.GetTo(); t != nil {
		if t.CheckValid() != nil {
			return from, to, invalidArg("window.to is invalid")
		}
		to = t.AsTime()
	}
	from = to.Add(-24 * time.Hour)
	if t := r.GetFrom(); t != nil {
		if t.CheckValid() != nil {
			return from, to, invalidArg("window.from is invalid")
		}
		from = t.AsTime()
	}
	if !from.Before(to) {
		return from, to, invalidArg("window.from must be before window.to")
	}
	return from, to, nil
}

// retentionDays reads the flow retention so a granularity that no longer has
// data for the window is not chosen.
func retentionDays(ctx context.Context, q querier) (map[int]int, error) {
	rows, err := q.Query(ctx, `select data_class, days from retention where data_class like 'flow\_stats\_%'`)
	if err != nil {
		return nil, err
	}
	out := map[int]int{}
	var class string
	var days int
	_, err = pgx.ForEachRow(rows, []any{&class, &days}, func() error {
		var g int
		if _, err := fmt.Sscanf(class, "flow_stats_%d", &g); err == nil {
			out[g] = days
		}
		return nil
	})
	return out, err
}

// pickGranularity chooses the bucket size for a window: fine buckets for
// short recent windows, roll-ups for long or old ones.
func pickGranularity(start int, from, to, now time.Time, retention map[int]int, maxPoints int) int {
	span := to.Sub(from)
	g := 60
	for _, next := range []int{3600, 86400} {
		if g < start {
			g = next
			continue
		}
		tooMany := span/(time.Duration(g)*time.Second) > time.Duration(maxPoints)
		expired := false
		if days, ok := retention[g]; ok {
			expired = from.Before(now.AddDate(0, 0, -days))
		}
		if tooMany || expired {
			g = next
		}
	}
	return g
}

type graphConv struct {
	c        *scanitv1.Conversation
	src, dst string // device ids ("" when the destination is external)
	dstExt   string
}

func scanConversation(r pgx.CollectableRow) (graphConv, error) { return scanConversationWith(r, nil) }

// scanConversationWith also scans a trailing total column when total is set.
func scanConversationWith(r pgx.CollectableRow, total *int64) (graphConv, error) {
	var g graphConv
	c := &scanitv1.Conversation{}
	var dstDev, dstExt *string
	var class, transport string
	var port int32
	var sources []string
	var first, last time.Time
	var bo, bi, pk, fl int64
	var evidence int16
	dest := []any{
		&c.Id, &c.SrcDeviceId, &dstDev, &dstExt, &class, &transport, &port, &c.AppProto, &sources,
		&first, &last, &c.Inbound, &c.AppProtoDecoded, &c.Sampled, &c.WritesObserved, &c.RemoteAccessTool, &c.RemoteAccessAccount,
		&evidence, &c.SrcProcesses, &c.DstProcesses, &bo, &bi, &pk, &fl,
	}
	if total != nil {
		dest = append(dest, total)
	}
	if err := r.Scan(dest...); err != nil {
		return g, err
	}
	if dstDev != nil {
		c.DstDeviceId, g.dst = *dstDev, *dstDev
	}
	if dstExt != nil {
		c.DstExternalId, g.dstExt = *dstExt, *dstExt
	}
	c.FlowClass, c.Transport = model.ParseFlowClass(class), model.ParseTransport(transport)
	c.DstPort = uint32(max(port, 0)) //nolint:gosec // 0..65535
	c.Sources = model.ParseSources(sources)
	c.RemoteAccessEvidence = ingest.EvidenceOf(evidence)
	c.FirstSeen, c.LastSeen = ts(first), ts(last)
	c.BytesOut, c.BytesIn, c.Packets, c.Flows = uint64(max(bo, 0)), uint64(max(bi, 0)), uint64(max(pk, 0)), uint64(max(fl, 0)) //nolint:gosec // non-negative
	g.c, g.src = c, c.SrcDeviceId
	return g, nil
}

const conversationColumns = `c.id, c.src_device, c.dst_device::text, c.dst_external::text, c.flow_class, c.transport, c.dst_port,
	c.app_proto, c.sources, c.first_seen, c.last_seen, c.inbound, c.app_proto_decoded, c.sampled, c.writes_observed,
	c.remote_access_tool, c.remote_access_account, c.remote_access_evidence, c.src_processes, c.dst_processes`

// conversationColumnsWindow is conversationColumns in a query that sums the
// buckets of a window (grouped by c.id, buckets aliased f): sampled says
// whether the volumes used in the window are estimates.
var conversationColumnsWindow = strings.Replace(conversationColumns, "c.sampled", "coalesce(bool_or(f.sampled), false)", 1)

// GetGraph returns the map. Devices matching the device terms of the filter
// are the starting set; edges with at least one end in that set are
// returned together with their other end. When the filter has flow terms,
// only devices taking part in a matching conversation are returned. Nodes
// (devices plus external endpoints) are capped at max_nodes.
func (s queryService) GetGraph(ctx context.Context, req *connect.Request[scanitv1.GetGraphRequest]) (*connect.Response[scanitv1.GetGraphResponse], error) {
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
	if err := a.checkFilterZones(ctx, site, q); err != nil {
		return nil, err
	}
	// Device and flow terms go to different statements: compile them apart
	// so each statement only carries the arguments it uses.
	devQ, flowQ := q.Split()
	compiled, err := filter.Compile(devQ, filter.ScopeGraph, filter.Options{ArgOffset: 1, Now: now})
	if err != nil {
		return nil, filterError(err)
	}
	compiledFlow, err := filter.Compile(flowQ, filter.ScopeGraph, filter.Options{ArgOffset: 1, Now: now, Viewer: !privileged(ctx)})
	if err != nil {
		return nil, filterError(err)
	}
	maxNodes := int(m.GetMaxNodes())
	if maxNodes == 0 {
		maxNodes = defaultMaxNodes
	}
	maxNodes = min(maxNodes, hardMaxNodes)
	maxEdges := min(maxNodes*10, 100000)
	physical, internal, external := false, false, false
	for _, l := range m.GetLayers() {
		switch l {
		case scanitv1.GraphLayer_GRAPH_LAYER_PHYSICAL:
			physical = true
		case scanitv1.GraphLayer_GRAPH_LAYER_INTERNAL_FLOWS:
			internal = true
		case scanitv1.GraphLayer_GRAPH_LAYER_EXTERNAL_FLOWS:
			external = true
		}
	}
	if !physical && !internal && !external {
		physical, internal = true, true
	}
	resp := &scanitv1.GetGraphResponse{}
	if resp.Zones, err = listZones(ctx, a.pool, site); err != nil {
		return nil, a.internal(ctx, "graph zones", err)
	}

	// 1. starting set of devices
	base := append([]any{site}, compiled.Args...)
	where := "d.site_id = $1 and d.merged_into is null"
	if compiled.Device != "" {
		where += " and " + compiled.Device
	}
	restrict := q.HasDeviceTerms() // otherwise every device of the site matches
	flowOnly := q.HasFlowTerms()   // only devices taking part in a matching conversation
	var matched []string
	known := map[string]*scanitv1.DeviceSummary{} // details read with the starting set
	if restrict || !flowOnly {
		rows, err := a.pool.Query(ctx, fmt.Sprintf("select %s from devices d where %s order by d.last_seen desc, d.id limit $%d",
			deviceColumns, where, len(base)+1), append(base, maxNodes+1)...)
		if err != nil {
			return nil, a.internal(ctx, "graph devices", err)
		}
		devs, err := pgx.CollectRows(rows, scanDevice)
		if err != nil {
			return nil, a.internal(ctx, "graph devices", err)
		}
		for _, d := range devs {
			matched = append(matched, d.GetId())
			known[d.GetId()] = d
		}
		if len(matched) > maxNodes {
			matched, resp.Truncated = matched[:maxNodes], true
		}
	}
	// The matched devices alone fill the node budget (they are added first).
	full := !restrict && !flowOnly && len(matched) >= maxNodes

	// 2. conversations with their totals over the window
	var convs []graphConv
	if internal || external {
		classes := []string{}
		if internal {
			classes = append(classes, "internal")
		}
		if external {
			classes = append(classes, "internet", "third_party")
		}
		retention, err := retentionDays(ctx, a.pool)
		if err != nil {
			return nil, a.internal(ctx, "graph retention", err)
		}
		gran := totalsGranularity(from, to, now, retention)
		args := append([]any{site}, compiledFlow.Args...)
		n := len(args)
		cond := fmt.Sprintf("c.site_id = $1 and c.flow_class = any($%d::text[])", n+1)
		args = append(args, classes)
		if compiledFlow.Flow != "" {
			cond += " and " + compiledFlow.Flow
		}
		switch {
		case restrict:
			cond += fmt.Sprintf(" and (c.src_device = any($%d::uuid[]) or c.dst_device = any($%d::uuid[]))", len(args)+1, len(args)+1)
			args = append(args, matched)
		case full:
			// Every device of the site matched and the node budget is used up
			// by them: an edge survives step 4 only when both of its ends are
			// among them. Ask only for those, instead of summing the volumes
			// of every conversation of the site.
			cond += fmt.Sprintf(" and c.src_device = any($%d::uuid[]) and c.dst_device = any($%d::uuid[])", len(args)+1, len(args)+1)
			args = append(args, matched)
		}
		n = len(args)
		rank := a.peekRanking(site, gran, from, to, now)
		switch {
		case rank != nil && (restrict || full) && compiledFlow.Flow == "":
			// No flow terms: the ranking knows both ends of every edge with
			// traffic in the window; pick the edges in memory, read only those.
			if convs, err = a.graphEdgesFromRanking(ctx, rank, classes, matched, restrict, maxEdges+1); err != nil {
				return nil, a.internal(ctx, "graph conversations", err)
			}
		case rank != nil && (restrict || full):
			// A bounded set of edges and a warm ranking of the window: read the
			// edges, take their volumes from the ranking (an edge without
			// traffic in the window is not in it).
			rows, err := a.pool.Query(ctx, "select "+conversationColumns+", 0::bigint, 0::bigint, 0::bigint, 0::bigint from conversations c where "+cond, args...)
			if err != nil {
				return nil, a.internal(ctx, "graph conversations", err)
			}
			all, err := pgx.CollectRows(rows, scanConversation)
			if err != nil {
				return nil, a.internal(ctx, "graph conversations", err)
			}
			type ranked struct {
				g graphConv
				r *rankRow
			}
			list := make([]ranked, 0, len(all))
			for _, g := range all {
				id, err := uuid.Parse(g.c.GetId())
				if err != nil {
					continue
				}
				if r, ok := rank.lookup(id); ok {
					g.c.BytesOut, g.c.BytesIn = uint64(max(r.bo, 0)), uint64(max(r.bi, 0)) //nolint:gosec // non-negative
					g.c.Packets, g.c.Flows = uint64(max(r.pk, 0)), uint64(max(r.fl, 0))    //nolint:gosec // non-negative
					g.c.Sampled = r.sampled
					list = append(list, ranked{g, r})
				}
			}
			slices.SortFunc(list, func(x, y ranked) int {
				if vx, vy := x.r.bo+x.r.bi, y.r.bo+y.r.bi; vx != vy {
					return cmpInt(vy, vx)
				}
				return compareIDs(x.r.id, y.r.id)
			})
			for _, l := range list {
				convs = append(convs, l.g)
			}
		default:
			// Same shape as ListConversations: one join the planner can drive
			// from either side, depending on how selective the filter is.
			rows, err := a.pool.Query(ctx, fmt.Sprintf(`select %s,
					sum(f.bytes_out)::bigint, sum(f.bytes_in)::bigint, sum(f.packets)::bigint, sum(f.flows)::bigint
				from conversations c
				join flow_stats f on f.conversation_id = c.id and f.granularity = $%d and f.bucket >= $%d and f.bucket < $%d
				where %s
				group by c.id
				order by sum(f.bytes_out) + sum(f.bytes_in) desc, c.id limit $%d`, conversationColumnsWindow, n+1, n+2, n+3, cond, n+4),
				append(args, gran, from.Truncate(time.Duration(gran)*time.Second), to, maxEdges+1)...)
			if err != nil {
				return nil, a.internal(ctx, "graph conversations", err)
			}
			if convs, err = pgx.CollectRows(rows, scanConversation); err != nil {
				return nil, a.internal(ctx, "graph conversations", err)
			}
		}
		if len(convs) > maxEdges {
			convs, resp.Truncated = convs[:maxEdges], true
		}
	}

	if flowOnly && !restrict {
		// links are only wanted among the ends of the matching conversations
		ends := map[string]bool{}
		for _, c := range convs {
			ends[c.src] = true
			if c.dst != "" {
				ends[c.dst] = true
			}
		}
		matched = setKeys(ends)
	}

	// 3. physical links
	type graphLink struct {
		l    *scanitv1.PhysicalLink
		a, b string
	}
	var links []graphLink
	if physical {
		args := []any{site, maxEdges + 1}
		cond := "l.site_id = $1"
		switch {
		case restrict || q.HasFlowTerms():
			cond += " and (l.a_device = any($3::uuid[]) or l.b_device = any($3::uuid[]))"
			args = append(args, matched)
		case full: // as for conversations: both ends must already be nodes
			cond += " and l.a_device = any($3::uuid[]) and l.b_device = any($3::uuid[])"
			args = append(args, matched)
		}
		rows, err := a.pool.Query(ctx, `select l.id, l.a_device, l.a_interface, l.b_device, l.b_interface, l.kind,
			coalesce(l.vlan, 0), l.last_seen from physical_links l where `+cond+` order by l.last_seen desc, l.id limit $2`, args...)
		if err != nil {
			return nil, a.internal(ctx, "graph links", err)
		}
		if links, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (graphLink, error) {
			l := &scanitv1.PhysicalLink{}
			var kind string
			var vlan int32
			var last time.Time
			err := r.Scan(&l.Id, &l.ADeviceId, &l.AInterface, &l.BDeviceId, &l.BInterface, &kind, &vlan, &last)
			l.Kind, l.Vlan, l.LastSeen = model.ParseLinkKind(kind), uint32(max(vlan, 0)), ts(last) //nolint:gosec // non-negative
			return graphLink{l: l, a: l.ADeviceId, b: l.BDeviceId}, err
		}); err != nil {
			return nil, a.internal(ctx, "graph links", err)
		}
		if len(links) > maxEdges {
			links, resp.Truncated = links[:maxEdges], true
		}
	}

	// 4. node set within the budget
	nodes := map[string]bool{}
	externals := map[string]bool{}
	budget := maxNodes
	add := func(set map[string]bool, id string) bool {
		if set[id] {
			return true
		}
		if budget == 0 {
			resp.Truncated = true
			return false
		}
		set[id] = true
		budget--
		return true
	}
	if !flowOnly {
		for _, id := range matched {
			add(nodes, id)
		}
	}
	for _, c := range convs {
		ok := add(nodes, c.src)
		if c.dst != "" {
			ok = ok && add(nodes, c.dst)
		} else {
			ok = ok && add(externals, c.dstExt)
		}
		if ok {
			resp.Conversations = append(resp.Conversations, c.c)
		}
	}
	for _, l := range links {
		if flowOnly {
			if nodes[l.a] && nodes[l.b] {
				resp.Links = append(resp.Links, l.l)
			}
			continue
		}
		if add(nodes, l.a) && add(nodes, l.b) {
			resp.Links = append(resp.Links, l.l)
		}
	}
	// A conversation or link may have been kept before one of its ends was
	// refused by the budget; drop any edge with a missing end.
	resp.Conversations = keep(resp.Conversations, func(c *scanitv1.Conversation) bool {
		return nodes[c.GetSrcDeviceId()] && (nodes[c.GetDstDeviceId()] || externals[c.GetDstExternalId()])
	})

	if err := a.finishConversations(ctx, resp.Conversations); err != nil {
		return nil, a.internal(ctx, "graph", err)
	}
	// 5. node details: those not read with the starting set
	if len(nodes) > 0 {
		var missing []string
		for id := range nodes {
			if d, ok := known[id]; ok {
				resp.Devices = append(resp.Devices, d)
			} else {
				missing = append(missing, id)
			}
		}
		if len(missing) > 0 {
			rows, err := a.pool.Query(ctx, "select "+deviceColumns+` from devices d where d.id = any($1::uuid[]) and d.site_id = $2`, missing, site)
			if err != nil {
				return nil, a.internal(ctx, "graph nodes", err)
			}
			more, err := pgx.CollectRows(rows, scanDevice)
			if err != nil {
				return nil, a.internal(ctx, "graph nodes", err)
			}
			resp.Devices = append(resp.Devices, more...)
		}
		slices.SortFunc(resp.Devices, func(x, y *scanitv1.DeviceSummary) int {
			if c := strings.Compare(x.GetDisplayName(), y.GetDisplayName()); c != 0 {
				return c
			}
			return strings.Compare(x.GetId(), y.GetId())
		})
	}
	if len(externals) > 0 {
		rows, err := a.pool.Query(ctx, "select "+externalColumns+" from external_endpoints e where e.id = any($1::uuid[]) order by e.ip",
			setKeys(externals))
		if err != nil {
			return nil, a.internal(ctx, "graph externals", err)
		}
		if resp.Externals, err = pgx.CollectRows(rows, scanExternal); err != nil {
			return nil, a.internal(ctx, "graph externals", err)
		}
		if _, err := redactExternals(ctx, a.pool, resp.Externals); err != nil {
			return nil, a.internal(ctx, "graph externals", err)
		}
	}
	return connect.NewResponse(resp), nil
}

func keep[T any](in []T, ok func(T) bool) []T {
	out := in[:0]
	for _, v := range in {
		if ok(v) {
			out = append(out, v)
		}
	}
	return out
}

func setKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// seriesGranularity is the bucket size of a time series. A size asked for by
// the caller is snapped down to an available granularity (60, 3600, 86400);
// it is then raised when the window would hold too many points or the data
// at that granularity has already expired.
func seriesGranularity(requested int, from, to, now time.Time, retention map[int]int, maxPoints int) int {
	start := 60
	switch {
	case requested >= 86400:
		start = 86400
	case requested >= 3600:
		start = 3600
	}
	return pickGranularity(start, from, to, now, retention, maxPoints)
}

// totalsGranularity is the bucket size used to sum volumes over a window in
// lists and in the graph. Long windows are summed from the roll-ups (which
// ingest keeps exact) so the cost stays proportional to hours or days, not
// minutes; the window start is then rounded down to that bucket size.
func totalsGranularity(from, to, now time.Time, retention map[int]int) int {
	start := 60
	switch span := to.Sub(from); {
	case span > 72*time.Hour:
		start = 86400
	case span > 2*time.Hour:
		start = 3600
	}
	return pickGranularity(start, from, to, now, retention, 1<<30)
}

// graphEdgesFromRanking picks, from a warm ranking of the window, the edges
// of the allowed classes with both ends among the devices (restrict: at
// least one end), busiest first, at most limit, and reads them. Volumes come
// from the ranking; an edge without traffic in the window is not in it.
func (a *API) graphEdgesFromRanking(ctx context.Context, rank *rankEntry, classes, devices []string, restrict bool, limit int) ([]graphConv, error) {
	set := make(map[[16]byte]struct{}, len(devices))
	for _, d := range devices {
		if id, err := uuid.Parse(d); err == nil {
			set[id] = struct{}{}
		}
	}
	allowed := make([]bool, len(flowClasses))
	for _, c := range classes {
		if n := slices.Index(flowClasses, c); n >= 0 {
			allowed[n] = true
		}
	}
	var picked []*rankRow
	ids := []string{}
	for n := range rank.rows {
		r := &rank.rows[n]
		if int(r.class) >= len(allowed) || !allowed[r.class] {
			continue
		}
		_, src := set[r.src]
		_, dst := set[r.dst]
		if (restrict && !src && !dst) || (!restrict && (!src || !dst)) {
			continue
		}
		picked = append(picked, r)
		ids = append(ids, uuid.UUID(r.id).String())
		if len(picked) == limit {
			break
		}
	}
	if len(picked) == 0 {
		return nil, nil
	}
	rows, err := a.pool.Query(ctx, "select "+conversationColumns+", 0::bigint, 0::bigint, 0::bigint, 0::bigint from conversations c where c.id = any($1::uuid[])", ids)
	if err != nil {
		return nil, err
	}
	all, err := pgx.CollectRows(rows, scanConversation)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]graphConv, len(all))
	for _, g := range all {
		byID[g.c.GetId()] = g
	}
	out := make([]graphConv, 0, len(all))
	for n, r := range picked {
		g, ok := byID[ids[n]]
		if !ok { // merged or deleted since the ranking was computed
			continue
		}
		g.c.BytesOut, g.c.BytesIn = uint64(max(r.bo, 0)), uint64(max(r.bi, 0)) //nolint:gosec // non-negative
		g.c.Packets, g.c.Flows = uint64(max(r.pk, 0)), uint64(max(r.fl, 0))    //nolint:gosec // non-negative
		g.c.Sampled = r.sampled
		out = append(out, g)
	}
	return out, nil
}
