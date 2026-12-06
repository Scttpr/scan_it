package api

import (
	"context"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/filter"
)

// conversationOrder is the allow-list for ListConversations.order_by.
var conversationOrder = map[string]string{
	"bytes":      "(sum(f.bytes_out) + sum(f.bytes_in))",
	"bytes_out":  "sum(f.bytes_out)",
	"bytes_in":   "sum(f.bytes_in)",
	"flows":      "sum(f.flows)",
	"packets":    "sum(f.packets)",
	"last_seen":  "c.last_seen",
	"first_seen": "c.first_seen",
	"dst_port":   "c.dst_port",
	"app_proto":  `c.app_proto collate "C"`,
	"flow_class": "c.flow_class",
}

func conversationOrderClause(orderBy string) (string, error) {
	fields := strings.Fields(strings.ToLower(orderBy))
	if len(fields) == 0 {
		return conversationOrder["bytes"] + " desc, c.id", nil
	}
	expr, ok := conversationOrder[fields[0]]
	if !ok || len(fields) > 2 {
		return "", invalidArg("order_by: unknown field %q", orderBy)
	}
	dir := "asc"
	if len(fields) == 2 {
		switch fields[1] {
		case "asc":
		case "desc":
			dir = "desc"
		default:
			return "", invalidArg("order_by: direction must be asc or desc")
		}
	}
	return expr + " " + dir + ", c.id", nil
}

// devicesByID loads device summaries, each once.
func devicesByID(ctx context.Context, q querier, ids []string) ([]*scanitv1.DeviceSummary, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := q.Query(ctx, "select "+deviceColumns+" from devices d where d.id = any($1::uuid[]) order by d.display_name, d.id", ids)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanDevice)
}

func externalsByID(ctx context.Context, q querier, ids []string) ([]*scanitv1.ExternalEndpoint, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := q.Query(ctx, "select "+externalColumns+" from external_endpoints e where e.id = any($1::uuid[]) order by e.ip", ids)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanExternal)
}

// ListConversations is the table view of the edges: every conversation with
// traffic in the window, with its totals over the window. Device terms of
// the filter match a conversation when either end matches.
func (s queryService) ListConversations(ctx context.Context, req *connect.Request[scanitv1.ListConversationsRequest]) (*connect.Response[scanitv1.ListConversationsResponse], error) {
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
	compiled, err := filter.Compile(q, filter.ScopeGraph, filter.Options{ArgOffset: 4, Now: now, Viewer: !privileged(ctx)})
	if err != nil {
		return nil, filterError(err)
	}
	order, err := conversationOrderClause(m.GetOrderBy())
	if err != nil {
		return nil, err
	}
	size := int(m.GetPageSize())
	switch {
	case size == 0:
		size = 100
	case size > 1000:
		size = 1000
	}
	// The token is bound to the window as requested: the default window (the
	// last 24 hours) moves with the clock between two pages and stays valid.
	win := "default"
	if m.GetWindow() != nil {
		win = m.GetWindow().GetFrom().AsTime().Format(time.RFC3339Nano) + "/" + m.GetWindow().GetTo().AsTime().Format(time.RFC3339Nano)
	}
	hash := queryHash("conversations", site, m.GetFilter(), order, win)
	offset, err := decodePageToken(m.GetPageToken(), hash)
	if err != nil {
		return nil, err
	}
	// Reading the conversation list of one person's machine leaves a trace.
	for _, t := range q.Terms {
		if t.Key != "device" || t.Negate {
			continue
		}
		for _, v := range t.Values {
			var personal bool
			if err := a.pool.QueryRow(ctx, "select coalesce((select kind in ('workstation', 'mobile') from devices where id = $1), false)",
				strings.ToLower(v.Text)).Scan(&personal); err != nil {
				return nil, a.internal(ctx, "list conversations", err)
			}
			if personal {
				if err := a.auditRead(ctx, "read.conversations", strings.ToLower(v.Text)); err != nil {
					return nil, a.internal(ctx, "list conversations", err)
				}
			}
		}
	}
	retention, err := retentionDays(ctx, a.pool)
	if err != nil {
		return nil, a.internal(ctx, "list conversations", err)
	}
	gran := totalsGranularity(from, to, now, retention)
	// A warm ranking serves the page; while it is being computed (at start,
	// or for a window nobody asked for yet) the request is answered by SQL
	// instead of waiting for it.
	if classes, negate, ok := rankable(q, m.GetOrderBy(), to, now); ok && a.peekRanking(site, gran, from, to, now) != nil {
		rank := a.peekRanking(site, gran, from, to, now)
		rows, total := rank.page(m.GetOrderBy(), classes, negate, offset, size+1)
		resp, err := a.conversationPage(ctx, site, rows, size, total)
		if err != nil {
			return nil, a.internal(ctx, "list conversations", err)
		}
		if len(rows) > size {
			resp.NextPageToken = encodePageToken(offset+size, hash)
		}
		return connect.NewResponse(resp), nil
	}
	cond := "c.site_id = $1"
	if compiled.Flow != "" {
		cond += " and " + compiled.Flow
	}
	if compiled.Device != "" {
		cond += " and (exists (select 1 from devices d where d.id = c.src_device and " + compiled.Device +
			") or exists (select 1 from devices d where d.id = c.dst_device and " + compiled.Device + "))"
	}
	args := append([]any{site, gran, from.Truncate(time.Duration(gran) * time.Second), to}, compiled.Args...)
	n := len(args)
	// A request a warm ranking would serve, while it is computed: SQL
	// meanwhile, within a bounded time (otherwise: warming, retry).
	qctx, warming := ctx, false
	if _, _, ok := rankable(q, m.GetOrderBy(), to, now); ok {
		var cancel context.CancelFunc
		qctx, cancel = context.WithTimeout(ctx, warmingBudget)
		defer cancel()
		warming = true
	}
	// One statement: the planner drives from flow_stats (broad filters) or
	// from the matching conversations (selective ones). The total is the
	// number of groups before LIMIT.
	rows, err := a.pool.Query(qctx, fmt.Sprintf(`select %s,
			sum(f.bytes_out)::bigint, sum(f.bytes_in)::bigint, sum(f.packets)::bigint, sum(f.flows)::bigint, count(*) over ()
		from conversations c
		join flow_stats f on f.conversation_id = c.id and f.granularity = $2 and f.bucket >= $3 and f.bucket < $4
		where %s
		group by c.id
		order by %s limit $%d offset $%d`, conversationColumnsWindow, cond, order, n+1, n+2), append(args, size+1, offset)...)
	if err != nil {
		return nil, a.internal(ctx, "list conversations", warmingErr(warming, err))
	}
	resp := &scanitv1.ListConversationsResponse{}
	var total int64
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (graphConv, error) {
		return scanConversationWith(r, &total)
	})
	if err != nil {
		return nil, a.internal(ctx, "list conversations", warmingErr(warming, err))
	}
	if len(list) == 0 && offset > 0 {
		// past the end: the window function saw no row, count separately
		if err := a.pool.QueryRow(ctx, fmt.Sprintf(`select count(*) from (select 1 from conversations c
			join flow_stats f on f.conversation_id = c.id and f.granularity = $2 and f.bucket >= $3 and f.bucket < $4
			where %s group by c.id) x`, cond), args...).Scan(&total); err != nil {
			return nil, a.internal(ctx, "count conversations", err)
		}
	}
	resp.Total = uint32(min(total, 1<<31)) //nolint:gosec // bounded by the min
	if len(list) > size {
		list = list[:size]
		resp.NextPageToken = encodePageToken(offset+size, hash)
	}
	devs, exts := map[string]bool{}, map[string]bool{}
	for _, c := range list {
		resp.Conversations = append(resp.Conversations, c.c)
		devs[c.src] = true
		if c.dst != "" {
			devs[c.dst] = true
		} else {
			exts[c.dstExt] = true
		}
	}
	if resp.Devices, err = devicesByID(ctx, a.pool, setKeys(devs)); err != nil {
		return nil, a.internal(ctx, "list conversations", err)
	}
	if resp.Externals, err = externalsByID(ctx, a.pool, setKeys(exts)); err != nil {
		return nil, a.internal(ctx, "list conversations", err)
	}
	if err := a.finishConversations(ctx, resp.Conversations); err != nil {
		return nil, a.internal(ctx, "list conversations", err)
	}
	if _, err := redactExternals(ctx, a.pool, resp.Externals); err != nil {
		return nil, a.internal(ctx, "list conversations", err)
	}
	return connect.NewResponse(resp), nil
}

// conversationPage builds a list page from ranked rows (at most size are
// returned; a conversation deleted since the ranking was computed is left
// out).
func (a *API) conversationPage(ctx context.Context, site string, rows []rankRow, size, total int) (*scanitv1.ListConversationsResponse, error) {
	resp := &scanitv1.ListConversationsResponse{Total: uint32(min(total, 1<<31))} //nolint:gosec // bounded by the min
	if len(rows) > size {
		rows = rows[:size]
	}
	ids := make([]string, 0, len(rows))
	for _, r := range rows {
		ids = append(ids, uuid.UUID(r.id).String())
	}
	q, err := a.pool.Query(ctx, "select "+conversationColumns+`, 0::bigint, 0::bigint, 0::bigint, 0::bigint
		from conversations c where c.id = any($1::uuid[]) and c.site_id = $2`, ids, site)
	if err != nil {
		return nil, err
	}
	found, err := pgx.CollectRows(q, scanConversation)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]graphConv, len(found))
	for _, c := range found {
		byID[c.c.GetId()] = c
	}
	devs, exts := map[string]bool{}, map[string]bool{}
	for n, r := range rows {
		c, ok := byID[ids[n]]
		if !ok {
			continue
		}
		c.c.BytesOut, c.c.BytesIn = uint64(max(r.bo, 0)), uint64(max(r.bi, 0)) //nolint:gosec // non-negative
		c.c.Packets, c.c.Flows = uint64(max(r.pk, 0)), uint64(max(r.fl, 0))    //nolint:gosec // non-negative
		c.c.Sampled = r.sampled
		resp.Conversations = append(resp.Conversations, c.c)
		devs[c.src] = true
		if c.dst != "" {
			devs[c.dst] = true
		} else {
			exts[c.dstExt] = true
		}
	}
	if resp.Devices, err = devicesByID(ctx, a.pool, setKeys(devs)); err != nil {
		return nil, err
	}
	if resp.Externals, err = externalsByID(ctx, a.pool, setKeys(exts)); err != nil {
		return nil, err
	}
	if err := a.finishConversations(ctx, resp.Conversations); err != nil {
		return nil, err
	}
	if _, err := redactExternals(ctx, a.pool, resp.Externals); err != nil {
		return nil, err
	}
	return resp, nil
}

// GetConversation returns one edge with its endpoints and its bucket series
// over the window. bucket_seconds is honoured when set, snapped down to an
// available granularity (60, 3600 or 86400) and raised only when the window
// would hold more than maxSeriesPoints buckets or the finer data has
// expired. Buckets without traffic are not returned.
func (s queryService) GetConversation(ctx context.Context, req *connect.Request[scanitv1.GetConversationRequest]) (*connect.Response[scanitv1.GetConversationResponse], error) {
	a, m := s.a, req.Msg
	id, err := parseID("id", m.GetId())
	if err != nil {
		return nil, err
	}
	now := time.Now()
	from, to, err := window(m.GetWindow(), now)
	if err != nil {
		return nil, err
	}
	retention, err := retentionDays(ctx, a.pool)
	if err != nil {
		return nil, a.internal(ctx, "conversation retention", err)
	}
	gran := seriesGranularity(int(m.GetBucketSeconds()), from, to, now, retention, maxSeriesPoints)
	resp := &scanitv1.GetConversationResponse{}
	rows, err := a.pool.Query(ctx, "select "+conversationColumns+`, 0::bigint, 0::bigint, 0::bigint, 0::bigint
		from conversations c where c.id = $1`, id)
	if err != nil {
		return nil, a.internal(ctx, "get conversation", err)
	}
	found, err := pgx.CollectRows(rows, scanConversation)
	if err != nil {
		return nil, a.internal(ctx, "get conversation", err)
	}
	if len(found) == 0 {
		return nil, notFound("conversation")
	}
	conv := found[0]
	resp.Conversation = conv.c
	ends := []string{conv.src}
	if conv.dst != "" {
		ends = append(ends, conv.dst)
	}
	devs, err := devicesByID(ctx, a.pool, ends)
	if err != nil {
		return nil, a.internal(ctx, "get conversation", err)
	}
	personal := ""
	for _, d := range devs {
		if d.GetId() == conv.src {
			resp.SrcDevice = d
		} else {
			resp.DstDevice = d
		}
		if personalKind(d.GetKind()) && personal == "" {
			personal = d.GetId()
		}
	}
	if conv.dstExt != "" {
		exts, err := externalsByID(ctx, a.pool, []string{conv.dstExt})
		if err != nil {
			return nil, a.internal(ctx, "get conversation", err)
		}
		if len(exts) == 1 {
			resp.DstExternal = exts[0]
		}
	}
	if err := a.pool.QueryRow(ctx, "select src_processes, dst_processes, dst_domains from conversations where id = $1", id).
		Scan(&resp.SrcProcesses, &resp.DstProcesses, &resp.DstDomains); err != nil {
		return nil, a.internal(ctx, "get conversation", err)
	}
	// privacy: see privacy.go
	if personal != "" {
		if !privileged(ctx) {
			resp.SrcProcesses, resp.DstProcesses, resp.DstDomains = nil, nil, nil
			resp.Conversation.SrcProcesses, resp.Conversation.DstProcesses = nil, nil
			resp.Redacted = append(resp.Redacted, redactedSrcProcesses, redactedDstProcesses, redactedDstDomains)
		}
		if err := a.auditRead(ctx, "read.conversation", personal); err != nil {
			return nil, a.internal(ctx, "get conversation", err)
		}
	}
	// Attribution from the account before it is withheld, as in the lists.
	if err := a.attributeByAccount(ctx, []*scanitv1.Conversation{resp.Conversation}); err != nil {
		return nil, a.internal(ctx, "get conversation", err)
	}
	if redactAccounts(ctx, []*scanitv1.Conversation{resp.Conversation}) {
		resp.Redacted = append(resp.Redacted, redactedAccount)
	}
	if resp.DstExternal != nil {
		withheld, err := redactExternals(ctx, a.pool, []*scanitv1.ExternalEndpoint{resp.DstExternal})
		if err != nil {
			return nil, a.internal(ctx, "get conversation", err)
		}
		if withheld {
			resp.Redacted = append(resp.Redacted, redactedExternalDomain)
			if personal == "" { // otherwise already withheld above
				resp.DstDomains = nil
				resp.Redacted = append(resp.Redacted, redactedDstDomains)
			}
		}
	}
	rows, err = a.pool.Query(ctx, `select bucket, bytes_out, bytes_in, packets, flows, sampled from flow_stats
		where conversation_id = $1 and granularity = $2 and bucket >= $3 and bucket < $4 order by bucket limit $5`,
		id, gran, from.Truncate(time.Duration(gran)*time.Second), to, maxSeriesPoints)
	if err != nil {
		return nil, a.internal(ctx, "conversation buckets", err)
	}
	c := resp.Conversation
	c.Sampled = false // from the buckets of the window: whether a volume used is an estimate
	if resp.Buckets, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (*scanitv1.FlowBucket, error) {
		var at time.Time
		var bo, bi, pk, fl int64
		var sampled bool
		if err := r.Scan(&at, &bo, &bi, &pk, &fl, &sampled); err != nil {
			return nil, err
		}
		b := &scanitv1.FlowBucket{
			Start: ts(at), BytesOut: uint64(max(bo, 0)), BytesIn: uint64(max(bi, 0)), //nolint:gosec // non-negative
			Packets: uint64(max(pk, 0)), Flows: uint64(max(fl, 0)), //nolint:gosec // non-negative
		}
		c.BytesOut, c.BytesIn, c.Packets, c.Flows = c.BytesOut+b.BytesOut, c.BytesIn+b.BytesIn, c.Packets+b.Packets, c.Flows+b.Flows
		c.Sampled = c.Sampled || sampled
		return b, nil
	}); err != nil {
		return nil, a.internal(ctx, "conversation buckets", err)
	}
	c.PresenceOnly = c.GetBytesOut() == 0 && c.GetBytesIn() == 0 && c.GetPackets() == 0 && c.GetFlows() > 0
	return connect.NewResponse(resp), nil
}
