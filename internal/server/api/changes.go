package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/filter"
	"scanit.local/scanit/internal/server/store"
)

// changeService serves the change feed (proto/scanit/v1/changes.proto,
// docs/design/change-history.md). Viewers read the feed and move their own
// cursor; triage needs the operator role and is audited.
type changeService struct{ a *API }

// Limits of the feed.
const (
	changesPageDefault = 100
	changesPageMax     = 500
	changesTotalCap    = 10000
	// A user without a cursor sees as unseen what was recorded in this
	// window (the backfill gives every existing user a cursor).
	noCursorWindow = 7 * 24 * time.Hour
	maxTriageIDs   = 500
)

var severityNames = map[string]int16{"info": 0, "notice": 1, "warning": 2, "critical": 3}

// cursor is the caller's seen_through for a site; ok is false when the
// caller has none yet.
func (a *API) cursor(ctx context.Context, q querier, site string) (id int64, at time.Time, ok bool, err error) {
	u := userFrom(ctx)
	if u == nil || u.ID == "" {
		return 0, time.Time{}, false, nil
	}
	err = q.QueryRow(ctx, "select seen_through, updated_at from change_cursors where user_id = $1 and site_id = $2", u.ID, site).Scan(&id, &at)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, time.Time{}, false, nil
	}
	return id, at, err == nil, err
}

// unseenSQL is the condition "unseen by the caller" over change_events e.
func unseenSQL(cur int64, hasCursor bool, arg func(any) string) string {
	if hasCursor {
		return "e.id > " + arg(cur)
	}
	return "e.recorded_at > " + arg(time.Now().Add(-noCursorWindow))
}

type changesToken struct {
	ID    int64  `json:"i"`
	Query string `json:"q"`
}

func decodeChangesToken(token, hash string) (int64, error) {
	if token == "" {
		return 0, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	var t changesToken
	if err != nil || len(token) > 256 || json.Unmarshal(raw, &t) != nil || t.Query != hash || t.ID <= 0 {
		return 0, invalidArg("page_token is not valid for this query")
	}
	return t.ID, nil
}

func encodeChangesToken(id int64, hash string) string {
	raw, _ := json.Marshal(changesToken{ID: id, Query: hash})
	return base64.RawURLEncoding.EncodeToString(raw)
}

// changeFilter compiles the feed's filter keys into conditions over
// change_events e. Values travel as bind arguments.
// checkChangeZones refuses a zone: term of a change filter that names no
// zone of the site (by id or name) and no zone kind, with the same message
// as the other filters (checkFilterZones): a typo must not read as "no
// change". The filter has been validated by changeFilter.
func (a *API) checkChangeZones(ctx context.Context, site, input string) error {
	var wanted []filter.Value
	pos := 0
	for _, word := range strings.Fields(input) {
		pos = strings.Index(input[pos:], word) + pos
		if key, value, _ := strings.Cut(word, ":"); strings.EqualFold(key, "zone") {
			wanted = append(wanted, filter.Value{Text: value, Pos: pos + len(key) + 1})
		}
		pos += len(word)
	}
	if len(wanted) == 0 {
		return nil
	}
	rows, err := a.pool.Query(ctx, "select id::text, name, kind from zones where site_id = $1 order by name", site)
	if err != nil {
		return a.internal(ctx, "list zone names", err)
	}
	known := map[string]bool{}
	var names []string
	var id, name, kind string
	if _, err := pgx.ForEachRow(rows, []any{&id, &name, &kind}, func() error {
		known[id], known[strings.ToLower(name)], known[kind] = true, true, true
		names = append(names, name)
		return nil
	}); err != nil {
		return a.internal(ctx, "list zone names", err)
	}
	for _, v := range wanted {
		if known[strings.ToLower(v.Text)] {
			continue
		}
		if _, ok := scanitv1.ZoneKind_value["ZONE_KIND_"+strings.ToUpper(v.Text)]; ok {
			continue
		}
		return filterError(filter.UnknownZone(v, names))
	}
	return nil
}

func changeFilter(input, site string, arg func(any) string) ([]string, error) {
	if len(input) > 2000 {
		return nil, invalidArg("filter is longer than 2000 bytes")
	}
	var conds, kinds []string
	for n, word := range strings.Fields(input) {
		if n >= 32 {
			return nil, invalidArg("filter has more than 32 terms")
		}
		key, value, ok := strings.Cut(word, ":")
		if !ok || value == "" {
			return nil, invalidArg("filter term %q is not key:value", cleanText(word, 64))
		}
		value = strings.ToLower(value)
		switch strings.ToLower(key) {
		case "kind", "change":
			if len(value) > 64 {
				return nil, invalidArg("kind is too long")
			}
			kinds = append(kinds, "e.kind like "+arg(strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(value)+"%"))
		case "severity":
			sev, ok := severityNames[value]
			if !ok {
				return nil, invalidArg("severity must be info, notice, warning or critical")
			}
			conds = append(conds, "e.severity >= "+arg(sev))
		case "zone":
			// a device moved out of a zone stays in that zone's feed (F-50)
			zones := "(select z.id from zones z where z.site_id = " + arg(site) +
				" and (z.id::text = " + arg(value) + " or lower(z.name) = " + arg(value) + " or z.kind = " + arg(value) + "))"
			conds = append(conds, "(e.zone_id in "+zones+" or (e.kind = 'identity.moved' and e.field = 'zone' and e.detail->>'from_zone_id' in (select x.id::text from "+zones+" x)))")
		case "field":
			conds = append(conds, "e.field = "+arg(value))
		case "device":
			id, err := uuid.Parse(value)
			if err != nil {
				return nil, invalidArg("device must be a device id")
			}
			p := arg(id.String())
			conds = append(conds, "(e.device_id = "+p+" or e.peer_device_id = "+p+")")
		case "backfilled":
			b, err := strconv.ParseBool(value)
			if err != nil {
				return nil, invalidArg("backfilled must be true or false")
			}
			conds = append(conds, "e.backfilled = "+arg(b))
		default:
			return nil, invalidArg("unknown filter key %q (kind, severity, zone, field, device, backfilled)", cleanText(key, 32))
		}
	}
	if len(kinds) > 0 {
		conds = append(conds, "("+strings.Join(kinds, " or ")+")")
	}
	return conds, nil
}

type changeRow struct {
	id                                            int64
	recorded, occurred                            time.Time
	kind                                          string
	severity                                      int16
	zone, field, oldV, newV                       string
	device, peer, conv, external, link, collector string
	actor                                         string
	detail                                        map[string]any
	backfilled                                    bool
	triage, triageBy, triageReason                string
}

func (s changeService) ListChanges(ctx context.Context, req *connect.Request[scanitv1.ListChangesRequest]) (*connect.Response[scanitv1.ListChangesResponse], error) {
	a, m := s.a, req.Msg
	site, err := parseID("site_id", m.GetSiteId())
	if err != nil {
		return nil, err
	}
	size := int(m.GetPageSize())
	if size <= 0 {
		size = changesPageDefault
	}
	size = min(size, changesPageMax)
	var args []any
	arg := func(v any) string { args = append(args, v); return "$" + strconv.Itoa(len(args)) }
	conds := []string{"e.site_id = " + arg(site)}
	more, err := changeFilter(m.GetFilter(), site, arg)
	if err != nil {
		return nil, err
	}
	if err := a.checkChangeZones(ctx, site, m.GetFilter()); err != nil {
		return nil, err
	}
	conds = append(conds, more...)
	if sev := m.GetMinSeverity(); sev > scanitv1.ChangeSeverity_CHANGE_SEVERITY_UNSPECIFIED {
		conds = append(conds, "e.severity >= "+arg(int(min(sev, scanitv1.ChangeSeverity_CHANGE_SEVERITY_CRITICAL))-1))
	}
	if w := m.GetWindow(); w != nil {
		if w.GetFrom() != nil {
			conds = append(conds, "e.occurred_at >= "+arg(w.GetFrom().AsTime()))
		}
		if w.GetTo() != nil {
			conds = append(conds, "e.occurred_at < "+arg(w.GetTo().AsTime()))
		}
	}
	if !m.GetIncludeExpected() {
		conds = append(conds, "not exists (select 1 from change_triage t where t.event_id = e.id and t.state = 'expected')")
	}
	if m.GetDeviceId() != "" {
		dev, err := parseID("device_id", m.GetDeviceId())
		if err != nil {
			return nil, err
		}
		var devSite, kind string
		err = a.pool.QueryRow(ctx, "select site_id::text, kind from devices where id = $1", dev).Scan(&devSite, &kind)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && devSite != site) {
			return nil, notFound("device")
		}
		if err != nil {
			return nil, a.internal(ctx, "list changes", err)
		}
		p := arg(dev)
		conds = append(conds, "(e.device_id = "+p+" or e.peer_device_id = "+p+")")
		// Opening the history of a person's machine leaves a trace (§8).
		if kind == "workstation" || kind == "mobile" {
			if err := a.auditRead(ctx, "read.device", dev); err != nil {
				return nil, a.internal(ctx, "list changes", err)
			}
		}
	}
	cur, _, hasCursor, err := a.cursor(ctx, a.pool, site)
	if err != nil {
		return nil, a.internal(ctx, "list changes", err)
	}
	if m.GetUnseenOnly() {
		conds = append(conds, unseenSQL(cur, hasCursor, arg))
	}
	hash := queryHash(site, m.GetFilter(), m.GetWindow().String(), m.GetMinSeverity().String(), m.GetDeviceId(),
		strconv.FormatBool(m.GetUnseenOnly()), strconv.FormatBool(m.GetIncludeExpected()))
	after, err := decodeChangesToken(m.GetPageToken(), hash)
	if err != nil {
		return nil, err
	}
	where := strings.Join(conds, " and ")
	var total int64
	if err := a.pool.QueryRow(ctx, "select count(*) from (select 1 from change_events e where "+where+" limit "+
		strconv.Itoa(changesTotalCap+1)+") x", args...).Scan(&total); err != nil {
		return nil, a.internal(ctx, "list changes", err)
	}
	pageWhere := where
	if after > 0 {
		pageWhere += " and e.id < " + arg(after)
	}
	rows, err := a.pool.Query(ctx, `select e.id, e.recorded_at, e.occurred_at, e.kind, e.severity, coalesce(e.zone_id::text, ''),
			e.field, coalesce(e.old_value, ''), coalesce(e.new_value, ''), coalesce(e.device_id::text, ''), coalesce(e.peer_device_id::text, ''),
			coalesce(e.conversation_id::text, ''), coalesce(e.external_id::text, ''), coalesce(e.link_id::text, ''),
			coalesce(e.collector_id::text, ''), e.actor, e.detail, e.backfilled,
			coalesce(t.state, ''), coalesce(t.decided_by, ''), coalesce(t.reason, '')
		from change_events e left join change_triage t on t.event_id = e.id
		where `+pageWhere+` order by e.id desc limit `+strconv.Itoa(size+1), args...)
	if err != nil {
		return nil, a.internal(ctx, "list changes", err)
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (changeRow, error) {
		var c changeRow
		err := r.Scan(&c.id, &c.recorded, &c.occurred, &c.kind, &c.severity, &c.zone, &c.field, &c.oldV, &c.newV,
			&c.device, &c.peer, &c.conv, &c.external, &c.link, &c.collector, &c.actor, &c.detail, &c.backfilled,
			&c.triage, &c.triageBy, &c.triageReason)
		return c, err
	})
	if err != nil {
		return nil, a.internal(ctx, "list changes", err)
	}
	resp := &scanitv1.ListChangesResponse{Total: capped(total), TotalCapped: total > changesTotalCap, SeenThrough: strconv.FormatInt(cur, 10)}
	if len(list) > size {
		list = list[:size]
		resp.NextPageToken = encodeChangesToken(list[len(list)-1].id, hash)
	}
	if resp.Changes, err = a.buildChanges(ctx, list, cur, hasCursor); err != nil {
		return nil, a.internal(ctx, "list changes", err)
	}
	return connect.NewResponse(resp), nil
}

// buildChanges turns rows into Change messages: current device summaries
// (through merges, except for the absorbed end of an identity change),
// external endpoints with the caller's redactions, conversation endpoints
// without volumes, processes or accounts.
func (a *API) buildChanges(ctx context.Context, list []changeRow, cur int64, hasCursor bool) ([]*scanitv1.Change, error) {
	devIDs, extIDs, convIDs := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, c := range list {
		for _, id := range []string{c.device, c.peer} {
			if id != "" {
				devIDs[id] = true
			}
		}
		if c.external != "" {
			extIDs[c.external] = true
		}
		if c.conv != "" {
			convIDs[c.conv] = true
		}
	}
	// a device merged since resolves to its survivor
	survivor := map[string]string{}
	if len(devIDs) > 0 {
		rows, err := a.pool.Query(ctx, "select id::text, coalesce(merged_into::text, id::text) from devices where id = any($1::uuid[])", setKeys(devIDs))
		if err != nil {
			return nil, err
		}
		var id, to string
		if _, err := pgx.ForEachRow(rows, []any{&id, &to}, func() error { survivor[id] = to; devIDs[to] = true; return nil }); err != nil {
			return nil, err
		}
	}
	devs, err := devicesByID(ctx, a.pool, setKeys(devIDs))
	if err != nil {
		return nil, err
	}
	devByID := make(map[string]*scanitv1.DeviceSummary, len(devs))
	for _, d := range devs {
		devByID[d.GetId()] = d
	}
	exts, err := externalsByID(ctx, a.pool, setKeys(extIDs))
	if err != nil {
		return nil, err
	}
	if _, err := redactExternals(ctx, a.pool, exts); err != nil {
		return nil, err
	}
	extByID := make(map[string]*scanitv1.ExternalEndpoint, len(exts))
	for _, e := range exts {
		extByID[e.GetId()] = e
	}
	convByID := map[string]*scanitv1.Conversation{}
	if len(convIDs) > 0 {
		rows, err := a.pool.Query(ctx, "select "+conversationColumns+", 0::bigint, 0::bigint, 0::bigint, 0::bigint from conversations c where c.id = any($1::uuid[])",
			setKeys(convIDs))
		if err != nil {
			return nil, err
		}
		convs, err := pgx.CollectRows(rows, scanConversation)
		if err != nil {
			return nil, err
		}
		for _, g := range convs {
			c := g.c
			c.RemoteAccessAccount, c.SrcProcesses, c.DstProcesses = "", nil, nil
			convByID[c.GetId()] = c
		}
	}
	out := make([]*scanitv1.Change, 0, len(list))
	for _, r := range list {
		c := &scanitv1.Change{
			Id: strconv.FormatInt(r.id, 10), RecordedAt: ts(r.recorded), OccurredAt: ts(r.occurred), Kind: r.kind,
			Severity: scanitv1.ChangeSeverity(r.severity + 1), ZoneId: r.zone, Field: r.field, OldValue: r.oldV, NewValue: r.newV,
			ConversationId: r.conv, LinkId: r.link, CollectorId: r.collector, Actor: r.actor, Backfilled: r.backfilled,
			TriageState: r.triage, TriageBy: r.triageBy, TriageReason: r.triageReason,
		}
		if hasCursor {
			c.Unseen = r.id > cur
		} else {
			c.Unseen = r.recorded.After(time.Now().Add(-noCursorWindow))
		}
		if s, ok := r.detail["explain"].(string); ok {
			c.Explain = s
		}
		if n, ok := r.detail["count"].(float64); ok && n > 0 {
			c.DigestCount = uint32(min(n, 1<<31)) //nolint:gosec // bounded
		}
		if s, ok := r.detail["flow_class"].(string); ok {
			c.FlowClass = flowClassOf(s)
		}
		if n, ok := r.detail["decision_id"].(float64); ok && n > 0 {
			c.DecisionId = strconv.FormatInt(int64(n), 10)
		}
		if r.kind == "digest" {
			c.DigestWindow = &scanitv1.TimeRange{From: ts(r.occurred), To: ts(r.occurred.Add(time.Hour))}
		}
		identity := strings.HasPrefix(r.kind, "identity.")
		if r.device != "" {
			id := r.device
			if !identity {
				id = survivor[r.device]
			}
			c.Device = devByID[id]
		}
		if r.peer != "" {
			id := r.peer
			if !identity {
				id = survivor[r.peer]
			}
			c.PeerDevice = devByID[id]
		}
		if e := extByID[r.external]; e != nil {
			c.External = e
			if e.GetDomainRedacted() {
				c.Redacted = append(c.Redacted, "external.domain")
			}
		}
		if conv := convByID[r.conv]; conv != nil {
			c.Conversation = conv
			if c.FlowClass == scanitv1.FlowClass_FLOW_CLASS_UNSPECIFIED {
				c.FlowClass = conv.GetFlowClass()
			}
			if !privileged(ctx) && accountApplies(conv) {
				c.Redacted = append(c.Redacted, redactedAccount)
			}
		}
		out = append(out, c)
	}
	return out, nil
}

func flowClassOf(s string) scanitv1.FlowClass {
	switch s {
	case "internal":
		return scanitv1.FlowClass_FLOW_CLASS_INTERNAL
	case "internet":
		return scanitv1.FlowClass_FLOW_CLASS_INTERNET
	case "third_party":
		return scanitv1.FlowClass_FLOW_CLASS_THIRD_PARTY
	}
	return scanitv1.FlowClass_FLOW_CLASS_UNSPECIFIED
}

func (s changeService) CountChanges(ctx context.Context, req *connect.Request[scanitv1.CountChangesRequest]) (*connect.Response[scanitv1.CountChangesResponse], error) {
	a := s.a
	site, err := parseID("site_id", req.Msg.GetSiteId())
	if err != nil {
		return nil, err
	}
	cur, at, hasCursor, err := a.cursor(ctx, a.pool, site)
	if err != nil {
		return nil, a.internal(ctx, "count changes", err)
	}
	var args []any
	arg := func(v any) string { args = append(args, v); return "$" + strconv.Itoa(len(args)) }
	siteArg := arg(site)
	unseen := unseenSQL(cur, hasCursor, arg)
	resp := &scanitv1.CountChangesResponse{SeenThrough: strconv.FormatInt(cur, 10)}
	if hasCursor {
		resp.SeenAt = ts(at)
	}
	var total, crit, warn, notice, open, latest int64
	// Each count is bounded on its own, one past the cap to tell "10000"
	// from "more", so a capped total does not starve the severities.
	unseenRows := func(severity string) string {
		return `(select count(*) from (select 1 from change_events e where e.site_id = ` + siteArg + ` and ` + unseen + severity + `
			and not exists (select 1 from change_triage t where t.event_id = e.id and t.state = 'expected')
			limit ` + strconv.Itoa(changesTotalCap+1) + `) x)`
	}
	if err := a.pool.QueryRow(ctx, `select `+unseenRows("")+`, `+unseenRows(" and e.severity = 3")+`, `+
		unseenRows(" and e.severity = 2")+`, `+unseenRows(" and e.severity = 1"), args...).Scan(&total, &crit, &warn, &notice); err != nil {
		return nil, a.internal(ctx, "count changes", err)
	}
	if err := a.pool.QueryRow(ctx, `select count(*) from (select 1 from change_events e where e.site_id = $1 and e.severity >= 2
			and e.recorded_at > now() - interval '30 days'
			and not exists (select 1 from change_triage t where t.event_id = e.id) limit `+strconv.Itoa(changesTotalCap+1)+`) x`, site).Scan(&open); err != nil {
		return nil, a.internal(ctx, "count changes", err)
	}
	if err := a.pool.QueryRow(ctx, "select coalesce(max(id), 0) from change_events where site_id = $1", site).Scan(&latest); err != nil {
		return nil, a.internal(ctx, "count changes", err)
	}
	resp.Unseen, resp.UnseenCritical, resp.UnseenWarning, resp.UnseenNotice, resp.OpenTriage =
		capped(total), capped(crit), capped(warn), capped(notice), capped(open)
	resp.UnseenCapped, resp.UnseenCriticalCapped, resp.UnseenWarningCapped, resp.UnseenNoticeCapped, resp.OpenTriageCapped =
		total > changesTotalCap, crit > changesTotalCap, warn > changesTotalCap, notice > changesTotalCap, open > changesTotalCap
	resp.LatestId = strconv.FormatInt(latest, 10)
	return connect.NewResponse(resp), nil
}

func (s changeService) MarkChangesSeen(ctx context.Context, req *connect.Request[scanitv1.MarkChangesSeenRequest]) (*connect.Response[scanitv1.MarkChangesSeenResponse], error) {
	a, m := s.a, req.Msg
	site, err := parseID("site_id", m.GetSiteId())
	if err != nil {
		return nil, err
	}
	var through int64 = -1
	if m.GetThroughId() != "" {
		if through, err = strconv.ParseInt(m.GetThroughId(), 10, 64); err != nil || through < 0 {
			return nil, invalidArg("through_id must be a change id")
		}
	}
	u := userFrom(ctx)
	if u == nil || u.ID == "" {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("sign in first"))
	}
	var exists bool
	if err := a.pool.QueryRow(ctx, "select exists (select 1 from sites where id = $1)", site).Scan(&exists); err != nil {
		return nil, a.internal(ctx, "mark changes seen", err)
	}
	if !exists {
		return nil, notFound("site")
	}
	var stored int64
	// Clamped to the newest event of the site; never moves backwards.
	if err := a.pool.QueryRow(ctx, `with latest as (select coalesce(max(id), 0) as id from change_events where site_id = $2)
		insert into change_cursors (user_id, site_id, seen_through)
		select $1, $2, case when $3::bigint < 0 then l.id else least($3::bigint, l.id) end from latest l
		on conflict (user_id, site_id) do update set
			seen_through = greatest(change_cursors.seen_through, excluded.seen_through), updated_at = now()
		returning seen_through`, u.ID, site, through).Scan(&stored); err != nil {
		return nil, a.internal(ctx, "mark changes seen", err)
	}
	return connect.NewResponse(&scanitv1.MarkChangesSeenResponse{SeenThrough: strconv.FormatInt(stored, 10)}), nil
}

func (s changeService) TriageChanges(ctx context.Context, req *connect.Request[scanitv1.TriageChangesRequest]) (*connect.Response[scanitv1.TriageChangesResponse], error) {
	a, m := s.a, req.Msg
	state := m.GetState()
	switch state {
	case "", "acknowledged", "expected", "investigating":
	default:
		return nil, invalidArg("state must be acknowledged, expected, investigating or empty")
	}
	if len(m.GetIds()) == 0 || len(m.GetIds()) > maxTriageIDs {
		return nil, invalidArg("between 1 and %d ids are required", maxTriageIDs)
	}
	ids := make([]int64, 0, len(m.GetIds()))
	for _, raw := range m.GetIds() {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			return nil, invalidArg("ids must be change ids")
		}
		ids = append(ids, id)
	}
	reason := cleanText(m.GetReason(), 500)
	subject := userFrom(ctx).Subject
	var updated int64
	err := store.InTx(ctx, a.pool, func(tx pgx.Tx) error {
		var tag int64
		if state == "" {
			t, err := tx.Exec(ctx, "delete from change_triage where event_id = any($1::bigint[])", ids)
			if err != nil {
				return err
			}
			tag = t.RowsAffected()
		} else {
			t, err := tx.Exec(ctx, `insert into change_triage (event_id, event_recorded_at, site_id, state, reason, decided_by)
				select e.id, e.recorded_at, e.site_id, $2, $3, $4 from change_events e where e.id = any($1::bigint[])
				on conflict (event_id) do update set state = excluded.state, reason = excluded.reason,
					decided_by = excluded.decided_by, decided_at = now()`, ids, state, reason, subject)
			if err != nil {
				return err
			}
			tag = t.RowsAffected()
		}
		updated = tag
		return a.audit(ctx, tx, fmt.Sprint(len(ids))+" changes", map[string]any{"ids": m.GetIds(), "state": state, "reason": reason})
	})
	if err != nil {
		return nil, a.internal(ctx, "triage changes", err)
	}
	return connect.NewResponse(&scanitv1.TriageChangesResponse{Updated: uint32(min(updated, 1<<31))}), nil //nolint:gosec // bounded
}

func errExpectationsLater() error {
	return connect.NewError(connect.CodeUnimplemented, errors.New("maintenance windows (change expectations) are not implemented yet"))
}

func (changeService) UpsertChangeExpectation(context.Context, *connect.Request[scanitv1.UpsertChangeExpectationRequest]) (*connect.Response[scanitv1.UpsertChangeExpectationResponse], error) {
	return nil, errExpectationsLater()
}

func (changeService) ListChangeExpectations(context.Context, *connect.Request[scanitv1.ListChangeExpectationsRequest]) (*connect.Response[scanitv1.ListChangeExpectationsResponse], error) {
	return nil, errExpectationsLater()
}

func (changeService) DeleteChangeExpectation(context.Context, *connect.Request[scanitv1.DeleteChangeExpectationRequest]) (*connect.Response[scanitv1.DeleteChangeExpectationResponse], error) {
	return nil, errExpectationsLater()
}

// capped converts a count bounded by changesTotalCap.
func capped(n int64) uint32 {
	return uint32(max(min(n, changesTotalCap), 0)) //nolint:gosec // clamped to 0..10000
}
