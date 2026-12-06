package api

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/filter"
	"scanit.local/scanit/internal/server/model"
	"scanit.local/scanit/internal/server/store"
)

// The flow list sorts every conversation with traffic in the window by its
// volume over the window. That is a sum over every bucket of the window for
// every conversation of the site (about 300 ms for 300,000 conversations),
// whatever the page size. The common case, the unfiltered list (or one
// flow class) of a live window ending now, is served from a ranking computed
// once per site and window and kept for a short while: it is at most
// rankStale old, refreshed in the background when used, and the hourly
// window start is computed ahead by RunBackground. Every other case runs
// the query.
const (
	rankFresh      = 60 * time.Second  // served as is
	rankStale      = 180 * time.Second // served, and refreshed in the background
	rankLive       = 2 * time.Minute   // a window ending this close to now is live
	rankKeep       = 15 * time.Minute  // an unused ranking is dropped after this
	rankMaxEntries = 4                 // about 100 bytes per conversation each
)

type rankKey struct {
	site string
	gran int
	from int64 // window start, truncated to the granularity
	span int64 // window length in minutes
}

// rankRow is one conversation with traffic in the window: its volumes over
// the window and what the zone summary groups it by.
type rankRow struct {
	id             [16]byte
	src, dst       [16]byte // source device; destination device or external endpoint
	class          uint8    // index in flowClasses
	inbound        bool
	sz, dz         int32 // zone of each end, index in rankEntry.zones (0: none or external)
	org            int32 // external organisation, index in rankEntry.orgs (0: internal)
	proto          int32 // application protocol, index in rankEntry.protos (0: none)
	bo, bi, pk, fl int64
	first, last    int64  // unix seconds: first and last seen of the conversation
	port           uint16 // destination port
	sampled        bool   // a volume used in the window is an estimate
	writes         bool   // writes to an industrial device were observed
	decoded        bool   // the protocol name was decoded, not guessed
	protoRank      int32  // position of the protocol name in byte order (order by app_proto)
}

type orgKey struct {
	org     string
	asn     int64
	country string
}

var flowClasses = []string{"internal", "internet", "third_party"}

type rankEntry struct {
	at   time.Time // window end the totals were computed for
	rows []rankRow // bytes desc, then id
	used time.Time

	zones  []string // zone ids; [0] is ""
	orgs   []orgKey // [0] is the zero key
	protos []string // [0] is ""

	mu     sync.Mutex
	orders map[string][]int32 // other orders, as indexes into rows, built on demand
	index  map[[16]byte]int32 // conversation id -> row, built on demand
}

// lookup returns the row of a conversation (built on first use).
func (e *rankEntry) lookup(id [16]byte) (*rankRow, bool) {
	e.mu.Lock()
	if e.index == nil {
		e.index = make(map[[16]byte]int32, len(e.rows))
		for n := range e.rows {
			e.index[e.rows[n].id] = int32(n) //nolint:gosec // bounded by the number of conversations of a site
		}
	}
	n, ok := e.index[id]
	e.mu.Unlock()
	if !ok {
		return nil, false
	}
	return &e.rows[n], true
}

type rankingCache struct {
	mu       sync.Mutex
	entries  map[rankKey]*rankEntry
	inflight map[rankKey]chan struct{}
}

// rankable reports whether a list request can be served from a ranking: no
// filter term except flow classes, a volume order, a live window.
func rankable(q *filter.Query, orderBy string, to, now time.Time) (classes map[uint8]bool, negate map[uint8]bool, ok bool) {
	if to.Before(now.Add(-rankLive)) || to.After(now.Add(time.Minute)) {
		return nil, nil, false
	}
	if _, ok := rankOrder(orderBy); !ok {
		return nil, nil, false
	}
	return classTerms(q)
}

// classTerms turns a query made of class: terms only into the set of
// classes to keep (nil: all) and to drop; ok is false for any other term.
func classTerms(q *filter.Query) (classes, negate map[uint8]bool, ok bool) {
	for _, t := range q.Terms {
		if t.Key != "class" {
			return nil, nil, false
		}
		set := map[uint8]bool{}
		for _, v := range t.Values {
			n := slices.Index(flowClasses, strings.ToLower(v.Text))
			if n < 0 || v.Prefix || v.Suffix {
				return nil, nil, false // the query reports the error
			}
			set[uint8(n)] = true //nolint:gosec // index of a three-element slice
		}
		if t.Negate {
			if negate == nil {
				negate = map[uint8]bool{}
			}
			for c := range set {
				negate[c] = true
			}
			continue
		}
		if classes == nil {
			classes = set
		} else {
			for c := range classes { // terms are ANDed
				if !set[c] {
					delete(classes, c)
				}
			}
		}
	}
	return classes, negate, true
}

// rankOrder maps an order of the flow list to a key function (volumes and
// the conversation columns); ok is false for anything else.
func rankOrder(orderBy string) (func(r *rankRow) int64, bool) {
	fields := strings.Fields(strings.ToLower(orderBy))
	if len(fields) == 0 {
		return func(r *rankRow) int64 { return r.bo + r.bi }, true
	}
	if len(fields) > 2 || (len(fields) == 2 && fields[1] != "asc" && fields[1] != "desc") {
		return nil, false
	}
	switch fields[0] {
	case "bytes":
		return func(r *rankRow) int64 { return r.bo + r.bi }, true
	case "bytes_out":
		return func(r *rankRow) int64 { return r.bo }, true
	case "bytes_in":
		return func(r *rankRow) int64 { return r.bi }, true
	case "flows":
		return func(r *rankRow) int64 { return r.fl }, true
	case "packets":
		return func(r *rankRow) int64 { return r.pk }, true
	case "last_seen":
		return func(r *rankRow) int64 { return r.last }, true
	case "first_seen":
		return func(r *rankRow) int64 { return r.first }, true
	case "dst_port":
		return func(r *rankRow) int64 { return int64(r.port) }, true
	case "flow_class": // flowClasses is in alphabetical order
		return func(r *rankRow) int64 { return int64(r.class) }, true
	case "app_proto":
		return func(r *rankRow) int64 { return int64(r.protoRank) }, true
	}
	return nil, false
}

// ranking returns the ranking for a live window [from, to), computing it when there is
// none recent enough.
func (a *API) ranking(ctx context.Context, site string, gran int, from, to time.Time) (*rankEntry, error) {
	g := time.Duration(gran) * time.Second
	key := rankKey{site: site, gran: gran, from: from.Truncate(g).Unix(), span: int64(to.Sub(from).Round(time.Minute) / time.Minute)}
	c := &a.ranks
	for {
		c.mu.Lock()
		if c.entries == nil {
			c.entries, c.inflight = map[rankKey]*rankEntry{}, map[rankKey]chan struct{}{}
		}
		e := c.entries[key]
		if e != nil {
			age := to.Sub(e.at)
			if age <= rankStale && age >= -time.Minute {
				e.used = time.Now()
				if age > rankFresh {
					a.refreshRankingLocked(key)
				}
				c.mu.Unlock()
				return e, nil
			}
		}
		wait, busy := c.inflight[key]
		if !busy {
			done := make(chan struct{})
			c.inflight[key] = done
			c.mu.Unlock()
			e, err := a.computeRanking(ctx, key, to)
			c.mu.Lock()
			delete(c.inflight, key)
			close(done)
			if err == nil {
				a.storeRankingLocked(key, e)
			}
			c.mu.Unlock()
			return e, err
		}
		c.mu.Unlock()
		select {
		case <-wait: // computed by another request: look again
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// refreshRankingLocked recomputes a ranking in the background unless that
// is already happening. The caller holds c.mu.
func (a *API) refreshRankingLocked(key rankKey) {
	c := &a.ranks
	if _, busy := c.inflight[key]; busy {
		return
	}
	done := make(chan struct{})
	c.inflight[key] = done
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		e, err := a.computeRanking(ctx, key, time.Now())
		c.mu.Lock()
		defer c.mu.Unlock()
		delete(c.inflight, key)
		close(done)
		if err != nil {
			a.log.Warn("conversation ranking refresh failed", "site", key.site, "error", err)
			return
		}
		a.storeRankingLocked(key, e)
	}()
}

func (a *API) storeRankingLocked(key rankKey, e *rankEntry) {
	c := &a.ranks
	if old := c.entries[key]; old != nil {
		e.used = old.used
	}
	if e.used.IsZero() {
		e.used = time.Now()
	}
	c.entries[key] = e
	for len(c.entries) > rankMaxEntries {
		var oldest rankKey
		var at time.Time
		for k, v := range c.entries {
			if at.IsZero() || v.used.Before(at) {
				oldest, at = k, v.used
			}
		}
		delete(c.entries, oldest)
	}
}

// computeRanking sums the window for every conversation of the site and
// records what the zone summary groups each one by.
func (a *API) computeRanking(ctx context.Context, key rankKey, to time.Time) (*rankEntry, error) {
	started := time.Now()
	defer func() {
		took := time.Since(started)
		level := slog.LevelDebug
		if took > 10*time.Second {
			level = slog.LevelWarn // a sixth of the refresh timeout
		}
		a.log.Log(ctx, level, "conversation ranking computed", "site", key.site, "took", took.Round(time.Millisecond))
	}()
	e := &rankEntry{at: to, zones: []string{""}, orgs: []orgKey{{}}, protos: []string{""}}
	zoneIdx, orgIdx, protoIdx := map[string]int32{"": 0}, map[orgKey]int32{{}: 0}, map[string]int32{"": 0}
	intern := func(m map[string]int32, list *[]string, s string) int32 {
		if n, ok := m[s]; ok {
			return n
		}
		n := int32(len(*list)) //nolint:gosec // bounded by the number of conversations of a site
		m[s] = n
		*list = append(*list, s)
		return n
	}
	err := store.InTx(ctx, a.pool, func(tx pgx.Tx) error {
		// One hash aggregate over every bucket of the window: give it the
		// memory to stay off the disk.
		if _, err := tx.Exec(ctx, "set local work_mem = '64MB'"); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `select c.id, c.flow_class, c.inbound, c.src_device, coalesce(c.dst_device, c.dst_external),
				coalesce(sd.zone_id::text, ''), coalesce(dd.zone_id::text, ''),
				coalesce(e.as_org, ''), coalesce(e.asn, 0)::bigint, coalesce(e.country, ''), c.app_proto,
				f.bo, f.bi, f.pk, f.fl, f.sm, c.writes_observed, c.app_proto_decoded, c.dst_port,
				extract(epoch from c.first_seen)::bigint, extract(epoch from c.last_seen)::bigint
			from (select conversation_id, sum(bytes_out)::bigint as bo, sum(bytes_in)::bigint as bi,
					sum(packets)::bigint as pk, sum(flows)::bigint as fl, bool_or(sampled) as sm
				from flow_stats where granularity = $2 and bucket >= $3 and bucket < $4
				group by conversation_id) f
			join conversations c on c.id = f.conversation_id and c.site_id = $1
			join devices sd on sd.id = c.src_device
			left join devices dd on dd.id = c.dst_device
			left join external_endpoints e on e.id = c.dst_external`, key.site, key.gran, time.Unix(key.from, 0), to)
		if err != nil {
			return err
		}
		var r rankRow
		var class, sz, dz, proto string
		var port int32
		var org orgKey
		_, err = pgx.ForEachRow(rows, []any{
			&r.id, &class, &r.inbound, &r.src, &r.dst, &sz, &dz, &org.org, &org.asn, &org.country,
			&proto, &r.bo, &r.bi, &r.pk, &r.fl, &r.sampled, &r.writes, &r.decoded, &port, &r.first, &r.last,
		}, func() error {
			r.class = uint8(max(slices.Index(flowClasses, class), 0)) //nolint:gosec // index of a three-element slice
			r.sz, r.dz, r.proto = intern(zoneIdx, &e.zones, sz), intern(zoneIdx, &e.zones, dz), intern(protoIdx, &e.protos, proto)
			r.port = uint16(max(min(port, 65535), 0)) //nolint:gosec // clamped
			if n, ok := orgIdx[org]; ok {
				r.org = n
			} else {
				r.org = int32(len(e.orgs)) //nolint:gosec // bounded by the number of external endpoints
				orgIdx[org] = r.org
				e.orgs = append(e.orgs, org)
			}
			e.rows = append(e.rows, r)
			return nil
		})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("rank conversations: %w", err)
	}
	// order by app_proto: the rank of each name in byte order ("C" collation)
	byName := make([]int32, len(e.protos))
	for n := range byName {
		byName[n] = int32(n) //nolint:gosec // bounded by the number of protocol names
	}
	slices.SortFunc(byName, func(x, y int32) int { return strings.Compare(e.protos[x], e.protos[y]) })
	rank := make([]int32, len(e.protos))
	for pos, n := range byName {
		rank[n] = int32(pos) //nolint:gosec // as above
	}
	for n := range e.rows {
		e.rows[n].protoRank = rank[e.rows[n].proto]
	}
	sortRank(e.rows, func(r *rankRow) int64 { return r.bo + r.bi }, true)
	return e, nil
}

func sortRank(rows []rankRow, key func(*rankRow) int64, desc bool) {
	slices.SortFunc(rows, func(x, y rankRow) int {
		kx, ky := key(&x), key(&y)
		switch {
		case kx == ky:
			return compareIDs(x.id, y.id)
		case (kx > ky) == desc:
			return -1
		}
		return 1
	})
}

func compareIDs(x, y [16]byte) int {
	return bytes.Compare(x[:], y[:]) // the order of uuid in PostgreSQL
}

// page returns the rows of a page in the requested order, filtered by flow
// class, and the total number of matching rows.
func (e *rankEntry) page(orderBy string, classes, negate map[uint8]bool, offset, size int) (out []rankRow, total int) {
	order := e.view(orderBy)
	match := func(r *rankRow) bool {
		return (classes == nil || classes[r.class]) && !negate[r.class]
	}
	for _, n := range order {
		r := &e.rows[n]
		if !match(r) {
			continue
		}
		if total >= offset && total < offset+size {
			out = append(out, *r)
		}
		total++
	}
	return out, total
}

// view returns row indexes in the requested order (built once per order).
func (e *rankEntry) view(orderBy string) []int32 {
	norm := strings.Join(strings.Fields(strings.ToLower(orderBy)), " ")
	if norm == "" {
		norm = "bytes desc"
	}
	if norm == "bytes" {
		norm = "bytes asc"
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if v, ok := e.orders[norm]; ok {
		return v
	}
	idx := make([]int32, len(e.rows))
	for n := range idx {
		idx[n] = int32(n) //nolint:gosec // bounded by the number of conversations of a site
	}
	if norm != "bytes desc" {
		key, _ := rankOrder(norm)
		desc := strings.HasSuffix(norm, " desc")
		slices.SortFunc(idx, func(i, j int32) int {
			x, y := &e.rows[i], &e.rows[j]
			kx, ky := key(x), key(y)
			switch {
			case kx == ky:
				return compareIDs(x.id, y.id)
			case (kx > ky) == desc:
				return -1
			}
			return 1
		})
	}
	if e.orders == nil {
		e.orders = map[string][]int32{}
	}
	e.orders[norm] = idx
	return idx
}

// RunBackground keeps the rankings of recently used sites ready, so the
// first list request after the window start moves (every hour) does not pay
// for the computation. It returns when ctx is cancelled.
func (a *API) RunBackground(ctx context.Context) {
	a.warmAtStart(ctx)
	tick := time.NewTicker(20 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		now := time.Now()
		c := &a.ranks
		c.mu.Lock()
		for key, e := range c.entries {
			if now.Sub(e.used) > rankKeep {
				delete(c.entries, key)
				continue
			}
			// The live window of this site, now; computed ahead when its start
			// moved or the totals are getting old.
			from := now.Add(-time.Duration(key.span) * time.Minute).Truncate(time.Duration(key.gran) * time.Second)
			next := rankKey{site: key.site, gran: key.gran, from: from.Unix(), span: key.span}
			if cur, ok := c.entries[next]; !ok || now.Sub(cur.at) > rankFresh {
				if !ok {
					c.entries[next] = &rankEntry{used: e.used} // placeholder, replaced when computed
				}
				a.refreshRankingLocked(next)
			}
		}
		c.mu.Unlock()
	}
}

// peekRanking returns a usable ranking of a live window without computing
// one: when there is none, or it is getting old, it is computed in the
// background for the next request.
func (a *API) peekRanking(site string, gran int, from, to, now time.Time) *rankEntry {
	if to.Before(now.Add(-rankLive)) || to.After(now.Add(time.Minute)) {
		return nil
	}
	g := time.Duration(gran) * time.Second
	key := rankKey{site: site, gran: gran, from: from.Truncate(g).Unix(), span: int64(to.Sub(from).Round(time.Minute) / time.Minute)}
	c := &a.ranks
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries, c.inflight = map[rankKey]*rankEntry{}, map[rankKey]chan struct{}{}
	}
	e := c.entries[key]
	if e == nil || e.rows == nil && e.at.IsZero() {
		if e == nil {
			c.entries[key] = &rankEntry{used: time.Now()} // placeholder until computed
		}
		a.refreshRankingLocked(key)
		return nil
	}
	age := to.Sub(e.at)
	if age > rankStale || age < -time.Minute {
		a.refreshRankingLocked(key)
		return nil
	}
	e.used = time.Now()
	if age > rankFresh {
		a.refreshRankingLocked(key)
	}
	return e
}

type sumKey struct {
	sz, dz, org int32
	class       uint8
	inbound     bool
}

type sumAgg struct {
	n, bo, bi, fl int64
	srcs, dsts    map[[16]byte]struct{}
	protos        map[int32]int64
	decoded       map[int32]bool
	sampled       bool
	writes        bool
}

// summary groups the rows that match like the flow part of the SQL summary
// (flowSQL): per zone pair or organisation, class and direction, without
// third-party conversations. It returns at most limit+1 rows.
func (e *rankEntry) summary(match func(*rankRow) bool, limit int) []ZoneFlow {
	groups := map[sumKey]*sumAgg{}
	for n := range e.rows {
		r := &e.rows[n]
		if flowClasses[r.class] == "third_party" || !match(r) {
			continue
		}
		k := sumKey{sz: r.sz, dz: r.dz, org: r.org, class: r.class, inbound: r.inbound}
		g := groups[k]
		if g == nil {
			g = &sumAgg{srcs: map[[16]byte]struct{}{}, dsts: map[[16]byte]struct{}{}, protos: map[int32]int64{}, decoded: map[int32]bool{}}
			groups[k] = g
		}
		g.n++
		g.bo, g.bi, g.fl = g.bo+r.bo, g.bi+r.bi, g.fl+r.fl
		g.srcs[r.src], g.dsts[r.dst] = struct{}{}, struct{}{}
		g.sampled, g.writes = g.sampled || r.sampled, g.writes || r.writes
		if r.proto != 0 {
			g.protos[r.proto] += r.bo + r.bi
			g.decoded[r.proto] = g.decoded[r.proto] || r.decoded
		}
	}
	out := make([]ZoneFlow, 0, len(groups))
	for k, g := range groups {
		o := e.orgs[k.org]
		z := ZoneFlow{
			SrcZoneID: e.zones[k.sz], DstZoneID: e.zones[k.dz], DstOrg: o.org, DstASN: o.asn, DstCountry: o.country,
			FlowClass: flowClasses[k.class], Inbound: k.inbound, Conversations: g.n,
			SrcDevices: int64(len(g.srcs)), DstEndpoints: int64(len(g.dsts)), BytesOut: g.bo, BytesIn: g.bi, Flows: g.fl,
			TopProtocols: []string{}, TopDecoded: []bool{}, Sampled: g.sampled, Writes: g.writes,
		}
		protos := make([]int32, 0, len(g.protos))
		for p := range g.protos {
			protos = append(protos, p)
		}
		slices.SortFunc(protos, func(x, y int32) int {
			if g.protos[x] != g.protos[y] {
				if g.protos[x] > g.protos[y] {
					return -1
				}
				return 1
			}
			return strings.Compare(e.protos[x], e.protos[y])
		})
		for _, p := range protos[:min(len(protos), 5)] {
			z.TopProtocols, z.TopDecoded = append(z.TopProtocols, e.protos[p]), append(z.TopDecoded, g.decoded[p])
		}
		out = append(out, z)
	}
	slices.SortFunc(out, func(x, y ZoneFlow) int {
		if vx, vy := x.BytesOut+x.BytesIn, y.BytesOut+y.BytesIn; vx != vy {
			if vx > vy {
				return -1
			}
			return 1
		}
		for _, c := range []int{
			strings.Compare(x.SrcZoneID, y.SrcZoneID), strings.Compare(x.DstZoneID, y.DstZoneID),
			strings.Compare(x.DstOrg, y.DstOrg), cmpInt(x.DstASN, y.DstASN), strings.Compare(x.DstCountry, y.DstCountry),
			strings.Compare(x.FlowClass, y.FlowClass), cmpBool(x.Inbound, y.Inbound),
		} {
			if c != 0 {
				return c
			}
		}
		return 0
	})
	if len(out) > limit+1 {
		out = out[:limit+1]
	}
	return out
}

func cmpInt(x, y int64) int {
	switch {
	case x < y:
		return -1
	case x > y:
		return 1
	}
	return 0
}

func cmpBool(x, y bool) int {
	switch {
	case x == y:
		return 0
	case !x:
		return -1
	}
	return 1
}

// warmAtStart computes, right after the server starts, the ranking of the
// default window (the last 24 hours) for the sites with the most traffic in
// that window, so the first list or summary request after a restart is
// served from memory.
func (a *API) warmAtStart(ctx context.Context) {
	defer a.warm.Store(true)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	now := time.Now()
	from := now.Add(-24 * time.Hour)
	rows, err := a.pool.Query(ctx, `select site_id::text from conversations where last_seen >= $1
		group by site_id order by count(*) desc limit $2`, from, rankMaxEntries)
	if err != nil {
		a.log.Warn("ranking warm-up", "error", err)
		return
	}
	sites, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		a.log.Warn("ranking warm-up", "error", err)
		return
	}
	retention, err := retentionDays(ctx, a.pool)
	if err != nil {
		a.log.Warn("ranking warm-up", "error", err)
		return
	}
	gran := totalsGranularity(from, now, now, retention)
	for _, site := range sites {
		started := time.Now()
		wctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		_, err := a.ranking(wctx, site, gran, from, now)
		cancel()
		if err != nil {
			a.log.Warn("ranking warm-up", "site", site, "error", err, "took", time.Since(started).Round(time.Millisecond))
			continue
		}
		a.log.Info("conversation ranking ready", "site", site, "took", time.Since(started).Round(time.Millisecond))
	}
}

// summaryTerms reports whether a zone summary can be computed from a
// ranking: class:, port: and proto: terms (the dimensions the ranking holds;
// proto: only for application protocol names, a transport name needs the
// conversation row) besides zone: terms, which the caller resolves to zone
// ids. match evaluates the other terms against a ranking row exactly as the
// compiled SQL does.
func summaryTerms(q *filter.Query) (match func(e *rankEntry, r *rankRow) bool, ok bool) {
	var preds []func(e *rankEntry, r *rankRow) bool
	for _, t := range q.Terms {
		var p func(e *rankEntry, r *rankRow) bool
		switch t.Key {
		case "zone":
			// zone:none is a device without a zone: the ranking keys an unzoned
			// destination like an external one, so SQL answers it.
			if (&filter.Query{Terms: []filter.Term{t}}).HasNoZoneTerms() {
				return nil, false
			}
			continue
		case "class":
			classes, negate, ok := classTerms(&filter.Query{Terms: []filter.Term{t}})
			if !ok {
				return nil, false
			}
			p = func(_ *rankEntry, r *rankRow) bool { return (classes == nil || classes[r.class]) && !negate[r.class] }
			preds = append(preds, p)
			continue
		case "port":
			type span struct{ lo, hi uint16 }
			var spans []span
			for _, v := range t.Values {
				if v.Prefix || v.Suffix {
					return nil, false // the query reports the error
				}
				lo, hi, isRange := strings.Cut(v.Text, "-")
				a, err := strconv.ParseUint(lo, 10, 16)
				if err != nil {
					return nil, false
				}
				b := a
				if isRange {
					if b, err = strconv.ParseUint(hi, 10, 16); err != nil || b < a {
						return nil, false
					}
				}
				spans = append(spans, span{uint16(a), uint16(b)}) //nolint:gosec // parsed as 16 bits
			}
			p = func(_ *rankEntry, r *rankRow) bool {
				for _, s := range spans {
					if r.port >= s.lo && r.port <= s.hi {
						return true
					}
				}
				return false
			}
		case "proto":
			names := map[string]bool{}
			for _, v := range t.Values {
				name := strings.ToLower(v.Text)
				if v.Prefix || v.Suffix || model.ParseTransport(name) != scanitv1.Transport_TRANSPORT_UNSPECIFIED || name == "" {
					return nil, false
				}
				names[name] = true
			}
			p = func(e *rankEntry, r *rankRow) bool { return r.proto != 0 && names[e.protos[r.proto]] }
		default:
			return nil, false
		}
		if t.Negate {
			inner := p
			p = func(e *rankEntry, r *rankRow) bool { return !inner(e, r) }
		}
		preds = append(preds, p)
	}
	return func(e *rankEntry, r *rankRow) bool {
		for _, p := range preds {
			if !p(e, r) {
				return false
			}
		}
		return true
	}, true
}
