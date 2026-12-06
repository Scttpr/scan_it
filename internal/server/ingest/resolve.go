package ingest

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/changes"
	"scanit.local/scanit/internal/server/ident"
	"scanit.local/scanit/internal/server/model"
)

// scopedID is a canonical identifier with the zone that scopes it ("" for
// strong identifiers and MACs, which are unique across the site).
type scopedID struct {
	ident.ID
	zone string
}

type identRow struct {
	id     int64
	device string
	kind   ident.Kind
	value  string
	zone   string
}

type epEntry struct {
	device string
	rows   []int64
}

// canonicalIDs validates identifiers from the wire. Malformed values reject
// the observation; well-formed but unusable ones (broadcast MAC, link-local
// address, "localhost") are silently dropped.
//
// An agent_id is accepted only from an agent collector, and only in its own
// device sighting (source agent, checked by checkAgentDevice) or naming the
// host it is bound to (F-41): anywhere else (a link or conversation end, a
// sighting of another source) it could plant an agent_id on another device
// for an agent to bind to later.
func (b *batch) canonicalIDs(ctx context.Context, in []*scanitv1.Identifier) ([]ident.ID, error) {
	out := make([]ident.ID, 0, len(in))
	seen := map[ident.ID]bool{}
	for _, raw := range in {
		kind, ok := model.IdentKind(raw.GetKind())
		if !ok {
			return nil, rejectf("identifier with unknown kind")
		}
		if kind == ident.AgentID && !b.col.Agent {
			return nil, rejectf("agent_id identifiers are only accepted from agent collectors")
		}
		id, err := ident.Canonical(kind, raw.GetValue())
		if errors.Is(err, ident.ErrUnusable) {
			continue
		}
		if err != nil {
			return nil, rejectf("%s identifier: %v", kind, err)
		}
		if kind == ident.AgentID && !b.ownAgentSighting() {
			bound, err := b.boundAgentID(ctx)
			if err != nil {
				return nil, err
			}
			if id.Value != bound {
				return nil, rejectf("an agent_id is only accepted in the agent's own device sighting, or naming the host it is bound to")
			}
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out, nil
}

// scope attaches the scoping zone to each identifier and returns the zone
// the sighting as a whole belongs to.
func (b *batch) scope(ids []ident.ID, obsZone *zoneInfo) ([]scopedID, string) {
	effective := ""
	if obsZone != nil {
		effective = obsZone.id
	}
	ipZones := make(map[string]string, 2)
	first := true
	for _, id := range ids {
		if id.Kind != ident.IP {
			continue
		}
		addr, err := netip.ParseAddr(id.Value)
		if err != nil {
			continue
		}
		z, inside := b.site.zoneForIP(addr, obsZone)
		zid := ""
		if z != nil {
			zid = z.id
		}
		if known, ok := b.ipScope[addr]; ok && !inside {
			zid = known // outside every CIDR but already held by a device: reuse its scope
		}
		ipZones[id.Value] = zid
		if first {
			effective, first = zid, false
		}
	}
	out := make([]scopedID, 0, len(ids))
	for _, id := range ids {
		switch {
		case id.Kind.Anchor():
			out = append(out, scopedID{ID: id})
		case id.Kind == ident.IP:
			out = append(out, scopedID{ID: id, zone: ipZones[id.Value]})
		default:
			out = append(out, scopedID{ID: id, zone: effective})
		}
	}
	return out, effective
}

func cacheKey(ids []scopedID) string {
	parts := make([]string, len(ids))
	for n, id := range ids {
		parts[n] = string(id.Kind) + "=" + id.Value + "@" + id.zone
	}
	sort.Strings(parts)
	return strings.Join(parts, "|")
}

// resolve maps the identifiers of one sighting to a device, creating,
// upgrading, merging or re-pointing as the rules in the package
// documentation of docs/ARCHITECTURE.md ("identifier strength") require:
//
//   - strong identifiers and MACs ("anchors") are matched site-wide, weak
//     ones (FQDN, hostname, IP) only inside their zone;
//   - two established devices matched through anchors are probably the
//     same machine, but they are never merged on the strength of a single
//     sighting: the pair is queued in merge_candidates for review;
//   - a device matched only through weak identifiers is never merged into
//     another one that has its own anchors. An IP that is now held by a
//     different MAC moves to that device (DHCP churn); a shared host name is
//     recorded as a merge candidate for review;
//   - a provisional device whose every identifier is claimed by an anchored
//     sighting is absorbed (it was the same thing, seen with less detail);
//   - a sighting with only weak identifiers never moves or merges anything.
func (b *batch) resolve(ctx context.Context, ids []ident.ID, obsZone *zoneInfo, at time.Time, mode resolveMode) (target string, err error) {
	if len(ids) == 0 {
		return "", rejectf("no usable identifier")
	}
	scoped, effective := b.scope(ids, obsZone)
	key := cacheKey(scoped)
	if e, ok := b.epCache[key]; ok {
		for _, r := range e.rows {
			b.touchIdent(r, at)
		}
		return e.device, nil
	}

	matches, err := b.lookup(ctx, scoped)
	if err != nil {
		return "", err
	}
	// A collector bound to a zone has no say over other zones (F-01, F-19).
	auth, inside := b.authoritative(scoped)
	conflict, takeover := false, false
	if mode == identitySighting && auth && len(matches) > 0 {
		if takeover, err = b.endpointTakeover(ctx, scoped, matches, effective); err != nil {
			return "", err
		}
	}
	if b.col.ZoneID != "" {
		verdict, device, err := b.zoneCheck(ctx, scoped, matches, auth, inside, takeover)
		if err != nil {
			return "", err
		}
		switch {
		case verdict == zoneConflict && mode == identitySighting:
			// F-19 (decision): a second claim with authority. Its evidence is
			// recorded like the first one's, the placement is not: the device
			// becomes unplaced pending review (markConflict), whatever the order.
			conflict = true
		case verdict != zoneOwn && mode == identitySighting:
			return "", &quarantined{device: device}
		case verdict != zoneOwn:
			return b.resolveRemote(ctx, key, scoped, matches, at)
		}
	}
	defer func() {
		// Only a description of the device itself places it: the end of a
		// link or conversation never does (F-49).
		if target == "" || err != nil || mode != identitySighting || (!auth && !conflict) {
			return
		}
		err = b.claim(ctx, b.survivor(target), effective, conflict, takeover, at)
	}()
	// Fast path: everything is known and points to one device.
	if len(matches) == len(scoped) {
		same := true
		for _, m := range matches {
			if m.device != matches[0].device {
				same = false
				break
			}
		}
		if same {
			e := epEntry{device: matches[0].device}
			for _, m := range matches {
				b.touchIdent(m.id, at)
				e.rows = append(e.rows, m.id)
			}
			b.epCache[key] = e
			return e.device, nil
		}
	}

	matched := map[scopedID]*identRow{}
	byDevice := map[string][]*identRow{}
	var order []string // matched devices, strongest matching identifier first
	sort.SliceStable(matches, func(i, j int) bool {
		if ri, rj := matches[i].kind.Rank(), matches[j].kind.Rank(); ri != rj {
			return ri < rj
		}
		return matches[i].id < matches[j].id
	})
	for n := range matches {
		m := &matches[n]
		matched[scopedID{ID: ident.ID{Kind: m.kind, Value: m.value}, zone: m.zone}] = m
		if _, ok := byDevice[m.device]; !ok {
			order = append(order, m.device)
		}
		byDevice[m.device] = append(byDevice[m.device], m)
	}
	all := map[string][]identRow{}
	if len(order) > 0 {
		if all, err = b.deviceIdentifiers(ctx, order); err != nil {
			return "", err
		}
	}
	hasAnchor := func(dev string) bool {
		for _, r := range all[dev] {
			if r.kind.Anchor() {
				return true
			}
		}
		return false
	}
	sightingHasAnchor := false
	for _, id := range scoped {
		if id.Kind.Anchor() {
			sightingHasAnchor = true
		}
	}
	var anchorDevs, weakDevs []string
	for _, dev := range order {
		if byDevice[dev][0].kind.Anchor() { // rows are sorted strongest first
			anchorDevs = append(anchorDevs, dev)
		} else {
			weakDevs = append(weakDevs, dev)
		}
	}

	changed := false // identities changed: cached resolutions are stale
	complete := true // every identifier of the sighting ends up on the target
	moved := map[int64]bool{}
	switch {
	case len(anchorDevs) > 0:
		target = anchorDevs[0]
		for _, other := range anchorDevs[1:] {
			if conflictingStrong(all[target], all[other]) {
				if err := b.candidate(ctx, target, other, "conflicting_strong_identifiers", byDevice[other], at); err != nil {
					return "", err
				}
				complete = false
				continue
			}
			// Both devices are established (each has its own strong identifier
			// or MAC). One sighting from one collector is not enough evidence
			// to fold them: a compromised or confused collector could collapse
			// the inventory. Queue the pair for a human instead.
			complete = false
			pinned, err := b.pinned(ctx, target, other)
			if err != nil {
				return "", err
			}
			if pinned {
				continue
			}
			if err := b.candidate(ctx, target, other, "shared_anchor_identifier", byDevice[other], at); err != nil {
				return "", err
			}
		}
	case sightingHasAnchor:
		// The sighting brings a strong identifier or MAC nobody has yet.
		// A device known only by weak identifiers can be upgraded with it.
		for n, dev := range weakDevs {
			if !hasAnchor(dev) {
				target = dev
				weakDevs = append(weakDevs[:n:n], weakDevs[n+1:]...)
				break
			}
		}
		if target == "" {
			// F-19: a collector bound to a zone that names a MAC or serial
			// nobody knows, without an address in its own zone, does not get to
			// create (and so hold) the device: the claim waits for review. A
			// squat can therefore never pre-empt the collector with authority.
			if b.col.ZoneID != "" && mode == identitySighting && !auth {
				return "", &quarantined{unplaced: true}
			}
			// Named as the end of a link or conversation by such a collector, the
			// device is recorded unplaced (no zone, no claim, provisional): it is
			// placed by the first authoritative sighting, whatever the order.
			if b.col.ZoneID != "" && !auth {
				if target, err = b.createUnplaced(ctx, at); err != nil {
					return "", err
				}
			} else if target, err = b.createDevice(ctx, effective, true, mode == endpointSighting, at); err != nil {
				return "", err
			}
		}
		changed = true
	case len(weakDevs) == 0:
		if target, err = b.createDevice(ctx, effective, false, mode == endpointSighting, at); err != nil {
			return "", err
		}
	default:
		// Weak-only sighting: attach to the strongest match, flag the rest.
		target = weakDevs[0]
		for _, other := range weakDevs[1:] {
			if err := b.candidate(ctx, target, other, "weak_identifiers_point_to_two_devices", byDevice[other], at); err != nil {
				return "", err
			}
			complete = false
		}
		weakDevs = nil
	}

	// The target is anchored: settle the devices matched through weak
	// identifiers only.
	for _, other := range weakDevs {
		if other == target {
			continue
		}
		rows := byDevice[other]
		if !hasAnchor(other) && (len(all[other]) == len(rows) || coversIPs(all[other], rows)) {
			pinned, err := b.pinned(ctx, target, other)
			if err != nil {
				return "", err
			}
			if !pinned {
				if err := b.merge(ctx, target, other, "absorb_provisional", rows); err != nil {
					return "", err
				}
				changed = true
				continue
			}
		}
		for _, r := range rows {
			if r.kind == ident.IP {
				// DHCP churn: the address now belongs to the target. The
				// move is recorded so it can be traced (and reversed).
				if _, err := b.tx.Exec(ctx, "update identifiers set device_id = $2, last_seen = greatest(last_seen, $3) where id = $1",
					r.id, target, at); err != nil {
					return "", fmt.Errorf("move identifier: %w", err)
				}
				var decision int64
				if err := b.tx.QueryRow(ctx, `insert into merge_decisions (action, device_a, device_b, detail, reason, decided_by)
					values ('move', $1, $2, $3, 'address now held by another device', 'auto') returning id`, target, other,
					map[string]any{"kind": string(r.kind), "value": r.value, "zone_id": r.zone, "collector_id": b.col.ID}).Scan(&decision); err != nil {
					return "", fmt.Errorf("record identifier move: %w", err)
				}
				if err := changes.Identity(ctx, b.tx, changes.IdentityEvent{
					Kind: "identity.moved", DecisionID: decision,
					DeviceID: target, PeerID: other, DecidedBy: "auto", Field: string(r.kind), Value: r.value,
					CollectorID: b.col.ID, At: at,
				}); err != nil {
					return "", err
				}
				moved[r.id] = true
				b.dirty[other] = struct{}{}
				changed = true
				continue
			}
			if err := b.candidate(ctx, target, other, "shared_"+string(r.kind), []*identRow{r}, at); err != nil {
				return "", err
			}
			complete = false
		}
	}

	// Attach what is new, refresh what is already there.
	entry := epEntry{device: target}
	added := false
	for _, id := range scoped {
		if m, ok := matched[id]; ok {
			if b.survivor(m.device) == target || moved[m.id] {
				b.touchIdent(m.id, at)
				entry.rows = append(entry.rows, m.id)
			}
			continue
		}
		var rowID int64
		if err := b.tx.QueryRow(ctx, `insert into identifiers (device_id, kind, value, site_id, zone_id, first_seen, last_seen)
			values ($1, $2, $3, $4, $5, $6, $6) returning id`,
			target, string(id.Kind), id.Value, b.site.id, nullable(id.zone), at).Scan(&rowID); err != nil {
			return "", fmt.Errorf("add identifier: %w", err)
		}
		entry.rows = append(entry.rows, rowID)
		added = true
	}
	if added || changed {
		b.dirty[target] = struct{}{}
	}
	if changed {
		b.epCache = map[string]epEntry{}
	}
	if complete {
		b.epCache[key] = entry
	}
	return target, nil
}

func (b *batch) touchIdent(id int64, at time.Time) {
	if cur, ok := b.identTouch[id]; !ok || at.After(cur) {
		b.identTouch[id] = at
	}
}

func (b *batch) lookup(ctx context.Context, ids []scopedID) ([]identRow, error) {
	kinds, values, zones := make([]string, len(ids)), make([]string, len(ids)), make([]string, len(ids))
	for n, id := range ids {
		kinds[n], values[n], zones[n] = string(id.Kind), id.Value, id.zone
	}
	rows, err := b.tx.Query(ctx, `select i.id, i.device_id, i.kind, i.value, coalesce(i.zone_id::text, '')
		from identifiers i
		join unnest($2::text[], $3::text[], $4::text[]) as q(kind, value, zone)
			on i.value = q.value and i.kind = q.kind and i.zone_id is not distinct from nullif(q.zone, '')::uuid
		where i.site_id = $1`, b.site.id, kinds, values, zones)
	if err != nil {
		return nil, fmt.Errorf("look up identifiers: %w", err)
	}
	return scanIdentRows(rows)
}

func scanIdentRows(rows pgx.Rows) ([]identRow, error) {
	defer rows.Close()
	var out []identRow
	for rows.Next() {
		var r identRow
		var kind string
		if err := rows.Scan(&r.id, &r.device, &kind, &r.value, &r.zone); err != nil {
			return nil, fmt.Errorf("scan identifier: %w", err)
		}
		r.kind = ident.Kind(kind)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read identifiers: %w", err)
	}
	return out, nil
}

func (b *batch) deviceIdentifiers(ctx context.Context, devices []string) (map[string][]identRow, error) {
	rows, err := b.tx.Query(ctx, `select id, device_id, kind, value, coalesce(zone_id::text, '')
		from identifiers where device_id = any($1::uuid[])`, devices)
	if err != nil {
		return nil, fmt.Errorf("load device identifiers: %w", err)
	}
	list, err := scanIdentRows(rows)
	if err != nil {
		return nil, err
	}
	out := map[string][]identRow{}
	for _, r := range list {
		out[r.device] = append(out[r.device], r)
	}
	return out, nil
}

// conflictingStrong reports whether two devices both carry an identifier of
// a strong kind and share none of them: two different serial numbers (or
// agent ids) are two different machines whatever else they share.
func conflictingStrong(a, b []identRow) bool {
	for _, kind := range []ident.Kind{ident.AgentID, ident.Serial} {
		av := map[string]bool{}
		for _, r := range a {
			if r.kind == kind {
				av[r.value] = true
			}
		}
		if len(av) == 0 {
			continue
		}
		has, shared := false, false
		for _, r := range b {
			if r.kind == kind {
				has = true
				shared = shared || av[r.value]
			}
		}
		if has && !shared {
			return true
		}
	}
	return false
}

// A device created as the end of a link or a conversation (placeholder) is
// not a placement (F-49): it carries no claim, and the first authoritative
// sighting of its own zone places it.
func (b *batch) createDevice(ctx context.Context, zone string, anchored, placeholder bool, at time.Time) (string, error) {
	if err := b.ing.newDeviceBudget(ctx, b.col); err != nil {
		return "", err
	}
	var id string
	if err := b.tx.QueryRow(ctx, `insert into devices (site_id, zone_id, provisional, placeholder, first_seen, last_seen, claimed_by)
		values ($1, $2, $3, $4, $5, $5, $6) returning id`, b.site.id, nullable(zone), !anchored, placeholder, at, nullable(map[bool]string{true: "", false: b.col.ID}[placeholder])).Scan(&id); err != nil {
		return "", fmt.Errorf("create device: %w", err)
	}
	b.dirty[id] = struct{}{}
	return id, nil
}

// pinned reports whether a human decision (a split or a pin) forbids merging
// the two devices automatically.
func (b *batch) pinned(ctx context.Context, x, y string) (bool, error) {
	var found bool
	if err := b.tx.QueryRow(ctx, `select exists (select 1 from merge_decisions
		where action in ('split', 'pin') and ((device_a = $1 and device_b = $2) or (device_a = $2 and device_b = $1)))`,
		x, y).Scan(&found); err != nil {
		return false, fmt.Errorf("check pins: %w", err)
	}
	return found, nil
}

// candidate records a pair of devices for the review queue.
func (b *batch) candidate(ctx context.Context, x, y, reason string, rows []*identRow, at time.Time) error {
	if x == y {
		return nil
	}
	if y < x {
		x, y = y, x
	}
	shared := make([]map[string]string, 0, len(rows))
	for _, r := range rows {
		shared = append(shared, map[string]string{"kind": string(r.kind), "value": r.value})
	}
	if _, err := b.tx.Exec(ctx, `insert into merge_candidates (site_id, device_a, device_b, reason, detail, first_seen, last_seen)
		values ($1, $2, $3, $4, $5, $6, $6)
		on conflict (device_a, device_b) do update set
			seen_count = merge_candidates.seen_count + 1,
			last_seen = greatest(merge_candidates.last_seen, excluded.last_seen)`,
		b.site.id, x, y, reason, map[string]any{"identifiers": shared}, at); err != nil {
		return fmt.Errorf("record merge candidate: %w", err)
	}
	return nil
}

// merge folds `gone` into `keep` inside the batch, keeping the in-memory
// state consistent.
func (b *batch) merge(ctx context.Context, keep, gone, reason string, rows []*identRow) error {
	// Pending edge writes refer to conversation ids the merge may fold.
	if err := b.flushEdges(ctx); err != nil {
		return err
	}
	shared := make([]map[string]string, 0, len(rows))
	for _, r := range rows {
		shared = append(shared, map[string]string{"kind": string(r.kind), "value": r.value})
	}
	if err := MergeDevices(ctx, b.tx, keep, gone, "auto", reason, map[string]any{"matched": shared}); err != nil {
		return err
	}
	b.merged[gone] = keep
	if t, ok := b.devTouch[gone]; ok {
		delete(b.devTouch, gone)
		for s := range t.sources {
			b.touchDevice(keep, t.first, s)
			b.touchDevice(keep, t.last, s)
		}
	}
	delete(b.dirty, gone)
	b.dirty[keep] = struct{}{}
	b.convCache = map[convKey]string{}
	b.epCache = map[string]epEntry{}
	return nil
}

// coversIPs reports whether a device has IP identifiers and every one of
// them is among the matched rows: nothing addressable would be left on it.
func coversIPs(all []identRow, matched []*identRow) bool {
	in := map[int64]bool{}
	for _, m := range matched {
		in[m.id] = true
	}
	n := 0
	for _, r := range all {
		if r.kind != ident.IP {
			continue
		}
		if !in[r.id] {
			return false
		}
		n++
	}
	return n > 0
}

// resolveMode says what a sighting is allowed to do to identities.
type resolveMode int

const (
	// identitySighting describes a device: it may create, upgrade and move.
	identitySighting resolveMode = iota
	// endpointSighting names the end of a link or conversation: when the end
	// belongs to another zone it is only looked up, never changed.
	endpointSighting
)

// quarantined is returned by resolve when a zone-bound collector describes a
// device or an address of another zone: the sighting is not applied.
type quarantined struct {
	device   string // the existing device it would have changed
	unplaced bool   // an unknown anchor without an address in the collector's zone
	agent    bool   // an agent naming a device that is not (yet) its own host (F-41)
}

func (q *quarantined) Error() string { return "sighting concerns another zone" }

// resolveRemote resolves the remote end of a link or conversation without
// changing anything that belongs to another zone: an existing device is
// used as it is; an unknown address becomes a provisional device holding
// only that address, in the zone of its CIDR, marked seen_from_outside.
func (b *batch) resolveRemote(ctx context.Context, key string, scoped []scopedID, matches []identRow, at time.Time) (string, error) {
	if len(matches) > 0 {
		best := matches[0]
		for _, m := range matches[1:] {
			if m.kind.Rank() < best.kind.Rank() || (m.kind.Rank() == best.kind.Rank() && m.id < best.id) {
				best = m
			}
		}
		b.epCache[key] = epEntry{device: best.device}
		return best.device, nil
	}
	for _, id := range scoped {
		if id.Kind != ident.IP || id.zone == "" || id.zone == b.col.ZoneID {
			continue
		}
		if b.transit {
			if err := b.ing.remotePlaceholderBudget(b.col); err != nil {
				return "", err
			}
		}
		if err := b.ing.newDeviceBudget(ctx, b.col); err != nil {
			return "", err
		}
		var dev string
		if err := b.tx.QueryRow(ctx, `insert into devices (site_id, zone_id, provisional, seen_from_outside, placeholder, first_seen, last_seen)
			values ($1, $2, true, true, true, $3, $3) returning id`, b.site.id, id.zone, at).Scan(&dev); err != nil {
			return "", fmt.Errorf("create remote device: %w", err)
		}
		if _, err := b.tx.Exec(ctx, `insert into identifiers (device_id, kind, value, site_id, zone_id, first_seen, last_seen)
			values ($1, 'ip', $2, $3, $4, $5, $5)`, dev, id.Value, b.site.id, id.zone, at); err != nil {
			return "", fmt.Errorf("add identifier: %w", err)
		}
		b.dirty[dev] = struct{}{}
		b.epCache[key] = epEntry{device: dev}
		return dev, nil
	}
	return "", rejectf("endpoint belongs to another zone and has no address to place it by")
}

// authoritative reports whether a sighting may decide where the device
// lives (F-19): from a collector bound to a zone, it carries an address
// inside that zone, or an address outside every zone CIDR (a public address
// in a DMZ, an unconfigured range); a site-wide collector's sightings count as
// authoritative (rule 4 of the F-19 decision). inside reports an address
// inside the collector's own zone CIDRs: an address outside every CIDR lets a
// collector describe and create devices, but not take over or place an
// existing device learned elsewhere (F-50, F-51). It is false for a
// site-wide collector (see insideZone).
func (b *batch) authoritative(scoped []scopedID) (auth, inside bool) {
	if b.col.ZoneID == "" {
		return true, false
	}
	for _, id := range scoped {
		if id.Kind != ident.IP {
			continue
		}
		addr, err := netip.ParseAddr(id.Value)
		if err != nil {
			continue
		}
		z, in := b.site.zoneForIP(addr, b.site.byID[b.col.ZoneID])
		if in && z != nil && z.id == b.col.ZoneID {
			return true, true
		}
		if !in { // outside every zone CIDR (public, unconfigured): the collector's own
			auth = true
		}
	}
	return auth, false
}

// insideZone reports whether the sighting carries an address inside the
// CIDRs of the zone (not merely scoped to it, as an address outside every
// CIDR is).
func (b *batch) insideZone(scoped []scopedID, zone string) bool {
	z := b.site.byID[zone]
	if z == nil {
		return false
	}
	for _, id := range scoped {
		if id.Kind != ident.IP {
			continue
		}
		if addr, err := netip.ParseAddr(id.Value); err == nil {
			if _, ok := z.contains(addr); ok {
				return true
			}
		}
	}
	return false
}

type zoneVerdict int

const (
	zoneOwn      zoneVerdict = iota // everything concerns the collector's own zone
	zoneForeign                     // another zone's address or device: not for this collector
	zoneConflict                    // two claims with authority from different zones: both to review
)

// zoneCheck decides what a sighting from a zone-bound collector may do
// (F-01, F-19). Nothing is ever taken over automatically: a sighting that
// carries an address of another zone, or matches a device placed outside the
// collector's zone (a device without a zone counts as elsewhere), is not
// applied. When both the device's placement and the sighting have authority
// (each by an address of its own zone), the conflict goes to review with
// both claims and the device stays where it is. device names the existing
// device the sighting would have changed (matched by the strongest
// identifier). A link-endpoint placeholder the sighting may take over
// (takeover, F-49) is the collector's own.
func (b *batch) zoneCheck(ctx context.Context, scoped []scopedID, matches []identRow, auth, inside, takeover bool) (zoneVerdict, string, error) {
	own := b.site.byID[b.col.ZoneID]
	best := ""
	if len(matches) > 0 {
		m := matches[0]
		for _, x := range matches[1:] {
			if x.kind.Rank() < m.kind.Rank() || (x.kind.Rank() == m.kind.Rank() && x.id < m.id) {
				m = x
			}
		}
		best = m.device
	}
	for _, id := range scoped {
		if id.Kind != ident.IP {
			continue
		}
		addr, err := netip.ParseAddr(id.Value)
		if err != nil {
			continue
		}
		if z, inside := b.site.zoneForIP(addr, own); inside && (z == nil || z.id != b.col.ZoneID) {
			return zoneForeign, best, nil
		}
	}
	if len(matches) == 0 || takeover {
		return zoneOwn, "", nil
	}
	devices := make([]string, 0, len(matches))
	for _, m := range matches {
		devices = append(devices, m.device)
	}
	// A device under conflicting-authority review: any further claim with
	// authority joins the review, anything else is foreign to everyone.
	var pending *string
	if err := b.tx.QueryRow(ctx, `select min(id::text) from devices where id = any($1::uuid[]) and conflict_pending`, devices).Scan(&pending); err != nil {
		return 0, "", fmt.Errorf("check device review: %w", err)
	}
	if pending != nil {
		if auth {
			return zoneConflict, *pending, nil
		}
		return zoneForeign, *pending, nil
	}
	var elsewhere *string
	var authoritative bool
	err := b.tx.QueryRow(ctx, `select id::text, zone_authoritative from devices where id = any($1::uuid[])
		and zone_id is distinct from $2 order by id limit 1`, devices, b.col.ZoneID).Scan(&elsewhere, &authoritative)
	if errors.Is(err, pgx.ErrNoRows) {
		return zoneOwn, "", nil
	}
	if err != nil {
		return 0, "", fmt.Errorf("check device zones: %w", err)
	}
	if authoritative && auth {
		return zoneConflict, *elsewhere, nil
	}
	// A placeholder (named only as a link or conversation end, F-49) or an
	// unplaced device (F-19) is not a placement: an authoritative sighting
	// places it, without review (claim still sends a move out of an OT or
	// passive_only zone to review, F-50). An address outside every zone CIDR
	// is authority enough only over a device learned in the collector's own
	// zone alone (F-51): otherwise any zone-bound collector could claim a
	// device another zone's switch learned by inventing such an address.
	if auth && !authoritative {
		var unplaced bool
		if err := b.tx.QueryRow(ctx, `select bool_and(unplaced or placeholder) from devices where id = any($1::uuid[]) and zone_id is distinct from $2`,
			devices, b.col.ZoneID).Scan(&unplaced); err != nil {
			return 0, "", fmt.Errorf("check unplaced devices: %w", err)
		}
		if unplaced && !inside {
			if unplaced, err = b.learnedOnlyIn(ctx, devices, b.col.ZoneID); err != nil {
				return 0, "", err
			}
		}
		if unplaced {
			return zoneOwn, "", nil
		}
	}
	return zoneForeign, *elsewhere, nil
}

// createUnplaced records a device named only as the end of a link or a
// conversation by a zone-bound collector without authority over it (F-19):
// no zone, no claim, provisional until an authoritative sighting places it.
func (b *batch) createUnplaced(ctx context.Context, at time.Time) (string, error) {
	if err := b.ing.newDeviceBudget(ctx, b.col); err != nil {
		return "", err
	}
	var id string
	if err := b.tx.QueryRow(ctx, `insert into devices (site_id, provisional, unplaced, placeholder, first_seen, last_seen)
		values ($1, true, true, true, $2, $2) returning id`, b.site.id, at).Scan(&id); err != nil {
		return "", fmt.Errorf("create unplaced device: %w", err)
	}
	b.dirty[id] = struct{}{}
	return id, nil
}

// claim records an authoritative sighting of a device (F-19, F-49):
//
//   - a device under a conflicting-authority review stays unplaced pending
//     review whoever claims it next (the claim joins the review), until a
//     human applies one of the claims (b.reviewed);
//   - a second claim with authority from another zone (conflict) puts the
//     device under review;
//   - otherwise the device is placed: a placeholder, an unplaced device or a
//     link-endpoint placeholder the sighting takes over (takeover, F-49)
//     takes the zone of the sighting, and the collector becomes its
//     claimant. A move out of another zone is recorded (recordZoneMove).
func (b *batch) claim(ctx context.Context, device, zone string, conflict, takeover bool, at time.Time) error {
	var pending, placeholder bool
	var placedIn, from *string
	if err := b.tx.QueryRow(ctx, `select conflict_pending, case when zone_authoritative and claimed_by is distinct from $2 then coalesce(zone_id::text, '') end,
		zone_id::text, unplaced or placeholder
		from devices where id = $1`, device, b.col.ID).Scan(&pending, &placedIn, &from, &placeholder); err != nil {
		return fmt.Errorf("read device placement: %w", err)
	}
	// A site-wide claim that places the device by an address of another zone
	// than the one another collector placed it in is a conflicting claim too.
	if b.col.ZoneID == "" && placedIn != nil && zone != "" && *placedIn != zone {
		conflict = true
	}
	// A device learned in an OT or passive_only zone is never placed in
	// another zone automatically: the claim goes to review (F-50).
	if (takeover || placeholder) && !pending && !conflict && !b.reviewed && (from == nil || *from != zone) {
		guarded, err := b.learnedInGuardedZone(ctx, []string{device}, zone)
		if err != nil {
			return err
		}
		conflict = guarded
	}
	if (pending || conflict) && !b.reviewed {
		return b.markConflict(ctx, device, !pending)
	}
	if _, err := b.tx.Exec(ctx, `update devices set zone_authoritative = true, claimed_by = $2, placement_migrated = false,
		zone_id = case when ($4 and not zone_authoritative) or unplaced or placeholder or conflict_pending then nullif($3, '')::uuid else zone_id end,
		unplaced = false, placeholder = false, conflict_pending = false,
		provisional = case when conflict_pending then false else provisional end
		where id = $1 and ($4 or not zone_authoritative or claimed_by is distinct from $2 or placement_migrated or unplaced or placeholder or conflict_pending)`,
		device, b.col.ID, zone, takeover); err != nil {
		return fmt.Errorf("establish device zone: %w", err)
	}
	b.dirty[device] = struct{}{}
	if (takeover || placeholder) && !pending && from != nil && zone != "" && *from != zone {
		return b.recordZoneMove(ctx, device, *from, zone, at)
	}
	return nil
}

// endpointTakeover reports whether an authoritative sighting may take over
// the devices it matched in another zone (F-49, F-50): each holds nothing but
// MAC addresses (what a link end names: an LLDP neighbour, a MAC-table entry)
// and no fact, carries no placement (not zone_authoritative, no claimant),
// is not under review and was not learned in an OT or passive_only zone; and
// the sighting carries an address inside the CIDRs of the zone it would place
// the device in (an address outside every CIDR does not count). Such a device
// was placed by a switch's tables, not described; nothing is deleted, the
// move is recorded.
func (b *batch) endpointTakeover(ctx context.Context, scoped []scopedID, matches []identRow, zone string) (bool, error) {
	if zone == "" || !b.insideZone(scoped, zone) {
		return false, nil
	}
	devices := make([]string, 0, len(matches))
	for _, m := range matches {
		devices = append(devices, m.device)
	}
	var ok *bool
	if err := b.tx.QueryRow(ctx, `select bool_and(d.zone_id is distinct from $2::uuid and not d.conflict_pending
			and not d.zone_authoritative and d.claimed_by is null
			and not exists (select 1 from identifiers i where i.device_id = d.id and i.kind <> 'mac')
			and not exists (select 1 from attributes a where a.device_id = d.id))
		from devices d where d.id = any($1::uuid[])`, devices, zone).Scan(&ok); err != nil {
		return false, fmt.Errorf("check link-endpoint placeholders: %w", err)
	}
	if ok == nil || !*ok {
		return false, nil
	}
	guarded, err := b.learnedInGuardedZone(ctx, devices, zone)
	return !guarded, err
}

// sourceZones returns the zones the devices were learned in: their own zone
// and the zones of the devices they are linked to (the switch whose tables
// named them). Devices without a zone add nothing.
func (b *batch) sourceZones(ctx context.Context, devices []string) ([]string, error) {
	rows, err := b.tx.Query(ctx, `select d.zone_id::text from devices d where d.id = any($1::uuid[]) and d.zone_id is not null
		union select o.zone_id::text from physical_links l
			join devices o on o.id = case when l.a_device = any($1::uuid[]) then l.b_device else l.a_device end
		where (l.a_device = any($1::uuid[]) or l.b_device = any($1::uuid[])) and o.zone_id is not null`, devices)
	if err != nil {
		return nil, fmt.Errorf("read source zones: %w", err)
	}
	zones, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("read source zones: %w", err)
	}
	return zones, nil
}

// learnedInGuardedZone reports whether a device was learned in an OT or
// passive_only zone other than zone: such a device never leaves that zone
// without review (F-50).
func (b *batch) learnedInGuardedZone(ctx context.Context, devices []string, zone string) (bool, error) {
	zones, err := b.sourceZones(ctx, devices)
	if err != nil {
		return false, err
	}
	for _, z := range zones {
		if info := b.site.byID[z]; z != zone && info != nil && info.guarded {
			return true, nil
		}
	}
	return false, nil
}

// learnedOnlyIn reports whether a device was learned in zone and in no other
// zone (F-51).
func (b *batch) learnedOnlyIn(ctx context.Context, devices []string, zone string) (bool, error) {
	zones, err := b.sourceZones(ctx, devices)
	if err != nil {
		return false, err
	}
	for _, z := range zones {
		if z != zone {
			return false, nil
		}
	}
	return len(zones) > 0, nil
}

// recordZoneMove records that an authoritative sighting moved a device
// first placed by a switch's tables into its own zone (F-49): a merge
// decision (action move, detail kind "zone") and its identity.moved event.
func (b *batch) recordZoneMove(ctx context.Context, device, from, to string, at time.Time) error {
	name := ""
	if z := b.site.byID[to]; z != nil {
		name = z.name
	}
	var decision int64
	if err := b.tx.QueryRow(ctx, `insert into merge_decisions (action, device_a, detail, reason, decided_by)
		values ('move', $1, $2, 'placed in its own zone: it was known only as the end of a link from another zone', 'auto') returning id`, device,
		map[string]any{"kind": "zone", "value": name, "from_zone_id": from, "zone_id": to, "collector_id": b.col.ID}).Scan(&decision); err != nil {
		return fmt.Errorf("record zone move: %w", err)
	}
	return changes.Identity(ctx, b.tx, changes.IdentityEvent{
		Kind: "identity.moved", DecisionID: decision, DeviceID: device, DecidedBy: "auto",
		Field: "zone", Value: name, FromZoneID: from, CollectorID: b.col.ID, At: at,
	})
}

// markConflict puts a device under conflicting-authority review (F-19,
// decision): unplaced pending review (provisional, no claimant, the zone
// whose CIDR alone holds every address of the device, otherwise none), and
// every claim in the review queue as one group: the current sighting and,
// when the review starts, the latest sighting of each other collector that
// described the device. Nothing is deleted; the end state does not depend on
// the order the claims arrived in.
func (b *batch) markConflict(ctx context.Context, device string, starts bool) error {
	addrs := []ident.ID{}
	suggested, name := b.suggestZone(ctx, addrs, device)
	if _, err := b.tx.Exec(ctx, `update devices set conflict_pending = true, provisional = true, zone_authoritative = false,
		claimed_by = null, unplaced = false, placeholder = false, zone_id = nullif($2, '')::uuid where id = $1`, device, suggested); err != nil {
		return fmt.Errorf("mark conflicting authority: %w", err)
	}
	b.dirty[device] = struct{}{}
	reason := reasonConflict
	if name != "" {
		reason += " Suggested: zone " + name + " (every address of the device lies in its CIDR only)."
	}
	if err := b.queueClaim(ctx, b.col.ID, device, suggested, reason, b.curPayload); err != nil {
		return err
	}
	if !starts {
		// the other claims are queued already; their suggestion follows the
		// device's addresses
		_, err := b.tx.Exec(ctx, `update quarantined_sightings set suggested_zone_id = nullif($2, '')::uuid, reason = $3
			where conflict_group = $1`, ConflictGroup(device), suggested, reason)
		return err
	}
	rows, err := b.tx.Query(ctx, `select distinct on (collector_id) collector_id::text, payload from observations
		where device_id = $1 and kind = 'device' and collector_id is not null and collector_id <> $2
		order by collector_id, received_at desc, id desc`, device, b.col.ID)
	if err != nil {
		return fmt.Errorf("read earlier claims: %w", err)
	}
	type earlier struct {
		collector string
		payload   []byte
	}
	var list []earlier
	var c earlier
	if _, err := pgx.ForEachRow(rows, []any{&c.collector, &c.payload}, func() error {
		list = append(list, earlier{c.collector, append([]byte(nil), c.payload...)})
		return nil
	}); err != nil {
		return fmt.Errorf("read earlier claims: %w", err)
	}
	for _, e := range list {
		if err := b.queueClaim(ctx, e.collector, device, suggested, reason, e.payload); err != nil {
			return err
		}
	}
	return nil
}
