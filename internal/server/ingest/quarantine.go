package ingest

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/ident"
)

// MaxOpenQuarantinePerCollector bounds the review queue one collector can
// fill. Beyond it, further sightings of that collector fold into one row
// per target zone, so a hostile collector cannot flood the queue.
const MaxOpenQuarantinePerCollector = 500

// Quarantine reasons, stored as sentences for the reviewer.
const (
	reasonForeignDevice  = "A collector bound to one zone described a device that belongs to another zone. Nothing was changed; apply it only if this collector should be trusted for that device."
	reasonForeignAddress = "A collector bound to one zone described a device with an address inside another zone. Nothing was created; apply it only if this collector should be trusted for that zone."
	reasonTransit        = "A collector bound to one zone, which does not observe passing traffic, reported a conversation between two other zones. Nothing was recorded; apply it only if this collector should be trusted for those zones."
	reasonConflict       = "Conflicting authority: collectors of different zones each place this device by an address inside their own zone. Its evidence is kept; the device is unplaced pending review and every claim is in this group. Apply the right claim (the others of the group are then closed)."
	reasonUnplaced       = "A collector bound to one zone named a MAC or serial nobody knows, without an address inside its zone. Nothing was created, so no zone can be pre-empted; apply it if this collector should be trusted for that device."
	reasonAgent          = "A host agent named a device that is not its own host (by a MAC, address or name of an existing device). Nothing was changed and the agent is not bound to it; apply it only if this device really is the agent's host."
	reasonOverflow       = "This collector has too many sightings waiting for review; further sightings about this zone are folded into this row (only the latest is kept)."
)

// ContentHash identifies what a stored sighting says, independent of when
// it was observed: a repeat with the same content keeps the hash, a repeat
// with different content changes it. Reviewers decide on a hash, so a
// collector cannot swap the content between review and decision.
func ContentHash(o *scanitv1.Observation) ([]byte, error) {
	c, ok := proto.Clone(o).(*scanitv1.Observation)
	if !ok {
		return nil, errors.New("content hash: not an observation")
	}
	c.ObservedAt = nil
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("content hash: %w", err)
	}
	sum := sha256.Sum256(raw)
	return sum[:], nil
}

// quarantine records a device sighting that was not applied because a
// zone-bound collector described a device (or an address) of another zone
// (F-01). The sighting itself is kept so a reviewer can apply it later.
//
// Sightings of one collector about one target fold into one row with a
// counter: the target is the existing device the sighting matched, or, when
// it would have created a device, the foreign address it carries. Past
// MaxOpenQuarantinePerCollector open rows, a collector's new targets fold
// into a single overflow row per zone. A discarded row stays discarded and
// only counts repeats; an applied row is reopened by a new sighting.
func (b *batch) quarantine(ctx context.Context, ids []ident.ID, q quarantined, at time.Time, kind string) error {
	device := q.device
	if b.curObs == nil {
		return errors.New("quarantine: no current observation")
	}
	hash, err := ContentHash(b.curObs)
	if err != nil {
		return err
	}
	list := make([]map[string]string, 0, len(ids))
	for _, id := range ids {
		list = append(list, map[string]string{"kind": string(id.Kind), "value": id.Value})
	}
	sort.Slice(list, func(i, j int) bool { return list[i]["kind"]+list[i]["value"] < list[j]["kind"]+list[j]["value"] })

	var target, targetZone, reason, suggested, group string
	conflictKind := "foreign_zone"
	if device != "" {
		var zone *string
		if err := b.tx.QueryRow(ctx, "select zone_id::text from devices where id = $1", device).Scan(&zone); err != nil {
			return fmt.Errorf("quarantine: device zone: %w", err)
		}
		if zone != nil {
			targetZone = *zone
		}
		target, reason = "device:"+device, reasonForeignDevice
	} else {
		own := b.site.byID[b.col.ZoneID]
		for _, id := range ids {
			if id.Kind != ident.IP {
				continue
			}
			addr, err := netip.ParseAddr(id.Value)
			if err != nil {
				continue
			}
			if z, inside := b.site.zoneForIP(addr, own); inside && z != nil && z.id != b.col.ZoneID {
				target, targetZone = "address:"+z.id+"/"+addr.String(), z.id
				break
			}
		}
		if target == "" { // not expected: resolve only quarantines for a device or an address
			parts := make([]string, 0, len(list))
			for _, l := range list {
				parts = append(parts, l["kind"]+"="+l["value"])
			}
			target = "identifiers:" + strings.Join(parts, "|")
		}
		reason = reasonForeignAddress
	}
	switch {
	case q.unplaced:
		reason, conflictKind = reasonUnplaced, "unplaced"
	case q.agent:
		reason, conflictKind = reasonAgent, "agent_adoption"
	}
	if kind != "device" {
		target, reason, conflictKind = kind+"|"+target, reasonTransit, "transit"
	}
	fp := sha256.Sum256([]byte(target))

	// Flood guard: a collector with too many open rows gets one row per zone.
	var exists bool
	var open int
	if err := b.tx.QueryRow(ctx, `select exists (select 1 from quarantined_sightings where collector_id = $1 and fingerprint = $2),
		(select count(*) from quarantined_sightings where collector_id = $1 and status = 'open')`, b.col.ID, fp[:]).Scan(&exists, &open); err != nil {
		return fmt.Errorf("quarantine: count: %w", err)
	}
	if !exists && open >= MaxOpenQuarantinePerCollector {
		fp = sha256.Sum256([]byte("overflow:" + targetZone))
		reason, conflictKind, group, suggested = reasonOverflow, "overflow", "", ""
		device = "" // the overflow row stands for many targets
	}
	if _, err := b.tx.Exec(ctx, `insert into quarantined_sightings as q (site_id, collector_id, device_id, target_zone_id, reason, fingerprint,
			detail, observation, content_hash, first_seen, last_seen, conflict_kind, suggested_zone_id, conflict_group)
		values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10, $11, $12, $13)
		on conflict (collector_id, fingerprint) do update set
			seen_count = case when q.status = 'applied' then 1 else q.seen_count + 1 end,
			first_seen = case when q.status = 'applied' then excluded.first_seen else q.first_seen end,
			last_seen = greatest(q.last_seen, excluded.last_seen),
			device_id = case when q.status = 'discarded' then q.device_id else excluded.device_id end,
			target_zone_id = case when q.status = 'discarded' then q.target_zone_id else excluded.target_zone_id end,
			reason = case when q.status = 'discarded' then q.reason else excluded.reason end,
			conflict_kind = case when q.status = 'discarded' then q.conflict_kind else excluded.conflict_kind end,
			suggested_zone_id = case when q.status = 'discarded' then q.suggested_zone_id else excluded.suggested_zone_id end,
			conflict_group = case when q.status = 'discarded' then q.conflict_group else excluded.conflict_group end,
			detail = case when q.status = 'discarded' then q.detail else excluded.detail end,
			observation = case when q.status = 'discarded' then q.observation else excluded.observation end,
			content_hash = case when q.status = 'discarded' then q.content_hash else excluded.content_hash end,
			status = case when q.status = 'applied' then 'open' else q.status end,
			resolved_by = case when q.status = 'applied' then null else q.resolved_by end,
			resolved_reason = case when q.status = 'applied' then '' else q.resolved_reason end,
			resolved_at = case when q.status = 'applied' then null else q.resolved_at end`,
		b.site.id, b.col.ID, nullable(device), nullable(targetZone), reason, fp[:],
		map[string]any{"kind": kind, "identifiers": list}, b.curPayload, hash, at, conflictKind, nullable(suggested), group); err != nil {
		return fmt.Errorf("quarantine sighting: %w", err)
	}
	b.quarantinedCount++
	return nil
}

// ApplyQuarantined applies a stored device sighting on behalf of the
// collector that sent it, with site-wide authority: the zone limit that
// quarantined it (F-01) is lifted for this one sighting, every other rule
// (validation, identity merge, privacy scrubbing, per-device caps) applies
// as on ingest. zoneName is the collector's own zone, used when the stored
// observation named none. The caller holds the site lock (LockSite) and
// owns the transaction; the sighting is stored again as evidence.
func (i *Ingester) ApplyQuarantined(ctx context.Context, tx pgx.Tx, col Collector, zoneName string, payload []byte) error {
	o := &scanitv1.Observation{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(payload, o); err != nil {
		return rejectf("the stored sighting cannot be read")
	}
	if o.GetDevice() == nil && o.GetConversation() == nil {
		return rejectf("only device and conversation sightings can be applied")
	}
	if o.GetZone() == "" {
		o.Zone = zoneName
	}
	col.ZoneID = "" // site-wide authority for this sighting only
	b, err := newBatch(ctx, i, tx, col, "")
	if err != nil {
		return err
	}
	b.reviewed = true
	if err := b.observeOne(ctx, o, false); err != nil {
		return err
	}
	return b.flush(ctx)
}

// RejectionMessage returns the message of a per-observation rejection.
func RejectionMessage(err error) (string, bool) {
	var r *rejection
	if errors.As(err, &r) {
		return r.msg, true
	}
	return "", false
}

// suggestZone names, for a reviewer, the zone the device's addresses (those
// it holds and those of the new claim) all lie in, when exactly one zone's
// CIDR holds them. It is a suggestion, never applied (F-19, rule 2).
func (b *batch) suggestZone(ctx context.Context, ids []ident.ID, device string) (zoneID, name string) {
	addrs := []string{}
	for _, id := range ids {
		if id.Kind == ident.IP {
			addrs = append(addrs, id.Value)
		}
	}
	if device != "" {
		rows, err := b.tx.Query(ctx, "select value from identifiers where device_id = $1 and kind = 'ip'", device)
		if err == nil {
			held, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err == nil {
				addrs = append(addrs, held...)
			}
		}
	}
	zones := map[string]bool{}
	for _, a := range addrs {
		addr, err := netip.ParseAddr(a)
		if err != nil {
			continue
		}
		for _, z := range b.site.zones {
			if _, ok := z.contains(addr); ok {
				zones[z.id] = true
			}
		}
	}
	if len(zones) != 1 {
		return "", ""
	}
	for id := range zones {
		return id, b.site.byID[id].name
	}
	return "", ""
}

// ConflictGroup is the id shared by the queue entries of one conflict over a
// device (the claimant's and the incumbent's).
func ConflictGroup(device string) string {
	return "conflict-" + device
}

// queueClaim puts one collector's claim on a device under conflicting-
// authority review in the queue (one row per collector and device; a new
// claim from the same collector refreshes it).
func (b *batch) queueClaim(ctx context.Context, collector, device, suggested, reason string, payload []byte) error {
	var hash []byte
	if len(payload) > 0 {
		o := &scanitv1.Observation{}
		if protojson.Unmarshal(payload, o) == nil {
			hash, _ = ContentHash(o)
		}
	}
	var zone *string
	if err := b.tx.QueryRow(ctx, "select zone_id::text from collectors where id = $1", collector).Scan(&zone); err != nil {
		return fmt.Errorf("queue claim: %w", err)
	}
	fp := sha256.Sum256([]byte("conflict:" + device))
	if _, err := b.tx.Exec(ctx, `insert into quarantined_sightings as q (site_id, collector_id, device_id, target_zone_id, reason, fingerprint,
			detail, observation, content_hash, status, conflict_kind, suggested_zone_id, conflict_group)
		values ($1, $2, $3, $4, $5, $6, '{"kind": "device"}', $7, $8, 'open', 'conflicting_authority', nullif($9, '')::uuid, $10)
		on conflict (collector_id, fingerprint) do update set seen_count = q.seen_count + 1, last_seen = now(),
			observation = excluded.observation, content_hash = excluded.content_hash, reason = excluded.reason,
			suggested_zone_id = excluded.suggested_zone_id, conflict_group = excluded.conflict_group,
			status = case when q.status = 'discarded' then q.status else 'open' end`,
		b.site.id, collector, device, zone, reason, fp[:], payload, hash, suggested, ConflictGroup(device)); err != nil {
		return fmt.Errorf("queue claim: %w", err)
	}
	b.quarantinedCount++
	return nil
}
