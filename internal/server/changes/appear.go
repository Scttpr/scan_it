package changes

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// ConvFacts is what the rules need about a new conversation.
type ConvFacts struct {
	ID, SrcID, DstDeviceID, ExternalID string
	SrcZoneID, SrcZoneKind, SrcKind    string
	DstZoneID, DstZoneKind, DstKind    string
	FlowClass, Tool                    string
	Inbound, Writes                    bool
	FirstSeen                          time.Time
	// ExtNew: the external end has no older conversation in the site, so
	// this conversation also makes it appear (external.appeared).
	ExtNew       bool
	ExtFirstSeen time.Time
}

func (c ConvFacts) subject() Subject {
	return Subject{
		ZoneKind: c.SrcZoneKind, PeerZoneKind: c.DstZoneKind, DeviceKind: c.SrcKind, PeerDeviceKind: c.DstKind,
		FlowClass: c.FlowClass, External: c.ExternalID != "", Inbound: c.Inbound, Writes: c.Writes, RemoteTool: c.Tool,
	}
}

// convSelect reads ConvFacts; the caller adds the where clause and the
// expression of ExtNew ($ext_new).
const convSelect = `select c.id::text, c.src_device::text, coalesce(c.dst_device::text, ''), coalesce(c.dst_external::text, ''),
	coalesce(s.zone_id::text, ''), coalesce(sz.kind, ''), s.kind,
	coalesce(dd.zone_id::text, ''), coalesce(dz.kind, ''), coalesce(dd.kind, ''),
	c.flow_class, c.remote_access_tool, c.inbound, c.writes_observed, c.first_seen,
	%s, coalesce(e.first_seen, c.first_seen)
from conversations c join devices s on s.id = c.src_device left join zones sz on sz.id = s.zone_id
left join devices dd on dd.id = c.dst_device left join zones dz on dz.id = dd.zone_id
left join external_endpoints e on e.id = c.dst_external
where %s
order by c.first_seen, c.id`

func scanConv(r pgx.CollectableRow) (ConvFacts, error) {
	var c ConvFacts
	err := r.Scan(&c.ID, &c.SrcID, &c.DstDeviceID, &c.ExternalID, &c.SrcZoneID, &c.SrcZoneKind, &c.SrcKind,
		&c.DstZoneID, &c.DstZoneKind, &c.DstKind, &c.FlowClass, &c.Tool, &c.Inbound, &c.Writes, &c.FirstSeen,
		&c.ExtNew, &c.ExtFirstSeen)
	return c, err
}

// LoadNewConversations reads conversations just created (ids). Their
// external end is new when no other conversation of the site reaches it.
func LoadNewConversations(ctx context.Context, db DB, ids []string) ([]ConvFacts, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := db.Query(ctx, fmt.Sprintf(convSelect,
		`c.dst_external is not null and not exists (select 1 from conversations o where o.dst_external = c.dst_external and o.id <> all($1::uuid[]))`,
		`c.id = any($1::uuid[])`), ids)
	if err != nil {
		return nil, fmt.Errorf("read new conversations: %w", err)
	}
	return pgx.CollectRows(rows, scanConv)
}

// Conversations queues conversation.appeared (materialised or digested per
// Materialise) and external.appeared for the first conversation to a new
// external end.
func (e *Emitter) Conversations(list []ConvFacts) {
	if e.extSeen == nil {
		e.extSeen = map[string]bool{}
	}
	for _, c := range list {
		s := c.subject()
		mat := Materialise(s)
		sev, why := Rate("conversation.appeared", s)
		e.Add(Event{
			OccurredAt: c.FirstSeen, ZoneID: c.SrcZoneID, Kind: "conversation.appeared", Severity: sev, Explain: why,
			DeviceID: c.SrcID, PeerDeviceID: c.DstDeviceID, ConversationID: c.ID, ExternalID: c.ExternalID,
			Detail: map[string]any{"inbound": c.Inbound, "writes": c.Writes},
		}, mat, c.FlowClass)
		if c.ExtNew && !e.extSeen[c.ExternalID] {
			e.extSeen[c.ExternalID] = true
			sev, why := Rate("external.appeared", s)
			e.Add(Event{
				OccurredAt: c.ExtFirstSeen, ZoneID: c.SrcZoneID, Kind: "external.appeared", Severity: sev, Explain: why,
				DeviceID: c.SrcID, ConversationID: c.ID, ExternalID: c.ExternalID,
			}, mat, c.FlowClass)
		}
	}
}

// Links queues link.appeared for physical links just created.
func (e *Emitter) Links(ctx context.Context, db DB, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	return e.links(ctx, db, `l.id = any($1::uuid[])`, ids)
}

func (e *Emitter) links(ctx context.Context, db DB, where string, args ...any) error {
	rows, err := db.Query(ctx, `select l.id::text, l.a_device::text, l.b_device::text, l.first_seen,
			coalesce(a.zone_id::text, b.zone_id::text, ''), coalesce(az.kind, ''), coalesce(bz.kind, ''), l.kind
		from physical_links l join devices a on a.id = l.a_device join devices b on b.id = l.b_device
		left join zones az on az.id = a.zone_id left join zones bz on bz.id = b.zone_id
		where `+where+` order by l.first_seen, l.id`, args...)
	if err != nil {
		return fmt.Errorf("read new links: %w", err)
	}
	type link struct {
		id, a, b     string
		first        time.Time
		zone, az, bz string
		kind         string
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (link, error) {
		var l link
		err := r.Scan(&l.id, &l.a, &l.b, &l.first, &l.zone, &l.az, &l.bz, &l.kind)
		return l, err
	})
	if err != nil {
		return fmt.Errorf("read new links: %w", err)
	}
	for _, l := range list {
		sev, why := Rate("link.appeared", Subject{ZoneKind: l.az, PeerZoneKind: l.bz})
		e.Add(Event{
			OccurredAt: l.first, ZoneID: l.zone, Kind: "link.appeared", Severity: sev, Explain: why,
			DeviceID: l.a, PeerDeviceID: l.b, LinkID: l.id, NewValue: l.kind,
		}, true, "")
	}
	return nil
}

// IdentityEvent describes a merge_decisions row as it is inserted.
type IdentityEvent struct {
	Kind        string // identity.merged, identity.split, identity.moved
	DecisionID  int64
	DeviceID    string // the survivor, the original, the new holder
	PeerID      string // the absorbed device, the created one, the previous holder
	DecidedBy   string // "auto" or a user subject
	Field       string // identity.moved: identifier kind
	Value       string // identity.moved: identifier value
	FromZoneID  string // identity.moved of a zone: the zone the device left (detail.from_zone_id)
	CollectorID string
	At          time.Time // zero = now
}

// Identity writes the event of a merge_decisions row (§5.4). merge_decisions
// stays the source of truth for undo; detail.decision_id points to it.
func Identity(ctx context.Context, db DB, ev IdentityEvent) error {
	return identity(ctx, db, ev, "", false)
}

func identity(ctx context.Context, db DB, ev IdentityEvent, actor string, backfilled bool) error {
	var site, zone, zoneKind, kind, peerName, peerKind, fromKind string
	var opted bool
	err := db.QueryRow(ctx, `select d.site_id::text, coalesce(d.zone_id::text, ''), coalesce(z.kind, ''), d.kind, s.track_personal_history,
			coalesce(p.display_name, ''), coalesce(p.kind, ''), coalesce(f.kind, '')
		from devices d join sites s on s.id = d.site_id left join zones z on z.id = d.zone_id
		left join devices p on p.id = nullif($2, '')::uuid
		left join zones f on f.id = nullif($3, '')::uuid
		where d.id = $1`, ev.DeviceID, ev.PeerID, ev.FromZoneID).Scan(&site, &zone, &zoneKind, &kind, &opted, &peerName, &peerKind, &fromKind)
	if err != nil {
		return fmt.Errorf("record identity change: %w", err)
	}
	manual := ev.DecidedBy != "" && ev.DecidedBy != "auto"
	sev, why := Rate(ev.Kind, Subject{ZoneKind: zoneKind, FromZoneKind: fromKind, DeviceKind: kind, Manual: manual, Field: ev.Field})
	at := ev.At
	if at.IsZero() {
		at = time.Now()
	}
	// No address or name timeline of a person's machine (§8) unless opted in.
	personal := !opted && (Personal(kind) || Personal(peerKind))
	out := Event{
		OccurredAt: at, SiteID: site, ZoneID: zone, Kind: ev.Kind, Severity: sev, Explain: why,
		DeviceID: ev.DeviceID, PeerDeviceID: ev.PeerID, CollectorID: ev.CollectorID, Field: ev.Field,
		Actor:  map[bool]string{true: ev.DecidedBy, false: "ingest"}[manual],
		Detail: map[string]any{"decision_id": ev.DecisionID}, Backfilled: backfilled,
	}
	if actor != "" {
		out.Actor = actor
	}
	if ev.FromZoneID != "" {
		// the zone the device left sees the move in its feed (zone filter)
		out.Detail["from_zone_id"] = ev.FromZoneID
	}
	if !personal {
		out.NewValue = ev.Value
		if ev.Kind == "identity.merged" {
			out.OldValue = peerName
		}
	}
	return Insert(ctx, db, []Event{out})
}
