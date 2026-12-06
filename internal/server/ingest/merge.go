package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"scanit.local/scanit/internal/server/changes"
)

// MergeDevices folds device `gone` into device `keep`: identifiers, facts
// and edges move, the row of `gone` is kept with merged_into set, and the
// decision is recorded in merge_decisions. The caller holds the site lock
// and refreshes `keep` afterwards (RefreshDevices).
func MergeDevices(ctx context.Context, tx pgx.Tx, keep, gone, decidedBy, reason string, detail map[string]any) error {
	if keep == gone {
		return fmt.Errorf("merge: a device cannot be merged into itself")
	}
	// What moved is recorded so the merge can be undone.
	rows, err := tx.Query(ctx, "select kind, value, coalesce(zone_id::text, '') from identifiers where device_id = $1 order by id", gone)
	if err != nil {
		return fmt.Errorf("merge: read identifiers: %w", err)
	}
	movedIDs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (map[string]string, error) {
		var kind, value, zone string
		err := r.Scan(&kind, &value, &zone)
		return map[string]string{"kind": kind, "value": value, "zone_id": zone}, err
	})
	if err != nil {
		return fmt.Errorf("merge: read identifiers: %w", err)
	}
	if detail == nil {
		detail = map[string]any{}
	}
	detail["moved_identifiers"] = movedIDs
	// Both names as they were: the survivor may take the hostname of `gone`,
	// and an undo must still say which record is which.
	var keepName, goneName string
	if err := tx.QueryRow(ctx, "select coalesce((select display_name from devices where id = $1), ''), coalesce((select display_name from devices where id = $2), '')", keep, gone).
		Scan(&keepName, &goneName); err != nil {
		return fmt.Errorf("merge: read names: %w", err)
	}
	detail["keep_name"], detail["gone_name"] = keepName, goneName
	undo := undoRecord{Moved: map[string][]int64{}, Copied: map[string][]int64{}}

	// a candidate for this pair, if any, is resolved by the merge
	if _, err := tx.Exec(ctx, `update merge_candidates set status = 'merged', resolved_by = $3, resolved_reason = $4, resolved_at = now()
		where device_a = least($1::uuid, $2::uuid) and device_b = greatest($1::uuid, $2::uuid)`, keep, gone, decidedBy, reason); err != nil {
		return fmt.Errorf("merge: resolve candidate: %w", err)
	}
	if _, err := tx.Exec(ctx, `update identifiers set device_id = $1 where device_id = $2`, keep, gone); err != nil {
		return fmt.Errorf("merge: move identifiers: %w", err)
	}
	// Attributes: the better (then newer) value per (key, source, collector)
	// wins. Both sides are kept in the decision so an undo can put them back.
	if err := tx.QueryRow(ctx, `select
			(select coalesce(jsonb_agg(to_jsonb(g)), '[]') from attributes g where g.device_id = $2),
			(select coalesce(jsonb_agg(to_jsonb(k)), '[]') from attributes k join attributes g on g.device_id = $2
				and (g.key, g.source, g.collector_id) = (k.key, k.source, k.collector_id) where k.device_id = $1),
			(select first_seen from devices where id = $1), (select sources from devices where id = $1)`, keep, gone).
		Scan(&undo.Attributes, &undo.KeepAttributes, &undo.FirstSeen, &undo.Sources); err != nil {
		return fmt.Errorf("merge: read attributes: %w", err)
	}
	if _, err := tx.Exec(ctx, `insert into attributes (device_id, key, source, collector_id, value, confidence, observed_at, trust)
			select $1, key, source, collector_id, value, confidence, observed_at, trust from attributes where device_id = $2
			on conflict (device_id, key, source, collector_id) do update set
				value = excluded.value, confidence = excluded.confidence, observed_at = excluded.observed_at, trust = excluded.trust
			where (excluded.confidence, excluded.observed_at) > (attributes.confidence, attributes.observed_at)`, keep, gone); err != nil {
		return fmt.Errorf("merge: attributes: %w", err)
	}
	if _, err := tx.Exec(ctx, `delete from attributes where device_id = $1`, gone); err != nil {
		return fmt.Errorf("merge: attributes: %w", err)
	}
	// Inventory rows move unless the survivor has the same one; the ids of
	// both kinds are recorded.
	for _, inv := range inventories {
		var copied, moved []int64
		if err := tx.QueryRow(ctx, `select coalesce(array_agg(k.id order by k.id), '{}') from `+inv.table+` g
			join `+inv.table+` k on k.device_id = $1 and `+inv.same+` where g.device_id = $2`, keep, gone).Scan(&copied); err != nil {
			return fmt.Errorf("merge: %s: %w", inv.table, err)
		}
		rows, err := tx.Query(ctx, `update `+inv.table+` g set device_id = $1 where g.device_id = $2 and not exists (
			select 1 from `+inv.table+` k where k.device_id = $1 and `+inv.same+`) returning g.id`, keep, gone)
		if err == nil {
			moved, err = pgx.CollectRows(rows, pgx.RowTo[int64])
		}
		if err != nil {
			return fmt.Errorf("merge: %s: %w", inv.table, err)
		}
		if _, err := tx.Exec(ctx, `delete from `+inv.table+` where device_id = $1`, gone); err != nil {
			return fmt.Errorf("merge: %s: %w", inv.table, err)
		}
		undo.Moved[inv.table], undo.Copied[inv.table] = moved, copied
	}
	rows, err = tx.Query(ctx, `update observations set device_id = $1 where device_id = $2 returning id`, keep, gone)
	if err == nil {
		undo.Observations, err = pgx.CollectRows(rows, pgx.RowTo[int64])
	}
	if err != nil {
		return fmt.Errorf("merge: move observations: %w", err)
	}
	rows, err = tx.Query(ctx, `update devices set merged_into = $1 where merged_into = $2 returning id::text`, keep, gone)
	if err == nil {
		undo.Redirected, err = pgx.CollectRows(rows, pgx.RowTo[string])
	}
	if err != nil {
		return fmt.Errorf("merge: redirect earlier merges: %w", err)
	}
	if err := tx.QueryRow(ctx, `with d as (delete from merge_candidates where (device_a = $1 or device_b = $1) and status = 'open'
		returning to_jsonb(merge_candidates) as c) select coalesce(jsonb_agg(c), '[]') from d`, gone).Scan(&undo.Candidates); err != nil {
		return fmt.Errorf("merge: drop candidates: %w", err)
	}
	if _, err := tx.Exec(ctx, `update devices k set
			first_seen = least(k.first_seen, g.first_seen), last_seen = greatest(k.last_seen, g.last_seen),
			sources = (select coalesce(array_agg(distinct x order by x), '{}') from unnest(k.sources || g.sources) as u(x))
		from devices g where k.id = $1 and g.id = $2`, keep, gone); err != nil {
		return fmt.Errorf("merge: %w", err)
	}
	if _, err := tx.Exec(ctx, `update devices set merged_into = $1 where id = $2`, keep, gone); err != nil {
		return fmt.Errorf("merge: %w", err)
	}
	if undo.Links, err = mergeLinks(ctx, tx, keep, gone); err != nil {
		return err
	}
	if err := mergeConversations(ctx, tx, keep, gone, &undo.Conversations); err != nil {
		return err
	}
	detail["undo"] = undo
	var decision int64
	if err := tx.QueryRow(ctx, `insert into merge_decisions (action, device_a, device_b, detail, reason, decided_by)
		values ('merge', $1, $2, $3, $4, $5) returning id`, keep, gone, detail, reason, decidedBy).Scan(&decision); err != nil {
		return fmt.Errorf("merge: record decision: %w", err)
	}
	if err := changes.Identity(ctx, tx, changes.IdentityEvent{
		Kind: "identity.merged", DecisionID: decision,
		DeviceID: keep, PeerID: gone, DecidedBy: decidedBy,
	}); err != nil {
		return err
	}
	// the absorbed device's state record now says where it went
	return changes.SyncDeviceHistory(ctx, tx, []string{gone})
}

// movedLink is a physical link of the merged-away device as it was, and
// whether the merge created its counterpart on the survivor (a link between
// the two devices has none).
type movedLink struct {
	Site    string    `json:"site_id"`
	A       string    `json:"a"`
	AIf     string    `json:"a_if"`
	B       string    `json:"b"`
	BIf     string    `json:"b_if"`
	Kind    string    `json:"kind"`
	VLAN    *int32    `json:"vlan,omitempty"`
	Source  string    `json:"source"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
	Created bool      `json:"created,omitempty"`
	// the collectors that reported it (edge provenance; empty when unknown)
	Collectors []string `json:"collectors,omitempty"`
}

// survivorKey is the link as the merge rewrote it onto the survivor; ok is
// false when it joined the two merged devices.
func (l movedLink) survivorKey(keep, gone string) (a, aIf, b, bIf string, ok bool) {
	a, aIf, b, bIf = l.A, l.AIf, l.B, l.BIf
	if a == gone {
		a = keep
	}
	if b == gone {
		b = keep
	}
	if b < a {
		a, b, aIf, bIf = b, a, bIf, aIf
	}
	return a, aIf, b, bIf, a != b
}

func mergeLinks(ctx context.Context, tx pgx.Tx, keep, gone string) ([]movedLink, error) {
	rows, err := tx.Query(ctx, `delete from physical_links where a_device = $1 or b_device = $1
		returning site_id, a_device, a_interface, b_device, b_interface, kind, vlan, source, first_seen, last_seen, collectors::text[]`, gone)
	if err != nil {
		return nil, fmt.Errorf("merge: move links: %w", err)
	}
	links, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (movedLink, error) {
		var l movedLink
		err := r.Scan(&l.Site, &l.A, &l.AIf, &l.B, &l.BIf, &l.Kind, &l.VLAN, &l.Source, &l.First, &l.Last, &l.Collectors)
		return l, err
	})
	if err != nil {
		return nil, fmt.Errorf("merge: move links: %w", err)
	}
	for i, l := range links {
		a, aIf, b, bIf, ok := l.survivorKey(keep, gone)
		if !ok {
			continue // the link was between the two merged devices
		}
		if err := tx.QueryRow(ctx, `select not exists (select 1 from physical_links
			where a_device = $1 and a_interface = $2 and b_device = $3 and b_interface = $4)`, a, aIf, b, bIf).Scan(&links[i].Created); err != nil {
			return nil, fmt.Errorf("merge: move links: %w", err)
		}
		if _, err := tx.Exec(ctx, upsertLinkSQL, l.Site, a, aIf, b, bIf, l.Kind, l.VLAN, l.Source, l.First, l.Last, l.Collectors); err != nil {
			return nil, fmt.Errorf("merge: move links: %w", err)
		}
	}
	return links, nil
}

// movedConv is a conversation the merge moved whole onto the survivor, with
// its endpoints as they were.
type movedConv struct {
	ID  string  `json:"id"`
	Src string  `json:"src"`
	Dst *string `json:"dst,omitempty"`
}

// mergeConversations moves or folds the conversations of `gone` onto `keep`
// and appends those it moved whole to `moved`.
func mergeConversations(ctx context.Context, tx pgx.Tx, keep, gone string, moved *[]movedConv) error {
	type conv struct {
		id, src, transport     string
		dstDevice, dstExternal *string
		port                   int32
	}
	rows, err := tx.Query(ctx, `select id, src_device, dst_device, dst_external, transport, dst_port
		from conversations where src_device = $1 or dst_device = $1`, gone)
	if err != nil {
		return fmt.Errorf("merge: read conversations: %w", err)
	}
	convs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (conv, error) {
		var c conv
		err := r.Scan(&c.id, &c.src, &c.dstDevice, &c.dstExternal, &c.transport, &c.port)
		return c, err
	})
	if err != nil {
		return fmt.Errorf("merge: read conversations: %w", err)
	}
	for _, c := range convs {
		was := movedConv{ID: c.id, Src: c.src, Dst: c.dstDevice}
		if c.src == gone {
			c.src = keep
		}
		if c.dstDevice != nil && *c.dstDevice == gone {
			c.dstDevice = &keep
		}
		if c.dstDevice != nil && *c.dstDevice == c.src {
			// The two merged devices were talking to each other: no edge left.
			if err := DeleteConversation(ctx, tx, c.id); err != nil {
				return err
			}
			continue
		}
		var existing string
		err := tx.QueryRow(ctx, `select id from conversations
			where src_device = $1 and dst_device is not distinct from $2 and dst_external is not distinct from $3
				and transport = $4 and dst_port = $5 and id <> $6`,
			c.src, c.dstDevice, c.dstExternal, c.transport, c.port, c.id).Scan(&existing)
		switch {
		case err == nil:
			// Same edge already exists on the survivor: add the volumes up.
			for _, q := range []string{
				`insert into flow_stats as f (conversation_id, bucket, granularity, bytes_out, bytes_in, packets, flows, sampled)
					select $1, bucket, granularity, bytes_out, bytes_in, packets, flows, sampled from flow_stats where conversation_id = $2
					on conflict (conversation_id, granularity, bucket) do update set
						bytes_out = f.bytes_out + excluded.bytes_out, bytes_in = f.bytes_in + excluded.bytes_in,
						packets = f.packets + excluded.packets, flows = f.flows + excluded.flows, sampled = f.sampled or excluded.sampled`,
				`update conversations k set
						first_seen = least(k.first_seen, g.first_seen), last_seen = greatest(k.last_seen, g.last_seen),
						sources = scanit_array_union(k.sources, g.sources, 32),
						src_processes = scanit_array_union(k.src_processes, g.src_processes, 16),
						dst_processes = scanit_array_union(k.dst_processes, g.dst_processes, 16),
						dst_domains = scanit_array_union(k.dst_domains, g.dst_domains, 16),
						flow_class = case when g.flow_class = 'third_party' then g.flow_class else k.flow_class end,
						inbound = k.inbound or g.inbound,
						app_proto = case when g.app_proto_decoded and not k.app_proto_decoded then g.app_proto
							when k.app_proto = '' then g.app_proto else k.app_proto end,
						app_proto_decoded = k.app_proto_decoded or g.app_proto_decoded,
						sampled = k.sampled or g.sampled,
						writes_observed = k.writes_observed or g.writes_observed,
						remote_access_tool = coalesce(nullif(k.remote_access_tool, ''), g.remote_access_tool),
						remote_access_account = coalesce(nullif(k.remote_access_account, ''), g.remote_access_account),
						remote_access_evidence = greatest(k.remote_access_evidence, g.remote_access_evidence),
						collectors = array(select distinct x from unnest(k.collectors || g.collectors) as u(x) order by x)
					from conversations g where k.id = $1 and g.id = $2`,
			} {
				if _, err := tx.Exec(ctx, q, existing, c.id); err != nil {
					return fmt.Errorf("merge: fold conversation: %w", err)
				}
			}
			// The source reports move too, and the survivor's minutes are derived
			// again from all of them: the same traffic seen under two identities
			// is not counted twice across sources (one collector's reports of
			// the two identities are different flows: they add up).
			if _, err := tx.Exec(ctx, `insert into flow_stats_src as s (conversation_id, bucket, source_class, collector_id, bytes_out, bytes_in, packets, flows)
				select $1, bucket, source_class, collector_id, bytes_out, bytes_in, packets, flows from flow_stats_src where conversation_id = $2
				on conflict (conversation_id, bucket, source_class, collector_id) do update set
					bytes_out = s.bytes_out + excluded.bytes_out, bytes_in = s.bytes_in + excluded.bytes_in,
					packets = s.packets + excluded.packets, flows = s.flows + excluded.flows`, existing, c.id); err != nil {
				return fmt.Errorf("merge: fold flow reports: %w", err)
			}
			if err := DeleteConversation(ctx, tx, c.id); err != nil {
				return err
			}
			if err := ResolveConversationVolumes(ctx, tx, existing); err != nil {
				return err
			}
		case errors.Is(err, pgx.ErrNoRows):
			if _, err := tx.Exec(ctx, "update conversations set src_device = $2, dst_device = $3 where id = $1",
				c.id, c.src, c.dstDevice); err != nil {
				return fmt.Errorf("merge: move conversation: %w", err)
			}
			*moved = append(*moved, was)
		default:
			return fmt.Errorf("merge: find conversation: %w", err)
		}
	}
	return nil
}

// DeleteConversation removes a conversation and its buckets (flow_stats has
// no foreign key because it is partitioned).
func DeleteConversation(ctx context.Context, tx pgx.Tx, id string) error {
	if _, err := tx.Exec(ctx, "delete from flow_stats_src where conversation_id = $1", id); err != nil {
		return fmt.Errorf("delete flow reports: %w", err)
	}
	if _, err := tx.Exec(ctx, "delete from flow_stats where conversation_id = $1", id); err != nil {
		return fmt.Errorf("delete flow buckets: %w", err)
	}
	if _, err := tx.Exec(ctx, "delete from conversations where id = $1", id); err != nil {
		return fmt.Errorf("delete conversation: %w", err)
	}
	return nil
}

// ErrCannotUndo is returned when a merge decision cannot be undone.
var ErrCannotUndo = errors.New("merge cannot be undone")

// undoRecord is what a merge moved, kept in merge_decisions.detail.undo so
// the merge can be undone. It is removed once the merge is undone.
type undoRecord struct {
	// the merged-away device's attributes, and the survivor's attributes
	// with the same (key, source, collector) as they were before the merge
	Attributes     json.RawMessage `json:"attributes"`
	KeepAttributes json.RawMessage `json:"keep_attributes"`
	// per inventory table: rows that moved, and survivor rows that stood for
	// an identical row of the merged-away device (that row was dropped)
	Moved         map[string][]int64 `json:"moved"`
	Copied        map[string][]int64 `json:"copied"`
	Observations  []int64            `json:"observations"`
	Redirected    []string           `json:"redirected"` // devices merged into `gone` earlier
	Candidates    json.RawMessage    `json:"candidates"` // open review pairs of `gone`
	Links         []movedLink        `json:"links"`
	Conversations []movedConv        `json:"conversations"`
	FirstSeen     time.Time          `json:"first_seen"` // the survivor's, before
	Sources       []string           `json:"sources"`
}

// inventories are the per-device tables a merge moves, with the condition
// under which a row g of the merged-away device duplicates a survivor row k.
var inventories = [...]struct{ table, same string }{
	{"interfaces", "k.name = g.name and k.mac is not distinct from g.mac"},
	{"services", "k.ip is not distinct from g.ip and k.transport = g.transport and k.port = g.port"},
	{"software", "k.vendor = g.vendor and k.product = g.product and k.version = g.version"},
	{"processes", "k.name = g.name and k.path = g.path and k.username = g.username"},
}

// UndoMerge reverses a recorded merge: the merged-away device comes back
// with the identifiers it brought (detail.moved_identifiers) and, for merges
// recorded with detail.undo, its attributes, interfaces, services,
// software, processes, observations, physical links and the conversations
// that moved whole; the survivor gets back the attribute values the merge
// overwrote, and both devices' facts are derived again. What cannot be
// separated stays on the survivor: a conversation both devices had with the
// same peer (the traffic was added up), and one between the two devices
// (deleted). Changes the survivor saw after the merge stay with it. The undo
// is recorded as a split, which keeps the pair from being merged
// automatically again, and the pair goes back to the review queue for a
// human decision. The caller holds the site lock. It returns the two device
// ids.
func UndoMerge(ctx context.Context, tx pgx.Tx, decisionID int64, decidedBy, reason string) (keep, gone string, err error) {
	var action string
	var detail struct {
		Moved []struct {
			Kind  string `json:"kind"`
			Value string `json:"value"`
			Zone  string `json:"zone_id"`
		} `json:"moved_identifiers"`
		Matched []struct {
			Kind  string `json:"kind"`
			Value string `json:"value"`
		} `json:"matched"`
		Undo *undoRecord `json:"undo"`
	}
	var goneID *string
	err = tx.QueryRow(ctx, "select action, device_a, device_b::text, detail from merge_decisions where id = $1", decisionID).
		Scan(&action, &keep, &goneID, &detail)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && (action != "merge" || goneID == nil)) {
		return "", "", fmt.Errorf("%w: no such merge decision", ErrCannotUndo)
	}
	if err != nil {
		return "", "", fmt.Errorf("undo merge: %w", err)
	}
	gone = *goneID
	var current *string
	err = tx.QueryRow(ctx, "select merged_into::text from devices where id = $1", gone).Scan(&current)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && (current == nil || *current != keep)) {
		return "", "", fmt.Errorf("%w: the device is gone or was merged elsewhere since", ErrCannotUndo)
	}
	if err != nil {
		return "", "", fmt.Errorf("undo merge: %w", err)
	}
	var keepMerged *string
	if err := tx.QueryRow(ctx, "select merged_into::text from devices where id = $1", keep).Scan(&keepMerged); err != nil || keepMerged != nil {
		return "", "", fmt.Errorf("%w: the surviving device was itself merged since", ErrCannotUndo)
	}
	if _, err := tx.Exec(ctx, "update devices set merged_into = null where id = $1", gone); err != nil {
		return "", "", fmt.Errorf("undo merge: %w", err)
	}
	moved := 0
	for _, m := range detail.Moved {
		tag, err := tx.Exec(ctx, `update identifiers set device_id = $1 where device_id = $2 and kind = $3 and value = $4
			and zone_id is not distinct from nullif($5, '')::uuid`, gone, keep, m.Kind, m.Value, m.Zone)
		if err != nil {
			return "", "", fmt.Errorf("undo merge: %w", err)
		}
		moved += int(tag.RowsAffected())
	}
	if moved == 0 {
		return "", "", fmt.Errorf("%w: none of the identifiers it brought are on the survivor any more", ErrCannotUndo)
	}
	if detail.Undo != nil {
		if err := restoreMerged(ctx, tx, keep, gone, detail.Undo); err != nil {
			return "", "", err
		}
	}
	// the copies of attribute values are not needed any more
	if _, err := tx.Exec(ctx, "update merge_decisions set detail = detail - 'undo' where id = $1", decisionID); err != nil {
		return "", "", fmt.Errorf("undo merge: %w", err)
	}
	var split int64
	if err := tx.QueryRow(ctx, `insert into merge_decisions (action, device_a, device_b, detail, reason, decided_by)
		values ('split', $1, $2, $3, $4, $5) returning id`, keep, gone, map[string]any{"undo_of": decisionID, "identifiers": detail.Moved},
		reason, decidedBy).Scan(&split); err != nil {
		return "", "", fmt.Errorf("undo merge: %w", err)
	}
	if err := changes.Identity(ctx, tx, changes.IdentityEvent{
		Kind: "identity.split", DecisionID: split,
		DeviceID: keep, PeerID: gone, DecidedBy: decidedBy,
	}); err != nil {
		return "", "", err
	}
	// Back to the review queue: undoing says "not like this", not "these are
	// two machines" (that is Dismiss).
	shared := []map[string]string{}
	for _, m := range detail.Matched {
		shared = append(shared, map[string]string{"kind": m.Kind, "value": m.Value})
	}
	if len(shared) == 0 {
		for _, m := range detail.Moved {
			shared = append(shared, map[string]string{"kind": m.Kind, "value": m.Value})
		}
	}
	if _, err := tx.Exec(ctx, `insert into merge_candidates (site_id, device_a, device_b, reason, detail)
		select site_id, least($1::uuid, $2::uuid), greatest($1::uuid, $2::uuid), 'merge_undone', $3 from devices where id = $1
		on conflict (device_a, device_b) do update set status = 'open', reason = excluded.reason, detail = excluded.detail,
			last_seen = now(), resolved_by = null, resolved_reason = '', resolved_at = null`,
		keep, gone, map[string]any{"identifiers": shared}); err != nil {
		return "", "", fmt.Errorf("undo merge: requeue the pair: %w", err)
	}
	if err := RefreshDevices(ctx, tx, []string{keep, gone}); err != nil {
		return "", "", err
	}
	return keep, gone, nil
}

// restoreMerged moves back what a merge recorded in u (see undoRecord).
func restoreMerged(ctx context.Context, tx pgx.Tx, keep, gone string, u *undoRecord) error {
	attrs, keepAttrs := string(u.Attributes), string(u.KeepAttributes)
	if attrs == "" || attrs == "null" {
		attrs = "[]"
	}
	if keepAttrs == "" || keepAttrs == "null" {
		keepAttrs = "[]"
	}
	cands := string(u.Candidates)
	if cands == "" || cands == "null" {
		cands = "[]"
	}
	// A survivor attribute that still holds exactly what the merge brought
	// gets its earlier value back, or goes when it had none; one updated by
	// a sighting since is left alone.
	const same = `(a.key, a.source, a.collector_id) = (g.key, g.source, g.collector_id)
		and (a.value, a.confidence, a.observed_at) = (g.value, g.confidence, g.observed_at)`
	type step struct {
		q    string
		args []any
	}
	steps := []step{
		{`update attributes a set value = k.value, confidence = k.confidence, observed_at = k.observed_at, trust = k.trust
			from jsonb_populate_recordset(null::attributes, $2::jsonb) g
			join jsonb_populate_recordset(null::attributes, $3::jsonb) k using (key, source, collector_id)
			where a.device_id = $1 and ` + same, []any{keep, attrs, keepAttrs}},
		{`delete from attributes a using jsonb_populate_recordset(null::attributes, $2::jsonb) g
			where a.device_id = $1 and ` + same + ` and not exists (
				select 1 from jsonb_populate_recordset(null::attributes, $3::jsonb) k
				where (k.key, k.source, k.collector_id) = (g.key, g.source, g.collector_id))`, []any{keep, attrs, keepAttrs}},
		{`insert into attributes select r.* from jsonb_array_elements($2::jsonb) x,
			jsonb_populate_record(null::attributes, x || jsonb_build_object('device_id', $1::uuid)) r
			on conflict do nothing`, []any{gone, attrs}},
		{`update observations set device_id = $1 where device_id = $2 and id = any($3)`, []any{gone, keep, u.Observations}},
		{`update devices set merged_into = $1 where merged_into = $2 and id = any($3::uuid[])`, []any{gone, keep, u.Redirected}},
		{`insert into merge_candidates overriding system value select r.* from jsonb_array_elements($1::jsonb) x,
			jsonb_populate_record(null::merge_candidates, x) r on conflict do nothing`, []any{cands}},
		{`update devices k set first_seen = $2,
				sources = (select coalesce(array_agg(distinct s order by s), '{}') from unnest(k.sources) as u(s)
					where s = any($3::text[]) or not s = any(g.sources))
			from devices g where k.id = $1 and g.id = $4`, []any{keep, u.FirstSeen, u.Sources, gone}},
	}
	for _, inv := range inventories {
		steps = append(steps,
			step{`update ` + inv.table + ` set device_id = $1 where device_id = $2 and id = any($3)`, []any{gone, keep, u.Moved[inv.table]}},
			step{`insert into ` + inv.table + ` overriding user value select r.* from ` + inv.table + ` k,
				jsonb_populate_record(null::` + inv.table + `, to_jsonb(k) || jsonb_build_object('device_id', $1::uuid)) r
				where k.device_id = $2 and k.id = any($3) on conflict do nothing`, []any{gone, keep, u.Copied[inv.table]}})
	}
	for _, s := range steps {
		if _, err := tx.Exec(ctx, s.q, s.args...); err != nil {
			return fmt.Errorf("undo merge: %w", err)
		}
	}
	for _, l := range u.Links {
		if a, aIf, b, bIf, ok := l.survivorKey(keep, gone); ok && l.Created {
			if _, err := tx.Exec(ctx, `delete from physical_links where a_device = $1 and a_interface = $2
				and b_device = $3 and b_interface = $4`, a, aIf, b, bIf); err != nil {
				return fmt.Errorf("undo merge: links: %w", err)
			}
		}
		if _, err := tx.Exec(ctx, upsertLinkSQL, l.Site, l.A, l.AIf, l.B, l.BIf, l.Kind, l.VLAN, l.Source, l.First, l.Last, l.Collectors); err != nil {
			return fmt.Errorf("undo merge: links: %w", err)
		}
	}
	for _, c := range u.Conversations {
		if _, err := tx.Exec(ctx, `update conversations set src_device = $2, dst_device = $3
			where id = $1 and (src_device = $4 or dst_device = $4)`, c.ID, c.Src, c.Dst, keep); err != nil {
			return fmt.Errorf("undo merge: conversations: %w", err)
		}
	}
	return nil
}
