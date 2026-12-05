package ingest

import (
	"context"
	"errors"
	"fmt"
	"strings"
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

	steps := []string{
		`update identifiers set device_id = $1 where device_id = $2`,
		// attributes: the better (then newer) value per (key, source) wins
		`insert into attributes (device_id, key, source, collector_id, value, confidence, observed_at, trust)
			select $1, key, source, collector_id, value, confidence, observed_at, trust from attributes where device_id = $2
			on conflict (device_id, key, source, collector_id) do update set
				value = excluded.value, confidence = excluded.confidence, observed_at = excluded.observed_at, trust = excluded.trust
			where (excluded.confidence, excluded.observed_at) > (attributes.confidence, attributes.observed_at)`,
		`delete from attributes where device_id = $2`,
		`update interfaces i set device_id = $1 where device_id = $2 and not exists (
			select 1 from interfaces k where k.device_id = $1 and k.name = i.name and k.mac is not distinct from i.mac)`,
		`delete from interfaces where device_id = $2`,
		`update services s set device_id = $1 where device_id = $2 and not exists (
			select 1 from services k where k.device_id = $1 and k.ip is not distinct from s.ip
				and k.transport = s.transport and k.port = s.port)`,
		`delete from services where device_id = $2`,
		`update software s set device_id = $1 where device_id = $2 and not exists (
			select 1 from software k where k.device_id = $1 and k.vendor = s.vendor and k.product = s.product
				and k.version = s.version)`,
		`delete from software where device_id = $2`,
		`update processes p set device_id = $1 where device_id = $2 and not exists (
			select 1 from processes k where k.device_id = $1 and k.name = p.name and k.path = p.path
				and k.username = p.username)`,
		`delete from processes where device_id = $2`,
		`update observations set device_id = $1 where device_id = $2`,
		`update devices k set
				first_seen = least(k.first_seen, g.first_seen), last_seen = greatest(k.last_seen, g.last_seen),
				sources = (select coalesce(array_agg(distinct x order by x), '{}') from unnest(k.sources || g.sources) as u(x))
			from devices g where k.id = $1 and g.id = $2`,
		`update devices set merged_into = $1 where id = $2 or merged_into = $2`,
		`delete from merge_candidates where (device_a = $2 or device_b = $2) and status = 'open'`,
	}
	// a candidate for this pair, if any, is resolved by the merge
	if _, err := tx.Exec(ctx, `update merge_candidates set status = 'merged', resolved_by = $3, resolved_reason = $4, resolved_at = now()
		where device_a = least($1::uuid, $2::uuid) and device_b = greatest($1::uuid, $2::uuid)`, keep, gone, decidedBy, reason); err != nil {
		return fmt.Errorf("merge: resolve candidate: %w", err)
	}
	for _, q := range steps {
		args := []any{keep, gone}
		if !strings.Contains(q, "$1") {
			q, args = strings.ReplaceAll(q, "$2", "$1"), []any{gone}
		}
		if _, err := tx.Exec(ctx, q, args...); err != nil {
			return fmt.Errorf("merge: %w", err)
		}
	}
	if err := mergeLinks(ctx, tx, keep, gone); err != nil {
		return err
	}
	if err := mergeConversations(ctx, tx, keep, gone); err != nil {
		return err
	}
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

func mergeLinks(ctx context.Context, tx pgx.Tx, keep, gone string) error {
	type link struct {
		site, a, aIf, b, bIf, kind, source string
		vlan                               *int32
		first, last                        time.Time
	}
	rows, err := tx.Query(ctx, `delete from physical_links where a_device = $1 or b_device = $1
		returning site_id, a_device, a_interface, b_device, b_interface, kind, vlan, source, first_seen, last_seen`, gone)
	if err != nil {
		return fmt.Errorf("merge: move links: %w", err)
	}
	links, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (link, error) {
		var l link
		err := r.Scan(&l.site, &l.a, &l.aIf, &l.b, &l.bIf, &l.kind, &l.vlan, &l.source, &l.first, &l.last)
		return l, err
	})
	if err != nil {
		return fmt.Errorf("merge: move links: %w", err)
	}
	for _, l := range links {
		if l.a == gone {
			l.a = keep
		}
		if l.b == gone {
			l.b = keep
		}
		if l.a == l.b {
			continue // the link was between the two merged devices
		}
		if l.b < l.a {
			l.a, l.b, l.aIf, l.bIf = l.b, l.a, l.bIf, l.aIf
		}
		if _, err := tx.Exec(ctx, upsertLinkSQL, l.site, l.a, l.aIf, l.b, l.bIf, l.kind, l.vlan, l.source, l.first, l.last); err != nil {
			return fmt.Errorf("merge: move links: %w", err)
		}
	}
	return nil
}

func mergeConversations(ctx context.Context, tx pgx.Tx, keep, gone string) error {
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
						remote_access_evidence = greatest(k.remote_access_evidence, g.remote_access_evidence)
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

// UndoMerge reverses a recorded merge as far as the record allows: the
// merged-away device comes back and takes the identifiers it brought
// (merge_decisions.detail.moved_identifiers). Facts, interfaces, links and
// conversations that were folded into the survivor stay there, because the
// merge does not record which rows came from which device; they re-attach to
// the revived device as new sightings arrive. The undo is recorded as a
// split, which also keeps the pair from being merged automatically again.
// The caller holds the site lock. It returns the two device ids.
func UndoMerge(ctx context.Context, tx pgx.Tx, decisionID int64, decidedBy, reason string) (keep, gone string, err error) {
	var action string
	var detail struct {
		Moved []struct {
			Kind  string `json:"kind"`
			Value string `json:"value"`
			Zone  string `json:"zone_id"`
		} `json:"moved_identifiers"`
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
	if _, err := tx.Exec(ctx, `update merge_candidates set status = 'dismissed', resolved_by = $3, resolved_reason = $4, resolved_at = now()
		where device_a = least($1::uuid, $2::uuid) and device_b = greatest($1::uuid, $2::uuid)`, keep, gone, decidedBy, reason); err != nil {
		return "", "", fmt.Errorf("undo merge: %w", err)
	}
	if err := RefreshDevices(ctx, tx, []string{keep, gone}); err != nil {
		return "", "", err
	}
	return keep, gone, nil
}
