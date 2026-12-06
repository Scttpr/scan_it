package api

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/encoding/protojson"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/ingest"
	"scanit.local/scanit/internal/server/model"
	"scanit.local/scanit/internal/server/store"
)

// UndoMerge reverses a merge recorded in merge_decisions, named by its id or
// by the surviving device (its most recent merge that was not undone yet).
// See ingest.UndoMerge for what comes back and what stays on the survivor.
func (s adminService) UndoMerge(ctx context.Context, req *connect.Request[scanitv1.UndoMergeRequest]) (*connect.Response[scanitv1.UndoMergeResponse], error) {
	a, m := s.a, req.Msg
	var decision int64
	if m.GetDecisionId() != "" {
		if _, err := fmtSscan(m.GetDecisionId(), &decision); err != nil || decision <= 0 {
			return nil, invalidArg("decision_id is not a merge decision id")
		}
	}
	device, err := optionalID("device_id", m.GetDeviceId())
	if err != nil {
		return nil, err
	}
	if decision == 0 && device == "" {
		return nil, invalidArg("decision_id or device_id is required")
	}
	reason := cleanText(m.GetReason(), 500)
	resp := &scanitv1.UndoMergeResponse{}
	err = store.InTx(ctx, a.pool, func(tx pgx.Tx) error {
		if decision == 0 {
			err := tx.QueryRow(ctx, `select m.id from merge_decisions m where m.action = 'merge' and m.device_a = $1
				and not exists (select 1 from merge_decisions u where u.action = 'split' and u.detail->>'undo_of' = m.id::text)
				order by m.id desc limit 1`, device).Scan(&decision)
			if errors.Is(err, pgx.ErrNoRows) {
				return connect.NewError(connect.CodeFailedPrecondition, errors.New("the device has no merge to undo"))
			}
			if err != nil {
				return err
			}
		}
		var keep, site string
		err := tx.QueryRow(ctx, `select m.device_a, d.site_id from merge_decisions m join devices d on d.id = m.device_a
			where m.id = $1 and m.action = 'merge'`, decision).Scan(&keep, &site)
		if errors.Is(err, pgx.ErrNoRows) {
			return notFound("merge decision")
		}
		if err != nil {
			return err
		}
		if device != "" && device != keep {
			return invalidArg("decision %d is not a merge into device %s", decision, device)
		}
		if err := ingest.LockSite(ctx, tx, site); err != nil {
			return err
		}
		keep, gone, err := ingest.UndoMerge(ctx, tx, decision, userFrom(ctx).Subject, reason)
		if errors.Is(err, ingest.ErrCannotUndo) {
			return connect.NewError(connect.CodeFailedPrecondition, err)
		}
		if err != nil {
			return err
		}
		if err := a.audit(ctx, tx, keep, map[string]any{"decision": decision, "restored": gone, "reason": reason}); err != nil {
			return err
		}
		if resp.Survivor, err = loadDevice(ctx, tx, keep); err != nil {
			return err
		}
		if resp.Survivor.MergeHistory, err = mergeHistory(ctx, tx, keep); err != nil {
			return err
		}
		resp.Restored, err = loadDevice(ctx, tx, gone)
		return err
	})
	if err != nil {
		return nil, a.internal(ctx, "undo merge", err)
	}
	return connect.NewResponse(resp), nil
}

// quarantineID is the public id of a quarantined sighting: its row id and a
// 16-byte prefix of its content hash (F-37). A repeat with different content changes the
// hash, so a decision always concerns the content the reviewer was shown.
func quarantineID(id int64, hash []byte) string {
	if len(hash) < 16 {
		return strconv.FormatInt(id, 10) + "-0"
	}
	return strconv.FormatInt(id, 10) + "-" + hex.EncodeToString(hash[:16])
}

func parseQuarantineID(s string) (int64, []byte, error) {
	rowID, tag, ok := strings.Cut(s, "-")
	var id int64
	if _, err := fmtSscan(rowID, &id); !ok || err != nil || id <= 0 || len(tag) > 32 {
		return 0, nil, invalidArg("id is not a quarantined sighting id")
	}
	if tag == "0" {
		return id, nil, nil
	}
	h, err := hex.DecodeString(tag)
	if err != nil || len(h) != 16 {
		return 0, nil, invalidArg("id is not a quarantined sighting id")
	}
	return id, h, nil
}

func (s adminService) ListQuarantinedSightings(ctx context.Context, req *connect.Request[scanitv1.ListQuarantinedSightingsRequest]) (*connect.Response[scanitv1.ListQuarantinedSightingsResponse], error) {
	a, m := s.a, req.Msg
	site, err := optionalID("site_id", m.GetSiteId())
	if err != nil {
		return nil, err
	}
	size := int(m.GetPageSize())
	if size == 0 || size > 500 {
		size = 100
	}
	hash := queryHash("quarantine", site)
	offset, err := decodePageToken(m.GetPageToken(), hash)
	if err != nil {
		return nil, err
	}
	const where = ` from quarantined_sightings q left join collectors col on col.id = q.collector_id
		where q.status = 'open' and ($1 = '' or q.site_id = nullif($1, '')::uuid)`
	resp := &scanitv1.ListQuarantinedSightingsResponse{}
	var total int64
	if err := a.pool.QueryRow(ctx, "select count(*)"+where, site).Scan(&total); err != nil {
		return nil, a.internal(ctx, "list quarantined sightings", err)
	}
	resp.Total = uint32(min(total, 1<<31)) //nolint:gosec // bounded by the min
	rows, err := a.pool.Query(ctx, `select q.id, q.content_hash, q.collector_id, coalesce(col.name, ''), coalesce(col.zone_id::text, ''),
			coalesce(q.target_zone_id::text, ''), coalesce(q.device_id::text, ''), q.reason, q.detail, q.observation,
			q.last_seen, q.seen_count, q.conflict_kind, coalesce(q.suggested_zone_id::text, ''), q.conflict_group`+where+` order by q.last_seen desc, q.id limit $2 offset $3`, site, size+1, offset)
	if err != nil {
		return nil, a.internal(ctx, "list quarantined sightings", err)
	}
	type row struct {
		q      *scanitv1.QuarantinedSighting
		device string
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
		out := row{q: &scanitv1.QuarantinedSighting{}}
		q := out.q
		var id int64
		var contentHash, detail, observation []byte
		var last time.Time
		var count int32
		if err := r.Scan(&id, &contentHash, &q.CollectorId, &q.CollectorName, &q.CollectorZoneId, &q.TargetZoneId, &out.device,
			&q.Reason, &detail, &observation, &last, &count, &q.ConflictKind, &q.SuggestedZoneId, &q.ConflictGroup); err != nil {
			return out, err
		}
		q.Id, q.ObservedAt, q.Occurrences = quarantineID(id, contentHash), ts(last), uint32(max(count, 1)) //nolint:gosec // positive
		describeQuarantined(q, detail, observation)
		return out, nil
	})
	if err != nil {
		return nil, a.internal(ctx, "list quarantined sightings", err)
	}
	if len(list) > size {
		list = list[:size]
		resp.NextPageToken = encodePageToken(offset+size, hash)
	}
	ids := map[string]bool{}
	for _, r := range list {
		if r.device != "" {
			ids[r.device] = true
		}
	}
	devs, err := devicesByID(ctx, a.pool, setKeys(ids))
	if err != nil {
		return nil, a.internal(ctx, "list quarantined sightings", err)
	}
	byID := map[string]*scanitv1.DeviceSummary{}
	for _, d := range devs {
		byID[d.GetId()] = d
	}
	for _, r := range list {
		r.q.TargetDevice = byID[r.device]
		resp.Sightings = append(resp.Sightings, r.q)
	}
	return connect.NewResponse(resp), nil
}

// describeQuarantined fills the identifiers and facts of a queue entry from
// the stored sighting (or, for entries stored before round three, from the
// identifiers recorded with it).
func describeQuarantined(q *scanitv1.QuarantinedSighting, detail, observation []byte) {
	o := &scanitv1.Observation{}
	if len(observation) > 0 && (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(observation, o) == nil && o.GetDevice() != nil {
		d := o.GetDevice()
		q.Identifiers = d.GetIdentifiers()
		for _, attr := range d.GetAttributes() {
			q.Facts = append(q.Facts, &scanitv1.Fact{
				Key: attr.GetKey(), Value: attr.GetValue(), Source: o.GetSource(), Confidence: attr.GetConfidence(),
				ObservedAt: o.GetObservedAt(), CollectorId: q.GetCollectorId(), CollectorName: q.GetCollectorName(),
			})
		}
		return
	}
	if len(observation) > 0 && (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(observation, o) == nil && o.GetConversation() != nil {
		c := o.GetConversation()
		q.Identifiers = append(append(q.Identifiers, c.GetSrc().GetIdentifiers()...), c.GetDst().GetIdentifiers()...)
		return
	}
	var dd struct {
		Identifiers []struct{ Kind, Value string } `json:"identifiers"`
	}
	_ = json.Unmarshal(detail, &dd)
	for _, i := range dd.Identifiers {
		q.Identifiers = append(q.Identifiers, &scanitv1.Identifier{Kind: model.ParseIdentKind(i.Kind), Value: i.Value})
	}
}

// ResolveQuarantinedSighting discards a quarantined sighting, or applies it
// on behalf of its collector with site-wide authority for this one sighting
// (ingest.ApplyQuarantined): every other ingest rule still applies, the
// evidence is stored again under the collector, and the decision is audited
// with the actor. A sighting whose content changed since it was listed, or
// whose collector was revoked, cannot be applied.
func (s adminService) ResolveQuarantinedSighting(ctx context.Context, req *connect.Request[scanitv1.ResolveQuarantinedSightingRequest]) (*connect.Response[scanitv1.ResolveQuarantinedSightingResponse], error) {
	a, m := s.a, req.Msg
	id, tag, err := parseQuarantineID(m.GetId())
	if err != nil {
		return nil, err
	}
	reason := cleanText(m.GetReason(), 500)
	err = store.InTx(ctx, a.pool, func(tx pgx.Tx) error {
		var site string
		err := tx.QueryRow(ctx, "select site_id from quarantined_sightings where id = $1", id).Scan(&site)
		if errors.Is(err, pgx.ErrNoRows) {
			return notFound("quarantined sighting")
		}
		if err != nil {
			return err
		}
		// Same lock order as ingest: the site first, then the row.
		if err := ingest.LockSite(ctx, tx, site); err != nil {
			return err
		}
		var (
			status, collectorID, zoneName string
			contentHash, observation      []byte
			device                        *string
			modes                         []string
			revoked                       bool
		)
		err = tx.QueryRow(ctx, `select q.status, q.collector_id, q.content_hash, q.observation, q.device_id::text,
				coalesce(z.name, ''), c.modes, c.revoked_at is not null
			from quarantined_sightings q join collectors c on c.id = q.collector_id left join zones z on z.id = c.zone_id
			where q.id = $1 for update of q`, id).
			Scan(&status, &collectorID, &contentHash, &observation, &device, &zoneName, &modes, &revoked)
		if errors.Is(err, pgx.ErrNoRows) {
			return notFound("quarantined sighting")
		}
		if err != nil {
			return err
		}
		if status != "open" {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("the sighting was already resolved"))
		}
		if (tag == nil) != (len(contentHash) == 0) || (tag != nil && !bytes.Equal(tag, contentHash[:16])) {
			return connect.NewError(connect.CodeFailedPrecondition,
				errors.New("the sighting changed since it was listed (its collector sent it again with different content); reload the queue"))
		}
		detail := map[string]any{"collector_id": collectorID, "apply": m.GetApply(), "reason": reason, "content_hash": hex.EncodeToString(contentHash)}
		if device != nil {
			detail["device_id"] = *device
		}
		newStatus := "discarded"
		if m.GetApply() {
			switch {
			case len(observation) == 0:
				return connect.NewError(connect.CodeFailedPrecondition,
					errors.New("this entry was queued before sightings were kept for review; it can only be discarded"))
			case revoked:
				return connect.NewError(connect.CodeFailedPrecondition, errors.New("the collector that sent it is revoked; it can only be discarded"))
			}
			col := ingest.Collector{ID: collectorID, SiteID: site, Modes: append([]string{}, modes...)}
			for _, mode := range modes {
				col.Agent = col.Agent || mode == "agent"
			}
			if err := a.ing.ApplyQuarantined(ctx, tx, col, zoneName, observation); err != nil {
				if msg, ok := ingest.RejectionMessage(err); ok {
					return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("the sighting cannot be applied: %s", msg))
				}
				return err
			}
			newStatus = "applied"
		}
		if _, err := tx.Exec(ctx, `update quarantined_sightings set status = $2, resolved_by = $3, resolved_reason = $4, resolved_at = now()
			where id = $1`, id, newStatus, userFrom(ctx).Subject, reason); err != nil {
			return err
		}
		if newStatus == "applied" {
			// One claim of a conflicting-authority review decided it: the other
			// claims of the group are closed (their evidence stays).
			if _, err := tx.Exec(ctx, `update quarantined_sightings set status = 'discarded', resolved_by = $2,
				resolved_reason = 'another claim of this conflict was applied', resolved_at = now()
				where conflict_group <> '' and status = 'open' and id <> $1
				and conflict_group = (select conflict_group from quarantined_sightings where id = $1)`, id, userFrom(ctx).Subject); err != nil {
				return err
			}
		}
		return a.audit(ctx, tx, m.GetId(), detail)
	})
	if err != nil {
		return nil, a.internal(ctx, "resolve quarantined sighting", err)
	}
	return connect.NewResponse(&scanitv1.ResolveQuarantinedSightingResponse{}), nil
}

// mergeHistory lists the merges a device absorbed, newest first (at most
// 100): who decided, why, and whether the merge can still be undone (not
// undone yet, and the merged device still points at this one).
func mergeHistory(ctx context.Context, q querier, device string) ([]*scanitv1.MergeRecord, error) {
	// Names as recorded by the merge: the survivor may have taken the merged
	// device's hostname, so current names can read the same (QA: "nas-01"
	// into "nas-01"). Older decisions fall back to the merged device's own
	// name attribute, then to its current name.
	rows, err := q.Query(ctx, `select m.id::text,
			coalesce(nullif(m.detail->>'gone_name', ''),
				(select a->>'value' from jsonb_array_elements(case when jsonb_typeof(m.detail->'undo'->'attributes') = 'array'
					then m.detail->'undo'->'attributes' else '[]' end) a where a->>'key' = 'name' and a->>'value' <> '' limit 1),
				g.display_name, ''),
			m.decided_by, m.reason, m.created_at,
			g.merged_into is not distinct from m.device_a
			and not exists (select 1 from merge_decisions u where u.action = 'split' and u.detail->>'undo_of' = m.id::text),
			coalesce(m.detail->>'keep_name', '')
		from merge_decisions m left join devices g on g.id = m.device_b
		where m.action = 'merge' and m.device_a = $1
		order by m.id desc limit 100`, device)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (*scanitv1.MergeRecord, error) {
		m := &scanitv1.MergeRecord{}
		var at time.Time
		err := r.Scan(&m.DecisionId, &m.MergedDeviceName, &m.DecidedBy, &m.Reason, &at, &m.Undoable, &m.KeptDeviceName)
		m.At = ts(at)
		return m, err
	})
}
