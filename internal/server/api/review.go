package api

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"scanit.local/scanit/internal/server/ident"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/jobsafety"
	"scanit.local/scanit/internal/server/model"
	"scanit.local/scanit/internal/server/store"
	"scanit.local/scanit/internal/server/tasks"
)

// applyZonePolicy validates and stores Zone.policy inside the UpsertZone
// transaction. A request without a policy keeps the stored one, which must
// still fit the (possibly changed) CIDRs of the zone.
func applyZonePolicy(ctx context.Context, tx pgx.Tx, zoneID string, cidrs []string, p *scanitv1.ZonePolicy, detail map[string]any) error {
	zone := parsePrefixes(cidrs)
	inside := func(list []string, what string) ([]string, error) {
		if len(list) > 64 {
			return nil, invalidArg("zone.policy.%s: at most 64 CIDRs", what)
		}
		out := make([]string, 0, len(list))
		for _, s := range list {
			pfx, err := ident.ParseCIDR(s)
			if err != nil {
				return nil, invalidArg("zone.policy.%s: %q is not a CIDR", what, cleanText(s, 64))
			}
			ok := false
			for _, z := range zone {
				ok = ok || (z.Bits() <= pfx.Bits() && z.Contains(pfx.Addr()))
			}
			if !ok {
				return nil, invalidArg("zone.policy.%s: %s is not inside the zone's CIDRs", what, pfx)
			}
			out = append(out, pfx.String())
		}
		return out, nil
	}
	before := &scanitv1.ZonePolicy{}
	var pps, timing int32
	if err := tx.QueryRow(ctx, `select allowed_cidrs::text[], denied_cidrs::text[], max_packets_per_second, max_nmap_timing,
		collect_process_args, collect_usernames, collect_snmp_contact, allow_service_detection, allow_os_detection, collect_domains, collect_access_accounts
		from zones where id = $1`, zoneID).
		Scan(&before.AllowedCidrs, &before.DeniedCidrs, &pps, &timing, &before.CollectProcessArgs, &before.CollectUsernames,
			&before.CollectSnmpContact, &before.AllowServiceDetection, &before.AllowOsDetection, &before.CollectDomains, &before.CollectAccessAccounts); err != nil {
		return err
	}
	before.MaxPacketsPerSecond, before.MaxNmapTiming = uint32(max(pps, 0)), uint32(max(timing, 0)) //nolint:gosec // non-negative by column checks
	if p == nil {
		if _, err := inside(before.GetAllowedCidrs(), "allowed_cidrs"); err != nil {
			return invalidArg("the stored policy no longer fits the zone's CIDRs; send zone.policy with the change")
		}
		if _, err := inside(before.GetDeniedCidrs(), "denied_cidrs"); err != nil {
			return invalidArg("the stored policy no longer fits the zone's CIDRs; send zone.policy with the change")
		}
		return nil
	}
	allowed, err := inside(p.GetAllowedCidrs(), "allowed_cidrs")
	if err != nil {
		return err
	}
	denied, err := inside(p.GetDeniedCidrs(), "denied_cidrs")
	if err != nil {
		return err
	}
	if p.GetMaxNmapTiming() > jobsafety.MaxTiming {
		return invalidArg("zone.policy.max_nmap_timing must be between 0 and %d", jobsafety.MaxTiming)
	}
	if p.GetMaxPacketsPerSecond() > 1_000_000 {
		return invalidArg("zone.policy.max_packets_per_second is too large")
	}
	if _, err := tx.Exec(ctx, `update zones set allowed_cidrs = $2::cidr[], denied_cidrs = $3::cidr[], max_packets_per_second = $4,
		max_nmap_timing = $5, collect_process_args = $6, collect_usernames = $7, collect_snmp_contact = $8,
		allow_service_detection = $9, allow_os_detection = $10, collect_domains = $11, collect_access_accounts = $12 where id = $1`,
		zoneID, allowed, denied, int64(p.GetMaxPacketsPerSecond()), int64(p.GetMaxNmapTiming()),
		p.GetCollectProcessArgs(), p.GetCollectUsernames(), p.GetCollectSnmpContact(),
		p.GetAllowServiceDetection(), p.GetAllowOsDetection(), p.GetCollectDomains(), p.GetCollectAccessAccounts()); err != nil {
		return err
	}
	if before.GetCollectAccessAccounts() && !p.GetCollectAccessAccounts() {
		// Switched off: the accounts already stored for the zone go too (F-43).
		n, err := tasks.ScrubAccounts(ctx, tx, zoneID)
		if err != nil {
			return err
		}
		detail["accounts_scrubbed"] = n
	}
	policyDetail := func(z *scanitv1.ZonePolicy, allowed, denied []string) map[string]any {
		return map[string]any{
			"allowed_cidrs": allowed, "denied_cidrs": denied, "max_packets_per_second": z.GetMaxPacketsPerSecond(),
			"max_nmap_timing": z.GetMaxNmapTiming(), "collect_process_args": z.GetCollectProcessArgs(),
			"collect_usernames": z.GetCollectUsernames(), "collect_snmp_contact": z.GetCollectSnmpContact(),
			"allow_service_detection": z.GetAllowServiceDetection(), "allow_os_detection": z.GetAllowOsDetection(),
			"collect_domains": z.GetCollectDomains(), "collect_access_accounts": z.GetCollectAccessAccounts(),
		}
	}
	detail["policy_before"] = policyDetail(before, before.GetAllowedCidrs(), before.GetDeniedCidrs())
	detail["policy"] = policyDetail(p, allowed, denied)
	return nil
}

// candidateReasons turns the stored reason codes into sentences.
var candidateReasons = map[string]string{
	"shared_anchor_identifier":              "Both devices are established and one sighting ties them through a serial number, agent id or MAC address.",
	"conflicting_strong_identifiers":        "One sighting ties the devices together, but they carry different serial numbers or agent ids.",
	"shared_hostname":                       "Both devices use the same host name.",
	"shared_fqdn":                           "Both devices use the same fully qualified name.",
	"weak_identifiers_point_to_two_devices": "One sighting's address and host name point to two different devices.",
	"merge_undone":                          "The two records were merged, then the merge was undone. Merge them again, or dismiss to keep them apart for good.",
}

func (s adminService) ListMergeCandidates(ctx context.Context, req *connect.Request[scanitv1.ListMergeCandidatesRequest]) (*connect.Response[scanitv1.ListMergeCandidatesResponse], error) {
	a, m := s.a, req.Msg
	site, err := optionalID("site_id", m.GetSiteId())
	if err != nil {
		return nil, err
	}
	size := int(m.GetPageSize())
	if size == 0 || size > 500 {
		size = 100
	}
	hash := queryHash("candidates", site)
	offset, err := decodePageToken(m.GetPageToken(), hash)
	if err != nil {
		return nil, err
	}
	// Only pairs that still exist as two live devices are worth a decision.
	const where = ` from merge_candidates mc
		join devices a on a.id = mc.device_a and a.merged_into is null
		join devices b on b.id = mc.device_b and b.merged_into is null
		where mc.status = 'open' and ($1 = '' or mc.site_id = nullif($1, '')::uuid)`
	resp := &scanitv1.ListMergeCandidatesResponse{}
	var total int64
	if err := a.pool.QueryRow(ctx, "select count(*)"+where, site).Scan(&total); err != nil {
		return nil, a.internal(ctx, "list merge candidates", err)
	}
	resp.Total = uint32(min(total, 1<<31)) //nolint:gosec // bounded by the min
	rows, err := a.pool.Query(ctx, "select mc.id::text, mc.device_a, mc.device_b, mc.reason, mc.detail, mc.first_seen"+where+
		" order by mc.last_seen desc, mc.id limit $2 offset $3", site, size+1, offset)
	if err != nil {
		return nil, a.internal(ctx, "list merge candidates", err)
	}
	type row struct {
		c    *scanitv1.MergeCandidate
		a, b string
	}
	ids := map[string]bool{}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
		out := row{c: &scanitv1.MergeCandidate{}}
		var reason string
		var detail []byte
		var first time.Time
		if err := r.Scan(&out.c.Id, &out.a, &out.b, &reason, &detail, &first); err != nil {
			return out, err
		}
		out.c.Reason = candidateReasons[reason]
		if out.c.Reason == "" {
			out.c.Reason = reason
		}
		out.c.CreatedAt = ts(first)
		var d struct {
			Identifiers []struct{ Kind, Value string } `json:"identifiers"`
		}
		_ = json.Unmarshal(detail, &d)
		for _, i := range d.Identifiers {
			out.c.SharedIdentifiers = append(out.c.SharedIdentifiers, &scanitv1.Identifier{Kind: model.ParseIdentKind(i.Kind), Value: i.Value})
		}
		ids[out.a], ids[out.b] = true, true
		return out, nil
	})
	if err != nil {
		return nil, a.internal(ctx, "list merge candidates", err)
	}
	if len(list) > size {
		list = list[:size]
		resp.NextPageToken = encodePageToken(offset+size, hash)
	}
	devs, err := devicesByID(ctx, a.pool, setKeys(ids))
	if err != nil {
		return nil, a.internal(ctx, "list merge candidates", err)
	}
	byID := map[string]*scanitv1.DeviceSummary{}
	for _, d := range devs {
		byID[d.GetId()] = d
	}
	for _, r := range list {
		r.c.DeviceA, r.c.DeviceB = byID[r.a], byID[r.b]
		resp.Candidates = append(resp.Candidates, r.c)
	}
	return connect.NewResponse(resp), nil
}

// DismissMergeCandidate records "these are two different devices". The pair
// is pinned: it is never proposed again and never merged automatically.
func (s adminService) DismissMergeCandidate(ctx context.Context, req *connect.Request[scanitv1.DismissMergeCandidateRequest]) (*connect.Response[scanitv1.DismissMergeCandidateResponse], error) {
	a := s.a
	var id int64
	if _, err := fmtSscan(req.Msg.GetId(), &id); err != nil || id <= 0 {
		return nil, invalidArg("id is not a merge candidate id")
	}
	reason := cleanText(req.Msg.GetReason(), 500)
	err := store.InTx(ctx, a.pool, func(tx pgx.Tx) error {
		var devA, devB string
		err := tx.QueryRow(ctx, `update merge_candidates set status = 'dismissed', resolved_by = $2, resolved_reason = $3, resolved_at = now()
			where id = $1 and status = 'open' returning device_a, device_b`, id, userFrom(ctx).Subject, reason).Scan(&devA, &devB)
		if errors.Is(err, pgx.ErrNoRows) {
			return notFound("open merge candidate")
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `insert into merge_decisions (action, device_a, device_b, detail, reason, decided_by)
			values ('pin', $1, $2, $3, $4, $5)`, devA, devB, map[string]any{"candidate": id}, reason, userFrom(ctx).Subject); err != nil {
			return err
		}
		return a.audit(ctx, tx, req.Msg.GetId(), map[string]any{"device_a": devA, "device_b": devB, "reason": reason})
	})
	if err != nil {
		return nil, a.internal(ctx, "dismiss merge candidate", err)
	}
	return connect.NewResponse(&scanitv1.DismissMergeCandidateResponse{}), nil
}
