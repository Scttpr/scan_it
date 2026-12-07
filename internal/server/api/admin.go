package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/encoding/protojson"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/changes"
	"scanit.local/scanit/internal/server/ident"
	"scanit.local/scanit/internal/server/ingest"
	"scanit.local/scanit/internal/server/jobsafety"
	"scanit.local/scanit/internal/server/model"
	"scanit.local/scanit/internal/server/store"
)

type adminService struct{ a *API }

func (s adminService) CreateSite(ctx context.Context, req *connect.Request[scanitv1.CreateSiteRequest]) (*connect.Response[scanitv1.CreateSiteResponse], error) {
	a := s.a
	name := cleanText(req.Msg.GetName(), 128)
	if name == "" {
		return nil, invalidArg("name is required")
	}
	site := &scanitv1.Site{Name: name}
	err := store.InTx(ctx, a.pool, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "insert into sites (name) values ($1) returning id", name).Scan(&site.Id); err != nil {
			return err
		}
		return a.audit(ctx, tx, site.Id, map[string]any{"name": name})
	})
	if store.IsCode(err, "23505") {
		return nil, connect.NewError(connect.CodeAlreadyExists, errors.New("a site with this name exists"))
	}
	if err != nil {
		return nil, a.internal(ctx, "create site", err)
	}
	return connect.NewResponse(&scanitv1.CreateSiteResponse{Site: site}), nil
}

func (s adminService) UpsertZone(ctx context.Context, req *connect.Request[scanitv1.UpsertZoneRequest]) (*connect.Response[scanitv1.UpsertZoneResponse], error) {
	a, z := s.a, req.Msg.GetZone()
	if z == nil {
		return nil, invalidArg("zone is required")
	}
	id, err := optionalID("zone.id", z.GetId())
	if err != nil {
		return nil, err
	}
	name := cleanText(z.GetName(), 128)
	if name == "" {
		return nil, invalidArg("zone.name is required")
	}
	if z.GetPurdueLevel() < -1 || z.GetPurdueLevel() > 5 {
		return nil, invalidArg("zone.purdue_level must be -1 (not applicable) or 0 to 5")
	}
	var purdue *int32
	if l := z.GetPurdueLevel(); l >= 0 {
		purdue = &l
	}
	if len(z.GetCidrs()) > 64 {
		return nil, invalidArg("a zone may have at most 64 CIDRs")
	}
	cidrs := make([]string, 0, len(z.GetCidrs()))
	for _, c := range z.GetCidrs() {
		p, err := ident.ParseCIDR(c)
		if err != nil {
			return nil, invalidArg("zone.cidrs: %q is not a CIDR", cleanText(c, 64))
		}
		cidrs = append(cidrs, p.String())
	}
	kind := model.ZoneKindName(z.GetKind())
	err = store.InTx(ctx, a.pool, func(tx pgx.Tx) error {
		detail := map[string]any{"name": name, "kind": kind, "cidrs": cidrs, "passive_only": z.GetPassiveOnly()}
		if id == "" {
			site, err := parseID("zone.site_id", z.GetSiteId())
			if err != nil {
				return err
			}
			if err := tx.QueryRow(ctx, `insert into zones (site_id, name, kind, purdue_level, cidrs, passive_only)
				values ($1, $2, $3, $4, $5::cidr[], $6) returning id`, site, name, kind, purdue, cidrs, z.GetPassiveOnly()).Scan(&id); err != nil {
				return err
			}
			detail["created"] = true
		} else {
			// An ingest batch in flight on the site finishes first, under the
			// old policy, so the account scrub (applyZonePolicy) sees what it
			// stored (F-52).
			var site string
			err := tx.QueryRow(ctx, "select site_id::text from zones where id = $1", id).Scan(&site)
			if errors.Is(err, pgx.ErrNoRows) {
				return notFound("zone")
			}
			if err != nil {
				return err
			}
			if err := ingest.LockSite(ctx, tx, site); err != nil {
				return err
			}
			// The previous safety flag is recorded: clearing passive_only is
			// the most sensitive change an admin can make.
			var was bool
			err = tx.QueryRow(ctx, "select passive_only from zones where id = $1 for update", id).Scan(&was)
			if errors.Is(err, pgx.ErrNoRows) {
				return notFound("zone")
			}
			if err != nil {
				return err
			}
			detail["passive_only_before"] = was
			if _, err := tx.Exec(ctx, `update zones set name = $2, kind = $3, purdue_level = $4, cidrs = $5::cidr[], passive_only = $6
				where id = $1`, id, name, kind, purdue, cidrs, z.GetPassiveOnly()); err != nil {
				return err
			}
		}
		if err := applyZonePolicy(ctx, tx, id, cidrs, z.GetPolicy(), detail); err != nil {
			return err
		}
		return a.audit(ctx, tx, id, detail)
	})
	switch {
	case store.IsCode(err, "23505"):
		return nil, connect.NewError(connect.CodeAlreadyExists, errors.New("a zone with this name exists in the site"))
	case store.IsCode(err, "23503"):
		return nil, notFound("site")
	case err != nil:
		return nil, a.internal(ctx, "upsert zone", err)
	}
	rows, err := a.pool.Query(ctx, "select "+zoneColumns+" from zones z where z.id = $1", id)
	if err != nil {
		return nil, a.internal(ctx, "upsert zone", err)
	}
	zone, err := pgx.CollectExactlyOneRow(rows, scanZone)
	if err != nil {
		return nil, a.internal(ctx, "upsert zone", err)
	}
	return connect.NewResponse(&scanitv1.UpsertZoneResponse{Zone: zone}), nil
}

// NewEnrolmentToken returns a random token (256 bits) and the hash to store.
func NewEnrolmentToken() (token string, hash []byte, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", nil, err
	}
	token = base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256([]byte(token))
	return token, sum[:], nil
}

func (s adminService) CreateEnrolmentToken(ctx context.Context, req *connect.Request[scanitv1.CreateEnrolmentTokenRequest]) (*connect.Response[scanitv1.CreateEnrolmentTokenResponse], error) {
	a, m := s.a, req.Msg
	site, err := parseID("site_id", m.GetSiteId())
	if err != nil {
		return nil, err
	}
	zone, err := optionalID("zone_id", m.GetZoneId())
	if err != nil {
		return nil, err
	}
	ttl := time.Duration(m.GetTtlSeconds()) * time.Second
	switch {
	case ttl == 0:
		ttl = time.Hour
	case ttl > 24*time.Hour:
		return nil, invalidArg("ttl_seconds may be at most 86400")
	}
	modes := cleanModes(m.GetModes())
	if len(modes) != len(m.GetModes()) {
		return nil, invalidArg("modes holds an unknown or repeated collector mode (valid: netgear, flow, scan, sensor, agent, import)")
	}
	if len(modes) == 0 {
		// F-44: no implicit default; the collector states its modes too
		return nil, invalidArg("modes is required: state the modes the collector will enrol with (netgear, flow, scan, sensor, agent, import)")
	}
	token, hash, err := NewEnrolmentToken()
	if err != nil {
		return nil, a.internal(ctx, "create token", err)
	}
	expires := time.Now().Add(ttl)
	err = store.InTx(ctx, a.pool, func(tx pgx.Tx) error {
		var ok bool
		if err := tx.QueryRow(ctx, `select exists (select 1 from sites where id = $1)
			and ($2::uuid is null or exists (select 1 from zones where id = $2 and site_id = $1))`, site, nullable(zone)).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return notFound("site or zone")
		}
		var id string
		if err := tx.QueryRow(ctx, `insert into enrolment_tokens (token_hash, site_id, zone_id, created_by, expires_at, modes)
			values ($1, $2, $3, $4, $5, $6) returning id`, hash, site, nullable(zone), userFrom(ctx).Subject, expires, modes).Scan(&id); err != nil {
			return err
		}
		return a.audit(ctx, tx, id, map[string]any{"site_id": site, "zone_id": zone, "expires_at": expires, "modes": modes})
	})
	if err != nil {
		return nil, a.internal(ctx, "create token", err)
	}
	return connect.NewResponse(&scanitv1.CreateEnrolmentTokenResponse{
		Token: token, ExpiresAt: ts(expires), CaFingerprint: a.cas.Current().ServerSigner().FingerprintHex(),
	}), nil
}

func (s adminService) ListCollectors(ctx context.Context, req *connect.Request[scanitv1.ListCollectorsRequest]) (*connect.Response[scanitv1.ListCollectorsResponse], error) {
	site, err := optionalID("site_id", req.Msg.GetSiteId())
	if err != nil {
		return nil, err
	}
	rows, err := s.a.pool.Query(ctx, `select id, name, site_id, coalesce(zone_id::text, ''), modes, version, os, arch,
			enrolled_at, last_seen, revoked_at is not null, components, cert_not_after
		from collectors where ($1 = '' or site_id = nullif($1, '')::uuid) order by name, id limit 5000`, site)
	if err != nil {
		return nil, s.a.internal(ctx, "list collectors", err)
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*scanitv1.Collector, error) {
		c := &scanitv1.Collector{}
		var modes []string
		var enrolled time.Time
		var last *time.Time
		var comps []byte
		var certExpiry *time.Time
		if err := r.Scan(&c.Id, &c.Name, &c.SiteId, &c.ZoneId, &modes, &c.Version, &c.Os, &c.Arch, &enrolled, &last, &c.Revoked, &comps, &certExpiry); err != nil {
			return nil, err
		}
		for _, m := range modes {
			if v := model.ParseMode(m); v != 0 {
				c.Modes = append(c.Modes, v)
			}
		}
		c.EnrolledAt, c.LastSeen, c.CertificateExpires = ts(enrolled), tsPtr(last), tsPtr(certExpiry)
		var stored []component
		_ = json.Unmarshal(comps, &stored)
		for _, s := range stored {
			c.Components = append(c.Components, &scanitv1.ComponentStatus{
				Name: s.Name, Healthy: s.Healthy, Detail: s.Detail, Since: tsPtr(s.Since), Observations: s.Observations,
			})
		}
		return c, nil
	})
	if err != nil {
		return nil, s.a.internal(ctx, "list collectors", err)
	}
	return connect.NewResponse(&scanitv1.ListCollectorsResponse{Collectors: list}), nil
}

func (s adminService) RevokeCollector(ctx context.Context, req *connect.Request[scanitv1.RevokeCollectorRequest]) (*connect.Response[scanitv1.RevokeCollectorResponse], error) {
	a := s.a
	id, err := parseID("id", req.Msg.GetId())
	if err != nil {
		return nil, err
	}
	err = store.InTx(ctx, a.pool, func(tx pgx.Tx) error {
		// A revoked agent releases its host (agent_id): the host's new agent,
		// enrolled again, can bind it.
		tag, err := tx.Exec(ctx, "update collectors set revoked_at = coalesce(revoked_at, now()), agent_id = null where id = $1", id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return notFound("collector")
		}
		// Jobs it has not picked up will never run.
		if _, err := tx.Exec(ctx, `update jobs set status = 'failed', error = 'collector revoked', finished_at = now()
			where collector_id = $1 and status = 'pending'`, id); err != nil {
			return err
		}
		return a.audit(ctx, tx, id, nil)
	})
	if err != nil {
		return nil, a.internal(ctx, "revoke collector", err)
	}
	return connect.NewResponse(&scanitv1.RevokeCollectorResponse{}), nil
}

// CreateJob queues a job for a collector. An active job (nmap, SNMP) is
// refused when its targets touch a passive-only zone or leave the subnets
// opted in for the collector's zone: the OT safety rule, without override.
func (s adminService) CreateJob(ctx context.Context, req *connect.Request[scanitv1.CreateJobRequest]) (*connect.Response[scanitv1.CreateJobResponse], error) {
	a, m := s.a, req.Msg
	collector, err := parseID("collector_id", m.GetCollectorId())
	if err != nil {
		return nil, err
	}
	job := m.GetJob()
	if _, err := jobsafety.ValidateSpec(job); err != nil {
		return nil, invalidArg("%v", err)
	}
	job.Id = ""
	spec, err := protojson.Marshal(job)
	if err != nil {
		return nil, invalidArg("job cannot be encoded")
	}
	var jobID string
	err = store.InTx(ctx, a.pool, func(tx pgx.Tx) error {
		var site string
		var zone *string
		var revoked bool
		var modes []string
		err := tx.QueryRow(ctx, "select site_id, zone_id, revoked_at is not null, modes from collectors where id = $1", collector).
			Scan(&site, &zone, &revoked, &modes)
		if errors.Is(err, pgx.ErrNoRows) {
			return notFound("collector")
		}
		if err != nil {
			return err
		}
		if revoked {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("collector is revoked"))
		}
		// Lock the zones so the policy cannot change under the check.
		if _, err := tx.Exec(ctx, "select 1 from zones where site_id = $1 for share", site); err != nil {
			return err
		}
		zones, err := loadZonePolicies(ctx, tx, site)
		if err != nil {
			return err
		}
		zoneID := ""
		if zone != nil {
			zoneID = *zone
		}
		if err := checkJob(job, zoneID, zones); err != nil {
			var se *jobsafety.Error
			if errors.As(err, &se) && se.Safety {
				return connect.NewError(connect.CodeFailedPrecondition, errors.New("refused by the safety policy: "+se.Msg))
			}
			return invalidArg("%v", err)
		}
		// A job only goes to a collector enrolled for it (the mapping the
		// collector enforces too): nmap scan, SNMP walk netgear, host
		// inventory agent. No modes recorded means any mode except agent.
		if need := jobModes[job.GetKind()]; need != "" && !slices.Contains(modes, need) && (len(modes) > 0 || need == "agent") {
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("this collector was not enrolled with the "+need+" mode this job needs"))
		}
		if err := tx.QueryRow(ctx, `insert into jobs (collector_id, kind, spec, created_by) values ($1, $2, $3, $4) returning id`,
			collector, model.JobKindName(job.GetKind()), string(spec), userFrom(ctx).Subject).Scan(&jobID); err != nil {
			return err
		}
		return a.audit(ctx, tx, jobID, map[string]any{"collector_id": collector, "job": protojson.Format(job)})
	})
	if err != nil {
		return nil, a.internal(ctx, "create job", err)
	}
	return connect.NewResponse(&scanitv1.CreateJobResponse{JobId: jobID}), nil
}

func (s adminService) ListJobs(ctx context.Context, req *connect.Request[scanitv1.ListJobsRequest]) (*connect.Response[scanitv1.ListJobsResponse], error) {
	m := req.Msg
	collector, err := optionalID("collector_id", m.GetCollectorId())
	if err != nil {
		return nil, err
	}
	site, err := optionalID("site_id", m.GetSiteId())
	if err != nil {
		return nil, err
	}
	size := int(m.GetPageSize())
	if size == 0 || size > 500 {
		size = 100
	}
	hash := queryHash("jobs", collector, site)
	offset, err := decodePageToken(m.GetPageToken(), hash)
	if err != nil {
		return nil, err
	}
	rows, err := s.a.pool.Query(ctx, `select j.id, j.collector_id, j.spec, j.status, j.error, j.created_at, j.started_at, j.finished_at,
			j.observations, c.name
		from jobs j join collectors c on c.id = j.collector_id
		where ($1 = '' or j.collector_id = nullif($1, '')::uuid)
		and ($4 = '' or c.site_id = nullif($4, '')::uuid)
		order by j.created_at desc, j.id limit $2 offset $3`, collector, size+1, offset, site)
	if err != nil {
		return nil, s.a.internal(ctx, "list jobs", err)
	}
	jobs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*scanitv1.JobRecord, error) {
		j := &scanitv1.JobRecord{Job: &scanitv1.Job{}}
		var id, status string
		var spec []byte
		var created time.Time
		var started, finished *time.Time
		var observations int64
		if err := r.Scan(&id, &j.CollectorId, &spec, &status, &j.Error, &created, &started, &finished, &observations, &j.CollectorName); err != nil {
			return nil, err
		}
		_ = protojson.UnmarshalOptions{DiscardUnknown: true}.Unmarshal(spec, j.Job)
		j.Job.Id = id
		j.Status = model.ParseJobStatus(status)
		j.CreatedAt, j.StartedAt, j.FinishedAt = ts(created), tsPtr(started), tsPtr(finished)
		j.Observations = uint64(max(observations, 0)) //nolint:gosec // non-negative
		return j, nil
	})
	if err != nil {
		return nil, s.a.internal(ctx, "list jobs", err)
	}
	resp := &scanitv1.ListJobsResponse{Jobs: jobs}
	if len(jobs) > size {
		resp.Jobs = jobs[:size]
		resp.NextPageToken = encodePageToken(offset+size, hash)
	}
	return connect.NewResponse(resp), nil
}

// liveDevice returns the site of a device that exists and was not merged away.
func liveDevice(ctx context.Context, tx pgx.Tx, id string) (site string, err error) {
	var merged *string
	err = tx.QueryRow(ctx, "select site_id, merged_into::text from devices where id = $1", id).Scan(&site, &merged)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", notFound("device")
	}
	if err != nil {
		return "", err
	}
	if merged != nil {
		return "", connect.NewError(connect.CodeFailedPrecondition, errors.New("device was already merged into another one"))
	}
	return site, nil
}

func (s adminService) MergeDevices(ctx context.Context, req *connect.Request[scanitv1.MergeDevicesRequest]) (*connect.Response[scanitv1.MergeDevicesResponse], error) {
	a, m := s.a, req.Msg
	keepID, err := parseID("keep_id", m.GetKeepId())
	if err != nil {
		return nil, err
	}
	goneID, err := parseID("merge_id", m.GetMergeId())
	if err != nil {
		return nil, err
	}
	if keepID == goneID {
		return nil, invalidArg("keep_id and merge_id must differ")
	}
	reason := cleanText(m.GetReason(), 500)
	var dev *scanitv1.Device
	err = store.InTx(ctx, a.pool, func(tx pgx.Tx) error {
		site, err := liveDevice(ctx, tx, keepID)
		if err != nil {
			return err
		}
		if err := ingest.LockSite(ctx, tx, site); err != nil {
			return err
		}
		// Re-read under the lock: an ingest may have changed either device.
		if _, err := liveDevice(ctx, tx, keepID); err != nil {
			return err
		}
		other, err := liveDevice(ctx, tx, goneID)
		if err != nil {
			return err
		}
		if other != site {
			return invalidArg("devices belong to different sites")
		}
		if err := ingest.MergeDevices(ctx, tx, keepID, goneID, userFrom(ctx).Subject, reason, nil); err != nil {
			return err
		}
		if err := ingest.RefreshDevices(ctx, tx, []string{keepID}); err != nil {
			return err
		}
		if err := a.audit(ctx, tx, keepID, map[string]any{"merged": goneID, "reason": reason}); err != nil {
			return err
		}
		dev, err = loadDevice(ctx, tx, keepID)
		if err != nil {
			return err
		}
		dev.MergeHistory, err = mergeHistory(ctx, tx, keepID)
		return err
	})
	if err != nil {
		return nil, a.internal(ctx, "merge devices", err)
	}
	return connect.NewResponse(&scanitv1.MergeDevicesResponse{Device: dev}), nil
}

// SplitDevice moves the given identifiers of a device to a new device. The
// decision is recorded and also keeps the two from being merged again
// automatically.
func (s adminService) SplitDevice(ctx context.Context, req *connect.Request[scanitv1.SplitDeviceRequest]) (*connect.Response[scanitv1.SplitDeviceResponse], error) {
	a, m := s.a, req.Msg
	id, err := parseID("device_id", m.GetDeviceId())
	if err != nil {
		return nil, err
	}
	if len(m.GetIdentifiers()) == 0 || len(m.GetIdentifiers()) > 256 {
		return nil, invalidArg("between 1 and 256 identifiers are required")
	}
	type pair struct{ kind, value string }
	var wanted []pair
	for _, raw := range m.GetIdentifiers() {
		kind, ok := model.IdentKind(raw.GetKind())
		if !ok {
			return nil, invalidArg("identifier with unknown kind")
		}
		canon, err := ident.Canonical(kind, raw.GetValue())
		if err != nil {
			return nil, invalidArg("%s identifier %q is not valid", kind, cleanText(raw.GetValue(), 64))
		}
		wanted = append(wanted, pair{string(canon.Kind), canon.Value})
	}
	reason := cleanText(m.GetReason(), 500)
	resp := &scanitv1.SplitDeviceResponse{}
	err = store.InTx(ctx, a.pool, func(tx pgx.Tx) error {
		site, err := liveDevice(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := ingest.LockSite(ctx, tx, site); err != nil {
			return err
		}
		if _, err := liveDevice(ctx, tx, id); err != nil {
			return err
		}
		var total int
		if err := tx.QueryRow(ctx, "select count(*) from identifiers where device_id = $1", id).Scan(&total); err != nil {
			return err
		}
		var newID string
		if err := tx.QueryRow(ctx, `insert into devices (site_id, zone_id, first_seen, last_seen, sources)
			select site_id, zone_id, first_seen, last_seen, sources from devices where id = $1 returning id`, id).Scan(&newID); err != nil {
			return err
		}
		moved := 0
		detail := []map[string]string{}
		for _, w := range wanted {
			tag, err := tx.Exec(ctx, "update identifiers set device_id = $1 where device_id = $2 and kind = $3 and value = $4",
				newID, id, w.kind, w.value)
			if err != nil {
				return err
			}
			if tag.RowsAffected() == 0 {
				return invalidArg("the device has no %s identifier %q", w.kind, w.value)
			}
			moved += int(tag.RowsAffected())
			detail = append(detail, map[string]string{"kind": w.kind, "value": w.value})
		}
		if moved >= total {
			return invalidArg("at least one identifier must stay on the original device")
		}
		var decision int64
		if err := tx.QueryRow(ctx, `insert into merge_decisions (action, device_a, device_b, detail, reason, decided_by)
			values ('split', $1, $2, $3, $4, $5) returning id`, id, newID, map[string]any{"identifiers": detail}, reason, userFrom(ctx).Subject).
			Scan(&decision); err != nil {
			return err
		}
		if err := changes.Identity(ctx, tx, changes.IdentityEvent{
			Kind: "identity.split", DecisionID: decision,
			DeviceID: id, PeerID: newID, DecidedBy: userFrom(ctx).Subject,
		}); err != nil {
			return err
		}
		// The split-off device is announced by identity.split, not as a new
		// device: open its state record now (RefreshDevices fills it in).
		if _, err := tx.Exec(ctx, "insert into device_history (device_id, valid_from) values ($1, now())", newID); err != nil {
			return err
		}
		if err := ingest.RefreshDevices(ctx, tx, []string{id, newID}); err != nil {
			return err
		}
		if err := a.audit(ctx, tx, id, map[string]any{"created": newID, "identifiers": detail, "reason": reason}); err != nil {
			return err
		}
		if resp.Original, err = loadDevice(ctx, tx, id); err != nil {
			return err
		}
		resp.Created, err = loadDevice(ctx, tx, newID)
		return err
	})
	if err != nil {
		return nil, a.internal(ctx, "split device", err)
	}
	return connect.NewResponse(resp), nil
}

// jobModes is the collector mode each job kind needs.
var jobModes = map[scanitv1.JobKind]string{
	scanitv1.JobKind_JOB_KIND_NMAP_SCAN:      "scan",
	scanitv1.JobKind_JOB_KIND_SNMP_WALK:      "netgear",
	scanitv1.JobKind_JOB_KIND_HOST_INVENTORY: "agent",
}
