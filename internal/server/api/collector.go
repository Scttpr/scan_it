package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/encoding/protojson"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/gen/scanit/v1/scanitv1connect"
	"scanit.local/scanit/internal/server/ident"
	"scanit.local/scanit/internal/server/ingest"
	"scanit.local/scanit/internal/server/jobsafety"
	"scanit.local/scanit/internal/server/model"
	"scanit.local/scanit/internal/server/pki"
	"scanit.local/scanit/internal/server/store"
)

// collectorIdentity is the authenticated caller of a CollectorService RPC.
// Collector, site and zone come from the collectors row only, never from
// the request.
type collectorIdentity struct {
	id, site, zone string
	modes          []string
	fingerprint    []byte  // of the certificate used for this call
	ca             *pki.CA // that issued it
	set            *pki.Set
}

// onActiveCA reports whether the certificate of this call was issued by the
// active CA; otherwise a CA rotation is in progress and it should renew.
func (c *collectorIdentity) onActiveCA() bool { return c.ca == c.set.Active }

type collectorKey struct{}

type peerKey struct{}

func collectorFrom(ctx context.Context) *collectorIdentity {
	c, _ := ctx.Value(collectorKey{}).(*collectorIdentity)
	return c
}

// CollectorHandler serves scanit.v1.CollectorService. It must be mounted on
// a TLS listener configured by CollectorTLSConfig: the client certificate is
// requested there and verified here.
func (a *API) CollectorHandler() http.Handler {
	path, h := scanitv1connect.NewCollectorServiceHandler(collectorService{a},
		connect.WithReadMaxBytes(MaxCollectorRequestBytes))
	mux := http.NewServeMux()
	mux.Handle(path, a.collectorAuth(h))
	return mux
}

// retiredCAMessage is what a collector whose certificate comes from a
// retired CA is told (docs/operations.md#rotating-the-internal-ca).
const retiredCAMessage = "this collector's certificate was issued by an internal CA that has been retired (CA rotation); " +
	"it cannot be renewed: enrol the collector again with a new token from `scanit-server admin create-token` " +
	"(scanit-collector enroll --force --token-file <file> --ca-fingerprint <fingerprint printed with the token>)"

// collectorAuth authenticates every call except Enroll: the client
// certificate is verified against the CA set in force (the active CA and,
// during a rotation, the previous one), then its fingerprint is looked up
// in collectors on each request so that revocation is immediate.
func (a *API) collectorAuth(next http.Handler) http.Handler {
	errw := connect.NewErrorWriter()
	deny := func(w http.ResponseWriter, r *http.Request, code connect.Code, msg string) {
		_ = errw.Write(w, r, connect.NewError(code, errors.New(msg)))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enrol := r.URL.Path == scanitv1connect.CollectorServiceEnrollProcedure
		ctx := context.WithValue(r.Context(), peerKey{}, remoteIP(r))
		set := a.cas.Current()
		var cert *x509.Certificate
		var issuer *pki.CA
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			var err error
			issuer, err = set.VerifyClient(r.TLS.PeerCertificates[0], time.Now())
			switch {
			case err == nil:
				cert = r.TLS.PeerCertificates[0]
			case enrol:
				// Enroll needs a token, not a certificate: an unusable one
				// (a collector re-enrolling after an emergency rotation) is
				// ignored.
			case errors.Is(err, pki.ErrRetiredCA):
				a.log.WarnContext(ctx, "collector certificate from a retired CA refused", "remote", remoteIP(r))
				deny(w, r, connect.CodeUnauthenticated, retiredCAMessage)
				return
			default:
				deny(w, r, connect.CodeUnauthenticated, "the client certificate was not issued by this server's CA or is not valid: "+err.Error())
				return
			}
		}
		if cert == nil {
			if !enrol {
				deny(w, r, connect.CodeUnauthenticated, "a client certificate is required")
				return
			}
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		lookup, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		id := &collectorIdentity{}
		var revoked bool
		var zone *string
		// The first call with a renewed (pending) certificate makes it the
		// current one; the one it replaces stays valid until it expires but
		// can no longer renew (F-10, F-26).
		fp := pki.Fingerprint(cert)
		err := a.pool.QueryRow(lookup, `with promoted as (
				update collectors set prev_cert_fingerprint = cert_fingerprint, cert_fingerprint = pending_cert_fingerprint,
					cert_not_after = pending_cert_not_after, pending_cert_not_after = null,
					pending_cert_fingerprint = null
				where pending_cert_fingerprint = $1 and revoked_at is null
				returning id)
			select id, site_id, zone_id, modes, revoked_at is not null from collectors
			where cert_fingerprint = $1 or prev_cert_fingerprint = $1 or pending_cert_fingerprint = $1`, fp).
			Scan(&id.id, &id.site, &zone, &id.modes, &revoked)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			deny(w, r, connect.CodeUnauthenticated, "unknown collector certificate")
			return
		case err != nil:
			a.log.ErrorContext(ctx, "collector lookup failed", "error", err)
			deny(w, r, connect.CodeUnavailable, "try again later")
			return
		case revoked:
			deny(w, r, connect.CodePermissionDenied, "collector is revoked")
			return
		}
		if zone != nil {
			id.zone = *zone
		}
		id.fingerprint, id.ca, id.set = fp, issuer, set
		next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, collectorKey{}, id)))
	})
}

type collectorService struct{ a *API }

func cleanModes(in []scanitv1.CollectorMode) []string {
	out := []string{}
	for _, m := range in {
		if n := model.ModeName(m); n != "" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// Enroll exchanges a one-time token and a CSR for a client certificate.
// A token is always required; certificates are renewed with RenewCertificate.
func (s collectorService) Enroll(ctx context.Context, req *connect.Request[scanitv1.EnrollRequest]) (*connect.Response[scanitv1.EnrollResponse], error) {
	a := s.a
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	peer, _ := ctx.Value(peerKey{}).(string)
	if !a.enrolByIP.Hit(peer) {
		return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("too many enrolment attempts, try again later"))
	}
	m := req.Msg
	if len(m.GetCsrPem()) == 0 || len(m.GetCsrPem()) > pki.MaxCSRSize {
		return nil, invalidArg("csr_pem is missing or too large")
	}
	set := a.cas.Current()
	resp := &scanitv1.EnrollResponse{CaPem: set.BundlePEM()}
	// Enroll always needs a token, also when a client certificate is
	// presented: the round-two renewal through Enroll over mTLS is gone, an
	// enrolled collector renews with RenewCertificate.
	if collectorFrom(ctx) != nil && m.GetToken() == "" {
		return nil, connect.NewError(connect.CodePermissionDenied,
			errors.New("an enrolment token is required; an enrolled collector renews its certificate with RenewCertificate"))
	}

	name := cleanText(m.GetName(), 128)
	version, os, arch := cleanText(m.GetVersion(), 64), cleanText(m.GetOs(), 64), cleanText(m.GetArch(), 64)
	if name == "" {
		return nil, invalidArg("name is required")
	}
	token := m.GetToken()
	if token == "" || len(token) > 256 {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("invalid or expired enrolment token"))
	}
	sum := sha256.Sum256([]byte(token))
	collectorID := uuid.NewString()
	err := store.InTx(ctx, a.pool, func(tx pgx.Tx) error {
		// Single statement: of two concurrent uses of a token only one sees a row.
		var site string
		var zone *string
		var stored []byte
		var allowed []string
		err := tx.QueryRow(ctx, `update enrolment_tokens set used_at = now()
			where token_hash = $1 and used_at is null and expires_at > now()
			returning site_id, zone_id, token_hash, modes`, sum[:]).Scan(&site, &zone, &stored, &allowed)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && subtle.ConstantTimeCompare(stored, sum[:]) != 1) {
			return connect.NewError(connect.CodePermissionDenied, errors.New("invalid or expired enrolment token"))
		}
		if err != nil {
			return err
		}
		// The modes come from the token the admin created, not from what the
		// collector claims: an empty list allows the narrow default only
		// (ingest.DefaultModes: netgear and scan; F-34).
		// A collector states its modes, like the token (F-44): none is
		// refused rather than given a default the token may not allow.
		if len(allowed) == 0 {
			allowed = ingest.DefaultModes // a token created before modes were required
		}
		hint := "the token allows: " + strings.Join(allowed, ", ") + "; enrol with --modes " + strings.Join(allowed, ",") + " or a subset"
		modes := cleanModes(m.GetModes())
		if len(modes) == 0 {
			return invalidArg("the collector must state its modes; %s", hint)
		}
		for _, mode := range modes {
			if !slices.Contains(allowed, mode) {
				return connect.NewError(connect.CodePermissionDenied, errors.New("this enrolment token does not allow mode "+mode+"; "+hint))
			}
		}
		// Only the public key of the CSR is used; a bad CSR rolls the
		// token back so the operator can retry with the same token.
		issued, err := set.Active.SignClientCSR(m.GetCsrPem(), collectorID, a.cfg.CollectorCertTTL)
		if err != nil {
			return invalidArg("%v", err)
		}
		if _, err := tx.Exec(ctx, `insert into collectors (id, name, site_id, zone_id, modes, cert_fingerprint, version, os, arch, cert_not_after, cert_ca_sha256)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
			collectorID, name, site, zone, modes, issued.Fingerprint, version, os, arch, issued.NotAfter, pki.Fingerprint(set.Active.Certificate())); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ($1, 'collector.enroll', $2, $3)`,
			"collector:"+collectorID, collectorID, map[string]any{"name": name, "remote": peer, "site_id": site}); err != nil {
			return err
		}
		resp.CollectorId, resp.CertificatePem = collectorID, issued.PEM
		return tx.QueryRow(ctx, `select s.name, coalesce((select name from zones where id = $2), '') from sites s where s.id = $1`,
			site, zone).Scan(&resp.Site, &resp.Zone)
	})
	if err != nil {
		if connect.CodeOf(err) == connect.CodePermissionDenied {
			a.log.WarnContext(ctx, "enrolment refused", "remote", peer)
		}
		return nil, a.internal(ctx, "enrol collector", err)
	}
	a.log.InfoContext(ctx, "collector enrolled", "collector_id", collectorID, "remote", peer)
	return connect.NewResponse(resp), nil
}

func mustCollector(ctx context.Context) (*collectorIdentity, error) {
	c := collectorFrom(ctx)
	if c == nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("a client certificate is required"))
	}
	return c, nil
}

// zonePolicy is a zone as needed for policy and job safety.
type zonePolicy struct {
	jobsafety.Zone
	maxPPS       uint32
	processArgs  bool
	collectUsers bool
	snmpContact  bool
	domains      bool
	accounts     bool
}

func parsePrefixes(in []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(in))
	for _, s := range in {
		if p, err := ident.ParseCIDR(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func loadZonePolicies(ctx context.Context, q querier, siteID string) ([]zonePolicy, error) {
	rows, err := q.Query(ctx, `select id, name, passive_only, cidrs::text[], allowed_cidrs::text[], denied_cidrs::text[],
		max_packets_per_second, collect_process_args, collect_usernames, collect_snmp_contact, max_nmap_timing,
		allow_service_detection, allow_os_detection, collect_domains, collect_access_accounts,
		`+requiresWindowExpr+`
		from zones where site_id = $1 order by name`, siteID)
	if err != nil {
		return nil, fmt.Errorf("load zones: %w", err)
	}
	zones, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (zonePolicy, error) {
		var z zonePolicy
		var cidrs, allowed, denied []string
		var pps, timing int32
		err := r.Scan(&z.ID, &z.Name, &z.PassiveOnly, &cidrs, &allowed, &denied, &pps, &z.processArgs, &z.collectUsers,
			&z.snmpContact, &timing, &z.AllowServiceDetection, &z.AllowOSDetection, &z.domains, &z.accounts, &z.RequiresWindow)
		z.MaxTiming = uint32(max(timing, 0)) //nolint:gosec // 0..5 by the column check
		z.CIDRs, z.Allowed, z.Denied = parsePrefixes(cidrs), parsePrefixes(allowed), parsePrefixes(denied)
		z.maxPPS = uint32(max(pps, 0)) //nolint:gosec // non-negative by the max and the column check
		return z, err
	})
	if err != nil {
		return nil, err
	}
	windows, err := loadSiteWindows(ctx, q, siteID)
	if err != nil {
		return nil, err
	}
	for i := range zones {
		zones[i].Windows = windowsForZone(windows, zones[i].ID)
	}
	return zones, nil
}

// checkJob applies the safety rule for a collector bound to zoneID, and the
// maintenance-window rule at the server's current time.
func checkJob(job *scanitv1.Job, zoneID string, zones []zonePolicy) error {
	site := make([]jobsafety.Zone, len(zones))
	var own *jobsafety.Zone
	for i := range zones {
		site[i] = zones[i].Zone
		if zones[i].ID == zoneID && zoneID != "" {
			own = &site[i]
		}
	}
	if err := jobsafety.Check(job, own, site); err != nil {
		return err
	}
	if !jobsafety.Active(job.GetKind()) {
		return nil
	}
	targets, err := jobsafety.ValidateSpec(job)
	if err != nil {
		return err
	}
	return jobsafety.CheckWindow(targets, own, site, time.Now())
}

func prefixStrings(in []netip.Prefix) []string {
	out := make([]string, len(in))
	for i, p := range in {
		out[i] = p.String()
	}
	return out
}

// PollJobs records liveness and hands out pending jobs with the zone policy.
// A job is handed out once (it becomes running): an active scan must never
// run twice because a response was lost. Every job is checked against the
// current policy again, since the zone may have changed since CreateJob.
func (s collectorService) PollJobs(ctx context.Context, req *connect.Request[scanitv1.PollJobsRequest]) (*connect.Response[scanitv1.PollJobsResponse], error) {
	a := s.a
	col, err := mustCollector(ctx)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	resp := &scanitv1.PollJobsResponse{
		PollIntervalSeconds: uint32(a.cfg.PollInterval.Seconds()),
		// The trust bundle on every poll: a collector adopts the new CA of a
		// rotation before the server certificate moves to it at finish.
		CaBundlePem:      col.set.BundlePEM(),
		RenewCertificate: !col.onActiveCA(),
		// The collector compares it with its own clock (window margin).
		ServerTime: ts(time.Now()),
		// Without a zone there is no policy to scan under: passive only.
		Policy: &scanitv1.Policy{PassiveOnly: true},
	}
	err = store.InTx(ctx, a.pool, func(tx pgx.Tx) error {
		resp.Jobs = nil
		if _, err := tx.Exec(ctx, `update collectors set last_seen = now(), version = $2, components = $3,
				cert_ca_sha256 = $4, trusted_ca_sha256 = $5 where id = $1`,
			col.id, cleanText(req.Msg.GetVersion(), 64), cleanComponents(req.Msg.GetComponents()),
			pki.Fingerprint(col.ca.Certificate()), trustedCAs(req.Msg.GetTrustedCaSha256())); err != nil {
			return err
		}
		zones, err := loadZonePolicies(ctx, tx, col.site)
		if err != nil {
			return err
		}
		site := make([]jobsafety.Zone, len(zones))
		for i := range zones {
			site[i] = zones[i].Zone
		}
		for i, z := range zones {
			if z.ID == col.zone {
				// Other zones that need a window and that this zone's
				// opt-in reaches: the collector applies their windows too.
				var windowed []*scanitv1.WindowedRange
				for _, wz := range jobsafety.WindowedZones(&site[i], site) {
					windowed = append(windowed, &scanitv1.WindowedRange{
						ZoneName: wz.Name, Cidrs: prefixStrings(wz.CIDRs), ActiveWindows: activeWindows(wz.Windows, time.Now()),
					})
				}
				// Other zones this zone's opt-in reaches: their own opt-in
				// applies too (F-62).
				var overlap []*scanitv1.OverlapRange
				for _, oz := range jobsafety.OverlappingZones(&site[i], site) {
					overlap = append(overlap, &scanitv1.OverlapRange{
						ZoneName: oz.Name, Cidrs: prefixStrings(oz.CIDRs), AllowedCidrs: prefixStrings(oz.Allowed),
					})
				}
				resp.Policy = &scanitv1.Policy{
					WindowedRanges: windowed,
					OverlapRanges:  overlap,
					PassiveOnly:    z.PassiveOnly, AllowedCidrs: prefixStrings(z.Allowed), DeniedCidrs: prefixStrings(z.Denied),
					MaxPacketsPerSecond: z.maxPPS, CollectProcessArgs: z.processArgs, CollectUsernames: z.collectUsers,
					MaxNmapTiming: z.MaxTiming, CollectSnmpContact: z.snmpContact,
					AllowServiceDetection: z.AllowServiceDetection, AllowOsDetection: z.AllowOSDetection, CollectDomains: z.domains, CollectAccessAccounts: z.accounts,
					ActiveRequiresWindow: z.RequiresWindow, ActiveWindows: activeWindows(z.Windows, time.Now()),
				}
			}
		}
		for _, z := range zones {
			// Passive-only ranges of the whole site are denied to everyone.
			if z.PassiveOnly && z.ID != col.zone {
				resp.Policy.DeniedCidrs = append(resp.Policy.DeniedCidrs, prefixStrings(z.CIDRs)...)
			}
			// So are the denied subnets of every other zone (F-55).
			if z.ID != col.zone && col.zone != "" {
				resp.Policy.DeniedCidrs = append(resp.Policy.DeniedCidrs, prefixStrings(z.Denied)...)
			}
		}
		// Jobs the server believes are running here but the collector no
		// longer holds: after two consecutive polls they are lost.
		held := make([]string, 0, len(req.Msg.GetRunningJobIds()))
		for _, id := range req.Msg.GetRunningJobIds() {
			if u, err := uuid.Parse(id); err == nil && len(held) < 1000 {
				held = append(held, u.String())
			}
		}
		if _, err := tx.Exec(ctx, `update jobs set missed_polls = case when id = any($2::uuid[]) then 0 else missed_polls + 1 end
			where collector_id = $1 and status = 'running'`, col.id, held); err != nil {
			return err
		}
		lost, err := tx.Exec(ctx, `update jobs set status = 'failed', error = 'lost by collector', finished_at = now()
			where collector_id = $1 and status = 'running' and missed_polls >= 2`, col.id)
		if err != nil {
			return err
		}
		if lost.RowsAffected() > 0 {
			a.log.WarnContext(ctx, "jobs lost by collector", "collector_id", col.id, "jobs", lost.RowsAffected())
		}
		rows, err := tx.Query(ctx, `select id, spec from jobs where collector_id = $1 and status = 'pending'
			order by created_at limit 16 for update skip locked`, col.id)
		if err != nil {
			return err
		}
		type pending struct {
			id   string
			spec []byte
		}
		list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (pending, error) {
			var p pending
			return p, r.Scan(&p.id, &p.spec)
		})
		if err != nil {
			return err
		}
		for _, p := range list {
			job := &scanitv1.Job{}
			err := protojson.UnmarshalOptions{DiscardUnknown: true}.Unmarshal(p.spec, job)
			if err == nil {
				err = checkJob(job, col.zone, zones)
			}
			if err != nil {
				if _, err := tx.Exec(ctx, `update jobs set status = 'rejected', error = $2, finished_at = now() where id = $1`,
					p.id, "refused by the server when handing out: "+err.Error()); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ('server', 'job.refused', $1, $2)`,
					p.id, map[string]any{"collector_id": col.id, "reason": err.Error()}); err != nil {
					return err
				}
				a.log.WarnContext(ctx, "job refused at hand-out", "job_id", p.id, "collector_id", col.id)
				continue
			}
			if _, err := tx.Exec(ctx, "update jobs set status = 'running', started_at = now(), missed_polls = 0 where id = $1", p.id); err != nil {
				return err
			}
			job.Id = p.id
			resp.Jobs = append(resp.Jobs, job)
		}
		return nil
	})
	if err != nil {
		return nil, a.internal(ctx, "poll jobs", err)
	}
	return connect.NewResponse(resp), nil
}

// ReportJob records progress of a job that belongs to the caller.
func (s collectorService) ReportJob(ctx context.Context, req *connect.Request[scanitv1.ReportJobRequest]) (*connect.Response[scanitv1.ReportJobResponse], error) {
	a := s.a
	col, err := mustCollector(ctx)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	m := req.Msg
	jobID, err := parseID("job_id", m.GetJobId())
	if err != nil {
		return nil, err
	}
	status := model.JobStatusName(m.GetStatus())
	if status == "" || status == "pending" {
		return nil, invalidArg("status must be running, succeeded, failed or rejected")
	}
	var started, finished any
	if t := m.GetStartedAt(); t != nil && t.CheckValid() == nil {
		started = t.AsTime()
	}
	if t := m.GetFinishedAt(); t != nil && t.CheckValid() == nil {
		finished = t.AsTime()
	}
	observations := int64(min(m.GetObservations(), 1<<50)) //nolint:gosec // bounded by the min
	// A finished job is final; the WHERE clause also scopes to the caller.
	tag, err := a.pool.Exec(ctx, `update jobs set status = $3, error = $4,
			started_at = coalesce($5, started_at, now()),
			finished_at = case when $3 in ('succeeded', 'failed', 'rejected') then coalesce($6, now()) else null end,
			observations = $7
		where id = $1 and collector_id = $2 and (status in ('pending', 'running') or status = $3)`,
		jobID, col.id, status, cleanText(m.GetError(), 2000), started, finished, observations)
	if err != nil {
		return nil, a.internal(ctx, "report job", err)
	}
	if tag.RowsAffected() == 0 {
		var exists bool
		if err := a.pool.QueryRow(ctx, "select exists (select 1 from jobs where id = $1 and collector_id = $2)",
			jobID, col.id).Scan(&exists); err != nil {
			return nil, a.internal(ctx, "report job", err)
		}
		if !exists {
			return nil, notFound("job")
		}
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("job is already finished"))
	}
	return connect.NewResponse(&scanitv1.ReportJobResponse{}), nil
}

// PushObservations ingests a batch; idempotent per (collector, batch_id).
func (s collectorService) PushObservations(ctx context.Context, req *connect.Request[scanitv1.PushObservationsRequest]) (*connect.Response[scanitv1.PushObservationsResponse], error) {
	a := s.a
	col, err := mustCollector(ctx)
	if err != nil {
		return nil, err
	}
	if !a.pushByCollector.Hit(col.id) {
		return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("too many batches, slow down"))
	}
	ctx, cancel := context.WithTimeout(ctx, pushTimeout)
	defer cancel()
	m := req.Msg
	batchID, err := parseID("batch_id", m.GetBatchId())
	if err != nil {
		return nil, err
	}
	jobID, err := optionalID("job_id", m.GetJobId())
	if err != nil {
		return nil, err
	}
	if len(m.GetObservations()) > ingest.MaxBatchObservations {
		return nil, invalidArg("a batch may hold at most %d observations", ingest.MaxBatchObservations)
	}
	if jobID != "" {
		var own bool
		if err := a.pool.QueryRow(ctx, "select exists (select 1 from jobs where id = $1 and collector_id = $2)",
			jobID, col.id).Scan(&own); err != nil {
			return nil, a.internal(ctx, "push observations", err)
		}
		if !own {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("job_id does not belong to this collector"))
		}
	}
	res, err := a.ing.IngestBatch(ctx, ingest.Collector{
		ID: col.id, SiteID: col.site, ZoneID: col.zone, Agent: slices.Contains(col.modes, "agent"),
		Modes: append([]string{}, col.modes...), // known: enforced (F-28)
	}, batchID, jobID, m.GetObservations())
	if err != nil {
		if ingest.IsRejection(err) {
			return nil, invalidArg("%v", err)
		}
		return nil, a.internal(ctx, "push observations", err)
	}
	return connect.NewResponse(&scanitv1.PushObservationsResponse{
		Accepted: res.Accepted, Rejected: res.Rejected, Errors: res.Errors, Quarantined: res.Quarantined, Duplicate: res.Duplicate,
	}), nil
}

// renew issues a new certificate for an authenticated collector. The
// certificate is built from the public key of the CSR only. The certificate
// used for this call stays current until the new one is first used (F-26),
// then valid as prev_cert_fingerprint until it expires, but no longer able
// to renew; any older one stops working at once.
func (a *API) renew(ctx context.Context, cur *collectorIdentity, csr []byte, peer string) ([]byte, error) {
	if len(csr) == 0 || len(csr) > pki.MaxCSRSize {
		return nil, invalidArg("csr_pem is missing or too large")
	}
	// Renewals always come from the active CA: during a rotation this is
	// how a collector moves to the new CA.
	issued, err := cur.set.Active.SignClientCSR(csr, cur.id, a.cfg.CollectorCertTTL)
	if err != nil {
		return nil, invalidArg("%v", err)
	}
	// F-10: only the current certificate may renew. A superseded one that
	// asks for a new certificate may be a stolen key: refuse and record it.
	superseded := false
	err = store.InTx(ctx, a.pool, func(tx pgx.Tx) error {
		// F-26: the new certificate is pending until first used (collectorAuth);
		// the current one stays current, so a lost response can be retried.
		tag, err := tx.Exec(ctx, `update collectors set pending_cert_fingerprint = $2, pending_cert_not_after = $4, last_seen = now()
			where id = $1 and revoked_at is null and cert_fingerprint = $3`, cur.id, issued.Fingerprint, cur.fingerprint, issued.NotAfter)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			superseded = true
			_, err := tx.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ($1, 'collector.renew.refused', $2, $3)`,
				"collector:"+cur.id, cur.id, map[string]any{"remote": peer, "reason": "renewal attempted with a superseded certificate (possible stolen key)"})
			return err
		}
		_, err = tx.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ($1, 'collector.renew', $2, $3)`,
			"collector:"+cur.id, cur.id, map[string]any{"remote": peer, "not_after": issued.NotAfter})
		return err
	})
	if err != nil {
		return nil, a.internal(ctx, "renew collector certificate", err)
	}
	if superseded {
		a.log.WarnContext(ctx, "renewal with a superseded certificate refused", "collector_id", cur.id, "remote", peer)
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("this certificate was superseded by a renewal; it cannot renew"))
	}
	a.log.InfoContext(ctx, "collector certificate renewed", "collector_id", cur.id)
	return issued.PEM, nil
}

// RenewCertificate replaces the caller's certificate. mTLS only.
func (s collectorService) RenewCertificate(ctx context.Context, req *connect.Request[scanitv1.RenewCertificateRequest]) (*connect.Response[scanitv1.RenewCertificateResponse], error) {
	col, err := mustCollector(ctx)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	peer, _ := ctx.Value(peerKey{}).(string)
	if !s.a.renewByCollector.Hit(col.id) {
		return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("too many renewals, try again later"))
	}
	pemBytes, err := s.a.renew(ctx, col, req.Msg.GetCsrPem(), peer)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&scanitv1.RenewCertificateResponse{CertificatePem: pemBytes, CaPem: col.set.BundlePEM()}), nil
}

// component is the stored form of a ComponentStatus.
type component struct {
	Name         string     `json:"name"`
	Healthy      bool       `json:"healthy"`
	Detail       string     `json:"detail,omitempty"`
	Since        *time.Time `json:"since,omitempty"`
	Observations uint64     `json:"observations"`
}

// cleanComponents bounds what a collector reports about its parts: at most
// 16 entries, short cleaned strings, a sane timestamp.
func cleanComponents(in []*scanitv1.ComponentStatus) []component {
	out := []component{}
	for _, c := range in {
		if len(out) == 16 {
			break
		}
		name := cleanText(c.GetName(), 32)
		if name == "" {
			continue
		}
		comp := component{Name: name, Healthy: c.GetHealthy(), Detail: cleanText(c.GetDetail(), 256), Observations: c.GetObservations()}
		if s := c.GetSince(); s != nil && s.CheckValid() == nil && s.AsTime().Year() >= 2000 && s.AsTime().Before(time.Now().Add(time.Hour)) {
			t := s.AsTime()
			comp.Since = &t
		}
		out = append(out, comp)
	}
	return out
}

// trustedCAs keeps the well-formed SHA-256 fingerprints a collector reports
// trusting, at most 16, without duplicates.
func trustedCAs(in []string) [][]byte {
	out := [][]byte{}
	for _, s := range in {
		b, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(s)))
		if err != nil || len(b) != sha256.Size || slices.ContainsFunc(out, func(x []byte) bool { return bytes.Equal(x, b) }) {
			continue
		}
		if out = append(out, b); len(out) == 16 {
			break
		}
	}
	return out
}
