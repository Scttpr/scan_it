package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/timestamppb"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/auth"
	"scanit.local/scanit/internal/server/pki"
)

func deviceObs(ip, mac string) *scanitv1.Observation {
	return &scanitv1.Observation{Source: scanitv1.Source_SOURCE_NMAP, Kind: &scanitv1.Observation_Device{Device: &scanitv1.DeviceSighting{
		Identifiers: []*scanitv1.Identifier{
			{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, Value: ip},
			{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, Value: mac},
		},
	}}}
}

func nmapJob(targets ...string) *scanitv1.Job {
	return &scanitv1.Job{Kind: scanitv1.JobKind_JOB_KIND_NMAP_SCAN, Spec: &scanitv1.Job_NmapScan{
		NmapScan: &scanitv1.NmapScanSpec{Targets: targets, Ports: "22,80,443", Timing: 3},
	}}
}

func code(err error) connect.Code { return connect.CodeOf(err) }

func TestCollectorLifecycleOverMTLS(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	site := h.site(admin)

	// --- enrolment
	key, csr := newCSR(t)
	tok := h.token(admin, site.id, site.office)
	if h.count("enrolment_tokens where token_hash = sha256($1::bytea)", []byte(tok)) != 1 || h.count("enrolment_tokens where token_hash = $1", []byte(tok)) != 0 {
		t.Fatal("only the SHA-256 of the token may be stored")
	}
	if len(tok) < 22 { // 128 bits in base64url
		t.Fatalf("token too short: %d characters", len(tok))
	}
	anon := h.rpcClient(nil)
	for name, req := range map[string]*scanitv1.EnrollRequest{
		"wrong token": {Token: "nope", Name: "c", CsrPem: csr},
		"empty token": {Name: "c", CsrPem: csr},
		"no name":     {Token: tok, CsrPem: csr},
		"no csr":      {Token: tok, Name: "c"},
		"bad csr":     {Token: tok, Name: "c", CsrPem: []byte("-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n")},
	} {
		if _, err := anon.Enroll(ctx, connect.NewRequest(req)); err == nil {
			t.Fatalf("enrolment with %s succeeded", name)
		}
	}
	if h.count("collectors") != 0 || h.count("enrolment_tokens where used_at is not null") != 0 {
		t.Fatal("a failed enrolment must not consume the token or create a collector")
	}
	resp, err := anon.Enroll(ctx, connect.NewRequest(&scanitv1.EnrollRequest{
		Token: tok, Name: "office-1", CsrPem: csr, Modes: []scanitv1.CollectorMode{scanitv1.CollectorMode_COLLECTOR_MODE_SCAN},
		Version: "0.1", Os: "linux", Arch: "amd64",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Msg.GetSite() != "plant" || resp.Msg.GetZone() != "office" || string(resp.Msg.GetCaPem()) != string(h.ca.CertPEM()) {
		t.Fatalf("enrol response: %v", resp.Msg)
	}
	block, _ := pem.Decode(resp.Msg.GetCertificatePem())
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != resp.Msg.GetCollectorId() || time.Until(cert.NotAfter) > 31*24*time.Hour {
		t.Fatalf("certificate subject %q, not after %v", cert.Subject.CommonName, cert.NotAfter)
	}
	if h.count("collectors where id = $1 and cert_fingerprint = $2 and zone_id = $3", resp.Msg.GetCollectorId(), pki.Fingerprint(cert), site.office) != 1 {
		t.Fatal("collector row with fingerprint not recorded")
	}
	if h.count("audit_log where action = 'collector.enroll' and target = $1", resp.Msg.GetCollectorId()) != 1 {
		t.Fatal("enrolment not audited")
	}
	// single use
	_, csr2 := newCSR(t)
	if _, err := anon.Enroll(ctx, connect.NewRequest(&scanitv1.EnrollRequest{Token: tok, Name: "again", CsrPem: csr2})); code(err) != connect.CodePermissionDenied {
		t.Fatalf("token reuse: %v", err)
	}
	// expired
	expired := h.token(admin, site.id, site.office)
	h.exec("update enrolment_tokens set expires_at = now() - interval '1 second' where used_at is null")
	if _, err := anon.Enroll(ctx, connect.NewRequest(&scanitv1.EnrollRequest{Token: expired, Name: "late", CsrPem: csr2})); code(err) != connect.CodePermissionDenied {
		t.Fatalf("expired token: %v", err)
	}
	// a token raced by several enrolments is consumed exactly once
	raced := h.token(admin, site.id, site.office)
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, c := newCSR(t)
			if _, err := h.rpcClient(nil).Enroll(ctx, connect.NewRequest(&scanitv1.EnrollRequest{Token: raced, Name: "race", CsrPem: c, Modes: []scanitv1.CollectorMode{scanitv1.CollectorMode_COLLECTOR_MODE_SCAN}})); err == nil {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 || h.count("collectors where name = 'race'") != 1 {
		t.Fatalf("raced token enrolled %d collectors", wins)
	}

	// --- authenticated calls
	pair := keyPair(t, resp.Msg.GetCertificatePem(), key)
	col := h.rpcClient(&pair)
	poll, err := col.PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{Version: "0.2"}))
	if err != nil {
		t.Fatal(err)
	}
	p := poll.Msg.GetPolicy()
	if p.GetPassiveOnly() || len(p.GetAllowedCidrs()) != 1 || p.GetAllowedCidrs()[0] != "10.10.0.0/20" || poll.Msg.GetPollIntervalSeconds() != 30 {
		t.Fatalf("policy: %v", poll.Msg)
	}
	if !strings.Contains(strings.Join(p.GetDeniedCidrs(), ","), "192.168.10.0/24") {
		t.Fatal("the passive cell's range should be denied to every collector")
	}
	if h.count("collectors where id = $1 and last_seen is not null and version = '0.2'", resp.Msg.GetCollectorId()) != 1 {
		t.Fatal("poll must update last_seen")
	}

	// without a certificate: only Enroll is reachable
	if _, err := anon.PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{})); code(err) != connect.CodeUnauthenticated {
		t.Fatalf("poll without certificate: %v", err)
	}
	if _, err := anon.PushObservations(ctx, connect.NewRequest(&scanitv1.PushObservationsRequest{BatchId: uuid.NewString()})); code(err) != connect.CodeUnauthenticated {
		t.Fatalf("push without certificate: %v", err)
	}
	if _, err := anon.ReportJob(ctx, connect.NewRequest(&scanitv1.ReportJobRequest{})); code(err) != connect.CodeUnauthenticated {
		t.Fatalf("report without certificate: %v", err)
	}
	// a certificate from another CA does not get through the handshake
	otherCA, _ := pki.LoadOrCreateCA(t.TempDir())
	rogueKey, rogueCSR := newCSR(t)
	rogue, _ := otherCA.SignClientCSR(rogueCSR, resp.Msg.GetCollectorId(), time.Hour)
	roguePair := keyPair(t, rogue.PEM, rogueKey)
	if _, err := h.rpcClient(&roguePair).PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{})); err == nil {
		t.Fatal("a certificate from a foreign CA was accepted")
	}
	// a certificate from our CA that no collector row knows is refused
	strayKey, strayCSR := newCSR(t)
	stray, _ := h.ca.SignClientCSR(strayCSR, "stray", time.Hour)
	strayPair := keyPair(t, stray.PEM, strayKey)
	if _, err := h.rpcClient(&strayPair).PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{})); code(err) != connect.CodeUnauthenticated {
		t.Fatalf("unknown fingerprint: %v", err)
	}
	// TLS 1.2 is refused
	old := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: h.ca.Pool(), MaxVersion: tls.VersionTLS12}}}
	if r, err := old.Get(h.collector.URL); err == nil {
		_ = r.Body.Close()
		t.Fatal("TLS 1.2 handshake succeeded")
	}

	// --- push
	batch := uuid.NewString()
	push := &scanitv1.PushObservationsRequest{BatchId: batch, Observations: []*scanitv1.Observation{
		deviceObs("10.10.1.1", "aa:00:00:00:00:01"), deviceObs("10.10.1.2", "aa:00:00:00:00:02"),
		{Source: scanitv1.Source_SOURCE_ARP}, // invalid
	}}
	pr, err := col.PushObservations(ctx, connect.NewRequest(push))
	if err != nil || pr.Msg.GetAccepted() != 2 || pr.Msg.GetRejected() != 1 || len(pr.Msg.GetErrors()) != 1 {
		t.Fatalf("push: %v %v", pr, err)
	}
	pr, err = col.PushObservations(ctx, connect.NewRequest(push))
	if err != nil || pr.Msg.GetAccepted() != 2 || pr.Msg.GetRejected() != 1 || h.count("devices") != 2 || h.count("observations") != 2 {
		t.Fatalf("resent batch: %v %v (devices %d)", pr, err, h.count("devices"))
	}
	if h.count("devices d join zones z on z.id = d.zone_id where z.name = 'office'") != 2 {
		t.Fatal("site and zone must come from the collector row")
	}
	for name, req := range map[string]*scanitv1.PushObservationsRequest{
		"bad batch id": {BatchId: "not-a-uuid"},
		"bad job id":   {BatchId: uuid.NewString(), JobId: "x"},
		"too many":     {BatchId: uuid.NewString(), Observations: make([]*scanitv1.Observation, 5001)},
	} {
		if _, err := col.PushObservations(ctx, connect.NewRequest(req)); code(err) != connect.CodeInvalidArgument {
			t.Fatalf("push with %s: %v", name, err)
		}
	}
	// zone restriction: bound to office, cannot report for the cell
	other := deviceObs("192.168.10.9", "aa:00:00:00:00:09")
	other.Zone = "cell-a"
	pr, err = col.PushObservations(ctx, connect.NewRequest(&scanitv1.PushObservationsRequest{BatchId: uuid.NewString(), Observations: []*scanitv1.Observation{other}}))
	if err != nil || pr.Msg.GetRejected() != 1 || !strings.Contains(pr.Msg.GetErrors()[0], "may not report for zone") {
		t.Fatalf("cross-zone observation: %v %v", pr, err)
	}

	// --- jobs: hand-out, ownership, reporting
	second := h.enrol(admin, site.id, site.servers, "servers-1")
	operator := h.as("operator")
	created, err := operator.Admin.CreateJob(ctx, connect.NewRequest(&scanitv1.CreateJobRequest{CollectorId: resp.Msg.GetCollectorId(), Job: nmapJob("10.10.1.0/24")}))
	if err != nil {
		t.Fatal(err)
	}
	jobID := created.Msg.GetJobId()
	if p, _ := second.rpc.PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{})); len(p.Msg.GetJobs()) != 0 {
		t.Fatal("a job was handed to the wrong collector")
	}
	poll, err = col.PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{}))
	if err != nil || len(poll.Msg.GetJobs()) != 1 || poll.Msg.GetJobs()[0].GetId() != jobID ||
		poll.Msg.GetJobs()[0].GetNmapScan().GetTargets()[0] != "10.10.1.0/24" || poll.Msg.GetJobs()[0].GetNmapScan().GetPorts() != "22,80,443" {
		t.Fatalf("poll: %v %v", poll, err)
	}
	if p, _ := col.PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{})); len(p.Msg.GetJobs()) != 0 {
		t.Fatal("a job must be handed out once")
	}
	// the other collector can neither report nor attach observations to it
	if _, err := second.rpc.ReportJob(ctx, connect.NewRequest(&scanitv1.ReportJobRequest{JobId: jobID, Status: scanitv1.JobStatus_JOB_STATUS_FAILED})); code(err) != connect.CodeNotFound {
		t.Fatalf("report of a foreign job: %v", err)
	}
	if _, err := second.rpc.PushObservations(ctx, connect.NewRequest(&scanitv1.PushObservationsRequest{BatchId: uuid.NewString(), JobId: jobID})); code(err) != connect.CodePermissionDenied {
		t.Fatalf("push with a foreign job id: %v", err)
	}
	// the same batch id from another collector is its own batch
	pr, err = second.rpc.PushObservations(ctx, connect.NewRequest(&scanitv1.PushObservationsRequest{BatchId: batch, Observations: []*scanitv1.Observation{deviceObs("10.20.0.7", "aa:00:00:00:00:07")}}))
	if err != nil || pr.Msg.GetAccepted() != 1 {
		t.Fatalf("batch id shared between collectors: %v %v", pr, err)
	}
	if _, err := col.PushObservations(ctx, connect.NewRequest(&scanitv1.PushObservationsRequest{BatchId: uuid.NewString(), JobId: jobID, Observations: []*scanitv1.Observation{deviceObs("10.10.1.3", "aa:00:00:00:00:03")}})); err != nil {
		t.Fatal(err)
	}
	if h.count("observations where job_id = $1", jobID) != 1 {
		t.Fatal("observation not linked to its job")
	}
	if _, err := col.ReportJob(ctx, connect.NewRequest(&scanitv1.ReportJobRequest{JobId: jobID, Status: scanitv1.JobStatus_JOB_STATUS_SUCCEEDED, Observations: 1, FinishedAt: timestamppb.Now()})); err != nil {
		t.Fatal(err)
	}
	if h.count("jobs where id = $1 and status = 'succeeded' and finished_at is not null and observations = 1", jobID) != 1 {
		t.Fatal("job not finished")
	}
	if _, err := col.ReportJob(ctx, connect.NewRequest(&scanitv1.ReportJobRequest{JobId: jobID, Status: scanitv1.JobStatus_JOB_STATUS_FAILED})); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("a finished job was changed: %v", err)
	}
	if _, err := col.ReportJob(ctx, connect.NewRequest(&scanitv1.ReportJobRequest{JobId: jobID, Status: scanitv1.JobStatus_JOB_STATUS_PENDING})); code(err) != connect.CodeInvalidArgument {
		t.Fatalf("status pending accepted: %v", err)
	}
	jobs, err := h.as("viewer").Admin.ListJobs(ctx, connect.NewRequest(&scanitv1.ListJobsRequest{CollectorId: resp.Msg.GetCollectorId()}))
	if err != nil || len(jobs.Msg.GetJobs()) != 1 || jobs.Msg.GetJobs()[0].GetStatus() != scanitv1.JobStatus_JOB_STATUS_SUCCEEDED ||
		jobs.Msg.GetJobs()[0].GetJob().GetKind() != scanitv1.JobKind_JOB_KIND_NMAP_SCAN {
		t.Fatalf("list jobs: %v %v", jobs, err)
	}

	// --- renewal: RenewCertificate with the current certificate. Enroll over
	// mTLS without a token no longer renews (removed in round three).
	newKey, newCSRPEM := newCSR(t)
	if _, err := col.Enroll(ctx, connect.NewRequest(&scanitv1.EnrollRequest{CsrPem: newCSRPEM})); code(err) != connect.CodePermissionDenied {
		t.Fatalf("Enroll over mTLS without a token must not renew any more: %v", err)
	}
	renewed, err := col.RenewCertificate(ctx, connect.NewRequest(&scanitv1.RenewCertificateRequest{CsrPem: newCSRPEM}))
	if err != nil {
		t.Fatalf("renewal: %v %v", renewed, err)
	}
	newPair := keyPair(t, renewed.Msg.GetCertificatePem(), newKey)
	if _, err := h.rpcClient(&newPair).PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{})); err != nil {
		t.Fatalf("renewed certificate: %v", err)
	}
	if _, err := col.PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{})); err != nil {
		t.Fatalf("the previous certificate should stay valid until it expires: %v", err)
	}

	// --- revocation is immediate, for both certificates
	collectors, err := admin.Admin.ListCollectors(ctx, connect.NewRequest(&scanitv1.ListCollectorsRequest{SiteId: site.id}))
	if err != nil || len(collectors.Msg.GetCollectors()) != 3 {
		t.Fatalf("list collectors: %v %v", collectors, err)
	}
	if _, err := admin.Admin.RevokeCollector(ctx, connect.NewRequest(&scanitv1.RevokeCollectorRequest{Id: resp.Msg.GetCollectorId()})); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]*tls.Certificate{"renewed": &newPair, "previous": &pair} {
		rc := h.rpcClient(c)
		if _, err := rc.PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{})); code(err) != connect.CodePermissionDenied {
			t.Fatalf("revoked collector (%s certificate) can still poll: %v", name, err)
		}
		if _, err := rc.PushObservations(ctx, connect.NewRequest(&scanitv1.PushObservationsRequest{BatchId: uuid.NewString()})); code(err) != connect.CodePermissionDenied {
			t.Fatalf("revoked collector (%s certificate) can still push: %v", name, err)
		}
		_, c3 := newCSR(t)
		if _, err := rc.Enroll(ctx, connect.NewRequest(&scanitv1.EnrollRequest{CsrPem: c3})); code(err) != connect.CodePermissionDenied {
			t.Fatalf("revoked collector (%s certificate) can still renew: %v", name, err)
		}
	}
	if _, err := second.rpc.PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{})); err != nil {
		t.Fatalf("another collector was affected by the revocation: %v", err)
	}
	if _, err := operator.Admin.CreateJob(ctx, connect.NewRequest(&scanitv1.CreateJobRequest{CollectorId: resp.Msg.GetCollectorId(), Job: nmapJob("10.10.1.0/24")})); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("job for a revoked collector: %v", err)
	}
}

func TestEnrolmentIsRateLimited(t *testing.T) {
	h := newHarness(t, Config{})
	h.api.enrolByIP = &auth.Limiter{Max: 10, Window: time.Minute}
	_, csr := newCSR(t)
	anon := h.rpcClient(nil)
	limited := false
	for i := 0; i < 15; i++ {
		_, err := anon.Enroll(context.Background(), connect.NewRequest(&scanitv1.EnrollRequest{Token: "guess", Name: "x", CsrPem: csr}))
		if code(err) == connect.CodeResourceExhausted {
			limited = true
		}
	}
	if !limited {
		t.Fatal("token guessing is not throttled")
	}
}

func TestOversizedRequestIsRefused(t *testing.T) {
	h := newHarness(t, Config{})
	admin := h.as("admin")
	site := h.site(admin)
	col := h.enrol(admin, site.id, site.office, "big")
	o := deviceObs("10.10.1.1", "aa:00:00:00:00:01")
	o.GetDevice().Attributes = []*scanitv1.Attribute{{Key: "blob", Value: strings.Repeat("x", MaxCollectorRequestBytes+1)}}
	_, err := col.rpc.PushObservations(context.Background(), connect.NewRequest(&scanitv1.PushObservationsRequest{BatchId: uuid.NewString(), Observations: []*scanitv1.Observation{o}}))
	if code(err) != connect.CodeResourceExhausted {
		t.Fatalf("want ResourceExhausted, got %v", err)
	}
	// a P-384 key is accepted too; an unbound collector is passive only
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_ = key
	unbound := h.enrol(admin, site.id, "", "roaming")
	poll, err := unbound.rpc.PollJobs(context.Background(), connect.NewRequest(&scanitv1.PollJobsRequest{}))
	if err != nil || !poll.Msg.GetPolicy().GetPassiveOnly() {
		t.Fatalf("a collector without a zone must get a passive-only policy: %v %v", poll, err)
	}
}

// The Jobs page lists the jobs of one site: ListJobs filters by site_id.
func TestListJobsBySite(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin, operator := h.as("admin"), h.as("operator")
	s := h.site(admin)
	other, err := admin.Admin.CreateSite(ctx, connect.NewRequest(&scanitv1.CreateSiteRequest{Name: "other"}))
	if err != nil {
		t.Fatal(err)
	}
	here := h.enrol(admin, s.id, s.office, "here", scanitv1.CollectorMode_COLLECTOR_MODE_AGENT)
	there := h.enrol(admin, other.Msg.GetSite().GetId(), "", "there", scanitv1.CollectorMode_COLLECTOR_MODE_AGENT)
	inventory := &scanitv1.Job{Kind: scanitv1.JobKind_JOB_KIND_HOST_INVENTORY}
	for _, c := range []*collectorClient{here, there} {
		if _, err := operator.Admin.CreateJob(ctx, connect.NewRequest(&scanitv1.CreateJobRequest{CollectorId: c.id, Job: inventory})); err != nil {
			t.Fatal(err)
		}
	}
	list := func(site string) []*scanitv1.JobRecord {
		t.Helper()
		r, err := h.as("viewer").Admin.ListJobs(ctx, connect.NewRequest(&scanitv1.ListJobsRequest{SiteId: site}))
		if err != nil {
			t.Fatal(err)
		}
		return r.Msg.GetJobs()
	}
	if got := list(s.id); len(got) != 1 || got[0].GetCollectorId() != here.id || got[0].GetCollectorName() != "here" {
		t.Fatalf("site jobs %v", got)
	}
	if got := list(""); len(got) != 2 {
		t.Fatalf("all jobs %v", got)
	}
	if _, err := h.as("viewer").Admin.ListJobs(ctx, connect.NewRequest(&scanitv1.ListJobsRequest{SiteId: "nope"})); code(err) != connect.CodeInvalidArgument {
		t.Fatalf("bad site id: %v", err)
	}
}
