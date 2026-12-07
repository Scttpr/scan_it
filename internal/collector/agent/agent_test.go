package agent_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/gen/scanit/v1/scanitv1connect"
	"scanit.local/scanit/internal/collector/adapter"
	"scanit.local/scanit/internal/collector/agent"
	"scanit.local/scanit/internal/collector/identity"
	"scanit.local/scanit/internal/collector/nmap"
	"scanit.local/scanit/internal/collector/policy"
	"scanit.local/scanit/internal/collector/spool"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// stub is an adapter whose behaviour a test supplies.
type stub struct {
	kinds []scanitv1.JobKind
	run   func(ctx context.Context, req *adapter.JobRequest, sink adapter.Sink) error
	mu    sync.Mutex
	seen  []*adapter.JobRequest
}

func (*stub) Name() string                   { return "stub" }
func (s *stub) JobKinds() []scanitv1.JobKind { return s.kinds }
func (*stub) FileTypes() []string            { return nil }
func (*stub) Import(context.Context, *adapter.FileInput, adapter.Sink) error {
	return adapter.ErrNotSupported
}

func (s *stub) Run(ctx context.Context, req *adapter.JobRequest, sink adapter.Sink) error {
	s.mu.Lock()
	s.seen = append(s.seen, req)
	s.mu.Unlock()
	return s.run(ctx, req, sink)
}

func (s *stub) calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.seen)
}

func device(ip string) *scanitv1.Observation {
	return &scanitv1.Observation{
		Source: scanitv1.Source_SOURCE_NMAP,
		Kind: &scanitv1.Observation_Device{Device: &scanitv1.DeviceSighting{
			Identifiers: []*scanitv1.Identifier{{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, Value: ip}},
		}},
	}
}

// emitN returns a run function producing n devices.
func emitN(n int) func(context.Context, *adapter.JobRequest, adapter.Sink) error {
	return func(ctx context.Context, _ *adapter.JobRequest, sink adapter.Sink) error {
		for i := 0; i < n; i++ {
			if err := sink.Emit(ctx, device(fmt.Sprintf("10.1.%d.%d", i/250, i%250+1))); err != nil {
				return err
			}
		}
		return nil
	}
}

func nmapJob(id string, targets ...string) *scanitv1.Job {
	return &scanitv1.Job{Id: id, Kind: scanitv1.JobKind_JOB_KIND_NMAP_SCAN, Spec: &scanitv1.Job_NmapScan{NmapScan: &scanitv1.NmapScanSpec{Targets: targets}}}
}

var allKinds = []scanitv1.JobKind{
	scanitv1.JobKind_JOB_KIND_NMAP_SCAN, scanitv1.JobKind_JOB_KIND_SNMP_WALK, scanitv1.JobKind_JOB_KIND_HOST_INVENTORY,
}

var openPolicy = &scanitv1.Policy{AllowedCidrs: []string{"10.0.0.0/8", "192.168.0.0/16"}}

var localPolicy = &policy.Local{AllowedCIDRs: []string{"10.1.0.0/16", "192.168.10.0/24"}, DeniedCIDRs: []string{"10.1.99.0/24"}}

type harness struct {
	t        *testing.T
	f        *fakeServer
	stateDir string
	id       *identity.Identity
	client   scanitv1connect.CollectorServiceClient
	spool    *spool.Spool
	pusher   *agent.Pusher
	logs     *syncBuffer
	log      *slog.Logger
	cancel   context.CancelFunc
	done     chan struct{}
}

func enrol(t *testing.T, f *fakeServer) (*identity.Identity, string) {
	t.Helper()
	stateDir := filepath.Join(t.TempDir(), "state")
	roots, pemBytes, err := identity.LoadRoots(f.caFile())
	if err != nil {
		t.Fatal(err)
	}
	id, err := identity.Enroll(context.Background(), identity.EnrollOptions{
		Server: f.url(), Token: "one-time-token", Name: "collector-test", StateDir: stateDir,
		Modes: []scanitv1.CollectorMode{scanitv1.CollectorMode_COLLECTOR_MODE_SCAN, scanitv1.CollectorMode_COLLECTOR_MODE_NETGEAR},
		Trust: identity.Trust{Roots: roots}, ExtraRootsPEM: pemBytes, Version: "test",
	})
	if err != nil {
		t.Fatalf("enrol: %v", err)
	}
	return id, stateDir
}

func newHarness(t *testing.T, f *fakeServer) *harness {
	t.Helper()
	h := &harness{t: t, f: f, logs: &syncBuffer{}}
	h.log = slog.New(slog.NewTextHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	h.id, h.stateDir = enrol(t, f)
	// Everything after enrolment uses what was stored on disk.
	loaded, err := identity.Load(h.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	h.id = loaded
	client, hc, err := loaded.Client(identity.ClientOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(hc.CloseIdleConnections)
	h.client = client
	h.spool, err = spool.Open(filepath.Join(h.stateDir, "spool"), 8<<20, h.log)
	if err != nil {
		t.Fatal(err)
	}
	h.pusher = agent.NewPusher(client, h.spool, h.log)
	h.pusher.Backoff = 5 * time.Millisecond
	h.pusher.MinInterval = 0
	return h
}

func (h *harness) start(ad adapter.Adapter, local *policy.Local, tweak func(*agent.Options)) {
	h.t.Helper()
	o := agent.Options{
		Client: h.client, Pusher: h.pusher, Adapters: adapter.NewRegistry(ad), LocalPolicy: local,
		Modes:               []scanitv1.CollectorMode{scanitv1.CollectorMode_COLLECTOR_MODE_SCAN, scanitv1.CollectorMode_COLLECTOR_MODE_NETGEAR, scanitv1.CollectorMode_COLLECTOR_MODE_AGENT},
		Version:             "test",
		DefaultPollInterval: 20 * time.Millisecond, MinPollInterval: 20 * time.Millisecond,
		BackoffMin: 20 * time.Millisecond, BackoffMax: 80 * time.Millisecond,
		ShutdownGrace: 5 * time.Second, BatchSize: 100, Log: h.log,
	}
	if tweak != nil {
		tweak(&o)
	}
	col, err := agent.New(o)
	if err != nil {
		h.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	h.done = make(chan struct{})
	go func() {
		defer close(h.done)
		_ = col.Run(ctx)
	}()
	h.t.Cleanup(h.stop)
}

func (h *harness) stop() {
	if h.cancel == nil {
		return
	}
	h.cancel()
	select {
	case <-h.done:
	case <-time.After(10 * time.Second):
		h.t.Error("collector did not stop within 10s")
	}
	h.cancel = nil
}

func (h *harness) waitReports(ids ...string) map[string]*scanitv1.ReportJobRequest {
	h.t.Helper()
	var got map[string]*scanitv1.ReportJobRequest
	waitFor(h.t, "final reports for "+strings.Join(ids, ","), func() bool {
		got = h.f.finalReports()
		for _, id := range ids {
			if _, ok := got[id]; !ok {
				return false
			}
		}
		return true
	})
	return got
}

func TestEnrolmentStoresIdentity(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	_, stateDir := enrol(t, f)

	if runtime.GOOS != "windows" {
		st, err := os.Stat(stateDir)
		if err != nil || st.Mode().Perm() != 0o700 {
			t.Errorf("state dir mode = %v, %v", st.Mode().Perm(), err)
		}
		des, _ := os.ReadDir(stateDir)
		if len(des) != 4 {
			t.Errorf("files = %v", des)
		}
		for _, de := range des {
			info, _ := de.Info()
			if info.Mode().Perm() != 0o600 {
				t.Errorf("%s mode = %o, want 0600", de.Name(), info.Mode().Perm())
			}
		}
	}
	keyPEM, err := os.ReadFile(filepath.Join(stateDir, "collector-key.pem"))
	if err != nil || !strings.Contains(string(keyPEM), "PRIVATE KEY") {
		t.Fatalf("key file: %v", err)
	}
	req := f.enrolls[0]
	if req.GetName() != "collector-test" || req.GetOs() != runtime.GOOS || req.GetArch() != runtime.GOARCH || req.GetVersion() != "test" || len(req.GetModes()) != 2 {
		t.Errorf("enrol request = %v", req)
	}
	if !strings.Contains(string(req.GetCsrPem()), "CERTIFICATE REQUEST") || strings.Contains(string(req.GetCsrPem()), "PRIVATE") {
		t.Errorf("CSR = %s", req.GetCsrPem())
	}
	if f.issued[0].PublicKeyAlgorithm.String() != "ECDSA" {
		t.Errorf("key algorithm = %v", f.issued[0].PublicKeyAlgorithm)
	}
	id, err := identity.Load(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if id.State.CollectorID != "collector-1" || id.State.Zone != "office" || id.State.Site != "Demo Plant" || id.State.Server != f.url() {
		t.Errorf("state = %+v", id.State)
	}

	// The token is single use, and a second enrolment needs --force.
	_, err = identity.Enroll(context.Background(), identity.EnrollOptions{Server: f.url(), Token: "one-time-token", Name: "x", StateDir: stateDir})
	if err == nil || !strings.Contains(err.Error(), "already holds an enrolment") {
		t.Errorf("re-enrol without force: %v", err)
	}

	// Loose permissions on the key are refused.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(filepath.Join(stateDir, "collector-key.pem"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := identity.Load(stateDir); err == nil || !strings.Contains(err.Error(), "accessible by group or others") {
			t.Errorf("world-readable key: %v", err)
		}
	}
	if _, err := identity.Load(t.TempDir()); err == nil || !strings.Contains(err.Error(), "enroll") {
		t.Errorf("empty state dir: %v", err)
	}
}

func TestServerAuthentication(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	other := newFakeServer(t, tls.VersionTLS13)
	roots, _, _ := identity.LoadRoots(f.caFile())
	wrongRoots, _, _ := identity.LoadRoots(other.caFile())

	try := func(trust identity.Trust) error {
		f.set(func() { f.token = "one-time-token" })
		_, err := identity.Enroll(context.Background(), identity.EnrollOptions{
			Server: f.url(), Token: "one-time-token", Name: "c", StateDir: filepath.Join(t.TempDir(), "s"), Trust: trust,
		})
		return err
	}
	tokenUsed := func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.token == ""
	}

	if err := try(identity.Trust{Roots: roots}); err != nil {
		t.Errorf("right CA: %v", err)
	}
	if err := try(identity.Trust{Pin: fingerprint(f.caCert)}); err != nil {
		t.Errorf("CA fingerprint: %v", err)
	}
	if err := try(identity.Trust{Pin: fingerprint(f.leaf)}); err != nil {
		t.Errorf("server certificate fingerprint: %v", err)
	}
	if err := try(identity.Trust{Roots: roots, ServerName: "scanit.test"}); err != nil {
		t.Errorf("server name override: %v", err)
	}

	// Each of these must fail before the token is sent.
	failures := map[string]identity.Trust{
		"wrong CA":             {Roots: wrongRoots},
		"wrong pin":            {Pin: fingerprint(other.caCert)},
		"wrong name":           {Roots: roots, ServerName: "evil.example"},
		"pinned CA wrong name": {Pin: fingerprint(f.caCert), ServerName: "evil.example"},
		"no trust at all":      {},
		"malformed pin":        {Pin: "abcd"},
	}
	for name, trust := range failures {
		if err := try(trust); err == nil {
			t.Errorf("%s: enrolment succeeded", name)
		}
		if tokenUsed() {
			t.Errorf("%s: the token reached the server", name)
		}
	}

	// A release build cannot skip verification at all.
	err := try(identity.Trust{InsecureSkipVerify: true})
	if identity.LabBuild {
		if err != nil {
			t.Errorf("lab build: %v", err)
		}
	} else if err == nil || !strings.Contains(err.Error(), "cannot disable TLS verification") || tokenUsed() {
		t.Errorf("release build accepted InsecureSkipVerify: err=%v tokenUsed=%v", err, tokenUsed())
	}

	// Plain http and odd URLs are refused.
	for _, u := range []string{"http://127.0.0.1:1", "127.0.0.1:8443", "https://user:pw@host", "https://host/?x=1", ""} {
		if _, err := identity.CheckServerURL(u); err == nil {
			t.Errorf("URL %q accepted", u)
		}
	}
}

func TestTLS13Only(t *testing.T) {
	// A server that only speaks TLS 1.2 is refused.
	old := newFakeServer(t, tls.VersionTLS12)
	roots, _, _ := identity.LoadRoots(old.caFile())
	_, err := identity.Enroll(context.Background(), identity.EnrollOptions{
		Server: old.url(), Token: "one-time-token", Name: "c", StateDir: filepath.Join(t.TempDir(), "s"), Trust: identity.Trust{Roots: roots},
	})
	if err == nil {
		t.Fatal("enrolled over TLS 1.2")
	}
	if old.token == "" {
		t.Fatal("the token was sent over TLS 1.2")
	}
}

func TestMTLSRequiredAfterEnrolment(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	h := newHarness(t, f)
	// With the collector certificate: accepted.
	if _, err := h.client.PollJobs(context.Background(), connect.NewRequest(&scanitv1.PollJobsRequest{})); err != nil {
		t.Fatalf("poll with certificate: %v", err)
	}
	// Without: refused by the server.
	roots, _, _ := identity.LoadRoots(f.caFile())
	hc, err := identity.HTTPClient(identity.Trust{Roots: roots}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer hc.CloseIdleConnections()
	anon := scanitv1connect.NewCollectorServiceClient(hc, f.url())
	if _, err := anon.PollJobs(context.Background(), connect.NewRequest(&scanitv1.PollJobsRequest{})); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("poll without certificate: %v", err)
	}
	if f.pollSerials[0] != f.issued[0].SerialNumber.String() {
		t.Errorf("server saw certificate %s, issued %s", f.pollSerials[0], f.issued[0].SerialNumber)
	}
}

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestPollRunPushReport(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	f.policy = openPolicy
	h := newHarness(t, f)
	ad := &stub{kinds: allKinds}
	ad.run = func(ctx context.Context, req *adapter.JobRequest, sink adapter.Sink) error {
		if req.Job.GetId() == "fails" {
			_ = sink.Emit(ctx, device("10.1.7.7"))
			return errors.New("engine exploded\x1b[31m")
		}
		// 250 good devices, plus things hygiene must fix or drop.
		if err := emitN(250)(ctx, req, sink); err != nil {
			return err
		}
		messy := device("10.1.200.1")
		messy.GetDevice().Identifiers = append(messy.GetDevice().Identifiers,
			&scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, Value: "AA-BB-CC-00-11-22"},
			&scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_HOSTNAME, Value: "PLC-1.Plant.Example."},
			&scanitv1.Identifier{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, Value: "ff:ff:ff:ff:ff:ff"})
		messy.GetDevice().Services = []*scanitv1.ServiceSighting{{Port: 22, Banner: strings.Repeat("x", 2000) + "\x00"}}
		_ = sink.Emit(ctx, messy)
		_ = sink.Emit(ctx, device("127.0.0.1"))
		_ = sink.Emit(ctx, device("224.0.0.1"))
		return nil
	}
	f.enqueue(nmapJob("ok", "10.1.2.0/24", "10.1.3.0/24"), nmapJob("fails", "10.1.7.7"))
	h.start(ad, localPolicy, nil)

	reports := h.waitReports("ok", "fails")
	ok := reports["ok"]
	if ok.GetStatus() != scanitv1.JobStatus_JOB_STATUS_SUCCEEDED || ok.GetObservations() != 251 || ok.GetError() != "" ||
		ok.GetStartedAt() == nil || ok.GetFinishedAt().AsTime().Before(ok.GetStartedAt().AsTime()) {
		t.Errorf("report ok = %v", ok)
	}
	failed := reports["fails"]
	if failed.GetStatus() != scanitv1.JobStatus_JOB_STATUS_FAILED || failed.GetError() != "engine exploded[31m" || failed.GetObservations() != 1 {
		t.Errorf("report fails = %v", failed)
	}
	// RUNNING was reported before the outcome.
	f.mu.Lock()
	sawRunning := false
	for _, r := range f.reports {
		if r.GetJobId() == "ok" && r.GetStatus() == scanitv1.JobStatus_JOB_STATUS_RUNNING {
			sawRunning = true
		}
	}
	// Batches: bounded, each with its own UUID, tagged with the job.
	perJob := map[string]int{}
	for id, b := range f.batches {
		if !uuidRe.MatchString(id) {
			t.Errorf("batch id %q is not a random UUID", id)
		}
		if len(b.GetObservations()) > 100 {
			t.Errorf("batch of %d observations, limit 100", len(b.GetObservations()))
		}
		perJob[b.GetJobId()] += len(b.GetObservations())
		if f.pushAttempts[id] != 1 {
			t.Errorf("batch %s pushed %d times", id, f.pushAttempts[id])
		}
	}
	nBatches := len(f.batches)
	f.mu.Unlock()
	if !sawRunning {
		t.Error("no RUNNING report")
	}
	if perJob["ok"] != 251 || perJob["fails"] != 1 || nBatches != 4 {
		t.Errorf("observations per job = %v in %d batches", perJob, nBatches)
	}

	// The adapter was handed validated targets, merged and canonical.
	for _, req := range ad.seen {
		if req.Job.GetId() == "ok" && fmt.Sprint(req.Targets) != "[10.1.2.0/23]" {
			t.Errorf("targets = %v", req.Targets)
		}
	}
	// Hygiene was applied on the way out.
	for _, o := range f.observations() {
		for _, id := range o.GetDevice().GetIdentifiers() {
			if id.GetValue() == "127.0.0.1" || id.GetValue() == "224.0.0.1" || id.GetValue() == "ff:ff:ff:ff:ff:ff" {
				t.Errorf("unusable identifier pushed: %v", id)
			}
		}
		if o.GetDevice().GetIdentifiers()[0].GetValue() == "10.1.200.1" {
			got := fmt.Sprint(o.GetDevice().GetIdentifiers()[1].GetValue(), " ", o.GetDevice().GetIdentifiers()[2].GetValue())
			if got != "aa:bb:cc:00:11:22 plc-1.plant.example" {
				t.Errorf("canonical identifiers = %q", got)
			}
			if len(o.GetDevice().GetServices()[0].GetBanner()) != 512 {
				t.Errorf("banner length = %d", len(o.GetDevice().GetServices()[0].GetBanner()))
			}
		}
		if o.GetObservedAt() == nil || o.GetZone() != "" {
			t.Errorf("observed_at/zone = %v %q", o.GetObservedAt(), o.GetZone())
		}
	}
}

func TestSafetyPolicyRejections(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	f.policy = &scanitv1.Policy{AllowedCidrs: []string{"10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12"}, DeniedCidrs: []string{"10.1.50.0/24"}}
	h := newHarness(t, f)
	ad := &stub{kinds: allKinds, run: emitN(1)}
	f.enqueue(
		nmapJob("outside-local", "172.16.1.1"),
		nmapJob("partly-outside", "10.1.2.0/24", "10.2.0.1"),
		nmapJob("local-denied", "10.1.99.5"),
		nmapJob("server-denied", "10.1.50.0/28"),
		nmapJob("straddles-denied", "10.1.98.0/23"),
		nmapJob("hostname", "plc1.plant.example"),
		nmapJob("injection", "10.1.2.3", "--script=vuln"),
		nmapJob("everything", "0.0.0.0/0"),
		nmapJob("no-targets"),
		&scanitv1.Job{Id: "bad-ports", Kind: scanitv1.JobKind_JOB_KIND_NMAP_SCAN, Spec: &scanitv1.Job_NmapScan{NmapScan: &scanitv1.NmapScanSpec{Targets: []string{"10.1.2.3"}, Ports: "22;reboot"}}},
		&scanitv1.Job{Id: "bad-cred", Kind: scanitv1.JobKind_JOB_KIND_SNMP_WALK, Spec: &scanitv1.Job_SnmpWalk{SnmpWalk: &scanitv1.SnmpWalkSpec{Targets: []string{"10.1.2.3"}, CredentialRef: "../etc/passwd"}}},
		&scanitv1.Job{Id: "unknown-kind", Kind: scanitv1.JobKind(42)},
		nmapJob("allowed", "10.1.2.3"),
	)
	h.start(ad, localPolicy, nil)

	rejected := []string{"outside-local", "partly-outside", "local-denied", "server-denied", "straddles-denied", "hostname",
		"injection", "everything", "no-targets", "bad-ports", "bad-cred", "unknown-kind"}
	reports := h.waitReports(append(rejected, "allowed")...)
	for _, id := range rejected {
		r := reports[id]
		if r.GetStatus() != scanitv1.JobStatus_JOB_STATUS_REJECTED || r.GetError() == "" || r.GetObservations() != 0 {
			t.Errorf("%s: report = %v, want REJECTED with a reason", id, r)
		}
	}
	if reports["allowed"].GetStatus() != scanitv1.JobStatus_JOB_STATUS_SUCCEEDED {
		t.Errorf("allowed: %v", reports["allowed"])
	}
	// Only the allowed job ever reached an engine.
	if ad.calls() != 1 || ad.seen[0].Job.GetId() != "allowed" {
		t.Errorf("adapter ran %d jobs", ad.calls())
	}
	if !strings.Contains(h.logs.String(), "job REJECTED by the safety policy") {
		t.Error("rejection not logged")
	}
}

func TestNoLocalPolicyRunsNoActiveJob(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	// A (compromised) server that allows everything.
	f.policy = &scanitv1.Policy{AllowedCidrs: []string{"0.0.0.0/0", "::/0"}}
	h := newHarness(t, f)
	ad := &stub{kinds: allKinds, run: emitN(1)}
	f.enqueue(
		nmapJob("scan", "10.1.2.3"),
		&scanitv1.Job{Id: "snmp", Kind: scanitv1.JobKind_JOB_KIND_SNMP_WALK, Spec: &scanitv1.Job_SnmpWalk{SnmpWalk: &scanitv1.SnmpWalkSpec{Targets: []string{"10.1.2.3"}, CredentialRef: "core"}}},
		&scanitv1.Job{Id: "inventory", Kind: scanitv1.JobKind_JOB_KIND_HOST_INVENTORY, Spec: &scanitv1.Job_HostInventory{}},
	)
	h.start(ad, nil, nil)
	reports := h.waitReports("scan", "snmp", "inventory")
	for _, id := range []string{"scan", "snmp"} {
		if r := reports[id]; r.GetStatus() != scanitv1.JobStatus_JOB_STATUS_REJECTED || !strings.Contains(r.GetError(), "no local policy file") {
			t.Errorf("%s: %v", id, r)
		}
	}
	// Passive, local work is still allowed.
	if reports["inventory"].GetStatus() != scanitv1.JobStatus_JOB_STATUS_SUCCEEDED {
		t.Errorf("inventory: %v", reports["inventory"])
	}
	if ad.calls() != 1 {
		t.Errorf("adapter ran %d jobs, want only the inventory", ad.calls())
	}
}

func TestPassiveOnly(t *testing.T) {
	for name, tc := range map[string]struct {
		server *scanitv1.Policy
		local  *policy.Local
	}{
		"server says passive_only": {&scanitv1.Policy{PassiveOnly: true, AllowedCidrs: []string{"10.0.0.0/8"}}, localPolicy},
		"local says passive_only":  {openPolicy, &policy.Local{PassiveOnly: true, AllowedCIDRs: []string{"10.1.0.0/16"}}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeServer(t, tls.VersionTLS13)
			f.policy = tc.server
			h := newHarness(t, f)
			ad := &stub{kinds: allKinds, run: emitN(1)}
			f.enqueue(nmapJob("scan", "10.1.2.3"))
			h.start(ad, tc.local, nil)
			r := h.waitReports("scan")["scan"]
			if r.GetStatus() != scanitv1.JobStatus_JOB_STATUS_REJECTED || !strings.Contains(r.GetError(), "passive_only") || ad.calls() != 0 {
				t.Errorf("report = %v, adapter calls = %d", r, ad.calls())
			}
		})
	}
}

func TestPolicyChangeStopsRunningJob(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	f.policy = openPolicy
	h := newHarness(t, f)
	started := make(chan struct{})
	ad := &stub{kinds: allKinds}
	ad.run = func(ctx context.Context, _ *adapter.JobRequest, sink adapter.Sink) error {
		_ = sink.Emit(ctx, device("10.1.2.3"))
		close(started)
		<-ctx.Done() // a long scan
		return ctx.Err()
	}
	f.enqueue(nmapJob("long", "10.1.2.0/24"))
	h.start(ad, localPolicy, nil)
	<-started
	// The zone becomes passive-only while the scan runs.
	f.set(func() { f.policy = &scanitv1.Policy{PassiveOnly: true} })
	r := h.waitReports("long")["long"]
	if r.GetStatus() != scanitv1.JobStatus_JOB_STATUS_FAILED || !strings.Contains(r.GetError(), "policy no longer allows") {
		t.Errorf("report = %v", r)
	}
	if r.GetObservations() != 1 {
		t.Errorf("observations = %d: what was seen before the stop is still delivered", r.GetObservations())
	}
}

// A collector whose clock is off from the server's by more than the window
// margin refuses active jobs under a maintenance window and logs why; a job
// no window applies to still runs.
func TestClockSkewRefusesWindowedJob(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	now := time.Now()
	f.policy = &scanitv1.Policy{
		AllowedCidrs: []string{"10.0.0.0/8"},
		WindowedRanges: []*scanitv1.WindowedRange{{ZoneName: "press", Cidrs: []string{"10.1.2.0/24"},
			ActiveWindows: []*scanitv1.ActiveWindow{{Start: timestamppb.New(now.Add(-time.Hour)), End: timestamppb.New(now.Add(time.Hour))}}}},
	}
	f.clockOffset = -10 * time.Minute
	h := newHarness(t, f)
	ad := &stub{kinds: allKinds, run: emitN(1)}
	f.enqueue(nmapJob("windowed", "10.1.2.3"), nmapJob("free", "10.1.3.3"))
	h.start(ad, localPolicy, nil)
	reports := h.waitReports("windowed", "free")
	if r := reports["windowed"]; r.GetStatus() != scanitv1.JobStatus_JOB_STATUS_REJECTED || !strings.Contains(r.GetError(), "clock") {
		t.Errorf("windowed: %v", r)
	}
	if r := reports["free"]; r.GetStatus() != scanitv1.JobStatus_JOB_STATUS_SUCCEEDED {
		t.Errorf("free: %v", r)
	}
	if !strings.Contains(h.logs.String(), "clock differs from the server") {
		t.Error("skew not logged")
	}
}

func TestRetrySameBatchThenSucceed(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	f.policy = openPolicy
	f.pushFailures = 2
	h := newHarness(t, f)
	f.enqueue(nmapJob("j", "10.1.2.3"))
	h.start(&stub{kinds: allKinds, run: emitN(5)}, localPolicy, nil)
	r := h.waitReports("j")["j"]
	if r.GetStatus() != scanitv1.JobStatus_JOB_STATUS_SUCCEEDED {
		t.Fatalf("report = %v", r)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.batches) != 1 || len(f.pushAttempts) != 1 {
		t.Fatalf("batches = %d, distinct batch ids tried = %d: a retry must reuse the batch id", len(f.batches), len(f.pushAttempts))
	}
	for id, n := range f.pushAttempts {
		if n != 3 {
			t.Errorf("batch %s attempts = %d, want 3", id, n)
		}
	}
	if h.spool.Len() != 0 {
		t.Errorf("spool = %d", h.spool.Len())
	}
}

func TestSpoolWhenUnreachableThenReplayInOrder(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	f.policy = openPolicy
	f.pushErr = connect.NewError(connect.CodeUnavailable, errors.New("database down"))
	h := newHarness(t, f)
	f.enqueue(nmapJob("j", "10.1.2.0/24"))
	h.start(&stub{kinds: allKinds, run: emitN(250)}, localPolicy, nil)

	// The job still succeeds: its observations are safe on disk.
	r := h.waitReports("j")["j"]
	if r.GetStatus() != scanitv1.JobStatus_JOB_STATUS_SUCCEEDED || r.GetObservations() != 250 {
		t.Fatalf("report = %v", r)
	}
	if h.spool.Len() != 3 {
		t.Fatalf("spooled batches = %d, want 3", h.spool.Len())
	}
	f.mu.Lock()
	if len(f.batches) != 0 {
		t.Fatal("server stored a batch while failing")
	}
	first := map[string]int{}
	for id, n := range f.pushAttempts {
		first[id] = n
	}
	f.mu.Unlock()

	// A restart in between loses nothing.
	h.stop()
	reopened, err := spool.Open(filepath.Join(h.stateDir, "spool"), 8<<20, h.log)
	if err != nil || reopened.Len() != 3 {
		t.Fatalf("spool after restart: %v, %v", reopened.Len(), err)
	}
	h.spool = reopened
	h.pusher = agent.NewPusher(h.client, reopened, h.log)
	h.pusher.MinInterval = 0

	// The server comes back.
	f.set(func() { f.pushErr = nil })
	h.start(&stub{kinds: allKinds, run: emitN(0)}, localPolicy, nil)
	waitFor(t, "spool replay", func() bool { return reopened.Len() == 0 })

	obs := f.observations()
	if len(obs) != 250 {
		t.Fatalf("observations after replay = %d", len(obs))
	}
	for i, o := range obs {
		want := fmt.Sprintf("10.1.%d.%d", i/250, i%250+1)
		if got := o.GetDevice().GetIdentifiers()[0].GetValue(); got != want {
			t.Fatalf("observation %d = %s, want %s: replay is out of order", i, got, want)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	// The batch that was tried during the outage keeps its id through the
	// spool; the ones queued behind it were written with theirs and are
	// pushed exactly once.
	for id := range first {
		if _, ok := f.batches[id]; !ok {
			t.Errorf("batch %s was tried during the outage but replayed under another id", id)
		}
	}
	if len(first) == 0 || len(f.batches) != 3 {
		t.Errorf("batches tried during the outage = %d, stored after replay = %d", len(first), len(f.batches))
	}
	for id := range f.batches {
		if _, tried := first[id]; !tried && f.pushAttempts[id] != 1 {
			t.Errorf("batch %s pushed %d times during replay", id, f.pushAttempts[id])
		}
		if f.batches[id].GetJobId() != "j" {
			t.Errorf("job id lost in the spool")
		}
	}
	if !strings.Contains(h.logs.String(), "batch spooled") || !strings.Contains(h.logs.String(), "spool replayed") {
		t.Error("spooling and replay are not logged")
	}
}

func TestServerRefusesBatchForGood(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	f.policy = openPolicy
	f.pushErr = connect.NewError(connect.CodeInvalidArgument, errors.New("zone mismatch"))
	h := newHarness(t, f)
	f.enqueue(nmapJob("j", "10.1.2.3"))
	h.start(&stub{kinds: allKinds, run: emitN(3)}, localPolicy, nil)
	r := h.waitReports("j")["j"]
	// Not retried, not spooled: the same bytes would be refused again.
	if r.GetStatus() != scanitv1.JobStatus_JOB_STATUS_FAILED || !strings.Contains(r.GetError(), "zone mismatch") {
		t.Errorf("report = %v", r)
	}
	if h.spool.Len() != 0 {
		t.Errorf("spool = %d", h.spool.Len())
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, n := range f.pushAttempts {
		if n != 1 {
			t.Errorf("batch %s attempts = %d", id, n)
		}
	}
}

func TestPollBackoffAndRecovery(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	f.policy = openPolicy
	f.pollErr = connect.NewError(connect.CodeUnavailable, errors.New("starting up"))
	h := newHarness(t, f)
	h.start(&stub{kinds: allKinds, run: emitN(1)}, localPolicy, nil)
	waitFor(t, "several failed polls", func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.polls >= 4
	})
	if !strings.Contains(h.logs.String(), "poll failed") || !strings.Contains(h.logs.String(), "consecutive_failures=3") {
		t.Errorf("backoff not logged:\n%s", h.logs.String())
	}
	f.enqueue(nmapJob("after", "10.1.2.3"))
	f.set(func() { f.pollErr = nil })
	if r := h.waitReports("after")["after"]; r.GetStatus() != scanitv1.JobStatus_JOB_STATUS_SUCCEEDED {
		t.Errorf("report = %v", r)
	}
}

func TestBackoffGrowsExponentially(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	f.pollErr = connect.NewError(connect.CodeUnavailable, errors.New("down"))
	h := newHarness(t, f)
	start := time.Now()
	h.start(&stub{kinds: allKinds, run: emitN(0)}, localPolicy, func(o *agent.Options) {
		o.BackoffMin, o.BackoffMax = 40*time.Millisecond, 10*time.Second
	})
	// Delays of about 40, 80, 160, 320 ms (each +/-20%): the fifth poll
	// cannot come before 480 ms; with a constant delay it would at 200 ms.
	waitFor(t, "five polls", func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.polls >= 5
	})
	if elapsed := time.Since(start); elapsed < 450*time.Millisecond {
		t.Errorf("five polls in %s: no exponential backoff", elapsed)
	}
}

func TestBoundedConcurrency(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	f.policy = openPolicy
	h := newHarness(t, f)
	var mu sync.Mutex
	running, peak := 0, 0
	ad := &stub{kinds: allKinds}
	ad.run = func(ctx context.Context, _ *adapter.JobRequest, sink adapter.Sink) error {
		mu.Lock()
		running++
		peak = max(peak, running)
		mu.Unlock()
		time.Sleep(60 * time.Millisecond)
		mu.Lock()
		running--
		mu.Unlock()
		return sink.Emit(ctx, device("10.1.2.3"))
	}
	var ids []string
	for i := 0; i < 8; i++ {
		id := fmt.Sprintf("job-%d", i)
		ids = append(ids, id)
		f.enqueue(nmapJob(id, "10.1.2.3"))
	}
	// A ninth and tenth job overflow the queue (2 running + 6 queued).
	f.enqueue(nmapJob("overflow-1", "10.1.2.3"), nmapJob("overflow-2", "10.1.2.3"))
	h.start(ad, localPolicy, func(o *agent.Options) { o.MaxConcurrentJobs, o.MaxQueuedJobs = 2, 6 })
	reports := h.waitReports(append(ids, "overflow-1", "overflow-2")...)
	for _, id := range ids {
		if reports[id].GetStatus() != scanitv1.JobStatus_JOB_STATUS_SUCCEEDED {
			t.Errorf("%s: %v", id, reports[id])
		}
	}
	// The server hands a job out once, so an overflowing job is reported,
	// never silently dropped.
	for _, id := range []string{"overflow-1", "overflow-2"} {
		if r := reports[id]; r.GetStatus() != scanitv1.JobStatus_JOB_STATUS_FAILED || !strings.Contains(r.GetError(), "queue is full") {
			t.Errorf("%s: %v", id, r)
		}
	}
	if peak != 2 {
		t.Errorf("peak concurrency = %d, want 2", peak)
	}
}

func TestGracefulShutdown(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	f.policy = openPolicy
	h := newHarness(t, f)
	started := make(chan struct{})
	ad := &stub{kinds: allKinds}
	ad.run = func(ctx context.Context, _ *adapter.JobRequest, sink adapter.Sink) error {
		for i := 0; i < 7; i++ {
			_ = sink.Emit(ctx, device(fmt.Sprintf("10.1.2.%d", i+1)))
		}
		close(started)
		<-ctx.Done()
		return ctx.Err()
	}
	f.enqueue(nmapJob("long", "10.1.2.0/24"))
	h.start(ad, localPolicy, nil)
	<-started
	begin := time.Now()
	h.stop() // SIGINT / SIGTERM cancel the same context
	if d := time.Since(begin); d > 5*time.Second {
		t.Errorf("shutdown took %s", d)
	}
	// The job got an outcome, and what it had collected is in the spool
	// rather than lost.
	r := f.finalReports()["long"]
	if r.GetStatus() != scanitv1.JobStatus_JOB_STATUS_FAILED || !strings.Contains(r.GetError(), "shut down") || r.GetObservations() != 7 {
		t.Errorf("report = %v", r)
	}
	it := h.spool.Peek()
	if it == nil || len(it.Request.GetObservations()) != 7 || it.Request.GetJobId() != "long" {
		t.Errorf("spool after shutdown = %v", it)
	}
	if !strings.Contains(h.logs.String(), "collector stopped") {
		t.Error("no shutdown log line")
	}
}

func TestReportsSurviveOutageAndRestart(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	f.policy = openPolicy
	f.reportErr = connect.NewError(connect.CodeUnavailable, errors.New("down"))
	h := newHarness(t, f)
	journalPath := filepath.Join(h.stateDir, "jobs.json")
	withJournal := func(o *agent.Options) { o.Journal = agent.OpenJournal(journalPath, h.log) }
	ad := &stub{kinds: allKinds, run: emitN(2)}
	f.enqueue(nmapJob("done-offline", "10.1.2.3"))
	h.start(ad, localPolicy, withJournal)
	waitFor(t, "the job to run", func() bool { return ad.calls() == 1 && len(f.observations()) == 2 })
	waitFor(t, "the outcome to be journalled", func() bool {
		raw, _ := os.ReadFile(journalPath)
		return strings.Contains(string(raw), "JOB_STATUS_SUCCEEDED")
	})
	h.stop()
	if len(f.finalReports()) != 0 {
		t.Fatal("report delivered while the server refused reports")
	}

	// Simulate a crash in the middle of another job: the journal says
	// RUNNING and nobody is running it.
	j := agent.OpenJournal(journalPath, h.log)
	j.Set(&scanitv1.ReportJobRequest{JobId: "crashed", Status: scanitv1.JobStatus_JOB_STATUS_RUNNING})

	f.set(func() { f.reportErr = nil })
	h.start(ad, localPolicy, withJournal)
	reports := h.waitReports("done-offline", "crashed")
	if r := reports["done-offline"]; r.GetStatus() != scanitv1.JobStatus_JOB_STATUS_SUCCEEDED || r.GetObservations() != 2 {
		t.Errorf("done-offline: %v", r)
	}
	if r := reports["crashed"]; r.GetStatus() != scanitv1.JobStatus_JOB_STATUS_FAILED || !strings.Contains(r.GetError(), "restarted while the job was running") {
		t.Errorf("crashed: %v", r)
	}
	if ad.calls() != 1 {
		t.Errorf("a job was run again after the restart (%d runs)", ad.calls())
	}
	waitFor(t, "the journal to empty", func() bool { return len(agent.OpenJournal(journalPath, nil).Entries()) == 0 })
}

func TestPanickingAdapterIsContained(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	f.policy = openPolicy
	h := newHarness(t, f)
	ad := &stub{kinds: allKinds}
	ad.run = func(_ context.Context, req *adapter.JobRequest, _ adapter.Sink) error {
		if req.Job.GetId() == "boom" {
			var m map[string]int
			m["x"] = 1 //nolint:staticcheck // deliberate nil-map write
		}
		return nil
	}
	f.enqueue(nmapJob("boom", "10.1.2.3"), nmapJob("fine", "10.1.2.4"))
	h.start(ad, localPolicy, nil)
	reports := h.waitReports("boom", "fine")
	if r := reports["boom"]; r.GetStatus() != scanitv1.JobStatus_JOB_STATUS_FAILED || !strings.Contains(r.GetError(), "panicked") {
		t.Errorf("boom: %v", r)
	}
	if reports["fine"].GetStatus() != scanitv1.JobStatus_JOB_STATUS_SUCCEEDED {
		t.Errorf("fine: %v", reports["fine"])
	}
}

func TestCertificateRenewal(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	f.policy = openPolicy
	// A 30-day certificate issued 21 days ago: past two thirds of its life.
	f.certBackdat = 21 * 24 * time.Hour
	h := newHarness(t, f)
	if !h.id.RenewDue(time.Now()) {
		t.Fatal("renewal should be due")
	}
	f.set(func() { f.certBackdat = 0 })

	id := h.id
	renewals := 0
	renew := func(ctx context.Context, _ *scanitv1.PollJobsResponse) (scanitv1connect.CollectorServiceClient, error) {
		if !id.RenewDue(time.Now()) {
			return nil, nil
		}
		newID, err := id.Renew(ctx, h.stateDir, "test", identity.ClientOptions{})
		if err != nil {
			return nil, err
		}
		id = newID
		renewals++
		c, _, err := newID.Client(identity.ClientOptions{})
		return c, err
	}
	h.start(&stub{kinds: allKinds, run: emitN(1)}, localPolicy, func(o *agent.Options) { o.Renew = renew })
	waitFor(t, "polls with the renewed certificate", func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return len(f.issued) == 2 && len(f.pollSerials) > 0 && f.pollSerials[len(f.pollSerials)-1] == f.issued[1].SerialNumber.String()
	})
	// Pushes use the new certificate too, and renewal happens once.
	f.enqueue(nmapJob("after-renewal", "10.1.2.3"))
	if r := h.waitReports("after-renewal")["after-renewal"]; r.GetStatus() != scanitv1.JobStatus_JOB_STATUS_SUCCEEDED {
		t.Errorf("report = %v", r)
	}
	h.stop()
	if renewals != 1 || len(f.issued) != 2 {
		t.Errorf("renewals = %d, certificates issued = %d", renewals, len(f.issued))
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.renewCalls != 1 || len(f.enrolls) != 1 {
		t.Errorf("renew calls = %d, enrol calls = %d: RenewCertificate must be used when the server has it", f.renewCalls, len(f.enrolls))
	}
	// A new key was generated, and the state directory now holds the pair.
	oldKey, _ := f.issued[0].PublicKey.(*ecdsa.PublicKey)
	if oldKey == nil || oldKey.Equal(f.issued[1].PublicKey) {
		t.Error("the renewed certificate reuses the old key")
	}
	reloaded, err := identity.Load(h.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	exp, _ := reloaded.CertificateExpiry()
	if !exp.Equal(f.issued[1].NotAfter) || reloaded.RenewDue(time.Now()) {
		t.Errorf("state directory does not hold the renewed certificate (expiry %s)", exp)
	}
	des, _ := os.ReadDir(h.stateDir)
	for _, de := range des {
		if strings.HasSuffix(de.Name(), ".next") || strings.HasSuffix(de.Name(), ".tmp") {
			t.Errorf("leftover file %s", de.Name())
		}
	}
}

func TestRenewalInterruptedBetweenRenames(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	h := newHarness(t, f)
	keyPath, certPath := filepath.Join(h.stateDir, "collector-key.pem"), filepath.Join(h.stateDir, "collector-cert.pem")
	oldCert, _ := os.ReadFile(certPath)
	if _, err := h.id.Renew(context.Background(), h.stateDir, "test", identity.ClientOptions{}); err != nil {
		t.Fatal(err)
	}
	// Recreate the moment after the key was swapped and before the
	// certificate was: new key, old certificate, new certificate staged.
	newCert, _ := os.ReadFile(certPath)
	if err := os.WriteFile(certPath+".next", newCert, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, oldCert, 0o600); err != nil {
		t.Fatal(err)
	}
	id, err := identity.Load(h.stateDir)
	if err != nil {
		t.Fatalf("load after an interrupted renewal: %v", err)
	}
	exp, _ := id.CertificateExpiry()
	if !exp.Equal(f.issued[1].NotAfter) {
		t.Error("the staged certificate was not adopted")
	}
	if _, err := os.Stat(certPath + ".next"); err == nil {
		t.Error("staged certificate left behind")
	}
	_ = keyPath
}

func TestStreamDeterministicBatchIDs(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	h := newHarness(t, f)
	push := func(key string) {
		st := agent.NewStream(agent.NewPusher(h.client, nil, h.log), agent.StreamOptions{BatchSize: 10, DeterministicKey: key, Zone: "office"})
		if err := emitN(25)(context.Background(), nil, st); err != nil {
			t.Fatal(err)
		}
		if err := st.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	push("bundle-digest-1")
	push("bundle-digest-1") // the same bundle again: a no-op on the server
	f.mu.Lock()
	if len(f.batches) != 3 {
		t.Errorf("batches = %d, want 3", len(f.batches))
	}
	for id, n := range f.pushAttempts {
		if n != 2 {
			t.Errorf("batch %s pushed %d times, want 2 (same id both times)", id, n)
		}
	}
	f.mu.Unlock()
	push("bundle-digest-2")
	if n := len(f.observations()); n != 50 {
		t.Errorf("observations = %d, want 50", n)
	}
	if z := f.observations()[0].GetZone(); z != "office" {
		t.Errorf("zone = %q", z)
	}
	// Without a spool an unreachable server is an error, not a silent loss.
	f.set(func() { f.pushErr = connect.NewError(connect.CodeUnavailable, errors.New("down")) })
	p := agent.NewPusher(h.client, nil, h.log)
	p.Backoff = time.Millisecond
	st := agent.NewStream(p, agent.StreamOptions{})
	_ = st.Emit(context.Background(), device("10.9.9.9"))
	if err := st.Close(context.Background()); err == nil {
		t.Error("push to a failing server without a spool returned no error")
	}
}

func TestBatchLimits(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	h := newHarness(t, f)
	// Asking for more than the server accepts is clamped to 5000.
	st := agent.NewStream(agent.NewPusher(h.client, nil, h.log), agent.StreamOptions{BatchSize: 1_000_000})
	if err := emitN(5001)(context.Background(), nil, st); err != nil {
		t.Fatal(err)
	}
	_ = st.Close(context.Background())
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.batches) != 2 {
		t.Fatalf("batches = %d", len(f.batches))
	}
	for _, b := range f.batches {
		if len(b.GetObservations()) > agent.MaxBatchSize {
			t.Errorf("batch of %d", len(b.GetObservations()))
		}
	}
}

func TestPushPacing(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	h := newHarness(t, f)
	p := agent.NewPusher(h.client, nil, h.log)
	p.MinInterval = 50 * time.Millisecond
	st := agent.NewStream(p, agent.StreamOptions{BatchSize: 1})
	start := time.Now()
	if err := emitN(5)(context.Background(), nil, st); err != nil {
		t.Fatal(err)
	}
	_ = st.Close(context.Background())
	// Five pushes: four gaps of at least 50 ms.
	if d := time.Since(start); d < 200*time.Millisecond {
		t.Errorf("5 pushes in %s: pacing is not applied", d)
	}
}

// TestEndToEndWithNmapAdapter drives the real nmap adapter (with a stand-in
// binary printing a recorded scan) through the whole loop.
func TestEndToEndWithNmapAdapter(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	fixture, err := filepath.Abs(filepath.Join("..", "nmap", "testdata", "lan_os_detection.xml"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	bin := filepath.Join(dir, "nmap")
	script := "#!/bin/sh\nPATH='" + os.Getenv("PATH") + "'\nexport PATH\necho \"$@\" >> " + argsFile + "\ncat " + fixture + "\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	f := newFakeServer(t, tls.VersionTLS13)
	f.policy = &scanitv1.Policy{AllowedCidrs: []string{"192.168.0.0/16"}, MaxPacketsPerSecond: 40, AllowServiceDetection: true}
	h := newHarness(t, f)
	f.enqueue(
		&scanitv1.Job{Id: "scan", Kind: scanitv1.JobKind_JOB_KIND_NMAP_SCAN, Spec: &scanitv1.Job_NmapScan{NmapScan: &scanitv1.NmapScanSpec{
			Targets: []string{"192.168.10.0/29"}, Ports: "22,80,443", ServiceDetection: true, Timing: 5,
		}}},
		nmapJob("other-subnet", "192.168.11.0/29"),
	)
	local := *localPolicy
	local.AllowServiceDetection = true
	h.start(nmap.New(nmap.Config{Binary: bin}), &local, nil)
	reports := h.waitReports("scan", "other-subnet")
	if r := reports["scan"]; r.GetStatus() != scanitv1.JobStatus_JOB_STATUS_SUCCEEDED || r.GetObservations() != 4 {
		t.Fatalf("scan: %v", r)
	}
	if r := reports["other-subnet"]; r.GetStatus() != scanitv1.JobStatus_JOB_STATUS_REJECTED {
		t.Fatalf("other-subnet: %v", r)
	}
	raw, _ := os.ReadFile(argsFile)
	if got, want := strings.TrimSpace(string(raw)), "-oX - -T3 --max-rate 40 --max-parallelism 10 --max-hostgroup 10 --scan-delay 25ms -p 22,80,443 -sV 192.168.10.0/29"; got != want {
		t.Errorf("nmap argv = %q, want %q (one run only: the rejected job never starts nmap)", got, want)
	}
	obs := f.observations()
	if len(obs) != 4 {
		t.Fatalf("observations = %d", len(obs))
	}
	first := obs[0].GetDevice()
	if first.GetIdentifiers()[1].GetValue() != "00:1b:21:3c:4d:5e" || first.GetIdentifiers()[2].GetValue() != "srv-files01.plant.example" || len(first.GetServices()) != 3 {
		t.Errorf("first device = %v", first)
	}
}

func TestPollListsHeldJobs(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	f.policy = openPolicy
	h := newHarness(t, f)
	release := make(chan struct{})
	started := make(chan struct{}, 2)
	ad := &stub{kinds: allKinds}
	ad.run = func(ctx context.Context, _ *adapter.JobRequest, _ adapter.Sink) error {
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
		return nil
	}
	f.enqueue(nmapJob("b-job", "10.1.2.3"), nmapJob("a-job", "10.1.2.4"))
	h.start(ad, localPolicy, nil)
	<-started
	<-started
	waitFor(t, "a poll naming both held jobs", func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return len(f.pollHeld) > 0 && strings.Join(f.pollHeld[len(f.pollHeld)-1], ",") == "a-job,b-job"
	})
	f.mu.Lock()
	first := f.pollHeld[0]
	f.mu.Unlock()
	if len(first) != 0 {
		t.Errorf("first poll listed %v", first)
	}
	close(release)
	h.waitReports("a-job", "b-job")
	waitFor(t, "a poll with nothing held", func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		return len(f.pollHeld[len(f.pollHeld)-1]) == 0
	})
}

// F-03: concurrency has a hard maximum too.
func TestConcurrencyHardMaximum(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	h := newHarness(t, f)
	for asked, want := range map[int]int{0: 2, 1: 1, 16: 16, 17: 16, 1_000_000: 16, -5: 2} {
		col, err := agent.New(agent.Options{Client: h.client, Pusher: h.pusher, Adapters: adapter.NewRegistry(), MaxConcurrentJobs: asked})
		if err != nil {
			t.Fatal(err)
		}
		if got := col.Concurrency(); got != want {
			t.Errorf("max jobs %d: concurrency = %d, want %d", asked, got, want)
		}
	}
}

// A server without RenewCertificate: the collector reports the problem and
// keeps its current key and certificate; it never falls back to Enroll.
func TestRenewalWithoutRPCDoesNotFallBackToEnroll(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	f.policy = openPolicy
	f.noRenewRPC = true
	f.certBackdat = 21 * 24 * time.Hour
	h := newHarness(t, f)
	before, _ := h.id.CertificateExpiry()
	_, err := h.id.Renew(context.Background(), h.stateDir, "test", identity.ClientOptions{})
	if err == nil || !strings.Contains(err.Error(), "enrol this collector again") {
		t.Fatalf("Renew error = %v", err)
	}
	f.mu.Lock()
	attempts := f.enrollAttempts
	f.mu.Unlock()
	if attempts != 1 { // the enrolment of the harness only
		t.Errorf("Enroll called %d times: renewal must not fall back to Enroll", attempts)
	}
	reloaded, err := identity.Load(h.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if after, _ := reloaded.CertificateExpiry(); !after.Equal(before) {
		t.Error("the certificate changed although renewal failed")
	}
}

// F-28: a job whose mode the collector was not enrolled with is rejected,
// with the missing mode named, even when the policy would allow it.
func TestJobOfAnUnenrolledModeIsRejected(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	f.policy = openPolicy
	h := newHarness(t, f)
	ad := &stub{kinds: allKinds, run: emitN(1)}
	f.enqueue(
		nmapJob("scan", "10.1.2.3"),
		&scanitv1.Job{Id: "snmp", Kind: scanitv1.JobKind_JOB_KIND_SNMP_WALK, Spec: &scanitv1.Job_SnmpWalk{SnmpWalk: &scanitv1.SnmpWalkSpec{Targets: []string{"10.1.2.3"}, CredentialRef: "core"}}},
		&scanitv1.Job{Id: "inventory", Kind: scanitv1.JobKind_JOB_KIND_HOST_INVENTORY, Spec: &scanitv1.Job_HostInventory{}},
	)
	h.start(ad, localPolicy, func(o *agent.Options) {
		o.Modes = []scanitv1.CollectorMode{scanitv1.CollectorMode_COLLECTOR_MODE_SCAN}
	})
	reports := h.waitReports("scan", "snmp", "inventory")
	if reports["scan"].GetStatus() != scanitv1.JobStatus_JOB_STATUS_SUCCEEDED {
		t.Errorf("scan: %v", reports["scan"])
	}
	for id, mode := range map[string]string{"snmp": `"netgear" mode`, "inventory": `"agent" mode`} {
		if r := reports[id]; r.GetStatus() != scanitv1.JobStatus_JOB_STATUS_REJECTED || !strings.Contains(r.GetError(), mode) {
			t.Errorf("%s: %v", id, r)
		}
	}
	if ad.calls() != 1 {
		t.Errorf("adapter ran %d jobs, want 1", ad.calls())
	}
}

// When the server is unreachable and the spool cannot be written (disk
// full, read-only), Push fails promptly with the reason; nothing hangs and
// nothing is dropped silently.
func TestPushWithBrokenSpoolFailsLoudly(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	f := newFakeServer(t, tls.VersionTLS13)
	f.pushErr = connect.NewError(connect.CodeUnavailable, errors.New("down"))
	h := newHarness(t, f)
	dir := filepath.Join(t.TempDir(), "spool")
	sp, err := spool.Open(dir, 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil { // as good as a full disk for Put
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }()
	p := agent.NewPusher(h.client, sp, nil)
	p.Backoff, p.MinInterval = time.Millisecond, 0
	start := time.Now()
	err = p.Push(context.Background(), &scanitv1.PushObservationsRequest{Observations: []*scanitv1.Observation{{Source: scanitv1.Source_SOURCE_NMAP}}})
	if err == nil || !strings.Contains(err.Error(), "spool") || time.Since(start) > 10*time.Second {
		t.Errorf("push with a broken spool: %v after %s", err, time.Since(start))
	}
}

func windowPolicy(start, end time.Time) *scanitv1.Policy {
	return &scanitv1.Policy{
		AllowedCidrs: openPolicy.GetAllowedCidrs(), ActiveRequiresWindow: true,
		ActiveWindows: []*scanitv1.ActiveWindow{{Start: timestamppb.New(start), End: timestamppb.New(end), Label: "test"}},
	}
}

func TestJobOutsideWindowIsRejected(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	now := time.Now()
	f.policy = windowPolicy(now.Add(time.Hour), now.Add(2*time.Hour))
	h := newHarness(t, f)
	ad := &stub{kinds: allKinds, run: emitN(1)}
	f.enqueue(nmapJob("early", "10.1.2.3"))
	f.enqueue(&scanitv1.Job{Id: "inv", Kind: scanitv1.JobKind_JOB_KIND_HOST_INVENTORY})
	h.start(ad, localPolicy, nil)
	got := h.waitReports("early", "inv")
	if r := got["early"]; r.GetStatus() != scanitv1.JobStatus_JOB_STATUS_REJECTED || !strings.Contains(r.GetError(), "maintenance window") {
		t.Errorf("active job outside the window: %v", r)
	}
	if r := got["inv"]; r.GetStatus() != scanitv1.JobStatus_JOB_STATUS_SUCCEEDED {
		t.Errorf("a passive job is never affected by windows: %v", r)
	}
}

func TestJobStoppedAtWindowEnd(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	now := time.Now()
	// The job may run until end - margin, about 1.5 seconds from now.
	f.policy = windowPolicy(now.Add(-time.Hour), now.Add(policy.WindowMargin()+1500*time.Millisecond))
	h := newHarness(t, f)
	started := make(chan struct{})
	ad := &stub{kinds: allKinds}
	ad.run = func(ctx context.Context, _ *adapter.JobRequest, sink adapter.Sink) error {
		_ = sink.Emit(ctx, device("10.1.2.3"))
		close(started)
		<-ctx.Done()
		return ctx.Err()
	}
	f.enqueue(nmapJob("long", "10.1.2.0/24"))
	h.start(ad, localPolicy, nil)
	<-started
	r := h.waitReports("long")["long"]
	if r.GetStatus() != scanitv1.JobStatus_JOB_STATUS_FAILED || !strings.Contains(r.GetError(), "maintenance window") {
		t.Errorf("report = %v", r)
	}
	if r.GetObservations() != 1 {
		t.Errorf("observations = %d: what was seen before the window closed is delivered", r.GetObservations())
	}
	if el := r.GetFinishedAt().AsTime().Sub(now); el < time.Second || el > 5*time.Second {
		t.Errorf("stopped after %s, want about 1.5s", el)
	}
}

// A CA rotation seen from the collector: the poll carries a bundle with a
// new CA and asks for a renewal; the collector adopts the bundle, reports
// trusting the new CA, and renews although its certificate is young.
func TestCARotationIsFollowed(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	f.policy = openPolicy
	h := newHarness(t, f)
	next := newFakeServer(t, tls.VersionTLS13) // only its CA is used
	nextFP := identity.Fingerprint(next.caCert)
	f.set(func() { f.caBundle, f.askRenew = append(append([]byte{}, next.caPEM...), f.caPEM...), true })
	if h.id.RenewDue(time.Now()) {
		t.Fatal("the certificate is young")
	}

	id := h.id
	var nextTry time.Time
	renew := func(ctx context.Context, poll *scanitv1.PollJobsResponse) (scanitv1connect.CollectorServiceClient, error) {
		now := time.Now()
		may := !now.Before(nextTry)
		if may && id.RenewWanted(now, poll) {
			nextTry = now.Add(time.Minute)
		}
		newID, _, err := id.FollowServer(ctx, h.stateDir, poll, identity.ClientOptions{}, now, may)
		if newID == id {
			return nil, err
		}
		id = newID
		c, _, cerr := newID.Client(identity.ClientOptions{})
		if cerr != nil {
			return nil, cerr
		}
		return c, err
	}
	h.start(&stub{kinds: allKinds, run: emitN(1)}, localPolicy, func(o *agent.Options) {
		o.Renew = renew
		o.TrustedCAs = func() []string { return id.TrustedCAs() }
	})
	waitFor(t, "a poll reporting the new CA with the renewed certificate", func() bool {
		f.mu.Lock()
		defer f.mu.Unlock()
		n := len(f.pollTrusted)
		return f.renewCalls == 1 && n > 0 && slices.Contains(f.pollTrusted[n-1], nextFP) &&
			f.pollSerials[n-1] == f.issued[len(f.issued)-1].SerialNumber.String()
	})
	h.stop()
	reloaded, err := identity.Load(h.stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := reloaded.TrustedCAs(); !slices.Contains(got, nextFP) || !slices.Contains(got, identity.Fingerprint(f.caCert)) {
		t.Fatalf("stored trust: %v", got)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.renewCalls != 1 {
		t.Fatalf("renewals: %d", f.renewCalls)
	}
}
