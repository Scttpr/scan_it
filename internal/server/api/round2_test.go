package api

import (
	"context"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	"google.golang.org/protobuf/types/known/timestamppb"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

func idf(kind scanitv1.IdentifierKind, v string) *scanitv1.Identifier {
	return &scanitv1.Identifier{Kind: kind, Value: v}
}

const (
	idIP   = scanitv1.IdentifierKind_IDENTIFIER_KIND_IP
	idMAC  = scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC
	idHost = scanitv1.IdentifierKind_IDENTIFIER_KIND_HOSTNAME
)

func TestRenewCertificate(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	site := h.site(admin)
	col := h.enrol(admin, site.id, site.office, "office-1")

	if _, err := h.rpcClient(nil).RenewCertificate(ctx, connect.NewRequest(&scanitv1.RenewCertificateRequest{})); code(err) != connect.CodeUnauthenticated {
		t.Fatalf("renewal without a certificate: %v", err)
	}
	if _, err := col.rpc.RenewCertificate(ctx, connect.NewRequest(&scanitv1.RenewCertificateRequest{CsrPem: []byte("junk")})); code(err) != connect.CodeInvalidArgument {
		t.Fatalf("renewal with a bad CSR: %v", err)
	}
	key2, csr2 := newCSR(t)
	r, err := col.rpc.RenewCertificate(ctx, connect.NewRequest(&scanitv1.RenewCertificateRequest{CsrPem: csr2}))
	if err != nil || string(r.Msg.GetCaPem()) != string(h.ca.CertPEM()) {
		t.Fatalf("renew: %v", err)
	}
	pair2 := keyPair(t, r.Msg.GetCertificatePem(), key2)
	second := h.rpcClient(&pair2)
	if _, err := second.PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{})); err != nil {
		t.Fatalf("new certificate: %v", err)
	}
	if _, err := col.rpc.PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{})); err != nil {
		t.Fatalf("the certificate used for the renewal stays valid until it expires: %v", err)
	}
	if h.count("audit_log where action = 'collector.renew' and target = $1", col.id) != 1 {
		t.Fatal("renewal not audited")
	}
	// A second renewal (with the new certificate) retires the first one.
	key3, csr3 := newCSR(t)
	r, err = second.RenewCertificate(ctx, connect.NewRequest(&scanitv1.RenewCertificateRequest{CsrPem: csr3}))
	if err != nil {
		t.Fatal(err)
	}
	pair3 := keyPair(t, r.Msg.GetCertificatePem(), key3)
	if _, err := h.rpcClient(&pair3).PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{})); err != nil {
		t.Fatal(err)
	}
	if _, err := col.rpc.PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{})); code(err) != connect.CodeUnauthenticated {
		t.Fatalf("the oldest certificate should stop working: %v", err)
	}
	// The round-two path (Enroll over mTLS without a token) is gone.
	_, csr4 := newCSR(t)
	if _, err := h.rpcClient(&pair3).Enroll(ctx, connect.NewRequest(&scanitv1.EnrollRequest{CsrPem: csr4})); code(err) != connect.CodePermissionDenied {
		t.Fatalf("Enroll over mTLS without a token must not renew: %v", err)
	}
	// Revoked collectors cannot renew.
	if _, err := admin.Admin.RevokeCollector(ctx, connect.NewRequest(&scanitv1.RevokeCollectorRequest{Id: col.id})); err != nil {
		t.Fatal(err)
	}
	if _, err := h.rpcClient(&pair3).RenewCertificate(ctx, connect.NewRequest(&scanitv1.RenewCertificateRequest{CsrPem: csr4})); code(err) != connect.CodePermissionDenied {
		t.Fatalf("revoked collector renewed: %v", err)
	}
}

func TestEnrolmentTokenModes(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	site := h.site(admin)
	token := func(modes ...scanitv1.CollectorMode) string {
		r, err := admin.Admin.CreateEnrolmentToken(ctx, connect.NewRequest(&scanitv1.CreateEnrolmentTokenRequest{SiteId: site.id, ZoneId: site.office, Modes: modes}))
		if err != nil {
			t.Fatal(err)
		}
		return r.Msg.GetToken()
	}
	enrol := func(tok string, modes ...scanitv1.CollectorMode) (*collectorClient, error) {
		key, csr := newCSR(t)
		r, err := h.rpcClient(nil).Enroll(ctx, connect.NewRequest(&scanitv1.EnrollRequest{Token: tok, Name: "c", CsrPem: csr, Modes: modes}))
		if err != nil {
			return nil, err
		}
		c := &collectorClient{id: r.Msg.GetCollectorId(), cert: keyPair(t, r.Msg.GetCertificatePem(), key)}
		c.rpc = h.rpcClient(&c.cert)
		return c, nil
	}
	const scan, flow, agent = scanitv1.CollectorMode_COLLECTOR_MODE_SCAN, scanitv1.CollectorMode_COLLECTOR_MODE_FLOW, scanitv1.CollectorMode_COLLECTOR_MODE_AGENT

	// F-44: a token must state its modes; the error lists the valid ones
	if _, err := admin.Admin.CreateEnrolmentToken(ctx, connect.NewRequest(&scanitv1.CreateEnrolmentTokenRequest{SiteId: site.id, ZoneId: site.office})); code(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "netgear, flow, scan, sensor, agent, import") {
		t.Fatalf("a token without modes: %v", err)
	}
	open := token(scan, scanitv1.CollectorMode_COLLECTOR_MODE_NETGEAR)
	if _, err := enrol(open, scan, agent); code(err) != connect.CodePermissionDenied || !strings.Contains(err.Error(), "agent") {
		t.Fatalf("agent mode with a netgear+scan token: %v", err)
	}
	if h.count("enrolment_tokens where used_at is not null") != 0 {
		t.Fatal("a refused mode must not consume the token")
	}
	if _, err := enrol(open, scan, flow); code(err) != connect.CodePermissionDenied {
		t.Fatalf("flow mode with a netgear+scan token: %v", err)
	}
	plain, err := enrol(open, scan, scanitv1.CollectorMode_COLLECTOR_MODE_NETGEAR)
	if err != nil {
		t.Fatal(err)
	}
	// a token restricted to scan refuses flow
	restricted := token(scan)
	if _, err := enrol(restricted, scan, flow); code(err) != connect.CodePermissionDenied {
		t.Fatalf("mode outside the token: %v", err)
	}
	if _, err := enrol(restricted, scan); err != nil {
		t.Fatal(err)
	}
	// only a token made for agents gives agent mode, and with it agent_id identifiers
	agentCol, err := enrol(token(agent), agent)
	if err != nil {
		t.Fatal(err)
	}
	obs := &scanitv1.Observation{Source: scanitv1.Source_SOURCE_AGENT, Kind: &scanitv1.Observation_Device{Device: &scanitv1.DeviceSighting{
		Identifiers: []*scanitv1.Identifier{idf(scanitv1.IdentifierKind_IDENTIFIER_KIND_AGENT_ID, "agent-1")},
	}}}
	push := func(c *collectorClient) *scanitv1.PushObservationsResponse {
		r, err := c.rpc.PushObservations(ctx, connect.NewRequest(&scanitv1.PushObservationsRequest{BatchId: uuid.NewString(), Observations: []*scanitv1.Observation{obs}}))
		if err != nil {
			t.Fatal(err)
		}
		return r.Msg
	}
	if r := push(plain); r.GetRejected() != 1 {
		t.Fatalf("agent_id from a non-agent collector: %v", r)
	}
	if r := push(agentCol); r.GetAccepted() != 1 {
		t.Fatalf("agent_id from an agent collector: %v", r)
	}
	if _, err := admin.Admin.CreateEnrolmentToken(ctx, connect.NewRequest(&scanitv1.CreateEnrolmentTokenRequest{SiteId: site.id, Modes: []scanitv1.CollectorMode{99}})); code(err) != connect.CodeInvalidArgument {
		t.Fatalf("unknown mode in token: %v", err)
	}
}

func TestLostJobs(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	site := h.site(admin)
	col := h.enrol(admin, site.id, site.office, "office-1")
	create := func() string {
		r, err := admin.Admin.CreateJob(ctx, connect.NewRequest(&scanitv1.CreateJobRequest{CollectorId: col.id, Job: nmapJob("10.10.1.0/24")}))
		if err != nil {
			t.Fatal(err)
		}
		return r.Msg.GetJobId()
	}
	poll := func(running ...string) []*scanitv1.Job {
		r, err := col.rpc.PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{RunningJobIds: running}))
		if err != nil {
			t.Fatal(err)
		}
		return r.Msg.GetJobs()
	}
	status := func(id string) string {
		var s string
		if err := h.pool.QueryRow(ctx, "select status || ':' || error from jobs where id = $1", id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	kept, lost := create(), create()
	if got := poll(); len(got) != 2 {
		t.Fatalf("want both jobs handed out, got %d", len(got))
	}
	poll(kept, "not-a-uuid") // first poll without the lost job
	if status(lost) != "running:" {
		t.Fatalf("one missed poll must not fail the job: %s", status(lost))
	}
	poll(kept, lost) // it reappears: the counter starts again
	poll(kept)
	if status(lost) != "running:" {
		t.Fatalf("the two polls must be consecutive: %s", status(lost))
	}
	poll(kept)
	if status(lost) != "failed:lost by collector" || status(kept) != "running:" {
		t.Fatalf("lost=%s kept=%s", status(lost), status(kept))
	}
	if h.count("jobs where id = $1 and finished_at is not null", lost) != 1 {
		t.Fatal("a lost job must be finished")
	}
	// a late report for the lost job is refused; the kept one completes normally
	if _, err := col.rpc.ReportJob(ctx, connect.NewRequest(&scanitv1.ReportJobRequest{JobId: lost, Status: scanitv1.JobStatus_JOB_STATUS_SUCCEEDED})); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("report for a lost job: %v", err)
	}
	if _, err := col.rpc.ReportJob(ctx, connect.NewRequest(&scanitv1.ReportJobRequest{JobId: kept, Status: scanitv1.JobStatus_JOB_STATUS_SUCCEEDED})); err != nil {
		t.Fatal(err)
	}
}

func TestZonePolicyThroughAPI(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	site := h.site(admin)
	col := h.enrol(admin, site.id, site.office, "office-1")
	zone := func(p *scanitv1.ZonePolicy, cidrs ...string) (*scanitv1.Zone, error) {
		r, err := admin.Admin.UpsertZone(ctx, connect.NewRequest(&scanitv1.UpsertZoneRequest{Zone: &scanitv1.Zone{
			Id: site.office, Name: "office", Kind: scanitv1.ZoneKind_ZONE_KIND_IT, PurdueLevel: 4, Cidrs: cidrs, Policy: p,
		}}))
		if err != nil {
			return nil, err
		}
		return r.Msg.GetZone(), nil
	}
	z, err := zone(&scanitv1.ZonePolicy{
		AllowedCidrs: []string{"10.10.1.7/24"}, DeniedCidrs: []string{"10.10.1.128/25"}, MaxPacketsPerSecond: 150, MaxNmapTiming: 4,
		CollectUsernames: true, CollectSnmpContact: true,
	}, "10.10.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	p := z.GetPolicy()
	if len(p.GetAllowedCidrs()) != 1 || p.GetAllowedCidrs()[0] != "10.10.1.0/24" || p.GetDeniedCidrs()[0] != "10.10.1.128/25" ||
		p.GetMaxPacketsPerSecond() != 150 || p.GetMaxNmapTiming() != 4 || !p.GetCollectUsernames() || !p.GetCollectSnmpContact() || p.GetCollectProcessArgs() {
		t.Fatalf("stored policy: %v", p)
	}
	zones, err := h.as("viewer").Query.ListZones(ctx, connect.NewRequest(&scanitv1.ListZonesRequest{SiteId: site.id}))
	if err != nil {
		t.Fatal(err)
	}
	for _, lz := range zones.Msg.GetZones() {
		if lz.GetPolicy() == nil || (lz.GetName() == "office" && lz.GetPolicy().GetMaxNmapTiming() != 4) {
			t.Fatalf("ListZones policy for %s: %v", lz.GetName(), lz.GetPolicy())
		}
	}
	if h.count(`audit_log where action = 'UpsertZone' and detail->'policy'->>'max_nmap_timing' = '4'
		and detail->'policy_before'->'allowed_cidrs' = '["10.10.0.0/20"]' and detail->'policy'->>'collect_usernames' = 'true'`) != 1 {
		t.Fatal("the policy change must be audited with before and after")
	}
	// the collector sees it
	poll, err := col.rpc.PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	cp := poll.Msg.GetPolicy()
	if cp.GetMaxNmapTiming() != 4 || !cp.GetCollectSnmpContact() || !cp.GetCollectUsernames() || cp.GetMaxPacketsPerSecond() != 150 || cp.GetAllowedCidrs()[0] != "10.10.1.0/24" {
		t.Fatalf("policy sent to the collector: %v", cp)
	}
	// an update without a policy keeps the stored one
	if z, err = zone(nil, "10.10.0.0/16"); err != nil || z.GetPolicy().GetMaxNmapTiming() != 4 || len(z.GetPolicy().GetAllowedCidrs()) != 1 {
		t.Fatalf("policy lost by an update without one: %v %v", z, err)
	}
	// ... unless the zone shrinks away from it
	if _, err := zone(nil, "10.10.200.0/24"); code(err) != connect.CodeInvalidArgument {
		t.Fatalf("stored policy outside the new CIDRs: %v", err)
	}
	for name, bad := range map[string]*scanitv1.ZonePolicy{
		"allowed outside the zone": {AllowedCidrs: []string{"10.20.0.0/24"}},
		"allowed wider than zone":  {AllowedCidrs: []string{"10.0.0.0/8"}},
		"denied outside the zone":  {DeniedCidrs: []string{"192.168.0.0/24"}},
		"not a cidr":               {AllowedCidrs: []string{"10.10.1.1-50"}},
		"timing":                   {MaxNmapTiming: 6},
		"rate":                     {MaxPacketsPerSecond: 10_000_000},
	} {
		if _, err := zone(bad, "10.10.0.0/16"); code(err) != connect.CodeInvalidArgument {
			t.Errorf("policy with %s: %v", name, err)
		}
	}
	if h.str("select max_nmap_timing::text from zones where id = $1", site.office) != "4" {
		t.Fatal("a refused update changed the policy")
	}
	// the timing cap applies to jobs
	job := nmapJob("10.10.1.5")
	job.GetNmapScan().Timing = 5
	if _, err := admin.Admin.CreateJob(ctx, connect.NewRequest(&scanitv1.CreateJobRequest{CollectorId: col.id, Job: job})); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("timing above the zone maximum: %v", err)
	}
	job.GetNmapScan().Timing = 4
	if _, err := admin.Admin.CreateJob(ctx, connect.NewRequest(&scanitv1.CreateJobRequest{CollectorId: col.id, Job: job})); err != nil {
		t.Fatal(err)
	}
	// a viewer or operator cannot change the policy
	if _, err := h.as("operator").Admin.UpsertZone(ctx, connect.NewRequest(&scanitv1.UpsertZoneRequest{Zone: &scanitv1.Zone{Id: site.office, Name: "office"}})); code(err) != connect.CodePermissionDenied {
		t.Fatalf("operator changed a zone: %v", err)
	}
}

// r2data pushes a small inventory with a workstation, servers, externals and
// an inbound third-party conversation.
type r2data struct {
	site        testSite
	col         *collectorClient
	ws, fs, web string
	now         time.Time
	conv        map[string]string // app_proto -> conversation id
}

func r2seed(t *testing.T, h *harness, admin *userClient) *r2data {
	t.Helper()
	ctx := context.Background()
	d := &r2data{site: h.site(admin), now: time.Now().UTC().Truncate(time.Minute), conv: map[string]string{}}
	d.col = h.enrol(admin, d.site.id, "", "site-wide", scanitv1.CollectorMode_COLLECTOR_MODE_SCAN, scanitv1.CollectorMode_COLLECTOR_MODE_FLOW,
		scanitv1.CollectorMode_COLLECTOR_MODE_IMPORT)
	device := func(zone, ip, mac, name, kind string, procs ...string) *scanitv1.Observation {
		s := &scanitv1.DeviceSighting{
			Identifiers: []*scanitv1.Identifier{idf(idIP, ip), idf(idMAC, mac), idf(idHost, name)},
			Attributes:  []*scanitv1.Attribute{{Key: "device_kind", Value: kind, Confidence: 90}},
		}
		for _, p := range procs {
			s.Processes = append(s.Processes, &scanitv1.ProcessSighting{Name: p, Path: "/usr/bin/" + p})
		}
		return &scanitv1.Observation{Source: scanitv1.Source_SOURCE_NMAP, Zone: zone, Kind: &scanitv1.Observation_Device{Device: s}}
	}
	conv := func(src, dst string, port uint32, app, domain, proc string, minutesAgo int, bytes uint64, hint scanitv1.FlowClass) *scanitv1.Observation {
		return &scanitv1.Observation{Source: scanitv1.Source_SOURCE_FLOW, Zone: "office", Kind: &scanitv1.Observation_Conversation{Conversation: &scanitv1.ConversationSighting{
			Src: &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{idf(idIP, src)}}, Dst: &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{idf(idIP, dst)}},
			Transport: scanitv1.Transport_TRANSPORT_TCP, DstPort: port, AppProto: app, DstDomain: domain, SrcProcess: proc, ClassHint: hint,
			BucketStart: timestamppb.New(d.now.Add(-time.Duration(minutesAgo) * time.Minute)), BucketSeconds: 60, BytesOut: bytes, BytesIn: bytes, Packets: 2, Flows: 1,
		}}}
	}
	obs := []*scanitv1.Observation{
		device("office", "10.10.1.5", "f8:bc:12:00:00:05", "ws-005", "workstation", "firefox", "outlook"),
		device("servers", "10.20.0.5", "f8:bc:12:00:00:99", "fs-01", "server", "smbd"),
		device("servers", "10.20.0.6", "f8:bc:12:00:00:98", "web-01", "server", "nginx"),
		{Source: scanitv1.Source_SOURCE_IMPORT, Kind: &scanitv1.Observation_External{External: &scanitv1.ExternalSighting{
			Ip: "140.82.112.3", Domain: "GitHub.com.", Asn: 36459, AsOrg: "GitHub, Inc.", Country: "us", Category: "SaaS",
		}}},
		conv("10.10.1.5", "10.20.0.5", 445, "smb", "", "explorer", 30, 7000, 0),
		conv("10.10.1.5", "140.82.112.3", 443, "tls", "github.com", "firefox", 20, 300, 0),
		conv("10.20.0.6", "10.20.0.5", 2049, "nfs", "", "nginx", 15, 50, 0),
		conv("203.0.113.9", "10.20.0.6", 3389, "rdp", "", "", 10, 900, scanitv1.FlowClass_FLOW_CLASS_THIRD_PARTY), // inbound vendor access
	}
	for m := 1; m <= 90; m++ { // a real 60 s series, 90 minutes long
		obs = append(obs, conv("10.20.0.6", "10.20.0.5", 5432, "postgres", "", "", m, 100, 0))
	}
	r, err := d.col.rpc.PushObservations(ctx, connect.NewRequest(&scanitv1.PushObservationsRequest{BatchId: uuid.NewString(), Observations: obs}))
	if err != nil || r.Msg.GetRejected() != 0 {
		t.Fatalf("push: %v %v", r, err)
	}
	for name, dst := range map[string]*string{"ws-005": &d.ws, "fs-01": &d.fs, "web-01": &d.web} {
		*dst = h.str("select id::text from devices where display_name = $1", name)
	}
	rows, err := h.pool.Query(ctx, "select app_proto, id::text from conversations")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var app, id string
		_ = rows.Scan(&app, &id)
		d.conv[app] = id
	}
	return d
}

func TestListConversations(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin, viewer := h.as("admin"), h.as("viewer")
	d := r2seed(t, h, admin)
	list := func(c *userClient, req *scanitv1.ListConversationsRequest) *scanitv1.ListConversationsResponse {
		t.Helper()
		req.SiteId = d.site.id
		r, err := c.Query.ListConversations(ctx, connect.NewRequest(req))
		if err != nil {
			t.Fatalf("ListConversations(%v): %v", req, err)
		}
		return r.Msg
	}
	apps := func(r *scanitv1.ListConversationsResponse) string {
		var out []string
		for _, c := range r.GetConversations() {
			out = append(out, c.GetAppProto())
		}
		return strings.Join(out, ",")
	}
	all := list(viewer, &scanitv1.ListConversationsRequest{})
	if apps(all) != "postgres,smb,rdp,tls,nfs" || all.GetTotal() != 5 || all.GetNextPageToken() != "" { // default: bytes desc
		t.Fatalf("default list: %s total %d", apps(all), all.GetTotal())
	}
	if len(all.GetDevices()) != 3 || len(all.GetExternals()) != 2 {
		t.Fatalf("referenced endpoints must each appear once: %d devices, %d externals", len(all.GetDevices()), len(all.GetExternals()))
	}
	for _, c := range all.GetConversations() {
		switch c.GetAppProto() {
		case "postgres":
			if c.GetBytesOut() != 9000 || c.GetFlows() != 90 || c.GetSrcDeviceId() != d.web || c.GetDstDeviceId() != d.fs {
				t.Errorf("window totals: %v", c)
			}
		case "rdp":
			if !c.GetInbound() || c.GetFlowClass() != scanitv1.FlowClass_FLOW_CLASS_THIRD_PARTY || c.GetSrcDeviceId() != d.web || c.GetDstExternalId() == "" {
				t.Errorf("inbound third-party conversation: %v", c)
			}
		default:
			if c.GetInbound() {
				t.Errorf("%s must not be inbound", c.GetAppProto())
			}
		}
	}
	// a one-hour window only counts its own buckets
	hour := list(viewer, &scanitv1.ListConversationsRequest{Filter: "proto:postgres", Window: &scanitv1.TimeRange{From: timestamppb.New(d.now.Add(-time.Hour)), To: timestamppb.New(d.now)}})
	if len(hour.GetConversations()) != 1 || hour.GetConversations()[0].GetBytesOut() != 6000 {
		t.Fatalf("one-hour window: %v", hour.GetConversations())
	}
	for filter, want := range map[string]string{
		"proto:smb,nfs":                      "smb,nfs",
		"port:1-1024":                        "smb,tls",
		"class:third_party":                  "rdp",
		"external:true":                      "rdp,tls",
		"!external:true":                     "postgres,smb,nfs",
		"country:us":                         "tls",
		"asn:36459":                          "tls",
		"kind:workstation":                   "smb,tls", // either end is a workstation
		"name:fs-01":                         "postgres,smb,nfs",
		"kind:server !proto:nfs":             "postgres,smb,rdp",
		"zone:office port:443":               "tls",
		"device:" + d.ws:                     "smb,tls",
		"device:" + d.web:                    "postgres,rdp,nfs",
		"device:" + d.web + " external:true": "rdp",
		"-device:" + d.fs:                    "rdp,tls",
	} {
		if got := apps(list(admin, &scanitv1.ListConversationsRequest{Filter: filter})); got != want {
			t.Errorf("filter %q: got %q, want %q", filter, got, want)
		}
	}
	for order, want := range map[string]string{
		"bytes":           "nfs,tls,rdp,smb,postgres",
		"bytes_out desc":  "postgres,smb,rdp,tls,nfs",
		"flows desc":      "postgres",
		"dst_port":        "tls,smb,nfs,rdp,postgres",
		"app_proto":       "nfs,postgres,rdp,smb,tls",
		"flow_class desc": "rdp",
		"last_seen desc":  "postgres",
		"first_seen":      "postgres",
		"packets desc":    "postgres",
	} {
		if got := apps(list(viewer, &scanitv1.ListConversationsRequest{OrderBy: order})); !strings.HasPrefix(got, want) {
			t.Errorf("order %q: got %q, want prefix %q", order, got, want)
		}
	}
	// paging
	p1 := list(viewer, &scanitv1.ListConversationsRequest{PageSize: 2, OrderBy: "app_proto"})
	p2 := list(viewer, &scanitv1.ListConversationsRequest{PageSize: 2, OrderBy: "app_proto", PageToken: p1.GetNextPageToken()})
	p3 := list(viewer, &scanitv1.ListConversationsRequest{PageSize: 2, OrderBy: "app_proto", PageToken: p2.GetNextPageToken()})
	if apps(p1) != "nfs,postgres" || apps(p2) != "rdp,smb" || apps(p3) != "tls" || p3.GetNextPageToken() != "" || p1.GetTotal() != 5 || p3.GetTotal() != 5 {
		t.Fatalf("paging: %q %q %q totals %d %d", apps(p1), apps(p2), apps(p3), p1.GetTotal(), p3.GetTotal())
	}
	if len(p1.GetDevices()) != 2 || len(p1.GetExternals()) != 0 {
		t.Fatalf("a page returns only the endpoints it references: %d devices", len(p1.GetDevices()))
	}
	for name, req := range map[string]*scanitv1.ListConversationsRequest{
		"bad order":       {SiteId: d.site.id, OrderBy: "bytes; drop table x"},
		"unknown order":   {SiteId: d.site.id, OrderBy: "src_device"},
		"unknown key":     {SiteId: d.site.id, Filter: "colour:red"},
		"bad device id":   {SiteId: d.site.id, Filter: "device:ws-005"},
		"foreign token":   {SiteId: d.site.id, Filter: "port:1", PageToken: p1.GetNextPageToken()},
		"no site":         {},
		"inverted window": {SiteId: d.site.id, Window: &scanitv1.TimeRange{From: timestamppb.New(d.now), To: timestamppb.New(d.now.Add(-time.Hour))}},
	} {
		if _, err := viewer.Query.ListConversations(ctx, connect.NewRequest(req)); code(err) != connect.CodeInvalidArgument {
			t.Errorf("%s: %v", name, err)
		}
	}
	// the device: key also works in GetGraph (the device's neighbourhood) and ListDevices
	g, err := viewer.Query.GetGraph(ctx, connect.NewRequest(&scanitv1.GetGraphRequest{SiteId: d.site.id, Filter: "device:" + d.ws, Layers: []scanitv1.GraphLayer{
		scanitv1.GraphLayer_GRAPH_LAYER_INTERNAL_FLOWS, scanitv1.GraphLayer_GRAPH_LAYER_EXTERNAL_FLOWS,
	}}))
	if err != nil || len(g.Msg.GetConversations()) != 2 || len(g.Msg.GetDevices()) != 2 || len(g.Msg.GetExternals()) != 1 {
		t.Fatalf("graph around a device: %v %v", g, err)
	}
	for _, c := range g.Msg.GetConversations() {
		if c.GetInbound() {
			t.Error("inbound flag wrong in graph")
		}
	}
	dl, err := viewer.Query.ListDevices(ctx, connect.NewRequest(&scanitv1.ListDevicesRequest{Filter: "device:" + d.fs}))
	if err != nil || len(dl.Msg.GetDevices()) != 1 || dl.Msg.GetDevices()[0].GetDisplayName() != "fs-01" {
		t.Fatalf("device: in ListDevices: %v %v", dl, err)
	}
}

func TestGetConversationSeriesAndEndpoints(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	d := r2seed(t, h, admin)
	get := func(id string, seconds uint32, from time.Duration) *scanitv1.GetConversationResponse {
		t.Helper()
		req := &scanitv1.GetConversationRequest{Id: id, BucketSeconds: seconds}
		if from != 0 {
			req.Window = &scanitv1.TimeRange{From: timestamppb.New(d.now.Add(-from)), To: timestamppb.New(d.now.Add(time.Minute))}
		}
		r, err := admin.Query.GetConversation(ctx, connect.NewRequest(req))
		if err != nil {
			t.Fatal(err)
		}
		return r.Msg
	}
	pg := d.conv["postgres"]
	// default 24 h window: every 60 s bucket that has traffic
	r := get(pg, 0, 0)
	if len(r.GetBuckets()) != 90 || r.GetConversation().GetBytesOut() != 9000 {
		t.Fatalf("default window: %d buckets, %d bytes", len(r.GetBuckets()), r.GetConversation().GetBytesOut())
	}
	if gap := r.GetBuckets()[1].GetStart().AsTime().Sub(r.GetBuckets()[0].GetStart().AsTime()); gap != time.Minute {
		t.Fatalf("bucket spacing %v, want 1m", gap)
	}
	if r.GetSrcDevice().GetDisplayName() != "web-01" || r.GetDstDevice().GetDisplayName() != "fs-01" || r.GetDstExternal() != nil {
		t.Fatalf("endpoints: %v / %v / %v", r.GetSrcDevice(), r.GetDstDevice(), r.GetDstExternal())
	}
	// bucket_seconds is honoured, snapped down to an available size
	for seconds, wantGap := range map[uint32]time.Duration{60: time.Minute, 300: time.Minute, 3600: time.Hour, 7200: time.Hour, 86400: 24 * time.Hour, 1: time.Minute} {
		r := get(pg, seconds, 0)
		var total uint64
		for _, b := range r.GetBuckets() {
			total += b.GetBytesOut()
			if !b.GetStart().AsTime().Truncate(wantGap).Equal(b.GetStart().AsTime()) {
				t.Errorf("bucket_seconds %d: bucket %v is not aligned to %v", seconds, b.GetStart().AsTime(), wantGap)
			}
		}
		if total != 9000 {
			t.Errorf("bucket_seconds %d: total %d over %d buckets, want 9000", seconds, total, len(r.GetBuckets()))
		}
		if wantGap == time.Minute && len(r.GetBuckets()) != 90 || wantGap == time.Hour && (len(r.GetBuckets()) < 2 || len(r.GetBuckets()) > 3) ||
			wantGap == 24*time.Hour && len(r.GetBuckets()) > 2 {
			t.Errorf("bucket_seconds %d: %d buckets", seconds, len(r.GetBuckets()))
		}
	}
	// a window too long for 60 s buckets is served from the roll-ups
	if r := get(pg, 60, 30*24*time.Hour); len(r.GetBuckets()) == 0 || len(r.GetBuckets()) > 3 || r.GetConversation().GetBytesOut() != 9000 {
		t.Fatalf("30-day window at 60 s: %d buckets", len(r.GetBuckets()))
	}
	// external end, inbound
	rdp := get(d.conv["rdp"], 0, 0)
	if !rdp.GetConversation().GetInbound() || rdp.GetDstExternal().GetIp() != "203.0.113.9" || rdp.GetDstDevice() != nil || rdp.GetSrcDevice().GetDisplayName() != "web-01" {
		t.Fatalf("inbound conversation: %v", rdp)
	}
	tls := get(d.conv["tls"], 0, 0)
	if e := tls.GetDstExternal(); e.GetAsn() != 36459 || e.GetCountry() != "US" || e.GetCategory() != "saas" || e.GetDomain() != "github.com" || e.GetAsOrg() != "GitHub, Inc." {
		t.Fatalf("ExternalSighting not applied: %v", e)
	}
}

func TestPrivacyGatingAndReadAudit(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin, viewer, operator := h.as("admin"), h.as("viewer"), h.as("operator")
	d := r2seed(t, h, admin)
	device := func(c *userClient, id string) *scanitv1.Device {
		t.Helper()
		r, err := c.Query.GetDevice(ctx, connect.NewRequest(&scanitv1.GetDeviceRequest{Id: id}))
		if err != nil {
			t.Fatal(err)
		}
		return r.Msg.GetDevice()
	}
	conv := func(c *userClient, app string) *scanitv1.GetConversationResponse {
		t.Helper()
		r, err := c.Query.GetConversation(ctx, connect.NewRequest(&scanitv1.GetConversationRequest{Id: d.conv[app]}))
		if err != nil {
			t.Fatal(err)
		}
		return r.Msg
	}
	audits := func(action, actor string) int {
		return h.count("audit_log where action = $1 and actor = $2 and target = $3", action, "local:test-"+actor, d.ws)
	}
	// workstation: the viewer gets the device but not what runs on it
	if got := device(viewer, d.ws); len(got.GetProcesses()) != 0 || len(got.GetIdentifiers()) != 3 || got.GetSummary().GetDisplayName() != "ws-005" {
		t.Fatalf("viewer view of a workstation: %d processes, %d identifiers", len(got.GetProcesses()), len(got.GetIdentifiers()))
	}
	for _, c := range []*userClient{operator, admin} {
		if got := device(c, d.ws); len(got.GetProcesses()) != 2 {
			t.Fatalf("operators and admins get the processes: %d", len(got.GetProcesses()))
		}
	}
	// a server is not personal: nothing is withheld, nothing is logged
	if got := device(viewer, d.fs); len(got.GetProcesses()) != 1 {
		t.Fatalf("viewer view of a server: %d processes", len(got.GetProcesses()))
	}
	if audits("read.device", "viewer") != 1 || audits("read.device", "operator") != 1 || audits("read.device", "admin") != 1 ||
		h.count("audit_log where action = 'read.device' and target = $1", d.fs) != 0 {
		t.Fatal("opening a workstation must be audited for every role, a server not")
	}
	// conversations of the workstation
	if r := conv(viewer, "tls"); len(r.GetDstDomains()) != 0 || len(r.GetSrcProcesses()) != 0 || r.GetConversation().GetBytesOut() != 300 || r.GetDstExternal() == nil {
		t.Fatalf("viewer view of a workstation conversation: %v", r)
	}
	if r := conv(operator, "tls"); len(r.GetDstDomains()) != 1 || r.GetDstDomains()[0] != "github.com" || len(r.GetSrcProcesses()) != 1 {
		t.Fatalf("operator view of a workstation conversation: %v", r)
	}
	if r := conv(viewer, "smb"); len(r.GetSrcProcesses()) != 0 {
		t.Fatal("processes of a workstation conversation leaked to a viewer")
	}
	if r := conv(viewer, "nfs"); len(r.GetSrcProcesses()) != 1 {
		t.Fatal("a server-to-server conversation is not gated")
	}
	if audits("read.conversation", "viewer") != 2 || audits("read.conversation", "operator") != 1 {
		t.Fatalf("conversation reads: viewer %d, operator %d", audits("read.conversation", "viewer"), audits("read.conversation", "operator"))
	}
	// the domain: filter would reveal who contacted a domain
	for name, call := range map[string]func(c *userClient) error{
		"ListConversations": func(c *userClient) error {
			_, err := c.Query.ListConversations(ctx, connect.NewRequest(&scanitv1.ListConversationsRequest{SiteId: d.site.id, Filter: "domain:github.com"}))
			return err
		},
		"GetGraph": func(c *userClient) error {
			_, err := c.Query.GetGraph(ctx, connect.NewRequest(&scanitv1.GetGraphRequest{SiteId: d.site.id, Filter: "-domain:github.com"}))
			return err
		},
	} {
		if err := call(viewer); code(err) != connect.CodePermissionDenied {
			t.Errorf("%s with domain: as viewer: %v", name, err)
		}
		if err := call(operator); err != nil {
			t.Errorf("%s with domain: as operator: %v", name, err)
		}
	}
	// listing the conversations of one workstation is a read of that workstation
	for _, filter := range []string{"device:" + d.ws, "device:" + d.fs} {
		if _, err := viewer.Query.ListConversations(ctx, connect.NewRequest(&scanitv1.ListConversationsRequest{SiteId: d.site.id, Filter: filter})); err != nil {
			t.Fatal(err)
		}
	}
	if audits("read.conversations", "viewer") != 1 || h.count("audit_log where action = 'read.conversations'") != 1 {
		t.Fatal("listing a workstation's conversations must be audited (and a server's not)")
	}
}

func TestMergeReviewQueue(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin, operator := h.as("admin"), h.as("operator")
	site := h.site(admin)
	col := h.enrol(admin, site.id, site.office, "office-1")
	push := func(obs ...*scanitv1.Observation) {
		t.Helper()
		r, err := col.rpc.PushObservations(ctx, connect.NewRequest(&scanitv1.PushObservationsRequest{BatchId: uuid.NewString(), Observations: obs}))
		if err != nil || r.Msg.GetRejected() != 0 {
			t.Fatalf("push: %v %v", r, err)
		}
	}
	dev := func(ids ...*scanitv1.Identifier) *scanitv1.Observation {
		return &scanitv1.Observation{Source: scanitv1.Source_SOURCE_ARP, Kind: &scanitv1.Observation_Device{Device: &scanitv1.DeviceSighting{Identifiers: ids}}}
	}
	// two pairs of machines, each pair sharing a host name
	push(dev(idf(idMAC, "aa:00:00:00:00:01"), idf(idHost, "laptop-1"), idf(idIP, "10.10.0.11")), dev(idf(idMAC, "aa:00:00:00:00:02"), idf(idHost, "laptop-1"), idf(idIP, "10.10.0.12")),
		dev(idf(idMAC, "aa:00:00:00:00:03"), idf(idHost, "kiosk"), idf(idIP, "10.10.0.13")), dev(idf(idMAC, "aa:00:00:00:00:04"), idf(idHost, "kiosk"), idf(idIP, "10.10.0.14")))
	list := func() *scanitv1.ListMergeCandidatesResponse {
		t.Helper()
		r, err := operator.Admin.ListMergeCandidates(ctx, connect.NewRequest(&scanitv1.ListMergeCandidatesRequest{SiteId: site.id}))
		if err != nil {
			t.Fatal(err)
		}
		return r.Msg
	}
	if _, err := h.as("viewer").Admin.ListMergeCandidates(ctx, connect.NewRequest(&scanitv1.ListMergeCandidatesRequest{})); code(err) != connect.CodePermissionDenied {
		t.Fatalf("viewer listed the review queue: %v", err)
	}
	got := list()
	if got.GetTotal() != 2 || len(got.GetCandidates()) != 2 {
		t.Fatalf("want 2 candidates, got %d", got.GetTotal())
	}
	byName := map[string]*scanitv1.MergeCandidate{}
	for _, c := range got.GetCandidates() {
		if c.GetDeviceA().GetId() == "" || c.GetDeviceB().GetId() == "" || c.GetDeviceA().GetId() == c.GetDeviceB().GetId() || c.GetCreatedAt() == nil ||
			!strings.Contains(c.GetReason(), "same host name") || len(c.GetSharedIdentifiers()) != 1 || c.GetSharedIdentifiers()[0].GetKind() != idHost {
			t.Fatalf("candidate: %v", c)
		}
		byName[c.GetSharedIdentifiers()[0].GetValue()] = c
	}
	page, err := operator.Admin.ListMergeCandidates(ctx, connect.NewRequest(&scanitv1.ListMergeCandidatesRequest{PageSize: 1}))
	if err != nil || len(page.Msg.GetCandidates()) != 1 || page.Msg.GetNextPageToken() == "" || page.Msg.GetTotal() != 2 {
		t.Fatalf("paging: %v %v", page, err)
	}
	// dismiss: gone from the queue, pinned, never proposed again
	kiosk := byName["kiosk"]
	if _, err := operator.Admin.DismissMergeCandidate(ctx, connect.NewRequest(&scanitv1.DismissMergeCandidateRequest{Id: kiosk.GetId(), Reason: "two kiosks"})); err != nil {
		t.Fatal(err)
	}
	if _, err := operator.Admin.DismissMergeCandidate(ctx, connect.NewRequest(&scanitv1.DismissMergeCandidateRequest{Id: kiosk.GetId()})); code(err) != connect.CodeNotFound {
		t.Fatalf("dismissing twice: %v", err)
	}
	if _, err := operator.Admin.DismissMergeCandidate(ctx, connect.NewRequest(&scanitv1.DismissMergeCandidateRequest{Id: "1; drop"})); code(err) != connect.CodeInvalidArgument {
		t.Fatalf("bad id: %v", err)
	}
	push(dev(idf(idMAC, "aa:00:00:00:00:04"), idf(idHost, "kiosk"))) // the conflict is seen again
	if got := list(); got.GetTotal() != 1 || got.GetCandidates()[0].GetId() == kiosk.GetId() {
		t.Fatalf("a dismissed pair came back: %v", got)
	}
	if h.count("merge_decisions where action = 'pin' and decided_by = 'local:test-operator' and reason = 'two kiosks'") != 1 ||
		h.count("merge_candidates where status = 'dismissed' and resolved_by = 'local:test-operator' and resolved_at is not null") != 1 ||
		h.count("audit_log where action = 'DismissMergeCandidate' and (detail->>'ok')::boolean and target = $1", kiosk.GetId()) != 1 {
		t.Fatal("dismissal must be recorded, pinned and audited")
	}
	// merge: resolves the candidate of that pair
	laptop := byName["laptop-1"]
	if _, err := operator.Admin.MergeDevices(ctx, connect.NewRequest(&scanitv1.MergeDevicesRequest{KeepId: laptop.GetDeviceA().GetId(), MergeId: laptop.GetDeviceB().GetId(), Reason: "docking station"})); err != nil {
		t.Fatal(err)
	}
	if got := list(); got.GetTotal() != 0 {
		t.Fatalf("queue should be empty: %v", got)
	}
	if h.count("merge_candidates where status = 'merged' and resolved_by = 'local:test-operator'") != 1 {
		t.Fatal("the merge must resolve the candidate")
	}
}
