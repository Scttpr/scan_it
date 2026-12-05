package api

import (
	"context"
	"regexp"
	"strings"
	"testing"

	"connectrpc.com/connect"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/filter"
)

// F-05: an IPv4-mapped CIDR is stored as the IPv4 prefix it denotes, so the
// passive-only overlap check still protects the zone; rows stored before
// the fix are normalised when read.
func TestF05MappedCIDRs(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	site := h.site(admin)
	col := h.enrol(admin, site.id, site.office, "office-1")
	z, err := admin.Admin.UpsertZone(ctx, connect.NewRequest(&scanitv1.UpsertZoneRequest{Zone: &scanitv1.Zone{
		SiteId: site.id, Name: "cell-mapped", Kind: scanitv1.ZoneKind_ZONE_KIND_OT, PurdueLevel: 1, PassiveOnly: true,
		Cidrs: []string{"::ffff:10.10.9.0/120"},
	}}))
	if err != nil || len(z.Msg.GetZone().GetCidrs()) != 1 || z.Msg.GetZone().GetCidrs()[0] != "10.10.9.0/24" {
		t.Fatalf("mapped CIDR should be stored as IPv4: %v %v", z, err)
	}
	if _, err := admin.Admin.CreateJob(ctx, connect.NewRequest(&scanitv1.CreateJobRequest{CollectorId: col.id, Job: nmapJob("10.10.9.5")})); code(err) != connect.CodeFailedPrecondition ||
		!strings.Contains(err.Error(), "passive-only zone") {
		t.Fatalf("a target inside a passive zone given as a mapped CIDR was not refused: %v", err)
	}
	// a row written before the fix (mapped form in the database) is normalised on read
	h.exec("update zones set cidrs = '{::ffff:10.10.10.0/120}' where id = $1", z.Msg.GetZone().GetId())
	if _, err := admin.Admin.CreateJob(ctx, connect.NewRequest(&scanitv1.CreateJobRequest{CollectorId: col.id, Job: nmapJob("10.10.10.5")})); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("a stored mapped CIDR must still protect the zone: %v", err)
	}
	// the policy takes the same care
	if _, err := admin.Admin.UpsertZone(ctx, connect.NewRequest(&scanitv1.UpsertZoneRequest{Zone: &scanitv1.Zone{
		Id: site.office, Name: "office", Cidrs: []string{"10.10.0.0/16"}, PurdueLevel: -1,
		Policy: &scanitv1.ZonePolicy{AllowedCidrs: []string{"::ffff:10.10.1.0/120"}},
	}})); err != nil {
		t.Fatal(err)
	}
	if got := h.str("select allowed_cidrs::text from zones where id = $1", site.office); got != "{10.10.1.0/24}" {
		t.Fatalf("policy CIDR stored as %s", got)
	}
	if _, err := admin.Admin.UpsertZone(ctx, connect.NewRequest(&scanitv1.UpsertZoneRequest{Zone: &scanitv1.Zone{
		SiteId: site.id, Name: "bad", Cidrs: []string{"::ffff:10.0.0.0/64"},
	}})); code(err) != connect.CodeInvalidArgument {
		t.Fatalf("a mapped prefix shorter than /96 must be refused: %v", err)
	}
}

// F-08 and F-09.
func TestF08CAFingerprintAndF09DetectionSwitches(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	site := h.site(admin)
	tok, err := admin.Admin.CreateEnrolmentToken(ctx, connect.NewRequest(&scanitv1.CreateEnrolmentTokenRequest{SiteId: site.id, ZoneId: site.office, Modes: []scanitv1.CollectorMode{scanitv1.CollectorMode_COLLECTOR_MODE_SCAN}}))
	if err != nil || tok.Msg.GetCaFingerprint() != h.ca.FingerprintHex() || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(tok.Msg.GetCaFingerprint()) {
		t.Fatalf("ca_fingerprint: %q %v", tok.Msg.GetCaFingerprint(), err)
	}
	col := h.enrol(admin, site.id, site.office, "office-1")
	job := func(sv, os bool) error {
		j := nmapJob("10.10.1.5")
		j.GetNmapScan().ServiceDetection, j.GetNmapScan().OsDetection = sv, os
		_, err := admin.Admin.CreateJob(ctx, connect.NewRequest(&scanitv1.CreateJobRequest{CollectorId: col.id, Job: j}))
		return err
	}
	if err := job(true, false); code(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "service detection") {
		t.Fatalf("-sV where the zone does not allow it: %v", err)
	}
	if err := job(false, true); code(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "OS detection") {
		t.Fatalf("-O where the zone does not allow it: %v", err)
	}
	policy := func(sv, os bool) {
		t.Helper()
		if _, err := admin.Admin.UpsertZone(ctx, connect.NewRequest(&scanitv1.UpsertZoneRequest{Zone: &scanitv1.Zone{
			Id: site.office, Name: "office", Cidrs: []string{"10.10.0.0/16"}, PurdueLevel: -1,
			Policy: &scanitv1.ZonePolicy{AllowedCidrs: []string{"10.10.0.0/20"}, AllowServiceDetection: sv, AllowOsDetection: os},
		}})); err != nil {
			t.Fatal(err)
		}
	}
	policy(true, true)
	if err := job(true, true); err != nil {
		t.Fatalf("allowed by the zone policy: %v", err)
	}
	poll, err := col.rpc.PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{}))
	if err != nil || len(poll.Msg.GetJobs()) != 1 || !poll.Msg.GetPolicy().GetAllowServiceDetection() || !poll.Msg.GetPolicy().GetAllowOsDetection() {
		t.Fatalf("policy sent to the collector: %v %v", poll, err)
	}
	// the switch is turned off after a job was accepted: refused at hand-out
	if err := job(true, false); err != nil {
		t.Fatal(err)
	}
	policy(false, false)
	poll, err = col.rpc.PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{RunningJobIds: []string{poll.Msg.GetJobs()[0].GetId()}}))
	if err != nil || len(poll.Msg.GetJobs()) != 0 || poll.Msg.GetPolicy().GetAllowServiceDetection() {
		t.Fatalf("a job with -sV was handed out after the zone stopped allowing it: %v %v", poll, err)
	}
	if h.count("jobs where status = 'rejected' and error like '%service detection%'") != 1 {
		t.Fatal("the job should be rejected at hand-out")
	}
	zones, err := admin.Query.ListZones(ctx, connect.NewRequest(&scanitv1.ListZonesRequest{SiteId: site.id}))
	if err != nil || zones.Msg.GetZones()[0].GetPolicy().GetAllowOsDetection() {
		t.Fatalf("zones: %v %v", zones, err)
	}
}

// F-10: only the current certificate may renew.
func TestF10SupersededCertificateCannotRenew(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	site := h.site(admin)
	col := h.enrol(admin, site.id, site.office, "office-1")
	key, csr := newCSR(t)
	r, err := col.rpc.RenewCertificate(ctx, connect.NewRequest(&scanitv1.RenewCertificateRequest{CsrPem: csr}))
	if err != nil {
		t.Fatal(err)
	}
	// F-26: the new certificate becomes current when it is first used
	newPair := keyPair(t, r.Msg.GetCertificatePem(), key)
	if _, err := h.rpcClient(&newPair).PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{})); err != nil {
		t.Fatal(err)
	}
	// the certificate used above is now superseded: it still works for normal calls until it expires...
	if _, err := col.rpc.PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{})); err != nil {
		t.Fatal(err)
	}
	// ...but it cannot obtain another certificate (a copied key would otherwise renew itself for ever)
	_, csr2 := newCSR(t)
	if _, err := col.rpc.RenewCertificate(ctx, connect.NewRequest(&scanitv1.RenewCertificateRequest{CsrPem: csr2})); code(err) != connect.CodePermissionDenied {
		t.Fatalf("a superseded certificate renewed: %v", err)
	}
	if _, err := col.rpc.Enroll(ctx, connect.NewRequest(&scanitv1.EnrollRequest{CsrPem: csr2})); code(err) != connect.CodePermissionDenied {
		t.Fatalf("a superseded certificate renewed through Enroll: %v", err) // refused: Enroll needs a token
	}
	if h.count("audit_log where action = 'collector.renew.refused' and target = $1 and detail->>'reason' like '%stolen%'", col.id) != 1 ||
		h.count("audit_log where action = 'collector.renew' and target = $1", col.id) != 1 {
		t.Fatal("refused renewals must be audited as a possible stolen key")
	}
}

// F-15: the ip: term can never make PostgreSQL fail on a non-address value,
// whatever order the planner evaluates the predicates in.
func TestF15IPFilterNeverCastsNonAddresses(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	d := r2seed(t, h, admin) // devices with host names, MACs and addresses
	for _, text := range []string{"ip:10.20.0.0/24", "ip:10.20.0.5", "!ip:10.10.0.0/16"} {
		q, err := filter.Parse(text)
		if err != nil {
			t.Fatal(err)
		}
		compiled, err := filter.Compile(q, filter.ScopeDevices, filter.Options{})
		if err != nil {
			t.Fatal(err)
		}
		// Remove the kind predicate: the cast is then evaluated for every
		// identifier, as a planner is free to do. It must still not fail.
		unguarded := strings.ReplaceAll(compiled.Device, "i.kind = 'ip' and case", "case")
		if unguarded == compiled.Device {
			t.Fatalf("unexpected SQL shape: %s", compiled.Device)
		}
		var n int
		if err := h.pool.QueryRow(ctx, "select count(*) from devices d where "+unguarded, compiled.Args...).Scan(&n); err != nil {
			t.Fatalf("%s: the cast failed on a non-address identifier: %v", text, err)
		}
	}
	for _, bad := range []string{"ip:fs-01", "ip:10.20.0.0/24;select", "ip:'||x"} {
		if _, err := admin.Query.ListDevices(ctx, connect.NewRequest(&scanitv1.ListDevicesRequest{SiteId: d.site.id, Filter: bad})); code(err) != connect.CodeInvalidArgument {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// F-26: a renewal whose response was lost can be retried with the current
// certificate, without a stolen-key alert; the certificate of the lost
// response is never activated.
func TestF26LostRenewalResponse(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	site := h.site(admin)
	col := h.enrol(admin, site.id, site.office, "office-1")
	key1, csr1 := newCSR(t)
	lost, err := col.rpc.RenewCertificate(ctx, connect.NewRequest(&scanitv1.RenewCertificateRequest{CsrPem: csr1}))
	if err != nil {
		t.Fatal(err)
	}
	// the response never arrived: the collector renews again with its current certificate
	key2, csr2 := newCSR(t)
	r, err := col.rpc.RenewCertificate(ctx, connect.NewRequest(&scanitv1.RenewCertificateRequest{CsrPem: csr2}))
	if err != nil {
		t.Fatalf("retrying a renewal must work: %v", err)
	}
	if h.count("audit_log where action = 'collector.renew.refused'") != 0 {
		t.Fatal("no stolen-key alert for a retried renewal")
	}
	second := keyPair(t, r.Msg.GetCertificatePem(), key2)
	if _, err := h.rpcClient(&second).PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{})); err != nil {
		t.Fatal(err)
	}
	first := keyPair(t, lost.Msg.GetCertificatePem(), key1)
	if _, err := h.rpcClient(&first).PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{})); code(err) != connect.CodeUnauthenticated {
		t.Fatalf("the certificate of the lost response must never become valid: %v", err)
	}
}
