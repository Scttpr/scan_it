package api

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/ingest"
)

func accountConv(src, account string, port uint32) *scanitv1.Observation {
	return &scanitv1.Observation{Source: scanitv1.Source_SOURCE_FLOW, Kind: &scanitv1.Observation_Conversation{
		Conversation: &scanitv1.ConversationSighting{
			Src:       &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, Value: src}}},
			Dst:       &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, Value: "203.0.113.43"}}},
			Transport: scanitv1.Transport_TRANSPORT_UDP, DstPort: port, BytesOut: 10, Packets: 1, Flows: 1,
			BucketStart: timestamppb.New(time.Now().Add(-2 * time.Minute).Truncate(time.Minute)), BucketSeconds: 60,
			RemoteAccessTool: "openvpn", RemoteAccessAccount: account,
		},
	}}
}

// F-43: the zone switch collect_access_accounts is set through UpsertZone,
// reaches the collector in Policy, and switching it off removes the
// accounts already stored for the zone (inventory and evidence).
func TestF43AccountSwitchThroughTheAPI(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	site := h.site(admin)
	h.exec("update zones set collect_access_accounts = false where site_id = $1", site.id)
	setSwitch := func(on bool) {
		t.Helper()
		if _, err := admin.Admin.UpsertZone(ctx, connect.NewRequest(&scanitv1.UpsertZoneRequest{Zone: &scanitv1.Zone{
			Id: site.office, SiteId: site.id, Name: "office", Kind: scanitv1.ZoneKind_ZONE_KIND_IT, PurdueLevel: -1, Cidrs: []string{"10.10.0.0/16"},
			Policy: &scanitv1.ZonePolicy{AllowedCidrs: []string{"10.10.0.0/20"}, CollectDomains: true, CollectAccessAccounts: on},
		}})); err != nil {
			t.Fatal(err)
		}
	}
	col := h.enrol(admin, site.id, site.office, "office-1")
	policy := func() bool {
		t.Helper()
		r, err := col.rpc.PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		return r.Msg.GetPolicy().GetCollectAccessAccounts()
	}
	if policy() {
		t.Fatal("the switch is off by default")
	}
	h.pushAs(site.id, site.office, accountConv("10.10.0.43", "dropped-account", 1194))
	if h.count("conversations where remote_access_account = 'dropped-account'") != 0 {
		t.Fatal("with the switch off the account is dropped on ingest")
	}
	setSwitch(true)
	if !policy() {
		t.Fatal("the switch must reach the collector")
	}
	h.pushAs(site.id, site.office, accountConv("10.10.0.44", "kept-account", 1195))
	if h.count("conversations where remote_access_account = 'kept-account'") != 1 ||
		h.count("observations where payload::text like '%kept-account%'") != 1 {
		t.Fatal("with the switch on the account is kept")
	}
	// an account in another zone (switch on) is not touched
	h.exec("update zones set collect_access_accounts = true where id = $1", site.servers)
	h.pushAs(site.id, site.servers, accountConv("10.20.0.44", "servers-account", 1196))
	setSwitch(false)
	if policy() {
		t.Fatal("the switch off must reach the collector")
	}
	if h.count("conversations where remote_access_account = 'kept-account'") != 0 ||
		h.count("observations where payload::text like '%kept-account%'") != 0 {
		t.Fatal("switching off removes the stored accounts of the zone")
	}
	if h.count("conversations where remote_access_account = 'servers-account'") != 1 {
		t.Fatal("another zone's accounts are kept")
	}
	if h.count("audit_log where action = 'UpsertZone' and detail->'policy'->>'collect_access_accounts' = 'false'") == 0 {
		t.Fatal("the change is audited")
	}
}

// F-44: a refused enrolment names the modes the token allows and the
// --modes to give; a collector must state its modes.
func TestF44EnrolErrorNamesTheModes(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	site := h.site(admin)
	const scan, imp, agent = scanitv1.CollectorMode_COLLECTOR_MODE_SCAN, scanitv1.CollectorMode_COLLECTOR_MODE_IMPORT, scanitv1.CollectorMode_COLLECTOR_MODE_AGENT
	tok := h.token(admin, site.id, site.office, scan, imp)
	enrol := func(modes ...scanitv1.CollectorMode) error {
		_, csr := newCSR(t)
		_, err := h.rpcClient(nil).Enroll(ctx, connect.NewRequest(&scanitv1.EnrollRequest{Token: tok, Name: "c", CsrPem: csr, Modes: modes}))
		return err
	}
	err := enrol(scan, agent)
	if code(err) != connect.CodePermissionDenied || !strings.Contains(err.Error(), "the token allows: scan, import") ||
		!strings.Contains(err.Error(), "--modes scan,import") {
		t.Fatalf("refused mode: %v", err)
	}
	// no modes at all: refused, not silently given a default
	err = enrol()
	if code(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "--modes scan,import") {
		t.Fatalf("no modes: %v", err)
	}
	if h.count("enrolment_tokens where used_at is not null") != 0 {
		t.Fatal("a refused enrolment must not consume the token")
	}
	if err := enrol(imp); err != nil {
		t.Fatal(err)
	}
}

// The health endpoint is an API response: never cached, no document CSP.
func TestHealthzHeaders(t *testing.T) {
	h := newHarness(t, Config{})
	resp, err := h.user.Client().Get(h.user.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" ||
		resp.Header.Get("Content-Security-Policy") != cspAPI || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("healthz: %d %v", resp.StatusCode, resp.Header)
	}
}

// F-18: the session cookie carries the __Host- prefix (Secure, path /, no
// Domain), and the cookie of an earlier version is cleared on sign-out.
func TestSessionCookieHostPrefix(t *testing.T) {
	h := newHarness(t, Config{})
	h.as("viewer")
	c := h.anonymous()
	resp := c.login("test-viewer", testPassword)
	var session *http.Cookie
	for _, k := range resp.Cookies() {
		if k.Name == SessionCookie {
			session = k
		}
	}
	if !strings.HasPrefix(SessionCookie, "__Host-") || session == nil || !session.Secure || session.Path != "/" || session.Domain != "" {
		t.Fatalf("session cookie: %v", session)
	}
	if r, err := c.http.Get(h.user.URL + "/auth/me"); err != nil || r.StatusCode != http.StatusOK {
		t.Fatalf("me with the new cookie: %v %v", r, err)
	}
	// a browser still holding the cookie of an earlier version: its session
	// is rotated out and the cookie cleared at the next sign-in
	legacy := h.anonymous()
	revoked := h.count("sessions where revoked_at is not null")
	req, _ := http.NewRequest(http.MethodPost, h.user.URL+"/auth/login",
		strings.NewReader(`{"username":"test-viewer","password":"`+testPassword+`"}`))
	req.Header.Set(CSRFHeader, "1")
	req.AddCookie(&http.Cookie{Name: legacySessionCookie, Value: session.Value})
	r, err := legacy.http.Do(req)
	if err != nil || r.StatusCode != http.StatusNoContent {
		t.Fatalf("login: %v %v", r, err)
	}
	cleared := false
	for _, k := range r.Cookies() {
		cleared = cleared || (k.Name == legacySessionCookie && k.MaxAge < 0)
	}
	if !cleared || h.count("sessions where revoked_at is not null") != revoked+1 {
		t.Fatal("the legacy cookie's session must be revoked and the cookie cleared")
	}
}

// F-52: switching collect_access_accounts off waits for an ingest batch in
// flight on the site (the site lock), so the scrub cannot miss the accounts
// that batch stores under the old policy.
func TestF52ZonePolicyWaitsForIngest(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	site := h.site(admin)
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := ingest.LockSite(ctx, tx, site.id); err != nil { // an ingest batch in flight
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := admin.Admin.UpsertZone(ctx, connect.NewRequest(&scanitv1.UpsertZoneRequest{Zone: &scanitv1.Zone{
			Id: site.office, SiteId: site.id, Name: "office", Kind: scanitv1.ZoneKind_ZONE_KIND_IT, PurdueLevel: -1, Cidrs: []string{"10.10.0.0/16"},
			Policy: &scanitv1.ZonePolicy{AllowedCidrs: []string{"10.10.0.0/20"}, CollectDomains: true, CollectAccessAccounts: false},
		}}))
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("the policy change must wait for the batch: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
