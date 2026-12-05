package api

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/auth"
)

// Round 5 conversation fields: evidence, presence_only, processes (with the
// viewer rule of GetConversation), the access-account switch in the policy.
func TestRoundFiveConversationFields(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin, operator, viewer := h.as("admin"), h.as("operator"), h.as("viewer")
	d := r2seed(t, h, admin)
	h.exec("update conversations set remote_access_tool = 'rdp-gateway', remote_access_evidence = 4 where app_proto = 'rdp'")
	h.exec("update flow_stats set bytes_out = 0, bytes_in = 0, packets = 0, flows = greatest(flows, 1) where conversation_id = $1", d.conv["smb"])
	byApp := func(c *userClient, graph bool) map[string]*scanitv1.Conversation {
		out := map[string]*scanitv1.Conversation{}
		var cs []*scanitv1.Conversation
		if graph {
			r, err := c.Query.GetGraph(ctx, connect.NewRequest(&scanitv1.GetGraphRequest{
				SiteId: d.site.id,
				Layers: []scanitv1.GraphLayer{scanitv1.GraphLayer_GRAPH_LAYER_INTERNAL_FLOWS, scanitv1.GraphLayer_GRAPH_LAYER_EXTERNAL_FLOWS},
			}))
			if err != nil {
				t.Fatal(err)
			}
			cs = r.Msg.GetConversations()
		} else {
			r, err := c.Query.ListConversations(ctx, connect.NewRequest(&scanitv1.ListConversationsRequest{SiteId: d.site.id}))
			if err != nil {
				t.Fatal(err)
			}
			cs = r.Msg.GetConversations()
		}
		for _, x := range cs {
			out[x.GetAppProto()] = x
		}
		return out
	}
	for _, graph := range []bool{false, true} {
		op, vw := byApp(operator, graph), byApp(viewer, graph)
		if op["rdp"].GetRemoteAccessEvidence() != scanitv1.RemoteAccessEvidence_REMOTE_ACCESS_EVIDENCE_LOG {
			t.Errorf("graph=%v: evidence %v", graph, op["rdp"].GetRemoteAccessEvidence())
		}
		if !op["smb"].GetPresenceOnly() || op["nfs"].GetPresenceOnly() {
			t.Errorf("graph=%v: presence_only smb=%v nfs=%v", graph, op["smb"].GetPresenceOnly(), op["nfs"].GetPresenceOnly())
		}
		// a server's processes for everyone, a workstation's for operators only
		if len(vw["nfs"].GetDstProcesses())+len(vw["nfs"].GetSrcProcesses()) == 0 {
			t.Errorf("graph=%v: server processes withheld from viewer: %v", graph, vw["nfs"])
		}
		if len(op["tls"].GetSrcProcesses()) == 0 || len(vw["tls"].GetSrcProcesses())+len(vw["tls"].GetDstProcesses()) != 0 {
			t.Errorf("graph=%v: workstation processes: operator %v viewer %v", graph, op["tls"].GetSrcProcesses(), vw["tls"].GetSrcProcesses())
		}
	}
	// the account switch: UpsertZone, ListZones, the collector policy
	col := h.enrol(admin, d.site.id, d.site.office, "office-acct")
	if _, err := admin.Admin.UpsertZone(ctx, connect.NewRequest(&scanitv1.UpsertZoneRequest{Zone: &scanitv1.Zone{
		Id: d.site.office, Name: "office", Cidrs: []string{"10.10.0.0/16"}, PurdueLevel: -1,
		Policy: &scanitv1.ZonePolicy{CollectAccessAccounts: false},
	}})); err != nil {
		t.Fatal(err)
	}
	poll, err := col.rpc.PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{}))
	if err != nil || poll.Msg.GetPolicy().GetCollectAccessAccounts() {
		t.Fatalf("policy off: %v %v", poll, err)
	}
	if _, err := admin.Admin.UpsertZone(ctx, connect.NewRequest(&scanitv1.UpsertZoneRequest{Zone: &scanitv1.Zone{
		Id: d.site.office, Name: "office", Cidrs: []string{"10.10.0.0/16"}, PurdueLevel: -1,
		Policy: &scanitv1.ZonePolicy{CollectAccessAccounts: true},
	}})); err != nil {
		t.Fatal(err)
	}
	poll, err = col.rpc.PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{}))
	if err != nil || !poll.Msg.GetPolicy().GetCollectAccessAccounts() {
		t.Fatalf("policy on: %v %v", poll, err)
	}
	zs, err := viewer.Query.ListZones(ctx, connect.NewRequest(&scanitv1.ListZonesRequest{SiteId: d.site.id}))
	if err != nil {
		t.Fatal(err)
	}
	for _, z := range zs.Msg.GetZones() {
		if z.GetId() == d.site.office && !z.GetPolicy().GetCollectAccessAccounts() {
			t.Fatal("ListZones must show the switch")
		}
	}
}

// GetGraph picks edges from a warm ranking (no flow terms) with the same
// result as the SQL path it replaces.
func TestGraphEdgesFromRankingMatchSQL(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	d := r2seed(t, h, admin)
	layers := []scanitv1.GraphLayer{scanitv1.GraphLayer_GRAPH_LAYER_INTERNAL_FLOWS, scanitv1.GraphLayer_GRAPH_LAYER_EXTERNAL_FLOWS}
	for _, req := range []*scanitv1.GetGraphRequest{
		{SiteId: d.site.id, Filter: "zone:servers", Layers: layers},                                         // restrict
		{SiteId: d.site.id, MaxNodes: uint32(h.count("devices where merged_into is null")), Layers: layers}, // full
	} {
		edges := func() string {
			r, err := admin.Query.GetGraph(ctx, connect.NewRequest(req))
			if err != nil {
				t.Fatal(err)
			}
			out := ""
			for _, c := range r.Msg.GetConversations() {
				out += fmt.Sprintf("%s:%d:%d:%v;", c.GetId(), c.GetBytesOut(), c.GetFlows(), c.GetSampled())
			}
			return out
		}
		h.api.dropRankings() // cold: the SQL path
		cold := edges()
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) && !h.api.rankingReady(d.site.id) {
			time.Sleep(20 * time.Millisecond)
		}
		if !h.api.rankingReady(d.site.id) {
			t.Fatal("ranking not computed")
		}
		if warm := edges(); warm != cold || cold == "" {
			t.Fatalf("%q:\n warm %s\n cold %s", req.GetFilter(), warm, cold)
		}
	}
}

func (a *API) dropRankings() {
	a.ranks.mu.Lock()
	defer a.ranks.mu.Unlock()
	for k, e := range a.ranks.entries {
		if e.rows != nil {
			delete(a.ranks.entries, k)
		}
	}
}

func (a *API) rankingReady(site string) bool {
	a.ranks.mu.Lock()
	defer a.ranks.mu.Unlock()
	for k, e := range a.ranks.entries {
		if k.site == site && e.rows != nil {
			return true
		}
	}
	return false
}

// The summary of a live window filtered by port: and proto: terms is grouped
// from the ranking with the same result as the SQL path (forced here by a
// term the ranking cannot evaluate and that matches everything).
func TestSummaryFlowKeysFromRankingMatchSQL(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	d := r2seed(t, h, admin)
	flows := func(filter string) string {
		r, err := admin.Query.GetGraphSummary(ctx, connect.NewRequest(&scanitv1.GetGraphSummaryRequest{SiteId: d.site.id, Filter: filter}))
		if err != nil {
			t.Fatalf("%s: %v", filter, err)
		}
		out := ""
		for _, f := range r.Msg.GetFlows() {
			out += fmt.Sprintf("%s>%s/%s/%s:%d:%d:%d:%d:%d:%d:%v:%v:%v;", f.GetSrcZoneId(), f.GetDstZoneId(), f.GetDstAsOrg(), f.GetFlowClass(), f.GetBytesOut(), f.GetBytesIn(), f.GetConversations(), f.GetSrcDevices(), f.GetDstEndpoints(), f.GetFlows(), f.GetTopAppProtos(), f.GetInbound(), f.GetSampled())
		}
		return out
	}
	flows("") // start the ranking
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && !h.api.rankingReady(d.site.id) {
		time.Sleep(20 * time.Millisecond)
	}
	for _, f := range []string{"port:5432", "port:1-1024", "!port:445", "proto:postgres,nfs", "!proto:smb class:internal", "port:2049 zone:servers"} {
		if got, want := flows(f), flows(f+" !country:zz"); got != want || got == "" {
			t.Errorf("%s:\n ranking %s\n sql     %s", f, got, want)
		}
	}
}

// F-42: the known-device cookie is reused on repeat logins (one row), stops
// helping after a few failed logins presented with it, and is revoked with
// the sessions on a password or role change.
func TestF42KnownDeviceCookie(t *testing.T) {
	h := newHarness(t, Config{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}})
	h.as("admin")
	h.api.loginBackoff = &auth.Backoff{Free: 1000, Base: time.Minute, Max: time.Minute}
	h.api.loginIPBackoff = &auth.Backoff{Free: 1000, Base: time.Minute, Max: time.Minute}
	h.api.loginAccountBackoff = &auth.Backoff{Free: 3, Base: time.Minute, Max: time.Minute}
	login := func(c *userClient, password, from string) int {
		return c.post("/auth/login", map[string]string{"username": "test-admin", "password": password},
			map[string]string{CSRFHeader: "1", "X-Forwarded-For": from}).StatusCode
	}
	before := h.count("known_devices")
	mine := h.anonymous()
	for i := 0; i < 3; i++ {
		if got := login(mine, testPassword, "198.51.100.1"); got != http.StatusNoContent {
			t.Fatalf("login %d: %d", i, got)
		}
	}
	if n := h.count("known_devices"); n != before+1 {
		t.Fatalf("repeat logins from one browser must reuse its row: %d rows", n)
	}
	// the account comes under attack; the cookie holder guesses: after a few
	// failures the cookie no longer shortens the back-off
	for i := 0; i < 6; i++ {
		login(h.anonymous(), "wrong password 123", "203.0.113."+strconv.Itoa(i+1))
	}
	evaluated := 0
	for i := 0; i < 10; i++ {
		if got := login(mine, "wrong guess "+strconv.Itoa(i), "198.51.100.1"); got == http.StatusUnauthorized {
			evaluated++
		}
	}
	if evaluated > knownDeviceMaxFailures {
		t.Fatalf("%d guesses evaluated through the cookie, want at most %d", evaluated, knownDeviceMaxFailures)
	}
	if h.count("known_devices") != before {
		t.Fatal("the cookie must be forgotten after too many failures")
	}
	// a password change revokes known devices with the sessions
	h.api.loginAccountBackoff = &auth.Backoff{Free: 1000, Base: time.Minute, Max: time.Minute}
	other := h.anonymous()
	if got := login(other, testPassword, "198.51.100.2"); got != http.StatusNoContent || h.count("known_devices") != before+1 {
		t.Fatalf("relogin: %d", got)
	}
	if err := auth.SetPassword(context.Background(), h.pool, "test-admin", testPassword+"-new", "test"); err != nil {
		t.Fatal(err)
	}
	if h.count("known_devices") != 0 || h.count("sessions where revoked_at is null") != 0 {
		t.Fatal("a password change must revoke sessions and known devices")
	}
	if err := auth.CreateUser(context.Background(), h.pool, "test-admin", "", "operator", testPassword); err != nil {
		t.Fatal(err)
	}
	if got := login(other, testPassword, "198.51.100.2"); got != http.StatusNoContent {
		t.Fatalf("login after role change: %d", got)
	}
	if err := auth.CreateUser(context.Background(), h.pool, "test-admin", "", "admin", testPassword); err != nil {
		t.Fatal(err)
	}
	if h.count("known_devices") != 0 {
		t.Fatal("a role change must revoke known devices")
	}
}

// F-41/admin: revoking an agent collector releases its host for the
// re-enrolled agent; the binding is audited.
func TestRevokedAgentReleasesItsHost(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	site := h.site(admin)
	agentMode := scanitv1.CollectorMode_COLLECTOR_MODE_AGENT
	obs := &scanitv1.Observation{Source: scanitv1.Source_SOURCE_AGENT, Kind: &scanitv1.Observation_Device{Device: &scanitv1.DeviceSighting{
		Identifiers: []*scanitv1.Identifier{idf(scanitv1.IdentifierKind_IDENTIFIER_KIND_AGENT_ID, "host-r")},
	}}}
	push := func(c *collectorClient) *scanitv1.PushObservationsResponse {
		r, err := c.rpc.PushObservations(ctx, connect.NewRequest(&scanitv1.PushObservationsRequest{BatchId: uuid.NewString(), Observations: []*scanitv1.Observation{obs}}))
		if err != nil {
			t.Fatal(err)
		}
		return r.Msg
	}
	first := h.enrol(admin, site.id, "", "agent-1", agentMode)
	if r := push(first); r.GetAccepted() != 1 || h.count("audit_log where action = 'agent.bound'") != 1 {
		t.Fatalf("first agent: %v", r)
	}
	second := h.enrol(admin, site.id, "", "agent-2", agentMode)
	if r := push(second); r.GetRejected() != 1 {
		t.Fatalf("a second agent cannot take the host: %v", r)
	}
	if _, err := admin.Admin.RevokeCollector(ctx, connect.NewRequest(&scanitv1.RevokeCollectorRequest{Id: first.id})); err != nil {
		t.Fatal(err)
	}
	if r := push(second); r.GetAccepted() != 1 {
		t.Fatalf("after revoking the first agent its host is free: %v", r)
	}
}

// F-19: the claims of a conflicting-authority review share a group with
// kind and suggestion; applying one places the device and closes the others.
func TestConflictReviewApplyClosesTheGroup(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin := h.as("admin")
	site := h.site(admin)
	office := h.enrol(admin, site.id, site.office, "office-scan")
	servers := h.enrol(admin, site.id, site.servers, "servers-scan")
	push := func(c *collectorClient, ip string) {
		if _, err := c.rpc.PushObservations(ctx, connect.NewRequest(&scanitv1.PushObservationsRequest{
			BatchId:      uuid.NewString(),
			Observations: []*scanitv1.Observation{deviceObs(ip, "aa:00:00:00:19:99")},
		})); err != nil {
			t.Fatal(err)
		}
	}
	push(office, "10.10.1.99")
	push(servers, "10.20.0.99")
	list, err := admin.Admin.ListQuarantinedSightings(ctx, connect.NewRequest(&scanitv1.ListQuarantinedSightingsRequest{SiteId: site.id}))
	if err != nil {
		t.Fatal(err)
	}
	var serversClaim string
	group := ""
	for _, q := range list.Msg.GetSightings() {
		if q.GetConflictKind() != "conflicting_authority" || q.GetConflictGroup() == "" || (group != "" && q.GetConflictGroup() != group) {
			t.Fatalf("claim: %v", q)
		}
		group = q.GetConflictGroup()
		if q.GetCollectorId() == servers.id {
			serversClaim = q.GetId()
		}
	}
	if len(list.Msg.GetSightings()) != 2 || serversClaim == "" || h.count("devices where conflict_pending") != 1 {
		t.Fatalf("both claims are queued, the device is under review: %v", list.Msg.GetSightings())
	}
	if _, err := admin.Admin.ResolveQuarantinedSighting(ctx, connect.NewRequest(&scanitv1.ResolveQuarantinedSightingRequest{
		Id: serversClaim, Apply: true, Reason: "the servers team owns it",
	})); err != nil {
		t.Fatal(err)
	}
	if h.count("devices where not conflict_pending and not provisional and zone_authoritative and zone_id = $1", site.servers) != 1 ||
		h.count("quarantined_sightings where status = 'discarded' and resolved_reason like 'another claim%'") != 1 {
		t.Fatal("applying one claim places the device and closes the other claims")
	}
}

// Compression: static UI files and Connect responses are gzipped for
// clients that accept it; images are not; hashed assets are immutable,
// index.html is revalidated.
func TestResponsesAreCompressed(t *testing.T) {
	dir := t.TempDir()
	big := strings.Repeat("console.log('scanit');\n", 2000)
	for name, body := range map[string]string{
		"index.html":             "<html>" + strings.Repeat("x", 5000) + "</html>",
		"assets/app-AbCdEf12.js": big, "assets/logo-AbCdEf12.png": big,
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	h := newHarness(t, Config{UIDir: dir})
	base, _ := h.user.Client().Transport.(*http.Transport)
	tr := &http.Transport{TLSClientConfig: base.TLSClientConfig, DisableCompression: true}
	get := func(p string) *http.Response {
		req, _ := http.NewRequest(http.MethodGet, h.user.URL+p, nil)
		req.Header.Set("Accept-Encoding", "gzip, br")
		resp, err := (&http.Client{Transport: tr}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	js := get("/assets/app-AbCdEf12.js")
	zr, err := gzip.NewReader(js.Body)
	if err != nil || js.Header.Get("Content-Encoding") != "gzip" || !strings.Contains(js.Header.Get("Vary"), "Accept-Encoding") ||
		!strings.Contains(js.Header.Get("Cache-Control"), "immutable") {
		t.Fatalf("hashed js: %v %v", js.Header, err)
	}
	if body, _ := io.ReadAll(zr); string(body) != big {
		t.Fatal("the gzipped asset must decode to the file")
	}
	if png := get("/assets/logo-AbCdEf12.png"); png.Header.Get("Content-Encoding") != "" {
		t.Fatal("images are not compressed again")
	}
	if idx := get("/"); idx.Header.Get("Content-Encoding") != "gzip" || idx.Header.Get("Cache-Control") != "no-cache" {
		t.Fatalf("index: %v", idx.Header)
	}
	// a Connect response above the threshold
	admin := h.as("admin")
	d := r2seed(t, h, admin)
	body := map[string]any{"siteId": d.site.id, "layers": []string{"GRAPH_LAYER_INTERNAL_FLOWS", "GRAPH_LAYER_EXTERNAL_FLOWS", "GRAPH_LAYER_PHYSICAL"}}
	resp := admin.post("/scanit.v1.QueryService/GetGraph", body, map[string]string{"Accept-Encoding": "gzip"})
	if resp.Header.Get("Content-Encoding") != "gzip" || !strings.Contains(resp.Header.Get("Vary"), "Accept-Encoding") {
		t.Fatalf("Connect response: %d %v", resp.StatusCode, resp.Header)
	}
}

// While the ranking warms up, a request it would serve is answered by SQL
// within warmingBudget, or refused as Unavailable ("warming"); healthz
// reports the state.
func TestWarmingState(t *testing.T) {
	if code(warmingErr(true, context.DeadlineExceeded)) != connect.CodeUnavailable ||
		code(warmingErr(true, &pgconn.PgError{Code: "57014"})) != connect.CodeUnavailable ||
		!errors.Is(warmingErr(false, context.DeadlineExceeded), context.DeadlineExceeded) {
		t.Fatal("only a bounded fallback that timed out reports warming")
	}
	h := newHarness(t, Config{})
	health := func() string {
		resp, err := h.user.Client().Get(h.user.URL + "/healthz")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	if !strings.Contains(health(), `"ranking":"warming"`) {
		t.Fatal("before the warm-up healthz says warming")
	}
	h.api.warmAtStart(context.Background())
	if !strings.Contains(health(), `"ranking":"ready"`) {
		t.Fatal("after the warm-up healthz says ready")
	}
}
