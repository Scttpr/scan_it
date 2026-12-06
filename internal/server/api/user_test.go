package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/auth"
)

func TestAuthEndpoints(t *testing.T) {
	h := newHarness(t, Config{})
	h.as("viewer") // creates the account
	c := h.anonymous()

	if h.count("users") != 1 {
		t.Fatal("there must be no default account")
	}
	if resp, _ := c.http.Get(h.user.URL + "/auth/me"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("me without session: %s", resp.Status)
	}
	// CSRF header is required on login and logout
	body := map[string]string{"username": "test-viewer", "password": testPassword}
	if resp := c.post("/auth/login", body, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("login without CSRF header: %s", resp.Status)
	}
	if resp := c.post("/auth/logout", nil, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("logout without CSRF header: %s", resp.Status)
	}
	if resp := c.post("/auth/login", body, map[string]string{CSRFHeader: "1", "Origin": "https://evil.example"}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin login: %s", resp.Status)
	}
	// wrong password and unknown user look the same
	for _, creds := range [][2]string{{"test-viewer", "wrong password 123"}, {"nobody", testPassword}} {
		resp := c.login(creds[0], creds[1])
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(raw), "invalid user name or password") {
			t.Fatalf("bad login %v: %s %s", creds, resp.Status, raw)
		}
	}
	if resp := c.post("/auth/login", map[string]string{"username": "test-viewer"}, map[string]string{CSRFHeader: "1"}); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("login without password: %s", resp.Status)
	}

	resp := c.login("Test-Viewer", testPassword) // names are case-insensitive
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("login: %s", resp.Status)
	}
	var cookie *http.Cookie
	for _, ck := range resp.Cookies() {
		if ck.Name == SessionCookie {
			cookie = ck
		}
	}
	if cookie == nil || !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteStrictMode || cookie.Path != "/" || len(cookie.Value) < 40 {
		t.Fatalf("session cookie: %+v", cookie)
	}
	if h.count("sessions where id_hash = sha256($1::bytea)", []byte(cookie.Value)) != 1 || h.count("sessions where id_hash = $1", []byte(cookie.Value)) != 0 {
		t.Fatal("the session id must be stored hashed")
	}
	me, _ := c.http.Get(h.user.URL + "/auth/me")
	var who map[string]any
	_ = json.NewDecoder(me.Body).Decode(&who)
	_ = me.Body.Close()
	if who["subject"] != "local:test-viewer" || who["role"] != "viewer" || who["email"] != "test-viewer@example.org" ||
		who["kind"] != "local" || who["display_name"] != "" || who["must_change_password"] != false || len(who) != 6 {
		t.Fatalf("me: %v", who)
	}
	// security headers on API responses
	for k, want := range map[string]string{
		"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Cache-Control": "no-store",
		"Referrer-Policy": "no-referrer", "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
	} {
		if got := me.Header.Get(k); got != want {
			t.Errorf("header %s = %q, want %q", k, got, want)
		}
	}
	if me.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Error("CORS must be off by default")
	}
	if h.count("audit_log where action = 'login' and (detail->>'ok')::boolean") != 2 || h.count("audit_log where action = 'login' and not (detail->>'ok')::boolean") != 2 {
		t.Fatalf("logins not audited: %d ok, %d failed", h.count("audit_log where action = 'login' and (detail->>'ok')::boolean"),
			h.count("audit_log where action = 'login' and not (detail->>'ok')::boolean"))
	}
	if _, err := c.Query.ListSites(context.Background(), connect.NewRequest(&scanitv1.ListSitesRequest{})); err != nil {
		t.Fatalf("query with session: %v", err)
	}

	// logging in again rotates the session
	old := cookie.Value
	if resp := c.login("test-viewer", testPassword); resp.StatusCode != http.StatusNoContent {
		t.Fatal(resp.Status)
	}
	if h.count("sessions where id_hash = sha256($1::bytea) and revoked_at is not null", []byte(old)) != 1 {
		t.Fatal("the previous session must be revoked at login")
	}
	// idle timeout
	h.exec("update sessions set last_used = now() - interval '3 hours' where revoked_at is null")
	if resp, _ := c.http.Get(h.user.URL + "/auth/me"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("idle session still valid: %s", resp.Status)
	}
	h.exec("update sessions set last_used = now() where revoked_at is null")
	// absolute expiry
	h.exec("update sessions set expires_at = now() - interval '1 second' where revoked_at is null")
	if _, err := c.Query.ListSites(context.Background(), connect.NewRequest(&scanitv1.ListSitesRequest{})); code(err) != connect.CodeUnauthenticated {
		t.Fatalf("expired session: %v", err)
	}
	h.exec("update sessions set expires_at = now() + interval '1 hour' where revoked_at is null")
	// logout revokes server-side: the old cookie value is dead even if replayed
	if resp := c.post("/auth/logout", nil, map[string]string{CSRFHeader: "1"}); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("logout: %s", resp.Status)
	}
	if h.count("audit_log where action = 'logout'") != 1 {
		t.Fatal("logout must revoke the session and be audited")
	}
	req, _ := http.NewRequest(http.MethodGet, h.user.URL+"/auth/me", nil)
	req.AddCookie(&http.Cookie{Name: SessionCookie, Value: old})
	if resp, _ := h.user.Client().Do(req); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed session: %s", resp.Status)
	}
	// a changed password ends sessions
	c2 := h.as("viewer")
	if err := auth.CreateUser(context.Background(), h.pool, "test-viewer", "", "viewer", "another long password"); err != nil {
		t.Fatal(err)
	}
	if resp, _ := c2.http.Get(h.user.URL + "/auth/me"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatal("sessions must end when the password changes")
	}
}

// F-04: failed logins slow down the account as seen from one client, with a
// growing delay; they never lock other clients or other accounts out, and
// the right password works once the delay has passed.
func TestLoginThrottling(t *testing.T) {
	h := newHarness(t, Config{})
	h.as("viewer")
	c := h.anonymous()
	h.api.loginBackoff = &auth.Backoff{Free: 2, Base: 300 * time.Millisecond, Max: 600 * time.Millisecond}
	for i := 0; i < 3; i++ {
		if resp := c.login("test-viewer", "wrong password 123"); resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %s", i, resp.Status)
		}
	}
	resp := c.login("test-viewer", testPassword) // inside the delay even the right password waits
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("want 429 with Retry-After, got %s", resp.Status)
	}
	if resp := c.login("someone-else", "wrong password 123"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("another account must not be delayed: %s", resp.Status)
	}
	time.Sleep(350 * time.Millisecond)
	if resp := c.login("test-viewer", testPassword); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("after the delay the right password must work: %s", resp.Status)
	}
	if resp := c.login("test-viewer", "wrong password 123"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("a success clears the history: %s", resp.Status)
	}
}

// F-04: behind a reverse proxy every request has the proxy's address. With
// the proxy trusted, clients are told apart by X-Forwarded-For, so one
// attacker cannot lock the others out; a header from an untrusted peer is
// ignored.
func TestLoginThrottlingBehindProxy(t *testing.T) {
	h := newHarness(t, Config{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}})
	h.as("admin")
	h.api.loginBackoff = &auth.Backoff{Free: 2, Base: time.Minute, Max: time.Hour}
	h.api.loginIPBackoff = &auth.Backoff{Free: 5, Base: time.Minute, Max: time.Hour}
	h.api.loginAccountBackoff = &auth.Backoff{Free: 1000, Base: time.Minute, Max: time.Minute} // per address here; F-25 test below
	login := func(c *userClient, user, password, forwardedFor string) int {
		headers := map[string]string{CSRFHeader: "1"}
		if forwardedFor != "" {
			headers["X-Forwarded-For"] = forwardedFor
		}
		return c.post("/auth/login", map[string]string{"username": user, "password": password}, headers).StatusCode
	}
	attacker := h.anonymous()
	for i := 0; i < 25; i++ { // the reviewer's reproduction: 20 bad logins through the proxy
		login(attacker, "test-admin", "wrong password 123", "203.0.113.66")
	}
	if got := login(attacker, "test-admin", testPassword, "203.0.113.66"); got != http.StatusTooManyRequests {
		t.Fatalf("the attacker's address should be delayed: %d", got)
	}
	// the real admin, from another address behind the same proxy, is not affected
	if got := login(h.anonymous(), "test-admin", testPassword, "198.51.100.10"); got != http.StatusNoContent {
		t.Fatalf("a legitimate user was locked out by someone else's failures: %d", got)
	}
	// the client is the right-most address that is not a trusted proxy; spoofed left entries do not help the attacker
	if got := login(attacker, "test-admin", testPassword, "198.51.100.10, 203.0.113.66"); got != http.StatusTooManyRequests {
		t.Fatalf("a spoofed X-Forwarded-For entry was believed: %d", got)
	}
	if h.count("audit_log where action = 'login' and detail->>'remote' = '198.51.100.10' and (detail->>'ok')::boolean") != 1 {
		t.Fatal("the audit log should carry the client address, not the proxy's")
	}

	// without a trusted proxy the header is ignored entirely
	h2 := newHarness(t, Config{})
	h2.as("admin")
	h2.api.loginBackoff = &auth.Backoff{Free: 1, Base: time.Minute, Max: time.Hour}
	c := h2.anonymous()
	login(c, "test-admin", "wrong password 123", "10.1.1.1")
	login(c, "test-admin", "wrong password 123", "10.2.2.2")
	if got := login(c, "test-admin", testPassword, "10.3.3.3"); got != http.StatusTooManyRequests {
		t.Fatalf("X-Forwarded-For from an untrusted peer must not reset the throttle: %d", got)
	}
}

func TestCORSAndStaticUI(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html>app</html>"), 0o600)
	_ = os.MkdirAll(filepath.Join(dir, "assets"), 0o700)
	_ = os.WriteFile(filepath.Join(dir, "assets", "app.js"), []byte("console.log(1)"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, ".env"), []byte("SECRET=1"), 0o600)
	h := newHarness(t, Config{UIDir: dir, CORSOrigin: "http://localhost:5173", HSTS: true})
	hc := h.user.Client()
	get := func(path string) (*http.Response, string) {
		resp, err := hc.Get(h.user.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		return resp, string(raw)
	}
	resp, body := get("/")
	if resp.StatusCode != 200 || !strings.Contains(body, "app") {
		t.Fatalf("index: %s %q", resp.Status, body)
	}
	csp := resp.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'self'", "script-src 'self'", "object-src 'none'", "frame-ancestors 'none'", "base-uri 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q lacks %q", csp, want)
		}
	}
	if strings.Contains(strings.Split(csp, "style-src")[0], "unsafe") || resp.Header.Get("Strict-Transport-Security") == "" {
		t.Errorf("CSP allows unsafe scripts or HSTS missing: %q", csp)
	}
	if resp, body := get("/devices/123"); resp.StatusCode != 200 || !strings.Contains(body, "app") {
		t.Fatalf("client-side route should get the app shell: %s", resp.Status)
	}
	if resp, body := get("/assets/app.js"); resp.StatusCode != 200 || !strings.Contains(body, "console") {
		t.Fatalf("asset: %s", resp.Status)
	}
	for _, p := range []string{"/assets/missing.js", "/.env", "/assets/../.env", "/assets/%2e%2e/.env"} {
		if resp, body := get(p); resp.StatusCode != 404 || strings.Contains(body, "SECRET") {
			t.Fatalf("%s: %s %q", p, resp.Status, body)
		}
	}
	preflight := func(origin string) *http.Response {
		req, _ := http.NewRequest(http.MethodOptions, h.user.URL+"/scanit.v1.QueryService/ListSites", nil)
		req.Header.Set("Origin", origin)
		req.Header.Set("Access-Control-Request-Method", "POST")
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp
	}
	ok := preflight("http://localhost:5173")
	if ok.StatusCode != http.StatusNoContent || ok.Header.Get("Access-Control-Allow-Origin") != "http://localhost:5173" ||
		ok.Header.Get("Access-Control-Allow-Credentials") != "true" || !strings.Contains(ok.Header.Get("Access-Control-Allow-Headers"), CSRFHeader) {
		t.Fatalf("preflight for the configured origin: %s %v", ok.Status, ok.Header)
	}
	if bad := preflight("https://evil.example"); bad.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("another origin got CORS headers")
	}
}

// Every RPC of the user API, with every role and without a session.
func TestRoleMatrix(t *testing.T) {
	h := newHarness(t, Config{})
	want := map[string]string{ // docs/ARCHITECTURE.md
		"ListSites": "viewer", "ListZones": "viewer", "ListDevices": "viewer", "GetDevice": "viewer", "GetGraph": "viewer",
		"GetConversation": "viewer", "Search": "viewer", "ListConversations": "viewer", "GetGraphSummary": "viewer",
		"ListCollectors": "viewer", "ListJobs": "viewer",
		"CreateJob": "operator", "MergeDevices": "operator", "SplitDevice": "operator",
		"ListMergeCandidates": "operator", "DismissMergeCandidate": "operator", "UndoMerge": "operator",
		"ListQuarantinedSightings": "operator", "ResolveQuarantinedSighting": "operator",
		"CreateSite": "admin", "UpsertZone": "admin", "CreateEnrolmentToken": "admin", "RevokeCollector": "admin",
		// ChangeService
		"ListChanges": "viewer", "CountChanges": "viewer", "MarkChangesSeen": "viewer", "ListChangeExpectations": "viewer",
		"TriageChanges": "operator", "UpsertChangeExpectation": "operator", "DeleteChangeExpectation": "operator",
		// UserService
		"ListUsers": "admin", "CreateUser": "admin", "UpdateUser": "admin", "ResetPassword": "admin",
		"RevokeUserSessions": "admin", "DeleteUser": "admin", "ChangeMyPassword": "viewer",
		// MaintenanceService
		"ListMaintenanceWindows": "viewer", "UpsertMaintenanceWindow": "admin", "DeleteMaintenanceWindow": "admin",
		"SetZoneWindowRequirement": "admin",
		// RetentionService
		"ListRetention": "admin",
	}
	clients := map[string]*userClient{"": h.anonymous()}
	for _, role := range []string{"viewer", "operator", "admin"} {
		clients[role] = h.as(role)
	}
	seen := 0
	var svcs []protoreflect.ServiceDescriptor
	for _, file := range []protoreflect.FileDescriptor{
		scanitv1.File_scanit_v1_query_proto, scanitv1.File_scanit_v1_changes_proto,
		scanitv1.File_scanit_v1_maintenance_proto, scanitv1.File_scanit_v1_users_proto, scanitv1.File_scanit_v1_retention_proto,
	} {
		for i := 0; i < file.Services().Len(); i++ {
			svcs = append(svcs, file.Services().Get(i))
		}
	}
	for _, svc := range svcs {
		for j := 0; j < svc.Methods().Len(); j++ {
			method := svc.Methods().Get(j)
			need, ok := want[string(method.Name())]
			if !ok {
				t.Errorf("%s is not in the role table of this test", method.FullName())
				continue
			}
			seen++
			procedure := "/" + string(svc.FullName()) + "/" + string(method.Name())
			if procedureRoles[procedure] != need {
				t.Errorf("%s: server requires %q, the architecture says %q", procedure, procedureRoles[procedure], need)
			}
			for role, c := range clients {
				resp := c.post(procedure, map[string]string{}, map[string]string{CSRFHeader: "1"})
				allowed := resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden
				switch {
				case role == "" && resp.StatusCode != http.StatusUnauthorized:
					t.Errorf("%s without a session: %s, want 401", procedure, resp.Status)
				case role != "" && allowed != auth.RoleAtLeast(role, need):
					t.Errorf("%s as %s: %s (allowed=%v), needs %s", procedure, role, resp.Status, allowed, need)
				}
			}
		}
	}
	if seen != len(want) || len(procedureRoles) != len(want) {
		t.Fatalf("role table covers %d RPCs, the contract has %d, the server lists %d", len(want), seen, len(procedureRoles))
	}
	// AdminService needs the CSRF header whatever the role
	if resp := clients["admin"].post("/scanit.v1.AdminService/CreateSite", map[string]string{"name": "x"}, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("admin call without CSRF header: %s", resp.Status)
	}
	if h.count("sites") != 0 {
		t.Fatal("a refused call changed something")
	}
	// an unknown procedure is not served
	if resp := clients["admin"].post("/scanit.v1.AdminService/DropEverything", map[string]string{}, map[string]string{CSRFHeader: "1"}); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown procedure: %s", resp.Status)
	}
	// refusals of AdminService calls are audited with the actor
	if h.count("audit_log where actor = 'local:test-viewer' and action = 'CreateSite' and detail->>'code' = 'permission_denied'") != 1 {
		t.Fatal("a refused admin call must be audited")
	}
	if h.count("audit_log where actor = 'local:test-viewer' and action = 'ListCollectors' and (detail->>'ok')::boolean") != 1 {
		t.Fatal("admin reads must be audited too")
	}
	_ = protoreflect.FullName("")
}

// The OT safety rule through the real API, including the second check when
// the job is handed out.
func TestJobSafetyRule(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin, operator := h.as("admin"), h.as("operator")
	site := h.site(admin)
	office := h.enrol(admin, site.id, site.office, "office-1")
	cell := h.enrol(admin, site.id, site.cell, "cell-sensor")
	h.exec("update collectors set modes = '{sensor,agent}' where id = $1", cell.id) // host inventory needs the agent mode
	unbound := h.enrol(admin, site.id, "", "roaming")
	create := func(collector string, job *scanitv1.Job) error {
		_, err := operator.Admin.CreateJob(ctx, connect.NewRequest(&scanitv1.CreateJobRequest{CollectorId: collector, Job: job}))
		return err
	}
	snmp := func(ref string, targets ...string) *scanitv1.Job {
		return &scanitv1.Job{Kind: scanitv1.JobKind_JOB_KIND_SNMP_WALK, Spec: &scanitv1.Job_SnmpWalk{
			SnmpWalk: &scanitv1.SnmpWalkSpec{Targets: targets, CredentialRef: ref},
		}}
	}
	refused := []struct {
		name      string
		collector string
		job       *scanitv1.Job
		code      connect.Code
	}{
		{"nmap inside a passive zone", cell.id, nmapJob("192.168.10.5"), connect.CodeFailedPrecondition},
		{"snmp inside a passive zone", cell.id, snmp("ro", "192.168.10.5"), connect.CodeFailedPrecondition},
		{"office collector into the passive cell", office.id, nmapJob("192.168.10.0/24"), connect.CodeFailedPrecondition},
		{"one passive target among good ones", office.id, nmapJob("10.10.1.1", "192.168.10.7"), connect.CodeFailedPrecondition},
		{"outside the collector's zone", office.id, nmapJob("10.20.0.5"), connect.CodeFailedPrecondition},
		{"internet target", office.id, nmapJob("8.8.8.8"), connect.CodeFailedPrecondition},
		{"in the zone but not opted in", office.id, nmapJob("10.10.200.1"), connect.CodeFailedPrecondition},
		{"collector without a zone", unbound.id, nmapJob("10.10.1.1"), connect.CodeFailedPrecondition},
		{"host name target", office.id, nmapJob("plc.example.com"), connect.CodeInvalidArgument},
		{"option injection in targets", office.id, nmapJob("-iL/etc/passwd"), connect.CodeInvalidArgument},
		{"secret-looking credential", office.id, snmp("Public!", "10.10.1.1"), connect.CodeInvalidArgument},
		{"no spec", office.id, &scanitv1.Job{Kind: scanitv1.JobKind_JOB_KIND_NMAP_SCAN}, connect.CodeInvalidArgument},
		{"no job", office.id, nil, connect.CodeInvalidArgument},
		{"unknown collector", uuid.NewString(), nmapJob("10.10.1.1"), connect.CodeNotFound},
	}
	for _, tc := range refused {
		if err := create(tc.collector, tc.job); code(err) != tc.code {
			t.Errorf("%s: got %v, want %v", tc.name, err, tc.code)
		}
	}
	bad := nmapJob("10.10.1.1")
	bad.GetNmapScan().Ports = "22;rm -rf /"
	if err := create(office.id, bad); code(err) != connect.CodeInvalidArgument {
		t.Errorf("port list injection: %v", err)
	}
	if h.count("jobs") != 0 {
		t.Fatalf("%d refused jobs were stored", h.count("jobs"))
	}
	if h.count("audit_log where action = 'CreateJob' and detail->>'code' = 'failed_precondition' and detail->>'error' like '%safety policy%'") != 8 {
		t.Fatal("every safety refusal must be audited with its reason")
	}
	// allowed: opted-in subnet; host inventory is not active and fine anywhere
	if err := create(office.id, nmapJob("10.10.1.0/24")); err != nil {
		t.Fatal(err)
	}
	if err := create(office.id, snmp("core-ro", "10.10.0.11")); err != nil {
		t.Fatal(err)
	}
	if err := create(cell.id, &scanitv1.Job{Kind: scanitv1.JobKind_JOB_KIND_HOST_INVENTORY, Spec: &scanitv1.Job_HostInventory{}}); err != nil {
		t.Fatal(err)
	}
	if h.count("jobs where status = 'pending'") != 3 || h.count("audit_log where action = 'CreateJob' and (detail->>'ok')::boolean and target <> ''") != 3 {
		t.Fatal("accepted jobs must be stored and audited")
	}

	// The zone becomes passive only after the jobs were accepted: they must
	// not be handed out.
	if _, err := admin.Admin.UpsertZone(ctx, connect.NewRequest(&scanitv1.UpsertZoneRequest{Zone: &scanitv1.Zone{
		Id: site.office, Name: "office", Kind: scanitv1.ZoneKind_ZONE_KIND_IT, PurdueLevel: -1, Cidrs: []string{"10.10.0.0/16"}, PassiveOnly: true,
	}})); err != nil {
		t.Fatal(err)
	}
	poll, err := office.rpc.PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(poll.Msg.GetJobs()) != 0 || !poll.Msg.GetPolicy().GetPassiveOnly() {
		t.Fatalf("jobs handed out for a zone that became passive only: %v", poll.Msg)
	}
	if h.count("jobs where collector_id = $1 and status = 'rejected' and error like '%passive only%'", office.id) != 2 ||
		h.count("audit_log where action = 'job.refused'") != 2 {
		t.Fatal("jobs refused at hand-out must be marked and audited")
	}
	if h.count("audit_log where action = 'UpsertZone' and detail->>'passive_only_before' = 'false' and detail->>'passive_only' = 'true'") != 1 {
		t.Fatal("the change of the safety flag must be audited with before and after")
	}
	// a job whose stored spec was tampered with in the database is not handed out either
	h.exec("update zones set passive_only = false where id = $1", site.office)
	if err := create(office.id, nmapJob("10.10.2.0/24")); err != nil {
		t.Fatal(err)
	}
	h.exec(`update jobs set spec = jsonb_set(spec, '{nmapScan,targets}', '["192.168.10.0/24"]') where status = 'pending' and collector_id = $1`, office.id)
	poll, err = office.rpc.PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{}))
	if err != nil || len(poll.Msg.GetJobs()) != 0 {
		t.Fatalf("tampered job handed out: %v %v", poll, err)
	}
	// the passive cell's collector still gets its harmless job
	poll, err = cell.rpc.PollJobs(ctx, connect.NewRequest(&scanitv1.PollJobsRequest{}))
	if err != nil || len(poll.Msg.GetJobs()) != 1 || poll.Msg.GetJobs()[0].GetKind() != scanitv1.JobKind_JOB_KIND_HOST_INVENTORY || !poll.Msg.GetPolicy().GetPassiveOnly() {
		t.Fatalf("cell poll: %v %v", poll, err)
	}
}

func TestQueryAndAdmin(t *testing.T) {
	h := newHarness(t, Config{})
	ctx := context.Background()
	admin, viewer, operator := h.as("admin"), h.as("viewer"), h.as("operator")
	site := h.site(admin)
	col := h.enrol(admin, site.id, "", "site-wide", scanitv1.CollectorMode_COLLECTOR_MODE_FLOW, scanitv1.CollectorMode_COLLECTOR_MODE_NETGEAR,
		scanitv1.CollectorMode_COLLECTOR_MODE_IMPORT)
	now := time.Now().UTC().Truncate(time.Minute)

	idv := func(kind scanitv1.IdentifierKind, v string) *scanitv1.Identifier {
		return &scanitv1.Identifier{Kind: kind, Value: v}
	}
	device := func(zone, ip, mac, name, kind, vendor string) *scanitv1.Observation {
		return &scanitv1.Observation{Source: scanitv1.Source_SOURCE_SNMP, Zone: zone, Kind: &scanitv1.Observation_Device{Device: &scanitv1.DeviceSighting{
			Identifiers: []*scanitv1.Identifier{
				idv(scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, ip), idv(scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, mac),
				idv(scanitv1.IdentifierKind_IDENTIFIER_KIND_HOSTNAME, name),
			},
			Attributes: []*scanitv1.Attribute{
				{Key: "device_kind", Value: kind, Confidence: 90},
				{Key: "vendor", Value: vendor, Confidence: 90},
				{Key: "model", Value: "M-" + name, Confidence: 80},
			},
			Services: []*scanitv1.ServiceSighting{{Ip: ip, Transport: scanitv1.Transport_TRANSPORT_TCP, Port: 102, Name: "s7comm"}},
		}}}
	}
	conv := func(zone, src, dst string, port uint32, app, domain string, minutesAgo int, bytes uint64, hint scanitv1.FlowClass) *scanitv1.Observation {
		return &scanitv1.Observation{Source: scanitv1.Source_SOURCE_FLOW, Zone: zone, Kind: &scanitv1.Observation_Conversation{Conversation: &scanitv1.ConversationSighting{
			Src:       &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{idv(scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, src)}},
			Dst:       &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{idv(scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, dst)}},
			Transport: scanitv1.Transport_TRANSPORT_TCP, DstPort: port, AppProto: app, DstDomain: domain, ClassHint: hint,
			BucketStart: timestamppb.New(now.Add(-time.Duration(minutesAgo) * time.Minute)), BucketSeconds: 60, BytesOut: bytes, BytesIn: 2 * bytes, Packets: 4, Flows: 1,
		}}}
	}
	lldp := func(a, b string) *scanitv1.Observation {
		return &scanitv1.Observation{Source: scanitv1.Source_SOURCE_LLDP, Kind: &scanitv1.Observation_Link{Link: &scanitv1.LinkSighting{
			A:    &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{idv(scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, a)}, InterfaceName: "p1"},
			B:    &scanitv1.Endpoint{Identifiers: []*scanitv1.Identifier{idv(scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, b)}, InterfaceName: "p2"},
			Kind: scanitv1.LinkKind_LINK_KIND_LLDP,
		}}}
	}
	push, err := col.rpc.PushObservations(ctx, connect.NewRequest(&scanitv1.PushObservationsRequest{BatchId: uuid.NewString(), Observations: []*scanitv1.Observation{
		device("cell-a", "192.168.10.10", "00:1b:1b:00:00:10", "plc-01", "plc", "Siemens"),
		device("cell-a", "192.168.10.11", "00:1b:1b:00:00:11", "plc-02", "plc", "Siemens"),
		device("cell-a", "192.168.10.20", "00:1b:1b:00:00:20", "hmi-01", "hmi", "Siemens"),
		device("cell-a", "192.168.10.1", "00:80:63:00:00:01", "sw-cell", "switch", "Hirschmann"),
		device("office", "10.10.1.5", "f8:bc:12:00:00:05", "ws-005", "workstation", "Dell"),
		device("servers", "10.20.0.5", "f8:bc:12:00:00:99", "fs-01", "server", "Dell Inc."),
		lldp("00:80:63:00:00:01", "00:1b:1b:00:00:10"), lldp("00:80:63:00:00:01", "00:1b:1b:00:00:11"),
		conv("cell-a", "192.168.10.20", "192.168.10.10", 102, "s7comm", "", 10, 1000, 0),
		conv("cell-a", "192.168.10.20", "192.168.10.10", 102, "s7comm", "", 9, 500, 0),
		conv("cell-a", "192.168.10.20", "192.168.10.11", 502, "modbus", "", 10, 100, 0),
		conv("office", "10.10.1.5", "10.20.0.5", 445, "smb", "", 30, 7000, 0),
		conv("office", "10.10.1.5", "140.82.112.3", 443, "tls", "github.com", 20, 300, 0),
		conv("office", "10.10.1.5", "185.188.32.12", 5938, "teamviewer", "router1.teamviewer.com", 20, 50, scanitv1.FlowClass_FLOW_CLASS_THIRD_PARTY),
		conv("office", "10.10.1.5", "10.20.0.5", 445, "smb", "", 3*24*60, 9, 0), // three days ago: outside the default window
		{Source: scanitv1.Source_SOURCE_IMPORT, Kind: &scanitv1.Observation_External{External: &scanitv1.ExternalSighting{
			Ip: "140.82.112.3", Asn: 36459, Country: "US", AsOrg: "GitHub, Inc.",
		}}},
	}}))
	if err != nil || push.Msg.GetRejected() != 0 {
		t.Fatalf("push: %v %v", push, err)
	}

	// --- sites and zones
	sites, err := viewer.Query.ListSites(ctx, connect.NewRequest(&scanitv1.ListSitesRequest{}))
	if err != nil || len(sites.Msg.GetSites()) != 1 || sites.Msg.GetSites()[0].GetName() != "plant" {
		t.Fatalf("sites: %v %v", sites, err)
	}
	zones, err := viewer.Query.ListZones(ctx, connect.NewRequest(&scanitv1.ListZonesRequest{SiteId: site.id}))
	if err != nil || len(zones.Msg.GetZones()) != 3 {
		t.Fatalf("zones: %v %v", zones, err)
	}
	for _, z := range zones.Msg.GetZones() {
		want := map[string]uint32{"cell-a": 4, "office": 1, "servers": 1}[z.GetName()]
		if z.GetDeviceCount() != want || z.GetPurdueLevel() != -1 || len(z.GetCidrs()) != 1 {
			t.Errorf("zone %s: %v", z.GetName(), z)
		}
		if z.GetName() == "cell-a" && (!z.GetPassiveOnly() || z.GetKind() != scanitv1.ZoneKind_ZONE_KIND_OT) {
			t.Errorf("cell zone: %v", z)
		}
	}

	// --- devices: filters, order, pagination
	list := func(filter, order string, size uint32, token string) *scanitv1.ListDevicesResponse {
		t.Helper()
		resp, err := viewer.Query.ListDevices(ctx, connect.NewRequest(&scanitv1.ListDevicesRequest{SiteId: site.id, Filter: filter, OrderBy: order, PageSize: size, PageToken: token}))
		if err != nil {
			t.Fatalf("ListDevices(%q): %v", filter, err)
		}
		return resp.Msg
	}
	names := func(r *scanitv1.ListDevicesResponse) string {
		var out []string
		for _, d := range r.GetDevices() {
			out = append(out, d.GetDisplayName())
		}
		return strings.Join(out, ",")
	}
	for filter, want := range map[string]string{
		"":                         "fs-01,hmi-01,plc-01,plc-02,sw-cell,ws-005",
		"kind:plc":                 "plc-01,plc-02",
		"zone:ot kind:plc,hmi":     "hmi-01,plc-01,plc-02",
		"zone:cell-a !kind:plc":    "hmi-01,sw-cell",
		"vendor:siemens":           "hmi-01,plc-01,plc-02",
		"vendor:dell":              "ws-005",
		"vendor:dell*":             "fs-01,ws-005",
		`vendor:"dell inc."`:       "fs-01",
		"ip:192.168.10.0/28":       "plc-01,plc-02,sw-cell",
		"ip:10.20.0.5":             "fs-01",
		"ip:10.*":                  "fs-01,ws-005",
		"mac:00-1B-1B-00-00-10":    "plc-01",
		"mac:00:1b:1b*":            "hmi-01,plc-01,plc-02",
		"name:plc-*":               "plc-01,plc-02",
		"name:PLC-01":              "plc-01",
		"model:m-ws-005":           "ws-005",
		"source:snmp -zone:cell-a": "fs-01,ws-005",
		"source:nmap":              "",
		"provisional:false":        "fs-01,hmi-01,plc-01,plc-02,sw-cell,ws-005",
		"provisional:true":         "",
		"seen:<1h kind:switch":     "sw-cell",
		"seen:>1h":                 "",
		"hirschmann":               "sw-cell",
		"plc":                      "plc-01,plc-02",
		"00:1b:1b:00:00:20":        "hmi-01",
		"192.168.10.1*":            "plc-01,plc-02,sw-cell",
		`"m-fs-01"`:                "fs-01",
		"siemens -plc-01":          "hmi-01,plc-02",
	} {
		if got := names(list(filter, "", 0, "")); got != want {
			t.Errorf("filter %q: got %q, want %q", filter, got, want)
		}
	}
	all := list("", "last_seen desc", 0, "")
	if all.GetTotal() != 6 || all.GetNextPageToken() != "" {
		t.Fatalf("total %d", all.GetTotal())
	}
	d0 := all.GetDevices()[0]
	if d0.GetSiteId() != site.id || d0.GetZoneId() == "" || d0.GetPrimaryIp() == "" || d0.GetPrimaryMac() == "" || d0.GetLastSeen() == nil || len(d0.GetSources()) == 0 {
		t.Fatalf("device summary incomplete: %v", d0)
	}
	if got := names(list("zone:cell-a", "kind desc", 0, "")); got != "sw-cell,plc-01,plc-02,hmi-01" {
		t.Errorf("order by kind desc: %s", got)
	}
	if got := names(list("", "ip", 0, "")); got != "ws-005,fs-01,sw-cell,plc-01,plc-02,hmi-01" {
		t.Errorf("order by ip: %s", got)
	}
	page1 := list("", "name", 4, "")
	page2 := list("", "name", 4, page1.GetNextPageToken())
	if names(page1) != "fs-01,hmi-01,plc-01,plc-02" || names(page2) != "sw-cell,ws-005" || page2.GetNextPageToken() != "" || page1.GetTotal() != 6 {
		t.Fatalf("pagination: %q then %q", names(page1), names(page2))
	}
	for name, req := range map[string]*scanitv1.ListDevicesRequest{
		"unknown key":             {Filter: "colour:red"},
		"flow key in device list": {Filter: "port:502"},
		"bad value":               {Filter: "ip:999.1.1.1"},
		"order injection":         {OrderBy: "display_name; drop table devices"},
		"order unknown":           {OrderBy: "password_hash"},
		"token of another query":  {Filter: "kind:plc", PageSize: 1, PageToken: page1.GetNextPageToken()},
		"garbage token":           {PageToken: "!!!"},
		"bad site id":             {SiteId: "1 or 1=1"},
	} {
		_, err := viewer.Query.ListDevices(ctx, connect.NewRequest(req))
		if code(err) != connect.CodeInvalidArgument {
			t.Errorf("%s: %v", name, err)
		}
		if name == "unknown key" && !strings.Contains(err.Error(), `unknown key "colour" at position 0`) {
			t.Errorf("filter error should name the key and position: %v", err)
		}
	}

	// --- device detail with provenance
	var plc1, plc2, hmi, ws string
	for _, d := range all.GetDevices() {
		switch d.GetDisplayName() {
		case "plc-01":
			plc1 = d.GetId()
		case "plc-02":
			plc2 = d.GetId()
		case "hmi-01":
			hmi = d.GetId()
		case "ws-005":
			ws = d.GetId()
		}
	}
	got, err := viewer.Query.GetDevice(ctx, connect.NewRequest(&scanitv1.GetDeviceRequest{Id: plc1}))
	if err != nil {
		t.Fatal(err)
	}
	dev := got.Msg.GetDevice()
	if dev.GetSummary().GetKind() != scanitv1.DeviceKind_DEVICE_KIND_PLC || len(dev.GetIdentifiers()) != 3 || len(dev.GetFacts()) != 3 || len(dev.GetServices()) != 1 ||
		dev.GetFacts()[0].GetSource() != scanitv1.Source_SOURCE_SNMP || dev.GetFacts()[0].GetConfidence() == 0 || dev.GetFacts()[0].GetObservedAt() == nil ||
		dev.GetIdentifiers()[0].GetKind() != scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC || dev.GetServices()[0].GetPort() != 102 {
		t.Fatalf("device detail: %v", dev)
	}
	if _, err := viewer.Query.GetDevice(ctx, connect.NewRequest(&scanitv1.GetDeviceRequest{Id: uuid.NewString()})); code(err) != connect.CodeNotFound {
		t.Fatalf("missing device: %v", err)
	}

	// --- graph
	graph := func(req *scanitv1.GetGraphRequest) *scanitv1.GetGraphResponse {
		t.Helper()
		req.SiteId = site.id
		resp, err := operator.Query.GetGraph(ctx, connect.NewRequest(req)) // operator: the domain: key is refused to viewers
		if err != nil {
			t.Fatalf("GetGraph(%v): %v", req, err)
		}
		return resp.Msg
	}
	g := graph(&scanitv1.GetGraphRequest{}) // physical + internal, last 24 h
	if len(g.GetZones()) != 3 || len(g.GetDevices()) != 6 || len(g.GetLinks()) != 2 || len(g.GetConversations()) != 3 || len(g.GetExternals()) != 0 || g.GetTruncated() {
		t.Fatalf("default graph: %d zones %d devices %d links %d conversations %d externals truncated=%v",
			len(g.GetZones()), len(g.GetDevices()), len(g.GetLinks()), len(g.GetConversations()), len(g.GetExternals()), g.GetTruncated())
	}
	for _, c := range g.GetConversations() {
		if c.GetAppProto() == "s7comm" && (c.GetBytesOut() != 1500 || c.GetBytesIn() != 3000 || c.GetFlows() != 2 || c.GetSrcDeviceId() != hmi || c.GetDstDeviceId() != plc1) {
			t.Errorf("totals over the window: %v", c)
		}
		if c.GetAppProto() == "smb" && c.GetBytesOut() != 7000 {
			t.Errorf("the bucket of three days ago must be outside the default window: %v", c)
		}
	}
	if g := graph(&scanitv1.GetGraphRequest{Window: &scanitv1.TimeRange{From: timestamppb.New(now.Add(-5 * 24 * time.Hour))}}); len(g.GetConversations()) != 3 {
		t.Fatalf("5-day window: %d conversations", len(g.GetConversations()))
	}
	ext := graph(&scanitv1.GetGraphRequest{Layers: []scanitv1.GraphLayer{scanitv1.GraphLayer_GRAPH_LAYER_EXTERNAL_FLOWS}})
	if len(ext.GetConversations()) != 2 || len(ext.GetExternals()) != 2 || len(ext.GetLinks()) != 0 {
		t.Fatalf("external layer: %d conversations, %d externals", len(ext.GetConversations()), len(ext.GetExternals()))
	}
	for _, e := range ext.GetExternals() {
		if e.GetIp() == "140.82.112.3" && (e.GetAsn() != 36459 || e.GetCountry() != "US" || e.GetDomain() != "github.com") {
			t.Errorf("external endpoint: %v", e)
		}
	}
	for filter, want := range map[string][2]int{ // conversations, devices
		"proto:modbus":               {1, 2},
		"proto:s7comm,modbus":        {2, 3},
		"port:445":                   {1, 2},
		"class:third_party":          {1, 1},
		"external:true":              {2, 1},
		"country:us":                 {1, 1},
		"asn:AS36459":                {1, 1},
		"domain:*.teamviewer.com":    {1, 1},
		"domain:github.com":          {1, 1},
		"!external:true port:1-1000": {3, 5},
		"kind:plc":                   {2, 4}, // the PLCs, the HMI talking to them and their switch
		"zone:office":                {3, 2},
		"kind:plc proto:modbus":      {1, 2},
	} {
		g := graph(&scanitv1.GetGraphRequest{Filter: filter, Layers: []scanitv1.GraphLayer{
			scanitv1.GraphLayer_GRAPH_LAYER_PHYSICAL, scanitv1.GraphLayer_GRAPH_LAYER_INTERNAL_FLOWS, scanitv1.GraphLayer_GRAPH_LAYER_EXTERNAL_FLOWS,
		}})
		if len(g.GetConversations()) != want[0] || len(g.GetDevices()) != want[1] {
			t.Errorf("graph filter %q: %d conversations, %d devices; want %v", filter, len(g.GetConversations()), len(g.GetDevices()), want)
		}
	}
	small := graph(&scanitv1.GetGraphRequest{MaxNodes: 3})
	if !small.GetTruncated() || len(small.GetDevices()) != 3 {
		t.Fatalf("max_nodes: truncated=%v devices=%d", small.GetTruncated(), len(small.GetDevices()))
	}
	nodes := map[string]bool{}
	for _, d := range small.GetDevices() {
		nodes[d.GetId()] = true
	}
	for _, c := range small.GetConversations() {
		if !nodes[c.GetSrcDeviceId()] || !nodes[c.GetDstDeviceId()] {
			t.Fatal("a truncated graph must not hold edges to missing nodes")
		}
	}
	for _, l := range small.GetLinks() {
		if !nodes[l.GetADeviceId()] || !nodes[l.GetBDeviceId()] {
			t.Fatal("a truncated graph must not hold links to missing nodes")
		}
	}
	if _, err := viewer.Query.GetGraph(ctx, connect.NewRequest(&scanitv1.GetGraphRequest{SiteId: site.id, Filter: "colour:red"})); code(err) != connect.CodeInvalidArgument {
		t.Fatalf("graph with bad filter: %v", err)
	}
	if _, err := viewer.Query.GetGraph(ctx, connect.NewRequest(&scanitv1.GetGraphRequest{})); code(err) != connect.CodeInvalidArgument {
		t.Fatalf("graph without site: %v", err)
	}

	// --- conversation series
	var s7 string
	for _, c := range g.GetConversations() {
		if c.GetAppProto() == "s7comm" {
			s7 = c.GetId()
		}
	}
	cv, err := viewer.Query.GetConversation(ctx, connect.NewRequest(&scanitv1.GetConversationRequest{Id: s7}))
	if err != nil || len(cv.Msg.GetBuckets()) != 2 || cv.Msg.GetConversation().GetBytesOut() != 1500 || cv.Msg.GetBuckets()[0].GetBytesOut() != 1000 ||
		!cv.Msg.GetBuckets()[0].GetStart().AsTime().Equal(now.Add(-10*time.Minute)) {
		t.Fatalf("conversation: %v %v", cv, err)
	}
	var tv string
	for _, c := range ext.GetConversations() {
		if c.GetFlowClass() == scanitv1.FlowClass_FLOW_CLASS_THIRD_PARTY {
			tv = c.GetId()
		}
	}
	cv, err = operator.Query.GetConversation(ctx, connect.NewRequest(&scanitv1.GetConversationRequest{Id: tv})) // workstation: domains need the operator role
	if err != nil || len(cv.Msg.GetDstDomains()) != 1 || cv.Msg.GetDstDomains()[0] != "router1.teamviewer.com" || cv.Msg.GetConversation().GetDstExternalId() == "" {
		t.Fatalf("external conversation: %v %v", cv, err)
	}

	// --- search
	search := func(q string) string {
		t.Helper()
		resp, err := viewer.Query.Search(ctx, connect.NewRequest(&scanitv1.SearchRequest{SiteId: site.id, Query: q}))
		if err != nil {
			t.Fatalf("Search(%q): %v", q, err)
		}
		var out []string
		for _, hit := range resp.Msg.GetHits() {
			switch {
			case hit.GetDevice() != nil:
				out = append(out, "device:"+hit.GetDevice().GetDisplayName()+"="+hit.GetMatched())
			case hit.GetZone() != nil:
				out = append(out, "zone:"+hit.GetZone().GetName())
			case hit.GetExternal() != nil:
				out = append(out, "external:"+hit.GetMatched())
			}
		}
		return strings.Join(out, " ")
	}
	for q, want := range map[string]string{
		"plc-01":           "device:plc-01=plc-01",
		"00:1b:1b:00:00:2": "device:hmi-01=00:1b:1b:00:00:20",
		"10.20":            "device:fs-01=10.20.0.5",
		"cell":             "zone:cell-a device:sw-cell=sw-cell",
		"github":           "external:140.82.112.3", // matched by AS organisation; the domain is withheld from viewers (a workstation talks to it)
		"github.com":       "",                      // and a withheld domain is not searchable
		"140.82":           "external:140.82.112.3",
		"hirsch":           "device:sw-cell=sw-cell",
		"nothing-here":     "",
		"%":                "",
		"":                 "",
	} {
		if got := search(q); got != want {
			t.Errorf("search %q: got %q, want %q", q, got, want)
		}
	}

	if resp, err := operator.Query.Search(ctx, connect.NewRequest(&scanitv1.SearchRequest{SiteId: site.id, Query: "github.com"})); err != nil ||
		len(resp.Msg.GetHits()) != 1 || resp.Msg.GetHits()[0].GetMatched() != "github.com" || resp.Msg.GetHits()[0].GetExternal().GetDomain() != "github.com" {
		t.Fatalf("operators search and see the domain: %v %v", resp, err)
	}
	// --- merge and split (operator), audited in the same transaction
	if _, err := viewer.Admin.MergeDevices(ctx, connect.NewRequest(&scanitv1.MergeDevicesRequest{KeepId: plc1, MergeId: plc2})); code(err) != connect.CodePermissionDenied {
		t.Fatalf("viewer merged devices: %v", err)
	}
	merged, err := operator.Admin.MergeDevices(ctx, connect.NewRequest(&scanitv1.MergeDevicesRequest{KeepId: plc1, MergeId: plc2, Reason: "same rack"}))
	if err != nil || len(merged.Msg.GetDevice().GetIdentifiers()) != 6 {
		t.Fatalf("merge: %v %v", merged, err)
	}
	if h.count("merge_decisions where action = 'merge' and decided_by = 'local:test-operator' and reason = 'same rack'") != 1 ||
		h.count("audit_log where action = 'MergeDevices' and actor = 'local:test-operator' and target = $1 and detail->>'merged' = $2", plc1, plc2) != 1 {
		t.Fatal("merge not recorded or audited")
	}
	follow, err := viewer.Query.GetDevice(ctx, connect.NewRequest(&scanitv1.GetDeviceRequest{Id: plc2}))
	if err != nil || follow.Msg.GetDevice().GetSummary().GetId() != plc1 {
		t.Fatalf("a merged device id should lead to the survivor: %v %v", follow, err)
	}
	if list("kind:plc", "", 0, "").GetTotal() != 1 {
		t.Fatal("merged device still listed")
	}
	for name, req := range map[string]*scanitv1.MergeDevicesRequest{
		"same device":    {KeepId: plc1, MergeId: plc1},
		"already merged": {KeepId: hmi, MergeId: plc2},
		"missing":        {KeepId: plc1, MergeId: uuid.NewString()},
	} {
		if _, err := operator.Admin.MergeDevices(ctx, connect.NewRequest(req)); err == nil {
			t.Errorf("merge %s accepted", name)
		}
	}
	split, err := operator.Admin.SplitDevice(ctx, connect.NewRequest(&scanitv1.SplitDeviceRequest{DeviceId: plc1, Reason: "two machines", Identifiers: []*scanitv1.Identifier{
		idv(scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, "00-1B-1B-00-00-11"), idv(scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, "192.168.10.11"),
	}}))
	if err != nil || len(split.Msg.GetOriginal().GetIdentifiers()) != 4 || len(split.Msg.GetCreated().GetIdentifiers()) != 2 ||
		split.Msg.GetCreated().GetSummary().GetPrimaryIp() != "192.168.10.11" || split.Msg.GetCreated().GetSummary().GetProvisional() {
		t.Fatalf("split: %v %v", split, err)
	}
	if h.count("merge_decisions where action = 'split'") != 1 || h.count("audit_log where action = 'SplitDevice' and (detail->>'ok')::boolean") != 1 {
		t.Fatal("split not recorded or audited")
	}
	for name, req := range map[string]*scanitv1.SplitDeviceRequest{
		"no identifiers":       {DeviceId: plc1},
		"foreign identifier":   {DeviceId: plc1, Identifiers: []*scanitv1.Identifier{idv(scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, "10.10.1.5")}},
		"everything":           {DeviceId: ws, Identifiers: []*scanitv1.Identifier{idv(scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, "10.10.1.5"), idv(scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, "f8:bc:12:00:00:05"), idv(scanitv1.IdentifierKind_IDENTIFIER_KIND_HOSTNAME, "ws-005")}},
		"malformed identifier": {DeviceId: plc1, Identifiers: []*scanitv1.Identifier{idv(scanitv1.IdentifierKind_IDENTIFIER_KIND_MAC, "zz")}},
	} {
		if _, err := operator.Admin.SplitDevice(ctx, connect.NewRequest(req)); code(err) != connect.CodeInvalidArgument {
			t.Errorf("split %s: %v", name, err)
		}
	}
	if h.count("devices where merged_into is null") != 6 || h.count("merge_decisions") != 2 {
		t.Fatalf("a refused split left traces: %d devices, %d decisions", h.count("devices where merged_into is null"), h.count("merge_decisions"))
	}

	// --- admin validation
	if _, err := admin.Admin.CreateSite(ctx, connect.NewRequest(&scanitv1.CreateSiteRequest{Name: "plant"})); code(err) != connect.CodeAlreadyExists {
		t.Fatalf("duplicate site: %v", err)
	}
	for name, z := range map[string]*scanitv1.Zone{
		"bad cidr":   {SiteId: site.id, Name: "x", Cidrs: []string{"10.0.0.0/33"}},
		"bad purdue": {SiteId: site.id, Name: "x", PurdueLevel: 9},
		"no name":    {SiteId: site.id},
		"no site":    {Name: "x"},
	} {
		if _, err := admin.Admin.UpsertZone(ctx, connect.NewRequest(&scanitv1.UpsertZoneRequest{Zone: z})); code(err) != connect.CodeInvalidArgument {
			t.Errorf("zone with %s: %v", name, err)
		}
	}
	if _, err := admin.Admin.UpsertZone(ctx, connect.NewRequest(&scanitv1.UpsertZoneRequest{Zone: &scanitv1.Zone{SiteId: uuid.NewString(), Name: "x"}})); code(err) != connect.CodeNotFound {
		t.Fatalf("zone in a missing site: %v", err)
	}
	if _, err := admin.Admin.CreateEnrolmentToken(ctx, connect.NewRequest(&scanitv1.CreateEnrolmentTokenRequest{SiteId: site.id, TtlSeconds: 90000, Modes: []scanitv1.CollectorMode{scanitv1.CollectorMode_COLLECTOR_MODE_SCAN}})); code(err) != connect.CodeInvalidArgument {
		t.Fatalf("token ttl: %v", err)
	}
	if _, err := admin.Admin.CreateEnrolmentToken(ctx, connect.NewRequest(&scanitv1.CreateEnrolmentTokenRequest{SiteId: site.id, ZoneId: uuid.NewString(), Modes: []scanitv1.CollectorMode{scanitv1.CollectorMode_COLLECTOR_MODE_SCAN}})); code(err) != connect.CodeNotFound {
		t.Fatalf("token for a missing zone: %v", err)
	}
	// every successful change has exactly one audit row, and no token or secret is in the log
	var dump bytes.Buffer
	rows, err := h.pool.Query(ctx, "select detail::text from audit_log")
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		dump.WriteString(s)
	}
	rows.Close()
	if strings.Contains(dump.String(), testPassword) || strings.Contains(dump.String(), `"token"`) {
		t.Fatal("audit log contains a secret")
	}
	if h.count("audit_log where action = 'CreateSite' and (detail->>'ok')::boolean") != 1 || h.count("audit_log where action = 'UpsertZone' and (detail->>'ok')::boolean") != 3 {
		t.Fatal("admin changes must each have one audit row")
	}
}
