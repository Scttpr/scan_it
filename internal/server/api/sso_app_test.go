package api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/auth"
	"scanit.local/scanit/internal/server/sso"
	"scanit.local/scanit/internal/server/sso/ssotest"
)

// ssoAppHarness is a scanit server whose single sign-on roles are managed
// in scanit (--oidc-role-source=app), with an optional entry gate.
func ssoAppHarness(t *testing.T, allowed ...string) (*harness, *ssotest.Provider) {
	t.Helper()
	return ssoAppHarnessWith(t, func(c *sso.Config) { c.AllowedGroups = allowed })
}

func ssoAppHarnessWith(t *testing.T, mut func(*sso.Config)) (*harness, *ssotest.Provider) {
	t.Helper()
	h := newHarness(t, Config{})
	p := ssotest.New(t, "scanit", "client-secret")
	p.Claims = map[string]any{"sub": "u-alice", "preferred_username": "Alice", "email": "alice@example.com", "name": "Alice A.", "groups": []any{"staff"}}
	cfg := sso.Config{
		Issuer: p.Issuer, ClientID: "scanit", ClientSecret: "client-secret",
		RedirectURL: h.user.URL + sso.CallbackPath, RoleClaim: "groups", Name: "Example SSO",
		RoleSource: sso.RoleSourceApp, HTTPClient: p.HTTPClient(),
	}
	mut(&cfg)
	c, err := sso.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.api.cfg.SSO = c
	return h, p
}

func authConfig(t *testing.T, c *userClient) map[string]any {
	t.Helper()
	resp, err := c.http.Get(c.h.user.URL + "/auth/config")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return out
}

func listUsers(t *testing.T, admin *userClient) *scanitv1.ListUsersResponse {
	t.Helper()
	res, err := admin.Users.ListUsers(context.Background(), connect.NewRequest(&scanitv1.ListUsersRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	return res.Msg
}

func accountOf(t *testing.T, admin *userClient, subject string) *scanitv1.UserAccount {
	t.Helper()
	for _, u := range listUsers(t, admin).GetUsers() {
		if u.GetSubject() == subject {
			return u
		}
	}
	t.Fatalf("no account %s", subject)
	return nil
}

// A first sign-in creates an account waiting for approval: no role, no
// session, nothing reachable. The browser lands on a fixed page and only a
// display cookie says whose request it is.
func TestSSOAppFirstSignInIsPending(t *testing.T) {
	ctx := context.Background()
	h, p := ssoAppHarness(t)
	alice := h.anonymous()
	resp := ssoSignIn(t, h, p, alice, "/devices", nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/?sso_pending=1" {
		t.Fatalf("callback: %s → %s", resp.Status, resp.Header.Get("Location"))
	}
	if cookieOf(resp, SessionCookie) != nil {
		t.Fatal("a pending account must get no session")
	}
	pc := cookieOf(resp, SSOPendingCookie)
	if pc == nil || !pc.HttpOnly || !pc.Secure || pc.SameSite != http.SameSiteStrictMode || pc.Path != "/" || pc.Domain != "" || pc.MaxAge <= 0 || pc.MaxAge > 3600 {
		t.Fatalf("pending cookie: %+v", pc)
	}
	if h.count("users where subject = 'oidc:alice' and role is null and disabled_at is null and issuer = $1", p.Issuer) != 1 ||
		h.count("audit_log where actor = 'oidc:alice' and action = 'oidc-provision' and (detail->>'pending')::boolean") != 1 ||
		h.count("audit_log where actor = 'oidc:alice' and action = 'login' and detail->>'reason' = 'pending' and not (detail->>'ok')::boolean") != 1 {
		t.Fatal("pending account or its audit")
	}
	cfg := authConfig(t, alice)
	pending, _ := cfg["sso_pending"].(map[string]any)
	if pending["name"] != "Alice" || pending["display_name"] != "Alice A." || cfg["sso_name"] != "Example SSO" {
		t.Fatalf("config of a pending browser: %v", cfg)
	}
	if _, ok := authConfig(t, h.anonymous())["sso_pending"]; ok {
		t.Fatal("another browser must not see the pending request")
	}
	if alice.me() != nil {
		t.Fatal("/auth/me must say not signed in")
	}
	if _, err := alice.Query.ListSites(ctx, connect.NewRequest(&scanitv1.ListSitesRequest{})); code(err) != connect.CodeUnauthenticated {
		t.Fatalf("RPC of a pending browser: %v", err)
	}

	// Signing in again changes nothing until an admin decides.
	again := ssoSignIn(t, h, p, h.anonymous(), "/", nil)
	if again.Header.Get("Location") != "/?sso_pending=1" || cookieOf(again, SessionCookie) != nil || h.count("users where issuer is not null") != 1 {
		t.Fatalf("second sign-in while pending: %s", again.Header.Get("Location"))
	}

	// Sign-out forgets the request in this browser and offers the provider's logout.
	logout := alice.post("/auth/logout", nil, map[string]string{CSRFHeader: "1"})
	var lo map[string]string
	_ = json.NewDecoder(logout.Body).Decode(&lo)
	if logout.StatusCode != http.StatusOK || !strings.HasPrefix(lo["end_session_url"], p.Issuer+"/logout?") {
		t.Fatalf("logout of a pending browser: %s %v", logout.Status, lo)
	}
	if c := cookieOf(logout, SSOPendingCookie); c == nil || c.MaxAge >= 0 {
		t.Fatal("logout must clear the pending cookie")
	}
	if _, ok := authConfig(t, alice)["sso_pending"]; ok {
		t.Fatal("pending state survived the sign-out")
	}
}

// Defence in depth: even a session row for a pending account (a bug, a
// restored backup) passes neither the RPC interceptor nor /auth/me.
func TestSSOAppPendingSessionReachesNothing(t *testing.T) {
	h, p := ssoAppHarness(t)
	ssoSignIn(t, h, p, h.anonymous(), "/", nil)
	token := "pending-session-token-that-should-never-exist"
	sum := sha256.Sum256([]byte(token))
	h.exec("insert into sessions (id_hash, user_id, expires_at) values ($1, $2, now() + interval '1 hour')", sum[:], userID(t, h, "oidc:alice"))
	c := h.anonymous()
	u, err := url.Parse(h.user.URL)
	if err != nil {
		t.Fatal(err)
	}
	c.http.Jar.SetCookies(u, []*http.Cookie{{Name: SessionCookie, Value: token, Path: "/", Secure: true}})
	if c.me() != nil {
		t.Fatal("/auth/me accepted a pending account's session")
	}
	for procedure := range procedureRoles {
		resp := c.post(procedure, map[string]any{}, map[string]string{CSRFHeader: "1", "Connect-Protocol-Version": "1"})
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: %s", procedure, resp.Status)
		}
	}
}

// Approval gives the role; the provider's claims never change it again;
// an admin's role change ends the sessions as for a local account.
func TestSSOAppApproveAndRoleNeverOverwritten(t *testing.T) {
	ctx := context.Background()
	h, p := ssoAppHarness(t)
	ssoSignIn(t, h, p, h.anonymous(), "/", nil)
	admin := h.as("admin")
	list := listUsers(t, admin)
	if list.GetOidcRoleSource() != "app" {
		t.Fatalf("role source %q", list.GetOidcRoleSource())
	}
	acc := accountOf(t, admin, "oidc:alice")
	if !acc.GetPending() || acc.GetRole() != "" || acc.GetDisabled() {
		t.Fatalf("pending account: %+v", acc)
	}
	// name and e-mail still come from the provider
	if _, err := admin.Users.UpdateUser(ctx, connect.NewRequest(&scanitv1.UpdateUserRequest{Id: acc.GetId(), Email: ptr("x@example.com")})); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("e-mail of an SSO account: %v", err)
	}
	if _, err := admin.Users.UpdateUser(ctx, connect.NewRequest(&scanitv1.UpdateUserRequest{Id: acc.GetId(), Role: ptr("root")})); code(err) != connect.CodeInvalidArgument {
		t.Fatalf("unknown role: %v", err)
	}
	res, err := admin.Users.UpdateUser(ctx, connect.NewRequest(&scanitv1.UpdateUserRequest{Id: acc.GetId(), Role: ptr("operator")}))
	if err != nil || res.Msg.GetUser().GetPending() || res.Msg.GetUser().GetRole() != "operator" {
		t.Fatalf("approve: %v %+v", err, res)
	}
	if h.count(`audit_log where actor = 'local:test-admin' and action = 'UpdateUser' and target = 'oidc:alice'
		and (detail->>'approved')::boolean and detail->'role'->>'to' = 'operator'`) != 1 {
		t.Fatal("approval not audited")
	}

	// the claim says admin: ignored, at this and every later sign-in
	p.Claims["groups"] = []any{"scanit-admins"}
	alice := h.anonymous()
	if resp := ssoSignIn(t, h, p, alice, "/devices", nil); resp.Header.Get("Location") != "/devices" || cookieOf(resp, SessionCookie) == nil {
		t.Fatalf("approved sign-in: %s", resp.Header.Get("Location"))
	}
	if me := alice.me(); me == nil || me["role"] != "operator" || me["kind"] != "oidc" {
		t.Fatalf("me: %v", me)
	}
	p.Claims["email"], p.Claims["name"] = "alice@new.example.com", "Alice B."
	alice2 := h.anonymous()
	ssoSignIn(t, h, p, alice2, "/", nil)
	if h.count("users where subject = 'oidc:alice' and role = 'operator' and email = 'alice@new.example.com' and display_name = 'Alice B.'") != 1 {
		t.Fatal("the role must stay, the profile follow the provider")
	}
	if alice.me() == nil || h.count("audit_log where action = 'oidc-role-change'") != 0 {
		t.Fatal("a sign-in must neither change the role nor end other sessions")
	}

	// the admin changes the role: the sessions and known browsers go
	if _, err := admin.Users.UpdateUser(ctx, connect.NewRequest(&scanitv1.UpdateUserRequest{Id: acc.GetId(), Role: ptr("viewer")})); err != nil {
		t.Fatal(err)
	}
	if alice.me() != nil || alice2.me() != nil {
		t.Fatal("a role change must end the account's sessions")
	}
	viewer := h.anonymous()
	ssoSignIn(t, h, p, viewer, "/", nil)
	if me := viewer.me(); me == nil || me["role"] != "viewer" {
		t.Fatalf("after the change: %v", me)
	}
}

// Rejection disables the request: the person stays out, the account is
// kept so they do not reappear in the queue. Deleting instead lets the
// next sign-in ask again.
func TestSSOAppReject(t *testing.T) {
	ctx := context.Background()
	h, p := ssoAppHarness(t)
	ssoSignIn(t, h, p, h.anonymous(), "/", nil)
	admin := h.as("admin")
	id := userID(t, h, "oidc:alice")
	res, err := admin.Users.UpdateUser(ctx, connect.NewRequest(&scanitv1.UpdateUserRequest{Id: id, Disabled: ptr(true)}))
	if err != nil || !res.Msg.GetUser().GetPending() || !res.Msg.GetUser().GetDisabled() {
		t.Fatalf("reject: %v %+v", err, res)
	}
	if h.count("audit_log where action = 'UpdateUser' and target = 'oidc:alice' and (detail->>'rejected')::boolean") != 1 {
		t.Fatal("rejection not audited")
	}
	resp := ssoSignIn(t, h, p, h.anonymous(), "/", nil)
	if resp.Header.Get("Location") != "/?sso_error=disabled" || cookieOf(resp, SessionCookie) != nil || cookieOf(resp, SSOPendingCookie) != nil {
		t.Fatalf("rejected sign-in: %s", resp.Header.Get("Location"))
	}
	// enabling a rejected request puts it back in the queue (still no role)
	if _, err := admin.Users.UpdateUser(ctx, connect.NewRequest(&scanitv1.UpdateUserRequest{Id: id, Disabled: ptr(false)})); err != nil {
		t.Fatal(err)
	}
	if a := accountOf(t, admin, "oidc:alice"); !a.GetPending() || a.GetDisabled() {
		t.Fatalf("enabled rejected account: %+v", a)
	}
	if _, err := admin.Users.DeleteUser(ctx, connect.NewRequest(&scanitv1.DeleteUserRequest{Id: id})); err != nil {
		t.Fatal(err)
	}
	if resp := ssoSignIn(t, h, p, h.anonymous(), "/", nil); resp.Header.Get("Location") != "/?sso_pending=1" ||
		h.count("users where subject = 'oidc:alice' and role is null") != 1 {
		t.Fatalf("deleted then signed in: %s", resp.Header.Get("Location"))
	}
}

// The entry gate decides who may ask: an outsider is refused and gets no
// account; a member who leaves the allowed groups loses what they had.
func TestSSOAppEntryGate(t *testing.T) {
	ctx := context.Background()
	h, p := ssoAppHarness(t, "scanit-users")
	p.Claims["groups"] = []any{"contractors"}
	resp := ssoSignIn(t, h, p, h.anonymous(), "/", nil)
	if resp.Header.Get("Location") != "/?sso_error=denied" || cookieOf(resp, SSOPendingCookie) != nil || h.count("users where issuer is not null") != 0 {
		t.Fatalf("outsider: %s", resp.Header.Get("Location"))
	}
	if h.count("audit_log where action = 'login' and detail->>'reason' = 'denied' and detail->>'sub' = 'u-alice'") != 1 {
		t.Fatal("refusal at the gate not audited")
	}

	p.Claims["groups"] = []any{"scanit-users"}
	if resp := ssoSignIn(t, h, p, h.anonymous(), "/", nil); resp.Header.Get("Location") != "/?sso_pending=1" {
		t.Fatalf("member: %s", resp.Header.Get("Location"))
	}
	admin := h.as("admin")
	if _, err := admin.Users.UpdateUser(ctx, connect.NewRequest(&scanitv1.UpdateUserRequest{Id: userID(t, h, "oidc:alice"), Role: ptr("viewer")})); err != nil {
		t.Fatal(err)
	}
	alice := h.anonymous()
	ssoSignIn(t, h, p, alice, "/", nil)
	if alice.me() == nil {
		t.Fatal("approved member cannot sign in")
	}
	// withdrawn at the provider: the next sign-in is refused and ends the old sessions
	p.Claims["groups"] = []any{"former-staff"}
	if resp := ssoSignIn(t, h, p, h.anonymous(), "/", nil); resp.Header.Get("Location") != "/?sso_error=denied" {
		t.Fatalf("withdrawn: %s", resp.Header.Get("Location"))
	}
	if alice.me() != nil {
		t.Fatal("the session of a person outside the gate is still alive")
	}
	if h.count("audit_log where actor = 'oidc:alice' and action = 'oidc-role-withdrawn' and detail->>'role' = 'viewer'") != 1 {
		t.Fatal("withdrawal not audited")
	}
	if h.count("users where subject = 'oidc:alice' and role = 'viewer'") != 1 {
		t.Fatal("the role is kept for when the person comes back")
	}
}

// The last-admin and acting-admin rules hold for app-managed SSO admins,
// also when two admins demote each other at the same time.
func TestSSOAppLastAdminAndRace(t *testing.T) {
	ctx := context.Background()
	h, p := ssoAppHarness(t)
	ssoSignIn(t, h, p, h.anonymous(), "/", nil)
	local := h.as("admin")
	aliceID, localID := userID(t, h, "oidc:alice"), userID(t, h, "local:test-admin")
	if _, err := local.Users.UpdateUser(ctx, connect.NewRequest(&scanitv1.UpdateUserRequest{Id: aliceID, Role: ptr("admin")})); err != nil {
		t.Fatal(err)
	}
	alice := h.anonymous()
	ssoSignIn(t, h, p, alice, "/", nil)
	if _, err := alice.Users.UpdateUser(ctx, connect.NewRequest(&scanitv1.UpdateUserRequest{Id: aliceID, Role: ptr("viewer")})); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("own role: %v", err)
	}
	for range 5 {
		var wg sync.WaitGroup
		errs := make([]error, 2)
		for i, tc := range []struct {
			c  *userClient
			id string
		}{{alice, localID}, {local, aliceID}} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, errs[i] = tc.c.Users.UpdateUser(ctx, connect.NewRequest(&scanitv1.UpdateUserRequest{Id: tc.id, Role: ptr("viewer")}))
			}()
		}
		wg.Wait()
		if h.count("users where role = 'admin' and disabled_at is null") != 1 || (errs[0] == nil) == (errs[1] == nil) {
			t.Fatalf("mutual demotion: %v / %v", errs[0], errs[1])
		}
		// put both back for the next round, through the server host's recovery path
		for _, s := range []string{"local:test-admin", "oidc:alice"} {
			if _, err := auth.SetRole(ctx, h.pool, s, auth.RoleAdmin); err != nil {
				t.Fatal(err)
			}
		}
		local, alice = h.as("admin"), h.anonymous()
		ssoSignIn(t, h, p, alice, "/", nil)
	}
	// the last admin cannot be demoted, disabled or deleted
	if _, err := local.Users.UpdateUser(ctx, connect.NewRequest(&scanitv1.UpdateUserRequest{Id: aliceID, Role: ptr("viewer")})); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Users.ListUsers(ctx, connect.NewRequest(&scanitv1.ListUsersRequest{})); code(err) != connect.CodeUnauthenticated {
		t.Fatalf("a demoted admin's session must have ended: %v", err)
	}
	for _, req := range []*scanitv1.UpdateUserRequest{{Id: localID, Role: ptr("viewer")}, {Id: localID, Disabled: ptr(true)}} {
		if _, err := local.Users.UpdateUser(ctx, connect.NewRequest(req)); code(err) != connect.CodeFailedPrecondition {
			t.Fatalf("last admin: %v", err)
		}
	}
}

// The recovery path on the server host: auth.SetRole approves or changes
// an SSO account, refuses unknown accounts and roles, keeps the last
// admin, ends sessions and is audited.
func TestSetRoleRecovery(t *testing.T) {
	ctx := context.Background()
	h, p := ssoAppHarness(t)
	ssoSignIn(t, h, p, h.anonymous(), "/", nil)
	if _, err := auth.SetRole(ctx, h.pool, "oidc:nobody", auth.RoleAdmin); err == nil {
		t.Fatal("unknown account accepted")
	}
	if _, err := auth.SetRole(ctx, h.pool, "oidc:alice", "root"); err == nil {
		t.Fatal("unknown role accepted")
	}
	old, err := auth.SetRole(ctx, h.pool, "oidc:alice", auth.RoleAdmin)
	if err != nil || old != "" {
		t.Fatalf("approve from the CLI: %q %v", old, err)
	}
	if h.count("audit_log where actor = 'cli' and action = 'set-role' and target = 'oidc:alice' and detail->>'to' = 'admin'") != 1 {
		t.Fatal("set-role not audited")
	}
	alice := h.anonymous()
	ssoSignIn(t, h, p, alice, "/", nil)
	if me := alice.me(); me == nil || me["role"] != "admin" {
		t.Fatalf("approved admin: %v", me)
	}
	if _, err := auth.SetRole(ctx, h.pool, "oidc:alice", auth.RoleViewer); err == nil || !strings.Contains(err.Error(), "last") {
		t.Fatalf("demoting the last admin: %v", err)
	}
	// a disabled (rejected) account is enabled again: break-glass, like create-user
	h.exec("update users set disabled_at = now() where subject = 'oidc:alice'")
	h.as("admin")
	if _, err := auth.SetRole(ctx, h.pool, "oidc:alice", auth.RoleOperator); err != nil {
		t.Fatal(err)
	}
	if alice.me() != nil || h.count("users where subject = 'oidc:alice' and role = 'operator' and disabled_at is null") != 1 {
		t.Fatal("set-role must enable the account and end its sessions")
	}
}

// Switching an existing deployment between role sources: claim → app keeps
// every role (now managed here); app → claim takes roles from the claim at
// the next sign-in, pending accounts included.
func TestSSORoleSourceSwitch(t *testing.T) {
	h, p := ssoHarness(t) // claim mode
	p.Claims["groups"] = []any{"scanit-ops"}
	ssoSignIn(t, h, p, h.anonymous(), "/", nil)
	if h.count("users where subject = 'oidc:alice' and role = 'operator'") != 1 {
		t.Fatal("setup")
	}
	app, err := sso.New(sso.Config{
		Issuer: p.Issuer, ClientID: "scanit", ClientSecret: "client-secret",
		RedirectURL: h.user.URL + sso.CallbackPath, RoleClaim: "groups", HTTPClient: p.HTTPClient(),
	})
	if err != nil {
		t.Fatal(err)
	}
	claim := h.api.cfg.SSO
	h.api.cfg.SSO = app
	p.Claims["groups"] = []any{"staff"}
	alice := h.anonymous()
	ssoSignIn(t, h, p, alice, "/", nil)
	if me := alice.me(); me == nil || me["role"] != "operator" {
		t.Fatalf("claim → app keeps the role: %v", me)
	}
	// a request made in app mode, then back to claim mode
	p.Claims = map[string]any{"sub": "u-bob", "preferred_username": "bob", "groups": []any{"staff"}}
	ssoSignIn(t, h, p, h.anonymous(), "/", nil)
	if h.count("users where subject = 'oidc:bob' and role is null") != 1 {
		t.Fatal("app mode: bob pending")
	}
	h.api.cfg.SSO = claim
	bob := h.anonymous()
	ssoSignIn(t, h, p, bob, "/", nil)
	if me := bob.me(); me == nil || me["role"] != "viewer" {
		t.Fatalf("app → claim: the claim decides: %v", me)
	}
}

// A provider that lets anyone sign up cannot fill the users table: past a
// bound, new requests are refused (existing accounts are unaffected).
func TestSSOAppPendingQueueIsBounded(t *testing.T) {
	h, p := ssoAppHarnessWith(t, func(c *sso.Config) { c.MaxPending = 2 })
	for i, sub := range []string{"u-1", "u-2", "u-3"} {
		p.Claims = map[string]any{"sub": sub, "preferred_username": sub}
		resp := ssoSignIn(t, h, p, h.anonymous(), "/", nil)
		want := "/?sso_pending=1"
		if i == 2 {
			want = "/?sso_error=queue"
		}
		if resp.Header.Get("Location") != want {
			t.Fatalf("%s: %s", sub, resp.Header.Get("Location"))
		}
	}
	if h.count("users where role is null") != 2 || h.count("audit_log where action = 'login' and detail->>'reason' = 'queue-full'") != 1 {
		t.Fatal("the queue bound must hold and its refusals be audited")
	}
	// an existing pending account still gets its page
	p.Claims = map[string]any{"sub": "u-1", "preferred_username": "u-1"}
	if resp := ssoSignIn(t, h, p, h.anonymous(), "/", nil); resp.Header.Get("Location") != "/?sso_pending=1" {
		t.Fatalf("existing request: %s", resp.Header.Get("Location"))
	}
}

// Review REV-1: rejected requests (kept, disabled) do not count against the
// bound, so rejecting a flood frees the queue for legitimate requests.
func TestRevRejectedStillCountAgainstBound(t *testing.T) {
	ctx := context.Background()
	h, p := ssoAppHarnessWith(t, func(c *sso.Config) { c.MaxPending = 2 })
	for _, sub := range []string{"spam-1", "spam-2"} {
		p.Claims = map[string]any{"sub": sub, "preferred_username": sub}
		ssoSignIn(t, h, p, h.anonymous(), "/", nil)
	}
	p.Claims = map[string]any{"sub": "legit", "preferred_username": "legit"}
	if resp := ssoSignIn(t, h, p, h.anonymous(), "/", nil); resp.Header.Get("Location") != "/?sso_error=queue" {
		t.Fatalf("setup: the queue should be full: %s", resp.Header.Get("Location"))
	}
	admin := h.as("admin")
	for _, s := range []string{"oidc:spam-1", "oidc:spam-2"} {
		if _, err := admin.Users.UpdateUser(ctx, connect.NewRequest(&scanitv1.UpdateUserRequest{Id: userID(t, h, s), Disabled: ptr(true)})); err != nil {
			t.Fatal(err)
		}
	}
	if resp := ssoSignIn(t, h, p, h.anonymous(), "/", nil); resp.Header.Get("Location") != "/?sso_pending=1" {
		t.Fatalf("rejected requests still fill the bound: %s", resp.Header.Get("Location"))
	}
}

// Review REV-2: in claim mode a withdrawn role is cleared (the account
// becomes role-less), so switching to app mode does not give it back; the
// next claim-mode sign-in still maps the role from the claim.
func TestRevClaimToAppResurrectsWithdrawnRole(t *testing.T) {
	h, p := ssoHarness(t) // claim mode
	h.as("admin")         // a local admin stays
	p.Claims["groups"] = []any{"scanit-admins"}
	alice := h.anonymous()
	ssoSignIn(t, h, p, alice, "/", nil)
	if me := alice.me(); me == nil || me["role"] != "admin" {
		t.Fatalf("setup: %v", me)
	}
	p.Claims["groups"] = []any{"former-staff"}
	if resp := ssoSignIn(t, h, p, h.anonymous(), "/", nil); resp.Header.Get("Location") != "/?sso_error=denied" {
		t.Fatalf("withdrawn: %s", resp.Header.Get("Location"))
	}
	if h.count("users where subject = 'oidc:alice' and role is null") != 1 ||
		h.count("audit_log where action = 'oidc-role-withdrawn' and detail->>'role' = 'admin' and (detail->>'cleared')::boolean") != 1 {
		t.Fatal("a withdrawn role must be cleared, and the old role audited")
	}
	// the Users page shows the account honestly: no role
	if a := accountOf(t, h.as("admin"), "oidc:alice"); a.GetRole() != "" || !a.GetPending() {
		t.Fatalf("withdrawn account listed as %+v", a)
	}
	// claim → app: no role comes back
	app, err := sso.New(sso.Config{
		Issuer: p.Issuer, ClientID: "scanit", ClientSecret: "client-secret",
		RedirectURL: h.user.URL + sso.CallbackPath, RoleClaim: "groups", HTTPClient: p.HTTPClient(),
	})
	if err != nil {
		t.Fatal(err)
	}
	claim := h.api.cfg.SSO
	h.api.cfg.SSO = app
	back := h.anonymous()
	if resp := ssoSignIn(t, h, p, back, "/", nil); resp.Header.Get("Location") != "/?sso_pending=1" || back.me() != nil {
		t.Fatalf("withdrawn ex-admin after claim → app: %s %v", resp.Header.Get("Location"), back.me())
	}
	// back in claim mode, the claim maps the role again as before
	h.api.cfg.SSO = claim
	p.Claims["groups"] = []any{"scanit-ops"}
	again := h.anonymous()
	ssoSignIn(t, h, p, again, "/", nil)
	if me := again.me(); me == nil || me["role"] != "operator" {
		t.Fatalf("claim mode re-maps: %v", me)
	}
}

// Review REV-3: a waiting (or refused) sign-in in a browser that holds
// another account's session ends that session (shared machine), and the
// pending page is what the browser then shows.
func TestRevPendingKeepsOtherSession(t *testing.T) {
	h, p := ssoAppHarness(t, "staff")
	p.Claims = map[string]any{"sub": "u-bob", "preferred_username": "bob", "groups": []any{"staff"}}
	ssoSignIn(t, h, p, h.anonymous(), "/", nil)
	if _, err := auth.SetRole(context.Background(), h.pool, "oidc:bob", auth.RoleOperator); err != nil {
		t.Fatal(err)
	}
	c := h.anonymous()
	ssoSignIn(t, h, p, c, "/", nil)
	if c.me() == nil {
		t.Fatal("bob not signed in")
	}
	p.Claims = map[string]any{"sub": "u-carol", "preferred_username": "carol", "groups": []any{"staff"}}
	resp := ssoSignIn(t, h, p, c, "/", nil)
	if resp.Header.Get("Location") != "/?sso_pending=1" {
		t.Fatalf("carol: %s", resp.Header.Get("Location"))
	}
	if sc := cookieOf(resp, SessionCookie); sc == nil || sc.MaxAge >= 0 {
		t.Fatal("the other account's session cookie must be cleared")
	}
	if c.me() != nil || h.count("audit_log where actor = 'oidc:bob' and action = 'logout'") != 1 {
		t.Fatal("bob's session must be revoked (and the sign-out audited)")
	}
	// the same for a refusal at the gate
	ssoSignIn(t, h, p, c, "/", nil) // carol again: pending, nothing to end
	p.Claims = map[string]any{"sub": "u-bob", "preferred_username": "bob", "groups": []any{"staff"}}
	ssoSignIn(t, h, p, c, "/", nil)
	if c.me() == nil {
		t.Fatal("bob signs in again")
	}
	p.Claims = map[string]any{"sub": "u-dave", "preferred_username": "dave", "groups": []any{"outsiders"}}
	if resp := ssoSignIn(t, h, p, c, "/", nil); resp.Header.Get("Location") != "/?sso_error=denied" || c.me() != nil {
		t.Fatalf("a refusal kept another account's session: %s", resp.Header.Get("Location"))
	}
}

// Review REV-4: a forged pending cookie is echoed only as JSON data, never
// gives a session.
func TestRevForgedPendingCookie(t *testing.T) {
	h, _ := ssoAppHarness(t)
	c := h.anonymous()
	u, _ := url.Parse(h.user.URL)
	c.http.Jar.SetCookies(u, []*http.Cookie{{Name: SSOPendingCookie, Value: "eyJuYW1lIjoiPGltZyBzcmM9eCBvbmVycm9yPWFsZXJ0KDEpPiIsImRpc3BsYXlfbmFtZSI6IjxzY3JpcHQ-YWxlcnQoMSk8L3NjcmlwdD4ifQ", Path: "/", Secure: true}})
	resp, err := c.http.Get(h.user.URL + "/auth/config")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.Header.Get("Content-Type") != "application/json" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("config served as %s", resp.Header.Get("Content-Type"))
	}
	if c.me() != nil {
		t.Error("a pending cookie gave a session")
	}
}

// Review note 5: a rejected request (pending and disabled) cannot be given
// a role while disabled: enabling it first puts it back in the queue.
func TestSSOAppNoRoleForRejectedRequest(t *testing.T) {
	ctx := context.Background()
	h, p := ssoAppHarness(t)
	ssoSignIn(t, h, p, h.anonymous(), "/", nil)
	admin := h.as("admin")
	id := userID(t, h, "oidc:alice")
	if _, err := admin.Users.UpdateUser(ctx, connect.NewRequest(&scanitv1.UpdateUserRequest{Id: id, Disabled: ptr(true)})); err != nil {
		t.Fatal(err)
	}
	for _, req := range []*scanitv1.UpdateUserRequest{{Id: id, Role: ptr("viewer")}, {Id: id, Role: ptr("viewer"), Disabled: ptr(false)}} {
		if _, err := admin.Users.UpdateUser(ctx, connect.NewRequest(req)); code(err) != connect.CodeFailedPrecondition {
			t.Fatalf("role for a rejected request: %v", err)
		}
	}
	if h.count("users where subject = 'oidc:alice' and role is null and disabled_at is not null") != 1 {
		t.Fatal("the rejected request changed")
	}
}
