package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/sso"
	"scanit.local/scanit/internal/server/sso/ssotest"
)

// ssoHarness is a scanit server with single sign-on against a fake provider.
func ssoHarness(t *testing.T) (*harness, *ssotest.Provider) {
	t.Helper()
	h := newHarness(t, Config{})
	p := ssotest.New(t, "scanit", "client-secret")
	p.Claims = map[string]any{"sub": "u-alice", "preferred_username": "Alice", "email": "alice@example.com", "name": "Alice A.", "groups": []any{"staff", "scanit-ops"}}
	c, err := sso.New(sso.Config{
		Issuer: p.Issuer, ClientID: "scanit", ClientSecret: "client-secret",
		RedirectURL: h.user.URL + sso.CallbackPath, RoleClaim: "groups", Name: "Example SSO",
		RoleMap:    map[string]string{"scanit-admins": "admin", "scanit-ops": "operator", "staff": "viewer"},
		HTTPClient: p.HTTPClient(), RoleSource: sso.RoleSourceClaim,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.api.cfg.SSO = c // before any request
	return h, p
}

// browser does what a browser does with redirects, without following them
// automatically, so each hop can be checked.
func noFollow(c *userClient) {
	c.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
}

func cookieOf(resp *http.Response, name string) *http.Cookie {
	for _, c := range resp.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func (c *userClient) get(t *testing.T, rawURL string) *http.Response {
	t.Helper()
	resp, err := c.http.Get(rawURL)
	if err != nil {
		t.Fatalf("GET %s: %v", rawURL, err)
	}
	_ = resp.Body.Close()
	return resp
}

// ssoSignIn runs start → provider → callback and returns the callback's
// answer. tamper may change the callback URL.
func ssoSignIn(t *testing.T, h *harness, p *ssotest.Provider, c *userClient, ret string, tamper func(*url.URL)) *http.Response {
	t.Helper()
	noFollow(c)
	start := c.get(t, h.user.URL+"/auth/oidc/start?return="+url.QueryEscape(ret))
	if start.StatusCode != http.StatusFound || !strings.HasPrefix(start.Header.Get("Location"), p.Issuer+"/authorize?") {
		t.Fatalf("start: %s %s", start.Status, start.Header.Get("Location"))
	}
	// the provider: signs the person in and sends the browser back
	idp := p.HTTPClient()
	idp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := idp.Get(start.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	back, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || !strings.HasPrefix(back.String(), h.user.URL+sso.CallbackPath+"?") {
		t.Fatalf("provider redirect: %s %v", resp.Header.Get("Location"), err)
	}
	if tamper != nil {
		tamper(back)
	}
	return c.get(t, back.String())
}

func TestSSOFlow(t *testing.T) {
	ctx := context.Background()
	h, p := ssoHarness(t)

	// the sign-in page learns about single sign-on
	cfgResp, err := h.anonymous().http.Get(h.user.URL + "/auth/config")
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	_ = json.NewDecoder(cfgResp.Body).Decode(&cfg)
	_ = cfgResp.Body.Close()
	if cfg["sso"] != true || cfg["sso_name"] != "Example SSO" || cfg["local_login"] != "all" {
		t.Fatalf("config: %v", cfg)
	}

	// the flow cookie: HttpOnly, Secure, __Host-, Lax, short-lived
	b := h.anonymous()
	noFollow(b)
	start := b.get(t, h.user.URL+"/auth/oidc/start?return=/devices")
	fc := cookieOf(start, SSOFlowCookie)
	if fc == nil || !fc.HttpOnly || !fc.Secure || fc.SameSite != http.SameSiteLaxMode || fc.Path != "/" || fc.MaxAge != 600 || fc.Domain != "" {
		t.Fatalf("flow cookie: %+v", fc)
	}
	if start.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("the redirect must not be cached")
	}

	// the full flow signs in with the same session as a password login
	alice := h.anonymous()
	resp := ssoSignIn(t, h, p, alice, "/devices?site=x&q=a%20b", nil)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/devices?site=x&q=a%20b" {
		t.Fatalf("callback: %s → %s", resp.Status, resp.Header.Get("Location"))
	}
	sc := cookieOf(resp, SessionCookie)
	if sc == nil || !sc.HttpOnly || !sc.Secure || sc.SameSite != http.SameSiteStrictMode || sc.Path != "/" {
		t.Fatalf("session cookie: %+v", sc)
	}
	if fc := cookieOf(resp, SSOFlowCookie); fc == nil || fc.MaxAge >= 0 {
		t.Fatal("the callback must clear the flow cookie")
	}
	me := alice.me()
	if me["subject"] != "oidc:alice" || me["kind"] != "oidc" || me["role"] != "operator" || me["email"] != "alice@example.com" ||
		me["display_name"] != "Alice A." || me["must_change_password"] != false {
		t.Fatalf("me: %v", me)
	}
	if _, err := alice.Admin.ListMergeCandidates(ctx, connect.NewRequest(&scanitv1.ListMergeCandidatesRequest{})); code(err) == connect.CodePermissionDenied || code(err) == connect.CodeUnauthenticated {
		t.Fatalf("operator call: %v", err)
	}
	if h.count("users where subject = 'oidc:alice' and issuer = $1 and oidc_subject = 'u-alice' and password_hash is null", p.Issuer) != 1 ||
		h.count("audit_log where actor = 'oidc:alice' and action = 'oidc-provision'") != 1 ||
		h.count("audit_log where actor = 'oidc:alice' and action = 'login' and detail->>'method' = 'oidc' and (detail->>'ok')::boolean") != 1 {
		t.Fatal("just-in-time provisioning or its audit")
	}

	// an SSO account has no local password and cannot get one
	if resp := h.anonymous().login("alice", "any password at all"); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("password login of an SSO account: %s", resp.Status)
	}
	if _, err := alice.Users.ChangeMyPassword(ctx, connect.NewRequest(&scanitv1.ChangeMyPasswordRequest{CurrentPassword: "x", NewPassword: "a long new password"})); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("ChangeMyPassword for SSO: %v", err)
	}
	if _, err := h.pool.Exec(ctx, "update users set password_hash = 'x' where subject = 'oidc:alice'"); err == nil {
		t.Fatal("the schema must refuse a password on an SSO account")
	}
	admin := h.as("admin")
	aid := userID(t, h, "oidc:alice")
	if _, err := admin.Users.ResetPassword(ctx, connect.NewRequest(&scanitv1.ResetPasswordRequest{Id: aid})); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("reset password of SSO account: %v", err)
	}
	if _, err := admin.Users.UpdateUser(ctx, connect.NewRequest(&scanitv1.UpdateUserRequest{Id: aid, Role: ptr("admin")})); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("role change of SSO account: %v", err)
	}

	// the role is re-evaluated at each sign-in: a change ends the old sessions
	p.Claims["groups"] = []any{"scanit-admins"}
	again := h.anonymous()
	if resp := ssoSignIn(t, h, p, again, "/", nil); resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("second sign-in: %s", resp.Status)
	}
	if again.me()["role"] != "admin" || alice.me() != nil {
		t.Fatal("a new role must apply and end the sessions of the old one")
	}
	if h.count("users where issuer is not null") != 1 || h.count("audit_log where action = 'oidc-role-change' and detail->>'to' = 'admin'") != 1 {
		t.Fatal("same identity, one account; role change audited")
	}

	// RP-initiated logout
	logout := again.post("/auth/logout", nil, map[string]string{CSRFHeader: "1"})
	var lo map[string]string
	_ = json.NewDecoder(logout.Body).Decode(&lo)
	if logout.StatusCode != http.StatusOK || !strings.HasPrefix(lo["end_session_url"], p.Issuer+"/logout?client_id=scanit") || again.me() != nil {
		t.Fatalf("logout: %s %v", logout.Status, lo)
	}
	// a local session logs out without a provider URL
	if resp := admin.post("/auth/logout", nil, map[string]string{CSRFHeader: "1"}); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("local logout: %s", resp.Status)
	}

	// disabled in scanit: the provider's word is not enough
	admin = h.as("admin")
	if _, err := admin.Users.UpdateUser(ctx, connect.NewRequest(&scanitv1.UpdateUserRequest{Id: aid, Disabled: ptr(true)})); err != nil {
		t.Fatal(err)
	}
	if resp := ssoSignIn(t, h, p, h.anonymous(), "/", nil); resp.Header.Get("Location") != "/?sso_error=disabled" || cookieOf(resp, SessionCookie) != nil {
		t.Fatalf("disabled account: %s", resp.Header.Get("Location"))
	}
	if h.count("audit_log where actor = 'oidc:alice' and action = 'login' and detail->>'reason' = 'disabled'") != 1 {
		t.Fatal("refusal of a disabled account not audited")
	}
	if _, err := admin.Users.UpdateUser(ctx, connect.NewRequest(&scanitv1.UpdateUserRequest{Id: aid, Disabled: ptr(false)})); err != nil {
		t.Fatal(err)
	}

	// a second person with the same name gets a distinct account
	p.Claims = map[string]any{"sub": "u-other", "preferred_username": "alice", "groups": "staff"}
	if resp := ssoSignIn(t, h, p, h.anonymous(), "/", nil); resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("namesake: %s", resp.Header.Get("Location"))
	}
	if h.count("users where subject like 'oidc:alice-%' and oidc_subject = 'u-other' and role = 'viewer'") != 1 {
		t.Fatal("a namesake must get its own subject")
	}
}

func TestSSORefusals(t *testing.T) {
	h, p := ssoHarness(t)
	users := func() int { return h.count("users where issuer is not null") }

	// unmapped role: denied, no account, audited
	p.Claims["groups"] = []any{"contractors"}
	resp := ssoSignIn(t, h, p, h.anonymous(), "/", nil)
	if resp.Header.Get("Location") != "/?sso_error=denied" || cookieOf(resp, SessionCookie) != nil || users() != 0 {
		t.Fatalf("unmapped role: %s", resp.Header.Get("Location"))
	}
	if h.count("audit_log where actor = 'oidc:alice' and action = 'login' and detail->>'reason' = 'denied'") != 1 {
		t.Fatal("denied sign-in not audited")
	}
	p.Claims["groups"] = []any{"staff"}

	for _, tc := range []struct {
		name   string
		setup  func()
		tamper func(*url.URL)
		want   string
	}{
		{"bad state", nil, func(u *url.URL) { q := u.Query(); q.Set("state", "forged"); u.RawQuery = q.Encode() }, "flow"},
		{"wrong audience", func() { p.Mutate = func(m map[string]any) { m["aud"] = "other" } }, nil, "failed"},
		{"expired token", func() { p.Mutate = func(m map[string]any) { m["exp"] = time.Now().Add(-time.Hour).Unix() } }, nil, "failed"},
		{"bad nonce", func() { p.Mutate = func(m map[string]any) { m["nonce"] = "forged" } }, nil, "failed"},
		{"provider refused", func() { p.Deny = true }, nil, "refused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p.Mutate, p.Deny = nil, false
			if tc.setup != nil {
				tc.setup()
			}
			resp := ssoSignIn(t, h, p, h.anonymous(), "/", tc.tamper)
			if resp.Header.Get("Location") != "/?sso_error="+tc.want || cookieOf(resp, SessionCookie) != nil {
				t.Fatalf("got %s %s", resp.Status, resp.Header.Get("Location"))
			}
		})
	}
	p.Mutate, p.Deny = nil, false
	if users() != 0 {
		t.Fatal("a refused sign-in must not create an account")
	}

	// a callback without the flow cookie (another browser, or a forged link)
	c := h.anonymous()
	noFollow(c)
	if resp := c.get(t, h.user.URL+sso.CallbackPath+"?code=x&state=y"); resp.Header.Get("Location") != "/?sso_error=flow" {
		t.Fatalf("callback without flow: %s", resp.Header.Get("Location"))
	}

	// login CSRF: the attacker's own callback URL replayed in the victim's
	// browser fails, because the victim holds no (or another) flow cookie
	attacker := h.anonymous()
	noFollow(attacker)
	start := attacker.get(t, h.user.URL+"/auth/oidc/start")
	idp := p.HTTPClient()
	idp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	r, err := idp.Get(start.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	_ = r.Body.Close()
	victim := h.anonymous()
	noFollow(victim)
	victim.get(t, h.user.URL+"/auth/oidc/start") // the victim's own flow
	if resp := victim.get(t, r.Header.Get("Location")); resp.Header.Get("Location") != "/?sso_error=flow" || victim.me() != nil {
		t.Fatalf("login CSRF: %s", resp.Header.Get("Location"))
	}

	// open redirect attempts land on the home page
	for _, ret := range []string{"//evil.example/x", "https://evil.example", "/\\evil.example", "/%2F%2Fevil.example", "javascript:alert(1)", "/auth/logout"} {
		resp := ssoSignIn(t, h, p, h.anonymous(), ret, nil)
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
			t.Errorf("return %q: %s → %s", ret, resp.Status, resp.Header.Get("Location"))
		}
	}
}

// F-58: when the identity provider withdraws a person's role, the existing
// account loses its sessions and known browsers, and the refusal is audited
// with the stable identity (issuer, sub), not only the provider-chosen name.
func TestSSORoleWithdrawnEndsSessions(t *testing.T) {
	h, p := ssoHarness(t)
	alice := h.anonymous()
	if resp := ssoSignIn(t, h, p, alice, "/", nil); resp.StatusCode != http.StatusSeeOther || alice.me() == nil {
		t.Fatalf("sign-in: %s", resp.Status)
	}
	p.Claims["groups"] = []any{"contractors"}
	if resp := ssoSignIn(t, h, p, h.anonymous(), "/", nil); resp.Header.Get("Location") != "/?sso_error=denied" {
		t.Fatalf("withdrawn role: %s", resp.Header.Get("Location"))
	}
	if alice.me() != nil {
		t.Fatal("the session granted under the withdrawn role is still alive")
	}
	if h.count("audit_log where actor = 'oidc:alice' and action = 'oidc-role-withdrawn' and detail->>'role' = 'operator'") != 1 {
		t.Fatal("withdrawal not audited")
	}
	if h.count(`audit_log where action = 'login' and detail->>'reason' = 'denied' and detail->>'issuer' = $1 and detail->>'sub' = 'u-alice'`, p.Issuer) != 1 {
		t.Fatal("the refused sign-in must record issuer and sub")
	}
	// A namesake at the provider with no account: the audit actor says who
	// the provider named, the detail who it really is.
	p.Claims = map[string]any{"sub": "u-mallory", "preferred_username": "alice", "groups": []any{"contractors"}}
	ssoSignIn(t, h, p, h.anonymous(), "/", nil)
	if h.count(`audit_log where action = 'login' and detail->>'sub' = 'u-mallory'`) != 1 || h.count("audit_log where action = 'oidc-role-withdrawn'") != 1 {
		t.Fatal("a namesake's refusal touched the existing account or was not recorded")
	}
}

// F-59: the role refresh at sign-in takes the user administration lock and
// knows about the last admin. Decision: the identity provider is
// authoritative, so a demotion of the last admin applies (recovery is
// `scanit-server admin create-user` on the server host), logged and
// audited as such.
func TestSSODemotionOfTheLastAdmin(t *testing.T) {
	h, p := ssoHarness(t)
	p.Claims["groups"] = []any{"scanit-admins"}
	ssoSignIn(t, h, p, h.anonymous(), "/", nil)
	if h.count("users where role = 'admin' and disabled_at is null") != 1 {
		t.Fatal("setup: one admin")
	}
	p.Claims["groups"] = []any{"staff"}
	if resp := ssoSignIn(t, h, p, h.anonymous(), "/", nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("demoted sign-in: %s", resp.Header.Get("Location"))
	}
	if h.count("users where subject = 'oidc:alice' and role = 'viewer'") != 1 {
		t.Fatal("the demotion applies")
	}
	if h.count("audit_log where actor = 'oidc:alice' and action = 'oidc-last-admin-demoted'") != 1 {
		t.Fatal("demotion of the last admin must be audited")
	}
}

// F-59: with --local-login-admins-only, the last enabled local admin (the
// break-glass account) cannot be disabled or deleted, even though SSO
// admins remain.
func TestLastLocalAdminKeptWithLocalAdminsOnly(t *testing.T) {
	ctx := context.Background()
	h, p := ssoHarness(t)
	h.as("admin")
	h.api.cfg.LocalAdminsOnly, h.api.sessions.LocalAdminsOnly = true, true
	p.Claims["groups"] = []any{"scanit-admins"}
	alice := h.anonymous()
	ssoSignIn(t, h, p, alice, "/", nil)
	local := userID(t, h, "local:test-admin")
	if _, err := alice.Users.UpdateUser(ctx, connect.NewRequest(&scanitv1.UpdateUserRequest{Id: local, Disabled: ptr(true)})); code(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "local admin") {
		t.Fatalf("disable the last local admin: %v", err)
	}
	if _, err := alice.Users.UpdateUser(ctx, connect.NewRequest(&scanitv1.UpdateUserRequest{Id: local, Role: ptr("operator")})); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("demote the last local admin: %v", err)
	}
	if _, err := alice.Users.DeleteUser(ctx, connect.NewRequest(&scanitv1.DeleteUserRequest{Id: local})); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("delete the last local admin: %v", err)
	}
	// Without the flag, SSO admins count.
	h.api.cfg.LocalAdminsOnly = false
	if _, err := alice.Users.UpdateUser(ctx, connect.NewRequest(&scanitv1.UpdateUserRequest{Id: local, Disabled: ptr(true)})); err != nil {
		t.Fatalf("without the flag: %v", err)
	}
}

func TestSSOOffAndThrottled(t *testing.T) {
	h := newHarness(t, Config{})
	c := h.anonymous()
	noFollow(c)
	for _, path := range []string{"/auth/oidc/start", sso.CallbackPath} {
		if resp := c.get(t, h.user.URL+path); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s with SSO off: %s", path, resp.Status)
		}
	}
	h2, _ := ssoHarness(t)
	c = h2.anonymous()
	noFollow(c)
	var last *http.Response
	for range 31 {
		last = c.get(t, h2.user.URL+"/auth/oidc/start")
	}
	if last.Header.Get("Location") != "/?sso_error=busy" {
		t.Fatalf("31st start in a minute: %s", last.Header.Get("Location"))
	}
}
