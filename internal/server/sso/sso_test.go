package sso_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"scanit.local/scanit/internal/server/sso"
	"scanit.local/scanit/internal/server/sso/ssotest"
)

func TestSafeReturn(t *testing.T) {
	for in, want := range map[string]string{
		"":                              "/",
		"/":                             "/",
		"/devices":                      "/devices",
		"/devices?site=a&q=b%20c":       "/devices?site=a&q=b%20c",
		"/map#frag":                     "/map",
		"//evil.example":                "/",
		"///evil.example":               "/",
		"/\\evil.example":               "/",
		"\\\\evil.example":              "/",
		"https://evil.example/":         "/",
		"http:/evil.example":            "/",
		"javascript:alert(1)":           "/",
		"evil.example":                  "/",
		"/%2F%2Fevil.example":           "/",
		"/%2fevil.example":              "/", // decodes to //evil.example
		"/a\r\nLocation: x":             "/",
		"/a\tb":                         "/",
		"/auth/oidc/start?return=/x":    "/",
		"/auth/logout":                  "/",
		"/" + strings.Repeat("a", 3000): "/",
	} {
		if got := sso.SafeReturn(in); got != want {
			t.Errorf("SafeReturn(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseRoleMapAndValidate(t *testing.T) {
	m, err := sso.ParseRoleMap(" scanit-admins=admin, ops=operator,cn=staff=viewer, ")
	if err != nil || len(m) != 3 || m["scanit-admins"] != "admin" || m["ops"] != "operator" || m["cn=staff"] != "viewer" {
		t.Fatalf("ParseRoleMap: %v %v", m, err)
	}
	for _, bad := range []string{"admins", "=admin", "x=root"} {
		if _, err := sso.ParseRoleMap(bad); err == nil {
			t.Errorf("ParseRoleMap(%q) accepted", bad)
		}
	}
	good := sso.Config{
		Issuer: "https://idp.example.com/realms/x", ClientID: "scanit", ClientSecret: "s",
		RedirectURL: "https://scanit.example.com/auth/oidc/callback", RoleClaim: "groups",
		RoleMap: map[string]string{"a": "admin"}, RoleSource: sso.RoleSourceClaim,
	}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*sso.Config){
		"http issuer":          func(c *sso.Config) { c.Issuer = "http://idp.example.com" },
		"no client id":         func(c *sso.Config) { c.ClientID = "" },
		"no secret":            func(c *sso.Config) { c.ClientSecret = "" },
		"redirect not https":   func(c *sso.Config) { c.RedirectURL = "http://scanit.example.com/auth/oidc/callback" },
		"redirect wrong path":  func(c *sso.Config) { c.RedirectURL = "https://scanit.example.com/callback" },
		"default admin":        func(c *sso.Config) { c.DefaultRole = "admin" },
		"unknown default":      func(c *sso.Config) { c.DefaultRole = "root" },
		"nobody could sign in": func(c *sso.Config) { c.RoleMap = nil },
		"bad map role":         func(c *sso.Config) { c.RoleMap = map[string]string{"a": "root"} },
	} {
		c := good
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestFlowCookie(t *testing.T) {
	f := sso.Flow{State: strings.Repeat("s", 43), Nonce: strings.Repeat("n", 43), Verifier: strings.Repeat("v", 43), Return: "/devices?x=1"}
	got, ok := sso.DecodeFlow(f.Encode())
	if !ok || got != f {
		t.Fatalf("round trip: %+v %v", got, ok)
	}
	for _, bad := range []string{"", "a.b.c.d", f.Encode() + ".x", strings.Repeat("x", 5000)} {
		if _, ok := sso.DecodeFlow(bad); ok {
			t.Errorf("DecodeFlow(%q) accepted", bad)
		}
	}
	// a return path planted in the cookie is checked again
	f.Return = "//evil.example"
	if got, _ := sso.DecodeFlow(f.Encode()); got.Return != "/" {
		t.Fatalf("return path from cookie not checked: %q", got.Return)
	}
}

func newClient(t *testing.T, p *ssotest.Provider, mut func(*sso.Config)) *sso.Client {
	t.Helper()
	cfg := sso.Config{
		Issuer: p.Issuer, ClientID: p.ClientID, ClientSecret: p.ClientSecret,
		RedirectURL: "https://scanit.example.com/auth/oidc/callback", RoleClaim: "groups",
		RoleMap:    map[string]string{"scanit-admins": "admin", "scanit-ops": "operator", "staff": "viewer"},
		HTTPClient: p.HTTPClient(), RoleSource: sso.RoleSourceClaim,
	}
	if mut != nil {
		mut(&cfg)
	}
	c, err := sso.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// signIn runs Start, the provider's authorization endpoint and returns the
// callback query the browser would bring back.
func signIn(t *testing.T, p *ssotest.Provider, c *sso.Client) (sso.Flow, url.Values) {
	t.Helper()
	authURL, flow, err := c.Start(context.Background(), "/devices")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(authURL)
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("nonce") != flow.Nonce || q.Get("state") != flow.State ||
		!strings.Contains(q.Get("scope"), "openid") {
		t.Fatalf("authorization request lacks PKCE, nonce, state or openid: %s", authURL)
	}
	hc := p.HTTPClient()
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	back, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || resp.StatusCode != http.StatusFound {
		t.Fatalf("authorize: %s %v", resp.Status, err)
	}
	return flow, back.Query()
}

func TestFinish(t *testing.T) {
	ctx := context.Background()
	p := ssotest.New(t, "scanit", "client-secret")
	p.Claims = map[string]any{"sub": "u-123", "preferred_username": "Alice", "email": "alice@example.com", "name": "Alice A.", "groups": []any{"staff", "scanit-ops"}}
	c := newClient(t, p, nil)

	flow, q := signIn(t, p, c)
	res, err := c.Finish(ctx, flow, q)
	if err != nil {
		t.Fatal(err)
	}
	if res.Role != "operator" || res.Identity.Subject != "u-123" || res.Identity.Issuer != p.Issuer || res.Identity.Name != "Alice" ||
		res.Identity.Email != "alice@example.com" || res.Identity.DisplayName != "Alice A." {
		t.Fatalf("result: %+v", res)
	}
	if flow.Return != "/devices" {
		t.Fatalf("return path %q", flow.Return)
	}
	// a code is used once
	if _, err := c.Finish(ctx, flow, q); !errors.Is(err, sso.ErrToken) {
		t.Fatalf("code replay: %v", err)
	}

	cases := []struct {
		name  string
		setup func()
		tweak func(sso.Flow, url.Values) (sso.Flow, url.Values)
		want  error
	}{
		{"bad state", nil, func(f sso.Flow, q url.Values) (sso.Flow, url.Values) { q.Set("state", "x"+f.State); return f, q }, sso.ErrFlow},
		{"no state", nil, func(f sso.Flow, q url.Values) (sso.Flow, url.Values) { q.Del("state"); return f, q }, sso.ErrFlow},
		{"flow of another sign-in", nil, func(_ sso.Flow, q url.Values) (sso.Flow, url.Values) { return sso.Flow{}, q }, sso.ErrFlow},
		{"no code", nil, func(f sso.Flow, q url.Values) (sso.Flow, url.Values) { q.Del("code"); return f, q }, sso.ErrFlow},
		{"wrong PKCE verifier", nil, func(f sso.Flow, q url.Values) (sso.Flow, url.Values) {
			f.Verifier = strings.Repeat("A", 43)
			return f, q
		}, sso.ErrToken},
		{"bad nonce", nil, func(f sso.Flow, q url.Values) (sso.Flow, url.Values) { f.Nonce = strings.Repeat("B", 43); return f, q }, sso.ErrToken},
		{"nonce replaced by the provider", func() { p.Mutate = func(m map[string]any) { m["nonce"] = "other" } }, nil, sso.ErrToken},
		{"wrong audience", func() { p.Mutate = func(m map[string]any) { m["aud"] = "another-app" } }, nil, sso.ErrToken},
		{"several audiences, azp another client", func() {
			p.Mutate = func(m map[string]any) { m["aud"] = []any{"scanit", "another-app"}; m["azp"] = "another-app" }
		}, nil, sso.ErrToken},
		{"several audiences, no azp", func() { p.Mutate = func(m map[string]any) { m["aud"] = []any{"scanit", "another-app"} } }, nil, sso.ErrToken},
		{"wrong issuer", func() { p.Mutate = func(m map[string]any) { m["iss"] = "https://evil.example" } }, nil, sso.ErrToken},
		{"expired", func() {
			p.Mutate = func(m map[string]any) { m["exp"] = time.Now().Add(-time.Minute).Unix() }
		}, nil, sso.ErrToken},
		{"signed with an unknown key", func() { p.SignWithOtherKey = true }, nil, sso.ErrToken},
		{"provider refused", func() { p.Deny = true }, nil, sso.ErrProviderRefused},
		{"unmapped role", func() { p.Mutate = func(m map[string]any) { m["groups"] = []any{"contractors"} } }, nil, sso.ErrNoRole},
		{"no role claim", func() { p.Mutate = func(m map[string]any) { delete(m, "groups") } }, nil, sso.ErrNoRole},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p.Mutate, p.SignWithOtherKey, p.Deny = nil, false, false
			if tc.setup != nil {
				tc.setup()
			}
			f, q := signIn(t, p, c)
			if tc.tweak != nil {
				f, q = tc.tweak(f, q)
			}
			if _, err := c.Finish(ctx, f, q); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	p.Mutate, p.SignWithOtherKey, p.Deny = nil, false, false

	// several audiences with azp = this client is accepted
	p.Mutate = func(m map[string]any) { m["aud"] = []any{"scanit", "another-app"}; m["azp"] = "scanit" }
	f, q := signIn(t, p, c)
	if _, err := c.Finish(ctx, f, q); err != nil {
		t.Fatalf("azp = client: %v", err)
	}
	p.Mutate = nil

	// a wrong client secret fails the exchange
	bad := newClient(t, p, func(c *sso.Config) { c.ClientSecret = "wrong" })
	f, q = signIn(t, p, bad)
	if _, err := bad.Finish(ctx, f, q); !errors.Is(err, sso.ErrToken) {
		t.Fatalf("wrong secret: %v", err)
	}

	// default role when nothing matches
	def := newClient(t, p, func(c *sso.Config) { c.DefaultRole = "viewer" })
	p.Mutate = func(m map[string]any) { m["groups"] = "contractors" }
	f, q = signIn(t, p, def)
	if res, err := def.Finish(ctx, f, q); err != nil || res.Role != "viewer" {
		t.Fatalf("default role: %+v %v", res, err)
	}
	p.Mutate = nil

	if !strings.HasPrefix(c.EndSessionURL(), p.Issuer+"/logout?client_id=scanit") {
		t.Fatalf("end session URL %q", c.EndSessionURL())
	}
}

func TestMapRole(t *testing.T) {
	p := ssotest.New(t, "scanit", "s")
	c := newClient(t, p, func(c *sso.Config) { c.RoleClaim = "realm_access.roles" })
	for _, tc := range []struct {
		claims map[string]any
		want   string
	}{
		{map[string]any{"realm_access": map[string]any{"roles": []any{"staff", "scanit-admins", 7}}}, "admin"},
		{map[string]any{"realm_access": map[string]any{"roles": "scanit-ops"}}, "operator"},
		{map[string]any{"realm_access": "scanit-admins"}, ""},
		{map[string]any{"groups": []any{"scanit-admins"}}, ""},
		{map[string]any{}, ""},
	} {
		if got := c.MapRole(tc.claims); got != tc.want {
			t.Errorf("MapRole(%v) = %q, want %q", tc.claims, got, tc.want)
		}
	}
}

func TestDiscoveryIsRetried(t *testing.T) {
	p := ssotest.New(t, "scanit", "s")
	c := newClient(t, p, nil)
	p.Server.Close()
	if err := c.Discover(context.Background()); !errors.Is(err, sso.ErrUnavailable) {
		t.Fatalf("provider down: %v", err)
	}
	// within the retry delay the provider is not asked again
	if err := c.Discover(context.Background()); !errors.Is(err, sso.ErrUnavailable) {
		t.Fatal("expected the cached failure")
	}
}

// App-managed roles: the provider only authenticates. The role map and the
// default role belong to claim mode and are refused here; the optional
// entry gate reads the role claim only to decide who may ask for access.
func TestAppRoleSource(t *testing.T) {
	ctx := context.Background()
	base := sso.Config{
		Issuer: "https://idp.example.com/realms/x", ClientID: "scanit", ClientSecret: "s",
		RedirectURL: "https://scanit.example.com/auth/oidc/callback", RoleClaim: "groups",
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("app mode is the default and needs no role map: %v", err)
	}
	for name, mutate := range map[string]func(*sso.Config){
		"role map in app mode":     func(c *sso.Config) { c.RoleMap = map[string]string{"a": "admin"} },
		"default role in app mode": func(c *sso.Config) { c.DefaultRole = "viewer" },
		"unknown role source":      func(c *sso.Config) { c.RoleSource = "ldap" },
		"gate in claim mode": func(c *sso.Config) {
			c.RoleSource, c.RoleMap, c.AllowedGroups = sso.RoleSourceClaim, map[string]string{"a": "viewer"}, []string{"a"}
		},
		"empty group in the gate":   func(c *sso.Config) { c.AllowedGroups = []string{""} },
		"gate without a role claim": func(c *sso.Config) { c.AllowedGroups = []string{"staff"}; c.RoleClaim = "" },
		"negative pending bound":    func(c *sso.Config) { c.MaxPending = -1 },
		"huge pending bound":        func(c *sso.Config) { c.MaxPending = 1_000_000 },
	} {
		c := base
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	p := ssotest.New(t, "scanit", "client-secret")
	p.Claims = map[string]any{"sub": "u-123", "preferred_username": "Alice", "groups": []any{"staff"}}
	open := newClient(t, p, func(c *sso.Config) { c.RoleSource, c.RoleMap = sso.RoleSourceApp, nil })
	if !open.AppManagedRoles() || open.MaxPending() != sso.DefaultMaxPending {
		t.Fatal("app mode or the default pending bound not reported")
	}
	if newClient(t, p, nil).AppManagedRoles() {
		t.Fatal("claim mode reported as app")
	}
	// no gate: anyone the provider authenticates may ask, and no role comes from the token
	p.Claims["groups"] = []any{"scanit-admins"}
	f, q := signIn(t, p, open)
	if res, err := open.Finish(ctx, f, q); err != nil || res.Role != "" || res.Identity.Subject != "u-123" {
		t.Fatalf("app mode, no gate: %+v %v", res, err)
	}
	// with a gate: a member of an allowed group may ask, an outsider is refused
	gated := newClient(t, p, func(c *sso.Config) {
		c.RoleSource, c.RoleMap, c.AllowedGroups = sso.RoleSourceApp, nil, []string{"scanit-users", "staff"}
	})
	p.Claims["groups"] = []any{"other", "staff"}
	f, q = signIn(t, p, gated)
	if res, err := gated.Finish(ctx, f, q); err != nil || res.Role != "" {
		t.Fatalf("member of an allowed group: %+v %v", res, err)
	}
	for _, groups := range []any{[]any{"scanit-admins"}, "contractors", nil} {
		if groups == nil {
			delete(p.Claims, "groups")
		} else {
			p.Claims["groups"] = groups
		}
		f, q = signIn(t, p, gated)
		res, err := gated.Finish(ctx, f, q)
		if !errors.Is(err, sso.ErrNoRole) || res.Identity.Subject != "u-123" {
			t.Errorf("outsider %v: %+v %v", groups, res, err)
		}
	}
}
