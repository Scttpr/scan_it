// Package sso implements single sign-on with OpenID Connect: the
// authorization code flow with PKCE (S256), state and nonce, against one
// issuer found by discovery, for a confidential client. It verifies the ID
// token (signature with an algorithm allow-list, issuer, audience, expiry,
// nonce) and, in claim mode, maps a claim to a scanit role; in app mode
// (the default) roles are given in scanit and a claim only gates who may
// ask for access. Sessions and accounts are the caller's business
// (auth.Sessions.LoginOIDC, LoginOIDCApp).
package sso

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"scanit.local/scanit/internal/server/auth"
)

// CallbackPath is where the identity provider sends the browser back.
const CallbackPath = "/auth/oidc/callback"

// signingAlgs are the ID token signature algorithms accepted. "none" and
// the HMAC algorithms (keyed with the client secret) are not.
var signingAlgs = []string{
	oidc.RS256, oidc.RS384, oidc.RS512, oidc.ES256, oidc.ES384, oidc.ES512,
	oidc.PS256, oidc.PS384, oidc.PS512, oidc.EdDSA,
}

// Config describes the identity provider and the client registered there.
type Config struct {
	Issuer       string // exact issuer URL; discovery at <issuer>/.well-known/openid-configuration
	ClientID     string
	ClientSecret string
	RedirectURL  string   // https://<scanit host>/auth/oidc/callback, registered at the provider
	Scopes       []string // "openid" is always requested
	// RoleSource says who decides roles: RoleSourceApp (the default: an
	// admin in scanit; the provider only authenticates) or RoleSourceClaim
	// (RoleClaim through RoleMap, at every sign-in).
	RoleSource string
	// RoleClaim names the ID token claim mapped to a role (a string or a
	// list of strings), and in app mode the claim AllowedGroups is checked
	// against. A dotted name reaches into nested objects
	// ("realm_access.roles").
	RoleClaim string
	// RoleMap maps claim values to roles. The highest role matched wins.
	// Claim mode only.
	RoleMap map[string]string
	// DefaultRole is given when no value matches; "" refuses the sign-in.
	// Claim mode only.
	DefaultRole string
	// AllowedGroups, in app mode, are the RoleClaim values that may ask for
	// access: anyone else is refused at the callback (ErrNoRole) and no
	// account is created. Empty: anyone the provider authenticates may ask.
	AllowedGroups []string
	// MaxPending, in app mode, bounds the accounts waiting for approval
	// (rejected ones do not count); 0 means DefaultMaxPending.
	MaxPending int
	// Name is shown on the sign-in button ("Sign in with <Name>").
	Name string
	// PostLogoutRedirectURL, when set, is sent with RP-initiated logout
	// (it must be registered at the provider).
	PostLogoutRedirectURL string
	// HTTPClient talks to the provider (discovery, keys, token endpoint).
	HTTPClient *http.Client
}

// Role sources (--oidc-role-source).
const (
	// RoleSourceApp: roles are given in scanit by an admin. A first sign-in
	// creates an account waiting for approval, with no role.
	RoleSourceApp = "app"
	// RoleSourceClaim: roles come from the ID token at every sign-in.
	RoleSourceClaim = "claim"
)

// Bounds of --oidc-max-pending.
const (
	DefaultMaxPending = 500
	maxMaxPending     = 100_000
)

// Validate checks a configuration without contacting the provider.
func (c *Config) Validate() error {
	var errs []error
	if c.MaxPending < 0 || c.MaxPending > maxMaxPending {
		errs = append(errs, fmt.Errorf("--oidc-max-pending %d: use 1 to %d (0: the default, %d)", c.MaxPending, maxMaxPending, DefaultMaxPending))
	}
	switch c.RoleSource {
	case "", RoleSourceApp:
		if len(c.RoleMap) > 0 || c.DefaultRole != "" {
			errs = append(errs, errors.New("--oidc-role-map and --oidc-default-role apply only with --oidc-role-source=claim: "+
				"with app (the default) roles are given on the Users page; remove them, or set --oidc-role-source=claim to keep roles from the identity provider"))
		}
		for _, g := range c.AllowedGroups {
			if g == "" {
				errs = append(errs, errors.New("--oidc-allowed-groups: empty group name"))
			}
		}
		if len(c.AllowedGroups) > 0 && c.RoleClaim == "" {
			errs = append(errs, errors.New("--oidc-allowed-groups needs --oidc-role-claim (the claim holding the groups)"))
		}
		return errors.Join(append(errs, c.validateClient()...)...)
	case RoleSourceClaim:
		if len(c.AllowedGroups) > 0 {
			errs = append(errs, errors.New("--oidc-allowed-groups applies only with --oidc-role-source=app: in claim mode --oidc-role-map decides who may sign in"))
		}
	default:
		errs = append(errs, fmt.Errorf("--oidc-role-source %q: use app or claim", c.RoleSource))
		return errors.Join(append(errs, c.validateClient()...)...)
	}
	errs = append(errs, c.validateClient()...)
	if c.RoleClaim == "" {
		errs = append(errs, errors.New("--oidc-role-claim must not be empty"))
	}
	for value, role := range c.RoleMap {
		if value == "" || !auth.ValidRole(role) {
			errs = append(errs, fmt.Errorf("--oidc-role-map: %q=%q is not <claim value>=<viewer|operator|admin>", value, role))
		}
	}
	switch c.DefaultRole {
	case "", auth.RoleViewer, auth.RoleOperator:
	case auth.RoleAdmin:
		errs = append(errs, errors.New("--oidc-default-role admin is refused: admins must be granted by an explicit --oidc-role-map rule"))
	default:
		errs = append(errs, fmt.Errorf("--oidc-default-role %q: use none, viewer or operator", c.DefaultRole))
	}
	if len(c.RoleMap) == 0 && c.DefaultRole == "" {
		errs = append(errs, errors.New("--oidc-role-map is empty and there is no default role: nobody could sign in"))
	}
	return errors.Join(errs...)
}

// validateClient checks what both role sources need: the provider and the
// client registered there.
func (c *Config) validateClient() []error {
	var errs []error
	iss, err := url.Parse(c.Issuer)
	if err != nil || iss.Scheme != "https" || iss.Host == "" || iss.RawQuery != "" || iss.Fragment != "" {
		errs = append(errs, errors.New("--oidc-issuer must be an https URL without query or fragment"))
	}
	if c.ClientID == "" {
		errs = append(errs, errors.New("--oidc-client-id is required"))
	}
	if c.ClientSecret == "" {
		errs = append(errs, errors.New("--oidc-client-secret-file is required and must not be empty"))
	}
	red, err := url.Parse(c.RedirectURL)
	if err != nil || red.Scheme != "https" || red.Host == "" || red.Path != CallbackPath || red.RawQuery != "" {
		errs = append(errs, fmt.Errorf("--oidc-redirect-url must be https://<this server>%s", CallbackPath))
	}
	if c.PostLogoutRedirectURL != "" {
		if u, err := url.Parse(c.PostLogoutRedirectURL); err != nil || u.Scheme != "https" || u.Host == "" {
			errs = append(errs, errors.New("--oidc-post-logout-redirect-url must be an https URL"))
		}
	}
	return errs
}

// ParseRoleMap parses "value=role,value=role". A value may contain '='
// (the last one separates the role).
func ParseRoleMap(s string) (map[string]string, error) {
	out := map[string]string{}
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part == "" {
			continue
		}
		i := strings.LastIndex(part, "=")
		if i <= 0 {
			return nil, fmt.Errorf("--oidc-role-map: %q is not <claim value>=<role>", part)
		}
		value, role := strings.TrimSpace(part[:i]), strings.TrimSpace(part[i+1:])
		if !auth.ValidRole(role) {
			return nil, fmt.Errorf("--oidc-role-map: unknown role %q for %q", role, value)
		}
		out[value] = role
	}
	return out, nil
}

// Errors of Finish. The caller shows each as a fixed message: the details
// stay in the server log.
var (
	// ErrFlow: no or wrong flow cookie, state mismatch, missing code.
	ErrFlow = errors.New("sign-in flow does not match: start again")
	// ErrProviderRefused: the provider answered with an error (the person
	// cancelled, or is not allowed to use the client).
	ErrProviderRefused = errors.New("the identity provider refused the sign-in")
	// ErrToken: the code exchange failed or the ID token is not valid.
	ErrToken = errors.New("the identity provider's answer could not be verified")
	// ErrNoRole: in claim mode no rule maps the person to a role and there
	// is no default; in app mode the person is outside --oidc-allowed-groups.
	ErrNoRole = errors.New("no access is given to this account")
	// ErrUnavailable: discovery failed (the provider is unreachable).
	ErrUnavailable = errors.New("the identity provider is unreachable")
)

// Client is a configured relying party. Discovery happens at first use and
// is retried (at most every retryAfter) until it succeeds, so the server
// starts while the provider is down.
type Client struct {
	cfg Config
	now func() time.Time

	mu         sync.Mutex
	ready      bool
	failedAt   time.Time
	oauth      oauth2.Config
	verifier   *oidc.IDTokenVerifier
	endSession string
}

const retryAfter = 10 * time.Second

// New validates the configuration; it does not contact the provider.
func New(cfg Config) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.Name == "" {
		cfg.Name = "single sign-on"
	}
	if cfg.RoleSource == "" {
		cfg.RoleSource = RoleSourceApp
	}
	if cfg.MaxPending == 0 {
		cfg.MaxPending = DefaultMaxPending
	}
	scopes := []string{oidc.ScopeOpenID}
	for _, s := range cfg.Scopes {
		if s = strings.TrimSpace(s); s != "" && !slices.Contains(scopes, s) {
			scopes = append(scopes, s)
		}
	}
	cfg.Scopes = scopes
	return &Client{cfg: cfg, now: time.Now}, nil
}

// Name is the provider's display name.
func (c *Client) Name() string { return c.cfg.Name }

// AppManagedRoles reports whether roles are given in scanit (RoleSourceApp)
// rather than taken from the ID token at each sign-in.
func (c *Client) AppManagedRoles() bool { return c.cfg.RoleSource == RoleSourceApp }

// MaxPending is the most accounts that may wait for approval at once.
func (c *Client) MaxPending() int { return c.cfg.MaxPending }

// RoleSource is RoleSourceApp or RoleSourceClaim.
func (c *Client) RoleSource() string { return c.cfg.RoleSource }

func (c *Client) ctx(ctx context.Context) context.Context {
	ctx = oidc.ClientContext(ctx, c.cfg.HTTPClient)
	return context.WithValue(ctx, oauth2.HTTPClient, c.cfg.HTTPClient)
}

// Discover fetches the provider metadata if that has not succeeded yet.
func (c *Client) Discover(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ready {
		return nil
	}
	if !c.failedAt.IsZero() && c.now().Sub(c.failedAt) < retryAfter {
		return ErrUnavailable
	}
	p, err := oidc.NewProvider(c.ctx(ctx), c.cfg.Issuer)
	if err != nil {
		c.failedAt = c.now()
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	var meta struct {
		EndSession string `json:"end_session_endpoint"`
	}
	_ = p.Claims(&meta)
	if u, err := url.Parse(meta.EndSession); err == nil && u.Scheme == "https" && u.Host != "" {
		c.endSession = meta.EndSession
	}
	c.oauth = oauth2.Config{
		ClientID: c.cfg.ClientID, ClientSecret: c.cfg.ClientSecret,
		Endpoint: p.Endpoint(), RedirectURL: c.cfg.RedirectURL, Scopes: c.cfg.Scopes,
	}
	c.verifier = p.Verifier(&oidc.Config{ClientID: c.cfg.ClientID, SupportedSigningAlgs: signingAlgs, Now: c.now})
	c.ready = true
	return nil
}

// Flow is what the browser keeps between Start and Finish (in a cookie):
// the state, the nonce, the PKCE verifier and where to go afterwards.
type Flow struct {
	State, Nonce, Verifier, Return string
}

func random() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// Encode serialises a flow for its cookie.
func (f Flow) Encode() string {
	return strings.Join([]string{f.State, f.Nonce, f.Verifier, base64.RawURLEncoding.EncodeToString([]byte(f.Return))}, ".")
}

// DecodeFlow parses a flow cookie.
func DecodeFlow(s string) (Flow, bool) {
	parts := strings.Split(s, ".")
	if len(s) > 4096 || len(parts) != 4 {
		return Flow{}, false
	}
	for _, p := range parts[:3] {
		if len(p) < 43 { // 256 bits, base64url
			return Flow{}, false
		}
	}
	ret, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil {
		return Flow{}, false
	}
	return Flow{State: parts[0], Nonce: parts[1], Verifier: parts[2], Return: SafeReturn(string(ret))}, true
}

// Start begins a sign-in: it returns the provider URL to send the browser
// to and the flow to keep in its cookie.
func (c *Client) Start(ctx context.Context, returnTo string) (string, Flow, error) {
	if err := c.Discover(ctx); err != nil {
		return "", Flow{}, err
	}
	f := Flow{State: random(), Nonce: random(), Verifier: oauth2.GenerateVerifier(), Return: SafeReturn(returnTo)}
	c.mu.Lock()
	cfg := c.oauth
	c.mu.Unlock()
	return cfg.AuthCodeURL(f.State, oidc.Nonce(f.Nonce), oauth2.S256ChallengeOption(f.Verifier)), f, nil
}

// Result is a verified sign-in.
type Result struct {
	Identity auth.OIDCIdentity
	Role     string
}

// Finish completes a sign-in from the callback's query parameters and the
// flow kept by the browser.
func (c *Client) Finish(ctx context.Context, f Flow, q url.Values) (Result, error) {
	if q.Get("state") == "" || subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(f.State)) != 1 {
		return Result{}, ErrFlow
	}
	if e := q.Get("error"); e != "" {
		return Result{}, fmt.Errorf("%w: %s", ErrProviderRefused, cleanCode(e))
	}
	code := q.Get("code")
	if code == "" || len(code) > 4096 {
		return Result{}, ErrFlow
	}
	if err := c.Discover(ctx); err != nil {
		return Result{}, err
	}
	c.mu.Lock()
	cfg, verifier := c.oauth, c.verifier
	c.mu.Unlock()
	ctx = c.ctx(ctx)
	tok, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(f.Verifier))
	if err != nil {
		return Result{}, fmt.Errorf("%w: code exchange: %w", ErrToken, err)
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return Result{}, fmt.Errorf("%w: no id_token in the token response", ErrToken)
	}
	idt, err := verifier.Verify(ctx, raw)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrToken, err)
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(f.Nonce)) != 1 {
		return Result{}, fmt.Errorf("%w: nonce mismatch", ErrToken)
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		return Result{}, fmt.Errorf("%w: claims: %w", ErrToken, err)
	}
	// With several audiences the token must have been issued to us (OIDC
	// Core 3.1.3.7, steps 4 and 5).
	if len(idt.Audience) > 1 || claims["azp"] != nil {
		if azp, _ := claims["azp"].(string); azp != c.cfg.ClientID {
			return Result{}, fmt.Errorf("%w: azp %q is not this client", ErrToken, azp)
		}
	}
	str := func(k string) string { s, _ := claims[k].(string); return strings.TrimSpace(s) }
	id := auth.OIDCIdentity{
		Issuer: idt.Issuer, Subject: idt.Subject,
		Name:        firstOf(str("preferred_username"), str("email"), idt.Subject),
		DisplayName: clip(firstOf(str("name"), str("preferred_username")), 200),
		Email:       clip(str("email"), 320),
	}
	if len(id.Subject) > 255 {
		return Result{}, fmt.Errorf("%w: sub longer than 255 characters", ErrToken)
	}
	if c.AppManagedRoles() {
		if !c.MayRequestAccess(claims) {
			return Result{Identity: id}, ErrNoRole
		}
		return Result{Identity: id}, nil // the role is scanit's business
	}
	role := c.MapRole(claims)
	if role == "" {
		return Result{Identity: id}, ErrNoRole
	}
	return Result{Identity: id, Role: role}, nil
}

// MayRequestAccess is the entry gate of app mode: true when AllowedGroups
// is empty or one of the RoleClaim values is in it.
func (c *Client) MayRequestAccess(claims map[string]any) bool {
	if len(c.cfg.AllowedGroups) == 0 {
		return true
	}
	for _, v := range claimValues(claims, c.cfg.RoleClaim) {
		if slices.Contains(c.cfg.AllowedGroups, v) {
			return true
		}
	}
	return false
}

// MapRole returns the highest role the claims map to, the default role
// when none matches, or "" (refused).
func (c *Client) MapRole(claims map[string]any) string {
	best := ""
	for _, v := range claimValues(claims, c.cfg.RoleClaim) {
		if r, ok := c.cfg.RoleMap[v]; ok && (best == "" || auth.RoleAtLeast(r, best)) {
			best = r
		}
	}
	if best == "" {
		return c.cfg.DefaultRole
	}
	return best
}

// claimValues returns the string values of a claim (a string or a list),
// following a dotted path into nested objects.
func claimValues(claims map[string]any, name string) []string {
	var v any = claims
	for _, part := range strings.Split(name, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[part]
	}
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// EndSessionURL is the provider's RP-initiated logout URL, or "" when the
// provider advertises none.
func (c *Client) EndSessionURL() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.endSession == "" {
		return ""
	}
	u, err := url.Parse(c.endSession)
	if err != nil {
		return ""
	}
	q := u.Query()
	q.Set("client_id", c.cfg.ClientID)
	if c.cfg.PostLogoutRedirectURL != "" {
		q.Set("post_logout_redirect_uri", c.cfg.PostLogoutRedirectURL)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// SafeReturn returns p when it is a path of this application (relative,
// starting with a single '/', no scheme, host or backslash, not under
// /auth/), else "/". It is the only defence against an open redirect
// through the return parameter.
func SafeReturn(p string) string {
	if p == "" || len(p) > 2048 || p[0] != '/' || strings.HasPrefix(p, "//") || strings.ContainsRune(p, '\\') {
		return "/"
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return "/"
		}
	}
	u, err := url.Parse(p)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.Opaque != "" ||
		strings.HasPrefix(u.Path, "//") || strings.HasPrefix(u.Path, "/auth/") || !strings.HasPrefix(u.Path, "/") {
		return "/"
	}
	u.Fragment, u.RawFragment = "", ""
	return u.RequestURI()
}

func firstOf(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	// cut on a rune boundary
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}

// cleanCode keeps an OAuth error code printable and short for the log.
func cleanCode(s string) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() >= 64 {
			break
		}
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	return b.String()
}
