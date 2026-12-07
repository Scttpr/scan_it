package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	"scanit.local/scanit/internal/server/auth"
	"scanit.local/scanit/internal/server/sso"
)

// SSOFlowCookie keeps the state, nonce, PKCE verifier and return path of a
// single sign-on in progress. It is SameSite=Lax, unlike the session
// cookie: the identity provider sends the browser back with a cross-site
// top-level GET, and a Strict cookie would not come with it. Lax still
// keeps it off cross-site subrequests and POSTs, it holds no session, it
// lives 10 minutes, is cleared by the callback whatever the outcome and is
// only useful together with the provider's answer to this very browser.
const SSOFlowCookie = "__Host-scanit_sso"

const ssoFlowTTL = 10 * time.Minute

// handleAuthConfig tells the sign-in page which ways in exist. Public.
func (a *API) handleAuthConfig(w http.ResponseWriter, _ *http.Request) {
	out := map[string]any{"sso": false, "sso_name": "", "local_login": "all"}
	if a.cfg.SSO != nil {
		out["sso"], out["sso_name"] = true, a.cfg.SSO.Name()
	}
	if a.cfg.LocalAdminsOnly {
		out["local_login"] = "admins"
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

// ssoFail sends the browser back to the sign-in page with a fixed error
// code (never text from the request or the provider).
func ssoFail(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, "/?sso_error="+url.QueryEscape(code), http.StatusSeeOther)
}

func (a *API) ssoAllowed(w http.ResponseWriter, r *http.Request) bool {
	if a.cfg.SSO == nil {
		http.NotFound(w, r)
		return false
	}
	if !a.ssoByIP.Hit(throttleKey(a.clientIP(r))) {
		ssoFail(w, r, "busy")
		return false
	}
	return true
}

// handleSSOStart sends the browser to the identity provider. ?return= is
// where to land afterwards: a path of this application, anything else is
// replaced by "/" (no open redirect).
func (a *API) handleSSOStart(w http.ResponseWriter, r *http.Request) {
	if !a.ssoAllowed(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	authURL, flow, err := a.cfg.SSO.Start(ctx, r.URL.Query().Get("return"))
	if err != nil {
		a.log.WarnContext(ctx, "single sign-on unavailable", "error", err)
		ssoFail(w, r, "unavailable")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: SSOFlowCookie, Value: flow.Encode(), Path: "/", MaxAge: int(ssoFlowTTL.Seconds()),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, authURL, http.StatusFound) //nolint:gosec // the configured provider's authorization endpoint; the request contributes nothing to it
}

// handleSSOCallback completes a single sign-on: it checks the flow, has the
// code exchanged and the ID token verified, maps the role, provisions or
// refreshes the account and issues the same session as a password login.
func (a *API) handleSSOCallback(w http.ResponseWriter, r *http.Request) {
	if !a.ssoAllowed(w, r) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	// The flow is single use: cleared whatever happens next.
	http.SetCookie(w, &http.Cookie{
		Name: SSOFlowCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
	ip := a.clientIP(r)
	var flow sso.Flow
	ok := false
	if c, err := r.Cookie(SSOFlowCookie); err == nil {
		flow, ok = sso.DecodeFlow(c.Value)
	}
	if !ok {
		a.ssoAudit(ctx, "oidc", map[string]any{"reason": "flow", "remote": ip})
		ssoFail(w, r, "flow")
		return
	}
	res, err := a.cfg.SSO.Finish(ctx, flow, r.URL.Query())
	if err != nil {
		code, actor := "failed", "oidc"
		switch {
		case errors.Is(err, sso.ErrFlow):
			code = "flow"
		case errors.Is(err, sso.ErrProviderRefused):
			code = "refused"
		case errors.Is(err, sso.ErrUnavailable):
			code = "unavailable"
		case errors.Is(err, sso.ErrNoRole):
			code, actor = "denied", auth.OIDCSubject(res.Identity.Name)
		}
		detail := map[string]any{"reason": code, "remote": ip}
		if res.Identity.Issuer != "" {
			// The stable identity: the name is the provider's choice and
			// may belong to someone else's account (F-58).
			detail["issuer"], detail["sub"] = res.Identity.Issuer, res.Identity.Subject
		}
		if code == "denied" {
			// The provider withdrew the role: what an existing account was
			// granted under its old role ends now.
			subject, werr := auth.WithdrawOIDC(ctx, a.pool, res.Identity)
			if werr != nil {
				a.log.ErrorContext(ctx, "single sign-on: ending the sessions of a withdrawn account failed", "error", werr)
			}
			if subject != "" {
				actor = subject
			}
		}
		a.log.WarnContext(ctx, "single sign-on refused", "reason", code, "error", err)
		a.ssoAudit(ctx, actor, detail)
		ssoFail(w, r, code)
		return
	}
	old := ""
	if c, err := r.Cookie(SessionCookie); err == nil {
		old = c.Value
	}
	token, expires, _, err := a.sessions.LoginOIDC(ctx, a.pool, res.Identity, res.Role, old, ip)
	if errors.Is(err, auth.ErrAccountDisabled) {
		ssoFail(w, r, "disabled")
		return
	}
	if err != nil {
		a.log.ErrorContext(ctx, "single sign-on login failed", "error", err)
		ssoFail(w, r, "failed")
		return
	}
	clearLegacySession(w, r)
	http.SetCookie(w, &http.Cookie{
		Name: SessionCookie, Value: token, Path: "/", Expires: expires,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
	http.Redirect(w, r, flow.Return, http.StatusSeeOther)
}

// ssoAudit records a refused single sign-on.
func (a *API) ssoAudit(ctx context.Context, actor string, detail map[string]any) {
	detail["ok"] = false
	detail["method"] = "oidc"
	if _, err := a.pool.Exec(context.WithoutCancel(ctx), "insert into audit_log (actor, action, target, detail) values ($1, 'login', $1, $2)",
		actor, detail); err != nil {
		a.log.ErrorContext(ctx, "audit write failed", "error", err)
	}
}
