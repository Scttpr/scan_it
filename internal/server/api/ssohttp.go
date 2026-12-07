package api

import (
	"context"
	"encoding/base64"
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

// SSOPendingCookie tells the sign-in page whose request waits for approval
// (--oidc-role-source=app): the account name and display name the provider
// gave, for display only. It is no credential and opens nothing: a pending
// account gets no session at all, so it can reach no RPC and no data. It is
// HttpOnly (the page reads it back through /auth/config), Strict, __Host-,
// short-lived, and cleared by a sign-out or the next successful sign-in.
const SSOPendingCookie = "__Host-scanit_sso_pending"

const ssoPendingTTL = 30 * time.Minute

type ssoPending struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
}

func (a *API) appManagedRoles() bool { return a.cfg.SSO != nil && a.cfg.SSO.AppManagedRoles() }

func setPendingCookie(w http.ResponseWriter, p ssoPending) {
	raw, _ := json.Marshal(p)
	http.SetCookie(w, &http.Cookie{
		Name: SSOPendingCookie, Value: base64.RawURLEncoding.EncodeToString(raw), Path: "/", MaxAge: int(ssoPendingTTL.Seconds()),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
}

// clearPendingCookie expires the pending cookie if the browser has one.
func clearPendingCookie(w http.ResponseWriter, r *http.Request) bool {
	if _, err := r.Cookie(SSOPendingCookie); err != nil {
		return false
	}
	http.SetCookie(w, &http.Cookie{
		Name: SSOPendingCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
	return true
}

// pendingOf reads the pending cookie; ok is false without a valid one.
func pendingOf(r *http.Request) (ssoPending, bool) {
	c, err := r.Cookie(SSOPendingCookie)
	if err != nil || len(c.Value) > 2048 {
		return ssoPending{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(c.Value)
	var p ssoPending
	if err != nil || json.Unmarshal(raw, &p) != nil || p.Name == "" {
		return ssoPending{}, false
	}
	return ssoPending{Name: cleanText(p.Name, 320), DisplayName: cleanText(p.DisplayName, 200)}, true
}

// handleAuthConfig tells the sign-in page which ways in exist and, for a
// browser whose single sign-on waits for approval, whose request it is.
// Public.
func (a *API) handleAuthConfig(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"sso": false, "sso_name": "", "local_login": "all"}
	if a.cfg.SSO != nil {
		out["sso"], out["sso_name"] = true, a.cfg.SSO.Name()
		if p, ok := pendingOf(r); ok && a.appManagedRoles() {
			out["sso_pending"] = p
		}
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
// code exchanged and the ID token verified, maps the role (claim mode) or
// checks the entry gate (app mode), provisions or refreshes the account and
// issues the same session as a password login. In app mode an account
// waiting for approval gets no session: the browser goes to
// /?sso_pending=1 with the display-only SSOPendingCookie.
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
			// The provider withdrew the role (claim mode: cleared) or the
			// person left the allowed groups (app mode: kept): what an
			// existing account was granted ends now.
			subject, werr := auth.WithdrawOIDC(ctx, a.pool, res.Identity, !a.appManagedRoles())
			if werr != nil {
				a.log.ErrorContext(ctx, "single sign-on: ending the sessions of a withdrawn account failed", "error", werr)
			}
			if subject != "" {
				actor = subject
			}
			clearPendingCookie(w, r)
			a.endBrowserSession(ctx, w, r)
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
	var token string
	var expires time.Time
	if a.appManagedRoles() {
		token, expires, _, err = a.sessions.LoginOIDCApp(ctx, a.pool, res.Identity, a.cfg.SSO.MaxPending(), old, ip)
	} else {
		token, expires, _, err = a.sessions.LoginOIDC(ctx, a.pool, res.Identity, res.Role, old, ip)
	}
	switch {
	case errors.Is(err, auth.ErrPendingApproval):
		// No session: a fixed page says the request waits, and the cookie
		// only tells it whose request it is.
		a.endBrowserSession(ctx, w, r)
		setPendingCookie(w, ssoPending{Name: res.Identity.Name, DisplayName: res.Identity.DisplayName})
		http.Redirect(w, r, "/?sso_pending=1", http.StatusSeeOther)
		return
	case errors.Is(err, auth.ErrPendingQueueFull):
		a.endBrowserSession(ctx, w, r)
		clearPendingCookie(w, r)
		ssoFail(w, r, "queue")
		return
	case errors.Is(err, auth.ErrAccountDisabled):
		a.endBrowserSession(ctx, w, r)
		clearPendingCookie(w, r)
		ssoFail(w, r, "disabled")
		return
	case err != nil:
		a.log.ErrorContext(ctx, "single sign-on login failed", "error", err)
		ssoFail(w, r, "failed")
		return
	}
	clearPendingCookie(w, r)
	clearLegacySession(w, r)
	http.SetCookie(w, &http.Cookie{
		Name: SessionCookie, Value: token, Path: "/", Expires: expires,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
	http.Redirect(w, r, flow.Return, http.StatusSeeOther)
}

// endBrowserSession revokes and clears the session this browser holds, if
// any. Called when a person the provider identified is refused or waits
// for approval: on a shared machine, the previous person's session must
// not stay behind the "waiting" or "refused" page. Not called for failures
// that identify nobody (a forged or stale callback), which an attacker
// could otherwise use to sign a victim out.
func (a *API) endBrowserSession(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	ended := false
	for _, name := range []string{SessionCookie, legacySessionCookie} {
		if c, err := r.Cookie(name); err == nil {
			ended = true
			if err := a.sessions.Logout(ctx, a.pool, c.Value); err != nil {
				a.log.ErrorContext(ctx, "single sign-on: ending the previous session failed", "error", err)
			}
		}
	}
	if !ended {
		return
	}
	clearLegacySession(w, r)
	http.SetCookie(w, &http.Cookie{
		Name: SessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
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
