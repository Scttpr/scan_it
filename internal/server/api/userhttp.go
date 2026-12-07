package api

import (
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"

	"scanit.local/scanit/gen/scanit/v1/scanitv1connect"
	"scanit.local/scanit/internal/server/auth"
)

// Cookie and header names of the user API (docs/ARCHITECTURE.md).
const (
	// SessionCookie carries the __Host- prefix: the browser accepts it only
	// with Secure, Path=/ and no Domain, so a sibling host or a plain-HTTP
	// response cannot plant or shadow it (F-18).
	SessionCookie = "__Host-scanit_session"
	CSRFHeader    = "X-Scanit-Csrf"
	// legacySessionCookie is the name used before the prefix: revoked and
	// cleared at the next sign-in or sign-out.
	legacySessionCookie = "scanit_session"
)

// Content security policies. The UI is a static bundle served from the same
// origin: no inline script, nothing from third-party origins. API responses
// are never documents.
const (
	cspUI = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; " +
		"font-src 'self' data:; connect-src 'self'; worker-src 'self' blob:; object-src 'none'; base-uri 'none'; " +
		"frame-ancestors 'none'; form-action 'self'"
	cspAPI = "default-src 'none'; frame-ancestors 'none'"
)

// procedureRoles is the role each RPC needs. A procedure missing here is
// denied to everyone (deny by default).
var procedureRoles = map[string]string{
	scanitv1connect.QueryServiceListSitesProcedure:         auth.RoleViewer,
	scanitv1connect.QueryServiceListZonesProcedure:         auth.RoleViewer,
	scanitv1connect.QueryServiceListDevicesProcedure:       auth.RoleViewer,
	scanitv1connect.QueryServiceGetDeviceProcedure:         auth.RoleViewer,
	scanitv1connect.QueryServiceGetGraphProcedure:          auth.RoleViewer,
	scanitv1connect.QueryServiceGetConversationProcedure:   auth.RoleViewer,
	scanitv1connect.QueryServiceSearchProcedure:            auth.RoleViewer,
	scanitv1connect.QueryServiceListConversationsProcedure: auth.RoleViewer,
	scanitv1connect.QueryServiceGetGraphSummaryProcedure:   auth.RoleViewer,

	scanitv1connect.AdminServiceListCollectorsProcedure:             auth.RoleViewer,
	scanitv1connect.AdminServiceListJobsProcedure:                   auth.RoleViewer,
	scanitv1connect.AdminServiceCreateJobProcedure:                  auth.RoleOperator,
	scanitv1connect.AdminServiceMergeDevicesProcedure:               auth.RoleOperator,
	scanitv1connect.AdminServiceSplitDeviceProcedure:                auth.RoleOperator,
	scanitv1connect.AdminServiceListMergeCandidatesProcedure:        auth.RoleOperator,
	scanitv1connect.AdminServiceDismissMergeCandidateProcedure:      auth.RoleOperator,
	scanitv1connect.AdminServiceUndoMergeProcedure:                  auth.RoleOperator,
	scanitv1connect.AdminServiceListQuarantinedSightingsProcedure:   auth.RoleOperator,
	scanitv1connect.AdminServiceResolveQuarantinedSightingProcedure: auth.RoleOperator,
	scanitv1connect.AdminServiceCreateSiteProcedure:                 auth.RoleAdmin,
	scanitv1connect.AdminServiceUpsertZoneProcedure:                 auth.RoleAdmin,
	scanitv1connect.AdminServiceCreateEnrolmentTokenProcedure:       auth.RoleAdmin,
	scanitv1connect.AdminServiceRevokeCollectorProcedure:            auth.RoleAdmin,

	scanitv1connect.ChangeServiceListChangesProcedure:             auth.RoleViewer,
	scanitv1connect.ChangeServiceCountChangesProcedure:            auth.RoleViewer,
	scanitv1connect.ChangeServiceMarkChangesSeenProcedure:         auth.RoleViewer, // own cursor only
	scanitv1connect.ChangeServiceListChangeExpectationsProcedure:  auth.RoleViewer,
	scanitv1connect.ChangeServiceTriageChangesProcedure:           auth.RoleOperator,
	scanitv1connect.ChangeServiceUpsertChangeExpectationProcedure: auth.RoleOperator,
	scanitv1connect.ChangeServiceDeleteChangeExpectationProcedure: auth.RoleOperator,

	scanitv1connect.UserServiceListUsersProcedure:                       auth.RoleAdmin,
	scanitv1connect.UserServiceCreateUserProcedure:                      auth.RoleAdmin,
	scanitv1connect.UserServiceUpdateUserProcedure:                      auth.RoleAdmin,
	scanitv1connect.UserServiceResetPasswordProcedure:                   auth.RoleAdmin,
	scanitv1connect.UserServiceRevokeUserSessionsProcedure:              auth.RoleAdmin,
	scanitv1connect.UserServiceDeleteUserProcedure:                      auth.RoleAdmin,
	scanitv1connect.UserServiceChangeMyPasswordProcedure:                auth.RoleViewer, // own password, local accounts only
	scanitv1connect.MaintenanceServiceListMaintenanceWindowsProcedure:   auth.RoleViewer,
	scanitv1connect.MaintenanceServiceUpsertMaintenanceWindowProcedure:  auth.RoleAdmin,
	scanitv1connect.MaintenanceServiceDeleteMaintenanceWindowProcedure:  auth.RoleAdmin,
	scanitv1connect.MaintenanceServiceSetZoneWindowRequirementProcedure: auth.RoleAdmin,
	scanitv1connect.RetentionServiceListRetentionProcedure:              auth.RoleAdmin,
}

const (
	adminPrefix  = "/" + scanitv1connect.AdminServiceName + "/"
	changePrefix = "/" + scanitv1connect.ChangeServiceName + "/"
	usersPrefix  = "/" + scanitv1connect.UserServiceName + "/"
	// MaintenanceService is audited and CSRF-protected like AdminService.
	maintenancePrefix = "/" + scanitv1connect.MaintenanceServiceName + "/"
	// RetentionService too (admin only; reads are audited like AdminService reads).
	retentionPrefix = "/" + scanitv1connect.RetentionServiceName + "/"
)

type userKey struct{}

type auditKey struct{}

// auditState tracks whether the handler wrote its audit row inside its own
// transaction; if not, the interceptor writes one after the call.
type auditState struct {
	procedure string
	remote    string
	written   bool
}

func userFrom(ctx context.Context) *auth.User {
	u, _ := ctx.Value(userKey{}).(*auth.User)
	return u
}

// audit writes the audit row of an AdminService or UserService call inside the transaction
// that performs the change, so neither exists without the other.
func (a *API) audit(ctx context.Context, tx querier, target string, detail map[string]any) error {
	st, _ := ctx.Value(auditKey{}).(*auditState)
	u := userFrom(ctx)
	if st == nil || u == nil {
		return errors.New("audit: no authenticated admin call in context")
	}
	if detail == nil {
		detail = map[string]any{}
	}
	detail["ok"] = true
	detail["remote"] = st.remote
	if _, err := tx.Exec(ctx, "insert into audit_log (actor, action, target, detail) values ($1, $2, $3, $4)",
		u.Subject, path.Base(st.procedure), target, detail); err != nil {
		return err
	}
	st.written = true
	return nil
}

// userInterceptor authenticates the session, enforces the role of the
// procedure, bounds time and concurrency, and audits AdminService and
// UserService calls. A session that must change its one-time password may
// call nothing but ChangeMyPassword.
func (a *API) userInterceptor() connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			procedure := req.Spec().Procedure
			ctx, cancel := context.WithTimeout(ctx, requestTimeout)
			defer cancel()
			token := ""
			if c, err := (&http.Request{Header: req.Header()}).Cookie(SessionCookie); err == nil {
				token = c.Value
			}
			user, err := a.sessions.Lookup(ctx, a.pool, token)
			if errors.Is(err, auth.ErrNoSession) {
				return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("sign in first"))
			}
			if err != nil {
				return nil, a.internal(ctx, "session lookup", err)
			}
			ctx = context.WithValue(ctx, userKey{}, user)
			isAdmin := strings.HasPrefix(procedure, adminPrefix) || strings.HasPrefix(procedure, maintenancePrefix) ||
				strings.HasPrefix(procedure, usersPrefix) || strings.HasPrefix(procedure, retentionPrefix) // audited
			remote, _ := ctx.Value(peerKey{}).(string)
			st := &auditState{procedure: procedure, remote: remote}
			ctx = context.WithValue(ctx, auditKey{}, st)

			need, known := procedureRoles[procedure]
			if !known || !auth.RoleAtLeast(user.Role, need) {
				if isAdmin {
					a.auditAfter(ctx, user, st, connect.CodePermissionDenied, "role "+user.Role+" may not call this")
				}
				return nil, connect.NewError(connect.CodePermissionDenied, errors.New("your role does not allow this"))
			}
			if user.MustChangePassword && procedure != scanitv1connect.UserServiceChangeMyPasswordProcedure {
				return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("change your one-time password first"))
			}
			if !isAdmin {
				select {
				case a.querySlots <- struct{}{}:
					defer func() { <-a.querySlots }()
				case <-ctx.Done():
					return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("server is busy, try again"))
				}
			}
			resp, err := next(ctx, req)
			if isAdmin && !st.written {
				msg := ""
				if err != nil {
					msg = err.Error()
				}
				a.auditAfter(ctx, user, st, connect.CodeOf(err), msg)
			}
			return resp, err
		}
	}
}

// auditAfter records AdminService calls that changed nothing: reads,
// refusals and failures.
func (a *API) auditAfter(ctx context.Context, user *auth.User, st *auditState, code connect.Code, msg string) {
	detail := map[string]any{"ok": msg == "", "remote": st.remote}
	if msg != "" {
		detail["code"] = code.String()
		detail["error"] = cleanText(msg, 500)
	}
	c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := a.pool.Exec(c, "insert into audit_log (actor, action, detail) values ($1, $2, $3)",
		user.Subject, path.Base(st.procedure), detail); err != nil {
		a.log.ErrorContext(ctx, "audit write failed", "error", err)
	}
}

// UserHandler serves QueryService, AdminService, ChangeService, UserService, /auth/* and, when
// configured, the static UI.
func (a *API) UserHandler() http.Handler {
	opts := []connect.HandlerOption{
		connect.WithInterceptors(a.userInterceptor()),
		connect.WithReadMaxBytes(MaxUserRequestBytes),
		// Responses (a map is several megabytes of JSON) are compressed for
		// clients that accept gzip, at the fastest level: on a LAN the
		// transfer, not the compression, is what the user waits for.
		connect.WithCompression("gzip",
			func() connect.Decompressor { return &gzip.Reader{} },
			func() connect.Compressor {
				w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
				return w
			}),
		connect.WithCompressMinBytes(1024),
	}
	mux := http.NewServeMux()
	mux.Handle(scanitv1connect.NewQueryServiceHandler(queryService{a}, opts...))
	mux.Handle(scanitv1connect.NewAdminServiceHandler(adminService{a}, opts...))
	mux.Handle(scanitv1connect.NewChangeServiceHandler(changeService{a}, opts...))
	mux.Handle(scanitv1connect.NewUserServiceHandler(userService{a}, opts...))
	mux.Handle(scanitv1connect.NewMaintenanceServiceHandler(maintenanceService{a}, opts...))
	mux.Handle(scanitv1connect.NewRetentionServiceHandler(retentionService{a}, opts...))
	mux.HandleFunc("POST /auth/login", a.handleLogin)
	mux.HandleFunc("POST /auth/logout", a.handleLogout)
	mux.HandleFunc("GET /auth/me", a.handleMe)
	mux.HandleFunc("GET /auth/config", a.handleAuthConfig)
	mux.HandleFunc("GET /auth/oidc/start", a.handleSSOStart)
	mux.HandleFunc("GET /auth/oidc/callback", a.handleSSOCallback)
	mux.HandleFunc("GET /healthz", a.handleHealth)
	if a.cfg.UIDir != "" {
		mux.Handle("/", a.staticUI())
	}
	return a.securityHeaders(a.cors(a.csrf(mux)))
}

func isAPIPath(p string) bool {
	return strings.HasPrefix(p, "/auth/") || strings.HasPrefix(p, "/scanit.v1.") || p == "/healthz"
}

func (a *API) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		if isAPIPath(r.URL.Path) {
			h.Add("Vary", "Accept-Encoding") // Connect compresses responses for clients that accept gzip
		}
		if a.cfg.HSTS {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		if isAPIPath(r.URL.Path) {
			h.Set("Content-Security-Policy", cspAPI)
			h.Set("Cache-Control", "no-store")
		} else {
			h.Set("Content-Security-Policy", cspUI)
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), peerKey{}, a.clientIP(r))))
	})
}

// cors allows exactly one configured origin (UI development); off by default.
func (a *API) cors(next http.Handler) http.Handler {
	if a.cfg.CORSOrigin == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin == a.cfg.CORSOrigin {
			h := w.Header()
			h.Set("Access-Control-Allow-Origin", origin)
			h.Set("Access-Control-Allow-Credentials", "true")
			h.Add("Vary", "Origin")
			h.Set("Cross-Origin-Resource-Policy", "cross-origin")
			if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
				h.Set("Access-Control-Allow-Methods", "GET, POST")
				h.Set("Access-Control-Allow-Headers",
					"Content-Type, Connect-Protocol-Version, Connect-Timeout-Ms, X-User-Agent, "+CSRFHeader)
				h.Set("Access-Control-Max-Age", "600")
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func jsonError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// csrf rejects state-changing requests (AdminService, ChangeService,
// UserService, /auth/login, /auth/logout) without the X-Scanit-Csrf header, and any cross-origin
// request with a body. A browser cannot add the header cross-site without a
// CORS preflight, which only the configured origin passes.
func (a *API) csrf(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != a.cfg.CORSOrigin &&
			origin != "https://"+r.Host && origin != "http://"+r.Host {
			jsonError(w, http.StatusForbidden, "cross-origin request refused")
			return
		}
		// ChangeService writes (cursor, triage): the whole service needs the header.
		stateChanging := strings.HasPrefix(r.URL.Path, "/auth/") || strings.HasPrefix(r.URL.Path, adminPrefix) ||
			strings.HasPrefix(r.URL.Path, changePrefix) || strings.HasPrefix(r.URL.Path, maintenancePrefix) ||
			strings.HasPrefix(r.URL.Path, usersPrefix) || strings.HasPrefix(r.URL.Path, retentionPrefix)
		if stateChanging && r.Header.Get(CSRFHeader) != "1" {
			jsonError(w, http.StatusForbidden, "missing "+CSRFHeader+" header")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *API) handleLogin(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&body); err != nil ||
		body.Username == "" || body.Password == "" || !auth.ValidUsername(strings.TrimSpace(body.Username)) {
		jsonError(w, http.StatusBadRequest, "username and password are required")
		return
	}
	ip := a.clientIP(r)
	subject := auth.Subject(body.Username)
	net := throttleKey(ip) // IPv6 clients by /64 (F-25)
	account := subject + "|" + net
	// A browser that signed in to this account before is not slowed down by
	// guesses made elsewhere against the account (F-25).
	knownDevice := a.loginAccountBackoff.Wait(subject) > 0 && a.knownDevice(ctx, r, subject)
	// Each key counts the attempt as a failure before the slow hash (Begin)
	// and a success takes it back: concurrent guesses cannot all pass the
	// check before the first is counted (F-56). A key that refuses undoes
	// the counts already taken: the attempt is neither evaluated nor counted.
	wasFree := a.loginAccountBackoff.Wait(subject) == 0
	wait := a.loginBackoff.Begin(account)
	if wait == 0 {
		if wait = a.loginIPBackoff.Begin(net); wait > 0 {
			a.loginBackoff.Undo(account)
		}
	}
	if wait == 0 {
		if knownDevice {
			a.loginAccountBackoff.Fail(subject)
		} else if wait = a.loginAccountBackoff.Begin(subject); wait > 0 {
			a.loginBackoff.Undo(account)
			a.loginIPBackoff.Undo(net)
		}
	}
	if wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		jsonError(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	undo := func() {
		a.loginBackoff.Undo(account)
		a.loginIPBackoff.Undo(net)
		a.loginAccountBackoff.Undo(subject)
	}
	underAttack := wasFree && a.loginAccountBackoff.Wait(subject) > 0
	old := ""
	if c, err := r.Cookie(SessionCookie); err == nil {
		old = c.Value
	} else if c, err := r.Cookie(legacySessionCookie); err == nil {
		old = c.Value
	}
	token, expires, err := a.sessions.Login(ctx, a.pool, body.Username, body.Password, old, ip)
	if errors.Is(err, auth.ErrBadCredentials) {
		a.knownDeviceFailed(ctx, r, subject)
		if underAttack {
			// The account starts being slowed down: someone is guessing its
			// password from several places. Recorded once per episode.
			a.log.WarnContext(ctx, "account under password guessing: logins to it are slowed down", "subject", subject)
			if _, err := a.pool.Exec(ctx, "insert into audit_log (actor, action, target, detail) values ($1, 'login.account_under_attack', $1, $2)",
				subject, map[string]any{"remote": ip}); err != nil {
				a.log.ErrorContext(ctx, "audit write failed", "error", err)
			}
		}
		if _, err := a.pool.Exec(ctx, "insert into audit_log (actor, action, target, detail) values ($1, 'login', $1, $2)",
			subject, map[string]any{"ok": false, "remote": ip}); err != nil {
			a.log.ErrorContext(ctx, "audit write failed", "error", err)
		}
		jsonError(w, http.StatusUnauthorized, "invalid user name or password")
		return
	}
	if errors.Is(err, auth.ErrBusy) {
		undo()
		w.Header().Set("Retry-After", "1")
		jsonError(w, http.StatusServiceUnavailable, "server is busy, try again")
		return
	}
	if err != nil {
		undo()
		a.log.ErrorContext(ctx, "login failed", "error", err)
		jsonError(w, http.StatusInternalServerError, "internal error")
		return
	}
	a.loginBackoff.Success(account)
	a.loginIPBackoff.Undo(net)
	a.loginAccountBackoff.Success(subject)
	a.rememberDevice(ctx, w, r, subject)
	clearLegacySession(w, r)
	http.SetCookie(w, &http.Cookie{
		Name: SessionCookie, Value: token, Path: "/", Expires: expires,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
	w.WriteHeader(http.StatusNoContent)
}

// handleLogout ends the session. A single sign-on session is also told
// where to end its session at the identity provider (RP-initiated logout)
// when the provider has an end_session_endpoint: 200 {"end_session_url"}.
func (a *API) handleLogout(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	endSession := ""
	if c, err := r.Cookie(SessionCookie); err == nil && a.cfg.SSO != nil {
		if u, err := a.sessions.Lookup(ctx, a.pool, c.Value); err == nil && u.Kind == auth.KindOIDC {
			endSession = a.cfg.SSO.EndSessionURL()
		}
	}
	for _, name := range []string{SessionCookie, legacySessionCookie} {
		if c, err := r.Cookie(name); err == nil {
			if err := a.sessions.Logout(ctx, a.pool, c.Value); err != nil {
				a.log.ErrorContext(ctx, "logout failed", "error", err)
				jsonError(w, http.StatusInternalServerError, "internal error")
				return
			}
		}
	}
	// A browser whose request waits for approval has no session, only the
	// display cookie: it signs out of the provider too (to switch account).
	if clearPendingCookie(w, r) && a.cfg.SSO != nil {
		endSession = a.cfg.SSO.EndSessionURL()
	}
	clearLegacySession(w, r)
	http.SetCookie(w, &http.Cookie{
		Name: SessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
	if endSession != "" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"end_session_url": endSession})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// clearLegacySession expires the session cookie of an earlier version.
func clearLegacySession(w http.ResponseWriter, r *http.Request) {
	if _, err := r.Cookie(legacySessionCookie); err == nil {
		http.SetCookie(w, &http.Cookie{
			Name: legacySessionCookie, Value: "", Path: "/", MaxAge: -1,
			HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
		})
	}
}

func (a *API) handleMe(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	token := ""
	if c, err := r.Cookie(SessionCookie); err == nil {
		token = c.Value
	}
	u, err := a.sessions.Lookup(ctx, a.pool, token)
	if errors.Is(err, auth.ErrNoSession) {
		jsonError(w, http.StatusUnauthorized, "not signed in")
		return
	}
	if err != nil {
		a.log.ErrorContext(ctx, "session lookup failed", "error", err)
		jsonError(w, http.StatusInternalServerError, "internal error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"subject": u.Subject, "email": u.Email, "role": u.Role,
		"kind": u.Kind, "display_name": u.DisplayName, "must_change_password": u.MustChangePassword,
	})
}

// staticUI serves the built UI with a fallback to index.html for client-side
// routes. Dot files are never served.
func (a *API) staticUI() http.Handler {
	root := http.Dir(a.cfg.UIDir)
	files := http.FileServer(root)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		clean := path.Clean("/" + r.URL.Path)
		if strings.Contains(clean, "/.") {
			http.NotFound(w, r)
			return
		}
		if clean != "/" {
			if !isFile(root, clean) {
				if path.Ext(clean) != "" { // a missing asset is a 404, not the app shell
					http.NotFound(w, r)
					return
				}
				r = r.Clone(r.Context())
				r.URL.Path = "/"
			}
		}
		switch {
		case r.URL.Path == "/" || strings.HasSuffix(r.URL.Path, ".html"):
			w.Header().Set("Cache-Control", "no-cache")
		case hashedAsset.MatchString(path.Base(r.URL.Path)):
			// the build names these after their content: they never change
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		}
		serveCompressed(files, w, r)
	})
}

// isFile reports whether name is a regular file under root. http.Dir
// confines the lookup to the directory.
func isFile(root http.Dir, name string) bool {
	f, err := root.Open(name)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	return err == nil && !st.IsDir()
}

// handleHealth reports whether the server can reach its database. It is
// unauthenticated and says nothing else (used by `scanit-server healthcheck`)
// beyond the ranking warm-up and whether a certificate nears its end.
func (a *API) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := a.pool.Ping(ctx); err != nil {
		jsonError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	// ranking: "warming" while the start-up ranking is computed (lists and
	// summaries are then answered by SQL, slower), "ready" afterwards
	state := "warming"
	if a.warm.Load() {
		state = "ready"
	}
	// certificates: "expiring" when an internal CA or a server certificate
	// ends within 30 days (the log names it), "ok" otherwise
	certs := "ok"
	if len(a.expiring(time.Now())) > 0 {
		certs = "expiring"
	}
	_, _ = w.Write([]byte(`{"status":"ok","ranking":"` + state + `","certificates":"` + certs + `"}` + "\n"))
}

// throttleKey groups client addresses for login throttling: an IPv6 client
// controls a whole /64, so it is counted as one (F-25).
func throttleKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	if addr.Is6() {
		if p, err := addr.Prefix(64); err == nil {
			return p.String()
		}
	}
	return addr.String()
}

// DeviceCookie marks a browser that signed in to an account before. Only a
// hash of its value is stored (known_devices); it bypasses nothing but the
// account-wide login back-off (F-25).
const DeviceCookie = "scanit_device"

const knownDeviceTTL = 90 * 24 * time.Hour

// maxKnownDevices bounds the browsers remembered per account.
const maxKnownDevices = 10

// knownDeviceMaxFailures is how many failed logins presented with a
// known-device cookie it survives: past that it no longer shortens the
// back-off and is forgotten (F-42).
const knownDeviceMaxFailures = 3

// deviceHash returns the stored hash of the request's known-device cookie.
func deviceHash(r *http.Request) ([]byte, bool) {
	c, err := r.Cookie(DeviceCookie)
	if err != nil || c.Value == "" || len(c.Value) > 128 {
		return nil, false
	}
	sum := sha256.Sum256([]byte(c.Value))
	return sum[:], true
}

// knownDevice reports whether the request comes from a browser that signed
// in to this same account before, with fewer than knownDeviceMaxFailures
// failed logins since.
func (a *API) knownDevice(ctx context.Context, r *http.Request, subject string) bool {
	h, ok := deviceHash(r)
	if !ok {
		return false
	}
	var known bool
	if err := a.pool.QueryRow(ctx, `select exists (select 1 from known_devices k join users u on u.id = k.user_id
		where k.id_hash = $1 and u.subject = $2 and k.expires_at > now() and k.failures < $3)`, h, subject, knownDeviceMaxFailures).Scan(&known); err != nil {
		a.log.ErrorContext(ctx, "known device lookup failed", "error", err)
		return false
	}
	return known
}

// knownDeviceFailed counts a failed login presented with a known-device
// cookie of the account; the cookie is forgotten after too many.
func (a *API) knownDeviceFailed(ctx context.Context, r *http.Request, subject string) {
	h, ok := deviceHash(r)
	if !ok {
		return
	}
	if _, err := a.pool.Exec(ctx, `update known_devices k set failures = failures + 1 from users u
		where u.id = k.user_id and k.id_hash = $1 and u.subject = $2`, h, subject); err != nil {
		a.log.ErrorContext(ctx, "known device failure count", "error", err)
		return
	}
	if _, err := a.pool.Exec(ctx, "delete from known_devices where id_hash = $1 and failures >= $2", h, knownDeviceMaxFailures); err != nil {
		a.log.ErrorContext(ctx, "known device failure count", "error", err)
	}
}

// rememberDevice marks the browser as known to the account after a
// successful login: a browser already known keeps its cookie (the row is
// refreshed and its failures reset), a new one gets a new cookie, and an
// account keeps its maxKnownDevices most recent browsers.
func (a *API) rememberDevice(ctx context.Context, w http.ResponseWriter, r *http.Request, subject string) {
	expires := time.Now().Add(knownDeviceTTL)
	value := ""
	if h, ok := deviceHash(r); ok {
		tag, err := a.pool.Exec(ctx, `update known_devices k set last_used = now(), expires_at = $3, failures = 0 from users u
			where u.id = k.user_id and k.id_hash = $1 and u.subject = $2`, h, subject, expires)
		if err != nil {
			a.log.ErrorContext(ctx, "known device refresh failed", "error", err)
			return
		}
		if tag.RowsAffected() == 1 {
			c, _ := r.Cookie(DeviceCookie)
			value = c.Value
		}
	}
	if value == "" {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return
		}
		value = base64.RawURLEncoding.EncodeToString(raw)
		sum := sha256.Sum256([]byte(value))
		if _, err := a.pool.Exec(ctx, `insert into known_devices (id_hash, user_id, expires_at)
			select $1, id, $3 from users where subject = $2`, sum[:], subject, expires); err != nil {
			a.log.ErrorContext(ctx, "known device write failed", "error", err)
			return
		}
		if _, err := a.pool.Exec(ctx, `delete from known_devices where id_hash in (select k.id_hash from known_devices k join users u on u.id = k.user_id
			where u.subject = $1 order by k.last_used desc offset $2)`, subject, maxKnownDevices); err != nil {
			a.log.ErrorContext(ctx, "known device pruning failed", "error", err)
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name: DeviceCookie, Value: value, Path: "/auth/", Expires: expires,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
}

// hashedAsset matches the file names a UI build gives content-hashed assets
// (name-<hash>.js, name.<hash>.css): at least 8 hash characters.
var hashedAsset = regexp.MustCompile(`[.-][A-Za-z0-9_]{8,}\.[a-z0-9]+$`)

// compressible are the extensions of static files worth gzipping; images,
// fonts and archives are compressed already.
var compressible = map[string]bool{
	".html": true, ".js": true, ".mjs": true, ".css": true, ".json": true, ".svg": true,
	".map": true, ".txt": true, ".xml": true, ".webmanifest": true, ".wasm": true,
}

// serveCompressed serves a static file gzipped when the client accepts it
// and the file type gains from it (not for range requests).
func serveCompressed(files http.Handler, w http.ResponseWriter, r *http.Request) {
	ext := strings.ToLower(path.Ext(r.URL.Path))
	if r.URL.Path == "/" {
		ext = ".html"
	}
	w.Header().Add("Vary", "Accept-Encoding")
	if !compressible[ext] || r.Header.Get("Range") != "" || !acceptsGzip(r) {
		files.ServeHTTP(w, r)
		return
	}
	gz := gzip.NewWriter(w)
	gw := &gzipResponse{ResponseWriter: w, gz: gz}
	files.ServeHTTP(gw, r)
	if gw.compressing {
		_ = gz.Close()
	}
}

func acceptsGzip(r *http.Request) bool {
	for _, part := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		name, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if strings.EqualFold(strings.TrimSpace(name), "gzip") && strings.ReplaceAll(strings.TrimSpace(params), " ", "") != "q=0" {
			return true
		}
	}
	return false
}

// gzipResponse compresses a 200 response body; other statuses (304, 404,
// 416) pass through unchanged.
type gzipResponse struct {
	http.ResponseWriter
	gz          *gzip.Writer
	decided     bool
	compressing bool
}

func (g *gzipResponse) WriteHeader(code int) {
	if !g.decided {
		g.decided = true
		if code == http.StatusOK {
			g.compressing = true
			h := g.Header()
			h.Del("Content-Length")
			h.Set("Content-Encoding", "gzip")
		}
	}
	g.ResponseWriter.WriteHeader(code)
}

func (g *gzipResponse) Write(p []byte) (int, error) {
	if !g.decided {
		g.WriteHeader(http.StatusOK)
	}
	if g.compressing {
		return g.gz.Write(p)
	}
	return g.ResponseWriter.Write(p)
}
