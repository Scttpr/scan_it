// Package api implements the three Connect services of the contract and the
// plain HTTP authentication endpoints, on two separate handlers: one for
// collectors (mutual TLS) and one for users (session cookie).
package api

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"scanit.local/scanit/internal/server/auth"
	"scanit.local/scanit/internal/server/ingest"
	"scanit.local/scanit/internal/server/pki"
	"scanit.local/scanit/internal/server/sso"
)

// Request size limits.
const (
	MaxCollectorRequestBytes = 16 << 20
	MaxUserRequestBytes      = 1 << 20
	requestTimeout           = 30 * time.Second
	pushTimeout              = 2 * time.Minute
)

// Config holds the tunables of the API.
type Config struct {
	CollectorCertTTL time.Duration // lifetime of collector certificates
	PollInterval     time.Duration // told to collectors
	SessionTTL       time.Duration // absolute session lifetime
	SessionIdle      time.Duration // idle timeout
	CORSOrigin       string        // exact origin allowed for UI development; empty = none
	UIDir            string        // directory with the built UI; empty = not served
	HSTS             bool          // the user listener speaks TLS
	// TrustedProxies are the reverse proxies whose X-Forwarded-For header
	// is believed. Empty: the TCP peer is the client.
	TrustedProxies []netip.Prefix
	// PushesPerMinute is the PushObservations budget per collector.
	PushesPerMinute int
	// NewDevicesPerHour is the budget of new devices per collector; 0 keeps
	// the default, negative disables the limit.
	NewDevicesPerHour int
	// SSO is the OpenID Connect relying party; nil: single sign-on is off.
	SSO *sso.Client
	// LocalAdminsOnly refuses password sign-in to local accounts that are
	// not admins (with SSO: the local admin is the break-glass account).
	LocalAdminsOnly bool
	// ServerCertificates, when set, reports the server's own TLS certificates
	// for the expiry warning of /healthz and the log.
	ServerCertificates func() []CertValidity
}

func (c *Config) defaults() {
	if c.CollectorCertTTL <= 0 {
		c.CollectorCertTTL = 30 * 24 * time.Hour
	}
	if c.PollInterval <= 0 {
		c.PollInterval = 30 * time.Second
	}
	if c.SessionTTL <= 0 {
		c.SessionTTL = 12 * time.Hour
	}
	if c.SessionIdle <= 0 {
		c.SessionIdle = 2 * time.Hour
	}
	if c.PushesPerMinute <= 0 {
		c.PushesPerMinute = 120
	}
}

// API is the server's request-handling state.
type API struct {
	pool     *pgxpool.Pool
	log      *slog.Logger
	cas      pki.Source
	ing      *ingest.Ingester
	cfg      Config
	sessions auth.Sessions

	// Login throttling (F-04): exponential back-off per account as seen
	// from one client address, and per client address. Neither is a hard
	// block and neither is shared between clients.
	loginBackoff, loginIPBackoff *auth.Backoff
	// Per account whatever the address (F-25): slows guessing spread over
	// many addresses, never locks the account out (at most a minute).
	loginAccountBackoff *auth.Backoff
	// Wrong current passwords given to ChangeMyPassword, per account: a
	// stolen session must not become a fast password oracle.
	passwordBackoff *auth.Backoff
	// Single sign-on starts and callbacks per client network: each callback
	// can make a request to the identity provider.
	ssoByIP          *auth.Limiter
	enrolByIP        *auth.Limiter
	pushByCollector  *auth.Limiter
	renewByCollector *auth.Limiter
	querySlots       chan struct{}
	ranks            rankingCache
	warm             atomic.Bool // the start-up ranking warm-up is over (healthz: ranking ready)
}

// New builds the API.
func New(pool *pgxpool.Pool, log *slog.Logger, cas pki.Source, cfg Config) *API {
	cfg.defaults()
	ing := ingest.New(pool, log)
	switch {
	case cfg.NewDevicesPerHour > 0:
		ing.NewDevicesPerHour = cfg.NewDevicesPerHour
	case cfg.NewDevicesPerHour < 0:
		ing.NewDevicesPerHour = 0
	}
	return &API{
		pool: pool, log: log, cas: cas, cfg: cfg,
		ing:                 ing,
		sessions:            auth.Sessions{TTL: cfg.SessionTTL, Idle: cfg.SessionIdle, LocalAdminsOnly: cfg.LocalAdminsOnly},
		loginBackoff:        &auth.Backoff{Free: 3, Base: time.Second, Max: 5 * time.Minute},
		loginIPBackoff:      &auth.Backoff{Free: 20, Base: time.Second, Max: time.Minute},
		loginAccountBackoff: &auth.Backoff{Free: 10, Base: time.Second, Max: time.Minute},
		passwordBackoff:     &auth.Backoff{Free: 3, Base: time.Second, Max: 5 * time.Minute},
		ssoByIP:             &auth.Limiter{Max: 30, Window: time.Minute},
		enrolByIP:           &auth.Limiter{Max: 10, Window: time.Minute},
		pushByCollector:     &auth.Limiter{Max: cfg.PushesPerMinute, Window: time.Minute},
		renewByCollector:    &auth.Limiter{Max: 6, Window: time.Hour},
		querySlots:          make(chan struct{}, 32),
	}
}

// querier is satisfied by both the pool and a transaction.
type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// internal logs the real error and returns a generic one: database details
// never reach a client.
func (a *API) internal(ctx context.Context, what string, err error) error {
	if ctx.Err() != nil {
		return connect.NewError(connect.CodeCanceled, errors.New("request cancelled or timed out"))
	}
	var ce *connect.Error
	if errors.As(err, &ce) {
		return err
	}
	a.log.ErrorContext(ctx, "request failed", "what", what, "error", err)
	return connect.NewError(connect.CodeInternal, errors.New("internal error"))
}

func invalidArg(format string, args ...any) error {
	return connect.NewError(connect.CodeInvalidArgument, errors.New(sprintf(format, args...)))
}

func notFound(what string) error {
	return connect.NewError(connect.CodeNotFound, errors.New(what+" not found"))
}

// parseID validates a UUID from a request.
func parseID(field, value string) (string, error) {
	u, err := uuid.Parse(value)
	if err != nil || len(value) != 36 {
		return "", invalidArg("%s must be a UUID", field)
	}
	return u.String(), nil
}

// optionalID is parseID for fields that may be empty.
func optionalID(field, value string) (string, error) {
	if value == "" {
		return "", nil
	}
	return parseID(field, value)
}

// clientIP is the address of the user's browser. Behind a reverse proxy
// every request comes from the proxy, so throttling by TCP peer would let
// one attacker lock everybody out: when (and only when) the peer is a
// configured trusted proxy, the right-most address of X-Forwarded-For that
// is not itself a trusted proxy is used.
func (a *API) clientIP(r *http.Request) string {
	peer := remoteIP(r)
	if !a.trustedProxy(peer) {
		return peer
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop := strings.TrimSpace(hops[i])
		addr, err := netip.ParseAddr(hop)
		if err != nil {
			break // garbage: stop believing the header
		}
		if !a.trustedProxy(hop) {
			return addr.Unmap().String()
		}
	}
	return peer
}

func (a *API) trustedProxy(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, p := range a.cfg.TrustedProxies {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// cleanText bounds and strips a human-entered string (names, reasons).
func cleanText(s string, maxLen int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	s = strings.TrimSpace(s)
	if len(s) > maxLen {
		s = strings.ToValidUTF8(s[:maxLen], "")
	}
	return s
}
