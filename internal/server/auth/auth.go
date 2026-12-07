// Package auth implements local accounts for the user API: argon2id password
// hashes, server-side sessions whose identifiers are stored hashed, and the
// throttling used for logins and enrolment.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/argon2"
)

// Roles, weakest first.
const (
	RoleViewer   = "viewer"
	RoleOperator = "operator"
	RoleAdmin    = "admin"
)

func roleRank(role string) int {
	switch role {
	case RoleViewer:
		return 1
	case RoleOperator:
		return 2
	case RoleAdmin:
		return 3
	}
	return 0
}

// ValidRole reports whether role is one of the three roles.
func ValidRole(role string) bool { return roleRank(role) > 0 }

// RoleAtLeast reports whether a user with role `have` may do what needs
// role `need`. Unknown roles never satisfy anything.
func RoleAtLeast(have, need string) bool {
	return roleRank(have) > 0 && roleRank(need) > 0 && roleRank(have) >= roleRank(need)
}

// argon2id parameters (RFC 9106, second recommended option scaled for a
// small server): 64 MiB, 3 passes, 2 lanes.
const (
	argonTime    = 3
	argonMemory  = 64 * 1024
	argonThreads = 2
	argonKeyLen  = 32
	argonSaltLen = 16
	// MinPasswordLength is enforced when an account is created.
	MinPasswordLength = 12
	maxPasswordLength = 1024
)

// hashSlots bounds concurrent hashing: each one needs 64 MiB.
var hashSlots = make(chan struct{}, 4)

// HashPassword returns a PHC-format argon2id hash.
func HashPassword(password string) (string, error) {
	if err := CheckPassword(password); err != nil {
		return "", err
	}
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("salt: %w", err)
	}
	hashSlots <- struct{}{}
	key := argon2.IDKey([]byte(password), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	<-hashSlots
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// ErrBusy is returned when no hashing slot frees up before the request
// context ends.
var ErrBusy = errors.New("server is busy, try again")

// VerifyPassword checks a password against a PHC argon2id hash in constant
// time, waiting as long as it takes for a hashing slot.
func VerifyPassword(encoded, password string) bool {
	ok, _ := VerifyPasswordContext(context.Background(), encoded, password)
	return ok
}

// VerifyPasswordContext is VerifyPassword giving up with ErrBusy when ctx
// ends before a hashing slot is free: a burst of attempts cannot hold a
// request waiting beyond its deadline.
func VerifyPasswordContext(ctx context.Context, encoded, password string) (bool, error) {
	if len(password) > maxPasswordLength {
		return false, nil
	}
	key, want, ok := parseHash(encoded, password)
	if !ok {
		return false, nil
	}
	select {
	case hashSlots <- struct{}{}:
	case <-ctx.Done():
		return false, ErrBusy
	}
	got := key()
	<-hashSlots
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// parseHash reads a PHC argon2id hash and returns the derivation of
// password with its parameters, and the expected key.
func parseHash(encoded, password string) (func() []byte, []byte, bool) {
	fail := func() (func() []byte, []byte, bool) { return nil, nil, false }
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return fail()
	}
	var version int
	var memory, passes uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return fail()
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &passes, &threads); err != nil {
		return fail()
	}
	// Refuse absurd parameters from a tampered row rather than burn memory.
	if memory > 1<<20 || passes == 0 || passes > 16 || threads == 0 {
		return fail()
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return fail()
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) == 0 || len(want) > 128 {
		return fail()
	}
	return func() []byte {
		return argon2.IDKey([]byte(password), salt, passes, memory, threads, uint32(len(want))) //nolint:gosec // length bounded above
	}, want, true
}

// Account kinds.
const (
	KindLocal = "local"
	KindOIDC  = "oidc"
)

// User is an authenticated account.
type User struct {
	ID          string
	Subject     string
	Email       string
	Role        string
	Kind        string // KindLocal or KindOIDC
	DisplayName string
	// MustChangePassword: a local account signed in with a one-time
	// password; it may do nothing but choose a new one.
	MustChangePassword bool
}

// Subject returns the subject of a local account name.
func Subject(username string) string { return "local:" + strings.ToLower(strings.TrimSpace(username)) }

// ValidUsername reports whether a local account name is acceptable.
func ValidUsername(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for _, r := range name {
		ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' || r == '@'
		if !ok {
			return false
		}
	}
	return true
}

// CreateUser creates or updates a local account. There is no default
// account: the first admin is created with the CLI. An existing account is
// also enabled again and loses any pending one-time password (break-glass
// recovery from the server host).
func CreateUser(ctx context.Context, pool *pgxpool.Pool, username, email, role, password string) error {
	if !ValidUsername(username) {
		return errors.New("user name must be 1 to 64 characters of letters, digits, '.', '_', '-' or '@'")
	}
	if !ValidRole(role) {
		return fmt.Errorf("unknown role %q", role)
	}
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	var id string
	if err := tx.QueryRow(ctx, `insert into users (subject, email, role, password_hash) values ($1, $2, $3, $4)
		on conflict (subject) do update set email = excluded.email, role = excluded.role, password_hash = excluded.password_hash,
			disabled_at = null, must_change_password = false
		returning id`, Subject(username), email, role, hash).Scan(&id); err != nil {
		return fmt.Errorf("store user: %w", err)
	}
	// A changed password or role ends every existing session and forgets
	// the browsers known to the account (their cookie bypasses the login
	// back-off).
	if err := RevokeUser(ctx, tx, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ('cli', 'create-user', $1, $2)`,
		Subject(username), map[string]any{"role": role}); err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	return tx.Commit(ctx)
}

// dummyHash equalises the time of a login for an unknown user.
var dummyHash = sync.OnceValue(func() string {
	h, _ := HashPassword("not-a-real-password-just-timing")
	return h
})

// ErrBadCredentials is returned for any failed login, whatever the cause.
var ErrBadCredentials = errors.New("invalid user name or password")

// Sessions manages server-side sessions.
type Sessions struct {
	// TTL is the absolute lifetime, Idle the maximum time between requests.
	TTL, Idle time.Duration
	// LocalAdminsOnly refuses password sign-in to local accounts that are
	// not admins (single sign-on is the normal way in; a local admin is the
	// break-glass account).
	LocalAdminsOnly bool
}

func hashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// Login verifies the credentials and, in one transaction, creates a session,
// revokes the session presented with the request (rotation), stamps
// last_login and writes the audit row. It returns the new session token.
// A disabled account, a single sign-on account and, with LocalAdminsOnly, a
// local account that is not an admin are refused like an unknown user.
func (s Sessions) Login(ctx context.Context, pool *pgxpool.Pool, username, password, oldToken, remote string) (string, time.Time, error) {
	var id, subject, role string
	var hash *string
	var disabled bool
	err := pool.QueryRow(ctx, "select id, subject, coalesce(role, ''), password_hash, disabled_at is not null from users where subject = $1",
		Subject(username)).Scan(&id, &subject, &role, &hash, &disabled)
	switch {
	case errors.Is(err, pgx.ErrNoRows) ||
		(err == nil && (hash == nil || *hash == "" || disabled || (s.LocalAdminsOnly && role != RoleAdmin))):
		if _, err := VerifyPasswordContext(ctx, dummyHash(), password); err != nil {
			return "", time.Time{}, err
		}
		return "", time.Time{}, ErrBadCredentials
	case err != nil:
		return "", time.Time{}, fmt.Errorf("look up user: %w", err)
	}
	ok, err := VerifyPasswordContext(ctx, *hash, password)
	if err != nil {
		return "", time.Time{}, err
	}
	if !ok {
		return "", time.Time{}, ErrBadCredentials
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	token, expires, err := s.issue(ctx, tx, id, subject, oldToken, map[string]any{"ok": true, "remote": remote})
	if err != nil {
		return "", time.Time{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", time.Time{}, fmt.Errorf("commit: %w", err)
	}
	return token, expires, nil
}

// issue creates a session for a user whose credentials were verified,
// revokes the session presented with the request (rotation), stamps
// last_login and writes the login audit row, inside tx.
func (s Sessions) issue(ctx context.Context, tx pgx.Tx, userID, subject, oldToken string, detail map[string]any) (string, time.Time, error) {
	raw := make([]byte, 32) // 256 bits
	if _, err := rand.Read(raw); err != nil {
		return "", time.Time{}, fmt.Errorf("session id: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	expires := time.Now().Add(s.TTL)
	if oldToken != "" {
		if _, err := tx.Exec(ctx, "update sessions set revoked_at = now() where id_hash = $1 and revoked_at is null",
			hashToken(oldToken)); err != nil {
			return "", time.Time{}, fmt.Errorf("rotate session: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, "insert into sessions (id_hash, user_id, expires_at) values ($1, $2, $3)",
		hashToken(token), userID, expires); err != nil {
		return "", time.Time{}, fmt.Errorf("create session: %w", err)
	}
	if _, err := tx.Exec(ctx, "update users set last_login = now() where id = $1", userID); err != nil {
		return "", time.Time{}, fmt.Errorf("stamp login: %w", err)
	}
	if _, err := tx.Exec(ctx, "insert into audit_log (actor, action, target, detail) values ($1, 'login', $1, $2)",
		subject, detail); err != nil {
		return "", time.Time{}, fmt.Errorf("audit: %w", err)
	}
	return token, expires, nil
}

// ErrNoSession means the token is unknown, expired, idle for too long or
// revoked, or its account is disabled or waiting for approval.
var ErrNoSession = errors.New("no valid session")

// Lookup returns the user of a session token.
func (s Sessions) Lookup(ctx context.Context, pool *pgxpool.Pool, token string) (*User, error) {
	if token == "" || len(token) > 128 {
		return nil, ErrNoSession
	}
	u := &User{}
	var lastUsed time.Time
	err := pool.QueryRow(ctx, `select u.id, u.subject, u.email, u.role, u.display_name, u.must_change_password,
			case when u.issuer is null then 'local' else 'oidc' end, s.last_used
		from sessions s join users u on u.id = s.user_id
		where s.id_hash = $1 and s.revoked_at is null and s.expires_at > now() and s.last_used > now() - $2::interval
			and u.disabled_at is null
			and u.role is not null -- an account waiting for approval never has a session (defence in depth)
			and (not $3 or u.issuer is not null or u.role = 'admin')`, // LocalAdminsOnly also ends sessions opened before it
		hashToken(token), s.Idle, s.LocalAdminsOnly).Scan(&u.ID, &u.Subject, &u.Email, &u.Role, &u.DisplayName, &u.MustChangePassword, &u.Kind, &lastUsed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNoSession
	}
	if err != nil {
		return nil, fmt.Errorf("look up session: %w", err)
	}
	if time.Since(lastUsed) > time.Minute { // keep the idle clock without a write per request
		if _, err := pool.Exec(ctx, "update sessions set last_used = now() where id_hash = $1", hashToken(token)); err != nil {
			return nil, fmt.Errorf("touch session: %w", err)
		}
	}
	return u, nil
}

// Logout revokes a session and records it.
func (s Sessions) Logout(ctx context.Context, pool *pgxpool.Pool, token string) error {
	if token == "" || len(token) > 128 {
		return nil
	}
	_, err := pool.Exec(ctx, `with gone as (
			update sessions set revoked_at = now() where id_hash = $1 and revoked_at is null returning user_id)
		insert into audit_log (actor, action, target)
		select u.subject, 'logout', u.subject from gone join users u on u.id = gone.user_id`, hashToken(token))
	if err != nil {
		return fmt.Errorf("revoke session: %w", err)
	}
	return nil
}

// Limiter is a fixed-window attempt counter keyed by an arbitrary string
// (client address, user name, collector id). It is bounded in size.
type Limiter struct {
	Max    int
	Window time.Duration

	mu      sync.Mutex
	entries map[string]*window
}

type window struct {
	count int
	reset time.Time
}

var limiterMaxEntries = 50000

// Blocked reports whether the key has used up its attempts.
func (l *Limiter) Blocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.entries[key]
	return w != nil && time.Now().Before(w.reset) && w.count >= l.Max
}

// Hit counts one attempt and reports whether it is still within the limit.
func (l *Limiter) Hit(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.entries == nil {
		l.entries = map[string]*window{}
	}
	w := l.entries[key]
	if w == nil || !now.Before(w.reset) {
		if len(l.entries) >= limiterMaxEntries {
			// Bounded memory without refusing anyone: drop expired
			// windows, and if that is not enough the oldest ones.
			oldest, oldestKey := now.Add(l.Window), ""
			for k, e := range l.entries {
				if !now.Before(e.reset) {
					delete(l.entries, k)
				} else if e.reset.Before(oldest) {
					oldest, oldestKey = e.reset, k
				}
			}
			if len(l.entries) >= limiterMaxEntries {
				delete(l.entries, oldestKey)
			}
		}
		w = &window{reset: now.Add(l.Window)}
		l.entries[key] = w
	}
	w.count++
	return w.count <= l.Max
}

// Reset forgets a key (after a successful login).
func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}

// Backoff slows down repeated failures for a key (an account seen from an
// address, or an address) with an exponentially growing delay. It never
// blocks a key for good: once the delay has passed the next attempt is
// evaluated normally, and a success clears the key. Memory is bounded by
// evicting the least recently used keys.
type Backoff struct {
	Free    int           // failures that cost nothing
	Base    time.Duration // delay after the first counted failure, doubled each time
	Max     time.Duration // longest delay
	MaxKeys int           // 0 = 50000

	mu      sync.Mutex
	entries map[string]*backoffEntry
}

type backoffEntry struct {
	failures int
	until    time.Time
	last     time.Time
}

// Wait returns how long the key must still wait before its next attempt.
func (b *Backoff) Wait(key string) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	e := b.entries[key]
	if e == nil {
		return 0
	}
	return max(time.Until(e.until), 0)
}

// Begin admits an attempt and counts it as a failure before it is
// evaluated, in one step: it returns the remaining delay (attempt not
// admitted, nothing counted) or 0. Concurrent attempts therefore cannot all
// pass the check before any of them is counted. A success then calls
// Success (or Undo for a key that only counts failures).
func (b *Backoff) Begin(key string) time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	if e := b.entries[key]; e != nil {
		if wait := time.Until(e.until); wait > 0 {
			return wait
		}
	}
	b.failLocked(key)
	return 0
}

// Undo takes back one attempt counted by Begin that was not a failure, and
// the delay it caused.
func (b *Backoff) Undo(key string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	e := b.entries[key]
	if e == nil {
		return
	}
	e.failures = max(e.failures-1, 0)
	if e.failures <= b.Free {
		e.until = time.Time{}
	}
}

// Fail counts a failed attempt and sets the next delay.
func (b *Backoff) Fail(key string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failLocked(key)
}

func (b *Backoff) failLocked(key string) {
	now := time.Now()
	if b.entries == nil {
		b.entries = map[string]*backoffEntry{}
	}
	e := b.entries[key]
	if e == nil {
		limit := b.MaxKeys
		if limit <= 0 {
			limit = 50000
		}
		if len(b.entries) >= limit {
			oldest, oldestKey := now, ""
			for k, v := range b.entries {
				if !v.last.After(oldest) {
					oldest, oldestKey = v.last, k
				}
			}
			delete(b.entries, oldestKey)
		}
		e = &backoffEntry{}
		b.entries[key] = e
	}
	// A key left alone for a long time starts again from nothing.
	if !e.last.IsZero() && now.Sub(e.last) > 4*b.Max {
		e.failures = 0
	}
	e.failures++
	e.last = now
	if n := e.failures - b.Free; n > 0 {
		delay := b.Max
		if n < 30 && b.Base<<(n-1) < b.Max {
			delay = b.Base << (n - 1)
		}
		e.until = now.Add(delay)
	}
}

// Success forgets a key.
func (b *Backoff) Success(key string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.entries, key)
}

// RevokeUser ends every session of a user and forgets the browsers known to
// the account (known-device cookies).
func RevokeUser(ctx context.Context, tx pgx.Tx, userID string) error {
	if _, err := tx.Exec(ctx, "update sessions set revoked_at = now() where user_id = $1 and revoked_at is null", userID); err != nil {
		return fmt.Errorf("revoke sessions: %w", err)
	}
	if _, err := tx.Exec(ctx, "delete from known_devices where user_id = $1", userID); err != nil {
		return fmt.Errorf("forget known devices: %w", err)
	}
	return nil
}

// RevokeOtherSessions ends every session of a user but the one of keepToken
// and forgets the browsers known to the account (after the user changed
// their own password). It returns the number of sessions ended.
func RevokeOtherSessions(ctx context.Context, tx pgx.Tx, userID, keepToken string) (int64, error) {
	tag, err := tx.Exec(ctx, "update sessions set revoked_at = now() where user_id = $1 and revoked_at is null and id_hash <> $2",
		userID, hashToken(keepToken))
	if err != nil {
		return 0, fmt.Errorf("revoke sessions: %w", err)
	}
	if _, err := tx.Exec(ctx, "delete from known_devices where user_id = $1", userID); err != nil {
		return 0, fmt.Errorf("forget known devices: %w", err)
	}
	return tag.RowsAffected(), nil
}

// ErrNoSuchUser is returned by SetPassword for an unknown local account.
var ErrNoSuchUser = errors.New("no such local account")

// SetPassword replaces the password of an existing local account, ends its
// sessions and forgets its known browsers. The role is kept.
func SetPassword(ctx context.Context, pool *pgxpool.Pool, username, password, actor string) error {
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	var id string
	err = tx.QueryRow(ctx, `update users set password_hash = $2, must_change_password = false
		where subject = $1 and password_hash is not null returning id`,
		Subject(username), hash).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNoSuchUser
	}
	if err != nil {
		return fmt.Errorf("store password: %w", err)
	}
	if err := RevokeUser(ctx, tx, id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ($1, 'set-password', $2, '{}')`,
		actor, Subject(username)); err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	return tx.Commit(ctx)
}
