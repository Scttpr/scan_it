package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrPasswordPolicy is returned for a password outside the length policy.
var ErrPasswordPolicy = fmt.Errorf("password must be %d to %d characters", MinPasswordLength, maxPasswordLength)

// CheckPassword applies the password policy: the same for an account made
// with the CLI, the web app or a password change.
func CheckPassword(password string) error {
	if len(password) < MinPasswordLength || len(password) > maxPasswordLength {
		return ErrPasswordPolicy
	}
	return nil
}

// otpAlphabet has no look-alike characters (0/O, 1/l/I).
const otpAlphabet = "abcdefghjkmnpqrstuvwxyz23456789"

// GeneratePassword returns a random one-time password: four groups of five
// characters from a 31-character alphabet (about 99 bits), easy to read out
// and type.
func GeneratePassword() string {
	var b strings.Builder
	for i := range 20 {
		if i > 0 && i%5 == 0 {
			b.WriteByte('-')
		}
		b.WriteByte(otpAlphabet[randIndex(len(otpAlphabet))])
	}
	return b.String()
}

// randIndex returns a uniform random number in [0, n) for n < 256.
func randIndex(n int) int {
	limit := 256 - 256%n // rejection sampling: no modulo bias
	var buf [1]byte
	for {
		if _, err := rand.Read(buf[:]); err != nil {
			panic(err) // crypto/rand never fails on supported platforms
		}
		if int(buf[0]) < limit {
			return int(buf[0]) % n
		}
	}
}

// ErrAccountDisabled is returned when a disabled single sign-on account
// signs in: the identity provider vouched for the person, scanit refuses.
var ErrAccountDisabled = errors.New("account disabled")

// UserAdminLock is the advisory lock that serialises changes to accounts'
// roles and states (user administration, and the role refresh of a single
// sign-on), so the last-admin rule cannot be raced.
const UserAdminLock = 7226013

// OtherEnabledAdmins counts the enabled admins other than the account id,
// only local ones when localOnly. Called with UserAdminLock held.
func OtherEnabledAdmins(ctx context.Context, tx pgx.Tx, id string, localOnly bool) (int, error) {
	var n int
	err := tx.QueryRow(ctx, `select count(*) from users where role = 'admin' and disabled_at is null and id <> $1
		and (not $2 or issuer is null)`, id, localOnly).Scan(&n)
	return n, err
}

// OIDCIdentity is what a verified ID token says about a person.
type OIDCIdentity struct {
	Issuer  string // iss
	Subject string // sub: with the issuer, the stable identity
	// Name is the preferred account name (preferred_username, else email,
	// else sub). It names a new account (oidc:<name>) and is never used to
	// find an existing one.
	Name        string
	DisplayName string
	Email       string
}

// OIDCSubject is the users.subject of a single sign-on account named name.
func OIDCSubject(name string) string { return "oidc:" + accountName(name) }

// accountName maps an identity provider's account name onto the characters
// of a local account name.
func accountName(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		if b.Len() >= 64 {
			break
		}
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' || r == '@' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "user"
	}
	return b.String()
}

// LoginOIDC signs in a person the identity provider authenticated, in one
// transaction: the account is found by (issuer, sub) or created (just in
// time), its e-mail, display name and role are refreshed from this login,
// a changed role ends its other sessions and forgets its known browsers,
// and a session is issued. A disabled account gets ErrAccountDisabled (the
// refusal is audited). role must be a valid role: a person no rule maps to
// a role never reaches this.
func (s Sessions) LoginOIDC(ctx context.Context, pool *pgxpool.Pool, id OIDCIdentity, role, oldToken, remote string) (string, time.Time, string, error) {
	if !ValidRole(role) || id.Issuer == "" || id.Subject == "" {
		return "", time.Time{}, "", errors.New("oidc login: invalid identity or role")
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return "", time.Time{}, "", fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	// Taken before any row lock, in the same order as user administration.
	if _, err := tx.Exec(ctx, "select pg_advisory_xact_lock($1)", UserAdminLock); err != nil {
		return "", time.Time{}, "", fmt.Errorf("lock: %w", err)
	}
	var userID, subject, oldRole string
	var disabled bool
	err = tx.QueryRow(ctx, `select id, subject, role, disabled_at is not null from users
		where issuer = $1 and oidc_subject = $2 for update`, id.Issuer, id.Subject).Scan(&userID, &subject, &oldRole, &disabled)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		subject, err = freeOIDCSubject(ctx, tx, id)
		if err != nil {
			return "", time.Time{}, "", err
		}
		if err := tx.QueryRow(ctx, `insert into users (subject, email, role, display_name, issuer, oidc_subject)
			values ($1, $2, $3, $4, $5, $6) returning id`,
			subject, id.Email, role, id.DisplayName, id.Issuer, id.Subject).Scan(&userID); err != nil {
			return "", time.Time{}, "", fmt.Errorf("provision user: %w", err)
		}
		if _, err := tx.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ($1, 'oidc-provision', $1, $2)`,
			subject, map[string]any{"role": role, "issuer": id.Issuer}); err != nil {
			return "", time.Time{}, "", fmt.Errorf("audit: %w", err)
		}
	case err != nil:
		return "", time.Time{}, "", fmt.Errorf("look up user: %w", err)
	case disabled:
		if _, err := tx.Exec(ctx, "insert into audit_log (actor, action, target, detail) values ($1, 'login', $1, $2)",
			subject, map[string]any{"ok": false, "remote": remote, "method": "oidc", "reason": "disabled"}); err != nil {
			return "", time.Time{}, "", fmt.Errorf("audit: %w", err)
		}
		if err := tx.Commit(ctx); err != nil {
			return "", time.Time{}, "", fmt.Errorf("commit: %w", err)
		}
		return "", time.Time{}, subject, ErrAccountDisabled
	default:
		if oldRole == RoleAdmin && role != RoleAdmin {
			// The identity provider is authoritative: the demotion of the
			// last enabled admin applies (keeping admin rights the provider
			// withdrew is the greater risk; `scanit-server admin
			// create-user` on the server host recovers), loudly (F-59).
			others, err := OtherEnabledAdmins(ctx, tx, userID, false)
			if err != nil {
				return "", time.Time{}, "", fmt.Errorf("count admins: %w", err)
			}
			if others == 0 {
				slog.WarnContext(ctx, "the identity provider demoted the last enabled admin: no admin is left; create one with `scanit-server admin create-user`",
					"subject", subject, "role", role)
				if _, err := tx.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ($1, 'oidc-last-admin-demoted', $1, $2)`,
					subject, map[string]any{"from": oldRole, "to": role}); err != nil {
					return "", time.Time{}, "", fmt.Errorf("audit: %w", err)
				}
			}
		}
		if _, err := tx.Exec(ctx, "update users set email = $2, display_name = $3, role = $4 where id = $1",
			userID, id.Email, id.DisplayName, role); err != nil {
			return "", time.Time{}, "", fmt.Errorf("refresh user: %w", err)
		}
		if role != oldRole {
			// The identity provider changed what this person may do: what
			// was granted under the old role ends now.
			if err := RevokeUser(ctx, tx, userID); err != nil {
				return "", time.Time{}, "", err
			}
			if _, err := tx.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ($1, 'oidc-role-change', $1, $2)`,
				subject, map[string]any{"from": oldRole, "to": role}); err != nil {
				return "", time.Time{}, "", fmt.Errorf("audit: %w", err)
			}
		}
	}
	token, expires, err := s.issue(ctx, tx, userID, subject, oldToken, map[string]any{"ok": true, "remote": remote, "method": "oidc"})
	if err != nil {
		return "", time.Time{}, "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", time.Time{}, "", fmt.Errorf("commit: %w", err)
	}
	return token, expires, subject, nil
}

// WithdrawOIDC handles a person the identity provider authenticated but no
// longer maps to a role (F-58): an existing account for (issuer, sub) loses
// its sessions and known browsers, and the withdrawal is audited. The
// account itself stays (its role column keeps the last granted role; the
// next sign-in is refused again unless the provider grants a role). It
// returns the account's subject, empty when there is none.
func WithdrawOIDC(ctx context.Context, pool *pgxpool.Pool, id OIDCIdentity) (string, error) {
	if id.Issuer == "" || id.Subject == "" {
		return "", nil
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return "", fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, "select pg_advisory_xact_lock($1)", UserAdminLock); err != nil {
		return "", fmt.Errorf("lock: %w", err)
	}
	var userID, subject, role string
	err = tx.QueryRow(ctx, "select id, subject, role from users where issuer = $1 and oidc_subject = $2 for update",
		id.Issuer, id.Subject).Scan(&userID, &subject, &role)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("look up user: %w", err)
	}
	if err := RevokeUser(ctx, tx, userID); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ($1, 'oidc-role-withdrawn', $1, $2)`,
		subject, map[string]any{"role": role, "issuer": id.Issuer, "sub": id.Subject}); err != nil {
		return "", fmt.Errorf("audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return "", fmt.Errorf("commit: %w", err)
	}
	return subject, nil
}

// freeOIDCSubject returns oidc:<name> for a new account, or, when another
// account already has it, a variant suffixed with a hash of the identity
// (two people with the same name at the identity provider, or a renamed one).
func freeOIDCSubject(ctx context.Context, tx pgx.Tx, id OIDCIdentity) (string, error) {
	subject := OIDCSubject(id.Name)
	var taken bool
	if err := tx.QueryRow(ctx, "select exists (select 1 from users where subject = $1)", subject).Scan(&taken); err != nil {
		return "", fmt.Errorf("check subject: %w", err)
	}
	if !taken {
		return subject, nil
	}
	sum := sha256.Sum256([]byte(id.Issuer + "\x00" + id.Subject))
	return subject + "-" + hex.EncodeToString(sum[:4]), nil
}
