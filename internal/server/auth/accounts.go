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

// LoginOIDC signs in a person the identity provider authenticated when roles
// come from its claims (--oidc-role-source=claim), in one
// transaction: the account is found by (issuer, sub) or created (just in
// time), its e-mail, display name and role are refreshed from this login,
// a changed role ends its other sessions and forgets its known browsers,
// and a session is issued. A disabled account gets ErrAccountDisabled (the
// refusal is audited). role must be a valid role: a person no rule maps to
// a role never reaches this.
func (s Sessions) LoginOIDC(ctx context.Context, pool *pgxpool.Pool, id OIDCIdentity, role, oldToken, remote string) (string, time.Time, string, error) {
	if !ValidRole(role) {
		return "", time.Time{}, "", errors.New("oidc login: invalid role")
	}
	return s.loginOIDC(ctx, pool, id, role, 0, oldToken, remote)
}

// LoginOIDCApp signs in a person the identity provider authenticated when
// roles are managed in scanit (--oidc-role-source=app). The role is never
// taken from the provider: a new account is created with no role, waiting
// for an administrator's approval (ErrPendingApproval, no session); an
// account still waiting gets ErrPendingApproval again; an approved account
// keeps its role and only its e-mail and display name are refreshed. Past
// maxPending accounts waiting (rejected ones do not count), a new one is refused
// (ErrPendingQueueFull). Refusals are audited.
func (s Sessions) LoginOIDCApp(ctx context.Context, pool *pgxpool.Pool, id OIDCIdentity, maxPending int, oldToken, remote string) (string, time.Time, string, error) {
	return s.loginOIDC(ctx, pool, id, "", maxPending, oldToken, remote)
}

// ErrPendingApproval means the single sign-on account waits for an administrator
// to give it a role. No session is issued.
var ErrPendingApproval = errors.New("account waiting for approval")

// ErrPendingQueueFull means too many accounts already wait for approval; a new
// request is refused without creating an account.
var ErrPendingQueueFull = errors.New("too many accounts waiting for approval")

// loginOIDC is LoginOIDC with the role from the claim, or LoginOIDCApp
// when role is "".
func (s Sessions) loginOIDC(ctx context.Context, pool *pgxpool.Pool, id OIDCIdentity, role string, maxPending int, oldToken, remote string) (string, time.Time, string, error) {
	appManaged := role == ""
	if id.Issuer == "" || id.Subject == "" {
		return "", time.Time{}, "", errors.New("oidc login: invalid identity")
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
	refuse := func(subject, reason string, err error) (string, time.Time, string, error) {
		if _, aerr := tx.Exec(ctx, "insert into audit_log (actor, action, target, detail) values ($1, 'login', $1, $2)",
			subject, map[string]any{"ok": false, "remote": remote, "method": "oidc", "reason": reason}); aerr != nil {
			return "", time.Time{}, "", fmt.Errorf("audit: %w", aerr)
		}
		if cerr := tx.Commit(ctx); cerr != nil {
			return "", time.Time{}, "", fmt.Errorf("commit: %w", cerr)
		}
		return "", time.Time{}, subject, err
	}
	var userID, subject, oldRole string
	var disabled bool
	// A pending account has no role (NULL): "" here.
	err = tx.QueryRow(ctx, `select id, subject, coalesce(role, ''), disabled_at is not null from users
		where issuer = $1 and oidc_subject = $2 for update`, id.Issuer, id.Subject).Scan(&userID, &subject, &oldRole, &disabled)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		subject, err = freeOIDCSubject(ctx, tx, id)
		if err != nil {
			return "", time.Time{}, "", err
		}
		if appManaged {
			var waiting int
			if err := tx.QueryRow(ctx, "select count(*) from users where role is null and disabled_at is null").Scan(&waiting); err != nil {
				return "", time.Time{}, "", fmt.Errorf("count pending: %w", err)
			}
			if waiting >= maxPending {
				slog.WarnContext(ctx, "single sign-on: the approval queue is full; new requests are refused until some are approved, rejected or deleted on Admin > Users (bound: --oidc-max-pending)",
					"pending", waiting, "max", maxPending)
				return refuse(subject, "queue-full", ErrPendingQueueFull)
			}
		}
		var newRole *string // NULL: waiting for approval
		if !appManaged {
			newRole = &role
		}
		if err := tx.QueryRow(ctx, `insert into users (subject, email, role, display_name, issuer, oidc_subject)
			values ($1, $2, $3, $4, $5, $6) returning id`,
			subject, id.Email, newRole, id.DisplayName, id.Issuer, id.Subject).Scan(&userID); err != nil {
			return "", time.Time{}, "", fmt.Errorf("provision user: %w", err)
		}
		detail := map[string]any{"role": role, "issuer": id.Issuer}
		if appManaged {
			detail = map[string]any{"pending": true, "issuer": id.Issuer}
		}
		if _, err := tx.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ($1, 'oidc-provision', $1, $2)`,
			subject, detail); err != nil {
			return "", time.Time{}, "", fmt.Errorf("audit: %w", err)
		}
		if appManaged {
			return refuse(subject, "pending", ErrPendingApproval)
		}
	case err != nil:
		return "", time.Time{}, "", fmt.Errorf("look up user: %w", err)
	case disabled:
		return refuse(subject, "disabled", ErrAccountDisabled)
	case appManaged:
		// The role is scanit's: only the profile follows the provider.
		if _, err := tx.Exec(ctx, "update users set email = $2, display_name = $3 where id = $1",
			userID, id.Email, id.DisplayName); err != nil {
			return "", time.Time{}, "", fmt.Errorf("refresh user: %w", err)
		}
		if oldRole == "" {
			return refuse(subject, "pending", ErrPendingApproval)
		}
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
// longer maps to a role (F-58), or, in app mode, who is no longer in
// --oidc-allowed-groups: an existing account for (issuer, sub) loses
// its sessions and known browsers, and the withdrawal is audited. The
// account itself stays. With clearRole (claim mode: the provider is the
// source of roles and grants none any more) its role is cleared too, so it
// shows as role-less and no later switch to app mode gives the withdrawn
// role back; the next claim-mode sign-in maps the role from the claim
// again. Without (app mode: the role is scanit's), the role is kept for
// when the person is back in the allowed groups. It returns the account's
// subject, empty when there is none.
func WithdrawOIDC(ctx context.Context, pool *pgxpool.Pool, id OIDCIdentity, clearRole bool) (string, error) {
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
	err = tx.QueryRow(ctx, "select id, subject, coalesce(role, '') from users where issuer = $1 and oidc_subject = $2 for update",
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
	cleared := clearRole && role != ""
	if cleared {
		if role == RoleAdmin {
			// As for a demotion by the provider (F-59): it applies, loudly.
			others, err := OtherEnabledAdmins(ctx, tx, userID, false)
			if err != nil {
				return "", fmt.Errorf("count admins: %w", err)
			}
			if others == 0 {
				slog.WarnContext(ctx, "the identity provider withdrew the last enabled admin: no admin is left; create one with `scanit-server admin create-user`",
					"subject", subject)
				if _, err := tx.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ($1, 'oidc-last-admin-demoted', $1, $2)`,
					subject, map[string]any{"from": role, "to": ""}); err != nil {
					return "", fmt.Errorf("audit: %w", err)
				}
			}
		}
		if _, err := tx.Exec(ctx, "update users set role = null where id = $1", userID); err != nil {
			return "", fmt.Errorf("clear role: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ($1, 'oidc-role-withdrawn', $1, $2)`,
		subject, map[string]any{"role": role, "issuer": id.Issuer, "sub": id.Subject, "cleared": cleared}); err != nil {
		return "", fmt.Errorf("audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return "", fmt.Errorf("commit: %w", err)
	}
	return subject, nil
}

// ErrLastAdmin refuses a change that would leave no enabled admin.
var ErrLastAdmin = errors.New("this is the last enabled admin: make another account admin first")

// SetRole gives an account a role from the server host (`scanit-server
// admin set-role`): the recovery path that approves a single sign-on
// account waiting for approval, or changes the role of any account, when
// no admin can sign in. Like create-user it is break-glass: the account is
// enabled again. Its sessions end and its known browsers are forgotten,
// the last enabled admin cannot be demoted, and the change is audited
// (it does not apply the web app's rule that keeps the last local admin
// under --local-login-admins-only: whoever runs it on the server host is
// already the break-glass path)
// (actor "cli"). It returns the previous role ("" when the account was
// waiting for approval).
func SetRole(ctx context.Context, pool *pgxpool.Pool, subject, role string) (string, error) {
	if !ValidRole(role) {
		return "", fmt.Errorf("unknown role %q: use viewer, operator or admin", role)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return "", fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := tx.Exec(ctx, "select pg_advisory_xact_lock($1)", UserAdminLock); err != nil {
		return "", fmt.Errorf("lock: %w", err)
	}
	var id, old string
	var disabled bool
	err = tx.QueryRow(ctx, "select id, coalesce(role, ''), disabled_at is not null from users where subject = $1 for update", subject).
		Scan(&id, &old, &disabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("no account %q (local accounts are local:<name>, single sign-on accounts oidc:<name>; the Users page and list-sessions show them)", subject)
	}
	if err != nil {
		return "", fmt.Errorf("look up user: %w", err)
	}
	if old == RoleAdmin && role != RoleAdmin && !disabled {
		others, err := OtherEnabledAdmins(ctx, tx, id, false)
		if err != nil {
			return "", fmt.Errorf("count admins: %w", err)
		}
		if others == 0 {
			return "", ErrLastAdmin
		}
	}
	if _, err := tx.Exec(ctx, "update users set role = $2, disabled_at = null where id = $1", id, role); err != nil {
		return "", fmt.Errorf("set role: %w", err)
	}
	if err := RevokeUser(ctx, tx, id); err != nil {
		return "", err
	}
	if _, err := tx.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ('cli', 'set-role', $1, $2)`,
		subject, map[string]any{"from": old, "to": role, "approved": old == "", "enabled": disabled}); err != nil {
		return "", fmt.Errorf("audit: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return "", fmt.Errorf("commit: %w", err)
	}
	return old, nil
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
