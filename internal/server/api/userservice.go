package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/auth"
	"scanit.local/scanit/internal/server/store"
)

// userService implements scanit.v1.UserService (proto/scanit/v1/users.proto).
// Roles come from procedureRoles; every call is audited by the interceptor
// or, for changes, inside the transaction that makes them.
type userService struct{ a *API }

func failedPrecondition(msg string) error {
	return connect.NewError(connect.CodeFailedPrecondition, errors.New(msg))
}

// userTx runs fn in a transaction holding the user administration lock
// (auth.UserAdminLock). The caller's role and state are read again under
// the lock (F-60): an admin disabled or demoted while its request waited
// cannot complete it.
func (s userService) userTx(ctx context.Context, fn func(pgx.Tx) error) error {
	return store.InTx(ctx, s.a.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "select pg_advisory_xact_lock($1)", auth.UserAdminLock); err != nil {
			return err
		}
		var role string
		var disabled bool
		err := tx.QueryRow(ctx, "select coalesce(role, ''), disabled_at is not null from users where id = $1", userFrom(ctx).ID).Scan(&role, &disabled)
		if errors.Is(err, pgx.ErrNoRows) || (err == nil && (disabled || role != auth.RoleAdmin)) {
			return connect.NewError(connect.CodePermissionDenied, errors.New("your role does not allow this"))
		}
		if err != nil {
			return err
		}
		return fn(tx)
	})
}

const userSelect = `select u.id, u.subject, u.issuer is not null, u.display_name, u.email, coalesce(u.role, ''), u.disabled_at is not null,
		u.must_change_password, u.created_at, u.last_login, coalesce(u.issuer, ''),
		(select count(*) from sessions s where s.user_id = u.id and s.revoked_at is null and s.expires_at > now()
			and s.last_used > now() - $1::interval)
	from users u`

func scanUser(row pgx.Row) (*scanitv1.UserAccount, error) {
	var u scanitv1.UserAccount
	var oidc bool
	var created time.Time
	var last *time.Time
	var sessions int32
	if err := row.Scan(&u.Id, &u.Subject, &oidc, &u.DisplayName, &u.Email, &u.Role, &u.Disabled,
		&u.MustChangePassword, &created, &last, &u.Issuer, &sessions); err != nil {
		return nil, err
	}
	u.Kind = scanitv1.UserKind_USER_KIND_LOCAL
	if oidc {
		u.Kind = scanitv1.UserKind_USER_KIND_OIDC
		u.Pending = u.Role == "" // no role: waiting for approval (only SSO accounts can be)
	}
	u.CreatedAt = timestamppb.New(created)
	if last != nil {
		u.LastLogin = timestamppb.New(*last)
	}
	u.ActiveSessions = sessions
	return &u, nil
}

func (s userService) load(ctx context.Context, q querier, id string) (*scanitv1.UserAccount, error) {
	u, err := scanUser(q.QueryRow(ctx, userSelect+" where u.id = $2", s.a.cfg.SessionIdle, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, notFound("user")
	}
	return u, err
}

func (s userService) ListUsers(ctx context.Context, _ *connect.Request[scanitv1.ListUsersRequest]) (*connect.Response[scanitv1.ListUsersResponse], error) {
	rows, err := s.a.pool.Query(ctx, userSelect+" order by u.subject limit 5000", s.a.cfg.SessionIdle)
	if err != nil {
		return nil, s.a.internal(ctx, "list users", err)
	}
	defer rows.Close()
	out := &scanitv1.ListUsersResponse{}
	if s.a.cfg.SSO != nil {
		out.OidcRoleSource = s.a.cfg.SSO.RoleSource()
	}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, s.a.internal(ctx, "list users", err)
		}
		out.Users = append(out.Users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, s.a.internal(ctx, "list users", err)
	}
	return connect.NewResponse(out), nil
}

// profile validates a display name and an e-mail address.
func profile(displayName, email string) (string, string, error) {
	displayName = cleanText(strings.TrimSpace(displayName), 200)
	email = strings.TrimSpace(email)
	if len(email) > 320 || strings.ContainsAny(email, " \t\r\n<>\"") || (email != "" && !strings.Contains(email, "@")) {
		return "", "", invalidArg("email is not an e-mail address")
	}
	return displayName, email, nil
}

func (s userService) CreateUser(ctx context.Context, req *connect.Request[scanitv1.CreateUserRequest]) (*connect.Response[scanitv1.CreateUserResponse], error) {
	m := req.Msg
	name := strings.TrimSpace(m.GetUsername())
	if !auth.ValidUsername(name) {
		return nil, invalidArg("user name must be 1 to 64 characters of letters, digits, '.', '_', '-' or '@'")
	}
	if !auth.ValidRole(m.GetRole()) {
		return nil, invalidArg("role must be viewer, operator or admin")
	}
	displayName, email, err := profile(m.GetDisplayName(), m.GetEmail())
	if err != nil {
		return nil, err
	}
	otp := auth.GeneratePassword()
	hash, err := auth.HashPassword(otp)
	if err != nil {
		return nil, s.a.internal(ctx, "hash password", err)
	}
	var user *scanitv1.UserAccount
	err = s.userTx(ctx, func(tx pgx.Tx) error {
		var id string
		err := tx.QueryRow(ctx, `insert into users (subject, email, role, password_hash, display_name, must_change_password)
			values ($1, $2, $3, $4, $5, true) on conflict (subject) do nothing returning id`,
			auth.Subject(name), email, m.GetRole(), hash, displayName).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return connect.NewError(connect.CodeAlreadyExists, errors.New("an account with this name already exists"))
		}
		if err != nil {
			return err
		}
		if user, err = s.load(ctx, tx, id); err != nil {
			return err
		}
		return s.a.audit(ctx, tx, auth.Subject(name), map[string]any{"role": m.GetRole()})
	})
	if err != nil {
		return nil, s.a.internal(ctx, "create user", err)
	}
	return connect.NewResponse(&scanitv1.CreateUserResponse{User: user, OneTimePassword: otp}), nil
}

// target is the account a management call acts on, locked for the call.
type target struct {
	id, subject, role string
	disabled, oidc    bool
}

func (s userService) lockTarget(ctx context.Context, tx pgx.Tx, rawID string) (target, error) {
	id, err := parseID("id", rawID)
	if err != nil {
		return target{}, err
	}
	t := target{id: id}
	err = tx.QueryRow(ctx, "select subject, coalesce(role, ''), disabled_at is not null, issuer is not null from users where id = $1 for update", id).
		Scan(&t.subject, &t.role, &t.disabled, &t.oidc)
	if errors.Is(err, pgx.ErrNoRows) {
		return target{}, notFound("user")
	}
	return t, err
}

// keepAdmin refuses to disable, demote or delete t when it is the last
// enabled admin or, with --local-login-admins-only, the last enabled local
// admin (the break-glass account: SSO admins do not count, F-59). Called
// with the user administration lock held.
func (s userService) keepAdmin(ctx context.Context, tx pgx.Tx, t target) error {
	if t.role != auth.RoleAdmin || t.disabled {
		return nil
	}
	others, err := auth.OtherEnabledAdmins(ctx, tx, t.id, false)
	if err != nil {
		return err
	}
	if others == 0 {
		return failedPrecondition("this is the last active admin: make another account admin first")
	}
	if s.a.cfg.LocalAdminsOnly && !t.oidc {
		local, err := auth.OtherEnabledAdmins(ctx, tx, t.id, true)
		if err != nil {
			return err
		}
		if local == 0 {
			return failedPrecondition("this is the last enabled local admin, the break-glass account while password sign-in is limited to local admins: make another local account admin first")
		}
	}
	return nil
}

func (s userService) UpdateUser(ctx context.Context, req *connect.Request[scanitv1.UpdateUserRequest]) (*connect.Response[scanitv1.UpdateUserResponse], error) {
	m := req.Msg
	me := userFrom(ctx)
	if m.Role != nil && !auth.ValidRole(m.GetRole()) {
		return nil, invalidArg("role must be viewer, operator or admin")
	}
	var user *scanitv1.UserAccount
	err := s.userTx(ctx, func(tx pgx.Tx) error {
		t, err := s.lockTarget(ctx, tx, m.GetId())
		if err != nil {
			return err
		}
		self := t.id == me.ID
		if t.oidc && (m.DisplayName != nil || m.Email != nil) {
			return failedPrecondition("the name and e-mail of a single sign-on account come from the identity provider at each sign-in")
		}
		if t.oidc && m.Role != nil && !s.a.appManagedRoles() {
			return failedPrecondition("the role of a single sign-on account comes from the identity provider at each sign-in (--oidc-role-source=claim); only disabling applies")
		}
		if t.role == "" && t.disabled && m.Role != nil {
			return failedPrecondition("this request was rejected: enable the account first (it goes back to Waiting for approval), then approve it")
		}
		roleChange := m.Role != nil && m.GetRole() != t.role
		disable := m.Disabled != nil && m.GetDisabled() && !t.disabled
		enable := m.Disabled != nil && !m.GetDisabled() && t.disabled
		if self && roleChange {
			return failedPrecondition("you cannot change your own role: ask another admin")
		}
		if self && disable {
			return failedPrecondition("you cannot disable your own account")
		}
		if self && enable {
			return failedPrecondition("you cannot enable your own account: ask another admin")
		}
		if disable || (roleChange && m.GetRole() != auth.RoleAdmin) {
			if err := s.keepAdmin(ctx, tx, t); err != nil {
				return err
			}
		}
		detail := map[string]any{}
		if roleChange {
			if _, err := tx.Exec(ctx, "update users set role = $2 where id = $1", t.id, m.GetRole()); err != nil {
				return err
			}
			detail["role"] = map[string]string{"from": t.role, "to": m.GetRole()}
			if t.role == "" {
				detail["approved"] = true
			}
		}
		if m.DisplayName != nil || m.Email != nil {
			var oldName, oldEmail string
			if err := tx.QueryRow(ctx, "select display_name, email from users where id = $1", t.id).Scan(&oldName, &oldEmail); err != nil {
				return err
			}
			name, email := oldName, oldEmail
			if m.DisplayName != nil {
				name = m.GetDisplayName()
			}
			if m.Email != nil {
				email = m.GetEmail()
			}
			if name, email, err = profile(name, email); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "update users set display_name = $2, email = $3 where id = $1", t.id, name, email); err != nil {
				return err
			}
			detail["profile"] = true
		}
		switch {
		case disable:
			if _, err := tx.Exec(ctx, "update users set disabled_at = now() where id = $1", t.id); err != nil {
				return err
			}
			detail["disabled"] = true
			if t.role == "" && !roleChange {
				detail["rejected"] = true
			}
		case enable:
			if _, err := tx.Exec(ctx, "update users set disabled_at = null where id = $1", t.id); err != nil {
				return err
			}
			detail["disabled"] = false
		}
		// What was granted under the old role, or to a disabled account, ends now.
		if roleChange || disable {
			if err := auth.RevokeUser(ctx, tx, t.id); err != nil {
				return err
			}
		}
		if user, err = s.load(ctx, tx, t.id); err != nil {
			return err
		}
		return s.a.audit(ctx, tx, t.subject, detail)
	})
	if err != nil {
		return nil, s.a.internal(ctx, "update user", err)
	}
	return connect.NewResponse(&scanitv1.UpdateUserResponse{User: user}), nil
}

func (s userService) ResetPassword(ctx context.Context, req *connect.Request[scanitv1.ResetPasswordRequest]) (*connect.Response[scanitv1.ResetPasswordResponse], error) {
	otp := auth.GeneratePassword()
	hash, err := auth.HashPassword(otp)
	if err != nil {
		return nil, s.a.internal(ctx, "hash password", err)
	}
	err = s.userTx(ctx, func(tx pgx.Tx) error {
		t, err := s.lockTarget(ctx, tx, req.Msg.GetId())
		if err != nil {
			return err
		}
		if t.oidc {
			return failedPrecondition("a single sign-on account has no scanit password: its password is managed by the identity provider")
		}
		if t.id == userFrom(ctx).ID {
			return failedPrecondition("use Change password for your own account")
		}
		if _, err := tx.Exec(ctx, "update users set password_hash = $2, must_change_password = true where id = $1", t.id, hash); err != nil {
			return err
		}
		if err := auth.RevokeUser(ctx, tx, t.id); err != nil {
			return err
		}
		return s.a.audit(ctx, tx, t.subject, nil)
	})
	if err != nil {
		return nil, s.a.internal(ctx, "reset password", err)
	}
	return connect.NewResponse(&scanitv1.ResetPasswordResponse{OneTimePassword: otp}), nil
}

func (s userService) RevokeUserSessions(ctx context.Context, req *connect.Request[scanitv1.RevokeUserSessionsRequest]) (*connect.Response[scanitv1.RevokeUserSessionsResponse], error) {
	var ended int64
	err := s.userTx(ctx, func(tx pgx.Tx) error {
		t, err := s.lockTarget(ctx, tx, req.Msg.GetId())
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, "update sessions set revoked_at = now() where user_id = $1 and revoked_at is null and expires_at > now()", t.id)
		if err != nil {
			return err
		}
		ended = tag.RowsAffected()
		if err := auth.RevokeUser(ctx, tx, t.id); err != nil {
			return err
		}
		return s.a.audit(ctx, tx, t.subject, map[string]any{"sessions": ended})
	})
	if err != nil {
		return nil, s.a.internal(ctx, "revoke user sessions", err)
	}
	return connect.NewResponse(&scanitv1.RevokeUserSessionsResponse{SessionsEnded: int32(min(ended, 1<<30))}), nil //nolint:gosec // bounded
}

func (s userService) DeleteUser(ctx context.Context, req *connect.Request[scanitv1.DeleteUserRequest]) (*connect.Response[scanitv1.DeleteUserResponse], error) {
	err := s.userTx(ctx, func(tx pgx.Tx) error {
		t, err := s.lockTarget(ctx, tx, req.Msg.GetId())
		if err != nil {
			return err
		}
		if t.id == userFrom(ctx).ID {
			return failedPrecondition("you cannot delete your own account")
		}
		if err := s.keepAdmin(ctx, tx, t); err != nil {
			return err
		}
		// sessions, known browsers and change cursors cascade
		if _, err := tx.Exec(ctx, "delete from users where id = $1", t.id); err != nil {
			return err
		}
		return s.a.audit(ctx, tx, t.subject, map[string]any{"role": t.role, "oidc": t.oidc})
	})
	if err != nil {
		return nil, s.a.internal(ctx, "delete user", err)
	}
	return connect.NewResponse(&scanitv1.DeleteUserResponse{}), nil
}

// ChangeMyPassword replaces the caller's own password after checking the
// current one (so a session left open is not enough), ends the caller's
// other sessions and forgets its known browsers. Wrong current passwords
// are slowed down per account.
func (s userService) ChangeMyPassword(ctx context.Context, req *connect.Request[scanitv1.ChangeMyPasswordRequest]) (*connect.Response[scanitv1.ChangeMyPasswordResponse], error) {
	me := userFrom(ctx)
	if me.Kind != auth.KindLocal {
		return nil, failedPrecondition("a single sign-on account changes its password at the identity provider")
	}
	// The attempt is counted as a failure before the slow hash and cleared
	// once the current password is right: concurrent guesses cannot all be
	// evaluated before the first one is counted (F-56).
	if wait := s.a.passwordBackoff.Begin(me.Subject); wait > 0 {
		return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("too many attempts, try again later"))
	}
	cur, next := req.Msg.GetCurrentPassword(), req.Msg.GetNewPassword()
	var hash string
	if err := s.a.pool.QueryRow(ctx, "select coalesce(password_hash, '') from users where id = $1", me.ID).Scan(&hash); err != nil {
		s.a.passwordBackoff.Undo(me.Subject)
		return nil, s.a.internal(ctx, "change password", err)
	}
	ok, err := auth.VerifyPasswordContext(ctx, hash, cur)
	if err != nil {
		s.a.passwordBackoff.Undo(me.Subject)
		return nil, connect.NewError(connect.CodeResourceExhausted, err)
	}
	if hash == "" || !ok {
		return nil, invalidArg("the current password is wrong")
	}
	s.a.passwordBackoff.Success(me.Subject)
	if err := auth.CheckPassword(next); err != nil {
		return nil, invalidArg("the new %s", err.Error())
	}
	if next == cur {
		return nil, invalidArg("the new password must differ from the current one")
	}
	newHash, err := auth.HashPassword(next)
	if err != nil {
		return nil, s.a.internal(ctx, "hash password", err)
	}
	token := ""
	if c, err := (&http.Request{Header: req.Header()}).Cookie(SessionCookie); err == nil {
		token = c.Value
	}
	err = store.InTx(ctx, s.a.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "update users set password_hash = $3, must_change_password = false where id = $1 and password_hash = $2",
			me.ID, hash, newHash)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return failedPrecondition("the password was changed meanwhile: sign in again")
		}
		ended, err := auth.RevokeOtherSessions(ctx, tx, me.ID, token)
		if err != nil {
			return err
		}
		return s.a.audit(ctx, tx, me.Subject, map[string]any{"other_sessions_ended": ended})
	})
	if err != nil {
		return nil, s.a.internal(ctx, "change password", err)
	}
	return connect.NewResponse(&scanitv1.ChangeMyPasswordResponse{}), nil
}
