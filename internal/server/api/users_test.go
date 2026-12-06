package api

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"testing"

	"connectrpc.com/connect"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/auth"
)

func (c *userClient) me() map[string]any {
	c.h.t.Helper()
	resp, err := c.http.Get(c.h.user.URL + "/auth/me")
	if err != nil {
		c.h.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return out
}

func userID(t *testing.T, h *harness, subject string) string {
	t.Helper()
	var id string
	if err := h.pool.QueryRow(context.Background(), "select id from users where subject = $1", subject).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func ptr[T any](v T) *T { return &v }

// A local account made in the web app: one-time password, forced change,
// then a normal account.
func TestUserServiceCreateAndForcedChange(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, Config{})
	admin := h.as("admin")

	created, err := admin.Users.CreateUser(ctx, connect.NewRequest(&scanitv1.CreateUserRequest{
		Username: "Bob", DisplayName: "Bob B.", Email: "bob@example.com", Role: "operator",
	}))
	if err != nil {
		t.Fatal(err)
	}
	otp := created.Msg.GetOneTimePassword()
	u := created.Msg.GetUser()
	if len(otp) < auth.MinPasswordLength || u.GetSubject() != "local:bob" || u.GetKind() != scanitv1.UserKind_USER_KIND_LOCAL ||
		!u.GetMustChangePassword() || u.GetRole() != "operator" || u.GetDisplayName() != "Bob B." || u.GetLastLogin() != nil {
		t.Fatalf("created: %v (otp %d chars)", u, len(otp))
	}
	if h.count("audit_log where actor = 'local:test-admin' and action = 'CreateUser' and target = 'local:bob' and (detail->>'ok')::boolean") != 1 {
		t.Fatal("CreateUser not audited")
	}
	if h.count("audit_log where detail::text like '%' || $1 || '%'", otp) != 0 {
		t.Fatal("the one-time password must never be stored")
	}
	if _, err := admin.Users.CreateUser(ctx, connect.NewRequest(&scanitv1.CreateUserRequest{Username: "bob", Role: "viewer"})); code(err) != connect.CodeAlreadyExists {
		t.Fatalf("duplicate: %v", err)
	}
	for _, bad := range []*scanitv1.CreateUserRequest{
		{Username: "", Role: "viewer"},
		{Username: "a b", Role: "viewer"},
		{Username: "carol", Role: "root"},
		{Username: "carol", Role: "viewer", Email: "not an address"},
	} {
		if _, err := admin.Users.CreateUser(ctx, connect.NewRequest(bad)); code(err) != connect.CodeInvalidArgument {
			t.Errorf("CreateUser(%v): %v", bad, err)
		}
	}

	// the one-time password signs in, but only to change it
	bob := h.anonymous()
	if resp := bob.login("bob", otp); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("login with one-time password: %s", resp.Status)
	}
	if me := bob.me(); me["must_change_password"] != true || me["kind"] != "local" || me["display_name"] != "Bob B." {
		t.Fatalf("me: %v", me)
	}
	if _, err := bob.Query.ListSites(ctx, connect.NewRequest(&scanitv1.ListSitesRequest{})); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("query before changing the one-time password: %v", err)
	}
	if _, err := bob.Admin.ListJobs(ctx, connect.NewRequest(&scanitv1.ListJobsRequest{})); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("admin call before changing the one-time password: %v", err)
	}
	other := h.anonymous() // a second session of the same account
	if resp := other.login("bob", otp); resp.StatusCode != http.StatusNoContent {
		t.Fatal(resp.Status)
	}
	change := func(c *userClient, cur, next string) error {
		_, err := c.Users.ChangeMyPassword(ctx, connect.NewRequest(&scanitv1.ChangeMyPasswordRequest{CurrentPassword: cur, NewPassword: next}))
		return err
	}
	if err := change(bob, "wrong password!!", "a brand new password"); code(err) != connect.CodeInvalidArgument {
		t.Fatalf("wrong current password: %v", err)
	}
	if err := change(bob, otp, "short"); code(err) != connect.CodeInvalidArgument {
		t.Fatalf("short new password: %v", err)
	}
	if err := change(bob, otp, otp); code(err) != connect.CodeInvalidArgument {
		t.Fatalf("same password: %v", err)
	}
	if err := change(bob, otp, "a brand new password"); err != nil {
		t.Fatal(err)
	}
	if me := bob.me(); me == nil || me["must_change_password"] != false {
		t.Fatalf("after the change: %v", me)
	}
	if _, err := bob.Query.ListSites(ctx, connect.NewRequest(&scanitv1.ListSitesRequest{})); err != nil {
		t.Fatalf("query after the change: %v", err)
	}
	if other.me() != nil {
		t.Fatal("a password change ends the other sessions")
	}
	if resp := h.anonymous().login("bob", otp); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("the one-time password still works: %s", resp.Status)
	}
	if h.count("audit_log where actor = 'local:bob' and action = 'ChangeMyPassword' and (detail->>'ok')::boolean") != 1 ||
		h.count("audit_log where actor = 'local:bob' and action = 'ChangeMyPassword' and not (detail->>'ok')::boolean") != 3 {
		t.Fatal("ChangeMyPassword attempts must be audited")
	}

	// wrong current passwords are slowed down per account
	for range 4 {
		_ = change(bob, "wrong password!!", "another new password")
	}
	if err := change(bob, "a brand new password", "another new password"); code(err) != connect.CodeResourceExhausted {
		t.Fatalf("guessing through ChangeMyPassword is not slowed down: %v", err)
	}

	// UserService needs the CSRF header like AdminService
	if resp := admin.post("/scanit.v1.UserService/ListUsers", map[string]string{}, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("UserService without CSRF header: %s", resp.Status)
	}

	list, err := admin.Users.ListUsers(ctx, connect.NewRequest(&scanitv1.ListUsersRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, u := range list.Msg.GetUsers() {
		if u.GetSubject() == "local:bob" {
			found = true
			if u.GetActiveSessions() != 1 || u.GetLastLogin() == nil || u.GetMustChangePassword() || u.GetCreatedAt() == nil {
				t.Fatalf("listed: %v", u)
			}
		}
	}
	if !found || len(list.Msg.GetUsers()) != 2 {
		t.Fatalf("ListUsers: %v", list.Msg.GetUsers())
	}
}

func TestUserServiceSafetyRules(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, Config{})
	admin := h.as("admin")
	viewer := h.as("viewer")
	h.exec("insert into known_devices (id_hash, user_id, expires_at) select '\\x01', id, now() + interval '1 day' from users where subject = 'local:test-viewer'")
	me := userID(t, h, "local:test-admin")
	vid := userID(t, h, "local:test-viewer")
	update := func(c *userClient, r *scanitv1.UpdateUserRequest) (*scanitv1.UserAccount, error) {
		resp, err := c.Users.UpdateUser(ctx, connect.NewRequest(r))
		if err != nil {
			return nil, err
		}
		return resp.Msg.GetUser(), nil
	}

	// an admin cannot demote, disable, delete or reset themselves
	if _, err := update(admin, &scanitv1.UpdateUserRequest{Id: me, Role: ptr("operator")}); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("self demotion: %v", err)
	}
	if _, err := update(admin, &scanitv1.UpdateUserRequest{Id: me, Disabled: ptr(true)}); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("self disable: %v", err)
	}
	if _, err := admin.Users.DeleteUser(ctx, connect.NewRequest(&scanitv1.DeleteUserRequest{Id: me})); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("self delete: %v", err)
	}
	if _, err := admin.Users.ResetPassword(ctx, connect.NewRequest(&scanitv1.ResetPasswordRequest{Id: me})); code(err) != connect.CodeFailedPrecondition {
		t.Fatalf("self reset: %v", err)
	}
	// but may change their own display name
	if u, err := update(admin, &scanitv1.UpdateUserRequest{Id: me, DisplayName: ptr("The Admin")}); err != nil || u.GetDisplayName() != "The Admin" {
		t.Fatalf("own display name: %v %v", u, err)
	}
	if _, err := update(admin, &scanitv1.UpdateUserRequest{Id: "00000000-0000-0000-0000-000000000000", Disabled: ptr(true)}); code(err) != connect.CodeNotFound {
		t.Fatalf("unknown user: %v", err)
	}
	if _, err := update(admin, &scanitv1.UpdateUserRequest{Id: "nope", Disabled: ptr(true)}); code(err) != connect.CodeInvalidArgument {
		t.Fatalf("bad id: %v", err)
	}

	// a role change ends the account's sessions and forgets its browsers
	if u, err := update(admin, &scanitv1.UpdateUserRequest{Id: vid, Role: ptr("operator")}); err != nil || u.GetRole() != "operator" {
		t.Fatalf("role change: %v %v", u, err)
	}
	if viewer.me() != nil || h.count("known_devices where user_id = $1", vid) != 0 {
		t.Fatal("a role change must end sessions and forget known browsers")
	}
	if h.count(`audit_log where action = 'UpdateUser' and target = 'local:test-viewer' and detail->'role'->>'to' = 'operator'`) != 1 {
		t.Fatal("role change not audited")
	}

	// disable: sessions end, sign-in refused like a wrong password; enable again
	op := h.anonymous()
	if resp := op.login("test-viewer", testPassword); resp.StatusCode != http.StatusNoContent {
		t.Fatal(resp.Status)
	}
	if u, err := update(admin, &scanitv1.UpdateUserRequest{Id: vid, Disabled: ptr(true)}); err != nil || !u.GetDisabled() {
		t.Fatalf("disable: %v %v", u, err)
	}
	if op.me() != nil {
		t.Fatal("disabling must end the sessions")
	}
	if resp := h.anonymous().login("test-viewer", testPassword); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("disabled account signed in: %s", resp.Status)
	}
	// a session that escaped revocation is refused too
	h.exec("update sessions set revoked_at = null where user_id = $1", vid)
	if op.me() != nil {
		t.Fatal("a disabled account's session must not work")
	}
	if _, err := update(admin, &scanitv1.UpdateUserRequest{Id: vid, Disabled: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	if resp := h.anonymous().login("test-viewer", testPassword); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("enabled account: %s", resp.Status)
	}

	// revoke sessions
	active := h.count("sessions where user_id = $1 and revoked_at is null and expires_at > now()", vid)
	n, err := admin.Users.RevokeUserSessions(ctx, connect.NewRequest(&scanitv1.RevokeUserSessionsRequest{Id: vid}))
	if err != nil || int(n.Msg.GetSessionsEnded()) != active || active < 2 {
		t.Fatalf("revoke sessions: %v %v", n, err)
	}

	// reset password: the old one stops working, the one-time one must be changed
	reset, err := admin.Users.ResetPassword(ctx, connect.NewRequest(&scanitv1.ResetPasswordRequest{Id: vid}))
	if err != nil {
		t.Fatal(err)
	}
	if resp := h.anonymous().login("test-viewer", testPassword); resp.StatusCode != http.StatusUnauthorized {
		t.Fatal("the old password still works after a reset")
	}
	c := h.anonymous()
	if resp := c.login("test-viewer", reset.Msg.GetOneTimePassword()); resp.StatusCode != http.StatusNoContent || c.me()["must_change_password"] != true {
		t.Fatal("reset password must sign in and require a change")
	}

	// non-admins may not manage users
	if _, err := c.Users.ListUsers(ctx, connect.NewRequest(&scanitv1.ListUsersRequest{})); code(err) != connect.CodePermissionDenied {
		t.Fatalf("operator lists users: %v", err)
	}

	// delete
	if _, err := admin.Users.DeleteUser(ctx, connect.NewRequest(&scanitv1.DeleteUserRequest{Id: vid})); err != nil {
		t.Fatal(err)
	}
	if h.count("users where id = $1", vid) != 0 || h.count("sessions where user_id = $1", vid) != 0 ||
		h.count("audit_log where action = 'DeleteUser' and target = 'local:test-viewer'") != 1 {
		t.Fatal("delete")
	}
}

// Two admins removing each other at the same time: one of them stays.
func TestUserServiceLastAdminRace(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, Config{})
	a := h.as("admin")
	if err := auth.CreateUser(ctx, h.pool, "admin-b", "", "admin", testPassword); err != nil {
		t.Fatal(err)
	}
	b := h.anonymous()
	if resp := b.login("admin-b", testPassword); resp.StatusCode != http.StatusNoContent {
		t.Fatal(resp.Status)
	}
	aid, bid := userID(t, h, "local:test-admin"), userID(t, h, "local:admin-b")
	var wg sync.WaitGroup
	errs := make([]error, 2)
	wg.Go(func() {
		_, errs[0] = a.Users.UpdateUser(ctx, connect.NewRequest(&scanitv1.UpdateUserRequest{Id: bid, Disabled: ptr(true)}))
	})
	wg.Go(func() {
		_, errs[1] = b.Users.UpdateUser(ctx, connect.NewRequest(&scanitv1.UpdateUserRequest{Id: aid, Role: ptr("viewer")}))
	})
	wg.Wait()
	if h.count("users where role = 'admin' and disabled_at is null") != 1 {
		t.Fatalf("active admins left: %d (errors %v)", h.count("users where role = 'admin' and disabled_at is null"), errs)
	}
	for _, err := range errs {
		// the loser is refused (last admin) or was signed out by the winner
		if err != nil && code(err) != connect.CodeFailedPrecondition && code(err) != connect.CodeUnauthenticated {
			t.Fatalf("unexpected error: %v", err)
		}
	}
}

// With --local-login-admins-only, only admins sign in with a password.
func TestLocalLoginAdminsOnly(t *testing.T) {
	h := newHarness(t, Config{LocalAdminsOnly: true})
	ctx := context.Background()
	for _, role := range []string{"viewer", "admin"} {
		if err := auth.CreateUser(ctx, h.pool, "u-"+role, "", role, testPassword); err != nil {
			t.Fatal(err)
		}
	}
	if resp := h.anonymous().login("u-viewer", testPassword); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("viewer password login: %s", resp.Status)
	}
	if resp := h.anonymous().login("u-admin", testPassword); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("break-glass admin: %s", resp.Status)
	}
	resp, err := h.anonymous().http.Get(h.user.URL + "/auth/config")
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&cfg)
	_ = resp.Body.Close()
	if cfg["local_login"] != "admins" || cfg["sso"] != false {
		t.Fatalf("config: %v", cfg)
	}
}

// The CLI stays the way in from the server host: create-user enables an
// account again and clears a pending one-time password.
func TestCLICreateUserRecovers(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, Config{})
	if err := auth.CreateUser(ctx, h.pool, "ops", "", "admin", testPassword); err != nil {
		t.Fatal(err)
	}
	h.exec("update users set disabled_at = now(), must_change_password = true where subject = 'local:ops'")
	if err := auth.CreateUser(ctx, h.pool, "ops", "", "admin", testPassword); err != nil {
		t.Fatal(err)
	}
	if h.count("users where subject = 'local:ops' and disabled_at is null and not must_change_password") != 1 {
		t.Fatal("create-user must enable the account and clear the one-time password")
	}
	h.exec("update users set must_change_password = true where subject = 'local:ops'")
	if err := auth.SetPassword(ctx, h.pool, "ops", "yet another password", "cli"); err != nil {
		t.Fatal(err)
	}
	if h.count("users where subject = 'local:ops' and not must_change_password") != 1 {
		t.Fatal("set-password must clear the one-time password")
	}
}
