package api

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/auth"
)

// With --local-login-admins-only, a session a local non-admin opened before
// the flag was set no longer works; local admins and SSO accounts keep
// theirs.
func TestLocalAdminsOnlyEndsLocalNonAdminSessions(t *testing.T) {
	h := newHarness(t, Config{})
	admin, viewer := h.as("admin"), h.as("viewer")
	if viewer.me() == nil {
		t.Fatal("setup")
	}
	h.api.cfg.LocalAdminsOnly, h.api.sessions.LocalAdminsOnly = true, true
	if viewer.me() != nil {
		t.Fatal("a local non-admin session survived --local-login-admins-only")
	}
	if admin.me() == nil {
		t.Fatal("the local admin's session must stay")
	}
}

// F-60: the acting admin is checked again under the user administration
// lock: an admin disabled or demoted while its request waited for the lock
// cannot complete it, and in particular cannot enable itself again.
func TestActingAdminRecheckedUnderLock(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		change string
		call   func(*userClient, string, string) error
	}{
		{"disabled admin enables itself", "update users set disabled_at = now() where id = $1", func(c *userClient, self, _ string) error {
			_, err := c.Users.UpdateUser(ctx, connect.NewRequest(&scanitv1.UpdateUserRequest{Id: self, Disabled: ptr(false)}))
			return err
		}},
		{"demoted admin disables another", "update users set role = 'viewer' where id = $1", func(c *userClient, _, other string) error {
			_, err := c.Users.UpdateUser(ctx, connect.NewRequest(&scanitv1.UpdateUserRequest{Id: other, Disabled: ptr(true)}))
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, Config{})
			admin := h.as("admin")
			h.as("operator")
			self, other := userID(t, h, "local:test-admin"), userID(t, h, "local:test-operator")
			// Hold the lock so the request waits inside its transaction.
			tx, err := h.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if _, err := tx.Exec(ctx, "select pg_advisory_xact_lock($1)", auth.UserAdminLock); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- tc.call(admin, self, other) }()
			deadline := time.Now().Add(10 * time.Second)
			for h.count(`pg_locks where locktype = 'advisory' and not granted
				and database = (select oid from pg_database where datname = current_database())`) == 0 {
				if time.Now().After(deadline) {
					t.Fatal("the request never waited for the lock")
				}
				time.Sleep(10 * time.Millisecond)
			}
			if _, err := tx.Exec(ctx, tc.change, self); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; code(err) != connect.CodePermissionDenied {
				t.Fatalf("got %v, want PermissionDenied", err)
			}
			if h.count("users where id = $1 and disabled_at is not null", other) != 0 {
				t.Fatal("the change went through")
			}
		})
	}
}
