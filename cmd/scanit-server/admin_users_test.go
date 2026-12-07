package main

import (
	"context"
	"testing"
)

// The recovery path when nobody can approve in the web app: set-role on the
// server host approves a pending single sign-on account (or changes a
// role), audited, and keeps the last admin.
func TestAdminSetRole(t *testing.T) {
	pool := database(t)
	ctx := context.Background()
	if _, err := pool.Exec(ctx, `insert into users (subject, role, issuer, oidc_subject) values ('oidc:alice', null, 'https://idp.example.com', 'u-alice')`); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"admin", "set-role", "oidc:alice"},                   // missing role
		{"admin", "set-role", "oidc:alice", "root"},           // unknown role
		{"admin", "set-role", "oidc:nobody", "admin"},         // unknown account
		{"admin", "set-role", "oidc:alice", "admin", "--yes"}, // unknown flag
		{"admin", "set-role", "oidc:alice", "admin", "extra"}, // too many arguments
	} {
		if err := run(args); err == nil {
			t.Errorf("%v: accepted", args)
		}
	}
	if count(t, pool, "users where role is null") != 1 {
		t.Fatal("a refused command changed the account")
	}
	if err := run([]string{"admin", "set-role", "oidc:alice", "admin"}); err != nil {
		t.Fatal(err)
	}
	if count(t, pool, "users where subject = 'oidc:alice' and role = 'admin'") != 1 ||
		count(t, pool, `audit_log where actor = 'cli' and action = 'set-role' and target = 'oidc:alice'
			and detail->>'to' = 'admin' and (detail->>'approved')::boolean`) != 1 {
		t.Fatal("approval from the CLI or its audit")
	}
	if err := run([]string{"admin", "set-role", "oidc:alice", "viewer"}); err == nil {
		t.Fatal("the last admin was demoted")
	}
}
