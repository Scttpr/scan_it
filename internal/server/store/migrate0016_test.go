package store_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io/fs"
	"net/url"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"scanit.local/scanit/db"
	"scanit.local/scanit/internal/server/testdb"
)

// Migration 0016 lets a single sign-on account wait for approval with no
// role; a local account still needs one. Existing accounts keep their role.
// Down removes the requests nobody approved and applies again.
func TestMigration0016PendingAccounts(t *testing.T) {
	base := testdb.URL(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	admin, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close(context.Background()) }()
	var raw [6]byte
	_, _ = rand.Read(raw[:])
	name := "scanit_m_" + hex.EncodeToString(raw[:])
	if _, err := admin.Exec(ctx, "create database "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec(context.Background(), "drop database if exists "+name+" with (force)") })
	u, _ := url.Parse(base)
	u.Path = "/" + name
	cfg, err := pgx.ParseConfig(u.String())
	if err != nil {
		t.Fatal(err)
	}
	sqlDB := stdlib.OpenDB(*cfg)
	defer func() { _ = sqlDB.Close() }()
	migrations, _ := fs.Sub(db.Migrations, "migrations")
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, migrations)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.UpTo(ctx, 15); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	exec := func(q string) error { _, err := conn.Exec(ctx, q); return err }
	if err := exec(`insert into users (subject, role, issuer, oidc_subject) values ('oidc:kept', 'operator', 'https://idp', 'k')`); err != nil {
		t.Fatal(err)
	}
	if err := exec(`insert into users (subject, role, issuer, oidc_subject) values ('oidc:p', null, 'https://idp', 'p')`); err == nil {
		t.Fatal("a role-less account before 0016")
	}
	if _, err := provider.UpTo(ctx, 16); err != nil {
		t.Fatal(err)
	}
	if err := exec(`insert into users (subject, role, issuer, oidc_subject) values ('oidc:p', null, 'https://idp', 'p')`); err != nil {
		t.Fatalf("pending SSO account: %v", err)
	}
	if err := exec(`insert into users (subject, role) values ('local:x', null)`); err == nil {
		t.Fatal("a local account without a role was accepted")
	}
	if err := exec(`insert into users (subject, role, issuer, oidc_subject) values ('oidc:r', 'root', 'https://idp', 'r')`); err == nil {
		t.Fatal("an unknown role was accepted")
	}
	var role string
	if err := conn.QueryRow(ctx, "select role from users where subject = 'oidc:kept'").Scan(&role); err != nil || role != "operator" {
		t.Fatalf("existing role: %q %v", role, err)
	}
	// a rejected request, and rows hanging off every account (review: populated down)
	if err := exec(`insert into users (subject, role, issuer, oidc_subject, disabled_at) values ('oidc:rej', null, 'https://idp', 'rej', now())`); err != nil {
		t.Fatal(err)
	}
	for i, s := range []string{"oidc:kept", "oidc:p", "oidc:rej"} {
		for _, q := range []string{
			`insert into sessions (id_hash, user_id, expires_at) select $1, id, now() + interval '1 hour' from users where subject = $2`,
			`insert into known_devices (id_hash, user_id, expires_at) select $1, id, now() + interval '1 hour' from users where subject = $2`,
		} {
			if _, err := conn.Exec(ctx, q, []byte{byte(i + 1)}, s); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := provider.DownTo(ctx, 15); err != nil {
		t.Fatalf("down: %v", err)
	}
	count := func(q string) int {
		var n int
		if err := conn.QueryRow(ctx, "select count(*) from "+q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count("users") != 1 || count("sessions") != 1 || count("known_devices") != 1 {
		t.Fatalf("down keeps the approved account and its rows only: users %d sessions %d known %d",
			count("users"), count("sessions"), count("known_devices"))
	}
	if count("information_schema.columns where table_name = 'users' and column_name = 'role' and is_nullable = 'NO'") != 1 {
		t.Fatal("down makes the role required again")
	}
	if _, err := provider.UpTo(ctx, 16); err != nil {
		t.Fatalf("up again: %v", err)
	}
}
