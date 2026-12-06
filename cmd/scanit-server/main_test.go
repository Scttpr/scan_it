package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"scanit.local/scanit/internal/server/api"
	"scanit.local/scanit/internal/server/ingest"
	"scanit.local/scanit/internal/server/pki"
	"scanit.local/scanit/internal/server/testdb"
)

// database gives the command a fresh database through the environment, as
// an operator would (SCANIT_DATABASE_URL).
func database(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool := testdb.New(t)
	t.Setenv("SCANIT_DATABASE_URL", pool.Config().ConnString())
	return pool
}

func count(t *testing.T, pool *pgxpool.Pool, q string, args ...any) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), "select count(*) from "+q, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
	return n
}

func TestAdminUndoMerge(t *testing.T) {
	pool := database(t)
	ctx := context.Background()
	var site, keep, gone string
	if err := pool.QueryRow(ctx, "insert into sites (name) values ('s') returning id").Scan(&site); err != nil {
		t.Fatal(err)
	}
	for i, p := range []*string{&keep, &gone} {
		if err := pool.QueryRow(ctx, "insert into devices (site_id) values ($1) returning id", site).Scan(p); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, "insert into identifiers (device_id, kind, value, site_id) values ($1, 'mac', $2, $3)",
			*p, "aa:00:00:00:00:0"+strconv.Itoa(i+1), site); err != nil {
			t.Fatal(err)
		}
	}
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		return ingest.MergeDevices(ctx, tx, keep, gone, "test", "", nil)
	}); err != nil {
		t.Fatal(err)
	}
	var decision int64
	if err := pool.QueryRow(ctx, "select id from merge_decisions where action = 'merge'").Scan(&decision); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"admin", "undo-merge"}); err == nil || !strings.Contains(err.Error(), "--decision") {
		t.Fatalf("missing decision: %v", err)
	}
	if err := run([]string{"admin", "undo-merge", "--decision", "999999"}); err == nil {
		t.Fatal("an unknown decision must fail")
	}
	if err := run([]string{"admin", "undo-merge", "--decision", strconv.FormatInt(decision, 10), "--reason", "two machines"}); err != nil {
		t.Fatal(err)
	}
	if count(t, pool, "devices where id = $1 and merged_into is null", gone) != 1 ||
		count(t, pool, "identifiers where device_id = $1 and value = 'aa:00:00:00:00:02'", gone) != 1 ||
		count(t, pool, "audit_log where actor = 'cli' and action = 'undo-merge' and target = $1 and detail->>'reason' = 'two machines'", keep) != 1 {
		t.Fatal("the merge must be undone and audited")
	}
	if err := run([]string{"admin", "undo-merge", "--decision", strconv.FormatInt(decision, 10)}); !errors.Is(err, ingest.ErrCannotUndo) {
		t.Fatalf("a second undo must fail: %v", err)
	}
}

func TestAdminZonePolicy(t *testing.T) {
	pool := database(t)
	ctx := context.Background()
	var site, zone string
	if err := pool.QueryRow(ctx, "insert into sites (name) values ('plant') returning id").Scan(&site); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "insert into zones (site_id, name, cidrs) values ($1, 'office', '{10.10.0.0/16}') returning id", site).Scan(&zone); err != nil {
		t.Fatal(err)
	}
	policy := func() string {
		t.Helper()
		var s string
		if err := pool.QueryRow(ctx, `select allowed_cidrs::text || '|' || denied_cidrs::text || '|' || max_packets_per_second || '|' ||
			collect_usernames || '|' || allow_os_detection from zones where id = $1`, zone).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	if err := run([]string{"admin", "zone-policy", "--site", "plant", "--zone", "office", "--allow", "10.10.1.0/24", "--collect-usernames"}); err != nil {
		t.Fatal(err)
	}
	if got := policy(); got != "{10.10.1.0/24}|{}|0|true|false" || count(t, pool, "zones where collect_domains") != 0 {
		t.Fatalf("policy: %s", got)
	}
	// incremental: only the flags given change (F-16)
	if err := run([]string{"admin", "zone-policy", "--site", "plant", "--zone", "office", "--max-pps", "50", "--deny", "10.10.1.7/32", "--collect-domains"}); err != nil {
		t.Fatal(err)
	}
	if got := policy(); got != "{10.10.1.0/24}|{10.10.1.7/32}|50|true|false" {
		t.Fatalf("incremental policy: %s", got)
	}
	if count(t, pool, "zones where id = $1 and collect_domains", zone) != 1 {
		t.Fatal("--collect-domains must set the privacy switch")
	}
	if count(t, pool, "audit_log where actor = 'cli' and action = 'zone-policy' and target = $1", zone) != 2 {
		t.Fatal("every change is audited")
	}
	for _, bad := range [][]string{
		{"--zone", "office", "--site", "plant", "--allow", "192.168.0.0/24"}, // outside the zone
		{"--zone", "nowhere", "--site", "plant", "--max-pps", "1"},
		{"--site", "plant", "--max-pps", "1"},
		{"--zone", "office", "--site", "plant", "--max-pps", "2000000"},
		{"--zone", "office", "--site", "plant", "--max-nmap-timing", "9"},
		{"--zone", "office", "--site", "plant", "--allow", "not-a-cidr"},
	} {
		if err := run(append([]string{"admin", "zone-policy"}, bad...)); err == nil {
			t.Errorf("%v: accepted", bad)
		}
	}
	if got := policy(); got != "{10.10.1.0/24}|{10.10.1.7/32}|50|true|false" {
		t.Fatalf("a refused change altered the policy: %s", got)
	}
	// F-43: the access-account switch; off removes the zone's stored accounts
	if err := run([]string{"admin", "zone-policy", "--site", "plant", "--zone", "office", "--collect-access-accounts"}); err != nil {
		t.Fatal(err)
	}
	if count(t, pool, "zones where id = $1 and collect_access_accounts", zone) != 1 {
		t.Fatal("--collect-access-accounts must set the switch")
	}
	if _, err := pool.Exec(ctx, `insert into observations (observed_at, collector_id, source, kind, zone_id, payload)
		values (now(), $1, 'vpn_log', 'conversation', $2, '{"conversation":{"remoteAccessTool":"openvpn","remoteAccessAccount":"jdoe"}}')`, site, zone); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"admin", "zone-policy", "--site", "plant", "--zone", "office", "--collect-access-accounts=false"}); err != nil {
		t.Fatal(err)
	}
	if count(t, pool, "zones where id = $1 and collect_access_accounts", zone) != 0 ||
		count(t, pool, "observations where payload::text like '%jdoe%'") != 0 || count(t, pool, "observations where payload::text like '%openvpn%'") != 1 {
		t.Fatal("switching off must clear the zone's stored accounts")
	}
}

// healthcheck probes both listeners and, through /healthz, the database.
func TestHealthcheck(t *testing.T) {
	pool := database(t)
	ca, err := pki.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a := api.New(pool, slog.New(slog.NewTextHandler(io.Discard, nil)), ca, api.Config{})
	user := httptest.NewServer(a.UserHandler())
	defer user.Close()
	collector, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = collector.Close() }()
	go func() {
		for {
			c, err := collector.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	userAddr := strings.TrimPrefix(user.URL, "http://")
	if err := run([]string{"healthcheck", "--collector-listen", collector.Addr().String(), "--user-listen", userAddr}); err != nil {
		t.Fatalf("healthy server: %v", err)
	}
	// the user API answers, the database does not
	sick := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer sick.Close()
	if err := run([]string{"healthcheck", "--collector-listen", collector.Addr().String(), "--user-listen", strings.TrimPrefix(sick.URL, "http://")}); err == nil {
		t.Fatal("an unhealthy user API must fail the check")
	}
	// nothing listens on the collector port
	closed, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := closed.Addr().String()
	_ = closed.Close()
	if err := run([]string{"healthcheck", "--collector-listen", dead, "--user-listen", userAddr}); err == nil {
		t.Fatal("a closed collector listener must fail the check")
	}
	// TLS selected through the environment, in any boolean spelling: the
	// plain listener then fails the TLS handshake
	t.Setenv("SCANIT_USER_TLS_INTERNAL", "1")
	if err := run([]string{"healthcheck", "--collector-listen", collector.Addr().String(), "--user-listen", userAddr}); err == nil {
		t.Fatal("SCANIT_USER_TLS_INTERNAL=1 must make the probe speak TLS")
	}
}

// F-30: admin commands never create a CA; without one they fail before
// issuing anything.
func TestCreateTokenNeedsTheServerCA(t *testing.T) {
	pool := database(t)
	dir := t.TempDir()
	err := run([]string{"admin", "create-token", "--site", "plant", "--create", "--data-dir", dir, "--modes", "scan"})
	if !errors.Is(err, pki.ErrNoCA) || count(t, pool, "enrolment_tokens") != 0 {
		t.Fatalf("missing CA: %v, %d tokens", err, count(t, pool, "enrolment_tokens"))
	}
	if _, err := pki.LoadOrCreateCA(dir); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"admin", "create-token", "--site", "plant", "--create", "--data-dir", dir, "--modes", "scan"}); err != nil || count(t, pool, "enrolment_tokens") != 1 {
		t.Fatalf("with the CA: %v", err)
	}
}

// F-44: a token states its modes; the error lists the valid ones.
func TestCreateTokenRequiresModes(t *testing.T) {
	pool := database(t)
	dir := t.TempDir()
	if _, err := pki.LoadOrCreateCA(dir); err != nil {
		t.Fatal(err)
	}
	err := run([]string{"admin", "create-token", "--site", "plant", "--create", "--data-dir", dir})
	if err == nil || !strings.Contains(err.Error(), "netgear, flow, scan, sensor, agent, import") || count(t, pool, "enrolment_tokens") != 0 {
		t.Fatalf("a token without --modes: %v", err)
	}
}

// Round 5: session administration and password rotation from the CLI.
func TestAdminSessionsAndPassword(t *testing.T) {
	pool := database(t)
	ctx := context.Background()
	t.Setenv("SCANIT_PASSWORD", "first-password-123456")
	if err := run([]string{"admin", "create-user", "--username", "ops", "--role", "operator"}); err != nil {
		t.Fatal(err)
	}
	var uid string
	if err := pool.QueryRow(ctx, "select id from users where subject = 'local:ops'").Scan(&uid); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"aaaaaaaa11", "bbbbbbbb22", "bbbbbbbb33"} {
		if _, err := pool.Exec(ctx, "insert into sessions (id_hash, user_id, expires_at) values (decode($1, 'hex'), $2, now() + interval '1 hour')",
			h+strings.Repeat("0", 64-len(h)), uid); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, "insert into known_devices (id_hash, user_id, expires_at) values ('\\x01', $1, now() + interval '1 day')", uid); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"admin", "list-sessions", "--username", "ops"}); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"admin", "revoke-sessions", "--session", "bbbbbbbb"}); err == nil || count(t, pool, "sessions where revoked_at is null") != 3 {
		t.Fatalf("an ambiguous prefix must revoke nothing: %v", err)
	}
	if err := run([]string{"admin", "revoke-sessions", "--session", "aaaaaaaa"}); err != nil || count(t, pool, "sessions where revoked_at is null") != 2 {
		t.Fatalf("one session: %v", err)
	}
	if err := run([]string{"admin", "revoke-sessions", "--username", "ops"}); err != nil ||
		count(t, pool, "sessions where revoked_at is null") != 0 || count(t, pool, "known_devices") != 0 {
		t.Fatalf("every session of the user and its known browsers: %v", err)
	}
	if err := run([]string{"admin", "revoke-sessions"}); err == nil {
		t.Fatal("revoke-sessions needs a scope")
	}
	t.Setenv("SCANIT_PASSWORD", "second-password-123456")
	if err := run([]string{"admin", "set-password", "--username", "ops"}); err != nil {
		t.Fatal(err)
	}
	if count(t, pool, "users where subject = 'local:ops' and role = 'operator'") != 1 || count(t, pool, "audit_log where action = 'set-password'") != 1 {
		t.Fatal("set-password keeps the role and is audited")
	}
	if err := run([]string{"admin", "set-password", "--username", "nobody"}); err == nil || !strings.Contains(err.Error(), "no local account") {
		t.Fatalf("unknown account: %v", err)
	}
	if err := run([]string{"admin", "list-sessions", "-h"}); !helpRequested(err) {
		t.Fatalf("-h: %v", err)
	}
}

// F-52: `admin zone-policy --collect-access-accounts=false` waits for an
// ingest batch in flight on the site (the site lock) before it scrubs.
func TestF52ZonePolicyWaitsForIngest(t *testing.T) {
	pool := database(t)
	ctx := context.Background()
	var site string
	if err := pool.QueryRow(ctx, "insert into sites (name) values ('plant') returning id").Scan(&site); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "insert into zones (site_id, name, cidrs, collect_access_accounts) values ($1, 'office', '{10.10.0.0/16}', true)", site); err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := ingest.LockSite(ctx, tx, site); err != nil { // an ingest batch in flight
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- run([]string{"admin", "zone-policy", "--site", "plant", "--zone", "office", "--collect-access-accounts=false"})
	}()
	select {
	case err := <-done:
		t.Fatalf("the policy change must wait for the batch: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestAdminMaintenanceWindow(t *testing.T) {
	pool := database(t)
	ctx := context.Background()
	var site, zone string
	if err := pool.QueryRow(ctx, "insert into sites (name) values ('plant') returning id").Scan(&site); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "insert into zones (site_id, name, kind) values ($1, 'cell', 'ot') returning id", site).Scan(&zone); err != nil {
		t.Fatal(err)
	}
	mw := func(args ...string) error { return run(append([]string{"admin", "maintenance-window"}, args...)) }
	for _, bad := range [][]string{
		{"add", "--site", "plant", "--zone", "cell", "--days", "tue", "--start", "02:00", "--duration", "2h"},                 // no label
		{"add", "--site", "plant", "--zone", "cell", "--label", "x", "--days", "tue", "--start", "02:00", "--duration", "2h"}, // no time zone
		{"add", "--site", "plant", "--zone", "cell", "--label", "x", "--days", "tue", "--start", "02:00", "--duration", "2h", "--time-zone", "Local"},
		{"add", "--site", "plant", "--zone", "cell", "--label", "x", "--from", "2026-12-24T18:00:00Z", "--until", "2026-12-24T06:00:00Z"},
		{"add", "--site", "plant", "--zone", "nowhere", "--label", "x", "--from", "2026-12-24T06:00:00Z", "--until", "2026-12-24T18:00:00Z"},
		{"require", "--site", "plant", "--zone", "cell", "--requirement", "maybe"},
		{"frobnicate"},
	} {
		if err := mw(bad...); err == nil {
			t.Errorf("%v: accepted", bad)
		}
	}
	if count(t, pool, "maintenance_windows") != 0 {
		t.Fatal("a refused command stored a window")
	}
	if err := mw("add", "--site", "plant", "--zone", "cell", "--label", "weekly", "--days", "tue,thu", "--start", "02:00", "--duration", "2h", "--time-zone", "Europe/Paris"); err != nil {
		t.Fatal(err)
	}
	if err := mw("add", "--site", "plant", "--label", "shutdown", "--from", "2026-12-24T06:00:00+01:00", "--until", "2026-12-24T18:00:00+01:00"); err != nil {
		t.Fatal(err)
	}
	if count(t, pool, "maintenance_windows where zone_id = $1 and days = 20 and start_minute = 120 and duration_minutes = 120 and time_zone = 'Europe/Paris'", zone) != 1 ||
		count(t, pool, "maintenance_windows where zone_id is null and starts_at = '2026-12-24T05:00:00Z'") != 1 {
		t.Fatal("stored windows")
	}
	if err := mw("list", "--site", "plant"); err != nil {
		t.Fatal(err)
	}
	if err := mw("require", "--site", "plant", "--zone", "cell", "--requirement", "not-required"); err != nil {
		t.Fatal(err)
	}
	if count(t, pool, "zones where id = $1 and active_requires_window = false", zone) != 1 {
		t.Fatal("requirement not stored")
	}
	var id string
	if err := pool.QueryRow(ctx, "select id from maintenance_windows where label = 'weekly'").Scan(&id); err != nil {
		t.Fatal(err)
	}
	if err := mw("delete", "--id", id); err != nil {
		t.Fatal(err)
	}
	if err := mw("delete", "--id", id); err == nil {
		t.Fatal("deleted twice")
	}
	if count(t, pool, "audit_log where actor = 'cli' and action in ('UpsertMaintenanceWindow', 'DeleteMaintenanceWindow', 'SetZoneWindowRequirement')") != 4 {
		t.Fatal("every change is audited")
	}
}
