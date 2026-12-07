package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"scanit.local/scanit/internal/server/pki"
)

// -h, --help and help print the usage of the command they follow, on
// stdout, and exit 0 (flag.ErrHelp), never as an unknown subcommand.
func TestCLIHelpEverywhere(t *testing.T) {
	cases := map[string]string{
		"admin":              "admin create-user",
		"maintenance-window": "maintenance-window add",
		"retention":          "retention set",
		"ca":                 "ca rotate",
		"purge":              "purge device",
		"set-role":           "approves a single sign-on account",
	}
	for cmd, want := range cases {
		for _, h := range []string{"-h", "--help", "help"} {
			args := []string{"admin", cmd, h}
			if cmd == "admin" {
				args = []string{"admin", h}
			}
			var out bytes.Buffer
			prev := helpOut
			helpOut = &out
			err := run(args)
			helpOut = prev
			if !helpRequested(err) {
				t.Errorf("%v: %v, want the help to be shown", args, err)
				continue
			}
			if !strings.Contains(out.String(), want) || strings.Contains(out.String(), "unknown") {
				t.Errorf("%v printed:\n%s", args, out.String())
			}
		}
	}
	// An unknown subcommand is still an error.
	if err := run([]string{"admin", "ca", "nope"}); err == nil || helpRequested(err) || !strings.Contains(err.Error(), `unknown ca subcommand "nope"`) {
		t.Fatalf("unknown subcommand: %v", err)
	}
}

// Ids are checked before anything reaches the database: no SQLSTATE.
func TestCLIRejectsMalformedIDs(t *testing.T) {
	t.Setenv("SCANIT_DATABASE_URL", "postgres://nobody@127.0.0.1:1/none?connect_timeout=1")
	for _, args := range [][]string{
		{"admin", "purge", "device", "not-a-uuid"},
		{"admin", "purge", "device", "not-a-uuid", "--yes"},
		{"admin", "maintenance-window", "delete", "--id", "not-a-uuid"},
	} {
		err := run(args)
		if err == nil || !strings.Contains(err.Error(), "is not a valid id") || strings.Contains(err.Error(), "SQLSTATE") {
			t.Errorf("%v: %v", args, err)
		}
	}
}

func TestCLIUnknownSiteOrZoneHint(t *testing.T) {
	pool := database(t)
	if _, err := pool.Exec(context.Background(), "insert into sites (name) values ('Plant')"); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"admin", "maintenance-window", "add", "--site", "Nowhere", "--label", "x", "--from", "2030-01-01T00:00:00Z", "--until", "2030-01-01T01:00:00Z"},
		{"admin", "maintenance-window", "add", "--site", "Plant", "--zone", "nope", "--label", "x", "--from", "2030-01-01T00:00:00Z", "--until", "2030-01-01T01:00:00Z"},
		{"admin", "zone-policy", "--site", "Plant", "--zone", "nope"},
	} {
		err := run(args)
		if err == nil || !strings.Contains(err.Error(), "does not exist") || strings.Contains(err.Error(), "--create") {
			t.Errorf("%v: %v", args, err)
		}
	}
	// create-token has --create, and says so.
	dir := t.TempDir()
	if _, err := pki.LoadOrCreateCA(dir); err != nil {
		t.Fatal(err)
	}
	err := run([]string{"admin", "create-token", "--site", "Nowhere", "--modes", "scan", "--data-dir", dir})
	if err == nil || !strings.Contains(err.Error(), "--create") {
		t.Fatalf("create-token: %v", err)
	}
}

// `ca status` names the site of each collector, and a certificate whose
// expiry is unknown is not reported as expired.
func TestCAStatusSiteAndExpiry(t *testing.T) {
	pool := database(t)
	ctx := context.Background()
	dir := t.TempDir()
	ca, err := pki.LoadOrCreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	fp := pki.Fingerprint(ca.Certificate())
	for i, site := range []string{"Lyon", "Turin"} {
		var id string
		if err := pool.QueryRow(ctx, "insert into sites (name) values ($1) returning id", site).Scan(&id); err != nil {
			t.Fatal(err)
		}
		expiry := "now() - interval '1 day'"
		if i == 1 {
			expiry = "null"
		}
		if _, err := pool.Exec(ctx, `insert into collectors (name, site_id, cert_fingerprint, cert_not_after, cert_ca_sha256)
			values ('edge', $1, $2, `+expiry+`, $3)`, id, []byte{byte(i + 1)}, fp); err != nil {
			t.Fatal(err)
		}
	}
	if err := run([]string{"admin", "ca", "rotate", "--data-dir", dir}); err != nil {
		t.Fatal(err)
	}
	cas, err := pki.OpenAuthority(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := printCAStatus(ctx, &out, pool, cas.Current(), dir); err != nil {
		t.Fatal(err)
	}
	s := out.String()
	if !strings.Contains(s, "SITE") {
		t.Fatalf("no site column:\n%s", s)
	}
	for _, line := range strings.Split(s, "\n") {
		if !strings.HasPrefix(line, "edge") {
			continue
		}
		switch {
		case strings.Contains(line, "Lyon"):
			if !strings.Contains(line, "pending, certificate expired") {
				t.Errorf("expired certificate: %s", line)
			}
		case strings.Contains(line, "Turin"):
			if strings.Contains(line, "expired") || !strings.Contains(line, "expiry unknown") {
				t.Errorf("unknown expiry: %s", line)
			}
		default:
			t.Errorf("collector line without its site: %s", line)
		}
	}
	// An unknown expiry may still be a live certificate: finish waits for it.
	if err := run([]string{"admin", "ca", "finish", "--data-dir", dir}); err == nil || !strings.Contains(err.Error(), "1 collector(s)") {
		t.Fatalf("finish: %v", err)
	}
}
