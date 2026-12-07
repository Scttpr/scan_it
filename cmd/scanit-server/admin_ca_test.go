package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scanit.local/scanit/internal/server/pki"
)

func TestAdminCARotation(t *testing.T) {
	pool := database(t)
	ctx := context.Background()
	dir := t.TempDir()
	if err := run([]string{"admin", "ca", "status", "--data-dir", dir}); err == nil {
		t.Fatal("status must not create a CA")
	}
	old, err := pki.LoadOrCreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	// A collector with a valid certificate from the old CA.
	var site string
	if err := pool.QueryRow(ctx, "insert into sites (name) values ('s') returning id").Scan(&site); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `insert into collectors (name, site_id, cert_fingerprint, cert_not_after, cert_ca_sha256)
		values ('edge', $1, '\x01', now() + interval '20 days', $2)`, site, pki.Fingerprint(old.Certificate())); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"admin", "ca", "finish", "--data-dir", dir}); err == nil || !strings.Contains(err.Error(), "no CA rotation") {
		t.Fatalf("finish without a rotation: %v", err)
	}
	if err := run([]string{"admin", "ca", "rotate", "--data-dir", dir}); err != nil {
		t.Fatal(err)
	}
	cas, err := pki.OpenAuthority(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	set := cas.Current()
	var out bytes.Buffer
	if err := printCAStatus(ctx, &out, pool, set, dir); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"active", "previous", old.FingerprintHex(), "edge", "previous CA", "pending", "1 collector(s) still depend"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("status lacks %q:\n%s", want, out.String())
		}
	}
	err = run([]string{"admin", "ca", "finish", "--data-dir", dir})
	if err == nil || !strings.Contains(err.Error(), "edge") || cas.Current().Previous == nil {
		t.Fatalf("finish with a collector left behind: %v", err)
	}
	if err := run([]string{"admin", "ca", "finish", "--data-dir", dir, "--force", "--archive-old-key"}); err != nil {
		t.Fatal(err)
	}
	if !fileExists(filepath.Join(dir, "ca-retired", old.FingerprintHex()+".key")) {
		t.Fatal("--archive-old-key keeps the retired key")
	}
	if err := run([]string{"admin", "ca", "rotate", "--revoke-old", "--data-dir", dir}); err != nil {
		t.Fatal(err)
	}
	if count(t, pool, "audit_log where actor = 'cli' and action in ('ca.rotate', 'ca.finish', 'ca.rotate.emergency')") != 3 {
		t.Fatal("every CA change is audited")
	}
	if err := run([]string{"admin", "ca", "rotate", "--archive-old-key", "--data-dir", dir}); err == nil {
		t.Fatal("--archive-old-key without --revoke-old has no key to archive")
	}
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
