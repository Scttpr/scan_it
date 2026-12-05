//go:build unix

package sensor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTrustedPath(t *testing.T) {
	base := t.TempDir()
	pkg := filepath.Join(base, "icsnpp")
	if err := os.Mkdir(pkg, 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(pkg, "main.zeek")
	if err := os.WriteFile(script, []byte("# ok\n"), 0o644); err != nil { //nolint:gosec // G306: a world-readable script is the case under test
		t.Fatal(err)
	}
	// By default only root-owned paths are accepted: the collector's own
	// files are refused (a compromised collector must not choose Zeek's code).
	if os.Geteuid() != 0 {
		if _, err := TrustedPath(pkg); err == nil || !strings.Contains(err.Error(), "must belong to root") {
			t.Errorf("a path owned by the collector's user was accepted: %v", err)
		}
	}
	// A real root-owned path reached through symbolic links is accepted and
	// returned resolved.
	for _, p := range []string{"/etc/hosts", "/etc/os-release", "/usr/share/zoneinfo/UTC"} {
		if fi, err := os.Lstat(p); err != nil || fi.Sys() == nil {
			continue
		}
		resolved, err := TrustedPath(p)
		if err != nil {
			t.Logf("%s not usable here: %v", p, err)
			continue
		}
		if r, _ := filepath.EvalSymlinks(p); resolved != r {
			t.Errorf("%s resolved to %s, want %s", p, resolved, r)
		}
		break
	}

	// The other rules, with the test user standing in for root.
	old := trustedOwner
	trustedOwner = uint32(os.Geteuid()) //nolint:gosec // G115: a uid
	defer func() { trustedOwner = old }()
	if r, err := TrustedPath(pkg); err != nil || r != pkg {
		t.Fatalf("a trusted package directory refused: %v %s", err, r)
	}
	if _, err := TrustedPath("relative/dir"); err == nil {
		t.Error("relative path accepted")
	}
	if err := os.Chmod(script, 0o666); err != nil { //nolint:gosec // G302: the unsafe mode is the case under test
		t.Fatal(err)
	}
	if _, err := TrustedPath(pkg); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Errorf("world-writable script accepted: %v", err)
	}
	_ = os.Chmod(script, 0o644)
	if err := os.Symlink("/etc/passwd", filepath.Join(pkg, "link.zeek")); err != nil {
		t.Fatal(err)
	}
	if _, err := TrustedPath(pkg); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("symlink inside a package accepted: %v", err)
	}
	_ = os.Remove(filepath.Join(pkg, "link.zeek"))
	// F-35: a link to a good package, kept in a world-writable directory,
	// is refused (the link could be swapped), even though its target is fine.
	open := filepath.Join(base, "open")
	if err := os.Mkdir(open, 0o777); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(open, 0o777) //nolint:gosec // G302: the unsafe mode is the case under test
	if err := os.Symlink(pkg, filepath.Join(open, "pkg")); err != nil {
		t.Fatal(err)
	}
	if _, err := TrustedPath(filepath.Join(open, "pkg")); err == nil || !strings.Contains(err.Error(), "writable") {
		t.Errorf("a link in a world-writable directory accepted: %v", err)
	}
	// Re-check before start: a path that changed since start-up is refused.
	e := &Engine{}
	if err := e.VerifyTrusted(PolicyOptions{ExtraLoads: []string{pkg}}); err != nil {
		t.Errorf("unchanged path refused: %v", err)
	}
	_ = os.Chmod(script, 0o666) //nolint:gosec // G302: the unsafe mode is the case under test
	if err := e.VerifyTrusted(PolicyOptions{ExtraLoads: []string{pkg}}); err == nil {
		t.Error("a package made writable after start-up was not caught before start")
	}
}
