package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func issue(t *testing.T, ca *CA) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ca.SignClientCSR(csrPEM(t, key, "c"), "collector", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := pem.Decode(c.PEM)
	cert, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func open(t *testing.T, dir string) *Authority {
	t.Helper()
	a, err := OpenAuthority(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func exists(dir, name string) bool {
	_, err := os.Stat(filepath.Join(dir, name))
	return err == nil
}

func TestPlannedRotation(t *testing.T) {
	dir := t.TempDir()
	first, err := OpenAuthority(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	old := first.Current().Active
	if first.Current().Previous != nil || first.Current().ServerSigner() != old {
		t.Fatal("a fresh CA has no previous CA and signs the server certificate")
	}
	oldCert := issue(t, old)

	set, err := Rotate(dir, RotateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if set.Previous == nil || set.Previous.FingerprintHex() != old.FingerprintHex() || set.Active.FingerprintHex() == old.FingerprintHex() {
		t.Fatal("after rotate the old CA is the previous one and a new CA is active")
	}
	if set.ServerSigner() != set.Previous {
		t.Fatal("during the transition the server certificate stays with the previous CA")
	}
	if _, err := Rotate(dir, RotateOptions{}); err == nil {
		t.Fatal("a second planned rotation during a transition must be refused")
	}
	// ca.crt is always the active CA (docs and quickstart copy it).
	if raw, _ := os.ReadFile(filepath.Join(dir, caCertFile)); string(raw) != string(set.Active.CertPEM()) { //nolint:gosec // test file
		t.Fatal("ca.crt is not the active CA")
	}
	if st, _ := os.Stat(filepath.Join(dir, prevKeyFile)); st == nil || st.Mode().Perm() != 0o600 {
		t.Fatal("the previous key keeps mode 0600")
	}

	// A running server picks the change up on reload.
	if changed, err := first.Reload(); err != nil || !changed {
		t.Fatalf("reload: %v %v", changed, err)
	}
	cur := first.Current()
	if ca, err := cur.VerifyClient(oldCert, time.Now()); err != nil || ca.FingerprintHex() != old.FingerprintHex() {
		t.Fatalf("an old-CA certificate is accepted during the transition: %v", err)
	}
	newCert := issue(t, cur.Active)
	if ca, err := cur.VerifyClient(newCert, time.Now()); err != nil || ca != cur.Active {
		t.Fatalf("a new-CA certificate is accepted: %v", err)
	}
	if n := len(cur.Bundle()); n != 2 {
		t.Fatalf("bundle holds %d CAs during the transition", n)
	}
	if changed, _ := first.Reload(); changed {
		t.Fatal("reload without a change reports one")
	}

	// A restart in the middle of the transition sees the same state.
	if again := open(t, dir).Current(); again.Previous == nil || again.Active.FingerprintHex() != cur.Active.FingerprintHex() {
		t.Fatal("the transition does not survive a restart")
	}

	set, err = Finish(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if set.Previous != nil || exists(dir, prevKeyFile) || exists(dir, prevCertFile) {
		t.Fatal("finish removes the previous CA")
	}
	if exists(dir, filepath.Join(retiredDir, old.FingerprintHex()+".key")) {
		t.Fatal("without --archive the old key is deleted")
	}
	if _, err := set.VerifyClient(oldCert, time.Now()); !errors.Is(err, ErrRetiredCA) {
		t.Fatalf("after finish an old-CA certificate is refused as retired: %v", err)
	}
	if set.ServerSigner() != set.Active || len(set.Bundle()) != 1 {
		t.Fatal("after finish the new CA signs the server certificate and is alone in the bundle")
	}
	if _, err := Finish(dir, false); err == nil {
		t.Fatal("finish without a rotation in progress must fail")
	}
}

func TestEmergencyRotationRetiresAtOnceAndArchives(t *testing.T) {
	dir := t.TempDir()
	a, err := OpenAuthority(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	old := a.Current().Active
	oldCert := issue(t, old)
	// Even in the middle of a planned transition, both earlier CAs go.
	mid, err := Rotate(dir, RotateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	midCert := issue(t, mid.Active)
	set, err := Rotate(dir, RotateOptions{Emergency: true, Archive: true})
	if err != nil {
		t.Fatal(err)
	}
	if set.Previous != nil || set.ServerSigner() != set.Active {
		t.Fatal("an emergency rotation leaves no previous CA")
	}
	for _, c := range []*x509.Certificate{oldCert, midCert} {
		if _, err := set.VerifyClient(c, time.Now()); !errors.Is(err, ErrRetiredCA) {
			t.Fatalf("certificate of a retired CA: %v", err)
		}
	}
	key := filepath.Join(dir, retiredDir, old.FingerprintHex()+".key")
	if st, err := os.Stat(key); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("--archive keeps the old key 0600 in ca-retired: %v", err)
	}
	if changed, err := a.Reload(); err != nil || !changed || a.Current().Previous != nil {
		t.Fatal("the server reloads the emergency state")
	}
}

func TestForeignCertificateIsNotRetired(t *testing.T) {
	set := open(t, func() string { d := t.TempDir(); _, _ = OpenAuthority(d, true); return d }()).Current()
	other, _ := LoadOrCreateCA(t.TempDir())
	_, err := set.VerifyClient(issue(t, other), time.Now())
	if err == nil || errors.Is(err, ErrRetiredCA) {
		t.Fatalf("a foreign certificate: %v", err)
	}
}

// An admin command that died between two renames leaves the directory in a
// state the next open completes.
func TestInterruptedRotationIsCompleted(t *testing.T) {
	for _, tc := range []struct {
		name  string
		steps int // renames done before the crash
	}{{"before any rename", 0}, {"after the key moved", 1}, {"after both moved", 2}, {"after the new cert moved", 3}} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			a, err := OpenAuthority(dir, true)
			if err != nil {
				t.Fatal(err)
			}
			oldFP := a.Current().Active.FingerprintHex()
			if err := stageNext(dir, "scanit internal CA (test)"); err != nil {
				t.Fatal(err)
			}
			renames := [][2]string{{caKeyFile, prevKeyFile}, {caCertFile, prevCertFile}, {nextCertFile, caCertFile}, {nextKeyFile, caKeyFile}}
			for _, r := range renames[:tc.steps] {
				if err := os.Rename(filepath.Join(dir, r[0]), filepath.Join(dir, r[1])); err != nil {
					t.Fatal(err)
				}
			}
			set := open(t, dir).Current()
			if set.Previous == nil || set.Previous.FingerprintHex() != oldFP || set.Active.FingerprintHex() == oldFP {
				t.Fatal("the interrupted rotation was not completed")
			}
			if exists(dir, nextKeyFile) || exists(dir, nextCertFile) {
				t.Fatal("staging files left behind")
			}
		})
	}
	t.Run("staging not committed", func(t *testing.T) {
		dir := t.TempDir()
		a, _ := OpenAuthority(dir, true)
		if err := os.WriteFile(filepath.Join(dir, nextCertFile), []byte("partial"), 0o600); err != nil {
			t.Fatal(err)
		}
		set := open(t, dir).Current()
		if set.Previous != nil || set.Active.FingerprintHex() != a.Current().Active.FingerprintHex() || exists(dir, nextCertFile) {
			t.Fatal("an uncommitted staging file must be discarded")
		}
	})
	t.Run("retirement interrupted", func(t *testing.T) {
		dir := t.TempDir()
		_, _ = OpenAuthority(dir, true)
		set, _ := Rotate(dir, RotateOptions{})
		if err := os.Remove(filepath.Join(dir, prevKeyFile)); err != nil {
			t.Fatal(err)
		}
		after := open(t, dir).Current()
		if after.Previous != nil || exists(dir, prevCertFile) || len(after.Retired) != 1 ||
			hex.EncodeToString(Fingerprint(after.Retired[0])) != set.Previous.FingerprintHex() {
			t.Fatal("an interrupted retirement must be completed")
		}
	})
}

// F-57: `admin ca rotate --revoke-old` killed after the rotation was
// committed and before the old CA was retired must not recover as a planned
// rotation: the suspected-compromised CA would stay trusted for client
// certificates and keep signing the server certificate.
func TestInterruptedEmergencyRotationStillRetires(t *testing.T) {
	for _, tc := range []struct {
		name  string
		steps int // after the marker and the staging: renames done before the crash
	}{{"committed, no rename", 0}, {"after the old key moved", 1}, {"after both renames", 4}} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			a, err := OpenAuthority(dir, true)
			if err != nil {
				t.Fatal(err)
			}
			compromised := a.Current().Active
			cert := issue(t, compromised)
			// What Rotate(Emergency, Archive) does up to the crash point.
			if err := markEmergency(dir, true); err != nil {
				t.Fatal(err)
			}
			if err := stageNext(dir, "scanit internal CA (emergency)"); err != nil {
				t.Fatal(err)
			}
			renames := [][2]string{{caKeyFile, prevKeyFile}, {caCertFile, prevCertFile}, {nextCertFile, caCertFile}, {nextKeyFile, caKeyFile}}
			for _, r := range renames[:tc.steps] {
				if err := os.Rename(filepath.Join(dir, r[0]), filepath.Join(dir, r[1])); err != nil {
					t.Fatal(err)
				}
			}
			set := open(t, dir).Current() // the server restarts
			if set.Previous != nil || set.Active.FingerprintHex() == compromised.FingerprintHex() || set.ServerSigner() != set.Active {
				t.Fatal("the interrupted emergency rotation left the old CA in place")
			}
			if _, err := set.VerifyClient(cert, time.Now()); !errors.Is(err, ErrRetiredCA) {
				t.Fatalf("certificate of the compromised CA: %v", err)
			}
			if exists(dir, emergencyFile) || exists(dir, prevKeyFile) || exists(dir, prevCertFile) {
				t.Fatal("marker or previous CA left behind")
			}
			if !exists(dir, filepath.Join(retiredDir, compromised.FingerprintHex()+".key")) {
				t.Fatal("--archive asked for the key to be kept")
			}
		})
	}
	t.Run("not committed", func(t *testing.T) {
		dir := t.TempDir()
		a, _ := OpenAuthority(dir, true)
		old := a.Current().Active.FingerprintHex()
		if err := markEmergency(dir, false); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, nextCertFile), []byte("partial"), 0o600); err != nil {
			t.Fatal(err)
		}
		set := open(t, dir).Current()
		if set.Previous != nil || set.Active.FingerprintHex() != old || exists(dir, emergencyFile) {
			t.Fatal("an uncommitted emergency rotation is discarded, marker included")
		}
	})
}

func TestServerCertFollowsSigner(t *testing.T) {
	dir := t.TempDir()
	a, err := OpenAuthority(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	src, err := NewServerCert([]string{"localhost"}, func() *CA { return a.Current().ServerSigner() })
	if err != nil {
		t.Fatal(err)
	}
	signedBy := func() string {
		c, err := src.GetCertificate(&tls.ClientHelloInfo{})
		if err != nil {
			t.Fatal(err)
		}
		issuer, _ := x509.ParseCertificate(c.Certificate[1])
		return hex.EncodeToString(Fingerprint(issuer))
	}
	first := signedBy()
	if _, err := Rotate(dir, RotateOptions{}); err != nil {
		t.Fatal(err)
	}
	_, _ = a.Reload()
	if signedBy() != first {
		t.Fatal("during the transition the server certificate keeps the previous CA")
	}
	if _, err := Finish(dir, false); err != nil {
		t.Fatal(err)
	}
	_, _ = a.Reload()
	if got := signedBy(); got == first || got != a.Current().Active.FingerprintHex() {
		t.Fatal("after finish the server certificate is re-issued by the new CA")
	}
	if !src.NotAfter().After(time.Now()) || src.NotAfter().After(a.Current().Active.NotAfter()) {
		t.Fatal("the server certificate never outlives its CA")
	}
}
