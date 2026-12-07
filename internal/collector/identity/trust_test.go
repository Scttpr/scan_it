package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T, name string, isCA bool, notAfter time.Time, parent *testCA) *testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: notAfter,
		IsCA: isCA, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	signer, signerKey := tmpl, key
	if parent != nil {
		signer, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// writeState lays out an enrolment as a collector from before CA rotation
// would have it: no server_cas, the server's CA last in server-ca.pem.
func writeState(t *testing.T, ca *testCA, anchors []byte, pin string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "c"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	st, _ := json.Marshal(State{CollectorID: "c", Name: "c", Server: "https://127.0.0.1:1", Pin: pin})
	for name, data := range map[string][]byte{
		keyFile:   pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		certFile:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		caFile:    anchors,
		stateFile: st,
	} {
		if err := writeAtomic(filepath.Join(dir, name), data); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func cat(parts ...[]byte) []byte { return slices.Concat(parts...) }

func TestUpdateTrustFollowsTheServerBundle(t *testing.T) {
	later := time.Now().Add(365 * 24 * time.Hour)
	extra := newTestCA(t, "corporate CA", true, later, nil)
	old := newTestCA(t, "scanit internal CA", true, later, nil)
	next := newTestCA(t, "scanit internal CA 2026", true, later, nil)
	dir := writeState(t, old, cat(extra.pem, old.pem), Fingerprint(old.cert))
	id, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := id.TrustedCAs(); !slices.Contains(got, Fingerprint(old.cert)) || !slices.Contains(got, Fingerprint(extra.cert)) {
		t.Fatalf("trusted before: %v", got)
	}

	// Transition: the server sends the new and the previous CA.
	id, changed, err := id.UpdateTrust(dir, cat(next.pem, old.pem), time.Now())
	if err != nil || !changed {
		t.Fatalf("transition bundle: %v %v", changed, err)
	}
	reloaded, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []*Identity{id, reloaded} {
		got := x.TrustedCAs()
		for _, want := range []*testCA{extra, old, next} {
			if !slices.Contains(got, Fingerprint(want.cert)) {
				t.Fatalf("missing %s in %v", want.cert.Subject.CommonName, got)
			}
		}
	}
	if _, changed, err := reloaded.UpdateTrust(dir, cat(next.pem, old.pem), time.Now()); err != nil || changed {
		t.Fatal("the same bundle again changes nothing")
	}

	// Finish: the new CA alone. The old one goes, the pin on it too; the
	// operator's anchor stays.
	id, changed, err = reloaded.UpdateTrust(dir, next.pem, time.Now())
	if err != nil || !changed {
		t.Fatalf("final bundle: %v %v", changed, err)
	}
	reloaded, err = Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []*Identity{id, reloaded} {
		got := x.TrustedCAs()
		if slices.Contains(got, Fingerprint(old.cert)) || !slices.Contains(got, Fingerprint(next.cert)) || !slices.Contains(got, Fingerprint(extra.cert)) {
			t.Fatalf("after finish: %v", got)
		}
		if x.State.Pin != "" {
			t.Fatal("a pin on the retired CA must be dropped")
		}
	}
}

func TestUpdateTrustRefusesBadBundles(t *testing.T) {
	later := time.Now().Add(365 * 24 * time.Hour)
	old := newTestCA(t, "scanit internal CA", true, later, nil)
	dir := writeState(t, old, old.pem, "")
	id, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, caFile)) //nolint:gosec // test file
	for name, bundle := range map[string][]byte{
		"garbage":         []byte("not PEM"),
		"leaf":            newTestCA(t, "leaf", false, later, old).pem,
		"not self-signed": newTestCA(t, "sub CA", true, later, old).pem,
		"expired":         newTestCA(t, "expired CA", true, time.Now().Add(-time.Hour), nil).pem,
		"one bad of two":  cat(old.pem, newTestCA(t, "leaf", false, later, old).pem),
	} {
		if _, changed, err := id.UpdateTrust(dir, bundle, time.Now()); err == nil || changed {
			t.Errorf("%s: accepted", name)
		}
	}
	if after, _ := os.ReadFile(filepath.Join(dir, caFile)); string(after) != string(before) { //nolint:gosec // test file
		t.Fatal("a refused bundle must leave the trust store alone")
	}
}
