package pki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func csrPEM(t *testing.T, key any, cn string) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: cn},
		DNSNames: []string{"evil.example"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

func TestCAPersistsWithTightPermissions(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	ca, err := LoadOrCreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(dir, caKeyFile))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v, err %v", st.Mode().Perm(), err)
	}
	if ds, _ := os.Stat(dir); ds.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", ds.Mode().Perm())
	}
	again, err := LoadOrCreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ca.CertPEM(), again.CertPEM()) {
		t.Fatal("CA changed between starts")
	}
	if err := os.Chmod(filepath.Join(dir, caKeyFile), 0o644); err != nil { //nolint:gosec // the test needs a too-wide mode
		t.Fatal(err)
	}
	if _, err := LoadOrCreateCA(dir); err == nil {
		t.Fatal("a world-readable CA key must be refused")
	}
}

func TestSignClientCSR(t *testing.T) {
	ca, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	issued, err := ca.SignClientCSR(csrPEM(t, key, "i-am-admin"), "collector-1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(issued.PEM)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != "collector-1" || len(cert.DNSNames) != 0 || cert.IsCA {
		t.Fatalf("subject/SAN copied from CSR: %v %v", cert.Subject, cert.DNSNames)
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("ext key usage %v", cert.ExtKeyUsage)
	}
	if time.Until(cert.NotAfter) > time.Hour+time.Minute {
		t.Fatalf("certificate lives too long: %v", cert.NotAfter)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: ca.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !bytes.Equal(Fingerprint(cert), issued.Fingerprint) {
		t.Fatal("fingerprint mismatch")
	}

	weak, _ := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // deliberately weak
	good := csrPEM(t, key, "x")
	tampered := bytes.Replace(good, []byte("A"), []byte("B"), 1)
	bad := map[string][]byte{
		"empty":    nil,
		"garbage":  []byte("hello"),
		"wrongpem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}}),
		"weak rsa": csrPEM(t, weak, "x"),
		"huge":     bytes.Repeat([]byte("a"), MaxCSRSize+1),
		"tampered": tampered,
	}
	for name, in := range bad {
		if _, err := ca.SignClientCSR(in, "c", time.Hour); err == nil {
			t.Errorf("%s CSR accepted", name)
		}
	}
}

func TestServerCert(t *testing.T) {
	ca, err := LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	src, err := ca.NewServerCert([]string{"localhost", "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	c, err := src.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: ca.Pool(), DNSName: "localhost"}); err != nil {
		t.Fatal(err)
	}
	if err := leaf.VerifyHostname("127.0.0.1"); err != nil {
		t.Fatal(err)
	}
}
