// Package pki holds the server's internal certificate authority: it signs
// collector client certificates at enrolment and renewal and, when no
// certificate is provided, the server's own TLS certificates. The CA can be
// rotated (authority.go): planned, with a transition during which the
// previous CA stays trusted, or in an emergency, retiring it at once.
package pki

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	caKeyFile  = "ca.key"
	caCertFile = "ca.crt"
	// MaxCSRSize bounds the PEM a collector may submit.
	MaxCSRSize = 16 << 10

	// caLifetime is the validity of a new CA. Ten years: the CA can be
	// rotated (admin ca rotate), and expiry is warned about 30 days ahead.
	caLifetime = 10
	// serverCertLifetime is the validity of a self-issued server
	// certificate; it is re-issued 7 days before the end.
	serverCertLifetime = 90 * 24 * time.Hour
	serverCertRenew    = 7 * 24 * time.Hour
)

// CA is one internal certificate authority (ECDSA P-256).
type CA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
	fp      string
}

func newCA(cert *x509.Certificate, key *ecdsa.PrivateKey) *CA {
	sum := sha256.Sum256(cert.Raw)
	return &CA{
		cert: cert, key: key, fp: hex.EncodeToString(sum[:]),
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}),
	}
}

// LoadOrCreateCA loads the active CA from dir, creating it on first start.
// The directory is created 0700 and the key is written 0600; a key readable
// by group or others is refused.
func LoadOrCreateCA(dir string) (*CA, error) {
	a, err := OpenAuthority(dir, true)
	if err != nil {
		return nil, err
	}
	return a.Current().Active, nil
}

// ErrNoCA is returned by LoadCA when the directory holds no CA.
var ErrNoCA = errors.New("no CA in the data directory")

// LoadCA loads the active CA and never creates one: admin commands use it,
// so that a wrong --data-dir fails clearly instead of minting a new CA whose
// fingerprint no collector would accept (F-30).
func LoadCA(dir string) (*CA, error) {
	a, err := OpenAuthority(dir, false)
	if err != nil {
		return nil, err
	}
	return a.Current().Active, nil
}

// readCA reads a key and certificate pair, refusing a key readable by group
// or others and a key that does not match the certificate.
func readCA(keyPath, certPath string) (*CA, error) {
	st, err := os.Stat(keyPath)
	if err != nil {
		return nil, fmt.Errorf("CA key: %w", err)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("CA key %s has permissions %04o; refusing anything wider than 0600", keyPath, st.Mode().Perm())
	}
	keyPEM, err := os.ReadFile(keyPath) //nolint:gosec // path is built from the operator's data directory
	if err != nil {
		return nil, fmt.Errorf("read CA key: %w", err)
	}
	cert, err := readCert(certPath)
	if err != nil {
		return nil, err
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, errors.New("CA key is not valid PEM")
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, errors.New("CA key cannot be parsed") // never echo key material
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || !pub.Equal(&key.PublicKey) {
		return nil, fmt.Errorf("CA key %s does not match CA certificate %s", filepath.Base(keyPath), filepath.Base(certPath))
	}
	return newCA(cert, key), nil
}

func readCert(path string) (*x509.Certificate, error) {
	certPEM, err := os.ReadFile(path) //nolint:gosec // path is built from the operator's data directory
	if err != nil {
		return nil, fmt.Errorf("read CA certificate: %w", err)
	}
	cb, _ := pem.Decode(certPEM)
	if cb == nil || cb.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s is not a PEM certificate", filepath.Base(path))
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA certificate %s: %w", filepath.Base(path), err)
	}
	return cert, nil
}

// generateCA makes a new self-signed CA and returns its key and certificate
// in PEM form.
func generateCA(name string) (keyPEM, certPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate CA key: %w", err)
	}
	serial, err := newSerial()
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name, Organization: []string{"scanit"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(caLifetime, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("self-sign CA: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal CA key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

func writeExclusive(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm) //nolint:gosec // operator-chosen data directory
	if err != nil {
		return fmt.Errorf("create %s: %w", filepath.Base(path), err)
	}
	if err := matchOwner(path); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write %s: %w", filepath.Base(path), err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync %s: %w", filepath.Base(path), err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", filepath.Base(path), err)
	}
	return nil
}

// writeAtomic writes through a temporary file and a rename, so a reader
// sees the old or the new content and never a part.
func writeAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	_ = os.Remove(tmp)
	if err := writeExclusive(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename %s: %w", filepath.Base(path), err)
	}
	return nil
}

func newSerial() (*big.Int, error) {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}
	return n.Add(n, big.NewInt(1)), nil
}

// CertPEM returns the CA certificate in PEM form.
func (ca *CA) CertPEM() []byte { return ca.certPEM }

// Certificate returns the CA certificate.
func (ca *CA) Certificate() *x509.Certificate { return ca.cert }

// NotAfter is the end of validity of the CA certificate.
func (ca *CA) NotAfter() time.Time { return ca.cert.NotAfter }

// Pool returns a pool containing only this CA.
func (ca *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.cert)
	return p
}

// Current makes a single CA usable where a Source is expected (tests,
// seed-demo): a set with only this CA, no rotation.
func (ca *CA) Current() *Set { return newSet(ca, nil, nil) }

// FingerprintHex is the SHA-256 of the CA certificate in hex. Collectors pin
// it at enrolment so they never trust an unknown server.
func (ca *CA) FingerprintHex() string { return ca.fp }

// Fingerprint is the SHA-256 of a certificate's DER encoding, the value
// stored in collectors.cert_fingerprint.
func Fingerprint(cert *x509.Certificate) []byte {
	sum := sha256.Sum256(cert.Raw)
	return sum[:]
}

// ClientCert is a freshly issued collector certificate.
type ClientCert struct {
	PEM         []byte
	Fingerprint []byte
	NotAfter    time.Time
}

// SignClientCSR validates a PKCS#10 request and issues a client certificate.
// Nothing from the request except its public key is copied: the subject is
// the collector id chosen by the server and the only usage is client auth.
func (ca *CA) SignClientCSR(csrPEM []byte, collectorID string, ttl time.Duration) (*ClientCert, error) {
	if len(csrPEM) == 0 || len(csrPEM) > MaxCSRSize {
		return nil, errors.New("CSR is empty or too large")
	}
	block, _ := pem.Decode(csrPEM)
	if block == nil || (block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST") {
		return nil, errors.New("CSR is not a PEM certificate request")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, errors.New("CSR cannot be parsed")
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, errors.New("CSR signature is invalid")
	}
	switch pub := csr.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if pub.Curve != elliptic.P256() && pub.Curve != elliptic.P384() {
			return nil, errors.New("CSR key must use P-256 or P-384")
		}
	case ed25519.PublicKey:
	case *rsa.PublicKey:
		if pub.N.BitLen() < 2048 {
			return nil, errors.New("CSR RSA key must be at least 2048 bits")
		}
	default:
		return nil, errors.New("CSR key type is not supported")
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: collectorID, Organization: []string{"scanit collector"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	if tmpl.NotAfter.After(ca.cert.NotAfter) {
		tmpl.NotAfter = ca.cert.NotAfter
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, csr.PublicKey, ca.key)
	if err != nil {
		return nil, fmt.Errorf("sign client certificate: %w", err)
	}
	sum := sha256.Sum256(der)
	return &ClientCert{
		PEM:         pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		Fingerprint: sum[:],
		NotAfter:    tmpl.NotAfter,
	}, nil
}

// ServerCert issues and transparently renews a TLS server certificate for
// the given host names and addresses, signed by the CA that signer returns
// at the time: re-issued when that CA changes (end of a CA rotation) and 7
// days before the end of validity, never valid beyond its CA.
type ServerCert struct {
	signer func() *CA
	hosts  []string
	mu     sync.Mutex
	cur    *tls.Certificate
	until  time.Time
	by     string // fingerprint of the CA that signed cur
}

// NewServerCert returns a certificate source for tls.Config.GetCertificate.
func NewServerCert(hosts []string, signer func() *CA) (*ServerCert, error) {
	s := &ServerCert{signer: signer, hosts: hosts}
	if _, err := s.GetCertificate(nil); err != nil {
		return nil, err
	}
	return s, nil
}

// NewServerCert returns a certificate source signed by this CA only.
func (ca *CA) NewServerCert(hosts []string) (*ServerCert, error) {
	return NewServerCert(hosts, func() *CA { return ca })
}

// NotAfter is the end of validity of the certificate currently served.
func (s *ServerCert) NotAfter() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.until
}

// GetCertificate implements tls.Config.GetCertificate.
func (s *ServerCert) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	ca := s.signer()
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur != nil && s.by == ca.fp && now.Before(s.until) &&
		(s.until.Sub(now) > serverCertRenew || s.until.Equal(ca.cert.NotAfter)) {
		return s.cur, nil // also when capped by a CA near its end: re-issuing would not help
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate server key: %w", err)
	}
	serial, err := newSerial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "scanit server", Organization: []string{"scanit"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(serverCertLifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if tmpl.NotAfter.After(ca.cert.NotAfter) {
		tmpl.NotAfter = ca.cert.NotAfter
	}
	for _, h := range s.hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if h != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, fmt.Errorf("sign server certificate: %w", err)
	}
	s.cur = &tls.Certificate{Certificate: [][]byte{der, ca.cert.Raw}, PrivateKey: key}
	s.until, s.by = tmpl.NotAfter, ca.fp
	return s.cur, nil
}
