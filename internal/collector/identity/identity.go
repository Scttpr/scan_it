// Package identity owns the collector's key, certificate and trust anchors:
// enrolment, the state directory and the TLS configurations derived from
// them. The private key is generated here and never leaves the machine.
package identity

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/gen/scanit/v1/scanitv1connect"
)

// File names inside the state directory.
const (
	keyFile   = "collector-key.pem"
	certFile  = "collector-cert.pem"
	caFile    = "server-ca.pem"
	stateFile = "state.json"

	maxPEMBytes = 1 << 20

	// nextSuffix marks the files of a renewal in progress.
	nextSuffix = ".next"
)

// State is the non-secret part of an enrolment, stored as state.json.
type State struct {
	CollectorID string   `json:"collector_id"`
	Name        string   `json:"name"`
	Server      string   `json:"server"`
	ServerName  string   `json:"server_name,omitempty"`
	Site        string   `json:"site,omitempty"`
	Zone        string   `json:"zone,omitempty"`
	Modes       []string `json:"modes,omitempty"`
	// Pin is a lower-case hex SHA-256 of a certificate (DER) that must be
	// in the chain the server presents. Set when enrolment used
	// --ca-fingerprint.
	Pin string `json:"pin,omitempty"`
	// ServerCAs are the fingerprints (hex SHA-256) of the anchors in
	// server-ca.pem that the server gave, at enrolment or in a later CA
	// bundle (UpdateTrust); the others came from --ca. Absent in an
	// enrolment from before CA rotation.
	ServerCAs  []string  `json:"server_cas,omitempty"`
	EnrolledAt time.Time `json:"enrolled_at"`
}

// Identity is a loaded enrolment.
type Identity struct {
	State   State
	cert    tls.Certificate
	anchors []*x509.Certificate // of server-ca.pem
	roots   *x509.CertPool
}

// Trust says how the server is authenticated.
type Trust struct {
	// Roots verifies the server chain the usual way. May be nil when Pin is
	// set.
	Roots *x509.CertPool
	// Pin, if not empty, accepts a chain that contains the certificate with
	// this SHA-256 (hex, of the DER encoding): the leaf itself, or a CA the
	// rest of the chain verifies against.
	Pin string
	// ServerName overrides the name checked in the certificate.
	ServerName string
	// InsecureSkipVerify disables server authentication. It only works in
	// builds made with the scanit_lab tag; release builds refuse it.
	InsecureSkipVerify bool
}

// ParsePin normalises a SHA-256 fingerprint ("AB:CD:..." or plain hex,
// optionally prefixed with "sha256:").
func ParsePin(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "sha256:")
	s = strings.NewReplacer(":", "", " ", "", "-", "").Replace(s)
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != sha256.Size {
		return "", errors.New("a CA fingerprint is the SHA-256 of a certificate: 64 hex digits")
	}
	return s, nil
}

// Fingerprint returns the pin form of a certificate.
func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// LoadRoots reads a PEM file of CA certificates.
func LoadRoots(path string) (*x509.CertPool, []byte, error) {
	raw, err := readBounded(path)
	if err != nil {
		return nil, nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, nil, fmt.Errorf("%s holds no PEM certificate", path)
	}
	return pool, raw, nil
}

func readBounded(path string) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Size() > maxPEMBytes {
		return nil, fmt.Errorf("%s is too large", path)
	}
	return os.ReadFile(path) //nolint:gosec // operator-provided path
}

// tlsConfig builds a TLS 1.3 client configuration for the given trust.
func tlsConfig(t Trust, clientCert *tls.Certificate) (*tls.Config, error) {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: t.ServerName,
		RootCAs:    t.Roots,
		NextProtos: []string{"h2", "http/1.1"},
	}
	if clientCert != nil {
		cfg.Certificates = []tls.Certificate{*clientCert}
	}
	switch {
	case t.InsecureSkipVerify:
		// Only builds made with the scanit_lab tag contain the code that
		// turns verification off; a release binary always fails here.
		if !LabBuild {
			return nil, errors.New("this build cannot disable TLS verification")
		}
		labSkipVerify(cfg)
	case t.Pin != "":
		pin, err := hex.DecodeString(t.Pin)
		if err != nil || len(pin) != sha256.Size {
			return nil, errors.New("invalid certificate pin")
		}
		roots := t.Roots
		// The standard verifier is replaced by one that first tries the
		// roots and then the pin; verification is never skipped.
		cfg.InsecureSkipVerify = true //nolint:gosec // VerifyConnection below performs the verification
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			return verifyPinned(cs, roots, pin)
		}
	case t.Roots == nil:
		return nil, errors.New("no way to authenticate the server: give --ca or --ca-fingerprint")
	}
	return cfg, nil
}

// verifyPinned accepts the connection when the chain verifies against roots,
// or when it contains the pinned certificate: as the leaf, or as a CA that
// the leaf verifies against (with the usual name and validity checks).
func verifyPinned(cs tls.ConnectionState, roots *x509.CertPool, pin []byte) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("server sent no certificate")
	}
	leaf := cs.PeerCertificates[0]
	inter := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	if roots != nil {
		_, err := leaf.Verify(x509.VerifyOptions{
			Roots: roots, Intermediates: inter, DNSName: cs.ServerName,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		if err == nil {
			return nil
		}
	}
	for i, c := range cs.PeerCertificates {
		sum := sha256.Sum256(c.Raw)
		if subtle.ConstantTimeCompare(sum[:], pin) != 1 {
			continue
		}
		if i == 0 {
			// The server certificate itself is pinned. Still refuse an
			// expired one.
			now := time.Now()
			if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
				return errors.New("pinned server certificate is outside its validity period")
			}
			return nil
		}
		if !c.IsCA {
			return errors.New("pinned certificate is in the chain but is not a CA")
		}
		pinned := x509.NewCertPool()
		pinned.AddCert(c)
		if _, err := leaf.Verify(x509.VerifyOptions{
			Roots: pinned, Intermediates: inter, DNSName: cs.ServerName,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err != nil {
			return fmt.Errorf("server certificate does not verify against the pinned CA: %w", err)
		}
		return nil
	}
	return errors.New("server certificate chain does not contain the pinned certificate")
}

// HTTPClient returns an HTTP client for the trust settings.
func HTTPClient(t Trust, clientCert *tls.Certificate) (*http.Client, error) {
	cfg, err := tlsConfig(t, clientCert)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		TLSClientConfig:       cfg,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 2 * time.Minute,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          4,
		Proxy:                 http.ProxyFromEnvironment,
	}
	return &http.Client{Transport: tr, Timeout: 5 * time.Minute}, nil
}

// CheckServerURL requires an https URL without credentials, path noise or
// query.
func CheckServerURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("server URL: %w", err)
	}
	if u.Scheme != "https" {
		return nil, errors.New("server URL must start with https://")
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("server URL must be of the form https://host[:port]")
	}
	return u, nil
}

// EnrollOptions are the inputs of an enrolment.
type EnrollOptions struct {
	Server   string
	Token    string
	Name     string
	Modes    []scanitv1.CollectorMode
	Version  string
	StateDir string
	Trust    Trust
	// ExtraRootsPEM is the content of the --ca file, stored as a trust
	// anchor next to the CA returned by the server.
	ExtraRootsPEM []byte
	Force         bool
	Log           *slog.Logger
}

// Enroll generates a key, obtains a certificate with the one-time token and
// writes the state directory. Nothing is written unless the server answered
// with a certificate that matches the new key.
func Enroll(ctx context.Context, o EnrollOptions) (*Identity, error) {
	log := o.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	u, err := CheckServerURL(o.Server)
	if err != nil {
		return nil, err
	}
	if o.Token == "" {
		return nil, errors.New("an enrolment token is required")
	}
	if o.Name == "" {
		return nil, errors.New("a collector name is required")
	}
	if !o.Force {
		if _, err := os.Stat(filepath.Join(o.StateDir, keyFile)); err == nil {
			return nil, fmt.Errorf("%s already holds an enrolment; use --force to replace it", o.StateDir)
		}
	}
	if o.Trust.InsecureSkipVerify {
		log.Warn(LabWarning)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: o.Name},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}, key)
	if err != nil {
		return nil, fmt.Errorf("create CSR: %w", err)
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})

	hc, err := HTTPClient(o.Trust, nil)
	if err != nil {
		return nil, err
	}
	defer hc.CloseIdleConnections()
	client := scanitv1connect.NewCollectorServiceClient(hc, u.String())
	callCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	resp, err := client.Enroll(callCtx, connect.NewRequest(&scanitv1.EnrollRequest{
		Token:   o.Token,
		Name:    o.Name,
		CsrPem:  csrPEM,
		Modes:   o.Modes,
		Version: o.Version,
		Os:      runtime.GOOS,
		Arch:    runtime.GOARCH,
	}))
	if err != nil {
		return nil, fmt.Errorf("enrol: %w", err)
	}
	msg := resp.Msg
	if len(msg.GetCertificatePem()) > maxPEMBytes || len(msg.GetCaPem()) > maxPEMBytes {
		return nil, errors.New("enrol: server response is too large")
	}

	// The certificate must be for the key we just made.
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("encode key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(msg.GetCertificatePem(), keyPEM)
	if err != nil {
		return nil, fmt.Errorf("enrol: the server returned a certificate that does not match our key: %w", err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("enrol: %w", err)
	}

	// Trust anchors for later connections: what the operator gave us plus
	// the CA the (now authenticated) server returned.
	var caPEM []byte
	caPEM = append(caPEM, bytes.TrimSpace(o.ExtraRootsPEM)...)
	if len(msg.GetCaPem()) > 0 {
		if len(caPEM) > 0 {
			caPEM = append(caPEM, '\n')
		}
		caPEM = append(caPEM, bytes.TrimSpace(msg.GetCaPem())...)
	}
	caPEM = append(caPEM, '\n')
	anchors := parseCerts(caPEM)
	if len(anchors) == 0 && o.Trust.Pin == "" {
		return nil, errors.New("enrol: no CA certificate to trust for later connections")
	}
	serverCAs := []string{}
	for _, c := range parseCerts(msg.GetCaPem()) {
		serverCAs = append(serverCAs, Fingerprint(c))
	}

	modes := make([]string, len(o.Modes))
	for i, m := range o.Modes {
		modes[i] = ModeName(m)
	}
	st := State{
		CollectorID: msg.GetCollectorId(),
		Name:        o.Name,
		Server:      u.String(),
		ServerName:  o.Trust.ServerName,
		Site:        msg.GetSite(),
		Zone:        msg.GetZone(),
		Modes:       modes,
		Pin:         o.Trust.Pin,
		ServerCAs:   serverCAs,
		EnrolledAt:  time.Now().UTC().Truncate(time.Second),
	}
	stJSON, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode state: %w", err)
	}

	if err := os.MkdirAll(o.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("state directory: %w", err)
	}
	if err := os.Chmod(o.StateDir, 0o700); err != nil { //nolint:gosec // a directory needs the execute bit
		return nil, fmt.Errorf("state directory: %w", err)
	}
	for _, f := range []struct {
		name string
		data []byte
	}{
		{keyFile, keyPEM},
		{certFile, msg.GetCertificatePem()},
		{caFile, caPEM},
		{stateFile, append(stJSON, '\n')},
	} {
		if err := writeAtomic(filepath.Join(o.StateDir, f.name), f.data); err != nil {
			return nil, fmt.Errorf("write %s: %w", f.name, err)
		}
	}
	log.Info("enrolled", "collector_id", st.CollectorID, "name", st.Name, "site", st.Site, "zone", st.Zone,
		"certificate_not_after", leaf.NotAfter.UTC().Format(time.RFC3339), "state_dir", o.StateDir)
	return &Identity{State: st, cert: pair, anchors: anchors, roots: poolOf(anchors)}, nil
}

func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // path inside the state directory
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// Load reads an enrolment from the state directory, refusing key material
// with loose permissions.
func Load(stateDir string) (*Identity, error) {
	stRaw, err := readBounded(filepath.Join(stateDir, stateFile))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%s holds no enrolment; run `scanit-collector enroll` first", stateDir)
		}
		return nil, fmt.Errorf("state: %w", err)
	}
	var st State
	if err := json.Unmarshal(stRaw, &st); err != nil {
		return nil, fmt.Errorf("state: %s: %w", stateFile, err)
	}
	if _, err := CheckServerURL(st.Server); err != nil {
		return nil, fmt.Errorf("state: %w", err)
	}
	keyPath := filepath.Join(stateDir, keyFile)
	if runtime.GOOS != "windows" {
		for _, p := range []string{stateDir, keyPath} {
			info, err := os.Stat(p)
			if err != nil {
				return nil, fmt.Errorf("state: %w", err)
			}
			if info.Mode().Perm()&0o077 != 0 {
				return nil, fmt.Errorf("state: %s is accessible by group or others (mode %04o); expected 0700 for the directory and 0600 for the key", p, info.Mode().Perm())
			}
		}
	}
	keyPEM, err := readBounded(keyPath)
	if err != nil {
		return nil, fmt.Errorf("state: %w", err)
	}
	certPEM, err := readBounded(filepath.Join(stateDir, certFile))
	if err != nil {
		return nil, fmt.Errorf("state: %w", err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		// A renewal interrupted between its two renames leaves the new key
		// next to the old certificate; the new certificate is still there.
		nextPath := filepath.Join(stateDir, certFile+nextSuffix)
		nextPEM, nextErr := readBounded(nextPath)
		if nextErr != nil {
			return nil, fmt.Errorf("state: key and certificate: %w", err)
		}
		if pair, err = tls.X509KeyPair(nextPEM, keyPEM); err != nil {
			return nil, fmt.Errorf("state: key and certificate: %w", err)
		}
		if err := os.Rename(nextPath, filepath.Join(stateDir, certFile)); err != nil {
			return nil, fmt.Errorf("state: %w", err)
		}
	}
	id := &Identity{State: st, cert: pair}
	if caPEM, err := readBounded(filepath.Join(stateDir, caFile)); err == nil {
		id.anchors = parseCerts(caPEM)
		id.roots = poolOf(id.anchors)
	}
	if id.roots == nil && st.Pin == "" {
		return nil, fmt.Errorf("state: %s holds no CA certificate and no pin is recorded", caFile)
	}
	return id, nil
}

// CertificateExpiry returns the end of validity of the client certificate.
func (id *Identity) CertificateExpiry() (time.Time, error) {
	leaf, err := x509.ParseCertificate(id.cert.Certificate[0])
	if err != nil {
		return time.Time{}, err
	}
	return leaf.NotAfter, nil
}

// ClientOptions tune the client built from an identity.
type ClientOptions struct {
	// Server overrides the URL recorded at enrolment.
	Server string
	// InsecureSkipVerify disables server authentication; scanit_lab builds
	// only.
	InsecureSkipVerify bool
}

// Client returns a CollectorService client that authenticates with the
// collector certificate over TLS 1.3.
func (id *Identity) Client(o ClientOptions) (scanitv1connect.CollectorServiceClient, *http.Client, error) {
	server := id.State.Server
	if o.Server != "" {
		server = o.Server
	}
	u, err := CheckServerURL(server)
	if err != nil {
		return nil, nil, err
	}
	hc, err := HTTPClient(Trust{
		Roots:              id.roots,
		Pin:                id.State.Pin,
		ServerName:         id.State.ServerName,
		InsecureSkipVerify: o.InsecureSkipVerify,
	}, &id.cert)
	if err != nil {
		return nil, nil, err
	}
	return scanitv1connect.NewCollectorServiceClient(hc, u.String()), hc, nil
}

// ModeName is the short name of a collector mode ("scan", "netgear", ...).
func ModeName(m scanitv1.CollectorMode) string {
	return strings.ToLower(strings.TrimPrefix(m.String(), "COLLECTOR_MODE_"))
}

// ParseModes reads a comma-separated list of mode names.
func ParseModes(s string) ([]scanitv1.CollectorMode, error) {
	var out []scanitv1.CollectorMode
	seen := map[scanitv1.CollectorMode]bool{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		v, ok := scanitv1.CollectorMode_value["COLLECTOR_MODE_"+strings.ToUpper(part)]
		if !ok || v == 0 {
			return nil, fmt.Errorf("unknown mode %q (known: netgear, flow, scan, sensor, agent, import)", part)
		}
		m := scanitv1.CollectorMode(v)
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	return out, nil
}

// HasMode reports whether modes contains m.
func HasMode(modes []scanitv1.CollectorMode, m scanitv1.CollectorMode) bool {
	return slices.Contains(modes, m)
}

// ModeForJob is the mode a collector must be enrolled with to run a job
// kind: scan for nmap, netgear for SNMP walks, agent for a host inventory.
func ModeForJob(k scanitv1.JobKind) scanitv1.CollectorMode {
	switch k {
	case scanitv1.JobKind_JOB_KIND_NMAP_SCAN:
		return scanitv1.CollectorMode_COLLECTOR_MODE_SCAN
	case scanitv1.JobKind_JOB_KIND_SNMP_WALK:
		return scanitv1.CollectorMode_COLLECTOR_MODE_NETGEAR
	case scanitv1.JobKind_JOB_KIND_HOST_INVENTORY:
		return scanitv1.CollectorMode_COLLECTOR_MODE_AGENT
	}
	return scanitv1.CollectorMode_COLLECTOR_MODE_UNSPECIFIED
}

// RequireMode returns an error naming the missing mode when modes lacks m.
// what says what needs it ("the flow receiver").
func RequireMode(modes []scanitv1.CollectorMode, m scanitv1.CollectorMode, what string) error {
	if m == scanitv1.CollectorMode_COLLECTOR_MODE_UNSPECIFIED {
		return fmt.Errorf("%s belongs to no collector mode", what)
	}
	if HasMode(modes, m) {
		return nil
	}
	names := make([]string, 0, len(modes))
	for _, x := range modes {
		names = append(names, ModeName(x))
	}
	return fmt.Errorf("%s needs the %q mode, but this collector was enrolled with modes %q; enrol again with --modes including %s",
		what, ModeName(m), strings.Join(names, ","), ModeName(m))
}

// NarrowModes checks that an override of the enrolled modes only removes
// modes: a collector can never give itself a mode it was not enrolled with.
func NarrowModes(enrolled, override []scanitv1.CollectorMode) error {
	for _, m := range override {
		if !HasMode(enrolled, m) {
			return fmt.Errorf("mode %q was not granted at enrolment; --modes can only narrow the enrolled modes", ModeName(m))
		}
	}
	return nil
}
