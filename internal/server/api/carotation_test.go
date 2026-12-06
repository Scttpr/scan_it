package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/gen/scanit/v1/scanitv1connect"
	"scanit.local/scanit/internal/collector/identity"
	"scanit.local/scanit/internal/server/auth"
	"scanit.local/scanit/internal/server/pki"
)

// rotationServer is a collector listener like cmd/scanit-server's: the CA
// set of a data directory, the server certificate from its server CA.
type rotationServer struct {
	cas *pki.Authority
	api *API
	srv *http.Server
	url string
}

func startRotationServer(t *testing.T, pool *pgxpool.Pool, dir string) *rotationServer {
	t.Helper()
	cas, err := pki.OpenAuthority(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	a := New(pool, slog.New(slog.NewTextHandler(io.Discard, nil)), cas, Config{})
	a.enrolByIP = &auth.Limiter{Max: 10000, Window: time.Minute}
	src, err := pki.NewServerCert([]string{"127.0.0.1"}, func() *pki.CA { return cas.Current().ServerSigner() })
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &rotationServer{cas: cas, api: a, url: "https://" + ln.Addr().String(), srv: &http.Server{
		Handler: a.CollectorHandler(), TLSConfig: CollectorTLSConfig(src.GetCertificate),
		ReadHeaderTimeout: 10 * time.Second, ErrorLog: log.New(io.Discard, "", 0),
	}}
	go func() { _ = s.srv.ServeTLS(ln, "", "") }()
	t.Cleanup(s.stop)
	return s
}

func (s *rotationServer) stop() { _ = s.srv.Close() }

// reload is what the server's CA watcher does every few seconds.
func (s *rotationServer) reload(t *testing.T) {
	t.Helper()
	if _, err := s.cas.Reload(); err != nil {
		t.Fatal(err)
	}
}

func (s *rotationServer) poll(id *identity.Identity) (*scanitv1.PollJobsResponse, error) {
	client, hc, err := id.Client(identity.ClientOptions{Server: s.url})
	if err != nil {
		return nil, err
	}
	defer hc.CloseIdleConnections()
	resp, err := client.PollJobs(context.Background(), connect.NewRequest(&scanitv1.PollJobsRequest{
		Version: "test", TrustedCaSha256: id.TrustedCAs(),
	}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

func (s *rotationServer) enrol(t *testing.T, h *harness, admin *userClient, site testSite, name, stateDir string, force bool) *identity.Identity {
	t.Helper()
	id, err := identity.Enroll(context.Background(), identity.EnrollOptions{
		Server: s.url, Token: h.token(admin, site.id, site.office, scanitv1.CollectorMode_COLLECTOR_MODE_SCAN), Name: name,
		Modes: []scanitv1.CollectorMode{scanitv1.CollectorMode_COLLECTOR_MODE_SCAN}, StateDir: stateDir, Force: force,
		// what `admin create-token` prints
		Trust: identity.Trust{Pin: s.cas.Current().ServerSigner().FingerprintHex()},
	})
	if err != nil {
		t.Fatalf("enrol %s: %v", name, err)
	}
	return id
}

func (h *harness) collectorCA(set *pki.Set, name string) CollectorCA {
	h.t.Helper()
	list, err := CollectorsCA(context.Background(), h.pool, set)
	if err != nil {
		h.t.Fatal(err)
	}
	for _, c := range list {
		if c.Name == name {
			return c
		}
	}
	h.t.Fatalf("collector %s not listed", name)
	return CollectorCA{}
}

func TestCARotationEndToEnd(t *testing.T) {
	h := newHarness(t, Config{})
	admin := h.as("admin")
	site := h.site(admin)
	dir := t.TempDir()
	s := startRotationServer(t, h.pool, dir)
	stateA, stateB := filepath.Join(t.TempDir(), "a"), filepath.Join(t.TempDir(), "b")
	a := s.enrol(t, h, admin, site, "a", stateA, false)
	b := s.enrol(t, h, admin, site, "b", stateB, false)
	oldCA := s.cas.Current().Active.FingerprintHex()

	resp, err := s.poll(a)
	if err != nil || resp.GetRenewCertificate() || strings.Count(string(resp.GetCaBundlePem()), "BEGIN CERTIFICATE") != 1 {
		t.Fatalf("poll before the rotation: %v %v", resp, err)
	}
	if c := h.collectorCA(s.cas.Current(), "a"); !c.Moved() || !c.ReportsTrust {
		t.Fatalf("without a rotation every collector is in line: %+v", c)
	}

	// --- planned rotation: the server trusts both CAs
	if _, err := pki.Rotate(dir, pki.RotateOptions{}); err != nil {
		t.Fatal(err)
	}
	s.reload(t)
	newCA := s.cas.Current().Active.FingerprintHex()
	for name, id := range map[string]*identity.Identity{"a": a, "b": b} {
		resp, err = s.poll(id)
		if err != nil {
			t.Fatalf("%s: an old-CA certificate must be accepted during the transition: %v", name, err)
		}
		if !resp.GetRenewCertificate() || strings.Count(string(resp.GetCaBundlePem()), "BEGIN CERTIFICATE") != 2 {
			t.Fatalf("%s: the transition asks for a renewal and sends both CAs", name)
		}
	}
	if c := h.collectorCA(s.cas.Current(), "a"); c.Moved() || !c.Blocks(time.Now()) {
		t.Fatalf("a has not moved yet: %+v", c)
	}

	// --- the server restarts in the middle of the transition
	s.stop()
	s = startRotationServer(t, h.pool, dir)
	if set := s.cas.Current(); set.Previous == nil || set.Previous.FingerprintHex() != oldCA || set.Active.FingerprintHex() != newCA {
		t.Fatal("the transition does not survive the restart")
	}
	resp, err = s.poll(a)
	if err != nil {
		t.Fatal(err)
	}
	// The collector follows: it adopts the bundle and renews onto the new CA.
	a, renewed, err := a.FollowServer(context.Background(), stateA, resp, identity.ClientOptions{Server: s.url}, time.Now(), true)
	if err != nil || !renewed {
		t.Fatalf("follow the server: renewed %v, %v", renewed, err)
	}
	if !slices.Contains(a.TrustedCAs(), newCA) || !slices.Contains(a.TrustedCAs(), oldCA) {
		t.Fatalf("collector trust during the transition: %v", a.TrustedCAs())
	}
	if resp, err = s.poll(a); err != nil || resp.GetRenewCertificate() {
		t.Fatalf("poll with the renewed certificate: %v %v", resp, err)
	}
	if c := h.collectorCA(s.cas.Current(), "a"); !c.Moved() {
		t.Fatalf("a has moved: %+v", c)
	}
	if reloaded, err := identity.Load(stateA); err != nil || !slices.Equal(reloaded.TrustedCAs(), a.TrustedCAs()) {
		t.Fatalf("the trust store on disk: %v", err)
	}
	// A collector enrolled during the transition pins the server CA (the
	// previous one, printed by create-token) and gets a new-CA certificate.
	c := s.enrol(t, h, admin, site, "c", filepath.Join(t.TempDir(), "c"), false)
	if _, err := s.poll(c); err != nil {
		t.Fatal(err)
	}
	if st := h.collectorCA(s.cas.Current(), "c"); !st.Moved() {
		t.Fatalf("a collector enrolled during the transition is on the new CA: %+v", st)
	}
	if st := h.collectorCA(s.cas.Current(), "b"); st.Moved() || !st.Blocks(time.Now()) {
		t.Fatal("b still blocks the end of the rotation")
	}

	// --- finish: the old CA is retired, the server certificate moves
	if _, err := pki.Finish(dir, false); err != nil {
		t.Fatal(err)
	}
	s.reload(t)
	for name, id := range map[string]*identity.Identity{"a": a, "c": c} {
		resp, err = s.poll(id)
		if err != nil {
			t.Fatalf("%s after finish: %v", name, err)
		}
		if bundle := string(resp.GetCaBundlePem()); strings.Count(bundle, "BEGIN CERTIFICATE") != 1 {
			t.Fatal("after finish the bundle is the new CA alone")
		}
	}
	if chain := serverChain(t, s.url); identity.Fingerprint(chain[len(chain)-1]) != newCA {
		t.Fatal("after finish the server certificate is issued by the new CA")
	}
	// b never followed: it cannot even authenticate the server any more...
	if _, err := s.poll(b); err == nil {
		t.Fatal("b must fail after finish")
	}
	// ...and once it trusts the new CA, the server says what to do.
	b2, _, err := b.UpdateTrust(stateB, resp.GetCaBundlePem(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.poll(b2); code(err) != connect.CodeUnauthenticated || !strings.Contains(err.Error(), "enrol the collector again") {
		t.Fatalf("an old-CA certificate after finish: %v", err)
	}
	// a adopts the final bundle: the old CA leaves its trust store.
	a, _, err = a.UpdateTrust(stateA, resp.GetCaBundlePem(), time.Now())
	if err != nil || slices.Contains(a.TrustedCAs(), oldCA) {
		t.Fatalf("after finish the collector drops the old CA: %v %v", a.TrustedCAs(), err)
	}

	// --- emergency rotation: the current CA stops being trusted at once
	if _, err := pki.Rotate(dir, pki.RotateOptions{Emergency: true}); err != nil {
		t.Fatal(err)
	}
	s.reload(t)
	emergencyCA := s.cas.Current().ServerSigner()
	// A client that trusts the emergency CA reaches the handler: a's
	// certificate of the retired CA is refused with the instruction.
	aCert := clientCertOf(t, stateA)
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: emergencyCA.Pool(), Certificates: []tls.Certificate{aCert}, MinVersion: tls.VersionTLS13,
	}}}
	defer hc.CloseIdleConnections()
	_, err = scanitv1connect.NewCollectorServiceClient(hc, s.url).PollJobs(context.Background(), connect.NewRequest(&scanitv1.PollJobsRequest{}))
	if code(err) != connect.CodeUnauthenticated || !strings.Contains(err.Error(), "retired") {
		t.Fatalf("emergency: an old certificate must be refused at once: %v", err)
	}
	// The collector itself no longer authenticates the server (new CA).
	if _, err := s.poll(a); err == nil {
		t.Fatal("emergency: the collector cannot reach the server with its old trust")
	}
	// Re-enrolment with a new token and the new fingerprint.
	a = s.enrol(t, h, admin, site, "a", stateA, true)
	if _, err := s.poll(a); err != nil {
		t.Fatalf("after re-enrolment: %v", err)
	}
	if slices.Contains(a.TrustedCAs(), newCA) || !slices.Contains(a.TrustedCAs(), emergencyCA.FingerprintHex()) {
		t.Fatalf("re-enrolment starts the trust store afresh: %v", a.TrustedCAs())
	}
}

func serverChain(t *testing.T, url string) []*x509.Certificate {
	t.Helper()
	conn, err := tls.Dial("tcp", strings.TrimPrefix(url, "https://"), &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}) //nolint:gosec // only reads the chain
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	return conn.ConnectionState().PeerCertificates
}

func clientCertOf(t *testing.T, stateDir string) tls.Certificate {
	t.Helper()
	pair, err := tls.LoadX509KeyPair(filepath.Join(stateDir, "collector-cert.pem"), filepath.Join(stateDir, "collector-key.pem"))
	if err != nil {
		t.Fatal(errors.Join(errors.New("load collector certificate"), err))
	}
	return pair
}

func TestHealthReportsExpiringCertificates(t *testing.T) {
	notAfter := time.Now().Add(365 * 24 * time.Hour)
	h := newHarness(t, Config{ServerCertificates: func() []CertValidity {
		return []CertValidity{{Name: "collector listener certificate", NotAfter: notAfter}}
	}})
	health := func() string {
		resp, err := h.user.Client().Get(h.user.URL + "/healthz")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return string(body)
	}
	if !strings.Contains(health(), `"certificates":"ok"`) {
		t.Fatal("a fresh CA and a certificate valid for a year are ok")
	}
	notAfter = time.Now().Add(10 * 24 * time.Hour)
	if got := h.api.expiring(time.Now()); len(got) != 1 || got[0].Name != "collector listener certificate" {
		t.Fatalf("expiring: %v", got)
	}
	if !strings.Contains(health(), `"certificates":"expiring"`) {
		t.Fatal("a certificate ending within 30 days is reported")
	}
}
