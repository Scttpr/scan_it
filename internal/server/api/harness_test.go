package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/gen/scanit/v1/scanitv1connect"
	"scanit.local/scanit/internal/server/auth"
	"scanit.local/scanit/internal/server/pki"
	"scanit.local/scanit/internal/server/testdb"
)

const testPassword = "correct horse battery staple"

type harness struct {
	t         *testing.T
	pool      *pgxpool.Pool
	api       *API
	ca        *pki.CA
	user      *httptest.Server
	collector *httptest.Server
}

func newHarness(t *testing.T, cfg Config) *harness {
	t.Helper()
	pool := testdb.New(t)
	ca, err := pki.LoadOrCreateCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, pool: pool, ca: ca}
	h.api = New(pool, slog.New(slog.NewTextHandler(io.Discard, nil)), ca, cfg)
	h.api.enrolByIP = &auth.Limiter{Max: 10000, Window: time.Minute} // TestEnrolmentIsRateLimited restores the real one
	h.user = httptest.NewTLSServer(h.api.UserHandler())
	t.Cleanup(h.user.Close)

	serverCert, err := ca.NewServerCert([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	h.collector = httptest.NewUnstartedServer(h.api.CollectorHandler())
	// the same TLS settings as cmd/scanit-server
	leaf, err := serverCert.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	h.collector.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: ca.Pool(),
		Certificates: []tls.Certificate{*leaf}, // httptest would otherwise add its own
	}
	h.collector.Config.ErrorLog = log.New(io.Discard, "", 0)
	h.collector.StartTLS()
	t.Cleanup(h.collector.Close)
	return h
}

func (h *harness) exec(query string, args ...any) {
	h.t.Helper()
	if _, err := h.pool.Exec(context.Background(), query, args...); err != nil {
		h.t.Fatalf("%s: %v", query, err)
	}
}

func (h *harness) count(query string, args ...any) int {
	h.t.Helper()
	var n int
	if err := h.pool.QueryRow(context.Background(), "select count(*) from "+query, args...).Scan(&n); err != nil {
		h.t.Fatalf("count %s: %v", query, err)
	}
	return n
}

// userClient is a browser-like client: cookie jar, CSRF header.
type userClient struct {
	h       *harness
	http    *http.Client
	Query   scanitv1connect.QueryServiceClient
	Admin   scanitv1connect.AdminServiceClient
	Changes scanitv1connect.ChangeServiceClient
	Users   scanitv1connect.UserServiceClient
	Maint   scanitv1connect.MaintenanceServiceClient
	Retain  scanitv1connect.RetentionServiceClient
}

func csrfInterceptor() connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			req.Header().Set(CSRFHeader, "1")
			return next(ctx, req)
		}
	}
}

func (h *harness) anonymous() *userClient {
	h.t.Helper()
	jar, _ := cookiejar.New(nil)
	c := h.user.Client()
	hc := &http.Client{Transport: c.Transport, Jar: jar, Timeout: 30 * time.Second}
	opt := connect.WithInterceptors(csrfInterceptor())
	return &userClient{
		h: h, http: hc,
		Query:   scanitv1connect.NewQueryServiceClient(hc, h.user.URL, opt),
		Admin:   scanitv1connect.NewAdminServiceClient(hc, h.user.URL, opt),
		Changes: scanitv1connect.NewChangeServiceClient(hc, h.user.URL, opt),
		Users:   scanitv1connect.NewUserServiceClient(hc, h.user.URL, opt),
		Maint:   scanitv1connect.NewMaintenanceServiceClient(hc, h.user.URL, opt),
		Retain:  scanitv1connect.NewRetentionServiceClient(hc, h.user.URL, opt),
	}
}

func (c *userClient) post(path string, body any, headers map[string]string) *http.Response {
	c.h.t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req, _ := http.NewRequest(http.MethodPost, c.h.user.URL+path, &buf)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.h.t.Fatalf("POST %s: %v", path, err)
	}
	c.h.t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func (c *userClient) login(username, password string) *http.Response {
	return c.post("/auth/login", map[string]string{"username": username, "password": password}, map[string]string{CSRFHeader: "1"})
}

// as creates the account if needed and returns a signed-in client.
func (h *harness) as(role string) *userClient {
	h.t.Helper()
	name := "test-" + role
	if h.count("users where subject = $1", auth.Subject(name)) == 0 {
		if err := auth.CreateUser(context.Background(), h.pool, name, name+"@example.org", role, testPassword); err != nil {
			h.t.Fatal(err)
		}
	}
	c := h.anonymous()
	if resp := c.login(name, testPassword); resp.StatusCode != http.StatusNoContent {
		h.t.Fatalf("login as %s: %s", role, resp.Status)
	}
	return c
}

// site creates a site with an office zone (scanning opted in), a passive OT
// cell and a server zone, through the admin API.
type testSite struct {
	id                    string
	office, cell, servers string
}

func (h *harness) site(admin *userClient) testSite {
	h.t.Helper()
	ctx := context.Background()
	s, err := admin.Admin.CreateSite(ctx, connect.NewRequest(&scanitv1.CreateSiteRequest{Name: "plant"}))
	if err != nil {
		h.t.Fatal(err)
	}
	out := testSite{id: s.Msg.GetSite().GetId()}
	zone := func(name string, kind scanitv1.ZoneKind, cidr string, passive bool) string {
		z, err := admin.Admin.UpsertZone(ctx, connect.NewRequest(&scanitv1.UpsertZoneRequest{Zone: &scanitv1.Zone{
			SiteId: out.id, Name: name, Kind: kind, PurdueLevel: -1, Cidrs: []string{cidr}, PassiveOnly: passive,
		}}))
		if err != nil {
			h.t.Fatal(err)
		}
		return z.Msg.GetZone().GetId()
	}
	out.office = zone("office", scanitv1.ZoneKind_ZONE_KIND_IT, "10.10.0.0/16", false)
	out.servers = zone("servers", scanitv1.ZoneKind_ZONE_KIND_IT, "10.20.0.0/24", false)
	out.cell = zone("cell-a", scanitv1.ZoneKind_ZONE_KIND_OT, "192.168.10.0/24", true)
	// active scanning is opt-in per subnet (set with `admin zone-policy`)
	h.exec("update zones set allowed_cidrs = '{10.10.0.0/20}' where id = $1", out.office)
	h.exec("update zones set allowed_cidrs = cidrs where id = $1", out.servers)
	h.exec("update zones set collect_domains = true, collect_access_accounts = true where site_id = $1", out.id) // privacy switches, tested on their own
	return out
}

// ---- collector side

type collectorClient struct {
	id   string
	key  *ecdsa.PrivateKey
	cert tls.Certificate
	rpc  scanitv1connect.CollectorServiceClient
}

func newCSR(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "whatever"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

// rpcClient returns a CollectorService client presenting cert (or none).
func (h *harness) rpcClient(cert *tls.Certificate) scanitv1connect.CollectorServiceClient {
	cfg := &tls.Config{RootCAs: h.ca.Pool(), MinVersion: tls.VersionTLS13}
	if cert != nil {
		cfg.Certificates = []tls.Certificate{*cert}
	}
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 30 * time.Second}
	h.t.Cleanup(hc.CloseIdleConnections)
	return scanitv1connect.NewCollectorServiceClient(hc, h.collector.URL)
}

func (h *harness) token(admin *userClient, site, zone string, modes ...scanitv1.CollectorMode) string {
	h.t.Helper()
	if len(modes) == 0 { // F-44: a token states its modes
		modes = []scanitv1.CollectorMode{scanitv1.CollectorMode_COLLECTOR_MODE_NETGEAR, scanitv1.CollectorMode_COLLECTOR_MODE_SCAN}
	}
	resp, err := admin.Admin.CreateEnrolmentToken(context.Background(), connect.NewRequest(&scanitv1.CreateEnrolmentTokenRequest{
		SiteId: site, ZoneId: zone, Modes: modes,
	}))
	if err != nil {
		h.t.Fatal(err)
	}
	return resp.Msg.GetToken()
}

func keyPair(t *testing.T, certPEM []byte, key *ecdsa.PrivateKey) tls.Certificate {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(certPEM, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	if err != nil {
		t.Fatal(err)
	}
	return pair
}

func (h *harness) enrol(admin *userClient, site, zone, name string, modes ...scanitv1.CollectorMode) *collectorClient {
	h.t.Helper()
	if len(modes) == 0 { // F-44: the collector states its modes too
		modes = []scanitv1.CollectorMode{scanitv1.CollectorMode_COLLECTOR_MODE_NETGEAR, scanitv1.CollectorMode_COLLECTOR_MODE_SCAN}
	}
	key, csr := newCSR(h.t)
	resp, err := h.rpcClient(nil).Enroll(context.Background(), connect.NewRequest(&scanitv1.EnrollRequest{
		Token: h.token(admin, site, zone, modes...), Name: name, CsrPem: csr, Modes: modes, Version: "test",
	}))
	if err != nil {
		h.t.Fatalf("enrol %s: %v", name, err)
	}
	c := &collectorClient{id: resp.Msg.GetCollectorId(), key: key, cert: keyPair(h.t, resp.Msg.GetCertificatePem(), key)}
	c.rpc = h.rpcClient(&c.cert)
	return c
}

func (h *harness) str(query string, args ...any) string {
	h.t.Helper()
	var s *string
	if err := h.pool.QueryRow(context.Background(), query, args...).Scan(&s); err != nil {
		h.t.Fatalf("%s: %v", query, err)
	}
	if s == nil {
		return ""
	}
	return *s
}
