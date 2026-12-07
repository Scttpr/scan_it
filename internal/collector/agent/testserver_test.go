package agent_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/gen/scanit/v1/scanitv1connect"
)

type peerKey struct{}

// fakeServer is a CollectorService over TLS 1.3 that asks for client
// certificates the way the real server does: optional for Enroll with a
// token, required for everything else.
type fakeServer struct {
	t   *testing.T
	srv *httptest.Server

	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caPEM  []byte
	leaf   *x509.Certificate

	mu             sync.Mutex
	token          string // one-time enrolment token; emptied when used
	certLife       time.Duration
	certBackdat    time.Duration // how long ago issued certificates start
	issued         []*x509.Certificate
	enrolls        []*scanitv1.EnrollRequest
	enrollAttempts int
	tokenModes     []scanitv1.CollectorMode // when set, the modes the token allows
	quarantine     uint32                   // observations of each new batch reported as quarantined
	noRenewRPC     bool                     // answer Unimplemented, like a server from before RenewCertificate
	renewCalls     int
	pollHeld       [][]string // running_job_ids of each poll

	policy       *scanitv1.Policy
	pollInterval uint32
	queue        []*scanitv1.Job // handed out once
	polls        int
	pollErr      error
	pollSerials  []string   // serial of the client certificate on each poll
	caBundle     []byte     // ca_bundle_pem of each poll response
	askRenew     bool       // renew_certificate until a renewal happened
	pollTrusted  [][]string // trusted_ca_sha256 of each poll
	clockOffset  time.Duration // server_time = now + clockOffset (nil when zero)

	pushErr      error // returned by every push while set
	pushFailures int   // number of next pushes to fail with Unavailable
	pushAttempts map[string]int
	batches      map[string]*scanitv1.PushObservationsRequest
	batchOrder   []string

	reportErr error
	reports   []*scanitv1.ReportJobRequest
}

func newFakeServer(t *testing.T, tlsVersion uint16) *fakeServer {
	t.Helper()
	f := &fakeServer{
		t: t, token: "one-time-token", certLife: 30 * 24 * time.Hour, pollInterval: 1,
		pushAttempts: map[string]int{}, batches: map[string]*scanitv1.PushObservationsRequest{},
	}
	var err error
	f.caKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "scanit test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &f.caKey.PublicKey, f.caKey)
	if err != nil {
		t.Fatal(err)
	}
	f.caCert, _ = x509.ParseCertificate(caDER)
	f.caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "scanit test server"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"scanit.test"},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, f.caCert, &srvKey.PublicKey, f.caKey)
	if err != nil {
		t.Fatal(err)
	}
	f.leaf, _ = x509.ParseCertificate(srvDER)

	clientCAs := x509.NewCertPool()
	clientCAs.AddCert(f.caCert)
	mux := http.NewServeMux()
	path, handler := scanitv1connect.NewCollectorServiceHandler(f)
	mux.Handle(path, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var peer *x509.Certificate
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			peer = r.TLS.PeerCertificates[0]
		}
		handler.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), peerKey{}, peer)))
	}))
	f.srv = httptest.NewUnstartedServer(mux)
	f.srv.EnableHTTP2 = true
	f.srv.TLS = &tls.Config{
		// The chain includes the CA so that a CA fingerprint can be pinned.
		Certificates: []tls.Certificate{{Certificate: [][]byte{srvDER, caDER}, PrivateKey: srvKey}},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    clientCAs,
		MinVersion:   tlsVersion,
		MaxVersion:   tlsVersion,
	}
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeServer) url() string { return f.srv.URL }

func (f *fakeServer) caFile() string {
	path := filepath.Join(f.t.TempDir(), "ca.crt")
	if err := os.WriteFile(path, f.caPEM, 0o600); err != nil {
		f.t.Fatal(err)
	}
	return path
}

func fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

func peer(ctx context.Context) *x509.Certificate {
	c, _ := ctx.Value(peerKey{}).(*x509.Certificate)
	return c
}

func (f *fakeServer) requirePeer(ctx context.Context) (*x509.Certificate, error) {
	p := peer(ctx)
	if p == nil {
		return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("client certificate required"))
	}
	return p, nil
}

func (f *fakeServer) Enroll(ctx context.Context, req *connect.Request[scanitv1.EnrollRequest]) (*connect.Response[scanitv1.EnrollResponse], error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	// Like the real server: renewal is RenewCertificate only; Enroll always
	// needs a token.
	f.enrollAttempts++
	if req.Msg.GetToken() == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("token required"))
	}
	if f.token == "" || req.Msg.GetToken() != f.token {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("invalid or used token"))
	}
	for _, m := range req.Msg.GetModes() {
		if len(f.tokenModes) > 0 && !slices.Contains(f.tokenModes, m) {
			return nil, connect.NewError(connect.CodePermissionDenied, errors.New("mode "+m.String()+" is not allowed by this token; the token allows: scan, import"))
		}
	}
	f.token = ""
	block, _ := pem.Decode(req.Msg.GetCsrPem())
	if block == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("no CSR"))
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("bad CSR"))
	}
	start := time.Now().Add(-time.Minute - f.certBackdat)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(int64(100 + len(f.issued))), Subject: pkix.Name{CommonName: "collector-1"},
		NotBefore: start, NotAfter: start.Add(f.certLife),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, f.caCert, csr.PublicKey, f.caKey)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	cert, _ := x509.ParseCertificate(der)
	f.issued = append(f.issued, cert)
	f.enrolls = append(f.enrolls, req.Msg)
	return connect.NewResponse(&scanitv1.EnrollResponse{
		CollectorId:    "collector-1",
		CertificatePem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		CaPem:          f.caPEM,
		Site:           "Demo Plant",
		Zone:           "office",
	}), nil
}

func (f *fakeServer) PollJobs(ctx context.Context, req *connect.Request[scanitv1.PollJobsRequest]) (*connect.Response[scanitv1.PollJobsResponse], error) {
	p, err := f.requirePeer(ctx)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.polls++
	f.pollSerials = append(f.pollSerials, p.SerialNumber.String())
	f.pollHeld = append(f.pollHeld, req.Msg.GetRunningJobIds())
	f.pollTrusted = append(f.pollTrusted, req.Msg.GetTrustedCaSha256())
	if f.pollErr != nil {
		return nil, f.pollErr
	}
	jobs := f.queue
	f.queue = nil
	var serverTime *timestamppb.Timestamp
	if f.clockOffset != 0 {
		serverTime = timestamppb.New(time.Now().Add(f.clockOffset))
	}
	return connect.NewResponse(&scanitv1.PollJobsResponse{Jobs: jobs, Policy: f.policy, PollIntervalSeconds: f.pollInterval,
		CaBundlePem: f.caBundle, RenewCertificate: f.askRenew && f.renewCalls == 0, ServerTime: serverTime}), nil
}

func (f *fakeServer) ReportJob(ctx context.Context, req *connect.Request[scanitv1.ReportJobRequest]) (*connect.Response[scanitv1.ReportJobResponse], error) {
	if _, err := f.requirePeer(ctx); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.reportErr != nil {
		return nil, f.reportErr
	}
	f.reports = append(f.reports, req.Msg)
	return connect.NewResponse(&scanitv1.ReportJobResponse{}), nil
}

func (f *fakeServer) PushObservations(ctx context.Context, req *connect.Request[scanitv1.PushObservationsRequest]) (*connect.Response[scanitv1.PushObservationsResponse], error) {
	if _, err := f.requirePeer(ctx); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	id := req.Msg.GetBatchId()
	f.pushAttempts[id]++
	if f.pushErr != nil {
		return nil, f.pushErr
	}
	if f.pushFailures > 0 {
		f.pushFailures--
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("try again"))
	}
	_, seen := f.batches[id]
	if !seen {
		f.batches[id] = req.Msg
		f.batchOrder = append(f.batchOrder, id)
	}
	// A resent batch returns the stored counts.
	n := uint32(len(f.batches[id].GetObservations()))
	return connect.NewResponse(&scanitv1.PushObservationsResponse{Accepted: n, Quarantined: min(f.quarantine, n), Duplicate: seen}), nil
}

// --- helpers used by the tests -------------------------------------------------

func (f *fakeServer) set(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

func (f *fakeServer) enqueue(jobs ...*scanitv1.Job) {
	f.set(func() { f.queue = append(f.queue, jobs...) })
}

// finalReports returns the last non-RUNNING report per job.
func (f *fakeServer) finalReports() map[string]*scanitv1.ReportJobRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]*scanitv1.ReportJobRequest{}
	for _, r := range f.reports {
		if r.GetStatus() != scanitv1.JobStatus_JOB_STATUS_RUNNING {
			out[r.GetJobId()] = r
		}
	}
	return out
}

func (f *fakeServer) observations() []*scanitv1.Observation {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*scanitv1.Observation
	for _, id := range f.batchOrder {
		out = append(out, f.batches[id].GetObservations()...)
	}
	return out
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func (f *fakeServer) RenewCertificate(ctx context.Context, req *connect.Request[scanitv1.RenewCertificateRequest]) (*connect.Response[scanitv1.RenewCertificateResponse], error) {
	if _, err := f.requirePeer(ctx); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.noRenewRPC {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("unknown method"))
	}
	f.renewCalls++
	der, err := f.signLocked(req.Msg.GetCsrPem())
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&scanitv1.RenewCertificateResponse{
		CertificatePem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), CaPem: f.caPEM,
	}), nil
}

// signLocked issues a collector certificate for the key of a CSR.
func (f *fakeServer) signLocked(csrPEM []byte) ([]byte, error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("no CSR"))
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("bad CSR"))
	}
	start := time.Now().Add(-time.Minute - f.certBackdat)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(int64(100 + len(f.issued))), Subject: pkix.Name{CommonName: "collector-1"},
		NotBefore: start, NotAfter: start.Add(f.certLife),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, f.caCert, csr.PublicKey, f.caKey)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	cert, _ := x509.ParseCertificate(der)
	f.issued = append(f.issued, cert)
	return der, nil
}
