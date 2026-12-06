package identity

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

// maxBundleCAs bounds the CA bundle a server may send.
const maxBundleCAs = 8

// parseCerts returns the certificates of a PEM file, skipping anything else.
func parseCerts(raw []byte) []*x509.Certificate {
	var out []*x509.Certificate
	for {
		var b *pem.Block
		b, raw = pem.Decode(raw)
		if b == nil {
			return out
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(b.Bytes); err == nil {
			out = append(out, c)
		}
	}
}

func pemOf(certs []*x509.Certificate) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}

// serverManaged reports which anchors the server gave: those recorded in
// State.ServerCAs, or, for an enrolment from before CA rotation, the last
// certificate of server-ca.pem (Enroll writes the --ca file first and the
// server's CA after it).
func (id *Identity) serverManaged() []string {
	if id.State.ServerCAs != nil {
		return id.State.ServerCAs
	}
	if n := len(id.anchors); n > 0 {
		return []string{Fingerprint(id.anchors[n-1])}
	}
	return nil
}

// TrustedCAs lists the SHA-256 fingerprints (hex) of every certificate this
// collector trusts for the server: its anchors and the pin. The server uses
// them to tell whether the collector has the new CA of a rotation.
func (id *Identity) TrustedCAs() []string {
	out := make([]string, 0, len(id.anchors)+1)
	for _, c := range id.anchors {
		if fp := Fingerprint(c); !slices.Contains(out, fp) {
			out = append(out, fp)
		}
	}
	if id.State.Pin != "" && !slices.Contains(out, id.State.Pin) {
		out = append(out, id.State.Pin)
	}
	return out
}

// checkBundle parses a CA bundle from the server: one to eight
// self-signed CA certificates, all within their validity. Anything else
// refuses the whole bundle.
func checkBundle(raw []byte, now time.Time) ([]*x509.Certificate, error) {
	if len(raw) == 0 || len(raw) > maxPEMBytes {
		return nil, errors.New("CA bundle is empty or too large")
	}
	var out []*x509.Certificate
	for rest := bytes.TrimSpace(raw); len(rest) > 0; rest = bytes.TrimSpace(rest) {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil || b.Type != "CERTIFICATE" {
			return nil, errors.New("CA bundle holds something other than PEM certificates")
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("CA bundle: %w", err)
		}
		switch {
		case !c.BasicConstraintsValid || !c.IsCA:
			return nil, fmt.Errorf("CA bundle: %q is not a CA certificate", c.Subject.CommonName)
		case !bytes.Equal(c.RawIssuer, c.RawSubject) || c.CheckSignatureFrom(c) != nil:
			return nil, fmt.Errorf("CA bundle: %q is not self-signed", c.Subject.CommonName)
		case now.Before(c.NotBefore) || now.After(c.NotAfter):
			return nil, fmt.Errorf("CA bundle: %q is outside its validity period", c.Subject.CommonName)
		}
		if !slices.ContainsFunc(out, c.Equal) {
			out = append(out, c)
		}
	}
	if len(out) == 0 || len(out) > maxBundleCAs {
		return nil, fmt.Errorf("CA bundle holds %d certificates; expected 1 to %d", len(out), maxBundleCAs)
	}
	return out, nil
}

// UpdateTrust replaces the trust anchors the server gave before with the
// CA bundle it sends now (PollJobsResponse.ca_bundle_pem); anchors given
// with --ca at enrolment stay. A pin on a CA that leaves the bundle is
// dropped. This is how a collector follows a planned CA rotation: the bundle
// comes over a connection authenticated with the current anchors, so it
// gives the server nothing it could not already do; an emergency rotation
// re-enrols instead (docs/threat-model.md, A7). It returns the identity to
// use from now on and whether anything changed. A bundle that is not one to
// eight valid self-signed CA certificates is refused and nothing changes.
func (id *Identity) UpdateTrust(stateDir string, bundlePEM []byte, now time.Time) (*Identity, bool, error) {
	bundle, err := checkBundle(bundlePEM, now)
	if err != nil {
		return id, false, err
	}
	managed := id.serverManaged()
	fps := make([]string, len(bundle))
	for i, c := range bundle {
		fps[i] = Fingerprint(c)
	}
	// Operator anchors: neither given by the server before nor in the bundle
	// (the latter also repairs a write interrupted between the two files).
	var extras []*x509.Certificate
	for _, c := range id.anchors {
		if fp := Fingerprint(c); !slices.Contains(managed, fp) && !slices.Contains(fps, fp) {
			extras = append(extras, c)
		}
	}
	anchors := append(slices.Clone(extras), bundle...)
	st := id.State
	st.ServerCAs = fps
	if st.Pin != "" && slices.Contains(managed, st.Pin) && !slices.Contains(fps, st.Pin) {
		st.Pin = ""
	}
	if bytes.Equal(pemOf(anchors), pemOf(id.anchors)) && slices.Equal(st.ServerCAs, id.State.ServerCAs) && st.Pin == id.State.Pin {
		return id, false, nil
	}
	if id.State.ServerCAs == nil && st.Pin == id.State.Pin && slices.EqualFunc(anchors, id.anchors, (*x509.Certificate).Equal) {
		return id, false, nil // an enrolment from before CA rotation, already in line
	}
	stJSON, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return id, false, fmt.Errorf("encode state: %w", err)
	}
	// Anchors first: interrupted before the state, the next bundle finds
	// its CAs and repairs the record.
	if err := writeAtomic(filepath.Join(stateDir, caFile), pemOf(anchors)); err != nil {
		return id, false, fmt.Errorf("write %s: %w", caFile, err)
	}
	if err := writeAtomic(filepath.Join(stateDir, stateFile), append(stJSON, '\n')); err != nil {
		return id, false, fmt.Errorf("write %s: %w", stateFile, err)
	}
	return &Identity{State: st, cert: id.cert, anchors: anchors, roots: poolOf(anchors)}, true, nil
}

func poolOf(certs []*x509.Certificate) *x509.CertPool {
	if len(certs) == 0 {
		return nil
	}
	p := x509.NewCertPool()
	for _, c := range certs {
		p.AddCert(c)
	}
	return p
}

// RenewWanted reports whether the certificate should be renewed now: two
// thirds of its life are over, or the server asks (CA rotation).
func (id *Identity) RenewWanted(now time.Time, poll *scanitv1.PollJobsResponse) bool {
	return id.RenewDue(now) || poll.GetRenewCertificate()
}

// FollowServer applies what a poll response asks of the collector: first
// the CA bundle (UpdateTrust), then a renewal when RenewWanted and the
// caller's back-off allows it (mayRenew). It returns the identity to use
// from then on (id itself when nothing changed), whether the certificate was
// renewed, and what failed; a failure leaves the rest applied.
func (id *Identity) FollowServer(ctx context.Context, stateDir string, poll *scanitv1.PollJobsResponse, o ClientOptions,
	now time.Time, mayRenew bool,
) (*Identity, bool, error) {
	next, wanted := id, id.RenewWanted(now, poll)
	var errs []error
	if bundle := poll.GetCaBundlePem(); len(bundle) > 0 {
		updated, _, err := id.UpdateTrust(stateDir, bundle, now)
		if err != nil {
			errs = append(errs, fmt.Errorf("CA bundle from the server refused, trust store unchanged: %w", err))
		}
		next = updated
	}
	if !wanted || !mayRenew {
		return next, false, errors.Join(errs...)
	}
	renewed, err := next.Renew(ctx, stateDir, "", o)
	if err != nil {
		return next, false, errors.Join(append(errs, err)...)
	}
	return renewed, true, errors.Join(errs...)
}
