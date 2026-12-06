package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"connectrpc.com/connect"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

// RenewDue reports whether the certificate has used up two thirds of its
// lifetime.
func (id *Identity) RenewDue(now time.Time) bool {
	leaf, err := x509.ParseCertificate(id.cert.Certificate[0])
	if err != nil {
		return false
	}
	life := leaf.NotAfter.Sub(leaf.NotBefore)
	return now.After(leaf.NotBefore.Add(life * 2 / 3))
}

// Renew obtains a new certificate for a freshly generated key by calling
// RenewCertificate over mTLS, stores both and returns the new identity. The
// old key and certificate stay in place until the server has answered with a
// certificate matching the new key. There is no fallback: a server without
// RenewCertificate cannot renew, and the collector must be enrolled again.
func (id *Identity) Renew(ctx context.Context, stateDir, _ string, o ClientOptions) (*Identity, error) {
	client, hc, err := id.Client(o)
	if err != nil {
		return nil, err
	}
	defer hc.CloseIdleConnections()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("renew: generate key: %w", err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: id.State.Name},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}, key)
	if err != nil {
		return nil, fmt.Errorf("renew: create CSR: %w", err)
	}
	callCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	renewed, err := client.RenewCertificate(callCtx, connect.NewRequest(&scanitv1.RenewCertificateRequest{CsrPem: csrPEM}))
	if err != nil {
		if connect.CodeOf(err) == connect.CodeUnimplemented {
			return nil, fmt.Errorf("renew: the server does not offer RenewCertificate; enrol this collector again before its certificate expires: %w", err)
		}
		return nil, fmt.Errorf("renew: %w", err)
	}
	certPEM := renewed.Msg.GetCertificatePem()
	if len(certPEM) > maxPEMBytes {
		return nil, errors.New("renew: server response is too large")
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("renew: encode key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("renew: the server returned a certificate that does not match our key: %w", err)
	}

	// Stage both files, then swap: key first, certificate second. Load
	// completes the swap if the process dies in between. The CA returned
	// with a renewal is not adopted here: anchors change through the CA
	// bundle of PollJobs (UpdateTrust) or at enrolment.
	keyPath, certPath := filepath.Join(stateDir, keyFile), filepath.Join(stateDir, certFile)
	if err := writeAtomic(keyPath+nextSuffix, keyPEM); err != nil {
		return nil, fmt.Errorf("renew: %w", err)
	}
	if err := writeAtomic(certPath+nextSuffix, certPEM); err != nil {
		_ = os.Remove(keyPath + nextSuffix)
		return nil, fmt.Errorf("renew: %w", err)
	}
	if err := os.Rename(keyPath+nextSuffix, keyPath); err != nil {
		return nil, fmt.Errorf("renew: %w", err)
	}
	if err := os.Rename(certPath+nextSuffix, certPath); err != nil {
		return nil, fmt.Errorf("renew: %w", err)
	}
	return &Identity{State: id.State, cert: pair, anchors: id.anchors, roots: id.roots}, nil
}
