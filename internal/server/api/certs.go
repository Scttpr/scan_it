package api

import (
	"context"
	"crypto/tls"
	"time"
)

// ExpiryWarning is how long before its end a CA or server certificate is
// reported as expiring (log and /healthz).
const ExpiryWarning = 30 * 24 * time.Hour

// CertValidity names a certificate and the end of its validity.
type CertValidity struct {
	Name     string
	NotAfter time.Time
}

// CollectorTLSConfig is the TLS configuration of the collector listener:
// TLS 1.3 only, a client certificate requested but verified by the handler
// (collectorAuth) against the CA set in force at each request. Verifying
// there rather than in the handshake lets a CA rotation take effect without
// a restart, applies to resumed sessions too, and lets the server tell a
// collector whose certificate comes from a retired CA what to do. The
// handshake still proves that the client holds the certificate's key.
func CollectorTLSConfig(getCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequestClientCert, GetCertificate: getCertificate}
}

// Certificates lists the internal CAs in force and the server certificates.
func (a *API) Certificates() []CertValidity {
	set := a.cas.Current()
	out := []CertValidity{{Name: "internal CA " + set.Active.FingerprintHex(), NotAfter: set.Active.NotAfter()}}
	if set.Previous != nil {
		out = append(out, CertValidity{
			Name:     "previous internal CA " + set.Previous.FingerprintHex() + " (rotation in progress)",
			NotAfter: set.Previous.NotAfter(),
		})
	}
	if a.cfg.ServerCertificates != nil {
		out = append(out, a.cfg.ServerCertificates()...)
	}
	return out
}

func (a *API) expiring(now time.Time) []CertValidity {
	var out []CertValidity
	for _, c := range a.Certificates() {
		if c.NotAfter.Sub(now) < ExpiryWarning {
			out = append(out, c)
		}
	}
	return out
}

// WatchCA reloads the CA set every interval, so that `admin ca rotate` and
// `admin ca finish` take effect without a restart, and logs a warning for
// every certificate near its end at start and twice a day.
func (a *API) WatchCA(ctx context.Context, reload func() (bool, error), every time.Duration) {
	warn := func() {
		for _, c := range a.expiring(time.Now()) {
			a.log.Warn("certificate expires soon", "certificate", c.Name, "not_after", c.NotAfter.UTC().Format(time.RFC3339),
				"see", "docs/operations.md#rotating-the-internal-ca")
		}
	}
	warn()
	tick := time.NewTicker(every)
	defer tick.Stop()
	lastWarn, lastErr := time.Now(), ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		changed, err := reload()
		switch {
		case err != nil:
			if err.Error() != lastErr {
				a.log.Error("cannot reload the internal CA; the CA set in force is kept", "error", err)
			}
			lastErr = err.Error()
			continue
		case changed:
			set := a.cas.Current()
			prev := ""
			if set.Previous != nil {
				prev = set.Previous.FingerprintHex()
			}
			a.log.Info("internal CA set reloaded", "active_ca_sha256", set.Active.FingerprintHex(), "previous_ca_sha256", prev,
				"server_ca_sha256", set.ServerSigner().FingerprintHex(), "retired", len(set.Retired))
		}
		lastErr = ""
		if changed || time.Since(lastWarn) > 12*time.Hour {
			lastWarn = time.Now()
			warn()
		}
	}
}
