package api

import (
	"bytes"
	"context"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"scanit.local/scanit/internal/server/pki"
)

// CollectorCA is where a collector stands in a CA rotation, as of its last
// poll (collectors.cert_ca_sha256 and trusted_ca_sha256).
type CollectorCA struct {
	ID, Name, Version string
	Site              string // site name
	LastSeen          *time.Time
	// CertNotAfter is nil when the expiry is unknown (enrolled before it
	// was recorded and not renewed since).
	CertNotAfter *time.Time
	// CertCA is the fingerprint of the CA that issued the certificate of the
	// last call; empty when the collector has not polled since 0014.
	CertCA []byte
	// OnActive: that certificate comes from the active CA.
	OnActive bool
	// TrustsActive: the collector reported trusting the active CA for the
	// server, or the active CA is also the server CA (no rotation).
	TrustsActive bool
	// ReportsTrust: the collector reports its trust (a version with CA
	// rotation); otherwise TrustsActive is unknown.
	ReportsTrust bool
}

// Moved reports whether the collector no longer depends on the previous CA:
// it uses a certificate of the active CA and trusts the active CA.
func (c CollectorCA) Moved() bool { return c.OnActive && c.TrustsActive }

// Blocks reports whether finishing the rotation now would cut the collector
// off: it has not moved and still holds a certificate that has not expired,
// or whose expiry is unknown (it may still be valid).
func (c CollectorCA) Blocks(now time.Time) bool {
	return !c.Moved() && (c.CertNotAfter == nil || c.CertNotAfter.After(now))
}

// CollectorsCA lists the collectors that are not revoked with their
// standing against the CA set.
func CollectorsCA(ctx context.Context, pool *pgxpool.Pool, set *pki.Set) ([]CollectorCA, error) {
	active := pki.Fingerprint(set.Active.Certificate())
	rows, err := pool.Query(ctx, `select c.id, c.name, s.name, coalesce(c.version, ''), c.last_seen, c.cert_not_after,
			c.cert_ca_sha256, coalesce(c.trusted_ca_sha256, '{}')
		from collectors c join sites s on s.id = c.site_id
		where c.revoked_at is null order by s.name, c.name, c.id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (CollectorCA, error) {
		var c CollectorCA
		var trusted [][]byte
		if err := r.Scan(&c.ID, &c.Name, &c.Site, &c.Version, &c.LastSeen, &c.CertNotAfter, &c.CertCA, &trusted); err != nil {
			return c, err
		}
		c.OnActive = bytes.Equal(c.CertCA, active)
		c.ReportsTrust = len(trusted) > 0
		c.TrustsActive = slices.ContainsFunc(trusted, func(fp []byte) bool { return bytes.Equal(fp, active) }) ||
			(set.Previous == nil && c.OnActive)
		return c, nil
	})
}
