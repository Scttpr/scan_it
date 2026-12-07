package pki

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// Files of a CA rotation in the data directory. ca.key and ca.crt are always
// the active CA: the one that issues certificates.
const (
	prevKeyFile  = "ca-previous.key" // during a planned rotation: the CA being replaced
	prevCertFile = "ca-previous.crt"
	nextKeyFile  = "ca-next.key" // staging of a rotation; its presence commits it
	nextCertFile = "ca-next.crt"
	retiredDir   = "ca-retired" // <sha256>.crt of each retired CA (and .key with --archive)
	// emergencyFile is written before an emergency rotation is staged: the
	// recovery of an interrupted one then retires the old CA too, instead
	// of leaving a planned rotation. Its content is "archive" or "delete".
	emergencyFile = "ca-emergency"
	maxRetired    = 64
)

// ErrRetiredCA is returned by VerifyClient for a certificate issued by a CA
// that has been retired by a CA rotation.
var ErrRetiredCA = errors.New("certificate issued by a retired internal CA")

// Source gives the CA set in force; *Authority reloads it from the data
// directory, a single *CA is a set without rotation.
type Source interface {
	Current() *Set
}

// Set is the internal CA as loaded from the data directory.
type Set struct {
	// Active issues every collector certificate (enrolment and renewal).
	Active *CA
	// Previous is the CA being replaced during a planned rotation: still
	// trusted for client certificates, and it keeps signing the server
	// certificate so that collectors which do not trust Active yet can still
	// authenticate the server and fetch the new bundle.
	Previous *CA
	// Retired holds the certificates of retired CAs. They are never trusted;
	// a certificate they issued is refused with ErrRetiredCA.
	Retired []*x509.Certificate

	pool *x509.CertPool
}

func newSet(active, previous *CA, retired []*x509.Certificate) *Set {
	s := &Set{Active: active, Previous: previous, Retired: retired, pool: x509.NewCertPool()}
	for _, ca := range s.Trusted() {
		s.pool.AddCert(ca.cert)
	}
	return s
}

// Trusted lists the CAs whose client certificates are accepted, active first.
func (s *Set) Trusted() []*CA {
	if s.Previous != nil {
		return []*CA{s.Active, s.Previous}
	}
	return []*CA{s.Active}
}

// ServerSigner is the CA that signs the server's own certificate: the
// previous CA while a rotation is in progress, the active one otherwise.
// Its fingerprint is the one collectors pin at enrolment.
func (s *Set) ServerSigner() *CA {
	if s.Previous != nil {
		return s.Previous
	}
	return s.Active
}

// Bundle is the trust bundle sent to collectors: the trusted CAs.
func (s *Set) Bundle() []*CA { return s.Trusted() }

// BundlePEM is Bundle in PEM form.
func (s *Set) BundlePEM() []byte {
	var out []byte
	for _, ca := range s.Bundle() {
		out = append(out, ca.certPEM...)
	}
	return out
}

// VerifyClient verifies a collector certificate against the trusted CAs and
// returns the CA that issued it. Intermediates are never accepted: the
// internal CA issues leaf certificates directly. A certificate of a retired
// CA yields ErrRetiredCA so that the caller can say what to do.
func (s *Set) VerifyClient(cert *x509.Certificate, now time.Time) (*CA, error) {
	chains, err := cert.Verify(x509.VerifyOptions{
		Roots: s.pool, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err == nil {
		chain := chains[0]
		root := chain[len(chain)-1]
		for _, ca := range s.Trusted() {
			if root.Equal(ca.cert) {
				return ca, nil
			}
		}
		return nil, errors.New("certificate verified against an unknown root") // cannot happen: the pool is Trusted
	}
	for _, r := range s.Retired {
		if bytes.Equal(cert.RawIssuer, r.RawSubject) && cert.CheckSignatureFrom(r) == nil {
			return nil, ErrRetiredCA
		}
	}
	return nil, err
}

func (s *Set) same(o *Set) bool {
	fps := func(x *Set) string {
		var b strings.Builder
		for _, ca := range x.Trusted() {
			b.WriteString(ca.fp + ",")
		}
		fmt.Fprint(&b, len(x.Retired))
		return b.String()
	}
	return fps(s) == fps(o)
}

// Authority is the CA set of a data directory, reloaded by a running server
// when an admin command rotates or finishes a rotation.
type Authority struct {
	dir string
	cur atomic.Pointer[Set]
}

// OpenAuthority loads the CA set from dir. With create, the directory and a
// first CA are created when missing. An admin command that died half-way
// through a rotation is completed first.
func OpenAuthority(dir string, create bool) (*Authority, error) {
	if !create {
		if _, err := os.Stat(filepath.Join(dir, caKeyFile)); errors.Is(err, os.ErrNotExist) {
			if _, err := os.Stat(filepath.Join(dir, nextKeyFile)); err != nil {
				return nil, fmt.Errorf("%w %s (give the server's --data-dir)", ErrNoCA, dir)
			}
		}
	} else if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	unlock, err := lockDir(dir, true)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := recoverDir(dir); err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(dir, caKeyFile)); errors.Is(err, os.ErrNotExist) && create {
		keyPEM, certPEM, err := generateCA("scanit internal CA")
		if err != nil {
			return nil, err
		}
		if err := writeExclusive(filepath.Join(dir, caKeyFile), keyPEM, 0o600); err != nil {
			return nil, err
		}
		if err := writeAtomic(filepath.Join(dir, caCertFile), certPEM, 0o600); err != nil {
			return nil, err
		}
	}
	set, err := loadSet(dir)
	if err != nil {
		return nil, err
	}
	a := &Authority{dir: dir}
	a.cur.Store(set)
	return a, nil
}

// Current returns the CA set in force.
func (a *Authority) Current() *Set { return a.cur.Load() }

// Reload reads the data directory again and reports whether the CA set
// changed. On an error the current set stays in force.
func (a *Authority) Reload() (bool, error) {
	unlock, err := lockDir(a.dir, false)
	if err != nil {
		return false, err
	}
	defer unlock()
	set, err := loadSet(a.dir)
	if err != nil {
		return false, err
	}
	if set.same(a.Current()) {
		return false, nil
	}
	a.cur.Store(set)
	return true, nil
}

func loadSet(dir string) (*Set, error) {
	active, err := readCA(filepath.Join(dir, caKeyFile), filepath.Join(dir, caCertFile))
	if err != nil {
		return nil, err
	}
	var previous *CA
	if _, err := os.Stat(filepath.Join(dir, prevKeyFile)); err == nil {
		if previous, err = readCA(filepath.Join(dir, prevKeyFile), filepath.Join(dir, prevCertFile)); err != nil {
			return nil, fmt.Errorf("previous CA: %w", err)
		}
		if previous.fp == active.fp {
			return nil, errors.New("the previous CA is the active CA")
		}
	}
	entries, err := os.ReadDir(filepath.Join(dir, retiredDir))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("retired CAs: %w", err)
	}
	var retired []*x509.Certificate
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".crt") || len(retired) == maxRetired {
			continue
		}
		cert, err := readCert(filepath.Join(dir, retiredDir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("retired CA: %w", err)
		}
		retired = append(retired, cert)
	}
	return newSet(active, previous, retired), nil
}

// RotateOptions choose the kind of rotation.
type RotateOptions struct {
	// Emergency retires every existing CA at once (suspected key
	// compromise): their certificates stop working immediately and every
	// collector must enrol again. Otherwise the current CA becomes the
	// previous one and stays trusted until Finish.
	Emergency bool
	// Archive keeps the private keys of retired CAs in ca-retired/ (0600)
	// instead of deleting them.
	Archive bool
}

// Rotate creates a new active CA. A planned rotation is refused while
// another one is in progress.
func Rotate(dir string, o RotateOptions) (*Set, error) {
	unlock, err := lockDir(dir, true)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := recoverDir(dir); err != nil {
		return nil, err
	}
	set, err := loadSet(dir)
	if err != nil {
		return nil, err
	}
	if set.Previous != nil {
		if !o.Emergency {
			return nil, fmt.Errorf("a rotation is already in progress (previous CA %s); finish it first with `admin ca finish`", set.Previous.fp)
		}
		if err := retirePrevious(dir, o.Archive); err != nil {
			return nil, err
		}
	}
	if o.Emergency {
		if err := markEmergency(dir, o.Archive); err != nil {
			return nil, err
		}
	}
	name := "scanit internal CA " + time.Now().UTC().Format("2006-01-02")
	if err := stageNext(dir, name); err != nil {
		return nil, err
	}
	if err := completeRotation(dir); err != nil {
		return nil, err
	}
	if o.Emergency {
		if err := finishEmergency(dir); err != nil {
			return nil, err
		}
	}
	return loadSet(dir)
}

// markEmergency records, before the staging, that the rotation retires the
// old CA at once (F-57).
func markEmergency(dir string, archive bool) error {
	mode := "delete"
	if archive {
		mode = "archive"
	}
	if err := writeAtomic(filepath.Join(dir, emergencyFile), []byte(mode+"\n"), 0o600); err != nil {
		return err
	}
	return syncDir(dir)
}

// finishEmergency retires the previous CA left by a committed emergency
// rotation, then removes the marker. Without a previous CA (the rotation
// was not committed, or the retirement is done) only the marker goes.
func finishEmergency(dir string) error {
	p := filepath.Join(dir, emergencyFile)
	raw, err := os.ReadFile(p) //nolint:gosec // the operator's data directory
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read emergency marker: %w", err)
	}
	if fileExists(filepath.Join(dir, prevCertFile)) {
		if err := retirePrevious(dir, strings.TrimSpace(string(raw)) == "archive"); err != nil {
			return err
		}
	}
	if err := os.Remove(p); err != nil {
		return fmt.Errorf("remove emergency marker: %w", err)
	}
	return syncDir(dir)
}

// Finish ends a planned rotation: the previous CA is retired and its key
// deleted (or archived).
func Finish(dir string, archive bool) (*Set, error) {
	unlock, err := lockDir(dir, true)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if err := recoverDir(dir); err != nil {
		return nil, err
	}
	set, err := loadSet(dir)
	if err != nil {
		return nil, err
	}
	if set.Previous == nil {
		return nil, errors.New("no CA rotation is in progress")
	}
	if err := retirePrevious(dir, archive); err != nil {
		return nil, err
	}
	return loadSet(dir)
}

// stageNext writes the new CA as ca-next.*: the certificate first, the key
// last. Once the key is in place the rotation is committed.
func stageNext(dir, name string) error {
	keyPEM, certPEM, err := generateCA(name)
	if err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(dir, nextCertFile), certPEM, 0o600); err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, nextKeyFile), keyPEM, 0o600)
}

// completeRotation moves the active CA to ca-previous.* and the staged one
// to ca.*. Every step is skipped when already done, so that it also
// completes a rotation interrupted at any point after stageNext.
func completeRotation(dir string) error {
	p := func(n string) string { return filepath.Join(dir, n) }
	for _, mv := range [][2]string{{caKeyFile, prevKeyFile}, {caCertFile, prevCertFile}} {
		if _, err := os.Stat(p(mv[1])); err == nil {
			continue
		}
		if err := os.Rename(p(mv[0]), p(mv[1])); err != nil {
			return fmt.Errorf("rotate: %w", err)
		}
	}
	for _, mv := range [][2]string{{nextCertFile, caCertFile}, {nextKeyFile, caKeyFile}} {
		if _, err := os.Stat(p(mv[0])); errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err := os.Rename(p(mv[0]), p(mv[1])); err != nil {
			return fmt.Errorf("rotate: %w", err)
		}
	}
	return syncDir(dir)
}

// retirePrevious records the previous CA's certificate in ca-retired/,
// deletes or archives its key, then removes its certificate. A key that is
// gone while the certificate is still there means this was interrupted.
func retirePrevious(dir string, archive bool) error {
	certPath, keyPath := filepath.Join(dir, prevCertFile), filepath.Join(dir, prevKeyFile)
	cert, err := readCert(certPath)
	if err != nil {
		return err
	}
	fp := hexFP(cert)
	rdir := filepath.Join(dir, retiredDir)
	if err := os.MkdirAll(rdir, 0o700); err != nil {
		return fmt.Errorf("retire CA: %w", err)
	}
	if err := matchOwner(rdir); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(rdir, fp+".crt"), pemCert(cert), 0o600); err != nil {
		return err
	}
	if _, err := os.Stat(keyPath); err == nil {
		if archive {
			err = os.Rename(keyPath, filepath.Join(rdir, fp+".key"))
		} else {
			err = os.Remove(keyPath)
		}
		if err != nil {
			return fmt.Errorf("retire CA key: %w", err)
		}
	}
	if err := os.Remove(certPath); err != nil {
		return fmt.Errorf("retire CA: %w", err)
	}
	return syncDir(dir)
}

// recoverDir completes or discards what an interrupted admin command left:
// a committed rotation is completed, an uncommitted staging is removed, an
// interrupted retirement is completed. The caller holds the exclusive lock.
func recoverDir(dir string) error {
	p := func(n string) string { return filepath.Join(dir, n) }
	for _, n := range []string{nextCertFile + ".tmp", nextKeyFile + ".tmp", emergencyFile + ".tmp"} {
		_ = os.Remove(p(n))
	}
	if _, err := os.Stat(p(nextKeyFile)); err == nil {
		if err := completeRotation(dir); err != nil {
			return err
		}
	} else if err := os.Remove(p(nextCertFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("discard staged CA: %w", err)
	}
	// An emergency rotation retires the old CA whatever step it died at.
	if err := finishEmergency(dir); err != nil {
		return err
	}
	_, keyErr := os.Stat(p(prevKeyFile))
	_, certErr := os.Stat(p(prevCertFile))
	if errors.Is(keyErr, os.ErrNotExist) && certErr == nil {
		// A rotation moves the key before the certificate, a retirement
		// removes the key first: this is an interrupted retirement. The
		// key, if it was to be archived, is already in ca-retired/.
		return retirePrevious(dir, false)
	}
	return nil
}

func hexFP(cert *x509.Certificate) string { return newCA(cert, nil).fp }

func pemCert(cert *x509.Certificate) []byte { return newCA(cert, nil).certPEM }

func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // the operator's data directory
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil && !errors.Is(err, os.ErrInvalid) {
		return fmt.Errorf("sync %s: %w", dir, err)
	}
	return nil
}

// Status describes one CA for `admin ca status`.
type Status struct {
	Role        string // active, previous or retired
	Fingerprint string
	Subject     string
	NotBefore   time.Time
	NotAfter    time.Time
	KeyFile     string // empty for a retired CA without archived key
}

// Describe lists the CAs of a set with their files under dir.
func (s *Set) Describe(dir string) []Status {
	one := func(role string, c *x509.Certificate, key string) Status {
		return Status{
			Role: role, Fingerprint: newCA(c, nil).fp, Subject: c.Subject.CommonName,
			NotBefore: c.NotBefore, NotAfter: c.NotAfter, KeyFile: key,
		}
	}
	out := []Status{one("active", s.Active.cert, filepath.Join(dir, caKeyFile))}
	if s.Previous != nil {
		out = append(out, one("previous", s.Previous.cert, filepath.Join(dir, prevKeyFile)))
	}
	retired := slices.Clone(s.Retired)
	slices.SortFunc(retired, func(a, b *x509.Certificate) int { return b.NotBefore.Compare(a.NotBefore) })
	for _, c := range retired {
		st := one("retired", c, "")
		if k := filepath.Join(dir, retiredDir, st.Fingerprint+".key"); fileExists(k) {
			st.KeyFile = k + " (archived)"
		}
		out = append(out, st)
	}
	return out
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
