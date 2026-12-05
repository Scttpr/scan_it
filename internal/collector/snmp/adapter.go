// Package snmp collects network gear facts over SNMP v2c and v3: the system
// group, interfaces, addresses, LLDP neighbours, the bridge forwarding table
// and the ARP table. Only GET-NEXT/GET-BULK requests are ever sent; the
// collector never writes to a device.
package snmp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/adapter"
	"scanit.local/scanit/internal/collector/policy"
)

// Credential is one named entry of the credentials file.
type Credential struct {
	Version   string `json:"version"` // "2c" or "3"
	Community string `json:"community,omitempty"`
	Port      uint16 `json:"port,omitempty"`
	// SNMPv3 (authPriv only).
	Username     string `json:"username,omitempty"`
	AuthProtocol string `json:"auth_protocol,omitempty"` // SHA, SHA224, SHA256, SHA384, SHA512, MD5
	AuthPassword string `json:"auth_password,omitempty"`
	PrivProtocol string `json:"priv_protocol,omitempty"` // AES, AES192, AES256, AES192C, AES256C, DES
	PrivPassword string `json:"priv_password,omitempty"`
	ContextName  string `json:"context_name,omitempty"`
}

// String keeps secrets out of logs even if a credential is logged by
// mistake.
func (c Credential) String() string { return "snmp credential (redacted)" }

type credentialsFile struct {
	Credentials map[string]Credential `json:"credentials"`
}

const maxCredentialsFileBytes = 1 << 20

// LoadCredentials reads the credentials file. On Unix the file must not be
// readable by group or others.
func LoadCredentials(path string) (map[string]Credential, error) {
	f, err := os.Open(path) //nolint:gosec // operator-provided path
	if err != nil {
		return nil, fmt.Errorf("snmp credentials: %w", err)
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("snmp credentials: %w", err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("snmp credentials: %s is readable by group or others (mode %04o); run chmod 600", path, st.Mode().Perm())
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxCredentialsFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("snmp credentials: %w", err)
	}
	if len(raw) > maxCredentialsFileBytes {
		return nil, errors.New("snmp credentials: file too large")
	}
	var cf credentialsFile
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cf); err != nil {
		// Do not wrap: a JSON error may quote part of the file.
		return nil, errors.New("snmp credentials: file is not valid JSON of the form {\"credentials\": {\"name\": {...}}}")
	}
	for name, c := range cf.Credentials {
		if err := c.validate(); err != nil {
			return nil, fmt.Errorf("snmp credentials: %q: %w", name, err)
		}
	}
	return cf.Credentials, nil
}

func (c Credential) validate() error {
	switch c.Version {
	case "2c":
		if c.Community == "" {
			return errors.New("community is required for version 2c")
		}
	case "3":
		if c.Username == "" || c.AuthPassword == "" || c.PrivPassword == "" {
			return errors.New("username, auth_password and priv_password are required for version 3 (authPriv)")
		}
		if len(c.AuthPassword) < 8 || len(c.PrivPassword) < 8 {
			return errors.New("SNMPv3 passwords must be at least 8 characters")
		}
		if _, err := authProto(c.AuthProtocol); err != nil {
			return err
		}
		if _, err := privProto(c.PrivProtocol); err != nil {
			return err
		}
	default:
		return errors.New(`version must be "2c" or "3"`)
	}
	return nil
}

func authProto(s string) (gosnmp.SnmpV3AuthProtocol, error) {
	switch strings.ToUpper(strings.ReplaceAll(s, "-", "")) {
	case "", "SHA", "SHA1":
		return gosnmp.SHA, nil
	case "SHA224":
		return gosnmp.SHA224, nil
	case "SHA256":
		return gosnmp.SHA256, nil
	case "SHA384":
		return gosnmp.SHA384, nil
	case "SHA512":
		return gosnmp.SHA512, nil
	case "MD5":
		return gosnmp.MD5, nil
	}
	return 0, fmt.Errorf("unknown auth_protocol %q", s)
}

func privProto(s string) (gosnmp.SnmpV3PrivProtocol, error) {
	switch strings.ToUpper(strings.ReplaceAll(s, "-", "")) {
	case "", "AES", "AES128":
		return gosnmp.AES, nil
	case "AES192":
		return gosnmp.AES192, nil
	case "AES256":
		return gosnmp.AES256, nil
	case "AES192C":
		return gosnmp.AES192C, nil
	case "AES256C":
		return gosnmp.AES256C, nil
	case "DES":
		return gosnmp.DES, nil
	}
	return 0, fmt.Errorf("unknown priv_protocol %q", s)
}

// Config configures the adapter.
type Config struct {
	// CredentialsFile is read at each job so that edits apply without a
	// restart. Secrets never come from the job itself.
	CredentialsFile string
	// Timeout is the per-request timeout (default 3s); Retries per request
	// (default 1); DeviceTimeout bounds everything done on one device
	// (default 3 minutes).
	Timeout       time.Duration
	Retries       int
	DeviceTimeout time.Duration
	// MaxRepetitions for GETBULK (default 20).
	MaxRepetitions uint32
	Limits         Limits
	// UplinkMACThreshold: see DecodeOptions.
	UplinkMACThreshold int
	// CollectContact allows sysContact, which usually names a person. For a
	// job the server policy must allow it too. Off
	// by default.
	CollectContact bool
	Now            func() time.Time
	// Dial opens a session to a device; nil uses gosnmp. Tests replace it.
	Dial func(ctx context.Context, target netip.Addr, cred Credential, cfg *Config) (Walker, func(), error)

	// pacer is set per job from the policy rate.
	pacer *Pacer
}

// Adapter implements adapter.Adapter for SNMP.
type Adapter struct {
	cfg Config
}

// New returns an SNMP adapter.
func New(cfg Config) *Adapter {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 3 * time.Second
	}
	if cfg.Retries < 0 {
		cfg.Retries = 0
	} else if cfg.Retries == 0 {
		cfg.Retries = 1
	}
	if cfg.DeviceTimeout <= 0 {
		cfg.DeviceTimeout = 3 * time.Minute
	}
	if cfg.MaxRepetitions == 0 {
		cfg.MaxRepetitions = 20
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Dial == nil {
		cfg.Dial = dialGoSNMP
	}
	return &Adapter{cfg: cfg}
}

// Name implements adapter.Adapter.
func (*Adapter) Name() string { return "snmp" }

// JobKinds implements adapter.Adapter.
func (*Adapter) JobKinds() []scanitv1.JobKind {
	return []scanitv1.JobKind{scanitv1.JobKind_JOB_KIND_SNMP_WALK}
}

// FileTypes implements adapter.Adapter.
func (*Adapter) FileTypes() []string { return []string{adapter.FileSNMPWalk} }

// Run implements adapter.Adapter: devices are queried one after the other,
// which keeps the load on the network trivially low.
func (a *Adapter) Run(ctx context.Context, req *adapter.JobRequest, sink adapter.Sink) error {
	spec := req.Job.GetSnmpWalk()
	if spec == nil {
		return errors.New("snmp: job has no snmp_walk spec")
	}
	log := adapter.Logger(req.Log)
	if a.cfg.CredentialsFile == "" {
		return errors.New("snmp: no credentials file configured (--snmp-credentials)")
	}
	creds, err := LoadCredentials(a.cfg.CredentialsFile)
	if err != nil {
		return err
	}
	cred, ok := creds[spec.GetCredentialRef()]
	if !ok {
		return fmt.Errorf("snmp: credential_ref %q is not in the local credentials file", clip(spec.GetCredentialRef(), 64))
	}
	targets := policy.ExpandAddrs(req.Targets, policy.DefaultMaxSNMPAddrs)
	if len(targets) == 0 {
		return errors.New("snmp: no validated targets")
	}

	// sysContact needs both the local switch and the server policy.
	contact := a.cfg.CollectContact && req.Policy != nil && req.Policy.CollectSNMPContact

	// One device at a time, and at most MaxRate requests per second over
	// the whole job.
	var rate uint32 = policy.DefaultMaxRate
	if req.Policy != nil && req.Policy.MaxRate > 0 {
		rate = req.Policy.MaxRate
	}
	pacer := NewPacer(rate, nil)

	var failures []string
	okCount := 0
	for _, target := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		stats, err := a.collectOne(ctx, target, cred, contact, pacer, sink)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			log.Warn("snmp device failed", "target", target, "err", err)
			if len(failures) < 5 {
				failures = append(failures, fmt.Sprintf("%s: %v", target, err))
			}
			continue
		}
		okCount++
		log.Info("snmp device collected", "target", target, "requests", pacer.Count(), "max_requests_per_second", rate, "interfaces", stats.Interfaces,
			"lldp_neighbours", stats.LLDPNeighbors, "access_links", stats.AccessLinks,
			"uplink_ports", stats.UplinkPorts, "arp_entries", stats.ARPEntries)
	}
	if okCount == 0 {
		return fmt.Errorf("snmp: no device answered (%d tried): %s", len(targets), strings.Join(failures, "; "))
	}
	return nil
}

func (a *Adapter) collectOne(ctx context.Context, target netip.Addr, cred Credential, contact bool, p *Pacer, sink adapter.Sink) (DecodeStats, error) {
	ctx, cancel := context.WithTimeout(ctx, a.cfg.DeviceTimeout)
	defer cancel()
	cfg := a.cfg
	cfg.pacer = p
	w, closeFn, err := a.cfg.Dial(ctx, target, cred, &cfg)
	if err != nil {
		return DecodeStats{}, err
	}
	defer closeFn()
	data, err := Collect(ctx, w, WalkRoots(contact), a.cfg.Limits)
	if err != nil {
		return DecodeStats{}, err
	}
	return a.decodeAndEmit(ctx, data, DecodeOptions{Target: target, Now: a.cfg.Now(), UplinkMACThreshold: a.cfg.UplinkMACThreshold, CollectContact: contact}, sink)
}

func (a *Adapter) decodeAndEmit(ctx context.Context, data *Data, opt DecodeOptions, sink adapter.Sink) (DecodeStats, error) {
	obs, stats, ok := Decode(data, opt)
	if !ok {
		return stats, errors.New("snmp: the device gave nothing that identifies it (no serial, MAC, address or name)")
	}
	for _, o := range obs {
		if err := sink.Emit(ctx, o); err != nil {
			return stats, err
		}
	}
	return stats, nil
}

// Import implements adapter.Adapter for a recorded `snmpwalk -On` file. The
// option "target" gives the address the walk was taken from, when known.
func (a *Adapter) Import(ctx context.Context, in *adapter.FileInput, sink adapter.Sink) error {
	if in.Type != adapter.FileSNMPWalk {
		return fmt.Errorf("snmp: file type %q: %w", in.Type, adapter.ErrNotSupported)
	}
	log := adapter.Logger(in.Log)
	var target netip.Addr
	if t := in.Options["target"]; t != "" {
		var err error
		target, err = netip.ParseAddr(t)
		if err != nil {
			return fmt.Errorf("snmp: target %q is not an IP address", clip(t, 64))
		}
	}
	fw, skipped, err := ParseWalk(io.LimitReader(in.R, 512<<20), 0)
	if err != nil {
		return err
	}
	data, err := Collect(ctx, fw, WalkRoots(a.cfg.CollectContact), a.cfg.Limits)
	if err != nil {
		return err
	}
	stats, err := a.decodeAndEmit(ctx, data, DecodeOptions{
		Target: target, Zone: in.Zone, Now: a.cfg.Now(), UplinkMACThreshold: a.cfg.UplinkMACThreshold, CollectContact: a.cfg.CollectContact,
	}, sink)
	log.Info("snmp walk imported", "file", in.Name, "pdus", fw.Len(), "skipped_lines", skipped,
		"interfaces", stats.Interfaces, "lldp_neighbours", stats.LLDPNeighbors,
		"access_links", stats.AccessLinks, "uplink_ports", stats.UplinkPorts, "arp_entries", stats.ARPEntries)
	return err
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// goSNMPWalker is the live Walker.
type goSNMPWalker struct {
	g *gosnmp.GoSNMP
}

func (w *goSNMPWalker) Walk(ctx context.Context, root string, fn func(gosnmp.SnmpPDU) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	walkFn := func(pdu gosnmp.SnmpPDU) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return fn(pdu)
	}
	return w.g.BulkWalk("."+strings.TrimPrefix(root, "."), walkFn)
}

func dialGoSNMP(ctx context.Context, target netip.Addr, cred Credential, cfg *Config) (Walker, func(), error) {
	port := cred.Port
	if port == 0 {
		port = 161
	}
	g := &gosnmp.GoSNMP{
		Target:         target.String(),
		Port:           port,
		Transport:      "udp",
		Context:        ctx,
		Timeout:        cfg.Timeout,
		Retries:        cfg.Retries,
		MaxRepetitions: cfg.MaxRepetitions,
		MaxOids:        gosnmp.MaxOids,
		// Every request, retries and SNMPv3 discovery included, waits for
		// the pacer: the policy rate bounds SNMP as it bounds scanning.
		PreSend: func(*gosnmp.GoSNMP) { cfg.pace(ctx) },
	}
	switch cred.Version {
	case "2c":
		g.Version = gosnmp.Version2c
		g.Community = cred.Community
	case "3":
		ap, err := authProto(cred.AuthProtocol)
		if err != nil {
			return nil, nil, err
		}
		pp, err := privProto(cred.PrivProtocol)
		if err != nil {
			return nil, nil, err
		}
		g.Version = gosnmp.Version3
		g.SecurityModel = gosnmp.UserSecurityModel
		g.MsgFlags = gosnmp.AuthPriv
		g.ContextName = cred.ContextName
		g.SecurityParameters = &gosnmp.UsmSecurityParameters{
			UserName:                 cred.Username,
			AuthenticationProtocol:   ap,
			AuthenticationPassphrase: cred.AuthPassword,
			PrivacyProtocol:          pp,
			PrivacyPassphrase:        cred.PrivPassword,
		}
	default:
		return nil, nil, errors.New("snmp: unsupported version")
	}
	if err := g.Connect(); err != nil {
		return nil, nil, fmt.Errorf("snmp: connect %s: %w", target, err)
	}
	return &goSNMPWalker{g: g}, func() {
		if g.Conn != nil {
			_ = g.Conn.Close()
		}
	}, nil
}
