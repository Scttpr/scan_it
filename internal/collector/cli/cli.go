// Package cli implements the scanit-collector command line.
//
// # Configuration
//
// Every setting is a flag. Each flag has an environment twin (--state-dir is
// SCANIT_STATE_DIR) and may be set in a config file named by --config or
// SCANIT_CONFIG. Precedence: flag, then environment, then file, then the
// built-in default.
//
// The config file, the local policy file (--policy) and the SNMP
// credentials file (--snmp-credentials) are all JSON: the standard library
// reads it, there is one unambiguous way to write a list or a boolean, and
// unknown keys are rejected so that a typo cannot silently change the
// policy. The config file is a flat object keyed by flag name:
//
//	{
//	  "state-dir": "/var/lib/scanit-collector",
//	  "policy": "/etc/scanit/policy.json",
//	  "flow-listen": "10.0.0.5:2055",
//	  "flow-exporters": "10.0.0.1,10.0.0.2",
//	  "max-jobs": 2
//	}
//
// The enrolment token is the one exception: it is a secret, read only from
// SCANIT_TOKEN or --token-file, never from a flag or the config file.
//
// # Files
//
// `import` and `bundle` read nmap XML, the devices and links CSV layouts
// (package csvimport), a recorded SNMP walk, and a flows CSV (package
// flow). They also run a packet capture through Zeek (--pcap) or read
// finished Zeek JSON logs (--zeek-logs); `run --sensor-interface` and
// `run --sensor-logs` are the live passive sensor (package sensor). A host inventory travels as a bundle: `bundle --host-inventory`
// on the host, `import --bundle` on a connected machine.
package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/gen/scanit/v1/scanitv1connect"
	"scanit.local/scanit/internal/collector/accesslog"
	"scanit.local/scanit/internal/collector/adapter"
	"scanit.local/scanit/internal/collector/agent"
	"scanit.local/scanit/internal/collector/bundle"
	"scanit.local/scanit/internal/collector/config"
	"scanit.local/scanit/internal/collector/csvimport"
	"scanit.local/scanit/internal/collector/flow"
	"scanit.local/scanit/internal/collector/health"
	"scanit.local/scanit/internal/collector/hostinv"
	"scanit.local/scanit/internal/collector/hygiene"
	"scanit.local/scanit/internal/collector/identity"
	"scanit.local/scanit/internal/collector/nmap"
	"scanit.local/scanit/internal/collector/policy"
	"scanit.local/scanit/internal/collector/sensor"
	"scanit.local/scanit/internal/collector/snmp"
	"scanit.local/scanit/internal/collector/spool"
	"scanit.local/scanit/internal/version"
)

const usage = `scanit-collector - collects infrastructure facts for a scanit server

Usage:
  scanit-collector <command> [flags]

Commands:
  enroll        obtain a certificate from the server with a one-time token
  run           poll the server for jobs and run them (the normal mode); with
                flags it also runs the flow receiver, the passive sensor, the
                host agent and access-log followers
  import        push files to the server: an offline bundle, nmap XML, devices
                or links CSV, SNMP walk, flows CSV, packet capture (via Zeek),
                Zeek logs, VPN and firewall logs
  bundle        collect or convert into an offline bundle file instead of pushing
  status        show enrolment, certificate, effective policy, health and spool
                (offline unless --online)
  policy check  say whether the safety policy allows an active job on a target
  sensor print-policy
                print the generated Zeek site policy, for a separately run Zeek
  version       print the version

Every flag can also be set with an environment variable (--state-dir is
SCANIT_STATE_DIR, --sensor-logs is SCANIT_SENSOR_LOGS) or in a JSON config file
given with --config. The enrolment token is read only from SCANIT_TOKEN or
--token-file.
Run "scanit-collector <command> -h" for the flags of a command.
`

// Env is the process environment the CLI runs in; tests replace it.
type Env struct {
	Stdout io.Writer
	Stderr io.Writer
	Getenv func(string) string
}

// common holds the flags every subcommand has.
type common struct {
	configPath string
	stateDir   string
	logLevel   string
	logFormat  string
}

func (c *common) register(fs *flag.FlagSet) {
	fs.StringVar(&c.configPath, "config", "", "JSON config file")
	fs.StringVar(&c.stateDir, "state-dir", "", "directory holding the key, certificate and spool (default: /var/lib/scanit-collector as root, else the user config directory)")
	fs.StringVar(&c.logLevel, "log-level", "info", "debug, info, warn or error")
	fs.StringVar(&c.logFormat, "log-format", "text", "text or json")
}

func (c *common) logger(w io.Writer) (*slog.Logger, error) {
	var level slog.Level
	if err := level.UnmarshalText([]byte(c.logLevel)); err != nil {
		return nil, fmt.Errorf("--log-level: %w", err)
	}
	opts := &slog.HandlerOptions{Level: level}
	switch c.logFormat {
	case "text":
		return slog.New(slog.NewTextHandler(w, opts)), nil
	case "json":
		return slog.New(slog.NewJSONHandler(w, opts)), nil
	}
	return nil, fmt.Errorf("--log-format: %q is not text or json", c.logFormat)
}

func (c *common) resolveStateDir() (string, error) {
	if c.stateDir != "" {
		return c.stateDir, nil
	}
	if runtime.GOOS != "windows" && os.Geteuid() == 0 {
		return "/var/lib/scanit-collector", nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("cannot pick a state directory, set --state-dir: %w", err)
	}
	return filepath.Join(dir, "scanit-collector"), nil
}

// engine holds the flags that configure adapters.
type engine struct {
	policyPath      string
	nmapPath        string
	nmapPrivileged  bool
	nmapNoDNS       bool
	snmpCredentials string
	snmpUplinkMACs  int
	snmpContact     bool
	jobTimeout      time.Duration
	flowAgg         flow.AggConfig
	sensor          sensorSettings // set from sensorOpts before registry()
	agentIDFile     string
	access          accesslog.Options
	annotate        func(*scanitv1.ConversationSighting)
}

func (e *engine) register(fs *flag.FlagSet) {
	fs.StringVar(&e.policyPath, "policy", "", "local safety policy file (JSON); the server can never loosen it")
	fs.StringVar(&e.nmapPath, "nmap-path", "", "absolute path of the nmap executable (default: resolved from PATH once at start-up)")
	fs.BoolVar(&e.nmapPrivileged, "nmap-privileged", false, "nmap has raw-socket capabilities although the collector is not root")
	fs.BoolVar(&e.nmapNoDNS, "nmap-no-dns", false, "do not let nmap do reverse DNS lookups")
	fs.StringVar(&e.snmpCredentials, "snmp-credentials", "", "SNMP credentials file (JSON, mode 0600)")
	fs.IntVar(&e.snmpUplinkMACs, "snmp-uplink-macs", 4, "a switch port with more MAC addresses than this is an uplink")
	fs.BoolVar(&e.snmpContact, "snmp-collect-contact", false, "also collect contacts: SNMP sysContact and the CSV contact column (a person's name or address; off by default)")
	fs.DurationVar(&e.jobTimeout, "job-timeout", 4*time.Hour, "time limit for one job")
}

func (e *engine) localPolicy() (*policy.Local, error) {
	if e.policyPath == "" {
		return nil, nil
	}
	return policy.LoadLocal(e.policyPath)
}

// registry builds the adapters. The nmap executable is resolved here, once;
// when it cannot be found the collector still starts (it may only do SNMP or
// imports) and an nmap job fails with the reason.
func (e *engine) registry(log *slog.Logger, agentMode bool) *adapter.Registry {
	nmapCfg := nmap.Config{Privileged: e.nmapPrivileged, NoDNS: e.nmapNoDNS, Timeout: e.jobTimeout}
	if bin, err := nmap.ResolveBinary(e.nmapPath); err != nil {
		nmapCfg.BinaryError = err.Error()
		if log != nil {
			log.Warn("nmap is not available; nmap jobs will fail", "err", err)
		}
	} else {
		nmapCfg.Binary = bin
		if log != nil {
			log.Info("nmap executable fixed for this run", "path", bin)
		}
	}
	return adapter.NewRegistry(
		nmap.New(nmapCfg),
		snmp.New(snmp.Config{CredentialsFile: e.snmpCredentials, UplinkMACThreshold: e.snmpUplinkMACs, CollectContact: e.snmpContact}),
		&csvimport.Adapter{Now: time.Now, CollectContact: e.snmpContact},
		&flow.Adapter{Agg: withAnnotate(e.flowAgg, e.annotate)},
		hostinv.New(hostinv.Config{EmitAgentID: agentMode, AgentIDFile: e.agentIDFile}),
		e.sensor.adapter(e.jobTimeout),
		&accesslog.Adapter{Options: e.access, Agg: flow.AggConfig{Annotate: e.annotate}},
	)
}

// sources holds the flags naming what to collect or import.
type sources struct {
	nmapXML     string
	devicesCSV  string
	linksCSV    string
	snmpWalk    string
	snmpTarget  string
	zone        string
	flowsCSV    string
	pcap        string
	zeekLogs    string
	accessLog   string
	connections time.Duration
	agentIDFile string
	accessOpts
	flowOpts
	sensorOpts

	// Live sources (bundle only).
	nmapTargets   string
	nmapPorts     string
	nmapServices  bool
	nmapOS        bool
	nmapTiming    uint
	snmpTargets   string
	snmpCredRef   string
	hostInventory bool
}

func (s *sources) registerFiles(fs *flag.FlagSet) {
	fs.StringVar(&s.nmapXML, "nmap-xml", "", "nmap XML output file (-oX) to import")
	fs.StringVar(&s.devicesCSV, "devices-csv", "", "devices CSV file to import")
	fs.StringVar(&s.linksCSV, "links-csv", "", "links CSV file to import")
	fs.StringVar(&s.snmpWalk, "snmpwalk", "", "recorded `snmpwalk -On` output to import")
	fs.StringVar(&s.snmpTarget, "snmp-target", "", "address the --snmpwalk file was taken from")
	fs.StringVar(&s.zone, "zone", "", "zone for observations that carry none (default: the collector's own zone)")
	fs.StringVar(&s.flowsCSV, "flows-csv", "", "flow records CSV (nfdump -o csv style) to import")
	fs.StringVar(&s.pcap, "pcap", "", "packet capture to run through Zeek (zeek -r) and import: the offline path of the passive sensor (needs Zeek)")
	fs.StringVar(&s.zeekLogs, "zeek-logs", "", "directory of finished Zeek JSON logs to import (no Zeek needed)")
	s.registerFlow(fs)
	s.register(fs)
	s.registerShift(fs)
	fs.StringVar(&s.accessLog, "access-log", "", "comma-separated <type>:<path> access logs to import (VPN: openvpn-status, openvpn-log, wireguard-dump, strongswan-log, vpn-csv; firewall: firewall-csv, firewall-jsonl, filterlog, cef)")
	s.registerAccess(fs)
}

func (s *sources) registerLive(fs *flag.FlagSet) {
	fs.StringVar(&s.nmapTargets, "nmap-targets", "", "comma-separated addresses, CIDRs or ranges to scan with nmap (needs --policy)")
	fs.StringVar(&s.nmapPorts, "nmap-ports", "", "ports in nmap syntax (default: top 1000)")
	fs.BoolVar(&s.nmapServices, "nmap-service-detection", false, "nmap -sV")
	fs.BoolVar(&s.nmapOS, "nmap-os-detection", false, "nmap -O (needs privileges)")
	fs.UintVar(&s.nmapTiming, "nmap-timing", 0, "nmap timing template 0..5 (0: default; capped by the policy)")
	fs.StringVar(&s.snmpTargets, "snmp-targets", "", "comma-separated addresses to query over SNMP (needs --policy)")
	fs.StringVar(&s.snmpCredRef, "snmp-credential", "", "name of the entry of --snmp-credentials to use")
	fs.BoolVar(&s.hostInventory, "host-inventory", false, "inventory this host")
	fs.DurationVar(&s.connections, "connections", 0, "with --host-inventory: also sample this host's connections for this long (e.g. 60s; at most 24h); nothing is written but the bundle")
	fs.StringVar(&s.agentIDFile, "agent-id-file", "", "with --host-inventory: file whose content identifies this host when it has no machine id (containers); hashed like a machine id")
}

type fileSource struct {
	fileType string
	path     string
	options  map[string]string
}

func (s *sources) files() []fileSource {
	var out []fileSource
	if s.nmapXML != "" {
		out = append(out, fileSource{adapter.FileNmapXML, s.nmapXML, nil})
	}
	if s.devicesCSV != "" {
		out = append(out, fileSource{adapter.FileDevicesCSV, s.devicesCSV, nil})
	}
	if s.linksCSV != "" {
		out = append(out, fileSource{adapter.FileLinksCSV, s.linksCSV, nil})
	}
	if s.snmpWalk != "" {
		out = append(out, fileSource{adapter.FileSNMPWalk, s.snmpWalk, map[string]string{"target": s.snmpTarget}})
	}
	if s.flowsCSV != "" {
		out = append(out, fileSource{flow.FileFlowsCSV, s.flowsCSV, nil})
	}
	// Zeek reads a capture by name and finished logs are a directory: the
	// sensor adapter gets the path, not an open file.
	if s.pcap != "" {
		out = append(out, fileSource{sensor.FilePcap, s.pcap, map[string]string{"path": s.pcap}})
	}
	if s.zeekLogs != "" {
		out = append(out, fileSource{sensor.FileZeekLogs, s.zeekLogs, map[string]string{"path": s.zeekLogs}})
	}
	if specs, err := parseLogSpecs(s.accessLog); err == nil {
		for _, sp := range specs {
			out = append(out, fileSource{sp.typ, sp.path, nil})
		}
	}
	return out
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (s *sources) jobs() []*scanitv1.Job {
	var out []*scanitv1.Job
	if s.nmapTargets != "" {
		out = append(out, &scanitv1.Job{
			Id: "local-nmap", Kind: scanitv1.JobKind_JOB_KIND_NMAP_SCAN,
			Spec: &scanitv1.Job_NmapScan{NmapScan: &scanitv1.NmapScanSpec{
				Targets: splitCSV(s.nmapTargets), Ports: s.nmapPorts,
				ServiceDetection: s.nmapServices, OsDetection: s.nmapOS,
				Timing: uint32(min(s.nmapTiming, 99)),
			}},
		})
	}
	if s.snmpTargets != "" {
		out = append(out, &scanitv1.Job{
			Id: "local-snmp", Kind: scanitv1.JobKind_JOB_KIND_SNMP_WALK,
			Spec: &scanitv1.Job_SnmpWalk{SnmpWalk: &scanitv1.SnmpWalkSpec{
				Targets: splitCSV(s.snmpTargets), CredentialRef: s.snmpCredRef,
			}},
		})
	}
	if s.hostInventory {
		out = append(out, &scanitv1.Job{
			Id: "local-host-inventory", Kind: scanitv1.JobKind_JOB_KIND_HOST_INVENTORY,
			Spec: &scanitv1.Job_HostInventory{HostInventory: &scanitv1.HostInventorySpec{}},
		})
	}
	return out
}

// newFlagSets builds every subcommand's flag set so that the config file can
// be validated against the union of their names.
type commands struct {
	sets map[string]*flag.FlagSet

	status struct {
		common
		policyPath string
		server     string
		online     bool
	}
	pcheck struct {
		common
		policyPath string
		target     string
	}
	pprint struct {
		domains, macs bool
		load, out     string
	}

	enroll struct {
		common
		server, tokenFile, name, modes    string
		caFile, caFingerprint, serverName string
		insecure, force                   bool
	}
	run runFlags
	imp struct {
		common
		sources
		bundlePath  string
		snmpContact bool
		replay      bool
		server      string
		insecure    bool
		batchSize   int
	}
	bundle struct {
		common
		engine
		sources
		out string
	}
}

func newCommands(stderr io.Writer) *commands {
	c := &commands{sets: map[string]*flag.FlagSet{}}
	mk := func(name, synopsis string) *flag.FlagSet {
		fs := flag.NewFlagSet("scanit-collector "+name, flag.ContinueOnError)
		fs.SetOutput(stderr)
		fs.Usage = func() {
			_, _ = fmt.Fprintf(stderr, "Usage: scanit-collector %s [flags]\n\n%s\n\nFlags:\n", name, synopsis)
			fs.PrintDefaults()
		}
		c.sets[name] = fs
		return fs
	}

	fs := mk("enroll", "Generate a key, exchange a one-time token for a certificate and store both.")
	c.enroll.register(fs)
	fs.StringVar(&c.enroll.server, "server", "", "collector API URL of the server, https://host:8443")
	fs.StringVar(&c.enroll.tokenFile, "token-file", "", "file holding the one-time enrolment token (or set SCANIT_TOKEN; there is deliberately no --token flag)")
	fs.StringVar(&c.enroll.name, "name", "", "collector name (default: the host name)")
	fs.StringVar(&c.enroll.modes, "modes", "", "comma-separated modes to enrol with (required; they must be allowed by the token): netgear, flow, scan, sensor, agent, import")
	fs.StringVar(&c.enroll.caFile, "ca", "", "PEM file with the CA that signed the server certificate")
	fs.StringVar(&c.enroll.caFingerprint, "ca-fingerprint", "", "SHA-256 fingerprint of the server's CA (or server) certificate, as shown by the server")
	fs.StringVar(&c.enroll.serverName, "tls-server-name", "", "name to expect in the server certificate when it differs from the URL")
	registerInsecure(fs, &c.enroll.insecure)
	fs.BoolVar(&c.enroll.force, "force", false, "replace an existing enrolment")

	fs = mk("run", "Poll the server for jobs, run them and push what they observe. Optionally also: the flow receiver (--flow-listen, flow mode), the passive sensor (--sensor-logs or --sensor-interface, sensor mode), the host agent (--agent, agent mode) and access-log followers (--follow-log, import mode).")
	c.run.common.register(fs)
	c.run.engine.register(fs)
	fs.StringVar(&c.run.server, "server", "", "override the server URL recorded at enrolment")
	fs.StringVar(&c.run.modes, "modes", "", "override the modes recorded at enrolment")
	fs.StringVar(&c.run.spoolDir, "spool-dir", "", "spool directory (default: <state-dir>/spool)")
	fs.IntVar(&c.run.spoolMaxMB, "spool-max-mb", 256, "size cap of the spool in MiB; the oldest batches are dropped beyond it")
	fs.IntVar(&c.run.maxJobs, "max-jobs", 2, "jobs run at the same time")
	fs.IntVar(&c.run.batchSize, "batch-size", agent.DefaultBatchSize, "observations per push (the server accepts at most 5000)")
	fs.StringVar(&c.run.flowListen, "flow-listen", "", "comma-separated UDP ip:port addresses receiving NetFlow v5/v9, IPFIX and sFlow v5 (default: none, nothing listens)")
	fs.StringVar(&c.run.flowExporters, "flow-exporters", "", "comma-separated addresses or CIDRs of the devices allowed to send flow export (required with --flow-listen)")
	fs.UintVar(&c.run.flowSampling, "flow-default-sampling", 1, "sampling rate assumed for NetFlow v9/IPFIX exporters that announce none")
	c.run.registerFlow(fs)
	fs.DurationVar(&c.run.flowRecordSkew, "flow-record-time-skew", 2*time.Minute, "bucket a flow record by the exporter's own end time when it is at most this old, else by its arrival time (0: arrival time only; at most 10m)")
	fs.StringVar(&c.run.flowExporterSubnets, "flow-exporter-subnets", "", "per-exporter local subnets, exporter=cidr+cidr,...; overrides --flow-local-subnets for that exporter's records")
	c.run.sensorOpts.register(fs)
	c.run.sensorLive.register(fs)
	c.run.registerAgent(fs)
	c.run.registerAccess(fs)
	fs.StringVar(&c.run.followLog, "follow-log", "", "comma-separated <type>:<path> access logs to follow live (same types as import --access-log; needs the import mode)")
	registerInsecure(fs, &c.run.insecure)

	fs = mk("import", "Push files to the server: an offline bundle, nmap XML, a devices or links CSV, an SNMP walk, a flows CSV, a packet capture (run through Zeek), finished Zeek logs, or VPN and firewall access logs. Needs the import mode. If the server cannot be reached, what was read is kept and delivered by `import --replay`.")
	c.imp.register(fs)
	c.imp.registerFiles(fs)
	fs.StringVar(&c.imp.bundlePath, "bundle", "", "offline bundle file to push")
	fs.BoolVar(&c.imp.snmpContact, "snmp-collect-contact", false, "also import contacts: SNMP sysContact and the CSV contact column (they name a person; off by default)")
	fs.BoolVar(&c.imp.replay, "replay", false, "deliver what an earlier import saved while the server was unreachable")
	fs.StringVar(&c.imp.server, "server", "", "override the server URL recorded at enrolment")
	fs.IntVar(&c.imp.batchSize, "batch-size", agent.DefaultBatchSize, "observations per push (the server accepts at most 5000)")
	registerInsecure(fs, &c.imp.insecure)

	fs = mk("bundle", "Collect or convert into an offline bundle file instead of pushing (for sites with no route to the server; carry the file and use `import --bundle`). Active collection needs --policy. Writes nothing but the bundle.")
	c.bundle.common.register(fs)
	c.bundle.engine.register(fs)
	c.bundle.registerFiles(fs)
	c.bundle.registerLive(fs)
	fs.StringVar(&c.bundle.out, "out", "", "bundle file to write")

	fs = mk("status", "Show this collector's enrolment, certificate, effective policy, component health, spool and last push, from its state directory. Contacts the server only with --online.")
	c.status.register(fs)
	fs.StringVar(&c.status.policyPath, "policy", "", "local safety policy file, to show the effective policy")
	fs.StringVar(&c.status.server, "server", "", "override the server URL recorded at enrolment (with --online)")
	fs.BoolVar(&c.status.online, "online", false, "also check that the server is reachable and authenticates (a TLS handshake; no request is sent)")

	fs = mk("sensor print-policy", "Print the Zeek site policy the supervised sensor generates (JSON logs, long-connection reports, Modbus device identification, every other log stream disabled, no file extraction), for a Zeek service operated separately with --sensor-logs. Load it from that Zeek's local.zeek; log rotation stays with that Zeek's own setup.")
	fs.BoolVar(&c.pprint.domains, "collect-domains", false, "keep dns.log and ssl.log (domains are privacy-sensitive; the collector still needs --sensor-collect-domains and the server switch)")
	fs.BoolVar(&c.pprint.macs, "mac-logging", false, "add link-layer addresses to conn.log (used with --sensor-local-subnets)")
	fs.StringVar(&c.pprint.load, "zeek-load", "", "comma-separated absolute paths of extra scripts or packages to  (e.g. ICSNPP)")
	fs.StringVar(&c.pprint.out, "out", "", "file to write (default: standard output)")

	fs = mk("policy check", "Say whether an active job (nmap, SNMP) against a target would be allowed by the local policy file, offline and with the last server policy received, and why.")
	c.pcheck.register(fs)
	fs.StringVar(&c.pcheck.policyPath, "policy", "", "local safety policy file to check (required)")
	fs.StringVar(&c.pcheck.target, "target", "", "comma-separated addresses, CIDRs or ranges (required)")
	return c
}

func (c *commands) known(name string) bool {
	for _, fs := range c.sets {
		if fs.Lookup(name) != nil {
			return true
		}
	}
	return false
}

// Main runs the command line and returns the process exit code.
func Main(ctx context.Context, args []string, env Env) int {
	if env.Stdout == nil {
		env.Stdout = os.Stdout
	}
	if env.Stderr == nil {
		env.Stderr = os.Stderr
	}
	if env.Getenv == nil {
		env.Getenv = os.Getenv
	}
	if len(args) == 0 {
		_, _ = io.WriteString(env.Stderr, usage)
		return 2
	}
	cmd, rest := args[0], args[1:]
	if cmd == "policy" {
		if len(rest) == 0 || rest[0] != "check" {
			_, _ = fmt.Fprintf(env.Stderr, "usage: scanit-collector policy check --policy <file> --target <ip|cidr>\n")
			return 2
		}
		cmd, rest = "policy check", rest[1:]
	}
	if cmd == "sensor" {
		if len(rest) == 0 || rest[0] != "print-policy" {
			_, _ = fmt.Fprintf(env.Stderr, "usage: scanit-collector sensor print-policy [--collect-domains] [--mac-logging] [--out file]\n")
			return 2
		}
		cmd, rest = "sensor print-policy", rest[1:]
	}
	switch cmd {
	case "version", "--version", "-version":
		_, _ = fmt.Fprintf(env.Stdout, "scanit-collector %s %s/%s %s\n", version.Version, runtime.GOOS, runtime.GOARCH, runtime.Version())
		return 0
	case "help", "-h", "--help":
		_, _ = io.WriteString(env.Stdout, usage)
		return 0
	}
	c := newCommands(env.Stderr)
	fs, ok := c.sets[cmd]
	if !ok {
		_, _ = fmt.Fprintf(env.Stderr, "unknown command %q\n\n%s", cmd, usage)
		return 2
	}
	if err := config.Parse(fs, rest, env.Getenv, c.known); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		_, _ = fmt.Fprintf(env.Stderr, "scanit-collector %s: %v\n", cmd, err)
		return 2
	}
	var err error
	switch cmd {
	case "enroll":
		err = c.runEnroll(ctx, env)
	case "run":
		err = c.runRun(ctx, env)
	case "import":
		err = c.runImport(ctx, env)
	case "bundle":
		err = c.runBundle(ctx, env)
	case "status":
		err = c.runStatus(ctx, env)
	case "policy check":
		err = c.runPolicyCheck(env)
	case "sensor print-policy":
		err = c.runPrintPolicy(env)
	}
	if err != nil {
		_, _ = fmt.Fprintf(env.Stderr, "scanit-collector %s: %v\n", cmd, err)
		return 1
	}
	return 0
}

func (c *commands) runEnroll(ctx context.Context, env Env) error {
	e := &c.enroll
	log, err := e.logger(env.Stderr)
	if err != nil {
		return err
	}
	stateDir, err := e.resolveStateDir()
	if err != nil {
		return err
	}
	if e.server == "" {
		return errors.New("--server is required")
	}
	// The token is a secret: it is read from the environment or from a
	// file, never from the command line, where the process list and the
	// shell history would keep it.
	token := strings.TrimSpace(env.Getenv("SCANIT_TOKEN"))
	if e.tokenFile != "" {
		raw, err := os.ReadFile(e.tokenFile)
		if err != nil {
			return fmt.Errorf("--token-file: %w", err)
		}
		token = strings.TrimSpace(string(raw))
	}
	if token == "" {
		return errors.New("an enrolment token is required: set SCANIT_TOKEN or give --token-file")
	}
	name := e.name
	if name == "" {
		if name, err = os.Hostname(); err != nil {
			return fmt.Errorf("cannot read the host name, set --name: %w", err)
		}
	}
	name = hygiene.CleanString(name, 64)
	if strings.TrimSpace(e.modes) == "" {
		return errors.New("--modes is required: the modes this collector enrols with, comma-separated, among netgear, flow, scan, sensor, agent, import (they must be allowed by the enrolment token)")
	}
	modes, err := identity.ParseModes(e.modes)
	if err != nil {
		return fmt.Errorf("--modes: %w", err)
	}
	if len(modes) == 0 {
		return errors.New("--modes names no mode (valid: netgear, flow, scan, sensor, agent, import)")
	}

	trust := identity.Trust{ServerName: e.serverName, InsecureSkipVerify: e.insecure}
	var extraRoots []byte
	if e.caFile != "" {
		trust.Roots, extraRoots, err = identity.LoadRoots(e.caFile)
		if err != nil {
			return fmt.Errorf("--ca: %w", err)
		}
	}
	if e.caFingerprint != "" {
		if trust.Pin, err = identity.ParsePin(e.caFingerprint); err != nil {
			return fmt.Errorf("--ca-fingerprint: %w", err)
		}
	}
	if trust.Roots == nil && trust.Pin == "" && !trust.InsecureSkipVerify {
		return errors.New("the server must be authenticated: give --ca <file> or --ca-fingerprint <sha256>")
	}
	id, err := identity.Enroll(ctx, identity.EnrollOptions{
		Server: e.server, Token: token, Name: name, Modes: modes, Version: version.Version,
		StateDir: stateDir, Trust: trust, ExtraRootsPEM: extraRoots, Force: e.force, Log: log,
	})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(env.Stdout, "enrolled as %s (collector id %s, site %q, zone %q)\nstate directory: %s\n",
		id.State.Name, id.State.CollectorID, id.State.Site, id.State.Zone, stateDir)
	return nil
}

func insecureWarning(log *slog.Logger) {
	log.Warn(identity.LabWarning)
}

func (c *commands) runRun(ctx context.Context, env Env) error {
	r := &c.run
	log, err := r.logger(env.Stderr)
	if err != nil {
		return err
	}
	stateDir, err := r.resolveStateDir()
	if err != nil {
		return err
	}
	id, err := identity.Load(stateDir)
	if err != nil {
		return err
	}
	local, err := r.localPolicy()
	if err != nil {
		return err
	}
	if r.insecure {
		insecureWarning(log)
	}
	client, hc, err := id.Client(identity.ClientOptions{Server: r.server, InsecureSkipVerify: r.insecure})
	if err != nil {
		return err
	}
	defer hc.CloseIdleConnections()

	modeNames := strings.Join(id.State.Modes, ",")
	if r.modes != "" {
		modeNames = r.modes
	}
	modes, err := identity.ParseModes(modeNames)
	if err != nil {
		return fmt.Errorf("modes: %w", err)
	}
	if r.modes != "" {
		enrolled, err := identity.ParseModes(strings.Join(id.State.Modes, ","))
		if err != nil {
			return fmt.Errorf("enrolled modes: %w", err)
		}
		if err := identity.NarrowModes(enrolled, modes); err != nil {
			return fmt.Errorf("--modes: %w", err)
		}
	}

	spoolDir := r.spoolDir
	if spoolDir == "" {
		spoolDir = filepath.Join(stateDir, "spool")
	}
	sp, err := spool.Open(spoolDir, int64(max(r.spoolMaxMB, 1))<<20, log)
	if err != nil {
		return err
	}
	if n := sp.Len(); n > 0 {
		log.Info("spool holds batches from a previous run", "batches", n, "bytes", sp.Size())
	}
	if exp, err := id.CertificateExpiry(); err == nil {
		if left := time.Until(exp); left < 0 {
			log.Error("the collector certificate has expired; enrol again", "not_after", exp)
		} else if left < 72*time.Hour {
			log.Warn("the collector certificate expires soon", "not_after", exp)
		}
	}

	table, err := r.table()
	if err != nil {
		return err
	}
	ls := &liveState{table: table}
	unmark, err := markRunning(stateDir, log.Warn)
	if err != nil {
		return err
	}
	defer unmark()
	r.annotate = table.Annotate
	reg := r.registry(log, hasMode(modes, scanitv1.CollectorMode_COLLECTOR_MODE_AGENT))

	// Certificates are short-lived: renew at two thirds of the lifetime, or
	// at once when the server asks (CA rotation), and after a failure wait a
	// while before asking again. The CA bundle of each poll is adopted first,
	// so that the client trusts the new CA before the server moves to it.
	clientOpts := identity.ClientOptions{Server: r.server, InsecureSkipVerify: r.insecure}
	var nextRenewTry time.Time
	renew := func(ctx context.Context, poll *scanitv1.PollJobsResponse) (scanitv1connect.CollectorServiceClient, error) {
		now := time.Now()
		mayRenew := !now.Before(nextRenewTry)
		if mayRenew && id.RenewWanted(now, poll) {
			nextRenewTry = now.Add(15 * time.Minute)
		}
		newID, renewed, err := id.FollowServer(ctx, stateDir, poll, clientOpts, now, mayRenew)
		if !slices.Equal(newID.TrustedCAs(), id.TrustedCAs()) {
			log.Info("trust store updated from the server's CA bundle", "trusted_ca_sha256", newID.TrustedCAs())
		}
		if newID == id {
			return nil, err
		}
		newClient, newHC, cerr := newID.Client(clientOpts)
		if cerr != nil {
			return nil, cerr
		}
		old := hc
		id, hc = newID, newHC
		old.CloseIdleConnections()
		if exp, err := newID.CertificateExpiry(); err == nil && renewed {
			log.Info("collector certificate renewed", "not_after", exp.UTC().Format(time.RFC3339))
		}
		return newClient, err
	}
	pusher := agent.NewPusher(client, sp, log)
	col, err := agent.New(agent.Options{
		Client:            client,
		Pusher:            pusher,
		Adapters:          reg,
		LocalPolicy:       local,
		Modes:             modes,
		Journal:           agent.OpenJournal(filepath.Join(stateDir, "jobs.json"), log),
		Renew:             renew,
		TrustedCAs:        func() []string { return id.TrustedCAs() },
		Version:           version.Version,
		MaxConcurrentJobs: r.maxJobs,
		JobTimeout:        r.jobTimeout,
		BatchSize:         r.batchSize,
		Log:               log,
		Components:        ls.comps.Statuses,
		OnPolicy:          func(e *policy.Effective) { ls.policy.Store(e) },
		OnServerPolicy: func(p *scanitv1.Policy) {
			if err := saveServerPolicy(stateDir, p); err != nil {
				log.Warn("cannot record the server policy for `status`", "err", err)
			}
		},
	})
	if err != nil {
		return err
	}
	log.Info("connecting", "server", firstNonEmpty(r.server, id.State.Server), "collector_id", id.State.CollectorID,
		"name", id.State.Name, "modes", modeNames, "state_dir", stateDir)
	flowDone, err := startFlow(ctx, r, modes, pusher, ls, log)
	if err != nil {
		return err
	}
	sensorDone, err := startSensor(ctx, r, modes, stateDir, pusher, ls, log)
	if err != nil {
		return err
	}
	agentDone, err := startAgent(ctx, r, modes, pusher, ls, log)
	if err != nil {
		return err
	}
	followDone, err := startFollow(ctx, r, modes, pusher, ls, log)
	if err != nil {
		return err
	}
	statusDone := make(chan struct{})
	go func() {
		defer close(statusDone)
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			if err := saveStatus(stateDir, &ls.comps, pusher, sp); err != nil {
				log.Warn("cannot record the status for `status`", "err", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	err = col.Run(ctx)
	<-flowDone
	<-sensorDone
	<-agentDone
	<-followDone
	<-statusDone
	_ = saveStatus(stateDir, &ls.comps, pusher, sp)
	return err
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// importFiles runs every file source through its adapter into sink.
func importFiles(ctx context.Context, reg *adapter.Registry, files []fileSource, zone string, log *slog.Logger, sink adapter.Sink) error {
	for _, src := range files {
		ad, err := reg.ForFile(src.fileType)
		if err != nil {
			return err
		}
		in := &adapter.FileInput{Type: src.fileType, Name: src.path, Zone: zone, Options: src.options, Log: log}
		if src.options["path"] == "" {
			if fi, err := os.Stat(src.path); err != nil {
				return err
			} else if !fi.Mode().IsRegular() {
				return fmt.Errorf("%s is not a regular file", src.path)
			}
			f, err := os.Open(src.path)
			if err != nil {
				return err
			}
			in.R = f
			defer func() { _ = f.Close() }()
		}
		err = ad.Import(ctx, in, sink)
		if err != nil {
			return fmt.Errorf("%s: %w", src.path, err)
		}
	}
	return nil
}

func (c *commands) runImport(ctx context.Context, env Env) error {
	im := &c.imp
	log, err := im.logger(env.Stderr)
	if err != nil {
		return err
	}
	files := im.files()
	if im.bundlePath == "" && len(files) == 0 && !im.replay {
		return errors.New("nothing to import: give --bundle, --nmap-xml, --devices-csv, --links-csv, --snmpwalk, --flows-csv, --pcap, --zeek-logs, --access-log or --replay")
	}
	stateDir, err := im.resolveStateDir()
	if err != nil {
		return err
	}
	id, err := identity.Load(stateDir)
	if err != nil {
		return err
	}
	if modes, err := identity.ParseModes(strings.Join(id.State.Modes, ",")); err != nil {
		return fmt.Errorf("enrolled modes: %w", err)
	} else if err := identity.RequireMode(modes, scanitv1.CollectorMode_COLLECTOR_MODE_IMPORT, "import"); err != nil {
		return err
	}
	if im.insecure {
		insecureWarning(log)
	}
	client, hc, err := id.Client(identity.ClientOptions{Server: im.server, InsecureSkipVerify: im.insecure})
	if err != nil {
		return err
	}
	defer hc.CloseIdleConnections()
	// The import has its own spool (the one of `run` belongs to the running
	// collector): if the server cannot be reached, what was read is kept
	// there and delivered by the next import or by `import --replay`.
	sp, err := spool.Open(filepath.Join(stateDir, "import-spool"), spool.DefaultMaxBytes, log)
	if err != nil {
		return err
	}
	pusher := agent.NewPusher(client, sp, log)
	if sp.Len() > 0 {
		n, err := pusher.Replay(ctx)
		if err != nil {
			log.Warn("batches from an earlier import are still waiting", "delivered", n, "waiting", sp.Len(), "err", err)
		}
	}
	batchSize := min(max(im.batchSize, 1), agent.MaxBatchSize)
	ledger := openLedger(stateDir)
	var keys []string // deterministic keys of this import
	type repeat struct {
		name string
		at   time.Time
	}
	var repeats []repeat
	note := func(name, key string) {
		keys = append(keys, key)
		if at, ok := ledger.seen(key); ok {
			repeats = append(repeats, repeat{name, at})
		}
	}

	var emitted, dropped uint64
	if im.bundlePath != "" {
		bf, err := bundle.Open(im.bundlePath)
		if err != nil {
			return err
		}
		defer func() { _ = bf.Close() }()
		zone := firstNonEmpty(im.zone, bf.Header.Zone)
		log.Info("bundle verified", "file", im.bundlePath, "sha256", bf.Digest, "created_at", bf.Header.CreatedAt,
			"collector", bf.Header.CollectorName, "zone", zone, "sources", bf.Header.Sources)
		// Batch ids derive from the bundle digest: pushing the same bundle
		// twice is a no-op on the server.
		key := strings.Join([]string{"bundle", bf.Digest, id.State.CollectorID, zone, strconv.Itoa(batchSize)}, "|")
		note(im.bundlePath, key)
		st := agent.NewStream(pusher, agent.StreamOptions{Zone: zone, BatchSize: batchSize, DeterministicKey: key})
		for {
			o, err := bf.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return err
			}
			if err := st.Emit(ctx, o); err != nil {
				return err
			}
		}
		if err := st.Close(ctx); err != nil {
			return err
		}
		e, d := st.Counts()
		emitted, dropped = emitted+e, dropped+d
	}
	flowAgg, err := im.aggConfig()
	if err != nil {
		return err
	}
	sensorSet, err := im.settings(log)
	if err != nil {
		return err
	}
	accessOpts, err := im.options()
	if err != nil {
		return err
	}
	if _, err := parseLogSpecs(im.accessLog); err != nil {
		return fmt.Errorf("--access-log: %w", err)
	}
	table, err := im.table()
	if err != nil {
		return err
	}
	sensorSet.cfg.Annotate = table.Annotate
	reg := (&engine{snmpContact: im.snmpContact, flowAgg: flowAgg, sensor: sensorSet, access: accessOpts, annotate: table.Annotate}).registry(nil, false)
	for _, src := range files {
		// Batch ids derive from the file content, the collector and the
		// options that change the result, so that importing the same file
		// again changes nothing on the server.
		digest, err := sourceDigest(src.path)
		if err != nil {
			return err
		}
		key := strings.Join([]string{
			src.fileType, digest, id.State.CollectorID, im.zone, src.options["target"],
			strconv.FormatBool(im.snmpContact), strconv.Itoa(batchSize), im.key(),
		}, "|")
		note(src.path, key)
		st := agent.NewStream(pusher, agent.StreamOptions{Zone: im.zone, BatchSize: batchSize, DeterministicKey: key})
		importErr := importFiles(ctx, reg, []fileSource{src}, im.zone, log, st)
		// What was read before an error is still delivered.
		closeErr := st.Close(ctx)
		e, d := st.Counts()
		emitted, dropped = emitted+e, dropped+d
		if importErr != nil {
			return importErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	if sp.Len() > 0 {
		// A push failed along the way and later batches queued behind it.
		if _, err := pusher.Replay(ctx); err != nil {
			log.Warn("server not reachable", "err", err)
		}
	}
	pushed, _, rejected := pusher.Stats()
	dupBatches, dupObs, ackBatches := pusher.Duplicates()
	switch {
	case ackBatches > 0 && dupBatches == ackBatches && sp.Len() == 0:
		// The server says so: every batch was already stored.
		_, _ = fmt.Fprintf(env.Stdout, "already imported: the server already holds every batch of this import; nothing changed (%d observations read)\n", emitted)
	case dupBatches > 0:
		_, _ = fmt.Fprintf(env.Stdout, "imported: %d observations read, %d accepted by the server, %d rejected by the server, %d dropped by hygiene\n",
			emitted, pushed-min(pushed, dupObs), rejected, dropped)
		_, _ = fmt.Fprintf(env.Stdout, "already imported: %d of %d batches (%d observations) were already held by the server\n", dupBatches, ackBatches, dupObs)
	case sp.Len() > 0 && len(repeats) > 0 && len(repeats) == len(keys):
		// Offline fallback: the local record of completed imports.
		_, _ = fmt.Fprintf(env.Stdout, "already imported earlier from this collector (local record of %s); the server could not be reached to confirm\n",
			repeats[0].at.Local().Format(time.RFC3339))
	default:
		_, _ = fmt.Fprintf(env.Stdout, "imported: %d observations read, %d accepted by the server, %d rejected by the server, %d dropped by hygiene\n",
			emitted, pushed, rejected, dropped)
	}
	if sp.Len() == 0 {
		// Everything reached the server: remember these imports.
		now := time.Now()
		for _, k := range keys {
			if _, ok := ledger.seen(k); !ok {
				ledger.record(k, now)
			}
		}
		if err := ledger.save(); err != nil {
			log.Warn("cannot record the import", "err", err)
		}
	}
	if q := pusher.Quarantined(); q > 0 {
		_, _ = fmt.Fprintf(env.Stdout, "quarantined: %d of the accepted observations are kept as evidence but not applied until an operator reviews them (review queue in the UI)\n", q)
	}
	if n := sp.Len(); n > 0 {
		_, _ = fmt.Fprintf(env.Stdout, "the server could not be reached: %d batch(es) are saved in %s; run `scanit-collector import --replay` to deliver them\n",
			n, filepath.Join(stateDir, "import-spool"))
	}
	return nil
}

// fileDigest returns the hex SHA-256 of a file.
func fileDigest(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec // G304: a file the operator asked to import
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// bundleSink applies hygiene and writes to a bundle.
type bundleSink struct {
	w       *bundle.FileWriter
	zone    string
	dropped uint64
}

func (b *bundleSink) Emit(ctx context.Context, o *scanitv1.Observation) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !hygiene.Sanitize(o, time.Now()) {
		b.dropped++
		return nil
	}
	if o.GetZone() == "" {
		o.Zone = b.zone
	}
	return b.w.Write(o)
}

func (c *commands) runBundle(ctx context.Context, env Env) error {
	b := &c.bundle
	log, err := b.logger(env.Stderr)
	if err != nil {
		return err
	}
	if b.out == "" {
		return errors.New("--out is required")
	}
	files, jobs := b.files(), b.jobs()
	if b.connections != 0 && (!b.hostInventory || b.connections < 0 || b.connections > 24*time.Hour) {
		return errors.New("--connections needs --host-inventory and a duration between 1s and 24h")
	}
	if len(files) == 0 && len(jobs) == 0 {
		return errors.New("nothing to collect: give --nmap-targets, --snmp-targets, --host-inventory or a file to convert")
	}
	local, err := b.localPolicy()
	if err != nil {
		return err
	}
	eff := policy.Offline(local)
	var enrolled *identity.Identity
	if stateDir, err := b.resolveStateDir(); err == nil {
		enrolled, _ = identity.Load(stateDir)
	}
	agentMode := false
	if enrolled != nil {
		// An enrolled collector only collects what its modes allow, offline
		// too: the bundle will be imported under its identity.
		modes, err := identity.ParseModes(strings.Join(enrolled.State.Modes, ","))
		if err != nil {
			return fmt.Errorf("enrolled modes: %w", err)
		}
		agentMode = hasMode(modes, scanitv1.CollectorMode_COLLECTOR_MODE_AGENT)
		for _, job := range jobs {
			if err := identity.RequireMode(modes, identity.ModeForJob(job.GetKind()), job.GetKind().String()+" job"); err != nil {
				return err
			}
		}
		if len(files) > 0 {
			if err := identity.RequireMode(modes, scanitv1.CollectorMode_COLLECTOR_MODE_IMPORT, "converting files"); err != nil {
				return err
			}
		}
	}
	if b.flowAgg, err = b.aggConfig(); err != nil {
		return err
	}
	if b.sensor, err = b.settings(log); err != nil {
		return err
	}
	if b.access, err = b.options(); err != nil {
		return err
	}
	if _, err := parseLogSpecs(b.accessLog); err != nil {
		return fmt.Errorf("--access-log: %w", err)
	}
	table, err := b.table()
	if err != nil {
		return err
	}
	b.annotate = table.Annotate
	b.sensor.cfg.Annotate = table.Annotate
	// A host inventory in a bundle always carries the agent id: the one-shot
	// mode runs on machines that are never enrolled.
	b.engine.agentIDFile = b.sources.agentIDFile
	reg := b.registry(log, agentMode || b.hostInventory)

	// Check every job before anything is sent or written.
	type planned struct {
		job      *scanitv1.Job
		decision policy.Decision
		ad       adapter.Adapter
	}
	var plan []planned
	for _, job := range jobs {
		d := eff.CheckJob(job)
		if !d.Allowed {
			return fmt.Errorf("%s REJECTED by the local safety policy: %s", job.GetKind(), d.Reason)
		}
		ad, err := reg.ForJob(job.GetKind())
		if err != nil {
			return err
		}
		plan = append(plan, planned{job, d, ad})
	}

	hdr := bundle.Header{ToolVersion: version.Version, Zone: b.zone}
	if id := enrolled; id != nil {
		hdr.CollectorID, hdr.CollectorName, hdr.Site = id.State.CollectorID, id.State.Name, id.State.Site
		if hdr.Zone == "" {
			hdr.Zone = id.State.Zone
		}
	}
	if hdr.CollectorName == "" {
		if h, err := os.Hostname(); err == nil {
			hdr.CollectorName = hygiene.CleanString(h, 64)
		}
	}
	for _, f := range files {
		hdr.Sources = append(hdr.Sources, f.fileType)
	}
	for _, p := range plan {
		hdr.Sources = append(hdr.Sources, p.ad.Name())
	}

	w, err := bundle.Create(b.out, hdr)
	if err != nil {
		return err
	}
	sink := &bundleSink{w: w, zone: b.zone}
	fail := func(err error) error {
		w.Abort()
		return err
	}
	if err := importFiles(ctx, reg, files, b.zone, log, sink); err != nil {
		return fail(err)
	}
	for _, p := range plan {
		runCtx, cancel := context.WithTimeout(ctx, b.jobTimeout)
		err := p.ad.Run(runCtx, &adapter.JobRequest{Job: p.job, Targets: p.decision.Targets, Policy: eff, Log: log}, sink)
		cancel()
		if err != nil {
			return fail(err)
		}
	}
	if b.connections > 0 {
		if err := bundleConnections(ctx, b.connections, b.annotate, log, sink); err != nil {
			return fail(err)
		}
	}
	count := w.Count()
	if err := w.Close(); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(env.Stdout, "wrote %s: %d observations (%d dropped by hygiene)\n", b.out, count, sink.dropped)
	return nil
}

func hasMode(modes []scanitv1.CollectorMode, want scanitv1.CollectorMode) bool {
	for _, m := range modes {
		if m == want {
			return true
		}
	}
	return false
}

// flowOpts are the flags that shape flow aggregation, live or from a file.
type flowOpts struct {
	localSubnets  string
	keepMulticast bool
	maxConvs      int
}

func (o *flowOpts) registerFlow(fs *flag.FlagSet) {
	fs.StringVar(&o.localSubnets, "flow-local-subnets", "", "comma-separated subnets directly attached to the flow exporters; MAC addresses from flow records are only trusted inside them")
	fs.BoolVar(&o.keepMulticast, "flow-keep-multicast", false, "keep conversations to multicast and broadcast addresses (dropped as noise by default)")
	fs.IntVar(&o.maxConvs, "flow-max-conversations", flow.DefaultMaxConversations, "conversations kept per one-minute bucket; beyond it the smallest are folded into a logged counter")
}

func (o *flowOpts) aggConfig() (flow.AggConfig, error) {
	subnets, err := flow.ParsePrefixes(o.localSubnets)
	if err != nil {
		return flow.AggConfig{}, fmt.Errorf("--flow-local-subnets: %w", err)
	}
	return flow.AggConfig{MaxConversations: o.maxConvs, KeepMulticast: o.keepMulticast, LocalSubnets: subnets}, nil
}

// startFlow starts the flow receiver when --flow-listen is set. The channel
// it returns is closed once the receiver has stopped and flushed.
func startFlow(ctx context.Context, r *runFlags, modes []scanitv1.CollectorMode, pusher *agent.Pusher, ls *liveState, log *slog.Logger) (<-chan struct{}, error) {
	done := make(chan struct{})
	if r.flowListen != "" {
		if err := identity.RequireMode(modes, scanitv1.CollectorMode_COLLECTOR_MODE_FLOW, "the flow receiver (--flow-listen)"); err != nil {
			close(done)
			return done, err
		}
	}
	agg, err := r.aggConfig()
	if err != nil {
		close(done)
		return done, err
	}
	if r.flowRecordSkew < 0 || r.flowRecordSkew > flow.MaxRecordTimeSkew {
		close(done)
		return done, fmt.Errorf("--flow-record-time-skew must be between 0 and %s", flow.MaxRecordTimeSkew)
	}
	agg.RecordTimeSkew = r.flowRecordSkew
	agg.Annotate = ls.table.Annotate
	if agg.ExporterSubnets, err = parseExporterSubnets(r.flowExporterSubnets); err != nil {
		close(done)
		return done, fmt.Errorf("--flow-exporter-subnets: %w", err)
	}
	exporters, err := flow.ParsePrefixes(r.flowExporters)
	if err != nil {
		close(done)
		return done, fmt.Errorf("--flow-exporters: %w", err)
	}
	rcv, err := flow.NewReceiver(flow.Config{
		Listen: splitCSV(r.flowListen), Exporters: exporters, DefaultSampling: uint64(r.flowSampling), Agg: agg, Log: log,
	})
	if err != nil {
		close(done)
		return done, err
	}
	if !rcv.Enabled() {
		close(done)
		return done, nil
	}
	if err := rcv.Start(ctx); err != nil {
		close(done)
		return done, err
	}
	comp := health.New("flow", nil)
	comp.Set(true, "listening on "+strings.Join(rcv.Addrs(), ","))
	ls.comps.Add(comp)
	stream := agent.NewStream(pusher, agent.StreamOptions{BatchSize: r.batchSize})
	go func() {
		defer close(done)
		rcv.Run(ctx, stream, func(c context.Context) {
			st := rcv.Stats()
			comp.SetCount(st.Aggregator.Emitted)
			comp.Set(true, fmt.Sprintf("listening on %s; %d datagrams, %d not allowed, %d decode errors", strings.Join(st.ListeningAddrs, ","), st.Datagrams, st.NotAllowed, st.DecodeErrors))
			// While shutting down the network is not tried: the last
			// buckets go to the spool and are delivered at the next start.
			if err := stream.Flush(c, ctx.Err() != nil); err != nil {
				log.Warn("flow conversations could not be pushed or spooled", "err", err)
			}
		})
		s := rcv.Stats()
		log.Info("flow receiver stopped", "datagrams", s.Datagrams, "records", s.Records, "conversations_emitted", s.Aggregator.Emitted)
	}()
	return done, nil
}

// runFlags are the flags of `run`.
type runFlags struct {
	common
	engine
	flowOpts
	server, modes, spoolDir string
	spoolMaxMB              int
	maxJobs, batchSize      int
	insecure                bool
	flowListen              string
	flowExporters           string
	flowSampling            uint
	flowRecordSkew          time.Duration
	flowExporterSubnets     string
	sensorOpts
	sensorLive
	agentFlags
	accessOpts
	followLog string
}
