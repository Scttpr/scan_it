package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/bundle"
	"scanit.local/scanit/internal/collector/identity"
)

func run(t *testing.T, env map[string]string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	getenv := func(k string) string { return env[k] }
	code = Main(context.Background(), args, Env{Stdout: &out, Stderr: &errb, Getenv: getenv})
	return code, out.String(), errb.String()
}

func readBundle(t *testing.T, path string) (bundle.Header, []*scanitv1.Observation) {
	t.Helper()
	f, err := bundle.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	var obs []*scanitv1.Observation
	for {
		o, err := f.Next()
		if errors.Is(err, io.EOF) {
			return f.Header, obs
		}
		if err != nil {
			t.Fatal(err)
		}
		obs = append(obs, o)
	}
}

func TestVersionAndUsage(t *testing.T) {
	code, out, _ := run(t, nil, "version")
	if code != 0 || !strings.HasPrefix(out, "scanit-collector ") || !strings.Contains(out, runtime.GOOS+"/"+runtime.GOARCH) {
		t.Errorf("version: %d %q", code, out)
	}
	if code, _, errOut := run(t, nil); code != 2 || !strings.Contains(errOut, "Commands:") {
		t.Errorf("no arguments: %d %q", code, errOut)
	}
	if code, _, errOut := run(t, nil, "scan"); code != 2 || !strings.Contains(errOut, `unknown command "scan"`) {
		t.Errorf("unknown command: %d %q", code, errOut)
	}
	for _, cmd := range []string{"enroll", "run", "import", "bundle"} {
		code, _, errOut := run(t, nil, cmd, "-h")
		if code != 0 || !strings.Contains(errOut, "Usage: scanit-collector "+cmd) || !strings.Contains(errOut, "-state-dir") {
			t.Errorf("%s -h: %d %q", cmd, code, errOut)
		}
	}
}

func TestNoInsecureFlagInReleaseBuilds(t *testing.T) {
	if identity.LabBuild {
		t.Skip("lab build")
	}
	for _, cmd := range []string{"enroll", "run", "import"} {
		code, _, errOut := run(t, nil, cmd, "--insecure-skip-verify")
		if code != 2 || !strings.Contains(errOut, "flag provided but not defined") {
			t.Errorf("%s accepted --insecure-skip-verify: %d %q", cmd, code, errOut)
		}
		_, _, help := run(t, nil, cmd, "-h")
		if strings.Contains(help, "insecure") {
			t.Errorf("%s help mentions an insecure switch", cmd)
		}
	}
	// Nor can the environment or a config file bring it back.
	cfg := filepath.Join(t.TempDir(), "c.json")
	_ = os.WriteFile(cfg, []byte(`{"insecure-skip-verify": true}`), 0o600)
	if code, _, errOut := run(t, nil, "run", "--config", cfg); code != 2 || !strings.Contains(errOut, "unknown key(s): insecure-skip-verify") {
		t.Errorf("config file: %d %q", code, errOut)
	}
}

func TestEnrollRequiresServerAuthentication(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	code, _, errOut := run(t, map[string]string{"SCANIT_TOKEN": "tok"}, "enroll", "--server", "https://127.0.0.1:1", "--state-dir", state, "--modes", "scan")
	if code != 1 || !strings.Contains(errOut, "--ca <file> or --ca-fingerprint") {
		t.Errorf("no trust: %d %q", code, errOut)
	}
	code, _, errOut = run(t, nil, "enroll", "--server", "https://127.0.0.1:1", "--state-dir", state, "--modes", "scan", "--ca-fingerprint", strings.Repeat("ab", 32))
	if code != 1 || !strings.Contains(errOut, "token is required: set SCANIT_TOKEN or give --token-file") {
		t.Errorf("no token: %d %q", code, errOut)
	}
	code, _, errOut = run(t, map[string]string{"SCANIT_TOKEN": "tok"}, "enroll", "--server", "http://127.0.0.1:1", "--state-dir", state, "--modes", "scan", "--ca-fingerprint", strings.Repeat("ab", 32))
	if code != 1 || !strings.Contains(errOut, "https://") {
		t.Errorf("http url: %d %q", code, errOut)
	}
	code, _, errOut = run(t, map[string]string{"SCANIT_TOKEN": "tok"}, "enroll", "--server", "https://127.0.0.1:1", "--state-dir", state, "--modes", "scan", "--ca-fingerprint", "1234")
	if code != 1 || !strings.Contains(errOut, "64 hex digits") {
		t.Errorf("bad fingerprint: %d %q", code, errOut)
	}
	if _, err := os.Stat(state); err == nil {
		t.Error("a failed enrolment left a state directory")
	}
	if code, _, errOut := run(t, nil, "run", "--state-dir", state); code != 1 || !strings.Contains(errOut, "enroll") {
		t.Errorf("run without enrolment: %d %q", code, errOut)
	}
}

func TestBundleFromFiles(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "site.scanitb")
	args := []string{
		"bundle", "--out", out, "--state-dir", filepath.Join(dir, "no-state"), "--zone", "ot-cell-1",
		"--nmap-xml", filepath.Join("..", "nmap", "testdata", "lan_os_detection.xml"),
		"--devices-csv", filepath.Join("..", "csvimport", "testdata", "devices_simple.csv"),
		"--links-csv", filepath.Join("..", "csvimport", "testdata", "links.csv"),
		"--snmpwalk", filepath.Join("..", "snmp", "testdata", "netgear_gs724t.walk"), "--snmp-target", "10.10.1.2",
	}
	code, stdout, stderr := run(t, nil, args...)
	if code != 0 {
		t.Fatalf("bundle: %d\n%s", code, stderr)
	}
	// 4 nmap hosts + 3 CSV devices + 3 links + 9 SNMP observations.
	if !strings.Contains(stdout, "19 observations (0 dropped by hygiene)") {
		t.Errorf("stdout = %q", stdout)
	}
	hdr, obs := readBundle(t, out)
	if len(obs) != 19 || hdr.Zone != "ot-cell-1" || strings.Join(hdr.Sources, ",") != "nmap-xml,devices-csv,links-csv,snmpwalk" || hdr.CollectorName == "" {
		t.Fatalf("header = %+v, observations = %d", hdr, len(obs))
	}
	sources := map[scanitv1.Source]int{}
	for _, o := range obs {
		sources[o.GetSource()]++
		// Rows of the CSV name their own zone; everything else gets --zone.
		if z := o.GetZone(); z != "ot-cell-1" && z != "office" {
			t.Errorf("zone = %q", z)
		}
		if o.GetObservedAt() == nil {
			t.Error("observation without a time")
		}
	}
	if sources[scanitv1.Source_SOURCE_NMAP] != 4 || sources[scanitv1.Source_SOURCE_IMPORT] != 6 || sources[scanitv1.Source_SOURCE_SNMP] != 1 ||
		sources[scanitv1.Source_SOURCE_LLDP] != 2 || sources[scanitv1.Source_SOURCE_MAC_TABLE] != 4 || sources[scanitv1.Source_SOURCE_ARP] != 2 {
		t.Errorf("sources = %v", sources)
	}
	// sysContact stays out unless asked for.
	for _, o := range obs {
		for _, a := range o.GetDevice().GetAttributes() {
			if a.GetKey() == "contact" && strings.Contains(a.GetValue(), "Dupont") {
				t.Error("sysContact collected without --snmp-collect-contact")
			}
		}
	}
	code, _, _ = run(t, nil, append(args, "--snmp-collect-contact")...)
	if code != 0 {
		t.Fatal("bundle with contact failed")
	}
	_, obs = readBundle(t, out)
	found := false
	for _, o := range obs {
		for _, a := range o.GetDevice().GetAttributes() {
			found = found || (a.GetKey() == "contact" && strings.Contains(a.GetValue(), "Dupont"))
		}
	}
	if !found {
		t.Error("--snmp-collect-contact had no effect")
	}
}

func TestBundleLiveNeedsLocalPolicy(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "x.scanitb")
	state := filepath.Join(dir, "no-state")
	// No policy file: refused before nmap is even looked for.
	code, _, stderr := run(t, nil, "bundle", "--out", out, "--state-dir", state, "--nmap-targets", "127.0.0.1")
	if code != 1 || !strings.Contains(stderr, "REJECTED by the local safety policy") || !strings.Contains(stderr, "no local policy file") {
		t.Errorf("no policy: %d %q", code, stderr)
	}
	pol := filepath.Join(dir, "policy.json")
	_ = os.WriteFile(pol, []byte(`{"allowed_cidrs": ["127.0.0.1/32"]}`), 0o600)
	for _, target := range []string{"127.0.0.2", "127.0.0.0/8", "localhost", "127.0.0.1,10.0.0.1", "127.0.0.1-5"} {
		code, _, stderr = run(t, nil, "bundle", "--out", out, "--state-dir", state, "--policy", pol, "--nmap-targets", target)
		if code != 1 || !strings.Contains(stderr, "REJECTED") {
			t.Errorf("target %q: %d %q", target, code, stderr)
		}
	}
	code, _, stderr = run(t, nil, "bundle", "--out", out, "--state-dir", state, "--policy", pol, "--snmp-targets", "127.0.0.1", "--snmp-credential", "Bad Ref")
	if code != 1 || !strings.Contains(stderr, "credential_ref") {
		t.Errorf("bad credential ref: %d %q", code, stderr)
	}
	_ = os.WriteFile(pol, []byte(`{"allowed_cidrs": ["127.0.0.1/32"], "typo_field": 1}`), 0o600)
	code, _, stderr = run(t, nil, "bundle", "--out", out, "--state-dir", state, "--policy", pol, "--nmap-targets", "127.0.0.1")
	if code != 1 || !strings.Contains(stderr, "local policy") {
		t.Errorf("policy with a typo: %d %q", code, stderr)
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("a rejected bundle left a file")
	}
	if code, _, stderr := run(t, nil, "bundle", "--out", out, "--state-dir", state); code != 1 || !strings.Contains(stderr, "nothing to collect") {
		t.Errorf("nothing to do: %d %q", code, stderr)
	}
	if code, _, stderr := run(t, nil, "bundle", "--host-inventory"); code != 1 || !strings.Contains(stderr, "--out is required") {
		t.Errorf("no --out: %d %q", code, stderr)
	}
	// A relative nmap path is refused rather than resolved at run time.
	_ = os.WriteFile(pol, []byte(`{"allowed_cidrs": ["127.0.0.1/32"]}`), 0o600)
	code, _, stderr = run(t, nil, "bundle", "--out", out, "--state-dir", state, "--policy", pol, "--nmap-targets", "127.0.0.1", "--nmap-path", "nmap")
	if code != 1 || !strings.Contains(stderr, "must be absolute") {
		t.Errorf("relative nmap path: %d %q", code, stderr)
	}
}

func TestBundleHostInventory(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	out := filepath.Join(t.TempDir(), "host.scanitb")
	// No policy needed: nothing is sent on the network.
	code, stdout, stderr := run(t, nil, "bundle", "--out", out, "--state-dir", filepath.Join(t.TempDir(), "none"), "--host-inventory")
	if code != 0 || !strings.Contains(stdout, "1 observations") {
		t.Fatalf("host inventory: %d %q %q", code, stdout, stderr)
	}
	_, obs := readBundle(t, out)
	if len(obs) != 1 || obs[0].GetSource() != scanitv1.Source_SOURCE_AGENT {
		t.Fatalf("obs = %v", obs)
	}
	// The one-shot bundle describes a never-enrolled host: it carries the
	// agent id (from /etc/machine-id; without one, --agent-id-file).
	if mid, err := os.ReadFile("/etc/machine-id"); err == nil && len(strings.TrimSpace(string(mid))) >= 16 {
		has := false
		for _, id := range obs[0].GetDevice().GetIdentifiers() {
			has = has || id.GetKind() == scanitv1.IdentifierKind_IDENTIFIER_KIND_AGENT_ID
		}
		if !has {
			t.Error("the one-shot host bundle lacks the agent id")
		}
	}
	for _, p := range obs[0].GetDevice().GetProcesses() {
		if p.GetUser() != "" {
			t.Errorf("user name %q in an offline bundle without allow_usernames", p.GetUser())
		}
	}
}

func TestImportNeedsEnrolment(t *testing.T) {
	state := filepath.Join(t.TempDir(), "none")
	if code, _, stderr := run(t, nil, "import", "--state-dir", state); code != 1 || !strings.Contains(stderr, "nothing to import") {
		t.Errorf("no input: %d %q", code, stderr)
	}
	code, _, stderr := run(t, nil, "import", "--state-dir", state, "--nmap-xml", filepath.Join("..", "nmap", "testdata", "ipv6.xml"))
	if code != 1 || !strings.Contains(stderr, "enroll") {
		t.Errorf("not enrolled: %d %q", code, stderr)
	}
}

// F-08: the token never comes from the command line.
func TestNoTokenFlag(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	code, _, errOut := run(t, nil, "enroll", "--server", "https://127.0.0.1:1", "--state-dir", state, "--modes", "scan", "--ca-fingerprint", strings.Repeat("ab", 32), "--token", "secret")
	if code != 2 || !strings.Contains(errOut, "flag provided but not defined: -token") {
		t.Errorf("--token accepted: %d %q", code, errOut)
	}
	_, _, help := run(t, nil, "enroll", "-h")
	if strings.Contains(help, "\n  -token string") {
		t.Errorf("help offers a --token flag:\n%s", help)
	}
	// A token in the config file is refused as an unknown key, too.
	cfg := filepath.Join(t.TempDir(), "c.json")
	_ = os.WriteFile(cfg, []byte(`{"token": "secret"}`), 0o600)
	if code, _, errOut := run(t, nil, "enroll", "--config", cfg, "--server", "https://127.0.0.1:1"); code != 2 || !strings.Contains(errOut, "unknown key(s): token") {
		t.Errorf("token in the config file: %d %q", code, errOut)
	}
	// From a file: the token is read (the attempt then fails on the network,
	// not on a missing token) and never echoed.
	tokenFile := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(tokenFile, []byte("file-secret-token\n"), 0o600)
	code, out, errOut := run(t, nil, "enroll", "--server", "https://127.0.0.1:1", "--state-dir", state, "--modes", "scan", "--ca-fingerprint", strings.Repeat("ab", 32), "--token-file", tokenFile)
	if code != 1 || strings.Contains(errOut, "token is required") || strings.Contains(out+errOut, "file-secret-token") {
		t.Errorf("--token-file: %d %q %q", code, out, errOut)
	}
	// Without --ca or --ca-fingerprint enrolment is refused before anything is sent.
	code, _, errOut = run(t, map[string]string{"SCANIT_TOKEN": "tok"}, "enroll", "--server", "https://127.0.0.1:1", "--state-dir", state, "--modes", "scan")
	if code != 1 || !strings.Contains(errOut, "--ca <file> or --ca-fingerprint") {
		t.Errorf("enrol without server authentication: %d %q", code, errOut)
	}
}

func TestBundleFlowsCSV(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "flows.scanitb")
	// The recorded file, re-dated to two hours ago so that the test does not
	// depend on the day it runs (buckets older than 400 days are dropped).
	raw, err := os.ReadFile(filepath.Join("..", "flow", "testdata", "nfdump.csv"))
	if err != nil {
		t.Fatal(err)
	}
	recent := time.Now().UTC().Add(-2 * time.Hour).Format("2006-01-02 15:")
	flows := filepath.Join(dir, "nfdump.csv")
	if err := os.WriteFile(flows, []byte(strings.ReplaceAll(string(raw), "2026-12-04 11:", recent)), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := run(t, nil, "bundle", "--out", out, "--state-dir", filepath.Join(dir, "none"),
		"--flows-csv", flows, "--flow-local-subnets", "10.20.1.0/24")
	if code != 0 || !strings.Contains(stdout, "4 observations") {
		t.Fatalf("bundle: %d %q %q", code, stdout, stderr)
	}
	hdr, obs := readBundle(t, out)
	if strings.Join(hdr.Sources, ",") != "flows-csv" || len(obs) != 4 {
		t.Fatalf("header = %+v, observations = %d", hdr, len(obs))
	}
	c := obs[0].GetConversation()
	if obs[0].GetSource() != scanitv1.Source_SOURCE_FLOW || c.GetAppProto() != "modbus" || c.GetBytesOut() != 7200 || c.GetBytesIn() != 9440 ||
		len(c.GetSrc().GetIdentifiers()) != 2 || c.GetSrc().GetIdentifiers()[1].GetValue() != "00:0e:8c:aa:01:01" {
		t.Errorf("first conversation = %v", c)
	}
	// Multicast is dropped by default and kept on request.
	code, stdout, _ = run(t, nil, "bundle", "--out", out, "--state-dir", filepath.Join(dir, "none"),
		"--flows-csv", flows, "--flow-keep-multicast")
	if code != 0 || !strings.Contains(stdout, "5 observations") {
		t.Fatalf("keep multicast: %d %q", code, stdout)
	}
	if code, _, stderr := run(t, nil, "bundle", "--out", out, "--flows-csv", "x.csv", "--flow-local-subnets", "not-a-cidr"); code != 1 || !strings.Contains(stderr, "--flow-local-subnets") {
		t.Errorf("bad subnets: %d %q", code, stderr)
	}
}

func TestRunFlowFlagsValidated(t *testing.T) {
	// Flow flags are checked even though `run` then stops for lack of an
	// enrolment; with one, a listen address without an allow-list is refused
	// (covered in package flow). Here: the flags exist and nothing listens
	// by default.
	_, _, help := run(t, nil, "run", "-h")
	for _, flagName := range []string{"-flow-listen", "-flow-exporters", "-flow-local-subnets", "-flow-keep-multicast", "-flow-max-conversations", "-flow-default-sampling"} {
		if !strings.Contains(help, flagName) {
			t.Errorf("run -h lacks %s", flagName)
		}
	}
	if !strings.Contains(help, "default: none, nothing listens") {
		t.Error("help does not say the receiver is off by default")
	}
}

func TestSensorFlags(t *testing.T) {
	_, _, help := run(t, nil, "run", "-h")
	for _, f := range []string{
		"-sensor-interface", "-sensor-logs", "-zeek-path", "-sensor-collect-domains", "-sensor-local-subnets",
		"-sensor-allow-addressed-interface", "-sensor-zeek-load", "-flow-record-time-skew", "-flow-exporter-subnets",
	} {
		if !strings.Contains(help, f) {
			t.Errorf("run -h lacks %s", f)
		}
	}
	for _, cmd := range []string{"import", "bundle"} {
		_, _, help = run(t, nil, cmd, "-h")
		for _, f := range []string{"-pcap", "-zeek-logs", "-pcap-shift-to-now", "-sensor-collect-domains"} {
			if !strings.Contains(help, f) {
				t.Errorf("%s -h lacks %s", cmd, f)
			}
		}
	}

	// bundle --zeek-logs works without Zeek; bundle --pcap says Zeek is missing.
	dir := t.TempDir()
	out := filepath.Join(dir, "b.scanit")
	logs := filepath.Join("..", "sensor", "testdata", "zeek", "dnp3_analog_output")
	code, stdout, stderr := run(t, nil, "bundle", "--out", out, "--state-dir", filepath.Join(dir, "none"), "--zeek-logs", logs, "--pcap-shift-to-now")
	if code != 0 || !strings.Contains(stdout, "observations") {
		t.Fatalf("bundle --zeek-logs: %d %q %q", code, stdout, stderr)
	}
	hdr, obs := readBundle(t, out)
	if len(obs) == 0 || !strings.Contains(strings.Join(hdr.Sources, ","), "zeek-logs") {
		t.Errorf("bundle: sources %v, %d observations", hdr.Sources, len(obs))
	}
	code, _, stderr = run(t, nil, "bundle", "--out", out, "--state-dir", filepath.Join(dir, "none"),
		"--pcap", filepath.Join("..", "sensor", "testdata", "modbus_ident_synthetic.pcap"), "--zeek-path", filepath.Join(dir, "nozeek"))
	if code != 1 || !strings.Contains(stderr, "zeek is not installed") {
		t.Errorf("bundle --pcap without zeek: %d %q", code, stderr)
	}
	if code, _, stderr = run(t, nil, "bundle", "--out", out, "--zeek-logs", logs, "--sensor-zeek-load", "relative.zeek"); code != 1 || !strings.Contains(stderr, "absolute") {
		t.Errorf("relative --sensor-zeek-load: %d %q", code, stderr)
	}
}

func TestParseExporterSubnets(t *testing.T) {
	m, err := parseExporterSubnets("10.0.0.1=10.1.0.0/24+10.1.1.0/24, 10.0.0.2=192.168.5.0/24")
	if err != nil || len(m) != 2 || len(m[netip.MustParseAddr("10.0.0.1")]) != 2 {
		t.Fatalf("%v %v", m, err)
	}
	for _, bad := range []string{"10.0.0.1", "x=10.0.0.0/8", "10.0.0.1=nope", "10.0.0.1="} {
		if _, err := parseExporterSubnets(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// Extra Zeek scripts and plugins run inside Zeek: a directory another user
// can write to is refused.
func TestSensorLoadPathMustBeTrusted(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("ACLs are not inspected on Windows")
	}
	open := filepath.Join(t.TempDir(), "pkg")
	if err := os.Mkdir(open, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o777); err != nil { //nolint:gosec // G302: the unsafe mode is the case under test
		t.Fatal(err)
	}
	logs := filepath.Join("..", "sensor", "testdata", "zeek", "dhcp")
	out := filepath.Join(t.TempDir(), "b")
	for _, flagName := range []string{"--sensor-zeek-load", "--sensor-zeek-plugin-dir"} {
		code, _, stderr := run(t, nil, "bundle", "--out", out, "--zeek-logs", logs, flagName, open)
		if code != 1 || !strings.Contains(stderr, "writable by group or others") && !strings.Contains(stderr, "must belong to root") {
			t.Errorf("%s on a world-writable directory: %d %q", flagName, code, stderr)
		}
	}
	if err := os.Chmod(open, 0o755); err != nil {
		t.Fatal(err)
	}
	// F-35: the collector user's own directory is refused too: only root
	// may decide what Zeek loads.
	if os.Geteuid() != 0 {
		if code, _, stderr := run(t, nil, "bundle", "--out", out, "--zeek-logs", logs, "--sensor-zeek-load", open); code != 1 || !strings.Contains(stderr, "must belong to root") {
			t.Errorf("a directory of the collector's user accepted: %d %q", code, stderr)
		}
	}
}

func TestPolicyCheck(t *testing.T) {
	dir := t.TempDir()
	pol := filepath.Join(dir, "p.json")
	if err := os.WriteFile(pol, []byte(`{"allowed_cidrs":["10.1.0.0/24"],"denied_cidrs":["10.1.0.200/32"],"max_packets_per_second":40}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := run(t, nil, "policy", "check", "--policy", pol, "--target", "10.1.0.5", "--state-dir", filepath.Join(dir, "none"))
	if code != 0 || !strings.Contains(out, "ALLOWED for 10.1.0.5/32") || !strings.Contains(out, "at most 40 packets per second") {
		t.Errorf("allowed target: %d %q", code, out)
	}
	code, out, _ = run(t, nil, "policy", "check", "--policy", pol, "--target", "10.1.0.200", "--state-dir", filepath.Join(dir, "none"))
	if code != 1 || !strings.Contains(out, "REFUSED") || !strings.Contains(out, "denied range") {
		t.Errorf("denied target: %d %q", code, out)
	}
	code, out, _ = run(t, nil, "policy", "check", "--policy", pol, "--target", "10.2.0.0/16", "--state-dir", filepath.Join(dir, "none"))
	if code != 1 || !strings.Contains(out, "not fully inside the local policy") {
		t.Errorf("outside target: %d %q", code, out)
	}
	passive := filepath.Join(dir, "passive.json")
	_ = os.WriteFile(passive, []byte(`{"passive_only":true,"allowed_cidrs":["10.1.0.0/24"]}`), 0o600)
	if code, out, _ = run(t, nil, "policy", "check", "--policy", passive, "--target", "10.1.0.5"); code != 1 || !strings.Contains(out, "passive_only") {
		t.Errorf("passive-only: %d %q", code, out)
	}
	if code, _, stderr := run(t, nil, "policy", "frobnicate"); code != 2 || !strings.Contains(stderr, "policy check") {
		t.Errorf("unknown policy subcommand: %d %q", code, stderr)
	}
	if code, _, stderr := run(t, nil, "status", "--state-dir", filepath.Join(dir, "none")); code != 1 || !strings.Contains(stderr, "not enrolled") {
		t.Errorf("status without enrolment: %d %q", code, stderr)
	}
}

// F-44: enrolment names its modes explicitly.
func TestEnrollRequiresModes(t *testing.T) {
	state := filepath.Join(t.TempDir(), "s")
	code, _, stderr := run(t, map[string]string{"SCANIT_TOKEN": "tok"}, "enroll", "--server", "https://127.0.0.1:1", "--state-dir", state, "--ca-fingerprint", strings.Repeat("ab", 32))
	if code == 0 || !strings.Contains(stderr, "--modes is required") || !strings.Contains(stderr, "netgear, flow, scan, sensor, agent, import") {
		t.Errorf("enroll without --modes: %d %q", code, stderr)
	}
	code, _, stderr = run(t, map[string]string{"SCANIT_TOKEN": "tok"}, "enroll", "--server", "https://127.0.0.1:1", "--state-dir", state, "--ca-fingerprint", strings.Repeat("ab", 32), "--modes", "scan,bogus")
	if code == 0 || !strings.Contains(stderr, `unknown mode "bogus"`) {
		t.Errorf("enroll with an unknown mode: %d %q", code, stderr)
	}
}

func TestSensorPrintPolicy(t *testing.T) {
	code, out, stderr := run(t, nil, "sensor", "print-policy")
	for _, want := range []string{"use_json = T", "scanit_conn_interim", "scanit_modbus_ident", "Log::disable_stream", "default_extract = F", "metrics_port = 0/unknown"} {
		if !strings.Contains(out, want) {
			t.Errorf("printed policy lacks %q (%d %q)", want, code, stderr)
		}
	}
	if strings.Contains(out, "default_rotation_interval") || strings.Contains(out, `"dns",`) {
		t.Error("a policy for a separate Zeek must not change its rotation, and keeps dns.log off by default")
	}
	_, out, _ = run(t, nil, "sensor", "print-policy", "--collect-domains", "--mac-logging")
	if !strings.Contains(out, `"dns",`) || !strings.Contains(out, "mac-logging") {
		t.Error("options not applied")
	}
	if code, _, _ := run(t, nil, "sensor", "print-policy", "--zeek-load", "relative.zeek"); code == 0 {
		t.Error("relative load path accepted")
	}
	if code, _, _ := run(t, nil, "sensor", "frob"); code != 2 {
		t.Error("unknown sensor subcommand accepted")
	}
}
