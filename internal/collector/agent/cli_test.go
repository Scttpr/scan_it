package agent_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/cli"
)

func runCLI(t *testing.T, env map[string]string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := cli.Main(context.Background(), args, cli.Env{Stdout: &out, Stderr: &errb, Getenv: func(k string) string { return env[k] }})
	return code, out.String(), errb.String()
}

// TestCLIEnrolAndImport drives the command line against the fake server:
// enrolment, idempotent file import, and the import spool.
func TestCLIEnrolAndImport(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	state := filepath.Join(t.TempDir(), "state")
	code, out, errOut := runCLI(t, map[string]string{"SCANIT_TOKEN": "one-time-token"},
		"enroll", "--server", f.url(), "--ca-fingerprint", "sha256:"+fingerprint(f.caCert), "--state-dir", state, "--name", "cli-test", "--modes", "scan,netgear,import")
	if code != 0 || !strings.Contains(out, "enrolled as cli-test") {
		t.Fatalf("enroll: %d %q %q", code, out, errOut)
	}
	if strings.Contains(out+errOut, "one-time-token") {
		t.Error("the token was printed")
	}

	nmapXML := filepath.Join("..", "nmap", "testdata", "lan_os_detection.xml")
	devices := filepath.Join("..", "csvimport", "testdata", "devices_simple.csv")
	walk := filepath.Join("..", "snmp", "testdata", "netgear_gs724t.walk")
	args := []string{"import", "--state-dir", state, "--log-level", "error",
		"--nmap-xml", nmapXML, "--devices-csv", devices, "--snmpwalk", walk, "--snmp-target", "10.10.1.2"}

	code, out, errOut = runCLI(t, nil, args...)
	if code != 0 || !strings.Contains(out, "16 observations read, 16 accepted") {
		t.Fatalf("import: %d %q %q", code, out, errOut)
	}
	f.mu.Lock()
	firstIDs := len(f.batches)
	f.mu.Unlock()
	if firstIDs != 3 { // one batch per file
		t.Fatalf("batches = %d", firstIDs)
	}

	// The same files again: the same batch ids, nothing new on the server.
	if code, out, _ = runCLI(t, nil, args...); code != 0 || !strings.Contains(out, "already imported: the server already holds every batch") || strings.Contains(out, "accepted") {
		t.Fatalf("second import: %d %q", code, out)
	}
	f.mu.Lock()
	if len(f.batches) != 3 {
		t.Errorf("batches after importing the same files twice = %d, want 3", len(f.batches))
	}
	for id, n := range f.pushAttempts {
		if n != 2 {
			t.Errorf("batch %s pushed %d times, want 2 with the same id", id, n)
		}
	}
	f.mu.Unlock()
	if n := len(f.observations()); n != 16 {
		t.Errorf("observations stored = %d, want 16", n)
	}

	// A different option gives different facts, hence different batch ids.
	if code, _, _ = runCLI(t, nil, "import", "--state-dir", state, "--log-level", "error", "--snmpwalk", walk, "--snmp-target", "10.10.1.99"); code != 0 {
		t.Fatal("import with another target failed")
	}
	if n := len(f.observations()); n != 25 {
		t.Errorf("observations stored = %d, want 25", n)
	}

	// Server down: the import is saved, not lost and not an error.
	f.set(func() { f.pushErr = connect.NewError(connect.CodeUnavailable, errors.New("down")) })
	links := filepath.Join("..", "csvimport", "testdata", "links.csv")
	code, out, _ = runCLI(t, nil, "import", "--state-dir", state, "--log-level", "error", "--links-csv", links)
	if code != 0 || !strings.Contains(out, "0 accepted") || !strings.Contains(out, "1 batch(es) are saved") || !strings.Contains(out, "import --replay") {
		t.Fatalf("import while down: %d %q", code, out)
	}
	f.set(func() { f.pushErr = nil })
	code, out, _ = runCLI(t, nil, "import", "--state-dir", state, "--log-level", "error", "--replay")
	if code != 0 || strings.Contains(out, "saved") {
		t.Fatalf("replay: %d %q", code, out)
	}
	// The replayed batches are on the server: it says so for a repeat.
	if code, out, _ = runCLI(t, nil, "import", "--state-dir", state, "--log-level", "error", "--links-csv", links); code != 0 || !strings.Contains(out, "server already holds every batch") {
		t.Errorf("import after replay: %d %q", code, out)
	}
	// Offline, a repeat of a delivered import is recognised from the local
	// record, and said to be unconfirmed.
	f.set(func() { f.pushErr = connect.NewError(connect.CodeUnavailable, errors.New("down")) })
	if code, out, _ = runCLI(t, nil, "import", "--state-dir", state, "--log-level", "error", "--links-csv", links); code != 0 || !strings.Contains(out, "local record") {
		t.Errorf("offline repeat: %d %q", code, out)
	}
	f.set(func() { f.pushErr = nil })
	if n := len(f.observations()); n != 28 {
		t.Errorf("observations stored after replay = %d, want 28", n)
	}
}

// TestCLISensorImport imports recorded Zeek logs (no Zeek needed), shows
// what the server quarantined, and, with SCANIT_LIVE_ZEEK=1, runs a real
// `zeek -r` through `import --pcap` end to end.
func TestCLISensorImport(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	state := filepath.Join(t.TempDir(), "state")
	if code, out, errOut := runCLI(t, map[string]string{"SCANIT_TOKEN": "one-time-token"},
		"enroll", "--server", f.url(), "--ca-fingerprint", "sha256:"+fingerprint(f.caCert), "--state-dir", state, "--name", "sensor-test",
		"--modes", "sensor,import"); code != 0 {
		t.Fatalf("enroll: %d %q %q", code, out, errOut)
	}
	logs := filepath.Join("..", "sensor", "testdata", "zeek", "modbus_synthetic")
	f.set(func() { f.quarantine = 2 })
	code, out, errOut := runCLI(t, nil, "import", "--state-dir", state, "--log-level", "error", "--zeek-logs", logs, "--pcap-shift-to-now")
	if code != 0 || !strings.Contains(out, "quarantined: 2 of the accepted observations") {
		t.Fatalf("import --zeek-logs: %d %q %q", code, out, errOut)
	}
	f.set(func() { f.quarantine = 0 })
	checkModbus(t, f.observations())

	// Without Zeek, a capture cannot be imported, and the message says why.
	code, _, errOut = runCLI(t, nil, "import", "--state-dir", state, "--log-level", "error",
		"--pcap", filepath.Join("..", "sensor", "testdata", "modbus_ident_synthetic.pcap"), "--zeek-path", filepath.Join(t.TempDir(), "zeek"))
	if code == 0 || !strings.Contains(errOut, "zeek is not installed") {
		t.Errorf("import --pcap without zeek: %d %q", code, errOut)
	}

	if os.Getenv("SCANIT_LIVE_ZEEK") != "1" {
		t.Log("set SCANIT_LIVE_ZEEK=1 (with zeek in PATH or SCANIT_ZEEK) to run real Zeek on a capture")
		return
	}
	before := len(f.observations())
	args := []string{"import", "--state-dir", state, "--log-level", "info", "--pcap-shift-to-now", "--sensor-local-subnets", "192.0.2.0/24"}
	if z := os.Getenv("SCANIT_ZEEK"); z != "" {
		args = append(args, "--zeek-path", z)
	}
	pcaps := []string{filepath.Join("..", "sensor", "testdata", "modbus_ident_synthetic.pcap")}
	if extra := os.Getenv("SCANIT_LIVE_PCAPS"); extra != "" {
		pcaps = append(pcaps, strings.Split(extra, ",")...)
	}
	for _, p := range pcaps {
		code, out, errOut = runCLI(t, nil, append(args, "--pcap", p)...)
		t.Logf("import --pcap %s: %s%s", p, out, errOut)
		if code != 0 {
			t.Fatalf("import --pcap %s failed: %d", p, code)
		}
	}
	checkModbus(t, f.observations()[before:])
}

// checkModbus verifies what the synthetic Modbus capture must yield.
func checkModbus(t *testing.T, obs []*scanitv1.Observation) {
	t.Helper()
	decoded, identity, writes := false, false, false
	for _, o := range obs {
		if c := o.GetConversation(); c != nil && c.GetAppProto() == "modbus" && c.GetAppProtoDecoded() && c.GetDstPort() == 502 &&
			o.GetSource() == scanitv1.Source_SOURCE_ZEEK {
			decoded = true
			if c.GetWritesObserved() && c.GetSrc().GetIdentifiers()[0].GetValue() == "192.0.2.20" {
				writes = true
			}
		}
		for _, a := range o.GetDevice().GetAttributes() {
			switch {
			case a.GetKey() == "modbus.vendor" && a.GetValue() == "Example Automation":
				identity = true
			}
		}
	}
	if !decoded || !identity || !writes {
		t.Errorf("decoded modbus conversation %v, passive identity %v, writes observed %v (from %d observations)", decoded, identity, writes, len(obs))
	}
}

// F-28: the flow receiver, the sensor and imports refuse to start when the
// collector was not enrolled with their mode, and --modes cannot add one.
func TestCLIModesEnforced(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	state := filepath.Join(t.TempDir(), "state")
	if code, out, errOut := runCLI(t, map[string]string{"SCANIT_TOKEN": "one-time-token"},
		"enroll", "--server", f.url(), "--ca-fingerprint", "sha256:"+fingerprint(f.caCert), "--state-dir", state, "--name", "modes",
		"--modes", "sensor"); code != 0 {
		t.Fatalf("enroll: %d %q %q", code, out, errOut)
	}
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"run", "--flow-listen", "127.0.0.1:12050", "--flow-exporters", "127.0.0.1"}, `needs the "flow" mode`},
		{[]string{"run", "--modes", "sensor,flow"}, `mode "flow" was not granted at enrolment`},
		{[]string{"import", "--zeek-logs", filepath.Join("..", "sensor", "testdata", "zeek", "dhcp")}, `needs the "import" mode`},
		{[]string{"bundle", "--out", filepath.Join(t.TempDir(), "b"), "--host-inventory"}, `needs the "agent" mode`},
	}
	for _, c := range cases {
		code, _, errOut := runCLI(t, nil, append(c.args, "--state-dir", state, "--log-level", "error")...)
		if code == 0 || !strings.Contains(errOut, c.want) {
			t.Errorf("%v: %d %q, want %q", c.args, code, errOut, c.want)
		}
	}
	// With the sensor mode, --sensor-logs starts and stops cleanly with the
	// context.
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	var out, errb bytes.Buffer
	code := cli.Main(ctx, []string{"run", "--state-dir", state, "--log-level", "error", "--sensor-logs", dir}, cli.Env{Stdout: &out, Stderr: &errb, Getenv: func(string) string { return "" }})
	if code != 0 || strings.Contains(errb.String(), "mode") {
		t.Errorf("sensor collector with --sensor-logs: %d %q", code, errb.String())
	}
}

// A read-only state directory fails loudly and at once, for run and import.
func TestCLIReadOnlyStateDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	f := newFakeServer(t, tls.VersionTLS13)
	state := filepath.Join(t.TempDir(), "state")
	if code, out, errOut := runCLI(t, map[string]string{"SCANIT_TOKEN": "one-time-token"},
		"enroll", "--server", f.url(), "--ca-fingerprint", "sha256:"+fingerprint(f.caCert), "--state-dir", state, "--name", "ro", "--modes", "scan,import"); code != 0 {
		t.Fatalf("enroll: %d %q %q", code, out, errOut)
	}
	if err := os.Chmod(state, 0o500); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(state, 0o700) }()
	for _, args := range [][]string{
		{"run", "--state-dir", state, "--log-level", "error"},
		{"import", "--state-dir", state, "--log-level", "error", "--devices-csv", filepath.Join("..", "csvimport", "testdata", "devices_simple.csv")},
	} {
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		var out, errb bytes.Buffer
		code := cli.Main(ctx, args, cli.Env{Stdout: &out, Stderr: &errb, Getenv: func(string) string { return "" }})
		cancel()
		if code == 0 || !strings.Contains(errb.String(), "permission denied") || time.Since(start) > 5*time.Second {
			t.Errorf("%s with a read-only state directory: code %d after %s: %q", args[0], code, time.Since(start), errb.String())
		}
	}
}

// status reads the state directory; --online only makes a TLS handshake.
func TestCLIStatus(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	state := filepath.Join(t.TempDir(), "state")
	if code, out, errOut := runCLI(t, map[string]string{"SCANIT_TOKEN": "one-time-token"},
		"enroll", "--server", f.url(), "--ca-fingerprint", "sha256:"+fingerprint(f.caCert), "--state-dir", state, "--name", "st", "--modes", "scan,import"); code != 0 {
		t.Fatalf("enroll: %d %q %q", code, out, errOut)
	}
	code, out, errOut := runCLI(t, nil, "status", "--state-dir", state)
	for _, want := range []string{"collector:        st", "enrolled modes:   scan,import", "certificate:      expires", "no server policy received yet", "no status recorded", "spool:            0 batch(es)"} {
		if !strings.Contains(out, want) {
			t.Errorf("status lacks %q:\n%s%s", want, out, errOut)
		}
	}
	if code != 0 {
		t.Errorf("status exit %d", code)
	}
	polls := func() int { f.mu.Lock(); defer f.mu.Unlock(); return f.polls }
	before := polls()
	code, out, _ = runCLI(t, nil, "status", "--state-dir", state, "--online")
	if code != 0 || !strings.Contains(out, "OK: the server certificate verified") || polls() != before {
		t.Errorf("status --online: %d %q (polls %d -> %d: it must not poll)", code, out, before, polls())
	}
}

// F-44: when the server refuses a mode, the CLI shows what the token allows.
func TestCLIEnrolRefusedMode(t *testing.T) {
	f := newFakeServer(t, tls.VersionTLS13)
	f.tokenModes = []scanitv1.CollectorMode{scanitv1.CollectorMode_COLLECTOR_MODE_SCAN, scanitv1.CollectorMode_COLLECTOR_MODE_IMPORT}
	code, _, errOut := runCLI(t, map[string]string{"SCANIT_TOKEN": "one-time-token"},
		"enroll", "--server", f.url(), "--ca-fingerprint", "sha256:"+fingerprint(f.caCert), "--state-dir", filepath.Join(t.TempDir(), "s"), "--name", "m", "--modes", "agent")
	if code == 0 || !strings.Contains(errOut, "the token allows: scan, import") {
		t.Errorf("refused mode: %d %q", code, errOut)
	}
}
