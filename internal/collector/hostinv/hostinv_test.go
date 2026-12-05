package hostinv

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/adapter"
	"scanit.local/scanit/internal/collector/hygiene"
	"scanit.local/scanit/internal/collector/policy"
)

var testNow = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

const machineID = "3f1c2a9d8b7e4f60a1b2c3d4e5f60718"

// procIPv4 prints an address the way /proc/net/tcp does on this machine.
func procIPv4(a, b, c, d byte) string {
	return fmt.Sprintf("%08X", binary.NativeEndian.Uint32([]byte{a, b, c, d}))
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// tree builds a small recorded /proc, /sys and /etc.
func tree(t *testing.T) Config {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs symlinks")
	}
	root := t.TempDir()
	proc, sys, etc := filepath.Join(root, "proc"), filepath.Join(root, "sys"), filepath.Join(root, "etc")

	write(t, filepath.Join(etc, "machine-id"), machineID+"\n")
	write(t, filepath.Join(etc, "os-release"), "NAME=\"Ubuntu\"\nVERSION_ID=\"22.04\"\nID=ubuntu\nPRETTY_NAME=\"Ubuntu 22.04.4 LTS\"\n# comment\nBROKEN LINE\n")
	write(t, filepath.Join(etc, "passwd"), "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nhistorian:x:1001:1001:Jane Operator,,,:/home/historian:/bin/bash\n")
	write(t, filepath.Join(proc, "sys/kernel/osrelease"), "5.15.0-91-generic\n")

	head := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	row := func(i int, local, state string, uid, inode int) string {
		return fmt.Sprintf("%4d: %s 00000000:0000 %s 00000000:00000000 00:00000000 00000000 %5d        0 %d 1 0000000000000000 100 0 0 10 0\n", i, local, state, uid, inode)
	}
	write(t, filepath.Join(proc, "net/tcp"), head+
		row(0, procIPv4(0, 0, 0, 0)+":0016", "0A", 0, 1001)+ // sshd on 0.0.0.0:22
		row(1, procIPv4(127, 0, 0, 1)+":1538", "0A", 1001, 1002)+ // postgres on 127.0.0.1:5432
		row(2, procIPv4(10, 20, 1, 30)+":01BB", "0A", 33, 1003)+ // nginx on 10.20.1.30:443
		row(3, procIPv4(10, 20, 1, 30)+":01BB", "0A", 33, 1004)+ // second worker, same socket address
		row(4, procIPv4(10, 20, 1, 30)+":C350", "01", 1001, 1005)+ // established connection: not listening
		row(5, procIPv4(0, 0, 0, 0)+":1F90", "0A", 0, 1099)+ // owner not visible to us
		"garbage line\n")
	v6any := strings.Repeat("0", 32)
	write(t, filepath.Join(proc, "net/tcp6"), head+
		fmt.Sprintf("   0: %s:0016 %s:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1006 1 0000000000000000 100 0 0 10 0\n", v6any, v6any))
	write(t, filepath.Join(proc, "net/udp"), head+
		row(0, procIPv4(0, 0, 0, 0)+":00A1", "07", 0, 1007)+ // snmpd on udp/161
		row(1, procIPv4(10, 20, 1, 30)+":8235", "01", 0, 1008)) // connected udp: skipped

	proc1 := func(pid int, comm, exe string, uid int, inodes ...int) {
		dir := filepath.Join(proc, fmt.Sprint(pid))
		write(t, filepath.Join(dir, "comm"), comm+"\n")
		// The command line holds a secret; it must never be read.
		write(t, filepath.Join(dir, "cmdline"), comm+"\x00--password=hunter2\x00")
		write(t, filepath.Join(dir, "environ"), "DB_PASSWORD=hunter2\x00")
		write(t, filepath.Join(dir, "status"), fmt.Sprintf("Name:\t%s\nUid:\t%d\t%d\t%d\t%d\n", comm, uid, uid, uid, uid))
		if err := os.Symlink(exe, filepath.Join(dir, "exe")); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(dir, "fd"), 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.Symlink("/dev/null", filepath.Join(dir, "fd", "0"))
		for i, inode := range inodes {
			if err := os.Symlink(fmt.Sprintf("socket:[%d]", inode), filepath.Join(dir, "fd", fmt.Sprint(3+i))); err != nil {
				t.Fatal(err)
			}
		}
	}
	proc1(812, "sshd", "/usr/sbin/sshd", 0, 1001, 1006)
	proc1(1440, "postgres", "/home/historian/pg/bin/postgres", 1001, 1002)
	proc1(2001, "nginx", "/usr/sbin/nginx (deleted)", 33, 1003)
	proc1(2002, "nginx", "/usr/sbin/nginx", 33, 1003, 1004)
	proc1(950, "snmpd", "/usr/sbin/snmpd", 0, 1007)
	write(t, filepath.Join(proc, "self-not-a-pid", "comm"), "x")

	// eno1 is hardware; docker0 is not.
	write(t, filepath.Join(sys, "class/net/eno1/speed"), "1000\n")
	write(t, filepath.Join(sys, "class/net/eno1/device/vendor"), "0x8086\n")
	write(t, filepath.Join(sys, "class/net/docker0/speed"), "-1\n")

	return Config{
		ProcRoot: proc, SysRoot: sys, EtcRoot: etc, GOOS: "linux",
		Hostname: func() (string, error) { return "HIST-SRV01.plant.example", nil },
		Interfaces: func() ([]Interface, error) {
			return []Interface{
				{Name: "lo", Addrs: []string{"127.0.0.1/8", "::1/128"}, Up: true, Loop: true},
				{Name: "eno1", MAC: "00:25:90:aa:00:07", Addrs: []string{"10.20.1.30/24", "fe80::225:90ff:feaa:7/64"}, Up: true},
				{Name: "docker0", MAC: "02:42:5c:11:22:33", Addrs: []string{"172.17.0.1/16"}, Up: false},
			}, nil
		},
		Now: func() time.Time { return testNow },
	}
}

func run(t *testing.T, cfg Config, eff *policy.Effective) *scanitv1.Observation {
	t.Helper()
	var got []*scanitv1.Observation
	sink := adapter.SinkFunc(func(_ context.Context, o *scanitv1.Observation) error {
		got = append(got, o)
		return nil
	})
	req := &adapter.JobRequest{Job: &scanitv1.Job{Kind: scanitv1.JobKind_JOB_KIND_HOST_INVENTORY}, Policy: eff}
	if err := New(cfg).Run(context.Background(), req, sink); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("observations = %d", len(got))
	}
	if !hygiene.Sanitize(got[0], testNow) {
		t.Fatal("dropped by hygiene")
	}
	return got[0]
}

func ids(d *scanitv1.DeviceSighting) string {
	var parts []string
	for _, i := range d.GetIdentifiers() {
		parts = append(parts, strings.ToLower(strings.TrimPrefix(i.GetKind().String(), "IDENTIFIER_KIND_"))+"="+i.GetValue())
	}
	return strings.Join(parts, " ")
}

func procs(d *scanitv1.DeviceSighting) []string {
	var out []string
	for _, p := range d.GetProcesses() {
		var socks []string
		for _, l := range p.GetListening() {
			socks = append(socks, fmt.Sprintf("%s/%d@%s", strings.ToLower(strings.TrimPrefix(l.GetTransport().String(), "TRANSPORT_")), l.GetPort(), l.GetIp()))
		}
		out = append(out, fmt.Sprintf("%s %s user=%q %s", p.GetName(), p.GetPath(), p.GetUser(), strings.Join(socks, ",")))
	}
	return out
}

func TestInventoryDefaultPrivacy(t *testing.T) {
	cfg := tree(t)
	// Server allows user names but the local policy does not: off.
	eff := policy.Combine(&scanitv1.Policy{CollectUsernames: true, CollectProcessArgs: true}, &policy.Local{})
	o := run(t, cfg, eff)
	if o.GetSource() != scanitv1.Source_SOURCE_AGENT || o.GetZone() != "" {
		t.Errorf("source/zone = %v %q", o.GetSource(), o.GetZone())
	}
	d := o.GetDevice()
	// No agent mode declared: no agent_id. docker0 gives no identifier.
	if got, want := ids(d), "fqdn=hist-srv01.plant.example mac=00:25:90:aa:00:07 ip=10.20.1.30"; got != want {
		t.Errorf("identifiers = %q, want %q", got, want)
	}
	attrs := map[string]string{}
	for _, a := range d.GetAttributes() {
		attrs[a.GetKey()] = a.GetValue()
		if a.GetConfidence() != 95 {
			t.Errorf("confidence of %s = %d", a.GetKey(), a.GetConfidence())
		}
	}
	for k, want := range map[string]string{"os_family": "Linux", "os_name": "Ubuntu 22.04.4 LTS", "os_distribution": "ubuntu", "os_version": "22.04", "kernel_version": "5.15.0-91-generic"} {
		if attrs[k] != want {
			t.Errorf("%s = %q, want %q", k, attrs[k], want)
		}
	}
	if len(d.GetInterfaces()) != 2 {
		t.Fatalf("interfaces = %v", d.GetInterfaces())
	}
	eno1 := d.GetInterfaces()[0]
	if eno1.GetName() != "eno1" || eno1.GetMac() != "00:25:90:aa:00:07" || !eno1.GetUp() || eno1.GetSpeedBps() != 1_000_000_000 ||
		strings.Join(eno1.GetIps(), " ") != "10.20.1.30/24 fe80::225:90ff:feaa:7/64" {
		t.Errorf("eno1 = %v", eno1)
	}
	if d.GetInterfaces()[1].GetName() != "docker0" || d.GetInterfaces()[1].GetSpeedBps() != 0 {
		t.Errorf("docker0 = %v", d.GetInterfaces()[1])
	}

	// Services: what listens on a reachable address. The loopback-only
	// database is not one; the established connection is not listening.
	var svcs []string
	for _, s := range d.GetServices() {
		svcs = append(svcs, fmt.Sprintf("%s/%d@%s", strings.ToLower(strings.TrimPrefix(s.GetTransport().String(), "TRANSPORT_")), s.GetPort(), s.GetIp()))
	}
	if got, want := strings.Join(svcs, " "), "tcp/22@ tcp/22@ tcp/443@10.20.1.30 tcp/8080@ udp/161@"; got != want {
		t.Errorf("services = %q, want %q", got, want)
	}
	wantProcs := []string{
		`sshd /usr/sbin/sshd user="" tcp/22@0.0.0.0,tcp/22@::`,
		`snmpd /usr/sbin/snmpd user="" udp/161@0.0.0.0`,
		// F-13: the home directory in the path would name the account.
		`postgres /home/<user>/pg/bin/postgres user="" tcp/5432@127.0.0.1`,
		`nginx /usr/sbin/nginx user="" tcp/443@10.20.1.30`,
	}
	if got := procs(d); strings.Join(got, "\n") != strings.Join(wantProcs, "\n") {
		t.Errorf("processes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(wantProcs, "\n"))
	}
	raw, err := proto.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"hunter2", "password", "Jane Operator", "historian", "www-data", machineID} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("observation contains %q", secret)
		}
	}
}

func TestInventoryWithUsernamesAndAgentMode(t *testing.T) {
	cfg := tree(t)
	cfg.EmitAgentID = true
	eff := policy.Combine(&scanitv1.Policy{CollectUsernames: true}, &policy.Local{AllowUsernames: true})
	o := run(t, cfg, eff)
	d := o.GetDevice()
	if got, want := ids(d), "agent_id="+AgentID(machineID)+" fqdn=hist-srv01.plant.example mac=00:25:90:aa:00:07 ip=10.20.1.30"; got != want {
		t.Errorf("identifiers = %q, want %q", got, want)
	}
	if id := AgentID(machineID); len(id) != 32 || id == machineID || id != AgentID(strings.ToUpper(machineID)+"\n") {
		t.Errorf("agent id %q must be a stable 32-digit value that is not the machine id", id)
	}
	users := map[string]string{}
	for _, p := range d.GetProcesses() {
		users[p.GetName()] = p.GetUser()
	}
	if users["sshd"] != "root" || users["postgres"] != "historian" || users["nginx"] != "www-data" {
		t.Errorf("users = %v", users)
	}
	raw, _ := proto.Marshal(o)
	for _, secret := range []string{"hunter2", "Jane Operator", machineID} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("observation contains %q even with user names on", secret)
		}
	}
}

func TestOtherOSAndEdgeCases(t *testing.T) {
	sink := adapter.SinkFunc(func(context.Context, *scanitv1.Observation) error { return nil })
	for _, goos := range []string{"windows", "darwin", "freebsd"} {
		err := New(Config{GOOS: goos}).Run(context.Background(), &adapter.JobRequest{}, sink)
		if !errors.Is(err, adapter.ErrNotSupported) || !strings.Contains(err.Error(), "not supported") {
			t.Errorf("%s: %v", goos, err)
		}
	}
	// Nothing to identify the host with.
	empty := t.TempDir()
	cfg := Config{
		ProcRoot: empty, SysRoot: empty, EtcRoot: empty, GOOS: "linux",
		Hostname:   func() (string, error) { return "localhost", nil },
		Interfaces: func() ([]Interface, error) { return nil, nil },
	}
	if err := New(cfg).Run(context.Background(), &adapter.JobRequest{}, sink); err == nil || !strings.Contains(err.Error(), "nothing identifies") {
		t.Errorf("unidentifiable host: %v", err)
	}
	if err := New(Config{}).Import(context.Background(), &adapter.FileInput{}, sink); !errors.Is(err, adapter.ErrNotSupported) {
		t.Errorf("import: %v", err)
	}
}

func TestParseProcAddr(t *testing.T) {
	a, port, ok := parseProcAddr(procIPv4(192, 168, 1, 10) + ":1F90")
	if !ok || a.String() != "192.168.1.10" || port != 8080 {
		t.Errorf("ipv4: %v %d %v", a, port, ok)
	}
	// ::ffff:10.0.0.1 as the kernel prints it, word by word.
	w := func(b ...byte) string { return fmt.Sprintf("%08X", binary.NativeEndian.Uint32(b)) }
	mapped := w(0, 0, 0, 0) + w(0, 0, 0, 0) + w(0, 0, 0xff, 0xff) + w(10, 0, 0, 1)
	a, port, ok = parseProcAddr(mapped + ":0050")
	if !ok || a.String() != "10.0.0.1" || port != 80 {
		t.Errorf("mapped: %v %d %v", a, port, ok)
	}
	v6 := w(0x20, 0x01, 0x0d, 0xb8) + w(0, 0, 0, 0) + w(0, 0, 0, 0) + w(0, 0, 0, 1)
	if a, _, ok = parseProcAddr(v6 + ":01BB"); !ok || a.String() != "2001:db8::1" {
		t.Errorf("ipv6: %v %v", a, ok)
	}
	for _, bad := range []string{"", "nocolon", "ZZZZZZZZ:0016", "0100007F:GGGG", "0100:0016", "0100007F:12345", strings.Repeat("0", 31) + ":0016"} {
		if _, _, ok := parseProcAddr(bad); ok {
			t.Errorf("parseProcAddr(%q) accepted", bad)
		}
	}
}

// TestLiveLinux runs against the real /proc of the machine running the test.
func TestLiveLinux(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	var got *scanitv1.Observation
	sink := adapter.SinkFunc(func(_ context.Context, o *scanitv1.Observation) error {
		got = o
		return nil
	})
	if err := New(Config{}).Run(context.Background(), &adapter.JobRequest{Policy: policy.Offline(nil)}, sink); err != nil {
		t.Fatal(err)
	}
	if !hygiene.Sanitize(got, time.Now()) {
		t.Fatal("dropped by hygiene")
	}
	d := got.GetDevice()
	t.Logf("live: %d identifiers, %d interfaces, %d listening services, %d processes",
		len(d.GetIdentifiers()), len(d.GetInterfaces()), len(d.GetServices()), len(d.GetProcesses()))
	for _, p := range d.GetProcesses() {
		if p.GetUser() != "" {
			t.Errorf("user name %q collected without the policy switch", p.GetUser())
		}
	}
}

func TestRedactProfile(t *testing.T) {
	for in, want := range map[string]string{
		"/home/jdupont/bin/tool":                 "/home/<user>/bin/tool",
		"/home/jdupont":                          "/home/<user>",
		"/Users/Jane Operator/Applications/x":    "/Users/<user>/Applications/x",
		"/var/home/core/.local/bin/agent":        "/var/home/<user>/.local/bin/agent",
		`C:\Users\jdupont\AppData\Local\app.exe`: `C:\Users\<user>\AppData\Local\app.exe`,
		`c:/users/JDupont/app.exe`:               `c:/users/<user>/app.exe`,
		`D:\Documents and Settings\jd\x.exe`:     `D:\Documents and Settings\<user>\x.exe`,
		"/usr/sbin/sshd":                         "/usr/sbin/sshd",
		"/opt/home/jdupont/x":                    "/opt/home/jdupont/x", // not a profile root
		"/home/":                                 "/home/",
		"":                                       "",
		`C:\Program Files\Users\x.exe`:           `C:\Program Files\Users\x.exe`,
	} {
		if got := RedactProfile(in); got != want {
			t.Errorf("RedactProfile(%q) = %q, want %q", in, got, want)
		}
	}
}
