package sensor

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type gotLines struct{ lines []string }

func (g *gotLines) fn(kind string, line []byte) { g.lines = append(g.lines, kind+":"+string(line)) }

func appendFile(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
}

func jl(n int) string {
	return fmt.Sprintf(`{"ts":%d,"n":"%s"}`, 1793606400+n, strings.Repeat("x", 20))
}

func TestTailerPartialLinesRotationTruncation(t *testing.T) {
	dir := t.TempDir()
	rot := filepath.Join(dir, "rotated")
	if err := os.Mkdir(rot, 0o700); err != nil {
		t.Fatal(err)
	}
	conn := filepath.Join(dir, "conn.log")
	offsets := filepath.Join(t.TempDir(), "offsets.json")
	tl := &Tailer{Dir: dir, RotatedDir: rot, DeleteRotated: true, Offsets: OpenOffsets(offsets)}
	var g gotLines

	// A partial line is not consumed until its newline arrives.
	appendFile(t, conn, jl(1)+"\n"+jl(2)[:10])
	appendFile(t, filepath.Join(dir, "http.log"), jl(99)+"\n") // not a mapped log
	appendFile(t, filepath.Join(dir, "conn.2026-01-01-00-00-00.log"), jl(98)+"\n")
	if err := tl.Poll(g.fn); err != nil {
		t.Fatal(err)
	}
	if len(g.lines) != 1 || g.lines[0] != "conn:"+jl(1) {
		t.Fatalf("lines = %q", g.lines)
	}
	appendFile(t, conn, jl(2)[10:]+"\n")
	_ = tl.Poll(g.fn)
	if len(g.lines) != 2 || g.lines[1] != "conn:"+jl(2) {
		t.Fatalf("lines = %q", g.lines)
	}

	// Rotation: the last lines of the old file are read, then the new file;
	// the rotated copy is deleted once read.
	appendFile(t, conn, jl(3)+"\n")
	if err := os.Rename(conn, filepath.Join(rot, "conn.x.log")); err != nil {
		t.Fatal(err)
	}
	appendFile(t, conn, jl(4)+"\n")
	_ = tl.Poll(g.fn)
	if len(g.lines) != 4 || g.lines[2] != "conn:"+jl(3) || g.lines[3] != "conn:"+jl(4) {
		t.Fatalf("after rotation lines = %q", g.lines)
	}
	if _, err := os.Stat(filepath.Join(rot, "conn.x.log")); !os.IsNotExist(err) {
		t.Error("the rotated log was not deleted after it was read")
	}

	// Truncation: read again from the start.
	if err := os.WriteFile(conn, []byte(jl(5)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = tl.Poll(g.fn)
	if g.lines[len(g.lines)-1] != "conn:"+jl(5) {
		t.Fatalf("after truncation lines = %q", g.lines)
	}

	// Restart from the saved offset: nothing is read twice.
	appendFile(t, conn, jl(6)+"\n")
	_ = tl.Poll(g.fn)
	if err := tl.Offsets.Save(); err != nil {
		t.Fatal(err)
	}
	tl.Finish(false)
	appendFile(t, conn, jl(7)+"\n")
	var g2 gotLines
	tl2 := &Tailer{Dir: dir, Offsets: OpenOffsets(offsets)}
	_ = tl2.Poll(g2.fn)
	if len(g2.lines) != 1 || g2.lines[0] != "conn:"+jl(7) {
		t.Fatalf("after restart lines = %q", g2.lines)
	}

	// A different file under the same name starts from zero, even when it
	// is longer than the saved offset.
	_ = tl2.Offsets.Save()
	tl2.Finish(false)
	var big strings.Builder
	for i := 10; i < 20; i++ {
		big.WriteString(jl(i) + "\n")
	}
	if err := os.WriteFile(conn, []byte(big.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	var g3 gotLines
	tl3 := &Tailer{Dir: dir, Offsets: OpenOffsets(offsets)}
	_ = tl3.Poll(g3.fn)
	if len(g3.lines) != 10 {
		t.Fatalf("a replaced file must be read from its start: %d lines", len(g3.lines))
	}
}

func TestTailerOverlongAndTSV(t *testing.T) {
	dir := t.TempDir()
	tl := &Tailer{Dir: dir}
	var g gotLines
	conn := filepath.Join(dir, "conn.log")
	appendFile(t, conn, `{"pad":"`+strings.Repeat("A", MaxLine)+"\n"+jl(1)+"\n")
	_ = tl.Poll(g.fn)
	// The long line arrives in pieces across polls too.
	appendFile(t, conn, `{"pad":"`+strings.Repeat("B", MaxLine/2))
	_ = tl.Poll(g.fn)
	appendFile(t, conn, strings.Repeat("B", MaxLine)+"\"}\n"+jl(2)+"\n")
	_ = tl.Poll(g.fn)
	if len(g.lines) != 2 || g.lines[0] != "conn:"+jl(1) || g.lines[1] != "conn:"+jl(2) || tl.Stats().Overlong != 2 {
		t.Fatalf("lines = %d %q overlong = %d", len(g.lines), g.lines, tl.Stats().Overlong)
	}
	appendFile(t, filepath.Join(dir, "dns.log"), "#separator \\x09\n#fields\tts\n1\t2\n")
	_ = tl.Poll(g.fn)
	if tl.Stats().TSV != 1 || len(g.lines) != 2 {
		t.Errorf("TSV log not refused: %d %v", tl.Stats().TSV, g.lines)
	}
}

// RunLive on the log directory of a Zeek operated by someone else: lines
// appended while it runs are mapped and pushed; the directory is untouched.
func TestRunLiveFollowsLogDir(t *testing.T) {
	dir := t.TempDir()
	src, err := os.ReadFile(filepath.Join("testdata", "zeek", "modbus_synthetic", "modbus.log"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(string(src), "\n")
	appendFile(t, filepath.Join(dir, "modbus.log"), strings.Join(lines[:4], ""))
	ctx, cancel := context.WithCancel(context.Background())
	sink := &collect{now: time.Unix(1793606400+3600, 0)}
	done := make(chan error, 1)
	offsets := filepath.Join(t.TempDir(), "o.json")
	go func() {
		done <- RunLive(ctx, LiveOptions{
			LogDir: dir, OffsetsPath: offsets, PollInterval: 20 * time.Millisecond,
			Mapper: Config{Now: func() time.Time { return sink.now }},
		}, sink, nil)
	}()
	time.Sleep(100 * time.Millisecond)
	appendFile(t, filepath.Join(dir, "modbus.log"), strings.Join(lines[4:], ""))
	time.Sleep(100 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	plc, _, _ := sink.device("192.0.2.10")
	if plc["modbus.unit_ids"] != "1,2" {
		t.Errorf("PLC = %v", plc)
	}
	if des, _ := os.ReadDir(dir); len(des) != 1 {
		t.Errorf("the followed directory was modified: %d entries", len(des))
	}
	if _, err := os.Stat(offsets); err != nil {
		t.Errorf("offsets not saved: %v", err)
	}
	if err := RunLive(context.Background(), LiveOptions{LogDir: filepath.Join(dir, "missing")}, sink, nil); err == nil {
		t.Error("a missing log directory must be refused")
	}
	if err := RunLive(context.Background(), LiveOptions{Interface: "eth0"}, sink, nil); err == nil || !strings.Contains(err.Error(), "needs Zeek") {
		t.Errorf("no Zeek: %v", err)
	}
}

func fakeZeek(t *testing.T, script string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script stand-in for zeek")
	}
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	p := filepath.Join(t.TempDir(), "zeek")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script), 0o700); err != nil { //nolint:gosec // G306: an executable test stand-in
		t.Fatal(err)
	}
	return p
}

func TestSupervisorRestartsAndStops(t *testing.T) {
	// A Zeek that dies at once: restarted with a growing pause.
	bin := fakeZeek(t, "echo \"$@\" > args.txt\necho 'fatal error: boom' >&2\nexit 1\n")
	dir := filepath.Join(t.TempDir(), "zeek")
	prepared := 0
	s := &Supervisor{Engine: &Engine{Binary: bin}, Interface: "eth9", Dir: dir, Prepare: func() error { prepared++; return nil }}
	ctx, cancel := context.WithTimeout(context.Background(), 3500*time.Millisecond)
	defer cancel()
	if err := s.Run(ctx); err != nil {
		t.Fatal(err)
	}
	starts, running, lastErr := s.Status()
	if starts != 3 || running || !strings.Contains(lastErr, "boom") || prepared != starts {
		t.Errorf("starts %d running %v lastErr %q prepared %d", starts, running, lastErr, prepared)
	}
	if len(s.backoffs) < 2 || s.backoffs[0] != time.Second || s.backoffs[1] != 2*time.Second {
		t.Errorf("backoffs = %v", s.backoffs)
	}
	args, _ := os.ReadFile(filepath.Join(dir, "args.txt"))
	if got := strings.TrimSpace(string(args)); got != "-i eth9 -C "+filepath.Join(dir, policyFile) {
		t.Errorf("argv = %q", got)
	}
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("working directory mode: %v %v", st, err)
	}
	pol, _ := os.ReadFile(filepath.Join(dir, policyFile))
	if !strings.Contains(string(pol), "default_rotation_interval") {
		t.Error("the live policy must rotate logs")
	}

	// A Zeek that runs until interrupted, with a clean environment.
	bin = fakeZeek(t, "env > env.txt\ntrap 'echo stopped > stopped.txt; exit 0' INT TERM\nwhile :; do :; done\n")
	dir = filepath.Join(t.TempDir(), "zeek")
	s = &Supervisor{Engine: &Engine{Binary: bin}, Interface: "eth9", Dir: dir}
	ctx, cancel = context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, r, _ := s.Status(); r {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("zeek did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	t0 := time.Now()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if time.Since(t0) > 5*time.Second {
		t.Error("graceful stop took too long")
	}
	if _, err := os.Stat(filepath.Join(dir, "stopped.txt")); err != nil {
		t.Error("zeek was not interrupted gracefully")
	}
	env, _ := os.ReadFile(filepath.Join(dir, "env.txt"))
	for _, l := range strings.Split(strings.TrimSpace(string(env)), "\n") {
		k, _, _ := strings.Cut(l, "=")
		switch k {
		case "", "PATH", "LC_ALL", "LANG", "ZEEK_PLUGIN_PATH", "PWD", "SHLVL", "_":
		default:
			t.Errorf("unexpected variable in zeek's environment: %s", k)
		}
	}
}

func TestPermissionHintBacksOffToMax(t *testing.T) {
	bin := fakeZeek(t, "echo 'fatal error: problem with interface eth9 (eth9: You don'\\''t have permission to capture on that device)' >&2\nexit 1\n")
	s := &Supervisor{Engine: &Engine{Binary: bin}, Interface: "eth9", Dir: filepath.Join(t.TempDir(), "z")}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_ = s.Run(ctx)
	if len(s.backoffs) != 1 || s.backoffs[0] != maxBackoff {
		t.Errorf("backoffs = %v, want one wait of %s", s.backoffs, maxBackoff)
	}
}

func TestResolveBinary(t *testing.T) {
	if _, err := ResolveBinary("zeek"); err == nil {
		t.Error("a relative path must be refused")
	}
	if _, err := ResolveBinary(filepath.Join(t.TempDir(), "zeek")); err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Errorf("missing binary: %v", err)
	}
	t.Setenv("PATH", t.TempDir())
	if _, err := ResolveBinary(""); err == nil || !strings.Contains(err.Error(), "--zeek-path") {
		t.Errorf("no zeek in PATH: %v", err)
	}
}

func FuzzMapperLine(f *testing.F) {
	kinds := make([]string, 0, len(mappedLogs))
	for k := range mappedLogs {
		kinds = append(kinds, k)
	}
	for _, d := range []string{"modbus_synthetic", "tls_chrome34", "icsnpp_synthetic", "hostile", "dhcp"} {
		des, _ := os.ReadDir(filepath.Join("testdata", "zeek", d))
		for _, de := range des {
			b, _ := os.ReadFile(filepath.Join("testdata", "zeek", d, de.Name()))
			for _, l := range strings.Split(string(b), "\n") {
				if len(l) < 4096 {
					f.Add(uint8(0), []byte(l))
				}
			}
		}
	}
	f.Fuzz(func(t *testing.T, k uint8, line []byte) {
		m := NewMapper(Config{
			CollectDomains: true, MaxDevices: 16, MaxConversations: 8, UseRecordTime: k&0x80 != 0,
			Now: fixedNow("2026-11-02T09:00:00Z"),
		})
		for _, kind := range kinds {
			m.Line(kind, line)
		}
		sink := &collect{now: time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC)}
		if err := m.Flush(context.Background(), true, sink); err != nil {
			t.Fatal(err)
		}
	})
}

func FuzzTailer(f *testing.F) {
	f.Add([]byte(jl(1)+"\n"+jl(2)), uint16(7))
	f.Add([]byte("\n\n{\n#x\n"), uint16(1))
	f.Fuzz(func(t *testing.T, data []byte, split uint16) {
		dir := t.TempDir()
		p := filepath.Join(dir, "conn.log")
		cut := int(split) % (len(data) + 1)
		tl := &Tailer{Dir: dir}
		n := 0
		fn := func(_ string, line []byte) {
			n++
			if len(line) > MaxLine || len(line) == 0 || line[0] != '{' {
				t.Fatalf("bad line handed out: %q", line)
			}
		}
		appendFile(t, p, string(data[:cut]))
		_ = tl.Poll(fn)
		appendFile(t, p, string(data[cut:]))
		_ = tl.Poll(fn)
		tl.Finish(false)
		if n > strings.Count(string(data), "\n") {
			t.Fatalf("%d lines from %d newlines", n, strings.Count(string(data), "\n"))
		}
	})
}

func TestPermissionHintRecognisesZeekMessages(t *testing.T) {
	for _, msg := range []string{
		"fatal error: problem with interface lo (pcap_error: Attempt to create packet socket failed - CAP_NET_RAW may be required (pcap_activate))",
		"eth0: You don't have permission to capture on that device",
		"socket: Operation not permitted",
	} {
		if !permissionHint(msg) {
			t.Errorf("not recognised: %q", msg)
		}
	}
	if permissionHint("fatal error in script line 3") {
		t.Error("a script error is not a permission problem")
	}
}

// The working directory is only used when it is a real directory owned by
// the collector: a symbolic link planted there would otherwise make the
// rotated-log cleanup delete files elsewhere.
func TestWorkDirSymlinkRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	victim := t.TempDir()
	if err := os.WriteFile(filepath.Join(victim, "precious.log"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(t.TempDir(), "sensor")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(work, "zeek")); err != nil {
		t.Fatal(err)
	}
	bin := fakeZeek(t, "exit 0\n")
	err := RunLive(context.Background(), LiveOptions{Interface: "eth9", AllowAddressed: true, WorkDir: work, Engine: &Engine{Binary: bin}}, &collect{}, nil)
	if err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("a symlinked working directory was accepted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(victim, "precious.log")); err != nil {
		t.Error("a file outside the working directory was touched")
	}
	// A log replaced by a symbolic link is not followed by the reader.
	dir := t.TempDir()
	if err := os.Symlink(filepath.Join(victim, "precious.log"), filepath.Join(dir, "conn.log")); err != nil {
		t.Fatal(err)
	}
	var g gotLines
	if err := (&Tailer{Dir: dir}).Poll(g.fn); err != nil || len(g.lines) != 0 {
		t.Errorf("symlinked log followed: %v %v", err, g.lines)
	}
	if _, err := openRegular(filepath.Join(dir, "conn.log")); err == nil {
		t.Error("openRegular followed a symbolic link")
	}
}

// F-35: a plugin directory that is not trusted (here: missing) is checked
// before every start, and Zeek is not started.
func TestSupervisorRefusesUntrustedLoads(t *testing.T) {
	bin := fakeZeek(t, "touch started\nexit 1\n")
	dir := filepath.Join(t.TempDir(), "zeek")
	s := &Supervisor{Engine: &Engine{Binary: bin, PluginDir: "/nonexistent/plugins"}, Interface: "eth9", Dir: dir}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_ = s.Run(ctx)
	starts, _, lastErr := s.Status()
	if starts != 0 || !strings.Contains(lastErr, "no longer trusted") {
		t.Errorf("starts %d, last error %q", starts, lastErr)
	}
	if _, err := os.Stat(filepath.Join(dir, "started")); err == nil {
		t.Error("zeek was started with an untrusted plugin directory")
	}
}

func TestCheckCaptureStatus(t *testing.T) {
	const full = "0000003fffffffff"
	st := func(nnp, bnd, eff, amb string) string {
		return "Name:\tscanit\nNoNewPrivs:\t" + nnp + "\nCapEff:\t" + eff + "\nCapBnd:\t" + bnd + "\nCapAmb:\t" + amb + "\n"
	}
	for _, c := range []struct {
		status string
		euid   int
		want   string
	}{
		{st("1", "0000000000000000", "0", "0"), 1000, "bounding set"}, // the hardened unit
		{st("1", full, "0000000000000000", "0000000000000000"), 999, "no_new_privs"},
		{st("1", full, full, "0"), 0, ""},                 // root with capabilities
		{st("1", full, "0", "0000000000003000"), 999, ""}, // ambient CAP_NET_RAW|CAP_NET_ADMIN
		{st("0", full, "0", "0"), 999, ""},                // file capabilities may work
		{"garbage", 999, ""},
	} {
		err := CheckCaptureStatus(c.status, c.euid)
		if (c.want == "") != (err == nil) || err != nil && (!strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "--sensor-logs")) {
			t.Errorf("%q euid %d: %v", c.status, c.euid, err)
		}
	}
}
