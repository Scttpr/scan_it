package sensor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"scanit.local/scanit/internal/collector/hygiene"
)

const (
	maxStderrBytes = 8 << 10
	stopGrace      = 15 * time.Second
	minBackoff     = time.Second
	maxBackoff     = 5 * time.Minute
	stableUptime   = 10 * time.Minute
	policyFile     = "scanit-site.zeek"
)

// ErrZeekMissing is wrapped by ResolveBinary when Zeek cannot be found.
var ErrZeekMissing = errors.New("zeek is not installed")

// ResolveBinary fixes the Zeek executable once, at start-up, the same way as
// for nmap: a configured path must be absolute; without one PATH is searched
// a single time and the result made absolute.
func ResolveBinary(configured string) (string, error) {
	path := configured
	if path == "" {
		found, err := exec.LookPath("zeek")
		if err != nil {
			return "", fmt.Errorf("%w: zeek not found in PATH; the passive sensor needs Zeek 6 or later (install it, or set --zeek-path)", ErrZeekMissing)
		}
		if path, err = filepath.Abs(found); err != nil {
			return "", fmt.Errorf("zeek: %w", err)
		}
	} else if !filepath.IsAbs(path) {
		return "", fmt.Errorf("zeek path %q must be absolute", path)
	}
	path = filepath.Clean(path)
	st, err := os.Stat(path) //nolint:gosec // G703: the operator's configuration or the result of the PATH lookup
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("%w: %s does not exist", ErrZeekMissing, path)
		}
		return "", fmt.Errorf("zeek binary: %w", err)
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("zeek binary %q is not a regular file", path)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("zeek binary %q is not executable", path)
	}
	return path, nil
}

var versionRe = regexp.MustCompile(`version ([0-9][0-9A-Za-z.\-]{0,31})`)

// Engine runs Zeek. It is shared by the live supervisor and capture files.
type Engine struct {
	// Binary is the absolute path fixed by ResolveBinary.
	Binary string
	// PluginDir, when set, becomes ZEEK_PLUGIN_PATH (absolute).
	PluginDir string
	Log       *slog.Logger
}

// env is the whole environment Zeek runs with.
func (e *Engine) env() []string {
	env := []string{"PATH=", "LC_ALL=C", "LANG=C"}
	if e.PluginDir != "" {
		env = append(env, "ZEEK_PLUGIN_PATH="+e.PluginDir)
	}
	if runtime.GOOS == "windows" {
		if root := os.Getenv("SystemRoot"); root != "" {
			env = append(env, "SystemRoot="+root)
		}
	}
	return env
}

func (e *Engine) command(ctx context.Context, dir string, args ...string) (*exec.Cmd, error) {
	if e.Binary == "" || !filepath.IsAbs(e.Binary) {
		return nil, fmt.Errorf("%w: no Zeek binary was resolved at start-up", ErrZeekMissing)
	}
	for _, a := range args {
		if strings.ContainsRune(a, 0) {
			return nil, errors.New("zeek: NUL in an argument")
		}
	}
	cmd := exec.CommandContext(ctx, e.Binary, args...) //nolint:gosec // G204: absolute path fixed at start-up; argv built from validated values; no shell
	cmd.Stdin = nil
	cmd.Env = e.env()
	cmd.Dir = dir
	cmd.Cancel = func() error {
		// An interrupt lets Zeek write its last records; WaitDelay kills it
		// if it does not stop in time (and on Windows, where there is none).
		if err := cmd.Process.Signal(os.Interrupt); err != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
	cmd.WaitDelay = stopGrace
	return cmd, nil
}

// Version asks Zeek for its version (for the log and the report).
func (e *Engine) Version(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd, err := e.command(ctx, rootDir(e.Binary), "--version")
	if err != nil {
		return "", err
	}
	var out limitedBuffer
	out.max = 4096
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("zeek --version: %w: %s", err, hygiene.CleanString(out.String(), 300))
	}
	m := versionRe.FindStringSubmatch(out.String())
	if m == nil {
		return "", fmt.Errorf("zeek --version: unexpected output %q", hygiene.CleanString(out.String(), 100))
	}
	return m[1], nil
}

// writePolicy writes the generated site policy into dir (mode 0600).
func writePolicy(dir string, o PolicyOptions) (string, error) {
	text, err := Policy(o)
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, policyFile)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(text), 0o600); err != nil { //nolint:gosec // G703: dir is the sensor's own working directory
		return "", fmt.Errorf("sensor: write policy: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil { //nolint:gosec // G703: same directory
		return "", fmt.Errorf("sensor: write policy: %w", err)
	}
	return path, nil
}

// RunCapture runs `zeek -r <pcap>` with the generated policy in dir, which
// must be an empty private directory, and waits for it to finish.
func (e *Engine) RunCapture(ctx context.Context, pcap, dir string, o PolicyOptions, timeout time.Duration) error {
	abs, err := filepath.Abs(pcap)
	if err != nil {
		return fmt.Errorf("pcap: %w", err)
	}
	st, err := os.Stat(abs) //nolint:gosec // G703: a file the operator asked to import
	if err != nil {
		return fmt.Errorf("pcap: %w", err)
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("pcap: %s is not a regular file", abs)
	}
	if err := e.VerifyTrusted(o); err != nil {
		return err
	}
	o.Live = false
	policy, err := writePolicy(dir, o)
	if err != nil {
		return err
	}
	if timeout <= 0 {
		timeout = 4 * time.Hour
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// -r reads the file; -C ignores checksums (captures from offloading
	// NICs). Both values are absolute paths, so neither can be an option.
	cmd, err := e.command(ctx, dir, "-r", abs, "-C", policy)
	if err != nil {
		return err
	}
	var stderr limitedBuffer
	stderr.max = maxStderrBytes
	cmd.Stdout, cmd.Stderr = &stderr, &stderr
	log := e.logger()
	log.Info("running zeek on a capture file", "binary", e.Binary, "pcap", abs)
	start := time.Now()
	err = cmd.Run()
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return fmt.Errorf("zeek: timed out after %s on %s", timeout, abs)
	case err != nil:
		return fmt.Errorf("zeek -r %s: %w: %s", abs, err, hygiene.CleanString(stderr.String(), 500))
	}
	if msg := hygiene.CleanString(stderr.String(), 500); msg != "" {
		log.Debug("zeek output", "output", msg)
	}
	log.Info("zeek finished", "pcap", abs, "seconds", time.Since(start).Round(time.Millisecond).Seconds())
	return nil
}

func (e *Engine) logger() *slog.Logger {
	if e.Log != nil {
		return e.Log
	}
	return slog.New(slog.DiscardHandler)
}

var ifaceRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@-]{0,63}$`)

// ValidateInterface checks a capture interface name: a plain name, or a
// Zeek packet source prefix such as af_packet::eth0. Nothing that could be
// read as an option.
func ValidateInterface(name string) error {
	if !ifaceRe.MatchString(name) {
		return fmt.Errorf("capture interface %q is not a valid interface name", name)
	}
	return nil
}

// CheckCaptureInterface enforces the deployment rule that a capture
// interface carries no IP address (ot-safety.md): then the host itself
// cannot transmit on it. An unknown interface is reported but not refused
// (Zeek packet sources may name things the OS does not list).
func CheckCaptureInterface(name string, allowAddressed bool, log *slog.Logger) error {
	if err := ValidateInterface(name); err != nil {
		return err
	}
	osName := name
	if i := strings.LastIndex(osName, "::"); i >= 0 {
		osName = osName[i+2:]
	}
	ifc, err := net.InterfaceByName(osName)
	if err != nil {
		log.Warn("the capture interface is not known to the operating system; Zeek will report it if it cannot open it", "interface", name, "err", err)
		return nil
	}
	addrs, _ := ifc.Addrs()
	if len(addrs) > 0 {
		list := make([]string, 0, len(addrs))
		for _, a := range addrs {
			list = append(list, a.String())
		}
		if !allowAddressed {
			return fmt.Errorf("capture interface %s has IP addresses (%s): a passive sensor's capture interface must have none, so that nothing can ever be sent on it; remove them, or pass --sensor-allow-addressed-interface in a lab", name, strings.Join(list, ", "))
		}
		log.Warn("capturing on an interface that has IP addresses (allowed by --sensor-allow-addressed-interface); Zeek still only listens, but the host could send on this interface", "interface", name, "addrs", list)
	}
	if ifc.Flags&net.FlagUp == 0 {
		log.Warn("the capture interface is down", "interface", name)
	}
	return nil
}

// Supervisor keeps one live Zeek running on a capture interface.
type Supervisor struct {
	Engine    *Engine
	Interface string
	Dir       string // private working directory, mode 0700
	Policy    PolicyOptions
	// Prepare runs before every start, with Zeek stopped: the reader drains
	// and removes the logs of the previous run, which Zeek would overwrite.
	Prepare func() error

	mu       sync.Mutex
	starts   int
	lastErr  string
	running  bool
	backoffs []time.Duration // for tests
}

// Status returns how many times Zeek was started, whether it runs now and
// its last error.
func (s *Supervisor) Status() (starts int, running bool, lastErr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.starts, s.running, s.lastErr
}

// permissionHint recognises Zeek's messages when it may not capture.
func permissionHint(stderr string) bool {
	l := strings.ToLower(stderr)
	return strings.Contains(l, "permission") || strings.Contains(l, "operation not permitted") ||
		strings.Contains(l, "you don't have") || strings.Contains(l, "eperm") ||
		strings.Contains(l, "cap_net_raw") || strings.Contains(l, "cap_net_admin") || strings.Contains(l, "packet socket failed")
}

// Run starts Zeek and restarts it with backoff until ctx ends, then stops it
// gracefully. It returns once Zeek has exited.
func (s *Supervisor) Run(ctx context.Context) error {
	log := s.Engine.logger()
	if err := ValidateInterface(s.Interface); err != nil {
		return err
	}
	if err := ensurePrivateDir(s.Dir); err != nil {
		return fmt.Errorf("sensor: %w", err)
	}
	s.Policy.Live = true
	policy, err := writePolicy(s.Dir, s.Policy)
	if err != nil {
		return err
	}
	backoff := minBackoff
	for {
		if ctx.Err() != nil {
			return nil
		}
		if s.Prepare != nil {
			if err := s.Prepare(); err != nil {
				log.Warn("sensor: could not prepare the log directory", "err", err)
			}
		}
		if err := s.Engine.VerifyTrusted(s.Policy); err != nil {
			// Never start Zeek with code that may have been replaced.
			s.mu.Lock()
			s.lastErr = hygiene.CleanString(err.Error(), 1000)
			s.backoffs = append(s.backoffs, maxBackoff)
			s.mu.Unlock()
			log.Error("zeek not started", "err", err)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(maxBackoff):
			}
			continue
		}
		cmd, err := s.Engine.command(ctx, s.Dir, "-i", s.Interface, "-C", policy)
		if err != nil {
			return err
		}
		var stderr tailBuffer
		stderr.max = maxStderrBytes
		cmd.Stdout, cmd.Stderr = &stderr, &stderr
		started := time.Now()
		err = cmd.Start()
		if err == nil {
			s.mu.Lock()
			s.starts++
			s.running = true
			s.mu.Unlock()
			log.Info("zeek started", "binary", s.Engine.Binary, "interface", s.Interface, "dir", s.Dir, "pid", cmd.Process.Pid)
			err = cmd.Wait()
		}
		up := time.Since(started)
		msg := hygiene.CleanString(stderr.String(), 800)
		s.mu.Lock()
		s.running = false
		if err != nil {
			s.lastErr = hygiene.CleanString(err.Error()+": "+msg, 1000)
		}
		s.mu.Unlock()
		if ctx.Err() != nil {
			log.Info("zeek stopped", "interface", s.Interface, "uptime", up.Round(time.Second).String())
			return nil
		}
		if up >= stableUptime {
			backoff = minBackoff
		}
		wait := backoff
		if permissionHint(msg) {
			wait = maxBackoff
			log.Error("zeek may not capture on the interface: give the Zeek binary CAP_NET_RAW and CAP_NET_ADMIN (the collector never escalates)",
				"interface", s.Interface, "zeek_said", msg)
		} else {
			log.Warn("zeek exited; restarting after a pause", "interface", s.Interface, "err", err, "uptime", up.Round(time.Second).String(),
				"retry_in", wait.String(), "zeek_said", msg)
		}
		s.mu.Lock()
		s.backoffs = append(s.backoffs, wait)
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		backoff = min(backoff*2, maxBackoff)
	}
}

// limitedBuffer keeps the first max bytes.
type limitedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if room := l.max - l.buf.Len(); room > 0 {
		l.buf.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

func (l *limitedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// tailBuffer keeps the last max bytes (the reason a process died is at the
// end of its output).
type tailBuffer struct {
	mu  sync.Mutex
	buf []byte
	max int
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if over := len(t.buf) - t.max; over > 0 {
		t.buf = append(t.buf[:0], t.buf[over:]...)
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return string(t.buf)
}

// rootDir is the file system root of the volume holding path.
func rootDir(path string) string {
	if vol := filepath.VolumeName(path); vol != "" {
		return vol + string(filepath.Separator)
	}
	return string(filepath.Separator)
}

// VerifyTrusted re-checks, immediately before Zeek starts, that every path
// it will load is still trusted (TrustedPath) and still resolves to the path
// fixed at start-up: a script swapped since then is never loaded.
func (e *Engine) VerifyTrusted(o PolicyOptions) error {
	paths := append([]string{}, o.ExtraLoads...)
	if e.PluginDir != "" {
		paths = append(paths, e.PluginDir)
	}
	for _, p := range paths {
		r, err := TrustedPath(p)
		if err != nil {
			return fmt.Errorf("zeek: %s is no longer trusted: %w", p, err)
		}
		if r != p {
			return fmt.Errorf("zeek: %s now resolves to %s; restart the collector to accept it", p, r)
		}
	}
	return nil
}
