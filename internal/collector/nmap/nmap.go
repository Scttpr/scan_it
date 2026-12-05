// Package nmap drives the nmap binary and converts its XML output into
// device sightings. nmap is always started with an argument vector built
// from validated values; no string from a job reaches the command line
// unchecked and no shell is involved.
package nmap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"time"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/adapter"
	"scanit.local/scanit/internal/collector/hygiene"
	"scanit.local/scanit/internal/collector/policy"
)

const (
	maxStderrBytes  = 8 << 10
	maxImportBytes  = 2 << 30
	defaultWaitKill = 5 * time.Second
)

// Config configures the adapter.
type Config struct {
	// Binary is the absolute path of the nmap executable, as returned by
	// ResolveBinary at start-up. The adapter never searches PATH itself.
	// BinaryError says why it is empty, for the error of a job that needs it.
	Binary      string
	BinaryError string
	// Privileged tells the adapter nmap can open raw sockets although the
	// collector is not root (file capabilities); it adds --privileged.
	Privileged bool
	// NoDNS disables reverse DNS lookups (-n). Lookups go to the system
	// resolver, not to scanned devices, and host names are useful, so the
	// default is to resolve.
	NoDNS bool
	// Timeout bounds one nmap run. Zero means two hours.
	Timeout time.Duration
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// Adapter implements adapter.Adapter for nmap.
type Adapter struct {
	cfg Config
}

// New returns an nmap adapter.
func New(cfg Config) *Adapter {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Hour
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Adapter{cfg: cfg}
}

// Name implements adapter.Adapter.
func (*Adapter) Name() string { return "nmap" }

// JobKinds implements adapter.Adapter.
func (*Adapter) JobKinds() []scanitv1.JobKind {
	return []scanitv1.JobKind{scanitv1.JobKind_JOB_KIND_NMAP_SCAN}
}

// FileTypes implements adapter.Adapter.
func (*Adapter) FileTypes() []string { return []string{adapter.FileNmapXML} }

// Params is everything that goes on an nmap command line.
type Params struct {
	Targets          []netip.Prefix // one address family only
	Ports            string         // validated nmap -p syntax, or empty
	ServiceDetection bool
	OSDetection      bool
	Timing           uint32 // 0..5, already capped
	MaxRate          uint32 // packets per second, > 0
	Privileged       bool
	NoDNS            bool
}

// BuildArgs returns the argument vector (without the program name). It
// re-validates everything it is given, so a caller cannot smuggle an option
// through a field.
func BuildArgs(p Params) ([]string, error) {
	if len(p.Targets) == 0 {
		return nil, errors.New("nmap: no targets")
	}
	if p.Timing > 5 {
		return nil, fmt.Errorf("nmap: timing %d out of range", p.Timing)
	}
	if p.MaxRate == 0 {
		return nil, errors.New("nmap: a packet rate limit is mandatory")
	}
	if p.Ports != "" {
		if err := policy.ValidateNmapPorts(p.Ports); err != nil {
			return nil, fmt.Errorf("nmap: %w", err)
		}
	}
	v6 := p.Targets[0].Addr().Is6()
	args := []string{
		"-oX", "-", // XML on stdout
		"-T" + strconv.FormatUint(uint64(p.Timing), 10),
		"--max-rate", strconv.FormatUint(uint64(p.MaxRate), 10),
		// --max-rate bounds the port scan but not strictly the service and OS
		// detection probes that may follow it. The options below bound what
		// nmap does in parallel and how fast it talks to any one device.
		"--max-parallelism", strconv.FormatUint(uint64(parallelism(p.MaxRate)), 10),
		"--max-hostgroup", strconv.FormatUint(uint64(parallelism(p.MaxRate)), 10),
		"--scan-delay", strconv.FormatUint(uint64(scanDelayMillis(p.MaxRate)), 10) + "ms",
	}
	if p.NoDNS {
		args = append(args, "-n")
	}
	if p.Privileged {
		args = append(args, "--privileged")
	}
	if v6 {
		args = append(args, "-6")
	}
	if p.Ports != "" {
		args = append(args, "-p", p.Ports)
	}
	if p.ServiceDetection {
		args = append(args, "-sV")
	}
	if p.OSDetection {
		args = append(args, "-O")
	}
	// No -sC / --script: scripts are never run by default.
	for _, t := range p.Targets {
		if !t.IsValid() || t.Addr().Is6() != v6 || t.Addr().Is4In6() || t.Addr().Zone() != "" {
			return nil, fmt.Errorf("nmap: invalid or mixed-family target %v", t)
		}
		t = t.Masked()
		if t.IsSingleIP() {
			args = append(args, t.Addr().String())
		} else {
			args = append(args, t.String())
		}
	}
	return args, nil
}

// ResolveBinary fixes the nmap executable once, at start-up. A configured
// path must be absolute. Without one, PATH is searched a single time and the
// result is made absolute; later changes to PATH or the working directory
// cannot make the collector run a different program.
func ResolveBinary(configured string) (string, error) {
	path := configured
	if path == "" {
		found, err := exec.LookPath("nmap")
		if err != nil {
			return "", fmt.Errorf("nmap not found in PATH (install nmap or set --nmap-path): %w", err)
		}
		if path, err = filepath.Abs(found); err != nil {
			return "", fmt.Errorf("nmap: %w", err)
		}
	} else if !filepath.IsAbs(path) {
		return "", fmt.Errorf("nmap path %q must be absolute", path)
	}
	path = filepath.Clean(path)
	st, err := os.Stat(path) //nolint:gosec // G703: the path is the operator's configuration or the result of the PATH lookup
	if err != nil {
		return "", fmt.Errorf("nmap binary: %w", err)
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("nmap binary %q is not a regular file", path)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("nmap binary %q is not executable", path)
	}
	return path, nil
}

// binary returns the path fixed at start-up.
func (a *Adapter) binary() (string, error) {
	if a.cfg.Binary == "" {
		if a.cfg.BinaryError != "" {
			return "", fmt.Errorf("nmap is not available: %s", a.cfg.BinaryError)
		}
		return "", errors.New("nmap is not available: no binary was resolved at start-up")
	}
	if !filepath.IsAbs(a.cfg.Binary) {
		return "", fmt.Errorf("nmap path %q is not absolute", a.cfg.Binary)
	}
	return a.cfg.Binary, nil
}

// Run implements adapter.Adapter: one nmap process per address family.
func (a *Adapter) Run(ctx context.Context, req *adapter.JobRequest, sink adapter.Sink) error {
	spec := req.Job.GetNmapScan()
	if spec == nil {
		return errors.New("nmap: job has no nmap_scan spec")
	}
	if req.Policy == nil {
		return errors.New("nmap: no policy in force")
	}
	if len(req.Targets) == 0 {
		return errors.New("nmap: no validated targets")
	}
	log := adapter.Logger(req.Log)
	bin, err := a.binary()
	if err != nil {
		return err
	}

	privileged := a.cfg.Privileged || os.Geteuid() == 0
	osDetection := spec.GetOsDetection()
	if osDetection && !privileged {
		log.Warn("nmap OS detection needs raw sockets; skipped because the collector is not privileged")
		osDetection = false
	}

	var v4, v6 []netip.Prefix
	for _, t := range req.Targets {
		if t.Addr().Is4() {
			v4 = append(v4, t)
		} else {
			v6 = append(v6, t)
		}
	}
	for _, targets := range [][]netip.Prefix{v4, v6} {
		if len(targets) == 0 {
			continue
		}
		args, err := BuildArgs(Params{
			Targets:          targets,
			Ports:            spec.GetPorts(),
			ServiceDetection: spec.GetServiceDetection(),
			OSDetection:      osDetection,
			Timing:           req.Policy.Timing(spec.GetTiming()),
			MaxRate:          req.Policy.MaxRate,
			Privileged:       a.cfg.Privileged,
			NoDNS:            a.cfg.NoDNS,
		})
		if err != nil {
			return err
		}
		log.Info("starting nmap", "binary", bin, "args", args)
		stats, err := a.exec(ctx, bin, args, sink)
		log.Info("nmap finished", "hosts_up", stats.HostsUp, "hosts_down", stats.HostsDown, "emitted", stats.Emitted, "truncated_elements", stats.Truncated, "err", err)
		if err != nil {
			return err
		}
	}
	return nil
}

// limitedBuffer keeps at most max bytes and discards the rest.
type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.max - l.buf.Len(); room > 0 {
		l.buf.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

func (a *Adapter) exec(ctx context.Context, bin string, args []string, sink adapter.Sink) (ParseStats, error) {
	ctx, cancel := context.WithTimeout(ctx, a.cfg.Timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // G204: bin is the absolute path fixed at start-up and argv comes from BuildArgs, which only emits validated values; no shell is involved
	cmd.Stdin = nil                               // the null device
	// A fixed, minimal environment and working directory: nothing of the
	// collector's own environment (proxy settings, NMAPDIR, NMAP_ARGS, LD_*
	// ...) can change what nmap does. os/exec passes no file descriptor
	// beyond stdin, stdout and stderr.
	cmd.Env = engineEnv()
	cmd.Dir = engineDir(bin)
	stderr := &limitedBuffer{max: maxStderrBytes}
	cmd.Stderr = stderr
	cmd.WaitDelay = defaultWaitKill
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return ParseStats{}, fmt.Errorf("nmap: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return ParseStats{}, fmt.Errorf("nmap: start %s: %w", bin, err)
	}

	stats, parseErr := ParseXML(ctx, stdout, "", a.cfg.Now(), sink)
	if parseErr != nil {
		// Stop nmap rather than let it keep scanning with nobody listening.
		cancel()
	}
	_, _ = io.Copy(io.Discard, stdout)
	waitErr := cmd.Wait()

	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return stats, fmt.Errorf("nmap: timed out after %s", a.cfg.Timeout)
	case ctx.Err() != nil && parseErr == nil:
		return stats, fmt.Errorf("nmap: cancelled: %w", ctx.Err())
	case waitErr != nil && parseErr == nil:
		return stats, fmt.Errorf("nmap: %w: %s", waitErr, hygiene.CleanString(stderr.buf.String(), 500))
	case parseErr != nil:
		if msg := hygiene.CleanString(stderr.buf.String(), 500); msg != "" {
			return stats, fmt.Errorf("%w (nmap said: %s)", parseErr, msg)
		}
		return stats, parseErr
	}
	return stats, nil
}

// Import implements adapter.Adapter for an existing nmap XML file.
func (a *Adapter) Import(ctx context.Context, in *adapter.FileInput, sink adapter.Sink) error {
	if in.Type != adapter.FileNmapXML {
		return fmt.Errorf("nmap: file type %q: %w", in.Type, adapter.ErrNotSupported)
	}
	stats, err := ParseXML(ctx, io.LimitReader(in.R, maxImportBytes), in.Zone, a.cfg.Now(), sink)
	adapter.Logger(in.Log).Info("nmap xml imported", "file", in.Name,
		"hosts_up", stats.HostsUp, "hosts_down", stats.HostsDown, "emitted", stats.Emitted, "truncated_elements", stats.Truncated)
	if stats.Truncated > 0 {
		adapter.Logger(in.Log).Warn("nmap xml: hosts exceeded the per-host caps; the extra ports, scripts, names or OS matches were not imported",
			"file", in.Name, "truncated_elements", stats.Truncated, "max_ports", maxPortsPerHost, "max_scripts", maxScriptsPerEl)
	}
	return err
}

// parallelism bounds simultaneous probes and hosts for a packet rate: a
// quarter of the rate, between 1 and 64.
func parallelism(rate uint32) uint32 {
	return min(max(rate/4, 1), 64)
}

// scanDelayMillis is the minimum delay between two probes to one device, so
// that no single device ever receives more than the rate; at least 1 ms.
func scanDelayMillis(rate uint32) uint32 {
	return max(1000/max(rate, 1), 1)
}

// engineEnv is the whole environment nmap runs with.
func engineEnv() []string {
	env := []string{"PATH=", "LC_ALL=C", "LANG=C"}
	if runtime.GOOS == "windows" {
		// Winsock cannot start without it.
		if root := os.Getenv("SystemRoot"); root != "" {
			env = append(env, "SystemRoot="+root)
		}
	}
	return env
}

// engineDir is the working directory nmap runs in: the file system root.
func engineDir(bin string) string {
	if vol := filepath.VolumeName(bin); vol != "" {
		return vol + string(filepath.Separator)
	}
	return string(filepath.Separator)
}
