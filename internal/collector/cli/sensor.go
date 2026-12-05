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
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/agent"
	"scanit.local/scanit/internal/collector/flow"
	"scanit.local/scanit/internal/collector/health"
	"scanit.local/scanit/internal/collector/identity"
	"scanit.local/scanit/internal/collector/sensor"
)

// sensorOpts are the flags shared by every path of the passive sensor.
type sensorOpts struct {
	zeekPath       string
	zeekLoad       string
	zeekPluginDir  string
	collectDomains bool
	localSubnets   string
	maxConvs       int
	maxDevices     int
	shiftToNow     bool
}

func (o *sensorOpts) register(fs *flag.FlagSet) {
	fs.StringVar(&o.zeekPath, "zeek-path", "", "absolute path of the zeek executable (default: resolved from PATH once at start-up)")
	fs.StringVar(&o.zeekLoad, "sensor-zeek-load", "", "comma-separated absolute paths of extra Zeek scripts or package directories to load (e.g. installed ICSNPP packages)")
	fs.StringVar(&o.zeekPluginDir, "sensor-zeek-plugin-dir", "", "absolute directory of compiled Zeek plugins (ZEEK_PLUGIN_PATH), e.g. ICSNPP analyzers")
	fs.BoolVar(&o.collectDomains, "sensor-collect-domains", false, "read DNS and TLS server names to name conversation responders (privacy-sensitive: a browsing profile; off by default)")
	fs.StringVar(&o.localSubnets, "sensor-local-subnets", "", "comma-separated subnets on the capture segment; link-layer addresses are only attached to addresses inside them")
	fs.IntVar(&o.maxConvs, "sensor-max-conversations", flow.DefaultMaxConversations, "conversations kept per one-minute bucket; beyond it the smallest are folded into a logged counter")
	fs.IntVar(&o.maxDevices, "sensor-max-devices", sensor.DefaultMaxDevices, "addresses whose facts are tracked at once")
}

func (o *sensorOpts) registerShift(fs *flag.FlagSet) {
	fs.BoolVar(&o.shiftToNow, "pcap-shift-to-now", false, "move the times of --pcap/--zeek-logs so that the capture ends now (for old reference captures the server would refuse as too old)")
}

// sensorSettings is the validated form of sensorOpts.
type sensorSettings struct {
	cfg        sensor.Config
	policy     sensor.PolicyOptions
	engine     *sensor.Engine // nil when Zeek is not available
	engineErr  string
	shiftToNow bool
}

func (o *sensorOpts) settings(log *slog.Logger) (sensorSettings, error) {
	var s sensorSettings
	subnets, err := flow.ParsePrefixes(o.localSubnets)
	if err != nil {
		return s, fmt.Errorf("--sensor-local-subnets: %w", err)
	}
	s.cfg = sensor.Config{CollectDomains: o.collectDomains, LocalSubnets: subnets, MaxConversations: o.maxConvs, MaxDevices: o.maxDevices}
	for _, p := range splitCSV(o.zeekLoad) {
		v, err := sensor.ValidateLoad(p)
		if err != nil {
			return s, fmt.Errorf("--sensor-zeek-load: %w", err)
		}
		// What is loaded runs inside Zeek: root-owned only, and the resolved
		// path is what is loaded (re-checked before every start).
		resolved, err := sensor.TrustedPath(v)
		if err != nil {
			return s, fmt.Errorf("--sensor-zeek-load: %w", err)
		}
		s.policy.ExtraLoads = append(s.policy.ExtraLoads, resolved)
	}
	pluginDir := ""
	if o.zeekPluginDir != "" {
		if !filepath.IsAbs(o.zeekPluginDir) {
			return s, errors.New("--sensor-zeek-plugin-dir must be an absolute path")
		}
		if strings.ContainsAny(o.zeekPluginDir, ":\x00\n") {
			return s, errors.New("--sensor-zeek-plugin-dir must be one directory (no ':')")
		}
		resolved, err := sensor.TrustedPath(o.zeekPluginDir)
		if err != nil {
			return s, fmt.Errorf("--sensor-zeek-plugin-dir: %w", err)
		}
		pluginDir = resolved
	}
	s.shiftToNow = o.shiftToNow
	if bin, err := sensor.ResolveBinary(o.zeekPath); err != nil {
		s.engineErr = err.Error()
	} else {
		s.engine = &sensor.Engine{Binary: bin, PluginDir: pluginDir, Log: log}
	}
	return s, nil
}

// key is the part of an import's batch-id key that the sensor options
// change. A capture shifted to the present gives new facts every time.
func (o *sensorOpts) key() string {
	k := fmt.Sprintf("domains=%t;subnets=%s;load=%s", o.collectDomains, o.localSubnets, o.zeekLoad)
	if o.shiftToNow {
		k += ";shift=" + strconv.FormatInt(time.Now().UnixNano(), 10)
	}
	return k
}

func (s sensorSettings) adapter(timeout time.Duration) *sensor.Adapter {
	return &sensor.Adapter{
		Mapper: s.cfg, Engine: s.engine, EngineErr: s.engineErr, Policy: s.policy, Timeout: timeout, ShiftToNow: s.shiftToNow,
	}
}

// sourceDigest is the hex SHA-256 of a file, or of the Zeek logs in a
// directory (names and contents, in name order).
func sourceDigest(path string) (string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if !st.IsDir() {
		return fileDigest(path)
	}
	des, err := os.ReadDir(path)
	if err != nil {
		return "", err
	}
	names := make([]string, 0, len(des))
	for _, de := range des {
		if de.Type().IsRegular() && strings.HasSuffix(de.Name(), ".log") {
			names = append(names, de.Name())
		}
	}
	slices.Sort(names)
	h := sha256.New()
	for _, n := range names {
		f, err := os.Open(filepath.Join(path, n)) //nolint:gosec // G304: a directory the operator asked to import
		if err != nil {
			return "", err
		}
		_, _ = io.WriteString(h, n+"\x00")
		_, err = io.Copy(h, f)
		_ = f.Close()
		if err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// sensorLive are the flags of `run` for the live sensor.
type sensorLive struct {
	iface          string
	logDir         string
	allowAddressed bool
	recordSkew     time.Duration
}

func (l *sensorLive) register(fs *flag.FlagSet) {
	fs.StringVar(&l.iface, "sensor-interface", "", "capture interface for the passive sensor: the collector supervises a Zeek on it (needs Zeek with capture privileges; the interface must have no IP address)")
	fs.StringVar(&l.logDir, "sensor-logs", "", "follow the JSON logs of a Zeek operated by someone else in this directory (e.g. <zeek>/logs/current); nothing there is modified")
	fs.BoolVar(&l.allowAddressed, "sensor-allow-addressed-interface", false, "allow a capture interface that has an IP address (lab only)")
	fs.DurationVar(&l.recordSkew, "sensor-record-time-skew", 2*time.Minute, "bucket a record by its own time when it is at most this old, else by its arrival time (0: arrival time only)")
}

// startSensor starts the live sensor when --sensor-interface or
// --sensor-logs is set. The channel it returns is closed once the sensor has
// stopped and flushed.
func startSensor(ctx context.Context, r *runFlags, modes []scanitv1.CollectorMode, stateDir string, pusher *agent.Pusher, ls *liveState, log *slog.Logger) (<-chan struct{}, error) {
	done := make(chan struct{})
	l := &r.sensorLive
	if l.iface == "" && l.logDir == "" {
		close(done)
		return done, nil
	}
	if err := identity.RequireMode(modes, scanitv1.CollectorMode_COLLECTOR_MODE_SENSOR, "the passive sensor (--sensor-interface, --sensor-logs)"); err != nil {
		close(done)
		return done, err
	}
	if l.iface != "" && l.logDir != "" {
		close(done)
		return done, errors.New("--sensor-interface and --sensor-logs exclude each other")
	}
	set, err := r.settings(log)
	if err != nil {
		close(done)
		return done, err
	}
	if l.iface != "" {
		if set.engine == nil {
			close(done)
			return done, fmt.Errorf("--sensor-interface: %s", set.engineErr)
		}
		if err := sensor.ValidateInterface(l.iface); err != nil {
			close(done)
			return done, fmt.Errorf("--sensor-interface: %w", err)
		}
		if err := sensor.CheckCaptureRights(); err != nil {
			close(done)
			return done, fmt.Errorf("--sensor-interface: %w", err)
		}
		if v, err := set.engine.Version(ctx); err != nil {
			log.Warn("cannot read the zeek version", "err", err)
		} else {
			log.Info("zeek executable fixed for this run", "path", set.engine.Binary, "version", v)
		}
	}
	set.cfg.RecordTimeSkew = l.recordSkew
	// Domains need the server policy (Policy.collect_domains) as well as the
	// local flag; until the first poll the server half is off.
	set.cfg.DomainsAllowed = ls.domainsAllowed
	set.cfg.Annotate = ls.table.Annotate
	comp := health.New("sensor", nil)
	ls.comps.Add(comp)
	opts := sensor.LiveOptions{
		Mapper: set.cfg, Interface: l.iface, LogDir: l.logDir, WorkDir: filepath.Join(stateDir, "sensor"),
		Engine: set.engine, Policy: set.policy, AllowAddressed: l.allowAddressed,
		OffsetsPath: filepath.Join(stateDir, "sensor-offsets.json"), Log: log,
		Health: comp,
	}
	if l.logDir != "" {
		// Positions in someone else's directory are kept apart from ours.
		opts.OffsetsPath = filepath.Join(stateDir, "sensor-logs-offsets.json")
	}
	if l.iface != "" {
		// Checked here too, so that a refused interface stops `run` at once.
		// Its warnings are logged once, by the sensor itself.
		if err := sensor.CheckCaptureInterface(l.iface, l.allowAddressed, slog.New(slog.DiscardHandler)); err != nil {
			close(done)
			return done, err
		}
	}
	stream := agent.NewStream(pusher, agent.StreamOptions{BatchSize: r.batchSize})
	go func() {
		defer close(done)
		err := sensor.RunLive(ctx, opts, stream, func(c context.Context) {
			if err := stream.Flush(c, ctx.Err() != nil); err != nil {
				log.Warn("sensor observations could not be pushed or spooled", "err", err)
			}
		})
		if err != nil {
			log.Error("passive sensor stopped", "err", err)
		}
	}()
	return done, nil
}

// parseExporterSubnets reads "exporter=cidr+cidr,exporter=cidr".
func parseExporterSubnets(s string) (map[netip.Addr][]netip.Prefix, error) {
	out := map[netip.Addr][]netip.Prefix{}
	for _, part := range splitCSV(s) {
		exp, nets, ok := strings.Cut(part, "=")
		if !ok {
			return nil, fmt.Errorf("%q: expected exporter=cidr[+cidr...]", part)
		}
		a, err := netip.ParseAddr(strings.TrimSpace(exp))
		if err != nil || a.Zone() != "" {
			return nil, fmt.Errorf("%q is not an exporter address", exp)
		}
		ps, err := flow.ParsePrefixes(strings.ReplaceAll(nets, "+", ","))
		if err != nil {
			return nil, err
		}
		if len(ps) == 0 {
			return nil, fmt.Errorf("%q: no subnet for exporter %s", part, a)
		}
		out[a.Unmap()] = append(out[a.Unmap()], ps...)
	}
	return out, nil
}
