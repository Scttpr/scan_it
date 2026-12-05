// Package hostagent is the continuous host agent (`run --agent`): the
// host inventory at an interval, and process-level connections sampled
// from the host's socket table, aggregated into the same one-minute
// conversation buckets as flow export.
//
// # What the edges mean
//
// The socket table is sampled (default every 15 seconds). A connection
// that opens and closes between two samples is never seen: these edges
// mean "seen at least once during this minute", not "all traffic". No
// platform gives per-connection byte counts without privileges or cgo, so
// the conversations carry no volumes (bytes and packets are zero), flows
// counts the distinct connections seen, and presence_only is set (sampled
// is kept for counters scaled from sampled packets).
//
// Direction comes from the listening sockets: a connection on a local port
// that has a listener was accepted by this host (the remote end is the
// source, the listening process is dst_process); otherwise this host
// initiated it (src_process).
//
// # Privacy and safety
//
// Process name and executable path only, with the profile directory
// replaced by a placeholder unless user names are allowed by the policy;
// never arguments, environment or account names (unless the policy
// switches allow user names). The agent opens no socket of its own to look
// at the host, never a listening one; it only reads the socket table. It
// describes only its own host: every endpoint on one of the host's
// addresses carries the agent_id.
package hostagent

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/adapter"
	"scanit.local/scanit/internal/collector/flow"
	"scanit.local/scanit/internal/collector/health"
	"scanit.local/scanit/internal/collector/hostinv"
	"scanit.local/scanit/internal/collector/sockets"
)

// Defaults.
const (
	DefaultInventoryInterval = time.Hour
	DefaultSampleInterval    = 15 * time.Second
	MinSampleInterval        = 5 * time.Second
	maxSeen                  = 1 << 16
	maxToolsSeen             = 32
)

// Config configures the agent.
type Config struct {
	Inventory *hostinv.Adapter // nil: no inventory
	Source    sockets.Source   // nil: no connection sampling
	// Usernames reports whether the effective policy allows user names
	// (paths are then not redacted). Called at each inventory.
	Usernames func() bool
	// ToolFor names the remote-access tool a process name belongs to, if
	// any (remote-access detection); may be nil.
	ToolFor func(process string) string

	InventoryInterval time.Duration
	SampleInterval    time.Duration
	Agg               flow.AggConfig
	Health            *health.Component
	Log               *slog.Logger
	Now               func() time.Time
	// Addrs returns this host's own addresses; default: the net package.
	Addrs func() []netip.Addr
}

// Agent runs the host agent.
type Agent struct {
	cfg Config
	log *slog.Logger
	agg *flow.Aggregator

	mu       sync.Mutex
	seen     map[connKey]bool // connections of the previous sample
	tools    map[string]bool  // remote-access tools seen running
	selfIDs  []*scanitv1.Identifier
	samples  uint64
	lastNote string
	usage    Usage
}

type connKey struct {
	proto         uint8
	local, remote netip.AddrPort
}

// New returns an Agent.
func New(cfg Config) *Agent {
	if cfg.InventoryInterval <= 0 {
		cfg.InventoryInterval = DefaultInventoryInterval
	}
	if cfg.SampleInterval <= 0 {
		cfg.SampleInterval = DefaultSampleInterval
	}
	cfg.SampleInterval = max(cfg.SampleInterval, MinSampleInterval)
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Addrs == nil {
		cfg.Addrs = localAddrs
	}
	if cfg.Usernames == nil {
		cfg.Usernames = func() bool { return false }
	}
	log := adapter.Logger(cfg.Log)
	cfg.Agg.Source = scanitv1.Source_SOURCE_AGENT
	cfg.Agg.Log = log
	return &Agent{cfg: cfg, log: log, seen: map[connKey]bool{}, tools: map[string]bool{}}
}

// localAddrs returns this host's own addresses on physical interfaces:
// only those carry the agent_id. Bridge, tunnel and container interfaces
// are left out (their addresses repeat across hosts or belong to guests).
func localAddrs() []netip.Addr {
	var out []netip.Addr
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, in := range ifs {
		if in.Flags&net.FlagLoopback != 0 || hostinv.VirtualInterface(in.Name) {
			continue
		}
		addrs, _ := in.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && !p.Addr().IsLoopback() && !p.Addr().IsLinkLocalUnicast() {
				out = append(out, p.Addr().Unmap())
			}
		}
	}
	return out
}

// aggregator returns the aggregator, creating it on first use.
func (a *Agent) aggregator() *flow.Aggregator {
	if a.agg == nil {
		a.agg = flow.NewAggregator(a.cfg.Agg)
		a.refreshSelf()
	}
	return a.agg
}

// refreshSelf gives the aggregator this host's current addresses and
// identity (open buckets are kept).
func (a *Agent) refreshSelf() {
	addrs := map[netip.Addr]bool{}
	for _, ip := range a.cfg.Addrs() {
		addrs[ip] = true
	}
	a.agg.SetSelf(addrs, a.selfIDs)
}

// Inventory collects and emits the host inventory once.
func (a *Agent) Inventory(ctx context.Context, sink adapter.Sink) error {
	if a.cfg.Inventory == nil {
		return nil
	}
	dev, notes, err := a.cfg.Inventory.Collect(ctx, a.cfg.Usernames())
	if err != nil {
		return err
	}
	var ids []*scanitv1.Identifier
	for _, id := range dev.GetIdentifiers() {
		if id.GetKind() == scanitv1.IdentifierKind_IDENTIFIER_KIND_AGENT_ID {
			ids = append(ids, id)
		}
	}
	a.mu.Lock()
	tools := make([]string, 0, len(a.tools))
	for t := range a.tools {
		tools = append(tools, t)
	}
	if len(ids) > 0 {
		a.selfIDs = ids
	}
	a.aggregator()
	a.refreshSelf() // addresses may have changed too
	a.mu.Unlock()
	if len(tools) > 0 {
		slices.Sort(tools)
		dev.Attributes = append(dev.Attributes, &scanitv1.Attribute{Key: "remote_access.tools", Value: strings.Join(tools, ","), Confidence: 80})
	}
	if len(notes) > 0 {
		a.mu.Lock()
		a.lastNote = notes[0]
		a.mu.Unlock()
		for _, n := range notes {
			a.log.Info("host agent: partial inventory", "note", n)
		}
	}
	if err := sink.Emit(ctx, &scanitv1.Observation{
		Source: scanitv1.Source_SOURCE_AGENT, ObservedAt: timestamppb.New(a.cfg.Now()),
		Kind: &scanitv1.Observation_Device{Device: dev},
	}); err != nil {
		return err
	}
	a.cfg.Health.Add(1)
	return nil
}

// Sample reads the socket table once and aggregates its connections.
func (a *Agent) Sample(ctx context.Context) (int, error) {
	if a.cfg.Source == nil {
		return 0, nil
	}
	snap, err := a.cfg.Source.Snapshot(ctx)
	if err != nil {
		return 0, err
	}
	now := a.cfg.Now()
	dir := sockets.NewDirection(snap)
	a.mu.Lock()
	defer a.mu.Unlock()
	agg := a.aggregator()
	next := make(map[connKey]bool, len(a.seen))
	n := 0
	for _, s := range snap.Socks {
		if !s.Established() {
			continue
		}
		k := connKey{s.Proto, s.Local, s.Remote}
		if len(next) < maxSeen {
			next[k] = true
		}
		r := flow.Record{Proto: s.Proto, Oriented: true, PresenceOnly: true, Continuation: a.seen[k], End: now}
		inbound, lpid := dir.Inbound(s)
		name := snap.Procs[s.PID].Name
		if inbound && name == "" {
			// A forked worker may not be described; its listener is.
			name = snap.Procs[lpid].Name
		}
		if inbound {
			r.Src, r.SrcPort, r.Dst, r.DstPort, r.DstProcess = s.Remote.Addr(), s.Remote.Port(), s.Local.Addr(), s.Local.Port(), name
		} else {
			r.Src, r.SrcPort, r.Dst, r.DstPort, r.SrcProcess = s.Local.Addr(), s.Local.Port(), s.Remote.Addr(), s.Remote.Port(), name
		}
		if a.cfg.ToolFor != nil && name != "" {
			if t := a.cfg.ToolFor(name); t != "" && (a.tools[t] || len(a.tools) < maxToolsSeen) {
				a.tools[t] = true
			}
		}
		agg.Add(&r, now)
		n++
	}
	a.seen = next
	a.samples++
	if snap.Partial {
		a.lastNote = snap.Note
	}
	return n, nil
}

// Flush emits closed buckets (all with force).
func (a *Agent) Flush(ctx context.Context, force bool, sink adapter.Sink) (int, error) {
	a.mu.Lock()
	agg := a.aggregator()
	a.mu.Unlock()
	before := agg.Stats().Emitted
	err := agg.Flush(ctx, a.cfg.Now(), force, sink)
	n := int(agg.Stats().Emitted - before)
	a.cfg.Health.Add(uint64(n))
	return n, err
}

// Run runs the agent until ctx ends. after is called after a flush that
// emitted something (to push a partial batch); it may be nil.
func (a *Agent) Run(ctx context.Context, sink adapter.Sink, after func(context.Context)) error {
	inv := time.NewTimer(0)
	defer inv.Stop()
	sample := time.NewTicker(a.cfg.SampleInterval)
	defer sample.Stop()
	flush := time.NewTicker(5 * time.Second)
	defer flush.Stop()
	report := time.NewTicker(10 * time.Minute)
	defer report.Stop()
	usage0 := ReadUsage()
	start := time.Now()
	status := func(err error) {
		a.mu.Lock()
		u := a.usage
		note := a.lastNote
		a.mu.Unlock()
		switch {
		case err != nil:
			a.cfg.Health.Set(false, err.Error())
		default:
			d := fmt.Sprintf("cpu %.2f%% of a core, rss %d MiB", u.CPUPercent, u.RSS>>20)
			if note != "" {
				d += "; partial: " + note
			}
			a.cfg.Health.Set(true, d)
		}
	}
	if a.cfg.Source != nil {
		if _, err := a.Sample(ctx); err != nil {
			a.log.Warn("host agent: cannot read the socket table", "err", err)
			status(err)
		}
	}
	for {
		select {
		case <-ctx.Done():
			final, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			if n, err := a.Flush(final, true, sink); n > 0 && err == nil && after != nil {
				after(final)
			}
			cancel()
			u := a.measure(usage0, start)
			a.log.Info("host agent stopped", "samples", a.samples, "cpu_percent", fmt.Sprintf("%.3f", u.CPUPercent), "rss_mib", u.RSS>>20)
			return nil
		case <-inv.C:
			err := a.Inventory(ctx, sink)
			if err != nil && ctx.Err() == nil {
				a.log.Warn("host agent: inventory failed", "err", err)
			} else if after != nil {
				after(ctx)
			}
			status(err)
			inv.Reset(a.cfg.InventoryInterval)
		case <-sample.C:
			if _, err := a.Sample(ctx); err != nil && ctx.Err() == nil {
				a.log.Warn("host agent: cannot read the socket table", "err", err)
				status(err)
			}
		case <-flush.C:
			if n, err := a.Flush(ctx, false, sink); err != nil && ctx.Err() == nil {
				a.log.Warn("host agent: conversations could not be queued", "err", err)
			} else if n > 0 && after != nil {
				after(ctx)
			}
			a.measure(usage0, start)
			status(nil)
		case <-report.C:
			u := a.measure(usage0, start)
			a.log.Info("host agent", "samples", a.samples, "cpu_percent", fmt.Sprintf("%.3f", u.CPUPercent), "rss_mib", u.RSS>>20,
				"heap_mib", u.Heap>>20, "goroutines", runtime.NumGoroutine())
		}
	}
}

// measure updates the agent's own resource use since start.
func (a *Agent) measure(u0 Usage, start time.Time) Usage {
	u := ReadUsage()
	if el := time.Since(start).Seconds(); el > 0 {
		u.CPUPercent = (u.CPU - u0.CPU).Seconds() / el * 100
	}
	a.mu.Lock()
	a.usage = u
	a.mu.Unlock()
	return u
}

// Usage is the process's own resource use.
type Usage struct {
	CPU        time.Duration // user + system since process start
	RSS        uint64        // resident set size, bytes (0 when unknown)
	Heap       uint64
	CPUPercent float64
}

// ReadUsage measures the current process.
func ReadUsage() Usage {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	u := Usage{Heap: ms.HeapInuse}
	u.CPU, u.RSS = processUsage()
	if u.RSS == 0 {
		u.RSS = ms.Sys
	}
	return u
}
