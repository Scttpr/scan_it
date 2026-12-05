package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"time"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/accesslog"
	"scanit.local/scanit/internal/collector/agent"
	"scanit.local/scanit/internal/collector/flow"
	"scanit.local/scanit/internal/collector/health"
	"scanit.local/scanit/internal/collector/hostagent"
	"scanit.local/scanit/internal/collector/hostinv"
	"scanit.local/scanit/internal/collector/identity"
	"scanit.local/scanit/internal/collector/policy"
	"scanit.local/scanit/internal/collector/remoteaccess"
	"scanit.local/scanit/internal/collector/sockets"
)

// liveState is shared by the long-running parts of `run`: the effective
// policy from the last poll, the component health reported on every poll,
// and the remote-access signatures.
type liveState struct {
	policy atomic.Pointer[policy.Effective]
	comps  health.Set
	table  *remoteaccess.Table
}

// domainsAllowed is the server half of the domain switch: false until the
// first poll has brought a policy.
func (s *liveState) domainsAllowed() bool {
	p := s.policy.Load()
	return p != nil && p.CollectDomains
}

func (s *liveState) accountsAllowed() bool {
	p := s.policy.Load()
	return p != nil && p.CollectAccessAccounts
}

func (s *liveState) usernames() bool {
	p := s.policy.Load()
	return p != nil && p.CollectUsernames
}

// accessOpts are the flags of the access-log paths and of remote-access
// detection.
type accessOpts struct {
	gateway    string
	accounts   bool
	signatures string
}

func (o *accessOpts) registerAccess(fs *flag.FlagSet) {
	fs.StringVar(&o.gateway, "access-gateway", "", "address of the VPN concentrator: VPN sessions become conversations to it (default: to the address assigned to the session)")
	fs.BoolVar(&o.accounts, "collect-access-accounts", false, "send VPN and firewall account names with third-party access (personal data; off by default)")
	fs.StringVar(&o.signatures, "remote-access-signatures", "", "JSON file extending the built-in remote-access tool signatures")
}

func (o *accessOpts) options() (accesslog.Options, error) {
	var opts accesslog.Options
	opts.Accounts = o.accounts
	if o.gateway != "" {
		a, err := netip.ParseAddr(o.gateway)
		if err != nil || a.Zone() != "" {
			return opts, fmt.Errorf("--access-gateway: %q is not an IP address", o.gateway)
		}
		opts.Gateway = a.Unmap()
	}
	return opts, nil
}

func (o *accessOpts) table() (*remoteaccess.Table, error) {
	t, err := remoteaccess.Load(o.signatures)
	if err != nil {
		return nil, fmt.Errorf("--remote-access-signatures: %w", err)
	}
	return t, nil
}

// logSpec is one --access-log or --follow-log entry: type:path.
type logSpec struct{ typ, path string }

func parseLogSpecs(s string) ([]logSpec, error) {
	var out []logSpec
	for _, part := range splitCSV(s) {
		typ, path, ok := strings.Cut(part, ":")
		if !ok || path == "" {
			return nil, fmt.Errorf("%q: expected <type>:<path> with type one of %s", part, strings.Join(accesslog.Types, ", "))
		}
		known := false
		for _, t := range accesslog.Types {
			known = known || t == typ
		}
		if !known {
			return nil, fmt.Errorf("%q: unknown type %q (known: %s)", part, typ, strings.Join(accesslog.Types, ", "))
		}
		out = append(out, logSpec{typ, path})
	}
	return out, nil
}

// agentFlags are the flags of `run --agent`.
type agentFlags struct {
	enabled     bool
	inventory   time.Duration
	sample      time.Duration
	connections bool
	idFile      string
}

func (a *agentFlags) registerAgent(fs *flag.FlagSet) {
	fs.BoolVar(&a.enabled, "agent", false, "run the host agent: inventory of this host and its process-level connections (needs the agent mode)")
	fs.DurationVar(&a.inventory, "agent-inventory-interval", hostagent.DefaultInventoryInterval, "time between two host inventories")
	fs.DurationVar(&a.sample, "agent-sample-interval", hostagent.DefaultSampleInterval, "time between two readings of the socket table (at least 5s)")
	fs.BoolVar(&a.connections, "agent-connections", true, "sample the socket table for process-level connections")
	fs.StringVar(&a.idFile, "agent-id-file", "", "file whose content identifies this host when it has no machine id (containers); hashed like a machine id")
}

// startAgent starts the host agent when --agent is set.
func startAgent(ctx context.Context, r *runFlags, modes []scanitv1.CollectorMode, pusher *agent.Pusher, ls *liveState, log *slog.Logger) (<-chan struct{}, error) {
	done := make(chan struct{})
	if !r.enabled {
		close(done)
		return done, nil
	}
	if err := identity.RequireMode(modes, scanitv1.CollectorMode_COLLECTOR_MODE_AGENT, "the host agent (--agent)"); err != nil {
		close(done)
		return done, err
	}
	comp := health.New("agent", nil)
	ls.comps.Add(comp)
	cfg := hostagent.Config{
		Inventory:         hostinv.New(hostinv.Config{EmitAgentID: true, AgentIDFile: r.idFile}),
		Usernames:         ls.usernames,
		ToolFor:           ls.table.ToolFor,
		InventoryInterval: r.inventory,
		SampleInterval:    r.sample,
		Agg:               flow.AggConfig{Annotate: ls.table.Annotate},
		Health:            comp,
		Log:               log,
	}
	if r.connections {
		cfg.Source = sockets.NewSource(func(p string) string {
			if ls.usernames() {
				return p
			}
			return hostinv.RedactProfile(p)
		})
	}
	a := hostagent.New(cfg)
	stream := agent.NewStream(pusher, agent.StreamOptions{BatchSize: r.batchSize})
	go func() {
		defer close(done)
		if err := a.Run(ctx, stream, func(c context.Context) {
			if err := stream.Flush(c, ctx.Err() != nil); err != nil {
				log.Warn("host agent observations could not be pushed or spooled", "err", err)
			}
		}); err != nil {
			log.Error("host agent stopped", "err", err)
		}
	}()
	log.Info("host agent started", "inventory_interval", cfg.InventoryInterval.String(), "sample_interval", cfg.SampleInterval.String(), "connections", cfg.Source != nil)
	return done, nil
}

// startFollow starts one follower per --follow-log entry.
func startFollow(ctx context.Context, r *runFlags, modes []scanitv1.CollectorMode, pusher *agent.Pusher, ls *liveState, log *slog.Logger) (<-chan struct{}, error) {
	done := make(chan struct{})
	specs, err := parseLogSpecs(r.followLog)
	if err != nil || len(specs) == 0 {
		close(done)
		if err != nil {
			return done, fmt.Errorf("--follow-log: %w", err)
		}
		return done, nil
	}
	if err := identity.RequireMode(modes, scanitv1.CollectorMode_COLLECTOR_MODE_IMPORT, "following access logs (--follow-log)"); err != nil {
		close(done)
		return done, err
	}
	opts, err := r.options()
	if err != nil {
		close(done)
		return done, err
	}
	// Accounts need the server policy as well as the local flag.
	opts.AccountsAllowed = ls.accountsAllowed
	var followers []*accesslog.Follower
	for _, s := range specs {
		if _, err := os.Stat(s.path); err != nil {
			close(done)
			return done, fmt.Errorf("--follow-log %s: %w", s.path, err)
		}
		followers = append(followers, &accesslog.Follower{
			Type: s.typ, Path: s.path, Options: opts,
			Agg: flow.AggConfig{RecordTimeSkew: 2 * time.Minute, Annotate: ls.table.Annotate}, Log: log,
		})
	}
	comp := health.New("access-logs", nil)
	ls.comps.Add(comp)
	stream := agent.NewStream(pusher, agent.StreamOptions{BatchSize: r.batchSize})
	go func() {
		defer close(done)
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		lastFlush := time.Now()
		var emitted uint64
		pass := func(c context.Context, force bool) {
			var errs []error
			n := 0
			for _, f := range followers {
				k, err := f.Flush(c, force, stream)
				n += k
				if err != nil {
					errs = append(errs, err)
				}
			}
			emitted += uint64(n) //nolint:gosec // G115: a count
			comp.SetCount(emitted)
			if err := errors.Join(errs...); err != nil {
				comp.Set(false, err.Error())
			} else {
				comp.Set(true, fmt.Sprintf("following %d log(s)", len(followers)))
			}
			if n > 0 {
				if err := stream.Flush(c, ctx.Err() != nil); err != nil {
					log.Warn("access-log observations could not be pushed or spooled", "err", err)
				}
			}
		}
		for {
			select {
			case <-ctx.Done():
				final, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
				pass(final, true)
				cancel()
				for _, f := range followers {
					f.Close()
				}
				return
			case <-tick.C:
				for _, f := range followers {
					if err := f.Poll(ctx); err != nil {
						comp.Set(false, err.Error())
					}
				}
				if time.Since(lastFlush) >= 5*time.Second {
					lastFlush = time.Now()
					pass(ctx, false)
				}
			}
		}
	}()
	log.Info("following access logs", "logs", len(followers))
	return done, nil
}

func withAnnotate(c flow.AggConfig, f func(*scanitv1.ConversationSighting)) flow.AggConfig {
	c.Annotate = f
	return c
}

// bundleConnections samples this host's connections for d (one-shot mode
// for machines where nothing may be installed) into sink.
func bundleConnections(ctx context.Context, d time.Duration, annotate func(*scanitv1.ConversationSighting), log *slog.Logger, sink agentSink) error {
	interval := min(hostagent.DefaultSampleInterval, max(d/4, hostagent.MinSampleInterval))
	a := hostagent.New(hostagent.Config{
		Source: sockets.NewSource(hostinv.RedactProfile), SampleInterval: interval,
		Agg: flow.AggConfig{Annotate: annotate}, Log: log,
	})
	end := time.Now().Add(d)
	samples := 0
	for {
		if _, err := a.Sample(ctx); err != nil {
			return fmt.Errorf("connections: %w", err)
		}
		samples++
		wait := time.Until(end)
		if wait <= 0 {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(min(interval, wait)):
		}
	}
	n, err := a.Flush(ctx, true, sink)
	log.Info("connections sampled", "samples", samples, "conversations", n, "duration", d.String())
	return err
}

// agentSink is what bundleConnections writes to.
type agentSink interface {
	Emit(context.Context, *scanitv1.Observation) error
}
