package flow

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"scanit.local/scanit/internal/collector/adapter"
)

const (
	maxDatagram    = 65535
	readBufferSize = 4 << 20
	maxListeners4  = 16
)

// Config configures a Receiver.
type Config struct {
	// Listen holds the UDP addresses to listen on ("10.0.0.5:2055"). Empty
	// means the receiver does nothing: no socket is opened unless asked.
	Listen []string
	// Exporters is the allow-list of source addresses. Datagrams from any
	// other address are dropped and counted. Required when Listen is set.
	Exporters []netip.Prefix
	// DefaultSampling scales NetFlow v9 and IPFIX records of exporters that
	// announce no sampling rate (0 or 1: unsampled).
	DefaultSampling uint64
	Agg             AggConfig
	Log             *slog.Logger
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// ParsePrefixes reads a comma-separated list of addresses and CIDRs.
func ParsePrefixes(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if p, err := netip.ParsePrefix(part); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(part)
		if err != nil || a.Zone() != "" {
			return nil, fmt.Errorf("%q is not an IP address or CIDR", part)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

// Stats counts datagrams.
type Stats struct {
	Datagrams      uint64 // accepted from an allowed exporter
	NotAllowed     uint64 // dropped: source not in the allow-list
	UnknownFormat  uint64
	DecodeErrors   uint64 // datagrams that ended in a decode error
	Records        uint64 // flow records decoded
	ByFormat       [5]uint64
	Templates      TemplateStats
	Aggregator     AggStats
	LiveConvs      int
	ListeningAddrs []string
}

// Receiver listens for flow export and feeds an Aggregator.
type Receiver struct {
	cfg Config
	log *slog.Logger
	agg *Aggregator

	// tmu guards the template caches, shared by all sockets.
	tmu       sync.Mutex
	templates *Templates

	conns []*net.UDPConn
	wg    sync.WaitGroup

	datagrams, notAllowed, unknown, decodeErrors, records atomic.Uint64
	byFormat                                              [5]atomic.Uint64
	lastRefusedLog                                        atomic.Int64
}

// NewReceiver validates the configuration. It opens nothing.
func NewReceiver(cfg Config) (*Receiver, error) {
	if len(cfg.Listen) > maxListeners4 {
		return nil, errors.New("flow: too many listen addresses")
	}
	if len(cfg.Listen) > 0 && len(cfg.Exporters) == 0 {
		return nil, errors.New("flow: an allow-list of exporter addresses is required (--flow-exporters)")
	}
	for _, addr := range cfg.Listen {
		_, err := netip.ParseAddrPort(addr)
		if err != nil {
			return nil, fmt.Errorf("flow: listen address %q must be ip:port: %w", addr, err)
		}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	log := cfg.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	cfg.Agg.Log = log
	t := NewTemplates()
	t.DefaultSampling = cfg.DefaultSampling
	return &Receiver{cfg: cfg, log: log, agg: NewAggregator(cfg.Agg), templates: t}, nil
}

// Enabled reports whether any listen address is configured.
func (r *Receiver) Enabled() bool { return len(r.cfg.Listen) > 0 }

// Aggregator returns the aggregator fed by this receiver.
func (r *Receiver) Aggregator() *Aggregator { return r.agg }

// Addrs returns the addresses actually bound (useful with port 0 in tests).
func (r *Receiver) Addrs() []string {
	out := make([]string, len(r.conns))
	for i, c := range r.conns {
		out[i] = c.LocalAddr().String()
	}
	return out
}

// Start opens the sockets and starts one reader per socket. The readers
// stop when ctx ends.
func (r *Receiver) Start(ctx context.Context) error {
	for _, addr := range r.cfg.Listen {
		ua, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			r.close()
			return fmt.Errorf("flow: %w", err)
		}
		conn, err := net.ListenUDP("udp", ua)
		if err != nil {
			r.close()
			return fmt.Errorf("flow: listen %s: %w", addr, err)
		}
		_ = conn.SetReadBuffer(readBufferSize) // best effort
		r.conns = append(r.conns, conn)
		if ua.IP.IsUnspecified() {
			r.log.Warn("the flow receiver listens on every interface; flow export is unauthenticated UDP and belongs on a management network", "addr", addr)
		}
	}
	for _, conn := range r.conns {
		r.wg.Add(1)
		go r.read(ctx, conn)
	}
	if len(r.conns) > 0 {
		r.log.Info("flow receiver listening", "addrs", r.Addrs(), "exporters", fmt.Sprint(r.cfg.Exporters))
		go func() {
			<-ctx.Done()
			r.close()
		}()
	}
	return nil
}

func (r *Receiver) close() {
	for _, c := range r.conns {
		_ = c.Close()
	}
}

// Wait blocks until the readers have stopped.
func (r *Receiver) Wait() { r.wg.Wait() }

func (r *Receiver) allowed(a netip.Addr) bool {
	for _, p := range r.cfg.Exporters {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (r *Receiver) read(ctx context.Context, conn *net.UDPConn) {
	defer r.wg.Done()
	buf := make([]byte, maxDatagram)
	recs := make([]Record, 0, 64)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			r.log.Warn("flow receiver read error", "err", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
			continue
		}
		recs = r.Handle(from.Addr().Unmap(), buf[:n], recs[:0])
	}
}

// Handle processes one datagram from an exporter address: allow-list,
// format detection, decoding, aggregation. scratch is reused for records.
// The datagram is not retained.
func (r *Receiver) Handle(from netip.Addr, b []byte, scratch []Record) []Record {
	if !r.allowed(from) {
		r.notAllowed.Add(1)
		// At most one log line per minute: a flood must not fill the log.
		now := r.cfg.Now().Unix()
		if last := r.lastRefusedLog.Load(); now-last >= 60 && r.lastRefusedLog.CompareAndSwap(last, now) {
			r.log.Warn("flow datagram from an address that is not an allowed exporter dropped", "from", from, "dropped_total", r.notAllowed.Load())
		}
		return scratch
	}
	now := r.cfg.Now()
	format := Detect(b)
	var err error
	recs := scratch
	switch format {
	case FormatNetFlow5:
		recs, err = DecodeNetFlow5(b, recs)
	case FormatSFlow5:
		recs, err = DecodeSFlow5(b, recs)
	case FormatNetFlow9:
		r.tmu.Lock()
		recs, err = r.templates.DecodeNetFlow9(from, b, now, recs)
		r.tmu.Unlock()
	case FormatIPFIX:
		r.tmu.Lock()
		recs, err = r.templates.DecodeIPFIX(from, b, now, recs)
		r.tmu.Unlock()
	default:
		r.unknown.Add(1)
		return scratch
	}
	r.datagrams.Add(1)
	r.byFormat[format].Add(1)
	if err != nil {
		r.decodeErrors.Add(1)
	}
	r.records.Add(uint64(len(recs)))
	for i := range recs {
		recs[i].Exporter = from
		r.agg.Add(&recs[i], now)
	}
	return recs
}

// Stats returns a snapshot of all counters.
func (r *Receiver) Stats() Stats {
	s := Stats{
		Datagrams: r.datagrams.Load(), NotAllowed: r.notAllowed.Load(), UnknownFormat: r.unknown.Load(),
		DecodeErrors: r.decodeErrors.Load(), Records: r.records.Load(),
		Aggregator: r.agg.Stats(), LiveConvs: r.agg.Live(), ListeningAddrs: r.Addrs(),
	}
	for i := range s.ByFormat {
		s.ByFormat[i] = r.byFormat[i].Load()
	}
	r.tmu.Lock()
	s.Templates = r.templates.Stats()
	r.tmu.Unlock()
	return s
}

// Run flushes closed buckets to sink every few seconds until ctx ends, then
// flushes what is left. after is called after each flush that emitted
// something (to push a partial batch); it may be nil.
func (r *Receiver) Run(ctx context.Context, sink adapter.Sink, after func(context.Context)) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	lastLog := r.cfg.Now()
	flush := func(ctx context.Context, force bool) {
		before := r.agg.Stats().Emitted
		if err := r.agg.Flush(ctx, r.cfg.Now(), force, sink); err != nil && ctx.Err() == nil {
			r.log.Warn("flow conversations could not be queued", "err", err)
		}
		if r.agg.Stats().Emitted != before && after != nil {
			after(ctx)
		}
	}
	for {
		select {
		case <-ctx.Done():
			r.Wait()
			// The last, partial minute is flushed too: better a short
			// bucket than a lost one. The network is not tried any more.
			final, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			flush(final, true)
			cancel()
			return
		case <-tick.C:
			flush(ctx, false)
			if now := r.cfg.Now(); now.Sub(lastLog) >= time.Minute {
				lastLog = now
				s := r.Stats()
				r.log.Info("flow receiver", "datagrams", s.Datagrams, "records", s.Records, "not_allowed", s.NotAllowed,
					"unknown_format", s.UnknownFormat, "decode_errors", s.DecodeErrors, "no_template", s.Templates.NoTemplate,
					"conversations_emitted", s.Aggregator.Emitted, "dropped_noise", s.Aggregator.DroppedNoise,
					"overflow_conversations", s.Aggregator.OverflowConversations, "live_conversations", s.LiveConvs)
			}
		}
	}
}
