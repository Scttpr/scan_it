package accesslog

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/adapter"
	"scanit.local/scanit/internal/collector/flow"
)

// maxSnapshotBytes bounds a status file read as a whole.
const maxSnapshotBytes = 64 << 20

// Stats counts what an import or a follower did.
type Stats struct {
	Lines    int // lines read
	Records  int // sessions or connections aggregated
	Dropped  int // refused connections (firewall), not conversations
	Skipped  int // lines that could not be read
	Overlong int // lines longer than MaxLine, skipped
}

// readLines reads a whole (small) file as trimmed, non-empty lines.
func readLines(r io.Reader) []string {
	var out []string
	_, _ = scanLines(io.LimitReader(r, maxSnapshotBytes), func(b []byte) bool {
		if s := string(bytes.TrimSpace(b)); s != "" {
			out = append(out, s)
		}
		return len(out) < 1<<20
	})
	return out
}

// scanLines calls fn for each complete line (without its newline), skipping
// lines longer than MaxLine. fn returns false to stop.
func scanLines(r io.Reader, fn func([]byte) bool) (overlong int, err error) {
	br := bufio.NewReaderSize(r, 64<<10)
	var long []byte
	skipping := false
	for {
		chunk, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			if !skipping && len(long)+len(chunk) <= MaxLine {
				long = append(long, chunk...)
			} else {
				if !skipping {
					overlong++
				}
				skipping, long = true, long[:0]
			}
			continue
		}
		line := chunk
		if len(long) > 0 {
			line = append(long, chunk...)
		}
		switch {
		case skipping:
		case len(line) > MaxLine+1:
			overlong++
		case len(line) > 0:
			if !fn(bytes.TrimRight(line, "\r\n")) {
				return overlong, nil
			}
		}
		skipping, long = false, long[:0]
		if err != nil {
			if errors.Is(err, io.EOF) {
				return overlong, nil
			}
			return overlong, err
		}
	}
}

// source is the observation source of a type.
func source(t string) scanitv1.Source {
	if IsVPN(t) {
		return scanitv1.Source_SOURCE_VPN_LOG
	}
	return scanitv1.Source_SOURCE_FIREWALL_LOG
}

// lineParser reads one line of an appended log; it returns records to add.
type lineParser struct {
	typ string
	o   *Options
	ovp openVPNLog
	swn strongSwanLog
	st  *Stats
}

func (p *lineParser) parse(line string) (flow.Record, bool) {
	p.st.Lines++
	var s session
	var c conn
	var ok, drop, bad bool
	switch p.typ {
	case OpenVPNLog:
		if s, ok = p.ovp.line(line, p.o); !ok {
			return flow.Record{}, false // most log lines are not sessions
		}
	case StrongSwanLog:
		if s, ok = p.swn.line(line, p.o); !ok {
			return flow.Record{}, false
		}
	case Filterlog:
		c, drop, bad = filterlogLine(line, p.o)
	case CEF:
		c, drop, bad = cefLine(line, p.o)
	case FirewallJSONL:
		c, drop, bad = firewallJSON(line, p.o)
	default:
		return flow.Record{}, false
	}
	switch {
	case drop:
		p.st.Dropped++
		return flow.Record{}, false
	case bad:
		p.st.Skipped++
		return flow.Record{}, false
	}
	var r flow.Record
	if IsVPN(p.typ) {
		r, ok = p.o.vpnRecord(s)
	} else {
		r, ok = p.o.fwRecord(c)
	}
	if !ok {
		p.st.Skipped++
		return r, false
	}
	p.st.Records++
	return r, true
}

// Import reads a whole file of the given type into sink.
func Import(ctx context.Context, typ string, r io.Reader, o Options, agg flow.AggConfig, sink adapter.Sink) (Stats, error) {
	var st Stats
	agg.UseRecordTime = true
	agg.Source = source(typ)
	a := flow.NewAggregator(agg)
	add := func(rec flow.Record) {
		a.Add(&rec, o.now())
		st.Records++
	}
	in := adapter.LimitInput(r, MaxFileBytes, 0)
	var err error
	switch typ {
	case OpenVPNStatus, WireGuardDump:
		var sessions []session
		if typ == OpenVPNStatus {
			sessions = parseOpenVPNStatus(in, &o)
		} else {
			sessions = parseWireGuardDump(in, &o)
		}
		for _, s := range sessions {
			if rec, ok := o.vpnRecord(s); ok {
				add(rec)
			} else {
				st.Skipped++
			}
		}
	case VPNCSV:
		st.Skipped = vpnCSV(adapter.LimitInput(in, 0, MaxLine), &o, func(s session) {
			if rec, ok := o.vpnRecord(s); ok {
				add(rec)
			} else {
				st.Skipped++
			}
		})
	case FirewallCSV:
		st.Dropped, st.Skipped = firewallCSV(adapter.LimitInput(in, 0, MaxLine), &o, func(c conn) {
			if rec, ok := o.fwRecord(c); ok {
				add(rec)
			} else {
				st.Skipped++
			}
		})
	case OpenVPNLog, StrongSwanLog, Filterlog, CEF, FirewallJSONL:
		p := &lineParser{typ: typ, o: &o, st: &st}
		st.Overlong, err = scanLines(in, func(b []byte) bool {
			if st.Lines >= MaxLines {
				err = fmt.Errorf("access log: more than %d lines", MaxLines)
				return false
			}
			if rec, ok := p.parse(string(b)); ok {
				a.Add(&rec, o.now())
			}
			if st.Lines%4096 == 0 {
				_ = a.Flush(ctx, o.now(), false, sink)
			}
			return ctx.Err() == nil
		})
	default:
		return st, fmt.Errorf("access log: unknown type %q (known: %v)", typ, Types)
	}
	ferr := a.Flush(ctx, o.now(), true, sink)
	return st, errors.Join(err, ferr)
}

// Follower follows one access log live (`run --follow-log`). Appended logs
// are read from their end at start (history is imported with `import`),
// across rotation and truncation; status files are read again when they
// change, and only the bytes added since the previous reading are counted
// (sessions already open at start are reported without volume).
type Follower struct {
	Type     string
	Path     string
	Options  Options
	Agg      flow.AggConfig
	Interval time.Duration // default 5 s
	Log      *slog.Logger

	agg     *flow.Aggregator
	f       *os.File
	fi      os.FileInfo
	off     int64
	partial []byte
	parser  *lineParser
	prev    map[string]session
	snapMod time.Time
	snapLen int64
	Stats   Stats
}

func (f *Follower) init() {
	if f.agg != nil {
		return
	}
	cfg := f.Agg
	cfg.Source = source(f.Type)
	f.agg = flow.NewAggregator(cfg)
	f.parser = &lineParser{typ: f.Type, o: &f.Options, st: &f.Stats}
}

// Poll reads what is new.
func (f *Follower) Poll(ctx context.Context) error {
	f.init()
	if snapshotType(f.Type) {
		return f.pollSnapshot()
	}
	return f.pollLines(ctx)
}

func (f *Follower) pollSnapshot() error {
	fi, err := os.Stat(f.Path)
	if err != nil {
		return err
	}
	if fi.ModTime().Equal(f.snapMod) && fi.Size() == f.snapLen {
		return nil
	}
	f.snapMod, f.snapLen = fi.ModTime(), fi.Size()
	file, err := openLog(f.Path)
	if err != nil {
		return err
	}
	var sessions []session
	if f.Type == OpenVPNStatus {
		sessions = parseOpenVPNStatus(file, &f.Options)
	} else {
		sessions = parseWireGuardDump(file, &f.Options)
	}
	_ = file.Close()
	first := f.prev == nil
	next := make(map[string]session, len(sessions))
	now := f.Options.now()
	for _, s := range sessions {
		k := s.key()
		if len(next) < maxSessions {
			next[k] = s
		}
		cur := s
		if old, ok := f.prev[k]; ok && s.rx >= old.rx && s.tx >= old.tx {
			cur.rx, cur.tx = s.rx-old.rx, s.tx-old.tx
		} else if first || ok {
			cur.rx, cur.tx = 0, 0 // open before we looked, or counters reset
		}
		cur.at = now
		if rec, ok := f.Options.vpnRecord(cur); ok {
			f.agg.Add(&rec, now)
			f.Stats.Records++
		}
	}
	f.prev = next
	return nil
}

func (f *Follower) pollLines(ctx context.Context) error {
	if f.f == nil {
		file, err := openLog(f.Path)
		if err != nil {
			return err
		}
		fi, err := file.Stat()
		if err != nil {
			_ = file.Close()
			return err
		}
		f.f, f.fi = file, fi
		if f.Stats.Lines == 0 && f.off == 0 {
			f.off = fi.Size() // start at the end: history is for `import`
		}
		if _, err := file.Seek(f.off, io.SeekStart); err != nil {
			f.off = 0
		}
	}
	f.read(ctx)
	cur, err := os.Stat(f.Path)
	switch {
	case err != nil:
		return nil // rotated away, not yet recreated
	case !os.SameFile(cur, f.fi):
		f.read(ctx)
		_ = f.f.Close()
		f.f, f.off, f.partial = nil, 0, nil
		f.Stats.Lines++ // make the next open start from the beginning of the new file
		return f.pollLines(ctx)
	case cur.Size() < f.off:
		f.off, f.partial = 0, nil
		if _, err := f.f.Seek(0, io.SeekStart); err == nil {
			f.read(ctx)
		}
	}
	return nil
}

func (f *Follower) read(ctx context.Context) {
	buf := make([]byte, 64<<10)
	for ctx.Err() == nil {
		n, err := f.f.Read(buf)
		chunk := buf[:n]
		for len(chunk) > 0 {
			i := bytes.IndexByte(chunk, '\n')
			if i < 0 {
				if len(f.partial)+len(chunk) > MaxLine {
					f.Stats.Overlong++
					f.partial = f.partial[:0]
				} else {
					f.partial = append(f.partial, chunk...)
				}
				break
			}
			line := append(f.partial, chunk[:i]...)
			chunk = chunk[i+1:]
			if len(line) <= MaxLine {
				if rec, ok := f.parser.parse(string(bytes.TrimRight(line, "\r"))); ok {
					f.agg.Add(&rec, f.Options.now())
				}
			} else {
				f.Stats.Overlong++
			}
			f.partial = f.partial[:0]
		}
		f.off += int64(n)
		if err != nil || n == 0 {
			return
		}
	}
}

// Flush emits closed buckets (all with force) and reports how many.
func (f *Follower) Flush(ctx context.Context, force bool, sink adapter.Sink) (int, error) {
	f.init()
	before := f.agg.Stats().Emitted
	err := f.agg.Flush(ctx, f.Options.now(), force, sink)
	return int(f.agg.Stats().Emitted - before), err //nolint:gosec // G115: a count of conversations, far below the int range
}

// Close releases the file.
func (f *Follower) Close() {
	if f.f != nil {
		_ = f.f.Close()
		f.f = nil
	}
}

// Adapter imports access logs as files (`import --access-log`, `bundle
// --access-log`).
type Adapter struct {
	Options Options
	Agg     flow.AggConfig
}

// Name implements adapter.Adapter.
func (*Adapter) Name() string { return "access-log" }

// JobKinds implements adapter.Adapter.
func (*Adapter) JobKinds() []scanitv1.JobKind { return nil }

// FileTypes implements adapter.Adapter.
func (*Adapter) FileTypes() []string { return Types }

// Run implements adapter.Adapter.
func (*Adapter) Run(context.Context, *adapter.JobRequest, adapter.Sink) error {
	return fmt.Errorf("access logs are files (import --access-log) or followed (run --follow-log): %w", adapter.ErrNotSupported)
}

// Import implements adapter.Adapter.
func (a *Adapter) Import(ctx context.Context, in *adapter.FileInput, sink adapter.Sink) error {
	cfg := a.Agg
	cfg.Zone = in.Zone
	st, err := Import(ctx, in.Type, in.R, a.Options, cfg, sink)
	adapter.Logger(in.Log).Info("access log imported", "file", in.Name, "type", in.Type, "lines", st.Lines, "records", st.Records,
		"refused_connections", st.Dropped, "skipped", st.Skipped, "overlong", st.Overlong)
	return err
}

// openLog opens a followed log without blocking (a FIFO or device at that
// path would otherwise block the follower, and shutdown, forever) and
// refuses anything that is not a regular file.
func openLog(path string) (*os.File, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path) //nolint:gosec // G304: the operator's access log, checked to be a regular file
	if err != nil {
		return nil, err
	}
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return f, nil
}
