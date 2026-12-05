package sensor

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/adapter"
	"scanit.local/scanit/internal/collector/health"
)

// File types of the sensor adapter.
const (
	FilePcap     = "pcap"
	FileZeekLogs = "zeek-logs"
)

// LiveOptions configure the live sensor.
type LiveOptions struct {
	Mapper Config
	// Interface is the capture interface Zeek is run on; or LogDir is the
	// directory of a Zeek operated by someone else. Exactly one is set.
	Interface string
	LogDir    string
	// WorkDir is the sensor's private directory (<state-dir>/sensor); Zeek
	// runs in WorkDir/zeek.
	WorkDir        string
	Engine         *Engine
	Policy         PolicyOptions
	AllowAddressed bool
	// OffsetsPath is where log positions are saved.
	OffsetsPath  string
	PollInterval time.Duration
	Log          *slog.Logger
	// Health, when set, receives the sensor's state and counts.
	Health *health.Component
}

// RunLive runs the sensor until ctx ends. after is called after each flush
// that emitted something (to push a partial batch); it may be nil.
func RunLive(ctx context.Context, o LiveOptions, sink adapter.Sink, after func(context.Context)) error {
	log := o.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if (o.Interface == "") == (o.LogDir == "") {
		return errors.New("sensor: give a capture interface or a Zeek log directory, not both")
	}
	if o.PollInterval <= 0 {
		o.PollInterval = time.Second
	}
	o.Mapper.Log = log
	o.Mapper.UseRecordTime = false
	m := NewMapper(o.Mapper)
	t := &Tailer{Offsets: OpenOffsets(o.OffsetsPath), Log: log}

	var sup *Supervisor
	if o.Interface != "" {
		if o.Engine == nil || o.Engine.Binary == "" {
			return fmt.Errorf("%w: the passive sensor on an interface needs Zeek (install it or set --zeek-path)", ErrZeekMissing)
		}
		if err := CheckCaptureInterface(o.Interface, o.AllowAddressed, log); err != nil {
			return err
		}
		if err := CheckCaptureRights(); err != nil {
			return err
		}
		dir := filepath.Join(o.WorkDir, "zeek")
		// Rotated logs are deleted in here: each level must be a real
		// directory owned by the collector, never a link to elsewhere.
		for _, d := range []string{o.WorkDir, dir, filepath.Join(dir, "rotated")} {
			if err := ensurePrivateDir(d); err != nil {
				return fmt.Errorf("sensor: working directory: %w", err)
			}
		}
		t.Dir, t.RotatedDir, t.DeleteRotated = dir, filepath.Join(dir, "rotated"), true
		o.Policy.MACs = len(o.Mapper.LocalSubnets) > 0
		o.Policy.Domains = o.Mapper.CollectDomains
		sup = &Supervisor{Engine: o.Engine, Interface: o.Interface, Dir: dir, Policy: o.Policy}
	} else {
		st, err := os.Stat(o.LogDir)
		if err != nil || !st.IsDir() {
			return fmt.Errorf("sensor: --sensor-logs %s is not a readable directory", o.LogDir)
		}
		t.Dir = o.LogDir
	}

	var mu sync.Mutex // the tailer and the mapper
	type snap struct {
		at time.Time
		m  map[string]Offset
	}
	var snaps []snap
	// A line consumed now is in a bucket emitted at most one minute plus
	// the record-time skew plus a flush period later.
	holdback := time.Minute + o.Mapper.RecordTimeSkew + 15*time.Second
	poll := func() {
		mu.Lock()
		defer mu.Unlock()
		if err := t.Poll(m.Line); err != nil {
			log.Warn("sensor: cannot read the zeek logs", "err", err)
			o.Health.Set(false, "cannot read the zeek logs: "+err.Error())
		}
	}
	flush := func(ctx context.Context, force bool) {
		mu.Lock()
		before := m.Stats()
		err := m.Flush(ctx, force, sink)
		after2 := m.Stats()
		mu.Unlock()
		if err != nil && ctx.Err() == nil {
			log.Warn("sensor observations could not be queued", "err", err)
		}
		o.Health.SetCount(after2.Agg.Emitted + after2.DevicesEmitted)
		detail := fmt.Sprintf("%d lines read", sum(after2.Lines))
		healthy := true
		if sup != nil {
			starts, running, lastErr := sup.Status()
			if !running && starts > 0 {
				healthy, detail = false, "zeek is not running: "+lastErr
			} else {
				detail = fmt.Sprintf("zeek running (started %d times); ", starts) + detail
			}
		}
		o.Health.Set(healthy, detail)
		if after != nil && (after2.Agg.Emitted != before.Agg.Emitted || after2.DevicesEmitted != before.DevicesEmitted) {
			after(ctx)
		}
		// Persist a position only once every bucket fed by the lines before
		// it has been emitted: after a crash those lines are read again
		// (some may then count twice), never lost. A clean stop saves the
		// exact position (force).
		var err2 error
		if force {
			err2 = t.Offsets.Save()
		} else {
			snaps = append(snaps, snap{at: time.Now(), m: t.Offsets.Snapshot()})
			cut := time.Now().Add(-holdback)
			var ready map[string]Offset
			for len(snaps) > 0 && snaps[0].at.Before(cut) {
				ready, snaps = snaps[0].m, snaps[1:]
			}
			if ready != nil {
				err2 = t.Offsets.SaveSnapshot(ready)
			}
		}
		if err2 != nil {
			log.Error("sensor: cannot save log positions", "err", err2)
			o.Health.Set(false, "cannot save log positions: "+err2.Error())
		}
	}

	supDone := make(chan struct{})
	if sup != nil {
		// Before each start of Zeek: read what the previous run left, then
		// remove it (Zeek would overwrite it).
		sup.Prepare = func() error {
			mu.Lock()
			defer mu.Unlock()
			if err := t.Poll(m.Line); err != nil {
				return err
			}
			t.Finish(true)
			return nil
		}
		go func() {
			defer close(supDone)
			if err := sup.Run(ctx); err != nil {
				log.Error("sensor: zeek supervisor stopped", "err", err)
			}
		}()
		log.Info("passive sensor started", "interface", o.Interface, "dir", t.Dir, "collect_domains", o.Mapper.CollectDomains)
	} else {
		close(supDone)
		log.Info("passive sensor following zeek logs", "dir", t.Dir, "collect_domains", o.Mapper.CollectDomains)
	}

	tick := time.NewTicker(o.PollInterval)
	defer tick.Stop()
	lastFlush, lastLog := time.Now(), time.Now()
	for {
		select {
		case <-ctx.Done():
			<-supDone
			poll()
			final, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			flush(final, true)
			cancel()
			s := m.Stats()
			log.Info("passive sensor stopped", "lines", sum(s.Lines), "conversations_emitted", s.Agg.Emitted, "devices_emitted", s.DevicesEmitted)
			return nil
		case <-tick.C:
			poll()
			if time.Since(lastFlush) >= 5*time.Second {
				lastFlush = time.Now()
				flush(ctx, false)
			}
			if time.Since(lastLog) >= time.Minute {
				lastLog = time.Now()
				mu.Lock()
				s, ts := m.Stats(), t.Stats()
				mu.Unlock()
				args := []any{
					"lines", sum(s.Lines), "bad_lines", s.BadLines, "overlong_lines", ts.Overlong, "rotations", ts.Rotations,
					"conversations_emitted", s.Agg.Emitted, "overflow_conversations", s.Agg.OverflowConversations,
					"devices", s.Devices, "devices_emitted", s.DevicesEmitted, "devices_dropped", s.DevicesDropped,
				}
				if sup != nil {
					starts, running, _ := sup.Status()
					args = append(args, "zeek_starts", starts, "zeek_running", running)
				}
				log.Info("passive sensor", args...)
			}
		}
	}
}

func sum(m map[string]uint64) uint64 {
	var n uint64
	for _, v := range m {
		n += v
	}
	return n
}

// Bounds on the import of finished logs (capture files and --zeek-logs):
// past them the import stops with an error after delivering what was read.
const (
	MaxImportLogBytes = 8 << 30
	maxImportFiles    = 256
)

// MaxImportLogLines bounds the lines of one finished log (a variable so
// that tests can lower it).
var MaxImportLogLines = 50_000_000

// logFile is a finished log to import.
type logFile struct {
	kind, path string
}

// finishedLogs lists the Zeek logs of a directory that the mapper reads,
// current or rotated (conn.log, conn.2026-12-05-10-00-00.log), in reading
// order. Compressed logs are not read.
func finishedLogs(dir string) ([]logFile, error) {
	des, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []logFile
	for _, de := range des {
		if !de.Type().IsRegular() || !strings.HasSuffix(de.Name(), ".log") {
			continue
		}
		base, _, _ := strings.Cut(strings.TrimSuffix(de.Name(), ".log"), ".")
		if _, ok := mappedLogs[base]; ok {
			out = append(out, logFile{base, filepath.Join(dir, de.Name())})
		}
	}
	slices.SortFunc(out, func(a, b logFile) int {
		if d := logOrder(a.kind) - logOrder(b.kind); d != 0 {
			return d
		}
		return strings.Compare(a.path, b.path)
	})
	return out, nil
}

// readLines calls fn for every JSON line of a finished log, skipping lines
// longer than MaxLine.
func readLines(ctx context.Context, path string, fn func([]byte)) (overlong uint64, err error) {
	f, err := openRegular(path)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if st.Size() > MaxImportLogBytes {
		return 0, fmt.Errorf("zeek log %s is %d bytes, more than the %d allowed", filepath.Base(path), st.Size(), int64(MaxImportLogBytes))
	}
	// The file may still grow while it is read: never read past the bound.
	br := bufio.NewReaderSize(io.LimitReader(f, MaxImportLogBytes), readChunk)
	var long []byte
	skipping := false
	for n := 0; ; n++ {
		if n%4096 == 0 && ctx.Err() != nil {
			return overlong, ctx.Err()
		}
		if n >= MaxImportLogLines {
			return overlong, fmt.Errorf("zeek log %s has more than %d lines", filepath.Base(path), MaxImportLogLines)
		}
		chunk, err := br.ReadSlice('\n')
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			if !skipping && len(long)+len(chunk) <= MaxLine {
				long = append(long, chunk...)
			} else {
				if !skipping {
					overlong++
				}
				skipping, long = true, long[:0]
			}
			continue
		case err != nil && len(chunk) == 0:
			return overlong, nil
		}
		line := chunk
		if len(long) > 0 {
			long = append(long, chunk...)
			line = long
		}
		if skipping || len(line) > MaxLine+1 {
			if !skipping {
				overlong++
			}
		} else if err == nil { // a last line without a newline is incomplete
			line = bytes.TrimRight(line, "\r\n")
			if len(line) > 0 && line[0] == '{' {
				fn(line)
			}
		}
		skipping, long = false, long[:0]
		if err != nil {
			return overlong, nil
		}
	}
}

// lastTime returns the latest end time in a directory's connection logs,
// for replaying an old capture as if it had just ended.
func lastTime(ctx context.Context, logs []logFile) time.Time {
	var latest float64
	for _, lf := range logs {
		if lf.kind != "conn" && lf.kind != "scanit_conn_interim" {
			continue
		}
		_, _ = readLines(ctx, lf.path, func(line []byte) {
			var l struct {
				TS       float64 `json:"ts"`
				Duration float64 `json:"duration"`
			}
			if decode(line, &l) && !math.IsNaN(l.TS) && l.TS > 0 && l.TS < 1e11 {
				if d := l.Duration; d > 0 && d < 400*86400 {
					l.TS += d
				}
				latest = max(latest, l.TS)
			}
		})
	}
	if latest == 0 {
		return time.Time{}
	}
	sec, frac := math.Modf(latest)
	return time.Unix(int64(sec), int64(frac*1e9))
}

// ImportOptions configure the import of finished logs.
type ImportOptions struct {
	Mapper Config
	// ShiftToNow moves every time so that the last connection ends at the
	// time of the import (an old reference capture would otherwise be
	// older than the server keeps).
	ShiftToNow bool
	Log        *slog.Logger
}

// ImportStats summarises an import.
type ImportStats struct {
	Files    int
	Overlong uint64
	Mapper   Stats
	Shift    time.Duration
}

// ImportDir maps the finished Zeek logs of dir.
func ImportDir(ctx context.Context, dir string, o ImportOptions, sink adapter.Sink) (ImportStats, error) {
	var st ImportStats
	logs, err := finishedLogs(dir)
	if err != nil {
		return st, fmt.Errorf("zeek logs: %w", err)
	}
	cfg := o.Mapper
	cfg.UseRecordTime = true
	cfg.Log = o.Log
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if o.ShiftToNow {
		if last := lastTime(ctx, logs); !last.IsZero() {
			cfg.TimeShift = cfg.Now().Add(-time.Second).Sub(last).Truncate(time.Second)
			st.Shift = cfg.TimeShift
		}
	}
	if len(logs) > maxImportFiles {
		return st, fmt.Errorf("zeek logs: %d log files, more than the %d allowed", len(logs), maxImportFiles)
	}
	m := NewMapper(cfg)
	var readErr error
	for _, lf := range logs {
		n, err := readLines(ctx, lf.path, func(line []byte) { m.Line(lf.kind, line) })
		st.Overlong += n
		st.Files++
		if err != nil {
			readErr = err
			break
		}
	}
	// What was read is delivered even when a bound stopped the import.
	err = m.Flush(ctx, true, sink)
	st.Mapper = m.Stats()
	return st, errors.Join(readErr, err)
}

// Adapter is the sensor's adapter.Adapter for capture files and finished
// logs. Live sensing is not a job: it is RunLive, started by `run`.
type Adapter struct {
	Mapper Config
	// Engine is nil when Zeek is not available; EngineErr says why.
	Engine     *Engine
	EngineErr  string
	Policy     PolicyOptions
	Timeout    time.Duration
	ShiftToNow bool
	// TempDir is where a private directory for Zeek's output is created;
	// empty means the system default.
	TempDir string
}

// Name implements adapter.Adapter.
func (*Adapter) Name() string { return "zeek" }

// JobKinds implements adapter.Adapter.
func (*Adapter) JobKinds() []scanitv1.JobKind { return nil }

// FileTypes implements adapter.Adapter.
func (*Adapter) FileTypes() []string { return []string{FilePcap, FileZeekLogs} }

// Run implements adapter.Adapter.
func (*Adapter) Run(context.Context, *adapter.JobRequest, adapter.Sink) error {
	return fmt.Errorf("the passive sensor is not a job (configure --sensor-interface or --sensor-logs): %w", adapter.ErrNotSupported)
}

// Import implements adapter.Adapter. The path is in in.Options["path"]: Zeek
// reads a capture by name, and finished logs are a directory.
func (a *Adapter) Import(ctx context.Context, in *adapter.FileInput, sink adapter.Sink) error {
	path := in.Options["path"]
	if path == "" {
		return errors.New("zeek: no path given")
	}
	log := adapter.Logger(in.Log)
	cfg := a.Mapper
	if in.Zone != "" {
		cfg.Zone = in.Zone
	}
	dir := path
	switch in.Type {
	case FileZeekLogs:
	case FilePcap:
		if a.Engine == nil || a.Engine.Binary == "" {
			msg := a.EngineErr
			if msg == "" {
				msg = "no Zeek binary was resolved"
			}
			return fmt.Errorf("%w: importing a capture needs Zeek: %s", ErrZeekMissing, msg)
		}
		tmp, err := os.MkdirTemp(a.TempDir, "scanit-zeek-")
		if err != nil {
			return fmt.Errorf("zeek: %w", err)
		}
		defer func() { _ = os.RemoveAll(tmp) }()
		pol := a.Policy
		pol.Domains = cfg.CollectDomains
		pol.MACs = len(cfg.LocalSubnets) > 0
		eng := *a.Engine
		eng.Log = log
		if err := eng.RunCapture(ctx, path, tmp, pol, a.Timeout); err != nil {
			return err
		}
		dir = tmp
	default:
		return fmt.Errorf("zeek: file type %q: %w", in.Type, adapter.ErrNotSupported)
	}
	st, err := ImportDir(ctx, dir, ImportOptions{Mapper: cfg, ShiftToNow: a.ShiftToNow, Log: log}, sink)
	args := []any{
		"file", in.Name, "logs", st.Files, "lines", sum(st.Mapper.Lines), "bad_lines", st.Mapper.BadLines,
		"overlong_lines", st.Overlong, "conversations", st.Mapper.Agg.Emitted, "devices", st.Mapper.DevicesEmitted,
		"externals", st.Mapper.Externals, "dropped_out_of_order", st.Mapper.Agg.DroppedOld,
	}
	if st.Shift != 0 {
		args = append(args, "time_shift", st.Shift.String())
	}
	log.Info("zeek logs imported", args...)
	return err
}
