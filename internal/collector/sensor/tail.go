package sensor

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// MaxLine bounds one log line; longer lines are skipped and counted.
	MaxLine     = 64 << 10
	readChunk   = 256 << 10
	headHashLen = 256
	maxTracked  = 64 // log files followed at once
)

// logOrder is the order in which logs are read in one pass: what enriches
// conversations (domains) before conn.log, which consumes it.
func logOrder(kind string) int {
	switch kind {
	case "dns", "ssl":
		return 0
	case "scanit_conn_interim":
		return 2
	case "conn":
		return 3
	}
	return 1
}

// LogKind returns the log a file name belongs to ("conn" for conn.log),
// or false for files that are not current Zeek logs this package reads.
// Rotated names (conn.2026-12-05-10-00-00.log) are not current logs.
func LogKind(name string) (string, bool) {
	base, ok := strings.CutSuffix(name, ".log")
	if !ok || base == "" || strings.ContainsAny(base, ".") {
		return "", false
	}
	if _, known := mappedLogs[base]; !known {
		return "", false
	}
	return base, true
}

// Offset is the saved position in one log file.
type Offset struct {
	Offset int64  `json:"offset"`
	HeadN  int    `json:"head_n"`
	Head   string `json:"head"` // hex SHA-256 of the first HeadN bytes
}

// OffsetStore persists positions in a JSON file.
type OffsetStore struct {
	path string
	mu   sync.Mutex
	m    map[string]Offset
}

// OpenOffsets reads the store at path; a missing or unreadable file starts
// empty (the logs are then read from their start).
func OpenOffsets(path string) *OffsetStore {
	s := &OffsetStore{path: path, m: map[string]Offset{}}
	if path == "" {
		return s
	}
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the collector's own state file
	if err == nil && len(raw) < 1<<20 {
		var m map[string]Offset
		if json.Unmarshal(raw, &m) == nil && len(m) <= 4*maxTracked {
			s.m = m
		}
	}
	return s
}

func (s *OffsetStore) get(name string) (Offset, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.m[name]
	return o, ok
}

func (s *OffsetStore) set(name string, o Offset) {
	s.mu.Lock()
	s.m[name] = o
	s.mu.Unlock()
}

func (s *OffsetStore) drop(name string) {
	s.mu.Lock()
	delete(s.m, name)
	s.mu.Unlock()
}

// Save writes the store atomically (mode 0600).
func (s *OffsetStore) Save() error {
	if s.path == "" {
		return nil
	}
	s.mu.Lock()
	raw, err := json.Marshal(s.m)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

type tailFile struct {
	name     string // base name, e.g. conn.log
	kind     string
	f        *os.File
	fi       os.FileInfo
	off      int64 // end of the last complete line consumed
	rpos     int64 // position of the next read
	partial  []byte
	skipping bool // inside an over-long line
	head     []byte
	headDone bool
	tsv      bool
}

// TailStats counts what the tailer read.
type TailStats struct {
	Lines     uint64
	Overlong  uint64 // lines longer than MaxLine, skipped
	Rotations uint64
	Truncated uint64
	TSV       uint64 // files written as TSV instead of JSON, skipped
	Removed   uint64 // rotated files deleted (own directory only)
}

// Tailer follows the current logs of one Zeek log directory.
type Tailer struct {
	Dir string
	// RotatedDir, when set, holds logs Zeek rotated away; with
	// DeleteRotated a rotated log is deleted once it has been read. Only
	// for the collector's own working directory.
	RotatedDir    string
	DeleteRotated bool
	Offsets       *OffsetStore
	Log           *slog.Logger

	files map[string]*tailFile
	buf   []byte
	stats TailStats
}

// Stats returns the counters.
func (t *Tailer) Stats() TailStats { return t.stats }

func (t *Tailer) log() *slog.Logger {
	if t.Log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return t.Log
}

// Poll reads every complete line available in the directory's logs and
// hands each to fn with its log kind. It never blocks waiting for data.
func (t *Tailer) Poll(fn func(kind string, line []byte)) error {
	if t.files == nil {
		t.files = map[string]*tailFile{}
	}
	if t.buf == nil {
		t.buf = make([]byte, readChunk)
	}
	if t.Offsets == nil {
		t.Offsets = OpenOffsets("")
	}
	des, err := os.ReadDir(t.Dir)
	if err != nil {
		return fmt.Errorf("sensor: read log directory: %w", err)
	}
	present := map[string]bool{}
	for _, de := range des {
		if !de.Type().IsRegular() {
			continue
		}
		kind, ok := LogKind(de.Name())
		if !ok {
			continue
		}
		present[de.Name()] = true
		if _, open := t.files[de.Name()]; !open && len(t.files) < maxTracked {
			t.files[de.Name()] = &tailFile{name: de.Name(), kind: kind}
		}
	}
	order := make([]*tailFile, 0, len(t.files))
	for _, tf := range t.files {
		order = append(order, tf)
	}
	slices.SortFunc(order, func(a, b *tailFile) int {
		if d := logOrder(a.kind) - logOrder(b.kind); d != 0 {
			return d
		}
		return strings.Compare(a.name, b.name)
	})
	for _, tf := range order {
		t.pollFile(tf, present[tf.name], fn)
	}
	return nil
}

func (t *Tailer) pollFile(tf *tailFile, present bool, fn func(string, []byte)) {
	path := filepath.Join(t.Dir, tf.name)
	if tf.f == nil {
		if !present {
			return
		}
		if err := t.open(tf, path); err != nil {
			t.log().Warn("sensor: cannot open a zeek log", "file", path, "err", err)
			return
		}
	}
	t.readAvailable(tf, fn)

	// Rotation or truncation: compare what the name points at with what is
	// open. The open file was read to its end above, so nothing is lost.
	cur, err := os.Stat(path)
	switch {
	case err != nil:
		// Renamed away and not yet recreated: keep the open file, it may
		// still receive its last lines; it is closed when the name returns.
		return
	case !os.SameFile(cur, tf.fi):
		t.readAvailable(tf, fn)
		t.stats.Rotations++
		old := tf.fi
		t.closeFile(tf)
		t.Offsets.drop(tf.name)
		t.removeRotated(old)
		if err := t.open(tf, path); err == nil {
			t.readAvailable(tf, fn)
		}
	case cur.Size() < tf.off || !t.sameHead(tf):
		t.stats.Truncated++
		t.log().Info("sensor: a zeek log was truncated; reading it again from the start", "file", path)
		tf.off, tf.rpos, tf.partial, tf.skipping, tf.head, tf.headDone = 0, 0, tf.partial[:0], false, nil, false
		if _, err := tf.f.Seek(0, io.SeekStart); err == nil {
			t.readAvailable(tf, fn)
		}
	}
}

func (t *Tailer) open(tf *tailFile, path string) error {
	f, err := openRegular(path)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	tf.f, tf.fi, tf.off, tf.rpos, tf.partial, tf.skipping, tf.head, tf.headDone, tf.tsv = f, fi, 0, 0, nil, false, nil, false, false
	// Resume from the saved position when the file is the same one: its
	// first bytes hash to what was saved.
	o, ok := t.Offsets.get(tf.name)
	if !ok || o.Offset <= 0 || o.Offset > fi.Size() || o.HeadN <= 0 || o.HeadN > headHashLen {
		return nil
	}
	head := make([]byte, min(int64(headHashLen), fi.Size()))
	n, _ := f.ReadAt(head, 0)
	head = head[:n]
	if n < o.HeadN {
		return nil
	}
	sum := sha256.Sum256(head[:o.HeadN])
	if hex.EncodeToString(sum[:]) != o.Head {
		return nil
	}
	if _, err := f.Seek(o.Offset, io.SeekStart); err != nil {
		_, _ = f.Seek(0, io.SeekStart)
		return nil
	}
	tf.head, tf.headDone = head, len(head) == headHashLen
	tf.off, tf.rpos = o.Offset, o.Offset
	return nil
}

func (t *Tailer) closeFile(tf *tailFile) {
	if tf.f != nil {
		_ = tf.f.Close()
	}
	tf.f, tf.fi = nil, nil
}

// readAvailable reads up to the current end of the file.
func (t *Tailer) readAvailable(tf *tailFile, fn func(string, []byte)) {
	for {
		n, err := tf.f.Read(t.buf)
		if n > 0 {
			t.extendHead(tf, t.buf[:n])
			tf.rpos += int64(n)
			t.consume(tf, t.buf[:n], fn)
		}
		if err != nil || n == 0 {
			if err != nil && !errors.Is(err, io.EOF) {
				t.log().Warn("sensor: error reading a zeek log", "file", tf.name, "err", err)
			}
			break
		}
	}
	t.saveOffset(tf)
}

func (t *Tailer) consume(tf *tailFile, chunk []byte, fn func(string, []byte)) {
	for len(chunk) > 0 {
		i := bytes.IndexByte(chunk, '\n')
		if i < 0 {
			if tf.skipping {
				tf.off += int64(len(chunk))
				return
			}
			if len(tf.partial)+len(chunk) > MaxLine {
				t.stats.Overlong++
				tf.skipping = true
				tf.off += int64(len(tf.partial) + len(chunk))
				tf.partial = tf.partial[:0]
				return
			}
			tf.partial = append(tf.partial, chunk...)
			return
		}
		seg := chunk[:i]
		chunk = chunk[i+1:]
		if tf.skipping {
			tf.skipping = false
			tf.off += int64(len(seg) + 1)
			continue
		}
		line := seg
		if len(tf.partial) > 0 {
			if len(tf.partial)+len(seg) > MaxLine {
				t.stats.Overlong++
				tf.off += int64(len(tf.partial) + len(seg) + 1)
				tf.partial = tf.partial[:0]
				continue
			}
			tf.partial = append(tf.partial, seg...)
			line = tf.partial
		}
		tf.off += int64(len(line) + 1)
		if len(line) > MaxLine {
			t.stats.Overlong++
		} else {
			t.line(tf, line, fn)
		}
		tf.partial = tf.partial[:0]
	}
}

func (t *Tailer) line(tf *tailFile, line []byte, fn func(string, []byte)) {
	line = bytes.TrimRight(line, "\r")
	if len(line) == 0 {
		return
	}
	if line[0] == '#' {
		// A TSV header: Zeek was not configured for JSON.
		if !tf.tsv {
			tf.tsv = true
			t.stats.TSV++
			t.log().Error("sensor: a zeek log is written as TSV; the sensor reads JSON only (redef LogAscii::use_json = T;)", "file", tf.name)
		}
		return
	}
	if tf.tsv || line[0] != '{' {
		return
	}
	t.stats.Lines++
	fn(tf.kind, line)
}

func (t *Tailer) saveOffset(tf *tailFile) {
	n := min(len(tf.head), headHashLen)
	if n == 0 || tf.off == 0 {
		return
	}
	sum := sha256.Sum256(tf.head[:n])
	t.Offsets.set(tf.name, Offset{Offset: tf.off, HeadN: n, Head: hex.EncodeToString(sum[:])})
}

// removeRotated deletes the rotated copy of a log that has been read to its
// end, and any rotated log older than a day (a backstop after a crash).
func (t *Tailer) removeRotated(old os.FileInfo) {
	if !t.DeleteRotated || t.RotatedDir == "" {
		return
	}
	des, err := os.ReadDir(t.RotatedDir)
	if err != nil {
		return
	}
	for _, de := range des {
		p := filepath.Join(t.RotatedDir, de.Name())
		fi, err := os.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if (old != nil && os.SameFile(fi, old)) || time.Since(fi.ModTime()) > 24*time.Hour {
			if os.Remove(p) == nil {
				t.stats.Removed++
			}
		}
	}
}

// Finish closes every file. With remove, the current logs are deleted too
// (the collector's own directory, before Zeek starts again and overwrites
// them) together with every rotated log, and their offsets are forgotten.
func (t *Tailer) Finish(remove bool) {
	for name, tf := range t.files {
		t.closeFile(tf)
		if remove {
			_ = os.Remove(filepath.Join(t.Dir, name))
			t.Offsets.drop(name)
		}
	}
	t.files = map[string]*tailFile{}
	if remove && t.DeleteRotated && t.RotatedDir != "" {
		if des, err := os.ReadDir(t.RotatedDir); err == nil {
			for _, de := range des {
				if de.Type().IsRegular() && os.Remove(filepath.Join(t.RotatedDir, de.Name())) == nil {
					t.stats.Removed++
				}
			}
		}
	}
}

// extendHead keeps the first headHashLen bytes of the file, from chunks read
// at position tf.rpos.
func (t *Tailer) extendHead(tf *tailFile, chunk []byte) {
	have := int64(len(tf.head))
	if tf.headDone || have < tf.rpos || have >= tf.rpos+int64(len(chunk)) {
		return
	}
	from := have - tf.rpos
	need := int64(headHashLen) - have
	tf.head = append(tf.head, chunk[from:from+min(need, int64(len(chunk))-from)]...)
	tf.headDone = len(tf.head) == headHashLen
}

// sameHead reports whether the open file still starts with the bytes it
// started with: a file rewritten in place (truncated, then written to the
// same length or longer) does not.
func (t *Tailer) sameHead(tf *tailFile) bool {
	if len(tf.head) == 0 {
		return true
	}
	cur := make([]byte, len(tf.head))
	n, _ := tf.f.ReadAt(cur, 0)
	return n == len(cur) && string(cur) == string(tf.head)
}

// Snapshot copies the current positions.
func (s *OffsetStore) Snapshot() map[string]Offset {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := make(map[string]Offset, len(s.m))
	for k, v := range s.m {
		m[k] = v
	}
	return m
}

// SaveSnapshot writes a copy taken earlier (atomically, mode 0600).
func (s *OffsetStore) SaveSnapshot(m map[string]Offset) error {
	if s.path == "" {
		return nil
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
