// Package spool is the collector's bounded on-disk queue of observation
// batches. A batch that cannot be pushed is written here with its batch id,
// and replayed later in the order it was written. Because the batch id is
// kept, replaying a batch the server already received is a no-op there.
//
// When the spool would exceed its size cap, the oldest batches are dropped
// and counted: fresh facts are worth more than stale ones, and the disk of a
// collector must never fill up.
package spool

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"google.golang.org/protobuf/proto"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

const (
	suffix     = ".batch"
	tmpSuffix  = ".tmp"
	seqDigits  = 16
	maxOneFile = 64 << 20
	// DefaultMaxBytes is the default size cap.
	DefaultMaxBytes = 256 << 20
)

// Spool is safe for concurrent use.
type Spool struct {
	dir      string
	maxBytes int64
	log      *slog.Logger

	mu      sync.Mutex
	entries []entry // ascending sequence
	size    int64
	nextSeq uint64

	droppedBatches      uint64
	droppedObservations uint64
}

type entry struct {
	seq  uint64
	size int64
	obs  int // number of observations, -1 when unknown (found at start-up)
}

func (e entry) name() string {
	return fmt.Sprintf("%0*d%s", seqDigits, e.seq, suffix)
}

// Open opens (creating if needed) the spool in dir, picking up batches left
// by a previous run.
func Open(dir string, maxBytes int64, log *slog.Logger) (*Spool, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("spool: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // a directory needs the execute bit
		return nil, fmt.Errorf("spool: %w", err)
	}
	s := &Spool{dir: dir, maxBytes: maxBytes, log: log, nextSeq: 1}
	des, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("spool: %w", err)
	}
	for _, de := range des {
		name := de.Name()
		if strings.HasSuffix(name, tmpSuffix) {
			_ = os.Remove(filepath.Join(dir, name)) // interrupted write
			continue
		}
		base, ok := strings.CutSuffix(name, suffix)
		if !ok || len(base) != seqDigits {
			continue
		}
		seq, err := strconv.ParseUint(base, 10, 64)
		if err != nil {
			continue
		}
		info, err := de.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		s.entries = append(s.entries, entry{seq: seq, size: info.Size(), obs: -1})
		s.size += info.Size()
		if seq >= s.nextSeq {
			s.nextSeq = seq + 1
		}
	}
	sort.Slice(s.entries, func(i, j int) bool { return s.entries[i].seq < s.entries[j].seq })
	return s, nil
}

// ErrTooLarge is returned for a batch that could never fit.
var ErrTooLarge = errors.New("spool: batch larger than the spool")

// Put appends a batch. Older batches are dropped as needed to stay under the
// size cap.
func (s *Spool) Put(req *scanitv1.PushObservationsRequest) error {
	raw, err := proto.Marshal(req)
	if err != nil {
		return fmt.Errorf("spool: %w", err)
	}
	size := int64(len(raw))
	if size > s.maxBytes || size > maxOneFile {
		s.mu.Lock()
		s.droppedBatches++
		s.droppedObservations += uint64(len(req.GetObservations()))
		s.mu.Unlock()
		return ErrTooLarge
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for s.size+size > s.maxBytes && len(s.entries) > 0 {
		s.dropOldestLocked("spool is full")
	}
	e := entry{seq: s.nextSeq, size: size, obs: len(req.GetObservations())}
	s.nextSeq++
	final := filepath.Join(s.dir, e.name())
	tmp := final + tmpSuffix
	if err := writeFileSync(tmp, raw); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("spool: %w", err)
	}
	if err := os.Rename(tmp, final); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("spool: %w", err)
	}
	s.entries = append(s.entries, e)
	s.size += size
	return nil
}

func writeFileSync(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // path is inside the spool directory
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func (s *Spool) dropOldestLocked(reason string) {
	e := s.entries[0]
	obs := e.obs
	if obs < 0 {
		// Left over from a previous run: read it to keep the counter honest.
		if req, err := s.read(e); err == nil {
			obs = len(req.GetObservations())
		} else {
			obs = 0
		}
	}
	s.removeLocked(0)
	s.droppedBatches++
	s.droppedObservations += uint64(obs) //nolint:gosec // obs is never negative here
	s.log.Warn("spool dropped the oldest batch", "reason", reason, "observations", obs,
		"dropped_batches_total", s.droppedBatches, "dropped_observations_total", s.droppedObservations)
}

func (s *Spool) removeLocked(i int) {
	e := s.entries[i]
	_ = os.Remove(filepath.Join(s.dir, e.name()))
	s.size -= e.size
	s.entries = append(s.entries[:i], s.entries[i+1:]...)
}

func (s *Spool) read(e entry) (*scanitv1.PushObservationsRequest, error) {
	path := filepath.Join(s.dir, e.name())
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Size() > maxOneFile {
		return nil, errors.New("spool: file too large")
	}
	raw, err := os.ReadFile(path) //nolint:gosec // path is inside the spool directory
	if err != nil {
		return nil, err
	}
	req := &scanitv1.PushObservationsRequest{}
	if err := proto.Unmarshal(raw, req); err != nil {
		return nil, err
	}
	return req, nil
}

// Item is the oldest batch in the spool. Call Ack once it has been dealt
// with (pushed, or rejected for good by the server).
type Item struct {
	Request *scanitv1.PushObservationsRequest
	seq     uint64
}

// Peek returns the oldest batch without removing it, or nil when the spool
// is empty. Unreadable files are discarded and counted.
func (s *Spool) Peek() *Item {
	s.mu.Lock()
	defer s.mu.Unlock()
	for len(s.entries) > 0 {
		e := s.entries[0]
		req, err := s.read(e)
		if err != nil {
			s.log.Warn("spool discarded an unreadable batch", "file", e.name(), "err", err)
			s.removeLocked(0)
			s.droppedBatches++
			continue
		}
		return &Item{Request: req, seq: e.seq}
	}
	return nil
}

// Ack removes a batch returned by Peek.
func (s *Spool) Ack(it *Item) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, e := range s.entries {
		if e.seq == it.seq {
			s.removeLocked(i)
			return
		}
	}
}

// Len is the number of batches waiting.
func (s *Spool) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}

// Size is the number of bytes waiting.
func (s *Spool) Size() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.size
}

// Dropped returns how many batches and observations were lost to the size
// cap (or to corruption) since the spool was opened.
func (s *Spool) Dropped() (batches, observations uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.droppedBatches, s.droppedObservations
}
