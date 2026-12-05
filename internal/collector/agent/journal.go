package agent

import (
	"encoding/json"
	"log/slog"
	"os"
	"sync"

	"google.golang.org/protobuf/encoding/protojson"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

const (
	maxJournalBytes   = 8 << 20
	maxJournalEntries = 4096
)

// Journal is a small file listing the jobs this collector took from the
// server and has not yet reported an outcome for. The server hands a job out
// exactly once, so after a crash or a restart the journal is the only way to
// tell it what became of the jobs that were in flight.
//
// A nil *Journal is valid and does nothing.
type Journal struct {
	path string
	log  *slog.Logger

	mu      sync.Mutex
	entries map[string]*scanitv1.ReportJobRequest
}

// OpenJournal loads the journal at path, creating it on first write. An
// unreadable journal is started afresh: losing it only loses reports.
func OpenJournal(path string, log *slog.Logger) *Journal {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	j := &Journal{path: path, log: log, entries: map[string]*scanitv1.ReportJobRequest{}}
	st, err := os.Stat(path)
	if err != nil {
		return j
	}
	if st.Size() > maxJournalBytes {
		log.Warn("job journal is too large; starting a new one", "path", path)
		return j
	}
	raw, err := os.ReadFile(path) //nolint:gosec // G304: path inside the collector's own state directory
	if err != nil {
		log.Warn("job journal unreadable; starting a new one", "err", err)
		return j
	}
	var stored map[string]json.RawMessage
	if err := json.Unmarshal(raw, &stored); err != nil {
		log.Warn("job journal corrupt; starting a new one", "err", err)
		return j
	}
	for id, msg := range stored {
		rep := &scanitv1.ReportJobRequest{}
		if err := protojson.Unmarshal(msg, rep); err != nil || rep.GetJobId() != id || id == "" || len(id) > maxJobIDLen {
			continue
		}
		if len(j.entries) < maxJournalEntries {
			j.entries[id] = rep
		}
	}
	return j
}

// Set records the latest known state of a job.
func (j *Journal) Set(rep *scanitv1.ReportJobRequest) {
	if j == nil || rep.GetJobId() == "" {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if _, ok := j.entries[rep.GetJobId()]; !ok && len(j.entries) >= maxJournalEntries {
		return
	}
	j.entries[rep.GetJobId()] = rep
	j.saveLocked()
}

// Delete forgets a job whose outcome the server now has.
func (j *Journal) Delete(id string) {
	if j == nil {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if _, ok := j.entries[id]; !ok {
		return
	}
	delete(j.entries, id)
	j.saveLocked()
}

// Entries returns a copy of what is recorded.
func (j *Journal) Entries() []*scanitv1.ReportJobRequest {
	if j == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	out := make([]*scanitv1.ReportJobRequest, 0, len(j.entries))
	for _, rep := range j.entries {
		out = append(out, rep)
	}
	return out
}

func (j *Journal) saveLocked() {
	stored := make(map[string]json.RawMessage, len(j.entries))
	for id, rep := range j.entries {
		msg, err := protojson.Marshal(rep)
		if err != nil {
			continue
		}
		stored[id] = msg
	}
	raw, err := json.Marshal(stored)
	if err != nil {
		return
	}
	tmp := j.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		j.log.Warn("job journal not written", "err", err)
		return
	}
	if err := os.Rename(tmp, j.path); err != nil {
		j.log.Warn("job journal not written", "err", err)
		_ = os.Remove(tmp)
	}
}
