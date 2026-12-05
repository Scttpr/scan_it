package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"time"
)

// The server answers a repeated batch with the counts it stored the first
// time, so its response cannot tell a new import from a repeated one. The
// collector keeps its own record of the imports it completed (keyed by the
// same content-and-options key that makes batch ids deterministic) to say
// "already imported" honestly. It only knows about imports made from this
// state directory.

const (
	ledgerFile    = "imported.json"
	ledgerEntries = 1000
)

type importLedger struct {
	path string
	m    map[string]time.Time // sha256(key) -> when the import completed
}

func openLedger(stateDir string) *importLedger {
	l := &importLedger{path: filepath.Join(stateDir, ledgerFile), m: map[string]time.Time{}}
	raw, err := os.ReadFile(l.path)
	if err == nil && len(raw) < 1<<20 {
		var m map[string]time.Time
		if json.Unmarshal(raw, &m) == nil && len(m) <= 2*ledgerEntries {
			l.m = m
		}
	}
	return l
}

func ledgerKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// seen returns when an import with this key completed, if it did.
func (l *importLedger) seen(key string) (time.Time, bool) {
	t, ok := l.m[ledgerKey(key)]
	return t, ok
}

func (l *importLedger) record(key string, at time.Time) {
	l.m[ledgerKey(key)] = at
	if len(l.m) > ledgerEntries {
		type e struct {
			k string
			t time.Time
		}
		all := make([]e, 0, len(l.m))
		for k, t := range l.m {
			all = append(all, e{k, t})
		}
		slices.SortFunc(all, func(a, b e) int { return a.t.Compare(b.t) })
		for _, x := range all[:len(all)-ledgerEntries] {
			delete(l.m, x.k)
		}
	}
}

func (l *importLedger) save() error {
	raw, err := json.Marshal(l.m)
	if err != nil {
		return err
	}
	tmp := l.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, l.path)
}
