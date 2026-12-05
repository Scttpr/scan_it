//go:build darwin

package sockets

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"time"
)

// LsofPath is the fixed path of lsof on macOS.
const LsofPath = "/usr/sbin/lsof"

// NewSource returns the system's socket table source.
func NewSource(func(string) string) Source { return &lsofSource{} }

type lsofSource struct{}

func (lsofSource) Snapshot(ctx context.Context) (Snapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, LsofPath, LsofArgs...) //nolint:gosec // G204: fixed path and argument vector
	cmd.Env = []string{"PATH=", "LC_ALL=C"}
	cmd.Dir = "/"
	var out bytes.Buffer
	cmd.Stdout = &limitWriter{w: &out, n: 32 << 20}
	// lsof exits 1 when some files could not be listed; the output is
	// still usable.
	if err := cmd.Run(); err != nil && out.Len() == 0 {
		return Snapshot{}, fmt.Errorf("sockets: lsof: %w", err)
	}
	s := ParseLsof(&out)
	s.Partial = true
	s.Note = "without root, lsof lists only the collector user's own processes: other users' and system services' sockets are missing"
	return s, nil
}

type limitWriter struct {
	w *bytes.Buffer
	n int
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if room := l.n - l.w.Len(); room > 0 {
		l.w.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}
