package spool

import (
	"bytes"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

func batch(id string, n int) *scanitv1.PushObservationsRequest {
	req := &scanitv1.PushObservationsRequest{BatchId: id, JobId: "job-" + id}
	for i := 0; i < n; i++ {
		req.Observations = append(req.Observations, &scanitv1.Observation{
			Source: scanitv1.Source_SOURCE_NMAP,
			Kind: &scanitv1.Observation_Device{Device: &scanitv1.DeviceSighting{
				Identifiers: []*scanitv1.Identifier{{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, Value: fmt.Sprintf("10.0.%d.%d", i/250, i%250+1)}},
				Attributes:  []*scanitv1.Attribute{{Key: "description", Value: strings.Repeat("x", 100)}},
			}},
		})
	}
	return req
}

func drain(s *Spool) []string {
	var ids []string
	for {
		it := s.Peek()
		if it == nil {
			return ids
		}
		ids = append(ids, it.Request.GetBatchId())
		s.Ack(it)
	}
}

func TestOrderAndPersistence(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	s, err := Open(dir, 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"a", "b", "c"} {
		if err := s.Put(batch(id, 3)); err != nil {
			t.Fatal(err)
		}
	}
	// Peek does not remove; the same batch (same id) comes back until acked.
	if first, again := s.Peek(), s.Peek(); first.Request.GetBatchId() != "a" || again.Request.GetBatchId() != "a" {
		t.Fatal("peek is not stable")
	}
	it := s.Peek()
	if it.Request.GetJobId() != "job-a" || len(it.Request.GetObservations()) != 3 {
		t.Fatalf("content lost: %v", it.Request)
	}
	s.Ack(it)

	// A new process picks up where the old one stopped, in order.
	s2, err := Open(dir, 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s2.Len() != 2 || s2.Size() <= 0 {
		t.Fatalf("len = %d size = %d", s2.Len(), s2.Size())
	}
	if err := s2.Put(batch("d", 1)); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(drain(s2), ""); got != "bcd" {
		t.Fatalf("replay order = %q, want bcd", got)
	}
	if s2.Len() != 0 || s2.Size() != 0 {
		t.Fatalf("not empty: %d %d", s2.Len(), s2.Size())
	}
	left, _ := os.ReadDir(dir)
	if len(left) != 0 {
		t.Fatalf("files left behind: %v", left)
	}
}

func TestPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}
	dir := filepath.Join(t.TempDir(), "spool")
	s, err := Open(dir, 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(batch("a", 1)); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(dir)
	if st.Mode().Perm() != 0o700 {
		t.Errorf("dir mode = %o", st.Mode().Perm())
	}
	des, _ := os.ReadDir(dir)
	for _, de := range des {
		info, _ := de.Info()
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %o", de.Name(), info.Mode().Perm())
		}
	}
}

func TestSizeCapDropsOldestAndCounts(t *testing.T) {
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	one := batch("x", 10)
	s, err := Open(t.TempDir(), 1, log) // provisional, replaced below
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Put(one); err == nil {
		t.Fatal("a batch larger than the whole spool must be refused")
	}
	if b, o := s.Dropped(); b != 1 || o != 10 {
		t.Fatalf("dropped = %d/%d", b, o)
	}

	// Room for about three batches of ten.
	dir := t.TempDir()
	probe, _ := Open(t.TempDir(), 1<<30, nil)
	_ = probe.Put(batch("p", 10))
	per := probe.Size()
	s, err = Open(dir, per*3+per/2, log)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 7; i++ {
		if err := s.Put(batch(fmt.Sprintf("%d", i), 10)); err != nil {
			t.Fatal(err)
		}
		if s.Size() > per*3+per/2 {
			t.Fatalf("spool grew to %d, cap %d", s.Size(), per*3+per/2)
		}
	}
	if b, o := s.Dropped(); b != 4 || o != 40 {
		t.Fatalf("dropped = %d batches / %d observations, want 4 / 40", b, o)
	}
	if got := strings.Join(drain(s), ""); got != "456" {
		t.Fatalf("kept = %q, want the newest three (456)", got)
	}
	if !strings.Contains(logs.String(), "spool dropped the oldest batch") || !strings.Contains(logs.String(), "dropped_observations_total=40") {
		t.Errorf("drop not logged with a counter:\n%s", logs.String())
	}
}

func TestDropCountsBatchesFromAPreviousRun(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, 1<<30, nil)
	_ = s.Put(batch("old", 7))
	per := s.Size()
	s2, err := Open(dir, per+per/2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s2.Put(batch("new", 7)); err != nil {
		t.Fatal(err)
	}
	if b, o := s2.Dropped(); b != 1 || o != 7 {
		t.Fatalf("dropped = %d/%d, want 1/7", b, o)
	}
}

func TestCorruptAndForeignFiles(t *testing.T) {
	dir := t.TempDir()
	s, _ := Open(dir, 1<<20, nil)
	_ = s.Put(batch("a", 1))
	_ = s.Put(batch("b", 1))
	// Damage the first batch, leave an interrupted write and a stray file.
	des, _ := os.ReadDir(dir)
	if err := os.WriteFile(filepath.Join(dir, des[0].Name()), []byte("\xff\xff\xff garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "0000000000000009.batch.tmp"), []byte("partial"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "README.txt"), []byte("not ours"), 0o600)
	_ = os.Mkdir(filepath.Join(dir, "0000000000000007.batch"), 0o700)

	s2, err := Open(dir, 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(drain(s2), ""); got != "b" {
		t.Fatalf("got %q, want b (the corrupt batch is discarded)", got)
	}
	if b, _ := s2.Dropped(); b != 1 {
		t.Errorf("dropped batches = %d", b)
	}
	if _, err := os.Stat(filepath.Join(dir, "0000000000000009.batch.tmp")); err == nil {
		t.Error("interrupted write not cleaned up")
	}
	if _, err := os.Stat(filepath.Join(dir, "README.txt")); err != nil {
		t.Error("foreign file was touched")
	}
}
