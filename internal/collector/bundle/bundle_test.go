package bundle

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

func obs(i int) *scanitv1.Observation {
	return &scanitv1.Observation{
		Source: scanitv1.Source_SOURCE_NMAP,
		Zone:   "cell-1",
		Kind: &scanitv1.Observation_Device{Device: &scanitv1.DeviceSighting{
			Identifiers: []*scanitv1.Identifier{{Kind: scanitv1.IdentifierKind_IDENTIFIER_KIND_IP, Value: fmt.Sprintf("10.0.0.%d", i%250+1)}},
			Attributes:  []*scanitv1.Attribute{{Key: "description", Value: strings.Repeat("industrial switch ", 20)}},
		}},
	}
}

func write(t *testing.T, n int) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := NewWriter(&buf, Header{
		CollectorName: "site-laptop", Zone: "cell-1", ToolVersion: "test", Sources: []string{"nmap"},
		CreatedAt: time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if err := w.Write(obs(i)); err != nil {
			t.Fatal(err)
		}
	}
	if w.Count() != uint64(n) {
		t.Fatalf("count = %d", w.Count())
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func readAll(raw []byte) (*Reader, []*scanitv1.Observation, error) {
	r, err := NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, nil, err
	}
	var out []*scanitv1.Observation
	for {
		o, err := r.Next()
		if errors.Is(err, io.EOF) {
			return r, out, nil
		}
		if err != nil {
			return r, out, err
		}
		out = append(out, o)
	}
}

func TestRoundTrip(t *testing.T) {
	for _, n := range []int{0, 1, 1000} {
		raw := write(t, n)
		r, got, err := readAll(raw)
		if err != nil {
			t.Fatalf("n=%d: %v", n, err)
		}
		if len(got) != n {
			t.Fatalf("n=%d: read %d", n, len(got))
		}
		for i, o := range got {
			if !proto.Equal(o, obs(i)) {
				t.Fatalf("observation %d differs", i)
			}
		}
		h := r.Header
		if h.Format != FormatName || h.Version != 1 || h.CollectorName != "site-laptop" || h.Zone != "cell-1" || h.Sources[0] != "nmap" || h.CreatedAt.Year() != 2026 {
			t.Fatalf("header = %+v", h)
		}
		if len(r.Digest) != 64 {
			t.Fatalf("digest = %q", r.Digest)
		}
		if string(raw[:7]) != "SCANITB" || raw[7] != 1 {
			t.Fatalf("magic = %q", raw[:8])
		}
	}
	// Compressed: 1000 repetitive observations take far less than raw.
	if raw := write(t, 1000); len(raw) > 1000*proto.Size(obs(0))/5 {
		t.Errorf("bundle of %d bytes is not compressed", len(raw))
	}
}

func TestCorruption(t *testing.T) {
	good := write(t, 50)
	flip := func(i int) []byte {
		b := bytes.Clone(good)
		b[i] ^= 0x01
		return b
	}
	cases := map[string][]byte{
		"empty":             {},
		"only magic":        good[:8],
		"truncated by one":  good[:len(good)-1],
		"truncated in half": good[:len(good)/2],
		"bit flip in magic": flip(2),
		"bit flip in body":  flip(len(good) / 2),
		"bit flip in hash":  flip(len(good) - 1),
		"appended byte":     append(bytes.Clone(good), 0),
		"not a bundle":      []byte(strings.Repeat("<nmaprun></nmaprun>", 10)),
		"gzip only":         good[8:],
	}
	for name, raw := range cases {
		if _, _, err := readAll(raw); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: err = %v, want ErrCorrupt", name, err)
		}
	}
	future := bytes.Clone(good)
	future[7] = 2
	if _, _, err := readAll(future); err == nil || !strings.Contains(err.Error(), "unsupported format version") {
		t.Errorf("future version: %v", err)
	}
}

func TestFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "site.scanitb")
	fw, err := Create(path, Header{Zone: "z"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("the bundle must not appear before it is complete")
	}
	for i := 0; i < 10; i++ {
		if err := fw.Write(obs(i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := fw.Close(); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(path)
		if st.Mode().Perm() != 0o600 {
			t.Errorf("mode = %o", st.Mode().Perm())
		}
	}
	f, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for {
		if _, err := f.Next(); err != nil {
			break
		}
		n++
	}
	_ = f.Close()
	if n != 10 {
		t.Fatalf("read %d", n)
	}

	// Abort leaves nothing behind.
	fw, err = Create(filepath.Join(dir, "aborted.scanitb"), Header{})
	if err != nil {
		t.Fatal(err)
	}
	fw.Abort()
	des, _ := os.ReadDir(dir)
	if len(des) != 1 {
		t.Fatalf("files = %v", des)
	}
	if _, err := Open(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing file opened")
	}
}

func FuzzReader(f *testing.F) {
	var buf bytes.Buffer
	w, _ := NewWriter(&buf, Header{})
	_ = w.Write(obs(1))
	_ = w.Close()
	f.Add(buf.Bytes())
	f.Add([]byte("SCANITB\x01"))
	f.Fuzz(func(_ *testing.T, raw []byte) {
		_, _, _ = readAll(raw)
	})
}
