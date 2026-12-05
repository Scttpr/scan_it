package agent

import (
	"context"
	"crypto/sha256"
	"fmt"

	"github.com/google/uuid"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
)

// Stream is a Sink for one-shot uploads (file imports, bundles): it applies
// the same hygiene and batching as a job.
type Stream struct {
	b *batcher
}

// StreamOptions configure a Stream.
type StreamOptions struct {
	// Zone stamps observations that carry none.
	Zone       string
	BatchSize  int
	BatchBytes int
	// DeterministicKey, when set, derives batch ids from the key and the
	// batch number instead of drawing random ones. Uploading the same input
	// twice then produces the same batch ids, which the server ignores the
	// second time.
	DeterministicKey string
}

// namespace for deterministic batch ids (a fixed random UUID).
var batchNamespace = uuid.MustParse("6f0e7c0a-5f3b-4c57-9d1e-0d8a5b0f3c11")

// NewStream returns a Stream that pushes through p.
func NewStream(p *Pusher, o StreamOptions) *Stream {
	b := newBatcher(p, "", o.BatchSize, o.BatchBytes)
	b.zone = o.Zone
	s := &Stream{b: b}
	if o.DeterministicKey != "" {
		key := sha256.Sum256([]byte(o.DeterministicKey))
		n := 0
		b.newID = func() string {
			n++
			return uuid.NewSHA1(batchNamespace, fmt.Appendf(key[:], "/%d", n)).String()
		}
	}
	return s
}

// Emit implements adapter.Sink.
func (s *Stream) Emit(ctx context.Context, o *scanitv1.Observation) error { return s.b.Emit(ctx, o) }

// Close pushes the last partial batch.
func (s *Stream) Close(ctx context.Context) error { return s.b.Flush(ctx, false) }

// Counts returns how many observations were accepted and how many were
// dropped by hygiene.
func (s *Stream) Counts() (emitted, dropped uint64) { return s.b.counts() }

// Flush pushes what is pending without ending the stream. With spoolOnly
// the batch goes to the spool without trying the network (shutdown).
func (s *Stream) Flush(ctx context.Context, spoolOnly bool) error { return s.b.Flush(ctx, spoolOnly) }
