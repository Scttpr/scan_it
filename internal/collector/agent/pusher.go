package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/gen/scanit/v1/scanitv1connect"
	"scanit.local/scanit/internal/collector/hygiene"
	"scanit.local/scanit/internal/collector/spool"
)

// Batch bounds.
const (
	DefaultBatchSize  = 500
	DefaultBatchBytes = 2 << 20
	pushTimeout       = 60 * time.Second

	// Server limits: 5000 observations and 16 MiB per request, 600 pushes
	// per minute per collector. The collector stays under each of them.
	MaxBatchSize    = 5000
	MaxBatchBytes   = 12 << 20
	minPushInterval = 110 * time.Millisecond
)

// permanent reports whether retrying the same request can never succeed.
func permanent(err error) bool {
	if err == nil {
		return false
	}
	switch connect.CodeOf(err) {
	case connect.CodeInvalidArgument, connect.CodeFailedPrecondition, connect.CodeOutOfRange,
		connect.CodeUnimplemented, connect.CodeAlreadyExists, connect.CodeNotFound, connect.CodeDataLoss:
		return true
	}
	return false
}

// unauthorized reports whether the server refused the collector itself
// (revoked or unknown certificate).
func unauthorized(err error) bool {
	switch connect.CodeOf(err) {
	case connect.CodeUnauthenticated, connect.CodePermissionDenied:
		return true
	}
	return false
}

// Pusher delivers batches: straight to the server when it answers, to the
// spool otherwise. The same batch id is used for every attempt of a batch,
// in memory and from the spool, so a retry can never duplicate facts.
type Pusher struct {
	clientMu sync.RWMutex
	client   scanitv1connect.CollectorServiceClient
	spool    *spool.Spool // may be nil: then a failed batch is an error
	log      *slog.Logger

	// Attempts per batch before it goes to the spool, and the first delay.
	Attempts int
	Backoff  time.Duration

	replayMu sync.Mutex

	// MinInterval spaces pushes out so the server rate limit is never hit.
	MinInterval time.Duration
	paceMu      sync.Mutex
	lastPush    time.Time

	pushed      atomic.Uint64 // observations acknowledged by the server
	spooled     atomic.Uint64 // observations written to the spool
	rejected    atomic.Uint64 // observations the server refused
	quarantined atomic.Uint64 // stored by the server as evidence, pending review
	duplicates  atomic.Uint64 // observations of batches the server already held
	dupBatches  atomic.Uint64
	batches     atomic.Uint64 // batches acknowledged by the server
	lastOK      atomic.Int64  // Unix time of the last acknowledged push
}

// NewPusher returns a pusher. sp may be nil.
func NewPusher(client scanitv1connect.CollectorServiceClient, sp *spool.Spool, log *slog.Logger) *Pusher {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Pusher{client: client, spool: sp, log: log, Attempts: 3, Backoff: 500 * time.Millisecond, MinInterval: minPushInterval}
}

// Stats returns running totals of observations pushed, spooled and rejected.
func (p *Pusher) Stats() (pushed, spooled, rejected uint64) {
	return p.pushed.Load(), p.spooled.Load(), p.rejected.Load()
}

// Quarantined returns how many acknowledged observations the server stored
// as evidence without applying them, pending review by an operator.
func (p *Pusher) Quarantined() uint64 { return p.quarantined.Load() }

// Duplicates returns how many acknowledged batches (and their observations)
// the server reported as already stored, out of all acknowledged batches.
func (p *Pusher) Duplicates() (batches, observations, total uint64) {
	return p.dupBatches.Load(), p.duplicates.Load(), p.batches.Load()
}

func (p *Pusher) send(ctx context.Context, req *scanitv1.PushObservationsRequest) error {
	if err := p.pace(ctx); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, pushTimeout)
	defer cancel()
	resp, err := p.getClient().PushObservations(ctx, connect.NewRequest(req))
	if err != nil {
		return err
	}
	p.pushed.Add(uint64(resp.Msg.GetAccepted()))
	p.batches.Add(1)
	p.lastOK.Store(time.Now().Unix())
	if resp.Msg.GetDuplicate() {
		p.dupBatches.Add(1)
		p.duplicates.Add(uint64(len(req.GetObservations())))
	}
	if n := resp.Msg.GetQuarantined(); n > 0 {
		p.quarantined.Add(uint64(n))
		// Not an error: the facts are kept as evidence, but an operator must
		// review them (for example a device that belongs to another zone)
		// before they change the map.
		p.log.Warn("server quarantined observations pending review", "batch_id", req.GetBatchId(), "quarantined", n)
	}
	if n := resp.Msg.GetRejected(); n > 0 {
		p.rejected.Add(uint64(n))
		errs := resp.Msg.GetErrors()
		if len(errs) > 20 {
			errs = errs[:20]
		}
		for i, e := range errs {
			errs[i] = hygiene.CleanString(e, 300)
		}
		p.log.Warn("server rejected observations", "batch_id", req.GetBatchId(), "rejected", n, "errors", errs)
	}
	return nil
}

// Push delivers one batch. It returns nil when the batch reached the server
// or the spool. When older batches are still spooled the new one is queued
// behind them so that order is kept.
func (p *Pusher) Push(ctx context.Context, req *scanitv1.PushObservationsRequest) error {
	if len(req.GetObservations()) == 0 {
		return nil
	}
	if req.GetBatchId() == "" {
		req.BatchId = uuid.NewString()
	}
	if p.spool != nil && p.spool.Len() > 0 {
		return p.toSpool(req, "older batches are waiting")
	}
	var err error
	delay := p.Backoff
	for attempt := 1; attempt <= max(p.Attempts, 1); attempt++ {
		err = p.send(ctx, req)
		if err == nil {
			return nil
		}
		if permanent(err) {
			p.rejected.Add(uint64(len(req.GetObservations())))
			return fmt.Errorf("server refused batch %s: %w", req.GetBatchId(), err)
		}
		if unauthorized(err) || ctx.Err() != nil || attempt == p.Attempts {
			break
		}
		p.log.Debug("push failed, retrying the same batch", "batch_id", req.GetBatchId(), "attempt", attempt, "err", err)
		select {
		case <-ctx.Done():
		case <-time.After(delay):
		}
		delay *= 2
	}
	if p.spool == nil {
		return fmt.Errorf("push batch %s: %w", req.GetBatchId(), err)
	}
	return p.toSpool(req, err.Error())
}

// Spool writes a batch to the spool without trying the network (used while
// shutting down).
func (p *Pusher) Spool(req *scanitv1.PushObservationsRequest) error {
	if len(req.GetObservations()) == 0 {
		return nil
	}
	if req.GetBatchId() == "" {
		req.BatchId = uuid.NewString()
	}
	if p.spool == nil {
		return errors.New("no spool configured")
	}
	return p.toSpool(req, "shutting down")
}

func (p *Pusher) toSpool(req *scanitv1.PushObservationsRequest, why string) error {
	if err := p.spool.Put(req); err != nil {
		return fmt.Errorf("spool batch %s: %w", req.GetBatchId(), err)
	}
	p.spooled.Add(uint64(len(req.GetObservations())))
	p.log.Info("batch spooled", "batch_id", req.GetBatchId(), "observations", len(req.GetObservations()),
		"reason", hygiene.CleanString(why, 200), "spool_batches", p.spool.Len())
	return nil
}

// Replay pushes spooled batches oldest first until the spool is empty or a
// push fails. A batch the server refuses for good is dropped so that it
// cannot block the ones behind it.
func (p *Pusher) Replay(ctx context.Context) (replayed int, err error) {
	if p.spool == nil {
		return 0, nil
	}
	if !p.replayMu.TryLock() {
		return 0, nil // a replay is already running
	}
	defer p.replayMu.Unlock()
	for {
		if err := ctx.Err(); err != nil {
			return replayed, err
		}
		it := p.spool.Peek()
		if it == nil {
			if replayed > 0 {
				p.log.Info("spool replayed", "batches", replayed)
			}
			return replayed, nil
		}
		err := p.send(ctx, it.Request)
		switch {
		case err == nil:
			p.spool.Ack(it)
			replayed++
		case permanent(err):
			p.log.Error("server refused a spooled batch; dropping it", "batch_id", it.Request.GetBatchId(),
				"observations", len(it.Request.GetObservations()), "err", err)
			p.rejected.Add(uint64(len(it.Request.GetObservations())))
			p.spool.Ack(it)
		default:
			return replayed, err
		}
	}
}

// batcher groups the observations of one job into bounded batches.
type batcher struct {
	p        *Pusher
	jobID    string
	zone     string
	maxObs   int
	maxBytes int
	now      func() time.Time
	newID    func() string // nil means a random UUID

	mu      sync.Mutex
	cur     []*scanitv1.Observation
	curSize int
	emitted uint64
	dropped uint64
}

func newBatcher(p *Pusher, jobID string, maxObs, maxBytes int) *batcher {
	if maxObs <= 0 {
		maxObs = DefaultBatchSize
	}
	if maxBytes <= 0 {
		maxBytes = DefaultBatchBytes
	}
	// The server refuses more than 5000 observations or 16 MiB per request.
	maxObs = min(maxObs, MaxBatchSize)
	maxBytes = min(maxBytes, MaxBatchBytes)
	return &batcher{p: p, jobID: jobID, maxObs: maxObs, maxBytes: maxBytes, now: time.Now}
}

// Emit implements adapter.Sink: every observation is canonicalised before it
// is queued; what hygiene refuses is counted and dropped.
func (b *batcher) Emit(ctx context.Context, o *scanitv1.Observation) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !hygiene.Sanitize(o, b.now()) {
		b.mu.Lock()
		b.dropped++
		b.mu.Unlock()
		return nil
	}
	if o.GetZone() == "" {
		o.Zone = b.zone
	}
	size := proto.Size(o)
	if size > b.maxBytes {
		b.mu.Lock()
		b.dropped++
		b.mu.Unlock()
		b.p.log.Warn("observation larger than a whole batch dropped", "bytes", size)
		return nil
	}
	b.mu.Lock()
	var full *scanitv1.PushObservationsRequest
	if len(b.cur) > 0 && (len(b.cur) >= b.maxObs || b.curSize+size > b.maxBytes) {
		full = b.takeLocked()
	}
	b.cur = append(b.cur, o)
	b.curSize += size
	b.emitted++
	b.mu.Unlock()
	if full != nil {
		return b.p.Push(ctx, full)
	}
	return nil
}

func (b *batcher) takeLocked() *scanitv1.PushObservationsRequest {
	req := &scanitv1.PushObservationsRequest{
		BatchId:      b.batchID(),
		JobId:        b.jobID,
		Observations: b.cur,
	}
	b.cur, b.curSize = nil, 0
	return req
}

// Flush pushes what is pending. With spoolOnly the network is not tried.
func (b *batcher) Flush(ctx context.Context, spoolOnly bool) error {
	b.mu.Lock()
	if len(b.cur) == 0 {
		b.mu.Unlock()
		return nil
	}
	req := b.takeLocked()
	b.mu.Unlock()
	if spoolOnly {
		return b.p.Spool(req)
	}
	return b.p.Push(ctx, req)
}

func (b *batcher) counts() (emitted, dropped uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.emitted, b.dropped
}

// batchID must be called with b.mu held.
func (b *batcher) batchID() string {
	if b.newID != nil {
		return b.newID()
	}
	return uuid.NewString()
}

// pace waits until at least MinInterval has passed since the previous push.
// Pushes from all jobs go through it, one at a time.
func (p *Pusher) pace(ctx context.Context) error {
	p.paceMu.Lock()
	defer p.paceMu.Unlock()
	if wait := p.MinInterval - time.Since(p.lastPush); wait > 0 && !p.lastPush.IsZero() {
		t := time.NewTimer(wait)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	p.lastPush = time.Now()
	return nil
}

func (p *Pusher) getClient() scanitv1connect.CollectorServiceClient {
	p.clientMu.RLock()
	defer p.clientMu.RUnlock()
	return p.client
}

// SetClient replaces the client, after a certificate renewal.
func (p *Pusher) SetClient(c scanitv1connect.CollectorServiceClient) {
	p.clientMu.Lock()
	p.client = c
	p.clientMu.Unlock()
}

// LastSuccess is when the server last acknowledged a batch (zero if never).
func (p *Pusher) LastSuccess() time.Time {
	if s := p.lastOK.Load(); s > 0 {
		return time.Unix(s, 0)
	}
	return time.Time{}
}
