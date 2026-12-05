package snmp

import (
	"context"
	"sync"
	"time"
)

// Pacer is a token bucket of depth one: it lets requests through no faster
// than a given rate, across every device of a job. SNMP requests are small,
// but a walk of a large table is thousands of them, and old PLC network
// modules do not take kindly to bursts.
type Pacer struct {
	mu       sync.Mutex
	interval time.Duration
	next     time.Time
	count    uint64
	now      func() time.Time
	sleep    func(context.Context, time.Duration)
}

// NewPacer returns a pacer for perSecond requests per second. now may be
// nil (the real clock).
func NewPacer(perSecond uint32, now func() time.Time) *Pacer {
	if perSecond == 0 {
		perSecond = 1
	}
	if now == nil {
		now = time.Now
	}
	return &Pacer{interval: time.Second / time.Duration(perSecond), now: now, sleep: sleepCtx}
}

func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// Wait blocks until the next request may be sent, or ctx ends.
func (p *Pacer) Wait(ctx context.Context) {
	if p == nil {
		return
	}
	p.mu.Lock()
	now := p.now()
	wait := p.next.Sub(now)
	if wait < 0 {
		wait = 0
	}
	p.next = now.Add(wait + p.interval)
	p.count++
	p.mu.Unlock()
	if wait > 0 {
		p.sleep(ctx, wait)
	}
}

// Count is the number of requests let through.
func (p *Pacer) Count() uint64 {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.count
}

func (c *Config) pace(ctx context.Context) { c.pacer.Wait(ctx) }
