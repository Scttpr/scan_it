// Package health tracks the state of the collector's long-running parts
// (flow receiver, passive sensor, host agent) and reports it to the server
// on every poll as ComponentStatus.
package health

import (
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/collector/hygiene"
)

// MaxDetail bounds the detail text. It must never carry a secret: callers
// pass short status words and error messages of their own making.
const MaxDetail = 200

// Component is the health of one part.
type Component struct {
	name string
	now  func() time.Time

	mu      sync.Mutex
	healthy bool
	detail  string
	since   time.Time
	obs     atomic.Uint64
}

// New returns a component, healthy until told otherwise.
func New(name string, now func() time.Time) *Component {
	if now == nil {
		now = time.Now
	}
	return &Component{name: name, now: now, healthy: true, detail: "starting", since: now()}
}

// Set records the state; since moves only when healthy changes.
func (c *Component) Set(healthy bool, detail string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if healthy != c.healthy {
		c.since = c.now()
	}
	c.healthy, c.detail = healthy, hygiene.CleanString(detail, MaxDetail)
}

// Add counts emitted observations.
func (c *Component) Add(n uint64) {
	if c != nil {
		c.obs.Add(n)
	}
}

// Status is the message sent to the server.
func (c *Component) Status() *scanitv1.ComponentStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	return &scanitv1.ComponentStatus{
		Name: c.name, Healthy: c.healthy, Detail: c.detail,
		Since: timestamppb.New(c.since), Observations: c.obs.Load(),
	}
}

// Set is the list of components of one collector.
type Set struct {
	mu   sync.Mutex
	list []*Component
}

// Add registers a component.
func (s *Set) Add(c *Component) {
	s.mu.Lock()
	s.list = append(s.list, c)
	s.mu.Unlock()
}

// Statuses returns every component's status (for PollJobsRequest).
func (s *Set) Statuses() []*scanitv1.ComponentStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*scanitv1.ComponentStatus, 0, len(s.list))
	for _, c := range s.list {
		out = append(out, c.Status())
	}
	return out
}

// SetCount sets the observation count (for parts that keep their own total).
func (c *Component) SetCount(n uint64) {
	if c != nil {
		c.obs.Store(n)
	}
}
