// Package agent is the collector's run loop: poll the server for jobs, check
// each job against the safety policy, run it through an adapter, push the
// observations and report the outcome.
package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/gen/scanit/v1/scanitv1connect"
	"scanit.local/scanit/internal/collector/adapter"
	"scanit.local/scanit/internal/collector/hygiene"
	"scanit.local/scanit/internal/collector/identity"
	"scanit.local/scanit/internal/collector/policy"
)

// Options configure a Collector.
type Options struct {
	Client   scanitv1connect.CollectorServiceClient
	Pusher   *Pusher
	Adapters *adapter.Registry
	// LocalPolicy is the operator's policy file, nil when none is set.
	LocalPolicy *policy.Local
	Modes       []scanitv1.CollectorMode
	Version     string
	// Zone stamps observations that carry none; normally empty, which the
	// server reads as "the collector's own zone".
	Zone string

	MaxConcurrentJobs int           // default 2
	MaxQueuedJobs     int           // default 32
	JobTimeout        time.Duration // default 4h
	BatchSize         int
	BatchBytes        int

	// Poll timing. The server-provided interval is clamped to
	// [MinPollInterval, MaxPollInterval]; DefaultPollInterval is used when
	// the server gives none.
	DefaultPollInterval time.Duration // default 30s
	MinPollInterval     time.Duration // default 5s
	MaxPollInterval     time.Duration // default 1h
	BackoffMin          time.Duration // default 2s
	BackoffMax          time.Duration // default 5m
	ShutdownGrace       time.Duration // default 20s

	// Components, when set, returns the health of the long-running parts,
	// sent with every poll.
	Components func() []*scanitv1.ComponentStatus
	// OnPolicy, when set, is called with the effective policy after every
	// successful poll (the sensor and the host agent follow its switches).
	OnPolicy func(*policy.Effective)
	// OnServerPolicy, when set, receives the server policy as received (for
	// `status` and `policy check`).
	OnServerPolicy func(*scanitv1.Policy)

	// Journal remembers jobs taken from the server until their outcome was
	// delivered, across restarts. Optional.
	Journal *Journal

	// Renew, when set, is called after successful polls with the poll
	// response: it adopts the server's CA bundle, renews the collector
	// certificate when due or when the server asks (CA rotation), and returns
	// a client using the new trust and certificate (nil when nothing changed).
	Renew func(ctx context.Context, poll *scanitv1.PollJobsResponse) (scanitv1connect.CollectorServiceClient, error)
	// TrustedCAs, when set, gives the fingerprints of the CAs the collector
	// trusts for the server, reported at each poll.
	TrustedCAs func() []string

	Log *slog.Logger
}

func (o *Options) defaults() {
	if o.MaxConcurrentJobs <= 0 {
		o.MaxConcurrentJobs = 2
	}
	// Hard maxima: a configuration cannot ask for unbounded parallel work.
	o.MaxConcurrentJobs = min(o.MaxConcurrentJobs, HardMaxConcurrentJobs)
	if o.MaxQueuedJobs <= 0 {
		o.MaxQueuedJobs = 32
	}
	if o.JobTimeout <= 0 {
		o.JobTimeout = 4 * time.Hour
	}
	if o.DefaultPollInterval <= 0 {
		o.DefaultPollInterval = 30 * time.Second
	}
	if o.MinPollInterval <= 0 {
		o.MinPollInterval = 5 * time.Second
	}
	if o.MaxPollInterval <= 0 {
		o.MaxPollInterval = time.Hour
	}
	if o.BackoffMin <= 0 {
		o.BackoffMin = 2 * time.Second
	}
	if o.BackoffMax <= 0 {
		o.BackoffMax = 5 * time.Minute
	}
	if o.ShutdownGrace <= 0 {
		o.ShutdownGrace = 20 * time.Second
	}
	if o.Log == nil {
		o.Log = slog.New(slog.DiscardHandler)
	}
}

// errWindowEnd is the cause of a job stopped because its maintenance window
// closed. The report starts with this text.
var errWindowEnd = errors.New("stopped at the end of the maintenance window")

const (
	rpcTimeout        = 30 * time.Second
	maxPendingReports = 1000
	maxRememberedJobs = 2048
	maxErrorLen       = 1000
	maxJobIDLen       = 128
)

// Collector is the run loop.
type Collector struct {
	o   Options
	log *slog.Logger
	sem chan struct{}

	mu       sync.Mutex
	policy   *policy.Effective
	running  map[string]*runningJob                // queued or running
	done     map[string]*scanitv1.ReportJobRequest // final reports of recent jobs
	doneFIFO []string
	pending  []*scanitv1.ReportJobRequest // reports the server has not received

	clientMu sync.RWMutex

	wg sync.WaitGroup
}

type runningJob struct {
	job    *scanitv1.Job
	cancel context.CancelCauseFunc
	active bool // sends packets on the network
}

// New returns a Collector.
func New(o Options) (*Collector, error) {
	o.defaults()
	if o.Client == nil || o.Pusher == nil || o.Adapters == nil {
		return nil, errors.New("agent: client, pusher and adapters are required")
	}
	return &Collector{
		o:       o,
		log:     o.Log,
		sem:     make(chan struct{}, o.MaxConcurrentJobs),
		running: map[string]*runningJob{},
		done:    map[string]*scanitv1.ReportJobRequest{},
	}, nil
}

// jitter spreads d by +/-20% so that collectors do not poll in step.
func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	f := 0.8 + 0.4*rand.Float64() //nolint:gosec // timing jitter, not a secret
	return time.Duration(float64(d) * f)
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// Run polls until ctx is cancelled, then shuts down: running jobs are
// cancelled, what they collected is flushed to the spool and final reports
// are sent on a best-effort basis.
func (c *Collector) Run(ctx context.Context) error {
	c.log.Info("collector started", "version", c.o.Version, "max_concurrent_jobs", c.o.MaxConcurrentJobs,
		"local_policy", c.o.LocalPolicy != nil)
	if c.o.LocalPolicy == nil {
		c.log.Warn("no local policy file: every active job (nmap, SNMP) will be REJECTED; set --policy to allow subnets")
	}
	c.recoverJournal()
	backoff := c.o.BackoffMin
	failures := 0
	for ctx.Err() == nil {
		interval, err := c.pollOnce(ctx)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			failures++
			wait := jitter(backoff)
			level := slog.LevelWarn
			if unauthorized(err) {
				level = slog.LevelError
			}
			attrs := []any{"err", err, "consecutive_failures", failures, "retry_in", wait.Round(time.Millisecond)}
			if unknownServerCA(err) {
				level = slog.LevelError
				attrs = append(attrs, "hint", unknownServerCAHint)
			}
			c.log.Log(ctx, level, "poll failed", attrs...)
			backoff = min(backoff*2, c.o.BackoffMax)
			if !sleep(ctx, wait) {
				break
			}
			continue
		}
		failures = 0
		backoff = c.o.BackoffMin
		if !sleep(ctx, jitter(interval)) {
			break
		}
	}
	c.shutdown()
	return nil
}

func (c *Collector) pollOnce(ctx context.Context) (time.Duration, error) {
	callCtx, cancel := context.WithTimeout(ctx, rpcTimeout)
	c.mu.Lock()
	held := make([]string, 0, len(c.running))
	for id := range c.running {
		held = append(held, id)
	}
	c.mu.Unlock()
	slices.Sort(held)
	sent := time.Now()
	resp, err := c.client().PollJobs(callCtx, connect.NewRequest(&scanitv1.PollJobsRequest{
		Version: c.o.Version,
		Modes:   c.o.Modes,
		// Jobs still held here; the server fails the ones it thinks we have
		// and we do not.
		RunningJobIds:   held,
		Components:      c.components(),
		TrustedCaSha256: c.trustedCAs(),
	}))
	cancel()
	if err != nil {
		return 0, err
	}
	eff := policy.Combine(resp.Msg.GetPolicy(), c.o.LocalPolicy)
	if st := resp.Msg.GetServerTime(); st != nil && st.CheckValid() == nil {
		// Our clock at the middle of the call minus the server's.
		received := time.Now()
		eff.ClockSkew = sent.Add(received.Sub(sent) / 2).Sub(st.AsTime())
		if eff.ClockSkew.Abs() > policy.WindowMargin() {
			c.log.Warn("this collector's clock differs from the server's by more than the window margin: active jobs under a maintenance window are refused until the clocks are synchronised",
				"skew", eff.ClockSkew.Round(time.Second).String(), "margin", policy.WindowMargin().String())
		}
	}
	c.applyPolicy(eff)
	if c.o.OnPolicy != nil {
		c.o.OnPolicy(eff)
	}
	if c.o.OnServerPolicy != nil {
		c.o.OnServerPolicy(resp.Msg.GetPolicy())
	}

	// The server is reachable: deliver what is owed first.
	c.flushPendingReports(ctx)
	if c.o.Renew != nil {
		nc, err := c.o.Renew(ctx, resp.Msg)
		if err != nil {
			c.log.Warn("certificate renewal or CA bundle update failed; will try again", "err", err)
		}
		if nc != nil {
			c.clientMu.Lock()
			c.o.Client = nc
			c.clientMu.Unlock()
			c.o.Pusher.SetClient(nc)
		}
	}
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		if _, err := c.o.Pusher.Replay(ctx); err != nil && ctx.Err() == nil {
			c.log.Warn("spool replay stopped", "err", err)
		}
	}()

	for _, job := range resp.Msg.GetJobs() {
		c.dispatch(ctx, job, eff)
	}

	interval := time.Duration(resp.Msg.GetPollIntervalSeconds()) * time.Second
	if interval <= 0 {
		interval = c.o.DefaultPollInterval
	}
	return min(max(interval, c.o.MinPollInterval), c.o.MaxPollInterval), nil
}

// applyPolicy records the policy now in force and stops any running active
// job that it no longer permits (for example the zone just became
// passive_only).
func (c *Collector) applyPolicy(eff *policy.Effective) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.policy = eff
	for id, rj := range c.running {
		if !rj.active {
			continue
		}
		if d := eff.CheckJob(rj.job); !d.Allowed {
			c.log.Warn("policy changed: stopping a running job", "job_id", id, "reason", d.Reason)
			rj.cancel(fmt.Errorf("stopped: the policy no longer allows this job: %s", d.Reason))
		}
	}
}

func isActive(kind scanitv1.JobKind) bool {
	return kind != scanitv1.JobKind_JOB_KIND_HOST_INVENTORY
}

// dispatch decides what to do with one job from a poll response.
func (c *Collector) dispatch(ctx context.Context, job *scanitv1.Job, eff *policy.Effective) {
	id := job.GetId()
	if id == "" || len(id) > maxJobIDLen {
		c.log.Warn("ignoring a job with a missing or oversized id")
		return
	}
	c.mu.Lock()
	if _, busy := c.running[id]; busy {
		c.mu.Unlock()
		return
	}
	if prev, finished := c.done[id]; finished {
		c.mu.Unlock()
		// The server offers a job we already finished: it missed the report.
		c.report(ctx, prev)
		return
	}
	c.mu.Unlock()

	now := timestamppb.Now()
	// A job of a kind whose mode this collector was not enrolled with is
	// refused whatever the server says.
	if err := identity.RequireMode(c.o.Modes, identity.ModeForJob(job.GetKind()), job.GetKind().String()+" job"); err != nil {
		c.log.Warn("job REJECTED: mode not enrolled", "job_id", id, "kind", job.GetKind().String(), "reason", err)
		c.finish(ctx, &scanitv1.ReportJobRequest{
			JobId: id, Status: scanitv1.JobStatus_JOB_STATUS_REJECTED,
			Error: err.Error(), StartedAt: now, FinishedAt: now,
		})
		return
	}
	decision := eff.CheckJob(job)
	if !decision.Allowed {
		c.log.Warn("job REJECTED by the safety policy", "job_id", id, "kind", job.GetKind().String(), "reason", decision.Reason)
		c.finish(ctx, &scanitv1.ReportJobRequest{
			JobId: id, Status: scanitv1.JobStatus_JOB_STATUS_REJECTED,
			Error: decision.Reason, StartedAt: now, FinishedAt: now,
		})
		return
	}
	ad, err := c.o.Adapters.ForJob(job.GetKind())
	if err != nil {
		c.log.Warn("job failed: no adapter", "job_id", id, "kind", job.GetKind().String())
		c.finish(ctx, &scanitv1.ReportJobRequest{
			JobId: id, Status: scanitv1.JobStatus_JOB_STATUS_FAILED,
			Error: err.Error(), StartedAt: now, FinishedAt: now,
		})
		return
	}

	c.mu.Lock()
	if len(c.running) >= c.o.MaxConcurrentJobs+c.o.MaxQueuedJobs {
		c.mu.Unlock()
		// The server hands a job out once, so it must get an outcome.
		c.log.Warn("job queue is full; job failed", "job_id", id)
		c.finish(ctx, &scanitv1.ReportJobRequest{
			JobId: id, Status: scanitv1.JobStatus_JOB_STATUS_FAILED,
			Error: "the collector's job queue is full", StartedAt: now, FinishedAt: now,
		})
		return
	}
	jobCtx, cancel := context.WithCancelCause(ctx)
	c.running[id] = &runningJob{job: job, cancel: cancel, active: isActive(job.GetKind())}
	c.o.Journal.Set(&scanitv1.ReportJobRequest{JobId: id, Status: scanitv1.JobStatus_JOB_STATUS_RUNNING, StartedAt: now})
	c.mu.Unlock()

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		defer cancel(nil)
		c.runJob(jobCtx, job, ad)
	}()
}

// runJob waits for a slot, re-checks the policy, runs the adapter and
// reports.
func (c *Collector) runJob(ctx context.Context, job *scanitv1.Job, ad adapter.Adapter) {
	id := job.GetId()
	log := c.log.With("job_id", id, "kind", job.GetKind().String(), "adapter", ad.Name())

	select {
	case c.sem <- struct{}{}:
		defer func() { <-c.sem }()
	case <-ctx.Done():
		// Never started. The server will not offer it again, so say so.
		now := timestamppb.Now()
		quick, cancelQuick := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		defer cancelQuick()
		c.finish(quick, &scanitv1.ReportJobRequest{
			JobId: id, Status: scanitv1.JobStatus_JOB_STATUS_FAILED,
			Error: "collector shut down before the job started", StartedAt: now, FinishedAt: now,
		})
		return
	}

	// The policy may have changed while the job was queued.
	c.mu.Lock()
	eff := c.policy
	c.mu.Unlock()
	started := timestamppb.Now()
	decision := eff.CheckJob(job)
	if !decision.Allowed {
		log.Warn("job REJECTED by the safety policy", "reason", decision.Reason)
		c.finish(ctx, &scanitv1.ReportJobRequest{
			JobId: id, Status: scanitv1.JobStatus_JOB_STATUS_REJECTED,
			Error: decision.Reason, StartedAt: started, FinishedAt: started,
		})
		return
	}

	log.Info("job started", "targets", len(decision.Targets))
	c.report(ctx, &scanitv1.ReportJobRequest{JobId: id, Status: scanitv1.JobStatus_JOB_STATUS_RUNNING, StartedAt: started})

	runCtx, cancelRun := context.WithTimeout(ctx, c.o.JobTimeout)
	if end := decision.WindowEnd; !end.IsZero() {
		// The engine is cancelled when the maintenance window closes (minus
		// the clock-skew margin): nmap is killed, an SNMP walk stops
		// between requests.
		var cancelWindow context.CancelFunc
		runCtx, cancelWindow = context.WithDeadlineCause(runCtx, end, errWindowEnd)
		defer cancelWindow()
		log.Info("job must end with its maintenance window", "stop_at", end.UTC().Format(time.RFC3339))
	}
	b := newBatcher(c.o.Pusher, id, c.o.BatchSize, c.o.BatchBytes)
	b.zone = c.o.Zone
	runErr := safeRun(runCtx, ad, &adapter.JobRequest{Job: job, Targets: decision.Targets, Policy: eff, Log: log}, b)
	windowEnded := errors.Is(context.Cause(runCtx), errWindowEnd)
	timedOut := !windowEnded && errors.Is(runCtx.Err(), context.DeadlineExceeded)
	cancelRun()

	// Whatever was collected is delivered even when the job failed. During
	// shutdown the network is not tried: the batch goes to the spool.
	shuttingDown := ctx.Err() != nil
	flushCtx, cancelFlush := context.WithTimeout(context.WithoutCancel(ctx), pushTimeout)
	flushErr := b.Flush(flushCtx, shuttingDown)
	cancelFlush()

	emitted, dropped := b.counts()
	rep := &scanitv1.ReportJobRequest{
		JobId: id, Status: scanitv1.JobStatus_JOB_STATUS_SUCCEEDED,
		StartedAt: started, FinishedAt: timestamppb.Now(), Observations: emitted,
	}
	switch {
	case runErr != nil:
		rep.Status = scanitv1.JobStatus_JOB_STATUS_FAILED
		switch cause := context.Cause(ctx); {
		case windowEnded:
			rep.Error = fmt.Sprintf("%s at %s; observations collected until then are kept", errWindowEnd, decision.WindowEnd.UTC().Format(time.RFC3339))
		case timedOut:
			rep.Error = fmt.Sprintf("job exceeded its time limit of %s", c.o.JobTimeout)
		case cause != nil && !errors.Is(cause, context.Canceled):
			rep.Error = cause.Error()
		case shuttingDown:
			rep.Error = "collector shut down while the job was running"
		default:
			rep.Error = runErr.Error()
		}
	case flushErr != nil:
		rep.Status = scanitv1.JobStatus_JOB_STATUS_FAILED
		rep.Error = "observations could not be delivered or spooled: " + flushErr.Error()
	}
	rep.Error = hygiene.CleanString(rep.Error, maxErrorLen)
	log.Info("job finished", "status", rep.GetStatus().String(), "observations", emitted,
		"dropped_by_hygiene", dropped, "error", rep.GetError())

	reportCtx, cancelReport := context.WithTimeout(context.WithoutCancel(ctx), rpcTimeout)
	defer cancelReport()
	if shuttingDown {
		// One quick attempt; the server will see the job again otherwise.
		quick, cancelQuick := context.WithTimeout(reportCtx, 3*time.Second)
		defer cancelQuick()
		reportCtx = quick
	}
	c.finish(reportCtx, rep)
}

// safeRun turns a panic in an adapter into a job failure: one bad parser
// must not take the collector down.
func safeRun(ctx context.Context, ad adapter.Adapter, req *adapter.JobRequest, sink adapter.Sink) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("adapter %s panicked: %v", ad.Name(), r)
		}
	}()
	return ad.Run(ctx, req, sink)
}

// finish records a final report, forgets the running entry and sends it.
func (c *Collector) finish(ctx context.Context, rep *scanitv1.ReportJobRequest) {
	rep.Error = hygiene.CleanString(rep.GetError(), maxErrorLen)
	c.mu.Lock()
	delete(c.running, rep.GetJobId())
	if _, ok := c.done[rep.GetJobId()]; !ok {
		c.doneFIFO = append(c.doneFIFO, rep.GetJobId())
		if len(c.doneFIFO) > maxRememberedJobs {
			delete(c.done, c.doneFIFO[0])
			c.doneFIFO = c.doneFIFO[1:]
		}
	}
	c.done[rep.GetJobId()] = rep
	c.mu.Unlock()
	c.o.Journal.Set(rep)
	c.report(ctx, rep)
}

// report sends a job report; a final report that cannot be sent is kept and
// retried after the next successful poll.
func (c *Collector) report(ctx context.Context, rep *scanitv1.ReportJobRequest) {
	err := c.sendReport(ctx, rep)
	final := rep.GetStatus() != scanitv1.JobStatus_JOB_STATUS_RUNNING
	if err == nil || permanent(err) {
		if err != nil {
			c.log.Warn("server refused a job report", "job_id", rep.GetJobId(), "status", rep.GetStatus().String(), "err", err)
		}
		if final {
			c.o.Journal.Delete(rep.GetJobId())
		}
		return
	}
	c.log.Warn("job report not delivered", "job_id", rep.GetJobId(), "status", rep.GetStatus().String(), "will_retry", final, "err", err)
	if !final {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, p := range c.pending {
		if p == rep {
			return
		}
	}
	if len(c.pending) >= maxPendingReports {
		c.pending = c.pending[1:]
	}
	c.pending = append(c.pending, rep)
}

func (c *Collector) sendReport(ctx context.Context, rep *scanitv1.ReportJobRequest) error {
	callCtx, cancel := context.WithTimeout(ctx, rpcTimeout)
	defer cancel()
	_, err := c.client().ReportJob(callCtx, connect.NewRequest(rep))
	return err
}

func (c *Collector) flushPendingReports(ctx context.Context) {
	c.mu.Lock()
	pending := c.pending
	c.pending = nil
	c.mu.Unlock()
	for i, rep := range pending {
		err := c.sendReport(ctx, rep)
		if err == nil || permanent(err) {
			c.o.Journal.Delete(rep.GetJobId())
			continue
		}
		// Still unreachable: keep this one and the rest.
		c.mu.Lock()
		c.pending = append(pending[i:], c.pending...)
		c.mu.Unlock()
		return
	}
}

// PendingReports is the number of final reports not yet delivered.
func (c *Collector) PendingReports() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.pending)
}

func (c *Collector) shutdown() {
	c.log.Info("shutting down: waiting for running jobs to stop")
	done := make(chan struct{})
	go func() {
		c.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(c.o.ShutdownGrace):
		c.log.Warn("some jobs did not stop in time", "grace", c.o.ShutdownGrace)
	}
	pushed, spooled, rejected := c.o.Pusher.Stats()
	c.log.Info("collector stopped", "observations_pushed", pushed, "observations_spooled", spooled,
		"observations_rejected", rejected, "undelivered_reports", c.PendingReports())
}

// recoverJournal turns what a previous run left behind into reports owed to
// the server: a job that was still running when the collector stopped is
// reported FAILED, and a final report that was never delivered is sent
// again.
func (c *Collector) recoverJournal() {
	entries := c.o.Journal.Entries()
	if len(entries) == 0 {
		return
	}
	now := timestamppb.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, rep := range entries {
		if rep.GetStatus() == scanitv1.JobStatus_JOB_STATUS_RUNNING || rep.GetStatus() == scanitv1.JobStatus_JOB_STATUS_UNSPECIFIED {
			rep = &scanitv1.ReportJobRequest{
				JobId: rep.GetJobId(), Status: scanitv1.JobStatus_JOB_STATUS_FAILED,
				Error:     "the collector restarted while the job was running",
				StartedAt: rep.GetStartedAt(), FinishedAt: now,
			}
			c.o.Journal.Set(rep)
		}
		if len(c.pending) < maxPendingReports {
			c.pending = append(c.pending, rep)
		}
		c.done[rep.GetJobId()] = rep
		c.doneFIFO = append(c.doneFIFO, rep.GetJobId())
	}
	c.log.Info("job outcomes left by a previous run will be reported", "jobs", len(entries))
}

func (c *Collector) client() scanitv1connect.CollectorServiceClient {
	c.clientMu.RLock()
	defer c.clientMu.RUnlock()
	return c.o.Client
}

// HardMaxConcurrentJobs is the most jobs a collector runs at once, whatever
// its configuration says.
const HardMaxConcurrentJobs = 16

// Concurrency returns the number of jobs run at once (after clamping).
func (c *Collector) Concurrency() int { return cap(c.sem) }

func (c *Collector) components() []*scanitv1.ComponentStatus {
	if c.o.Components == nil {
		return nil
	}
	return c.o.Components()
}

func (c *Collector) trustedCAs() []string {
	if c.o.TrustedCAs == nil {
		return nil
	}
	return c.o.TrustedCAs()
}

// unknownServerCAHint explains a server certificate that no anchor of the
// collector verifies (docs/operations.md#rotating-the-internal-ca).
const unknownServerCAHint = "the server's certificate is not signed by a CA this collector trusts. " +
	"If the server's internal CA was replaced in an emergency rotation, enrol this collector again with a new token " +
	"and the new --ca-fingerprint (scanit-collector enroll --force); otherwise this may be an interception attempt: do not bypass it"

// unknownServerCA reports a TLS failure because the server's certificate
// chain does not verify against the collector's anchors or pin.
func unknownServerCA(err error) bool {
	var ua x509.UnknownAuthorityError
	var cv *tls.CertificateVerificationError
	return errors.As(err, &ua) || errors.As(err, &cv) ||
		(err != nil && strings.Contains(err.Error(), "does not contain the pinned certificate"))
}
