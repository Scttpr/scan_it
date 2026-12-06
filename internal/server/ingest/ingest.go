// Package ingest stores observations pushed by collectors and derives the
// inventory from them: it resolves sightings to devices (identity merge),
// maintains attributes with provenance, and deduplicates physical links and
// conversations into edges with time-bucketed volumes.
//
// Everything a collector sends is treated as hostile: sizes are bounded,
// strings are cleaned, and a bad observation is rejected on its own without
// affecting the rest of the batch.
package ingest

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/encoding/protojson"

	scanitv1 "scanit.local/scanit/gen/scanit/v1"
	"scanit.local/scanit/internal/server/changes"
	"scanit.local/scanit/internal/server/ident"
	"scanit.local/scanit/internal/server/model"
	"scanit.local/scanit/internal/server/store"
)

// Bounds on what one batch and one sighting may contain.
const (
	MaxBatchObservations = 5000
	MaxErrors            = 20

	maxIdentifiers = 64
	maxAttributes  = 128
	maxInterfaces  = 2048
	maxIPsPerIface = 64
	maxServices    = 2048
	maxSoftware    = 10000
	maxProcesses   = 5000
	maxListening   = 64
	maxContext     = 16      // processes / domains kept per conversation
	maxCounter     = 1 << 50 // per bucket; keeps sums far from int64 overflow
)

// Caps on what one device may accumulate over time, whatever collectors
// send. Each is at least twice what a single sighting may carry. When a cap
// is exceeded the lowest-confidence (attributes) or least recently seen rows
// are evicted; evictions are counted and logged.
const (
	MaxAttributesPerDevice = 256
	MaxInterfacesPerDevice = 4096
	MaxServicesPerDevice   = 4096
	MaxSoftwarePerDevice   = 20000
	MaxProcessesPerDevice  = 10000
	// DefaultNewDevicesPerHour is the default budget of new devices one
	// collector may create per hour.
	DefaultNewDevicesPerHour = 20000
)

// Collector is the authenticated sender of a batch.
type Collector struct {
	ID     string
	SiteID string
	// ZoneID is empty when the collector is not bound to a zone. A bound
	// collector may only create or change identity (identifiers, facts,
	// zone placement, address moves) for devices of its own zone; what it
	// says about other zones is quarantined. A site-wide collector has no
	// such limit: it is high-trust and should be rare (firewall and VPN log
	// importers, host-agent gateways).
	ZoneID string
	// Agent is true for collectors enrolled in agent mode: only they may
	// assert agent_id identifiers.
	Agent bool
	// Modes are the collection modes fixed when the collector enrolled
	// (scan, netgear, flow, sensor, agent, import). They decide which
	// sources it may push (F-28) and whether it may report traffic between
	// two other zones (F-20). nil means unrestricted (the demo seeder and
	// tests); an empty list means any mode except agent, as for tokens.
	Modes []string
}

// Result is the outcome of a batch.
type Result struct {
	Accepted  uint32
	Rejected  uint32
	Errors    []string // at most MaxErrors
	Duplicate bool     // the batch id was already ingested; nothing was done
	// Quarantined counts accepted sightings that were stored but not
	// applied because a zone-bound collector described another zone.
	Quarantined uint32
}

// Ingester ingests batches. It is safe for concurrent use.
type Ingester struct {
	pool *pgxpool.Pool
	log  *slog.Logger
	// Now is the clock; tests and the demo seeder may replace it.
	Now func() time.Time
	// NewDevicesPerHour is the budget of new devices per collector and
	// hour; 0 means no limit. A collector over budget has the observations
	// that would create a device rejected until the hour is over.
	NewDevicesPerHour int

	mu      sync.Mutex
	budgets map[string]*deviceBudget
	events  map[string]*deviceBudget // materialised change events per site and hour
}

type deviceBudget struct {
	start    time.Time
	created  int
	reported bool
}

// newDeviceBudget counts a device about to be created by a collector and
// refuses it when the hourly budget is used up. The first refusal of each
// hour is written to the audit log.
func (i *Ingester) newDeviceBudget(ctx context.Context, col Collector) error {
	if i.NewDevicesPerHour <= 0 {
		return nil
	}
	i.mu.Lock()
	now := i.Now()
	bud := i.budgets[col.ID]
	if bud == nil || now.Sub(bud.start) >= time.Hour || now.Before(bud.start) {
		if i.budgets == nil || len(i.budgets) > 10000 {
			i.budgets = map[string]*deviceBudget{}
		}
		bud = &deviceBudget{start: now}
		i.budgets[col.ID] = bud
	}
	bud.created++
	over, report := bud.created > i.NewDevicesPerHour, false
	if over && !bud.reported {
		bud.reported, report = true, true
	}
	i.mu.Unlock()
	if !over {
		return nil
	}
	if report {
		i.log.WarnContext(ctx, "collector exceeded its new-device budget", "collector_id", col.ID, "per_hour", i.NewDevicesPerHour)
		// outside the batch transaction: the line must survive a rollback
		if _, err := i.pool.Exec(ctx, `insert into audit_log (actor, action, target, detail) values ($1, 'ingest.device_budget_exceeded', $2, $3)`,
			"collector:"+col.ID, col.ID, map[string]any{"per_hour": i.NewDevicesPerHour}); err != nil {
			i.log.ErrorContext(ctx, "audit write failed", "error", err)
		}
	}
	return rejectf("this collector may create at most %d new devices per hour; try again later", i.NewDevicesPerHour)
}

// New returns an Ingester.
func New(pool *pgxpool.Pool, log *slog.Logger) *Ingester {
	return &Ingester{pool: pool, log: log, Now: time.Now, NewDevicesPerHour: DefaultNewDevicesPerHour}
}

// rejection is a per-observation validation failure: the observation is
// counted as rejected and the batch carries on.
type rejection struct{ msg string }

func (r *rejection) Error() string { return r.msg }

func rejectf(format string, args ...any) error {
	return &rejection{msg: fmt.Sprintf(format, args...)}
}

// IngestBatch stores and resolves a batch in one transaction. A batch id
// that was already ingested is a no-op returning the stored counts. Batches
// of the same site are serialised with an advisory lock; deadlocks and
// serialisation failures are retried.
func (i *Ingester) IngestBatch(ctx context.Context, col Collector, batchID, jobID string,
	observations []*scanitv1.Observation,
) (*Result, error) {
	if len(observations) > MaxBatchObservations {
		return nil, rejectf("batch has %d observations, the limit is %d", len(observations), MaxBatchObservations)
	}
	careful := false
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		res, err := i.run(ctx, col, batchID, jobID, observations, careful)
		if err == nil {
			return res, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, err
		}
		switch {
		case store.IsCode(err, "40001", "40P01", "55P03"):
			// serialisation failure, deadlock, lock timeout: plain retry
			time.Sleep(time.Duration(20+rand.IntN(80)) * time.Millisecond) //nolint:gosec // jitter, not security
		case !careful:
			// Something in the batch upsets the database. Redo it with a
			// savepoint per observation so only the culprit is rejected.
			i.log.Warn("batch failed, retrying observation by observation", "batch_id", batchID, "error", err)
			careful = true
		default:
			return nil, err
		}
	}
	return nil, lastErr
}

// IsRejection reports whether err is a validation failure of the whole
// request (as opposed to an internal error).
func IsRejection(err error) bool {
	var r *rejection
	return errors.As(err, &r)
}

// LockSite takes the per-site advisory lock that serialises identity changes
// for the rest of the transaction.
func LockSite(ctx context.Context, tx pgx.Tx, siteID string) error {
	if _, err := tx.Exec(ctx, "select pg_advisory_xact_lock(hashtextextended($1, 7226))", siteID); err != nil {
		return fmt.Errorf("lock site: %w", err)
	}
	return nil
}

func (i *Ingester) run(ctx context.Context, col Collector, batchID, jobID string,
	observations []*scanitv1.Observation, careful bool,
) (*Result, error) {
	res := &Result{}
	err := store.InTx(ctx, i.pool, func(tx pgx.Tx) error {
		*res = Result{}
		if err := LockSite(ctx, tx, col.SiteID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx,
			"insert into ingest_batches (batch_id, collector_id) values ($1, $2) on conflict (collector_id, batch_id) do nothing",
			batchID, col.ID)
		if err != nil {
			return fmt.Errorf("record batch: %w", err)
		}
		if tag.RowsAffected() == 0 {
			if err := tx.QueryRow(ctx, "select accepted, rejected, quarantined from ingest_batches where collector_id = $2 and batch_id = $1",
				batchID, col.ID).Scan(&res.Accepted, &res.Rejected, &res.Quarantined); err != nil {
				return fmt.Errorf("read batch: %w", err)
			}
			res.Duplicate = true
			return nil
		}
		b, err := newBatch(ctx, i, tx, col, jobID)
		if err != nil {
			return err
		}
		for n, o := range observations {
			err := b.observeOne(ctx, o, careful)
			if err == nil {
				res.Accepted++
				continue
			}
			var rej *rejection
			if !errors.As(err, &rej) {
				return fmt.Errorf("observation %d: %w", n, err)
			}
			res.Rejected++
			if len(res.Errors) < MaxErrors {
				res.Errors = append(res.Errors, fmt.Sprintf("observation %d: %s", n, rej.msg))
			}
		}
		if err := b.flush(ctx); err != nil {
			return err
		}
		res.Quarantined = uint32(b.quarantinedCount) //nolint:gosec // bounded by the batch size
		if b.evicted > 0 || b.quarantinedCount > 0 {
			i.log.WarnContext(ctx, "batch limited", "collector_id", col.ID, "batch_id", batchID,
				"rows_evicted_by_device_caps", b.evicted, "sightings_quarantined", b.quarantinedCount)
		}
		if _, err := tx.Exec(ctx, "update ingest_batches set accepted = $2, rejected = $3, quarantined = $5 where batch_id = $1 and collector_id = $4",
			batchID, res.Accepted, res.Rejected, col.ID, res.Quarantined); err != nil {
			return fmt.Errorf("record batch result: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// batch is the state of one batch transaction: caches that avoid repeated
// lookups and accumulators that are written once at the end.
type batch struct {
	ing   *Ingester
	tx    pgx.Tx
	col   Collector
	site  *siteInfo
	now   time.Time
	jobID *string

	epCache   map[string]epEntry    // endpoint identifiers -> device
	convCache map[convKey]string    // natural key -> conversation id
	extCache  map[netip.Addr]string // external ip -> external endpoint id
	ipScope   map[netip.Addr]string // address outside every CIDR -> zone scope of the device holding it

	obsRows    []obsRow
	identTouch map[int64]time.Time
	devTouch   map[string]*devTouch
	dirty      map[string]struct{} // devices whose display columns must be recomputed
	convAgg    map[string]*convAgg
	flows      map[flowKey]*flowAgg
	extTouch   map[string]time.Time
	extFacts   map[extFactKey]struct{} // domain facts written in this batch
	extDirty   map[string]struct{}     // external endpoints whose shown values must be recomputed
	extPeer    map[string]bool         // external endpoint -> vendor or third-party peer
	merged     map[string]string       // device merged away in this batch -> survivor
	newConvs   map[string]struct{}     // conversations created in this batch (change feed)
	newLinks   map[string]struct{}     // physical links created in this batch (change feed)
	// materialised counts the change events this batch materialised
	// (changes.MaxPerBatch); not reset with the caches, so a savepoint
	// rollback can only make the cap stricter.
	materialised int

	evicted          int64 // rows removed by the per-device caps
	quarantinedCount int   // sightings not applied because they concern another zone

	// The observation being applied, as stored (after cleaning and privacy
	// scrubbing), for the quarantine queue.
	curPayload []byte
	curObs     *scanitv1.Observation
	// transit is set while a conversation between two other zones is
	// applied: foreign ends are not refreshed and placeholders are budgeted.
	transit bool
	// agentBound is the agent_id the collector is bound to (agent.go).
	agentBound string
	// reviewed: the batch applies a sighting a human approved (ApplyQuarantined).
	reviewed bool
}

type obsRow struct {
	observedAt time.Time
	source     string
	kind       string
	zoneID     string
	deviceID   string
	payload    []byte
}

type devTouch struct {
	first, last time.Time
	sources     map[string]struct{}
}

func newBatch(ctx context.Context, ing *Ingester, tx pgx.Tx, col Collector, jobID string) (*batch, error) {
	site, err := loadSite(ctx, tx, col.SiteID)
	if err != nil {
		return nil, err
	}
	b := &batch{ing: ing, tx: tx, col: col, site: site, now: ing.Now()}
	if jobID != "" {
		b.jobID = &jobID
	}
	b.reset()
	return b, nil
}

// reset drops every cache and pending write (after a rolled-back savepoint
// nothing held in memory can be trusted).
func (b *batch) reset() {
	b.merged = map[string]string{}
	b.epCache = map[string]epEntry{}
	b.convCache = map[convKey]string{}
	b.extCache = map[netip.Addr]string{}
	b.ipScope = map[netip.Addr]string{}
	b.obsRows = b.obsRows[:0]
	b.identTouch = map[int64]time.Time{}
	b.devTouch = map[string]*devTouch{}
	b.dirty = map[string]struct{}{}
	b.convAgg = map[string]*convAgg{}
	b.flows = map[flowKey]*flowAgg{}
	b.extTouch = map[string]time.Time{}
	b.extFacts = map[extFactKey]struct{}{}
	b.extDirty = map[string]struct{}{}
	b.extPeer = map[string]bool{}
	b.newConvs = map[string]struct{}{}
	b.newLinks = map[string]struct{}{}
}

// observeOne validates and applies one observation. In careful mode it runs
// inside a savepoint and database errors reject just this observation.
func (b *batch) observeOne(ctx context.Context, o *scanitv1.Observation, careful bool) error {
	p, err := prepare(o, b.now)
	if err != nil {
		return err
	}
	if !careful {
		return b.apply(ctx, p)
	}
	sp, err := b.tx.Begin(ctx)
	if err != nil {
		return fmt.Errorf("savepoint: %w", err)
	}
	err = b.apply(ctx, p)
	if err == nil {
		err = b.flush(ctx)
	}
	if err == nil {
		if err := sp.Commit(ctx); err != nil {
			return fmt.Errorf("release savepoint: %w", err)
		}
		return nil
	}
	if rbErr := sp.Rollback(ctx); rbErr != nil {
		return fmt.Errorf("rollback savepoint: %w", rbErr)
	}
	b.reset()
	var rej *rejection
	if errors.As(err, &rej) {
		return err
	}
	if ctx.Err() != nil || store.IsCode(err, "40001", "40P01", "55P03") {
		return err
	}
	b.ing.log.Warn("observation rejected by the database", "collector_id", b.col.ID, "error", err)
	return rejectf("could not be stored")
}

// prepared is an observation that passed validation and cleaning.
type prepared struct {
	o      *scanitv1.Observation
	source string
	at     time.Time
}

func prepare(o *scanitv1.Observation, now time.Time) (*prepared, error) {
	if o == nil {
		return nil, rejectf("empty observation")
	}
	p := &prepared{o: o, source: model.SourceName(o.GetSource()), at: now}
	if p.source == "" {
		return nil, rejectf("unknown or missing source")
	}
	if ts := o.GetObservedAt(); ts != nil {
		if err := ts.CheckValid(); err != nil {
			return nil, rejectf("invalid observed_at")
		}
		at := ts.AsTime()
		if at.Year() < 2000 {
			return nil, rejectf("observed_at is before the year 2000")
		}
		if at.Before(now.Add(5 * time.Minute)) { // a clock from the future is replaced by ours
			p.at = at
		}
	}
	o.Zone = clean(o.GetZone(), 128)
	var err error
	switch k := o.GetKind().(type) {
	case *scanitv1.Observation_Device:
		err = cleanDevice(k.Device)
	case *scanitv1.Observation_Link:
		err = cleanLink(k.Link)
	case *scanitv1.Observation_Conversation:
		err = cleanConversation(k.Conversation, now)
	case *scanitv1.Observation_External:
		err = cleanExternal(k.External)
	default:
		err = rejectf("observation has no device, link, conversation or external sighting")
	}
	if err != nil {
		return nil, err
	}
	return p, nil
}

func (b *batch) apply(ctx context.Context, p *prepared) error {
	if !b.col.mayPush(p.source) {
		if _, known := sourceModes[p.source]; !known {
			return rejectf("source %s is not accepted from collectors", p.source)
		}
		return rejectf("source %s needs the %s mode, which this collector was not enrolled with", p.source, missingModes(p.source))
	}
	obsZone, err := b.site.observationZone(p.o.GetZone(), b.col.ZoneID)
	if err != nil {
		return err
	}
	// Privacy switches apply to the stored evidence too, not only to the
	// derived inventory: scrub before the payload is encoded.
	if d := p.o.GetDevice(); d != nil {
		scrubPrivate(d, obsZone, p.source)
	}
	// Names looked up or visited are personal data on a workstation: kept
	// only when the zone allows it (collect_domains), scrubbed before the
	// evidence is encoded.
	// Remote-access account names are personal data: kept only when the zone
	// allows it (collect_access_accounts, default off), scrubbed before the
	// evidence is encoded.
	if c := p.o.GetConversation(); c != nil && (obsZone == nil || !obsZone.collectAccounts) {
		c.RemoteAccessAccount = ""
	}
	if obsZone == nil || !obsZone.collectDomains {
		if c := p.o.GetConversation(); c != nil {
			c.DstDomain = ""
		}
		if e := p.o.GetExternal(); e != nil {
			e.Domain = ""
		}
	}
	payload, err := protojson.Marshal(p.o)
	if err != nil {
		return rejectf("cannot be encoded")
	}
	b.curPayload, b.curObs = payload, p.o
	row := obsRow{observedAt: p.at, source: p.source, payload: payload}
	if obsZone != nil {
		row.zoneID = obsZone.id
	}
	switch k := p.o.GetKind().(type) {
	case *scanitv1.Observation_Device:
		row.kind = "device"
		row.deviceID, err = b.deviceSighting(ctx, k.Device, obsZone, p.at, p.source)
	case *scanitv1.Observation_Link:
		row.kind = "link"
		err = b.linkSighting(ctx, k.Link, obsZone, p.at, p.source)
	case *scanitv1.Observation_Conversation:
		row.kind = "conversation"
		row.deviceID, err = b.conversationSighting(ctx, k.Conversation, obsZone, p.at, p.source)
	case *scanitv1.Observation_External:
		row.kind = "external"
		err = b.externalSighting(ctx, k.External, obsZone, p.at, p.source)
	}
	if err != nil {
		return err
	}
	b.obsRows = append(b.obsRows, row)
	return nil
}

func (b *batch) touchDevice(id string, at time.Time, source string) {
	t := b.devTouch[id]
	if t == nil {
		t = &devTouch{first: at, last: at, sources: map[string]struct{}{}}
		b.devTouch[id] = t
	}
	if at.Before(t.first) {
		t.first = at
	}
	if at.After(t.last) {
		t.last = at
	}
	if source != "" {
		t.sources[source] = struct{}{}
	}
}

// survivor follows merges done in this batch.
func (b *batch) survivor(id string) string {
	for n := 0; n < 100; n++ {
		next, ok := b.merged[id]
		if !ok {
			break
		}
		id = next
	}
	return id
}

// flushEdges writes the pending conversation and flow accumulators.
func (b *batch) flushEdges(ctx context.Context) error {
	if len(b.convAgg) > 0 {
		pb := &pgx.Batch{}
		for id, a := range b.convAgg {
			pb.Queue(`update conversations set
				first_seen = least(first_seen, $2), last_seen = greatest(last_seen, $3),
				sources = scanit_array_union(sources, $4::text[], 32),
				src_processes = scanit_array_union(src_processes, $5::text[], $10),
				dst_processes = scanit_array_union(dst_processes, $6::text[], $10),
				dst_domains = scanit_array_union(dst_domains, $7::text[], $10),
				flow_class = case when $8 then 'third_party' else flow_class end,
				inbound = inbound or $9,
				`+AppProtoUpdate+`,
				sampled = sampled or $13,
				writes_observed = writes_observed or $14,
				remote_access_tool = case when $17::smallint >= remote_access_evidence then coalesce(nullif($15, ''), remote_access_tool) else remote_access_tool end,
				remote_access_account = coalesce(nullif($16, ''), remote_access_account),
				remote_access_evidence = greatest(remote_access_evidence, $17::smallint),
				collectors = case when $18::uuid = any(collectors) then collectors
					else array(select distinct x from unnest(collectors || $18::uuid) as u(x) order by x) end
				where id = $1`,
				id, a.first, a.last, keys(a.sources), keys(a.srcProcs), keys(a.dstProcs), keys(a.domains),
				a.thirdParty, a.inbound, maxContext, a.decoded, a.guessed, a.sampled, a.writes, a.tool, a.account, a.evidence,
				b.col.ID)
		}
		if err := b.tx.SendBatch(ctx, pb).Close(); err != nil {
			return fmt.Errorf("update conversations: %w", err)
		}
		b.convAgg = map[string]*convAgg{}
	}
	if err := b.flushVolumes(ctx); err != nil {
		return err
	}
	if len(b.extTouch) > 0 {
		ids, ats := make([]string, 0, len(b.extTouch)), make([]time.Time, 0, len(b.extTouch))
		for id, at := range b.extTouch {
			ids, ats = append(ids, id), append(ats, at)
		}
		if _, err := b.tx.Exec(ctx, `update external_endpoints e set last_seen = greatest(e.last_seen, t.at)
			from unnest($1::uuid[], $2::timestamptz[]) as t(id, at) where e.id = t.id`, ids, ats); err != nil {
			return fmt.Errorf("touch external endpoints: %w", err)
		}
		b.extTouch = map[string]time.Time{}
	}
	return b.refreshExternals(ctx)
}

// AppProtoUpdate settles the protocol name of a conversation in an UPDATE of
// conversations, from $11 (a decoded name) and $12 (a port-based guess);
// either may be empty. A decoded name replaces a guess. Once an edge has a
// decoded name it keeps it, so two decoders cannot make it flap; a guess
// only fills an empty name.
const AppProtoUpdate = `app_proto = case
					when $11 <> '' and not app_proto_decoded then $11
					when app_proto = '' and $12 <> '' then $12
					else app_proto end,
				app_proto_decoded = app_proto_decoded or $11 <> ''`

func keys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// flush writes every pending change of the batch.
func (b *batch) flush(ctx context.Context) error {
	if err := b.flushEdges(ctx); err != nil {
		return err
	}
	if len(b.identTouch) > 0 {
		ids, ats := make([]int64, 0, len(b.identTouch)), make([]time.Time, 0, len(b.identTouch))
		for id, at := range b.identTouch {
			ids, ats = append(ids, id), append(ats, at)
		}
		if _, err := b.tx.Exec(ctx, `update identifiers i set last_seen = greatest(i.last_seen, t.at),
			first_seen = least(i.first_seen, t.at)
			from unnest($1::bigint[], $2::timestamptz[]) as t(id, at) where i.id = t.id`, ids, ats); err != nil {
			return fmt.Errorf("touch identifiers: %w", err)
		}
		b.identTouch = map[int64]time.Time{}
	}
	if len(b.devTouch) > 0 {
		pb := &pgx.Batch{}
		for id, t := range b.devTouch {
			pb.Queue(`update devices set first_seen = least(first_seen, $2), last_seen = greatest(last_seen, $3),
				sources = (select coalesce(array_agg(distinct x order by x), '{}') from unnest(sources || $4::text[]) as u(x))
				where id = $1`, b.survivor(id), t.first, t.last, keys(t.sources))
		}
		if err := b.tx.SendBatch(ctx, pb).Close(); err != nil {
			return fmt.Errorf("touch devices: %w", err)
		}
		b.devTouch = map[string]*devTouch{}
	}
	if len(b.dirty) > 0 {
		ids := make([]string, 0, len(b.dirty))
		for id := range b.dirty {
			ids = append(ids, b.survivor(id))
		}
		if err := RefreshDevices(ctx, b.tx, ids); err != nil {
			return err
		}
		b.dirty = map[string]struct{}{}
	}
	if err := b.flushChanges(ctx); err != nil {
		return err
	}
	if len(b.obsRows) > 0 {
		rows := make([][]any, 0, len(b.obsRows))
		colID := mustUUID(b.col.ID)
		var job pgtype.UUID
		if b.jobID != nil {
			job = mustUUID(*b.jobID)
		}
		for _, r := range b.obsRows {
			rows = append(rows, []any{
				r.observedAt, colID, job, r.source, r.kind, optUUID(r.zoneID), optUUID(b.survivor(r.deviceID)), r.payload,
			})
		}
		if _, err := b.tx.CopyFrom(ctx, pgx.Identifier{"observations"},
			[]string{"observed_at", "collector_id", "job_id", "source", "kind", "zone_id", "device_id", "payload"},
			pgx.CopyFromRows(rows)); err != nil {
			return fmt.Errorf("store observations: %w", err)
		}
		b.obsRows = b.obsRows[:0]
	}
	return nil
}

// flushChanges writes the appearance events of the conversations and links
// created in this batch, inside the batch transaction (§5: a resent batch
// returns early, a rolled-back one takes its events with it). Device
// appearances are written by RefreshDevices.
func (b *batch) flushChanges(ctx context.Context) error {
	if len(b.newConvs) == 0 && len(b.newLinks) == 0 {
		return nil
	}
	convs, err := changes.LoadNewConversations(ctx, b.tx, keys(b.newConvs))
	if err != nil {
		return err
	}
	em := &changes.Emitter{SiteID: b.site.id, Actor: "ingest", Limit: max(changes.MaxPerBatch-b.materialised, 0)}
	em.Conversations(convs)
	if err := em.Links(ctx, b.tx, keys(b.newLinks)); err != nil {
		return err
	}
	em.Limit = b.ing.eventBudget(b.site.id, min(em.Limit, em.Len()))
	n, err := em.Flush(ctx, b.tx)
	if err != nil {
		return err
	}
	b.materialised += n
	b.newConvs = map[string]struct{}{}
	b.newLinks = map[string]struct{}{}
	return nil
}

// eventBudget takes up to want materialised change events from the site's
// hourly budget (changes.MaxPerHour) and returns how many it may write.
// Kept in memory like the new-device budget: a restart starts a new hour.
func (i *Ingester) eventBudget(site string, want int) int {
	if want <= 0 {
		return 0
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	now := i.Now()
	bud := i.events[site]
	if bud == nil || now.Sub(bud.start) >= time.Hour || now.Before(bud.start) {
		if i.events == nil || len(i.events) > 10000 {
			i.events = map[string]*deviceBudget{}
		}
		bud = &deviceBudget{start: now}
		i.events[site] = bud
	}
	n := min(want, max(changes.MaxPerHour-bud.created, 0))
	bud.created += n
	return n
}

func mustUUID(s string) pgtype.UUID {
	var u pgtype.UUID
	_ = u.Scan(s)
	return u
}

func optUUID(s string) pgtype.UUID {
	if s == "" {
		return pgtype.UUID{}
	}
	return mustUUID(s)
}

func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// ---------------------------------------------------------------- site data

type zoneInfo struct {
	id                 string
	name               string
	cidrs              []netip.Prefix
	collectUsernames   bool
	collectSNMPContact bool
	collectDomains     bool
	collectAccounts    bool
	guarded            bool // kind ot or passive_only: nothing leaves it without review (F-50)
}

func (z *zoneInfo) contains(ip netip.Addr) (bits int, ok bool) {
	bits = -1
	for _, p := range z.cidrs {
		if p.Contains(ip) && p.Bits() > bits {
			bits = p.Bits()
		}
	}
	return bits, bits >= 0
}

type siteInfo struct {
	id     string
	zones  []*zoneInfo
	byName map[string]*zoneInfo
	byID   map[string]*zoneInfo
}

func loadSite(ctx context.Context, tx pgx.Tx, siteID string) (*siteInfo, error) {
	rows, err := tx.Query(ctx,
		"select id, name, cidrs::text[], collect_usernames, collect_snmp_contact, collect_domains, collect_access_accounts, kind = 'ot' or passive_only from zones where site_id = $1 order by name", siteID)
	if err != nil {
		return nil, fmt.Errorf("load zones: %w", err)
	}
	defer rows.Close()
	s := &siteInfo{id: siteID, byName: map[string]*zoneInfo{}, byID: map[string]*zoneInfo{}}
	for rows.Next() {
		z := &zoneInfo{}
		var cidrs []string
		if err := rows.Scan(&z.id, &z.name, &cidrs, &z.collectUsernames, &z.collectSNMPContact, &z.collectDomains, &z.collectAccounts, &z.guarded); err != nil {
			return nil, fmt.Errorf("load zones: %w", err)
		}
		for _, c := range cidrs {
			if p, err := ident.ParseCIDR(c); err == nil {
				z.cidrs = append(z.cidrs, p)
			}
		}
		s.zones = append(s.zones, z)
		s.byName[strings.ToLower(z.name)] = z
		s.byID[z.id] = z
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("load zones: %w", err)
	}
	return s, nil
}

// observationZone is the zone an observation belongs to. Site and zone come
// from the authenticated collector: a collector bound to a zone may only
// report for that zone; a site-level collector may name any zone of its site.
func (s *siteInfo) observationZone(name, collectorZone string) (*zoneInfo, error) {
	if name != "" {
		z := s.byName[strings.ToLower(name)]
		if z == nil {
			return nil, rejectf("unknown zone %.64q", name)
		}
		if collectorZone != "" && z.id != collectorZone {
			return nil, rejectf("this collector may not report for zone %.64q", name)
		}
		return z, nil
	}
	return s.byID[collectorZone], nil // nil when the collector has no zone
}

// zoneForIP decides which zone scopes an address. The observation's zone
// wins when it contains the address (two OT cells may reuse a range);
// otherwise the most specific containing zone; when that is ambiguous or no
// zone contains it, the observation's zone. inside reports whether any zone
// CIDR contains the address.
func (s *siteInfo) zoneForIP(ip netip.Addr, obs *zoneInfo) (zone *zoneInfo, inside bool) {
	if obs != nil {
		if _, ok := obs.contains(ip); ok {
			return obs, true
		}
	}
	best, count := -1, 0
	var found *zoneInfo
	for _, z := range s.zones {
		bits, ok := z.contains(ip)
		switch {
		case !ok:
		case bits > best:
			best, count, found = bits, 1, z
		case bits == best:
			count++
		}
	}
	switch count {
	case 0:
		return obs, false
	case 1:
		return found, true
	}
	return obs, true
}
