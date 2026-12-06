# Change history — design proposal

**Status:** Approved (2026-12-05), decisions in §15
**Date:** 2026-12-05
**Scope:** server (`internal/server`), schema (`db/migrations/0011_*`), contract (`proto/scanit/v1/query.proto`), UI (`ui/src`)

## 1. Context: what exists today

- **Presence timestamps.** `first_seen`/`last_seen` exist on `devices`, `identifiers`, `interfaces`, `services`, `software`, `processes`, `physical_links`, `conversations`, `external_endpoints` (`db/migrations/0001_init.sql`). They are only ever widened with `least`/`greatest` (`internal/server/ingest/ingest.go` `flush`, `flushEdges`). Nothing records the value something had before.
- **Display values are overwritten.** `RefreshDevices` (`internal/server/ingest/device.go`) recomputes `vendor, model, os, firmware, kind, display_name, primary_ip, primary_mac, zone_id, provisional` from the best-ranked facts (`FactRankSQL`) and overwrites them. `attributes` keeps one row per `(device, key, source, collector)` (0004). That stores conflicting values side by side, but never the old value once a source changes its answer.
- **Zone placement** is changed in three places: `resolve.go` (establishing a claim, around line 808), `markConflict` (around line 830), and `RefreshDevices` (`zone_id = coalesce(ip.zone_id, ...)`). All three mark the device dirty, so all three end in `RefreshDevices`.
- **Merge history already exists.** `merge_decisions` (0001, plus action `move` in 0004) records `merge | split | pin | move` with `detail`, `reason` and `decided_by`. It is written by `ingest/merge.go` (merge, undo/split), `ingest/resolve.go:352` (DHCP address moves), `api/admin.go` (manual merge/split) and `api/review.go` (pin). It has no `site_id` and no retention (`docs/limitations.md`, privacy G7).
- **Policy history exists only in the audit log.** `UpsertZone` (`api/admin.go`) writes an `audit_log` row with action `UpsertZone`. The row carries the new name, kind, CIDRs and `passive_only`, plus `passive_only_before`. It does not carry the full previous policy.
- **Collector health** is computed only in the browser (`ui/src/lib/health.ts`, `STALE_AFTER_MS = 15 min`, `components[].healthy`). The server has `collectors.last_seen` and `components` (0007), but no shared rule for health.
- **Edges over time partly exist already.** `GetGraph` takes a `TimeRange window` and selects conversations from `flow_stats` buckets (`api/graph.go`). Retention for those buckets is 7 days at 60 s, 90 days hourly and 730 days daily (`retention` in 0001). So which conversations were active at time T can already be answered. Which devices existed, and what they looked like, cannot.
- **Filters.** The filter language has `seen:<7d>` on `last_seen` (`internal/filter/filter.go`). There is no key for `first_seen` or for changes.

## 2. Goals and non-goals

**Goals**

1. Record attribute changes on devices: firmware, OS, model, vendor, kind, name, primary IP and MAC, zone, provisional. Also record identity changes (merge, split, identifier move) and zone policy changes.
2. Detect disappearance of devices, conversations, external peers, third-party paths and physical links. Never call something gone when the collector that would have seen it is blind.
3. Provide a server-side Changes feed with: a per-user "unseen since my last visit", per-site triage (acknowledged / expected), filters by zone, severity and kind, links to the map and to the device, and severity rules that reflect OT risk.
4. Keep the minimal storage that later lets the map be drawn as of time T.

**Non-goals**

- Alerting outside the UI (email, syslog, SIEM). A later consumer can read the same table.
- Full temporal versioning of every table (services, software, processes, interfaces). Phase 3 can add service and software events, but they are not modelled here.
- Storing payloads, raw flows or any data class that is not already stored (`docs/privacy.md`, principles 1 and 2).
- Baselining or anomaly scoring. Severity is rule-based and explainable.

## 3. Data model options

| Option | Description | Volume (20k–50k devices, flow churn) | Retention / privacy | Time travel | Verdict |
|---|---|---|---|---|---|
| **A. Event table** | Append-only `change_events` with one row per change | Proportional to change. It can explode with conversation churn unless materialisation is selective | Easy: monthly partitions, dropped like `observations` | Replay is possible but slow for "state at T" | **Use for the feed** |
| **B. SCD-2 history tables** | `device_history(valid_from, valid_to, ...)` per tracked entity | Small for devices, since tracked columns rarely change. It would be huge for conversations | Per-class retention; personal columns can be excluded | Direct: `valid_from <= T < valid_to` | **Use for device state only** |
| **C. Snapshot diffs** | Periodic copy of devices and edges, diffed | 50k rows × daily = 18M rows a year for devices alone. Conversation snapshots are impractical. Intra-day changes are lost | Copies personal data wholesale | Coarse (snapshot granularity) | **Rejected** as primary. A weekly checkpoint could be an optimisation later |

**Decision: hybrid A + B.** `change_events` is the feed. `device_history` is the state record used both to detect device changes and, later, for time travel. Conversations get no history table: `flow_stats` already gives their activity over time.

## 4. Schema (migration `0011_change_history.sql`)

```sql
create table change_events (
    id            bigint generated always as identity,
    recorded_at   timestamptz not null default now(),   -- partition key; feed order
    occurred_at   timestamptz not null,                 -- observed_at / bucket / sweep time
    site_id       uuid not null,
    zone_id       uuid,                                 -- zone of the subject when it happened
    kind          text not null check (kind in (
        'device.appeared','device.gone','device.returned','device.changed','device.zone_changed',
        'identity.merged','identity.split','identity.moved',
        'conversation.appeared','conversation.gone','conversation.returned',
        'conversation.writes_started','conversation.third_party','conversation.remote_tool',
        'external.appeared','external.gone','link.appeared','link.gone',
        'zone.policy_changed','coverage.lost','coverage.restored','digest')),
    severity      smallint not null check (severity between 0 and 3), -- info, notice, warning, critical
    device_id     uuid,              -- main device (src for conversations)
    peer_device_id uuid,
    conversation_id uuid,
    external_id   uuid,
    link_id       uuid,
    collector_id  uuid,
    field         text not null default '',             -- 'firmware', 'zone_id', 'passive_only', ...
    old_value     text,                                 -- capped at 256 bytes
    new_value     text,
    actor         text not null default 'ingest',       -- 'ingest', 'sweep', 'backfill', user subject
    detail        jsonb not null default '{}',          -- bounded; ids and flags only (see §8)
    backfilled    boolean not null default false,
    primary key (recorded_at, id)
) partition by range (recorded_at);
create table change_events_default partition of change_events default;
create index change_events_feed_idx   on change_events (site_id, id desc);
create index change_events_sev_idx    on change_events (site_id, severity, id desc) where severity >= 2;
create index change_events_device_idx on change_events (device_id, occurred_at desc) where device_id is not null;
create index change_events_conv_idx   on change_events (conversation_id) where conversation_id is not null;

create table device_history (                -- SCD-2 of the columns RefreshDevices writes
    device_id    uuid not null references devices(id) on delete cascade,
    valid_from   timestamptz not null,
    valid_to     timestamptz,                -- null = current
    zone_id uuid, kind text, display_name text, vendor text, model text, os text, firmware text,
    primary_ip inet, primary_mac macaddr, provisional boolean, merged_into uuid,
    primary key (device_id, valid_from)
);
create unique index device_history_open_idx on device_history (device_id) where valid_to is null;

-- Per (device, collector) freshness: the basis of "gone" (§6).
create table device_coverage (
    device_id    uuid not null references devices(id) on delete cascade,
    collector_id uuid not null references collectors(id) on delete cascade,
    source       text not null,
    last_seen    timestamptz not null,
    primary key (device_id, collector_id, source)
);

-- Absence state. Set by the sweeper, cleared when the row is seen again.
alter table devices            add column gone_at timestamptz;
alter table conversations      add column gone_at timestamptz;
alter table external_endpoints add column gone_at timestamptz;
alter table physical_links     add column gone_at timestamptz;

-- Acknowledgement (§9).
create table change_cursors (
    user_id uuid not null references users(id) on delete cascade,
    site_id uuid not null references sites(id) on delete cascade,
    seen_through bigint not null,       -- change_events.id
    updated_at timestamptz not null default now(),
    primary key (user_id, site_id)
);
create table change_triage (
    event_id bigint not null, event_recorded_at timestamptz not null,
    site_id uuid not null references sites(id) on delete cascade,
    state text not null check (state in ('acknowledged','expected','investigating')),
    reason text not null default '', decided_by text not null, decided_at timestamptz not null default now(),
    primary key (event_id)
);
create table change_expectations (      -- "mark expected" for a scope, e.g. a maintenance window
    id bigint generated always as identity primary key,
    site_id uuid not null references sites(id) on delete cascade,
    zone_id uuid references zones(id) on delete cascade,
    device_id uuid references devices(id) on delete cascade,
    kinds text[] not null default '{}', fields text[] not null default '{}',
    starts_at timestamptz not null, ends_at timestamptz not null,
    reason text not null, created_by text not null, created_at timestamptz not null default now()
);
```

The `retention` check constraint is extended (the same pattern as in 0002, 0005 and 0007) with `('change_events', 180)`, `('device_history', 365)` and `('device_coverage', 30)`. `tasks.EnsurePartitions` gets `change_events` added to `partitioned`, with `partitionKeys["change_events"] = "recorded_at"`. Retention then drops whole partitions, as it does for `observations`.

**Why there are no foreign keys on `change_events`.** It is partitioned, so it follows the precedent of `flow_stats`. When a device is deleted (`stale_devices`, or a future PRIV-17 erasure), `tasks.Retention` deletes that device's events explicitly. This is the same thing it already does for `flow_stats_of_stale`.

## 5. Where events are generated

All writers run inside transactions that already hold `ingest.LockSite` (ingest `run`, `api/admin.go` merge and split, `api/quarantine.go`). `UpsertZone` and the sweeper must take it as well. With every writer for a site serialised, `id` increases in commit order within that site, which makes `id` a safe keyset cursor (§7).

1. **Device attributes and zone: diff against `device_history` after `RefreshDevices`.** Add one statement at the end of `RefreshDevices`. It compares each device in `$1` with its open `device_history` row. Where the tracked columns differ, it closes that row, inserts a new one, and inserts one `device.changed` event per changed field, or `device.zone_changed` for `zone_id`. The diff runs against stored state rather than `RETURNING OLD` (available in PG18) because of how zones are written: `resolve.go` and `markConflict` change `zone_id` before the refresh, so `RETURNING OLD` inside `RefreshDevices` would miss those moves. The diff also has two useful properties:
   - It is idempotent: a second run finds no difference.
   - It covers every path that ends in a refresh: `merge.go:316`, `admin.go:444/531`, and quarantine apply.

   **Flap suppression.** Two equal-trust sources can disagree and make the winning value alternate. When the open row is less than 10 minutes old and the new value equals the value of the previous row, the open row is rewritten in place and no event is emitted.
2. **Appearance.**
   - `device.appeared` is emitted when a device stops being a placeholder (the `update devices set seen_from_outside = false, placeholder = false` in `device.go`), or when the first `device_history` row is created for a device that is not a placeholder. Placeholders (0010) are not devices yet.
   - `conversation.appeared`: the insert in `edges.go:378` already uses `on conflict ... returning id`. Extend it to `returning id, (old.id is null) as created` (PG18), so the server knows whether the row is new.
   - `external.appeared`: the same change to the insert in `edges.go:177` and `device.go:386`.
   - `link.appeared`: the same change to `upsertLinkSQL`.
3. **Edge flags.** The batched `update conversations` in `flushEdges` gets `returning id, old.writes_observed, new.writes_observed, old.flow_class, new.flow_class, old.remote_access_tool, new.remote_access_tool`. A false→true change of `writes_observed` emits `conversation.writes_started`. A change to `third_party` emits `conversation.third_party`. A new tool emits `conversation.remote_tool`.
4. **Identity.** Every `insert into merge_decisions` also inserts an `identity.merged|split|moved` event, with `detail.decision_id` pointing to the decision. `merge_decisions` stays the source of truth for undo.
5. **Policy.** `UpsertZone` selects the full zone row `for update` before the update. This extends today's `passive_only_before`. It emits one `zone.policy_changed` event per changed column. Clearing `passive_only` is always critical.
6. **Absence** comes from a sweeper (§6).

**Idempotency.** Ingest events share the batch transaction. A resent batch hits `ingest_batches` and returns early (`run`), and a retried transaction (40001, 40P01 or careful mode) rolls the events back with everything else. The sweeper's emissions are guarded by the state columns (`where gone_at is null`), and the backfill by `not exists (... backfilled)`. A unique dedupe key is not possible here: a unique index on a partitioned table must include `recorded_at`. Correctness therefore rests on transactional emission.

**Volume control.** `conversation.appeared` is materialised only when at least one of these holds:

- an end is in an OT or DMZ zone;
- `flow_class = 'third_party'`;
- it is internet or inbound and the source device is not a personal kind;
- `writes_observed` is set.

Every other new conversation is counted in an hourly `digest` row per `(site, zone, flow_class)`, with `detail.count`, which the UI expands through `ListConversations`. Two per-site caps also apply: at most 2,000 materialised events per batch and 20,000 per hour. Overflow becomes a digest. This mirrors the F-06 caps in `device.go`.

DHCP address moves are already written to `merge_decisions` today. In IT zones their events are `info` level and are hidden from the default view. A device known only by its MAC address from another zone's switch tables that its own zone then reports (threat model F-49) is moved the same way: `merge_decisions` action `move` with `detail.kind = 'zone'` (from and to zone, collector) and an `identity.moved` event with `field = 'zone'` and the new zone's name; `info`, `warning` when the new or the old zone is OT. The event's `zone_id` is the new zone and `detail.from_zone_id` the old one; the `zone:` filter matches either, so the zone the device left still sees the move (threat model F-50).

## 6. Defining "gone"

A thing is **gone** when every collector that recently saw it has had a fair chance to see it again, and did not. If any of those collectors is unhealthy, the thing is **unverified**, not gone.

- **Freshness evidence.** In `flush`, `devTouch` is extended to upsert `device_coverage(device_id, collector_id, source, last_seen)`. This is about 2–3 rows per device, or about 150k at 50k devices.
- **Collector health on the server.** A SQL rule mirrors `ui/src/lib/health.ts`: a collector is healthy if it is not revoked, its `last_seen` is within 15 minutes, and every entry in `components` is healthy. The shared constant is documented in both files.
- **Fair chance, by mode** (`collectors.modes`):

  | Mode | The collector has had a fair chance when... |
  |---|---|
  | `agent`, `netgear` (SNMP) | it has polled healthy for at least `3 × interval` past the coverage `last_seen`. Default 3 h |
  | `scan` | a `succeeded` job whose target covers the device's address finished after `last_seen` (`jobs` table) |
  | `sensor`, `flow` (passive) | silence has exceeded a per-zone threshold. Default 24 h. In `passive_only` zones the default is 7 days, because quiet PLCs are normal |
  | `import` | never. Imports carry no absence information |

- **Gone and returned.** A sweeper task in `tasks.Run`, every 5 minutes and per site under `LockSite`, sets `gone_at` and emits `device.gone`. When `last_seen > gone_at`, it clears `gone_at` and emits `device.returned`. The ingest path is not touched. Late offline bundles (core rule 8) produce `returned` with the true `occurred_at`.
- **Lost coverage.** If a collector stays unhealthy beyond 15 minutes, the sweeper emits one `coverage.lost` event per collector instead of thousands of device events.
- **Conversations and external peers.** A conversation is gone after no traffic for `max(24 h, 3 × its median inter-bucket gap)`, but only while a collector that reported it (`sources`) is healthy. An external endpoint is gone when all its conversations are gone. A third-party path is a conversation with `flow_class = 'third_party'`, with severity raised.
- **Links.** A link is gone when its `netgear` collector polled healthy past `3 × interval` without reporting it.

## 7. API additions (`proto/scanit/v1/query.proto`)

```proto
// QueryService
rpc ListChanges(ListChangesRequest) returns (ListChangesResponse);       // viewer
rpc CountChanges(CountChangesRequest) returns (CountChangesResponse);    // viewer (home strip, badges)
rpc MarkChangesSeen(MarkChangesSeenRequest) returns (MarkChangesSeenResponse); // viewer, own cursor only
// AdminService (audited by userInterceptor)
rpc TriageChanges(TriageChangesRequest) returns (TriageChangesResponse);             // operator
rpc UpsertChangeExpectation(UpsertChangeExpectationRequest) returns (UpsertChangeExpectationResponse); // operator
rpc ListChangeExpectations(ListChangeExpectationsRequest) returns (ListChangeExpectationsResponse);    // viewer
rpc DeleteChangeExpectation(DeleteChangeExpectationRequest) returns (DeleteChangeExpectationResponse); // operator

enum ChangeSeverity { CHANGE_SEVERITY_UNSPECIFIED = 0; INFO = 1; NOTICE = 2; WARNING = 3; CRITICAL = 4; }

message Change {
  string id = 1;
  google.protobuf.Timestamp recorded_at = 2;
  google.protobuf.Timestamp occurred_at = 3;
  string kind = 4;                 // "device.changed", ...
  ChangeSeverity severity = 5;
  string zone_id = 6;
  string field = 7;
  string old_value = 8;
  string new_value = 9;
  DeviceSummary device = 10;       // resolved through merged_into
  DeviceSummary peer_device = 11;
  ExternalEndpoint external = 12;  // domain withheld per G13
  string conversation_id = 13;
  string actor = 14;
  bool backfilled = 15;
  bool unseen = 16;                // id > caller's cursor
  string triage_state = 17;        // "", "acknowledged", "expected", "investigating"
  string triage_by = 18;
  uint32 digest_count = 19;
  string explain = 20;             // why this severity, one sentence
  repeated string redacted = 21;
}
message ListChangesRequest {
  string site_id = 1;
  string filter = 2;               // filter language + change:, severity:, field:
  TimeRange window = 3;            // on occurred_at; empty = since cursor or 7d
  ChangeSeverity min_severity = 4;
  bool unseen_only = 5;
  bool include_expected = 6;       // default false: inbox view
  string device_id = 7;            // device panel history
  uint32 page_size = 8;            // default 100, max 500
  string page_token = 9;
}
message ListChangesResponse { repeated Change changes = 1; string next_page_token = 2; uint32 total = 3; }
message CountChangesRequest { string site_id = 1; }
message CountChangesResponse { uint32 unseen = 1; uint32 unseen_critical = 2; uint32 unseen_warning = 3; uint32 open_triage = 4; }
message MarkChangesSeenRequest { string site_id = 1; string through_id = 2; } // empty = latest
message TriageChangesRequest { repeated string ids = 1; string state = 2; string reason = 3; }
```

**Pagination.** The page token is opaque, as today (`decodePageToken` in `api/query.go`), but keyset rather than offset. It encodes `(last id, recorded_at lower bound, query hash)`, so the query prunes partitions by `recorded_at`. `total` is capped at 10,000, and the UI shows "10,000+" beyond that.

**Roles.** The roles are added to the method map in `api/userhttp.go` (lines 45–68) and to the table in `docs/ARCHITECTURE.md`. Viewers see the feed with the same redactions as elsewhere (§8). Triage and expectations require operator, matching `DismissMergeCandidate`.

**Filters.** Two new filter keys are added in `internal/filter/filter.go`: `new:<7d` (on `first_seen`) and `changed:<7d` (an `exists` subquery on `change_events`). The existing pages get them for free.

**Later.** For time travel, add `google.protobuf.Timestamp as_of` to `GetGraphRequest` and `GetDeviceRequest` (§11).

## 8. Privacy

- **No new data classes.** `old_value`/`new_value` are taken only from columns that are already stored and already shown to all roles (`docs/privacy.md` inventory). `detail` holds ids, flags and counts. It never holds processes, domains, `remote_access_account`, banners or observation payloads.
- **Domains are not copied into events.** External endpoints are resolved at read time through `withheldExternals` (`api/privacy.go`), so G13 holds automatically.
- **History of personal devices.** A timeline of the addresses and host names of a workstation is tracking data. For kinds `workstation` and `mobile` (`personalKindsSQL`):
  - `device_history` stores `null` for `primary_ip` and `display_name`;
  - `device.changed` on `primary_ip` or `display_name` is not recorded;
  - kind, OS and firmware changes are recorded.

  Turning this on is a per-site switch, an open question below.
- **Read audit.** Opening the history of a personal device goes through `GetDevice` or `ListChanges` with `device_id`, which writes `read.device` as today.
- **Retention and erasure.**
  - Own classes: `change_events` (180 days), `device_history` (365 days) and `device_coverage` (30 days).
  - Deleting a device removes its rows in `device_history`/`device_coverage` by FK, and its events by an explicit delete.
  - `docs/privacy.md` gets new inventory rows and a G-entry. `merge_decisions` retention (G7) should be fixed in the same migration: same class as `change_events`.

## 9. Acknowledgement model

There are two layers, because they answer different questions:

- **Per user: "what is new to me".** `change_cursors.seen_through` is set by `MarkChangesSeen`, either when the Changes page is scrolled to the top or explicitly. It is stored on the server, not in `localStorage`: `ui/src/lib/storage.ts` limits storage to "UI preferences", and a cursor must follow the user across browsers. Ordering is by `id`, which reflects the order events were recorded. A late-arriving offline bundle therefore still shows as unseen, even though its `occurred_at` is old.
- **Per site: "has someone dealt with it".** `change_triage` holds the states acknowledged, expected and investigating. Triage is set by an operator, is audited, and is visible to everyone with who set it and why. `change_expectations` pre-marks future events as expected, for example "firmware changes on zone Line-2 until Friday". Maintenance windows for active jobs now exist (`maintenance_windows`, migration 0012, docs/ot-safety.md); phase 4 can pre-mark the changes recorded in a zone during one of its open windows as expected, reading that table rather than duplicating it. Expected events stay in the table and are excluded from the inbox by default (`include_expected = false`).

## 10. Severity rules (OT-aware)

Severity is computed when the event is written, from the subject's zone kind (`zones.kind`, `passive_only`, `purdue_level`) and device kind (`DeviceKind` in `model.proto`). It is stored, and the reason goes in `Change.explain`. The rules live in one Go table, `internal/server/changes/severity.go`, with table-driven tests.

| Severity | Rules |
|---|---|
| Critical | `conversation.writes_started` or a new conversation with `writes_observed` toward a PLC, RTU or HMI; `firmware` or `model` change on a PLC, RTU, HMI or engineering station in an OT zone; new `third_party` path whose destination is in an OT zone; new internet peer (or `inbound`) from an OT-zone device; `passive_only` cleared |
| Warning | New device in an OT or DMZ zone; zone move into or out of OT; vendor or serial-driven identity change on an OT device; OT device gone while coverage is healthy; new `remote_access_tool`; any other policy loosening (CIDRs widened, `allow_os_detection`) |
| Notice | OS or firmware change on servers and network gear; manual merge or split; new external peer from IT servers; third-party path gone |
| Info | IT IP and hostname changes, DHCP moves, digests, coverage restored |

## 11. Time travel: minimal storage

| Map element at time T | Source |
|---|---|
| Devices that existed | `device_history` intervals (with `first_seen` as a fallback for backfilled devices), minus `device.gone`→`device.returned` intervals |
| What each device looked like, and its zone | `device_history where valid_from <= T and (valid_to is null or valid_to > T)` |
| Merges | `device_history.merged_into` plus `merge_decisions.created_at`: a device merged after T is drawn separately |
| Conversations and volumes | Already there: the `flow_stats` window (hourly for 90 days, daily for 730) |
| Physical links | `link.appeared`/`link.gone` events (no other history exists) |
| Zone policy | `zone.policy_changed` events |

Limits:

- Anything deleted by retention cannot be shown.
- Time travel cannot reach further back than the start of `device_history`; before the 0011 backfill there is only `first_seen`.
- Personal-device addresses are not reconstructable (§8).

## 12. Backfill (part of 0011, or a `scanit-server backfill-changes` command)

- `device_history`: one open row per device from current values, with `valid_from = first_seen`. This is the baseline the diffing needs.
- `device.appeared`, `conversation.appeared`, `external.appeared`, `link.appeared` from `first_seen`. `backfilled = true`, `occurred_at = first_seen`, and `recorded_at` set to the migration time. Only the last 30 days are materialised, so the feed is not flooded.
- `identity.*` from `merge_decisions`, with `site_id` taken from `devices`.
- `zone.policy_changed` from `audit_log where action = 'UpsertZone'`. Only `passive_only` before and after is reliable.
- Every existing user's cursor is set to the maximum `id` after the backfill, so nobody starts with thousands of unseen events.
- Attribute history cannot be reconstructed. Replaying `observations` (30 days, `payload`) is possible but would not reproduce `FactRankSQL` decisions faithfully, so it is not proposed.

## 13. UI integration

- **Home** (`ui/src/pages/HomePage.tsx`): a strip above `Summary` reading "Since your last visit: 3 critical, 12 warning", fed by `CountChanges`. A new `QuestionId` `changes` ("What changed since I last looked?") in `components/home/questions.ts` gives the command palette entry.
- **Inbox:** a `/changes` page for everyone (filters, unseen, triage column). For operators, a third tab "Changes" in `pages/ReviewPage.tsx`, next to merge candidates and quarantine, showing untriaged warning and critical events.
- **Map:** a `changed` lens in `graph/lens.ts` (`LensKey`). It shows nodes and edges with events in the window and draws gone ones as ghosts. "Show on map" links use `device:`/`endpoint:` filters.
- **Device panel:** a `history` section appended to `SECTIONS` in `components/DevicePanel.tsx`, backed by `ListChanges{device_id}`.
- **Mock:** `ui/src/mock/server.ts` and `mock/dataset.ts` implement the new RPCs. `seed.go` generates demo events.

## 14. Rollout phases

| Phase | Delivers |
|---|---|
| **1. Foundation** | Migration 0011 (all tables, retention classes, partitions); `device_history` baseline; appearance and identity events; backfill; `ListChanges`, `CountChanges`, `MarkChangesSeen`; home strip and `/changes`. Replaces the UI-only "new since" |
| **2. Attribute changes and severity** | `RefreshDevices` diff; edge flags through `RETURNING OLD/NEW`; policy events; severity table; device panel history; triage plus the Review tab |
| **3. Disappearance** | `device_coverage`; server-side health rule; sweeper; gone, returned and coverage events; `changed` map lens with ghosts |
| **4. Expectations and digests** | `change_expectations` (maintenance windows); digest rows and caps tuned on the 50k seed (`seed-demo --scale`) |
| **5. Time travel** | `as_of` on `GetGraph`/`GetDevice`; time scrubber; link presence |

## 15. Decisions (owner, 2026-12-05)

1. **Personal devices:** IP and host-name history of `workstation` and `mobile` devices is off by default; a per-site opt-in (`sites.track_personal_history boolean not null default false`) turns it on.
2. **Retention:** `change_events` 180 days, `device_history` 365 days; `merge_decisions` gets the same retention class as `change_events` in 0011.
3. **Passive "gone" threshold:** 7 days default for `passive_only` zones.
4. **Triage:** operators and above only; viewers read.
5. **Materialisation:** new IT-to-internet conversations are digest-only (hourly counts).
6. **Placement:** a new `ChangeService` (`proto/scanit/v1/changes.proto`). `QueryService` stays strictly read-only and `AdminService` stays operator/admin actions; `MarkChangesSeen` (a per-user write by any role) is the reason. RPCs from §7 move there with the same role rules.
7. **Phase 7 queue:** events are emitted in the ingest transaction for now; revisit if the queue is introduced.

The original questions follow for the record.

### Original open questions

1. **Personal devices.** Should the IP and hostname history of workstation and mobile devices be off by default (proposed), and is a per-site opt-in acceptable to the DPO guidance in `docs/privacy.md`?
2. **Default retention.** 180 days for events and 365 for `device_history`? Should `merge_decisions` get the same class now?
3. **Passive "gone" threshold.** Is 7 days the right default for `passive_only` zones, or should it be a per-zone field in `ZonePolicy`?
4. **Triage roles.** Should viewers be able to acknowledge for the site, or only operators (proposed)?
5. **Materialisation.** Should IT-to-internet `conversation.appeared` events be digest-only (proposed), given flow churn on large IT segments?
6. **Placement in `ChangeService`.** Should these RPCs go in a new `ChangeService` instead of being added to Query and Admin? `proto/` changes need product-lead review (`docs/ARCHITECTURE.md` ownership table).
7. **Phase 7 queue.** Should event emission move to the queue between ingest and merge planned for Phase 7 (`ARCHITECTURE.md` roadmap)? If so, the transactional idempotency argument in §5 must be revisited.

## 16. Implementation entry points

- `internal/server/ingest/device.go` (`RefreshDevices`: where attribute and zone changes are compared)
- `internal/server/ingest/ingest.go` (`run`, `flush`, `flushEdges`: events written in the batch transaction, coverage, edge flags)
- `internal/server/ingest/edges.go` and `internal/server/ingest/merge.go` (appearance and identity events)
- `internal/server/tasks/tasks.go` (partitions, retention, the "gone" sweeper)
- `proto/scanit/v1/query.proto` and `internal/server/api/userhttp.go` (RPCs and role map)
