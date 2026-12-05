-- +goose Up
-- Change history (docs/design/change-history.md, phase 1 of §14 with the
-- owner decisions of §15): the change feed, the device state record, the
-- per-user cursor, triage and expectations, absence columns for phase 3.

-- The feed. Append-only, partitioned by recording time so retention is a
-- DROP (tasks.EnsurePartitions / tasks.Retention). No foreign keys, like
-- flow_stats: a deleted device's events are deleted explicitly.
create table change_events (
    id              bigint generated always as identity,
    recorded_at     timestamptz not null default now(),
    occurred_at     timestamptz not null,
    site_id         uuid not null,
    zone_id         uuid,
    kind            text not null check (kind in (
        'device.appeared','device.gone','device.returned','device.changed','device.zone_changed',
        'identity.merged','identity.split','identity.moved',
        'conversation.appeared','conversation.gone','conversation.returned',
        'conversation.writes_started','conversation.third_party','conversation.remote_tool',
        'external.appeared','external.gone','link.appeared','link.gone',
        'zone.policy_changed','coverage.lost','coverage.restored','digest')),
    -- 0 info, 1 notice, 2 warning, 3 critical (internal/server/changes)
    severity        smallint not null check (severity between 0 and 3),
    device_id       uuid,
    peer_device_id  uuid,
    conversation_id uuid,
    external_id     uuid,
    link_id         uuid,
    collector_id    uuid,
    field           text not null default '' check (length(field) <= 64),
    old_value       text check (octet_length(old_value) <= 256),
    new_value       text check (octet_length(new_value) <= 256),
    actor           text not null default 'ingest',
    -- ids, flags and counts only (docs/privacy.md G15)
    detail          jsonb not null default '{}' check (octet_length(detail::text) <= 2048),
    backfilled      boolean not null default false,
    primary key (recorded_at, id)
) partition by range (recorded_at);
create table change_events_default partition of change_events default;
create index change_events_feed_idx on change_events (site_id, id desc);
create index change_events_sev_idx on change_events (site_id, severity, id desc) where severity >= 2;
create index change_events_device_idx on change_events (device_id, occurred_at desc) where device_id is not null;
create index change_events_peer_idx on change_events (peer_device_id) where peer_device_id is not null;
create index change_events_conv_idx on change_events (conversation_id) where conversation_id is not null;
create index change_events_digest_idx on change_events (site_id, occurred_at) where kind = 'digest';

-- SCD-2 record of the display columns RefreshDevices writes. One open row
-- (valid_to null) per device that is not a placeholder. For workstation and
-- mobile devices primary_ip and display_name are null unless the site opted
-- in (sites.track_personal_history).
create table device_history (
    device_id    uuid not null references devices(id) on delete cascade,
    valid_from   timestamptz not null,
    valid_to     timestamptz,
    zone_id      uuid,
    kind         text,
    display_name text,
    vendor       text,
    model        text,
    os           text,
    firmware     text,
    primary_ip   inet,
    primary_mac  macaddr,
    provisional  boolean,
    merged_into  uuid,
    primary key (device_id, valid_from)
);
create unique index device_history_open_idx on device_history (device_id) where valid_to is null;
create index device_history_closed_idx on device_history (valid_to) where valid_to is not null;

-- Per (device, collector, source) freshness: the basis of "gone" (phase 3).
create table device_coverage (
    device_id    uuid not null references devices(id) on delete cascade,
    collector_id uuid not null references collectors(id) on delete cascade,
    source       text not null,
    last_seen    timestamptz not null,
    primary key (device_id, collector_id, source)
);

-- Absence state, set by the phase-3 sweeper.
alter table devices add column gone_at timestamptz;
alter table conversations add column gone_at timestamptz;
alter table external_endpoints add column gone_at timestamptz;
alter table physical_links add column gone_at timestamptz;

-- Owner decision 1: IP and host-name history of personal devices is off
-- unless the site opts in.
alter table sites add column track_personal_history boolean not null default false;
-- Set once the event backfill (changes.Backfill) has run for the site.
-- Existing sites start null (to do); a site created later has nothing to
-- backfill and is born done.
alter table sites add column changes_backfilled_at timestamptz;
alter table sites alter column changes_backfilled_at set default now();

-- Per-user "seen through" cursor.
create table change_cursors (
    user_id      uuid not null references users(id) on delete cascade,
    site_id      uuid not null references sites(id) on delete cascade,
    seen_through bigint not null,
    updated_at   timestamptz not null default now(),
    primary key (user_id, site_id)
);

-- Per-site triage (operators).
create table change_triage (
    event_id          bigint not null,
    event_recorded_at timestamptz not null,
    site_id           uuid not null references sites(id) on delete cascade,
    state             text not null check (state in ('acknowledged','expected','investigating')),
    reason            text not null default '' check (length(reason) <= 500),
    decided_by        text not null,
    decided_at        timestamptz not null default now(),
    primary key (event_id)
);
create index change_triage_site_idx on change_triage (site_id);

-- Maintenance windows (phase 4).
create table change_expectations (
    id         bigint generated always as identity primary key,
    site_id    uuid not null references sites(id) on delete cascade,
    zone_id    uuid references zones(id) on delete cascade,
    device_id  uuid references devices(id) on delete cascade,
    kinds      text[] not null default '{}',
    fields     text[] not null default '{}',
    starts_at  timestamptz not null,
    ends_at    timestamptz not null,
    reason     text not null,
    created_by text not null,
    created_at timestamptz not null default now(),
    check (ends_at > starts_at)
);

-- Retention classes. merge_decisions (privacy G7) gets the same length as
-- change_events (owner decision 2); human split and pin decisions are kept,
-- because they stop automatic merges (tasks.Retention).
alter table retention drop constraint retention_data_class_check;
alter table retention add constraint retention_data_class_check check (data_class in (
    'observations','flow_stats_60','flow_stats_3600','flow_stats_86400','audit_log','stale_devices',
    'stale_conversations','stale_processes','stale_services','stale_software','stale_external_endpoints',
    'quarantined_sightings','change_events','device_history','device_coverage','merge_decisions'));
insert into retention (data_class, days) values
    ('change_events', 180), ('device_history', 365), ('device_coverage', 30), ('merge_decisions', 180)
    on conflict (data_class) do nothing;
create index merge_decisions_created_idx on merge_decisions (created_at);

-- Baseline: one open device_history row per device that is not a
-- placeholder, from its current values. Phase 2 diffs against it.
insert into device_history (device_id, valid_from, zone_id, kind, display_name, vendor, model, os, firmware,
    primary_ip, primary_mac, provisional, merged_into)
select d.id, d.first_seen, d.zone_id, d.kind,
    case when d.kind in ('workstation', 'mobile') then null else d.display_name end,
    d.vendor, d.model, d.os, d.firmware,
    case when d.kind in ('workstation', 'mobile') then null else d.primary_ip end,
    d.primary_mac, d.provisional, d.merged_into
from devices d where not d.placeholder;

-- +goose Down
drop index if exists merge_decisions_created_idx;
delete from retention where data_class in ('change_events', 'device_history', 'device_coverage', 'merge_decisions');
alter table retention drop constraint retention_data_class_check;
alter table retention add constraint retention_data_class_check check (data_class in (
    'observations','flow_stats_60','flow_stats_3600','flow_stats_86400','audit_log','stale_devices',
    'stale_conversations','stale_processes','stale_services','stale_software','stale_external_endpoints',
    'quarantined_sightings'));
drop table if exists change_expectations, change_triage, change_cursors, device_coverage, device_history, change_events;
alter table sites drop column if exists track_personal_history, drop column if exists changes_backfilled_at;
alter table physical_links drop column if exists gone_at;
alter table external_endpoints drop column if exists gone_at;
alter table conversations drop column if exists gone_at;
alter table devices drop column if exists gone_at;
