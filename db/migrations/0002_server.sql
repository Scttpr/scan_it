-- +goose Up
-- Server-side additions to the core schema (sessions, review queue, policy
-- switches, bookkeeping columns). 0001 is never edited.

-- User sessions. Only the SHA-256 of the session id is stored.
create table sessions (
    id_hash     bytea primary key,
    user_id     uuid not null references users(id) on delete cascade,
    created_at  timestamptz not null default now(),
    last_used   timestamptz not null default now(),
    expires_at  timestamptz not null,
    revoked_at  timestamptz
);
create index sessions_expires_idx on sessions (expires_at);

-- Identity review queue: pairs of devices that share weak identifiers (or
-- carry contradicting strong ones) and were therefore NOT merged automatically.
create table merge_candidates (
    id          bigint generated always as identity primary key,
    site_id     uuid not null references sites(id) on delete cascade,
    device_a    uuid not null references devices(id) on delete cascade,
    device_b    uuid not null references devices(id) on delete cascade,
    reason      text not null,
    detail      jsonb not null default '{}',
    status      text not null default 'open' check (status in ('open','merged','dismissed')),
    seen_count  integer not null default 1,
    first_seen  timestamptz not null default now(),
    last_seen   timestamptz not null default now(),
    check (device_a < device_b),
    unique (device_a, device_b)
);
create index merge_candidates_open_idx on merge_candidates (site_id, last_seen desc) where status = 'open';

-- Sources that contributed to a device (DeviceSummary.sources, `source:` filter).
alter table devices add column sources text[] not null default '{}';

-- Result of a batch, returned again when the collector resends it. The
-- idempotency key is per collector so one collector cannot block (or probe)
-- another collector's batch ids.
alter table ingest_batches
    drop constraint ingest_batches_pkey,
    add primary key (collector_id, batch_id),
    add column accepted integer not null default 0,
    add column rejected integer not null default 0;

-- Certificate renewal: the previous certificate stays valid until it expires
-- so a collector that failed to persist the new one is not locked out.
alter table collectors add column prev_cert_fingerprint bytea;

-- Per-zone scan policy returned to collectors in Policy. Active scanning is
-- opt-in per subnet: a job target must lie inside allowed_cidrs.
alter table zones
    add column allowed_cidrs           cidr[] not null default '{}',
    add column denied_cidrs            cidr[] not null default '{}',
    add column max_packets_per_second  integer not null default 0 check (max_packets_per_second >= 0),
    add column collect_process_args    boolean not null default false,
    add column collect_usernames       boolean not null default false;

-- A conversation whose initiator was the external endpoint is stored with the
-- internal device as src (the schema requires one) and flagged here.
alter table conversations add column inbound boolean not null default false;

-- Retention classes for edges and facts that would otherwise live as long as
-- their device (privacy: destination domains, process and software lists).
alter table retention drop constraint retention_data_class_check;
alter table retention add constraint retention_data_class_check check (data_class in (
    'observations','flow_stats_60','flow_stats_3600','flow_stats_86400','audit_log','stale_devices',
    'stale_conversations','stale_processes','stale_services','stale_software','stale_external_endpoints'));
insert into retention (data_class, days) values
    ('stale_conversations', 180),
    ('stale_processes', 30),
    ('stale_services', 180),
    ('stale_software', 180),
    ('stale_external_endpoints', 180);

-- Union of two text arrays: existing values first, then new ones, distinct,
-- capped. Used for the bounded context sets of conversations.
create function scanit_array_union(a text[], b text[], cap integer) returns text[]
language sql immutable parallel safe as $fn$
    select coalesce(array_agg(u.x order by u.o), '{}')
    from (select x, min(o) as o from unnest(a || b) with ordinality as w(x, o) group by x order by 2 limit cap) u
$fn$;

create index flow_stats_gran_bucket_idx on flow_stats (granularity, bucket);
create index identifiers_value_prefix_idx on identifiers (value text_pattern_ops);

-- +goose Down
drop index if exists identifiers_value_prefix_idx;
drop function if exists scanit_array_union(text[], text[], integer);
drop index if exists flow_stats_gran_bucket_idx;
delete from retention where data_class like 'stale\_%' and data_class <> 'stale_devices';
alter table retention drop constraint retention_data_class_check;
alter table retention add constraint retention_data_class_check check (data_class in (
    'observations','flow_stats_60','flow_stats_3600','flow_stats_86400','audit_log','stale_devices'));
alter table conversations drop column if exists inbound;
alter table zones
    drop column if exists allowed_cidrs,
    drop column if exists denied_cidrs,
    drop column if exists max_packets_per_second,
    drop column if exists collect_process_args,
    drop column if exists collect_usernames;
alter table collectors drop column if exists prev_cert_fingerprint;
alter table ingest_batches drop column if exists accepted, drop column if exists rejected;
alter table ingest_batches drop constraint ingest_batches_pkey, add primary key (batch_id);
alter table devices drop column if exists sources;
drop table if exists merge_candidates;
drop table if exists sessions;
