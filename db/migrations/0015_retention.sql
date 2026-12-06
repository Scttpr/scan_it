-- +goose Up
-- Retention coverage and deletion commands (docs/privacy.md, "Retention";
-- docs/operations.md, "Retention and deletion"). Every table that grows has
-- a class; the bounds of each class are in internal/server/tasks
-- (RetentionClasses) and enforced by `scanit-server admin retention set`.

-- What the last run of the retention task removed, per class.
alter table retention
    add column last_run        timestamptz,
    add column last_removed    bigint not null default 0,
    add column last_partitions integer not null default 0;

alter table retention drop constraint retention_data_class_check;
alter table retention add constraint retention_data_class_check check (data_class in (
    'observations','flow_stats_60','flow_stats_3600','flow_stats_86400','audit_log','stale_devices',
    'stale_conversations','stale_processes','stale_services','stale_software','stale_external_endpoints',
    'quarantined_sightings','change_events','device_history','device_coverage','merge_decisions',
    'jobs','ingest_batches','stale_attributes','stale_identifiers','stale_interfaces','stale_links',
    'sessions','known_devices','enrolment_tokens','change_expectations','maintenance_windows'));
insert into retention (data_class, days) values
    ('jobs', 180),                -- finished jobs, after they finished
    ('ingest_batches', 30),       -- idempotency records of collector batches
    ('stale_attributes', 180),    -- superseded attribute values (never the current one)
    ('stale_identifiers', 180),   -- older addresses and names of a device (never its latest)
    ('stale_interfaces', 180),
    ('stale_links', 180),
    ('sessions', 1),              -- after expiry or revocation
    ('known_devices', 1),         -- after expiry
    ('enrolment_tokens', 30),     -- after expiry
    ('change_expectations', 30),  -- after the end
    ('maintenance_windows', 30)   -- one-off windows, after the end
    on conflict (data_class) do nothing;

-- Provenance of edges: which collectors reported a conversation or a
-- physical link, so `admin purge collector` removes the edges only that
-- collector reported. Empty for edges recorded before this migration
-- (unknown provenance: kept by a purge), except conversations whose
-- per-collector volume reports still exist.
alter table conversations add column collectors uuid[] not null default '{}';
alter table physical_links add column collectors uuid[] not null default '{}';
update conversations c set collectors = s.ids
    from (select conversation_id, array_agg(distinct collector_id order by collector_id) as ids
          from flow_stats_src where collector_id <> '00000000-0000-0000-0000-000000000000'
          group by conversation_id) s
    where s.conversation_id = c.id;

-- Indexes behind the new retention classes.
create index jobs_finished_idx on jobs (finished_at) where finished_at is not null;
create index ingest_batches_received_idx on ingest_batches (received_at);
create index attributes_observed_idx on attributes (observed_at);
create index identifiers_weak_seen_idx on identifiers (last_seen) where kind in ('ip', 'hostname', 'fqdn');
create index interfaces_last_seen_idx on interfaces (last_seen);
create index physical_links_last_seen_idx on physical_links (last_seen);
create index devices_merged_into_idx on devices (merged_into) where merged_into is not null;

-- +goose Down
drop index if exists devices_merged_into_idx;
drop index if exists physical_links_last_seen_idx;
drop index if exists interfaces_last_seen_idx;
drop index if exists identifiers_weak_seen_idx;
drop index if exists attributes_observed_idx;
drop index if exists ingest_batches_received_idx;
drop index if exists jobs_finished_idx;
alter table physical_links drop column if exists collectors;
alter table conversations drop column if exists collectors;
delete from retention where data_class in ('jobs', 'ingest_batches', 'stale_attributes', 'stale_identifiers',
    'stale_interfaces', 'stale_links', 'sessions', 'known_devices', 'enrolment_tokens', 'change_expectations',
    'maintenance_windows');
alter table retention drop constraint retention_data_class_check;
alter table retention add constraint retention_data_class_check check (data_class in (
    'observations','flow_stats_60','flow_stats_3600','flow_stats_86400','audit_log','stale_devices',
    'stale_conversations','stale_processes','stale_services','stale_software','stale_external_endpoints',
    'quarantined_sightings','change_events','device_history','device_coverage','merge_decisions'));
alter table retention
    drop column if exists last_partitions,
    drop column if exists last_removed,
    drop column if exists last_run;
