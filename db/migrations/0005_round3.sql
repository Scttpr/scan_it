-- +goose Up
-- Third contract round: decoded versus guessed protocols, sampled volumes,
-- the quarantine review queue, and the indexes behind the first-page
-- performance of the flow list and the map.

-- ------------------------------------------------- conversations: one edge
-- A conversation is identified by its ends, transport and port. The
-- application protocol is an attribute of the edge, not part of its key:
-- flow export guesses it from the port, the passive sensor decodes it, and
-- both describe the same traffic. A decoded name replaces a guess; a guess
-- never replaces a decoded name.
alter table conversations
    add column app_proto_decoded boolean not null default false,
    add column sampled boolean not null default false;

-- Existing edges seen by the passive sensor carry a decoded name.
update conversations set app_proto_decoded = true where 'zeek' = any(sources) and app_proto <> '';

-- Fold the edges that differ only by app_proto: the decoded one (or the one
-- with a name, then the oldest) survives and takes the others' volumes.
create temporary table conv_fold on commit drop as
    select id, keep from (
        select id, first_value(id) over (
            partition by src_device, dst_device, dst_external, transport, dst_port
            order by app_proto_decoded desc, (app_proto <> '') desc, first_seen, id) as keep
        from conversations) x
    where id <> keep;
create index on conv_fold (keep);

insert into flow_stats as f (conversation_id, bucket, granularity, bytes_out, bytes_in, packets, flows)
    select m.keep, s.bucket, s.granularity, sum(s.bytes_out), sum(s.bytes_in), sum(s.packets), sum(s.flows)
    from flow_stats s join conv_fold m on m.id = s.conversation_id
    group by m.keep, s.bucket, s.granularity
    on conflict (conversation_id, granularity, bucket) do update set
        bytes_out = f.bytes_out + excluded.bytes_out, bytes_in = f.bytes_in + excluded.bytes_in,
        packets = f.packets + excluded.packets, flows = f.flows + excluded.flows;
delete from flow_stats where conversation_id in (select id from conv_fold);

update conversations k set
    first_seen = least(k.first_seen, d.first_seen),
    last_seen = greatest(k.last_seen, d.last_seen),
    sources = scanit_array_union(k.sources, d.sources, 32),
    src_processes = scanit_array_union(k.src_processes, d.src_processes, 16),
    dst_processes = scanit_array_union(k.dst_processes, d.dst_processes, 16),
    dst_domains = scanit_array_union(k.dst_domains, d.dst_domains, 16),
    flow_class = case when d.third_party then 'third_party' else k.flow_class end,
    inbound = k.inbound or d.inbound,
    app_proto = case when k.app_proto = '' then d.app_proto else k.app_proto end
from (
    select m.keep,
        min(g.first_seen) as first_seen, max(g.last_seen) as last_seen,
        coalesce((select array_agg(distinct x) from conv_fold m2 join conversations g2 on g2.id = m2.id, unnest(g2.sources) x where m2.keep = m.keep), '{}') as sources,
        coalesce((select array_agg(distinct x) from conv_fold m2 join conversations g2 on g2.id = m2.id, unnest(g2.src_processes) x where m2.keep = m.keep), '{}') as src_processes,
        coalesce((select array_agg(distinct x) from conv_fold m2 join conversations g2 on g2.id = m2.id, unnest(g2.dst_processes) x where m2.keep = m.keep), '{}') as dst_processes,
        coalesce((select array_agg(distinct x) from conv_fold m2 join conversations g2 on g2.id = m2.id, unnest(g2.dst_domains) x where m2.keep = m.keep), '{}') as dst_domains,
        bool_or(g.flow_class = 'third_party') as third_party,
        bool_or(g.inbound) as inbound,
        max(g.app_proto) filter (where g.app_proto <> '') as app_proto
    from conv_fold m join conversations g on g.id = m.id
    group by m.keep
) d
where k.id = d.keep;
delete from conversations where id in (select id from conv_fold);

-- +goose StatementBegin
do $$
declare con text;
begin
    select conname into con from pg_constraint
    where conrelid = 'conversations'::regclass and contype = 'u'
        and pg_get_constraintdef(oid) like '%app_proto%';
    if con is not null then
        execute format('alter table conversations drop constraint %I', con);
    end if;
end $$;
-- +goose StatementEnd
alter table conversations add constraint conversations_edge_key
    unique nulls not distinct (src_device, dst_device, dst_external, transport, dst_port);

-- First pages of the flow list and the map are read from the hourly totals
-- of each conversation without visiting the table (index-only scans).
create index flow_stats_window_idx on flow_stats (granularity, bucket)
    include (conversation_id, bytes_out, bytes_in, packets, flows);
drop index if exists flow_stats_gran_bucket_idx;

-- The map starts from the most recently seen devices of a site.
create index devices_site_last_seen_idx on devices (site_id, last_seen desc, id) where merged_into is null;

-- Privacy: "is this external endpoint contacted by a person's machine" is
-- asked for every external endpoint a viewer is shown.
create index conversations_dst_external_src_idx on conversations (dst_external, src_device) where dst_external is not null;

-- ------------------------------------------------------ quarantine queue
-- The sighting itself is kept so a reviewer can apply it; the content hash
-- changes when a repeat brings different content, so a decision is always
-- taken on what was shown.
alter table quarantined_sightings
    add column observation      jsonb,
    add column content_hash     bytea,
    add column target_zone_id   uuid references zones(id) on delete set null,
    add column status           text not null default 'open' check (status in ('open', 'applied', 'discarded')),
    add column resolved_by      text,
    add column resolved_reason  text not null default '',
    add column resolved_at      timestamptz;
create index quarantined_sightings_open_idx on quarantined_sightings (site_id, last_seen desc) where status = 'open';
create index quarantined_sightings_collector_open_idx on quarantined_sightings (collector_id) where status = 'open';

-- A resent batch reports the same counts as the first time.
alter table ingest_batches add column quarantined integer not null default 0;

-- Quarantined sightings hold raw evidence: they age out like observations.
alter table retention drop constraint retention_data_class_check;
alter table retention add constraint retention_data_class_check check (data_class in (
    'observations','flow_stats_60','flow_stats_3600','flow_stats_86400','audit_log','stale_devices',
    'stale_conversations','stale_processes','stale_services','stale_software','stale_external_endpoints',
    'quarantined_sightings'));
insert into retention (data_class, days) values ('quarantined_sightings', 30);

-- +goose Down
delete from retention where data_class = 'quarantined_sightings';
alter table retention drop constraint retention_data_class_check;
alter table retention add constraint retention_data_class_check check (data_class in (
    'observations','flow_stats_60','flow_stats_3600','flow_stats_86400','audit_log','stale_devices',
    'stale_conversations','stale_processes','stale_services','stale_software','stale_external_endpoints'));
alter table ingest_batches drop column if exists quarantined;
drop index if exists quarantined_sightings_collector_open_idx;
drop index if exists quarantined_sightings_open_idx;
alter table quarantined_sightings
    drop column if exists observation,
    drop column if exists content_hash,
    drop column if exists target_zone_id,
    drop column if exists status,
    drop column if exists resolved_by,
    drop column if exists resolved_reason,
    drop column if exists resolved_at;
drop index if exists conversations_dst_external_src_idx;
drop index if exists devices_site_last_seen_idx;
create index if not exists flow_stats_gran_bucket_idx on flow_stats (granularity, bucket);
drop index if exists flow_stats_window_idx;
alter table conversations drop constraint if exists conversations_edge_key;
alter table conversations add unique nulls not distinct (src_device, dst_device, dst_external, transport, dst_port, app_proto);
alter table conversations drop column if exists sampled, drop column if exists app_proto_decoded;
