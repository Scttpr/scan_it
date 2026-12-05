-- +goose Up
-- Fourth contract round: per-source volumes, process-level and third-party
-- context of conversations, collector health, domain privacy switch.

-- ------------------------------------------------ conversations: context
alter table conversations
    add column writes_observed        boolean not null default false,
    add column remote_access_tool     text not null default '',
    add column remote_access_account  text not null default '';
create index conversations_tool_idx on conversations (site_id, remote_access_tool) where remote_access_tool <> '';

-- An external endpoint once seen as a third-party peer makes later
-- conversations with it third-party by default.
alter table external_endpoints add column third_party_peer boolean not null default false;
update external_endpoints e set third_party_peer = true
    where exists (select 1 from conversations c where c.dst_external = e.id and c.flow_class = 'third_party');

-- ------------------------------------------- volumes without double counting
-- What each source class (and collector) reported, per minute. The
-- flow_stats rows are derived from it: per minute the most trustworthy class
-- present (1 decoded sensor or host agent, 2 unsampled export and logs,
-- 3 sampled estimates), and within it the largest single collector's count;
-- never a sum across sources. Hourly and daily roll-ups add up the chosen
-- minutes. The class comes from the collector's enrolled modes.
create table flow_stats_src (
    conversation_id  uuid not null,
    bucket           timestamptz not null,
    source_class     smallint not null check (source_class between 1 and 3),
    collector_id     uuid not null,
    bytes_out        bigint not null default 0,
    bytes_in         bigint not null default 0,
    packets          bigint not null default 0,
    flows            bigint not null default 0,
    primary key (conversation_id, bucket, source_class, collector_id)
);
create index flow_stats_src_bucket_idx on flow_stats_src (bucket);
-- Existing minutes become one class-2 report of an unknown collector.
insert into flow_stats_src (conversation_id, bucket, source_class, collector_id, bytes_out, bytes_in, packets, flows)
    select conversation_id, bucket, 2, '00000000-0000-0000-0000-000000000000', bytes_out, bytes_in, packets, flows
    from flow_stats where granularity = 60;

-- Whether a bucket's volume is an estimate from sampled traffic (the source
-- actually used).
alter table flow_stats add column sampled boolean not null default false;

-- ---------------------------------------------------- collectors: health
alter table collectors
    add column components jsonb not null default '[]',
    add column cert_not_after timestamptz,
    add column pending_cert_not_after timestamptz,
    -- the agent_id of the host an agent collector runs on, bound on first use
    add column agent_id text;
create unique index collectors_agent_id_idx on collectors (site_id, agent_id) where agent_id is not null;

-- ------------------------------------------------------- privacy switch
alter table zones add column collect_domains boolean not null default false;

-- F-19 follow-up: a claim taken off a device also takes the services and
-- interfaces its collector reported. Earlier rows have no collector.
alter table services add column collector_id uuid;
alter table interfaces add column collector_id uuid;

-- +goose Down
alter table interfaces drop column if exists collector_id;
alter table services drop column if exists collector_id;
alter table zones drop column if exists collect_domains;
drop index if exists collectors_agent_id_idx;
alter table collectors drop column if exists components, drop column if exists cert_not_after,
    drop column if exists pending_cert_not_after, drop column if exists agent_id;
alter table flow_stats drop column if exists sampled;
drop table if exists flow_stats_src;
alter table external_endpoints drop column if exists third_party_peer;
drop index if exists conversations_tool_idx;
alter table conversations drop column if exists writes_observed, drop column if exists remote_access_tool,
    drop column if exists remote_access_account;
