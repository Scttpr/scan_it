-- +goose Up
-- Schema for the second contract round: zone policy additions, enrolment
-- token modes, external sightings, lost-job detection, review queue outcome.

alter table zones
    add column max_nmap_timing       integer not null default 0 check (max_nmap_timing between 0 and 5),
    add column collect_snmp_contact  boolean not null default false;

-- Modes a token allows the collector to enrol with. Empty = any except agent.
alter table enrolment_tokens add column modes text[] not null default '{}';

alter table services add column tls boolean not null default false;

-- Consecutive polls in which the collector did not list a job the server
-- believes it is running; at two the job is marked failed.
alter table jobs add column missed_polls integer not null default 0;

-- ExternalSighting is a fourth kind of raw evidence.
alter table observations drop constraint observations_kind_check;
alter table observations add constraint observations_kind_check
    check (kind in ('device','link','conversation','external'));

-- Who closed a merge candidate, and why.
alter table merge_candidates
    add column resolved_by      text,
    add column resolved_reason  text not null default '',
    add column resolved_at      timestamptz;

-- ListConversations: per-site scans by recency and lookups by either end.
create index conversations_site_last_seen_idx on conversations (site_id, last_seen desc);
create index conversations_src_idx on conversations (src_device);

-- +goose Down
drop index if exists conversations_src_idx;
drop index if exists conversations_site_last_seen_idx;
alter table merge_candidates
    drop column if exists resolved_by,
    drop column if exists resolved_reason,
    drop column if exists resolved_at;
delete from observations where kind = 'external';
alter table observations drop constraint observations_kind_check;
alter table observations add constraint observations_kind_check
    check (kind in ('device','link','conversation'));
alter table jobs drop column if exists missed_polls;
alter table services drop column if exists tls;
alter table enrolment_tokens drop column if exists modes;
alter table zones drop column if exists max_nmap_timing, drop column if exists collect_snmp_contact;
