-- +goose Up
-- Changes from the security review of round 2.

-- F-02: facts are kept per collector as well as per source, so a value from
-- one collector can never overwrite another collector's. The winning value
-- is chosen by confidence, then recency. Rows written before this migration
-- belong to the nil collector.
alter table attributes add column collector_id uuid not null default '00000000-0000-0000-0000-000000000000';
alter table attributes drop constraint attributes_pkey;
alter table attributes add primary key (device_id, key, source, collector_id);

-- F-09: intrusive nmap probes are off unless the zone allows them.
alter table zones
    add column allow_service_detection boolean not null default false,
    add column allow_os_detection      boolean not null default false;

-- F-01: a device first seen only as the remote end of a conversation, by a
-- collector of another zone. It holds one address and nothing else until a
-- collector of its own zone (or a site-wide one) describes it.
alter table devices add column seen_from_outside boolean not null default false;

-- F-01: sightings a zone-bound collector sent about a device or an address
-- of another zone. They are not applied; they wait here for review.
create table quarantined_sightings (
    id            bigint generated always as identity primary key,
    site_id       uuid not null references sites(id) on delete cascade,
    collector_id  uuid not null references collectors(id) on delete cascade,
    device_id     uuid references devices(id) on delete cascade, -- the device of another zone it would have touched
    reason        text not null,
    fingerprint   bytea not null,                                -- hash of the identifiers, to count repeats
    detail        jsonb not null default '{}',
    seen_count    integer not null default 1,
    first_seen    timestamptz not null default now(),
    last_seen     timestamptz not null default now(),
    unique (collector_id, fingerprint)
);
create index quarantined_sightings_site_idx on quarantined_sightings (site_id, last_seen desc);

-- F-11: every identifier that moves from one device to another is recorded.
alter table merge_decisions drop constraint merge_decisions_action_check;
alter table merge_decisions add constraint merge_decisions_action_check
    check (action in ('merge','split','pin','move'));

-- +goose Down
delete from merge_decisions where action = 'move';
alter table merge_decisions drop constraint merge_decisions_action_check;
alter table merge_decisions add constraint merge_decisions_action_check check (action in ('merge','split','pin'));
drop table if exists quarantined_sightings;
alter table devices drop column if exists seen_from_outside;
alter table zones drop column if exists allow_service_detection, drop column if exists allow_os_detection;
delete from attributes a using attributes b
    where a.device_id = b.device_id and a.key = b.key and a.source = b.source and a.collector_id < b.collector_id;
alter table attributes drop constraint attributes_pkey;
alter table attributes add primary key (device_id, key, source);
alter table attributes drop column collector_id;
