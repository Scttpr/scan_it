-- +goose Up
-- Fifth contract round: evidence behind a remote-access tool, account
-- privacy switch, structured quarantine conflicts.

-- Strongest evidence behind remote_access_tool: 0 none, 1 port, 2 domain,
-- 3 process, 4 log. Only process or log evidence classes a conversation
-- third-party on its own. Existing tools came from logs and agents (the only
-- sources that classed them before): treat them as log evidence.
alter table conversations add column remote_access_evidence smallint not null default 0
    check (remote_access_evidence between 0 and 4);
update conversations set remote_access_evidence = 4 where remote_access_tool <> '' and flow_class = 'third_party';
update conversations set remote_access_evidence = 1 where remote_access_tool <> '' and flow_class <> 'third_party';

-- Remote-access account names are personal data: kept only where the zone
-- allows it. Default off; existing zones keep what they hold until the next
-- sighting, new accounts are dropped on ingest unless switched on.
alter table zones add column collect_access_accounts boolean not null default false;

-- Quarantine: what kind of conflict, the zone suggested to the reviewer
-- (never applied by itself) and the group joining the entries of one
-- conflict.
alter table quarantined_sightings
    add column conflict_kind      text not null default '',
    add column suggested_zone_id  uuid references zones(id) on delete set null,
    add column conflict_group     text not null default '';
update quarantined_sightings set conflict_kind = case
    when reason like 'Conflicting authority%' then 'conflicting_authority'
    when reason like '%which does not observe passing traffic%' then 'transit'
    when reason like '%MAC or serial nobody knows%' then 'unplaced'
    when reason like '%too many sightings%' then 'overflow'
    else 'foreign_zone' end;
update quarantined_sightings set conflict_group = 'conflict-' || device_id::text
    where conflict_kind = 'conflicting_authority' and device_id is not null;
create index quarantined_sightings_group_idx on quarantined_sightings (conflict_group) where conflict_group <> '';

-- F-19: a device named only as a link or conversation end by a zone-bound
-- collector without authority over it is recorded unplaced (no zone, no
-- claim); the first authoritative sighting places it.
alter table devices add column unplaced boolean not null default false;
-- F-49: created only as a link or conversation end: not a placement.
alter table devices add column placeholder boolean not null default false;
update devices set placeholder = true where seen_from_outside and not zone_authoritative;
-- F-19: under conflicting-authority review (unplaced pending review).
alter table devices add column conflict_pending boolean not null default false;

-- A revoked agent collector releases the host it was bound to.
update collectors set agent_id = null where revoked_at is not null and agent_id is not null;

-- F-42: failed logins presented with a known-device cookie.
alter table known_devices add column failures integer not null default 0;

-- +goose Down
alter table devices drop column if exists unplaced;
alter table known_devices drop column if exists failures;
alter table devices drop column if exists placeholder, drop column if exists conflict_pending;
drop index if exists quarantined_sightings_group_idx;
alter table quarantined_sightings drop column if exists conflict_group,
    drop column if exists suggested_zone_id, drop column if exists conflict_kind;
alter table zones drop column if exists collect_access_accounts;
alter table conversations drop column if exists remote_access_evidence;
