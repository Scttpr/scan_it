-- +goose Up
-- Re-test of the round-three fixes (F-19, F-23, F-25, F-34, F-38, F-40).

-- F-34: the trust of a fact is assigned by the server from the collector's
-- enrolled modes and the kind of evidence, never from the claimed source
-- alone. 1 host agent (or a person), 2 live SNMP/LLDP/CDP, 3 identity
-- decoded by the passive sensor, 4 live active scan, 5 file imports,
-- 6 guesses (ARP, flow export, logs), 7 values migrated without provenance.
alter table attributes add column trust smallint not null default 6 check (trust between 1 and 7);
update attributes set trust = case source when 'manual' then 1 when 'agent' then 1
    when 'snmp' then 2 when 'lldp' then 2 when 'cdp' then 2 when 'mac_table' then 2
    when 'zeek' then 3 when 'nmap' then 4 when 'import' then 5 else 6 end;
alter table external_facts add column trust smallint not null default 6 check (trust between 1 and 7);
update external_facts set trust = case source when 'manual' then 1 when 'agent' then 1
    when 'zeek' then 3 when 'import' then 5 else 6 end;

-- F-38: enrichment copied to every site by 0006 had no provenance: it
-- becomes a "migrated" fact that ranks below every real one.
insert into external_facts (external_id, collector_id, source, domain, asn, as_org, country, category, observed_at, trust)
    select e.id, '00000000-0000-0000-0000-000000000000', 'migrated', e.domain, e.asn, e.as_org, e.country,
        case when e.category = 'unknown' then '' else e.category end, e.last_seen, 7
    from external_endpoints e
    where not exists (select 1 from external_facts f where f.external_id = e.id)
        and (e.domain <> '' or e.asn is not null or e.as_org <> '' or e.country <> '' or e.category <> 'unknown');

-- F-38: placements made before the zone-authority rule are not
-- authoritative by fiat: they wait for a sighting with authority (then
-- placement_migrated is cleared).
alter table devices add column placement_migrated boolean not null default false;
update devices set zone_authoritative = false, placement_migrated = true where zone_authoritative and claimed_by is null;

-- F-40: a serial decoded from traffic (forgeable frames) is a good
-- identifier like a MAC, not a strong one: its own kind.
alter table identifiers drop constraint identifiers_kind_check;
alter table identifiers add constraint identifiers_kind_check
    check (kind in ('agent_id','serial','passive_serial','mac','fqdn','hostname','ip'));

-- F-23: every per-device cap is per collector.
alter table software add column collector_id uuid;
alter table processes add column collector_id uuid;

-- F-25: browsers that signed in to an account before (a random cookie,
-- stored hashed) are not slowed down by the account's back-off.
create table known_devices (
    id_hash     bytea primary key,
    user_id     uuid not null references users(id) on delete cascade,
    created_at  timestamptz not null default now(),
    last_used   timestamptz not null default now(),
    expires_at  timestamptz not null
);
create index known_devices_user_idx on known_devices (user_id);

-- +goose Down
drop table if exists known_devices;
alter table processes drop column if exists collector_id;
alter table software drop column if exists collector_id;
delete from identifiers where kind = 'passive_serial';
alter table identifiers drop constraint identifiers_kind_check;
alter table identifiers add constraint identifiers_kind_check
    check (kind in ('agent_id','serial','mac','fqdn','hostname','ip'));
update devices set zone_authoritative = true where placement_migrated;
alter table devices drop column if exists placement_migrated;
delete from external_facts where source = 'migrated';
alter table external_facts drop column if exists trust;
alter table attributes drop column if exists trust;
