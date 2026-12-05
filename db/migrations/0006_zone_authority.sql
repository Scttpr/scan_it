-- +goose Up
-- Re-attack of the round-two fixes (F-19, F-21).

-- F-19: a device's zone is decided by an address inside the zone of the
-- collector that reported it (or by a site-wide collector). Until then its
-- placement is only a claim by the collector that created it, and the
-- collector with authority over the zone takes it over.
alter table devices
    add column zone_authoritative boolean not null default false,
    add column claimed_by uuid;
update devices d set zone_authoritative = true
    where exists (select 1 from identifiers i where i.device_id = d.id and i.kind = 'ip' and i.zone_id = d.zone_id);

-- F-21: external endpoints are per site, and what each collector says about
-- one is kept with its provenance; the shown value is chosen by trust.
alter table external_endpoints add column site_id uuid references sites(id) on delete cascade;
-- the unique (ip) constraint of 0001 goes first, so the copies can coexist
-- +goose StatementBegin
do $$
declare con text;
begin
    select conname into con from pg_constraint
    where conrelid = 'external_endpoints'::regclass and contype = 'u' and pg_get_constraintdef(oid) = 'UNIQUE (ip)';
    if con is not null then
        execute format('alter table external_endpoints drop constraint %I', con);
    end if;
end $$;
-- +goose StatementEnd
-- one copy per site that talks to the endpoint; conversations follow
create temporary table ext_copy on commit drop as
    select site_id, old_id, gen_random_uuid() as new_id
    from (select distinct c.site_id, c.dst_external as old_id
        from conversations c where c.dst_external is not null) pairs;
create unique index on ext_copy (old_id, site_id);
analyze ext_copy;
insert into external_endpoints (id, site_id, ip, domain, asn, as_org, country, category, first_seen, last_seen)
    select x.new_id, x.site_id, e.ip, e.domain, e.asn, e.as_org, e.country, e.category, e.first_seen, e.last_seen
    from ext_copy x join external_endpoints e on e.id = x.old_id;
update conversations c set dst_external = x.new_id from ext_copy x
    where c.dst_external = x.old_id and c.site_id = x.site_id;
-- shared rows no site refers to any more (enrichment nobody used) go
delete from external_endpoints where site_id is null;
alter table external_endpoints alter column site_id set not null;
alter table external_endpoints add constraint external_endpoints_site_ip_key unique (site_id, ip);

create table external_facts (
    external_id   uuid not null references external_endpoints(id) on delete cascade,
    collector_id  uuid not null,
    source        text not null,
    domain        text not null default '',
    asn           integer,
    as_org        text not null default '',
    country       text not null default '',
    category      text not null default '',
    observed_at   timestamptz not null default now(),
    primary key (external_id, collector_id, source)
);

-- F-26: a renewed certificate is pending until the collector first uses it;
-- until then the current one stays valid and may renew again (a lost
-- response must not strand the collector or raise a stolen-key alert).
alter table collectors add column pending_cert_fingerprint bytea;

-- +goose Down
alter table collectors drop column if exists pending_cert_fingerprint;
drop table if exists external_facts;
alter table external_endpoints drop constraint if exists external_endpoints_site_ip_key;
delete from external_endpoints a using external_endpoints b where a.ip = b.ip and a.id > b.id;
alter table external_endpoints add unique (ip);
alter table external_endpoints drop column if exists site_id;
alter table devices drop column if exists zone_authoritative, drop column if exists claimed_by;
