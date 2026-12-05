-- +goose Up
-- scanit core schema. Conventions:
--   * every fact keeps its source and first/last seen
--   * devices are conclusions; observations are the raw evidence
--   * weak identifiers (ip, hostname) are only unique within a zone
--   * raw flow records are never stored, only time-bucketed aggregates

-- ---------------------------------------------------------------- placement
create table sites (
    id          uuid primary key default gen_random_uuid(),
    name        text not null unique,
    created_at  timestamptz not null default now()
);

create table zones (
    id            uuid primary key default gen_random_uuid(),
    site_id       uuid not null references sites(id) on delete cascade,
    name          text not null,
    kind          text not null default 'it' check (kind in ('it','ot','dmz','guest')),
    purdue_level  smallint check (purdue_level between 0 and 5),
    cidrs         cidr[] not null default '{}',
    -- OT safety: when true, no active job may ever target this zone
    passive_only  boolean not null default false,
    created_at    timestamptz not null default now(),
    unique (site_id, name)
);

-- --------------------------------------------------------------- operations
create table enrolment_tokens (
    id          uuid primary key default gen_random_uuid(),
    token_hash  bytea not null unique,           -- sha-256, token itself never stored
    site_id     uuid not null references sites(id) on delete cascade,
    zone_id     uuid references zones(id) on delete set null,
    created_by  text not null,
    expires_at  timestamptz not null,
    used_at     timestamptz
);

create table collectors (
    id                uuid primary key default gen_random_uuid(),
    name              text not null,
    site_id           uuid not null references sites(id) on delete cascade,
    zone_id           uuid references zones(id) on delete set null,
    modes             text[] not null default '{}',
    cert_fingerprint  bytea not null unique,     -- sha-256 of the client cert
    version           text not null default '',
    os                text not null default '',
    arch              text not null default '',
    enrolled_at       timestamptz not null default now(),
    last_seen         timestamptz,
    revoked_at        timestamptz
);

create table jobs (
    id            uuid primary key default gen_random_uuid(),
    collector_id  uuid not null references collectors(id) on delete cascade,
    kind          text not null,
    spec          jsonb not null default '{}',
    status        text not null default 'pending'
                  check (status in ('pending','running','succeeded','failed','rejected')),
    error         text not null default '',
    observations  bigint not null default 0,
    created_by    text not null default '',
    created_at    timestamptz not null default now(),
    started_at    timestamptz,
    finished_at   timestamptz
);
create index jobs_pending_idx on jobs (collector_id) where status = 'pending';

create table ingest_batches (
    batch_id      uuid primary key,              -- idempotency key from the collector
    collector_id  uuid not null references collectors(id) on delete cascade,
    received_at   timestamptz not null default now()
);

-- ----------------------------------------------------------------- identity
create table devices (
    id            uuid primary key default gen_random_uuid(),
    site_id       uuid not null references sites(id) on delete cascade,
    zone_id       uuid references zones(id) on delete set null,
    display_name  text not null default '',
    kind          text not null default 'unspecified',
    vendor        text not null default '',
    model         text not null default '',
    os            text not null default '',
    firmware      text not null default '',
    primary_ip    inet,
    primary_mac   macaddr,
    -- true while only weak identifiers are known
    provisional   boolean not null default true,
    -- set when this device was merged into another; rows are kept so a merge can be undone
    merged_into   uuid references devices(id) on delete set null,
    first_seen    timestamptz not null default now(),
    last_seen     timestamptz not null default now(),
    search        tsvector
);
create index devices_site_idx on devices (site_id) where merged_into is null;
create index devices_zone_idx on devices (zone_id) where merged_into is null;
create index devices_search_idx on devices using gin (search);

create table identifiers (
    id          bigint generated always as identity primary key,
    device_id   uuid not null references devices(id) on delete cascade,
    kind        text not null check (kind in ('agent_id','serial','mac','fqdn','hostname','ip')),
    value       text not null,
    -- scope: site always, zone for weak identifiers (null for strong ones)
    site_id     uuid not null references sites(id) on delete cascade,
    zone_id     uuid references zones(id) on delete cascade,
    first_seen  timestamptz not null default now(),
    last_seen   timestamptz not null default now(),
    unique nulls not distinct (site_id, zone_id, kind, value)
);
create index identifiers_device_idx on identifiers (device_id);
create index identifiers_value_idx on identifiers (value);

-- Raw evidence, append only, partitioned by time so retention is a DROP.
create table observations (
    id            bigint generated always as identity,
    received_at   timestamptz not null default now(),
    observed_at   timestamptz not null,
    collector_id  uuid not null,
    job_id        uuid,
    source        text not null,
    kind          text not null check (kind in ('device','link','conversation')),
    zone_id       uuid,
    device_id     uuid,                          -- resolved device, when applicable
    payload       jsonb not null,                -- the protobuf sighting as JSON
    primary key (received_at, id)
) partition by range (received_at);
create table observations_default partition of observations default;
create index observations_device_idx on observations (device_id, received_at desc);

create table merge_decisions (
    id          bigint generated always as identity primary key,
    action      text not null check (action in ('merge','split','pin')),
    device_a    uuid not null,
    device_b    uuid,
    detail      jsonb not null default '{}',
    reason      text not null default '',
    decided_by  text not null,                   -- 'auto' or a user subject
    created_at  timestamptz not null default now()
);

-- ---------------------------------------------------------- characteristics
-- One row per (device, key, source): conflicting values from different
-- sources coexist; the device row holds the winning value.
create table attributes (
    device_id    uuid not null references devices(id) on delete cascade,
    key          text not null,
    source       text not null,
    value        text not null,
    confidence   smallint not null default 50 check (confidence between 0 and 100),
    observed_at  timestamptz not null default now(),
    primary key (device_id, key, source)
);

create table interfaces (
    id           bigint generated always as identity primary key,
    device_id    uuid not null references devices(id) on delete cascade,
    name         text not null default '',
    mac          macaddr,
    ips          inet[] not null default '{}',
    vlan         integer,
    description  text not null default '',
    speed_bps    bigint,
    up           boolean,
    source       text not null,
    first_seen   timestamptz not null default now(),
    last_seen    timestamptz not null default now(),
    unique nulls not distinct (device_id, name, mac)
);

create table services (
    id          bigint generated always as identity primary key,
    device_id   uuid not null references devices(id) on delete cascade,
    ip          inet,
    transport   text not null check (transport in ('tcp','udp','icmp','other')),
    port        integer not null check (port between 0 and 65535),
    name        text not null default '',
    product     text not null default '',
    version     text not null default '',
    banner      text not null default '',
    source      text not null,
    first_seen  timestamptz not null default now(),
    last_seen   timestamptz not null default now(),
    unique nulls not distinct (device_id, ip, transport, port)
);

-- vendor/product/version are kept separate and normalised (lower-case,
-- trimmed) so vulnerability matching can be added later without a rewrite.
create table software (
    id          bigint generated always as identity primary key,
    device_id   uuid not null references devices(id) on delete cascade,
    vendor      text not null default '',
    product     text not null,
    version     text not null default '',
    cpe         text,
    purl        text,
    source      text not null,
    first_seen  timestamptz not null default now(),
    last_seen   timestamptz not null default now(),
    unique (device_id, vendor, product, version)
);

create table processes (
    id          bigint generated always as identity primary key,
    device_id   uuid not null references devices(id) on delete cascade,
    name        text not null,
    path        text not null default '',
    username    text not null default '',        -- empty unless policy allows
    listening   jsonb not null default '[]',
    first_seen  timestamptz not null default now(),
    last_seen   timestamptz not null default now(),
    unique (device_id, name, path, username)
);

-- -------------------------------------------------------------------- edges
create table physical_links (
    id           uuid primary key default gen_random_uuid(),
    site_id      uuid not null references sites(id) on delete cascade,
    -- stored with a_device < b_device so a link has one canonical row
    a_device     uuid not null references devices(id) on delete cascade,
    a_interface  text not null default '',
    b_device     uuid not null references devices(id) on delete cascade,
    b_interface  text not null default '',
    kind         text not null check (kind in ('lldp','cdp','mac_table','manual','inferred')),
    vlan         integer,
    source       text not null,
    first_seen   timestamptz not null default now(),
    last_seen    timestamptz not null default now(),
    check (a_device < b_device),
    unique (a_device, a_interface, b_device, b_interface)
);
create index physical_links_b_idx on physical_links (b_device);

create table external_endpoints (
    id          uuid primary key default gen_random_uuid(),
    ip          inet not null unique,
    domain      text not null default '',
    asn         integer,
    as_org      text not null default '',
    country     text not null default '',
    category    text not null default 'unknown',
    first_seen  timestamptz not null default now(),
    last_seen   timestamptz not null default now()
);

create table conversations (
    id            uuid primary key default gen_random_uuid(),
    site_id       uuid not null references sites(id) on delete cascade,
    src_device    uuid not null references devices(id) on delete cascade,
    dst_device    uuid references devices(id) on delete cascade,
    dst_external  uuid references external_endpoints(id) on delete cascade,
    flow_class    text not null check (flow_class in ('internal','internet','third_party')),
    transport     text not null check (transport in ('tcp','udp','icmp','other')),
    dst_port      integer not null default 0,
    app_proto     text not null default '',
    sources       text[] not null default '{}',
    -- small bounded sets of context, capped by the server
    src_processes text[] not null default '{}',
    dst_processes text[] not null default '{}',
    dst_domains   text[] not null default '{}',
    first_seen    timestamptz not null default now(),
    last_seen     timestamptz not null default now(),
    check ((dst_device is null) <> (dst_external is null)),
    unique nulls not distinct (src_device, dst_device, dst_external, transport, dst_port, app_proto)
);
create index conversations_dst_device_idx on conversations (dst_device);
create index conversations_dst_external_idx on conversations (dst_external);
create index conversations_site_class_idx on conversations (site_id, flow_class, last_seen desc);

-- Time-bucketed volumes. granularity: 60 (raw), 3600, 86400 (roll-ups).
create table flow_stats (
    conversation_id  uuid not null,
    bucket           timestamptz not null,
    granularity      integer not null check (granularity in (60, 3600, 86400)),
    bytes_out        bigint not null default 0,
    bytes_in         bigint not null default 0,
    packets          bigint not null default 0,
    flows            bigint not null default 0,
    primary key (conversation_id, granularity, bucket)
) partition by range (bucket);
create table flow_stats_default partition of flow_stats default;

-- ---------------------------------------------------------- users and audit
create table users (
    id          uuid primary key default gen_random_uuid(),
    subject     text not null unique,            -- OIDC subject or 'local:<name>'
    email       text not null default '',
    role        text not null default 'viewer' check (role in ('viewer','operator','admin')),
    password_hash text,                          -- argon2id, local accounts only
    created_at  timestamptz not null default now(),
    last_login  timestamptz
);

create table audit_log (
    id      bigint generated always as identity primary key,
    at      timestamptz not null default now(),
    actor   text not null,
    action  text not null,
    target  text not null default '',
    detail  jsonb not null default '{}'
);
create index audit_log_at_idx on audit_log (at desc);

-- Retention, in days, per data class. Enforced by a server background task.
create table retention (
    data_class  text primary key check (data_class in
                ('observations','flow_stats_60','flow_stats_3600','flow_stats_86400','audit_log','stale_devices')),
    days        integer not null check (days > 0)
);
insert into retention (data_class, days) values
    ('observations', 30),
    ('flow_stats_60', 7),
    ('flow_stats_3600', 90),
    ('flow_stats_86400', 730),
    ('audit_log', 365),
    ('stale_devices', 365);

-- +goose Down
drop table if exists retention, audit_log, users, flow_stats, conversations, external_endpoints,
    physical_links, processes, software, services, interfaces, attributes, merge_decisions,
    observations, identifiers, devices, ingest_batches, jobs, collectors, enrolment_tokens,
    zones, sites cascade;
