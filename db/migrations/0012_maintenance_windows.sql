-- +goose Up
-- Maintenance windows for active jobs (docs/ot-safety.md#maintenance-windows).
-- In a zone that requires one, an active job is only created, handed out
-- and run while a window is open. Passive collection is never affected.

-- null: follow the zone kind (required in OT zones, not elsewhere).
alter table zones add column active_requires_window boolean;

create table maintenance_windows (
    id               uuid primary key default gen_random_uuid(),
    site_id          uuid not null references sites(id) on delete cascade,
    -- null: every zone of the site
    zone_id          uuid references zones(id) on delete cascade,
    label            text not null check (length(label) between 1 and 128),
    -- weekly: a bit per weekday (bit 0 Sunday), local start, elapsed length
    days             smallint not null default 0 check (days between 0 and 127),
    start_minute     smallint check (start_minute between 0 and 1439),
    duration_minutes integer check (duration_minutes between 1 and 10080),
    time_zone        text check (length(time_zone) between 1 and 64),
    -- one-off
    starts_at        timestamptz,
    ends_at          timestamptz,
    created_by       text not null,
    created_at       timestamptz not null default now(),
    updated_at       timestamptz not null default now(),
    check (
        (days > 0 and start_minute is not null and duration_minutes is not null and time_zone is not null
            and starts_at is null and ends_at is null)
        or (days = 0 and start_minute is null and duration_minutes is null and time_zone is null
            and starts_at is not null and ends_at > starts_at and ends_at - starts_at <= interval '31 days'))
);
create index maintenance_windows_site_idx on maintenance_windows (site_id);
create index maintenance_windows_zone_idx on maintenance_windows (zone_id) where zone_id is not null;

-- +goose Down
drop table if exists maintenance_windows;
alter table zones drop column if exists active_requires_window;
