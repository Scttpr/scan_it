-- +goose Up
-- User administration and single sign-on (docs/ARCHITECTURE.md, "User
-- authentication"). A local account has a password hash and no issuer; a
-- single sign-on account is identified by (issuer, oidc_subject), the
-- issuer and `sub` claim of its ID tokens, and never has a password.
alter table users
    add column display_name         text not null default '',
    add column disabled_at          timestamptz,
    add column must_change_password boolean not null default false,
    add column issuer               text,
    add column oidc_subject         text;

alter table users add constraint users_kind_check check (
    (issuer is null) = (oidc_subject is null)
    and (issuer is null or (password_hash is null and not must_change_password)));

create unique index users_oidc_identity_idx on users (issuer, oidc_subject) where issuer is not null;

-- +goose Down
drop index if exists users_oidc_identity_idx;
alter table users drop constraint if exists users_kind_check;
-- Single sign-on accounts cannot exist without their identity columns.
delete from users where issuer is not null;
alter table users
    drop column if exists oidc_subject,
    drop column if exists issuer,
    drop column if exists must_change_password,
    drop column if exists disabled_at,
    drop column if exists display_name;
