-- +goose Up
-- App-managed roles for single sign-on (--oidc-role-source=app, the
-- default; docs/ARCHITECTURE.md, "User authentication"). A single sign-on
-- account waiting for an administrator's approval has no role: NULL never
-- satisfies a role check (`role = 'admin'`, auth.RoleAtLeast), so a pending
-- account fails closed everywhere. Local accounts always have a role.
-- A rejected request is a pending account that is disabled.
-- The default ('viewer') stays for local accounts: a pending account is
-- always inserted with an explicit NULL.
alter table users alter column role drop not null;
alter table users add constraint users_pending_check check (role is not null or issuer is not null);

-- +goose Down
-- Requests nobody approved cannot exist without the nullable role: they are
-- removed (their owners ask again at their next sign-in once the newer
-- version runs).
delete from users where role is null;
alter table users drop constraint if exists users_pending_check;
alter table users alter column role set not null;
