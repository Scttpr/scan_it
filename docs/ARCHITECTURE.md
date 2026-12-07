# scanit architecture

scanit maps an IT and OT infrastructure: every connected device, its
characteristics, how devices are cabled, and who talks to whom, including
internet and third-party maintenance access. It orchestrates proven engines
(nmap, SNMP, Zeek, flow export) rather than re-implementing them.

## Parts

| Part | Binary / dir | Role |
|---|---|---|
| Collector | `cmd/scanit-collector`, `internal/collector` | Runs where something is visible. Drives engines, normalises output into observations, pushes them. Stateless apart from its key, certificate and a bounded spool. |
| Server | `cmd/scanit-server`, `internal/server` | Ingest, identity merge, scheduling and safety policy, query API. One process; modules are separable later. |
| UI | `ui/` | Separate static web app. Talks only to the query and admin APIs. |
| Database | PostgreSQL 18 | Inventory, graph edges and bucketed flow history. |

```text
collector --(HTTPS + mTLS, outbound only)--> server <--(HTTPS + session)--> UI
                                               |
                                           PostgreSQL
```

## Contract

- `proto/scanit/v1/*.proto` is the single source of truth for every message
  that crosses a process boundary. Go code is generated into `gen/` with
  `make gen`; TypeScript is generated inside `ui/`.
- Transport is Connect RPC (works over plain HTTP/1.1 and HTTP/2, JSON or
  binary).
- `db/migrations/` holds the schema (goose). Never edit an applied migration;
  add a new numbered file.

### Listeners

| Listener | Default | Auth | Serves |
|---|---|---|---|
| Collector API | `:8443` | TLS; client certificate required except for `Enroll` | `scanit.v1.CollectorService` |
| User API | `:8080` | Session cookie | `scanit.v1.QueryService`, `scanit.v1.AdminService`, `scanit.v1.ChangeService`, `scanit.v1.MaintenanceService`, `scanit.v1.UserService`, `scanit.v1.RetentionService`, `/auth/*`, optionally the UI files |

The collector API terminates mTLS itself and must never sit behind a proxy
that terminates TLS, because the client certificate is the collector's
identity. The user API must always be reached over TLS: either the server is
given a certificate, or a reverse proxy on the same host terminates TLS and
the server listens on loopback only. The session cookie is `Secure`, so plain
HTTP does not work beyond local development.

The collector listener requests a client certificate in the TLS handshake
and verifies it in the handler (`collectorAuth`) against the CA set in
force, read from the data directory by `pki.Authority` and reloaded every
10 seconds: the active CA, plus the previous CA during a rotation. Doing
it there rather than in the handshake lets a rotation take effect without a
restart, applies to resumed TLS sessions too, and lets the server tell a
collector whose certificate comes from a retired CA to enrol again. The
handshake still proves possession of the key.

### Rotation of the internal CA

`admin ca rotate` creates a new active CA; the old one becomes the previous
CA. During the transition both are trusted for client certificates, every
certificate is issued by the new one, and the server certificate stays with
the previous one, so that collectors that do not trust the new CA yet can
still authenticate the server. `PollJobsResponse` carries the CA bundle
(`ca_bundle_pem`), which the collector stores as its server-managed trust
anchors, and `renew_certificate` when the call used a previous-CA
certificate; `PollJobsRequest.trusted_ca_sha256` reports what the
collector trusts, stored with the CA of its certificate in `collectors`
(migration 0014) for `admin ca status`. `admin ca finish` retires the
previous CA once every collector has moved; the server certificate then
moves to the new CA. `admin ca rotate --revoke-old` retires every existing
CA at once (emergency); collectors then enrol again. Procedures:
[operations.md](operations.md#rotating-the-internal-ca).

### User authentication (plain HTTP endpoints on the user API)

| Endpoint | Body | Result |
|---|---|---|
| `POST /auth/login` | `{"username","password"}` | `204`, sets `__Host-scanit_session` (HttpOnly, Secure, SameSite=Strict) |
| `POST /auth/logout` | none | `204`; for a single sign-on session, or a browser waiting for approval, whose provider advertises an `end_session_endpoint`, `200 {"end_session_url"}` (RP-initiated logout, the UI goes there). Also clears the pending cookie |
| `GET /auth/me` | none | `{"subject","email","role","kind","display_name","must_change_password"}` or `401` (also for an account waiting for approval: it has no session) |
| `GET /auth/config` | none | Public: `{"sso","sso_name","local_login"}` (`local_login` is `all` or `admins`), plus `"sso_pending": {"name","display_name"}` for a browser holding the pending cookie (app mode) |
| `GET /auth/oidc/start?return=<path>` | none | Single sign-on only (else `404`): sets the flow cookie `__Host-scanit_sso` (HttpOnly, Secure, SameSite=Lax, 10 minutes) and redirects to the identity provider |
| `GET /auth/oidc/callback` | none | Clears the flow cookie, verifies the answer, sets the same session cookie as a password login and redirects (`303`) to the return path; on failure to `/?sso_error=<code>`. In app mode, an account waiting for approval gets **no session**: `303` to `/?sso_pending=1` with `__Host-scanit_sso_pending` (HttpOnly, Secure, SameSite=Strict, 30 minutes), which holds only the name and display name the provider gave, for that page |

State-changing requests (AdminService, ChangeService, MaintenanceService,
UserService, RetentionService, `/auth/login`, `/auth/logout`) must carry the header `X-Scanit-Csrf: 1`; the
server rejects them otherwise. The two single sign-on endpoints are top-level
browser navigations (GET) and are protected by the state, nonce and PKCE
verifier bound to the flow cookie instead.

**Accounts.** A *local* account (`local:<name>`) has an argon2id password.
A *single sign-on* account (`oidc:<name>`) is identified by the issuer and
`sub` claim of its ID tokens, never by its name, and has no password. Single
sign-on is OpenID Connect, authorization code flow with PKCE (S256), state
and nonce, against one issuer found by discovery, for a confidential client
(`internal/server/sso`, on `github.com/coreos/go-oidc/v3` and
`golang.org/x/oauth2`). The ID token is verified for signature (RSA, ECDSA
or EdDSA only), issuer, audience, `azp`, expiry and nonce. The account is
created at its first sign-in. Its role depends on `--oidc-role-source`:

- `app` (default): roles are scanit's. A new account has **no role**
  (`users.role` is NULL, migration 0016) and waits for approval: it gets no
  session, and session lookup refuses any session of a role-less account
  anyway, so a pending account never passes the RPC interceptor (NULL also
  fails every role comparison). An admin approves it by giving it a role
  (`UpdateUser`), or rejects it by disabling it. Sign-ins refresh the name
  and e-mail only; the role changes through `UpdateUser` or `scanit-server
  admin set-role`, with the same session revocation and last-admin rules as
  local accounts. A configured claim (`--oidc-role-claim`) is read only by
  the optional entry gate `--oidc-allowed-groups`: outside it, the sign-in
  is refused, no account is created, and an existing account loses its
  sessions. At most `--oidc-max-pending` (default 500) accounts wait at
  once; rejected ones do not count. In claim mode, a withdrawn role is
  cleared (NULL), so a later switch to app mode cannot give it back.
- `claim`: the claim (a string or a list) maps to a role through
  `--oidc-role-map`; the highest match wins; without a match the sign-in is
  refused unless `--oidc-default-role` is `viewer` or `operator` (never
  `admin`). The role is re-evaluated at every sign-in, and a change ends the
  account's other sessions.

An account disabled in scanit is refused whatever the provider says. With
`--local-login-admins-only`, password sign-in is refused to local accounts
that are not admins (the local admin is the break-glass account). A session
whose password is a one-time password set by an admin may call nothing but
`ChangeMyPassword` until it is changed.

Roles: `viewer` (read), `operator` (jobs, merges, triage), `admin`
(everything, users included).

| AdminService RPC | Minimum role |
|---|---|
| `ListCollectors`, `ListJobs` | viewer |
| `CreateJob`, `MergeDevices`, `SplitDevice`, `ListMergeCandidates`, `DismissMergeCandidate`, `UndoMerge`, `ListQuarantinedSightings`, `ResolveQuarantinedSighting` | operator |
| `CreateSite`, `UpsertZone`, `CreateEnrolmentToken`, `RevokeCollector` | admin |

| UserService RPC (`proto/scanit/v1/users.proto`) | Minimum role |
|---|---|
| `ChangeMyPassword` (the caller's own password, local accounts; needs the current password) | viewer |
| `ListUsers`, `CreateUser`, `UpdateUser`, `ResetPassword`, `RevokeUserSessions`, `DeleteUser` | admin |

Every UserService call is audited like AdminService calls. An admin can
never demote, disable, delete or reset the password of their own account,
nor demote, disable or delete the last active admin. A role change, a
disable or a password reset ends the account's sessions and forgets its
known browsers. The name and e-mail of a single sign-on account come from
the provider. Its role is managed in scanit in app mode (`UpdateUser` with a
role approves a pending account; `UserAccount.pending`,
`ListUsersResponse.oidc_role_source`), and comes from the provider in claim
mode, where only its disabled state is managed in scanit.

| ChangeService RPC (`proto/scanit/v1/changes.proto`) | Minimum role |
|---|---|
| `ListChanges`, `CountChanges`, `ListChangeExpectations` | viewer |
| `MarkChangesSeen` (the caller's own cursor only) | viewer |
| `TriageChanges` (audited), `UpsertChangeExpectation`, `DeleteChangeExpectation` | operator |

ChangeService is separate from QueryService, which stays read-only, because
`MarkChangesSeen` is a per-user write any role may make. The expectation
RPCs answer `Unimplemented` until phase 4 of
[design/change-history.md](design/change-history.md).

| MaintenanceService RPC (`proto/scanit/v1/maintenance.proto`) | Minimum role |
|---|---|
| `ListMaintenanceWindows` | viewer |
| `UpsertMaintenanceWindow`, `DeleteMaintenanceWindow`, `SetZoneWindowRequirement` (all audited, like AdminService) | admin |

| RetentionService RPC (`proto/scanit/v1/retention.proto`) | Minimum role |
|---|---|
| `ListRetention` (read-only, audited like AdminService reads) | admin |

Retention periods are changed, and one collector's data or one device
purged, with `scanit-server admin retention` and `admin purge` on the
server host (audited with the actor `cli`), not through the API.

Every RPC denies by default; a role is granted explicitly per method.

## Core rules

1. **Observations are evidence, devices are conclusions.** Every sighting is
   stored raw; devices, links and conversations are derived. Merges are
   recorded and reversible.
2. **Identifier strength.** agent id and serial are strong, MAC is good, FQDN,
   hostname and IP are weak. Weak identifiers are scoped to a zone, so the
   same IP in two OT cells is two devices. A device known only by weak
   identifiers is `provisional`.
3. **One edge per fact.** Physical links and conversations are deduplicated on
   their natural key and carry first seen, last seen and sources. Edge types
   are never mixed: "cabled to", "talked to" and "allowed by firewall" are
   different facts.
4. **Provenance everywhere.** Each attribute value keeps its source and a
   confidence; conflicting values coexist and the best one is shown.
5. **No raw traffic.** Collectors aggregate flows into time buckets. Packet
   payloads and raw flow records never leave the collector and are never
   stored.
6. **OT safety first.** A zone marked `passive_only` can never be the target
   of an active job. The server refuses to create such a job and the collector
   independently refuses to run it. Active scanning is opt-in per subnet,
   rate limited. The collector's local policy file can only tighten what the
   server allows, and a collector with no local policy file runs no active
   job at all: a compromised server alone can never start a scan. In a zone
   that requires one (OT by default), an active job is created, handed out
   and run only inside a maintenance window, checked by both sides.
7. **Outbound only.** Collectors dial the server. Nothing listens inside a
   monitored zone except explicit receivers (flow export, SNMP traps).
8. **Offline is first class.** Every adapter accepts a file as input, and a
   collector can write a bundle to disk for sites with no route to the server.
9. **Privacy by default.** Process arguments and user names are not collected
   unless a policy switch enables them. Retention is configured per data class
   and enforced.

## Security baseline

- Collector identity: key generated on the collector, CSR signed by the
  server's internal CA at enrolment with a one-time, short-lived token. Only a
  hash of the token is stored. Certificates are verified against the CA set
  in force and checked against the `collectors` table on every call, so
  revocation and a CA rotation take effect at once. The CA can be rotated,
  planned or in an emergency (above).
- Secrets (SNMP communities, credentials) live on the collector and are
  referenced by name in jobs; they never transit the server or the database.
- All input from collectors and from scanned devices is untrusted: validate,
  bound sizes, never interpolate into SQL or shell.
- Engines are run with an argument vector, never through a shell.
- Every admin action is written to `audit_log`.
- Least privilege at run time: non-root where possible, hardened systemd
  units, minimal container images.

## Repository layout and ownership

| Path | Owner |
|---|---|
| `proto/`, `gen/`, `db/migrations/0001_init.sql`, `flake.nix`, `Makefile` | Product lead; changes go through review |
| `cmd/scanit-server/`, `internal/server/`, `internal/filter/`, `db/migrations/0002+`, `db/queries/` | Server team |
| `cmd/scanit-collector/`, `internal/collector/` | Collector team |
| `ui/` | UI team |
| `docs/` (except this file), `deploy/`, `.github/`, root community files | Security and open-source team |

## Conventions

- Go: standard library first, small dependencies, no frameworks. `log/slog`
  for logs, `context` everywhere, errors wrapped with `%w`, table-driven
  tests, no global state. `CGO_ENABLED=0` so binaries are static.
- Tooling runs in the Nix dev shell: `nix develop -c make test`.
- A throwaway database for tests: `scripts/dev-pg.sh start <port> <dir>`.
- Tests use recorded real-world fixtures (`testdata/`) for every adapter.
- Module path `scanit.local/scanit` is a placeholder until the project has a
  public home.

## Roadmap

| Phase | Delivers |
|---|---|
| 0 | Contract, schema, toolchain, enrolment |
| 1 | `scan`, `netgear`, `import` collection; identity merge; device list and graph |
| 2 | Flow receiver; internal and internet edges; external enrichment; time slider |
| 3 | Passive OT sensor (Zeek + ICSNPP); Purdue zones |
| 4 | Host agent: processes, software, process-level edges |
| 5 | Third-party access: VPN and firewall logs, remote-tool detection |
| 6 | Query language polish, saved views, change diff, review queue |
| 7 | Scale: queue between ingest and merge, multi-site |
| Later | Vulnerability matching |
