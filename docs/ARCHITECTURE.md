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
| User API | `:8080` | Session cookie | `scanit.v1.QueryService`, `scanit.v1.AdminService`, `scanit.v1.ChangeService`, `scanit.v1.MaintenanceService`, `/auth/*`, optionally the UI files |

The collector API terminates mTLS itself and must never sit behind a proxy
that terminates TLS, because the client certificate is the collector's
identity. The user API must always be reached over TLS: either the server is
given a certificate, or a reverse proxy on the same host terminates TLS and
the server listens on loopback only. The session cookie is `Secure`, so plain
HTTP does not work beyond local development.

### User authentication (plain HTTP endpoints on the user API)

| Endpoint | Body | Result |
|---|---|---|
| `POST /auth/login` | `{"username","password"}` | `204`, sets `__Host-scanit_session` (HttpOnly, Secure, SameSite=Strict) |
| `POST /auth/logout` | none | `204` |
| `GET /auth/me` | none | `{"subject","email","role"}` or `401` |

State-changing requests (AdminService, ChangeService, MaintenanceService, `/auth/login`,
`/auth/logout`) must carry the header `X-Scanit-Csrf: 1`; the server
rejects them otherwise. Roles: `viewer` (read), `operator` (jobs, merges),
`admin` (everything). OIDC is planned and will sit beside local accounts.

| AdminService RPC | Minimum role |
|---|---|
| `ListCollectors`, `ListJobs` | viewer |
| `CreateJob`, `MergeDevices`, `SplitDevice`, `ListMergeCandidates`, `DismissMergeCandidate`, `UndoMerge`, `ListQuarantinedSightings`, `ResolveQuarantinedSighting` | operator |
| `CreateSite`, `UpsertZone`, `CreateEnrolmentToken`, `RevokeCollector` | admin |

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
  hash of the token is stored. Certificates are checked against the
  `collectors` table on every call, so revocation is immediate.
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
