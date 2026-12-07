# Threat model

Scope: scanit as designed in [ARCHITECTURE.md](ARCHITECTURE.md), the contract
in `proto/scanit/v1/` and the schema in `db/migrations/0001_init.sql`, for
roadmap phases 0 and 1. Later phases are covered where the contract already
defines their data (flows, processes); those parts are marked planned.

The model was written before the code. The first milestone, and since then
the flow receiver of phase 2, have been reviewed against it: see
[Code review status](#code-review-status) for what holds and what is open.
Status columns in the tables below describe the
design; the review section is the authority on the code.

## How to read the status column

| Status | Meaning |
|---|---|
| Design | The architecture document, the contract or the schema already mandates it. The code must still implement it. |
| Required | Not written down elsewhere. The owning team must implement it. Listed again under [Security requirements](#security-requirements). |
| Proposed | Needs a change to the contract, the schema or the architecture document. Listed under [Proposed changes](#proposed-changes). |
| Operator | The person deploying scanit must do it. Documented in [deployment.md](deployment.md). |
| Planned | Belongs to a later roadmap phase. |

## Assets

| # | Asset | Why it matters |
|---|---|---|
| A1 | Availability and integrity of the monitored OT process | A scan or a malformed packet can stop a PLC. This is a safety asset and ranks first. |
| A2 | The inventory: devices, services and versions, firmware, cabling, conversations, third-party access paths | It is a ready-made map for an attacker: targets, weak points and routes into OT. |
| A3 | Integrity of the inventory | Operators make decisions from it. A poisoned map hides a rogue device or sends a team to the wrong place. |
| A4 | Collector identity: private key and certificate | Lets its holder push observations and receive jobs for a zone. |
| A5 | Collector-held secrets: SNMP communities, SNMPv3 keys, later host credentials | Give read access, sometimes write access, to network equipment. |
| A6 | Enrolment tokens | A valid token creates a new trusted collector. |
| A7 | Server CA private key | Signs collector certificates and the server's own certificates; its holder can mint collector identities (with database write access, DB-4) and impersonate the server to collectors. Kept in the data directory with mode 0600, never logged. Rotated with `admin ca rotate`: planned, with a transition during which the previous CA stays trusted, or in an emergency (`--revoke-old`), retiring it at once (COL-23, COL-24). Retired keys are deleted unless `--archive-old-key`. |
| A8 | User accounts, password hashes, sessions | Access to A2 and, for operators and admins, the ability to start scans. |
| A9 | Audit log and merge decisions | The record of who did what. Needed for investigation and for undoing merges. |
| A10 | Personal data inside the inventory | User names, host names with people's names, per-workstation domains. See [privacy.md](privacy.md). |
| A11 | Release artefacts and the build pipeline | Compromise reaches every installation, with a collector's privileges inside OT zones. |

## Actors

| Actor | Position | Capability assumed |
|---|---|---|
| Hostile or compromised device | On a scanned or monitored network | Controls every byte it returns: banners, SNMP values, LLDP and CDP frames, DNS names, TLS server names. Can be a device the attacker plugged in. |
| Network attacker in a zone | Same segment as a collector | Can sniff, spoof and inject, for example SNMP replies, LLDP frames, later flow export packets. |
| Network attacker between collector and server | On the path through the DMZ | Can observe, block, replay and attempt to intercept TLS. |
| Compromised collector | Holds a valid key and certificate | Can call every `CollectorService` RPC as that collector. |
| Holder of a stolen enrolment token | Anywhere with a route to the collector API | Can attempt to enrol once before the token expires. |
| External attacker on the user API | Reaches the user API or lures a logged-in user | Password guessing, CSRF, XSS payload delivery through device strings. |
| Authenticated user exceeding their role | `viewer` or `operator` | Tries admin actions, tries to see data outside their need. |
| Malicious or mistaken admin | `admin`, or `operator` for jobs | Can create jobs, zones, tokens; can merge and split devices. |
| Attacker on the server host or database | Code execution on the server, or database credentials | Full read and write of the inventory; can issue jobs and policies to collectors. |
| Supply-chain attacker | A dependency, a GitHub Action, a container base image, a release artefact, an engine binary | Runs code at build time or at run time on servers and collectors. |

Out of scope: an attacker with root on a collector host before scanit is
installed, physical attacks on devices, and vulnerabilities inside the engines
themselves (reported upstream, see [SECURITY.md](../SECURITY.md)).

## Trust boundaries

```text
        zone (IT or OT)                 |        IT / industrial DMZ          | operator
                                        |                                     |
 [devices] ==B1==> [collector] ==B2=====|==> [server] ==B4==> [PostgreSQL]    |
              ^        |  ^             |        ^                            |
              |     [engines]           |        +=======B3===================|== [browser]
     packets only if    |  [local policy,                                     |      B5
     policy allows      |   credentials, key, spool]                          |
                                                                              |
 B6: source, dependencies, CI, release artefacts, engine binaries -> every box
```

| # | Boundary | Direction of trust |
|---|---|---|
| B1 | Scanned or observed devices to collector | Devices are untrusted. The collector must also not harm them. |
| B2 | Collector to server | The server does not trust a collector beyond its own site and zone. The collector does not trust the server to set safety limits. |
| B3 | Browser to server | The server trusts nothing from the browser except a valid session with a role. |
| B4 | Server to database | The database trusts the server role. Everything in it that came from B1 or B2 stays untrusted data. |
| B5 | Operator workstation | Holds sessions, displayed tokens and exported files. |
| B6 | Supply chain | Everything that becomes code or a binary on a server or collector. |

## Data flows

1. **Enrolment.** An admin calls `CreateEnrolmentToken` for a site and zone.
   The server stores a SHA-256 hash and shows the token once. The operator
   carries it to the collector host. The collector generates a key, sends
   `Enroll` (token, name, CSR, declared modes) over TLS without a client
   certificate, and receives a certificate, the CA and its site and zone.
2. **Polling.** The collector calls `PollJobs` over mTLS. The server returns
   pending jobs and the zone `Policy` (passive-only flag, allowed and denied
   CIDRs, packet rate, privacy switches).
3. **Collection.** The collector merges the server policy with its local
   policy file, refuses or runs each job, starts an engine (nmap as a child
   process, SNMP from Go code), or reads a file. Engine output and device
   replies are parsed into `Observation` messages.
4. **Push.** `PushObservations` sends a batch with a client-generated
   `batch_id`. `ReportJob` sends status, an error string and counters.
5. **Ingest and merge.** The server stores each sighting in `observations`
   (JSON payload), resolves identifiers to devices, merges or creates devices,
   and updates attributes, interfaces, services, links and conversations.
   Merges go to `merge_decisions`.
6. **Query.** The browser logs in at `/auth/login`, receives the
   `__Host-scanit_session` cookie, and calls `QueryService` and `AdminService`. Free
   text reaches the server in `filter`, `order_by`, `query` and `page_token`.
7. **Display and export.** The UI renders device-supplied strings in lists,
   the graph and detail panes. Any export (CSV, image) is produced from the
   same data.
8. **Retention.** A server task deletes data older than the `retention`
   table allows.

No flow goes from the server towards a collector or a device. Secrets used by
engines never appear in flows 2 to 8: jobs carry a credential name only.

## STRIDE by boundary

Letters: **S**poofing, **T**ampering, **R**epudiation, **I**nformation
disclosure, **D**enial of service, **E**levation of privilege.

### B1: devices to collector

| ID | STRIDE | Threat | Mitigation | Status |
|---|---|---|---|---|
| DEV-1 | T, E | A device returns a banner, SNMP `sysDescr`, LLDP system name or DNS name crafted as SQL (`'; drop table devices; --`). It reaches a query through an attribute value, the search index or a filter. | Parameterised queries only, including `jsonb` and `tsvector` input. No string-built SQL anywhere. | Design |
| DEV-2 | T | The same strings carry HTML or SVG (`<img src=x onerror=...>`) and execute in an admin's browser when shown in the device list, a graph label or a tooltip. | UI renders device strings as text nodes only. Strict Content-Security-Policy without inline script. Server strips control characters. | Required |
| DEV-3 | T | Strings beginning with `=`, `+`, `-` or `@` become formulas when an export is opened in a spreadsheet (CSV injection). | Every exported cell that starts with one of those characters, or with tab or carriage return, is prefixed with `'`. All cells are quoted. | Required |
| DEV-4 | T, R | Strings contain newlines or terminal escape sequences to forge log lines or attack a terminal that displays logs. | `slog` with device data in attributes, never in the message or a format string. JSON handler in production. | Required |
| DEV-5 | D | Oversized or endless responses: a multi-megabyte banner, an SNMP agent that returns non-increasing OIDs so a walk never ends, an nmap XML with millions of ports. | Collector bounds every string (banner 512 bytes per the contract, others capped), every list, total walk size, and engine run time. SNMP walk stops on a non-increasing OID. | Required |
| DEV-6 | E | Crafted replies exploit a parser: the SNMP BER decoder, the nmap XML reader, a CSV or config-file importer. | Memory-safe Go parsers, fuzz tests seeded with fixtures, `govulncheck`. Collector runs without privileges and inside a systemd sandbox, so a parser bug does not give root in the zone. | Required |
| DEV-7 | E | nmap itself is exploited by a crafted reply while it holds `CAP_NET_RAW`. | The capability is absent by default and added by an explicit drop-in. No other capability. Sandbox limits the file system and system calls. Keep nmap patched. | Design, Operator |
| DEV-8 | S, T | A device on the segment sends forged LLDP or CDP frames to a switch, or poisons ARP and MAC tables, to invent links or to make itself look like another device. | Links keep their source and kind; `mac_table` and `inferred` links are shown as weaker than `lldp`. MAC is "good", not "strong", for merging. A forged identity produces a conflict that is recorded, not a silent overwrite. | Design |
| DEV-9 | S, T | A device claims the serial number of another device through SNMP to trigger a merge of two real devices. | Auto-merge never joins two existing non-provisional devices on a single sighting; it queues a review. Merges are recorded and reversible. | Required |
| DEV-10 | I | SNMP v1/v2c communities cross the zone in clear text when the collector walks a device. A network attacker in the zone captures them. | Prefer SNMPv3 with authentication and privacy. Use a read-only community dedicated to scanit. Documented for operators. | Operator |
| DEV-11 | D (to devices) | The collector's own traffic disturbs a fragile device. | See [B2 jobs and policy](#b2-collector-to-server) and [ot-safety.md](ot-safety.md). | Design |
| DEV-12 | S, T | Forged flow export or SNMP trap packets sent to a receiver port (UDP, spoofable). | The flow receiver drops datagrams from addresses outside `--flow-exporters`, listens only where configured and warns on a wildcard address. The allow-list is not authentication: the listener belongs on a management network that only exporters reach. Template caches are bounded (but see F-24). | Design (flow receiver, passive sensor: listening only, capture interface without an address); SNMP traps not implemented |

### B2: collector to server

| ID | STRIDE | Threat | Mitigation | Status |
|---|---|---|---|---|
| COL-1 | S | A stolen enrolment token is used to enrol a rogue collector. It then receives the zone policy and pushes forged observations. | One-time token, short life (default 1 hour, maximum 24 hours), bound to a site and zone, stored as a hash, consumed in one atomic statement. Every enrolment is audited with the certificate fingerprint. The legitimate enrolment then fails, which is the detection signal. | Design |
| COL-2 | S, I | An attacker intercepts the first connection. `Enroll` runs before the collector holds the CA, so a collector that accepts any server certificate hands the token to the attacker. | The collector verifies the server on first contact: system trust store, or a CA fingerprint supplied with the token. Never skip verification. | Required |
| COL-3 | S, D | Token guessing or flooding on the only unauthenticated RPC. | Tokens carry at least 128 bits of entropy from `crypto/rand`. Lookup by hash. Rate limit and small body limit on `Enroll`. | Required |
| COL-4 | E | A crafted CSR obtains more than a client identity: a CA certificate, a server certificate, another collector's name, a long validity. | The server takes only the public key from the CSR. It sets subject, serial, validity, key usage and `clientAuth` itself. It rejects weak keys. | Required |
| COL-5 | S | A stolen collector key and certificate are used from another host. | Key stays on the collector with file mode 0600 in the service's private state directory. The certificate fingerprint is checked against `collectors` on every call, so `RevokeCollector` is immediate. The server logs the peer address so a change is visible. | Design; detection Required |
| COL-6 | T | A compromised collector pushes forged sightings to poison the map: fake devices, fake links, fake conversations, wrong attributes. | Every observation keeps `collector_id` and source. Conflicting values coexist with provenance instead of overwriting. Per-collector volume limits. Poisoned evidence can be found by collector and time range. | Design; limits Required |
| COL-7 | T, E | A compromised collector sets `Observation.zone` to another zone, or uses identifiers from another site, to write into parts of the map it has no business in. | The server derives the site from the certificate. It accepts a `zone` only if it is the collector's own zone or one that collector was explicitly allowed to report for. | Required; allow-list Proposed |
| COL-8 | T | Forged strong identifiers trigger merges: one sighting lists the serial of device A and the MAC of device B, or claims an `agent_id` that belongs to another host. | Same rule as DEV-9. `agent_id` is accepted only from a collector enrolled in agent mode and is bound to that collector. Merges by `auto` are recorded with the triggering observation and can be undone. | Required |
| COL-9 | E | A collector declares modes it was not meant to have (`modes` is self-declared in `EnrollRequest` and `PollJobsRequest`) and receives jobs for them. | Modes are fixed by the admin when the token is created; agent mode only when the token lists it. The server does not yet check observation sources against modes (F-28). | Adopted (contract round 2) |
| COL-10 | T, D | Out-of-range values: timestamps far in the future (pinning `last_seen`, escaping retention, creating `flow_stats` rows in distant buckets), `uint64` counters above the `bigint` range, NUL bytes that PostgreSQL text and `jsonb` reject, ports above 65535. | The server validates every field: clamp `observed_at` and `bucket_start` to a window around the receive time, clamp counters, reject NUL and invalid UTF-8, re-apply all length caps. A bad observation is rejected alone; the batch continues. | Required |
| COL-11 | D | Flooding: huge batches, unlimited attribute keys per device ("unknown keys are stored as-is"), millions of provisional devices. | Request body limit, observations per batch, attributes and services per device, per-collector rate limit, HTTP server timeouts. | Required |
| COL-12 | T | A collector reports on or attaches observations to a job that belongs to another collector, or replays another collector's `batch_id` to suppress its data. | `ReportJob` and `job_id` are accepted only when `jobs.collector_id` matches the caller. Idempotency is scoped to the collector. | Required; key change Proposed |
| COL-13 | R | A collector denies having sent data, or an operator cannot tell which collector produced a wrong fact. | `observations.collector_id`, `ingest_batches`, per-fact source. | Design |
| COL-14 | I | The collector API leaks data: a collector reads other zones' policy or jobs, or reaches `QueryService` or `AdminService` on the collector listener. | The collector listener serves `CollectorService` only. `PollJobs` returns only the caller's jobs and its own zone policy. | Design |
| COL-15 | S | A reverse proxy terminates TLS in front of the collector API and the server trusts a header for the client identity. | The server terminates mTLS itself. No identity is ever taken from a header. | Required |
| COL-16 | T, D (to devices) | **Server as a pivot into OT.** An attacker who controls the server, or its database, tries to reach OT through the collectors. | The server never opens a connection into a zone; collectors dial out. The job vocabulary is closed: three kinds, no command, no script, no file transfer, no update channel. The collector validates every job as hostile input and applies its local policy, which the server cannot loosen. Without a local policy file a collector runs no active job. | Design; fail-closed default Required |
| COL-17 | T, E | Argument injection through a job: a target such as `-iL/etc/passwd` or `--script=...`, a `ports` string with extra options, a `credential_ref` such as `../../etc/shadow`. | Targets must parse as IP addresses or CIDRs; no host names. `ports` must match a strict grammar. `credential_ref` must match `[a-z0-9_-]{1,64}`. Checked by the server and again by the collector. Engines get an argument vector with `--` handling where the engine supports it. | Required |
| COL-18 | D (to devices) | **A malicious or mistaken admin job scans an OT cell.** | The server refuses a job when any target overlaps a `passive_only` zone of the site, or lies outside the subnets opted in for active scanning. It re-checks when the job is handed out. The collector refuses again (`JOB_STATUS_REJECTED`). Rate cap from policy. Every job is audited with its creator. | Design |
| COL-19 | D (to devices) | The address check is bypassed: the OT zone has no CIDRs recorded, targets are host names that resolve into OT, IPv4-mapped IPv6 forms, or a zone is switched to passive-only after the job was queued. | A collector whose own zone is passive-only refuses every active job whatever the targets. Literal addresses only, normalised before comparison. The collector checks the current policy at start time, not the policy at creation time. The UI warns when a passive-only zone has no CIDRs. | Required |
| COL-20 | D (to devices) | Intrusive options within an allowed scan: OS detection, service detection, timing template 5. | Service and OS detection need a switch on the zone **and** in the local policy; timing and rate are capped by both, with hard maxima. | Adopted (round 3) |
| COL-22 | D (to devices) | An active job runs in an OT zone outside the time agreed with the plant: created outside a window, still running when the window closes, or sent by a compromised server with invented windows. | Zones that require a window (OT by default): the server refuses to create and to hand out the job outside an open window; the collector refuses to start it outside the windows it received and cancels it at the window end, with a two-minute margin at both ends for clock skew. The local policy file can list `active_windows` that the server cannot widen (intersection). Window and requirement changes are admin-only and audited. Both sides depend on their clocks (NTP). | Adopted (maintenance windows; not yet reviewed) |
| COL-21 | I | An offline bundle written to disk or removable media is read or altered in transit. | Bundles are treated as untrusted on import. Signing and encryption of bundles. | Planned |
| COL-23 | S, T | **Planned CA rotation as an attack path.** A party that can answer as the server pushes a rogue CA bundle (`PollJobsResponse.ca_bundle_pem`) that collectors keep as a trust anchor, or a rotation half done leaves collectors trusting nothing, or the server trusting a CA it should not. | The bundle is only accepted over a connection the collector authenticated with its current anchors, so it gives nothing to a party that could not already impersonate the server; it must hold one to eight valid self-signed CA certificates, otherwise it is ignored whole; it replaces only the anchors the server gave before (a `--ca` anchor stays). The server certificate stays with the previous CA until finish, so a collector never loses the server. CA files change under a directory lock with a commit point and are completed by the next command or start after a crash; the server reloads them under a shared lock. `admin ca finish` refuses while a collector with a valid certificate has not moved. Every rotation is audited. | Adopted (CA rotation; not yet reviewed) |
| COL-24 | S, E | **Compromise of the CA key (A7).** The holder mints collector certificates, impersonates the server to collectors, and could push a rogue bundle through COL-23. | Emergency rotation: `admin ca rotate --revoke-old` retires every existing CA at once (verification happens per request in the handler against the reloaded CA set, so also resumed TLS sessions lose access within 10 seconds); every collector enrols again with a new token and the new fingerprint, compared out of band, which rewrites its trust store from scratch instead of trusting the server's word. A certificate of a retired CA is refused with an instruction to enrol again. | Adopted (CA rotation; not yet reviewed) |

### B3: browser to server

| ID | STRIDE | Threat | Mitigation | Status |
|---|---|---|---|---|
| WEB-1 | S | Password guessing or credential stuffing on `/auth/login`. | argon2id hashes. Per-account and per-address throttling. Identical response and timing for unknown user and wrong password. No default account or password; the first admin is created by a local command. | Design (hash); rest Required |
| WEB-2 | S | Session theft: cookie read by script, sent over plain HTTP, guessed, fixed before login, or still valid after logout or role change. | `HttpOnly`, `Secure`, `SameSite=Strict`. 256-bit random identifier, stored hashed server side, rotated at login, destroyed at logout, idle and absolute timeouts, invalidated when the role changes. TLS in front of the user API. | Design (cookie flags); rest Required |
| WEB-3 | T | CSRF: a hostile page makes the browser call `AdminService.CreateJob`. | State-changing requests need `X-Scanit-Csrf: 1`, which a cross-origin page cannot set without a CORS preflight. No permissive CORS. Connect accepts only its own content types. `SameSite=Strict`. The header is also required on `/auth/login` and `/auth/logout`. | Design |
| WEB-4 | E | Missing or wrong role checks. The contract comment says `AdminService` requires `admin`; the architecture gives jobs and merges to `operator`. | One explicit role table per RPC, deny by default, tested for every RPC and role. See [Proposed changes](#proposed-changes). | Required |
| WEB-5 | T, E | SQL injection through user input: the filter language, `order_by` (a column list in a string), `Search.query`, `page_token`. | The filter compiles to a parameterised query from a fixed set of columns. `order_by` is matched against an allow-list. Search uses a function that takes plain text, not raw `tsquery` syntax. `page_token` is opaque and validated. | Required |
| WEB-6 | T | Stored XSS from device strings (DEV-2), or reflected through search. | As DEV-2. Response headers: CSP, `X-Content-Type-Options: nosniff`, `frame-ancestors 'none'`, `Referrer-Policy: no-referrer`. | Required |
| WEB-7 | D | Expensive queries: a graph of the whole site, an unbounded time window, a huge page size. | `max_nodes` and `page_size` caps from the contract are enforced server side. Statement timeout on query connections. Per-session concurrency limit. | Design (caps); rest Required |
| WEB-8 | R | An admin denies creating a job, a token or a merge. | Every `AdminService` call writes `audit_log` with actor, action, target and detail, in the same transaction as the change. | Design |
| WEB-9 | I | A user sees more than their role needs: a `viewer` reads process user names or per-workstation domains. | Role gating of sensitive fields on workstation and mobile devices (processes, conversation processes and domains, the `domain:` filter). External endpoint domains still reach viewers (F-22). | Partly implemented (see [privacy.md](privacy.md)) |
| WEB-10 | I | Enrolment token exposure: returned once by `CreateEnrolmentToken`, then copied through chat, e-mail or a ticket. | Short life, one use, bound to a zone. The response is never logged or cached. Operator guidance to transfer it out of band and to check the new collector's fingerprint. | Design, Operator |
| WEB-11 | I | Verbose errors reveal SQL, file paths or stack traces. | Generic errors to clients, detail in server logs only. | Required |
| WEB-12 | S | Single sign-on login CSRF or code injection: an attacker makes the victim's browser complete the attacker's sign-in (or replays an intercepted code), so the victim works in the attacker's account or the attacker gets the victim's session. | `state`, `nonce` and the PKCE (S256) verifier are 256-bit random values kept in the flow cookie `__Host-scanit_sso` of the browser that started the sign-in; the callback compares `state` in constant time, the token endpoint checks the verifier, the ID token must carry the nonce. The flow cookie is single use (cleared by every callback) and lives 10 minutes. Tested: `api.TestSSORefusals` (forged state, no flow cookie, another browser's callback URL), `sso.TestFinish` (wrong verifier, replayed code). | Implemented |
| WEB-13 | S | Forged, replayed or misdirected ID token: unsigned (`alg: none`), signed with the client secret (HS256) or an unknown key, issued by another issuer or for another client, expired. | go-oidc verifies the signature against the provider's keys from discovery (https only), with an allow-list of RSA, ECDSA and EdDSA algorithms; issuer, audience (`aud` contains the client id; with several audiences or any `azp`, `azp` must be the client id), expiry and nonce are checked. Tested one by one in `sso.TestFinish` and end to end (wrong audience, expired, bad nonce) in `api.TestSSORefusals`. | Implemented |
| WEB-14 | E | Privilege granted by the identity provider (claim mode): a broad or forgeable claim maps to `admin`, a person who left keeps access, a default role gives everyone access. | App mode (the default since the role source exists) takes no role from the provider at all (WEB-20). Claim mode: explicit `--oidc-role-map` from claim values to roles, highest match; no match refuses the sign-in (default); a default role can be `viewer` or `operator`, never `admin`. The role is evaluated again at every sign-in and a change revokes the account's sessions and known browsers. An account disabled in scanit is refused whatever the provider says. Residual: until a session expires (12 hours by default) a person removed at the provider keeps it (no back-channel logout); the provider and its administrators are fully trusted for roles. | Implemented; residual documented |
| WEB-15 | S | Account confusion: two people with the same `preferred_username` or e-mail, a renamed account, a single sign-on name equal to a local account name. | Accounts are found by issuer and `sub` only; the name only names a new account (`oidc:<name>`, suffixed with a hash of the identity when taken). Local accounts are `local:<name>` and are never linked to a single sign-on identity; a single sign-on account cannot have a password (schema check). Tested: `api.TestSSOFlow`. | Implemented |
| WEB-16 | T | Open redirect through the return path of `/auth/oidc/start`, used for phishing after a genuine sign-in. | Only a path of the application is kept (starts with one `/`, no scheme, host, backslash, control character or encoded `//`, not under `/auth/`), else `/`; it is checked again when read from the flow cookie. Tested: `sso.TestSafeReturn`, `api.TestSSORefusals`. | Implemented |
| WEB-17 | I | The flow cookie is `SameSite=Lax` (the session cookie stays `Strict`): it accompanies cross-site top-level navigations. | Lax is needed because the provider sends the browser back with a cross-site GET, on which a Strict cookie is not sent. The cookie holds no session or token, only the flow values, is `HttpOnly`, `Secure`, `__Host-`, expires in 10 minutes and is useful only with the provider's answer to the same browser. Cross-site subrequests and POSTs still do not carry it. | Implemented |
| WEB-18 | E, D | Abuse of user administration: an admin locks everybody out, two admins remove each other, a stolen session takes the account over or keeps a one-time password usable. | Admin role only (deny by default), CSRF header, every call audited in the change's transaction. No admin may demote, disable, delete or reset themselves, nor the last active admin, under a transaction-level lock (`api.TestUserServiceLastAdminRace`). Role change, disable and reset revoke sessions and known browsers. One-time passwords are random, shown once, stored hashed; until changed the session may call nothing else (server side). Changing one's password needs the current one, with a per-account back-off. Break-glass: `admin create-user` on the server host. | Implemented |
| WEB-19 | D, S | The identity provider is down or its client secret leaks. | The server starts without the provider (discovery retried, at most every 10 s); a local admin remains (`--local-login-admins-only` keeps only admins on passwords). Single sign-on endpoints are rate-limited per client network (30 a minute). The secret is read from a file (systemd credential), never a flag or the environment; a leaked secret alone does not sign anyone in (the provider still authenticates the person) and is rotated at the provider. | Implemented |
| WEB-20 | E, I | App-managed roles (`--oidc-role-source=app`): a person the provider authenticates but nobody approved reaches data, an approved role is silently overwritten by a claim, or the waiting page's cookie is abused. | A first sign-in creates the account with a NULL role (no role can be compared equal to NULL) and issues **no session**; session lookup also refuses any session of a role-less account (defence in depth), so a pending account never passes the RPC interceptor nor `/auth/me`. The waiting page is fed by `__Host-scanit_sso_pending` (HttpOnly, Secure, Strict, 30 minutes): display data only (name, display name), no credential, cleared by sign-out and by any later successful or refused sign-in. Sign-ins never write the role in app mode; only `UpdateUser` (admin, audited, under `UserAdminLock`, last-admin and acting-admin rules) and `admin set-role` on the server host do, and both revoke sessions and known browsers. Making anyone admin (approval or role change) needs an explicit confirmation in the UI; a rejected request cannot get a role while disabled. On a shared browser, a refusal or a waiting outcome ends the session the browser held (another person's), so the waiting page never sits on top of a live session. Tested: `api.TestSSOAppFirstSignInIsPending`, `TestSSOAppPendingSessionReachesNothing` (every procedure), `TestSSOAppApproveAndRoleNeverOverwritten`, `TestSSOAppLastAdminAndRace`, `TestRevPendingKeepsOtherSession`, `TestRevForgedPendingCookie`, `TestSSOAppNoRoleForRejectedRequest`. | Implemented |
| WEB-21 | S, D | App mode entry: anyone the provider authenticates (a provider with open registration) floods the approval queue or the users table, or a person who left the allowed groups keeps access. | Optional `--oidc-allowed-groups` gate checked at every sign-in: outside it the sign-in is refused, no account is created, and an existing account's sessions and known browsers end (audit `oidc-role-withdrawn`). At most `--oidc-max-pending` (default 500, 1 to 100000) requests wait for approval, rejected ones not counted, so rejecting a flood (several at once on the Users page) frees the queue; beyond the bound new requests are refused and audited (`queue-full`), existing accounts unaffected; the single sign-on endpoints keep their per-network rate limit. A rejected request stays as a disabled account, so the person cannot ask again; a deleted one may (documented in the UI). Residual: without a gate, an open provider still fills the queue up to the bound; an open session of someone removed from the groups lasts until it expires or the next sign-in attempt. Tested: `api.TestSSOAppEntryGate`, `TestSSOAppPendingQueueIsBounded`, `TestSSOAppReject`, `TestRevRejectedStillCountAgainstBound`. | Implemented; residual documented |
| WEB-22 | E | Switching the role source on an existing deployment grants or keeps the wrong roles. | claim → app: existing roles are kept and become app-managed; a role the provider withdrew is not among them, because claim mode clears a withdrawn role (the account becomes role-less and must be approved again; the next claim-mode sign-in still maps the claim), so the switch cannot give it back (residual: accounts withdrawn by an earlier version keep their last role until reviewed); a leftover `--oidc-role-map` or `--oidc-default-role` stops the server at start (it would look effective while ignored). app → claim: roles are overwritten from the claim at the next sign-in, as in claim mode, and `--oidc-allowed-groups` is refused. Recovery when no admin is left: `admin set-role` / `admin create-user` on the server host (break-glass: `set-role` keeps the last enabled admin but not the last local admin of `--local-login-admins-only`; documented). Documented in operations.md; tested by `api.TestSSORoleSourceSwitch`, `TestRevClaimToAppResurrectsWithdrawnRole` and the flag tests. | Implemented; residual documented |

### B4: server to database

| ID | STRIDE | Threat | Mitigation | Status |
|---|---|---|---|---|
| DB-1 | I | **The inventory is the target.** Whoever reads the database gets a full map: devices, versions, firmware, open services, cabling, who talks to whom, third-party access paths. | Database reachable only from the server (same host or internal network), not published. TLS with certificate verification when on another host. Disk or volume encryption and encrypted backups. Retention removes old evidence. | Operator; sample files in `deploy/` |
| DB-2 | I | Secrets stored in the database multiply the damage of a leak. | By design the database holds no usable secret: token hashes, argon2id password hashes, certificate fingerprints. SNMP communities and credentials never reach the server. The CA private key is kept on the server's disk, not in the database. | Design; CA key location Required |
| DB-3 | T, E | An attacker with database write access forges jobs to make collectors scan OT, or marks a zone as not passive-only. | The collector's local policy still applies (COL-16). The server role has no DDL rights at run time; migrations use a separate role. | Design; roles Required |
| DB-4 | T | An attacker with database write access inserts a row in `collectors` for a certificate signed by a stolen CA key, or reactivates a revoked collector. | Both the CA key and database write access are needed. Changes to `collectors` are audited. A suspected CA key exposure is answered with the emergency rotation (COL-24). | Design |
| DB-5 | T, R | The audit log is edited or truncated by someone with database access. | The server role may insert and read `audit_log` but not update it; deletion is limited to the retention task. Optional forwarding of audit events to an external log. | Proposed |
| DB-6 | S | The connection string or password leaks through a process listing, an environment dump or a log line. | Secret read from a file (systemd credential, container secret). Never logged. | Required |
| DB-7 | D | Unbounded growth fills the disk: observations, default partitions that never get dropped, attribute keys. | Retention task, time partitions created ahead, ingest limits (COL-11). | Design; partition management Required |
| DB-8 | I | Backups and dumps taken for debugging are copied to less protected places. | Backups are encrypted and access controlled; issue templates tell reporters not to attach real data. | Operator |

### B5: operator workstation

| ID | STRIDE | Threat | Mitigation | Status |
|---|---|---|---|---|
| OPS-1 | I | Exported files (CSV, screenshots of the graph) leave the access-controlled system and stay on disks and in mail. | Exports are an explicit action, limited by role, and audited. Optional pseudonymisation. | Proposed |
| OPS-2 | S, E | Malware or a browser extension on the workstation uses the live session. | Short idle timeout. Re-authentication for dangerous actions (creating an active job, revoking a collector, changing a zone's passive-only flag). | Proposed |
| OPS-3 | I | The UI or the API responses are cached by the browser or an intermediate proxy. | `Cache-Control: no-store` on API responses. | Required |
| OPS-4 | I | Collector credentials and the local policy are edited from a workstation and end up in a repository or a ticket. | `.gitignore` excludes keys and env files. Sample files contain no secret. Credentials are separate files with mode 0600. | Design, Operator |
| OPS-5 | T | A collector host is administered from a compromised IT workstation, which then edits the local policy. | The local policy file is root-owned and read-only to the service. Changes follow the plant's change process. | Operator |

### B6: supply chain

| ID | STRIDE | Threat | Mitigation | Status |
|---|---|---|---|---|
| SUP-1 | T, E | A malicious or hijacked Go module or npm package. | Few dependencies. `go.sum` and the Go checksum database. `pnpm install --frozen-lockfile`. Dependency review and `govulncheck` in CI. Update pull requests reviewed like code. | Design; CI configured, not yet run |
| SUP-2 | T | The dev shell sets `GOFLAGS=-mod=mod`, so a build may change `go.mod` and `go.sum` silently. | CI builds with `-mod=readonly` and fails when either file changes. The dev shell now sets `GOFLAGS=-mod=readonly` too. | Adopted |
| SUP-3 | T, E | A GitHub Action is replaced under a moving tag. | Actions pinned by commit SHA. Least-privilege `permissions` per job. No secrets in pull-request workflows. | CI configured |
| SUP-4 | T | A release binary is replaced after the build. | Checksums, keyless Sigstore signatures, SLSA build provenance, SBOM. Reproducible build flags (`-trimpath`, `CGO_ENABLED=0`, pinned Go version). | Release workflow configured; no release made |
| SUP-5 | T | A container base image changes under a tag. | Base images pinned by digest and updated by pull request. Final image has no shell and no package manager. | Configured in `deploy/` |
| SUP-6 | E | The collector runs a different `nmap` than intended: a binary earlier in `PATH`, or one in a writable directory. | The engine path is absolute and configured. The collector refuses a binary that is writable by its own user. | Required |
| SUP-7 | T | Generated code in `gen/` is edited by hand to differ from the contract. | CI regenerates and fails on a difference. | CI configured |
| SUP-8 | E | A malicious contribution weakens a safety or authentication check. | CODEOWNERS review for those paths, DCO sign-off, branch protection. | Operator of the forge (`TODO(maintainers)`: enable branch protection) |
| SUP-9 | T | A committed test fixture contains real network data or a secret. | Fixture scrubbing rules in CONTRIBUTING; review. | Required |

## What outbound-only buys

The collector opens every connection. Consequences that matter in OT:

- The firewall rule through the DMZ is one outbound TCP flow per collector to
  one address and port. There is no inbound rule into the zone.
- A compromised server has no socket into a zone. It can only answer polls.
- What it can answer is a closed list of job kinds. The collector treats that
  answer as hostile input and applies a local policy.
- The cost is latency: a job waits for the next poll. That is accepted.

This property is lost if anyone adds a listener to the collector for the
server's convenience, a remote shell, a remote update, or a job kind that
runs an arbitrary command. Such a change must be rejected in review.

## Security requirements

Priority: **P0** must hold before any deployment outside a lab. **P1** before
a first release. **P2** soon after.

### Server team

| ID | Pri | Requirement | Threats |
|---|---|---|---|
| SRV-1 | P0 | Refuse `CreateJob` when a target overlaps any `passive_only` zone of the site or lies outside the opted-in subnets. Re-check when handing the job out in `PollJobs`. No override. | COL-18, COL-19 |
| SRV-2 | P0 | Validate job specs: literal addresses and CIDRs only, strict `ports` grammar, `credential_ref` pattern, timing range. | COL-17 |
| SRV-3 | P0 | Parameterised SQL everywhere. `order_by` allow-list. Filter compiler emits placeholders only. | DEV-1, WEB-5 |
| SRV-4 | P0 | Authenticate every `CollectorService` call except `Enroll` by certificate fingerprint against `collectors`, including `revoked_at`. The client certificate is requested in the handshake and verified in the handler against the CA set in force (active and, during a rotation, previous CA) before the lookup. Derive collector, site and zone from that row only. | COL-5, COL-7, COL-14 |
| SRV-5 | P0 | Enforce a role per RPC, deny by default; a test covers every RPC with every role and with no session. | WEB-4 |
| SRV-6 | P0 | Enrolment: atomic single use, expiry, 128-bit tokens, rate limit; certificate built from the CSR's public key only. | COL-1, COL-3, COL-4 |
| SRV-7 | P1 | Validate and bound every observation field; reject one observation, not the batch. Limits on batch size, per-device attributes and per-collector rate. | COL-10, COL-11, DEV-5 |
| SRV-8 | P1 | Restrict `Observation.zone` and `job_id` to what the calling collector owns. | COL-7, COL-12 |
| SRV-9 | P1 | Never auto-merge two established devices on one sighting; restrict `agent_id` to agent collectors; record every merge. | DEV-9, COL-8 |
| SRV-10 | P1 | Sessions: random, hashed at rest, rotated at login, revocable, idle and absolute timeouts. Login throttling. No default credentials. | WEB-1, WEB-2 |
| SRV-11 | P1 | CSRF header required on every state-changing request including `/auth/*`. No wildcard CORS. Security headers and `Cache-Control: no-store`. | WEB-3, WEB-6, OPS-3 |
| SRV-12 | P1 | Audit every `AdminService` call in the same transaction as its effect. Audit enrolment and revocation. | WEB-8, COL-1 |
| SRV-13 | P1 | Secrets from files, never logged. CA key on disk with mode 0600, outside the database. Device strings only as `slog` attributes. | DB-2, DB-6, DEV-4 |
| SRV-14 | P1 | mTLS terminated by the server. TLS 1.3 minimum on the collector listener. HTTP timeouts and body limits on both listeners. | COL-15, COL-11 |
| SRV-15 | P2 | Separate database roles for migration and run time; `audit_log` not updatable by the run-time role. | DB-3, DB-5 |
| SRV-16 | P2 | Statement timeout and concurrency limits on query endpoints. Generic client errors. | WEB-7, WEB-11 |

### Collector team

| ID | Pri | Requirement | Threats |
|---|---|---|---|
| COL-R1 | P0 | Enforce the effective policy locally before any packet is sent, for every active job kind including SNMP walks. Report `REJECTED`. No flag disables the check. | COL-16, COL-18 |
| COL-R2 | P0 | The local policy can only tighten: passive-only is the OR of both sides, allowed CIDRs the intersection, denied CIDRs the union, rate the minimum, maintenance windows the intersection. With no local policy file, no active job runs. | COL-16, COL-22 |
| COL-R3 | P0 | Validate every job as hostile input (same rules as SRV-2). Run engines with an argument vector, an absolute configured path, a timeout and a minimal environment. | COL-17, SUP-6 |
| COL-R4 | P0 | Verify the server certificate at enrolment and afterwards. No option to skip verification. Trust anchors change only at enrolment or through the CA bundle of an authenticated poll (COL-23). | COL-2 |
| COL-R5 | P0 | Apply the packet rate cap and the timing cap from the effective policy to the engine's own options. | COL-20 |
| COL-R6 | P1 | Bound and clean every device-supplied string and list; stop endless SNMP walks; cap engine output size. | DEV-5, DEV-6 |
| COL-R7 | P1 | Key generated locally, mode 0600, never sent. Credentials read from local files by validated name, never logged or included in errors and reports. | COL-5, A5 |
| COL-R8 | P1 | Privacy switches: no process arguments and no user names unless the effective policy enables them (server and local both agree). No payloads. | [privacy.md](privacy.md) |
| COL-R9 | P1 | Run without root. The scan mode works with `CAP_NET_RAW` only and degrades to a connect scan without it. | DEV-7 |
| COL-R10 | P1 | Fuzz tests for every parser of device or engine output. | DEV-6 |
| COL-R11 | P2 | Bounded spool with mode 0700; spooled data is deleted after a successful push. | A2 |

### UI team

| ID | Pri | Requirement | Threats |
|---|---|---|---|
| UI-1 | P0 | Render every server-supplied string as text. No `innerHTML`, no HTML-capable label or tooltip option in the graph library, no string-built SVG. | DEV-2, WEB-6 |
| UI-2 | P0 | Creating an active job shows the targets, the zone and its kind, and asks for confirmation. Passive-only zones are visibly marked. | COL-18 |
| UI-3 | P1 | Works under a CSP of `default-src 'self'` with no inline script and no `eval`. | WEB-6 |
| UI-4 | P1 | Any export neutralises formula prefixes and quotes every cell. | DEV-3 |
| UI-5 | P1 | Send `X-Scanit-Csrf: 1` on state-changing requests. Store nothing sensitive in `localStorage`. Show the enrolment token once and do not keep it in state. | WEB-3, WEB-10 |
| UI-6 | P1 | No third-party origin at run time: no CDN, no remote font, no analytics. | SUP-1, privacy |
| UI-7 | P2 | Frozen lockfile; no dependency with an install script unless reviewed. | SUP-1 |

## Review checklist

Used by the security team on the next iteration. Each line is answered with
a file and line reference, or marked failed.

OT safety:

- [ ] Server: `CreateJob` rejects a target inside a passive-only zone, with a
      test for IPv4, IPv6, overlapping CIDRs and a zone without CIDRs.
- [ ] Server: the check runs again in `PollJobs`.
- [ ] Collector: the same test set passes against the collector's own check.
- [ ] Collector: a permissive server policy cannot widen the local policy
      (test with a hostile `PollJobsResponse`).
- [ ] Collector: no local policy file means no active job.
- [ ] Collector: SNMP walks go through the same check as nmap scans.
- [ ] Collector: the rate cap reaches the nmap command line (`--max-rate`)
      and the timing template is capped.
- [ ] No code path, flag or environment variable bypasses the policy.

Input handling:

- [ ] `grep` finds no SQL built with `fmt.Sprintf` or `+`; `order_by` goes
      through an allow-list.
- [ ] Every `exec.Command` call uses a fixed binary path and a validated
      argument vector; none uses `sh -c`.
- [ ] Targets are parsed with `net/netip` before use; host names are refused.
- [ ] `credential_ref` is pattern-checked before it becomes a file name.
- [ ] Length caps exist for every `string` and `repeated` field of
      `Observation`, on the collector and on the server.
- [ ] Timestamps and counters are clamped; NUL bytes and invalid UTF-8 are
      rejected.
- [ ] HTTP servers set read, write and idle timeouts and a body size limit.
- [ ] Parsers have fuzz tests and hostile fixtures.

Identity and sessions:

- [ ] `Enroll` consumes the token in one statement and ignores CSR subject
      and extensions.
- [ ] Certificate fingerprint and `revoked_at` are checked on every call.
- [ ] Collector TLS configuration has no `InsecureSkipVerify`.
- [ ] `Observation.zone` and `job_id` ownership checks exist and are tested.
- [ ] Role test matrix covers every RPC.
- [ ] Session identifiers are random, hashed at rest, rotated, and expire.
- [ ] CSRF header enforced on `/auth/login`, `/auth/logout` and every RPC.
- [ ] No default account. Login is throttled.
- [ ] Each `AdminService` handler writes `audit_log`.

Secrets and logs:

- [ ] No secret, token, password, community or connection string appears in
      a log call or an error string.
- [ ] Device-supplied strings appear only as `slog` attributes.
- [ ] Key, certificate, spool and CA files are created with restrictive
      modes.

UI:

- [ ] No `innerHTML`, `outerHTML`, `insertAdjacentHTML`,
      `dangerouslySetInnerHTML`, `v-html` or `{@html}` with server data.
- [ ] Graph labels and tooltips are text.
- [ ] The built app loads no resource from another origin.
- [ ] Export code neutralises formula prefixes.

Privacy:

- [ ] With both switches off, no `ProcessSighting.user` and no arguments
      leave the collector (test).
- [ ] The retention task covers every data class in the `retention` table.
- [ ] See the requirement list in [privacy.md](privacy.md).

Build:

- [ ] CI passes with `-mod=readonly`; `gen/` is up to date.
- [ ] New dependencies are justified in the pull request.

## Proposed changes

These need a decision by the product lead. They are not in the contract, the
schema or the architecture document today.

| # | Where | Change | Reason |
|---|---|---|---|
| P-1 | Schema, contract | Store the active-scan opt-in per zone (`allowed_cidrs`, `denied_cidrs`, `max_packets_per_second`) and the two privacy switches. `Policy` carries them, but `zones` has only `passive_only` and `cidrs`. | Core rule 6 cannot be configured or audited without it. |
| P-2 | Contract | Add to `Policy`: maximum nmap timing, and whether service and OS detection are allowed. | COL-20 |
| P-3 | Contract, schema | Fix collector modes at token creation (`CreateEnrolmentTokenRequest.modes`, `enrolment_tokens.modes`). | COL-9 |
| P-4 | Schema | Record which zones a collector may report for, beyond its own. | COL-7 |
| P-5 | Schema | Primary key of `ingest_batches` becomes `(collector_id, batch_id)`. | COL-12 |
| P-6 | Contract | Define certificate lifetime and add a renewal RPC authenticated by the current certificate. Today a certificate can only be replaced by a new enrolment. | COL-5 |
| P-7 | Contract or docs | Define how the collector authenticates the server at enrolment, for example a token format that embeds the CA fingerprint. | COL-2 |
| P-8 | Contract comment | `AdminService` says "requires the admin role"; the architecture gives jobs and merges to `operator`. State the role per RPC. | WEB-4 |
| P-9 | Schema | A `sessions` table (hash of the identifier, user, created, last used, expiry). | WEB-2 |
| P-10 | Architecture | The user API default is plain `:8080` while the cookie is `Secure`. State that TLS in front of the user API is mandatory and who terminates it. | WEB-2 |
| P-11 | `flake.nix` | Drop `GOFLAGS=-mod=mod` from the shell hook, or document why it is needed. | SUP-2 |
| P-12 | Schema | Run-time role cannot update `audit_log`; consider a hash chain or external forwarding. | DB-5 |
| P-13 | Contract | `external_endpoints` is keyed by IP across all sites; decide whether enrichment may be shared between sites. | A2 |

State after the third round: P-1, P-2, P-3, P-5, P-6, P-8, P-9, P-10 and
P-11 were adopted (P-11: the dev shell now sets `GOFLAGS=-mod=readonly`).
P-7 is partly addressed: `CreateEnrolmentToken` returns the CA fingerprint and
the server logs it, but the token does not embed it. P-4, P-12 and P-13 are
open; P-13 matters now that any collector can rewrite shared enrichment
(F-21).

## Code review status

**Summary for the release candidate (2026-12-07).** Five internal reviews
and a review of the features added since (maintenance windows, single
sign-on, user administration, CA rotation) produced findings F-01 to
F-61; F-62 was found by the security fix team afterwards. No critical or high finding is known to be open:
the two recent high ones, F-41 (host agent adopting another device) and
F-55 (maintenance window bypassed through an overlapping zone), are fixed
with regression tests. Every fix made after the fifth review (F-41 to
F-45, F-49 to F-52, F-55 to F-62) awaits verification by the security
team. F-53 is fixed in the workflow but takes effect only once a
maintainer protects the `release` environment. Accepted and documented:
F-46, F-47, F-54; F-48 is narrowed with an accepted residual. **There has
been no independent external security review**; the internal reviews do
not count as one. The detail follows.

Fifth and closing review, of a snapshot of the tree taken on 2026-12-05 at
15:07, when it compiled and passed `go vet` (the teams kept working during
the review). Findings name the file and the function, not a line. Every
result marked "tested" comes from a test written by the security team and
injected with `go test -overlay` against a throwaway PostgreSQL, from
running the binaries or the container images, or from applying the
migrations to a populated database; none of these tests is in the
repository. The teams' own regression tests were not used as evidence.
Earlier findings keep their numbers; their history is in earlier versions
of this file.

### Coverage

| Area | Depth |
|---|---|
| Zone authority and conflicting authority (`ingest/resolve.go`, `ingest/authority.go`), trust classes from modes, domain scrubbing (`ingest.apply`), per-collector caps | Thorough, tested |
| Host agent binding (`ingest/agent.go`), per-source volumes (`ingest/volumes.go`) | Thorough reading; agent binding tested |
| Account and domain redaction for viewers (`api/privacy.go` and every RPC returning conversations), the new filter keys, the known-device cookie (`api/userhttp.go`) | Thorough, tested |
| Migrations 0005 to 0009 | Applied to a database populated by the round-two version; down migrations not tested |
| Collector: host agent and socket sources (`hostagent`, `sockets`, `hostinv` package readers), access-log parsers (`accesslog`), remote-access detection (`remoteaccess`), sensor trusted paths | Moderate: read; 25 s of each fuzz target (`FuzzLines`, `FuzzParsers`); host bundle run on Linux; Windows and macOS sources read only |
| Windows service wrapper (`cmd/scanit-collector/service_windows.go`) | Read; not run |
| Component health (`health`) | Light |
| UI: Remote access, process, health and coverage pages, client cache | Light: sink search and reading of the account handling and sign-out path |
| Merge history exposure | Light: `Device.merge_history` is returned with the device; no new RPC |

### Verification of the round-four fixes

| Finding | Result | How it was tested |
|---|---|---|
| F-19 Zone authority | **Partly fixed.** Nothing is deleted any more and competing authoritative claims are both queued as conflicting authority; address-less sightings from zone-bound collectors are queued too. But the device keeps the first authoritative placement until an operator decides: over the six arrival orders of three sightings it ended in servers three times and in office three times (not the same state). Residual: a neighbour first learned by another zone's switch as a MAC-only link endpoint stays in that zone, and the rightful collector's own sighting is then quarantined (F-49, fixed since). | Ingest tests: six orders, conflict pair, MAC-only link |
| F-23 Shared caps | **Fixed.** Interfaces, services, software and processes are capped per collector. | Code read (`deviceSighting`) |
| F-25 Soft lockout | **Fixed as described**, with a new weakness: the known-device cookie restores the real user's login during guessing and cannot be used for another account, but it survives a password change and lets its holder guess the account's password at full speed from many networks (F-42). | API test |
| F-32 Domains | **Fixed.** With the zone switch off, no domain from flow, Zeek, firewall or agent conversations, nor from external sightings, reached raw evidence, conversations, external endpoints or enrichment facts; with it on, all did. Bundles and Zeek log imports go through the same ingest path. | Ingest test (switch off, then on) |
| F-33 Sensor under the unit | **Fixed in the collector** (refuses `--sensor-interface` under `no_new_privs` or without the capabilities); sample separate Zeek service shipped by the security team. | Code read; unit verified with `systemd-analyze` |
| F-34 Trust from claimed source | **Fixed.** `SOURCE_MANUAL` is refused from every collector; an import collector's SNMP-claimed value did not replace a live SNMP value. The new default modes {netgear, scan} may push SNMP, LLDP, CDP, MAC and ARP tables and nmap at their normal classes; between two collectors of the same class and zone the newer value wins, which is expected. The default breaks enrolment with the collector's own default modes (F-44). Host agents keep the top class (F-41). | Ingest test |
| F-35 Trusted paths | **Fixed.** Every component of the given path is checked with `Lstat`, the resolved path is loaded, only root-owned paths are accepted, and the check is repeated before every Zeek start. The positive case (a root-owned package) could not be tested without root. | Overlay tests and code read (`sensor.TrustedPath`) |
| F-36 Live collector state | **Fixed.** A directory that is not 0700 or not empty is refused; the planted link and the pre-existing key file were left untouched. | Binary run |
| F-37 Quarantine id | **Fixed.** 16 bytes of the content hash. | Code read (`quarantineID`) |
| F-38 Migrations | **Fixed.** Over a database populated by the round-two version (two sites): devices, conversations, attributes, identifiers, observations and the one-minute traffic total unchanged; external endpoints split per site (211 to 214); migrated enrichment stored as source `migrated`; every device unreviewed (not authoritative); per-source volumes back-filled. | Migrations applied with the snapshot binary |
| F-39 `domain_redacted` | **Fixed.** Set with the empty domain. | Code read (`redactExternals`) |
| F-40 Traffic serials | **Fixed.** A serial decoded from traffic is stored as `passive_serial`; a forged one with another device's serial created no merge and no candidate. | Ingest test |

Also confirmed: viewers receive the remote-access tool but never the
account, in `ListConversations`, `GetConversation` (with
`remote_access_account` in `redacted`), `GetGraph` and `GetGraphSummary`;
the `account:` and `tool:` filters are refused to viewers; `Search` does not
match accounts; operators and admins receive the account. The same was
confirmed on the compose stack with a VPN log imported with
`--collect-access-accounts`. The `process:` filter never matches a
workstation or mobile conversation for a viewer, including when negated
(code read).

### Open findings

Severity is the security team's estimate for a deployment as documented.

Where they stand for the first release candidate (2026-12-07):

- **Fixed by the teams, with regression tests in the repository, not yet
  verified by the security team:** F-41 (high), F-42, F-43, F-44, F-45,
  F-49, F-50, F-51, F-52, and from the review of the new features
  (maintenance windows, single sign-on, user administration, CA rotation):
  F-55 (high), F-56, F-57, F-58, F-59, F-60, F-61, and F-62 (found by the
  security fix team after F-55). The security team's next review must
  confirm them before they count as closed.
- **Fixed in the workflow, effective only once a maintainer acts:** F-53
  (the `release` environment and its reviewers, release checklist
  section 2).
- **Narrowed, residual accepted for now:** F-48 (trust-on-first-use agent
  binding).
- **Accepted, documented:** F-46 (volume inflation within a trust class),
  F-47 (Windows service output), F-54 (pnpm pinned by version only in the
  server image).
- **Open critical or high findings:** none known. No independent external
  review has been done; the internal reviews do not count as one.

One change of the release-candidate polish touches privacy:
`GetConversation` now sets `remote_access_via_external_id` (the third
party an internal hop belongs to) the way the lists do, computed from the
account before the account is withheld from viewers; a viewer test checks
that no account name reaches the response
(`api.TestAccessAttributionSameForEveryRole`).

| ID | Severity | Where | Finding | Fix wanted | Owner |
|---|---|---|---|---|---|
| F-41 | High | `ingest.checkAgentDevice`, `ingest.resolve`, `ingest.canonicalIDs` | **Fixed after the review (server team; not yet verified by the security team).** A host agent's first device sighting may name, besides its own agent identifier, the MAC address of another device of its zone. Resolution then attaches the new agent identifier to that device: the agent becomes that device, its facts win at the top trust class (a switch's SNMP vendor was replaced), and its conversations, which must have "its host" at one end, can now be fabricated for that device. Needs an agent-mode enrolment (a token, or an agent key before its first report). Tested. While fixing it, the same take-over was found through three side doors: the agent identifier planted on the other device as a link end, as a conversation end, or in a sighting of another source (an agent collector with another mode), followed by a sighting carrying the agent identifier alone. | Done. At binding and afterwards, a sighting whose other identifiers match a device that is not the agent's host is queued for review (`agent_adoption`), never applied, and an unbound agent stays unbound; new identifiers that match nothing are added. An `agent_id` is accepted only in the agent's own device sighting (source agent), or naming the host the collector is bound to; anywhere else the observation is refused. Regression tests: `TestF41AgentCannotAdoptAnotherDevice` (round5_test.go), `TestF41AgentIDThroughLinkEndpoint`, `TestF41AgentIDFromAnotherSource`, `TestF41AgentIDThroughConversation` (agent_binding_test.go). | Server |
| F-49 | Medium | `ingest.resolve`, `linkSighting` (endpoint mode) | **Fixed after the review (server team; not yet verified by the security team).** A device first learned as a MAC-only link endpoint (LLDP neighbour, MAC table) is created in the reporting switch's zone, not authoritative; when the device's own zone later reports it with an address there, that sighting is quarantined. At a core or uplink switch that sees many zones' MAC addresses this misplaces many devices and fills the review queue. Tested. Reproduced with a site-wide switch collector: a bare neighbour sighting (MAC only, no facts) placed the device in the switch's zone with authority, and the rightful zone's sighting opened a conflicting-authority review; a MAC-table placeholder moved, but the move was not recorded. | Done. An authoritative sighting carrying an address of its zone takes over a device of another zone that holds nothing but MAC addresses and no fact, and is not under review: the device takes the sighting's zone and claimant; nothing is deleted. Every move of a placeholder out of another zone is recorded as a merge decision (`move`, detail kind `zone`, from and to zone, collector) and an `identity.moved` event (field `zone`; info, warning when moved into an OT zone). A device with an address or any fact in its zone keeps the review. Regression tests: `TestF49LinkEndpointPlaceholderTakenOver` (MAC table and bare LLDP neighbour, then a zone-bound or a site-wide sighting), `TestF49NoTakeOverOfADescribedDevice` (placeholder_test.go). Narrowed by F-50 and F-51. | Server |
| F-50 | Medium | `ingest.resolve` (`endpointTakeover`, `zoneCheck`, `claim`), `changes` severity, `ListChanges` zone filter | Regression from the F-49 fix, found by an independent review. The takeover ignored `zone_authoritative` and the claimant, and accepted any address scoped to the collector's zone, which includes an address outside every zone CIDR (`authoritative()` counts it as the collector's own, `scope()` gives it the collector's zone). A compromised zone-bound collector could therefore pull a MAC-only device out of another zone, including an OT zone, with no review, by sending its MAC with an invented address. The `identity.moved` event was info and was recorded only in the destination zone, so the OT zone's feed did not show it. | **Fixed (server team; not yet verified by the security team).** A takeover needs a device with no placement (not `zone_authoritative`, no claimant) and an address inside the target zone's CIDRs. A device learned in an OT or `passive_only` zone (its own zone, or the zone of the device it is linked to, such as the switch whose MAC table named it) is never placed in another zone automatically, whoever claims it: the claim goes to conflicting-authority review. A site-wide switch's bare LLDP or CDP neighbour sighting (MAC only, nothing else) is a placeholder, like its link, and no longer a placement. A zone move out of an OT zone is rated warning, and `detail.from_zone_id` puts it in the feed of the zone it left (`zone:` filter). Regression tests: `TestF50NoTakeoverOutOfAnOTZone`, `TestF50NoTakeoverOfAnOTPlaceholder`, `TestF50NoTakeoverOfAnAuthoritativeDevice`, `TestF50NoTakeoverByAnAddressOutsideEveryCIDR` (ingest placeholder_test.go), `api.TestChangeFeedZoneMoveInSourceZone`, severity table row "zone move out of OT". | Server |
| F-51 | Low-Medium | `ingest.authoritative`, `zoneCheck` | Before F-49. A device learned only from another zone's switch (unplaced: a MAC-table entry reported by a zone-bound collector) was placed by the first zone-bound collector that sent its MAC with an address outside every zone CIDR. | **Fixed (server team; not yet verified by the security team).** An address outside every zone CIDR still lets a zone-bound collector describe and create devices, so a zone without CIDRs keeps discovering. It places an existing unplaced device only when every zone the device was learned in is the collector's own (its own switch's MAC table). Otherwise the sighting is quarantined. An unplaced device with no link to a placed device (for example a conversation end) then waits for an address inside a zone's CIDRs, or for an operator. Regression test: `TestF51OutsideAddressDoesNotPlaceAnUnplacedDevice` (placeholder_test.go). | Server |
| F-52 | Low | `api.UpsertZone` (`applyZonePolicy`), `admin zone-policy` | An ingest batch in flight when `collect_access_accounts` was switched off could store accounts under the old policy after the scrub had run (F-43). | **Fixed (server team; not yet verified by the security team).** Both paths take the site lock (`ingest.LockSite`) before they change the policy and scrub, so a batch in flight finishes first and its accounts are scrubbed. Regression tests: `api.TestF52ZonePolicyWaitsForIngest`, `TestF52ZonePolicyWaitsForIngest` (cmd/scanit-server). | Server |
| F-53 | Note | `.github/workflows/release.yml` | The jobs that push images and sign and draft the release ran on any `v*` tag push, without a human approval. | **Fixed in the workflow.** The `images` and `release` jobs run in the `release` environment. A maintainer must create it with required reviewers and restrict it to protected `v*` tags (`docs/release-checklist.md` section 2); until then the jobs run unattended. | Maintainers |
| F-54 | Note | `deploy/container/Containerfile.server` | The UI stage installs pnpm with `npm install --global pnpm@<version>`, pinned by version only. | **Accepted for now.** npm checks the tarball against the registry's integrity value, but nothing pins it in the repository. Corepack with a hash-pinned `packageManager` was tried: it pins the `pnpm` package, but pnpm 12 then downloads its native binary at first run, outside that pin, so it was not adopted. A complete pin needs the integrity of both `pnpm` and `@pnpm/exe.<platform>` for each build platform. | Server |
| F-55 | High | `jobsafety.CheckWindow`, `jobsafety.CheckTargets`, `api.checkJob`, `PollJobs`, collector `policy.checkWindow` | An active job could scan a zone that requires a maintenance window, outside any window, through an overlapping zone that does not need one. Only the collector's own zone was checked, on both sides. Reproduced: IT zone 10.0.0.0/8 (no window), OT zone 10.1.0.0/16 (window required, none open). An nmap job to 10.1.2.3 for the IT collector was accepted at `CreateJob` and `PollJobs`, and it ran. Denied subnets had the same gap: only the own zone's applied. | **Fixed (not yet verified by the security team).** For an active job, the window rule of every zone of the site whose CIDRs overlap a target applies. Every such zone must have a window open, shrunk by the margin; the effective window is their intersection. This is checked at `CreateJob` and at hand-out. The collector receives, in `Policy.windowed_ranges`, every other zone that requires a window and overlaps its zone's opt-in, with that zone's occurrences. It applies them as further layers: it refuses at start and stops at the end of the intersection. The rule is still enforced twice. Denied subnets of every zone apply on both sides (sent in `denied_cidrs`). `passive_only` overlap was already refused site-wide. Regression tests: `jobsafety.TestWindowRuleOverlappingZones`, `jobsafety.TestDeniedSubnetsOfOverlappingZones`, `api.TestNestedWindowedZoneCannotBeScannedThroughOuterZone`, collector `policy.TestWindowedRangeOfAnOverlappingZone`. | Server, collector |
| F-56 | Medium | `api.ChangeMyPassword`, `api.handleLogin`, `auth.VerifyPassword` | The password back-off was checked before the slow hash and set after it. 60 concurrent wrong guesses from one session were all evaluated in 1.9 s. The burst also stalled hashing server-wide: the four argon2 slots were acquired with no context. `/auth/login` had the same check-then-fail pattern. | **Fixed (not yet verified by the security team).** `Backoff.Begin` admits an attempt and counts it as a failure in one step. A success clears it: `Success`, or `Undo` for the per-address key, so users behind one address are not slowed by their own sign-ins. `VerifyPasswordContext` gives up when the request context ends (`ErrBusy`: 503 at login, `ResourceExhausted` for the password change). Regression tests: `auth.TestBackoffBeginIsAtomic`, `auth.TestVerifyPasswordContextGivesUpWhenBusy`, `api.TestChangeMyPasswordConcurrentGuessesAreThrottled`, `api.TestLoginConcurrentGuessesAreThrottled` (at most 3 free attempts and 1 more are evaluated). | Server |
| F-57 | Low | `pki.Rotate`, `pki.recoverDir` | `admin ca rotate --revoke-old` killed after the rotation was committed and before the old CA was retired was recovered as a planned rotation. The suspected-compromised CA then stayed trusted for client certificates and kept signing the server certificate. | **Fixed (not yet verified by the security team).** An emergency rotation writes `ca-emergency` (with the `--archive` choice) before staging. Recovery retires the previous CA when it finds the marker, then removes the marker. An uncommitted emergency rotation is discarded together with its marker. Regression test: `pki.TestInterruptedEmergencyRotationStillRetires` (crash points: committed, after the first rename, after all renames, not committed). | Server |
| F-58 | Low | `api.handleSSOCallback`, `sso.Finish` (`ErrNoRole`) | When the identity provider withdrew a person's role, the existing account kept its sessions at the old role. The refused sign-in was audited under the provider-chosen `preferred_username` only. | **Fixed (not yet verified by the security team).** For an existing (issuer, sub) account that is mapped to no role, `auth.WithdrawOIDC` ends its sessions and forgets its known browsers (audit `oidc-role-withdrawn`). The account stays, and its next sign-in is refused again. Refused sign-ins record `issuer` and `sub` in the audit detail. The actor is the existing account's subject when there is one. Regression test: `api.TestSSORoleWithdrawnEndsSessions`. | Server |
| F-59 | Low | `auth.LoginOIDC`, `api.UpdateUser`, `api.DeleteUser` | The SSO role refresh bypassed the last-admin rule: it took no user-administration lock and did not count admins. With `--local-login-admins-only`, the last local admin (the break-glass account) could be disabled or deleted, because SSO admins were counted. | **Fixed (not yet verified by the security team).** `LoginOIDC` takes `auth.UserAdminLock` before any row lock. Decision: the identity provider is authoritative, so a demotion of the last enabled admin applies. It is logged as a warning and audited as `oidc-last-admin-demoted`; recovery is `scanit-server admin create-user` on the server host. Keeping admin rights the provider withdrew was judged the greater risk. With `--local-login-admins-only`, `UpdateUser` and `DeleteUser` refuse to disable, demote or delete the last enabled local admin. Regression tests: `api.TestSSODemotionOfTheLastAdmin`, `api.TestLastLocalAdminKeptWithLocalAdminsOnly`. | Server |
| F-60 | Low | `api.userService.userTx` callers | The acting admin was not re-checked inside the locked transaction: an admin disabled or demoted while its request waited for the lock could complete it, including enabling its own account. | **Fixed (not yet verified by the security team).** `userTx` reads the caller's role and `disabled_at` again under the lock and refuses with `PermissionDenied`. `UpdateUser` refuses to enable one's own account. Regression test: `api.TestActingAdminRecheckedUnderLock` (both cases, with the lock held while the caller changes). | Server |
| F-61 | Note | `PollJobsResponse`, `UpsertMaintenanceWindow`, `--local-login-admins-only`, Users page | Four smaller items. (a) Clock skew between server and collector beyond the 2-minute window margin went undetected. (b) `MaxWindowsPerSite` was counted without a lock. (c) `--local-login-admins-only` left existing sessions of local non-admins alive. (d) Deleting an SSO account was not stated to be no ban: the next sign-in provisions it again. | **Fixed (not yet verified by the security team).** (a) `PollJobsResponse.server_time`: a collector whose clock differs by more than the margin refuses active jobs that a window applies to, and logs it. Tests: `policy.TestClockSkewRefusesWindowedJobs`, `agent.TestClockSkewRefusesWindowedJob`. (b) The count is taken under a row lock on the site. Test: `api.TestWindowLimitHoldsUnderConcurrency`. (c) Session lookup refuses sessions of local non-admins while the flag is set. Test: `api.TestLocalAdminsOnlyEndsLocalNonAdminSessions`. (d) The Users page and its SSO delete confirmation say that deleting is no ban and disabling is. Test: `users.test.tsx`. | Server, collector, UI |
| F-62 | Medium | `jobsafety.CheckTargets`, `api.checkJob`, `PollJobs`, collector `policy.CheckActive` | Found by the security fix team after F-55. A zone's active-scanning opt-in (allowed subnets) could cover part of an overlapping zone's range that the overlapping zone had not opted in itself. Example: IT zone 10.0.0.0/8 opted in entirely, OT zone 10.1.0.0/16 with no opt-in: an nmap job to 10.1.2.3 for the IT collector passed the opt-in check on both sides (the window rule of F-55 still applied when the OT zone required one). | **Fixed (server and collector teams; not yet verified by the security team).** For an active job, the part of a target inside another zone's CIDRs must be inside that zone's own allowed subnets, checked at `CreateJob` and at hand-out. The collector receives, in `Policy.overlap_ranges`, every other zone (not passive only) whose CIDRs overlap its zone's opt-in, with that zone's allowed subnets, and refuses a target reaching outside them; an unreadable range or opt-in refuses every active job. Collectors older than this change do not receive or apply the rule; the server still refuses. Regression tests: `jobsafety.TestOverlappingZoneOptIn`, `api.TestNestedZoneOptInIsItsOwn`, collector `policy.TestOverlapRangeOptIn`. | Server, collector |
| F-43 | Medium | `proto ZonePolicy.collect_access_accounts` (server: absent), `accesslog` | Accounts are gated on one side only: the contract has a zone switch, but the server neither stores nor applies it, and stores every account a collector sends. The collector's `--collect-access-accounts` is the only control. The product lead reports the field as being added in the closing round; it is not in the snapshot. **Fixed** after the snapshot: `zones.collect_access_accounts` (migration 0010, default off) is set by `UpsertZone` and `admin zone-policy --collect-access-accounts`, sent in `Policy`, honoured by the collector's access-log reader (both switches needed) and applied on ingest to every source before the evidence is stored; switching it off now also clears the zone's stored accounts (conversations and evidence, audited with the count), and `migrate` clears those of every zone that does not allow them. Tests: `ingest.TestF43AccountScrubbedFromEverySource`, `api.TestF43AccountSwitchThroughTheAPI`, `tasks.TestScrubPayloadsAccounts`, `TestAdminZonePolicy`, `accesslog` F-43 test. | As for domains (F-32): store the switch per zone, send it in `Policy`, scrub accounts on ingest when it is off. | Server, collector |
| F-42 | Low | `api.knownDevice`, `rememberDevice`, `auth.CreateUser` | The known-device cookie survives a password change (tested) and a role change (same code path), and its holder bypasses the account-wide back-off entirely (30 of 30 guesses from 30 networks evaluated). A new row is stored at every login. Needs the cookie (HttpOnly, Secure, path `/auth/`). Tested. **Fixed** after the snapshot: `auth.RevokeUser` forgets known devices with the sessions on `create-user` (password or role) and `set-password` (and `revoke-sessions` unless `--keep-known-devices`); failed logins presented with the cookie are counted and it stops shortening the back-off and is deleted after 3; a known browser reuses its row; at most 10 rows per account. Test: `api.TestF42KnownDeviceCookie` (at most 3 of 10 guesses evaluated through the cookie). | Revoke known devices with the sessions on password or role change; count failures from a known device and drop it after a few; cap rows per user. | Server |
| F-44 | Low | `ingest.DefaultModes`, collector `enroll --modes` default | A token without `--modes` allows {netgear, scan}; the collector enrols with `scan,netgear,import` by default, so the documented quick start failed ("this enrolment token does not allow mode import"). Fixed in the documentation; the defaults still disagree. Tested. **Fixed** after the snapshot by removing both defaults: `create-token --modes` / `CreateEnrolmentToken.modes` and the collector's `enroll --modes` are required; an enrolment that states no modes is refused (it used to get {netgear, scan} whatever the token allowed), and every refusal names the modes the token allows and the `--modes` to give. Tests: `api.TestF44EnrolErrorNamesTheModes`, `TestEnrolmentTokenModes`, `TestCreateTokenRequiresModes`, collector `TestCLIEnrolRefusedMode`. | Align the defaults, or make the error say which `--modes` to give on either side. | Server, collector |
| F-45 | Low | UI `LoginPage`, `api/queries.ts` | After a session expires, signing in as another user only refreshes the `me` query; responses cached for the previous user (an operator's accounts and domains) can be shown to a viewer on a shared browser until they are refetched. Explicit sign-out clears the cache. Code read. **Fixed (UI).** `useMe` removes every other cached query inside its query function whenever the answer's subject or role differs from the previous answer (another user, or no session), before the new identity is published, so the next user's pages never mount on the old data; a 401 from any call and an explicit sign-out remove them too. Tested: `ui/src/api/session.test.tsx` inspects the cache at the moment `me` changes (another user with no failed call, and an expired session); `round4.test.tsx` covers expired session then viewer sign-in end to end. | Remove every cached query when the signed-in subject changes. | UI |
| F-46 | Note | `ingest/volumes.go` (`resolveVolumesSQL`) | Within the best class the largest single report wins: any collector of that class can inflate (never lower) a minute's volume; a host agent (decoded class) can set its host's volumes either way. | Accept; document; consider the median of same-class reports. | Server |
| F-47 | Note | `service_windows.go` | The service discards the collector's output; service registration and path quoting are left to the operator (documented). | Log to the Windows event log or a file. | Collector |
| F-48 | Note | `ingest.checkAgentDevice` | Agent binding is trust on first use; agent identifiers are visible to every role in `GetDevice`. Until a host's agent has reported, another agent-mode collector can bind that host's identifier. **Narrowed after the review (server team):** with the F-41 fix, an early binding reaches only a new device holding nothing but that agent identifier: naming the host's MAC, address or name is queued, an agent identifier bound to another active collector is refused (one binding per agent identifier and site, enforced by a unique index), and an agent identifier cannot be planted on a device by any other path. Residual (accepted for now): a rogue agent-mode enrolment that reports first takes the host's agent identifier for an empty device, and the real agent is then refused until an admin revokes the rogue collector; the refusal is the signal. Regression test: `TestF48FirstBindingCannotAdoptTheHost` (agent_binding_test.go). | Bind at enrolment (the agent identifier in the CSR or token), or require an operator to confirm the first binding. Not done: enrolment-time binding needs a contract change. | Server, product lead |
| F-31 | Note | Various | Admin commands read generic `SCANIT_*` names; healthcheck TLS detection; the unquoted UI enrolment command; the flows CSV size; the multi-homed gap. | Track. | Server, collector, UI |
| F-18 | Note | Various | Bundles are unsigned (documented). The session cookie has no `__Host-` prefix (**fixed**: `__Host-scanit_session`, the old cookie's session is revoked at the next sign-in; test `api.TestSessionCookieHostPrefix`). `audit_log` has no tamper protection. `jobs`, `merge_decisions` and `attributes` have no retention (**fixed**: migration 0015 gives every growing table a retention class: finished jobs, merges and moves with their undo copies and any decision about a deleted device, superseded attribute values (never the current one), old addresses and names; the audit log keeps a 180-day minimum and its pruning is audited; tests `tasks.TestRetentionCoverage`, `tasks.TestSetRetentionBounds`). The query history in browser storage can hold device names. File permission checks are skipped on Windows. | Track for later phases. | All |
