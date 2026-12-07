# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/).
The project intends to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
from its first release. No version has been released yet.

## [Unreleased]

Release candidate in preparation: `v0.1.0-rc.1` (see
[docs/release-notes-draft.md](docs/release-notes-draft.md)). No release
exists, and nothing in this repository has had an independent external
security review; the internal reviews do not count as one.

### Upgrade notes

For installations built from an earlier commit of the repository. Run
`scanit-server migrate` (or `serve --migrate`) before starting the new
server.

- **The default single sign-on role source is now `app`.** Roles of single
  sign-on accounts are given in scanit by an admin, and a first sign-in
  waits for approval. **An existing claim-based deployment must set
  `--oidc-role-source=claim` (`SCANIT_OIDC_ROLE_SOURCE=claim`) to keep
  today's behaviour**; without it, the server refuses to start while
  `--oidc-role-map` or `--oidc-default-role` is set, and says so. Choosing
  `app` instead: remove those two settings; existing single sign-on
  accounts keep their current role, now managed on Admin > Users
  (docs/operations.md, "Switching the role source"). Migration 0016 lets
  `users.role` be NULL for single sign-on accounts waiting for approval
  (its down migration deletes such accounts).

- **OT zones now require a maintenance window for active jobs** by
  default. An nmap scan or SNMP walk for a collector in a non-passive OT
  zone is refused until a window is defined
  (`admin maintenance-window add`) or the zone is exempted
  (`admin maintenance-window require --requirement not-required`).
  Passive collection is not affected.
- **Retention pruning starts after the upgrade.** Migration 0015 adds
  retention classes that prune at the first hourly run: finished jobs
  older than 180 days, batch records older than 30 days, attribute values
  superseded for 180 days, addresses and names a device has not used for
  180 days (its latest of each kind stays), interfaces and links not seen
  for 180 days, and merge decisions about deleted devices. Lengthen a
  class first with `scanit-server admin retention set` if you need that
  data. A device merged into a device deleted by `stale_devices` is
  deleted with it, and a stale conversation takes its change events along.
- **Everyone signs in again once.** The session cookie is now
  `__Host-scanit_session` (F-18); the old cookie's session is revoked at
  the next sign-in or sign-out.
- **Stored remote-access accounts are scrubbed.** `migrate` clears the
  accounts stored in every zone where `collect_access_accounts` is off
  (the default), and switching the switch off clears the zone's stored
  accounts (F-43). Switch it on first where accounts are wanted.
- **`--modes` is required** on `scanit-server admin create-token` (and
  `CreateEnrolmentToken.modes`) and on `scanit-collector enroll`; an
  enrolment that states no modes is refused (it used to get
  {netgear, scan} whatever the token allowed), and refusals name the
  token's modes and the `--modes` to give (F-44).
- **Older collectors do not enforce the new overlapping-zone rules.** A
  collector older than the server ignores `Policy.windowed_ranges` (F-55)
  and `Policy.overlap_ranges` (F-62): until it is upgraded only the server
  refuses a job that reaches into another zone's closed window or outside
  that zone's opt-in.
- **CA rotation needs upgraded collectors.** Migration 0014 adds
  `collectors.cert_ca_sha256` and `trusted_ca_sha256`, written at each
  poll. Collectors from before CA rotation do not fetch the new CA: upgrade
  them before a planned rotation, or enrol them again after it. The
  collector listener now requests the client certificate in the TLS
  handshake and verifies it in the handler against the CA set in force; a
  certificate from another CA gets an `unauthenticated` error naming the
  reason instead of a failed handshake.
- Migration 0013 adds account columns (display name, disabled, pending
  password change, single sign-on identity). `GET /auth/me` answers three
  more fields (`kind`, `display_name`, `must_change_password`), and
  `POST /auth/logout` answers `200` with `end_session_url` for a single
  sign-on session when the provider has an end-session endpoint (`204`
  otherwise, as before).

### Added

- App-managed roles for single sign-on (`--oidc-role-source=app`, the new
  default; `claim` keeps roles from the provider). The provider
  authenticates and scanit authorises: a first sign-in creates the account
  with no role and no session, and the browser shows that it waits for an
  administrator (name, provider, sign-out). Admin > Users counts the
  requests on its tab and lists them under Waiting for approval: approve
  with a role (admin after an explicit confirmation) or reject (the account
  is kept, disabled). The role of a single sign-on account is then changed
  there like a local one's and never overwritten at sign-in. Optional
  entry gate `--oidc-allowed-groups`: outsiders are refused with no account
  created, and a member who leaves loses their sessions at the next sign-in.
  At most `--oidc-max-pending` requests (default 500) wait at once;
  rejected ones do not count, and several can be rejected at once.
  Making anyone admin needs an explicit confirmation in the web app.
  `scanit-server admin set-role SUBJECT ROLE` approves or changes a role
  from the server host (recovery). `UserAccount.pending` and
  `ListUsersResponse.oidc_role_source` are new; `/auth/config` adds
  `sso_pending` for a browser waiting for approval.
- A single sign-on refused or waiting for approval ends the session the
  browser still held (another person's, on a shared machine).

- Maintenance windows for active jobs (`docs/ot-safety.md`): weekly windows
  in an explicit IANA time zone and one-off windows, per zone or for a
  whole site, with a reason and their creator (migration 0012). In a zone
  that requires one, the server refuses to create or hand out an nmap scan
  or SNMP walk outside an open window; the collector refuses to start it
  outside the windows it received and stops it at the window end, with a
  two-minute margin for clock skew. The collector's local policy file can
  list `active_windows`, which the server cannot widen. New
  `scanit.v1.MaintenanceService` (list: viewer; writes: admin, audited),
  `Policy.active_requires_window` and `Policy.active_windows` for
  collectors, `scanit-server admin maintenance-window list|add|delete|require`,
  and a Maintenance windows section in Administration; the job form says
  whether the zone's window is open.
- Single sign-on with OpenID Connect beside local accounts, off unless
  `--oidc-issuer` is set: authorization code flow with PKCE, state and
  nonce, one issuer by discovery, confidential client (secret from a
  file). ID tokens are verified (signature with an algorithm allow-list,
  issuer, audience, `azp`, expiry, nonce). With `--oidc-role-source=claim`
  a claim maps to a role
  (`--oidc-role-map`, default refuse, never admin by default), evaluated
  again at every sign-in; accounts (`oidc:<name>`, identified by issuer
  and `sub`) are created at their first sign-in and never have a
  password. New endpoints `GET /auth/config`, `GET /auth/oidc/start`,
  `GET /auth/oidc/callback`; RP-initiated logout when the provider
  supports it; `--local-login-admins-only` keeps password sign-in for a
  break-glass admin. `docs/deployment.md` has a setup with a generic
  provider.
- User administration: `scanit.v1.UserService`
  (`proto/scanit/v1/users.proto`) and the web app's Admin > Users tab.
  Admins list accounts (kind, role, status, last sign-in, sessions),
  create local accounts with a one-time password shown once, change
  roles, reset passwords, sign accounts out everywhere, disable, enable
  and delete them. Nobody can demote, disable or delete themselves or the
  last active admin; role changes, disables and resets end the account's
  sessions; every change is audited. Every user of a local account can
  change their password from the account menu; a one-time password must
  be changed before anything else.
- Rotation of the internal CA (`scanit-server admin ca status|rotate|finish`,
  docs/operations.md#rotating-the-internal-ca). Planned: `admin ca rotate`
  makes a new active CA; the previous one stays trusted and keeps signing
  the server certificate; every poll sends the CA bundle
  (`PollJobsResponse.ca_bundle_pem`), which collectors keep as their
  server trust anchors, and asks a collector on the previous CA to renew
  now (`renew_certificate`); `admin ca status` shows which collectors have
  moved (`PollJobsRequest.trusted_ca_sha256`); `admin ca finish` retires
  the previous CA (key deleted, or archived with `--archive-old-key`) once
  they have, and the server certificate moves to the new CA. Emergency:
  `admin ca rotate --revoke-old` retires every existing CA at once and
  collectors enrol again; a collector with a certificate of a retired CA
  is told so. A running server reloads the CA files within 10 seconds;
  rotations are audited. `admin create-token` prints the fingerprint of
  the CA that signs the server certificate (the previous CA during a
  rotation).
- Expiry warnings: the server logs `certificate expires soon` 30 days
  before the internal CA, a CA being replaced or a server certificate
  ends, and `/healthz` reports `"certificates":"ok"` or `"expiring"`.
- Retention for every table that grows (migration 0015): finished jobs,
  batch records, superseded attribute values (never the current value of
  a key), old addresses and names of a device (never its latest of each
  kind), interfaces, physical links, sessions, known browsers, enrolment
  tokens, change expectations and ended one-off maintenance windows, each
  a class with a default and an allowed range. Merge decisions about a
  device that no longer exists go too. The task deletes in batches of
  short transactions and records each class's last run.
  `scanit-server admin retention list` and `admin retention set CLASS
  PERIOD` (bounds per class, audit log at least 180 days, audited), a new
  read-only `scanit.v1.RetentionService` (`proto/scanit/v1/retention.proto`,
  admin, audited) and an Admin > Retention tab. Pruning the audit log
  writes an audit row with the count.
- Deletion commands, dry run unless `--yes`, batched under the site lock
  and audited with their counts: `scanit-server admin purge collector
  ID|NAME` removes everything only one (revoked) collector contributed,
  including the devices left without other evidence, and derives the
  remaining devices' facts and the shared edges' volumes again; `admin
  purge device ID` erases one device with everything naming it (right to
  erasure). Conversations and physical links now record the collectors
  that reported them (`collectors`, backfilled for conversations from
  their volume reports).
- Map: zone groups. Above 16 zones the overview folds zones that belong
  together into one node with a count and summed edges: by name pattern
  (office-b001 … office-b049, detected), else by Purdue level or zone kind;
  the Groups control on the map toolbar picks the grouping, lists every
  group, opens or folds one, or all, and switches device clustering. A
  folded group is a stacked box tagged with its zone count; an open group
  keeps its zones in a dashed frame whose caption folds it again. Click,
  Enter on the selected group or the list open it in place; actions are
  announced; the state stays in the URL (`grp=`, `gx=`). The selection panel
  of a group lists its zones and links to their devices. Numbered zone
  titles keep their end when truncated (`offi…b012`), and a wall of small
  zones keeps its headers without the per-zone kind breakdown.
- Filter: `zone:none` selects the devices without a zone (device lists,
  GetGraph, GetGraphSummary). The map's "No zone" node now opens into its
  devices (click, Enter, the Groups list or the selection panel).
- Change history, phase 1 (`docs/design/change-history.md`): migration 0011
  (`change_events`, `device_history`, `device_coverage`, cursors, triage,
  expectations, `sites.track_personal_history`, retention classes for change
  events, device history, coverage and merge decisions);
  `device.appeared`, `conversation.appeared` (with hourly digests; new
  IT-to-internet conversations are digest-only), `external.appeared`,
  `link.appeared` and `identity.merged|split|moved` events written in the
  ingest transaction, with OT-aware severity rules
  (`internal/server/changes`); `ChangeService` (`ListChanges`,
  `CountChanges`, `MarkChangesSeen`, `TriageChanges`); the event backfill
  (`scanit-server backfill-changes`, also run by `migrate` and
  `serve --migrate`); demo events in `seed-demo`.
- Changes page: operators and admins triage a change (acknowledged,
  investigating, expected, clear) from its row.
- Filter key `new:<7d` (first seen) for devices, the graph and the
  conversation list. `ExternalEndpoint` carries `first_seen` and
  `last_seen`.
- The change filter takes a minus to exclude (`-kind:digest`), commas for
  alternatives (`zone:cell-a,cell-b`) and quoted values, as the advice of
  its errors says.
- `CountChanges` gains `*_capped` flags and counts each severity on its own;
  `ListChanges` gains `total_capped`.
- `Conversation.remote_access_via_external_id`: a hop from a VPN-assigned
  address is tied to its vendor by the server, in the lists and in
  `GetConversation`, so viewers, who do not see the account, get the same
  paths and vendor as operators; the conversation panel links to that
  third party.
- `MergeRecord.kept_device_name`, and merges record both devices' names in
  their decision.
- `ListJobsRequest.site_id` and `JobRecord.collector_name`.
- Mock backend: a "Big Plant (55 zones)" site of about 10,000 devices with
  49 numbered office zones and unzoned devices, to demo zone groups.
- `scanit-server healthcheck`, used by the compose file and the server
  image; the compose file can bind the collector port to one address
  (`SCANIT_COLLECTOR_ADDR`).
- API contract `proto/scanit/v1` (collector, query and admin services) and
  generated Go code; database schema from `db/migrations/0001_init.sql`,
  with a retention table and default retention periods per data class.
- Nix dev shell, Makefile targets and a throwaway PostgreSQL script.
- Community files: licence (Apache-2.0), notice, contributing guide, code of
  conduct, security policy, governance.
- Deployment files: hardened systemd units, Containerfiles, a compose file,
  the collector's local policy and credentials formats, and a sample
  separate Zeek service (`deploy/systemd/zeek-scanit.service`, sysusers and
  tmpfiles files, `deploy/zeek/site.zeek`).
- `scripts/quickstart.sh` (`make up`, `make demo`, `make down`): the compose
  stack in one command, with generated secrets, an admin account, the demo
  site and a sample import through a collector container. The server image
  contains the built web app.
- CI, CodeQL, dependency review and release workflows; Dependabot
  configuration; golangci-lint configuration.
- Release workflow: reproducible builds of four targets, `SHA256SUMS`
  signed with Sigstore, SLSA provenance and a CycloneDX SBOM, a draft
  release; an `images` job builds the server and collector images from the
  tagged source for linux/amd64 and linux/arm64, pushes them to ghcr.io,
  signs them keylessly with cosign, attaches an SBOM and provenance, and
  lists the image digests in a signed asset (`docs/deployment.md` explains
  how to verify and pin them). It has not run yet.
- `scripts/third-party-notices.sh` writes `THIRD_PARTY_NOTICES` (Go modules
  compiled into the binaries, the Go standard library, production npm
  packages of the web app) and fails on a licence outside the allow-list;
  the release ships it in every archive and both images next to `LICENSE`
  and `NOTICE`. `go-licenses` is in the dev shell.
- Documentation: architecture, threat model, OT safety, privacy (with a
  personal-data table and a reusable DPIA summary), deployment, licensing,
  `docs/collection.md` (each collection path, including the passive sensor,
  the host agent per operating system, access logs per format and
  remote-access hints), `docs/operations.md` (review queues, conflicting
  authority, revocation, certificates, retention, backup and restore,
  compromise), `docs/limitations.md`, `docs/release-checklist.md` and
  `docs/release-notes-draft.md`.

### Changed

- Single sign-on, claim mode: a role the provider withdraws is now cleared
  on the account (it shows without a role) rather than kept, so a later
  switch to app mode cannot give it back. The next sign-in still maps the
  claim.
- `scanit-server admin create-user` on an existing account also enables
  it again and clears a pending one-time password; `admin set-password`
  clears a pending one-time password.
- Self-issued server certificates are never valid beyond their CA.
- `admin ca status` shows the site of each collector, and a certificate
  whose expiry is unknown reads "pending, certificate expiry unknown"; such
  a collector now holds `admin ca finish` back like one with a valid
  certificate (`--force` overrides).
- Filter language: `NOT`, `OR`, `AND`, `||` and parentheses are refused
  with the way to say it (`-kind:plc` to exclude, `kind:plc,hmi` for
  alternatives) instead of silently matching nothing, and a `zone:` value
  naming no zone of the site and no zone kind is an "unknown zone" error,
  in every filter: devices, map, flows, conversations, the change feed and
  the Remote access page. The web app treats `-` as negation like the
  server.
- Undoing a merge gives each device back what it had: the merge records
  what moved (`merge_decisions.detail.undo`, deleted after the undo) and
  the undo restores attributes, interfaces, services, software, processes,
  evidence, links and the conversations that moved whole, re-derives both
  devices' facts, and puts the pair back in the review queue (reason
  `merge_undone`) instead of dismissing it; it is still never merged
  automatically again. Conversations both devices had with the same peer
  stay on the survivor (see `docs/operations.md`).
- Counts at the server cap read "10,000+". The home "New in…" tiles no
  longer share one capped flag: devices and external peers are counted by
  the server when only part of the changes was read, the other tiles are
  marked as lower bounds, and a capped 0 reads "not counted". The oldest
  loaded day on the Changes page says it counts what is loaded so far; the
  home heading says which window stands in for a first visit.
- "Marked as seen" on the Changes page quotes the unseen totals from
  `CountChanges` as they were when the page opened (capped as "10,000+")
  and always names critical changes, instead of counting the loaded page.
- The map overview keeps devices without a zone (one node under "No zone")
  and counts them.
- Info rows of the change feed drop the "No rule ranks this change above
  information." line; a merge of two records with the same name reads as a
  duplicate.
- After confirming a merge on Review, the inline banner keeps one button in
  place: Undo, then "Open" the restored record, instead of moving focus into
  the device panel.
- The Containerfiles cross-compile in their build stages
  (`--platform=$BUILDPLATFORM`), so multi-platform images need no
  emulation, and copy `LICENSE`, `NOTICE` and, when present,
  `THIRD_PARTY_NOTICES` to `/usr/share/doc/scanit/`.
- CI fails the database tests instead of skipping them when
  `DATABASE_URL` is missing (`SCANIT_REQUIRE_DB=1`), and lints the
  workflows, YAML files, Containerfiles and shell scripts.
- `scripts/quickstart.sh` names the collector state volume after
  `COMPOSE_PROJECT_NAME`, so a second stack keeps its own enrolment.
- The compose file serves the user API over TLS from the server's internal
  CA, because the server refuses plain HTTP outside loopback.
- Server shutdown: both listeners stop accepting at once and drain in
  parallel; requests still running after the 20 s drain are cancelled so
  the database pool closes; the compose file allows 30 s before killing the
  server. `/healthz` is served with the API headers (`no-store`).
- Deployment files and documentation use the real commands, flags and file
  formats: `scanit-server serve`, `migrate`, `admin create-user`,
  `admin create-token`, `admin zone-policy` (incremental, with its
  detection switches), `admin undo-merge`, `admin zone-summary`;
  `scanit-collector enroll`, `run`, `import` (`--replay`, idempotent),
  `bundle`; one JSON file for SNMP credentials; `--trusted-proxies`,
  `--push-rate-per-minute`, `--max-new-devices-per-hour`, `/healthz`, the
  CA fingerprint printed by `admin create-token`, the flow receiver flags,
  `--data-dir`, `allow_service_detection`, `allow_os_detection` and the
  hard maxima of the local policy.
- README status table, quick start (followed literally and corrected),
  privacy and OT safety pages state what the code does today, with the
  known gaps found in review.

### Fixed

- The Jobs tab listed the jobs of every site; it now lists the current
  site's (`ListJobsRequest.site_id`), and shows the collector's name, never
  its id, when the collector is not in the current list.
- `scanit-server` command line: `admin --help`, and `-h`, `--help` or
  `help` after `maintenance-window`, `retention`, `ca` and `purge`, print
  the usage and exit 0 instead of an "unknown subcommand" error; a missing
  site or zone no longer suggests a `--create` flag to commands that have
  none; a malformed device or window id is reported as such before the
  database is queried (no `SQLSTATE 22P02`).
- Web app accessibility (WCAG 2.2 AA audit in Chromium with axe-core, every
  route, light and dark, desktop and 375px): no page scrolls sideways on a
  phone (visually hidden table headers escaped their scroll box; the
  header, table toolbars, page headers and access-path rows fit); focus
  returns to its origin after the command palette and the detail panel
  close; keyboard-focused table rows show a 2px ring; scrolling tables are
  focusable; the map links to its devices as a table; the sign-in page is a
  landmark with invalid fields marked; contrast of the flow matrix labels
  and 24px targets in the change feed; per-page document titles and a
  polite announcement on navigation; the toast area is a named polite
  region. axe-core checks of every page run in the unit tests.
- Keyboard focus is kept after new actions: after triage on a Changes row
  focus returns to the row's Triage button (the next row's when an expected
  change leaves the feed); after a merge on Review it goes to the inline
  Undo; the site-switch warning in the device panel is an alert whose
  button takes the focus when the panel opened by link, and no longer sits
  under the panel's close button.
- Web app robustness: a page that throws shows an error inside the shell
  instead of blanking the app; a 401 from a write signs out like one from a
  read, and signing in returns to the same view with a notice; a failed
  background session check no longer replaces the app; connection failures
  and permission refusals read as plain sentences; "Mark all as seen" says
  when it failed.
- The Changes page no longer turns `NOT kind:plc` into a "What: plc" chip
  (the opposite meaning), keeps only the last of `zone:a OR zone:b`, or
  ignores `(((`: what the chips cannot say is sent as typed and refused by
  the server, and filter errors show as "The filter is not valid" with the
  server's advice instead of "Could not read the change feed".
- `/remote?q=zone:nope` shows the unknown-zone error (the page filters
  paths in the browser and silently matched nothing).
- The undo-merge dialog names each record as the merge recorded it, instead
  of the survivor's current name, which can be the other record's hostname
  ("nas-01" into "nas-01").
- Phone layouts (375px): the devices filter error no longer overlaps the
  empty-state heading and the example queries wrap; Changes row actions
  take their own line instead of overlapping the "by …" line, and the
  triage badge stays inside its border; the zone matrix scrolls sideways;
  merge cards put names on their own line.
- QA fixes in the web app: saving a zone no longer wipes the Purdue level of
  IT and DMZ zones, and a saved zone is confirmed; the home OT exposure
  answer counts third parties as well as the internet; sign-in back-off
  reads "Too many attempts. Try again in N s" and a refused request is no
  longer reported as a wrong password; device links open in the device's
  own site (or say it belongs to another) and the last site used is the
  default per browser; enrolment pre-ticks only passive modes for
  passive-only zones and labels the collector address as an assumption;
  sign-out goes home with no return path; a third click on a sort header
  returns to the default sort; rail counts read 99+ and no longer truncate
  "Changes"; the avatar uses the account name; the quarantine queue
  explains how its count relates to the tab; Review has a level-one heading
  for viewers.
- A serial that the device reported and its traffic also gave away is
  listed once among its identifiers.
- `.containerignore` is honoured by Docker builders too.
- Map zone groups: "Automatic (…)" always names what automatic picks for
  the site (it showed the dimension chosen by hand), and each choice says
  how many groups it makes; the Groups button reads "Groups · 1 folded"
  (icon only on narrow screens); `gx=` and the other map list parameters
  are encoded once (`gx=prefix%3A1%3Aoffice-b`), older doubly encoded links
  still work; one compact number format on the map (9996 read raw next to
  "10k"); "No zone" and the zones of an open group fit their headers.
- Opening a zone group of 12 zones or more shows that group on its own
  (`gf=`), framed, with a "Whole map" action and Escape to go back, instead
  of reflowing the whole map into an unreadable grid.
- On a phone the map lenses are one menu button, so the map keeps the room.
- A purged device: its page and panel say "This device no longer exists"
  with a way back, without a retry; device panels refetch when the window
  gets the focus back and after any "not found", instead of showing the
  device until a reload.
- A single sign-on error on the sign-in page is cleared by the next
  attempt instead of staying next to "Invalid username or password".
- Creating a job is confirmed with a toast.
- The one-time password is shown larger, with a reminder to copy it before
  closing; the Retention tab gives the exact `scanit-server admin retention
  set <class> <period>` line per class, with a copy button.
- Maintenance windows: a window open now is shown in zones that need none,
  "Open now" in a passive-only zone adds "(no active jobs in passive-only
  zones)", and times in the window's zone are followed by the viewer's own
  time when it differs.

### Security

Findings are described in `docs/threat-model.md` ("Code review status").
Every fix below made after the fifth review has regression tests but is
not yet verified by the security team.

- F-62 (medium: opt-in through an overlapping zone) fixed. For an active
  job, the part of a target inside another zone's CIDRs must be inside
  that zone's own allowed subnets, at `CreateJob`, at hand-out and on the
  collector, which receives the overlapping zones with their opt-in
  (`Policy.overlap_ranges`). See the upgrade note on older collectors.
- F-55 (high: maintenance window bypassed through an overlapping zone)
  fixed. For an active job, the window rule of every zone whose CIDRs
  overlap a target applies, at `CreateJob`, at hand-out and on the
  collector, and the effective window is their intersection. The collector
  receives the windowed zones its opt-in reaches
  (`Policy.windowed_ranges`). Denied subnets of every zone apply as well.
- F-56: concurrent wrong passwords (password change and sign-in) are
  counted before the slow hash, so a burst no longer bypasses the back-off.
  Waiting for a hashing slot respects the request deadline.
- F-57: an interrupted `admin ca rotate --revoke-old` still retires the old
  CA when it is recovered (`ca-emergency` marker).
- F-58: when the identity provider withdraws a person's role, the existing
  account's sessions end. Refused single sign-ons record issuer and sub.
- F-59: the role refresh at single sign-on takes the user-administration
  lock; a demotion of the last admin by the provider applies and is audited
  (`oidc-last-admin-demoted`). With `--local-login-admins-only`, the last
  enabled local admin cannot be disabled, demoted or deleted.
- F-60: user administration re-checks the acting admin under the lock; an
  admin cannot enable their own account.
- F-61: `PollJobsResponse.server_time`, and a collector whose clock is more
  than the 2-minute window margin from the server's refuses active jobs
  under a window. The maintenance-window limit per site holds under
  concurrent creations. `--local-login-admins-only` ends sessions that
  local non-admins opened before it was set. The Users page states that
  deleting a single sign-on account is no ban.
- F-41 (high: a host agent adopting another device) fixed: an agent
  sighting that names another device by a MAC, address or name is queued,
  never applied, at binding and afterwards; an `agent_id` identifier is
  refused anywhere but in the agent's own device sighting (or naming its
  own bound host), which closes taking a device over through a link end, a
  conversation end or a sighting of another source. F-48 (trust-on-first-use
  binding) narrowed accordingly; its residual is accepted and documented.
- F-49 (zone misplacement of link endpoints) fixed: an authoritative
  sighting with an address of its zone takes over a device of another zone
  that holds only MAC addresses and no facts, without review and without
  deleting anything; the move is recorded as a merge decision (`move`, kind
  `zone`) and an `identity.moved` event (field `zone`).
- F-50 (regression from the F-49 fix) fixed: a takeover needs a device with
  no placement and an address inside the target zone's CIDRs; a device
  learned in an OT or `passive_only` zone is never moved to another zone
  automatically (the claim goes to conflicting-authority review); a
  site-wide switch's bare LLDP/CDP neighbour sighting is a placeholder, not
  a placement; a zone move out of an OT zone is rated warning and shows in
  the feed of the zone it left.
- F-51 fixed: an address outside every zone CIDR no longer lets a
  zone-bound collector place a device another zone's switch learned; it
  still creates new devices and places one only its own switch learned.
- F-52 fixed: `UpsertZone` and `admin zone-policy` take the site lock
  before changing the policy, so switching `collect_access_accounts` off
  waits for an ingest batch in flight and scrubs what it stored.
- F-42 fixed: known-device cookies are forgotten with the sessions on a
  password or role change, stop shortening the back-off after failed
  logins and are dropped after three; at most ten per account.
- F-43 fixed: a server-side `collect_access_accounts` switch per zone
  (migration 0010, default off), sent to collectors and applied on ingest
  to every source (see the upgrade notes).
- F-44 fixed by making `--modes` required on both sides of enrolment (see
  the upgrade notes).
- F-45 fixed in the web app: when `/auth/me` answers with another subject or
  role, or with no session, every cached response is removed before the new
  identity is shown, so a viewer signing in on a shared browser never sees
  an operator's cached accounts or domains.
- F-18 (in part): the session cookie has the `__Host-` prefix, and `jobs`,
  `merge_decisions` and `attributes` have retention (see the upgrade
  notes).
- `GetConversation` computes the third-party attribution from the account
  before withholding the account from viewers; a viewer test checks that no
  account name reaches the response.
- Release workflow (F-53): the `images` and `release` jobs run in the
  `release` environment; create it with required reviewers before the
  first release (`docs/release-checklist.md`).
- Accepted for now and documented: F-46, F-47, F-54; F-48 narrowed, its
  residual accepted.
- Five internal security reviews and a review of the new features
  (maintenance windows, single sign-on, user administration, CA rotation),
  summarised in `docs/threat-model.md`: findings F-01 to F-61, and F-62
  found afterwards. No independent external security review has been done.
