# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/).
The project intends to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
from its first release. No version has been released yet.

## [Unreleased]

### Added

- API contract `proto/scanit/v1` (collector, query and admin services) and
  generated Go code.
- Database schema `db/migrations/0001_init.sql`, with a retention table and
  default retention periods per data class.
- Nix dev shell, Makefile targets and a throwaway PostgreSQL script.
- Project documentation: architecture, threat model, OT safety, privacy,
  deployment, licensing.
- Community files: licence (Apache-2.0), notice, contributing guide, code of
  conduct, security policy, governance.
- Deployment files: hardened systemd units, Containerfiles, a compose file,
  and proposed formats for the collector's local policy and credentials.
- `scripts/quickstart.sh` (`make up`, `make demo`, `make down`): the compose
  stack in one command, with generated secrets, an admin account, the demo
  site and a sample import through a collector container. The server image
  now contains the built web app.
- CI, CodeQL, dependency review and release workflows; Dependabot
  configuration; golangci-lint configuration.
- Change history, phase 1 (`docs/design/change-history.md`): migration 0011
  (`change_events`, `device_history`, `device_coverage`, cursors, triage,
  expectations, `sites.track_personal_history`, retention classes for change
  events, device history, coverage and merge decisions); `device.appeared`,
  `conversation.appeared` (with hourly digests; new IT-to-internet
  conversations are digest-only), `external.appeared`, `link.appeared` and
  `identity.merged|split|moved` events written in the ingest transaction,
  with OT-aware severity rules (`internal/server/changes`); a new
  `ChangeService` (`ListChanges`, `CountChanges`, `MarkChangesSeen`,
  `TriageChanges`); the event backfill (`scanit-server backfill-changes`, also
  run by `migrate` and `serve --migrate`); demo events in `seed-demo`.
- Filter key `new:<7d` (first seen) for devices, the graph and the
  conversation list. `ExternalEndpoint` now carries `first_seen` and
  `last_seen`.
- Release workflow: an `images` job builds the server and collector images
  from the tagged source for linux/amd64 and linux/arm64, pushes them to
  ghcr.io, signs them keylessly with cosign and attaches an SBOM and SLSA
  provenance; the release lists the image digests in a signed asset.
  `docs/deployment.md` explains how to verify and pin them.
- `scripts/third-party-notices.sh` writes `THIRD_PARTY_NOTICES` (Go modules
  compiled into the binaries, the Go standard library, production npm
  packages of the web app) and fails on a licence outside the allow-list.
  The release ships it in every archive and both images next to `LICENSE`
  and `NOTICE`. `go-licenses` is added to the dev shell.

### Changed

- The Containerfiles cross-compile in their build stages
  (`--platform=$BUILDPLATFORM`), so multi-platform images need no
  emulation, and copy `LICENSE`, `NOTICE` and, when present,
  `THIRD_PARTY_NOTICES` to `/usr/share/doc/scanit/`.
- CI fails the database tests instead of skipping them when
  `DATABASE_URL` is missing (`SCANIT_REQUIRE_DB=1`).
- `scripts/quickstart.sh` names the collector state volume after
  `COMPOSE_PROJECT_NAME`, so a second stack keeps its own enrolment.

- Deployment files and documentation now use the real commands, flags and
  file formats of the server and the collector: `scanit-server serve`,
  `migrate`, `admin create-user`, `admin create-token`, `admin zone-policy`;
  `scanit-collector enroll`, `run`, `import`, `bundle`; one JSON file for
  SNMP credentials.
- The compose file serves the user API over TLS from the server's internal
  CA, because the server refuses plain HTTP outside loopback.
- README status table and quick start reflect the delivered first milestone.
- Privacy and OT safety documents state what the code does today and list
  the known gaps found in review.

- Third security round (documentation and deployment): `docs/collection.md`,
  an operator's guide to each collection path (active scan, SNMP, flow
  export, host inventory, file import, offline bundles); and
  `docs/release-checklist.md`, what remains before a first release.
- The compose file and the server image check the server's health with
  `scanit-server healthcheck`; the compose file can bind the collector port
  to one address (`SCANIT_COLLECTOR_ADDR`).
- Deployment documentation covers `--trusted-proxies`,
  `--push-rate-per-minute`, `--max-new-devices-per-hour`, `/healthz`,
  `admin undo-merge`, `admin zone-summary`, the incremental
  `admin zone-policy` and its detection switches, the CA fingerprint printed
  by `admin create-token`, the collector's flow receiver flags, `import
  --replay` and idempotent imports.
- The collector's local policy documentation and sample files cover
  `allow_service_detection` and `allow_os_detection` and the hard maxima;
  the warning about an unbounded server packet rate is removed because the
  collector now caps it.
- CI lints the workflows, YAML files, Containerfiles and shell scripts.
- Fifth security round (documentation and deployment): `docs/operations.md`
  (review queues, conflicting authority, revocation, certificates, retention,
  backup and restore of the database and the CA, compromise) and
  `docs/limitations.md` (everything unproven or not done); the collection
  guide covers the host agent per operating system, access logs per format
  and remote-access hints; the deployment guide covers the separate Zeek
  service, Windows service registration and upgrade notes; a sample Zeek
  service (`deploy/systemd/zeek-scanit.service`, sysusers and tmpfiles
  files, `deploy/zeek/site.zeek`); the README quick start was followed
  literally and corrected (token modes, a committed nmap fixture); the
  privacy page has a final personal-data table and a reusable DPIA summary.
- Fourth security round (documentation): the collection guide covers the
  passive sensor (three ways to run it, privileges on Zeek only, the
  addressed-interface refusal, which industrial protocols are decoded with
  stock Zeek and which only with the untested ICSNPP packages, limits) and
  the enrolment mode each path needs; the deployment guide covers running
  Zeek in its own service, the commands that need `--data-dir`, the review
  queue and its retention class; the licensing page covers Zeek and the
  ICSNPP packages; the README status table shows phase 3 delivered with
  limits.
- Web app accessibility (WCAG 2.2 AA audit in Chromium with axe-core, every
  route, light and dark, desktop and 375px): no page scrolls sideways on a
  phone any more (visually hidden table headers escaped their scroll box;
  the header, table toolbars, page headers and access-path rows now fit);
  focus returns to its origin after the command palette and the detail
  panel close; keyboard-focused table rows show a 2px ring; scrolling
  tables are focusable; the map links to its devices as a table; the
  sign-in page is a landmark with invalid fields marked; contrast of the
  flow matrix labels and 24px targets in the change feed fixed; per-page
  document titles and a polite announcement on navigation. axe-core checks
  of every page run in the unit tests.
- Web app robustness: a page that throws shows an error inside the shell
  instead of blanking the app; a 401 from a write signs out like one from a
  read, and signing in returns to the same view with a notice; a failed
  background session check no longer replaces the app; connection failures
  and permission refusals read as plain sentences; "Mark all as seen" says
  when it failed.
- Filter language: `NOT`, `OR`, `AND`, `||` and parentheses are refused
  with the way to say it (`-kind:plc` to exclude, `kind:plc,hmi` for
  alternatives) instead of silently matching nothing, and a `zone:` value
  naming no zone of the site and no zone kind is an "unknown zone" error.
  The web app treats `-` as negation like the server.
- QA fixes in the web app: saving a zone no longer wipes the Purdue level of
  IT and DMZ zones, and a saved zone is confirmed; the home OT exposure
  answer counts third parties as well as the internet; sign-in back-off reads
  "Too many attempts. Try again in N s" and a refused request is no longer
  reported as a wrong password; device links open in the device's own site
  (or say it belongs to another) and the last site used is the default per
  browser; enrolment pre-ticks only passive modes for passive-only zones and
  labels the collector address as an assumption; sign-out goes home with no
  return path; a third click on a sort header returns to the default sort;
  rail counts read 99+ and no longer truncate "Changes"; the avatar uses the
  account name; the zone matrix scrolls sideways on a phone and merge cards
  wrap names; the quarantine queue explains how its count relates to the tab.
- Undoing a merge now gives each device back what it had: the merge records
  what moved (`merge_decisions.detail.undo`, deleted after the undo) and the
  undo restores attributes, interfaces, services, software, processes,
  evidence, links and the conversations that moved whole, re-derives both
  devices' facts, and puts the pair back in the review queue (reason
  `merge_undone`) instead of dismissing it; it is still never merged
  automatically again. Conversations both devices had with the same peer
  stay on the survivor (see docs/operations.md). The dialog says exactly
  that and a toast confirms the undo.
- Counts at the server cap read "10,000+": `CountChanges` gains
  `*_capped` flags and counts each severity on its own, `ListChanges` gains
  `total_capped`. The home "New in…" tiles no longer share one capped flag:
  devices and external peers are counted by the server when only part of
  the changes was read, the other tiles are marked as lower bounds, and a
  capped 0 reads "not counted" instead of "nothing new". The oldest loaded
  day on the Changes page says it counts what is loaded so far; the home
  heading says which window stands in for a first visit.
- The map overview keeps devices without a zone (one node under "No zone")
  and counts them.
- Remote access: a hop from a VPN-assigned address is tied to its vendor
  by the server (`Conversation.remote_access_via_external_id`), so viewers,
  who do not see the account, get the same paths and vendor as operators.
- A serial that the device reported and its traffic also gave away is
  listed once among its identifiers.
- Changes: operators and admins can triage a change (acknowledged,
  investigating, expected, clear) from its row; info rows drop the
  "No rule ranks this change above information." line; a merge of two
  records with the same name reads as a duplicate; `zone:` with an unknown
  zone is an error, as in the other filters.

### Security

- F-41 (host agent adopting another device) fixed: an agent sighting that
  names another device by a MAC, address or name is queued, never applied,
  at binding and afterwards; an `agent_id` identifier is now refused
  anywhere but in the agent's own device sighting (or naming its own bound
  host), which closes taking a device over by planting the agent identifier
  through a link end, a conversation end or a sighting of another source.
  F-48 (trust-on-first-use binding) narrowed accordingly and documented.
- F-49 (zone misplacement of link endpoints) fixed: an authoritative
  sighting with an address of its zone takes over a device of another zone
  that holds only MAC addresses and no facts, without review and without
  deleting anything; the move is recorded as a merge decision (`move`,
  kind `zone`) and an `identity.moved` event (field `zone`).
- F-50 (regression from the F-49 fix) fixed: a takeover now needs a device
  with no placement and an address inside the target zone's CIDRs. A
  device learned in an OT or `passive_only` zone is never moved to another
  zone automatically: the claim goes to conflicting-authority review. A
  site-wide switch's bare LLDP/CDP neighbour sighting is a placeholder, no
  longer a placement. A zone move out of an OT zone is rated warning and
  shows in the feed of the zone it left (`zone:` filter).
- F-51 fixed: an address outside every zone CIDR no longer lets a
  zone-bound collector place a device another zone's switch learned. It
  still creates new devices, and places one that only its own switch
  learned, so zones without CIDRs keep discovering.
- F-52 fixed: `UpsertZone` and `admin zone-policy` take the site lock
  before changing the policy, so switching `collect_access_accounts` off
  waits for an ingest batch in flight and scrubs what it stored.
- Release workflow: the `images` and `release` jobs run in the `release`
  environment. Create it with required reviewers before the first release
  (`docs/release-checklist.md`).
- Internal security review of the first milestone; open findings are tracked
  in `docs/threat-model.md` under "Code review status".
- Third internal review: verification of the fixes for findings F-01 to F-18
  (twelve fixed, five partly fixed, one note still open) and review of the
  flow receiver, the nmap XML parser, SNMP decoding, CSV import, bundles,
  the spool, certificate renewal and the newer server RPCs. New findings
  F-19 to F-31 (one high, six medium) are listed in the threat model;
  `docs/privacy.md` and the OT safety "Known gaps" table were updated to the
  code as it stands.
- Fifth internal review: of the round-four findings, F-23, F-32 to F-40
  are fixed; F-19 and F-25 partly (conflicts are queued and nothing is
  deleted, but the first placement stays until review; the known-device
  cookie survives a password change). First review of the host agent,
  access-log adapters, remote-access detection, per-source volumes,
  account redaction and migrations 0007 to 0009, with the upgrade path
  tested on a populated database. New findings F-41 to F-49: one high (a
  host agent can attach its identity to another device), two medium.
- Fourth internal review: of the round-three findings, F-20, F-21 (across
  sites), F-22, F-24, F-26, F-27, F-28, F-29 and F-30 are fixed; F-23, F-25
  and F-31 partly; F-19 (zone authority, first come) is still open. First
  review of the passive sensor, the review queue, the ranking cache and
  migrations 0005 and 0006. New findings F-32 to F-40 (three medium) are in
  the threat model; privacy and OT safety pages updated.
- F-43: switching a zone's `collect_access_accounts` off (`UpsertZone`,
  `admin zone-policy --collect-access-accounts=false`) clears the
  remote-access accounts already stored for the zone, and `migrate` clears
  those of every zone that does not allow them. **Upgrading clears stored
  accounts of zones where the switch is off (the default)**: switch it on
  first where accounts are wanted.
- F-44: an enrolment must state its modes (it used to get {netgear, scan}
  whatever the token allowed); refusals name the token's modes and the
  `--modes` to give.
- F-18: the session cookie is now `__Host-scanit_session`; the old cookie's
  session is revoked at the next sign-in or sign-out (everyone signs in
  again once after the upgrade).
- Server shutdown: both listeners stop accepting at once and drain in
  parallel; requests still running after the 20 s drain are cancelled so the
  database pool closes; the compose file allows 30 s before killing the
  server. `/healthz` is served with the API headers (`no-store`).
- Threat model updated: F-42, F-43 and F-44 marked fixed with their tests.
- F-45 fixed in the web app: when `/auth/me` answers with another subject or
  role, or with no session, every cached response is removed before the new
  identity is shown, so a viewer signing in on a shared browser never sees an
  operator's cached accounts or domains.
- No release exists. Nothing in this repository has had an independent
  security review.
