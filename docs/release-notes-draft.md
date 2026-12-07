# scanit v0.1.0-rc.1 (draft release notes)

This is a draft for the first release candidate. It is not published, and
the items of [release-checklist.md](release-checklist.md) that are not
ticked still have to be done before it is.

scanit is **pre-alpha**. It has been built, run and tested on development
machines and synthetic data, never in a plant and never against real
switches, PLCs, VPN concentrators or firewalls. Do not deploy it near a
control system before reading [OT safety](ot-safety.md), and read
[privacy](privacy.md) before collecting from networks that carry people's
traffic. What is unproven or not done is listed in
[limitations](limitations.md). There has been **no independent external
security review**: the project's internal reviews (five rounds, and one of
the features added since) do not count as one.

## What is delivered

- **Collection**, all outbound from the collector to the server over
  mutual TLS: bounded active scanning with nmap (only subnets explicitly
  allowed, at a capped packet rate, refused by the collector's own local
  policy as well as by the server); SNMP, LLDP, CDP, MAC and ARP tables from
  switches and routers; NetFlow v5 and v9, IPFIX and sFlow v5 and flow CSV
  import; a passive sensor driving Zeek (Modbus and DNP3 with stock Zeek;
  S7comm, EtherNet/IP, BACnet and PROFINET only with ICSNPP packages, not
  shipped and not tested); a Linux host agent (inventory, packages,
  sockets with their processes); VPN and firewall logs (OpenVPN,
  WireGuard, strongSwan, pfSense/OPNsense filterlog, CEF, two documented
  CSV/JSON formats) with remote-access tool hints; file imports and offline
  bundles.
- **OT safety**: `passive_only` zones are never targeted; active scanning
  is opt-in per subnet, rate limited and checked by the server and again
  by the collector against its local policy file. **Maintenance windows**
  (weekly in an explicit time zone, or one-off; per zone or site): OT
  zones require one for active jobs by default, the server refuses a job
  outside an open window and the collector stops it when the window
  closes, with a two-minute margin and a clock-skew check. A zone that
  overlaps another cannot be used to scan that zone outside its windows,
  its denied subnets or its own opt-in.
- **Identity**: devices merged from their identifiers with trust classes per
  source; zone authority with a conflicting-authority review queue; merge
  candidates and quarantined sightings reviewed by a person; merge history
  and undo.
- **Web app**: home answers, map, devices, flows, external endpoints,
  remote access (third-party paths and who reaches a device), coverage,
  change feed with per-user "new to me" and triage, review queues, admin
  (zones, maintenance windows, collectors, enrolment, jobs per site, users,
  retention). One filter
  language everywhere, which refuses `NOT`, `OR`, `AND` and parentheses with the way to say it,
  and refuses a `zone:` naming no zone (`zone:none` selects the devices
  without one). The map groups zones on large sites (name pattern, Purdue
  level or kind) and opens each group in place. Audited for WCAG 2.2 AA in
  Chromium, desktop and 375px.
- **Accounts**: local accounts with argon2id passwords and a sign-in
  back-off; **single sign-on with OpenID Connect** (off by default, one
  identity provider, a local break-glass admin can be kept). By default
  scanit decides the roles: a first sign-in waits for an admin to approve
  it with a role on Admin > Users, with no access meanwhile, and an
  optional group gate decides who may ask; `--oidc-role-source=claim`
  maps the role from an ID token claim at every sign-in instead; **user
  administration** in Admin > Users (create with a one-time password,
  roles, reset, disable, delete, sign out everywhere; the last admin is
  protected; audited).
- **Privacy by default**: domains and remote-access accounts are collected
  only in zones where an admin switched them on; viewers never receive
  accounts, and processes and domains of conversations with a person's
  machine are withheld from them. **Retention** covers every table that
  grows, with periods an admin sets within bounds (`admin retention`;
  read-only in the web app), and **purge** commands delete one collector's
  contributions or one device with everything naming it (right to
  erasure), dry run first, audited.
- **Operations**: hardened systemd units, container images and a compose
  stack (`scripts/quickstart.sh`), **rotation of the internal CA** (planned
  with both CAs trusted until `admin ca finish`, or emergency), certificate
  expiry warnings, health checks, and a release workflow that builds
  reproducibly, signs with Sigstore and attaches SBOMs and provenance (it
  has not run yet).

The full list is in [CHANGELOG.md](../CHANGELOG.md).

## Upgrade notes

For installations built from an earlier commit of the repository:

- **Single sign-on roles are now given in scanit by default.** A
  deployment that maps roles from the provider must set
  `--oidc-role-source=claim` (`SCANIT_OIDC_ROLE_SOURCE=claim`) to keep its
  behaviour; the server refuses to start with `--oidc-role-map` in the
  default `app` mode and says so. Switching to `app` keeps every existing
  account's role (docs/operations.md, "Switching the role source").

- **OT zones need a maintenance window for active jobs.** An nmap scan or
  SNMP walk for a collector in a non-passive OT zone is refused until a
  window is defined (`scanit-server admin maintenance-window add`, or
  Administration, Maintenance windows) or the zone is exempted
  (`admin maintenance-window require --requirement not-required`). Passive
  collection is not affected.
- **Retention pruning starts after the upgrade** (migration 0015). The
  first hourly run after the upgrade deletes finished jobs older than 180
  days, batch records older than 30 days, attribute values superseded for
  180 days (the current value of each key stays), addresses and names a
  device has not used for 180 days (its latest stays), interfaces and
  links not seen for 180 days, and merge decisions about deleted devices.
  Check `scanit-server admin retention list` and lengthen a class first if
  you need that data.
- **Everyone signs in again once.** The session cookie is now
  `__Host-scanit_session`; a session held in the old cookie is revoked at
  the next sign-in or sign-out.
- **`migrate` clears stored remote-access accounts in zones where the switch
  is off.** `collect_access_accounts` is off by default. Where accounts are
  wanted, switch it on first (`scanit-server admin zone-policy
  --collect-access-accounts`, or the zone form), then migrate.
- **`--modes` is now required on both sides of enrolment**:
  `scanit-server admin create-token --modes …` and
  `scanit-collector enroll --modes …`. An enrolment that states no modes is
  refused, and every refusal names the modes the token allows.
- **Older collectors do not enforce the new overlapping-zone rules until
  they are upgraded.** A job that reaches into another zone needs that
  zone's maintenance window (F-55) and its own opt-in (F-62). The server
  enforces both for every collector; a collector older than this release
  does not apply them on its side. Upgrade collectors together with the
  server.
- **CA rotation needs upgraded collectors.** A collector from before CA
  rotation does not fetch the new CA: upgrade every collector before a
  planned rotation (`admin ca rotate`), or enrol it again afterwards.
- Run `scanit-server migrate` (or `serve --migrate`) before starting the new
  server: it applies the schema changes and back-fills the change feed.

## Security status

- **There has been no independent external security review.** The
  project's own internal reviews do not count as one.
- No critical or high finding is known to be open. The fixes made after the
  fifth internal review (F-41 to F-45, F-49 to F-52) and after the review
  of the new features (F-55 to F-61, and F-62 found afterwards) have
  regression tests in the repository but have **not yet been verified** by
  the security team. Accepted for now: F-46 (volume inflation within one
  trust class), F-47 (Windows service output discarded), F-48
  (trust-on-first-use host agent binding), F-54 (pnpm pinned by version
  only in the server image). Details in
  [threat-model.md](threat-model.md#code-review-status).
- The release jobs run in a `release` environment that a maintainer must
  protect with required reviewers before tagging (F-53).

## Known OT gaps

Repeated from [ot-safety.md](ot-safety.md#known-gaps), with their
workarounds there:

- Collectors older than this release do not apply the overlapping-zone
  rules themselves (F-55, F-62): upgrade them with the server.
- Maintenance windows rely on synchronised clocks; a skew the server and
  the collector share with the plant is not detected. A job stopped at the
  window end is reported as failed, and a pending job is not tied to the
  window it was created in.
- nmap's service and OS detection probes are not strictly bounded by
  `--max-rate`: keep both off in OT zones (the default).
- A collector that cannot reach the server keeps its last policy for jobs it
  already holds: put permanent restrictions in the local policy file.
- The flow receiver's exporter allow-list compares forgeable UDP source
  addresses: bind it to a management interface and filter it on the host.
- The map can place a device in the wrong zone until an operator decides:
  zone CIDRs and local policy files, not device records, decide what may be
  scanned.
- The server accepts zone packet rates far above what the collector applies:
  set `max_packets_per_second` in every local policy file.
- Live capture needs privileges on Zeek: run Zeek in its own service.
- Frames injected on the capture segment can create devices that do not
  exist: use a tap or a mirror session carrying only the cell's traffic.
- The ICSNPP decoders have not been tested by the project.

## Known limits of this candidate

Besides [limitations.md](limitations.md): the collector API address on the
enrolment form is an assumption to check; a large open zone group is shown
on its own, without its edges to the rest of the site; single sign-on supports one identity provider and no
back-channel logout; CA status and retention changes are in the CLI only.
Windows and macOS binaries are built but untested: treat them as
experimental.

## Reporting problems

Security problems, including unsafe behaviour towards OT devices: see
[SECURITY.md](../SECURITY.md). <!-- TODO(maintainers): the private reporting
link is a placeholder in SECURITY.md until the forge settings are done. -->
