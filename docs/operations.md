# Operations

Day-two operation of a scanit server and its collectors: the review queues,
revocation, certificates, retention, backup and restore, and what to do
when something is compromised. Installation is in
[deployment.md](deployment.md); what each collection path does is in
[collection.md](collection.md).

> **Status.** scanit is pre-alpha. The procedures below use the commands
> and RPCs that exist in the code reviewed on 2026-12-06. Where a task has
> no tool yet, the page says so and gives the SQL or the manual step.

## Roles

| Role | Can |
|---|---|
| `viewer` | Read the map, devices, conversations and summaries. Process lists of workstations and mobiles, remote-access accounts and domains contacted by personal machines are withheld. |
| `operator` | Everything a viewer can, without the withholding; create jobs (inside a maintenance window where the zone requires one); work the review queues (merge candidates, quarantined sightings, undo a merge). |
| `admin` | Everything; sites, zones and their policies, maintenance windows, enrolment tokens, revoking collectors, users. |

## Users

Admins manage accounts in the web app, **Admin > Users**. The table lists
every account with its kind (local or single sign-on), role, status, last
sign-in and active sessions. Every change is written to the audit log with
the admin who made it.

| Task | Web app (Admin > Users, row actions) | Server host |
|---|---|---|
| Create a local account | **New local user**: name, optional display name and e-mail, role. scanit shows a one-time password once | `admin create-user` (you choose the password) |
| Approve a single sign-on account (app mode) | **Waiting for approval > Approve…**: pick a role; admin needs an explicit confirmation | `admin set-role oidc:<name> <role>` |
| Reject a request (app mode) | **Waiting for approval > Reject…**: the account is kept, disabled | none (`admin set-role` approves even a rejected account) |
| Change a role | **Change role…** (local accounts, and single sign-on accounts in app mode) | `admin set-role <subject> <role>`, or `admin create-user` again with `--role` (local) |
| Reset a forgotten password | **Reset password…**: a new one-time password, shown once | `admin set-password` |
| End every session of an account | **Sign out everywhere…** | `admin revoke-sessions --username` |
| Keep someone out | **Disable…**; **Enable** lets them back in | `admin create-user` enables a disabled account again |
| Remove an account | **Delete…** (the audit log keeps its name) | none |
| Change one's own password | Account menu > **Change password** (local accounts, any role) | `admin set-password` |

- **One-time passwords.** A new local account and a reset password get a
  random one-time password (20 characters). It is shown once in the web
  app, never stored in clear, never logged. Hand it over by a safe channel.
  Whoever signs in with it can do nothing but choose their own password
  (at least 12 characters), and the server enforces that.
- **What ends sessions.** A role change, a disable and a password reset end
  every session of the account and forget its known browsers. Changing
  one's own password ends one's other sessions.
- **Safety rules.** An admin cannot demote, disable, enable, delete or
  reset their own account, and nobody can demote, disable or delete the
  last active admin: make another account admin first. With
  `--local-login-admins-only`, the last enabled local admin (the
  break-glass account) is kept the same way, even when single sign-on
  admins exist. An admin disabled or demoted while a change of theirs is
  in progress cannot complete it.
- **Single sign-on accounts** are created at their first sign-in. Their
  name and e-mail come from the identity provider at every sign-in, so they
  cannot be edited here, and they have no scanit password. Where their role
  comes from depends on `--oidc-role-source` (below). Disable such an
  account to keep its owner out whatever the provider says. Deleting it is
  no ban: the next sign-in creates it again. Removing someone at the
  provider does not end a scanit session already open: disable the account
  or sign it out everywhere as well. When the provider still authenticates
  the person but they lose access (claim mode: no rule grants a role any
  more; app mode: they left `--oidc-allowed-groups`), their next sign-in
  attempt is refused and ends the sessions of the existing account (audit
  `oidc-role-withdrawn`). In claim mode the role is also **cleared**: the
  account shows on the Users page under **Without a role** until the
  provider grants one again at a later sign-in. (Before this change the
  last granted role stayed on the account.) In app mode the role is kept,
  since scanit, not the provider, gave it.
- **A browser used by several people.** When a person is refused at sign-in
  or lands on the waiting page, any session that browser still held (the
  previous person's) is ended (audit `logout`) and its cookie cleared.
- **The provider demotes the last admin** (claim mode only). The provider
  is authoritative: the demotion applies even when it leaves no enabled
  admin. The server logs a warning and audits `oidc-last-admin-demoted`.
  Recover with `admin create-user` or `admin set-role` on the server host
  (below). In app mode the provider never changes a role.

### Approving single sign-on accounts

With `--oidc-role-source=app` (the default), a person's first single
sign-on creates their account **with no role**. They get no session, so they
can reach nothing; their browser shows that the account waits for an
administrator, with their name and the provider. The Users tab shows how
many requests wait, and lists them under **Waiting for approval**.

- **Approve…** gives a role (viewer by default; admin only after ticking an
  explicit confirmation). The person signs in again and has that role from
  then on: the provider never changes it, an admin does (**Change role…**,
  which ends their sessions like for a local account). Audit `UpdateUser`
  with `approved: true`.
- **Reject…** disables the account. It is kept on purpose: the person
  cannot sign in, and signing in again does not put them back in the queue
  (they see "your scanit account is disabled"). To change your mind,
  **Enable** it (the request comes back to Waiting for approval, still with
  no role) or **Delete…** it (their next sign-in asks again). Audit
  `UpdateUser` with `rejected: true`. A rejected request cannot be given a
  role while disabled: enable it first. Tick several requests (or **Select
  all**) and **Reject selected…** to reject a batch after one confirmation.
- **Entry gate.** With `--oidc-allowed-groups`, only members of those groups
  can ask; others are refused at sign-in ("not given access") and get no
  account. A member who leaves the groups is refused at their next sign-in,
  which also ends their sessions (their role is kept for when they return).
- **Bound.** At most `--oidc-max-pending` requests (default 500, 1 to
  100000) wait at once; rejected ones do not count. Past that, new first
  sign-ins are refused ("cannot take new access requests", audit `login`
  with reason `queue-full`, and a server log warning) until some are
  approved, rejected or deleted: after a flood, select them all and reject
  them in one go.
- **No admin yet.** A new installation in app mode is administered through
  the local admin made with `admin create-user`: sign in with single
  sign-on once, then approve your own account from the local admin, or on
  the server host:

  ```sh
  scanit-server admin set-role oidc:alice admin
  ```

  `admin set-role SUBJECT ROLE` approves a waiting account or changes any
  account's role, enables it again (break-glass, like `create-user`), ends
  its sessions and forgets its known browsers, refuses to demote the last
  enabled admin, and is audited (actor `cli`, action `set-role`). The
  subjects are shown on the Users page (`oidc:<name>`, `local:<name>`).
  Unlike the web app, it does not keep the last enabled *local* admin under
  `--local-login-admins-only`: it is the break-glass path itself, run by
  someone with access to the server host. Check that a local admin remains
  when you demote one with it.
- **Making someone admin** (approval or **Change role…**, local or single
  sign-on) needs ticking an explicit confirmation in the dialog.

### Switching the role source

- **From claim to app.** Every existing single sign-on account keeps the
  role it has now; from then on it is managed on the Users page and no
  sign-in changes it. An account whose role the provider had withdrawn has
  no role (claim mode clears it), so it does not get it back: it waits for
  approval like a new request. Accounts withdrawn before this version
  still carry their last role: review the single sign-on accounts that have
  not signed in for a while before switching. Remove `--oidc-role-map` and `--oidc-default-role`
  (the server refuses to start with them in app mode), and consider
  `--oidc-allowed-groups` with the groups the role map used, so that the
  same people may still ask. People who never signed in yet will wait for
  approval at their first sign-in.
- **From app to claim.** Roles come from the provider again: each account's
  role is overwritten at its next sign-in by what `--oidc-role-map` gives
  (and the sessions of a changed role end), or the sign-in is refused when
  nothing matches. Accounts still waiting for approval get their role the
  same way at their next sign-in; on the Users page they can only be
  rejected. Remove `--oidc-allowed-groups`.
- Either way, check the Users page after the switch, and keep a local admin.
- **`--local-login-admins-only`** also ends sessions that local accounts
  other than admins opened before the flag was set: they stop working at
  their next request.
- **Locked out.** If no admin can sign in (forgotten password, provider
  down with `--local-login-admins-only`), run
  `scanit-server admin create-user --username <admin> --role admin` on the
  server host: it sets a new password, enables the account and clears a
  pending one-time password. For a single sign-on admin (app mode), run
  `scanit-server admin set-role oidc:<name> admin` instead.

## Review queues

Both queues are in the web app (Review) and need the operator role. Every
decision is written to the audit log with the person who took it.

### Merge candidates

The server never merges two established devices on the strength of one
sighting. When a sighting ties them together (a shared serial number, MAC
address or host name), the pair is queued with the reason.

- **Merge** when the two records are the same machine. The merge is
  recorded and appears in the device's merge history.
- **Dismiss** when they are different machines. The pair is pinned: it is
  never proposed again and never merged automatically.
- **Undo** a merge from the device's merge history, or from the server host
  with `scanit-server admin undo-merge --decision <id> --reason <text>`. An
  address move is recorded but cannot be undone this way. What undo restores:
  - The merged-away device comes back with its identifiers, characteristics
    (attributes), interfaces, services, software, processes, stored
    evidence (observations), physical links and the conversations that
    moved whole. The kept device gets back the characteristic values the
    merge replaced, and both devices' vendor, model, name and the other
    derived facts are computed again from what each now holds.
  - What cannot be separated stays on the kept device: a conversation both
    devices had with the same peer (their traffic was added up), a
    conversation between the two devices (it was removed), and anything the
    kept device learned after the merge, including newer values of the
    characteristics the merge brought.
  - The undo is recorded as a split: the pair is never merged automatically
    again. It goes back to the review queue (reason "merge undone") so a
    person decides: merge again, or dismiss to keep them apart for good.
  - The record of what moved is kept in the merge decision until the undo,
    then deleted. Merges recorded by versions before this one only hold the
    identifiers: undoing them moves the identifiers back, and the rest
    re-attaches as new sightings arrive.

### Quarantined sightings

A collector bound to a zone may change only its own zone. What it reports
about another zone is not applied: it is kept, with its content, in the
quarantine queue. Entry kinds:

| Kind | Meaning | Usual decision |
|---|---|---|
| Foreign device or address | A collector described a device or an address of another zone | Discard, unless that collector really should be trusted for that zone (then also consider binding it to the right zone or making it site-wide) |
| Transit conversation | A collector that does not observe passing traffic reported a conversation between two other zones | Discard |
| Address-less sighting | A zone-bound collector named a MAC address or serial number nobody knew, without an address of its zone | Apply if the device belongs to that collector's zone |
| Conflicting authority | Two collectors each placed the same device in their own zone with an address there | See below |

**Apply** replays the sighting under the collector's identity with
site-wide authority, after the same checks as on ingest. It is refused when
the collector has been revoked, or when the collector sent different
content since you loaded the queue (reload and decide again). **Discard**
keeps the entry as discarded; later repeats are only counted.

### Conflicting authority

When two zone-bound collectors each report the same device (same MAC or
serial number) with an address of their own zone, the server does not move
the device: it stays where it was first placed, and both claims are queued.
Typical causes and the decision:

- A device that really moved between zones (re-cabled, re-addressed): apply
  the claim of its current zone.
- A device with legs in two zones (a gateway, a dual-homed server): keep the
  placement you want to see on the map and discard the other claim; the
  device remains reachable by both addresses.
- A wrong or hostile report: discard it, and find out why that collector
  saw that MAC address or serial number.

Until you decide, the map shows the first placement and the facts of the
first collector; the other collector's facts wait in the queue. Review this
kind of entry first.

The same review opens when a collector of another zone claims a device that
was learned in an OT or `passive_only` zone: the device is in that zone, or
the switch whose tables named it is (threat model F-50). Such a device never
leaves the zone automatically. Apply the claim only if the device really
moved.

A device known only by its MAC address from another zone's switch tables
moves without review to the zone that reports it with an address inside
that zone's CIDRs (F-49). An address outside every zone CIDR is enough to
create a device. It places an existing device only when the device was
learned in the reporting collector's own zone alone (F-51); otherwise the
sighting is quarantined. A zone without CIDRs therefore still discovers its
devices. A device its own switch did not learn waits in the queue until you
decide, or until the zone gets CIDRs.

After an upgrade from a version before the fourth review, device
placements made by earlier versions are marked unreviewed and are not
treated as authoritative until a collector of the zone sees the device again
or an operator confirms it.

## Maintenance windows

In a zone that requires one (by default every OT zone), active jobs (nmap
scans, SNMP walks) are created, handed out and run only while a
maintenance window is open; the collector stops a job still running when
the window closes. The windows of every zone whose ranges overlap a
target apply, so a zone nested in another one cannot be scanned around
its windows through the outer zone's collector. A collector whose clock
is more than two minutes from the server's refuses such jobs and logs
why: synchronise both with NTP. The rule and its limits:
[ot-safety.md](ot-safety.md#maintenance-windows).

Manage windows in the web app (Administration, Sites and zones, Maintenance
windows: admin role; the state of each zone is visible to every role in the
job form) or on the server host:

```sh
# Every Tuesday and Thursday, 02:00 to 04:00 Paris time, in zone cell-2.
scanit-server admin maintenance-window add --site Plant --zone cell-2 \
  --label "weekly OT maintenance, agreed with the automation team" \
  --days tue,thu --start 02:00 --duration 2h --time-zone Europe/Paris
# Once, for every zone of the site.
scanit-server admin maintenance-window add --site Plant --label "annual shutdown" \
  --from 2026-12-24T06:00:00+01:00 --until 2026-12-24T18:00:00+01:00
# Requirement per zone, whether a window is open now, and the windows.
scanit-server admin maintenance-window list --site Plant
scanit-server admin maintenance-window delete --id <id from list>
# An IT zone can be made to require a window; an OT zone can be exempted.
scanit-server admin maintenance-window require --site Plant --zone lab \
  --requirement required   # or not-required, or default
```

Every change is in the audit log (`UpsertMaintenanceWindow`,
`DeleteMaintenanceWindow`, `SetZoneWindowRequirement`; the last records the
value before and after). Exempting an OT zone is the sensitive direction:
review those entries.

What operators see:

- The job form says whether the collector's zone has a window open now, or
  when the next one is, and does not let an active job be created outside
  one. The server refuses it anyway (`refused by the safety policy: ... no
  maintenance window is open now (next: ...)`).
- A job that was still pending when the window closed is rejected when the
  collector polls ("refused by the server when handing out"), never kept
  for the next window.
- A job stopped by the collector at the window end is failed with "stopped
  at the end of the maintenance window"; its observations until then are
  kept.
- A collector whose local policy file lists `active_windows` rejects a job
  outside them with `outside a maintenance window: the local policy file's
  active_windows are closed`. Its `status` command shows which side requires
  windows.

## Collectors

### Revoking a collector

Revoke a collector in the web app (Admin, Collectors) or with the
`RevokeCollector` RPC (admin role). Revocation takes effect on its next
call: every collector call checks the certificate against the database.
Pending jobs of that collector are failed. Revoke as part of
decommissioning its host, and when its key may have been copied. To delete
what it sent, see [Deleting data](#everything-one-collector-contributed).

### Certificates

- A collector certificate is valid for 30 days by default
  (`--collector-cert-ttl` on the server). A running collector renews it on
  its own after two thirds of its lifetime; a renewal whose answer was lost
  is retried with the current certificate.
- A collector that was stopped past the expiry must enrol again with a new
  token.
- The collector API's server certificate is issued by the internal CA when
  `serve` starts, for the names in `--tls-hosts`, for 90 days (never beyond
  the CA), and re-issued 7 days before its end and when a CA rotation is
  finished, without a restart. Change the names and restart to get a new
  one.
- The internal CA (`ca.key`, `ca.crt` in the server's data directory) is
  valid for 10 years. It is replaced with `admin ca rotate`, below.
- The server warns 30 days ahead when the internal CA, a CA being replaced
  or a server certificate (internal or given with `--tls-cert` /
  `--user-tls-cert`) nears its end: a `certificate expires soon` line in
  the log at start and twice a day, and `"certificates":"expiring"` in
  `/healthz` (otherwise `"ok"`).

### Rotating the internal CA

Run every `admin ca` command on the server host with the server's data
directory (`--data-dir` or `SCANIT_DATA_DIR`) and database, as root or as
the service user: files a rotation writes get the data directory's owner.
A running server reloads the CA files within 10 seconds and logs
`internal CA set reloaded`; no restart is needed. Every change is in the
audit log (`ca.rotate`, `ca.rotate.emergency`, `ca.finish`, actor `cli`).

```sh
# systemd install
sudo scanit-server admin ca status --data-dir /var/lib/scanit-server \
  --database-url-file /etc/scanit/secrets/database-url
# compose
podman compose -f deploy/compose.yaml exec server scanit-server admin ca status
```

`admin ca status` lists the CAs (active, previous during a rotation,
retired) with fingerprint, expiry and key file, the **server CA** (the
fingerprint collectors pin at enrolment), and every collector that is not
revoked: which CA issued the certificate of its last call, whether it
trusts the active CA, and whether it has moved.

#### Planned rotation

Use it before the CA expires, or when policy asks for a new key. Nothing
has to be done on the collectors. Collectors older than this version do not
fetch the new CA: upgrade them first (status shows them as "collector too
old"), or enrol them again after the rotation.

1. Back up the data directory and the database (Backup and restore).
2. `admin ca rotate`. A new CA becomes active; the current one becomes the
   previous CA (`ca-previous.key`, `ca-previous.crt`). During the
   transition:
   - client certificates of both CAs are accepted;
   - every certificate issued (enrolment, renewal) comes from the new CA;
   - the server certificate stays with the previous CA, so that collectors
     which do not have the new CA yet can still authenticate the server;
   - every poll carries the bundle of both CAs; the collector stores it in
     `server-ca.pem` and, when its certificate comes from the previous CA,
     renews at once instead of at two thirds of its lifetime;
   - `admin create-token` prints the previous CA's fingerprint (the server
     CA): enrol new collectors with it, as usual. A `--ca` file for
     enrolment must hold the previous CA (`ca-previous.crt`) until finish.
3. Watch `admin ca status` until every collector shows `moved`: a running
   collector moves within one or two poll intervals. A collector that is
   offline moves when it is back, as long as its certificate is still
   valid.
4. If browsers trust the internal CA for the user API
   (`--user-tls-internal`), add the new `ca.crt` to them now: the user API
   certificate moves to the new CA at finish.
5. `admin ca finish`. It refuses while a collector that is not revoked and
   whose certificate has not expired still depends on the previous CA, and
   names it: wait, revoke it, or finish with `--force` and enrol it again.
   On finish the previous CA is retired: its certificate is kept in
   `ca-retired/<sha256>.crt` (so that a collector still using it is told
   what to do), its key is deleted, or kept as
   `ca-retired/<sha256>.key` (0600) with `--archive-old-key`. Within 10
   seconds the server certificates are re-issued by the new CA, and at
   their next poll collectors drop the old CA from their trust store.
6. Back up the data directory again: the new `ca.key` is now the one to
   keep.

A collector whose certificate still comes from the retired CA (offline
during the whole transition) is refused with "this collector's certificate
was issued by an internal CA that has been retired (CA rotation) ...
enrol the collector again with a new token". Enrol it again (step 3 of the
emergency procedure).

The default is to delete the old key at finish: nothing needs it any more,
and a deleted key cannot leak later. Archive it only if a policy requires
it, and then move it off the server.

#### Emergency rotation

Use it when the CA key may have been read: from the data directory, a
backup, or the server host. Whoever holds the key can mint collector
certificates and impersonate the server to collectors, so the old CA must
stop being trusted at once, and collectors must not take their new trust
from the server.

1. Contain first: see "The server or its database" below. If the server
   host itself is compromised, rebuild it before going on.
2. On the server host: `admin ca rotate --revoke-old`. Every existing CA
   (the active one and, during a planned rotation, the previous one) is
   retired at once, a new CA is created, and within 10 seconds the server
   refuses every certificate the old CAs issued and presents a server
   certificate from the new CA. Keys of the retired CAs are deleted; with
   `--archive-old-key` they are kept in `ca-retired/` for forensics (move
   them off the server). The command prints the new fingerprint. If the
   command is interrupted (killed, host restart), the next server start or
   `admin ca` command completes it, retirement included: a `ca-emergency`
   marker in the data directory records that the old CA must go. Check
   with `admin ca status` that no previous CA is listed.
3. For each collector, with a new token:

   ```sh
   # server host
   scanit-server admin create-token --site Plant --zone office --modes scan
   # collector host: replaces the key, certificate and trust store
   scanit-collector enroll --force --server https://scanit.example:8443 \
     --token-file /run/scanit/token --ca-fingerprint '<new fingerprint>' \
     --name office-1 --modes scan
   ```

   Compare the fingerprint over a channel the attacker does not control
   (`admin ca status` on the server console, not a log shipped over the
   network). A collector does not adopt a CA from the server here: it can
   no longer authenticate the server, and logs "the server's certificate
   is not signed by a CA this collector trusts ... enrol this collector
   again". A collector that already trusted the new CA and calls with an
   old certificate is told by the server to enrol again.
4. Revoke the old collector rows (Admin > Collectors): the re-enrolled
   collectors are new rows. Then review the audit log for `collector.enroll`
   and `collector.renew` events you cannot account for since the suspected
   exposure.
5. Browsers that trust the internal CA for the user API need the new
   `ca.crt`.
6. Back up the new data directory.

## Retention

Every table that grows has a retention class: a row of the `retention`
table with a period in days. The server enforces them every hour (at start,
then hourly), deletes in batches of short transactions so ingest is never
held up, and logs what each class removed (`retention removed data`, one
attribute per class). Pruning the audit log is itself audited: an
`audit_log` row with the actor `retention`, the action
`retention.audit_pruned` and the count.

```sh
# every class: period, allowed range, last run and what it removed
scanit-server admin retention list
# change one, within its range (audited, actor "cli"); days or weeks
scanit-server admin retention set observations 14
scanit-server admin retention set audit_log 60w
```

Admins see the same list, read-only, in the web app under **Admin >
Retention**. A change takes effect at the next hourly run. The allowed
range of each class is in `admin retention list`; the audit log cannot go
below 180 days, merge decisions below 30 (the undo window), batch records
below 7 (a collector resending a batch after a short outage must not be
counted twice).

The classes, their defaults and what each one removes (and keeps) are
listed in [privacy.md](privacy.md#retention); read it before lengthening
any period.

## Deleting data

Two commands delete data on demand. Both are a **dry run** by default: they
print, per class, what would go. `--yes` deletes, in batches of short
transactions under the site lock (ingest keeps running), and writes an
audit row (actor `cli`) with the counts, never with a deleted value. The
counts of a dry run are what the purge removes when nothing changes in
between.

### Everything one collector contributed

For a collector that sent data it should not have (a wrong network, a bad
import, a decommissioned customer collector):

```sh
scanit-server admin purge collector importer-2            # dry run, by name or id
scanit-server admin purge collector importer-2 --site Lyon  # when the name is not unique
scanit-server admin purge collector importer-2 --yes --revoke
```

The collector must be revoked first (in **Admin > Collectors**, or
`--revoke` with `--yes`): a live collector would send its data again. Its
row stays, revoked, as the record of its enrolment. The purge removes:

- its raw evidence, volume reports, attribute values, inventory rows it
  reported last, external facts, quarantined sightings, jobs and batch
  records;
- the conversations and physical links only it reported, with their
  volumes and change events;
- the devices left without any other evidence (no fact, inventory row,
  edge or raw evidence from anyone else), with their identifiers, change
  events and merge decisions, and the external endpoints left without a
  conversation or a fact.

What another collector reported too stays: a conversation or a link loses
the collector from its provenance and its volumes are derived again from
the other reports; a device keeps its other facts, and its shown values
(vendor, model, name...) and sources are derived again from them.

Limits: the provenance of edges is recorded since migration 0015, so an
edge last seen before it has unknown provenance and stays; interfaces,
services, software and processes record only the collector that reported
them last, so a row both reported goes if the purged collector was last
and comes back at the other collector's next sighting; identifiers record
no collector, so a device that stays keeps them (old addresses and names
age out with `stale_identifiers`); a conversation that stays keeps the
domains, process names and source names it collected; hourly and daily
volumes older than the one-minute retention cannot be separated by
collector and stay.

### One device (right to erasure)

```sh
scanit-server admin purge device 3f6c...   # dry run
scanit-server admin purge device 3f6c... --yes
```

Erases the device and the records merged into it: identifiers, attribute
values, interfaces, services, software, processes, physical links,
conversations with their volumes, raw evidence, state history, coverage,
change events, merge decisions, review pairs and quarantined sightings
naming it, and the external endpoints only its conversations reached. A
record merged into another device is refused: undo the merge, or erase the
survivor. The audit log keeps who read or changed the device (by id).
Raw evidence of other devices that names it (a switch's MAC table, a peer's
conversation) is not searched: it ages out with `observations`. A device
still on the network comes back as a new device at its next sighting: stop
collecting it first (zone CIDRs, collector policy).

## Backup and restore

| What | Where | Why it matters |
|---|---|---|
| The database | PostgreSQL | Inventory, history, accounts, audit log |
| The internal CA | `ca.key` and `ca.crt` in the server's data directory (`/var/lib/scanit-server`, or the `server-state` volume of the compose file); during a rotation also `ca-previous.key` and `ca-previous.crt`; `ca-retired/` holds the certificates (and archived keys) of retired CAs | **The CA key is the crown jewel.** Whoever holds it, together with write access to the database, can mint collector identities. Without it, every collector must enrol again. |
| Collector policy and credential files | `/etc/scanit/collector/` on each collector | Written by the plant; recreate by hand if lost |

Collector keys are not backed up: enrol a collector again instead.

```sh
# database, from the server host (custom format, compressed)
pg_dump --format=custom --file=scanit-$(date +%F).dump "postgres://scanit@127.0.0.1:5432/scanit"

# the CA, as root; keep it in a separate, encrypted location
tar -C /var/lib/scanit-server -czf scanit-ca-$(date +%F).tar.gz --ignore-failed-read ca.key ca.crt ca-previous.key ca-previous.crt ca-retired
```

Encrypt both, store them apart from each other and from the server, and
limit who can read them. Test a restore:

```sh
createdb scanit_restore
pg_restore --dbname=scanit_restore --no-owner scanit-YYYY-MM-DD.dump
```

To restore a server: install the same or a newer scanit version, restore the
database, put the CA files (`ca.key` and any other key mode 0600, `ca.crt`,
and `ca-previous.*` and `ca-retired/` if the backup has them) back into the data
directory, and start `serve` with `--migrate` (a newer version upgrades the
schema). Collectors reconnect with their existing certificates.

## Upgrades

1. Back up the database and the CA as above.
2. Replace the binaries (or images) and restart `serve` with `--migrate`,
   or run `scanit-server migrate` first.
3. Read the release notes. After upgrading from a version before the
   fourth review: device placements made by earlier versions are marked
   unreviewed and are not treated as authoritative until a collector of the
   zone sees the device again or an operator confirms it; enrichment facts
   carried over from earlier versions rank below every live source and are
   replaced as soon as any collector reports the same fact. Review device
   zones and external enrichment once the collectors have reported again.

## If something is compromised

### A collector

1. Revoke it at once (web app or `RevokeCollector`).
2. Isolate its host and treat it like any compromised host of its zone.
3. Find what it sent: every observation keeps its `collector_id`.

   ```sql
   select kind, source, count(*), min(observed_at), max(observed_at)
   from observations where collector_id = '<id>' group by 1, 2;
   ```

4. Discard its open entries in the quarantine queue.
5. Delete what only it contributed, after looking at the counts of the dry
   run ([Deleting data](#everything-one-collector-contributed)):

   ```sh
   scanit-server admin purge collector <id>
   scanit-server admin purge collector <id> --yes
   ```

   Its evidence, facts, edges only it reported and devices nobody else
   reported go; the facts of the other collectors show again.
6. If it had the `agent` mode, check which device its agent identifier is
   attached to (`identifiers` of kind `agent_id`) and look for open
   `agent_adoption` entries in the review queue: an agent that named
   another device was queued, not applied (F-41 in the
   [threat model](threat-model.md#code-review-status)). Revoking the
   collector releases its agent identifier for the host's real agent.
7. Enrol a replacement with a new token after the host is rebuilt.

A collector's local policy file is on its own host: a compromised server
cannot loosen it, but a compromised collector host can. Review the policy
file and the scan drop-in of the replacement before it runs.

### The server or its database

- Assume the inventory is known to the attacker (it is a map of the
  network) and that jobs and zone policies may have been changed. Check the
  audit log for job creation, zone policy changes and token creation.
- Collectors with a local policy file still refuse anything outside it.
  Check each local policy file; they are the last line of defence.
- If the CA key may have been read: follow the emergency rotation
  (`admin ca rotate --revoke-old`, then enrol every collector again with a
  new token and the new `--ca-fingerprint`; see Rotating the internal CA).

### A user account

Disable it in Admin > Users (or reset its password, or change its role to
`viewer` while you investigate; on the server host `admin set-password` or
`admin create-user`): each ends its sessions and forgets its known
browsers. A single sign-on account must also be dealt with at the identity
provider, but disabling it in scanit is what keeps it out of scanit at once. Failed logins and
`login.account_under_attack` events are in the audit log. A browser that
signed in before keeps a known-device cookie that lets it log in while the
account is being guessed from elsewhere; the cookie is forgotten after 3
failed logins presented with it, and an account keeps at most 10 known
browsers (threat model F-42).
