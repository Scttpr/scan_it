# Privacy

scanit inventories devices, not people. But devices are used by people, and
some of what scanit records can be linked to a person: an address, a host
name, a user name, the domains a workstation contacts.

This page lists that data, the minimisation decisions already taken, what an
operator should consider before deploying, and what the code must do. It is
derived from `proto/scanit/v1/` and `db/migrations/0001_init.sql`.

The guidance for operators is not legal advice. Involve your data protection
officer.

## Principles

1. **No payloads.** Packet contents are never collected.
2. **No raw flows.** Collectors aggregate traffic into time buckets before
   anything leaves them.
3. **Off by default.** Process arguments and user names are collected only
   when a policy switch enables them.
4. **Retention per data class**, stored in the `retention` table and enforced
   by a server task.
5. **Self-hosted, no telemetry.** scanit sends nothing to the project or to
   any third party. The data controller is the organisation that deploys it.
6. **Provenance.** Every fact keeps its source, so it can be traced and
   removed.

## Data inventory

"Personal?" answers whether the data can relate to an identifiable person in
a typical deployment. "Default" is the collection state with no policy
switch changed. Phase is the roadmap phase that starts collecting it.

Retention values are the defaults inserted by the migrations.

### Collected about the network

| Data class | Where (table / message) | Personal? | Purpose | Default | Phase | Default retention | Visible to |
|---|---|---|---|---|---|---|---|
| IP addresses of devices | `devices.primary_ip`, `identifiers`, `interfaces.ips`, `services.ip` | Yes, when the device is a workstation, phone or home router of one person | Identify and locate devices | On | 1 | With the device: 365 days after last seen (`stale_devices`). An address the device has not used for 180 days goes, except its latest (`stale_identifiers`) | All roles |
| MAC addresses | `devices.primary_mac`, `identifiers`, `interfaces.mac` | Yes, same condition. Includes personal phones on guest or office Wi-Fi if those zones are in scope | Identify devices; derive vendor; place devices on switch ports | On | 1 | With the device | All roles |
| Host names and FQDNs | `identifiers`, `devices.display_name` | Often: many organisations name workstations after their user (`jdupont-laptop`) | Identify devices | On | 1 | With the device; a name not seen for 180 days goes, except the latest (`stale_identifiers`) | All roles |
| Serial numbers, agent identifiers | `identifiers` | Indirectly, through an asset register | Strong identity for merging | On | 1 (agent: 4) | With the device | All roles |
| Device attributes: vendor, model, OS, firmware, description | `attributes`, `devices` | Rarely | Inventory | On | 1 | The current value of each key with the device; a superseded or outvoted value 180 days after it was last reported (`stale_attributes`) | All roles |
| Device attribute `contact` (SNMP `sysContact`) | `attributes` | **Yes, often**: a name, an e-mail address or a phone number of an administrator | Know who is responsible for a device | **Off**: needs `--snmp-collect-contact` on the collector **and** `collect_snmp_contact` on the zone. A `contact` column in a devices CSV is stored regardless | 1 | As other attributes: the current value with the device | All roles |
| Device attribute `location` (SNMP `sysLocation`) | `attributes` | Sometimes: a room or desk | Locate a device | On | 1 | As other attributes | All roles |
| Interfaces: name, VLAN, description, speed, state | `interfaces` | Rarely; port descriptions sometimes contain a person's or room name | Topology | On | 1 | 180 days after last seen (`stale_interfaces`) | All roles |
| Open services and banners | `services` | Rarely; a banner can contain a host name | Inventory, later vulnerability matching | On, where active scanning is allowed | 1 | 180 days after last seen (`stale_services`) | All roles |
| Installed software | `software` | Weakly: reveals what a person installed on their workstation | Inventory | Needs the host agent | 4 | 180 days after last seen (`stale_software`) | All roles |
| Running processes: name, path, listening sockets | `processes` | Yes on a workstation: shows what a person is running. A path can contain a profile directory with a user name; the host inventory replaces it with `<user>` when user names are off | Explain which program holds a port or a conversation | Needs the host agent | 4 | 30 days after last seen (`stale_processes`) | Operator and admin for workstation and mobile devices; all roles for other devices |
| Process user name | `processes.username`, `ProcessSighting.user` | **Yes** | Tell a service account from an interactive user | **Off** (`collect_usernames`) | 4 | 30 days after last seen | As processes |
| Process arguments and environment | No field exists in the contract | **Yes**, can contain file names, URLs and secrets | Not collected | **Off** (`collect_process_args`); cannot be transmitted today | 4 | Not stored | Nobody |
| Physical links | `physical_links` | No | Cabling map | On | 1 | 180 days after last seen (`stale_links`) | All roles |
| Conversations: who talked to whom, protocol, port, first and last seen | `conversations` | **Yes** for a workstation: communication metadata of one person | Communication map; find unexpected internet and third-party paths | Needs a flow or sensor collector | 2 | 180 days after last seen (`stale_conversations`) | All roles |
| Traffic volumes per conversation and time bucket | `flow_stats` | Yes, same condition: shows when a person's device was active | Time slider, baselines | Needs a flow or sensor collector | 2 | 60 s buckets 7 days; hourly 90 days; daily 730 days | All roles |
| Destination domains per conversation (DNS, TLS server name) | `conversations.dst_domains`, `ConversationSighting.dst_domain` | **Yes, sensitive** for a workstation: it is a browsing profile. Domains can reveal health, union, religious or political interests | Name external endpoints | Needs a flow or sensor collector | 2 | With the conversation: 180 days after last seen | Operator and admin when either end is a workstation or mobile device; all roles otherwise |
| Process names per conversation | `conversations.src_processes`, `dst_processes` | Yes on a workstation | Process-level edges | Needs the host agent | 4 | With the conversation | As destination domains |
| External endpoints: IP, domain, AS, country, category | `external_endpoints` | Sometimes: the home address of a teleworker or a contractor | Classify internet and third-party access | Needs a flow or sensor collector | 2 | 180 days after last seen, once no conversation refers to them | All roles, except the domain: withheld from viewers for every endpoint a workstation or mobile device talks to (G13). One copy per site |
| DHCP host names and client addresses seen by the passive sensor | `identifiers`, `attributes` | Yes on workstation segments: device names often carry a person's name | Identify devices from traffic | Needs a `sensor` collector on that segment | 3 | With the device; names and addresses not seen for 180 days go, except the latest (`stale_identifiers`) | All roles |
| Software recognised in traffic by the passive sensor (client and server programs and versions) | `software` | Weakly: shows what a person's machine runs | Inventory | Needs a `sensor` collector | 3 | 180 days after last seen (`stale_software`) | All roles |
| Domains named in DNS and TLS by the passive sensor | `conversations.dst_domains`, `external_endpoints.domain` | **Yes, sensitive** on workstation segments | Name external endpoints | **Off**: needs `--sensor-collect-domains` on the collector **and** `collect_domains` on the zone (G16) | 3 | With the conversation | As destination domains |
| Remote-access accounts (VPN user names, certificate names, WireGuard peer keys, firewall user fields) | `conversations.remote_access_account` | **Yes**: a vendor's staff member or an employee | Know who used a third-party access path | **Off** (both the collector's `--collect-access-accounts` and the zone's `collect_access_accounts`, G18) | 5 | With the conversation: 180 days after last seen | Operator and admin |
| Sightings held for review | `quarantined_sightings` | Contains whatever the held sighting contained, after scrubbing | Operator review of cross-zone sightings | On | 2 | 30 days (`quarantined_sightings`) | Operator and admin |
| Change feed: what appeared, merged, split or moved, when, with old and new values | `change_events` | Yes for a personal device: when it first appeared and which address moved to it. Values come only from columns already stored and shown to every role; `detail` holds ids, flags and counts. No domain, process, account or banner is copied (G20) | Show what changed since the last visit; triage | On | 6 | 180 days (`change_events`); a deleted device's events go with it | All roles, with the same redactions as elsewhere (external domains G13, accounts G18). Opening one personal device's history writes `read.device` |
| Device state history: zone, kind, name, vendor, model, OS, firmware, primary IP and MAC, over time | `device_history` | Yes for a personal device: a timeline of its addresses and names is tracking data. **For workstation and mobile devices the name and primary IP are not recorded** unless the site opts in (`sites.track_personal_history`, off by default) (G20) | Detect attribute changes (phase 2); draw the map as of a past date (phase 5) | On | 6 | Closed rows 365 days after they closed (`device_history`); the current row lives with the device | Not exposed by the API yet |
| Per-collector freshness of each device | `device_coverage` | As addresses: says which collector saw a device when | Decide when a device is gone (phase 3) | Table only; not written yet | 6 | 30 days (`device_coverage`) | Not exposed |
| Raw evidence: every sighting as JSON | `observations.payload` | Contains every class above that was collected | Audit of derived facts; re-derivation after a wrong merge | On | 1 | 30 days | Not exposed by the API |
| Packet payloads, raw flow records, packet captures | Nowhere | — | Not collected | Never | — | — | — |

### Collected about users of scanit

| Data class | Where | Personal? | Purpose | Default retention | Visible to |
|---|---|---|---|---|---|
| Account: subject, display name, e-mail, role, created, last login, disabled, pending password change | `users` | Yes | Authentication and authorisation | Life of the account (until an admin deletes it) | Admin (Admin > Users); the user sees their own |
| Single sign-on identity: issuer and `sub` of the ID token; the name, e-mail and display name it carried at the last sign-in. With roles managed in scanit (the default), this is stored from the **first** sign-in, before an admin approves (an account waiting for approval has no role) or rejects it (kept, disabled) | `users.issuer`, `users.oidc_subject`, `subject`, `email`, `display_name` | Yes | Recognise the same person at each sign-in; let an admin decide on a request | Life of the account (a request nobody approves stays until an admin rejects or deletes it) | Admin |
| Waiting-page cookie: the name and display name the identity provider gave, in the person's own browser | `__Host-scanit_sso_pending` cookie (not stored on the server) | Yes | Show "your account is waiting for approval" with their name | 30 minutes, or until sign-out | That browser only (HttpOnly) |
| Password hash (argon2id) | `users.password_hash` | Yes | Local login | Life of the account | Nobody through the API |
| Admin actions and logins: actor, action, target, detail, client address; failed logins with the name that was tried; user administration (who changed which account, old and new role); single sign-on sign-ins and refusals (with the reason, and the account name for a refused role) | `audit_log` | Yes | Accountability | 365 days (at least 180; each pruning is itself audited) | Database only (no API yet) |
| Sessions: hash of the identifier, user, times | `sessions` | Yes | Authentication | Deleted one day after expiry or revocation | Nobody through the API |
| Who created a job, a token, a merge, a maintenance window | `jobs.created_by`, `enrolment_tokens.created_by`, `merge_decisions.decided_by`, `maintenance_windows.created_by` | Yes | Accountability | Merges and moves 180 days (`merge_decisions`); human splits and pins while both devices exist; jobs 180 days after they finished (`jobs`); tokens 30 days after expiry (`enrolment_tokens`); one-off windows 30 days after their end, weekly windows while they exist (`maintenance_windows`) | Admin; the creator of a maintenance window is shown with it to every role |
| What a merge moved, for its undo: the ids of the rows that moved, a copy of the merged-away device's attributes, and of the kept device's attributes for the keys they shared | `merge_decisions.detail.undo` | Like `attributes` (a host name, an SNMP location or contact when the zone allows it) | Undo a wrong merge faithfully | Deleted when the merge is undone; otherwise with the decision (180 days) | Not exposed by the API |
| What each user has seen of the change feed | `change_cursors` (user, site, last event id, time) | Yes: when a user last looked | "Unseen since your last visit" across browsers | Life of the account | The user (own cursor only) |
| Triage of changes: state, reason, who, when | `change_triage.decided_by`, `reason` | Yes | Accountability of acknowledgements | With the event (180 days) | All roles (the reason and the author are shown) |

Single sign-on: of the ID token, scanit keeps only the issuer, `sub`,
`preferred_username` (as the account name of a new account), `email` and
`name`. The claim used for the role (such as group names) is read at
sign-in and not stored; neither are the tokens themselves.

### Not collected

- Packet payloads and file contents.
- Raw flow records.
- URLs, HTTP headers, e-mail addresses or message contents from traffic.
- Keystrokes, screen contents, files on disk.
- Process arguments and environment variables.
- Credentials of scanned devices. SNMP communities and passwords stay on the
  collector and are referenced by name.
- Usage analytics or telemetry of scanit itself.

## Minimisation decisions already in the contract

| Decision | Where |
|---|---|
| No payload field exists in any message | `model.proto` |
| Conversations are aggregated on the collector into buckets, normally 60 seconds; raw flows never leave it | `ConversationSighting`, core rule 5 |
| Process arguments have no field; the user name is the account name only and is empty unless enabled | `ProcessSighting`, `Policy.collect_usernames`, `Policy.collect_process_args` |
| Both privacy switches default to off | `Policy` |
| Service banners are truncated to 512 bytes | `ServiceSighting.banner` |
| Domains, process names per conversation are small bounded sets, capped by the server | `conversations` |
| Fine-grained traffic history is short-lived: 7 days at one-minute resolution, then only hourly and daily roll-ups | `retention` |
| Raw evidence is kept 30 days, in time partitions, so deletion is a partition drop | `observations`, `retention` |
| Secrets never transit the server or the database | Security baseline |

## What the code does today

Checked in the fifth review against a snapshot of 2026-12-05 (server,
collector including the flow receiver, the passive sensor, the host agent
and the access-log adapters; UI pages read lightly), and kept current by
the teams for the release candidate (2026-12-07): retention of every
growing table (G2, G7), the account switch on the server (G18), and the
data single sign-on and user administration keep (the table above).
"Open" items have a matching requirement below.

| # | Topic | State in the code |
|---|---|---|
| G1 | Field-level access | **Partly closed.** For devices of kind workstation or mobile, viewers no longer receive the process list (`GetDevice`) or the processes and destination domains of their conversations (`GetConversation`), and may not filter by `domain:`. Viewers still receive everything about other kinds of device, and the domain of external endpoints (G13). The gate relies on the device kind being right: a workstation recorded as `unspecified` is not protected. |
| G2 | Retention of edges and facts | **Closed.** Conversations, processes, services, software and external endpoints have their own retention classes and the hourly task enforces them. Since migration 0015 superseded attribute values (`stale_attributes`), old addresses and names (`stale_identifiers`), interfaces and physical links have classes too. The current value of each attribute key and the latest address and name of each kind stay with the device, so the inventory shown never changes because of retention; strong identifiers (serial, agent id, MAC) stay with the device. |
| G3 | SNMP `sysContact` | **Closed.** Not kept unless the collector runs with `--snmp-collect-contact` and the zone has `collect_snmp_contact`. `sysLocation` is still collected by default. |
| G4 | User names inside process paths | **Closed on the collector.** With user names off, the host inventory replaces the profile segment (`/home/<user>/...`, `C:\Users\<user>\...`). The server stores paths as received and does not repeat the redaction, so a collector that does not redact (an older version, a hand-made import) can still store a name. |
| G5 | Read audit | **Partly closed.** For every role, opening a workstation or mobile device (`GetDevice`), one of its conversations (`GetConversation`) or its conversation list (`ListConversations` with `device:`) writes an audit row (`read.device`, `read.conversation`, `read.conversations`). Lists, the graph, search and exports are not audited; exports are made in the browser. |
| G6 | Privacy switches per zone | **Closed.** Stored per zone, set with `scanit-server admin zone-policy`, audited, off by default. The collector needs its local policy to agree. |
| G7 | Retention of operational records | **Closed** (migration 0015). Every growing table has a class: finished jobs (180 days), batch records (30), sessions and known browsers (a day after expiry), tokens (30 days after expiry), one-off maintenance windows and change expectations (30 days after their end). `merge_decisions` ages out merges and address moves after 180 days with the attribute copies kept for an undo; a human split or pin stays while both devices exist, and any decision about a device that no longer exists goes. The audit log has a 180-day minimum and its pruning writes an audit row. |
| G8 | Excluding a device or zone from communication mapping | **Open.** |
| G9 | User names in raw evidence | **Closed.** The account name is removed before the observation is stored when the zone's switch is off, and `scanit-server migrate` scrubs evidence stored before the fix. |
| G10 | Logs | Reviewed. At the default level neither binary logs user names, domains, process names, tokens, passwords, SNMP secrets or the database URL. The collector logs scan targets and device addresses; the server logs collector identifiers and client addresses. The flow receiver logs counters and at most one refused source address per minute. |
| G11 | Browser storage | The web app keeps the theme, column choices, map pins (device identifiers) and the last 20 filter queries in `localStorage`. A filter can contain a host name or an address. No session token or inventory data is stored. |
| G12 | Third-party origins | The web app's source loads nothing from another origin and the server sends a Content-Security-Policy limited to its own origin. |
| G13 | External endpoint domains for viewers | **Closed.** Viewers do not receive the domain of an endpoint that a workstation or mobile device talks to, in any RPC (`ListConversations`, `GetConversation`, `GetGraph`, `GetGraphSummary`, `Search`), nor `dst_domains` of any conversation to it, and `Search` does not match it by domain (tested in the fourth review). The `domain_redacted` marker of the contract is not set (threat model F-39). |
| G14 | Flow receiver | Reviewed. It reads only the Ethernet, VLAN, IP and transport headers of sFlow samples and the fields it needs from NetFlow and IPFIX records, aggregates into one-minute buckets in memory, and writes only those buckets to its spool. No payload or raw record leaves the collector. |
| G15 | Quarantined sightings | Sightings a zone-bound collector sent about another zone are kept with their content in `quarantined_sightings` for operator review: at most 500 open per collector, retention class `quarantined_sightings` (30 days). Scrubbed by the privacy switches before they are stored. Visible to operators and admins. |
| G16 | Domain switch on the server | **Closed.** The zone switch `collect_domains` (off by default, `admin zone-policy --collect-domains`) is sent to collectors and applied by the server to every source: with it off, no domain reaches raw evidence, conversations, external endpoints or enrichment (tested). The sensor also needs its local `--sensor-collect-domains`. |
| G18 | Remote-access accounts | **Closed.** Accounts need both switches: the collector's `--collect-access-accounts` and the zone's `collect_access_accounts` (both off by default; `admin zone-policy --collect-access-accounts` or the zone form), which the server sends to collectors and applies on ingest to every source, before the evidence is stored. Switching the zone off clears the accounts already stored for it, and `migrate` clears those of every zone that does not allow them. Accounts are withheld from viewers in every RPC; the `account:` filter is refused to viewers (tested; threat model F-43). The server still uses an account to tie an internal hop of a VPN session to the vendor endpoint of the same session (`Conversation.remote_access_via_external_id`), for every role, so viewers see the same access paths without the account; once accounts are cleared, the tie goes with them. |
| G19 | Host agent | Reviewed. Process name and path (profile directory replaced unless user names are allowed), listening and connected sockets sampled every 15 s without volumes, installed software from the package databases; never arguments or environment. |
| G20 | Change history | **Closed for phase 1.** `change_events` (180 days), `device_history` (365 days) and `device_coverage` (30 days) are their own retention classes; partitions of `change_events` are dropped like observations, and a device deleted by retention takes its events with it. Event values are copied only from columns every role already sees; `detail` holds ids, flags and counts. External domains are resolved at read time, so G13 applies to the feed. For workstation and mobile devices `device_history` stores no name or primary IP and `identity.moved` carries no address, unless the site sets `track_personal_history` (off by default, owner decision). Opening one personal device's history (`ListChanges` with `device_id`) writes `read.device`. New IT-to-internet conversations are counted per hour, not listed. The per-user cursor (`change_cursors`) records when a user last looked. Not exposed yet: `device_history` itself. |
| G17 | Passive sensor | Reviewed. It keeps only the Zeek logs it maps: connections, DHCP (host names, client addresses), known hosts and services, software recognised in traffic (for example client programs and their versions), industrial protocol identification, and DNS and TLS names only with `--sensor-collect-domains`. No payload, no file extraction. Positions in the logs are kept in the state directory; in the supervised way rotated logs are deleted once read. |

## Retention

Every table that grows has a retention class, a row of the `retention`
table (migrations 0001, 0002, 0005, 0011 and 0015). The server task runs at
start and hourly, deletes in batches of short transactions, records what
each class removed and logs it. Periods are in days; each class has an
allowed range (`scanit-server admin retention list`), and a change is
audited. Defaults:

| Class | Default | Removes once older than the period |
|---|---|---|
| `observations` | 30 | Raw evidence (monthly partitions are dropped whole) |
| `flow_stats_60`, `flow_stats_3600`, `flow_stats_86400` | 7, 90, 730 | Traffic volumes per granularity; the per-collector reports follow the one-minute class |
| `audit_log` | 365 | Audit rows (180 at least) |
| `stale_devices` | 365 | Devices not seen since, with everything attached to them and the devices merged into them |
| `stale_conversations`, `stale_services`, `stale_software`, `stale_external_endpoints` | 180 | Edges and inventory not seen since (an external endpoint only once no conversation refers to it) |
| `stale_processes` | 30 | Processes not seen since |
| `stale_attributes` | 180 | Attribute values no source reported since **that are not the current value of their key** |
| `stale_identifiers` | 180 | Addresses, host names and FQDNs a device has not used since, **except the latest of each kind** |
| `stale_interfaces`, `stale_links` | 180 | Interfaces and physical links not seen since |
| `quarantined_sightings` | 30 | Sightings held for review, after their last repeat |
| `change_events` | 180 | Change feed events and their triage |
| `device_history` | 365 | Closed state records (the open one stays) |
| `device_coverage` | 30 | Per-collector freshness rows |
| `merge_decisions` | 180 | Merges and address moves, with the attribute copies kept for an undo; any decision (split and pin included) about a device that no longer exists. A human split or pin of two existing devices stays |
| `jobs` | 180 | Finished jobs, after they finished |
| `ingest_batches` | 30 | Batch idempotency records |
| `sessions`, `known_devices` | 1 | Sessions after expiry or revocation; known browsers after expiry |
| `enrolment_tokens`, `change_expectations`, `maintenance_windows` | 30 | Tokens after expiry; expectations and one-off maintenance windows after their end (weekly windows never end) |

Two rules keep the inventory intact while facts age out. **Attributes**: a
value goes once no source reported it for the period *and* it is not the
current value of its key (the first by trust, authority, confidence and
recency: the value the device row shows); the current value lives as long
as its device, however old. **Identifiers**: an address, host name or FQDN
goes once the device has not used it for the period, except the most recent
of each kind (the one the device row shows); serials, agent ids and MACs
anchor the device and live as long as it does.

The audit log is never pruned silently: each pruning writes an audit row
(`retention.audit_pruned`, actor `retention`) with the count and the
cut-off.

On demand, `scanit-server admin purge device` erases one device and `admin
purge collector` removes what one collector contributed
([operations.md](operations.md#deleting-data)).

## Personal data at a glance

The classes above that relate to a person, with every control in one
place. "Both switches" means the collector's local switch **and** the zone's
switch on the server must be on. Audit: what writes an `audit_log` row when
it is read (writes by collectors are attributed by `collector_id` in the raw
evidence, not audited per read).

| Personal data | Default | Switches | Retention (default) | Viewer | Operator, admin | Read audited |
|---|---|---|---|---|---|---|
| Addresses, MAC addresses, host names of personal devices | On | None | With the device (365 days after last seen) | Yes | Yes | No |
| Process names and paths on workstations and mobiles | Needs the host agent | User names in paths: both switches (`collect_usernames`) | 30 days after last seen | No | Yes | Yes: `read.device` |
| Process account names | Off | Both switches (`collect_usernames`) | 30 days after last seen | No (workstations, mobiles); yes on other kinds | Yes | Yes for workstations and mobiles |
| Communication metadata of personal devices (who talked to whom, when, volumes) | Needs flow, sensor or agent | None | Conversations 180 days; volumes 7, 90, 730 days by granularity | Yes | Yes | Yes: `read.conversation`, `read.conversations` for one device |
| Domains contacted | Off | Both switches (`collect_domains`) | With the conversation (180 days) | No for endpoints a personal device contacts | Yes | Only when a personal device is an end |
| Process names per conversation | Needs the host agent | None | With the conversation | No (personal devices) | Yes | Only when a personal device is an end |
| Remote-access accounts | Off | Collector only (`--collect-access-accounts`); the zone switch is not applied yet | With the conversation | No | Yes | Only when a personal device is an end |
| SNMP `sysContact` | Off | Collector flag and zone switch (`collect_snmp_contact`) | With the device | Yes | Yes | No |
| DHCP host names, software seen in traffic | Needs the sensor | None | With the device; software 180 days | Yes | Yes | No |
| Raw evidence of all of the above | On | Scrubbed by the same switches before storage | 30 days | Not exposed | Not exposed | — |
| Sightings held for review | On | Scrubbed by the same switches | 30 days | No | Yes | Decisions audited |
| Change feed and device history of personal devices | On; names and addresses of workstations and mobiles not kept in history | `sites.track_personal_history` (off) | Events 180 days; history 365 days | Yes, with the usual redactions | Yes | Yes: `read.device` for one device's history |
| scanit users: accounts, logins, failed logins, client addresses | On | None | Audit log 365 days (180 at least); sessions until a day after expiry | No | Admin (database only) | — |

## DPIA summary an operator can reuse

Adapt this to your deployment; it is not legal advice.

- **Purpose.** Maintain an inventory of network and industrial assets and
  detect unexpected communication paths, including third-party access, for
  the security of the network and of the industrial process.
- **Data subjects.** Employees and contractors whose devices are on
  monitored networks; vendor staff using remote access; users of scanit.
- **Data.** As in the table above. No payloads, no file contents, no process
  arguments, no keystrokes or screens.
- **Necessity and proportionality.** Collect from OT, server and network
  zones first. Workstation zones only for a stated reason. Keep
  `collect_usernames`, `collect_domains`, `collect_snmp_contact` and access
  accounts off unless the purpose needs them, and record why when one is
  turned on. Prefer flow export at the perimeter to the agent on
  workstations. Shorten retention where possible.
- **Access.** Give most people the viewer role: it withholds processes and
  domains of personal devices and remote-access accounts. Keep operators and
  admins few; review accounts regularly. Opening a personal device or its
  conversations is audited for every role.
- **Risks to people.** Monitoring of employees' activity; profiling from
  domains; exposure of the inventory if the server is compromised.
- **Measures.** Off-by-default switches on both sides; server-side
  scrubbing before storage; role gating and read audit; retention enforced
  hourly; self-hosted with no outbound calls; TLS and mutual TLS; the
  hardening in [deployment.md](deployment.md).
- **Residual risks.** Operators and admins see everything; a workstation
  recorded with the wrong device kind is not protected by the viewer rules;
  exports made in the browser are not audited.
- **Consultation.** Works council or staff representatives where the law
  requires it, before go-live; information to employees and vendors.

## Guidance for operators in the EU

This is orientation, not legal advice. National law differs, in particular
for employee data.

### Is it personal data?

Treat IP addresses, MAC addresses and host names as personal data whenever a
device is used by one person. Communication metadata and destination domains
of a workstation are personal data and can be sensitive. Data about PLCs,
switches and servers usually is not, but the inventory mixes both.

### Purpose and lawful basis

- Write the purpose down before deployment. For example: "maintain an asset
  inventory and detect unexpected network paths, for the security of the
  network and the industrial process".
- The usual basis for security monitoring is the controller's legitimate
  interest. The GDPR recognises network and information security as such an
  interest. It requires a documented balancing test.
- Some organisations are under a legal obligation to manage their assets and
  risks (for example under national laws that implement NIS2). Check whether
  that applies to you and what it covers.
- Consent of employees is generally not a valid basis in an employment
  relationship.
- Do not reuse the data for another purpose, such as measuring working time
  or performance. If the inventory is ever wanted for that, it is a new
  processing operation with its own assessment, and often unlawful.

### Employee monitoring and staff representatives

Mapping the communications of workstations is a form of employee monitoring.

- In several member states, introducing a technical system that can monitor
  employees requires informing, consulting or obtaining the agreement of the
  works council or staff representatives before it goes live. Find out which
  rule applies at each site.
- Inform employees: what is collected, why, for how long, who can see it,
  and how to exercise their rights. Update the privacy notice and the IT
  charter.
- Keep the deployment proportionate. The least intrusive configuration that
  meets the purpose is the right one.

### Data protection impact assessment

Carry out a DPIA before enabling any of the following, because systematic
monitoring of employees commonly appears on supervisory authorities' lists
of processing that needs one:

- flow or sensor collection in zones that contain workstations;
- destination domains for workstations;
- the host agent on workstations;
- the `collect_usernames` switch.

A deployment limited to OT cells, network equipment and servers is much less
likely to need one. Record that reasoning.

### Proportionate configuration

| Goal | Configuration |
|---|---|
| OT asset inventory | Collectors in OT zones only. No workstation zones. Both switches off. |
| IT and OT topology | Add `netgear` collection (switches, LLDP, MAC tables). MAC and IP addresses of workstations are collected; conversations are not. |
| Internet and third-party paths | Flow collection at the perimeter and DMZ rather than on access switches, so that server and OT flows are seen and workstation browsing is not. |
| Process-level edges (planned) | Host agent on servers and engineering stations. Workstations only after a DPIA. |

Also:

- Leave guest networks and bring-your-own-device networks out of scope unless
  you have a specific reason.
- Shorten the retention defaults where the purpose allows. Lengthening them
  needs a reason.
- Restrict accounts. Give `viewer` to people who need the map; keep the
  number of `operator` and `admin` accounts small; review accounts regularly.

### Access, retention and rights

- **Access control.** Role gating covers processes and conversation domains
  of devices recorded as workstations or mobiles (G1). Everything else,
  including the domains of external endpoints (G13), is visible to every
  account. Check that personal machines are recorded with the right kind,
  and size the user list accordingly.
- **Retention.** Every class is listed in [Retention](#retention) below,
  enforced hourly. Change a period with `scanit-server admin retention set
  CLASS DAYS`, within the class's range (audited); admins see the periods
  and the last run under Admin > Retention.
- **Access and erasure requests.** A person's data can be found by searching
  for their host name, addresses or user name. `scanit-server admin purge
  device ID` erases one device with its identifiers, facts, conversations,
  raw evidence, history, change events and merge decisions (run it without
  `--yes` first to see the counts; the erasure is audited with the counts
  only). Raw evidence of other devices that names it (a switch's MAC table,
  a peer's conversation) ages out with `observations` (30 days by default).
  There is no export function yet (PRIV-17). If one collector should never
  have collected (a wrong segment, a contractor's network),
  `admin purge collector` removes what only it contributed.
- **Records of processing.** Add scanit to your register, with the data
  classes above.
- **Security of processing.** See [deployment.md](deployment.md) and
  [threat-model.md](threat-model.md). The inventory is sensitive for
  security reasons as well as privacy reasons.
- **Transfers.** scanit itself sends data nowhere. External enrichment of
  internet endpoints (planned, phase 2) must not send your addresses to a
  third party without an explicit switch; see PRIV-12.
- **Contractors.** If a service provider operates scanit for you, or
  collectors sit on a supplier's remote-access path, you need the usual
  processor agreement.

## Privacy requirements for the code

Status: **Implemented** means the review found it in the code.
**Partly** means some of it. **Proposal** means it is not there and needs a
decision.

| ID | Requirement | Team | Status |
|---|---|---|---|
| PRIV-1 | No payload, raw flow record or packet capture leaves a collector or is written to its spool. | Collector | Implemented for nmap, SNMP, CSV, host inventory and the flow receiver (reviewed in round 3, G14). |
| PRIV-2 | `ProcessSighting.user` is empty unless `collect_usernames` is on in the server policy **and** in the local policy. Arguments are never sent. | Collector | Implemented. The host inventory never reads command lines or environments. |
| PRIV-3 | The server drops `user` on ingest when the zone's switch is off. | Server | Implemented: dropped before the evidence is stored (G9). |
| PRIV-4 | With `collect_usernames` off, the collector replaces the profile segment of process paths with a placeholder. | Collector | Implemented on the collector (G4), and the server repeats it when user names are off (fourth review). |
| PRIV-5 | The retention task covers every class in `retention`, runs at least daily, and logs what it removed. | Server | Implemented; runs hourly, records each class's last run (`admin retention list`, Admin > Retention) and audits its pruning of the audit log. |
| PRIV-6 | Retention classes for stale conversations, processes, services, software and external endpoints. | Product lead, server | Implemented. Defaults: conversations 180 days, processes 30, services 180, software 180, external endpoints 180. |
| PRIV-7 | Role gating of destination domains, process names and user names of workstations. | Server, UI | Partly: processes and conversation domains are gated for workstation and mobile devices (G1); external endpoint domains are not (G13, decided, not implemented). |
| PRIV-8 | Read audit for workstation detail and conversations, and for exports. | Server | Partly: device and conversation reads of workstation and mobile devices are audited (G5). Exports are made in the browser, so the server cannot see them today. |
| PRIV-9 | Optional pseudonymisation in exports and shared views. | Server, UI | Proposal |
| PRIV-10 | A per-zone switch to store conversations without destination domains, and an exclusion from communication mapping. | Product lead | Proposal (G8) |
| PRIV-11 | A switch, off by default, for collecting SNMP `sysContact`. | Product lead, collector | Implemented: collector flag `--snmp-collect-contact` and zone switch `collect_snmp_contact`, both needed. Does not cover CSV columns. |
| PRIV-12 | External enrichment uses local data sets by default; lookups that send data to a third party are opt-in. | Server | Holds so far: the server makes no outbound call in the reviewed code. Enrichment arrives as `ExternalSighting` observations from collectors; any collector may send them (threat model F-21). |
| PRIV-13 | Store the privacy switches per zone and audit every change. | Product lead, server | Implemented. |
| PRIV-14 | The UI loads nothing from a third-party origin and stores no inventory data in browser storage. | UI | Partly: no third-party origin; the filter history can contain names and addresses (G11). |
| PRIV-15 | Logs contain no user names, domains or process names at the default level. | Server, collector | Implemented (G10). |
| PRIV-16 | Test fixtures are scrubbed of real addresses, names and domains. | All | Not checked in this review. |
| PRIV-17 | An admin function to delete a device with all dependent rows, and to export everything held about one identifier. | Server | Partly: `scanit-server admin purge device` erases a device with everything naming it (dry run first, audited); no export yet. `admin purge collector` removes what one collector contributed. |
| PRIV-18 | Strip user names from the raw evidence when the switch is off. | Server | Implemented (G9). |
| PRIV-19 | A switch for SNMP `sysLocation`, and retention for attributes that are no longer observed. | Product lead, server | Partly: superseded attribute values age out (`stale_attributes`, 180 days; the current value stays with the device). No `sysLocation` switch. |
| PRIV-20 | Withhold the domain of external endpoints from viewers on conversations of workstation and mobile devices, in every RPC that returns or searches it. | Server, UI | Implemented (G13). |
| PRIV-21 | Retention for `quarantined_sightings`, `jobs`, `merge_decisions` and `attributes` that are no longer observed. | Product lead, server | Implemented (migration 0015): `jobs` 180 days after they finished, `merge_decisions` as G7, `stale_attributes` 180 days. |
| PRIV-24 | Change history: own retention classes, no new data class in events, no name or address timeline of personal devices unless the site opts in, read audit for a personal device's history. | Server | Implemented for phase 1 (G20). |
| PRIV-22 | A per-zone switch for domains, applied by the server and required on the collector as well. | Server, collector | Implemented (G16). |
| PRIV-23 | Remote-access accounts from VPN and firewall logs are personal data: off by default, gated like user names, with their own retention. | Collector, server | Mostly: off by default on both sides (collector switch and zone switch, applied on ingest), cleared when the zone switch goes off, withheld from viewers; no own retention class (accounts live with the conversation, 180 days) (G18). |
