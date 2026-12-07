# Limitations

What scanit has not proven, or does not do, stated plainly. Read it before
planning a deployment. Security findings that are still open are in the
[threat model](threat-model.md#code-review-status); the OT-specific gaps and
their workarounds are in [ot-safety.md](ot-safety.md#known-gaps).

Status as of the first release candidate, `v0.1.0-rc.1` (2026-12-07),
after the fifth internal review and the review of the features added
since. Nothing is released yet, and there has been no independent external
security review.

## Never tested against real equipment

| Area | What was done | What was not |
|---|---|---|
| Switches and routers (SNMP, LLDP, MAC and ARP tables) | Decoding tested on recorded walks and synthetic data | No test against a real switch or router |
| Flow export | NetFlow v5 datagrams sent on loopback reached the server; v9, IPFIX and sFlow decoders tested and fuzzed on hand-built datagrams | No real exporter |
| PLCs, HMIs, RTUs | — | No industrial device has been scanned, queried or observed |
| VPN concentrators and firewalls | Parsers tested on documented formats and synthetic lines, fuzzed | No real OpenVPN, WireGuard, strongSwan, pfSense, OPNsense or CEF source |
| Active scanning with privileges | Unprivileged nmap connect scans under the collector's sandbox settings | SYN scans and OS detection with `CAP_NET_RAW` under the systemd unit |
| Live packet capture | The collector refuses to start live capture without the capabilities or under `no_new_privs`; the team reports a real-Zeek check | The security team has not run Zeek on a capture interface; capture under a separate Zeek service is untested here |

## Industrial protocols

| Protocol | State |
|---|---|
| Modbus/TCP (including device identification) | Decoded by stock Zeek and the collector's generated Zeek policy; mapped from Zeek logs and tested on committed test logs |
| DNP3 | Decoded by stock Zeek; mapped and tested on committed test logs |
| S7comm, EtherNet/IP and CIP, BACnet, PROFINET IO | Mapped from the log formats documented by the ICSNPP packages and tested on synthetic logs only. The packages are not shipped and have never been run with scanit; without them these protocols appear only as conversations |
| LLDP and CDP | Only through SNMP from switches. The passive sensor does not read them |
| Everything else | Conversations by port, with a protocol name guessed from the port |

## What the data means

- **Flow protocol names are port guesses.** Only names decoded by the
  passive sensor are marked as decoded.
- **Host agent edges are sampled sightings**, read from the socket table
  every 15 seconds by default: a short connection between two readings is
  missed, and there are no byte counts ("seen during this minute").
- **Sampled flow export** (sFlow, sampled NetFlow) gives estimates scaled by
  the announced rate.
- **Remote-access detection gives hints**, not proof: a port can be reused
  by another program, and a relay domain only says that a tool was reached.
  Each hint carries how it was established.
- **Invisible paths:** cellular modems, out-of-band vendor links, serial
  lines, and anything that never crosses a mirror port, a flow exporter, a
  logged VPN or firewall, or a host with an agent.
- **A device that stayed silent** during a capture, a scan or the life of
  a forwarding-table entry was not seen.
- **Zone placement** follows the first collector of a zone that reports the
  device with an address of that zone; competing claims wait for an
  operator (see [operations.md](operations.md#conflicting-authority)). A
  device known only by its MAC address from another zone's switch tables
  (no address, no facts) is moved without review, and the move appears in
  the Changes feed; one that switch described with facts (an LLDP
  neighbour's name or description) is a competing claim.
- **Undoing a merge cannot split shared traffic:** a conversation both
  devices had with the same peer was added up and stays on the kept
  device, one between the two devices is gone, and what the kept device
  learned after the merge stays with it. Merges recorded before the undo
  record existed only give back their identifiers
  (see [operations.md](operations.md#merge-candidates)).
- **Host agent binding is trust on first use:** the first agent-mode
  collector to report a host's agent identifier holds it. A rogue early
  binding reaches only an empty device, but the real agent is then refused
  until an admin revokes the rogue collector.

## Web app limits

Known at the release candidate and deferred:

- **A large open zone group is shown on its own.** Above 16 zones the map
  folds zones into groups (name pattern, Purdue level or kind). A group of
  12 zones or more opens on its own (`gf=` in the URL), with only the edges
  between its zones; edges from those zones to the rest of the site are
  hidden there. "Whole map" shows the group in context again, as one box per
  zone, which is dense for large groups. Smaller groups open in place.
- **The collector API address on the enrolment form is an assumption.** The
  server does not publish it: the form derives it from the page's address
  and the default collector port 8443. Check it is the address collectors
  reach (`--collector-listen`) before copying the command.
- **The Jobs tab shows the latest 200 jobs of the site**, with no paging.

## Platforms

| Component | Linux | Windows | macOS |
|---|---|---|---|
| Server | Built, run, tested | Compiles (release build); untested, not a target platform | Compiles (release build); untested, not a target platform |
| Collector: scanning, SNMP, flow, sensor, imports | Built, run, tested (sensor without live capture here) | Compiles; untested | Compiles; untested |
| Host agent | Run and measured on Linux | Compiles; untested; the service wrapper is untested | Compiles; untested; without root it sees only the collector user's own sockets |

## Scale

Scale was tested with a synthetic site of about 50,000 devices on one
machine (`seed-demo --scale`). No real site, no multi-site deployment and no
long-running installation has been measured.

## Not done

- Single sign-on limits: one identity provider; the role or group claim
  must be in the ID token (the userinfo endpoint is not read); no
  back-channel logout, so a person removed at the provider (or from
  `--oidc-allowed-groups`) keeps an open scanit session until it expires,
  their next sign-in attempt, or an admin disables the account; no SAML.
- App-managed roles: a person waiting for approval is not told when they
  are approved (no e-mail or notification); they sign in again. Admins are
  not notified of new requests either, beyond the count on the Users tab.
  The approval queue holds at most `--oidc-max-pending` requests (default
  500). Requests can be rejected in bulk, not approved in bulk.
- The audit log, including user administration, is read in the database
  only: there is no audit page.
- Vulnerability matching (roadmap "later").
- Signed or encrypted offline bundles.
- Precise provenance for every purge: `admin purge collector` keeps edges
  recorded before migration 0015 (unknown provenance), the identifiers of
  devices that stay, and the domains, process names and source names a
  shared conversation collected; inventory rows record only the collector
  that reported them last. Hourly and daily volumes older than the
  one-minute retention cannot be split by collector. `admin purge device`
  does not search other devices' raw evidence for the erased device (it
  ages out with `observations`). There is no `purge before <date>` and no
  export of everything held about one identifier (PRIV-17).
- Retention periods are changed on the server host (`admin retention set`);
  the web app shows them read-only.
- Rotation of the internal CA: collectors from before it do not fetch the
  new CA and must be upgraded before a planned rotation (or enrolled again
  after it); CA status is in the CLI only (`admin ca status`), not in the
  web app; the CA is not cross-signed, so the server certificate moves to
  the new CA only at `admin ca finish`.
- Overlapping zones on older collectors: the rules that an active job
  touching another zone needs that zone's maintenance window (F-55) and
  its own opt-in (F-62) are enforced by the server for every collector,
  but a collector applies them itself only from this release on. Until a
  collector is upgraded, its own check covers its zone only.
- Maintenance windows: a job is not tied to the window it was created in,
  and a job stopped at the window end is reported as failed (see
  [ot-safety.md](ot-safety.md#known-gaps)). Changes that a window brings are
  not marked as expected in the change feed.
- Change history, phase 1 only: the feed records appearances (devices,
  conversations, external endpoints, links) and identity changes. Attribute
  changes, zone-policy changes, disappearance ("gone"), expected changes
  during a maintenance window (windows for active jobs exist; changes they
  bring are not yet marked expected) and the map as of a past date are
  later phases of
  [design/change-history.md](design/change-history.md). The hourly cap on
  materialised events is kept in memory, so it restarts with the server.
- A published release, signed artefacts or container images. The release
  workflow exists but has never run.
- An independent external security review. The internal reviews do not
  count as one, and the fixes made after the fifth (F-41 to F-45, F-49 to
  F-52, F-55 to F-62) have not been verified by the security team yet.
