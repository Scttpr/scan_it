# OT safety

Read this before a collector goes anywhere near a control system.

scanit is pre-alpha. The rules on this page are implemented in the server
and in the collector and are covered by tests, but they have not been
validated on industrial equipment and the code has had no independent
review. Known gaps are listed under [Known gaps](#known-gaps).
**Do not run an active scan against a production OT network with
this software today.**

## Why active scanning can disturb industrial devices

Controllers, remote I/O, drives and older HMIs were built for a closed
network with a few known peers. Many of them tolerate unexpected traffic
badly. Documented failure modes include:

| Cause | Effect on a fragile device |
|---|---|
| Many connection attempts in a short time (port scan) | The small TCP stack runs out of sockets or memory; the device stops communicating, faults or restarts. |
| Packet rate above what the device or a low-speed link can absorb | The communication task starves the control task, scan cycles overrun, a watchdog trips. On serial gateways and radio links the link saturates. |
| Malformed or unusual packets (OS fingerprinting) | Stack bugs: hang or reboot. |
| Service and version probes sent to industrial ports | A probe meant for another protocol is parsed as a command or as garbage; the device faults or the session with the real peer is dropped. |
| A connection that occupies the only session a device allows | The HMI or the engineering station loses its connection. |
| SNMP walks of large tables | CPU load on small agents; some agents crash on specific OIDs. |
| Broadcast or multicast discovery | Storms on flat networks; unsolicited responses from every device. |

The device does not need to be old for this to happen, and the effect is
often intermittent, so a first scan that "went fine" proves little. The
consequence is not a slow web page: it can be a stopped line, a lost batch
or a safety function that has to act.

Passive observation has none of these effects, because nothing is sent to
the devices.

## Policy: passive first

1. **Default to listening.** In an OT zone, learn from what already exists:
   switch tables read from the switches, a mirror port, flow export from the
   routers, and files exported from engineering tools.
2. **A zone marked `passive_only` is never the target of an active job.**
   This is a core rule of the architecture. There is no override and no
   "just this once" flag.
3. **Active scanning is opt-in per subnet.** Outside passive-only zones, a
   subnet must be listed explicitly before any packet is sent to it.
4. **Active scanning is rate limited**, by a cap the job cannot raise.
5. **Deny wins.** A denied subnet stays denied whatever else allows it.
6. **Nothing is installed on a controller.** The host agent (planned) is for
   general-purpose operating systems, and only with the owner's and the
   vendor's agreement.
7. **In OT, active jobs run only inside an agreed maintenance window.**
   The server refuses them outside one and the collector stops them when
   it closes. See [Maintenance windows](#maintenance-windows).

### Which collection modes send packets

| Mode | Sends packets to devices in the zone? | Notes | Phase |
|---|---|---|---|
| `import` | No | Reads files. Always safe for the process. | 1 |
| `netgear` | Yes, to network equipment only | SNMP queries to switches and routers for LLDP, CDP, MAC and ARP tables. End devices are learned from the switch, not contacted. It is still an active job: it is refused when the target is in a passive-only zone. Put managed switches in a zone or subnet where SNMP is acceptable, or import their tables from files. | 1 |
| `scan` | Yes | nmap. The mode this page is mostly about. | 1 |
| `flow` | No | Receives flow export (NetFlow, IPFIX, sFlow) that routers and switches send. Opens a UDP listener on the collector, the one exception to outbound-only: put it on a management interface. See [collection.md](collection.md#flow-export). | 2 |
| `sensor` | No | Zeek on a mirror port or a tap, listening only; the collector refuses a capture interface that has an IP address. Modbus and DNP3 are decoded by stock Zeek; S7comm, EtherNet/IP, BACnet and PROFINET only with the ICSNPP packages, which the project does not ship and has not tested. See [collection.md](collection.md#passive-sensor-zeek). | 3 |
| `agent` | No network scanning | Runs on the host it describes. Has its own risk: software on an HMI or engineering station. | 4, planned |

## Double enforcement

The same rule is checked in two places that fail independently.

```text
admin --CreateJob--> [server check] --job + policy--> [collector check] --> engine
                        refuses                          refuses
                     (never stored)                (JOB_STATUS_REJECTED)
```

| | Server | Collector |
|---|---|---|
| When | When the job is created, and again when it is handed to the collector | Immediately before the engine starts |
| Against | Zones of the site: `passive_only`, CIDRs, opted-in subnets (the collector's zone's, and those of every other zone a target reaches into) | The policy received from the server **and** the local policy file |
| Result | The request fails; nothing is queued | The job is reported as `REJECTED` and never run |
| Protects against | A mistaken or malicious operator | A compromised or buggy server, a wrong zone definition, a stale job |

A collector whose own zone is passive-only refuses every active job,
whatever its targets. This covers the case where the zone's CIDR list is
empty or wrong.

## The local policy file

Each collector reads a policy file from its own disk. The plant, not the
server administrator, controls it.

- The server cannot change it. There is no RPC that writes it and the
  collector process has no write access to it.
- It can only tighten. The effective policy is the stricter of the two for
  every setting:

| Setting | Effective value |
|---|---|
| Passive only | True if either side says so |
| Allowed subnets | Intersection of both lists |
| Denied subnets | Union of both lists |
| Packet rate | The lower of the two. A side that sets none counts as 100 packets per second, so without a local value the rate never exceeds 100. Never above 10,000 |
| nmap timing template | The lower of the two; a side that sets none counts as `-T3`. Never above `-T5` |
| Addresses per job | Capped by the local file (default 65,536; never above 16,777,216); at most 1,024 for an SNMP job |
| OS detection, service detection | Allowed only when the zone (`--allow-os-detection`, `--allow-service-detection`) and the local file (`allow_os_detection`, `allow_service_detection`) both allow it. Off by default on both sides |
| Maintenance windows | An active job needs every side that sets windows to have one open now (intersection). The server sets them for zones that require one; the local file with `active_windows`. See [Maintenance windows](#maintenance-windows) |
| Privacy switches | On only if both sides enable them |

- **Fail closed.** Without a local policy file the collector rejects every
  active job. A policy that cannot be parsed, on either side, also means no
  active job. The local allow list is authoritative: an empty list allows
  nothing.
- The file is read at start-up. A change needs a restart of the collector.
- The file is owned by root and changed through the plant's change process.

The format is described in [deployment.md](deployment.md#collector-local-policy).

## Rate limits

| Limit | Where it is set | Applied as |
|---|---|---|
| Packets per second | `Policy.max_packets_per_second`, lowered by the local policy | For nmap: `--max-rate`, plus `--max-parallelism`, `--max-hostgroup` and `--scan-delay` derived from the rate. For SNMP: requests are paced at that many per second across the job. |
| Timing template | Job (`timing` 0 to 5), capped by policy | nmap `-T`. Aggressive templates are for IT networks only. |
| Concurrency | Collector (`--max-jobs`, default 2) | Jobs run at the same time. Set it to 1 in OT zones. |
| Size | Local policy (`max_target_addresses`), server (nothing wider than a /16 per target) | Addresses one job may cover. |
| Scope | Job targets | Checked against the effective policy; literal addresses and CIDRs only. |

Guidance, to be refined with field experience. These are starting points and
not validated figures:

- Begin with a single, known, non-critical device and its owner watching.
- Prefer a short list of ports that you expect over a full port range.
- Leave OS detection and service detection off in OT. They send unusual
  packets and protocol probes.
- Scan a redundant pair one side at a time.

## Known gaps

Found in the security reviews of the current code (the latest is summarised
in [threat-model.md](threat-model.md#code-review-status)). Until they are
fixed, the workaround is part of the deployment procedure. The table is
current for the first release candidate (`v0.1.0-rc.1`, 2026-12-07); the
fixes it mentions (F-41, F-49, F-50, F-55, F-62) have regression tests but
have not yet been verified by the security team, and nothing has had an
independent external review.

Fixed since the second review, and no longer gaps: the server's packet rate
is bounded when the local file sets none (at most 100 pps, never above
10,000); service and OS detection need a switch on both sides; SNMP requests
are paced at the policy rate; zone CIDRs typed in IPv4-mapped form now
protect their IPv4 addresses. Fixed for the release candidate: a zone that
overlaps another can no longer be used to scan that zone outside its
maintenance windows (F-55) or outside its own opt-in (F-62).

| Gap | Workaround |
|---|---|
| Collectors older than this release do not receive or apply the overlapping-zone rules (`windowed_ranges`, F-55; `overlap_ranges`, F-62): for them only the server refuses a job that reaches into another zone's closed window or outside its opt-in. | Upgrade collectors together with the server; keep the plant's own restrictions in each local policy file (allowed and denied subnets, `active_windows`). |
| `--max-rate` limits nmap's port scan and host discovery. Service (`-sV`) and OS (`-O`) detection probes are bounded by the parallelism and scan-delay options the collector adds, but not strictly by `--max-rate`. | Keep both switches off in OT zones (the default); allow them only for IT subnets. |
| The policy is refreshed at each successful poll. A collector that cannot reach the server keeps the last policy for jobs it already holds. | The local policy file does not depend on the server; put permanent restrictions there. |
| The flow receiver listens on UDP. Its exporter allow-list compares source addresses, which can be forged: anyone who can reach the port can inject conversations, push real ones out of a busy minute, and fill the template cache so that new exporters are refused for two hours. It sends nothing to devices, so this is a risk to the map, not to the process. | Bind `--flow-listen` to a management interface that only the exporters reach, never `0.0.0.0`; filter the port on the host firewall to the exporters' addresses. |
| The map can place a device in the wrong zone: competing claims wait for an operator's decision (conflicting authority, threat model F-19), and a device that another zone's switch described with facts (an LLDP neighbour with its name) stays there until then. A device known only by its MAC address from a switch's tables now moves to the zone that reports it with an address inside that zone's CIDRs (F-49, fixed), but never out of an OT or `passive_only` zone without an operator's decision (F-50, fixed), and a host agent can no longer attach its identity to another device (F-41, fixed). | Do not take the zone of a device from the map alone when deciding what may be scanned. Zone CIDRs and the local policy files, not device records, decide what the collector may send packets to. |
| `admin zone-policy --max-pps` and `UpsertZone` accept up to 1,000,000 packets per second. The collector caps the effective rate at 10,000 and at its local value. | Set `max_packets_per_second` in every local policy file. |
| The supervised passive sensor (`--sensor-interface`) needs capture privileges on Zeek, which the shipped collector unit cannot pass on; the collector refuses it there. | Run Zeek in its own service (sample `deploy/systemd/zeek-scanit.service`) and use `--sensor-logs`; never give the collector those capabilities. |
| Anyone who can put frames on the capture segment can make the sensor report devices and identification that do not exist (threat model F-40). | Use a tap or a mirror session that carries only the cell's traffic; treat sensor facts as evidence to confirm. |
| ICSNPP decoders for S7comm, EtherNet/IP, BACnet and PROFINET have not been tested by the project. | Validate them on a capture of your own cell before relying on them; without them those protocols appear only as conversations. |
| Maintenance windows are evaluated against the server's and the collector's clocks. The collector compares its clock with the server's at each poll and refuses active jobs under a window when they differ by more than the two-minute margin. A skew that both hosts share with respect to the plant's own clock is not detected. | Synchronise both hosts with NTP, from the same source as the plant. Put the plant's own restriction in the local policy file (`active_windows`), which the collector checks against its own clock. |
| A job stopped at the window end is reported as failed ("stopped at the end of the maintenance window"), not with a status of its own. An nmap scan is killed, so the hosts it had not finished reporting are lost; an SNMP walk stops between requests. | Size jobs to fit the window; split large target lists. |
| A job is not tied to the window it was created in. A pending job is handed out in any open window: a collector that does not poll from one window to the next would run it in the later one. | Keep collectors polling (default every 30 s) and check the job list for pending jobs; add `active_windows` to the local policy file, which the collector checks itself. |

## Maintenance windows

In an OT zone an active job (nmap scan, SNMP walk) may only run inside a
window agreed with the plant. Passive collection (sensor, flow export,
imports, host agents) is never affected.

**The model.** A window belongs to a zone, or to every zone of a site. It
is either weekly (days, a local start time, a duration, and an explicit
IANA time zone such as `Europe/Paris`) or one-off (a start and an end, at
most 31 days). Each window has a reason and records who created it. A zone
either requires a window for active jobs or does not: by default OT zones
do and every other kind does not, and an admin can set it explicitly
either way (audited, with the previous value).

**Enforced twice**, like the rest of this page:

| | Server | Collector |
|---|---|---|
| Refuses to | create the job (`CreateJob`), and hand it out (`PollJobs`): a job whose window closed before the collector picked it up is rejected, never kept for the next window | start the job: immediately before the engine starts, and again when it leaves the queue |
| Against | the windows of every zone whose CIDRs overlap a target (the collector's zone and any other zone of the site), at the server's clock | the occurrences the server sent for its zone, those of every overlapping zone whose range a target touches (`windowed_ranges`), **and** the `active_windows` of the local policy file (intersection), at the collector's clock |
| A job still running when the window closes | | is cancelled at the window end: nmap is killed, an SNMP walk stops between requests. It is reported as failed with "stopped at the end of the maintenance window"; what it collected until then is kept |

**Clock skew.** Both sides shorten every window by two minutes at each
end: a job never starts in the first two minutes of a window and is
stopped two minutes before it ends. The margin covers small differences
between the server, the collector and the plant's clocks, not a clock that
is wrong: keep both hosts synchronised with NTP. The collector also
compares its clock with the server's (`server_time`, sent at each poll).
When they differ by more than the margin, it refuses active jobs that a
window applies to and logs a warning. It cannot detect a skew that both
hosts share with respect to the plant's clock.

**Overlapping zones.** A zone nested in another, or two zones whose ranges
overlap, cannot be used to scan around a window. For an active job, the
window rule of every zone whose CIDRs overlap a target applies, not only
the rule of the collector's zone. Every such zone that requires a window
must have one open, and the job may run only while all of them are open
(their intersection, shrunk by the margin). Example: IT zone 10.0.0.0/8
needs no window, OT zone 10.1.0.0/16 requires one. A scan of 10.1.2.3, or
of 10.0.0.0/15, for the IT zone's collector needs the OT window; a scan
of 10.2.0.1 does not. Denied subnets work the same way: those of every
zone apply, whichever zone the collector belongs to. Passive-only ranges
were already denied to every collector of the site.

**Each zone opts in for itself.** The same holds for the active-scanning
opt-in (allowed subnets): a zone cannot opt in another zone's range. The
part of an active target inside another zone's CIDRs must also be inside
that zone's own allowed subnets (threat model F-62). In the example above,
if the OT zone opts in only 10.1.2.0/24, the IT collector may scan
10.1.2.3 (inside a window) but not 10.1.3.3, and a scan of 10.1.0.0/16 is
refused. The server checks it at `CreateJob` and at hand-out; the
collector receives each overlapping zone's range and opt-in
(`Policy.overlap_ranges`) and refuses the job too. Collectors older than
this rule do not apply it on their side until they are upgraded; the
server still refuses.

**The local file only tightens.** `active_windows` in the collector's
local policy file adds a second set of windows that the server cannot
change: an active job needs both the server's and the local window to be
open. Present but empty means no active job at all. Absent means the local
file adds no window restriction. The format is in
[deployment.md](deployment.md#collector-local-policy).

**Without the server.** The collector receives the occurrences of the next
eight days with each poll. A collector that cannot reach the server for
longer runs out of windows and refuses active jobs.

Weekly windows follow daylight-saving changes in their time zone: the start
is the local wall-clock time (a start that does not exist on the day the
clocks go forward moves to the first valid time) and the duration is
elapsed time.

Managing windows: Administration, Sites and zones, Maintenance windows in
the web app; `scanit-server admin maintenance-window` on the server host
([operations.md](operations.md#maintenance-windows)).

## Where the parts sit

Purdue levels are used as a common vocabulary. Adapt to your own zone model.

```text
 L4-5  Enterprise IT        [browser]         [IT collectors]
                                |                    |
 --------------------------- firewall ---------------|-------------
 L3.5  Industrial DMZ      [scanit server + PostgreSQL] <----+
                                ^                            |
 --------------------------- firewall ----(outbound only)----|----
 L3    Site operations     [collector: netgear, flow]  ------+
                                                             |
 L2    Supervisory         [collector: sensor on mirror port]+
       (HMI, SCADA, engineering stations)                    |
 L1    Control (PLC, RTU)   no collector, no agent; observed |
 L0    Process (I/O)        through mirror ports and switches
```

| Component | Placement | Reason |
|---|---|---|
| Server and database | Industrial DMZ (level 3.5), or IT if no DMZ exists and collectors can reach it | Both IT users and OT collectors need to reach it; neither side should reach through it. |
| Browser access | From IT to the server's user API only | Users never connect into OT to see the map. |
| Collector for an OT zone | Inside that zone, at level 3 or 2, on a dedicated or existing server-class host | It needs to see the zone. It does not need to be reachable. |
| Passive sensor (planned) | Level 2 or 3, on a mirror port or tap | Listens only. The capture interface has no IP address. |
| Anything on level 1 or 0 | Nothing | Controllers and field devices are observed, never hosts. |

### The flow through the DMZ

- One rule per collector: **from** the collector's address **to** the
  server's collector API (default TCP 8443), outbound, TLS with a client
  certificate.
- No rule from the server or from IT into the OT zone for scanit. If someone
  asks for one, something is wrong.
- The collector polls. A job is picked up at the next poll. A site with no
  route at all can use offline bundles (file transfer by the plant's
  approved method) instead.
- The server does not relay traffic and offers no remote access to
  collectors.

## Pre-deployment checklist for a plant

Process and people:

- [ ] The plant's operations manager and the automation owner have approved
      the deployment in writing.
- [ ] A change request exists under the plant's management-of-change
      process, with a rollback plan (stop and remove the collector).
- [ ] The safety team has confirmed that no safety instrumented system
      network is in scope. Safety networks stay out of scope.
- [ ] Operators on shift know when collection starts and whom to call.
- [ ] A named person at the plant owns the collector's local policy file.

Zones and policy:

- [ ] Every OT cell is defined as a zone, with its CIDRs, and marked
      `passive_only`.
- [ ] The local policy file on each OT collector says passive-only, and has
      been read by a second person.
- [ ] Overlapping address ranges between cells are recorded as separate
      zones.
- [ ] If any active scanning is wanted in OT: the subnet, the ports, the
      rate and the time are agreed per subnet, tested on a spare or a
      non-critical device first, and done during a maintenance window with
      the device owner present.
- [ ] Each OT zone where active jobs are allowed requires a maintenance
      window (the default for OT zones), the windows are agreed with the
      plant, and the local policy file of its collector lists the same
      windows in `active_windows`.

Passive collection:

- [ ] Mirror port (SPAN) placement is agreed with the network owner: which
      switch, which source ports or VLANs.
- [ ] The switch has the CPU and backplane headroom for mirroring; on a
      loaded or old switch, use a hardware tap instead.
- [ ] The mirror destination port is receive-only for the sensor: no IP
      address on the capture interface, and ingress from the sensor is
      disabled on the switch port where the switch supports it.
- [ ] Mirroring does not oversubscribe the destination port.
- [ ] The mirror configuration is documented and included in the switch
      configuration backup.

Network equipment queries:

- [ ] SNMP access uses a read-only credential dedicated to scanit, SNMPv3
      where the equipment supports it.
- [ ] The switch vendor or integrator has no objection to periodic SNMP
      reads; the polling interval is agreed.
- [ ] Access lists on the switches allow SNMP from the collector only.

Hosts:

- [ ] The collector runs on a host the plant already patches and monitors,
      or on a dedicated one. It is not installed on an HMI, an engineering
      station, a historian or a controller.
- [ ] Before anything is installed on an HMI or an engineering station (the
      planned host agent): written consent from the system vendor or
      integrator, a check of the support and warranty terms, and a test on
      an identical offline system. Many vendors only support a validated
      software list.
- [ ] Antivirus or allow-listing on the collector host is configured to
      allow the collector and its engines.

Network path:

- [ ] The firewall rule is outbound only, from the collector to the server's
      collector API. No inbound rule was added.
- [ ] The enrolment token was transferred by an approved channel and the
      enrolled collector's fingerprint was checked in the UI.

Data:

- [ ] The people who will have accounts are listed and approved; the
      inventory is classified as sensitive.
- [ ] The privacy points in [privacy.md](privacy.md) have been reviewed if
      any zone contains workstations.

After go-live:

- [ ] Device owners watched their systems during the first collection.
- [ ] Rejected jobs are reviewed; each one is either a mistake caught or a
      policy to adjust deliberately.

## IEC 62443: alignment notes

These notes relate scanit to the concepts of the IEC 62443 series. They are
general. They are not a conformity statement, and scanit has not been
assessed against any part of the series.

| IEC 62443 concept | How scanit relates |
|---|---|
| Zones | A scanit zone (site, name, kind, Purdue level, CIDRs) is meant to mirror a security zone of your zone and conduit model. Keep the two aligned; the inventory per zone supports the asset identification that the risk assessment needs. |
| Conduits | The collector-to-server connection is a conduit between the collector's zone and the server's zone. It is a single outbound flow, mutually authenticated and encrypted, which keeps the conduit's definition simple. Document it in your conduit list. |
| Asset inventory | The series expects the asset owner to know what is in each zone. scanit provides evidence for that inventory, with source and time for each fact. It does not replace the authoritative asset register. |
| Communication between zones | Conversations from flow export (phase 2) show the flows that actually cross zone boundaries, to compare against the conduits you defined. |
| Least privilege, least functionality | Collectors run without root, with one optional capability for scanning; the job vocabulary is closed; nothing listens in the zone except explicit receivers. |
| Identification and authentication | Each collector has its own certificate, checked on every call and revocable immediately. Users have roles. |
| Audit | Admin actions are written to an audit log. |
| Security levels | scanit claims no security level. As a component placed inside a zone, the collector inherits that zone's target requirements: assess it like any other software you add there. |
| Change management | Adding a collector, a mirror port or a firewall rule is a change to the system under consideration and belongs in your change process. |
| Service providers and remote access | Mapping third-party access paths (planned, phase 5) supports the review of remote-access conduits. |

Related guidance worth reading alongside: NIST SP 800-82 on OT security, and
your national agency's guidance on industrial network monitoring.
