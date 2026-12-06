# Collection guide

How scanit learns about a network, path by path, for the network or OT
engineer who decides what to switch on. For each path: what it sees, what it
cannot see, what it does to the network, and the exact commands.

> **Status.** scanit is pre-alpha. Everything below describes the code in
> the repository at the fifth review (2026-12-05) and was checked against `scanit-collector -h` and
> `scanit-server -h`. None of it has been validated on industrial equipment.
> Read [ot-safety.md](ot-safety.md) before any collection in an OT zone and
> [privacy.md](privacy.md) before collecting from zones with workstations.

## Choosing a path

| Path | Sends packets to devices? | Mode at enrolment | Needs on the collector | Needs on the server | Typical use |
|---|---|---|---|---|---|
| [File import](#file-import) | No | `import` | An enrolled collector (any host) | Nothing | Exports from engineering tools, asset registers, earlier scans, recorded Zeek logs |
| [Flow export](#flow-export) | No (it listens) | `flow` | `--flow-listen`, `--flow-exporters` | Nothing | Who talks to whom, internet and third-party paths |
| [Passive sensor](#passive-sensor-zeek) | No (it listens) | `sensor` | Zeek, capture privileges on Zeek only | Nothing | Industrial protocols, device identity from traffic, OT cells |
| [SNMP from network equipment](#snmp-from-network-equipment) | Yes, to switches and routers only | `netgear` | Local policy file, credentials file | Zone not passive-only, subnet opted in, an open maintenance window if the zone requires one | Cabling, MAC and ARP tables, switch inventory |
| [Active scan with nmap](#active-scan-with-nmap) | Yes, to every target | `scan` | Local policy file, nmap | Zone not passive-only, subnet opted in, an open maintenance window if the zone requires one (OT by default) | IT subnets; OT only in a maintenance window |
| [Host agent](#host-agent) | No network scan | `agent` | Runs on the host it describes | Agent mode listed in the token | Servers and engineering stations, with consent |
| [Access logs](#access-logs-vpn-and-firewall) | No | `import` | Read access to the log files | Nothing | Third-party and remote access paths |
| [Offline bundles](#offline-bundles) | Depends on what is collected into them | `import` on the pushing collector | Local policy file for active work | Nothing | Sites with no route to the server |

The server accepts each observation source only from collectors enrolled
with a mode that covers it: `nmap` from `scan`, SNMP, LLDP, CDP, MAC and
ARP tables from `netgear`, flow from `flow`, Zeek from `sensor`, host
inventory and host agent (`agent`) from `agent` only, VPN and firewall logs
from `import`. A collector with the `import` mode may push every engine's
source except `agent`, because a file can hold any engine's output; its
facts rank below a live collector of that engine. No collector may claim
the `manual` source. A token created without `--modes` allows `netgear` and
`scan` only, so give `--modes` explicitly (for example
`--modes scan,netgear,import`, the collector's default enrolment modes).

Every path ends the same way: the collector turns what it learned into
observations, cleans them (`hygiene`), and pushes them over mutual TLS to the
server, which decides what they may change (see
[What the server accepts](#what-the-server-accepts)).

## Safety model in one table

| Rule | Where it is enforced |
|---|---|
| A collector with no local policy file (`--policy`) runs no job that sends packets. | Collector |
| A zone marked passive-only accepts no active job, and its ranges are denied to collectors of every other zone. | Server and collector |
| Active targets must be inside the subnets opted in for the zone (`admin zone-policy --allow`) **and** inside the local policy's `allowed_cidrs`. Denied ranges win. | Server and collector |
| Packet rate: without a local value, at most 100 packets per second; with one, the lower of the server and local values; never above 10,000. | Collector |
| nmap timing template: without a local value, at most `-T3`; never above `-T5`. | Collector |
| nmap `-sV` and `-O`: only when the zone allows them (`--allow-service-detection`, `--allow-os-detection`) **and** the local policy does (`allow_service_detection`, `allow_os_detection`). | Collector |
| Addresses per job: 65,536 by default (`max_target_addresses`), never above 16,777,216; 1,024 for an SNMP job. | Collector |
| Targets are literal IPv4 or IPv6 addresses and CIDRs. Host names, ranges, IPv6 zones, IPv4-mapped forms, NAT64, 6to4, Teredo, loopback, link-local, multicast and broadcast are refused. | Collector (and server for the address forms) |

The local policy file format is in
[deployment.md](deployment.md#collector-local-policy).

## File import

**What it sees.** Whatever the file says: nmap XML (`-oX`), a devices CSV, a
links CSV, a recorded SNMP walk (`snmpwalk -On`), or a flows CSV (nfdump
style). The CSV layouts are documented in the package comments of
`internal/collector/csvimport` and `internal/collector/flow/file.go`.

**What it cannot see.** Anything not in the file. Imported facts are as good
as the export they came from, and carry the date of the import, not of the
original survey, unless the file has times (flows CSV).

**Risk to the network.** None. Nothing is sent to any device.

**Commands.** On any enrolled collector, connected to the server:

```sh
scanit-collector import --nmap-xml scan.xml
scanit-collector import --devices-csv devices.csv --links-csv links.csv
scanit-collector import --snmpwalk switch1.walk --snmp-target 192.0.2.1
scanit-collector import --flows-csv flows.csv --flow-local-subnets 192.0.2.0/24
scanit-collector import --zeek-logs /data/zeek-logs       # finished Zeek JSON logs, no Zeek needed
scanit-collector import --pcap capture.pcap              # runs zeek -r once (needs Zeek)
```

- `--zone` sets the zone of observations that carry none. A collector bound
  to a zone can only report for that zone; the server rejects any other.
- Imports are idempotent. Batch identifiers are derived from the file
  content, the collector, the zone and the options, so importing the same
  file again changes nothing on the server.
- When the server cannot be reached, what was read is saved in
  `<state-dir>/import-spool` and delivered by the next import or by
  `scanit-collector import --replay`.
- A device CSV may carry a `contact` column or any other column: each becomes
  an attribute. The server's SNMP contact switch does not apply to CSV
  columns, so leave personal columns out of the file.
- `sysContact` from a recorded walk is dropped unless `--snmp-collect-contact`
  is given, and the server drops it again unless the zone collects it.

## Flow export

**What it sees.** Conversations: which address talked to which, on which
protocol and port, with bytes, packets and flow counts per one-minute
bucket. Input is NetFlow v5, NetFlow v9, IPFIX and sFlow v5 sent by routers,
switches or firewalls. The collector aggregates on the spot; raw flow
records and packet payloads never leave it. From sFlow it reads the
Ethernet, VLAN, IP and transport headers of sampled packets and stops there.

**What it cannot see.** Traffic that does not cross an exporting device
(two hosts on the same switch port group, inside one VLAN, are invisible to
a router's NetFlow). Sampled export (sFlow, sampled NetFlow) misses short
conversations; counts are scaled by the announced sampling rate and are
estimates. Device identity beyond the IP address: a MAC address from a flow
record is attached to an address only inside `--flow-local-subnets`,
because elsewhere it is the router's MAC. Which end opened a conversation is
inferred (TCP SYN flags when present, otherwise ports) and can be wrong.

**Risk to the network.** Nothing is sent to devices. The exporters send UDP
to the collector, which adds a little load on them and on the path. The
collector opens a UDP listener, which is the one exception to "outbound
only": decide where it listens.

**The allow-list is not authentication.** `--flow-exporters` drops datagrams
whose source address is not listed, but UDP source addresses can be forged.
Anyone who can send packets to the listener can inject made-up
conversations, push real ones out of a busy minute, and fill the template
cache (see the open finding in
[threat-model.md](threat-model.md#code-review-status)). Put the listener on a
management network or interface that only the exporters can reach, bind it
to that address (not `0.0.0.0`; the collector warns when it listens on every
interface), and filter the port on the host firewall to the exporters'
addresses.

**Commands.**

```sh
scanit-collector run --policy /etc/scanit/collector/policy.json \
  --flow-listen 192.0.2.10:2055 \
  --flow-exporters 192.0.2.1,192.0.2.2 \
  --flow-local-subnets 192.0.2.0/24
```

| Flag | Meaning |
|---|---|
| `--flow-listen` | Comma-separated UDP `ip:port` addresses. Default: none, nothing listens. |
| `--flow-exporters` | Addresses or CIDRs of the devices allowed to send. Required with `--flow-listen`. |
| `--flow-default-sampling` | Sampling rate assumed for NetFlow v9 and IPFIX exporters that announce none (default 1). |
| `--flow-local-subnets` | Subnets directly attached to the exporters; MAC addresses from records are only used inside them. |
| `--flow-keep-multicast` | Keep conversations to multicast and broadcast addresses (dropped as noise by default). |
| `--flow-max-conversations` | Conversations kept per one-minute bucket (default 50,000); beyond it the smallest are folded into a logged counter. |

The flow receiver runs inside `run`; it needs no local policy permission,
because it sends nothing. Under the systemd unit, set the flags in
`/etc/scanit/collector/collector.env` (`SCANIT_FLOW_LISTEN=...`). Ports above
1023 need no capability. Every minute the collector logs counters
(datagrams, records, refused sources, decode errors, conversations).

Exporter configuration is vendor-specific. Prefer export from perimeter and
DMZ routers over access switches when workstations are in scope (see
[privacy.md](privacy.md#proportionate-configuration)).

## Passive sensor (Zeek)

**What it sees.** Everything that crosses the mirror port or tap it listens
on: conversations with decoded protocol names, DHCP host names and client
addresses, the services and client software Zeek recognises, and, for
industrial protocols, what Zeek decodes:

| Protocol | Decoded by | Status |
|---|---|---|
| Modbus/TCP, including device identification (function 43, MEI 14: vendor, product code, revision, names; never register or coil values) | Stock Zeek plus the collector's generated policy | The review imported the committed test logs end to end; not tested here against a live Zeek |
| DNP3 | Stock Zeek | As for Modbus |
| S7comm, EtherNet/IP and CIP, BACnet, PROFINET IO | Only with the CISA ICSNPP packages loaded through `--sensor-zeek-load` or `--sensor-zeek-plugin-dir` | The project does not ship these packages and has not tested them with Zeek; the mapping was tested on synthetic logs only |
| DNS names and TLS server names | Stock Zeek | Off unless `--sensor-collect-domains` is given (a browsing profile on workstation segments) |

**What it cannot see.** Traffic that does not reach the capture point;
encrypted payloads; devices that stay silent. The sensor does not read LLDP
or CDP: cabling still comes from SNMP. Protocol names that come from flow
export are port guesses (marked as not decoded on the server); a name the
sensor decodes replaces such a guess, never the other way round.

**Risk to the network.** None from the collector: Zeek only receives, the
generated policy loads nothing that transmits, and the collector refuses a
capture interface that has an IP address (pass
`--sensor-allow-addressed-interface` only in a lab). The risk is on the
switch: a mirror session adds load (see the checklist in
[ot-safety.md](ot-safety.md#pre-deployment-checklist-for-a-plant)).

**Three ways to run it.**

| Way | Command | Zeek | Notes |
|---|---|---|---|
| Live, supervised | `scanit-collector run --sensor-interface eth1` | Started and restarted by the collector, with a policy it generates in `<state-dir>/sensor/zeek` | Zeek needs capture privileges (below) |
| Follow an existing Zeek | `scanit-collector run --sensor-logs /opt/zeek/logs/current` | Operated by you, writing JSON logs (`redef LogAscii::use_json = T;`) | Nothing in that directory is modified; recommended under systemd |
| Offline | `scanit-collector import --pcap capture.pcap` or `import --zeek-logs <dir>` | `--pcap` runs `zeek -r` once; `--zeek-logs` needs no Zeek | `--pcap-shift-to-now` moves old reference captures to the present |

**Privileges belong to Zeek, never to the collector.** Capturing needs
`CAP_NET_RAW` and `CAP_NET_ADMIN` on the Zeek process; the collector never
escalates. Under the shipped `scanit-collector.service`, which sets
`NoNewPrivileges=yes` and an empty capability bounding set, the kernel does
not grant file capabilities set on a Zeek binary, so the live, supervised
way cannot capture there. Do not loosen the collector unit for it: run Zeek
in its own service with those two capabilities, and let the collector
follow its logs (`--sensor-logs`). See
[deployment.md](deployment.md#passive-sensor).

**Code loaded into Zeek.** `--sensor-zeek-load` and `--sensor-zeek-plugin-dir`
must be absolute paths owned by root (or the collector's user), not writable
by group or others, with no symbolic link inside. Give real directories, not
paths that pass through a symbolic link: the check does not cover the
directory a link sits in (threat model F-35).

**Honest limits.**

- If Zeek or the collector stops abruptly, up to about a minute of traffic
  can be counted twice when the logs are read again.
- Anyone who can put frames on the capture segment can make the sensor
  report devices, addresses, device identification and software that do not
  exist. Facts from the sensor rank with what devices say about themselves
  (SNMP level). Treat the capture segment as an input, not as ground truth.
- A capture shows only the time it covered; a device that did not talk was
  not seen.

**Commands.**

```sh
# enrol with the sensor mode
scanit-server admin create-token --site Plant --zone cell-a --modes sensor --data-dir /var/lib/scanit-server

# follow a Zeek that runs in its own service
scanit-collector run --sensor-logs /opt/zeek/logs/current --sensor-local-subnets 192.0.2.0/24

# offline, from a capture taken by the plant
scanit-collector import --pcap /media/capture/cell-a.pcap --zone cell-a
```

## SNMP from network equipment

**What it sees.** From each switch or router it queries: system description,
name, object identifier and location; interfaces (name, alias, speed, MAC,
state); IP addresses; entity data (model, serial, firmware); LLDP
neighbours; bridge and Q-BRIDGE forwarding tables (which MAC address was
learned on which port and VLAN); ARP tables (which IP address uses which
MAC). End devices are learned from the switch, never contacted. A port that
learned more MAC addresses than `--snmp-uplink-macs` (default 4) is treated
as an uplink.

**What it cannot see.** Devices behind unmanaged switches, devices that have
not sent a frame since the forwarding entry aged out, equipment that does not
answer SNMP or does not implement LLDP or the bridge MIBs, and any traffic.

**Risk to the network.** It is an active job: requests go to the listed
network equipment. Requests are paced at the effective packet rate (as
requests per second) across the whole job, at most 1,024 addresses per job,
with a per-device time limit of three minutes. Small agents can still be
loaded by large table walks; agree the schedule with the network owner.
SNMPv2c sends the community in clear text; prefer SNMPv3.

**Commands.** Credentials stay on the collector, in a JSON file referenced
by name (format in [deployment.md](deployment.md#collector-credentials)).
The zone must not be passive-only and the switch addresses must be opted in:

```sh
# server
scanit-server admin zone-policy --site Plant --zone network --allow 192.0.2.0/28 --max-pps 20

# collector
scanit-collector run --policy /etc/scanit/collector/policy.json \
  --snmp-credentials /etc/scanit/collector/snmp-credentials.json
```

Then create an SNMP walk job for that collector in the web app (Admin, Jobs)
with the credential name. `sysContact` usually names a person: it is
collected only when the collector runs with `--snmp-collect-contact` and the
zone has `--collect-snmp-contact`.

## Active scan with nmap

**What it sees.** Hosts that answer, open ports, MAC addresses and vendors on
the collector's own segment, and, when allowed, service versions (`-sV`)
and an operating system guess (`-O`, kept at low confidence).

**What it cannot see.** Hosts that are off, filtered or silent; anything
behind a firewall that drops the probes; cabling; conversations. A clean scan
proves only what answered at that moment.

**Risk to the network.** High near control systems: connection attempts,
unusual packets and protocol probes can stop fragile devices (see
[ot-safety.md](ot-safety.md)). The collector passes `--max-rate`,
`--max-parallelism`, `--max-hostgroup` and `--scan-delay` derived from the
effective rate, but `-sV` and `-O` probes are not strictly bound by
`--max-rate`. nmap runs with an argument vector built from validated values,
a fixed path resolved at start-up, a fixed minimal environment (`PATH=`,
`LC_ALL=C`, `LANG=C`) and no script option.

**Commands.** All of the following must hold, or the job is refused:

1. The zone is not passive-only and the targets are opted in on the server:

   ```sh
   scanit-server admin zone-policy --site Plant --zone office \
     --allow 192.0.2.0/24 --max-pps 100 --max-nmap-timing 3
   # only where version probing is acceptable:
   scanit-server admin zone-policy --site Plant --zone office --allow-service-detection
   ```

   `zone-policy` changes only the settings given and prints the resulting
   policy; every change is audited.

2. The collector has a local policy file that allows the same subnet (and,
   if wanted, `allow_service_detection` or `allow_os_detection`), and sets
   `max_packets_per_second` for anything above 100.

3. nmap is installed. SYN scans and `-O` need `CAP_NET_RAW` (the systemd
   drop-in `deploy/systemd/dropins/scanit-collector-scan.conf` and
   `SCANIT_NMAP_PRIVILEGED=true`); without it nmap runs connect scans.

4. An operator creates the job in the web app (Admin, Jobs). The server
   checks it at creation and again when the collector picks it up; the
   collector checks it again before nmap starts and reports `REJECTED` with
   the reason when it refuses.

## Host agent

**What it sees.** On the host it runs on: operating system, interfaces and
addresses, installed software, listening sockets and the connections of the
host with the process at each end (process name and executable path, never
arguments or environment; account names only when the zone and the local
policy both allow user names, otherwise a path under a home directory is
rewritten). The socket table is read every 15 seconds by default
(`--agent-sample-interval`, at least 5 s); the inventory every hour
(`--agent-inventory-interval`).

**What it cannot see.** Other hosts. Connections that open and close
between two readings. Byte counts: agent conversations say "seen during
this minute" and carry no volumes. Sockets of processes it may not read.

**Risk.** No network scan, no listening socket of its own. It is software
running on the host, which on an HMI or engineering station needs the
vendor's agreement (see the host checklist in
[ot-safety.md](ot-safety.md#pre-deployment-checklist-for-a-plant)).

**Identity.** An agent describes its own host only. Its collector is bound,
on first use, to the agent identifier of its host (a keyed hash of the
machine id); it cannot report for another agent's host, and each of its
conversations must have its host at one end. See the open finding F-41 in
the [threat model](threat-model.md#code-review-status) before trusting an
agent's facts about devices that have no agent.

| Platform | State | Sources | Privileges to see every process |
|---|---|---|---|
| Linux | Run and measured | `/proc`, `/etc/os-release`, dpkg and apk databases, `rpm -qa` when `/usr/bin/rpm` exists (Nix and other package managers are not read) | root, or `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH`; without them sockets of other users' processes have no process |
| Windows | Compiles; untested | Registry (machine GUID, installed programs), the IP helper socket tables | A service account with `PROCESS_QUERY_LIMITED_INFORMATION` on other processes (LocalSystem) for every image path |
| macOS | Compiles; untested | `/usr/sbin/lsof`, application `Info.plist` files | root; without it lsof lists only the collector user's own processes |

**Commands.**

```sh
# token with the agent mode (the agent identifier is only accepted from it)
scanit-server admin create-token --site Plant --zone servers --modes agent --data-dir /var/lib/scanit-server

# continuous agent
scanit-collector run --agent

# one-shot: write a bundle on the host, push it from a connected machine
scanit-collector bundle --host-inventory --out host.bundle
scanit-collector import --bundle host.bundle
```

The one-shot bundle needs the enrolment state of an agent-mode collector
on the host (for the agent identifier); a bundle written where there is no
machine id (for example inside a container) carries no agent identifier and
the server refuses it.

## Access logs (VPN and firewall)

**What it sees.** Who reached the site from where, through which access
path: one conversation per VPN session (from the remote public address to
`--access-gateway`, or to the address the VPN assigned) or per permitted
firewall connection, with the tool (`openvpn`, `wireguard`, `ipsec`, or the
log's tool field) and, only with `--collect-access-accounts`, the account.
Blocked connections are counted and dropped.

| Type (`--access-log <type>:<path>`) | Source |
|---|---|
| `openvpn-status` | OpenVPN status file, versions 1 to 3 |
| `openvpn-log` | OpenVPN server log ("Peer Connection Initiated", pool lines) |
| `wireguard-dump` | Output of `wg show all dump` or `wg show <if> dump` (private and preshared keys are skipped) |
| `strongswan-log` | charon log lines (IKE SA established, virtual IP assigned) |
| `vpn-csv` | Documented CSV: `time, account, remote_address, assigned_address, tool`, optionally `gateway, bytes_in, bytes_out` |
| `firewall-csv`, `firewall-jsonl` | Documented CSV or JSON lines: `time, src, dst, proto, src_port, dst_port, action`, optionally `bytes_out, bytes_in, account, tool` |
| `filterlog` | pfSense and OPNsense filterlog lines, with or without the syslog prefix |
| `cef` | ArcSight CEF lines (`src`, `dst`, `spt`, `dpt`, `proto`, `act`, `suser`, `rt`, `start`, `end`) |

**What it cannot see.** Access that does not go through a logged VPN or
firewall: cellular modems, vendor boxes with their own uplink, remote tools
that tunnel over permitted web traffic. A log is only as trustworthy as the
host that wrote it: whoever can write the log can invent or hide a session.

**Risk.** None to the network; files are read. Accounts are personal data
(VPN user names, certificate names, firewall user fields): they are sent only
with `--collect-access-accounts`, and viewers never receive them.

**Commands.** With the `import` mode:

```sh
scanit-collector import --access-log vpn-csv:/var/log/vpn/sessions.csv --access-gateway 192.0.2.1
scanit-collector import --access-log openvpn-status:/run/openvpn/server.status,filterlog:/var/log/filter.log
scanit-collector run --follow-log openvpn-status:/run/openvpn/server.status --access-gateway 192.0.2.1   # follow live
```

## Remote-access hints

The collector recognises remote-access tools in conversations it already
has: by process name from the host agent, by relay domain when domains are
collected, and by port from flow export and the sensor (precedence in that
order). The built-in table covers TeamViewer, AnyDesk, RustDesk, ConnectWise
ScreenConnect, Splashtop, HMS eWON Talk2M, Secomea, TOSIBOX and VNC; extend
it with `--remote-access-signatures <file>`. A match sets the tool and marks
the conversation as third-party, with the evidence it rests on. These are
hints: a port can be reused, and a relay domain says a tool was reached, not
who used it.

## Offline bundles

**What it is.** A file of observations written where there is no route to
the server, carried by the site's approved method, and pushed from a
connected collector.

```sh
# on the isolated site: convert files, or collect actively under a local policy
scanit-collector bundle --out site.bundle --nmap-xml scan.xml
scanit-collector bundle --out site.bundle --policy policy.json \
  --nmap-targets 192.0.2.0/28 --nmap-ports 22,80,443,502
scanit-collector bundle --out site.bundle --policy policy.json \
  --snmp-targets 192.0.2.1 --snmp-credentials creds.json --snmp-credential core-switches

# on a connected collector
scanit-collector import --bundle site.bundle
```

- Offline, the local policy file is the only authority: without `--policy`
  no active collection is done. Its rate, timing and detection switches
  apply as written (still within the hard maxima).
- A bundle (mode 0600) carries a SHA-256 checksum that detects truncation
  and corruption. It is **not signed and not encrypted**: anyone who can
  change the file in transit can change its content and recompute the
  checksum. Treat it as inventory data in transit.
- Pushing the same bundle twice changes nothing on the server.
- The bundle header names a zone; a collector bound to another zone cannot
  push it (the server rejects observations for a zone that is not the
  collector's own).

## What the server accepts

What a collector sends is evidence. The server stores every observation and
then decides what it may change:

| Collector | May change |
|---|---|
| Bound to a zone | Devices and addresses of its own zone. A sighting with an address of its own zone decides where a device lives. A device sighting that touches an address inside another zone's CIDRs, or a device whose zone was decided by another zone's collector, is not applied: it waits in the review queue (`quarantined_sightings`), where an operator applies or discards it. A link needs one end in the collector's zone; a conversation between two other zones is accepted only from `flow` and `sensor` collectors, which may create at most 50 placeholder devices per hour in other zones. |
| Site-wide (no zone) | Any zone of its site. Such collectors should be rare. |

When two zone-bound collectors each report the same device with an address
of their own zone, the device stays where it was first placed and both
claims are queued as "conflicting authority" for an operator (see
[operations.md](operations.md#conflicting-authority)); nothing is deleted.
A sighting from a zone-bound collector that names an unknown MAC address or
serial number without an address of its zone is queued too. Known limits are
listed in [threat-model.md](threat-model.md#code-review-status), notably a
neighbour first learned by another zone's switch as a MAC address only
(F-49) and a host agent that attaches its identity to another device of its
zone (F-41).

The review queue keeps at most 500 open entries per collector (further ones
fold into one entry per zone) and ages out after 30 days (retention class
`quarantined_sightings`). External endpoints and their enrichment are kept
per site.

Other server limits: at most 5,000 observations per push, `--push-rate-per-minute`
pushes per collector (default 120), `--max-new-devices-per-hour` new devices
per collector (default 20,000), and per-device caps on attributes (256 per
collector), interfaces and services (4,096 each), software (20,000) and
processes (10,000), the last four shared by all collectors.
