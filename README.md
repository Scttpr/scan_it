# scanit

scanit maps an IT and OT infrastructure: every connected device, its
characteristics, how devices are cabled, and who talks to whom, including
internet and third-party maintenance access.

It orchestrates proven engines (nmap, SNMP, Zeek, flow export) and merges
their output into one inventory and one graph. It does not re-implement them.

> **Status: pre-alpha.** The first milestone works on a developer machine:
> enrolment, nmap, SNMP and file collection, identity merge, device list and
> map. A flow receiver (phase 2), a passive sensor (phase 3), a host agent
> (phase 4) and access-log collection (phase 5) have been added since, as
> have maintenance windows for active jobs, single sign-on, user
> administration, CA rotation, retention and purge; see
> [docs/limitations.md](docs/limitations.md) for what is unproven. There is no
> release and no independent security review. See [Status](#status) before
> you plan anything around it. Do not point it at a production plant.

## What it is, and what it is not

| scanit is | scanit is not |
|---|---|
| An inventory and topology mapper for mixed IT and OT networks | A vulnerability scanner (matching is on the roadmap as "later") |
| An orchestrator for existing engines, run as separate programs | A replacement for nmap, Zeek or a flow collector |
| Passive-first, with active scanning as an explicit opt-in per subnet | A tool that scans whatever it can reach |
| A store of evidence with provenance: every fact keeps its source | A packet recorder: no payloads and no raw flow records are stored |
| Self-hosted, with no telemetry and no outbound call to the project | A hosted service |

## Parts

| Part | Location | Role |
|---|---|---|
| Collector | `cmd/scanit-collector`, `internal/collector` | Runs where something is visible. Drives engines, normalises their output into observations, pushes them to the server. |
| Server | `cmd/scanit-server`, `internal/server` | Ingest, identity merge, job scheduling and safety policy, query API. |
| UI | `ui/` | Separate static web app. Talks only to the query and admin APIs. |
| Database | PostgreSQL 18 | Inventory, graph edges and time-bucketed flow history. |

```text
collector --(HTTPS + mTLS, outbound only)--> server <--(HTTPS + session)--> UI
                                               |
                                           PostgreSQL
```

Collectors always dial the server. The server never connects to a collector
and never connects into a monitored zone.

The API contract is `proto/scanit/v1/*.proto` (Connect RPC). The schema is
`db/migrations/`. The design is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## OT safety

Active scanning can disturb or stop industrial devices. scanit treats that as
a safety property, not a feature flag.

- **Passive first.** A zone marked `passive_only` can never be the target of
  an active job.
- **Enforced twice.** The server refuses to create such a job. The collector
  independently refuses to run it, using a local policy file that the server
  cannot loosen.
- **Opt-in and rate limited.** Outside passive-only zones, active scanning is
  allowed only for subnets that were explicitly listed, at a bounded packet
  rate.
- **Inside maintenance windows.** In OT zones, active jobs run only inside
  an agreed window; the collector stops a job when its window closes. A
  zone that overlaps another cannot be used to get around that zone's
  windows, denied subnets or opt-in.
- **Outbound only.** Nothing listens inside a monitored zone except explicit
  receivers.

Unsafe behaviour towards OT devices is handled as a security bug. Report it
through [SECURITY.md](SECURITY.md). Read [docs/ot-safety.md](docs/ot-safety.md)
before any deployment near a control system.

## Status

Phases are defined in the architecture document. "Implemented" means the
code is in the repository with tests. It does not mean released, reviewed or
proven in a plant.

| Phase | Delivers | Status |
|---|---|---|
| 0 | Contract, schema, toolchain, enrolment | Implemented |
| 1 | `scan`, `netgear` (SNMP, LLDP, MAC tables) and `import` collection; identity merge; device list and graph | Implemented; latest security fixes await verification |
| 2 | Flow receiver; internal and internet edges; external enrichment; time slider | In progress: flow receiver (NetFlow v5 and v9, IPFIX, sFlow v5) and flow CSV import, conversations and internet edges are implemented; latest security fixes await verification |
| 3 | Passive OT sensor (Zeek + ICSNPP); Purdue zones | Delivered with limits: Zeek-based sensor (live, following a Zeek, or offline from a capture or logs); Modbus and DNP3 decoded by stock Zeek; S7comm, EtherNet/IP, BACnet and PROFINET only with ICSNPP packages, not shipped and not tested; no LLDP/CDP from the sensor; latest security fixes await verification |
| 4 | Host agent: processes, software, process-level edges | Delivered with limits: Linux host agent run and measured (inventory, packages, listening and connected sockets with their processes, sampled every 15 s, no volumes); Windows and macOS builds compile but are untested; one-shot host bundles |
| 5 | Third-party access: VPN and firewall logs, remote-tool detection | Delivered with limits: OpenVPN, WireGuard, strongSwan, pfSense/OPNsense filterlog, CEF and two documented CSV/JSON formats; accounts off by default; remote-access tools recognised as hints (ports, relay domains, process names); not tested against real VPN concentrators or firewalls |
| 6 | Query language polish, saved views, change diff, review queue | Started: review queues for merge candidates and quarantined sightings (including conflicting authority), merge history and undo; saved views; change feed phase 1 (appearances and identity changes, per-user "new to me", triage); boolean syntax and unknown zones refused by every filter; zone groups on the map for large sites |
| 7 | Scale: queue between ingest and merge, multi-site | Planned |
| Later | Vulnerability matching | Planned |

Delivered across phases for the release candidate, with the same caveats
(implemented with tests, not proven in a plant):

| Feature | Status |
|---|---|
| Maintenance windows for active jobs | Implemented: weekly and one-off windows per zone or site; OT zones require one by default; enforced by the server and the collector, including through overlapping zones; CLI and web app |
| Single sign-on (OpenID Connect) | Implemented beside local accounts, off by default; one identity provider; roles given in scanit after approval of a first sign-in (default) or taken from an ID token claim; limits in [docs/limitations.md](docs/limitations.md#not-done) |
| User administration | Implemented: Admin > Users and `UserService` (create, roles, reset, disable, delete, sign out everywhere); audited |
| Internal CA rotation | Implemented: planned and emergency rotation from the CLI (`admin ca`); needs upgraded collectors; no web app view |
| Retention and purge | Implemented: a retention class for every growing table, set from the CLI and shown read-only in the web app; `admin purge collector` and `admin purge device` (dry run first, audited) |
| Map zone grouping | Implemented: above 16 zones the map folds zones by name pattern, Purdue level or kind; an open group still draws one box per zone |

The project is **pre-alpha**. The first release candidate, `v0.1.0-rc.1`, is
being prepared ([draft release notes](docs/release-notes-draft.md),
[release checklist](docs/release-checklist.md)); nothing is released yet.
Nothing here has had an independent external security review. The
project's own internal reviews are summarised in
[docs/threat-model.md](docs/threat-model.md#code-review-status): no
critical or high finding is known to be open, but the fixes made since the
fifth review (F-41 to F-45, F-49 to F-52, F-55 to F-62) still await the
security team's verification. What is unproven or
not done is in [docs/limitations.md](docs/limitations.md).

## Try it in containers

The fastest way to see scanit. It needs only Podman or Docker with the
compose plugin; no Nix, Go or Node on the host.

```sh
scripts/quickstart.sh up --demo     # or: make demo
```

This builds the server image (web app included), starts it with
PostgreSQL 18, generates the database secrets, creates an `admin` account
with a random password, loads a generated demo site, and prints the address
and the password. Then:

| Command | Effect |
|---|---|
| `scripts/quickstart.sh up` | Start without the demo site (`make up`) |
| `scripts/quickstart.sh demo` | Load or reload the demo site |
| `scripts/quickstart.sh sample` | Enrol a real collector container and import a recorded nmap scan |
| `scripts/quickstart.sh token [site] [zone] [modes]` | One-time enrolment token for your own collector |
| `scripts/quickstart.sh status`, `logs` | State, address and password; server log |
| `scripts/quickstart.sh down` | Stop; data is kept (`make down`) |
| `scripts/quickstart.sh destroy` | Stop and delete the database, the CA and the secrets |

The web app is on `https://localhost:8080`, on loopback only. Its
certificate comes from scanit's internal CA, so the browser warns once.
This is a trial setup: the admin password sits in
`deploy/secrets/admin_password`. For a real deployment read
[docs/deployment.md](docs/deployment.md).

## Quick start for developers

The only prerequisite is [Nix](https://nixos.org/download/) with flakes
enabled. Nothing is installed globally.

```sh
nix develop                # enter the dev shell (Go, buf, PostgreSQL 18, Node, pnpm, nmap)
make gen                   # lint the contract and regenerate gen/
make build                 # static binaries into bin/
make test                  # go test ./...
make lint                  # go vet + golangci-lint
make vuln                  # govulncheck
make ui                    # install and build the web app
```

Any target can be run without entering the shell:
`nix develop -c make test`.

A throwaway database for development and tests:

```sh
scripts/dev-pg.sh start 54329 /tmp/scanit-pg    # prints the DATABASE_URL
scripts/dev-pg.sh stop /tmp/scanit-pg
```

It has no password and listens on loopback only. Never put real data in it.

### Run it locally

In the dev shell, after `make build`:

```sh
export SCANIT_DATABASE_URL="$(scripts/dev-pg.sh start 54329 /tmp/scanit-pg)"

bin/scanit-server migrate                                        # create the schema
bin/scanit-server admin create-user --username admin --role admin   # asks for a password (12+ characters)
bin/scanit-server seed-demo                                      # optional: a generated demo site
bin/scanit-server serve --data-dir /tmp/scanit-data              # collectors on :8443, users on 127.0.0.1:8080
```

The user API listens on `127.0.0.1:8080` and refuses plain HTTP on any other
address. For the web app, build it with `make ui` and add
`--ui-dir ui/dist` to `serve`, or run `pnpm dev` in `ui/`.

A collector, in a second terminal:

```sh
# On the server side: a one-time token (to the file) and the CA fingerprint
# (printed on the terminal; it is also in the server log at start).
bin/scanit-server admin create-token --site Lab --zone office --create \
  --modes scan,netgear,import --data-dir /tmp/scanit-data > /tmp/scanit-token

# Enrol. The collector refuses to enrol without a way to authenticate the server.
bin/scanit-collector enroll --server https://localhost:8443 \
  --token-file /tmp/scanit-token --ca-fingerprint 'AB:CD:...'

bin/scanit-collector run --policy deploy/collector/policy.example.json   # poll for jobs
bin/scanit-collector import --nmap-xml internal/collector/nmap/testdata/lan_os_detection.xml   # push a recorded file
bin/scanit-collector bundle --out site.bundle \
  --nmap-xml internal/collector/nmap/testdata/lan_os_detection.xml          # offline bundle
bin/scanit-collector import --bundle site.bundle
```

The collection paths (active scan, SNMP, flow export, passive sensor, host
inventory, file import, offline bundles), what each sees and what it risks, are described
in [docs/collection.md](docs/collection.md).

Without `--policy` the collector rejects every job that would send a packet.
The sample policy is passive-only; `deploy/collector/policy.it-example.json`
shows how a subnet is opted in. Run any command with `-h` for its flags;
every flag can also be set as a `SCANIT_*` environment variable.

[CONTRIBUTING.md](CONTRIBUTING.md) has the conventions, the commit rules and
the review rules for contract and schema changes.

## Deployment

The intended layout, described in [docs/deployment.md](docs/deployment.md):

| Piece | Where it runs | How |
|---|---|---|
| Server and PostgreSQL | An IT or industrial-DMZ host | Hardened systemd unit, or containers (`deploy/compose.yaml`) |
| Collector | One per zone that needs visibility | Hardened systemd unit, or a container for SNMP and imports; a Windows service is planned |
| UI | Served by the server or any static web server | Static files |

The files under `deploy/` were built and run against the real binaries on a
development machine. They have not been used in a plant. The deployment
document lists what was tested and what was not.

## Documentation

| Document | Content |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Parts, core rules, security baseline, roadmap |
| [docs/threat-model.md](docs/threat-model.md) | Assets, trust boundaries, threats, requirements, review checklist |
| [docs/ot-safety.md](docs/ot-safety.md) | Passive-first policy and plant pre-deployment checklist |
| [docs/privacy.md](docs/privacy.md) | Data inventory, minimisation, guidance for EU operators |
| [docs/deployment.md](docs/deployment.md) | systemd, containers, collector policy and credentials |
| [docs/collection.md](docs/collection.md) | Collection paths for network and OT engineers: what each sees, its risk, the commands |
| [docs/operations.md](docs/operations.md) | Day-two operation: review queues, revocation, certificates, retention, backup and restore, incident response |
| [docs/limitations.md](docs/limitations.md) | Everything unproven or not done, stated plainly |
| [docs/release-checklist.md](docs/release-checklist.md) | What a maintainer must do before the first release |
| [docs/release-notes-draft.md](docs/release-notes-draft.md) | Draft release notes for `v0.1.0-rc.1`: maturity, what is delivered, upgrade notes |
| [docs/licensing.md](docs/licensing.md) | Licences of scanit and of the engines it drives |
| [docs/README.md](docs/README.md) | Index of all documents |

## Contributing and security

- Contributions: [CONTRIBUTING.md](CONTRIBUTING.md). Commits are signed off
  (DCO) and follow Conventional Commits.
- Conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- Vulnerabilities: report privately, see [SECURITY.md](SECURITY.md). Do not
  open a public issue.
- Decisions and roles: [GOVERNANCE.md](GOVERNANCE.md).

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

The engines scanit drives (nmap, Zeek, PostgreSQL and others) are separate
programs under their own licences. scanit does not bundle them. See
[docs/licensing.md](docs/licensing.md) before you redistribute scanit together
with any of them.
