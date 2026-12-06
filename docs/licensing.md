# Licensing

This page states facts about licences and flags what a maintainer or a
redistributor must check. It is not legal advice. Where it says "verify",
read the upstream licence text that ships with the exact version you use.

## scanit itself

| Item | Licence |
|---|---|
| Source code in this repository | Apache License 2.0 ([LICENSE](../LICENSE)) |
| Documentation in this repository | Apache License 2.0 |
| Contributions | Apache License 2.0, inbound = outbound, with a DCO sign-off ([CONTRIBUTING.md](../CONTRIBUTING.md)) |

Apache-2.0 is the default chosen by the product lead. The project owner may
change it before the first release. After outside contributions are merged, a
licence change needs the agreement of every contributor, because the project
uses the DCO and not a copyright assignment.

## Engines driven as separate programs

scanit starts these programs as separate processes, with an argument vector,
and reads their output. It does not link against them and does not ship them.
The operator installs them from the operating system or from upstream.

| Engine | Used for | Roadmap phase | Upstream licence | How scanit uses it |
|---|---|---|---|---|
| nmap | Active scanning | 1 | Nmap Public Source License (NPSL) | Executes the `nmap` binary; parses its XML output |
| PostgreSQL | Database | 0 | PostgreSQL License (permissive, BSD/MIT style) | Network client only, through a Go driver |
| Zeek | Passive OT sensor | 3 | BSD 3-Clause (verify for the version in use) | Executes the `zeek` binary (live or `zeek -r`) or reads its JSON logs |
| ICSNPP packages for Zeek | Industrial protocol parsing | 3 | Verify per package repository | Loaded by Zeek when the operator names them (`--sensor-zeek-load`, `--sensor-zeek-plugin-dir`); never by scanit itself |

### nmap and the NPSL

Facts:

- nmap is distributed under the Nmap Public Source License. It is based on
  GPLv2 with additional terms written by the Nmap Project. It is not the plain
  GPL and it is not an OSI-approved licence.
- The NPSL contains terms about derivative works and about redistribution of
  nmap, including redistribution inside or alongside other products. The Nmap
  Project sells a separate OEM licence for uses the NPSL does not allow.
- The NPSL text has changed between nmap versions. The text that applies is
  the `LICENSE` file shipped with the version in use.
- Npcap, the Windows packet capture driver nmap uses, has its own, separate
  licence with limits on redistribution. It is not covered by the NPSL.

What scanit does because of this:

- scanit only executes an `nmap` binary that the operator installed. The
  repository, the release archives and the container images do not contain
  nmap or Npcap.
- No nmap source code, data file (for example `nmap-services` or
  `nmap-os-db`) or NSE script is copied into this repository.
- Recorded nmap XML output used as a test fixture is program output, not nmap
  code. Fixtures must not include copies of nmap data files.
- The Nix dev shell makes nmap available to developers from nixpkgs. That is a
  developer's local installation, not a distribution by the project.

A maintainer must verify, against the NPSL text of the supported nmap
versions:

- [ ] Whether executing nmap and parsing its output, as scanit does, has any
      licence consequence for scanit under the NPSL's definition of a
      derivative work. Do not assume the answer from the GPL.
- [ ] That no release artefact, container image, installer or documentation
      sample bundles nmap, its data files or Npcap.
- [ ] Before anyone proposes an "all in one" image or installer that includes
      nmap: read the NPSL redistribution terms and, if needed, ask the Nmap
      Project. Do not merge such a change without that check.

A redistributor (for example a company shipping an appliance with scanit and
nmap) must make the same checks for its own product. scanit's Apache-2.0
licence gives no rights over nmap.

### Zeek

Facts:

- Zeek is published under a BSD 3-Clause licence. Its distribution also
  contains third-party components with their own licences; the `COPYING`
  and related files of the release in use list them.
- scanit executes an operator-installed `zeek` binary as a separate
  process, or reads JSON logs written by a Zeek the operator runs. It does
  not link against Zeek.
- The collector generates a Zeek policy script at run time
  (`internal/collector/sensor/policy.go`). That script is scanit code,
  under scanit's licence, written for Zeek's scripting language; it copies
  no Zeek script.
- The repository contains Zeek output used as test data
  (`internal/collector/sensor/testdata`) and a small synthetic capture. These
  are program output and synthetic traffic, not Zeek code.
- The collector container image does not contain Zeek, and no release
  artefact does.

### ICSNPP packages

Facts:

- The ICSNPP packages (industrial protocol parsers for Zeek published by
  CISA) live in separate repositories, one per protocol, each with its own
  licence file. Some are Zeek scripts, some compiled plugins (Spicy or
  C++).
- scanit neither ships nor tests them. The collector loads them into Zeek
  only when the operator names their installed paths.
- The project has not checked the licence of any ICSNPP package.

A maintainer must verify, before any release that documents or supports a
named package:

- [ ] The licence of each ICSNPP package the documentation names (S7comm,
      EtherNet/IP and CIP, BACnet, PROFINET), from the package's own
      repository at the version recommended.
- [ ] Whether any of them pulls further dependencies (Spicy runtime,
      libraries) with other licences.
- [ ] That no artefact, image, installer or sample bundles Zeek, an ICSNPP
      package or their data files.
- [ ] Before anyone proposes an image or installer that includes Zeek or
      ICSNPP: the redistribution terms of Zeek and of each bundled
      component and package, and the notices to ship.

A redistributor shipping scanit with Zeek or ICSNPP makes the same checks
for its own product.

### PostgreSQL

PostgreSQL is published under the PostgreSQL License, a permissive licence.
scanit connects to it over the network. The sample compose file refers to the
upstream `postgres` container image by name; the operator's container runtime
downloads it. The project does not redistribute that image.

## Libraries compiled into scanit

Go modules and npm packages are compiled into the binaries and the web
application. Their licences apply to the distributed artefacts.

| Control | State |
|---|---|
| Dependency review on pull requests, with a licence allow-list | Configured in `.github/workflows/dependency-review.yml`; runs once the repository is hosted |
| SBOM (CycloneDX) published with each release | Configured in `.github/workflows/release.yml`; no release has been made |
| Third-party notices file (`THIRD_PARTY_NOTICES`) | Generated by `scripts/third-party-notices.sh`; the release workflow ships it in every archive and both container images next to `LICENSE` and `NOTICE`; no release has been made |

The allow-list accepts permissive licences only (Apache-2.0, MIT, BSD, ISC,
MPL-2.0 and a few equivalents). A dependency under a copyleft or
non-commercial licence needs an explicit maintainer decision recorded in the
pull request.

### Third-party notices

```sh
nix develop -c scripts/third-party-notices.sh    # writes THIRD_PARTY_NOTICES
```

The script lists, with the licence text of each:

- every Go module compiled into `./cmd/...` for the four release targets
  (from `go-licenses`), plus the Go standard library;
- every production npm package of `ui/` (from `pnpm licenses list --prod`).

It fails when a licence is not in the allow-list of
`dependency-review.yml` (an `OR` expression counts every member, so it
needs a maintainer look), and warns when a package ships no licence file.
The output is deterministic for a given lock state. It is generated at
release time and not committed.

State on 2026-12-06 (18 Go entries, 104 npm packages): every licence is
in the allow-list (Apache-2.0, MIT, BSD-2-Clause, BSD-3-Clause, ISC, 0BSD;
`@bufbuild/protobuf` is `Apache-2.0 AND BSD-3-Clause`). Four npm packages
publish no licence file, so the notices file names their licence without
the text:

| Package | Declared licence | What is missing |
|---|---|---|
| `@bufbuild/protobuf` | Apache-2.0 AND BSD-3-Clause | The BSD-3-Clause copyright notice (upstream repository's `LICENSE`) |
| `@connectrpc/connect`, `@connectrpc/connect-web` | Apache-2.0 | Nothing beyond the Apache-2.0 text, which is `LICENSE` |
| `react-remove-scroll-bar` | MIT | The MIT copyright line (upstream repository's `LICENSE`) |

- [ ] A maintainer adds the missing upstream texts (for example a small
      override directory read by the script) or records that the
      declaration is enough.

Not covered by the script: small pieces that build tools (development
dependencies) can inject into the web bundle, such as Vite's module preload
helper or Tailwind's base styles; both tools are MIT. Check the built
`ui/dist` once before the first release.

## Trademarks

"Nmap", "Zeek" and "PostgreSQL" are names of their respective projects.
scanit is not affiliated with or endorsed by them. Use the names only to
describe compatibility.
