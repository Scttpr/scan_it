# Security policy

scanit builds a map of a network, and it can send packets to industrial
devices. A flaw in it can expose that map or disturb a plant. Please report
problems privately.

## Supported versions

There is no release yet. The project is pre-alpha and has had no independent
security review.

| Version | Security fixes |
|---|---|
| `main` branch | Yes |
| Tagged releases | None exist yet. After the first release, the latest minor version will receive fixes. This table will be updated then. |

## How to report

**Do not open a public issue, pull request or discussion for a suspected
vulnerability.**

1. Preferred: the forge's private vulnerability reporting. On GitHub this is
   the "Report a vulnerability" button under the repository's Security tab.
   [Report a vulnerability privately](https://github.com/Scttpr/scan_it/security/advisories/new) on this repository.
2. Fallback, if that is unavailable to you:
   git.reformer354@passmail.net (Scttpr on GitHub). No encryption key is published yet; use the private reporting above.

If neither works, open a public issue that says only "please contact me about
a security matter", with no technical detail.

## What to include

- The component (server, collector, UI, deployment files, build or release
  process) and the commit or version.
- What an attacker needs: network position, a role, a collector certificate,
  control of a scanned device, or nothing.
- What they gain: for example reading the inventory, forging observations,
  running a scan the policy forbids, executing code.
- Steps to reproduce, or a proof of concept. Recorded input files are ideal.
- For OT safety reports: the device type, the exact traffic scanit sent or
  would send, and what the device did.
- Whether you want to be credited, and under what name.

Do not test against systems you do not own or operate. Do not send us real
inventory data; scrub addresses and names.

## What to expect

These are targets set by a volunteer project, not a service-level agreement.

| Step | Target |
|---|---|
| Acknowledgement of the report | 3 working days |
| First assessment, with severity and whether we can reproduce it | 10 working days |
| Fix or mitigation for critical and high severity | 30 days |
| Fix or mitigation for lower severity | 90 days |
| Status updates while a report is open | At least every 14 days |

## Scope

In scope:

- Server, collector and UI code in this repository.
- The API contract and the database schema.
- Deployment files under `deploy/` and the workflows under `.github/`.
- The release process and its artefacts, once releases exist.

**Unsafe behaviour towards OT devices is a security bug.** This includes, and
is not limited to:

- any way to make a collector send a packet to a `passive_only` zone or to a
  denied or unlisted subnet;
- any way for the server, or for someone who controls the server, to loosen a
  collector's local policy;
- a rate limit that is not applied, or that a job can raise;
- a default that scans without an explicit opt-in;
- an adapter that sends traffic the documentation does not describe.

Also in scope, and easy to overlook:

- A scanned device that can inject content into SQL, logs, the UI, an export
  file or an engine command line through the strings it returns.
- A collector that can affect data outside its own site and zone.
- Collection of process arguments, user names or any payload when the policy
  switch is off.
- Anything that lets the server open a connection into a monitored zone.

Out of scope:

- Vulnerabilities in nmap, Zeek, PostgreSQL or other engines themselves.
  Report those upstream. Tell us if scanit's use of the engine makes the
  problem worse.
- Findings that require an administrator to deliberately misconfigure a
  deployment against the documentation.
- Denial of service that needs an authenticated `admin`.
- The throwaway development database (`scripts/dev-pg.sh`), which is
  documented as unauthenticated.
- Reports produced by a scanner with no demonstrated impact.

## Coordinated disclosure

- We ask for up to 90 days from the acknowledgement before public
  disclosure. We will agree a shorter or longer date with you when the
  situation calls for it, for example active exploitation, or a fix that
  operators can only install during a plant maintenance window.
- We publish a security advisory with the fix. It names the affected
  versions, the impact, the fix and any workaround, and requests a CVE
  identifier when the issue warrants one.
- We credit reporters who want credit.
- We do not take legal action against people who report in good faith,
  respect this policy, and do not access or disturb systems that are not
  theirs. The project has no bug bounty.

## Verifying releases

Release artefacts are intended to be signed with Sigstore and to carry build
provenance and an SBOM. No release has been published yet. The verification
commands are in [docs/deployment.md](docs/deployment.md).

## Related documents

- [docs/threat-model.md](docs/threat-model.md)
- [docs/ot-safety.md](docs/ot-safety.md)
- [docs/privacy.md](docs/privacy.md)
