# scanit documentation

scanit is pre-alpha. Each document says what exists and what is planned.

## Start here

| If you want to | Read |
|---|---|
| Understand the design and its rules | [ARCHITECTURE.md](ARCHITECTURE.md) |
| Deploy near a control system | [ot-safety.md](ot-safety.md), then [deployment.md](deployment.md) |
| Install the server or a collector | [deployment.md](deployment.md) |
| Decide what to collect and how (scan, SNMP, flow, imports, bundles) | [collection.md](collection.md) |
| Operate it day to day | [operations.md](operations.md) |
| Know what is unproven | [limitations.md](limitations.md) |
| Prepare a release | [release-checklist.md](release-checklist.md) |
| Assess the security of the design | [threat-model.md](threat-model.md) |
| Assess the privacy impact | [privacy.md](privacy.md) |
| Redistribute scanit, or bundle it with an engine | [licensing.md](licensing.md) |
| Contribute code | [../CONTRIBUTING.md](../CONTRIBUTING.md) |
| Report a vulnerability or unsafe behaviour towards OT devices | [../SECURITY.md](../SECURITY.md) |

## All documents

| Document | Content | Owner |
|---|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | Parts, contract, core rules, security baseline, ownership, roadmap. Binding. | Product lead |
| [threat-model.md](threat-model.md) | Assets, actors, trust boundaries, STRIDE per boundary, security requirements per team, review checklist, proposed changes | Security team |
| [ot-safety.md](ot-safety.md) | Why active scanning is risky, passive-first policy, double enforcement, local policy, plant checklist, Purdue placement, IEC 62443 notes | Security team |
| [privacy.md](privacy.md) | Data inventory, minimisation, guidance for EU operators, privacy requirements | Security team |
| [deployment.md](deployment.md) | systemd units, containers, compose, collector policy and credentials, Windows note | Security team |
| [operations.md](operations.md) | Day-two operation: review queues, conflicting authority, revocation, certificates, retention, backup and restore, compromise | Security team |
| [limitations.md](limitations.md) | Everything unproven or not done | Security team |
| [collection.md](collection.md) | Each collection path: what it sees, what it cannot see, its risk, the commands | Security team |
| [release-checklist.md](release-checklist.md) | What a maintainer must do before the first public release | Security team |
| [release-notes-draft.md](release-notes-draft.md) | Draft release notes for `v0.1.0-rc.1` | Maintainers |
| [licensing.md](licensing.md) | Licence of scanit and of the engines it drives | Security team |

## Reference material in the repository

| Path | Content |
|---|---|
| `proto/scanit/v1/` | The API contract: what crosses each process boundary |
| `db/migrations/` | The database schema, including default retention periods |
| `deploy/` | Unit files, Containerfiles, compose file, sample policy and credentials |
| `.github/workflows/` | CI, CodeQL, dependency review, release |

## Project files

| File | Content |
|---|---|
| [../README.md](../README.md) | Overview, status, quick start |
| [../CONTRIBUTING.md](../CONTRIBUTING.md) | Setup, conventions, commit rules, review rules, adding an adapter |
| [../SECURITY.md](../SECURITY.md) | How to report a vulnerability, scope, disclosure |
| [../CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md) | Contributor Covenant 2.1 |
| [../GOVERNANCE.md](../GOVERNANCE.md) | Roles and decisions |
| [../CHANGELOG.md](../CHANGELOG.md) | Notable changes |

## Writing documentation

- Plain, precise English and short sentences.
- State what exists. Mark everything else as planned, with its roadmap
  phase.
- Lint before you commit:

```sh
nix develop -c markdownlint-cli2 \
  --config .github/.markdownlint-cli2.yaml "*.md" "docs/**/*.md" "deploy/**/*.md" ".github/**/*.md"
```
