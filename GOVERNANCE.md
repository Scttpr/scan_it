# Governance

scanit is a young project. This page describes how it is run today. It will
change as contributors join; changes to it go through a pull request.

## Roles

| Role | Who | Can |
|---|---|---|
| Contributor | Anyone who opens an issue or a pull request | Propose changes |
| Maintainer | Listed below | Review, merge, triage, release |
| Product lead | A maintainer | Decide scope and roadmap; owns the contract, the first schema migration and the toolchain |
| Security team | Maintainers listed in `.github/CODEOWNERS` for security paths | Handle vulnerability reports; required reviewers for safety, authentication and contract changes |

## Maintainers

Scttpr (@Scttpr) — product lead, server, collector, UI, security and docs

## Decisions

- Day-to-day changes: one maintainer approval, CI green, author does not
  approve their own change.
- Contract, schema, safety policy, authentication and release process:
  approval from the owners in `.github/CODEOWNERS`. See
  [CONTRIBUTING.md](CONTRIBUTING.md).
- Design changes: a pull request against
  [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), approved by the product lead.
- Disagreements are settled by discussion on the pull request. If that fails,
  the product lead decides and records the reason.

Two rules are not open to a quick decision. Changing either needs a design
pull request with a written safety or privacy analysis:

1. A `passive_only` zone is never the target of an active job, and the
   collector's local policy cannot be loosened remotely.
2. No packet payloads and no raw flow records are stored or leave the
   collector.

## Becoming a maintainer

A contributor with a record of good changes and reviews is proposed by a
maintainer and accepted when no maintainer objects within two weeks.

## Security and conduct

- Vulnerability handling: [SECURITY.md](SECURITY.md).
- Conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
