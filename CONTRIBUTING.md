# Contributing to scanit

Thank you for helping. This page tells you how to set up, what the code must
look like, and how changes are reviewed. The binding design rules are in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md); read it first.

Security problems are not reported here. See [SECURITY.md](SECURITY.md).

## Development setup

The only prerequisite is Nix with flakes enabled.

```sh
nix develop                     # Go, buf, golangci-lint, PostgreSQL 18, Node, pnpm, nmap
make gen build test lint vuln   # the checks CI runs
```

| Task | Command |
|---|---|
| Regenerate Go code from the contract | `make gen` |
| Build static binaries into `bin/` | `make build` |
| Run Go tests | `make test` |
| Vet and lint | `make lint` |
| Check dependencies for known vulnerabilities | `make vuln` |
| Build the web app | `make ui` |
| Start a throwaway database | `scripts/dev-pg.sh start <port> <dir>` |
| Stop it | `scripts/dev-pg.sh stop <dir>` |

The throwaway database has no password. Use it for tests only.

## Coding conventions

Go:

- Standard library first. Small dependencies. No frameworks.
- `log/slog` for logs. `context.Context` as the first argument of anything
  that does I/O. Errors wrapped with `%w`. No global state.
- Table-driven tests.
- `CGO_ENABLED=0`: binaries are static. Do not add a dependency that needs
  cgo.
- Code is formatted with `gofumpt` and `goimports` and must pass
  `golangci-lint` with the repository's `.golangci.yml`.
- A `//nolint` comment names the linter and gives the reason:
  `//nolint:gosec // argv is built from a validated spec, no shell`.

Security rules that apply to every change (from the architecture document and
the [threat model](docs/threat-model.md)):

- Everything a collector sends, and everything a scanned device returns, is
  untrusted. Validate it, bound its size, and never interpolate it into SQL,
  a shell command, a log format string or HTML.
- SQL goes through parameterised queries only.
- Engines are started with an argument vector, never through a shell. A value
  from a job or a device must not be able to become an option: validate
  targets as addresses or CIDRs before they reach the argument vector.
- Secrets (SNMP communities, passwords, tokens, keys) are never logged, never
  put in an error string, and never sent to the server.
- Every admin action writes an `audit_log` row.
- A change that could send a packet to a device goes through the safety
  policy check. There is no bypass flag.

Web app (`ui/`):

- Use the lockfile: `pnpm install --frozen-lockfile`.
- Device-supplied strings are rendered as text. No `innerHTML`, no
  `dangerouslySetInnerHTML`, no building SVG or HTML by string concatenation.
- State-changing requests send the `X-Scanit-Csrf: 1` header.

## Tests and fixtures

- New behaviour comes with tests. A bug fix comes with a test that fails
  without the fix.
- Every adapter is tested against recorded real-world output in `testdata/`
  next to the code. Offline input is a first-class path, so the same fixtures
  exercise the file import.
- Fixtures must be scrubbed before they are committed. Replace public IP
  addresses with documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`, `2001:db8::/32`), and remove real host names, serial
  numbers, SNMP communities, user names and site names. Keep the structure
  and the vendor quirks; they are the point of the fixture.
- Add hostile fixtures too: oversized strings, control characters, invalid
  UTF-8, embedded quotes, formula prefixes (`=`, `+`, `-`, `@`), and
  truncated files. A parser must reject or bound them without panicking.
- Parsers of engine output should have a fuzz test (`go test -fuzz`) seeded
  with the fixtures.
- Tests must not send packets to anything except loopback.
- Tests that need PostgreSQL read `DATABASE_URL` and skip when it is unset.

## Commits and pull requests

### Conventional Commits

Commit subjects follow [Conventional Commits 1.0](https://www.conventionalcommits.org/en/v1.0.0/):

```text
<type>(<scope>): <summary in the imperative, no trailing period>
```

| Type | Use for |
|---|---|
| `feat` | New behaviour |
| `fix` | Bug fix |
| `docs` | Documentation only |
| `test` | Tests only |
| `refactor` | No behaviour change |
| `perf` | Performance |
| `build`, `ci`, `chore` | Tooling |

Scopes: `server`, `collector`, `ui`, `proto`, `db`, `deploy`, `docs`,
`deps`. A breaking change has `!` after the scope and a `BREAKING CHANGE:`
footer.

### DCO sign-off

Every commit carries a `Signed-off-by` line. By adding it you certify the
[Developer Certificate of Origin 1.1](https://developercertificate.org/): you
wrote the change, or you have the right to submit it under the project
licence.

```sh
git commit -s -m "fix(collector): bound LLDP system description length"
```

Use your real name and an address you can be reached at. Commits without a
sign-off are not merged. There is no contributor licence agreement.

### Pull requests

- One logical change per pull request. Keep it small enough to review.
- Fill in the template, including the security and OT safety questions.
- CI must pass. Do not disable a check to get a change in.
- Add a line to the `Unreleased` section of [CHANGELOG.md](CHANGELOG.md) for
  anything a user or operator would notice.
- At least one maintainer approves. The author does not approve their own
  change.

## Review rules for the contract and the schema

These files define what crosses a trust boundary and what is stored. They
have stricter rules.

| Area | Rule |
|---|---|
| `proto/scanit/v1/` | Changes are backward compatible. `buf breaking` runs in CI against the main branch. Never reuse or renumber a field; reserve removed numbers and names. |
| `proto/scanit/v1/` | A new field that carries device- or user-supplied text states its size bound in a comment. A new field that can hold personal data is added to [docs/privacy.md](docs/privacy.md) in the same pull request and is off by default. |
| `gen/` | Generated. Never edit by hand. Regenerate with `make gen` and commit the result in the same pull request as the `.proto` change. |
| `db/migrations/` | Never edit a migration that has been applied or released. Add a new numbered file with both `Up` and `Down`. |
| `db/migrations/` | A new table or column that stores a new data class gets a `retention` entry or a written reason why it needs none, and a row in the privacy data inventory. |
| Both | Review by the product lead and by the security team, as listed in `.github/CODEOWNERS`. |
| Safety policy, enrolment, authentication, session, audit code | Review by the security team in addition to the owning team. |

## Adding a collector adapter

An adapter turns the output of one engine or one file format into
observations. The collector team owns the final adapter interface; the
checklist below is what review will ask for.

1. **Open an issue first.** State the engine, whether it is active (sends
   packets to devices) or passive, and what data it would add.
2. **Check the engine's licence.** Add it to
   [docs/licensing.md](docs/licensing.md). scanit runs engines as separate
   programs and does not bundle them.
3. **Emit contract messages only.** Output is `scanit.v1.Observation` with
   the right `Source`. If the contract lacks something, propose the `.proto`
   change separately.
4. **Accept a file as input.** Every adapter can read recorded output from
   disk, so it works offline and is testable without a network.
5. **Run the engine safely.** Argument vector, no shell, a context with a
   timeout, a bounded output size, a fixed working directory, and a minimal
   environment.
6. **Go through the safety policy.** An active adapter checks every target
   against the effective policy immediately before it starts the engine, and
   reports `JOB_STATUS_REJECTED` when the policy forbids it. Rate limits come
   from the policy, not from the job.
7. **Bound and clean every string** from the device: length caps, valid
   UTF-8, no control characters.
8. **Respect the privacy switches.** No process arguments and no user names
   unless the effective policy enables them. No payloads, ever.
9. **Keep secrets local.** Credentials are looked up by name on the collector
   and never appear in observations, job reports, errors or logs.
10. **Add fixtures and tests**, including hostile input, as described above.
11. **Document it**: the data it collects (update the privacy data
    inventory), the packets it sends if any (update
    [docs/ot-safety.md](docs/ot-safety.md)), the privileges it needs
    (update [docs/deployment.md](docs/deployment.md)), and what an operator
    sees, cannot see and risks with it (update
    [docs/collection.md](docs/collection.md)). A receiver that listens on
    the network states how it is protected, since UDP source addresses can
    be forged.

## Documentation

- Plain, precise English. Short sentences.
- Do not describe a feature as existing before it does. Mark it as planned
  and name the roadmap phase.
- Markdown passes `markdownlint-cli2` with the repository configuration.

## Conduct

Participation is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).
