<!-- Title: Conventional Commits, e.g. "fix(collector): bound LLDP system description length" -->

## What and why

<!-- What changes, and what problem it solves. Link the issue. -->

## How it was tested

<!-- Commands run, fixtures added. "Not tested" is an acceptable answer if you say why. -->

## Checklist

- [ ] Commits are signed off (`git commit -s`) and follow Conventional Commits.
- [ ] `make build test lint` passes locally (`nix develop -c make build test lint`).
- [ ] New behaviour has tests; adapters have recorded, scrubbed fixtures.
- [ ] `CHANGELOG.md` updated under `Unreleased` if users or operators would notice.
- [ ] Documentation does not describe anything as existing before it does.

## Security, OT safety and privacy

Answer each line with yes or no. Explain every "yes".

- [ ] Can this change cause a packet to be sent to a device? If yes: it goes
      through the safety policy check and `docs/ot-safety.md` is updated.
- [ ] Does it handle input from a device, a collector or a user in a new way?
      If yes: it is validated, bounded, and never built into SQL, a command
      line, a log message or HTML.
- [ ] Does it start a program? If yes: argument vector, no shell, timeout.
- [ ] Does it touch authentication, sessions, enrolment, roles or audit?
- [ ] Does it change `proto/` or `db/migrations/`? If yes: backward
      compatible, new migration file, reviewed by the owners.
- [ ] Does it collect, store or expose a new kind of data? If yes: off by
      default where it can be personal, retention defined, and
      `docs/privacy.md` updated.
- [ ] Does it add a dependency? If yes: why, and its licence.
