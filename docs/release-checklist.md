# Release checklist

What a maintainer must still do before the first public release. It is a
working list: tick items in the pull request that prepares the release, and
keep this file current when the answer changes.

No release has been made. Nothing below is done unless it is ticked.

## 1. Placeholders

Every placeholder in the repository is spelled `TODO(maintainers)` so that one
search finds them all:

```sh
git grep -n 'TODO(maintainers)'
```

| File | Placeholder |
|---|---|
| `SECURITY.md` | Private vulnerability reporting link; fallback security contact address and encryption key |
| `CODE_OF_CONDUCT.md` | Conduct contact address |
| `GOVERNANCE.md` | Maintainers (name, forge handle, area) |
| `.github/CODEOWNERS` | Real owners for every path |
| `.github/ISSUE_TEMPLATE/config.yml` | Private vulnerability reporting URL |
| `docs/deployment.md` | `OWNER/REPO` in the release verification commands |
| `docs/threat-model.md` | Branch protection (SUP-8) |

Also:

- [ ] The Go module path `scanit.local/scanit` is a placeholder until the
      project has a public home (see `docs/ARCHITECTURE.md`). Changing it
      touches `go.mod`, every import, `buf.gen.yaml` and the `-X` linker
      flag in the `Makefile` and `release.yml`. The product lead owns that
      change.
- [ ] The search above returns nothing.
- [ ] No document invents a URL, an address or a name: every contact in the
      repository is one a maintainer controls.

## 2. Forge settings

For GitHub; adapt for another forge.

- [ ] Private vulnerability reporting is enabled and linked from
      `SECURITY.md` and the issue template chooser.
- [ ] Branch protection (or a ruleset) on `main`: pull request required, at
      least one approving review from a code owner, required status checks
      (every job of `ci.yml`, CodeQL, dependency review), no force push, no
      deletion, linear history if the project wants it.
- [ ] Tag protection for `v*`: only maintainers can create release tags.
- [ ] An environment named `release` exists with required reviewers (at
      least one maintainer other than the one who pushes the tag) and
      deployment restricted to protected `v*` tags. The `images` and
      `release` jobs of `release.yml` run in it: nothing is pushed to the
      registry, signed or drafted until a reviewer approves the run. Without
      the environment's protection rules the jobs run unattended.
- [ ] Actions: default `GITHUB_TOKEN` permission set to read; "Allow GitHub
      Actions to create and approve pull requests" off; only actions pinned
      by full SHA (the workflows already do this).
- [ ] Dependabot alerts and security updates on; the dependency graph on
      (the dependency review job needs it).
- [ ] Secret scanning and push protection on.
- [ ] Code scanning receives the CodeQL results.
- [ ] A DCO check (app or workflow) enforces the sign-off that
      `CONTRIBUTING.md` requires.
- [ ] Two-factor authentication required for the organisation.

## 3. CI is green on `main`

At the third review every command of `ci.yml` was run locally: the
workflow itself was correct and three steps failed because of the code at
that moment. Since the fourth round the product lead reports the whole
repository green (build on four targets, Go and UI tests, lint,
govulncheck, `make lint-config`); the security team did not re-run the
full suite in the fifth review.

On 2026-12-06 (release engineering) `make lint-config` and the whole Go
test suite with a PostgreSQL 18 database were green locally. The `go` job
of `ci.yml` runs the database tests against a `postgres:18` service and
sets `SCANIT_REQUIRE_DB=1`, so they fail instead of skipping if the
database variable goes missing.

- [ ] Every job passes on the hosted runners, not only locally.

## 4. Security findings

- [ ] No open finding of severity critical or high in
      [threat-model.md](threat-model.md#code-review-status). At the last
      review (the fifth) one high finding was open (F-41: a host agent can
      attach its identity to another device of its zone) and two medium
      ones (F-43: no server switch for access accounts, since fixed; F-49:
      devices first learned as MAC-only link endpoints are misplaced).
- [ ] Each medium finding is fixed or listed in the release notes with its
      workaround.
- [ ] The OT safety "Known gaps" table in [ot-safety.md](ot-safety.md) is
      current and repeated in the release notes.
- [ ] An independent review is either done or the release notes say plainly
      that there has been none.

- [ ] The README quick start is followed literally on a clean machine
      before tagging (the fifth review found and fixed two breaks). On
      2026-12-06 `scripts/quickstart.sh up --demo`, `sample`, `status` and
      `destroy` passed with Podman 6.2 on a development machine (in a
      separate compose project, with other ports): web app and `/healthz`
      answered over HTTPS, the collector container enrolled and imported.
      Not yet on a clean machine, nor with Docker.
- [ ] `docs/limitations.md` is current and linked from the release notes.

## 5. Licences

See [licensing.md](licensing.md) for the facts behind each item.

- [ ] nmap: confirm against the NPSL text of the supported nmap versions
      that executing nmap and parsing its XML output creates no obligation
      for scanit, and that no artefact (archive, image, installer, sample)
      contains nmap, its data files, NSE scripts or Npcap.
- [ ] Zeek and ICSNPP: nothing to check until the passive sensor is
      implemented. Before that release, record the licence of each ICSNPP
      parser that is supported, and confirm that none is bundled.
- [x] Go modules: generate a licence report for every module compiled into
      the binaries (for example with `go-licenses report ./cmd/...`) and
      check it against the allow-list in `dependency-review.yml`. Done on
      2026-12-06 with `scripts/third-party-notices.sh`: all allowed.
      Repeat for the release commit (the release workflow does, and fails
      on a disallowed licence).
- [x] npm packages in the built UI: the same check, for production
      dependencies. Same date and script: all allowed; four packages
      publish no licence file (see
      [licensing.md](licensing.md#third-party-notices)).
- [ ] A third-party notices file is generated from those reports and
      shipped in the release archives next to `LICENSE` and `NOTICE`.
      The release workflow does both (and copies it into the images); it
      has not run yet. The missing upstream texts listed in licensing.md
      are still open.
- [ ] `NOTICE` is reviewed.
- [ ] The project owner confirms the licence (Apache-2.0) before outside
      contributions are merged.

## 6. Signing and provenance

The release workflow (`.github/workflows/release.yml`) builds four targets
twice and compares them, writes `SHA256SUMS`, signs it keylessly with
Sigstore, adds a SLSA build provenance attestation and a CycloneDX SBOM, and
creates a **draft** release. It has never run.

- [ ] Run it once on a pre-release tag (`v0.1.0-rc.1`) and check every
      asset.
- [ ] Verify the signature and the attestation with the commands in
      [deployment.md](deployment.md#verifying-a-release-planned), after
      replacing `OWNER/REPO`.
- [ ] Decide who may publish a draft release and record it in
      `GOVERNANCE.md`.
- [x] A workflow builds the container images from the tagged source,
      pushes them by digest, signs them (cosign) and attaches an SBOM and
      provenance; the digests to pin are documented. Done on 2026-12-06:
      the `images` job of `release.yml` (linux/amd64 and linux/arm64,
      cross-compiled, ghcr.io, version tag only) and
      [deployment.md](deployment.md#release-container-images-planned).
      The digests are listed in a signed release asset.
- [ ] Run the `images` job on the pre-release tag; check both images,
      their signature and attestation with the commands in deployment.md;
      set the visibility of the two GHCR packages (a package created by a
      workflow may start private) and link them to the repository.
- [ ] The Windows and macOS binaries are built but untested (see
      [deployment.md](deployment.md#collector-on-windows-planned)); either
      test them or mark them experimental in the release notes.

## 7. Documentation and version

- [ ] `CHANGELOG.md`: move the `Unreleased` section under the version and
      date.
- [ ] `SECURITY.md`: supported versions table updated.
- [ ] README status table and the status notes at the top of
      `deployment.md`, `ot-safety.md`, `privacy.md` and `collection.md` match
      the release.
- [ ] The `What was tested` section of `deployment.md` reflects the release
      candidate, not an older commit.
- [ ] The release notes link to the OT safety page and the privacy page and
      say "pre-alpha" (or the new maturity) in the first paragraph.
