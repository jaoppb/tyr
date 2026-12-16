# Releasing tyr

A release is a merged version bump. Nobody pushes a tag or publishes a release by hand
(`TM-REL-5`, `TM-REL-6` in [the threat model](architecture/threat-model.md)).

## Procedure

1. Write `### Security status` under `[Unreleased]` in `CHANGELOG.md` (`TM-REL-3`): the `not yet`
   rows of the protection table and the platform cells that are not `enforced`. A pre-1.0
   release without it is refused.
2. Open the bump PR with `tools release bump <version> --issue <n>` and merge it.
3. The merge changes `Cargo.toml` on `main`, which starts the `Tag Release` workflow
   (`.github/workflows/tag-release.yml`, job `Tag Release Version`). It checks the notes guard
   (`scripts/release-notes-guard.sh`), tags the commit as `github-actions[bot]` (only when the
   push changed the version; a tag is never moved) and calls the `Release` workflow.
4. `Release` (`.github/workflows/release.yml`) builds three targets on native runners inside the
   Nix dev shell: `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl` (both static) and
   `aarch64-apple-darwin`. Each build job checks `TM-CRYPTO-6` (no FIPS `aws-lc-rs`, no `ring`,
   no CMake or Go), that the musl binaries are static and that `tyr` and `tyr-agent` start
   (`just release-build`, `just release-verify`).
5. `Release Attest` packages `tyr-<tag>-<target>.tar.gz` (holding `tyr`, `tyr-agent`, `LICENSE`
   and `README.md`) with one `.sha256` file each, attests the archives (build provenance) and
   verifies the attestations. `Release Publish` then creates the GitHub release with the six
   assets, at once (not a draft). A release candidate (`-rc.N`) is a pre-release and never the
   latest.

Nothing public is created unless every build, check, attestation and verification passed.

## Recovery

A failed run is re-run from the Actions tab. If the tag exists but the release does not, run
`Tag Release` by hand (`workflow_dispatch`) with `tag` set to the existing tag: it is released as
it is. With a missing tag it creates it at `ref` (default: the commit of the run). A tag that is
wrong cannot be fixed: tags cannot be moved or deleted, so the fix is the next patch version.

## Rehearsal

The `Release` workflow runs without publishing in two ways. On a pull request that touches its
files it builds, verifies and packages everything and uploads the archives as the `dist`
artifact, with no attestation. `Run workflow` on `main` (`workflow_dispatch`) does the same and
also attests and verifies the archives. Both use the tag of the current version
(`tools release check`) in file names only: no tag and no release is created.

## Verify an archive

```sh
sha256sum -c tyr-<tag>-<target>.tar.gz.sha256
gh attestation verify tyr-<tag>-<target>.tar.gz --repo jaoppb/tyr \
  --signer-workflow jaoppb/tyr/.github/workflows/release.yml
```

## The tag ruleset (one-time, by the maintainer)

`.github/rulesets/tags.json` protects `refs/tags/v*`: no deletion, no update, no non-fast-forward
and no bypass actor (`TM-REL-6`). `tools` cannot declare tag rulesets yet, so the ruleset is not
in `tools.toml` (`[github.rulesets] unmanaged = "warn"`, so `tools repo check` shows one warning
naming `tags`; #96 declares it and restores `error`). Apply it once, after the PR that adds it
is merged and before the first release:

```sh
gh api --method POST repos/jaoppb/tyr/rulesets --input .github/rulesets/tags.json
```
