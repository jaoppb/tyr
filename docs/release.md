# Releasing tyr

A release is a merged version bump. Nobody pushes a tag or publishes a release by hand
(`TM-REL-5`, `TM-REL-6` in [the threat model](architecture/threat-model.md)).

## Procedure

1. File the release issue: `tools release issue <version>` (`--dry-run` prints it first). It reads
   `[release.issue]` of `tools.toml` and the body in `.github/release-issue.md`, and files the issue
   in the `v<version>` milestone under #1.
2. Write `### Security status` under `[Unreleased]` in `CHANGELOG.md` (`TM-REL-3`): the `not yet`
   rows of the protection table and the platform cells that are not `enforced`. A pre-1.0
   release without it is refused: `tools.toml` declares the section, and `tools release bump`,
   `Tag Release` (before the tag) and `tools release notes` check it.
3. Open the bump PR with `tools release bump <version> --issue <n>` and merge it.
4. The merge changes `Cargo.toml` on `main`, which starts the `Tag Release` workflow
   (`.github/workflows/tag-release.yml`, job `Tag Release Version`). It runs `tools release changelog check`, tags the commit as `github-actions[bot]` (only when the
   push changed the version; a tag is never moved) and calls the `Release` workflow.
5. `Release` (`.github/workflows/release.yml`) builds three targets on native runners inside the Nix
   dev shell: `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl` (both static) and
   `aarch64-apple-darwin`. Each build job checks `TM-CRYPTO-6` (no FIPS `aws-lc-rs`, no `ring`, no
   CMake or Go), that the musl binaries are static and that `tyr`, `tyr-agent` and
   `tyr-agent-worker` start (`just release-build`, `just release-verify`).
6. `Release Attest` fills `share/` with `just release-share` (the `tyr` it built writes the
   completion scripts and man pages), then packages `tyr-<tag>-<target>.tar.gz` (holding `tyr`,
   `tyr-agent`, `tyr-agent-worker`, `LICENSE`, `README.md` and `share/`) with one `.sha256`
   file each, attests the archives (build provenance) and verifies the attestations.
   `Release Publish` then creates the GitHub release with the six assets, at once (not a draft). A
   release candidate (`-rc.N`) is a pre-release and never the latest.

Nothing public is created unless every build, check, attestation and verification passed.

## Maintenance releases

When `main` already holds changes that a fix must not ship with, the fix is released from a
`release/<major>.<minor>` branch (`release/0.3` is the first, #222).

1. Make the branch from the tag of the release to fix. That releases nothing. The `release` ruleset
   protects `release/*` with the rules of `main`; it was added by hand and is not in `tools.toml`.
2. Open one PR into the branch with the backport, the version, its changelog section, the milestone
   and, if it is not there yet, the branch in the push trigger of `tag-release.yml`. That copy of the
   workflow is the branch's own: the one on `main` lists only `main`.
3. **Merging that PR publishes.** The push tags the merge commit and releases it as above, so the
   merge is the approval.
4. In a PR to `main`, add the changelog section of the release, take out of `[Unreleased]` what it
   shipped, and declare its milestone in `tools.toml`.

GitHub marks a new release as the latest. Before a patch of a series older than the newest release,
make `release.yml` on that branch pass `--latest=false`.

To recover a failed maintenance release, run `Tag Release` with `--ref release/<major>.<minor>`.
Re-run only the failed jobs of a run whose tag was made: a re-run of all jobs finds the tag and
skips the release.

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

## Completions and man pages

Every archive has a `share/` directory, laid out as under a system prefix:

| File | For |
| :-- | :-- |
| `share/bash-completion/completions/tyr` | bash, with the `bash-completion` package |
| `share/zsh/site-functions/_tyr` | zsh |
| `share/fish/vendor_completions.d/tyr.fish` | fish |
| `share/man/man1/*.1` | `man tyr`, `man tyr-item-get`, `man tyr-agent` |
| `share/tyr/units/systemd/tyr-agent.{service,socket}` | systemd user units, templates |
| `share/tyr/units/launchd/io.github.jaoppb.tyr-agent.plist` | launchd agent, template |

The units are templates, kept where no service manager looks: `tyr agent install` writes them,
filled, for one user. A package that installs them itself replaces `@TYR_AGENT@` with the path of
`tyr-agent` (and `@SOCKET@` in the plist, which holds a per-user path, so it cannot ship filled).

A package installs `tyr`, `tyr-agent` and `tyr-agent-worker` in one directory (`tyr agent` starts
only the `tyr-agent` beside `tyr`, which starts only the worker beside itself) and copies
`share/` under its prefix (`/usr`). For one user, from the unpacked archive:

```sh
mkdir -p ~/.local/share
cp -r share/. ~/.local/share/
```

bash (with `bash-completion`) and fish then find their script, and `man` finds the pages when
`~/.local/bin` is on the `PATH` (else set `MANPATH`). zsh needs the directory on `fpath`, before
`compinit` in `~/.zshrc`:

```sh
fpath=(~/.local/share/zsh/site-functions $fpath)
```

A build from source has no `share/`; the binary writes the same files:

```sh
tyr completion generate fish > ~/.config/fish/completions/tyr.fish
tyr man generate ~/.local/share/man/man1   # tyr(1) and the pages of its commands
cp man/tyr-agent.1 ~/.local/share/man/man1/
```

The scripts follow the `tyr` that wrote them: write them again after an upgrade.

## The tag ruleset (one-time, by the maintainer)

`.github/rulesets/tags.json` protects `refs/tags/v*`: no deletion, no update, no non-fast-forward
and no bypass actor (`TM-REL-6`). `tools` cannot declare tag rulesets yet, so the ruleset is not
in `tools.toml` (`[github.rulesets] unmanaged = "warn"`, so `tools repo check` shows one warning
naming `tags`; #96 declares it and restores `error`). Apply it once, after the PR that adds it
is merged and before the first release:

```sh
gh api --method POST repos/jaoppb/tyr/rulesets --input .github/rulesets/tags.json
```
