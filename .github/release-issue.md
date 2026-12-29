### Description

Part of #1.

Cut `{tag}`. The close-out of `{milestone}` reconciled the documents and wrote `### Security status`, the upgrade from {previous} and `### Known problems` under `[Unreleased]`.

- Before the bump, close the epic of the `{milestone}` milestone: `tools release bump` refuses while the milestone has another open item.
- The version bump: `tools release bump {version} --issue <this issue>` sets the workspace `version` in `Cargo.toml` and the `tyr-*` entries of `Cargo.lock`, rotates `[Unreleased]` to `## [{version}] - <date>`, runs `just check` and `just issues-check`, and opens the pull request against `{base}`.
- The merge starts `Tag Release` and `Release` (`docs/release.md`): the tag is created and the release is published automatically. The tag cannot be moved. The coordinator merges the bump PR once its CI is green.

### Dependencies

- The close-out of `{milestone}`, merged

### Definition of Done

- [ ] `tools release changelog check {version}` passes on the bump branch
- [ ] The bump PR's CI is green, including `CLI Acceptance`
- [ ] The `{tag}` release exists with three archives, three `.sha256` files and attestations; `sha256sum -c` and `gh attestation verify` pass on one archive
- [ ] The release notes show `Security status`, the upgrade from {previous} and the known problems
- [ ] `CLI Acceptance` is green on the merge commit on `{base}`
- [ ] The `{milestone}` milestone is closed after the release

### Non-goals

- No tag, workflow dispatch or publish by hand
- No guard, workflow or `tools.toml` changes
