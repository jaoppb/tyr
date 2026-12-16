# tyr task recipes

# Recipes run only inside the flake dev shell (`nix develop`, or direnv), so local runs, hooks and
# CI use the same toolchain, pinned by flake.lock. `eager` evaluates this guard before any recipe;
# `just --list` evaluates nothing and still works anywhere. flake.nix sets TYR_DEVSHELL.
eager _devshell := if env("TYR_DEVSHELL", "") == "" { error("run just inside the dev shell: 'nix develop -c just <recipe>', or enter it with 'nix develop'") } else { "" }

default:
    @just --list

# Install the Git hooks
setup:
    lefthook install

# Format checks
fmt: markdown rust-fmt

# Lints
lint: workflows rust-lint live-lint

# Tests and contract checks
test: cli-contract upstream-watch live-contract-watch rust-test

# Dependency audit: advisories, licenses, bans and sources (deny.toml). Needs the network
deny:
    cargo deny --locked check

# Everything that runs without the network (the pre-push hook)
check-offline: fmt lint test

# The full gate, also what CI covers across its jobs
check: check-offline deny repo-check

# Lint the Markdown
markdown:
    rumdl check .

# Lint the GitHub workflows and their action references
workflows:
    actionlint
    tools actions check

# Validate the CLI output schema, its examples and the acceptance script (#7)
cli-contract:
    check-jsonschema --check-metaschema docs/architecture/cli-output.schema.json
    check-jsonschema --schemafile docs/architecture/cli-output.schema.json docs/architecture/cli-examples/*.json
    shellcheck docs/architecture/cli-acceptance.sh

# Lint and test the upstream drift watcher (#19) against canned API answers
upstream-watch:
    shellcheck scripts/upstream-watch.sh tests/upstream-watch.sh tests/upstream-watch/gh-stub.sh
    tests/upstream-watch.sh

# Lint and test the live contract drift alarm (#20) against canned API answers and a stub test
live-contract-watch:
    shellcheck scripts/live-contract-watch.sh tests/live-contract-watch.sh tests/live-contract-watch/gh-stub.sh tests/live-contract-watch/run-stub.sh
    tests/live-contract-watch.sh

# Check the Rust formatting
rust-fmt:
    cargo fmt --all --check

# Clippy (levels from [workspace.lints]), the architecture boundaries (arch-lint.toml) and the
# dependency tree of the CLI: `tyr-cli` must never pull in the crypto, the OTP crate, the keyring or the
# server (crate-layout.md sections 4 and 9), nor `ring` (TM-CRYPTO-6: rustls runs on `aws-lc-rs`)
rust-lint:
    cargo clippy --workspace --all-targets --locked
    arch-lint check .
    ! cargo tree -p tyr-cli -e normal --locked --prefix none | grep -E '^tyr-(crypto|otp|keyring|keyring-domain|agent-server) '
    ! cargo tree -p tyr-cli -e normal --locked --prefix none | grep -E '^ring '

# Lint the live contract test (#87): shellcheck and a syntax check that leaves no bytecode behind
live-lint:
    shellcheck tests/live/run.sh
    python3 -B -c 'import ast, sys; [ast.parse(open(path).read(), path) for path in sys.argv[1:]]' tests/live/seed.py tests/live/contract.py

# Run the real tyr and tyr-agent against a throwaway Vaultwarden (#87). Needs docker or podman and
# the network, so it is not part of check, check-offline, test or the hooks. The default image is
# the Vaultwarden tag pinned in references.json
live-contract image=`jq -r '"vaultwarden/server:" + (.references[] | select(.short_name == "VW") | .tag)' docs/architecture/bitwarden-contracts/references.json`:
    cargo build --locked -p tyr-cli -p tyr-agent
    tests/live/run.sh {{image}}

# The CLI acceptance scenario (#39): the real tyr and tyr-agent through docs/architecture/cli-acceptance.sh
# against a throwaway Vaultwarden, once per KDF account. It is the same run as live-contract (one
# container, one seed, the driver, then the scenario). Needs docker or podman and the network, so it
# is not part of check, check-offline, test or the hooks. CI runs it as the `CLI Acceptance` job
acceptance image=`jq -r '"vaultwarden/server:" + (.references[] | select(.short_name == "VW") | .tag)' docs/architecture/bitwarden-contracts/references.json`:
    cargo build --locked -p tyr-cli -p tyr-agent
    tests/live/run.sh {{image}}

# Build without warnings, run the Rust tests, then the end-to-end walking skeleton
rust-test:
    shellcheck tests/e2e/walking-skeleton.sh
    RUSTFLAGS="-D warnings" cargo build --workspace --all-targets --locked
    RUSTFLAGS="-D warnings" cargo nextest run --workspace --locked
    RUSTFLAGS="-D warnings" cargo test --doc --workspace --locked
    tests/e2e/walking-skeleton.sh

# The whole Rust gate in one go; CI runs these recipes as parallel jobs instead
rust-check: rust-fmt rust-lint rust-test deny

# Audit repository settings, labels, milestones and rulesets against tools.toml
repo-check:
    tools repo check

# Audit issues against the workflow rules
issues-check:
    tools issues check

# Fail when the change since `base` touches shipped code without CHANGELOG.md (waived by the skip-changelog label in `labels`, comma-separated)
changelog-check base labels="":
    tools changelog check --base "{{base}}" --labels "{{labels}}" --skip-label skip-changelog --changelog CHANGELOG.md --watch crates/ --watch Cargo.toml --watch Cargo.lock
