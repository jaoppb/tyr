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

# Format checks. #12 adds `cargo fmt --check`
fmt: markdown

# Lints. #12 adds clippy and arch-lint
lint: workflows

# Tests and contract checks
test: cli-contract rust-test

# Dependency audit. Skipped until deny.toml exists; #12 adds `cargo deny` here
deny:
    @if [ -f deny.toml ]; then echo "deny: deny.toml exists but the recipe was not updated (#12)"; exit 1; else echo "deny: no deny.toml yet, skipped"; fi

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

# Build without warnings, run the Rust tests, then the end-to-end walking skeleton
rust-test:
    shellcheck tests/e2e/walking-skeleton.sh
    RUSTFLAGS="-D warnings" cargo build --workspace --all-targets --locked
    RUSTFLAGS="-D warnings" cargo nextest run --workspace --locked
    tests/e2e/walking-skeleton.sh

# The Rust workspace gate run by the CI aggregate job. #12 adds fmt, clippy and deny
rust-check: rust-test

# Audit repository settings, labels, milestones and rulesets against tools.toml
repo-check:
    tools repo check

# Audit issues against the workflow rules
issues-check:
    tools issues check

# Fail when the change since `base` touches shipped code without CHANGELOG.md (waived by the skip-changelog label in `labels`, comma-separated)
changelog-check base labels="":
    tools changelog check --base "{{base}}" --labels "{{labels}}" --skip-label skip-changelog --changelog CHANGELOG.md --watch crates/ --watch Cargo.toml --watch Cargo.lock
