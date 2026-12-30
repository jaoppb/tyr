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
test: cli-contract units-lint upstream-watch live-contract-watch release-changelog-check rust-test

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

# Validate the CLI output and input schemas, their examples and the acceptance script (#7, #132)
cli-contract:
    check-jsonschema --check-metaschema docs/architecture/cli-output.schema.json
    check-jsonschema --schemafile docs/architecture/cli-output.schema.json docs/architecture/cli-examples/*.json
    check-jsonschema --check-metaschema docs/architecture/cli-input.schema.json
    check-jsonschema --schemafile docs/architecture/cli-input.schema.json docs/architecture/cli-input-examples/*.json
    shellcheck docs/architecture/cli-acceptance.sh

# Lint the service units, filled as `tyr agent install` fills them (#59)
units-lint:
    shellcheck scripts/units-lint.sh
    scripts/units-lint.sh target/units-lint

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
# dependency tree of the CLI: `tyr-cli` must never pull in `tungstenite`, the crypto, the OTP, blob and URI-match crates, `psl`, `regex`, `url`, the keyring or the
# server (crate-layout.md sections 4 and 9), nor `ring` (TM-CRYPTO-6: rustls runs on `aws-lc-rs`); `tyr-agent-worker` must never pull in `tyr-config` (cli-surface.md section 13), `tyr-prompt` (the only child process of the CLI is the pinentry, TM-LEAK-5), `tyr-agent-client`, `tyr-generator`, `ring` nor `tracing-log` (the WebSocket crate logs the upgrade request, token included, to the `log` crate, which nothing installs), nor `tyr-config-file` (a worker opens no configuration file); `tyr-agent`, and so the supervisor's library, must never pull in a network, TLS or HTTP crate, `tyr-api`, `ring` or `tracing-log`, nor anything that reads a state file, holds a key or starts a pinentry (ipc-contract.md section 11); `tyr-agent-server` and `tyr-key-bridge` must never pull in an adapter that does I/O; `tyr-keyring`, and so the pure crates below it (`tyr-keyring-domain`, `tyr-crypto`, `tyr-cipherstring`, `tyr-otp`, `tyr-blob`, `tyr-uri-match`), must never pull in `getrandom` nor `tyr-random` (random bytes reach `encrypt` through a port the agent wires)
rust-lint:
    cargo clippy --workspace --all-targets --locked
    arch-lint check .
    ! cargo tree -p tyr-cli -e normal --locked --prefix none | grep -E '^tyr-(blob|crypto|otp|uri-match|keyring|keyring-domain|agent-server|key-bridge|identity|identity-domain|vault|vault-domain|api|state-dir|store|cipher-json) '
    ! cargo tree -p tyr-cli -e normal --locked --prefix none | grep -E '^(ring|ureq|rustls|rustls-webpki|webpki-roots|tungstenite|aws-lc-rs|aws-lc-sys) '
    ! cargo tree -p tyr-cli -e normal --locked --prefix none | grep -E '^(psl|regex|regex-automata|regex-syntax|url) '
    ! cargo tree -p tyr-gui -e normal --locked --prefix none | grep -E '^tyr-(blob|crypto|otp|uri-match|keyring|keyring-domain|agent-server|key-bridge|identity|identity-domain|vault|vault-domain|api|state-dir|store|cipher-json) '
    ! cargo tree -p tyr-gui -e normal --locked --prefix none | grep -E '^(ring|ureq|rustls|rustls-webpki|webpki-roots|tungstenite|aws-lc-rs|aws-lc-sys) '
    ! cargo tree -p tyr-agent-worker -e normal --locked --prefix none | grep -E '^(tyr-config|tyr-config-file|tyr-prompt|tyr-agent-client|tyr-generator|tracing-log|ring) '
    ! cargo tree -p tyr-agent -e normal --locked --prefix none | grep -E '^(tyr-api|ureq|rustls|rustls-webpki|webpki-roots|tungstenite|aws-lc-rs|aws-lc-sys|ring|tracing-log) '
    ! cargo tree -p tyr-agent -e normal --locked --prefix none | grep -E '^(tyr-store|tyr-identity|tyr-identity-domain|tyr-vault|tyr-vault-domain|tyr-keyring|tyr-keyring-domain|tyr-key-bridge|tyr-crypto|tyr-cipherstring|tyr-cipher-json|tyr-agent-server|tyr-config|tyr-prompt|tyr-agent-client|tyr-generator|tyr-random|getrandom) '
    ! cargo tree -p tyr-agent-server -e normal --locked --prefix none | grep -E '^tyr-(api|state-dir|store|cipher-json|config|config-file|prompt|agent-client|generator) '
    ! cargo tree -p tyr-key-bridge -e normal --locked --prefix none | grep -E '^(tyr-(api|state-dir|store|cipher-json|config|config-file|ipc|agent-server|random)|tokio|serde_json|getrandom) '
    ! cargo tree -p tyr-keyring -e normal --locked --prefix none | grep -E '^(getrandom|tyr-random) '

# Lint the live contract test (#87): shellcheck and a syntax check that leaves no bytecode behind
live-lint:
    shellcheck tests/live/run.sh
    python3 -B -c 'import ast, sys; [ast.parse(open(path).read(), path) for path in sys.argv[1:]]' tests/live/seed.py tests/live/contract.py tests/live/other_client.py tests/live/old_agent.py

# Run the real tyr and tyr-agent against a throwaway Vaultwarden (#87). Needs docker or podman and
# the network, so it is not part of check, check-offline, test or the hooks. The default image is
# the Vaultwarden tag pinned in references.json
live-contract image=`jq -r '"vaultwarden/server:" + (.references[] | select(.short_name == "VW") | .tag)' docs/architecture/bitwarden-contracts/references.json`:
    cargo build --locked -p tyr-cli -p tyr-agent -p tyr-agent-worker
    tests/live/run.sh {{image}}

# The CLI acceptance scenario (#39): the real tyr and tyr-agent through docs/architecture/cli-acceptance.sh
# against a throwaway Vaultwarden, once per KDF account. It is the same run as live-contract (one
# container, one seed, the driver, then the scenario). Needs docker or podman and the network, so it
# is not part of check, check-offline, test or the hooks. CI runs it as the `CLI Acceptance` job
acceptance image=`jq -r '"vaultwarden/server:" + (.references[] | select(.short_name == "VW") | .tag)' docs/architecture/bitwarden-contracts/references.json`:
    cargo build --locked -p tyr-cli -p tyr-agent -p tyr-agent-worker
    tests/live/run.sh {{image}}

# The window of `tyr-gui`. On Linux, gpui opens Wayland and Vulkan at run time, so the dev shell's
# copies go on the loader path of this one process. Vulkan then opens the graphics driver of the host
# by its name: where the loader of the dev shell does not find it (a host that is not NixOS),
# `TYR_GUI_HOST_LIBRARY_PATH` names its directory, `/usr/lib` on Arch. The window starts the agent
# with the `tyr` beside it, which starts the `tyr-agent` beside itself, and that one its worker: the
# four are built first
gui: && (_gui-run "target/debug/tyr-gui")
    cargo build --locked -p tyr-cli -p tyr-agent -p tyr-agent-worker -p tyr-gui

# The components of `tyr-gui` in one window, with made-up data and no agent; `part` is `atoms`,
# `molecules`, `vault` or `forms`, or nothing for all of them
gallery part="": && (_gui-run "target/debug/examples/gallery" part)
    cargo build --locked -p tyr-gui --example gallery

# Runs a built program of `tyr-gui` with the loader path of the window. Only that process gets
# it: `cargo`, `rustc` and the build scripts ran before, without it. The two lists of directories
# are joined with no empty entry, which the loader reads as the working directory, and an entry that
# is not absolute, which it reads from there, is refused. The loader splits a list at `;` as at `:`
[positional-arguments]
_gui-run program *args:
    #!/usr/bin/env bash
    set -euo pipefail
    IFS=':;' read -ra entries <<< "${TYR_GUI_LIBRARY_PATH:-}:${TYR_GUI_HOST_LIBRARY_PATH:-}"
    path=""
    for entry in "${entries[@]}"; do
        case "$entry" in
            "") ;;
            /*) path="${path:+$path:}$entry" ;;
            *)
                echo "TYR_GUI_LIBRARY_PATH and TYR_GUI_HOST_LIBRARY_PATH take absolute directories only" >&2
                exit 1
                ;;
        esac
    done
    if [ -n "$path" ]; then
        export LD_LIBRARY_PATH="$path"
    else
        unset LD_LIBRARY_PATH
    fi
    exec "$@"

# Lint and test the loader path `_gui-run` gives the window, with no window
gui-loader-path:
    shellcheck tests/gui-loader-path.sh
    tests/gui-loader-path.sh

# The strict form of the load test of `lock` and `auth list` (#269, #240): 100 rounds on twice
# the cores of busy processes, failing when more than 5 percent of the healthy workers were killed
# or of the lists did not come. It prints the numbers. Not part of check, test or the hooks: it takes minutes and loads the machine
lock-load:
    cargo build --locked -p tyr-agent-worker
    cargo nextest run --locked -p tyr-agent --test supervisor --run-ignored only --no-capture -E 'test(lock_under_load_strict)'

# Test the loader path of the window, build without warnings, run the Rust tests, then the end-to-end walking skeleton
rust-test: gui-loader-path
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

# The PATH of the release build: the dev shell's own entries only (/nix/store), so a CMake or Go that a
# CI runner image keeps in /usr/bin cannot reach the build (TM-CRYPTO-6)
release_path := `printf '%s' "$PATH" | tr ':' '\n' | grep '^/nix/store' | paste -sd: -`

# Build the release binaries of one target (#40): the same command locally and in the Release workflow
release-build target:
    PATH='{{release_path}}' cargo build --release --locked --target {{target}} -p tyr-cli -p tyr-agent -p tyr-agent-worker

# Fill share/ with what the archives carry besides the binaries (#61, #59): the unit templates, the
# completion scripts and the man pages, written by the built `tyr` of `target`, which must run on this machine
release-share target:
    #!/usr/bin/env bash
    set -euo pipefail
    tyr='target/{{target}}/release/tyr'
    rm -rf share
    mkdir -p share/bash-completion/completions share/zsh/site-functions share/fish/vendor_completions.d
    "$tyr" completion generate bash > share/bash-completion/completions/tyr
    "$tyr" completion generate zsh > share/zsh/site-functions/_tyr
    "$tyr" completion generate fish > share/fish/vendor_completions.d/tyr.fish
    "$tyr" man generate share/man/man1
    cp man/tyr-agent.1 share/man/man1/
    # Templates, so under no directory a service manager searches (#59).
    mkdir -p share/tyr/units
    cp -r units/systemd units/launchd share/tyr/units/

# Verify one release target on a runner of its own architecture (#40): TM-CRYPTO-6 (no FIPS `aws-lc-rs`,
# no `ring`, no CMake or Go on the PATH) and each binary starts
release-verify target:
    #!/usr/bin/env bash
    set -euo pipefail
    export PATH='{{release_path}}'
    target='{{target}}'
    tree=$(cargo tree --workspace --target "$target" -e normal,build --locked --prefix none)
    if grep -E '^(aws-lc-fips-sys|ring) ' <<<"$tree"; then
        echo "TM-CRYPTO-6: the dependency tree of $target has aws-lc-fips-sys or ring" >&2
        exit 1
    fi
    if cargo tree --workspace --target "$target" -e features --locked -i aws-lc-rs | grep -i 'fips'; then
        echo "TM-CRYPTO-6: aws-lc-rs has the fips feature on $target" >&2
        exit 1
    fi
    for tool in cmake go; do
        if command -v "$tool" >/dev/null; then
            echo "TM-CRYPTO-6: $tool is on the PATH of the dev shell" >&2
            exit 1
        fi
    done
    version=$(cargo pkgid -p tyr-cli --locked | sed 's/.*[#@]//')
    for bin in tyr tyr-agent tyr-agent-worker; do
        path="target/$target/release/$bin"
        out=$("$path" --version)
        [ "$out" = "$bin $version" ] || { echo "$bin --version printed '$out', expected '$bin $version'" >&2; exit 1; }
        echo "$out"
    done

# Test the pre-1.0 `Security status` gate of tools.toml (TM-REL-3, #119) on canned changelogs
release-changelog-check:
    shellcheck scripts/release-tag.sh tests/release-changelog-check.sh
    tests/release-changelog-check.sh
