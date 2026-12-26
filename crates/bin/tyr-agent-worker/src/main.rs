//! `tyr-agent-worker`: the agent of one profile (`ipc-contract.md` section 11). Its supervisor
//! starts it with a listener it already bound; it starts locked and serves until `SIGTERM`,
//! `SIGINT` or the end of its supervisor.

mod args;
mod log;
mod process;
mod wiring;

use std::ffi::OsString;
use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixListener;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::oneshot;
use tyr_agent_server::{SystemWallClock, TokioClock};
use tyr_ipc::is_profile_name;
use tyr_keyring::Keyring;
use tyr_keyring_domain::IdleTimeout;
use tyr_store::StateDir;

use crate::args::Args;
use crate::log::Tagged;
use crate::process::{OsRandom, WAIT_VARIABLE, wait_from};
use crate::wiring::Wiring;

fn main() -> ExitCode {
    // Before anything else (`TM-MEM-6`, `TM-MEM-7`). The name is read only to say whose failure
    // it is.
    let named = named_profile(std::env::args_os()).map(|name| Tagged::new(&name));
    if tyr_hardening::disable_core_dumps().is_err() {
        return fail(named, "cannot disable core dumps");
    }
    if tyr_hardening::deny_inspection().is_err() {
        return fail(named, "cannot deny debugger attach");
    }
    let args = match Args::try_parse() {
        Ok(args) => args,
        Err(error) if error.use_stderr() => {
            report(named, &error.to_string());
            return ExitCode::from(2);
        }
        // `--help` and `--version`.
        Err(shown) => shown.exit(),
    };
    let tagged = Tagged::new(&args.profile);
    log::init(tagged.clone());
    log::install_panic_hook(tagged.clone());
    // A worker never outlives its supervisor (`ipc-contract.md` section 11.4).
    if let Err(error) = tyr_hardening::die_with_parent(args.supervisor_pid) {
        return fail(Some(tagged), &error.to_string());
    }
    let numbers = [args.listen_fd, args.lifeline_fd, args.kdf_fd];
    let [listener, lifeline, kdf] = match tyr_hardening::adopt_descriptors(numbers) {
        Ok(descriptors) => descriptors,
        Err(error) => return fail(Some(tagged), &error.to_string()),
    };
    let lifeline = watch(lifeline);
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            return fail(
                Some(tagged),
                &format!("cannot start the async runtime: {error}"),
            );
        }
    };
    let code = runtime.block_on(run(args, listener.into(), kdf.into(), lifeline, tagged));
    // Exit never waits (`TM-MEM-14`): a use case can be inside a request to the server.
    runtime.shutdown_background();
    code
}

/// The value of `--profile`, when it is a profile name.
fn named_profile(arguments: impl Iterator<Item = OsString>) -> Option<String> {
    // A word that is not Unicode is no profile name.
    // arch-lint: allow(no-silent-result-drop)
    let mut words = arguments.filter_map(|word| word.into_string().ok());
    while let Some(word) = words.next() {
        let name = if word == "--profile" {
            words.next()
        } else {
            word.strip_prefix("--profile=").map(str::to_owned)
        };
        if let Some(name) = name {
            return Some(name).filter(|name| is_profile_name(name));
        }
    }
    None
}

/// Completes when the supervisor is gone: end of file on the pipe, or a pipe that cannot be read.
/// A thread of its own, so that no load of the runtime delays it.
fn watch(lifeline: OwnedFd) -> oneshot::Receiver<()> {
    let (gone, receiver) = oneshot::channel();
    let mut pipe = File::from(lifeline);
    std::thread::spawn(move || {
        let mut byte = [0_u8; 64];
        loop {
            match pipe.read(&mut byte) {
                Ok(0) => break,
                Ok(_) => {}
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => {
                    tracing::warn!(%error, "cannot read the lifeline");
                    break;
                }
            }
        }
        // The receiver is gone when the worker is already stopping.
        // arch-lint: allow(no-silent-result-drop)
        gone.send(()).ok();
    });
    receiver
}

async fn run(
    args: Args,
    listener: UnixListener,
    kdf: File,
    lifeline: oneshot::Receiver<()>,
    tagged: Tagged,
) -> ExitCode {
    let Ok(idle_timeout) = IdleTimeout::new(Duration::from_millis(args.idle_timeout_ms)) else {
        return fail(Some(tagged), "the idle timeout is out of range");
    };
    let (Ok(mut sigterm), Ok(mut sigint)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        return fail(Some(tagged), "cannot install the signal handlers");
    };
    let wiring = Wiring::confined(
        StateDir::from_env(),
        wait_from(std::env::var_os(WAIT_VARIABLE).as_deref()),
        &args.profile,
    );
    let keyring = Keyring::new(idle_timeout, Arc::new(TokioClock))
        .with_wall_clock(Arc::new(SystemWallClock))
        .with_random_source(Arc::new(OsRandom));
    let server = match tyr_agent_server::inherited(
        listener,
        &args.profile,
        keyring,
        wiring,
        args.timings(),
        kdf,
    )
    .await
    {
        Ok(server) => server,
        Err(error) => return fail(Some(tagged), &error.to_string()),
    };
    // Still locked and not yet serving: the one slot is protected (`TM-MEM-9`, `TM-MEM-10`).
    log_hardening(server.with_key_memory(tyr_hardening::protect_pages));
    tracing::info!("serving, locked");
    server
        .serve(async {
            tokio::select! {
                _ = sigterm.recv() => {}
                _ = sigint.recv() => {}
                _ = lifeline => {}
            }
        })
        .await;
    tracing::info!("stopped");
    ExitCode::SUCCESS
}

/// The start-up line and, for each page protection that failed, one warning.
fn log_hardening(pages: tyr_hardening::PageProtection) {
    if pages.mlock == tyr_hardening::Outcome::Failed {
        tracing::warn!("mlock of the key pages failed; they may reach swap");
    }
    if pages.dont_dump == tyr_hardening::Outcome::Failed {
        tracing::warn!("MADV_DONTDUMP of the key pages failed");
    }
    tracing::info!(
        "hardening: core_dumps=off inspection=denied mlock={} dontdump={}",
        pages.mlock.as_str(),
        pages.dont_dump.as_str()
    );
}

/// One start failure on stderr, with the profile when it is known.
fn report(tagged: Option<Tagged>, message: &str) {
    let text = format!("tyr-agent-worker: {message}\n");
    let written = tagged.map_or_else(
        || std::io::stderr().write_all(text.as_bytes()),
        |mut tagged| tagged.write_all(text.as_bytes()),
    );
    // Nothing to do when stderr is gone; the exit code stands.
    // arch-lint: allow(no-silent-result-drop)
    written.ok();
}

fn fail(tagged: Option<Tagged>, message: &str) -> ExitCode {
    report(tagged, message);
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_start_failure_knows_its_profile_from_either_spelling() {
        let of = |words: &[&str]| named_profile(words.iter().map(OsString::from));
        assert_eq!(of(&["w", "--profile", "work"]).as_deref(), Some("work"));
        assert_eq!(of(&["w", "--profile=work"]).as_deref(), Some("work"));
        assert_eq!(of(&["w", "--profile=../x"]), None);
        assert_eq!(of(&["w"]), None);
    }
}
