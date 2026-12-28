//! The life of one worker: started, watched, and started again with backoff
//! (`ipc-contract.md` section 11.5).

use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::time::Instant;

use crate::launcher::{Exit, Launcher, Started, WorkerSpec};
use crate::table::{Phase, Slot, Table};

/// A worker that dies sooner than this after its start waits before the next one.
const SOON: Duration = Duration::from_secs(60);
const FIRST_DELAY: Duration = Duration::from_secs(1);
const LONGEST_DELAY: Duration = Duration::from_secs(60);

/// The wait before the next start: none after the first death and after one that came late, then
/// 1 second, doubling to 60.
#[derive(Default)]
struct Backoff {
    delay: Duration,
    died: bool,
}

impl Backoff {
    fn after(&mut self, lived: Duration) -> Duration {
        self.delay = if !self.died || lived >= SOON {
            Duration::ZERO
        } else if self.delay.is_zero() {
            FIRST_DELAY
        } else {
            (self.delay * 2).min(LONGEST_DELAY)
        };
        self.died = true;
        self.delay
    }
}

/// Keep a worker of `slot` until the supervisor stops or the worker is refused.
pub async fn run<L: Launcher>(launcher: Arc<L>, table: Arc<Table>, slot: Arc<Slot>) {
    let mut backoff = Backoff::default();
    // Why the last start failed: the same reason is said once, however often it is tried.
    let mut failure = None;
    loop {
        slot.status.send_modify(|status| {
            if !matches!(status.phase, Phase::Refused) {
                status.phase = Phase::Starting;
            }
        });
        if slot.refused() || slot.stopping.load(Ordering::SeqCst) {
            return;
        }
        let started_at = Instant::now();
        match live(launcher.as_ref(), &table, &slot).await {
            Ok(()) => failure = None,
            Err(error) => {
                let error = error.to_string();
                if failure.as_ref() != Some(&error) {
                    tracing::warn!(profile = %slot.name, %error, "the worker cannot be started");
                    failure = Some(error);
                }
            }
        }
        if slot.stopping.load(Ordering::SeqCst) {
            return;
        }
        let delay = backoff.after(started_at.elapsed());
        // Watched before the phase says so, so that no request is missed.
        let mut wake = slot.wake.subscribe();
        slot.status.send_modify(|status| {
            status.deaths += 1;
            status.doomed = false;
            if !matches!(status.phase, Phase::Refused) {
                status.phase = if delay.is_zero() {
                    Phase::Starting
                } else {
                    Phase::Waiting
                };
            }
        });
        if !delay.is_zero() {
            tokio::select! {
                () = tokio::time::sleep(delay) => {}
                _ = wake.changed() => {}
            }
        }
    }
}

/// One worker, from its start to its end. An error says why it did not start.
async fn live<L: Launcher>(launcher: &L, table: &Table, slot: &Slot) -> io::Result<()> {
    // Held for as long as the worker lives: its closing ends the worker.
    let (spec, _lifeline) = spec(table, slot)?;
    let Started { process, exit } = launcher.start(spec).await?;
    tracing::info!(profile = %slot.name, pid = process.id(), "worker started");
    slot.status.send_modify(|status| {
        if status.doomed {
            process.kill();
        }
        if slot.stopping.load(Ordering::SeqCst) || matches!(status.phase, Phase::Refused) {
            process.terminate();
        } else {
            status.phase = Phase::Running(Arc::clone(&process));
        }
    });
    // A dropped sender is an end that nobody can describe.
    // arch-lint: allow(no-silent-result-drop)
    let exit = exit.await.unwrap_or(Exit::Unknown);
    if !slot.stopping.load(Ordering::SeqCst) {
        tracing::warn!(profile = %slot.name, %exit, "worker exited");
    }
    Ok(())
}

fn spec(table: &Table, slot: &Slot) -> io::Result<(WorkerSpec, io::PipeWriter)> {
    // Both ends are close-on-exec; a new pipe for each start.
    let (lifeline, held) = io::pipe()?;
    let spec = WorkerSpec {
        profile: slot.name.clone(),
        listener: slot.listener.try_clone()?,
        lifeline,
        kdf: table.private.kdf()?,
        settings: slot.settings,
    };
    Ok((spec, held))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_backoff_doubles_to_a_minute_and_a_late_death_resets_it() {
        let soon = Duration::from_secs(1);
        let mut backoff = Backoff::default();
        let delays: Vec<u64> = (0..9).map(|_| backoff.after(soon).as_secs()).collect();
        assert_eq!(delays, [0, 1, 2, 4, 8, 16, 32, 60, 60]);
        assert_eq!(backoff.after(SOON), Duration::ZERO);
        assert_eq!(backoff.after(soon), FIRST_DELAY);
    }
}
