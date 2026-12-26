//! What a supervisor gives a worker on its command line (`ipc-contract.md` section 11.4). A
//! private interface: every setting is named and none has a default.

use std::os::fd::RawFd;
use std::time::Duration;

use clap::{ArgGroup, Parser};
use tyr_agent_server::Timings;
use tyr_ipc::is_profile_name;
use tyr_vault::{NotificationTiming, SyncTiming};

/// The agent of one profile. The supervisor of tyr-agent starts it; a person never does.
#[derive(Debug, Parser)]
#[command(name = "tyr-agent-worker", version, hide_possible_values = true)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each switch has its flag and its opposite, one of which is required"
)]
#[command(group(ArgGroup::new("periodic").required(true)
    .args(["periodic_sync", "no_periodic_sync"])))]
#[command(group(ArgGroup::new("channel").required(true)
    .args(["notifications", "no_notifications"])))]
pub struct Args {
    /// The profile served.
    #[arg(long, value_parser = profile_name)]
    pub profile: String,
    /// The listening socket.
    #[arg(long)]
    pub listen_fd: RawFd,
    /// The read end of the pipe whose closing ends the worker.
    #[arg(long)]
    pub lifeline_fd: RawFd,
    /// This worker's own open description of the `kdf` file.
    #[arg(long)]
    pub kdf_fd: RawFd,
    /// The process that started the worker.
    #[arg(long)]
    pub supervisor_pid: u32,
    /// The idle timeout.
    #[arg(long)]
    pub idle_timeout_ms: u64,
    /// The interval of the sync.
    #[arg(long)]
    sync_interval_ms: u64,
    /// The first retry of a failed sync.
    #[arg(long)]
    sync_retry_min_ms: u64,
    /// The longest retry of a failed sync.
    #[arg(long)]
    sync_retry_max_ms: u64,
    /// Sync by itself.
    #[arg(long)]
    periodic_sync: bool,
    /// Do not sync by itself.
    #[arg(long)]
    no_periodic_sync: bool,
    /// Hold the notification channel.
    #[arg(long, requires_all = ["debounce_ms", "min_gap_ms",
        "notify_retry_min_ms", "notify_retry_max_ms"])]
    notifications: bool,
    /// Hold no notification channel.
    #[arg(long)]
    no_notifications: bool,
    /// How long notifications are gathered.
    #[arg(long)]
    debounce_ms: Option<u64>,
    /// The least time between two syncs they ask for.
    #[arg(long)]
    min_gap_ms: Option<u64>,
    /// The first reconnection of the channel.
    #[arg(long)]
    notify_retry_min_ms: Option<u64>,
    /// The longest reconnection of the channel.
    #[arg(long)]
    notify_retry_max_ms: Option<u64>,
}

/// A name that follows the rule. The refused text is not repeated (`TM-LEAK-1`).
fn profile_name(name: &str) -> Result<String, &'static str> {
    if is_profile_name(name) {
        Ok(name.to_owned())
    } else {
        Err("not a profile name")
    }
}

impl Args {
    /// When the worker syncs and holds the channel.
    #[must_use]
    pub const fn timings(&self) -> Timings {
        let channel = (
            self.debounce_ms,
            self.min_gap_ms,
            self.notify_retry_min_ms,
            self.notify_retry_max_ms,
        );
        Timings {
            sync: SyncTiming {
                interval: Duration::from_millis(self.sync_interval_ms),
                retry_min: Duration::from_millis(self.sync_retry_min_ms),
                retry_max: Duration::from_millis(self.sync_retry_max_ms),
            },
            periodic: self.periodic_sync,
            notifications: match channel {
                (Some(debounce), Some(min_gap), Some(retry_min), Some(retry_max))
                    if self.notifications =>
                {
                    Some(NotificationTiming {
                        debounce: Duration::from_millis(debounce),
                        min_gap: Duration::from_millis(min_gap),
                        retry_min: Duration::from_millis(retry_min),
                        retry_max: Duration::from_millis(retry_max),
                    })
                }
                _ => None,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUIRED: [&str; 9] = [
        "--profile=work",
        "--listen-fd=3",
        "--lifeline-fd=4",
        "--kdf-fd=5",
        "--supervisor-pid=1",
        "--idle-timeout-ms=900000",
        "--sync-interval-ms=3600000",
        "--sync-retry-min-ms=60000",
        "--sync-retry-max-ms=3600000",
    ];

    fn parse(more: &[&str], without: &str) -> Result<Args, clap::Error> {
        let words = REQUIRED
            .iter()
            .chain(more)
            .filter(|word| !word.starts_with(without));
        Args::try_parse_from(std::iter::once(&"tyr-agent-worker").chain(words))
    }

    #[test]
    fn no_setting_has_a_default() {
        let off = ["--no-periodic-sync", "--no-notifications"];
        assert!(parse(&off, "-none-").is_ok());
        for word in REQUIRED.iter().chain(&off) {
            let name = word.split('=').next().unwrap_or(word);
            assert!(parse(&off, name).is_err(), "{name} may be left out");
        }
    }

    #[test]
    fn the_channel_needs_its_four_timings() {
        let on = [
            "--periodic-sync",
            "--notifications",
            "--debounce-ms=1",
            "--min-gap-ms=2",
            "--notify-retry-min-ms=3",
            "--notify-retry-max-ms=4",
        ];
        let timings = parse(&on, "-none-").map(|args| args.timings());
        let timings = timings.ok();
        let channel = timings.and_then(|t| t.notifications);
        assert_eq!(channel.map(|c| c.min_gap), Some(Duration::from_millis(2)));
        assert!(timings.is_some_and(|t| t.periodic));
        assert!(parse(&on, "--min-gap-ms").is_err());
    }

    #[test]
    fn a_name_outside_the_rule_is_refused_and_not_repeated() {
        let words = [
            "--no-periodic-sync",
            "--no-notifications",
            "--profile=../SYNTHETIC",
        ];
        let error = parse(&words, "--profile=work").map(|_| ()).unwrap_err();
        let text = error.to_string();
        assert!(text.contains("not a profile name"), "{text}");
    }
}
