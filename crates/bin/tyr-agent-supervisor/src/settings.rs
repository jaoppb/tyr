//! The resolved settings of a profile, and the flags a worker is given for them
//! (`ipc-contract.md` section 11.4).

use std::time::Duration;

use tyr_agent_supervisor::{Config, NotificationSettings, Settings, SyncSettings};
use tyr_config_file::agent::AgentSettings;

fn of(settings: &AgentSettings) -> Settings {
    Settings {
        idle_timeout: settings.idle_timeout,
        sync: SyncSettings {
            interval: settings.sync.interval,
            retry_min: settings.sync.retry_min,
            retry_max: settings.sync.retry_max,
        },
        periodic_sync: settings.periodic_sync,
        notifications: settings.notifications.map(|channel| NotificationSettings {
            debounce: channel.debounce,
            min_gap: channel.min_gap,
            retry_min: channel.retry_min,
            retry_max: channel.retry_max,
        }),
    }
}

/// The settings of every profile, resolved once.
pub fn config(settings: &AgentSettings) -> Config {
    Config {
        base: of(settings),
        profiles: settings
            .profiles
            .iter()
            .map(|(name, own)| (name.clone(), of(own)))
            .collect(),
    }
}

/// The flags of the settings, every one named since a worker has no default.
pub fn flags(settings: &Settings) -> Vec<String> {
    let flag = |name: &str, value: Duration| format!("--{name}={}", value.as_millis());
    let mut flags = vec![
        flag("idle-timeout-ms", settings.idle_timeout),
        flag("sync-interval-ms", settings.sync.interval),
        flag("sync-retry-min-ms", settings.sync.retry_min),
        flag("sync-retry-max-ms", settings.sync.retry_max),
        if settings.periodic_sync {
            "--periodic-sync".to_owned()
        } else {
            "--no-periodic-sync".to_owned()
        },
    ];
    match settings.notifications {
        Some(channel) => flags.extend([
            "--notifications".to_owned(),
            flag("debounce-ms", channel.debounce),
            flag("min-gap-ms", channel.min_gap),
            flag("notify-retry-min-ms", channel.retry_min),
            flag("notify-retry-max-ms", channel.retry_max),
        ]),
        None => flags.push("--no-notifications".to_owned()),
    }
    flags
}
