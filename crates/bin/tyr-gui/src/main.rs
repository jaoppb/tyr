//! `tyr-gui`: the graphical client. Like `tyr`, it reaches an account only through the agent
//! (`ipc-contract.md`): it holds no key and opens no state file.

use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use gpui::{
    App, AppContext, Bounds, QuitMode, TitlebarOptions, WindowBounds, WindowOptions, px, size,
};
use gpui_platform::application;
use tracing_subscriber::filter::LevelFilter;
use tyr_gui::backend::{AgentBackend, PROFILE_VARIABLE, ProfileName};
use tyr_gui::pages::Shell;

/// The graphical client of `tyr`: a window that reaches an account through `tyr-agent`, as `tyr`
/// does. The profile it opens on is the one `TYR_PROFILE` names.
#[derive(Debug, Parser)]
#[command(name = "tyr-gui", version)]
struct Args {}

/// Level from `TYR_LOG`; an invalid value gives the default and one warning. gpui writes to the
/// `log` crate, which nothing here reads.
fn init_logging() {
    // An unset or non-Unicode `TYR_LOG` means the default level.
    // arch-lint: allow(no-silent-result-drop)
    let requested = std::env::var("TYR_LOG").ok();
    let parsed = requested.as_deref().and_then(|v| match v {
        "error" => Some(LevelFilter::ERROR),
        "warn" => Some(LevelFilter::WARN),
        "info" => Some(LevelFilter::INFO),
        "debug" => Some(LevelFilter::DEBUG),
        "trace" => Some(LevelFilter::TRACE),
        _ => None,
    });
    // A missing or invalid value falls back to the default (and warns below).
    // arch-lint: allow(no-silent-result-drop)
    let level = parsed.unwrap_or(LevelFilter::WARN);
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_max_level(level)
        .init();
    if requested.is_some() && parsed.is_none() {
        tracing::warn!("TYR_LOG must be one of error, warn, info, debug, trace; using the default");
    }
}

fn main() -> ExitCode {
    // Before the window and any request, as in `tyr` (`TM-MEM-11`).
    if tyr_hardening::disable_core_dumps().is_err() {
        eprintln!("tyr-gui: cannot disable core dumps");
        return ExitCode::from(1);
    }
    let Args {} = Args::parse();
    init_logging();
    // The message of a panic can repeat what a field held: only a fixed line is printed, and
    // where the panic was is logged without what it said (`TM-LEAK-1`).
    std::panic::set_hook(Box::new(|panic| {
        eprintln!("tyr-gui: internal error");
        if let Some(place) = panic.location() {
            tracing::debug!(file = place.file(), line = place.line(), "panic");
        }
        std::process::exit(1);
    }));
    let Ok(profile) = ProfileName::from_variable(std::env::var_os(PROFILE_VARIABLE).as_deref())
    else {
        eprintln!(
            "tyr-gui: TYR_PROFILE must be 1 to 32 characters of a-z, 0-9, - and _, starting \
             with a letter or a digit"
        );
        return ExitCode::from(2);
    };
    application()
        .with_quit_mode(QuitMode::LastWindowClosed)
        .run(move |cx: &mut App| {
            tyr_gui::init(cx);
            let bounds = Bounds::centered(None, size(px(960.0), px(720.0)), cx);
            let window = cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    window_min_size: Some(size(px(420.0), px(480.0))),
                    titlebar: Some(TitlebarOptions {
                        title: Some("tyr".into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                |window, cx| {
                    let agent = Arc::new(AgentBackend::from_env());
                    cx.new(|cx| Shell::new(agent, profile, window, cx))
                },
            );
            // gpui only logs why a window did not open, and nothing reads its log: the process
            // would stay with no window and no word. No field exists yet, so the reason holds
            // nothing of an account.
            cx.spawn(async move |_| {
                if let Err(error) = window.await {
                    eprintln!("tyr-gui: cannot open the window: {error}");
                    std::process::exit(1);
                }
            })
            .detach();
            cx.activate(true);
        });
    ExitCode::SUCCESS
}
