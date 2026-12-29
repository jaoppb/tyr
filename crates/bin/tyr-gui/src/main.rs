//! `tyr-gui`: the graphical client. Like `tyr`, it reaches an account only through the agent
//! (`ipc-contract.md`): it holds no key and opens no state file.

use std::process::ExitCode;
use std::sync::Arc;

use gpui::{
    App, AppContext, Bounds, QuitMode, TaskExt, TitlebarOptions, WindowBounds, WindowOptions, px,
    size,
};
use gpui_platform::application;
use tyr_gui::backend::AgentBackend;
use tyr_gui::pages::Shell;

/// The profile `TYR_PROFILE` names, as for `tyr` (`cli-surface.md` section 14): unset or empty is
/// `default`. A value that is no text is passed on damaged, so that the agent refuses it and no
/// other account is opened in its place.
fn profile_from_env() -> Option<String> {
    std::env::var_os("TYR_PROFILE")
        .filter(|name| !name.is_empty())
        .map(|name| name.to_string_lossy().into_owned())
}

fn main() -> ExitCode {
    // Before the window and any request, as in `tyr` (`TM-MEM-11`).
    if tyr_hardening::disable_core_dumps().is_err() {
        eprintln!("tyr-gui: cannot disable core dumps");
        return ExitCode::from(1);
    }
    application()
        .with_quit_mode(QuitMode::LastWindowClosed)
        .run(|cx: &mut App| {
            tyr_gui::init(cx);
            let bounds = Bounds::centered(None, size(px(960.0), px(720.0)), cx);
            cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    titlebar: Some(TitlebarOptions {
                        title: Some("tyr".into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                |_, cx| {
                    cx.new(|cx| {
                        Shell::new(Arc::new(AgentBackend::from_env()), profile_from_env(), cx)
                    })
                },
            )
            .detach_and_log_err(cx);
            cx.activate(true);
        });
    ExitCode::SUCCESS
}
