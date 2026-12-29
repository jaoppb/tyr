//! `tyr-gui`: the graphical client. Like `tyr`, it reaches an account only through the agent
//! (`ipc-contract.md`): it holds no key and opens no state file.

use std::process::ExitCode;
use std::sync::Arc;

use gpui::{
    App, AppContext, Bounds, QuitMode, TitlebarOptions, WindowBounds, WindowOptions, px, size,
};
use gpui_platform::application;
use tyr_gui::backend::{AgentBackend, PROFILE_VARIABLE, ProfileName};
use tyr_gui::pages::Shell;

fn main() -> ExitCode {
    // Before the window and any request, as in `tyr` (`TM-MEM-11`).
    if tyr_hardening::disable_core_dumps().is_err() {
        eprintln!("tyr-gui: cannot disable core dumps");
        return ExitCode::from(1);
    }
    // The message of a panic can repeat what a field held: only a fixed line is printed
    // (`TM-LEAK-1`).
    std::panic::set_hook(Box::new(|_| {
        eprintln!("tyr-gui: internal error");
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
