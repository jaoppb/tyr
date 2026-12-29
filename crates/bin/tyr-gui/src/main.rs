//! `tyr-gui`: the graphical client. Like `tyr`, it reaches an account only through the agent
//! (`ipc-contract.md`): it holds no key and opens no state file.

use std::process::ExitCode;

use gpui::{
    App, AppContext, Bounds, Context, IntoElement, ParentElement, QuitMode, Render, SharedString,
    Styled, TaskExt, Window, WindowBounds, WindowOptions, div, px, rgb, size,
};
use gpui_platform::application;
use tyr_agent_client::BlockingAgent;
use tyr_gui::atoms::Label;
use tyr_gui::molecules::Notice;
use tyr_gui::theme;

/// What the window says until its screens exist and reach the agent.
const WORK_IN_PROGRESS: &str = "Work in progress: tyr-gui has no screen yet. Its components are \
     built, and none of them is connected to the agent.";

struct Shell {
    agent: SharedString,
}

impl Render for Shell {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .size_full()
            .flex()
            .flex_col()
            .justify_center()
            .items_center()
            .gap_4()
            .p_6()
            .bg(rgb(theme::BACKGROUND))
            .child(Notice::new(WORK_IN_PROGRESS))
            .child(Label::new(self.agent.clone()))
    }
}

fn agent_line() -> SharedString {
    match BlockingAgent::connect(&tyr_ipc::socket_path_from_env()) {
        Ok(_) => "agent: connected".into(),
        Err(error) => format!("agent: {error}").into(),
    }
}

fn main() -> ExitCode {
    // Before the window and any request, as in `tyr` (`TM-MEM-11`).
    if tyr_hardening::disable_core_dumps().is_err() {
        eprintln!("tyr-gui: cannot disable core dumps");
        return ExitCode::from(1);
    }
    let agent = agent_line();
    application()
        .with_quit_mode(QuitMode::LastWindowClosed)
        .run(move |cx: &mut App| {
            let bounds = Bounds::centered(None, size(px(480.0), px(320.0)), cx);
            cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    ..Default::default()
                },
                |_, cx| cx.new(|_| Shell { agent }),
            )
            .detach_and_log_err(cx);
            cx.activate(true);
        });
    ExitCode::SUCCESS
}
