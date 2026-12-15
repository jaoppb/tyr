//! `tyr`: the CLI composition root. It only wires `tyr_cli` together.

use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use tyr_cli::{cli, globals, logging, panic};

fn main() -> ExitCode {
    let json = globals::scan_json(std::env::args_os());
    std::panic::set_hook(Box::new(move |info| {
        panic::handler(json, Arc::new(Mutex::new(std::io::stderr())))(info);
        std::process::exit(1);
    }));
    logging::init(json);
    let code = cli::run(
        std::env::args_os(),
        json,
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    );
    ExitCode::from(code)
}
