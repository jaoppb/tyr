//! `tyr`: the CLI composition root. It only wires `tyr_cli` together.

use std::io::Write;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use tyr_cli::error::{CliError, report};
use tyr_cli::{cli, globals, logging, panic};
use tyr_hardening::HardeningError;

fn main() -> ExitCode {
    let json = globals::scan_json(std::env::args_os());
    // First, before the panic hook, logging and any command: a failure runs no command
    // (`TM-MEM-11`). No flag or variable turns this off.
    if let Err(code) = disable_core_dumps(
        tyr_hardening::disable_core_dumps,
        json,
        &mut std::io::stderr(),
    ) {
        return ExitCode::from(code);
    }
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

/// Run `step`; when it fails, report the `internal` error and return its exit code. The OS error
/// is dropped (`TM-LEAK-2`).
fn disable_core_dumps(
    step: impl FnOnce() -> Result<(), HardeningError>,
    json: bool,
    stderr: &mut impl Write,
) -> Result<(), u8> {
    step().map_err(|_| report(&CliError::core_dumps_on(), json, stderr))
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    fn failing() -> Result<(), HardeningError> {
        Err(HardeningError::CoreDumps(io::ErrorKind::PermissionDenied))
    }

    #[test]
    fn a_failure_is_internal_exit_1_in_human_form() {
        let mut stderr = Vec::new();
        assert_eq!(disable_core_dumps(failing, false, &mut stderr), Err(1));
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            "tyr: cannot disable core dumps\n"
        );
    }

    #[test]
    fn a_failure_is_internal_exit_1_in_json_form() {
        let mut stderr = Vec::new();
        assert_eq!(disable_core_dumps(failing, true, &mut stderr), Err(1));
        let document: serde_json::Value = serde_json::from_slice(&stderr).unwrap();
        assert_eq!(document["error"]["code"], "internal");
        assert_eq!(document["error"]["message"], "cannot disable core dumps");
    }

    #[test]
    fn success_prints_nothing() {
        let mut stderr = Vec::new();
        assert_eq!(disable_core_dumps(|| Ok(()), false, &mut stderr), Ok(()));
        assert_eq!(stderr, [] as [u8; 0]);
    }
}
