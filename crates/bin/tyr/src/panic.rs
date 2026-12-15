//! Panics: the payload is dropped, a fixed `internal` error is reported and the exit code is 1
//! instead of Rust's 101 (`TM-LEAK-1`).

use std::io::Write;
use std::panic::{Location, PanicHookInfo};
use std::sync::{Arc, Mutex};

use crate::error::{CliError, report};

/// Report the fixed `internal` error and return its exit code. Only the source location is
/// logged, at debug level.
pub fn report_panic(location: Option<&Location<'_>>, json: bool, stderr: &mut impl Write) -> u8 {
    if let Some(location) = location {
        tracing::debug!(file = location.file(), line = location.line(), "panic");
    }
    report(&CliError::internal(), json, stderr)
}

/// The panic hook: reports on `sink` and drops the payload. It does not exit; `main` does.
pub fn handler<W: Write + Send + 'static>(
    json: bool,
    sink: Arc<Mutex<W>>,
) -> impl Fn(&PanicHookInfo<'_>) + Send + Sync + 'static {
    move |info| {
        if let Ok(mut sink) = sink.lock() {
            report_panic(info.location(), json, &mut *sink);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SENTINEL: &str = "SYNTHETIC-SENTINEL-7d2f";

    #[test]
    fn a_panic_reports_internal_without_its_payload() {
        for json in [false, true] {
            let sink = Arc::new(Mutex::new(Vec::new()));
            let previous = std::panic::take_hook();
            std::panic::set_hook(Box::new(handler(json, Arc::clone(&sink))));
            let caught = std::panic::catch_unwind(|| panic!("{SENTINEL}"));
            std::panic::set_hook(previous);
            assert!(caught.is_err());
            let written = String::from_utf8(sink.lock().unwrap().clone()).unwrap();
            assert!(!written.contains(SENTINEL), "{written}");
            assert!(written.contains("internal error"), "{written}");
            if json {
                assert!(written.contains(r#""exit_code":1"#), "{written}");
            }
        }
    }

    #[test]
    fn the_exit_code_is_1() {
        let mut out = Vec::new();
        assert_eq!(report_panic(None, false, &mut out), 1);
    }
}
