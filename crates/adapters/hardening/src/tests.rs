use std::cell::RefCell;
use std::io;

use super::*;

/// A fake that records the calls and fails the steps it is told to.
#[derive(Default)]
struct Fake {
    fail: Vec<&'static str>,
    no_dont_dump: bool,
    calls: RefCell<Vec<(&'static str, usize, usize)>>,
}

impl Fake {
    fn result(&self, step: &'static str) -> io::Result<()> {
        if self.fail.contains(&step) {
            Err(io::Error::from(io::ErrorKind::PermissionDenied))
        } else {
            Ok(())
        }
    }
}

impl Os for Fake {
    fn disable_core_dumps(&self) -> io::Result<()> {
        self.result("core")
    }
    fn deny_inspection(&self) -> io::Result<()> {
        self.result("inspection")
    }
    fn page_size(&self) -> usize {
        4096
    }
    fn mlock(&self, start: usize, len: usize) -> io::Result<()> {
        self.calls.borrow_mut().push(("mlock", start, len));
        self.result("mlock")
    }
    fn dont_dump(&self, start: usize, len: usize) -> Option<io::Result<()>> {
        self.calls.borrow_mut().push(("dont_dump", start, len));
        (!self.no_dont_dump).then(|| self.result("dont_dump"))
    }
}

#[test]
fn each_failing_step_returns_its_own_error() {
    let fake = Fake {
        fail: vec!["core", "inspection"],
        ..Fake::default()
    };
    assert_eq!(
        disable_core_dumps_with(&fake),
        Err(HardeningError::CoreDumps(io::ErrorKind::PermissionDenied))
    );
    assert_eq!(
        deny_inspection_with(&fake),
        Err(HardeningError::Inspection(io::ErrorKind::PermissionDenied))
    );
    let fine = Fake::default();
    assert_eq!(disable_core_dumps_with(&fine), Ok(()));
    assert_eq!(deny_inspection_with(&fine), Ok(()));
}

#[test]
fn the_errors_name_the_step_and_nothing_else() {
    let text = HardeningError::CoreDumps(io::ErrorKind::PermissionDenied).to_string();
    assert_eq!(text, "cannot disable core dumps (PermissionDenied)");
}

#[test]
fn a_failed_mlock_does_not_stop_the_madvise_and_neither_is_retried() {
    let fake = Fake {
        fail: vec!["mlock"],
        ..Fake::default()
    };
    let result = protect_range_with(&fake, 0x1000, 8);
    assert_eq!(
        result,
        PageProtection {
            mlock: Outcome::Failed,
            dont_dump: Outcome::Applied
        }
    );
    assert_eq!(
        *fake.calls.borrow(),
        [("mlock", 0x1000, 4096), ("dont_dump", 0x1000, 4096)]
    );
}

#[test]
fn a_failed_madvise_is_reported() {
    let fake = Fake {
        fail: vec!["dont_dump"],
        ..Fake::default()
    };
    let result = protect_range_with(&fake, 0x1000, 8);
    assert_eq!(result.mlock, Outcome::Applied);
    assert_eq!(result.dont_dump, Outcome::Failed);
}

#[test]
fn a_platform_without_madvise_reports_unsupported() {
    let fake = Fake {
        no_dont_dump: true,
        ..Fake::default()
    };
    assert_eq!(
        protect_range_with(&fake, 0x1000, 8).dont_dump,
        Outcome::Unsupported
    );
}

#[test]
fn the_range_is_rounded_out_to_whole_pages() {
    // Within one page.
    assert_eq!(page_range(0x1010, 16, 4096), (0x1000, 4096));
    // Exactly one page.
    assert_eq!(page_range(0x1000, 4096, 4096), (0x1000, 4096));
    // Straddling a boundary.
    assert_eq!(page_range(0x1ff8, 16, 4096), (0x1000, 8192));
    // Empty.
    assert_eq!(page_range(0x1010, 0, 4096), (0x1000, 0));
    // The end of the address space does not overflow.
    let (start, len) = page_range(usize::MAX - 7, 8, 4096);
    assert_eq!(start % 4096, 0);
    assert_eq!(len % 4096, 0);
}

#[test]
fn the_outcome_words() {
    assert_eq!(Outcome::Applied.as_str(), "applied");
    assert_eq!(Outcome::Failed.as_str(), "failed");
    assert_eq!(Outcome::Unsupported.as_str(), "unsupported");
}
