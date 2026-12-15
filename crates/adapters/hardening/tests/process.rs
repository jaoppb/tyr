//! The real system calls, observed through the operating system. Each test changes process state,
//! so each runs in its own process (nextest) and this target has no other tests. Synthetic values
//! only (`TM-LEAK-7`).

use rustix::process::{Resource, getrlimit};
use tyr_hardening::{Outcome, disable_core_dumps, protect_pages};

#[test]
fn core_dumps_are_off_after_disabling_them() {
    disable_core_dumps().unwrap();
    let limit = getrlimit(Resource::Core);
    assert_eq!(limit.current, Some(0));
    assert_eq!(limit.maximum, Some(0));
}

#[cfg(target_os = "linux")]
mod linux {
    use std::fs;

    use super::{Outcome, protect_pages};

    /// The address range of a `smaps` header line such as `7f00-7f10 rw-p ...`.
    fn range_of(line: &str) -> Option<(usize, usize)> {
        let (from, rest) = line.split_once('-')?;
        let to = rest.split_whitespace().next()?;
        Some((
            usize::from_str_radix(from, 16).ok()?,
            usize::from_str_radix(to, 16).ok()?,
        ))
    }

    /// The `smaps` block of the mapping that contains `address`.
    fn mapping_of(address: usize) -> String {
        let smaps = fs::read_to_string("/proc/self/smaps").unwrap();
        let mut block = String::new();
        let mut inside = false;
        for line in smaps.lines() {
            if let Some((from, to)) = range_of(line) {
                if inside {
                    break;
                }
                inside = (from..to).contains(&address);
            }
            if inside {
                block.push_str(line);
                block.push('\n');
            }
        }
        assert!(inside, "no mapping contains {address:#x}");
        block
    }

    fn locked_kib(block: &str) -> u64 {
        block
            .lines()
            .find_map(|line| line.strip_prefix("Locked:"))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|value| value.parse().ok())
            .unwrap()
    }

    #[test]
    fn protected_pages_are_locked_and_excluded_from_dumps() {
        // Locking needs RLIMIT_MEMLOCK; a CI runner or a container may allow none.
        let limit = rustix::process::getrlimit(rustix::process::Resource::Memlock);
        if limit.current.is_some_and(|bytes| bytes < 1 << 20) {
            eprintln!("skipped: RLIMIT_MEMLOCK is below 1 MiB");
            return;
        }
        let value = vec![0xA5_u8; 64 * 1024];
        let result = protect_pages(value.as_slice());
        assert_eq!(result.mlock, Outcome::Applied);
        assert_eq!(result.dont_dump, Outcome::Applied);
        let block = mapping_of(value.as_ptr() as usize);
        let flags = block
            .lines()
            .find_map(|line| line.strip_prefix("VmFlags:"))
            .unwrap();
        assert!(flags.split_whitespace().any(|flag| flag == "dd"), "{block}");
        assert!(locked_kib(&block) > 0, "{block}");
    }
}

#[cfg(target_os = "macos")]
#[test]
fn macos_locks_pages_and_has_no_dump_exclusion() {
    let value = vec![0xA5_u8; 4096];
    let result = protect_pages(value.as_slice());
    assert_eq!(result.mlock, Outcome::Applied);
    assert_eq!(result.dont_dump, Outcome::Unsupported);
}
