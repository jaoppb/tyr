//! The real system calls. The only module with `unsafe`.

use std::io;

use rustix::param::page_size;
use rustix::process::{Resource, Rlimit, setrlimit};

use crate::Os;

pub struct System;

impl Os for System {
    fn disable_core_dumps(&self) -> io::Result<()> {
        setrlimit(
            Resource::Core,
            Rlimit {
                current: Some(0),
                maximum: Some(0),
            },
        )
        .map_err(io::Error::from)
    }

    #[cfg(target_os = "linux")]
    fn deny_inspection(&self) -> io::Result<()> {
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
            .map_err(io::Error::from)
    }

    #[cfg(target_os = "macos")]
    #[allow(unsafe_code)]
    fn deny_inspection(&self) -> io::Result<()> {
        // SAFETY: `PT_DENY_ATTACH` takes no address and no data; the request only changes the
        // calling process's own tracing flag, so no memory is read or written.
        let result = unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn page_size(&self) -> usize {
        page_size()
    }

    #[allow(unsafe_code)]
    fn mlock(&self, start: usize, len: usize) -> io::Result<()> {
        // SAFETY: `mlock` reads or writes no memory; it only pins pages of this process. The
        // range is page-aligned and an unmapped page makes the call fail with `ENOMEM`.
        unsafe { rustix::mm::mlock(start as *mut std::ffi::c_void, len) }.map_err(io::Error::from)
    }

    #[cfg(target_os = "linux")]
    #[allow(unsafe_code)]
    fn dont_dump(&self, start: usize, len: usize) -> Option<io::Result<()>> {
        // SAFETY: `MADV_DONTDUMP` changes only the dump flag of the mapping and neither frees nor
        // alters its contents; the range is page-aligned and an unmapped page fails with `ENOMEM`.
        let result = unsafe {
            rustix::mm::madvise(
                start as *mut std::ffi::c_void,
                len,
                rustix::mm::Advice::LinuxDontDump,
            )
        };
        Some(result.map_err(io::Error::from))
    }

    #[cfg(target_os = "macos")]
    fn dont_dump(&self, _start: usize, _len: usize) -> Option<io::Result<()>> {
        None
    }
}
