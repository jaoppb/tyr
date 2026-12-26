//! `tyr man generate` (`cli-surface.md` section 3.30).
//!
//! One page per command, made from the command definition of the running binary. A page holds the
//! help text and the version, and no date, path or user data.

use std::io::{self, Write};
use std::path::Path;

use clap_mangen::Man;
use serde::Serialize;

use crate::error::CliError;
use crate::globals::Globals;

/// The `man_generate` document.
#[derive(Serialize)]
struct Document<'a> {
    files: &'a [String],
}

/// Write the page of `command` and of each command under it into `directory`, adding the file
/// names to `files`.
fn write_pages(
    command: &clap::Command,
    directory: &Path,
    files: &mut Vec<String>,
) -> io::Result<()> {
    for subcommand in command.get_subcommands().filter(|c| !c.is_hide_set()) {
        write_pages(subcommand, directory, files)?;
    }
    let page = Man::new(command.clone()).source(concat!("tyr ", env!("CARGO_PKG_VERSION")));
    let name = page.get_filename();
    page.generate_to(directory)?;
    files.push(name);
    Ok(())
}

/// Create `directory` and write every page into it. Returns the file names, sorted.
///
/// # Errors
///
/// The error of creating the directory or of writing a page.
pub fn write_all(directory: &Path) -> io::Result<Vec<String>> {
    // `help` is no command of `tyr`'s own, so it has no page. Building names each page after its
    // whole path (`tyr-item-get`) and gives every command the global flags.
    let mut command = crate::cli::command().disable_help_subcommand(true);
    command.build();
    // arch-lint: allow(no-sync-io) reason="man generate runs no async runtime"
    std::fs::create_dir_all(directory)?;
    let mut files = Vec::new();
    write_pages(&command, directory, &mut files)?;
    files.sort();
    Ok(files)
}

/// Run `man generate`.
///
/// # Errors
///
/// `internal` when a page cannot be written, or stdout fails.
pub fn man_generate(
    globals: Globals,
    directory: &Path,
    stdout: &mut impl Write,
) -> Result<(), CliError> {
    let files = write_all(directory).map_err(|error| {
        tracing::debug!(kind = ?error.kind(), "cannot write the man pages");
        CliError::man_unwritable()
    })?;
    if !globals.json {
        return Ok(());
    }
    serde_json::to_writer(&mut *stdout, &Document { files: &files })
        .map_err(io::Error::from)
        .and_then(|()| writeln!(stdout))
        .map_err(|error| {
            tracing::debug!(kind = ?error.kind(), "cannot write stdout");
            CliError::internal()
        })
}
