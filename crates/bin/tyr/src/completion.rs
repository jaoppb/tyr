//! `tyr completion generate` (`cli-surface.md` section 3.29).
//!
//! The script is made from the command definition of the running binary and is static: completing
//! never runs `tyr` and reads nothing of it. Needs no agent and no configuration file.

use std::io::Write;

use clap::ValueEnum;
use clap::builder::PossibleValuesParser;
use serde::Serialize;

use crate::error::CliError;
use crate::globals::Globals;

/// The shells a script is made for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Shell {
    /// GNU bash.
    Bash,
    /// Z shell.
    Zsh,
    /// fish.
    Fish,
}

/// The `completion_generate` document.
#[derive(Serialize)]
struct Document<'a> {
    shell: Shell,
    script: &'a str,
}

/// The command tree the scripts are made from: the one of the parser, without clap's `help`
/// verb (which has no page either) and with the key names of `config get`, `set` and `unset`. The parser keeps taking any text there, so an unknown key stays
/// the usage error of those commands.
fn tree() -> clap::Command {
    let command = crate::cli::command().disable_help_subcommand(true);
    ["get", "set", "unset"]
        .into_iter()
        .fold(command, |command, verb| {
            command.mut_subcommand("config", |config| {
                config.mut_subcommand(verb, |verb| {
                    verb.mut_arg("key", |key| {
                        let names = tyr_config::KEYS.into_iter().map(tyr_config::Key::name);
                        key.value_parser(PossibleValuesParser::new(names))
                    })
                })
            })
        })
}

/// The script of `shell`.
#[must_use]
pub fn script(shell: Shell) -> Vec<u8> {
    let mut command = tree();
    let generator = match shell {
        Shell::Bash => clap_complete::Shell::Bash,
        Shell::Zsh => clap_complete::Shell::Zsh,
        Shell::Fish => clap_complete::Shell::Fish,
    };
    let mut script = Vec::new();
    clap_complete::generate(generator, &mut command, "tyr", &mut script);
    if shell == Shell::Fish {
        let mut path = Vec::new();
        script.extend(
            fish_positional_values(&command, &mut path)
                .join("")
                .into_bytes(),
        );
    }
    script
}

/// The lines clap's fish generator leaves out: the fixed values of positional arguments, offered
/// after the words of the command until one of them is given.
fn fish_positional_values<'a>(command: &'a clap::Command, path: &mut Vec<&'a str>) -> Vec<String> {
    let mut lines = Vec::new();
    let values: Vec<String> = command
        .get_positionals()
        .flat_map(clap::Arg::get_possible_values)
        .map(|value| value.get_name().to_owned())
        .collect();
    if let Some((first, rest)) = path.split_first()
        && !values.is_empty()
    {
        let values = values.join(" ");
        let mut condition = format!("__fish_tyr_using_subcommand {first}");
        for word in rest {
            condition.push_str("; and __fish_seen_subcommand_from ");
            condition.push_str(word);
        }
        lines.push(format!(
            "complete -c tyr -n \"{condition}; and not __fish_seen_subcommand_from {values}\" \
             -f -a \"{values}\"\n"
        ));
    }
    for subcommand in command.get_subcommands() {
        path.push(subcommand.get_name());
        lines.extend(fish_positional_values(subcommand, path));
        path.pop();
    }
    lines
}

/// Run `completion generate`.
///
/// # Errors
///
/// `internal` when stdout fails.
pub fn completion_generate(
    globals: Globals,
    shell: Shell,
    stdout: &mut impl Write,
) -> Result<(), CliError> {
    let script = script(shell);
    let written = if globals.json {
        let script = String::from_utf8_lossy(&script);
        let document = Document {
            shell,
            script: &script,
        };
        serde_json::to_writer(&mut *stdout, &document)
            .map_err(std::io::Error::from)
            .and_then(|()| writeln!(stdout))
    } else {
        stdout.write_all(&script)
    };
    written.map_err(|error| {
        tracing::debug!(kind = ?error.kind(), "cannot write stdout");
        CliError::internal()
    })
}
