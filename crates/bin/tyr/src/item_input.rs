//! The input of `item create` and `item edit` (`cli-surface.md` section 3.19): the field flags, or the one JSON
//! document of `--stdin-json`, the same validation behind each, and the secrets asked for.
//!
//! The document is `tyr`'s own input shape (`cli-input.schema.json`), not a Bitwarden object, so it
//! is parsed here and no wire name of a cipher leaks (`crate-layout.md` section 4). Every value is
//! PRIVATE (`TM-LEAK-2`) and the secrets are SECRET: `Debug` prints none, an error carries none, and
//! a secret is held in a zeroizing buffer (`TM-MEM-12`). The parser's intermediate copies of a
//! document are best effort; the line flags are the path with the full guarantee.

use std::fmt;
use std::io::Read;

use serde::Deserialize;
use serde::de::{self, Deserializer, Visitor};
use tyr_vault::{Change, DefaultMatch, ItemSecretError, ItemSecretInput};
use tyr_vault_domain::Plaintext;
use zeroize::Zeroizing;

use crate::error::{CliError, from_item_secret_error};

/// The largest `--stdin-json` document, in bytes.
pub const MAX_DOCUMENT: usize = 64 * 1024;
/// The most bytes of a password or a TOTP secret.
pub const MAX_SECRET: usize = 1024;
/// The most bytes of notes: the largest plaintext whose type 2 cipherstring fits the server's
/// 10,000 characters (`bitwarden-contracts.md` section 21.2).
pub const MAX_NOTES: usize = 7439;

/// Where the TOTP secret or the notes come from.
pub enum Secret {
    /// Not given: the field is empty.
    Absent,
    /// Asked on the prompt.
    Prompt,
    /// Read from stdin.
    Stdin,
    /// Given in the document, already validated.
    Given(Plaintext),
}

/// Where the password comes from.
pub enum PasswordSource {
    /// Not given: the item has no password.
    Absent,
    /// Asked on the prompt.
    Prompt,
    /// Read from stdin.
    Stdin,
    /// Made by the generator with its defaults.
    Generate,
    /// Given in the document, already validated.
    Given(Plaintext),
}

/// One URI and its own rule, `None` for the default rule.
pub struct UriInput {
    /// The URI.
    pub uri: Plaintext,
    /// The rule.
    pub rule: Option<DefaultMatch>,
}

/// What `item create` was asked to make. Nothing prints.
pub struct CreateInput {
    /// The name.
    pub name: Plaintext,
    /// The username.
    pub username: Option<Plaintext>,
    /// The URIs, in order.
    pub uris: Vec<UriInput>,
    /// The folder, by name or ID.
    pub folder: Option<String>,
    /// The password.
    pub password: PasswordSource,
    /// The TOTP secret.
    pub totp: Secret,
    /// The notes.
    pub notes: Secret,
}

impl fmt::Debug for CreateInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CreateInput(..)")
    }
}

/// The field flags of `item create`.
#[derive(Default)]
#[allow(clippy::struct_excessive_bools)] // one switch per flag
pub struct Flags {
    /// `--name`.
    pub name: Option<String>,
    /// `--username`.
    pub username: Option<String>,
    /// `--uri`, repeated.
    pub uris: Vec<String>,
    /// `--folder`.
    pub folder: Option<String>,
    /// `--password`.
    pub password: bool,
    /// `--password-stdin`.
    pub password_stdin: bool,
    /// `--generate`.
    pub generate: bool,
    /// `--totp`.
    pub totp: bool,
    /// `--totp-stdin`.
    pub totp_stdin: bool,
    /// `--notes`.
    pub notes: bool,
    /// `--notes-stdin`.
    pub notes_stdin: bool,
}

fn text(value: String) -> Result<Plaintext, CliError> {
    if value.is_empty() {
        return Err(CliError::empty_value());
    }
    Ok(Plaintext::new(value.into_bytes()))
}

/// The input of the field flags. An empty value is a usage error.
///
/// # Errors
///
/// `usage` for an empty value or a missing name.
pub fn from_flags(flags: Flags) -> Result<CreateInput, CliError> {
    let name = flags.name.ok_or_else(|| {
        CliError::usage("--name is required. Run: tyr item create --help".to_owned())
    })?;
    let password = match (flags.password, flags.password_stdin, flags.generate) {
        (true, _, _) => PasswordSource::Prompt,
        (_, true, _) => PasswordSource::Stdin,
        (_, _, true) => PasswordSource::Generate,
        _ => PasswordSource::Absent,
    };
    let line = |prompt: bool, stdin: bool| match (prompt, stdin) {
        (true, _) => Secret::Prompt,
        (_, true) => Secret::Stdin,
        _ => Secret::Absent,
    };
    Ok(CreateInput {
        name: text(name)?,
        username: flags.username.map(text).transpose()?,
        uris: flags
            .uris
            .into_iter()
            .map(|uri| {
                Ok(UriInput {
                    uri: text(uri)?,
                    rule: None,
                })
            })
            .collect::<Result<_, CliError>>()?,
        folder: flags.folder.map(non_empty).transpose()?,
        password,
        totp: line(flags.totp, flags.totp_stdin),
        notes: line(flags.notes, flags.notes_stdin),
    })
}

fn non_empty(value: String) -> Result<String, CliError> {
    if value.is_empty() {
        return Err(CliError::empty_value());
    }
    Ok(value)
}

/// A secret string of a document, copied out into a zeroizing value.
struct Sensitive(Zeroizing<String>);

impl<'de> Deserialize<'de> for Sensitive {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Text;
        impl Visitor<'_> for Text {
            type Value = Sensitive;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Sensitive, E> {
                Ok(Sensitive(Zeroizing::new(value.to_owned())))
            }
        }
        deserializer.deserialize_str(Text)
    }
}

/// A key that is present is never `null`.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UriDocument {
    uri: String,
    #[serde(rename = "match", default)]
    rule: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    name: String,
    #[serde(default, deserialize_with = "present")]
    username: Option<String>,
    #[serde(default, deserialize_with = "present")]
    folder: Option<String>,
    #[serde(default, deserialize_with = "present")]
    password: Option<Sensitive>,
    #[serde(default, deserialize_with = "present")]
    generate: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    totp: Option<Sensitive>,
    #[serde(default, deserialize_with = "present")]
    notes: Option<Sensitive>,
    #[serde(default, deserialize_with = "present")]
    uris: Option<Vec<UriDocument>>,
}

/// The rule of a name of the table of `cli-surface.md` section 3.19. `regex` is not accepted.
fn rule(name: &str) -> Option<DefaultMatch> {
    match name {
        "domain" => Some(DefaultMatch::Domain),
        "host" => Some(DefaultMatch::Host),
        "starts_with" => Some(DefaultMatch::StartsWith),
        "exact" => Some(DefaultMatch::Exact),
        "never" => Some(DefaultMatch::Never),
        _ => None,
    }
}

fn given(value: Sensitive) -> Plaintext {
    let mut inner = value.0;
    Plaintext::new(std::mem::take(&mut *inner).into_bytes())
}

/// What `item edit` was asked to change. Nothing prints.
#[derive(Default)]
pub struct EditInput {
    /// The new name.
    pub name: Option<Plaintext>,
    /// The username.
    pub username: Change<Plaintext>,
    /// The folder, by name or ID.
    pub folder: Change<String>,
    /// The password.
    pub password: Change<PasswordSource>,
    /// The TOTP secret.
    pub totp: Change<Secret>,
    /// The notes.
    pub notes: Change<Secret>,
    /// Empty the URI list before `add_uris`.
    pub clear_uris: bool,
    /// URIs to add.
    pub add_uris: Vec<UriInput>,
}

impl fmt::Debug for EditInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EditInput(..)")
    }
}

impl EditInput {
    /// Whether a field is asked on the prompt (`--password`, `--totp`, `--notes`).
    #[must_use]
    pub const fn needs_prompt(&self) -> bool {
        matches!(self.password, Change::Set(PasswordSource::Prompt))
            || matches!(self.totp, Change::Set(Secret::Prompt))
            || matches!(self.notes, Change::Set(Secret::Prompt))
    }

    const fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.username.is_keep()
            && self.folder.is_keep()
            && self.password.is_keep()
            && self.totp.is_keep()
            && self.notes.is_keep()
            && !self.clear_uris
            && self.add_uris.is_empty()
    }
}

/// The edit flags of `item edit`; the narrowing flags are the selector's, not these.
#[derive(Default)]
#[allow(clippy::struct_excessive_bools)] // one switch per flag
pub struct EditFlags {
    /// `--set-name`.
    pub set_name: Option<String>,
    /// `--set-username`.
    pub set_username: Option<String>,
    /// `--set-folder`.
    pub set_folder: Option<String>,
    /// `--add-uri`, repeated.
    pub add_uris: Vec<String>,
    /// `--clear-username`.
    pub clear_username: bool,
    /// `--clear-password`.
    pub clear_password: bool,
    /// `--clear-totp`.
    pub clear_totp: bool,
    /// `--clear-notes`.
    pub clear_notes: bool,
    /// `--clear-folder`.
    pub clear_folder: bool,
    /// `--clear-uris`.
    pub clear_uris: bool,
    /// `--password`.
    pub password: bool,
    /// `--password-stdin`.
    pub password_stdin: bool,
    /// `--generate`.
    pub generate: bool,
    /// `--totp`.
    pub totp: bool,
    /// `--totp-stdin`.
    pub totp_stdin: bool,
    /// `--notes`.
    pub notes: bool,
    /// `--notes-stdin`.
    pub notes_stdin: bool,
}

/// `set` or `clear`; the two together are refused by clap.
fn change<T>(set: Option<T>, clear: bool) -> Change<T> {
    match (set, clear) {
        (Some(value), _) => Change::Set(value),
        (None, true) => Change::Clear,
        (None, false) => Change::Keep,
    }
}

fn nothing_to_edit() -> CliError {
    CliError::usage("nothing to edit. Run: tyr item edit --help".to_owned())
}

/// The input of the edit flags.
///
/// # Errors
///
/// `usage` for an empty value or for no edit at all.
pub fn from_edit_flags(flags: EditFlags) -> Result<EditInput, CliError> {
    let password = match (flags.password, flags.password_stdin, flags.generate) {
        (true, _, _) => Some(PasswordSource::Prompt),
        (_, true, _) => Some(PasswordSource::Stdin),
        (_, _, true) => Some(PasswordSource::Generate),
        _ => None,
    };
    let line = |prompt: bool, stdin: bool| match (prompt, stdin) {
        (true, _) => Some(Secret::Prompt),
        (_, true) => Some(Secret::Stdin),
        _ => None,
    };
    let input = EditInput {
        name: flags.set_name.map(text).transpose()?,
        username: change(
            flags.set_username.map(text).transpose()?,
            flags.clear_username,
        ),
        folder: change(
            flags.set_folder.map(non_empty).transpose()?,
            flags.clear_folder,
        ),
        password: change(password, flags.clear_password),
        totp: change(line(flags.totp, flags.totp_stdin), flags.clear_totp),
        notes: change(line(flags.notes, flags.notes_stdin), flags.clear_notes),
        clear_uris: flags.clear_uris,
        add_uris: flags
            .add_uris
            .into_iter()
            .map(|uri| {
                Ok(UriInput {
                    uri: text(uri)?,
                    rule: None,
                })
            })
            .collect::<Result<_, CliError>>()?,
    };
    if input.is_empty() {
        return Err(nothing_to_edit());
    }
    Ok(input)
}

/// A key that may be `null`: absent is `None`, `null` is `Some(None)`.
#[allow(clippy::option_option)] // absent, `null` and a value are three different edits
fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::option_option)] // absent, `null` and a value are three different edits
struct EditDocument {
    #[serde(default, deserialize_with = "present")]
    name: Option<String>,
    #[serde(default, deserialize_with = "nullable")]
    username: Option<Option<String>>,
    #[serde(default, deserialize_with = "nullable")]
    folder: Option<Option<String>>,
    #[serde(default, deserialize_with = "nullable")]
    password: Option<Option<Sensitive>>,
    #[serde(default, deserialize_with = "present")]
    generate: Option<bool>,
    #[serde(default, deserialize_with = "nullable")]
    totp: Option<Option<Sensitive>>,
    #[serde(default, deserialize_with = "nullable")]
    notes: Option<Option<Sensitive>>,
    #[serde(default, deserialize_with = "nullable")]
    uris: Option<Option<de::IgnoredAny>>,
    #[serde(default, deserialize_with = "present")]
    add_uris: Option<Vec<UriDocument>>,
}

/// A key of the edit document as a change: absent keeps, `null` clears.
#[allow(clippy::option_option)] // as `nullable` reads it
fn keyed<T, U>(
    key: Option<Option<T>>,
    read: impl FnOnce(T) -> Result<U, CliError>,
) -> Result<Change<U>, CliError> {
    Ok(match key {
        None => Change::Keep,
        Some(None) => Change::Clear,
        Some(Some(value)) => Change::Set(read(value)?),
    })
}

fn uri_inputs(entries: Vec<UriDocument>) -> Result<Vec<UriInput>, CliError> {
    entries
        .into_iter()
        .map(|entry| {
            let rule = match entry.rule.as_deref() {
                None => None,
                Some(name) => Some(rule(name).ok_or_else(CliError::document_invalid)?),
            };
            Ok(UriInput {
                uri: text(entry.uri)?,
                rule,
            })
        })
        .collect()
}

/// The edit of a `--stdin-json` document.
///
/// # Errors
///
/// As [`from_document`]; also `usage` for a document with no key, a `null` `name`, or `uris` that
/// is not `null`.
pub fn from_edit_document(bytes: &[u8]) -> Result<EditInput, CliError> {
    let document: EditDocument = serde_json::from_slice(bytes).map_err(|error| {
        tracing::debug!(category = ?error.classify(), "the document is not valid");
        CliError::document_invalid()
    })?;
    let password = match (document.password, document.generate) {
        (Some(_), Some(_)) | (None, Some(false)) => return Err(CliError::document_invalid()),
        (None, Some(true)) => Change::Set(PasswordSource::Generate),
        (password, None) => keyed(password, |value| {
            validate_password(given(value)).map(PasswordSource::Given)
        })?,
    };
    let clear_uris = match document.uris {
        None => false,
        Some(None) => true,
        Some(Some(_)) => return Err(CliError::document_invalid()),
    };
    // `add_uris: []` is a key, so such a document is an edit that changes no field.
    let has_add_uris = document.add_uris.is_some();
    let input = EditInput {
        name: document.name.map(text).transpose()?,
        username: keyed(document.username, text)?,
        folder: keyed(document.folder, non_empty)?,
        password,
        totp: keyed(document.totp, |value| {
            validate_totp(given(value)).map(Secret::Given)
        })?,
        notes: keyed(document.notes, |value| {
            validate_notes(given(value)).map(Secret::Given)
        })?,
        clear_uris,
        add_uris: uri_inputs(document.add_uris.into_iter().flatten().collect())?,
    };
    if input.is_empty() && !has_add_uris {
        return Err(nothing_to_edit());
    }
    Ok(input)
}

/// Read the document whole from `reader`, into a zeroizing buffer of fixed capacity.
///
/// # Errors
///
/// `usage` when it is over [`MAX_DOCUMENT`] bytes; `internal` when stdin cannot be read.
pub fn read_document(reader: impl Read) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_DOCUMENT + 1));
    reader
        .take(MAX_DOCUMENT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            tracing::debug!(kind = ?error.kind(), "cannot read stdin");
            CliError::internal()
        })?;
    if bytes.len() > MAX_DOCUMENT {
        return Err(CliError::document_too_large());
    }
    Ok(bytes)
}

/// The input of a `--stdin-json` document.
///
/// # Errors
///
/// `usage` for a document that is not valid JSON, has an unknown or repeated key, a value of the
/// wrong type, a `null`, an empty value, `generate` with `password`, or a rule that is not in the
/// table.
pub fn from_document(bytes: &[u8]) -> Result<CreateInput, CliError> {
    let document: Document = serde_json::from_slice(bytes).map_err(|error| {
        tracing::debug!(category = ?error.classify(), "the document is not valid");
        CliError::document_invalid()
    })?;
    let Document {
        name,
        username,
        folder,
        password,
        generate,
        totp,
        notes,
        uris,
    } = document;
    let password = match (password, generate) {
        (Some(_), Some(_)) | (None, Some(false)) => return Err(CliError::document_invalid()),
        (Some(value), None) => PasswordSource::Given(validate_password(given(value))?),
        (None, Some(true)) => PasswordSource::Generate,
        (None, None) => PasswordSource::Absent,
    };
    let uris = uri_inputs(uris.into_iter().flatten().collect())?;
    Ok(CreateInput {
        name: text(name)?,
        username: username.map(text).transpose()?,
        uris,
        folder: folder.map(non_empty).transpose()?,
        password,
        totp: totp.map_or(Ok(Secret::Absent), |value| {
            validate_totp(given(value)).map(Secret::Given)
        })?,
        notes: notes.map_or(Ok(Secret::Absent), |value| {
            validate_notes(given(value)).map(Secret::Given)
        })?,
    })
}

fn checked(value: &Plaintext, limit: usize, too_long: CliError) -> Result<(), CliError> {
    if value.expose_bytes().is_empty() {
        return Err(CliError::empty_value());
    }
    if value.expose_bytes().len() > limit {
        return Err(too_long);
    }
    if value.as_utf8().is_none() {
        return Err(CliError::not_text());
    }
    Ok(())
}

/// A password: never trimmed, not empty, at most [`MAX_SECRET`] bytes, text.
///
/// # Errors
///
/// `usage`.
pub fn validate_password(value: Plaintext) -> Result<Plaintext, CliError> {
    checked(&value, MAX_SECRET, CliError::input_too_long())?;
    Ok(value)
}

/// A TOTP secret: trimmed of ASCII white space at both ends, then as a password.
///
/// # Errors
///
/// `usage`.
pub fn validate_totp(value: Plaintext) -> Result<Plaintext, CliError> {
    let trimmed = Plaintext::new(value.expose_bytes().trim_ascii().to_vec());
    drop(value);
    checked(&trimmed, MAX_SECRET, CliError::input_too_long())?;
    Ok(trimmed)
}

/// Notes: not empty, at most [`MAX_NOTES`] bytes, text.
///
/// # Errors
///
/// `usage`.
pub fn validate_notes(value: Plaintext) -> Result<Plaintext, CliError> {
    checked(&value, MAX_NOTES, CliError::notes_too_long())?;
    Ok(value)
}

/// The three secrets of an item, as asked for.
pub struct Secrets {
    /// The password.
    pub password: Option<Plaintext>,
    /// The TOTP secret, trimmed.
    pub totp: Option<Plaintext>,
    /// The notes.
    pub notes: Option<Plaintext>,
}

/// Ask for every secret not already in hand: password, TOTP secret, notes, each once.
///
/// A source is chosen per field: `stdin` for a line flag, `prompt` for a prompt flag. Nothing is
/// held under the state lock.
///
/// # Errors
///
/// The errors of the sources, `usage` for an empty or over-long value.
pub fn ask_secrets(
    input: &mut CreateInput,
    stdin: &mut impl ItemSecretInput,
    prompt: &mut impl ItemSecretInput,
    generate: impl FnOnce() -> Result<Plaintext, CliError>,
) -> Result<Secrets, CliError> {
    ask_sources(
        std::mem::replace(&mut input.password, PasswordSource::Absent),
        std::mem::replace(&mut input.totp, Secret::Absent),
        std::mem::replace(&mut input.notes, Secret::Absent),
        stdin,
        prompt,
        generate,
    )
}

/// [`ask_secrets`] over the three sources themselves, as `item create` and `item edit` share it.
///
/// # Errors
///
/// As [`ask_secrets`].
pub fn ask_sources(
    password: PasswordSource,
    totp: Secret,
    notes: Secret,
    stdin: &mut impl ItemSecretInput,
    prompt: &mut impl ItemSecretInput,
    generate: impl FnOnce() -> Result<Plaintext, CliError>,
) -> Result<Secrets, CliError> {
    let from = |error: ItemSecretError, notes: bool| from_item_secret_error(error, notes);
    let password = match password {
        PasswordSource::Absent => None,
        PasswordSource::Given(value) => Some(value),
        PasswordSource::Generate => Some(generate()?),
        PasswordSource::Prompt => Some(validate_password(
            prompt.password().map_err(|e| from(e, false))?,
        )?),
        PasswordSource::Stdin => Some(validate_password(
            stdin.password().map_err(|e| from(e, false))?,
        )?),
    };
    let totp = match totp {
        Secret::Absent => None,
        Secret::Given(value) => Some(value),
        Secret::Prompt => Some(validate_totp(
            prompt.totp_secret().map_err(|e| from(e, false))?,
        )?),
        Secret::Stdin => Some(validate_totp(
            stdin.totp_secret().map_err(|e| from(e, false))?,
        )?),
    };
    let notes = match notes {
        Secret::Absent => None,
        Secret::Given(value) => Some(value),
        Secret::Prompt => Some(validate_notes(prompt.notes().map_err(|e| from(e, true))?)?),
        Secret::Stdin => Some(validate_notes(stdin.notes().map_err(|e| from(e, true))?)?),
    };
    Ok(Secrets {
        password,
        totp,
        notes,
    })
}

impl CreateInput {
    /// Whether a field is asked on the prompt (`--password`, `--totp`, `--notes`).
    #[must_use]
    pub const fn needs_prompt(&self) -> bool {
        matches!(self.password, PasswordSource::Prompt)
            || matches!(self.totp, Secret::Prompt)
            || matches!(self.notes, Secret::Prompt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<CreateInput, CliError> {
        from_document(text.as_bytes())
    }

    #[test]
    fn a_minimal_document_has_a_name_and_nothing_else() {
        let input = parse(r#"{"name": "n"}"#).unwrap();
        assert_eq!(input.name.expose_bytes(), b"n");
        assert!(input.username.is_none() && input.uris.is_empty() && input.folder.is_none());
        assert!(matches!(input.password, PasswordSource::Absent));
        assert!(matches!(input.totp, Secret::Absent));
        assert!(matches!(input.notes, Secret::Absent));
    }

    #[test]
    fn the_rule_names_are_the_table_and_regex_is_not_accepted() {
        let rules = [
            ("domain", DefaultMatch::Domain),
            ("host", DefaultMatch::Host),
            ("starts_with", DefaultMatch::StartsWith),
            ("exact", DefaultMatch::Exact),
            ("never", DefaultMatch::Never),
        ];
        for (name, rule) in rules {
            let input = parse(&format!(
                r#"{{"name":"n","uris":[{{"uri":"u","match":"{name}"}}]}}"#
            ))
            .unwrap();
            assert_eq!(input.uris[0].rule, Some(rule), "{name}");
        }
        assert!(parse(r#"{"name":"n","uris":[{"uri":"u","match":"regex"}]}"#).is_err());
        let default =
            parse(r#"{"name":"n","uris":[{"uri":"u","match":null},{"uri":"v"}]}"#).unwrap();
        assert!(default.uris.iter().all(|uri| uri.rule.is_none()));
    }

    #[test]
    fn secrets_are_validated_like_a_line() {
        // The TOTP secret is trimmed, the password is not.
        let input = parse(r#"{"name":"n","password":" p ","totp":" \tJBSW \n"}"#).unwrap();
        assert!(matches!(
            &input.password,
            PasswordSource::Given(p) if p.expose_bytes() == b" p "
        ));
        assert!(matches!(
            &input.totp,
            Secret::Given(t) if t.expose_bytes() == b"JBSW"
        ));
        assert!(parse(r#"{"name":"n","password":""}"#).is_err());
        assert!(parse(r#"{"name":"n","totp":" "}"#).is_err());
        let long = "x".repeat(MAX_SECRET + 1);
        assert!(parse(&format!(r#"{{"name":"n","password":"{long}"}}"#)).is_err());
        let notes = "n".repeat(MAX_NOTES);
        assert!(parse(&format!(r#"{{"name":"n","notes":"{notes}"}}"#)).is_ok());
        assert!(parse(&format!(r#"{{"name":"n","notes":"{notes}n"}}"#)).is_err());
    }

    #[test]
    fn the_document_is_read_up_to_its_limit() {
        let exact = vec![b' '; MAX_DOCUMENT];
        assert_eq!(read_document(exact.as_slice()).unwrap().len(), MAX_DOCUMENT);
        let over = vec![b' '; MAX_DOCUMENT + 1];
        assert!(read_document(over.as_slice()).is_err());
    }

    struct Source(&'static str);

    impl ItemSecretInput for Source {
        fn password(&mut self) -> Result<Plaintext, ItemSecretError> {
            Ok(Plaintext::new(self.0.as_bytes().to_vec()))
        }
        fn totp_secret(&mut self) -> Result<Plaintext, ItemSecretError> {
            self.password()
        }
        fn notes(&mut self) -> Result<Plaintext, ItemSecretError> {
            self.password()
        }
    }

    fn flags() -> Flags {
        Flags {
            name: Some("n".to_owned()),
            ..Flags::default()
        }
    }

    #[test]
    fn each_secret_is_asked_from_its_own_source_in_order_and_nothing_else_is_asked() {
        let mut input = from_flags(Flags {
            password: true,
            totp_stdin: true,
            notes: true,
            ..flags()
        })
        .unwrap();
        assert!(input.needs_prompt());
        let secrets = ask_secrets(
            &mut input,
            &mut Source(" JBSW \n"),
            &mut Source("typed"),
            || panic!("nothing is generated"),
        )
        .unwrap();
        assert_eq!(secrets.password.unwrap().expose_bytes(), b"typed");
        assert_eq!(secrets.totp.unwrap().expose_bytes(), b"JBSW");
        assert_eq!(secrets.notes.unwrap().expose_bytes(), b"typed");

        let mut input = from_flags(flags()).unwrap();
        assert!(!input.needs_prompt());
        let secrets = ask_secrets(&mut input, &mut Source("x"), &mut Source("x"), || {
            panic!("nothing is generated")
        })
        .unwrap();
        assert!(secrets.password.is_none() && secrets.totp.is_none() && secrets.notes.is_none());
    }

    #[test]
    fn generate_makes_the_password_without_asking() {
        let mut input = from_flags(Flags {
            generate: true,
            ..flags()
        })
        .unwrap();
        let secrets = ask_secrets(&mut input, &mut Source("x"), &mut Source("x"), || {
            Ok(Plaintext::new(b"generated".to_vec()))
        })
        .unwrap();
        assert_eq!(secrets.password.unwrap().expose_bytes(), b"generated");
    }

    #[test]
    fn a_secret_that_is_empty_or_too_long_is_a_usage_error() {
        let mut input = from_flags(Flags {
            password_stdin: true,
            ..flags()
        })
        .unwrap();
        assert!(
            ask_secrets(
                &mut input,
                &mut Source(""),
                &mut Source(""),
                || unreachable!()
            )
            .is_err()
        );
    }

    #[test]
    fn debug_prints_nothing() {
        let input = from_flags(flags()).unwrap();
        assert_eq!(format!("{input:?}"), "CreateInput(..)");
    }
}
