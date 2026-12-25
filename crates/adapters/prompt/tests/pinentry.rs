//! The pinentry prompt against a scripted fake program (`fixtures/fake-pinentry.sh`), which
//! records its argv, its environment and every line it received. Synthetic values only
//! (`TM-LEAK-7`).

use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};

use tyr_prompt::{CredentialPrompt, PromptError};
use tyr_prompt::{Pinentry, PinentryOptions};

const SCRIPT: &str = include_str!("fixtures/fake-pinentry.sh");

fn scratch() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tyr-pinentry-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    dir
}

/// The fake, written once (a script rewritten while another test starts a process can fail with
/// "text file busy").
fn fake() -> &'static Path {
    static FAKE: OnceLock<PathBuf> = OnceLock::new();
    FAKE.get_or_init(|| {
        let bin = scratch().join("bin");
        fs::DirBuilder::new().mode(0o755).create(&bin).unwrap();
        let path = bin.join("fake-pinentry");
        fs::write(&path, SCRIPT).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    })
}

struct Case {
    records: PathBuf,
}

impl Case {
    fn new() -> Self {
        Self { records: scratch() }
    }

    fn pinentry(&self, scenario: &str) -> Pinentry {
        self.pinentry_at(fake(), scenario)
    }

    fn pinentry_at(&self, program: &Path, scenario: &str) -> Pinentry {
        Pinentry::new(
            program.to_owned(),
            vec![
                self.records.to_string_lossy().into_owned(),
                scenario.to_owned(),
                "--timeout".to_owned(),
                "30".to_owned(),
            ],
            PinentryOptions::default(),
        )
    }

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.records.join(name)).unwrap_or_default()
    }

    fn runs(&self) -> usize {
        (1..1000)
            .take_while(|n| self.records.join(format!("pid.{n}")).exists())
            .count()
    }

    /// The child of run `n` is gone: not running, and not a zombie.
    fn reaped(&self, n: usize) -> bool {
        let pid: i32 = self.read(&format!("pid.{n}")).trim().parse().unwrap();
        !Path::new(&format!("/proc/{pid}")).exists()
    }
}

fn password(case: &Case, scenario: &str) -> Result<Vec<u8>, PromptError> {
    case.pinentry(scenario)
        .master_password()
        .map(|password| password.expose_bytes().to_vec())
}

#[test]
fn the_master_password_is_asked_through_the_program_and_the_child_is_reaped() {
    let case = Case::new();
    assert_eq!(password(&case, "value").unwrap(), b"example-secret");
    let sent = case.read("in.1");
    assert!(sent.contains("SETTITLE tyr\n"));
    assert!(sent.contains("SETPROMPT Master password (default):\n"));
    assert!(sent.ends_with("GETPIN\nBYE\n"));
    assert!(!sent.contains("SETKEYINFO"));
    assert!(case.reaped(1));
}

#[test]
fn argv_is_the_program_and_its_arguments_and_the_environment_is_inherited() {
    let case = Case::new();
    password(&case, "value").unwrap();
    let argv = case.read("argv.1");
    let expected = format!("{}\nvalue\n--timeout\n30\n", case.records.display());
    assert_eq!(argv, expected);
    // Nothing of what was typed, and nothing of tyr, is in either channel (`TM-LEAK-4`,
    // `TM-LEAK-5`); the environment is the caller's own.
    let env = case.read("env.1");
    assert!(!argv.contains("example-secret") && !env.contains("example-secret"));
    assert!(env.lines().any(|line| line.starts_with("PATH=")));
    assert_eq!(
        env.lines().filter(|l| l.starts_with("TYR_")).count(),
        std::env::vars()
            .filter(|(k, _)| k.starts_with("TYR_"))
            .count()
    );
}

#[test]
fn the_code_has_its_own_dialog_text_and_a_retry_carries_the_error_line() {
    let case = Case::new();
    let mut pinentry = case.pinentry("code");
    assert_eq!(pinentry.totp_code().unwrap().expose_str(), "123456");
    assert!(
        case.read("in.1")
            .contains("SETPROMPT Two-factor code (default):\n")
    );
    assert!(!case.read("in.1").contains("SETERROR"));
    let mut pinentry = case.pinentry("value");
    pinentry.retry(2, 3);
    pinentry.master_password().unwrap();
    assert!(
        case.read("in.2")
            .contains("SETERROR Wrong master password (attempt 2 of 3)\n")
    );
    // The note is used once.
    pinentry.master_password().unwrap();
    assert!(!case.read("in.3").contains("SETERROR"));
    assert_eq!(case.runs(), 3);
}

#[test]
fn the_options_are_sent_when_present() {
    let case = Case::new();
    let mut pinentry = Pinentry::new(
        fake().to_owned(),
        vec![
            case.records.to_string_lossy().into_owned(),
            "value".to_owned(),
        ],
        PinentryOptions {
            ttyname: Some("/dev/tty".to_owned()),
            ttytype: Some("xterm".to_owned()),
            lc_ctype: Some("en_US.UTF-8".to_owned()),
            lc_messages: Some("en_US.UTF-8".to_owned()),
        },
    );
    pinentry.master_password().unwrap();
    let sent = case.read("in.1");
    assert!(sent.starts_with(
        "OPTION ttyname=/dev/tty\nOPTION ttytype=xterm\nOPTION lc-ctype=en_US.UTF-8\n\
         OPTION lc-messages=en_US.UTF-8\nSETTITLE tyr\n"
    ));
}

#[test]
fn the_dialogue_outcomes_map_to_prompt_errors() {
    let case = Case::new();
    assert_eq!(password(&case, "escapes").unwrap(), b"a%b\r\nc");
    assert_eq!(password(&case, "split").unwrap(), b"part-one-part-two");
    assert_eq!(password(&case, "empty").unwrap(), b"");
    assert_eq!(password(&case, "cancel"), Err(PromptError::Cancelled));
    assert_eq!(password(&case, "oversize"), Err(PromptError::TooLong));
    for scenario in ["timeout", "garbage", "exit-early", "exit-after-getpin"] {
        assert_eq!(
            password(&case, scenario),
            Err(PromptError::PinentryFailed),
            "{scenario}"
        );
    }
    // No child is left behind on any path, a zombie included.
    for n in 1..=case.runs() {
        assert!(case.reaped(n), "run {n}");
    }
}

#[test]
fn the_email_is_never_asked_through_pinentry() {
    let case = Case::new();
    assert_eq!(
        case.pinentry("value").email(),
        Err(PromptError::Unavailable)
    );
    assert_eq!(case.runs(), 0);
}

#[test]
fn a_missing_or_unsafe_program_starts_nothing() {
    let case = Case::new();
    let missing = case.records.join("absent");
    assert_eq!(
        case.pinentry_at(&missing, "value").master_password().err(),
        Some(PromptError::PinentryFailed)
    );
    let directory = scratch();
    assert_eq!(
        case.pinentry_at(&directory, "value")
            .master_password()
            .err(),
        Some(PromptError::PinentryFailed)
    );
    // A copy that others may write, in a directory that others may write.
    let unsafe_dir = scratch().join("bin");
    fs::DirBuilder::new()
        .mode(0o755)
        .create(&unsafe_dir)
        .unwrap();
    let copy = unsafe_dir.join("fake");
    fs::write(&copy, SCRIPT).unwrap();
    fs::set_permissions(&copy, fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(
        case.pinentry_at(&copy, "value").master_password().err(),
        Some(PromptError::PinentryUnsafe)
    );
    fs::set_permissions(&copy, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o775)).unwrap();
    assert_eq!(
        case.pinentry_at(&copy, "value").master_password().err(),
        Some(PromptError::PinentryUnsafe)
    );
    // Not executable.
    fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&copy, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        case.pinentry_at(&copy, "value").master_password().err(),
        Some(PromptError::PinentryUnsafe)
    );
    assert_eq!(case.runs(), 0);
}

#[test]
fn a_link_is_resolved_and_the_target_is_what_is_checked() {
    let case = Case::new();
    let links = scratch();
    let link = links.join("pinentry");
    symlink(fake(), &link).unwrap();
    assert_eq!(
        case.pinentry_at(&link, "value")
            .master_password()
            .unwrap()
            .expose_bytes(),
        b"example-secret"
    );
    // A link in a safe place to a program in an unsafe directory is unsafe.
    let unsafe_dir = scratch().join("bin");
    fs::DirBuilder::new()
        .mode(0o755)
        .create(&unsafe_dir)
        .unwrap();
    let copy = unsafe_dir.join("fake");
    fs::write(&copy, SCRIPT).unwrap();
    fs::set_permissions(&copy, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o777)).unwrap();
    let bad = links.join("bad");
    symlink(&copy, &bad).unwrap();
    assert_eq!(
        case.pinentry_at(&bad, "value").master_password().err(),
        Some(PromptError::PinentryUnsafe)
    );
}
