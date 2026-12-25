//! The configuration file on a scratch directory. Synthetic values only (`TM-LEAK-7`).

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use tyr_config::{
    AgentKey, ConfigError, EntryKind, Key, Loaded, Source, Target, Value, holder_readable, load,
    readable, resolve_path, set, set_values, unset, writable,
};

fn scratch() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tyr-config-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    dir
}

/// A scratch `tyr` directory (mode 0755, as under a normal `~/.config`) and the file path in it.
fn place() -> (PathBuf, PathBuf) {
    let dir = scratch().join("tyr");
    fs::DirBuilder::new().mode(0o755).create(&dir).unwrap();
    let path = dir.join("config.toml");
    (dir, path)
}

fn write_file(path: &Path, text: &str, mode: u32) {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn the_path_follows_xdg_then_home_and_ignores_empty_or_relative_values() {
    let os = |s: &str| Some(OsStr::new(s).to_owned());
    let path = |x: Option<std::ffi::OsString>, h: Option<std::ffi::OsString>| {
        resolve_path(x.as_deref(), h.as_deref())
    };
    assert_eq!(
        path(os("/x"), os("/h")),
        Some(PathBuf::from("/x/tyr/config.toml"))
    );
    assert_eq!(
        path(None, os("/h")),
        Some(PathBuf::from("/h/.config/tyr/config.toml"))
    );
    assert_eq!(
        path(os(""), os("/h")),
        Some(PathBuf::from("/h/.config/tyr/config.toml"))
    );
    assert_eq!(
        path(os("rel"), os("/h")),
        Some(PathBuf::from("/h/.config/tyr/config.toml"))
    );
    assert_eq!(path(os("rel"), os("rel")), None);
    assert_eq!(path(None, None), None);
}

#[test]
fn the_read_rule_truth_table() {
    use EntryKind::{Directory, File, Other};
    let user = 1000;
    // Owner: the user and root pass, another user fails.
    assert!(readable(File, File, user, 0o644, user));
    assert!(readable(File, File, 0, 0o644, user));
    assert!(!readable(File, File, 1234, 0o644, user));
    // Write bits of group and other fail; read bits do not.
    for mode in [0o620, 0o602, 0o666, 0o664, 0o646] {
        assert!(!readable(File, File, user, mode, user), "{mode:o}");
    }
    for mode in [0o600, 0o640, 0o604, 0o444, 0o755 & !0o022] {
        assert!(readable(File, File, user, mode, user), "{mode:o}");
    }
    // Kinds.
    assert!(readable(Directory, Directory, user, 0o755, user));
    assert!(!readable(Directory, File, user, 0o755, user));
    assert!(!readable(Other, File, user, 0o644, user));
    assert!(!readable(File, Directory, user, 0o644, user));
}

#[test]
fn the_write_rule_refuses_root_as_the_owner() {
    use EntryKind::File;
    let user = 1000;
    assert!(writable(File, File, user, 0o644, user));
    assert!(!writable(File, File, 0, 0o644, user));
    assert!(!writable(File, File, user, 0o664, user));
}

#[test]
fn an_absent_directory_or_file_is_the_defaults() {
    let (dir, path) = place();
    let empty = load(&path).unwrap();
    assert_eq!(empty, Loaded::default());
    assert!(!empty.exists);
    let missing = scratch().join("nowhere").join("config.toml");
    assert_eq!(load(&missing).unwrap(), Loaded::default());
    drop(dir);
}

#[test]
fn a_valid_file_is_read_and_unknown_keys_are_reported_not_rejected() {
    let (_, path) = place();
    write_file(
        &path,
        "# mine\n[cli]\nlog_level = \"debug\"\nfuture = 1\n\n[picker]\nstyle = \"x\"\n\n[x]\n",
        0o644,
    );
    let loaded = load(&path).unwrap();
    assert!(loaded.exists);
    assert_eq!(loaded.values.get(&Key::CliLogLevel).unwrap(), "debug");
    assert_eq!(loaded.unknown, ["cli.future", "picker", "x"]);
}

#[test]
fn a_dotted_key_and_an_inline_table_are_the_same_key() {
    let (_, path) = place();
    write_file(&path, "cli.log_level = \"info\"\n", 0o600);
    assert_eq!(load(&path).unwrap().values[&Key::CliLogLevel], "info");
    write_file(&path, "cli = { log_level = \"trace\" }\n", 0o600);
    assert_eq!(load(&path).unwrap().values[&Key::CliLogLevel], "trace");
}

#[test]
fn invalid_content_is_invalid() {
    let (_, path) = place();
    let long = format!("# {}\n", "x".repeat(70 * 1024));
    let cases: [&[u8]; 7] = [
        b"[cli\nlog_level = 1",
        b"[cli]\nlog_level = 3\n",
        b"[cli]\nlog_level = \"loud\"\n",
        b"[cli]\nlog_level = [\"warn\"]\n",
        b"cli = \"warn\"\n",
        b"\xff\xfe",
        long.as_bytes(),
    ];
    for bytes in cases {
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(load(&path), Err(ConfigError::Invalid), "{bytes:?}");
    }
}

#[test]
fn an_unsafe_file_or_directory_is_unsafe() {
    let (dir, path) = place();
    write_file(&path, "", 0o666);
    assert_eq!(load(&path), Err(ConfigError::Unsafe));
    write_file(&path, "", 0o620);
    assert_eq!(load(&path), Err(ConfigError::Unsafe));
    write_file(&path, "", 0o644);
    assert!(load(&path).is_ok());
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o775)).unwrap();
    assert_eq!(load(&path), Err(ConfigError::Unsafe));
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    // A directory in place of the file.
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert_eq!(load(&path), Err(ConfigError::Unsafe));
}

#[test]
fn a_symbolic_link_is_followed_when_reading() {
    let (dir, path) = place();
    let target = scratch().join("managed.toml");
    write_file(&target, "[cli]\nlog_level = \"error\"\n", 0o444);
    symlink(&target, &path).unwrap();
    assert_eq!(load(&path).unwrap().values[&Key::CliLogLevel], "error");
    // The target is checked, not the link.
    fs::set_permissions(&target, fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(load(&path), Err(ConfigError::Unsafe));
    // A linked directory is followed too.
    fs::remove_file(&path).unwrap();
    let real = scratch().join("real");
    fs::DirBuilder::new().mode(0o755).create(&real).unwrap();
    write_file(
        &real.join("config.toml"),
        "[cli]\nlog_level = \"info\"\n",
        0o600,
    );
    let linked = scratch().join("tyr");
    symlink(&real, &linked).unwrap();
    assert_eq!(
        load(&linked.join("config.toml")).unwrap().values[&Key::CliLogLevel],
        "info"
    );
    drop(dir);
}

#[test]
fn the_effective_value_is_env_then_file_then_default() {
    let (_, path) = place();
    let none = load(&path).unwrap();
    let e = none.effective(Key::CliLogLevel, None);
    assert_eq!(
        (e.value.as_text().unwrap(), e.source),
        ("warn", Source::Default)
    );
    write_file(&path, "[cli]\nlog_level = \"info\"\n", 0o600);
    let file = load(&path).unwrap();
    let e = file.effective(Key::CliLogLevel, None);
    assert_eq!(
        (e.value.as_text().unwrap(), e.source),
        ("info", Source::File)
    );
    let e = file.effective(Key::CliLogLevel, Some("debug"));
    assert_eq!(
        (e.value.as_text().unwrap(), e.source),
        ("debug", Source::Env)
    );
    // An invalid environment value does not win.
    let e = file.effective(Key::CliLogLevel, Some("loud"));
    assert_eq!(
        (e.value.as_text().unwrap(), e.source),
        ("info", Source::File)
    );
}

#[test]
fn set_creates_the_directory_0700_and_the_file_0600_under_a_loose_umask() {
    let base = scratch();
    let dir = base.join("tyr");
    let path = dir.join("config.toml");
    // The modes are exact because tyr sets them itself, whatever the umask.
    let old = rustix::process::umask(rustix::fs::Mode::empty());
    let result = set(&path, Key::CliLogLevel, "debug");
    rustix::process::umask(old);
    result.unwrap();
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&path), 0o600);
    assert_eq!(load(&path).unwrap().values[&Key::CliLogLevel], "debug");
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "[cli]\nlog_level = \"debug\"\n"
    );
}

#[test]
fn set_and_unset_keep_comments_order_unknown_keys_and_the_mode() {
    let (dir, path) = place();
    let text = "# top comment\n[other]\nkeep = true # inline\n\n[cli]\n# why\nlog_level = \"warn\" # trailing\nfuture = 2\n";
    write_file(&path, text, 0o644);
    set(&path, Key::CliLogLevel, "trace").unwrap();
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        text.replace("\"warn\"", "\"trace\"")
    );
    assert_eq!(mode(&path), 0o644);
    unset(&path, Key::CliLogLevel).unwrap();
    let after = fs::read_to_string(&path).unwrap();
    assert!(after.contains("# top comment") && after.contains("keep = true # inline"));
    // The comment above a removed key goes with it; everything else stays.
    assert!(!after.contains("# why") && after.contains("future = 2"));
    assert!(!after.contains("log_level"));
    assert!(after.contains("[cli]"), "the table is kept");
    // No temporary file is left behind.
    let names: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, ["config.toml"]);
}

#[test]
fn unset_of_an_absent_key_or_file_writes_nothing() {
    let (dir, path) = place();
    unset(&path, Key::CliLogLevel).unwrap();
    assert!(!path.exists());
    write_file(&path, "# nothing\n", 0o644);
    unset(&path, Key::CliLogLevel).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), "# nothing\n");
    let nowhere = scratch().join("nowhere").join("config.toml");
    unset(&nowhere, Key::CliLogLevel).unwrap();
    assert!(!nowhere.parent().unwrap().exists());
    drop(dir);
}

#[test]
fn writing_refuses_a_link_another_owner_mode_or_an_invalid_file() {
    let (dir, path) = place();
    // A symbolic link at the file.
    let target = scratch().join("managed.toml");
    write_file(&target, "[cli]\nlog_level = \"error\"\n", 0o600);
    symlink(&target, &path).unwrap();
    assert_eq!(
        set(&path, Key::CliLogLevel, "info"),
        Err(ConfigError::Unsafe)
    );
    assert_eq!(unset(&path, Key::CliLogLevel), Err(ConfigError::Unsafe));
    assert_eq!(
        fs::read_to_string(&target).unwrap(),
        "[cli]\nlog_level = \"error\"\n"
    );
    assert!(
        fs::symlink_metadata(&path)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    fs::remove_file(&path).unwrap();
    // A group-writable file, and a group-writable directory.
    write_file(&path, "", 0o664);
    assert_eq!(
        set(&path, Key::CliLogLevel, "info"),
        Err(ConfigError::Unsafe)
    );
    write_file(&path, "", 0o644);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o775)).unwrap();
    assert_eq!(
        set(&path, Key::CliLogLevel, "info"),
        Err(ConfigError::Unsafe)
    );
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    // A linked directory.
    let linked = scratch().join("tyr");
    symlink(&dir, &linked).unwrap();
    assert_eq!(
        set(&linked.join("config.toml"), Key::CliLogLevel, "info"),
        Err(ConfigError::Unsafe)
    );
    // An invalid file is never rewritten.
    write_file(&path, "[cli\nbroken", 0o600);
    assert_eq!(
        set(&path, Key::CliLogLevel, "info"),
        Err(ConfigError::Invalid)
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), "[cli\nbroken");
    write_file(&path, "[cli]\nlog_level = \"loud\"\n", 0o600);
    assert_eq!(
        set(&path, Key::CliLogLevel, "info"),
        Err(ConfigError::Invalid)
    );
    assert_eq!(unset(&path, Key::CliLogLevel), Err(ConfigError::Invalid));
}

#[test]
fn a_failed_write_leaves_the_old_file_and_no_temporary_file() {
    let (dir, path) = place();
    write_file(&path, "[cli]\nlog_level = \"warn\"\n", 0o600);
    // The directory cannot be written: the temporary file cannot be created.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
    let result = set(&path, Key::CliLogLevel, "info");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    if rustix_is_root() {
        return; // root ignores the mode; the case cannot be produced
    }
    assert_eq!(result, Err(ConfigError::Io));
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "[cli]\nlog_level = \"warn\"\n"
    );
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
}

fn rustix_is_root() -> bool {
    fs::metadata("/proc/self").is_ok_and(|m| std::os::unix::fs::MetadataExt::uid(&m) == 0)
}

#[test]
fn errors_carry_no_path_and_no_value() {
    for error in [ConfigError::Unsafe, ConfigError::Invalid, ConfigError::Io] {
        let text = format!("{error} {error:?}");
        assert!(!text.contains('/') && !text.contains("tyr-config-"));
    }
}

fn words(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

#[test]
fn the_pinentry_keys_are_read_written_and_defaulted() {
    let (_, path) = place();
    let loaded = load(&path).unwrap();
    let program = loaded.effective(Key::PinentryProgram, None);
    assert_eq!(
        (program.value, program.source),
        (Value::Text(String::new()), Source::Default)
    );
    let args = loaded.effective(Key::PinentryArgs, None);
    assert_eq!(
        (args.value, args.source),
        (Value::List(Vec::new()), Source::Default)
    );
    set(&path, Key::PinentryProgram, "/usr/bin/pinentry").unwrap();
    set_values(
        &path,
        Key::PinentryArgs,
        &words(&["--timeout", "30", "a b"]),
    )
    .unwrap();
    let loaded = load(&path).unwrap();
    assert_eq!(loaded.values[&Key::PinentryProgram], "/usr/bin/pinentry");
    assert_eq!(
        loaded.values[&Key::PinentryArgs],
        Value::List(words(&["--timeout", "30", "a b"]))
    );
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "[pinentry]\nprogram = \"/usr/bin/pinentry\"\nargs = [\"--timeout\", \"30\", \"a b\"]\n"
    );
    unset(&path, Key::PinentryArgs).unwrap();
    assert!(!load(&path).unwrap().values.contains_key(&Key::PinentryArgs));
}

#[test]
fn the_pinentry_value_rules_hold_on_read_and_on_the_key() {
    assert!(Key::PinentryProgram.accepts("/usr/bin/pinentry"));
    assert!(!Key::PinentryProgram.accepts("pinentry"));
    assert!(!Key::PinentryProgram.accepts("./pinentry"));
    assert!(!Key::PinentryProgram.accepts(""));
    assert!(!Key::PinentryProgram.accepts("/usr/bin/pin\0entry"));
    assert!(!Key::PinentryProgram.accepts_values(&words(&["/a", "/b"])));
    assert!(Key::PinentryArgs.accepts_values(&[]));
    assert!(Key::PinentryArgs.accepts_values(&words(&["-x"])));
    assert!(!Key::PinentryArgs.accepts_values(&words(&["a\0b"])));
    let thirty_three = vec!["x".to_owned(); 33];
    assert!(!Key::PinentryArgs.accepts_values(&thirty_three));
    assert!(Key::PinentryArgs.accepts_values(&thirty_three[..32]));
    let (_, path) = place();
    for bad in [
        "[pinentry]\nprogram = \"pinentry\"\n",
        "[pinentry]\nprogram = 3\n",
        "[pinentry]\nargs = \"--x\"\n",
        "[pinentry]\nargs = [1]\n",
        "pinentry = 1\n",
    ] {
        write_file(&path, bad, 0o600);
        assert_eq!(load(&path), Err(ConfigError::Invalid), "{bad}");
    }
}

#[test]
fn the_holder_of_a_link_target_must_be_owned_by_user_or_root_and_closed_to_others() {
    use EntryKind::{Directory, File};
    let user = 1000;
    let table = [
        // (kind, owner, mode, holds)
        (Directory, user, 0o755, true),
        (Directory, 0, 0o755, true),
        (Directory, user, 0o700, true),
        (Directory, 4242, 0o755, false),
        (Directory, user, 0o775, false),
        (Directory, user, 0o757, false),
        (Directory, user, 0o722, false),
        (Directory, 0, 0o777, false),
        // Sticky: others cannot remove or rename what they do not own (`/nix/store`).
        (Directory, 0, 0o1775, true),
        (Directory, 4242, 0o1777, false),
        (File, user, 0o755, false),
    ];
    for (kind, owner, mode, holds) in table {
        assert_eq!(
            holder_readable(kind, owner, mode, user),
            holds,
            "{kind:?} {owner} {mode:o}"
        );
    }
}

#[test]
fn a_link_into_a_directory_others_can_write_is_unsafe_on_read() {
    // The file is a link.
    let (dir, path) = place();
    let holder = scratch().join("holder");
    fs::DirBuilder::new().mode(0o755).create(&holder).unwrap();
    let target = holder.join("real.toml");
    write_file(&target, "[cli]\nlog_level = \"info\"\n", 0o600);
    symlink(&target, &path).unwrap();
    assert!(load(&path).is_ok());
    fs::set_permissions(&holder, fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(load(&path), Err(ConfigError::Unsafe));
    assert_eq!(unset(&path, Key::CliLogLevel), Err(ConfigError::Unsafe));
    // The sticky bit closes the swap: others cannot replace what they do not own.
    fs::set_permissions(&holder, fs::Permissions::from_mode(0o1777)).unwrap();
    assert!(load(&path).is_ok());
    drop(dir);
}

#[test]
fn a_linked_directory_into_a_place_others_can_write_is_unsafe_on_read() {
    let base = scratch();
    let real = base.join("real");
    fs::DirBuilder::new().mode(0o755).create(&real).unwrap();
    write_file(
        &real.join("config.toml"),
        "[cli]\nlog_level = \"info\"\n",
        0o600,
    );
    let linked = base.join("tyr");
    symlink(&real, &linked).unwrap();
    assert!(load(&linked.join("config.toml")).is_ok());
    // `real` is held by `base`.
    fs::set_permissions(&base, fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(load(&linked.join("config.toml")), Err(ConfigError::Unsafe));
    fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
}

const IDLE: Key = Key::Agent(AgentKey::IdleTimeout);

#[test]
fn a_profile_overrides_the_file_key_by_key_and_says_so() {
    let (_dir, path) = place();
    write_file(
        &path,
        "[agent]\nidle_timeout = \"10m\"\n[cli]\npicker = true\n\
         [profile.work.agent]\nidle_timeout = \"5m\"\n\
         [profile.work.cli]\ndefault_uri_match = \"host\"\n",
        0o600,
    );
    let loaded = load(&path).unwrap();
    let of = |profile, key| loaded.effective_for(profile, key, None);
    assert_eq!(of(Some("work"), IDLE).value, "5m");
    assert_eq!(of(Some("work"), IDLE).source, Source::Profile);
    assert_eq!(of(None, IDLE).value, "10m");
    assert_eq!(of(Some("home"), IDLE).source, Source::File);
    assert_eq!(of(Some("work"), Key::CliPicker).source, Source::File);
    assert_eq!(of(Some("work"), Key::CliDefaultUriMatch).value, "host");
    assert_eq!(of(Some("work"), Key::CliFuzzyMatch).source, Source::Default);
    assert_eq!(Source::Profile.word(), "profile");
}

#[test]
fn a_profile_may_not_set_the_log_level_or_a_pinentry_and_unknown_keys_are_named_in_full() {
    let (_dir, path) = place();
    write_file(
        &path,
        "[profile.work]\nfoo = 1\n[profile.work.agent]\nbar = 1\n\
         [profile.work.cli]\nlog_level = \"debug\"\n[profile.work.pinentry]\nprogram = \"/x\"\n",
        0o600,
    );
    let mut unknown = load(&path).unwrap().unknown;
    unknown.sort();
    assert_eq!(
        unknown,
        [
            "profile.work.agent.bar",
            "profile.work.cli.log_level",
            "profile.work.foo",
            "profile.work.pinentry",
        ]
    );
}

#[test]
fn a_profile_table_that_would_stop_the_agent_is_invalid() {
    let nine: String = (0..9)
        .map(|n| ["[profile.p", &n.to_string(), ".agent]\n"].concat())
        .collect();
    for text in [
        "profile = 1\n",
        "[profile.\"Not A Name\"]\n",
        "[profile.work]\nagent = 1\n",
        "[profile.work.agent]\nidle_timeout = \"0s\"\n",
        // The order is checked after the fallback to the base table.
        "[agent.sync.retry]\nmax = \"1m\"\n[profile.work.agent.sync.retry]\nmin = \"2m\"\n",
        nine.as_str(),
    ] {
        let (_dir, path) = place();
        write_file(&path, text, 0o600);
        assert_eq!(load(&path), Err(ConfigError::Invalid), "{text}");
    }
}

#[test]
fn a_profile_key_is_written_and_removed_in_its_table_keeping_the_rest() {
    let (_dir, path) = place();
    write_file(
        &path,
        "# kept\n[agent]\nidle_timeout = \"10m\" # too\n",
        0o600,
    );
    let key = Target::parse("profile.work.agent.idle_timeout").unwrap();
    assert_eq!(key.name(), "profile.work.agent.idle_timeout");
    set(&path, key.clone(), "5m").unwrap();
    let text = fs::read_to_string(&path).unwrap();
    assert!(text.starts_with("# kept\n[agent]\nidle_timeout = \"10m\" # too\n"));
    assert!(
        text.contains("[profile.work.agent]\nidle_timeout = \"5m\""),
        "{text}"
    );
    unset(&path, key).unwrap();
    assert!(
        !load(&path).unwrap().profiles.contains_key("work") || {
            load(&path).unwrap().profiles["work"].is_empty()
        }
    );
    for name in [
        "profile.Work.agent.idle_timeout",
        "profile.work.cli.log_level",
        "profile.work.pinentry.program",
        "profile.work",
    ] {
        assert_eq!(Target::parse(name), None, "{name}");
    }
}

#[test]
fn an_edit_that_breaks_the_order_in_any_profile_or_adds_a_ninth_is_refused() {
    let (_dir, path) = place();
    write_file(
        &path,
        "[profile.work.agent.sync.retry]\nmin = \"30m\"\n",
        0o600,
    );
    let before = fs::read_to_string(&path).unwrap();
    let max = Key::Agent(AgentKey::SyncRetryMax);
    assert_eq!(
        set(&path, max, "1m"),
        Err(ConfigError::RetryOrder(AgentKey::SyncRetryMin))
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), before);

    let eight: String = (0..8)
        .map(|n| ["[profile.p", &n.to_string(), ".agent]\n"].concat())
        .collect();
    write_file(&path, &eight, 0o600);
    let ninth = Target::parse("profile.p9.agent.idle_timeout").unwrap();
    assert_eq!(set(&path, ninth, "5m"), Err(ConfigError::TooManyProfiles));
    assert_eq!(fs::read_to_string(&path).unwrap(), eight);
}
