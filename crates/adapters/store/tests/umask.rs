//! The umask is process-wide, so what depends on it has a test binary of its own.

use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

use tyr_identity::LocalState;
use tyr_identity_domain::{Account, DeviceId, Email, ServerUrl};
use tyr_store::StateDir;

#[test]
fn a_named_profile_is_created_0700_whatever_the_umask() {
    let parent = std::env::temp_dir().join(format!("tyr-store-umask-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&parent).unwrap();
    let path = parent.join("tyr");
    let account = Account {
        server: ServerUrl::parse("https://vault.example.test").unwrap(),
        email: Email::parse("user@example.test").unwrap(),
        device_id: DeviceId::parse("0a1b2c3d-0000-4000-8000-0123456789ab").unwrap(),
        ca_file: None,
    };

    let old = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o277));
    let saved = StateDir::at(path.clone())
        .profile("work")
        .save_account(&account);
    rustix::process::umask(old);
    saved.unwrap();

    for dir in ["", "profiles", "profiles/work"] {
        let mode = fs::metadata(path.join(dir)).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "{dir}");
    }
    fs::remove_dir_all(parent).unwrap();
}
