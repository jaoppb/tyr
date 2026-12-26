//! The server of one profile on a listener made elsewhere (`ipc-contract.md` section 11).

mod common;

use std::fs::File;
use std::os::unix::net::UnixListener;

use common::scripted::{Scripted, World, bounded, paused};
use common::{keyring, scratch};
use tyr_agent_server::{MAX_PROFILES, Timings, bind, inherited};

/// One key slot, so one slot's pages are all there is to protect (`TM-MEM-9`).
#[test]
fn a_worker_has_one_key_slot() {
    paused(async {
        let dir = scratch();
        let listener = UnixListener::bind(dir.join("0.sock")).unwrap();
        let kdf = File::create(dir.join("kdf")).unwrap();
        let world = || Scripted::of([("work", World::named("work", true))]);
        let worker = bounded(inherited(
            listener,
            "work",
            keyring(),
            world(),
            Timings::off(),
            kdf,
        ))
        .await
        .unwrap();
        assert_eq!(worker.with_key_memory(<[_]>::len), 1);

        let one_agent = bounded(bind(
            &dir.join("agent.sock"),
            keyring(),
            world(),
            Timings::off(),
        ))
        .await
        .unwrap();
        assert_eq!(one_agent.with_key_memory(<[_]>::len), MAX_PROFILES);
    });
}
