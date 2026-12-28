//! `lock`, of one profile or of all, which waits for no worker longer than a second
//! (`ipc-contract.md` section 6.10, `TM-MEM-14`). `profiles` and `sign-out` with `all` are #269's.

use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinSet;
use tyr_ipc::{Expect, Outcome, decode_response};

use crate::link::{Greeting, Link};
use crate::table::{Phase, Slot, Table};

/// How long a worker has to answer a `lock`.
const LOCK_BOUND: Duration = Duration::from_secs(1);

/// What each worker is sent: it answers for its own profile.
const LOCK: &[u8] = br#"{"id":1,"type":"lock","all":true}"#;

/// Lock the worker of `slot`: once this returns, it holds no key or a `SIGKILL` was sent to it.
/// A profile with no running worker holds none, and nothing is started.
pub async fn lock(slot: Arc<Slot>) {
    let deaths = {
        let status = slot.status.borrow();
        if !matches!(status.phase, Phase::Starting | Phase::Running(_)) {
            return;
        }
        status.deaths
    };
    let answered = tokio::time::timeout(LOCK_BOUND, async {
        let Greeting::Same(mut link) = Link::open(&slot.path, deaths).await? else {
            slot.refuse();
            return Ok(false);
        };
        link.send(LOCK).await?;
        link.read().await?;
        Ok::<_, std::io::Error>(is_ok(link.line()))
    })
    .await;
    // Anything but `ok` in time: a dead process holds no key.
    if !matches!(answered, Ok(Ok(true))) && slot.status.borrow().deaths == deaths {
        slot.kill();
        tracing::warn!(profile = %slot.name, "the worker did not lock in time and was killed");
    }
}

/// Whether the line is an `ok`.
fn is_ok(line: &[u8]) -> bool {
    matches!(
        decode_response(line, Expect::Empty),
        Ok(response) if matches!(response.outcome, Outcome::Ok(_))
    )
}

/// Lock every worker, all at once.
pub async fn lock_all(table: &Table) {
    let mut all = JoinSet::new();
    for slot in table.all() {
        all.spawn(lock(slot));
    }
    while let Some(joined) = all.join_next().await {
        // A lock that panicked left its worker unknown: every one is killed.
        if let Err(error) = joined {
            tracing::warn!(%error, "a lock did not finish");
            table.all().iter().for_each(|slot| slot.kill());
        }
    }
}
