//! What reaches every profile (`ipc-contract.md` sections 6.6, 6.8 and 6.10): `lock`, which waits
//! for no worker longer than a second (`TM-MEM-14`), `profiles` and `sign-out` with `all`.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinSet;
use tyr_ipc::{
    ErrorBody, ErrorCode, Expect, Id, Outcome, Payload, ProfileRow, ProfilesOk, Response,
    SignedOutOk, decode_response, ends_answer,
};
use tyr_state_dir::DEFAULT_PROFILE;

use crate::link::{Greeting, Link};
use crate::state::{Defect, State};
use crate::table::{Hold, Phase, Slot, Table};
use crate::{Launcher, answers};

/// How long a worker has to answer a `lock`.
const LOCK_BOUND: Duration = Duration::from_secs(1);
/// How long a worker has to answer `profiles`.
const PROFILES_BOUND: Duration = Duration::from_secs(1);
/// How long a worker has to answer a `sign-out`: under the 30 seconds the CLI waits.
const SIGN_OUT_BOUND: Duration = Duration::from_secs(25);

/// What each worker is sent: it answers for its own profile.
const LOCK: &[u8] = br#"{"id":1,"type":"lock","all":true}"#;
const PROFILES: &[u8] = br#"{"id":1,"type":"profiles"}"#;
const SIGN_OUT: &[u8] = br#"{"id":1,"type":"sign-out","all":true}"#;

/// What a `lock` of one worker came to.
enum Locked {
    /// It holds no key: there is no running worker.
    Idle,
    /// The worker answered.
    Answered(Outcome),
    /// It did not answer in time and was sent `SIGKILL`; the deaths of the profile before that.
    Killed(u64),
}

/// Send `request` to the worker of `slot`: once this returns, it holds no key or a `SIGKILL` was sent
/// to it. A profile with no running worker holds none, and nothing is started.
async fn lock_with(slot: &Slot, request: &[u8]) -> Locked {
    let deaths = {
        let status = slot.status.borrow();
        if !matches!(status.phase, Phase::Starting | Phase::Running(_)) {
            return Locked::Idle;
        }
        status.deaths
    };
    let answered = tokio::time::timeout(LOCK_BOUND, async {
        let Greeting::Same(mut link) = Link::open(slot, deaths).await? else {
            slot.refuse();
            return Ok(None);
        };
        link.send(request).await?;
        link.read().await?;
        Ok::<_, io::Error>(Some(
            decode_response(link.line(), Expect::Empty)
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?
                .outcome,
        ))
    })
    .await;
    match answered {
        Ok(Ok(Some(outcome @ Outcome::Ok(_)))) => Locked::Answered(outcome),
        Ok(Ok(Some(Outcome::Error(body)))) if body.code == ErrorCode::NotLoggedIn => {
            Locked::Answered(Outcome::Error(body))
        }
        // Anything else: a dead process holds no key. One that is being stopped is dying anyway.
        _ => {
            if slot.status.borrow().deaths == deaths && !slot.stopping() {
                slot.kill();
                tracing::warn!(profile = %slot.name, "the worker did not lock in time and was killed");
            }
            Locked::Killed(deaths)
        }
    }
}

/// Lock the worker of `slot`.
pub async fn lock(slot: Arc<Slot>) {
    lock_with(&slot, LOCK).await;
}

/// Lock the worker of a place that is only reserved, asked by its name, so that it says
/// `not_logged_in` until its sign-in committed. Whether the answer is `ok`.
pub async fn lock_reserved(slot: Arc<Slot>) -> bool {
    // A profile name needs no escaping.
    let request = format!(r#"{{"id":1,"type":"lock","profile":"{}"}}"#, slot.name);
    match lock_with(&slot, request.as_bytes()).await {
        Locked::Answered(Outcome::Error(_)) | Locked::Idle => false,
        Locked::Answered(Outcome::Ok(_)) | Locked::Killed(_) => true,
    }
}

/// A worker that a `lock` killed: the place it had, and the deaths of the profile before that.
#[derive(Clone, Copy)]
pub struct Killed {
    slot: u64,
    deaths: u64,
}

/// The deaths a request to the place `slot` waits to see passed, when its worker was killed. A
/// place given back and taken again under the same name is another one, with no death to wait for.
fn deaths_before(killed: &[Killed], slot: u64) -> Option<u64> {
    killed
        .iter()
        .find(|one| one.slot == slot)
        .map(|one| one.deaths)
}

/// Lock every worker, all at once. Gives those that were killed.
pub async fn lock_all(table: &Table) -> Vec<Killed> {
    let mut all = JoinSet::new();
    for slot in table.all() {
        all.spawn(async move {
            match lock_with(&slot, LOCK).await {
                Locked::Killed(deaths) => Some(Killed {
                    slot: slot.id,
                    deaths,
                }),
                Locked::Idle | Locked::Answered(_) => None,
            }
        });
    }
    let mut killed = Vec::new();
    while let Some(joined) = all.join_next().await {
        match joined {
            Ok(one) => killed.extend(one),
            // A lock that panicked left its worker unknown: every one is killed.
            Err(error) => {
                tracing::warn!(%error, "a lock did not finish");
                table.all().iter().for_each(|slot| slot.kill());
            }
        }
    }
    killed
}

/// Ask the worker of `slot`, starting a waiting one: its answer lines, or `None` when it cannot
/// give one, is of another build or dies first. The caller bounds the wait.
async fn ask(slot: &Slot, request: &[u8], expect: Expect) -> Option<Vec<Outcome>> {
    if slot.refused() {
        return None;
    }
    let mut status = slot.status.subscribe();
    let deaths = status.borrow_and_update().deaths;
    slot.wake();
    let asked = async {
        let Greeting::Same(mut link) = Link::open(slot, deaths).await? else {
            slot.refuse();
            return Err(io::Error::from(io::ErrorKind::Unsupported));
        };
        link.send(request).await?;
        let mut outcomes = Vec::new();
        loop {
            link.read().await?;
            let invalid = |_| io::Error::from(io::ErrorKind::InvalidData);
            outcomes.push(
                decode_response(link.line(), expect)
                    .map_err(invalid)?
                    .outcome,
            );
            if ends_answer(link.line()).map_err(invalid)? {
                return Ok(outcomes);
            }
            link.wipe();
        }
    };
    tokio::select! {
        biased;
        asked = asked => match asked {
            Ok(outcomes) => Some(outcomes),
            Err(error) => {
                tracing::debug!(profile = %slot.name, %error, "no worker answers");
                None
            }
        },
        _ = status.wait_for(|status| {
            status.deaths != deaths || matches!(status.phase, Phase::Refused)
        }) => None,
    }
}

/// Every place, the reserved ones held so that none is given back while it is asked.
async fn every<L: Launcher>(state: &State<L>) -> Vec<(Arc<Slot>, Option<Hold>)> {
    let mut every = Vec::new();
    for slot in state.table.all() {
        match state.hold(&slot.name).await {
            Ok(held) => every.extend(held),
            // Asked without a hold: at worst it is given back meanwhile and counts as silent.
            Err(error) => {
                tracing::warn!(%error, "a place was not held");
                every.push((slot, None));
            }
        }
    }
    every
}

/// The defect that `default` is in the error mode with, after the steps were run again. An error
/// is a defect above the profiles.
async fn repaired<L: Launcher>(state: &State<L>) -> Result<Option<ErrorBody>, ErrorBody> {
    let found = state.defect_for(DEFAULT_PROFILE).await;
    match (state.defect(), found) {
        (Some(Defect::All(error)), _) => Err(answers::state_body(error)),
        (_, found) => Ok(found.map(answers::state_body)),
    }
}

fn silent() -> ErrorBody {
    ErrorBody::new(ErrorCode::Internal, "the request failed")
}

/// The rows of one worker.
fn rows(outcomes: Vec<Outcome>) -> Result<Vec<ProfileRow>, ErrorBody> {
    let mut rows = Vec::new();
    for outcome in outcomes {
        match outcome {
            Outcome::Ok(Payload::Profiles(answer)) => rows.extend(answer.profiles),
            Outcome::Ok(_) => return Err(silent()),
            Outcome::Error(body) => return Err(body),
        }
    }
    Ok(rows)
}

/// The row of a profile whose state cannot be used and which therefore has no worker.
fn defective(name: &str, code: ErrorCode) -> ProfileRow {
    ProfileRow {
        profile: name.to_owned(),
        logged_in: None,
        server: None,
        email: None,
        state: None,
        sync_failure: None,
        sync_stopped: None,
        notifications: None,
        error: Some(code),
    }
}

/// `profiles`: every worker at once, within a second each, the rows by name. A silent worker
/// fails the request, since the list cannot be complete; nothing is killed.
pub async fn profiles<L: Launcher>(state: &State<L>, id: Id) -> Response {
    let default = match repaired(state).await {
        Ok(default) => default,
        Err(body) => return answers::failed(id, body),
    };
    let mut asked = JoinSet::new();
    for (slot, hold) in every(state).await {
        asked.spawn(async move {
            let answer =
                tokio::time::timeout(PROFILES_BOUND, ask(&slot, PROFILES, Expect::Profiles)).await;
            drop(hold);
            // A bound that passed is a silent worker.
            // arch-lint: allow(no-silent-result-drop)
            (slot.name.clone(), answer.ok().flatten())
        });
    }
    let mut answered = Vec::new();
    while let Some(joined) = asked.join_next().await {
        match joined {
            Ok(one) => answered.push(one),
            Err(error) => {
                tracing::warn!(%error, "a worker was not asked");
                return answers::internal(id);
            }
        }
    }
    answered.sort_by(|a, b| a.0.cmp(&b.0));
    let mut all = Vec::new();
    let mut failure = None;
    let mut silent_worker = false;
    for (name, answer) in answered {
        let Some(outcomes) = answer else {
            tracing::warn!(profile = %name, "the worker did not answer");
            silent_worker = true;
            continue;
        };
        match rows(outcomes) {
            Ok(rows) => all.extend(rows),
            Err(body) => failure = failure.or(Some(body)),
        }
    }
    if silent_worker {
        return answers::internal(id);
    }
    if let Some(body) = failure {
        return answers::failed(id, body);
    }
    if let Some(body) = default {
        all.push(defective(DEFAULT_PROFILE, body.code));
        all.sort_by(|a, b| a.profile.cmp(&b.profile));
    }
    let answer = ProfilesOk {
        last: true,
        profiles: all,
    };
    Response::ok(Some(id), Payload::Profiles(answer))
}

/// The sign-out of one worker: how many sessions it ended.
fn signed_out(outcomes: Option<Vec<Outcome>>) -> Result<u64, ErrorBody> {
    match outcomes.and_then(|mut outcomes| outcomes.pop()) {
        Some(Outcome::Ok(Payload::SignedOut(answer))) => Ok(answer.signed_out),
        Some(Outcome::Error(body)) if body.code == ErrorCode::NotLoggedIn => Ok(0),
        Some(Outcome::Error(body)) => Err(body),
        _ => Err(silent()),
    }
}

/// `sign-out` with `all`: every key is dropped first, then every worker is told at once, a killed
/// one once it was started again, since its files must be deleted.
pub async fn sign_out_all<L: Launcher>(state: &State<L>, id: Id) -> Response {
    let killed = lock_all(&state.table).await;
    let default = match repaired(state).await {
        Ok(default) => default,
        Err(body) => return answers::failed(id, body),
    };
    let mut asked = JoinSet::new();
    for (slot, hold) in every(state).await {
        let died = deaths_before(&killed, slot.id);
        asked.spawn(async move {
            let answer = tokio::time::timeout(SIGN_OUT_BOUND, async {
                if let Some(deaths) = died {
                    let mut status = slot.status.subscribe();
                    // A closed channel cannot happen while the slot lives.
                    // arch-lint: allow(no-silent-result-drop)
                    status.wait_for(|status| status.deaths != deaths).await.ok();
                }
                ask(&slot, SIGN_OUT, Expect::SignedOut).await
            })
            .await;
            drop(hold);
            // A bound that passed is a silent worker.
            // arch-lint: allow(no-silent-result-drop)
            (slot.name.clone(), signed_out(answer.ok().flatten()))
        });
    }
    let mut answered = Vec::new();
    while let Some(joined) = asked.join_next().await {
        match joined {
            Ok(one) => answered.push(one),
            Err(error) => {
                tracing::warn!(%error, "a worker was not asked");
                return answers::internal(id);
            }
        }
    }
    if let Some(body) = default {
        answered.push((DEFAULT_PROFILE.to_owned(), Err(body)));
    }
    answered.sort_by(|a, b| a.0.cmp(&b.0));
    let mut count = 0;
    let mut failures = Vec::new();
    for (name, result) in answered {
        match result {
            Ok(signed_out) => count += signed_out,
            Err(body) => {
                tracing::warn!(profile = %name, code = body.code.as_str(), "sign-out failed");
                failures.push(body);
            }
        }
    }
    // A state error first: it is what says that a token may be left.
    let worst = failures
        .iter()
        .position(|body| {
            matches!(
                body.code,
                ErrorCode::StateUnsafe | ErrorCode::StateUnreadable
            )
        })
        // None of them is one: the first is the answer.
        // arch-lint: allow(no-silent-result-drop)
        .unwrap_or_default();
    if !failures.is_empty() {
        return answers::failed(id, failures.swap_remove(worst));
    }
    if count == 0 {
        return answers::not_logged_in(id);
    }
    let answer = SignedOutOk { signed_out: count };
    Response::ok(Some(id), Payload::SignedOut(answer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_place_of_the_same_name_is_not_waited_for_as_the_killed_one() {
        let killed = [Killed { slot: 3, deaths: 0 }];
        assert_eq!(deaths_before(&killed, 3), Some(0));
        assert_eq!(deaths_before(&killed, 4), None);
    }
}
