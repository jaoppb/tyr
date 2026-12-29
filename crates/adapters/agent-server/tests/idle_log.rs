//! A request that is the first to notice the idle timeout still leaves the line of it
//! (`cli-surface.md` section 4). One test, since the subscriber is the process's.

mod common;

use std::io::{self, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::scripted::{Scripted, World, bounded, paused};
use common::{Client, scratch, unlock_line, vectors};
use serde_json::json;
use tokio::sync::oneshot;
use tracing::level_filters::LevelFilter;
use tyr_agent_server::Timings;
use tyr_keyring::{Clock, Keyring};
use tyr_keyring_domain::IdleTimeout;

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The runtime's clock moved on by what the test says, so that the deadline passes without the
/// watcher's timer firing.
struct Jump(AtomicU64);

impl Clock for Jump {
    fn now(&self) -> Instant {
        tokio::time::Instant::now().into_std() + Duration::from_secs(self.0.load(Ordering::SeqCst))
    }
}

#[test]
fn a_request_that_finds_the_timeout_passed_logs_the_lock() {
    let log = Log::default();
    let writer = log.clone();
    tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .with_target(false)
        .without_time()
        .with_max_level(LevelFilter::INFO)
        .init();

    paused(async {
        let backend = Scripted::of([("default", World::named("default", true))]);
        let clock = Arc::new(Jump(AtomicU64::new(0)));
        let idle = IdleTimeout::new(Duration::from_mins(15)).unwrap();
        let sock = scratch().join("agent.sock");
        let keyring = Keyring::new(idle, Arc::clone(&clock) as Arc<dyn Clock>);
        let server = bounded(common::serve_on(
            &sock,
            "default",
            keyring,
            backend,
            Timings::off(),
        ))
        .await;
        let (stop, rx) = oneshot::channel::<()>();
        let task = tokio::spawn(server.serve(async {
            let _ = rx.await;
        }));
        let mut client = bounded(Client::greeted(&sock)).await;
        let stamp = bounded(client.stamp()).await;
        let password = vectors::pbkdf2().password;
        bounded(client.ask(&unlock_line(&password, stamp.as_deref()))).await;

        clock.0.store(3600, Ordering::SeqCst);
        let status = bounded(client.ask(&json!({"id": 9, "type": "status"}).to_string())).await;
        assert_eq!(status["ok"]["state"], "locked", "{status}");

        drop(client);
        let _ = stop.send(());
        bounded(task).await.unwrap();
    });
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    assert_eq!(
        text.matches("agent{profile=default}: idle timeout: locked")
            .count(),
        1,
        "{text}"
    );
}
