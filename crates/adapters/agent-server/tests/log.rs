//! The lines of the account events at the default level, on a log of two profiles
//! (`cli-surface.md` section 4). One test, since the subscriber is the process's.

mod common;

use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use base64ct::{Base64, Encoding};
use common::scripted::{Fetch, Scripted, World, bounded, paused};
use common::{Client, keyring, scratch, vectors};
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tracing::level_filters::LevelFilter;
use tyr_agent_server::{Timings, bind};
use tyr_vault::ServerFailure;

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

impl Log {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }

    /// The lines since the last call, without the module they come from.
    fn take(&self) -> Vec<String> {
        let text = self.text();
        self.0.lock().unwrap().clear();
        text.lines().map(|line| line.trim().to_owned()).collect()
    }
}

async fn ask(client: &mut Client, request: Value) -> Value {
    bounded(client.ask(&request.to_string())).await
}

async fn request(client: &mut Client, kind: &str, profile: &str) -> Value {
    ask(client, json!({"id": 1, "type": kind, "profile": profile})).await
}

async fn unlock(client: &mut Client, profile: &str, password: &str) -> Value {
    let stamp = request(client, "status", profile).await["ok"]["stamp"].clone();
    let password = Base64::encode_string(password.as_bytes());
    ask(
        client,
        json!({"id": 2, "type": "unlock", "profile": profile, "password": password,
            "stamp": stamp}),
    )
    .await
}

async fn sign_in(client: &mut Client, profile: &str, password: &str) -> Value {
    ask(
        client,
        json!({"id": 3, "type": "sign-in", "profile": profile,
            "server": format!("https://{profile}.example.test"), "email": vectors::pbkdf2().email,
            "password": Base64::encode_string(password.as_bytes())}),
    )
    .await
}

#[test]
fn every_account_event_is_one_line_of_its_profile() {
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
        let default = World::named("default", true);
        let work = World::named("work", true);
        let backend = Scripted::of([("default", default), ("work", Arc::clone(&work))]);
        let sock = scratch().join("agent.sock");
        let server = bounded(bind(&sock, keyring(), backend, Timings::off()))
            .await
            .unwrap();
        let (stop, rx) = oneshot::channel::<()>();
        let task = tokio::spawn(server.serve(async {
            let _ = rx.await;
        }));
        let mut client = bounded(Client::greeted(&sock)).await;
        let password = vectors::pbkdf2().password;

        unlock(&mut client, "default", &password).await;
        unlock(&mut client, "work", "not the password").await;
        unlock(&mut client, "work", &password).await;
        assert_eq!(
            log.take(),
            [
                "INFO agent{profile=default}: unlocked",
                "WARN agent{profile=work}: unlock failed code=wrong_password",
                "INFO agent{profile=work}: unlocked",
            ]
        );

        // Only a lock that drops a key is a line.
        request(&mut client, "lock", "default").await;
        request(&mut client, "lock", "default").await;
        ask(&mut client, json!({"id": 4, "type": "lock", "all": true})).await;
        assert_eq!(
            log.take(),
            [
                "INFO agent{profile=default}: locked",
                "INFO agent{profile=work}: locked",
            ]
        );

        // A refused read and a lock of no profile say nothing, nor does a sync that works.
        request(&mut client, "item-list", "default").await;
        request(&mut client, "lock", "wrok").await;
        request(&mut client, "sync", "default").await;
        assert_eq!(log.take(), Vec::<String>::new());

        work.plan(&[Fetch::Fail(ServerFailure::Unreachable)]);
        request(&mut client, "sync", "work").await;
        let stamp = request(&mut client, "status", "work").await["ok"]["stamp"].clone();
        ask(
            &mut client,
            json!({"id": 5, "type": "folder-create", "profile": "work", "name": "SYNTHETIC-NAME",
                "stamp": stamp}),
        )
        .await;
        assert_eq!(
            log.take(),
            [
                "WARN agent{profile=work}: sync failed code=server_unreachable",
                "WARN agent{profile=work}: write failed request=folder-create code=not_synced",
            ]
        );

        request(&mut client, "sign-out", "work").await;
        request(&mut client, "sign-out", "work").await;
        request(&mut client, "sync", "work").await;
        ask(
            &mut client,
            json!({"id": 6, "type": "sign-out", "all": true}),
        )
        .await;
        assert_eq!(
            log.take(),
            [
                "INFO agent{profile=work}: signed out",
                "WARN agent{profile=work}: sign-out failed code=not_logged_in",
                "WARN agent{profile=work}: sync failed code=not_logged_in",
                "INFO agent{profile=default}: signed out",
            ]
        );

        // The scripted server grants any hash, so it is the account key that refuses.
        sign_in(&mut client, "work", "not the password").await;
        sign_in(&mut client, "work", &password).await;
        sign_in(&mut client, "work", &password).await;
        assert_eq!(
            log.take(),
            [
                "WARN agent{profile=work}: sign-in failed code=internal",
                "INFO agent{profile=work}: signed in",
                "WARN agent{profile=work}: sign-in failed code=already_logged_in",
            ]
        );

        drop(client);
        let _ = stop.send(());
        bounded(task).await.unwrap();
    });
    assert!(!log.text().contains("example.test"), "{}", log.text());
}
