//! The account requests over the socket with a backend that has no account: what a logged-out
//! profile answers, and a name the agent does not hold (`ipc-contract.md` section 6.1).

mod common;

use common::{Client, start};
use serde_json::{Value, json};

fn code(answer: &Value) -> &str {
    answer["error"]["code"]
        .as_str()
        .unwrap_or_else(|| panic!("no error in {answer}"))
}

#[tokio::test]
async fn a_logged_out_profile_has_no_account_and_no_stamp() {
    let running = start().await;
    let mut client = Client::greeted(&running.sock).await;
    let account = client.ask(r#"{"id":1,"type":"account"}"#).await;
    assert_eq!(
        account["ok"],
        json!({"logged_in": false, "server": null, "email": null, "stamp": null})
    );
    let sync = client.ask(r#"{"id":2,"type":"sync"}"#).await;
    assert_eq!(code(&sync), "not_logged_in");
    let out = client.ask(r#"{"id":3,"type":"sign-out"}"#).await;
    assert_eq!(code(&out), "not_logged_in");
    drop(client);
    running.finish().await;
}

#[tokio::test]
async fn a_name_the_agent_does_not_hold_has_no_state() {
    let running = start().await;
    let mut client = Client::greeted(&running.sock).await;
    for line in [
        r#"{"id":1,"type":"status","profile":"default"}"#,
        r#"{"id":2,"type":"status","profile":"work"}"#,
    ] {
        let answer = client.ask(line).await;
        assert_eq!(answer["ok"]["logged_in"], false, "{answer}");
    }
    let account = client
        .ask(r#"{"id":3,"type":"account","profile":"work"}"#)
        .await;
    assert_eq!(account["ok"]["email"], Value::Null, "{account}");
    let sync = client
        .ask(r#"{"id":4,"type":"sync","profile":"work"}"#)
        .await;
    assert_eq!(code(&sync), "not_logged_in");
    let lock = client
        .ask(r#"{"id":5,"type":"lock","profile":"work"}"#)
        .await;
    assert_eq!(code(&lock), "not_logged_in");
    for line in [
        r#"{"id":6,"type":"lock","all":true}"#,
        r#"{"id":7,"type":"lock","all":false}"#,
        r#"{"id":8,"type":"lock","profile":"default"}"#,
    ] {
        assert!(client.ask(line).await["ok"].is_object(), "{line}");
    }
    let out = client.ask(r#"{"id":9,"type":"sign-out","all":true}"#).await;
    assert_eq!(code(&out), "not_logged_in");
    let list = client.ask(r#"{"id":10,"type":"profiles"}"#).await;
    assert_eq!(list["ok"], json!({"final": true, "profiles": []}));
    drop(client);
    running.finish().await;
}

/// Protocol 2 removed `password-hash`: it is an unknown request now.
#[tokio::test]
async fn the_removed_request_of_protocol_1_is_unsupported() {
    let running = start().await;
    let mut client = Client::greeted(&running.sock).await;
    let answer = client
        .ask(r#"{"id":1,"type":"password-hash","password":"eA=="}"#)
        .await;
    assert_eq!(code(&answer), "unsupported");
    drop(client);
    running.finish().await;
}
