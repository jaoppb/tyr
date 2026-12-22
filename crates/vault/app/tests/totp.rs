//! The item TOTP use case against a fake code source.

mod support;

use tyr_cipherstring::CipherString;
use tyr_vault::{
    CodeError, CodeSource, Selector, TotpCode, TotpError, TotpSecret, item_totp, select_item,
};
use tyr_vault_domain::Plaintext;

use support::{Fake, Held, World, snapshot, uuid};

struct Source {
    calls: Vec<(Option<String>, String)>,
    answer: Result<(String, u32, u32), CodeError>,
}

impl CodeSource for Source {
    fn totp(
        &mut self,
        item_key: Option<&CipherString>,
        secret: TotpSecret<'_>,
    ) -> Result<TotpCode, CodeError> {
        let secret = match secret {
            TotpSecret::Field(secret) => secret.to_wire(),
            TotpSecret::Blob(blob) => blob.envelope.clone(),
        };
        self.calls
            .push((item_key.map(CipherString::to_wire), secret));
        self.answer
            .clone()
            .map(|(code, period, remaining_secs)| TotpCode {
                code: Plaintext::new(code.into_bytes()),
                period,
                remaining_secs,
            })
    }
}

fn selector(n: usize) -> Selector {
    Selector {
        item: uuid('1', n),
        username: None,
        folder: None,
        uri: None,
        default_match: tyr_vault::DefaultMatch::Domain,
    }
}

#[test]
fn the_port_gets_the_totp_cipherstring_and_the_item_key() {
    let mut w = World::default();
    let item = w.item(1, "alpha", None, None);
    let snap = snapshot(vec![], vec![item.clone()]);
    let mut fake = Fake::new(&w);
    let sel = select_item(&snap, &mut fake, &selector(1)).unwrap();
    let mut source = Source {
        calls: Vec::new(),
        answer: Ok(("123456".into(), 30, 17)),
    };
    let code = item_totp(&sel, &mut source).unwrap();
    assert_eq!(code.code.as_utf8(), Some("123456"));
    assert_eq!((code.period, code.remaining_secs), (30, 17));
    assert_eq!(
        source.calls,
        [(
            item.item_key.as_ref().map(CipherString::to_wire),
            item.held().totp.as_ref().unwrap().to_wire()
        )]
    );
    // Selecting decrypted no secret.
    let secret = item.held().totp.as_ref().unwrap().to_wire();
    assert!(
        !fake.calls[0]
            .iter()
            .flat_map(|(_, f)| f)
            .any(|sent| *sent == secret)
    );
}

#[test]
fn an_item_without_a_totp_is_absent_and_the_port_is_not_called() {
    let mut w = World::default();
    let mut item = w.item(1, "alpha", None, None);
    item.held_mut().totp = None;
    let snap = snapshot(vec![], vec![item]);
    let mut fake = Fake::new(&w);
    let sel = select_item(&snap, &mut fake, &selector(1)).unwrap();
    let mut source = Source {
        calls: Vec::new(),
        answer: Ok(("123456".into(), 30, 1)),
    };
    assert!(matches!(
        item_totp(&sel, &mut source),
        Err(TotpError::FieldAbsent)
    ));
    assert_eq!(source.calls.len(), 0);
}

#[test]
fn an_item_without_a_key_is_sent_under_the_user_key() {
    let mut w = World::default();
    let mut item = w.item(1, "alpha", None, None);
    item.item_key = None;
    let snap = snapshot(vec![], vec![item]);
    let mut fake = Fake::new(&w);
    let sel = select_item(&snap, &mut fake, &selector(1)).unwrap();
    let mut source = Source {
        calls: Vec::new(),
        answer: Ok(("ABCDE".into(), 30, 30)),
    };
    item_totp(&sel, &mut source).unwrap();
    assert_eq!(source.calls[0].0, None);
}

#[test]
fn each_code_error_is_passed_on() {
    let mut w = World::default();
    let item = w.item(1, "alpha", None, None);
    let snap = snapshot(vec![], vec![item]);
    let mut fake = Fake::new(&w);
    let sel = select_item(&snap, &mut fake, &selector(1)).unwrap();
    for (error, expected) in [
        (CodeError::Locked, TotpError::Locked),
        (CodeError::Unavailable, TotpError::Unavailable),
        (CodeError::Unsupported, TotpError::Unsupported),
        (CodeError::Undecryptable, TotpError::Undecryptable),
        (CodeError::Failed, TotpError::Failed),
    ] {
        let mut source = Source {
            calls: Vec::new(),
            answer: Err(error),
        };
        assert!(
            matches!(item_totp(&sel, &mut source), Err(e) if e == expected),
            "{error:?}"
        );
    }
}
