//! A fake world for the selection, get and TOTP tests: synthetic values only (`TM-LEAK-7`).

#![allow(dead_code)]

use std::collections::{HashMap, HashSet};

use tyr_cipherstring::CipherString;
use tyr_vault::{DecryptError, DecryptGroup, Decryptor, FieldError};
use tyr_vault_domain::{
    Folder, FolderId, ItemId, LoginItem, Plaintext, RevisionDate, Snapshot, SyncTime,
};

const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// A distinct synthetic cipherstring per `n`.
pub fn cipher(n: usize) -> CipherString {
    let first = char::from(ALPHABET[n]);
    format!("2.AAAAAAAAAAAAAAAAAAAAAA==|{first}AAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        .parse()
        .unwrap()
}

pub fn date() -> RevisionDate {
    RevisionDate::parse("2026-01-15T10:30:00Z").unwrap()
}

pub fn uuid(prefix: char, n: usize) -> String {
    format!("{prefix}{n:07x}-4f50-4a61-8b72-93a4b5c6d7e8")
}

pub fn item_id(n: usize) -> ItemId {
    ItemId::parse(&uuid('1', n)).unwrap()
}

/// What the fake knows: the plaintext of each cipherstring.
#[derive(Default)]
pub struct World {
    next: usize,
    plain: HashMap<String, Vec<u8>>,
    bad: HashSet<String>,
    pub bad_keys: HashSet<String>,
}

impl World {
    pub fn text(&mut self, value: &[u8]) -> CipherString {
        self.next += 1;
        let c = cipher(self.next);
        self.plain.insert(c.to_wire(), value.to_vec());
        c
    }

    pub fn broken(&mut self) -> CipherString {
        self.next += 1;
        let c = cipher(self.next);
        self.bad.insert(c.to_wire());
        c
    }

    pub fn folder(&mut self, n: usize, name: &str) -> Folder {
        Folder {
            id: FolderId::parse(&uuid('f', n)).unwrap(),
            name: self.text(name.as_bytes()),
            revision_date: date(),
        }
    }

    pub fn broken_folder(&mut self, n: usize) -> Folder {
        Folder {
            id: FolderId::parse(&uuid('f', n)).unwrap(),
            name: self.broken(),
            revision_date: date(),
        }
    }

    /// An item with a name, a username, a folder, and the password `pw-N`, notes `notes-N`, one
    /// URI `uri-N-1` and a TOTP secret.
    pub fn item(
        &mut self,
        n: usize,
        name: &str,
        username: Option<&str>,
        folder: Option<&Folder>,
    ) -> LoginItem {
        LoginItem {
            id: item_id(n),
            folder_id: folder.map(|f| f.id.clone()),
            revision_date: date(),
            item_key: Some(self.text(b"key")),
            name: self.text(name.as_bytes()),
            notes: Some(self.text(format!("notes-{n}").as_bytes())),
            username: username.map(|u| self.text(u.as_bytes())),
            password: Some(self.text(format!("pw-{n}").as_bytes())),
            totp: Some(self.text(b"totp")),
            uris: vec![self.text(format!("uri-{n}-1").as_bytes())],
        }
    }
}

pub fn snapshot(folders: Vec<Folder>, items: Vec<LoginItem>) -> Snapshot {
    Snapshot {
        synced_at: SyncTime::from_unix_secs(1_700_000_000).unwrap(),
        folders,
        items,
    }
}

pub type Call = Vec<(Option<String>, Vec<String>)>;

pub struct Fake<'w> {
    world: &'w World,
    pub fail: Option<DecryptError>,
    pub calls: Vec<Call>,
}

impl<'w> Fake<'w> {
    pub const fn new(world: &'w World) -> Self {
        Self {
            world,
            fail: None,
            calls: Vec::new(),
        }
    }
}

impl Decryptor for Fake<'_> {
    fn decrypt(
        &mut self,
        groups: &[DecryptGroup<'_>],
    ) -> Result<Vec<Vec<Result<Plaintext, FieldError>>>, DecryptError> {
        self.calls.push(
            groups
                .iter()
                .map(|g| {
                    (
                        g.item_key.map(CipherString::to_wire),
                        g.fields.iter().map(|f| f.to_wire()).collect(),
                    )
                })
                .collect(),
        );
        if let Some(error) = self.fail {
            return Err(error);
        }
        Ok(groups
            .iter()
            .map(|group| {
                let key_bad = group
                    .item_key
                    .is_some_and(|k| self.world.bad_keys.contains(&k.to_wire()));
                group
                    .fields
                    .iter()
                    .map(|field| {
                        let wire = field.to_wire();
                        match self.world.plain.get(&wire) {
                            Some(bytes) if !key_bad && !self.world.bad.contains(&wire) => {
                                Ok(Plaintext::new(bytes.clone()))
                            }
                            _ => Err(FieldError),
                        }
                    })
                    .collect()
            })
            .collect())
    }
}
