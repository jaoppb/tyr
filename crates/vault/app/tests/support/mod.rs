//! A fake world for the selection, get and TOTP tests: synthetic values only (`TM-LEAK-7`).

#![allow(dead_code)]

use std::collections::{HashMap, HashSet};

use tyr_cipherstring::CipherString;
use tyr_vault::{
    BlobRequest, DecryptError, DecryptGroup, Decryptor, DefaultMatch, FieldError, MatchError,
    OpenedBlob, UriAnswer, UriGroup, UriMatcher,
};
use tyr_vault_domain::{
    Blob, Content, Fields, Folder, FolderId, ItemId, LoginItem, LoginUri, Plaintext, RevisionDate,
    SyncTime, VaultView,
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

/// The fields of an item of the field format, for the tests that damage or remove one.
pub trait Held {
    fn held(&self) -> &Fields;
    fn held_mut(&mut self) -> &mut Fields;
}

impl Held for LoginItem {
    fn held(&self) -> &Fields {
        match &self.content {
            Content::Fields(fields) => fields,
            Content::Blob(_) => panic!("a blob item has no fields"),
        }
    }

    fn held_mut(&mut self) -> &mut Fields {
        match &mut self.content {
            Content::Fields(fields) => fields,
            Content::Blob(_) => panic!("a blob item has no fields"),
        }
    }
}

/// What the fake agent finds inside one blob, by its envelope. An envelope it does not know cannot
/// be opened.
#[derive(Default, Clone)]
pub struct Inside {
    pub name: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub totp: bool,
    pub uris: Vec<String>,
    pub notes: Option<String>,
}

/// One `open-blob` request: per blob, its envelope and the parts asked for.
pub type BlobCall = Vec<(String, bool, bool, bool)>;

/// What the fake knows: the plaintext of each cipherstring.
#[derive(Default)]
pub struct World {
    next: usize,
    plain: HashMap<String, Vec<u8>>,
    bad: HashSet<String>,
    pub bad_keys: HashSet<String>,
    blobs: HashMap<String, Inside>,
}

impl World {
    pub fn text(&mut self, value: &[u8]) -> CipherString {
        self.next += 1;
        let c = cipher(self.next);
        self.plain.insert(c.to_wire(), value.to_vec());
        c
    }

    pub fn uri(&mut self, value: &[u8], match_rule: Option<u8>) -> LoginUri {
        LoginUri {
            uri: self.text(value),
            match_rule,
        }
    }

    pub fn broken(&mut self) -> CipherString {
        self.next += 1;
        let c = cipher(self.next);
        self.bad.insert(c.to_wire());
        c
    }

    /// A blob item holding `inside`, or one that cannot be opened.
    pub fn blob_item(&mut self, n: usize, inside: Option<Inside>) -> LoginItem {
        let envelope = format!("envelope-{n}");
        if let Some(inside) = inside {
            self.blobs.insert(envelope.clone(), inside);
        }
        LoginItem {
            id: item_id(n),
            folder_id: None,
            revision_date: date(),
            item_key: Some(self.text(b"key")),
            content: Content::Blob(Blob {
                wrapped_cek: self.text(b"cek"),
                envelope,
            }),
        }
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
            content: Content::Fields(Fields {
                name: self.text(name.as_bytes()),
                notes: Some(self.text(format!("notes-{n}").as_bytes())),
                username: username.map(|u| self.text(u.as_bytes())),
                password: Some(self.text(format!("pw-{n}").as_bytes())),
                totp: Some(self.text(b"totp")),
                uris: vec![self.uri(format!("uri-{n}-1").as_bytes(), None)],
            }),
        }
    }
}

pub fn snapshot(folders: Vec<Folder>, items: Vec<LoginItem>) -> VaultView {
    VaultView {
        synced_at: SyncTime::from_unix_secs(1_700_000_000).unwrap(),
        folders,
        items,
        trashed: Vec::new(),
    }
}

pub type Call = Vec<(Option<String>, Vec<String>)>;

/// One `match-uri` request: the target, the default rule and, per group, its URIs with their rule.
pub type UriCall = (String, DefaultMatch, Vec<Vec<(String, Option<u8>)>>);

pub struct Fake<'w> {
    world: &'w World,
    pub fail: Option<DecryptError>,
    pub calls: Vec<Call>,
    pub fail_match: Option<MatchError>,
    /// One entry per `match-uri` request: the target, the default rule and the groups sent.
    pub uri_calls: Vec<UriCall>,
    /// One entry per `open-blob` request.
    pub blob_calls: Vec<BlobCall>,
}

impl<'w> Fake<'w> {
    pub const fn new(world: &'w World) -> Self {
        Self {
            world,
            fail: None,
            calls: Vec::new(),
            fail_match: None,
            uri_calls: Vec::new(),
            blob_calls: Vec::new(),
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

    fn open_blobs(
        &mut self,
        requests: &[BlobRequest<'_>],
    ) -> Result<Vec<Result<OpenedBlob, FieldError>>, DecryptError> {
        self.blob_calls.push(
            requests
                .iter()
                .map(|r| (r.blob.envelope.clone(), r.password, r.uris, r.notes))
                .collect(),
        );
        if let Some(error) = self.fail {
            return Err(error);
        }
        let plain = |text: &String| Plaintext::new(text.clone().into_bytes());
        Ok(requests
            .iter()
            .map(|r| {
                let inside = self.world.blobs.get(&r.blob.envelope).ok_or(FieldError)?;
                Ok(OpenedBlob {
                    name: plain(&inside.name),
                    username: inside.username.as_ref().map(plain),
                    has_password: inside.password.is_some(),
                    has_totp: inside.totp,
                    password: inside.password.as_ref().filter(|_| r.password).map(plain),
                    uris: if r.uris {
                        inside.uris.iter().map(plain).collect()
                    } else {
                        Vec::new()
                    },
                    notes: inside.notes.as_ref().filter(|_| r.notes).map(plain),
                })
            })
            .collect())
    }
}

/// Matches when one readable URI is the target text itself, whatever its rule; a URI that cannot
/// be read is counted as unchecked.
impl UriMatcher for Fake<'_> {
    fn match_uris(
        &mut self,
        target: &str,
        default_match: DefaultMatch,
        groups: &[UriGroup<'_>],
    ) -> Result<Vec<UriAnswer>, MatchError> {
        self.uri_calls.push((
            target.to_owned(),
            default_match,
            groups
                .iter()
                .map(|group| {
                    group
                        .uris
                        .iter()
                        .map(|(uri, rule)| (uri.to_wire(), *rule))
                        .collect()
                })
                .collect(),
        ));
        if let Some(error) = self.fail_match {
            return Err(error);
        }
        Ok(groups
            .iter()
            .map(|group| {
                let key_bad = group
                    .item_key
                    .is_some_and(|k| self.world.bad_keys.contains(&k.to_wire()));
                let (mut matched, mut unchecked) = (false, 0);
                if let Some(blob) = group.blob {
                    match self.world.blobs.get(&blob.envelope) {
                        Some(inside) => matched = inside.uris.iter().any(|uri| uri == target),
                        None => unchecked = 1,
                    }
                }
                for (uri, _) in &group.uris {
                    let wire = uri.to_wire();
                    match self.world.plain.get(&wire) {
                        Some(bytes) if !key_bad && !self.world.bad.contains(&wire) => {
                            matched |= bytes == target.as_bytes();
                        }
                        _ => unchecked += 1,
                    }
                }
                UriAnswer { matched, unchecked }
            })
            .collect())
    }
}
