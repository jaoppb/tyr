//! The JSON of `account.json` and `session.json` (`local-state.md` section 3).
//!
//! The refresh token is borrowed from the zeroizing read buffer and written from borrowed text,
//! and it never passes through `serde_json::Value` (`TM-MEM-8`).

use std::borrow::Cow;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use tyr_identity::StateError;
use tyr_identity_domain::{
    Account, CaFile, DeviceId, Email, KdfParams, ProtectedUserKey, RefreshToken, ServerUrl, Session,
};

/// The only format version.
pub const VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
pub struct AccountFile {
    pub version: u32,
    pub server: String,
    pub email: String,
    pub device_id: String,
    pub ca_file: Option<PathBuf>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum KdfFile {
    Pbkdf2 {
        iterations: u32,
    },
    Argon2id {
        iterations: u32,
        memory_mib: u32,
        parallelism: u32,
    },
}

#[derive(Deserialize)]
pub struct SessionRead<'a> {
    pub version: u32,
    #[serde(borrow)]
    pub refresh_token: Cow<'a, str>,
    pub kdf: KdfFile,
    pub protected_key: String,
}

#[derive(Serialize)]
pub struct SessionWrite<'a> {
    pub version: u32,
    pub refresh_token: &'a str,
    pub kdf: KdfFile,
    pub protected_key: String,
}

impl From<KdfParams> for KdfFile {
    fn from(kdf: KdfParams) -> Self {
        match kdf {
            KdfParams::Pbkdf2 { iterations } => Self::Pbkdf2 { iterations },
            KdfParams::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            } => Self::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            },
        }
    }
}

impl From<KdfFile> for KdfParams {
    fn from(kdf: KdfFile) -> Self {
        match kdf {
            KdfFile::Pbkdf2 { iterations } => Self::Pbkdf2 { iterations },
            KdfFile::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            } => Self::Argon2id {
                iterations,
                memory_mib,
                parallelism,
            },
        }
    }
}

impl AccountFile {
    pub fn from_account(account: &Account) -> Self {
        Self {
            version: VERSION,
            server: account.server.as_str().to_owned(),
            email: account.email.as_str().to_owned(),
            device_id: account.device_id.as_str().to_owned(),
            ca_file: account
                .ca_file
                .as_ref()
                .map(|ca| ca.as_path().to_path_buf()),
        }
    }

    pub fn into_account(self) -> Result<Account, StateError> {
        if self.version != VERSION {
            return Err(StateError::Unreadable);
        }
        let unreadable = |_| StateError::Unreadable;
        Ok(Account {
            server: ServerUrl::parse(&self.server).map_err(unreadable)?,
            email: Email::parse(&self.email).map_err(|_| StateError::Unreadable)?,
            device_id: DeviceId::parse(&self.device_id).map_err(|_| StateError::Unreadable)?,
            ca_file: self
                .ca_file
                .map(CaFile::new)
                .transpose()
                .map_err(|_| StateError::Unreadable)?,
        })
    }
}

impl SessionRead<'_> {
    pub fn into_session(self) -> Result<Session, StateError> {
        if self.version != VERSION {
            return Err(StateError::Unreadable);
        }
        let protected_key = self
            .protected_key
            .parse::<ProtectedUserKey>()
            .map_err(|_| StateError::Unreadable)?;
        Ok(Session {
            refresh_token: RefreshToken::new(self.refresh_token.into_owned()),
            kdf: self.kdf.into(),
            protected_key,
        })
    }
}
