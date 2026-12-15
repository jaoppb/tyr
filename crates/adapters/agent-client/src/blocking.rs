//! A blocking handle on the agent for the CLI's blocking ports: it owns a current-thread runtime
//! and an [`Agent`], and implements Identity's key-handover and password-hash ports.

use std::path::Path;

use tokio::runtime::{Builder, Runtime};
use tyr_identity::{CustodyError, KeyCustody, PasswordHasher};
use tyr_identity_domain::{
    Email, Kdf, KdfParams, MasterPassword, MasterPasswordHash, ProtectedUserKey,
};
use tyr_ipc::{ErrorCode, KdfSpec, SecretBytes};

use crate::{Agent, ConnectError, RequestError};

/// A connected agent that blocks the calling thread on every request.
pub struct BlockingAgent {
    // Declared first so the connection is dropped before the runtime that drives it.
    agent: Agent,
    runtime: Runtime,
}

impl BlockingAgent {
    /// Connect to the agent at `socket` and negotiate the protocol version.
    ///
    /// # Errors
    ///
    /// [`ConnectError`], as [`Agent::connect`]; a runtime that cannot start is
    /// [`ConnectError::Protocol`].
    pub fn connect(socket: &Path) -> Result<Self, ConnectError> {
        let runtime = Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| ConnectError::Protocol("cannot start the async runtime"))?;
        let agent = runtime.block_on(Agent::connect(socket))?;
        Ok(Self { agent, runtime })
    }
}

const fn kdf_params(kdf: KdfParams) -> KdfSpec {
    match kdf {
        KdfParams::Pbkdf2 { iterations } => KdfSpec::Pbkdf2 { iterations },
        KdfParams::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => KdfSpec::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        },
    }
}

const fn kdf_spec(kdf: Kdf) -> KdfSpec {
    match kdf {
        Kdf::Known(params) => kdf_params(params),
        Kdf::Unknown => KdfSpec::Other,
    }
}

/// The password as the wire type: a zeroizing copy that is dropped when the request is done.
fn secret(password: &MasterPassword) -> SecretBytes {
    SecretBytes::new(password.expose_bytes().to_vec())
}

impl PasswordHasher for BlockingAgent {
    fn password_hash(
        &mut self,
        password: &MasterPassword,
        email: &Email,
        kdf: &Kdf,
    ) -> Result<MasterPasswordHash, CustodyError> {
        let hash = self
            .runtime
            .block_on(
                self.agent
                    .password_hash(&secret(password), kdf_spec(*kdf), email.as_str()),
            )
            .map_err(|error| custody_error(&error))?;
        Ok(MasterPasswordHash::new(hash.expose_str().to_owned()))
    }
}

impl KeyCustody for BlockingAgent {
    fn unlock(
        &mut self,
        password: &MasterPassword,
        email: &Email,
        kdf: &KdfParams,
        protected_key: &ProtectedUserKey,
    ) -> Result<(), CustodyError> {
        self.runtime
            .block_on(self.agent.unlock(
                &secret(password),
                kdf_params(*kdf),
                email.as_str(),
                &protected_key.to_wire(),
            ))
            .map_err(|error| custody_error(&error))
    }

    fn lock(&mut self) -> Result<(), CustodyError> {
        self.runtime
            .block_on(self.agent.lock())
            .map_err(|error| custody_error(&error))
    }
}

const fn custody_error(error: &RequestError) -> CustodyError {
    match error {
        RequestError::Timeout | RequestError::Closed => CustodyError::Unavailable,
        RequestError::Agent {
            code: ErrorCode::WrongPassword,
            ..
        } => CustodyError::WrongPassword,
        RequestError::Agent {
            code: ErrorCode::Unsupported,
            ..
        } => CustodyError::Unsupported,
        RequestError::Agent { .. } | RequestError::Protocol(_) | RequestError::Oversized => {
            CustodyError::Failed
        }
    }
}
