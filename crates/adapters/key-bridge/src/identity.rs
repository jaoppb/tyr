//! Identity's [`PasswordHasher`] and [`KeyCustody`] on a slot.

use std::sync::Arc;

use tyr_identity::{CustodyError, KeyCustody, PasswordHasher};
use tyr_identity_domain::{
    Email, Kdf, KdfParams, MasterPassword, MasterPasswordHash, ProtectedUserKey,
};
use tyr_keyring::{UnlockPlan, VerifiedUserKey, password_hash};
use tyr_keyring_domain::{KdfFailure, KdfParams as KeyringKdf, UnlockError};

use crate::slot::{KdfTurn, SlotRef};

/// A handle to one slot, with the turn its derivations wait for.
#[derive(Debug, Clone)]
pub struct SlotKeys {
    slot: SlotRef,
    turn: Arc<KdfTurn>,
}

impl SlotKeys {
    /// The ports on `slot`.
    #[must_use]
    pub const fn new(slot: SlotRef, turn: Arc<KdfTurn>) -> Self {
        Self { slot, turn }
    }
}

const fn params(kdf: KdfParams) -> KeyringKdf {
    match kdf {
        KdfParams::Pbkdf2 { iterations } => KeyringKdf::Pbkdf2 { iterations },
        KdfParams::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => KeyringKdf::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        },
    }
}

const fn kdf_failure(failure: KdfFailure) -> CustodyError {
    match failure {
        KdfFailure::Refused(_) => CustodyError::Unsupported,
        KdfFailure::Derivation => CustodyError::Failed,
    }
}

const fn unlock_failure(error: UnlockError) -> CustodyError {
    match error {
        UnlockError::WrongPassword => CustodyError::WrongPassword,
        UnlockError::UnsupportedProtectedKey => CustodyError::Unsupported,
        UnlockError::InvalidProtectedKey => CustodyError::Failed,
        UnlockError::Kdf(failure) => kdf_failure(failure),
    }
}

impl PasswordHasher for SlotKeys {
    fn password_hash(
        &mut self,
        password: &MasterPassword,
        email: &Email,
        kdf: &Kdf,
    ) -> Result<MasterPasswordHash, CustodyError> {
        let Kdf::Known(kdf) = kdf else {
            return Err(CustodyError::Unsupported);
        };
        let params = params(*kdf);
        params
            .validate()
            .map_err(|error| kdf_failure(error.into()))?;
        let _turn = self.turn.take().map_err(|_| CustodyError::Failed)?;
        let hash =
            password_hash(password.expose_bytes(), email.as_str(), params).map_err(kdf_failure)?;
        Ok(MasterPasswordHash::new(hash.expose_str().to_owned()))
    }
}

impl KeyCustody for SlotKeys {
    type Derived = VerifiedUserKey;

    fn derive(
        &mut self,
        password: &MasterPassword,
        email: &Email,
        kdf: &KdfParams,
        protected_key: &ProtectedUserKey,
    ) -> Result<VerifiedUserKey, CustodyError> {
        let plan =
            UnlockPlan::new(params(*kdf), &protected_key.to_wire()).map_err(unlock_failure)?;
        let _turn = self.turn.take().map_err(|_| CustodyError::Failed)?;
        plan.derive(password.expose_bytes(), email.as_str())
            .map_err(unlock_failure)
    }

    fn install(&mut self, key: VerifiedUserKey) -> Result<(), CustodyError> {
        if self.slot.install(key) {
            Ok(())
        } else {
            Err(CustodyError::Failed)
        }
    }

    fn lock(&mut self) -> Result<(), CustodyError> {
        self.slot.lock();
        Ok(())
    }
}
