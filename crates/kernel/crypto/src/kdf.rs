//! KDF parameters with the floor and ceiling of `bitwarden-contracts.md` section 12, rules 6, 7.

use thiserror::Error;

/// Minimum PBKDF2 iterations (section 12, rule 6).
pub const PBKDF2_MIN_ITERATIONS: u32 = 5_000;
/// Maximum PBKDF2 iterations (section 12, rule 7).
pub const PBKDF2_MAX_ITERATIONS: u32 = 10_000_000;
/// Minimum Argon2id iterations.
pub const ARGON2ID_MIN_ITERATIONS: u32 = 2;
/// Maximum Argon2id iterations.
pub const ARGON2ID_MAX_ITERATIONS: u32 = 20;
/// Minimum Argon2id memory, in MiB.
pub const ARGON2ID_MIN_MEMORY_MIB: u32 = 16;
/// Maximum Argon2id memory, in MiB.
pub const ARGON2ID_MAX_MEMORY_MIB: u32 = 2048;
/// Minimum Argon2id parallelism (lanes).
pub const ARGON2ID_MIN_PARALLELISM: u32 = 1;
/// Maximum Argon2id parallelism (lanes).
pub const ARGON2ID_MAX_PARALLELISM: u32 = 32;

/// The KDF parameter that was out of range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum KdfParameter {
    /// PBKDF2 iterations.
    #[error("PBKDF2 iterations")]
    Pbkdf2Iterations,
    /// Argon2id iterations.
    #[error("Argon2id iterations")]
    Argon2idIterations,
    /// Argon2id memory in MiB.
    #[error("Argon2id memory (MiB)")]
    Argon2idMemoryMib,
    /// Argon2id parallelism.
    #[error("Argon2id parallelism")]
    Argon2idParallelism,
}

/// A KDF parameter was refused, or a derivation failed. KDF parameters are metadata
/// (`TM-DISK-3`), so the error may name them; it never carries a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum KdfError {
    /// The parameter is below the minimum.
    #[error("{parameter} is below the minimum of {minimum}")]
    BelowMinimum {
        /// The offending parameter.
        parameter: KdfParameter,
        /// The smallest accepted value.
        minimum: u32,
    },
    /// The parameter is above the maximum.
    #[error("{parameter} is above the maximum of {maximum}")]
    AboveMaximum {
        /// The offending parameter.
        parameter: KdfParameter,
        /// The largest accepted value.
        maximum: u32,
    },
    /// The derivation failed at run time.
    #[error("key derivation failed")]
    Derivation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Params {
    Pbkdf2 {
        iterations: u32,
    },
    Argon2id {
        iterations: u32,
        memory_mib: u32,
        parallelism: u32,
    },
}

/// Validated KDF parameters. The fields are private, so a value outside the floor and ceiling
/// cannot exist: out-of-range input is refused, never clamped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kdf(Params);

impl Kdf {
    /// PBKDF2-HMAC-SHA256 with the given iterations.
    ///
    /// # Errors
    /// [`KdfError`] when the iterations are outside 5000 to 10,000,000.
    pub const fn pbkdf2(iterations: u32) -> Result<Self, KdfError> {
        if let Err(error) = check(
            KdfParameter::Pbkdf2Iterations,
            iterations,
            PBKDF2_MIN_ITERATIONS,
            PBKDF2_MAX_ITERATIONS,
        ) {
            return Err(error);
        }
        Ok(Self(Params::Pbkdf2 { iterations }))
    }

    /// Argon2id with the given iterations, memory in MiB and parallelism.
    ///
    /// # Errors
    /// [`KdfError`] naming the first parameter outside its bounds.
    pub const fn argon2id(
        iterations: u32,
        memory_mib: u32,
        parallelism: u32,
    ) -> Result<Self, KdfError> {
        if let Err(error) = check(
            KdfParameter::Argon2idIterations,
            iterations,
            ARGON2ID_MIN_ITERATIONS,
            ARGON2ID_MAX_ITERATIONS,
        ) {
            return Err(error);
        }
        if let Err(error) = check(
            KdfParameter::Argon2idMemoryMib,
            memory_mib,
            ARGON2ID_MIN_MEMORY_MIB,
            ARGON2ID_MAX_MEMORY_MIB,
        ) {
            return Err(error);
        }
        if let Err(error) = check(
            KdfParameter::Argon2idParallelism,
            parallelism,
            ARGON2ID_MIN_PARALLELISM,
            ARGON2ID_MAX_PARALLELISM,
        ) {
            return Err(error);
        }
        Ok(Self(Params::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        }))
    }

    pub(super) const fn params(self) -> Params {
        self.0
    }
}

const fn check(
    parameter: KdfParameter,
    value: u32,
    minimum: u32,
    maximum: u32,
) -> Result<(), KdfError> {
    if value < minimum {
        Err(KdfError::BelowMinimum { parameter, minimum })
    } else if value > maximum {
        Err(KdfError::AboveMaximum { parameter, maximum })
    } else {
        Ok(())
    }
}
