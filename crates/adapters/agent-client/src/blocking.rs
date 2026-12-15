//! A blocking handle on the agent for the CLI's blocking ports: it owns a current-thread runtime
//! and an [`Agent`], and implements Identity's key-handover port.

use std::path::Path;

use tokio::runtime::{Builder, Runtime};
use tyr_identity::{CustodyError, KeyCustody};
use tyr_ipc::ErrorCode;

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

impl KeyCustody for BlockingAgent {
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
