//! A blocking handle on the agent for the CLI: it owns a current-thread runtime and an [`Agent`],
//! with a typed call for each request.

use std::path::Path;
use std::time::Duration;

use tokio::runtime::{Builder, Runtime};
use tyr_ipc::ProfileName;

use crate::{
    AccountOk, Agent, AgentStatus, CheckOk, ConnectError, FolderRow, ItemGetOk, ItemGetRequest,
    ItemListRequest, ItemTotpOk, ItemTotpRequest, ProfileRow, RequestError, Row, SecretBytes,
    SignInFields, SignInOk, Skipped, SyncOk, Unavailable, WriteOk, WriteRequest,
};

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

    /// Connect and ask [`Agent::profiles`], all within `limit`: for a caller that only adds to
    /// what it already has to say.
    ///
    /// # Errors
    ///
    /// [`ConnectError`], a failed or late `profiles` answer included.
    pub fn profiles_within(
        socket: &Path,
        limit: Duration,
    ) -> Result<Vec<ProfileRow>, ConnectError> {
        let runtime = Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| ConnectError::Protocol("cannot start the async runtime"))?;
        runtime.block_on(async {
            let ask = async {
                let mut agent = Agent::connect(socket).await?;
                agent
                    .profiles()
                    .await
                    .map_err(|_| ConnectError::Protocol("`profiles` was not answered"))
            };
            tokio::time::timeout(limit, ask)
                .await
                // The elapsed timer has nothing more to say than `Timeout`.
                // arch-lint: allow(no-silent-result-drop)
                .unwrap_or_else(|_| Err(Unavailable::Timeout.into()))
        })
    }

    /// As [`Agent::on_slow`].
    pub fn on_slow(&mut self, after: Duration, tell: impl FnOnce() + Send + 'static) {
        self.agent.on_slow(after, tell);
    }

    /// As [`Agent::build`].
    #[must_use]
    pub fn build(&self) -> &str {
        self.agent.build()
    }

    /// As [`Agent::can_stop`].
    #[must_use]
    pub const fn can_stop(&self) -> bool {
        self.agent.can_stop()
    }

    /// As [`Agent::stop`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn stop(&mut self) -> Result<(), RequestError> {
        self.runtime.block_on(self.agent.stop())
    }

    /// As [`Agent::item_list`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn item_list(
        &mut self,
        request: ItemListRequest,
    ) -> Result<(Vec<Row>, Skipped), RequestError> {
        self.runtime.block_on(self.agent.item_list(request))
    }

    /// As [`Agent::folder_list`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn folder_list(&mut self) -> Result<(Vec<FolderRow>, u64), RequestError> {
        self.runtime.block_on(self.agent.folder_list())
    }

    /// As [`Agent::item_get`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn item_get(&mut self, request: ItemGetRequest) -> Result<ItemGetOk, RequestError> {
        self.runtime.block_on(self.agent.item_get(request))
    }

    /// As [`Agent::item_totp`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn item_totp(&mut self, request: ItemTotpRequest) -> Result<ItemTotpOk, RequestError> {
        self.runtime.block_on(self.agent.item_totp(request))
    }

    /// As [`Agent::status`]. It does not restart the agent's idle timer.
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn status(&mut self) -> Result<AgentStatus, RequestError> {
        self.runtime.block_on(self.agent.status())
    }

    /// As [`Agent::account`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn account(&mut self) -> Result<AccountOk, RequestError> {
        self.runtime.block_on(self.agent.account())
    }

    /// As [`Agent::check_sign_in`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn check_sign_in(&mut self, fields: &SignInFields) -> Result<(), RequestError> {
        self.runtime.block_on(self.agent.check_sign_in(fields))
    }

    /// As [`Agent::sign_in`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn sign_in(
        &mut self,
        fields: &SignInFields,
        password: &SecretBytes,
        code: Option<&SecretBytes>,
    ) -> Result<SignInOk, RequestError> {
        self.runtime
            .block_on(self.agent.sign_in(fields, password, code))
    }

    /// As [`Agent::sign_out`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn sign_out(&mut self) -> Result<(), RequestError> {
        self.runtime.block_on(self.agent.sign_out())
    }

    /// As [`Agent::set_profile`].
    pub fn set_profile(&mut self, profile: Option<ProfileName>) {
        self.agent.set_profile(profile);
    }

    /// As [`Agent::sign_out_all`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn sign_out_all(&mut self) -> Result<u64, RequestError> {
        self.runtime.block_on(self.agent.sign_out_all())
    }

    /// As [`Agent::profiles`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn profiles(&mut self) -> Result<Vec<ProfileRow>, RequestError> {
        self.runtime.block_on(self.agent.profiles())
    }

    /// As [`Agent::lock_all`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn lock_all(&mut self) -> Result<(), RequestError> {
        self.runtime.block_on(self.agent.lock_all())
    }

    /// As [`Agent::sync`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn sync(&mut self) -> Result<SyncOk, RequestError> {
        self.runtime.block_on(self.agent.sync())
    }

    /// As [`Agent::unlock`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn unlock(
        &mut self,
        password: &SecretBytes,
        stamp: Option<&str>,
    ) -> Result<(), RequestError> {
        self.runtime.block_on(self.agent.unlock(password, stamp))
    }

    /// As [`Agent::lock`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn lock(&mut self) -> Result<(), RequestError> {
        self.runtime.block_on(self.agent.lock())
    }

    /// As [`Agent::check_write`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn check_write(&mut self, request: &WriteRequest) -> Result<CheckOk, RequestError> {
        self.runtime.block_on(self.agent.check_write(request))
    }

    /// As [`Agent::write`].
    ///
    /// # Errors
    ///
    /// [`RequestError`].
    pub fn write(&mut self, request: &WriteRequest) -> Result<WriteOk, RequestError> {
        self.runtime.block_on(self.agent.write(request))
    }
}
