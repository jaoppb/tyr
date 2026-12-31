//! The names the agent gives to an item and to an account, each a type of its own so that one is
//! never passed where the other is meant.

/// The ID of an item, which names it in the requests that follow its list.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct ItemId(String);

impl ItemId {
    /// The ID the agent answered as `id`.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// The ID, as a request carries it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The stamp of an account (`ipc-contract.md` section 6.4): what `unlock` gives back, so that a
/// password typed for one account never opens another that took its profile meanwhile.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AccountStamp(String);

impl AccountStamp {
    /// The stamp the agent answered as `stamp`.
    #[must_use]
    pub fn new(stamp: impl Into<String>) -> Self {
        Self(stamp.into())
    }

    /// The stamp, as a request carries it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
