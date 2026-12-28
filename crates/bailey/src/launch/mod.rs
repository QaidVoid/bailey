//! What happens between a command and its target: the policy is resolved, the
//! network is prepared, and the helpers of a run are started.

pub(crate) mod broker;
pub(crate) mod firewall;
pub(crate) mod helpers;
pub(crate) mod namespace;
pub(crate) mod network;
pub(crate) mod pipes;
pub(crate) mod root;
pub(crate) mod target;
