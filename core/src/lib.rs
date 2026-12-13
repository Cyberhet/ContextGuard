//! Crossguard core.
//!
//! Every protected operation (reading registered context, assigning a chat,
//! writing instruction files, committing or pushing with Git) is decided by
//! [`firewall::authorize`]. The CLI and any other front end only collect facts
//! and display results; they never make their own security decisions.

pub mod audit;
pub mod chats;
pub mod context;
pub mod diff;
pub mod error;
pub mod firewall;
pub mod git_cmd;
pub mod git_guard;
pub mod identity;
pub mod ids;
pub mod instructions;
pub mod model;
pub mod paths;
pub mod process;
pub mod profiles;
pub mod secrets;
pub mod sessions;
pub mod storage;
pub mod time;
pub mod workspaces;

pub use error::{CgError, Result};
