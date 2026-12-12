//! Persistent data model. Everything is keyed by stable random IDs.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const STATE_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub version: u32,
    #[serde(default)]
    pub profiles: Vec<Profile>,
    #[serde(default)]
    pub workspaces: Vec<Workspace>,
    #[serde(default)]
    pub projects: Vec<Project>,
    #[serde(default)]
    pub sessions: Vec<Session>,
    #[serde(default)]
    pub contexts: Vec<ContextItem>,
    #[serde(default)]
    pub chats: Vec<Chat>,
    /// The session the CLI and browser extension act under. At most one.
    #[serde(default)]
    pub active_session_id: Option<String>,
    /// Chrome extension IDs allowed to talk to the native messaging host.
    #[serde(default)]
    pub allowed_extension_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub id: String,
    pub name: String,
    /// GitHub account this profile is bound to. Unique across profiles.
    pub github_login: String,
    pub enabled: bool,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Workspace {
    pub id: String,
    pub name: String,
    pub owner_profile_id: String,
    /// Canonical (symlink-free) absolute path.
    pub path: PathBuf,
    pub created_at: u64,
    #[serde(default)]
    pub git: Option<GitPolicy>,
}

/// What a correct Git operation in this workspace looks like.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GitPolicy {
    pub author_email: String,
    #[serde(default)]
    pub author_name: Option<String>,
    /// Normalized remotes, e.g. `github.com/cyberhet/contextguard`.
    #[serde(default)]
    pub remotes: Vec<String>,
    /// Branches that may be pushed. Empty means any branch.
    #[serde(default)]
    pub push_branches: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Project {
    pub id: String,
    pub name: String,
    pub workspace_id: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Verification {
    /// The GitHub CLI account matched the profile.
    GithubAccount,
    /// GitHub account matched AND the user typed the profile name to confirm.
    LocalConfirmed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case", tag = "state", content = "reason")]
pub enum SessionStatus {
    Active,
    Suspended(String),
    Ended,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Session {
    pub id: String,
    pub profile_id: String,
    pub workspace_id: String,
    #[serde(default)]
    pub project_id: Option<String>,
    /// GitHub login observed when the session started. Any later mismatch suspends it.
    pub github_login: String,
    /// OS user id that started the session (Unix only).
    #[serde(default)]
    pub os_uid: Option<u32>,
    pub verification: Verification,
    pub created_at: u64,
    pub expires_at: u64,
    pub status: SessionStatus,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ContextKind {
    ProjectInstructions,
    Note,
    Documentation,
    File,
    AgentInstructions,
    Metadata,
}

/// Which consumers may receive a context item.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AccessPolicy {
    pub read_only: bool,
    pub allow_cli: bool,
    pub allow_browser: bool,
    pub allow_instruction_files: bool,
}

impl Default for AccessPolicy {
    fn default() -> Self {
        // Conservative default: readable from the CLI and usable in generated
        // instruction files, NOT sent to the browser unless the user opts in.
        AccessPolicy {
            read_only: false,
            allow_cli: true,
            allow_browser: false,
            allow_instruction_files: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextItem {
    pub id: String,
    pub owner_profile_id: String,
    /// None means profile-level scope (any workspace of the same profile).
    #[serde(default)]
    pub workspace_id: Option<String>,
    #[serde(default)]
    pub project_id: Option<String>,
    pub kind: ContextKind,
    pub title: String,
    /// Where the content came from (informational only).
    pub source: String,
    pub created_at: u64,
    pub modified_at: u64,
    pub policy: AccessPolicy,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Claude,
    Chatgpt,
}

impl Platform {
    pub fn as_str(&self) -> &'static str {
        match self {
            Platform::Claude => "claude",
            Platform::Chatgpt => "chatgpt",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Classification {
    /// The user explicitly assigned it.
    Confirmed,
    /// ContextGuard suggests a project but nothing is assigned until confirmed.
    Suggested,
    Unassigned,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Chat {
    pub id: String,
    pub platform: Platform,
    /// Conversation id from the provider URL.
    pub conversation_id: String,
    pub title: String,
    /// Profile whose session was active when the chat was first seen.
    #[serde(default)]
    pub observed_by_profile_id: Option<String>,
    #[serde(default)]
    pub owner_profile_id: Option<String>,
    #[serde(default)]
    pub workspace_id: Option<String>,
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub suggested_project_id: Option<String>,
    pub classification: Classification,
    pub first_seen: u64,
    pub last_seen: u64,
}

impl State {
    pub fn new() -> Self {
        State {
            version: STATE_VERSION,
            ..Default::default()
        }
    }

    pub fn profile(&self, id: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.id == id)
    }
    pub fn profile_by_name(&self, name: &str) -> Option<&Profile> {
        self.profiles
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name))
    }
    pub fn workspace(&self, id: &str) -> Option<&Workspace> {
        self.workspaces.iter().find(|w| w.id == id)
    }
    pub fn project(&self, id: &str) -> Option<&Project> {
        self.projects.iter().find(|p| p.id == id)
    }
    pub fn session(&self, id: &str) -> Option<&Session> {
        self.sessions.iter().find(|s| s.id == id)
    }
    pub fn context(&self, id: &str) -> Option<&ContextItem> {
        self.contexts.iter().find(|c| c.id == id)
    }
    pub fn chat(&self, id: &str) -> Option<&Chat> {
        self.chats.iter().find(|c| c.id == id)
    }
    pub fn active_session(&self) -> Option<&Session> {
        self.active_session_id
            .as_deref()
            .and_then(|id| self.session(id))
    }
}
