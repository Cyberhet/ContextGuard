//! The context firewall: the single place where access decisions are made.
//!
//! [`authorize`] is a pure function of (state, request, environment). It runs
//! the same ordered checks for every caller (CLI, Git hooks, browser extension
//! host, agent hooks) and denies on the first failure. [`enforce`] wraps it
//! with the side effects: audit logging and suspending a session whose
//! identity changed.
//!
//! Nothing here depends on an AI model following instructions.

use crate::audit::Level;
use crate::error::{CgError, Result};
use crate::identity::IdentityStatus;
use crate::model::{SessionStatus, State, Verification};
use crate::storage::Store;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    UseWorkspace,
    ListContext,
    ReadContext,
    CreateContext,
    UpdateContext,
    DeleteContext,
    ViewChat,
    AssignChat,
    WriteInstructions,
    GitCommit,
    GitPush,
    GitFetch,
    GitPull,
    CreatePullRequest,
}

impl Operation {
    /// Minimum session verification for this operation. Destructive or
    /// externally visible operations need the user to have confirmed the
    /// profile by typing its name when the session started.
    pub fn required_verification(self) -> Verification {
        match self {
            Operation::DeleteContext
            | Operation::WriteInstructions
            | Operation::GitPush
            | Operation::CreatePullRequest => Verification::LocalConfirmed,
            _ => Verification::GithubAccount,
        }
    }

    fn is_git(self) -> bool {
        matches!(
            self,
            Operation::GitCommit
                | Operation::GitPush
                | Operation::GitFetch
                | Operation::GitPull
                | Operation::CreatePullRequest
        )
    }

    fn label(self) -> &'static str {
        match self {
            Operation::UseWorkspace => "use workspace",
            Operation::ListContext => "list context",
            Operation::ReadContext => "read context",
            Operation::CreateContext => "create context",
            Operation::UpdateContext => "modify context",
            Operation::DeleteContext => "delete context",
            Operation::ViewChat => "view chat",
            Operation::AssignChat => "assign chat",
            Operation::WriteInstructions => "write instruction file",
            Operation::GitCommit => "git commit",
            Operation::GitPush => "git push",
            Operation::GitFetch => "git fetch",
            Operation::GitPull => "git pull",
            Operation::CreatePullRequest => "create pull request",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Destination {
    Cli,
    Browser,
    InstructionFile,
    GitHook,
    AgentHook,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resource<'a> {
    Workspace(&'a str),
    Project(&'a str),
    Context(&'a str),
    NewContext {
        workspace_id: Option<&'a str>,
        project_id: Option<&'a str>,
    },
    Chat(&'a str),
    ChatAssignment {
        chat_id: &'a str,
        workspace_id: &'a str,
        project_id: Option<&'a str>,
    },
}

#[derive(Debug, Clone, Copy)]
pub struct AccessRequest<'a> {
    pub session_id: Option<&'a str>,
    pub operation: Operation,
    pub resource: Resource<'a>,
    pub destination: Destination,
}

/// Facts observed right now, outside the state file.
pub struct Environment<'a> {
    pub identity: &'a IdentityStatus,
    pub os_uid: Option<u32>,
    pub now: u64,
}

/// The ten checks, in the order they run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Check {
    SessionValid,
    Identity,
    ProfileEnabled,
    SessionOwner,
    WorkspaceOwner,
    ProjectInWorkspace,
    ContextOwner,
    OperationPermitted,
    Destination,
    VerificationLevel,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    Allow {
        profile_id: String,
        session_id: String,
        workspace_id: String,
    },
    Deny {
        check: Check,
        reason: String,
        /// The identity changed under an active session; the session must be suspended.
        suspend_session: bool,
    },
}

fn deny(check: Check, reason: impl Into<String>) -> Decision {
    Decision::Deny {
        check,
        reason: reason.into(),
        suspend_session: false,
    }
}

fn deny_and_suspend(check: Check, reason: impl Into<String>) -> Decision {
    Decision::Deny {
        check,
        reason: reason.into(),
        suspend_session: true,
    }
}

/// Decide whether `req` may proceed. Pure: no I/O, no mutation.
pub fn authorize(state: &State, req: &AccessRequest, env: &Environment) -> Decision {
    // 1. Session exists, is active and not expired.
    let Some(session_id) = req.session_id else {
        return deny(
            Check::SessionValid,
            "no active ContextGuard session (run `cg session start`)",
        );
    };
    let Some(session) = state.session(session_id) else {
        return deny(Check::SessionValid, "session does not exist");
    };
    match &session.status {
        SessionStatus::Active => {}
        SessionStatus::Suspended(why) => {
            return deny(
                Check::SessionValid,
                format!("session is suspended ({why}); end it and start a new one"),
            )
        }
        SessionStatus::Ended => return deny(Check::SessionValid, "session has ended"),
    }
    if env.now >= session.expires_at {
        return deny(Check::SessionValid, "session has expired; start a new one");
    }

    // 2. Identity is valid and is the same account the session was started with.
    let Some(login) = env.identity.login() else {
        let reason = match env.identity {
            IdentityStatus::Unavailable { reason } => reason.as_str(),
            IdentityStatus::Verified { .. } => "unknown",
        };
        return deny(Check::Identity, format!("identity unavailable: {reason}"));
    };
    if !login.eq_ignore_ascii_case(&session.github_login) {
        return deny_and_suspend(
            Check::Identity,
            format!(
                "GitHub account changed from {} to {login} during the session",
                session.github_login
            ),
        );
    }
    if session.os_uid.is_some() && session.os_uid != env.os_uid {
        return deny_and_suspend(
            Check::Identity,
            "operating-system user changed during the session",
        );
    }

    // 3. Profile exists, is enabled and is still bound to this account.
    let Some(profile) = state.profile(&session.profile_id) else {
        return deny(Check::ProfileEnabled, "session profile no longer exists");
    };
    if !profile.enabled {
        return deny(
            Check::ProfileEnabled,
            format!("profile {} is disabled", profile.name),
        );
    }
    if !profile.github_login.eq_ignore_ascii_case(login) {
        return deny_and_suspend(
            Check::ProfileEnabled,
            format!(
                "profile {} is no longer bound to GitHub account {login}",
                profile.name
            ),
        );
    }

    // 4. The session's workspace belongs to the session's profile.
    let Some(session_ws) = state.workspace(&session.workspace_id) else {
        return deny(Check::SessionOwner, "session workspace no longer exists");
    };
    if session_ws.owner_profile_id != profile.id {
        return deny(
            Check::SessionOwner,
            "session workspace is owned by another profile",
        );
    }

    // 5-7. Resource ownership.
    if let Some(d) = check_resource(state, req, session, &profile.id) {
        return d;
    }

    // 8-9. Operation and destination.
    if let Some(d) = check_operation_and_destination(state, req) {
        return d;
    }

    // 10. Verification strength.
    let needed = req.operation.required_verification();
    if session.verification < needed {
        return deny(
            Check::VerificationLevel,
            format!(
                "{} requires a session confirmed with the profile name (start one without --no-confirm)",
                req.operation.label()
            ),
        );
    }

    Decision::Allow {
        profile_id: profile.id.clone(),
        session_id: session.id.clone(),
        workspace_id: session.workspace_id.clone(),
    }
}

fn check_resource(
    state: &State,
    req: &AccessRequest,
    session: &crate::model::Session,
    profile_id: &str,
) -> Option<Decision> {
    let project_in_session_ws = |pid: &str| -> Option<Decision> {
        match state.project(pid) {
            None => Some(deny(Check::ProjectInWorkspace, "project does not exist")),
            Some(p) if p.workspace_id != session.workspace_id => Some(deny(
                Check::ProjectInWorkspace,
                "project belongs to a different workspace than this session",
            )),
            Some(_) => None,
        }
    };

    match req.resource {
        Resource::Workspace(wid) => match state.workspace(wid) {
            None => Some(deny(Check::WorkspaceOwner, "workspace does not exist")),
            Some(w) if w.owner_profile_id != profile_id => Some(deny(
                Check::WorkspaceOwner,
                format!("workspace {} belongs to another profile", w.name),
            )),
            Some(w) if w.id != session.workspace_id => Some(deny(
                Check::WorkspaceOwner,
                format!("workspace {} is not the workspace of this session", w.name),
            )),
            Some(_) => None,
        },
        Resource::Project(pid) => project_in_session_ws(pid),
        Resource::NewContext {
            workspace_id,
            project_id,
        } => {
            if let Some(wid) = workspace_id {
                if wid != session.workspace_id {
                    return Some(deny(
                        Check::WorkspaceOwner,
                        "context can only be added to the session's workspace",
                    ));
                }
            }
            project_id.and_then(project_in_session_ws)
        }
        Resource::Context(cid) => {
            let Some(ctx) = state.context(cid) else {
                // Same message whether it exists for someone else or not at all.
                return Some(deny(
                    Check::ContextOwner,
                    "context item not found for this profile",
                ));
            };
            if ctx.owner_profile_id != profile_id {
                return Some(deny(
                    Check::ContextOwner,
                    "context item not found for this profile",
                ));
            }
            if let Some(wid) = &ctx.workspace_id {
                if *wid != session.workspace_id {
                    return Some(deny(
                        Check::WorkspaceOwner,
                        "context item belongs to a different workspace than this session",
                    ));
                }
            }
            if let Some(pid) = &ctx.project_id {
                if let Some(d) = project_in_session_ws(pid) {
                    return Some(d);
                }
                if let Some(sp) = &session.project_id {
                    if sp != pid {
                        return Some(deny(
                            Check::ProjectInWorkspace,
                            "context item belongs to a different project than this session",
                        ));
                    }
                }
            }
            None
        }
        Resource::Chat(chat_id) => {
            let Some(chat) = state.chat(chat_id) else {
                return Some(deny(Check::ContextOwner, "chat not found"));
            };
            visible_chat(chat, profile_id)
        }
        Resource::ChatAssignment {
            chat_id,
            workspace_id,
            project_id,
        } => {
            let Some(chat) = state.chat(chat_id) else {
                return Some(deny(Check::ContextOwner, "chat not found"));
            };
            if let Some(d) = visible_chat(chat, profile_id) {
                return Some(d);
            }
            match state.workspace(workspace_id) {
                None => return Some(deny(Check::WorkspaceOwner, "workspace does not exist")),
                Some(w) if w.owner_profile_id != profile_id => {
                    return Some(deny(
                        Check::WorkspaceOwner,
                        "cannot assign a chat to another profile's workspace",
                    ))
                }
                Some(_) => {}
            }
            if let Some(pid) = project_id {
                match state.project(pid) {
                    Some(p) if p.workspace_id == workspace_id => {}
                    _ => {
                        return Some(deny(
                            Check::ProjectInWorkspace,
                            "project does not belong to the target workspace",
                        ))
                    }
                }
            }
            None
        }
    }
}

/// A chat is visible to a profile if that profile owns it, or if it is
/// unowned and was first observed under that profile's session.
fn visible_chat(chat: &crate::model::Chat, profile_id: &str) -> Option<Decision> {
    match (&chat.owner_profile_id, &chat.observed_by_profile_id) {
        (Some(owner), _) if owner == profile_id => None,
        (Some(_), _) => Some(deny(Check::ContextOwner, "chat belongs to another profile")),
        (None, Some(obs)) if obs != profile_id => Some(deny(
            Check::ContextOwner,
            "chat was observed under another profile",
        )),
        (None, _) => None,
    }
}

fn check_operation_and_destination(state: &State, req: &AccessRequest) -> Option<Decision> {
    let op = req.operation;

    // Destination rules that do not depend on the resource.
    match req.destination {
        Destination::Browser => {
            let allowed = matches!(
                op,
                Operation::UseWorkspace
                    | Operation::ListContext
                    | Operation::ReadContext
                    | Operation::ViewChat
                    | Operation::AssignChat
            );
            if !allowed {
                return Some(deny(
                    Check::Destination,
                    format!("the browser extension may not {}", op.label()),
                ));
            }
        }
        Destination::InstructionFile => {
            if !matches!(op, Operation::ReadContext | Operation::WriteInstructions) {
                return Some(deny(
                    Check::Destination,
                    "invalid destination for this operation",
                ));
            }
        }
        Destination::GitHook | Destination::AgentHook => {
            if !op.is_git() && op != Operation::UseWorkspace {
                return Some(deny(
                    Check::Destination,
                    "hooks may only perform Git checks",
                ));
            }
        }
        Destination::Cli => {}
    }

    // Per-item policy for context operations.
    if let Resource::Context(cid) = req.resource {
        let ctx = state.context(cid)?; // existence already checked
        let p = &ctx.policy;
        if matches!(op, Operation::UpdateContext | Operation::DeleteContext) && p.read_only {
            return Some(deny(Check::OperationPermitted, "context item is read-only"));
        }
        if op == Operation::ReadContext {
            let ok = match req.destination {
                Destination::Cli => p.allow_cli,
                Destination::Browser => p.allow_browser,
                Destination::InstructionFile => p.allow_instruction_files,
                Destination::GitHook | Destination::AgentHook => false,
            };
            if !ok {
                return Some(deny(
                    Check::Destination,
                    "this context item's policy does not allow that destination",
                ));
            }
        }
    }
    None
}

/// Authorize and apply side effects. Returns the allow details, or
/// `CgError::Denied` after recording the denial in the audit log.
/// A session whose identity changed is suspended and saved immediately.
pub fn enforce(
    store: &Store,
    state: &mut State,
    req: &AccessRequest,
    env: &Environment,
) -> Result<(String, String, String)> {
    let decision = authorize(state, req, env);
    let audit = store.audit();
    let profile_hint = req
        .session_id
        .and_then(|s| state.session(s))
        .map(|s| s.profile_id.clone());
    match decision {
        Decision::Allow {
            profile_id,
            session_id,
            workspace_id,
        } => {
            if !matches!(
                req.operation,
                Operation::ListContext | Operation::ViewChat | Operation::UseWorkspace
            ) {
                audit.record(
                    Level::Info,
                    "allow",
                    Some(&profile_id),
                    Some(&session_id),
                    &format!("{} via {:?}", req.operation.label(), req.destination),
                )?;
            }
            Ok((profile_id, session_id, workspace_id))
        }
        Decision::Deny {
            check,
            reason,
            suspend_session,
        } => {
            if suspend_session {
                if let Some(sid) = req.session_id {
                    if let Some(s) = state.sessions.iter_mut().find(|s| s.id == sid) {
                        s.status = SessionStatus::Suspended(reason.clone());
                    }
                    store.save(state)?;
                }
            }
            audit.record(
                Level::Block,
                "deny",
                profile_hint.as_deref(),
                req.session_id,
                &format!(
                    "{} via {:?} blocked at {:?}: {reason}",
                    req.operation.label(),
                    req.destination,
                    check
                ),
            )?;
            Err(CgError::Denied(reason))
        }
    }
}
