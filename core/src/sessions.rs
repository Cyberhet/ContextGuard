//! Sessions bind (identity, profile, workspace, project) for a limited time.

use crate::error::{CgError, Result};
use crate::identity::{resolve_profile, IdentityStatus};
use crate::ids;
use crate::model::{Session, SessionStatus, State, Verification};

pub const DEFAULT_TTL_HOURS: u64 = 8;
pub const MAX_TTL_HOURS: u64 = 24 * 7;

pub struct StartRequest<'a> {
    pub workspace_id: &'a str,
    pub project_id: Option<&'a str>,
    pub verification: Verification,
    pub ttl_hours: u64,
}

pub fn start(
    state: &mut State,
    identity: &IdentityStatus,
    os_uid: Option<u32>,
    req: StartRequest,
    now: u64,
) -> Result<Session> {
    if let Some(cur) = state.active_session() {
        if cur.status == SessionStatus::Active && now < cur.expires_at {
            return Err(CgError::Conflict(
                "a session is already active; run `cg session end` before starting another".into(),
            ));
        }
    }
    if req.ttl_hours == 0 || req.ttl_hours > MAX_TTL_HOURS {
        return Err(CgError::InvalidInput(format!(
            "session length must be between 1 and {MAX_TTL_HOURS} hours"
        )));
    }
    let profile = resolve_profile(state, identity)?;
    let login = profile.github_login.clone();
    let profile_id = profile.id.clone();
    let ws = state
        .workspace(req.workspace_id)
        .ok_or_else(|| CgError::NotFound("workspace".into()))?;
    if ws.owner_profile_id != profile_id {
        return Err(CgError::Denied(format!(
            "workspace {} belongs to another profile",
            ws.name
        )));
    }
    if let Some(pid) = req.project_id {
        match state.project(pid) {
            Some(p) if p.workspace_id == req.workspace_id => {}
            _ => return Err(CgError::Denied("project is not in that workspace".into())),
        }
    }
    let session = Session {
        id: ids::new_id("ses")?,
        profile_id,
        workspace_id: req.workspace_id.to_string(),
        project_id: req.project_id.map(str::to_string),
        github_login: login,
        os_uid,
        verification: req.verification,
        created_at: now,
        expires_at: now + req.ttl_hours * 3600,
        status: SessionStatus::Active,
    };
    state.sessions.push(session.clone());
    state.active_session_id = Some(session.id.clone());
    // Keep the file small: drop finished sessions older than 30 days.
    let cutoff = now.saturating_sub(30 * 86_400);
    state
        .sessions
        .retain(|s| s.status == SessionStatus::Active || s.expires_at > cutoff);
    Ok(session)
}

/// End the active session and revoke its authorization.
pub fn end(state: &mut State) -> Result<Session> {
    let id = state
        .active_session_id
        .take()
        .ok_or_else(|| CgError::NotFound("no active session".into()))?;
    let s = state
        .sessions
        .iter_mut()
        .find(|s| s.id == id)
        .ok_or_else(|| CgError::NotFound("session".into()))?;
    s.status = SessionStatus::Ended;
    Ok(s.clone())
}
