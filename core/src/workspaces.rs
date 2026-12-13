//! Workspaces (directories owned by exactly one profile) and projects inside them.

use crate::error::{CgError, Result};
use crate::ids;
use crate::model::{Classification, GitPolicy, Project, State, Workspace};
use crate::paths;
use std::path::Path;

/// Register a directory as a workspace of `owner_profile_id`.
///
/// The path is canonicalized (symlinks resolved) and must not overlap any
/// existing workspace, of any profile. Overlap would make ownership of the
/// inner directory ambiguous.
pub fn add(
    state: &mut State,
    owner_profile_id: &str,
    name: &str,
    path: &str,
    now: u64,
) -> Result<Workspace> {
    ids::validate_name("workspace", name)?;
    if state.profile(owner_profile_id).is_none() {
        return Err(CgError::NotFound("owner profile".into()));
    }
    if state
        .workspaces
        .iter()
        .any(|w| w.owner_profile_id == owner_profile_id && w.name.eq_ignore_ascii_case(name))
    {
        return Err(CgError::Conflict(format!(
            "you already have a workspace named {name}"
        )));
    }
    let canon = paths::canonical_dir(path)?;
    if canon.parent().is_none() {
        return Err(CgError::InvalidInput(
            "the filesystem root cannot be a workspace".into(),
        ));
    }
    if let Ok(home) = paths::home_dir() {
        if std::fs::canonicalize(&home).ok().as_deref() == Some(canon.as_path()) {
            return Err(CgError::InvalidInput(
                "your whole home directory cannot be a workspace; choose a project folder".into(),
            ));
        }
    }
    if let Some(w) = state
        .workspaces
        .iter()
        .find(|w| paths::is_within(&canon, &w.path) || paths::is_within(&w.path, &canon))
    {
        let whose = if w.owner_profile_id == owner_profile_id {
            "your".to_string()
        } else {
            "another profile's".to_string()
        };
        return Err(CgError::Conflict(format!(
            "{} overlaps {whose} workspace {} ({})",
            canon.display(),
            w.name,
            w.path.display()
        )));
    }
    let ws = Workspace {
        id: ids::new_id("ws")?,
        name: name.to_string(),
        owner_profile_id: owner_profile_id.to_string(),
        path: canon,
        created_at: now,
        git: None,
    };
    state.workspaces.push(ws.clone());
    Ok(ws)
}

/// Workspace of `profile_id` with this name.
pub fn find_owned<'a>(state: &'a State, profile_id: &str, name: &str) -> Result<&'a Workspace> {
    state
        .workspaces
        .iter()
        .find(|w| w.owner_profile_id == profile_id && w.name.eq_ignore_ascii_case(name))
        .ok_or_else(|| CgError::NotFound(format!("workspace {name} in your profile")))
}

/// The workspace containing `dir` (after canonicalization), whoever owns it.
pub fn containing<'a>(state: &'a State, dir: &Path) -> Option<&'a Workspace> {
    let canon = std::fs::canonicalize(dir).ok()?;
    state
        .workspaces
        .iter()
        .find(|w| paths::is_within(&canon, &w.path))
}

/// Remove a workspace and what it owns from the state. Returns the
/// (profile id, context id) pairs whose stored content the caller must
/// delete after saving.
pub fn remove(state: &mut State, ws_id: &str) -> Result<Vec<(String, String)>> {
    if state
        .active_session()
        .is_some_and(|s| s.workspace_id == ws_id && s.status == crate::model::SessionStatus::Active)
    {
        return Err(CgError::Conflict(
            "the active session uses this workspace; run `cg session end` first".into(),
        ));
    }
    let project_ids: Vec<String> = state
        .projects
        .iter()
        .filter(|p| p.workspace_id == ws_id)
        .map(|p| p.id.clone())
        .collect();
    state.projects.retain(|p| p.workspace_id != ws_id);
    let in_ws = |c: &crate::model::ContextItem| {
        c.workspace_id.as_deref() == Some(ws_id)
            || c.project_id
                .as_ref()
                .is_some_and(|p| project_ids.contains(p))
    };
    let removed: Vec<(String, String)> = state
        .contexts
        .iter()
        .filter(|c| in_ws(c))
        .map(|c| (c.owner_profile_id.clone(), c.id.clone()))
        .collect();
    state.contexts.retain(|c| !in_ws(c));
    for c in state.chats.iter_mut() {
        if c.workspace_id.as_deref() == Some(ws_id) {
            c.workspace_id = None;
            c.project_id = None;
            c.classification = Classification::Unassigned;
        }
        if c.suggested_project_id
            .as_ref()
            .is_some_and(|p| project_ids.contains(p))
        {
            c.suggested_project_id = None;
            if c.classification == Classification::Suggested {
                c.classification = Classification::Unassigned;
            }
        }
    }
    state.workspaces.retain(|w| w.id != ws_id);
    Ok(removed)
}

pub fn set_git_policy(state: &mut State, ws_id: &str, policy: GitPolicy) -> Result<()> {
    if !policy.author_email.contains('@') || policy.author_email.len() > 254 {
        return Err(CgError::InvalidInput("author email looks invalid".into()));
    }
    let ws = state
        .workspaces
        .iter_mut()
        .find(|w| w.id == ws_id)
        .ok_or_else(|| CgError::NotFound("workspace".into()))?;
    ws.git = Some(policy);
    Ok(())
}

pub fn add_project(state: &mut State, ws_id: &str, name: &str, now: u64) -> Result<Project> {
    ids::validate_name("project", name)?;
    if state.workspace(ws_id).is_none() {
        return Err(CgError::NotFound("workspace".into()));
    }
    if state
        .projects
        .iter()
        .any(|p| p.workspace_id == ws_id && p.name.eq_ignore_ascii_case(name))
    {
        return Err(CgError::Conflict(format!(
            "project {name} already exists in this workspace"
        )));
    }
    let p = Project {
        id: ids::new_id("prj")?,
        name: name.to_string(),
        workspace_id: ws_id.to_string(),
        created_at: now,
    };
    state.projects.push(p.clone());
    Ok(p)
}

pub fn find_project<'a>(state: &'a State, ws_id: &str, name: &str) -> Result<&'a Project> {
    state
        .projects
        .iter()
        .find(|p| p.workspace_id == ws_id && p.name.eq_ignore_ascii_case(name))
        .ok_or_else(|| CgError::NotFound(format!("project {name} in this workspace")))
}
