//! Registered context items. Content is only ever read through [`read`], which
//! calls the firewall first. There is no other function that returns content.

use crate::error::{CgError, Result};
use crate::firewall::{self, AccessRequest, Destination, Environment, Operation, Resource};
use crate::ids;
use crate::model::{AccessPolicy, ContextItem, ContextKind, State};
use crate::paths;
use crate::storage::{self, Store};

pub const MAX_CONTEXT_BYTES: usize = 1024 * 1024;

pub struct NewContext<'a> {
    pub title: &'a str,
    pub kind: ContextKind,
    /// Explicit file chosen by the user. ContextGuard never discovers files on its own.
    pub file: &'a str,
    /// true: visible from any workspace of the profile. false: this workspace only.
    pub profile_scope: bool,
    pub project_id: Option<&'a str>,
    pub policy: AccessPolicy,
}

pub fn add(
    store: &Store,
    state: &mut State,
    env: &Environment,
    session_id: Option<&str>,
    new: NewContext,
) -> Result<ContextItem> {
    let ws_id = session_id
        .and_then(|s| state.session(s))
        .map(|s| s.workspace_id.clone());
    let workspace_id = if new.profile_scope {
        None
    } else {
        ws_id.clone()
    };
    let (profile_id, _sid, _wid) = firewall::enforce(
        store,
        state,
        &AccessRequest {
            session_id,
            operation: Operation::CreateContext,
            resource: Resource::NewContext {
                workspace_id: workspace_id.as_deref(),
                project_id: new.project_id,
            },
            destination: Destination::Cli,
        },
        env,
    )?;

    let title = new.title.trim();
    if title.is_empty() || title.len() > 200 || title.chars().any(char::is_control) {
        return Err(CgError::InvalidInput(
            "title must be 1-200 printable characters".into(),
        ));
    }
    let (path, bytes) = read_source(store, state, &profile_id, new.file)?;

    let now = env.now;
    let item = ContextItem {
        id: ids::new_id("ctx")?,
        owner_profile_id: profile_id.clone(),
        workspace_id,
        project_id: new.project_id.map(str::to_string),
        kind: new.kind,
        title: title.to_string(),
        source: path.display().to_string(),
        created_at: now,
        modified_at: now,
        policy: new.policy,
    };
    storage::write_private_atomic(&store.context_path(&profile_id, &item.id)?, &bytes)?;
    state.contexts.push(item.clone());
    store.save(state)?;
    Ok(item)
}

/// Read a file the user wants to register as `profile_id`'s context. Refuses
/// files inside another profile's workspace and files in ContextGuard's own
/// data directory (another profile's stored content), and anything that is
/// not UTF-8 text under [`MAX_CONTEXT_BYTES`].
fn read_source(
    store: &Store,
    state: &State,
    profile_id: &str,
    file: &str,
) -> Result<(std::path::PathBuf, Vec<u8>)> {
    let path = paths::canonical_file(file)?;
    if let Some(w) = state
        .workspaces
        .iter()
        .find(|w| paths::is_within(&path, &w.path))
    {
        if w.owner_profile_id != profile_id {
            return Err(CgError::Denied(
                "that file is inside another profile's workspace".into(),
            ));
        }
    }
    let data_dir = std::fs::canonicalize(store.dir()).unwrap_or_else(|_| store.dir().to_path_buf());
    if paths::is_within(&path, &data_dir) {
        return Err(CgError::Denied(
            "files in ContextGuard's data directory cannot be registered as context".into(),
        ));
    }
    let too_big = || {
        CgError::InvalidInput(format!(
            "file is larger than {} KiB",
            MAX_CONTEXT_BYTES / 1024
        ))
    };
    if std::fs::metadata(&path)?.len() > MAX_CONTEXT_BYTES as u64 {
        return Err(too_big());
    }
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(std::fs::File::open(&path)?, MAX_CONTEXT_BYTES as u64 + 1),
        &mut bytes,
    )?;
    if bytes.len() > MAX_CONTEXT_BYTES {
        return Err(too_big());
    }
    if std::str::from_utf8(&bytes).is_err() {
        return Err(CgError::InvalidInput(
            "context files must be UTF-8 text".into(),
        ));
    }
    Ok((path, bytes))
}

/// Metadata of every item the session may see. Each item is checked by the firewall.
pub fn list<'a>(
    state: &'a State,
    env: &Environment,
    session_id: Option<&str>,
) -> Vec<&'a ContextItem> {
    state
        .contexts
        .iter()
        .filter(|c| {
            matches!(
                firewall::authorize(
                    state,
                    &AccessRequest {
                        session_id,
                        operation: Operation::ListContext,
                        resource: Resource::Context(&c.id),
                        destination: Destination::Cli,
                    },
                    env,
                ),
                firewall::Decision::Allow { .. }
            )
        })
        .collect()
}

/// Read an item's content for `destination`, if the firewall allows it.
pub fn read(
    store: &Store,
    state: &mut State,
    env: &Environment,
    session_id: Option<&str>,
    context_id: &str,
    destination: Destination,
) -> Result<(ContextItem, String)> {
    firewall::enforce(
        store,
        state,
        &AccessRequest {
            session_id,
            operation: Operation::ReadContext,
            resource: Resource::Context(context_id),
            destination,
        },
        env,
    )?;
    let item = state
        .context(context_id)
        .cloned()
        .ok_or_else(|| CgError::NotFound("context item".into()))?;
    let path = store.context_path(&item.owner_profile_id, &item.id)?;
    let content = std::fs::read_to_string(&path)
        .map_err(|e| CgError::Io(format!("context content unreadable: {e}")))?;
    Ok((item, content))
}

pub fn update_content(
    store: &Store,
    state: &mut State,
    env: &Environment,
    session_id: Option<&str>,
    context_id: &str,
    file: &str,
) -> Result<()> {
    let (profile_id, _, _) = firewall::enforce(
        store,
        state,
        &AccessRequest {
            session_id,
            operation: Operation::UpdateContext,
            resource: Resource::Context(context_id),
            destination: Destination::Cli,
        },
        env,
    )?;
    let (_path, bytes) = read_source(store, state, &profile_id, file)?;
    let item = state
        .contexts
        .iter_mut()
        .find(|c| c.id == context_id)
        .ok_or_else(|| CgError::NotFound("context item".into()))?;
    item.modified_at = env.now;
    let target = store.context_path(&item.owner_profile_id, &item.id)?;
    storage::write_private_atomic(&target, &bytes)?;
    store.save(state)
}

pub fn delete(
    store: &Store,
    state: &mut State,
    env: &Environment,
    session_id: Option<&str>,
    context_id: &str,
) -> Result<()> {
    firewall::enforce(
        store,
        state,
        &AccessRequest {
            session_id,
            operation: Operation::DeleteContext,
            resource: Resource::Context(context_id),
            destination: Destination::Cli,
        },
        env,
    )?;
    let item = state
        .context(context_id)
        .cloned()
        .ok_or_else(|| CgError::NotFound("context item".into()))?;
    state.contexts.retain(|c| c.id != context_id);
    store.save(state)?;
    let path = store.context_path(&item.owner_profile_id, &item.id)?;
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}
