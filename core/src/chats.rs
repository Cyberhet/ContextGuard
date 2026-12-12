//! AI chat registry and the context-consistency checker.
//!
//! ContextGuard only stores what the browser tab already exposes: platform,
//! conversation id from the URL, and the tab title. It never reads
//! conversation content and cannot change what a provider's model remembers.

use crate::audit::Level;
use crate::error::{CgError, Result};
use crate::firewall::{self, AccessRequest, Destination, Environment, Operation, Resource};
use crate::ids;
use crate::model::{Chat, Classification, Platform, State};
use crate::storage::Store;
use serde::Serialize;

pub fn parse_platform(s: &str) -> Result<Platform> {
    match s {
        "claude" => Ok(Platform::Claude),
        "chatgpt" => Ok(Platform::Chatgpt),
        _ => Err(CgError::InvalidInput(format!("unsupported platform {s:?}"))),
    }
}

/// Extract a conversation id from a provider URL. Only exact known hosts and
/// path shapes are accepted.
///   claude.ai/chat/<id>
///   chatgpt.com/c/<id>   (also chatgpt.com/g/<gpt>/c/<id>)
pub fn conversation_id(platform: Platform, url: &str) -> Result<String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| CgError::InvalidInput("URL must start with https://".into()))?;
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let path = path.split(['?', '#']).next().unwrap_or("");
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let id = match (platform, host) {
        (Platform::Claude, "claude.ai") => match segs.as_slice() {
            ["chat", id] => Some(*id),
            _ => None,
        },
        (Platform::Chatgpt, "chatgpt.com") => match segs.as_slice() {
            ["c", id] => Some(*id),
            ["g", _, "c", id] => Some(*id),
            _ => None,
        },
        _ => None,
    };
    let id = id.ok_or_else(|| CgError::InvalidInput("not a conversation URL".into()))?;
    if id.is_empty()
        || id.len() > 128
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(CgError::InvalidInput(
            "conversation id has an unexpected format".into(),
        ));
    }
    Ok(id.to_string())
}

fn clean_title(title: &str) -> String {
    let t: String = title
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    t.trim().to_string()
}

/// Record that a conversation was seen. Returns the chat id.
/// A chat owned by another profile is never modified.
pub fn observe(
    state: &mut State,
    observer_profile_id: Option<&str>,
    platform: Platform,
    conversation_id: &str,
    title: &str,
    now: u64,
) -> Result<String> {
    let title = clean_title(title);
    if let Some(chat) = state
        .chats
        .iter_mut()
        .find(|c| c.platform == platform && c.conversation_id == conversation_id)
    {
        let mine = match (&chat.owner_profile_id, observer_profile_id) {
            (Some(owner), Some(obs)) => owner == obs,
            (None, _) => true,
            (Some(_), None) => false,
        };
        if mine {
            chat.last_seen = now;
            if !title.is_empty() {
                chat.title = title;
            }
            if chat.observed_by_profile_id.is_none() {
                chat.observed_by_profile_id = observer_profile_id.map(str::to_string);
            }
        }
        return Ok(chat.id.clone());
    }
    let suggestion = observer_profile_id.and_then(|p| suggest_project(state, p, &title));
    let chat = Chat {
        id: ids::new_id("cht")?,
        platform,
        conversation_id: conversation_id.to_string(),
        title,
        observed_by_profile_id: observer_profile_id.map(str::to_string),
        owner_profile_id: None,
        workspace_id: None,
        project_id: None,
        classification: if suggestion.is_some() {
            Classification::Suggested
        } else {
            Classification::Unassigned
        },
        suggested_project_id: suggestion,
        first_seen: now,
        last_seen: now,
    };
    let id = chat.id.clone();
    state.chats.push(chat);
    Ok(id)
}

/// Suggest a project when exactly one of the profile's project names appears
/// as a whole word in the title. Anything uncertain stays unassigned, and a
/// suggestion never assigns anything by itself.
pub fn suggest_project(state: &State, profile_id: &str, title: &str) -> Option<String> {
    let words: Vec<String> = title
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
        .filter(|w| !w.is_empty())
        .map(|w| w.to_ascii_lowercase())
        .collect();
    let candidates: Vec<&crate::model::Project> = state
        .projects
        .iter()
        .filter(|p| {
            state
                .workspace(&p.workspace_id)
                .is_some_and(|w| w.owner_profile_id == profile_id)
        })
        .filter(|p| words.contains(&p.name.to_ascii_lowercase()))
        .collect();
    match candidates.as_slice() {
        [one] => Some(one.id.clone()),
        _ => None,
    }
}

/// Assign a chat to a workspace (and optionally a project) of the session's profile.
pub struct Assignment<'a> {
    pub chat_id: &'a str,
    pub workspace_id: &'a str,
    pub project_id: Option<&'a str>,
}

pub fn assign(
    store: &Store,
    state: &mut State,
    env: &Environment,
    session_id: Option<&str>,
    a: Assignment,
    destination: Destination,
) -> Result<()> {
    let Assignment {
        chat_id,
        workspace_id,
        project_id,
    } = a;
    let (profile_id, _, _) = firewall::enforce(
        store,
        state,
        &AccessRequest {
            session_id,
            operation: Operation::AssignChat,
            resource: Resource::ChatAssignment {
                chat_id,
                workspace_id,
                project_id,
            },
            destination,
        },
        env,
    )?;
    let chat = state
        .chats
        .iter_mut()
        .find(|c| c.id == chat_id)
        .ok_or_else(|| CgError::NotFound("chat".into()))?;
    chat.owner_profile_id = Some(profile_id);
    chat.workspace_id = Some(workspace_id.to_string());
    chat.project_id = project_id.map(str::to_string);
    chat.classification = Classification::Confirmed;
    chat.suggested_project_id = None;
    store.save(state)
}

/// Chats visible to the session's profile.
pub fn visible<'a>(state: &'a State, env: &Environment, session_id: Option<&str>) -> Vec<&'a Chat> {
    state
        .chats
        .iter()
        .filter(|c| {
            matches!(
                firewall::authorize(
                    state,
                    &AccessRequest {
                        session_id,
                        operation: Operation::ViewChat,
                        resource: Resource::Chat(&c.id),
                        destination: Destination::Cli,
                    },
                    env,
                ),
                firewall::Decision::Allow { .. }
            )
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Finding {
    pub level: Level,
    pub message: String,
}

/// Compare the active session with a chat's registered ownership.
pub fn consistency(state: &State, session_id: Option<&str>, chat_id: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    let Some(chat) = state.chat(chat_id) else {
        return out;
    };
    let session = session_id.and_then(|s| state.session(s));
    let Some(session) = session else {
        out.push(Finding {
            level: Level::Warning,
            message: "No active ContextGuard session. Protected context is unavailable.".into(),
        });
        return out;
    };
    let profile_name = |id: &str| {
        state
            .profile(id)
            .map(|p| p.name.clone())
            .unwrap_or_else(|| "unknown".into())
    };
    match &chat.owner_profile_id {
        Some(owner) if *owner != session.profile_id => {
            out.push(Finding {
                level: Level::Block,
                message: format!(
                    "This conversation is registered to another profile ({}). Active profile: {}. Protected context access is blocked.",
                    profile_name(owner),
                    profile_name(&session.profile_id)
                ),
            });
        }
        Some(_) => {
            if chat.workspace_id.as_deref() != Some(session.workspace_id.as_str()) {
                let other = chat
                    .workspace_id
                    .as_deref()
                    .and_then(|w| state.workspace(w))
                    .map(|w| w.name.clone())
                    .unwrap_or_else(|| "none".into());
                out.push(Finding {
                    level: Level::Warning,
                    message: format!(
                        "This conversation belongs to your workspace {other}, not the active workspace. Avoid mixing project context."
                    ),
                });
            } else if let (Some(cp), Some(sp)) = (&chat.project_id, &session.project_id) {
                if cp != sp {
                    out.push(Finding {
                        level: Level::Warning,
                        message: "This conversation is assigned to a different project in this workspace.".into(),
                    });
                }
            }
        }
        None => {
            if chat
                .observed_by_profile_id
                .as_deref()
                .is_some_and(|o| o != session.profile_id)
            {
                out.push(Finding {
                    level: Level::Block,
                    message: "This conversation was first opened under another profile. Protected context access is blocked.".into(),
                });
            } else {
                out.push(Finding {
                    level: Level::Info,
                    message: "This conversation is not assigned to a workspace yet.".into(),
                });
            }
        }
    }
    out
}
