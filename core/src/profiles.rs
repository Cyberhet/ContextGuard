//! Profile management. A profile is a local identity bound to one GitHub account.

use crate::error::{CgError, Result};
use crate::identity::{resolve_profile, IdentityStatus};
use crate::ids;
use crate::model::{Profile, SessionStatus, State};
use crate::storage::Store;

pub fn add(state: &mut State, name: &str, github_login: &str, now: u64) -> Result<Profile> {
    ids::validate_name("profile", name)?;
    ids::validate_github_login(github_login)?;
    if state.profile_by_name(name).is_some() {
        return Err(CgError::Conflict(format!(
            "a profile named {name} already exists"
        )));
    }
    if let Some(other) = state
        .profiles
        .iter()
        .find(|p| p.github_login.eq_ignore_ascii_case(github_login))
    {
        return Err(CgError::Conflict(format!(
            "GitHub account {github_login} is already bound to profile {}; one account maps to one profile",
            other.name
        )));
    }
    let profile = Profile {
        id: ids::new_id("prf")?,
        name: name.to_string(),
        github_login: github_login.to_string(),
        enabled: true,
        created_at: now,
    };
    state.profiles.push(profile.clone());
    Ok(profile)
}

pub fn find<'a>(state: &'a State, name: &str) -> Result<&'a Profile> {
    state
        .profile_by_name(name)
        .ok_or_else(|| CgError::NotFound(format!("profile {name}")))
}

/// Modifying a profile requires being signed in to gh as that profile's account.
/// This stops one profile from disabling, renaming or deleting another.
pub fn require_owner(state: &State, identity: &IdentityStatus, name: &str) -> Result<String> {
    let target = find(state, name)?;
    let login = identity
        .login()
        .ok_or_else(|| CgError::Identity("cannot verify identity; is gh authenticated?".into()))?;
    if !target.github_login.eq_ignore_ascii_case(login) {
        return Err(CgError::Denied(format!(
            "profile {} can only be modified while signed in to GitHub as {} (currently {login})",
            target.name, target.github_login
        )));
    }
    Ok(target.id.clone())
}

pub fn set_enabled(state: &mut State, profile_id: &str, enabled: bool) -> Result<()> {
    let p = state
        .profiles
        .iter_mut()
        .find(|p| p.id == profile_id)
        .ok_or_else(|| CgError::NotFound("profile".into()))?;
    p.enabled = enabled;
    if !enabled {
        end_sessions_of(state, profile_id, "profile disabled");
    }
    Ok(())
}

pub fn rename(state: &mut State, profile_id: &str, new_name: &str) -> Result<()> {
    ids::validate_name("profile", new_name)?;
    if state
        .profiles
        .iter()
        .any(|p| p.id != profile_id && p.name.eq_ignore_ascii_case(new_name))
    {
        return Err(CgError::Conflict(format!(
            "a profile named {new_name} already exists"
        )));
    }
    let p = state
        .profiles
        .iter_mut()
        .find(|p| p.id == profile_id)
        .ok_or_else(|| CgError::NotFound("profile".into()))?;
    p.name = new_name.to_string();
    Ok(())
}

/// Delete a profile and everything it owns. Callers must have confirmed with the user.
pub fn delete(store: &Store, state: &mut State, profile_id: &str) -> Result<()> {
    if state.profile(profile_id).is_none() {
        return Err(CgError::NotFound("profile".into()));
    }
    end_sessions_of(state, profile_id, "profile deleted");
    let ws_ids: Vec<String> = state
        .workspaces
        .iter()
        .filter(|w| w.owner_profile_id == profile_id)
        .map(|w| w.id.clone())
        .collect();
    state.projects.retain(|p| !ws_ids.contains(&p.workspace_id));
    state
        .workspaces
        .retain(|w| w.owner_profile_id != profile_id);
    state.contexts.retain(|c| c.owner_profile_id != profile_id);
    state
        .chats
        .retain(|c| c.owner_profile_id.as_deref() != Some(profile_id));
    for c in state.chats.iter_mut() {
        if c.observed_by_profile_id.as_deref() == Some(profile_id) {
            c.observed_by_profile_id = None;
        }
    }
    state.sessions.retain(|s| s.profile_id != profile_id);
    state.profiles.retain(|p| p.id != profile_id);
    store.save(state)?;
    let dir = store.profile_dir(profile_id)?;
    if dir.exists() {
        std::fs::remove_dir_all(&dir)?;
    }
    Ok(())
}

fn end_sessions_of(state: &mut State, profile_id: &str, _why: &str) {
    for s in state
        .sessions
        .iter_mut()
        .filter(|s| s.profile_id == profile_id)
    {
        s.status = SessionStatus::Ended;
    }
    if state
        .active_session()
        .is_some_and(|s| s.profile_id == profile_id)
    {
        state.active_session_id = None;
    }
}

/// The profile for the current identity, failing closed.
pub fn current<'a>(state: &'a State, identity: &IdentityStatus) -> Result<&'a Profile> {
    resolve_profile(state, identity)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_names_and_logins_rejected() {
        let mut s = State::new();
        add(&mut s, "Het", "Cyberhet", 0).unwrap();
        assert!(matches!(
            add(&mut s, "het", "other", 0),
            Err(CgError::Conflict(_))
        ));
        assert!(matches!(
            add(&mut s, "Kirtan", "CYBERHET", 0),
            Err(CgError::Conflict(_))
        ));
        assert!(add(&mut s, "Kirtan", "kirtan-github", 0).is_ok());
    }

    #[test]
    fn invalid_identifiers_rejected() {
        let mut s = State::new();
        assert!(add(&mut s, "../Het", "Cyberhet", 0).is_err());
        assert!(add(&mut s, "Het", "bad login", 0).is_err());
    }

    #[test]
    fn only_owner_may_modify() {
        let mut s = State::new();
        add(&mut s, "Het", "Cyberhet", 0).unwrap();
        add(&mut s, "Kirtan", "kirtan-github", 0).unwrap();
        let kirtan = IdentityStatus::Verified {
            github_login: "kirtan-github".into(),
            source: "t".into(),
        };
        assert!(matches!(
            require_owner(&s, &kirtan, "Het"),
            Err(CgError::Denied(_))
        ));
        assert!(require_owner(&s, &kirtan, "Kirtan").is_ok());
    }
}
