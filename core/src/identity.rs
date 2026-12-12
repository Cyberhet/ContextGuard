//! Identity engine.
//!
//! The initial provider is the GitHub CLI: `gh api user --jq .login` returns the
//! account gh is currently authenticated as. That identifies a GitHub ACCOUNT,
//! not the person at the keyboard. Anyone who can use this OS account can use
//! its gh login. For real separation between people, use separate OS accounts.
//!
//! ContextGuard never reads, stores or prints the token itself.

use crate::error::{CgError, Result};
use crate::ids;
use crate::model::{Profile, State};
use crate::process::{self, RunError};
use serde::Serialize;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum IdentityStatus {
    Verified {
        github_login: String,
        /// Where gh got its credentials, e.g. "gh keyring" or "GH_TOKEN environment variable".
        source: String,
    },
    Unavailable {
        reason: String,
    },
}

impl IdentityStatus {
    pub fn login(&self) -> Option<&str> {
        match self {
            IdentityStatus::Verified { github_login, .. } => Some(github_login),
            IdentityStatus::Unavailable { .. } => None,
        }
    }
}

/// Anything that can tell us the current account. Tests use a fixed provider;
/// the CLI uses [`GhCli`].
pub trait IdentityProvider {
    fn current(&self) -> IdentityStatus;
}

pub struct GhCli;

impl IdentityProvider for GhCli {
    fn current(&self) -> IdentityStatus {
        let source = token_source();
        let out = process::run(
            "gh",
            &["api", "user", "--jq", ".login"],
            None,
            Duration::from_secs(15),
        );
        match out {
            Err(RunError::NotInstalled) => IdentityStatus::Unavailable {
                reason: "GitHub CLI (gh) is not installed. Install it from https://cli.github.com".into(),
            },
            Err(RunError::TimedOut) => IdentityStatus::Unavailable {
                reason: "GitHub CLI did not answer within 15 seconds".into(),
            },
            Err(RunError::Other(m)) => IdentityStatus::Unavailable { reason: m },
            Ok(o) if !o.success => IdentityStatus::Unavailable {
                reason: format!(
                    "GitHub CLI is not authenticated or could not reach GitHub ({}). Run `gh auth login`.",
                    first_line(&o.stderr)
                ),
            },
            Ok(o) => {
                let login = o.stdout.trim();
                // Exactly one valid login, nothing else.
                if login.lines().count() != 1 || ids::validate_github_login(login).is_err() {
                    IdentityStatus::Unavailable {
                        reason: "GitHub CLI returned an unexpected account name".into(),
                    }
                } else {
                    IdentityStatus::Verified {
                        github_login: login.to_string(),
                        source,
                    }
                }
            }
        }
    }
}

/// gh prefers GH_TOKEN, then GITHUB_TOKEN, then its stored login. When a token
/// variable is set, the account in use may differ from `gh auth status`'s
/// "active" account, so we report it. We only check presence, never the value.
fn token_source() -> String {
    for var in ["GH_TOKEN", "GITHUB_TOKEN"] {
        if std::env::var_os(var).is_some_and(|v| !v.is_empty()) {
            return format!("{var} environment variable");
        }
    }
    "gh stored login".into()
}

fn first_line(s: &str) -> String {
    let line = s
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("no details");
    line.chars().take(160).collect()
}

/// Fixed identity, for tests and for the decision logic's unit tests.
pub struct StaticIdentity(pub IdentityStatus);

impl IdentityProvider for StaticIdentity {
    fn current(&self) -> IdentityStatus {
        self.0.clone()
    }
}

/// Map an identity to exactly one enabled profile. Fails closed on a missing,
/// unknown, disabled or ambiguous identity. Never falls back to a default profile.
pub fn resolve_profile<'a>(state: &'a State, identity: &IdentityStatus) -> Result<&'a Profile> {
    let login = match identity {
        IdentityStatus::Verified { github_login, .. } => github_login,
        IdentityStatus::Unavailable { reason } => return Err(CgError::Identity(reason.clone())),
    };
    let matches: Vec<&Profile> = state
        .profiles
        .iter()
        .filter(|p| p.github_login.eq_ignore_ascii_case(login))
        .collect();
    match matches.as_slice() {
        [] => Err(CgError::Identity(format!(
            "GitHub account {login} is not mapped to any ContextGuard profile"
        ))),
        [p] if !p.enabled => Err(CgError::Denied(format!("profile {} is disabled", p.name))),
        [p] => Ok(p),
        _ => Err(CgError::Identity(format!(
            "GitHub account {login} maps to more than one profile; refusing to guess"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Profile;

    fn state_with(profiles: &[(&str, &str, bool)]) -> State {
        let mut s = State::new();
        for (i, (name, login, enabled)) in profiles.iter().enumerate() {
            s.profiles.push(Profile {
                id: format!("prf_{i:016x}"),
                name: name.to_string(),
                github_login: login.to_string(),
                enabled: *enabled,
                created_at: 0,
            });
        }
        s
    }

    fn verified(login: &str) -> IdentityStatus {
        IdentityStatus::Verified {
            github_login: login.into(),
            source: "test".into(),
        }
    }

    #[test]
    fn valid_identity_maps_to_profile() {
        let s = state_with(&[("Het", "Cyberhet", true), ("Kirtan", "kirtan-github", true)]);
        assert_eq!(
            resolve_profile(&s, &verified("cyberhet")).unwrap().name,
            "Het"
        );
        assert_eq!(
            resolve_profile(&s, &verified("kirtan-github"))
                .unwrap()
                .name,
            "Kirtan"
        );
    }

    #[test]
    fn unknown_account_is_rejected() {
        let s = state_with(&[("Het", "Cyberhet", true)]);
        assert!(matches!(
            resolve_profile(&s, &verified("someone")),
            Err(CgError::Identity(_))
        ));
    }

    #[test]
    fn missing_identity_is_rejected() {
        let s = state_with(&[("Het", "Cyberhet", true)]);
        let id = IdentityStatus::Unavailable {
            reason: "gh missing".into(),
        };
        assert!(matches!(
            resolve_profile(&s, &id),
            Err(CgError::Identity(_))
        ));
    }

    #[test]
    fn disabled_profile_is_rejected() {
        let s = state_with(&[("Het", "Cyberhet", false)]);
        assert!(matches!(
            resolve_profile(&s, &verified("Cyberhet")),
            Err(CgError::Denied(_))
        ));
    }

    #[test]
    fn ambiguous_identity_is_rejected() {
        // Cannot be created through the CLI, but a hand-edited state must still fail closed.
        let s = state_with(&[("Het", "Cyberhet", true), ("Het2", "CYBERHET", true)]);
        assert!(matches!(
            resolve_profile(&s, &verified("Cyberhet")),
            Err(CgError::Identity(_))
        ));
    }
}
