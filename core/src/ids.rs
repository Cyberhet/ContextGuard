//! Identifier generation and input validation.

use crate::error::{CgError, Result};

/// New random identifier such as `prf_3f9a1c0d8e7b6a52`.
/// IDs are what security decisions use; display names are only labels.
pub fn new_id(prefix: &str) -> Result<String> {
    let mut buf = [0u8; 8];
    getrandom::fill(&mut buf)
        .map_err(|e| CgError::Io(format!("system random generator failed: {e}")))?;
    let hex: String = buf.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("{prefix}_{hex}"))
}

/// Profile, workspace and project names: 1-32 chars, letters, digits, `_` and `-`,
/// starting with a letter or digit. This rules out path separators, `..`,
/// whitespace and control characters.
pub fn validate_name(kind: &str, name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 32
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if ok {
        Ok(())
    } else {
        Err(CgError::InvalidInput(format!(
            "{kind} name {name:?} must be 1-32 characters of letters, digits, '_' or '-', starting with a letter or digit"
        )))
    }
}

/// GitHub login rules: 1-39 chars, alphanumeric or single hyphens,
/// no leading/trailing hyphen.
pub fn validate_github_login(login: &str) -> Result<()> {
    let ok = !login.is_empty()
        && login.len() <= 39
        && !login.starts_with('-')
        && !login.ends_with('-')
        && !login.contains("--")
        && login.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    if ok {
        Ok(())
    } else {
        Err(CgError::InvalidInput(format!(
            "{login:?} is not a valid GitHub login"
        )))
    }
}

/// IDs we generated look like `prefix_` + 16 hex chars.
pub fn looks_like_id(prefix: &str, id: &str) -> bool {
    id.strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix('_'))
        .is_some_and(|hex| hex.len() == 16 && hex.chars().all(|c| c.is_ascii_hexdigit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique_and_well_formed() {
        let a = new_id("prf").unwrap();
        let b = new_id("prf").unwrap();
        assert_ne!(a, b);
        assert!(looks_like_id("prf", &a));
        assert!(!looks_like_id("ws", &a));
    }

    #[test]
    fn names_reject_traversal_and_separators() {
        for bad in [
            "",
            "..",
            "../Het",
            "a/b",
            "a\\b",
            "has space",
            "-lead",
            "x".repeat(33).as_str(),
            "nul\0",
        ] {
            assert!(
                validate_name("profile", bad).is_err(),
                "{bad:?} should be rejected"
            );
        }
        for good in ["Het", "Kirtan", "Open_Source", "proj-1"] {
            assert!(validate_name("profile", good).is_ok());
        }
    }

    #[test]
    fn github_logins_validated() {
        assert!(validate_github_login("Cyberhet").is_ok());
        assert!(validate_github_login("kirtan-github").is_ok());
        for bad in ["", "-x", "x-", "a--b", "a b", "a/b", &"x".repeat(40)] {
            assert!(validate_github_login(bad).is_err(), "{bad:?}");
        }
    }
}
