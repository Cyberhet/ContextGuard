//! Data directory location, path canonicalization and permission hardening.

use crate::error::{CgError, Result};
use std::path::{Path, PathBuf};

/// Where Crossguard keeps its state.
///
/// `CG_HOME` overrides the default (used by tests and for portable installs).
/// Defaults: macOS `~/Library/Application Support/Crossguard`,
/// Linux `$XDG_DATA_HOME/crossguard` or `~/.local/share/crossguard`,
/// Windows `%APPDATA%\Crossguard`.
///
/// Installs from before the rename keep their data where it is: when only the
/// old `ContextGuard` directory exists, it is used.
pub fn data_dir() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("CG_HOME") {
        let p = PathBuf::from(dir);
        if !p.is_absolute() {
            return Err(CgError::InvalidInput(
                "CG_HOME must be an absolute path".into(),
            ));
        }
        return Ok(p);
    }
    let (new, legacy) = default_dirs()?;
    Ok(if !new.exists() && legacy.exists() {
        legacy
    } else {
        new
    })
}

/// (current default, default before the rename from ContextGuard).
fn default_dirs() -> Result<(PathBuf, PathBuf)> {
    if cfg!(target_os = "windows") {
        let appdata =
            std::env::var_os("APPDATA").ok_or_else(|| CgError::Io("APPDATA is not set".into()))?;
        let base = PathBuf::from(appdata);
        return Ok((base.join("Crossguard"), base.join("ContextGuard")));
    }
    let home = home_dir()?;
    if cfg!(target_os = "macos") {
        let base = home.join("Library/Application Support");
        return Ok((base.join("Crossguard"), base.join("ContextGuard")));
    }
    let base = match std::env::var_os("XDG_DATA_HOME") {
        Some(x) if Path::new(&x).is_absolute() => PathBuf::from(x),
        _ => home.join(".local/share"),
    };
    Ok((base.join("crossguard"), base.join("contextguard")))
}

pub fn home_dir() -> Result<PathBuf> {
    let var = if cfg!(target_os = "windows") {
        "USERPROFILE"
    } else {
        "HOME"
    };
    std::env::var_os(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| CgError::Io(format!("{var} is not set to an absolute path")))
}

/// Expand a leading `~/` and canonicalize. The path must exist and be a directory.
/// Canonicalization resolves every symlink, so ownership decisions are made on
/// the real location, never on a name or a link.
pub fn canonical_dir(input: &str) -> Result<PathBuf> {
    let expanded = expand_tilde(input)?;
    let canon = std::fs::canonicalize(&expanded)
        .map_err(|e| CgError::InvalidInput(format!("path {input:?} cannot be resolved: {e}")))?;
    if !canon.is_dir() {
        return Err(CgError::InvalidInput(format!(
            "{input:?} is not a directory"
        )));
    }
    Ok(canon)
}

pub fn canonical_file(input: &str) -> Result<PathBuf> {
    let expanded = expand_tilde(input)?;
    let canon = std::fs::canonicalize(&expanded)
        .map_err(|e| CgError::InvalidInput(format!("file {input:?} cannot be resolved: {e}")))?;
    if !canon.is_file() {
        return Err(CgError::InvalidInput(format!(
            "{input:?} is not a regular file"
        )));
    }
    Ok(canon)
}

fn expand_tilde(input: &str) -> Result<PathBuf> {
    if input.contains('\0') {
        return Err(CgError::InvalidInput("path contains a NUL byte".into()));
    }
    if let Some(rest) = input.strip_prefix("~/") {
        Ok(home_dir()?.join(rest))
    } else if input == "~" {
        home_dir()
    } else {
        Ok(PathBuf::from(input))
    }
}

/// Is `child` equal to or inside `parent`? Compares whole path components,
/// so `/a/bc` is NOT inside `/a/b`.
pub fn is_within(child: &Path, parent: &Path) -> bool {
    child.starts_with(parent)
}

/// Effective user id of this process (Unix). Obtained by creating a temp file
/// and reading its owner, which avoids a libc dependency.
#[cfg(unix)]
pub fn current_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    let mut name = [0u8; 8];
    getrandom::fill(&mut name).ok()?;
    let hex: String = name.iter().map(|b| format!("{b:02x}")).collect();
    let path = std::env::temp_dir().join(format!(".cg-uid-{hex}"));
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .ok()?;
    let uid = file.metadata().ok().map(|m| m.uid());
    drop(file);
    let _ = std::fs::remove_file(&path);
    uid
}

#[cfg(not(unix))]
pub fn current_uid() -> Option<u32> {
    None
}

/// Create a directory readable only by its owner.
pub fn create_private_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    set_private(dir, true)
}

/// chmod 700 (dirs) / 600 (files) on Unix. No-op elsewhere (documented limitation).
pub fn set_private(path: &Path, is_dir: bool) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if is_dir { 0o700 } else { 0o600 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, is_dir);
    }
    Ok(())
}

/// Refuse to use a data directory that another user owns or that others can
/// write to: someone else could plant state there.
pub fn verify_data_dir_safe(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = std::fs::symlink_metadata(dir)?;
        if meta.file_type().is_symlink() {
            return Err(CgError::Denied(format!(
                "data directory {} is a symlink; refusing to use it",
                dir.display()
            )));
        }
        if let Some(uid) = current_uid() {
            if meta.uid() != uid {
                return Err(CgError::Denied(format!(
                    "data directory {} is owned by another user",
                    dir.display()
                )));
            }
        }
        if meta.permissions().mode() & 0o022 != 0 {
            return Err(CgError::Denied(format!(
                "data directory {} is writable by group or others; run `chmod 700` on it",
                dir.display()
            )));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_within_compares_components() {
        assert!(is_within(Path::new("/a/b/c"), Path::new("/a/b")));
        assert!(is_within(Path::new("/a/b"), Path::new("/a/b")));
        assert!(!is_within(Path::new("/a/bc"), Path::new("/a/b")));
    }

    #[cfg(unix)]
    #[test]
    fn uid_is_detected() {
        assert!(current_uid().is_some());
    }
}
