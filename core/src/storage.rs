//! Local storage: one JSON state file, written atomically under an exclusive lock.
//!
//! Layout inside the data directory:
//! ```text
//! state.json                      profiles, workspaces, sessions, chats, context metadata
//! state.lock                      exclusive lock held while a command runs
//! audit.log                       append-only JSON lines (security events)
//! profiles/<profile-id>/contexts/<context-id>.txt   context content
//! ```
//! Directories are keyed by generated IDs, never by user-supplied names, so a
//! profile name can never be used for path traversal.

use crate::audit::Audit;
use crate::error::{CgError, Result};
use crate::ids;
use crate::model::{State, STATE_VERSION};
use crate::paths;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

pub struct Store {
    dir: PathBuf,
    // Held for the lifetime of the Store; released on drop.
    _lock: File,
}

impl Store {
    /// Create the data directory and an empty state file if missing.
    /// Returns true if a new state was created.
    pub fn init(dir: &Path) -> Result<bool> {
        paths::create_private_dir(dir)?;
        paths::verify_data_dir_safe(dir)?;
        let store = Store::lock(dir)?;
        let state_path = store.state_path();
        if state_path.exists() {
            // Make sure the existing file is readable before claiming success.
            store.load()?;
            return Ok(false);
        }
        store.save(&State::new())?;
        Ok(true)
    }

    /// Open the default data directory and load state.
    pub fn open_default() -> Result<(Store, State)> {
        Store::open(&paths::data_dir()?)
    }

    pub fn open(dir: &Path) -> Result<(Store, State)> {
        if !dir.join("state.json").exists() {
            return Err(CgError::NotInitialized(format!(
                "no ContextGuard data at {}; run `cg init`",
                dir.display()
            )));
        }
        paths::verify_data_dir_safe(dir)?;
        let store = Store::lock(dir)?;
        let state = store.load()?;
        Ok((store, state))
    }

    fn lock(dir: &Path) -> Result<Store> {
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join("state.lock"))?;
        // Blocks until other ContextGuard processes finish: concurrent commands
        // are serialized instead of overwriting each other.
        lock.lock()
            .map_err(|e| CgError::Io(format!("could not lock state: {e}")))?;
        Ok(Store {
            dir: dir.to_path_buf(),
            _lock: lock,
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn state_path(&self) -> PathBuf {
        self.dir.join("state.json")
    }

    fn load(&self) -> Result<State> {
        let path = self.state_path();
        let text = std::fs::read_to_string(&path)?;
        let state: State = serde_json::from_str(&text).map_err(|e| {
            CgError::CorruptState(format!(
                "{} could not be parsed ({e}). It was NOT modified. Restore it from a backup \
                 or move it aside and run `cg init` to start fresh.",
                path.display()
            ))
        })?;
        if state.version != STATE_VERSION {
            return Err(CgError::CorruptState(format!(
                "state version {} is not supported by this build (expected {STATE_VERSION})",
                state.version
            )));
        }
        Ok(state)
    }

    pub fn save(&self, state: &State) -> Result<()> {
        let json = serde_json::to_vec_pretty(state)
            .map_err(|e| CgError::Io(format!("serializing state: {e}")))?;
        write_private_atomic(&self.state_path(), &json)
    }

    pub fn audit(&self) -> Audit {
        Audit::new(self.dir.join("audit.log"))
    }

    /// Path of a context item's content. Both IDs are validated so that a
    /// tampered state file cannot point outside the data directory.
    pub fn context_path(&self, profile_id: &str, context_id: &str) -> Result<PathBuf> {
        if !ids::looks_like_id("prf", profile_id) || !ids::looks_like_id("ctx", context_id) {
            return Err(CgError::CorruptState(
                "context or profile id has an unexpected format".into(),
            ));
        }
        Ok(self
            .dir
            .join("profiles")
            .join(profile_id)
            .join("contexts")
            .join(format!("{context_id}.txt")))
    }

    pub fn profile_dir(&self, profile_id: &str) -> Result<PathBuf> {
        if !ids::looks_like_id("prf", profile_id) {
            return Err(CgError::CorruptState(
                "profile id has an unexpected format".into(),
            ));
        }
        Ok(self.dir.join("profiles").join(profile_id))
    }
}

/// Write to a temp file in the same directory, fsync, then rename over the
/// target. A crash leaves either the old or the new file, never a torn one.
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| CgError::Io(format!("{} has no parent directory", path.display())))?;
    paths::create_private_dir(dir)?;
    let tmp = dir.join(format!(
        ".{}.tmp-{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("file"),
        std::process::id()
    ));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        paths::set_private(&tmp, false)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    // Persist the rename itself (Unix). Best effort elsewhere.
    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::path::PathBuf;

    /// Fresh private temp directory for a test.
    pub fn temp_dir(tag: &str) -> PathBuf {
        let id = crate::ids::new_id("t").unwrap();
        let dir = std::env::temp_dir().join(format!("cg-{tag}-{id}"));
        std::fs::create_dir_all(&dir).unwrap();
        crate::paths::set_private(&dir, true).unwrap();
        dir
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::temp_dir;
    use super::*;

    #[test]
    fn init_open_save_roundtrip() {
        let dir = temp_dir("store");
        assert!(Store::init(&dir).unwrap());
        assert!(!Store::init(&dir).unwrap());
        let (store, mut state) = Store::open(&dir).unwrap();
        state.allowed_extension_ids.push("x".into());
        store.save(&state).unwrap();
        drop(store);
        let (_s, again) = Store::open(&dir).unwrap();
        assert_eq!(again.allowed_extension_ids, vec!["x".to_string()]);
    }

    #[test]
    fn corrupted_state_is_reported_and_left_untouched() {
        let dir = temp_dir("corrupt");
        Store::init(&dir).unwrap();
        std::fs::write(dir.join("state.json"), b"{ not json").unwrap();
        match Store::open(&dir) {
            Err(CgError::CorruptState(_)) => {}
            other => panic!("expected CorruptState, got {:?}", other.err()),
        }
        assert_eq!(
            std::fs::read(dir.join("state.json")).unwrap(),
            b"{ not json"
        );
        // init must not clobber it either.
        assert!(Store::init(&dir).is_err());
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let dir = temp_dir("unknown");
        Store::init(&dir).unwrap();
        std::fs::write(dir.join("state.json"), br#"{"version":1,"admin":true}"#).unwrap();
        assert!(matches!(Store::open(&dir), Err(CgError::CorruptState(_))));
    }

    #[test]
    fn uninitialized_dir_is_reported() {
        let dir = temp_dir("uninit");
        assert!(matches!(Store::open(&dir), Err(CgError::NotInitialized(_))));
    }

    #[cfg(unix)]
    #[test]
    fn world_writable_data_dir_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("perm");
        Store::init(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(Store::open(&dir), Err(CgError::Denied(_))));
    }

    #[test]
    fn context_path_rejects_tampered_ids() {
        let dir = temp_dir("ctxpath");
        Store::init(&dir).unwrap();
        let (store, _) = Store::open(&dir).unwrap();
        assert!(store
            .context_path("../../etc", "ctx_0011223344556677")
            .is_err());
        assert!(store
            .context_path("prf_0011223344556677", "ctx_../../x")
            .is_err());
        assert!(store
            .context_path("prf_0011223344556677", "ctx_0011223344556677")
            .is_ok());
    }
}
