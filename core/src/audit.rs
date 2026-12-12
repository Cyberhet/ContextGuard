//! Append-only security event log (JSON lines). Never contains tokens or file contents.

use crate::error::{CgError, Result};
use crate::paths;
use crate::time;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Info,
    Warning,
    Block,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub ts: u64,
    pub level: Level,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub message: String,
}

pub struct Audit {
    path: PathBuf,
}

impl Audit {
    pub fn new(path: PathBuf) -> Self {
        Audit { path }
    }

    pub fn record(
        &self,
        level: Level,
        kind: &str,
        profile_id: Option<&str>,
        session_id: Option<&str>,
        message: &str,
    ) -> Result<()> {
        let event = Event {
            ts: time::now(),
            level,
            kind: kind.to_string(),
            profile_id: profile_id.map(str::to_string),
            session_id: session_id.map(str::to_string),
            message: message.to_string(),
        };
        let mut line = serde_json::to_string(&event)
            .map_err(|e| CgError::Io(format!("serializing audit event: {e}")))?;
        line.push('\n');
        let existed = self.path.exists();
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        if !existed {
            paths::set_private(&self.path, false)?;
        }
        f.write_all(line.as_bytes())?;
        Ok(())
    }

    /// Most recent `limit` events, oldest first. Malformed lines are skipped
    /// and counted so a damaged log is visible instead of silently hidden.
    pub fn recent(&self, limit: usize) -> Result<(Vec<Event>, usize)> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((vec![], 0)),
            Err(e) => return Err(e.into()),
        };
        let mut bad = 0;
        let mut events: Vec<Event> = Vec::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            match serde_json::from_str(line) {
                Ok(e) => events.push(e),
                Err(_) => bad += 1,
            }
        }
        let skip = events.len().saturating_sub(limit);
        Ok((events.split_off(skip), bad))
    }
}
