//! Project instruction generator (CROSSGUARD.md, CLAUDE.md, AGENTS.md).
//!
//! The generated text lives between marker comments. Everything outside the
//! markers is the user's and is preserved. Instruction files are guidance for
//! AI tools, NOT enforcement; the firewall and Git hooks are the enforcement.

use crate::diff;
use crate::error::{CgError, Result};
use crate::firewall::{self, AccessRequest, Destination, Environment, Operation, Resource};
use crate::model::State;
use crate::storage::Store;
use std::path::PathBuf;

pub const BEGIN: &str = "<!-- crossguard:begin (generated; edit outside these markers) -->";
pub const END: &str = "<!-- crossguard:end -->";
/// Markers written before the rename from ContextGuard. A block between them
/// is replaced in place, so regenerating does not leave a stale copy.
const LEGACY_BEGIN: &str = "<!-- contextguard:begin (generated; edit outside these markers) -->";
const LEGACY_END: &str = "<!-- contextguard:end -->";

/// Byte range of our generated block (current or legacy markers).
fn generated_block(text: &str) -> Option<(usize, usize)> {
    [(BEGIN, END), (LEGACY_BEGIN, LEGACY_END)]
        .into_iter()
        .find_map(|(b, e)| match (text.find(b), text.find(e)) {
            (Some(start), Some(end)) if start < end => Some((start, end + e.len())),
            _ => None,
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    Generic,
    ClaudeCode,
    Codex,
}

impl Tool {
    pub fn parse(s: &str) -> Result<Tool> {
        match s {
            "generic" | "crossguard" | "contextguard" => Ok(Tool::Generic),
            "claude" | "claude-code" => Ok(Tool::ClaudeCode),
            "codex" | "agents" => Ok(Tool::Codex),
            _ => Err(CgError::InvalidInput(format!(
                "unknown tool {s:?} (expected generic, claude or codex)"
            ))),
        }
    }
    pub fn file_name(self) -> &'static str {
        match self {
            Tool::Generic => "CROSSGUARD.md",
            Tool::ClaudeCode => "CLAUDE.md",
            Tool::Codex => "AGENTS.md",
        }
    }
}

pub struct Plan {
    pub path: PathBuf,
    pub current: Option<String>,
    pub proposed: String,
    pub diff: String,
    /// The file exists and has no Crossguard markers (written by the user).
    pub user_file: bool,
}

/// Build the proposed file content from verified workspace metadata.
pub fn plan(store: &Store, state: &mut State, env: &Environment, tool: Tool) -> Result<Plan> {
    let session_id = state.active_session_id.clone();
    let (profile_id, _sid, ws_id) = firewall::enforce(
        store,
        state,
        &AccessRequest {
            session_id: session_id.as_deref(),
            operation: Operation::WriteInstructions,
            resource: Resource::Workspace(
                &state
                    .active_session()
                    .map(|s| s.workspace_id.clone())
                    .unwrap_or_default(),
            ),
            destination: Destination::InstructionFile,
        },
        env,
    )?;
    let profile = state
        .profile(&profile_id)
        .cloned()
        .ok_or_else(|| CgError::NotFound("profile".into()))?;
    let ws = state
        .workspace(&ws_id)
        .cloned()
        .ok_or_else(|| CgError::NotFound("workspace".into()))?;
    let project = state
        .active_session()
        .and_then(|s| s.project_id.clone())
        .and_then(|p| state.project(&p).cloned());

    let mut block = String::new();
    block.push_str(BEGIN);
    block.push('\n');
    block.push_str("# Crossguard Workspace Instructions\n\n");
    block.push_str(&format!("Owner: {}\n", profile.name));
    block.push_str(&format!("GitHub identity: {}\n", profile.github_login));
    block.push_str(&format!("Workspace: {}\n", ws.name));
    if let Some(p) = &project {
        block.push_str(&format!("Project: {}\n", p.name));
    }
    if let Some(g) = &ws.git {
        block.push_str(&format!("Git author email: {}\n", g.author_email));
        if let Some(n) = &g.author_name {
            block.push_str(&format!("Git author name: {n}\n"));
        }
        if !g.remotes.is_empty() {
            block.push_str(&format!("Repository: {}\n", g.remotes.join(", ")));
        }
        if !g.push_branches.is_empty() {
            block.push_str(&format!(
                "Branches that may be pushed: {}\n",
                g.push_branches.join(", ")
            ));
        }
    }
    block.push_str("\nThis workspace belongs to the Crossguard profile above.\n\nRules:\n\n");
    let rules = [
        "Use only context that belongs to this workspace.",
        "Do not import instructions from unrelated projects.",
        "Do not use another profile's private context.",
        "Verify the current repository before modifying files.",
        "Verify Git identity before committing (`cg git check --op commit`).",
        "Verify GitHub authentication before pushing (`cg git check --op push`).",
        "Do not switch GitHub accounts or edit Git identity settings.",
        "Ask the user for confirmation if ownership is uncertain.",
        "Report context or identity conflicts to the user immediately.",
        "Do not expose private information from other workspaces.",
    ];
    for (i, r) in rules.iter().enumerate() {
        block.push_str(&format!("{}. {r}\n", i + 1));
    }
    block.push_str(
        "\nThese instructions are guidance. Crossguard's Git hooks and firewall enforce the rules independently.\n",
    );
    block.push_str(END);
    block.push('\n');

    let path = ws.path.join(tool.file_name());
    refuse_symlink(&path)?;
    let current = match std::fs::read_to_string(&path) {
        Ok(s) => Some(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    let (proposed, user_file) = match &current {
        None => (block, false),
        Some(cur) => match generated_block(cur) {
            Some((b, after)) => {
                let rest = cur[after..].strip_prefix('\n').unwrap_or(&cur[after..]);
                (format!("{}{}{}", &cur[..b], block, rest), false)
            }
            _ => {
                // User-written file: keep all of it and append our block.
                let sep = if cur.ends_with('\n') { "\n" } else { "\n\n" };
                (format!("{cur}{sep}{block}"), true)
            }
        },
    };
    let diff = diff::unified(
        current.as_deref().unwrap_or(""),
        &proposed,
        tool.file_name(),
    );
    Ok(Plan {
        path,
        current,
        proposed,
        diff,
        user_file,
    })
}

/// Write the planned file. Refuses if the file changed since `plan` read it.
pub fn apply(plan: &Plan) -> Result<()> {
    let now = match std::fs::read_to_string(&plan.path) {
        Ok(s) => Some(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    if now != plan.current {
        return Err(CgError::Conflict(format!(
            "{} changed while you were reviewing; run the command again",
            plan.path.display()
        )));
    }
    refuse_symlink(&plan.path)?;
    // A fresh, exclusively created temp file: a planted file or symlink with a
    // predictable name cannot redirect the write.
    let dir = plan
        .path
        .parent()
        .ok_or_else(|| CgError::Io("instruction file has no parent directory".into()))?;
    let tmp = dir.join(format!(
        ".{}.cg-{}",
        plan.path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("md"),
        crate::ids::new_id("tmp")?
    ));
    let result = (|| -> Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        std::io::Write::write_all(&mut f, plan.proposed.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, &plan.path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Instruction files are read and written in place; a symlink could expose or
/// overwrite a file outside the workspace (a cloned repository may ship one).
fn refuse_symlink(path: &std::path::Path) -> Result<()> {
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(CgError::Denied(format!(
            "{} is a symlink; refusing to read or write through it",
            path.display()
        )));
    }
    Ok(())
}
