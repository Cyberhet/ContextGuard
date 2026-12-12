//! Claude Code `PreToolUse` hook: `cg agent-hook claude-code`.
//!
//! Claude Code sends JSON on stdin (`tool_name`, `tool_input.command`, `cwd`).
//! For Bash commands that commit, push, fetch, pull or open a pull request,
//! we run the same Git firewall as the hooks and deny the tool call if any
//! check fails. Commands that try to change identity (`gh auth switch`,
//! `git config user.email ...`) are always denied: an agent must not switch
//! accounts on the user's behalf.
//!
//! Output follows Claude Code's documented hook contract: exit 0 with no
//! output means "no decision"; a JSON `permissionDecision: "deny"` blocks.
//!
//! Parsing a shell command line is best effort. This hook is a convenience
//! layer on top of the Git hooks, not a sandbox: an agent can still run
//! arbitrary programs. That limitation is documented in the README.

use contextguard_core::firewall::Destination;
use contextguard_core::git_guard::{self, GitOp, GitRequest};
use contextguard_core::identity::{GhCli, IdentityProvider};
use contextguard_core::storage::Store;
use contextguard_core::{firewall::Environment, paths, time, CgError, Result};
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, PartialEq)]
pub enum Action {
    Git {
        op: GitOp,
        dir: PathBuf,
        remote: Option<String>,
    },
    IdentityChange(String),
}

/// Find protected actions in a shell command line.
pub fn classify(command: &str, cwd: &Path) -> Vec<Action> {
    let mut actions = Vec::new();
    let mut dir = cwd.to_path_buf();
    let normalized = command
        .replace("&&", "\n")
        .replace("||", "\n")
        .replace([';', '|'], "\n");
    for segment in normalized.lines() {
        let mut toks: Vec<&str> = segment
            .split_whitespace()
            .map(|t| t.trim_matches(|c| c == '"' || c == '\''))
            .collect();
        // Drop leading VAR=value assignments and common prefixes.
        while let Some(first) = toks.first() {
            if (first.contains('=') && !first.starts_with('-'))
                || matches!(
                    *first,
                    "sudo" | "env" | "command" | "exec" | "time" | "(" | "{"
                )
            {
                toks.remove(0);
            } else {
                break;
            }
        }
        match toks.as_slice() {
            ["cd", target, ..] => {
                let t = Path::new(target);
                dir = if t.is_absolute() {
                    t.to_path_buf()
                } else {
                    dir.join(t)
                };
            }
            ["git", rest @ ..] => {
                let mut i = 0;
                let mut gdir = dir.clone();
                // Global options such as `-C <dir>` or `-c key=val` come before the subcommand.
                while i < rest.len() && rest[i].starts_with('-') {
                    if (rest[i] == "-C" || rest[i] == "-c") && i + 1 < rest.len() {
                        if rest[i] == "-C" {
                            let t = Path::new(rest[i + 1]);
                            gdir = if t.is_absolute() {
                                t.to_path_buf()
                            } else {
                                gdir.join(t)
                            };
                        }
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                let sub = rest.get(i).copied().unwrap_or("");
                let args = rest.get(i + 1..).unwrap_or(&[]);
                let remote = args
                    .iter()
                    .find(|a| !a.starts_with('-'))
                    .map(|s| s.to_string());
                match sub {
                    "commit" => actions.push(Action::Git {
                        op: GitOp::Commit,
                        dir: gdir,
                        remote: None,
                    }),
                    "push" => actions.push(Action::Git {
                        op: GitOp::Push,
                        dir: gdir,
                        remote,
                    }),
                    "fetch" => actions.push(Action::Git {
                        op: GitOp::Fetch,
                        dir: gdir,
                        remote,
                    }),
                    "pull" => actions.push(Action::Git {
                        op: GitOp::Pull,
                        dir: gdir,
                        remote,
                    }),
                    "config" => {
                        let sensitive = args.iter().any(|a| {
                            let a = a.to_ascii_lowercase();
                            a.starts_with("user.")
                                || a.starts_with("credential.")
                                || a.starts_with("url.")
                                || a.starts_with("core.hookspath")
                                || a.starts_with("remote.")
                        });
                        let positional = args.iter().filter(|a| !a.starts_with('-')).count();
                        let writes = positional >= 2
                            || args.iter().any(|a| {
                                matches!(
                                    *a,
                                    "--unset"
                                        | "--unset-all"
                                        | "--add"
                                        | "--replace-all"
                                        | "--remove-section"
                                        | "--rename-section"
                                )
                            });
                        if sensitive && writes {
                            actions.push(Action::IdentityChange(format!(
                                "git config {}",
                                args.join(" ")
                            )));
                        }
                    }
                    _ => {}
                }
            }
            ["gh", "pr", "create", ..] => actions.push(Action::Git {
                op: GitOp::PullRequest,
                dir: dir.clone(),
                remote: None,
            }),
            ["gh", "auth", sub, ..]
                if matches!(
                    *sub,
                    "switch" | "login" | "logout" | "setup-git" | "refresh"
                ) =>
            {
                actions.push(Action::IdentityChange(format!("gh auth {sub}")));
            }
            _ => {}
        }
    }
    actions
}

fn deny(reason: &str) -> u8 {
    let out = json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    });
    println!("{out}");
    0
}

pub fn run(agent: &str) -> Result<u8> {
    if agent != "claude-code" {
        return Err(CgError::InvalidInput(
            "only `claude-code` is supported".into(),
        ));
    }
    let mut input = String::new();
    std::io::stdin().take(1 << 20).read_to_string(&mut input)?;
    let v: Value = serde_json::from_str(&input)
        .map_err(|_| CgError::InvalidInput("hook input is not JSON".into()))?;
    if v.get("tool_name").and_then(Value::as_str) != Some("Bash") {
        return Ok(0);
    }
    let Some(command) = v.pointer("/tool_input/command").and_then(Value::as_str) else {
        return Ok(0);
    };
    let cwd = v
        .get("cwd")
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .unwrap_or(std::env::current_dir()?);
    let actions = classify(command, &cwd);
    if actions.is_empty() {
        return Ok(0);
    }

    for a in &actions {
        if let Action::IdentityChange(what) = a {
            return Ok(deny(&format!(
                "ContextGuard: `{what}` changes the Git/GitHub identity. Agents may not switch identities; ask the user to do this themselves."
            )));
        }
    }

    let identity = GhCli.current();
    let env = Environment {
        identity: &identity,
        os_uid: paths::current_uid(),
        now: time::now(),
    };
    let (store, mut state) = match Store::open_default() {
        Ok(x) => x,
        Err(e) => {
            return Ok(deny(&format!(
                "ContextGuard could not verify this Git operation: {e}"
            )))
        }
    };
    for a in actions {
        let Action::Git { op, dir, remote } = a else {
            continue;
        };
        let report = match git_guard::check(
            &store,
            &mut state,
            &env,
            &GitRequest {
                repo_dir: &dir,
                op,
                remote: remote.as_deref(),
                remote_url: None,
                refs: &[],
                destination: Destination::AgentHook,
            },
        ) {
            Ok(r) => r,
            Err(e) => {
                return Ok(deny(&format!(
                    "ContextGuard could not verify git {}: {e}",
                    op.label()
                )))
            }
        };
        if !report.allowed {
            let failed: Vec<String> = report
                .checks
                .iter()
                .filter(|c| !c.ok)
                .map(|c| format!("{}: {}", c.name, c.detail))
                .collect();
            return Ok(deny(&format!(
                "ContextGuard blocked git {} (expected GitHub account {}, detected {}). {}. Tell the user; do not try to work around this.",
                op.label(),
                report.expected_account.as_deref().unwrap_or("unknown"),
                report.detected_account.as_deref().unwrap_or("unknown"),
                failed.join("; ")
            )));
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_git_commands() {
        let cwd = Path::new("/w");
        assert_eq!(classify("ls -la && echo hi", cwd), vec![]);
        assert!(matches!(
            &classify("git add . && git commit -m 'x'", cwd)[0],
            Action::Git {
                op: GitOp::Commit,
                ..
            }
        ));
        match &classify("cd sub && GIT_TRACE=1 git -C repo push origin main", cwd)[0] {
            Action::Git { op, dir, remote } => {
                assert_eq!(*op, GitOp::Push);
                assert_eq!(dir, Path::new("/w/sub/repo"));
                assert_eq!(remote.as_deref(), Some("origin"));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            &classify("gh pr create --fill", cwd)[0],
            Action::Git {
                op: GitOp::PullRequest,
                ..
            }
        ));
        assert!(matches!(
            &classify("gh auth switch --user x", cwd)[0],
            Action::IdentityChange(_)
        ));
        assert!(matches!(
            &classify("git config user.email a@b.c", cwd)[0],
            Action::IdentityChange(_)
        ));
        assert_eq!(classify("git config --get user.email", cwd), vec![]);
        assert_eq!(classify("git status; git log", cwd), vec![]);
    }
}
