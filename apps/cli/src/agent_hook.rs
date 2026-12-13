//! Claude Code `PreToolUse` hook: `cg agent-hook claude-code`.
//!
//! Claude Code sends JSON on stdin (`tool_name`, `tool_input.command`, `cwd`).
//! For Bash commands that commit, push, fetch, pull or open/merge a pull
//! request, we run the same Git firewall as the hooks and deny the tool call if
//! any check fails. Commands that change identity (`gh auth switch`,
//! `git config user.email ...`, `GH_TOKEN=... git push`, `ssh-add`) are always
//! denied: an agent must not switch accounts on the user's behalf.
//!
//! Output follows Claude Code's documented hook contract: exit 0 with no
//! output means "no decision"; a JSON `permissionDecision: "deny"` blocks.
//!
//! Parsing a shell command line is best effort. The parser looks through
//! wrappers (`env`, `nohup`, `timeout`, `xargs`, `bash -c`, ...), absolute
//! program paths, Git aliases and `-C`, and errs on the side of checking. It
//! is still a convenience layer on top of the Git hooks, not a sandbox: an
//! agent can run a script that pushes. That limitation is documented.

use contextguard_core::firewall::Destination;
use contextguard_core::git_cmd;
use contextguard_core::git_guard::{self, GitOp, GitRequest};
use contextguard_core::identity::{GhCli, IdentityProvider};
use contextguard_core::storage::Store;
use contextguard_core::{firewall::Environment, paths, time, CgError, Result};
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, PartialEq)]
pub enum Action {
    /// `git <args>` run in `dir`.
    Git {
        dir: PathBuf,
        args: Vec<String>,
    },
    /// `gh pr create` / `gh pr merge` in `dir`.
    PullRequest {
        dir: PathBuf,
    },
    IdentityChange(String),
}

/// Programs that run the command that follows them.
const WRAPPERS: &[&str] = &[
    "sudo",
    "doas",
    "env",
    "command",
    "builtin",
    "exec",
    "time",
    "nohup",
    "nice",
    "ionice",
    "timeout",
    "gtimeout",
    "xargs",
    "stdbuf",
    "caffeinate",
    "chronic",
    "unbuffer",
    "then",
    "do",
    "else",
    "elif",
    "if",
    "while",
    "until",
    "!",
    "noglob",
];
const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "fish"];

fn base(prog: &str) -> &str {
    let b = prog.rsplit('/').next().unwrap_or(prog);
    b.strip_suffix(".exe").unwrap_or(b)
}

fn is_assignment(tok: &str) -> Option<&str> {
    let (name, _) = tok.split_once('=')?;
    (!name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .then_some(name)
}

/// Find protected actions in a shell command line.
pub fn classify(command: &str, cwd: &Path) -> Vec<Action> {
    let mut actions = Vec::new();
    classify_into(command, cwd, &mut actions, 0);
    actions
}

fn classify_into(command: &str, cwd: &Path, actions: &mut Vec<Action>, depth: u8) {
    if depth > 4 {
        return;
    }
    let mut dir = cwd.to_path_buf();
    // Split into simple commands. Splitting inside quotes can only create
    // extra segments to check, never hide one.
    let mut normalized = command.to_string();
    for sep in ["&&", "||", "$(", "`", ";", "|", "&", "(", ")", "\n"] {
        normalized = normalized.replace(sep, "\n");
    }
    for segment in normalized.lines() {
        let mut toks: Vec<String> = segment
            .split_whitespace()
            .map(|t| t.trim_matches(|c| c == '"' || c == '\'').to_string())
            .filter(|t| !t.is_empty() && t != "{" && t != "}")
            .collect();
        // Leading assignments, `export`/`unset`, and wrapper programs.
        while let Some(first) = toks.first().cloned() {
            if let Some(name) = is_assignment(&first) {
                if git_cmd::is_identity_env_var(name) {
                    actions.push(Action::IdentityChange(format!("setting {name}")));
                }
                toks.remove(0);
                continue;
            }
            if first == "export" || first == "unset" || first == "declare" || first == "typeset" {
                for t in &toks[1..] {
                    let name = t.split('=').next().unwrap_or(t);
                    if git_cmd::is_identity_env_var(name) {
                        actions.push(Action::IdentityChange(format!("{first} {name}")));
                    }
                }
                toks.clear();
                break;
            }
            if WRAPPERS.contains(&base(&first)) {
                let w = base(&first).to_string();
                toks.remove(0);
                // Options, numbers and durations that belong to the wrapper.
                while let Some(t) = toks.first() {
                    let is_opt = t.starts_with('-') || t == "{}";
                    let is_num = t
                        .trim_end_matches(['s', 'm', 'h', 'd'])
                        .parse::<f64>()
                        .is_ok();
                    if w == "env" && (t == "-u" || t == "--unset") {
                        if let Some(v) = toks.get(1) {
                            if git_cmd::is_identity_env_var(v) {
                                actions.push(Action::IdentityChange(format!("env -u {v}")));
                            }
                        }
                        toks.drain(..toks.len().min(2));
                        continue;
                    }
                    if is_opt || is_num {
                        toks.remove(0);
                    } else {
                        break;
                    }
                }
                continue;
            }
            break;
        }
        let Some(prog) = toks.first().map(|p| base(p).to_string()) else {
            continue;
        };
        let rest: Vec<String> = toks[1..].to_vec();
        match prog.as_str() {
            "cd" | "pushd" => {
                if let Some(target) = rest.first() {
                    if target == "-" {
                        continue;
                    }
                    let t = match target.strip_prefix('~') {
                        Some(r) => paths::home_dir()
                            .map(|h| h.join(r.trim_start_matches('/')))
                            .unwrap_or_else(|_| PathBuf::from(target)),
                        None => PathBuf::from(target),
                    };
                    dir = if t.is_absolute() { t } else { dir.join(t) };
                }
            }
            "eval" => classify_into(&rest.join(" "), &dir, actions, depth + 1),
            s if SHELLS.contains(&s) => {
                // `bash -c "..."`, `sh -ec '...'`, `zsh -lc ...`
                if let Some(i) = rest
                    .iter()
                    .position(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('c'))
                {
                    classify_into(&rest[i + 1..].join(" "), &dir, actions, depth + 1);
                }
            }
            "git" => classify_git(&dir, rest, actions),
            "gh" => {
                let r: Vec<&str> = rest.iter().map(String::as_str).collect();
                match r.as_slice() {
                    ["pr", "create" | "merge", ..] => {
                        actions.push(Action::PullRequest { dir: dir.clone() })
                    }
                    ["auth", sub, ..]
                        if matches!(
                            *sub,
                            "switch" | "login" | "logout" | "setup-git" | "refresh"
                        ) =>
                    {
                        actions.push(Action::IdentityChange(format!("gh auth {sub}")));
                    }
                    ["config", "set", ..] => {
                        actions.push(Action::IdentityChange("gh config set".into()))
                    }
                    _ => {}
                }
            }
            // Adding or removing keys changes which GitHub account SSH uses;
            // only listing them (`-l`, `-L`) does not.
            "ssh-add" if rest.is_empty() || !rest.iter().all(|a| a == "-l" || a == "-L") => {
                actions.push(Action::IdentityChange("ssh-add".into()));
            }
            _ => {}
        }
    }
}

fn classify_git(dir: &Path, rest: Vec<String>, actions: &mut Vec<Action>) {
    let inv = git_cmd::parse_invocation(&rest);
    match inv.sub.as_deref() {
        Some("config") => {
            let args = &inv.args;
            let sensitive = args.iter().any(|a| git_cmd::is_identity_config_key(a));
            let positional = args.iter().filter(|a| !a.starts_with('-')).count();
            let first = args
                .iter()
                .find(|a| !a.starts_with('-'))
                .map(String::as_str);
            let writes = positional >= 2
                || matches!(
                    first,
                    Some("set" | "unset" | "rename-section" | "remove-section")
                )
                || args.iter().any(|a| {
                    matches!(
                        a.as_str(),
                        "--unset"
                            | "--unset-all"
                            | "--add"
                            | "--replace-all"
                            | "--remove-section"
                            | "--rename-section"
                            | "-e"
                            | "--edit"
                    )
                });
            let edits = args.iter().any(|a| a == "-e" || a == "--edit");
            if (sensitive && writes) || edits {
                actions.push(Action::IdentityChange(format!(
                    "git config {}",
                    args.join(" ")
                )));
            }
        }
        Some("credential" | "credential-store" | "credential-cache") => {
            actions.push(Action::IdentityChange("git credential".into()));
        }
        // Everything else, including aliases, is worked out by git_cmd::plan.
        _ => actions.push(Action::Git {
            dir: dir.to_path_buf(),
            args: rest,
        }),
    }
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
    let cwd = match v.get("cwd").and_then(Value::as_str) {
        Some(c) => PathBuf::from(c),
        None => std::env::current_dir()?,
    };
    let actions = classify(command, &cwd);

    for a in &actions {
        if let Action::IdentityChange(what) = a {
            return Ok(deny(&format!(
                "ContextGuard: `{what}` changes the Git/GitHub identity. Agents may not switch identities; ask the user to do this themselves."
            )));
        }
    }

    // Work out each Git command before taking the state lock.
    let mut checks: Vec<git_cmd::Planned> = Vec::new();
    for a in actions {
        match a {
            Action::Git { dir, args } => match git_cmd::plan(&dir, &args) {
                Ok(Some(p)) => checks.push(p),
                Ok(None) => {}
                Err(e) => {
                    return Ok(deny(&format!(
                        "ContextGuard blocked this Git command: {e}. Tell the user; do not try to work around this."
                    )))
                }
            },
            Action::PullRequest { dir } => checks.push(git_cmd::Planned {
                op: GitOp::PullRequest,
                dir,
                remote: None,
                refs: Vec::new(),
                author_override: None,
            }),
            Action::IdentityChange(_) => {}
        }
    }
    if checks.is_empty() {
        return Ok(0);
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
    for p in checks {
        let report = match git_guard::check(
            &store,
            &mut state,
            &env,
            &GitRequest {
                repo_dir: &p.dir,
                op: p.op,
                remote: p.remote.as_deref(),
                remote_url: None,
                refs: &p.refs,
                author_override: p.author_override.as_deref(),
                destination: Destination::AgentHook,
            },
        ) {
            Ok(r) => r,
            Err(e) => {
                return Ok(deny(&format!(
                    "ContextGuard could not verify git {}: {e}",
                    p.op.label()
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
                p.op.label(),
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

    fn git_args(a: &Action) -> Option<(&Path, Vec<&str>)> {
        match a {
            Action::Git { dir, args } => Some((dir, args.iter().map(String::as_str).collect())),
            _ => None,
        }
    }

    fn finds_git(cmd: &str, sub: &str) -> bool {
        classify(cmd, Path::new("/w"))
            .iter()
            .filter_map(git_args)
            .any(|(_, a)| a.contains(&sub))
    }

    fn identity(cmd: &str) -> bool {
        classify(cmd, Path::new("/w"))
            .iter()
            .any(|a| matches!(a, Action::IdentityChange(_)))
    }

    #[test]
    fn classifies_git_commands() {
        let cwd = Path::new("/w");
        assert!(classify("ls -la && echo hi", cwd).is_empty());
        assert!(finds_git("git add . && git commit -m 'x'", "commit"));
        let acts = classify("cd sub && GIT_TRACE=1 git -C repo push origin main", cwd);
        let (dir, args) = git_args(&acts[0]).unwrap();
        assert_eq!(dir, Path::new("/w/sub"));
        assert_eq!(args, vec!["-C", "repo", "push", "origin", "main"]);
        assert!(matches!(
            &classify("gh pr create --fill", cwd)[0],
            Action::PullRequest { .. }
        ));
        assert!(identity("gh auth switch --user x"));
        assert!(identity("git config user.email a@b.c"));
        assert!(!identity("git config --get user.email"));
    }

    #[test]
    fn sees_through_wrappers_and_shells() {
        for cmd in [
            "bash -c \"git push origin main\"",
            "sh -ec 'cd x && git push'",
            "nohup git push &",
            "timeout 30s git push",
            "echo x | xargs -I {} git push",
            "/usr/bin/git push",
            "(git push)",
            "true & git push",
            "echo $(git push)",
            "eval git push",
            "env -i PATH=/bin git push",
            "if true; then git push; fi",
        ] {
            assert!(finds_git(cmd, "push"), "{cmd}");
        }
    }

    #[test]
    fn identity_changes_through_env_and_config() {
        for cmd in [
            "GH_TOKEN=abc git push",
            "GIT_AUTHOR_EMAIL=o@x git commit -m x",
            "export GITHUB_TOKEN=abc",
            "GIT_SSH_COMMAND='ssh -i other' git push",
            "git config core.sshCommand 'ssh -i k'",
            "git config --global http.extraHeader 'Authorization: x'",
            "git config set user.email o@x",
            "git config --edit",
            "ssh-add ~/.ssh/other",
            "env -u GH_TOKEN git push",
            "gh config set git_protocol ssh",
            "echo x | git credential approve",
        ] {
            assert!(identity(cmd), "{cmd}");
        }
        assert!(!identity("ssh-add -l"));
        assert!(!identity("git config --list"));
    }
}
