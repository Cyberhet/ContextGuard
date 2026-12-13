//! Understanding a `git` command line before it runs.
//!
//! Used by `cg guard -- git ...` and the Claude Code hook. Git hooks get their
//! facts from Git itself, but a wrapper has to work out from the arguments
//! which repository, remote, refs and author an operation will use. Anything
//! that would make that guess unreliable (`--git-dir`, identity overrides with
//! `-c`, wildcard refspecs, shell aliases) is refused instead of guessed.

use crate::error::{CgError, Result};
use crate::git_guard::{GitOp, PushRef};
use crate::process;
use std::path::{Path, PathBuf};

/// Config keys that decide who a commit or push is attributed to or
/// authenticated as. Changing them is an identity change.
pub fn is_identity_config_key(key: &str) -> bool {
    let k = key.trim().to_ascii_lowercase();
    let k = k.split('=').next().unwrap_or("");
    [
        "user.",
        "author.",
        "committer.",
        "credential.",
        "url.",
        "remote.",
        "http.",
        "include.",
        "includeif.",
        "core.sshcommand",
        "core.askpass",
        "core.hookspath",
        "gpg.",
        "commit.gpgsign",
        "user.signingkey",
    ]
    .iter()
    .any(|p| k.starts_with(p))
}

/// Environment variables that change the Git author/committer or the account
/// used to talk to GitHub.
pub fn is_identity_env_var(name: &str) -> bool {
    matches!(
        name,
        "GH_TOKEN"
            | "GITHUB_TOKEN"
            | "GH_ENTERPRISE_TOKEN"
            | "GITHUB_ENTERPRISE_TOKEN"
            | "GH_HOST"
            | "GH_CONFIG_DIR"
            | "GIT_AUTHOR_NAME"
            | "GIT_AUTHOR_EMAIL"
            | "GIT_COMMITTER_NAME"
            | "GIT_COMMITTER_EMAIL"
            | "EMAIL"
            | "GIT_SSH"
            | "GIT_SSH_COMMAND"
            | "GIT_ASKPASS"
            | "SSH_ASKPASS"
            | "SSH_AUTH_SOCK"
            | "GIT_CONFIG"
            | "GIT_CONFIG_GLOBAL"
            | "GIT_CONFIG_SYSTEM"
            | "GIT_CONFIG_NOSYSTEM"
            | "GIT_CONFIG_PARAMETERS"
            | "GIT_CONFIG_COUNT"
            | "GIT_DIR"
            | "GIT_WORK_TREE"
            | "HOME"
            | "XDG_CONFIG_HOME"
    ) || name.starts_with("GIT_CONFIG_KEY_")
        || name.starts_with("GIT_CONFIG_VALUE_")
}

/// `git [global options] <subcommand> [args]`, split apart.
#[derive(Debug, Default, PartialEq)]
pub struct GitInvocation {
    /// Values of `-C`, in order (each is relative to the previous one).
    pub chdirs: Vec<String>,
    /// Values of `-c key=value`.
    pub config: Vec<String>,
    /// A global option ContextGuard cannot account for (e.g. `--git-dir`).
    pub unsupported: Option<String>,
    pub sub: Option<String>,
    pub args: Vec<String>,
}

/// Split the arguments that follow `git`.
pub fn parse_invocation(args: &[String]) -> GitInvocation {
    let mut inv = GitInvocation::default();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if !a.starts_with('-') {
            break;
        }
        match a {
            "-C" | "-c" => {
                if let Some(v) = args.get(i + 1) {
                    if a == "-C" {
                        inv.chdirs.push(v.clone());
                    } else {
                        inv.config.push(v.clone());
                    }
                }
                i += 2;
                continue;
            }
            "--git-dir" | "--work-tree" | "--namespace" | "--super-prefix" | "--config-env"
            | "--exec-path" | "--list-cmds" | "--attr-source" => {
                inv.unsupported.get_or_insert_with(|| a.to_string());
                i += 2;
                continue;
            }
            "--bare" => {
                inv.unsupported.get_or_insert_with(|| a.to_string());
            }
            _ if a.starts_with("--git-dir=")
                || a.starts_with("--work-tree=")
                || a.starts_with("--namespace=")
                || a.starts_with("--config-env=")
                || a.starts_with("--super-prefix=") =>
            {
                inv.unsupported
                    .get_or_insert_with(|| a.split('=').next().unwrap_or(a).to_string());
            }
            _ if a.starts_with("-c") && a.len() > 2 => inv.config.push(a[2..].to_string()),
            _ if a.starts_with("-C") && a.len() > 2 => inv.chdirs.push(a[2..].to_string()),
            _ => {}
        }
        i += 1;
    }
    inv.sub = args.get(i).cloned();
    inv.args = args
        .get(i + 1..)
        .map(<[String]>::to_vec)
        .unwrap_or_default();
    inv
}

/// Apply `-C` options to a starting directory.
pub fn resolve_dir(start: &Path, chdirs: &[String]) -> PathBuf {
    let mut dir = start.to_path_buf();
    for c in chdirs {
        let p = Path::new(c);
        dir = if p.is_absolute() {
            p.to_path_buf()
        } else {
            dir.join(p)
        };
    }
    dir
}

/// Protected operation for a Git subcommand.
pub fn op_for(sub: &str) -> Option<GitOp> {
    match sub {
        "commit" => Some(GitOp::Commit),
        "push" => Some(GitOp::Push),
        "fetch" => Some(GitOp::Fetch),
        "pull" => Some(GitOp::Pull),
        _ => None,
    }
}

const PROTECTED_WORDS: [&str; 6] = ["commit", "push", "fetch", "pull", "config", "credential"];

/// Expand Git aliases (`git p` -> `git push`). A shell alias (`!...`) that
/// mentions a protected operation cannot be verified and is an error.
pub fn expand_alias(dir: &Path, sub: &str, args: &[String]) -> Result<(String, Vec<String>)> {
    let mut sub = sub.to_string();
    let mut args = args.to_vec();
    for _ in 0..8 {
        if op_for(&sub).is_some() || is_builtin(&sub) {
            return Ok((sub, args));
        }
        let Ok(Some(body)) = process::git(dir, &["config", "--get", &format!("alias.{sub}")])
        else {
            return Ok((sub, args));
        };
        if let Some(shell) = body.strip_prefix('!') {
            if PROTECTED_WORDS.iter().any(|w| shell.contains(w)) {
                return Err(CgError::Denied(format!(
                    "git alias {sub:?} runs a shell command that ContextGuard cannot verify; run the Git command directly"
                )));
            }
            return Ok((sub, args));
        }
        let mut words: Vec<String> = body.split_whitespace().map(str::to_string).collect();
        if words.is_empty() {
            return Ok((sub, args));
        }
        let first = words.remove(0);
        words.extend(args);
        sub = first;
        args = words;
    }
    Err(CgError::Denied(format!(
        "git alias {sub:?} could not be resolved"
    )))
}

fn is_builtin(sub: &str) -> bool {
    matches!(
        sub,
        "add"
            | "status"
            | "log"
            | "diff"
            | "show"
            | "branch"
            | "checkout"
            | "switch"
            | "restore"
            | "rebase"
            | "merge"
            | "reset"
            | "stash"
            | "tag"
            | "remote"
            | "config"
            | "clone"
            | "init"
            | "rev-parse"
            | "ls-files"
            | "grep"
            | "blame"
            | "cherry-pick"
            | "revert"
            | "worktree"
            | "submodule"
            | "describe"
            | "help"
            | "version"
    )
}

/// Arguments of `git push`, `git fetch` or `git pull` after option parsing.
#[derive(Debug, Default, PartialEq)]
pub struct RemoteArgs {
    pub remote: Option<String>,
    pub refspecs: Vec<String>,
    pub all: bool,
    pub tags: bool,
    pub mirror: bool,
    pub delete: bool,
}

pub fn parse_remote_args(args: &[String]) -> RemoteArgs {
    let mut out = RemoteArgs::default();
    let mut positional = Vec::new();
    let mut i = 0;
    let mut only_positional = false;
    while i < args.len() {
        let a = args[i].as_str();
        if only_positional || !a.starts_with('-') || a == "-" {
            positional.push(a.to_string());
        } else if a == "--" {
            only_positional = true;
        } else {
            match a {
                "--all" | "--branches" => out.all = true,
                "--tags" => out.tags = true,
                "--mirror" => out.mirror = true,
                "-d" | "--delete" => out.delete = true,
                "--repo" => {
                    if let Some(v) = args.get(i + 1) {
                        out.remote.get_or_insert_with(|| v.clone());
                    }
                    i += 1;
                }
                "-o" | "--push-option" | "--receive-pack" | "--exec" | "--upload-pack"
                | "--depth" | "--shallow-since" | "--shallow-exclude" | "--deepen" | "-j"
                | "--jobs" | "--refmap" | "--negotiation-tip" | "--server-option" | "-s"
                | "--strategy" | "-X" | "--strategy-option" => i += 1,
                _ if a.starts_with("--repo=") => {
                    out.remote
                        .get_or_insert_with(|| a["--repo=".len()..].to_string());
                }
                _ => {}
            }
        }
        i += 1;
    }
    let mut pos = positional.into_iter();
    if let Some(first) = pos.next() {
        out.remote = Some(first);
    }
    out.refspecs = pos.collect();
    out
}

/// True when `remote` is a URL or path rather than a configured remote name.
pub fn looks_like_url(remote: &str) -> bool {
    // Remote names cannot contain ':' (they must be usable in refspecs).
    remote.contains("://")
        || remote.starts_with('/')
        || remote.starts_with('.')
        || remote.contains(':')
}

fn zero_like(sha: &str) -> String {
    "0".repeat(sha.len().max(40))
}

fn resolve_commit(dir: &Path, rev: &str) -> Result<String> {
    if rev.starts_with('-') {
        return Err(CgError::InvalidInput(format!("invalid revision {rev:?}")));
    }
    process::git(
        dir,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            &format!("{rev}^{{commit}}"),
        ],
    )?
    .filter(|s| !s.is_empty())
    .ok_or_else(|| CgError::Denied(format!("cannot resolve {rev:?} to a commit")))
}

fn full_name(dir: &Path, rev: &str) -> Option<String> {
    process::git(dir, &["rev-parse", "--symbolic-full-name", rev])
        .ok()
        .flatten()
        .filter(|s| s.starts_with("refs/"))
}

/// The refs a `git push` with these arguments would send, in the same shape
/// as `pre-push` input. The remote side is unknown here, so remote SHAs are
/// zero and the author check covers every commit not on any remote.
pub fn push_refs(dir: &Path, a: &RemoteArgs) -> Result<Vec<PushRef>> {
    if a.mirror {
        return Err(CgError::Denied(
            "`git push --mirror` cannot be verified by cg guard; push branches explicitly".into(),
        ));
    }
    let mut specs: Vec<String> = a.refspecs.clone();
    let list = |pattern: &str| -> Result<Vec<String>> {
        Ok(
            process::git(dir, &["for-each-ref", "--format=%(refname)", pattern])?
                .unwrap_or_default()
                .lines()
                .map(str::to_string)
                .collect(),
        )
    };
    if a.all {
        specs.extend(list("refs/heads/")?);
    }
    if a.tags {
        specs.extend(list("refs/tags/")?);
    }
    let mut out = Vec::new();
    if specs.is_empty() {
        // Default push: the current branch.
        let branch = process::git(dir, &["symbolic-ref", "--quiet", "HEAD"])?;
        let Ok(sha) = resolve_commit(dir, "HEAD") else {
            return Ok(out); // no commits yet: nothing to push
        };
        let z = zero_like(&sha);
        match branch {
            Some(b) => {
                let short = b.trim_start_matches("refs/heads/").to_string();
                let mut dsts = vec![b.clone()];
                if let Some(m) = process::git(dir, &["config", &format!("branch.{short}.merge")])? {
                    if m != b {
                        dsts.push(m);
                    }
                }
                for d in dsts {
                    out.push(PushRef {
                        local_ref: b.clone(),
                        local_sha: sha.clone(),
                        remote_ref: d,
                        remote_sha: z.clone(),
                    });
                }
            }
            None => out.push(PushRef {
                local_ref: "HEAD".into(),
                local_sha: sha.clone(),
                remote_ref: "HEAD".into(),
                remote_sha: z,
            }),
        }
        return Ok(out);
    }
    for spec in specs {
        let s = spec.trim_start_matches('+');
        if s.starts_with('^') {
            continue; // negative refspec: excludes, never adds
        }
        if s.contains('*') {
            return Err(CgError::Denied(format!(
                "wildcard refspec {spec:?} cannot be verified by cg guard; name the branches"
            )));
        }
        let (src, dst) = match s.split_once(':') {
            Some((src, dst)) => (src.to_string(), dst.to_string()),
            None => (s.to_string(), s.to_string()),
        };
        if a.delete || src.is_empty() {
            let dst = if a.delete { src.clone() } else { dst };
            let dst = qualify(&dst, None);
            out.push(PushRef {
                local_ref: "(delete)".into(),
                local_sha: "0".repeat(40),
                remote_ref: dst,
                remote_sha: "0".repeat(40),
            });
            continue;
        }
        let src_full = full_name(dir, &src);
        let dst_full = qualify(&dst, src_full.as_deref());
        let sha = match resolve_commit(dir, &src) {
            Ok(sha) => sha,
            Err(e) => {
                let exists = !src.starts_with('-')
                    && process::git(dir, &["rev-parse", "--verify", "--quiet", &src])?
                        .is_some_and(|s| !s.is_empty());
                if exists && dst_full.starts_with("refs/heads/") {
                    return Err(e); // a non-commit object aimed at a branch
                }
                // Git refuses a source that does not exist, so nothing is sent;
                // a tag of a tree or blob carries no commits.
                continue;
            }
        };
        out.push(PushRef {
            local_ref: src_full.unwrap_or(src),
            local_sha: sha.clone(),
            remote_ref: dst_full,
            remote_sha: zero_like(&sha),
        });
    }
    Ok(out)
}

/// `main` -> `refs/heads/main`; a tag source keeps a tag destination.
fn qualify(dst: &str, src_full: Option<&str>) -> String {
    if dst.starts_with("refs/") {
        return dst.to_string();
    }
    let short = dst.trim_start_matches("heads/");
    match src_full {
        Some(s) if s.starts_with("refs/tags/") => format!("refs/tags/{short}"),
        _ => format!("refs/heads/{short}"),
    }
}

/// The author email a `git commit` with these arguments would record, when
/// the arguments decide it (`--author`, or `--amend` keeping the old author).
pub fn commit_author_override(dir: &Path, args: &[String]) -> Result<Option<String>> {
    let mut author: Option<String> = None;
    let mut amend = false;
    let mut reset = false;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            break;
        }
        if let Some(v) = a.strip_prefix("--author=") {
            author = Some(v.to_string());
        } else if a == "--author" {
            author = args.get(i + 1).cloned();
            i += 1;
        } else if a == "--amend" {
            amend = true;
        } else if a == "--reset-author" {
            reset = true;
        } else if matches!(a, "-C" | "-c" | "--reuse-message" | "--reedit-message") {
            // Reusing another commit's message also reuses its author.
            if let Some(rev) = args.get(i + 1) {
                if !reset {
                    author = author.or(author_of(dir, rev)?);
                }
            }
            i += 1;
        }
        i += 1;
    }
    if let Some(a) = author {
        let email = match (a.rfind('<'), a.rfind('>')) {
            (Some(l), Some(r)) if l < r => a[l + 1..r].trim().to_string(),
            _ => {
                return Err(CgError::Denied(format!(
                    "--author {a:?} is not in `Name <email>` form, so ContextGuard cannot verify it"
                )))
            }
        };
        return Ok(Some(email));
    }
    if amend && !reset {
        return author_of(dir, "HEAD");
    }
    Ok(None)
}

fn author_of(dir: &Path, rev: &str) -> Result<Option<String>> {
    if rev.starts_with('-') {
        return Ok(None);
    }
    process::git(dir, &["log", "-1", "--format=%ae", rev, "--"])
}

/// A protected Git operation, worked out from a command line.
#[derive(Debug)]
pub struct Planned {
    pub op: GitOp,
    pub dir: PathBuf,
    pub remote: Option<String>,
    pub refs: Vec<PushRef>,
    pub author_override: Option<String>,
}

/// Work out what `git <args>` run in `cwd` would do. `Ok(None)`: not a
/// protected operation. `Err(Denied)`: protected, but it cannot be verified
/// from the command line, so it must not run through a wrapper.
pub fn plan(cwd: &Path, args: &[String]) -> Result<Option<Planned>> {
    let inv = parse_invocation(args);
    let dir = resolve_dir(cwd, &inv.chdirs);
    if let Some(k) = inv.config.iter().find(|k| is_identity_config_key(k)) {
        let key = k.split('=').next().unwrap_or(k);
        return Err(CgError::Denied(format!(
            "`git -c {key}=...` overrides the Git identity or credentials for one command; ContextGuard does not allow that"
        )));
    }
    let Some(sub) = inv.sub.as_deref() else {
        return Ok(None);
    };
    let (sub, sub_args) = expand_alias(&dir, sub, &inv.args)?;
    let Some(op) = op_for(&sub) else {
        return Ok(None);
    };
    if let Some(opt) = &inv.unsupported {
        return Err(CgError::Denied(format!(
            "`git {opt}` points Git at another repository than the one ContextGuard can check; use `git -C <dir>` or cd into the repository"
        )));
    }
    let mut planned = Planned {
        op,
        dir,
        remote: None,
        refs: Vec::new(),
        author_override: None,
    };
    match op {
        GitOp::Commit => {
            planned.author_override = commit_author_override(&planned.dir, &sub_args)?;
        }
        GitOp::Push | GitOp::Fetch | GitOp::Pull => {
            let ra = parse_remote_args(&sub_args);
            if op == GitOp::Push {
                planned.refs = push_refs(&planned.dir, &ra)?;
            }
            planned.remote = ra.remote;
        }
        GitOp::PullRequest => {}
    }
    Ok(Some(planned))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn global_options_are_understood() {
        let inv = parse_invocation(&s(&[
            "-C",
            "repo",
            "-c",
            "user.email=x@y",
            "push",
            "origin",
        ]));
        assert_eq!(inv.chdirs, vec!["repo"]);
        assert_eq!(inv.config, vec!["user.email=x@y"]);
        assert_eq!(inv.sub.as_deref(), Some("push"));
        assert_eq!(inv.args, vec!["origin"]);
        let inv = parse_invocation(&s(&["--git-dir=/x/.git", "push"]));
        assert_eq!(inv.unsupported.as_deref(), Some("--git-dir"));
        assert_eq!(inv.sub.as_deref(), Some("push"));
        let inv = parse_invocation(&s(&["--no-pager", "log"]));
        assert_eq!(inv.sub.as_deref(), Some("log"));
    }

    #[test]
    fn identity_keys() {
        for k in [
            "user.email=a",
            "credential.helper=store",
            "core.sshCommand=ssh -i k",
            "http.extraHeader=Authorization: x",
            "url.git@x:.insteadOf=https://github.com/",
            "includeIf.gitdir:~/w/.path=x",
        ] {
            assert!(is_identity_config_key(k), "{k}");
        }
        for k in ["core.editor=vim", "color.ui=auto", "pull.rebase=true"] {
            assert!(!is_identity_config_key(k), "{k}");
        }
    }

    #[test]
    fn remote_args() {
        let a = parse_remote_args(&s(&["-u", "origin", "feature:main", "--force"]));
        assert_eq!(a.remote.as_deref(), Some("origin"));
        assert_eq!(a.refspecs, vec!["feature:main"]);
        let a = parse_remote_args(&s(&["--repo", "up", "--all"]));
        assert_eq!(a.remote.as_deref(), Some("up"));
        assert!(a.all);
        let a = parse_remote_args(&s(&["-o", "ci.skip", "origin"]));
        assert_eq!(a.remote.as_deref(), Some("origin"));
        assert!(a.refspecs.is_empty());
    }

    #[test]
    fn qualifies_destinations() {
        assert_eq!(qualify("main", Some("refs/heads/dev")), "refs/heads/main");
        assert_eq!(qualify("v1", Some("refs/tags/v1")), "refs/tags/v1");
        assert_eq!(qualify("refs/heads/x", None), "refs/heads/x");
    }
}
