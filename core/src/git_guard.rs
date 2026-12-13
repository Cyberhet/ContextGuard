//! Git identity firewall.
//!
//! Git commit identity (`user.name` / `user.email`) and the GitHub account that
//! actually authenticates a push are DIFFERENT things. Setting `user.email`
//! does not change which account `git push` uses. This module checks both,
//! plus the repository's ownership, the remote and the branch, and denies the
//! operation if anything is wrong or cannot be determined.
//!
//! Enforcement points: `pre-commit` and `pre-push` hooks installed by
//! `cg git install-hooks`, and the `cg guard -- <git|gh> ...` wrapper.
//! Hooks can be skipped with `git commit --no-verify` / `git push --no-verify`;
//! that limitation is documented, not hidden.

use crate::audit::Level;
use crate::error::{CgError, Result};
use crate::firewall::{
    self, AccessRequest, Decision, Destination, Environment, Operation, Resource,
};
use crate::model::{GitPolicy, State};
use crate::paths;
use crate::process::{self, RunError};
use crate::storage::Store;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GitOp {
    Commit,
    Push,
    Fetch,
    Pull,
    PullRequest,
}

impl GitOp {
    pub fn parse(s: &str) -> Result<GitOp> {
        match s {
            "commit" => Ok(GitOp::Commit),
            "push" => Ok(GitOp::Push),
            "fetch" => Ok(GitOp::Fetch),
            "pull" => Ok(GitOp::Pull),
            "pr" | "pull-request" => Ok(GitOp::PullRequest),
            _ => Err(CgError::InvalidInput(format!(
                "unknown git operation {s:?} (expected commit, push, fetch, pull or pr)"
            ))),
        }
    }
    fn operation(self) -> Operation {
        match self {
            GitOp::Commit => Operation::GitCommit,
            GitOp::Push => Operation::GitPush,
            GitOp::Fetch => Operation::GitFetch,
            GitOp::Pull => Operation::GitPull,
            GitOp::PullRequest => Operation::CreatePullRequest,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            GitOp::Commit => "commit",
            GitOp::Push => "push",
            GitOp::Fetch => "fetch",
            GitOp::Pull => "pull",
            GitOp::PullRequest => "pull request",
        }
    }
    fn uses_remote(self) -> bool {
        !matches!(self, GitOp::Commit)
    }
}

/// One line of `pre-push` stdin.
#[derive(Debug, Clone)]
pub struct PushRef {
    pub local_ref: String,
    pub local_sha: String,
    pub remote_ref: String,
    pub remote_sha: String,
}

pub fn parse_push_refs(stdin: &str) -> Result<Vec<PushRef>> {
    let mut out = Vec::new();
    for line in stdin.lines().filter(|l| !l.trim().is_empty()) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let [lr, ls, rr, rs] = parts.as_slice() else {
            return Err(CgError::InvalidInput("malformed pre-push input".into()));
        };
        if !is_sha(ls) || !is_sha(rs) {
            return Err(CgError::InvalidInput(
                "malformed object id in pre-push input".into(),
            ));
        }
        out.push(PushRef {
            local_ref: lr.to_string(),
            local_sha: ls.to_string(),
            remote_ref: rr.to_string(),
            remote_sha: rs.to_string(),
        });
    }
    Ok(out)
}

fn is_sha(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn is_zero(s: &str) -> bool {
    s.chars().all(|c| c == '0')
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteKind {
    Https,
    Ssh {
        host: String,
        /// User from the URL (`git` in `git@github.com:o/r`). None: ssh config decides.
        user: Option<String>,
        port: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRemote {
    pub kind: RemoteKind,
    /// Lowercase host, without user or port.
    pub host: String,
    /// `host/owner/repo`, lowercase, no `.git`.
    pub normalized: String,
    pub has_credentials: bool,
}

/// Parse https, ssh:// and scp-style (`git@host:owner/repo`) remotes.
pub fn parse_remote(url: &str) -> Result<ParsedRemote> {
    let bad = || CgError::InvalidInput("unrecognized remote URL format".into());
    let (kind, authority, path) = if let Some(rest) = url.strip_prefix("https://") {
        let (auth, path) = rest.split_once('/').ok_or_else(bad)?;
        (RemoteKind::Https, auth, path)
    } else if let Some(rest) = url
        .strip_prefix("ssh://")
        .or_else(|| url.strip_prefix("git+ssh://"))
        .or_else(|| url.strip_prefix("ssh+git://"))
    {
        let (auth, path) = rest.split_once('/').ok_or_else(bad)?;
        (ssh_placeholder(), auth, path)
    } else if !url.contains("://") && url.contains(':') {
        let (auth, path) = url.split_once(':').ok_or_else(bad)?;
        if auth.contains('/') {
            return Err(bad()); // a local path such as ./a:b
        }
        (ssh_placeholder(), auth, path)
    } else {
        return Err(bad());
    };
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    let (host, port) = match hostport.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (hostport, None),
    };
    let host = host.to_ascii_lowercase();
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c))
    {
        return Err(bad());
    }
    let port = port.filter(|p| !p.is_empty());
    if port.is_some_and(|p| !p.chars().all(|c| c.is_ascii_digit())) {
        return Err(bad());
    }
    // https://user:token@host or https://token@host carries a secret in the URL.
    let has_credentials = matches!(kind, RemoteKind::Https) && userinfo.is_some();
    let path = path.trim_end_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path);
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let [owner, repo] = segs.as_slice() else {
        return Err(CgError::InvalidInput(
            "remote path must be owner/repo".into(),
        ));
    };
    let kind = match kind {
        RemoteKind::Https => RemoteKind::Https,
        RemoteKind::Ssh { .. } => {
            let user = userinfo.map(str::to_string);
            if user
                .as_deref()
                .is_some_and(|u| u.is_empty() || u.starts_with('-') || u.contains(':'))
            {
                return Err(bad());
            }
            RemoteKind::Ssh {
                host: host.clone(),
                user,
                port: port.map(str::to_string),
            }
        }
    };
    Ok(ParsedRemote {
        kind,
        normalized: format!("{host}/{owner}/{repo}").to_ascii_lowercase(),
        host,
        has_credentials,
    })
}

fn ssh_placeholder() -> RemoteKind {
    RemoteKind::Ssh {
        host: String::new(),
        user: None,
        port: None,
    }
}

/// Accept `github.com/Owner/Repo` or any URL form; return the normalized form.
pub fn normalize_expected_remote(input: &str) -> Result<String> {
    if input.contains("://") || input.contains('@') {
        let p = parse_remote(input)?;
        if p.has_credentials {
            return Err(CgError::InvalidInput(
                "do not put credentials in remote URLs".into(),
            ));
        }
        return Ok(p.normalized);
    }
    parse_remote(&format!("https://{input}")).map(|p| p.normalized)
}

/// Remove userinfo so a token in a URL is never printed or logged. Applies to
/// every `scheme://user:secret@host` form (https, http, ssh, ...).
pub fn redact_url(url: &str) -> String {
    if let Some((scheme, rest)) = url.split_once("://") {
        let (auth, path) = match rest.find(['/', '?', '#']) {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        if let Some((_, host)) = auth.rsplit_once('@') {
            return format!("{scheme}://***@{host}{path}");
        }
    }
    url.to_string()
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckResult {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct GitReport {
    pub operation: GitOp,
    pub repository: Option<String>,
    pub workspace: Option<String>,
    pub expected_account: Option<String>,
    pub detected_account: Option<String>,
    pub checks: Vec<CheckResult>,
    pub allowed: bool,
}

impl GitReport {
    fn push(&mut self, name: &str, ok: bool, detail: impl Into<String>) {
        self.checks.push(CheckResult {
            name: name.to_string(),
            ok,
            detail: detail.into(),
        });
    }
}

pub struct GitRequest<'a> {
    pub repo_dir: &'a Path,
    pub op: GitOp,
    /// Remote name (from pre-push args or the wrapper). Defaults to the branch's remote or `origin`.
    pub remote: Option<&'a str>,
    /// Remote URL as git passes it to pre-push. Looked up from config when None.
    pub remote_url: Option<&'a str>,
    /// Refs being pushed: pre-push stdin, or [`crate::git_cmd::push_refs`]
    /// for a wrapper. Empty: the current branch.
    pub refs: &'a [PushRef],
    /// Author email decided by the command line (`git commit --author`,
    /// `--amend`). None: Git's normal resolution.
    pub author_override: Option<&'a str>,
    pub destination: Destination,
}

/// Facts about the repository, gathered with plain `git` commands.
struct RepoFacts {
    root: PathBuf,
    author_name: Option<String>,
    author_email: Option<String>,
    committer_email: Option<String>,
    branch: Option<String>,
    remote_name: Option<String>,
    remote_url: Option<String>,
}

/// `Name <email> 1700000000 +0000` -> (name, email)
fn split_ident(ident: &str) -> Option<(String, String)> {
    let l = ident.find('<')?;
    let r = ident[l..].find('>')? + l;
    Some((
        ident[..l].trim().to_string(),
        ident[l + 1..r].trim().to_string(),
    ))
}

/// The identity Git itself would record (`git var`), so environment
/// variables, `author.*`, `committer.*`, `user.*` and `EMAIL` all count.
fn git_ident(root: &Path, which: &str) -> Result<Option<(String, String)>> {
    Ok(process::git(root, &["var", which])?.and_then(|i| split_ident(&i)))
}

fn gather(req: &GitRequest) -> Result<RepoFacts> {
    let dir = req.repo_dir;
    let root = process::git(dir, &["rev-parse", "--show-toplevel"])?.ok_or_else(|| {
        CgError::InvalidInput(format!("{} is not inside a Git repository", dir.display()))
    })?;
    let root = std::fs::canonicalize(&root)?;
    // Ask Git for the identity it would use, so every override counts.
    let author = git_ident(&root, "GIT_AUTHOR_IDENT")?;
    let committer = git_ident(&root, "GIT_COMMITTER_IDENT")?;
    let author_name = author
        .as_ref()
        .map(|a| a.0.clone())
        .filter(|n| !n.is_empty());
    let author_email = match req.author_override {
        Some(e) => Some(e.to_string()),
        None => author.map(|a| a.1).filter(|e| !e.is_empty()),
    };
    let committer_email = committer.map(|c| c.1).filter(|e| !e.is_empty());
    let branch = process::git(&root, &["symbolic-ref", "--quiet", "--short", "HEAD"])?;
    let remote_name = match req.remote {
        Some(r) => Some(r.to_string()),
        None => match &branch {
            Some(b) => process::git(&root, &["config", &format!("branch.{b}.remote")])?,
            None => None,
        }
        .or(Some("origin".to_string())),
    };
    let remote_url = match (req.remote_url, &remote_name) {
        (Some(u), _) => Some(u.to_string()),
        // `git push https://host/o/r` names a URL instead of a remote.
        (None, Some(name)) if crate::git_cmd::looks_like_url(name) => Some(name.clone()),
        (None, Some(name)) => {
            // pushurl wins over url for pushes, as in git.
            let push = if req.op == GitOp::Push {
                process::git(&root, &["config", &format!("remote.{name}.pushurl")])?
            } else {
                None
            };
            match push {
                Some(p) => Some(p),
                None => process::git(&root, &["remote", "get-url", name])?,
            }
        }
        _ => None,
    };
    Ok(RepoFacts {
        root,
        author_name,
        author_email,
        committer_email,
        branch,
        remote_name,
        remote_url,
    })
}

/// The credential helpers Git would ask for `url`, in order.
///
/// Git reads every `credential.helper` and `credential.<pattern>.helper` that
/// applies to the URL, in config order (system, global, local, worktree,
/// command line); an empty value clears the list so far. The first helper
/// that answers supplies the credentials.
fn credential_helpers(root: &Path, url: &str) -> Result<Vec<String>> {
    let out = process::git(
        root,
        &[
            "config",
            "--null",
            "--get-regexp",
            r"^credential\..*helper$",
        ],
    )?
    .unwrap_or_default();
    let mut helpers = Vec::new();
    for entry in out.split('\0').filter(|e| !e.is_empty()) {
        let (key, value) = entry.split_once('\n').unwrap_or((entry, ""));
        let Some(middle) = key
            .strip_prefix("credential.")
            .and_then(|k| k.strip_suffix("helper"))
        else {
            continue;
        };
        let pattern = middle.strip_suffix('.').unwrap_or(middle);
        if !pattern.is_empty() && !credential_url_matches(pattern, url) {
            continue;
        }
        if value.trim().is_empty() {
            helpers.clear();
        } else {
            helpers.push(value.trim().to_string());
        }
    }
    Ok(helpers)
}

/// Git's `credential.<url>` matching: same scheme (if given), host (with `*`
/// label wildcards), port and user, and a path prefix if the pattern has one.
/// Unparseable patterns are treated as matching, which can only make the
/// check stricter.
pub fn credential_url_matches(pattern: &str, url: &str) -> bool {
    fn split(u: &str) -> Option<(Option<&str>, Option<&str>, &str, &str)> {
        let (scheme, rest) = match u.split_once("://") {
            Some((s, r)) => (Some(s), r),
            None => (None, u),
        };
        let (auth, path) = match rest.find('/') {
            Some(i) => (&rest[..i], rest[i..].trim_matches('/')),
            None => (rest, ""),
        };
        let (user, host) = match auth.rsplit_once('@') {
            Some((u, h)) => (Some(u), h),
            None => (None, auth),
        };
        if host.is_empty() {
            return None;
        }
        Some((scheme, user, host, path))
    }
    fn glob(p: &str, s: &str) -> bool {
        match p.split_once('*') {
            None => p == s,
            Some((a, b)) => s.len() >= a.len() + b.len() && s.starts_with(a) && s.ends_with(b),
        }
    }
    let (Some(p), Some(u)) = (split(pattern), split(url)) else {
        return true;
    };
    if let (Some(ps), Some(us)) = (p.0, u.0) {
        if !ps.eq_ignore_ascii_case(us) {
            return false;
        }
    }
    if p.1.is_some() && p.1 != u.1 {
        return false;
    }
    let ph = p.2.to_ascii_lowercase();
    let uh = u.2.to_ascii_lowercase();
    let (ph_host, ph_port) = ph
        .split_once(':')
        .map_or((ph.as_str(), None), |(h, p)| (h, Some(p)));
    let (uh_host, uh_port) = uh
        .split_once(':')
        .map_or((uh.as_str(), None), |(h, p)| (h, Some(p)));
    if ph_port.is_some() && ph_port != uh_port {
        return false;
    }
    let pl: Vec<&str> = ph_host.split('.').collect();
    let ul: Vec<&str> = uh_host.split('.').collect();
    if pl.len() != ul.len() || !pl.iter().zip(&ul).all(|(a, b)| glob(a, b)) {
        return false;
    }
    let pp = p.3.trim_end_matches(".git");
    let up = u.3.trim_end_matches(".git");
    pp.is_empty() || up == pp || up.starts_with(&format!("{pp}/"))
}

/// Is this helper exactly the GitHub CLI (`!/path/to/gh auth git-credential`)?
/// Anything more (extra shell commands, a different program) is not.
fn is_gh_helper(helper: &str) -> bool {
    let Some(cmd) = helper.trim().strip_prefix('!') else {
        return false;
    };
    let Some(prog) = cmd.trim().strip_suffix("auth git-credential") else {
        return false;
    };
    let prog = prog.trim().trim_matches(|c| c == '"' || c == '\'');
    if prog.is_empty() || prog.chars().any(|c| ";&|`$<>()\n".contains(c)) {
        return false;
    }
    let base = prog.rsplit(['/', '\\']).next().unwrap_or(prog);
    base == "gh" || base == "gh.exe"
}

/// The host gh's identity (`gh api user`) refers to.
fn gh_host() -> String {
    std::env::var("GH_HOST")
        .ok()
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "github.com".into())
        .to_ascii_lowercase()
}

/// Which GitHub account will authenticate traffic to this remote?
/// Returns Err(explanation) when it cannot be determined; callers deny then.
fn transport_account(
    remote: &ParsedRemote,
    url: &str,
    facts: &RepoFacts,
    gh_login: Option<&str>,
) -> std::result::Result<String, String> {
    match &remote.kind {
        RemoteKind::Https => {
            if remote.has_credentials {
                return Err(
                    "the remote URL embeds credentials; remove them and use `gh auth setup-git`"
                        .into(),
                );
            }
            let gh = gh_host();
            if remote.host != gh {
                return Err(format!(
                    "the verified gh account is for {gh}, but this remote is on {}",
                    remote.host
                ));
            }
            // The first helper that applies to this URL answers, so it must be gh.
            let helpers = credential_helpers(&facts.root, &format!("https://{}", url_tail(url)))
                .map_err(|e| e.to_string())?;
            match helpers.first() {
                Some(h) if is_gh_helper(h) => gh_login
                    .map(str::to_string)
                    .ok_or_else(|| "gh is not authenticated".to_string()),
                Some(h) => Err(format!(
                    "HTTPS credentials come first from {h:?}, which Crossguard cannot inspect. Run `gh auth setup-git` so the verified gh account is used"
                )),
                None => Err("no credential helper configured; run `gh auth setup-git`".into()),
            }
        }
        RemoteKind::Ssh { host, user, port } => {
            ssh_account(&facts.root, host, user.as_deref(), port.as_deref())
        }
    }
}

/// `https://host/path` -> `host/path` (credentials already rejected).
fn url_tail(url: &str) -> &str {
    url.split_once("://").map_or(url, |(_, r)| r)
}

/// How Git runs ssh: `GIT_SSH_COMMAND`, then `core.sshCommand`, then
/// `GIT_SSH`, then plain `ssh`.
enum SshProgram {
    Shell(String),
    Program(String),
}

fn ssh_program(root: &Path) -> std::result::Result<SshProgram, String> {
    let shell = match std::env::var("GIT_SSH_COMMAND")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        Some(c) => Some(c),
        None => process::git(root, &["config", "core.sshCommand"]).map_err(|e| e.to_string())?,
    };
    let (prog, first_word) = match shell {
        Some(cmd) => {
            let first = cmd.split_whitespace().next().unwrap_or("").to_string();
            (SshProgram::Shell(cmd), first)
        }
        None => match std::env::var("GIT_SSH").ok().filter(|s| !s.is_empty()) {
            Some(p) => (SshProgram::Program(p.clone()), p),
            None => return Ok(SshProgram::Program("ssh".into())),
        },
    };
    // Git speaks OpenSSH options only to an ssh-like program; anything else
    // (plink, tortoiseplink, a script) may authenticate differently.
    let base = first_word
        .trim_matches(|c| c == '"' || c == '\'')
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if base == "ssh" || base == "ssh.exe" {
        Ok(prog)
    } else {
        Err(format!(
            "Git uses {first_word:?} for SSH, which Crossguard cannot verify; use OpenSSH (e.g. core.sshCommand = \"ssh -i <key>\")"
        ))
    }
}

/// Ask GitHub which account the SSH key Git would use belongs to: run the same
/// ssh command Git runs, with `-T`, and read the greeting.
fn ssh_account(
    root: &Path,
    host: &str,
    user: Option<&str>,
    port: Option<&str>,
) -> std::result::Result<String, String> {
    if host.is_empty() || host.starts_with('-') || host.chars().any(|c| c.is_whitespace()) {
        return Err("invalid SSH host".into());
    }
    let target = match user {
        Some(u) => format!("{u}@{host}"),
        None => host.to_string(),
    };
    let mut args: Vec<&str> = vec!["-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8"];
    if let Some(p) = port {
        args.extend(["-p", p]);
    }
    args.push(&target);
    let program = ssh_program(root)?;
    let out = match &program {
        SshProgram::Program(p) => process::run(p, &args, Some(root), Duration::from_secs(15)),
        // Exactly how Git runs it: sh -c '<command> "$@"' <command> <args>
        SshProgram::Shell(cmd) => {
            let script = format!("{cmd} \"$@\"");
            let mut sh_args: Vec<&str> = vec!["-c", &script, cmd];
            sh_args.extend(&args);
            process::run("sh", &sh_args, Some(root), Duration::from_secs(15))
        }
    };
    let out = match out {
        Ok(o) => o,
        Err(RunError::NotInstalled) => return Err("ssh is not installed".into()),
        Err(RunError::TimedOut) => return Err("ssh identity check timed out".into()),
        Err(RunError::Other(m)) => return Err(m),
    };
    // GitHub answers "Hi <login>! You've successfully authenticated..." and exits 1.
    let text = format!("{}{}", out.stderr, out.stdout);
    let login = text
        .split("Hi ")
        .nth(1)
        .and_then(|rest| rest.split('!').next())
        .map(str::trim)
        .unwrap_or("");
    if login.is_empty() {
        return Err("could not determine the GitHub account of your SSH key".into());
    }
    if login.contains('/') {
        return Err(format!(
            "SSH key is a deploy key for {login}, not a user account"
        ));
    }
    crate::ids::validate_github_login(login).map_err(|_| "unexpected SSH response".to_string())?;
    Ok(login.to_string())
}

fn branch_of(remote_ref: &str) -> Option<&str> {
    remote_ref.strip_prefix("refs/heads/")
}

/// Run every Git check. Returns the full report; `report.allowed` is the decision.
/// Denials are written to the audit log, and an identity change suspends the session.
pub fn check(
    store: &Store,
    state: &mut State,
    env: &Environment,
    req: &GitRequest,
) -> Result<GitReport> {
    let mut report = GitReport {
        operation: req.op,
        repository: None,
        workspace: None,
        expected_account: None,
        detected_account: env.identity.login().map(str::to_string),
        checks: Vec::new(),
        allowed: false,
    };

    let facts = match gather(req) {
        Ok(f) => f,
        Err(e) => {
            report.push("Repository", false, e.to_string());
            return finish(store, state, env, req, report, None);
        }
    };
    report.repository = Some(facts.root.display().to_string());

    // 1. Registered repository and owner.
    let Some(ws) = state
        .workspaces
        .iter()
        .find(|w| paths::is_within(&facts.root, &w.path))
        .cloned()
    else {
        report.push(
            "Registered repository",
            false,
            "repository is not inside any registered workspace",
        );
        return finish(store, state, env, req, report, None);
    };
    let owner = state.profile(&ws.owner_profile_id).cloned();
    let owner_name = owner
        .as_ref()
        .map(|p| p.name.clone())
        .unwrap_or_else(|| "unknown".into());
    report.workspace = Some(ws.name.clone());
    report.push(
        "Registered repository",
        true,
        format!("workspace {} (owner: {owner_name})", ws.name),
    );

    // 2. GitHub account: the account gh is signed in as must be the owner's.
    let expected = owner.as_ref().map(|p| p.github_login.clone());
    report.expected_account = expected.clone();
    let gh_login = env.identity.login();
    match (&expected, gh_login) {
        (Some(exp), Some(got)) if exp.eq_ignore_ascii_case(got) => {
            report.push("GitHub account", true, got.to_string())
        }
        (Some(exp), Some(got)) => report.push(
            "GitHub account",
            false,
            format!("expected {exp}, detected {got}"),
        ),
        (_, None) => report.push("GitHub account", false, "could not verify the gh account"),
        (None, _) => report.push(
            "GitHub account",
            false,
            "workspace owner profile is missing",
        ),
    }

    // 3. Central firewall: session, profile, workspace ownership, verification level.
    let session_id = state.active_session_id.clone();
    let fw = firewall::authorize(
        state,
        &AccessRequest {
            session_id: session_id.as_deref(),
            operation: req.op.operation(),
            resource: Resource::Workspace(&ws.id),
            destination: req.destination,
        },
        env,
    );
    match &fw {
        Decision::Allow { .. } => report.push("Crossguard session", true, "authorized"),
        Decision::Deny { reason, .. } => report.push("Crossguard session", false, reason.clone()),
    }

    // 4. Commit identity.
    let Some(policy) = ws.git.clone() else {
        report.push(
            "Git policy",
            false,
            format!(
                "no Git policy for workspace {}; run `cg workspace git {} --email ...`",
                ws.name, ws.name
            ),
        );
        return finish(store, state, env, req, report, Some(fw));
    };
    check_author(&mut report, &policy, &facts);
    if req.op == GitOp::Commit {
        check_staged_secrets(&mut report, &facts);
    }

    // 5. Remote, transport account, branches and pushed commit authors.
    if req.op.uses_remote() {
        check_remote(
            &mut report,
            &policy,
            &facts,
            req,
            gh_login,
            expected.as_deref(),
        );
    }
    if req.op == GitOp::Push {
        // A wrapper that did not say what it pushes gets the default push.
        let computed;
        let refs: &[PushRef] = if req.refs.is_empty() && req.destination != Destination::GitHook {
            match crate::git_cmd::push_refs(&facts.root, &Default::default()) {
                Ok(r) => {
                    computed = r;
                    &computed
                }
                Err(e) => {
                    report.push("Refs to push", false, e.to_string());
                    &[]
                }
            }
        } else {
            req.refs
        };
        check_branches(&mut report, &policy, &facts, refs);
        check_pushed_authors(&mut report, &policy, &facts, refs)?;
    }

    finish(store, state, env, req, report, Some(fw))
}

/// Credentials in the lines this commit adds. A leaked token is published with
/// the commit, whoever's account pushes it.
fn check_staged_secrets(report: &mut GitReport, facts: &RepoFacts) {
    const LABEL: &str = "Secrets in staged changes";
    let diff = process::git(
        &facts.root,
        &[
            "diff",
            "--cached",
            "-U0",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--src-prefix=a/",
            "--dst-prefix=b/",
        ],
    );
    match diff {
        Ok(None) => report.push(LABEL, false, "could not read the staged changes"),
        Ok(Some(text)) => {
            let found = crate::secrets::scan_diff(&text);
            if found.is_empty() {
                report.push(LABEL, true, "none found");
            } else {
                let mut list: Vec<String> = found.iter().take(5).map(|f| f.to_string()).collect();
                if found.len() > 5 {
                    list.push(format!("and {} more", found.len() - 5));
                }
                report.push(
                    LABEL,
                    false,
                    format!(
                        "{}; remove them (and rotate them), or mark a test value with `{}`",
                        list.join(", "),
                        crate::secrets::ALLOW_MARKER
                    ),
                );
            }
        }
        Err(e) => report.push(LABEL, false, format!("could not scan staged changes: {e}")),
    }
}

fn check_author(report: &mut GitReport, policy: &GitPolicy, facts: &RepoFacts) {
    match &facts.author_email {
        Some(e) if e.eq_ignore_ascii_case(&policy.author_email) => {
            report.push("Commit author email", true, e.clone())
        }
        Some(e) => report.push(
            "Commit author email",
            false,
            format!("expected {}, configured {e}", policy.author_email),
        ),
        None => report.push("Commit author email", false, "user.email is not set"),
    }
    // The committer is recorded (and published) too.
    match &facts.committer_email {
        Some(e) if e.eq_ignore_ascii_case(&policy.author_email) => {
            report.push("Committer email", true, e.clone())
        }
        Some(e) => report.push(
            "Committer email",
            false,
            format!("expected {}, configured {e}", policy.author_email),
        ),
        None => report.push("Committer email", false, "committer email is not set"),
    }
    if let Some(name) = &policy.author_name {
        match &facts.author_name {
            Some(n) if n == name => report.push("Commit author name", true, n.clone()),
            Some(n) => report.push(
                "Commit author name",
                false,
                format!("expected {name}, configured {n}"),
            ),
            None => report.push("Commit author name", false, "user.name is not set"),
        }
    }
}

fn check_remote(
    report: &mut GitReport,
    policy: &GitPolicy,
    facts: &RepoFacts,
    req: &GitRequest,
    gh_login: Option<&str>,
    expected: Option<&str>,
) {
    let Some(url) = &facts.remote_url else {
        report.push(
            "Remote",
            false,
            format!(
                "remote {} not found",
                facts.remote_name.as_deref().unwrap_or("?")
            ),
        );
        return;
    };
    let shown = redact_url(url);
    let parsed = match parse_remote(url) {
        Ok(p) => p,
        Err(e) => {
            report.push("Remote", false, format!("{shown}: {e}"));
            return;
        }
    };
    if policy.remotes.is_empty() {
        report.push(
            "Remote",
            false,
            "no expected remote configured for this workspace",
        );
    } else if policy.remotes.contains(&parsed.normalized) {
        report.push("Remote", true, parsed.normalized.clone());
    } else {
        report.push(
            "Remote",
            false,
            format!(
                "{} is not an expected remote ({})",
                parsed.normalized,
                policy.remotes.join(", ")
            ),
        );
    }
    if req.op == GitOp::PullRequest {
        return; // gh itself authenticates PR creation; the gh account check covers it.
    }
    match transport_account(&parsed, url, facts, gh_login) {
        Ok(acct) => {
            let ok = expected.is_some_and(|e| e.eq_ignore_ascii_case(&acct));
            report.push(
                "Push/fetch credentials",
                ok,
                if ok {
                    format!("authenticates as {acct}")
                } else {
                    format!(
                        "authenticates as {acct}, expected {}",
                        expected.unwrap_or("?")
                    )
                },
            );
        }
        Err(why) => report.push("Push/fetch credentials", false, why),
    }
}

fn check_branches(report: &mut GitReport, policy: &GitPolicy, facts: &RepoFacts, refs: &[PushRef]) {
    let branches: Vec<String> = if refs.is_empty() {
        facts.branch.iter().cloned().collect()
    } else {
        refs.iter()
            .filter_map(|r| branch_of(&r.remote_ref).map(str::to_string))
            .collect()
    };
    if policy.push_branches.is_empty() {
        report.push("Branch", true, "any branch allowed");
        return;
    }
    if branches.is_empty()
        && !refs.is_empty()
        && refs.iter().all(|r| r.remote_ref.starts_with("refs/tags/"))
    {
        report.push("Branch", true, "only tags are pushed");
        return;
    }
    let bad: Vec<&String> = branches
        .iter()
        .filter(|b| !policy.push_branches.contains(b))
        .collect();
    if branches.is_empty() {
        report.push(
            "Branch",
            false,
            "could not determine the branch being pushed",
        );
    } else if bad.is_empty() {
        report.push("Branch", true, branches.join(", "));
    } else {
        report.push(
            "Branch",
            false,
            format!(
                "{} not in allowed branches ({})",
                bad.iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                policy.push_branches.join(", ")
            ),
        );
    }
}

fn check_pushed_authors(
    report: &mut GitReport,
    policy: &GitPolicy,
    facts: &RepoFacts,
    refs: &[PushRef],
) -> Result<()> {
    if refs.is_empty() {
        return Ok(()); // nothing is pushed
    }
    let mut wrong: Vec<String> = Vec::new();
    for r in refs {
        if is_zero(&r.local_sha) {
            continue; // branch deletion: no commits
        }
        let range;
        // Author and committer of every commit; both end up on GitHub.
        let mut args = vec!["log", "--format=%ae%n%ce"];
        if is_zero(&r.remote_sha) {
            args.push(&r.local_sha);
            args.push("--not");
            args.push("--remotes");
        } else {
            range = format!("{}..{}", r.remote_sha, r.local_sha);
            args.push(&range);
        }
        let emails = process::git(&facts.root, &args)?
            .ok_or_else(|| CgError::Io(format!("could not list commits for {}", r.local_ref)))?;
        for e in emails.lines().filter(|l| !l.is_empty()) {
            if !e.eq_ignore_ascii_case(&policy.author_email) && !wrong.contains(&e.to_string()) {
                wrong.push(e.to_string());
            }
        }
    }
    if wrong.is_empty() {
        report.push("Authors of pushed commits", true, "all match");
    } else {
        report.push(
            "Authors of pushed commits",
            false,
            format!(
                "commits authored or committed by {} (expected {})",
                wrong.join(", "),
                policy.author_email
            ),
        );
    }
    Ok(())
}

fn finish(
    store: &Store,
    state: &mut State,
    env: &Environment,
    req: &GitRequest,
    mut report: GitReport,
    fw: Option<Decision>,
) -> Result<GitReport> {
    report.allowed = !report.checks.is_empty() && report.checks.iter().all(|c| c.ok);
    let session_id = state.active_session_id.clone();
    let profile_id = session_id
        .as_deref()
        .and_then(|s| state.session(s))
        .map(|s| s.profile_id.clone());
    // Let the firewall apply its own side effects (suspension + audit) on denial.
    if let Some(Decision::Deny { .. }) = fw {
        if let Some(ws_name) = &report.workspace {
            if let Some(ws_id) = state
                .workspaces
                .iter()
                .find(|w| &w.name == ws_name)
                .map(|w| w.id.clone())
            {
                let _ = firewall::enforce(
                    store,
                    state,
                    &AccessRequest {
                        session_id: session_id.as_deref(),
                        operation: req.op.operation(),
                        resource: Resource::Workspace(&ws_id),
                        destination: req.destination,
                    },
                    env,
                );
            }
        }
    }
    let failed: Vec<String> = report
        .checks
        .iter()
        .filter(|c| !c.ok)
        .map(|c| format!("{}: {}", c.name, c.detail))
        .collect();
    let audit = store.audit();
    if report.allowed {
        audit.record(
            Level::Info,
            "git_allow",
            profile_id.as_deref(),
            session_id.as_deref(),
            &format!(
                "git {} allowed in {}",
                req.op.label(),
                report.workspace.as_deref().unwrap_or("?")
            ),
        )?;
    } else {
        audit.record(
            Level::Block,
            "git_block",
            profile_id.as_deref(),
            session_id.as_deref(),
            &format!("git {} blocked: {}", req.op.label(), failed.join("; ")),
        )?;
    }
    Ok(report)
}

pub const HOOK_MARKER: &str = "# managed-by: crossguard";
/// Marker of hooks installed before the rename from ContextGuard; they are
/// ours too and may be replaced.
const LEGACY_HOOK_MARKER: &str = "# managed-by: contextguard";

/// Install pre-commit and pre-push hooks that call `cg`. Existing hooks that
/// Crossguard did not write are never overwritten.
pub fn install_hooks(repo_dir: &Path, cg_binary: &Path) -> Result<Vec<PathBuf>> {
    let root = process::git(repo_dir, &["rev-parse", "--show-toplevel"])?
        .ok_or_else(|| CgError::InvalidInput("not inside a Git repository".into()))?;
    let root = PathBuf::from(root);
    let hooks = process::git(&root, &["rev-parse", "--git-path", "hooks"])?
        .ok_or_else(|| CgError::Io("could not locate the hooks directory".into()))?;
    let hooks = if Path::new(&hooks).is_absolute() {
        PathBuf::from(hooks)
    } else {
        root.join(hooks)
    };
    // A shared core.hooksPath (husky, a global hooks folder) would put our
    // hooks in front of every repository using it, and they deny everything
    // outside a registered workspace. Only install inside this repository.
    let common = process::git(
        &root,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    )?
    .ok_or_else(|| CgError::Io("could not locate the Git directory".into()))?;
    std::fs::create_dir_all(&hooks)?;
    let canon_hooks = std::fs::canonicalize(&hooks)?;
    let inside = [
        std::fs::canonicalize(&root)?,
        std::fs::canonicalize(&common)?,
    ]
    .iter()
    .any(|base| paths::is_within(&canon_hooks, base));
    if !inside {
        return Err(CgError::Conflict(format!(
            "core.hooksPath points to {}, outside this repository; installing there would affect other repositories. Add `{} git hook <name> \"$@\"` to those hooks yourself, or unset core.hooksPath for this repository",
            canon_hooks.display(),
            cg_binary.display()
        )));
    }
    let bin = cg_binary.display().to_string();
    if bin
        .chars()
        .any(|c| matches!(c, '"' | '$' | '`' | '\\') || c.is_control())
    {
        return Err(CgError::InvalidInput(
            "cg binary path contains characters unsafe for a hook script".into(),
        ));
    }
    let names = ["pre-commit", "pre-push"];
    for name in names {
        let path = hooks.join(name);
        if path.exists() {
            let existing = std::fs::read_to_string(&path).unwrap_or_default();
            if !existing.contains(HOOK_MARKER) && !existing.contains(LEGACY_HOOK_MARKER) {
                return Err(CgError::Conflict(format!(
                    "{} already exists and was not created by Crossguard; merge it manually (call `{bin} git hook {name} \"$@\"` from it)",
                    path.display()
                )));
            }
        }
    }
    let mut written = Vec::new();
    for name in names {
        let path = hooks.join(name);
        let script = format!(
            "#!/bin/sh\n{HOOK_MARKER}\n# Blocks Git operations under the wrong identity. Delete this file to uninstall.\nexec \"{bin}\" git hook {name} \"$@\"\n"
        );
        std::fs::write(&path, script)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
        }
        written.push(path);
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_remote_forms() {
        let a = parse_remote("https://github.com/Cyberhet/ContextGuard.git").unwrap();
        assert_eq!(a.normalized, "github.com/cyberhet/contextguard");
        assert_eq!(a.kind, RemoteKind::Https);
        let b = parse_remote("git@github.com:Cyberhet/ContextGuard.git").unwrap();
        assert_eq!(b.normalized, "github.com/cyberhet/contextguard");
        assert_eq!(
            b.kind,
            RemoteKind::Ssh {
                host: "github.com".into(),
                user: Some("git".into()),
                port: None,
            }
        );
        let c = parse_remote("ssh://git@github.com:2222/Cyberhet/ContextGuard").unwrap();
        assert_eq!(c.normalized, "github.com/cyberhet/contextguard");
        assert_eq!(
            c.kind,
            RemoteKind::Ssh {
                host: "github.com".into(),
                user: Some("git".into()),
                port: Some("2222".into()),
            }
        );
        // An ssh config alias without a user: ssh config decides the user.
        let d = parse_remote("github-work:Cyberhet/ContextGuard").unwrap();
        assert_eq!(d.normalized, "github-work/cyberhet/contextguard");
        assert!(parse_remote("./a:b/c").is_err());
        assert!(parse_remote("git@-oProxyCommand=x:a/b").is_err());
        assert!(parse_remote("file:///tmp/x").is_err());
        assert!(parse_remote("https://github.com/only-owner").is_err());
    }

    #[test]
    fn detects_and_redacts_credentials() {
        let url = "https://kirtan:ghp_secret@github.com/a/b.git";
        assert!(parse_remote(url).unwrap().has_credentials);
        let shown = redact_url(url);
        assert!(!shown.contains("ghp_secret"));
        assert!(!shown.contains("kirtan"));
        // Every scheme, not only https.
        for u in [
            "http://u:ghp_secret@github.com/a/b",
            "ssh://u:ghp_secret@github.com/a/b",
            "https://ghp_secret@github.com",
        ] {
            assert!(!redact_url(u).contains("ghp_secret"), "{u}");
        }
    }

    #[test]
    fn credential_patterns_match_like_git() {
        let u = "https://github.com/Cyberhet/ContextGuard.git";
        assert!(credential_url_matches("https://github.com", u));
        assert!(credential_url_matches("github.com", u));
        assert!(credential_url_matches("https://*.com", u));
        assert!(credential_url_matches("https://github.com/Cyberhet", u));
        assert!(!credential_url_matches("https://github.com/other", u));
        assert!(!credential_url_matches("https://gitlab.com", u));
        assert!(!credential_url_matches("http://github.com", u));
        assert!(!credential_url_matches("https://user@github.com", u));
    }

    #[test]
    fn only_the_exact_gh_helper_counts() {
        assert!(is_gh_helper("!gh auth git-credential"));
        assert!(is_gh_helper("!/opt/homebrew/bin/gh auth git-credential"));
        assert!(is_gh_helper("!'/usr/local/bin/gh' auth git-credential"));
        assert!(!is_gh_helper("osxkeychain"));
        assert!(!is_gh_helper(
            "!f() { cat ~/.tok; }; f; gh auth git-credential"
        ));
        assert!(!is_gh_helper("!/tmp/notgh auth git-credential"));
    }

    #[test]
    fn idents_are_split() {
        assert_eq!(
            split_ident("Het Shah <het@example.com> 1700000000 +0000"),
            Some(("Het Shah".into(), "het@example.com".into()))
        );
        assert_eq!(split_ident("garbage"), None);
    }

    #[test]
    fn normalizes_expected_remotes() {
        assert_eq!(
            normalize_expected_remote("github.com/Cyberhet/ContextGuard").unwrap(),
            "github.com/cyberhet/contextguard"
        );
        assert!(normalize_expected_remote("https://u:p@github.com/a/b").is_err());
    }

    #[test]
    fn parses_push_refs() {
        let z = "0".repeat(40);
        let a = "a".repeat(40);
        let refs = parse_push_refs(&format!("refs/heads/main {a} refs/heads/main {z}\n")).unwrap();
        assert_eq!(refs.len(), 1);
        assert!(parse_push_refs("garbage").is_err());
        assert!(parse_push_refs(&format!("refs/heads/main xyz refs/heads/main {z}")).is_err());
    }
}
