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
    Ssh { host: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRemote {
    pub kind: RemoteKind,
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
    } else if let Some(rest) = url.strip_prefix("ssh://") {
        let (auth, path) = rest.split_once('/').ok_or_else(bad)?;
        (
            RemoteKind::Ssh {
                host: String::new(),
            },
            auth,
            path,
        )
    } else if !url.contains("://") && url.contains(':') {
        let (auth, path) = url.split_once(':').ok_or_else(bad)?;
        (
            RemoteKind::Ssh {
                host: String::new(),
            },
            auth,
            path,
        )
    } else {
        return Err(bad());
    };
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    let host = hostport
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if host.is_empty() {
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
        RemoteKind::Ssh { .. } => RemoteKind::Ssh { host: host.clone() },
    };
    Ok(ParsedRemote {
        kind,
        normalized: format!("{host}/{owner}/{repo}").to_ascii_lowercase(),
        has_credentials,
    })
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

/// Remove userinfo so a token in a URL is never printed or logged.
pub fn redact_url(url: &str) -> String {
    if let Some(rest) = url.strip_prefix("https://") {
        if let Some((auth, path)) = rest.split_once('/') {
            if let Some((_, host)) = auth.rsplit_once('@') {
                return format!("https://***@{host}/{path}");
            }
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
    /// Refs being pushed (pre-push stdin). Empty in wrapper mode: the current branch is used.
    pub refs: &'a [PushRef],
    pub destination: Destination,
}

/// Facts about the repository, gathered with plain `git` commands.
struct RepoFacts {
    root: PathBuf,
    author_name: Option<String>,
    author_email: Option<String>,
    branch: Option<String>,
    remote_name: Option<String>,
    remote_url: Option<String>,
    credential_helpers: Vec<String>,
}

fn gather(req: &GitRequest) -> Result<RepoFacts> {
    let dir = req.repo_dir;
    let root = process::git(dir, &["rev-parse", "--show-toplevel"])?.ok_or_else(|| {
        CgError::InvalidInput(format!("{} is not inside a Git repository", dir.display()))
    })?;
    let root = std::fs::canonicalize(&root)?;
    // Environment overrides take precedence over config, exactly as in git.
    let author_name = std::env::var("GIT_AUTHOR_NAME")
        .ok()
        .or(process::git(&root, &["config", "user.name"])?);
    let author_email = std::env::var("GIT_AUTHOR_EMAIL")
        .ok()
        .or(process::git(&root, &["config", "user.email"])?);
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
    let mut credential_helpers = Vec::new();
    for key in ["credential.https://github.com.helper", "credential.helper"] {
        if let Some(v) = process::git(&root, &["config", "--get-all", key])? {
            credential_helpers.extend(v.lines().map(str::to_string));
        }
    }
    Ok(RepoFacts {
        root,
        author_name,
        author_email,
        branch,
        remote_name,
        remote_url,
        credential_helpers,
    })
}

/// Which GitHub account will authenticate traffic to this remote?
/// Returns Err(explanation) when it cannot be determined; callers deny then.
fn transport_account(
    remote: &ParsedRemote,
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
            // With gh as the credential helper, the active gh account authenticates.
            // The first configured helper that answers wins, so gh must come first.
            let first = facts.credential_helpers.iter().find(|h| !h.is_empty());
            match first {
                Some(h) if h.contains("gh auth git-credential") => gh_login
                    .map(str::to_string)
                    .ok_or_else(|| "gh is not authenticated".to_string()),
                Some(h) => Err(format!(
                    "HTTPS credentials come from {h:?}, which ContextGuard cannot inspect. Run `gh auth setup-git` so the verified gh account is used"
                )),
                None => Err("no credential helper configured; run `gh auth setup-git`".into()),
            }
        }
        RemoteKind::Ssh { host } => ssh_account(host),
    }
}

/// Ask GitHub which account an SSH key belongs to (`ssh -T git@host`).
fn ssh_account(host: &str) -> std::result::Result<String, String> {
    if host.starts_with('-') || host.chars().any(|c| c.is_whitespace()) {
        return Err("invalid SSH host".into());
    }
    let target = format!("git@{host}");
    let out = process::run(
        "ssh",
        &[
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=8",
            &target,
        ],
        None,
        Duration::from_secs(15),
    );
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
        Decision::Allow { .. } => report.push("ContextGuard session", true, "authorized"),
        Decision::Deny { reason, .. } => report.push("ContextGuard session", false, reason.clone()),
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
        check_branches(&mut report, &policy, &facts, req);
        check_pushed_authors(&mut report, &policy, &facts, req)?;
    }

    finish(store, state, env, req, report, Some(fw))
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
    match transport_account(&parsed, facts, gh_login) {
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

fn check_branches(report: &mut GitReport, policy: &GitPolicy, facts: &RepoFacts, req: &GitRequest) {
    let branches: Vec<String> = if req.refs.is_empty() {
        facts.branch.iter().cloned().collect()
    } else {
        req.refs
            .iter()
            .filter_map(|r| branch_of(&r.remote_ref).map(str::to_string))
            .collect()
    };
    if policy.push_branches.is_empty() {
        report.push("Branch", true, "any branch allowed");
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
    req: &GitRequest,
) -> Result<()> {
    if req.refs.is_empty() {
        return Ok(()); // wrapper mode: the pre-push hook checks each commit.
    }
    let mut wrong: Vec<String> = Vec::new();
    for r in req.refs {
        if is_zero(&r.local_sha) {
            continue; // branch deletion: no commits
        }
        let range;
        let mut args = vec!["log", "--format=%ae"];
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
                "commits authored by {} (expected {})",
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

pub const HOOK_MARKER: &str = "# managed-by: contextguard";

/// Install pre-commit and pre-push hooks that call `cg`. Existing hooks that
/// ContextGuard did not write are never overwritten.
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
    std::fs::create_dir_all(&hooks)?;
    let bin = cg_binary.display().to_string();
    if bin.contains('"') || bin.contains('$') || bin.contains('`') || bin.contains('\\') {
        return Err(CgError::InvalidInput(
            "cg binary path contains characters unsafe for a hook script".into(),
        ));
    }
    let names = ["pre-commit", "pre-push"];
    for name in names {
        let path = hooks.join(name);
        if path.exists() {
            let existing = std::fs::read_to_string(&path).unwrap_or_default();
            if !existing.contains(HOOK_MARKER) {
                return Err(CgError::Conflict(format!(
                    "{} already exists and was not created by ContextGuard; merge it manually (call `{bin} git hook {name} \"$@\"` from it)",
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
                host: "github.com".into()
            }
        );
        let c = parse_remote("ssh://git@github.com:22/Cyberhet/ContextGuard").unwrap();
        assert_eq!(c.normalized, "github.com/cyberhet/contextguard");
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
