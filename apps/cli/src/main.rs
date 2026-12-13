//! `cg`: the Crossguard command-line interface.
//!
//! This file only parses arguments, gathers facts (identity, paths) and prints
//! results. Every security decision is made in `crossguard-core`.

mod agent_hook;
mod native;
mod ui;

use clap::{Args, Parser, Subcommand};
use crossguard_core::audit::Level;
use crossguard_core::firewall::{
    self, AccessRequest, Decision, Destination, Environment, Operation, Resource,
};
use crossguard_core::git_cmd;
use crossguard_core::git_guard::{self, GitOp, GitReport, GitRequest};
use crossguard_core::identity::{GhCli, IdentityProvider, IdentityStatus};
use crossguard_core::model::{
    AccessPolicy, ContextKind, GitPolicy, SessionStatus, State, Verification,
};
use crossguard_core::storage::Store;
use crossguard_core::{chats, context, instructions, paths, profiles, sessions, time, workspaces};
use crossguard_core::{CgError, Result};
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "cg",
    version,
    about = "Crossguard: one identity, separate AI workspaces, no unauthorized context sharing.",
    long_about = None
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create the local Crossguard data directory
    Init,
    /// Manage profiles (a local identity bound to one GitHub account)
    #[command(subcommand)]
    Profile(ProfileCmd),
    /// Show or verify the current GitHub identity
    #[command(subcommand)]
    Identity(IdentityCmd),
    /// Manage workspaces (directories owned by one profile)
    #[command(subcommand)]
    Workspace(WorkspaceCmd),
    /// Manage projects inside a workspace
    #[command(subcommand)]
    Project(ProjectCmd),
    /// Start, inspect and end a Crossguard session
    #[command(subcommand)]
    Session(SessionCmd),
    /// Manage registered context (notes, instructions, docs)
    #[command(subcommand)]
    Context(ContextCmd),
    /// Inspect firewall decisions and security events
    #[command(subcommand)]
    Firewall(FirewallCmd),
    /// Organize AI conversations by profile, workspace and project
    #[command(subcommand)]
    Chat(ChatCmd),
    /// Git identity firewall
    #[command(subcommand)]
    Git(GitCmd),
    /// Check a git/gh command with the Git firewall, then run it
    Guard {
        /// The command, e.g. `cg guard -- git push origin main`
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        command: Vec<String>,
    },
    /// Generate project instruction files for AI tools
    #[command(subcommand)]
    Instructions(InstructionsCmd),
    /// Browser extension native messaging setup
    #[command(subcommand)]
    Native(NativeCmd),
    /// Hook entry point for AI coding agents (used by the Claude Code plugin)
    AgentHook {
        /// claude-code
        agent: String,
    },
    /// Check the local setup
    Doctor,
    /// Short status for a shell prompt: profile/workspace, `!` on a mismatch.
    /// Prints nothing when there is nothing to show. Never asks gh (fast).
    Prompt,
    /// Print a shell completion script (bash, zsh, fish, powershell, elvish)
    Completions { shell: clap_complete::Shell },
    /// Print version
    Version,
}

#[derive(Subcommand)]
enum ProfileCmd {
    /// Create a profile bound to a GitHub account
    Add {
        name: String,
        #[arg(long)]
        github: String,
    },
    List,
    Show {
        name: String,
    },
    /// Rename a profile (must be signed in to gh as its account)
    Rename {
        name: String,
        new_name: String,
    },
    Disable {
        name: String,
    },
    Enable {
        name: String,
    },
    /// Delete a profile and everything it owns
    Delete {
        name: String,
        /// Type the profile name again to confirm non-interactively
        #[arg(long)]
        confirm: Option<String>,
    },
}

#[derive(Subcommand)]
enum IdentityCmd {
    /// Print the GitHub account gh is signed in as, and its profile
    Current,
    /// Verify the identity maps to exactly one enabled profile (exit 0/4)
    Verify,
}

#[derive(Subcommand)]
enum WorkspaceCmd {
    /// Register a directory as a workspace of your current profile
    Add {
        name: String,
        path: String,
    },
    List,
    Show {
        name: String,
    },
    Remove {
        name: String,
        #[arg(long)]
        confirm: Option<String>,
    },
    /// Set the Git policy (expected author, remotes, branches)
    Git(GitPolicyArgs),
}

#[derive(Args)]
struct GitPolicyArgs {
    workspace: String,
    /// Expected commit author email
    #[arg(long)]
    email: String,
    /// Expected commit author name
    #[arg(long)]
    name: Option<String>,
    /// Expected remote, e.g. github.com/Cyberhet/ContextGuard (repeatable)
    #[arg(long = "remote")]
    remotes: Vec<String>,
    /// Branch that may be pushed (repeatable; default: any)
    #[arg(long = "branch")]
    branches: Vec<String>,
}

#[derive(Subcommand)]
enum ProjectCmd {
    Add {
        name: String,
        #[arg(long)]
        workspace: Option<String>,
    },
    List {
        #[arg(long)]
        workspace: Option<String>,
    },
}

#[derive(Subcommand)]
enum SessionCmd {
    /// Start a session bound to your identity and a workspace
    Start {
        #[arg(long)]
        workspace: String,
        #[arg(long)]
        project: Option<String>,
        /// Confirm the profile by name non-interactively
        #[arg(long)]
        confirm_profile: Option<String>,
        /// Skip profile confirmation (weaker session: no push, delete or instruction writes)
        #[arg(long, conflicts_with = "confirm_profile")]
        no_confirm: bool,
        #[arg(long, default_value_t = sessions::DEFAULT_TTL_HOURS)]
        ttl_hours: u64,
    },
    Status,
    End,
}

#[derive(Subcommand)]
enum ContextCmd {
    /// Register a file's content as context
    Add {
        #[arg(long)]
        file: String,
        #[arg(long)]
        title: Option<String>,
        /// project-instructions, note, documentation, file, agent-instructions, metadata
        #[arg(long, default_value = "note")]
        kind: String,
        /// Make it available to every workspace of your profile
        #[arg(long)]
        profile_scope: bool,
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        read_only: bool,
        /// Allow the browser extension to receive it
        #[arg(long)]
        allow_browser: bool,
        /// Exclude it from generated instruction files
        #[arg(long)]
        no_instruction_files: bool,
    },
    List,
    Show {
        id: String,
    },
    Update {
        id: String,
        #[arg(long)]
        file: String,
    },
    Delete {
        id: String,
    },
}

#[derive(Subcommand)]
enum FirewallCmd {
    /// Show whether the current session passes the firewall (optionally for one context item)
    Check {
        #[arg(long)]
        context: Option<String>,
        /// cli, browser or instruction-file
        #[arg(long, default_value = "cli")]
        dest: String,
    },
    /// Show recent security events of your profile
    Events {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Include events of every profile on this machine
        #[arg(long)]
        all: bool,
    },
}

#[derive(Subcommand)]
enum ChatCmd {
    /// Register a conversation by URL (the browser extension does this automatically)
    Register {
        #[arg(long)]
        platform: String,
        #[arg(long)]
        url: String,
        #[arg(long, default_value = "")]
        title: String,
    },
    List {
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        unassigned: bool,
    },
    Assign {
        chat_id: String,
        #[arg(long)]
        workspace: String,
        #[arg(long)]
        project: Option<String>,
    },
    /// Check a conversation against the active session
    Check { chat_id: String },
    /// Group your conversations by workspace and project
    Organize,
}

#[derive(Subcommand)]
enum GitCmd {
    /// Run the Git identity checks for an operation
    Check {
        #[arg(long, default_value = "push")]
        op: String,
        #[arg(long)]
        remote: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Summarize Git identity for the current repository
    Status,
    /// Install pre-commit and pre-push hooks in the current repository
    InstallHooks,
    /// Entry point for installed hooks (not for direct use)
    #[command(hide = true)]
    Hook {
        name: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

#[derive(Subcommand)]
enum InstructionsCmd {
    /// Generate CROSSGUARD.md, CLAUDE.md or AGENTS.md in the session workspace
    Generate {
        /// generic, claude or codex
        #[arg(long, default_value = "generic")]
        tool: String,
        /// Write the file (otherwise only the diff is shown)
        #[arg(long)]
        write: bool,
        /// Approve the shown diff without an interactive prompt
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum NativeCmd {
    /// Register the native messaging host for a Chrome/Chromium extension ID
    Install {
        #[arg(long)]
        extension_id: String,
        /// chrome or chromium
        #[arg(long, default_value = "chrome")]
        browser: String,
    },
}

fn main() -> ExitCode {
    // Chrome starts native hosts as `<binary> chrome-extension://<id>/ [--parent-window=N]`.
    let args: Vec<String> = std::env::args().collect();
    if let Some(origin) = args.get(1).filter(|a| a.starts_with("chrome-extension://")) {
        return native::run(origin);
    }
    let cli = Cli::parse();
    match run(cli.command) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("{} {e}", ui::red_bold("cg:", true));
            ExitCode::from(e.exit_code() as u8)
        }
    }
}

/// Facts about "now": identity from gh, OS user, clock.
struct Facts {
    identity: IdentityStatus,
    os_uid: Option<u32>,
    now: u64,
}

impl Facts {
    fn gather() -> Facts {
        Facts {
            identity: GhCli.current(),
            os_uid: paths::current_uid(),
            now: time::now(),
        }
    }
    fn env(&self) -> Environment<'_> {
        Environment {
            identity: &self.identity,
            os_uid: self.os_uid,
            now: self.now,
        }
    }
}

fn run(cmd: Command) -> Result<u8> {
    match cmd {
        Command::Init => {
            let dir = paths::data_dir()?;
            if Store::init(&dir)? {
                println!("Initialized Crossguard in {}", dir.display());
            } else {
                println!("Crossguard already initialized in {}", dir.display());
            }
            Ok(0)
        }
        Command::Version => {
            println!("cg {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        Command::Profile(c) => profile_cmd(c),
        Command::Identity(c) => identity_cmd(c),
        Command::Workspace(c) => workspace_cmd(c),
        Command::Project(c) => project_cmd(c),
        Command::Session(c) => session_cmd(c),
        Command::Context(c) => context_cmd(c),
        Command::Firewall(c) => firewall_cmd(c),
        Command::Chat(c) => chat_cmd(c),
        Command::Git(c) => git_cmd(c),
        Command::Guard { command } => guard_cmd(command),
        Command::Instructions(c) => instructions_cmd(c),
        Command::Native(c) => native_cmd(c),
        Command::AgentHook { agent } => agent_hook::run(&agent),
        Command::Doctor => doctor(),
        Command::Prompt => {
            // A prompt must never fail or slow the shell down.
            if let Some(s) = prompt_text() {
                println!("{s}");
            }
            Ok(0)
        }
        Command::Completions { shell } => {
            use clap::CommandFactory;
            clap_complete::generate(shell, &mut Cli::command(), "cg", &mut std::io::stdout());
            Ok(0)
        }
    }
}

/// `cg:Het/Crossguard`, `cg:Het/Crossguard !College` when the current
/// directory belongs to another workspace, `cg:!suspended`, `cg:!expired`,
/// `cg:no session` inside a registered workspace, or nothing.
fn prompt_text() -> Option<String> {
    let (_store, state) = Store::open_default().ok()?;
    let cwd = std::env::current_dir()
        .ok()
        .and_then(|d| d.canonicalize().ok());
    let here = cwd.as_ref().and_then(|d| {
        state
            .workspaces
            .iter()
            .filter(|w| paths::is_within(d, &w.path))
            // The innermost workspace wins when they are nested.
            .max_by_key(|w| w.path.as_os_str().len())
    });
    let Some(s) = state.active_session() else {
        return here.map(|_| "cg:no session".to_string());
    };
    match &s.status {
        SessionStatus::Active if s.expires_at <= time::now() => return Some("cg:!expired".into()),
        SessionStatus::Active => {}
        SessionStatus::Suspended(_) => return Some("cg:!suspended".into()),
        SessionStatus::Ended => return here.map(|_| "cg:no session".to_string()),
    }
    let profile = state.profile(&s.profile_id).map(|p| p.name.as_str())?;
    let ws = state.workspace(&s.workspace_id).map(|w| w.name.as_str())?;
    let mut text = format!("cg:{profile}/{ws}");
    if let Some(h) = here.filter(|h| h.id != s.workspace_id) {
        text.push_str(&format!(" !{}", h.name));
    }
    Some(text)
}

// ---------- profiles & identity ----------

fn profile_cmd(c: ProfileCmd) -> Result<u8> {
    let (store, mut state) = Store::open_default()?;
    match c {
        ProfileCmd::Add { name, github } => {
            let p = profiles::add(&mut state, &name, &github, time::now())?;
            store.save(&state)?;
            store.audit().record(
                Level::Info,
                "profile_add",
                Some(&p.id),
                None,
                &format!("profile {} bound to {}", p.name, p.github_login),
            )?;
            println!(
                "Created profile {} ({}) bound to GitHub account {}",
                p.name, p.id, p.github_login
            );
        }
        ProfileCmd::List => {
            if state.profiles.is_empty() {
                println!("No profiles. Create one with `cg profile add <name> --github <login>`.");
            }
            for p in &state.profiles {
                let n = state
                    .workspaces
                    .iter()
                    .filter(|w| w.owner_profile_id == p.id)
                    .count();
                println!(
                    "{:<16} github:{:<20} {} workspaces:{}",
                    p.name,
                    p.github_login,
                    if p.enabled { "enabled " } else { "DISABLED" },
                    n
                );
            }
        }
        ProfileCmd::Show { name } => {
            let p = profiles::find(&state, &name)?;
            println!("Profile:   {}", p.name);
            println!("ID:        {}", p.id);
            println!("GitHub:    {}", p.github_login);
            println!("Enabled:   {}", p.enabled);
            println!("Created:   {}", time::rfc3339(p.created_at));
            for w in state
                .workspaces
                .iter()
                .filter(|w| w.owner_profile_id == p.id)
            {
                println!("Workspace: {} -> {}", w.name, w.path.display());
            }
        }
        ProfileCmd::Rename { name, new_name } => {
            let facts = Facts::gather();
            let id = profiles::require_owner(&state, &facts.identity, &name)?;
            profiles::rename(&mut state, &id, &new_name)?;
            store.save(&state)?;
            println!("Renamed profile {name} to {new_name}");
        }
        ProfileCmd::Disable { name } => {
            let facts = Facts::gather();
            let id = profiles::require_owner(&state, &facts.identity, &name)?;
            profiles::set_enabled(&mut state, &id, false)?;
            store.save(&state)?;
            store.audit().record(
                Level::Warning,
                "profile_disable",
                Some(&id),
                None,
                &format!("profile {name} disabled"),
            )?;
            println!("Disabled profile {name}. Its sessions have ended.");
        }
        ProfileCmd::Enable { name } => {
            let facts = Facts::gather();
            let id = profiles::require_owner(&state, &facts.identity, &name)?;
            profiles::set_enabled(&mut state, &id, true)?;
            store.save(&state)?;
            println!("Enabled profile {name}");
        }
        ProfileCmd::Delete { name, confirm } => {
            let facts = Facts::gather();
            let id = profiles::require_owner(&state, &facts.identity, &name)?;
            let display = profiles::find(&state, &name)?.name.clone();
            let confirmed = match confirm {
                Some(c) => c == display,
                None => ui::confirm_typed(
                    &format!("This deletes profile {display} and all its workspaces, context and chat assignments.\nType the profile name to confirm: "),
                    &display,
                )
                .map_err(CgError::InvalidInput)?,
            };
            if !confirmed {
                return Err(CgError::InvalidInput(
                    "confirmation did not match; nothing deleted".into(),
                ));
            }
            profiles::delete(&store, &mut state, &id)?;
            store.audit().record(
                Level::Warning,
                "profile_delete",
                Some(&id),
                None,
                &format!("profile {display} deleted"),
            )?;
            println!("Deleted profile {display}");
        }
    }
    Ok(0)
}

fn identity_cmd(c: IdentityCmd) -> Result<u8> {
    let facts = Facts::gather();
    let state = match Store::open_default() {
        Ok((_s, st)) => Some(st),
        Err(CgError::NotInitialized(_)) => None,
        Err(e) => return Err(e),
    };
    match (&facts.identity, c) {
        (IdentityStatus::Unavailable { reason }, _) => Err(CgError::Identity(reason.clone())),
        (
            IdentityStatus::Verified {
                github_login,
                source,
            },
            IdentityCmd::Current,
        ) => {
            println!("GitHub account: {github_login} (via {source})");
            match state
                .as_ref()
                .map(|s| profiles::current(s, &facts.identity))
            {
                Some(Ok(p)) => println!("Profile:        {} ({})", p.name, p.id),
                Some(Err(e)) => println!("Profile:        none ({e})"),
                None => println!("Profile:        none (run `cg init`)"),
            }
            if let Some(uid) = facts.os_uid {
                println!("OS user id:     {uid}");
            }
            println!(
                "{}",
                ui::dim(
                    "Note: this identifies a GitHub account, not the person at the keyboard.",
                    false
                )
            );
            Ok(0)
        }
        (IdentityStatus::Verified { github_login, .. }, IdentityCmd::Verify) => {
            let state = state.ok_or_else(|| CgError::NotInitialized("run `cg init`".into()))?;
            let p = profiles::current(&state, &facts.identity)?;
            println!("{} {github_login} -> profile {}", ui::ok(false), p.name);
            Ok(0)
        }
    }
}

// ---------- workspaces & projects ----------

fn current_profile_id(state: &State, facts: &Facts) -> Result<String> {
    Ok(profiles::current(state, &facts.identity)?.id.clone())
}

fn workspace_cmd(c: WorkspaceCmd) -> Result<u8> {
    let (store, mut state) = Store::open_default()?;
    let facts = Facts::gather();
    match c {
        WorkspaceCmd::Add { name, path } => {
            let pid = current_profile_id(&state, &facts)?;
            let w = workspaces::add(&mut state, &pid, &name, &path, facts.now)?;
            store.save(&state)?;
            let owner = state
                .profile(&pid)
                .map(|p| p.name.clone())
                .unwrap_or_default();
            println!(
                "Registered workspace {} at {} (owner: {owner})",
                w.name,
                w.path.display()
            );
        }
        WorkspaceCmd::List => {
            let pid = current_profile_id(&state, &facts)?;
            for w in state
                .workspaces
                .iter()
                .filter(|w| w.owner_profile_id == pid)
            {
                println!(
                    "{:<16} {}{}",
                    w.name,
                    w.path.display(),
                    if w.git.is_some() {
                        "  [git policy]"
                    } else {
                        ""
                    }
                );
            }
            let others = state
                .workspaces
                .iter()
                .filter(|w| w.owner_profile_id != pid)
                .count();
            if others > 0 {
                println!(
                    "{}",
                    ui::dim(
                        &format!("({others} workspace(s) owned by other profiles are hidden)"),
                        false
                    )
                );
            }
        }
        WorkspaceCmd::Show { name } => {
            let pid = current_profile_id(&state, &facts)?;
            let w = workspaces::find_owned(&state, &pid, &name)?;
            println!("Workspace: {}", w.name);
            println!("ID:        {}", w.id);
            println!("Path:      {}", w.path.display());
            match &w.git {
                Some(g) => {
                    println!("Git email: {}", g.author_email);
                    if let Some(n) = &g.author_name {
                        println!("Git name:  {n}");
                    }
                    println!(
                        "Remotes:   {}",
                        if g.remotes.is_empty() {
                            "(none)".into()
                        } else {
                            g.remotes.join(", ")
                        }
                    );
                    println!(
                        "Branches:  {}",
                        if g.push_branches.is_empty() {
                            "(any)".into()
                        } else {
                            g.push_branches.join(", ")
                        }
                    );
                }
                None => println!("Git:       no policy (protected Git operations will be blocked)"),
            }
            for p in state.projects.iter().filter(|p| p.workspace_id == w.id) {
                println!("Project:   {}", p.name);
            }
        }
        WorkspaceCmd::Remove { name, confirm } => {
            let pid = current_profile_id(&state, &facts)?;
            let w = workspaces::find_owned(&state, &pid, &name)?.clone();
            let confirmed = match confirm {
                Some(c) => c == w.name,
                None => ui::confirm_typed(
                    &format!("Type the workspace name ({}) to confirm removal: ", w.name),
                    &w.name,
                )
                .map_err(CgError::InvalidInput)?,
            };
            if !confirmed {
                return Err(CgError::InvalidInput(
                    "confirmation did not match; nothing removed".into(),
                ));
            }
            let removed = workspaces::remove(&mut state, &w.id)?;
            store.save(&state)?;
            // Registered content of this workspace goes with it.
            for (profile_id, ctx_id) in removed {
                if let Ok(path) = store.context_path(&profile_id, &ctx_id) {
                    let _ = std::fs::remove_file(path);
                }
            }
            println!(
                "Removed workspace {} and its registered context (your project files were not touched)",
                w.name
            );
        }
        WorkspaceCmd::Git(a) => {
            let pid = current_profile_id(&state, &facts)?;
            let w = workspaces::find_owned(&state, &pid, &a.workspace)?.clone();
            let mut remotes = Vec::new();
            for r in &a.remotes {
                remotes.push(git_guard::normalize_expected_remote(r)?);
            }
            for b in &a.branches {
                if b.is_empty()
                    || b.starts_with('-')
                    || b.contains("..")
                    || b.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    return Err(CgError::InvalidInput(format!("invalid branch name {b:?}")));
                }
            }
            workspaces::set_git_policy(
                &mut state,
                &w.id,
                GitPolicy {
                    author_email: a.email.clone(),
                    author_name: a.name.clone(),
                    remotes,
                    push_branches: a.branches.clone(),
                },
            )?;
            store.save(&state)?;
            println!("Git policy saved for workspace {}", w.name);
        }
    }
    Ok(0)
}

/// Resolve the target workspace: by name, else the active session's.
fn target_workspace(state: &State, facts: &Facts, name: Option<&str>) -> Result<String> {
    let pid = current_profile_id(state, facts)?;
    match name {
        Some(n) => Ok(workspaces::find_owned(state, &pid, n)?.id.clone()),
        None => state
            .active_session()
            .filter(|s| s.profile_id == pid)
            .map(|s| s.workspace_id.clone())
            .ok_or_else(|| CgError::InvalidInput("pass --workspace or start a session".into())),
    }
}

fn project_cmd(c: ProjectCmd) -> Result<u8> {
    let (store, mut state) = Store::open_default()?;
    let facts = Facts::gather();
    match c {
        ProjectCmd::Add { name, workspace } => {
            let ws = target_workspace(&state, &facts, workspace.as_deref())?;
            let p = workspaces::add_project(&mut state, &ws, &name, facts.now)?;
            store.save(&state)?;
            let wn = state
                .workspace(&ws)
                .map(|w| w.name.clone())
                .unwrap_or_default();
            println!("Created project {} in workspace {wn}", p.name);
        }
        ProjectCmd::List { workspace } => {
            let pid = current_profile_id(&state, &facts)?;
            let filter = match workspace {
                Some(n) => Some(workspaces::find_owned(&state, &pid, &n)?.id.clone()),
                None => None,
            };
            for p in &state.projects {
                let Some(w) = state.workspace(&p.workspace_id) else {
                    continue;
                };
                if w.owner_profile_id != pid || filter.as_ref().is_some_and(|f| *f != w.id) {
                    continue;
                }
                println!("{:<20} workspace:{}", p.name, w.name);
            }
        }
    }
    Ok(0)
}

// ---------- sessions ----------

fn session_cmd(c: SessionCmd) -> Result<u8> {
    let (store, mut state) = Store::open_default()?;
    let facts = Facts::gather();
    match c {
        SessionCmd::Start {
            workspace,
            project,
            confirm_profile,
            no_confirm,
            ttl_hours,
        } => {
            let profile = profiles::current(&state, &facts.identity)?.clone();
            let ws = workspaces::find_owned(&state, &profile.id, &workspace)?
                .id
                .clone();
            let project_id = match project {
                Some(p) => Some(workspaces::find_project(&state, &ws, &p)?.id.clone()),
                None => None,
            };
            let verification = if no_confirm {
                Verification::GithubAccount
            } else {
                let ok = match confirm_profile {
                    Some(c) => c == profile.name,
                    None => ui::confirm_typed(
                        &format!("GitHub account {} maps to profile {}.\nType the profile name to confirm: ", profile.github_login, profile.name),
                        &profile.name,
                    )
                    .map_err(CgError::InvalidInput)?,
                };
                if !ok {
                    store.audit().record(
                        Level::Warning,
                        "session_confirm_failed",
                        Some(&profile.id),
                        None,
                        "profile confirmation did not match",
                    )?;
                    return Err(CgError::Denied("profile confirmation did not match".into()));
                }
                Verification::LocalConfirmed
            };
            let s = sessions::start(
                &mut state,
                &facts.identity,
                facts.os_uid,
                sessions::StartRequest {
                    workspace_id: &ws,
                    project_id: project_id.as_deref(),
                    verification,
                    ttl_hours,
                },
                facts.now,
            )?;
            store.save(&state)?;
            store.audit().record(
                Level::Info,
                "session_start",
                Some(&s.profile_id),
                Some(&s.id),
                &format!("session started in workspace {workspace}"),
            )?;
            println!("{} Session {} started", ui::ok(false), s.id);
            println!("  Profile:   {} (GitHub {})", profile.name, s.github_login);
            println!("  Workspace: {workspace}");
            println!("  Verified:  {:?}", s.verification);
            println!("  Expires:   {}", time::rfc3339(s.expires_at));
        }
        SessionCmd::Status => {
            let Some(s) = state.active_session().cloned() else {
                println!("No active session.");
                return Ok(1);
            };
            let pname = state
                .profile(&s.profile_id)
                .map(|p| p.name.clone())
                .unwrap_or_default();
            let wname = state
                .workspace(&s.workspace_id)
                .map(|w| w.name.clone())
                .unwrap_or_default();
            println!("Session:   {}", s.id);
            println!("Profile:   {pname} (GitHub {})", s.github_login);
            println!("Workspace: {wname}");
            if let Some(p) = s.project_id.as_deref().and_then(|p| state.project(p)) {
                println!("Project:   {}", p.name);
            }
            println!("Verified:  {:?}", s.verification);
            println!("Started:   {}", time::rfc3339(s.created_at));
            println!("Expires:   {}", time::rfc3339(s.expires_at));
            let d = firewall::authorize(
                &state,
                &AccessRequest {
                    session_id: Some(&s.id),
                    operation: Operation::UseWorkspace,
                    resource: Resource::Workspace(&s.workspace_id),
                    destination: Destination::Cli,
                },
                &facts.env(),
            );
            match (&s.status, d) {
                (SessionStatus::Active, Decision::Allow { .. }) => {
                    println!("Status:    {}", ui::green_bold("active, authorized", false))
                }
                (_, Decision::Deny { reason, .. }) => {
                    println!(
                        "Status:    {}",
                        ui::red_bold(&format!("BLOCKED: {reason}"), false)
                    );
                    return Ok(3);
                }
                (other, _) => println!("Status:    {other:?}"),
            }
        }
        SessionCmd::End => {
            let s = sessions::end(&mut state)?;
            store.save(&state)?;
            store.audit().record(
                Level::Info,
                "session_end",
                Some(&s.profile_id),
                Some(&s.id),
                "session ended",
            )?;
            println!("Session {} ended; its authorization is revoked.", s.id);
        }
    }
    Ok(0)
}

// ---------- context ----------

fn parse_kind(s: &str) -> Result<ContextKind> {
    Ok(match s {
        "project-instructions" => ContextKind::ProjectInstructions,
        "note" => ContextKind::Note,
        "documentation" => ContextKind::Documentation,
        "file" => ContextKind::File,
        "agent-instructions" => ContextKind::AgentInstructions,
        "metadata" => ContextKind::Metadata,
        _ => return Err(CgError::InvalidInput(format!("unknown context kind {s:?}"))),
    })
}

fn parse_dest(s: &str) -> Result<Destination> {
    Ok(match s {
        "cli" => Destination::Cli,
        "browser" => Destination::Browser,
        "instruction-file" => Destination::InstructionFile,
        _ => return Err(CgError::InvalidInput(format!("unknown destination {s:?}"))),
    })
}

fn context_cmd(c: ContextCmd) -> Result<u8> {
    let (store, mut state) = Store::open_default()?;
    let facts = Facts::gather();
    let env = facts.env();
    let sid = state.active_session_id.clone();
    match c {
        ContextCmd::Add {
            file,
            title,
            kind,
            profile_scope,
            project,
            read_only,
            allow_browser,
            no_instruction_files,
        } => {
            let project_id = match project {
                Some(p) => {
                    let ws = state
                        .active_session()
                        .map(|s| s.workspace_id.clone())
                        .unwrap_or_default();
                    Some(workspaces::find_project(&state, &ws, &p)?.id.clone())
                }
                None => None,
            };
            let default_title = PathBuf::from(&file)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| file.clone());
            let item = context::add(
                &store,
                &mut state,
                &env,
                sid.as_deref(),
                context::NewContext {
                    title: title.as_deref().unwrap_or(&default_title),
                    kind: parse_kind(&kind)?,
                    file: &file,
                    profile_scope,
                    project_id: project_id.as_deref(),
                    policy: AccessPolicy {
                        read_only,
                        allow_cli: true,
                        allow_browser,
                        allow_instruction_files: !no_instruction_files,
                    },
                },
            )?;
            println!("Added context {} \"{}\"", item.id, item.title);
        }
        ContextCmd::List => {
            if sid.is_none() {
                return Err(CgError::Denied(
                    "no active session (run `cg session start`)".into(),
                ));
            }
            let items = context::list(&state, &env, sid.as_deref());
            if items.is_empty() {
                println!("No context visible to this session.");
            }
            for c in items {
                let scope = if c.workspace_id.is_some() {
                    "workspace"
                } else {
                    "profile"
                };
                println!(
                    "{}  {:<10} {:<9} {}",
                    c.id,
                    format!("{:?}", c.kind).to_lowercase(),
                    scope,
                    c.title
                );
            }
        }
        ContextCmd::Show { id } => {
            let (item, content) = context::read(
                &store,
                &mut state,
                &env,
                sid.as_deref(),
                &id,
                Destination::Cli,
            )?;
            println!("# {} ({})\n", item.title, item.id);
            print!("{content}");
            if !content.ends_with('\n') {
                println!();
            }
        }
        ContextCmd::Update { id, file } => {
            context::update_content(&store, &mut state, &env, sid.as_deref(), &id, &file)?;
            println!("Updated context {id}");
        }
        ContextCmd::Delete { id } => {
            context::delete(&store, &mut state, &env, sid.as_deref(), &id)?;
            println!("Deleted context {id}");
        }
    }
    Ok(0)
}

// ---------- firewall ----------

fn firewall_cmd(c: FirewallCmd) -> Result<u8> {
    let (store, state) = Store::open_default()?;
    match c {
        FirewallCmd::Check { context, dest } => {
            let facts = Facts::gather();
            let sid = state.active_session_id.clone();
            let ws = state
                .active_session()
                .map(|s| s.workspace_id.clone())
                .unwrap_or_default();
            let (op, res) = match &context {
                Some(id) => (Operation::ReadContext, Resource::Context(id)),
                None => (Operation::UseWorkspace, Resource::Workspace(&ws)),
            };
            let d = firewall::authorize(
                &state,
                &AccessRequest {
                    session_id: sid.as_deref(),
                    operation: op,
                    resource: res,
                    destination: parse_dest(&dest)?,
                },
                &facts.env(),
            );
            match d {
                Decision::Allow { .. } => {
                    println!("{} ALLOW: all firewall checks passed", ui::ok(false));
                    Ok(0)
                }
                Decision::Deny { check, reason, .. } => {
                    println!("{} DENY at check {check:?}: {reason}", ui::bad(false));
                    Ok(3)
                }
            }
        }
        FirewallCmd::Events { limit, all } => {
            // Other profiles' events stay hidden unless asked for: they name
            // their workspaces, chats and denials.
            let mine = if all {
                None
            } else {
                let facts = Facts::gather();
                Some(profiles::current(&state, &facts.identity)?.id.clone())
            };
            let (events, bad) = store.audit().recent(if all { limit } else { 10_000 })?;
            let mut events: Vec<_> = events
                .into_iter()
                .filter(|e| match (&mine, &e.profile_id) {
                    (None, _) => true,
                    (Some(m), Some(p)) => m == p,
                    (Some(_), None) => true, // machine-wide events (installs, rejected extensions)
                })
                .collect();
            let skip = events.len().saturating_sub(limit);
            let events = events.split_off(skip);
            for e in &events {
                let lvl = match e.level {
                    Level::Info => ui::dim("info ", false),
                    Level::Warning => ui::yellow("warn ", false),
                    Level::Block => ui::red_bold("BLOCK", false),
                };
                println!("{} {lvl} {:<16} {}", time::rfc3339(e.ts), e.kind, e.message);
            }
            if events.is_empty() {
                println!("No security events recorded.");
            }
            if bad > 0 {
                eprintln!("warning: {bad} malformed line(s) in the audit log were skipped");
            }
            Ok(0)
        }
    }
}

// ---------- chats ----------

fn chat_cmd(c: ChatCmd) -> Result<u8> {
    let (store, mut state) = Store::open_default()?;
    let facts = Facts::gather();
    let env = facts.env();
    let sid = state.active_session_id.clone();
    // Observation is attributed to the session profile only if the session passes the firewall.
    let session_profile = match state.active_session() {
        Some(s) => match firewall::authorize(
            &state,
            &AccessRequest {
                session_id: Some(&s.id),
                operation: Operation::UseWorkspace,
                resource: Resource::Workspace(&s.workspace_id),
                destination: Destination::Cli,
            },
            &env,
        ) {
            Decision::Allow { profile_id, .. } => Some(profile_id),
            Decision::Deny { .. } => None,
        },
        None => None,
    };
    match c {
        ChatCmd::Register {
            platform,
            url,
            title,
        } => {
            let platform = chats::parse_platform(&platform)?;
            let conv = chats::conversation_id(platform, &url)?;
            let id = chats::observe(
                &mut state,
                session_profile.as_deref(),
                platform,
                &conv,
                &title,
                facts.now,
            )?;
            store.save(&state)?;
            println!("Registered chat {id}");
            print_findings(&chats::consistency(&state, sid.as_deref(), &id));
        }
        ChatCmd::List {
            project,
            unassigned,
        } => {
            if sid.is_none() {
                return Err(CgError::Denied(
                    "no active session (run `cg session start`)".into(),
                ));
            }
            let project_filter = project.as_deref();
            for c in chats::visible(&state, &env, sid.as_deref()) {
                if unassigned && c.owner_profile_id.is_some() {
                    continue;
                }
                let pname = c
                    .project_id
                    .as_deref()
                    .and_then(|p| state.project(p))
                    .map(|p| p.name.clone());
                if let Some(f) = project_filter {
                    if !pname.as_deref().is_some_and(|n| n.eq_ignore_ascii_case(f)) {
                        continue;
                    }
                }
                let wname = c
                    .workspace_id
                    .as_deref()
                    .and_then(|w| state.workspace(w))
                    .map(|w| w.name.clone())
                    .unwrap_or_else(|| "-".into());
                let sug = c
                    .suggested_project_id
                    .as_deref()
                    .and_then(|p| state.project(p))
                    .map(|p| format!(" (suggested: {})", p.name))
                    .unwrap_or_default();
                println!(
                    "{}  {:<8} {:<10} ws:{:<12} project:{:<12} {}{sug}",
                    c.id,
                    c.platform.as_str(),
                    format!("{:?}", c.classification).to_lowercase(),
                    wname,
                    pname.unwrap_or_else(|| "-".into()),
                    c.title
                );
            }
        }
        ChatCmd::Assign {
            chat_id,
            workspace,
            project,
        } => {
            let pid = current_profile_id(&state, &facts)?;
            let ws = workspaces::find_owned(&state, &pid, &workspace)?.id.clone();
            let proj = match project {
                Some(p) => Some(workspaces::find_project(&state, &ws, &p)?.id.clone()),
                None => None,
            };
            chats::assign(
                &store,
                &mut state,
                &env,
                sid.as_deref(),
                chats::Assignment {
                    chat_id: &chat_id,
                    workspace_id: &ws,
                    project_id: proj.as_deref(),
                },
                Destination::Cli,
            )?;
            println!("Assigned chat {chat_id} to workspace {workspace}");
        }
        ChatCmd::Check { chat_id } => {
            if state.chat(&chat_id).is_none() {
                return Err(CgError::NotFound("chat".into()));
            }
            let f = chats::consistency(&state, sid.as_deref(), &chat_id);
            print_findings(&f);
            if f.iter().any(|x| x.level == Level::Block) {
                return Ok(3);
            }
        }
        ChatCmd::Organize => {
            if sid.is_none() {
                return Err(CgError::Denied(
                    "no active session (run `cg session start`)".into(),
                ));
            }
            let visible = chats::visible(&state, &env, sid.as_deref());
            let pid = session_profile.unwrap_or_default();
            for w in state
                .workspaces
                .iter()
                .filter(|w| w.owner_profile_id == pid)
            {
                println!(
                    "{}",
                    ui::green_bold(&format!("Workspace {}", w.name), false)
                );
                for c in visible
                    .iter()
                    .filter(|c| c.workspace_id.as_deref() == Some(&w.id))
                {
                    let p = c
                        .project_id
                        .as_deref()
                        .and_then(|p| state.project(p))
                        .map(|p| p.name.clone())
                        .unwrap_or_else(|| "(no project)".into());
                    println!("  [{p}] {} ({})", c.title, c.platform.as_str());
                }
            }
            let un: Vec<_> = visible
                .iter()
                .filter(|c| c.owner_profile_id.is_none())
                .collect();
            if !un.is_empty() {
                println!("{}", ui::yellow("Unassigned", false));
                for c in un {
                    println!("  {} {} ({})", c.id, c.title, c.platform.as_str());
                }
            }
        }
    }
    Ok(0)
}

fn print_findings(f: &[chats::Finding]) {
    for x in f {
        let tag = match x.level {
            Level::Info => ui::dim("INFO", false),
            Level::Warning => ui::yellow("WARNING", false),
            Level::Block => ui::red_bold("CROSSGUARD SECURITY ALERT", false),
        };
        println!("{tag}: {}", x.message);
    }
}

// ---------- git ----------

fn print_git_report(r: &GitReport, to_stderr: bool) {
    let out = |s: String| {
        if to_stderr {
            eprintln!("{s}");
        } else {
            println!("{s}");
        }
    };
    let gh_mismatch = r.checks.iter().any(|c| c.name == "GitHub account" && !c.ok);
    out(String::new());
    if r.allowed {
        out(ui::green_bold(
            &format!("CROSSGUARD: git {} allowed", r.operation.label()),
            to_stderr,
        ));
    } else if gh_mismatch {
        out(ui::red_bold("CROSSGUARD: GIT IDENTITY MISMATCH", to_stderr));
    } else {
        out(ui::red_bold(
            &format!("CROSSGUARD: protected git {} blocked", r.operation.label()),
            to_stderr,
        ));
    }
    out(String::new());
    if let Some(e) = &r.expected_account {
        out(format!("Expected GitHub account: {e}"));
    }
    out(format!(
        "Detected GitHub account: {}",
        r.detected_account.as_deref().unwrap_or("(unknown)")
    ));
    if let Some(w) = &r.workspace {
        out(format!("Workspace:               {w}"));
    }
    if let Some(repo) = &r.repository {
        out(format!("Repository:              {repo}"));
    }
    out(String::new());
    for c in &r.checks {
        let mark = if c.ok {
            ui::ok(to_stderr)
        } else {
            ui::bad(to_stderr)
        };
        out(format!("  {mark} {:<26} {}", c.name, c.detail));
    }
    out(String::new());
    if !r.allowed {
        let op = r.operation.label();
        out(ui::red_bold(&format!("Protected {op} blocked."), to_stderr));
        if gh_mismatch {
            if let Some(e) = &r.expected_account {
                out(format!(
                    "Authenticate as the correct account (e.g. `gh auth switch --user {e}`),"
                ));
                out(
                    "then start a new session. Crossguard never switches accounts for you."
                        .to_string(),
                );
            }
        } else {
            out("Fix the failed checks above, or explicitly update the workspace policy with `cg workspace git`.".to_string());
        }
        out(String::new());
    }
}

fn git_cmd(c: GitCmd) -> Result<u8> {
    match c {
        GitCmd::InstallHooks => {
            let exe = std::env::current_exe()?;
            let exe = std::fs::canonicalize(exe)?;
            let cwd = std::env::current_dir()?;
            let written = git_guard::install_hooks(&cwd, &exe)?;
            for p in written {
                println!("Installed {}", p.display());
            }
            println!("Note: `--no-verify` skips Git hooks. Use `cg guard -- git ...` for a wrapper that cannot be skipped by that flag.");
            Ok(0)
        }
        GitCmd::Check { op, remote, json } => {
            let op = GitOp::parse(&op)?;
            let facts = Facts::gather();
            let (store, mut state) = Store::open_default()?;
            let cwd = std::env::current_dir()?;
            let report = git_guard::check(
                &store,
                &mut state,
                &facts.env(),
                &GitRequest {
                    repo_dir: &cwd,
                    op,
                    remote: remote.as_deref(),
                    remote_url: None,
                    refs: &[],
                    author_override: None,
                    destination: Destination::Cli,
                },
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report)
                        .map_err(|e| CgError::Io(e.to_string()))?
                );
            } else {
                print_git_report(&report, false);
            }
            Ok(if report.allowed { 0 } else { 3 })
        }
        GitCmd::Status => {
            let facts = Facts::gather();
            let (store, mut state) = Store::open_default()?;
            let cwd = std::env::current_dir()?;
            for op in [GitOp::Commit, GitOp::Push] {
                let r = git_guard::check(
                    &store,
                    &mut state,
                    &facts.env(),
                    &GitRequest {
                        repo_dir: &cwd,
                        op,
                        remote: None,
                        remote_url: None,
                        refs: &[],
                        author_override: None,
                        destination: Destination::Cli,
                    },
                )?;
                let mark = if r.allowed {
                    ui::ok(false)
                } else {
                    ui::bad(false)
                };
                println!(
                    "{mark} git {:<6} {}",
                    op.label(),
                    if r.allowed {
                        "allowed".to_string()
                    } else {
                        r.checks
                            .iter()
                            .filter(|c| !c.ok)
                            .map(|c| format!("{}: {}", c.name, c.detail))
                            .collect::<Vec<_>>()
                            .join("; ")
                    }
                );
            }
            Ok(0)
        }
        GitCmd::Hook { name, args } => {
            let (op, remote, url, refs) = match name.as_str() {
                "pre-commit" => (GitOp::Commit, None, None, Vec::new()),
                "pre-push" => {
                    let mut input = String::new();
                    std::io::stdin().take(1 << 20).read_to_string(&mut input)?;
                    let refs = git_guard::parse_push_refs(&input)?;
                    (
                        GitOp::Push,
                        args.first().cloned(),
                        args.get(1).cloned(),
                        refs,
                    )
                }
                other => return Err(CgError::InvalidInput(format!("unsupported hook {other}"))),
            };
            let cwd = std::env::current_dir()?;
            // Any error here blocks the Git operation (fail closed).
            let facts = Facts::gather();
            let (store, mut state) = Store::open_default()?;
            let report = git_guard::check(
                &store,
                &mut state,
                &facts.env(),
                &GitRequest {
                    repo_dir: &cwd,
                    op,
                    remote: remote.as_deref(),
                    remote_url: url.as_deref(),
                    refs: &refs,
                    author_override: None,
                    destination: Destination::GitHook,
                },
            )?;
            if report.allowed {
                eprintln!(
                    "{} Crossguard: git {} verified for {} ({})",
                    ui::ok(true),
                    op.label(),
                    report.expected_account.as_deref().unwrap_or("?"),
                    report.workspace.as_deref().unwrap_or("?")
                );
                Ok(0)
            } else {
                print_git_report(&report, true);
                Ok(3)
            }
        }
    }
}

fn guard_cmd(command: Vec<String>) -> Result<u8> {
    let program = command.first().map(String::as_str).unwrap_or("");
    let rest: Vec<String> = command.iter().skip(1).cloned().collect();
    let cwd = std::env::current_dir()?;
    let planned = match program {
        // Global options, aliases, refspecs and --author are all taken into
        // account; anything that cannot be verified is refused.
        "git" => git_cmd::plan(&cwd, &rest)?,
        "gh" => match (
            rest.first().map(String::as_str),
            rest.get(1).map(String::as_str),
        ) {
            (Some("pr"), Some("create" | "merge")) => Some(git_cmd::Planned {
                op: GitOp::PullRequest,
                dir: cwd.clone(),
                remote: None,
                refs: Vec::new(),
                author_override: None,
            }),
            _ => None,
        },
        _ => {
            return Err(CgError::InvalidInput(
                "cg guard only wraps `git` and `gh`".into(),
            ))
        }
    };
    if let Some(p) = planned {
        let facts = Facts::gather();
        let (store, mut state) = Store::open_default()?;
        let report = git_guard::check(
            &store,
            &mut state,
            &facts.env(),
            &GitRequest {
                repo_dir: &p.dir,
                op: p.op,
                remote: p.remote.as_deref(),
                remote_url: None,
                refs: &p.refs,
                author_override: p.author_override.as_deref(),
                destination: Destination::Cli,
            },
        )?;
        if !report.allowed {
            print_git_report(&report, true);
            return Ok(3);
        }
        drop(store); // release the lock before running the command (hooks call cg again)
    }
    let status = std::process::Command::new(program)
        .args(&rest)
        .status()
        .map_err(|e| CgError::Io(format!("could not run {program}: {e}")))?;
    Ok(status.code().unwrap_or(1).clamp(0, 255) as u8)
}

// ---------- instructions ----------

fn instructions_cmd(c: InstructionsCmd) -> Result<u8> {
    let InstructionsCmd::Generate { tool, write, yes } = c;
    let tool = instructions::Tool::parse(&tool)?;
    let (store, mut state) = Store::open_default()?;
    let facts = Facts::gather();
    let plan = instructions::plan(&store, &mut state, &facts.env(), tool)?;
    if plan.diff.is_empty() {
        println!("{} is up to date.", plan.path.display());
        return Ok(0);
    }
    println!("{}", plan.diff);
    if plan.user_file {
        println!("{}", ui::yellow(&format!("{} was written by you; Crossguard will append its block and keep your content.", plan.path.display()), false));
    }
    if !write {
        println!("Preview only. Re-run with --write to apply.");
        return Ok(0);
    }
    let approved = yes
        || ui::confirm_typed("Apply this change? Type yes: ", "yes")
            .map_err(CgError::InvalidInput)?;
    if !approved {
        println!("Not applied.");
        return Ok(1);
    }
    instructions::apply(&plan)?;
    store.audit().record(
        Level::Info,
        "instructions_write",
        None,
        state.active_session_id.as_deref(),
        &format!("wrote {}", plan.path.display()),
    )?;
    println!("Wrote {}", plan.path.display());
    Ok(0)
}

// ---------- native messaging ----------

fn native_cmd(c: NativeCmd) -> Result<u8> {
    let NativeCmd::Install {
        extension_id,
        browser,
    } = c;
    native::install(&extension_id, &browser)?;
    Ok(0)
}

// ---------- doctor ----------

fn doctor() -> Result<u8> {
    let mut problems = 0;
    let line = |ok: bool, label: &str, detail: &str| {
        println!(
            "{} {:<22} {detail}",
            if ok { ui::ok(false) } else { ui::bad(false) },
            label
        );
    };
    let dir = paths::data_dir()?;
    match Store::open(&dir) {
        Ok((_s, state)) => {
            line(true, "Data directory", &dir.display().to_string());
            line(
                !state.profiles.is_empty(),
                "Profiles",
                &format!("{} configured", state.profiles.len()),
            );
            let facts = Facts::gather();
            match &facts.identity {
                IdentityStatus::Verified {
                    github_login,
                    source,
                } => {
                    line(
                        true,
                        "GitHub CLI",
                        &format!("signed in as {github_login} ({source})"),
                    );
                    match profiles::current(&state, &facts.identity) {
                        Ok(p) => line(
                            true,
                            "Profile mapping",
                            &format!("{github_login} -> {}", p.name),
                        ),
                        Err(e) => {
                            problems += 1;
                            line(false, "Profile mapping", &e.to_string());
                        }
                    }
                }
                IdentityStatus::Unavailable { reason } => {
                    problems += 1;
                    line(false, "GitHub CLI", reason);
                }
            }
            match state.active_session() {
                Some(s) => line(
                    s.status == SessionStatus::Active && facts.now < s.expires_at,
                    "Session",
                    &format!("{} ({:?})", s.id, s.status),
                ),
                None => line(true, "Session", "none active"),
            }
        }
        Err(e) => {
            problems += 1;
            line(false, "Data directory", &e.to_string());
        }
    }
    let git_ok = crossguard_core::process::git(std::path::Path::new("."), &["--version"]).is_ok();
    line(
        git_ok,
        "git",
        if git_ok { "installed" } else { "not found" },
    );
    if cfg!(not(unix)) {
        println!("Note: file permission hardening is only implemented on Unix.");
    }
    Ok(if problems == 0 { 0 } else { 1 })
}
