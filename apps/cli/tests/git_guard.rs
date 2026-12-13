//! Git firewall tests. Real `git commit` / `git push` are run with the hooks
//! installed, and we check whether the commit or push actually happened.

mod common;
use common::*;
use std::io::Write;
use std::process::Stdio;

fn setup() -> (Env, std::path::PathBuf) {
    let e = Env::new("git");
    let (het, _) = e.two_profiles();
    e.het_repo(&het);
    e.start_session("Het", "Crossguard");
    e.cg_in(&het, &["git", "install-hooks"]);
    (e, het)
}

fn commit_count(e: &Env, dir: &std::path::Path) -> usize {
    let o = e.git(dir, &["rev-list", "--count", "HEAD"]);
    if !o.status.success() {
        return 0;
    }
    text(&o.stdout).trim().parse().unwrap()
}

#[test]
fn correct_identity_commit_succeeds() {
    let (e, het) = setup();
    std::fs::write(het.join("a.txt"), "a").unwrap();
    e.git_ok(&het, &["add", "a.txt"]);
    let o = e.git(&het, &["commit", "-m", "ok"]);
    assert!(o.status.success(), "{}", all(&o));
    assert_eq!(commit_count(&e, &het), 1);
}

#[test]
fn wrong_author_commit_is_blocked() {
    let (e, het) = setup();
    e.git_ok(&het, &["config", "user.email", "kirtan@example.com"]);
    std::fs::write(het.join("a.txt"), "a").unwrap();
    e.git_ok(&het, &["add", "a.txt"]);
    let o = e.git(&het, &["commit", "-m", "should not exist"]);
    assert!(!o.status.success());
    assert!(all(&o).contains("Commit author email"));
    assert_eq!(commit_count(&e, &het), 0, "no commit may be created");
}

#[test]
fn env_author_override_is_checked() {
    let (e, het) = setup();
    std::fs::write(het.join("a.txt"), "a").unwrap();
    e.git_ok(&het, &["add", "a.txt"]);
    let o = e
        .command("git", &["commit", "-m", "sneaky"], Some(&het))
        .env("GIT_AUTHOR_EMAIL", "kirtan@example.com")
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert_eq!(commit_count(&e, &het), 0);
}

#[test]
fn wrong_github_account_commit_is_blocked() {
    let (e, het) = setup();
    e.set_login("kirtan-github");
    std::fs::write(het.join("a.txt"), "a").unwrap();
    e.git_ok(&het, &["add", "a.txt"]);
    let o = e.git(&het, &["commit", "-m", "x"]);
    assert!(!o.status.success());
    assert!(all(&o).contains("GIT IDENTITY MISMATCH"));
    assert_eq!(commit_count(&e, &het), 0);
}

#[test]
fn push_check_allows_correct_identity() {
    let (e, het) = setup();
    let o = e.cg_in(&het, &["git", "check", "--op", "push"]);
    assert!(o.status.success(), "{}", all(&o));
}

#[test]
fn wrong_account_push_is_blocked_and_session_suspended() {
    let (e, het) = setup();
    e.set_login("kirtan-github");
    let o = e.cg_in(&het, &["git", "check", "--op", "push"]);
    assert_eq!(o.status.code(), Some(3));
    let out = all(&o);
    assert!(out.contains("Expected GitHub account: Cyberhet"));
    assert!(out.contains("Detected GitHub account: kirtan-github"));
    assert!(e.state().contains("suspended"));
}

#[test]
fn real_push_through_hook_is_blocked() {
    // Push to a local bare repo: the remote is not the registered one, so the
    // pre-push hook must refuse, and the bare repo must stay empty.
    let (e, het) = setup();
    std::fs::write(het.join("a.txt"), "a").unwrap();
    e.git_ok(&het, &["add", "a.txt"]);
    e.git_ok(&het, &["commit", "-m", "c1"]);
    let bare = e.root.join("bare.git");
    e.git_ok(&e.root, &["init", "-q", "--bare", bare.to_str().unwrap()]);
    e.git_ok(&het, &["remote", "add", "local", bare.to_str().unwrap()]);
    let o = e.git(&het, &["push", "local", "main"]);
    assert!(!o.status.success());
    assert!(all(&o).contains("Remote"));
    let refs = e.git_ok(&bare, &["for-each-ref"]);
    assert!(
        refs.trim().is_empty(),
        "push must not reach the remote: {refs}"
    );
}

fn run_pre_push(e: &Env, dir: &std::path::Path, url: &str, stdin: &str) -> std::process::Output {
    let mut c = e
        .command(
            env!("CARGO_BIN_EXE_cg"),
            &["git", "hook", "pre-push", "origin", url],
            Some(dir),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
    c.wait_with_output().unwrap()
}

fn head(e: &Env, dir: &std::path::Path) -> String {
    e.git_ok(dir, &["rev-parse", "HEAD"]).trim().to_string()
}

#[test]
fn pre_push_hook_allows_registered_remote_and_branch() {
    let (e, het) = setup();
    std::fs::write(het.join("a.txt"), "a").unwrap();
    e.git_ok(&het, &["add", "a.txt"]);
    e.git_ok(&het, &["commit", "-m", "c1"]);
    let sha = head(&e, &het);
    let z = "0".repeat(40);
    let o = run_pre_push(
        &e,
        &het,
        "https://github.com/Cyberhet/ContextGuard.git",
        &format!("refs/heads/main {sha} refs/heads/main {z}\n"),
    );
    assert!(o.status.success(), "{}", all(&o));
}

#[test]
fn pre_push_hook_blocks_wrong_branch() {
    let (e, het) = setup();
    std::fs::write(het.join("a.txt"), "a").unwrap();
    e.git_ok(&het, &["add", "a.txt"]);
    e.git_ok(&het, &["commit", "-m", "c1"]);
    let sha = head(&e, &het);
    let z = "0".repeat(40);
    let o = run_pre_push(
        &e,
        &het,
        "https://github.com/Cyberhet/ContextGuard.git",
        &format!("refs/heads/main {sha} refs/heads/release {z}\n"),
    );
    assert_eq!(o.status.code(), Some(3));
    assert!(all(&o).contains("release not in allowed branches"));
}

#[test]
fn pre_push_hook_blocks_commits_by_other_author() {
    let (e, het) = setup();
    std::fs::write(het.join("a.txt"), "a").unwrap();
    e.git_ok(&het, &["add", "a.txt"]);
    // Commit with hooks skipped and someone else's email, then try to push it.
    e.command(
        "git",
        &["commit", "--no-verify", "-m", "foreign"],
        Some(&het),
    )
    .env("GIT_AUTHOR_EMAIL", "kirtan@example.com")
    .output()
    .unwrap();
    let sha = head(&e, &het);
    let z = "0".repeat(40);
    let o = run_pre_push(
        &e,
        &het,
        "https://github.com/Cyberhet/ContextGuard.git",
        &format!("refs/heads/main {sha} refs/heads/main {z}\n"),
    );
    assert_eq!(o.status.code(), Some(3));
    assert!(all(&o).contains("kirtan@example.com"));
}

#[test]
fn wrong_remote_is_blocked() {
    let (e, het) = setup();
    e.git_ok(
        &het,
        &[
            "remote",
            "set-url",
            "origin",
            "https://github.com/kirtan-github/ContextGuard.git",
        ],
    );
    let o = e.cg_in(&het, &["git", "check", "--op", "push"]);
    assert_eq!(o.status.code(), Some(3));
    assert!(all(&o).contains("not an expected remote"));
}

#[test]
fn token_in_remote_url_is_blocked_and_redacted() {
    let (e, het) = setup();
    e.git_ok(
        &het,
        &[
            "remote",
            "set-url",
            "origin",
            "https://x:ghp_SECRET123@github.com/Cyberhet/ContextGuard.git",
        ],
    );
    let o = e.cg_in(&het, &["git", "check", "--op", "push"]);
    assert_eq!(o.status.code(), Some(3));
    assert!(!all(&o).contains("ghp_SECRET123"));
    assert!(!std::fs::read_to_string(e.home.join("audit.log"))
        .unwrap()
        .contains("ghp_SECRET123"));
}

#[test]
fn unknown_credential_helper_is_blocked() {
    let (e, het) = setup();
    e.git_ok(&het, &["config", "credential.helper", "store"]);
    let o = e.cg_in(&het, &["git", "check", "--op", "push"]);
    assert_eq!(o.status.code(), Some(3));
    assert!(all(&o).contains("gh auth setup-git"));
}

#[test]
fn ssh_remote_checks_key_account() {
    let (e, het) = setup();
    e.git_ok(
        &het,
        &[
            "remote",
            "set-url",
            "origin",
            "git@github.com:Cyberhet/ContextGuard.git",
        ],
    );
    e.fake_ssh("kirtan-github");
    let o = e.cg_in(&het, &["git", "check", "--op", "push"]);
    assert_eq!(o.status.code(), Some(3), "{}", all(&o));
    assert!(all(&o).contains("authenticates as kirtan-github"));
    e.fake_ssh("Cyberhet");
    let o = e.cg_in(&het, &["git", "check", "--op", "push"]);
    assert!(o.status.success(), "{}", all(&o));
}

#[test]
fn unregistered_repo_is_blocked() {
    let e = Env::new("git-unreg");
    e.two_profiles();
    e.start_session("Het", "Crossguard");
    let other = e.dir("random-repo");
    e.git_ok(&other, &["init", "-q"]);
    let o = e.cg_in(&other, &["git", "check", "--op", "commit"]);
    assert_eq!(o.status.code(), Some(3));
    assert!(all(&o).contains("not inside any registered workspace"));
}

#[test]
fn other_profiles_repo_is_blocked() {
    let e = Env::new("git-other");
    let (_het, kir) = e.two_profiles();
    e.git_ok(&kir, &["init", "-q"]);
    e.git_ok(&kir, &["config", "user.email", "het@example.com"]);
    e.start_session("Het", "Crossguard");
    let o = e.cg_in(&kir, &["git", "check", "--op", "commit"]);
    assert_eq!(o.status.code(), Some(3));
    assert!(all(&o).contains("expected kirtan-github, detected Cyberhet"));
}

#[test]
fn no_session_blocks_git() {
    let e = Env::new("git-nosession");
    let (het, _) = e.two_profiles();
    e.het_repo(&het);
    let o = e.cg_in(&het, &["git", "check", "--op", "commit"]);
    assert_eq!(o.status.code(), Some(3));
    assert!(all(&o).contains("no active Crossguard session"));
}

#[test]
fn unconfirmed_session_cannot_push() {
    let e = Env::new("git-unconfirmed");
    let (het, _) = e.two_profiles();
    e.het_repo(&het);
    e.cg_ok(&[
        "session",
        "start",
        "--workspace",
        "Crossguard",
        "--no-confirm",
    ]);
    assert!(e
        .cg_in(&het, &["git", "check", "--op", "commit"])
        .status
        .success());
    assert_eq!(
        e.cg_in(&het, &["git", "check", "--op", "push"])
            .status
            .code(),
        Some(3)
    );
}

#[test]
fn guard_wrapper_blocks_before_running_git() {
    let (e, het) = setup();
    e.git_ok(&het, &["config", "user.email", "wrong@example.com"]);
    std::fs::write(het.join("a.txt"), "a").unwrap();
    e.git_ok(&het, &["add", "a.txt"]);
    // --no-verify would skip hooks, but the wrapper checks first.
    let o = e.cg_in(
        &het,
        &["guard", "--", "git", "commit", "--no-verify", "-m", "x"],
    );
    assert_eq!(o.status.code(), Some(3));
    assert_eq!(commit_count(&e, &het), 0);
}

#[test]
fn guard_wrapper_runs_allowed_command() {
    let (e, het) = setup();
    std::fs::write(het.join("a.txt"), "a").unwrap();
    e.git_ok(&het, &["add", "a.txt"]);
    let o = e.cg_in(&het, &["guard", "--", "git", "commit", "-m", "ok"]);
    assert!(o.status.success(), "{}", all(&o));
    assert_eq!(commit_count(&e, &het), 1);
}

#[test]
fn existing_user_hooks_are_not_overwritten() {
    let e = Env::new("git-hooks");
    let (het, _) = e.two_profiles();
    e.git_ok(&het, &["init", "-q"]);
    let hook = het.join(".git/hooks/pre-commit");
    std::fs::write(&hook, "#!/bin/sh\necho mine\n").unwrap();
    let o = e.cg_in(&het, &["git", "install-hooks"]);
    assert_eq!(o.status.code(), Some(6));
    assert_eq!(
        std::fs::read_to_string(&hook).unwrap(),
        "#!/bin/sh\necho mine\n"
    );
}

// ---------- wrapper bypasses (each ran unchecked before) ----------

#[test]
fn guard_wrapper_checks_the_dash_c_repository() {
    let (e, het) = setup();
    e.git_ok(&het, &["config", "user.email", "wrong@example.com"]);
    std::fs::write(het.join("a.txt"), "a").unwrap();
    e.git_ok(&het, &["add", "a.txt"]);
    // Run from outside the repository and point git at it with -C.
    let o = e.cg(&[
        "guard",
        "--",
        "git",
        "-C",
        het.to_str().unwrap(),
        "commit",
        "--no-verify",
        "-m",
        "x",
    ]);
    assert_eq!(o.status.code(), Some(3), "{}", all(&o));
    assert_eq!(commit_count(&e, &het), 0);
}

#[test]
fn guard_wrapper_refuses_identity_overrides_with_dash_c() {
    let (e, het) = setup();
    std::fs::write(het.join("a.txt"), "a").unwrap();
    e.git_ok(&het, &["add", "a.txt"]);
    let o = e.cg_in(
        &het,
        &[
            "guard",
            "--",
            "git",
            "-c",
            "user.email=kirtan@example.com",
            "commit",
            "--no-verify",
            "-m",
            "x",
        ],
    );
    assert_eq!(o.status.code(), Some(3), "{}", all(&o));
    assert_eq!(commit_count(&e, &het), 0);
}

#[test]
fn guard_wrapper_checks_the_author_flag() {
    let (e, het) = setup();
    std::fs::write(het.join("a.txt"), "a").unwrap();
    e.git_ok(&het, &["add", "a.txt"]);
    let o = e.cg_in(
        &het,
        &[
            "guard",
            "--",
            "git",
            "commit",
            "--no-verify",
            "--author=Kirtan <kirtan@example.com>",
            "-m",
            "x",
        ],
    );
    assert_eq!(o.status.code(), Some(3), "{}", all(&o));
    assert!(all(&o).contains("kirtan@example.com"));
    assert_eq!(commit_count(&e, &het), 0);
}

#[test]
fn guard_wrapper_resolves_git_aliases() {
    let (e, het) = setup();
    e.git_ok(&het, &["config", "alias.ci", "commit"]);
    e.git_ok(&het, &["config", "user.email", "wrong@example.com"]);
    std::fs::write(het.join("a.txt"), "a").unwrap();
    e.git_ok(&het, &["add", "a.txt"]);
    let o = e.cg_in(
        &het,
        &["guard", "--", "git", "ci", "--no-verify", "-m", "x"],
    );
    assert_eq!(o.status.code(), Some(3), "{}", all(&o));
    assert_eq!(commit_count(&e, &het), 0);
    // A shell alias that pushes cannot be verified at all.
    e.git_ok(&het, &["config", "alias.ship", "!git push --no-verify"]);
    let o = e.cg_in(&het, &["guard", "--", "git", "ship"]);
    assert_eq!(o.status.code(), Some(3), "{}", all(&o));
}

#[test]
fn guard_wrapper_checks_the_refspec_destination() {
    let (e, het) = setup(); // policy: only `main` may be pushed
    std::fs::write(het.join("a.txt"), "a").unwrap();
    e.git_ok(&het, &["add", "a.txt"]);
    e.git_ok(&het, &["commit", "-m", "c1"]);
    let o = e.cg_in(
        &het,
        &[
            "guard",
            "--",
            "git",
            "push",
            "--no-verify",
            "origin",
            "main:release",
        ],
    );
    assert_eq!(o.status.code(), Some(3), "{}", all(&o));
    assert!(
        all(&o).contains("release not in allowed branches"),
        "{}",
        all(&o)
    );
}

#[test]
fn guard_wrapper_checks_authors_of_pushed_commits() {
    let (e, het) = setup();
    std::fs::write(het.join("a.txt"), "a").unwrap();
    e.git_ok(&het, &["add", "a.txt"]);
    // Committed with hooks skipped, under someone else's name.
    let o = e
        .command(
            "git",
            &["commit", "--no-verify", "-m", "theirs"],
            Some(&het),
        )
        .env("GIT_AUTHOR_EMAIL", "kirtan@example.com")
        .output()
        .unwrap();
    assert!(o.status.success());
    let o = e.cg_in(
        &het,
        &[
            "guard",
            "--",
            "git",
            "push",
            "--no-verify",
            "origin",
            "main",
        ],
    );
    assert_eq!(o.status.code(), Some(3), "{}", all(&o));
    assert!(all(&o).contains("Authors of pushed commits"), "{}", all(&o));
}

#[test]
fn committer_identity_is_checked() {
    let (e, het) = setup();
    std::fs::write(het.join("a.txt"), "a").unwrap();
    e.git_ok(&het, &["add", "a.txt"]);
    let o = e
        .command("git", &["commit", "-m", "x"], Some(&het))
        .env("GIT_COMMITTER_EMAIL", "kirtan@example.com")
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(all(&o).contains("Committer email"), "{}", all(&o));
    assert_eq!(commit_count(&e, &het), 0);
}

#[test]
fn credential_helpers_are_resolved_in_git_order() {
    let (e, het) = setup();
    // gh only for github.com in the repo, but a global helper comes first.
    e.git_ok(&het, &["config", "--unset", "credential.helper"]);
    e.git_ok(
        &het,
        &[
            "config",
            "credential.https://github.com.helper",
            "!gh auth git-credential",
        ],
    );
    e.git_ok(
        &e.root,
        &["config", "--global", "credential.helper", "store"],
    );
    let o = e.cg_in(&het, &["git", "check", "--op", "push"]);
    assert_eq!(o.status.code(), Some(3), "{}", all(&o));
    assert!(all(&o).contains("\"store\""), "{}", all(&o));
    // What `gh auth setup-git` writes: an empty value resets the list first.
    e.git_ok(
        &het,
        &[
            "config",
            "--unset-all",
            "credential.https://github.com.helper",
        ],
    );
    e.git_ok(
        &het,
        &["config", "credential.https://github.com.helper", ""],
    );
    e.git_ok(
        &het,
        &[
            "config",
            "--add",
            "credential.https://github.com.helper",
            "!gh auth git-credential",
        ],
    );
    let o = e.cg_in(&het, &["git", "check", "--op", "push"]);
    assert!(o.status.success(), "{}", all(&o));
}

#[test]
fn ssh_check_uses_the_ssh_command_git_uses() {
    let (e, het) = setup();
    e.git_ok(
        &het,
        &[
            "remote",
            "set-url",
            "origin",
            "git@github.com:Cyberhet/ContextGuard.git",
        ],
    );
    // The default key belongs to Het; the key in core.sshCommand to Kirtan.
    write_script(
        &e.bin.join("ssh"),
        "#!/bin/sh\ncase \"$*\" in *kirtan_key*) who=kirtan-github ;; *) who=Cyberhet ;; esac\necho \"Hi $who! You've successfully authenticated, but GitHub does not provide shell access.\" >&2\nexit 1\n",
    );
    let o = e.cg_in(&het, &["git", "check", "--op", "push"]);
    assert!(o.status.success(), "{}", all(&o));
    e.git_ok(
        &het,
        &["config", "core.sshCommand", "ssh -i ~/.ssh/kirtan_key"],
    );
    let o = e.cg_in(&het, &["git", "check", "--op", "push"]);
    assert_eq!(o.status.code(), Some(3), "{}", all(&o));
    assert!(
        all(&o).contains("authenticates as kirtan-github"),
        "{}",
        all(&o)
    );
}

#[test]
fn tokens_in_any_url_scheme_are_redacted() {
    let (e, het) = setup();
    e.git_ok(
        &het,
        &[
            "remote",
            "set-url",
            "origin",
            "http://kirtan:ghp_SECRET123@github.com/Cyberhet/ContextGuard.git",
        ],
    );
    let o = e.cg_in(&het, &["git", "check", "--op", "push"]);
    assert_eq!(o.status.code(), Some(3));
    assert!(!all(&o).contains("ghp_SECRET123"), "{}", all(&o));
    let log = std::fs::read_to_string(e.home.join("audit.log")).unwrap();
    assert!(!log.contains("ghp_SECRET123"));
}

#[test]
fn hooks_are_not_installed_into_a_shared_hooks_path() {
    let e = Env::new("git-hookspath");
    let (het, _) = e.two_profiles();
    e.git_ok(&het, &["init", "-q"]);
    let shared = e.dir("shared-hooks");
    e.git_ok(
        &het,
        &["config", "core.hooksPath", shared.to_str().unwrap()],
    );
    let o = e.cg_in(&het, &["git", "install-hooks"]);
    assert_eq!(o.status.code(), Some(6), "{}", all(&o));
    assert!(!shared.join("pre-push").exists());
    assert!(!shared.join("pre-commit").exists());
}

// ---------- secret scanning ----------

// Built at run time so the test file holds no credential-shaped literal.
fn fake_token() -> String {
    format!("gh{}_{}", "p", "Zx9Q".repeat(9))
}

#[test]
fn commit_with_a_token_is_blocked_and_the_token_not_printed() {
    let (e, het) = setup();
    std::fs::write(
        het.join("config.env"),
        format!("A=1\nTOKEN={}\n", fake_token()),
    )
    .unwrap();
    e.git_ok(&het, &["add", "config.env"]);
    let o = e.git(&het, &["commit", "-m", "leak"]);
    assert!(!o.status.success());
    let out = all(&o);
    assert!(
        out.contains("GitHub personal access token in config.env:2"),
        "{out}"
    );
    assert!(
        !out.contains(&fake_token()),
        "the secret must not be echoed"
    );
    assert_eq!(commit_count(&e, &het), 0);
    let log = std::fs::read_to_string(e.home.join("audit.log")).unwrap();
    assert!(!log.contains(&fake_token()));
    // The wrapper checks it too, even with --no-verify.
    let o = e.cg_in(
        &het,
        &["guard", "--", "git", "commit", "--no-verify", "-m", "leak"],
    );
    assert_eq!(o.status.code(), Some(3), "{}", all(&o));
    assert_eq!(commit_count(&e, &het), 0);
}

#[test]
fn marked_test_values_can_be_committed() {
    let (e, het) = setup();
    std::fs::write(
        het.join("fixture.txt"),
        format!("{} # cg:allow-secret\n", fake_token()),
    )
    .unwrap();
    e.git_ok(&het, &["add", "fixture.txt"]);
    let o = e.git(&het, &["commit", "-m", "fixture"]);
    assert!(o.status.success(), "{}", all(&o));
    assert_eq!(commit_count(&e, &het), 1);
}

// ---------- shell prompt ----------

#[test]
fn prompt_shows_profile_and_flags_other_workspaces() {
    let (e, het) = setup();
    assert_eq!(
        text(&e.cg_in(&het, &["prompt"]).stdout).trim(),
        "cg:Het/Crossguard"
    );
    let college = e.dir("college");
    e.cg_ok(&["workspace", "add", "College", college.to_str().unwrap()]);
    assert_eq!(
        text(&e.cg_in(&college, &["prompt"]).stdout).trim(),
        "cg:Het/Crossguard !College"
    );
    e.cg_ok(&["session", "end"]);
    assert_eq!(
        text(&e.cg_in(&het, &["prompt"]).stdout).trim(),
        "cg:no session"
    );
    let elsewhere = e.dir("elsewhere");
    let o = e.cg_in(&elsewhere, &["prompt"]);
    assert!(o.status.success());
    assert_eq!(text(&o.stdout).trim(), "");
}
