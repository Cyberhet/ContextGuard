//! Test harness: runs the real `cg` binary against a temp data dir, with a
//! fake `gh` (and optional fake `ssh`) on PATH so identity can be controlled.

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

static COUNTER: AtomicU32 = AtomicU32::new(0);

pub struct Env {
    pub root: PathBuf,
    pub home: PathBuf,
    pub bin: PathBuf,
    pub login_file: PathBuf,
}

impl Env {
    pub fn new(tag: &str) -> Env {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!("cg-it-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let root = std::fs::canonicalize(&root).unwrap();
        let bin = root.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let login_file = root.join("gh-login");
        write_script(
            &bin.join("gh"),
            r#"#!/bin/sh
if [ "$1" = "api" ] && [ "$2" = "user" ]; then
  if [ -s "$FAKE_GH_LOGIN_FILE" ]; then cat "$FAKE_GH_LOGIN_FILE"; exit 0; fi
  echo "To get started with GitHub CLI, please run:  gh auth login" >&2; exit 4
fi
exit 1
"#,
        );
        let home = root.join("cg-home");
        let env = Env {
            root,
            home,
            bin,
            login_file,
        };
        env.cg_ok(&["init"]);
        env
    }

    pub fn set_login(&self, login: &str) {
        std::fs::write(&self.login_file, format!("{login}\n")).unwrap();
    }

    pub fn logout(&self) {
        let _ = std::fs::remove_file(&self.login_file);
    }

    pub fn remove_gh(&self) {
        std::fs::remove_file(self.bin.join("gh")).unwrap();
    }

    pub fn fake_ssh(&self, login: &str) {
        write_script(
            &self.bin.join("ssh"),
            &format!("#!/bin/sh\necho \"Hi {login}! You've successfully authenticated, but GitHub does not provide shell access.\" >&2\nexit 1\n"),
        );
    }

    pub fn path_var(&self) -> String {
        // Fake bin first; keep git and sh from the system.
        format!("{}:/usr/bin:/bin", self.bin.display())
    }

    pub fn command(&self, program: &str, args: &[&str], cwd: Option<&Path>) -> Command {
        let mut c = Command::new(program);
        c.args(args)
            .env_clear()
            .env("PATH", self.path_var())
            .env("HOME", &self.root)
            .env("CG_HOME", &self.home)
            .env("FAKE_GH_LOGIN_FILE", &self.login_file)
            .env("NO_COLOR", "1")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", self.root.join("gitconfig"))
            .stdin(Stdio::null());
        if let Some(d) = cwd {
            c.current_dir(d);
        } else {
            c.current_dir(&self.root);
        }
        c
    }

    pub fn cg_in(&self, cwd: &Path, args: &[&str]) -> Output {
        self.command(env!("CARGO_BIN_EXE_cg"), args, Some(cwd))
            .output()
            .unwrap()
    }

    pub fn cg(&self, args: &[&str]) -> Output {
        self.command(env!("CARGO_BIN_EXE_cg"), args, None)
            .output()
            .unwrap()
    }

    pub fn cg_ok(&self, args: &[&str]) -> String {
        let o = self.cg(args);
        assert!(
            o.status.success(),
            "cg {args:?} failed:\n{}{}",
            text(&o.stdout),
            text(&o.stderr)
        );
        text(&o.stdout)
    }

    pub fn git(&self, cwd: &Path, args: &[&str]) -> Output {
        self.command("git", args, Some(cwd)).output().unwrap()
    }

    pub fn git_ok(&self, cwd: &Path, args: &[&str]) -> String {
        let o = self.git(cwd, args);
        assert!(
            o.status.success(),
            "git {args:?} failed: {}",
            text(&o.stderr)
        );
        text(&o.stdout)
    }

    pub fn dir(&self, name: &str) -> PathBuf {
        let d = self.root.join(name);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Two profiles (Het/Cyberhet and Kirtan/kirtan-github), each with a workspace.
    pub fn two_profiles(&self) -> (PathBuf, PathBuf) {
        self.cg_ok(&["profile", "add", "Het", "--github", "Cyberhet"]);
        self.cg_ok(&["profile", "add", "Kirtan", "--github", "kirtan-github"]);
        let het = self.dir("het-cg");
        let kir = self.dir("kirtan-personal");
        self.set_login("kirtan-github");
        self.cg_ok(&["workspace", "add", "Personal", kir.to_str().unwrap()]);
        self.set_login("Cyberhet");
        self.cg_ok(&["workspace", "add", "ContextGuard", het.to_str().unwrap()]);
        (het, kir)
    }

    pub fn start_session(&self, profile: &str, workspace: &str) {
        self.cg_ok(&[
            "session",
            "start",
            "--workspace",
            workspace,
            "--confirm-profile",
            profile,
        ]);
    }

    /// Git repo owned by Het with a full policy, hooks installed, one commit.
    pub fn het_repo(&self, het_dir: &Path) {
        self.git_ok(het_dir, &["init", "-q", "-b", "main"]);
        self.git_ok(het_dir, &["config", "user.email", "het@example.com"]);
        self.git_ok(het_dir, &["config", "user.name", "Het"]);
        self.git_ok(
            het_dir,
            &["config", "credential.helper", "!gh auth git-credential"],
        );
        self.git_ok(
            het_dir,
            &[
                "remote",
                "add",
                "origin",
                "https://github.com/Cyberhet/ContextGuard.git",
            ],
        );
        self.cg_ok(&[
            "workspace",
            "git",
            "ContextGuard",
            "--email",
            "het@example.com",
            "--remote",
            "github.com/Cyberhet/ContextGuard",
            "--branch",
            "main",
        ]);
    }

    pub fn state(&self) -> String {
        std::fs::read_to_string(self.home.join("state.json")).unwrap()
    }
}

pub fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).to_string()
}

pub fn all(o: &Output) -> String {
    format!("{}{}", text(&o.stdout), text(&o.stderr))
}

pub fn write_script(path: &Path, body: &str) {
    std::fs::write(path, body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
