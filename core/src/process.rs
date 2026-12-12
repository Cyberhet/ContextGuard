//! Running external programs (git, gh, ssh) safely: no shell, bounded time.

use crate::error::{CgError, Result};
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub struct Output {
    pub success: bool,
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// Errors distinguishing "program not installed" from other failures.
pub enum RunError {
    NotInstalled,
    TimedOut,
    Other(String),
}

/// Run `program args...` without a shell, killing it after `timeout`.
pub fn run(
    program: &str,
    args: &[&str],
    cwd: Option<&Path>,
    timeout: Duration,
) -> std::result::Result<Output, RunError> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let mut child = cmd.spawn().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            RunError::NotInstalled
        } else {
            RunError::Other(format!("failed to start {program}: {e}"))
        }
    })?;

    // Read pipes on threads so a chatty child cannot deadlock on a full pipe.
    let mut out_pipe = child.stdout.take();
    let mut err_pipe = child.stderr.take();
    let out_thread = std::thread::spawn(move || {
        let mut s = String::new();
        if let Some(p) = out_pipe.as_mut() {
            let _ = p.take(1 << 20).read_to_string(&mut s);
        }
        s
    });
    let err_thread = std::thread::spawn(move || {
        let mut s = String::new();
        if let Some(p) = err_pipe.as_mut() {
            let _ = p.take(1 << 20).read_to_string(&mut s);
        }
        s
    });

    let start = Instant::now();
    // Poll with a short, growing interval: fast for quick commands, cheap for slow ones.
    let mut pause = Duration::from_micros(200);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if start.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(RunError::TimedOut);
            }
            Ok(None) => {
                std::thread::sleep(pause);
                pause = (pause * 2).min(Duration::from_millis(10));
            }
            Err(e) => return Err(RunError::Other(format!("waiting for {program}: {e}"))),
        }
    };
    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    Ok(Output {
        success: status.success(),
        code: status.code(),
        stdout,
        stderr,
    })
}

/// Convenience: run git in `dir` and return trimmed stdout, or None when git
/// reports failure (e.g. an unset config key).
pub fn git(dir: &Path, args: &[&str]) -> Result<Option<String>> {
    match run("git", args, Some(dir), Duration::from_secs(15)) {
        Ok(o) if o.success => Ok(Some(o.stdout.trim().to_string())),
        Ok(_) => Ok(None),
        Err(RunError::NotInstalled) => Err(CgError::Io("git is not installed".into())),
        Err(RunError::TimedOut) => Err(CgError::Io("git timed out".into())),
        Err(RunError::Other(m)) => Err(CgError::Io(m)),
    }
}
