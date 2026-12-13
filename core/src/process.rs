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
    /// stdout was longer than [`MAX_OUTPUT`] and was cut. Callers that make a
    /// security decision from stdout must treat this as a failure.
    pub truncated: bool,
}

/// Most output kept per stream. The rest is read and discarded so the child
/// never blocks on a full pipe.
pub const MAX_OUTPUT: u64 = 16 << 20;

/// Read a whole pipe, keeping at most [`MAX_OUTPUT`] bytes. Invalid UTF-8 is
/// replaced, never dropped: dropping it could hide data from a check.
fn drain(mut p: impl Read) -> (String, bool) {
    let mut buf = Vec::new();
    let _ = (&mut p).take(MAX_OUTPUT).read_to_end(&mut buf);
    let extra = std::io::copy(&mut p, &mut std::io::sink()).unwrap_or(0);
    (String::from_utf8_lossy(&buf).into_owned(), extra > 0)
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
    let out_pipe = child.stdout.take();
    let err_pipe = child.stderr.take();
    let out_thread = std::thread::spawn(move || out_pipe.map(drain).unwrap_or_default());
    let err_thread = std::thread::spawn(move || err_pipe.map(drain).unwrap_or_default());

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
    let (stdout, truncated) = out_thread.join().unwrap_or_default();
    let (stderr, _) = err_thread.join().unwrap_or_default();
    Ok(Output {
        success: status.success(),
        code: status.code(),
        stdout,
        stderr,
        truncated,
    })
}

/// Convenience: run git in `dir` and return trimmed stdout, or None when git
/// reports failure (e.g. an unset config key).
pub fn git(dir: &Path, args: &[&str]) -> Result<Option<String>> {
    match run("git", args, Some(dir), Duration::from_secs(15)) {
        Ok(o) if o.truncated => Err(CgError::Io(format!(
            "output of `git {}` was too large to check",
            args.first().copied().unwrap_or("")
        ))),
        Ok(o) if o.success => Ok(Some(o.stdout.trim().to_string())),
        Ok(_) => Ok(None),
        Err(RunError::NotInstalled) => Err(CgError::Io("git is not installed".into())),
        Err(RunError::TimedOut) => Err(CgError::Io("git timed out".into())),
        Err(RunError::Other(m)) => Err(CgError::Io(m)),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn sh(script: &str) -> Output {
        match run("sh", &["-c", script], None, Duration::from_secs(30)) {
            Ok(o) => o,
            Err(_) => panic!("sh failed"),
        }
    }

    #[test]
    fn oversized_output_is_flagged_not_silently_cut() {
        let o = sh(&format!("head -c {} /dev/zero", MAX_OUTPUT + 10));
        assert!(o.success);
        assert!(o.truncated);
        assert!(sh("echo small").stdout == "small\n");
        assert!(!sh("echo small").truncated);
    }

    #[test]
    fn invalid_utf8_is_kept_not_dropped() {
        let o = sh("printf 'a\\377b\\n'");
        assert_eq!(o.stdout, "a\u{FFFD}b\n");
    }
}
