//! Terminal output helpers. Colors only on a terminal and only if NO_COLOR is unset.

use std::io::IsTerminal;

fn color_on(stderr: bool) -> bool {
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    if std::env::var_os("CLICOLOR_FORCE").is_some_and(|v| v != "0") {
        return true;
    }
    if stderr {
        std::io::stderr().is_terminal()
    } else {
        std::io::stdout().is_terminal()
    }
}

pub fn paint(code: &str, s: &str, stderr: bool) -> String {
    if color_on(stderr) {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

pub fn ok(stderr: bool) -> String {
    paint("32", "✔", stderr)
}
pub fn bad(stderr: bool) -> String {
    paint("31", "✖", stderr)
}
pub fn red_bold(s: &str, stderr: bool) -> String {
    paint("1;31", s, stderr)
}
pub fn green_bold(s: &str, stderr: bool) -> String {
    paint("1;32", s, stderr)
}
pub fn yellow(s: &str, stderr: bool) -> String {
    paint("33", s, stderr)
}
pub fn dim(s: &str, stderr: bool) -> String {
    paint("2", s, stderr)
}

/// Ask the user to type `expected` exactly. Refuses when stdin is not a terminal.
pub fn confirm_typed(prompt: &str, expected: &str) -> Result<bool, String> {
    if !std::io::stdin().is_terminal() {
        return Err(
            "confirmation needed but stdin is not a terminal; pass the confirmation flag".into(),
        );
    }
    eprint!("{prompt}");
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    Ok(line.trim() == expected)
}
