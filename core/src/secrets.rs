//! Finds well-known credential formats in lines a commit adds.
//!
//! The patterns are deliberately narrow (fixed prefixes and lengths), so a
//! match is almost always a real credential. Found values are never printed
//! or logged: a finding names the kind, file and line only.
//!
//! A line that contains `cg:allow-secret` is skipped, for test fixtures and
//! documentation examples.

/// Marker that exempts a line from scanning.
pub const ALLOW_MARKER: &str = "cg:allow-secret";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub kind: &'static str,
    pub file: String,
    pub line: u64,
}

impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} in {}:{}", self.kind, self.file, self.line)
    }
}

#[derive(Clone, Copy)]
enum Chars {
    /// A-Z a-z 0-9
    Alnum,
    /// A-Z 0-9
    UpperDigit,
    /// A-Z a-z 0-9 _
    Word,
    /// A-Z a-z 0-9 _ -
    Token,
}

impl Chars {
    fn allows(self, b: u8) -> bool {
        match self {
            Chars::Alnum => b.is_ascii_alphanumeric(),
            Chars::UpperDigit => b.is_ascii_uppercase() || b.is_ascii_digit(),
            Chars::Word => b.is_ascii_alphanumeric() || b == b'_',
            Chars::Token => b.is_ascii_alphanumeric() || b == b'_' || b == b'-',
        }
    }
}

struct Pattern {
    kind: &'static str,
    prefix: &'static str,
    chars: Chars,
    min: usize,
    max: usize,
}

const PATTERNS: &[Pattern] = &[
    Pattern {
        kind: "GitHub personal access token",
        prefix: "ghp_",
        chars: Chars::Alnum,
        min: 36,
        max: 36,
    },
    Pattern {
        kind: "GitHub OAuth token",
        prefix: "gho_",
        chars: Chars::Alnum,
        min: 36,
        max: 36,
    },
    Pattern {
        kind: "GitHub user-to-server token",
        prefix: "ghu_",
        chars: Chars::Alnum,
        min: 36,
        max: 36,
    },
    Pattern {
        kind: "GitHub server-to-server token",
        prefix: "ghs_",
        chars: Chars::Alnum,
        min: 36,
        max: 36,
    },
    Pattern {
        kind: "GitHub refresh token",
        prefix: "ghr_",
        chars: Chars::Alnum,
        min: 36,
        max: 36,
    },
    Pattern {
        kind: "GitHub fine-grained token",
        prefix: "github_pat_",
        chars: Chars::Word,
        min: 82,
        max: 82,
    },
    Pattern {
        kind: "AWS access key ID",
        prefix: "AKIA",
        chars: Chars::UpperDigit,
        min: 16,
        max: 16,
    },
    Pattern {
        kind: "AWS temporary access key ID",
        prefix: "ASIA",
        chars: Chars::UpperDigit,
        min: 16,
        max: 16,
    },
    Pattern {
        kind: "Google API key",
        prefix: "AIza",
        chars: Chars::Token,
        min: 35,
        max: 35,
    },
    Pattern {
        kind: "Slack bot token",
        prefix: "xoxb-",
        chars: Chars::Token,
        min: 20,
        max: 200,
    },
    Pattern {
        kind: "Slack user token",
        prefix: "xoxp-",
        chars: Chars::Token,
        min: 20,
        max: 200,
    },
    Pattern {
        kind: "Stripe live secret key",
        prefix: "sk_live_",
        chars: Chars::Alnum,
        min: 24,
        max: 200,
    },
    Pattern {
        kind: "Stripe live restricted key",
        prefix: "rk_live_",
        chars: Chars::Alnum,
        min: 24,
        max: 200,
    },
    Pattern {
        kind: "Anthropic API key",
        prefix: "sk-ant-",
        chars: Chars::Token,
        min: 32,
        max: 300,
    },
    Pattern {
        kind: "OpenAI project API key",
        prefix: "sk-proj-",
        chars: Chars::Token,
        min: 32,
        max: 300,
    },
    Pattern {
        kind: "npm access token",
        prefix: "npm_",
        chars: Chars::Alnum,
        min: 36,
        max: 36,
    },
    Pattern {
        kind: "PyPI API token",
        prefix: "pypi-AgEIcHlwaS5vcmc",
        chars: Chars::Token,
        min: 50,
        max: 300,
    },
];

/// Credential kinds found in one line of text.
pub fn scan_line(line: &str) -> Vec<&'static str> {
    if line.contains(ALLOW_MARKER) {
        return Vec::new();
    }
    let mut kinds = Vec::new();
    if line.contains("-----BEGIN ")
        && (line.contains("PRIVATE KEY-----") || line.contains("PRIVATE KEY BLOCK-----"))
    {
        kinds.push("private key");
    }
    let bytes = line.as_bytes();
    for p in PATTERNS {
        let mut from = 0;
        while let Some(pos) = line[from..].find(p.prefix) {
            let start = from + pos;
            from = start + p.prefix.len();
            // Must start a word: `xghp_...` is not a token.
            if start > 0 && Chars::Token.allows(bytes[start - 1]) {
                continue;
            }
            let body = bytes[from..]
                .iter()
                .take_while(|b| p.chars.allows(**b))
                .count();
            // Must end the word too, so a longer identifier does not match.
            let ends_word = bytes
                .get(from + body)
                .is_none_or(|b| !Chars::Token.allows(*b));
            if body >= p.min && body <= p.max && ends_word {
                kinds.push(p.kind);
                break;
            }
        }
    }
    kinds
}

/// Scan the added lines of a unified diff (`git diff -U0`).
pub fn scan_diff(diff: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut file = String::new();
    let mut line_no: u64 = 0;
    for l in diff.lines() {
        if let Some(path) = l.strip_prefix("+++ ") {
            file = path.strip_prefix("b/").unwrap_or(path).to_string();
            continue;
        }
        if l.starts_with("@@ ") {
            // @@ -a,b +c,d @@
            line_no = l
                .split_whitespace()
                .find_map(|t| t.strip_prefix('+'))
                .and_then(|t| t.split(',').next())
                .and_then(|n| n.parse().ok())
                .unwrap_or(0);
            continue;
        }
        if l.starts_with("diff --git ") {
            file.clear();
            continue;
        }
        if let Some(added) = l.strip_prefix('+') {
            for kind in scan_line(added) {
                findings.push(Finding {
                    kind,
                    file: file.clone(),
                    line: line_no,
                });
            }
            line_no += 1;
        } else if l.starts_with(' ') {
            line_no += 1;
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    // Built at run time so this file holds no credential-shaped literals.
    fn gh() -> String {
        format!("gh{}_{}", "p", "a1B2".repeat(9))
    }

    #[test]
    fn finds_known_formats() {
        assert_eq!(
            scan_line(&format!("token = \"{}\"", gh())),
            ["GitHub personal access token"]
        );
        assert_eq!(
            scan_line(&format!("AWS_KEY={}{}", "AK", "IAABCDEFGHIJKLMNOP")),
            ["AWS access key ID"]
        );
        assert_eq!(
            scan_line(&format!("-----BEGIN OPENSSH {} KEY-----", "PRIVATE")),
            ["private key"]
        );
        assert_eq!(
            scan_line(&format!("key: sk-ant-{}", "x".repeat(40))),
            ["Anthropic API key"]
        );
    }

    #[test]
    fn ignores_lookalikes_and_allowed_lines() {
        assert!(scan_line("ghp_short").is_empty());
        assert!(scan_line(&format!("x{}", gh())).is_empty());
        assert!(scan_line(&format!("{}more", gh())).is_empty());
        assert!(scan_line(&format!("{} // {}", gh(), ALLOW_MARKER)).is_empty());
        assert!(scan_line("let token = std::env::var(\"GH_TOKEN\");").is_empty());
        assert!(scan_line("-----BEGIN PUBLIC KEY-----").is_empty());
    }

    #[test]
    fn reports_file_and_line_from_a_diff() {
        let diff = format!(
            "diff --git a/app.env b/app.env\n--- a/app.env\n+++ b/app.env\n@@ -3,0 +4,2 @@\n+OK=1\n+TOKEN={}\ndiff --git a/x b/x\n--- a/x\n+++ /dev/null\n@@ -1 +0,0 @@\n-{}\n",
            gh(),
            gh()
        );
        let f = scan_diff(&diff);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].file, "app.env");
        assert_eq!(f[0].line, 5);
        assert!(!f[0].to_string().contains(&gh()));
    }
}
