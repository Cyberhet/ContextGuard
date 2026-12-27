# Known limits (from the project README, v0.1)

- Hooks can be skipped with `--no-verify` or by deleting `.git/hooks/*`.
- `git fetch` and `git pull` have no client-side hook; they are only checked via `cg guard` and the Claude Code plugin.
- HTTPS pushes are verified only when `gh` is the first credential helper.
- Tested on Linux and macOS (Apple silicon). Windows is untested.
- The Claude Code plugin was tested with recorded hook input, not exercised in a live Claude Code session in CI.
- The browser extension has not been tested on live claude.ai / chatgpt.com.
- No encryption at rest. No independent security review.
- If two people share a computer and need real separation, use separate OS accounts.
