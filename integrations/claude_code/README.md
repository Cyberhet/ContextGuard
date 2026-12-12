# ContextGuard plugin for Claude Code

Adds a `PreToolUse` hook on Bash tool calls. Before Claude Code runs `git commit`,
`git push`, `git fetch`, `git pull` or `gh pr create`, the hook runs the same Git
identity firewall as `cg git check`. If the GitHub account, commit author, remote,
branch or ContextGuard session is wrong, the tool call is denied and Claude is told why.
Commands that change identity (`gh auth switch/login/logout/setup-git`,
`git config user.* / credential.* / url.* / remote.* / core.hooksPath`) are always denied.

It also adds `/contextguard:status`.

## Install

1. Install the `cg` CLI and make sure it is on `PATH` (see the main README).
2. In Claude Code:
   ```
   /plugin marketplace add /path/to/ContextGuard/integrations/claude_code
   /plugin install contextguard@contextguard-local
   ```
3. In the repository: `cg session start --workspace <name>`.

## What it does not do

- It only adds checks. It never approves a tool call or overrides Claude Code's own
  permission prompts, and it does not read or use your Claude login.
- It parses the Bash command line on a best-effort basis. A command that hides
  `git push` inside a script or alias is not seen by this hook. The Git hooks
  (`cg git install-hooks`) still apply to such pushes, unless `--no-verify` is used.
- It is not a sandbox. Claude Code can still run other programs.
- Tested by feeding documented hook JSON to `cg agent-hook claude-code` in the test
  suite. It has not been exercised inside a live Claude Code session in CI.

## Disclaimer

ContextGuard is an independent open-source project. It is not affiliated with, sponsored by, or
endorsed by Anthropic, OpenAI or GitHub. Claude, Claude Code, ChatGPT and GitHub are trademarks
of their respective owners and are named only to describe compatibility.
