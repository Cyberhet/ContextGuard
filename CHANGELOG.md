# Changelog

## Unreleased

- Demo videos for the Claude Code plugin and the browser extension.
- Added a non-affiliation disclaimer and the repository's clone URL to the docs.

## 0.1.0 – 2026-12-12

First public version.

### Added
- Rust core with a central authorization firewall (ten ordered checks), GitHub CLI identity
  engine, profiles, workspaces, projects, sessions, registered context, chat registry,
  context-consistency checker and audit log.
- `cg` CLI.
- Git identity guard: `pre-commit` and `pre-push` hooks, `cg guard` wrapper, HTTPS
  credential-helper and SSH key account checks, branch and pushed-author checks.
- Instruction generator for `CONTEXTGUARD.md`, `CLAUDE.md`, `AGENTS.md` with diff preview
  and preserved user content.
- Chrome native messaging host (`cg` started with an extension origin).
- Chromium MV3 extension: popup dashboard, chat organizer, security panel, conflict banner.
- Claude Code plugin with a `PreToolUse` hook.
- Reproducible demo script and video renderer.

### Known limitations
- Tested on Linux and on one Mac (macOS 27.2.1, arm64). Intel Macs and Windows untested.
- Extension not yet tested on the live claude.ai / chatgpt.com sites.
