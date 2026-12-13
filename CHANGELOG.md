# Changelog

## Unreleased

### Renamed
- ContextGuard is now **Crossguard**. The command is still `cg`. Existing installs keep
  working: the old data directory is used when no new one exists, hooks and instruction
  blocks written under the old name are recognized and replaced, and
  `cg instructions generate --tool contextguard` still works. Two things need a re-run:
  `cg native install --extension-id <id>` (the native host is now `com.crossguard.host`)
  and reinstalling the Claude Code plugin (now `crossguard`). Generic instructions are
  written to `CROSSGUARD.md`; an old `CONTEXTGUARD.md` can be deleted.

### Added
- Secret scanning: commits that add a GitHub, AWS, Google, Slack, Stripe, Anthropic,
  OpenAI, npm or PyPI token, or a private key, are blocked by the pre-commit hook,
  `cg guard` and the Claude Code hook. Only the kind, file and line are shown, never the
  value. `cg:allow-secret` on a line exempts a test value.
- `cg prompt`: a fast, never-failing status for your shell prompt
  (`cg:Het/Crossguard`, `!College` when the directory belongs to another workspace).
- `cg completions <shell>` for bash, zsh, fish, PowerShell and Elvish.
- Release workflow: tagged versions build `cg` for macOS and Linux (x86_64 and ARM64) and
  the extension zip, with SHA-256 checksums and signed build-provenance attestations
  (`gh attestation verify`).
- Dependabot for Cargo, npm and GitHub Actions.

### Security
- `cg guard` no longer runs Git commands it did not check: `git -C <dir>`, Git aliases,
  refspec destinations (`push origin feature:main`) and `--author`/`--amend` are taken into
  account, pushed commits are checked even with `--no-verify`, and `git -c` identity
  overrides, `--git-dir`/`--work-tree`, wildcard refspecs, `--mirror` and shell aliases that
  push are refused.
- HTTPS credential helpers are resolved the way Git resolves them (all config scopes in
  order, URL-specific patterns, empty values resetting the list). A helper such as
  `osxkeychain` that Git asks before gh is now detected. Only an exact
  `gh auth git-credential` helper counts, and only for the host gh is signed in to.
- SSH checks run the same command Git uses (`GIT_SSH_COMMAND`, `core.sshCommand`,
  `GIT_SSH`, port and user from the URL).
- The committer email is checked as well as the author email, for commits and for every
  pushed commit.
- Git output is never silently cut or dropped: output over 16 MiB or with invalid UTF-8
  can no longer hide commits from the pushed-author check.
- Credentials in `http://`, `ssh://` and other URL schemes are redacted, not only `https://`.
- `cg context update` refuses files in another profile's workspace, like `cg context add`.
  Neither accepts files from Crossguard's own data directory.
- The Claude Code hook looks through `bash -c`, `env`, `nohup`, `timeout`, `xargs`,
  subshells, `&`, absolute paths and Git aliases, and denies identity changes through
  environment variables (`GH_TOKEN=...`), `git -c`, `core.sshCommand`, `http.*` and `ssh-add`.
- `cg git install-hooks` refuses a `core.hooksPath` outside the repository.
- Instruction files that are symlinks are refused, and writes use an exclusively created
  temp file.

### Changed
- `cg firewall events` shows only your profile's events; `--all` shows every profile's.
- Removing a workspace also deletes its stored context content.
- Tag-only pushes pass the branch check.
- The native host and Git commands ask gh for the identity before taking the state lock.
- CI builds and tests on the minimum supported Rust version (1.89), uses `--locked`,
  current Node 24 actions, `cargo audit` and `npm audit`.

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
