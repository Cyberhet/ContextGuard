# Architecture

Two Rust crates, one TypeScript extension, one Claude Code plugin.

```text
core/src/
  firewall.rs      authorize() (pure) + enforce() (audit, suspend). The only decision point.
  identity.rs      gh-based identity provider; profile resolution that fails closed
  model.rs         State, Profile, Workspace, Project, Session, ContextItem, Chat
  storage.rs       data dir, exclusive lock, atomic JSON writes, ID-based content paths
  profiles.rs      profile CRUD; modification requires being signed in as the owner
  workspaces.rs    canonical paths, overlap rejection, projects, Git policy
  sessions.rs      start/end; TTL; one active session
  context.rs       add/list/read/update/delete, each through the firewall
  chats.rs         chat registry, URL parsing, project suggestions, consistency checker
  git_guard.rs     repository facts, remote parsing, credential/SSH account, hooks
  git_cmd.rs       reading a git command line: -C, -c, aliases, refspecs, --author
  secrets.rs       credential formats in the lines a commit adds
  instructions.rs  CLAUDE.md / AGENTS.md / CROSSGUARD.md generation with markers + diff
  audit.rs         append-only JSON lines
  process.rs       run git/gh/ssh without a shell, with timeouts
apps/cli/src/
  main.rs          clap CLI; gathers facts, prints results
  native.rs        Chrome native messaging host (same binary, started with an origin argument)
  agent_hook.rs    Claude Code PreToolUse hook
extension/src/
  background.ts    watches AI tabs, asks the host, sets badge, notifies the content script
  content.ts       shadow-DOM banner; display only
  popup.ts         dashboard, chat organizer, security panel
  native.ts        sendNativeMessage wrapper
  shared.ts        pure helpers (unit-tested in Node)
```

## Design decisions

- **One binary.** The native host and agent hook are subcommands of `cg`, so there is one
  thing to install and one version of the security logic.
- **JSON + file lock instead of SQLite.** The data is small; a single JSON document written
  atomically under an exclusive lock gives transactional behaviour without a C dependency.
  `deny_unknown_fields` makes tampering with the schema visible.
- **No daemon.** Each command runs, decides and exits. The extension spawns the host per
  message. Nothing polls.
- **Four runtime dependencies:** `serde`, `serde_json`, `clap`, `getrandom`.
- **Pure decision function.** `authorize()` takes state, request and observed facts and
  returns a decision with the failing check. That makes it easy to test and impossible for
  front ends to skip steps.
