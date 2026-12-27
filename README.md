# Crossguard

**One identity. Separate AI workspaces. No unauthorized context sharing.**

*Formerly ContextGuard. The command is still `cg`, and existing installs keep their data
(see the [changelog](CHANGELOG.md)).*

Crossguard is a small, local-first Rust tool that stops two kinds of mistakes
that happen when several people, accounts or projects share one machine and
the same AI tools:

1. **Pushing code under the wrong GitHub account.** Your commit says `het@example.com`,
   but `gh` is signed in as your teammate. Crossguard checks the account that will
   actually authenticate the push, not just `git config user.email`, and blocks it.
2. **Mixing private context between people and projects.** Notes, instructions and
   AI chats are registered to an owner. A session for one profile cannot read,
   change or claim another profile's items.

![Wrong-identity push blocked](docs/images/demo-blocked-push.png)

▶ [25-second demo video](docs/images/demo.mp4) · [GIF](docs/images/demo.gif)
(recorded from [`demo/demo.sh`](demo/demo.sh) with a simulated GitHub CLI so it is reproducible)

### Demos

| Claude Code plugin | Browser extension |
|---|---|
| ![Plugin blocks a wrong-identity push](docs/images/plugin-demo.gif) | ![Extension walkthrough](docs/images/extension-demo.gif) |
| ▶ [MP4](docs/images/plugin-demo.mp4) · the real `PreToolUse` hook and `cg`, fed Claude Code's documented hook JSON ([`demo/plugin-demo.sh`](demo/plugin-demo.sh)). Not a recording of a live Claude session. | ▶ [MP4](docs/images/extension-demo.mp4) · the real extension and native host in headless Chrome ([`extension/test/e2e/video.mjs`](extension/test/e2e/video.mjs)). claude.ai is a local stand-in page. |

Both use a simulated `gh` so the account switch can be shown on one machine.

> **Status: v0.1, early.** It works and is tested, but it has not had an
> independent security review. Read [Known limitations](#known-limitations)
> before relying on it.

> **Disclaimer:** Crossguard is an independent open-source project. It is not affiliated with, sponsored by, or
> endorsed by Anthropic, OpenAI or GitHub. Claude, Claude Code, ChatGPT and GitHub are trademarks
> of their respective owners and are named only to describe compatibility.

---

## What's in the box

| Component | What it does | Status |
|---|---|---|
| `cg` CLI (Rust) | Profiles, workspaces, sessions, context, chats, the authorization firewall, audit log | Working, tested on Linux and macOS |
| Git identity guard | `pre-commit` / `pre-push` hooks and a `cg guard -- git push` wrapper | Working, tested on Linux and macOS |
| Claude Code plugin | `PreToolUse` hook that denies wrong-identity `git commit/push/pull` and `gh pr create`, and any attempt by the agent to switch accounts | Working; tested with recorded hook input, validated with `claude plugin validate` |
| Browser extension (Chromium MV3) | Popup dashboard, chat organizer, security panel, in-page conflict banner on claude.ai / chatgpt.com | Working against the real native host in headless Chrome; **not yet tested on the live claude.ai / chatgpt.com sites** |
| Instruction generator | Writes `CLAUDE.md`, `AGENTS.md` or `CROSSGUARD.md` from verified workspace data, with a diff preview | Working, tested |

| Popup | Chat organizer | Security panel |
|---|---|---|
| ![](docs/images/popup-dashboard.png) | ![](docs/images/popup-chats.png) | ![](docs/images/popup-security.png) |

| Conflict banner | After `gh auth switch` |
|---|---|
| ![](docs/images/banner-conflict.png) | ![](docs/images/popup-suspended.png) |

The banner screenshot was taken on a local stand-in page served at a claude.ai URL
during the automated end-to-end test, not on the real site.

## How it works

```mermaid
flowchart LR
    subgraph Front ends
      CLI["cg CLI"]
      HOOK["Git hooks<br/>pre-commit / pre-push"]
      CC["Claude Code plugin<br/>PreToolUse hook"]
      EXT["Browser extension<br/>MV3"]
    end
    EXT -- "Native Messaging<br/>(JSON, 64 KiB max,<br/>allow-listed extension ID)" --> NH["cg native host"]
    CLI --> FW
    HOOK --> GG["Git guard"]
    CC --> GG
    NH --> FW
    GG --> FW
    FW{{"Firewall<br/>authorize()"}}
    ID["Identity engine<br/>gh api user"] --> FW
    FW --> ST[("Local state<br/>state.json + audit.log<br/>0600, atomic writes")]
```

Every protected operation goes through one pure function,
[`firewall::authorize`](core/src/firewall.rs). It runs the same ten checks in the
same order for every caller and denies on the first failure:

1. Session exists, is active and not expired
2. Identity is available and is the same GitHub account (and OS user) the session started with
3. Profile exists, is enabled and is still bound to that account
4. The session's workspace belongs to the profile
5. The workspace being accessed belongs to the profile and is the session's workspace
6. The project belongs to that workspace
7. The context item / chat belongs to the profile
8. The operation is allowed (e.g. read-only items cannot be changed)
9. The destination is allowed (the browser cannot run Git checks or delete context; per-item policy decides whether content may go to the browser)
10. The session is verified strongly enough (push, delete and instruction writes need a session confirmed by typing the profile name)

If the GitHub account changes during a session, the session is **suspended** and stays
suspended even if you switch back. You must end it and start a new one.

The extension, the Claude Code hook and generated `CLAUDE.md` files never make
security decisions. They display what the Rust core decided. **A warning shown to an
AI model is not enforcement.**

### Git identity guard

Git commit identity and GitHub authentication are different things. Crossguard checks both:

| Check | How |
|---|---|
| Repository is registered and owned by the active profile | canonical repo root inside a registered workspace |
| GitHub account | `gh api user` must equal the workspace owner's account |
| Commit author and committer | the identity Git itself would record (`git var`: environment, `author.*`/`committer.*`, `user.*`, `--author`, `--amend`) must equal the workspace policy |
| Remote | normalized remote (or `pushurl`) must be in the workspace's allowed list |
| Push credentials (HTTPS) | the first credential helper Git would ask for this URL (resolved like Git: every config scope in order, URL-specific patterns, empty values reset the list) must be exactly `gh auth git-credential`, so the verified gh account is what pushes. Any other helper is denied because Crossguard can't see which account it uses |
| Push credentials (SSH) | the same ssh command Git runs (`GIT_SSH_COMMAND`, `core.sshCommand`, `GIT_SSH`, port and user from the URL) with `-T` must greet the expected account; deploy keys and non-OpenSSH programs are denied |
| Branch | pushed branches (the destination of every refspec) must be in the allowed list, if one is set |
| Authors of pushed commits | every commit in the pushed range must have the expected author and committer email |
| Tokens in remote URLs | denied, and redacted from all output and logs |
| Secrets in commits | lines a commit adds are scanned for well-known credential formats (GitHub, AWS, Google, Slack, Stripe, Anthropic, OpenAI, npm and PyPI tokens, private keys). The commit is blocked and only the kind, file and line are shown, never the value. Mark a test value with `cg:allow-secret` on the same line |

## Install

Requirements: Git and the [GitHub CLI](https://cli.github.com) signed in with
`gh auth login`. For the extension: Chrome or Chromium.

**Prebuilt binary** (macOS and Linux, Intel and ARM): download `cg-<version>-<target>.tar.gz`
from [Releases](https://github.com/Cyberhet/ContextGuard/releases). Every archive has a
`.sha256` checksum and a signed build-provenance attestation, so you can check it was built
by this repository's release workflow from the tagged source:

```bash
gh attestation verify cg-v0.1.0-aarch64-apple-darwin.tar.gz --repo Cyberhet/ContextGuard
tar xzf cg-v0.1.0-aarch64-apple-darwin.tar.gz
install cg-v0.1.0-aarch64-apple-darwin/cg ~/.local/bin/
```

**From source** (Rust stable, 1.89+):

```bash
git clone https://github.com/Cyberhet/ContextGuard.git && cd ContextGuard
cargo install --locked --path apps/cli    # installs `cg` into ~/.cargo/bin
cg --help
```

**Shell completions and prompt badge:**

```bash
cg completions zsh > ~/.zfunc/_cg         # also bash, fish, powershell, elvish
# zsh: show the active profile/workspace in your prompt (`!College` = wrong workspace here)
setopt prompt_subst; PROMPT='$(cg prompt) '$PROMPT
```

`cg prompt` reads only local state (it never calls gh), prints nothing outside registered
workspaces when no session is active, and never fails, so it is safe in any prompt.

## Quick start

```bash
cg init
cg profile add Het --github Cyberhet           # one GitHub account per profile
cg workspace add Crossguard ~/code/Crossguard
cg workspace git Crossguard --email het@example.com \
    --remote github.com/Cyberhet/ContextGuard --branch main

cd ~/code/Crossguard
gh auth setup-git                              # make gh the HTTPS credential helper
cg session start --workspace Crossguard      # asks you to type "Het"
cg git install-hooks
cg git status                                  # ✔ commit allowed, ✔ push allowed
```

Now `git commit` and `git push` are checked. If someone runs
`gh auth switch --user kirtan-github` and pushes, the push is blocked and the session suspended.

Try the whole thing without touching your setup: `cargo build --release && sh demo/demo.sh`.

## CLI reference

```text
cg init                                   create the local data directory
cg profile add|list|show|rename|disable|enable|delete
cg identity current|verify                which GitHub account, which profile
cg workspace add <name> <path>            register a directory you own
cg workspace list|show|remove
cg workspace git <ws> --email E [--name N] [--remote R]... [--branch B]...
cg project add <name> [--workspace W] | list
cg session start --workspace W [--project P] [--confirm-profile NAME | --no-confirm] [--ttl-hours N]
cg session status|end
cg context add --file F [--title T] [--kind K] [--profile-scope] [--read-only] [--allow-browser]
cg context list|show <id>|update <id> --file F|delete <id>
cg firewall check [--context ID --dest cli|browser|instruction-file]
cg firewall events [--limit N] [--all]     your profile's events (--all: every profile)
cg chat register|list|assign|check|organize
cg git check [--op commit|push|fetch|pull|pr] [--json]
cg git status | install-hooks
cg guard -- <git|gh> ...                  check, then run (commit/push/fetch/pull incl. -C, aliases,
                                          refspecs and --author; gh pr create/merge)
cg instructions generate --tool generic|claude|codex [--write [--yes]]
cg native install --extension-id ID [--browser chrome|chromium]
cg agent-hook claude-code                 used by the Claude Code plugin
cg prompt                                 short status for your shell prompt
cg completions <shell>                    bash | zsh | fish | powershell | elvish
cg doctor | version
```

Exit codes: `0` ok · `1` I/O · `2` invalid input · `3` **denied** · `4` identity error ·
`5` not found · `6` conflict · `7` corrupted state · `8` not initialized.

## Claude Code plugin

```text
/plugin marketplace add /path/to/ContextGuard/integrations/claude_code
/plugin install crossguard@crossguard-local
```

Before Claude runs a Bash command containing `git commit`, `git push`, `git fetch`,
`git pull`, `gh pr create` or `gh pr merge` (also inside `bash -c`, `env`, `nohup`,
`timeout`, `xargs`, subshells, Git aliases and with absolute paths), the hook runs the Git
guard and denies the tool call with the reason if anything is wrong. Commands that switch
identity are always denied: `gh auth switch/login/...`, identity-related `git config` writes
(`user.*`, `credential.*`, `core.sshCommand`, `http.*`, ...), `git -c` overrides of those,
`GH_TOKEN=...`/`GIT_AUTHOR_EMAIL=...`/`GIT_SSH_COMMAND=...` prefixes or exports, and `ssh-add`. See
[integrations/claude_code](integrations/claude_code/README.md).

## Browser extension

```bash
cd extension && npm install && npm run build
```

1. Open `chrome://extensions`, enable Developer mode, **Load unpacked** → select `extension/`.
   The ID is fixed by the key in the manifest: `pcddkglefpnaafjfaefcdonbalfebecf`.
2. `cg native install --extension-id pcddkglefpnaafjfaefcdonbalfebecf`
3. Reload the extension and open the popup.

What it does: shows your verified identity, profile, workspace and project; lists the
conversations you opened on claude.ai / chatgpt.com (platform, URL id and tab title only);
suggests a project when exactly one project name appears in the title; lets you assign
conversations; and shows a banner when you open a conversation that belongs to another
profile. It never reads conversation content, never types into the chat, and never moves
or renames anything on the provider's side. The "copy warning" button puts text on your
clipboard for you to paste yourself.

Native messaging protocol: [docs/native-messaging.md](docs/native-messaging.md).

## Instruction generator

```bash
cg instructions generate --tool claude            # shows a diff, writes nothing
cg instructions generate --tool claude --write    # asks you to type "yes"
```

Generated text sits between `<!-- crossguard:begin -->` and `<!-- crossguard:end -->`.
Anything you wrote outside those markers is kept. A file you wrote yourself is never
replaced; the block is appended after your content.

## Security model

Full details: [docs/threat-model.md](docs/threat-model.md).

**Protects against:** pushing or committing as the wrong account by accident; an AI agent
switching accounts or committing under the wrong identity; one profile reading, editing,
deleting or claiming another profile's registered context or chats through Crossguard;
symlink and `..` tricks in workspace and context paths; tampered or corrupted state files
(rejected, never silently rewritten); tokens leaking from remote URLs into logs.

**Does not protect against:** anyone with access to your OS account. They can read the
state files, edit them, delete the hooks, or run `git push --no-verify`. Crossguard
prevents mistakes and enforces boundaries for cooperative users and AI agents. It is not
a sandbox. **If two people share a computer and need real separation, give them separate
OS accounts.**

GitHub identity identifies an account, not the person at the keyboard.

## Known limitations

- **Hooks can be skipped** with `--no-verify` or by deleting `.git/hooks/*`. Use
  `cg guard -- git push` or the Claude Code plugin for checks that run before Git.
- **`git fetch` and `git pull` have no client-side hook.** They are only checked through
  `cg guard` and the Claude Code plugin.
- **HTTPS pushes are only verified when gh is the first credential helper** for the
  remote's URL, and only for the host gh is signed in to (`github.com`, or `GH_HOST`).
  Other helpers (macOS Keychain, Git Credential Manager, `store`) are denied rather than
  guessed. `gh auth setup-git` writes the right configuration.
- **`cg guard` refuses what it cannot verify from the command line:** `--git-dir` /
  `--work-tree`, `git -c` identity overrides, wildcard refspecs, `push --mirror`, and shell
  aliases that push or commit. Run those through the Git hooks instead.
- **`cg git install-hooks` refuses a shared `core.hooksPath`** outside the repository,
  because Crossguard's hooks would then run for every repository using that folder.
- **SSH verification contacts GitHub** (`ssh -T`) on each check.
- **Identity checks call `gh api user`**, which makes one request to GitHub (typically a
  few hundred milliseconds with the real gh).
- **macOS has been tested on one machine only:** macOS 27.2.1 on Apple silicon (arm64). The
  format and lint checks, all Rust tests, the release build, the extension unit tests, the
  demo script and the end-to-end test in headless Google Chrome passed there. These use a
  fake `gh`; Intel Macs are untested.
- **Windows is untested.** Builds are not tested and native-host registration on Windows (registry key) is not automated.
  File permission hardening is Unix-only.
- **Extension untested on live sites.** URL parsing is unit-tested and the full extension
  ↔ native host path is tested in headless Chrome against a stand-in page.
  claude.ai and chatgpt.com may change their URL formats.
- **No encryption at rest.** Data is stored with `0600`/`0700` permissions only.
- **The Claude Code hook parses command lines on a best-effort basis.** It sees through
  common wrappers, shells and Git aliases, but a push hidden in a script file is not seen by
  the hook. The Git hooks still apply.
- **The Claude Code hook does not look at every Git route.** In testing, these were not checked
  by the hook: `git send-pack`, `git remote add` / `git remote set-url`, `git merge`, `git cherry-pick`
  and `git rebase` (they can create commits without the commit-time identity check; a later push still
  checks the authors and committers of pushed commits), `gh release create` and `gh api` write calls.
  Quoted or computed command names (`g"it" push`, `$(echo git) push`) are not recognized either.
  The Git hooks still apply to pushes, unless `--no-verify` is used.
- Chat classification only uses titles you can see in the tab and projects you created. It
  never auto-assigns.

## Tests

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all                        # 128 Rust tests (unit + integration + adversarial)
cd extension && npm test                # TypeScript build + unit tests
CHROME_PATH=/path/to/chrome npm run e2e # optional: real Chrome + native host
```

The integration tests run the real `cg` binary with a fake `gh` on `PATH`. They check the
effect, not only the message: that no commit was created, that a bare remote received
nothing, that another profile's content never appears in output, that files were not
overwritten. See [`apps/cli/tests`](apps/cli/tests).

Measured on a Linux container (release build, fake gh, median of 50 runs):
`cg version` 1.5 ms · `cg firewall check` 5 ms · `cg git check --op push` 22 ms.
Release binary 1.6 MB. No daemon, nothing runs in the background. Real-world latency is
dominated by `gh api user`.

## Roadmap

- Test on the live claude.ai / chatgpt.com sites
- Windows native host registration, Windows ACLs
- Codex CLI hook integration (today: `AGENTS.md` generation only)
- Optional encryption at rest with the OS keychain
- Server-side enforcement guidance (GitHub rulesets, signed commits), which can't be bypassed locally

## Project layout

```text
core/                 crossguard-core library: firewall, identity, git guard, storage
apps/cli/             `cg` binary (CLI, native messaging host, agent hook) + integration tests
extension/            Chromium MV3 extension (TypeScript, no bundler)
integrations/claude_code/   Claude Code plugin and local marketplace
demo/                 reproducible demo script and video renderer
docs/                 architecture, threat model, protocol, images
```

## License

[Apache-2.0](LICENSE). Chosen because it is a widely used permissive license that includes
an explicit patent grant, which matters for security tooling that companies may adopt.

Crossguard is an independent open-source project. It is not affiliated with, sponsored by, or
endorsed by Anthropic, OpenAI or GitHub. Claude, Claude Code, ChatGPT and GitHub are trademarks
of their respective owners and are named only to describe compatibility.

Contributions welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities
privately as described in [SECURITY.md](SECURITY.md).
