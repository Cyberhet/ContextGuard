---
name: crossguard-identity-guard
description: Use when the user asks to set up, check or explain Crossguard (the `cg` CLI), stop pushing or committing under the wrong GitHub account, keep AI chats and project context separate between profiles, or fix a Crossguard "denied" message. Trigger phrases - "wrong GitHub account", "cg git check", "Crossguard", "cg session start", "blocked push".
---

# Crossguard identity guard

Crossguard is a free, open-source, local-first command line tool (`cg`, Apache-2.0,
https://github.com/Cyberhet/ContextGuard). It checks that a `git commit` or `git push`
uses the GitHub account the workspace belongs to, and it keeps registered context and
chats owned by one profile from being used by another.

This skill does not contain or install the tool. It tells you how to help the user
set up and use `cg` correctly, and how to explain what it reports. Crossguard is an
independent project, not affiliated with Anthropic, OpenAI or GitHub.

## Ground rules for the agent

1. Never switch GitHub accounts or change identity settings yourself. Do not run
   `gh auth switch`, `gh auth login`, or write `user.*`, `credential.*`, `core.sshCommand`
   or `http.*` git config. Do not set `GH_TOKEN`, `GIT_AUTHOR_EMAIL` or similar variables.
   If the check fails because of the account, tell the user the command to run and let them run it.
2. Never bypass the guard: no `--no-verify`, and do not delete or edit `.git/hooks`.
3. Do not download or install `cg` on your own. If it is missing, tell the user where to
   get it (README install section: release archive with checksum, or `cargo install --locked --path apps/cli`
   from a clone) and wait for them to do it.
4. Never print token values. Crossguard hides secrets in its own output; keep it that way.
5. A denial is a result, not an error to work around. Report the reason it printed.

## First, find out where things stand

Run these read-only commands in the repository and summarize the output in a few lines:

- `cg identity current` (which GitHub account and profile)
- `cg session status`
- `cg git status`
- `cg doctor` (if anything looks misconfigured)

If `cg` is not found, stop and use rule 3.

## Before a commit or push

Run `cg git check --op commit` or `cg git check --op push`. If it passes, continue.
If it is denied, read the reason and match it against `references/denial-reasons.md`.
Prefer `cg guard -- git push` over a bare `git push`, since it checks first and then runs git.

## Setting up for the first time

Only walk the user through this; they type the confirmation themselves.
The steps and their meaning are in `references/setup.md`. A session that is verified by
typing the profile name is required for push, delete and instruction writes. Do not type
that confirmation for the user.

## What Crossguard does not do

Be straight with the user about limits (full list in `references/limits.md`):
it prevents mistakes by cooperative users and agents; it is not a sandbox. Someone with
access to the OS account can bypass it. Hooks can be skipped with `--no-verify`. The README
states the tool is v0.1, has had no independent security review, and the browser extension has
not been tested on the live claude.ai or chatgpt.com sites.

## Output format

Reply with: (1) what `cg` reported, quoted briefly; (2) what it means in plain words;
(3) the one command the user should run next, if any. Keep it under about ten lines.
