# Threat model

## Assets

- Registered context (notes, instructions, docs) belonging to a profile
- Chat registrations and their ownership
- The integrity of Git history and of what is pushed under each GitHub account

## Actors

| Actor | Trusted? | Notes |
|---|---|---|
| The profile owner | Yes, for their own profile | Can be mistaken (wrong `gh` account, wrong folder) |
| Another person using the same OS account | Partially | Crossguard keeps them out of the first person's data *through Crossguard*, but they have the same filesystem access |
| An AI coding agent (Claude Code, Codex) | No | May follow injected instructions, may try to "fix" an auth error by switching accounts |
| An AI chat model in the browser | No | Cannot be controlled by Crossguard at all |
| Web pages on claude.ai / chatgpt.com | No | Can only receive what the content script shows; the content script receives display text only |
| Other browser extensions | No | Cannot connect to the native host (Chrome `allowed_origins` + Crossguard allow-list) |
| Other local processes as the same OS user | Out of scope | Can read and modify everything Crossguard stores |

## In scope

| Threat | Mitigation | Test |
|---|---|---|
| Push/commit as the wrong GitHub account | Git guard compares gh account, credential helper / SSH key account, author email and pushed commit authors to the workspace owner | `apps/cli/tests/git_guard.rs` |
| Agent switches identity to get past an error | Claude Code hook denies `gh auth switch/login/...`, identity-related `git config` writes, `git -c` overrides, token/author/SSH environment prefixes and `ssh-add` | `claude_code_hook_blocks_wrong_identity_push`, `claude_code_hook_sees_through_shells_and_identity_overrides` |
| Agent hides a push in a wrapper | Hook looks through `bash -c`, `env`, `nohup`, `timeout`, `xargs`, subshells, absolute paths, `-C` and Git aliases | `sees_through_wrappers_and_shells` |
| Wrapper bypass with Git options | `cg guard` resolves `-C`, aliases, refspec destinations, `--author`/`--amend` and checks pushed commits itself; refuses `-c` identity overrides and `--git-dir` | `guard_wrapper_*` |
| Wrong credentials win despite gh being configured | Credential helpers resolved exactly as Git does (scope order, URL patterns, empty reset); SSH checked with the command Git uses (`core.sshCommand`, `GIT_SSH_COMMAND`) | `credential_helpers_are_resolved_in_git_order`, `ssh_check_uses_the_ssh_command_git_uses` |
| Other person's identity as committer | Committer email checked for commits and for every pushed commit | `committer_identity_is_checked` |
| Identity changes mid-session | Session suspended; does not revive when switching back | `identity_change_suspends_session_and_blocks_context` |
| Profile A reads/edits/deletes B's context | Firewall check 7 (owner) on every operation; listing filtered through the firewall | `profile_a_cannot_read_profile_b_context` |
| Copying B's files into A's context | Source file inside another profile's workspace, or inside Crossguard's data directory, is refused on add and on update | `cannot_copy_file_from_other_profiles_workspace`, `context_update_cannot_copy_from_other_profiles_workspace`, `context_cannot_be_copied_out_of_the_data_directory` |
| Symlinked instruction file in a cloned repo | `CLAUDE.md`/`AGENTS.md` symlinks are refused; writes go through an exclusively created temp file | `instruction_file_symlinks_are_refused` |
| Project confusion inside one profile | Workspace-scoped items only readable in a session for that workspace | `workspace_context_does_not_leak_to_other_workspace` |
| Claiming another profile's folder | Canonical paths, no overlapping workspaces across profiles, symlinks resolved | `workspaces_cannot_overlap_across_profiles`, `symlink_into_other_workspace_is_resolved` |
| Path traversal via names or IDs | Names restricted to `[A-Za-z0-9_-]`; storage paths built from validated generated IDs only | `path_traversal_names_rejected`, `context_path_rejects_tampered_ids` |
| Tampered state file | Unknown fields rejected; session/workspace ownership re-checked on every request | `unknown_fields_are_rejected`, `tampered_session_owner_is_rejected` |
| Corrupted state | Reported with recovery advice, never overwritten (`init` refuses too) | `corrupted_state_is_not_overwritten` |
| Lost updates from concurrent commands | Exclusive file lock around load/modify/save; atomic rename | `concurrent_commands_do_not_lose_writes` |
| Malicious native messages | Size limit, strict JSON shape, unknown types/fields rejected, extension allow-list, no shell, no file access, names from the browser ignored | `native_host_rejects_*` |
| Chat reassignment through the extension | `assign_chat` goes through the firewall with destination Browser | `native_host_status_and_chat_flow` |
| Token leakage | Tokens never read or stored; credentials in remote URLs (any scheme) are denied and redacted | `token_in_remote_url_is_blocked_and_redacted`, `tokens_in_any_url_scheme_are_redacted` |
| Credentials committed by mistake (by a person or an agent) | Added lines are scanned for known token formats and private keys; the commit is blocked and the value never printed or logged | `commit_with_a_token_is_blocked_and_the_token_not_printed` |
| Unchecked commits in large pushes | Git output is never silently cut: output over the limit fails the check | `process` unit tests |

## Out of scope (by design)

- **A malicious user with the same OS account.** They can edit `state.json`, remove hooks,
  replace `cg`, or run `git push --no-verify`. Use separate OS accounts for real separation.
- **Server-side enforcement.** Crossguard is a client-side guard. For guarantees that
  can't be bypassed locally, use GitHub branch protection / rulesets and commit signing.
- **What an AI provider remembers.** Crossguard cannot see or erase provider-side memory
  or conversation history and does not claim to isolate existing conversations.
- **Encryption at rest.** Not implemented. Files are `0600` in a `0700` directory on Unix.

## Fail-closed rules

- No identity, unknown account, ambiguous mapping, disabled profile → deny.
- No session, expired, suspended, ended → deny.
- Git policy missing, remote unknown, credential helper not inspectable, SSH account not
  determinable → deny.
- A hook that cannot run `cg` (missing binary) fails, so Git aborts the operation.
- The Claude Code hook script blocks Git/identity commands when `cg` is missing.
