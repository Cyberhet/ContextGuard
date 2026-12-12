# Native messaging protocol

Host name: `com.contextguard.host`. Chrome starts `cg chrome-extension://<id>/`.

Framing: 4-byte native-endian length, then UTF-8 JSON. Requests larger than 64 KiB, empty
requests and invalid JSON end the connection with an error reply.

Every request is an object with `type`, optional numeric `id`, and only the fields listed
below. Unknown types and unknown fields are rejected. The host never accepts a profile,
workspace owner or identity from the extension: it reads the active session from local state
and the GitHub account from `gh`, and runs the firewall with destination `Browser`.

The extension ID must be in the host manifest's `allowed_origins` (enforced by Chrome) **and**
in ContextGuard's allow-list (enforced by the host). Both are written by
`cg native install --extension-id <id>`.

Every reply has `ok` (bool) and echoes `id`. Errors have `error` (string) and `denied` (bool).

| type | fields | reply |
|---|---|---|
| `status` | – | `identity`, `authorized`, `reason`, and (only when authorized) `profile`, `workspace`, `project`, `expected_github`, `verification`, `expires_at`, `git_policy_configured` |
| `observe_tab` | `platform` (`claude`/`chatgpt`), `url` (https, exact host, conversation path), `title` (≤1024 bytes) | `chat_id`, `findings` (`level`: info/warning/block, `message`), `chat` (null unless the session may view it) |
| `list_chats` | – | `chats` visible to the session's profile |
| `list_workspaces` | – | the session profile's workspaces with projects |
| `assign_chat` | `chat_id`, `workspace_id`, `project_id` (optional) | `assigned` |
| `recent_events` | – | the session profile's last 15 audit events |

Not supported on purpose: running commands, reading files, reading context content,
changing identity, starting or ending sessions. Those happen in the CLI only.

## Manual registration on Windows

Not automated yet. Write the manifest JSON (see `apps/cli/src/native.rs::install`) and create
`HKCU\Software\Google\Chrome\NativeMessagingHosts\com.contextguard.host` with its path as the
default value. Then add the extension ID to `allowed_extension_ids` with `cg native install`
(which currently refuses on Windows) or by editing state. Untested.
