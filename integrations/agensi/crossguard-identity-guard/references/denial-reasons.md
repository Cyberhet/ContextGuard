# Common denials and the next step

Quoted from real `cg` output where noted (Crossguard v0.1, simulated `gh`). Always quote the exact message `cg` printed to the user.

| `cg` says | Meaning | What to tell the user |
|---|---|---|
| `repository is not inside any registered workspace` | The folder is not registered | Register it with `cg workspace add`, or confirm this is not a protected repo |
| `no active Crossguard session (run cg session start)` | No session is running | The user runs `cg session start --workspace <name>` and types the profile name |
| `GitHub account expected X, detected Y` (banner: `GIT IDENTITY MISMATCH`) | `gh` is signed in as another account | The user runs `gh auth switch --user <expected>`, then starts a new session |
| `session is suspended (GitHub account changed ...); end it and start a new one` | The account changed during the session; switching back does not resume it | `cg session end`, then `cg session start --workspace <name>` |
| `HTTPS credentials come first from "<helper>", which Crossguard cannot inspect. Run gh auth setup-git ...` | Another credential helper (for example osxkeychain) would authenticate the push | The user runs `gh auth setup-git` |
| `Commit author email expected X, configured Y` (also for committer email) | Commit identity differs from the workspace policy | The user fixes git config; the agent must not edit it |
| `Remote ... is not an expected remote (...)` | The remote is not in the workspace allow list | The user updates it with `cg workspace git` |
| `<kind> in <file>:<line>; remove them (and rotate them), or mark a test value with cg:allow-secret` | A known credential format was added to the commit | Remove and rotate the secret. The output never shows the value |

A branch-not-allowed denial exists in the README but its exact wording was not captured; quote whatever `cg` prints.

Exit codes: 0 ok, 1 I/O, 2 invalid input, 3 denied, 4 identity error, 5 not found,
6 conflict, 7 corrupted state, 8 not initialized.
