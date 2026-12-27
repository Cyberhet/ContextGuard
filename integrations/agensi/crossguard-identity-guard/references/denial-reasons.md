# Common denials and the next step

Summarized from the Crossguard README. Always quote the exact message `cg` printed; the wording below is a plain-language guide, not the literal output.

| Message says | Meaning | What to tell the user |
|---|---|---|
| repository is not inside any registered workspace | The folder is not registered | Register it with `cg workspace add`, or confirm this is not a protected repo |
| expected GitHub account differs from detected | `gh` is signed in as another account | The user runs `gh auth switch --user <expected>` and then starts a new session |
| session suspended / not active / expired | Account changed or session ended | `cg session end`, then `cg session start --workspace <name>` |
| HTTPS credential helper is not `gh auth git-credential` | Another helper (for example Keychain) would authenticate the push | The user runs `gh auth setup-git` |
| author or committer email mismatch | Commit identity differs from the workspace policy | The user fixes git config; the agent must not edit it |
| remote or branch not allowed | Not in the workspace allow list | The user updates it with `cg workspace git` |
| secret found in commit | A known credential format was added | Remove the secret; the output names the kind, file and line, never the value |

Exit codes: 0 ok, 1 I/O, 2 invalid input, 3 denied, 4 identity error, 5 not found,
6 conflict, 7 corrupted state, 8 not initialized.
