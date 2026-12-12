---
description: Show the ContextGuard identity, session and Git status for this repository
---
Run these commands and summarize the result for the user in a few lines. Do not try to fix identity problems yourself; ContextGuard requires the user to switch accounts or start sessions.

1. `cg identity current`
2. `cg session status`
3. `cg git status`

If any check fails, tell the user exactly which one and the command they should run (for example `gh auth switch --user <expected>` followed by `cg session start --workspace <name>`).
