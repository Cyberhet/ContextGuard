# First-time setup (user runs these)

Requirements: Git, and the GitHub CLI signed in with `gh auth login`.

```text
cg init
cg profile add <Name> --github <github-login>      # one GitHub account per profile
cg workspace add <WorkspaceName> <path-to-repo-folder>
cg workspace git <WorkspaceName> --email <email> --remote github.com/<owner>/<repo> --branch main
cd <path-to-repo-folder>
gh auth setup-git                                  # makes gh the HTTPS credential helper
cg session start --workspace <WorkspaceName>       # user types the profile name to confirm
cg git install-hooks
cg git status
```

If the GitHub account changes during a session, the session is suspended and stays suspended
even after switching back. End it with `cg session end` and start a new one.
