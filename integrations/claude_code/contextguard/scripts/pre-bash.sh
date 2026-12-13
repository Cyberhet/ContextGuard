#!/bin/sh
# ContextGuard PreToolUse hook for Claude Code.
# Passes the tool call to `cg agent-hook claude-code`, which prints a deny
# decision when a Git operation fails ContextGuard's checks.
input=$(cat)
if ! command -v cg >/dev/null 2>&1; then
  # Fail closed for Git and identity commands if cg is missing; let everything else through.
  case "$input" in
    *git\ commit*|*git\ push*|*git\ pull*|*git\ fetch*|*git\ config*|*gh\ pr\ create*|*gh\ pr\ merge*|*gh\ auth*|*ssh-add*|*GH_TOKEN*|*GITHUB_TOKEN*)
      echo "ContextGuard: the cg CLI is not on PATH, so this Git operation cannot be verified. Install cg or disable the plugin." >&2
      exit 2 ;;
  esac
  exit 0
fi
printf '%s' "$input" | cg agent-hook claude-code
status=$?
if [ "$status" -ne 0 ]; then
  echo "ContextGuard: verification failed (cg exited $status); blocking to stay safe." >&2
  exit 2
fi
exit 0
