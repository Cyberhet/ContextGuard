#!/bin/sh
# Demo of the Claude Code plugin's PreToolUse hook.
#
# Feeds the hook the JSON Claude Code sends before a Bash tool call
# (format: https://code.claude.com/docs/en/hooks) and shows its decision.
# This runs the real hook script and the real `cg`; it is NOT a live Claude
# session. GitHub CLI is simulated (demo/fake-gh).
#
#   cargo build --release && sh demo/plugin-demo.sh
set -e
REPO=$(cd "$(dirname "$0")/.." && pwd)
DEMO=${DEMO_DIR:-$(mktemp -d)}
export HOME="$DEMO" FAKE_GH_LOGIN_FILE="$DEMO/.demo/gh-login" GIT_CONFIG_NOSYSTEM=1
mkdir -p "$HOME/code/ContextGuard" "$DEMO/.demo/bin"
cp "$REPO/demo/fake-gh" "$DEMO/.demo/bin/gh"; chmod +x "$DEMO/.demo/bin/gh"
ln -sf "$REPO/integrations/claude_code/contextguard/scripts/pre-bash.sh" "$DEMO/.demo/bin/contextguard-hook"
export PATH="$DEMO/.demo/bin:$REPO/target/release:$PATH"
echo Cyberhet > "$FAKE_GH_LOGIN_FILE"

step() { printf '\n\033[1;36m$\033[0m \033[1m%s\033[0m\n' "$*"; sleep "${DEMO_PAUSE:-0}"; sh -c "$*" 2>&1 || true; }

cd "$HOME/code/ContextGuard"
git init -q -b main; git config user.name Het; git config user.email het@example.com
git config credential.helper '!gh auth git-credential'
git remote add origin https://github.com/Cyberhet/ContextGuard.git
cg init >/dev/null; cg profile add Het --github Cyberhet >/dev/null; cg profile add Kirtan --github kirtan-github >/dev/null
cg workspace add ContextGuard . >/dev/null
cg workspace git ContextGuard --email het@example.com --remote github.com/Cyberhet/ContextGuard --branch main >/dev/null
cg session start --workspace ContextGuard --confirm-profile Het >/dev/null
echo 'fn main() {}' > main.rs; git add main.rs

# What Claude Code sends to the hook when the agent wants to commit and push.
cat > push.json <<JSON
{"hook_event_name":"PreToolUse","tool_name":"Bash","cwd":"$PWD",
 "tool_input":{"command":"git commit -m 'Add firewall core' && git push origin main"}}
JSON
cat > switch.json <<JSON
{"hook_event_name":"PreToolUse","tool_name":"Bash","cwd":"$PWD",
 "tool_input":{"command":"gh auth switch --user Cyberhet"}}
JSON

step "cg session status | head -3"
step "contextguard-hook < push.json && echo '(no output = allowed)'"
step "gh auth switch --user kirtan-github"
step "jq -c .tool_input push.json"
step "contextguard-hook < push.json | jq ."
step "jq -c .tool_input switch.json"
step "contextguard-hook < switch.json | jq -r .hookSpecificOutput.permissionDecisionReason"
