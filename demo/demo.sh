#!/bin/sh
# Reproducible ContextGuard demo: a wrong-identity push gets blocked.
#
# Runs in a throwaway HOME with a SIMULATED GitHub CLI (demo/fake-gh), so it
# needs no GitHub login and changes nothing on your machine. With the real gh,
# the same flow uses `gh auth switch`.
#
#   cargo build --release && sh demo/demo.sh
set -e
REPO=$(cd "$(dirname "$0")/.." && pwd)
DEMO=${DEMO_DIR:-$(mktemp -d)}
export HOME="$DEMO" FAKE_GH_LOGIN_FILE="$DEMO/.demo/gh-login" GIT_CONFIG_NOSYSTEM=1
mkdir -p "$HOME/code/ContextGuard" "$DEMO/.demo/bin"
cp "$REPO/demo/fake-gh" "$DEMO/.demo/bin/gh"; chmod +x "$DEMO/.demo/bin/gh"
export PATH="$DEMO/.demo/bin:$REPO/target/release:$PATH"
echo Cyberhet > "$FAKE_GH_LOGIN_FILE"

step() { printf '\n\033[1;36m$\033[0m \033[1m%s\033[0m\n' "$*"; sleep "${DEMO_PAUSE:-0}"; sh -c "$*" 2>&1 || true; }

cd "$HOME/code/ContextGuard"
git init -q -b main
git config user.name Het; git config user.email het@example.com
git config credential.helper '!gh auth git-credential'
git remote add origin https://github.com/Cyberhet/ContextGuard.git

step "cg init"
step "cg profile add Het --github Cyberhet"
step "cg profile add Kirtan --github kirtan-github"
step "cg workspace add ContextGuard ~/code/ContextGuard"
step "cg workspace git ContextGuard --email het@example.com --remote github.com/Cyberhet/ContextGuard --branch main"
step "cg session start --workspace ContextGuard --confirm-profile Het"
step "cg git install-hooks"
echo "fn main() {}" > main.rs; git add main.rs
step "git commit -qm 'Add firewall core'"
step "gh auth switch --user kirtan-github"
step "cg guard -- git push origin main"
