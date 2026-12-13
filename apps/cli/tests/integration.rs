//! End-to-end flows: instruction generator and the native messaging host.

mod common;
use common::*;
use std::io::{Read, Write};
use std::process::Stdio;

const EXT: &str = "abcdefghijklmnopabcdefghijklmnop";

#[test]
fn instructions_preview_then_write_preserving_user_content() {
    let e = Env::new("instr");
    let (het, _) = e.two_profiles();
    e.het_repo(&het);
    e.start_session("Het", "ContextGuard");
    let path = het.join("CLAUDE.md");
    std::fs::write(&path, "# My own notes\nKeep this.\n").unwrap();

    let preview = e.cg_ok(&["instructions", "generate", "--tool", "claude"]);
    assert!(preview.contains("+ Owner: Het"));
    assert!(preview.contains("Preview only"));
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "# My own notes\nKeep this.\n",
        "preview must not write"
    );

    // Without --yes and without a terminal, nothing is written.
    assert!(!e
        .cg(&["instructions", "generate", "--tool", "claude", "--write"])
        .status
        .success());
    e.cg_ok(&[
        "instructions",
        "generate",
        "--tool",
        "claude",
        "--write",
        "--yes",
    ]);
    let written = std::fs::read_to_string(&path).unwrap();
    assert!(written.starts_with("# My own notes\nKeep this.\n"));
    assert!(written.contains("GitHub identity: Cyberhet"));
    assert!(written.contains("Git author email: het@example.com"));

    // Regenerating is idempotent.
    assert!(e
        .cg_ok(&["instructions", "generate", "--tool", "claude"])
        .contains("up to date"));
}

#[test]
fn instructions_require_confirmed_session() {
    let e = Env::new("instr-unconf");
    let (het, _) = e.two_profiles();
    e.cg_ok(&[
        "session",
        "start",
        "--workspace",
        "ContextGuard",
        "--no-confirm",
    ]);
    assert_eq!(
        e.cg(&[
            "instructions",
            "generate",
            "--tool",
            "codex",
            "--write",
            "--yes"
        ])
        .status
        .code(),
        Some(3)
    );
    assert!(!het.join("AGENTS.md").exists());
}

fn native(e: &Env, origin: &str, messages: &[serde_json::Value]) -> Vec<serde_json::Value> {
    let mut raw = Vec::new();
    for m in messages {
        let b = serde_json::to_vec(m).unwrap();
        raw.extend((b.len() as u32).to_ne_bytes());
        raw.extend(b);
    }
    native_raw(e, origin, &raw)
}

fn native_raw(e: &Env, origin: &str, raw: &[u8]) -> Vec<serde_json::Value> {
    let mut c = e
        .command(env!("CARGO_BIN_EXE_cg"), &[origin], None)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    // The host may reject a message from its header and exit before reading the
    // rest, which closes the pipe. Callers still assert on the replies.
    if let Err(err) = c.stdin.take().unwrap().write_all(raw) {
        assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe, "{err}");
    }
    let mut out = Vec::new();
    c.stdout.take().unwrap().read_to_end(&mut out).unwrap();
    c.wait().unwrap();
    let mut replies = Vec::new();
    let mut s = out.as_slice();
    while s.len() >= 4 {
        let n = u32::from_ne_bytes(s[..4].try_into().unwrap()) as usize;
        replies.push(serde_json::from_slice(&s[4..4 + n]).unwrap());
        s = &s[4 + n..];
    }
    replies
}

fn origin() -> String {
    format!("chrome-extension://{EXT}/")
}

fn register_extension(e: &Env) {
    // `cg native install` writes into the browser config dir under $HOME (the temp root here).
    e.cg_ok(&["native", "install", "--extension-id", EXT]);
}

#[test]
fn native_host_rejects_unregistered_extension() {
    let e = Env::new("native-unreg");
    e.two_profiles();
    let r = native(
        &e,
        &origin(),
        &[serde_json::json!({"type": "status", "id": 1})],
    );
    assert_eq!(r[0]["ok"], false);
    assert_eq!(r[0]["denied"], true);
}

#[test]
fn native_host_rejects_malformed_and_oversized_messages() {
    let e = Env::new("native-bad");
    e.two_profiles();
    register_extension(&e);
    let r = native(
        &e,
        &origin(),
        &[
            serde_json::json!({"type": "status", "id": 1, "profile": "Kirtan"}),
            serde_json::json!({"type": "run_shell", "id": 2, "cmd": "rm -rf /"}),
            serde_json::json!(["not", "an", "object"]),
            serde_json::json!({"type": "observe_tab", "id": 3, "platform": "claude", "url": "file:///etc/passwd", "title": "x"}),
        ],
    );
    assert!(r.iter().all(|m| m["ok"] == false), "{r:?}");
    let mut big = (70_000u32).to_ne_bytes().to_vec();
    big.extend(vec![b'a'; 70_000]);
    let r = native_raw(&e, &origin(), &big);
    assert_eq!(r[0]["ok"], false);
    let r = native(
        &e,
        "chrome-extension://short/",
        &[serde_json::json!({"type": "status"})],
    );
    assert_eq!(r[0]["ok"], false);
}

#[test]
fn native_host_status_and_chat_flow() {
    let e = Env::new("native-flow");
    e.two_profiles();
    e.cg_ok(&["project", "add", "Firewall", "--workspace", "ContextGuard"]);
    register_extension(&e);

    // No session: status says unauthorized and reveals no names.
    let r = native(
        &e,
        &origin(),
        &[serde_json::json!({"type": "status", "id": 1})],
    );
    assert_eq!(r[0]["authorized"], false);
    assert_eq!(r[0]["profile"], serde_json::Value::Null);

    e.start_session("Het", "ContextGuard");
    let r = native(
        &e,
        &origin(),
        &[
            serde_json::json!({"type": "status", "id": 1}),
            serde_json::json!({"type": "observe_tab", "id": 2, "platform": "claude", "url": "https://claude.ai/chat/conv-1", "title": "Firewall design - Claude"}),
            serde_json::json!({"type": "list_workspaces", "id": 3}),
        ],
    );
    assert_eq!(r[0]["profile"], "Het");
    assert_eq!(r[0]["authorized"], true);
    assert_eq!(r[1]["chat"]["suggested_project"], "Firewall");
    assert_eq!(r[1]["chat"]["assigned"], false);
    let ws = r[2]["workspaces"].as_array().unwrap();
    assert_eq!(ws.len(), 1, "only Het's workspaces are listed");
    let chat_id = r[1]["chat_id"].as_str().unwrap().to_string();
    let ws_id = ws[0]["id"].as_str().unwrap().to_string();

    let r = native(
        &e,
        &origin(),
        &[
            serde_json::json!({"type": "assign_chat", "id": 4, "chat_id": chat_id, "workspace_id": ws_id}),
        ],
    );
    assert_eq!(r[0]["ok"], true, "{r:?}");

    // Kirtan cannot use the extension to grab Het's chat.
    e.cg_ok(&["session", "end"]);
    e.set_login("kirtan-github");
    e.start_session("Kirtan", "Personal");
    let v: serde_json::Value = serde_json::from_str(&e.state()).unwrap();
    let kir_ws = v["workspaces"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["name"] == "Personal")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let r = native(
        &e,
        &origin(),
        &[
            serde_json::json!({"type": "assign_chat", "id": 5, "chat_id": chat_id, "workspace_id": kir_ws}),
            serde_json::json!({"type": "observe_tab", "id": 6, "platform": "claude", "url": "https://claude.ai/chat/conv-1", "title": "x"}),
            serde_json::json!({"type": "list_chats", "id": 7}),
        ],
    );
    assert_eq!(r[0]["ok"], false);
    assert_eq!(r[0]["denied"], true);
    assert_eq!(r[1]["findings"][0]["level"], "block");
    assert_eq!(
        r[1]["chat"],
        serde_json::Value::Null,
        "details of Het's chat are not revealed"
    );
    assert!(r[2]["chats"].as_array().unwrap().is_empty());
    let v: serde_json::Value = serde_json::from_str(&e.state()).unwrap();
    assert_eq!(
        v["chats"][0]["workspace_id"],
        ws_id.as_str(),
        "ownership unchanged"
    );
}

#[test]
fn native_host_cannot_be_used_after_identity_change() {
    let e = Env::new("native-ident");
    e.two_profiles();
    register_extension(&e);
    e.start_session("Het", "ContextGuard");
    e.set_login("kirtan-github");
    let r = native(
        &e,
        &origin(),
        &[serde_json::json!({"type": "list_chats", "id": 1})],
    );
    assert_eq!(r[0]["ok"], false);
}

fn claude_hook(e: &Env, cwd: &std::path::Path, command: &str) -> (i32, String) {
    let input = serde_json::json!({
        "session_id": "s", "hook_event_name": "PreToolUse", "tool_name": "Bash",
        "tool_input": {"command": command}, "cwd": cwd,
    });
    let mut c = e
        .command(
            env!("CARGO_BIN_EXE_cg"),
            &["agent-hook", "claude-code"],
            Some(cwd),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin
        .take()
        .unwrap()
        .write_all(input.to_string().as_bytes())
        .unwrap();
    let o = c.wait_with_output().unwrap();
    (o.status.code().unwrap_or(-1), text(&o.stdout))
}

#[test]
fn claude_code_hook_blocks_wrong_identity_push() {
    let e = Env::new("claude-hook");
    let (het, _) = e.two_profiles();
    e.het_repo(&het);
    e.start_session("Het", "ContextGuard");

    let (code, out) = claude_hook(&e, &het, "ls && git status");
    assert_eq!(
        (code, out.as_str()),
        (0, ""),
        "unrelated commands get no decision"
    );
    let (code, out) = claude_hook(&e, &het, "git push origin main");
    assert_eq!(
        (code, out.as_str()),
        (0, ""),
        "correct identity gets no decision"
    );

    let (_, out) = claude_hook(&e, &het, "gh auth switch --user kirtan-github");
    assert!(
        out.contains("\"deny\""),
        "identity switching is denied: {out}"
    );

    e.set_login("kirtan-github");
    let (code, out) = claude_hook(&e, &het, "git add -A && git commit -m wip && git push");
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(v["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .contains("kirtan-github"));
}

#[test]
fn claude_code_hook_sees_through_shells_and_identity_overrides() {
    let e = Env::new("claude-hook-evasion");
    let (het, _) = e.two_profiles();
    e.het_repo(&het);
    e.start_session("Het", "ContextGuard");
    e.set_login("kirtan-github");
    for cmd in [
        "bash -c \"git push origin main\"",
        "nohup git push &",
        "/usr/bin/git push",
        "timeout 60 git -C . push",
    ] {
        let (_, out) = claude_hook(&e, &het, cmd);
        assert!(out.contains("\"deny\""), "{cmd}: {out}");
    }
    e.set_login("Cyberhet");
    for cmd in [
        "GH_TOKEN=ghp_x git push",
        "git -c credential.helper=store push",
        "git config core.sshCommand 'ssh -i other'",
        "ssh-add ~/.ssh/kirtan",
    ] {
        let (_, out) = claude_hook(&e, &het, cmd);
        assert!(out.contains("\"deny\""), "{cmd}: {out}");
    }
}

#[test]
fn claude_plugin_script_passes_decision_through() {
    let e = Env::new("claude-script");
    let (het, _) = e.two_profiles();
    e.het_repo(&het);
    e.start_session("Het", "ContextGuard");
    e.set_login("kirtan-github");
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../integrations/claude_code/contextguard/scripts/pre-bash.sh");
    let cg_dir = std::path::Path::new(env!("CARGO_BIN_EXE_cg"))
        .parent()
        .unwrap()
        .to_path_buf();
    let input =
        serde_json::json!({"tool_name": "Bash", "tool_input": {"command": "git push"}, "cwd": het});
    let mut c = e
        .command("sh", &[script.to_str().unwrap()], Some(&het))
        .env("PATH", format!("{}:{}", cg_dir.display(), e.path_var()))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin
        .take()
        .unwrap()
        .write_all(input.to_string().as_bytes())
        .unwrap();
    let o = c.wait_with_output().unwrap();
    assert_eq!(o.status.code(), Some(0));
    assert!(text(&o.stdout).contains("\"deny\""));

    // Without cg on PATH, git commands are blocked with exit 2.
    let mut c = e
        .command("sh", &[script.to_str().unwrap()], Some(&het))
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin
        .take()
        .unwrap()
        .write_all(input.to_string().as_bytes())
        .unwrap();
    assert_eq!(c.wait().unwrap().code(), Some(2));
}
