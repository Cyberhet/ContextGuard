//! Chrome Native Messaging host.
//!
//! Chrome starts `cg chrome-extension://<id>/` and exchanges messages framed as
//! a 4-byte native-endian length followed by UTF-8 JSON. The host:
//! - accepts only extension IDs registered with `cg native install`
//!   (Chrome also enforces `allowed_origins` in the host manifest);
//! - rejects messages over 64 KiB, malformed JSON, unknown types and unknown fields;
//! - never runs shell commands and never reads files on behalf of the extension;
//! - never trusts a profile or workspace name from the browser: the active
//!   session and the GitHub identity are determined here, and every protected
//!   request goes through the firewall.
//!
//! The full protocol is documented in docs/native-messaging.md.

use contextguard_core::audit::Level;
use contextguard_core::chats;
use contextguard_core::firewall::{
    self, AccessRequest, Decision, Destination, Environment, Operation, Resource,
};
use contextguard_core::identity::{GhCli, IdentityProvider, IdentityStatus};
use contextguard_core::model::State;
use contextguard_core::storage::Store;
use contextguard_core::{paths, time, CgError, Result};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::process::ExitCode;

pub const HOST_NAME: &str = "com.contextguard.host";
pub const MAX_MESSAGE: usize = 64 * 1024;

pub fn valid_extension_id(id: &str) -> bool {
    id.len() == 32 && id.chars().all(|c| ('a'..='p').contains(&c))
}

/// `chrome-extension://<id>/` -> `<id>` if well-formed.
pub fn origin_to_id(origin: &str) -> Option<&str> {
    let id = origin
        .strip_prefix("chrome-extension://")?
        .strip_suffix('/')?;
    valid_extension_id(id).then_some(id)
}

pub fn run(origin: &str) -> ExitCode {
    let mut stdin = std::io::stdin().lock();
    let mut stdout = std::io::stdout().lock();
    let Some(ext_id) = origin_to_id(origin) else {
        let _ = write_message(
            &mut stdout,
            &json!({"ok": false, "error": "invalid caller origin"}),
        );
        return ExitCode::from(3);
    };
    loop {
        let msg = match read_message(&mut stdin) {
            Ok(Some(m)) => m,
            Ok(None) => return ExitCode::SUCCESS, // Chrome closed the port
            Err(e) => {
                let _ = write_message(&mut stdout, &json!({"ok": false, "error": e.to_string()}));
                return ExitCode::from(2); // framing is broken; do not try to resync
            }
        };
        let reply = handle(ext_id, &msg);
        if write_message(&mut stdout, &reply).is_err() {
            return ExitCode::from(1);
        }
    }
}

pub fn read_message(r: &mut impl Read) -> Result<Option<Value>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let n = u32::from_ne_bytes(len) as usize;
    if n == 0 || n > MAX_MESSAGE {
        return Err(CgError::InvalidInput(format!(
            "message size {n} outside 1..={MAX_MESSAGE} bytes"
        )));
    }
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf)?;
    let v: Value = serde_json::from_slice(&buf)
        .map_err(|_| CgError::InvalidInput("message is not valid JSON".into()))?;
    Ok(Some(v))
}

pub fn write_message(w: &mut impl Write, v: &Value) -> Result<()> {
    let bytes = serde_json::to_vec(v).map_err(|e| CgError::Io(e.to_string()))?;
    w.write_all(&(bytes.len() as u32).to_ne_bytes())?;
    w.write_all(&bytes)?;
    w.flush()?;
    Ok(())
}

/// Validate the request shape: an object with exactly the allowed keys.
fn fields<'a>(msg: &'a Value, allowed: &[&str]) -> Result<&'a serde_json::Map<String, Value>> {
    let obj = msg
        .as_object()
        .ok_or_else(|| CgError::InvalidInput("message must be an object".into()))?;
    for k in obj.keys() {
        if k != "type" && k != "id" && !allowed.contains(&k.as_str()) {
            return Err(CgError::InvalidInput(format!("unexpected field {k:?}")));
        }
    }
    Ok(obj)
}

fn str_field<'a>(
    obj: &'a serde_json::Map<String, Value>,
    key: &str,
    max: usize,
) -> Result<&'a str> {
    let s = obj
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| CgError::InvalidInput(format!("missing string field {key:?}")))?;
    if s.len() > max {
        return Err(CgError::InvalidInput(format!("field {key:?} is too long")));
    }
    Ok(s)
}

fn opt_str_field<'a>(
    obj: &'a serde_json::Map<String, Value>,
    key: &str,
    max: usize,
) -> Result<Option<&'a str>> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(_) => str_field(obj, key, max).map(Some),
    }
}

pub fn handle(ext_id: &str, msg: &Value) -> Value {
    let req_id = msg.get("id").cloned().unwrap_or(Value::Null);
    let result = handle_inner(ext_id, msg);
    match result {
        Ok(mut v) => {
            if let Some(o) = v.as_object_mut() {
                o.insert("ok".into(), json!(true));
                o.insert("id".into(), req_id);
            }
            v
        }
        Err(e) => {
            json!({"ok": false, "id": req_id, "error": e.to_string(), "denied": matches!(e, CgError::Denied(_))})
        }
    }
}

fn handle_inner(ext_id: &str, msg: &Value) -> Result<Value> {
    if let Some(id) = msg.get("id") {
        if !(id.is_u64() || id.is_null()) {
            return Err(CgError::InvalidInput("id must be a number".into()));
        }
    }
    let kind = msg
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| CgError::InvalidInput("missing message type".into()))?;

    // Ask gh first: it can take a while and must not hold the state lock.
    let identity = GhCli.current();
    let (store, mut state) = Store::open_default()?;
    if !state.allowed_extension_ids.iter().any(|a| a == ext_id) {
        store.audit().record(
            Level::Block,
            "native_reject",
            None,
            None,
            &format!("unregistered extension {ext_id}"),
        )?;
        return Err(CgError::Denied(
            "this extension is not registered with ContextGuard (run `cg native install`)".into(),
        ));
    }
    let os_uid = paths::current_uid();
    let now = time::now();
    let env = Environment {
        identity: &identity,
        os_uid,
        now,
    };
    let sid = state.active_session_id.clone();

    match kind {
        "status" => {
            fields(msg, &[])?;
            Ok(status(&state, &env, sid.as_deref(), &identity))
        }
        "observe_tab" => {
            let obj = fields(msg, &["platform", "url", "title"])?;
            let platform = chats::parse_platform(str_field(obj, "platform", 16)?)?;
            let conv = chats::conversation_id(platform, str_field(obj, "url", 2048)?)?;
            let title = str_field(obj, "title", 1024)?;
            let observer = authorized_profile(&state, &env, sid.as_deref());
            let chat_id =
                chats::observe(&mut state, observer.as_deref(), platform, &conv, title, now)?;
            store.save(&state)?;
            let findings = chats::consistency(&state, sid.as_deref(), &chat_id);
            // Browsers fire several updates per navigation; log each conflict once per 10 minutes.
            let (recent, _) = store.audit().recent(100)?;
            for f in findings.iter().filter(|f| f.level == Level::Block) {
                let msg = format!("{chat_id}: {}", f.message);
                let dup = recent.iter().any(|e| {
                    e.kind == "context_mismatch"
                        && e.message == msg
                        && e.session_id.as_deref() == sid.as_deref()
                        && now.saturating_sub(e.ts) < 600
                });
                if !dup {
                    store.audit().record(
                        Level::Block,
                        "context_mismatch",
                        observer.as_deref(),
                        sid.as_deref(),
                        &msg,
                    )?;
                }
            }
            // Only describe the chat if the session may see it.
            let chat = if observer.is_some()
                && can(
                    &state,
                    &env,
                    sid.as_deref(),
                    Operation::ViewChat,
                    Resource::Chat(&chat_id),
                ) {
                state.chat(&chat_id).map(|c| chat_json(&state, c))
            } else {
                None
            };
            Ok(json!({"chat_id": chat_id, "chat": chat, "findings": findings}))
        }
        "list_chats" => {
            fields(msg, &[])?;
            require_session(&state, &env, sid.as_deref())?;
            let list: Vec<Value> = chats::visible(&state, &env, sid.as_deref())
                .into_iter()
                .map(|c| chat_json(&state, c))
                .collect();
            Ok(json!({"chats": list}))
        }
        "list_workspaces" => {
            fields(msg, &[])?;
            let pid = require_session(&state, &env, sid.as_deref())?;
            let ws: Vec<Value> = state
                .workspaces
                .iter()
                .filter(|w| w.owner_profile_id == pid)
                .map(|w| {
                    let projects: Vec<Value> = state
                        .projects
                        .iter()
                        .filter(|p| p.workspace_id == w.id)
                        .map(|p| json!({"id": p.id, "name": p.name}))
                        .collect();
                    json!({"id": w.id, "name": w.name, "projects": projects})
                })
                .collect();
            Ok(json!({"workspaces": ws}))
        }
        "assign_chat" => {
            let obj = fields(msg, &["chat_id", "workspace_id", "project_id"])?;
            let chat_id = str_field(obj, "chat_id", 64)?;
            let ws = str_field(obj, "workspace_id", 64)?;
            let proj = opt_str_field(obj, "project_id", 64)?;
            chats::assign(
                &store,
                &mut state,
                &env,
                sid.as_deref(),
                chats::Assignment {
                    chat_id,
                    workspace_id: ws,
                    project_id: proj,
                },
                Destination::Browser,
            )?;
            Ok(json!({"assigned": chat_id}))
        }
        "recent_events" => {
            fields(msg, &[])?;
            let pid = require_session(&state, &env, sid.as_deref())?;
            let (events, _) = store.audit().recent(200)?;
            let mine: Vec<Value> = events
                .into_iter()
                .filter(|e| e.profile_id.as_deref() == Some(pid.as_str()))
                .rev()
                .take(15)
                .map(|e| json!({"ts": time::rfc3339(e.ts), "level": e.level, "kind": e.kind, "message": e.message}))
                .collect();
            Ok(json!({"events": mine}))
        }
        other => Err(CgError::InvalidInput(format!(
            "unknown message type {other:?}"
        ))),
    }
}

fn can(state: &State, env: &Environment, sid: Option<&str>, op: Operation, res: Resource) -> bool {
    matches!(
        firewall::authorize(
            state,
            &AccessRequest {
                session_id: sid,
                operation: op,
                resource: res,
                destination: Destination::Browser
            },
            env
        ),
        Decision::Allow { .. }
    )
}

/// Profile id of the active session if it passes the firewall right now.
fn authorized_profile(state: &State, env: &Environment, sid: Option<&str>) -> Option<String> {
    let s = state.session(sid?)?;
    match firewall::authorize(
        state,
        &AccessRequest {
            session_id: sid,
            operation: Operation::UseWorkspace,
            resource: Resource::Workspace(&s.workspace_id),
            destination: Destination::Browser,
        },
        env,
    ) {
        Decision::Allow { profile_id, .. } => Some(profile_id),
        Decision::Deny { .. } => None,
    }
}

fn require_session(state: &State, env: &Environment, sid: Option<&str>) -> Result<String> {
    let s = sid
        .and_then(|s| state.session(s))
        .ok_or_else(|| CgError::Denied("no active session".into()))?;
    match firewall::authorize(
        state,
        &AccessRequest {
            session_id: sid,
            operation: Operation::UseWorkspace,
            resource: Resource::Workspace(&s.workspace_id),
            destination: Destination::Browser,
        },
        env,
    ) {
        Decision::Allow { profile_id, .. } => Ok(profile_id),
        Decision::Deny { reason, .. } => Err(CgError::Denied(reason)),
    }
}

fn chat_json(state: &State, c: &contextguard_core::model::Chat) -> Value {
    let name = |id: &Option<String>, f: &dyn Fn(&str) -> Option<String>| id.as_deref().and_then(f);
    json!({
        "id": c.id,
        "platform": c.platform.as_str(),
        "title": c.title,
        "classification": c.classification,
        "workspace": name(&c.workspace_id, &|w| state.workspace(w).map(|w| w.name.clone())),
        "workspace_id": c.workspace_id,
        "project": name(&c.project_id, &|p| state.project(p).map(|p| p.name.clone())),
        "suggested_project": name(&c.suggested_project_id, &|p| state.project(p).map(|p| p.name.clone())),
        "assigned": c.owner_profile_id.is_some(),
    })
}

fn status(state: &State, env: &Environment, sid: Option<&str>, identity: &IdentityStatus) -> Value {
    let session = sid.and_then(|s| state.session(s));
    let decision = session.map(|s| {
        firewall::authorize(
            state,
            &AccessRequest {
                session_id: sid,
                operation: Operation::UseWorkspace,
                resource: Resource::Workspace(&s.workspace_id),
                destination: Destination::Browser,
            },
            env,
        )
    });
    let (authorized, reason) = match &decision {
        Some(Decision::Allow { .. }) => (true, None),
        Some(Decision::Deny { reason, .. }) => (false, Some(reason.clone())),
        None => (false, Some("no active session".to_string())),
    };
    // Only reveal profile/workspace names when the session is authorized.
    let (profile, workspace, project, expected) = match (session, authorized) {
        (Some(s), true) => (
            state.profile(&s.profile_id).map(|p| p.name.clone()),
            state.workspace(&s.workspace_id).map(|w| w.name.clone()),
            s.project_id
                .as_deref()
                .and_then(|p| state.project(p))
                .map(|p| p.name.clone()),
            Some(s.github_login.clone()),
        ),
        _ => (None, None, None, None),
    };
    let git_policy = session
        .filter(|_| authorized)
        .and_then(|s| state.workspace(&s.workspace_id))
        .map(|w| w.git.is_some());
    json!({
        "identity": identity,
        "profile": profile,
        "workspace": workspace,
        "project": project,
        "expected_github": expected,
        "authorized": authorized,
        "reason": reason,
        "git_policy_configured": git_policy,
        "verification": session.filter(|_| authorized).map(|s| s.verification),
        "expires_at": session.filter(|_| authorized).map(|s| time::rfc3339(s.expires_at)),
    })
}

/// Write the host manifest for Chrome/Chromium and allow the extension ID.
pub fn install(extension_id: &str, browser: &str) -> Result<()> {
    if !valid_extension_id(extension_id) {
        return Err(CgError::InvalidInput(
            "extension IDs are 32 characters a-p (see chrome://extensions)".into(),
        ));
    }
    let home = paths::home_dir()?;
    let dir = match (browser, cfg!(target_os = "macos"), cfg!(target_os = "linux")) {
        ("chrome", true, _) => home.join("Library/Application Support/Google/Chrome/NativeMessagingHosts"),
        ("chromium", true, _) => home.join("Library/Application Support/Chromium/NativeMessagingHosts"),
        ("chrome", _, true) => home.join(".config/google-chrome/NativeMessagingHosts"),
        ("chromium", _, true) => home.join(".config/chromium/NativeMessagingHosts"),
        (b, _, _) if b != "chrome" && b != "chromium" => {
            return Err(CgError::InvalidInput("browser must be chrome or chromium".into()))
        }
        _ => {
            return Err(CgError::InvalidInput(
                "automatic native host registration is implemented for macOS and Linux only (Windows needs a registry key; see docs/native-messaging.md)".into(),
            ))
        }
    };
    let exe = std::fs::canonicalize(std::env::current_exe()?)?;
    let manifest = json!({
        "name": HOST_NAME,
        "description": "ContextGuard local authorization host",
        "path": exe,
        "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{extension_id}/")],
    });
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(format!("{HOST_NAME}.json"));
    contextguard_core::storage::write_private_atomic(
        &path,
        &serde_json::to_vec_pretty(&manifest).map_err(|e| CgError::Io(e.to_string()))?,
    )?;

    let (store, mut state) = Store::open_default()?;
    if !state
        .allowed_extension_ids
        .iter()
        .any(|e| e == extension_id)
    {
        state.allowed_extension_ids.push(extension_id.to_string());
        store.save(&state)?;
    }
    store.audit().record(
        Level::Info,
        "native_install",
        None,
        None,
        &format!("allowed extension {extension_id}"),
    )?;
    println!("Wrote {}", path.display());
    println!("Extension {extension_id} may now talk to ContextGuard. Reload the extension.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_validation() {
        let id = "abcdefghijklmnopabcdefghijklmnop";
        assert_eq!(origin_to_id(&format!("chrome-extension://{id}/")), Some(id));
        assert_eq!(origin_to_id("chrome-extension://xyz/"), None);
        assert_eq!(origin_to_id(&format!("https://{id}/")), None);
        assert_eq!(origin_to_id(&format!("chrome-extension://{id}")), None);
    }

    #[test]
    fn framing_roundtrip_and_limits() {
        let mut buf = Vec::new();
        write_message(&mut buf, &json!({"type": "status"})).unwrap();
        let v = read_message(&mut buf.as_slice()).unwrap().unwrap();
        assert_eq!(v["type"], "status");

        let mut big = (MAX_MESSAGE as u32 + 1).to_ne_bytes().to_vec();
        big.extend(vec![b' '; 16]);
        assert!(read_message(&mut big.as_slice()).is_err());

        let mut bad = 3u32.to_ne_bytes().to_vec();
        bad.extend(b"{{{");
        assert!(read_message(&mut bad.as_slice()).is_err());

        assert!(read_message(&mut [].as_slice()).unwrap().is_none());
    }

    #[test]
    fn unknown_fields_rejected() {
        let msg = json!({"type": "status", "profile": "Het"});
        assert!(fields(&msg, &[]).is_err());
    }
}
