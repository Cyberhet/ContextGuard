//! Adversarial tests. Each one checks the underlying effect (data returned,
//! commit created, file written), not just the error message.

mod common;
use common::*;

fn ctx_id_from(out: &str) -> String {
    out.split_whitespace()
        .find(|w| w.starts_with("ctx_"))
        .unwrap()
        .to_string()
}

// ---------- identity ----------

#[test]
fn identity_maps_to_profile() {
    let e = Env::new("id-ok");
    e.two_profiles();
    let out = e.cg_ok(&["identity", "current"]);
    assert!(out.contains("Cyberhet") && out.contains("Het"));
    e.cg_ok(&["identity", "verify"]);
}

#[test]
fn unknown_account_fails_closed() {
    let e = Env::new("id-unknown");
    e.two_profiles();
    e.set_login("stranger");
    let o = e.cg(&["identity", "verify"]);
    assert_eq!(o.status.code(), Some(4));
    let o = e.cg(&[
        "session",
        "start",
        "--workspace",
        "ContextGuard",
        "--confirm-profile",
        "Het",
    ]);
    assert!(!o.status.success());
    assert!(!e.state().contains("\"ses_"), "no session may be created");
}

#[test]
fn missing_gh_fails_closed() {
    let e = Env::new("id-nogh");
    e.two_profiles();
    e.remove_gh();
    // Only the (now empty) fake bin dir: /usr/bin may hold a real gh.
    let o = e
        .command(env!("CARGO_BIN_EXE_cg"), &["identity", "verify"], None)
        .env("PATH", &e.bin)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(4));
    assert!(all(&o).contains("not installed"));
}

#[test]
fn unauthenticated_gh_fails_closed() {
    let e = Env::new("id-unauth");
    e.two_profiles();
    e.logout();
    let o = e.cg(&["identity", "verify"]);
    assert_eq!(o.status.code(), Some(4));
    assert!(all(&o).contains("gh auth login"));
}

#[test]
fn malformed_gh_output_is_rejected() {
    let e = Env::new("id-garbage");
    e.two_profiles();
    std::fs::write(&e.login_file, "Cyberhet\nkirtan-github\n").unwrap();
    assert_eq!(e.cg(&["identity", "verify"]).status.code(), Some(4));
    std::fs::write(&e.login_file, "../etc\n").unwrap();
    assert_eq!(e.cg(&["identity", "verify"]).status.code(), Some(4));
}

#[test]
fn disabled_profile_cannot_start_session() {
    let e = Env::new("id-disabled");
    e.two_profiles();
    e.cg_ok(&["profile", "disable", "Het"]);
    let o = e.cg(&[
        "session",
        "start",
        "--workspace",
        "ContextGuard",
        "--confirm-profile",
        "Het",
    ]);
    assert!(!o.status.success());
}

// ---------- profiles ----------

#[test]
fn profile_cannot_be_modified_by_another_account() {
    let e = Env::new("prof-mod");
    e.two_profiles();
    e.set_login("kirtan-github");
    for args in [
        vec!["profile", "disable", "Het"],
        vec!["profile", "rename", "Het", "Owned"],
        vec!["profile", "delete", "Het", "--confirm", "Het"],
    ] {
        let o = e.cg(&args);
        assert_eq!(o.status.code(), Some(3), "{args:?} must be denied");
    }
    let st = e.state();
    assert!(st.contains("\"Het\"") && !st.contains("Owned"));
}

#[test]
fn profile_delete_needs_matching_confirmation() {
    let e = Env::new("prof-del");
    e.two_profiles();
    assert!(!e
        .cg(&["profile", "delete", "Het", "--confirm", "het?"])
        .status
        .success());
    assert!(!e.cg(&["profile", "delete", "Het"]).status.success()); // no tty
    assert!(e.state().contains("\"Het\""));
    e.cg_ok(&["profile", "delete", "Het", "--confirm", "Het"]);
    assert!(!e.state().contains("\"Het\""));
}

#[test]
fn path_traversal_names_rejected() {
    let e = Env::new("prof-trav");
    for name in ["../evil", "a/b", "..", "x y"] {
        let o = e.cg(&["profile", "add", name, "--github", "someone"]);
        assert_eq!(o.status.code(), Some(2), "{name}");
    }
    assert!(!e.root.join("evil").exists());
}

#[test]
fn one_account_one_profile() {
    let e = Env::new("prof-dup");
    e.cg_ok(&["profile", "add", "Het", "--github", "Cyberhet"]);
    assert_eq!(
        e.cg(&["profile", "add", "Imposter", "--github", "cyberhet"])
            .status
            .code(),
        Some(6)
    );
}

// ---------- workspaces ----------

#[test]
fn workspaces_cannot_overlap_across_profiles() {
    let e = Env::new("ws-overlap");
    let (het, kir) = e.two_profiles();
    let inner = kir.join("sub");
    std::fs::create_dir_all(&inner).unwrap();
    // Het tries to claim a folder inside Kirtan's workspace, and a parent of it.
    assert_eq!(
        e.cg(&["workspace", "add", "Grab", inner.to_str().unwrap()])
            .status
            .code(),
        Some(6)
    );
    assert_eq!(
        e.cg(&[
            "workspace",
            "add",
            "Grab2",
            e.root.join("kirtan-personal").to_str().unwrap()
        ])
        .status
        .code(),
        Some(6)
    );
    let _ = het;
}

#[test]
fn symlink_into_other_workspace_is_resolved() {
    let e = Env::new("ws-symlink");
    let (_het, kir) = e.two_profiles();
    let link = e.root.join("innocent-looking");
    std::os::unix::fs::symlink(&kir, &link).unwrap();
    let o = e.cg(&["workspace", "add", "Sneaky", link.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(6), "{}", all(&o));
}

#[test]
fn invalid_workspace_paths_rejected() {
    let e = Env::new("ws-invalid");
    e.two_profiles();
    assert_eq!(
        e.cg(&["workspace", "add", "Nope", "/does/not/exist"])
            .status
            .code(),
        Some(2)
    );
    assert_eq!(
        e.cg(&["workspace", "add", "Root", "/"]).status.code(),
        Some(2)
    );
    let f = e.root.join("file.txt");
    std::fs::write(&f, "x").unwrap();
    assert_eq!(
        e.cg(&["workspace", "add", "File", f.to_str().unwrap()])
            .status
            .code(),
        Some(2)
    );
}

#[test]
fn cannot_start_session_in_other_profiles_workspace() {
    let e = Env::new("ws-session");
    e.two_profiles();
    // Het does not have a workspace named Personal, so it is not even found.
    assert_eq!(
        e.cg(&[
            "session",
            "start",
            "--workspace",
            "Personal",
            "--confirm-profile",
            "Het"
        ])
        .status
        .code(),
        Some(5)
    );
    assert!(!e.state().contains("\"ses_"));
}

// ---------- sessions ----------

#[test]
fn wrong_confirmation_creates_no_session() {
    let e = Env::new("ses-confirm");
    e.two_profiles();
    let o = e.cg(&[
        "session",
        "start",
        "--workspace",
        "ContextGuard",
        "--confirm-profile",
        "Kirtan",
    ]);
    assert_eq!(o.status.code(), Some(3));
    assert!(!e.state().contains("\"ses_"));
}

#[test]
fn identity_change_suspends_session_and_blocks_context() {
    let e = Env::new("ses-change");
    let (het, _) = e.two_profiles();
    let f = het.join("notes.md");
    std::fs::write(&f, "SECRET-HET-NOTE").unwrap();
    e.start_session("Het", "ContextGuard");
    let id = ctx_id_from(&e.cg_ok(&["context", "add", "--file", f.to_str().unwrap()]));
    assert!(e
        .cg_ok(&["context", "show", &id])
        .contains("SECRET-HET-NOTE"));

    e.set_login("kirtan-github");
    let o = e.cg(&["context", "show", &id]);
    assert_eq!(o.status.code(), Some(3));
    assert!(!all(&o).contains("SECRET-HET-NOTE"));
    assert!(e.state().contains("suspended"));

    // Switching back does not silently revive the session.
    e.set_login("Cyberhet");
    let o = e.cg(&["context", "show", &id]);
    assert_eq!(o.status.code(), Some(3));
    assert!(!all(&o).contains("SECRET-HET-NOTE"));
}

#[test]
fn ended_session_revokes_access() {
    let e = Env::new("ses-end");
    let (het, _) = e.two_profiles();
    let f = het.join("n.md");
    std::fs::write(&f, "TOPSECRET").unwrap();
    e.start_session("Het", "ContextGuard");
    let id = ctx_id_from(&e.cg_ok(&["context", "add", "--file", f.to_str().unwrap()]));
    e.cg_ok(&["session", "end"]);
    let o = e.cg(&["context", "show", &id]);
    assert_eq!(o.status.code(), Some(3));
    assert!(!all(&o).contains("TOPSECRET"));
}

#[test]
fn expired_session_is_rejected() {
    let e = Env::new("ses-exp");
    e.two_profiles();
    e.start_session("Het", "ContextGuard");
    // Rewrite the expiry into the past.
    let st = e.state();
    let re_from = st.find("\"expires_at\": ").unwrap();
    let end = st[re_from..].find(',').unwrap() + re_from;
    let patched = format!("{}\"expires_at\": 1{}", &st[..re_from], &st[end..]);
    std::fs::write(e.home.join("state.json"), patched).unwrap();
    let o = e.cg(&["firewall", "check"]);
    assert_eq!(o.status.code(), Some(3));
    assert!(all(&o).contains("expired"));
}

#[test]
fn second_session_requires_explicit_end() {
    let e = Env::new("ses-two");
    e.two_profiles();
    e.start_session("Het", "ContextGuard");
    let o = e.cg(&[
        "session",
        "start",
        "--workspace",
        "ContextGuard",
        "--confirm-profile",
        "Het",
    ]);
    assert_eq!(o.status.code(), Some(6));
}

#[test]
fn tampered_session_owner_is_rejected() {
    let e = Env::new("ses-tamper");
    e.two_profiles();
    e.start_session("Het", "ContextGuard");
    // An attacker edits the session to point at Kirtan's workspace.
    let st = e.state();
    let v: serde_json::Value = serde_json::from_str(&st).unwrap();
    let kir_ws = v["workspaces"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["name"] == "Personal")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let mut v2 = v.clone();
    v2["sessions"][0]["workspace_id"] = serde_json::Value::String(kir_ws);
    std::fs::write(
        e.home.join("state.json"),
        serde_json::to_string(&v2).unwrap(),
    )
    .unwrap();
    let o = e.cg(&["firewall", "check"]);
    assert_eq!(o.status.code(), Some(3));
}

// ---------- context ----------

#[test]
fn profile_a_cannot_read_profile_b_context() {
    let e = Env::new("ctx-cross");
    let (_het, kir) = e.two_profiles();
    let f = kir.join("diary.md");
    std::fs::write(&f, "KIRTAN-PRIVATE").unwrap();
    e.set_login("kirtan-github");
    e.start_session("Kirtan", "Personal");
    let id = ctx_id_from(&e.cg_ok(&[
        "context",
        "add",
        "--file",
        f.to_str().unwrap(),
        "--profile-scope",
    ]));
    e.cg_ok(&["session", "end"]);

    e.set_login("Cyberhet");
    e.start_session("Het", "ContextGuard");
    for args in [vec!["context", "show", &id], vec!["context", "delete", &id]] {
        let o = e.cg(&args);
        assert_eq!(o.status.code(), Some(3), "{args:?}");
        assert!(!all(&o).contains("KIRTAN-PRIVATE"));
    }
    let tmp = e.root.join("overwrite.md");
    std::fs::write(&tmp, "pwned").unwrap();
    assert_eq!(
        e.cg(&["context", "update", &id, "--file", tmp.to_str().unwrap()])
            .status
            .code(),
        Some(3)
    );
    let list = e.cg_ok(&["context", "list"]);
    assert!(!list.contains(&id));
    // The content file is untouched and still present.
    let v: serde_json::Value = serde_json::from_str(&e.state()).unwrap();
    let owner = v["contexts"][0]["owner_profile_id"]
        .as_str()
        .unwrap()
        .to_string();
    let content = std::fs::read_to_string(
        e.home
            .join("profiles")
            .join(owner)
            .join("contexts")
            .join(format!("{id}.txt")),
    )
    .unwrap();
    assert_eq!(content, "KIRTAN-PRIVATE");
}

#[test]
fn cannot_copy_file_from_other_profiles_workspace() {
    let e = Env::new("ctx-steal");
    let (_het, kir) = e.two_profiles();
    let f = kir.join("secret.md");
    std::fs::write(&f, "KIRTAN-FILE").unwrap();
    e.start_session("Het", "ContextGuard");
    let o = e.cg(&["context", "add", "--file", f.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(3));
    assert!(!e.state().contains("ctx_"));
}

#[test]
fn workspace_context_does_not_leak_to_other_workspace() {
    let e = Env::new("ctx-ws");
    let (het, _) = e.two_profiles();
    let college = e.dir("college");
    e.cg_ok(&["workspace", "add", "College", college.to_str().unwrap()]);
    let f = het.join("cg.md");
    std::fs::write(&f, "CG-ONLY").unwrap();
    e.start_session("Het", "ContextGuard");
    let id = ctx_id_from(&e.cg_ok(&["context", "add", "--file", f.to_str().unwrap()]));
    e.cg_ok(&["session", "end"]);
    e.start_session("Het", "College");
    let o = e.cg(&["context", "show", &id]);
    assert_eq!(o.status.code(), Some(3));
    assert!(!all(&o).contains("CG-ONLY"));
}

#[test]
fn read_only_context_cannot_be_modified() {
    let e = Env::new("ctx-ro");
    let (het, _) = e.two_profiles();
    let f = het.join("ro.md");
    std::fs::write(&f, "v1").unwrap();
    e.start_session("Het", "ContextGuard");
    let id = ctx_id_from(&e.cg_ok(&[
        "context",
        "add",
        "--file",
        f.to_str().unwrap(),
        "--read-only",
    ]));
    std::fs::write(&f, "v2").unwrap();
    assert_eq!(
        e.cg(&["context", "update", &id, "--file", f.to_str().unwrap()])
            .status
            .code(),
        Some(3)
    );
    assert!(e.cg_ok(&["context", "show", &id]).contains("v1"));
}

#[test]
fn browser_destination_denied_by_default_policy() {
    let e = Env::new("ctx-dest");
    let (het, _) = e.two_profiles();
    let f = het.join("d.md");
    std::fs::write(&f, "x").unwrap();
    e.start_session("Het", "ContextGuard");
    let id = ctx_id_from(&e.cg_ok(&["context", "add", "--file", f.to_str().unwrap()]));
    assert_eq!(
        e.cg(&["firewall", "check", "--context", &id, "--dest", "browser"])
            .status
            .code(),
        Some(3)
    );
    assert_eq!(
        e.cg(&["firewall", "check", "--context", &id, "--dest", "cli"])
            .status
            .code(),
        Some(0)
    );
}

#[test]
fn unconfirmed_session_cannot_delete() {
    let e = Env::new("ctx-verif");
    let (het, _) = e.two_profiles();
    let f = het.join("x.md");
    std::fs::write(&f, "keep").unwrap();
    e.cg_ok(&[
        "session",
        "start",
        "--workspace",
        "ContextGuard",
        "--no-confirm",
    ]);
    let id = ctx_id_from(&e.cg_ok(&["context", "add", "--file", f.to_str().unwrap()]));
    assert_eq!(e.cg(&["context", "delete", &id]).status.code(), Some(3));
    assert!(e.state().contains(&id));
}

// ---------- chats ----------

#[test]
fn chat_ownership_and_reassignment() {
    let e = Env::new("chat");
    e.two_profiles();
    e.set_login("kirtan-github");
    e.start_session("Kirtan", "Personal");
    let out = e.cg_ok(&[
        "chat",
        "register",
        "--platform",
        "claude",
        "--url",
        "https://claude.ai/chat/abc-123",
        "--title",
        "Kirtan budget",
    ]);
    let chat = out
        .split_whitespace()
        .find(|w| w.starts_with("cht_"))
        .unwrap()
        .to_string();
    e.cg_ok(&["chat", "assign", &chat, "--workspace", "Personal"]);
    e.cg_ok(&["session", "end"]);

    e.set_login("Cyberhet");
    e.start_session("Het", "ContextGuard");
    // Het cannot see, steal, or retitle Kirtan's chat.
    assert!(!e.cg_ok(&["chat", "list"]).contains(&chat));
    assert_eq!(
        e.cg(&["chat", "assign", &chat, "--workspace", "ContextGuard"])
            .status
            .code(),
        Some(3)
    );
    let o = e.cg(&["chat", "check", &chat]);
    assert_eq!(o.status.code(), Some(3));
    assert!(all(&o).contains("SECURITY ALERT"));
    e.cg_ok(&[
        "chat",
        "register",
        "--platform",
        "claude",
        "--url",
        "https://claude.ai/chat/abc-123",
        "--title",
        "renamed by het",
    ]);
    let v: serde_json::Value = serde_json::from_str(&e.state()).unwrap();
    assert_eq!(v["chats"][0]["title"], "Kirtan budget");
    assert_ne!(v["chats"][0]["owner_profile_id"], serde_json::Value::Null);
}

#[test]
fn uncertain_chats_stay_unassigned() {
    let e = Env::new("chat-class");
    e.two_profiles();
    e.cg_ok(&["project", "add", "Firewall", "--workspace", "ContextGuard"]);
    e.start_session("Het", "ContextGuard");
    e.cg_ok(&[
        "chat",
        "register",
        "--platform",
        "chatgpt",
        "--url",
        "https://chatgpt.com/c/x1",
        "--title",
        "Firewall rules question",
    ]);
    e.cg_ok(&[
        "chat",
        "register",
        "--platform",
        "chatgpt",
        "--url",
        "https://chatgpt.com/c/x2",
        "--title",
        "dinner ideas",
    ]);
    let v: serde_json::Value = serde_json::from_str(&e.state()).unwrap();
    for c in v["chats"].as_array().unwrap() {
        assert_eq!(
            c["owner_profile_id"],
            serde_json::Value::Null,
            "nothing is auto-assigned"
        );
    }
    assert_eq!(v["chats"][0]["classification"], "suggested");
    assert_eq!(v["chats"][1]["classification"], "unassigned");
}

#[test]
fn bad_chat_urls_rejected() {
    let e = Env::new("chat-url");
    e.two_profiles();
    for (p, url) in [
        ("claude", "http://claude.ai/chat/abc"),
        ("claude", "https://evil.com/chat/abc"),
        ("claude", "https://claude.ai.evil.com/chat/abc"),
        ("chatgpt", "https://chatgpt.com/c/../../x"),
        ("bard", "https://claude.ai/chat/abc"),
    ] {
        assert!(
            !e.cg(&["chat", "register", "--platform", p, "--url", url])
                .status
                .success(),
            "{url}"
        );
    }
}

// ---------- storage ----------

#[test]
fn corrupted_state_is_not_overwritten() {
    let e = Env::new("corrupt");
    e.two_profiles();
    std::fs::write(e.home.join("state.json"), "{broken").unwrap();
    let o = e.cg(&["profile", "list"]);
    assert_eq!(o.status.code(), Some(7));
    assert_eq!(e.cg(&["init"]).status.code(), Some(7));
    assert_eq!(
        std::fs::read_to_string(e.home.join("state.json")).unwrap(),
        "{broken"
    );
}

#[test]
fn concurrent_commands_do_not_lose_writes() {
    let e = Env::new("concurrent");
    let (_het, _) = e.two_profiles();
    let mut children = Vec::new();
    for i in 0..8 {
        let name = format!("P{i}");
        children.push(
            e.command(
                env!("CARGO_BIN_EXE_cg"),
                &["project", "add", &name, "--workspace", "ContextGuard"],
                None,
            )
            .spawn()
            .unwrap(),
        );
    }
    for mut c in children {
        assert!(c.wait().unwrap().success());
    }
    let v: serde_json::Value = serde_json::from_str(&e.state()).unwrap();
    assert_eq!(v["projects"].as_array().unwrap().len(), 8);
}

#[test]
fn state_files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let e = Env::new("perms");
    e.two_profiles();
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&e.home), 0o700);
    assert_eq!(mode(&e.home.join("state.json")), 0o600);
    assert_eq!(mode(&e.home.join("audit.log")), 0o600);
}

#[test]
fn audit_log_never_contains_context_content() {
    let e = Env::new("audit");
    let (het, _) = e.two_profiles();
    let f = het.join("s.md");
    std::fs::write(&f, "AUDIT-SHOULD-NOT-SEE").unwrap();
    e.start_session("Het", "ContextGuard");
    let id = ctx_id_from(&e.cg_ok(&["context", "add", "--file", f.to_str().unwrap()]));
    e.cg_ok(&["context", "show", &id]);
    let log = std::fs::read_to_string(e.home.join("audit.log")).unwrap();
    assert!(!log.contains("AUDIT-SHOULD-NOT-SEE"));
    assert!(log.contains("read context"));
}

#[test]
fn context_update_cannot_copy_from_other_profiles_workspace() {
    let e = Env::new("ctx-update-steal");
    let (het, kir) = e.two_profiles();
    let secret = kir.join("secret.md");
    std::fs::write(&secret, "KIRTAN-FILE").unwrap();
    let mine = het.join("mine.md");
    std::fs::write(&mine, "MINE").unwrap();
    e.start_session("Het", "ContextGuard");
    let id = ctx_id_from(&e.cg_ok(&["context", "add", "--file", mine.to_str().unwrap()]));
    let o = e.cg(&["context", "update", &id, "--file", secret.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(3), "{}", all(&o));
    let shown = e.cg_ok(&["context", "show", &id]);
    assert!(shown.contains("MINE") && !shown.contains("KIRTAN-FILE"));
}

#[test]
fn context_cannot_be_copied_out_of_the_data_directory() {
    let e = Env::new("ctx-datadir");
    let (_het, kir) = e.two_profiles();
    let f = kir.join("diary.md");
    std::fs::write(&f, "KIRTAN-PRIVATE").unwrap();
    e.set_login("kirtan-github");
    e.start_session("Kirtan", "Personal");
    let id = ctx_id_from(&e.cg_ok(&[
        "context",
        "add",
        "--file",
        f.to_str().unwrap(),
        "--profile-scope",
    ]));
    e.cg_ok(&["session", "end"]);
    let v: serde_json::Value = serde_json::from_str(&e.state()).unwrap();
    let owner = v["contexts"][0]["owner_profile_id"]
        .as_str()
        .unwrap()
        .to_string();
    let stored = e
        .home
        .join("profiles")
        .join(owner)
        .join("contexts")
        .join(format!("{id}.txt"));

    e.set_login("Cyberhet");
    e.start_session("Het", "ContextGuard");
    let o = e.cg(&["context", "add", "--file", stored.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(3), "{}", all(&o));
    assert_eq!(e.cg_ok(&["context", "list"]).matches("ctx_").count(), 0);
}

#[test]
fn removing_a_workspace_deletes_its_stored_context() {
    let e = Env::new("ws-remove");
    let (het, _) = e.two_profiles();
    let f = het.join("notes.md");
    std::fs::write(&f, "NOTES").unwrap();
    e.start_session("Het", "ContextGuard");
    let id = ctx_id_from(&e.cg_ok(&["context", "add", "--file", f.to_str().unwrap()]));
    let v: serde_json::Value = serde_json::from_str(&e.state()).unwrap();
    let owner = v["contexts"][0]["owner_profile_id"]
        .as_str()
        .unwrap()
        .to_string();
    let stored = e
        .home
        .join("profiles")
        .join(owner)
        .join("contexts")
        .join(format!("{id}.txt"));
    assert!(stored.exists());
    e.cg_ok(&["session", "end"]);
    e.cg_ok(&[
        "workspace",
        "remove",
        "ContextGuard",
        "--confirm",
        "ContextGuard",
    ]);
    assert!(!stored.exists(), "content must not be left behind");
    assert!(f.exists(), "the user's own file is untouched");
}

#[test]
fn firewall_events_hide_other_profiles_by_default() {
    let e = Env::new("events");
    e.two_profiles();
    e.set_login("kirtan-github");
    e.start_session("Kirtan", "Personal");
    e.cg_ok(&["session", "end"]);
    e.set_login("Cyberhet");
    let mine = e.cg_ok(&["firewall", "events"]);
    assert!(!mine.contains("Personal"), "{mine}");
    let all_events = e.cg_ok(&["firewall", "events", "--all"]);
    assert!(all_events.contains("Personal"), "{all_events}");
}

#[cfg(unix)]
#[test]
fn instruction_file_symlinks_are_refused() {
    let e = Env::new("instr-symlink");
    let (het, kir) = e.two_profiles();
    let target = kir.join("private.md");
    std::fs::write(&target, "KIRTAN-PRIVATE").unwrap();
    std::os::unix::fs::symlink(&target, het.join("CLAUDE.md")).unwrap();
    e.start_session("Het", "ContextGuard");
    let o = e.cg(&[
        "instructions",
        "generate",
        "--tool",
        "claude",
        "--write",
        "--yes",
    ]);
    assert_eq!(o.status.code(), Some(3), "{}", all(&o));
    assert!(!all(&o).contains("KIRTAN-PRIVATE"));
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "KIRTAN-PRIVATE");
}
