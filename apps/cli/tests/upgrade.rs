//! Installs from before the rename from ContextGuard keep working.

mod common;
use common::*;

fn legacy_dir(e: &Env) -> std::path::PathBuf {
    if cfg!(target_os = "macos") {
        e.root.join("Library/Application Support/ContextGuard")
    } else {
        e.root.join("xdg/contextguard")
    }
}

fn cg_default_home(e: &Env, args: &[&str]) -> std::process::Output {
    e.command(env!("CARGO_BIN_EXE_cg"), args, None)
        .env_remove("CG_HOME")
        .env("XDG_DATA_HOME", e.root.join("xdg"))
        .output()
        .unwrap()
}

#[test]
fn old_data_directory_is_still_used() {
    let e = Env::new("upgrade-data");
    let legacy = legacy_dir(&e);
    std::fs::create_dir_all(legacy.parent().unwrap()).unwrap();
    // Data written by an old install, at the old default location.
    let o = e
        .command(env!("CARGO_BIN_EXE_cg"), &["init"], None)
        .env("CG_HOME", &legacy)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", all(&o));
    let o = e
        .command(
            env!("CARGO_BIN_EXE_cg"),
            &["profile", "add", "Het", "--github", "Cyberhet"],
            None,
        )
        .env("CG_HOME", &legacy)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", all(&o));

    let o = cg_default_home(&e, &["profile", "list"]);
    assert!(o.status.success(), "{}", all(&o));
    assert!(text(&o.stdout).contains("Cyberhet"), "{}", all(&o));
    assert!(!legacy
        .with_file_name(if cfg!(target_os = "macos") {
            "Crossguard"
        } else {
            "crossguard"
        })
        .exists());
}

#[test]
fn hooks_from_before_the_rename_are_replaced() {
    let e = Env::new("upgrade-hooks");
    let (het, _) = e.two_profiles();
    e.git_ok(&het, &["init", "-q"]);
    let hook = het.join(".git/hooks/pre-commit");
    std::fs::write(
        &hook,
        "#!/bin/sh\n# managed-by: contextguard\nexec cg git hook pre-commit \"$@\"\n",
    )
    .unwrap();
    let o = e.cg_in(&het, &["git", "install-hooks"]);
    assert!(o.status.success(), "{}", all(&o));
    assert!(std::fs::read_to_string(&hook)
        .unwrap()
        .contains("# managed-by: crossguard"));
}

#[test]
fn instruction_blocks_from_before_the_rename_are_replaced() {
    let e = Env::new("upgrade-instructions");
    let (het, _) = e.two_profiles();
    std::fs::write(
        het.join("CLAUDE.md"),
        "# Mine\n\n<!-- contextguard:begin (generated; edit outside these markers) -->\nold\n<!-- contextguard:end -->\n",
    )
    .unwrap();
    e.start_session("Het", "Crossguard");
    let o = e.cg(&[
        "instructions",
        "generate",
        "--tool",
        "claude",
        "--write",
        "--yes",
    ]);
    assert!(o.status.success(), "{}", all(&o));
    let now = std::fs::read_to_string(het.join("CLAUDE.md")).unwrap();
    assert!(now.starts_with("# Mine\n"), "{now}");
    assert!(!now.contains("contextguard:"), "{now}");
    assert_eq!(now.matches("crossguard:begin").count(), 1, "{now}");
}
