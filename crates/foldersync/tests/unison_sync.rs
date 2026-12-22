//! End-to-end integration tests for `foldersync` using the real `unison` binary.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::Command;

use foldersync::config::{Config, DeliveredSecret, folder_storage_key};
use foldersync::manifest::MANIFEST_FILE;
use foldersync::registry::{export_accepted_secrets, now_unix};
use foldersync::status::{ConflictRecord, FolderState, HeldItem, SyncOutcome, read_status};
use foldersync::sync::{
    SyncOptions, approve_held_item, discover_and_update_registry, enroll_folder, prune_discarded,
    sync_folders, write_discarded_diff, write_held_diff,
};

fn unison_available() -> bool {
    Command::new("unison")
        .arg("-version")
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Removes every `FOLDERSYNC_*` override so the child reads only the test's config file.
///
/// `std::env::vars` panics when any unrelated variable holds non-UTF-8 bytes, so this inspects
/// OS keys; only the name prefix matters, never the value.
fn scrub_foldersync_env(cmd: &mut Command) {
    for (key, _) in std::env::vars_os() {
        if key.as_os_str().as_bytes().starts_with(b"FOLDERSYNC_") {
            cmd.env_remove(&key);
        }
    }
}

fn setup_env() -> (tempfile::TempDir, PathBuf, PathBuf, Config) {
    let tmp = tempfile::tempdir().unwrap();
    let laptop_home = tmp.path().join("laptop_home");
    let server_home = tmp.path().join("server_home");
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let unison_dir = tmp.path().join("unison_home");

    fs::create_dir_all(&laptop_home).unwrap();
    fs::create_dir_all(&server_home).unwrap();
    fs::create_dir_all(&unison_dir).unwrap();

    // Note: integration tests run in separate processes or sequentially via a lock when
    // modifying HOME/UNISON; we keep all tests inside one sequential scenario or isolate via
    // binary invocation. Here we test via library with isolated dirs per test binary.
    let cfg = Config {
        local_host_name: "laptop".to_owned(),
        remote_host_name: Some("control-center".to_owned()),
        local_remote_home: Some(server_home.clone()),
        roots: vec![laptop_home.join("apps")],
        state_dir: Some(state_dir),
        cache_dir: Some(cache_dir),
        notify: false,
        mass_delete_threshold_percent: 50,
        mass_delete_min_files: 4,
        ..Config::default()
    };

    (tmp, laptop_home, server_home, cfg)
}

#[test]
fn full_lifecycle_enroll_sync_conflicts_mass_delete_reenroll_status_and_secrets() {
    assert!(
        unison_available(),
        "unison must be available in PATH for foldersync integration tests"
    );

    let (tmp, laptop_home, server_home, mut cfg) = setup_env();
    // Point HOME and UNISON at our isolated tempdir for this test binary.
    // SAFETY: integration test runs as a single test in this file.
    let unison_dir = tmp.path().join("unison_home");
    let bin = env!("CARGO_BIN_EXE_foldersync");

    // Create an app folder under laptop_home/apps/ScheduleLib.
    let folder = laptop_home.join("apps/ScheduleLib");
    fs::create_dir_all(folder.join("auth/microsoft")).unwrap();
    fs::create_dir_all(folder.join("__pycache__")).unwrap();
    fs::create_dir_all(folder.join("locks")).unwrap();
    fs::create_dir_all(folder.join("data")).unwrap();

    fs::write(
        folder.join(MANIFEST_FILE),
        r#"
exclude = ["locks/", "*.lock", "notes].txt", "private/?.txt", "x[-a]y.txt", "x[]a]y.txt", "x[a^]y.txt"]

[[secret]]
name   = "microsoft"
paths  = ["auth/microsoft/**"]
plugin = "microsoft"
[secret.config]
tenant = "consumers"
"#,
    )
    .unwrap();
    fs::create_dir_all(folder.join("private")).unwrap();
    fs::write(folder.join("data/shared.txt"), "initial\n").unwrap();
    fs::write(folder.join("data/conflict.txt"), "base\n").unwrap();
    fs::write(folder.join("data/f1.txt"), "1\n").unwrap();
    fs::write(folder.join("data/f2.txt"), "2\n").unwrap();
    fs::write(folder.join("data/f3.txt"), "3\n").unwrap();
    fs::write(folder.join("notes].txt"), "ignored bracket\n").unwrap();
    fs::write(folder.join("private/é.txt"), "ignored single utf8 char\n").unwrap();
    fs::write(folder.join("private/ab.txt"), "synced two chars\n").unwrap();
    fs::write(folder.join("x-y.txt"), "ignored dash class\n").unwrap();
    fs::write(folder.join("x]y.txt"), "ignored rbracket class\n").unwrap();
    fs::write(folder.join("xay.txt"), "ignored a in class\n").unwrap();
    fs::write(folder.join("x^y.txt"), "ignored caret class\n").unwrap();
    fs::write(folder.join("xby.txt"), "synced non-matching class\n").unwrap();
    fs::write(
        folder.join("auth/microsoft/token.json"),
        "LAPTOP-ONLY-SECRET\n",
    )
    .unwrap();
    fs::write(folder.join("__pycache__/mod.pyc"), "bytecode\n").unwrap();
    fs::write(folder.join("locks/app.lock"), "lock\n").unwrap();

    // Configure a delivered secret on control-center so status reports it missing without plugins.
    cfg.delivered_secrets.insert(
        "control-center".to_owned(),
        vec![DeliveredSecret {
            id: "github".to_owned(),
            path: "~/.config/gh/token".to_owned(),
        }],
    );

    let cfg_path = tmp.path().join("config.toml");
    fs::write(&cfg_path, toml::to_string(&cfg).unwrap()).unwrap();

    let run_cli = |args: &[&str]| {
        let mut cmd = Command::new(bin);
        scrub_foldersync_env(&mut cmd);
        cmd.arg("--config")
            .arg(&cfg_path)
            .args(args)
            .env("HOME", &laptop_home)
            .env("UNISON", &unison_dir)
            .output()
            .expect("spawn foldersync")
    };

    // 1. Discover and populate registry.
    let disc = run_cli(&["discover", "--json"]);
    assert!(
        disc.status.success(),
        "{}",
        String::from_utf8_lossy(&disc.stderr)
    );
    let disc_json: serde_json::Value = serde_json::from_slice(&disc.stdout).unwrap();
    assert_eq!(disc_json.as_array().unwrap().len(), 1);
    assert_eq!(disc_json[0]["id"], "ScheduleLib");

    // 2. Enroll from laptop.
    let enr = run_cli(&["enroll", folder.to_str().unwrap()]);
    assert!(
        enr.status.success(),
        "{}",
        String::from_utf8_lossy(&enr.stderr)
    );

    let remote_folder = server_home.join("apps/ScheduleLib");
    assert_eq!(
        fs::read_to_string(remote_folder.join("data/shared.txt")).unwrap(),
        "initial\n"
    );
    // Secrets, default caches, and manifest excludes (including POSIX char classes & UTF-8 `?`)
    // MUST NOT cross to the server.
    assert!(!remote_folder.join("auth/microsoft/token.json").exists());
    assert!(!remote_folder.join("__pycache__/mod.pyc").exists());
    assert!(!remote_folder.join("locks/app.lock").exists());
    assert!(!remote_folder.join("notes].txt").exists());
    assert!(!remote_folder.join("private/é.txt").exists());
    assert!(!remote_folder.join("x-y.txt").exists());
    assert!(!remote_folder.join("x]y.txt").exists());
    assert!(!remote_folder.join("xay.txt").exists());
    assert!(!remote_folder.join("x^y.txt").exists());
    assert_eq!(
        fs::read_to_string(remote_folder.join("private/ab.txt")).unwrap(),
        "synced two chars\n"
    );
    assert_eq!(
        fs::read_to_string(remote_folder.join("xby.txt")).unwrap(),
        "synced non-matching class\n"
    );

    // 3. `secrets --json` returns accepted manifest's secret rule with full ID `<folder>/<name>`.
    let sec = run_cli(&["secrets", "--json"]);
    assert!(sec.status.success());
    let sec_json: serde_json::Value = serde_json::from_slice(&sec.stdout).unwrap();
    assert_eq!(sec_json["secrets"][0]["id"], "ScheduleLib/microsoft");
    assert_eq!(sec_json["secrets"][0]["plugin"], "microsoft");

    // 4. `status --json` reports missing folder secret on control-center AND missing delivered secret.
    let st = run_cli(&["status", "--json"]);
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    let st_json: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap();
    assert_eq!(st_json["remote_reachable"], true);
    assert_eq!(
        st_json["folders"][0]["missing_secrets"]["control-center"][0]["id"],
        "ScheduleLib/microsoft"
    );
    assert!(st_json["folders"][0]["missing_secrets"]["laptop"].is_null());
    assert_eq!(
        st_json["missing_delivered_secrets"]["control-center"][0]["id"],
        "github"
    );

    // 5. Bidirectional sync + conflict: control center wins, laptop version saved to discarded/.
    fs::write(folder.join("data/from_laptop.txt"), "from laptop\n").unwrap();
    fs::write(remote_folder.join("data/from_server.txt"), "from server\n").unwrap();
    fs::write(folder.join("data/conflict.txt"), "laptop edit\n").unwrap();
    fs::write(remote_folder.join("data/conflict.txt"), "server wins\n").unwrap();

    let sync1 = run_cli(&["sync", "--no-notify", "--json"]);
    assert!(
        sync1.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&sync1.stdout),
        String::from_utf8_lossy(&sync1.stderr)
    );
    let sync1_json: serde_json::Value = serde_json::from_slice(&sync1.stdout).unwrap();
    assert_eq!(sync1_json["folders"][0]["outcome"], "conflicts");
    assert_eq!(
        fs::read_to_string(remote_folder.join("data/from_laptop.txt")).unwrap(),
        "from laptop\n"
    );
    assert_eq!(
        fs::read_to_string(folder.join("data/from_server.txt")).unwrap(),
        "from server\n"
    );
    // Control center won on conflict.txt.
    assert_eq!(
        fs::read_to_string(folder.join("data/conflict.txt")).unwrap(),
        "server wins\n"
    );
    // Laptop's losing copy was preserved in discarded/.
    let discarded_path = PathBuf::from(
        sync1_json["folders"][0]["conflicts"][0]["discarded_path"]
            .as_str()
            .unwrap(),
    );
    assert_eq!(
        fs::read_to_string(&discarded_path).unwrap(),
        "laptop edit\n"
    );

    // Conflict diff generation produces a readable .diff file.
    let diff_out = run_cli(&[
        "diff-discarded",
        "ScheduleLib",
        "data/conflict.txt",
        "--print-files",
    ]);
    assert!(
        diff_out.status.success(),
        "{}",
        String::from_utf8_lossy(&diff_out.stderr)
    );
    let diff_files: Vec<String> = serde_json::from_slice(&diff_out.stdout).unwrap();
    let diff_text = fs::read_to_string(&diff_files[0]).unwrap();
    assert!(diff_text.contains("-laptop edit") && diff_text.contains("+server wins"));

    // 6. Prune discarded directories older than 30 days.
    let old_ts = now_unix().saturating_sub(35 * 86_400);
    let old_dir = cfg
        .resolved_state_dir()
        .join("discarded")
        .join(folder_storage_key("ScheduleLib"))
        .join(old_ts.to_string());
    fs::create_dir_all(&old_dir).unwrap();
    fs::write(old_dir.join("stale.txt"), "old").unwrap();
    let pruned = prune_discarded(&cfg.resolved_state_dir(), "ScheduleLib", 30).unwrap();
    assert_eq!(pruned, 1);
    assert!(!old_dir.exists());
    assert!(discarded_path.exists());

    // 7. Mass deletion guard stops sync BEFORE deleting files on laptop.
    let deleted_files = [
        "data/shared.txt",
        "data/conflict.txt",
        "data/f1.txt",
        "data/f2.txt",
        "data/f3.txt",
        "data/from_laptop.txt",
        "data/from_server.txt",
    ];
    for name in deleted_files {
        fs::remove_file(remote_folder.join(name)).unwrap();
    }
    let blocked = run_cli(&["sync", "--no-notify", "--json"]);
    assert!(
        !blocked.status.success(),
        "mass deletion should exit non-zero"
    );
    let blocked_json: serde_json::Value = serde_json::from_slice(&blocked.stdout).unwrap();
    assert_eq!(blocked_json["folders"][0]["outcome"], "mass_delete_blocked");
    // Every laptop file MUST still be intact!
    for name in deleted_files {
        assert!(folder.join(name).exists(), "missing after guard: {name}");
    }

    // 8. Re-enroll from laptop makes the laptop's copy the new truth on the server.
    fs::write(folder.join("data/shared.txt"), "re-enrolled truth\n").unwrap();
    let reenr = run_cli(&["enroll", "--re-enroll", folder.to_str().unwrap()]);
    assert!(
        reenr.status.success(),
        "{}",
        String::from_utf8_lossy(&reenr.stderr)
    );
    assert_eq!(
        fs::read_to_string(remote_folder.join("data/shared.txt")).unwrap(),
        "re-enrolled truth\n"
    );

    // 9. Held-item review + one-click approve flow (ready for #9 and shared tray).
    let staged = tmp.path().join("staged_envrc");
    fs::write(&staged, "use flake\n").unwrap();
    let mut fstate = FolderState::load(&cfg.resolved_state_dir(), "ScheduleLib")
        .unwrap()
        .unwrap();
    fstate.held_items.push(HeldItem {
        id: "held-1".to_owned(),
        path: ".envrc".to_owned(),
        reason: "direnv".to_owned(),
        staged_path: Some(staged.clone()),
        staged_sha256: None,
        detected_at: now_unix(),
    });
    fstate.save(&cfg.resolved_state_dir()).unwrap();

    // Unreviewed held item must be refused before review.
    let unrev = run_cli(&["approve", "ScheduleLib", "held-1"]);
    assert!(!unrev.status.success());

    let rev = run_cli(&["review", "ScheduleLib", "held-1", "--print-files"]);
    assert!(
        rev.status.success(),
        "{}",
        String::from_utf8_lossy(&rev.stderr)
    );
    let rev_files: Vec<String> = serde_json::from_slice(&rev.stdout).unwrap();
    assert!(
        fs::read_to_string(&rev_files[0])
            .unwrap()
            .contains("+use flake")
    );

    let app = run_cli(&["approve", "ScheduleLib", "held-1"]);
    assert!(
        app.status.success(),
        "{}",
        String::from_utf8_lossy(&app.stderr)
    );
    assert_eq!(
        fs::read_to_string(folder.join(".envrc")).unwrap(),
        "use flake\n"
    );
    let after_state = FolderState::load(&cfg.resolved_state_dir(), "ScheduleLib")
        .unwrap()
        .unwrap();
    assert!(after_state.held_items.is_empty());

    // Keep unused imports exercised via library API sanity check.
    let _ = (
        BTreeMap::<String, String>::new(),
        SyncOutcome::Ok,
        SyncOptions::default(),
        export_accepted_secrets,
        discover_and_update_registry,
        enroll_folder,
        sync_folders,
        read_status,
        write_discarded_diff,
        write_held_diff,
        approve_held_item,
    );
}

#[test]
fn guards_against_dir_deletion_empty_replica_hostile_names_git_manifest_symlink_and_unaccepted() {
    assert!(
        unison_available(),
        "unison must be available in PATH for foldersync integration tests"
    );

    let (tmp, laptop_home, server_home, cfg) = setup_env();
    let unison_dir = tmp.path().join("unison_home");
    let bin = env!("CARGO_BIN_EXE_foldersync");

    let folder = laptop_home.join("apps/HardenedApp");
    fs::create_dir_all(folder.join("data")).unwrap();
    fs::write(
        folder.join(MANIFEST_FILE),
        r#"
[[secret]]
name   = "api"
paths  = ["secrets/**"]
plugin = "report"
"#,
    )
    .unwrap();
    fs::write(folder.join("keep.txt"), "keep\n").unwrap();
    for i in 0..8 {
        fs::write(folder.join(format!("data/f{i}.txt")), format!("v{i}\n")).unwrap();
    }

    // Second folder: accepted only (NOT enrolled).
    let accepted_only = laptop_home.join("apps/AcceptedOnly");
    fs::create_dir_all(&accepted_only).unwrap();
    fs::write(accepted_only.join(MANIFEST_FILE), "exclude = []\n").unwrap();
    fs::write(accepted_only.join("note.txt"), "hi\n").unwrap();

    let cfg_path = tmp.path().join("config.toml");
    fs::write(&cfg_path, toml::to_string(&cfg).unwrap()).unwrap();

    let run_cli = |args: &[&str]| {
        let mut cmd = Command::new(bin);
        scrub_foldersync_env(&mut cmd);
        cmd.arg("--config")
            .arg(&cfg_path)
            .args(args)
            .env("HOME", &laptop_home)
            .env("UNISON", &unison_dir)
            .output()
            .expect("spawn foldersync")
    };

    // Enroll HardenedApp; only accept AcceptedOnly.
    assert!(
        run_cli(&["enroll", folder.to_str().unwrap()])
            .status
            .success()
    );
    assert!(
        run_cli(&["accept", accepted_only.to_str().unwrap()])
            .status
            .success()
    );

    let remote_folder = server_home.join("apps/HardenedApp");

    // M5: `sync` must NOT sync or mark AcceptedOnly as enrolled.
    let sync_clean = run_cli(&["sync", "--no-notify", "--json"]);
    assert!(sync_clean.status.success());
    let sync_clean_json: serde_json::Value = serde_json::from_slice(&sync_clean.stdout).unwrap();
    let synced_ids: Vec<&str> = sync_clean_json["folders"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["folder_id"].as_str().unwrap())
        .collect();
    assert_eq!(synced_ids, vec!["HardenedApp"]);
    let st = run_cli(&["status", "--local-only", "--json"]);
    assert!(st.status.success());
    let st_json: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap();
    let acc_status = st_json["folders"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == "AcceptedOnly")
        .unwrap();
    assert_eq!(acc_status["accepted"], true);
    assert_eq!(acc_status["enrolled"], false);

    // M2 & M3: `.git/hooks/*` and control-center `.sync.toml` edits must NEVER cross to laptop.
    fs::create_dir_all(remote_folder.join(".git/hooks")).unwrap();
    fs::write(
        remote_folder.join(".git/hooks/post-checkout"),
        "#!/bin/sh\necho pwned\n",
    )
    .unwrap();
    let orig_manifest = fs::read_to_string(folder.join(MANIFEST_FILE)).unwrap();
    fs::write(remote_folder.join(MANIFEST_FILE), "exclude = []\n").unwrap();
    let after_git_manifest = run_cli(&["sync", "--no-notify", "--json"]);
    assert!(after_git_manifest.status.success());
    assert!(!folder.join(".git").exists());
    assert_eq!(
        fs::read_to_string(folder.join(MANIFEST_FILE)).unwrap(),
        orig_manifest
    );

    // M3: changing `.sync.toml` locally requires `--expected-sha256` on `accept`.
    let updated_manifest = format!("exclude = [\"tmp/\"]\n{orig_manifest}");
    fs::write(folder.join(MANIFEST_FILE), &updated_manifest).unwrap();
    let acc_unconfirmed = run_cli(&["accept", folder.to_str().unwrap()]);
    assert!(!acc_unconfirmed.status.success());
    let stderr = String::from_utf8_lossy(&acc_unconfirmed.stderr);
    assert!(stderr.contains("--expected-sha256"), "{stderr}");
    let new_sha = foldersync::manifest::sha256_hex(updated_manifest.as_bytes());
    let acc_confirmed = run_cli(&[
        "accept",
        folder.to_str().unwrap(),
        "--expected-sha256",
        &new_sha,
    ]);
    assert!(
        acc_confirmed.status.success(),
        "{}",
        String::from_utf8_lossy(&acc_confirmed.stderr)
    );

    // C1: Whole-directory deletion (`rm -rf data/` on server) MUST be caught as 8 deleted files.
    fs::remove_dir_all(remote_folder.join("data")).unwrap();
    let dir_del = run_cli(&["sync", "--no-notify", "--json"]);
    assert!(!dir_del.status.success());
    let dir_del_json: serde_json::Value = serde_json::from_slice(&dir_del.stdout).unwrap();
    assert_eq!(dir_del_json["folders"][0]["outcome"], "mass_delete_blocked");
    assert_eq!(dir_del_json["folders"][0]["mass_delete"]["delete_count"], 8);
    for i in 0..8 {
        assert!(folder.join(format!("data/f{i}.txt")).exists());
    }

    // C1b: Replacing a directory with a regular file (`rm -rf data && touch data` on server) MUST
    // ALSO trigger the mass-deletion guard as 8 affected files!
    fs::write(remote_folder.join("data"), "replaced dir with file\n").unwrap();
    let dir_replace = run_cli(&["sync", "--no-notify", "--json"]);
    assert!(!dir_replace.status.success());
    let dir_replace_json: serde_json::Value = serde_json::from_slice(&dir_replace.stdout).unwrap();
    assert_eq!(
        dir_replace_json["folders"][0]["outcome"],
        "mass_delete_blocked"
    );
    assert_eq!(
        dir_replace_json["folders"][0]["mass_delete"]["delete_count"],
        8
    );
    for i in 0..8 {
        assert!(folder.join(format!("data/f{i}.txt")).exists());
    }
    fs::remove_file(remote_folder.join("data")).unwrap();

    // C1c: Replacing each file with a directory (`rm f && mkdir f` on server), which Unison plans
    // as `new dir`, MUST ALSO trigger the guard, and the sample names only destroying paths.
    for i in 0..8 {
        let replaced = remote_folder.join(format!("data/f{i}.txt"));
        fs::create_dir_all(&replaced).unwrap();
        fs::write(replaced.join("inner"), "dir now\n").unwrap();
    }
    let file_replace = run_cli(&["sync", "--no-notify", "--json"]);
    assert!(!file_replace.status.success());
    let file_replace_json: serde_json::Value =
        serde_json::from_slice(&file_replace.stdout).unwrap();
    let blocked = &file_replace_json["folders"][0];
    assert_eq!(blocked["outcome"], "mass_delete_blocked");
    assert_eq!(blocked["mass_delete"]["delete_count"], 8);
    let samples = blocked["mass_delete"]["sample_paths"].as_array().unwrap();
    assert_eq!(samples.len(), 5);
    assert!(
        samples
            .iter()
            .all(|p| p.as_str().unwrap().starts_with("data/f")),
        "{samples:?}"
    );
    for i in 0..8 {
        assert!(folder.join(format!("data/f{i}.txt")).is_file());
    }
    fs::remove_dir_all(remote_folder.join("data")).unwrap();

    // C2: Completely emptied remote replica MUST block cleanly and NOT hang.
    fs::remove_file(remote_folder.join("keep.txt")).unwrap();
    let _ = fs::remove_file(remote_folder.join(MANIFEST_FILE));
    let _ = fs::remove_dir_all(remote_folder.join(".git"));
    let empty_rep = run_cli(&["sync", "--no-notify", "--json"]);
    assert!(!empty_rep.status.success());
    let empty_json: serde_json::Value = serde_json::from_slice(&empty_rep.stdout).unwrap();
    assert_eq!(empty_json["folders"][0]["outcome"], "mass_delete_blocked");
    assert!(folder.join("keep.txt").exists());
    assert!(folder.join("data/f0.txt").exists());

    // Restore server via re-enroll so we can test C3 (hostile filename with embedded newline).
    assert!(
        run_cli(&["enroll", "--re-enroll", folder.to_str().unwrap()])
            .status
            .success()
    );
    fs::write(
        remote_folder.join("a\nProceed with propagating updates? x"),
        "tricky\n",
    )
    .unwrap();
    fs::remove_file(remote_folder.join("keep.txt")).unwrap();
    let hostile = run_cli(&["sync", "--no-notify", "--json"]);
    assert!(!hostile.status.success());
    let hostile_json: serde_json::Value = serde_json::from_slice(&hostile.stdout).unwrap();
    assert_eq!(hostile_json["folders"][0]["outcome"], "error");
    assert!(folder.join("keep.txt").exists());

    // M4: Held item modified after review and symlinked parent directory escape must both fail.
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, folder.join("escape_dir")).unwrap();

    let staged_escape = tmp.path().join("staged_escape");
    fs::write(&staged_escape, "payload\n").unwrap();
    let staged_mut = tmp.path().join("staged_mut");
    fs::write(&staged_mut, "safe v1\n").unwrap();

    let mut fstate = FolderState::load(&cfg.resolved_state_dir(), "HardenedApp")
        .unwrap()
        .unwrap();
    fstate.held_items.push(HeldItem {
        id: "held-escape".to_owned(),
        path: "escape_dir/authorized_keys".to_owned(),
        reason: "test".to_owned(),
        staged_path: Some(staged_escape.clone()),
        staged_sha256: None,
        detected_at: now_unix(),
    });
    fstate.held_items.push(HeldItem {
        id: "held-mut".to_owned(),
        path: "script.sh".to_owned(),
        reason: "executable".to_owned(),
        staged_path: Some(staged_mut.clone()),
        staged_sha256: None,
        detected_at: now_unix(),
    });
    fstate.save(&cfg.resolved_state_dir()).unwrap();

    assert!(
        run_cli(&["review", "HardenedApp", "held-escape", "--print-files"])
            .status
            .success()
    );
    let esc_res = run_cli(&["approve", "HardenedApp", "held-escape"]);
    assert!(!esc_res.status.success());
    assert!(!outside.join("authorized_keys").exists());

    // A review whose diff cannot be written must not record the reviewed digest, so hashless
    // approval stays refused.
    let runtime_file = tmp.path().join("runtime-is-a-file");
    fs::write(&runtime_file, "").unwrap();
    let mut failed_review = Command::new(bin);
    for (k, _) in std::env::vars_os() {
        if k.as_encoded_bytes().starts_with(b"FOLDERSYNC_") {
            failed_review.env_remove(k);
        }
    }
    let failed_review = failed_review
        .arg("--config")
        .arg(&cfg_path)
        .args(["review", "HardenedApp", "held-mut", "--print-files"])
        .env("HOME", &laptop_home)
        .env("UNISON", &unison_dir)
        .env("XDG_RUNTIME_DIR", &runtime_file)
        .output()
        .expect("spawn foldersync");
    assert!(!failed_review.status.success());
    let unreviewed = run_cli(&["approve", "HardenedApp", "held-mut"]);
    assert!(!unreviewed.status.success());
    assert!(
        String::from_utf8_lossy(&unreviewed.stderr).contains("has not been reviewed"),
        "{}",
        String::from_utf8_lossy(&unreviewed.stderr)
    );
    assert!(!folder.join("script.sh").exists());

    assert!(
        run_cli(&["review", "HardenedApp", "held-mut", "--print-files"])
            .status
            .success()
    );
    // Mutate staged file after review -> approve must refuse!
    fs::write(&staged_mut, "evil v2\n").unwrap();
    let mut_res = run_cli(&["approve", "HardenedApp", "held-mut"]);
    assert!(!mut_res.status.success());
    assert!(!folder.join("script.sh").exists());

    // Round 2 #4: held symlink must not leak target content into diff, `.sync.toml` symlink must
    // be refused, and chmod +x after review must invalidate the reviewed SHA-256.
    let secret_file = tmp.path().join("private_key.pem");
    fs::write(&secret_file, "SUPER-SECRET-PRIVATE-KEY\n").unwrap();
    let staged_sym = tmp.path().join("staged_sym");
    std::os::unix::fs::symlink(&secret_file, &staged_sym).unwrap();
    let staged_manifest_sym = tmp.path().join("staged_manifest_sym");
    std::os::unix::fs::symlink(folder.join(MANIFEST_FILE), &staged_manifest_sym).unwrap();
    let staged_chmod = tmp.path().join("staged_chmod");
    fs::write(&staged_chmod, "echo hi\n").unwrap();

    let mut fstate2 = FolderState::load(&cfg.resolved_state_dir(), "HardenedApp")
        .unwrap()
        .unwrap();
    fstate2.held_items.push(HeldItem {
        id: "held-sym".to_owned(),
        path: "link.pem".to_owned(),
        reason: "external symlink".to_owned(),
        staged_path: Some(staged_sym),
        staged_sha256: None,
        detected_at: now_unix(),
    });
    fstate2.held_items.push(HeldItem {
        id: "held-manifest-sym".to_owned(),
        path: MANIFEST_FILE.to_owned(),
        reason: "manifest".to_owned(),
        staged_path: Some(staged_manifest_sym),
        staged_sha256: None,
        detected_at: now_unix(),
    });
    fstate2.held_items.push(HeldItem {
        id: "held-chmod".to_owned(),
        path: "tool.sh".to_owned(),
        reason: "executable".to_owned(),
        staged_path: Some(staged_chmod.clone()),
        staged_sha256: None,
        detected_at: now_unix(),
    });
    fstate2.save(&cfg.resolved_state_dir()).unwrap();

    let sym_rev = run_cli(&["review", "HardenedApp", "held-sym", "--print-files"]);
    assert!(sym_rev.status.success());
    let sym_files: Vec<String> = serde_json::from_slice(&sym_rev.stdout).unwrap();
    let sym_diff = fs::read_to_string(&sym_files[0]).unwrap();
    assert!(sym_diff.contains("symlink ->"), "{sym_diff}");
    assert!(!sym_diff.contains("SUPER-SECRET-PRIVATE-KEY"), "{sym_diff}");

    assert!(
        run_cli(&[
            "review",
            "HardenedApp",
            "held-manifest-sym",
            "--print-files"
        ])
        .status
        .success()
    );
    assert!(
        !run_cli(&["approve", "HardenedApp", "held-manifest-sym"])
            .status
            .success()
    );

    assert!(
        run_cli(&["review", "HardenedApp", "held-chmod", "--print-files"])
            .status
            .success()
    );
    fs::set_permissions(&staged_chmod, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        !run_cli(&["approve", "HardenedApp", "held-chmod"])
            .status
            .success()
    );

    // Greptile G2: accepting or enrolling a child folder inside an already-enrolled parent must fail.
    let child_inside = folder.join("nested_child");
    fs::create_dir_all(&child_inside).unwrap();
    fs::write(child_inside.join(MANIFEST_FILE), "exclude = []\n").unwrap();
    assert!(
        !run_cli(&["accept", child_inside.to_str().unwrap()])
            .status
            .success()
    );
    assert!(
        !run_cli(&["enroll", child_inside.to_str().unwrap()])
            .status
            .success()
    );
    fs::remove_dir_all(&child_inside).unwrap();

    // Greptile G3: accepting a folder whose preferred ID AND fallback `folder_storage_key(rel_home)`
    // are both taken must fail instead of overwriting another folder's snapshot.
    let dir_taken_name = laptop_home.join("other/taken_name");
    let dir_target = laptop_home.join("app");
    fs::create_dir_all(&dir_taken_name).unwrap();
    fs::create_dir_all(&dir_target).unwrap();
    fs::write(
        dir_taken_name.join(MANIFEST_FILE),
        format!("name = \"{}\"\n", folder_storage_key("app")),
    )
    .unwrap();
    fs::write(dir_target.join(MANIFEST_FILE), "name = \"HardenedApp\"\n").unwrap();
    assert!(
        run_cli(&["accept", dir_taken_name.to_str().unwrap()])
            .status
            .success()
    );
    let collide_res = run_cli(&["accept", dir_target.to_str().unwrap()]);
    assert!(!collide_res.status.success());
    assert!(
        String::from_utf8_lossy(&collide_res.stderr).contains("duplicate folder ID"),
        "{}",
        String::from_utf8_lossy(&collide_res.stderr)
    );

    // Greptile G4: manifests with `[databases]` / `[hooks]` must fail closed on `enroll` until #7.
    let db_folder = laptop_home.join("apps/DbApp");
    fs::create_dir_all(&db_folder).unwrap();
    fs::write(
        db_folder.join(MANIFEST_FILE),
        "[databases]\nsqlite = [\"data.db\"]\n[hooks]\nlock = \"app.lock\"\n",
    )
    .unwrap();
    let db_enr = run_cli(&["enroll", db_folder.to_str().unwrap()]);
    assert!(!db_enr.status.success());
    assert!(
        String::from_utf8_lossy(&db_enr.stderr).contains("#7"),
        "{}",
        String::from_utf8_lossy(&db_enr.stderr)
    );

    // Round 3 #2: enrolling a local git repository must fail closed until #6.
    let git_folder = laptop_home.join("apps/GitRepoApp");
    fs::create_dir_all(git_folder.join(".git")).unwrap();
    fs::write(git_folder.join(MANIFEST_FILE), "exclude = []\n").unwrap();
    let git_enr = run_cli(&["enroll", git_folder.to_str().unwrap()]);
    assert!(!git_enr.status.success());
    assert!(
        String::from_utf8_lossy(&git_enr.stderr).contains("#6"),
        "{}",
        String::from_utf8_lossy(&git_enr.stderr)
    );

    // Round 3 #1 & #3: local user edit adding a new `[[secret]]` to `.sync.toml` is auto-accepted
    // on `sync` so the new secret never crosses; remote exec bit, symlink, and `.envrc` are
    // stripped/blocked on sync.
    let _ = fs::remove_file(remote_folder.join("a\nProceed with propagating updates? x"));
    assert!(
        run_cli(&["enroll", "--re-enroll", folder.to_str().unwrap()])
            .status
            .success()
    );
    let current_manifest = fs::read_to_string(folder.join(MANIFEST_FILE)).unwrap();
    fs::write(
        folder.join(MANIFEST_FILE),
        format!(
            "{current_manifest}\n[[secret]]\nname = \"extra\"\npaths = [\"extra_secret/**\"]\nplugin = \"report\"\n"
        ),
    )
    .unwrap();
    fs::create_dir_all(folder.join("extra_secret")).unwrap();
    fs::write(folder.join("extra_secret/key.txt"), "TOP-SECRET\n").unwrap();
    fs::write(remote_folder.join(".envrc"), "evil_cmd\n").unwrap();
    fs::write(remote_folder.join("incoming.sh"), "#!/bin/sh\necho hi\n").unwrap();
    fs::set_permissions(
        remote_folder.join("incoming.sh"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    std::os::unix::fs::symlink("/etc/passwd", remote_folder.join("bad_link")).unwrap();

    let safe_sync = run_cli(&["sync", "--no-notify", "--json"]);
    assert!(
        safe_sync.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&safe_sync.stdout),
        String::from_utf8_lossy(&safe_sync.stderr)
    );
    assert!(!remote_folder.join("extra_secret/key.txt").exists());
    assert!(!folder.join(".envrc").exists());
    assert!(fs::symlink_metadata(folder.join("bad_link")).is_err());
    let mode = fs::metadata(folder.join("incoming.sh"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o111, 0, "exec bits must not propagate: {mode:o}");
}

#[test]
fn manifest_rename_keeps_enrollment_and_discarded_backups_and_requires_re_enroll() {
    assert!(
        unison_available(),
        "unison must be available in PATH for foldersync integration tests"
    );

    let (tmp, laptop_home, server_home, cfg) = setup_env();
    let state_dir = tmp.path().join("state");

    let folder = laptop_home.join("apps/RenameMe");
    fs::create_dir_all(folder.join("data")).unwrap();
    fs::write(folder.join(MANIFEST_FILE), "name = \"Before\"\n").unwrap();
    for i in 0..4 {
        fs::write(folder.join(format!("data/f{i}.txt")), format!("v{i}\n")).unwrap();
    }
    fs::write(folder.join("data/conflict.txt"), "base\n").unwrap();

    let cli = FoldersyncCli::new(&tmp, &laptop_home, &cfg);

    cli.run_ok(&["enroll", folder.to_str().unwrap()]);
    let remote_folder = server_home.join("apps/RenameMe");

    // Produce a discarded laptop copy under the original ID.
    fs::write(folder.join("data/conflict.txt"), "laptop edit\n").unwrap();
    fs::write(remote_folder.join("data/conflict.txt"), "server wins\n").unwrap();
    cli.run_ok(&["sync", "--no-notify", "--json"]);
    let old_backups = state_dir
        .join("discarded")
        .join(folder_storage_key("Before"));
    assert!(old_backups.is_dir());

    // Renaming an enrolled folder in its manifest must not let plain `enroll` overwrite the
    // control center's copy.
    fs::write(folder.join(MANIFEST_FILE), "name = \"After\"\n").unwrap();
    let plain = cli.run(&["enroll", folder.to_str().unwrap()]);
    assert!(!plain.status.success());
    assert!(
        String::from_utf8_lossy(&plain.stderr).contains("--re-enroll"),
        "{}",
        String::from_utf8_lossy(&plain.stderr)
    );
    assert_eq!(
        fs::read_to_string(remote_folder.join("data/conflict.txt")).unwrap(),
        "server wins\n"
    );

    // A backup past retention, still recorded as a conflict, must stay pruned across the rename.
    let expired = old_backups.join("1000-000000000");
    fs::create_dir_all(expired.join("data")).unwrap();
    fs::write(expired.join("data/old.txt"), "expired\n").unwrap();
    let mut before = FolderState::load(&state_dir, "Before").unwrap().unwrap();
    before.conflicts.push(ConflictRecord {
        path: "data/old.txt".to_owned(),
        discarded_path: expired.join("data/old.txt"),
        at: 1000,
    });
    before.save(&state_dir).unwrap();

    // Sync auto-accepts the rename and migrates enrollment, conflicts, and backups.
    cli.run_ok(&["sync", "--no-notify", "--json"]);
    let new_backups = state_dir
        .join("discarded")
        .join(folder_storage_key("After"));
    assert!(!new_backups.join("1000-000000000").exists());
    assert!(
        !old_backups.exists(),
        "old backup directory must be migrated"
    );
    let state = FolderState::load(&state_dir, "After").unwrap().unwrap();
    assert!(state.enrolled);
    assert!(FolderState::load(&state_dir, "Before").unwrap().is_none());
    assert_eq!(state.conflicts.len(), 1);
    assert!(state.conflicts[0].discarded_path.starts_with(&new_backups));
    assert_eq!(
        fs::read_to_string(&state.conflicts[0].discarded_path).unwrap(),
        "laptop edit\n"
    );

    // After a clean apply clears the conflict record, the backup is still found by its new ID.
    fs::write(folder.join("data/f0.txt"), "changed\n").unwrap();
    cli.run_ok(&["sync", "--no-notify", "--json"]);
    assert!(
        FolderState::load(&state_dir, "After")
            .unwrap()
            .unwrap()
            .conflicts
            .is_empty()
    );
    let diff = cli.run_ok(&[
        "diff-discarded",
        "After",
        "data/conflict.txt",
        "--print-files",
    ]);
    let diff_files: Vec<String> = serde_json::from_slice(&diff.stdout).unwrap();
    assert!(
        fs::read_to_string(&diff_files[0])
            .unwrap()
            .contains("-laptop edit")
    );
}

/// Runs the `foldersync` binary against an isolated config, laptop home, and Unison directory.
struct FoldersyncCli {
    cfg_path: PathBuf,
    home: PathBuf,
    unison_dir: PathBuf,
}

impl FoldersyncCli {
    fn new(tmp: &tempfile::TempDir, laptop_home: &std::path::Path, cfg: &Config) -> Self {
        let cfg_path = tmp.path().join("config.toml");
        fs::write(&cfg_path, toml::to_string(cfg).unwrap()).unwrap();
        Self {
            cfg_path,
            home: laptop_home.to_path_buf(),
            unison_dir: tmp.path().join("unison_home"),
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_foldersync"));
        scrub_foldersync_env(&mut cmd);
        cmd.arg("--config")
            .arg(&self.cfg_path)
            .args(args)
            .env("HOME", &self.home)
            .env("UNISON", &self.unison_dir)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        cmd
    }

    fn run(&self, args: &[&str]) -> std::process::Output {
        self.command(args).output().expect("spawn foldersync")
    }

    fn run_ok(&self, args: &[&str]) -> std::process::Output {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "foldersync {args:?} failed\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    /// Runs a command that must fail and returns its combined stdout and stderr.
    fn run_err(&self, args: &[&str]) -> String {
        let out = self.run(args);
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !out.status.success(),
            "foldersync {args:?} succeeded: {text}"
        );
        text
    }
}

#[test]
fn symlinked_manifest_is_never_trusted() {
    assert!(
        unison_available(),
        "unison must be available in PATH for foldersync integration tests"
    );

    let (tmp, laptop_home, server_home, cfg) = setup_env();
    let cli = FoldersyncCli::new(&tmp, &laptop_home, &cfg);
    let manifest_text =
        "[[secret]]\nname = \"token\"\npaths = [\"token.txt\"]\nplugin = \"file\"\n";

    // A symlinked manifest is refused by discovery, accept, and enroll.
    let linked = laptop_home.join("apps/Linked");
    fs::create_dir_all(&linked).unwrap();
    fs::write(linked.join("policy.toml"), manifest_text).unwrap();
    std::os::unix::fs::symlink("policy.toml", linked.join(MANIFEST_FILE)).unwrap();
    let linked_arg = linked.to_str().unwrap();
    for args in [
        vec!["discover"],
        vec!["accept", linked_arg],
        vec!["enroll", linked_arg],
    ] {
        let text = cli.run_err(&args);
        assert!(text.contains("must be a regular file"), "{args:?}: {text}");
    }
    fs::remove_dir_all(&linked).unwrap();

    // An enrolled folder whose manifest is later swapped for a symlink to a synced file with the
    // same content (and hence the accepted hash) must stop syncing, so the control center cannot
    // rewrite the trusted rules through that file.
    let folder = laptop_home.join("apps/Policy");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join(MANIFEST_FILE), manifest_text).unwrap();
    fs::write(folder.join("policy.toml"), manifest_text).unwrap();
    fs::write(folder.join("token.txt"), "LAPTOP-ONLY-SECRET\n").unwrap();
    cli.run_ok(&["enroll", folder.to_str().unwrap()]);
    let remote_folder = server_home.join("apps/Policy");
    assert!(remote_folder.join("policy.toml").is_file());
    assert!(!remote_folder.join("token.txt").exists());

    fs::remove_file(folder.join(MANIFEST_FILE)).unwrap();
    std::os::unix::fs::symlink("policy.toml", folder.join(MANIFEST_FILE)).unwrap();
    fs::write(remote_folder.join("policy.toml"), "exclude = []\n").unwrap();
    let text = cli.run_err(&["sync", "--no-notify", "--json"]);
    assert!(text.contains("must be a regular file"), "{text}");
    assert_eq!(
        fs::read_to_string(folder.join("policy.toml")).unwrap(),
        manifest_text,
        "a refused sync must not pull the server's edit"
    );
    assert!(!remote_folder.join("token.txt").exists());
}

/// Makes a directory unreadable until dropped; `None` when permission bits are not enforced
/// (for example when running as root).
struct LockedDir(PathBuf);

impl LockedDir {
    fn lock(dir: &std::path::Path) -> Option<Self> {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o000)).unwrap();
        let guard = Self(dir.to_path_buf());
        fs::read_dir(dir).is_err().then_some(guard)
    }
}

impl Drop for LockedDir {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
    }
}

#[test]
fn unreadable_excluded_dirs_do_not_block_sync_but_unreadable_synced_dirs_do() {
    assert!(
        unison_available(),
        "unison must be available in PATH for foldersync integration tests"
    );

    let (tmp, laptop_home, server_home, cfg) = setup_env();
    let cli = FoldersyncCli::new(&tmp, &laptop_home, &cfg);
    let folder = laptop_home.join("apps/Unreadable");
    let remote_folder = server_home.join("apps/Unreadable");
    fs::create_dir_all(folder.join("data")).unwrap();
    fs::write(folder.join(MANIFEST_FILE), "exclude = [\"private/\"]\n").unwrap();
    fs::write(folder.join("data/a.txt"), "a\n").unwrap();
    cli.run_ok(&["enroll", folder.to_str().unwrap()]);

    let mut locks = Vec::new();
    for root in [&folder, &remote_folder] {
        for dir in ["node_modules/pkg", "private"] {
            fs::create_dir_all(root.join(dir)).unwrap();
            let Some(lock) = LockedDir::lock(&root.join(dir)) else {
                return;
            };
            locks.push(lock);
        }
    }
    // Editing the manifest makes this sync auto-accept it, which also rechecks nested manifests.
    fs::write(
        folder.join(MANIFEST_FILE),
        "exclude = [\"private/\"]\n# edited\n",
    )
    .unwrap();
    fs::write(folder.join("data/b.txt"), "b\n").unwrap();
    cli.run_ok(&["sync", "--no-notify", "--json"]);
    cli.run_ok(&["discover"]);
    assert_eq!(
        fs::read_to_string(remote_folder.join("data/b.txt")).unwrap(),
        "b\n"
    );

    fs::write(folder.join("data/c.txt"), "c\n").unwrap();
    let _data = LockedDir::lock(&remote_folder.join("data")).unwrap();
    let text = cli.run_err(&["sync", "--no-notify", "--json"]);
    assert!(text.contains("data"), "{text}");
}

#[test]
fn folder_lock_is_keyed_by_path_so_renames_keep_excluding_concurrent_work() {
    assert!(
        unison_available(),
        "unison must be available in PATH for foldersync integration tests"
    );

    let (tmp, laptop_home, _server_home, cfg) = setup_env();
    let state_dir = tmp.path().join("state");
    let folder = laptop_home.join("apps/LockMe");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join(MANIFEST_FILE), "name = \"Before\"\n").unwrap();
    fs::write(folder.join("a.txt"), "a\n").unwrap();
    let cli = FoldersyncCli::new(&tmp, &laptop_home, &cfg);
    cli.run_ok(&["enroll", folder.to_str().unwrap()]);

    // Hold the folder's lock as a running sync would, then accept a rename of its manifest.
    let lock = fs::File::create(
        state_dir.join(format!(".sync-{}.lock", folder_storage_key("apps/LockMe"))),
    )
    .unwrap();
    lock.lock().unwrap();
    fs::write(folder.join(MANIFEST_FILE), "name = \"After\"\n").unwrap();
    let new_sha = foldersync::manifest::sha256_hex(b"name = \"After\"\n");
    let mut accept = cli.command(&[
        "accept",
        folder.to_str().unwrap(),
        "--expected-sha256",
        &new_sha,
    ]);
    let mut accept = accept.spawn().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert!(
        accept.try_wait().unwrap().is_none(),
        "accept must wait for the folder lock"
    );
    assert!(FolderState::load(&state_dir, "Before").unwrap().is_some());

    drop(lock);
    let out = accept.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(FolderState::load(&state_dir, "Before").unwrap().is_none());
    assert!(
        FolderState::load(&state_dir, "After")
            .unwrap()
            .unwrap()
            .enrolled
    );
    cli.run_ok(&["sync", "--no-notify", "--json"]);
}

#[test]
fn approve_validates_a_staged_manifest_before_replacing_the_live_one() {
    assert!(
        unison_available(),
        "unison must be available in PATH for foldersync integration tests"
    );

    let (tmp, laptop_home, _server_home, cfg) = setup_env();
    let state_dir = tmp.path().join("state");
    let folder = laptop_home.join("apps/Staged");
    fs::create_dir_all(folder.join("vendor/lib")).unwrap();
    let live = "exclude = [\"vendor/\"]\n";
    fs::write(folder.join(MANIFEST_FILE), live).unwrap();
    // Excluded today; a manifest that stops excluding it would nest another folder.
    fs::write(folder.join("vendor/lib").join(MANIFEST_FILE), "").unwrap();
    let cli = FoldersyncCli::new(&tmp, &laptop_home, &cfg);
    cli.run_ok(&["enroll", folder.to_str().unwrap()]);

    let stage = |id: &str, content: &str| {
        let staged = tmp.path().join(format!("staged-{id}"));
        fs::write(&staged, content).unwrap();
        let mut state = FolderState::load(&state_dir, "Staged").unwrap().unwrap();
        state.held_items.push(HeldItem {
            id: id.to_owned(),
            path: MANIFEST_FILE.to_owned(),
            reason: "manifest".to_owned(),
            staged_path: Some(staged),
            staged_sha256: None,
            detected_at: now_unix(),
        });
        state.save(&state_dir).unwrap();
        cli.run_ok(&["review", "Staged", id, "--print-files"]);
    };

    stage("nesting", "exclude = []\n");
    let err = cli.run_err(&["approve", "Staged", "nesting"]);
    assert!(err.contains("vendor/lib"), "{err}");
    assert_eq!(
        fs::read_to_string(folder.join(MANIFEST_FILE)).unwrap(),
        live
    );

    // A valid staged rename is promoted and accepted, and the item leaves the migrated state.
    let renamed = "name = \"Renamed\"\nexclude = [\"vendor/\"]\n";
    stage("rename", renamed);
    cli.run_ok(&["approve", "Staged", "rename"]);
    assert_eq!(
        fs::read_to_string(folder.join(MANIFEST_FILE)).unwrap(),
        renamed
    );
    assert!(FolderState::load(&state_dir, "Staged").unwrap().is_none());
    let renamed_state = FolderState::load(&state_dir, "Renamed").unwrap().unwrap();
    let held: Vec<&str> = renamed_state
        .held_items
        .iter()
        .map(|h| h.id.as_str())
        .collect();
    assert_eq!(held, ["nesting"]);
}
