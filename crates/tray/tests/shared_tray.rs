//! Integration tests for `foldersync-tray` CLI (`--once` and `--confirm-lockdown`).

use std::fs;
use std::process::Command;

#[test]
fn tray_once_aggregates_lockdown_and_confirm_done_clears_it() {
    let tmp = tempfile::tempdir().unwrap();
    let lockdown_path = tmp.path().join("status.json");
    let fetch_guard_cfg = tmp.path().join("fg.json");
    let foldersync_cfg = tmp.path().join("fs.toml");

    fs::write(&fetch_guard_cfg, r#"{"repos":{}}"#).unwrap();
    fs::write(
        &foldersync_cfg,
        format!(
            "state_dir = \"{}\"\ncache_dir = \"{}\"\nnotify = false\n",
            tmp.path().join("state").display(),
            tmp.path().join("cache").display(),
        ),
    )
    .unwrap();
    fs::write(
        &lockdown_path,
        r#"{
          "host": "control-center",
          "started_at": 1700000000,
          "items": [
            {
              "id": "microsoft/account",
              "plugin": "microsoft",
              "status": "manual",
              "steps": "Sign out everywhere",
              "url": "https://mysignins.microsoft.com"
            },
            {
              "id": "openrouter/key",
              "plugin": "openrouter",
              "status": "failed",
              "reason": "timeout"
            }
          ]
        }"#,
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_foldersync-tray");

    // Before confirmation: Red badge with 2 waiting lockdown rows.
    let out1 = Command::new(bin)
        .args([
            "--fetch-guard-config",
            fetch_guard_cfg.to_str().unwrap(),
            "--foldersync-config",
            foldersync_cfg.to_str().unwrap(),
            "--lockdown-status",
            lockdown_path.to_str().unwrap(),
            "--once",
        ])
        .env("FETCH_GUARD", "")
        .env("FOLDERSYNC", "")
        .output()
        .unwrap();
    assert!(
        out1.status.success(),
        "{}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let json1: serde_json::Value = serde_json::from_slice(&out1.stdout).unwrap();
    assert_eq!(json1["color"], "red");
    assert_eq!(json1["badge"], "2");
    assert_eq!(json1["waiting"], 2);

    // Confirm both items via --confirm-lockdown ("Done" button action).
    for id in ["microsoft/account", "openrouter/key"] {
        let done = Command::new(bin)
            .args([
                "--lockdown-status",
                lockdown_path.to_str().unwrap(),
                "--confirm-lockdown",
                id,
            ])
            .output()
            .unwrap();
        assert!(
            done.status.success(),
            "{}",
            String::from_utf8_lossy(&done.stderr)
        );
    }

    // After both are confirmed: Green check badge with 0 waiting.
    let out2 = Command::new(bin)
        .args([
            "--fetch-guard-config",
            fetch_guard_cfg.to_str().unwrap(),
            "--foldersync-config",
            foldersync_cfg.to_str().unwrap(),
            "--lockdown-status",
            lockdown_path.to_str().unwrap(),
            "--once",
        ])
        .env("FETCH_GUARD", "")
        .env("FOLDERSYNC", "")
        .output()
        .unwrap();
    assert!(out2.status.success());
    let json2: serde_json::Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(json2["color"], "green");
    assert_eq!(json2["badge"], "✓");
    assert_eq!(json2["waiting"], 0);
}
