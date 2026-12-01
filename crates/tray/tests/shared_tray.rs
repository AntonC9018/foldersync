//! Integration tests for `foldersync-tray` CLI (`--once` and `--confirm-lockdown`).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

fn write_stub_cli(dir: &Path, name: &str, json_output: &str) -> PathBuf {
    let path = dir.join(name);
    let script = format!("#!/bin/sh\nprintf '%s\\n' '{json_output}'\n");
    fs::write(&path, script).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[test]
fn tray_once_aggregates_lockdown_and_confirm_done_clears_it() {
    let tmp = tempfile::tempdir().unwrap();
    let lockdown_path = tmp.path().join("status.json");
    let fetch_guard_cfg = tmp.path().join("fg.json");
    let foldersync_cfg = tmp.path().join("fs.toml");

    let fetch_guard_stub = write_stub_cli(tmp.path(), "stub-fetch-guard", r#"{"repos":[]}"#);
    let foldersync_stub = write_stub_cli(
        tmp.path(),
        "stub-foldersync",
        r#"{"local_host":"laptop","remote_host":"control-center","remote_checked":true,"remote_reachable":true,"folders":[],"missing_delivered_secrets":{},"delivered_check_errors":{},"snapshot_errors":[]}"#,
    );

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
        .env("FETCH_GUARD", &fetch_guard_stub)
        .env("FOLDERSYNC", &foldersync_stub)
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
        .env("FETCH_GUARD", &fetch_guard_stub)
        .env("FOLDERSYNC", &foldersync_stub)
        .output()
        .unwrap();
    assert!(out2.status.success());
    let json2: serde_json::Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(json2["color"], "green");
    assert_eq!(json2["badge"], "✓");
    assert_eq!(json2["waiting"], 0);
}

#[test]
fn confirm_lockdown_refuses_ambiguous_multi_host_id_until_host_given() {
    let tmp = tempfile::tempdir().unwrap();
    let lockdown_path = tmp.path().join("status.json");
    fs::write(
        &lockdown_path,
        r#"{
          "items": [
            { "id": "github/token", "host": "control-center", "status": "manual", "steps": "Revoke" },
            { "id": "github/token", "host": "laptop", "status": "manual", "steps": "Revoke" }
          ]
        }"#,
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_foldersync-tray");

    // Without --host, confirming an ID present on two hosts must fail.
    let ambig = Command::new(bin)
        .args([
            "--lockdown-status",
            lockdown_path.to_str().unwrap(),
            "--confirm-lockdown",
            "github/token",
        ])
        .output()
        .unwrap();
    assert!(!ambig.status.success());
    assert!(
        String::from_utf8_lossy(&ambig.stderr).contains("multiple hosts"),
        "{}",
        String::from_utf8_lossy(&ambig.stderr)
    );

    // With --host, only the matching host row is confirmed.
    let targeted = Command::new(bin)
        .args([
            "--lockdown-status",
            lockdown_path.to_str().unwrap(),
            "--confirm-lockdown",
            "github/token",
            "--host",
            "control-center",
        ])
        .output()
        .unwrap();
    assert!(
        targeted.status.success(),
        "{}",
        String::from_utf8_lossy(&targeted.stderr)
    );

    let updated: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&lockdown_path).unwrap()).unwrap();
    assert_eq!(updated["items"][0]["confirmed"], true);
    assert_eq!(updated["items"][1]["confirmed"], false);
}
