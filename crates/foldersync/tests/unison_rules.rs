//! Real-Unison checks for the `-ignore` rules generated from `.sync.toml` excludes.
//!
//! These tests require `unison` on `PATH` (provided by the flake dev shell) because a rule can
//! only be proven equivalent to the Rust matcher by asking the pinned Unison parser.

use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::process::Command;

use foldersync::manifest::{MANIFEST_FILE, ValidatedManifest};

fn unison_available() -> bool {
    Command::new("unison")
        .arg("-version")
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Removes every `FOLDERSYNC_*` override; `vars_os` avoids panicking on non-UTF-8 values.
fn scrub_foldersync_env(cmd: &mut Command) {
    for (key, _) in std::env::vars_os() {
        if key.as_os_str().as_bytes().starts_with(b"FOLDERSYNC_") {
            cmd.env_remove(&key);
        }
    }
}

fn run_unison(ignores: &[OsString], archive_dir: &Path, from: &Path, to: &Path) -> String {
    let mut cmd = Command::new("unison");
    scrub_foldersync_env(&mut cmd);
    cmd.arg("-batch")
        .arg("-auto")
        .arg("-confirmbigdel=false")
        .env("UNISON", archive_dir)
        .env("UNISONLOCALHOSTNAME", "foldersync-rules-test");
    for rule in ignores {
        cmd.arg("-ignore").arg(rule);
    }
    let output = cmd.arg(from).arg(to).output().expect("spawn unison");
    assert!(
        output.status.success(),
        "unison failed: stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn literal_brace_exclusion_matches_only_the_brace_file() {
    assert!(
        unison_available(),
        "unison must be available in PATH for foldersync integration tests"
    );

    let tmp = tempfile::tempdir().unwrap();
    let source = tmp.path().join("source");
    let target = tmp.path().join("target");
    let archive_dir = tmp.path().join("unison");
    for dir in [&source, &target, &archive_dir] {
        fs::create_dir_all(dir).unwrap();
    }

    let manifest_path = source.join(MANIFEST_FILE);
    fs::write(&manifest_path, "exclude = [\"notes-{1}.txt\"]\n").unwrap();
    for name in ["notes-{1}.txt", "notes-1.txt", "other.txt"] {
        fs::write(source.join(name), format!("{name}\n")).unwrap();
    }

    let manifest = ValidatedManifest::load_file(&manifest_path).unwrap();
    let stderr = run_unison(
        &manifest.unison_ignores_os(),
        &archive_dir,
        &source,
        &target,
    );

    // Unescaped `{1}` is repetition syntax in Unison's Rx engine, which would exclude
    // `notes-1.txt` instead of the literal-brace file.
    assert!(
        !target.join("notes-{1}.txt").exists(),
        "brace file must be excluded; unison said: {stderr}"
    );
    assert!(
        target.join("notes-1.txt").exists(),
        "nearby file must still sync; unison said: {stderr}"
    );
    assert!(
        target.join("other.txt").exists(),
        "unrelated file must still sync; unison said: {stderr}"
    );
}

#[test]
fn excludes_cli_emits_the_exact_bytes_sync_passes_to_unison() {
    let tmp = tempfile::tempdir().unwrap();
    let folder = tmp.path().join("app");
    fs::create_dir_all(&folder).unwrap();
    let manifest_path = folder.join(MANIFEST_FILE);
    fs::write(&manifest_path, "exclude = [\"notes-?.txt\"]\n").unwrap();

    let manifest = ValidatedManifest::load_file(&manifest_path).unwrap();
    let mut expected = Vec::new();
    for rule in manifest.unison_ignores_os() {
        expected.extend_from_slice(rule.as_bytes());
        expected.push(b'\n');
    }

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_foldersync"));
    scrub_foldersync_env(&mut cmd);
    let output = cmd
        .arg("excludes")
        .arg(&folder)
        .arg("--format")
        .arg("unison")
        .env("HOME", tmp.path())
        .output()
        .expect("spawn foldersync excludes");
    assert!(
        output.status.success(),
        "excludes failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // `?` renders as raw byte ranges in Unison, so a lossy UTF-8 renderer would replace bytes and
    // silently print a different regex.
    assert_eq!(output.stdout, expected);
    assert!(
        std::str::from_utf8(&output.stdout).is_err(),
        "the exact `?` rule is intentionally not valid UTF-8; stdout was {:?}",
        String::from_utf8_lossy(&output.stdout)
    );
}
