//! Unison invocation and output parsing for single-process guarded sync and enroll runs.
//!
//! Unison's archive is the sole synchronization base. A guarded sync runs a single Unison
//! process with `-batch=false -auto -prefer <remote> -dumbtty`, reads its exact reconciliation
//! table up to the propagation prompt, runs the caller's mass-deletion guard and conflict-backup
//! callback while Unison waits at the prompt, and then answers `y` (proceed) or `n`/`q` (abort)
//! on that same process so no TOCTOU drift can occur between plan and apply.

use std::ffi::OsString;
use std::io::{Read as _, Write as _};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;

use serde::{Deserialize, Serialize};

use crate::error::SyncError;
use crate::ssh::{RemoteTransport, stderr_tail};

/// Direction of a planned Unison action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncDirection {
    LaptopToServer,
    ServerToLaptop,
    Unresolved,
}

/// One planned item parsed from Unison's reconciliation output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedAction {
    pub direction: SyncDirection,
    pub is_conflict: bool,
    pub left_status: String,
    pub right_status: String,
    pub path: String,
}

impl PlannedAction {
    #[must_use]
    pub fn deletes_on_laptop(&self) -> bool {
        self.direction == SyncDirection::ServerToLaptop && self.right_status.contains("deleted")
    }

    #[must_use]
    pub fn deletes_on_server(&self) -> bool {
        self.direction == SyncDirection::LaptopToServer && self.left_status.contains("deleted")
    }

    #[must_use]
    pub fn creates_on_server(&self) -> bool {
        self.direction == SyncDirection::LaptopToServer && self.left_status.starts_with("new")
    }

    #[must_use]
    pub fn laptop_loses_conflict(&self) -> bool {
        self.is_conflict
            && self.direction == SyncDirection::ServerToLaptop
            && !self.left_status.is_empty()
            && self.left_status != "deleted"
            && self.left_status != "absent"
    }
}

/// Result of a single-process guarded Unison sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardedSyncResult {
    /// Unison has no archive for this root pair; `enroll` must be run first.
    MissingArchive,
    /// Replicas are already identical.
    UpToDate,
    /// Guard approved the plan and Unison ran propagation.
    Applied(ApplySummary),
}

/// Summary parsed from Unison's apply / enroll run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplySummary {
    pub transferred: usize,
    pub skipped: usize,
    pub failed: usize,
    pub exit_code: i32,
    pub raw_summary: Option<String>,
}

/// Runs a single Unison process with `-batch=false -auto -prefer <remote> -dumbtty`, reads its
/// reconciliation plan up to `Proceed with propagating updates?`, invokes `on_plan(&actions)`,
/// and writes `y\n` if `on_plan` succeeds or `n\nq\n` if `on_plan` returns an error.
pub fn sync_with_guard<F>(
    unison_cmd: &str,
    local_root: &Path,
    rel_home: &str,
    transport: &RemoteTransport,
    ignores: &[OsString],
    allow_big_del: bool,
    on_plan: F,
) -> Result<GuardedSyncResult, SyncError>
where
    F: FnOnce(&[PlannedAction]) -> Result<(), SyncError>,
{
    let remote_root = transport.unison_root(rel_home)?;
    let mut cmd = Command::new(unison_cmd);
    cmd.arg(local_root)
        .arg(&remote_root)
        .args(["-ui", "text", "-auto", "-batch=false", "-dumbtty"])
        .arg("-prefer")
        .arg(&remote_root)
        .arg(if allow_big_del {
            "-confirmbigdel=false"
        } else {
            "-confirmbigdel=true"
        });
    for arg in transport.unison_transport_args()? {
        cmd.arg(arg);
    }
    for ignore in ignores {
        cmd.arg("-ignore").arg(ignore);
    }

    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let mut stdin = child.stdin.take();
    let mut stdout = child.stdout.take().expect("stdout piped");
    let mut stderr = child.stderr.take().expect("stderr piped");

    // Drain stderr concurrently so Unison never blocks on a full stderr pipe.
    let stderr_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr.read_to_end(&mut buf);
        buf
    });

    let mut plan_buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut hit_prompt = false;
    let mut missing_archive = false;

    loop {
        let n = stdout.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        plan_buf.extend_from_slice(&chunk[..n]);
        let text = String::from_utf8_lossy(&plan_buf);
        if text.contains("Warning: No archive files were found")
            || contains_line_prefix(&text, "Press return to continue")
        {
            missing_archive = true;
            break;
        }
        if contains_line_prefix(&text, "Proceed with propagating updates?") {
            hit_prompt = true;
            break;
        }
    }

    if missing_archive {
        if let Some(mut s) = stdin.take() {
            let _ = s.write_all(b"q\n");
        }
        let mut rest = Vec::new();
        let _ = stdout.read_to_end(&mut rest);
        let _ = child.wait();
        let _ = stderr_handle.join();
        return Ok(GuardedSyncResult::MissingArchive);
    }

    if !hit_prompt {
        drop(stdin);
        let status = child.wait()?;
        let stderr_bytes = stderr_handle.join().unwrap_or_default();
        let stdout_text = String::from_utf8_lossy(&plan_buf);
        let stderr_text = String::from_utf8_lossy(&stderr_bytes);
        if stdout_text.contains("Warning: No archive files were found")
            || stderr_text.contains("Warning: No archive files were found")
        {
            return Ok(GuardedSyncResult::MissingArchive);
        }
        if status.success()
            || stdout_text.contains("Nothing to do:")
            || stderr_text.contains("Nothing to do:")
        {
            return Ok(GuardedSyncResult::UpToDate);
        }
        return Err(SyncError::CommandFailed {
            command: unison_cmd.to_owned(),
            code: status.code(),
            stderr_tail: stderr_tail(&stderr_bytes).or_else(|| stderr_tail(&plan_buf)),
        });
    }

    let plan_text = String::from_utf8_lossy(&plan_buf);
    let actions = match parse_plan_output(&plan_text) {
        Ok(a) => a,
        Err(err) => {
            abort_child(stdin, stdout, child, stderr_handle);
            return Err(err);
        }
    };

    if let Err(err) = on_plan(&actions) {
        abort_child(stdin, stdout, child, stderr_handle);
        return Err(err);
    }

    // Approved: tell the exact same Unison process to propagate!
    if let Some(mut s) = stdin.take() {
        let _ = s.write_all(b"y\n");
        let _ = s.flush();
    }
    let mut rest_out = Vec::new();
    let _ = stdout.read_to_end(&mut rest_out);
    let status = child.wait()?;
    let stderr_bytes = stderr_handle.join().unwrap_or_default();

    plan_buf.extend_from_slice(&rest_out);
    let full_stdout = String::from_utf8_lossy(&plan_buf);
    let full_stderr = String::from_utf8_lossy(&stderr_bytes);
    let exit_code = status.code().unwrap_or(3);
    let summary = finalize_batch_summary(
        unison_cmd,
        &full_stdout,
        &full_stderr,
        &plan_buf,
        &stderr_bytes,
        status.code(),
        exit_code,
    )?;
    Ok(GuardedSyncResult::Applied(summary))
}

fn abort_child(
    mut stdin: Option<std::process::ChildStdin>,
    mut stdout: std::process::ChildStdout,
    mut child: std::process::Child,
    stderr_handle: thread::JoinHandle<Vec<u8>>,
) {
    if let Some(mut s) = stdin.take() {
        let _ = s.write_all(b"n\nq\n");
        let _ = s.flush();
    }
    let mut sink = Vec::new();
    let _ = stdout.read_to_end(&mut sink);
    let _ = child.wait();
    let _ = stderr_handle.join();
}

/// Enrolls or re-enrolls a folder by forcing the laptop's copy onto the control center and
/// initializing fresh archives.
pub fn run_enroll(
    unison_cmd: &str,
    local_root: &Path,
    rel_home: &str,
    transport: &RemoteTransport,
    ignores: &[OsString],
) -> Result<ApplySummary, SyncError> {
    let remote_root = transport.unison_root(rel_home)?;
    let mut cmd = Command::new(unison_cmd);
    cmd.arg(local_root)
        .arg(&remote_root)
        .args(["-ui", "text", "-batch", "-ignorearchives", "-dumbtty"])
        .arg("-force")
        .arg(local_root)
        .arg("-confirmbigdel=false");
    for arg in transport.unison_transport_args()? {
        cmd.arg(arg);
    }
    for ignore in ignores {
        cmd.arg("-ignore").arg(ignore);
    }

    let output = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let exit_code = output.status.code().unwrap_or(3);
    finalize_batch_summary(
        unison_cmd,
        &stdout,
        &stderr,
        &output.stdout,
        &output.stderr,
        output.status.code(),
        exit_code,
    )
}

fn finalize_batch_summary(
    unison_cmd: &str,
    stdout: &str,
    stderr: &str,
    stdout_bytes: &[u8],
    stderr_bytes: &[u8],
    raw_code: Option<i32>,
    exit_code: i32,
) -> Result<ApplySummary, SyncError> {
    let mut summary = parse_apply_output(stdout, stderr, exit_code);
    if exit_code >= 3 && summary.raw_summary.is_none() {
        return Err(SyncError::CommandFailed {
            command: unison_cmd.to_owned(),
            code: raw_code,
            stderr_tail: stderr_tail(stderr_bytes).or_else(|| stderr_tail(stdout_bytes)),
        });
    }
    if exit_code >= 2 && summary.failed == 0 {
        summary.failed = 1;
    }
    Ok(summary)
}

fn contains_line_prefix(text: &str, prefix: &str) -> bool {
    text.lines()
        .any(|line| line.trim_end_matches('\r').starts_with(prefix))
}

/// Parses Unison's plan table printed before `Proceed with propagating updates?`.
pub fn parse_plan_output(stdout: &str) -> Result<Vec<PlannedAction>, SyncError> {
    let mut actions = Vec::new();
    for raw_line in stdout.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.starts_with("Proceed with propagating updates?") {
            break;
        }
        if let Some(action) = parse_plan_line(line)? {
            actions.push(action);
        }
    }
    Ok(actions)
}

fn parse_plan_line(line: &str) -> Result<Option<PlannedAction>, SyncError> {
    const ARROWS: &[(&str, SyncDirection, bool)] = &[
        ("<====", SyncDirection::ServerToLaptop, true),
        ("====>", SyncDirection::LaptopToServer, true),
        ("<-?->", SyncDirection::Unresolved, true),
        ("<----", SyncDirection::ServerToLaptop, false),
        ("---->", SyncDirection::LaptopToServer, false),
    ];

    let Some((arrow_pos, arrow, direction, is_conflict)) = ARROWS
        .iter()
        .find_map(|&(a, dir, conf)| line.find(a).map(|pos| (pos, a, dir, conf)))
    else {
        return Ok(None);
    };

    let left_status = line[..arrow_pos].trim().to_owned();
    let after_arrow = &line[(arrow_pos + arrow.len())..];

    // Unison (`src/uitext.ml`) prints: `<left:8> <arrow:5> <right:10> <path>  `
    // (1 space after arrow, then an 11-byte right-status+separator column, then the literal path
    // followed by two trailing spaces). Strip only the fixed column padding, preserving any
    // leading spaces that are part of the filename itself!
    let after_space = after_arrow.strip_prefix(' ').unwrap_or(after_arrow);
    let (right_status, raw_path) = split_right_status_and_path(after_space);
    let path = raw_path.strip_suffix("  ").unwrap_or(raw_path).to_owned();
    if path.is_empty() {
        return Ok(None);
    }
    if path.starts_with('/') || path.split('/').any(|seg| seg == "..") {
        return Err(SyncError::refused(format!(
            "unison reported unsafe path outside folder: '{path}'"
        )));
    }
    Ok(Some(PlannedAction {
        direction,
        is_conflict,
        left_status,
        right_status,
        path,
    }))
}

fn split_right_status_and_path(text: &str) -> (String, &str) {
    // Unison right status column is 11 chars wide (e.g. "changed    ", "new file   ", "           ")
    // followed by the path (which may itself start with a space!).
    const RIGHT_COL_WIDTH: usize = 11;
    const KNOWN_STATUSES: &[&str] = &[
        "new file", "new dir", "new link", "changed", "deleted", "props", "dir", "file", "link",
        "absent",
    ];

    if text.len() >= RIGHT_COL_WIDTH && text.is_char_boundary(RIGHT_COL_WIDTH) {
        let col = &text[..RIGHT_COL_WIDTH];
        let rest = &text[RIGHT_COL_WIDTH..];
        let status = col.trim();
        if col.ends_with(' ') && (status.is_empty() || is_known_status(status)) {
            return (status.to_owned(), rest);
        }
    }

    for status in KNOWN_STATUSES {
        if let Some(rest) = text.strip_prefix(status)
            && let Some(path) = rest.strip_prefix(' ')
        {
            return ((*status).to_owned(), path);
        }
    }
    (String::new(), text)
}

fn is_known_status(s: &str) -> bool {
    matches!(
        s,
        "new file"
            | "new dir"
            | "new link"
            | "changed"
            | "deleted"
            | "props"
            | "dir"
            | "file"
            | "link"
            | "absent"
    )
}

/// Parses Unison's completion or incomplete summary line.
#[must_use]
pub fn parse_apply_output(stdout: &str, stderr: &str, exit_code: i32) -> ApplySummary {
    let mut summary = ApplySummary {
        exit_code,
        ..ApplySummary::default()
    };

    for text in [stderr, stdout] {
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("Synchronization complete")
                || trimmed.starts_with("Synchronization incomplete")
                || trimmed.starts_with("Nothing to do:")
            {
                summary.raw_summary = Some(trimmed.to_owned());
                if let Some((t, s, f)) = parse_counts_tuple(trimmed) {
                    summary.transferred = t;
                    summary.skipped = s;
                    summary.failed = f;
                }
            }
        }
    }
    summary
}

fn parse_counts_tuple(line: &str) -> Option<(usize, usize, usize)> {
    let start = line.rfind('(')?;
    let end = line[start..].find(')')? + start;
    let inner = &line[(start + 1)..end];
    let mut transferred = 0;
    let mut skipped = 0;
    let mut failed = 0;
    let mut matched_any = false;
    for part in inner.split(',') {
        let mut words = part.split_whitespace();
        let Some(num) = words.next().and_then(|w| w.parse::<usize>().ok()) else {
            continue;
        };
        let rest = part.to_ascii_lowercase();
        if rest.contains("partially") {
            continue;
        }
        if rest.contains("transferred") {
            transferred = num;
            matched_any = true;
        } else if rest.contains("skipped") {
            skipped = num;
            matched_any = true;
        } else if rest.contains("failed") {
            failed = num;
            matched_any = true;
        }
    }
    matched_any.then_some((transferred, skipped, failed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_unison_plan_output_preserving_leading_spaces() {
        let sample = "\
laptop         server             \n\
changed  <==== changed    conflict.txt  \n\
changed  <==== changed     leading-space.txt  \n\
         <---- deleted    del1.txt  \n\
deleted  ---->            removed_on_laptop.txt  \n\
new file ---->            Proceed with propagating updates?.txt  \n\
         <---- new file   from_server.txt  \n\
\n\
Proceed with propagating updates? [] n\n\
changed  <==== changed    conflict.txt  [f] q\n";

        let actions = parse_plan_output(sample).unwrap();
        assert_eq!(actions.len(), 6);
        assert_eq!(actions[0].path, "conflict.txt");
        assert_eq!(actions[1].path, " leading-space.txt");
        assert!(actions[1].laptop_loses_conflict());
        assert_eq!(actions[4].path, "Proceed with propagating updates?.txt");
    }

    #[test]
    fn parses_complete_incomplete_and_partially_transferred_summaries() {
        let stderr = "Synchronization incomplete at 19:18:18  (5 items transferred, 1 partially transferred, 2 skipped, 3 failed)\n";
        let sum = parse_apply_output("", stderr, 2);
        assert_eq!(sum.transferred, 5);
        assert_eq!(sum.skipped, 2);
        assert_eq!(sum.failed, 3);
        assert!(sum.raw_summary.is_some());
    }
}
