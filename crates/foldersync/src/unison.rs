//! Unison invocation and output parsing for plan, apply, and enroll runs.
//!
//! Unison's archive is the sole synchronization base. A two-phase sync runs a non-mutating
//! plan pass first to identify conflicts (so losing laptop versions are preserved in
//! `discarded/`) and mass deletions (so sync stops before propagating), followed by a batch
//! apply pass preferring the control center on conflicts.

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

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
    /// True if this action deletes a file or directory on the laptop.
    #[must_use]
    pub fn deletes_on_laptop(&self) -> bool {
        self.direction == SyncDirection::ServerToLaptop && self.right_status.contains("deleted")
    }

    /// True if this action deletes a file or directory on the control center.
    #[must_use]
    pub fn deletes_on_server(&self) -> bool {
        self.direction == SyncDirection::LaptopToServer && self.left_status.contains("deleted")
    }

    /// True if this action creates a new item on the laptop.
    #[must_use]
    pub fn creates_on_server(&self) -> bool {
        self.direction == SyncDirection::LaptopToServer && self.left_status.starts_with("new")
    }

    /// True if the laptop holds a losing local version that should be archived to `discarded/`.
    #[must_use]
    pub fn laptop_loses_conflict(&self) -> bool {
        self.is_conflict
            && self.direction == SyncDirection::ServerToLaptop
            && !self.left_status.is_empty()
            && self.left_status != "deleted"
            && self.left_status != "absent"
    }
}

/// Outcome of the non-mutating Unison plan pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanResult {
    /// Unison has no archive for this root pair; `enroll` must be run first.
    MissingArchive,
    /// Replicas are already identical.
    UpToDate,
    /// Planned actions to be propagated.
    Actions(Vec<PlannedAction>),
}

/// Summary parsed from Unison's batch apply / enroll run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplySummary {
    pub transferred: usize,
    pub skipped: usize,
    pub failed: usize,
    pub exit_code: i32,
    pub raw_summary: Option<String>,
}

/// Runs Unison in non-mutating plan mode (`-auto -prefer <remote> -dumbtty`, sending `n\nq\n`
/// on stdin) to collect planned actions without modifying either replica.
pub fn plan_sync(
    unison_cmd: &str,
    local_root: &Path,
    rel_home: &str,
    transport: &RemoteTransport,
    ignores: &[String],
) -> Result<PlanResult, SyncError> {
    let remote_root = transport.unison_root(rel_home)?;
    let mut cmd = Command::new(unison_cmd);
    cmd.arg(local_root)
        .arg(&remote_root)
        .args(["-ui", "text", "-auto", "-dumbtty"])
        .arg("-prefer")
        .arg(&remote_root)
        .arg("-confirmbigdel=false");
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
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(b"n\nq\n");
    }
    let output = child.wait_with_output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    if stdout.contains("Warning: No archive files were found")
        || stderr.contains("Warning: No archive files were found")
    {
        return Ok(PlanResult::MissingArchive);
    }
    if stdout.contains("Nothing to do:") || stderr.contains("Nothing to do:") {
        return Ok(PlanResult::UpToDate);
    }

    let actions = parse_plan_output(&stdout)?;
    if actions.is_empty() && !output.status.success() {
        // Exit code 3 with "Terminated!" is expected when we answer n + q, but only if we saw
        // the reconciliation prompt; otherwise surface the underlying Unison error.
        let combined = format!("{stderr}\n{stdout}");
        if !combined.contains("Proceed with propagating updates?")
            && !combined.contains("Nothing to do:")
        {
            return Err(SyncError::CommandFailed {
                command: format!("{unison_cmd} (plan)"),
                code: output.status.code(),
                stderr_tail: stderr_tail(&output.stderr).or_else(|| stderr_tail(&output.stdout)),
            });
        }
    }
    if actions.is_empty() {
        Ok(PlanResult::UpToDate)
    } else {
        Ok(PlanResult::Actions(actions))
    }
}

/// Runs Unison in batch mode, preferring the control center on conflicts and refusing
/// whole-replica deletions (`-confirmbigdel=true`).
pub fn apply_sync(
    unison_cmd: &str,
    local_root: &Path,
    rel_home: &str,
    transport: &RemoteTransport,
    ignores: &[String],
    allow_big_del: bool,
) -> Result<ApplySummary, SyncError> {
    let remote_root = transport.unison_root(rel_home)?;
    let mut cmd = Command::new(unison_cmd);
    cmd.arg(local_root)
        .arg(&remote_root)
        .args(["-ui", "text", "-batch", "-dumbtty"])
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

    run_unison_batch(cmd, unison_cmd)
}

/// Enrolls or re-enrolls a folder by forcing the laptop's copy onto the control center and
/// initializing fresh archives.
pub fn run_enroll(
    unison_cmd: &str,
    local_root: &Path,
    rel_home: &str,
    transport: &RemoteTransport,
    ignores: &[String],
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

    run_unison_batch(cmd, unison_cmd)
}

fn run_unison_batch(mut cmd: Command, unison_cmd: &str) -> Result<ApplySummary, SyncError> {
    let output = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let exit_code = output.status.code().unwrap_or(3);

    // Unison exit codes: 0 = ok, 1 = some skipped (all transfers ok), 2 = non-fatal transfer
    // failure, 3 = fatal error.
    let mut summary = parse_apply_output(&stdout, &stderr, exit_code);
    if exit_code >= 3 && summary.raw_summary.is_none() {
        return Err(SyncError::CommandFailed {
            command: unison_cmd.to_owned(),
            code: output.status.code(),
            stderr_tail: stderr_tail(&output.stderr).or_else(|| stderr_tail(&output.stdout)),
        });
    }
    if exit_code == 2 && summary.failed == 0 {
        summary.failed = 1;
    }
    Ok(summary)
}

/// Parses Unison's plan table printed before `Proceed with propagating updates?`.
pub fn parse_plan_output(stdout: &str) -> Result<Vec<PlannedAction>, SyncError> {
    let mut actions = Vec::new();
    for raw_line in stdout.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.contains("Proceed with propagating updates?") {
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

    // Unison formats the right status column in a fixed width (10-12 chars) right after the
    // space following the arrow, e.g.:
    //   "changed  <==== changed    conflict.txt  "
    //   "new file ---->            from_laptop.txt  "
    //   "         <---- new file   from_server.txt  "
    //   "         <---- deleted    del1.txt  "
    let after_space = after_arrow.strip_prefix(' ').unwrap_or(after_arrow);
    let (right_status, raw_path) = split_right_status_and_path(after_space);
    let path = raw_path
        .strip_suffix("  ")
        .unwrap_or(raw_path)
        .trim_start()
        .to_owned();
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
    const KNOWN_STATUSES: &[&str] = &[
        "new file", "new dir", "new link", "changed", "deleted", "props", "dir", "file", "link",
        "absent",
    ];

    for status in KNOWN_STATUSES {
        if let Some(rest) = text.strip_prefix(status)
            && (rest.is_empty() || rest.starts_with(' '))
        {
            return ((*status).to_owned(), rest);
        }
    }
    // Empty right status (e.g. `new file ---->            from_laptop.txt  `)
    if text.starts_with("  ") {
        return (String::new(), text.trim_start());
    }
    // Fallback: split on first double-space boundary.
    if let Some((status, rest)) = text.split_once("  ") {
        return (status.trim().to_owned(), rest.trim_start());
    }
    (String::new(), text.trim())
}

/// Parses Unison's batch output summary line (`Synchronization complete ...`).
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
    fn parses_real_unison_plan_output() {
        let sample = "\
laptop         server             \n\
changed  <==== changed    conflict.txt  \n\
         <---- deleted    del1.txt  \n\
deleted  ---->            removed_on_laptop.txt  \n\
new file ---->            dir/from laptop.txt  \n\
         <---- new file   from_server.txt  \n\
\n\
Proceed with propagating updates? [] n\n\
changed  <==== changed    conflict.txt  [f] q\n";

        let actions = parse_plan_output(sample).unwrap();
        assert_eq!(actions.len(), 5);

        assert!(actions[0].is_conflict);
        assert!(actions[0].laptop_loses_conflict());
        assert_eq!(actions[0].path, "conflict.txt");

        assert!(actions[1].deletes_on_laptop());
        assert!(!actions[1].is_conflict);
        assert_eq!(actions[1].path, "del1.txt");

        assert!(actions[2].deletes_on_server());
        assert_eq!(actions[2].path, "removed_on_laptop.txt");

        assert!(actions[3].creates_on_server());
        assert_eq!(actions[3].path, "dir/from laptop.txt");

        assert_eq!(actions[4].direction, SyncDirection::ServerToLaptop);
        assert_eq!(actions[4].right_status, "new file");
        assert_eq!(actions[4].path, "from_server.txt");
    }

    #[test]
    fn parses_unison_completion_summary() {
        let stderr = "Saving synchronizer state\nSynchronization complete at 19:18:18  (5 items transferred, 1 skipped, 2 failed)\n";
        let sum = parse_apply_output("", stderr, 2);
        assert_eq!(sum.transferred, 5);
        assert_eq!(sum.skipped, 1);
        assert_eq!(sum.failed, 2);
        assert!(sum.raw_summary.is_some());
    }
}
