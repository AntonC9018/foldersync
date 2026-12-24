//! Unison invocation and output parsing for single-process guarded sync and enroll runs.
//!
//! Unison's archive is the sole synchronization base. A guarded sync runs a single Unison
//! process with `-batch=false -auto -prefer <remote> -confirmbigdel=false -dumbtty`, polls both
//! stdout and stderr until Unison blocks at the final newline-free propagation prompt, strictly
//! parses the fixed-column reconciliation table from stdout and cross-checks its item count
//! against stderr's `N items will be synced, M skipped` line, runs the caller's mass-deletion
//! guard and conflict-backup callback while Unison waits, and then answers `y` (proceed) or
//! aborts on that same process so no TOCTOU drift can occur between plan and apply.

use std::ffi::OsString;
use std::io::Write as _;
use std::path::Path;
use std::process::{ChildStderr, ChildStdin, ChildStdout, Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use serde::{Deserialize, Serialize};

use crate::app_guard::{self, ActiveGuard};
use crate::error::SyncError;
use crate::git::SyncScope;
use crate::process::{
    Capture, CaptureLimit, DIAGNOSTIC_TAIL, MAX_PARSED_OUTPUT, SupervisedChild, deadline_after,
    drain_until_exit, read_retrying,
};
use crate::ssh::{RemoteTransport, stderr_tail};

const PLAN_IDLE_TIMEOUT: Duration = Duration::from_secs(600);
/// Deadline from launch until Unison presents its plan (or exits without one).
const PLAN_OVERALL_TIMEOUT: Duration = Duration::from_secs(40 * 60);
/// Deadline from approval (or from launch, for enrollment) until Unison exits. Unison prints
/// nothing while copying under `-dumbtty`, so this bounds total propagation rather than idleness.
const PROPAGATION_TIMEOUT: Duration = Duration::from_secs(4 * 60 * 60);
const MAX_PLAN_BYTES: usize = MAX_PARSED_OUTPUT;
const PROMPT_IDLE_MS: i64 = 150;
const UNEXPECTED_PROMPT_IDLE: Duration = Duration::from_secs(3);

/// File names guarded sync never propagates, at any depth: `.sync.toml` so a compromised control
/// center cannot rewrite the laptop's manifest without review, and `.envrc` so it cannot plant
/// shell code (interim protection until #9 incoming-review staging lands).
pub const GUARDED_SYNC_IGNORED_NAMES: [&str; 2] = [".sync.toml", ".envrc"];

/// True if guarded sync ignores `rel` itself or one of its ancestors by name (Unison's
/// `-ignore 'Name <name>'` matches the final component of any path and prunes what lies below).
#[must_use]
pub fn is_ignored_by_guarded_sync(rel: &str) -> bool {
    rel.split('/')
        .any(|component| GUARDED_SYNC_IGNORED_NAMES.contains(&component))
}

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
    /// Status of the replica this action copies from, if it propagates in `direction`.
    fn source_status(&self, direction: SyncDirection) -> Option<&str> {
        if self.direction != direction {
            return None;
        }
        match direction {
            SyncDirection::ServerToLaptop => Some(&self.right_status),
            SyncDirection::LaptopToServer => Some(&self.left_status),
            SyncDirection::Unresolved => None,
        }
    }

    /// True if propagating in `direction` deletes the target path (a file, or a directory with
    /// everything below it).
    #[must_use]
    pub fn deletes(&self, direction: SyncDirection) -> bool {
        self.source_status(direction)
            .is_some_and(|status| status.contains("deleted"))
    }

    /// True if propagating in `direction` writes a non-directory at the target path, which
    /// destroys any directory tree there.
    #[must_use]
    pub fn writes_non_dir(&self, direction: SyncDirection) -> bool {
        self.source_status(direction)
            .is_some_and(|status| !matches!(status, "new dir" | "chgd dir" | "props"))
    }

    /// True if propagating in `direction` writes a directory at the target path, which destroys a
    /// file there (Unison plans `new dir` when a file was replaced by a directory).
    #[must_use]
    pub fn writes_dir(&self, direction: SyncDirection) -> bool {
        self.source_status(direction)
            .is_some_and(|status| matches!(status, "new dir" | "chgd dir"))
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
    /// Unison archive is missing on both hosts or only one host.
    MissingArchive { inconsistent_single_side: bool },
    /// Replicas are already identical.
    UpToDate,
    /// Guard approved the plan and Unison ran propagation.
    Applied(ApplySummary),
}

/// Summary parsed from Unison's apply / enroll run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplySummary {
    /// Items transferred completely (Unison's own count minus `partial`).
    pub transferred: usize,
    /// Items Unison only partially transferred (for example a directory with failed children).
    #[serde(default)]
    pub partial: usize,
    pub skipped: usize,
    pub failed: usize,
    /// Planned items Unison never started (for example after an interruption).
    #[serde(default)]
    pub not_started: usize,
    pub exit_code: i32,
    pub raw_summary: Option<String>,
}

impl ApplySummary {
    /// True if every planned item was transferred completely.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.failed == 0 && self.partial == 0 && self.not_started == 0
    }

    /// Human-readable reason the run was incomplete, or `None` if it completed.
    #[must_use]
    pub fn incomplete_reason(&self) -> Option<String> {
        let parts: Vec<String> = [
            (self.failed, "transfer(s) failed"),
            (self.partial, "item(s) only partially transferred"),
            (self.not_started, "item(s) not started"),
        ]
        .into_iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, what)| format!("{n} {what}"))
        .collect();
        (!parts.is_empty()).then(|| parts.join(", "))
    }
}

enum PlanReadOutcome {
    PromptReached,
    MissingArchive,
    Eof,
}

/// One folder's roots and rules, shared by every Unison run over it.
#[derive(Debug, Clone, Copy)]
pub struct UnisonRun<'a> {
    pub unison_cmd: &'a str,
    pub local_root: &'a Path,
    pub rel_home: &'a str,
    pub transport: &'a RemoteTransport,
    pub server_name: &'a str,
    pub scope: &'a SyncScope,
    pub ignores: &'a [OsString],
    /// Keeps the folder's app away on both hosts for as long as Unison runs there.
    pub guard: Option<&'a ActiveGuard<'a>>,
}

impl UnisonRun<'_> {
    fn command(&self) -> Result<Command, SyncError> {
        let mut cmd = Command::new(self.unison_cmd);
        cmd.arg(self.local_root)
            .arg(self.transport.unison_root(self.rel_home)?)
            .args(["-ui", "text", "-dumbtty", "-confirmbigdel=false"])
            .args(
                self.transport
                    .unison_transport_args(self.guard.map(ActiveGuard::server_wrapper))?,
            )
            .args(self.scope.unison_args());
        for ignore in self.ignores {
            cmd.arg("-ignore").arg(ignore);
        }
        Ok(cmd)
    }

    fn spawn(&self, cmd: &mut Command) -> Result<SupervisedChild, SyncError> {
        match self.guard {
            Some(guard) => guard.spawn_unison(cmd),
            None => SupervisedChild::spawn(cmd),
        }
    }
}

/// Runs a single Unison process with `-batch=false -auto -prefer <remote> -confirmbigdel=false
/// -dumbtty`, reads its reconciliation plan up to the final propagation prompt, invokes
/// `on_plan(&actions)`, and writes `y\n` if `on_plan` succeeds or aborts if `on_plan` fails. A plan
/// that reaches outside `scope` is aborted before `on_plan` sees it.
///
/// `.sync.toml` is ignored during normal bidirectional sync so a compromised control center can
/// never overwrite the laptop's manifest without explicit review (`enroll` still pushes it).
pub fn sync_with_guard<F>(run: &UnisonRun<'_>, on_plan: F) -> Result<GuardedSyncResult, SyncError>
where
    F: FnOnce(&[PlannedAction]) -> Result<(), SyncError>,
{
    let unison_cmd = run.unison_cmd;
    let mut cmd = run.command()?;
    cmd.args(["-auto", "-batch=false"])
        .arg("-prefer")
        .arg(run.transport.unison_root(run.rel_home)?)
        // Interim trust-boundary protections until #9 incoming-review staging lands:
        // never propagate execute bits or symlinks (`-links false` ignores them during update
        // detection), and never overwrite `GUARDED_SYNC_IGNORED_NAMES`.
        .args(["-perms", "0", "-links", "false"]);
    for name in GUARDED_SYNC_IGNORED_NAMES {
        cmd.arg("-ignore").arg(format!("Name {name}"));
    }

    let mut child = run.spawn(
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    )?;

    let mut stdin = child.take_stdin();
    let mut stdout = child.take_stdout().expect("stdout piped");
    let mut stderr = child.take_stderr().expect("stderr piped");

    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let plan_deadline = deadline_after(PLAN_OVERALL_TIMEOUT);
    let outcome = match read_until_prompt(
        &mut stdout,
        &mut stderr,
        &mut stdout_buf,
        &mut stderr_buf,
        plan_deadline,
    ) {
        Ok(o) => o,
        Err(err) => {
            abort_child(stdin, stdout, stderr, child);
            return Err(err);
        }
    };

    match outcome {
        PlanReadOutcome::MissingArchive => {
            abort_child(stdin, stdout, stderr, child);
            return Ok(GuardedSyncResult::MissingArchive {
                inconsistent_single_side: false,
            });
        }
        PlanReadOutcome::Eof => {
            drop(stdin);
            drop(stdout);
            // Stdout is closed, but stderr and the process itself stay under the plan deadline.
            let mut out = Capture::new(None, stdout_buf, CaptureLimit::Tail(DIAGNOSTIC_TAIL));
            let mut err = Capture::new(
                Some(stderr),
                stderr_buf,
                CaptureLimit::Tail(DIAGNOSTIC_TAIL),
            );
            let status = drain_until_exit(&mut child, &mut out, &mut err, plan_deadline)?
                .into_status(unison_cmd, PLAN_OVERALL_TIMEOUT, false)?;
            let (stdout_buf, stderr_buf) = (out.bytes, err.bytes);
            let stdout_text = String::from_utf8_lossy(&stdout_buf);
            let stderr_text = String::from_utf8_lossy(&stderr_buf);
            if stderr_text.contains("The archive file is missing on some hosts")
                || stdout_text.contains("The archive file is missing on some hosts")
            {
                return Ok(GuardedSyncResult::MissingArchive {
                    inconsistent_single_side: true,
                });
            }
            if !has_reconciling_header(&stderr_text)
                && !has_reconciling_header(&stdout_text)
                && (stdout_text.contains("Warning: No archive files were found")
                    || stderr_text.contains("Warning: No archive files were found"))
            {
                return Ok(GuardedSyncResult::MissingArchive {
                    inconsistent_single_side: false,
                });
            }
            if status.success() {
                return Ok(GuardedSyncResult::UpToDate);
            }
            return Err(run_failure(run, status.code(), &stderr_buf, &stdout_buf));
        }
        PlanReadOutcome::PromptReached => {}
    }

    let plan_stdout = String::from_utf8_lossy(&stdout_buf);
    let plan_stderr = String::from_utf8_lossy(&stderr_buf);
    let actions = match parse_plan_output(&plan_stdout, &plan_stderr) {
        Ok(a) => a,
        Err(err) => {
            abort_child(stdin, stdout, stderr, child);
            return Err(err);
        }
    };

    if let Err(err) = run
        .scope
        .check_plan(&actions)
        .and_then(|()| on_plan(&actions))
    {
        abort_child(stdin, stdout, stderr, child);
        return Err(err);
    }

    // Approved: tell the exact same Unison process to propagate!
    if let Some(mut s) = stdin.take() {
        let _ = s.write_all(b"y\n");
        let _ = s.flush();
    }
    let summary = finish_propagation(
        run,
        &mut child,
        Capture::new(
            Some(stdout),
            stdout_buf,
            CaptureLimit::Tail(DIAGNOSTIC_TAIL),
        ),
        Capture::new(
            Some(stderr),
            stderr_buf,
            CaptureLimit::Tail(DIAGNOSTIC_TAIL),
        ),
    )?;
    Ok(GuardedSyncResult::Applied(summary))
}

fn read_until_prompt(
    stdout: &mut ChildStdout,
    stderr: &mut ChildStderr,
    stdout_buf: &mut Vec<u8>,
    stderr_buf: &mut Vec<u8>,
    overall_deadline: Instant,
) -> Result<PlanReadOutcome, SyncError> {
    let mut idle_deadline = deadline_after(PLAN_IDLE_TIMEOUT);
    let mut chunk = [0u8; 8192];
    let mut idle_since: Option<Instant> = None;
    let mut stderr_eof = false;

    loop {
        let now = Instant::now();
        let deadline = overall_deadline.min(idle_deadline);
        if now >= deadline {
            return Err(SyncError::refused(
                "timed out waiting for unison reconciliation plan",
            ));
        }
        let remaining = deadline.saturating_duration_since(now);
        let step_ms = i64::try_from(remaining.as_millis())
            .unwrap_or(PROMPT_IDLE_MS)
            .min(PROMPT_IDLE_MS);
        let timeout = Timespec {
            tv_sec: step_ms / 1000,
            tv_nsec: (step_ms % 1000) * 1_000_000,
        };

        let (out_ready, err_ready) = if stderr_eof {
            let mut fds = [PollFd::new(stdout, PollFlags::IN)];
            let ready = match poll(&mut fds, Some(&timeout)) {
                Ok(n) => n,
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => {
                    return Err(SyncError::Io(std::io::Error::from_raw_os_error(
                        e.raw_os_error(),
                    )));
                }
            };
            (ready > 0 && !fds[0].revents().is_empty(), false)
        } else {
            let mut fds = [
                PollFd::new(stdout, PollFlags::IN),
                PollFd::new(stderr, PollFlags::IN),
            ];
            let ready = match poll(&mut fds, Some(&timeout)) {
                Ok(n) => n,
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => {
                    return Err(SyncError::Io(std::io::Error::from_raw_os_error(
                        e.raw_os_error(),
                    )));
                }
            };
            (
                ready > 0 && !fds[0].revents().is_empty(),
                ready > 0 && !fds[1].revents().is_empty(),
            )
        };

        if out_ready || err_ready {
            if err_ready {
                let n = read_retrying(stderr, &mut chunk)?;
                if n == 0 {
                    stderr_eof = true;
                } else {
                    if stderr_buf.len().saturating_add(n) > MAX_PLAN_BYTES {
                        return Err(SyncError::refused(
                            "unison stderr output exceeded 64 MiB safety limit",
                        ));
                    }
                    stderr_buf.extend_from_slice(&chunk[..n]);
                }
            }
            if out_ready {
                let n = read_retrying(stdout, &mut chunk)?;
                if n == 0 {
                    return Ok(PlanReadOutcome::Eof);
                }
                if stdout_buf.len().saturating_add(n) > MAX_PLAN_BYTES {
                    return Err(SyncError::refused(
                        "unison reconciliation output exceeded 64 MiB safety limit",
                    ));
                }
                stdout_buf.extend_from_slice(&chunk[..n]);
            }
            idle_since = None;
            idle_deadline = deadline_after(PLAN_IDLE_TIMEOUT);
            continue;
        }

        // Both pipes quiet for PROMPT_IDLE_MS: inspect ONLY the final newline-free tail (O(1)).
        let tail = last_newline_free_tail(stdout_buf);
        let tail_str = String::from_utf8_lossy(tail);
        let trimmed = tail_str.trim();

        if matches!(
            trimmed,
            "Proceed with propagating updates? []" | "Proceed with propagating updates?"
        ) {
            return Ok(PlanReadOutcome::PromptReached);
        }

        if matches!(
            trimmed,
            "Press return to continue.[<ret>]" | "Press return to continue."
        ) {
            let full_out = String::from_utf8_lossy(stdout_buf);
            let full_err = String::from_utf8_lossy(stderr_buf);
            if !has_reconciling_header(&full_err)
                && !has_reconciling_header(&full_out)
                && full_out.contains("Warning: No archive files were found")
            {
                return Ok(PlanReadOutcome::MissingArchive);
            }
            return Err(SyncError::refused(
                "unison paused at an unexpected 'Press return to continue' prompt",
            ));
        }

        let started_idle = *idle_since.get_or_insert(now);
        if now.saturating_duration_since(started_idle) >= UNEXPECTED_PROMPT_IDLE
            && looks_like_prompt(trimmed)
        {
            return Err(SyncError::refused(format!(
                "unison stopped at an unexpected interactive prompt: '{trimmed}'"
            )));
        }
    }
}

fn last_newline_free_tail(buf: &[u8]) -> &[u8] {
    match buf.iter().rposition(|&b| b == b'\n') {
        Some(idx) => &buf[idx + 1..],
        None => buf,
    }
}

fn looks_like_prompt(trimmed: &str) -> bool {
    !trimmed.is_empty()
        && (trimmed.ends_with("[]")
            || trimmed.ends_with("[f]")
            || trimmed.ends_with("[<ret>]")
            || trimmed.ends_with("[y/n]")
            || trimmed.ends_with('?'))
}

fn abort_child(
    mut stdin: Option<ChildStdin>,
    stdout: ChildStdout,
    stderr: ChildStderr,
    mut child: SupervisedChild,
) {
    if let Some(mut s) = stdin.take() {
        let _ = s.write_all(b"n\nq\n");
        let _ = s.flush();
    }
    drop(stdout);
    drop(stderr);
    let wait_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < wait_deadline => {
                thread::sleep(Duration::from_millis(20));
            }
            _ => {
                child.kill();
                break;
            }
        }
    }
}

/// Enrolls or re-enrolls a folder by forcing the laptop's copy onto the control center and
/// initializing fresh archives.
pub fn run_enroll(run: &UnisonRun<'_>) -> Result<ApplySummary, SyncError> {
    let mut cmd = run.command()?;
    cmd.args(["-batch", "-ignorearchives"])
        .arg("-force")
        .arg(run.local_root);

    let mut child = run.spawn(
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    )?;
    let stdout = child.take_stdout();
    let stderr = child.take_stderr();
    finish_propagation(
        run,
        &mut child,
        Capture::new(stdout, Vec::new(), CaptureLimit::Tail(DIAGNOSTIC_TAIL)),
        Capture::new(stderr, Vec::new(), CaptureLimit::Tail(DIAGNOSTIC_TAIL)),
    )
}

/// Waits for a propagating Unison run to exit and parses its summary. Only the output tails are
/// kept: the summary line comes last, and Unison may report every transferred path before it.
fn finish_propagation(
    run: &UnisonRun<'_>,
    child: &mut SupervisedChild,
    mut stdout: Capture<ChildStdout>,
    mut stderr: Capture<ChildStderr>,
) -> Result<ApplySummary, SyncError> {
    let status = drain_until_exit(
        child,
        &mut stdout,
        &mut stderr,
        deadline_after(PROPAGATION_TIMEOUT),
    )?
    .into_status(run.unison_cmd, PROPAGATION_TIMEOUT, true)?;
    finalize_batch_summary(
        run,
        &Output {
            status,
            stdout: stdout.bytes,
            stderr: stderr.bytes,
        },
    )
}

/// Explains a Unison run that ended before it could plan or propagate anything.
fn run_failure(run: &UnisonRun<'_>, code: Option<i32>, stderr: &[u8], stdout: &[u8]) -> SyncError {
    app_guard::reported_failure(stderr, run.server_name).unwrap_or_else(|| {
        SyncError::CommandFailed {
            command: run.unison_cmd.to_owned(),
            code,
            stderr_tail: stderr_tail(stderr).or_else(|| stderr_tail(stdout)),
        }
    })
}

fn finalize_batch_summary(run: &UnisonRun<'_>, output: &Output) -> Result<ApplySummary, SyncError> {
    let exit_code = output.status.code().unwrap_or(3);
    let mut summary = parse_apply_output(
        &String::from_utf8_lossy(&output.stdout),
        &String::from_utf8_lossy(&output.stderr),
        exit_code,
    );
    if exit_code >= 3 && summary.raw_summary.is_none() {
        return Err(run_failure(
            run,
            output.status.code(),
            &output.stderr,
            &output.stdout,
        ));
    }
    if exit_code >= 2 && summary.failed == 0 {
        summary.failed = 1;
    }
    Ok(summary)
}

fn is_reconciling_line(raw_line: &str) -> bool {
    raw_line
        .rsplit('\r')
        .next()
        .is_some_and(|segment| segment.trim() == "Reconciling changes")
}

fn has_reconciling_header(text: &str) -> bool {
    text.lines().any(is_reconciling_line)
}

/// Strictly parses Unison's fixed-column reconciliation table from `stdout` and verifies the
/// parsed action count against the `N items will be synced, M skipped` line (emitted on `stderr`
/// by Unison 2.54, or on `stdout` when streams are merged).
///
/// Rejects unexpected lines (such as filenames containing embedded newlines), control characters,
/// path traversal, or any mismatch between parsed actions and Unison's reported item counts.
pub fn parse_plan_output(stdout: &str, stderr: &str) -> Result<Vec<PlannedAction>, SyncError> {
    if !has_reconciling_header(stderr) && !has_reconciling_header(stdout) {
        return Err(SyncError::refused(
            "unison output missing 'Reconciling changes' header; refusing to proceed",
        ));
    }

    let mut lines = stdout.lines().peekable();
    // If streams were combined in a caller/test, advance past `Reconciling changes` on stdout.
    if has_reconciling_header(stdout) {
        for raw in lines.by_ref() {
            if is_reconciling_line(raw) {
                break;
            }
        }
    }

    // Skip leading blank lines (including `\r`-cleared progress spinner lines) and consume the
    // single `<left_root>  <right_root>` header line.
    let mut found_roots_header = false;
    for raw in lines.by_ref() {
        let visible = raw.rsplit('\r').next().unwrap_or("");
        if visible.trim().is_empty() {
            continue;
        }
        found_roots_header = true;
        break;
    }
    if !found_roots_header {
        return Err(SyncError::refused(
            "unison plan missing root header line; refusing to proceed",
        ));
    }

    // Parse EVERY non-empty line in the table strictly by fixed columns until the blank line /
    // count footer / final prompt.
    let mut actions = Vec::new();
    let mut expected_count: Option<usize> = None;

    for raw in lines.by_ref() {
        let line = raw.trim_end_matches('\r');
        if line.trim().is_empty() {
            break;
        }
        if let Some(total) = parse_plan_count_line(line) {
            expected_count = Some(total);
            break;
        }
        actions.push(parse_fixed_plan_line(line)?);
    }

    // After the blank line terminating the table, only optional count/byte-summary lines and the
    // final prompt are permitted on stdout (reject stray lines such as forged text after a blank
    // line inside a filename!).
    for raw in lines {
        let line = raw.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(total) = parse_plan_count_line(line) {
            expected_count = Some(total);
            continue;
        }
        if trimmed.contains(" to be synced from ") {
            continue;
        }
        if matches!(
            trimmed,
            "Proceed with propagating updates? []" | "Proceed with propagating updates?"
        ) {
            break;
        }
        return Err(SyncError::refused(format!(
            "unexpected trailing line in unison plan output: '{line}'"
        )));
    }

    if expected_count.is_none() {
        expected_count = find_plan_count_after_reconciling(stderr);
    }

    let Some(expected) = expected_count else {
        return Err(SyncError::refused(
            "unison plan missing 'items will be synced' count line; refusing to proceed",
        ));
    };
    if actions.len() != expected {
        return Err(SyncError::refused(format!(
            "unison plan item count mismatch: parsed {} action(s), unison reported {expected}",
            actions.len()
        )));
    }
    Ok(actions)
}

fn find_plan_count_after_reconciling(text: &str) -> Option<usize> {
    let mut seen_reconciling = false;
    for raw in text.lines() {
        if is_reconciling_line(raw) {
            seen_reconciling = true;
            continue;
        }
        if seen_reconciling && let Some(total) = parse_plan_count_line(raw.trim_end_matches('\r')) {
            return Some(total);
        }
    }
    None
}

fn parse_plan_count_line(line: &str) -> Option<usize> {
    // Unison prints: `<N> items will be synced, <M> skipped`
    let (left, right) = line.trim().split_once(" will be synced, ")?;
    let synced = left.split_whitespace().next()?.parse::<usize>().ok()?;
    let skipped_part = right.strip_suffix(" skipped")?;
    let skipped = skipped_part.trim().parse::<usize>().ok()?;
    synced.checked_add(skipped)
}

fn parse_fixed_plan_line(line: &str) -> Result<PlannedAction, SyncError> {
    // Unison 2.54 (`src/uitext.ml`) fixed columns:
    //   [0..9]   left status (8 chars + 1 space)
    //   [9..14]  arrow (`<====`, `====>`, `<----`, `---->`, `<-?->`)
    //   [14..15] space
    //   [15..26] right status (10 chars + 1 space)
    //   [26..]   literal path followed by two trailing spaces
    const LEFT_END: usize = 9;
    const ARROW_END: usize = 14;
    const RIGHT_START: usize = 15;
    const PATH_START: usize = 26;

    if line.len() < PATH_START
        || !line.is_char_boundary(LEFT_END)
        || !line.is_char_boundary(ARROW_END)
        || !line.is_char_boundary(RIGHT_START)
        || !line.is_char_boundary(PATH_START)
    {
        return Err(SyncError::refused(format!(
            "unexpected line in unison reconciliation plan: '{line}'"
        )));
    }

    let arrow = &line[LEFT_END..ARROW_END];
    let (direction, is_conflict) = match arrow {
        "<====" => (SyncDirection::ServerToLaptop, true),
        "====>" => (SyncDirection::LaptopToServer, true),
        "<-?->" => (SyncDirection::Unresolved, true),
        "<----" => (SyncDirection::ServerToLaptop, false),
        "---->" => (SyncDirection::LaptopToServer, false),
        _ => {
            return Err(SyncError::refused(format!(
                "unexpected arrow '{arrow}' in unison reconciliation plan line: '{line}'"
            )));
        }
    };

    if &line[ARROW_END..RIGHT_START] != " " {
        return Err(SyncError::refused(format!(
            "malformed column separator in unison plan line: '{line}'"
        )));
    }

    let left_status = line[..LEFT_END].trim().to_owned();
    let right_status = line[RIGHT_START..PATH_START].trim().to_owned();
    let raw_path = &line[PATH_START..];
    let path = raw_path.strip_suffix("  ").unwrap_or(raw_path).to_owned();

    if path.is_empty() {
        return Err(SyncError::refused(format!(
            "unison plan line has empty path: '{line}'"
        )));
    }
    if path.chars().any(char::is_control) {
        return Err(SyncError::refused(
            "unison reported path containing control characters; refusing to proceed",
        ));
    }
    if path.starts_with('/') || path.split('/').any(|seg| seg == "..") {
        return Err(SyncError::refused(format!(
            "unison reported unsafe path outside folder: '{path}'"
        )));
    }

    Ok(PlannedAction {
        direction,
        is_conflict,
        left_status,
        right_status,
        path,
    })
}

/// Parses Unison's completion or incomplete summary line.
#[must_use]
pub fn parse_apply_output(stdout: &str, stderr: &str, exit_code: i32) -> ApplySummary {
    let mut summary = ApplySummary {
        exit_code,
        ..ApplySummary::default()
    };

    // Prefer `stderr` (where Unison emits completion lines) and only fall back to `stdout` if
    // `stderr` carried no summary line, preventing filenames on `stdout` from overriding counts.
    for text in [stderr, stdout] {
        let mut found = false;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("Synchronization complete")
                || trimmed.starts_with("Synchronization incomplete")
                || trimmed.starts_with("Nothing to do:")
            {
                summary.raw_summary = Some(trimmed.to_owned());
                if let Some(counts) = parse_counts_tuple(trimmed) {
                    // Unison's `transferred` includes partially transferred items.
                    summary.transferred = counts.transferred.saturating_sub(counts.partial);
                    summary.partial = counts.partial;
                    summary.skipped = counts.skipped;
                    summary.failed = counts.failed;
                    summary.not_started = counts.not_started;
                }
                found = true;
            }
        }
        if found {
            break;
        }
    }
    summary
}

/// Counts from the parenthesized tail of Unison 2.54's summary line (`src/uitext.ml`):
/// `(N items transferred, [P partially transferred, ]S skipped, F failed[, U not started])`.
#[derive(Debug, Default, PartialEq, Eq)]
struct SummaryCounts {
    transferred: usize,
    partial: usize,
    skipped: usize,
    failed: usize,
    not_started: usize,
}

fn parse_counts_tuple(line: &str) -> Option<SummaryCounts> {
    let start = line.rfind('(')?;
    let end = line[start..].find(')')? + start;
    let inner = &line[(start + 1)..end];
    let mut counts = SummaryCounts::default();
    let mut matched_any = false;
    for part in inner.split(',') {
        let mut words = part.split_whitespace();
        let Some(num) = words.next().and_then(|w| w.parse::<usize>().ok()) else {
            continue;
        };
        let rest = part.to_ascii_lowercase();
        let slot = if rest.contains("partially transferred") {
            &mut counts.partial
        } else if rest.contains("transferred") {
            &mut counts.transferred
        } else if rest.contains("skipped") {
            &mut counts.skipped
        } else if rest.contains("failed") {
            &mut counts.failed
        } else if rest.contains("not started") {
            &mut counts.not_started
        } else {
            continue;
        };
        *slot = num;
        matched_any = true;
    }
    matched_any.then_some(counts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_unison_plan_with_chgd_dir_spaces_and_arrows_in_names() {
        let stdout = concat!(
            "\n",
            "laptop         server             \n",
            "changed  <==== changed    conflict.txt  \n",
            "changed  <==== changed     leading-space.txt  \n",
            "new file <==== chgd dir   sub  \n",
            "         <---- new file   trail   \n",
            "         <---- new file   x <==== y  \n",
            "         <---- deleted    del1.txt  \n",
            "deleted  ---->            removed_on_laptop.txt  \n",
            "new file ---->            Proceed with propagating updates?.txt  \n",
            "\n",
            "Proceed with propagating updates? [] ",
        );
        let stderr = concat!(
            "Unison 2.54.0 (ocaml 5.4.1): Contacting server...\n",
            "Looking for changes\n",
            "| conflict.txt\r              \rReconciling changes\n",
            "\n",
            "8 items will be synced, 0 skipped\n",
            "0 B to be synced from laptop to server\n",
            "15 B to be synced from server to laptop\n",
        );

        let actions = parse_plan_output(stdout, stderr).unwrap();
        assert_eq!(actions.len(), 8);
        assert_eq!(actions[0].path, "conflict.txt");
        assert_eq!(actions[1].path, " leading-space.txt");
        assert!(actions[1].laptop_loses_conflict());
        assert_eq!(actions[2].right_status, "chgd dir");
        assert_eq!(actions[2].path, "sub");
        assert!(actions[2].laptop_loses_conflict());
        assert_eq!(actions[3].path, "trail ");
        assert_eq!(actions[4].direction, SyncDirection::ServerToLaptop);
        assert!(!actions[4].is_conflict);
        assert_eq!(actions[4].path, "x <==== y");
        assert_eq!(actions[7].path, "Proceed with propagating updates?.txt");
    }

    #[test]
    fn rejects_newline_injected_filename_and_count_mismatch() {
        let stderr = "Reconciling changes\n\n2 items will be synced, 0 skipped\n";
        let hostile = concat!(
            "\n",
            "laptop         server             \n",
            "         <---- new file   a\n",
            "Proceed with propagating updates? x  \n",
            "         <---- deleted    important.txt  \n",
            "\n",
            "Proceed with propagating updates? [] ",
        );

        assert!(parse_plan_output(hostile, stderr).is_err());

        let count_mismatch = concat!(
            "\n",
            "laptop         server             \n",
            "         <---- new file   only_one.txt  \n",
            "\n",
            "Proceed with propagating updates? [] ",
        );

        assert!(parse_plan_output(count_mismatch, stderr).is_err());
    }

    #[test]
    fn parses_complete_incomplete_and_partially_transferred_summaries() {
        let stderr = "Synchronization incomplete at 19:18:18  (5 items transferred, 1 partially transferred, 2 skipped, 3 failed)\n";
        let sum = parse_apply_output("", stderr, 2);
        assert_eq!(sum.transferred, 4);
        assert_eq!(sum.partial, 1);
        assert_eq!(sum.skipped, 2);
        assert_eq!(sum.failed, 3);
        assert!(sum.raw_summary.is_some());
        assert!(!sum.is_complete());
    }

    #[test]
    fn partial_only_completion_is_reported_incomplete() {
        // Unison reports "complete" and exits 1 when items were only partially transferred.
        let stderr = "Synchronization complete at 10:00:00  (3 items transferred, 2 partially transferred, 0 skipped, 0 failed)\n";
        let sum = parse_apply_output("", stderr, 1);
        assert_eq!((sum.transferred, sum.partial, sum.failed), (1, 2, 0));
        assert!(!sum.is_complete());
        assert_eq!(
            sum.incomplete_reason().as_deref(),
            Some("2 item(s) only partially transferred")
        );

        let stderr = "Synchronization incomplete at 10:00:00  (1 item transferred, 0 skipped, 1 failed, 4 not started)\n";
        let sum = parse_apply_output("", stderr, 2);
        assert_eq!((sum.transferred, sum.failed, sum.not_started), (1, 1, 4));
        assert_eq!(
            sum.incomplete_reason().as_deref(),
            Some("1 transfer(s) failed, 4 item(s) not started")
        );

        let complete = parse_apply_output(
            "",
            "Synchronization complete at 10:00:00  (2 items transferred, 0 skipped, 0 failed)\n",
            0,
        );
        assert!(complete.is_complete());
        assert_eq!(complete.incomplete_reason(), None);
    }
}
