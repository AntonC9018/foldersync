//! Deadline-bounded subprocess supervision shared by the SSH and Unison helpers.
//!
//! `ConnectTimeout` and SSH keepalives do not bound a remote command that stalls after the
//! connection is up (for example a `find` blocked on storage), and a Unison run can stall after
//! closing one of its pipes. Every external command therefore drains its output and waits for exit
//! under a single deadline; on expiry the child is killed and reaped so it never outlives the
//! folder lock held by the caller.

use std::io::Read as _;
use std::process::{Child, ChildStderr, ChildStdout, Command, ExitStatus, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};

use crate::error::SyncError;

/// Longest single `poll` wait, so exit and deadline checks stay responsive.
const POLL_STEP: Duration = Duration::from_millis(100);
/// How long to keep draining pipes after the child exits. A descendant that inherited a pipe
/// (such as an OpenSSH `ControlPersist` master holding stderr) must not stall the caller.
const EXIT_DRAIN_GRACE: Duration = Duration::from_secs(1);

/// Result of waiting for a child under a deadline.
#[derive(Debug)]
pub enum WaitOutcome {
    Exited(ExitStatus),
    /// The deadline passed; the child has been killed and reaped.
    TimedOut,
}

/// Returns the instant `timeout` from now, saturating instead of panicking on overflow.
#[must_use]
pub fn deadline_after(timeout: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(timeout).unwrap_or(now)
}

/// Builds the timeout error for a command killed after `timeout`.
#[must_use]
pub fn timed_out(command: &str, timeout: Duration, may_have_applied_changes: bool) -> SyncError {
    SyncError::CommandTimedOut {
        command: command.to_owned(),
        seconds: timeout.as_secs(),
        may_have_applied_changes,
    }
}

/// Spawns `cmd` with stdin closed and piped output, then collects its output under `timeout`.
pub fn output_with_timeout(
    cmd: &mut Command,
    label: &str,
    timeout: Duration,
) -> Result<Output, SyncError> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let mut out = Vec::new();
    let mut err = Vec::new();
    match drain_until_exit(
        &mut child,
        stdout,
        stderr,
        &mut out,
        &mut err,
        deadline_after(timeout),
    )? {
        WaitOutcome::Exited(status) => Ok(Output {
            status,
            stdout: out,
            stderr: err,
        }),
        WaitOutcome::TimedOut => Err(timed_out(label, timeout, false)),
    }
}

/// Appends everything `child` writes to `stdout` / `stderr` into the buffers and waits for it to
/// exit, all before `deadline`. Pipes passed as `None` are treated as already closed.
pub fn drain_until_exit(
    child: &mut Child,
    mut stdout: Option<ChildStdout>,
    mut stderr: Option<ChildStderr>,
    stdout_buf: &mut Vec<u8>,
    stderr_buf: &mut Vec<u8>,
    deadline: Instant,
) -> Result<WaitOutcome, SyncError> {
    let mut exited: Option<(ExitStatus, Instant)> = None;
    let mut chunk = [0u8; 8192];
    loop {
        let now = Instant::now();
        if exited.is_none()
            && let Some(status) = child.try_wait()?
        {
            exited = Some((status, now));
        }
        let pipes_closed = stdout.is_none() && stderr.is_none();
        if let Some((status, at)) = exited
            && (pipes_closed || now.saturating_duration_since(at) >= EXIT_DRAIN_GRACE)
        {
            return Ok(WaitOutcome::Exited(status));
        }
        if now >= deadline {
            kill_and_reap(child);
            return Ok(WaitOutcome::TimedOut);
        }
        let step = deadline.saturating_duration_since(now).min(POLL_STEP);
        if pipes_closed {
            thread::sleep(step.min(Duration::from_millis(10)));
            continue;
        }

        let (out_ready, err_ready) = poll_ready(stdout.as_ref(), stderr.as_ref(), step)?;
        if out_ready && let Some(pipe) = stdout.as_mut() {
            let n = pipe.read(&mut chunk)?;
            if n == 0 {
                stdout = None;
            } else {
                stdout_buf.extend_from_slice(&chunk[..n]);
            }
        }
        if err_ready && let Some(pipe) = stderr.as_mut() {
            let n = pipe.read(&mut chunk)?;
            if n == 0 {
                stderr = None;
            } else {
                stderr_buf.extend_from_slice(&chunk[..n]);
            }
        }
    }
}

/// Waits up to `timeout` for readability (or hang-up) on whichever pipes are still open.
fn poll_ready(
    stdout: Option<&ChildStdout>,
    stderr: Option<&ChildStderr>,
    timeout: Duration,
) -> Result<(bool, bool), SyncError> {
    let step_ns = i64::try_from(timeout.as_nanos()).unwrap_or(i64::MAX);
    let ts = Timespec {
        tv_sec: step_ns / 1_000_000_000,
        tv_nsec: step_ns % 1_000_000_000,
    };
    let mut fds = Vec::with_capacity(2);
    if let Some(p) = stdout {
        fds.push(PollFd::new(p, PollFlags::IN));
    }
    if let Some(p) = stderr {
        fds.push(PollFd::new(p, PollFlags::IN));
    }
    match poll(&mut fds, Some(&ts)) {
        Ok(_) => {}
        Err(rustix::io::Errno::INTR) => return Ok((false, false)),
        Err(e) => {
            return Err(SyncError::Io(std::io::Error::from_raw_os_error(
                e.raw_os_error(),
            )));
        }
    }
    let mut ready = fds.iter().map(|fd| !fd.revents().is_empty());
    let out_ready = stdout.is_some() && ready.next().unwrap_or(false);
    let err_ready = stderr.is_some() && ready.next().unwrap_or(false);
    Ok((out_ready, err_ready))
}

/// Kills `child` (ignoring an already-exited race) and reaps it so no zombie remains.
pub fn kill_and_reap(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_output_and_exit_status() {
        let out = output_with_timeout(
            Command::new("sh").args(["-c", "printf out; printf err >&2; exit 3"]),
            "sh",
            Duration::from_secs(10),
        )
        .unwrap();
        assert_eq!(out.stdout, b"out");
        assert_eq!(out.stderr, b"err");
        assert_eq!(out.status.code(), Some(3));
    }

    #[test]
    fn kills_a_command_that_stalls_with_open_pipes() {
        let started = Instant::now();
        let err = output_with_timeout(
            Command::new("sh").args(["-c", "exec sleep 30"]),
            "stall",
            Duration::from_millis(300),
        )
        .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(matches!(
            err,
            SyncError::CommandTimedOut {
                may_have_applied_changes: false,
                ..
            }
        ));
    }

    #[test]
    fn deadline_still_applies_after_stdout_closes() {
        // Closing stdout early must not switch to an unbounded wait on stderr / exit.
        let mut child = Command::new("sh")
            .args(["-c", "exec 1>&-; exec sleep 30"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (stdout, stderr) = (child.stdout.take(), child.stderr.take());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let outcome = drain_until_exit(
            &mut child,
            stdout,
            stderr,
            &mut out,
            &mut err,
            deadline_after(Duration::from_millis(300)),
        )
        .unwrap();
        assert!(matches!(outcome, WaitOutcome::TimedOut));
        assert!(child.try_wait().unwrap().is_some(), "child must be reaped");
    }

    #[test]
    fn does_not_wait_for_a_descendant_that_inherited_a_pipe() {
        let started = Instant::now();
        let out = output_with_timeout(
            Command::new("sh").args(["-c", "sleep 30 >&2 & echo done"]),
            "sh",
            Duration::from_secs(20),
        )
        .unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout, b"done\n");
        assert!(started.elapsed() < Duration::from_secs(10));
    }
}
