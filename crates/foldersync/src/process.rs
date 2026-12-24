//! Deadline-bounded subprocess supervision shared by the SSH and Unison helpers.
//!
//! `ConnectTimeout` and SSH keepalives do not bound a remote command that stalls after the
//! connection is up (for example a `find` blocked on storage), and a Unison run can stall after
//! closing one of its pipes. Every external command therefore runs in its own process group,
//! drains its output into bounded buffers, and waits for exit under a single deadline. On expiry,
//! on oversized output, and on any error, the whole group is killed and the child reaped, so
//! neither it nor a helper it started outlives the folder lock held by the caller.

use std::io::{self, Read};
use std::os::fd::AsFd;
use std::os::unix::process::CommandExt as _;
use std::process::{
    Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Output, Stdio,
};
use std::thread;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::process::{Pid, Signal, kill_process_group};

use crate::error::SyncError;

/// Longest single `poll` wait, so exit and deadline checks stay responsive.
const POLL_STEP: Duration = Duration::from_millis(100);
/// How long to keep draining pipes after the child exits. A descendant that inherited a pipe
/// (such as an OpenSSH `ControlPersist` master holding stderr) must not stall the caller.
const EXIT_DRAIN_GRACE: Duration = Duration::from_secs(1);
/// Most output any command may produce for the caller to parse in full (a remote listing or a
/// Unison reconciliation plan); more fails the command instead of exhausting memory.
pub const MAX_PARSED_OUTPUT: usize = 64 * 1024 * 1024;
/// Output kept from streams read only for diagnostics or trailing summary lines.
pub const DIAGNOSTIC_TAIL: usize = 1024 * 1024;

/// A child process spawned in its own process group. Unless it has exited and been reaped, it is
/// killed together with its process group and reaped when dropped, so no error path can leave it
/// (or a helper it started, such as `ssh`) running past the caller's folder lock.
#[derive(Debug)]
pub struct SupervisedChild {
    child: Child,
    reaped: bool,
}

impl SupervisedChild {
    /// Spawns `cmd` in a new process group.
    pub fn spawn(cmd: &mut Command) -> Result<Self, SyncError> {
        let child = cmd.process_group(0).spawn()?;
        Ok(Self {
            child,
            reaped: false,
        })
    }

    pub const fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.child.stdin.take()
    }

    pub const fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.stdout.take()
    }

    pub const fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.child.stderr.take()
    }

    /// Returns the exit status if the child has exited, reaping it.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        let status = self.child.try_wait()?;
        self.reaped |= status.is_some();
        Ok(status)
    }

    /// Asks the child's whole process group to terminate (a no-op once reaped).
    pub fn terminate(&self) {
        if !self.reaped {
            self.signal_group(Signal::TERM);
        }
    }

    /// Kills the child's whole process group and reaps the child (a no-op once reaped).
    pub fn kill(&mut self) {
        if self.reaped {
            return;
        }
        self.signal_group(Signal::KILL);
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.reaped = true;
    }

    /// The unreaped child keeps its PID, and with it the process group ID, from being reused.
    fn signal_group(&self, signal: Signal) {
        if let Some(pgid) = i32::try_from(self.child.id()).ok().and_then(Pid::from_raw) {
            let _ = kill_process_group(pgid, signal);
        }
    }
}

impl Drop for SupervisedChild {
    fn drop(&mut self) {
        self.kill();
    }
}

/// How much of one output stream [`drain_until_exit`] keeps.
#[derive(Debug, Clone, Copy)]
pub enum CaptureLimit {
    /// Keep everything, but stop the command once the stream exceeds this many bytes.
    Bounded(usize),
    /// Keep only the most recent output: at least the last this-many bytes, at most twice that.
    Tail(usize),
}

/// One child output stream and the bytes kept from it.
#[derive(Debug)]
pub struct Capture<P> {
    pipe: Option<P>,
    pub bytes: Vec<u8>,
    limit: CaptureLimit,
}

impl<P: Read + AsFd> Capture<P> {
    /// Captures `pipe` (treated as closed if `None`), appending to `bytes`.
    pub const fn new(pipe: Option<P>, bytes: Vec<u8>, limit: CaptureLimit) -> Self {
        Self { pipe, bytes, limit }
    }

    /// A stream that is not captured.
    pub const fn none() -> Self {
        Self::new(None, Vec::new(), CaptureLimit::Bounded(0))
    }

    /// Reads one chunk from the ready pipe, closing it at end of file. Returns `false` if a
    /// bounded capture overflowed.
    fn read_ready(&mut self, chunk: &mut [u8]) -> io::Result<bool> {
        let Some(pipe) = self.pipe.as_mut() else {
            return Ok(true);
        };
        let n = read_retrying(pipe, chunk)?;
        if n == 0 {
            self.pipe = None;
            return Ok(true);
        }
        match self.limit {
            CaptureLimit::Bounded(max) => {
                if self.bytes.len().saturating_add(n) > max {
                    return Ok(false);
                }
                self.bytes.extend_from_slice(&chunk[..n]);
            }
            CaptureLimit::Tail(max) => {
                self.bytes.extend_from_slice(&chunk[..n]);
                if self.bytes.len() > max.saturating_mul(2) {
                    let excess = self.bytes.len() - max;
                    self.bytes.drain(..excess);
                }
            }
        }
        Ok(true)
    }
}

/// Reads from `pipe`, retrying reads interrupted by a signal.
pub fn read_retrying(pipe: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match pipe.read(buf) {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

/// Result of waiting for a child under a deadline. Unless it exited, the child has been killed
/// together with its process group and reaped.
#[derive(Debug)]
pub enum WaitOutcome {
    Exited(ExitStatus),
    /// The deadline passed before the child exited.
    TimedOut,
    /// A [`CaptureLimit::Bounded`] stream produced more output than its limit.
    OutputLimitExceeded {
        limit: usize,
    },
}

impl WaitOutcome {
    /// Returns the exit status, or the error describing why `command` did not finish: killed
    /// after `timeout`, or for producing too much output.
    pub fn into_status(
        self,
        command: &str,
        timeout: Duration,
        may_have_applied_changes: bool,
    ) -> Result<ExitStatus, SyncError> {
        match self {
            Self::Exited(status) => Ok(status),
            Self::TimedOut => Err(SyncError::CommandTimedOut {
                command: command.to_owned(),
                seconds: timeout.as_secs(),
                may_have_applied_changes,
            }),
            Self::OutputLimitExceeded { limit } => Err(SyncError::refused(format!(
                "{command} output exceeded the {} MiB safety limit",
                limit / (1024 * 1024)
            ))),
        }
    }
}

/// Returns the instant `timeout` from now, saturating instead of panicking on overflow.
#[must_use]
pub fn deadline_after(timeout: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(timeout).unwrap_or(now)
}

/// Runs `cmd` with stdin closed; see [`output_with_stdin`].
pub fn output_with_timeout(
    cmd: &mut Command,
    label: &str,
    timeout: Duration,
) -> Result<Output, SyncError> {
    output_with_stdin(cmd, Stdio::null(), label, timeout)
}

/// Spawns `cmd` reading `stdin`, then collects its output under `timeout`. Stdout is kept in full
/// up to [`MAX_PARSED_OUTPUT`] (more fails the command); stderr keeps a diagnostic tail.
pub fn output_with_stdin(
    cmd: &mut Command,
    stdin: Stdio,
    label: &str,
    timeout: Duration,
) -> Result<Output, SyncError> {
    let mut child = SupervisedChild::spawn(
        cmd.stdin(stdin)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    )?;
    let mut stdout = Capture::new(
        child.take_stdout(),
        Vec::new(),
        CaptureLimit::Bounded(MAX_PARSED_OUTPUT),
    );
    let mut stderr = Capture::new(
        child.take_stderr(),
        Vec::new(),
        CaptureLimit::Tail(DIAGNOSTIC_TAIL),
    );
    let status = drain_until_exit(
        &mut child,
        &mut stdout,
        &mut stderr,
        deadline_after(timeout),
    )?
    .into_status(label, timeout, false)?;
    Ok(Output {
        status,
        stdout: stdout.bytes,
        stderr: stderr.bytes,
    })
}

/// Waits until `pipe` delivers output, discarding it. Returns `false` if it closes first.
pub fn wait_for_output(
    pipe: &mut ChildStdout,
    label: &str,
    timeout: Duration,
) -> Result<bool, SyncError> {
    let deadline = deadline_after(timeout);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(SyncError::CommandTimedOut {
                command: label.to_owned(),
                seconds: timeout.as_secs(),
                may_have_applied_changes: false,
            });
        }
        if poll_ready(Some(pipe), None, left.min(POLL_STEP))?.0 {
            return Ok(read_retrying(pipe, &mut [0u8; 64])? > 0);
        }
    }
}

/// Captures everything `child` writes to `stdout` / `stderr` and waits for it to exit, all before
/// `deadline`. Once the child has exited, its status is returned even if a descendant holding a
/// pipe open keeps draining past the deadline (for at most [`EXIT_DRAIN_GRACE`]).
///
/// On any outcome other than an exit, and on any error, the child is killed with its process group
/// and reaped.
pub fn drain_until_exit(
    child: &mut SupervisedChild,
    stdout: &mut Capture<ChildStdout>,
    stderr: &mut Capture<ChildStderr>,
    deadline: Instant,
) -> Result<WaitOutcome, SyncError> {
    let outcome = drain_inner(child, stdout, stderr, deadline);
    if !matches!(outcome, Ok(WaitOutcome::Exited(_))) {
        child.kill();
    }
    outcome
}

fn drain_inner(
    child: &mut SupervisedChild,
    stdout: &mut Capture<ChildStdout>,
    stderr: &mut Capture<ChildStderr>,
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
        let pipes_closed = stdout.pipe.is_none() && stderr.pipe.is_none();
        // Before exit the command deadline applies; after it, only the drain grace.
        let step_deadline = match exited {
            Some((status, at)) => {
                let grace_end = at.checked_add(EXIT_DRAIN_GRACE).unwrap_or(at);
                if pipes_closed || now >= grace_end {
                    return Ok(WaitOutcome::Exited(status));
                }
                grace_end
            }
            None if now >= deadline => return Ok(WaitOutcome::TimedOut),
            None => deadline,
        };
        let step = step_deadline.saturating_duration_since(now).min(POLL_STEP);
        if pipes_closed {
            thread::sleep(step.min(Duration::from_millis(10)));
            continue;
        }

        let (out_ready, err_ready) = poll_ready(stdout.pipe.as_ref(), stderr.pipe.as_ref(), step)?;
        if out_ready && !stdout.read_ready(&mut chunk)? {
            return Ok(limit_exceeded(stdout.limit));
        }
        if err_ready && !stderr.read_ready(&mut chunk)? {
            return Ok(limit_exceeded(stderr.limit));
        }
    }
}

const fn limit_exceeded(limit: CaptureLimit) -> WaitOutcome {
    let (CaptureLimit::Bounded(limit) | CaptureLimit::Tail(limit)) = limit;
    WaitOutcome::OutputLimitExceeded { limit }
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

#[cfg(test)]
mod tests {
    use std::path::Path;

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
    fn fails_a_command_whose_stdout_exceeds_the_parse_limit() {
        let err = output_with_timeout(
            Command::new("sh").args(["-c", "exec yes"]),
            "flood",
            Duration::from_secs(60),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("flood output exceeded the 64 MiB"), "{err}");
    }

    fn spawn_piped(script: &str) -> SupervisedChild {
        SupervisedChild::spawn(
            Command::new("sh")
                .args(["-c", script])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
        )
        .unwrap()
    }

    fn drain(
        child: &mut SupervisedChild,
        limit: CaptureLimit,
        timeout: Duration,
    ) -> (Result<WaitOutcome, SyncError>, Vec<u8>, Vec<u8>) {
        let mut out = Capture::new(child.take_stdout(), Vec::new(), limit);
        let mut err = Capture::new(child.take_stderr(), Vec::new(), limit);
        let outcome = drain_until_exit(child, &mut out, &mut err, deadline_after(timeout));
        (outcome, out.bytes, err.bytes)
    }

    #[test]
    fn retries_reads_interrupted_by_a_signal() {
        struct InterruptedOnce(bool);
        impl Read for InterruptedOnce {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if !self.0 {
                    self.0 = true;
                    return Err(io::ErrorKind::Interrupted.into());
                }
                buf[0] = 7;
                Ok(1)
            }
        }
        let mut buf = [0u8; 1];
        assert_eq!(
            read_retrying(&mut InterruptedOnce(false), &mut buf).unwrap(),
            1
        );
        assert_eq!(buf, [7]);
    }

    #[test]
    fn deadline_still_applies_after_stdout_closes() {
        // Closing stdout early must not switch to an unbounded wait on stderr / exit.
        let mut child = spawn_piped("exec 1>&-; exec sleep 30");
        let (outcome, _, _) = drain(
            &mut child,
            CaptureLimit::Tail(64),
            Duration::from_millis(300),
        );
        assert!(matches!(outcome.unwrap(), WaitOutcome::TimedOut));
        assert!(child.reaped, "child must be reaped");
    }

    /// True while a process with `pid` exists (zombies included).
    fn process_exists(pid: &str) -> bool {
        Path::new("/proc").join(pid.trim()).exists()
    }

    #[test]
    fn stops_the_whole_process_group_when_output_exceeds_a_bounded_capture() {
        let tmp = tempfile::tempdir().unwrap();
        let pid_file = tmp.path().join("pid");
        let started = Instant::now();
        let mut child = spawn_piped(&format!(
            "sleep 30 & echo $! > '{}'; exec yes",
            pid_file.display()
        ));
        let (outcome, out, _) = drain(
            &mut child,
            CaptureLimit::Bounded(64 * 1024),
            Duration::from_secs(20),
        );
        assert!(matches!(
            outcome.unwrap(),
            WaitOutcome::OutputLimitExceeded { limit: 65_536 }
        ));
        assert!(out.len() <= 64 * 1024);
        assert!(started.elapsed() < Duration::from_secs(10));
        // The background `sleep` is in the same process group, so it is gone too.
        let pid = std::fs::read_to_string(&pid_file).unwrap();
        let gone_by = Instant::now() + Duration::from_secs(5);
        while process_exists(&pid) && Instant::now() < gone_by {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(!process_exists(&pid), "descendant {pid} survived");
    }

    #[test]
    fn tail_capture_keeps_only_the_most_recent_output() {
        let mut child = spawn_piped("head -c 100000 /dev/zero; printf END");
        let (outcome, out, _) = drain(
            &mut child,
            CaptureLimit::Tail(1024),
            Duration::from_secs(20),
        );
        assert!(
            outcome
                .unwrap()
                .into_status("sh", Duration::ZERO, false)
                .unwrap()
                .success()
        );
        assert!((1024..=2048).contains(&out.len()), "{}", out.len());
        assert!(out.ends_with(b"END"));
    }

    #[test]
    fn dropping_a_running_child_kills_its_process_group() {
        let mut child = spawn_piped("sleep 30 & echo $!; exec sleep 30");
        let mut stdout = child.take_stdout().unwrap();
        let mut pid = String::new();
        let mut byte = [0u8; 1];
        while read_retrying(&mut stdout, &mut byte).unwrap() == 1 && byte[0] != b'\n' {
            pid.push(char::from(byte[0]));
        }
        drop(child);
        let gone_by = Instant::now() + Duration::from_secs(5);
        while process_exists(&pid) && Instant::now() < gone_by {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(!process_exists(&pid), "descendant {pid} survived");
    }

    #[test]
    fn reports_an_exit_shortly_before_the_deadline_despite_a_lingering_pipe() {
        // The child exits well before the deadline, but a descendant holds stderr open past it.
        let mut child = spawn_piped("sleep 30 >&2 & sleep 0.2; exit 4");
        let (outcome, _, _) = drain(
            &mut child,
            CaptureLimit::Tail(64),
            Duration::from_millis(600),
        );
        match outcome.unwrap() {
            WaitOutcome::Exited(status) => assert_eq!(status.code(), Some(4)),
            other => panic!("expected the exit status, got {other:?}"),
        }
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
