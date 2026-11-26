//! Git repository access, per-repository state files, locking, and bounded subprocess execution.

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::process::{Pid, Signal, kill_process_group};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tempfile::NamedTempFile;

const MAX_CAPTURE_BYTES: usize = 64 * 1024 * 1024;

use crate::config::{RepoSettings, expand_path, expand_tilde};
use crate::error::GuardError;

/// Per-worktree reviewed ref so linked worktrees never share or clobber another checkout's review.
pub const REVIEWED_PREFIX: &str = "refs/worktree/fetch-guard/reviewed/";
/// Former shared ref location (adopted once per main worktree if present).
pub const SHARED_REVIEWED_PREFIX: &str = "refs/fetch-guard/reviewed/";
/// Where nix-config-updates, this tool's predecessor, kept its reviewed commit.
pub const LEGACY_REVIEWED_REF: &str = "refs/nix-config-updates/reviewed";
pub const STATE_DIR: &str = "fetch-guard";
/// Guard merges must not run hooks that incoming commits could have changed (husky, lefthook).
pub const NO_HOOKS: [&str; 2] = ["-c", "core.hooksPath=/dev/null"];

/// Output from a captured subprocess invocation.
#[derive(Debug, Clone)]
pub struct CmdOutput {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}

impl CmdOutput {
    #[must_use]
    pub const fn success(&self) -> bool {
        !self.timed_out && matches!(self.code, Some(0))
    }

    #[must_use]
    pub fn stderr_tail(&self) -> Option<String> {
        self.stderr
            .trim()
            .lines()
            .last()
            .map(ToOwned::to_owned)
            .filter(|s| !s.is_empty())
    }
}

fn set_nonblocking<Fd: std::os::fd::AsFd>(fd: &Fd) {
    if let Ok(flags) = fcntl_getfl(fd) {
        let _ = fcntl_setfl(fd, flags | OFlags::NONBLOCK);
    }
}

/// Drains available bytes from a non-blocking pipe into `dest` (capping retained bytes at
/// `MAX_CAPTURE_BYTES` while still discarding overflow to prevent pipe deadlocks).
/// Returns `true` when EOF or a fatal read error is reached.
fn drain_nonblocking<R: Read>(pipe: &mut R, dest: &mut Vec<u8>) -> bool {
    let mut chunk = [0u8; 8192];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => return true,
            Ok(n) => {
                if dest.len() < MAX_CAPTURE_BYTES {
                    let keep = (MAX_CAPTURE_BYTES - dest.len()).min(n);
                    dest.extend_from_slice(&chunk[..keep]);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => return false,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return true,
        }
    }
}

/// Runs a command with captured stdout/stderr and an optional wall-clock timeout.
///
/// Spawns the child in its own process group (`process_group(0)`) so a timeout kills the entire
/// process tree (including ssh / git credential helpers / remote helpers), and drains stdout/stderr
/// synchronously via non-blocking `poll` with bounded memory and a bounded post-exit drain window
/// so zero helper threads or FDs can ever leak when a grandchild keeps stdio open.
pub fn run_command_captured(
    cmd: &mut Command,
    timeout: Option<Duration>,
) -> Result<CmdOutput, GuardError> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut child = cmd.spawn()?;
    let child_pid = child.id();
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    if let Some(p) = &stdout_pipe {
        set_nonblocking(p);
    }
    if let Some(p) = &stderr_pipe {
        set_nonblocking(p);
    }

    let mut stdout_bytes = Vec::new();
    let mut stderr_bytes = Vec::new();
    let deadline = timeout.map(|limit| Instant::now() + limit);
    let mut status = None;
    let mut timed_out = false;
    let mut drain_deadline: Option<Instant> = None;

    loop {
        if let Some(p) = stdout_pipe.as_mut()
            && drain_nonblocking(p, &mut stdout_bytes)
        {
            stdout_pipe = None;
        }
        if let Some(p) = stderr_pipe.as_mut()
            && drain_nonblocking(p, &mut stderr_bytes)
        {
            stderr_pipe = None;
        }

        if status.is_none() && !timed_out {
            if let Some(st) = child.try_wait()? {
                status = Some(st);
                drain_deadline = Some(Instant::now() + Duration::from_millis(200));
            } else if let Some(dl) = deadline
                && Instant::now() >= dl
            {
                if let Ok(raw) = i32::try_from(child_pid)
                    && let Some(pgid) = Pid::from_raw(raw)
                {
                    let _ = kill_process_group(pgid, Signal::KILL);
                }
                let _ = child.kill();
                let _ = child.wait();
                timed_out = true;
                drain_deadline = Some(Instant::now() + Duration::from_millis(200));
            }
        }

        if (status.is_some() || timed_out) && (stdout_pipe.is_none() && stderr_pipe.is_none()) {
            break;
        }
        if let Some(dd) = drain_deadline
            && Instant::now() >= dd
        {
            break;
        }

        let mut poll_fds = Vec::with_capacity(2);
        if let Some(p) = &stdout_pipe {
            poll_fds.push(PollFd::new(p, PollFlags::IN));
        }
        if let Some(p) = &stderr_pipe {
            poll_fds.push(PollFd::new(p, PollFlags::IN));
        }
        let slice = Timespec {
            tv_sec: 0,
            tv_nsec: 25_000_000,
        };
        if poll_fds.is_empty() {
            std::thread::sleep(Duration::from_millis(25));
        } else {
            let _ = poll(&mut poll_fds, Some(&slice));
        }
    }

    drop(stdout_pipe);
    drop(stderr_pipe);

    Ok(CmdOutput {
        code: status.and_then(|s| s.code()),
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        timed_out,
    })
}

/// Tracking information for a repository's checked-out branch.
#[derive(Debug, Clone)]
pub struct Tracking {
    pub branch: String,
    pub remote: String,
    pub merge: String,
    pub upstream: String,
}

impl Tracking {
    #[must_use]
    pub fn reviewed_ref(&self) -> String {
        let suffix = self
            .upstream
            .strip_prefix("refs/remotes/")
            .unwrap_or(&self.upstream);
        format!("{REVIEWED_PREFIX}{suffix}")
    }

    #[must_use]
    pub fn shared_reviewed_ref(&self) -> String {
        let suffix = self
            .upstream
            .strip_prefix("refs/remotes/")
            .unwrap_or(&self.upstream);
        format!("{SHARED_REVIEWED_PREFIX}{suffix}")
    }
}

/// Exclusive advisory file lock held for one repository's mutating operations.
pub struct RepoLock {
    _file: File,
}

/// One guarded git repository.
#[derive(Debug)]
pub struct Repo {
    pub path: PathBuf,
    pub name: String,
    pub settings: RepoSettings,
    pub t3_auto_pull: bool,
    state_dir: OnceLock<PathBuf>,
}

impl Repo {
    #[must_use]
    pub fn new(path: PathBuf, settings: RepoSettings) -> Self {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        Self {
            path,
            name,
            settings,
            t3_auto_pull: false,
            state_dir: OnceLock::new(),
        }
    }

    #[must_use]
    pub fn path_str(&self) -> &str {
        self.path.to_str().unwrap_or("")
    }

    fn git_cmd(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new("git");
        cmd.arg("-C").arg(&self.path).args(args);
        cmd
    }

    /// Runs git, capturing stdout and stderr; returns `Err(CommandFailed)` on non-zero exit.
    pub fn run_checked(&self, args: &[&str]) -> Result<CmdOutput, GuardError> {
        let out = self.run_raw(args, None, &[])?;
        if !out.success() {
            return Err(GuardError::CommandFailed {
                command: format_git_cmd(&self.path, args),
                code: out.code,
                stderr_tail: out.stderr_tail(),
            });
        }
        Ok(out)
    }

    /// Runs git, capturing stdout and stderr, with optional timeout and extra env vars.
    pub fn run_raw(
        &self,
        args: &[&str],
        timeout: Option<Duration>,
        extra_env: &[(&str, String)],
    ) -> Result<CmdOutput, GuardError> {
        let mut cmd = self.git_cmd(args);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        run_command_captured(&mut cmd, timeout)
    }

    /// Runs git inheriting stdio (for interactive `apply` merges/rebases/pushes).
    pub fn run_inherited(&self, args: &[&str]) -> Result<Option<i32>, GuardError> {
        let status = self.git_cmd(args).status()?;
        Ok(status.code())
    }

    pub fn git(&self, args: &[&str]) -> Result<String, GuardError> {
        Ok(self.run_checked(args)?.stdout.trim().to_owned())
    }

    #[must_use]
    pub fn succeeds(&self, args: &[&str]) -> bool {
        self.run_raw(args, None, &[]).is_ok_and(|out| out.success())
    }

    #[must_use]
    pub fn rev(&self, name: &str) -> Option<String> {
        let target = format!("{name}^{{commit}}");
        let out = self
            .run_raw(&["rev-parse", "--verify", "--quiet", &target], None, &[])
            .ok()?;
        if !out.success() {
            return None;
        }
        let s = out.stdout.trim();
        if s.is_empty() {
            None
        } else {
            Some(s.to_owned())
        }
    }

    #[must_use]
    pub fn is_ancestor(&self, ancestor: &str, descendant: &str) -> bool {
        self.succeeds(&["merge-base", "--is-ancestor", ancestor, descendant])
    }

    #[must_use]
    pub fn merge_base(&self, a: &str, b: &str) -> Option<String> {
        let out = self.run_raw(&["merge-base", a, b], None, &[]).ok()?;
        let s = out.stdout.trim();
        if s.is_empty() {
            None
        } else {
            Some(s.to_owned())
        }
    }

    pub fn count(&self, revisions: &[&str]) -> Result<usize, GuardError> {
        let mut args = vec!["rev-list", "--count"];
        args.extend_from_slice(revisions);
        let text = self.git(&args)?;
        text.parse::<usize>()
            .map_err(|_| GuardError::refused(format!("invalid commit count: {text}")))
    }

    pub fn is_clean(&self) -> Result<bool, GuardError> {
        let out = self.git(&[
            "status",
            "--porcelain",
            "--untracked-files=no",
            "--ignore-submodules=dirty",
        ])?;
        Ok(out.is_empty())
    }

    pub fn tracking(&self) -> Result<Tracking, GuardError> {
        let branch = self
            .run_raw(&["symbolic-ref", "--quiet", "--short", "HEAD"], None, &[])?
            .stdout
            .trim()
            .to_owned();
        if branch.is_empty() {
            return Err(GuardError::refused("the checkout is not on a branch"));
        }
        let remote_key = format!("branch.{branch}.remote");
        let merge_key = format!("branch.{branch}.merge");
        let upstream_spec = format!("{branch}@{{upstream}}");
        let remote = self
            .run_raw(&["config", &remote_key], None, &[])?
            .stdout
            .trim()
            .to_owned();
        let merge = self
            .run_raw(&["config", &merge_key], None, &[])?
            .stdout
            .trim()
            .to_owned();
        let upstream = self
            .run_raw(
                &["rev-parse", "--symbolic-full-name", &upstream_spec],
                None,
                &[],
            )?
            .stdout
            .trim()
            .to_owned();
        if remote.is_empty() || remote == "." || !upstream.starts_with("refs/remotes/") {
            return Err(GuardError::refused(format!(
                "{branch} has no remote upstream"
            )));
        }
        Ok(Tracking {
            branch,
            remote,
            merge,
            upstream,
        })
    }

    pub fn set_reviewed(
        &self,
        tracking: &Tracking,
        commit: &str,
        reason: &str,
    ) -> Result<(), GuardError> {
        let msg = format!("fetch-guard: {reason}");
        let rref = tracking.reviewed_ref();
        self.run_checked(&["update-ref", "-m", &msg, &rref, commit])?;
        Ok(())
    }

    pub fn state_dir(&self) -> Result<&Path, GuardError> {
        if let Some(dir) = self.state_dir.get() {
            return Ok(dir.as_path());
        }
        let git_dir = self.git(&["rev-parse", "--path-format=absolute", "--git-dir"])?;
        let dir = PathBuf::from(git_dir).join(STATE_DIR);
        fs::create_dir_all(&dir)?;
        let _ = self.state_dir.set(dir);
        Ok(self.state_dir.get().expect("just set").as_path())
    }

    pub fn state_path(&self, name: &str) -> Result<PathBuf, GuardError> {
        Ok(self.state_dir()?.join(name))
    }

    #[must_use]
    pub fn read_state<T: DeserializeOwned + Default>(&self, name: &str) -> T {
        let Ok(path) = self.state_path(name) else {
            return T::default();
        };
        let Ok(content) = fs::read_to_string(path) else {
            return T::default();
        };
        serde_json::from_str(&content).unwrap_or_default()
    }

    pub fn write_state<T: Serialize>(&self, name: &str, data: &T) -> Result<(), GuardError> {
        let path = self.state_path(name)?;
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        let mut temp = NamedTempFile::new_in(dir)?;
        serde_json::to_writer(&mut temp, data)?;
        temp.persist(&path).map_err(|e| GuardError::Io(e.error))?;
        Ok(())
    }

    /// Returns the canonical `git-common-dir` shared by all worktrees of this repository, or an
    /// error if git cannot resolve it (never falling back to the working tree).
    pub fn common_dir_checked(&self) -> Result<PathBuf, GuardError> {
        let raw = self.git(&["rev-parse", "--path-format=absolute", "--git-common-dir"])?;
        if raw.is_empty() {
            return Err(GuardError::refused("could not determine git common dir"));
        }
        Ok(expand_path(&raw))
    }

    /// Best-effort canonical `git-common-dir` for grouping worktrees in parallel batches.
    #[must_use]
    pub fn common_dir(&self) -> PathBuf {
        self.common_dir_checked()
            .unwrap_or_else(|_| self.path.clone())
    }

    /// Serializes operations across sibling worktrees sharing the same `git-common-dir`.
    /// Always acquire this BEFORE `self.lock()` to maintain a strict lock order.
    pub fn common_lock(&self) -> Result<RepoLock, GuardError> {
        let dir = self.common_dir_checked()?.join(STATE_DIR);
        fs::create_dir_all(&dir)?;
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(dir.join("common.lock"))?;
        file.lock()?;
        Ok(RepoLock { _file: file })
    }

    /// Serializes the guard's fetches and merges of one repository worktree.
    pub fn lock(&self) -> Result<RepoLock, GuardError> {
        let lock_path = self.state_path("lock")?;
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(lock_path)?;
        file.lock()?;
        Ok(RepoLock { _file: file })
    }

    /// `{tag: commit}` for every tag that points at a commit.
    pub fn tags(&self) -> Result<BTreeMap<String, String>, GuardError> {
        let output = self
            .run_checked(&[
                "for-each-ref",
                "--format=%(refname:strip=2)%00%(objecttype)%00%(objectname)%00%(*objecttype)%00%(*objectname)",
                "refs/tags",
            ])?
            .stdout;
        let mut tags = BTreeMap::new();
        for line in output.split('\n') {
            if line.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split('\0').collect();
            let name = parts.first().copied().unwrap_or("");
            let kind = parts.get(1).copied().unwrap_or("");
            let target = parts.get(2).copied().unwrap_or("");
            let peeled_kind = parts.get(3).copied().unwrap_or("");
            let peeled = parts.get(4).copied().unwrap_or("");
            if peeled_kind == "commit" || (kind == "commit" && peeled_kind.is_empty()) {
                let commit = if peeled.is_empty() { target } else { peeled };
                tags.insert(name.to_owned(), commit.to_owned());
            }
        }
        Ok(tags)
    }

    #[must_use]
    pub fn remote_url(&self, remote: &str) -> String {
        self.run_raw(&["remote", "get-url", remote], None, &[])
            .map(|o| o.stdout.trim().to_owned())
            .unwrap_or_default()
    }

    /// True when at least one remote does not point back at this checkout itself.
    #[must_use]
    pub fn has_external_remote(&self) -> bool {
        let Ok(remotes) = self.git(&["remote"]) else {
            return false;
        };
        for name in remotes.lines() {
            let url = self.remote_url(name);
            if url.is_empty() {
                continue;
            }
            let expanded_tilde = expand_tilde(&url);
            if expanded_tilde.exists() && expand_path(&url) == self.path {
                continue;
            }
            return true;
        }
        false
    }
}

/// True when `path` is a linked git worktree (its git-dir differs from git-common-dir).
#[must_use]
pub fn is_linked_worktree(path: &Path) -> bool {
    let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(path)
        .args([
            "rev-parse",
            "--path-format=absolute",
            "--git-dir",
            "--git-common-dir",
        ])
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    lines.len() == 2 && expand_path(lines[0]) != expand_path(lines[1])
}

/// Non-interactive git network environment (no terminal prompts, SSH `BatchMode`).
#[must_use]
pub fn noninteractive_git_env() -> Vec<(&'static str, String)> {
    let ssh = env::var("GIT_SSH_COMMAND").unwrap_or_else(|_| "ssh -o BatchMode=yes".to_owned());
    vec![
        ("GIT_TERMINAL_PROMPT", "0".to_owned()),
        ("GIT_SSH_COMMAND", ssh),
    ]
}

/// Atomically writes `content` to `path` with mode `0600` (FD-based permissions before persist).
pub fn write_private_file(path: &Path, content: &str) -> Result<(), GuardError> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let mut temp = NamedTempFile::new_in(dir)?;
    temp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    std::io::Write::write_all(&mut temp, content.as_bytes())?;
    temp.persist(path).map_err(|e| GuardError::Io(e.error))?;
    Ok(())
}

fn format_git_cmd(repo_path: &Path, args: &[&str]) -> String {
    let mut parts = vec![
        "git".to_owned(),
        "-C".to_owned(),
        repo_path.to_string_lossy().into_owned(),
    ];
    parts.extend(args.iter().map(|s| (*s).to_owned()));
    shlex::try_join(parts.iter().map(String::as_str)).unwrap_or_else(|_| parts.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_kills_process_group_including_grandchild_holding_stdout() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "(sleep 30) & echo started; sleep 30"]);
        let start = Instant::now();
        let out = run_command_captured(&mut cmd, Some(Duration::from_millis(200))).unwrap();
        assert!(out.timed_out);
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "timed out command took too long: {:?}",
            start.elapsed()
        );
    }
}
