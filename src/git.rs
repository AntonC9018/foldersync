//! Git repository access, per-repository state files, locking, and bounded subprocess execution.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::process::{Pid, Signal, kill_process_group};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tempfile::NamedTempFile;
use url::Url;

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
    pub truncated: bool,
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

pub(crate) fn set_nonblocking<Fd: std::os::fd::AsFd>(fd: &Fd) {
    if let Ok(flags) = fcntl_getfl(fd) {
        let _ = fcntl_setfl(fd, flags | OFlags::NONBLOCK);
    }
}

/// Drains available bytes from a non-blocking pipe into `dest` (capping retained bytes at
/// `max_bytes` while still discarding overflow to prevent pipe deadlocks).
/// Sets `*truncated = true` if any bytes were discarded.
/// Returns `true` when EOF or a fatal read error is reached.
fn drain_nonblocking<R: Read>(
    pipe: &mut R,
    dest: &mut Vec<u8>,
    max_bytes: usize,
    truncated: &mut bool,
) -> bool {
    let mut chunk = [0u8; 8192];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => return true,
            Ok(n) => {
                if dest.len() < max_bytes {
                    let keep = (max_bytes - dest.len()).min(n);
                    dest.extend_from_slice(&chunk[..keep]);
                    if keep < n {
                        *truncated = true;
                    }
                } else if n > 0 {
                    *truncated = true;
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
    run_command_captured_limit(cmd, timeout, MAX_CAPTURE_BYTES)
}

fn run_command_captured_limit(
    cmd: &mut Command,
    timeout: Option<Duration>,
    max_capture_bytes: usize,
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
    let mut stdout_truncated = false;
    let mut stderr_truncated = false;
    let deadline = timeout.map(|limit| Instant::now() + limit);
    let mut status = None;
    let mut timed_out = false;
    let mut drain_deadline: Option<Instant> = None;

    loop {
        if let Some(p) = stdout_pipe.as_mut()
            && drain_nonblocking(
                p,
                &mut stdout_bytes,
                max_capture_bytes,
                &mut stdout_truncated,
            )
        {
            stdout_pipe = None;
        }
        if let Some(p) = stderr_pipe.as_mut()
            && drain_nonblocking(
                p,
                &mut stderr_bytes,
                max_capture_bytes,
                &mut stderr_truncated,
            )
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
            thread::sleep(Duration::from_millis(25));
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
        truncated: stdout_truncated || stderr_truncated,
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

    /// Runs git, capturing stdout and stderr; returns `Err(CommandFailed)` on non-zero exit
    /// or `Err(Internal)` if captured output exceeded the capture limit.
    pub fn run_checked(&self, args: &[&str]) -> Result<CmdOutput, GuardError> {
        let out = self.run_raw(args, None, &[])?;
        if !out.success() {
            return Err(GuardError::CommandFailed {
                command: format_git_cmd(&self.path, args),
                code: out.code,
                stderr_tail: out.stderr_tail(),
            });
        }
        if out.truncated {
            return Err(GuardError::internal(format!(
                "{} output exceeded capture limit and was truncated",
                format_git_cmd(&self.path, args)
            )));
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

    /// True when `commit` is on the first-parent line of `branch` with no merge after it, so
    /// nothing reached through a merged side branch (`-s ours`, a conflict resolution) counts as
    /// local history.
    #[must_use]
    pub fn on_linear_line(&self, commit: &str, branch: &str) -> bool {
        self.is_ancestor(commit, branch)
            && self
                .git(&[
                    "rev-list",
                    "--first-parent",
                    "--merges",
                    &format!("{commit}..{branch}"),
                ])
                .is_ok_and(|m| m.is_empty())
    }

    /// True when the upstream range `from..theirs` brings nothing the local branch `ours` does
    /// not already hold under other hashes (rebased or cherry-picked copies, a merge of the same
    /// work). Every check is exact and fails closed:
    ///
    /// - `ours` and `theirs` have a single merge base;
    /// - the local branch has no merge on its first-parent line since `theirs`, so no side branch,
    ///   `-s ours` merge or conflict resolution can have discarded what is matched below;
    /// - a commit on that line has exactly the tree of `theirs`, and every commit in `from..theirs`
    ///   has the tree of `from` or of a local commit up to the first such match. So no unseen
    ///   state hides in between for a later tag to point at, and the upstream cannot replay later
    ///   local states and then step back, which would make a rebase skip local commits as
    ///   "already applied". Unlike patch-ids or merges, trees see whitespace, hunk positions,
    ///   merge drivers and attributes for what they are;
    /// - every path `theirs` changes since the merge base, `ours` changes too, so a later local
    ///   revert of a whole file cannot be undone by merging `theirs`.
    #[must_use]
    pub fn holds_range_of(&self, ours: &str, from: &str, theirs: &str) -> bool {
        let Ok(bases) = self.git(&["merge-base", "--all", ours, theirs]) else {
            return false;
        };
        let [base] = bases.lines().collect::<Vec<_>>()[..] else {
            return false;
        };
        let local_line = format!("{theirs}..{ours}");
        let merges = self.git(&["rev-list", "--first-parent", "--merges", &local_line]);
        if !merges.is_ok_and(|m| m.is_empty()) {
            return false;
        }
        let (Some(from_tree), Some(tip_tree), Some(local)) = (
            self.tree(from),
            self.tree(theirs),
            self.trees(&local_line, true),
        ) else {
            return false;
        };
        let Some(matched) = local.iter().position(|t| *t == tip_tree) else {
            return false;
        };
        let held: BTreeSet<&str> = local[..=matched]
            .iter()
            .map(String::as_str)
            .chain([from_tree.as_str()])
            .collect();
        let Some(upstream) = self.trees(&format!("{from}..{theirs}"), false) else {
            return false;
        };
        if !upstream.iter().all(|t| held.contains(t.as_str())) {
            return false;
        }
        match (
            self.changed_paths(base, theirs),
            self.changed_paths(base, ours),
        ) {
            (Some(t), Some(o)) => t.is_subset(&o),
            _ => false,
        }
    }

    /// Trees of the commits in `range`, oldest first. Uses `rev-list`, which ignores `log.*`
    /// settings such as `log.showSignature`.
    fn trees(&self, range: &str, first_parent: bool) -> Option<Vec<String>> {
        let mut args = vec!["rev-list", "--reverse", "--no-commit-header", "--format=%T"];
        if first_parent {
            args.push("--first-parent");
        }
        args.push(range);
        let out = self.run_checked(&args).ok()?;
        Some(out.stdout.lines().map(ToOwned::to_owned).collect())
    }

    fn tree(&self, commit: &str) -> Option<String> {
        self.git(&["rev-parse", "--verify", &format!("{commit}^{{tree}}")])
            .ok()
    }

    /// Paths changed between two commits, submodules included whatever the config says.
    fn changed_paths(&self, a: &str, b: &str) -> Option<BTreeSet<String>> {
        let out = self
            .run_checked(&[
                "diff",
                "--name-only",
                "--no-renames",
                "--ignore-submodules=none",
                "--no-ext-diff",
                "--no-textconv",
                "-z",
                a,
                b,
                "--",
            ])
            .ok()?;
        Some(
            out.stdout
                .split('\0')
                .filter(|n| !n.is_empty())
                .map(ToOwned::to_owned)
                .collect(),
        )
    }

    pub fn count(&self, revisions: &[&str]) -> Result<usize, GuardError> {
        let mut args = vec!["rev-list", "--count"];
        args.extend_from_slice(revisions);
        let text = self.git(&args)?;
        text.parse::<usize>()
            .map_err(|_| GuardError::internal(format!("invalid commit count: {text}")))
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
            return Err(GuardError::internal("could not determine git common dir"));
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

    /// Non-blocking variant of [`Self::lock`]; returns `Ok(None)` if another operation holds it.
    pub fn try_lock(&self) -> Result<Option<RepoLock>, GuardError> {
        let lock_path = self.state_path("lock")?;
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(lock_path)?;
        match file.try_lock() {
            Ok(()) => Ok(Some(RepoLock { _file: file })),
            Err(std::fs::TryLockError::WouldBlock) => Ok(None),
            Err(std::fs::TryLockError::Error(err)) => Err(GuardError::Io(err)),
        }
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
        let repo_canon = fs::canonicalize(&self.path).unwrap_or_else(|_| self.path.clone());
        let repo_git_canon = fs::canonicalize(self.path.join(".git")).ok();
        for name in remotes.lines() {
            let url = self.remote_url(name);
            if url.is_empty() {
                continue;
            }
            if let Some(local_target) = resolve_local_remote(&self.path, &url)
                && local_target.exists()
            {
                let target_canon = fs::canonicalize(&local_target).unwrap_or(local_target);
                if target_canon == repo_canon || repo_git_canon.as_ref() == Some(&target_canon) {
                    continue;
                }
            }
            return true;
        }
        false
    }
}

/// Resolves a local or `file://` remote URL against `repo_dir`; returns `None` for network URLs.
fn resolve_local_remote(repo_dir: &Path, raw: &str) -> Option<PathBuf> {
    if raw.starts_with("file://") {
        let parsed = Url::parse(raw).ok()?;
        return parsed.to_file_path().ok();
    }
    if raw.contains("://") {
        return None;
    }
    // SCP-like syntax `host:path` (colon before any slash) is a remote SSH URL, not a local path.
    if let Some(colon) = raw.find(':')
        && !raw[..colon].contains('/')
        && !raw.starts_with('/')
        && !raw.starts_with('.')
    {
        return None;
    }
    let expanded = expand_tilde(raw);
    if expanded.is_absolute() {
        Some(expanded)
    } else {
        Some(repo_dir.join(expanded))
    }
}

/// Strips credentials (username/password) and query/fragment from a remote URL before sending it
/// to an external LLM reviewer or saving it in prompt history.
#[must_use]
pub fn sanitize_remote_url(raw: &str) -> String {
    // Git remote-helper syntax: `<helper>::<inner-url>` (e.g. `gcrypt::https://user:pass@host/repo`).
    if let Some((helper, inner)) = raw.split_once("::")
        && !helper.is_empty()
        && !helper.contains('/')
        && !helper.contains(':')
    {
        return format!("{helper}::{}", sanitize_remote_url(inner));
    }
    if raw.contains("://") {
        if let Ok(mut parsed) = Url::parse(raw) {
            if parsed.scheme() == "file" {
                return raw.to_owned();
            }
            if !parsed.cannot_be_a_base() {
                let _ = parsed.set_username("");
                let _ = parsed.set_password(None);
                parsed.set_query(None);
                parsed.set_fragment(None);
                return parsed.to_string();
            }
        }
        // Fallback for malformed or opaque scheme URLs carrying userinfo before host.
        if let Some(scheme_end) = raw.find("://") {
            let after_scheme = &raw[scheme_end + 3..];
            let auth_end = after_scheme
                .find(['/', '?', '#'])
                .unwrap_or(after_scheme.len());
            let auth = &after_scheme[..auth_end];
            let rest_path = &after_scheme[auth_end..];
            let clean_path = rest_path.split(['?', '#']).next().unwrap_or("");
            if let Some((_, host)) = auth.rsplit_once('@') {
                return format!("{}{host}{clean_path}", &raw[..scheme_end + 3]);
            }
            return format!("{}{auth}{clean_path}", &raw[..scheme_end + 3]);
        }
    }
    // SCP-like syntax: `user[:pass]@host:path` -> preserve literal `git@`, strip any other userinfo.
    // Split on the LAST `@` before the first `/` so passwords containing `@` cannot leak.
    let first_slash = raw.find('/').unwrap_or(raw.len());
    let prefix = &raw[..first_slash];
    if prefix.contains(':')
        && let Some((userinfo, host_and_colon)) = prefix.rsplit_once('@')
    {
        if userinfo == "git" {
            return raw.to_owned();
        }
        return format!("{host_and_colon}{}", &raw[first_slash..]);
    }
    raw.to_owned()
}

/// Groups indices into `repos` by canonical `git-common-dir` so sibling worktrees run serially
/// without racing on shared remote-tracking refs while distinct repositories run in parallel.
#[must_use]
pub fn group_by_common_dir(repos: &[&Repo]) -> Vec<Vec<usize>> {
    let mut groups: Vec<Vec<usize>> = Vec::new();
    let mut group_idx: HashMap<PathBuf, usize> = HashMap::new();
    for (idx, repo) in repos.iter().enumerate() {
        let common = repo.common_dir();
        if let Some(&g) = group_idx.get(&common) {
            groups[g].push(idx);
        } else {
            let g = groups.len();
            group_idx.insert(common, g);
            groups.push(vec![idx]);
        }
    }
    groups
}

/// Runs `f(idx)` across `groups` using up to `max_workers` scoped threads (executing each group's
/// indices serially), returning results sorted by original index.
pub fn run_parallel_groups<T: Send, F>(
    groups: Vec<Vec<usize>>,
    max_workers: usize,
    f: F,
) -> Vec<(usize, T)>
where
    F: Fn(usize) -> T + Sync,
{
    if groups.is_empty() {
        return Vec::new();
    }
    let worker_count = groups.len().clamp(1, max_workers.max(1));
    let queue: Mutex<Vec<Vec<usize>>> = Mutex::new(groups);
    let results: Mutex<Vec<(usize, T)>> = Mutex::new(Vec::new());
    let f_ref = &f;

    thread::scope(|s| {
        for _ in 0..worker_count {
            s.spawn(|| {
                loop {
                    let next = {
                        let mut q = queue.lock().expect("queue lock");
                        if q.is_empty() {
                            None
                        } else {
                            Some(q.remove(0))
                        }
                    };
                    let Some(indices) = next else {
                        break;
                    };
                    for idx in indices {
                        let value = f_ref(idx);
                        results.lock().expect("results lock").push((idx, value));
                    }
                }
            });
        }
    });

    let mut ordered = results.into_inner().expect("results");
    ordered.sort_by_key(|(idx, _)| *idx);
    ordered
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

/// Non-interactive git network environment (no terminal or askpass prompts, SSH `BatchMode`).
#[must_use]
pub fn noninteractive_git_env() -> Vec<(&'static str, String)> {
    let ssh = env::var("GIT_SSH_COMMAND").unwrap_or_else(|_| "ssh -o BatchMode=yes".to_owned());
    vec![
        ("GIT_TERMINAL_PROMPT", "0".to_owned()),
        ("GIT_ASKPASS", String::new()),
        ("SSH_ASKPASS", String::new()),
        ("SSH_ASKPASS_REQUIRE", "never".to_owned()),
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

    #[test]
    fn capture_limit_sets_truncated_flag() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "printf '0123456789abcdef'"]);
        let out = run_command_captured_limit(&mut cmd, Some(Duration::from_secs(5)), 8).unwrap();
        assert!(out.success());
        assert!(out.truncated);
        assert_eq!(out.stdout, "01234567");

        let mut cmd2 = Command::new("sh");
        cmd2.args(["-c", "printf '01234567'"]);
        let out2 = run_command_captured_limit(&mut cmd2, Some(Duration::from_secs(5)), 8).unwrap();
        assert!(out2.success());
        assert!(!out2.truncated);
        assert_eq!(out2.stdout, "01234567");
    }

    #[test]
    fn sanitize_remote_url_strips_credentials_and_query() {
        assert_eq!(
            sanitize_remote_url("https://user:ghp_secret@github.com/org/repo.git?token=1#frag"),
            "https://github.com/org/repo.git"
        );
        assert_eq!(
            sanitize_remote_url("https://ghp_onlytoken@github.com/org/repo.git"),
            "https://github.com/org/repo.git"
        );
        assert_eq!(
            sanitize_remote_url("ssh://git@github.com:22/org/repo.git"),
            "ssh://github.com:22/org/repo.git"
        );
        assert_eq!(
            sanitize_remote_url("git@github.com:org/repo.git"),
            "git@github.com:org/repo.git"
        );
        assert_eq!(
            sanitize_remote_url("user:secret@github.com:org/repo.git"),
            "github.com:org/repo.git"
        );
        assert_eq!(
            sanitize_remote_url("alice:p@ss@github.com:org/repo.git"),
            "github.com:org/repo.git"
        );
        assert_eq!(
            sanitize_remote_url("git+https://user:tok@github.com/org/repo.git?x=1"),
            "git+https://github.com/org/repo.git"
        );
        assert_eq!(
            sanitize_remote_url("sftp://user:pass@host.example/repo.git"),
            "sftp://host.example/repo.git"
        );
        assert_eq!(
            sanitize_remote_url("gcrypt::https://user:secret@host.example/repo.git?k=1"),
            "gcrypt::https://host.example/repo.git"
        );
        assert_eq!(sanitize_remote_url("/tmp/bare.git"), "/tmp/bare.git");
    }

    #[test]
    fn has_external_remote_resolves_relative_and_file_urls_against_repo() {
        let tmp = tempfile::tempdir().unwrap();
        let repo_dir = tmp.path().join("self-repo");
        fs::create_dir_all(&repo_dir).unwrap();
        let init = Command::new("git")
            .args(["-C", repo_dir.to_str().unwrap(), "init", "-q"])
            .status()
            .unwrap();
        assert!(init.success());

        let repo = Repo::new(repo_dir.clone(), RepoSettings::default());
        repo.run_checked(&["remote", "add", "rel", "."]).unwrap();
        let file_url = format!("file://{}", repo_dir.display());
        repo.run_checked(&["remote", "add", "fileurl", &file_url])
            .unwrap();
        assert!(!repo.has_external_remote());

        repo.run_checked(&["remote", "add", "ext", "https://github.com/org/repo.git"])
            .unwrap();
        assert!(repo.has_external_remote());
    }
}
