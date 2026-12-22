//! Plain OpenSSH transport helpers for connecting from the laptop to the control center,
//! plus a local-directory backend for deterministic integration testing.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use walkdir::WalkDir;

use crate::config::{Config, expand_path_buf};
use crate::error::SyncError;
use crate::git::GIT_DIR;
use crate::process::{
    Capture, SupervisedChild, deadline_after, drain_until_exit, output_with_stdin,
};

/// Execution deadline for the reachability probe (`ssh host true`), covering connection setup.
const PROBE_TIMEOUT: Duration = Duration::from_secs(30);
/// Execution deadline for checked remote commands such as the listing `find`.
const REMOTE_COMMAND_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Which non-directory entries a replica listing reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKinds {
    /// Regular files and symlinks (everything a secret rule could be satisfied by).
    FilesAndSymlinks,
    /// Regular files only (what guarded sync propagates, since it runs with `-links false`).
    RegularFiles,
}

impl EntryKinds {
    const fn find_predicate(self) -> &'static str {
        match self {
            Self::FilesAndSymlinks => "\\( -type f -o -type l \\)",
            Self::RegularFiles => "-type f",
        }
    }

    fn wants(self, ft: fs::FileType) -> bool {
        match self {
            Self::FilesAndSymlinks => ft.is_file() || ft.is_symlink(),
            Self::RegularFiles => ft.is_file(),
        }
    }
}

/// A replica tree listing that records unreadable directories instead of failing on them, so the
/// caller can decide whether each one matters (for example, whether sync excludes it).
#[derive(Debug, Default)]
pub struct Listing {
    /// Sorted root-relative paths of the requested entry kinds.
    pub entries: Vec<String>,
    /// Sorted root-relative directories holding a `.git` entry (empty string for the root). What
    /// lies inside `.git` is never listed.
    pub repos: Vec<String>,
    /// Directories below the root whose contents could not be listed.
    pub unreadable: Vec<UnreadableDir>,
}

/// A directory below a listing root that could not be traversed.
#[derive(Debug)]
pub struct UnreadableDir {
    /// Root-relative path of the directory.
    pub rel: String,
    kind: io::ErrorKind,
    reason: String,
}

impl UnreadableDir {
    /// Converts this record into an error naming the directory under `root_label`.
    #[must_use]
    pub fn into_error(self, root_label: &str) -> SyncError {
        SyncError::Io(io::Error::new(
            self.kind,
            format!("cannot read {root_label}/{}: {}", self.rel, self.reason),
        ))
    }
}

impl Listing {
    /// Returns the entries, failing if any directory could not be traversed, so an unreadable
    /// subtree is never silently omitted.
    pub fn complete(self, root_label: &str) -> Result<Vec<String>, SyncError> {
        match self.unreadable.into_iter().next() {
            Some(dir) => Err(dir.into_error(root_label)),
            None => Ok(self.entries),
        }
    }
}

/// Transport endpoint for the control center.
#[derive(Debug, Clone)]
pub enum RemoteTransport {
    /// Real control center reached over OpenSSH.
    Ssh {
        host: String,
        ssh_command: String,
        ssh_key: Option<PathBuf>,
        ssh_options: Vec<String>,
        remote_unison_command: Option<String>,
    },
    /// Local directory acting as the remote host's `$HOME` (used in tests and local demos).
    Local { home: PathBuf },
}

impl RemoteTransport {
    pub fn from_config(cfg: &Config) -> Result<Self, SyncError> {
        if let Some(home) = &cfg.local_remote_home {
            return Ok(Self::Local {
                home: expand_path_buf(home),
            });
        }
        let Some(host) = cfg.host.as_deref().filter(|h| !h.trim().is_empty()) else {
            return Err(SyncError::config(
                "remote 'host' is not configured (set `host` in config.toml or FOLDERSYNC_HOST)",
            ));
        };
        validate_ssh_token("host", host)?;
        if let Some(key) = &cfg.ssh_key {
            validate_ssh_token("ssh_key", &key.to_string_lossy())?;
        }
        for opt in &cfg.ssh_options {
            validate_ssh_token("ssh_options", opt)?;
        }
        Ok(Self::Ssh {
            host: host.to_owned(),
            ssh_command: cfg.ssh_command.clone(),
            ssh_key: cfg.ssh_key.as_deref().map(expand_path_buf),
            ssh_options: cfg.ssh_options.clone(),
            remote_unison_command: cfg.remote_unison_command.clone(),
        })
    }

    pub fn unison_root(&self, rel_home: &str) -> Result<String, SyncError> {
        validate_rel_home(rel_home)?;
        match self {
            Self::Ssh { host, .. } => Ok(format!("ssh://{host}/{rel_home}")),
            Self::Local { home } => Ok(home.join(rel_home).to_string_lossy().into_owned()),
        }
    }

    /// Unison arguments for connecting. `server_wrapper` holds shell words the control center puts
    /// before the Unison server command.
    pub fn unison_transport_args(
        &self,
        server_wrapper: Option<&str>,
    ) -> Result<Vec<String>, SyncError> {
        let Self::Ssh {
            ssh_command,
            ssh_key,
            ssh_options,
            remote_unison_command,
            ..
        } = self
        else {
            if server_wrapper.is_some() {
                return Err(SyncError::refused(
                    "hooks need a control center reached over SSH, not `local_remote_home`",
                ));
            }
            return Ok(Vec::new());
        };
        let mut args = Vec::new();
        if ssh_command != "ssh" {
            args.extend(["-sshcmd".to_owned(), ssh_command.clone()]);
        }
        let has_connect_timeout = ssh_options.iter().any(|opt| {
            opt.split(['=', ' '])
                .next()
                .is_some_and(|k| k.eq_ignore_ascii_case("ConnectTimeout"))
        });
        let mut ssh_args = vec![
            "-o".to_owned(),
            "BatchMode=yes".to_owned(),
            "-o".to_owned(),
            "ServerAliveInterval=5".to_owned(),
            "-o".to_owned(),
            "ServerAliveCountMax=3".to_owned(),
        ];
        if !has_connect_timeout {
            ssh_args.extend(["-o".to_owned(), "ConnectTimeout=10".to_owned()]);
        }
        if let Some(key) = ssh_key {
            let key_str = key.to_string_lossy().into_owned();
            validate_ssh_token("ssh_key", &key_str)?;
            ssh_args.extend([
                "-i".to_owned(),
                key_str,
                "-o".to_owned(),
                "IdentitiesOnly=yes".to_owned(),
            ]);
        }
        for opt in ssh_options {
            ssh_args.extend(["-o".to_owned(), opt.clone()]);
        }
        args.extend(["-sshargs".to_owned(), ssh_args.join(" ")]);
        let server_command = match (server_wrapper, remote_unison_command) {
            (None, command) => command.clone(),
            (Some(wrapper), command) => Some(format!(
                "{} {}",
                escape_server_command(wrapper),
                command.as_deref().unwrap_or("unison")
            )),
        };
        if let Some(command) = server_command {
            args.extend(["-servercmd".to_owned(), command]);
        }
        Ok(args)
    }

    /// Returns `Ok(true)` if the control center is reachable, `Ok(false)` if unreachable, or
    /// `Err` if launching the configured SSH executable failed (e.g. missing binary) or the probe
    /// stalled past its execution deadline.
    pub fn is_online(&self) -> Result<bool, SyncError> {
        match self {
            Self::Local { home } => Ok(home.is_dir()),
            Self::Ssh { .. } => {
                let mut child = SupervisedChild::spawn(
                    self.base_ssh_command(5)
                        .arg("true")
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null()),
                )?;
                let status = drain_until_exit(
                    &mut child,
                    &mut Capture::none(),
                    &mut Capture::none(),
                    deadline_after(PROBE_TIMEOUT),
                )?
                .into_status("ssh probe", PROBE_TIMEOUT, false)?;
                Ok(status.success())
            }
        }
    }

    /// Runs `script` with `sh` on the control center, where `$HOME` is its home directory, and
    /// returns its stdout.
    pub fn run_script(
        &self,
        label: &str,
        script: &str,
        timeout: Duration,
    ) -> Result<Vec<u8>, SyncError> {
        let mut cmd = match self {
            Self::Local { home } => {
                let mut cmd = Command::new("sh");
                cmd.env("HOME", home).current_dir(home).arg("-c");
                cmd
            }
            Self::Ssh { .. } => self.base_ssh_command(10),
        };
        checked_stdout(cmd.arg(script), Stdio::null(), label, timeout)
    }

    /// Address of `$HOME/<rel_home>` on the control center for git running on the laptop.
    pub fn git_url(&self, rel_home: &str) -> Result<String, SyncError> {
        validate_rel_home(rel_home)?;
        Ok(match self {
            Self::Local { home } => home.join(rel_home).to_string_lossy().into_owned(),
            Self::Ssh { host, .. } => format!("ssh://{host}/~/{rel_home}"),
        })
    }

    /// The `core.sshCommand` that makes git connect the way foldersync does, or `None` when the
    /// configuration adds nothing to plain `ssh`. Its parts hold no whitespace or quotes
    /// (`validate_ssh_token`).
    #[must_use]
    pub fn git_ssh_command(&self) -> Option<String> {
        let Self::Ssh {
            ssh_command,
            ssh_key,
            ssh_options,
            ..
        } = self
        else {
            return None;
        };
        let mut parts = vec![ssh_command.clone()];
        if let Some(key) = ssh_key {
            parts.push(format!("-i {} -o IdentitiesOnly=yes", key.display()));
        }
        parts.extend(ssh_options.iter().map(|opt| format!("-o {opt}")));
        (parts != ["ssh"]).then(|| parts.join(" "))
    }

    pub fn ensure_remote_dir(&self, rel_home: &str) -> Result<(), SyncError> {
        validate_rel_home(rel_home)?;
        match self {
            Self::Local { home } => Ok(fs::create_dir_all(home.join(rel_home))?),
            Self::Ssh { .. } => {
                let quoted = shell_quote(rel_home)?;
                self.run_ssh_checked("ssh mkdir", &format!("mkdir -p -- \"$HOME/\"{quoted}"))?;
                Ok(())
            }
        }
    }

    /// Lists files and symlinks under `$HOME/<rel_home>` on the control center, failing if any
    /// directory cannot be traversed.
    pub fn list_remote_files(&self, rel_home: &str) -> Result<Vec<String>, SyncError> {
        self.list_remote_tree(rel_home, EntryKinds::FilesAndSymlinks)?
            .complete(&format!("~/{rel_home}"))
    }

    /// Lists entries of `kinds` under `$HOME/<rel_home>` on the control center, recording
    /// directories it cannot traverse. The control center cannot evaluate manifest globs, so
    /// nothing is pruned; the caller decides which unreadable directories matter.
    pub fn list_remote_tree(
        &self,
        rel_home: &str,
        kinds: EntryKinds,
    ) -> Result<Listing, SyncError> {
        validate_rel_home(rel_home)?;
        match self {
            Self::Local { home } => list_local_tree(&home.join(rel_home), kinds, |_| false),
            Self::Ssh { .. } => {
                let script = remote_listing_script(rel_home, kinds)?;
                parse_remote_listing(&self.run_ssh_checked("ssh find", &script)?)
            }
        }
    }

    pub fn check_remote_paths(&self, paths: &[String]) -> Result<Vec<bool>, SyncError> {
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        match self {
            Self::Local { home } => Ok(paths
                .iter()
                .map(|raw| {
                    let target = raw.strip_prefix("~/").map_or_else(
                        || {
                            if raw == "~" {
                                home.clone()
                            } else {
                                home.join(raw)
                            }
                        },
                        |r| home.join(r),
                    );
                    target.exists()
                })
                .collect()),
            Self::Ssh { .. } => {
                let mut lines = Vec::with_capacity(paths.len());
                for raw in paths {
                    let expr = if let Some(rest) = raw.strip_prefix("~/") {
                        format!("\"$HOME/\"{}", shell_quote(rest)?)
                    } else if raw == "~" {
                        "\"$HOME\"".to_owned()
                    } else {
                        shell_quote(raw)?
                    };
                    lines.push(format!("if [ -e {expr} ]; then echo 1; else echo 0; fi"));
                }
                let stdout = self.run_ssh_checked("ssh test", &lines.join("; "))?;
                let results: Vec<bool> = String::from_utf8_lossy(&stdout)
                    .lines()
                    .map(|l| l.trim() == "1")
                    .collect();
                if results.len() != paths.len() {
                    return Err(SyncError::CommandFailed {
                        command: "ssh test".to_owned(),
                        code: None,
                        stderr_tail: Some(
                            "unexpected response count from remote path check".to_owned(),
                        ),
                    });
                }
                Ok(results)
            }
        }
    }

    fn run_ssh_checked(&self, label: &str, script: &str) -> Result<Vec<u8>, SyncError> {
        self.run_script(label, script, REMOTE_COMMAND_TIMEOUT)
    }

    fn base_ssh_command(&self, connect_timeout_secs: u64) -> Command {
        let Self::Ssh {
            host,
            ssh_command,
            ssh_key,
            ssh_options,
            ..
        } = self
        else {
            unreachable!();
        };
        let mut cmd = Command::new(ssh_command);
        let has_connect_timeout = ssh_options.iter().any(|opt| {
            opt.split(['=', ' '])
                .next()
                .is_some_and(|k| k.eq_ignore_ascii_case("ConnectTimeout"))
        });
        cmd.args([
            "-o",
            "BatchMode=yes",
            "-o",
            "ServerAliveInterval=5",
            "-o",
            "ServerAliveCountMax=3",
        ]);
        if !has_connect_timeout {
            cmd.args(["-o", &format!("ConnectTimeout={connect_timeout_secs}")]);
        }
        if let Some(key) = ssh_key {
            cmd.arg("-i").arg(key).args(["-o", "IdentitiesOnly=yes"]);
        }
        for opt in ssh_options {
            cmd.arg("-o").arg(opt);
        }
        cmd.arg("--").arg(host);
        cmd
    }
}

/// Escapes shell words so that they survive Unison, which splits `-servercmd` at spaces without
/// regard to quotes and takes a backslash as the escape character.
fn escape_server_command(words: &str) -> String {
    words.replace('\\', "\\\\").replace(' ', "\\ ")
}

/// Runs `cmd` to completion and returns its stdout, failing on a non-zero exit.
pub(crate) fn checked_stdout(
    cmd: &mut Command,
    stdin: Stdio,
    label: &str,
    timeout: Duration,
) -> Result<Vec<u8>, SyncError> {
    let out = output_with_stdin(cmd, stdin, label, timeout)?;
    if !out.status.success() {
        return Err(SyncError::CommandFailed {
            command: label.to_owned(),
            code: out.status.code(),
            stderr_tail: stderr_tail(&out.stderr),
        });
    }
    Ok(out.stdout)
}

/// Lists all regular files and symlinks inside `root` as sorted folder-relative paths, failing if
/// any directory cannot be traversed.
pub fn list_local_files(root: &Path) -> Result<Vec<String>, SyncError> {
    list_local_tree(root, EntryKinds::FilesAndSymlinks, |_| false)?
        .complete(&root.display().to_string())
}

/// Lists entries of `kinds` inside `root` as sorted folder-relative paths. Entries for which
/// `prune` returns true are skipped together with everything below them, so a pruned directory is
/// never read. Other directories that cannot be traversed, including any that lack read or search
/// permission (as the remote listing's `find -readable -executable` treats them), are recorded in
/// [`Listing::unreadable`] and not descended into.
///
/// A genuinely absent `root` lists as empty. A `root` that cannot be inspected, read, or searched
/// (for example because a parent directory is not searchable) or is not a directory is an error,
/// never an empty folder.
pub fn list_local_tree(
    root: &Path,
    kinds: EntryKinds,
    mut prune: impl FnMut(&str) -> bool,
) -> Result<Listing, SyncError> {
    match fs::metadata(root) {
        Ok(meta) if meta.is_dir() => {
            if let Err(err) = traversable(root) {
                return Err(SyncError::Io(io::Error::new(
                    err.kind(),
                    format!("cannot read {}: {err}", root.display()),
                )));
            }
        }
        Ok(_) => {
            return Err(SyncError::Io(io::Error::new(
                io::ErrorKind::NotADirectory,
                format!("cannot list {}: not a directory", root.display()),
            )));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Listing::default()),
        Err(err) => {
            return Err(SyncError::Io(io::Error::new(
                err.kind(),
                format!("cannot access {}: {err}", root.display()),
            )));
        }
    }
    let rel_of = |path: &Path| {
        path.strip_prefix(root)
            .ok()
            .filter(|rel| !rel.as_os_str().is_empty())
            .map(|rel| rel.to_string_lossy().into_owned())
    };
    let mut listing = Listing::default();
    let mut walker = WalkDir::new(root)
        .min_depth(1)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            // `.git` entries are recorded as repository markers below.
            e.file_name() == GIT_DIR
                || !e
                    .path()
                    .strip_prefix(root)
                    .ok()
                    .and_then(Path::to_str)
                    .is_some_and(|rel| !rel.is_empty() && prune(rel))
        });
    while let Some(entry_res) = walker.next() {
        let entry = match entry_res {
            Ok(entry) => entry,
            Err(err) => {
                let kind = err.io_error().map(io::Error::kind);
                // A directory below the root that could not be read is recorded, not fatal.
                if let (Some(kind), Some(rel)) = (kind, err.path().and_then(rel_of)) {
                    listing.unreadable.push(UnreadableDir {
                        rel,
                        kind,
                        reason: err.to_string(),
                    });
                    continue;
                }
                let p = err.path().unwrap_or(root).display().to_string();
                return Err(SyncError::Io(io::Error::new(
                    kind.unwrap_or(io::ErrorKind::Other),
                    format!("cannot read {p}: {err}"),
                )));
            }
        };
        if entry.file_name() == GIT_DIR {
            listing
                .repos
                .push(entry.path().parent().and_then(rel_of).unwrap_or_default());
            if entry.file_type().is_dir() {
                walker.skip_current_dir();
            }
            continue;
        }
        if entry.file_type().is_dir()
            && let Err(err) = traversable(entry.path())
            && let Some(rel) = rel_of(entry.path())
        {
            listing.unreadable.push(UnreadableDir {
                rel,
                kind: err.kind(),
                reason: format!("directory is not readable and searchable: {err}"),
            });
            walker.skip_current_dir();
            continue;
        }
        if kinds.wants(entry.file_type())
            && let Ok(rel) = entry.path().strip_prefix(root)
            && let Some(s) = rel.to_str()
        {
            listing.entries.push(s.to_owned());
        }
    }
    listing.entries.sort();
    listing.repos.sort();
    Ok(listing)
}

/// Checks that this process may both list and search `dir`. Without search permission the entries
/// a listing shows cannot be read, so Unison could not sync them either.
fn traversable(dir: &Path) -> io::Result<()> {
    rustix::fs::access(
        dir,
        rustix::fs::Access::READ_OK | rustix::fs::Access::EXEC_OK,
    )
    .map_err(io::Error::from)
}

/// Parses the tagged NUL-terminated records printed by [`remote_listing_script`]. Any record the
/// script cannot have printed fails the listing: its paths decide which files sync may touch.
fn parse_remote_listing(stdout: &[u8]) -> Result<Listing, SyncError> {
    let unexpected = || SyncError::CommandFailed {
        command: "ssh find".to_owned(),
        code: None,
        stderr_tail: Some("unexpected record in remote listing".to_owned()),
    };
    let mut listing = Listing::default();
    if stdout.is_empty() {
        return Ok(listing);
    }
    let records = stdout.strip_suffix(b"\0").ok_or_else(unexpected)?;
    for record in records.split(|&b| b == 0) {
        let (tag, path) = record.split_first().ok_or_else(unexpected)?;
        let path = String::from_utf8_lossy(path).into_owned();
        if !is_plain_relative(&path) {
            return Err(unexpected());
        }
        match tag {
            b'F' => listing.entries.push(path),
            b'G' => {
                let (dir, name) = path.rsplit_once('/').unwrap_or(("", &path));
                if name != GIT_DIR {
                    return Err(unexpected());
                }
                listing.repos.push(dir.to_owned());
            }
            b'D' => listing.unreadable.push(UnreadableDir {
                rel: path,
                kind: io::ErrorKind::PermissionDenied,
                reason: "directory is not readable and searchable on the control center".to_owned(),
            }),
            _ => return Err(unexpected()),
        }
    }
    listing.entries.sort();
    listing.repos.sort();
    Ok(listing)
}

/// True if `path` is relative and spelled without empty, `.` or `..` components.
fn is_plain_relative(path: &str) -> bool {
    path.split('/').all(|name| !matches!(name, "" | "." | ".."))
}

/// Builds the remote listing script for `$HOME/<rel_home>`, mirroring [`list_local_tree`]: an
/// absent folder prints nothing, while an inaccessible or non-directory root fails. A missing
/// `-d` result is attributed to absence only when the nearest existing ancestor is a searchable
/// directory (otherwise `test` cannot tell "absent" from "permission denied").
///
/// `find` prints `G<path>` for each `.git` entry, which it does not enter, `F<path>` for each wanted entry and `D<path>` for each directory it cannot read
/// and search, which it prunes instead of failing (GNU `-readable`/`-executable`). Any other
/// `find` error still fails the script.
fn remote_listing_script(rel_home: &str, kinds: EntryKinds) -> Result<String, SyncError> {
    let quoted = shell_quote(rel_home)?;
    Ok(format!(
        concat!(
            "dir=\"$HOME/\"{quoted}; ",
            "if [ ! -d \"$dir\" ]; then ",
            "p=\"$dir\"; ",
            "while [ ! -e \"$p\" ] && [ ! -L \"$p\" ]; do p=$(dirname -- \"$p\"); done; ",
            "if [ \"$p\" != \"$dir\" ] && [ -d \"$p\" ] && [ -x \"$p\" ]; then exit 0; fi; ",
            "echo \"cannot access $dir\" >&2; exit 1; ",
            "fi; ",
            "cd \"$dir\" && find . -mindepth 1 ",
            "\\( -name {git} -printf 'G%P\\0' -prune \\) ",
            "-o \\( -type d ! \\( -readable -executable \\) -printf 'D%P\\0' -prune \\) ",
            "-o \\( {predicate} -printf 'F%P\\0' \\)",
        ),
        quoted = quoted,
        git = GIT_DIR,
        predicate = kinds.find_predicate(),
    ))
}

pub(crate) fn stderr_tail(bytes: &[u8]) -> Option<String> {
    String::from_utf8_lossy(bytes)
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(ToOwned::to_owned)
}

pub(crate) fn shell_quote(s: &str) -> Result<String, SyncError> {
    shlex::try_quote(s)
        .map(std::borrow::Cow::into_owned)
        .map_err(|_| SyncError::refused("path contains NUL byte"))
}

fn validate_ssh_token(field: &str, value: &str) -> Result<(), SyncError> {
    if value.is_empty()
        || value
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '\'' | '"' | ';' | '`'))
    {
        return Err(SyncError::config(format!(
            "invalid {field} value '{value}': whitespace, quotes, and control characters are not allowed"
        )));
    }
    Ok(())
}

fn validate_rel_home(rel_home: &str) -> Result<(), SyncError> {
    if !is_plain_relative(rel_home) || rel_home.chars().any(char::is_control) {
        return Err(SyncError::refused(format!(
            "invalid home-relative folder path: '{rel_home}'"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;
    use crate::test_support::LockedDir;

    #[test]
    fn builds_ssh_unison_root_and_args() {
        let cfg = Config {
            host: Some("anton@control-center".to_owned()),
            ssh_key: Some(PathBuf::from("/etc/keys/foldersync")),
            ssh_options: vec!["ConnectTimeout=10".to_owned()],
            remote_unison_command: Some("/run/current-system/sw/bin/unison".to_owned()),
            ..Config::default()
        };
        let transport = RemoteTransport::from_config(&cfg).unwrap();
        assert_eq!(
            transport.unison_root(".local/share/ScheduleLib").unwrap(),
            "ssh://anton@control-center/.local/share/ScheduleLib"
        );
        let args = transport.unison_transport_args(None).unwrap();
        assert!(
            args.iter()
                .any(|a| a.contains("BatchMode=yes") && a.contains("IdentitiesOnly=yes"))
        );
        assert!(args.contains(&"-servercmd".to_owned()));
    }

    fn run_listing_script(home: &Path, rel_home: &str) -> std::process::Output {
        run_listing_script_for(home, rel_home, EntryKinds::FilesAndSymlinks)
    }

    fn run_listing_script_for(
        home: &Path,
        rel_home: &str,
        kinds: EntryKinds,
    ) -> std::process::Output {
        Command::new("sh")
            .arg("-c")
            .arg(remote_listing_script(rel_home, kinds).unwrap())
            .env("HOME", home)
            .output()
            .unwrap()
    }

    #[test]
    fn listing_distinguishes_absent_root_from_inaccessible_root() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        fs::create_dir_all(home.join("present/sub")).unwrap();
        fs::write(home.join("present/sub/a.txt"), "a").unwrap();
        fs::create_dir(home.join("locked")).unwrap();
        fs::create_dir(home.join("locked/inner")).unwrap();
        fs::write(home.join("plain-file"), "x").unwrap();

        let out = run_listing_script(home, "present");
        assert!(out.status.success());
        assert_eq!(out.stdout, b"Fsub/a.txt\0");
        assert_eq!(
            list_local_files(&home.join("present")).unwrap(),
            ["sub/a.txt"]
        );

        let out = run_listing_script(home, "missing/deeper");
        assert!(out.status.success());
        assert!(out.stdout.is_empty());
        assert!(
            list_local_files(&home.join("missing/deeper"))
                .unwrap()
                .is_empty()
        );

        std::os::unix::fs::symlink("sub/a.txt", home.join("present/link")).unwrap();
        assert_eq!(
            list_local_tree(&home.join("present"), EntryKinds::RegularFiles, |_| false)
                .unwrap()
                .entries,
            ["sub/a.txt"]
        );
        assert_eq!(
            run_listing_script_for(home, "present", EntryKinds::RegularFiles).stdout,
            b"Fsub/a.txt\0"
        );
        assert_eq!(
            list_local_files(&home.join("present")).unwrap(),
            ["link", "sub/a.txt"]
        );

        assert!(!run_listing_script(home, "plain-file").status.success());
        assert!(list_local_files(&home.join("plain-file")).is_err());

        // Root may bypass permission bits; only assert the access-error case when they apply.
        fs::set_permissions(home.join("locked"), fs::Permissions::from_mode(0o000)).unwrap();
        let enforced = fs::metadata(home.join("locked/inner")).is_err();
        let script_ok = run_listing_script(home, "locked/inner").status.success();
        let local = list_local_files(&home.join("locked/inner"));
        fs::set_permissions(home.join("locked"), fs::Permissions::from_mode(0o700)).unwrap();
        if enforced {
            assert!(
                !script_ok,
                "inaccessible remote root must not list as empty"
            );
            assert!(
                local.is_err(),
                "inaccessible local root must not list as empty"
            );
        }
    }

    #[test]
    fn listings_record_unreadable_subdirectories() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        fs::create_dir_all(home.join("f/locked/inner")).unwrap();
        fs::create_dir_all(home.join("f/skipped")).unwrap();
        fs::write(home.join("f/ok.txt"), "o").unwrap();
        fs::write(home.join("f/locked/inner/x.txt"), "x").unwrap();
        let Some(_locked) = LockedDir::lock(&home.join("f/locked")) else {
            return;
        };
        let _skipped = LockedDir::lock(&home.join("f/skipped"));

        let script = run_listing_script(home, "f");
        assert!(script.status.success(), "{script:?}");
        let remote = parse_remote_listing(&script.stdout).unwrap();
        let local =
            list_local_tree(&home.join("f"), EntryKinds::FilesAndSymlinks, |_| false).unwrap();
        for listing in [&remote, &local] {
            assert_eq!(listing.entries, ["ok.txt"]);
            let mut unreadable: Vec<&str> =
                listing.unreadable.iter().map(|d| d.rel.as_str()).collect();
            unreadable.sort_unstable();
            assert_eq!(unreadable, ["locked", "skipped"]);
        }

        // A pruned directory is never read, so it is not reported.
        let pruned = list_local_tree(&home.join("f"), EntryKinds::FilesAndSymlinks, |rel| {
            rel == "skipped"
        })
        .unwrap();
        assert_eq!(pruned.unreadable.len(), 1);
        assert_eq!(pruned.unreadable[0].rel, "locked");

        // Strict listings fail on any unreadable directory.
        let err = list_local_files(&home.join("f")).unwrap_err().to_string();
        assert!(err.contains("locked"), "{err}");
        let transport = RemoteTransport::Local {
            home: home.to_path_buf(),
        };
        assert!(transport.list_remote_files("f").is_err());
        assert!(parse_remote_listing(b"Xbad\0").is_err());
    }

    #[test]
    fn remote_listing_refuses_paths_that_are_not_plain_relative_ones() {
        let listing = parse_remote_listing(b"Fa/..b/.c\0G.git\0Gsub/.git\0Dlocked\0").unwrap();
        assert_eq!(listing.entries, ["a/..b/.c"]);
        assert_eq!(listing.repos, ["", "sub"]);
        assert_eq!(listing.unreadable[0].rel, "locked");
        assert_eq!(
            parse_remote_listing(b"").unwrap().entries,
            Vec::<String>::new()
        );

        for tag in ["F", "G", "D"] {
            for path in [
                "", ".", "..", "/", "/x", "x/", "a//b", "./x", "../x", "a/./b", "a/../b", "a/..",
            ] {
                // `.git` keeps the `G` records otherwise valid.
                let path = if tag == "G" {
                    format!("{path}/.git")
                } else {
                    path.to_owned()
                };
                let record = format!("Fok\0{tag}{path}\0");
                assert!(
                    parse_remote_listing(record.as_bytes()).is_err(),
                    "{record:?}"
                );
            }
        }
        for malformed in [&b"Gsub/notgit\0"[..], b"Fok\0\0", b"Fcut"] {
            assert!(parse_remote_listing(malformed).is_err(), "{malformed:?}");
        }
    }

    #[test]
    fn local_listing_treats_unsearchable_and_unlistable_dirs_like_the_remote_find() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path();
        for dir in ["f/no-search/sub", "f/no-read", "f/ok"] {
            fs::create_dir_all(home.join(dir)).unwrap();
        }
        fs::write(home.join("f/ok/a.txt"), "a").unwrap();
        fs::write(home.join("f/no-search/hidden.txt"), "h").unwrap();
        fs::write(home.join("f/no-read/hidden.txt"), "h").unwrap();
        // Readable but not searchable: names list, yet nothing inside can be opened.
        let Some(_no_search) = LockedDir::restrict(&home.join("f/no-search"), 0o444) else {
            return;
        };
        let _no_read = LockedDir::restrict(&home.join("f/no-read"), 0o311).unwrap();

        let script = run_listing_script_for(home, "f", EntryKinds::RegularFiles);
        assert!(script.status.success(), "{script:?}");
        let remote = parse_remote_listing(&script.stdout).unwrap();
        let local = list_local_tree(&home.join("f"), EntryKinds::RegularFiles, |_| false).unwrap();
        for listing in [&remote, &local] {
            assert_eq!(listing.entries, ["ok/a.txt"]);
            let mut unreadable: Vec<&str> =
                listing.unreadable.iter().map(|d| d.rel.as_str()).collect();
            unreadable.sort_unstable();
            assert_eq!(unreadable, ["no-read", "no-search"]);
        }

        // An unsearchable root fails on both sides instead of listing names it cannot read.
        let _root = LockedDir::restrict(&home.join("f/ok"), 0o444).unwrap();
        assert!(!run_listing_script(home, "f/ok").status.success());
        assert!(list_local_files(&home.join("f/ok")).is_err());
    }

    #[test]
    fn rejects_unsafe_ssh_tokens_and_paths() {
        let cfg = Config {
            host: Some("host; rm -rf /".to_owned()),
            ..Config::default()
        };
        assert!(RemoteTransport::from_config(&cfg).is_err());
        let ok = RemoteTransport::Local {
            home: PathBuf::from("/tmp"),
        };
        assert!(ok.unison_root("../escape").is_err());
        assert!(ok.unison_root("/abs/path").is_err());
    }
}
