//! Plain OpenSSH transport helpers for connecting from the laptop to the control center,
//! plus a local-directory backend for deterministic integration testing.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::error::SyncError;

const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const REMOTE_CMD_TIMEOUT: Duration = Duration::from_secs(30);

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
                home: crate::config::expand_path_buf(home),
            });
        }
        let Some(host) = cfg.host.as_deref().filter(|h| !h.trim().is_empty()) else {
            return Err(SyncError::config(
                "remote 'host' is not configured (set `host` in config.toml or FOLDERSYNC_HOST)",
            ));
        };
        validate_ssh_token("host", host)?;
        if let Some(key) = &cfg.ssh_key {
            let key_str = key.to_string_lossy();
            validate_ssh_token("ssh_key", &key_str)?;
        }
        for opt in &cfg.ssh_options {
            validate_ssh_token("ssh_options", opt)?;
        }
        Ok(Self::Ssh {
            host: host.to_owned(),
            ssh_command: cfg.ssh_command.clone(),
            ssh_key: cfg.ssh_key.as_deref().map(crate::config::expand_path_buf),
            ssh_options: cfg.ssh_options.clone(),
            remote_unison_command: cfg.remote_unison_command.clone(),
        })
    }

    /// Unison root specification for `rel_home`.
    pub fn unison_root(&self, rel_home: &str) -> Result<String, SyncError> {
        validate_rel_home(rel_home)?;
        match self {
            Self::Ssh { host, .. } => Ok(format!("ssh://{host}/{rel_home}")),
            Self::Local { home } => Ok(home.join(rel_home).to_string_lossy().into_owned()),
        }
    }

    /// Extra arguments to pass to `unison` for SSH transport (`-sshcmd`, `-sshargs`, `-servercmd`).
    pub fn unison_transport_args(&self) -> Result<Vec<String>, SyncError> {
        match self {
            Self::Local { .. } => Ok(Vec::new()),
            Self::Ssh {
                ssh_command,
                ssh_key,
                ssh_options,
                remote_unison_command,
                ..
            } => {
                let mut args = Vec::new();
                if ssh_command != "ssh" {
                    args.push("-sshcmd".to_owned());
                    args.push(ssh_command.clone());
                }
                let mut ssh_args = vec!["-o".to_owned(), "BatchMode=yes".to_owned()];
                if let Some(key) = ssh_key {
                    let key_str = key.to_string_lossy().into_owned();
                    validate_ssh_token("ssh_key", &key_str)?;
                    ssh_args.push("-i".to_owned());
                    ssh_args.push(key_str);
                    ssh_args.push("-o".to_owned());
                    ssh_args.push("IdentitiesOnly=yes".to_owned());
                }
                for opt in ssh_options {
                    ssh_args.push("-o".to_owned());
                    ssh_args.push(opt.clone());
                }
                args.push("-sshargs".to_owned());
                args.push(ssh_args.join(" "));
                if let Some(server_cmd) = remote_unison_command {
                    args.push("-servercmd".to_owned());
                    args.push(server_cmd.clone());
                }
                Ok(args)
            }
        }
    }

    /// Returns true if the control center is currently reachable.
    #[must_use]
    pub fn is_online(&self) -> bool {
        match self {
            Self::Local { home } => home.is_dir(),
            Self::Ssh { .. } => {
                let mut cmd = self.base_ssh_command(Some(5));
                cmd.arg("true");
                run_with_timeout(&mut cmd, PROBE_TIMEOUT).is_ok_and(|o| o.status.success())
            }
        }
    }

    /// Ensures `$HOME/<rel_home>` exists on the control center.
    pub fn ensure_remote_dir(&self, rel_home: &str) -> Result<(), SyncError> {
        validate_rel_home(rel_home)?;
        match self {
            Self::Local { home } => {
                fs::create_dir_all(home.join(rel_home))?;
                Ok(())
            }
            Self::Ssh { .. } => {
                let quoted = posix_quote(rel_home);
                let script = format!("mkdir -p -- \"$HOME/\"{quoted}");
                let mut cmd = self.base_ssh_command(None);
                cmd.arg(script);
                let out = run_with_timeout(&mut cmd, REMOTE_CMD_TIMEOUT)?;
                if !out.status.success() {
                    return Err(SyncError::CommandFailed {
                        command: "ssh mkdir".to_owned(),
                        code: out.status.code(),
                        stderr_tail: stderr_tail(&out.stderr),
                    });
                }
                Ok(())
            }
        }
    }

    /// Lists regular files (and symlinks) inside `$HOME/<rel_home>` as folder-relative paths.
    /// Returns an empty list if the folder does not exist yet on the remote host.
    pub fn list_remote_files(&self, rel_home: &str) -> Result<Vec<String>, SyncError> {
        validate_rel_home(rel_home)?;
        match self {
            Self::Local { home } => {
                let root = home.join(rel_home);
                if !root.is_dir() {
                    return Ok(Vec::new());
                }
                list_local_files(&root)
            }
            Self::Ssh { .. } => {
                let quoted = posix_quote(rel_home);
                let script = format!(
                    "dir=\"$HOME/\"{quoted}; [ -d \"$dir\" ] || exit 0; cd \"$dir\" && find . -mindepth 1 \\( -type f -o -type l \\) -print0"
                );
                let mut cmd = self.base_ssh_command(None);
                cmd.arg(script);
                let out = run_with_timeout(&mut cmd, REMOTE_CMD_TIMEOUT)?;
                if !out.status.success() {
                    return Err(SyncError::CommandFailed {
                        command: "ssh find".to_owned(),
                        code: out.status.code(),
                        stderr_tail: stderr_tail(&out.stderr),
                    });
                }
                let mut files = Vec::new();
                for entry in out.stdout.split(|&b| b == 0) {
                    if entry.is_empty() {
                        continue;
                    }
                    let s = String::from_utf8_lossy(entry);
                    let trimmed = s.strip_prefix("./").unwrap_or(&s);
                    if !trimmed.is_empty() {
                        files.push(trimmed.to_owned());
                    }
                }
                files.sort();
                Ok(files)
            }
        }
    }

    /// Checks existence of a list of paths on the control center (supporting leading `~/`).
    /// Returns a `Vec<bool>` aligned with `paths`.
    pub fn check_remote_paths(&self, paths: &[String]) -> Result<Vec<bool>, SyncError> {
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        match self {
            Self::Local { home } => Ok(paths
                .iter()
                .map(|raw| {
                    let target = if let Some(rest) = raw.strip_prefix("~/") {
                        home.join(rest)
                    } else if raw == "~" {
                        home.clone()
                    } else {
                        PathBuf::from(raw)
                    };
                    target.exists()
                })
                .collect()),
            Self::Ssh { .. } => {
                let mut lines = Vec::with_capacity(paths.len());
                for raw in paths {
                    let expr = if let Some(rest) = raw.strip_prefix("~/") {
                        format!("\"$HOME/\"{}", posix_quote(rest))
                    } else if raw == "~" {
                        "\"$HOME\"".to_owned()
                    } else {
                        posix_quote(raw)
                    };
                    lines.push(format!("if [ -e {expr} ]; then echo 1; else echo 0; fi"));
                }
                let script = lines.join("; ");
                let mut cmd = self.base_ssh_command(None);
                cmd.arg(script);
                let out = run_with_timeout(&mut cmd, REMOTE_CMD_TIMEOUT)?;
                if !out.status.success() {
                    return Err(SyncError::CommandFailed {
                        command: "ssh test".to_owned(),
                        code: out.status.code(),
                        stderr_tail: stderr_tail(&out.stderr),
                    });
                }
                let stdout = String::from_utf8_lossy(&out.stdout);
                let mut results = Vec::with_capacity(paths.len());
                for line in stdout.lines() {
                    results.push(line.trim() == "1");
                }
                if results.len() != paths.len() {
                    return Err(SyncError::CommandFailed {
                        command: "ssh test".to_owned(),
                        code: out.status.code(),
                        stderr_tail: Some(
                            "unexpected response count from remote path check".to_owned(),
                        ),
                    });
                }
                Ok(results)
            }
        }
    }

    fn base_ssh_command(&self, connect_timeout_secs: Option<u64>) -> Command {
        let Self::Ssh {
            host,
            ssh_command,
            ssh_key,
            ssh_options,
            ..
        } = self
        else {
            unreachable!("base_ssh_command called on Local transport");
        };
        let mut cmd = Command::new(ssh_command);
        cmd.args(["-o", "BatchMode=yes"]);
        if let Some(secs) = connect_timeout_secs {
            cmd.args(["-o", &format!("ConnectTimeout={secs}")]);
        }
        if let Some(key) = ssh_key {
            cmd.arg("-i").arg(key);
            cmd.args(["-o", "IdentitiesOnly=yes"]);
        }
        for opt in ssh_options {
            cmd.arg("-o").arg(opt);
        }
        cmd.arg("--").arg(host);
        cmd
    }
}

/// Lists all regular files and symlinks inside `root` as normalized relative paths.
pub fn list_local_files(root: &Path) -> Result<Vec<String>, SyncError> {
    let mut out = Vec::new();
    collect_files_rec(root, root, &mut out)?;
    out.sort();
    Ok(out)
}

fn collect_files_rec(root: &Path, current: &Path, out: &mut Vec<String>) -> Result<(), SyncError> {
    let entries = match fs::read_dir(current) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(SyncError::Io(err)),
    };
    for entry in entries {
        let entry = entry?;
        let ft = entry.file_type()?;
        let path = entry.path();
        if ft.is_dir() && !ft.is_symlink() {
            if entry.file_name() == ".git" {
                continue;
            }
            collect_files_rec(root, &path, out)?;
        } else if let Ok(rel) = path.strip_prefix(root)
            && let Some(s) = rel.to_str()
        {
            out.push(s.to_owned());
        }
    }
    Ok(())
}

pub(crate) struct CapturedOutput {
    pub status: std::process::ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub(crate) fn run_with_timeout(
    cmd: &mut Command,
    timeout: Duration,
) -> Result<CapturedOutput, SyncError> {
    use std::io::Read as _;
    use std::thread;

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let out_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = out_handle.join();
            let _ = err_handle.join();
            return Err(SyncError::HostOffline(
                "remote command timed out".to_owned(),
            ));
        }
        thread::sleep(Duration::from_millis(25));
    };

    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    Ok(CapturedOutput {
        status,
        stdout,
        stderr,
    })
}

pub(crate) fn stderr_tail(bytes: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes);
    text.lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(ToOwned::to_owned)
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
    if rel_home.is_empty()
        || rel_home.starts_with('/')
        || rel_home
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
        || rel_home.chars().any(char::is_control)
    {
        return Err(SyncError::refused(format!(
            "invalid home-relative folder path: '{rel_home}'"
        )));
    }
    Ok(())
}

fn posix_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let args = transport.unison_transport_args().unwrap();
        assert!(args.contains(&"-sshargs".to_owned()));
        assert!(
            args.iter()
                .any(|a| a.contains("BatchMode=yes") && a.contains("IdentitiesOnly=yes"))
        );
        assert!(args.contains(&"-servercmd".to_owned()));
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
