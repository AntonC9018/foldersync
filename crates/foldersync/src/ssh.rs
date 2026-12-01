//! Plain OpenSSH transport helpers for connecting from the laptop to the control center,
//! plus a local-directory backend for deterministic integration testing.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use walkdir::WalkDir;

use crate::config::{Config, expand_path_buf};
use crate::error::SyncError;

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

    pub fn unison_transport_args(&self) -> Result<Vec<String>, SyncError> {
        let Self::Ssh {
            ssh_command,
            ssh_key,
            ssh_options,
            remote_unison_command,
            ..
        } = self
        else {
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
        if let Some(server_cmd) = remote_unison_command {
            args.extend(["-servercmd".to_owned(), server_cmd.clone()]);
        }
        Ok(args)
    }

    /// Returns `Ok(true)` if the control center is reachable, `Ok(false)` if unreachable, or
    /// `Err` if launching the configured SSH executable failed (e.g. missing binary).
    pub fn is_online(&self) -> Result<bool, SyncError> {
        match self {
            Self::Local { home } => Ok(home.is_dir()),
            Self::Ssh { .. } => {
                let status = self
                    .base_ssh_command(5)
                    .arg("true")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()?;
                Ok(status.success())
            }
        }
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

    pub fn list_remote_files(&self, rel_home: &str) -> Result<Vec<String>, SyncError> {
        validate_rel_home(rel_home)?;
        match self {
            Self::Local { home } => {
                let root = home.join(rel_home);
                if root.is_dir() {
                    list_local_files(&root)
                } else {
                    Ok(Vec::new())
                }
            }
            Self::Ssh { .. } => {
                let quoted = shell_quote(rel_home)?;
                let script = format!(
                    "dir=\"$HOME/\"{quoted}; [ -d \"$dir\" ] || exit 0; cd \"$dir\" && find . -mindepth 1 \\( -type f -o -type l \\) -print0"
                );
                let stdout = self.run_ssh_checked("ssh find", &script)?;
                let mut files: Vec<String> = stdout
                    .split(|&b| b == 0)
                    .filter(|e| !e.is_empty())
                    .map(|e| {
                        let s = String::from_utf8_lossy(e);
                        s.strip_prefix("./").unwrap_or(&s).to_owned()
                    })
                    .filter(|s| !s.is_empty())
                    .collect();
                files.sort();
                Ok(files)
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
        let out = self
            .base_ssh_command(10)
            .arg(script)
            .stdin(Stdio::null())
            .output()?;
        if !out.status.success() {
            return Err(SyncError::CommandFailed {
                command: label.to_owned(),
                code: out.status.code(),
                stderr_tail: stderr_tail(&out.stderr),
            });
        }
        Ok(out.stdout)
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

/// Lists all regular files and symlinks inside `root` as sorted folder-relative paths,
/// propagating directory traversal errors so an unreadable subtree is never silently omitted.
pub fn list_local_files(root: &Path) -> Result<Vec<String>, SyncError> {
    if !root.is_dir() {
        return Ok(Vec::new());
    }
    let mut files = Vec::new();
    for entry_res in WalkDir::new(root)
        .min_depth(1)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| e.file_name() != ".git")
    {
        let entry = entry_res.map_err(|err| {
            let p = err
                .path()
                .map_or_else(|| root.display().to_string(), |p| p.display().to_string());
            SyncError::Io(std::io::Error::new(
                err.io_error()
                    .map_or(std::io::ErrorKind::Other, std::io::Error::kind),
                format!("cannot read {p}: {err}"),
            ))
        })?;
        let ft = entry.file_type();
        if (ft.is_file() || ft.is_symlink())
            && let Ok(rel) = entry.path().strip_prefix(root)
            && let Some(s) = rel.to_str()
        {
            files.push(s.to_owned());
        }
    }
    files.sort();
    Ok(files)
}

pub(crate) fn stderr_tail(bytes: &[u8]) -> Option<String> {
    String::from_utf8_lossy(bytes)
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(ToOwned::to_owned)
}

fn shell_quote(s: &str) -> Result<String, SyncError> {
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
