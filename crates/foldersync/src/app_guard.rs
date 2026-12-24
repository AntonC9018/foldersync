//! Keeps an app from using its folder while the folder syncs, through the hooks its manifest
//! declares, and settles its `SQLite` databases into single files before they are copied.
//!
//! The same shell script does this on both hosts. On the control center it wraps `unison -server`,
//! so the guard lasts exactly as long as that process, even if the laptop disappears. On the
//! laptop it wraps a command that waits until foldersync and Unison have both closed a pipe, which
//! also happens when they die.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read as _, Seek as _};
use std::path::Path;
use std::process::{ChildStdin, Command, Stdio};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rustix::io::{FdFlags, fcntl_setfd};

use crate::error::SyncError;
use crate::manifest::AppGuard;
use crate::process::{Capture, SupervisedChild, deadline_after, drain_until_exit, wait_for_output};
use crate::ssh::{RemoteTransport, checked_stdout, shell_quote, stderr_tail};

const SCRIPT: &str = include_str!("app_guard.sh");
const REPORT_PREFIX: &str = "foldersync-guard: ";
/// Longest a hook, or settling all databases, may take on the laptop.
const HOOK_TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// What to guard during one sync run of a folder, and where.
#[derive(Debug, Clone, Copy)]
pub struct FolderGuard<'a> {
    pub app: &'a AppGuard,
    pub laptop_root: &'a Path,
    pub laptop_name: &'a str,
    pub rel_home: &'a str,
    pub transport: &'a RemoteTransport,
    pub server_name: &'a str,
    /// Folder-relative databases of either host.
    pub databases: &'a BTreeSet<String>,
}

impl<'a> FolderGuard<'a> {
    /// Guards the laptop's side from now on. The control center's side starts with the Unison
    /// server that [`ActiveGuard::server_wrapper`] wraps.
    pub fn start(self) -> Result<ActiveGuard<'a>, SyncError> {
        Ok(ActiveGuard {
            server_wrapper: self.server_command("guard")?,
            laptop: self.hold_on_laptop()?,
            folder: self,
        })
    }

    /// Shell code that runs the guard script's `action` for the folder at `folder`.
    fn script(&self, action: &str, folder: &str) -> Result<String, SyncError> {
        let (kind, first, second) = match self.app {
            AppGuard::Lock(path) => ("lock", path.as_str(), ""),
            AppGuard::StopStart { stop, start } => ("stop-start", stop.as_str(), start.as_str()),
            AppGuard::CheckRunning(command) => ("check-running", command.as_str(), ""),
        };
        let mut script = String::new();
        for (name, value) in [
            ("action", action),
            ("folder", folder),
            ("kind", kind),
            ("first", first),
            ("second", second),
        ] {
            let _ = writeln!(script, "{name}={}", shell_quote(value)?);
        }
        script.push_str("each_database() {\n  :\n");
        for database in self.databases {
            let _ = writeln!(script, "  \"$1\" {}", shell_quote(database)?);
        }
        script.push_str("}\n");
        script.push_str(SCRIPT);
        Ok(hidden_from_argv(&script))
    }

    fn laptop_script(&self, action: &str) -> Result<String, SyncError> {
        self.script(action, &self.laptop_root.to_string_lossy())
    }

    /// Shell words that run `action` on the control center.
    fn server_command(&self, action: &str) -> Result<String, SyncError> {
        // Commands sent over SSH start in the home directory.
        let script = self.script(action, &format!("./{}", self.rel_home))?;
        Ok(format!("sh -c {} foldersync-guard", shell_quote(&script)?))
    }

    fn hold_on_laptop(&self) -> Result<LaptopGuard, SyncError> {
        // A file, so that a chatty hook cannot block on a pipe nobody reads.
        let stderr = tempfile::tempfile()?;
        let mut child = SupervisedChild::spawn(
            Command::new("sh")
                .args(["-c", &self.laptop_script("guard")?, "foldersync-guard"])
                .args(["sh", "-c", "echo ready && exec cat >/dev/null"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(stderr.try_clone()?),
        )?;
        let stdin = child.take_stdin();
        let stdout = child.take_stdout();
        let mut guard = LaptopGuard {
            child,
            stdin,
            stderr,
            laptop_name: self.laptop_name.to_owned(),
        };
        if let Some(mut stdout) = stdout
            && wait_for_output(&mut stdout, "app guard", HOOK_TIMEOUT)?
        {
            return Ok(guard);
        }
        guard.stop()?;
        Err(SyncError::refused(format!(
            "the app guard on {} ended early",
            self.laptop_name
        )))
    }

    /// Hosts on which the app is running although the sync just ended, for `check-running`: it
    /// may have started while files were being replaced.
    fn started_meanwhile(&self) -> Result<Vec<&str>, SyncError> {
        if !matches!(self.app, AppGuard::CheckRunning(_)) {
            return Ok(Vec::new());
        }
        let on_laptop = checked_stdout(
            Command::new("sh").args(["-c", &self.laptop_script("check-after")?]),
            Stdio::null(),
            "check-running",
            HOOK_TIMEOUT,
        )?;
        let on_server = self.transport.run_script(
            "ssh check-running",
            &self.server_command("check-after")?,
            HOOK_TIMEOUT,
        )?;
        let mut running = Vec::new();
        for (out, host) in [(on_laptop, self.laptop_name), (on_server, self.server_name)] {
            match reported(&out) {
                None => {}
                Some((kind, _)) if kind == "running" => running.push(host),
                Some((_, reason)) => {
                    return Err(SyncError::refused(format!("{reason} on {host}")));
                }
            }
        }
        Ok(running)
    }
}

/// A guard in effect. Dropping it lets the laptop's app run again, ignoring any failure.
#[derive(Debug)]
pub struct ActiveGuard<'a> {
    folder: FolderGuard<'a>,
    laptop: LaptopGuard,
    server_wrapper: String,
}

impl ActiveGuard<'_> {
    /// Shell words that make the control center run the command following them under the guard.
    #[must_use]
    pub fn server_wrapper(&self) -> &str {
        &self.server_wrapper
    }

    /// Spawns Unison so that the laptop's guard lasts until it exits, even if foldersync dies
    /// first: Unison inherits the pipe whose closing ends the guard. (`ssh` closes what it
    /// inherits, so a shared connection that stays open does not hold it.)
    pub fn spawn_unison(&self, cmd: &mut Command) -> Result<SupervisedChild, SyncError> {
        let pipe = self
            .laptop
            .stdin
            .as_ref()
            .expect("open until the guard ends");
        let set_flags = |flags| fcntl_setfd(pipe, flags).map_err(io::Error::from);
        set_flags(FdFlags::empty())?;
        let child = SupervisedChild::spawn(cmd);
        set_flags(FdFlags::CLOEXEC)?;
        child
    }

    /// Lets the app run again once the sync is over. Fails if it could not be started, and
    /// returns a warning if it was already running.
    pub fn finish(self) -> Result<Option<String>, SyncError> {
        self.laptop.finish()?;
        let hosts = self.folder.started_meanwhile()?;
        Ok((!hosts.is_empty()).then(|| {
            format!(
                "the app started on {} during the sync, so it may have read half-replaced files; restart it",
                hosts.join(" and ")
            )
        }))
    }
}

/// The running guard script on the laptop. Dropping it also ends the guard, ignoring its result.
#[derive(Debug)]
struct LaptopGuard {
    child: SupervisedChild,
    stdin: Option<ChildStdin>,
    stderr: File,
    laptop_name: String,
}

impl LaptopGuard {
    /// Ends the guard and waits until the app may run again, failing if its `start` command does.
    fn finish(mut self) -> Result<(), SyncError> {
        self.stop()
    }

    fn stop(&mut self) -> Result<(), SyncError> {
        let Some(stdin) = self.stdin.take() else {
            return Ok(());
        };
        drop(stdin);
        let status = drain_until_exit(
            &mut self.child,
            &mut Capture::none(),
            &mut Capture::none(),
            deadline_after(HOOK_TIMEOUT),
        )?
        .into_status("app guard", HOOK_TIMEOUT, false)?;
        if status.success() {
            return Ok(());
        }
        let mut stderr = Vec::new();
        self.stderr.rewind()?;
        self.stderr.read_to_end(&mut stderr)?;
        Err(
            reported_failure(&stderr, &self.laptop_name).unwrap_or_else(|| {
                SyncError::CommandFailed {
                    command: "app guard".to_owned(),
                    code: status.code(),
                    stderr_tail: stderr_tail(&stderr),
                }
            }),
        )
    }
}

impl Drop for LaptopGuard {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

/// Shell code that runs `script` without any of its words showing in a command line, where a hook
/// such as `pgrep -f app` would find them. The separators keep the encoded text from spelling
/// anything either.
fn hidden_from_argv(script: &str) -> String {
    let encoded = BASE64.encode(script);
    let mut separated = String::with_capacity(encoded.len() * 3 / 2);
    for (index, symbol) in encoded.chars().enumerate() {
        if index > 0 && index % 2 == 0 {
            separated.push('_');
        }
        separated.push(symbol);
    }
    format!("script=$(printf %s '{separated}' | tr -d _ | base64 -d) && eval \"$script\"")
}

/// The reason a guard script gave on `stderr` for not running its command, or for failing to
/// start the app again.
#[must_use]
pub fn reported_failure(stderr: &[u8], host: &str) -> Option<SyncError> {
    let (kind, reason) = reported(stderr)?;
    Some(if kind == "busy" {
        SyncError::FolderBusy {
            host: host.to_owned(),
            reason,
        }
    } else {
        SyncError::refused(format!("{reason} on {host}"))
    })
}

/// The kind and text of the last report a guard script printed.
fn reported(output: &[u8]) -> Option<(String, String)> {
    let text = String::from_utf8_lossy(output);
    let (kind, reason) = text
        .lines()
        .rev()
        .find_map(|line| line.trim().strip_prefix(REPORT_PREFIX))?
        .split_once(": ")?;
    Some((kind.to_owned(), reason.to_owned()))
}
