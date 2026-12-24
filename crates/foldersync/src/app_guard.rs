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
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, Command, Stdio};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use review_view::sanitize_line;
use rustix::io::{FdFlags, fcntl_setfd};

use crate::config::folder_storage_key;
use crate::error::SyncError;
use crate::manifest::AppGuard;
use crate::process::{Capture, SupervisedChild, deadline_after, drain_until_exit, wait_for_output};
use crate::ssh::{RemoteTransport, checked_stdout, shell_quote, stderr_tail};

const SCRIPT: &str = include_str!("app_guard.sh");
const REPORT_PREFIX: &str = "foldersync-guard: ";
/// Shell word for foldersync's state directory on the control center.
const SERVER_STATE_DIR: &str = "\"$HOME/.local/state/foldersync\"";
/// Longest a hook, or settling all databases, may take on the laptop.
const HOOK_TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// What to guard during one sync run of a folder, and where.
#[derive(Debug, Clone)]
pub struct FolderGuard<'a> {
    pub app: &'a AppGuard,
    pub laptop_root: &'a Path,
    pub laptop_name: &'a str,
    pub rel_home: &'a str,
    pub transport: &'a RemoteTransport,
    pub server_name: &'a str,
    /// Folder-relative databases of either host.
    pub databases: &'a BTreeSet<String>,
    /// foldersync's state directory on the laptop.
    pub state_dir: PathBuf,
    /// Names this run, uniquely for the folder.
    pub run: String,
    /// Where this run puts what it discards, relative to the state directory of either host.
    pub discarded: PathBuf,
    /// How long the control center keeps that. The laptop prunes its own.
    pub retention_days: u64,
}

/// Why a folder stays blocked after an old log lay beside the replaced databases in `logs`.
#[must_use]
pub fn leftover_logs_problem(logs: &[String]) -> Option<String> {
    (!logs.is_empty()).then(|| {
        format!(
            "the app had databases open while they were replaced, which may have damaged them: {}. \
             Restart the app and check them, then sync with `--databases-checked`",
            logs.join(", ")
        )
    })
}

/// The two hosts a guard runs on.
#[derive(Debug, Clone, Copy)]
enum Host {
    Laptop,
    Server,
}

/// What the guards of one run found besides the sync's own result.
#[derive(Debug, Default)]
pub struct GuardReport {
    /// Problems the user must hear of even if the sync itself went well.
    pub problems: Vec<String>,
    /// Replaced databases that an old log lay beside.
    pub leftover_logs: Vec<String>,
    /// Hosts on which the app started during the sync, for `check-running`.
    pub started_on: Vec<String>,
}

impl GuardReport {
    /// All problems as one text, or `None` if there are none.
    #[must_use]
    pub fn problem(&self) -> Option<String> {
        let problems: Vec<String> = leftover_logs_problem(&self.leftover_logs)
            .into_iter()
            .chain(self.problems.iter().cloned())
            .collect();
        (!problems.is_empty()).then(|| problems.join("; "))
    }

    #[must_use]
    pub fn warning(&self) -> Option<String> {
        (!self.started_on.is_empty()).then(|| {
            format!(
                "the app started on {} during the sync, so it may still use the files from before it; restart it",
                self.started_on.join(" and ")
            )
        })
    }
}

impl<'a> FolderGuard<'a> {
    /// Guards the laptop's side from now on. The control center's side starts with the Unison
    /// server that [`ActiveGuard::server_wrapper`] wraps.
    pub fn start(self, report: &mut GuardReport) -> Result<ActiveGuard<'a>, SyncError> {
        let server_wrapper = self.server_command("guard")?;
        match self.hold_on_laptop() {
            Ok(laptop) => Ok(ActiveGuard {
                server_wrapper,
                laptop,
                folder: self,
            }),
            Err(err) => {
                self.collect(Host::Laptop, "finish", report);
                Err(err)
            }
        }
    }

    const fn host_name(&self, host: Host) -> &'a str {
        match host {
            Host::Laptop => self.laptop_name,
            Host::Server => self.server_name,
        }
    }

    /// Shell code that runs the guard script's `action` on `host`.
    fn script(&self, action: &str, host: Host) -> Result<String, SyncError> {
        let (folder, state, retention_days) = match host {
            Host::Laptop => (
                shell_quote(&self.laptop_root.to_string_lossy())?,
                shell_quote(&self.state_dir.to_string_lossy())?,
                String::new(),
            ),
            // Commands sent over SSH start in the home directory.
            Host::Server => (
                shell_quote(&format!("./{}", self.rel_home))?,
                SERVER_STATE_DIR.to_owned(),
                self.retention_days.to_string(),
            ),
        };
        let (kind, first, second) = match self.app {
            AppGuard::Lock(path) => ("lock", path.as_str(), ""),
            AppGuard::StopStart { stop, start } => ("stop-start", stop.as_str(), start.as_str()),
            AppGuard::CheckRunning(command) => ("check-running", command.as_str(), ""),
        };
        let mut script = String::new();
        let _ = writeln!(script, "folder={folder} state={state}");
        for (name, value) in [
            ("action", action),
            ("key", &folder_storage_key(self.rel_home)),
            ("run", &self.run),
            ("discarded", &self.discarded.to_string_lossy()),
            ("retention_days", &retention_days),
            ("patience", &HOOK_TIMEOUT.as_secs().to_string()),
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

    /// Shell words that run `action` on the control center.
    fn server_command(&self, action: &str) -> Result<String, SyncError> {
        let script = self.script(action, Host::Server)?;
        Ok(format!("sh -c {} foldersync-guard", shell_quote(&script)?))
    }

    fn hold_on_laptop(&self) -> Result<LaptopGuard, SyncError> {
        // A file, so that a chatty hook cannot block on a pipe nobody reads.
        let stderr = tempfile::tempfile()?;
        let mut child = SupervisedChild::spawn(
            Command::new("sh")
                .args([
                    "-c",
                    &self.script("guard", Host::Laptop)?,
                    "foldersync-guard",
                ])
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
        let mut stdout = stdout.expect("stdout piped");
        match wait_for_output(&mut stdout, "app guard", HOOK_TIMEOUT) {
            Ok(true) => return Ok(guard),
            Ok(false) => {}
            Err(err) => {
                // Ends the hook that hangs, not the script, which then starts the app again.
                guard.child.terminate();
                let _ = guard.stop();
                return Err(err);
            }
        }
        guard.stop()?;
        Err(SyncError::refused(format!(
            "the app guard on {} ended early",
            self.laptop_name
        )))
    }

    /// Runs `action` on `host` and returns what it prints.
    fn run(&self, host: Host, action: &str) -> Result<Vec<u8>, SyncError> {
        // The guard may take this long to end, and so may a check after it.
        let timeout = HOOK_TIMEOUT * 2 + Duration::from_secs(60);
        match host {
            Host::Laptop => checked_stdout(
                Command::new("sh").args(["-c", &self.script(action, host)?]),
                Stdio::null(),
                "app guard",
                timeout,
            ),
            Host::Server => {
                let command = self.server_command(action)?;
                self.transport
                    .run_script("ssh app guard", &command, timeout)
            }
        }
    }

    /// Runs `action` on `host` and adds what it prints to `report`.
    fn collect(&self, host: Host, action: &str, report: &mut GuardReport) {
        let name = self.host_name(host);
        let output = self.run(host, action);
        match output {
            Ok(output) => {
                for (kind, reason) in reports(&output) {
                    let reason = sanitize_line(&reason, false);
                    match kind.as_str() {
                        "running" => report.started_on.push(name.to_owned()),
                        "logs" => report.leftover_logs.push(format!("{reason} on {name}")),
                        _ => report.problems.push(format!("{reason} on {name}")),
                    }
                }
            }
            Err(err) => report.problems.push(format!(
                "cannot tell how the app guard ended on {name}: {}",
                err.detail()
            )),
        }
    }
}

/// A guard in effect. Dropping it instead of finishing it ignores any failure.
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

    /// Fails if something has opened a database since the guards brought them all to rest. Unison
    /// must not replace one that is in use.
    pub fn ensure_databases_idle(&self) -> Result<(), SyncError> {
        if self.folder.databases.is_empty() {
            return Ok(());
        }
        for host in [Host::Laptop, Host::Server] {
            let output = self.folder.run(host, "idle")?;
            if let Some(err) = reported_failure(&output, self.folder.host_name(host)) {
                return Err(err);
            }
        }
        Ok(())
    }

    /// Lets the app run again now that Unison has exited, waits until it may on both hosts, and
    /// adds what went wrong to `report`. `synced` says whether Unison ran to its end.
    pub fn finish(mut self, synced: bool, report: &mut GuardReport) {
        if let Err(err) = self.laptop.stop() {
            report.problems.push(err.detail());
        }
        let action = if synced { "finish-synced" } else { "finish" };
        self.folder.collect(Host::Laptop, action, report);
        self.folder.collect(Host::Server, action, report);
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
    /// Ends the guard and waits until the app may run again. Fails if the guard refused to run.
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

/// The reason a guard script gave in its output for not running its command.
#[must_use]
pub fn reported_failure(output: &[u8], host: &str) -> Option<SyncError> {
    let (kind, reason) = reports(output).pop()?;
    Some(if kind == "busy" {
        SyncError::FolderBusy {
            host: host.to_owned(),
            reason,
        }
    } else {
        SyncError::refused(format!("{reason} on {host}"))
    })
}

/// The kind and text of everything a guard script reported in its `output`.
fn reports(output: &[u8]) -> Vec<(String, String)> {
    String::from_utf8_lossy(output)
        .lines()
        .filter_map(|line| line.trim().strip_prefix(REPORT_PREFIX)?.split_once(": "))
        .map(|(kind, reason)| (kind.to_owned(), reason.to_owned()))
        .collect()
}
