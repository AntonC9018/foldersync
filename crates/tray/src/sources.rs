//! Data-source polling for the shared tray (`fetch-guard`, `foldersync`, and lockdown `status.json`).

use std::env;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use fetch_guard::error::GuardError;
use fetch_guard::git::run_command_captured;
use fetch_guard::status::{StatusReport as FetchGuardReport, StatusWire};
use foldersync::status::FoldersyncStatusReport;

use crate::launch::{default_editor, default_terminal};
use crate::lockdown::{self, LockdownStatus};

const POLL_TIMEOUT: Duration = Duration::from_secs(45);

/// Runtime configuration for the shared tray daemon.
#[derive(Debug, Clone)]
pub struct SharedTrayConfig {
    pub fetch_guard_cli: Option<String>,
    pub fetch_guard_explicit: bool,
    pub fetch_guard_config: Option<PathBuf>,
    pub foldersync_cli: Option<String>,
    pub foldersync_explicit: bool,
    pub foldersync_config: Option<PathBuf>,
    pub lockdown_status_path: PathBuf,
    pub fetch_unit: String,
    pub sync_unit: String,
    pub editor: String,
    pub terminal: String,
    pub poll_interval: Duration,
}

impl SharedTrayConfig {
    #[must_use]
    pub fn from_env(
        fetch_guard_config: Option<&Path>,
        foldersync_config: Option<&Path>,
        lockdown_status_path: Option<&Path>,
        poll_seconds: u64,
    ) -> Self {
        let fetch_guard_env = env::var("FETCH_GUARD")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let foldersync_env = env::var("FOLDERSYNC").ok().filter(|s| !s.trim().is_empty());

        let fetch_guard_explicit = fetch_guard_env.is_some() || fetch_guard_config.is_some();
        let foldersync_explicit = foldersync_env.is_some() || foldersync_config.is_some();

        Self {
            fetch_guard_cli: Some(fetch_guard_env.unwrap_or_else(|| "fetch-guard".to_owned())),
            fetch_guard_explicit,
            fetch_guard_config: fetch_guard_config.map(foldersync::config::realpath_lossy),
            foldersync_cli: Some(foldersync_env.unwrap_or_else(|| "foldersync".to_owned())),
            foldersync_explicit,
            foldersync_config: foldersync_config.map(foldersync::config::realpath_lossy),
            lockdown_status_path: lockdown_status_path
                .map_or_else(lockdown::default_status_path, Path::to_path_buf),
            fetch_unit: env::var("FETCH_GUARD_FETCH_UNIT")
                .unwrap_or_else(|_| "fetch-guard.service".to_owned()),
            sync_unit: env::var("FOLDERSYNC_SYNC_UNIT")
                .unwrap_or_else(|_| "foldersync.service".to_owned()),
            editor: default_editor(),
            terminal: default_terminal(),
            poll_interval: Duration::from_secs(poll_seconds.clamp(5, 86_400)),
        }
    }

    #[must_use]
    pub fn fetch_guard_command(&self) -> Option<Command> {
        let cli = self.fetch_guard_cli.as_deref()?;
        let mut cmd = Command::new(cli);
        if let Some(cfg) = &self.fetch_guard_config {
            cmd.arg("--config").arg(cfg);
        }
        Some(cmd)
    }

    #[must_use]
    pub fn fetch_guard_argv(&self, extra: &[&str]) -> Option<Vec<String>> {
        let cli = self.fetch_guard_cli.as_ref()?;
        let mut argv = vec![cli.clone()];
        if let Some(cfg) = &self.fetch_guard_config {
            argv.push("--config".to_owned());
            argv.push(cfg.to_string_lossy().into_owned());
        }
        argv.extend(extra.iter().map(|s| (*s).to_owned()));
        Some(argv)
    }

    #[must_use]
    pub fn foldersync_command(&self) -> Option<Command> {
        let cli = self.foldersync_cli.as_deref()?;
        let mut cmd = Command::new(cli);
        if let Some(cfg) = &self.foldersync_config {
            cmd.arg("--config").arg(cfg);
        }
        Some(cmd)
    }
}

/// Aggregated status snapshot across all three sources.
#[derive(Debug, Clone, Default)]
pub struct TraySnapshot {
    pub fetch_guard: Option<Vec<StatusWire>>,
    pub fetch_guard_error: Option<String>,
    pub foldersync: Option<FoldersyncStatusReport>,
    pub foldersync_error: Option<String>,
    pub lockdown: Option<LockdownStatus>,
    pub lockdown_error: Option<String>,
}

/// Polls all configured sources synchronously (called on a background worker thread).
#[must_use]
pub fn poll_all(cfg: &SharedTrayConfig) -> TraySnapshot {
    let mut snap = TraySnapshot::default();

    if let Some(mut cmd) = cfg.fetch_guard_command() {
        cmd.args(["status", "--json"]);
        match run_command_captured(&mut cmd, Some(POLL_TIMEOUT)) {
            Ok(out) if out.success() => match serde_json::from_str::<FetchGuardReport>(&out.stdout)
            {
                Ok(report) => snap.fetch_guard = Some(report.repos),
                Err(err) => snap.fetch_guard_error = Some(format!("fetch-guard JSON: {err}")),
            },
            Ok(out) => {
                snap.fetch_guard_error = Some(
                    out.stderr_tail()
                        .unwrap_or_else(|| "fetch-guard status failed".to_owned()),
                );
            }
            Err(err) => {
                if cfg.fetch_guard_explicit || !is_io_not_found(&err) {
                    snap.fetch_guard_error = Some(err.to_string());
                }
            }
        }
    }

    if let Some(mut cmd) = cfg.foldersync_command() {
        cmd.args(["status", "--local-only", "--json"]);
        match run_command_captured(&mut cmd, Some(POLL_TIMEOUT)) {
            Ok(out) if out.success() => {
                match serde_json::from_str::<FoldersyncStatusReport>(&out.stdout) {
                    Ok(report) => snap.foldersync = Some(report),
                    Err(err) => snap.foldersync_error = Some(format!("foldersync JSON: {err}")),
                }
            }
            Ok(out) => {
                snap.foldersync_error = Some(
                    out.stderr_tail()
                        .unwrap_or_else(|| "foldersync status failed".to_owned()),
                );
            }
            Err(err) => {
                if cfg.foldersync_explicit || !is_io_not_found(&err) {
                    snap.foldersync_error = Some(err.to_string());
                }
            }
        }
    }

    match lockdown::read_status(&cfg.lockdown_status_path) {
        Ok(status) => snap.lockdown = status,
        Err(err) => snap.lockdown_error = Some(err.to_string()),
    }

    snap
}

fn is_io_not_found(err: &GuardError) -> bool {
    matches!(err, GuardError::Io(io_err) if io_err.kind() == ErrorKind::NotFound)
}
