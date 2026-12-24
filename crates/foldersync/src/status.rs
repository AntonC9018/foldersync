//! Per-folder persisted sync state and live per-folder / per-host status reporting
//! (including missing secrets without invoking any credential plugin).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};

use review_view::{ensure_private_dir, sanitize_line, write_private_file};
use rustix::fs::{FlockOperation, flock};
use serde::{Deserialize, Serialize};

use crate::config::{Config, HostRole, expand_tilde, folder_storage_key};
use crate::discovery::discover_folders_with_known;
use crate::error::SyncError;
use crate::manifest::{CompiledSecretRule, MANIFEST_FILE, ValidatedManifest};
use crate::registry::{AcceptedManifest, Registry};
use crate::ssh::{RemoteTransport, list_local_files};

/// Hourly syncs in a row that may skip a folder because its app is running before the user is told.
pub const LOCK_SKIP_ALERT: u32 = 6;

/// Outcome of the most recent sync attempt for a folder.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncOutcome {
    #[default]
    NeverSynced,
    Ok,
    Conflicts,
    MassDeleteBlocked,
    LockSkipped,
    Error,
}

/// One conflict where the control center won and the laptop's copy was saved in `discarded/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictRecord {
    pub path: String,
    pub discarded_path: PathBuf,
    pub at: u64,
}

/// Details of a blocked mass-deletion sync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MassDeleteRecord {
    pub side: String,
    pub delete_count: usize,
    pub total_count: usize,
    pub sample_paths: Vec<String>,
    pub at: u64,
}

/// Unpushed or uncommitted git state on either host (populated by git integration, displayed by tray).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnpushedWorkState {
    pub host: String,
    pub commits_ahead: usize,
    pub dirty: bool,
    pub summary: String,
}

/// Acquires an exclusive advisory `flock` on `<state_dir>/.state.lock` to serialize
/// read-modify-write updates to folder state, accepted manifests, and notification records.
pub fn acquire_state_lock(state_dir: &Path) -> Result<File, SyncError> {
    ensure_private_dir(state_dir)?;
    let lock_path = state_dir.join(".state.lock");
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    flock(&file, FlockOperation::LockExclusive)
        .map_err(|e| SyncError::Io(std::io::Error::from_raw_os_error(e.raw_os_error())))?;
    Ok(file)
}

/// An incoming file held for user review on the laptop (displayed and approved via the tray).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldItem {
    pub id: String,
    pub path: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_sha256: Option<String>,
    pub detected_at: u64,
}

/// Persisted state for one folder (`<state_dir>/folders/<key>.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FolderState {
    pub folder_id: String,
    pub path: PathBuf,
    pub rel_home: String,
    pub enrolled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sync_at: Option<u64>,
    #[serde(default)]
    pub outcome: SyncOutcome,
    #[serde(default)]
    pub last_transferred: usize,
    #[serde(default)]
    pub last_skipped: usize,
    #[serde(default)]
    pub last_failed: usize,
    #[serde(default)]
    pub conflicts: Vec<ConflictRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mass_delete: Option<MassDeleteRecord>,
    #[serde(default)]
    pub unpushed_work: Vec<UnpushedWorkState>,
    /// Databases that an old log may have damaged. The folder does not sync until the user has
    /// checked them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub leftover_logs: Vec<String>,
    #[serde(default)]
    pub consecutive_lock_skips: u32,
    #[serde(default)]
    pub held_items: Vec<HeldItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl FolderState {
    #[must_use]
    pub fn dir(state_dir: &Path) -> PathBuf {
        state_dir.join("folders")
    }

    #[must_use]
    pub fn file_path(state_dir: &Path, folder_id: &str) -> PathBuf {
        Self::dir(state_dir).join(format!("{}.json", folder_storage_key(folder_id)))
    }

    pub fn load(state_dir: &Path, folder_id: &str) -> Result<Option<Self>, SyncError> {
        let path = Self::file_path(state_dir, folder_id);
        let text = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(SyncError::Io(err)),
        };
        let parsed: Self = serde_json::from_str(&text)?;
        if parsed.folder_id != folder_id {
            return Err(SyncError::refused(format!(
                "folder state key mismatch in {}: expected '{}', found '{}'",
                path.display(),
                folder_id,
                parsed.folder_id
            )));
        }
        Ok(Some(parsed))
    }

    pub fn save(&self, state_dir: &Path) -> Result<(), SyncError> {
        ensure_private_dir(state_dir)?;
        ensure_private_dir(&Self::dir(state_dir))?;
        let path = Self::file_path(state_dir, &self.folder_id);
        let json = serde_json::to_string_pretty(self)?;
        write_private_file(&path, &json)?;
        Ok(())
    }
}

/// Kind of missing secret detected purely by filesystem presence (no plugin involved).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MissingSecretKind {
    FolderSecret,
    DeliveredFile,
}

/// A secret absent on a host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingSecret {
    /// Credential ID (`<folder>/<name>` for folder secrets, `<id>` for delivered files).
    pub id: String,
    pub host: String,
    pub kind: MissingSecretKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    pub expected_paths: Vec<String>,
}

/// Combined live status for one folder.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FolderStatus {
    pub id: String,
    pub path: PathBuf,
    pub rel_home: String,
    pub enrolled: bool,
    pub accepted: bool,
    pub manifest_changed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_error: Option<String>,
    pub last_sync_at: Option<u64>,
    pub outcome: SyncOutcome,
    pub last_transferred: usize,
    pub last_skipped: usize,
    pub last_failed: usize,
    pub conflicts: Vec<ConflictRecord>,
    pub mass_delete: Option<MassDeleteRecord>,
    pub unpushed_work: Vec<UnpushedWorkState>,
    pub consecutive_lock_skips: u32,
    pub held_items: Vec<HeldItem>,
    pub missing_secrets: BTreeMap<String, Vec<MissingSecret>>,
    /// Per-host secret check failures (distinct from "all secrets present").
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub secret_check_errors: BTreeMap<String, String>,
    pub error: Option<String>,
}

impl FolderStatus {
    /// True if this folder has anything waiting on the user or in an unhealthy state.
    #[must_use]
    pub fn needs_attention(&self) -> bool {
        !self.held_items.is_empty()
            || !self.conflicts.is_empty()
            || self.mass_delete.is_some()
            || !self.unpushed_work.is_empty()
            || self.consecutive_lock_skips >= LOCK_SKIP_ALERT
            || self.manifest_changed
            || self.manifest_error.is_some()
            || self.missing_secrets.values().any(|v| !v.is_empty())
            || !self.secret_check_errors.is_empty()
            || self.error.is_some()
            || self.outcome == SyncOutcome::Error
    }
}

/// Cached snapshot of the most recent live remote reachability and missing-secret check
/// (`<state_dir>/remote-status.json`), populated by `foldersync sync` and full `foldersync status`
/// so `foldersync status --local-only` (used by the tray) stays SSH-free without hiding remote
/// missing credentials.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RemoteStatusCache {
    /// Unix time (seconds) of the reachability observation this cache reflects.
    pub checked_at: u64,
    /// Ordering token of that observation (nanoseconds since the Unix epoch). A writer whose
    /// observation is older than the cached one leaves the cache unchanged.
    #[serde(default)]
    pub observed_at_ns: u64,
    pub remote_reachable: bool,
    #[serde(default)]
    pub folder_missing_secrets: BTreeMap<String, Vec<MissingSecret>>,
    #[serde(default)]
    pub folder_check_errors: BTreeMap<String, String>,
    #[serde(default)]
    pub delivered_missing_secrets: BTreeMap<String, Vec<MissingSecret>>,
    #[serde(default)]
    pub delivered_check_errors: BTreeMap<String, String>,
}

impl RemoteStatusCache {
    #[must_use]
    pub fn file_path(state_dir: &Path) -> PathBuf {
        state_dir.join("remote-status.json")
    }

    #[must_use]
    pub fn load(state_dir: &Path) -> Option<Self> {
        let text = fs::read_to_string(Self::file_path(state_dir)).ok()?;
        serde_json::from_str(&text).ok()
    }

    /// Under `.state.lock`, replaces the cache with `build(previous)` stamped with `observed`,
    /// unless the cache already holds a newer observation (a slow status run must not overwrite
    /// a reachability result recorded by a sync that probed later). Returns whether it wrote.
    pub fn commit_observation(
        state_dir: &Path,
        observed: ProbeStamp,
        build: impl FnOnce(Self) -> Self,
    ) -> Result<bool, SyncError> {
        let _lock = acquire_state_lock(state_dir)?;
        let previous = Self::load(state_dir).unwrap_or_default();
        if previous.observed_at_ns > observed.nanos {
            return Ok(false);
        }
        let mut next = build(previous);
        next.checked_at = observed.unix_secs();
        next.observed_at_ns = observed.nanos;
        let json = serde_json::to_string_pretty(&next)?;
        write_private_file(&Self::file_path(state_dir), &json)?;
        Ok(true)
    }
}

/// When a reachability probe started; orders concurrent writers of [`RemoteStatusCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProbeStamp {
    nanos: u64,
}

impl ProbeStamp {
    /// Stamps an observation starting now. Take it immediately before probing.
    #[must_use]
    pub fn now() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
        Self { nanos }
    }

    const fn unix_secs(self) -> u64 {
        self.nanos / 1_000_000_000
    }
}

/// Records that the control center was unreachable at `observed` while preserving any previously
/// known remote missing-secret entries.
pub fn record_remote_offline(state_dir: &Path, observed: ProbeStamp) {
    let _ =
        RemoteStatusCache::commit_observation(state_dir, observed, |previous| RemoteStatusCache {
            remote_reachable: false,
            ..previous
        });
}

/// Top-level JSON report emitted by `foldersync status --json` (and consumed by the shared tray).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FoldersyncStatusReport {
    pub local_host: String,
    pub remote_host: String,
    #[serde(default = "default_true")]
    pub remote_checked: bool,
    pub remote_reachable: bool,
    /// Why reachability could not be determined (for example the SSH executable is missing or
    /// the probe stalled). Set only when `remote_checked` is false because the probe failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_error: Option<String>,
    pub folders: Vec<FolderStatus>,
    /// Delivered host secrets missing per host (`host -> [MissingSecret]`).
    pub missing_delivered_secrets: BTreeMap<String, Vec<MissingSecret>>,
    /// Per-host errors encountered while checking delivered secrets.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub delivered_check_errors: BTreeMap<String, String>,
    /// Corrupted or unreadable accepted-manifest snapshot diagnostics.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub snapshot_errors: Vec<String>,
    /// Discovery failure when walking configured roots, even if cached folders are still usable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery_error: Option<String>,
}

const fn default_true() -> bool {
    true
}

/// Computes live status across all known folders and configured delivered secrets.
pub fn read_status(
    cfg: &Config,
    filter: &[String],
    local_only: bool,
) -> Result<FoldersyncStatusReport, SyncError> {
    let state_dir = cfg.resolved_state_dir();
    let cache_dir = cfg.resolved_cache_dir();
    let local_host = cfg.local_host_name.clone();
    let remote_host = cfg.remote_display_name();

    let transport = if local_only {
        None
    } else {
        RemoteTransport::from_config(cfg).ok()
    };
    let cached_remote = if local_only {
        RemoteStatusCache::load(&state_dir)
    } else {
        None
    };
    let probe_stamp = ProbeStamp::now();
    let probe = transport.as_ref().map(RemoteTransport::is_online);
    // A probe that could not run (missing SSH binary, stalled command) observed nothing: report
    // the error instead of recording the host as offline.
    let remote_error = match &probe {
        Some(Err(err)) => Some(err.detail()),
        _ => None,
    };
    let live_remote_checked = matches!(probe, Some(Ok(_)));
    let live_remote_reachable = matches!(probe, Some(Ok(true)));
    let remote_checked = if local_only {
        cached_remote.is_some()
    } else {
        live_remote_checked
    };
    let remote_reachable = if local_only {
        cached_remote.as_ref().is_some_and(|c| c.remote_reachable)
    } else {
        live_remote_reachable
    };

    let (accepted_all, damaged) = AcceptedManifest::load_all_lenient(&state_dir)?;
    let snapshot_errors: Vec<String> = damaged
        .into_iter()
        .map(|(p, msg)| format!("{}: {msg}", p.display()))
        .collect();

    let known_ids_by_path: HashMap<PathBuf, String> = accepted_all
        .iter()
        .map(|a| (a.path.clone(), a.folder_id.clone()))
        .collect();

    // Accepted manifests take precedence for enrolled folder roots so status always inspects
    // the exact roots sync operates on.
    let mut folder_map: BTreeMap<String, (PathBuf, String)> = BTreeMap::new();
    let mut accepted_by_id: HashMap<String, AcceptedManifest> = HashMap::new();
    for acc in accepted_all {
        folder_map.insert(
            acc.folder_id.clone(),
            (acc.path.clone(), acc.rel_home.clone()),
        );
        accepted_by_id.insert(acc.folder_id.clone(), acc);
    }
    // Skip walking all configured roots on `--local-only` (used by 60s tray polls); use accepted
    // snapshots + cached registry instead so periodic polls remain lightweight.
    let mut discovery_error = None;
    if !local_only && !cfg.roots.is_empty() {
        match discover_folders_with_known(&cfg.expanded_roots(), &known_ids_by_path) {
            Ok(discovered) => {
                for f in discovered {
                    folder_map.entry(f.id).or_insert((f.path, f.rel_home));
                }
            }
            // Keep using cached folders, but surface the failure so a malformed manifest is not
            // hidden behind an otherwise successful status run.
            Err(err) => discovery_error = Some(err.to_string()),
        }
    }
    if let Ok(reg) = Registry::load(&cache_dir) {
        for f in reg.folders {
            folder_map.entry(f.id).or_insert((f.path, f.rel_home));
        }
    }

    let filter_set: BTreeSet<&str> = filter.iter().map(String::as_str).collect();
    let mut folders = Vec::new();

    for (id, (path, rel_home)) in folder_map {
        if !filter_set.is_empty()
            && !filter_set.contains(id.as_str())
            && !filter_set.contains(path.to_string_lossy().as_ref())
        {
            continue;
        }
        let (persisted, state_load_error) = match FolderState::load(&state_dir, &id) {
            Ok(Some(s)) => (s, None),
            Ok(None) => (
                FolderState {
                    folder_id: id.clone(),
                    path: path.clone(),
                    rel_home: rel_home.clone(),
                    ..FolderState::default()
                },
                None,
            ),
            Err(err) => (
                FolderState {
                    folder_id: id.clone(),
                    path: path.clone(),
                    rel_home: rel_home.clone(),
                    outcome: SyncOutcome::Error,
                    ..FolderState::default()
                },
                Some(format!("damaged state file: {err}")),
            ),
        };
        let accepted = accepted_by_id.get(&id);
        let manifest_path = path.join(MANIFEST_FILE);
        let (_on_disk_manifest, manifest_error, manifest_changed) =
            match ValidatedManifest::load_file(&manifest_path) {
                Ok(disk) => {
                    let changed = accepted.is_some_and(|acc| acc.manifest_sha256 != disk.sha256);
                    (Some(disk), None, changed)
                }
                Err(err) => (None, Some(err.to_string()), accepted.is_some()),
            };

        // Never fall back to an unaccepted on-disk manifest when reporting secrets.
        let validated_for_secrets = accepted.and_then(|a| a.to_validated().ok());

        let mut missing_secrets: BTreeMap<String, Vec<MissingSecret>> = BTreeMap::new();
        let mut secret_check_errors: BTreeMap<String, String> = BTreeMap::new();
        if let Some(manifest) = &validated_for_secrets
            && !manifest.secrets.is_empty()
        {
            match list_local_files(&path) {
                Ok(local_files) => {
                    let missing_local =
                        missing_secrets_for_files(manifest, &local_files, &id, &local_host);
                    if !missing_local.is_empty() {
                        missing_secrets.insert(local_host.clone(), missing_local);
                    }
                }
                Err(err) => {
                    secret_check_errors.insert(local_host.clone(), err.detail());
                }
            }

            if live_remote_reachable && let Some(tr) = &transport {
                match tr.list_remote_files(&rel_home) {
                    Ok(remote_files) => {
                        let missing_remote =
                            missing_secrets_for_files(manifest, &remote_files, &id, &remote_host);
                        if !missing_remote.is_empty() {
                            missing_secrets.insert(remote_host.clone(), missing_remote);
                        }
                    }
                    Err(err) => {
                        secret_check_errors.insert(remote_host.clone(), err.detail());
                    }
                }
            } else if local_only && let Some(cache) = &cached_remote {
                if let Some(cached_missing) = cache.folder_missing_secrets.get(&id) {
                    let missing = still_configured_folder_secrets(manifest, &id, cached_missing);
                    if !missing.is_empty() {
                        missing_secrets.insert(remote_host.clone(), missing);
                    }
                }
                if let Some(cached_err) = cache.folder_check_errors.get(&id) {
                    secret_check_errors.insert(remote_host.clone(), cached_err.clone());
                }
            }
        }

        folders.push(FolderStatus {
            id,
            path,
            rel_home,
            enrolled: persisted.enrolled,
            accepted: accepted.is_some(),
            manifest_changed,
            manifest_error,
            last_sync_at: persisted.last_sync_at,
            outcome: persisted.outcome,
            last_transferred: persisted.last_transferred,
            last_skipped: persisted.last_skipped,
            last_failed: persisted.last_failed,
            conflicts: persisted.conflicts,
            mass_delete: persisted.mass_delete,
            unpushed_work: persisted.unpushed_work,
            consecutive_lock_skips: persisted.consecutive_lock_skips,
            held_items: persisted.held_items,
            missing_secrets,
            secret_check_errors,
            error: state_load_error.or(persisted.error),
        });
    }

    // Check delivered secret files per host (from config / inventory).
    let mut missing_delivered_secrets: BTreeMap<String, Vec<MissingSecret>> = BTreeMap::new();
    let mut delivered_check_errors: BTreeMap<String, String> = BTreeMap::new();
    let delivered_by_host = cfg.all_delivered_secrets()?;
    for (host, items) in delivered_by_host {
        match cfg.host_role(&host) {
            Some(HostRole::Local) => {
                let mut missing = Vec::new();
                for item in &items {
                    let target = expand_tilde(&item.path);
                    // Follow symlinks: a dangling delivered-secret link is missing, while a
                    // permission error stays a check failure rather than a missing credential.
                    match fs::metadata(&target) {
                        Ok(_) => {}
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                            missing.push(MissingSecret {
                                id: item.id.clone(),
                                host: host.clone(),
                                kind: MissingSecretKind::DeliveredFile,
                                folder: None,
                                expected_paths: vec![item.path.clone()],
                            });
                        }
                        Err(err) => {
                            delivered_check_errors.insert(host.clone(), err.to_string());
                        }
                    }
                }
                if !missing.is_empty() {
                    missing_delivered_secrets.insert(host, missing);
                }
            }
            Some(HostRole::Remote) => {
                if live_remote_reachable && let Some(tr) = &transport {
                    let paths: Vec<String> = items.iter().map(|i| i.path.clone()).collect();
                    match tr.check_remote_paths(&paths) {
                        Ok(exists_vec) => {
                            let missing: Vec<MissingSecret> = items
                                .into_iter()
                                .zip(exists_vec)
                                .filter_map(|(item, present)| {
                                    (!present).then(|| MissingSecret {
                                        id: item.id,
                                        host: host.clone(),
                                        kind: MissingSecretKind::DeliveredFile,
                                        folder: None,
                                        expected_paths: vec![item.path],
                                    })
                                })
                                .collect();
                            if !missing.is_empty() {
                                missing_delivered_secrets.insert(host, missing);
                            }
                        }
                        Err(err) => {
                            delivered_check_errors.insert(host, err.detail());
                        }
                    }
                } else if local_only && let Some(cache) = &cached_remote {
                    // Replay only warnings that still describe a configured credential; an item
                    // whose ID or path changed stays unchecked until the next live probe.
                    if let Some(cached_missing) = cache.delivered_missing_secrets.get(&host) {
                        let configured: HashSet<(&str, &str)> = items
                            .iter()
                            .map(|item| (item.id.as_str(), item.path.as_str()))
                            .collect();
                        let missing: Vec<MissingSecret> = cached_missing
                            .iter()
                            .filter(|secret| {
                                secret.expected_paths.iter().any(|path| {
                                    configured.contains(&(secret.id.as_str(), path.as_str()))
                                })
                            })
                            .cloned()
                            .collect();
                        if !missing.is_empty() {
                            missing_delivered_secrets.insert(host.clone(), missing);
                        }
                    }
                    if let Some(cached_err) = cache.delivered_check_errors.get(&host) {
                        delivered_check_errors.insert(host, cached_err.clone());
                    }
                }
            }
            None => {}
        }
    }

    if live_remote_checked && filter.is_empty() {
        if live_remote_reachable {
            // Build from the cache read under `.state.lock` so warnings preserved across a
            // failed check are never taken from a snapshot another writer has since replaced.
            let _ = RemoteStatusCache::commit_observation(&state_dir, probe_stamp, |previous| {
                reachable_remote_cache(
                    &previous,
                    cfg,
                    &remote_host,
                    &folders,
                    &missing_delivered_secrets,
                    &delivered_check_errors,
                )
            });
        } else {
            record_remote_offline(&state_dir, probe_stamp);
        }
    }

    Ok(FoldersyncStatusReport {
        local_host,
        remote_host,
        remote_checked,
        remote_reachable,
        remote_error,
        folders,
        missing_delivered_secrets,
        delivered_check_errors,
        snapshot_errors,
        discovery_error,
    })
}

/// Builds the remote status cache for a reachable probe from this run's results. Where a remote
/// check failed this run, the warnings `previous` recorded are kept rather than cleared.
fn reachable_remote_cache(
    previous: &RemoteStatusCache,
    cfg: &Config,
    remote_host: &str,
    folders: &[FolderStatus],
    missing_delivered_secrets: &BTreeMap<String, Vec<MissingSecret>>,
    delivered_check_errors: &BTreeMap<String, String>,
) -> RemoteStatusCache {
    let mut folder_missing_secrets = BTreeMap::new();
    let mut folder_check_errors = BTreeMap::new();
    for folder in folders {
        if let Some(err) = folder.secret_check_errors.get(remote_host) {
            if let Some(prev_list) = previous.folder_missing_secrets.get(&folder.id)
                && !prev_list.is_empty()
            {
                folder_missing_secrets.insert(folder.id.clone(), prev_list.clone());
            }
            folder_check_errors.insert(folder.id.clone(), err.clone());
        } else if let Some(list) = folder.missing_secrets.get(remote_host)
            && !list.is_empty()
        {
            folder_missing_secrets.insert(folder.id.clone(), list.clone());
        }
    }
    let mut delivered_missing = BTreeMap::new();
    let mut delivered_errors = BTreeMap::new();
    for (host, err) in delivered_check_errors {
        if cfg.host_role(host) == Some(HostRole::Remote) {
            if let Some(prev_list) = previous.delivered_missing_secrets.get(host)
                && !prev_list.is_empty()
            {
                delivered_missing.insert(host.clone(), prev_list.clone());
            }
            delivered_errors.insert(host.clone(), err.clone());
        }
    }
    for (host, list) in missing_delivered_secrets {
        if cfg.host_role(host) == Some(HostRole::Remote) && !delivered_errors.contains_key(host) {
            delivered_missing.insert(host.clone(), list.clone());
        }
    }
    RemoteStatusCache {
        remote_reachable: true,
        folder_missing_secrets,
        folder_check_errors,
        delivered_missing_secrets: delivered_missing,
        delivered_check_errors: delivered_errors,
        ..RemoteStatusCache::default()
    }
}

/// Keeps cached missing-secret warnings that still describe a rule of the accepted manifest; a
/// rule removed, renamed or re-pointed since the last live probe stays unchecked until the next.
fn still_configured_folder_secrets(
    manifest: &ValidatedManifest,
    folder_id: &str,
    cached: &[MissingSecret],
) -> Vec<MissingSecret> {
    cached
        .iter()
        .filter(|secret| {
            manifest.secrets.iter().any(|rule| {
                let current = folder_secret_warning(rule, folder_id, &secret.host);
                current.id == secret.id && current.expected_paths == secret.expected_paths
            })
        })
        .cloned()
        .collect()
}

fn folder_secret_warning(rule: &CompiledSecretRule, folder_id: &str, host: &str) -> MissingSecret {
    MissingSecret {
        id: rule.full_id(folder_id),
        host: host.to_owned(),
        kind: MissingSecretKind::FolderSecret,
        folder: Some(folder_id.to_owned()),
        expected_paths: rule.patterns.iter().map(|p| p.raw().to_owned()).collect(),
    }
}

/// Computes missing secret rules by owning-rule classification (`classify_secret`) so a file
/// owned by a more specific rule (e.g. `auth/microsoft/**`) never falsely satisfies a broader
/// rule (e.g. `auth/**`).
fn missing_secrets_for_files(
    manifest: &ValidatedManifest,
    files: &[String],
    folder_id: &str,
    host: &str,
) -> Vec<MissingSecret> {
    let present_rules: HashSet<&str> = files
        .iter()
        .filter_map(|f| manifest.classify_secret(f).ok().flatten())
        .map(|rule| rule.name.as_str())
        .collect();
    manifest
        .secrets
        .iter()
        .filter(|rule| !present_rules.contains(rule.name.as_str()))
        .map(|rule| folder_secret_warning(rule, folder_id, host))
        .collect()
}

/// Formats a human-readable status summary for terminal output.
///
/// Folder paths, manifest errors and remote check errors can carry text the control center
/// controls, so every returned line has terminal controls and line breaks escaped.
#[must_use]
pub fn format_status_lines(report: &FoldersyncStatusReport) -> Vec<String> {
    raw_status_lines(report)
        .iter()
        .map(|line| sanitize_line(line, false))
        .collect()
}

fn raw_status_lines(report: &FoldersyncStatusReport) -> Vec<String> {
    let mut lines = Vec::new();
    let reach = if let Some(err) = &report.remote_error {
        format!("check failed: {err}")
    } else if !report.remote_checked {
        "not checked".to_owned()
    } else if report.remote_reachable {
        "online".to_owned()
    } else {
        "offline".to_owned()
    };
    lines.push(format!(
        "Hosts: {} (local), {} ({reach})",
        report.local_host, report.remote_host
    ));
    for err in &report.snapshot_errors {
        lines.push(format!("  snapshot error: {err}"));
    }
    if let Some(err) = &report.discovery_error {
        lines.push(format!("  discovery error: {err}"));
    }
    if report.folders.is_empty() {
        lines.push("No folders discovered or enrolled.".to_owned());
    }
    for folder in &report.folders {
        let mut tags = Vec::new();
        if folder.enrolled {
            tags.push(format!("{:?}", folder.outcome).to_lowercase());
        } else {
            tags.push("not enrolled".to_owned());
        }
        if folder.manifest_changed {
            tags.push("manifest changed (unaccepted)".to_owned());
        }
        if let Some(merr) = &folder.manifest_error {
            tags.push(format!("manifest error: {merr}"));
        }
        if !folder.conflicts.is_empty() {
            tags.push(format!("{} conflict(s)", folder.conflicts.len()));
        }
        if let Some(md) = &folder.mass_delete {
            tags.push(format!(
                "mass-delete blocked ({}/{} on {})",
                md.delete_count, md.total_count, md.side
            ));
        }
        if !folder.held_items.is_empty() {
            tags.push(format!("{} held", folder.held_items.len()));
        }
        if folder.consecutive_lock_skips > 0 {
            tags.push(format!("{} lock skip(s)", folder.consecutive_lock_skips));
        }
        if !folder.unpushed_work.is_empty() {
            tags.push(format!("{} unpushed", folder.unpushed_work.len()));
        }
        if let Some(err) = &folder.error {
            tags.push(format!("error: {err}"));
        }
        lines.push(format!(
            "  {} ({}): {}",
            folder.id,
            folder.path.display(),
            tags.join(", ")
        ));
        for (host, missing) in &folder.missing_secrets {
            for sec in missing {
                lines.push(format!("    missing secret on {host}: {}", sec.id));
            }
        }
        for (host, err) in &folder.secret_check_errors {
            lines.push(format!("    secret check failed on {host}: {err}"));
        }
    }
    for (host, missing) in &report.missing_delivered_secrets {
        for sec in missing {
            lines.push(format!(
                "  missing delivered secret on {host}: {} ({})",
                sec.id,
                sec.expected_paths.join(", ")
            ));
        }
    }
    for (host, err) in &report.delivered_check_errors {
        lines.push(format!("  delivered secret check failed on {host}: {err}"));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DeliveredSecret;

    fn test_config(state_dir: &Path) -> Config {
        Config {
            local_host_name: "laptop".to_owned(),
            remote_host_name: Some("control-center".to_owned()),
            state_dir: Some(state_dir.to_path_buf()),
            cache_dir: Some(state_dir.join("cache")),
            ..Config::default()
        }
    }

    #[test]
    fn older_reachability_observation_never_overwrites_a_newer_one() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path();
        let older = ProbeStamp::now();
        let newer = ProbeStamp {
            nanos: older.nanos + 1,
        };

        // A sync probes later and records the host offline first ...
        record_remote_offline(state_dir, newer);
        // ... then a slower status run that probed earlier tries to record it online.
        let wrote =
            RemoteStatusCache::commit_observation(state_dir, older, |prev| RemoteStatusCache {
                remote_reachable: true,
                ..prev
            })
            .unwrap();
        assert!(!wrote);
        let cache = RemoteStatusCache::load(state_dir).unwrap();
        assert!(!cache.remote_reachable);
        assert_eq!(cache.observed_at_ns, newer.nanos);

        // A newer observation still replaces it.
        let newest = ProbeStamp {
            nanos: newer.nanos + 1,
        };
        assert!(
            RemoteStatusCache::commit_observation(state_dir, newest, |prev| {
                RemoteStatusCache {
                    remote_reachable: true,
                    ..prev
                }
            })
            .unwrap()
        );
        assert!(RemoteStatusCache::load(state_dir).unwrap().remote_reachable);
    }

    #[test]
    fn probe_launch_failure_is_reported_not_recorded_as_offline() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = Config {
            host: Some("control-center".to_owned()),
            ssh_command: tmp
                .path()
                .join("missing-ssh")
                .to_string_lossy()
                .into_owned(),
            state_dir: Some(tmp.path().join("state")),
            cache_dir: Some(tmp.path().join("cache")),
            ..Config::default()
        };
        let report = read_status(&cfg, &[], false).unwrap();
        assert!(!report.remote_checked);
        assert!(!report.remote_reachable);
        assert!(report.remote_error.is_some());
        assert!(RemoteStatusCache::load(&tmp.path().join("state")).is_none());
        assert!(format_status_lines(&report)[0].contains("check failed"));
    }

    #[test]
    fn status_lines_escape_untrusted_text() {
        let report = FoldersyncStatusReport {
            local_host: "laptop".to_owned(),
            remote_host: "control-center".to_owned(),
            remote_checked: true,
            remote_reachable: true,
            remote_error: None,
            folders: Vec::new(),
            missing_delivered_secrets: BTreeMap::new(),
            delivered_check_errors: BTreeMap::from([(
                "control-center".to_owned(),
                "bad\x1b[2J\nfake: ok".to_owned(),
            )]),
            snapshot_errors: vec!["snap\x07".to_owned()],
            discovery_error: Some("disc\u{202e}".to_owned()),
        };
        let lines = format_status_lines(&report);
        for line in &lines {
            assert!(
                !line.chars().any(|c| c.is_control() || c == '\u{202e}'),
                "unescaped control in {line:?}"
            );
        }
        assert!(
            lines
                .iter()
                .any(|l| l.contains("bad\\u001b[2J\\u000afake: ok"))
        );
    }

    #[test]
    fn missing_secrets_uses_owning_rule_not_any_matching_rule() {
        let toml = r#"
[[secret]]
name   = "generic"
paths  = ["auth/**"]
plugin = "report"

[[secret]]
name   = "microsoft"
paths  = ["auth/microsoft/**"]
plugin = "microsoft"
"#;
        let m = ValidatedManifest::parse_str(toml, Path::new(".sync.toml")).unwrap();
        // A lone file under `auth/microsoft/` is owned by `microsoft`, so `generic` is still missing.
        let files = vec!["auth/microsoft/token.json".to_owned()];
        let missing = missing_secrets_for_files(&m, &files, "app", "laptop");
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].id, "app/generic");
    }

    #[test]
    fn dangling_delivered_secret_symlink_reports_missing() {
        let tmp = tempfile::tempdir().unwrap();
        let link = tmp.path().join("dangling-token");
        std::os::unix::fs::symlink(tmp.path().join("missing-target"), &link).unwrap();

        let mut cfg = test_config(&tmp.path().join("state"));
        cfg.delivered_secrets.insert(
            "laptop".to_owned(),
            vec![DeliveredSecret {
                id: "github".to_owned(),
                path: link.to_string_lossy().into_owned(),
            }],
        );

        let report = read_status(&cfg, &[], true).unwrap();
        assert_eq!(report.missing_delivered_secrets["laptop"][0].id, "github");
        assert!(report.delivered_check_errors.is_empty());
    }

    #[test]
    fn cached_delivered_warnings_must_match_the_current_inventory_entry() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let current_path = tmp.path().join("new-token");
        let mut cfg = test_config(&state_dir);
        cfg.delivered_secrets.insert(
            "control-center".to_owned(),
            vec![DeliveredSecret {
                id: "github".to_owned(),
                path: current_path.to_string_lossy().into_owned(),
            }],
        );

        let cached = |path: &str| RemoteStatusCache {
            remote_reachable: true,
            delivered_missing_secrets: BTreeMap::from([(
                "control-center".to_owned(),
                vec![MissingSecret {
                    id: "github".to_owned(),
                    host: "control-center".to_owned(),
                    kind: MissingSecretKind::DeliveredFile,
                    folder: None,
                    expected_paths: vec![path.to_owned()],
                }],
            )]),
            ..RemoteStatusCache::default()
        };

        // A stale warning for a path that is no longer configured stays unreported.
        RemoteStatusCache::commit_observation(&state_dir, ProbeStamp::now(), |_| {
            cached("/old/token")
        })
        .unwrap();
        let report = read_status(&cfg, &[], true).unwrap();
        assert!(report.missing_delivered_secrets.is_empty());

        // The same warning is replayed while the configured path still matches.
        RemoteStatusCache::commit_observation(&state_dir, ProbeStamp::now(), |_| {
            cached(&current_path.to_string_lossy())
        })
        .unwrap();
        let report = read_status(&cfg, &[], true).unwrap();
        assert_eq!(
            report.missing_delivered_secrets["control-center"][0].id,
            "github"
        );
    }

    fn folder_warning(folder: &str, rule: &str, path: &str) -> MissingSecret {
        MissingSecret {
            id: format!("{folder}/{rule}"),
            host: "control-center".to_owned(),
            kind: MissingSecretKind::FolderSecret,
            folder: Some(folder.to_owned()),
            expected_paths: vec![path.to_owned()],
        }
    }

    fn folder_status(id: &str) -> FolderStatus {
        FolderStatus {
            id: id.to_owned(),
            path: PathBuf::from("/home/u").join(id),
            rel_home: id.to_owned(),
            enrolled: true,
            accepted: true,
            manifest_changed: false,
            manifest_error: None,
            last_sync_at: None,
            outcome: SyncOutcome::Ok,
            last_transferred: 0,
            last_skipped: 0,
            last_failed: 0,
            conflicts: Vec::new(),
            mass_delete: None,
            unpushed_work: Vec::new(),
            consecutive_lock_skips: 0,
            held_items: Vec::new(),
            missing_secrets: BTreeMap::new(),
            secret_check_errors: BTreeMap::new(),
            error: None,
        }
    }

    #[test]
    fn reachable_cache_keeps_previous_warnings_only_where_a_check_failed() {
        let cfg = test_config(Path::new("/unused"));
        let previous = RemoteStatusCache {
            folder_missing_secrets: BTreeMap::from([
                (
                    "failed".to_owned(),
                    vec![folder_warning("failed", "a", "a/**")],
                ),
                (
                    "checked".to_owned(),
                    vec![folder_warning("checked", "b", "b/**")],
                ),
            ]),
            ..RemoteStatusCache::default()
        };
        let mut failed = folder_status("failed");
        failed
            .secret_check_errors
            .insert("control-center".to_owned(), "listing failed".to_owned());
        let checked = folder_status("checked");

        let next = reachable_remote_cache(
            &previous,
            &cfg,
            "control-center",
            &[failed, checked],
            &BTreeMap::new(),
            &BTreeMap::new(),
        );
        assert!(next.remote_reachable);
        assert_eq!(
            next.folder_missing_secrets.keys().collect::<Vec<_>>(),
            ["failed"]
        );
        assert_eq!(next.folder_check_errors["failed"], "listing failed");
    }

    #[test]
    fn cached_folder_warnings_must_match_a_current_secret_rule() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let folder = tmp.path().join("app");
        fs::create_dir_all(&folder).unwrap();
        let manifest_path = folder.join(MANIFEST_FILE);
        fs::write(
            &manifest_path,
            "[[secret]]\nname = \"token\"\npaths = [\"auth/**\"]\nplugin = \"report\"\n",
        )
        .unwrap();
        let validated = ValidatedManifest::load_file(&manifest_path).unwrap();
        AcceptedManifest {
            folder_id: "app".to_owned(),
            path: folder.clone(),
            rel_home: "app".to_owned(),
            manifest_sha256: validated.sha256.clone(),
            accepted_at: 0,
            manifest: validated.raw,
        }
        .save(&state_dir)
        .unwrap();

        RemoteStatusCache::commit_observation(&state_dir, ProbeStamp::now(), |_| {
            RemoteStatusCache {
                remote_reachable: true,
                folder_missing_secrets: BTreeMap::from([(
                    "app".to_owned(),
                    vec![
                        folder_warning("app", "removed", "old/**"),
                        folder_warning("app", "token", "elsewhere/**"),
                        folder_warning("app", "token", "auth/**"),
                    ],
                )]),
                ..RemoteStatusCache::default()
            }
        })
        .unwrap();

        let report = read_status(&test_config(&state_dir), &[], true).unwrap();
        let remote = &report.folders[0].missing_secrets["control-center"];
        assert_eq!(remote, &vec![folder_warning("app", "token", "auth/**")]);
    }

    #[test]
    fn discovery_errors_are_reported_for_a_fresh_setup_with_a_malformed_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let roots = tmp.path().join("roots");
        let good = roots.join("good");
        let bad = roots.join("bad");
        fs::create_dir_all(&good).unwrap();
        fs::create_dir_all(&bad).unwrap();
        fs::write(good.join(MANIFEST_FILE), "exclude = []\n").unwrap();
        fs::write(bad.join(MANIFEST_FILE), "not = valid = toml\n").unwrap();

        let mut cfg = test_config(&tmp.path().join("state"));
        cfg.roots = vec![roots];

        let report = read_status(&cfg, &[], false).unwrap();
        let err = report
            .discovery_error
            .expect("discovery error must surface");
        assert!(err.contains(MANIFEST_FILE), "{err}");
    }
}
