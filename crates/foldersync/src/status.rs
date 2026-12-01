//! Per-folder persisted sync state and live per-folder / per-host status reporting
//! (including missing secrets without invoking any credential plugin).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use review_view::{ensure_private_dir, write_private_file};
use serde::{Deserialize, Serialize};

use crate::config::{Config, expand_tilde, folder_slug};
use crate::discovery::discover_folders;
use crate::error::SyncError;
use crate::manifest::{MANIFEST_FILE, ValidatedManifest};
use crate::registry::{AcceptedManifest, Registry};
use crate::ssh::{RemoteTransport, list_local_files};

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

/// An incoming file held for user review on the laptop (displayed and approved via the tray).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldItem {
    pub id: String,
    pub path: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staged_path: Option<PathBuf>,
    pub detected_at: u64,
}

/// Persisted state for one folder (`<state_dir>/folders/<slug>.json`).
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
        Self::dir(state_dir).join(format!("{}.json", folder_slug(folder_id)))
    }

    pub fn load(state_dir: &Path, folder_id: &str) -> Result<Option<Self>, SyncError> {
        let path = Self::file_path(state_dir, folder_id);
        if !path.exists() {
            return Ok(None);
        }
        let text = fs::read_to_string(&path)?;
        Ok(Some(serde_json::from_str(&text)?))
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
            || self.consecutive_lock_skips >= 6
            || self.missing_secrets.values().any(|v| !v.is_empty())
            || self.error.is_some()
            || self.outcome == SyncOutcome::Error
    }
}

/// Top-level JSON report emitted by `foldersync status --json` (and consumed by the shared tray).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FoldersyncStatusReport {
    pub local_host: String,
    pub remote_host: String,
    pub remote_reachable: bool,
    pub folders: Vec<FolderStatus>,
    /// Delivered host secrets missing per host (`host -> [MissingSecret]`).
    pub missing_delivered_secrets: BTreeMap<String, Vec<MissingSecret>>,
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
    let remote_reachable = transport.as_ref().is_some_and(RemoteTransport::is_online);

    // Gather folders from discovery (if roots configured), registry, and accepted manifests.
    let mut folder_map: BTreeMap<String, (PathBuf, String)> = BTreeMap::new();
    if !cfg.roots.is_empty()
        && let Ok(discovered) = discover_folders(&cfg.expanded_roots())
    {
        for f in discovered {
            folder_map.insert(f.id, (f.path, f.rel_home));
        }
    }
    if let Ok(reg) = Registry::load(&cache_dir) {
        for f in reg.folders {
            folder_map.entry(f.id).or_insert((f.path, f.rel_home));
        }
    }
    for acc in AcceptedManifest::load_all(&state_dir)? {
        folder_map
            .entry(acc.folder_id)
            .or_insert((acc.path, acc.rel_home));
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
        let persisted = FolderState::load(&state_dir, &id)?.unwrap_or_else(|| FolderState {
            folder_id: id.clone(),
            path: path.clone(),
            rel_home: rel_home.clone(),
            ..FolderState::default()
        });
        let accepted = AcceptedManifest::load(&state_dir, &id)?;
        let on_disk_manifest = ValidatedManifest::load_file(&path.join(MANIFEST_FILE)).ok();
        let manifest_changed = match (&accepted, &on_disk_manifest) {
            (Some(acc), Some(disk)) => acc.manifest_sha256 != disk.sha256,
            _ => false,
        };

        // Check missing folder [[secret]] files per host using the accepted manifest (or on-disk
        // manifest if not yet accepted).
        let validated_for_secrets = accepted
            .as_ref()
            .and_then(|a| a.to_validated().ok())
            .or(on_disk_manifest);

        let mut missing_secrets: BTreeMap<String, Vec<MissingSecret>> = BTreeMap::new();
        if let Some(manifest) = &validated_for_secrets
            && !manifest.secrets.is_empty()
        {
            let local_files = list_local_files(&path).unwrap_or_default();
            let mut missing_local = Vec::new();
            for rule in &manifest.secrets {
                if !local_files.iter().any(|f| rule.matches(f)) {
                    missing_local.push(MissingSecret {
                        id: rule.full_id(&id),
                        host: local_host.clone(),
                        kind: MissingSecretKind::FolderSecret,
                        folder: Some(id.clone()),
                        expected_paths: rule.patterns.iter().map(|p| p.raw().to_owned()).collect(),
                    });
                }
            }
            if !missing_local.is_empty() {
                missing_secrets.insert(local_host.clone(), missing_local);
            }

            if remote_reachable
                && let Some(tr) = &transport
                && let Ok(remote_files) = tr.list_remote_files(&rel_home)
            {
                let mut missing_remote = Vec::new();
                for rule in &manifest.secrets {
                    if !remote_files.iter().any(|f| rule.matches(f)) {
                        missing_remote.push(MissingSecret {
                            id: rule.full_id(&id),
                            host: remote_host.clone(),
                            kind: MissingSecretKind::FolderSecret,
                            folder: Some(id.clone()),
                            expected_paths: rule
                                .patterns
                                .iter()
                                .map(|p| p.raw().to_owned())
                                .collect(),
                        });
                    }
                }
                if !missing_remote.is_empty() {
                    missing_secrets.insert(remote_host.clone(), missing_remote);
                }
            }
        }

        folders.push(FolderStatus {
            id,
            path,
            rel_home,
            enrolled: persisted.enrolled || accepted.is_some(),
            accepted: accepted.is_some(),
            manifest_changed,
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
            error: persisted.error,
        });
    }

    // Check delivered secret files per host (from config / inventory).
    let mut missing_delivered_secrets: BTreeMap<String, Vec<MissingSecret>> = BTreeMap::new();
    let delivered_by_host = cfg.all_delivered_secrets()?;
    for (host, items) in delivered_by_host {
        if host == local_host || host == "laptop" {
            let mut missing = Vec::new();
            for item in items {
                let target = expand_tilde(&item.path);
                if !target.exists() {
                    missing.push(MissingSecret {
                        id: item.id,
                        host: host.clone(),
                        kind: MissingSecretKind::DeliveredFile,
                        folder: None,
                        expected_paths: vec![item.path],
                    });
                }
            }
            if !missing.is_empty() {
                missing_delivered_secrets.insert(host, missing);
            }
        } else if (host == remote_host || host == "control-center")
            && remote_reachable
            && let Some(tr) = &transport
        {
            let paths: Vec<String> = items.iter().map(|i| i.path.clone()).collect();
            if let Ok(exists_vec) = tr.check_remote_paths(&paths) {
                let mut missing = Vec::new();
                for (item, present) in items.into_iter().zip(exists_vec) {
                    if !present {
                        missing.push(MissingSecret {
                            id: item.id,
                            host: host.clone(),
                            kind: MissingSecretKind::DeliveredFile,
                            folder: None,
                            expected_paths: vec![item.path],
                        });
                    }
                }
                if !missing.is_empty() {
                    missing_delivered_secrets.insert(host, missing);
                }
            }
        }
    }

    Ok(FoldersyncStatusReport {
        local_host,
        remote_host,
        remote_reachable,
        folders,
        missing_delivered_secrets,
    })
}

/// Formats a human-readable status summary for terminal output.
#[must_use]
pub fn format_status_lines(report: &FoldersyncStatusReport) -> Vec<String> {
    let mut lines = Vec::new();
    let reach = if report.remote_reachable {
        "online"
    } else {
        "offline"
    };
    lines.push(format!(
        "Hosts: {} (local), {} ({reach})",
        report.local_host, report.remote_host
    ));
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
    lines
}
