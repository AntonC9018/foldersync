//! High-level `foldersync` operations: enroll, re-enroll, accept, single-process guarded sync,
//! discarded retention, mass-deletion guard, and sanitized review/approve helpers.

use std::collections::HashMap;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use review_view::{
    ensure_private_dir, format_diff_file, render_comment_header, review_file_prefix,
    runtime_review_dir, sanitize_line, sanitize_text, write_private_file,
};
use serde::Serialize;
use similar::TextDiff;
use tempfile::NamedTempFile;
use walkdir::WalkDir;

use crate::config::{Config, folder_slug, realpath_lossy, relative_to_home};
use crate::discovery::{
    DiscoveredFolder, discover_folders_with_known, find_nested_manifest, preferred_folder_id,
};
use crate::error::SyncError;
use crate::manifest::{MANIFEST_FILE, ValidatedManifest};
use crate::notify::{Urgency, notify_once_per_state};
use crate::registry::{AcceptedManifest, LenientManifestLoad, Registry, RegistryEntry, now_unix};
use crate::ssh::{RemoteTransport, list_local_files};
use crate::status::{ConflictRecord, FolderState, MassDeleteRecord, SyncOutcome};
use crate::unison::{self, ApplySummary, GuardedSyncResult, PlannedAction};

const SECONDS_PER_DAY: u64 = 86_400;

/// Options controlling a `foldersync sync` invocation.
#[derive(Debug, Clone, Default)]
pub struct SyncOptions {
    pub if_online: bool,
    pub allow_mass_delete: bool,
    pub no_notify: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct FolderSyncReport {
    pub folder_id: String,
    pub outcome: SyncOutcome,
    pub transferred: usize,
    pub skipped: usize,
    pub failed: usize,
    pub conflicts: Vec<ConflictRecord>,
    pub mass_delete: Option<MassDeleteRecord>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncRunReport {
    pub remote_online: bool,
    pub folders: Vec<FolderSyncReport>,
    pub notification_summary: Option<String>,
}

/// Validates a folder and prepares its `AcceptedManifest` snapshot without persisting it yet.
fn prepare_acceptance(cfg: &Config, folder_path: &Path) -> Result<AcceptedManifest, SyncError> {
    let canon = realpath_lossy(folder_path);
    let manifest_path = canon.join(MANIFEST_FILE);
    if !manifest_path.is_file() {
        return Err(SyncError::refused(format!(
            "no {MANIFEST_FILE} found in {}",
            canon.display()
        )));
    }
    if let Some(nested) = find_nested_manifest(&canon)? {
        return Err(SyncError::NestedManifest {
            outer: canon,
            inner: nested,
        });
    }
    let validated = ValidatedManifest::load_file(&manifest_path)?;
    let rel_home = relative_to_home(&canon)?;
    let folder_id = resolve_folder_id(cfg, &canon, &rel_home, &validated)?;

    Ok(AcceptedManifest {
        folder_id,
        path: canon,
        rel_home,
        manifest_sha256: validated.sha256,
        accepted_at: now_unix(),
        manifest: validated.raw,
    })
}

fn commit_acceptance(cfg: &Config, accepted: &AcceptedManifest) -> Result<(), SyncError> {
    accepted.save(&cfg.resolved_state_dir())?;
    let cache_dir = cfg.resolved_cache_dir();
    if let Ok(mut registry) = Registry::load(&cache_dir) {
        registry.upsert(RegistryEntry {
            id: accepted.folder_id.clone(),
            path: accepted.path.clone(),
            rel_home: accepted.rel_home.clone(),
        });
        if let Err(err) = registry.save(&cache_dir) {
            eprintln!("warning: manifest accepted, but failed to update cache registry: {err}");
        }
    }
    Ok(())
}

/// Records the laptop's current `.sync.toml` for `folder_path` as accepted.
pub fn accept_manifest(cfg: &Config, folder_path: &Path) -> Result<AcceptedManifest, SyncError> {
    let accepted = prepare_acceptance(cfg, folder_path)?;
    commit_acceptance(cfg, &accepted)?;
    Ok(accepted)
}

/// Enrolls or re-enrolls `folder_path` from the laptop, pushing the laptop's copy once onto
/// the control center and recording the manifest as accepted.
pub fn enroll_folder(
    cfg: &Config,
    folder_path: &Path,
    re_enroll: bool,
) -> Result<(AcceptedManifest, ApplySummary), SyncError> {
    let accepted = prepare_acceptance(cfg, folder_path)?;
    let state_dir = cfg.resolved_state_dir();
    let existing = FolderState::load(&state_dir, &accepted.folder_id)?;
    let was_enrolled = existing.as_ref().is_some_and(|s| s.enrolled);

    // Check enrollment eligibility BEFORE persisting the edited manifest.
    if !re_enroll && was_enrolled {
        return Err(SyncError::refused(format!(
            "folder '{}' is already enrolled (pass --re-enroll to replace the control center's copy)",
            accepted.folder_id
        )));
    }

    let validated = accepted.to_validated()?;
    let transport = RemoteTransport::from_config(cfg)?;
    if !transport.is_online()? {
        return Err(SyncError::HostOffline(cfg.remote_display_name()));
    }
    transport.ensure_remote_dir(&accepted.rel_home)?;

    let summary = unison::run_enroll(
        &cfg.unison_command,
        &accepted.path,
        &accepted.rel_home,
        &transport,
        &validated.unison_ignores_os(),
    )?;

    commit_acceptance(cfg, &accepted)?;

    // Keep an incomplete first enrollment retryable; preserve prior enrollment on failed re-enroll.
    let enrolled = if summary.failed == 0 {
        true
    } else {
        was_enrolled
    };
    FolderState {
        folder_id: accepted.folder_id.clone(),
        path: accepted.path.clone(),
        rel_home: accepted.rel_home.clone(),
        enrolled,
        last_sync_at: Some(now_unix()),
        outcome: if summary.failed > 0 {
            SyncOutcome::Error
        } else {
            SyncOutcome::Ok
        },
        last_transferred: summary.transferred,
        last_skipped: summary.skipped,
        last_failed: summary.failed,
        error: (summary.failed > 0).then(|| format!("{} transfer(s) failed", summary.failed)),
        ..FolderState::default()
    }
    .save(&state_dir)?;
    Ok((accepted, summary))
}

/// Runs bidirectional sync for selected folders (or all enrolled/accepted folders when empty).
pub fn sync_folders(
    cfg: &Config,
    selected: &[String],
    opts: &SyncOptions,
) -> Result<SyncRunReport, SyncError> {
    let state_dir = cfg.resolved_state_dir();
    let transport = RemoteTransport::from_config(cfg)?;
    if !transport.is_online()? {
        if opts.if_online {
            return Ok(SyncRunReport {
                remote_online: false,
                folders: Vec::new(),
                notification_summary: None,
            });
        }
        return Err(SyncError::HostOffline(cfg.remote_display_name()));
    }

    let (targets, damaged) = resolve_sync_targets(cfg, selected)?;
    let mut reports: Vec<FolderSyncReport> = targets
        .into_iter()
        .map(|acc| sync_one_folder(cfg, &state_dir, &transport, &acc, opts))
        .collect();
    if selected.is_empty() {
        for (path, err) in damaged {
            reports.push(FolderSyncReport {
                folder_id: path.display().to_string(),
                outcome: SyncOutcome::Error,
                transferred: 0,
                skipped: 0,
                failed: 0,
                conflicts: Vec::new(),
                mass_delete: None,
                error: Some(format!("damaged accepted manifest: {err}")),
            });
        }
    }

    let (summary, fingerprint, urgency) = build_sync_notification(&reports);
    if cfg.notify && !opts.no_notify {
        let _ = notify_once_per_state(&state_dir, summary.as_deref(), &fingerprint, urgency);
    }

    Ok(SyncRunReport {
        remote_online: true,
        folders: reports,
        notification_summary: summary,
    })
}

fn sync_one_folder(
    cfg: &Config,
    state_dir: &Path,
    transport: &RemoteTransport,
    accepted: &AcceptedManifest,
    opts: &SyncOptions,
) -> FolderSyncReport {
    let mut state = match FolderState::load(state_dir, &accepted.folder_id) {
        Ok(Some(s)) => s,
        Ok(None) => FolderState {
            folder_id: accepted.folder_id.clone(),
            ..FolderState::default()
        },
        Err(err) => {
            // Do NOT overwrite a damaged state file; report the error and skip this folder.
            return FolderSyncReport {
                folder_id: accepted.folder_id.clone(),
                outcome: SyncOutcome::Error,
                transferred: 0,
                skipped: 0,
                failed: 0,
                conflicts: Vec::new(),
                mass_delete: None,
                error: Some(format!(
                    "failed to load folder state (file preserved): {err}"
                )),
            };
        }
    };
    state.path.clone_from(&accepted.path);
    state.rel_home.clone_from(&accepted.rel_home);
    state.enrolled = true;

    if let Err(err) = sync_one_inner(cfg, state_dir, transport, accepted, &mut state, opts) {
        state.last_sync_at = Some(now_unix());
        state.outcome = match err {
            SyncError::MassDeleteBlocked { .. } => SyncOutcome::MassDeleteBlocked,
            _ => SyncOutcome::Error,
        };
        state.error = Some(err.detail());
    }

    if let Err(save_err) = state.save(state_dir) {
        state.outcome = SyncOutcome::Error;
        let msg = format!("transfer completed, but failed to save state: {save_err}");
        state.error = Some(match state.error.take() {
            Some(prev) => format!("{prev}; {msg}"),
            None => msg,
        });
    }

    FolderSyncReport {
        folder_id: accepted.folder_id.clone(),
        outcome: state.outcome,
        transferred: state.last_transferred,
        skipped: state.last_skipped,
        failed: state.last_failed,
        conflicts: state.conflicts,
        mass_delete: state.mass_delete,
        error: state.error,
    }
}

fn sync_one_inner(
    cfg: &Config,
    state_dir: &Path,
    transport: &RemoteTransport,
    accepted: &AcceptedManifest,
    state: &mut FolderState,
    opts: &SyncOptions,
) -> Result<(), SyncError> {
    let _ = prune_discarded(state_dir, &accepted.folder_id, cfg.discarded_retention_days)?;
    // Drop conflict records whose discarded copies were pruned or removed.
    state.conflicts.retain(|c| c.discarded_path.exists());

    let validated = accepted.to_validated()?;
    let ignores = validated.unison_ignores_os();
    let now = now_unix();

    let result = unison::sync_with_guard(
        &cfg.unison_command,
        &accepted.path,
        &accepted.rel_home,
        transport,
        &ignores,
        opts.allow_mass_delete,
        |actions| {
            if !opts.allow_mass_delete
                && let Some(md) = check_mass_deletions(
                    cfg,
                    &accepted.path,
                    &accepted.rel_home,
                    transport,
                    &validated,
                    actions,
                )?
            {
                state.mass_delete = Some(md.clone());
                return Err(SyncError::MassDeleteBlocked {
                    folder: accepted.folder_id.clone(),
                    side: md.side,
                    delete_count: md.delete_count,
                    total_count: md.total_count,
                });
            }

            let new_conflicts =
                save_conflict_copies(state_dir, &accepted.folder_id, &accepted.path, actions, now)?;
            if new_conflicts.is_empty() {
                state.conflicts.clear();
            } else {
                state.conflicts = new_conflicts;
                // Persist backup records immediately so even a mid-apply failure keeps them accessible.
                let _ = state.save(state_dir);
            }
            Ok(())
        },
    )?;

    match result {
        GuardedSyncResult::MissingArchive => Err(SyncError::refused(format!(
            "no unison archive for '{}' (run `foldersync enroll --re-enroll {}`)",
            accepted.folder_id,
            accepted.path.display()
        ))),
        GuardedSyncResult::UpToDate => {
            state.last_sync_at = Some(now);
            state.outcome = SyncOutcome::Ok;
            state.last_transferred = 0;
            state.last_skipped = 0;
            state.last_failed = 0;
            state.mass_delete = None;
            state.error = None;
            Ok(())
        }
        GuardedSyncResult::Applied(summary) => {
            state.last_sync_at = Some(now);
            state.last_transferred = summary.transferred;
            state.last_skipped = summary.skipped;
            state.last_failed = summary.failed;
            state.mass_delete = None;
            if summary.failed > 0 {
                state.outcome = SyncOutcome::Error;
                state.error = Some(format!("{} transfer(s) failed", summary.failed));
            } else {
                state.outcome = if state.conflicts.is_empty() {
                    SyncOutcome::Ok
                } else {
                    SyncOutcome::Conflicts
                };
                state.error = None;
            }
            Ok(())
        }
    }
}

fn check_mass_deletions(
    cfg: &Config,
    local_root: &Path,
    rel_home: &str,
    transport: &RemoteTransport,
    manifest: &ValidatedManifest,
    actions: &[PlannedAction],
) -> Result<Option<MassDeleteRecord>, SyncError> {
    let laptop_deletes: Vec<&str> = actions
        .iter()
        .filter(|a| a.deletes_on_laptop())
        .map(|a| a.path.as_str())
        .collect();
    if !laptop_deletes.is_empty() {
        let local_total = list_local_files(local_root)?
            .into_iter()
            .filter(|rel| !manifest.is_excluded_from_sync(rel))
            .count();
        if exceeds_mass_delete(
            laptop_deletes.len(),
            local_total,
            cfg.mass_delete_threshold_percent,
            cfg.mass_delete_min_files,
        ) {
            return Ok(Some(MassDeleteRecord {
                side: cfg.local_host_name.clone(),
                delete_count: laptop_deletes.len(),
                total_count: local_total,
                sample_paths: laptop_deletes
                    .into_iter()
                    .take(5)
                    .map(ToOwned::to_owned)
                    .collect(),
                at: now_unix(),
            }));
        }
    }

    let server_deletes: Vec<&str> = actions
        .iter()
        .filter(|a| a.deletes_on_server())
        .map(|a| a.path.as_str())
        .collect();
    if !server_deletes.is_empty() {
        let remote_total = transport
            .list_remote_files(rel_home)?
            .into_iter()
            .filter(|rel| !manifest.is_excluded_from_sync(rel))
            .count();
        if exceeds_mass_delete(
            server_deletes.len(),
            remote_total,
            cfg.mass_delete_threshold_percent,
            cfg.mass_delete_min_files,
        ) {
            return Ok(Some(MassDeleteRecord {
                side: cfg.remote_display_name(),
                delete_count: server_deletes.len(),
                total_count: remote_total,
                sample_paths: server_deletes
                    .into_iter()
                    .take(5)
                    .map(ToOwned::to_owned)
                    .collect(),
                at: now_unix(),
            }));
        }
    }
    Ok(None)
}

const fn exceeds_mass_delete(deletes: usize, total: usize, pct: u8, min_files: usize) -> bool {
    if deletes == 0 || total == 0 {
        return false;
    }
    if total >= 3 && deletes >= total {
        return true;
    }
    total >= min_files && deletes.saturating_mul(100) >= total.saturating_mul(pct as usize)
}

fn save_conflict_copies(
    state_dir: &Path,
    folder_id: &str,
    local_root: &Path,
    actions: &[PlannedAction],
    timestamp: u64,
) -> Result<Vec<ConflictRecord>, SyncError> {
    let losing: Vec<&PlannedAction> = actions
        .iter()
        .filter(|a| a.laptop_loses_conflict())
        .collect();
    if losing.is_empty() {
        return Ok(Vec::new());
    }
    let discarded_root = state_dir
        .join("discarded")
        .join(folder_slug(folder_id))
        .join(timestamp.to_string());
    ensure_private_dir(state_dir)?;
    ensure_private_dir(&discarded_root)?;

    let mut records = Vec::new();
    for action in losing {
        let rel = validate_relative_path(&action.path)?;
        let src = local_root.join(&rel);
        if fs::symlink_metadata(&src).is_err() {
            continue;
        }
        let dst = discarded_root.join(&rel);
        copy_entry_atomic(&src, &dst)?;
        records.push(ConflictRecord {
            path: action.path.clone(),
            discarded_path: dst,
            at: timestamp,
        });
    }
    Ok(records)
}

/// Copies a file, symlink, or directory tree using atomic rename at leaf destinations so a
/// destination symlink can never redirect writes outside the target directory.
fn copy_entry_atomic(src: &Path, dst: &Path) -> Result<(), SyncError> {
    let meta = fs::symlink_metadata(src)?;
    if meta.is_dir() && !meta.file_type().is_symlink() {
        for entry in WalkDir::new(src).follow_links(false) {
            let entry = entry.map_err(|e| SyncError::Io(std::io::Error::other(e)))?;
            let rel = entry
                .path()
                .strip_prefix(src)
                .unwrap_or_else(|_| Path::new(""));
            let target = dst.join(rel);
            if entry.file_type().is_dir() && !entry.file_type().is_symlink() {
                fs::create_dir_all(&target)?;
            } else {
                copy_leaf_atomic(entry.path(), &target)?;
            }
        }
    } else {
        copy_leaf_atomic(src, dst)?;
    }
    Ok(())
}

fn copy_leaf_atomic(src: &Path, dst: &Path) -> Result<(), SyncError> {
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        let _ = fs::remove_file(dst);
        std::os::unix::fs::symlink(fs::read_link(src)?, dst)?;
    } else {
        let bytes = fs::read(src)?;
        let mut temp = NamedTempFile::new_in(parent)?;
        let mode = (meta.permissions().mode() & 0o777).max(0o600);
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(mode))?;
        temp.write_all(&bytes)?;
        // Atomic rename replaces `dst` itself (even if `dst` is a symlink) without following it.
        temp.persist(dst).map_err(|e| SyncError::Io(e.error))?;
    }
    Ok(())
}

/// Removes `<state_dir>/discarded/<slug>/<timestamp>` directories older than `retention_days`.
pub fn prune_discarded(
    state_dir: &Path,
    folder_id: &str,
    retention_days: u64,
) -> Result<usize, SyncError> {
    let dir = state_dir.join("discarded").join(folder_slug(folder_id));
    if !dir.is_dir() {
        return Ok(0);
    }
    let cutoff = now_unix().saturating_sub(retention_days.saturating_mul(SECONDS_PER_DAY));
    let mut removed = 0;
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        if entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u64>().ok())
            .is_some_and(|ts| ts < cutoff)
        {
            let p = entry.path();
            if p.is_dir() {
                fs::remove_dir_all(&p)?;
            } else {
                fs::remove_file(&p)?;
            }
            removed += 1;
        }
    }
    Ok(removed)
}

fn build_sync_notification(reports: &[FolderSyncReport]) -> (Option<String>, String, Urgency) {
    let mut parts = Vec::new();
    let mut fp_parts = Vec::new();
    let mut critical = false;

    for r in reports {
        if let Some(md) = &r.mass_delete {
            critical = true;
            parts.push(format!(
                "{}: stopped (would delete {}/{} files on {})",
                r.folder_id, md.delete_count, md.total_count, md.side
            ));
            fp_parts.push(format!(
                "md:{}:{}:{}:{}",
                r.folder_id, md.side, md.delete_count, md.total_count
            ));
        } else if !r.conflicts.is_empty() {
            parts.push(format!(
                "{}: {} conflict(s) (laptop version saved to discarded/)",
                r.folder_id,
                r.conflicts.len()
            ));
            let paths: Vec<&str> = r.conflicts.iter().map(|c| c.path.as_str()).collect();
            fp_parts.push(format!("conf:{}:{}", r.folder_id, paths.join(",")));
        } else if let Some(err) = &r.error {
            parts.push(format!("{}: sync error ({err})", r.folder_id));
            fp_parts.push(format!("err:{}:{err}", r.folder_id));
        }
    }
    if parts.is_empty() {
        (None, String::new(), Urgency::Info)
    } else {
        (
            Some(parts.join("; ")),
            fp_parts.join("|"),
            if critical {
                Urgency::Critical
            } else {
                Urgency::Warning
            },
        )
    }
}

/// Writes a sanitized unified `.diff` comparing a discarded laptop copy against the current file.
pub fn write_discarded_diff(
    cfg: &Config,
    folder_id: &str,
    rel_path: &str,
) -> Result<PathBuf, SyncError> {
    let state = load_folder_state(cfg, folder_id)?;
    let conflict = state
        .conflicts
        .iter()
        .find(|c| c.path == rel_path)
        .ok_or_else(|| {
            SyncError::refused(format!(
                "no recorded conflict for '{rel_path}' in folder '{folder_id}'"
            ))
        })?;
    let current_path = state.path.join(validate_relative_path(rel_path)?);
    write_unified_review_diff(
        &current_path,
        "conflict",
        &conflict.at.to_string(),
        &[
            format!(
                "foldersync conflict in {}: {}",
                sanitize_line(folder_id, false),
                sanitize_line(rel_path, false)
            ),
            format!(
                "--- laptop (discarded: {})",
                sanitize_line(&conflict.discarded_path.display().to_string(), false)
            ),
            format!(
                "+++ current (from {})",
                sanitize_line(&cfg.remote_display_name(), false)
            ),
        ],
        &read_preview_text(&conflict.discarded_path),
        &read_preview_text(&current_path),
        rel_path,
    )
}

/// Writes a sanitized unified `.diff` for a held incoming item.
pub fn write_held_diff(cfg: &Config, folder_id: &str, item_id: &str) -> Result<PathBuf, SyncError> {
    let state = load_folder_state(cfg, folder_id)?;
    let item = state
        .held_items
        .iter()
        .find(|h| h.id == item_id || h.path == item_id)
        .ok_or_else(|| {
            SyncError::refused(format!("no held item '{item_id}' in folder '{folder_id}'"))
        })?;
    let current_path = state.path.join(validate_relative_path(&item.path)?);
    let incoming = item.staged_path.as_deref().map_or_else(
        || "(staged incoming file unavailable)\n".to_owned(),
        read_preview_text,
    );
    write_unified_review_diff(
        &current_path,
        "held",
        &item.id,
        &[
            format!(
                "foldersync held incoming file in {}: {}",
                sanitize_line(folder_id, false),
                sanitize_line(&item.path, false)
            ),
            format!("Reason: {}", sanitize_line(&item.reason, false)),
        ],
        &read_preview_text(&current_path),
        &incoming,
        &item.path,
    )
}

/// Approves a held incoming item in one click: validates staged manifest if applicable, atomically
/// promotes the staged file without following destination symlinks, commits updated state, and
/// only then removes the staging source.
pub fn approve_held_item(cfg: &Config, folder_id: &str, item_id: &str) -> Result<(), SyncError> {
    let state_dir = cfg.resolved_state_dir();
    let mut state = load_folder_state(cfg, folder_id)?;
    let idx = state
        .held_items
        .iter()
        .position(|h| h.id == item_id || h.path == item_id)
        .ok_or_else(|| {
            SyncError::refused(format!("no held item '{item_id}' in folder '{folder_id}'"))
        })?;
    let item = state.held_items[idx].clone();

    let Some(staged) = &item.staged_path else {
        return Err(SyncError::refused(format!(
            "held item '{}' has no staged file to promote",
            item.id
        )));
    };
    if fs::symlink_metadata(staged).is_err() {
        return Err(SyncError::refused(format!(
            "staged file for held item '{}' is missing or unreadable: {}",
            item.id,
            staged.display()
        )));
    }

    // Validate a staged `.sync.toml` BEFORE replacing the destination file on disk.
    if item.path == MANIFEST_FILE {
        let _ = ValidatedManifest::load_file(staged)?;
    }

    let dst = state.path.join(validate_relative_path(&item.path)?);
    copy_entry_atomic(staged, &dst)?;

    if item.path == MANIFEST_FILE {
        let _ = accept_manifest(cfg, &state.path)?;
    }

    state.held_items.remove(idx);
    state.save(&state_dir)?;

    // Only remove the staging source AFTER state is committed so failed writes remain retryable.
    let _ = if staged.is_dir() {
        fs::remove_dir_all(staged)
    } else {
        fs::remove_file(staged)
    };
    Ok(())
}

fn load_folder_state(cfg: &Config, folder_id: &str) -> Result<FolderState, SyncError> {
    FolderState::load(&cfg.resolved_state_dir(), folder_id)?
        .ok_or_else(|| SyncError::refused(format!("no sync state found for folder '{folder_id}'")))
}

fn write_unified_review_diff(
    target_path: &Path,
    stem: &str,
    suffix: &str,
    header_lines: &[String],
    old_text: &str,
    new_text: &str,
    rel_path: &str,
) -> Result<PathBuf, SyncError> {
    let header = render_comment_header(header_lines);
    let body = TextDiff::from_lines(old_text, new_text)
        .unified_diff()
        .header(&format!("a/{rel_path}"), &format!("b/{rel_path}"))
        .to_string();
    let full = format_diff_file(&header, &sanitize_text(&body), None);
    let dir = runtime_review_dir("foldersync")?;
    let diff_path = dir.join(format!(
        "{}.diff",
        review_file_prefix(target_path, stem, suffix)
    ));
    write_private_file(&diff_path, &full)?;
    Ok(diff_path)
}

fn read_preview_text(path: &Path) -> String {
    match fs::read(path) {
        Ok(bytes) if bytes.contains(&0) => format!("(binary file, {} bytes)\n", bytes.len()),
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(_) => "(absent)\n".to_owned(),
    }
}

fn resolve_sync_targets(
    cfg: &Config,
    selected: &[String],
) -> Result<LenientManifestLoad, SyncError> {
    let (all, damaged) = AcceptedManifest::load_all_lenient(&cfg.resolved_state_dir())?;
    if selected.is_empty() {
        return Ok((all, damaged));
    }
    let chosen = selected
        .iter()
        .map(|query| {
            let canon = realpath_lossy(Path::new(query));
            all.iter()
                .find(|a| a.folder_id == *query || a.path == canon)
                .cloned()
                .ok_or_else(|| {
                    SyncError::refused(format!(
                        "'{query}' is not an enrolled folder (run `foldersync enroll {query}`)"
                    ))
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((chosen, damaged))
}

/// Resolves folder ID using the same identity policy as discovery:
/// 1. Preserve an existing accepted ID for this exact canonical path (unless manifest explicitly renamed it).
/// 2. Use preferred ID (`name`, `group.name`, or basename) if unused by any other folder.
/// 3. Fall back to `rel_home` on collision.
fn resolve_folder_id(
    cfg: &Config,
    canon_path: &Path,
    rel_home: &str,
    manifest: &ValidatedManifest,
) -> Result<String, SyncError> {
    let (accepted_all, _) = AcceptedManifest::load_all_lenient(&cfg.resolved_state_dir())?;
    let explicit_name = manifest
        .raw
        .name
        .as_deref()
        .or_else(|| manifest.raw.group.as_ref().map(|g| g.name.as_str()));

    if explicit_name.is_none()
        && let Some(existing) = accepted_all.iter().find(|a| a.path == canon_path)
    {
        return Ok(existing.folder_id.clone());
    }

    let preferred = preferred_folder_id(canon_path, rel_home, manifest);
    let mut collides = accepted_all
        .iter()
        .any(|a| a.folder_id == preferred && a.path != canon_path);
    if !collides && let Ok(reg) = Registry::load(&cfg.resolved_cache_dir()) {
        collides = reg
            .folders
            .iter()
            .any(|f| f.id == preferred && f.path != canon_path);
    }
    if !collides
        && !cfg.roots.is_empty()
        && let Ok(discovered) = discover_folders_with_known(&cfg.expanded_roots(), &HashMap::new())
    {
        collides = discovered.iter().any(|f| {
            f.path != canon_path
                && (f.id == preferred
                    || preferred_folder_id(&f.path, &f.rel_home, &f.manifest) == preferred)
        });
    }
    Ok(if collides {
        rel_home.to_owned()
    } else {
        preferred
    })
}

pub fn discover_and_update_registry(cfg: &Config) -> Result<Vec<DiscoveredFolder>, SyncError> {
    let (accepted_all, _) = AcceptedManifest::load_all_lenient(&cfg.resolved_state_dir())?;
    let known: HashMap<PathBuf, String> = accepted_all
        .into_iter()
        .map(|a| (a.path, a.folder_id))
        .collect();
    let folders = discover_folders_with_known(&cfg.expanded_roots(), &known)?;
    Registry::from_discovered(&folders).save(&cfg.resolved_cache_dir())?;
    Ok(folders)
}

fn validate_relative_path(raw: &str) -> Result<PathBuf, SyncError> {
    let path = Path::new(raw);
    if raw.is_empty()
        || path.is_absolute()
        || !path.components().all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(SyncError::refused(format!("invalid relative path '{raw}'")));
    }
    Ok(path.to_path_buf())
}
