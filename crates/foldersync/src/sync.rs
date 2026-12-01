//! High-level `foldersync` operations: enroll, re-enroll, accept, sync, discarded retention,
//! mass-deletion guard, and sanitized review/approve helpers.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use review_view::{
    ensure_private_dir, format_diff_file, render_comment_header, review_file_prefix,
    runtime_review_dir, sanitize_line, sanitize_text, write_private_file,
};
use serde::Serialize;

use crate::config::{Config, folder_slug, realpath_lossy, relative_to_home};
use crate::discovery::{discover_folders, find_nested_manifest};
use crate::error::SyncError;
use crate::manifest::{MANIFEST_FILE, ValidatedManifest};
use crate::notify::{Urgency, notify_once_per_state};
use crate::registry::{AcceptedManifest, Registry, RegistryEntry, now_unix};
use crate::ssh::{RemoteTransport, list_local_files};
use crate::status::{ConflictRecord, FolderState, MassDeleteRecord, SyncOutcome};
use crate::unison::{self, ApplySummary, PlanResult, PlannedAction};

const SECONDS_PER_DAY: u64 = 86_400;

/// Options controlling a `foldersync sync` invocation.
#[derive(Debug, Clone, Default)]
pub struct SyncOptions {
    /// Quietly exit without error or notification if the control center is offline.
    pub if_online: bool,
    /// Override the mass-deletion safety guard for this run.
    pub allow_mass_delete: bool,
    /// Suppress desktop notifications (useful in tests or scripts).
    pub no_notify: bool,
}

/// Result of syncing one folder.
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

/// Overall result of a `foldersync sync` run.
#[derive(Debug, Clone, Serialize)]
pub struct SyncRunReport {
    pub remote_online: bool,
    pub folders: Vec<FolderSyncReport>,
    pub notification_summary: Option<String>,
}

/// Records the laptop's current `.sync.toml` for `folder_path` as accepted.
pub fn accept_manifest(cfg: &Config, folder_path: &Path) -> Result<AcceptedManifest, SyncError> {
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
    let folder_id = resolve_folder_id(&canon, &rel_home, &validated, &cfg.resolved_cache_dir())?;

    let accepted = AcceptedManifest {
        folder_id: folder_id.clone(),
        path: canon.clone(),
        rel_home: rel_home.clone(),
        manifest_sha256: validated.sha256,
        accepted_at: now_unix(),
        manifest: validated.raw,
    };
    accepted.save(&cfg.resolved_state_dir())?;

    let cache_dir = cfg.resolved_cache_dir();
    let mut registry = Registry::load(&cache_dir)?;
    registry.upsert(RegistryEntry {
        id: folder_id,
        path: canon,
        rel_home,
    });
    registry.save(&cache_dir)?;
    Ok(accepted)
}

/// Enrolls or re-enrolls `folder_path` from the laptop, pushing the laptop's copy once onto
/// the control center and recording the manifest as accepted.
pub fn enroll_folder(
    cfg: &Config,
    folder_path: &Path,
    re_enroll: bool,
) -> Result<(AcceptedManifest, ApplySummary), SyncError> {
    let accepted = accept_manifest(cfg, folder_path)?;
    let state_dir = cfg.resolved_state_dir();
    if !re_enroll
        && let Some(existing) = FolderState::load(&state_dir, &accepted.folder_id)?
        && existing.enrolled
    {
        return Err(SyncError::refused(format!(
            "folder '{}' is already enrolled (pass --re-enroll to replace the control center's copy)",
            accepted.folder_id
        )));
    }

    let validated = accepted.to_validated()?;
    let transport = RemoteTransport::from_config(cfg)?;
    if !transport.is_online() {
        return Err(SyncError::HostOffline(cfg.remote_display_name()));
    }
    transport.ensure_remote_dir(&accepted.rel_home)?;

    let ignores = validated.unison_ignores();
    let summary = unison::run_enroll(
        &cfg.unison_command,
        &accepted.path,
        &accepted.rel_home,
        &transport,
        &ignores,
    )?;

    let state = FolderState {
        folder_id: accepted.folder_id.clone(),
        path: accepted.path.clone(),
        rel_home: accepted.rel_home.clone(),
        enrolled: true,
        last_sync_at: Some(now_unix()),
        outcome: if summary.failed > 0 {
            SyncOutcome::Error
        } else {
            SyncOutcome::Ok
        },
        last_transferred: summary.transferred,
        last_skipped: summary.skipped,
        last_failed: summary.failed,
        conflicts: Vec::new(),
        mass_delete: None,
        unpushed_work: Vec::new(),
        consecutive_lock_skips: 0,
        held_items: Vec::new(),
        error: (summary.failed > 0).then(|| format!("{} transfer(s) failed", summary.failed)),
    };
    state.save(&state_dir)?;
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
    if !transport.is_online() {
        if opts.if_online {
            return Ok(SyncRunReport {
                remote_online: false,
                folders: Vec::new(),
                notification_summary: None,
            });
        }
        return Err(SyncError::HostOffline(cfg.remote_display_name()));
    }

    let targets = resolve_sync_targets(cfg, selected)?;
    let mut reports = Vec::with_capacity(targets.len());

    for acc in targets {
        let report = sync_one_folder(cfg, &state_dir, &transport, &acc, opts);
        reports.push(report);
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
    let mut state = FolderState::load(state_dir, &accepted.folder_id)
        .ok()
        .flatten()
        .unwrap_or_else(|| FolderState {
            folder_id: accepted.folder_id.clone(),
            path: accepted.path.clone(),
            rel_home: accepted.rel_home.clone(),
            enrolled: true,
            ..FolderState::default()
        });
    state.path.clone_from(&accepted.path);
    state.rel_home.clone_from(&accepted.rel_home);
    state.enrolled = true;

    let result = sync_one_inner(cfg, state_dir, transport, accepted, &mut state, opts);
    if let Err(err) = result {
        state.last_sync_at = Some(now_unix());
        state.outcome = match err {
            SyncError::MassDeleteBlocked { .. } => SyncOutcome::MassDeleteBlocked,
            _ => SyncOutcome::Error,
        };
        state.error = Some(err.detail());
    }
    let _ = state.save(state_dir);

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
    // Prune expired discarded conflict copies (older than retention days, default 30).
    prune_discarded(state_dir, &accepted.folder_id, cfg.discarded_retention_days)?;

    // Always use the laptop-accepted manifest's excludes + secrets so an unaccepted remote edit
    // can never narrow secret protection before review.
    let validated = accepted.to_validated()?;
    let ignores = validated.unison_ignores();

    let plan = unison::plan_sync(
        &cfg.unison_command,
        &accepted.path,
        &accepted.rel_home,
        transport,
        &ignores,
    )?;

    match plan {
        PlanResult::MissingArchive => {
            return Err(SyncError::refused(format!(
                "no unison archive for '{}' (run `foldersync enroll --re-enroll {}`)",
                accepted.folder_id,
                accepted.path.display()
            )));
        }
        PlanResult::UpToDate => {
            state.last_sync_at = Some(now_unix());
            state.outcome = SyncOutcome::Ok;
            state.last_transferred = 0;
            state.last_skipped = 0;
            state.last_failed = 0;
            state.mass_delete = None;
            state.error = None;
            return Ok(());
        }
        PlanResult::Actions(actions) => {
            // Check mass-deletion guard BEFORE propagating.
            if !opts.allow_mass_delete
                && let Some(md) = check_mass_deletions(cfg, &accepted.path, &validated, &actions)?
            {
                state.mass_delete = Some(md.clone());
                return Err(SyncError::MassDeleteBlocked {
                    folder: accepted.folder_id.clone(),
                    side: md.side,
                    delete_count: md.delete_count,
                    total_count: md.total_count,
                });
            }

            // Preserve the laptop's losing version of every conflicting file in discarded/
            // BEFORE Unison overwrites it.
            let now = now_unix();
            let conflicts = save_conflict_copies(
                state_dir,
                &accepted.folder_id,
                &accepted.path,
                &actions,
                now,
            )?;

            let summary = unison::apply_sync(
                &cfg.unison_command,
                &accepted.path,
                &accepted.rel_home,
                transport,
                &ignores,
                opts.allow_mass_delete,
            )?;

            state.last_sync_at = Some(now);
            state.last_transferred = summary.transferred;
            state.last_skipped = summary.skipped;
            state.last_failed = summary.failed;
            state.mass_delete = None;
            state.conflicts = conflicts;
            if summary.failed > 0 {
                state.outcome = SyncOutcome::Error;
                state.error = Some(format!("{} transfer(s) failed", summary.failed));
            } else if !state.conflicts.is_empty() {
                state.outcome = SyncOutcome::Conflicts;
                state.error = None;
            } else {
                state.outcome = SyncOutcome::Ok;
                state.error = None;
            }
        }
    }
    Ok(())
}

fn check_mass_deletions(
    cfg: &Config,
    local_root: &Path,
    manifest: &ValidatedManifest,
    actions: &[PlannedAction],
) -> Result<Option<MassDeleteRecord>, SyncError> {
    let local_files: Vec<String> = list_local_files(local_root)?
        .into_iter()
        .filter(|rel| !manifest.is_excluded_from_sync(rel))
        .collect();
    let local_total = local_files.len();

    let laptop_deletes: Vec<&str> = actions
        .iter()
        .filter(|a| a.deletes_on_laptop())
        .map(|a| a.path.as_str())
        .collect();
    if exceeds_mass_delete_threshold(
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

    let server_deletes: Vec<&str> = actions
        .iter()
        .filter(|a| a.deletes_on_server())
        .map(|a| a.path.as_str())
        .collect();
    let laptop_creates = actions.iter().filter(|a| a.creates_on_server()).count();
    let estimated_server_total = local_total
        .saturating_sub(laptop_creates)
        .saturating_add(server_deletes.len());
    if exceeds_mass_delete_threshold(
        server_deletes.len(),
        estimated_server_total,
        cfg.mass_delete_threshold_percent,
        cfg.mass_delete_min_files,
    ) {
        return Ok(Some(MassDeleteRecord {
            side: cfg.remote_display_name(),
            delete_count: server_deletes.len(),
            total_count: estimated_server_total,
            sample_paths: server_deletes
                .into_iter()
                .take(5)
                .map(ToOwned::to_owned)
                .collect(),
            at: now_unix(),
        }));
    }

    Ok(None)
}

fn exceeds_mass_delete_threshold(
    delete_count: usize,
    total_count: usize,
    threshold_percent: u8,
    min_files: usize,
) -> bool {
    if delete_count == 0 || total_count == 0 {
        return false;
    }
    // Block complete wipe of >=3 files even if min_files is higher.
    if total_count >= 3 && delete_count >= total_count {
        return true;
    }
    if total_count < min_files {
        return false;
    }
    delete_count.saturating_mul(100) >= total_count.saturating_mul(usize::from(threshold_percent))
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
    ensure_private_dir(&state_dir.join("discarded"))?;
    ensure_private_dir(&state_dir.join("discarded").join(folder_slug(folder_id)))?;
    ensure_private_dir(&discarded_root)?;

    let mut records = Vec::new();
    for action in losing {
        let rel = validate_relative_path(&action.path)?;
        let src = local_root.join(&rel);
        if !src.exists() && fs::symlink_metadata(&src).is_err() {
            continue;
        }
        let dst = discarded_root.join(&rel);
        copy_entry_preserving(&src, &dst)?;
        records.push(ConflictRecord {
            path: action.path.clone(),
            discarded_path: dst,
            at: timestamp,
        });
    }
    Ok(records)
}

fn copy_entry_preserving(src: &Path, dst: &Path) -> Result<(), SyncError> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        let target = fs::read_link(src)?;
        if dst.exists() || fs::symlink_metadata(dst).is_ok() {
            let _ = fs::remove_file(dst);
        }
        std::os::unix::fs::symlink(target, dst)?;
    } else if meta.is_dir() {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            copy_entry_preserving(&entry.path(), &dst.join(entry.file_name()))?;
        }
    } else {
        fs::copy(src, dst)?;
        let mode = meta.permissions().mode() & 0o700;
        let _ = fs::set_permissions(dst, fs::Permissions::from_mode(mode.max(0o600)));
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
        let path = entry.path();
        let Some(ts) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u64>().ok())
        else {
            continue;
        };
        if ts < cutoff {
            if path.is_dir() {
                fs::remove_dir_all(&path)?;
            } else {
                fs::remove_file(&path)?;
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
        return (None, String::new(), Urgency::Normal);
    }
    let urgency = if critical {
        Urgency::Critical
    } else {
        Urgency::Normal
    };
    (Some(parts.join("; ")), fp_parts.join("|"), urgency)
}

/// Writes a sanitized `.diff` file comparing a discarded laptop conflict copy against the
/// current control-center file on disk, returning its private path for editor viewing.
pub fn write_discarded_diff(
    cfg: &Config,
    folder_id: &str,
    rel_path: &str,
) -> Result<PathBuf, SyncError> {
    let state_dir = cfg.resolved_state_dir();
    let state = FolderState::load(&state_dir, folder_id)?.ok_or_else(|| {
        SyncError::refused(format!("no sync state found for folder '{folder_id}'"))
    })?;
    let conflict = state
        .conflicts
        .iter()
        .find(|c| c.path == rel_path)
        .ok_or_else(|| {
            SyncError::refused(format!(
                "no recorded conflict for '{rel_path}' in folder '{folder_id}'"
            ))
        })?;
    let safe_rel = validate_relative_path(rel_path)?;
    let current_path = state.path.join(&safe_rel);
    let discarded_text = read_preview_text(&conflict.discarded_path);
    let current_text = read_preview_text(&current_path);

    let header = render_comment_header(&[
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
    ]);
    let body = simple_line_diff(&discarded_text, &current_text, rel_path);
    let full = format_diff_file(&header, &sanitize_text(&body), None);

    let dir = runtime_review_dir("foldersync")?;
    let prefix = review_file_prefix(&current_path, "conflict", &conflict.at.to_string());
    let diff_path = dir.join(format!("{prefix}.diff"));
    write_private_file(&diff_path, &full)?;
    Ok(diff_path)
}

/// Writes a sanitized `.diff` file for a held incoming item (ready for #9 and the shared tray).
pub fn write_held_diff(cfg: &Config, folder_id: &str, item_id: &str) -> Result<PathBuf, SyncError> {
    let state_dir = cfg.resolved_state_dir();
    let state = FolderState::load(&state_dir, folder_id)?.ok_or_else(|| {
        SyncError::refused(format!("no sync state found for folder '{folder_id}'"))
    })?;
    let item = state
        .held_items
        .iter()
        .find(|h| h.id == item_id || h.path == item_id)
        .ok_or_else(|| {
            SyncError::refused(format!("no held item '{item_id}' in folder '{folder_id}'"))
        })?;

    let safe_rel = validate_relative_path(&item.path)?;
    let current_path = state.path.join(&safe_rel);
    let current_text = read_preview_text(&current_path);
    let incoming_text = item.staged_path.as_deref().map_or_else(
        || "(staged incoming file unavailable)\n".to_owned(),
        read_preview_text,
    );

    let header = render_comment_header(&[
        format!(
            "foldersync held incoming file in {}: {}",
            sanitize_line(folder_id, false),
            sanitize_line(&item.path, false)
        ),
        format!("Reason: {}", sanitize_line(&item.reason, false)),
    ]);
    let body = simple_line_diff(&current_text, &incoming_text, &item.path);
    let full = format_diff_file(&header, &sanitize_text(&body), None);

    let dir = runtime_review_dir("foldersync")?;
    let prefix = review_file_prefix(&current_path, "held", &item.id);
    let diff_path = dir.join(format!("{prefix}.diff"));
    write_private_file(&diff_path, &full)?;
    Ok(diff_path)
}

/// Approves a held incoming item in one click: promotes the staged file into the folder (if
/// present) and removes it from `held_items`.
pub fn approve_held_item(cfg: &Config, folder_id: &str, item_id: &str) -> Result<(), SyncError> {
    let state_dir = cfg.resolved_state_dir();
    let mut state = FolderState::load(&state_dir, folder_id)?.ok_or_else(|| {
        SyncError::refused(format!("no sync state found for folder '{folder_id}'"))
    })?;
    let idx = state
        .held_items
        .iter()
        .position(|h| h.id == item_id || h.path == item_id)
        .ok_or_else(|| {
            SyncError::refused(format!("no held item '{item_id}' in folder '{folder_id}'"))
        })?;
    let item = state.held_items.remove(idx);

    if let Some(staged) = &item.staged_path
        && (staged.exists() || fs::symlink_metadata(staged).is_ok())
    {
        let safe_rel = validate_relative_path(&item.path)?;
        let dst = state.path.join(&safe_rel);
        copy_entry_preserving(staged, &dst)?;
        let _ = if staged.is_dir() {
            fs::remove_dir_all(staged)
        } else {
            fs::remove_file(staged)
        };
    }

    // If the approved file was `.sync.toml`, refresh the laptop's accepted manifest.
    if item.path == MANIFEST_FILE {
        let _ = accept_manifest(cfg, &state.path)?;
    }
    state.save(&state_dir)?;
    Ok(())
}

fn read_preview_text(path: &Path) -> String {
    match fs::read(path) {
        Ok(bytes) => {
            if bytes.contains(&0) {
                format!("(binary file, {} bytes)\n", bytes.len())
            } else {
                String::from_utf8_lossy(&bytes).into_owned()
            }
        }
        Err(_) => "(absent)\n".to_owned(),
    }
}

fn simple_line_diff(old_text: &str, new_text: &str, rel_path: &str) -> String {
    use std::fmt::Write as _;

    let mut out = format!("--- a/{rel_path}\n+++ b/{rel_path}\n");
    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = new_text.lines().collect();
    let _ = writeln!(
        &mut out,
        "@@ -1,{} +1,{} @@",
        old_lines.len(),
        new_lines.len()
    );
    for line in old_lines {
        out.push('-');
        out.push_str(line);
        out.push('\n');
    }
    for line in new_lines {
        out.push('+');
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn resolve_sync_targets(
    cfg: &Config,
    selected: &[String],
) -> Result<Vec<AcceptedManifest>, SyncError> {
    let state_dir = cfg.resolved_state_dir();
    let all = AcceptedManifest::load_all(&state_dir)?;
    if selected.is_empty() {
        return Ok(all);
    }
    let mut chosen = Vec::new();
    for query in selected {
        let canon = realpath_lossy(Path::new(query));
        if let Some(found) = all
            .iter()
            .find(|a| a.folder_id == *query || a.path == canon)
        {
            chosen.push(found.clone());
        } else {
            return Err(SyncError::refused(format!(
                "'{query}' is not an enrolled folder (run `foldersync enroll {query}`)"
            )));
        }
    }
    Ok(chosen)
}

fn resolve_folder_id(
    canon_path: &Path,
    rel_home: &str,
    manifest: &ValidatedManifest,
    cache_dir: &Path,
) -> Result<String, SyncError> {
    if let Some(explicit) = &manifest.raw.name {
        return Ok(explicit.clone());
    }
    if let Some(group) = &manifest.raw.group {
        return Ok(group.name.clone());
    }
    let base = canon_path
        .file_name()
        .and_then(|n| n.to_str())
        .map_or_else(|| rel_home.to_owned(), ToOwned::to_owned);
    let reg = Registry::load(cache_dir)?;
    let collides = reg
        .folders
        .iter()
        .any(|f| f.id == base && f.path != canon_path);
    if collides {
        Ok(rel_home.to_owned())
    } else {
        Ok(base)
    }
}

/// Discovers folders from configured roots and updates the local cache registry.
pub fn discover_and_update_registry(
    cfg: &Config,
) -> Result<Vec<crate::discovery::DiscoveredFolder>, SyncError> {
    let folders = discover_folders(&cfg.expanded_roots())?;
    let registry = Registry::from_discovered(&folders);
    registry.save(&cfg.resolved_cache_dir())?;
    Ok(folders)
}

fn validate_relative_path(raw: &str) -> Result<PathBuf, SyncError> {
    let path = Path::new(raw);
    if path.is_absolute() || raw.is_empty() {
        return Err(SyncError::refused(format!("invalid relative path '{raw}'")));
    }
    for comp in path.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(SyncError::refused(format!(
                "unsafe path component in '{raw}'"
            )));
        }
    }
    Ok(path.to_path_buf())
}
