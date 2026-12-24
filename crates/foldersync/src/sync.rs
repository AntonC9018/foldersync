//! High-level `foldersync` operations: enroll, re-enroll, accept, single-process guarded sync,
//! discarded retention, mass-deletion guard, and sanitized review/approve helpers.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use review_view::{
    ensure_private_dir, format_diff_file, render_comment_header, review_file_prefix,
    runtime_review_dir, sanitize_line, sanitize_text, write_private_file,
};
use rustix::fs::{FlockOperation, flock};
use serde::Serialize;
use sha2::{Digest, Sha256};
use similar::TextDiff;
use tempfile::NamedTempFile;
use walkdir::WalkDir;

use crate::app_guard::{ActiveGuard, FolderGuard, GuardReport, leftover_logs_problem};
use crate::config::{Config, folder_storage_key, realpath_lossy, relative_to_home};
use crate::discovery::{
    DiscoveredFolder, discover_folders_with_known, find_nested_manifest, preferred_folder_id,
};
use crate::error::SyncError;
use crate::git::{GitFolder, GitPlan, Replica, SyncScope};
use crate::manifest::{MANIFEST_FILE, SyncPathFilter, ValidatedManifest};
use crate::notify::{Urgency, notify_once_per_state};
use crate::registry::{AcceptedManifest, LenientManifestLoad, Registry, RegistryEntry, now_unix};
use crate::ssh::{EntryKinds, RemoteTransport, list_local_tree};
use crate::status::{
    ConflictRecord, FolderState, LOCK_SKIP_ALERT, MassDeleteRecord, ProbeStamp, SyncOutcome,
    UnpushedWorkState, acquire_state_lock, read_status, record_remote_offline,
};
use crate::unison::{
    self, ApplySummary, GuardedSyncResult, PlannedAction, SyncDirection, UnisonRun,
};

const SECONDS_PER_DAY: u64 = 86_400;

/// Options controlling a `foldersync sync` invocation.
#[derive(Debug, Clone, Default)]
pub struct SyncOptions {
    pub if_online: bool,
    pub allow_mass_delete: bool,
    /// The user has checked the databases that [`FolderState::leftover_logs`] blocks the folder for.
    pub databases_checked: bool,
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
    /// Why the folder was skipped, or a problem that did not stop the sync.
    pub warning: Option<String>,
    /// A problem with the app's hooks or databases, such as a failed `start`. Also part of `error`.
    pub hook_problem: Option<String>,
    pub consecutive_lock_skips: u32,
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
    // Any entry counts as present; `ValidatedManifest::load_file` refuses non-regular ones.
    if fs::symlink_metadata(&manifest_path).is_err() {
        return Err(SyncError::refused(format!(
            "no {MANIFEST_FILE} found in {}",
            canon.display()
        )));
    }
    let validated = ValidatedManifest::load_file(&manifest_path)?;
    prepare_acceptance_of(cfg, folder_path, validated)
}

/// Prepares the `AcceptedManifest` snapshot that accepting `validated` as `folder_path`'s
/// manifest would record, checking the folder's placement and ID without persisting anything.
fn prepare_acceptance_of(
    cfg: &Config,
    folder_path: &Path,
    validated: ValidatedManifest,
) -> Result<AcceptedManifest, SyncError> {
    let canon = realpath_lossy(folder_path);
    let manifest_path = canon.join(MANIFEST_FILE);
    if let Some(nested) = find_nested_manifest(&canon, &validated)? {
        return Err(SyncError::NestedManifest {
            outer: canon,
            inner: nested,
        });
    }
    // Check ancestors above `canon` so a child folder cannot be accepted/enrolled inside an
    // existing manifest folder.
    for ancestor in canon.ancestors().skip(1) {
        if ancestor.join(MANIFEST_FILE).is_file() {
            return Err(SyncError::NestedManifest {
                outer: ancestor.to_path_buf(),
                inner: manifest_path,
            });
        }
    }
    // Also reject any candidate that is an ancestor or descendant of an already-accepted folder.
    let (accepted_all, _) = AcceptedManifest::load_all_lenient(&cfg.resolved_state_dir())?;
    for acc in &accepted_all {
        if acc.path == canon {
            continue;
        }
        if canon.starts_with(&acc.path) {
            return Err(SyncError::NestedManifest {
                outer: acc.path.clone(),
                inner: manifest_path,
            });
        }
        if acc.path.starts_with(&canon) {
            return Err(SyncError::NestedManifest {
                outer: canon,
                inner: acc.path.join(MANIFEST_FILE),
            });
        }
    }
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

/// If an existing accepted snapshot for this folder exists with a different SHA-256, require the
/// caller to confirm the new hash after reviewing the diff against the stored snapshot.
/// Fails closed if the folder's own snapshot file is damaged.
fn verify_manifest_change_confirmed(
    state_dir: &Path,
    candidate: &AcceptedManifest,
    expected_sha256: Option<&str>,
) -> Result<(), SyncError> {
    let direct = AcceptedManifest::load(state_dir, &candidate.folder_id)?;
    let prev = if let Some(found) = direct {
        Some(found)
    } else {
        let (existing_all, _) = AcceptedManifest::load_all_lenient(state_dir)?;
        existing_all.into_iter().find(|a| a.path == candidate.path)
    };
    let Some(prev) = prev else {
        return Ok(());
    };
    if prev.manifest_sha256 == candidate.manifest_sha256 {
        return Ok(());
    }
    if expected_sha256 == Some(candidate.manifest_sha256.as_str()) {
        return Ok(());
    }

    let old_toml = toml::to_string_pretty(&prev.manifest).unwrap_or_default();
    let new_toml = fs::read_to_string(candidate.path.join(MANIFEST_FILE))
        .unwrap_or_else(|_| toml::to_string_pretty(&candidate.manifest).unwrap_or_default());
    let diff = TextDiff::from_lines(&old_toml, &new_toml)
        .unified_diff()
        .header("a/accepted .sync.toml", "b/on-disk .sync.toml")
        .to_string();
    Err(SyncError::refused(format!(
        "manifest for '{}' changed since last acceptance (old {}, new {}). Review the diff and pass --expected-sha256 {}:\n{}",
        candidate.folder_id,
        prev.manifest_sha256,
        candidate.manifest_sha256,
        candidate.manifest_sha256,
        sanitize_text(&diff),
    )))
}

fn commit_acceptance(cfg: &Config, accepted: &AcceptedManifest) -> Result<(), SyncError> {
    let state_dir = cfg.resolved_state_dir();
    let (existing_all, _) = AcceptedManifest::load_all_lenient(&state_dir)?;
    let renamed_from: Vec<String> = existing_all
        .into_iter()
        .filter(|a| a.path == accepted.path && a.folder_id != accepted.folder_id)
        .map(|a| a.folder_id)
        .collect();

    // If the folder's ID changed (e.g. `name` edited in `.sync.toml`), migrate its persisted
    // storage BEFORE publishing the new snapshot, because publishing removes the old snapshot and
    // with it the only record of the old ID. Every step below is idempotent, so a retry after any
    // failure finds the old ID again and finishes the move.
    for old_id in &renamed_from {
        migrate_folder_storage(&state_dir, old_id, accepted)?;
    }
    accepted.save(&state_dir)?;
    for old_id in &renamed_from {
        let _ = fs::remove_file(FolderState::file_path(&state_dir, old_id));
    }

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

/// Copies `old_id`'s persisted `FolderState` (so `enrolled`, `held_items`, and `conflicts` stay
/// attached to the folder) and moves its discarded backups to `accepted`'s ID, rewriting the
/// recorded backup paths. The old state file is left for the caller to remove once the new
/// snapshot is durable.
fn migrate_folder_storage(
    state_dir: &Path,
    old_id: &str,
    accepted: &AcceptedManifest,
) -> Result<(), SyncError> {
    let old_discarded = discarded_dir(state_dir, old_id);
    let new_discarded = discarded_dir(state_dir, &accepted.folder_id);
    move_discarded_backups(&old_discarded, &new_discarded)?;
    let Some(mut state) = FolderState::load(state_dir, old_id)? else {
        return Ok(());
    };
    for conflict in &mut state.conflicts {
        if let Ok(rest) = conflict.discarded_path.strip_prefix(&old_discarded) {
            conflict.discarded_path = new_discarded.join(rest);
        }
    }
    state.folder_id.clone_from(&accepted.folder_id);
    state.path.clone_from(&accepted.path);
    state.rel_home.clone_from(&accepted.rel_home);
    state.save(state_dir)
}

/// Moves every timestamped backup directory from `old_dir` into `new_dir` (a no-op once moved).
fn move_discarded_backups(old_dir: &Path, new_dir: &Path) -> Result<(), SyncError> {
    let entries = match fs::read_dir(old_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(SyncError::Io(err)),
    };
    ensure_private_dir(new_dir)?;
    for entry in entries {
        let entry = entry?;
        fs::rename(entry.path(), new_dir.join(entry.file_name()))?;
    }
    let _ = fs::remove_dir(old_dir);
    Ok(())
}

/// True if the folder at `candidate.path` is enrolled under its proposed ID or, when a manifest
/// edit renames it, under the ID its existing accepted snapshot records.
fn is_enrolled_at_path(state_dir: &Path, candidate: &AcceptedManifest) -> Result<bool, SyncError> {
    let (accepted_all, _) = AcceptedManifest::load_all_lenient(state_dir)?;
    let previous_ids = accepted_all
        .into_iter()
        .filter(|a| a.path == candidate.path && a.folder_id != candidate.folder_id)
        .map(|a| a.folder_id);
    for id in std::iter::once(candidate.folder_id.clone()).chain(previous_ids) {
        if FolderState::load(state_dir, &id)?.is_some_and(|s| s.enrolled) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Records the laptop's current `.sync.toml` for `folder_path` as accepted.
///
/// When replacing an already-accepted manifest whose content changed, `expected_sha256` must match
/// the new manifest's SHA-256 (otherwise the diff and required hash are returned in the error).
pub fn accept_manifest(
    cfg: &Config,
    folder_path: &Path,
    expected_sha256: Option<&str>,
) -> Result<AcceptedManifest, SyncError> {
    let state_dir = cfg.resolved_state_dir();
    // Consistent lock ordering: folder sync lock before `.state.lock`.
    let folder_lock = FolderLock::acquire_at(&state_dir, folder_path)?;
    let _lock = acquire_state_lock(&state_dir)?;
    let accepted = prepare_acceptance(cfg, folder_path)?;
    folder_lock.ensure_covers(&accepted.rel_home)?;
    verify_manifest_change_confirmed(&state_dir, &accepted, expected_sha256)?;
    commit_acceptance(cfg, &accepted)?;
    Ok(accepted)
}

/// Enrolls or re-enrolls `folder_path` from the laptop, pushing the laptop's copy once onto
/// the control center and recording the manifest as accepted.
pub fn enroll_folder(
    cfg: &Config,
    folder_path: &Path,
    re_enroll: bool,
    expected_sha256: Option<&str>,
) -> Result<(AcceptedManifest, ApplySummary), SyncError> {
    let state_dir = cfg.resolved_state_dir();
    // Consistent lock ordering: folder sync lock before `.state.lock`.
    let folder_lock = FolderLock::acquire_at(&state_dir, folder_path)?;

    let (accepted, was_enrolled) = {
        let _lock = acquire_state_lock(&state_dir)?;
        let accepted = prepare_acceptance(cfg, folder_path)?;
        folder_lock.ensure_covers(&accepted.rel_home)?;
        let was_enrolled = is_enrolled_at_path(&state_dir, &accepted)?;

        // Check enrollment eligibility and manifest-change confirmation BEFORE network transfer.
        if !re_enroll && was_enrolled {
            return Err(SyncError::refused(format!(
                "folder '{}' is already enrolled (pass --re-enroll to replace the control center's copy)",
                accepted.folder_id
            )));
        }
        verify_manifest_change_confirmed(&state_dir, &accepted, expected_sha256)?;
        (accepted, was_enrolled)
    };

    let validated = accepted.to_validated()?;
    ensure_manifest_supported(&validated)?;
    let transport = RemoteTransport::from_config(cfg)?;
    let probed_at = ProbeStamp::now();
    if !transport.is_online()? {
        record_remote_offline(&state_dir, probed_at);
        return Err(SyncError::HostOffline(cfg.remote_display_name()));
    }
    let replicas = ReplicaScope {
        local_root: &accepted.path,
        rel_home: &accepted.rel_home,
        transport: &transport,
        manifest: &validated,
        pass: SyncPass::Enroll,
    };
    let git_folder = git_folder(cfg, &accepted, &transport);
    let laptop = replicas.list(ReplicaSide::Laptop)?;
    if laptop.repos.contains("") {
        git_folder.prepare_enrollment(&accepted.folder_id, &validated)?;
    } else {
        transport.ensure_remote_dir(&accepted.rel_home)?;
    }
    let server = replicas.list(ReplicaSide::Server)?;
    let GitPlan { scope, unpushed } = git_folder.plan(&laptop, &server)?;

    let databases = databases_in(&validated, &scope, [&laptop, &server]);
    let mut report = GuardReport::default();
    let result = with_app_guard(
        cfg,
        &accepted.folder_id,
        &replicas,
        &databases,
        &mut report,
        |guard| {
            replicas.ensure_databases_settled(cfg, ReplicaSide::Laptop, &scope, &databases)?;
            unison::run_enroll(&UnisonRun {
                unison_cmd: &cfg.unison_command,
                local_root: &accepted.path,
                rel_home: &accepted.rel_home,
                transport: &transport,
                server_name: cfg.remote_name(),
                scope: &scope,
                ignores: &validated.unison_ignores_os(),
                guard,
            })
        },
    );
    let problem = report.problem();
    let summary = match (result, &problem) {
        (Err(err), Some(problem)) => {
            if !report.leftover_logs.is_empty() {
                let _lock = acquire_state_lock(&state_dir)?;
                if let Some(mut state) = FolderState::load(&state_dir, &accepted.folder_id)? {
                    state.leftover_logs = report.leftover_logs;
                    state.save(&state_dir)?;
                }
            }
            return Err(SyncError::refused(format!("{}; {problem}", err.detail())));
        }
        (result, _) => result?,
    };

    let _lock = acquire_state_lock(&state_dir)?;
    commit_acceptance(cfg, &accepted)?;

    // Keep an incomplete first enrollment retryable; preserve prior enrollment on failed re-enroll
    // and preserve any held items on re-enroll.
    let mut state = FolderState::load(&state_dir, &accepted.folder_id)?.unwrap_or_default();
    state.folder_id.clone_from(&accepted.folder_id);
    state.path.clone_from(&accepted.path);
    state.rel_home.clone_from(&accepted.rel_home);
    let incomplete = summary.incomplete_reason();
    state.enrolled = incomplete.is_none() || was_enrolled;
    state.last_sync_at = Some(now_unix());
    state.error = join_problems([incomplete, problem.clone()]);
    state.outcome = if state.error.is_some() {
        SyncOutcome::Error
    } else {
        SyncOutcome::Ok
    };
    state.last_transferred = summary.transferred;
    state.last_skipped = summary.skipped;
    state.last_failed = summary.failed;
    state.conflicts.clear();
    state.mass_delete = None;
    state.unpushed_work = unpushed;
    state.leftover_logs.clone_from(&report.leftover_logs);
    state.consecutive_lock_skips = 0;
    state.save(&state_dir)?;
    match join_problems([problem, report.warning()]) {
        Some(problem) => Err(SyncError::refused(format!(
            "'{}' was copied to the control center, but {problem}",
            accepted.folder_id
        ))),
        None => Ok((accepted, summary)),
    }
}

/// One text for all problems there are, if any.
fn join_problems(problems: [Option<String>; 2]) -> Option<String> {
    let problems: Vec<String> = problems.into_iter().flatten().collect();
    (!problems.is_empty()).then(|| problems.join("; "))
}

/// Runs bidirectional sync for selected folders (or all enrolled folders when empty).
pub fn sync_folders(
    cfg: &Config,
    selected: &[String],
    opts: &SyncOptions,
) -> Result<SyncRunReport, SyncError> {
    let state_dir = cfg.resolved_state_dir();
    let transport = RemoteTransport::from_config(cfg)?;
    let probed_at = ProbeStamp::now();
    if !transport.is_online()? {
        record_remote_offline(&state_dir, probed_at);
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
            reports.push(FolderSyncReport::failed(
                &path.display().to_string(),
                format!("damaged accepted manifest: {err}"),
            ));
        }
    }

    // Refresh the cached remote secret/reachability snapshot while SSH is already live so
    // `foldersync status --local-only` (used by the tray) sees current remote missing secrets.
    let _ = read_status(cfg, &[], false);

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

/// Exclusive per-folder lock serializing sync, enroll, accept, and approve on one folder.
///
/// It is keyed by the folder's home-relative path rather than its ID: accepting a manifest rename
/// changes the ID, and a lock keyed by it would then stop excluding work that started under the
/// old ID. Take it before `.state.lock`, never while holding it.
struct FolderLock {
    rel_home: String,
    _file: File,
}

impl FolderLock {
    fn acquire(state_dir: &Path, rel_home: &str) -> Result<Self, SyncError> {
        ensure_private_dir(state_dir)?;
        let lock_path = state_dir.join(format!(".sync-{}.lock", folder_storage_key(rel_home)));
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        flock(&file, FlockOperation::LockExclusive)
            .map_err(|e| SyncError::Io(std::io::Error::from_raw_os_error(e.raw_os_error())))?;
        Ok(Self {
            rel_home: rel_home.to_owned(),
            _file: file,
        })
    }

    /// Locks the folder at `folder_path`.
    fn acquire_at(state_dir: &Path, folder_path: &Path) -> Result<Self, SyncError> {
        Self::acquire(state_dir, &relative_to_home(folder_path)?)
    }

    /// Fails if the folder resolved under the lock is not the one this lock covers (for example
    /// because a symlink in its path was swapped after the lock was taken).
    fn ensure_covers(&self, rel_home: &str) -> Result<(), SyncError> {
        if rel_home == self.rel_home {
            return Ok(());
        }
        Err(SyncError::refused(format!(
            "folder moved concurrently from ~/{} to ~/{rel_home}; please retry",
            self.rel_home
        )))
    }
}

#[derive(Default)]
struct SyncStateUpdate {
    last_sync_at: Option<u64>,
    outcome: SyncOutcome,
    last_transferred: usize,
    last_skipped: usize,
    last_failed: usize,
    conflicts: Vec<ConflictRecord>,
    mass_delete: Option<MassDeleteRecord>,
    unpushed_work: Vec<UnpushedWorkState>,
    leftover_logs: Vec<String>,
    error: Option<String>,
    consecutive_lock_skips: u32,
    /// Only reported, not saved.
    warning: Option<String>,
    guard_report: GuardReport,
}

/// Reloads the latest `FolderState` under `.state.lock`, applies only sync-owned fields
/// (preserving concurrent updates to `held_items` and `enrolled`), and writes atomically.
fn save_sync_state_locked(
    state_dir: &Path,
    accepted: &AcceptedManifest,
    update: &SyncStateUpdate,
) -> Result<(), SyncError> {
    let _lock = acquire_state_lock(state_dir)?;
    let mut latest = FolderState::load(state_dir, &accepted.folder_id)?.unwrap_or_default();
    latest.folder_id.clone_from(&accepted.folder_id);
    latest.path.clone_from(&accepted.path);
    latest.rel_home.clone_from(&accepted.rel_home);
    latest.last_sync_at = update.last_sync_at;
    latest.outcome = update.outcome;
    latest.last_transferred = update.last_transferred;
    latest.last_skipped = update.last_skipped;
    latest.last_failed = update.last_failed;
    latest.conflicts.clone_from(&update.conflicts);
    latest.mass_delete.clone_from(&update.mass_delete);
    latest.unpushed_work.clone_from(&update.unpushed_work);
    latest.leftover_logs.clone_from(&update.leftover_logs);
    latest.error.clone_from(&update.error);
    latest.consecutive_lock_skips = update.consecutive_lock_skips;
    latest.save(state_dir)
}

impl FolderSyncReport {
    fn failed(folder_id: &str, error: String) -> Self {
        Self {
            folder_id: folder_id.to_owned(),
            outcome: SyncOutcome::Error,
            transferred: 0,
            skipped: 0,
            failed: 0,
            conflicts: Vec::new(),
            mass_delete: None,
            error: Some(error),
            warning: None,
            hook_problem: None,
            consecutive_lock_skips: 0,
        }
    }
}

/// Reloads the folder's accepted snapshot and state under `.state.lock`, once the folder lock is
/// held. A manifest rename accepted before the folder lock was taken changed the folder's ID, so
/// the snapshot is looked up by path and sync continues under its current ID.
fn load_sync_start(
    state_dir: &Path,
    listed: &AcceptedManifest,
) -> Result<(AcceptedManifest, FolderState), String> {
    let _lock =
        acquire_state_lock(state_dir).map_err(|err| format!("failed to lock state dir: {err}"))?;
    let (accepted_all, _) = AcceptedManifest::load_all_lenient(state_dir)
        .map_err(|err| format!("failed to load accepted manifests: {err}"))?;
    let accepted = accepted_all
        .into_iter()
        .find(|a| a.path == listed.path)
        .unwrap_or_else(|| listed.clone());
    match FolderState::load(state_dir, &accepted.folder_id) {
        Ok(Some(state)) if state.enrolled => Ok((accepted, state)),
        Ok(_) => Err(format!(
            "folder '{}' is not enrolled (run `foldersync enroll {}`)",
            accepted.folder_id,
            accepted.path.display()
        )),
        // Do NOT overwrite a damaged state file; report the error and skip this folder.
        Err(err) => Err(format!(
            "failed to load folder state (file preserved): {err}"
        )),
    }
}

fn sync_one_folder(
    cfg: &Config,
    state_dir: &Path,
    transport: &RemoteTransport,
    listed: &AcceptedManifest,
    opts: &SyncOptions,
) -> FolderSyncReport {
    let _folder_lock = match FolderLock::acquire(state_dir, &listed.rel_home) {
        Ok(lock) => lock,
        Err(err) => {
            return FolderSyncReport::failed(
                &listed.folder_id,
                format!("failed to acquire folder sync lock: {err}"),
            );
        }
    };
    let (mut accepted, initial_state) = match load_sync_start(state_dir, listed) {
        Ok(start) => start,
        Err(err) => return FolderSyncReport::failed(&listed.folder_id, err),
    };

    let mut update = SyncStateUpdate {
        last_sync_at: initial_state.last_sync_at,
        outcome: initial_state.outcome,
        last_transferred: initial_state.last_transferred,
        last_skipped: initial_state.last_skipped,
        last_failed: initial_state.last_failed,
        conflicts: initial_state.conflicts,
        mass_delete: initial_state.mass_delete,
        unpushed_work: initial_state.unpushed_work,
        leftover_logs: initial_state.leftover_logs,
        error: initial_state.error,
        consecutive_lock_skips: 0,
        warning: None,
        guard_report: GuardReport::default(),
    };

    let mut run_conflicts = Vec::new();
    if let Err(err) = sync_one_inner(
        cfg,
        state_dir,
        transport,
        &mut accepted,
        &mut update,
        &mut run_conflicts,
        opts,
    ) {
        let detail = err.detail();
        if matches!(err, SyncError::FolderBusy { .. }) {
            // Nothing ran, so the last sync's results still stand.
            update.outcome = SyncOutcome::LockSkipped;
            update.consecutive_lock_skips = initial_state.consecutive_lock_skips.saturating_add(1);
            update.warning = Some(detail);
        } else {
            update.last_sync_at = Some(now_unix());
            update.outcome = if matches!(err, SyncError::MassDeleteBlocked { .. }) {
                SyncOutcome::MassDeleteBlocked
            } else {
                // Clear stale mass-delete alert so new errors are surfaced and notified.
                update.mass_delete = None;
                SyncOutcome::Error
            };
            update.error = Some(detail);
        }
    }
    if !update.guard_report.leftover_logs.is_empty() {
        update
            .leftover_logs
            .clone_from(&update.guard_report.leftover_logs);
    }
    let hook_problem = update.guard_report.problem();
    if let Some(problem) = &hook_problem {
        if update.outcome == SyncOutcome::LockSkipped {
            update.error = update.warning.take();
        }
        if update.outcome != SyncOutcome::MassDeleteBlocked {
            update.outcome = SyncOutcome::Error;
        }
        update.error = join_problems([update.error.take(), Some(problem.clone())]);
    }

    if let Err(save_err) = save_sync_state_locked(state_dir, &accepted, &update) {
        update.outcome = SyncOutcome::Error;
        let msg = format!("transfer completed, but failed to save state: {save_err}");
        update.error = Some(match update.error.take() {
            Some(prev) => format!("{prev}; {msg}"),
            None => msg,
        });
    }

    if update.outcome == SyncOutcome::LockSkipped {
        // Kept in the folder's state, but this run did not fail.
        update.error = None;
        update.mass_delete = None;
    }
    FolderSyncReport {
        folder_id: accepted.folder_id,
        outcome: update.outcome,
        transferred: update.last_transferred,
        skipped: update.last_skipped,
        failed: update.last_failed,
        conflicts: run_conflicts,
        mass_delete: update.mass_delete,
        error: update.error,
        warning: update.warning,
        hook_problem,
        consecutive_lock_skips: update.consecutive_lock_skips,
    }
}

/// Accepts a local `.sync.toml` edit and returns the manifest the transfer must apply.
///
/// `.sync.toml` is never written by Unison during bidirectional sync, so any change on disk was
/// authored locally on the laptop. Valid edits are accepted immediately so new `[[secret]]` and
/// `exclude` rules take effect right away without leaking secrets. A rename migrates the folder's
/// state and backups, and `accepted` and `update.conflicts` follow it.
fn accept_local_manifest_edit(
    cfg: &Config,
    state_dir: &Path,
    accepted: &mut AcceptedManifest,
    update: &mut SyncStateUpdate,
) -> Result<ValidatedManifest, SyncError> {
    let on_disk = ValidatedManifest::load_file(&accepted.path.join(MANIFEST_FILE))?;
    ensure_manifest_supported(&on_disk)?;
    if on_disk.sha256 == accepted.manifest_sha256 {
        return Ok(on_disk);
    }
    let _lock = acquire_state_lock(state_dir)?;
    // The manifest may have been saved again since `on_disk` was read. Accept the snapshot read
    // under the lock and build the transfer rules from that exact snapshot, so status never shows
    // an exclusion as accepted that the running transfer does not apply.
    let refreshed = prepare_acceptance(cfg, &accepted.path)?;
    let validated = refreshed.to_validated()?;
    ensure_manifest_supported(&validated)?;
    commit_acceptance(cfg, &refreshed)?;
    let renamed = refreshed.folder_id != accepted.folder_id;
    // Follow the committed snapshot at once, so a later failure records state under the new ID
    // instead of recreating the old ID's state file.
    *accepted = refreshed;
    if renamed && let Some(migrated) = FolderState::load(state_dir, &accepted.folder_id)? {
        // The rename moved the discarded backups; keep the rewritten paths.
        update.conflicts = migrated.conflicts;
    }
    Ok(validated)
}

fn sync_one_inner(
    cfg: &Config,
    state_dir: &Path,
    transport: &RemoteTransport,
    accepted: &mut AcceptedManifest,
    update: &mut SyncStateUpdate,
    run_conflicts: &mut Vec<ConflictRecord>,
    opts: &SyncOptions,
) -> Result<(), SyncError> {
    let validated = accept_local_manifest_edit(cfg, state_dir, accepted, update)?;
    // Prune only once acceptance has settled the folder ID, so a rename can neither restore
    // records of pruned backups nor leave live backups behind under the old ID.
    let _ = prune_discarded(state_dir, &accepted.folder_id, cfg.discarded_retention_days)?;
    // Drop conflict records whose discarded copies were pruned or removed (preserve dangling symlinks).
    update
        .conflicts
        .retain(|c| fs::symlink_metadata(&c.discarded_path).is_ok());

    if opts.databases_checked {
        update.leftover_logs.clear();
    }
    if let Some(problem) = leftover_logs_problem(&update.leftover_logs) {
        return Err(SyncError::refused(problem));
    }

    let ignores = validated.unison_ignores_os();
    let now = now_unix();
    let replicas = ReplicaScope {
        local_root: &accepted.path,
        rel_home: &accepted.rel_home,
        transport,
        manifest: &validated,
        pass: SyncPass::Guarded,
    };
    let laptop = replicas.list(ReplicaSide::Laptop)?;
    let server = replicas.list(ReplicaSide::Server)?;
    let GitPlan { scope, unpushed } =
        git_folder(cfg, accepted, transport).plan(&laptop, &server)?;
    update.unpushed_work = unpushed;
    let databases = databases_in(&validated, &scope, [&laptop, &server]);
    let mass_delete_guard = (!opts.allow_mass_delete).then(|| MassDeleteGuard {
        replicas,
        scope: &scope,
        baseline: GuardBaseline::new(laptop, server),
    });

    let mut report = GuardReport::default();
    let result = with_app_guard(
        cfg,
        &accepted.folder_id,
        &replicas,
        &databases,
        &mut report,
        |app_guard| {
            unison::sync_with_guard(
                &UnisonRun {
                    unison_cmd: &cfg.unison_command,
                    local_root: &accepted.path,
                    rel_home: &accepted.rel_home,
                    transport,
                    server_name: cfg.remote_name(),
                    scope: &scope,
                    ignores: &ignores,
                    guard: app_guard,
                },
                |actions| {
                    for side in [ReplicaSide::Laptop, ReplicaSide::Server] {
                        replicas.ensure_databases_settled(cfg, side, &scope, &databases)?;
                    }
                    if let Some(guard) = app_guard {
                        guard.ensure_databases_idle()?;
                    }
                    if let Some(guard) = &mass_delete_guard
                        && let Some(md) = guard.check(cfg, actions)?
                    {
                        update.mass_delete = Some(md.clone());
                        return Err(SyncError::MassDeleteBlocked {
                            folder: accepted.folder_id.clone(),
                            side: md.side,
                            delete_count: md.delete_count,
                            total_count: md.total_count,
                        });
                    }

                    let new_conflicts = save_conflict_copies(
                        state_dir,
                        &accepted.folder_id,
                        &accepted.path,
                        actions,
                        now,
                    )?;
                    if !new_conflicts.is_empty() {
                        run_conflicts.clone_from(&new_conflicts);
                        update.conflicts = new_conflicts;
                        // Persist backup records immediately under lock so a mid-apply failure keeps them.
                        let _ = save_sync_state_locked(state_dir, accepted, update);
                    }
                    Ok(())
                },
            )
        },
    );
    update.guard_report = report;

    match result? {
        GuardedSyncResult::MissingArchive {
            inconsistent_single_side: true,
        } => {
            return Err(SyncError::refused(format!(
                "unison archive for '{}' is missing on only one host; inspect both hosts before re-enrolling (re-enroll overwrites the control center with the laptop's copy)",
                accepted.folder_id,
            )));
        }
        GuardedSyncResult::MissingArchive {
            inconsistent_single_side: false,
        } => {
            return Err(SyncError::refused(format!(
                "no unison archive found on either host for '{}' (run `foldersync enroll --re-enroll {}` if the laptop's copy should be the truth)",
                accepted.folder_id,
                accepted.path.display()
            )));
        }
        GuardedSyncResult::UpToDate => {
            update.last_sync_at = Some(now);
            update.outcome = SyncOutcome::Ok;
            update.last_transferred = 0;
            update.last_skipped = 0;
            update.last_failed = 0;
            update.mass_delete = None;
            update.error = None;
        }
        GuardedSyncResult::Applied(summary) => {
            update.last_sync_at = Some(now);
            update.last_transferred = summary.transferred;
            update.last_skipped = summary.skipped;
            update.last_failed = summary.failed;
            update.mass_delete = None;
            if let Some(reason) = summary.incomplete_reason() {
                update.outcome = SyncOutcome::Error;
                update.error = Some(reason);
            } else {
                // Only clear previous conflict banners AFTER apply completes cleanly with no new
                // conflicts; `diff-discarded` continues to find discarded backups for 30 days.
                if run_conflicts.is_empty() {
                    update.conflicts.clear();
                }
                update.outcome = if run_conflicts.is_empty() {
                    SyncOutcome::Ok
                } else {
                    SyncOutcome::Conflicts
                };
                update.error = None;
            }
        }
    }
    update.warning = update.guard_report.warning();
    Ok(())
}

/// Databases on either host that this run may copy.
fn databases_in(
    manifest: &ValidatedManifest,
    scope: &SyncScope,
    replicas: [&Replica; 2],
) -> BTreeSet<String> {
    replicas
        .into_iter()
        .flat_map(|replica| &replica.files)
        .filter(|rel| manifest.is_database(rel) && scope.contains(rel))
        .cloned()
        .collect()
}

/// Runs `sync` while the folder's app is kept away and `databases` are settled, if the manifest
/// declares hooks. Whatever comes of `sync`, the app may run again before this returns.
fn with_app_guard<T>(
    cfg: &Config,
    folder_id: &str,
    replicas: &ReplicaScope<'_>,
    databases: &BTreeSet<String>,
    report: &mut GuardReport,
    sync: impl FnOnce(Option<&ActiveGuard<'_>>) -> Result<T, SyncError>,
) -> Result<T, SyncError> {
    let Some(app) = &replicas.manifest.app_guard else {
        return sync(None);
    };
    let run = discarded_dir_name(now_unix());
    let guard = FolderGuard {
        app,
        laptop_root: replicas.local_root,
        laptop_name: &cfg.local_host_name,
        rel_home: replicas.rel_home,
        transport: replicas.transport,
        server_name: cfg.remote_name(),
        databases,
        state_dir: cfg.resolved_state_dir(),
        discarded: discarded_dir(Path::new(""), folder_id).join(&run),
        run,
        retention_days: cfg.discarded_retention_days,
    }
    .start(report)?;
    let result = sync(Some(&guard));
    guard.finish(result.is_ok(), report);
    result
}

fn git_folder<'a>(
    cfg: &'a Config,
    accepted: &'a AcceptedManifest,
    transport: &'a RemoteTransport,
) -> GitFolder<'a> {
    GitFolder {
        laptop_root: &accepted.path,
        laptop_name: &cfg.local_host_name,
        rel_home: &accepted.rel_home,
        transport,
        server_name: cfg.remote_name(),
    }
}

/// One host's copy of a folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplicaSide {
    Laptop,
    Server,
}

impl ReplicaSide {
    /// Direction in which Unison propagates changes onto this side.
    const fn incoming(self) -> SyncDirection {
        match self {
            Self::Laptop => SyncDirection::ServerToLaptop,
            Self::Server => SyncDirection::LaptopToServer,
        }
    }

    fn display_name(self, cfg: &Config) -> String {
        match self {
            Self::Laptop => cfg.local_host_name.clone(),
            Self::Server => cfg.remote_display_name(),
        }
    }
}

/// Which kind of Unison run a listing is for; enrollment skips fewer names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SyncPass {
    Enroll,
    Guarded,
}

/// Where the replicas are and which of their files Unison would propagate.
#[derive(Clone, Copy)]
struct ReplicaScope<'a> {
    local_root: &'a Path,
    rel_home: &'a str,
    transport: &'a RemoteTransport,
    manifest: &'a ValidatedManifest,
    pass: SyncPass,
}

impl ReplicaScope<'_> {
    fn filter(&self) -> SyncPathFilter<'_> {
        match self.pass {
            SyncPass::Enroll => self.manifest.enroll_path_filter(),
            SyncPass::Guarded => self.manifest.sync_path_filter(),
        }
    }

    /// Lists the repositories and files on `side` that sync reaches: regular files only (Unison
    /// runs with `-links false`), minus Unison's built-in ignores and the manifest's exclusions.
    ///
    /// Unreadable directories that sync skips are ignored, as Unison never reads them; any other
    /// unreadable directory fails the listing so the guard never undercounts a replica.
    fn list(&self, side: ReplicaSide) -> Result<Replica, SyncError> {
        let mut filter = self.filter();
        let (listing, root_label) = match side {
            ReplicaSide::Laptop => (
                list_local_tree(self.local_root, EntryKinds::RegularFiles, |rel| {
                    filter.skips(rel)
                })?,
                self.local_root.display().to_string(),
            ),
            ReplicaSide::Server => (
                self.transport
                    .list_remote_tree(self.rel_home, EntryKinds::RegularFiles)?,
                format!("control center ~/{}", self.rel_home),
            ),
        };
        if let Some(dir) = listing
            .unreadable
            .into_iter()
            .find(|dir| !filter.skips(&dir.rel))
        {
            return Err(dir.into_error(&root_label));
        }
        Ok(Replica {
            files: listing
                .entries
                .into_iter()
                .filter(|rel| !filter.skips(rel))
                .collect(),
            repos: listing
                .repos
                .into_iter()
                .filter(|rel| rel.is_empty() || !filter.skips(rel))
                .collect(),
        })
    }

    /// Fails if `side` holds a database that is not among `settled`: one created after the
    /// listing the guard worked from, which may still have changes outside its main file.
    fn ensure_databases_settled(
        &self,
        cfg: &Config,
        side: ReplicaSide,
        scope: &SyncScope,
        settled: &BTreeSet<String>,
    ) -> Result<(), SyncError> {
        if self.manifest.raw.databases.sqlite.is_empty() {
            return Ok(());
        }
        let replica = self.list(side)?;
        let new = replica.files.iter().find(|rel| {
            self.manifest.is_database(rel) && scope.contains(rel) && !settled.contains(*rel)
        });
        match new {
            None => Ok(()),
            Some(rel) => Err(SyncError::FolderBusy {
                host: side.display_name(cfg),
                reason: format!("database {rel} was just created"),
            }),
        }
    }
}

/// Files on both replicas, listed before Unison's update detection starts.
///
/// The guard's denominator must describe the replica state the plan was computed from. A listing
/// taken only after detection counts files that appeared during detection; one taken only before
/// counts files removed during it. Either can dilute the deleted share below the threshold, so
/// the guard counts only files present in both this baseline and the post-plan listing.
struct GuardBaseline {
    laptop: HashSet<String>,
    server: HashSet<String>,
}

impl GuardBaseline {
    fn new(laptop: Replica, server: Replica) -> Self {
        Self {
            laptop: laptop.files.into_iter().collect(),
            server: server.files.into_iter().collect(),
        }
    }

    const fn files(&self, side: ReplicaSide) -> &HashSet<String> {
        match side {
            ReplicaSide::Laptop => &self.laptop,
            ReplicaSide::Server => &self.server,
        }
    }
}

/// Planned paths that can destroy files already present on one side.
///
/// Paths are indexed, so finding what destroys a file costs its path depth rather than the plan
/// size.
#[derive(Default)]
struct DestructiveTargets<'a> {
    /// Deleted paths: a file, or a directory with everything below it.
    deletes: HashSet<&'a str>,
    /// Paths where a non-directory may replace a directory, destroying its strict descendants.
    non_dir_writes: HashSet<&'a str>,
    /// Paths where a directory replaces whatever is there, destroying a file at that exact path.
    dir_writes: HashSet<&'a str>,
}

impl<'a> DestructiveTargets<'a> {
    fn for_side(side: ReplicaSide, actions: &'a [PlannedAction]) -> Self {
        let direction = side.incoming();
        let mut targets = Self::default();
        for action in actions {
            let path = action.path.as_str();
            if action.deletes(direction) {
                targets.deletes.insert(path);
            }
            if action.writes_non_dir(direction) {
                targets.non_dir_writes.insert(path);
            }
            if action.writes_dir(direction) {
                targets.dir_writes.insert(path);
            }
        }
        targets
    }

    fn is_empty(&self) -> bool {
        self.deletes.is_empty() && self.non_dir_writes.is_empty() && self.dir_writes.is_empty()
    }

    /// Returns the planned path that destroys the existing file `file`, if any.
    fn destroyer_of(&self, file: &str) -> Option<&'a str> {
        self.deletes
            .get(file)
            .or_else(|| self.dir_writes.get(file))
            .copied()
            .or_else(|| {
                strict_ancestors(file).find_map(|dir| {
                    self.deletes
                        .get(dir)
                        .or_else(|| self.non_dir_writes.get(dir))
                        .copied()
                })
            })
    }

    /// Counts the files in `side_files` the plan destroys and collects the planned paths that
    /// destroy them.
    fn affected(&self, side_files: &[String]) -> (usize, HashSet<&'a str>) {
        let mut destroyers = HashSet::new();
        let count = side_files
            .iter()
            .filter_map(|file| self.destroyer_of(file))
            .inspect(|path| {
                destroyers.insert(*path);
            })
            .count();
        (count, destroyers)
    }
}

/// Yields each strict ancestor directory of a relative path (`a/b/c` yields `a`, then `a/b`).
fn strict_ancestors(path: &str) -> impl Iterator<Item = &str> {
    path.match_indices('/').map(move |(idx, _)| &path[..idx])
}

/// Stops a plan that would destroy most of either replica.
struct MassDeleteGuard<'a> {
    replicas: ReplicaScope<'a>,
    /// Files outside it never sync, so they must not dilute the deleted share.
    scope: &'a SyncScope,
    baseline: GuardBaseline,
}

impl MassDeleteGuard<'_> {
    fn check(
        &self,
        cfg: &Config,
        actions: &[PlannedAction],
    ) -> Result<Option<MassDeleteRecord>, SyncError> {
        for side in [ReplicaSide::Laptop, ReplicaSide::Server] {
            let targets = DestructiveTargets::for_side(side, actions);
            if targets.is_empty() {
                continue;
            }
            let before = self.baseline.files(side);
            let stable: Vec<String> = self
                .replicas
                .list(side)?
                .files
                .into_iter()
                .filter(|rel| before.contains(rel) && self.scope.contains(rel))
                .collect();
            let (delete_count, destroyers) = targets.affected(&stable);
            if exceeds_mass_delete(
                delete_count,
                stable.len(),
                cfg.mass_delete_threshold_percent,
                cfg.mass_delete_min_files,
            ) {
                // Sample only planned paths that destroy counted files, in plan order.
                let sample_paths: Vec<String> = actions
                    .iter()
                    .map(|a| a.path.as_str())
                    .filter(|path| destroyers.contains(path))
                    .take(5)
                    .map(ToOwned::to_owned)
                    .collect();
                return Ok(Some(MassDeleteRecord {
                    side: side.display_name(cfg),
                    delete_count,
                    total_count: stable.len(),
                    sample_paths,
                    at: now_unix(),
                }));
            }
        }
        Ok(None)
    }
}

const fn exceeds_mass_delete(deletes: usize, total: usize, pct: u8, min_files: usize) -> bool {
    if deletes == 0 || total == 0 {
        return false;
    }
    if deletes >= total {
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
    let discarded_root = discarded_dir(state_dir, folder_id).join(discarded_dir_name(timestamp));
    ensure_private_dir(state_dir)?;
    ensure_private_dir(&discarded_root)?;

    let mut records = Vec::new();
    for action in losing {
        let rel = validate_relative_path(&action.path)?;
        let src = local_root.join(&rel);
        if let Err(err) = fs::symlink_metadata(&src) {
            return Err(SyncError::refused(format!(
                "cannot back up losing conflict '{}': local source missing or unreadable ({err})",
                action.path
            )));
        }
        let dst = copy_entry_under_root(&src, &discarded_root, &rel)?;
        records.push(ConflictRecord {
            path: action.path.clone(),
            discarded_path: dst,
            at: timestamp,
        });
    }
    Ok(records)
}

/// Ensures every directory component of `rel_dir` beneath `root` exists without crossing symlinks,
/// and verifies the resulting canonical directory remains within `canonicalize(root)`.
fn ensure_safe_dir_under_root(root: &Path, rel_dir: &Path) -> Result<PathBuf, SyncError> {
    let canon_root = fs::canonicalize(root)?;
    let mut cur = canon_root.clone();
    for comp in rel_dir.components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        return Err(SyncError::refused(format!(
                            "refusing to traverse symlinked directory '{}'",
                            cur.display()
                        )));
                    }
                    Ok(meta) if !meta.is_dir() => {
                        return Err(SyncError::refused(format!(
                            "destination path component '{}' is not a directory",
                            cur.display()
                        )));
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        fs::create_dir(&cur)?;
                    }
                    Err(err) => return Err(SyncError::Io(err)),
                }
            }
            Component::CurDir => {}
            _ => {
                return Err(SyncError::refused(format!(
                    "invalid relative directory '{}'",
                    rel_dir.display()
                )));
            }
        }
    }
    let canon_cur = fs::canonicalize(&cur)?;
    if !canon_cur.starts_with(&canon_root) {
        return Err(SyncError::refused(format!(
            "destination '{}' escapes folder root '{}'",
            canon_cur.display(),
            canon_root.display()
        )));
    }
    Ok(canon_cur)
}

/// Copies a file, symlink, or directory tree into `dst_root.join(rel)` without traversing any
/// symlinked parent directory under `dst_root`, streaming file contents and atomically replacing
/// leaf destinations.
fn copy_entry_under_root(src: &Path, dst_root: &Path, rel: &Path) -> Result<PathBuf, SyncError> {
    let meta = fs::symlink_metadata(src)?;
    if meta.is_dir() && !meta.file_type().is_symlink() {
        let base_dst = ensure_safe_dir_under_root(dst_root, rel)?;
        for entry in WalkDir::new(src).follow_links(false) {
            let entry = entry.map_err(|e| SyncError::Io(io::Error::other(e)))?;
            let sub_rel = entry
                .path()
                .strip_prefix(src)
                .unwrap_or_else(|_| Path::new(""));
            if sub_rel.as_os_str().is_empty() {
                continue;
            }
            let full_rel = rel.join(sub_rel);
            if entry.file_type().is_dir() && !entry.file_type().is_symlink() {
                let _ = ensure_safe_dir_under_root(dst_root, &full_rel)?;
            } else {
                let _ = copy_leaf_under_root(entry.path(), dst_root, &full_rel)?;
            }
        }
        Ok(base_dst)
    } else {
        copy_leaf_under_root(src, dst_root, rel)
    }
}

fn copy_leaf_under_root(src: &Path, dst_root: &Path, rel: &Path) -> Result<PathBuf, SyncError> {
    let file_name = rel.file_name().ok_or_else(|| {
        SyncError::refused(format!("invalid destination path '{}'", rel.display()))
    })?;
    let rel_parent = rel.parent().unwrap_or_else(|| Path::new(""));
    let safe_parent = ensure_safe_dir_under_root(dst_root, rel_parent)?;
    let dst = safe_parent.join(file_name);

    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        let _ = fs::remove_file(&dst);
        std::os::unix::fs::symlink(fs::read_link(src)?, &dst)?;
    } else {
        let mut reader = File::open(src)?;
        let mut temp = NamedTempFile::new_in(&safe_parent)?;
        let mode = (meta.permissions().mode() & 0o777) | 0o600;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(mode))?;
        io::copy(&mut reader, &mut temp)?;
        // Atomic rename replaces `dst` itself (even if `dst` is a symlink) without following it.
        temp.persist(&dst).map_err(|e| SyncError::Io(e.error))?;
    }
    Ok(dst)
}

/// Computes a deterministic SHA-256 digest of a staged file, symlink, or directory tree.
fn sha256_entry(path: &Path) -> Result<String, SyncError> {
    let meta = fs::symlink_metadata(path)?;
    let mut hasher = Sha256::new();
    if meta.file_type().is_symlink() {
        hasher.update(b"symlink:");
        let target = fs::read_link(path)?;
        hasher.update(target.as_os_str().as_encoded_bytes());
    } else if meta.is_dir() {
        hasher.update(b"dir:\n");
        let mut entries = Vec::new();
        for entry in WalkDir::new(path).follow_links(false).sort_by_file_name() {
            let entry = entry.map_err(|e| SyncError::Io(io::Error::other(e)))?;
            let sub = entry
                .path()
                .strip_prefix(path)
                .unwrap_or_else(|_| Path::new(""));
            if !sub.as_os_str().is_empty() {
                entries.push((sub.to_path_buf(), entry.path().to_path_buf()));
            }
        }
        for (sub, full) in entries {
            hasher.update(sub.as_os_str().as_encoded_bytes());
            hasher.update(b"=");
            let m = fs::symlink_metadata(&full)?;
            if m.file_type().is_symlink() {
                hasher.update(b"symlink:");
                hasher.update(fs::read_link(&full)?.as_os_str().as_encoded_bytes());
            } else if m.is_file() {
                hasher.update(format!("file:{:04o}:", m.permissions().mode() & 0o777).as_bytes());
                hash_file_into(&full, &mut hasher)?;
            } else {
                hasher.update(b"dir");
            }
            hasher.update(b"\n");
        }
    } else {
        hasher.update(format!("file:{:04o}:", meta.permissions().mode() & 0o777).as_bytes());
        hash_file_into(path, &mut hasher)?;
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

fn hash_file_into(path: &Path, hasher: &mut Sha256) -> Result<(), SyncError> {
    let mut f = File::open(path)?;
    let mut buf = [0u8; 16_384];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(())
}

/// Directory holding `folder_id`'s timestamped discarded backups.
fn discarded_dir(state_dir: &Path, folder_id: &str) -> PathBuf {
    state_dir
        .join("discarded")
        .join(folder_storage_key(folder_id))
}

/// Removes `<state_dir>/discarded/<key>/<timestamp>` directories older than `retention_days`.
pub fn prune_discarded(
    state_dir: &Path,
    folder_id: &str,
    retention_days: u64,
) -> Result<usize, SyncError> {
    let dir = discarded_dir(state_dir, folder_id);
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
            .and_then(parse_discarded_dir_key)
            .is_some_and(|(ts, _)| ts < cutoff)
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
        if r.outcome == SyncOutcome::LockSkipped {
            if r.consecutive_lock_skips >= LOCK_SKIP_ALERT {
                parts.push(format!(
                    "{}: skipped {} times in a row because its app keeps running",
                    r.folder_id, r.consecutive_lock_skips
                ));
                fp_parts.push(format!("busy:{}", r.folder_id));
            }
        } else if let Some(md) = &r.mass_delete {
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
            let items: Vec<String> = r
                .conflicts
                .iter()
                .map(|c| format!("{}@{}", c.path, c.at))
                .collect();
            fp_parts.push(format!("conf:{}:{}", r.folder_id, items.join(",")));
        } else if let Some(err) = &r.error {
            parts.push(format!("{}: sync error ({err})", r.folder_id));
            fp_parts.push(format!("err:{}:{err}", r.folder_id));
        } else if let Some(warning) = &r.warning {
            parts.push(format!("{}: {warning}", r.folder_id));
            fp_parts.push(format!("warn:{}:{warning}", r.folder_id));
        }
        let shows_error = r.mass_delete.is_none() && r.conflicts.is_empty();
        if let Some(problem) = &r.hook_problem
            && !shows_error
        {
            parts.push(format!("{}: {problem}", r.folder_id));
            fp_parts.push(format!("hook:{}:{problem}", r.folder_id));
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
/// Searches active `state.conflicts` first and falls back to the newest backup in `discarded/`
/// so conflict diffs remain inspectable for the full 30-day retention period.
pub fn write_discarded_diff(
    cfg: &Config,
    folder_id: &str,
    rel_path: &str,
) -> Result<PathBuf, SyncError> {
    let rel = validate_relative_path(rel_path)?;
    let state = load_folder_state(cfg, folder_id)?;
    let (discarded_path, timestamp) =
        if let Some(conflict) = state.conflicts.iter().find(|c| c.path == rel_path) {
            (conflict.discarded_path.clone(), conflict.at)
        } else {
            find_latest_discarded(&cfg.resolved_state_dir(), folder_id, &rel).ok_or_else(|| {
                SyncError::refused(format!(
                    "no discarded backup for '{rel_path}' in folder '{folder_id}'"
                ))
            })?
        };
    let current_path = state.path.join(&rel);
    write_unified_review_diff(
        &current_path,
        "conflict",
        &timestamp.to_string(),
        &[
            format!(
                "foldersync conflict in {}: {}",
                sanitize_line(folder_id, false),
                sanitize_line(rel_path, false)
            ),
            format!(
                "--- laptop (discarded: {})",
                sanitize_line(&discarded_path.display().to_string(), false)
            ),
            format!(
                "+++ current (from {})",
                sanitize_line(&cfg.remote_display_name(), false)
            ),
        ],
        &read_preview_text(&discarded_path),
        &read_preview_text(&current_path),
        rel_path,
    )
}

/// Name of a new directory for what a sync at `timestamp` discards.
fn discarded_dir_name(timestamp: u64) -> String {
    let subsec_nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    format!("{timestamp}-{subsec_nanos:09}")
}

fn parse_discarded_dir_key(name: &str) -> Option<(u64, u32)> {
    match name.split_once('-') {
        Some((secs, nanos)) => Some((secs.parse().ok()?, nanos.parse().ok()?)),
        None => Some((name.parse().ok()?, 0)),
    }
}

fn find_latest_discarded(state_dir: &Path, folder_id: &str, rel: &Path) -> Option<(PathBuf, u64)> {
    let dir = discarded_dir(state_dir, folder_id);
    let mut timestamps: Vec<((u64, u32), PathBuf)> = fs::read_dir(dir)
        .ok()?
        .filter_map(Result::ok)
        .filter_map(|e| {
            let key = parse_discarded_dir_key(e.file_name().to_str()?)?;
            Some((key, e.path()))
        })
        .collect();
    timestamps.sort_by_key(|b| std::cmp::Reverse(b.0));
    for ((ts, _), ts_dir) in timestamps {
        let candidate = ts_dir.join(rel);
        if fs::symlink_metadata(&candidate).is_ok() {
            return Some((candidate, ts));
        }
    }
    None
}

/// Writes a sanitized unified `.diff` for a held incoming item and binds its reviewed SHA-256 into
/// `FolderState` so `approve` cannot promote content that changed after review.
pub fn write_held_diff(cfg: &Config, folder_id: &str, item_id: &str) -> Result<PathBuf, SyncError> {
    let state_dir = cfg.resolved_state_dir();
    let _lock = acquire_state_lock(&state_dir)?;
    let mut state = load_folder_state(cfg, folder_id)?;
    let idx = state
        .held_items
        .iter()
        .position(|h| h.id == item_id || h.path == item_id)
        .ok_or_else(|| {
            SyncError::refused(format!("no held item '{item_id}' in folder '{folder_id}'"))
        })?;
    let rel = validate_relative_path(&state.held_items[idx].path)?;
    let current_path = state.path.join(&rel);
    let staged_hash = state.held_items[idx]
        .staged_path
        .as_deref()
        .map(sha256_entry)
        .transpose()?;

    let item = &state.held_items[idx];
    let incoming = item.staged_path.as_deref().map_or_else(
        || "(staged incoming file unavailable)\n".to_owned(),
        read_preview_text,
    );
    let mut header_lines = vec![
        format!(
            "foldersync held item {} in {}: {}",
            sanitize_line(&item.id, false),
            sanitize_line(folder_id, false),
            sanitize_line(&item.path, false)
        ),
        format!("reason: {}", sanitize_line(&item.reason, false)),
    ];
    if let Ok(meta) = fs::symlink_metadata(&current_path) {
        header_lines.push(format!(
            "current-mode: {:04o}",
            meta.permissions().mode() & 0o777
        ));
    }
    if let Some(staged) = item.staged_path.as_deref()
        && let Ok(meta) = fs::symlink_metadata(staged)
    {
        header_lines.push(format!(
            "staged-mode: {:04o}",
            meta.permissions().mode() & 0o777
        ));
    }
    if let Some(hash) = &staged_hash {
        header_lines.push(format!("staged-sha256: {hash}"));
    }
    let diff_path = write_unified_review_diff(
        &current_path,
        "held",
        &item.id,
        &header_lines,
        &read_preview_text(&current_path),
        &incoming,
        &item.path,
    )?;

    // Record the reviewed digest only once the diff exists, so a failed write can never make an
    // unreviewed item eligible for hashless approval.
    if staged_hash.is_some() {
        state.held_items[idx].staged_sha256 = staged_hash;
        state.save(&state_dir)?;
    }
    Ok(diff_path)
}

/// Approves a held incoming item: verifies the staged file exists and matches the reviewed
/// SHA-256 (including permissions), validates `.sync.toml` as a regular file before replacement,
/// promotes safely within the folder root without traversing symlinks, persists updated state
/// under folder + state locks, and then deletes the staging source.
pub fn approve_held_item(
    cfg: &Config,
    folder_id: &str,
    item_id: &str,
    expected_sha256: Option<&str>,
) -> Result<(), SyncError> {
    let state_dir = cfg.resolved_state_dir();
    // Consistent lock ordering: folder sync lock before `.state.lock`.
    let folder_lock =
        FolderLock::acquire(&state_dir, &load_folder_state(cfg, folder_id)?.rel_home)?;
    let _lock = acquire_state_lock(&state_dir)?;
    let mut state = load_folder_state(cfg, folder_id)?;
    folder_lock.ensure_covers(&state.rel_home)?;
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
    let staged_meta = fs::symlink_metadata(staged).map_err(|_| {
        SyncError::refused(format!(
            "staged file for held item '{}' is missing or unreadable: {}",
            item.id,
            staged.display()
        ))
    })?;

    let actual_sha = sha256_entry(staged)?;
    if let Some(expected) = expected_sha256
        && actual_sha != expected
    {
        return Err(SyncError::refused(format!(
            "held item '{}' changed since expected snapshot (expected {}, got {actual_sha}); review again before approving",
            item.id, expected
        )));
    }
    match &item.staged_sha256 {
        Some(reviewed) if *reviewed != actual_sha => {
            return Err(SyncError::refused(format!(
                "held item '{}' changed after review (reviewed {reviewed}, current {actual_sha}); review again before approving",
                item.id
            )));
        }
        None if expected_sha256.is_none() => {
            return Err(SyncError::refused(format!(
                "held item '{}' has not been reviewed yet (run `foldersync review {} {}` or pass --expected-sha256)",
                item.id, folder_id, item.id
            )));
        }
        _ => {}
    }

    // Fully validate a staged `.sync.toml` (regular file, contents, folder placement, and ID)
    // BEFORE replacing the live manifest, so a refused manifest never reaches the folder.
    let manifest_acceptance = if item.path == MANIFEST_FILE {
        if staged_meta.file_type().is_symlink() || !staged_meta.is_file() {
            return Err(SyncError::refused(format!(
                "refusing to promote non-regular file as {MANIFEST_FILE}"
            )));
        }
        let staged_manifest = ValidatedManifest::load_file(staged)?;
        Some(prepare_acceptance_of(cfg, &state.path, staged_manifest)?)
    } else {
        None
    };

    let rel = validate_relative_path(&item.path)?;
    let _ = copy_entry_under_root(staged, &state.path, &rel)?;

    if let Some(accepted) = manifest_acceptance {
        commit_acceptance(cfg, &accepted)?;
        if accepted.folder_id != state.folder_id {
            // A rename migrated the state (with rewritten backup paths); continue from that copy.
            state = FolderState::load(&state_dir, &accepted.folder_id)?.unwrap_or_else(|| {
                let mut renamed = state.clone();
                renamed.folder_id = accepted.folder_id;
                renamed
            });
        }
    }

    state.held_items.remove(idx);
    state.save(&state_dir)?;

    // Only remove the staging source AFTER state is committed so failed writes remain retryable.
    let _ = if staged_meta.is_dir() && !staged_meta.file_type().is_symlink() {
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
    const MAX_PREVIEW_BYTES: u64 = 2 * 1024 * 1024;
    let Ok(meta) = fs::symlink_metadata(path) else {
        return "(absent)\n".to_owned();
    };
    if meta.file_type().is_symlink() {
        return match fs::read_link(path) {
            Ok(target) => format!(
                "(symlink -> {})\n",
                sanitize_line(&target.to_string_lossy(), false)
            ),
            Err(_) => "(unreadable symlink)\n".to_owned(),
        };
    }
    if meta.is_dir() {
        let mut names: Vec<String> = fs::read_dir(path)
            .ok()
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .take(100)
            .map(|e| sanitize_line(&e.file_name().to_string_lossy(), false))
            .collect();
        names.sort();
        return if names.is_empty() {
            "(empty directory)\n".to_owned()
        } else {
            format!("(directory)\n{}\n", names.join("\n"))
        };
    }
    let Ok(f) = File::open(path) else {
        return "(unreadable file)\n".to_owned();
    };
    let mut bytes = Vec::new();
    if f.take(MAX_PREVIEW_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return "(unreadable file)\n".to_owned();
    }
    let truncated = (bytes.len() as u64) > MAX_PREVIEW_BYTES;
    if truncated {
        bytes.truncate(MAX_PREVIEW_BYTES as usize);
    }
    if bytes.contains(&0) {
        return format!("(binary file, {} bytes)\n", meta.len());
    }
    let mut text = String::from_utf8_lossy(&bytes).into_owned();
    if truncated {
        text.push_str("\n(preview truncated at 2 MiB)\n");
    }
    text
}

fn resolve_sync_targets(
    cfg: &Config,
    selected: &[String],
) -> Result<LenientManifestLoad, SyncError> {
    let state_dir = cfg.resolved_state_dir();
    let (all, damaged) = AcceptedManifest::load_all_lenient(&state_dir)?;
    if selected.is_empty() {
        // Sync only enrolled folders (plus any folder with a damaged state file so errors surface).
        let enrolled: Vec<AcceptedManifest> = all
            .into_iter()
            .filter(|a| match FolderState::load(&state_dir, &a.folder_id) {
                Ok(Some(s)) => s.enrolled,
                Ok(None) => false,
                Err(_) => true,
            })
            .collect();
        return Ok((enrolled, damaged));
    }
    let chosen = selected
        .iter()
        .map(|query| {
            let canon = realpath_lossy(Path::new(query));
            let acc = all
                .iter()
                .find(|a| a.folder_id == *query || a.path == canon)
                .cloned()
                .ok_or_else(|| {
                    SyncError::refused(format!(
                        "'{query}' is not an enrolled folder (run `foldersync enroll {query}`)"
                    ))
                })?;
            match FolderState::load(&state_dir, &acc.folder_id) {
                Ok(Some(s)) if s.enrolled => Ok(acc),
                Err(_) => Ok(acc),
                Ok(_) => Err(SyncError::refused(format!(
                    "folder '{}' is accepted but not enrolled (run `foldersync enroll {}`)",
                    acc.folder_id,
                    acc.path.display()
                ))),
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((chosen, damaged))
}

/// Fails closed on groups, which sync cannot handle yet (#7).
fn ensure_manifest_supported(manifest: &ValidatedManifest) -> Result<(), SyncError> {
    if manifest.raw.group.is_some() {
        return Err(SyncError::refused(
            "manifests declaring [group] cannot be enrolled or synced yet (tracked in #7)",
        ));
    }
    Ok(())
}

/// Resolves folder ID using the same identity policy as discovery:
/// 1. Preserve an existing accepted ID for this exact canonical path (unless manifest explicitly renamed it).
/// 2. Use preferred ID (`name`, `group.name`, or basename) if unused by any other folder.
/// 3. Fall back to `rel_home` on collision, refusing if `rel_home` is also already taken.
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

    let reg = Registry::load(&cfg.resolved_cache_dir()).ok();
    let discovered = if cfg.roots.is_empty() {
        None
    } else {
        discover_folders_with_known(&cfg.expanded_roots(), &HashMap::new()).ok()
    };

    let id_taken = |candidate: &str| -> bool {
        if accepted_all
            .iter()
            .any(|a| a.folder_id == candidate && a.path != canon_path)
        {
            return true;
        }
        if let Some(r) = &reg
            && r.folders
                .iter()
                .any(|f| f.id == candidate && f.path != canon_path)
        {
            return true;
        }
        if let Some(list) = &discovered
            && list.iter().any(|f| {
                f.path != canon_path
                    && (f.id == candidate
                        || preferred_folder_id(&f.path, &f.rel_home, &f.manifest) == candidate)
            })
        {
            return true;
        }
        false
    };

    let preferred = preferred_folder_id(canon_path, rel_home, manifest);
    if !id_taken(&preferred) {
        return Ok(preferred);
    }
    let fallback = folder_storage_key(rel_home);
    if !id_taken(&fallback) {
        return Ok(fallback);
    }
    Err(SyncError::refused(format!(
        "duplicate folder ID '{fallback}' for {} (both preferred ID '{preferred}' and fallback '{fallback}' are already used by another folder); set a unique `name` in .sync.toml",
        canon_path.display()
    )))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::LockedDir;

    fn incoming(status: &str, path: &str) -> PlannedAction {
        PlannedAction {
            direction: SyncDirection::ServerToLaptop,
            is_conflict: false,
            left_status: String::new(),
            right_status: status.to_owned(),
            path: path.to_owned(),
        }
    }

    fn incoming_delete(path: &str) -> PlannedAction {
        incoming("deleted", path)
    }

    fn mass_delete_guard(replicas: ReplicaScope<'_>) -> MassDeleteGuard<'_> {
        MassDeleteGuard {
            replicas,
            scope: &SyncScope::Everything,
            baseline: GuardBaseline::new(
                replicas.list(ReplicaSide::Laptop).unwrap(),
                replicas.list(ReplicaSide::Server).unwrap(),
            ),
        }
    }

    fn files(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| (*n).to_owned()).collect()
    }

    fn affected_count(actions: &[PlannedAction], side_files: &[String]) -> usize {
        DestructiveTargets::for_side(ReplicaSide::Laptop, actions)
            .affected(side_files)
            .0
    }

    #[test]
    fn a_hook_problem_is_notified_beside_a_blocked_deletion() {
        let mut report = FolderSyncReport::failed("app", "blocked; start failed".to_owned());
        report.outcome = SyncOutcome::MassDeleteBlocked;
        report.mass_delete = Some(MassDeleteRecord {
            side: "laptop".to_owned(),
            delete_count: 9,
            total_count: 10,
            sample_paths: Vec::new(),
            at: 0,
        });
        report.hook_problem = Some("start failed".to_owned());
        let (summary, _, _) = build_sync_notification(&[report]);
        assert_eq!(
            summary.as_deref(),
            Some("app: stopped (would delete 9/10 files on laptop); app: start failed")
        );
    }

    #[test]
    fn counts_deleted_files_descendants_and_replaced_paths_by_ancestor_index() {
        let side = files(&[
            "a",
            "ab/x",
            "dir/f",
            "dir/sub/g",
            "rep",
            "rep/inner",
            "keep",
            "now-dir",
        ]);
        // `a` deletes only itself (not the sibling prefix `ab/`), `dir` deletes its whole tree.
        let deletes = [incoming_delete("a"), incoming_delete("dir")];
        assert_eq!(affected_count(&deletes, &side), 3);
        // A directory replaced by a file destroys strict descendants only, never the path itself.
        assert_eq!(affected_count(&[incoming("new file", "rep")], &side), 1);
        assert_eq!(affected_count(&[incoming("new file", "missing")], &side), 0);
        // A file replaced by a directory destroys that file, whichever directory status Unison
        // reports; a directory never destroys files below it.
        assert_eq!(affected_count(&[incoming("new dir", "now-dir")], &side), 1);
        assert_eq!(affected_count(&[incoming("chgd dir", "now-dir")], &side), 1);
        assert_eq!(affected_count(&[incoming("new dir", "dir")], &side), 0);
        // Outgoing actions never destroy laptop files.
        let mut outgoing = incoming("new dir", "now-dir");
        outgoing.direction = SyncDirection::LaptopToServer;
        outgoing.left_status = "new dir".to_owned();
        assert_eq!(affected_count(&[outgoing], &side), 0);
        assert_eq!(strict_ancestors("a/b/c").collect::<Vec<_>>(), ["a", "a/b"]);
    }

    #[test]
    fn guard_blocks_files_replaced_by_directories_and_samples_only_destroyers() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("laptop");
        let remote_home = tmp.path().join("remote");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(remote_home.join("f")).unwrap();
        for i in 0..6 {
            fs::write(root.join(format!("f{i}.txt")), "v").unwrap();
        }
        let manifest = ValidatedManifest::parse_str("", Path::new(MANIFEST_FILE)).unwrap();
        let transport = RemoteTransport::Local { home: remote_home };
        let replicas = ReplicaScope {
            local_root: &root,
            rel_home: "f",
            transport: &transport,
            manifest: &manifest,
            pass: SyncPass::Guarded,
        };
        let cfg = Config::default();
        let guard = mass_delete_guard(replicas);

        // Ordinary updates come first in the plan but must not crowd out the destructive paths.
        let mut plan = vec![incoming("changed", "f0.txt"), incoming("changed", "f1.txt")];
        plan.extend((2..6).map(|i| incoming("new dir", &format!("f{i}.txt"))));
        let md = guard
            .check(&cfg, &plan)
            .unwrap()
            .expect("replacing 4 of 6 files with directories must be blocked");
        assert_eq!((md.delete_count, md.total_count), (4, 6));
        assert_eq!(md.sample_paths, ["f2.txt", "f3.txt", "f4.txt", "f5.txt"]);
    }

    #[test]
    fn guard_counts_only_files_unison_propagates_and_present_before_detection() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("laptop");
        let remote_home = tmp.path().join("remote");
        fs::create_dir_all(root.join("nested")).unwrap();
        fs::create_dir_all(remote_home.join("f")).unwrap();
        fs::write(root.join("synced.txt"), "s").unwrap();
        fs::write(root.join(".envrc"), "e").unwrap();
        fs::write(root.join("nested/.envrc"), "e").unwrap();
        fs::write(root.join(MANIFEST_FILE), "").unwrap();
        fs::write(root.join("skip.log"), "l").unwrap();
        std::os::unix::fs::symlink("synced.txt", root.join("link")).unwrap();

        let manifest =
            ValidatedManifest::parse_str("exclude = [\"*.log\"]\n", Path::new(MANIFEST_FILE))
                .unwrap();
        let transport = RemoteTransport::Local { home: remote_home };
        let replicas = ReplicaScope {
            local_root: &root,
            rel_home: "f",
            transport: &transport,
            manifest: &manifest,
            pass: SyncPass::Guarded,
        };
        let cfg = Config::default();

        // One synced file plus ignored `.envrc`, manifest, excluded and symlink entries: deleting
        // the synced file deletes everything Unison propagates, so the guard must block it.
        assert_eq!(
            replicas.list(ReplicaSide::Laptop).unwrap().files,
            ["synced.txt"]
        );
        let guard = mass_delete_guard(replicas);
        let md = guard
            .check(&cfg, &[incoming_delete("synced.txt")])
            .unwrap()
            .expect("deleting the only synced file must be blocked");
        assert_eq!((md.delete_count, md.total_count), (1, 1));

        // Files that appear after the baseline (during update detection) do not dilute the share.
        for i in 0..9 {
            fs::write(root.join(format!("old{i}.txt")), "o").unwrap();
        }
        let guard = mass_delete_guard(replicas);
        for i in 0..11 {
            fs::write(root.join(format!("late{i}.txt")), "n").unwrap();
        }
        let plan: Vec<PlannedAction> = (0..9)
            .map(|i| incoming_delete(&format!("old{i}.txt")))
            .collect();
        let md = guard
            .check(&cfg, &plan)
            .unwrap()
            .expect("9 of 10 files deleted must stay blocked");
        assert_eq!((md.delete_count, md.total_count), (9, 10));
    }

    #[test]
    fn guard_skips_unreadable_excluded_dirs_but_fails_on_unreadable_synced_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let laptop = tmp.path().join("laptop");
        let remote_home = tmp.path().join("remote");
        let server = remote_home.join("f");
        let manifest = ValidatedManifest::parse_str(
            "exclude = [\"private/\", \"generated\"]\n",
            Path::new(MANIFEST_FILE),
        )
        .unwrap();
        let transport = RemoteTransport::Local { home: remote_home };
        let replicas = ReplicaScope {
            local_root: &laptop,
            rel_home: "f",
            transport: &transport,
            manifest: &manifest,
            pass: SyncPass::Guarded,
        };

        let mut locks = Vec::new();
        for root in [&laptop, &server] {
            for dir in [
                "data",
                "node_modules/pkg",
                "private",
                "generated/sub",
                "nested/.envrc",
            ] {
                fs::create_dir_all(root.join(dir)).unwrap();
            }
            fs::write(root.join("data/synced.txt"), "s").unwrap();
            fs::write(root.join("generated/sub/out.txt"), "g").unwrap();
            // Built-in cache exclude, user exclude, a directory under a non-directory-only
            // exclude, and a guarded-sync ignored name: none of them may block the guard.
            for dir in ["node_modules", "private", "generated/sub", "nested/.envrc"] {
                let Some(lock) = LockedDir::lock(&root.join(dir)) else {
                    return;
                };
                locks.push(lock);
            }
        }
        assert_eq!(
            replicas.list(ReplicaSide::Laptop).unwrap().files,
            ["data/synced.txt"]
        );
        assert_eq!(
            replicas.list(ReplicaSide::Server).unwrap().files,
            ["data/synced.txt"]
        );

        // An unreadable directory that sync propagates must still fail closed on either side.
        for (side, root) in [
            (ReplicaSide::Laptop, &laptop),
            (ReplicaSide::Server, &server),
        ] {
            let _data = LockedDir::lock(&root.join("data")).unwrap();
            let err = replicas.list(side).unwrap_err().to_string();
            assert!(err.contains("data"), "{err}");
        }
    }
}
