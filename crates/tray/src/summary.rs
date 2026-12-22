//! Pure badge summarization and detail formatting across fetch-guard, foldersync, and lockdown.

use fetch_guard::tray::format::{
    BadgeColor, MAX_LINE_WIDTH, clip, llm_problem, needs_attention as fg_needs_attention, plural,
    repo_lines,
};
use foldersync::status::{FolderStatus, LOCK_SKIP_ALERT, SyncOutcome};

use crate::lockdown::LockdownItem;
use crate::sources::TraySnapshot;

/// Computed tray badge and tooltip summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraySummary {
    pub color: BadgeColor,
    pub badge_text: String,
    pub tooltip_lines: Vec<String>,
    pub total_waiting: usize,
}

/// Computes the unified quiet badge and tooltip lines from all three sources.
#[must_use]
pub fn summarize_tray(snapshot: &TraySnapshot, initialized: bool) -> TraySummary {
    if !initialized {
        return TraySummary {
            color: BadgeColor::Grey,
            badge_text: "?".to_owned(),
            tooltip_lines: vec!["Checking…".to_owned()],
            total_waiting: 0,
        };
    }

    let mut lines = Vec::new();
    let mut critical = false;
    let mut has_problem = false;
    let mut waiting_count: usize = 0;

    // 1. Unfinished lockdown rows (highest urgency). Rows with an unknown status count too, so
    //    the tray is never green while a lockdown is still running.
    if let Some(lockdown) = &snapshot.lockdown {
        let unfinished = lockdown.unfinished_items();
        if !unfinished.is_empty() {
            critical = true;
            waiting_count += unfinished.len();
            lines.push(format!("Lockdown: {} unfinished item(s)", unfinished.len()));
            for item in unfinished.iter().take(4) {
                lines.push(clip(
                    &format!("  {} ({})", item.id, item.kind_label()),
                    MAX_LINE_WIDTH,
                ));
            }
        }
    }
    if let Some(err) = &snapshot.lockdown_error {
        has_problem = true;
        lines.push(clip(
            &format!("Lockdown status error: {err}"),
            MAX_LINE_WIDTH,
        ));
    }

    // 2. foldersync folders & delivered secrets.
    if let Some(fs) = &snapshot.foldersync {
        for folder in &fs.folders {
            if folder.mass_delete.is_some() {
                critical = true;
            }
            if folder.needs_attention() {
                waiting_count += folder_attention_weight(folder);
                if folder.error.is_some()
                    || folder.manifest_error.is_some()
                    || folder.outcome == SyncOutcome::Error
                    || folder.consecutive_lock_skips >= LOCK_SKIP_ALERT
                    || folder.missing_secrets.values().any(|v| !v.is_empty())
                    || !folder.secret_check_errors.is_empty()
                {
                    has_problem = true;
                }
                let first = folder_status_lines(folder)
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| "Needs attention".to_owned());
                lines.push(clip(&format!("{}: {first}", folder.id), MAX_LINE_WIDTH));
            }
        }
        let missing_delivered: usize = fs.missing_delivered_secrets.values().map(Vec::len).sum();
        if missing_delivered > 0 {
            has_problem = true;
            waiting_count += missing_delivered;
            lines.push(format!(
                "Missing delivered credentials: {missing_delivered}"
            ));
        }
        for (host, err) in &fs.delivered_check_errors {
            has_problem = true;
            lines.push(clip(
                &format!("Credential check error on {host}: {err}"),
                MAX_LINE_WIDTH,
            ));
        }
        for err in &fs.snapshot_errors {
            has_problem = true;
            lines.push(clip(
                &format!("Accepted snapshot error: {err}"),
                MAX_LINE_WIDTH,
            ));
        }
    }
    if let Some(err) = &snapshot.foldersync_error {
        has_problem = true;
        lines.push(clip(&format!("foldersync error: {err}"), MAX_LINE_WIDTH));
    }

    // 3. fetch-guard repositories.
    if let Some(repos) = &snapshot.fetch_guard {
        for repo in repos {
            if !fg_needs_attention(repo) {
                continue;
            }
            if repo.status.rewritten {
                critical = true;
            }
            if repo.status.error.is_some()
                || repo.status.fetch.error.is_some()
                || repo.status.push.error.is_some()
                || llm_problem(repo)
            {
                has_problem = true;
            }
            if repo.pending {
                waiting_count += 1;
            }
            let first = repo_lines(repo).into_iter().next().unwrap_or_default();
            lines.push(clip(
                &format!("{}: {first}", repo.status.name),
                MAX_LINE_WIDTH,
            ));
        }
    }
    if let Some(err) = &snapshot.fetch_guard_error {
        has_problem = true;
        lines.push(clip(&format!("fetch-guard error: {err}"), MAX_LINE_WIDTH));
    }

    let any_source_loaded = snapshot.fetch_guard.is_some()
        || snapshot.foldersync.is_some()
        || snapshot.lockdown.is_some();
    if !any_source_loaded && has_problem {
        return TraySummary {
            color: BadgeColor::Grey,
            badge_text: "?".to_owned(),
            tooltip_lines: lines,
            total_waiting: 0,
        };
    }

    if lines.is_empty() {
        let mut clean_parts = Vec::new();
        if let Some(fs) = &snapshot.foldersync {
            clean_parts.push(plural(fs.folders.len(), "folder", None));
        }
        if let Some(repos) = &snapshot.fetch_guard {
            clean_parts.push(plural(repos.len(), "repository", Some("repositories")));
        }
        let summary_line = if clean_parts.is_empty() {
            "Everything up to date".to_owned()
        } else {
            format!("{} up to date", clean_parts.join(", "))
        };
        return TraySummary {
            color: BadgeColor::Green,
            badge_text: "✓".to_owned(),
            tooltip_lines: vec![summary_line],
            total_waiting: 0,
        };
    }

    let badge_text = if waiting_count > 0 {
        waiting_count.min(99).to_string()
    } else {
        "!".to_owned()
    };

    let color = if critical {
        BadgeColor::Red
    } else if has_problem {
        BadgeColor::Amber
    } else {
        BadgeColor::Blue
    };

    TraySummary {
        color,
        badge_text,
        tooltip_lines: lines,
        total_waiting: waiting_count,
    }
}

fn folder_attention_weight(folder: &FolderStatus) -> usize {
    let held = folder.held_items.len();
    let conflicts = folder.conflicts.len();
    let missing: usize = folder.missing_secrets.values().map(Vec::len).sum();
    let extra = usize::from(folder.mass_delete.is_some())
        + usize::from(!folder.unpushed_work.is_empty())
        + usize::from(folder.consecutive_lock_skips >= LOCK_SKIP_ALERT)
        + usize::from(folder.manifest_changed)
        + usize::from(folder.manifest_error.is_some())
        + usize::from(!folder.secret_check_errors.is_empty())
        + usize::from(folder.error.is_some());
    (held + conflicts + missing + extra).max(1)
}

/// Concise human-readable status lines for one `foldersync` folder, most urgent first.
#[must_use]
pub fn folder_status_lines(folder: &FolderStatus) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(md) = &folder.mass_delete {
        lines.push(format!(
            "Stopped: would delete {}/{} files on {}",
            md.delete_count, md.total_count, md.side
        ));
    }
    if !folder.held_items.is_empty() {
        lines.push(format!(
            "{} held for review",
            plural(folder.held_items.len(), "incoming file", None)
        ));
    }
    if !folder.conflicts.is_empty() {
        lines.push(format!(
            "{} (laptop copy in discarded/)",
            plural(folder.conflicts.len(), "conflict", None)
        ));
    }
    if let Some(merr) = &folder.manifest_error {
        lines.push(format!("Manifest error: {merr}"));
    } else if folder.manifest_changed {
        lines.push("On-disk .sync.toml changed (not yet accepted)".to_owned());
    }
    for unpushed in &folder.unpushed_work {
        lines.push(format!(
            "Unpushed work on {}: {}",
            unpushed.host, unpushed.summary
        ));
    }
    if folder.consecutive_lock_skips >= LOCK_SKIP_ALERT {
        lines.push(format!(
            "Skipped {} hours in a row (lock busy)",
            folder.consecutive_lock_skips
        ));
    }
    for (host, list) in &folder.missing_secrets {
        for sec in list {
            lines.push(format!("Missing secret on {host}: {}", sec.id));
        }
    }
    for (host, err) in &folder.secret_check_errors {
        lines.push(format!("Secret check failed on {host}: {err}"));
    }
    if let Some(err) = &folder.error {
        lines.push(format!("Sync error: {err}"));
    }
    if lines.is_empty() {
        lines.push("Up to date".to_owned());
    }
    lines
}

/// Detail lines for one unfinished lockdown row.
#[must_use]
pub fn lockdown_item_detail_lines(item: &LockdownItem, default_host: Option<&str>) -> Vec<String> {
    let mut lines = Vec::new();
    let host = item.host.as_deref().or(default_host).unwrap_or("host");
    lines.push(format!(
        "Status: {} (plugin: {}, host: {host})",
        item.kind_label(),
        if item.plugin.is_empty() {
            "unknown"
        } else {
            &item.plugin
        }
    ));
    if let Some(reason) = &item.reason
        && !reason.is_empty()
    {
        lines.push(format!("Reason: {reason}"));
    }
    if let Some(steps) = &item.steps
        && !steps.is_empty()
    {
        for line in steps.lines().take(4) {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                lines.push(trimmed.to_owned());
            }
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use foldersync::status::{
        FolderStatus, FoldersyncStatusReport, MissingSecret, MissingSecretKind, SyncOutcome,
        UnpushedWorkState,
    };

    use super::*;
    use crate::lockdown::{LockdownItemStatus, LockdownStatus};

    #[test]
    fn summarizes_clean_amber_blue_and_red_states() {
        let checking = summarize_tray(&TraySnapshot::default(), false);
        assert_eq!(checking.color, BadgeColor::Grey);
        assert_eq!(checking.badge_text, "?");

        let clean_snap = TraySnapshot {
            foldersync: Some(FoldersyncStatusReport {
                local_host: "laptop".to_owned(),
                remote_host: "cc".to_owned(),
                remote_checked: true,
                remote_reachable: true,
                remote_error: None,
                folders: vec![],
                missing_delivered_secrets: BTreeMap::new(),
                delivered_check_errors: BTreeMap::new(),
                snapshot_errors: Vec::new(),
                discovery_error: None,
            }),
            ..TraySnapshot::default()
        };
        let clean = summarize_tray(&clean_snap, true);
        assert_eq!(clean.color, BadgeColor::Green);
        assert_eq!(clean.badge_text, "✓");

        // Missing secret + unpushed work -> Amber with count.
        let mut missing_map = BTreeMap::new();
        missing_map.insert(
            "cc".to_owned(),
            vec![MissingSecret {
                id: "ScheduleLib/microsoft".to_owned(),
                host: "cc".to_owned(),
                kind: MissingSecretKind::FolderSecret,
                folder: Some("ScheduleLib".to_owned()),
                expected_paths: vec!["auth/microsoft/**".to_owned()],
            }],
        );
        let folder = FolderStatus {
            id: "ScheduleLib".to_owned(),
            path: PathBuf::from("/home/u/ScheduleLib"),
            rel_home: "ScheduleLib".to_owned(),
            enrolled: true,
            accepted: true,
            manifest_changed: false,
            manifest_error: None,
            last_sync_at: Some(10),
            outcome: SyncOutcome::Ok,
            last_transferred: 0,
            last_skipped: 0,
            last_failed: 0,
            conflicts: vec![],
            mass_delete: None,
            unpushed_work: vec![UnpushedWorkState {
                host: "cc".to_owned(),
                commits_ahead: 2,
                dirty: false,
                summary: "2 unpushed commits".to_owned(),
            }],
            consecutive_lock_skips: 0,
            held_items: vec![],
            missing_secrets: missing_map,
            secret_check_errors: BTreeMap::new(),
            error: None,
        };
        let amber_snap = TraySnapshot {
            foldersync: Some(FoldersyncStatusReport {
                local_host: "laptop".to_owned(),
                remote_host: "cc".to_owned(),
                remote_checked: true,
                remote_reachable: true,
                remote_error: None,
                folders: vec![folder],
                missing_delivered_secrets: BTreeMap::new(),
                delivered_check_errors: BTreeMap::new(),
                snapshot_errors: Vec::new(),
                discovery_error: None,
            }),
            ..TraySnapshot::default()
        };
        let amber = summarize_tray(&amber_snap, true);
        assert_eq!(amber.color, BadgeColor::Amber);
        assert_eq!(amber.total_waiting, 2);

        // Pending lockdown item escalates badge to Red.
        let mut red_snap = amber_snap;
        red_snap.lockdown = Some(LockdownStatus {
            host: Some("cc".to_owned()),
            started_at: Some(10),
            items: vec![LockdownItem {
                id: "ms/account".to_owned(),
                plugin: "microsoft".to_owned(),
                host: Some("cc".to_owned()),
                status: LockdownItemStatus::Manual,
                reason: None,
                steps: Some("Sign out".to_owned()),
                url: None,
                confirmed: false,
                confirmed_at: None,
                extra: BTreeMap::new(),
            }],
            extra: BTreeMap::new(),
        });
        let red = summarize_tray(&red_snap, true);
        assert_eq!(red.color, BadgeColor::Red);
        assert_eq!(red.total_waiting, 3);
    }

    #[test]
    fn unfinished_lockdown_row_with_unknown_status_is_never_green() {
        let lockdown = LockdownStatus {
            host: Some("cc".to_owned()),
            started_at: Some(10),
            items: vec![LockdownItem {
                id: "ms/account".to_owned(),
                plugin: "microsoft".to_owned(),
                host: None,
                status: LockdownItemStatus::Other("retrying".to_owned()),
                reason: None,
                steps: None,
                url: None,
                confirmed: false,
                confirmed_at: None,
                extra: BTreeMap::new(),
            }],
            extra: BTreeMap::new(),
        };
        assert!(lockdown.pending_items().is_empty());
        let summary = summarize_tray(
            &TraySnapshot {
                lockdown: Some(lockdown),
                ..TraySnapshot::default()
            },
            true,
        );
        assert_eq!(summary.color, BadgeColor::Red);
        assert_eq!(summary.total_waiting, 1);
        assert!(summary.tooltip_lines[1].contains("ms/account (retrying)"));
    }
}
