//! Friction-budget notification engine: fires a desktop notification at most once per change of
//! state, never on repeated polls with identical state, and never spawns popups.

use std::collections::HashMap;
use std::sync::mpsc::{self, Sender};
use std::thread;

use fetch_guard::tray::format::escape_notification_body;
use foldersync::notify::{Urgency, send_on_connection};
use review_view::sanitize_line;

use crate::launch::kde_integration_enabled;
use crate::sources::TraySnapshot;

const APP_TITLE: &str = "Foldersync";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyMessage {
    pub title: String,
    pub body: String,
    pub level: Urgency,
    pub sticky: bool,
}

impl NotifyMessage {
    fn new(section: &str, body: String, level: Urgency, sticky: bool) -> Self {
        Self {
            title: format!("{APP_TITLE} — {section}"),
            body,
            level,
            sticky,
        }
    }
}

/// Pure state-change tracker enforcing the friction budget ("a notification only once per change
/// of state, never every hour").
#[derive(Debug, Default)]
pub struct NotificationTracker {
    seeded: bool,
    last_states: HashMap<String, String>,
}

impl NotificationTracker {
    /// Returns notifications ONLY for state keys that newly entered or changed since the last
    /// poll. The first call seeds the baseline silently (quiet badge on startup).
    pub fn diff(&mut self, snapshot: &TraySnapshot) -> Vec<NotifyMessage> {
        let current = snapshot_state_map(snapshot);
        if !self.seeded {
            self.seeded = true;
            self.last_states = current.into_iter().map(|(k, (fp, _))| (k, fp)).collect();
            return Vec::new();
        }
        let mut keys: Vec<&String> = current.keys().collect();
        keys.sort();
        let mut messages = Vec::new();
        let mut next = HashMap::with_capacity(current.len());
        for key in keys {
            let (fp, msg) = &current[key];
            if self.last_states.get(key) != Some(fp) {
                messages.push(msg.clone());
            }
            next.insert(key.clone(), fp.clone());
        }
        self.last_states = next;
        messages
    }
}

fn snapshot_state_map(snapshot: &TraySnapshot) -> HashMap<String, (String, NotifyMessage)> {
    let mut map = HashMap::new();

    if let Some(lockdown) = &snapshot.lockdown {
        for item in lockdown.pending_items() {
            let detail = item
                .steps
                .as_deref()
                .or(item.reason.as_deref())
                .unwrap_or("requires confirmation");
            map.insert(
                format!("lockdown:{}", item.id),
                (
                    format!("{}:{detail}", item.kind_label()),
                    NotifyMessage::new(
                        "Lockdown",
                        format!("{} ({}): {detail}", item.id, item.kind_label()),
                        Urgency::Critical,
                        true,
                    ),
                ),
            );
        }
    }

    if let Some(repos) = &snapshot.fetch_guard {
        for repo in repos {
            let s = &repo.status;
            if s.rewritten {
                map.insert(
                    format!("fg:rewritten:{}", s.path),
                    (
                        s.remote.clone().unwrap_or_default(),
                        NotifyMessage::new(
                            "Git",
                            format!("{}: history was rewritten on the remote.", s.name),
                            Urgency::Critical,
                            true,
                        ),
                    ),
                );
            } else if !repo.flagged.is_empty() {
                map.insert(
                    format!("fg:flagged:{}", s.path),
                    (
                        format!(
                            "{}:{}",
                            s.remote.as_deref().unwrap_or(""),
                            repo.flagged.len()
                        ),
                        NotifyMessage::new(
                            "Git",
                            format!(
                                "{}: {} incoming commit(s) with {} flag(s) to review",
                                s.name,
                                s.incoming.len(),
                                repo.flagged.len()
                            ),
                            Urgency::Info,
                            false,
                        ),
                    ),
                );
            }
            if let Some(finished) = s.llm.finished {
                let verdict = s.llm.verdict.as_deref().unwrap_or("unknown");
                let level = if verdict == "clean" {
                    Urgency::Info
                } else {
                    Urgency::Warning
                };
                map.insert(
                    format!("fg:llm:{}", s.path),
                    (
                        format!("{finished}:{verdict}"),
                        NotifyMessage::new(
                            "Git",
                            format!("{}: LLM review {verdict}", s.name),
                            level,
                            false,
                        ),
                    ),
                );
            }
        }
    }

    if let Some(fs) = &snapshot.foldersync {
        for folder in &fs.folders {
            if let Some(md) = &folder.mass_delete {
                map.insert(
                    format!("fs:mass_delete:{}", folder.id),
                    (
                        format!("{}:{}:{}", md.side, md.delete_count, md.total_count),
                        NotifyMessage::new(
                            "Sync",
                            format!(
                                "{}: sync stopped (would delete {}/{} files on {})",
                                folder.id, md.delete_count, md.total_count, md.side
                            ),
                            Urgency::Critical,
                            true,
                        ),
                    ),
                );
            }
            if !folder.held_items.is_empty() {
                let fp = folder
                    .held_items
                    .iter()
                    .map(|h| h.id.as_str())
                    .collect::<Vec<_>>()
                    .join(",");
                map.insert(
                    format!("fs:held:{}", folder.id),
                    (
                        fp,
                        NotifyMessage::new(
                            "Sync",
                            format!(
                                "{}: {} incoming file(s) held for review",
                                folder.id,
                                folder.held_items.len()
                            ),
                            Urgency::Info,
                            false,
                        ),
                    ),
                );
            }
            if !folder.conflicts.is_empty() {
                let fp = folder
                    .conflicts
                    .iter()
                    .map(|c| format!("{}@{}", c.path, c.at))
                    .collect::<Vec<_>>()
                    .join(",");
                map.insert(
                    format!("fs:conflicts:{}", folder.id),
                    (
                        fp,
                        NotifyMessage::new(
                            "Sync",
                            format!(
                                "{}: {} conflict(s) (laptop version saved in discarded/)",
                                folder.id,
                                folder.conflicts.len()
                            ),
                            Urgency::Warning,
                            false,
                        ),
                    ),
                );
            }
            if folder.consecutive_lock_skips >= 6 {
                map.insert(
                    format!("fs:lock_skip:{}", folder.id),
                    (
                        "skipped-6plus".to_owned(),
                        NotifyMessage::new(
                            "Sync",
                            format!(
                                "{}: skipped {} hours in a row (lock busy)",
                                folder.id, folder.consecutive_lock_skips
                            ),
                            Urgency::Warning,
                            false,
                        ),
                    ),
                );
            }
            let missing: Vec<String> = folder
                .missing_secrets
                .iter()
                .flat_map(|(host, list)| list.iter().map(move |s| format!("{host}:{}", s.id)))
                .collect();
            if !missing.is_empty() {
                map.insert(
                    format!("fs:missing_secrets:{}", folder.id),
                    (
                        missing.join(","),
                        NotifyMessage::new(
                            "Secrets",
                            format!("{}: missing {} secret(s)", folder.id, missing.len()),
                            Urgency::Warning,
                            false,
                        ),
                    ),
                );
            }
        }

        let delivered: Vec<String> = fs
            .missing_delivered_secrets
            .iter()
            .flat_map(|(host, list)| list.iter().map(move |s| format!("{host}:{}", s.id)))
            .collect();
        if !delivered.is_empty() {
            map.insert(
                "fs:delivered_secrets".to_owned(),
                (
                    delivered.join(","),
                    NotifyMessage::new(
                        "Secrets",
                        format!(
                            "{} delivered credential(s) missing on host(s)",
                            delivered.len()
                        ),
                        Urgency::Warning,
                        false,
                    ),
                ),
            );
        }
    }

    map
}

#[must_use]
pub fn format_notification_body(body: &str) -> String {
    if kde_integration_enabled() {
        escape_notification_body(body)
    } else {
        sanitize_line(body, false)
    }
}

#[must_use]
pub fn start_notifier() -> Sender<NotifyMessage> {
    let (tx, rx) = mpsc::channel::<NotifyMessage>();
    thread::spawn(move || {
        let mut conn = None;
        while let Ok(msg) = rx.recv() {
            let body = format_notification_body(&msg.body);
            let title = sanitize_line(&msg.title, false);
            send_on_connection(&mut conn, APP_TITLE, &title, &body, msg.level, msg.sticky);
        }
    });
    tx
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use foldersync::status::{
        ConflictRecord, FolderStatus, FoldersyncStatusReport, HeldItem, SyncOutcome,
    };

    use super::*;
    use crate::lockdown::{LockdownItem, LockdownItemStatus, LockdownStatus};

    fn folder_with(mut f: impl FnMut(&mut FolderStatus)) -> TraySnapshot {
        let mut status = FolderStatus {
            id: "ScheduleLib".to_owned(),
            path: PathBuf::from("/home/u/ScheduleLib"),
            rel_home: "ScheduleLib".to_owned(),
            enrolled: true,
            accepted: true,
            manifest_changed: false,
            last_sync_at: Some(100),
            outcome: SyncOutcome::Ok,
            last_transferred: 0,
            last_skipped: 0,
            last_failed: 0,
            conflicts: vec![],
            mass_delete: None,
            unpushed_work: vec![],
            consecutive_lock_skips: 0,
            held_items: vec![],
            missing_secrets: BTreeMap::new(),
            error: None,
        };
        f(&mut status);
        TraySnapshot {
            foldersync: Some(FoldersyncStatusReport {
                local_host: "laptop".to_owned(),
                remote_host: "cc".to_owned(),
                remote_reachable: true,
                folders: vec![status],
                missing_delivered_secrets: BTreeMap::new(),
            }),
            ..TraySnapshot::default()
        }
    }

    #[test]
    fn friction_budget_notifies_only_once_per_state_change() {
        let mut tracker = NotificationTracker::default();
        let snap1 = folder_with(|s| {
            s.conflicts.push(ConflictRecord {
                path: "notes.txt".to_owned(),
                discarded_path: PathBuf::from("/tmp/d/notes.txt"),
                at: 100,
            });
        });
        assert!(tracker.diff(&snap1).is_empty());
        assert!(tracker.diff(&snap1).is_empty());

        let snap2 = folder_with(|s| {
            s.conflicts.push(ConflictRecord {
                path: "notes.txt".to_owned(),
                discarded_path: PathBuf::from("/tmp/d/notes.txt"),
                at: 100,
            });
            s.consecutive_lock_skips = 6;
        });
        assert_eq!(tracker.diff(&snap2).len(), 1);

        let snap3 = folder_with(|s| {
            s.conflicts.push(ConflictRecord {
                path: "notes.txt".to_owned(),
                discarded_path: PathBuf::from("/tmp/d/notes.txt"),
                at: 100,
            });
            s.consecutive_lock_skips = 7;
        });
        assert!(tracker.diff(&snap3).is_empty());

        let mut snap4 = snap3;
        snap4.foldersync.as_mut().unwrap().folders[0]
            .held_items
            .push(HeldItem {
                id: "h1".to_owned(),
                path: ".envrc".to_owned(),
                reason: "direnv".to_owned(),
                staged_path: None,
                detected_at: 200,
            });
        snap4.lockdown = Some(LockdownStatus {
            host: Some("cc".to_owned()),
            started_at: Some(200),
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
        assert_eq!(tracker.diff(&snap4).len(), 2);
        assert!(tracker.diff(&snap4).is_empty());
    }
}
