//! Friction-budget notification engine: fires a desktop notification at most once per change of
//! state, never on repeated polls with identical state, and never spawns popups.

use std::collections::HashMap;
use std::sync::mpsc::{self, Sender};
use std::thread;
use std::time::Duration;

use fetch_guard::tray::format::escape_notification_body;
use review_view::sanitize_line;

use crate::launch::kde_integration_enabled;
use crate::sources::TraySnapshot;

const NOTIFY_TIMEOUT: Duration = Duration::from_secs(5);
const APP_TITLE: &str = "Foldersync";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyLevel {
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyMessage {
    pub title: String,
    pub body: String,
    pub level: NotifyLevel,
    pub sticky: bool,
}

/// Pure state-change tracker enforcing the friction budget ("a notification only once per change
/// of state, never every hour").
#[derive(Debug, Default)]
pub struct NotificationTracker {
    seeded: bool,
    last_states: HashMap<String, String>,
}

impl NotificationTracker {
    /// Compares `snapshot` against the previously observed state map and returns notifications
    /// ONLY for keys whose state newly entered or changed since the previous poll.
    ///
    /// The very first call seeds the baseline silently (quiet badge on startup, no startup spam).
    pub fn diff(&mut self, snapshot: &TraySnapshot) -> Vec<NotifyMessage> {
        let current = snapshot_state_map(snapshot);
        if !self.seeded {
            self.seeded = true;
            self.last_states = current.into_iter().map(|(k, (fp, _))| (k, fp)).collect();
            return Vec::new();
        }

        let mut messages = Vec::new();
        let mut next_states = HashMap::with_capacity(current.len());
        let mut ordered_keys: Vec<&String> = current.keys().collect();
        ordered_keys.sort();

        for key in ordered_keys {
            let (fp, msg) = &current[key];
            if self.last_states.get(key) != Some(fp) {
                messages.push(msg.clone());
            }
            next_states.insert(key.clone(), fp.clone());
        }
        self.last_states = next_states;
        messages
    }
}

/// Maps every active noteworthy state across all three sources to `(fingerprint, NotifyMessage)`.
fn snapshot_state_map(snapshot: &TraySnapshot) -> HashMap<String, (String, NotifyMessage)> {
    let mut map = HashMap::new();

    // 1. Lockdown pending rows.
    if let Some(lockdown) = &snapshot.lockdown {
        for item in lockdown.pending_items() {
            let key = format!("lockdown:{}", item.id);
            let detail = item
                .steps
                .as_deref()
                .or(item.reason.as_deref())
                .unwrap_or("requires confirmation");
            let fp = format!("{}:{detail}", item.kind_label());
            map.insert(
                key,
                (
                    fp,
                    NotifyMessage {
                        title: format!("{APP_TITLE} — Lockdown"),
                        body: format!("{} ({}): {detail}", item.id, item.kind_label()),
                        level: NotifyLevel::Critical,
                        sticky: true,
                    },
                ),
            );
        }
    }

    // 2. fetch-guard repositories.
    if let Some(repos) = &snapshot.fetch_guard {
        for repo in repos {
            let s = &repo.status;
            let name = &s.name;
            if s.rewritten {
                let key = format!("fg:rewritten:{}", s.path);
                let fp = s.remote.clone().unwrap_or_default();
                map.insert(
                    key,
                    (
                        fp,
                        NotifyMessage {
                            title: format!("{APP_TITLE} — Git"),
                            body: format!(
                                "{name}: history was rewritten on the remote. Merging is refused until you inspect it."
                            ),
                            level: NotifyLevel::Critical,
                            sticky: true,
                        },
                    ),
                );
            } else if !repo.flagged.is_empty() {
                let key = format!("fg:flagged:{}", s.path);
                let fp = format!(
                    "{}:{}",
                    s.remote.as_deref().unwrap_or(""),
                    repo.flagged.len()
                );
                map.insert(
                    key,
                    (
                        fp,
                        NotifyMessage {
                            title: format!("{APP_TITLE} — Git"),
                            body: format!(
                                "{name}: {} incoming commit(s) with {} flag(s) to review",
                                s.incoming.len(),
                                repo.flagged.len()
                            ),
                            level: NotifyLevel::Info,
                            sticky: false,
                        },
                    ),
                );
            }
            if let Some(finished) = s.llm.finished {
                let key = format!("fg:llm:{}", s.path);
                let verdict = s.llm.verdict.as_deref().unwrap_or("unknown");
                let fp = format!("{finished}:{verdict}");
                let level = if verdict == "clean" {
                    NotifyLevel::Info
                } else {
                    NotifyLevel::Warning
                };
                map.insert(
                    key,
                    (
                        fp,
                        NotifyMessage {
                            title: format!("{APP_TITLE} — Git"),
                            body: format!("{name}: LLM review {verdict}"),
                            level,
                            sticky: false,
                        },
                    ),
                );
            }
        }
    }

    // 3. foldersync folders & missing delivered secrets.
    if let Some(fs_report) = &snapshot.foldersync {
        for folder in &fs_report.folders {
            if let Some(md) = &folder.mass_delete {
                let key = format!("fs:mass_delete:{}", folder.id);
                let fp = format!("{}:{}:{}", md.side, md.delete_count, md.total_count);
                map.insert(
                    key,
                    (
                        fp,
                        NotifyMessage {
                            title: format!("{APP_TITLE} — Sync"),
                            body: format!(
                                "{}: sync stopped (would delete {}/{} files on {})",
                                folder.id, md.delete_count, md.total_count, md.side
                            ),
                            level: NotifyLevel::Critical,
                            sticky: true,
                        },
                    ),
                );
            }
            if !folder.held_items.is_empty() {
                let key = format!("fs:held:{}", folder.id);
                let ids: Vec<&str> = folder.held_items.iter().map(|h| h.id.as_str()).collect();
                let fp = ids.join(",");
                map.insert(
                    key,
                    (
                        fp,
                        NotifyMessage {
                            title: format!("{APP_TITLE} — Sync"),
                            body: format!(
                                "{}: {} incoming file(s) held for review",
                                folder.id,
                                folder.held_items.len()
                            ),
                            level: NotifyLevel::Info,
                            sticky: false,
                        },
                    ),
                );
            }
            if !folder.conflicts.is_empty() {
                let key = format!("fs:conflicts:{}", folder.id);
                let fp = folder
                    .conflicts
                    .iter()
                    .map(|c| format!("{}@{}", c.path, c.at))
                    .collect::<Vec<_>>()
                    .join(",");
                map.insert(
                    key,
                    (
                        fp,
                        NotifyMessage {
                            title: format!("{APP_TITLE} — Sync"),
                            body: format!(
                                "{}: {} conflict(s) (laptop version saved in discarded/)",
                                folder.id,
                                folder.conflicts.len()
                            ),
                            level: NotifyLevel::Warning,
                            sticky: false,
                        },
                    ),
                );
            }
            if folder.consecutive_lock_skips >= 6 {
                let key = format!("fs:lock_skip:{}", folder.id);
                // Bucket by threshold crossing ("6+") so hour 7, 8, ... do not re-notify hourly!
                let fp = "skipped-6plus".to_owned();
                map.insert(
                    key,
                    (
                        fp,
                        NotifyMessage {
                            title: format!("{APP_TITLE} — Sync"),
                            body: format!(
                                "{}: skipped {} hours in a row (lock busy)",
                                folder.id, folder.consecutive_lock_skips
                            ),
                            level: NotifyLevel::Warning,
                            sticky: false,
                        },
                    ),
                );
            }
            let missing_ids: Vec<String> = folder
                .missing_secrets
                .iter()
                .flat_map(|(host, list)| list.iter().map(move |s| format!("{host}:{}", s.id)))
                .collect();
            if !missing_ids.is_empty() {
                let key = format!("fs:missing_secrets:{}", folder.id);
                let fp = missing_ids.join(",");
                map.insert(
                    key,
                    (
                        fp,
                        NotifyMessage {
                            title: format!("{APP_TITLE} — Secrets"),
                            body: format!("{}: missing {} secret(s)", folder.id, missing_ids.len()),
                            level: NotifyLevel::Warning,
                            sticky: false,
                        },
                    ),
                );
            }
        }

        let delivered_missing: Vec<String> = fs_report
            .missing_delivered_secrets
            .iter()
            .flat_map(|(host, list)| list.iter().map(move |s| format!("{host}:{}", s.id)))
            .collect();
        if !delivered_missing.is_empty() {
            map.insert(
                "fs:delivered_secrets".to_owned(),
                (
                    delivered_missing.join(","),
                    NotifyMessage {
                        title: format!("{APP_TITLE} — Secrets"),
                        body: format!(
                            "{} delivered credential(s) missing on host(s)",
                            delivered_missing.len()
                        ),
                        level: NotifyLevel::Warning,
                        sticky: false,
                    },
                ),
            );
        }
    }

    map
}

/// Formats a notification body safely: HTML-escaped when KDE rich-markup integration is enabled,
/// plain sanitized text otherwise.
#[must_use]
pub fn format_notification_body(body: &str) -> String {
    if kde_integration_enabled() {
        escape_notification_body(body)
    } else {
        sanitize_line(body, false)
    }
}

/// Dedicated background worker reusing a single session D-Bus connection so notifications never
/// block the tray event loop.
#[must_use]
pub fn start_notifier() -> Sender<NotifyMessage> {
    let (tx, rx) = mpsc::channel::<NotifyMessage>();
    thread::spawn(move || {
        let mut conn: Option<zbus::blocking::Connection> = None;
        while let Ok(msg) = rx.recv() {
            let body = format_notification_body(&msg.body);
            let title = sanitize_line(&msg.title, false);
            let (urgency, icon): (u8, &str) = match msg.level {
                NotifyLevel::Info => (1, "dialog-information"),
                NotifyLevel::Warning => (1, "dialog-warning"),
                NotifyLevel::Critical => (2, "dialog-error"),
            };
            let mut hints: HashMap<&str, zbus::zvariant::Value<'_>> = HashMap::new();
            hints.insert("urgency", zbus::zvariant::Value::U8(urgency));
            let timeout_ms: i32 = if msg.sticky { 0 } else { -1 };
            let empty_actions: Vec<&str> = Vec::new();

            if conn.is_none() {
                conn = zbus::blocking::connection::Builder::session()
                    .and_then(|b| b.method_timeout(NOTIFY_TIMEOUT).build())
                    .ok();
            }
            if let Some(c) = &conn
                && c.call_method(
                    Some("org.freedesktop.Notifications"),
                    "/org/freedesktop/Notifications",
                    Some("org.freedesktop.Notifications"),
                    "Notify",
                    &(
                        APP_TITLE,
                        0u32,
                        icon,
                        title.as_str(),
                        body.as_str(),
                        empty_actions,
                        hints,
                        timeout_ms,
                    ),
                )
                .is_err()
            {
                conn = None;
            }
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

    fn sample_folder(id: &str) -> FolderStatus {
        FolderStatus {
            id: id.to_owned(),
            path: PathBuf::from(format!("/home/u/{id}")),
            rel_home: id.to_owned(),
            enrolled: true,
            accepted: true,
            manifest_changed: false,
            last_sync_at: Some(100),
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
            error: None,
        }
    }

    #[test]
    fn friction_budget_notifies_only_once_per_state_change() {
        let mut tracker = NotificationTracker::default();

        // Initial snapshot with an existing conflict seeds silently (quiet badge, no startup popup).
        let mut f1 = sample_folder("ScheduleLib");
        f1.conflicts.push(ConflictRecord {
            path: "notes.txt".to_owned(),
            discarded_path: PathBuf::from("/tmp/d/notes.txt"),
            at: 100,
        });
        let snap1 = TraySnapshot {
            foldersync: Some(FoldersyncStatusReport {
                local_host: "laptop".to_owned(),
                remote_host: "cc".to_owned(),
                remote_reachable: true,
                folders: vec![f1.clone()],
                missing_delivered_secrets: BTreeMap::new(),
            }),
            ..TraySnapshot::default()
        };
        assert!(tracker.diff(&snap1).is_empty());

        // Repeated identical poll emits zero notifications.
        assert!(tracker.diff(&snap1).is_empty());

        // Lock skips crossing 6 hours emits exactly ONE notification, and hour 7 does NOT repeat it.
        let mut f2 = f1.clone();
        f2.consecutive_lock_skips = 6;
        let snap2 = TraySnapshot {
            foldersync: Some(FoldersyncStatusReport {
                local_host: "laptop".to_owned(),
                remote_host: "cc".to_owned(),
                remote_reachable: true,
                folders: vec![f2.clone()],
                missing_delivered_secrets: BTreeMap::new(),
            }),
            ..TraySnapshot::default()
        };
        assert_eq!(tracker.diff(&snap2).len(), 1);

        f2.consecutive_lock_skips = 7;
        let snap3 = TraySnapshot {
            foldersync: Some(FoldersyncStatusReport {
                local_host: "laptop".to_owned(),
                remote_host: "cc".to_owned(),
                remote_reachable: true,
                folders: vec![f2.clone()],
                missing_delivered_secrets: BTreeMap::new(),
            }),
            ..TraySnapshot::default()
        };
        assert!(tracker.diff(&snap3).is_empty());

        // New held item and new lockdown row each fire once.
        f2.held_items.push(HeldItem {
            id: "h1".to_owned(),
            path: ".envrc".to_owned(),
            reason: "direnv".to_owned(),
            staged_path: None,
            detected_at: 200,
        });
        let snap4 = TraySnapshot {
            foldersync: Some(FoldersyncStatusReport {
                local_host: "laptop".to_owned(),
                remote_host: "cc".to_owned(),
                remote_reachable: true,
                folders: vec![f2],
                missing_delivered_secrets: BTreeMap::new(),
            }),
            lockdown: Some(LockdownStatus {
                host: Some("cc".to_owned()),
                started_at: Some(200),
                items: vec![LockdownItem {
                    id: "microsoft/account".to_owned(),
                    plugin: "microsoft".to_owned(),
                    host: Some("cc".to_owned()),
                    status: LockdownItemStatus::Manual,
                    reason: None,
                    steps: Some("Sign out everywhere".to_owned()),
                    url: Some("https://mysignins.microsoft.com".to_owned()),
                    confirmed: false,
                    confirmed_at: None,
                    extra: BTreeMap::new(),
                }],
                extra: BTreeMap::new(),
            }),
            ..TraySnapshot::default()
        };
        assert_eq!(tracker.diff(&snap4).len(), 2);
        // Repeating snap4 emits zero notifications.
        assert!(tracker.diff(&snap4).is_empty());
    }
}
