//! Friction-budget notification engine: fires a desktop notification at most once per change of
//! state, preserves prior fingerprints across transient source poll errors, and avoids duplicating
//! sync-run summary alerts already emitted by `foldersync sync`.

use std::collections::HashMap;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread;
use std::time::Duration;

use fetch_guard::tray::format::escape_notification_body;
use foldersync::notify::{Urgency, send_on_connection};
use review_view::sanitize_line;

use crate::sources::TraySnapshot;

const APP_TITLE: &str = "Foldersync";
/// How long a failed notification waits before the notifier retries it without a new event.
const RETRY_INTERVAL: Duration = Duration::from_secs(30);
/// Upper bound on alerts retained while the notification service is unreachable.
const MAX_PENDING: usize = 64;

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
/// of state, never every hour"), with per-source startup seeding so critical alerts (like active
/// lockdown rows) are never silently missed at startup and recovering sources do not flood routine
/// items.
#[derive(Debug, Default)]
pub struct NotificationTracker {
    seeded_fg: bool,
    seeded_fs: bool,
    seeded_lockdown: bool,
    last_states: HashMap<String, String>,
}

impl NotificationTracker {
    /// Returns notifications ONLY for state keys that newly entered or changed since the last
    /// poll (plus any critical alerts already active on a source's first successful poll). When a
    /// source poll fails (`None` + error), its previous fingerprints are retained so recovery does
    /// not re-notify unchanged states.
    pub fn diff(&mut self, snapshot: &TraySnapshot) -> Vec<NotifyMessage> {
        let current = snapshot_state_map(snapshot);

        let fetch_guard_ok = snapshot.fetch_guard.is_some();
        let foldersync_ok = snapshot.foldersync.is_some();
        let lockdown_ok = snapshot.lockdown.is_some() || snapshot.lockdown_error.is_none();

        let fetch_guard_first = fetch_guard_ok && !self.seeded_fg;
        let foldersync_first = foldersync_ok && !self.seeded_fs;
        let lockdown_first = lockdown_ok && !self.seeded_lockdown;

        if fetch_guard_ok {
            self.seeded_fg = true;
        }
        if foldersync_ok {
            self.seeded_fs = true;
        }
        if lockdown_ok {
            self.seeded_lockdown = true;
        }

        let mut next = HashMap::with_capacity(current.len() + self.last_states.len());
        // Preserve previous keys for any source that failed to poll this cycle.
        for (key, fp) in &self.last_states {
            let preserve = (key.starts_with("fg:")
                && snapshot.fetch_guard.is_none()
                && snapshot.fetch_guard_error.is_some())
                || (key.starts_with("fs:")
                    && snapshot.foldersync.is_none()
                    && snapshot.foldersync_error.is_some())
                || (key.starts_with("lockdown:")
                    && snapshot.lockdown.is_none()
                    && snapshot.lockdown_error.is_some());
            if preserve {
                next.insert(key.clone(), fp.clone());
            }
        }

        let mut keys: Vec<&String> = current.keys().collect();
        keys.sort();
        let mut messages = Vec::new();
        for key in keys {
            let (fp, msg) = &current[key];
            let source_just_seeded = (key.starts_with("fg:") && fetch_guard_first)
                || (key.starts_with("fs:") && foldersync_first)
                || (key.starts_with("lockdown:") && lockdown_first);
            let should_notify = if source_just_seeded {
                // On startup, announce critical items (e.g. active lockdown / rewritten history)
                // immediately while seeding routine waiting items quietly.
                msg.level == Urgency::Critical
            } else {
                self.last_states.get(key) != Some(fp)
            };
            if should_notify {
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
            let host = item
                .host
                .as_deref()
                .or(lockdown.host.as_deref())
                .unwrap_or("");
            let detail = item
                .steps
                .as_deref()
                .or(item.reason.as_deref())
                .unwrap_or("requires confirmation");
            map.insert(
                format!("lockdown:{host}:{}", item.id),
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

    // Note: `foldersync sync` itself owns the one-per-sync summary notification for conflicts and
    // mass-deletion blocks, so the tray shows those in the quiet badge and menu without firing a
    // duplicate desktop notification; the tray owns notifications for held items, lock skips >= 6,
    // and missing secrets.
    if let Some(fs) = &snapshot.foldersync {
        for folder in &fs.folders {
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
    escape_notification_body(body)
}

/// Delivers queued messages oldest first, retaining every message from the first failure onward.
///
/// Stopping at the first failure avoids spending one D-Bus timeout per queued alert while the
/// service is down; once it recovers, the next pass drains the queue in order.
fn deliver_pending(
    pending: &mut Vec<NotifyMessage>,
    mut deliver: impl FnMut(&NotifyMessage) -> bool,
) {
    let mut unsent = Vec::new();
    let mut blocked = false;
    for msg in pending.drain(..) {
        if blocked || !deliver(&msg) {
            blocked = true;
            unsent.push(msg);
        }
    }
    *pending = unsent;
}

fn queue_message(pending: &mut Vec<NotifyMessage>, msg: NotifyMessage) {
    pending.push(msg);
    if pending.len() > MAX_PENDING {
        // While the service is down only the newest alerts are worth replaying; keep them in
        // arrival order and drop the oldest stale ones.
        let excess = pending.len() - MAX_PENDING;
        pending.drain(..excess);
    }
}

fn deliver_pending_with_conn(
    conn: &mut Option<zbus::blocking::Connection>,
    pending: &mut Vec<NotifyMessage>,
) {
    deliver_pending(pending, |msg| {
        let body = format_notification_body(&msg.body);
        let title = sanitize_line(&msg.title, false);
        send_on_connection(conn, APP_TITLE, &title, &body, msg.level, msg.sticky)
    });
}

/// Starts the tray notifier thread.
///
/// Delivery failures are kept in a pending queue and retried on the next message or after
/// [`RETRY_INTERVAL`], so a transient D-Bus outage does not silently swallow a state-change alert.
#[must_use]
pub fn start_notifier() -> Sender<NotifyMessage> {
    let (tx, rx) = mpsc::channel::<NotifyMessage>();
    thread::spawn(move || {
        let mut conn = None;
        let mut pending: Vec<NotifyMessage> = Vec::new();
        loop {
            let incoming = if pending.is_empty() {
                match rx.recv() {
                    Ok(msg) => msg,
                    Err(_) => break,
                }
            } else {
                match rx.recv_timeout(RETRY_INTERVAL) {
                    Ok(msg) => msg,
                    Err(RecvTimeoutError::Timeout) => {
                        deliver_pending_with_conn(&mut conn, &mut pending);
                        continue;
                    }
                    Err(RecvTimeoutError::Disconnected) => {
                        // One last attempt before the channel closes; the tray may be shutting
                        // down while the notification service has just recovered.
                        deliver_pending_with_conn(&mut conn, &mut pending);
                        break;
                    }
                }
            };
            queue_message(&mut pending, incoming);
            deliver_pending_with_conn(&mut conn, &mut pending);
        }
    });
    tx
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use foldersync::status::{FolderStatus, FoldersyncStatusReport, HeldItem, SyncOutcome};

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
            manifest_error: None,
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
            secret_check_errors: BTreeMap::new(),
            error: None,
        };
        f(&mut status);
        TraySnapshot {
            foldersync: Some(FoldersyncStatusReport {
                local_host: "laptop".to_owned(),
                remote_host: "cc".to_owned(),
                remote_checked: true,
                remote_reachable: true,
                remote_error: None,
                folders: vec![status],
                missing_delivered_secrets: BTreeMap::new(),
                delivered_check_errors: BTreeMap::new(),
                snapshot_errors: Vec::new(),
                discovery_error: None,
            }),
            ..TraySnapshot::default()
        }
    }

    fn message(title: &str) -> NotifyMessage {
        NotifyMessage {
            title: title.to_owned(),
            body: String::new(),
            level: Urgency::Info,
            sticky: false,
        }
    }

    #[test]
    fn failed_deliveries_stay_queued_in_order_until_they_succeed() {
        let mut pending = vec![message("a"), message("b")];
        let mut attempts = Vec::new();

        // While delivery fails, the first message is retried and the rest wait behind it.
        deliver_pending(&mut pending, |msg| {
            attempts.push(msg.title.clone());
            false
        });
        assert_eq!(attempts, ["a"]);
        assert_eq!(
            pending.iter().map(|m| m.title.as_str()).collect::<Vec<_>>(),
            ["a", "b"]
        );

        // After recovery the oldest succeeds, the next one fails, and the queue shrinks.
        deliver_pending(&mut pending, |msg| msg.title == "a");
        assert_eq!(
            pending.iter().map(|m| m.title.as_str()).collect::<Vec<_>>(),
            ["b"]
        );

        // A successful delivery leaves nothing to replay.
        deliver_pending(&mut pending, |_| true);
        assert!(pending.is_empty());
    }

    #[test]
    fn pending_queue_keeps_only_the_newest_alerts() {
        let mut pending = Vec::new();
        for i in 0..=MAX_PENDING {
            queue_message(&mut pending, message(&i.to_string()));
        }
        assert_eq!(pending.len(), MAX_PENDING);
        assert_eq!(pending[0].title, "1");
        assert_eq!(pending[MAX_PENDING - 1].title, MAX_PENDING.to_string());
    }

    #[test]
    fn friction_budget_notifies_once_and_preserves_state_across_poll_errors() {
        let mut tracker = NotificationTracker::default();
        let snap1 = folder_with(|_| {});
        assert!(tracker.diff(&snap1).is_empty());

        let snap2 = folder_with(|s| {
            s.consecutive_lock_skips = 6;
        });
        assert_eq!(tracker.diff(&snap2).len(), 1);

        // Transient poll error must preserve prior fingerprints so recovery does not re-notify.
        let failed_poll = TraySnapshot {
            foldersync: None,
            foldersync_error: Some("temporary failure".to_owned()),
            ..TraySnapshot::default()
        };
        assert!(tracker.diff(&failed_poll).is_empty());

        let snap3 = folder_with(|s| {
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
                staged_sha256: None,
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
