//! Friction-budget notification engine: fires a desktop notification at most once per change of
//! state, preserves prior fingerprints across transient source poll errors, and avoids duplicating
//! sync-run summary alerts already emitted by `foldersync sync`.

use std::collections::HashMap;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

use fetch_guard::tray::format::escape_notification_body;
use foldersync::notify::{Urgency, send_on_connection};
use foldersync::status::LOCK_SKIP_ALERT;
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
            if folder.consecutive_lock_skips >= LOCK_SKIP_ALERT {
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

/// Alerts waiting for the notification service, with a retry backoff after a failed delivery.
///
/// A hung service blocks each delivery attempt for the D-Bus method timeout, so after a failure
/// new arrivals only queue until `retry_at`; the whole backlog is then retried in one pass.
#[derive(Debug, Default)]
struct RetryQueue {
    pending: Vec<NotifyMessage>,
    retry_at: Option<Instant>,
}

impl RetryQueue {
    /// Queues `msg`, evicting the oldest non-critical alert (or, if every alert is critical, the
    /// oldest one) once more than [`MAX_PENDING`] are waiting.
    fn push(&mut self, msg: NotifyMessage) {
        self.pending.push(msg);
        while self.pending.len() > MAX_PENDING {
            let victim = self
                .pending
                .iter()
                .position(|m| m.level != Urgency::Critical)
                .unwrap_or(0);
            self.pending.remove(victim);
        }
    }

    /// How long the notifier may block waiting for new messages: `None` means indefinitely
    /// (nothing to retry), otherwise the time left until the next retry is due.
    fn wait_budget(&self, now: Instant) -> Option<Duration> {
        if self.pending.is_empty() {
            return None;
        }
        Some(
            self.retry_at
                .map_or(Duration::ZERO, |at| at.saturating_duration_since(now)),
        )
    }

    /// Attempts delivery unless a retry backoff is still running.
    fn deliver_if_due(&mut self, now: Instant, deliver: impl FnMut(&NotifyMessage) -> bool) {
        if self.retry_at.is_some_and(|at| now < at) {
            return;
        }
        self.deliver(now, deliver);
    }

    /// Delivers queued messages oldest first, keeping every message from the first failure on.
    ///
    /// Stopping at the first failure avoids spending one D-Bus timeout per queued alert while
    /// the service is down; a failure schedules the next pass [`RETRY_INTERVAL`] after `now`.
    fn deliver(&mut self, now: Instant, mut deliver: impl FnMut(&NotifyMessage) -> bool) {
        let mut unsent = Vec::new();
        for msg in self.pending.drain(..) {
            if !unsent.is_empty() || !deliver(&msg) {
                unsent.push(msg);
            }
        }
        self.pending = unsent;
        self.retry_at = (!self.pending.is_empty()).then(|| now + RETRY_INTERVAL);
    }
}

fn send_with_conn(conn: &mut Option<zbus::blocking::Connection>, msg: &NotifyMessage) -> bool {
    let body = format_notification_body(&msg.body);
    let title = sanitize_line(&msg.title, false);
    send_on_connection(conn, APP_TITLE, &title, &body, msg.level, msg.sticky)
}

/// Starts the tray notifier thread.
///
/// Delivery failures are kept in a pending queue and retried after [`RETRY_INTERVAL`], so a
/// transient D-Bus outage does not silently swallow a state-change alert, and a hung service
/// costs at most one timeout per retry interval rather than one per alert.
#[must_use]
pub fn start_notifier() -> Sender<NotifyMessage> {
    let (tx, rx) = mpsc::channel::<NotifyMessage>();
    thread::spawn(move || {
        let mut conn = None;
        let mut queue = RetryQueue::default();
        loop {
            let incoming = match queue.wait_budget(Instant::now()) {
                None => match rx.recv() {
                    Ok(msg) => Some(msg),
                    Err(_) => break,
                },
                Some(budget) => match rx.recv_timeout(budget) {
                    Ok(msg) => Some(msg),
                    Err(RecvTimeoutError::Timeout) => None,
                    Err(RecvTimeoutError::Disconnected) => {
                        // One last attempt before the channel closes; the tray may be shutting
                        // down while the notification service has just recovered.
                        queue.deliver(Instant::now(), |msg| send_with_conn(&mut conn, msg));
                        break;
                    }
                },
            };
            if let Some(msg) = incoming {
                queue.push(msg);
            }
            // Batch a burst of alerts into one delivery pass.
            while let Ok(msg) = rx.try_recv() {
                queue.push(msg);
            }
            queue.deliver_if_due(Instant::now(), |msg| send_with_conn(&mut conn, msg));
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

    fn titles(queue: &RetryQueue) -> Vec<&str> {
        queue.pending.iter().map(|m| m.title.as_str()).collect()
    }

    #[test]
    fn failed_deliveries_stay_queued_in_order_until_they_succeed() {
        let now = Instant::now();
        let mut queue = RetryQueue::default();
        queue.push(message("a"));
        queue.push(message("b"));
        let mut attempts = Vec::new();

        // While delivery fails, the first message is retried and the rest wait behind it.
        queue.deliver(now, |msg| {
            attempts.push(msg.title.clone());
            false
        });
        assert_eq!(attempts, ["a"]);
        assert_eq!(titles(&queue), ["a", "b"]);

        // After recovery the oldest succeeds, the next one fails, and the queue shrinks.
        queue.deliver(now, |msg| msg.title == "a");
        assert_eq!(titles(&queue), ["b"]);

        // A successful delivery leaves nothing to replay and clears the backoff.
        queue.deliver(now, |_| true);
        assert!(queue.pending.is_empty());
        assert_eq!(queue.retry_at, None);
        assert_eq!(queue.wait_budget(now), None);
    }

    #[test]
    fn arrivals_during_backoff_only_queue_until_the_retry_is_due() {
        let start = Instant::now();
        let mut queue = RetryQueue::default();
        let mut attempts = 0;
        queue.push(message("a"));
        queue.deliver_if_due(start, |_| {
            attempts += 1;
            false
        });
        assert_eq!(attempts, 1);
        assert_eq!(queue.retry_at, Some(start + RETRY_INTERVAL));

        // A burst arriving before the retry is due does not touch the hung service.
        let soon = start + Duration::from_secs(1);
        for title in ["b", "c", "d"] {
            queue.push(message(title));
            queue.deliver_if_due(soon, |_| {
                attempts += 1;
                false
            });
        }
        assert_eq!(attempts, 1);
        assert_eq!(titles(&queue), ["a", "b", "c", "d"]);
        assert_eq!(
            queue.wait_budget(soon),
            RETRY_INTERVAL.checked_sub(Duration::from_secs(1))
        );

        // Once the backoff expires the whole backlog is delivered in one pass.
        let due = start + RETRY_INTERVAL;
        assert_eq!(queue.wait_budget(due), Some(Duration::ZERO));
        let mut delivered = Vec::new();
        queue.deliver_if_due(due, |msg| {
            delivered.push(msg.title.clone());
            true
        });
        assert_eq!(delivered, ["a", "b", "c", "d"]);
        assert!(queue.pending.is_empty());
    }

    #[test]
    fn pending_queue_keeps_only_the_newest_alerts() {
        let mut queue = RetryQueue::default();
        for i in 0..=MAX_PENDING {
            queue.push(message(&i.to_string()));
        }
        assert_eq!(queue.pending.len(), MAX_PENDING);
        assert_eq!(queue.pending[0].title, "1");
        assert_eq!(
            queue.pending[MAX_PENDING - 1].title,
            MAX_PENDING.to_string()
        );
    }

    #[test]
    fn pending_queue_evicts_routine_alerts_before_critical_ones() {
        let mut queue = RetryQueue::default();
        queue.push(NotifyMessage {
            level: Urgency::Critical,
            ..message("lockdown")
        });
        for i in 0..MAX_PENDING {
            queue.push(message(&i.to_string()));
        }
        assert_eq!(queue.pending.len(), MAX_PENDING);
        assert_eq!(queue.pending[0].title, "lockdown");
        assert_eq!(queue.pending[1].title, "1");

        // With only critical alerts left, the oldest critical one goes first.
        let mut queue = RetryQueue::default();
        for i in 0..=MAX_PENDING {
            queue.push(NotifyMessage {
                level: Urgency::Critical,
                ..message(&i.to_string())
            });
        }
        assert_eq!(queue.pending[0].title, "1");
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
