//! Unified `StatusNotifierItem` + `DBusMenu` tray indicator for `fetch-guard`, `foldersync`, and
//! lockdown's pending rows.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

use fetch_guard::git::run_command_captured;
use fetch_guard::repo_actions::{LlmReview, can_push, repo_actions};
use fetch_guard::status::StatusWire;
use fetch_guard::tray::format::{
    BadgeColor, MAX_LINE_WIDTH, clip, compact_overview_label, dbus_menu_label,
    needs_attention as fg_needs_attention, overview_buckets, plural, repo_detail_lines, repo_lines,
};
use fetch_guard::tray::icon::render_badge;
use foldersync::status::FolderStatus;
use ksni::blocking::TrayMethods;

use crate::error::TrayError;
use crate::launch::{open_http_url, spawn_editor, spawn_reaped, spawn_terminal};
use crate::lockdown::{self, LockdownItem};
use crate::notify::{
    NotificationTracker, NotifyLevel, NotifyMessage, format_notification_body, start_notifier,
};
use crate::sources::{SharedTrayConfig, TraySnapshot, poll_all};
use crate::summary::{folder_status_lines, lockdown_item_detail_lines, summarize_tray};

const ACTION_TIMEOUT: Duration = Duration::from_secs(120);
const PUSH_TIMEOUT: Duration = Duration::from_secs(300);
const TRAY_TITLE: &str = "Foldersync";

enum TrayEvent {
    Poll,
    PollDone(Box<TraySnapshot>),
    /// One-click show diff for a fetch-guard repo.
    FgReviewDiff {
        name: String,
        path: String,
    },
    /// One-click approve & apply (or trust) for a fetch-guard repo.
    FgApproveApply {
        name: String,
        path: String,
        remote: String,
    },
    FgApproveTrust {
        name: String,
        path: String,
        remote: String,
    },
    FgPush(Option<Vec<String>>),
    FgReviewLlm {
        path: String,
    },
    FgFetch,
    /// One-click show diff for a foldersync held item.
    FsReviewHeld {
        folder: String,
        item: String,
    },
    /// One-click approve for a foldersync held item.
    FsApproveHeld {
        folder: String,
        item: String,
    },
    /// One-click show diff for a foldersync conflict discarded file.
    FsReviewConflict {
        folder: String,
        path: String,
    },
    /// Trigger foldersync sync now.
    FsSyncNow,
    /// One-click "Done" button for a lockdown pending row.
    LockdownDone {
        id: String,
        host: Option<String>,
    },
    /// Open a validated HTTP(S) URL for a lockdown manual step.
    OpenUrl(String),
    /// Open an interactive command in a terminal (for repos with `after_apply` scripts).
    InTerminal(Vec<String>),
    ActionFinished {
        error: Option<String>,
        refresh: bool,
    },
    Quit,
}

struct SharedTray {
    initialized: bool,
    snapshot: TraySnapshot,
    busy_push: bool,
    busy_sync: bool,
    badge_color: BadgeColor,
    badge_text: String,
    tooltip_lines: Vec<String>,
    cached_icon: ksni::Icon,
    tx: Sender<TrayEvent>,
    cfg: SharedTrayConfig,
}

impl SharedTray {
    fn new(tx: Sender<TrayEvent>, cfg: SharedTrayConfig) -> Self {
        let initial = summarize_tray(&TraySnapshot::default(), false);
        let cached_icon = render_badge(initial.color, &initial.badge_text);
        Self {
            initialized: false,
            snapshot: TraySnapshot::default(),
            busy_push: false,
            busy_sync: false,
            badge_color: initial.color,
            badge_text: initial.badge_text,
            tooltip_lines: initial.tooltip_lines,
            cached_icon,
            tx,
            cfg,
        }
    }

    fn refresh_visuals(&mut self) {
        let summary = summarize_tray(&self.snapshot, self.initialized);
        if summary.color != self.badge_color || summary.badge_text != self.badge_text {
            self.badge_color = summary.color;
            self.badge_text.clone_from(&summary.badge_text);
            self.cached_icon = render_badge(summary.color, &summary.badge_text);
        }
        self.tooltip_lines = summary.tooltip_lines;
    }

    fn build_lockdown_submenu(
        &self,
        item: &LockdownItem,
        default_host: Option<&str>,
    ) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::{MenuItem, StandardItem};

        let mut items: Vec<MenuItem<Self>> = lockdown_item_detail_lines(item, default_host)
            .into_iter()
            .map(|line| {
                StandardItem {
                    label: dbus_menu_label(&clip(&line, MAX_LINE_WIDTH)),
                    enabled: false,
                    ..Default::default()
                }
                .into()
            })
            .collect();
        items.push(MenuItem::Separator);

        if let Some(url) = item.safe_url() {
            let tx = self.tx.clone();
            let url_owned = url.to_owned();
            items.push(
                StandardItem {
                    label: "Open link…".to_owned(),
                    activate: Box::new(move |_| {
                        let _ = tx.send(TrayEvent::OpenUrl(url_owned.clone()));
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        {
            let tx = self.tx.clone();
            let id = item.id.clone();
            let host = item
                .host
                .clone()
                .or_else(|| default_host.map(ToOwned::to_owned));
            items.push(
                StandardItem {
                    label: "Done".to_owned(),
                    activate: Box::new(move |_| {
                        let _ = tx.send(TrayEvent::LockdownDone {
                            id: id.clone(),
                            host: host.clone(),
                        });
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        items
    }

    fn build_folder_submenu(&self, folder: &FolderStatus) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::{MenuItem, StandardItem, SubMenu};

        let mut items: Vec<MenuItem<Self>> = folder_status_lines(folder)
            .into_iter()
            .map(|line| {
                StandardItem {
                    label: dbus_menu_label(&clip(&line, MAX_LINE_WIDTH)),
                    enabled: false,
                    ..Default::default()
                }
                .into()
            })
            .collect();

        if !folder.held_items.is_empty() {
            items.push(MenuItem::Separator);
            for held in &folder.held_items {
                let mut sub = vec![
                    StandardItem {
                        label: dbus_menu_label(&clip(
                            &format!("Reason: {}", held.reason),
                            MAX_LINE_WIDTH,
                        )),
                        enabled: false,
                        ..Default::default()
                    }
                    .into(),
                    MenuItem::Separator,
                ];
                {
                    let tx = self.tx.clone();
                    let folder_id = folder.id.clone();
                    let item_id = held.id.clone();
                    sub.push(
                        StandardItem {
                            label: "Show diff…".to_owned(),
                            activate: Box::new(move |_| {
                                let _ = tx.send(TrayEvent::FsReviewHeld {
                                    folder: folder_id.clone(),
                                    item: item_id.clone(),
                                });
                            }),
                            ..Default::default()
                        }
                        .into(),
                    );
                }
                {
                    let tx = self.tx.clone();
                    let folder_id = folder.id.clone();
                    let item_id = held.id.clone();
                    sub.push(
                        StandardItem {
                            label: "Approve".to_owned(),
                            activate: Box::new(move |_| {
                                let _ = tx.send(TrayEvent::FsApproveHeld {
                                    folder: folder_id.clone(),
                                    item: item_id.clone(),
                                });
                            }),
                            ..Default::default()
                        }
                        .into(),
                    );
                }
                items.push(
                    SubMenu {
                        label: dbus_menu_label(&clip(
                            &format!("Held: {}", held.path),
                            MAX_LINE_WIDTH,
                        )),
                        submenu: sub,
                        ..Default::default()
                    }
                    .into(),
                );
            }
        }

        if !folder.conflicts.is_empty() {
            items.push(MenuItem::Separator);
            for conflict in folder.conflicts.iter().take(6) {
                let tx = self.tx.clone();
                let folder_id = folder.id.clone();
                let rel_path = conflict.path.clone();
                items.push(
                    StandardItem {
                        label: dbus_menu_label(&clip(
                            &format!("Show conflict diff: {}", conflict.path),
                            MAX_LINE_WIDTH,
                        )),
                        activate: Box::new(move |_| {
                            let _ = tx.send(TrayEvent::FsReviewConflict {
                                folder: folder_id.clone(),
                                path: rel_path.clone(),
                            });
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            }
        }

        if folder.missing_secrets.values().any(|v| !v.is_empty()) {
            items.push(MenuItem::Separator);
            for (host, missing) in &folder.missing_secrets {
                for sec in missing.iter().take(5) {
                    items.push(
                        StandardItem {
                            label: dbus_menu_label(&clip(
                                &format!("Run: credctl create {host} {}", sec.id),
                                MAX_LINE_WIDTH,
                            )),
                            enabled: false,
                            ..Default::default()
                        }
                        .into(),
                    );
                }
            }
        }

        items
    }

    fn build_repo_submenu(&self, repo: &StatusWire) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::{MenuItem, StandardItem};

        let s = &repo.status;
        let path = s.path.clone();
        let name = s.name.clone();
        let remote = s.remote.clone().unwrap_or_default();

        let mut items: Vec<MenuItem<Self>> = repo_detail_lines(repo)
            .into_iter()
            .map(|line| {
                StandardItem {
                    label: dbus_menu_label(&line),
                    enabled: false,
                    ..Default::default()
                }
                .into()
            })
            .collect();
        items.push(MenuItem::Separator);

        let actions = repo_actions(repo);

        // One click shows the diff.
        {
            let tx = self.tx.clone();
            let path_c = path.clone();
            let name_c = name.clone();
            items.push(
                StandardItem {
                    label: "Review the diff…".to_owned(),
                    enabled: actions.review_diff,
                    activate: Box::new(move |_| {
                        let _ = tx.send(TrayEvent::FgReviewDiff {
                            name: name_c.clone(),
                            path: path_c.clone(),
                        });
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        // One click approves (applies directly unless an interactive after_apply hook is present).
        if actions.apply {
            let tx = self.tx.clone();
            if s.has_after_apply {
                if let Some(argv) = self
                    .cfg
                    .fetch_guard_argv(&["apply", &path, &remote, "--pause"])
                {
                    items.push(
                        StandardItem {
                            label: actions.apply_label.to_owned(),
                            activate: Box::new(move |_| {
                                let _ = tx.send(TrayEvent::InTerminal(argv.clone()));
                            }),
                            ..Default::default()
                        }
                        .into(),
                    );
                }
            } else {
                let name_c = name.clone();
                let path_c = path.clone();
                let remote_c = remote.clone();
                items.push(
                    StandardItem {
                        label: "Approve & apply".to_owned(),
                        activate: Box::new(move |_| {
                            let _ = tx.send(TrayEvent::FgApproveApply {
                                name: name_c.clone(),
                                path: path_c.clone(),
                                remote: remote_c.clone(),
                            });
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            }
        }

        // One-click trust / mark reviewed when offered.
        if let Some(label) = actions.trust {
            let tx = self.tx.clone();
            let name_c = name.clone();
            let path_c = path.clone();
            let remote_c = remote.clone();
            items.push(
                StandardItem {
                    label: label.to_owned(),
                    activate: Box::new(move |_| {
                        let _ = tx.send(TrayEvent::FgApproveTrust {
                            name: name_c.clone(),
                            path: path_c.clone(),
                            remote: remote_c.clone(),
                        });
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        if actions.push {
            let tx = self.tx.clone();
            let path_c = path.clone();
            items.push(
                StandardItem {
                    label: "Push now".to_owned(),
                    enabled: !self.busy_push,
                    activate: Box::new(move |_| {
                        let _ = tx.send(TrayEvent::FgPush(Some(vec![path_c.clone()])));
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        {
            let tx = self.tx.clone();
            items.push(
                StandardItem {
                    label: dbus_menu_label(&actions.llm.label()),
                    enabled: actions.llm == LlmReview::Available,
                    activate: Box::new(move |_| {
                        let _ = tx.send(TrayEvent::FgReviewLlm { path: path.clone() });
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        items
    }
}

impl ksni::Tray for SharedTray {
    fn id(&self) -> String {
        "foldersync-tray".to_owned()
    }

    fn title(&self) -> String {
        TRAY_TITLE.to_owned()
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        vec![self.cached_icon.clone()]
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            title: TRAY_TITLE.to_owned(),
            description: self
                .tooltip_lines
                .iter()
                .map(|line| format_notification_body(line))
                .collect::<Vec<_>>()
                .join("\n"),
            ..Default::default()
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        let _ = self.tx.send(TrayEvent::Poll);
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::{MenuItem, StandardItem, SubMenu};

        let mut items: Vec<MenuItem<Self>> = Vec::new();
        let mut any_waiting = false;

        // 1. Lockdown pending rows.
        if let Some(lockdown) = &self.snapshot.lockdown {
            let pending = lockdown.pending_items();
            if !pending.is_empty() {
                any_waiting = true;
                items.push(
                    StandardItem {
                        label: format!("Lockdown pending ({})", pending.len()),
                        enabled: false,
                        ..Default::default()
                    }
                    .into(),
                );
                for row in pending {
                    let label = clip(
                        &format!("{} ({})", row.id, row.kind_label()),
                        MAX_LINE_WIDTH,
                    );
                    items.push(
                        SubMenu {
                            label: dbus_menu_label(&label),
                            submenu: self.build_lockdown_submenu(row, lockdown.host.as_deref()),
                            ..Default::default()
                        }
                        .into(),
                    );
                }
                items.push(MenuItem::Separator);
            }
        }

        // 2. foldersync waiting folders & delivered missing secrets.
        if let Some(fs) = &self.snapshot.foldersync {
            let waiting_folders: Vec<&FolderStatus> =
                fs.folders.iter().filter(|f| f.needs_attention()).collect();
            for folder in &waiting_folders {
                any_waiting = true;
                let first = folder_status_lines(folder)
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let title = clip(&format!("{}: {first}", folder.id), MAX_LINE_WIDTH);
                items.push(
                    SubMenu {
                        label: dbus_menu_label(&title),
                        submenu: self.build_folder_submenu(folder),
                        ..Default::default()
                    }
                    .into(),
                );
            }

            if !fs.missing_delivered_secrets.is_empty() {
                any_waiting = true;
                let mut sec_sub: Vec<MenuItem<Self>> = Vec::new();
                for (host, list) in &fs.missing_delivered_secrets {
                    for sec in list {
                        sec_sub.push(
                            StandardItem {
                                label: dbus_menu_label(&clip(
                                    &format!(
                                        "{host}: {} (credctl create {host} {})",
                                        sec.id, sec.id
                                    ),
                                    MAX_LINE_WIDTH,
                                )),
                                enabled: false,
                                ..Default::default()
                            }
                            .into(),
                        );
                    }
                }
                items.push(
                    SubMenu {
                        label: format!("Missing credentials ({})", sec_sub.len()),
                        submenu: sec_sub,
                        ..Default::default()
                    }
                    .into(),
                );
            }
        }

        // 3. fetch-guard waiting repositories.
        let mut repos: Vec<StatusWire> = self.snapshot.fetch_guard.clone().unwrap_or_default();
        repos.sort_by(|a, b| a.status.name.cmp(&b.status.name));
        let waiting_repos: Vec<&StatusWire> =
            repos.iter().filter(|r| fg_needs_attention(r)).collect();
        for repo in &waiting_repos {
            any_waiting = true;
            let first = repo_lines(repo).into_iter().next().unwrap_or_default();
            let title = clip(&format!("{}: {first}", repo.status.name), MAX_LINE_WIDTH);
            items.push(
                SubMenu {
                    label: dbus_menu_label(&title),
                    submenu: self.build_repo_submenu(repo),
                    ..Default::default()
                }
                .into(),
            );
        }

        if !any_waiting {
            let first = self
                .tooltip_lines
                .first()
                .cloned()
                .unwrap_or_else(|| "Everything up to date".to_owned());
            items.push(
                StandardItem {
                    label: dbus_menu_label(&first),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
        }

        // Overview submenus.
        if let Some(fs) = &self.snapshot.foldersync
            && !fs.folders.is_empty()
        {
            let host_state = if fs.remote_reachable {
                "online"
            } else {
                "offline"
            };
            let mut sub: Vec<MenuItem<Self>> = vec![
                StandardItem {
                    label: dbus_menu_label(&format!("{}: {host_state}", fs.remote_host)),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
                MenuItem::Separator,
            ];
            for folder in &fs.folders {
                let first = folder_status_lines(folder)
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| "Up to date".to_owned());
                sub.push(
                    StandardItem {
                        label: dbus_menu_label(&clip(
                            &format!("{}: {first}", folder.id),
                            MAX_LINE_WIDTH,
                        )),
                        enabled: false,
                        ..Default::default()
                    }
                    .into(),
                );
            }
            items.push(
                SubMenu {
                    label: format!("All {}", plural(fs.folders.len(), "folder", None)),
                    submenu: sub,
                    ..Default::default()
                }
                .into(),
            );
        }

        if !repos.is_empty() {
            let (summary, _, local_ahead, up_to_date) = overview_buckets(&repos);
            let mut all_sub: Vec<MenuItem<Self>> = vec![
                StandardItem {
                    label: dbus_menu_label(&clip(&summary, MAX_LINE_WIDTH)),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            ];
            if !local_ahead.is_empty() {
                all_sub.push(MenuItem::Separator);
                let ahead_items: Vec<MenuItem<Self>> = local_ahead
                    .iter()
                    .map(|repo| {
                        let tx = self.tx.clone();
                        let p = repo.status.path.clone();
                        StandardItem {
                            label: dbus_menu_label(&compact_overview_label(repo)),
                            enabled: !self.busy_push,
                            activate: Box::new(move |_| {
                                let _ = tx.send(TrayEvent::FgPush(Some(vec![p.clone()])));
                            }),
                            ..Default::default()
                        }
                        .into()
                    })
                    .collect();
                all_sub.push(
                    SubMenu {
                        label: format!("Local ahead ({})", local_ahead.len()),
                        submenu: ahead_items,
                        ..Default::default()
                    }
                    .into(),
                );
            }
            if !up_to_date.is_empty() {
                let clean_items: Vec<MenuItem<Self>> = up_to_date
                    .iter()
                    .map(|repo| {
                        StandardItem {
                            label: dbus_menu_label(&compact_overview_label(repo)),
                            enabled: false,
                            ..Default::default()
                        }
                        .into()
                    })
                    .collect();
                all_sub.push(
                    SubMenu {
                        label: format!("Up to date ({})", up_to_date.len()),
                        submenu: clean_items,
                        ..Default::default()
                    }
                    .into(),
                );
            }
            items.push(
                SubMenu {
                    label: format!(
                        "All {}",
                        plural(repos.len(), "repository", Some("repositories"))
                    ),
                    submenu: all_sub,
                    ..Default::default()
                }
                .into(),
            );
        }

        // Global actions.
        items.push(MenuItem::Separator);

        if self.cfg.foldersync_cli.is_some() {
            let tx = self.tx.clone();
            items.push(
                StandardItem {
                    label: if self.busy_sync {
                        "Syncing folders…".to_owned()
                    } else {
                        "Sync folders now".to_owned()
                    },
                    enabled: !self.busy_sync,
                    activate: Box::new(move |_| {
                        let _ = tx.send(TrayEvent::FsSyncNow);
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        if self.cfg.fetch_guard_cli.is_some() {
            {
                let tx = self.tx.clone();
                items.push(
                    StandardItem {
                        label: "Fetch repos now".to_owned(),
                        activate: Box::new(move |_| {
                            let _ = tx.send(TrayEvent::FgFetch);
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            }

            let pushable = repos.iter().filter(|r| can_push(r)).count();
            let tx = self.tx.clone();
            let push_label = if self.busy_push {
                "Pushing…".to_owned()
            } else if pushable > 0 {
                format!("Push all ({pushable})")
            } else {
                "Push all (none ahead)".to_owned()
            };
            items.push(
                StandardItem {
                    label: push_label,
                    enabled: pushable > 0 && !self.busy_push,
                    activate: Box::new(move |_| {
                        let _ = tx.send(TrayEvent::FgPush(None));
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        {
            let tx = self.tx.clone();
            items.push(
                StandardItem {
                    label: "Refresh".to_owned(),
                    activate: Box::new(move |_| {
                        let _ = tx.send(TrayEvent::Poll);
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        items.push(MenuItem::Separator);
        {
            let tx = self.tx.clone();
            items.push(
                StandardItem {
                    label: "Quit".to_owned(),
                    activate: Box::new(move |_| {
                        let _ = tx.send(TrayEvent::Quit);
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        items
    }
}

/// Runs the unified `StatusNotifierItem` tray daemon until Quit or SIGTERM/SIGINT.
pub fn run(cfg: &SharedTrayConfig) -> Result<(), TrayError> {
    let (tx, rx) = mpsc::channel::<TrayEvent>();
    let notifier = start_notifier();
    let mut tracker = NotificationTracker::default();

    let stop_flag = Arc::new(AtomicBool::new(false));
    let _ = signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&stop_flag));
    let _ = signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&stop_flag));

    let tray = SharedTray::new(tx.clone(), cfg.clone());
    let handle = tray
        .assume_sni_available(true)
        .spawn()
        .map_err(|e| TrayError::runtime(format!("failed to start StatusNotifierItem tray: {e}")))?;

    let mut polling = false;
    let mut poll_queued = false;

    let start_poll = |polling: &mut bool,
                      poll_queued: &mut bool,
                      tx: &Sender<TrayEvent>,
                      cfg: &SharedTrayConfig| {
        if *polling {
            *poll_queued = true;
            return;
        }
        *polling = true;
        *poll_queued = false;
        let tx_c = tx.clone();
        let cfg_c = cfg.clone();
        thread::spawn(move || {
            let snap = poll_all(&cfg_c);
            let _ = tx_c.send(TrayEvent::PollDone(Box::new(snap)));
        });
    };

    start_poll(&mut polling, &mut poll_queued, &tx, cfg);
    let mut next_poll = Instant::now() + cfg.poll_interval;

    loop {
        if stop_flag.load(Ordering::Relaxed) || handle.is_closed() {
            break;
        }
        let now = Instant::now();
        let wait = next_poll
            .saturating_duration_since(now)
            .min(Duration::from_secs(1));

        match rx.recv_timeout(wait) {
            Ok(TrayEvent::Quit) | Err(RecvTimeoutError::Disconnected) => break,
            Ok(TrayEvent::Poll) => {
                start_poll(&mut polling, &mut poll_queued, &tx, cfg);
                next_poll = Instant::now() + cfg.poll_interval;
            }
            Ok(TrayEvent::PollDone(snap)) => {
                polling = false;
                for msg in tracker.diff(&snap) {
                    let _ = notifier.send(msg);
                }
                handle.update(|t| {
                    t.initialized = true;
                    t.snapshot = *snap;
                    t.refresh_visuals();
                });
                if poll_queued {
                    start_poll(&mut polling, &mut poll_queued, &tx, cfg);
                    next_poll = Instant::now() + cfg.poll_interval;
                }
            }
            Ok(TrayEvent::FgReviewDiff { name, path }) => {
                let tx_c = tx.clone();
                let cfg_c = cfg.clone();
                thread::spawn(move || {
                    let error = match cfg_c.fetch_guard_command() {
                        Some(mut cmd) => {
                            cmd.args(["review", &path, "--print-files"]);
                            open_printed_diff(&mut cmd, &cfg_c.editor, &name)
                        }
                        None => Some("fetch-guard CLI not configured".to_owned()),
                    };
                    let _ = tx_c.send(TrayEvent::ActionFinished {
                        error,
                        refresh: false,
                    });
                });
            }
            Ok(TrayEvent::FgApproveApply { name, path, remote }) => {
                let tx_c = tx.clone();
                let cfg_c = cfg.clone();
                thread::spawn(move || {
                    let error = run_simple_cli(
                        cfg_c.fetch_guard_command(),
                        &["apply", &path, &remote],
                        &format!("{name}: apply failed"),
                    );
                    let _ = tx_c.send(TrayEvent::ActionFinished {
                        error,
                        refresh: true,
                    });
                });
            }
            Ok(TrayEvent::FgApproveTrust { name, path, remote }) => {
                let tx_c = tx.clone();
                let cfg_c = cfg.clone();
                thread::spawn(move || {
                    let error = run_simple_cli(
                        cfg_c.fetch_guard_command(),
                        &["trust", &path, &remote],
                        &format!("{name}: trust failed"),
                    );
                    let _ = tx_c.send(TrayEvent::ActionFinished {
                        error,
                        refresh: true,
                    });
                });
            }
            Ok(TrayEvent::FgPush(paths)) => {
                handle.update(|t| t.busy_push = true);
                let tx_c = tx.clone();
                let cfg_c = cfg.clone();
                thread::spawn(move || {
                    let error = match cfg_c.fetch_guard_command() {
                        Some(mut cmd) => {
                            cmd.arg("push");
                            if let Some(list) = paths {
                                cmd.args(&list);
                            } else {
                                cmd.arg("--all");
                            }
                            match run_command_captured(&mut cmd, Some(PUSH_TIMEOUT)) {
                                Ok(out) if out.success() => None,
                                Ok(out) if out.timed_out => Some("Push timed out.".to_owned()),
                                Ok(out) => Some(
                                    out.stderr_tail()
                                        .unwrap_or_else(|| "Push failed.".to_owned()),
                                ),
                                Err(e) => Some(format!("Push failed: {e}")),
                            }
                        }
                        None => Some("fetch-guard CLI not configured".to_owned()),
                    };
                    let _ = tx_c.send(TrayEvent::ActionFinished {
                        error,
                        refresh: true,
                    });
                });
            }
            Ok(TrayEvent::FgReviewLlm { path }) => {
                if let Some(argv) = cfg.fetch_guard_argv(&["review-llm", &path, "--open"])
                    && let Some((prog, args)) = argv.split_first()
                {
                    let _ = spawn_reaped(prog, args);
                }
                schedule_delayed_poll(tx.clone(), Duration::from_secs(5));
            }
            Ok(TrayEvent::FgFetch) => {
                if !spawn_reaped(
                    "systemctl",
                    &[
                        "--user".to_owned(),
                        "start".to_owned(),
                        cfg.fetch_unit.clone(),
                    ],
                ) && let Some(argv) = cfg.fetch_guard_argv(&["fetch"])
                    && let Some((prog, args)) = argv.split_first()
                {
                    let _ = spawn_reaped(prog, args);
                }
                schedule_delayed_poll(tx.clone(), Duration::from_secs(8));
            }
            Ok(TrayEvent::FsReviewHeld { folder, item }) => {
                let tx_c = tx.clone();
                let cfg_c = cfg.clone();
                thread::spawn(move || {
                    let error = match cfg_c.foldersync_command() {
                        Some(mut cmd) => {
                            cmd.args(["review", &folder, &item, "--print-files"]);
                            open_printed_diff(&mut cmd, &cfg_c.editor, &folder)
                        }
                        None => Some("foldersync CLI not configured".to_owned()),
                    };
                    let _ = tx_c.send(TrayEvent::ActionFinished {
                        error,
                        refresh: false,
                    });
                });
            }
            Ok(TrayEvent::FsApproveHeld { folder, item }) => {
                let tx_c = tx.clone();
                let cfg_c = cfg.clone();
                thread::spawn(move || {
                    let error = run_simple_cli(
                        cfg_c.foldersync_command(),
                        &["approve", &folder, &item],
                        &format!("{folder}: approve failed"),
                    );
                    let _ = tx_c.send(TrayEvent::ActionFinished {
                        error,
                        refresh: true,
                    });
                });
            }
            Ok(TrayEvent::FsReviewConflict { folder, path }) => {
                let tx_c = tx.clone();
                let cfg_c = cfg.clone();
                thread::spawn(move || {
                    let error = match cfg_c.foldersync_command() {
                        Some(mut cmd) => {
                            cmd.args(["diff-discarded", &folder, &path, "--print-files"]);
                            open_printed_diff(&mut cmd, &cfg_c.editor, &folder)
                        }
                        None => Some("foldersync CLI not configured".to_owned()),
                    };
                    let _ = tx_c.send(TrayEvent::ActionFinished {
                        error,
                        refresh: false,
                    });
                });
            }
            Ok(TrayEvent::FsSyncNow) => {
                handle.update(|t| t.busy_sync = true);
                let tx_c = tx.clone();
                let cfg_c = cfg.clone();
                thread::spawn(move || {
                    let error = run_simple_cli(
                        cfg_c.foldersync_command(),
                        &["sync", "--if-online"],
                        "foldersync sync failed",
                    );
                    let _ = tx_c.send(TrayEvent::ActionFinished {
                        error,
                        refresh: true,
                    });
                });
            }
            Ok(TrayEvent::LockdownDone { id, host }) => {
                let tx_c = tx.clone();
                let path = cfg.lockdown_status_path.clone();
                thread::spawn(move || {
                    let error = lockdown::confirm_item(&path, &id, host.as_deref())
                        .err()
                        .map(|e| format!("Failed to confirm {id}: {e}"));
                    let _ = tx_c.send(TrayEvent::ActionFinished {
                        error,
                        refresh: true,
                    });
                });
            }
            Ok(TrayEvent::OpenUrl(url)) => {
                if let Err(err) = open_http_url(&url) {
                    let _ = notifier.send(NotifyMessage {
                        title: TRAY_TITLE.to_owned(),
                        body: err,
                        level: NotifyLevel::Warning,
                        sticky: false,
                    });
                }
            }
            Ok(TrayEvent::InTerminal(command)) => {
                spawn_terminal(&cfg.terminal, &command);
            }
            Ok(TrayEvent::ActionFinished { error, refresh }) => {
                handle.update(|t| {
                    t.busy_push = false;
                    t.busy_sync = false;
                });
                if let Some(msg) = error {
                    let _ = notifier.send(NotifyMessage {
                        title: TRAY_TITLE.to_owned(),
                        body: msg,
                        level: NotifyLevel::Warning,
                        sticky: false,
                    });
                }
                if refresh {
                    start_poll(&mut polling, &mut poll_queued, &tx, cfg);
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                if Instant::now() >= next_poll {
                    start_poll(&mut polling, &mut poll_queued, &tx, cfg);
                    next_poll = Instant::now() + cfg.poll_interval;
                }
            }
        }
    }

    handle.shutdown().wait();
    Ok(())
}

fn open_printed_diff(cmd: &mut std::process::Command, editor: &str, label: &str) -> Option<String> {
    match run_command_captured(cmd, Some(Duration::from_secs(30))) {
        Ok(out) if matches!(out.code, Some(0 | 2)) => {
            match serde_json::from_str::<Vec<String>>(&out.stdout) {
                Ok(files) => spawn_editor(editor, &files).err(),
                Err(err) => Some(format!("{label}: invalid diff file list: {err}")),
            }
        }
        Ok(out) => Some(format!(
            "{label}: {}",
            out.stderr_tail()
                .unwrap_or_else(|| "could not prepare diff".to_owned())
        )),
        Err(err) => Some(format!("{label}: {err}")),
    }
}

fn run_simple_cli(
    cmd_opt: Option<std::process::Command>,
    args: &[&str],
    fallback_msg: &str,
) -> Option<String> {
    let Some(mut cmd) = cmd_opt else {
        return Some(format!("{fallback_msg}: CLI not configured"));
    };
    cmd.args(args);
    match run_command_captured(&mut cmd, Some(ACTION_TIMEOUT)) {
        Ok(out) if out.success() => None,
        Ok(out) if out.timed_out => Some(format!("{fallback_msg}: timed out")),
        Ok(out) => Some(out.stderr_tail().unwrap_or_else(|| fallback_msg.to_owned())),
        Err(err) => Some(format!("{fallback_msg}: {err}")),
    }
}

fn schedule_delayed_poll(tx: Sender<TrayEvent>, delay: Duration) {
    thread::spawn(move || {
        thread::sleep(delay);
        let _ = tx.send(TrayEvent::Poll);
    });
}
