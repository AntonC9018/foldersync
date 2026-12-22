//! Unified `StatusNotifierItem` + `DBusMenu` tray indicator for `fetch-guard`, `foldersync`, and
//! lockdown's pending rows.

use std::process::Command;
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
use foldersync::notify::Urgency;
use foldersync::status::FolderStatus;
use ksni::blocking::TrayMethods;
use ksni::menu::{MenuItem, StandardItem, SubMenu};

use crate::error::TrayError;
use crate::launch::{open_http_url, spawn_editor, spawn_reaped, spawn_terminal};
use crate::lockdown::{self, LockdownExpectation, LockdownItem};
use crate::notify::{NotificationTracker, NotifyMessage, format_notification_body, start_notifier};
use crate::sources::{SharedTrayConfig, TraySnapshot, poll_all};
use crate::summary::{folder_status_lines, lockdown_item_detail_lines, summarize_tray};

const ACTION_TIMEOUT: Duration = Duration::from_secs(120);
const PUSH_TIMEOUT: Duration = Duration::from_secs(300);
const SYNC_TIMEOUT: Duration = Duration::from_secs(45 * 60);
const TRAY_TITLE: &str = "Foldersync";

#[derive(Clone, Copy, PartialEq, Eq)]
enum BusyKind {
    None,
    Push,
    Sync,
    Fetch,
}

#[derive(Clone)]
enum TrayEvent {
    Poll,
    PollDone(Box<TraySnapshot>),
    FgReviewDiff {
        name: String,
        path: String,
    },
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
    FsReviewHeld {
        folder: String,
        item: String,
    },
    FsApproveHeld {
        folder: String,
        item: String,
        expected_sha256: Option<String>,
    },
    FsReviewConflict {
        folder: String,
        path: String,
    },
    FsSyncNow,
    LockdownDone {
        id: String,
        host: Option<String>,
        expected: LockdownExpectation,
    },
    OpenUrl(String),
    InTerminal(Vec<String>),
    ActionFinished {
        busy: BusyKind,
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
    busy_fetch: bool,
    badge_color: BadgeColor,
    badge_text: String,
    tooltip_lines: Vec<String>,
    cached_icon: ksni::Icon,
    tx: Sender<TrayEvent>,
    cfg: SharedTrayConfig,
}

fn label_item(text: &str) -> MenuItem<SharedTray> {
    StandardItem {
        label: dbus_menu_label(text),
        enabled: false,
        ..Default::default()
    }
    .into()
}

fn action_item(
    label: &str,
    enabled: bool,
    tx: &Sender<TrayEvent>,
    event: TrayEvent,
) -> MenuItem<SharedTray> {
    let tx = tx.clone();
    StandardItem {
        label: dbus_menu_label(label),
        enabled,
        activate: Box::new(move |_| {
            let _ = tx.send(event.clone());
        }),
        ..Default::default()
    }
    .into()
}

fn sub_menu(label: &str, submenu: Vec<MenuItem<SharedTray>>) -> MenuItem<SharedTray> {
    SubMenu {
        label: dbus_menu_label(label),
        submenu,
        ..Default::default()
    }
    .into()
}

impl SharedTray {
    fn new(tx: Sender<TrayEvent>, cfg: SharedTrayConfig) -> Self {
        let initial = summarize_tray(&TraySnapshot::default(), false);
        Self {
            initialized: false,
            snapshot: TraySnapshot::default(),
            busy_push: false,
            busy_sync: false,
            busy_fetch: false,
            badge_color: initial.color,
            badge_text: initial.badge_text.clone(),
            tooltip_lines: initial.tooltip_lines,
            cached_icon: render_badge(initial.color, &initial.badge_text),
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
        started_at: Option<u64>,
    ) -> Vec<MenuItem<Self>> {
        let mut items: Vec<MenuItem<Self>> = lockdown_item_detail_lines(item, default_host)
            .into_iter()
            .map(|line| label_item(&clip(&line, MAX_LINE_WIDTH)))
            .collect();
        items.push(MenuItem::Separator);
        if let Some(url) = item.safe_url() {
            items.push(action_item(
                "Open link…",
                true,
                &self.tx,
                TrayEvent::OpenUrl(url.to_owned()),
            ));
        }
        if !item.is_pending() {
            // Only `manual` and `failed` rows can be confirmed; anything else is still being
            // worked on by lockdown itself.
            items.push(label_item("Waiting for lockdown to resolve this row"));
            return items;
        }
        items.push(action_item(
            "Done",
            true,
            &self.tx,
            TrayEvent::LockdownDone {
                id: item.id.clone(),
                host: item
                    .host
                    .clone()
                    .or_else(|| default_host.map(ToOwned::to_owned)),
                expected: LockdownExpectation {
                    started_at,
                    plugin: item.plugin.clone(),
                    status: item.status.clone(),
                    steps: item.steps.clone(),
                    reason: item.reason.clone(),
                    url: item.url.clone(),
                },
            },
        ));
        items
    }

    fn build_folder_submenu(&self, folder: &FolderStatus) -> Vec<MenuItem<Self>> {
        let mut items: Vec<MenuItem<Self>> = folder_status_lines(folder)
            .into_iter()
            .map(|line| label_item(&clip(&line, MAX_LINE_WIDTH)))
            .collect();

        if !folder.held_items.is_empty() {
            items.push(MenuItem::Separator);
            for held in &folder.held_items {
                let sub = vec![
                    label_item(&clip(&format!("Reason: {}", held.reason), MAX_LINE_WIDTH)),
                    MenuItem::Separator,
                    action_item(
                        "Show diff…",
                        true,
                        &self.tx,
                        TrayEvent::FsReviewHeld {
                            folder: folder.id.clone(),
                            item: held.id.clone(),
                        },
                    ),
                    action_item(
                        if held.staged_sha256.is_some() {
                            "Approve"
                        } else {
                            "Approve (review diff first)"
                        },
                        held.staged_sha256.is_some(),
                        &self.tx,
                        TrayEvent::FsApproveHeld {
                            folder: folder.id.clone(),
                            item: held.id.clone(),
                            expected_sha256: held.staged_sha256.clone(),
                        },
                    ),
                ];
                items.push(sub_menu(
                    &clip(&format!("Held: {}", held.path), MAX_LINE_WIDTH),
                    sub,
                ));
            }
        }

        if !folder.conflicts.is_empty() {
            items.push(MenuItem::Separator);
            for conflict in folder.conflicts.iter().take(6) {
                items.push(action_item(
                    &clip(
                        &format!("Show conflict diff: {}", conflict.path),
                        MAX_LINE_WIDTH,
                    ),
                    true,
                    &self.tx,
                    TrayEvent::FsReviewConflict {
                        folder: folder.id.clone(),
                        path: conflict.path.clone(),
                    },
                ));
            }
        }

        if folder.missing_secrets.values().any(|v| !v.is_empty()) {
            items.push(MenuItem::Separator);
            for (host, missing) in &folder.missing_secrets {
                for sec in missing.iter().take(5) {
                    items.push(label_item(&clip(
                        &format!("Run: credctl create {host} {}", sec.id),
                        MAX_LINE_WIDTH,
                    )));
                }
            }
        }
        items
    }

    fn build_repo_submenu(&self, repo: &StatusWire) -> Vec<MenuItem<Self>> {
        let s = &repo.status;
        let remote = s.remote.clone().unwrap_or_default();
        let actions = repo_actions(repo);

        let mut items: Vec<MenuItem<Self>> = repo_detail_lines(repo)
            .into_iter()
            .map(|l| label_item(&l))
            .collect();
        items.push(MenuItem::Separator);

        items.push(action_item(
            "Review the diff…",
            actions.review_diff,
            &self.tx,
            TrayEvent::FgReviewDiff {
                name: s.name.clone(),
                path: s.path.clone(),
            },
        ));

        if actions.apply {
            if s.has_after_apply {
                if let Some(argv) = self
                    .cfg
                    .fetch_guard_argv(&["apply", &s.path, &remote, "--pause"])
                {
                    items.push(action_item(
                        actions.apply_label,
                        true,
                        &self.tx,
                        TrayEvent::InTerminal(argv),
                    ));
                }
            } else {
                items.push(action_item(
                    "Approve & apply",
                    true,
                    &self.tx,
                    TrayEvent::FgApproveApply {
                        name: s.name.clone(),
                        path: s.path.clone(),
                        remote: remote.clone(),
                    },
                ));
            }
        }

        if let Some(label) = actions.trust {
            items.push(action_item(
                label,
                true,
                &self.tx,
                TrayEvent::FgApproveTrust {
                    name: s.name.clone(),
                    path: s.path.clone(),
                    remote,
                },
            ));
        }

        if actions.push {
            items.push(action_item(
                "Push now",
                !self.busy_push,
                &self.tx,
                TrayEvent::FgPush(Some(vec![s.path.clone()])),
            ));
        }

        items.push(action_item(
            &actions.llm.label(),
            actions.llm == LlmReview::Available,
            &self.tx,
            TrayEvent::FgReviewLlm {
                path: s.path.clone(),
            },
        ));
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

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let mut items: Vec<MenuItem<Self>> = Vec::new();
        let mut any_waiting = false;

        // 1. Unfinished lockdown rows, including unknown statuses that cannot be confirmed here.
        if let Some(lockdown) = &self.snapshot.lockdown {
            let unfinished = lockdown.unfinished_items();
            if !unfinished.is_empty() {
                any_waiting = true;
                items.push(label_item(&format!(
                    "Lockdown unfinished ({})",
                    unfinished.len()
                )));
                for row in unfinished {
                    let title = clip(
                        &format!("{} ({})", row.id, row.kind_label()),
                        MAX_LINE_WIDTH,
                    );
                    items.push(sub_menu(
                        &title,
                        self.build_lockdown_submenu(
                            row,
                            lockdown.host.as_deref(),
                            lockdown.started_at,
                        ),
                    ));
                }
                items.push(MenuItem::Separator);
            }
        }

        // 2. foldersync waiting folders & missing delivered credentials.
        if let Some(fs) = &self.snapshot.foldersync {
            for folder in fs.folders.iter().filter(|f| f.needs_attention()) {
                any_waiting = true;
                let first = folder_status_lines(folder)
                    .into_iter()
                    .next()
                    .unwrap_or_default();
                let title = clip(&format!("{}: {first}", folder.id), MAX_LINE_WIDTH);
                items.push(sub_menu(&title, self.build_folder_submenu(folder)));
            }
            if !fs.missing_delivered_secrets.is_empty() {
                any_waiting = true;
                let sec_sub: Vec<MenuItem<Self>> = fs
                    .missing_delivered_secrets
                    .iter()
                    .flat_map(|(host, list)| {
                        list.iter().map(move |sec| {
                            label_item(&clip(
                                &format!("{host}: {} (credctl create {host} {})", sec.id, sec.id),
                                MAX_LINE_WIDTH,
                            ))
                        })
                    })
                    .collect();
                items.push(sub_menu(
                    &format!("Missing credentials ({})", sec_sub.len()),
                    sec_sub,
                ));
            }
        }

        // 3. fetch-guard waiting repositories.
        let mut repos: Vec<StatusWire> = self.snapshot.fetch_guard.clone().unwrap_or_default();
        repos.sort_by(|a, b| a.status.name.cmp(&b.status.name));
        for repo in repos.iter().filter(|r| fg_needs_attention(r)) {
            any_waiting = true;
            let first = repo_lines(repo).into_iter().next().unwrap_or_default();
            let title = clip(&format!("{}: {first}", repo.status.name), MAX_LINE_WIDTH);
            items.push(sub_menu(&title, self.build_repo_submenu(repo)));
        }

        // Always show source-level errors even when other items are waiting.
        let mut source_errors: Vec<String> = Vec::new();
        if let Some(err) = &self.snapshot.lockdown_error {
            source_errors.push(format!("Lockdown error: {err}"));
        }
        if let Some(err) = &self.snapshot.foldersync_error {
            source_errors.push(format!("foldersync error: {err}"));
        }
        if let Some(err) = &self.snapshot.fetch_guard_error {
            source_errors.push(format!("fetch-guard error: {err}"));
        }
        if let Some(fs) = &self.snapshot.foldersync {
            for err in &fs.snapshot_errors {
                source_errors.push(format!("Snapshot error: {err}"));
            }
            for (host, err) in &fs.delivered_check_errors {
                source_errors.push(format!("Credential check error ({host}): {err}"));
            }
        }
        if !source_errors.is_empty() {
            any_waiting = true;
            for line in source_errors.into_iter().take(4) {
                items.push(label_item(&clip(&line, MAX_LINE_WIDTH)));
            }
        }

        if !any_waiting {
            let first = self
                .tooltip_lines
                .first()
                .map_or("Everything up to date", String::as_str);
            items.push(label_item(first));
        }

        // Compact overviews.
        if let Some(fs) = &self.snapshot.foldersync
            && !fs.folders.is_empty()
        {
            let reach = if !fs.remote_checked {
                "not checked yet"
            } else if fs.remote_reachable {
                "online"
            } else {
                "offline"
            };
            let mut sub = vec![
                label_item(&format!("{}: {reach}", fs.remote_host)),
                MenuItem::Separator,
            ];
            for folder in &fs.folders {
                let first = folder_status_lines(folder)
                    .into_iter()
                    .next()
                    .unwrap_or_else(|| "Up to date".to_owned());
                sub.push(label_item(&clip(
                    &format!("{}: {first}", folder.id),
                    MAX_LINE_WIDTH,
                )));
            }
            items.push(sub_menu(
                &format!("All {}", plural(fs.folders.len(), "folder", None)),
                sub,
            ));
        }

        if !repos.is_empty() {
            let (summary, _, local_ahead, up_to_date) = overview_buckets(&repos);
            let mut all_sub = vec![label_item(&clip(&summary, MAX_LINE_WIDTH))];
            if !local_ahead.is_empty() {
                all_sub.push(MenuItem::Separator);
                let ahead_items = local_ahead
                    .iter()
                    .map(|r| {
                        action_item(
                            &compact_overview_label(r),
                            !self.busy_push,
                            &self.tx,
                            TrayEvent::FgPush(Some(vec![r.status.path.clone()])),
                        )
                    })
                    .collect();
                all_sub.push(sub_menu(
                    &format!("Local ahead ({})", local_ahead.len()),
                    ahead_items,
                ));
            }
            if !up_to_date.is_empty() {
                let clean_items = up_to_date
                    .iter()
                    .map(|r| label_item(&compact_overview_label(r)))
                    .collect();
                all_sub.push(sub_menu(
                    &format!("Up to date ({})", up_to_date.len()),
                    clean_items,
                ));
            }
            items.push(sub_menu(
                &format!(
                    "All {}",
                    plural(repos.len(), "repository", Some("repositories"))
                ),
                all_sub,
            ));
        }

        items.push(MenuItem::Separator);
        if self.cfg.foldersync_cli.is_some() {
            items.push(action_item(
                if self.busy_sync {
                    "Syncing folders…"
                } else {
                    "Sync folders now"
                },
                !self.busy_sync,
                &self.tx,
                TrayEvent::FsSyncNow,
            ));
        }
        if self.cfg.fetch_guard_cli.is_some() {
            items.push(action_item(
                if self.busy_fetch {
                    "Fetching repos…"
                } else {
                    "Fetch repos now"
                },
                !self.busy_fetch,
                &self.tx,
                TrayEvent::FgFetch,
            ));
            let pushable = repos.iter().filter(|r| can_push(r)).count();
            let push_label = if self.busy_push {
                "Pushing…".to_owned()
            } else if pushable > 0 {
                format!("Push all ({pushable})")
            } else {
                "Push all (none ahead)".to_owned()
            };
            items.push(action_item(
                &push_label,
                pushable > 0 && !self.busy_push,
                &self.tx,
                TrayEvent::FgPush(None),
            ));
        }
        items.push(action_item("Refresh", true, &self.tx, TrayEvent::Poll));
        items.push(MenuItem::Separator);
        items.push(action_item("Quit", true, &self.tx, TrayEvent::Quit));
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

    let handle = SharedTray::new(tx.clone(), cfg.clone())
        .assume_sni_available(true)
        .spawn()
        .map_err(|e| TrayError::runtime(format!("failed to start StatusNotifierItem tray: {e}")))?;

    let mut polling = false;
    let mut poll_queued = false;
    let mut busy_push = false;
    let mut busy_sync = false;
    let mut busy_fetch = false;
    let trigger_poll = |polling: &mut bool, poll_queued: &mut bool| {
        if *polling {
            *poll_queued = true;
            return;
        }
        *polling = true;
        *poll_queued = false;
        let (tx_c, cfg_c) = (tx.clone(), cfg.clone());
        thread::spawn(move || {
            let _ = tx_c.send(TrayEvent::PollDone(Box::new(poll_all(&cfg_c))));
        });
    };

    let next_deadline = |interval: Duration| {
        Instant::now()
            .checked_add(interval)
            .unwrap_or_else(Instant::now)
    };

    trigger_poll(&mut polling, &mut poll_queued);
    let mut next_poll = next_deadline(cfg.poll_interval);

    loop {
        if stop_flag.load(Ordering::Relaxed) || handle.is_closed() {
            break;
        }
        let wait = next_poll
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(1));

        match rx.recv_timeout(wait) {
            Ok(TrayEvent::Quit) | Err(RecvTimeoutError::Disconnected) => break,
            Ok(TrayEvent::Poll) => {
                trigger_poll(&mut polling, &mut poll_queued);
                next_poll = next_deadline(cfg.poll_interval);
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
                    trigger_poll(&mut polling, &mut poll_queued);
                    next_poll = next_deadline(cfg.poll_interval);
                }
            }
            Ok(TrayEvent::FgReviewDiff { name, path }) => {
                spawn_diff(
                    &tx,
                    cfg.fetch_guard_command(),
                    vec!["review".into(), "--print-files".into(), "--".into(), path],
                    &cfg.editor,
                    &name,
                    false,
                );
            }
            Ok(TrayEvent::FgApproveApply { name, path, remote }) => {
                spawn_cli(
                    &tx,
                    BusyKind::None,
                    cfg.fetch_guard_command(),
                    vec!["apply".into(), "--".into(), path, remote],
                    ACTION_TIMEOUT,
                    format!("{name}: apply failed"),
                );
            }
            Ok(TrayEvent::FgApproveTrust { name, path, remote }) => {
                spawn_cli(
                    &tx,
                    BusyKind::None,
                    cfg.fetch_guard_command(),
                    vec!["trust".into(), "--".into(), path, remote],
                    ACTION_TIMEOUT,
                    format!("{name}: trust failed"),
                );
            }
            Ok(TrayEvent::FgPush(paths)) => {
                if busy_push {
                    continue;
                }
                busy_push = true;
                handle.update(|t| t.busy_push = true);
                let mut args = vec!["push".to_owned()];
                match paths {
                    Some(list) => {
                        args.push("--".to_owned());
                        args.extend(list);
                    }
                    None => args.push("--all".to_owned()),
                }
                spawn_cli(
                    &tx,
                    BusyKind::Push,
                    cfg.fetch_guard_command(),
                    args,
                    PUSH_TIMEOUT,
                    "Push failed".to_owned(),
                );
            }
            Ok(TrayEvent::FgReviewLlm { path }) => {
                if let Some(argv) = cfg.fetch_guard_argv(&["review-llm", "--open", "--", &path])
                    && let Some((prog, args)) = argv.split_first()
                {
                    let _ = spawn_reaped(prog, args);
                }
                schedule_poll(&tx, Duration::from_secs(5));
            }
            Ok(TrayEvent::FgFetch) => {
                if busy_fetch {
                    continue;
                }
                busy_fetch = true;
                handle.update(|t| t.busy_fetch = true);
                let (tx_c, use_unit, unit, fg_cmd) = (
                    tx.clone(),
                    !cfg.fetch_guard_explicit,
                    cfg.fetch_unit.clone(),
                    cfg.fetch_guard_command(),
                );
                thread::spawn(move || {
                    let error = run_unit_or_cli(
                        use_unit,
                        &unit,
                        ACTION_TIMEOUT,
                        fg_cmd,
                        &["fetch"],
                        "Fetch failed",
                    );
                    let _ = tx_c.send(TrayEvent::ActionFinished {
                        busy: BusyKind::Fetch,
                        error,
                        refresh: true,
                    });
                });
            }
            Ok(TrayEvent::FsReviewHeld { folder, item }) => {
                spawn_diff(
                    &tx,
                    cfg.foldersync_command(),
                    vec![
                        "review".into(),
                        "--print-files".into(),
                        "--".into(),
                        folder.clone(),
                        item,
                    ],
                    &cfg.editor,
                    &folder,
                    true,
                );
            }
            Ok(TrayEvent::FsApproveHeld {
                folder,
                item,
                expected_sha256,
            }) => {
                let mut args = vec!["approve".into()];
                if let Some(sha) = expected_sha256 {
                    args.push("--expected-sha256".into());
                    args.push(sha);
                }
                args.push("--".into());
                args.push(folder.clone());
                args.push(item);
                spawn_cli(
                    &tx,
                    BusyKind::None,
                    cfg.foldersync_command(),
                    args,
                    ACTION_TIMEOUT,
                    format!("{folder}: approve failed"),
                );
            }
            Ok(TrayEvent::FsReviewConflict { folder, path }) => {
                spawn_diff(
                    &tx,
                    cfg.foldersync_command(),
                    vec![
                        "diff-discarded".into(),
                        "--print-files".into(),
                        "--".into(),
                        folder.clone(),
                        path,
                    ],
                    &cfg.editor,
                    &folder,
                    false,
                );
            }
            Ok(TrayEvent::FsSyncNow) => {
                if busy_sync {
                    continue;
                }
                busy_sync = true;
                handle.update(|t| t.busy_sync = true);
                let (tx_c, use_unit, unit, fs_cmd) = (
                    tx.clone(),
                    !cfg.foldersync_explicit,
                    cfg.sync_unit.clone(),
                    cfg.foldersync_command(),
                );
                thread::spawn(move || {
                    let error = run_unit_or_cli(
                        use_unit,
                        &unit,
                        SYNC_TIMEOUT,
                        fs_cmd,
                        &["sync"],
                        "foldersync sync failed",
                    );
                    let _ = tx_c.send(TrayEvent::ActionFinished {
                        busy: BusyKind::Sync,
                        error,
                        refresh: true,
                    });
                });
            }
            Ok(TrayEvent::LockdownDone { id, host, expected }) => {
                let (tx_c, path) = (tx.clone(), cfg.lockdown_status_path.clone());
                thread::spawn(move || {
                    let error =
                        lockdown::confirm_item(&path, &id, host.as_deref(), Some(&expected))
                            .err()
                            .map(|e| format!("Failed to confirm {id}: {e}"));
                    let _ = tx_c.send(TrayEvent::ActionFinished {
                        busy: BusyKind::None,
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
                        level: Urgency::Warning,
                        sticky: false,
                    });
                }
            }
            Ok(TrayEvent::InTerminal(command)) => {
                let tx_c = tx.clone();
                spawn_terminal(&cfg.terminal, &command, move |err| {
                    let _ = tx_c.send(TrayEvent::ActionFinished {
                        busy: BusyKind::None,
                        error: Some(err),
                        refresh: false,
                    });
                });
            }
            Ok(TrayEvent::ActionFinished {
                busy,
                error,
                refresh,
            }) => {
                match busy {
                    BusyKind::None => {}
                    BusyKind::Push => {
                        busy_push = false;
                        handle.update(|t| t.busy_push = false);
                    }
                    BusyKind::Sync => {
                        busy_sync = false;
                        handle.update(|t| t.busy_sync = false);
                    }
                    BusyKind::Fetch => {
                        busy_fetch = false;
                        handle.update(|t| t.busy_fetch = false);
                    }
                }
                if let Some(body) = error {
                    let _ = notifier.send(NotifyMessage {
                        title: TRAY_TITLE.to_owned(),
                        body,
                        level: Urgency::Warning,
                        sticky: false,
                    });
                }
                if refresh {
                    trigger_poll(&mut polling, &mut poll_queued);
                }
            }
            Err(RecvTimeoutError::Timeout) if Instant::now() >= next_poll => {
                trigger_poll(&mut polling, &mut poll_queued);
                next_poll = next_deadline(cfg.poll_interval);
            }
            Err(RecvTimeoutError::Timeout) => {}
        }
    }

    handle.shutdown().wait();
    Ok(())
}

fn spawn_diff(
    tx: &Sender<TrayEvent>,
    cmd_opt: Option<Command>,
    args: Vec<String>,
    editor: &str,
    label: &str,
    refresh: bool,
) {
    let (tx_c, editor, label) = (tx.clone(), editor.to_owned(), label.to_owned());
    thread::spawn(move || {
        let error = match cmd_opt {
            Some(mut cmd) => {
                cmd.args(&args);
                match run_command_captured(&mut cmd, Some(Duration::from_secs(30))) {
                    Ok(out) if matches!(out.code, Some(0 | 2)) => {
                        match serde_json::from_str::<Vec<String>>(&out.stdout) {
                            Ok(files) => spawn_editor(&editor, &files).err(),
                            Err(e) => Some(format!("{label}: invalid diff file list: {e}")),
                        }
                    }
                    Ok(out) => Some(format!(
                        "{label}: {}",
                        out.stderr_tail()
                            .unwrap_or_else(|| "could not prepare diff".to_owned())
                    )),
                    Err(e) => Some(format!("{label}: {e}")),
                }
            }
            None => Some(format!("{label}: CLI not configured")),
        };
        let _ = tx_c.send(TrayEvent::ActionFinished {
            busy: BusyKind::None,
            error,
            refresh,
        });
    });
}

fn spawn_cli(
    tx: &Sender<TrayEvent>,
    busy: BusyKind,
    cmd_opt: Option<Command>,
    args: Vec<String>,
    timeout: Duration,
    fallback: String,
) {
    let tx_c = tx.clone();
    thread::spawn(move || {
        let error = match cmd_opt {
            Some(mut cmd) => {
                cmd.args(&args);
                match run_command_captured(&mut cmd, Some(timeout)) {
                    Ok(out) if out.success() => None,
                    Ok(out) if out.timed_out => Some(format!("{fallback}: timed out")),
                    Ok(out) => Some(out.stderr_tail().unwrap_or(fallback)),
                    Err(e) => Some(format!("{fallback}: {e}")),
                }
            }
            None => Some(format!("{fallback}: CLI not configured")),
        };
        let _ = tx_c.send(TrayEvent::ActionFinished {
            busy,
            error,
            refresh: true,
        });
    });
}

/// Runs a user systemd unit ONLY when explicitly enabled (`use_unit`) and the unit is loaded
/// (`LoadState=loaded`); never double-runs the CLI after a real unit failure or timeout.
fn run_unit_or_cli(
    use_unit: bool,
    unit: &str,
    timeout: Duration,
    cli_cmd: Option<Command>,
    cli_args: &[&str],
    fallback_label: &str,
) -> Option<String> {
    if use_unit {
        let mut probe = Command::new("systemctl");
        probe.args(["--user", "show", "-p", "LoadState", "--value", unit]);
        let unit_loaded = run_command_captured(&mut probe, Some(Duration::from_secs(5)))
            .is_ok_and(|o| o.success() && o.stdout.trim() == "loaded");
        if unit_loaded {
            let mut sys = Command::new("systemctl");
            sys.args(["--user", "start", unit]);
            return match run_command_captured(&mut sys, Some(timeout)) {
                Ok(o) if o.success() => None,
                Ok(o) if o.timed_out => Some(format!("{fallback_label}: timed out")),
                Ok(o) => Some(
                    o.stderr_tail()
                        .unwrap_or_else(|| format!("{fallback_label} ({unit})")),
                ),
                Err(e) => Some(format!("{fallback_label}: {e}")),
            };
        }
    }

    let Some(mut cmd) = cli_cmd else {
        return Some(format!("{fallback_label}: CLI not configured"));
    };
    cmd.args(cli_args);
    match run_command_captured(&mut cmd, Some(timeout)) {
        Ok(o) if o.success() => None,
        Ok(o) if o.timed_out => Some(format!("{fallback_label}: timed out")),
        Ok(o) => Some(o.stderr_tail().unwrap_or_else(|| fallback_label.to_owned())),
        Err(e) => Some(format!("{fallback_label}: {e}")),
    }
}

fn schedule_poll(tx: &Sender<TrayEvent>, delay: Duration) {
    let tx_c = tx.clone();
    thread::spawn(move || {
        thread::sleep(delay);
        let _ = tx_c.send(TrayEvent::Poll);
    });
}
