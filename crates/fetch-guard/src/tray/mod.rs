//! Native KDE Plasma `StatusNotifierItem` + `DBusMenu` tray indicator for fetch-guard.

pub mod format;
pub mod icon;

use std::collections::HashMap;
use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

use ksni::blocking::TrayMethods;
use sha2::{Digest, Sha256};

use crate::error::GuardError;
use crate::git::run_command_captured;
use crate::repo_actions::{LlmReview, can_push, repo_actions};
use crate::status::{StatusReport, StatusWire};
use crate::tray::format::{
    BadgeColor, MAX_LINE_WIDTH, TITLE, clip, compact_overview_label, dbus_menu_label,
    escape_notification_body, needs_attention, overview_buckets, plural, repo_detail_lines,
    repo_lines, summary_badge,
};
use crate::tray::icon::render_badge;

const POLL_INTERVAL: Duration = Duration::from_secs(60);
const STATUS_TIMEOUT: Duration = Duration::from_secs(50);
const PUSH_TIMEOUT: Duration = Duration::from_secs(300);
const NOTIFY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
struct TrayConfig {
    cli: String,
    config: Option<PathBuf>,
    fetch_unit: String,
    terminal: String,
    editor: String,
}

impl TrayConfig {
    fn from_env(config: Option<&Path>) -> Self {
        let default_cli = env::current_exe()
            .ok()
            .and_then(|p| p.to_str().map(ToOwned::to_owned))
            .unwrap_or_else(|| "fetch-guard".to_owned());
        Self {
            cli: env::var("FETCH_GUARD").unwrap_or(default_cli),
            config: config.map(crate::config::realpath_lossy),
            fetch_unit: env::var("FETCH_GUARD_FETCH_UNIT")
                .unwrap_or_else(|_| "fetch-guard.service".to_owned()),
            terminal: env::var("FETCH_GUARD_TERMINAL").unwrap_or_else(|_| "konsole".to_owned()),
            editor: env::var("FETCH_GUARD_EDITOR").unwrap_or_else(|_| "code".to_owned()),
        }
    }

    fn cli_command(&self) -> Command {
        let mut cmd = Command::new(&self.cli);
        if let Some(cfg) = &self.config {
            cmd.arg("--config").arg(cfg);
        }
        cmd
    }

    fn cli_argv(&self, extra: &[&str]) -> Vec<String> {
        let mut argv = vec![self.cli.clone()];
        if let Some(cfg) = &self.config {
            argv.push("--config".to_owned());
            argv.push(cfg.to_string_lossy().into_owned());
        }
        argv.extend(extra.iter().map(|s| (*s).to_owned()));
        argv
    }
}

enum TrayEvent {
    Poll,
    PollDone(Result<Vec<StatusWire>, String>),
    Push(Option<Vec<String>>),
    PushDone { failed_msg: Option<String> },
    ReviewInEditor { name: String, path: String },
    ReviewDone { name: String, error: Option<String> },
    ReviewWithLlm { path: String },
    Fetch,
    InTerminal(Vec<String>),
    Quit,
}

struct FetchGuardTray {
    repos: Option<Vec<StatusWire>>,
    error: Option<String>,
    pushing: bool,
    badge_color: BadgeColor,
    badge_text: String,
    tooltip_lines: Vec<String>,
    cached_icon: ksni::Icon,
    tx: Sender<TrayEvent>,
    cfg: TrayConfig,
}

impl FetchGuardTray {
    fn new(tx: Sender<TrayEvent>, cfg: TrayConfig) -> Self {
        let (badge_color, badge_text, tooltip_lines) = summary_badge(None, None);
        let cached_icon = render_badge(badge_color, &badge_text);
        Self {
            repos: None,
            error: None,
            pushing: false,
            badge_color,
            badge_text,
            tooltip_lines,
            cached_icon,
            tx,
            cfg,
        }
    }

    fn refresh_visuals(&mut self) {
        let (color, text, lines) = summary_badge(self.repos.as_deref(), self.error.as_deref());
        if color != self.badge_color || text != self.badge_text {
            self.badge_color = color;
            self.badge_text.clone_from(&text);
            self.cached_icon = render_badge(color, &text);
        }
        self.tooltip_lines = lines;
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

        // Review the diff…
        {
            let tx = self.tx.clone();
            let path_c = path.clone();
            let name_c = name.clone();
            items.push(
                StandardItem {
                    label: "Review the diff…".to_owned(),
                    enabled: actions.review_diff,
                    activate: Box::new(move |_| {
                        let _ = tx.send(TrayEvent::ReviewInEditor {
                            name: name_c.clone(),
                            path: path_c.clone(),
                        });
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        // Apply… / Apply and switch…
        {
            let tx = self.tx.clone();
            let argv = self.cfg.cli_argv(&["apply", &path, &remote, "--pause"]);
            items.push(
                StandardItem {
                    label: actions.apply_label.to_owned(),
                    enabled: actions.apply,
                    activate: Box::new(move |_| {
                        let _ = tx.send(TrayEvent::InTerminal(argv.clone()));
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        // Trust / Mark reviewed…
        if let Some(label) = actions.trust {
            let tx = self.tx.clone();
            let argv = self
                .cfg
                .cli_argv(&["trust", &path, &remote, "--confirm", "--pause"]);
            items.push(
                StandardItem {
                    label: label.to_owned(),
                    activate: Box::new(move |_| {
                        let _ = tx.send(TrayEvent::InTerminal(argv.clone()));
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        // Push now (retry failed push)
        if actions.push {
            let tx = self.tx.clone();
            let path_c = path.clone();
            items.push(
                StandardItem {
                    label: "Push now".to_owned(),
                    enabled: !self.pushing,
                    activate: Box::new(move |_| {
                        let _ = tx.send(TrayEvent::Push(Some(vec![path_c.clone()])));
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        // Review with LLM
        {
            let tx = self.tx.clone();
            items.push(
                StandardItem {
                    label: dbus_menu_label(&actions.llm.label()),
                    enabled: actions.llm == LlmReview::Available,
                    activate: Box::new(move |_| {
                        let _ = tx.send(TrayEvent::ReviewWithLlm { path: path.clone() });
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        items
    }
}

impl ksni::Tray for FetchGuardTray {
    fn id(&self) -> String {
        "fetch-guard-indicator".to_owned()
    }

    fn title(&self) -> String {
        TITLE.to_owned()
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        vec![self.cached_icon.clone()]
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            title: TITLE.to_owned(),
            description: self
                .tooltip_lines
                .iter()
                .map(|line| escape_notification_body(line))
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
        let mut repos: Vec<StatusWire> = self.repos.clone().unwrap_or_default();
        repos.sort_by(|a, b| a.status.name.cmp(&b.status.name));

        let waiting: Vec<&StatusWire> = repos.iter().filter(|r| needs_attention(r)).collect();
        if waiting.is_empty() {
            let first = self
                .tooltip_lines
                .first()
                .cloned()
                .unwrap_or_else(|| "Checking…".to_owned());
            items.push(
                StandardItem {
                    label: dbus_menu_label(&first),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
        }
        for repo in &waiting {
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
            if !local_ahead.is_empty() || !up_to_date.is_empty() {
                all_sub.push(MenuItem::Separator);
            }
            if !local_ahead.is_empty() {
                let ahead_items: Vec<MenuItem<Self>> = local_ahead
                    .iter()
                    .map(|repo| {
                        let tx = self.tx.clone();
                        let p = repo.status.path.clone();
                        StandardItem {
                            label: dbus_menu_label(&compact_overview_label(repo)),
                            enabled: !self.pushing,
                            activate: Box::new(move |_| {
                                let _ = tx.send(TrayEvent::Push(Some(vec![p.clone()])));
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

        let pushable_count = repos.iter().filter(|r| can_push(r)).count();

        items.push(MenuItem::Separator);

        {
            let tx = self.tx.clone();
            items.push(
                StandardItem {
                    label: "Fetch now".to_owned(),
                    activate: Box::new(move |_| {
                        let _ = tx.send(TrayEvent::Fetch);
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        {
            let tx = self.tx.clone();
            let push_label = if self.pushing {
                "Pushing…".to_owned()
            } else if pushable_count > 0 {
                format!("Push all ({pushable_count})")
            } else {
                "Push all (none ahead)".to_owned()
            };
            items.push(
                StandardItem {
                    label: push_label,
                    enabled: pushable_count > 0 && !self.pushing,
                    activate: Box::new(move |_| {
                        let _ = tx.send(TrayEvent::Push(None));
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        {
            let tx = self.tx.clone();
            let unit = self.cfg.fetch_unit.clone();
            items.push(
                StandardItem {
                    label: "Show the fetch log".to_owned(),
                    activate: Box::new(move |_| {
                        let _ = tx.send(TrayEvent::InTerminal(vec![
                            "journalctl".to_owned(),
                            "--user".to_owned(),
                            "-u".to_owned(),
                            unit.clone(),
                            "-u".to_owned(),
                            "fetch-guard-llm-*".to_owned(),
                            "-n".to_owned(),
                            "200".to_owned(),
                            "-f".to_owned(),
                        ]));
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

#[derive(Clone, Copy)]
enum NotifyLevel {
    Info,
    Warning,
    Critical,
}

struct NotifyMessage {
    body: String,
    level: NotifyLevel,
    sticky: bool,
}

/// Dedicated background worker reusing a single session D-Bus connection so notifications never
/// block the tray event loop.
fn start_notifier() -> Sender<NotifyMessage> {
    let (tx, rx) = mpsc::channel::<NotifyMessage>();
    thread::spawn(move || {
        let mut conn: Option<zbus::blocking::Connection> = None;
        while let Ok(msg) = rx.recv() {
            let escaped = escape_notification_body(&msg.body);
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
                        TITLE,
                        0u32,
                        icon,
                        TITLE,
                        escaped.as_str(),
                        empty_actions,
                        hints,
                        timeout_ms,
                    ),
                )
                .is_err()
            {
                // Drop broken connection so the next notification reconnects cleanly.
                conn = None;
            }
        }
    });
    tx
}

fn send_notification(
    notifier: &Sender<NotifyMessage>,
    body: String,
    level: NotifyLevel,
    sticky: bool,
) {
    let _ = notifier.send(NotifyMessage {
        body,
        level,
        sticky,
    });
}

fn notify_diff(notifier: &Sender<NotifyMessage>, before: Option<&StatusWire>, now: &StatusWire) {
    let name = &now.status.name;
    let was_rewritten = before.is_some_and(|b| b.status.rewritten);
    if now.status.rewritten && !was_rewritten {
        send_notification(
            notifier,
            format!(
                "{name}: history was rewritten on the remote. Merging is refused until you inspect it."
            ),
            NotifyLevel::Critical,
            true,
        );
        return;
    }

    let llm = &now.status.llm;
    let old_finished = before.and_then(|b| b.status.llm.finished);
    if llm.finished.is_some() && llm.finished != old_finished {
        let verdict = llm.verdict.as_deref().unwrap_or("unknown");
        let level = if verdict == "clean" {
            NotifyLevel::Info
        } else {
            NotifyLevel::Warning
        };
        let total =
            llm.findings.as_ref().map_or(0, Vec::len) + llm.prechecks.as_ref().map_or(0, Vec::len);
        let detail = llm
            .note
            .clone()
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| plural(total, "finding", None));
        send_notification(
            notifier,
            format!("{name}: LLM review {verdict}: {detail}"),
            level,
            false,
        );
        return;
    }

    let before_flagged = before.map_or(0, |b| b.flagged.len());
    if now.flagged.len() > before_flagged && !now.status.rewritten {
        send_notification(
            notifier,
            format!(
                "{name}: {} with {} to review",
                plural(now.status.incoming.len(), "incoming commit", None),
                plural(now.flagged.len(), "flag", None)
            ),
            NotifyLevel::Info,
            false,
        );
    }
}

/// Spawns a fire-and-forget process and reaps it on a helper thread so no zombie is left behind.
fn spawn_reaped(program: &str, args: &[String]) -> bool {
    let Ok(mut child) = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    thread::spawn(move || {
        let _ = child.wait();
    });
    true
}

fn systemd_run_base_args() -> Vec<String> {
    let mut args = vec![
        "--user".to_owned(),
        "--quiet".to_owned(),
        "--collect".to_owned(),
    ];
    if let Ok(path) = env::var("PATH")
        && !path.is_empty()
    {
        args.push(format!("--setenv=PATH={path}"));
    }
    args
}

/// Launches an editor in its own systemd transient unit so restarting `fetch-guard-indicator`
/// (e.g. during `nixos-rebuild switch`) never kills VS Code, and blocking editors (`code --wait`,
/// `kate`) are never killed by a capture timeout.
fn spawn_editor_isolated(editor_cmd: &str, files: &[String]) -> Result<(), String> {
    let parts =
        shlex::split(editor_cmd).ok_or_else(|| format!("invalid editor command: {editor_cmd}"))?;
    let Some((program, rest)) = parts.split_first() else {
        return Err("empty editor command".to_owned());
    };
    let mut unit_args = systemd_run_base_args();
    // `code` forks Electron into the background and exits immediately; ExitType=cgroup keeps
    // the transient service alive until all editor processes in the cgroup exit.
    unit_args.push("--property=ExitType=cgroup".to_owned());
    unit_args.push("--".to_owned());
    unit_args.push(program.clone());
    unit_args.extend(rest.iter().cloned());
    unit_args.extend(files.iter().cloned());
    let systemd_ok = Command::new("systemd-run")
        .args(&unit_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|st| st.success());
    if systemd_ok {
        return Ok(());
    }
    let mut direct_args: Vec<String> = rest.to_vec();
    direct_args.extend(files.iter().cloned());
    if spawn_reaped(program, &direct_args) {
        Ok(())
    } else {
        Err(format!("failed to start {program}"))
    }
}

/// Launches an interactive terminal in its own systemd transient unit so restarting the tray unit
/// does not kill a running `apply` or `trust` session; waits on `systemd-run`'s exit status in a
/// helper thread and falls back to launching the terminal directly if `systemd-run` fails.
fn spawn_terminal(terminal: &str, command: &[String]) {
    let terminal_owned = terminal.to_owned();
    let command_owned = command.to_vec();
    thread::spawn(move || {
        let mut unit_args = systemd_run_base_args();
        unit_args.push("--property=ExitType=cgroup".to_owned());
        unit_args.extend(["--".to_owned(), terminal_owned.clone(), "-e".to_owned()]);
        unit_args.extend(command_owned.iter().cloned());
        let systemd_ok = Command::new("systemd-run")
            .args(&unit_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|st| st.success());
        if !systemd_ok {
            let mut direct_args = vec!["-e".to_owned()];
            direct_args.extend(command_owned);
            let _ = spawn_reaped(&terminal_owned, &direct_args);
        }
    });
}

fn schedule_delayed_poll(tx: Sender<TrayEvent>, delay: Duration) {
    thread::spawn(move || {
        thread::sleep(delay);
        let _ = tx.send(TrayEvent::Poll);
    });
}

fn unit_hash_12(path: &str) -> String {
    let digest = Sha256::digest(path.as_bytes());
    let mut out = String::with_capacity(12);
    for b in &digest[..6] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Starts the native KDE Plasma system tray indicator and blocks until quit or signal.
pub fn run(config: Option<&Path>) -> Result<(), GuardError> {
    let cfg = TrayConfig::from_env(config);
    let (tx, rx) = mpsc::channel::<TrayEvent>();
    let notifier = start_notifier();

    let stop_flag = Arc::new(AtomicBool::new(false));
    let _ = signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&stop_flag));
    let _ = signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&stop_flag));

    let tray = FetchGuardTray::new(tx.clone(), cfg.clone());
    let handle = tray
        .assume_sni_available(true)
        .spawn()
        .map_err(|e| GuardError::internal(format!("failed to start system tray: {e}")))?;

    let mut polling = false;
    let mut poll_queued = false;
    let mut pushing = false;
    let mut last_repos: Option<HashMap<String, StatusWire>> = None;

    let start_poll =
        |polling: &mut bool, poll_queued: &mut bool, tx: &Sender<TrayEvent>, cfg: &TrayConfig| {
            if *polling {
                *poll_queued = true;
                return;
            }
            *polling = true;
            *poll_queued = false;
            let tx_c = tx.clone();
            let cfg_c = cfg.clone();
            thread::spawn(move || {
                let mut cmd = cfg_c.cli_command();
                cmd.args(["status", "--json"]);
                let result = match run_command_captured(&mut cmd, Some(STATUS_TIMEOUT)) {
                    Ok(out) if out.success() => serde_json::from_str::<StatusReport>(&out.stdout)
                        .map(|r| r.repos)
                        .map_err(|e| e.to_string()),
                    Ok(out) => Err(out
                        .stderr_tail()
                        .unwrap_or_else(|| format!("{} did not finish", cfg_c.cli))),
                    Err(err) => Err(err.to_string()),
                };
                let _ = tx_c.send(TrayEvent::PollDone(result));
            });
        };

    // Initial poll immediately.
    start_poll(&mut polling, &mut poll_queued, &tx, &cfg);
    let mut next_poll = Instant::now() + POLL_INTERVAL;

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
                start_poll(&mut polling, &mut poll_queued, &tx, &cfg);
                next_poll = Instant::now() + POLL_INTERVAL;
            }
            Ok(TrayEvent::PollDone(result)) => {
                polling = false;
                match result {
                    Ok(repos) => {
                        if let Some(before_map) = &last_repos {
                            for repo in &repos {
                                notify_diff(&notifier, before_map.get(&repo.status.path), repo);
                            }
                        }
                        last_repos = Some(
                            repos
                                .iter()
                                .map(|r| (r.status.path.clone(), r.clone()))
                                .collect(),
                        );
                        handle.update(|t| {
                            t.repos = Some(repos);
                            t.error = None;
                            t.refresh_visuals();
                        });
                    }
                    Err(err) => {
                        handle.update(|t| {
                            t.error = Some(err);
                            t.refresh_visuals();
                        });
                    }
                }
                if poll_queued {
                    start_poll(&mut polling, &mut poll_queued, &tx, &cfg);
                    next_poll = Instant::now() + POLL_INTERVAL;
                }
            }
            Ok(TrayEvent::Push(paths)) => {
                if pushing {
                    continue;
                }
                pushing = true;
                handle.update(|t| {
                    t.pushing = true;
                });
                let tx_c = tx.clone();
                let cfg_c = cfg.clone();
                thread::spawn(move || {
                    let mut cmd = cfg_c.cli_command();
                    cmd.arg("push");
                    if let Some(list) = paths {
                        cmd.args(&list);
                    } else {
                        cmd.arg("--all");
                    }
                    let failed_msg = match run_command_captured(&mut cmd, Some(PUSH_TIMEOUT)) {
                        Ok(out) if out.success() => None,
                        Ok(out) if out.timed_out => {
                            Some("Push timed out; check the tray menu.".to_owned())
                        }
                        Ok(_) => Some("One or more pushes failed; check the tray menu.".to_owned()),
                        Err(_) => Some(format!("Failed to start {}", cfg_c.cli)),
                    };
                    let _ = tx_c.send(TrayEvent::PushDone { failed_msg });
                });
            }
            Ok(TrayEvent::PushDone { failed_msg }) => {
                pushing = false;
                handle.update(|t| {
                    t.pushing = false;
                });
                start_poll(&mut polling, &mut poll_queued, &tx, &cfg);
                if let Some(msg) = failed_msg {
                    send_notification(&notifier, msg, NotifyLevel::Warning, false);
                }
            }
            Ok(TrayEvent::ReviewInEditor { name, path }) => {
                let tx_c = tx.clone();
                let cfg_c = cfg.clone();
                thread::spawn(move || {
                    let mut cmd = cfg_c.cli_command();
                    cmd.args(["review", &path, "--print-files"]);
                    let error = match run_command_captured(&mut cmd, Some(Duration::from_secs(30)))
                    {
                        Ok(out) if matches!(out.code, Some(0 | 2)) => {
                            match serde_json::from_str::<Vec<String>>(&out.stdout) {
                                Ok(files) => spawn_editor_isolated(&cfg_c.editor, &files).err(),
                                Err(err) => Some(format!("invalid review file list: {err}")),
                            }
                        }
                        Ok(out) => Some(out.stderr_tail().unwrap_or_else(|| {
                            format!(
                                "{} exited with {}",
                                cfg_c.cli,
                                out.code
                                    .map_or_else(|| "signal".to_owned(), |c| c.to_string())
                            )
                        })),
                        Err(_) => Some(format!("failed to start {}", cfg_c.cli)),
                    };
                    let _ = tx_c.send(TrayEvent::ReviewDone { name, error });
                });
            }
            Ok(TrayEvent::ReviewDone { name, error }) => {
                if let Some(detail) = error {
                    send_notification(
                        &notifier,
                        format!("{name}: could not open diff: {detail}"),
                        NotifyLevel::Warning,
                        false,
                    );
                }
            }
            Ok(TrayEvent::ReviewWithLlm { path }) => {
                let unit = format!("fetch-guard-llm-{}", unit_hash_12(&path));
                let mut args = systemd_run_base_args();
                // KillMode=mixed sends SIGTERM only to `fetch-guard review-llm` so it can
                // gracefully terminate `t3-review` and let it interrupt the thread / revoke auth.
                args.extend([
                    format!("--unit={unit}"),
                    "--property=KillMode=mixed".to_owned(),
                    "--".to_owned(),
                ]);
                args.extend(cfg.cli_argv(&["review-llm", &path, "--open"]));
                let _ = spawn_reaped("systemd-run", &args);
                schedule_delayed_poll(tx.clone(), Duration::from_secs(5));
            }
            Ok(TrayEvent::Fetch) => {
                let _ = spawn_reaped(
                    "systemctl",
                    &[
                        "--user".to_owned(),
                        "start".to_owned(),
                        cfg.fetch_unit.clone(),
                    ],
                );
                schedule_delayed_poll(tx.clone(), Duration::from_secs(10));
            }
            Ok(TrayEvent::InTerminal(command)) => {
                spawn_terminal(&cfg.terminal, &command);
            }
            Err(RecvTimeoutError::Timeout) => {
                if Instant::now() >= next_poll {
                    start_poll(&mut polling, &mut poll_queued, &tx, &cfg);
                    next_poll = Instant::now() + POLL_INTERVAL;
                }
            }
        }
    }

    handle.shutdown().wait();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_config_forwards_config_override_when_present() {
        let cfg = TrayConfig {
            cli: "/bin/fetch-guard".to_owned(),
            config: Some(PathBuf::from("/tmp/custom.json")),
            fetch_unit: "fetch-guard.service".to_owned(),
            terminal: "konsole".to_owned(),
            editor: "code".to_owned(),
        };
        assert_eq!(
            cfg.cli_argv(&["apply", "/repo", "abc123", "--pause"]),
            vec![
                "/bin/fetch-guard",
                "--config",
                "/tmp/custom.json",
                "apply",
                "/repo",
                "abc123",
                "--pause",
            ]
        );
        let args: Vec<String> = cfg
            .cli_command()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args, vec!["--config", "/tmp/custom.json"]);

        let default_cfg = TrayConfig {
            config: None,
            ..cfg
        };
        assert_eq!(
            default_cfg.cli_argv(&["status", "--json"]),
            vec!["/bin/fetch-guard", "status", "--json"]
        );
        assert_eq!(default_cfg.cli_command().get_args().count(), 0);

        let relative = TrayConfig::from_env(Some(Path::new("./custom.json")));
        assert!(
            relative
                .config
                .as_deref()
                .is_some_and(|p| p.is_absolute() && p.ends_with("custom.json")),
            "expected absolute config path, got {:?}",
            relative.config
        );
    }
}
