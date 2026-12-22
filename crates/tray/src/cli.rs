//! CLI entry point for `foldersync-tray`.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use review_view::{BOLD, RED, paint, sanitize_line};

use crate::lockdown;
use crate::sources::{SharedTrayConfig, poll_all};
use crate::summary::summarize_tray;
use crate::tray;

#[derive(Debug, Parser)]
#[command(
    name = "foldersync-tray",
    about = "Shared StatusNotifierItem tray for fetch-guard, foldersync, and lockdown"
)]
pub struct Cli {
    /// Path to fetch-guard config.json
    #[arg(long)]
    pub fetch_guard_config: Option<PathBuf>,

    /// Path to foldersync config.toml / config.json
    #[arg(long)]
    pub foldersync_config: Option<PathBuf>,

    /// Path to lockdown status.json (defaults to `$XDG_STATE_HOME/credctl/status.json`)
    #[arg(long)]
    pub lockdown_status: Option<PathBuf>,

    /// Polling interval in seconds (5..=86400)
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(5..=86_400))]
    pub poll_seconds: u64,

    /// Poll all sources once, print the badge/tooltip summary as JSON, and exit
    #[arg(long)]
    pub once: bool,

    /// Mark a lockdown pending row as Done and exit
    #[arg(long, value_name = "ITEM_ID")]
    pub confirm_lockdown: Option<String>,

    /// Host selector when confirming a lockdown row with `--confirm-lockdown`
    #[arg(long, value_name = "HOST", requires = "confirm_lockdown")]
    pub host: Option<String>,
}

#[must_use]
pub fn run() -> ExitCode {
    let cli = Cli::parse();
    let cfg = SharedTrayConfig::from_env(
        cli.fetch_guard_config.as_deref(),
        cli.foldersync_config.as_deref(),
        cli.lockdown_status.as_deref(),
        cli.poll_seconds,
    );

    if let Some(item_id) = cli.confirm_lockdown {
        match lockdown::confirm_item(
            &cfg.lockdown_status_path,
            &item_id,
            cli.host.as_deref(),
            None,
        ) {
            Ok(updated) => {
                println!(
                    "Confirmed {item_id} ({} pending remaining)",
                    updated.pending_items().len()
                );
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!(
                    "{}",
                    paint(&sanitize_line(&err.to_string(), false), &[RED, BOLD])
                );
                return ExitCode::FAILURE;
            }
        }
    }

    if cli.once {
        let snap = poll_all(&cfg);
        let summary = summarize_tray(&snap, true);
        let payload = serde_json::json!({
            "badge": summary.badge_text,
            "color": format!("{:?}", summary.color).to_lowercase(),
            "waiting": summary.total_waiting,
            "tooltip": summary.tooltip_lines,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_default()
        );
        return ExitCode::SUCCESS;
    }

    match tray::run(&cfg) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!(
                "{}",
                paint(&sanitize_line(&err.to_string(), false), &[RED, BOLD])
            );
            ExitCode::FAILURE
        }
    }
}
