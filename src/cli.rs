//! Command-line interface and subcommand dispatch for `fetch-guard`.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Mutex;
use std::thread;

use clap::{Parser, Subcommand};

use crate::config::{discover, expand_tilde, load_config, select};
use crate::diff_view::{BOLD, RED, ask, describe, paint, safe};
use crate::error::GuardError;
use crate::ops::{
    apply, fetch, hardening_enabled, llm_prompt, llm_review, push_many, report_result, review,
    summarize, trust, wants_llm_review,
};
use crate::status::{StatusReport, read_status};
use crate::t3_review::{self, T3ReviewArgs};
use crate::tray;

type FetchOutcome = (usize, Result<Option<String>, GuardError>, Vec<String>);

#[derive(Debug, Parser)]
#[command(
    name = "fetch-guard",
    about = "Fetch every project repository on the laptop and merge only low-risk or reviewed commits"
)]
pub struct Cli {
    /// JSON configuration written by modules/home/fetch-guard.nix
    #[arg(long, global = true, overrides_with = "config")]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// List the guarded repositories
    Repos,

    /// Fetch, and fast-forward what is low-risk
    Fetch { repo: Vec<String> },

    /// Read local status of guarded repositories
    Status {
        #[arg(long)]
        json: bool,
        repo: Vec<String>,
    },

    /// Show what came in and offer to apply it
    Review {
        repo: String,
        /// Write sanitized .diff file(s) and open them with CMD
        #[arg(long)]
        editor: Option<String>,
        /// Wait for Enter before exiting
        #[arg(long)]
        pause: bool,
    },

    /// Apply an upstream commit shown by review
    Apply {
        repo: String,
        commit: String,
        /// Wait for Enter before exiting
        #[arg(long)]
        pause: bool,
    },

    /// Mark the upstream reviewed up to a commit
    Trust {
        repo: String,
        commit: String,
        /// Show the state and ask first
        #[arg(long)]
        confirm: bool,
        /// Wait for Enter before exiting
        #[arg(long)]
        pause: bool,
    },

    /// Fast-forward push local commits on tracked branches
    Push {
        repo: Vec<String>,
        /// Push every guarded repository that is ahead and clean upstream
        #[arg(long)]
        all: bool,
        /// List targets and ask first
        #[arg(long)]
        confirm: bool,
        /// Wait for Enter before exiting
        #[arg(long)]
        pause: bool,
    },

    /// Have an LLM review the incoming commits
    #[command(name = "review-llm")]
    ReviewLlm {
        repo: Vec<String>,
        /// Every repository with flagged incoming commits not reviewed yet
        #[arg(long)]
        flagged: bool,
        /// Show the thread's project in T3
        #[arg(long)]
        open: bool,
        /// Wait for Enter before exiting
        #[arg(long)]
        pause: bool,
    },

    /// Print the minimal LLM review prompt that would be sent for REPO (for testing)
    #[command(name = "dump-prompt", hide = true)]
    DumpPrompt { repo: String },

    /// Run a review prompt on the local T3 Code server over MCP, or settle a thread
    #[command(name = "t3-review")]
    T3Review {
        /// Settle this T3 review thread and exit
        #[arg(long, value_name = "THREAD_ID")]
        settle: Option<String>,
        /// Archive all active threads whose title contains this substring and exit
        #[arg(long, value_name = "SUBSTRING", hide = true)]
        archive_title: Option<String>,
        /// T3 delegation route, e.g. cheap-work
        #[arg(long)]
        route: Option<String>,
        /// 'public' also allows the route's third-party entries
        #[arg(long, default_value = "private", value_parser = ["private", "public"])]
        privacy: String,
        /// Use only this entry of the route (INSTANCE/MODEL)
        #[arg(long, value_name = "INSTANCE/MODEL")]
        entry: Option<String>,
        /// Model options replacing the route entry's own (ID=VALUE)
        #[arg(long, value_name = "ID=VALUE")]
        option: Vec<String>,
        #[arg(long, default_value_t = 30)]
        timeout_minutes: u64,
        /// The t3 CLI executable
        #[arg(long, default_value = "t3")]
        t3: String,
        #[arg(long)]
        t3_home: Option<String>,
        /// The repository; its T3 project hosts the thread
        #[arg(long)]
        workspace: Option<String>,
        #[arg(long)]
        title: Option<String>,
        /// Show the project in the T3 desktop app
        #[arg(long)]
        open: bool,
    },

    /// Run the KDE Plasma system tray indicator
    Tray,
}

impl Command {
    const fn pause(&self) -> bool {
        match self {
            Self::Review { pause, .. }
            | Self::Apply { pause, .. }
            | Self::Trust { pause, .. }
            | Self::Push { pause, .. }
            | Self::ReviewLlm { pause, .. } => *pause,
            _ => false,
        }
    }
}

#[must_use]
pub fn run() -> ExitCode {
    let cli = Cli::parse();
    let pause = cli.command.pause();
    let is_t3_review = matches!(cli.command, Command::T3Review { .. });

    let code = match dispatch(cli) {
        Ok(c) => c,
        Err(GuardError::Refused(msg)) => {
            eprintln!(
                "{}",
                paint(&format!("Refused: {}", safe(&msg, false)), &[RED, BOLD])
            );
            1
        }
        Err(GuardError::T3(msg)) if is_t3_review => {
            eprintln!("t3 review failed: {}", safe(&msg, false));
            1
        }
        Err(err) => {
            eprintln!("{}", paint(&safe(&err.to_string(), false), &[RED, BOLD]));
            1
        }
    };

    if pause {
        let _ = ask("\nPress Enter to close.");
    }
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

fn dispatch(cli: Cli) -> Result<i32, GuardError> {
    match cli.command {
        Command::Tray => {
            tray::run()?;
            return Ok(0);
        }
        Command::T3Review {
            settle,
            archive_title,
            route,
            privacy,
            entry,
            option,
            timeout_minutes,
            t3,
            t3_home,
            workspace,
            title,
            open,
        } => {
            let home = t3_home.unwrap_or_else(|| {
                env::var("T3CODE_HOME")
                    .unwrap_or_else(|_| expand_tilde("~/.t3").to_string_lossy().into_owned())
            });
            let args = T3ReviewArgs {
                settle,
                archive_title,
                route,
                privacy,
                entry,
                options: option,
                timeout_minutes,
                t3,
                t3_home: home,
                workspace,
                title,
                open,
            };
            t3_review::execute(&args)?;
            return Ok(0);
        }
        _ => {}
    }

    let config = load_config(cli.config.as_deref())?;
    let repos = discover(&config);

    match cli.command {
        Command::Repos => {
            for repo in &repos {
                println!("{}", repo.path_str());
            }
            Ok(0)
        }
        Command::Fetch { repo: paths } => {
            let chosen = select(&repos, &paths)?;
            // Group worktrees sharing the same git-common-dir so they never race on shared
            // remote-tracking refs, while distinct repositories fetch in parallel (up to 8).
            let mut groups: Vec<Vec<usize>> = Vec::new();
            let mut group_idx: std::collections::HashMap<PathBuf, usize> =
                std::collections::HashMap::new();
            for (idx, repo) in chosen.iter().enumerate() {
                let common = repo.common_dir();
                if let Some(&g) = group_idx.get(&common) {
                    groups[g].push(idx);
                } else {
                    let g = groups.len();
                    group_idx.insert(common, g);
                    groups.push(vec![idx]);
                }
            }
            let worker_count = groups.len().clamp(1, 8);
            let queue: Mutex<Vec<Vec<usize>>> = Mutex::new(groups);
            let outcomes: Mutex<Vec<FetchOutcome>> = Mutex::new(Vec::new());

            thread::scope(|s| {
                for _ in 0..worker_count {
                    s.spawn(|| {
                        loop {
                            let next = {
                                let mut q = queue.lock().expect("queue lock");
                                if q.is_empty() {
                                    None
                                } else {
                                    Some(q.remove(0))
                                }
                            };
                            let Some(indices) = next else {
                                break;
                            };
                            for idx in indices {
                                let repo = chosen[idx];
                                let res = fetch(repo, Some(&config.reviewer));
                                let desc = describe(&read_status(repo));
                                outcomes
                                    .lock()
                                    .expect("outcomes lock")
                                    .push((idx, res, desc));
                            }
                        }
                    });
                }
            });

            let mut ordered = outcomes.into_inner().expect("outcomes");
            ordered.sort_by_key(|(idx, _, _)| *idx);
            for (idx, res, desc) in ordered {
                let repo = chosen[idx];
                let _ = report_result(repo, res.map(Option::unwrap_or_default));
                for line in desc {
                    println!("{line}");
                }
            }
            // Exits 0 regardless: the tray shows each repository's fetch failures.
            Ok(0)
        }
        Command::Status { json, repo: paths } => {
            let chosen = select(&repos, &paths)?;
            let worker_count = chosen.len().clamp(1, 8);
            let queue: Mutex<Vec<usize>> = Mutex::new((0..chosen.len()).collect());
            let results: Mutex<Vec<(usize, crate::status::Status)>> = Mutex::new(Vec::new());

            thread::scope(|s| {
                for _ in 0..worker_count {
                    s.spawn(|| {
                        loop {
                            let next = {
                                let mut q = queue.lock().expect("queue lock");
                                if q.is_empty() {
                                    None
                                } else {
                                    Some(q.remove(0))
                                }
                            };
                            let Some(idx) = next else {
                                break;
                            };
                            let st = read_status(chosen[idx]);
                            results.lock().expect("results lock").push((idx, st));
                        }
                    });
                }
            });

            let mut ordered = results.into_inner().expect("results");
            ordered.sort_by_key(|(idx, _)| *idx);
            if json {
                let report = StatusReport {
                    repos: ordered.into_iter().map(|(_, st)| st.to_wire()).collect(),
                };
                println!("{}", serde_json::to_string(&report)?);
            } else {
                for (_, st) in ordered {
                    for line in describe(&st) {
                        println!("{line}");
                    }
                }
            }
            Ok(0)
        }
        Command::Review { repo, editor, .. } => {
            let chosen = select(&repos, &[repo])?;
            review(chosen[0], editor.as_deref(), Some(&config.reviewer))
        }
        Command::Apply { repo, commit, .. } => {
            let chosen = select(&repos, &[repo])?;
            apply(chosen[0], &commit, Some(&config.reviewer))?;
            Ok(0)
        }
        Command::Trust {
            repo,
            commit,
            confirm,
            ..
        } => {
            let chosen = select(&repos, &[repo])?;
            trust(chosen[0], &commit, confirm, Some(&config.reviewer))?;
            Ok(0)
        }
        Command::Push {
            repo: paths,
            all,
            confirm,
            ..
        } => {
            let chosen = if !paths.is_empty() {
                select(&repos, &paths)?
            } else if all {
                repos.iter().collect()
            } else {
                Vec::new()
            };
            if chosen.is_empty() {
                return Err(GuardError::refused("name a repository or pass --all"));
            }
            push_many(&chosen, confirm)
        }
        Command::ReviewLlm {
            repo: paths,
            flagged,
            open,
            ..
        } => {
            let chosen = if !paths.is_empty() {
                select(&repos, &paths)?
            } else if flagged {
                repos.iter().collect()
            } else {
                Vec::new()
            };
            if chosen.is_empty() {
                return Err(GuardError::refused("name a repository or pass --flagged"));
            }
            let mut code = 0;
            for repo in chosen {
                if flagged && !wants_llm_review(&read_status(repo)) {
                    continue;
                }
                let res = llm_review(repo, &config.reviewer, open).map(|rec| summarize(&rec));
                code |= report_result(repo, res);
            }
            Ok(code)
        }
        Command::DumpPrompt { repo } => {
            let chosen = select(&repos, &[repo])?;
            let status = read_status(chosen[0]);
            let (prompt, _nonce, _pre) = llm_prompt(chosen[0], &status, hardening_enabled())?;
            print!("{prompt}");
            Ok(0)
        }
        Command::Tray | Command::T3Review { .. } => unreachable!(),
    }
}
