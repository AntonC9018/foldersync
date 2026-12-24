//! Command-line interface for `foldersync`.

use std::fs;
use std::io::Write as _;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use review_view::{BOLD, RED, open_in_editor, page_text, paint, sanitize_line, sanitize_text};

use crate::config::{load_config, realpath_lossy};
use crate::error::SyncError;
use crate::manifest::{MANIFEST_FILE, ValidatedManifest};
use crate::registry::export_accepted_secrets;
use crate::status::{SyncOutcome, format_status_lines, read_status};
use crate::sync::{
    SyncOptions, accept_manifest, approve_held_item, discover_and_update_registry, enroll_folder,
    sync_folders, write_discarded_diff, write_held_diff,
};

/// Prints one line of human-readable output with terminal controls escaped, since folder paths,
/// IDs and error details can carry text the control center controls.
macro_rules! say {
    ($($arg:tt)*) => {
        println!("{}", sanitize_line(&format!($($arg)*), false))
    };
}

/// Like [`say!`], for standard error.
macro_rules! warn {
    ($($arg:tt)*) => {
        eprintln!("{}", sanitize_line(&format!($($arg)*), false))
    };
}

#[derive(Debug, Parser)]
#[command(
    name = "foldersync",
    about = "Sync stateful folders between a trusted laptop and an untrusted control center"
)]
pub struct Cli {
    /// Configuration file (TOML or JSON; defaults to `$XDG_CONFIG_HOME/foldersync/config.toml`)
    #[arg(long, global = true, overrides_with = "config")]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ExcludeFormat {
    Restic,
    Unison,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Scan configured roots for .sync.toml manifests and update the local registry
    Discover {
        #[arg(long)]
        json: bool,
    },

    /// Validate a folder's .sync.toml manifest
    Validate {
        /// Folder containing .sync.toml (defaults to current directory)
        #[arg(default_value = ".")]
        folder: PathBuf,
    },

    /// Emit unified exclude patterns for Restic or Unison from a folder's .sync.toml
    Excludes {
        /// Folder containing .sync.toml
        folder: PathBuf,
        #[arg(long, value_enum, default_value_t = ExcludeFormat::Restic)]
        format: ExcludeFormat,
        /// Optional folder path prefix for Restic excludes
        #[arg(long)]
        prefix: Option<String>,
    },

    /// List [[secret]] rules from manifests accepted by the laptop (for credctl)
    Secrets {
        #[arg(long)]
        json: bool,
    },

    /// Record a folder's current .sync.toml manifest as accepted on the laptop
    Accept {
        folder: PathBuf,
        /// Required when replacing a previously accepted manifest whose content changed
        #[arg(long)]
        expected_sha256: Option<String>,
    },

    /// Enroll (or re-enroll) a folder from the laptop, pushing the laptop's copy once
    Enroll {
        folder: PathBuf,
        /// Replace an existing enrollment, making the laptop's copy the new truth
        #[arg(long)]
        re_enroll: bool,
        /// Required if .sync.toml changed since the previously accepted snapshot
        #[arg(long)]
        expected_sha256: Option<String>,
    },

    /// Synchronize enrolled folders with the control center over OpenSSH
    Sync {
        /// Specific folder IDs or paths to sync (defaults to all enrolled folders)
        folder: Vec<String>,
        /// Exit 0 quietly when the control center is offline (for the hourly timer)
        #[arg(long)]
        if_online: bool,
        /// Override the mass-deletion safety guard for this run
        #[arg(long)]
        allow_mass_delete: bool,
        /// Sync again after checking the databases that were open while a sync replaced them
        #[arg(long)]
        databases_checked: bool,
        /// Suppress desktop summary notifications
        #[arg(long)]
        no_notify: bool,
        #[arg(long)]
        json: bool,
    },

    /// Show per-folder and per-host status, including missing secrets
    Status {
        folder: Vec<String>,
        #[arg(long)]
        json: bool,
        /// Skip remote SSH checks
        #[arg(long)]
        local_only: bool,
    },

    /// Show the diff for a held incoming item (or print its .diff path for the tray)
    Review {
        folder: String,
        item: String,
        #[arg(long)]
        editor: Option<String>,
        #[arg(long, hide = true)]
        print_files: bool,
    },

    /// Approve a held incoming item
    Approve {
        folder: String,
        item: String,
        /// Expected SHA-256 of the reviewed staged item (prevents approving changed content)
        #[arg(long)]
        expected_sha256: Option<String>,
    },

    /// Show the diff for a discarded laptop conflict copy (or print its .diff path for the tray)
    #[command(name = "diff-discarded")]
    DiffDiscarded {
        folder: String,
        path: String,
        #[arg(long)]
        editor: Option<String>,
        #[arg(long, hide = true)]
        print_files: bool,
    },
}

#[must_use]
pub fn run() -> ExitCode {
    let cli = Cli::parse();
    let code = match dispatch(cli) {
        Ok(c) => c,
        Err(err) => {
            // Preserve line breaks so multi-line diagnostics such as manifest confirmation diffs
            // stay readable, while still escaping every other control character.
            eprintln!("{}", paint(&sanitize_text(&err.to_string()), &[RED, BOLD]));
            1
        }
    };
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

fn dispatch(cli: Cli) -> Result<i32, SyncError> {
    let cfg = load_config(cli.config.as_deref())?;
    match cli.command {
        Command::Discover { json } => {
            let folders = discover_and_update_registry(&cfg)?;
            if json {
                let entries: Vec<_> = folders
                    .iter()
                    .map(|f| {
                        serde_json::json!({
                            "id": f.id,
                            "path": f.path,
                            "rel_home": f.rel_home,
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&entries)?);
            } else {
                for f in folders {
                    say!("{}  {}", f.id, f.path.display());
                }
            }
            Ok(0)
        }
        Command::Validate { folder } => {
            let (_, manifest_path) = resolve_manifest_arg(&folder);
            let validated = ValidatedManifest::load_file(&manifest_path)?;
            say!(
                "Valid manifest: {} ({} exclude(s), {} secret rule(s))",
                manifest_path.display(),
                validated.raw.exclude.len(),
                validated.secrets.len()
            );
            Ok(0)
        }
        Command::Excludes {
            folder,
            format,
            prefix,
        } => {
            let (folder_dir, manifest_path) = resolve_manifest_arg(&folder);
            let validated = ValidatedManifest::load_file(&manifest_path)?;
            match format {
                ExcludeFormat::Restic => {
                    let default_prefix = folder_dir.to_string_lossy().into_owned();
                    let effective = prefix.as_deref().unwrap_or(&default_prefix);
                    for line in validated.restic_excludes(Some(effective)) {
                        println!("{line}");
                    }
                }
                ExcludeFormat::Unison => {
                    // Unison regexes for `?` and negated classes are byte-oriented and are not
                    // valid UTF-8. Write the exact bytes sync would pass instead of a lossy
                    // preview that no longer matches the same files.
                    let mut stdout = std::io::stdout().lock();
                    for rule in validated.unison_ignores_os() {
                        stdout.write_all(rule.as_bytes())?;
                        stdout.write_all(b"\n")?;
                    }
                }
            }
            Ok(0)
        }
        Command::Secrets { json } => {
            let report = export_accepted_secrets(&cfg.resolved_state_dir())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                for sec in report.secrets {
                    say!(
                        "{}  plugin={}  paths={}",
                        sec.id,
                        sec.plugin,
                        sec.paths.join(",")
                    );
                }
            }
            Ok(0)
        }
        Command::Accept {
            folder,
            expected_sha256,
        } => {
            let accepted = accept_manifest(&cfg, &folder, expected_sha256.as_deref())?;
            say!(
                "Accepted manifest for {} ({})",
                accepted.folder_id,
                accepted.path.display()
            );
            Ok(0)
        }
        Command::Enroll {
            folder,
            re_enroll,
            expected_sha256,
        } => {
            let (accepted, summary) =
                enroll_folder(&cfg, &folder, re_enroll, expected_sha256.as_deref())?;
            say!(
                "Enrolled {} ({} transferred, {} partial, {} skipped, {} failed)",
                accepted.folder_id,
                summary.transferred,
                summary.partial,
                summary.skipped,
                summary.failed
            );
            if let Some(reason) = summary.incomplete_reason() {
                warn!("  enrollment incomplete: {reason}");
            }
            Ok(i32::from(!summary.is_complete()))
        }
        Command::Sync {
            folder,
            if_online,
            allow_mass_delete,
            databases_checked,
            no_notify,
            json,
        } => {
            let opts = SyncOptions {
                if_online,
                allow_mass_delete,
                databases_checked,
                no_notify,
            };
            let report = sync_folders(&cfg, &folder, &opts)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else if !report.remote_online {
                println!("Control center offline; skipped.");
            } else {
                for f in &report.folders {
                    say!(
                        "{}: {:?} ({} transferred, {} skipped, {} failed, {} conflict(s))",
                        f.folder_id,
                        f.outcome,
                        f.transferred,
                        f.skipped,
                        f.failed,
                        f.conflicts.len()
                    );
                    if let Some(err) = &f.error {
                        warn!("  {}: {err}", f.folder_id);
                    }
                    if let Some(warning) = &f.warning {
                        warn!("  {}: {warning}", f.folder_id);
                    }
                }
            }
            let any_problem = report.folders.iter().any(|f| {
                matches!(
                    f.outcome,
                    SyncOutcome::Error | SyncOutcome::MassDeleteBlocked
                )
            });
            Ok(i32::from(any_problem))
        }
        Command::Status {
            folder,
            json,
            local_only,
        } => {
            let report = read_status(&cfg, &folder, local_only)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                for line in format_status_lines(&report) {
                    println!("{line}");
                }
            }
            Ok(0)
        }
        Command::Review {
            folder,
            item,
            editor,
            print_files,
        } => {
            let diff_path = write_held_diff(&cfg, &folder, &item)?;
            show_diff_file(&diff_path, editor.as_deref(), print_files)?;
            Ok(0)
        }
        Command::Approve {
            folder,
            item,
            expected_sha256,
        } => {
            approve_held_item(&cfg, &folder, &item, expected_sha256.as_deref())?;
            say!("Approved {item} in {folder}");
            Ok(0)
        }
        Command::DiffDiscarded {
            folder,
            path,
            editor,
            print_files,
        } => {
            let diff_path = write_discarded_diff(&cfg, &folder, &path)?;
            show_diff_file(&diff_path, editor.as_deref(), print_files)?;
            Ok(0)
        }
    }
}

/// Resolves a CLI argument naming a folder or its manifest file into
/// `(folder_dir, manifest_path)`.
///
/// Only the directory is canonicalized. A manifest argument keeps its final component, so a
/// symlinked `.sync.toml` reaches [`ValidatedManifest::load_file`] unresolved and is refused
/// there instead of being silently replaced by its target.
fn resolve_manifest_arg(arg: &Path) -> (PathBuf, PathBuf) {
    let names_file = fs::symlink_metadata(arg).is_ok() && !arg.is_dir();
    if let Some(name) = arg.file_name().filter(|_| names_file) {
        let parent = arg
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let dir = realpath_lossy(parent);
        let manifest = dir.join(name);
        (dir, manifest)
    } else {
        let dir = realpath_lossy(arg);
        let manifest = dir.join(MANIFEST_FILE);
        (dir, manifest)
    }
}

fn show_diff_file(
    diff_path: &Path,
    editor: Option<&str>,
    print_files: bool,
) -> Result<(), SyncError> {
    if print_files {
        let paths = vec![diff_path.to_string_lossy().into_owned()];
        println!("{}", serde_json::to_string(&paths)?);
        return Ok(());
    }
    if let Some(cmd) = editor {
        open_in_editor(cmd, &[diff_path.to_path_buf()])?;
    } else {
        let text = fs::read_to_string(diff_path)?;
        page_text(&text);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_argument_keeps_a_symlinked_manifest_unresolved() {
        let tmp = tempfile::tempdir().unwrap();
        let real_dir = realpath_lossy(tmp.path());
        let target = real_dir.join("elsewhere.toml");
        fs::write(&target, "exclude = []\n").unwrap();
        let link = real_dir.join(MANIFEST_FILE);
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let (dir, manifest) = resolve_manifest_arg(&link);
        assert_eq!(dir, real_dir);
        assert_eq!(manifest, link);
        let err = ValidatedManifest::load_file(&manifest)
            .unwrap_err()
            .to_string();
        assert!(err.contains("must be a regular file"), "{err}");

        // A folder argument (even through a symlinked directory) resolves to its manifest.
        let dir_link = tmp.path().join("folder-link");
        std::os::unix::fs::symlink(&real_dir, &dir_link).unwrap();
        assert_eq!(
            resolve_manifest_arg(&dir_link),
            (real_dir.clone(), link.clone())
        );
        // A missing path is treated as a folder, as before.
        let missing = real_dir.join("missing");
        assert_eq!(
            resolve_manifest_arg(&missing),
            (missing.clone(), missing.join(MANIFEST_FILE))
        );
    }
}
