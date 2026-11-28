//! Human-readable status output, terminal paging, and VS Code / editor `.diff` review files.

use std::collections::{BTreeSet, HashMap};
use std::env;
use std::fs::{self, DirBuilder};
use std::io::{self, IsTerminal, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::LazyLock;

use regex::Regex;
use rustix::process::geteuid;
use sha2::{Digest, Sha256};

use crate::error::GuardError;
use crate::git::{Repo, write_private_file};
use crate::review_prompt;
use crate::status::{Status, prefix_chars, read_status};

pub const RED: &str = "\x1b[31m";
pub const BOLD: &str = "\x1b[1m";
pub const DIM: &str = "\x1b[2m";
pub const RESET: &str = "\x1b[0m";

static SAFE_STEM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[^A-Za-z0-9._-]+").expect("valid stem regex"));

#[must_use]
pub fn short(sha: Option<&str>, length: usize) -> &str {
    match sha {
        Some(s) if !s.is_empty() => prefix_chars(s, length),
        _ => "none",
    }
}

#[must_use]
pub fn paint(text: &str, styles: &[&str]) -> String {
    if io::stdout().is_terminal() {
        let mut out = String::new();
        for style in styles {
            out.push_str(style);
        }
        out.push_str(text);
        out.push_str(RESET);
        out
    } else {
        text.to_owned()
    }
}

#[must_use]
pub fn plural_with(count: usize, noun: &str, nouns: Option<&str>) -> String {
    if count == 1 {
        format!("{count} {noun}")
    } else if let Some(p) = nouns {
        format!("{count} {p}")
    } else {
        format!("{count} {noun}s")
    }
}

#[must_use]
pub fn plural(count: usize, noun: &str) -> String {
    plural_with(count, noun, None)
}

/// Shared incoming/tags/held status summary lines used by CLI `describe`, diff headers, and tray.
#[must_use]
pub fn status_summary_lines(status: &Status) -> Vec<String> {
    let mut lines = Vec::new();
    if !status.incoming.is_empty() {
        let flagged = status
            .incoming
            .iter()
            .filter(|c| !c.flags.is_empty())
            .count();
        let suffix = if flagged > 0 {
            format!(", {flagged} flagged")
        } else {
            String::new()
        };
        lines.push(format!(
            "{}{suffix}",
            plural(status.incoming.len(), "incoming commit")
        ));
    }
    if !status.tags.is_empty() {
        lines.push(format!(
            "{} on unreviewed commits",
            plural(status.tags.len(), "new tag")
        ));
    }
    if status.held > 0 {
        let prefix = if status.behind > 0 { "Diverged: " } else { "" };
        lines.push(format!(
            "{prefix}{} not on the upstream",
            plural(status.held, "local commit")
        ));
    }
    lines
}

#[must_use]
pub fn safe(text: &str, allow_tab: bool) -> String {
    review_prompt::sanitize_line(text, allow_tab)
}

#[must_use]
pub fn sanitize_text(text: &str) -> String {
    text.split('\n')
        .map(|line| safe(line, true))
        .collect::<Vec<_>>()
        .join("\n")
}

#[must_use]
pub fn describe(status: &Status) -> Vec<String> {
    if let Some(err) = &status.error {
        return vec![format!(
            "{}: {}",
            safe(&status.name, false),
            safe(err, false)
        )];
    }
    let mut lines = Vec::new();
    if status.rewritten {
        lines.push(paint(
            &format!(
                "ALARM: history was rewritten. The reviewed commit {} is not an ancestor of {}; merging is refused.",
                short(status.reviewed.as_deref(), 10),
                short(status.remote.as_deref(), 10),
            ),
            &[RED, BOLD],
        ));
    }
    lines.extend(status_summary_lines(status));
    if status.t3_auto_pull {
        lines.push("T3 auto-pull is on for this project and bypasses the guard".to_owned());
    }
    if lines.is_empty() {
        lines.push("Up to date".to_owned());
    }
    if let Some(err) = &status.fetch.error {
        lines.push(format!("Last fetch failed: {}", safe(err, false)));
    }
    if let Some(err) = &status.push.error {
        lines.push(format!("Last push failed: {}", safe(err, false)));
    }
    if let Some(verdict) = &status.llm.verdict
        && status.llm_review_current()
    {
        let note = status
            .llm
            .note
            .as_deref()
            .filter(|n| !n.is_empty())
            .map_or_else(String::new, |n| format!(" ({})", safe(n, false)));
        lines.push(format!(
            "LLM review of {}: {}{note}",
            short(status.llm.new.as_deref(), 10),
            safe(verdict, false)
        ));
    }

    let mut out = Vec::with_capacity(lines.len());
    out.push(format!("{}: {}", safe(&status.name, false), lines[0]));
    for line in &lines[1..] {
        out.push(format!("    {line}"));
    }
    out
}

pub fn show_review(repo: &Repo, status: &Status) {
    println!(
        "{}",
        paint(
            &format!(
                "{} ({}): {} {}, {} {}, reviewed {}",
                safe(&repo.name, false),
                safe(repo.path_str(), false),
                safe(status.branch.as_deref().unwrap_or(""), false),
                short(status.local.as_deref(), 10),
                safe(status.upstream.as_deref().unwrap_or(""), false),
                short(status.remote.as_deref(), 10),
                short(status.reviewed.as_deref(), 10),
            ),
            &[BOLD],
        )
    );
    for line in describe(status) {
        println!("{line}");
    }
    if status.error.is_some() {
        return;
    }
    if status.rewritten {
        if let (Some(remote), Some(reviewed)) =
            (status.remote.as_deref(), status.reviewed.as_deref())
        {
            println!("\nCommits you reviewed that the upstream no longer has:");
            print_log(repo, &format!("{remote}..{reviewed}"));
            println!("\nWhat the upstream has instead, since the histories split:");
            print_log(repo, &format!("{reviewed}..{remote}"));
        }
        return;
    }
    if !status.incoming.is_empty() {
        println!("{}", paint("\nIncoming commits:", &[BOLD]));
        for commit in &status.incoming {
            let sha = short(Some(&commit.sha), 10);
            println!(
                "  {sha}  {}\n      {}",
                safe(&commit.author, false),
                safe(&commit.subject, false)
            );
            for flag in &commit.flags {
                println!(
                    "{}",
                    paint(
                        &format!(
                            "    ! {}: {}",
                            safe(&flag.path, false),
                            safe(&flag.reason, false)
                        ),
                        &[RED, BOLD]
                    )
                );
            }
        }
    }
    let upstream = safe(status.upstream.as_deref().unwrap_or(""), false);
    for tag in &status.tags {
        let where_ = if tag.on_upstream {
            String::new()
        } else {
            paint(&format!(" (not on {upstream})"), &[RED, BOLD])
        };
        println!(
            "  tag {} -> {}{where_}",
            safe(&tag.name, false),
            short(Some(&tag.commit), 10)
        );
    }
}

fn print_log(repo: &Repo, revisions: &str) {
    let Ok(out) = repo.run_raw(
        &[
            "-c",
            "color.ui=never",
            "log",
            "--no-ext-diff",
            "--no-textconv",
            "--reverse",
            "--date=short",
            "--format=  %h  %ad  %an <%ae>%n      %s",
            "--name-status",
            revisions,
        ],
        None,
        &[],
    ) else {
        return;
    };
    for line in out.stdout.split('\n') {
        if !line.is_empty() {
            println!("{}", safe(line, true));
        }
    }
}

/// Pages git output with every terminal control sequence escaped (`less -FX`, without `-R`),
/// falling back to stdout if `less` is unavailable.
pub fn page(repo: &Repo, git_args: &[&str]) {
    let mut args = vec!["--no-pager", "-c", "color.ui=never"];
    args.extend_from_slice(git_args);
    let Ok(result) = repo.run_raw(&args, None, &[]) else {
        return;
    };
    let cleaned = sanitize_text(&result.stdout);
    if io::stdout().is_terminal()
        && let Ok(mut child) = Command::new("less")
            .arg("-FX")
            .stdin(Stdio::piped())
            .spawn()
    {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(cleaned.as_bytes());
        }
        let _ = child.wait();
        return;
    }
    let _ = io::stdout().write_all(cleaned.as_bytes());
    let _ = io::stdout().flush();
}

#[must_use]
pub fn ask(prompt: &str) -> String {
    let _ = io::stdout().write_all(prompt.as_bytes());
    let _ = io::stdout().flush();
    let mut line = String::new();
    match io::stdin().read_line(&mut line) {
        Ok(0) | Err(_) => "q".to_owned(),
        Ok(_) => line.trim().to_lowercase(),
    }
}

/// Creates (with mode `0700`) and verifies that `path` is a real directory owned by the current
/// effective UID with no group or world access (refusing symlinks and hijacked `/tmp` dirs).
pub fn ensure_private_dir(path: &Path) -> Result<(), GuardError> {
    if let Err(err) = DirBuilder::new().recursive(true).mode(0o700).create(path)
        && err.kind() != io::ErrorKind::AlreadyExists
    {
        return Err(GuardError::Io(err));
    }
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(GuardError::refused(format!(
            "refusing non-directory or symlink review directory: {}",
            path.display()
        )));
    }
    let euid = geteuid().as_raw();
    if meta.uid() != euid {
        return Err(GuardError::refused(format!(
            "refusing review directory not owned by current user: {}",
            path.display()
        )));
    }
    if (meta.mode() & 0o077) != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        let recheck = fs::symlink_metadata(path)?;
        if recheck.file_type().is_symlink()
            || !recheck.is_dir()
            || recheck.uid() != euid
            || (recheck.mode() & 0o077) != 0
        {
            return Err(GuardError::refused(format!(
                "refusing review directory with unsafe permissions: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

pub fn review_dir() -> Result<PathBuf, GuardError> {
    let path = if let Some(base) = env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        PathBuf::from(base).join("fetch-guard")
    } else {
        env::temp_dir().join(format!("fetch-guard-{}", geteuid().as_raw()))
    };
    ensure_private_dir(&path)?;
    Ok(path)
}

/// Plain, comment-prefixed summary placed at the top of a review `.diff` file.
#[must_use]
pub fn review_header(repo: &Repo, status: &Status) -> String {
    let mut lines = vec![format!(
        "{} ({}): {} {}, {} {}, reviewed {}",
        safe(&repo.name, false),
        safe(repo.path_str(), false),
        safe(status.branch.as_deref().unwrap_or(""), false),
        short(status.local.as_deref(), 10),
        safe(status.upstream.as_deref().unwrap_or(""), false),
        short(status.remote.as_deref(), 10),
        short(status.reviewed.as_deref(), 10),
    )];

    if status.rewritten {
        lines.push(format!(
            "ALARM: history was rewritten. Reviewed commit {} is not an ancestor of {}; merging is refused.",
            short(status.reviewed.as_deref(), 10),
            short(status.remote.as_deref(), 10),
        ));
    }
    lines.extend(status_summary_lines(status));
    if status.dirty {
        lines.push("Uncommitted changes block merging".to_owned());
    }
    if status.t3_auto_pull {
        lines.push("T3 auto-pull is on for this project and bypasses the guard".to_owned());
    }

    let llm = &status.llm;
    let running = llm.state.as_deref() == Some("running");
    if (running && llm.new.is_some() && llm.new == status.remote && llm.old == status.reviewed)
        || (!running && llm.verdict.is_some() && status.llm_review_current())
    {
        lines.push(String::new());
        let model = [llm.provider.as_deref(), llm.model.as_deref()]
            .into_iter()
            .flatten()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("/");
        if llm.state.as_deref() == Some("running") {
            let who = if model.is_empty() {
                String::new()
            } else {
                format!(" ({})", safe(&model, false))
            };
            lines.push(format!("LLM Review: running{who}"));
        } else {
            let verdict = safe(llm.verdict.as_deref().unwrap_or(""), false);
            let note = llm
                .note
                .as_deref()
                .filter(|n| !n.is_empty())
                .map_or_else(String::new, |n| format!(" ({})", safe(n, false)));
            let who = if model.is_empty() {
                String::new()
            } else {
                format!(" [{}]", safe(&model, false))
            };
            lines.push(format!("LLM Review: {verdict}{note}{who}"));
        }
        if let Some(tid) = llm.thread_id.as_deref().filter(|s| !s.is_empty()) {
            lines.push(format!("  Thread: {}", safe(tid, false)));
        }
        if let Some(summary) = llm.summary.as_deref().filter(|s| !s.is_empty()) {
            lines.push("  Summary:".to_owned());
            for part in sanitize_text(summary).lines() {
                lines.push(if part.is_empty() {
                    String::new()
                } else {
                    format!("    {part}")
                });
            }
        }
        if let Some(findings) = llm.findings.as_ref().filter(|f| !f.is_empty()) {
            lines.push("  Findings:".to_owned());
            for finding in findings {
                let sha = safe(&finding.commit, false);
                let short_sha: String = sha.chars().take(10).collect();
                let prefix = if short_sha.is_empty() {
                    String::new()
                } else {
                    format!("{short_sha} ")
                };
                lines.push(format!(
                    "    ! {prefix}{}: {}",
                    safe(&finding.path, false),
                    safe(&finding.concern, false)
                ));
            }
        }
        if let Some(prechecks) = llm.prechecks.as_ref().filter(|p| !p.is_empty()) {
            lines.push("  Pre-checks:".to_owned());
            for finding in prechecks {
                lines.push(format!(
                    "    ! {}: {}",
                    safe(&finding.path, false),
                    safe(&finding.concern, false)
                ));
            }
        }
    }

    if status.rewritten {
        if let (Some(remote), Some(reviewed)) =
            (status.remote.as_deref(), status.reviewed.as_deref())
        {
            lines.push(String::new());
            lines.push("Commits you reviewed that the upstream no longer has:".to_owned());
            append_short_log(repo, &format!("{remote}..{reviewed}"), &mut lines);
            lines.push(String::new());
            lines.push("What the upstream has instead, since the histories split:".to_owned());
            append_short_log(repo, &format!("{reviewed}..{remote}"), &mut lines);
        }
    } else if !status.incoming.is_empty() {
        lines.push(String::new());
        lines.push("Incoming commits:".to_owned());
        for commit in &status.incoming {
            lines.push(format!(
                "  {}  {}  {}",
                short(Some(&commit.sha), 10),
                safe(&commit.author, false),
                safe(&commit.subject, false)
            ));
            for flag in &commit.flags {
                lines.push(format!(
                    "    ! {}: {}",
                    safe(&flag.path, false),
                    safe(&flag.reason, false)
                ));
            }
        }
    }

    let upstream = safe(status.upstream.as_deref().unwrap_or(""), false);
    for tag in &status.tags {
        let where_ = if tag.on_upstream {
            String::new()
        } else {
            format!(" (not on {upstream})")
        };
        lines.push(format!(
            "  tag {} -> {}{where_}",
            safe(&tag.name, false),
            short(Some(&tag.commit), 10)
        ));
    }

    let mut rendered = lines
        .into_iter()
        .map(|line| {
            if line.is_empty() {
                "#".to_owned()
            } else {
                format!("# {line}")
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    rendered.push_str("\n\n");
    rendered
}

fn append_short_log(repo: &Repo, range: &str, lines: &mut Vec<String>) {
    let out = repo
        .run_raw(
            &[
                "-c",
                "color.ui=never",
                "log",
                "--no-ext-diff",
                "--no-textconv",
                "--reverse",
                "--date=short",
                "--format=  %h  %ad  %an <%ae>  %s",
                range,
            ],
            None,
            &[],
        )
        .map(|o| o.stdout.trim().to_owned())
        .unwrap_or_default();
    if out.is_empty() {
        lines.push("  (none)".to_owned());
    } else {
        for line in sanitize_text(&out).lines() {
            lines.push(line.to_owned());
        }
    }
}

/// Inserts `# [LLM]` / `# [PRE-CHECK]` callouts above matching `diff --git` file headers, when the
/// saved review covers the range still waiting.
#[must_use]
pub fn annotate_diff_with_llm(diff_text: &str, status: &Status) -> String {
    if !status.llm_review_current() {
        return diff_text.to_owned();
    }
    let llm = &status.llm;
    let mut by_path: HashMap<String, Vec<String>> = HashMap::new();
    for finding in llm.findings.as_deref().unwrap_or(&[]) {
        let sha: String = safe(&finding.commit, false).chars().take(10).collect();
        let tag = if sha.is_empty() {
            "[LLM]".to_owned()
        } else {
            format!("[LLM {sha}]")
        };
        by_path
            .entry(finding.path.clone())
            .or_default()
            .push(format!("# {tag} {}", safe(&finding.concern, false)));
    }
    for finding in llm.prechecks.as_deref().unwrap_or(&[]) {
        by_path
            .entry(finding.path.clone())
            .or_default()
            .push(format!("# [PRE-CHECK] {}", safe(&finding.concern, false)));
    }
    if by_path.is_empty() {
        return diff_text.to_owned();
    }

    let mut out = Vec::new();
    for line in diff_text.split('\n') {
        if line.starts_with("diff --git ")
            && let Some((_, path)) = line.split_once(" b/")
            && let Some(notes) = by_path.get(path)
        {
            out.extend(notes.iter().cloned());
        }
        out.push(line.to_owned());
    }
    out.join("\n")
}

#[must_use]
pub fn review_file_prefix(repo: &Repo, remote: Option<&str>) -> String {
    let base = repo
        .path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let replaced = SAFE_STEM.replace_all(&base, "_");
    let stem = replaced.trim_matches(['.', '_', '-']);
    let stem = if stem.is_empty() { "repo" } else { stem };
    let digest = Sha256::digest(repo.path_str().as_bytes());
    let mut path_hash = String::with_capacity(8);
    for b in &digest[..4] {
        use std::fmt::Write as _;
        let _ = write!(&mut path_hash, "{b:02x}");
    }
    format!("{stem}-{path_hash}-{}", short(remote, 10))
}

/// If the user already opened review `.diff` file(s) for this remote, refresh them in place.
pub fn refresh_open_review_files(repo: &Repo) {
    let status = read_status(repo);
    if status.error.is_some() || !status.reviewable() || status.remote.is_none() {
        return;
    }
    let Ok(dir) = review_dir() else {
        return;
    };
    let prefix = review_file_prefix(repo, status.remote.as_deref());
    let existing = dir.join(format!("{prefix}.diff"));
    if existing.exists() {
        let _ = build_review_files(repo, &status, Some(&dir));
    }
}

const TRUNCATED_BANNER: &str =
    "# [WARNING: diff output exceeded capture limit and was truncated; inspect with git]\n";

fn run_diff_capture(repo: &Repo, args: &[&str]) -> Result<(String, bool), GuardError> {
    let out = repo.run_raw(args, None, &[])?;
    if !out.success() {
        return Err(GuardError::CommandFailed {
            command: format!("git -C {} {}", repo.path_str(), args.join(" ")),
            code: out.code,
            stderr_tail: out.stderr_tail(),
        });
    }
    Ok((out.stdout, out.truncated))
}

fn format_diff_file(header: &str, body: &str, truncated: bool) -> String {
    if truncated {
        format!("{header}{TRUNCATED_BANNER}\n{body}\n{TRUNCATED_BANNER}")
    } else {
        format!("{header}{body}")
    }
}

/// Writes sanitized `.diff` file(s) for an editor review and returns their paths.
pub fn build_review_files(
    repo: &Repo,
    status: &Status,
    out_dir: Option<&Path>,
) -> Result<Vec<PathBuf>, GuardError> {
    if let Some(err) = &status.error {
        return Err(GuardError::refused(err.clone()));
    }
    if !status.reviewable() {
        return Err(GuardError::refused("there is nothing incoming to review"));
    }
    let target_dir = match out_dir {
        Some(dir) => {
            ensure_private_dir(dir)?;
            dir.to_path_buf()
        }
        None => review_dir()?,
    };

    let remote = status.remote.as_deref().unwrap_or("");
    let prefix = review_file_prefix(repo, status.remote.as_deref());
    let header = review_header(repo, status);

    if status.rewritten {
        let (diff_out, truncated) = if let Some(reviewed) = status.reviewed.as_deref() {
            let range = format!("{reviewed}..{remote}");
            run_diff_capture(
                repo,
                &[
                    "--no-pager",
                    "-c",
                    "color.ui=never",
                    "-c",
                    "core.quotePath=false",
                    "-c",
                    "diff.noprefix=false",
                    "-c",
                    "diff.mnemonicPrefix=false",
                    "diff",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--stat",
                    "--patch",
                    &range,
                ],
            )?
        } else {
            (String::new(), false)
        };
        let path = target_dir.join(format!("{prefix}-rewrite.diff"));
        write_private_file(
            &path,
            &format_diff_file(&header, &sanitize_text(&diff_out), truncated),
        )?;
        return Ok(vec![path]);
    }

    let mut exclusions = Vec::new();
    if let Some(local) = &status.local {
        exclusions.push(format!("^{local}"));
    }
    // With nothing incoming, show the reviewed commits still waiting to be merged instead.
    if let Some(reviewed) = status.reviewed.as_ref().filter(|_| !status.incoming.is_empty()) {
        exclusions.push(format!("^{reviewed}"));
    }
    let mut full_args = vec![
        "--no-pager",
        "-c",
        "color.ui=never",
        "-c",
        "core.quotePath=false",
        "-c",
        "diff.noprefix=false",
        "-c",
        "diff.mnemonicPrefix=false",
        "log",
        "--no-ext-diff",
        "--no-textconv",
        "--reverse",
        "--patch",
        "--stat",
        remote,
    ];
    for ex in &exclusions {
        full_args.push(ex);
    }
    let (full_out, full_truncated) = run_diff_capture(repo, &full_args)?;
    let full_body = annotate_diff_with_llm(&sanitize_text(&full_out), status);
    let full_path = target_dir.join(format!("{prefix}.diff"));
    write_private_file(
        &full_path,
        &format_diff_file(&header, &full_body, full_truncated),
    )?;
    let mut files = vec![full_path];

    let base = status.reviewed.as_deref().or(status.local.as_deref());
    let all_changed: BTreeSet<String> = if let Some(base_rev) = base {
        repo.run_checked(&["diff", "-z", "--name-only", base_rev, remote])?
            .stdout
            .split('\0')
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    } else {
        repo.run_checked(&["log", "--format=", "--name-only", "-z", remote])?
            .stdout
            .split('\0')
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    };

    let mut flagged_set: BTreeSet<String> = status
        .incoming
        .iter()
        .flat_map(|c| c.flags.iter().map(|f| f.path.clone()))
        .collect();
    if status.llm_review_current() {
        for finding in status.llm.findings.as_deref().unwrap_or(&[]) {
            if !finding.path.is_empty() && all_changed.contains(&finding.path) {
                flagged_set.insert(finding.path.clone());
            }
        }
        for finding in status.llm.prechecks.as_deref().unwrap_or(&[]) {
            if !finding.path.is_empty() && all_changed.contains(&finding.path) {
                flagged_set.insert(finding.path.clone());
            }
        }
    }

    let flagged_paths: Vec<String> = flagged_set.into_iter().collect();
    if !flagged_paths.is_empty()
        && (all_changed.is_empty() || flagged_paths.len() < all_changed.len())
    {
        let (flagged_out, flagged_truncated) = if let Some(base_rev) = base {
            let mut args = vec![
                "--literal-pathspecs",
                "--no-pager",
                "-c",
                "color.ui=never",
                "-c",
                "core.quotePath=false",
                "-c",
                "diff.noprefix=false",
                "-c",
                "diff.mnemonicPrefix=false",
                "diff",
                "--no-ext-diff",
                "--no-textconv",
                "--stat",
                "--patch",
                base_rev,
                remote,
                "--",
            ];
            for p in &flagged_paths {
                args.push(p);
            }
            run_diff_capture(repo, &args)?
        } else {
            let mut args = vec![
                "--literal-pathspecs",
                "--no-pager",
                "-c",
                "color.ui=never",
                "-c",
                "core.quotePath=false",
                "-c",
                "diff.noprefix=false",
                "-c",
                "diff.mnemonicPrefix=false",
                "log",
                "--no-ext-diff",
                "--no-textconv",
                "--reverse",
                "--patch",
                remote,
                "--",
            ];
            for p in &flagged_paths {
                args.push(p);
            }
            run_diff_capture(repo, &args)?
        };
        let flagged_body = annotate_diff_with_llm(&sanitize_text(&flagged_out), status);
        let flagged_path = target_dir.join(format!("{prefix}-flagged.diff"));
        write_private_file(
            &flagged_path,
            &format_diff_file(&header, &flagged_body, flagged_truncated),
        )?;
        // VS Code focuses the first file argument when opening multiple tabs.
        files.insert(0, flagged_path);
    }

    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn ensure_private_dir_rejects_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("real");
        fs::create_dir(&target).unwrap();
        let link = tmp.path().join("link");
        symlink(&target, &link).unwrap();
        assert!(ensure_private_dir(&link).is_err());
    }

    #[test]
    fn short_handles_non_ascii_without_panicking() {
        assert_eq!(short(Some("🚀✨🔥🎉🌟"), 3), "🚀✨🔥");
        assert_eq!(short(None, 10), "none");
    }

    #[test]
    fn review_file_prefix_disambiguates_same_basename_clones() {
        use crate::config::RepoSettings;
        let a = Repo::new(PathBuf::from("/tmp/work-a/app"), RepoSettings::default());
        let b = Repo::new(PathBuf::from("/tmp/work-b/app"), RepoSettings::default());
        let pa = review_file_prefix(&a, Some("abcdef123456"));
        let pb = review_file_prefix(&b, Some("abcdef123456"));
        assert!(pa.starts_with("app-"));
        assert!(pa.ends_with("-abcdef1234"));
        assert_ne!(pa, pb);
    }
}
