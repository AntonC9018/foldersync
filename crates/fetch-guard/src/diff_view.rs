//! Human-readable git status output, terminal paging, and editor `.diff` review files built on
//! the shared [`review_view`] crate.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

pub use review_view::{
    BOLD, DIM, RED, RESET, ask, paint, plural, plural_with, sanitize_text, short,
};

use crate::error::GuardError;
use crate::git::Repo;
use crate::status::{LlmState, Status, read_status};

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
    review_view::sanitize_line(text, allow_tab)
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
    if let Some(verdict) = &status.llm.verdict {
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
            "--diff-merges=first-parent",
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
/// falling back to stdout if `less` is unavailable. Incomplete output (git failed, timed out, or
/// hit the capture limit) is paged with a warning at its end, since an error printed before the
/// pager starts scrolls out of view.
pub fn page<S: AsRef<str>>(repo: &Repo, git_args: &[S]) {
    let mut args = vec!["--no-pager", "-c", "color.ui=never"];
    args.extend(git_args.iter().map(AsRef::as_ref));
    let result = match repo.run_raw(&args, None, &[]) {
        Ok(res) => res,
        Err(err) => {
            eprintln!("{}", paint(&safe(&err.to_string(), false), &[RED, BOLD]));
            return;
        }
    };
    let failure = (!result.success()).then(|| {
        if result.timed_out {
            "git timed out while generating diff; output is incomplete".to_owned()
        } else if let Some(tail) = result.stderr_tail() {
            format!(
                "git failed, output may be incomplete: {}",
                safe(&tail, false)
            )
        } else {
            format!(
                "git exited with {}; output may be incomplete",
                result
                    .code
                    .map_or_else(|| "signal".to_owned(), |c| c.to_string())
            )
        }
    });
    if let Some(msg) = &failure {
        eprintln!("{}", paint(msg, &[RED, BOLD]));
        if result.stdout.is_empty() {
            return;
        }
    }
    let warnings: Vec<&str> = failure
        .as_deref()
        .into_iter()
        .chain(result.truncated.then_some(TRUNCATED_WARNING))
        .collect();
    let mut text = result.stdout;
    if !warnings.is_empty() && !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    for warning in warnings {
        text.push_str(&review_view::warning_banner(warning));
    }
    review_view::page_text(&text);
}

pub fn review_dir() -> Result<PathBuf, GuardError> {
    Ok(review_view::runtime_review_dir("fetch-guard")?)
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
    if llm.new.is_some()
        && llm.new == status.remote
        && (llm.verdict.is_some() || llm.state.as_deref() == Some("running"))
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

    review_view::render_comment_header(&lines)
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

/// Inserts `# [LLM]` / `# [PRE-CHECK]` callouts above matching `diff --git` file headers.
#[must_use]
pub fn annotate_diff_with_llm(diff_text: &str, llm: &LlmState, remote: Option<&str>) -> String {
    if remote.is_none() || llm.new.as_deref() != remote {
        return diff_text.to_owned();
    }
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
    review_view::annotate_unified_diff(diff_text, &by_path)
}

#[must_use]
pub fn review_file_prefix(repo: &Repo, remote: Option<&str>) -> String {
    review_view::review_file_prefix(&repo.path, "repo", short(remote, 10))
}

/// If the user already opened review `.diff` file(s) for this remote, refresh them in place.
pub fn refresh_open_review_files(repo: &Repo) {
    let status = read_status(repo);
    if status.error.is_some() || !(status.pending() || status.behind > 0) || status.remote.is_none()
    {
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

/// Warning placed around a `.diff` file or pager view whose git output hit the capture limit.
const TRUNCATED_WARNING: &str =
    "diff output exceeded capture limit and was truncated; inspect with git";

/// Global git options that pin the patch format of `.diff` files regardless of user config.
const STABLE_PATCH_OPTIONS: &[&str] = &[
    "--no-pager",
    "-c",
    "color.ui=never",
    "-c",
    "core.quotePath=false",
    "-c",
    "diff.noprefix=false",
    "-c",
    "diff.mnemonicPrefix=false",
];

/// Patch arguments shared by every `git log` review view: no external diff or textconv drivers,
/// oldest commit first, and merges shown as their first-parent diff (as the classifier sees them).
const LOG_PATCH_ARGS: &[&str] = &[
    "log",
    "--no-ext-diff",
    "--no-textconv",
    "--diff-merges=first-parent",
    "--reverse",
    "--patch",
];

/// Patch arguments for a net `git diff` review view.
const DIFF_PATCH_ARGS: &[&str] = &[
    "diff",
    "--no-ext-diff",
    "--no-textconv",
    "--stat",
    "--patch",
];

/// The incoming-change views shared by the interactive pager and the editor `.diff` files, so
/// both always cover the same commits and paths.
pub struct IncomingDiff<'a> {
    remote: &'a str,
    /// Base of the net flagged-files diff: the last reviewed commit, else the local branch.
    base: Option<&'a str>,
    /// Commits already local or reviewed, excluded from the incoming log.
    exclusions: Vec<String>,
}

impl<'a> IncomingDiff<'a> {
    #[must_use]
    pub fn new(status: &'a Status) -> Self {
        let exclusions = [status.local.as_deref(), status.reviewed.as_deref()]
            .into_iter()
            .flatten()
            .map(|rev| format!("^{rev}"))
            .collect();
        Self {
            remote: status.remote.as_deref().unwrap_or(""),
            base: status.reviewed.as_deref().or(status.local.as_deref()),
            exclusions,
        }
    }

    /// Every incoming commit's patch with a diffstat.
    #[must_use]
    pub fn log_args(&self) -> Vec<String> {
        let mut args = to_owned_args(LOG_PATCH_ARGS);
        args.push("--stat".to_owned());
        args.push(self.remote.to_owned());
        args.extend(self.exclusions.iter().cloned());
        args
    }

    /// The incoming changes limited to `paths`: a net diff from [`Self::base`] when there is one,
    /// otherwise every commit's patch touching them.
    #[must_use]
    pub fn flagged_args(&self, paths: &[String]) -> Vec<String> {
        let mut args = vec!["--literal-pathspecs".to_owned()];
        match self.base {
            Some(base) => {
                args.extend(to_owned_args(DIFF_PATCH_ARGS));
                args.push(base.to_owned());
            }
            None => args.extend(to_owned_args(LOG_PATCH_ARGS)),
        }
        args.push(self.remote.to_owned());
        args.push("--".to_owned());
        args.extend(paths.iter().cloned());
        args
    }

    /// Paths [`Self::flagged_args`] could show.
    pub fn changed_paths(&self, repo: &Repo) -> Result<BTreeSet<String>, GuardError> {
        let out = match self.base {
            Some(base) => repo.run_checked(&["diff", "-z", "--name-only", base, self.remote])?,
            None => repo.run_checked(&[
                "log",
                "--format=",
                "--name-only",
                "-z",
                "--diff-merges=first-parent",
                self.remote,
            ])?,
        };
        Ok(out
            .stdout
            .split('\0')
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect())
    }

    /// Paths worth a separate look: those flagged by the rules, plus those the LLM review or
    /// pre-checks named for the current remote commit, restricted to `changed`.
    #[must_use]
    pub fn flagged_paths(status: &Status, changed: &BTreeSet<String>) -> Vec<String> {
        let mut flagged: BTreeSet<String> = status
            .incoming
            .iter()
            .flat_map(|c| c.flags.iter().map(|f| f.path.clone()))
            .collect();
        if status.llm.new.as_deref() == status.remote.as_deref() {
            let finding_paths = status.llm.findings.iter().flatten().map(|f| &f.path);
            let precheck_paths = status.llm.prechecks.iter().flatten().map(|f| &f.path);
            let llm_paths = finding_paths.chain(precheck_paths);
            flagged.extend(
                llm_paths
                    .filter(|path| !path.is_empty() && changed.contains(*path))
                    .cloned(),
            );
        }
        flagged.into_iter().collect()
    }
}

fn to_owned_args(args: &[&str]) -> Vec<String> {
    args.iter().map(|&arg| arg.to_owned()).collect()
}

/// Runs git with [`STABLE_PATCH_OPTIONS`] and returns its output and whether it was truncated.
fn capture_patch<S: AsRef<str>>(repo: &Repo, args: &[S]) -> Result<(String, bool), GuardError> {
    let mut full_args: Vec<&str> = STABLE_PATCH_OPTIONS.to_vec();
    full_args.extend(args.iter().map(AsRef::as_ref));
    let out = repo.run_raw(&full_args, None, &[])?;
    if !out.success() {
        return Err(GuardError::CommandFailed {
            command: format!("git -C {} {}", repo.path_str(), full_args.join(" ")),
            code: out.code,
            stderr_tail: out.stderr_tail(),
        });
    }
    Ok((out.stdout, out.truncated))
}

/// Formats a sanitized `.diff` file body and writes it privately.
fn write_diff_file(
    path: &Path,
    header: &str,
    body: &str,
    truncated: bool,
) -> Result<(), GuardError> {
    let warning = truncated.then_some(TRUNCATED_WARNING);
    review_view::write_private_file(path, &review_view::format_diff_file(header, body, warning))?;
    Ok(())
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
    if !(status.pending() || status.behind > 0) {
        return Err(GuardError::refused("there is nothing incoming to review"));
    }
    let target_dir = match out_dir {
        Some(dir) => {
            review_view::ensure_private_dir(dir)?;
            dir.to_path_buf()
        }
        None => review_dir()?,
    };

    let remote = status.remote.as_deref().unwrap_or("");
    let prefix = review_file_prefix(repo, status.remote.as_deref());
    let header = review_header(repo, status);

    if status.rewritten {
        let (diff_out, truncated) = if let Some(reviewed) = status.reviewed.as_deref() {
            let mut args = DIFF_PATCH_ARGS.to_vec();
            let range = format!("{reviewed}..{remote}");
            args.push(&range);
            capture_patch(repo, &args)?
        } else {
            (String::new(), false)
        };
        let path = target_dir.join(format!("{prefix}-rewrite.diff"));
        write_diff_file(&path, &header, &sanitize_text(&diff_out), truncated)?;
        return Ok(vec![path]);
    }

    let incoming = IncomingDiff::new(status);
    let annotate = |text: &str| {
        annotate_diff_with_llm(&sanitize_text(text), &status.llm, status.remote.as_deref())
    };

    let (full_out, full_truncated) = capture_patch(repo, &incoming.log_args())?;
    let full_path = target_dir.join(format!("{prefix}.diff"));
    write_diff_file(&full_path, &header, &annotate(&full_out), full_truncated)?;
    let mut files = vec![full_path];

    let all_changed = incoming.changed_paths(repo)?;
    let flagged_paths = IncomingDiff::flagged_paths(status, &all_changed);
    if !flagged_paths.is_empty()
        && (all_changed.is_empty() || flagged_paths.len() < all_changed.len())
    {
        let (flagged_out, flagged_truncated) =
            capture_patch(repo, &incoming.flagged_args(&flagged_paths))?;
        let flagged_path = target_dir.join(format!("{prefix}-flagged.diff"));
        write_diff_file(
            &flagged_path,
            &header,
            &annotate(&flagged_out),
            flagged_truncated,
        )?;
        // VS Code focuses the first file argument when opening multiple tabs.
        files.insert(0, flagged_path);
    }

    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RepoSettings;

    #[test]
    fn review_file_prefix_disambiguates_same_basename_clones() {
        let a = Repo::new(PathBuf::from("/tmp/work-a/app"), RepoSettings::default());
        let b = Repo::new(PathBuf::from("/tmp/work-b/app"), RepoSettings::default());
        let pa = review_file_prefix(&a, Some("abcdef123456"));
        let pb = review_file_prefix(&b, Some("abcdef123456"));
        assert!(pa.starts_with("app-"));
        assert!(pa.ends_with("-abcdef1234"));
        assert_ne!(pa, pb);
    }
}
