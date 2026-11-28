//! Pure formatting and summarization helpers for the fetch-guard tray indicator.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use crate::diff_view::{plural_with, short as short_len, status_summary_lines};
use crate::review_prompt::sanitize_line;
use crate::status::StatusWire;

pub const TITLE: &str = "Fetch guard";
pub const MAX_LINE_WIDTH: usize = 64;
pub const MAX_FLAG_GROUPS: usize = 6;
pub const MAX_FINDING_LINES: usize = 5;
pub const MAX_TAG_LINES: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadgeColor {
    Green,
    Blue,
    Amber,
    Red,
    Grey,
}

impl BadgeColor {
    #[must_use]
    pub const fn rgb(self) -> (u8, u8, u8) {
        match self {
            Self::Green => (0x2e, 0x9e, 0x5b),
            Self::Blue => (0x3b, 0x82, 0xf6),
            Self::Amber => (0xd9, 0x9a, 0x1e),
            Self::Red => (0xd6, 0x45, 0x41),
            Self::Grey => (0x7f, 0x8c, 0x8d),
        }
    }
}

#[must_use]
pub fn plural(count: usize, noun: &str, nouns: Option<&str>) -> String {
    plural_with(count, noun, nouns)
}

#[must_use]
pub fn clip(text: &str, length: usize) -> String {
    if text.chars().count() <= length {
        text.to_owned()
    } else {
        let mut out: String = text.chars().take(length.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

#[must_use]
pub fn short(sha: Option<&str>) -> &str {
    short_len(sha, 10)
}

/// Sanitizes untrusted text and escapes `_` as `__` so `DBusMenu` does not turn underscores into
/// mnemonic accelerators.
#[must_use]
pub fn dbus_menu_label(text: &str) -> String {
    sanitize_line(text, false).replace('_', "__")
}

/// Sanitizes untrusted text and HTML-escapes `&`, `<`, `>` for freedesktop notification bodies
/// (which KDE Plasma renders as rich markup).
#[must_use]
pub fn escape_notification_body(text: &str) -> String {
    let clean = sanitize_line(text, false);
    let mut out = String::with_capacity(clean.len());
    for ch in clean.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            other => out.push(other),
        }
    }
    out
}

/// An LLM verdict on the current range that needs a person.
#[must_use]
pub fn llm_problem(repo: &StatusWire) -> bool {
    repo.status.llm_review_current()
        && matches!(
            repo.status.llm.verdict.as_deref(),
            Some("suspicious" | "invalid")
        )
}

/// True when a completed LLM review for the current incoming range is already saved.
#[must_use]
pub fn llm_review_saved(repo: &StatusWire) -> bool {
    let llm = &repo.status.llm;
    llm.state.as_deref() == Some("done")
        && repo.status.llm_review_current()
        && matches!(llm.verdict.as_deref(), Some("clean" | "suspicious"))
        && !llm.interrupted_pid.unwrap_or(false)
}

/// One repository's state, most important first.
#[must_use]
pub fn repo_lines(repo: &StatusWire) -> Vec<String> {
    let s = &repo.status;
    if let Some(err) = &s.error {
        return vec![err.clone()];
    }
    let mut lines = Vec::new();
    if s.rewritten {
        lines.push(format!(
            "History rewritten: {} is not on {}",
            short(s.reviewed.as_deref()),
            s.upstream.as_deref().unwrap_or("")
        ));
    }
    lines.extend(status_summary_lines(s));
    if s.dirty && !s.incoming.is_empty() {
        lines.push("Uncommitted changes block merging".to_owned());
    }
    if s.t3_auto_pull {
        lines.push("T3 auto-pull is on and bypasses the guard".to_owned());
    }
    if let Some(err) = &s.fetch.error {
        lines.push(format!("Last fetch failed: {err}"));
    }
    if let Some(err) = &s.push.error {
        lines.push(format!("Last push failed: {err}"));
    }
    if s.llm.state.as_deref() == Some("running") {
        lines.push("LLM review running".to_owned());
    } else if let Some(verdict) = s.llm.verdict.as_deref()
        && s.llm_review_current()
    {
        let note = s
            .llm
            .note
            .as_deref()
            .filter(|n| !n.is_empty())
            .map_or_else(String::new, |n| format!(" ({n})"));
        lines.push(format!("LLM review: {verdict}{note}"));
    }
    if lines.is_empty() {
        lines.push("Up to date".to_owned());
    }
    lines
}

#[must_use]
pub fn needs_attention(repo: &StatusWire) -> bool {
    let s = &repo.status;
    s.error.is_some()
        || repo.pending
        || s.fetch.error.is_some()
        || s.push.error.is_some()
        || llm_problem(repo)
}

fn basename(path: &str) -> &str {
    Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or(path)
}

/// Short labels for paths: basenames unless two paths share one.
#[must_use]
pub fn short_names(paths: &[String]) -> Vec<String> {
    let basenames: Vec<&str> = paths.iter().map(|p| basename(p)).collect();
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for &name in &basenames {
        *counts.entry(name).or_insert(0) += 1;
    }
    paths
        .iter()
        .zip(basenames)
        .map(|(path, name)| {
            if counts[name] == 1 {
                name.to_owned()
            } else {
                let parts: Vec<&str> = path.split('/').collect();
                if parts.len() >= 2 {
                    format!("{}/{}", parts[parts.len() - 2], parts[parts.len() - 1])
                } else {
                    path.clone()
                }
            }
        })
        .collect()
}

/// Compact, deduplicated flag summary grouped by reason so menus stay narrow and short.
#[must_use]
pub fn summarize_flags(repo: &StatusWire) -> Vec<String> {
    let mut by_reason: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut unique_paths: HashSet<String> = HashSet::new();
    for commit in &repo.status.incoming {
        for flag in &commit.flags {
            unique_paths.insert(flag.path.clone());
            let bucket = by_reason.entry(flag.reason.clone()).or_default();
            if !bucket.contains(&flag.path) {
                bucket.push(flag.path.clone());
            }
        }
    }
    if by_reason.is_empty() {
        return Vec::new();
    }
    let mut ordered: Vec<(String, Vec<String>)> = by_reason.into_iter().collect();
    ordered.sort_by(|a, b| a.1.len().cmp(&b.1.len()).then_with(|| a.0.cmp(&b.0)));

    let mut lines = vec![clip(
        &format!("Flagged ({}):", plural(unique_paths.len(), "file", None)),
        MAX_LINE_WIDTH,
    )];
    for (reason, paths) in ordered.iter().take(MAX_FLAG_GROUPS) {
        let names = short_names(paths);
        let detail = if paths.len() <= 2 {
            names.join(", ")
        } else {
            let preview = format!("{}, {}", names[0], names[1]);
            let candidate = format!("{} files ({preview}, …)", paths.len());
            if format!("  {reason}: {candidate}").chars().count() > MAX_LINE_WIDTH {
                format!("{} files", paths.len())
            } else {
                candidate
            }
        };
        lines.push(clip(&format!("  {reason}: {detail}"), MAX_LINE_WIDTH));
    }
    if let Some(extra) = ordered.len().checked_sub(MAX_FLAG_GROUPS)
        && extra > 0
    {
        lines.push(clip(
            &format!(
                "  … and {}",
                plural(extra, "more category", Some("more categories"))
            ),
            MAX_LINE_WIDTH,
        ));
    }
    lines
}

#[must_use]
pub fn capped_lines(
    items: &[String],
    limit: usize,
    noun: &str,
    nouns: Option<&str>,
) -> Vec<String> {
    let mut lines: Vec<String> = items
        .iter()
        .take(limit)
        .map(|item| clip(item, MAX_LINE_WIDTH))
        .collect();
    if let Some(extra) = items.len().checked_sub(limit)
        && extra > 0
    {
        let singular = format!("more {noun}");
        let plural_owned = nouns.map(|n| format!("more {n}"));
        lines.push(clip(
            &format!(
                "… and {}",
                plural(extra, &singular, plural_owned.as_deref())
            ),
            MAX_LINE_WIDTH,
        ));
    }
    lines
}

/// Compact disabled status and flag lines for a waiting repository's submenu.
#[must_use]
pub fn repo_detail_lines(repo: &StatusWire) -> Vec<String> {
    let s = &repo.status;
    let mut lines: Vec<String> = repo_lines(repo)
        .into_iter()
        .skip(1)
        .map(|l| clip(&l, MAX_LINE_WIDTH))
        .collect();
    lines.extend(summarize_flags(repo));

    let tag_items: Vec<String> = s
        .tags
        .iter()
        .map(|tag| {
            let suffix = if tag.on_upstream {
                ""
            } else {
                " (off upstream)"
            };
            format!("tag {} → {}{suffix}", tag.name, short(Some(&tag.commit)))
        })
        .collect();
    lines.extend(capped_lines(&tag_items, MAX_TAG_LINES, "tag", None));

    if s.llm_review_current() {
        let mut seen_llm = HashSet::new();
        let llm_items: Vec<String> = s
            .llm
            .findings
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|f| format!("LLM: {}: {}", basename(&f.path), f.concern))
            .filter(|line| seen_llm.insert(line.clone()))
            .collect();
        lines.extend(capped_lines(&llm_items, MAX_FINDING_LINES, "finding", None));

        let mut seen_pre = HashSet::new();
        let pre_items: Vec<String> = s
            .llm
            .prechecks
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|f| format!("Pre-check: {}: {}", basename(&f.path), f.concern))
            .filter(|line| seen_pre.insert(line.clone()))
            .collect();
        lines.extend(capped_lines(
            &pre_items,
            MAX_FINDING_LINES,
            "pre-check",
            None,
        ));
    }
    lines
}

/// Groups guarded repos into compact overview buckets plus a one-line summary.
#[must_use]
pub fn overview_buckets(
    repos: &[StatusWire],
) -> (String, Vec<&StatusWire>, Vec<&StatusWire>, Vec<&StatusWire>) {
    let mut waiting = Vec::new();
    let mut local_ahead = Vec::new();
    let mut up_to_date = Vec::new();
    for repo in repos {
        if needs_attention(repo) {
            waiting.push(repo);
        } else if repo.status.held > 0 {
            local_ahead.push(repo);
        } else {
            up_to_date.push(repo);
        }
    }
    let mut parts = Vec::new();
    if !waiting.is_empty() {
        parts.push(format!("{} waiting", waiting.len()));
    }
    if !local_ahead.is_empty() {
        parts.push(format!("{} local ahead", local_ahead.len()));
    }
    if !up_to_date.is_empty() {
        parts.push(format!("{} up to date", up_to_date.len()));
    }
    let summary = if parts.is_empty() {
        "No guarded repositories".to_owned()
    } else {
        parts.join(", ")
    };
    (summary, waiting, local_ahead, up_to_date)
}

/// Short single-line label for the overview submenus.
#[must_use]
pub fn compact_overview_label(repo: &StatusWire) -> String {
    let s = &repo.status;
    let mut notes = Vec::new();
    if s.held > 0 {
        notes.push(format!("{} local", s.held));
    }
    if s.held > 0 && s.behind > 0 {
        notes.push("diverged".to_owned());
    }
    if s.dirty {
        notes.push("dirty".to_owned());
    }
    if s.t3_auto_pull {
        notes.push("T3 auto-pull".to_owned());
    }
    let label = if notes.is_empty() {
        s.name.clone()
    } else {
        format!("{} ({})", s.name, notes.join(", "))
    };
    clip(&label, MAX_LINE_WIDTH)
}

/// Computes `(badge_color, badge_text, tooltip_lines)` from the latest status snapshot.
#[must_use]
pub fn summary_badge(
    repos: Option<&[StatusWire]>,
    error: Option<&str>,
) -> (BadgeColor, String, Vec<String>) {
    let (None, Some(repos)) = (error, repos) else {
        let msg = format!("Unknown: {}", error.unwrap_or("checking…"));
        return (BadgeColor::Grey, "?".to_owned(), vec![msg]);
    };
    let waiting: Vec<&StatusWire> = repos.iter().filter(|r| needs_attention(r)).collect();
    let mut lines: Vec<String> = waiting
        .iter()
        .map(|repo| {
            let first = repo_lines(repo).into_iter().next().unwrap_or_default();
            format!("{}: {first}", repo.status.name)
        })
        .collect();
    if lines.is_empty() {
        lines.push(format!(
            "{} up to date",
            plural(repos.len(), "repository", Some("repositories"))
        ));
    }
    if waiting.iter().any(|r| r.status.rewritten) {
        return (BadgeColor::Red, "!".to_owned(), lines);
    }
    let pending = waiting.iter().filter(|r| r.pending).count();
    let has_problem = waiting.iter().any(|r| {
        r.status.error.is_some()
            || r.status.fetch.error.is_some()
            || r.status.push.error.is_some()
            || llm_problem(r)
    });
    if has_problem {
        let badge = if pending > 0 {
            pending.to_string()
        } else {
            "!".to_owned()
        };
        return (BadgeColor::Amber, badge, lines);
    }
    if pending > 0 {
        return (BadgeColor::Blue, pending.to_string(), lines);
    }
    (BadgeColor::Green, "✓".to_owned(), lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prechecks::PrecheckFinding;
    use crate::review_prompt::LlmFinding;
    use crate::status::{Commit, FetchState, Flag, LlmState, PushState, Status, Tag};

    fn blank_wire(name: &str) -> StatusWire {
        Status {
            path: format!("/tmp/{name}"),
            name: name.to_owned(),
            manual_apply: false,
            has_after_apply: false,
            rebase_held: false,
            t3_auto_pull: false,
            branch: Some("main".to_owned()),
            upstream: Some("origin/main".to_owned()),
            local: Some("aaa".to_owned()),
            remote: Some("abc".to_owned()),
            reviewed: Some("aaa".to_owned()),
            rewritten: false,
            incoming: Vec::new(),
            tags: Vec::new(),
            behind: 0,
            held: 0,
            dirty: false,
            fetch: FetchState::default(),
            push: PushState::default(),
            llm: LlmState::default(),
            error: None,
        }
        .to_wire()
    }

    #[test]
    fn summarize_flags_deduplicates_groups_by_reason_and_clips_width() {
        let mut wire = blank_wire("nvim");
        wire.status.incoming = vec![
            Commit {
                sha: "a".repeat(40),
                subject: "first".to_owned(),
                author: "Test".to_owned(),
                flags: vec![
                    Flag {
                        path: "Makefile".to_owned(),
                        reason: "build script".to_owned(),
                    },
                    Flag {
                        path: "Makefile".to_owned(),
                        reason: "loaded by every Neovim start".to_owned(),
                    },
                    Flag {
                        path: "init.lua".to_owned(),
                        reason: "loaded by every Neovim start".to_owned(),
                    },
                    Flag {
                        path: "tests/fixtures/dap-dotnet/KeybindingSmoke.csproj".to_owned(),
                        reason: "package manifest or lockfile".to_owned(),
                    },
                    Flag {
                        path: "tests/fixtures/dap-dotnet/KeybindingSmoke.csproj".to_owned(),
                        reason: "loaded by every Neovim start".to_owned(),
                    },
                ],
            },
            Commit {
                sha: "b".repeat(40),
                subject: "second".to_owned(),
                author: "Test".to_owned(),
                flags: vec![
                    Flag {
                        path: "init.lua".to_owned(),
                        reason: "loaded by every Neovim start".to_owned(),
                    },
                    Flag {
                        path: "lua/plugins/very-long-module-name.lua".to_owned(),
                        reason: "loaded by every Neovim start".to_owned(),
                    },
                ],
            },
        ];
        let lines = summarize_flags(&wire);
        assert_eq!(lines[0], "Flagged (4 files):");
        assert!(lines.iter().any(|l| l.contains("build script: Makefile")));
        assert!(lines.iter().any(|l| l.contains("KeybindingSmoke.csproj")));
        assert!(
            lines
                .iter()
                .any(|l| l.contains("loaded by every Neovim start: 4 files"))
        );
        let idx_build = lines
            .iter()
            .position(|l| l.contains("build script"))
            .unwrap();
        let idx_all = lines
            .iter()
            .position(|l| l.contains("loaded by every Neovim start"))
            .unwrap();
        assert!(idx_build < idx_all);
        for line in &lines {
            assert!(line.chars().count() <= MAX_LINE_WIDTH, "{line}");
        }
    }

    #[test]
    fn repo_detail_lines_caps_categories_tags_and_findings() {
        let mut wire = blank_wire("big");
        wire.status.behind = 1;
        wire.status.remote = Some("abc1234567".to_owned());
        wire.status.incoming = vec![Commit {
            sha: "a".repeat(40),
            subject: "many".to_owned(),
            author: "Test".to_owned(),
            flags: (0..9)
                .map(|i| Flag {
                    path: format!("file{i}"),
                    reason: format!("reason {i}"),
                })
                .collect(),
        }];
        wire.status.tags = (0..5)
            .map(|i| Tag {
                name: format!("v{i}"),
                commit: "b".repeat(40),
                on_upstream: true,
            })
            .collect();
        wire.status.reviewed = Some("r".to_owned());
        wire.status.llm = LlmState {
            old: Some("r".to_owned()),
            new: Some("abc1234567".to_owned()),
            verdict: Some("suspicious".to_owned()),
            findings: Some(
                (0..7)
                    .map(|i| LlmFinding {
                        commit: "a".to_owned(),
                        path: format!("dir/f{i}.py"),
                        concern: "x".repeat(90),
                    })
                    .collect(),
            ),
            prechecks: Some(vec![
                PrecheckFinding {
                    path: "p.py".to_owned(),
                    concern: "dup".to_owned(),
                },
                PrecheckFinding {
                    path: "p.py".to_owned(),
                    concern: "dup".to_owned(),
                },
            ]),
            ..LlmState::default()
        };
        let lines = repo_detail_lines(&wire);
        assert!(lines.iter().any(|l| l.contains("3 more categories")));
        assert!(lines.iter().any(|l| l.contains("2 more tags")));
        assert!(lines.iter().any(|l| l.contains("2 more findings")));
        assert_eq!(
            lines.iter().filter(|l| l.starts_with("Pre-check:")).count(),
            1
        );
        for line in &lines {
            assert!(line.chars().count() <= MAX_LINE_WIDTH, "{line}");
        }
    }

    #[test]
    fn overview_buckets_separates_waiting_local_ahead_and_clean() {
        let mut a = blank_wire("a-wait");
        a.pending = true;
        let mut b = blank_wire("b-local");
        b.status.held = 4;
        b.status.dirty = true;
        let c = blank_wire("c-clean");
        let d = blank_wire("d-clean");
        let repos = vec![a, b, c, d];
        let (summary, waiting, local_ahead, up_to_date) = overview_buckets(&repos);
        assert_eq!(summary, "1 waiting, 1 local ahead, 2 up to date");
        assert_eq!(
            waiting
                .iter()
                .map(|r| r.status.name.as_str())
                .collect::<Vec<_>>(),
            vec!["a-wait"]
        );
        assert_eq!(
            local_ahead
                .iter()
                .map(|r| r.status.name.as_str())
                .collect::<Vec<_>>(),
            vec!["b-local"]
        );
        assert_eq!(
            up_to_date
                .iter()
                .map(|r| r.status.name.as_str())
                .collect::<Vec<_>>(),
            vec!["c-clean", "d-clean"]
        );
        assert_eq!(
            compact_overview_label(local_ahead[0]),
            "b-local (4 local, dirty)"
        );
        assert_eq!(compact_overview_label(up_to_date[0]), "c-clean");
    }

    fn incoming_commit() -> Commit {
        Commit {
            sha: "bbb".to_owned(),
            subject: "s".to_owned(),
            author: "a".to_owned(),
            flags: vec![],
        }
    }

    #[test]
    fn llm_review_saved_disables_button_only_for_completed_current_range() {
        let mut wire = blank_wire("p");
        wire.pending = true;
        wire.status.incoming = vec![incoming_commit()];
        wire.status.reviewed = Some("aaa".to_owned());
        wire.status.remote = Some("bbb".to_owned());
        wire.status.llm = LlmState {
            state: Some("done".to_owned()),
            old: Some("aaa".to_owned()),
            new: Some("bbb".to_owned()),
            verdict: Some("suspicious".to_owned()),
            ..LlmState::default()
        };
        assert!(llm_review_saved(&wire));

        let mut moved = wire.clone();
        moved.status.remote = Some("ccc".to_owned());
        assert!(!llm_review_saved(&moved));

        let mut invalid = wire.clone();
        invalid.status.llm.verdict = Some("invalid".to_owned());
        assert!(!llm_review_saved(&invalid));

        let mut interrupted = wire;
        interrupted.status.llm.interrupted_pid = Some(true);
        assert!(!llm_review_saved(&interrupted));
    }

    #[test]
    fn llm_verdict_on_an_integrated_range_needs_no_attention() {
        let mut wire = blank_wire("p");
        wire.pending = true;
        wire.status.incoming = vec![incoming_commit()];
        wire.status.reviewed = Some("aaa".to_owned());
        wire.status.remote = Some("bbb".to_owned());
        wire.status.llm = LlmState {
            state: Some("done".to_owned()),
            old: Some("aaa".to_owned()),
            new: Some("bbb".to_owned()),
            verdict: Some("suspicious".to_owned()),
            ..LlmState::default()
        };
        assert!(needs_attention(&wire));
        assert!(
            repo_lines(&wire)
                .iter()
                .any(|l| l.starts_with("LLM review"))
        );

        let mut applied = wire;
        applied.pending = false;
        applied.status.incoming.clear();
        applied.status.reviewed = Some("bbb".to_owned());
        assert!(!needs_attention(&applied));
        assert_eq!(repo_lines(&applied), vec!["Up to date".to_owned()]);
    }

    #[test]
    fn tray_label_and_notification_escaping() {
        assert_eq!(
            dbus_menu_label("course_management: \u{202e}evil_file"),
            "course__management: \\u202eevil__file"
        );
        assert_eq!(
            escape_notification_body("<b>alert & check</b>\x1b[31m"),
            "&lt;b&gt;alert &amp; check&lt;/b&gt;\\u001b[31m"
        );
        assert_eq!(
            short(Some("日本語コミットハッシュテスト")),
            "日本語コミットハッシ"
        );
    }
}
