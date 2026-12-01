//! What a person can do about a repository, shared by the tray menu and the phone panel's
//! entities (`fetch-guard status --entities`, docs/olivetin.md).

use serde::Serialize;

use crate::status::StatusWire;
use crate::tray::format::{llm_review_saved, needs_attention, repo_detail_lines, repo_lines};

/// The LLM review's state for the current incoming range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LlmReview {
    Running,
    Saved(String),
    Available,
    Unavailable,
}

impl LlmReview {
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Running => "Review with LLM (running…)".to_owned(),
            Self::Saved(verdict) => format!("Review with LLM (saved: {verdict})"),
            Self::Available | Self::Unavailable => "Review with LLM".to_owned(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RepoActions {
    pub review_diff: bool,
    pub apply: bool,
    pub apply_label: &'static str,
    /// Marks the upstream reviewed without merging, labelled for why it is offered.
    pub trust: Option<&'static str>,
    pub push: bool,
    pub llm: LlmReview,
}

#[must_use]
pub fn repo_actions(repo: &StatusWire) -> RepoActions {
    let s = &repo.status;
    let healthy = s.error.is_none();
    let has_remote = s.remote.as_deref().is_some_and(|r| !r.is_empty());

    let trust = if !healthy || !has_remote {
        None
    } else if s.rewritten {
        Some("Trust after the rewrite…")
    } else if s.held > 0 && s.behind > 0 {
        Some("Mark reviewed (integrate by hand)…")
    } else if !s.tags.is_empty() && !repo.can_apply {
        Some("Mark tags reviewed…")
    } else {
        None
    };

    let llm = if s.llm.state.as_deref() == Some("running") {
        LlmReview::Running
    } else if llm_review_saved(repo) {
        LlmReview::Saved(s.llm.verdict.clone().unwrap_or_default())
    } else if healthy && !s.incoming.is_empty() && !s.rewritten {
        LlmReview::Available
    } else {
        LlmReview::Unavailable
    };

    RepoActions {
        review_diff: healthy && (repo.pending || s.behind > 0),
        apply: repo.can_apply,
        apply_label: if s.has_after_apply {
            "Apply and switch…"
        } else {
            "Apply…"
        },
        trust,
        push: can_push(repo),
        llm,
    }
}

/// Local commits that a fast-forward push would publish.
#[must_use]
pub fn can_push(repo: &StatusWire) -> bool {
    let s = &repo.status;
    s.error.is_none() && !s.rewritten && !repo.pending && s.held > 0 && s.behind == 0
}

/// One repository as an `OliveTin` entity: its state as HTML and which actions apply.
#[derive(Debug, Serialize)]
pub struct Entity {
    pub name: String,
    pub path: String,
    pub remote: String,
    /// Escaped status lines joined with `<br>`, for a dashboard display.
    pub summary: String,
    pub review_diff: bool,
    pub apply: bool,
    pub apply_label: &'static str,
    pub trust: bool,
    pub trust_label: &'static str,
    pub push: bool,
    pub llm: bool,
    pub llm_label: String,
}

/// The repositories the tray lists by name: those waiting and those with local commits.
#[must_use]
pub fn entities(repos: &[StatusWire]) -> Vec<Entity> {
    repos
        .iter()
        .filter(|repo| needs_attention(repo) || repo.status.held > 0)
        .map(|repo| {
            let actions = repo_actions(repo);
            let mut lines = repo_lines(repo).into_iter().take(1).collect::<Vec<_>>();
            lines.extend(repo_detail_lines(repo));
            Entity {
                name: repo.status.name.clone(),
                path: repo.status.path.clone(),
                remote: repo.status.remote.clone().unwrap_or_default(),
                summary: lines
                    .iter()
                    .map(|l| escape_html(l))
                    .collect::<Vec<_>>()
                    .join("<br>"),
                review_diff: actions.review_diff,
                apply: actions.apply,
                apply_label: actions.apply_label,
                trust: actions.trust.is_some(),
                trust_label: actions.trust.unwrap_or(""),
                push: actions.push,
                llm: actions.llm == LlmReview::Available,
                llm_label: actions.llm.label(),
            }
        })
        .collect()
}

/// Makes untrusted text inert in the panel's HTML: control and bidi characters become visible
/// escapes, then markup characters become entities.
fn escape_html(text: &str) -> String {
    let clean = review_view::sanitize_line(text, false);
    let mut out = String::with_capacity(clean.len());
    for c in clean.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::escape_html;

    #[test]
    fn escapes_markup() {
        assert_eq!(
            escape_html(r#"<a href="x">&'"#),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;"
        );
    }

    #[test]
    fn neutralizes_control_and_bidi_characters() {
        let escaped = escape_html("a\u{202e}b\u{1b}[31mc");
        assert!(!escaped.contains(['\u{202e}', '\u{1b}']), "{escaped}");
    }
}
