//! Unified gitignore-style glob matcher generating both Unison ignore rules and Restic excludes,
//! plus exact DFA-based overlap detection for `[[secret]]` rules via `regex-automata`.

use std::collections::{HashSet, VecDeque};
use std::fmt::Write as _;

use regex::Regex;
use regex_automata::Anchored;
use regex_automata::dfa::{Automaton, StartKind, dense};
use regex_automata::util::start;

use crate::error::SyncError;

/// Cache and platform-specific build outputs always excluded from sync and backups.
pub const DEFAULT_CACHE_EXCLUDES: &[&str] = &[
    "__pycache__/",
    ".venv/",
    ".mypy_cache/",
    ".pytest_cache/",
    ".ruff_cache/",
    ".hypothesis/",
    "node_modules/",
    "target/",
    "build/",
    "dist/",
    "cache/",
    "*.pyc",
    "*.pyo",
    "*.egg-info/",
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Literal(char),
    Star,
    AnyChar,
    CharClass {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Literal(String),
    Pattern(Vec<Token>),
    DoubleStar,
}

/// A parsed gitignore-style glob pattern relative to a synced folder root.
#[derive(Debug, Clone)]
pub struct GlobPattern {
    raw: String,
    anchored: bool,
    dir_only: bool,
    segments: Vec<Segment>,
    posix_ere: String,
    compiled: Regex,
}

impl PartialEq for GlobPattern {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
            && self.anchored == other.anchored
            && self.dir_only == other.dir_only
            && self.segments == other.segments
    }
}

impl Eq for GlobPattern {}

impl GlobPattern {
    /// Parses and validates a gitignore-style glob pattern relative to a folder root.
    pub fn parse(raw: &str) -> Result<Self, SyncError> {
        let invalid = |reason: &str| SyncError::InvalidGlob {
            pattern: raw.to_owned(),
            reason: reason.to_owned(),
        };

        if raw.trim().is_empty() {
            return Err(invalid("pattern must not be empty"));
        }
        if raw.chars().any(char::is_control) {
            return Err(invalid("pattern must not contain control characters"));
        }
        if raw.starts_with('!') {
            return Err(invalid("negated patterns ('!') are not supported"));
        }

        let (body, leading_slash) = match raw.strip_prefix('/') {
            Some(s) => (s, true),
            None => (raw, false),
        };
        let (body, dir_only) = match body.strip_suffix('/') {
            Some(s) => (s, true),
            None => (body, false),
        };
        if body.is_empty() {
            return Err(invalid("pattern has no path components"));
        }
        if body.contains("//") {
            return Err(invalid(
                "pattern must not contain empty path segments ('//')",
            ));
        }

        let anchored = leading_slash || body.contains('/');
        let mut segments = Vec::new();
        for part in body.split('/') {
            if part.is_empty() || part == "." || part == ".." {
                return Err(invalid(&format!("invalid path segment '{part}'")));
            }
            if part == "**" {
                if !matches!(segments.last(), Some(Segment::DoubleStar)) {
                    segments.push(Segment::DoubleStar);
                }
                continue;
            }
            if part.contains("**") {
                return Err(invalid(
                    "'**' is only allowed as a full path segment (e.g. 'a/**/b' or 'dir/**')",
                ));
            }
            let tokens = parse_segment_tokens(part, raw)?;
            if tokens.iter().all(|t| matches!(t, Token::Literal(_))) {
                let lit: String = tokens
                    .into_iter()
                    .filter_map(|t| match t {
                        Token::Literal(c) => Some(c),
                        _ => None,
                    })
                    .collect();
                segments.push(Segment::Literal(lit));
            } else {
                segments.push(Segment::Pattern(tokens));
            }
        }

        let posix_ere = build_posix_ere(anchored, dir_only, &segments);
        let compiled = Regex::new(&posix_ere)
            .map_err(|e| invalid(&format!("internal regex compilation failed: {e}")))?;

        Ok(Self {
            raw: raw.to_owned(),
            anchored,
            dir_only,
            segments,
            posix_ere,
            compiled,
        })
    }

    #[must_use]
    pub fn raw(&self) -> &str {
        &self.raw
    }

    #[must_use]
    pub const fn is_anchored(&self) -> bool {
        self.anchored
    }

    #[must_use]
    pub const fn is_dir_only(&self) -> bool {
        self.dir_only
    }

    /// Number of leading fixed (literal, non-wildcard) path components from the folder root.
    #[must_use]
    pub fn fixed_prefix_depth(&self) -> usize {
        if !self.anchored {
            return 0;
        }
        self.segments
            .iter()
            .take_while(|seg| matches!(seg, Segment::Literal(_)))
            .count()
    }

    #[must_use]
    pub fn posix_ere(&self) -> &str {
        &self.posix_ere
    }

    /// Matches a normalized folder-relative path (no leading `/`).
    #[must_use]
    pub fn matches(&self, rel_path: &str) -> bool {
        let normalized = rel_path
            .strip_prefix("./")
            .unwrap_or(rel_path)
            .trim_end_matches('/');
        !normalized.is_empty() && !normalized.starts_with('/') && self.compiled.is_match(normalized)
    }

    /// Emits a Unison `-ignore` path specification (`Regex <POSIX ERE>`).
    #[must_use]
    pub fn to_unison_ignore(&self) -> String {
        format!("Regex {}", self.posix_ere)
    }

    /// Emits a Restic `--exclude` pattern derived from the same parsed glob AST.
    #[must_use]
    pub fn to_restic_exclude(&self, folder_prefix: Option<&str>) -> String {
        let body = render_restic_segments(&self.segments, self.dir_only);
        match folder_prefix
            .map(|p| p.trim_end_matches('/'))
            .filter(|p| !p.is_empty())
        {
            Some(prefix) if self.anchored => format!("{prefix}/{body}"),
            Some(prefix) => format!("{prefix}/**/{body}"),
            None if self.anchored => format!("/{body}"),
            None => body,
        }
    }

    /// Returns a concrete witness path matched by both `self` and `other`, or `None` if their
    /// languages are disjoint. Uses `regex-automata` DFA product search over exact byte classes.
    #[must_use]
    pub fn find_overlap_witness(&self, other: &Self) -> Option<String> {
        let dfa_a = build_dfa(&self.posix_ere)?;
        let dfa_b = build_dfa(&other.posix_ere)?;
        dfa_intersection_witness(&dfa_a, &dfa_b)
    }
}

/// Collection of compiled globs that evaluates paths and emits Unison and Restic rules together.
#[derive(Debug, Clone, Default)]
pub struct GlobSet {
    patterns: Vec<GlobPattern>,
}

impl GlobSet {
    pub fn from_raw<'a>(patterns: impl IntoIterator<Item = &'a str>) -> Result<Self, SyncError> {
        let parsed = patterns
            .into_iter()
            .map(GlobPattern::parse)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self { patterns: parsed })
    }

    #[must_use]
    pub fn from_patterns(patterns: Vec<GlobPattern>) -> Self {
        Self { patterns }
    }

    #[must_use]
    pub fn patterns(&self) -> &[GlobPattern] {
        &self.patterns
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    #[must_use]
    pub fn matches(&self, rel_path: &str) -> bool {
        self.patterns.iter().any(|p| p.matches(rel_path))
    }

    #[must_use]
    pub fn unison_ignores(&self) -> Vec<String> {
        dedup_in_order(self.patterns.iter().map(GlobPattern::to_unison_ignore))
    }

    #[must_use]
    pub fn restic_excludes(&self, folder_prefix: Option<&str>) -> Vec<String> {
        dedup_in_order(
            self.patterns
                .iter()
                .map(|p| p.to_restic_exclude(folder_prefix)),
        )
    }
}

fn dedup_in_order(iter: impl Iterator<Item = String>) -> Vec<String> {
    let mut seen = HashSet::new();
    iter.filter(|s| seen.insert(s.clone())).collect()
}

/// Returns the default cache-exclude `GlobPattern`s.
#[must_use]
pub fn default_cache_excludes() -> Vec<GlobPattern> {
    DEFAULT_CACHE_EXCLUDES
        .iter()
        .map(|p| GlobPattern::parse(p).expect("built-in cache exclude must be valid"))
        .collect()
}

fn build_dfa(pattern: &str) -> Option<dense::DFA<Vec<u32>>> {
    dense::Builder::new()
        .configure(dense::Config::new().start_kind(StartKind::Anchored))
        .build(pattern)
        .ok()
}

fn dfa_intersection_witness(
    dfa_a: &dense::DFA<Vec<u32>>,
    dfa_b: &dense::DFA<Vec<u32>>,
) -> Option<String> {
    const MAX_STATES: usize = 20_000;

    // Pick one representative byte for each distinct (class_a, class_b) equivalence pair,
    // preferring readable path characters first so witnesses are clean.
    let mut seen_pairs = HashSet::new();
    let mut alphabet = Vec::new();
    let candidates = (b'a'..=b'z')
        .chain(b'0'..=b'9')
        .chain([b'/', b'.', b'_', b'-'])
        .chain(0x20u8..=0x7eu8)
        .chain(0x80u8..=0xffu8);
    for b in candidates {
        let pair = (dfa_a.byte_classes().get(b), dfa_b.byte_classes().get(b));
        if seen_pairs.insert(pair) {
            alphabet.push(b);
        }
    }

    let start_cfg = start::Config::new().anchored(Anchored::Yes);
    let start_a = dfa_a.start_state(&start_cfg).ok()?;
    let start_b = dfa_b.start_state(&start_cfg).ok()?;

    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert((start_a, start_b));
    queue.push_back(((start_a, start_b), Vec::<u8>::new()));

    while let Some(((sa, sb), word)) = queue.pop_front() {
        if !word.is_empty()
            && word[0] != b'/'
            && *word.last().unwrap_or(&0) != b'/'
            && !word.windows(2).any(|w| w == b"//")
            && dfa_a.is_match_state(dfa_a.next_eoi_state(sa))
            && dfa_b.is_match_state(dfa_b.next_eoi_state(sb))
            && let Ok(text) = String::from_utf8(word.clone())
        {
            return Some(text);
        }
        if visited.len() >= MAX_STATES {
            break;
        }
        for &byte in &alphabet {
            if byte == b'/' && (word.is_empty() || word.last() == Some(&b'/')) {
                continue;
            }
            let na = dfa_a.next_state(sa, byte);
            if dfa_a.is_dead_state(na) {
                continue;
            }
            let nb = dfa_b.next_state(sb, byte);
            if dfa_b.is_dead_state(nb) {
                continue;
            }
            if visited.insert((na, nb)) {
                let mut next = word.clone();
                next.push(byte);
                queue.push_back(((na, nb), next));
            }
        }
    }
    None
}

fn parse_segment_tokens(part: &str, raw: &str) -> Result<Vec<Token>, SyncError> {
    let invalid = |reason: &str| SyncError::InvalidGlob {
        pattern: raw.to_owned(),
        reason: reason.to_owned(),
    };
    let chars: Vec<char> = part.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                if !matches!(tokens.last(), Some(Token::Star)) {
                    tokens.push(Token::Star);
                }
                i += 1;
            }
            '?' => {
                tokens.push(Token::AnyChar);
                i += 1;
            }
            '\\' => {
                let Some(&escaped) = chars.get(i + 1) else {
                    return Err(invalid("dangling backslash escape"));
                };
                tokens.push(Token::Literal(escaped));
                i += 2;
            }
            '[' => {
                let (token, next_i) = parse_char_class(&chars, i, raw)?;
                tokens.push(token);
                i = next_i;
            }
            ch => {
                tokens.push(Token::Literal(ch));
                i += 1;
            }
        }
    }
    Ok(tokens)
}

fn parse_char_class(chars: &[char], start: usize, raw: &str) -> Result<(Token, usize), SyncError> {
    let invalid = |reason: &str| SyncError::InvalidGlob {
        pattern: raw.to_owned(),
        reason: reason.to_owned(),
    };
    let mut i = start + 1;
    let negated = matches!(chars.get(i), Some('!' | '^'));
    if negated {
        i += 1;
    }
    let class_start = i;
    if chars.get(i) == Some(&']') {
        i += 1;
    }
    while i < chars.len() && chars[i] != ']' {
        i += 1;
    }
    if i >= chars.len() || i == class_start {
        return Err(invalid("unclosed or empty character class '['"));
    }
    let body = &chars[class_start..i];
    let mut ranges = Vec::new();
    let mut j = 0;
    while j < body.len() {
        if j + 2 < body.len() && body[j + 1] == '-' {
            if body[j] > body[j + 2] {
                return Err(invalid(&format!(
                    "reversed character range '{}-{}'",
                    body[j],
                    body[j + 2]
                )));
            }
            ranges.push((body[j], body[j + 2]));
            j += 3;
        } else {
            ranges.push((body[j], body[j]));
            j += 1;
        }
    }
    Ok((Token::CharClass { negated, ranges }, i + 1))
}

fn push_ere_escaped(out: &mut String, ch: char) {
    if matches!(
        ch,
        '.' | '+' | '*' | '?' | '^' | '$' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '\\'
    ) {
        out.push('\\');
    }
    out.push(ch);
}

fn push_class_char(out: &mut String, ch: char) {
    if matches!(ch, '\\' | ']' | '-' | '^') {
        out.push('\\');
    }
    out.push(ch);
}

fn push_class_range(out: &mut String, lo: char, hi: char) {
    push_class_char(out, lo);
    if lo != hi {
        out.push('-');
        push_class_char(out, hi);
    }
}

fn push_segment_ere(out: &mut String, seg: &Segment) {
    match seg {
        Segment::Literal(lit) => lit.chars().for_each(|c| push_ere_escaped(out, c)),
        Segment::Pattern(tokens) => {
            for tok in tokens {
                match tok {
                    Token::Literal(ch) => push_ere_escaped(out, *ch),
                    Token::Star => out.push_str("[^/]*"),
                    Token::AnyChar => out.push_str("[^/]"),
                    Token::CharClass { negated, ranges } => {
                        out.push('[');
                        if *negated {
                            out.push_str("^/");
                        }
                        for &(lo, hi) in ranges {
                            if !*negated && lo <= '/' && '/' <= hi {
                                if lo < '/' {
                                    push_class_range(out, lo, char::from(b'/' - 1));
                                }
                                if hi > '/' {
                                    push_class_range(out, char::from(b'/' + 1), hi);
                                }
                            } else {
                                push_class_range(out, lo, hi);
                            }
                        }
                        out.push(']');
                    }
                }
            }
        }
        Segment::DoubleStar => unreachable!(),
    }
}

fn build_posix_ere(anchored: bool, dir_only: bool, segments: &[Segment]) -> String {
    let mut out = String::from(if anchored { "^" } else { "^(.+/)?" });
    let len = segments.len();
    for (idx, seg) in segments.iter().enumerate() {
        match seg {
            Segment::DoubleStar if len == 1 => out.push_str(".+"),
            Segment::DoubleStar if idx == 0 => out.push_str("(.+/)?"),
            Segment::DoubleStar if idx + 1 == len => out.push_str("/.+"),
            Segment::DoubleStar => out.push_str("/(.+/)?"),
            other => {
                if idx > 0 && !matches!(segments[idx - 1], Segment::DoubleStar) {
                    out.push('/');
                }
                push_segment_ere(&mut out, other);
            }
        }
    }
    if dir_only {
        out.push_str("(/.*)?");
    }
    out.push('$');
    out
}

fn render_restic_segments(segments: &[Segment], dir_only: bool) -> String {
    let mut out = String::new();
    for (idx, seg) in segments.iter().enumerate() {
        if idx > 0 {
            out.push('/');
        }
        match seg {
            Segment::DoubleStar => out.push_str("**"),
            Segment::Literal(lit) => {
                for ch in lit.chars() {
                    if matches!(ch, '*' | '?' | '[' | '\\') {
                        out.push('\\');
                    }
                    out.push(ch);
                }
            }
            Segment::Pattern(tokens) => {
                for tok in tokens {
                    match tok {
                        Token::Literal(ch) => {
                            if matches!(ch, '*' | '?' | '[' | '\\') {
                                out.push('\\');
                            }
                            out.push(*ch);
                        }
                        Token::Star => out.push('*'),
                        Token::AnyChar => out.push('?'),
                        Token::CharClass { negated, ranges } => {
                            out.push('[');
                            if *negated {
                                out.push('^');
                            }
                            for &(lo, hi) in ranges {
                                if lo == hi {
                                    push_class_char(&mut out, lo);
                                } else {
                                    let _ = write!(&mut out, "{lo}-{hi}");
                                }
                            }
                            out.push(']');
                        }
                    }
                }
            }
        }
    }
    if dir_only {
        out.push('/');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_matches_and_emits_unison_and_restic_rules() {
        let set = GlobSet::from_raw(["locks/", "*.lock", "auth/microsoft/**", "private/**/*.db"])
            .unwrap();
        assert_eq!(
            set.unison_ignores(),
            vec![
                "Regex ^(.+/)?locks(/.*)?$",
                "Regex ^(.+/)?[^/]*\\.lock$",
                "Regex ^auth/microsoft/.+$",
                "Regex ^private/(.+/)?[^/]*\\.db$",
            ]
        );
        assert_eq!(
            set.restic_excludes(Some("ScheduleLib")),
            vec![
                "ScheduleLib/**/locks/",
                "ScheduleLib/**/*.lock",
                "ScheduleLib/auth/microsoft/**",
                "ScheduleLib/private/**/*.db",
            ]
        );
        assert!(set.matches("sub/app.lock"));
        assert!(set.matches("locks/foldersync.lock"));
        assert!(set.matches("auth/microsoft/token.json"));
        assert!(set.matches("private/a/b/app.db"));
        assert!(!set.matches("auth/microsoft2/token.json"));
    }

    #[test]
    fn rejects_invalid_globs() {
        for bad in ["", "  ", "!neg", "../x", "a/../b", "a//b", "a[x", "a**b"] {
            assert!(GlobPattern::parse(bad).is_err(), "expected error for {bad}");
        }
    }

    #[test]
    fn dfa_overlap_detection_finds_witnesses_and_disjoint_pairs() {
        let a = GlobPattern::parse("auth/*.json").unwrap();
        let b = GlobPattern::parse("auth/token.*").unwrap();
        let w = a.find_overlap_witness(&b).expect("should overlap");
        assert!(a.matches(&w) && b.matches(&w), "bad witness: {w}");

        let ms = GlobPattern::parse("auth/microsoft/**").unwrap();
        let gg = GlobPattern::parse("auth/google/**").unwrap();
        assert!(ms.find_overlap_witness(&gg).is_none());

        let pem = GlobPattern::parse("*.pem").unwrap();
        let key = GlobPattern::parse("*.key").unwrap();
        assert!(pem.find_overlap_witness(&key).is_none());

        let sec = GlobPattern::parse("secret*").unwrap();
        let w2 = pem.find_overlap_witness(&sec).expect("secret.pem overlaps");
        assert!(pem.matches(&w2) && sec.matches(&w2), "bad witness: {w2}");

        let dir = GlobPattern::parse("auth/microsoft/").unwrap();
        let w3 = dir.find_overlap_witness(&ms).expect("dir and /** overlap");
        assert!(dir.matches(&w3) && ms.matches(&w3), "bad witness: {w3}");
    }

    #[test]
    fn default_cache_excludes_cover_expected_paths() {
        let set = GlobSet::from_patterns(default_cache_excludes());
        for p in [
            "__pycache__/mod.pyc",
            "app/.venv/bin/python",
            ".mypy_cache/a",
            ".pytest_cache/x",
            ".ruff_cache/x",
            ".hypothesis/x",
            "web/node_modules/pkg/index.js",
            "target/debug/app",
            "cache/http.bin",
        ] {
            assert!(set.matches(p), "expected cache exclude to match {p}");
        }
        assert!(!set.matches("src/main.rs"));
    }
}
