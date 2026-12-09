//! Unified gitignore-style glob matcher generating both Unison ignore rules and Restic excludes,
//! plus exact DFA-based overlap detection for `[[secret]]` rules via `regex-automata`.

use std::collections::{HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};

use regex::Regex;
use regex_automata::Anchored;
use regex_automata::dfa::{Automaton, StartKind, dense};
use regex_automata::util::start;

use crate::error::SyncError;

/// Cache, VCS metadata, and platform-specific build outputs always excluded from sync and backups.
pub const DEFAULT_CACHE_EXCLUDES: &[&str] = &[
    ".git/",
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

/// Result of checking whether two equal-depth secret patterns have an unresolved overlap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverlapCheck {
    /// Proven disjoint (or every overlap is superseded by a strictly deeper rule).
    Disjoint,
    /// Concrete witness path where the two patterns tie.
    Witness(String),
    /// Search state budget exceeded; caller must reject rather than assume disjoint.
    BudgetExceeded,
}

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
    rust_regex: String,
    unison_regex_bytes: Vec<u8>,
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

        let rust_regex = build_rust_regex(anchored, dir_only, &segments);
        let unison_regex_bytes = build_unison_regex_bytes(anchored, dir_only, &segments);
        let compiled = Regex::new(&rust_regex)
            .map_err(|e| invalid(&format!("internal regex compilation failed: {e}")))?;

        Ok(Self {
            raw: raw.to_owned(),
            anchored,
            dir_only,
            segments,
            rust_regex,
            unison_regex_bytes,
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
        &self.rust_regex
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

    /// Emits a lossy UTF-8 Unison `-ignore` representation for human display only.
    ///
    /// Byte-oriented rules for `?` and negated ASCII classes are not valid UTF-8, so this string
    /// must never be passed to Unison or emitted as a reusable rule. Use
    /// [`Self::to_unison_ignore_os`] for the exact argument.
    #[must_use]
    pub fn to_unison_ignore(&self) -> String {
        format!(
            "Regex {}",
            String::from_utf8_lossy(&self.unison_regex_bytes)
        )
    }

    /// Emits the exact byte-level Unison `-ignore` argument preserving single-character UTF-8
    /// semantics for `?` and negated ASCII classes in Unison's byte-oriented `Rx` engine.
    #[must_use]
    pub fn to_unison_ignore_os(&self) -> OsString {
        let mut bytes = b"Regex ".to_vec();
        bytes.extend_from_slice(&self.unison_regex_bytes);
        OsString::from_vec(bytes)
    }

    /// Emits a Restic `--exclude` pattern derived from the same parsed glob AST, escaping any
    /// glob metacharacters in `folder_prefix`.
    ///
    /// A trailing `/` is dropped: sync matches `foo/` against a file named `foo` too, while
    /// Restic's `foo/` would only exclude directories, so a file covered by a `dir_only` secret
    /// rule would still be backed up. Without the slash Restic excludes at least as much as sync.
    #[must_use]
    pub fn to_restic_exclude(&self, folder_prefix: Option<&str>) -> String {
        let body = render_restic_segments(&self.segments);
        match folder_prefix
            .map(|p| p.trim_end_matches('/'))
            .filter(|p| !p.is_empty())
        {
            Some(prefix) => {
                let escaped_prefix = escape_restic_literal(prefix);
                if self.anchored {
                    format!("{escaped_prefix}/{body}")
                } else {
                    format!("{escaped_prefix}/**/{body}")
                }
            }
            None if self.anchored => format!("/{body}"),
            None => body,
        }
    }

    /// Checks whether `self` and `other` share a path NOT matched by any pattern in `superseded_by`.
    #[must_use]
    pub fn check_unresolved_overlap(&self, other: &Self, superseded_by: &[&Self]) -> OverlapCheck {
        let Some(dfa_a) = build_dfa(&self.rust_regex) else {
            return OverlapCheck::BudgetExceeded;
        };
        let Some(dfa_b) = build_dfa(&other.rust_regex) else {
            return OverlapCheck::BudgetExceeded;
        };
        let deeper_dfa = if superseded_by.is_empty() {
            None
        } else {
            let union = superseded_by
                .iter()
                .map(|p| format!("({})", p.rust_regex))
                .collect::<Vec<_>>()
                .join("|");
            match build_dfa(&union) {
                Some(d) => Some(d),
                None => return OverlapCheck::BudgetExceeded,
            }
        };
        dfa_intersection_witness(&dfa_a, &dfa_b, deeper_dfa.as_ref())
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
    pub fn unison_ignores_os(&self) -> Vec<OsString> {
        let mut seen = HashSet::new();
        self.patterns
            .iter()
            .map(GlobPattern::to_unison_ignore_os)
            .filter(|s| seen.insert(s.as_bytes().to_vec()))
            .collect()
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
    deeper: Option<&dense::DFA<Vec<u32>>>,
) -> OverlapCheck {
    const MAX_STATES: usize = 30_000;

    let mut seen_classes = HashSet::new();
    let mut alphabet = Vec::new();
    let candidates = (b'a'..=b'z')
        .chain(b'0'..=b'9')
        .chain(b"/._-".iter().copied())
        .chain(0x20u8..=0x7eu8)
        .chain(0x80u8..=0xffu8);
    for b in candidates {
        let key = (
            dfa_a.byte_classes().get(b),
            dfa_b.byte_classes().get(b),
            deeper.map(|d| d.byte_classes().get(b)),
        );
        if seen_classes.insert(key) {
            alphabet.push(b);
        }
    }

    let start_cfg = start::Config::new().anchored(Anchored::Yes);
    let (Ok(start_a), Ok(start_b)) = (dfa_a.start_state(&start_cfg), dfa_b.start_state(&start_cfg))
    else {
        return OverlapCheck::BudgetExceeded;
    };
    let start_d = match deeper {
        Some(d) => match d.start_state(&start_cfg) {
            Ok(s) => Some(s),
            Err(_) => return OverlapCheck::BudgetExceeded,
        },
        None => None,
    };

    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert((start_a, start_b, start_d, false));
    queue.push_back(((start_a, start_b, start_d), Vec::<u8>::new()));

    while let Some(((sa, sb, sd), word)) = queue.pop_front() {
        let superseded = match (deeper, sd) {
            (Some(d), Some(s)) => !d.is_dead_state(s) && d.is_match_state(d.next_eoi_state(s)),
            _ => false,
        };
        if !superseded
            && !word.is_empty()
            && word[0] != b'/'
            && *word.last().unwrap_or(&0) != b'/'
            && !word.windows(2).any(|w| w == b"//")
            && dfa_a.is_match_state(dfa_a.next_eoi_state(sa))
            && dfa_b.is_match_state(dfa_b.next_eoi_state(sb))
            && let Ok(text) = String::from_utf8(word.clone())
        {
            return OverlapCheck::Witness(text);
        }
        if visited.len() >= MAX_STATES {
            return OverlapCheck::BudgetExceeded;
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
            let nd = match (deeper, sd) {
                (Some(d), Some(s)) if !d.is_dead_state(s) => Some(d.next_state(s, byte)),
                (_, other) => other,
            };
            if visited.insert((na, nb, nd, byte == b'/')) {
                let mut next = word.clone();
                next.push(byte);
                queue.push_back(((na, nb, nd), next));
            }
        }
    }
    OverlapCheck::Disjoint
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
    if body.iter().any(|c| !c.is_ascii()) {
        return Err(invalid(
            "non-ASCII characters inside '[...]' are not supported (Unison character classes are byte-oriented)",
        ));
    }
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

fn push_rust_escaped(out: &mut String, ch: char) {
    if matches!(
        ch,
        '.' | '+' | '*' | '?' | '^' | '$' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '\\'
    ) {
        out.push('\\');
    }
    out.push(ch);
}

fn push_class_char(out: &mut String, ch: char) {
    // Rust `regex` treats `&&`, `~~`, `--`, and `[` as character-class set operators inside `[...]`.
    if matches!(ch, '\\' | ']' | '[' | '-' | '^' | '&' | '~') {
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

fn push_restic_class_char(out: &mut String, ch: char) {
    if matches!(ch, '\\' | ']' | '-' | '^') {
        out.push('\\');
    }
    out.push(ch);
}

fn push_restic_class_range(out: &mut String, lo: char, hi: char) {
    push_restic_class_char(out, lo);
    if lo != hi {
        out.push('-');
        push_restic_class_char(out, hi);
    }
}

fn push_rust_segment(out: &mut String, seg: &Segment) {
    match seg {
        Segment::Literal(lit) => lit.chars().for_each(|c| push_rust_escaped(out, c)),
        Segment::Pattern(tokens) => {
            for tok in tokens {
                match tok {
                    Token::Literal(ch) => push_rust_escaped(out, *ch),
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

fn build_rust_regex(anchored: bool, dir_only: bool, segments: &[Segment]) -> String {
    let mut out = String::from(if anchored { "(?s)^" } else { "(?s)^(.+/)?" });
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
                push_rust_segment(&mut out, other);
            }
        }
    }
    if dir_only {
        out.push_str("(/.*)?");
    }
    out.push('$');
    out
}

/// Multi-byte UTF-8 scalar matcher for Unison's byte-oriented `Rx` engine (2-, 3-, and 4-byte
/// UTF-8 sequences).
const UNISON_UTF8_MULTIBYTE: &[u8] =
    b"[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf][\x80-\xbf]|[\xf0-\xf4][\x80-\xbf][\x80-\xbf][\x80-\xbf]";

/// Escapes a literal character for Unison's `Rx` engine (which rejects `\]` and `\}` outside
/// character classes).
fn push_unison_literal(out: &mut Vec<u8>, ch: char) {
    // Unison's Rx metacharacters outside `[...]`: . + * ? ^ $ ( ) [ | \ `{` (repetition).
    // `]` and `}` are literal in Rx and MUST NOT be backslash-escaped. An unescaped `{` only
    // stays literal when it is not followed by digits, so escape it to keep that guarantee.
    if matches!(
        ch,
        '.' | '+' | '*' | '?' | '^' | '$' | '(' | ')' | '[' | '|' | '\\' | '{'
    ) {
        out.push(b'\\');
    }
    let mut buf = [0u8; 4];
    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
}

/// Emits an ASCII character class in Unison's OCaml `Rx` syntax (POSIX bracket rules: NO backslash
/// escapes inside `[...]`; literal `]` goes first, literal `-` goes last, and literal `^` never
/// goes first in a positive class).
fn push_unison_char_class(out: &mut Vec<u8>, negated: bool, ranges: &[(char, char)]) {
    let mut set = [false; 128];
    for &(lo, hi) in ranges {
        for b in (lo as u8)..=(hi as u8) {
            set[usize::from(b)] = true;
        }
    }

    if negated {
        // Negated ASCII class excludes `/`, all bytes in `set`, and 0x80..=0xff (handled via
        // the explicit UTF-8 multi-byte branch).
        set[usize::from(b'/')] = true;
        out.extend_from_slice(b"([^");
        if set[usize::from(b']')] {
            out.push(b']');
        }
        emit_ascii_runs(out, &set, false);
        out.extend_from_slice(b"\x80-\xff");
        if set[usize::from(b'-')] {
            out.push(b'-');
        }
        out.extend_from_slice(b"]|");
        out.extend_from_slice(UNISON_UTF8_MULTIBYTE);
        out.push(b')');
        return;
    }

    // Positive class never matches `/`.
    set[usize::from(b'/')] = false;
    let count = set.iter().filter(|&&v| v).count();
    if count == 0 {
        // Unmatchable empty class (e.g. `[/]`): match nothing without invalid `[]`.
        out.extend_from_slice(b"[^\x00-\xff]");
        return;
    }
    if count == 1 {
        let b = set.iter().position(|&v| v).expect("count == 1") as u8;
        push_unison_literal(out, char::from(b));
        return;
    }

    let has_rbracket = set[usize::from(b']')];
    let has_dash = set[usize::from(b'-')];
    let has_caret = set[usize::from(b'^')];

    // Special case: positive class containing ONLY `^` and `-` -> `[-^]` (leading `-` is literal
    // and second `^` is literal in POSIX bracket expressions).
    if count == 2 && has_caret && has_dash {
        out.extend_from_slice(b"[-^]");
        return;
    }

    out.push(b'[');
    if has_rbracket {
        out.push(b']');
    }
    emit_ascii_runs(out, &set, true);
    if has_caret {
        out.push(b'^');
    }
    if has_dash {
        out.push(b'-');
    }
    out.push(b']');
}

/// Emits contiguous runs of ASCII bytes in `set`, skipping `]` and `-` (and `^` when
/// `defer_caret` is true so `^` is never emitted first in a positive class).
fn emit_ascii_runs(out: &mut Vec<u8>, set: &[bool; 128], defer_caret: bool) {
    let mut b: usize = 0;
    while b < 128 {
        let byte = b as u8;
        if !set[b] || byte == b']' || byte == b'-' || (defer_caret && byte == b'^') {
            b += 1;
            continue;
        }
        let start = b;
        while b < 128 {
            let cur = b as u8;
            if !set[b] || cur == b']' || cur == b'-' || (defer_caret && cur == b'^') {
                break;
            }
            b += 1;
        }
        let end = b - 1;
        if end.saturating_sub(start) >= 2 {
            out.push(start as u8);
            out.push(b'-');
            out.push(end as u8);
        } else {
            for idx in start..=end {
                out.push(idx as u8);
            }
        }
    }
}

fn push_unison_segment(out: &mut Vec<u8>, seg: &Segment) {
    match seg {
        Segment::Literal(lit) => lit.chars().for_each(|c| push_unison_literal(out, c)),
        Segment::Pattern(tokens) => {
            for tok in tokens {
                match tok {
                    Token::Literal(ch) => push_unison_literal(out, *ch),
                    Token::Star => out.extend_from_slice(b"[^/]*"),
                    Token::AnyChar => {
                        out.extend_from_slice(b"([^/\x80-\xff]|");
                        out.extend_from_slice(UNISON_UTF8_MULTIBYTE);
                        out.push(b')');
                    }
                    Token::CharClass { negated, ranges } => {
                        push_unison_char_class(out, *negated, ranges);
                    }
                }
            }
        }
        Segment::DoubleStar => unreachable!(),
    }
}

fn build_unison_regex_bytes(anchored: bool, dir_only: bool, segments: &[Segment]) -> Vec<u8> {
    let mut out = if anchored {
        b"^".to_vec()
    } else {
        b"^(.+/)?".to_vec()
    };
    let len = segments.len();
    for (idx, seg) in segments.iter().enumerate() {
        match seg {
            Segment::DoubleStar if len == 1 => out.extend_from_slice(b".+"),
            Segment::DoubleStar if idx == 0 => out.extend_from_slice(b"(.+/)?"),
            Segment::DoubleStar if idx + 1 == len => out.extend_from_slice(b"/.+"),
            Segment::DoubleStar => out.extend_from_slice(b"/(.+/)?"),
            other => {
                if idx > 0 && !matches!(segments[idx - 1], Segment::DoubleStar) {
                    out.push(b'/');
                }
                push_unison_segment(&mut out, other);
            }
        }
    }
    if dir_only {
        out.extend_from_slice(b"(/.*)?");
    }
    out.push(b'$');
    out
}

fn escape_restic_literal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if matches!(ch, '*' | '?' | '[' | '\\') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn render_restic_segments(segments: &[Segment]) -> String {
    let mut out = String::new();
    for (idx, seg) in segments.iter().enumerate() {
        if idx > 0 {
            out.push('/');
        }
        match seg {
            Segment::DoubleStar => out.push_str("**"),
            Segment::Literal(lit) => out.push_str(&escape_restic_literal(lit)),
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
                                push_restic_class_range(&mut out, lo, hi);
                            }
                            out.push(']');
                        }
                    }
                }
            }
        }
    }
    out
}

/// Convenience helper for passing `OsString` slices cleanly.
#[must_use]
pub fn as_os_str_slice(items: &[OsString]) -> Vec<&OsStr> {
    items.iter().map(OsString::as_os_str).collect()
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
            set.restic_excludes(Some("/home/me/Notes[old]")),
            vec![
                "/home/me/Notes\\[old]/**/locks",
                "/home/me/Notes\\[old]/**/*.lock",
                "/home/me/Notes\\[old]/auth/microsoft/**",
                "/home/me/Notes\\[old]/private/**/*.db",
            ]
        );
        // Literal `]` must NOT be backslash-escaped for Unison Rx.
        let bracket = GlobPattern::parse("notes].txt").unwrap();
        assert_eq!(bracket.to_unison_ignore(), "Regex ^(.+/)?notes]\\.txt$");
        assert!(bracket.matches("notes].txt"));
    }

    #[test]
    fn restic_excludes_dir_only_patterns_at_least_as_broadly_as_sync() {
        let pattern = GlobPattern::parse("auth/").unwrap();
        // Sync treats `auth/` as also covering a regular file named `auth` ...
        assert!(pattern.matches("auth"));
        assert!(pattern.matches("auth/token.json"));
        // ... so Restic must not restrict the exclude to directories with a trailing slash.
        assert_eq!(pattern.to_restic_exclude(None), "auth");
        assert_eq!(
            GlobPattern::parse("/auth/")
                .unwrap()
                .to_restic_exclude(Some("/home/me/app")),
            "/home/me/app/auth"
        );
    }

    #[test]
    fn unison_rules_escape_opening_braces_but_not_closing_braces() {
        let brace = GlobPattern::parse("notes-{1}.txt").unwrap();
        // Unison Rx treats `{` as repetition syntax when digits follow it, so a literal brace
        // must be escaped. `}` has no escape in Rx and must stay bare.
        assert_eq!(brace.to_unison_ignore(), "Regex ^(.+/)?notes-\\{1}\\.txt$");
        assert!(brace.matches("notes-{1}.txt"));
        assert!(!brace.matches("notes-1.txt"));
        assert!(!brace.matches("notes-{2}.txt"));
    }

    #[test]
    fn rejects_invalid_globs() {
        for bad in [
            "", "  ", "!neg", "../x", "a/../b", "a//b", "a[x", "a**b", "[é]",
        ] {
            assert!(GlobPattern::parse(bad).is_err(), "expected error for {bad}");
        }
    }

    #[test]
    fn dfa_overlap_checks_subtraction_by_strictly_deeper_rules() {
        let a = GlobPattern::parse("auth/[ab]/token").unwrap();
        let b = GlobPattern::parse("auth/[ab]/token").unwrap();
        let deeper_a = GlobPattern::parse("auth/a/token").unwrap();

        // Only `auth/a/token` is covered by deeper_a -> `auth/b/token` is still an unresolved tie!
        match a.check_unresolved_overlap(&b, &[&deeper_a]) {
            OverlapCheck::Witness(w) => {
                assert_eq!(w, "auth/b/token");
            }
            other => panic!("expected unresolved witness auth/b/token, got {other:?}"),
        }

        // If `auth/a/**` covers the ONLY overlap between `auth/[a]/token` and `auth/?/token`,
        // then no unresolved tie remains!
        let only_a = GlobPattern::parse("auth/[a]/token").unwrap();
        let any_one = GlobPattern::parse("auth/?/token").unwrap();
        let cover = GlobPattern::parse("auth/a/**").unwrap();
        assert_eq!(
            only_a.check_unresolved_overlap(&any_one, &[&cover]),
            OverlapCheck::Disjoint
        );
    }

    #[test]
    fn rust_regex_escapes_set_operators_inside_character_classes() {
        let amp = GlobPattern::parse("k/[a&&b]").unwrap();
        assert!(amp.matches("k/a"));
        assert!(amp.matches("k/b"));
        assert!(amp.matches("k/&"));
        assert!(!amp.matches("k/c"));

        let tilde = GlobPattern::parse("k/[a~~b]").unwrap();
        assert!(tilde.matches("k/a"));
        assert!(tilde.matches("k/~"));
        assert!(tilde.matches("k/b"));

        let bracket = GlobPattern::parse("k/[[]").unwrap();
        assert!(bracket.matches("k/["));
    }
}
