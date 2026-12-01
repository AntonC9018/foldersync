//! Unified gitignore-style glob matcher generating both Unison ignore rules and Restic excludes,
//! plus exact fixed-prefix specificity and overlap detection for `[[secret]]` rules.

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::fmt::Write as _;

use regex::Regex;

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

        if raw.is_empty() || raw.trim().is_empty() {
            return Err(invalid("pattern must not be empty"));
        }
        if raw.chars().any(char::is_control) {
            return Err(invalid("pattern must not contain control characters"));
        }
        if raw.starts_with('!') {
            return Err(invalid("negated patterns ('!') are not supported"));
        }

        let mut body = raw;
        let leading_slash = if let Some(stripped) = body.strip_prefix('/') {
            body = stripped;
            true
        } else {
            false
        };
        let dir_only = if let Some(stripped) = body.strip_suffix('/') {
            body = stripped;
            true
        } else {
            false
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
                    .map(|t| match t {
                        Token::Literal(c) => c,
                        _ => unreachable!(),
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

    /// Original pattern string.
    #[must_use]
    pub fn raw(&self) -> &str {
        &self.raw
    }

    /// Whether this pattern is anchored to the folder root.
    #[must_use]
    pub const fn is_anchored(&self) -> bool {
        self.anchored
    }

    /// Whether this pattern has a trailing `/` (directory + contents).
    #[must_use]
    pub const fn is_dir_only(&self) -> bool {
        self.dir_only
    }

    /// Number of leading fixed (literal, non-wildcard) path components from the folder root.
    ///
    /// Unanchored patterns (e.g. `*.pem`, `locks/`) have fixed-prefix depth `0`.
    /// Anchored patterns like `auth/**` have depth `1`; `auth/microsoft/**` has depth `2`;
    /// `auth/microsoft/token.json` has depth `3`.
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

    /// POSIX Extended Regular Expression matching normalized folder-relative paths.
    #[must_use]
    pub fn posix_ere(&self) -> &str {
        &self.posix_ere
    }

    /// Matches a normalized folder-relative path (no leading `/`).
    #[must_use]
    pub fn matches(&self, rel_path: &str) -> bool {
        let normalized = rel_path.strip_prefix("./").unwrap_or(rel_path);
        let normalized = normalized.trim_end_matches('/');
        if normalized.is_empty() || normalized.starts_with('/') {
            return false;
        }
        self.compiled.is_match(normalized)
    }

    /// Emits a Unison `-ignore` path specification (`Regex <POSIX ERE>`).
    #[must_use]
    pub fn to_unison_ignore(&self) -> String {
        format!("Regex {}", self.posix_ere)
    }

    /// Emits a Restic `--exclude` pattern derived from the same parsed glob AST.
    ///
    /// When `folder_prefix` is provided (e.g. `ScheduleLib` or `/home/user/ScheduleLib`),
    /// the exclude is scoped strictly to that folder.
    #[must_use]
    pub fn to_restic_exclude(&self, folder_prefix: Option<&str>) -> String {
        let body = render_restic_segments(&self.segments, self.dir_only);
        match folder_prefix
            .map(|p| p.trim_end_matches('/'))
            .filter(|p| !p.is_empty())
        {
            Some(prefix) => {
                if self.anchored {
                    format!("{prefix}/{body}")
                } else {
                    format!("{prefix}/**/{body}")
                }
            }
            None => {
                if self.anchored {
                    format!("/{body}")
                } else {
                    body
                }
            }
        }
    }

    /// Returns a concrete witness path matched by both `self` and `other`, or `None` if their
    /// languages are disjoint.
    #[must_use]
    pub fn find_overlap_witness(&self, other: &Self) -> Option<String> {
        let nfa_a = compile_nfa(self.anchored, self.dir_only, &self.segments);
        let nfa_b = compile_nfa(other.anchored, other.dir_only, &other.segments);
        nfa_intersection_witness(&nfa_a, &nfa_b)
    }
}

/// Collection of compiled globs that evaluates paths and emits Unison and Restic rules together.
#[derive(Debug, Clone, Default)]
pub struct GlobSet {
    patterns: Vec<GlobPattern>,
}

impl GlobSet {
    pub fn from_raw<'a>(patterns: impl IntoIterator<Item = &'a str>) -> Result<Self, SyncError> {
        let mut parsed = Vec::new();
        for pat in patterns {
            parsed.push(GlobPattern::parse(pat)?);
        }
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

    /// Generates deduplicated Unison `-ignore` values (`Regex ...`).
    #[must_use]
    pub fn unison_ignores(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::with_capacity(self.patterns.len());
        for pat in &self.patterns {
            let rule = pat.to_unison_ignore();
            if seen.insert(rule.clone()) {
                out.push(rule);
            }
        }
        out
    }

    /// Generates deduplicated Restic exclude patterns.
    #[must_use]
    pub fn restic_excludes(&self, folder_prefix: Option<&str>) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::with_capacity(self.patterns.len());
        for pat in &self.patterns {
            let rule = pat.to_restic_exclude(folder_prefix);
            if seen.insert(rule.clone()) {
                out.push(rule);
            }
        }
        out
    }
}

/// Returns the default cache-exclude `GlobPattern`s.
#[must_use]
pub fn default_cache_excludes() -> Vec<GlobPattern> {
    DEFAULT_CACHE_EXCLUDES
        .iter()
        .map(|p| GlobPattern::parse(p).expect("built-in cache exclude must be valid"))
        .collect()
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
                i += 1;
                let Some(&escaped) = chars.get(i) else {
                    return Err(invalid("dangling backslash escape"));
                };
                tokens.push(Token::Literal(escaped));
                i += 1;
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
    if i >= chars.len() {
        return Err(invalid("unclosed character class '['"));
    }
    let negated = matches!(chars[i], '!' | '^');
    if negated {
        i += 1;
    }
    if i >= chars.len() {
        return Err(invalid("unclosed character class '['"));
    }
    let class_start = i;
    if chars[i] == ']' {
        i += 1;
    }
    while i < chars.len() && chars[i] != ']' {
        i += 1;
    }
    if i >= chars.len() {
        return Err(invalid("unclosed character class '['"));
    }
    let body = &chars[class_start..i];
    if body.is_empty() {
        return Err(invalid("empty character class '[]'"));
    }
    let mut ranges = Vec::new();
    let mut j = 0;
    while j < body.len() {
        if j + 2 < body.len() && body[j + 1] == '-' {
            let lo = body[j];
            let hi = body[j + 2];
            if lo > hi {
                return Err(invalid(&format!("reversed character range '{lo}-{hi}'")));
            }
            ranges.push((lo, hi));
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

fn push_segment_ere(out: &mut String, seg: &Segment) {
    match seg {
        Segment::Literal(lit) => {
            for ch in lit.chars() {
                push_ere_escaped(out, ch);
            }
        }
        Segment::Pattern(tokens) => {
            for tok in tokens {
                match tok {
                    Token::Literal(ch) => push_ere_escaped(out, *ch),
                    Token::Star => out.push_str("[^/]*"),
                    Token::AnyChar => out.push_str("[^/]"),
                    Token::CharClass { negated, ranges } => {
                        out.push('[');
                        if *negated {
                            out.push('^');
                            out.push('/');
                        }
                        for &(lo, hi) in ranges {
                            if lo == hi {
                                if !*negated && lo == '/' {
                                    continue;
                                }
                                push_class_char(out, lo);
                            } else {
                                // Split across '/' if a positive range contains it so classes
                                // never cross path separators.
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
                        }
                        out.push(']');
                    }
                }
            }
        }
        Segment::DoubleStar => unreachable!("DoubleStar is handled at segment level"),
    }
}

fn push_class_char(out: &mut String, ch: char) {
    if matches!(ch, '\\' | ']' | '-' | '^') {
        out.push('\\');
    }
    out.push(ch);
}

fn push_class_range(out: &mut String, lo: char, hi: char) {
    if lo == hi {
        push_class_char(out, lo);
    } else {
        push_class_char(out, lo);
        out.push('-');
        push_class_char(out, hi);
    }
}

fn build_posix_ere(anchored: bool, dir_only: bool, segments: &[Segment]) -> String {
    let mut out = String::from("^");
    if !anchored {
        out.push_str("(.+/)?");
    }

    let len = segments.len();
    for (idx, seg) in segments.iter().enumerate() {
        let is_first = idx == 0;
        let is_last = idx + 1 == len;
        match seg {
            Segment::DoubleStar => {
                if len == 1 {
                    out.push_str(".+");
                } else if is_first {
                    out.push_str("(.+/)?");
                } else if is_last {
                    out.push_str("/.+");
                } else {
                    out.push_str("/(.+/)?");
                }
            }
            other => {
                if !is_first && !matches!(segments[idx - 1], Segment::DoubleStar) {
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

// ---------------------------------------------------------------------------
// Exact NFA intersection for secret-rule overlap checking
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum CharMatch {
    Exact(char),
    AnyNonSlash,
    AnyChar,
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

impl CharMatch {
    fn matches(&self, ch: char) -> bool {
        match self {
            Self::Exact(c) => ch == *c,
            Self::AnyNonSlash => ch != '/',
            Self::AnyChar => true,
            Self::Class { negated, ranges } => {
                if ch == '/' {
                    return false;
                }
                let in_range = ranges.iter().any(|&(lo, hi)| lo <= ch && ch <= hi);
                if *negated { !in_range } else { in_range }
            }
        }
    }

    fn collect_probe_chars(&self, probes: &mut BTreeSet<char>) {
        match self {
            Self::Exact(c) => {
                probes.insert(*c);
            }
            Self::Class { ranges, .. } => {
                for &(lo, hi) in ranges {
                    probes.insert(lo);
                    probes.insert(hi);
                    if let Some(prev) = char::from_u32(u32::from(lo).saturating_sub(1))
                        && !prev.is_control()
                        && prev != '/'
                    {
                        probes.insert(prev);
                    }
                    if let Some(next) = char::from_u32(u32::from(hi) + 1)
                        && !next.is_control()
                        && next != '/'
                    {
                        probes.insert(next);
                    }
                }
            }
            Self::AnyNonSlash | Self::AnyChar => {}
        }
    }
}

#[derive(Debug, Default)]
struct NfaState {
    eps: Vec<usize>,
    edges: Vec<(CharMatch, usize)>,
}

struct Nfa {
    states: Vec<NfaState>,
    start: usize,
    accept: usize,
}

impl Nfa {
    fn new() -> Self {
        Self {
            states: vec![NfaState::default()],
            start: 0,
            accept: 0,
        }
    }

    fn new_state(&mut self) -> usize {
        let id = self.states.len();
        self.states.push(NfaState::default());
        id
    }

    fn add_eps(&mut self, from: usize, to: usize) {
        self.states[from].eps.push(to);
    }

    fn add_edge(&mut self, from: usize, matcher: CharMatch, to: usize) {
        self.states[from].edges.push((matcher, to));
    }

    /// Appends `(.+/)?` (zero or more non-empty path prefixes ending with `/`).
    fn append_optional_dir_prefix(&mut self, from: usize) -> usize {
        let end = self.new_state();
        // Option 1: empty prefix
        self.add_eps(from, end);
        // Option 2: one or more segments followed by '/'
        let seg_start = self.new_state();
        let seg_body = self.new_state();
        self.add_eps(from, seg_start);
        self.add_edge(seg_start, CharMatch::AnyNonSlash, seg_body);
        self.add_edge(seg_body, CharMatch::AnyNonSlash, seg_body);
        self.add_edge(seg_body, CharMatch::Exact('/'), end);
        // Loop for multiple nested directories
        self.add_edge(seg_body, CharMatch::Exact('/'), seg_start);
        end
    }

    /// Appends a single non-`**` segment (must consume at least one char if non-empty).
    fn append_segment(&mut self, mut cur: usize, seg: &Segment) -> usize {
        match seg {
            Segment::Literal(lit) => {
                for ch in lit.chars() {
                    let next = self.new_state();
                    self.add_edge(cur, CharMatch::Exact(ch), next);
                    cur = next;
                }
                cur
            }
            Segment::Pattern(tokens) => {
                for tok in tokens {
                    match tok {
                        Token::Literal(ch) => {
                            let next = self.new_state();
                            self.add_edge(cur, CharMatch::Exact(*ch), next);
                            cur = next;
                        }
                        Token::AnyChar => {
                            let next = self.new_state();
                            self.add_edge(cur, CharMatch::AnyNonSlash, next);
                            cur = next;
                        }
                        Token::Star => {
                            self.add_edge(cur, CharMatch::AnyNonSlash, cur);
                        }
                        Token::CharClass { negated, ranges } => {
                            let next = self.new_state();
                            self.add_edge(
                                cur,
                                CharMatch::Class {
                                    negated: *negated,
                                    ranges: ranges.clone(),
                                },
                                next,
                            );
                            cur = next;
                        }
                    }
                }
                cur
            }
            Segment::DoubleStar => unreachable!(),
        }
    }

    fn eps_closure(&self, seeds: &[usize]) -> Vec<usize> {
        let mut visited = vec![false; self.states.len()];
        let mut stack: Vec<usize> = Vec::new();
        for &s in seeds {
            if !visited[s] {
                visited[s] = true;
                stack.push(s);
            }
        }
        while let Some(u) = stack.pop() {
            for &v in &self.states[u].eps {
                if !visited[v] {
                    visited[v] = true;
                    stack.push(v);
                }
            }
        }
        visited
            .into_iter()
            .enumerate()
            .filter_map(|(idx, v)| v.then_some(idx))
            .collect()
    }

    fn step(&self, states: &[usize], ch: char) -> Vec<usize> {
        let mut next = Vec::new();
        for &s in states {
            for (matcher, dst) in &self.states[s].edges {
                if matcher.matches(ch) {
                    next.push(*dst);
                }
            }
        }
        self.eps_closure(&next)
    }
}

fn compile_nfa(anchored: bool, dir_only: bool, segments: &[Segment]) -> Nfa {
    let mut nfa = Nfa::new();
    let mut cur = nfa.start;
    if !anchored {
        cur = nfa.append_optional_dir_prefix(cur);
    }

    let len = segments.len();
    for (idx, seg) in segments.iter().enumerate() {
        let is_first = idx == 0;
        let is_last = idx + 1 == len;
        match seg {
            Segment::DoubleStar => {
                if len == 1 {
                    let s1 = nfa.new_state();
                    nfa.add_edge(cur, CharMatch::AnyNonSlash, s1);
                    nfa.add_edge(s1, CharMatch::AnyChar, s1);
                    cur = s1;
                } else if is_first {
                    cur = nfa.append_optional_dir_prefix(cur);
                } else if is_last {
                    let slash = nfa.new_state();
                    let body = nfa.new_state();
                    nfa.add_edge(cur, CharMatch::Exact('/'), slash);
                    nfa.add_edge(slash, CharMatch::AnyNonSlash, body);
                    nfa.add_edge(body, CharMatch::AnyChar, body);
                    cur = body;
                } else {
                    let slash = nfa.new_state();
                    nfa.add_edge(cur, CharMatch::Exact('/'), slash);
                    cur = nfa.append_optional_dir_prefix(slash);
                }
            }
            other => {
                if !is_first && !matches!(segments[idx - 1], Segment::DoubleStar) {
                    let slash = nfa.new_state();
                    nfa.add_edge(cur, CharMatch::Exact('/'), slash);
                    cur = slash;
                }
                cur = nfa.append_segment(cur, other);
            }
        }
    }

    if dir_only {
        let end = nfa.new_state();
        nfa.add_eps(cur, end);
        let slash = nfa.new_state();
        let body = nfa.new_state();
        nfa.add_edge(cur, CharMatch::Exact('/'), slash);
        nfa.add_edge(slash, CharMatch::AnyNonSlash, body);
        nfa.add_edge(body, CharMatch::AnyChar, body);
        nfa.add_eps(body, end);
        cur = end;
    }

    nfa.accept = cur;
    nfa
}

type StatePair = (Vec<usize>, Vec<usize>);

fn nfa_intersection_witness(a: &Nfa, b: &Nfa) -> Option<String> {
    const MAX_STATES: usize = 20_000;

    let mut probes = BTreeSet::new();
    probes.insert('/');
    for state in &a.states {
        for (m, _) in &state.edges {
            m.collect_probe_chars(&mut probes);
        }
    }
    for state in &b.states {
        for (m, _) in &state.edges {
            m.collect_probe_chars(&mut probes);
        }
    }
    // Add one clean alphanumeric representative not already in probes (or 'x' as fallback)
    // to represent the "any other non-slash character" equivalence class.
    let fallback = ('a'..='z')
        .chain('0'..='9')
        .chain(['_'])
        .find(|c| !probes.contains(c))
        .unwrap_or('x');
    probes.insert(fallback);

    let alphabet: Vec<char> = probes.into_iter().collect();

    let start_a = a.eps_closure(&[a.start]);
    let start_b = b.eps_closure(&[b.start]);
    let start: StatePair = (start_a, start_b);

    let mut visited: HashSet<StatePair> = HashSet::new();
    let mut queue: VecDeque<(StatePair, String)> = VecDeque::new();
    visited.insert(start.clone());
    queue.push_back((start, String::new()));

    while let Some(((sa, sb), word)) = queue.pop_front() {
        if !word.is_empty()
            && !word.starts_with('/')
            && !word.ends_with('/')
            && !word.contains("//")
            && sa.binary_search(&a.accept).is_ok()
            && sb.binary_search(&b.accept).is_ok()
        {
            return Some(word);
        }
        if visited.len() >= MAX_STATES {
            break;
        }
        for &ch in &alphabet {
            if ch == '/' && (word.is_empty() || word.ends_with('/')) {
                continue;
            }
            let na = a.step(&sa, ch);
            if na.is_empty() {
                continue;
            }
            let nb = b.step(&sb, ch);
            if nb.is_empty() {
                continue;
            }
            let key = (na, nb);
            if visited.insert(key.clone()) {
                let mut next_word = word.clone();
                next_word.push(ch);
                queue.push_back((key, next_word));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_matches_gitignore_style_globs() {
        let lock_glob = GlobPattern::parse("*.lock").unwrap();
        assert!(!lock_glob.is_anchored());
        assert_eq!(lock_glob.fixed_prefix_depth(), 0);
        assert!(lock_glob.matches("app.lock"));
        assert!(lock_glob.matches("sub/dir/app.lock"));
        assert!(!lock_glob.matches("app.lock.bak"));

        let dir_glob = GlobPattern::parse("locks/").unwrap();
        assert!(!dir_glob.is_anchored());
        assert!(dir_glob.is_dir_only());
        assert!(dir_glob.matches("locks"));
        assert!(dir_glob.matches("locks/foldersync.lock"));
        assert!(dir_glob.matches("nested/locks/a/b"));
        assert!(!dir_glob.matches("my-locks/a"));

        let secret_glob = GlobPattern::parse("auth/microsoft/**").unwrap();
        assert!(secret_glob.is_anchored());
        assert_eq!(secret_glob.fixed_prefix_depth(), 2);
        assert!(secret_glob.matches("auth/microsoft/token.json"));
        assert!(secret_glob.matches("auth/microsoft/deep/cache.bin"));
        assert!(!secret_glob.matches("other/auth/microsoft/token.json"));
        assert!(!secret_glob.matches("auth/microsoft2/token.json"));

        let db_glob = GlobPattern::parse("private/**/*.db").unwrap();
        assert!(db_glob.is_anchored());
        assert_eq!(db_glob.fixed_prefix_depth(), 1);
        assert!(db_glob.matches("private/app.db"));
        assert!(db_glob.matches("private/a/b/app.db"));
        assert!(!db_glob.matches("public/app.db"));
    }

    #[test]
    fn generates_consistent_unison_and_restic_rules() {
        let set = GlobSet::from_raw(["locks/", "*.lock", "auth/microsoft/**", "private/**/*.db"])
            .unwrap();
        let unison = set.unison_ignores();
        assert_eq!(
            unison,
            vec![
                "Regex ^(.+/)?locks(/.*)?$",
                "Regex ^(.+/)?[^/]*\\.lock$",
                "Regex ^auth/microsoft/.+$",
                "Regex ^private/(.+/)?[^/]*\\.db$",
            ]
        );
        let restic = set.restic_excludes(Some("ScheduleLib"));
        assert_eq!(
            restic,
            vec![
                "ScheduleLib/**/locks/",
                "ScheduleLib/**/*.lock",
                "ScheduleLib/auth/microsoft/**",
                "ScheduleLib/private/**/*.db",
            ]
        );
    }

    #[test]
    fn rejects_invalid_globs() {
        for bad in [
            "",
            "  ",
            "!negated",
            "../escape",
            "a/../b",
            "a//b",
            "a[unclosed",
            "a**b",
        ] {
            assert!(GlobPattern::parse(bad).is_err(), "expected error for {bad}");
        }
    }

    #[test]
    fn overlap_detection_finds_exact_witnesses_and_disjoint_pairs() {
        let a = GlobPattern::parse("auth/*.json").unwrap();
        let b = GlobPattern::parse("auth/token.*").unwrap();
        let witness = a.find_overlap_witness(&b).expect("should overlap");
        assert!(
            a.matches(&witness) && b.matches(&witness),
            "bad witness: {witness}"
        );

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
    fn default_cache_excludes_cover_expected_build_and_cache_paths() {
        let set = GlobSet::from_patterns(default_cache_excludes());
        for path in [
            "__pycache__/mod.cpython-312.pyc",
            "app/.venv/bin/python",
            ".mypy_cache/3.12/a.json",
            ".pytest_cache/v/cache/lastfailed",
            ".ruff_cache/x",
            ".hypothesis/examples",
            "web/node_modules/pkg/index.js",
            "target/debug/app",
            "cache/http.bin",
            "foo/bar.pyc",
        ] {
            assert!(
                set.matches(path),
                "expected default cache exclude to match {path}"
            );
        }
        assert!(!set.matches("src/main.rs"));
        assert!(!set.matches("data/notes.md"));
    }
}
