//! Reading repository state: incoming commits, flags, tags, and persisted LLM/fetch/push records.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use rustix::process::{Pid, test_kill_process};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::config::home_dir;
use crate::error::GuardError;
use crate::git::{LEGACY_REVIEWED_REF, Repo, SHOW_SUBMODULES, Tracking, is_linked_worktree};
use crate::prechecks::PrecheckFinding;
use crate::review_prompt::LlmFinding;
use crate::rules::{self, Rule};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Flag {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Commit {
    pub sha: String,
    pub subject: String,
    pub author: String,
    #[serde(default)]
    pub flags: Vec<Flag>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tag {
    pub name: String,
    pub commit: String,
    pub on_upstream: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FetchState {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PushState {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Persisted LLM review record (`llm-review.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LlmState {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(rename = "pidStart", skip_serializing_if = "Option::is_none")]
    pub pid_start: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
    #[serde(rename = "modelVerdict", skip_serializing_if = "Option::is_none")]
    pub model_verdict: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub findings: Option<Vec<LlmFinding>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prechecks: Option<Vec<PrecheckFinding>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merged: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settled: Option<bool>,
    #[serde(rename = "threadId", skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    #[serde(rename = "runId", skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interrupted_pid: Option<bool>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Complete status snapshot for one guarded repository.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Status {
    pub path: String,
    pub name: String,
    pub manual_apply: bool,
    #[serde(default)]
    pub has_after_apply: bool,
    pub rebase_held: bool,
    pub t3_auto_pull: bool,
    pub branch: Option<String>,
    pub upstream: Option<String>,
    pub local: Option<String>,
    pub remote: Option<String>,
    pub reviewed: Option<String>,
    pub rewritten: bool,
    pub incoming: Vec<Commit>,
    pub tags: Vec<Tag>,
    pub behind: usize,
    pub held: usize,
    pub dirty: bool,
    pub fetch: FetchState,
    pub push: PushState,
    pub llm: LlmState,
    pub error: Option<String>,
}

/// JSON wire format emitted by `fetch-guard status --json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusWire {
    #[serde(flatten)]
    pub status: Status,
    pub flagged: Vec<String>,
    pub can_fast_forward: bool,
    pub can_apply: bool,
    pub pending: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusReport {
    pub repos: Vec<StatusWire>,
}

use review_view::prefix_chars;

impl LlmState {
    /// Leniently parses an `llm-review.json` object so one malformed optional field never wipes
    /// critical fields such as `state`, `pid`, or `threadId`.
    #[must_use]
    pub fn from_json_lenient(value: Value) -> Self {
        let Ok(obj) = serde_json::from_value::<serde_json::Map<String, Value>>(value) else {
            return Self::default();
        };
        let mut out = Self::default();
        for (key, val) in obj {
            match key.as_str() {
                "state" => out.state = val.as_str().map(ToOwned::to_owned),
                "old" => out.old = val.as_str().map(ToOwned::to_owned),
                "new" => out.new = val.as_str().map(ToOwned::to_owned),
                "pid" => out.pid = val.as_u64().and_then(|n| u32::try_from(n).ok()),
                "pidStart" => out.pid_start = val.as_u64(),
                "started" => out.started = val.as_u64(),
                "finished" => out.finished = val.as_u64(),
                "verdict" => out.verdict = val.as_str().map(ToOwned::to_owned),
                "modelVerdict" => out.model_verdict = val.as_str().map(ToOwned::to_owned),
                "findings" => out.findings = serde_json::from_value(val).ok(),
                "prechecks" => out.prechecks = serde_json::from_value(val).ok(),
                "summary" => out.summary = val.as_str().map(ToOwned::to_owned),
                "note" => out.note = val.as_str().map(ToOwned::to_owned),
                "merged" => out.merged = val.as_bool(),
                "settled" => out.settled = val.as_bool(),
                "threadId" => out.thread_id = val.as_str().map(ToOwned::to_owned),
                "runId" => out.run_id = val.as_str().map(ToOwned::to_owned),
                "provider" => out.provider = val.as_str().map(ToOwned::to_owned),
                "model" => out.model = val.as_str().map(ToOwned::to_owned),
                "skipped" => out.skipped = serde_json::from_value(val).ok(),
                "interrupted_pid" => out.interrupted_pid = val.as_bool(),
                _ => {
                    out.extra.insert(key, val);
                }
            }
        }
        out
    }
}

impl Status {
    /// Flags of incoming commits, and tags pointing at commits off the upstream.
    #[must_use]
    pub fn flagged(&self) -> Vec<String> {
        let mut out = Vec::new();
        for commit in &self.incoming {
            let short_sha = prefix_chars(&commit.sha, 10);
            for flag in &commit.flags {
                out.push(format!("{short_sha} {}: {}", flag.path, flag.reason));
            }
        }
        let upstream = self.upstream.as_deref().unwrap_or("");
        for tag in &self.tags {
            if !tag.on_upstream {
                let short_sha = prefix_chars(&tag.commit, 10);
                out.push(format!(
                    "tag {} -> {short_sha}: not on {upstream}",
                    tag.name
                ));
            }
        }
        out
    }

    #[must_use]
    pub const fn can_fast_forward(&self) -> bool {
        self.behind > 0 && self.held == 0
    }

    #[must_use]
    pub fn can_apply(&self) -> bool {
        self.behind > 0
            && !self.rewritten
            && self.error.is_none()
            && (self.held == 0 || self.rebase_held)
    }

    #[must_use]
    pub fn pending(&self) -> bool {
        self.rewritten || !self.incoming.is_empty() || !self.tags.is_empty()
    }

    #[must_use]
    pub fn to_wire(&self) -> StatusWire {
        StatusWire {
            flagged: self.flagged(),
            can_fast_forward: self.can_fast_forward(),
            can_apply: self.can_apply(),
            pending: self.pending(),
            status: self.clone(),
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct FlagsCache {
    #[serde(default)]
    rules: String,
    #[serde(default)]
    commits: BTreeMap<String, Vec<Flag>>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct TagsSnapshot {
    #[serde(default)]
    tags: BTreeMap<String, String>,
}

/// Reads `(state, starttime)` from Linux `/proc/<pid>/stat` (fields 3 and 22) to detect zombies
/// and recycled PIDs.
#[must_use]
pub fn process_stat(pid: u32) -> Option<(char, u64)> {
    let content = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // `comm` (field 2) is enclosed in parentheses and may contain spaces or `)`; find the last `)`.
    let after_comm = content.rsplit_once(')')?.1;
    let mut fields = after_comm.split_whitespace();
    let state = fields.next()?.chars().next()?;
    // Field 3 (`state`) was consumed above; field 22 (`starttime`) is 18 fields later.
    let starttime = fields.nth(18)?.parse::<u64>().ok()?;
    Some((state, starttime))
}

/// Reads the Linux `/proc/<pid>/stat` process start time (field 22, clock ticks since boot)
/// to distinguish a live process from a recycled PID.
#[must_use]
pub fn process_start_time(pid: u32) -> Option<u64> {
    process_stat(pid).map(|(_, start)| start)
}

/// Returns true if a non-zombie process with `pid` belonging to this user currently exists and,
/// when `expected_start` is known, has not been recycled.
#[must_use]
pub fn pid_alive(pid: Option<u32>, expected_start: Option<u64>) -> bool {
    let Some(raw) = pid else {
        return false;
    };
    let Ok(raw_i32) = i32::try_from(raw) else {
        return false;
    };
    let Some(typed_pid) = Pid::from_raw(raw_i32) else {
        return false;
    };
    // Require `Ok(())` (same UID / signalable); `EPERM` belongs to another user's recycled PID.
    if test_kill_process(typed_pid).is_err() {
        return false;
    }
    match process_stat(raw) {
        Some((state, actual)) => {
            if matches!(state, 'Z' | 'X' | 'x') {
                return false;
            }
            if let Some(exp) = expected_start {
                return actual == exp;
            }
            true
        }
        None => {
            // If `/proc` is readable for ourselves, a missing `/proc/<pid>/stat` means the target
            // exited or is inaccessible; fail closed when we expected a known start time.
            !(expected_start.is_some() && process_stat(std::process::id()).is_some())
        }
    }
}

/// Reads `llm-review.json` leniently so a single unexpected field type never clears the record.
#[must_use]
pub fn read_llm_state(repo: &Repo) -> LlmState {
    let raw: Value = repo.read_state("llm-review.json");
    if raw.is_null() {
        LlmState::default()
    } else {
        LlmState::from_json_lenient(raw)
    }
}

/// Reads the full local status of a guarded repository (no network access).
#[must_use]
pub fn read_status(repo: &Repo) -> Status {
    let mut llm = read_llm_state(repo);
    if llm.state.as_deref() == Some("running") && !pid_alive(llm.pid, llm.pid_start) {
        llm.state = Some("done".to_owned());
        llm.verdict = Some("invalid".to_owned());
        llm.note = Some("review process exited".to_owned());
        llm.interrupted_pid = Some(true);
    }

    let mut status = Status {
        path: repo.path_str().to_owned(),
        name: repo.name.clone(),
        manual_apply: repo.settings.manual_apply,
        has_after_apply: !repo.settings.after_apply.is_empty(),
        rebase_held: repo.settings.rebase_held,
        t3_auto_pull: repo.t3_auto_pull,
        branch: None,
        upstream: None,
        local: None,
        remote: None,
        reviewed: None,
        rewritten: false,
        incoming: Vec::new(),
        tags: Vec::new(),
        behind: 0,
        held: 0,
        dirty: false,
        fetch: repo.read_state("fetch.json"),
        push: repo.read_state("push.json"),
        llm,
        error: None,
    };

    if let Err(err) = populate_git_status(repo, &mut status) {
        status.error = Some(err.detail());
    }
    status
}

fn populate_git_status(repo: &Repo, status: &mut Status) -> Result<(), GuardError> {
    let tracking = repo.tracking()?;
    status.branch = Some(tracking.branch.clone());
    status.upstream = Some(tracking.upstream.clone());
    status.local = repo.rev(&format!("refs/heads/{}", tracking.branch));
    status.remote = repo.rev(&tracking.upstream);

    let (Some(local), Some(remote)) = (status.local.clone(), status.remote.clone()) else {
        status.error = Some(format!("{} has not been fetched", tracking.upstream));
        return Ok(());
    };

    status.reviewed = repo
        .rev(&tracking.reviewed_ref())
        .or_else(|| baseline(repo, &tracking));
    status.rewritten = status
        .reviewed
        .as_deref()
        .is_none_or(|rev| !repo.is_ancestor(rev, &remote));
    status.behind = repo.count(&[&format!("{local}..{remote}")])?;
    status.held = repo.count(&[&format!("{remote}..{local}")])?;
    if status.held == 0 && status.push.error.is_some() {
        status.push.error = None;
    }
    status.dirty = !repo.is_clean()?;

    let mut excluded = vec![format!("^{local}")];
    if let Some(rev) = &status.reviewed {
        excluded.push(format!("^{rev}"));
    }
    status.incoming = incoming_commits(repo, &remote, &excluded)?;
    if status.reviewed.is_some() && !status.incoming.is_empty() && !status.rewritten {
        add_net_range_flags(repo, status)?;
    }
    status.tags = pending_tags(repo, status)?;
    Ok(())
}

/// Also classifies the net diff `reviewed..remote` so a revert-merge cannot hide changes.
fn add_net_range_flags(repo: &Repo, status: &mut Status) -> Result<(), GuardError> {
    let (Some(reviewed), Some(remote)) = (status.reviewed.as_deref(), status.remote.as_deref())
    else {
        return Ok(());
    };
    let existing: HashSet<(String, String)> = status
        .incoming
        .iter()
        .flat_map(|c| c.flags.iter().map(|f| (f.path.clone(), f.reason.clone())))
        .collect();
    let rule_set = repo.settings.rules();
    let net_flags = classify_diff(repo, &rule_set, &[reviewed, remote])?;
    let missing: Vec<Flag> = net_flags
        .into_iter()
        .filter(|flag| !existing.contains(&(flag.path.clone(), flag.reason.clone())))
        .map(|flag| Flag {
            path: flag.path,
            reason: format!("{} (net range)", flag.reason),
        })
        .collect();
    if !missing.is_empty()
        && let Some(last) = status.incoming.last_mut()
    {
        last.flags.extend(missing);
    }
    Ok(())
}

/// The commit to treat as reviewed before anything was: the predecessor tool's record, else
/// a prior shared ref on a main checkout, else what the local branch shares with the upstream.
#[must_use]
pub fn baseline(repo: &Repo, tracking: &Tracking) -> Option<String> {
    if !is_linked_worktree(Path::new(&repo.path)) {
        let migrated = repo
            .rev(LEGACY_REVIEWED_REF)
            .or_else(|| repo.rev(&tracking.shared_reviewed_ref()));
        if migrated.is_some() {
            return migrated;
        }
    }
    repo.merge_base(
        &format!("refs/heads/{}", tracking.branch),
        &tracking.upstream,
    )
}

fn incoming_commits(
    repo: &Repo,
    tip: &str,
    excluded: &[String],
) -> Result<Vec<Commit>, GuardError> {
    let mut args = vec![
        "rev-list",
        "--reverse",
        "--format=%H%x00%s%x00%an <%ae>",
        "--no-commit-header",
        tip,
    ];
    for ex in excluded {
        args.push(ex);
    }
    let output = repo.run_checked(&args)?.stdout;
    let mut commits = Vec::new();
    for line in output.split('\n') {
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(3, '\0');
        let sha = parts.next().unwrap_or("").to_owned();
        let subject = parts.next().unwrap_or("").to_owned();
        let author = parts.next().unwrap_or("").to_owned();
        commits.push(Commit {
            sha,
            subject,
            author,
            flags: Vec::new(),
        });
    }
    let shas: Vec<String> = commits.iter().map(|c| c.sha.clone()).collect();
    let flags_map = classified(repo, &shas)?;
    for commit in &mut commits {
        if let Some(flags) = flags_map.get(&commit.sha) {
            commit.flags.clone_from(flags);
        }
    }
    Ok(commits)
}

fn hash_optional_file(hasher: &mut Sha256, label: &str, path: &Path) {
    hasher.update(label.as_bytes());
    hasher.update([0]);
    match fs::read(path) {
        Ok(bytes) => {
            hasher.update(b"present:");
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(&bytes);
        }
        Err(_) => {
            hasher.update(b"missing");
        }
    }
    hasher.update([0]);
}

fn default_global_attributes_path() -> PathBuf {
    if let Some(xdg) = env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        PathBuf::from(xdg).join("git").join("attributes")
    } else {
        home_dir().join(".config").join("git").join("attributes")
    }
}

/// Fingerprints Git's effective attribute inputs (`info/attributes`, `core.attributesFile` /
/// global attributes, worktree `.gitattributes` files, and each diff driver's `binary` setting)
/// so cached per-commit binary flags invalidate whenever they change.
fn attributes_fingerprint(repo: &Repo) -> String {
    let mut hasher = Sha256::new();
    if let Ok(out) = repo.run_raw(
        &[
            "rev-parse",
            "--path-format=absolute",
            "--git-path",
            "info/attributes",
        ],
        None,
        &[],
    ) && out.success()
    {
        let info_path = PathBuf::from(out.stdout.trim());
        hash_optional_file(&mut hasher, "info/attributes", &info_path);
    }

    let global_attr = repo
        .run_raw(&["config", "--path", "core.attributesFile"], None, &[])
        .ok()
        .filter(|o| o.success() && !o.stdout.trim().is_empty())
        .map_or_else(default_global_attributes_path, |o| {
            PathBuf::from(o.stdout.trim())
        });
    hash_optional_file(&mut hasher, "global", &global_attr);

    // `diff.<driver>.binary` turns a path's diff driver binary without touching any attributes.
    hasher.update(b"diff-drivers\0");
    if let Ok(out) = repo.run_raw(
        &["config", "-z", "--get-regexp", r"^diff\..*\.binary$"],
        None,
        &[],
    ) {
        hasher.update(out.stdout.as_bytes());
    }
    hasher.update([0]);

    if let Ok(out) = repo.run_raw(
        &[
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "--",
            ":(top).gitattributes",
            ":(glob)**/.gitattributes",
        ],
        None,
        &[],
    ) && out.success()
    {
        let mut rels: Vec<&str> = out.stdout.split('\0').filter(|s| !s.is_empty()).collect();
        rels.sort_unstable();
        rels.dedup();
        for rel in rels {
            hash_optional_file(&mut hasher, rel, &repo.path.join(rel));
        }
    }

    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// `{sha: [Flag]}`, cached in the git directory per rule set and effective Git attributes.
fn classified(repo: &Repo, shas: &[String]) -> Result<HashMap<String, Vec<Flag>>, GuardError> {
    if shas.is_empty() {
        return Ok(HashMap::new());
    }
    let rule_set = repo.settings.rules();
    let fingerprint = format!(
        "{}:d{DIFF_READER_VERSION}:{}",
        rules::classifier_fingerprint(&rule_set),
        attributes_fingerprint(repo)
    );
    let cache: FlagsCache = repo.read_state("flags.json");
    let cache_valid = cache.rules == fingerprint;
    let mut known: BTreeMap<String, Vec<Flag>> = if cache_valid {
        cache.commits.clone()
    } else {
        BTreeMap::new()
    };

    let mut result = HashMap::with_capacity(shas.len());
    for sha in shas {
        if !known.contains_key(sha) {
            let flags = classify(repo, sha, &rule_set)?;
            known.insert(sha.clone(), flags);
        }
        result.insert(sha.clone(), known.get(sha).cloned().unwrap_or_default());
    }

    let wanted_keys: HashSet<&String> = shas.iter().collect();
    let cached_keys: HashSet<&String> = cache.commits.keys().collect();
    if !shas.is_empty() && (!cache_valid || wanted_keys != cached_keys) {
        let mut next_commits = BTreeMap::new();
        for sha in shas {
            if let Some(flags) = known.get(sha) {
                next_commits.insert(sha.clone(), flags.clone());
            }
        }
        let _ = repo.write_state(
            "flags.json",
            &FlagsCache {
                rules: fingerprint,
                commits: next_commits,
            },
        );
    }
    Ok(result)
}

/// Bump whenever [`classify_diff`] reads diffs differently, so cached flags are recomputed; rule
/// matching has its own `review_rules::CLASSIFIER_VERSION`.
const DIFF_READER_VERSION: u32 = 1;

/// Flags for a `git diff-tree` invocation: matching paths, modes and binary files, deduped.
pub fn classify_diff(
    repo: &Repo,
    rule_set: &[Rule],
    diff_tree_args: &[&str],
) -> Result<Vec<Flag>, GuardError> {
    let mut raw_args = vec![
        "diff-tree",
        "-r",
        "-z",
        "--no-commit-id",
        "--no-renames",
        SHOW_SUBMODULES,
    ];
    raw_args.extend_from_slice(diff_tree_args);
    raw_args.push("--raw");
    let raw_out = repo.run_checked(&raw_args)?.stdout;
    let raw_parts: Vec<&str> = raw_out.split('\0').collect();

    let mut flags = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    let mut statuses: HashMap<String, String> = HashMap::new();

    for pair in raw_parts.chunks_exact(2) {
        let header = pair[0];
        let path = pair[1];
        if header.is_empty() {
            continue;
        }
        let fields: Vec<&str> = header.trim_start_matches(':').split(' ').collect();
        if fields.len() < 5 {
            continue;
        }
        let (old_mode, new_mode, status) = (fields[0], fields[1], fields[4]);
        statuses.insert(path.to_owned(), status.to_owned());

        for reason in rules::path_reasons(path, rule_set) {
            if seen.insert((path.to_owned(), reason.clone())) {
                flags.push(Flag {
                    path: path.to_owned(),
                    reason,
                });
            }
        }
        for reason in rules::mode_reasons(old_mode, new_mode, status) {
            let reason_str = reason.to_owned();
            if seen.insert((path.to_owned(), reason_str.clone())) {
                flags.push(Flag {
                    path: path.to_owned(),
                    reason: reason_str,
                });
            }
        }
    }

    let mut numstat_args = vec![
        "diff-tree",
        "-r",
        "-z",
        "--no-commit-id",
        "--no-renames",
        SHOW_SUBMODULES,
    ];
    numstat_args.extend_from_slice(diff_tree_args);
    numstat_args.push("--numstat");
    let numstat_out = repo.run_checked(&numstat_args)?.stdout;
    for entry in numstat_out.split('\0') {
        let Some((added, rest)) = entry.split_once('\t') else {
            continue;
        };
        let Some((_, path)) = rest.split_once('\t') else {
            continue;
        };
        if added == "-"
            && statuses.get(path).map(String::as_str) != Some("D")
            && seen.insert((path.to_owned(), rules::BINARY.to_owned()))
        {
            flags.push(Flag {
                path: path.to_owned(),
                reason: rules::BINARY.to_owned(),
            });
        }
    }
    Ok(flags)
}

/// Classifies one commit (merges compared with their first parent).
fn classify(repo: &Repo, sha: &str, rule_set: &[Rule]) -> Result<Vec<Flag>, GuardError> {
    classify_diff(
        repo,
        rule_set,
        &["--root", "--diff-merges=first-parent", sha],
    )
}

/// Tags that are new since the last accepted snapshot and point at unreviewed commits.
fn pending_tags(repo: &Repo, status: &Status) -> Result<Vec<Tag>, GuardError> {
    let tags_path = repo.state_path("tags.json")?;
    if !tags_path.exists() {
        return Ok(Vec::new());
    }
    let snapshot: TagsSnapshot = repo.read_state("tags.json");
    let Some(remote) = status.remote.as_deref() else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for (name, commit) in repo.tags()? {
        if snapshot.tags.get(&name).map(String::as_str) == Some(commit.as_str()) {
            continue;
        }
        if status
            .reviewed
            .as_deref()
            .is_some_and(|rev| repo.is_ancestor(&commit, rev))
        {
            continue;
        }
        let on_upstream = repo.is_ancestor(&commit, remote);
        out.push(Tag {
            name,
            commit,
            on_upstream,
        });
    }
    Ok(out)
}

/// Records the current tags as known: all of them after a person's review, otherwise those
/// already accepted or pointing into reviewed history.
pub fn accept_tags(repo: &Repo, everything: bool) -> Result<(), GuardError> {
    accept_tags_inner(repo, everything, None)
}

/// Records tags as known, accepting only tags matching `approved` (exact name -> commit), those
/// already accepted, or those pointing into reviewed history.
pub fn accept_tags_approved(
    repo: &Repo,
    approved: &BTreeMap<String, String>,
) -> Result<(), GuardError> {
    accept_tags_inner(repo, false, Some(approved))
}

fn accept_tags_inner(
    repo: &Repo,
    everything: bool,
    approved: Option<&BTreeMap<String, String>>,
) -> Result<(), GuardError> {
    let snapshot: TagsSnapshot = repo.read_state("tags.json");
    let tracking = repo.tracking()?;
    let reviewed = repo.rev(&tracking.reviewed_ref());
    let mut kept = BTreeMap::new();
    for (name, commit) in repo.tags()? {
        let already = snapshot.tags.get(&name).map(String::as_str) == Some(commit.as_str());
        let in_reviewed = reviewed
            .as_deref()
            .is_some_and(|rev| repo.is_ancestor(&commit, rev));
        let in_approved =
            approved.is_some_and(|map| map.get(&name).map(String::as_str) == Some(commit.as_str()));
        if everything || already || in_reviewed || in_approved {
            kept.insert(name, commit);
        }
    }
    repo.write_state("tags.json", &TagsSnapshot { tags: kept })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pid_alive_checks_start_time_against_pid_reuse() {
        let me = std::process::id();
        let start = process_start_time(me).expect("current process has /proc/<pid>/stat");
        assert!(pid_alive(Some(me), Some(start)));
        assert!(pid_alive(Some(me), None));
        assert!(!pid_alive(Some(me), Some(start.wrapping_add(1))));
        assert!(!pid_alive(None, None));
    }
}
