//! Configuration loading and guarded-repository discovery.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
#[cfg(feature = "t3")]
use std::time::Duration;

#[cfg(feature = "t3")]
use rusqlite::{Connection, OpenFlags};
use serde::Deserialize;

use crate::error::GuardError;
use crate::git::{Repo, is_linked_worktree};
use crate::rules::{self, Rule};

fn default_flag_reason() -> String {
    "listed for this repository".to_owned()
}

/// A paired flag/routine rule from a merged duplicate repository entry.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FlagRuleEntry {
    flag: Vec<String>,
    routine: Vec<String>,
    flag_reason: String,
}

/// Per-repository behaviour beyond the defaults.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepoSettings {
    #[serde(default)]
    pub manual_apply: bool,
    #[serde(default)]
    pub rebase_held: bool,
    #[serde(default)]
    pub after_apply: Vec<Vec<String>>,
    #[serde(default)]
    pub flag: Vec<String>,
    #[serde(default)]
    pub routine: Vec<String>,
    #[serde(default = "default_flag_reason")]
    pub flag_reason: String,
    #[serde(skip)]
    extra_flag_rules: Vec<FlagRuleEntry>,
}

impl Default for RepoSettings {
    fn default() -> Self {
        Self {
            manual_apply: false,
            rebase_held: false,
            after_apply: Vec::new(),
            flag: Vec::new(),
            routine: Vec::new(),
            flag_reason: default_flag_reason(),
            extra_flag_rules: Vec::new(),
        }
    }
}

impl RepoSettings {
    /// Returns the shared default rules plus this repository's own flag rules (if any).
    #[must_use]
    pub fn rules(&self) -> Vec<Rule> {
        let mut all = rules::default_rules();
        if !self.flag.is_empty() {
            all.push(rules::repository_rule(
                &self.flag,
                &self.routine,
                &self.flag_reason,
            ));
        }
        for extra in &self.extra_flag_rules {
            if !extra.flag.is_empty() {
                all.push(rules::repository_rule(
                    &extra.flag,
                    &extra.routine,
                    &extra.flag_reason,
                ));
            }
        }
        all
    }

    /// Combines duplicate config entries for the same realpath without losing protections.
    /// Each entry keeps its own `(flag, routine, flag_reason)` pairing so a routine exception on
    /// one alias cannot silence a flag rule from another entry.
    #[must_use]
    pub fn merge(&self, other: &Self) -> Self {
        let mut entries: Vec<FlagRuleEntry> = Vec::new();
        let mut push_unique = |flag: &[String], routine: &[String], flag_reason: &str| {
            if flag.is_empty() {
                return;
            }
            let entry = FlagRuleEntry {
                flag: flag.to_vec(),
                routine: routine.to_vec(),
                flag_reason: flag_reason.to_owned(),
            };
            if !entries.contains(&entry) {
                entries.push(entry);
            }
        };
        push_unique(&self.flag, &self.routine, &self.flag_reason);
        for extra in &self.extra_flag_rules {
            push_unique(&extra.flag, &extra.routine, &extra.flag_reason);
        }
        push_unique(&other.flag, &other.routine, &other.flag_reason);
        for extra in &other.extra_flag_rules {
            push_unique(&extra.flag, &extra.routine, &extra.flag_reason);
        }
        let (flag, routine, flag_reason, extra_flag_rules) = if entries.is_empty() {
            (
                Vec::new(),
                Vec::new(),
                if self.flag.is_empty() {
                    other.flag_reason.clone()
                } else {
                    self.flag_reason.clone()
                },
                Vec::new(),
            )
        } else {
            let first = entries.remove(0);
            (first.flag, first.routine, first.flag_reason, entries)
        };

        Self {
            manual_apply: self.manual_apply || other.manual_apply,
            rebase_held: self.rebase_held || other.rebase_held,
            after_apply: if self.after_apply.is_empty() {
                other.after_apply.clone()
            } else {
                self.after_apply.clone()
            },
            flag,
            routine,
            flag_reason,
            extra_flag_rules,
        }
    }
}

/// External LLM reviewer command configuration.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewerConfig {
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub settle_command: Vec<String>,
    /// `fetch-guard-review-git`, the read-only git the reviewer may run without approval.
    #[serde(default)]
    pub git_wrapper: Option<String>,
    /// How long one review may run (default 30, at most 1440) before fetch-guard kills the
    /// reviewer and records a failure; a review grant outlives it by a few minutes. This is the
    /// limit that counts: a timeout inside `command` (such as `t3-review --timeout-minutes`)
    /// should not exceed it.
    #[serde(default)]
    pub timeout_minutes: Option<u64>,
}

/// Top-level JSON configuration file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Config {
    #[serde(default)]
    pub repos: BTreeMap<String, RepoSettings>,
    #[serde(default)]
    pub t3_state_db: Option<String>,
    #[serde(default)]
    pub exclude_under: Vec<String>,
    #[serde(default)]
    pub reviewer: ReviewerConfig,
}

/// Default JSON configuration path (`$XDG_CONFIG_HOME/fetch-guard/config.json`, falling back to
/// `$HOME/.config/fetch-guard/config.json`).
#[must_use]
pub fn default_config_path() -> PathBuf {
    if let Some(base) = env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        PathBuf::from(base).join("fetch-guard").join("config.json")
    } else {
        home_dir()
            .join(".config")
            .join("fetch-guard")
            .join("config.json")
    }
}

/// Loads configuration from `path`, or from [`default_config_path`] when `path` is `None`
/// (returning defaults if the default file does not exist).
pub fn load_config(path: Option<&Path>) -> Result<Config, GuardError> {
    let config: Config = match path {
        Some(p) => {
            let content = fs::read_to_string(p)?;
            serde_json::from_str(&content)?
        }
        None => match fs::read_to_string(default_config_path()) {
            Ok(content) => serde_json::from_str(&content)?,
            Err(err) if err.kind() == io::ErrorKind::NotFound => Config::default(),
            Err(err) => return Err(GuardError::Io(err)),
        },
    };
    #[cfg(not(feature = "t3"))]
    if config.t3_state_db.as_deref().is_some_and(|s| !s.is_empty()) {
        return Err(GuardError::refused(
            "t3StateDb is configured, but fetch-guard was built without the `t3` feature",
        ));
    }
    Ok(config)
}

/// Returns the user's home directory from `$HOME`.
#[must_use]
pub fn home_dir() -> PathBuf {
    env::var_os("HOME").map_or_else(|| PathBuf::from("/"), PathBuf::from)
}

/// Expands a leading `~` or `~/` using `$HOME`.
#[must_use]
pub fn expand_tilde(path: &str) -> PathBuf {
    if path == "~" {
        return home_dir();
    }
    if let Some(rest) = path.strip_prefix("~/") {
        return home_dir().join(rest);
    }
    PathBuf::from(path)
}

/// Resolves symlinks like Python's `os.path.realpath(os.path.expanduser(path))`,
/// resolving the deepest existing ancestor even if trailing components do not exist yet.
#[must_use]
pub fn expand_path(path: &str) -> PathBuf {
    let expanded = expand_tilde(path);
    realpath_lossy(&expanded)
}

/// Resolves symlinks for an existing path or its deepest existing ancestor.
#[must_use]
pub fn realpath_lossy(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    };
    let normalized = normalize_lexical(&abs);
    let mut existing = normalized.as_path();
    let mut tail = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            return normalized;
        };
        tail.push(name.to_os_string());
        let Some(parent) = existing.parent() else {
            return normalized;
        };
        existing = parent;
    }
    let mut resolved = fs::canonicalize(existing).unwrap_or_else(|_| existing.to_path_buf());
    for part in tail.into_iter().rev() {
        resolved.push(part);
    }
    resolved
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Workspace roots of T3 projects and whether T3 auto-pulls them, read without writing.
#[cfg(feature = "t3")]
#[must_use]
pub fn t3_projects(database: Option<&str>) -> Vec<(String, bool)> {
    let Some(db_str) = database else {
        return Vec::new();
    };
    let db_path = expand_path(db_str);
    if !db_path.exists() {
        return Vec::new();
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let Ok(conn) = Connection::open_with_flags(&db_path, flags) else {
        return Vec::new();
    };
    let _ = conn.busy_timeout(Duration::from_secs(30));
    let Ok(mut stmt) = conn.prepare(
        "SELECT workspace_root, auto_pull FROM projection_projects WHERE deleted_at IS NULL",
    ) else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map([], |row| {
        let root: String = row.get(0)?;
        let auto_pull: i64 = row.get::<_, Option<i64>>(1)?.unwrap_or(0);
        Ok((root, auto_pull != 0))
    }) else {
        return Vec::new();
    };
    rows.flatten().collect()
}

/// Discovers all guarded repositories from configuration (and optional T3 projects when the `t3`
/// feature is enabled and `t3StateDb` is set).
#[must_use]
pub fn discover(config: &Config) -> Vec<Repo> {
    let mut configured_order: Vec<PathBuf> = Vec::new();
    let mut configured: HashMap<PathBuf, RepoSettings> = HashMap::new();
    for (raw_path, entry) in &config.repos {
        let key = expand_path(raw_path);
        if let Some(existing) = configured.get_mut(&key) {
            *existing = existing.merge(entry);
        } else {
            configured_order.push(key.clone());
            configured.insert(key, entry.clone());
        }
    }

    let excluded: Vec<PathBuf> = config
        .exclude_under
        .iter()
        .map(|p| expand_path(p))
        .collect();

    #[cfg_attr(not(feature = "t3"), allow(unused_mut))]
    let mut candidates: Vec<(PathBuf, bool)> = configured_order
        .iter()
        .map(|p| (p.clone(), false))
        .collect();
    #[cfg(feature = "t3")]
    for (root, auto_pull) in t3_projects(config.t3_state_db.as_deref()) {
        candidates.push((expand_path(&root), auto_pull));
    }

    let mut repo_order: Vec<PathBuf> = Vec::new();
    let mut repos: HashMap<PathBuf, Repo> = HashMap::new();
    let mut merged_roots: HashSet<(PathBuf, PathBuf)> = HashSet::new();

    for (root, auto_pull) in candidates {
        if !root.is_dir() || excluded.iter().any(|x| root == *x || root.starts_with(x)) {
            continue;
        }
        let Ok(output) = Command::new("git")
            .arg("-C")
            .arg(&root)
            .args(["rev-parse", "--show-toplevel"])
            .output()
        else {
            continue;
        };
        if !output.status.success() {
            continue;
        }
        let top_str = String::from_utf8_lossy(&output.stdout);
        let top = expand_path(top_str.trim());
        if !configured.contains_key(&top)
            && !configured.contains_key(&root)
            && is_linked_worktree(&top)
        {
            continue;
        }
        if let Some(existing) = repos.get_mut(&top) {
            if merged_roots.insert((top.clone(), root.clone()))
                && let Some(root_cfg) = configured.get(&root)
            {
                existing.settings = existing.settings.merge(root_cfg);
            }
            existing.t3_auto_pull |= auto_pull;
            continue;
        }
        let mut settings = configured.get(&top).cloned();
        if settings.is_some() {
            merged_roots.insert((top.clone(), top.clone()));
        }
        if root != top
            && let Some(root_cfg) = configured.get(&root)
        {
            merged_roots.insert((top.clone(), root.clone()));
            settings = Some(match settings {
                Some(s) => s.merge(root_cfg),
                None => root_cfg.clone(),
            });
        }
        let mut repo = Repo::new(top.clone(), settings.unwrap_or_default());
        if repo.has_external_remote() {
            repo.t3_auto_pull = auto_pull;
            repo_order.push(top.clone());
            repos.insert(top, repo);
        }
    }

    let mut list: Vec<Repo> = repo_order
        .into_iter()
        .filter_map(|key| repos.remove(&key))
        .collect();

    let mut name_counts: HashMap<String, usize> = HashMap::new();
    for repo in &list {
        *name_counts.entry(repo.name.clone()).or_insert(0) += 1;
    }
    let home = home_dir();
    for repo in &mut list {
        if name_counts.get(&repo.name).copied().unwrap_or(0) > 1 {
            repo.name = if let Ok(rel) = repo.path.strip_prefix(&home) {
                if rel.as_os_str().is_empty() {
                    "~".to_owned()
                } else {
                    format!("~/{}", rel.to_string_lossy())
                }
            } else {
                repo.path_str().to_owned()
            };
        }
    }
    list
}

/// Selects repositories matching `paths` (or returns all of `repos` when `paths` is empty).
pub fn select<'a>(repos: &'a [Repo], paths: &[String]) -> Result<Vec<&'a Repo>, GuardError> {
    if paths.is_empty() {
        return Ok(repos.iter().collect());
    }
    let by_path: HashMap<&Path, &Repo> = repos.iter().map(|r| (r.path.as_path(), r)).collect();
    let mut chosen = Vec::with_capacity(paths.len());
    for raw in paths {
        let expanded = expand_path(raw);
        let Some(&repo) = by_path.get(expanded.as_path()) else {
            return Err(GuardError::refused(format!(
                "{raw} is not a guarded repository (see `fetch-guard repos`)"
            )));
        };
        chosen.push(repo);
    }
    Ok(chosen)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_keeps_routine_exceptions_scoped_to_their_own_entry() {
        let protected = RepoSettings {
            flag: vec!["docs/private.md".to_owned()],
            routine: Vec::new(),
            flag_reason: "private doc".to_owned(),
            ..RepoSettings::default()
        };
        let alias = RepoSettings {
            flag: vec!["docs/*".to_owned()],
            routine: vec!["docs/private.md".to_owned(), "docs/notes.md".to_owned()],
            flag_reason: "docs rule".to_owned(),
            ..RepoSettings::default()
        };
        let merged = protected.merge(&alias);
        let all_rules = merged.rules();
        assert!(
            rules::path_reasons("docs/private.md", &all_rules)
                .iter()
                .any(|r| r == "private doc")
        );
        assert!(
            rules::path_reasons("docs/other.md", &all_rules)
                .iter()
                .any(|r| r == "docs rule")
        );
        assert!(rules::path_reasons("docs/notes.md", &all_rules).is_empty());
        // Re-merging identical settings must not duplicate rules or change the fingerprint.
        let remerged = merged.merge(&merged);
        assert_eq!(remerged.rules().len(), all_rules.len());
    }
}
