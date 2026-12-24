//! Parsing and validation of `.sync.toml` folder manifests.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{SecretOverlapError, SyncError};
use crate::glob::{GlobPattern, GlobSet, OverlapCheck, default_cache_excludes};
use crate::unison::is_ignored_by_guarded_sync;

pub const MANIFEST_FILE: &str = ".sync.toml";

/// Raw deserialized `.sync.toml` manifest.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Optional explicit folder identifier; defaults to `[group].name` or directory basename.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,

    /// Gitignore-style globs excluded from both sync and backups (on top of default cache excludes).
    #[serde(default)]
    pub exclude: Vec<String>,

    /// Database declarations (e.g. `SQLite` files requiring a lock/hook mechanism).
    #[serde(default)]
    pub databases: DatabasesConfig,

    /// Secret rules: paths never copied between hosts and excluded from backups.
    #[serde(default, rename = "secret")]
    pub secrets: Vec<SecretRule>,

    /// Credential-scan configuration (allowlist and extra rules for gitleaks).
    #[serde(default)]
    pub scan: ScanConfig,

    /// Locking / app-coordination hooks for a standalone folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hooks: Option<HooksConfig>,

    /// Multi-folder group declaration on a primary folder's manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<GroupConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DatabasesConfig {
    #[serde(default)]
    pub sqlite: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SecretRule {
    /// Rule name within the folder; full credential ID is `<folder>/<name>`.
    pub name: String,
    /// Gitignore-style globs relative to the folder root.
    pub paths: Vec<String>,
    /// Credential plugin name (`credential-<plugin>`).
    pub plugin: String,
    /// Plugin-specific configuration passed to `credctl` / the plugin.
    #[serde(default)]
    pub config: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ScanConfig {
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub rules: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HooksConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<String>,
    #[serde(
        default,
        rename = "check-running",
        alias = "check_running",
        skip_serializing_if = "Option::is_none"
    )]
    pub check_running: Option<String>,
}

/// How an app is kept from using its folder while the folder syncs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppGuard {
    /// Folder-relative file the app holds with a shared `flock` while it runs.
    Lock(String),
    /// Shell commands that stop and start the app.
    StopStart { stop: String, start: String },
    /// Shell command that succeeds while the app runs.
    CheckRunning(String),
}

impl AppGuard {
    /// The one mechanism `hooks` declares, or `None` if it declares nothing.
    fn from_hooks(hooks: &HooksConfig) -> Result<Option<Self>, String> {
        let declared = |hook: &Option<String>| hook.clone().filter(|s| !s.trim().is_empty());
        match (
            declared(&hooks.lock),
            declared(&hooks.stop),
            declared(&hooks.start),
            declared(&hooks.check_running),
        ) {
            (None, None, None, None) => Ok(None),
            (Some(lock), None, None, None) => {
                validate_lock_path(&lock)?;
                Ok(Some(Self::Lock(lock)))
            }
            (None, Some(stop), Some(start), None) => Ok(Some(Self::StopStart { stop, start })),
            (None, None, None, Some(command)) => Ok(Some(Self::CheckRunning(command))),
            (None, _, _, None) => {
                Err("hooks must declare both 'stop' and 'start' together".to_owned())
            }
            _ => Err(
                "hooks must choose only one mechanism: 'lock', 'stop'/'start', or 'check-running'"
                    .to_owned(),
            ),
        }
    }
}

/// The lock file is also excluded from sync by its path, so it must read the same as a glob.
fn validate_lock_path(path: &str) -> Result<(), String> {
    let plain = path
        .split('/')
        .all(|segment| !matches!(segment, "" | "." | ".."))
        && !path.contains(['*', '?', '[', ']', '\\', '!'])
        && !path.chars().any(char::is_control)
        && !path.starts_with('~');
    if plain {
        Ok(())
    } else {
        Err(format!(
            "hook lock '{path}' must be a plain path inside the folder"
        ))
    }
}

/// Files `SQLite` keeps next to a database. They are never copied.
const SQLITE_SIDECARS: [&str; 3] = ["-journal", "-wal", "-shm"];

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GroupConfig {
    pub name: String,
    #[serde(default)]
    pub members: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hooks: Option<HooksConfig>,
}

/// Validated, compiled secret rule ready for matching and overlap resolution.
#[derive(Debug, Clone)]
pub struct CompiledSecretRule {
    pub name: String,
    pub plugin: String,
    pub patterns: Vec<GlobPattern>,
    pub config: BTreeMap<String, serde_json::Value>,
}

impl CompiledSecretRule {
    /// Returns the deepest fixed-prefix depth among patterns in this rule that match `rel_path`.
    #[must_use]
    pub fn max_matching_depth(&self, rel_path: &str) -> Option<usize> {
        self.patterns
            .iter()
            .filter(|p| p.matches(rel_path))
            .map(GlobPattern::fixed_prefix_depth)
            .max()
    }

    #[must_use]
    pub fn matches(&self, rel_path: &str) -> bool {
        self.patterns.iter().any(|p| p.matches(rel_path))
    }

    /// Full credential ID `<folder>/<name>`.
    #[must_use]
    pub fn full_id(&self, folder_id: &str) -> String {
        format!("{folder_id}/{}", self.name)
    }
}

/// Validated `.sync.toml` with compiled glob sets for matching, Unison ignores, and Restic excludes.
#[derive(Debug, Clone)]
pub struct ValidatedManifest {
    pub raw: Manifest,
    pub sha256: String,
    pub excludes: GlobSet,
    pub secrets: Vec<CompiledSecretRule>,
    pub all_sync_excludes: GlobSet,
    pub sqlite_globs: GlobSet,
    /// How the folder's app is kept away during a sync, if the manifest declares hooks.
    pub app_guard: Option<AppGuard>,
}

impl ValidatedManifest {
    /// Loads, parses, and validates `.sync.toml` from `manifest_path`.
    ///
    /// The manifest must be a regular file. A symlink could point at an ordinary synced file
    /// that the untrusted control center may rewrite, which would turn its edits into trusted
    /// manifest changes. The file is opened with `O_NOFOLLOW` and checked through the opened
    /// handle, so the check and the read see the same file.
    pub fn load_file(manifest_path: &Path) -> Result<Self, SyncError> {
        let content = read_regular_file(manifest_path)?;
        Self::parse_str(&content, manifest_path)
    }

    /// Parses and validates `.sync.toml` text.
    pub fn parse_str(content: &str, manifest_path: &Path) -> Result<Self, SyncError> {
        let raw: Manifest = toml::from_str(content).map_err(|err| SyncError::Manifest {
            path: manifest_path.to_path_buf(),
            message: err.to_string(),
        })?;
        let sha256 = sha256_hex(content.as_bytes());
        Self::validate(raw, sha256, manifest_path)
    }

    /// Validates an already-deserialized `Manifest`.
    pub fn validate(
        raw: Manifest,
        sha256: String,
        manifest_path: &Path,
    ) -> Result<Self, SyncError> {
        let fail = |msg: &str| SyncError::manifest(manifest_path, msg);

        if let Some(name) = &raw.name {
            validate_identifier("folder name", name).map_err(|m| fail(&m))?;
        }

        // Validate exclude patterns and merge with default cache excludes.
        let mut exclude_patterns = default_cache_excludes();
        for pat in &raw.exclude {
            exclude_patterns.push(GlobPattern::parse(pat)?);
        }

        // Validate [databases].sqlite globs.
        let mut sqlite_patterns = Vec::new();
        for pat in &raw.databases.sqlite {
            sqlite_patterns.push(GlobPattern::parse(pat)?);
            if pat.ends_with(['/', '*']) {
                return Err(fail(&format!(
                    "[databases] pattern '{pat}' must name database files, for example '*.db'"
                )));
            }
            for suffix in SQLITE_SIDECARS {
                exclude_patterns.push(GlobPattern::parse(&format!("{pat}{suffix}"))?);
            }
        }

        // Validate [scan].allow globs.
        for pat in &raw.scan.allow {
            let _ = GlobPattern::parse(pat)?;
        }

        if let Some(group) = &raw.group {
            validate_identifier("group name", &group.name).map_err(|m| fail(&m))?;
        }
        let group_hooks = raw.group.as_ref().and_then(|g| g.hooks.as_ref());
        if raw.hooks.is_some() && group_hooks.is_some() {
            return Err(fail(
                "declare hooks under either [hooks] or [group.hooks], not both",
            ));
        }
        let app_guard = group_hooks
            .or(raw.hooks.as_ref())
            .map_or(Ok(None), AppGuard::from_hooks)
            .map_err(|m| fail(&m))?;
        if let Some(AppGuard::Lock(path)) = &app_guard {
            // Unison replaces files by renaming, which would leave the app and foldersync locking
            // different files.
            exclude_patterns.push(GlobPattern::parse(&format!("/{path}"))?);
        }
        if !raw.databases.sqlite.is_empty() && app_guard.is_none() {
            return Err(fail(
                "[databases] requires a lock, stop/start, or check-running hook in [hooks] or [group.hooks]",
            ));
        }

        // Validate [[secret]] rules and compile their globs.
        let mut seen_names = HashSet::new();
        let mut compiled_secrets = Vec::with_capacity(raw.secrets.len());
        for rule in &raw.secrets {
            validate_identifier("secret rule name", &rule.name).map_err(|m| fail(&m))?;
            if !seen_names.insert(rule.name.clone()) {
                return Err(fail(&format!("duplicate [[secret]] name '{}'", rule.name)));
            }
            validate_plugin_name(&rule.plugin).map_err(|m| fail(&m))?;
            if rule.paths.is_empty() {
                return Err(fail(&format!(
                    "[[secret]] '{}' must declare at least one path pattern",
                    rule.name
                )));
            }
            let mut patterns = Vec::with_capacity(rule.paths.len());
            for pat in &rule.paths {
                patterns.push(GlobPattern::parse(pat)?);
            }
            compiled_secrets.push(CompiledSecretRule {
                name: rule.name.clone(),
                plugin: rule.plugin.clone(),
                patterns,
                config: rule.config.clone(),
            });
        }

        // Static secret-rule overlap check: deeper fixed prefix wins; equal-depth overlap is an error.
        check_secret_overlaps(&compiled_secrets, manifest_path)?;

        // Sync & backup excludes = default cache excludes + manifest exclude + all [[secret]] paths.
        let mut sync_exclude_patterns = exclude_patterns.clone();
        for sec in &compiled_secrets {
            sync_exclude_patterns.extend(sec.patterns.iter().cloned());
        }

        Ok(Self {
            raw,
            sha256,
            excludes: GlobSet::from_patterns(exclude_patterns),
            secrets: compiled_secrets,
            all_sync_excludes: GlobSet::from_patterns(sync_exclude_patterns),
            sqlite_globs: GlobSet::from_patterns(sqlite_patterns),
            app_guard,
        })
    }

    /// Resolves which `[[secret]]` rule owns `rel_path` (if any).
    ///
    /// A secret rule beats `exclude`. When multiple rules match, the rule with the strictly
    /// deeper fixed prefix wins; a tie returns `SyncError::SecretOverlap`.
    pub fn classify_secret(
        &self,
        rel_path: &str,
    ) -> Result<Option<&CompiledSecretRule>, SyncError> {
        let mut winner: Option<(&CompiledSecretRule, usize)> = None;
        let mut tied: Option<&CompiledSecretRule> = None;

        for rule in &self.secrets {
            let Some(depth) = rule.max_matching_depth(rel_path) else {
                continue;
            };
            match winner {
                None => {
                    winner = Some((rule, depth));
                    tied = None;
                }
                Some((_, best_depth)) if depth > best_depth => {
                    winner = Some((rule, depth));
                    tied = None;
                }
                Some((_, best_depth)) if depth == best_depth => {
                    tied = Some(rule);
                }
                Some(_) => {}
            }
        }

        if let (Some((first, depth)), Some(second)) = (winner, tied) {
            let p1 = first
                .patterns
                .iter()
                .find(|p| p.matches(rel_path) && p.fixed_prefix_depth() == depth)
                .map_or("", GlobPattern::raw);
            let p2 = second
                .patterns
                .iter()
                .find(|p| p.matches(rel_path) && p.fixed_prefix_depth() == depth)
                .map_or("", GlobPattern::raw);
            return Err(SyncError::SecretOverlap(Box::new(SecretOverlapError {
                path: MANIFEST_FILE.to_owned(),
                first_rule: first.name.clone(),
                first_pattern: p1.to_owned(),
                second_rule: second.name.clone(),
                second_pattern: p2.to_owned(),
                depth,
                witness: rel_path.to_owned(),
            })));
        }
        Ok(winner.map(|(rule, _)| rule))
    }

    /// Returns true if `rel_path` should be excluded from sync and backups (cache, exclude, or secret).
    #[must_use]
    pub fn is_excluded_from_sync(&self, rel_path: &str) -> bool {
        self.all_sync_excludes.matches(rel_path)
    }

    /// True if `[databases]` declares the file at `rel_path` (never a file `SQLite` keeps beside one).
    #[must_use]
    pub fn is_database(&self, rel_path: &str) -> bool {
        self.sqlite_globs.matches(rel_path) && !self.is_excluded_from_sync(rel_path)
    }

    /// Returns a filter deciding which folder-relative paths guarded sync never propagates.
    #[must_use]
    pub fn sync_path_filter(&self) -> SyncPathFilter<'_> {
        SyncPathFilter {
            manifest: self,
            guarded: true,
            dirs: HashMap::new(),
        }
    }

    /// Returns a filter deciding which folder-relative paths enrollment never pushes. Enrollment
    /// copies only from the laptop, so it also pushes the names guarded sync holds back.
    #[must_use]
    pub fn enroll_path_filter(&self) -> SyncPathFilter<'_> {
        SyncPathFilter {
            guarded: false,
            ..self.sync_path_filter()
        }
    }

    /// Generates Unison `-ignore` rules covering default caches, `exclude`, and `[[secret]]`.
    #[must_use]
    pub fn unison_ignores(&self) -> Vec<String> {
        self.all_sync_excludes.unison_ignores()
    }

    /// Generates Unison `-ignore` arguments preserving exact UTF-8 semantics for `?` and classes.
    #[must_use]
    pub fn unison_ignores_os(&self) -> Vec<std::ffi::OsString> {
        self.all_sync_excludes.unison_ignores_os()
    }

    /// Generates Restic exclude patterns covering default caches, `exclude`, and `[[secret]]`.
    #[must_use]
    pub fn restic_excludes(&self, folder_prefix: Option<&str>) -> Vec<String> {
        self.all_sync_excludes.restic_excludes(folder_prefix)
    }
}

fn check_secret_overlaps(
    rules: &[CompiledSecretRule],
    manifest_path: &Path,
) -> Result<(), SyncError> {
    for i in 0..rules.len() {
        for j in (i + 1)..rules.len() {
            let r1 = &rules[i];
            let r2 = &rules[j];
            for p1 in &r1.patterns {
                let d1 = p1.fixed_prefix_depth();
                for p2 in &r2.patterns {
                    if d1 != p2.fixed_prefix_depth() {
                        continue;
                    }
                    // Any pattern across ALL rules with strictly deeper fixed-prefix depth resolves
                    // ties on the paths it matches. Search only for paths where no strictly deeper
                    // rule wins.
                    let deeper: Vec<&GlobPattern> = rules
                        .iter()
                        .flat_map(|r| r.patterns.iter())
                        .filter(|p| p.fixed_prefix_depth() > d1)
                        .collect();
                    match p1.check_unresolved_overlap(p2, &deeper) {
                        OverlapCheck::Disjoint => {}
                        OverlapCheck::Witness(witness) => {
                            return Err(SyncError::SecretOverlap(Box::new(SecretOverlapError {
                                path: manifest_path.display().to_string(),
                                first_rule: r1.name.clone(),
                                first_pattern: p1.raw().to_owned(),
                                second_rule: r2.name.clone(),
                                second_pattern: p2.raw().to_owned(),
                                depth: d1,
                                witness,
                            })));
                        }
                        OverlapCheck::BudgetExceeded => {
                            return Err(SyncError::manifest(
                                manifest_path,
                                format!(
                                    "could not prove secret rules '{}' ({}) and '{}' ({}) disjoint within search budget",
                                    r1.name,
                                    p1.raw(),
                                    r2.name,
                                    p2.raw()
                                ),
                            ));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn validate_identifier(kind: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("{kind} must not be empty"));
    }
    if value == "." || value == ".." || value.contains('/') || value.contains('\\') {
        return Err(format!("{kind} '{value}' must be a single path segment"));
    }
    if value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(format!(
            "{kind} '{value}' must not contain whitespace or control characters"
        ));
    }
    Ok(())
}

fn validate_plugin_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("secret plugin name must not be empty".to_owned());
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(format!(
            "invalid secret plugin name '{name}': only ASCII letters, digits, '-' and '_' are allowed"
        ));
    }
    Ok(())
}

/// Decides which folder-relative paths a sync skips. Unison prunes an ignored directory
/// together with everything below it, so a path is skipped when it or any ancestor is ignored by
/// name ([`is_ignored_by_guarded_sync`]) or excluded by the manifest. Directory decisions are
/// cached because every path below a directory consults them.
pub struct SyncPathFilter<'a> {
    manifest: &'a ValidatedManifest,
    guarded: bool,
    dirs: HashMap<String, bool>,
}

impl SyncPathFilter<'_> {
    /// True if sync never propagates `rel` or anything below it.
    pub fn skips(&mut self, rel: &str) -> bool {
        self.matches(rel)
            || rel
                .rfind('/')
                .is_some_and(|idx| self.skips_dir(&rel[..idx]))
    }

    fn skips_dir(&mut self, dir: &str) -> bool {
        if let Some(&skipped) = self.dirs.get(dir) {
            return skipped;
        }
        let skipped = self.skips(dir);
        self.dirs.insert(dir.to_owned(), skipped);
        skipped
    }

    fn matches(&self, rel: &str) -> bool {
        (self.guarded && is_ignored_by_guarded_sync(rel))
            || self.manifest.is_excluded_from_sync(rel)
    }
}

/// Reads `path` as UTF-8, refusing symlinks and anything that is not a regular file.
fn read_regular_file(path: &Path) -> Result<String, SyncError> {
    use rustix::fs::{Mode, OFlags};

    let not_regular = || {
        SyncError::manifest(
            path,
            format!("{MANIFEST_FILE} must be a regular file, not a symlink or special file"),
        )
    };
    // `O_NONBLOCK` keeps a FIFO planted as the manifest from blocking the open.
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = match rustix::fs::open(path, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::LOOP) => return Err(not_regular()),
        Err(err) => return Err(std::io::Error::from(err).into()),
    };
    let mut file = fs::File::from(fd);
    if !file.metadata()?.is_file() {
        return Err(not_regular());
    }
    let mut content = String::new();
    file.read_to_string(&mut content)?;
    Ok(content)
}

#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_file_refuses_symlinked_and_special_manifests() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("policy.toml");
        fs::write(&target, "exclude = []\n").unwrap();

        let regular = tmp.path().join("regular.toml");
        fs::write(&regular, "exclude = []\n").unwrap();
        assert!(ValidatedManifest::load_file(&regular).is_ok());

        let link = tmp.path().join(MANIFEST_FILE);
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = ValidatedManifest::load_file(&link).unwrap_err().to_string();
        assert!(err.contains("must be a regular file"), "{err}");

        let dir = tmp.path().join("dir.toml");
        fs::create_dir(&dir).unwrap();
        let err = ValidatedManifest::load_file(&dir).unwrap_err().to_string();
        assert!(err.contains("must be a regular file"), "{err}");

        let fifo = tmp.path().join("fifo.toml");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )
        .unwrap();
        let err = ValidatedManifest::load_file(&fifo).unwrap_err().to_string();
        assert!(err.contains("must be a regular file"), "{err}");
    }

    #[test]
    fn parses_design_doc_manifest_and_resolves_secret_precedence() {
        let toml = r#"
exclude = ["locks/", "remote-locks/", "*.lock"]

[databases]
sqlite = ["private/**/*.db"]

[[secret]]
name   = "generic-auth"
paths  = ["auth/**"]
plugin = "report"

[[secret]]
name   = "microsoft"
paths  = ["auth/microsoft/**"]
plugin = "microsoft"
[secret.config]
tenant = "consumers"

[scan]
allow = ["fixtures/dummy.json"]

[group]
name    = "schedulelib"
members = ["~/.config/ScheduleLib"]
[group.hooks]
lock = "locks/foldersync.lock"
"#;
        let m = ValidatedManifest::parse_str(toml, Path::new("/tmp/app/.sync.toml")).unwrap();

        // Deeper fixed prefix (auth/microsoft/**, depth 2) beats auth/** (depth 1).
        let ms = m
            .classify_secret("auth/microsoft/token.json")
            .unwrap()
            .expect("should match microsoft");
        assert_eq!(ms.name, "microsoft");
        assert_eq!(ms.full_id("schedulelib"), "schedulelib/microsoft");

        let other = m
            .classify_secret("auth/other.json")
            .unwrap()
            .expect("should match generic-auth");
        assert_eq!(other.name, "generic-auth");

        // Secret rules beat exclude: even an excluded *.lock file inside auth/microsoft/ is still
        // classified as a secret, and both are excluded from sync and backups.
        let excluded_secret = m
            .classify_secret("auth/microsoft/session.lock")
            .unwrap()
            .expect("secret beats exclude");
        assert_eq!(excluded_secret.name, "microsoft");
        assert!(m.is_excluded_from_sync("auth/microsoft/token.json"));
        assert!(m.is_excluded_from_sync("__pycache__/x.pyc"));
        assert!(m.is_excluded_from_sync("locks/foldersync.lock"));
        assert!(!m.is_excluded_from_sync("data/events.json"));
    }

    #[test]
    fn rejects_equal_depth_overlapping_secret_rules() {
        let toml = r#"
[[secret]]
name   = "alpha"
paths  = ["auth/*.json"]
plugin = "microsoft"

[[secret]]
name   = "beta"
paths  = ["auth/token.*"]
plugin = "google"
"#;
        let err = ValidatedManifest::parse_str(toml, Path::new("/tmp/app/.sync.toml")).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("alpha") && msg.contains("beta"), "{msg}");
        assert!(msg.contains("equal fixed-prefix depth 1"), "{msg}");
    }

    #[test]
    fn allows_disjoint_equal_depth_secret_rules() {
        let toml = r#"
[[secret]]
name   = "microsoft"
paths  = ["auth/microsoft/**"]
plugin = "microsoft"

[[secret]]
name   = "google"
paths  = ["auth/google/**"]
plugin = "google"
"#;
        assert!(ValidatedManifest::parse_str(toml, Path::new("/tmp/app/.sync.toml")).is_ok());
    }

    #[test]
    fn databases_require_a_hook_mechanism() {
        let toml = r#"
[databases]
sqlite = ["data/*.db"]
"#;
        let err = ValidatedManifest::parse_str(toml, Path::new("/tmp/app/.sync.toml")).unwrap_err();
        assert!(err.to_string().contains("requires a lock"), "{err}");
    }

    #[test]
    fn hooks_pick_one_guard_and_exclude_what_must_not_sync() {
        let parse = |text: &str| ValidatedManifest::parse_str(text, Path::new(".sync.toml"));
        let m =
            parse("[hooks]\nlock = \"run/app.lock\"\n[databases]\nsqlite = [\"*.db\"]\n").unwrap();
        assert_eq!(m.app_guard, Some(AppGuard::Lock("run/app.lock".to_owned())));
        for skipped in ["run/app.lock", "d/x.db-wal", "x.db-shm", "x.db-journal"] {
            assert!(m.is_excluded_from_sync(skipped), "{skipped}");
            assert!(!m.is_database(skipped), "{skipped}");
        }
        assert!(m.is_database("d/x.db"));
        assert!(!m.is_excluded_from_sync("other/run/app.lock"));

        for lock in [
            "/run/lock",
            "../lock",
            "~/lock",
            "*.lock",
            "run/",
            "a//b",
            " ",
        ] {
            let hooks = format!("[hooks]\nlock = \"{lock}\"\n[databases]\nsqlite = [\"*.db\"]\n");
            assert!(parse(&hooks).is_err(), "{lock}");
        }
        for pattern in ["data/", "data/**", "data/*"] {
            let databases =
                format!("[hooks]\nlock = \"lock\"\n[databases]\nsqlite = [\"{pattern}\"]\n");
            assert!(parse(&databases).is_err(), "{pattern}");
        }
        assert!(parse("[hooks]\nstop = \"a\"\nstart = \"b\"\nlock = \"c\"\n").is_err());
    }

    #[test]
    fn rejects_duplicate_secret_names_and_bad_hooks() {
        let dup = r#"
[[secret]]
name = "ms"
paths = ["a/**"]
plugin = "microsoft"

[[secret]]
name = "ms"
paths = ["b/**"]
plugin = "microsoft"
"#;
        assert!(ValidatedManifest::parse_str(dup, Path::new(".sync.toml")).is_err());

        let half_hook = r#"
[hooks]
stop = "systemctl --user stop app"
"#;
        assert!(ValidatedManifest::parse_str(half_hook, Path::new(".sync.toml")).is_err());
    }

    #[test]
    fn parses_published_design_doc_manifest_example() {
        let doc = include_str!("../../../docs/design.md");
        let marker = "### Manifest: `.sync.toml` at the folder root";
        let after = doc.split_once(marker).expect("manifest section").1;
        let toml_start = after.split_once("```toml\n").expect("toml fence").1;
        let toml = toml_start.split_once("\n```").expect("closing fence").0;
        let manifest = ValidatedManifest::parse_str(toml, Path::new("docs/design.md"))
            .expect("docs/design.md .sync.toml example must parse");
        assert_eq!(manifest.secrets.len(), 1);
        assert_eq!(manifest.secrets[0].name, "microsoft");
    }

    #[test]
    fn deeper_third_rule_resolves_covered_overlap_and_still_catches_uncovered_tie() {
        // `x/[a]/*.json` and `x/?/a.json` (both depth 1) intersect exclusively on `x/a/a.json`,
        // which is strictly superseded by `x/a/a.json` (depth 3).
        let covered = r#"
[[secret]]
name   = "by-suffix"
paths  = ["x/[a]/*.json"]
plugin = "report"

[[secret]]
name   = "by-name"
paths  = ["x/?/a.json"]
plugin = "report"

[[secret]]
name   = "exact-tie-breaker"
paths  = ["x/a/a.json"]
plugin = "microsoft"
"#;
        let m = ValidatedManifest::parse_str(covered, Path::new(".sync.toml"))
            .expect("covered tie should be accepted");
        assert_eq!(
            m.classify_secret("x/a/a.json").unwrap().unwrap().name,
            "exact-tie-breaker"
        );

        // `x/[ab]/*.json` and `x/?/a.json` (both depth 1) intersect on `{x/a/a.json, x/b/a.json}`.
        // `x/a/a.json` is covered by the deeper rule, leaving `x/b/a.json` as an unresolved tie.
        let partial = r#"
[[secret]]
name   = "by-suffix"
paths  = ["x/[ab]/*.json"]
plugin = "report"

[[secret]]
name   = "by-name"
paths  = ["x/?/a.json"]
plugin = "report"

[[secret]]
name   = "only-a"
paths  = ["x/a/a.json"]
plugin = "microsoft"
"#;
        let err = ValidatedManifest::parse_str(partial, Path::new(".sync.toml")).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("by-suffix") && msg.contains("by-name"),
            "{msg}"
        );
        assert!(
            msg.contains("'x/b/a.json'"),
            "expected unresolved witness x/b/a.json: {msg}"
        );
    }
}
