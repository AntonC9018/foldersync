//! Git-aware sync: which paths of a folder sync may touch when it contains repositories, the
//! unpushed work on each host, and the repository setup `enroll` performs.
//!
//! Only files git ignores are synced; tracked files, other untracked files and `.git` never are.
//! The laptop's own ignore rules decide, because the control center is not trusted to say which
//! files are safe to overwrite. What the control center reports can only shrink that set.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{Seek as _, Write as _};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::error::SyncError;
use crate::manifest::{MANIFEST_FILE, ValidatedManifest};
use crate::ssh::{RemoteTransport, checked_stdout, shell_quote};
use crate::status::UnpushedWorkState;
use crate::unison::PlannedAction;

pub const GIT_DIR: &str = ".git";
const GITIGNORE: &str = ".gitignore";

/// Home-relative directory on the control center holding the bare repositories `enroll` creates
/// for folders without a remote.
const BARE_REPOS_DIR: &str = ".local/share/foldersync/git";
const REMOTE_NAME: &str = "origin";

/// Deadline for local-only git queries (index, ignore rules, status).
const QUERY_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Deadline for cloning, fetching and pushing during enrollment.
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(60 * 60);

/// Never created. Limiting Unison to this path makes it sync nothing, whereas giving it no path
/// at all would make it sync the whole folder.
const NO_PATH: &str = ".foldersync-no-such-path";

/// As the last component of a `-path` argument, Unison expands this name to everything in the
/// parent directory. It takes every other name literally.
const UNISON_WILDCARD: &str = "*";

/// Unison's update detection is quadratic in the number of `-path` arguments. Ignored directories
/// count once, so only thousands of individually ignored files reach this.
const MAX_SCOPE_PATHS: usize = 2_000;

/// Files and repositories one host holds in a folder, minus what sync skips anyway.
#[derive(Debug, Default)]
pub struct Replica {
    /// Folder-relative regular files.
    pub files: Vec<String>,
    /// Folder-relative repository roots (empty string for the folder itself).
    pub repos: BTreeSet<String>,
}

impl Replica {
    /// True if this host has the file `path`, or with a trailing `/` a directory with contents.
    fn holds(&self, path: &str) -> bool {
        match path.strip_suffix('/') {
            Some(dir) => {
                self.repos.contains(dir)
                    || self
                        .files
                        .iter()
                        .chain(&self.repos)
                        .any(|held| held.starts_with(path))
            }
            None => self.files.iter().any(|file| file == path),
        }
    }
}

/// The part of a folder a sync run may touch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncScope {
    /// No repositories: the whole folder.
    Everything,
    /// Only these folder-relative files and directories.
    Paths(BTreeSet<String>),
}

impl SyncScope {
    /// True if sync may propagate `rel`.
    #[must_use]
    pub fn contains(&self, rel: &str) -> bool {
        match self {
            Self::Everything => true,
            Self::Paths(paths) => {
                paths.contains(rel)
                    || rel
                        .match_indices('/')
                        .any(|(idx, _)| paths.contains(&rel[..idx]))
            }
        }
    }

    /// Refuses a Unison plan that reaches outside this scope.
    pub fn check_plan(&self, actions: &[PlannedAction]) -> Result<(), SyncError> {
        match actions.iter().find(|action| !self.contains(&action.path)) {
            Some(action) => Err(SyncError::refused(format!(
                "unison planned to sync '{}', which is outside the paths git allows; nothing was changed",
                action.path
            ))),
            None => Ok(()),
        }
    }

    /// Unison arguments limiting a run to this scope.
    #[must_use]
    pub fn unison_args(&self) -> Vec<OsString> {
        match self {
            Self::Everything => Vec::new(),
            Self::Paths(paths) => std::iter::once(NO_PATH)
                .chain(paths.iter().map(String::as_str))
                .inspect(|path| {
                    assert_ne!(
                        path.rsplit('/').next(),
                        Some(UNISON_WILDCARD),
                        "{path} would widen the scope"
                    );
                })
                .flat_map(|path| ["-path".into(), path.into()])
                .collect(),
        }
    }
}

/// What git means for one sync run of a folder.
#[derive(Debug)]
pub struct GitPlan {
    pub scope: SyncScope,
    /// Work that has not reached the other host through git, per repository and host.
    pub unpushed: Vec<UnpushedWorkState>,
}

/// One folder on both hosts, as git sees it.
#[derive(Debug, Clone, Copy)]
pub struct GitFolder<'a> {
    pub laptop_root: &'a Path,
    pub laptop_name: &'a str,
    pub rel_home: &'a str,
    pub transport: &'a RemoteTransport,
    pub server_name: &'a str,
}

/// Host a repository query runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    Laptop,
    Server,
}

impl GitFolder<'_> {
    /// Decides which paths may sync, from both hosts' listings, and collects unpushed work.
    ///
    /// A repository on only one host is left alone and reported: without the other host's index
    /// there is no telling which of its files belong to git.
    pub fn plan(&self, laptop: &Replica, server: &Replica) -> Result<GitPlan, SyncError> {
        if laptop.repos.is_empty() && server.repos.is_empty() {
            return Ok(GitPlan {
                scope: SyncScope::Everything,
                unpushed: Vec::new(),
            });
        }
        let mut unpushed = Vec::new();
        let mut repos = BTreeMap::new();
        for root in laptop.repos.union(&server.repos) {
            if !laptop.repos.contains(root) || !server.repos.contains(root) {
                let host = if laptop.repos.contains(root) {
                    self.laptop_name
                } else {
                    self.server_name
                };
                unpushed.push(UnpushedWorkState {
                    host: host.to_owned(),
                    commits_ahead: 0,
                    dirty: false,
                    summary: format!(
                        "{}: exists only on this host, so its files are not synced",
                        repo_label(root)
                    ),
                });
                repos.insert(root.clone(), RepoRules::Skipped);
                continue;
            }
            let mut tracked = self.tracked_files(Side::Laptop, root)?;
            tracked.extend(self.tracked_files(Side::Server, root)?);
            repos.insert(root.clone(), RepoRules::new(tracked));
            for (side, host) in [
                (Side::Laptop, self.laptop_name),
                (Side::Server, self.server_name),
            ] {
                unpushed.extend(self.unpushed_work(side, host, root)?);
            }
        }

        let mut tree = Dir::default();
        for root in repos.keys().filter(|root| !root.is_empty()) {
            tree.dir_at(root).is_repo = true;
        }
        for file in laptop.files.iter().chain(&server.files) {
            tree.add_file(file);
        }
        let mut queries = BTreeMap::new();
        tree.collect_queries("", "", self.laptop_root, &mut queries);
        for (root, rules) in &mut repos {
            if let RepoRules::Synced { ignored, .. } = rules
                && let Some(paths) = queries.get(root)
            {
                *ignored = self.ignored_paths(root, paths)?;
            }
        }
        let mut selection = Selection::default();
        tree.select("", None, &repos, &mut selection);
        let Selection { paths, skipped } = selection;
        unpushed.extend(skipped.into_iter().map(|(path, reason)| {
            let host = if laptop.holds(&path) {
                self.laptop_name
            } else {
                self.server_name
            };
            UnpushedWorkState {
                host: host.to_owned(),
                commits_ahead: 0,
                dirty: false,
                summary: format!("{path}: {reason}, so it is not synced"),
            }
        }));
        if paths.len() > MAX_SCOPE_PATHS {
            return Err(SyncError::refused(format!(
                "git ignores {} separate files here, more than Unison can sync ({MAX_SCOPE_PATHS}); ignore their directories instead, or `exclude` them in .sync.toml",
                paths.len()
            )));
        }
        Ok(GitPlan {
            scope: SyncScope::Paths(paths),
            unpushed,
        })
    }

    /// Runs a script inside the repository at `root` on one host. Git must find the repository at
    /// that exact directory; it never falls back to one further up.
    fn run_in_repo(
        &self,
        side: Side,
        root: &str,
        script: &str,
        timeout: Duration,
    ) -> Result<Vec<u8>, SyncError> {
        let label = format!("git in {}", repo_label(root));
        let guarded = format!(
            "GIT_CEILING_DIRECTORIES=$(dirname -- \"$(pwd -P)\") && export GIT_CEILING_DIRECTORIES \
             && export GIT_OPTIONAL_LOCKS=0 GIT_TERMINAL_PROMPT=0 && {script}"
        );
        match side {
            Side::Laptop => checked_stdout(
                laptop_command("sh")
                    .current_dir(self.laptop_root.join(root))
                    .args(["-c", &guarded]),
                Stdio::null(),
                &label,
                timeout,
            ),
            Side::Server => {
                let dir = shell_quote(&join_rel(self.rel_home, root))?;
                self.transport.run_script(
                    &format!("{label} on {}", self.server_name),
                    &format!("cd \"$HOME/\"{dir} && {guarded}"),
                    timeout,
                )
            }
        }
    }

    /// Files in the index of the repository at `root`, as folder-relative paths.
    fn tracked_files(&self, side: Side, root: &str) -> Result<HashSet<String>, SyncError> {
        let out = self.run_in_repo(side, root, "git ls-files -z", QUERY_TIMEOUT)?;
        Ok(nul_separated(&out)
            .map(|path| join_rel(root, &path))
            .collect())
    }

    /// Commits on no remote branch and uncommitted changes to tracked files, if any.
    fn unpushed_work(
        &self,
        side: Side,
        host: &str,
        root: &str,
    ) -> Result<Option<UnpushedWorkState>, SyncError> {
        let out = self.run_in_repo(
            side,
            root,
            "if git rev-parse -q --verify HEAD >/dev/null; \
             then git rev-list --count HEAD --not --remotes; else echo 0; fi \
             && git status --porcelain --untracked-files=no",
            QUERY_TIMEOUT,
        )?;
        let text = String::from_utf8_lossy(&out);
        let mut lines = text.lines();
        let commits_ahead: usize = lines
            .next()
            .and_then(|count| count.trim().parse().ok())
            .ok_or_else(|| {
                SyncError::refused(format!(
                    "unexpected output from git in {} on {host}",
                    repo_label(root)
                ))
            })?;
        let changes = lines.count();
        let parts: Vec<String> = [
            (commits_ahead, "unpushed commit"),
            (changes, "uncommitted change"),
        ]
        .into_iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, what)| format!("{n} {what}{}", if n == 1 { "" } else { "s" }))
        .collect();
        Ok((!parts.is_empty()).then(|| UnpushedWorkState {
            host: host.to_owned(),
            commits_ahead,
            dirty: changes > 0,
            summary: format!(
                "{}: {}; the hosts may run different code",
                repo_label(root),
                parts.join(", ")
            ),
        }))
    }

    /// Asks the laptop's git which of `paths` (folder-relative; directories end with `/`) the
    /// repository at `root` has ignore rules for, tracked or not.
    fn ignored_paths(&self, root: &str, paths: &[String]) -> Result<HashSet<String>, SyncError> {
        let mut input = tempfile::tempfile()?;
        for path in paths {
            let rel = path
                .strip_prefix(root)
                .map_or(path.as_str(), |rest| rest.trim_start_matches('/'));
            // `./` keeps a leading `:` or `-` from being read as pathspec magic or an option.
            write!(input, "./{rel}\0")?;
        }
        input.rewind()?;
        let repo = self.laptop_root.join(root);
        let out = check_ignore(&repo, input, &format!("git in {}", repo_label(root)))?;
        Ok(nul_separated(&out)
            .filter_map(|path| path.strip_prefix("./").map(|rel| join_rel(root, rel)))
            .collect())
    }

    /// Makes sure the control center has the folder's own repository, so tracked files travel
    /// through git and the first push can stick to ignored files. A repository without a remote
    /// gets a bare one on the control center first. A repository already there must have the same
    /// `origin` a clone would get, or none, which is then added.
    pub fn prepare_enrollment(
        &self,
        folder_id: &str,
        manifest: &ValidatedManifest,
    ) -> Result<(), SyncError> {
        let url = self.laptop_remote_url()?;
        let bare = match &url {
            Some(url) => self.managed_repo(url)?,
            None => Some(format!("{BARE_REPOS_DIR}/{folder_id}.git")),
        };
        let (clone_from, branch) = match (bare, url) {
            (Some(bare), url) => {
                self.refuse_committed_secrets(manifest)?;
                let branch = self.publish_to_bare_repo(&bare, url.is_none())?;
                (format!("\"$HOME/\"{}", shell_quote(&bare)?), Some(branch))
            }
            (None, None) => unreachable!("a repository without a remote gets a bare one"),
            (None, Some(url)) => {
                let url = without_user_name(&url).ok_or_else(|| {
                    SyncError::refused(format!(
                        "the git remote of {} has a password in its URL, which cloning would send to {}; move it to a credential helper",
                        self.laptop_root.display(),
                        self.server_name
                    ))
                })?;
                (shell_quote(&url)?, None)
            }
        };
        let branch_arg = branch
            .map(|b| shell_quote(&b).map(|b| format!("--branch {b} ")))
            .transpose()?
            .unwrap_or_default();
        self.transport.run_script(
            &format!("git clone on {}", self.server_name),
            &format!(
                "dir=\"$HOME/\"{dir}; from={clone_from}; export GIT_TERMINAL_PROMPT=0; \
                 if [ -e \"$dir/{GIT_DIR}\" ]; then \
                 repo() {{ git --git-dir=\"$dir/{GIT_DIR}\" \"$@\"; }}; \
                 url=$(repo config --get remote.{REMOTE_NAME}.url || true); \
                 if [ \"$url\" = \"$from\" ]; then exit 0; fi; \
                 if [ -n \"$url\" ]; then \
                 echo \"the remote {REMOTE_NAME} of ~/\"{dir}\" is not $from; correct or remove it first\" >&2; exit 1; fi; \
                 repo remote add {REMOTE_NAME} \"$from\" || exit 1; \
                 repo fetch -q {REMOTE_NAME} && exit 0; \
                 repo remote remove {REMOTE_NAME}; exit 1; fi; \
                 if [ -d \"$dir\" ] && [ -n \"$(ls -A -- \"$dir\")\" ]; then \
                 echo \"~/\"{dir}\" has files but is not a git repository; move it aside first\" >&2; exit 1; fi; \
                 mkdir -p -- \"$(dirname -- \"$dir\")\" && git clone -q {branch_arg}-- \"$from\" \"$dir\"",
                dir = shell_quote(self.rel_home)?,
            ),
            TRANSFER_TIMEOUT,
        )?;
        Ok(())
    }

    /// URL of the current branch's remote, or of `origin`, or of the first remote.
    fn laptop_remote_url(&self) -> Result<Option<String>, SyncError> {
        let out = self.run_in_repo(
            Side::Laptop,
            "",
            "branch=$(git symbolic-ref -q --short HEAD || true); \
             name=$(git config --get \"branch.$branch.remote\" || true); \
             if [ -z \"$name\" ] || [ \"$name\" = . ]; then \
             name=$(git remote | grep -x origin || git remote | head -n 1); fi; \
             if [ -n \"$name\" ]; then git remote get-url -- \"$name\"; fi",
            QUERY_TIMEOUT,
        )?;
        let url = String::from_utf8_lossy(&out).trim().to_owned();
        Ok((!url.is_empty()).then_some(url))
    }

    /// Home-relative path of the bare repository `url` names, if foldersync manages it.
    fn managed_repo(&self, url: &str) -> Result<Option<String>, SyncError> {
        let prefix = self.transport.git_url(BARE_REPOS_DIR)?;
        Ok(url
            .strip_prefix(&prefix)
            .filter(|rest| rest.starts_with('/'))
            .map(|rest| format!("{BARE_REPOS_DIR}{rest}")))
    }

    /// Fails if any commit that publishing would push holds a file the manifest calls a secret.
    fn refuse_committed_secrets(&self, manifest: &ValidatedManifest) -> Result<(), SyncError> {
        if manifest.secrets.is_empty() {
            return Ok(());
        }
        // `-c` lists what a merge itself added; the rest shows in the merged commits.
        let out = self.run_in_repo(
            Side::Laptop,
            "",
            "export GIT_NO_REPLACE_OBJECTS=1; \
             commits=$(git rev-list --branches --tags) && printf '%s\\n' \"$commits\" \
             | git diff-tree --stdin --root -r -c --no-renames --no-commit-id --name-only -z",
            QUERY_TIMEOUT,
        )?;
        let is_secret = |path: &str| {
            let dirs = path.match_indices('/').map(|(idx, _)| &path[..idx]);
            std::iter::once(path)
                .chain(dirs)
                .any(|part| manifest.secrets.iter().any(|secret| secret.matches(part)))
        };
        match nul_separated(&out).find(|path| is_secret(path)) {
            Some(path) => Err(SyncError::refused(format!(
                "'{path}' is a [[secret]] in {MANIFEST_FILE}, but the git history of {} holds it, and pushing would send it to {}; remove it from every branch and tag first",
                self.laptop_root.display(),
                self.server_name
            ))),
            None => Ok(()),
        }
    }

    /// Creates the bare repository if needed and pushes the laptop's branches and tags while it is
    /// empty. With `add_remote`, always pushes them and makes it the laptop's `origin`, unless it
    /// holds history the laptop lacks. Returns the current branch.
    fn publish_to_bare_repo(&self, bare: &str, add_remote: bool) -> Result<String, SyncError> {
        let head = self.run_in_repo(
            Side::Laptop,
            "",
            "git symbolic-ref -q --short HEAD && git rev-parse -q --verify HEAD >/dev/null",
            QUERY_TIMEOUT,
        );
        let branch = match head {
            Ok(out) => String::from_utf8_lossy(&out).trim().to_owned(),
            Err(SyncError::CommandFailed { .. }) => {
                return Err(SyncError::refused(format!(
                    "{} has no remote, and no branch with a commit is checked out; commit first, so the control center can get the code",
                    self.laptop_root.display()
                )));
            }
            Err(err) => return Err(err),
        };
        let quoted_branch = shell_quote(&branch)?;
        let created = self.transport.run_script(
            &format!("git init on {}", self.server_name),
            &format!(
                "bare=\"$HOME/\"{bare}; \
                 if [ ! -e \"$bare/HEAD\" ]; then \
                 mkdir -p -- \"$(dirname -- \"$bare\")\" \
                 && git init -q --bare --initial-branch={quoted_branch} -- \"$bare\" || exit 1; fi; \
                 git --git-dir=\"$bare\" for-each-ref --count=1",
                bare = shell_quote(bare)?,
            ),
            QUERY_TIMEOUT,
        )?;

        let url = shell_quote(&self.transport.git_url(bare)?)?;
        let ssh = self
            .transport
            .git_ssh_command()
            .map(|command| shell_quote(&command))
            .transpose()?;
        let mut steps = Vec::new();
        if let Some(ssh) = &ssh {
            steps.push(format!("export GIT_SSH_COMMAND={ssh}"));
        }
        if add_remote {
            // A leftover of another repository may share no branch name, so the push alone would not
            // fail on it.
            let message = shell_quote(&format!(
                "~/{bare} on {} already holds other commits; move it aside first",
                self.server_name
            ))?;
            steps.push(format!(
                "heads=$(git ls-remote --heads {url}) && printf '%s\\n' \"$heads\" \
                 | while read -r commit _; do \
                 [ -z \"$commit\" ] || git cat-file -e \"$commit\" 2>/dev/null \
                 || {{ echo {message} >&2; exit 1; }}; done"
            ));
        }
        if created.is_empty() || add_remote {
            steps.push(format!(
                "git push -q {url} 'refs/heads/*:refs/heads/*' 'refs/tags/*:refs/tags/*'"
            ));
        }
        if add_remote {
            // Only after the push, so a failed enrollment leaves the repository as it was.
            steps.push(format!("git remote add {REMOTE_NAME} {url}"));
            if let Some(ssh) = &ssh {
                steps.push(format!("git config core.sshCommand {ssh}"));
            }
        }
        steps.push(format!("git fetch -q {REMOTE_NAME}"));
        if add_remote {
            steps.push(format!(
                "git branch -q --set-upstream-to={REMOTE_NAME}/{quoted_branch} {quoted_branch}"
            ));
        }
        self.run_in_repo(Side::Laptop, "", &steps.join(" && "), TRANSFER_TIMEOUT)?;
        Ok(branch)
    }
}

/// How sync treats the files of one repository.
#[derive(Debug)]
enum RepoRules {
    /// On one host only.
    Skipped,
    Synced {
        /// Paths the laptop's ignore rules match, tracked or not; directories end with `/`.
        ignored: HashSet<String>,
        /// Files in either host's index.
        tracked: HashSet<String>,
        /// Every directory above a tracked file.
        tracked_dirs: HashSet<String>,
    },
}

impl RepoRules {
    fn new(tracked: HashSet<String>) -> Self {
        let tracked_dirs = tracked
            .iter()
            .flat_map(|path| {
                path.match_indices('/')
                    .map(|(idx, _)| path[..idx].to_owned())
            })
            .collect();
        Self::Synced {
            ignored: HashSet::new(),
            tracked,
            tracked_dirs,
        }
    }
}

/// Both hosts' files of a folder as one tree.
#[derive(Debug, Default)]
struct Dir {
    is_repo: bool,
    /// A symlink on the laptop: sync ignores symlinks, so nothing below it is reachable.
    is_link: bool,
    dirs: BTreeMap<String, Dir>,
    files: BTreeSet<String>,
}

impl Dir {
    fn dir_at(&mut self, path: &str) -> &mut Self {
        path.split('/').fold(self, |dir, name| {
            dir.dirs.entry(name.to_owned()).or_default()
        })
    }

    fn add_file(&mut self, path: &str) {
        let (dir, name) = match path.rsplit_once('/') {
            Some((parent, name)) => (self.dir_at(parent), name),
            None => (self, path),
        };
        dir.files.insert(name.to_owned());
    }

    fn holds_repo(&self) -> bool {
        self.is_repo || self.dirs.values().any(Self::holds_repo)
    }

    /// Groups every path below `path` by the repository it belongs to, marking symlinked
    /// directories, which git refuses to look through.
    fn collect_queries(
        &mut self,
        path: &str,
        repo: &str,
        laptop_root: &Path,
        queries: &mut BTreeMap<String, Vec<String>>,
    ) {
        let group = queries.entry(repo.to_owned()).or_default();
        group.extend(self.files.iter().map(|name| join_rel(path, name)));
        for (name, dir) in &mut self.dirs {
            let child = join_rel(path, name);
            dir.is_link = fs::symlink_metadata(laptop_root.join(&child))
                .is_ok_and(|meta| meta.file_type().is_symlink());
            if dir.is_link {
                continue;
            }
            if dir.is_repo {
                dir.collect_queries(&child, &child, laptop_root, queries);
            } else {
                queries
                    .entry(repo.to_owned())
                    .or_default()
                    .push(format!("{child}/"));
                dir.collect_queries(&child, repo, laptop_root, queries);
            }
        }
    }

    /// Selects the paths below `path` that sync may touch, naming whole directories where
    /// possible. `rules` belong to the closest repository above, if there is one.
    fn select(
        &self,
        path: &str,
        rules: Option<&RepoRules>,
        repos: &BTreeMap<String, RepoRules>,
        selection: &mut Selection,
    ) {
        let rules = repos.get(path).or(rules);
        if matches!(rules, Some(RepoRules::Skipped)) {
            // Repositories nested in a skipped one are as unknown as the rest of it.
            return;
        }
        let file_syncs = |name: &String, file: &str| match rules {
            // Ignore rules belong to git even where they are themselves ignored: a synced one
            // would let the control center change what the laptop's git ignores.
            Some(RepoRules::Synced {
                ignored, tracked, ..
            }) => name != GITIGNORE && ignored.contains(file) && !tracked.contains(file),
            Some(RepoRules::Skipped) => false,
            None => true,
        };
        for name in &self.files {
            let file = join_rel(path, name);
            if self.dirs.contains_key(name) || !file_syncs(name, &file) {
                continue;
            }
            if name == UNISON_WILDCARD {
                selection
                    .skipped
                    .insert(file, "Unison reads this name as a wildcard");
            } else {
                selection.paths.insert(file);
            }
        }
        for (name, dir) in &self.dirs {
            let child = join_rel(path, name);
            // Git cannot re-include anything below an ignored directory, so all of it may sync
            // unless a file there was tracked anyway or a nested repository has its own rules.
            let whole = !dir.holds_repo()
                && name != UNISON_WILDCARD
                && match rules {
                    Some(RepoRules::Synced {
                        ignored,
                        tracked_dirs,
                        ..
                    }) => ignored.contains(&format!("{child}/")) && !tracked_dirs.contains(&child),
                    Some(RepoRules::Skipped) => false,
                    None => true,
                };
            // A submodule's directory is tracked by the repository around it.
            let tracked = !dir.is_repo
                && matches!(rules, Some(RepoRules::Synced { tracked, .. }) if tracked.contains(&child));
            let replaces_file = self.files.contains(name) && !(whole && file_syncs(name, &child));
            if tracked || replaces_file {
                selection.skipped.insert(
                    format!("{child}/"),
                    "a directory here but not in git or on the other host",
                );
            } else if dir.is_link {
                // Nothing below it is reachable.
            } else if whole {
                selection.paths.insert(child);
            } else {
                dir.select(&child, rules, repos, selection);
            }
        }
    }
}

/// What sync does with the paths of a folder.
#[derive(Debug, Default)]
struct Selection {
    /// Files and whole directories that sync.
    paths: BTreeSet<String>,
    /// Paths it leaves alone for a reason the user should see. Directories end with `/`.
    skipped: BTreeMap<String, &'static str>,
}

/// Runs `git check-ignore` in `repo` over the NUL-separated paths in `input`.
fn check_ignore(repo: &Path, input: File, label: &str) -> Result<Vec<u8>, SyncError> {
    let mut cmd = laptop_command("sh");
    if let Some(parent) = repo.parent() {
        cmd.env("GIT_CEILING_DIRECTORIES", parent);
    }
    // Without `--no-index` git matches the paths against the index as globs, so `k*.db` counts as
    // tracked if `keep.db` is, and it refuses paths inside submodules. Exit status 1 only means that
    // nothing is ignored.
    cmd.current_dir(repo).args([
        "-c",
        "git check-ignore --no-index --stdin -z || [ $? -eq 1 ]",
    ]);
    checked_stdout(&mut cmd, Stdio::from(input), label, QUERY_TIMEOUT)
}

/// A command free of `GIT_*` variables, which would point git at another repository.
fn laptop_command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GIT_") {
            cmd.env_remove(&key);
        }
    }
    cmd
}

/// `url` for use on another host, or `None` if it holds a password. The user name of an HTTP(S) URL
/// is dropped: it may be an access token, and the other host has its own credentials.
fn without_user_name(url: &str) -> Option<String> {
    let Some((scheme, rest)) = ["https://", "http://"]
        .into_iter()
        .find_map(|scheme| Some((scheme, url.strip_prefix(scheme)?)))
    else {
        return Some(url.to_owned());
    };
    let (authority, path) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    match authority.rsplit_once('@') {
        Some((user, _)) if user.contains(':') => None,
        Some((_, host)) => Some(format!("{scheme}{host}{path}")),
        None => Some(url.to_owned()),
    }
}

fn nul_separated(bytes: &[u8]) -> impl Iterator<Item = String> {
    bytes
        .split(|&b| b == 0)
        .filter(|item| !item.is_empty())
        .map(|item| String::from_utf8_lossy(item).into_owned())
}

fn join_rel(dir: &str, name: &str) -> String {
    match (dir, name) {
        ("", _) => name.to_owned(),
        (_, "") => dir.to_owned(),
        _ => format!("{dir}/{name}"),
    }
}

fn repo_label(root: &str) -> String {
    if root.is_empty() {
        "repository".to_owned()
    } else {
        format!("repository {root}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_for_the_other_host_carry_no_credentials() {
        for (url, shared) in [
            ("https://github.com/a/b", Some("https://github.com/a/b")),
            (
                "https://anton@github.com/a/b",
                Some("https://github.com/a/b"),
            ),
            ("https://ghp_token@github.com", Some("https://github.com")),
            ("http://me@host:8080/a@b:c", Some("http://host:8080/a@b:c")),
            ("https://host:8443/a", Some("https://host:8443/a")),
            ("https://anton:secret@github.com/a/b", None),
            ("https://x:p@ss@github.com/a/b", None),
            ("ssh://git@github.com/a/b", Some("ssh://git@github.com/a/b")),
            ("git@github.com:a/b", Some("git@github.com:a/b")),
        ] {
            assert_eq!(without_user_name(url).as_deref(), shared, "{url}");
        }
    }
}
