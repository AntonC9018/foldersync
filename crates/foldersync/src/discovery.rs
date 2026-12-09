//! Discovery of `.sync.toml` folders across configured roots using `walkdir`, stopping at the
//! first manifest and treating any nested manifest or traversal error as an error.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use crate::config::{folder_storage_key, home_dir, realpath_lossy, relative_to_home};
use crate::error::SyncError;
use crate::manifest::{MANIFEST_FILE, ValidatedManifest};

const SKIP_DIRS: &[&str] = &[
    ".git",
    "__pycache__",
    ".venv",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".hypothesis",
    "node_modules",
    "target",
    ".direnv",
];

/// A discovered folder with a validated `.sync.toml` manifest.
#[derive(Debug, Clone)]
pub struct DiscoveredFolder {
    pub id: String,
    pub path: PathBuf,
    pub rel_home: String,
    pub manifest: ValidatedManifest,
}

/// Scans `roots` for `.sync.toml` manifests. Stops registering subtrees at the first manifest
/// found, propagates directory-traversal errors, and returns `SyncError::NestedManifest` if any
/// manifest exists beneath another.
pub fn discover_folders(roots: &[PathBuf]) -> Result<Vec<DiscoveredFolder>, SyncError> {
    discover_folders_with_known(roots, &HashMap::new())
}

/// Like [`discover_folders`], while preserving already-accepted IDs in `known_ids_by_path`.
pub fn discover_folders_with_known<S: std::hash::BuildHasher>(
    roots: &[PathBuf],
    known_ids_by_path: &HashMap<PathBuf, String, S>,
) -> Result<Vec<DiscoveredFolder>, SyncError> {
    let mut found: BTreeMap<PathBuf, ValidatedManifest> = BTreeMap::new();

    for root in roots {
        let canon_root = realpath_lossy(root);
        if !canon_root.is_dir() {
            continue;
        }
        let mut iter = WalkDir::new(&canon_root)
            .follow_links(false)
            .sort_by_file_name()
            .into_iter();
        while let Some(entry_res) = iter.next() {
            let entry = entry_res.map_err(|e| walk_err(&e))?;
            if !entry.file_type().is_dir() || entry.file_type().is_symlink() {
                continue;
            }
            if entry.depth() > 0
                && entry
                    .file_name()
                    .to_str()
                    .is_some_and(|n| SKIP_DIRS.contains(&n))
            {
                iter.skip_current_dir();
                continue;
            }
            let dir = realpath_lossy(entry.path());
            let manifest_path = dir.join(MANIFEST_FILE);
            if manifest_entry_exists(&manifest_path) {
                if let std::collections::btree_map::Entry::Vacant(slot) = found.entry(dir) {
                    let manifest = ValidatedManifest::load_file(&manifest_path)?;
                    if let Some(nested) = find_nested_manifest(slot.key(), &manifest)? {
                        return Err(SyncError::NestedManifest {
                            outer: slot.key().clone(),
                            inner: nested,
                        });
                    }
                    slot.insert(manifest);
                }
                iter.skip_current_dir();
            }
        }
    }

    // Check across overlapping roots: no discovered folder may be an ancestor of another.
    let paths: Vec<PathBuf> = found.keys().cloned().collect();
    for i in 0..paths.len() {
        for j in (i + 1)..paths.len() {
            if paths[j].starts_with(&paths[i]) {
                return Err(SyncError::NestedManifest {
                    outer: paths[i].clone(),
                    inner: paths[j].join(MANIFEST_FILE),
                });
            }
        }
    }

    let home = realpath_lossy(&home_dir());
    let mut folders: Vec<DiscoveredFolder> = found
        .into_iter()
        .map(|(path, manifest)| {
            let rel_home = relative_to_home(&path).unwrap_or_else(|_| {
                path.strip_prefix(&home).map_or_else(
                    |_| path.to_string_lossy().into_owned(),
                    |p| p.to_string_lossy().into_owned(),
                )
            });
            let id = known_ids_by_path
                .get(&path)
                .cloned()
                .unwrap_or_else(|| preferred_folder_id(&path, &rel_home, &manifest));
            DiscoveredFolder {
                id,
                path,
                rel_home,
                manifest,
            }
        })
        .collect();

    let mut counts: HashMap<String, usize> = HashMap::new();
    for f in &folders {
        *counts.entry(f.id.clone()).or_insert(0) += 1;
    }
    for f in &mut folders {
        if counts.get(&f.id).copied().unwrap_or(0) > 1 && !known_ids_by_path.contains_key(&f.path) {
            f.id = folder_storage_key(&f.rel_home);
        }
    }

    // Verify all final folder IDs are unique after disambiguation.
    let mut final_ids: HashMap<&str, &Path> = HashMap::new();
    for f in &folders {
        if let Some(prev) = final_ids.insert(f.id.as_str(), f.path.as_path()) {
            return Err(SyncError::refused(format!(
                "duplicate folder ID '{}' for {} and {} (set an explicit `name` in .sync.toml)",
                f.id,
                prev.display(),
                f.path.display()
            )));
        }
    }

    folders.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.path.cmp(&b.path)));
    Ok(folders)
}

/// Computes the preferred (non-disambiguated) folder ID from a manifest and path.
#[must_use]
pub fn preferred_folder_id(path: &Path, rel_home: &str, manifest: &ValidatedManifest) -> String {
    manifest
        .raw
        .name
        .clone()
        .or_else(|| manifest.raw.group.as_ref().map(|g| g.name.clone()))
        .or_else(|| {
            path.file_name()
                .and_then(|n| n.to_str())
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| rel_home.to_owned())
}

/// Checks whether any subdirectory strictly inside `dir` contains a nested `.sync.toml`.
/// Propagates directory-traversal errors so an unreadable child cannot hide a nested manifest.
///
/// Directories that `manifest` (the folder's own) keeps out of sync are not part of the synced
/// tree, so a manifest inside one is not nested and they are never read.
pub fn find_nested_manifest(
    dir: &Path,
    manifest: &ValidatedManifest,
) -> Result<Option<PathBuf>, SyncError> {
    let mut filter = manifest.sync_path_filter();
    let iter = WalkDir::new(dir)
        .min_depth(1)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| {
            e.path()
                .strip_prefix(dir)
                .ok()
                .and_then(Path::to_str)
                .is_none_or(|rel| !filter.skips(rel))
        });
    for entry_res in iter {
        let entry = entry_res.map_err(|e| walk_err(&e))?;
        if entry.file_type().is_dir() && !entry.file_type().is_symlink() {
            let candidate = entry.path().join(MANIFEST_FILE);
            if manifest_entry_exists(&candidate) {
                return Ok(Some(candidate));
            }
        }
    }
    Ok(None)
}

/// Whether anything at all sits at `path`, without following symlinks.
///
/// A dangling symlink or FIFO named `.sync.toml` must not be skipped as "no manifest": it is
/// reported (and refused when loaded) so a folder never silently drops out of sync.
fn manifest_entry_exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn walk_err(err: &walkdir::Error) -> SyncError {
    let path = err
        .path()
        .map_or_else(|| "<unknown>".to_owned(), |p| p.display().to_string());
    SyncError::Io(std::io::Error::new(
        err.io_error()
            .map_or(std::io::ErrorKind::Other, std::io::Error::kind),
        format!("cannot traverse {path}: {err}"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::LockedDir;

    #[test]
    fn discovers_manifests_and_rejects_nested_manifests() {
        let tmp = tempfile::tempdir().unwrap();
        let app_a = tmp.path().join("apps/alpha");
        let app_b = tmp.path().join("apps/beta");
        fs::create_dir_all(&app_a).unwrap();
        fs::create_dir_all(&app_b).unwrap();
        fs::write(app_a.join(MANIFEST_FILE), "exclude = [\"*.tmp\"]\n").unwrap();
        fs::write(app_b.join(MANIFEST_FILE), "exclude = []\n").unwrap();

        let found = discover_folders(&[tmp.path().to_path_buf()]).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].id, "alpha");
        assert_eq!(found[1].id, "beta");

        let nested = app_a.join("child");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join(MANIFEST_FILE), "exclude = []\n").unwrap();

        let err = discover_folders(&[tmp.path().to_path_buf()]).unwrap_err();
        assert!(matches!(err, SyncError::NestedManifest { .. }), "{err}");
    }

    #[test]
    fn non_regular_manifests_fail_discovery_instead_of_being_skipped() {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("app");
        fs::create_dir_all(&app).unwrap();
        let manifest = app.join(MANIFEST_FILE);

        std::os::unix::fs::symlink(tmp.path().join("missing"), &manifest).unwrap();
        let err = discover_folders(&[tmp.path().to_path_buf()]).unwrap_err();
        assert!(err.to_string().contains("must be a regular file"), "{err}");

        fs::remove_file(&manifest).unwrap();
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &manifest,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )
        .unwrap();
        let err = discover_folders(&[tmp.path().to_path_buf()]).unwrap_err();
        assert!(err.to_string().contains("must be a regular file"), "{err}");

        // A dangling nested manifest still marks a nested folder.
        fs::remove_file(&manifest).unwrap();
        fs::write(&manifest, "exclude = []\n").unwrap();
        let child = app.join("child");
        fs::create_dir_all(&child).unwrap();
        std::os::unix::fs::symlink(tmp.path().join("missing"), child.join(MANIFEST_FILE))
            .unwrap();
        let err = discover_folders(&[tmp.path().to_path_buf()]).unwrap_err();
        assert!(matches!(err, SyncError::NestedManifest { .. }), "{err}");
    }

    #[test]
    fn rejects_nested_manifest_inside_direnv_but_ignores_default_cache_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let outer = tmp.path().join("outer");
        let direnv_nested = outer.join(".direnv/project");
        fs::create_dir_all(&direnv_nested).unwrap();
        fs::write(outer.join(MANIFEST_FILE), "exclude = []\n").unwrap();
        fs::write(direnv_nested.join(MANIFEST_FILE), "exclude = []\n").unwrap();

        let err = discover_folders(&[tmp.path().to_path_buf()]).unwrap_err();
        assert!(matches!(err, SyncError::NestedManifest { .. }), "{err}");

        // A manifest in `node_modules` never syncs, so it is not a nested manifest.
        fs::remove_dir_all(outer.join(".direnv")).unwrap();
        let cache_nested = outer.join("node_modules/pkg");
        fs::create_dir_all(&cache_nested).unwrap();
        fs::write(cache_nested.join(MANIFEST_FILE), "exclude = []\n").unwrap();
        let found = discover_folders(&[tmp.path().to_path_buf()]).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].id, "outer");
    }

    #[test]
    fn nested_manifest_check_skips_excluded_dirs_but_not_unreadable_synced_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let outer = tmp.path().join("outer");
        fs::create_dir_all(outer.join("private/inner")).unwrap();
        fs::create_dir_all(outer.join("data")).unwrap();
        fs::write(outer.join(MANIFEST_FILE), "exclude = [\"private/\"]\n").unwrap();
        // A manifest the folder excludes from sync is not nested.
        fs::write(outer.join("private/inner").join(MANIFEST_FILE), "").unwrap();
        assert_eq!(
            discover_folders(&[tmp.path().to_path_buf()]).unwrap().len(),
            1
        );

        // Nor is an unreadable excluded directory a traversal error.
        let Some(_private) = LockedDir::lock(&outer.join("private")) else {
            return;
        };
        assert_eq!(
            discover_folders(&[tmp.path().to_path_buf()]).unwrap().len(),
            1
        );

        // An unreadable synced directory could hide a nested manifest, so it still fails.
        let _data = LockedDir::lock(&outer.join("data")).unwrap();
        let err = discover_folders(&[tmp.path().to_path_buf()]).unwrap_err();
        assert!(err.to_string().contains("data"), "{err}");
    }

    #[test]
    fn detects_nested_manifests_across_overlapping_roots() {
        let tmp = tempfile::tempdir().unwrap();
        let outer = tmp.path().join("outer");
        let inner = outer.join("sub");
        fs::create_dir_all(&inner).unwrap();
        fs::write(outer.join(MANIFEST_FILE), "exclude = []\n").unwrap();
        fs::write(inner.join(MANIFEST_FILE), "exclude = []\n").unwrap();

        let err = discover_folders(&[inner, outer]).unwrap_err();
        assert!(matches!(err, SyncError::NestedManifest { .. }), "{err}");
    }

    #[test]
    fn rejects_remaining_duplicate_ids_after_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let a = tmp.path().join("alpha");
        let b = tmp.path().join("beta");
        let c = tmp.path().join("gamma");
        for d in [&a, &b, &c] {
            fs::create_dir_all(d).unwrap();
        }
        // Two folders share explicit name `"shared"`, so both fall back to `rel_home`.
        fs::write(a.join(MANIFEST_FILE), "name = \"shared\"\n").unwrap();
        fs::write(b.join(MANIFEST_FILE), "name = \"shared\"\n").unwrap();
        fs::write(c.join(MANIFEST_FILE), "exclude = []\n").unwrap();

        // When `known_ids_by_path` forces `gamma` onto the exact same ID as `alpha`'s fallback,
        // discovery must reject the remaining duplicate ID. Build the key from the same relative
        // home path discovery uses, including its absolute fallback outside home.
        let alpha_path = realpath_lossy(&a);
        let alpha_rel_home = relative_to_home(&alpha_path)
            .unwrap_or_else(|_| alpha_path.to_string_lossy().into_owned());
        let mut known = HashMap::new();
        known.insert(realpath_lossy(&c), folder_storage_key(&alpha_rel_home));
        let err = discover_folders_with_known(&[tmp.path().to_path_buf()], &known).unwrap_err();
        assert!(err.to_string().contains("duplicate folder ID"), "{err}");
    }
}
