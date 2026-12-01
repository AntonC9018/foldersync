//! Discovery of `.sync.toml` folders across configured roots using `walkdir`, stopping at the
//! first manifest and treating any nested manifest as an error.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use walkdir::WalkDir;

use crate::config::{home_dir, realpath_lossy, relative_to_home};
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
/// found, and returns `SyncError::NestedManifest` if any manifest exists beneath another.
pub fn discover_folders(roots: &[PathBuf]) -> Result<Vec<DiscoveredFolder>, SyncError> {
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
        while let Some(entry) = iter.next() {
            let Ok(entry) = entry else { continue };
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
            if manifest_path.is_file() {
                if let std::collections::btree_map::Entry::Vacant(slot) = found.entry(dir) {
                    let manifest = ValidatedManifest::load_file(&manifest_path)?;
                    if let Some(nested) = find_nested_manifest(slot.key())? {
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
            let id = manifest
                .raw
                .name
                .clone()
                .or_else(|| manifest.raw.group.as_ref().map(|g| g.name.clone()))
                .or_else(|| {
                    path.file_name()
                        .and_then(|n| n.to_str())
                        .map(ToOwned::to_owned)
                })
                .unwrap_or_else(|| rel_home.clone());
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
        if counts.get(&f.id).copied().unwrap_or(0) > 1 {
            f.id.clone_from(&f.rel_home);
        }
    }
    folders.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.path.cmp(&b.path)));
    Ok(folders)
}

/// Checks whether any subdirectory strictly inside `dir` contains a nested `.sync.toml`.
pub fn find_nested_manifest(dir: &Path) -> Result<Option<PathBuf>, SyncError> {
    let iter = WalkDir::new(dir)
        .min_depth(1)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|e| e.file_name() != ".git");
    for entry in iter {
        let Ok(entry) = entry else { continue };
        if entry.file_type().is_dir() && !entry.file_type().is_symlink() {
            let candidate = entry.path().join(MANIFEST_FILE);
            if candidate.is_file() {
                return Ok(Some(candidate));
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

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
}
