//! Discovery of `.sync.toml` folders across configured roots, stopping at the first manifest
//! and treating any nested manifest as an error.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::{home_dir, realpath_lossy, relative_to_home};
use crate::error::SyncError;
use crate::manifest::{MANIFEST_FILE, ValidatedManifest};

/// Directories skipped while descending roots looking for manifests.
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

/// Scans `roots` for `.sync.toml` manifests.
///
/// Discovery stops registering subtrees at the first manifest found, and fails with
/// `SyncError::NestedManifest` if any manifest exists beneath another manifest (within a root
/// or across overlapping roots).
pub fn discover_folders(roots: &[PathBuf]) -> Result<Vec<DiscoveredFolder>, SyncError> {
    let mut found_by_path: BTreeMap<PathBuf, ValidatedManifest> = BTreeMap::new();
    let mut visited_dirs: HashSet<PathBuf> = HashSet::new();

    for root in roots {
        let canon = realpath_lossy(root);
        if !canon.is_dir() {
            continue;
        }
        walk_root(&canon, &mut visited_dirs, &mut found_by_path)?;
    }

    // Check across overlapping roots: no discovered folder may be an ancestor of another.
    let paths: Vec<PathBuf> = found_by_path.keys().cloned().collect();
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

    let mut folders = Vec::with_capacity(found_by_path.len());
    let home = realpath_lossy(&home_dir());
    for (path, manifest) in found_by_path {
        let rel_home = relative_to_home(&path).unwrap_or_else(|_| {
            path.strip_prefix(&home).map_or_else(
                |_| path.to_string_lossy().into_owned(),
                |p| p.to_string_lossy().into_owned(),
            )
        });
        let preferred_id = manifest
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
        folders.push(DiscoveredFolder {
            id: preferred_id,
            path,
            rel_home,
            manifest,
        });
    }

    // Disambiguate colliding folder IDs with their relative-to-home path.
    let mut id_counts: HashMap<String, usize> = HashMap::new();
    for f in &folders {
        *id_counts.entry(f.id.clone()).or_insert(0) += 1;
    }
    for f in &mut folders {
        if id_counts.get(&f.id).copied().unwrap_or(0) > 1 {
            f.id.clone_from(&f.rel_home);
        }
    }
    folders.sort_by(|a, b| a.id.cmp(&b.id).then_with(|| a.path.cmp(&b.path)));
    Ok(folders)
}

fn walk_root(
    dir: &Path,
    visited: &mut HashSet<PathBuf>,
    found: &mut BTreeMap<PathBuf, ValidatedManifest>,
) -> Result<(), SyncError> {
    let canon = realpath_lossy(dir);
    if !visited.insert(canon.clone()) {
        return Ok(());
    }

    let manifest_path = canon.join(MANIFEST_FILE);
    if manifest_path.is_file() {
        let manifest = ValidatedManifest::load_file(&manifest_path)?;
        // Stop registering deeper folders, but verify no nested manifest exists beneath this one.
        if let Some(nested) = find_nested_manifest(&canon)? {
            return Err(SyncError::NestedManifest {
                outer: canon,
                inner: nested,
            });
        }
        found.insert(canon, manifest);
        return Ok(());
    }

    let entries = match fs::read_dir(&canon) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => return Ok(()),
        Err(err) => return Err(SyncError::Io(err)),
    };

    let mut subdirs = Vec::new();
    for entry in entries {
        let entry = entry?;
        let file_type = entry.file_type()?;
        // Never follow directory symlinks during discovery.
        if !file_type.is_dir() || file_type.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        if let Some(name_str) = name.to_str()
            && SKIP_DIRS.contains(&name_str)
        {
            continue;
        }
        subdirs.push(entry.path());
    }
    subdirs.sort();
    for sub in subdirs {
        walk_root(&sub, visited, found)?;
    }
    Ok(())
}

/// Checks whether any subdirectory strictly inside `current` contains a nested `.sync.toml`.
pub fn find_nested_manifest(current: &Path) -> Result<Option<PathBuf>, SyncError> {
    let entries = match fs::read_dir(current) {
        Ok(rd) => rd,
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => return Ok(None),
        Err(err) => return Err(SyncError::Io(err)),
    };
    let mut subdirs = Vec::new();
    for entry in entries {
        let entry = entry?;
        let ft = entry.file_type()?;
        if !ft.is_dir() || ft.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        if name == ".git" {
            continue;
        }
        subdirs.push(entry.path());
    }
    subdirs.sort();
    for sub in subdirs {
        let candidate = sub.join(MANIFEST_FILE);
        if candidate.is_file() {
            return Ok(Some(candidate));
        }
        if let Some(found) = find_nested_manifest(&sub)? {
            return Ok(Some(found));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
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

        // Adding a nested manifest inside alpha must fail discovery.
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
