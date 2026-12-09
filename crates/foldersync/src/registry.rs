//! Local folder registry and laptop-accepted manifest store.
//!
//! - The **registry** (`<cache_dir>/registry.json`) caches folder IDs and paths only. It lives
//!   outside Git repositories and backups.
//! - The **accepted manifest store** (`<state_dir>/accepted/<key>.json`) holds snapshots of
//!   `.sync.toml` manifests the laptop has explicitly accepted (`enroll` or `accept`), keyed by a
//!   collision-free hash of the folder ID so `foldersync secrets --json` never trusts unaccepted
//!   control-center edits.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use review_view::{ensure_private_dir, write_private_file};
use serde::{Deserialize, Serialize};

use crate::config::folder_storage_key;
use crate::discovery::DiscoveredFolder;
use crate::error::SyncError;
use crate::manifest::{MANIFEST_FILE, Manifest, ValidatedManifest};

const REGISTRY_VERSION: u32 = 1;

/// One folder entry in the local cache registry (folders and paths only).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegistryEntry {
    pub id: String,
    pub path: PathBuf,
    pub rel_home: String,
}

/// Cached local registry stored in `$XDG_CACHE_HOME/foldersync/registry.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Registry {
    pub version: u32,
    pub updated_at: u64,
    pub folders: Vec<RegistryEntry>,
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            version: REGISTRY_VERSION,
            updated_at: 0,
            folders: Vec::new(),
        }
    }
}

impl Registry {
    #[must_use]
    pub fn file_path(cache_dir: &Path) -> PathBuf {
        cache_dir.join("registry.json")
    }

    pub fn load(cache_dir: &Path) -> Result<Self, SyncError> {
        let path = Self::file_path(cache_dir);
        match fs::read_to_string(&path) {
            Ok(text) => Ok(serde_json::from_str(&text)?),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(SyncError::Io(err)),
        }
    }

    pub fn save(&self, cache_dir: &Path) -> Result<(), SyncError> {
        ensure_private_dir(cache_dir)?;
        let path = Self::file_path(cache_dir);
        let json = serde_json::to_string_pretty(self)?;
        write_private_file(&path, &json)?;
        Ok(())
    }

    #[must_use]
    pub fn from_discovered(discovered: &[DiscoveredFolder]) -> Self {
        let mut folders: Vec<RegistryEntry> = discovered
            .iter()
            .map(|f| RegistryEntry {
                id: f.id.clone(),
                path: f.path.clone(),
                rel_home: f.rel_home.clone(),
            })
            .collect();
        folders.sort_by(|a, b| a.id.cmp(&b.id));
        Self {
            version: REGISTRY_VERSION,
            updated_at: now_unix(),
            folders,
        }
    }

    pub fn upsert(&mut self, entry: RegistryEntry) {
        self.folders
            .retain(|f| f.id != entry.id && f.path != entry.path);
        self.folders.push(entry);
        self.folders.sort_by(|a, b| a.id.cmp(&b.id));
        self.updated_at = now_unix();
    }
}

/// Snapshot of a `.sync.toml` manifest accepted by the laptop.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcceptedManifest {
    pub folder_id: String,
    pub path: PathBuf,
    pub rel_home: String,
    pub manifest_sha256: String,
    pub accepted_at: u64,
    pub manifest: Manifest,
}

/// `(valid_snapshots, damaged_snapshot_errors)` returned by [`AcceptedManifest::load_all_lenient`].
pub type LenientManifestLoad = (Vec<AcceptedManifest>, Vec<(PathBuf, String)>);

impl AcceptedManifest {
    #[must_use]
    pub fn dir(state_dir: &Path) -> PathBuf {
        state_dir.join("accepted")
    }

    #[must_use]
    pub fn file_path(state_dir: &Path, folder_id: &str) -> PathBuf {
        Self::dir(state_dir).join(format!("{}.json", folder_storage_key(folder_id)))
    }

    /// Saves this snapshot and, only after the write succeeds, removes any previous snapshot file
    /// recorded for the same canonical folder path under a different ID.
    pub fn save(&self, state_dir: &Path) -> Result<(), SyncError> {
        let dir = Self::dir(state_dir);
        ensure_private_dir(state_dir)?;
        ensure_private_dir(&dir)?;

        let new_path = Self::file_path(state_dir, &self.folder_id);
        let prior_files: Vec<PathBuf> = Self::load_all_lenient(state_dir)?
            .0
            .into_iter()
            .filter(|old| old.path == self.path && old.folder_id != self.folder_id)
            .map(|old| Self::file_path(state_dir, &old.folder_id))
            .filter(|p| *p != new_path)
            .collect();

        let json = serde_json::to_string_pretty(self)?;
        write_private_file(&new_path, &json)?;

        for old_path in prior_files {
            let _ = fs::remove_file(old_path);
        }
        Ok(())
    }

    pub fn load(state_dir: &Path, folder_id: &str) -> Result<Option<Self>, SyncError> {
        let path = Self::file_path(state_dir, folder_id);
        let text = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(SyncError::Io(err)),
        };
        let parsed: Self = serde_json::from_str(&text)?;
        if parsed.folder_id != folder_id {
            return Err(SyncError::refused(format!(
                "accepted manifest key mismatch in {}: expected '{}', found '{}'",
                path.display(),
                folder_id,
                parsed.folder_id
            )));
        }
        Ok(Some(parsed))
    }

    /// Loads all accepted manifests strictly (fails if any snapshot file is unreadable or corrupt).
    pub fn load_all(state_dir: &Path) -> Result<Vec<Self>, SyncError> {
        let (ok, errors) = Self::load_all_lenient(state_dir)?;
        if let Some((path, msg)) = errors.into_iter().next() {
            return Err(SyncError::refused(format!(
                "corrupted accepted manifest {}: {msg}",
                path.display()
            )));
        }
        Ok(ok)
    }

    /// Loads all accepted manifests, returning `(valid_snapshots, damaged_snapshot_errors)` so
    /// one damaged JSON file cannot block healthy folders during `sync` or `status`.
    pub fn load_all_lenient(state_dir: &Path) -> Result<LenientManifestLoad, SyncError> {
        let dir = Self::dir(state_dir);
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok((Vec::new(), Vec::new()));
            }
            Err(err) => return Err(SyncError::Io(err)),
        };
        let mut valid = Vec::new();
        let mut errors = Vec::new();
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            match fs::read_to_string(&path)
                .map_err(|e| e.to_string())
                .and_then(|text| serde_json::from_str::<Self>(&text).map_err(|e| e.to_string()))
            {
                Ok(parsed) => {
                    // Point lookups derive the filename from `folder_id`; a snapshot stored under
                    // another name would be visible here but invisible to `load`. Reject it so
                    // strict callers refuse and lenient callers ignore the stray file.
                    let expected = Self::file_path(state_dir, &parsed.folder_id);
                    if path == expected {
                        valid.push(parsed);
                    } else {
                        let msg = format!(
                            "snapshot for folder ID '{}' is stored as {} instead of {}",
                            parsed.folder_id,
                            path.display(),
                            expected.display()
                        );
                        errors.push((path, msg));
                    }
                }
                Err(msg) => errors.push((path, msg)),
            }
        }
        valid.sort_by(|a, b| a.folder_id.cmp(&b.folder_id));
        errors.sort_by(|a, b| a.0.cmp(&b.0));
        Ok((valid, errors))
    }

    pub fn to_validated(&self) -> Result<ValidatedManifest, SyncError> {
        ValidatedManifest::validate(
            self.manifest.clone(),
            self.manifest_sha256.clone(),
            &self.path.join(MANIFEST_FILE),
        )
    }
}

/// Wire format for `foldersync secrets --json`, consumed by `credctl`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SecretsReport {
    pub secrets: Vec<SecretExport>,
}

/// One accepted `[[secret]]` rule exported for `credctl`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SecretExport {
    /// Full credential ID `<folder>/<name>`.
    pub id: String,
    pub folder: String,
    pub folder_path: PathBuf,
    pub rel_home: String,
    pub name: String,
    pub paths: Vec<String>,
    pub plugin: String,
    pub config: std::collections::BTreeMap<String, serde_json::Value>,
}

/// Builds `foldersync secrets --json` exclusively from manifests accepted by the laptop.
pub fn export_accepted_secrets(state_dir: &Path) -> Result<SecretsReport, SyncError> {
    let accepted = AcceptedManifest::load_all(state_dir)?;
    let mut secrets = Vec::new();
    for item in accepted {
        for rule in item.manifest.secrets {
            secrets.push(SecretExport {
                id: format!("{}/{}", item.folder_id, rule.name),
                folder: item.folder_id.clone(),
                folder_path: item.path.clone(),
                rel_home: item.rel_home.clone(),
                name: rule.name,
                paths: rule.paths,
                plugin: rule.plugin,
                config: rule.config,
            });
        }
    }
    secrets.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(SecretsReport { secrets })
}

#[must_use]
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::ValidatedManifest;

    #[test]
    fn distinct_ids_with_similar_slugs_do_not_collide_and_rename_replaces_old() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let a_dir = tmp.path().join("app");
        let b_dir = tmp.path().join("app_");
        fs::create_dir_all(&a_dir).unwrap();
        fs::create_dir_all(&b_dir).unwrap();
        let toml = "[[secret]]\nname = \"ms\"\npaths = [\"auth/**\"]\nplugin = \"microsoft\"\n";
        fs::write(a_dir.join(MANIFEST_FILE), toml).unwrap();
        fs::write(b_dir.join(MANIFEST_FILE), toml).unwrap();

        let va = ValidatedManifest::load_file(&a_dir.join(MANIFEST_FILE)).unwrap();
        let vb = ValidatedManifest::load_file(&b_dir.join(MANIFEST_FILE)).unwrap();

        AcceptedManifest {
            folder_id: "app".to_owned(),
            path: a_dir.clone(),
            rel_home: "app".to_owned(),
            manifest_sha256: va.sha256.clone(),
            accepted_at: now_unix(),
            manifest: va.raw.clone(),
        }
        .save(&state)
        .unwrap();
        AcceptedManifest {
            folder_id: "app_".to_owned(),
            path: b_dir,
            rel_home: "app_".to_owned(),
            manifest_sha256: vb.sha256,
            accepted_at: now_unix(),
            manifest: vb.raw,
        }
        .save(&state)
        .unwrap();

        assert_eq!(AcceptedManifest::load_all(&state).unwrap().len(), 2);

        // Re-accepting `a_dir` under a new ID replaces the old snapshot for `a_dir`.
        AcceptedManifest {
            folder_id: "renamed".to_owned(),
            path: a_dir,
            rel_home: "app".to_owned(),
            manifest_sha256: va.sha256,
            accepted_at: now_unix(),
            manifest: va.raw,
        }
        .save(&state)
        .unwrap();

        let all = AcceptedManifest::load_all(&state).unwrap();
        assert_eq!(all.len(), 2);
        assert!(all.iter().any(|m| m.folder_id == "renamed"));
        assert!(!all.iter().any(|m| m.folder_id == "app"));
    }

    #[test]
    fn rejects_valid_snapshots_stored_under_a_mismatched_filename() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let folder = tmp.path().join("app");
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join(MANIFEST_FILE), "exclude = []\n").unwrap();
        let validated = ValidatedManifest::load_file(&folder.join(MANIFEST_FILE)).unwrap();

        AcceptedManifest {
            folder_id: "app".to_owned(),
            path: folder,
            rel_home: "app".to_owned(),
            manifest_sha256: validated.sha256,
            accepted_at: now_unix(),
            manifest: validated.raw,
        }
        .save(&state)
        .unwrap();

        let wrong = AcceptedManifest::dir(&state).join("stray.json");
        fs::rename(AcceptedManifest::file_path(&state, "app"), &wrong).unwrap();

        let (valid, errors) = AcceptedManifest::load_all_lenient(&state).unwrap();
        assert!(valid.is_empty());
        assert_eq!(errors.len(), 1);
        assert!(
            errors[0].1.contains("stray.json"),
            "unexpected error: {}",
            errors[0].1
        );
        assert!(AcceptedManifest::load_all(&state).is_err());
    }

    #[test]
    fn exports_secrets_only_from_accepted_manifests() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let folder = tmp.path().join("ScheduleLib");
        fs::create_dir_all(&folder).unwrap();
        let toml = r#"
[[secret]]
name = "microsoft"
paths = ["auth/microsoft/**"]
plugin = "microsoft"
[secret.config]
client_id = "demo"
"#;
        let manifest_path = folder.join(MANIFEST_FILE);
        fs::write(&manifest_path, toml).unwrap();

        assert!(export_accepted_secrets(&state).unwrap().secrets.is_empty());

        let validated = ValidatedManifest::load_file(&manifest_path).unwrap();
        AcceptedManifest {
            folder_id: "ScheduleLib".to_owned(),
            path: folder,
            rel_home: "ScheduleLib".to_owned(),
            manifest_sha256: validated.sha256,
            accepted_at: now_unix(),
            manifest: validated.raw,
        }
        .save(&state)
        .unwrap();

        fs::write(&manifest_path, "exclude = []\n").unwrap();

        let report = export_accepted_secrets(&state).unwrap();
        assert_eq!(report.secrets.len(), 1);
        assert_eq!(report.secrets[0].id, "ScheduleLib/microsoft");
    }
}
