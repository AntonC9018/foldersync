//! Local folder registry and laptop-accepted manifest store.
//!
//! - The **registry** (`<cache_dir>/registry.json`) caches folder IDs and paths only. It lives
//!   outside Git repositories and backups.
//! - The **accepted manifest store** (`<state_dir>/accepted/<slug>.json`) holds snapshots of
//!   `.sync.toml` manifests the laptop has explicitly accepted (`enroll` or `accept`), so
//!   `foldersync secrets --json` never trusts unaccepted control-center edits.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use review_view::{ensure_private_dir, write_private_file};
use serde::{Deserialize, Serialize};

use crate::config::folder_slug;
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
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = fs::read_to_string(&path)?;
        Ok(serde_json::from_str(&text)?)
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
        if let Some(existing) = self
            .folders
            .iter_mut()
            .find(|f| f.id == entry.id || f.path == entry.path)
        {
            *existing = entry;
        } else {
            self.folders.push(entry);
        }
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

impl AcceptedManifest {
    #[must_use]
    pub fn dir(state_dir: &Path) -> PathBuf {
        state_dir.join("accepted")
    }

    #[must_use]
    pub fn file_path(state_dir: &Path, folder_id: &str) -> PathBuf {
        Self::dir(state_dir).join(format!("{}.json", folder_slug(folder_id)))
    }

    pub fn save(&self, state_dir: &Path) -> Result<(), SyncError> {
        let dir = Self::dir(state_dir);
        ensure_private_dir(state_dir)?;
        ensure_private_dir(&dir)?;
        let path = Self::file_path(state_dir, &self.folder_id);
        let json = serde_json::to_string_pretty(self)?;
        write_private_file(&path, &json)?;
        Ok(())
    }

    pub fn load(state_dir: &Path, folder_id: &str) -> Result<Option<Self>, SyncError> {
        let path = Self::file_path(state_dir, folder_id);
        if !path.exists() {
            return Ok(None);
        }
        let text = fs::read_to_string(&path)?;
        Ok(Some(serde_json::from_str(&text)?))
    }

    pub fn load_all(state_dir: &Path) -> Result<Vec<Self>, SyncError> {
        let dir = Self::dir(state_dir);
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let text = fs::read_to_string(&path)?;
            let parsed: Self = serde_json::from_str(&text)?;
            out.push(parsed);
        }
        out.sort_by(|a, b| a.folder_id.cmp(&b.folder_id));
        Ok(out)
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

        // Before acceptance, secrets export is empty.
        assert!(export_accepted_secrets(&state).unwrap().secrets.is_empty());

        let validated = ValidatedManifest::load_file(&manifest_path).unwrap();
        let accepted = AcceptedManifest {
            folder_id: "ScheduleLib".to_owned(),
            path: folder.clone(),
            rel_home: "ScheduleLib".to_owned(),
            manifest_sha256: validated.sha256,
            accepted_at: now_unix(),
            manifest: validated.raw,
        };
        accepted.save(&state).unwrap();

        // Mutating the on-disk .sync.toml without accepting must NOT alter secrets --json.
        fs::write(&manifest_path, "exclude = []\n").unwrap();

        let report = export_accepted_secrets(&state).unwrap();
        assert_eq!(report.secrets.len(), 1);
        assert_eq!(report.secrets[0].id, "ScheduleLib/microsoft");
        assert_eq!(report.secrets[0].plugin, "microsoft");
    }
}
