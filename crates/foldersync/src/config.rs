//! Configuration loading via `figment` (TOML/JSON file + `FOLDERSYNC_` environment overrides).

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};

use figment::Figment;
use figment::providers::{Env, Format, Json, Serialized, Toml};
use serde::{Deserialize, Serialize};

use crate::error::SyncError;

pub const DEFAULT_DISCARDED_RETENTION_DAYS: u64 = 30;
pub const DEFAULT_MASS_DELETE_PERCENT: u8 = 50;
pub const DEFAULT_MASS_DELETE_MIN_FILES: usize = 5;

/// A delivered credential file declared directly in config or read from a nix-config inventory.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeliveredSecret {
    pub id: String,
    pub path: String,
}

/// Which side of the pair an inventory host key names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostRole {
    Local,
    Remote,
}

/// Top-level `foldersync` configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub host: Option<String>,
    pub local_host_name: String,
    pub remote_host_name: Option<String>,
    pub ssh_key: Option<PathBuf>,
    pub ssh_options: Vec<String>,
    pub ssh_command: String,
    pub unison_command: String,
    pub remote_unison_command: Option<String>,
    /// Optional local directory acting as the control center's `$HOME` (for tests without SSH).
    pub local_remote_home: Option<PathBuf>,
    pub roots: Vec<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub cache_dir: Option<PathBuf>,
    pub inventory_path: Option<PathBuf>,
    pub delivered_secrets: BTreeMap<String, Vec<DeliveredSecret>>,
    pub discarded_retention_days: u64,
    pub mass_delete_threshold_percent: u8,
    pub mass_delete_min_files: usize,
    pub notify: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            host: None,
            local_host_name: "laptop".to_owned(),
            remote_host_name: None,
            ssh_key: None,
            ssh_options: Vec::new(),
            ssh_command: "ssh".to_owned(),
            unison_command: "unison".to_owned(),
            remote_unison_command: None,
            local_remote_home: None,
            roots: Vec::new(),
            state_dir: None,
            cache_dir: None,
            inventory_path: None,
            delivered_secrets: BTreeMap::new(),
            discarded_retention_days: DEFAULT_DISCARDED_RETENTION_DAYS,
            mass_delete_threshold_percent: DEFAULT_MASS_DELETE_PERCENT,
            mass_delete_min_files: DEFAULT_MASS_DELETE_MIN_FILES,
            notify: true,
        }
    }
}

impl Config {
    #[must_use]
    pub fn resolved_state_dir(&self) -> PathBuf {
        self.state_dir.as_deref().map_or_else(
            || {
                dirs::state_dir()
                    .unwrap_or_else(|| home_dir().join(".local").join("state"))
                    .join("foldersync")
            },
            expand_path_buf,
        )
    }

    #[must_use]
    pub fn resolved_cache_dir(&self) -> PathBuf {
        self.cache_dir.as_deref().map_or_else(
            || {
                dirs::cache_dir()
                    .unwrap_or_else(|| home_dir().join(".cache"))
                    .join("foldersync")
            },
            expand_path_buf,
        )
    }

    #[must_use]
    pub fn remote_name(&self) -> &str {
        self.remote_host_name
            .as_deref()
            .or(self.host.as_deref())
            .unwrap_or("control-center")
    }

    #[must_use]
    pub fn remote_display_name(&self) -> String {
        self.remote_name().to_owned()
    }

    /// Resolves an inventory host key to a side of the pair.
    ///
    /// Exact configured names win over the historical `laptop` / `control-center` spellings so a
    /// remote host literally named `laptop` is never misread as this machine. The aliases remain
    /// for inventories written before names were configured.
    #[must_use]
    pub fn host_role(&self, host: &str) -> Option<HostRole> {
        if host == self.local_host_name {
            Some(HostRole::Local)
        } else if host == self.remote_display_name() {
            Some(HostRole::Remote)
        } else if host == "laptop" {
            Some(HostRole::Local)
        } else if host == "control-center" {
            Some(HostRole::Remote)
        } else {
            None
        }
    }

    #[must_use]
    pub fn expanded_roots(&self) -> Vec<PathBuf> {
        self.roots.iter().map(|r| expand_path_buf(r)).collect()
    }

    /// Collects delivered secrets per host from inline config and optional `inventory_path`.
    pub fn all_delivered_secrets(
        &self,
    ) -> Result<BTreeMap<String, Vec<DeliveredSecret>>, SyncError> {
        let mut by_host = self.delivered_secrets.clone();
        if let Some(inv_path) = self.inventory_path.as_deref().map(expand_path_buf) {
            let text = match fs::read_to_string(&inv_path) {
                Ok(t) => Some(t),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                Err(err) => return Err(SyncError::Io(err)),
            };
            if let Some(text) = text {
                let inv: InventoryFile = serde_json::from_str(&text)?;
                for (host, entries) in inv.hosts {
                    let bucket = by_host.entry(host).or_default();
                    for (id, entry) in entries {
                        if let Some(deliver) = entry.deliver
                            && !deliver.path.trim().is_empty()
                            && !bucket.iter().any(|d| d.id == id && d.path == deliver.path)
                        {
                            bucket.push(DeliveredSecret {
                                id,
                                path: deliver.path,
                            });
                        }
                    }
                }
            }
        }
        Ok(by_host)
    }
}

#[derive(Debug, Default, Deserialize)]
struct InventoryFile {
    #[serde(default)]
    hosts: BTreeMap<String, BTreeMap<String, InventoryEntry>>,
}

#[derive(Debug, Default, Deserialize)]
struct InventoryEntry {
    #[serde(default)]
    deliver: Option<InventoryDeliver>,
}

#[derive(Debug, Deserialize)]
struct InventoryDeliver {
    path: String,
}

#[must_use]
pub fn default_config_path() -> PathBuf {
    let base = dirs::config_dir()
        .unwrap_or_else(|| home_dir().join(".config"))
        .join("foldersync");
    let toml_path = base.join("config.toml");
    if toml_path.exists() {
        toml_path
    } else if base.join("config.json").exists() {
        base.join("config.json")
    } else {
        toml_path
    }
}

/// Loads configuration via `figment`: defaults -> file (`--config`/`$FOLDERSYNC_CONFIG`/XDG) -> env.
pub fn load_config(explicit_path: Option<&Path>) -> Result<Config, SyncError> {
    let mut figment = Figment::from(Serialized::defaults(Config::default()));
    let chosen = explicit_path.map(Path::to_path_buf).or_else(|| {
        env::var_os("FOLDERSYNC_CONFIG")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });

    if let Some(path) = chosen {
        if !path.exists() {
            return Err(SyncError::config(format!(
                "config file does not exist: {}",
                path.display()
            )));
        }
        figment = merge_file(figment, &path)?;
    } else {
        let default_path = default_config_path();
        if default_path.exists() {
            figment = merge_file(figment, &default_path)?;
        }
    }

    let cfg: Config = figment
        .merge(Env::prefixed("FOLDERSYNC_").split("__"))
        .extract()
        .map_err(|e| SyncError::config(e.to_string()))?;

    if !(1..=100).contains(&cfg.mass_delete_threshold_percent) {
        return Err(SyncError::config(
            "mass_delete_threshold_percent must be between 1 and 100",
        ));
    }
    if cfg.local_host_name == cfg.remote_display_name() {
        return Err(SyncError::config(format!(
            "local_host_name and remote_host_name must be distinct (both are '{}')",
            cfg.local_host_name
        )));
    }
    Ok(cfg)
}

fn merge_file(figment: Figment, path: &Path) -> Result<Figment, SyncError> {
    match path.extension().and_then(|e| e.to_str()) {
        Some("json") => Ok(figment.merge(Json::file(path))),
        Some("toml") | None => Ok(figment.merge(Toml::file(path))),
        Some(other) => Err(SyncError::config(format!(
            "unsupported config format '.{other}' for {} (use .toml or .json)",
            path.display()
        ))),
    }
}

#[must_use]
pub fn home_dir() -> PathBuf {
    dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"))
}

#[must_use]
pub fn expand_tilde(path: &str) -> PathBuf {
    if path == "~" {
        home_dir()
    } else if let Some(rest) = path.strip_prefix("~/") {
        home_dir().join(rest)
    } else {
        PathBuf::from(path)
    }
}

#[must_use]
pub fn expand_path_buf(path: &Path) -> PathBuf {
    realpath_lossy(
        &path
            .to_str()
            .map_or_else(|| path.to_path_buf(), expand_tilde),
    )
}

/// Resolves symlinks for an existing path or its deepest existing ancestor, resolving symlinks
/// before collapsing `..` on non-existent trailing components.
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
    let mut resolved = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                // Canonicalize before popping so `symlink/..` resolves relative to the link target.
                if let Ok(canon) = fs::canonicalize(&resolved) {
                    resolved = canon;
                }
                resolved.pop();
            }
            other => {
                resolved.push(other.as_os_str());
                if let Ok(canon) = fs::canonicalize(&resolved) {
                    resolved = canon;
                }
            }
        }
    }
    resolved
}

pub fn relative_to_home(path: &Path) -> Result<String, SyncError> {
    let canon_home = realpath_lossy(&home_dir());
    let canon_path = realpath_lossy(path);
    let rel = canon_path.strip_prefix(&canon_home).map_err(|_| {
        SyncError::refused(format!(
            "folder {} must live inside home directory {}",
            canon_path.display(),
            canon_home.display()
        ))
    })?;
    if rel.as_os_str().is_empty() {
        return Err(SyncError::refused(
            "home directory itself cannot be enrolled as a synced folder",
        ));
    }
    rel.to_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| SyncError::refused("folder path must be valid UTF-8"))
}

/// Maximum bytes in one path component on common filesystems.
const MAX_FILENAME_BYTES: usize = 255;
/// Overhead of the longest filename built from a storage key: `.sync-<key>.lock`.
const STORAGE_KEY_LOCK_OVERHEAD: usize = ".sync-".len() + ".lock".len();

/// Collision-resistant filesystem-safe key derived from the full folder ID (`<slug>-<sha256_8>`).
///
/// The readable slug is capped so every filename derived from the key, including
/// `.sync-<key>.lock`, still fits a 255-byte path component. The hash always covers the full ID,
/// and IDs that already fit keep their previous keys.
#[must_use]
pub fn folder_storage_key(folder_id: &str) -> String {
    let hash = crate::manifest::sha256_hex(folder_id.as_bytes());
    let suffix = &hash[..8];
    let max_slug_bytes = MAX_FILENAME_BYTES - STORAGE_KEY_LOCK_OVERHEAD - suffix.len() - 1;
    let slug = folder_slug(folder_id);
    // `folder_slug` emits ASCII only, so truncating bytes cannot split a character.
    let slug = &slug[..slug.len().min(max_slug_bytes)];
    format!("{slug}-{suffix}")
}

#[must_use]
pub fn folder_slug(folder_id: &str) -> String {
    let slug: String = folder_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = slug.trim_matches(['.', '_']);
    if trimmed.is_empty() {
        "folder".to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_toml_config_and_inventory_delivered_secrets() {
        let tmp = tempfile::tempdir().unwrap();
        let inv = tmp.path().join("inventory.json");
        fs::write(
            &inv,
            r#"{"hosts":{"control-center":{"github":{"plugin":"github","deliver":{"path":"~/.config/gh/token","mode":"0600"}},"tailscale":{"plugin":"tailscale"}}}}"#,
        )
        .unwrap();

        let cfg_path = tmp.path().join("config.toml");
        fs::write(
            &cfg_path,
            format!(
                "host = \"cc.ts.net\"\nremote_host_name = \"control-center\"\nroots = [\"{}\"]\ninventory_path = \"{}\"\ndiscarded_retention_days = 14\n",
                tmp.path().display(),
                inv.display()
            ),
        )
        .unwrap();

        let cfg = load_config(Some(&cfg_path)).unwrap();
        assert_eq!(cfg.host.as_deref(), Some("cc.ts.net"));
        assert_eq!(cfg.discarded_retention_days, 14);
        assert_eq!(
            cfg.all_delivered_secrets().unwrap().get("control-center"),
            Some(&vec![DeliveredSecret {
                id: "github".to_owned(),
                path: "~/.config/gh/token".to_owned(),
            }])
        );
    }

    #[test]
    fn host_roles_prefer_configured_names_over_legacy_aliases() {
        let cfg = Config {
            local_host_name: "workstation".to_owned(),
            remote_host_name: Some("laptop".to_owned()),
            ..Config::default()
        };
        // The exact remote name wins over the legacy `laptop` meaning "local".
        assert_eq!(cfg.host_role("laptop"), Some(HostRole::Remote));
        assert_eq!(cfg.host_role("workstation"), Some(HostRole::Local));
        assert_eq!(cfg.host_role("control-center"), Some(HostRole::Remote));
        assert_eq!(cfg.host_role("other"), None);

        let default_names = Config::default();
        assert_eq!(default_names.host_role("laptop"), Some(HostRole::Local));
        assert_eq!(
            default_names.host_role("control-center"),
            Some(HostRole::Remote)
        );
    }

    #[test]
    fn storage_keys_fit_the_longest_derived_filename_without_losing_uniqueness() {
        assert_eq!(
            folder_storage_key("app"),
            format!("app-{}", &crate::manifest::sha256_hex(b"app")[..8])
        );

        let long_id = "a".repeat(240);
        let key = folder_storage_key(&long_id);
        assert_eq!(key.len(), 244);
        assert_eq!(format!(".sync-{key}.lock").len(), MAX_FILENAME_BYTES);

        // Truncation keeps the hash of the full ID, so IDs that share the visible prefix differ.
        let sibling = format!("{}b", "a".repeat(239));
        assert_eq!(&folder_storage_key(&sibling)[..235], &key[..235]);
        assert_ne!(folder_storage_key(&sibling), key);
    }
}
