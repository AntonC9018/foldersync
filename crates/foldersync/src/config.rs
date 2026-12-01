//! Configuration loading via `figment` (TOML/JSON file + `FOLDERSYNC_` environment overrides).

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};

use figment::Figment;
use figment::providers::{Env, Format, Json, Serialized, Toml};
use serde::{Deserialize, Serialize};

use crate::error::SyncError;

/// Default retention window for laptop conflict copies in `discarded/`.
pub const DEFAULT_DISCARDED_RETENTION_DAYS: u64 = 30;
/// Default mass-deletion guard percentage (stops when deleting >50% of files).
pub const DEFAULT_MASS_DELETE_PERCENT: u8 = 50;
/// Minimum file count before percentage-based mass deletion triggers.
pub const DEFAULT_MASS_DELETE_MIN_FILES: usize = 5;

/// A delivered credential file declared directly in config or read from a nix-config inventory.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeliveredSecret {
    pub id: String,
    pub path: String,
}

/// Top-level `foldersync` configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// SSH destination of the control center (e.g. `user@control-center` or an SSH alias).
    pub host: Option<String>,
    /// Display name for the laptop in status output (default `"laptop"`).
    pub local_host_name: String,
    /// Display name for the control center in status output (default `host` or `"control-center"`).
    pub remote_host_name: Option<String>,
    /// Dedicated SSH private key for connecting to the control center.
    pub ssh_key: Option<PathBuf>,
    /// Additional OpenSSH `-o` options (e.g. `["ConnectTimeout=10"]`).
    pub ssh_options: Vec<String>,
    /// OpenSSH executable (default `"ssh"`).
    pub ssh_command: String,
    /// Local Unison executable (default `"unison"`).
    pub unison_command: String,
    /// Remote Unison executable passed to `-servercmd` (default `"unison"`).
    pub remote_unison_command: Option<String>,
    /// Optional local directory acting as the control center's `$HOME` (for local testing without SSH).
    pub local_remote_home: Option<PathBuf>,
    /// Root directories to scan for `.sync.toml` manifests.
    pub roots: Vec<PathBuf>,
    /// State directory (defaults to `$XDG_STATE_HOME/foldersync` or `~/.local/state/foldersync`).
    pub state_dir: Option<PathBuf>,
    /// Cache directory for the local registry (defaults to `$XDG_CACHE_HOME/foldersync`).
    pub cache_dir: Option<PathBuf>,
    /// Optional path to `nix eval --json` credentials inventory for `status` missing-secret checks.
    pub inventory_path: Option<PathBuf>,
    /// Optional per-host delivered secret files (`host -> [DeliveredSecret]`).
    pub delivered_secrets: BTreeMap<String, Vec<DeliveredSecret>>,
    /// Folder IDs marked trusted on the laptop (never hold incoming items).
    pub trust_folders: Vec<String>,
    /// Retention days for losing laptop versions saved in `discarded/` (default 30).
    pub discarded_retention_days: u64,
    /// Mass-deletion stop threshold in percent of folder files (default 50).
    pub mass_delete_threshold_percent: u8,
    /// Minimum files before percentage mass-deletion guard applies (default 5).
    pub mass_delete_min_files: usize,
    /// Send desktop notifications on sync summary / state change (default true).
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
            trust_folders: Vec::new(),
            discarded_retention_days: DEFAULT_DISCARDED_RETENTION_DAYS,
            mass_delete_threshold_percent: DEFAULT_MASS_DELETE_PERCENT,
            mass_delete_min_files: DEFAULT_MASS_DELETE_MIN_FILES,
            notify: true,
        }
    }
}

impl Config {
    /// Resolves the state directory (`$XDG_STATE_HOME/foldersync` or `~/.local/state/foldersync`).
    #[must_use]
    pub fn resolved_state_dir(&self) -> PathBuf {
        if let Some(dir) = &self.state_dir {
            return expand_path_buf(dir);
        }
        if let Some(base) = env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
            PathBuf::from(base).join("foldersync")
        } else {
            home_dir().join(".local").join("state").join("foldersync")
        }
    }

    /// Resolves the cache directory (`$XDG_CACHE_HOME/foldersync` or `~/.cache/foldersync`).
    #[must_use]
    pub fn resolved_cache_dir(&self) -> PathBuf {
        if let Some(dir) = &self.cache_dir {
            return expand_path_buf(dir);
        }
        if let Some(base) = env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
            PathBuf::from(base).join("foldersync")
        } else {
            home_dir().join(".cache").join("foldersync")
        }
    }

    /// Display name for the control center host.
    #[must_use]
    pub fn remote_display_name(&self) -> String {
        self.remote_host_name
            .clone()
            .or_else(|| self.host.clone())
            .unwrap_or_else(|| "control-center".to_owned())
    }

    /// Expanded scan roots.
    #[must_use]
    pub fn expanded_roots(&self) -> Vec<PathBuf> {
        self.roots.iter().map(|r| expand_path_buf(r)).collect()
    }

    /// Collects delivered secrets per host from both inline config and optional `inventory_path`.
    pub fn all_delivered_secrets(
        &self,
    ) -> Result<BTreeMap<String, Vec<DeliveredSecret>>, SyncError> {
        let mut by_host = self.delivered_secrets.clone();
        if let Some(inv_path) = &self.inventory_path {
            let expanded = expand_path_buf(inv_path);
            if expanded.exists() {
                let text = fs::read_to_string(&expanded)?;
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

/// Subset of the nix-config credential inventory JSON needed for missing-secret checks.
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

/// Default configuration path (`$XDG_CONFIG_HOME/foldersync/config.toml`).
#[must_use]
pub fn default_config_path() -> PathBuf {
    let base = if let Some(xdg) = env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        PathBuf::from(xdg).join("foldersync")
    } else {
        home_dir().join(".config").join("foldersync")
    };
    let toml_path = base.join("config.toml");
    if toml_path.exists() {
        return toml_path;
    }
    let json_path = base.join("config.json");
    if json_path.exists() {
        return json_path;
    }
    toml_path
}

/// Loads `foldersync` configuration using `figment` layering:
/// defaults -> config file (`--config`, `$FOLDERSYNC_CONFIG`, or default XDG path) -> `FOLDERSYNC_` env.
pub fn load_config(explicit_path: Option<&Path>) -> Result<Config, SyncError> {
    let mut figment = Figment::from(Serialized::defaults(Config::default()));

    let env_path = env::var_os("FOLDERSYNC_CONFIG")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let chosen_path = explicit_path.map(Path::to_path_buf).or(env_path);

    if let Some(path) = chosen_path {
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

    figment = figment.merge(Env::prefixed("FOLDERSYNC_").split("__"));
    let cfg: Config = figment
        .extract()
        .map_err(|e| SyncError::config(e.to_string()))?;

    if cfg.mass_delete_threshold_percent == 0 || cfg.mass_delete_threshold_percent > 100 {
        return Err(SyncError::config(
            "mass_delete_threshold_percent must be between 1 and 100",
        ));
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

/// Returns `$HOME` (or `/` if unset).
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

#[must_use]
pub fn expand_path_buf(path: &Path) -> PathBuf {
    let expanded = path
        .to_str()
        .map_or_else(|| path.to_path_buf(), expand_tilde);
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

/// Computes the path relative to `$HOME` required for host-to-host path mapping.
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
    let rel_str = rel
        .to_str()
        .ok_or_else(|| SyncError::refused("folder path must be valid UTF-8"))?;
    Ok(rel_str.to_owned())
}

/// Converts a folder identifier into a safe single filename component.
#[must_use]
pub fn folder_slug(folder_id: &str) -> String {
    let mut slug = String::with_capacity(folder_id.len());
    for ch in folder_id.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            slug.push(ch);
        } else {
            slug.push('_');
        }
    }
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
            r#"{
              "hosts": {
                "control-center": {
                  "github": {
                    "plugin": "github",
                    "deliver": { "path": "~/.config/gh/token", "mode": "0600" }
                  },
                  "tailscale": { "plugin": "tailscale" }
                }
              }
            }"#,
        )
        .unwrap();

        let cfg_path = tmp.path().join("config.toml");
        fs::write(
            &cfg_path,
            format!(
                r#"
host = "cc.ts.net"
remote_host_name = "control-center"
roots = ["{}"]
inventory_path = "{}"
discarded_retention_days = 14
"#,
                tmp.path().display(),
                inv.display()
            ),
        )
        .unwrap();

        let cfg = load_config(Some(&cfg_path)).unwrap();
        assert_eq!(cfg.host.as_deref(), Some("cc.ts.net"));
        assert_eq!(cfg.remote_display_name(), "control-center");
        assert_eq!(cfg.discarded_retention_days, 14);

        let delivered = cfg.all_delivered_secrets().unwrap();
        assert_eq!(
            delivered.get("control-center"),
            Some(&vec![DeliveredSecret {
                id: "github".to_owned(),
                path: "~/.config/gh/token".to_owned(),
            }])
        );
    }
}
