//! Lockdown `status.json` reader and atomic "Done" confirmation.
//!
//! Reads `manual` and `failed` rows that have not been confirmed yet. Confirming a row locks a
//! sibling `.lock` file with `flock`, marks the row `confirmed: true` (preserving unknown fields
//! from `credctl`), and rewrites `status.json` atomically with mode `0600`.

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use review_view::{ensure_private_dir, write_private_file};
use rustix::fs::{FlockOperation, flock};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::error::TrayError;

/// Default path for lockdown's `status.json` (`$XDG_STATE_HOME/credctl/status.json`).
#[must_use]
pub fn default_status_path() -> PathBuf {
    if let Some(env_path) = env::var_os("FOLDERSYNC_LOCKDOWN_STATUS").filter(|v| !v.is_empty()) {
        return PathBuf::from(env_path);
    }
    if let Some(base) = env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        PathBuf::from(base).join("credctl").join("status.json")
    } else {
        let home = env::var_os("HOME").map_or_else(|| PathBuf::from("/"), PathBuf::from);
        home.join(".local")
            .join("state")
            .join("credctl")
            .join("status.json")
    }
}

/// Status of one lockdown revocation row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockdownItemStatus {
    Revoked,
    Manual,
    Failed,
    #[serde(other)]
    Other,
}

/// One row in lockdown's `status.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LockdownItem {
    pub id: String,
    #[serde(default)]
    pub plugin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub status: LockdownItemStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steps: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default)]
    pub confirmed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_at: Option<u64>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl LockdownItem {
    /// True if this row is `manual` or `failed` and not yet confirmed by the user.
    #[must_use]
    pub fn is_pending(&self) -> bool {
        !self.confirmed
            && matches!(
                self.status,
                LockdownItemStatus::Manual | LockdownItemStatus::Failed
            )
    }

    /// Returns a validated `http://` or `https://` URL safe to hand to a browser opener.
    #[must_use]
    pub fn safe_url(&self) -> Option<&str> {
        let raw = self.url.as_deref()?.trim();
        let parsed = Url::parse(raw).ok()?;
        matches!(parsed.scheme(), "https" | "http").then_some(raw)
    }

    /// Concise status label for the tray menu.
    #[must_use]
    pub fn kind_label(&self) -> &'static str {
        match self.status {
            LockdownItemStatus::Manual => "manual",
            LockdownItemStatus::Failed => "failed",
            LockdownItemStatus::Revoked => "revoked",
            LockdownItemStatus::Other => "pending",
        }
    }
}

/// Top-level lockdown `status.json` document.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LockdownStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<u64>,
    #[serde(default)]
    pub items: Vec<LockdownItem>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

impl LockdownStatus {
    /// Returns all pending (`manual` or `failed`, unconfirmed) rows.
    #[must_use]
    pub fn pending_items(&self) -> Vec<&LockdownItem> {
        self.items.iter().filter(|i| i.is_pending()).collect()
    }

    /// True when every row has been revoked or confirmed.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.pending_items().is_empty()
    }
}

/// Reads lockdown `status.json`. Returns `Ok(None)` if the file does not exist.
pub fn read_status(path: &Path) -> Result<Option<LockdownStatus>, TrayError> {
    if !path.exists() {
        return Ok(None);
    }
    let text = fs::read_to_string(path)?;
    let status: LockdownStatus = serde_json::from_str(&text)?;
    Ok(Some(status))
}

/// Atomically marks the lockdown row matching `item_id` (and optional `host`) as confirmed (`Done`).
pub fn confirm_item(
    path: &Path,
    item_id: &str,
    host: Option<&str>,
) -> Result<LockdownStatus, TrayError> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    ensure_private_dir(dir)?;

    let lock_path = path.with_extension("json.lock");
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    flock(&lock_file, FlockOperation::LockExclusive)
        .map_err(|e| TrayError::Io(std::io::Error::from_raw_os_error(e.raw_os_error())))?;

    let text = fs::read_to_string(path)?;
    let mut doc: LockdownStatus = serde_json::from_str(&text)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());

    let mut matched = false;
    for item in &mut doc.items {
        let host_matches = match host {
            Some(expected) => item.host.as_deref().or(doc.host.as_deref()) == Some(expected),
            None => true,
        };
        if item.id == item_id && host_matches {
            item.confirmed = true;
            item.confirmed_at = Some(now);
            matched = true;
        }
    }
    if !matched {
        return Err(TrayError::refused(format!(
            "lockdown item '{item_id}' not found in {}",
            path.display()
        )));
    }

    let updated = serde_json::to_string_pretty(&doc)?;
    write_private_file(path, &updated)?;
    let _ = flock(&lock_file, FlockOperation::Unlock);
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_pending_rows_validates_urls_and_confirms_done() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("status.json");
        fs::write(
            &path,
            r#"{
              "host": "control-center",
              "started_at": 1700000000,
              "extra_meta": "keep-me",
              "items": [
                {
                  "id": "aws/iam",
                  "plugin": "aws",
                  "status": "revoked"
                },
                {
                  "id": "microsoft/account",
                  "plugin": "microsoft",
                  "status": "manual",
                  "steps": "Sign out everywhere",
                  "url": "https://mysignins.microsoft.com"
                },
                {
                  "id": "openrouter/key",
                  "plugin": "openrouter",
                  "status": "failed",
                  "reason": "timeout",
                  "url": "javascript:alert(1)"
                }
              ]
            }"#,
        )
        .unwrap();

        let status = read_status(&path).unwrap().unwrap();
        let pending = status.pending_items();
        assert_eq!(pending.len(), 2);
        assert_eq!(
            pending[0].safe_url(),
            Some("https://mysignins.microsoft.com")
        );
        assert_eq!(pending[1].safe_url(), None);

        let after_one = confirm_item(&path, "microsoft/account", Some("control-center")).unwrap();
        assert_eq!(after_one.pending_items().len(), 1);
        assert_eq!(
            after_one.extra.get("extra_meta").and_then(Value::as_str),
            Some("keep-me")
        );

        let after_two = confirm_item(&path, "openrouter/key", Some("control-center")).unwrap();
        assert!(after_two.is_finished());
    }
}
