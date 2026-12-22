//! Lockdown `status.json` reader and atomic "Done" confirmation.
//!
//! Reads `manual` and `failed` rows that have not been confirmed yet. Confirming a row locks a
//! sibling `.lock` file with `flock`, validates the row still matches what the user reviewed,
//! marks it `confirmed: true` (preserving unknown fields and unknown status strings), and rewrites
//! `status.json` atomically with mode `0600`.

use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use foldersync::config::realpath_lossy;
use review_view::{ensure_private_dir, write_private_file};
use rustix::fs::{FlockOperation, flock};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use url::Url;

use crate::error::TrayError;

/// Default path for lockdown's `status.json` (`$XDG_STATE_HOME/credctl/status.json`).
#[must_use]
pub fn default_status_path() -> PathBuf {
    if let Some(env_path) = env::var_os("FOLDERSYNC_LOCKDOWN_STATUS").filter(|v| !v.is_empty()) {
        return PathBuf::from(env_path);
    }
    dirs::state_dir()
        .unwrap_or_else(|| {
            dirs::home_dir()
                .unwrap_or_else(|| PathBuf::from("/"))
                .join(".local")
                .join("state")
        })
        .join("credctl")
        .join("status.json")
}

/// Status of one lockdown revocation row, preserving any unknown string verbatim on round-trip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockdownItemStatus {
    Revoked,
    Manual,
    Failed,
    Other(String),
}

impl Serialize for LockdownItemStatus {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let s = match self {
            Self::Revoked => "revoked",
            Self::Manual => "manual",
            Self::Failed => "failed",
            Self::Other(raw) => raw.as_str(),
        };
        serializer.serialize_str(s)
    }
}

impl<'de> Deserialize<'de> for LockdownItemStatus {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(match raw.as_str() {
            "revoked" => Self::Revoked,
            "manual" => Self::Manual,
            "failed" => Self::Failed,
            _ => Self::Other(raw),
        })
    }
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

    /// True while this row keeps the lockdown unfinished: neither revoked nor confirmed,
    /// including statuses this tray does not know (which the user cannot confirm from here).
    #[must_use]
    pub fn is_unfinished(&self) -> bool {
        !self.confirmed && self.status != LockdownItemStatus::Revoked
    }

    /// Returns a validated `http://` or `https://` URL safe to hand to a browser opener.
    #[must_use]
    pub fn safe_url(&self) -> Option<&str> {
        let raw = self.url.as_deref()?.trim();
        let parsed = Url::parse(raw).ok()?;
        matches!(parsed.scheme(), "https" | "http").then_some(raw)
    }

    #[must_use]
    pub fn kind_label(&self) -> &str {
        match &self.status {
            LockdownItemStatus::Manual => "manual",
            LockdownItemStatus::Failed => "failed",
            LockdownItemStatus::Revoked => "revoked",
            LockdownItemStatus::Other(raw) => raw.as_str(),
        }
    }
}

/// Reviewed row snapshot carried by a tray "Done" click so a stale menu cannot silently confirm
/// a newer or changed lockdown row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockdownExpectation {
    pub started_at: Option<u64>,
    pub plugin: String,
    pub status: LockdownItemStatus,
    pub steps: Option<String>,
    pub reason: Option<String>,
    pub url: Option<String>,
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

    /// Returns every row that keeps the lockdown unfinished: pending rows plus unconfirmed rows
    /// with an unknown status.
    #[must_use]
    pub fn unfinished_items(&self) -> Vec<&LockdownItem> {
        self.items.iter().filter(|i| i.is_unfinished()).collect()
    }

    /// True only when EVERY row has been revoked or confirmed (including unknown statuses).
    #[must_use]
    pub fn is_finished(&self) -> bool {
        !self.items.iter().any(LockdownItem::is_unfinished)
    }
}

/// Reads lockdown `status.json`. Returns `Ok(None)` ONLY for `ErrorKind::NotFound`, propagating
/// permission and parse errors so an unreadable file never looks like a clean state.
pub fn read_status(path: &Path) -> Result<Option<LockdownStatus>, TrayError> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(TrayError::Io(err)),
    };
    Ok(Some(serde_json::from_str(&text)?))
}

/// Atomically marks the pending lockdown row matching `item_id` (and optional `host` / reviewed
/// `expected` state) as confirmed (`Done`).
pub fn confirm_item(
    path: &Path,
    item_id: &str,
    host: Option<&str>,
    expected: Option<&LockdownExpectation>,
) -> Result<LockdownStatus, TrayError> {
    let resolved = realpath_lossy(path);
    let dir = resolved
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_private_dir(dir)?;

    // Derive the sibling `.lock` path from the resolved target, not the possibly symlinked
    // configured path. Otherwise one process using `status.json` and another using a symlink to
    // it would take different locks while rewriting the same file. This keeps `credctl`'s
    // documented `status.json.lock` protocol: the lock always sits next to the real target.
    let mut lock_os = resolved.as_os_str().to_os_string();
    lock_os.push(".lock");
    let lock_path = PathBuf::from(lock_os);
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    flock(&lock_file, FlockOperation::LockExclusive)
        .map_err(|e| TrayError::Io(std::io::Error::from_raw_os_error(e.raw_os_error())))?;

    let text = fs::read_to_string(&resolved)?;
    let mut doc: LockdownStatus = serde_json::from_str(&text)?;

    if let Some(exp) = expected
        && doc.started_at != exp.started_at
    {
        let _ = flock(&lock_file, FlockOperation::Unlock);
        return Err(TrayError::refused(
            "lockdown run changed since the tray menu was opened; please review and retry",
        ));
    }

    let matching_indices: Vec<usize> = doc
        .items
        .iter()
        .enumerate()
        .filter(|(_, item)| {
            let effective_host = item.host.as_deref().or(doc.host.as_deref());
            let host_matches = match host {
                Some(h) => effective_host == Some(h),
                None => true,
            };
            item.id == item_id && host_matches
        })
        .map(|(i, _)| i)
        .collect();

    if matching_indices.is_empty() {
        let _ = flock(&lock_file, FlockOperation::Unlock);
        return Err(TrayError::refused(format!(
            "lockdown item '{item_id}' not found in {}",
            resolved.display()
        )));
    }

    // Refuse confirming across multiple distinct hosts when no --host filter was supplied.
    if host.is_none() {
        let hosts: HashSet<Option<&str>> = matching_indices
            .iter()
            .filter(|&&i| doc.items[i].is_pending())
            .map(|&i| doc.items[i].host.as_deref().or(doc.host.as_deref()))
            .collect();
        if hosts.len() > 1 {
            let _ = flock(&lock_file, FlockOperation::Unlock);
            return Err(TrayError::refused(format!(
                "lockdown item '{item_id}' is pending on multiple hosts; pass --host to select one"
            )));
        }
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());

    let mut confirmed_any = false;
    for &idx in &matching_indices {
        let item = &mut doc.items[idx];
        if !item.is_pending() {
            continue;
        }
        if let Some(exp) = expected
            && (item.plugin != exp.plugin
                || item.status != exp.status
                || item.steps != exp.steps
                || item.reason != exp.reason
                || item.url != exp.url)
        {
            let _ = flock(&lock_file, FlockOperation::Unlock);
            return Err(TrayError::refused(format!(
                "lockdown item '{item_id}' changed since the tray menu was opened; please review and retry"
            )));
        }
        item.confirmed = true;
        item.confirmed_at = Some(now);
        confirmed_any = true;
    }

    if !confirmed_any {
        let _ = flock(&lock_file, FlockOperation::Unlock);
        return Err(TrayError::refused(format!(
            "lockdown item '{item_id}' is not pending (already revoked or confirmed)"
        )));
    }

    let updated = serde_json::to_string_pretty(&doc)?;
    write_private_file(&resolved, &updated)?;
    let _ = flock(&lock_file, FlockOperation::Unlock);
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symlink_alias_and_target_share_one_lockfile() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("status.json");
        let alias = tmp.path().join("alias.json");
        fs::write(
            &target,
            r#"{"items":[{"id":"ms/account","status":"failed"}]}"#,
        )
        .unwrap();
        std::os::unix::fs::symlink(&target, &alias).unwrap();

        confirm_item(&alias, "ms/account", None, None).unwrap();

        assert!(tmp.path().join("status.json.lock").exists());
        assert!(!tmp.path().join("alias.json.lock").exists());
        let status = read_status(&target).unwrap().unwrap();
        assert!(status.items[0].confirmed);
    }

    #[test]
    fn reads_pending_preserves_unknown_status_and_enforces_host_and_expectation() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("status.json");
        fs::write(
            &path,
            r#"{
              "host": "control-center",
              "started_at": 1700000000,
              "extra_meta": "keep-me",
              "items": [
                { "id": "aws/iam", "plugin": "aws", "status": "revoked" },
                { "id": "custom/retry", "plugin": "x", "status": "retrying" },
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
                  "host": "host-a",
                  "status": "failed",
                  "reason": "timeout",
                  "url": "javascript:alert(1)"
                },
                {
                  "id": "openrouter/key",
                  "plugin": "openrouter",
                  "host": "host-b",
                  "status": "failed",
                  "reason": "timeout"
                }
              ]
            }"#,
        )
        .unwrap();

        let status = read_status(&path).unwrap().unwrap();
        assert_eq!(status.pending_items().len(), 3);
        assert!(!status.is_finished());

        // Refuses confirming a revoked item.
        assert!(confirm_item(&path, "aws/iam", Some("control-center"), None).is_err());

        // Refuses ambiguous multi-host ID without --host.
        assert!(confirm_item(&path, "openrouter/key", None, None).is_err());
        // Succeeds when host is specified.
        let after_a = confirm_item(&path, "openrouter/key", Some("host-a"), None).unwrap();
        assert_eq!(after_a.pending_items().len(), 2);

        // Preserves unknown status string `"retrying"` verbatim on round-trip.
        let raw_after = fs::read_to_string(&path).unwrap();
        assert!(raw_after.contains("\"retrying\""), "{raw_after}");

        // Rejects stale expectation when steps or url changed.
        let stale = LockdownExpectation {
            started_at: Some(1_700_000_000),
            plugin: "microsoft".to_owned(),
            status: LockdownItemStatus::Manual,
            steps: Some("Old steps".to_owned()),
            reason: None,
            url: Some("https://mysignins.microsoft.com".to_owned()),
        };
        assert!(
            confirm_item(
                &path,
                "microsoft/account",
                Some("control-center"),
                Some(&stale)
            )
            .is_err()
        );

        let matching = LockdownExpectation {
            started_at: Some(1_700_000_000),
            plugin: "microsoft".to_owned(),
            status: LockdownItemStatus::Manual,
            steps: Some("Sign out everywhere".to_owned()),
            reason: None,
            url: Some("https://mysignins.microsoft.com".to_owned()),
        };
        let after_ms = confirm_item(
            &path,
            "microsoft/account",
            Some("control-center"),
            Some(&matching),
        )
        .unwrap();
        assert_eq!(after_ms.pending_items().len(), 1);
        // Unconfirmed `"retrying"` row still keeps `is_finished() == false` even after all manual/failed rows are done.
        let after_b = confirm_item(&path, "openrouter/key", Some("host-b"), None).unwrap();
        assert!(after_b.pending_items().is_empty());
        assert!(!after_b.is_finished());
        let unfinished: Vec<_> = after_b
            .unfinished_items()
            .iter()
            .map(|i| i.kind_label())
            .collect();
        assert_eq!(unfinished, ["retrying"]);
    }
}
