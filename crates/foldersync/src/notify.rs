//! Desktop notification sender for `foldersync` sync summaries, respecting the friction budget:
//! at most one summary notification per sync, deduplicated per state fingerprint.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::Duration;

use review_view::{ensure_private_dir, sanitize_line, write_private_file};
use serde::{Deserialize, Serialize};

use crate::manifest::sha256_hex;

const NOTIFY_TIMEOUT: Duration = Duration::from_secs(5);
const APP_TITLE: &str = "foldersync";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Urgency {
    Normal,
    Critical,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct NotificationState {
    fingerprint: String,
}

/// Sends one desktop notification only if `fingerprint` differs from the last sent fingerprint
/// recorded under `state_dir`. Passing `None` as `summary` clears the remembered fingerprint so
/// a future issue notifies again.
#[must_use]
pub fn notify_once_per_state(
    state_dir: &Path,
    summary: Option<&str>,
    fingerprint: &str,
    urgency: Urgency,
) -> bool {
    let record_path = state_dir.join("last-notification.json");
    let previous = fs::read_to_string(&record_path)
        .ok()
        .and_then(|t| serde_json::from_str::<NotificationState>(&t).ok())
        .map(|s| s.fingerprint)
        .unwrap_or_default();

    let Some(body) = summary.filter(|s| !s.trim().is_empty()) else {
        if !previous.is_empty() {
            let _ = ensure_private_dir(state_dir);
            let _ = write_private_file(
                &record_path,
                &serde_json::to_string(&NotificationState {
                    fingerprint: String::new(),
                })
                .unwrap_or_default(),
            );
        }
        return false;
    };

    let fp_hash = sha256_hex(fingerprint.as_bytes());
    if previous == fp_hash {
        return false;
    }

    let _ = ensure_private_dir(state_dir);
    if let Ok(json) = serde_json::to_string(&NotificationState {
        fingerprint: fp_hash,
    }) {
        let _ = write_private_file(&record_path, &json);
    }

    send_dbus_notification(body, urgency);
    true
}

fn send_dbus_notification(body: &str, urgency: Urgency) {
    let clean = sanitize_line(body, false);
    let (urgency_u8, icon) = match urgency {
        Urgency::Normal => (1u8, "dialog-information"),
        Urgency::Critical => (2u8, "dialog-warning"),
    };
    let mut hints: HashMap<&str, zbus::zvariant::Value<'_>> = HashMap::new();
    hints.insert("urgency", zbus::zvariant::Value::U8(urgency_u8));
    let actions: Vec<&str> = Vec::new();

    if let Ok(conn) = zbus::blocking::connection::Builder::session()
        .and_then(|b| b.method_timeout(NOTIFY_TIMEOUT).build())
    {
        let _ = conn.call_method(
            Some("org.freedesktop.Notifications"),
            "/org/freedesktop/Notifications",
            Some("org.freedesktop.Notifications"),
            "Notify",
            &(
                APP_TITLE,
                0u32,
                icon,
                APP_TITLE,
                clean.as_str(),
                actions,
                hints,
                -1i32,
            ),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deduplicates_identical_fingerprints_and_resets_when_cleared() {
        let tmp = tempfile::tempdir().unwrap();
        // First time fires (even without D-Bus in test env, returns true & records state).
        assert!(notify_once_per_state(
            tmp.path(),
            Some("1 conflict"),
            "fp-1",
            Urgency::Normal
        ));
        // Repeated identical state does NOT fire.
        assert!(!notify_once_per_state(
            tmp.path(),
            Some("1 conflict"),
            "fp-1",
            Urgency::Normal
        ));
        // New state fires once.
        assert!(notify_once_per_state(
            tmp.path(),
            Some("2 conflicts"),
            "fp-2",
            Urgency::Normal
        ));
        // Clearing resets so fp-2 will fire again if it recurs later.
        assert!(!notify_once_per_state(
            tmp.path(),
            None,
            "",
            Urgency::Normal
        ));
        assert!(notify_once_per_state(
            tmp.path(),
            Some("2 conflicts"),
            "fp-2",
            Urgency::Normal
        ));
    }
}
