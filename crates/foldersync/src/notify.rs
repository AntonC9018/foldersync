//! Desktop notification helper over `org.freedesktop.Notifications` with state-fingerprint
//! deduplication so repeated hourly syncs never spam the user.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::Duration;

use review_view::{ensure_private_dir, sanitize_line, write_private_file};
use serde::{Deserialize, Serialize};

use crate::manifest::sha256_hex;
use crate::status::acquire_state_lock;

const NOTIFY_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Urgency {
    Info,
    Warning,
    Critical,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct NotificationState {
    fingerprint: String,
}

/// Sends a freedesktop notification over an existing or fresh session D-Bus connection.
/// Returns `true` if `org.freedesktop.Notifications.Notify` succeeded.
pub fn send_on_connection(
    conn: &mut Option<zbus::blocking::Connection>,
    app: &str,
    title: &str,
    body: &str,
    urgency: Urgency,
    sticky: bool,
) -> bool {
    let (urgency_u8, icon) = match urgency {
        Urgency::Info => (1u8, "dialog-information"),
        Urgency::Warning => (1u8, "dialog-warning"),
        Urgency::Critical => (2u8, "dialog-error"),
    };
    let mut hints: HashMap<&str, zbus::zvariant::Value<'_>> = HashMap::new();
    hints.insert("urgency", zbus::zvariant::Value::U8(urgency_u8));
    let actions: Vec<&str> = Vec::new();
    let timeout_ms: i32 = if sticky { 0 } else { -1 };

    if conn.is_none() {
        *conn = zbus::blocking::connection::Builder::session()
            .and_then(|b| b.method_timeout(NOTIFY_TIMEOUT).build())
            .ok();
    }
    let Some(c) = conn.as_ref() else {
        return false;
    };
    if c.call_method(
        Some("org.freedesktop.Notifications"),
        "/org/freedesktop/Notifications",
        Some("org.freedesktop.Notifications"),
        "Notify",
        &(app, 0u32, icon, title, body, actions, hints, timeout_ms),
    )
    .is_err()
    {
        *conn = None;
        return false;
    }
    true
}

/// Sends one `foldersync` notification only if `fingerprint` differs from the last sent one,
/// persisting the fingerprint only after D-Bus delivery succeeds.
#[must_use]
pub fn notify_once_per_state(
    state_dir: &Path,
    summary: Option<&str>,
    fingerprint: &str,
    urgency: Urgency,
) -> bool {
    notify_once_with(state_dir, summary, fingerprint, urgency, |clean, u| {
        let mut conn = None;
        send_on_connection(&mut conn, "foldersync", "foldersync", clean, u, false)
    })
}

/// Escapes XML markup (`&`, `<`, `>`) and control characters for desktop notification bodies.
#[must_use]
pub fn escape_notification_body(body: &str) -> String {
    let clean = sanitize_line(body, false);
    let mut out = String::with_capacity(clean.len());
    for ch in clean.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

fn notify_once_with(
    state_dir: &Path,
    summary: Option<&str>,
    fingerprint: &str,
    urgency: Urgency,
    sender: impl FnOnce(&str, Urgency) -> bool,
) -> bool {
    let _lock = acquire_state_lock(state_dir).ok();
    let record_path = state_dir.join("last-notification.json");
    let previous = fs::read_to_string(&record_path)
        .ok()
        .and_then(|t| serde_json::from_str::<NotificationState>(&t).ok())
        .map(|s| s.fingerprint)
        .unwrap_or_default();

    let Some(body) = summary.filter(|s| !s.trim().is_empty()) else {
        if !previous.is_empty() {
            let _ = ensure_private_dir(state_dir);
            let _ = write_private_file(&record_path, r#"{"fingerprint":""}"#);
        }
        return false;
    };

    let fp_hash = sha256_hex(fingerprint.as_bytes());
    if previous == fp_hash {
        return false;
    }

    let clean = escape_notification_body(body);
    if !sender(&clean, urgency) {
        return false;
    }

    let _ = ensure_private_dir(state_dir);
    if let Ok(json) = serde_json::to_string(&NotificationState {
        fingerprint: fp_hash,
    }) {
        let _ = write_private_file(&record_path, &json);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deduplicates_only_after_successful_delivery_and_resets_when_cleared() {
        let tmp = tempfile::tempdir().unwrap();
        // Failed delivery must NOT save fingerprint so later retry can succeed.
        assert!(!notify_once_with(
            tmp.path(),
            Some("1 conflict"),
            "fp-1",
            Urgency::Warning,
            |_, _| false
        ));
        assert!(notify_once_with(
            tmp.path(),
            Some("1 conflict"),
            "fp-1",
            Urgency::Warning,
            |_, _| true
        ));
        assert!(!notify_once_with(
            tmp.path(),
            Some("1 conflict"),
            "fp-1",
            Urgency::Warning,
            |_, _| true
        ));
        assert!(notify_once_with(
            tmp.path(),
            Some("2 conflicts"),
            "fp-2",
            Urgency::Warning,
            |_, _| true
        ));
        assert!(!notify_once_with(
            tmp.path(),
            None,
            "",
            Urgency::Info,
            |_, _| true
        ));
        assert!(notify_once_with(
            tmp.path(),
            Some("2 conflicts"),
            "fp-2",
            Urgency::Warning,
            |_, _| true
        ));
    }
}
