//! Shared sanitized terminal and editor diff/review views.
//!
//! Untrusted paths, messages, and file diffs pass through [`sanitize_line`] / [`sanitize_text`]
//! before reaching a terminal, pager, or `.diff` file so control sequences and bidirectional
//! overrides stay inert.

use std::collections::HashMap;
use std::env;
use std::fmt::Write as _;
use std::fs::{self, DirBuilder};
use std::io::{self, IsTerminal, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::LazyLock;

use regex::Regex;
use rustix::process::geteuid;
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use thiserror::Error;
use unicode_general_category::{GeneralCategory, get_general_category};

pub const RED: &str = "\x1b[31m";
pub const BOLD: &str = "\x1b[1m";
pub const DIM: &str = "\x1b[2m";
pub const RESET: &str = "\x1b[0m";

/// Formats `message` as a `# [WARNING: ...]` comment line for a diff view or `.diff` file.
#[must_use]
pub fn warning_banner(message: &str) -> String {
    format!("# [WARNING: {message}]\n")
}

static SAFE_STEM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[^A-Za-z0-9._-]+").expect("valid stem regex"));

/// Errors produced while preparing or opening a review view.
#[derive(Debug, Error)]
pub enum ReviewViewError {
    /// An unsafe path, invalid command, or rejected review target.
    #[error("{0}")]
    Refused(String),

    /// An external editor command exited non-zero.
    #[error("Failed: {command} exited with {}", code.map_or_else(|| "signal".to_owned(), |c| c.to_string()))]
    CommandFailed { command: String, code: Option<i32> },

    /// Local filesystem or process spawn failure.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

impl ReviewViewError {
    pub fn refused(message: impl Into<String>) -> Self {
        Self::Refused(message.into())
    }
}

/// Safely truncates `text` to at most `max_chars` Unicode scalar values without panicking.
#[must_use]
pub fn prefix_chars(text: &str, max_chars: usize) -> &str {
    match text.char_indices().nth(max_chars) {
        Some((idx, _)) => &text[..idx],
        None => text,
    }
}

/// Returns a short prefix of an optional identifier, or `"none"` if absent/empty.
#[must_use]
pub fn short(value: Option<&str>, length: usize) -> &str {
    match value {
        Some(s) if !s.is_empty() => prefix_chars(s, length),
        _ => "none",
    }
}

/// Escapes control, format, and line-separator characters so untrusted strings stay inert.
#[must_use]
pub fn sanitize_line(text: &str, allow_tab: bool) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if allow_tab && ch == '\t' {
            out.push(ch);
        } else if ch < ' '
            || matches!(
                get_general_category(ch),
                GeneralCategory::Control
                    | GeneralCategory::Format
                    | GeneralCategory::LineSeparator
                    | GeneralCategory::ParagraphSeparator
            )
        {
            let code = ch as u32;
            if code <= 0xFFFF {
                let _ = write!(&mut out, "\\u{code:04x}");
            } else {
                let _ = write!(&mut out, "\\U{code:08x}");
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Sanitizes multi-line text line by line while preserving `\n` and `\t`.
#[must_use]
pub fn sanitize_text(text: &str) -> String {
    text.split('\n')
        .map(|line| sanitize_line(line, true))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Sanitizes untrusted text and XML-escapes `&`, `<`, `>` for freedesktop notification bodies.
#[must_use]
pub fn escape_notification_body(text: &str) -> String {
    let clean = sanitize_line(text, false);
    let mut out = String::with_capacity(clean.len());
    for ch in clean.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            other => out.push(other),
        }
    }
    out
}

/// Wraps `text` in ANSI style codes only when stdout is a terminal.
#[must_use]
pub fn paint(text: &str, styles: &[&str]) -> String {
    if io::stdout().is_terminal() {
        let mut out = String::new();
        for style in styles {
            out.push_str(style);
        }
        out.push_str(text);
        out.push_str(RESET);
        out
    } else {
        text.to_owned()
    }
}

#[must_use]
pub fn plural_with(count: usize, noun: &str, nouns: Option<&str>) -> String {
    if count == 1 {
        format!("{count} {noun}")
    } else if let Some(p) = nouns {
        format!("{count} {p}")
    } else {
        format!("{count} {noun}s")
    }
}

#[must_use]
pub fn plural(count: usize, noun: &str) -> String {
    plural_with(count, noun, None)
}

/// Prompts on stdout and returns the trimmed, lowercased response (or `"q"` on EOF/error).
#[must_use]
pub fn ask(prompt: &str) -> String {
    let _ = io::stdout().write_all(prompt.as_bytes());
    let _ = io::stdout().flush();
    let mut line = String::new();
    match io::stdin().read_line(&mut line) {
        Ok(0) | Err(_) => "q".to_owned(),
        Ok(_) => line.trim().to_lowercase(),
    }
}

/// Sanitizes `text` and pages it through `less -FX` (without `-R`) on a terminal, falling back
/// to stdout when not attached to a TTY or when `less` is unavailable.
pub fn page_text(text: &str) {
    let cleaned = sanitize_text(text);
    if io::stdout().is_terminal()
        && let Ok(mut child) = Command::new("less")
            .arg("-FX")
            .stdin(Stdio::piped())
            .spawn()
    {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(cleaned.as_bytes());
        }
        let _ = child.wait();
        return;
    }
    let _ = io::stdout().write_all(cleaned.as_bytes());
    let _ = io::stdout().flush();
}

/// Creates (with mode `0700`) and verifies that `path` is a real directory owned by the current
/// effective UID with no group or world access (refusing symlinks and hijacked `/tmp` dirs).
pub fn ensure_private_dir(path: &Path) -> Result<(), ReviewViewError> {
    if let Err(err) = DirBuilder::new().recursive(true).mode(0o700).create(path)
        && err.kind() != io::ErrorKind::AlreadyExists
    {
        return Err(ReviewViewError::Io(err));
    }
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(ReviewViewError::refused(format!(
            "refusing non-directory or symlink review directory: {}",
            path.display()
        )));
    }
    let euid = geteuid().as_raw();
    if meta.uid() != euid {
        return Err(ReviewViewError::refused(format!(
            "refusing review directory not owned by current user: {}",
            path.display()
        )));
    }
    if (meta.mode() & 0o077) != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        let recheck = fs::symlink_metadata(path)?;
        if recheck.file_type().is_symlink()
            || !recheck.is_dir()
            || recheck.uid() != euid
            || (recheck.mode() & 0o077) != 0
        {
            return Err(ReviewViewError::refused(format!(
                "refusing review directory with unsafe permissions: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Returns a private per-user runtime directory for `app_name` under `$XDG_RUNTIME_DIR` (falling
/// back to `$TMPDIR/<app_name>-<euid>`), verified with [`ensure_private_dir`].
pub fn runtime_review_dir(app_name: &str) -> Result<PathBuf, ReviewViewError> {
    let path = if let Some(base) = env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        PathBuf::from(base).join(app_name)
    } else {
        env::temp_dir().join(format!("{app_name}-{}", geteuid().as_raw()))
    };
    ensure_private_dir(&path)?;
    Ok(path)
}

/// Atomically writes `content` to `path` with mode `0600` (FD-based permissions before persist).
pub fn write_private_file(path: &Path, content: &str) -> Result<(), ReviewViewError> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let mut temp = NamedTempFile::new_in(dir)?;
    temp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))?;
    temp.write_all(content.as_bytes())?;
    temp.persist(path)
        .map_err(|e| ReviewViewError::Io(e.error))?;
    Ok(())
}

/// Builds a filesystem-safe, collision-resistant filename prefix `<stem>-<path_hash>-<suffix>`
/// for a review file representing `target`.
#[must_use]
pub fn review_file_prefix(target: &Path, default_stem: &str, suffix: &str) -> String {
    let base = target
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let replaced = SAFE_STEM.replace_all(&base, "_");
    let stem = replaced.trim_matches(['.', '_', '-']);
    let stem = if stem.is_empty() { default_stem } else { stem };
    let path_str = target.to_str().unwrap_or("");
    let digest = Sha256::digest(path_str.as_bytes());
    let mut path_hash = String::with_capacity(8);
    for b in &digest[..4] {
        let _ = write!(&mut path_hash, "{b:02x}");
    }
    format!("{stem}-{path_hash}-{suffix}")
}

/// Formats summary lines as `# `-prefixed comments followed by a blank line.
#[must_use]
pub fn render_comment_header(lines: &[String]) -> String {
    let mut rendered = lines
        .iter()
        .map(|line| {
            if line.is_empty() {
                "#".to_owned()
            } else {
                format!("# {line}")
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    rendered.push_str("\n\n");
    rendered
}

/// Combines a rendered comment header with a diff body, bracketing the body with a
/// [`warning_banner`] when `warning` is set (for example, because the diff was truncated).
#[must_use]
pub fn format_diff_file(header: &str, body: &str, warning: Option<&str>) -> String {
    match warning {
        Some(message) => {
            let banner = warning_banner(message);
            format!("{header}{banner}\n{body}\n{banner}")
        }
        None => format!("{header}{body}"),
    }
}

/// Inserts `# ...` annotation lines above matching `diff --git ... b/<path>` file headers.
#[must_use]
pub fn annotate_unified_diff<S: std::hash::BuildHasher>(
    diff_text: &str,
    by_path: &HashMap<String, Vec<String>, S>,
) -> String {
    if by_path.is_empty() {
        return diff_text.to_owned();
    }
    let mut out = Vec::new();
    for line in diff_text.split('\n') {
        if line.starts_with("diff --git ")
            && let Some((_, path)) = line.split_once(" b/")
            && let Some(notes) = by_path.get(path)
        {
            out.extend(notes.iter().cloned());
        }
        out.push(line.to_owned());
    }
    out.join("\n")
}

/// Opens `files` using a shell-tokenized editor command (e.g. `code --wait`).
pub fn open_in_editor(editor_cmd: &str, files: &[PathBuf]) -> Result<(), ReviewViewError> {
    let parts = shlex::split(editor_cmd)
        .ok_or_else(|| ReviewViewError::refused(format!("invalid editor command: {editor_cmd}")))?;
    let Some((program, rest)) = parts.split_first() else {
        return Err(ReviewViewError::refused("empty editor command"));
    };
    let exit = Command::new(program)
        .args(rest)
        .args(files)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()?;
    if !exit.success() {
        return Err(ReviewViewError::CommandFailed {
            command: editor_cmd.to_owned(),
            code: exit.code(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn sanitize_escapes_control_and_bidi_chars() {
        assert_eq!(sanitize_line("ok\tkept", true), "ok\tkept");
        assert_eq!(sanitize_line("ok\tescaped", false), "ok\\u0009escaped");
        assert_eq!(sanitize_line("\x1b[31mred", false), "\\u001b[31mred");
        assert_eq!(sanitize_line("a\u{202e}b", false), "a\\u202eb");
        assert_eq!(
            sanitize_text("line1\tcol\nline2\x1b[0m"),
            "line1\tcol\nline2\\u001b[0m"
        );
    }

    #[test]
    fn ensure_private_dir_rejects_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("real");
        fs::create_dir(&target).unwrap();
        let link = tmp.path().join("link");
        symlink(&target, &link).unwrap();
        assert!(ensure_private_dir(&link).is_err());
    }

    #[test]
    fn write_private_file_sets_0600_permissions() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("secret.diff");
        write_private_file(&file, "diff content\n").unwrap();
        let meta = fs::symlink_metadata(&file).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
        assert_eq!(fs::read_to_string(&file).unwrap(), "diff content\n");
    }

    #[test]
    fn short_handles_non_ascii_without_panicking() {
        assert_eq!(short(Some("🚀✨🔥🎉🌟"), 3), "🚀✨🔥");
        assert_eq!(short(None, 10), "none");
    }

    #[test]
    fn review_file_prefix_disambiguates_same_basename_paths() {
        let pa = review_file_prefix(Path::new("/tmp/work-a/app"), "repo", "abcdef1234");
        let pb = review_file_prefix(Path::new("/tmp/work-b/app"), "repo", "abcdef1234");
        assert!(pa.starts_with("app-"));
        assert!(pa.ends_with("-abcdef1234"));
        assert_ne!(pa, pb);
    }

    #[test]
    fn render_comment_header_and_annotations_work() {
        let header =
            render_comment_header(&["line one".to_owned(), String::new(), "two".to_owned()]);
        assert_eq!(header, "# line one\n#\n# two\n\n");

        let mut notes = HashMap::new();
        notes.insert(
            "src/a.rs".to_owned(),
            vec!["# [NOTE] check this".to_owned()],
        );
        let diff = "diff --git a/src/a.rs b/src/a.rs\n+hi\n";
        assert_eq!(
            annotate_unified_diff(diff, &notes),
            "# [NOTE] check this\ndiff --git a/src/a.rs b/src/a.rs\n+hi\n"
        );
    }
}
