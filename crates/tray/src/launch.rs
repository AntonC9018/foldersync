//! Desktop process launching (editors, terminals, URLs, background actions) with optional KDE
//! integration behind the `kde` Cargo feature.

use std::env;
use std::process::{Command, Stdio};
use std::thread;

use url::Url;

/// Returns true when compiled with optional KDE Plasma integration.
#[must_use]
pub const fn kde_integration_enabled() -> bool {
    cfg!(feature = "kde")
}

/// Resolves the default diff editor command.
#[must_use]
pub fn default_editor() -> String {
    if let Ok(v) = env::var("FOLDERSYNC_EDITOR").or_else(|_| env::var("FETCH_GUARD_EDITOR"))
        && !v.trim().is_empty()
    {
        return v;
    }
    if let Ok(v) = env::var("VISUAL").or_else(|_| env::var("EDITOR"))
        && !v.trim().is_empty()
    {
        return v;
    }
    if kde_integration_enabled() {
        "code".to_owned()
    } else {
        "xdg-open".to_owned()
    }
}

/// Resolves the default interactive terminal emulator.
#[must_use]
pub fn default_terminal() -> String {
    if let Ok(v) = env::var("FOLDERSYNC_TERMINAL").or_else(|_| env::var("FETCH_GUARD_TERMINAL"))
        && !v.trim().is_empty()
    {
        return v;
    }
    if let Ok(v) = env::var("TERMINAL")
        && !v.trim().is_empty()
    {
        return v;
    }
    if kde_integration_enabled() {
        "konsole".to_owned()
    } else {
        "x-terminal-emulator".to_owned()
    }
}

/// Spawns a fire-and-forget process and reaps it on a helper thread so no zombie remains.
#[must_use]
pub fn spawn_reaped(program: &str, args: &[String]) -> bool {
    let Ok(mut child) = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    thread::spawn(move || {
        let _ = child.wait();
    });
    true
}

#[cfg(feature = "kde")]
fn systemd_run_base_args() -> Vec<String> {
    let mut args = vec![
        "--user".to_owned(),
        "--quiet".to_owned(),
        "--collect".to_owned(),
    ];
    if let Ok(path) = env::var("PATH")
        && !path.is_empty()
    {
        args.push(format!("--setenv=PATH={path}"));
    }
    args
}

/// Opens review `.diff` files in the user's editor. With the `kde` feature, isolates the editor
/// in a `systemd-run --user` transient cgroup so restarting the tray unit never kills the editor.
pub fn spawn_editor(editor_cmd: &str, files: &[String]) -> Result<(), String> {
    let parts =
        shlex::split(editor_cmd).ok_or_else(|| format!("invalid editor command: {editor_cmd}"))?;
    let Some((program, rest)) = parts.split_first() else {
        return Err("empty editor command".to_owned());
    };

    // `xdg-open` only accepts a single file/URL per invocation.
    if is_single_arg_opener(program) && files.len() > 1 {
        for file in files {
            spawn_editor_one(program, rest, std::slice::from_ref(file))?;
        }
        return Ok(());
    }

    spawn_editor_one(program, rest, files)
}

fn spawn_editor_one(program: &str, rest: &[String], files: &[String]) -> Result<(), String> {
    #[cfg(feature = "kde")]
    {
        let mut unit_args = systemd_run_base_args();
        unit_args.push("--property=ExitType=cgroup".to_owned());
        unit_args.push("--".to_owned());
        unit_args.push(program.to_owned());
        unit_args.extend(rest.iter().cloned());
        unit_args.extend(files.iter().cloned());
        let systemd_ok = Command::new("systemd-run")
            .args(&unit_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|st| st.success());
        if systemd_ok {
            return Ok(());
        }
    }

    let mut direct_args: Vec<String> = rest.to_vec();
    direct_args.extend(files.iter().cloned());
    if spawn_reaped(program, &direct_args) {
        Ok(())
    } else {
        Err(format!("failed to start {program}"))
    }
}

fn is_single_arg_opener(program: &str) -> bool {
    std::path::Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name == "xdg-open")
}

/// Launches an interactive terminal running `command`, invoking `on_error` if launch fails.
pub fn spawn_terminal<F>(terminal: &str, command: &[String], on_error: F)
where
    F: FnOnce(String) + Send + 'static,
{
    let terminal_owned = terminal.to_owned();
    let command_owned = command.to_vec();
    thread::spawn(move || {
        let Some(parts) = shlex::split(&terminal_owned) else {
            on_error(format!("invalid terminal command '{terminal_owned}'"));
            return;
        };
        let Some((program, rest)) = parts.split_first() else {
            on_error("empty terminal command".to_owned());
            return;
        };
        #[cfg(feature = "kde")]
        {
            let mut unit_args = systemd_run_base_args();
            unit_args.push("--property=ExitType=cgroup".to_owned());
            unit_args.push("--".to_owned());
            unit_args.push(program.clone());
            unit_args.extend(rest.iter().cloned());
            unit_args.push("-e".to_owned());
            unit_args.extend(command_owned.iter().cloned());
            if Command::new("systemd-run")
                .args(&unit_args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|st| st.success())
            {
                return;
            }
        }
        let mut direct_args: Vec<String> = rest.to_vec();
        direct_args.push("-e".to_owned());
        direct_args.extend(command_owned);
        if !spawn_reaped(program, &direct_args) {
            on_error(format!("failed to start terminal '{terminal_owned}'"));
        }
    });
}

/// Opens a validated `http://` or `https://` URL in the user's browser.
pub fn open_http_url(raw: &str) -> Result<(), String> {
    let parsed = Url::parse(raw.trim()).map_err(|e| format!("invalid URL: {e}"))?;
    if !matches!(parsed.scheme(), "https" | "http") {
        return Err(format!(
            "refusing non-HTTP URL scheme '{}'",
            parsed.scheme()
        ));
    }
    let opener = if kde_integration_enabled() {
        "kioclient"
    } else {
        "xdg-open"
    };
    let args = if kde_integration_enabled() {
        vec!["exec".to_owned(), parsed.to_string()]
    } else {
        vec![parsed.to_string()]
    };
    if spawn_reaped(opener, &args) {
        return Ok(());
    }
    // Fallback to xdg-open if kioclient is absent even when built with `kde`.
    if opener != "xdg-open" && spawn_reaped("xdg-open", &[parsed.to_string()]) {
        return Ok(());
    }
    Err(format!("failed to open URL with {opener}"))
}
