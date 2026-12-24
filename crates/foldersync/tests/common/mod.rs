//! Isolated laptop and control-center homes for tests that run the real `foldersync` binary.

use std::fs;
use std::os::unix::ffi::OsStrExt as _;
use std::path::PathBuf;
use std::process::Command;

use foldersync::config::Config;

/// Removes every `FOLDERSYNC_*` override so the child reads only the test's config file.
///
/// `std::env::vars` panics when any unrelated variable holds non-UTF-8 bytes, so this inspects
/// OS keys; only the name prefix matters, never the value.
pub(crate) fn scrub_foldersync_env(cmd: &mut Command) {
    for (key, _) in std::env::vars_os() {
        if key.as_os_str().as_bytes().starts_with(b"FOLDERSYNC_") {
            cmd.env_remove(&key);
        }
    }
}

pub(crate) fn setup_env() -> (tempfile::TempDir, PathBuf, PathBuf, Config) {
    let tmp = tempfile::tempdir().unwrap();
    let laptop_home = tmp.path().join("laptop_home");
    let server_home = tmp.path().join("server_home");
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let unison_dir = tmp.path().join("unison_home");

    fs::create_dir_all(&laptop_home).unwrap();
    fs::create_dir_all(&server_home).unwrap();
    fs::create_dir_all(&unison_dir).unwrap();

    // Note: integration tests run in separate processes or sequentially via a lock when
    // modifying HOME/UNISON; we keep all tests inside one sequential scenario or isolate via
    // binary invocation. Here we test via library with isolated dirs per test binary.
    let cfg = Config {
        local_host_name: "laptop".to_owned(),
        remote_host_name: Some("control-center".to_owned()),
        local_remote_home: Some(server_home.clone()),
        roots: vec![laptop_home.join("apps")],
        state_dir: Some(state_dir),
        cache_dir: Some(cache_dir),
        notify: false,
        mass_delete_threshold_percent: 50,
        mass_delete_min_files: 4,
        ..Config::default()
    };

    (tmp, laptop_home, server_home, cfg)
}

/// Runs the `foldersync` binary against an isolated config, laptop home, and Unison directory.
pub(crate) struct FoldersyncCli {
    cfg_path: PathBuf,
    home: PathBuf,
    unison_dir: PathBuf,
}

impl FoldersyncCli {
    pub(crate) fn new(
        tmp: &tempfile::TempDir,
        laptop_home: &std::path::Path,
        cfg: &Config,
    ) -> Self {
        let cfg_path = tmp.path().join("config.toml");
        fs::write(&cfg_path, toml::to_string(cfg).unwrap()).unwrap();
        Self {
            cfg_path,
            home: laptop_home.to_path_buf(),
            unison_dir: tmp.path().join("unison_home"),
        }
    }

    pub(crate) fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_foldersync"));
        scrub_foldersync_env(&mut cmd);
        cmd.arg("--config")
            .arg(&self.cfg_path)
            .args(args)
            .env("HOME", &self.home)
            .env("UNISON", &self.unison_dir)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        cmd
    }

    pub(crate) fn run(&self, args: &[&str]) -> std::process::Output {
        self.command(args).output().expect("spawn foldersync")
    }

    pub(crate) fn run_ok(&self, args: &[&str]) -> std::process::Output {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "foldersync {args:?} failed\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        out
    }

    /// Runs a command that must fail and returns its combined stdout and stderr.
    pub(crate) fn run_err(&self, args: &[&str]) -> String {
        let out = self.run(args);
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !out.status.success(),
            "foldersync {args:?} succeeded: {text}"
        );
        text
    }
}
