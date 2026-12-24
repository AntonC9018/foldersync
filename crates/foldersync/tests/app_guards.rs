//! End-to-end tests for app hooks and `SQLite` databases, over a stand-in for `ssh` that runs the
//! remote command in the control center's home on this machine.

mod common;

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use common::{FoldersyncCli, setup_env};
use foldersync::config::Config;
use foldersync::manifest::MANIFEST_FILE;
use rustix::fs::{FlockOperation, flock};

struct Hosts {
    tmp: tempfile::TempDir,
    cfg: Config,
    cli: FoldersyncCli,
    laptop: PathBuf,
    server: PathBuf,
}

/// A folder `apps/App` on the laptop with the given manifest and one file.
fn hosts(manifest: &str) -> Hosts {
    let (tmp, laptop_home, server_home, cfg) = setup_env();
    let ssh = tmp.path().join("fake-ssh");
    // Like sshd, runs the command line after the host with a shell in the home directory, and
    // leaves it running when the connection ends.
    fs::write(
        &ssh,
        format!(
            "#!/bin/sh\nwhile [ \"$1\" != control-center ]; do shift; done\nshift\n\
             while :; do case $1 in -*) shift 2;; *) break;; esac; done\nexport HOME='{home}' UNISON='{unison}'\ncd \"$HOME\"\n\
             exec setsid -f -w sh -c \"$*\"\n",
            home = server_home.display(),
            unison = tmp.path().join("unison_server").display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o755)).unwrap();
    let cfg = Config {
        host: Some("control-center".to_owned()),
        ssh_command: ssh.to_str().unwrap().to_owned(),
        local_remote_home: None,
        mass_delete_min_files: 100,
        ..cfg
    };
    let cli = FoldersyncCli::new(&tmp, &laptop_home, &cfg);
    let laptop = laptop_home.join("apps/App");
    fs::create_dir_all(&laptop).unwrap();
    fs::write(laptop.join(MANIFEST_FILE), manifest).unwrap();
    fs::write(laptop.join("file"), "v1\n").unwrap();
    Hosts {
        server: server_home.join("apps/App"),
        tmp,
        cfg,
        cli,
        laptop,
    }
}

impl Hosts {
    /// Makes the laptop run `script` with `sh` instead of Unison, passing Unison's arguments.
    fn replace_laptop_unison(&mut self, script: &str) {
        self.cfg.unison_command = self.write_script("laptop-unison", script);
        self.reload_config();
    }

    /// The same on either side, in the order of [`Self::sides`].
    fn replace_unison(&mut self, side: usize, script: &str) {
        if side == 0 {
            self.replace_laptop_unison(script);
        } else {
            self.cfg.remote_unison_command = Some(self.write_script("server-unison", script));
            self.reload_config();
        }
    }

    fn write_script(&self, name: &str, script: &str) -> String {
        let path = self.tmp.path().join(name);
        fs::write(&path, format!("#!/bin/sh\n{script}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path.to_str().unwrap().to_owned()
    }

    fn reload_config(&mut self) {
        self.cli = FoldersyncCli::new(&self.tmp, home(&self.laptop), &self.cfg);
    }

    fn enroll_args(&self) -> [&str; 2] {
        ["enroll", self.laptop.to_str().unwrap()]
    }

    /// Syncs successfully and returns the folder's report.
    fn sync(&self) -> serde_json::Value {
        let out = self.cli.run_ok(&["sync", "--no-notify", "--json"]);
        report_of(&out.stdout)
    }

    fn status(&self) -> serde_json::Value {
        let out = self.cli.run_ok(&["status", "--local-only", "--json"]);
        report_of(&out.stdout)
    }

    fn skips(&self) -> u64 {
        self.status()["consecutive_lock_skips"].as_u64().unwrap()
    }

    fn sides(&self) -> [&Path; 2] {
        [&self.laptop, &self.server]
    }
}

/// The home directory of the host that keeps the folder at `side`.
fn home(side: &Path) -> &Path {
    side.ancestors().nth(2).unwrap()
}

fn report_of(stdout: &[u8]) -> serde_json::Value {
    let report: serde_json::Value = serde_json::from_slice(stdout).unwrap();
    report["folders"][0].clone()
}

fn sql(db: &Path, statements: &str) -> String {
    let out = Command::new("sqlite3")
        .arg(db)
        .arg(statements)
        .output()
        .expect("spawn sqlite3");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

/// Starts an app that runs `statements` on `db` and keeps it open until its stdin closes.
fn open_app(db: &Path, statements: &str) -> Child {
    let mut app = Command::new("sqlite3")
        .arg(db)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .expect("spawn sqlite3");
    app.stdin
        .as_mut()
        .unwrap()
        .write_all(statements.as_bytes())
        .unwrap();
    app
}

/// `path` with `suffix` added to its name.
fn beside(path: &Path, suffix: &str) -> PathBuf {
    PathBuf::from(format!("{}{suffix}", path.display()))
}

/// Files below `dir` whose name ends with `suffix`.
fn files_ending(dir: &Path, suffix: &str) -> Vec<PathBuf> {
    walkdir::WalkDir::new(dir)
        .into_iter()
        .map(|entry| entry.unwrap().into_path())
        .filter(|path| path.to_string_lossy().ends_with(suffix))
        .collect()
}

/// Leaves `db` as an app killed right after writing `value` would: the row is only in the log.
fn crash_after_insert(db: &Path, value: &str) {
    let copy = db.with_extension("copy");
    let mut app = open_app(
        db,
        &format!(
            "PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0; \
             CREATE TABLE IF NOT EXISTS t(v); INSERT INTO t VALUES ('{value}');\n\
             .shell cp '{db}' '{copy}' && cp '{db}-wal' '{copy}-wal'\n",
            db = db.display(),
            copy = copy.display()
        ),
    );
    drop(app.stdin.take());
    assert!(app.wait().unwrap().success());
    fs::rename(&copy, db).unwrap();
    fs::rename(beside(&copy, "-wal"), beside(db, "-wal")).unwrap();
}

const LOCK: &str = "[hooks]\nlock = \"locks/app.lock\"\n[databases]\nsqlite = [\"*.db\"]\n";

#[test]
fn a_held_lock_on_either_host_skips_the_folder() {
    let hosts = hosts(LOCK);
    hosts.cli.run_ok(&hosts.enroll_args());
    assert_eq!(
        fs::read_to_string(hosts.server.join("file")).unwrap(),
        "v1\n"
    );

    fs::write(hosts.laptop.join("file"), "v2\n").unwrap();
    for (skips, side) in (1..).zip(hosts.sides()) {
        let lock = fs::File::open(side.join("locks/app.lock")).unwrap();
        flock(&lock, FlockOperation::LockShared).unwrap();
        let report = hosts.sync();
        assert_eq!(report["outcome"], "lock_skipped", "{report}");
        let warning = report["warning"].as_str().unwrap();
        assert!(
            warning.contains("the app holds locks/app.lock"),
            "{warning}"
        );
        assert_eq!(report["error"], serde_json::Value::Null);
        assert_eq!(hosts.skips(), skips);
        assert_eq!(
            fs::read_to_string(hosts.server.join("file")).unwrap(),
            "v1\n"
        );
    }

    // The locks went with the handles, and neither the lock file nor its replacement crosses.
    fs::write(hosts.laptop.join("locks/app.lock"), "pid\n").unwrap();
    assert_eq!(hosts.sync()["outcome"], "ok");
    assert_eq!(hosts.skips(), 0);
    assert_eq!(
        fs::read_to_string(hosts.server.join("file")).unwrap(),
        "v2\n"
    );
    assert_eq!(fs::read(hosts.server.join("locks/app.lock")).unwrap(), b"");
}

#[test]
fn a_skipped_folder_does_not_repeat_the_last_error() {
    let hosts = hosts(LOCK);
    hosts.cli.run_ok(&hosts.enroll_args());
    fs::write(hosts.laptop.join("x.db"), "not a database\n").unwrap();
    hosts.cli.run_err(&["sync", "--no-notify"]);

    let lock = fs::File::open(hosts.laptop.join("locks/app.lock")).unwrap();
    flock(&lock, FlockOperation::LockShared).unwrap();
    let out = hosts.cli.run_ok(&["sync", "--no-notify", "--json"]);
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["folders"][0]["outcome"], "lock_skipped", "{report}");
    assert_eq!(report["folders"][0]["error"], serde_json::Value::Null);
    assert_eq!(report["notification_summary"], serde_json::Value::Null);
    // It is still unresolved, so the status keeps it.
    let error = hosts.status()["error"].to_string();
    assert!(error.contains("x.db"), "{error}");
}

#[test]
fn databases_are_checkpointed_and_stale_logs_never_meet_a_new_database() {
    let hosts = hosts(LOCK);
    let db = |side: &Path| side.join("x.db");
    crash_after_insert(&db(&hosts.laptop), "one");
    assert!(hosts.laptop.join("x.db-wal").exists());
    // Left over from an older copy on the control center.
    fs::create_dir_all(&hosts.server).unwrap();
    fs::write(hosts.server.join("x.db-wal"), "stale").unwrap();
    hosts.cli.run_ok(&hosts.enroll_args());
    assert!(!hosts.server.join("x.db-wal").exists());
    assert_eq!(sql(&db(&hosts.server), "SELECT v FROM t"), "one");

    crash_after_insert(&db(&hosts.server), "two");
    assert_eq!(hosts.sync()["outcome"], "ok");
    assert_eq!(sql(&db(&hosts.laptop), "SELECT v FROM t"), "one\ntwo");

    // Rollback-journal databases work the same way.
    sql(
        &db(&hosts.laptop),
        "PRAGMA journal_mode = DELETE; INSERT INTO t VALUES ('three')",
    );
    hosts.sync();
    assert_eq!(sql(&db(&hosts.server), "SELECT count(*) FROM t"), "3");

    // A file that is not a database stops the folder instead of being copied blindly.
    fs::write(
        hosts.server.join("y.db"),
        "not a database, whatever its name says\n",
    )
    .unwrap();
    let text = hosts.cli.run_err(&["sync", "--no-notify"]);
    assert!(text.contains("cannot checkpoint database y.db"), "{text}");
    assert!(!hosts.laptop.join("y.db").exists());
}

#[test]
fn a_damaged_database_does_not_sync() {
    let hosts = hosts(LOCK);
    let db = hosts.laptop.join("x.db");
    sql(
        &db,
        "PRAGMA page_size = 4096; CREATE TABLE t(v); \
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 999) \
         INSERT INTO t SELECT hex(randomblob(50)) FROM n",
    );
    hosts.cli.run_ok(&hosts.enroll_args());
    let intact = fs::read(&db).unwrap();
    let mut damaged = intact.clone();
    damaged[4 * 4096..6 * 4096].fill(0xff);
    for (side, host) in hosts.sides().into_iter().zip(["laptop", "control-center"]) {
        fs::write(side.join("x.db"), &damaged).unwrap();
        let text = hosts.cli.run_err(&["sync", "--no-notify"]);
        let expected = format!("database x.db is damaged on {host}");
        assert!(text.contains(&expected), "{text}");
        fs::write(side.join("x.db"), &intact).unwrap();
    }
    assert_eq!(hosts.sync()["outcome"], "ok");
    assert_eq!(fs::read(&db).unwrap(), intact);
}

#[test]
fn a_database_that_needs_its_app_to_be_checked_still_syncs() {
    let hosts = hosts(LOCK);
    let db = hosts.laptop.join("x.db");
    sql(
        &db,
        "CREATE TABLE t(v); CREATE INDEX i ON t(v); INSERT INTO t VALUES ('one')",
    );
    let edit = "PRAGMA writable_schema = ON; \
                UPDATE sqlite_master SET sql = 'CREATE TABLE t(v COLLATE apps_own)' WHERE name = 't'";
    let edited = Command::new("sqlite3")
        .arg(&db)
        .args([".dbconfig defensive off", edit])
        .status()
        .unwrap();
    assert!(edited.success());
    hosts.cli.run_ok(&hosts.enroll_args());
    assert_eq!(
        sql(&hosts.server.join("x.db"), "SELECT v FROM t NOT INDEXED"),
        "one"
    );
}

#[test]
fn an_open_database_skips_the_folder() {
    let hosts = hosts("[hooks]\ncheck-running = \"false\"\n[databases]\nsqlite = [\"*.db\"]\n");
    let db = hosts.laptop.join("x.db");
    sql(&db, "PRAGMA journal_mode = WAL; CREATE TABLE t(v)");
    hosts.cli.run_ok(&hosts.enroll_args());
    let mut app = open_app(&db, "INSERT INTO t VALUES ('open');\n");
    wait_until(|| {
        hosts
            .laptop
            .join("x.db-wal")
            .metadata()
            .is_ok_and(|m| m.len() > 0)
    });
    let report = hosts.sync();
    assert_eq!(report["outcome"], "lock_skipped", "{report}");
    drop(app.stdin.take());
    app.wait().unwrap();
    assert_eq!(hosts.sync()["outcome"], "ok");
    assert_eq!(sql(&hosts.server.join("x.db"), "SELECT v FROM t"), "open");
}

/// Neither host may take a missing folder for one whose files were all deleted.
#[test]
fn a_missing_folder_refuses_the_sync() {
    for hooks in [LOCK, STOP_START, "[hooks]\ncheck-running = \"false\"\n"] {
        let hosts = hosts(hooks);
        hosts.cli.run_ok(&hosts.enroll_args());
        let elsewhere = hosts.server.with_extension("moved");
        fs::rename(&hosts.server, &elsewhere).unwrap();
        let text = hosts.cli.run_err(&["sync", "--no-notify"]);
        assert!(
            text.contains("cannot open the folder on control-center"),
            "{text}"
        );
        assert!(!hosts.server.exists());
        assert!(hosts.laptop.join("file").exists());

        fs::rename(&elsewhere, &hosts.server).unwrap();
        assert_eq!(hosts.sync()["outcome"], "ok");
    }
}

/// A command must not pick up what the other host put into the folder, such as a compose file.
#[test]
fn hooks_run_in_the_home_directory() {
    for hooks in [
        "stop = \"pwd >>$HOME/where\"\nstart = \"pwd >>$HOME/where\"\n",
        "check-running = \"pwd >>$HOME/where; false\"\n",
    ] {
        let hosts = hosts(&format!("[hooks]\n{hooks}"));
        hosts.cli.run_ok(&hosts.enroll_args());
        for side in hosts.sides() {
            let expected = format!("{0}\n{0}\n", home(side).display());
            wait_for_log(&home(side).join("where"), &expected);
        }
    }
}

const STOP_START: &str = "[hooks]\n\
     stop = \"test ! -e $HOME/apps/App/refuse && echo stop >>$HOME/log && echo noise\"\n\
     start = \"echo start >>$HOME/log\"\n";

#[test]
fn stop_and_start_surround_the_sync_on_both_hosts() {
    let hosts = hosts(STOP_START);
    let logs = hosts.sides().map(|side| home(side).join("log"));
    hosts.cli.run_ok(&hosts.enroll_args());
    fs::write(hosts.server.join("file"), "v2\n").unwrap();
    hosts.sync();
    assert_eq!(
        fs::read_to_string(hosts.laptop.join("file")).unwrap(),
        "v2\n"
    );
    for log in &logs {
        wait_for_log(log, "stop\nstart\nstop\nstart\n");
    }

    // A failed `stop` refuses the sync. The app is started again even there, as it may have been
    // stopped halfway.
    fs::write(hosts.server.join("refuse"), "").unwrap();
    fs::write(hosts.laptop.join("file"), "v3\n").unwrap();
    let text = hosts.cli.run_err(&["sync", "--no-notify"]);
    assert!(
        text.contains("the stop command failed on control-center"),
        "{text}"
    );
    assert_eq!(
        fs::read_to_string(hosts.server.join("file")).unwrap(),
        "v2\n"
    );
    let [laptop_log, server_log] = &logs;
    wait_for_log(laptop_log, "stop\nstart\nstop\nstart\nstop\nstart\n");
    wait_for_log(server_log, "stop\nstart\nstop\nstart\nstart\n");
}

#[test]
fn start_runs_after_an_interrupted_stop() {
    let hosts = hosts(
        "[hooks]\n\
         stop = \"echo stop >>$HOME/log; case $HOME in *laptop*) kill -TERM 0; sleep 20;; esac\"\n\
         start = \"echo start >>$HOME/log\"\n",
    );
    let text = hosts.cli.run_err(&hosts.enroll_args());
    assert!(text.contains("the stop command failed on laptop"), "{text}");
    let log = home(&hosts.laptop).join("log");
    assert_eq!(fs::read_to_string(log).unwrap(), "stop\nstart\n");
}

#[test]
fn start_runs_on_both_hosts_when_foldersync_is_killed() {
    let hosts = hosts(STOP_START);
    hosts.cli.run_ok(&hosts.enroll_args());
    // Holds the control center's side after `stop`, where `foldersync` waits for it.
    let paused = hosts.tmp.path().join("paused");
    fs::write(
        hosts.laptop.join(MANIFEST_FILE),
        format!(
            "[hooks]\nstop = \"echo stop >>$HOME/log; case $HOME in *server*) touch '{}'; sleep 1;; esac\"\n\
             start = \"echo start >>$HOME/log\"\n",
            paused.display()
        ),
    )
    .unwrap();
    let mut sync = hosts.cli.command(&["sync", "--no-notify"]).spawn().unwrap();
    wait_until(|| paused.exists());
    sync.kill().unwrap();
    sync.wait().unwrap();
    for side in hosts.sides() {
        let log = home(side).join("log");
        wait_for_log(&log, "stop\nstart\nstop\nstart\n");
    }
}

#[test]
fn start_waits_for_unison_when_foldersync_is_killed() {
    let mut hosts = hosts(STOP_START);
    let running = hosts.tmp.path().join("running");
    hosts.replace_laptop_unison(&format!(
        "touch '{}'; sleep 1; echo unison >>$HOME/log",
        running.display()
    ));
    let mut enroll = hosts.cli.command(&hosts.enroll_args()).spawn().unwrap();
    wait_until(|| running.exists());
    enroll.kill().unwrap();
    enroll.wait().unwrap();
    wait_for_log(&home(&hosts.laptop).join("log"), "stop\nunison\nstart\n");
}

#[test]
fn a_failed_start_is_reported_with_its_host() {
    let hosts = hosts("[hooks]\nstop = \"true\"\nstart = \"test ! -e $HOME/broken\"\n");
    hosts.cli.run_ok(&hosts.enroll_args());
    for (version, (side, host)) in
        (2..).zip(hosts.sides().into_iter().zip(["laptop", "control-center"]))
    {
        let broken = home(side).join("broken");
        fs::write(&broken, "").unwrap();
        let text = format!("v{version}\n");
        fs::write(hosts.laptop.join("file"), &text).unwrap();

        let out = hosts.cli.run(&["sync", "--no-notify", "--json"]);
        assert!(!out.status.success());
        let run: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let expected =
            format!("the start command failed, so the app may still be stopped on {host}");
        assert_eq!(run["folders"][0]["error"], *expected, "{run}");
        let summary = run["notification_summary"].as_str().unwrap();
        assert!(summary.contains("App: "), "{summary}");
        assert!(summary.contains(&expected), "{summary}");
        assert_eq!(hosts.status()["error"], *expected);
        // The files still went across.
        assert_eq!(fs::read_to_string(hosts.server.join("file")).unwrap(), text);

        fs::remove_file(&broken).unwrap();
        assert_eq!(hosts.sync()["outcome"], "ok");
    }

    fs::write(home(&hosts.laptop).join("broken"), "").unwrap();
    let text = hosts
        .cli
        .run_err(&["enroll", "--re-enroll", hosts.enroll_args()[1]]);
    assert!(text.contains("the start command failed"), "{text}");
}

#[test]
fn a_failed_start_is_reported_beside_the_error_of_the_sync() {
    let mut hosts = hosts("[hooks]\nstop = \"true\"\nstart = \"false\"\n");
    hosts.replace_laptop_unison("echo no unison today >&2; exit 3");
    let text = hosts.cli.run_err(&hosts.enroll_args());
    assert!(text.contains("no unison today"), "{text}");
    assert!(text.contains("the start command failed"), "{text}");
}

#[test]
fn overlapping_syncs_do_not_start_each_others_app() {
    let mut hosts = hosts(STOP_START);
    hosts.cli.run_ok(&hosts.enroll_args());
    let unison = std::mem::take(&mut hosts.cfg.unison_command);
    let running = hosts.tmp.path().join("running");
    let finish = hosts.tmp.path().join("finish");
    hosts.replace_laptop_unison(&format!(
        "touch '{}'; while [ ! -e '{}' ]; do sleep 0.05; done; echo unison >>$HOME/log",
        running.display(),
        finish.display()
    ));
    // The first sync dies, but its Unison goes on.
    let mut first = hosts.cli.command(&["sync", "--no-notify"]).spawn().unwrap();
    wait_until(|| running.exists());
    first.kill().unwrap();
    first.wait().unwrap();

    hosts.cfg.unison_command = unison;
    hosts.reload_config();
    let report = hosts.sync();
    assert_eq!(report["outcome"], "lock_skipped", "{report}");
    let warning = report["warning"].as_str().unwrap();
    assert!(
        warning.contains("on laptop: another sync of it has not ended"),
        "{warning}"
    );
    let log = home(&hosts.laptop).join("log");
    assert_eq!(fs::read_to_string(&log).unwrap(), "stop\nstart\nstop\n");
    fs::write(&finish, "").unwrap();
    wait_for_log(&log, "stop\nstart\nstop\nunison\nstart\n");

    // The control center refuses just the same.
    let state = home(&hosts.server).join(".local/state/foldersync");
    let lock = fs::read_dir(state)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.extension().is_some_and(|ext| ext == "lock"))
        .unwrap();
    let held = fs::File::open(lock).unwrap();
    flock(&held, FlockOperation::LockExclusive).unwrap();
    let server_log = home(&hosts.server).join("log");
    let before = fs::read_to_string(&server_log).unwrap();
    let report = hosts.sync();
    assert_eq!(report["outcome"], "lock_skipped", "{report}");
    let warning = report["warning"].as_str().unwrap();
    assert!(
        warning.contains("on control-center: another sync"),
        "{warning}"
    );
    assert_eq!(fs::read_to_string(&server_log).unwrap(), before);
    drop(held);
    assert_eq!(hosts.sync()["outcome"], "ok");
}

#[test]
fn an_app_left_running_by_start_does_not_keep_the_lock() {
    let hosts = hosts(
        "[hooks]\nstop = \"true\"\n\
         start = \"case $HOME in *laptop*) sleep 30 & echo $! >>$HOME/apps.pid;; esac\"\n",
    );
    let started = Instant::now();
    hosts.cli.run_ok(&hosts.enroll_args());
    let outcome = hosts.sync()["outcome"].clone();
    let elapsed = started.elapsed();
    for pid in fs::read_to_string(home(&hosts.laptop).join("apps.pid"))
        .unwrap()
        .lines()
    {
        assert!(Command::new("kill").arg(pid).status().unwrap().success());
    }
    assert_eq!(outcome, "ok");
    assert!(elapsed < Duration::from_secs(20), "waited {elapsed:?}");
}

#[test]
fn check_running_skips_and_warns_when_the_app_starts_meanwhile() {
    // Runs once `$HOME/running` exists; `$HOME/later` makes it start right after the first check.
    let hosts = hosts(
        "[hooks]\ncheck-running = '''test -e $HOME/running || \
         { test -e $HOME/later && mv $HOME/later $HOME/running; false; }'''\n",
    );
    hosts.cli.run_ok(&hosts.enroll_args());
    let server_home = home(&hosts.server);
    fs::write(server_home.join("later"), "").unwrap();
    let report = hosts.sync();
    assert_eq!(report["outcome"], "ok");
    let warning = report["warning"].as_str().unwrap();
    assert!(
        warning.contains("started on control-center during the sync"),
        "{warning}"
    );
    assert_eq!(hosts.sync()["outcome"], "lock_skipped");
}

#[test]
fn check_running_does_not_find_itself_in_a_command_line() {
    let app = format!("guard-test-app-{}", std::process::id());
    // The pipe keeps the hook's own shell alive next to `pgrep`.
    let hosts = hosts(&format!(
        "[hooks]\ncheck-running = \"pgrep -f {app} | grep -q .\"\n"
    ));
    hosts.cli.run_ok(&hosts.enroll_args());
    let report = hosts.sync();
    assert_eq!(report["outcome"], "ok", "{report}");
    assert_eq!(report["warning"], serde_json::Value::Null);

    let mut running = Command::new("sh")
        .args(["-c", "read -r _", &app])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    assert_eq!(hosts.sync()["outcome"], "lock_skipped");
    drop(running.stdin.take());
    running.wait().unwrap();
}

#[test]
fn a_check_that_fails_refuses_the_sync() {
    // `$HOME/how` says what the check does, and defaults to reporting that the app is not running.
    let hosts = hosts(
        "[hooks]\ncheck-running = \"eval \\\"$(cat $HOME/how 2>/dev/null || echo false)\\\"\"\n",
    );
    hosts.cli.run_ok(&hosts.enroll_args());
    fs::write(hosts.laptop.join("file"), "v2\n").unwrap();
    for (side, host) in hosts.sides().into_iter().zip(["laptop", "control-center"]) {
        let how = home(side).join("how");
        for failure in ["no-such-command-here", "exit 126", "kill -KILL $$"] {
            fs::write(&how, failure).unwrap();
            let text = hosts.cli.run_err(&["sync", "--no-notify"]);
            let expected = format!("the check-running command failed on {host}");
            assert!(text.contains(&expected), "{failure}: {text}");
        }
        fs::remove_file(&how).unwrap();
    }
    assert_eq!(
        fs::read_to_string(hosts.server.join("file")).unwrap(),
        "v1\n"
    );

    // Any other status says that the app is not running.
    let how = home(&hosts.laptop).join("how");
    fs::write(&how, "exit 3").unwrap();
    assert_eq!(hosts.sync()["outcome"], "ok");

    // A check that only fails afterwards leaves it unknown whether the app started.
    fs::write(
        &how,
        "test -e $HOME/checked && exit 127; touch $HOME/checked; false",
    )
    .unwrap();
    let text = hosts.cli.run_err(&["sync", "--no-notify"]);
    assert!(
        text.contains("the check-running command failed after the sync on laptop"),
        "{text}"
    );
}

/// Hooks whose `start` notes whether it would let the app meet an old log.
const STOP_START_DATABASES: &str = "[hooks]\n\
     stop = \"true\"\n\
     start = \"if test -e $HOME/apps/App/x.db-wal; then echo damaged; else echo clean; fi >>$HOME/log\"\n\
     [databases]\nsqlite = [\"*.db\"]\n";

/// Folder with databases `x.db`, which has changed since on `changed`, and `y.db`, which has not.
/// Also returns the log that an app would have beside the `x.db` of the other side.
fn hosts_with_old_log(changed: usize) -> (Hosts, PathBuf) {
    let hosts = hosts(STOP_START_DATABASES);
    let db = hosts.laptop.join("x.db");
    sql(&hosts.laptop.join("y.db"), "CREATE TABLE t(v)");
    crash_after_insert(&db, "old");
    let old_log = hosts.tmp.path().join("old-wal");
    fs::copy(beside(&db, "-wal"), &old_log).unwrap();
    hosts.cli.run_ok(&hosts.enroll_args());
    sql(
        &hosts.sides()[changed].join("x.db"),
        "PRAGMA journal_mode = DELETE; CREATE TABLE u(v); INSERT INTO u VALUES ('new')",
    );
    (hosts, old_log)
}

#[test]
fn an_old_log_beside_a_replaced_database_is_moved_away_and_blocks_the_folder() {
    for (receiver, host) in ["laptop", "control-center"].into_iter().enumerate() {
        let (mut hosts, old_log) = hosts_with_old_log(1 - receiver);
        let folder = hosts.sides()[receiver].to_owned();
        // As if the app had opened both databases before they were replaced and still ran.
        let script = format!(
            "unison \"$@\"; code=$?; for db in x y; do cp '{}' '{}'/$db.db-wal; done; exit $code",
            old_log.display(),
            folder.display()
        );
        hosts.replace_unison(receiver, &script);

        let text = hosts.cli.run_err(&["sync", "--no-notify"]);
        assert!(text.contains("x.db (its old log is now in"), "{text}");
        assert!(text.contains(&format!(") on {host}")), "{text}");
        assert!(!text.contains("y.db"), "{text}");
        // Neither the app that starts again nor anyone else meets the old log.
        let log = fs::read_to_string(home(&folder).join("log")).unwrap();
        assert_eq!(log, "clean\nclean\n");
        assert_eq!(sql(&folder.join("x.db"), "SELECT v FROM u"), "new");
        // The log of a database that was not replaced belongs to it.
        assert!(folder.join("y.db-wal").exists());
        fs::remove_file(folder.join("y.db-wal")).unwrap();
        let state = if receiver == 0 {
            hosts.cfg.resolved_state_dir()
        } else {
            home(&folder).join(".local/state/foldersync")
        };
        let moved = files_ending(&state.join("discarded"), "/x.db-wal");
        assert_eq!(moved.len(), 1, "{moved:?}");
        assert_eq!(fs::read(&moved[0]).unwrap(), fs::read(&old_log).unwrap());

        // The folder stays blocked until the user has looked at the database.
        hosts.cfg.unison_command = "unison".to_owned();
        hosts.cfg.remote_unison_command = None;
        hosts.reload_config();
        fs::write(hosts.laptop.join("file"), "v2\n").unwrap();
        let text = hosts.cli.run_err(&["sync", "--no-notify"]);
        assert!(text.contains("--databases-checked"), "{text}");
        assert!(hosts.status()["error"].to_string().contains("x.db"));
        assert_eq!(
            fs::read_to_string(hosts.server.join("file")).unwrap(),
            "v1\n"
        );
        hosts
            .cli
            .run_ok(&["sync", "--no-notify", "--databases-checked"]);
        assert_eq!(hosts.sync()["outcome"], "ok");
        assert_eq!(hosts.status()["error"], serde_json::Value::Null);
        assert_eq!(
            fs::read_to_string(hosts.server.join("file")).unwrap(),
            "v2\n"
        );
    }
}

#[test]
fn an_old_log_found_by_an_interrupted_sync_blocks_the_next_one() {
    let (hosts, _) = hosts_with_old_log(0);
    let state = home(&hosts.server).join(".local/state/foldersync");
    let results = files_ending(&state, ".log");
    assert_eq!(results.len(), 1, "{results:?}");
    fs::write(&results[0], "foldersync-guard: logs: x.db (found)\n").unwrap();
    for _ in 0..2 {
        let text = hosts.cli.run_err(&["sync", "--no-notify"]);
        assert!(text.contains("x.db (found) on control-center"), "{text}");
    }
    hosts
        .cli
        .run_ok(&["sync", "--no-notify", "--databases-checked"]);
}

#[test]
fn a_database_opened_while_the_sync_is_planned_is_not_replaced() {
    for (receiver, host) in ["laptop", "control-center"].into_iter().enumerate() {
        let (mut hosts, old_log) = hosts_with_old_log(1 - receiver);
        let db = hosts.sides()[receiver].join("x.db");
        let before = fs::read(&db).unwrap();
        // Unison starts on each host once the databases there are at rest.
        let script = format!(
            "cp '{}' '{}-wal'; exec unison \"$@\"",
            old_log.display(),
            db.display()
        );
        hosts.replace_unison(receiver, &script);

        let report = hosts.sync();
        assert_eq!(report["outcome"], "lock_skipped", "{report}");
        let warning = report["warning"].as_str().unwrap();
        assert!(
            warning.contains(&format!("on {host}: database x.db is in use")),
            "{warning}"
        );
        assert_eq!(fs::read(&db).unwrap(), before);
        assert!(beside(&db, "-wal").exists());
    }
}

#[test]
fn a_spent_journal_does_not_block_the_folder() {
    let hosts = hosts(LOCK);
    let change = |side: &Path, value: &str| {
        sql(
            &side.join("x.db"),
            &format!(
                "PRAGMA journal_mode = PERSIST; CREATE TABLE IF NOT EXISTS t(v); \
                 INSERT INTO t VALUES ('{value}')"
            ),
        );
    };
    change(&hosts.laptop, "one");
    hosts.cli.run_ok(&hosts.enroll_args());
    change(&hosts.server, "two");
    assert_eq!(hosts.sync()["outcome"], "ok");
    change(&hosts.laptop, "three");
    assert_eq!(hosts.sync()["outcome"], "ok");
    for side in hosts.sides() {
        assert!(side.join("x.db-journal").exists());
        assert_eq!(sql(&side.join("x.db"), "SELECT count(*) FROM t"), "3");
    }
}

#[test]
fn an_unfinished_transaction_skips_the_folder() {
    let hosts = hosts("[hooks]\ncheck-running = \"false\"\n[databases]\nsqlite = [\"*.db\"]\n");
    let db = hosts.laptop.join("x.db");
    sql(&db, "CREATE TABLE t(v)");
    hosts.cli.run_ok(&hosts.enroll_args());
    let mut app = open_app(&db, "BEGIN; INSERT INTO t VALUES ('half');\n");
    wait_until(|| hosts.laptop.join("x.db-journal").exists());
    assert_eq!(hosts.sync()["outcome"], "lock_skipped");
    drop(app.stdin.take());
    app.wait().unwrap();
    assert_eq!(hosts.sync()["outcome"], "ok");
}

/// Waits until the hooks of one host have written exactly `expected` to its log.
fn wait_for_log(log: &Path, expected: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let text = fs::read_to_string(log).unwrap();
        if text == expected {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{} holds {text:?}",
            log.display()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_until(mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < deadline, "timed out");
        std::thread::sleep(Duration::from_millis(20));
    }
}
