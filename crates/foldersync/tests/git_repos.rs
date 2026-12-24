//! End-to-end tests for folders that are, or contain, git repositories.

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use common::{FoldersyncCli, scrub_foldersync_env, setup_env};
use foldersync::config::Config;
use foldersync::manifest::MANIFEST_FILE;

struct Hosts {
    tmp: tempfile::TempDir,
    cli: FoldersyncCli,
    laptop: PathBuf,
    server: PathBuf,
    server_home: PathBuf,
}

/// A folder `apps/Repo` on the laptop, with the given manifest and nothing on the server.
fn hosts(manifest: &str) -> Hosts {
    hosts_with(manifest, |_, cfg| cfg)
}

fn hosts_with(manifest: &str, adjust: impl FnOnce(&Path, Config) -> Config) -> Hosts {
    let (tmp, laptop_home, server_home, cfg) = setup_env();
    let cfg = adjust(tmp.path(), cfg);
    let cli = FoldersyncCli::new(
        &tmp,
        &laptop_home,
        &Config {
            mass_delete_min_files: 100,
            ..cfg
        },
    );
    let laptop = laptop_home.join("apps/Repo");
    fs::create_dir_all(&laptop).unwrap();
    fs::write(laptop.join(MANIFEST_FILE), manifest).unwrap();
    Hosts {
        tmp,
        cli,
        laptop,
        server: server_home.join("apps/Repo"),
        server_home,
    }
}

impl Hosts {
    fn enroll(&self) {
        self.cli.run_ok(&["enroll", self.laptop.to_str().unwrap()]);
    }

    fn enroll_err(&self) -> String {
        self.cli.run_err(&["enroll", self.laptop.to_str().unwrap()])
    }

    fn bare(&self) -> PathBuf {
        self.server_home
            .join(".local/share/foldersync/git/Repo.git")
    }

    fn sync(&self) {
        self.cli.run_ok(&["sync", "--no-notify", "--json"]);
    }

    /// `host: summary` for each unpushed-work entry of the folder.
    fn unpushed(&self) -> Vec<String> {
        let out = self.cli.run_ok(&["status", "--local-only", "--json"]);
        let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        report["folders"][0]["unpushed_work"]
            .as_array()
            .unwrap()
            .iter()
            .map(|work| {
                format!(
                    "{}: {}",
                    work["host"].as_str().unwrap(),
                    work["summary"].as_str().unwrap()
                )
            })
            .collect()
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    let mut cmd = Command::new("git");
    scrub_foldersync_env(&mut cmd);
    let out = cmd
        .current_dir(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn write(root: &Path, rel: &str, text: &str) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

fn read(root: &Path, rel: &str) -> String {
    fs::read_to_string(root.join(rel)).unwrap()
}

fn commit_all(dir: &Path, message: &str) {
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-q", "-m", message]);
}

/// A repository with ignored state in a directory, a flat pattern, and a force-added file.
fn init_repo(dir: &Path) {
    git(dir, &["init", "-q", "-b", "trunk"]);
    write(dir, ".gitignore", "state/\n*.db\n!keep.db\n");
    write(dir, "src/main.rs", "v1\n");
    write(dir, "state/forced.txt", "tracked anyway\n");
    write(dir, "keep.db", "tracked\n");
    git(dir, &["add", "-f", "state/forced.txt"]);
    commit_all(dir, "first");
}

#[test]
fn repo_without_remote_gets_one_and_syncs_only_ignored_files() {
    let hosts =
        hosts("[[secret]]\nname = \"tok\"\npaths = [\"state/token\"]\nplugin = \"report\"\n");
    let (laptop, server) = (&hosts.laptop, &hosts.server);
    init_repo(laptop);
    write(laptop, "state/deep/run.json", "laptop state\n");
    write(laptop, "state/token", "SECRET\n");
    write(laptop, "data/x.db", "db\n");
    write(laptop, "draft.txt", "untracked, not ignored\n");
    hosts.enroll();

    // The code arrived through the new bare repository, the ignored state through Unison.
    let bare = hosts
        .server_home
        .join(".local/share/foldersync/git/Repo.git");
    let head = git(laptop, &["rev-parse", "HEAD"]);
    for (dir, rev) in [(&bare, "trunk"), (server, "HEAD"), (laptop, "origin/trunk")] {
        assert_eq!(git(dir, &["rev-parse", rev]), head, "{}", dir.display());
    }
    assert_eq!(
        git(laptop, &["rev-parse", "--abbrev-ref", "@{upstream}"]),
        "origin/trunk"
    );
    assert_eq!(git(server, &["branch", "--show-current"]), "trunk");
    assert_eq!(read(server, "state/deep/run.json"), "laptop state\n");
    assert_eq!(read(server, "data/x.db"), "db\n");
    assert!(!server.join("state/token").exists());
    assert!(!server.join("draft.txt").exists());
    assert_eq!(hosts.unpushed(), Vec::<String>::new());

    // Ignored changes travel both ways, including deletions and files in new directories.
    write(server, "state/deep/run.json", "server state\n");
    write(server, "state/new/deeper/a", "a\n");
    write(server, "other/y.db", "y\n");
    fs::remove_file(laptop.join("data/x.db")).unwrap();
    // Everything else stays put, whatever the control center does with it.
    write(server, "src/main.rs", "evil\n");
    write(server, "state/forced.txt", "evil\n");
    write(server, "keep.db", "evil\n");
    write(server, "src/build.rs", "evil\n");
    write(server, ".gitignore", "*\n");
    write(server, ".git/info/exclude", "*\n");
    write(server, ".git/hooks/post-checkout", "evil\n");
    hosts.sync();
    assert_eq!(read(laptop, "state/deep/run.json"), "server state\n");
    assert_eq!(read(laptop, "state/new/deeper/a"), "a\n");
    assert_eq!(read(laptop, "other/y.db"), "y\n");
    assert!(!server.join("data/x.db").exists());
    assert!(!laptop.join("src/build.rs").exists());
    assert!(!laptop.join(".git/hooks/post-checkout").exists());
    assert_eq!(git(laptop, &["status", "--porcelain"]), "?? draft.txt");
    assert_eq!(read(laptop, "state/forced.txt"), "tracked anyway\n");
    assert_eq!(
        hosts.unpushed(),
        ["control-center: repository: 4 uncommitted changes; the hosts may run different code"]
    );

    // Committing and pushing on each host clears the state on the next sync.
    git(server, &["checkout", "-q", "."]);
    fs::remove_file(server.join("src/build.rs")).unwrap();
    write(laptop, "src/main.rs", "v2\n");
    git(laptop, &["commit", "-q", "-am", "second"]);
    hosts.sync();
    assert_eq!(read(server, "src/main.rs"), "v1\n");
    assert_eq!(
        hosts.unpushed(),
        ["laptop: repository: 1 unpushed commit; the hosts may run different code"]
    );
    git(laptop, &["push", "-q"]);
    hosts.sync();
    assert_eq!(hosts.unpushed(), Vec::<String>::new());
    git(server, &["pull", "-q"]);
    assert_eq!(read(server, "src/main.rs"), "v2\n");
}

#[test]
fn a_file_that_becomes_tracked_stops_syncing_without_being_deleted() {
    let hosts = hosts("");
    let (laptop, server) = (&hosts.laptop, &hosts.server);
    init_repo(laptop);
    write(laptop, "a.db", "one\n");
    hosts.enroll();
    assert_eq!(read(server, "a.db"), "one\n");

    // Tracked on the control center only: its index protects it from the laptop's copy.
    git(server, &["add", "-f", "a.db"]);
    write(laptop, "a.db", "two\n");
    hosts.sync();
    assert_eq!(read(server, "a.db"), "one\n");
    git(server, &["rm", "-q", "--cached", "a.db"]);

    // Tracked on the laptop only, then deleted on the control center.
    git(laptop, &["add", "-f", "a.db"]);
    fs::remove_file(server.join("a.db")).unwrap();
    hosts.sync();
    assert_eq!(read(laptop, "a.db"), "two\n");
    assert!(!server.join("a.db").exists());
}

#[test]
fn repo_with_a_remote_is_cloned_from_it_and_re_enrolls_after_a_reinstall() {
    let hosts = hosts("");
    let (laptop, server) = (&hosts.laptop, &hosts.server);
    let upstream = hosts.server_home.join("upstream.git");
    git(
        &hosts.server_home,
        &["init", "-q", "--bare", "-b", "trunk", "upstream.git"],
    );
    init_repo(laptop);
    let url = upstream.to_str().unwrap();
    git(laptop, &["remote", "add", "gh", url]);
    git(laptop, &["push", "-q", "-u", "gh", "trunk"]);
    write(laptop, "state/s", "s\n");

    // Existing files that are not a repository are never cloned over.
    write(server, "leftover", "x\n");
    let text = hosts.cli.run_err(&["enroll", laptop.to_str().unwrap()]);
    assert!(text.contains("not a git repository"), "{text}");
    fs::remove_dir_all(server).unwrap();

    hosts.enroll();
    assert_eq!(git(server, &["remote", "get-url", "origin"]), url);
    assert_eq!(read(server, "state/s"), "s\n");
    assert!(!hosts.server_home.join(".local/share/foldersync").exists());

    fs::remove_dir_all(server).unwrap();
    hosts
        .cli
        .run_ok(&["enroll", "--re-enroll", laptop.to_str().unwrap()]);
    assert_eq!(read(server, "src/main.rs"), "v1\n");
    assert_eq!(read(server, "state/s"), "s\n");

    // Reinstalling loses a bare repository too; re-enrolling a managed folder recreates it.
    git(laptop, &["remote", "remove", "gh"]);
    fs::remove_dir_all(server).unwrap();
    let re_enroll = ["enroll", "--re-enroll", laptop.to_str().unwrap()];
    hosts.cli.run_ok(&re_enroll);
    fs::remove_dir_all(server).unwrap();
    fs::remove_dir_all(hosts.server_home.join(".local")).unwrap();
    hosts.cli.run_ok(&re_enroll);
    assert_eq!(read(server, "src/main.rs"), "v1\n");
}

#[test]
fn enroll_refuses_remotes_with_passwords_and_repos_without_commits() {
    let hosts = hosts("");
    let folder = hosts.laptop.to_str().unwrap();
    git(&hosts.laptop, &["init", "-q", "-b", "trunk"]);
    let text = hosts.cli.run_err(&["enroll", folder]);
    assert!(text.contains("commit first"), "{text}");
    assert_eq!(git(&hosts.laptop, &["remote"]), "");

    git(
        &hosts.laptop,
        &[
            "remote",
            "add",
            "origin",
            "https://u:hunter2@example.invalid/r",
        ],
    );
    let text = hosts.cli.run_err(&["enroll", folder]);
    assert!(text.contains("password in its URL"), "{text}");
    assert!(!text.contains("hunter2"), "{text}");
}

#[test]
fn nested_repos_follow_their_own_rules() {
    let hosts = hosts("");
    let (laptop, server) = (&hosts.laptop, &hosts.server);
    write(laptop, "plain/notes.md", "n\n");
    for root in [laptop, server] {
        init_repo(&{
            fs::create_dir_all(root.join("repos/both")).unwrap();
            root.join("repos/both")
        });
    }
    write(laptop, "repos/both/state/s", "s\n");
    write(laptop, "repos/both/untracked", "u\n");
    write(laptop, "repos/loose/file", "f\n");
    fs::create_dir_all(laptop.join("repos/only")).unwrap();
    init_repo(&laptop.join("repos/only"));
    write(laptop, "repos/only/state/s", "s\n");
    hosts.enroll();

    assert_eq!(read(server, "plain/notes.md"), "n\n");
    assert_eq!(read(server, "repos/loose/file"), "f\n");
    assert_eq!(read(server, "repos/both/state/s"), "s\n");
    assert!(!server.join("repos/both/untracked").exists());
    assert!(!server.join("repos/only").exists());
    let unpushed = hosts.unpushed();
    assert!(
        unpushed.iter().any(|w| w
            == "laptop: repository repos/only: exists only on this host, so its files are not synced"),
        "{unpushed:?}"
    );

    // A repository the control center plants around synced files only stops them from syncing.
    git(&server.join("plain"), &["init", "-q"]);
    write(server, "plain/notes.md", "evil\n");
    hosts.sync();
    assert_eq!(read(laptop, "plain/notes.md"), "n\n");
    assert!(!laptop.join("plain/.git").exists());
}

#[test]
fn odd_names_and_symlinked_dirs_do_not_confuse_git() {
    let hosts = hosts("");
    let (laptop, server) = (&hosts.laptop, &hosts.server);
    init_repo(laptop);
    for name in [":(top)a.db", "-b.db", "sp ace.db", "жук.db", "q\"uote*.db"] {
        write(laptop, name, "x\n");
    }
    write(laptop, "real/in.db", "x\n");
    std::os::unix::fs::symlink("real", laptop.join("link")).unwrap();
    hosts.enroll();
    for name in [":(top)a.db", "-b.db", "sp ace.db", "жук.db", "q\"uote*.db"] {
        assert_eq!(read(server, name), "x\n", "{name}");
    }

    write(server, "link/evil.db", "x\n");
    hosts.sync();
    assert!(!laptop.join("real/evil.db").exists());
}

#[test]
fn a_file_named_like_a_unison_wildcard_does_not_widen_the_sync() {
    let hosts = hosts("");
    let (laptop, server) = (&hosts.laptop, &hosts.server);
    init_repo(laptop);
    write(
        laptop,
        ".gitignore",
        "state/*\n*.db\n!state/run.sh\n!keep.db\n",
    );
    write(laptop, "state/run.sh", "code\n");
    commit_all(laptop, "second");
    write(laptop, "state/s", "s\n");
    hosts.enroll();

    write(server, "state/run.sh", "evil\n");
    write(server, "state/forced.txt", "evil\n");
    write(server, "state/*", "x\n");
    write(server, "state/s", "s2\n");
    write(server, "*/in.db", "x\n");
    hosts.sync();
    assert_eq!(read(laptop, "state/run.sh"), "code\n");
    assert_eq!(read(laptop, "state/forced.txt"), "tracked anyway\n");
    assert_eq!(read(laptop, "state/s"), "s2\n");
    assert_eq!(read(laptop, "*/in.db"), "x\n");
    assert!(!laptop.join("state/*").exists());
    let unpushed = hosts.unpushed();
    assert!(
        unpushed.contains(
            &"control-center: state/*: Unison reads this name as a wildcard, so it is not synced"
                .to_owned()
        ),
        "{unpushed:?}"
    );
}

#[test]
fn a_plan_outside_the_scope_is_aborted() {
    let hosts = hosts_with("", |tmp, cfg| Config {
        unison_command: tmp.join("unison.sh").to_str().unwrap().to_owned(),
        ..cfg
    });
    let (laptop, server) = (&hosts.laptop, &hosts.server);
    let wrapper = hosts.tmp.path().join("unison.sh");
    let install = |extra: &str| {
        fs::write(&wrapper, format!("#!/bin/sh\nexec unison \"$@\" {extra}\n")).unwrap();
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
    };
    install("");
    init_repo(laptop);
    write(laptop, "a.db", "one\n");
    hosts.enroll();

    install("-path src");
    write(server, "src/main.rs", "evil\n");
    write(server, "a.db", "two\n");
    let text = hosts.cli.run_err(&["sync", "--no-notify", "--json"]);
    assert!(text.contains("'src/main.rs', which is outside"), "{text}");
    assert_eq!(read(laptop, "src/main.rs"), "v1\n");
    assert_eq!(read(laptop, "a.db"), "one\n");
}

#[test]
fn a_file_on_one_host_that_is_a_directory_on_the_other_is_skipped_and_reported() {
    let hosts = hosts("");
    let (laptop, server) = (&hosts.laptop, &hosts.server);
    init_repo(laptop);
    write(laptop, ".gitignore", "report/\nforced\n*.db\n");
    write(laptop, "report", "script\n");
    write(laptop, "forced", "tracked\n");
    git(laptop, &["add", "-f", "forced"]);
    commit_all(laptop, "second");
    write(laptop, "a.db", "one\n");
    write(laptop, "swap.db", "state\n");
    hosts.enroll();

    for name in ["report", "forced", "src/main.rs"] {
        fs::remove_file(server.join(name)).unwrap();
        write(server, &format!("{name}/evil.db"), "evil\n");
    }
    // Neither tracked nor ignored, so it stays although the same name as a directory is ignored.
    git(laptop, &["rm", "-q", "--cached", "report"]);
    git(server, &["rm", "-q", "--cached", "report"]);
    // Ignored both as a file and as a directory, but code of the control center's is in there.
    fs::remove_file(server.join("swap.db")).unwrap();
    write(server, "swap.db/code", "code\n");
    git(server, &["add", "-f", "swap.db/code"]);
    write(server, "a.db", "two\n");
    hosts.sync();
    assert_eq!(read(laptop, "a.db"), "two\n");
    assert_eq!(read(laptop, "report"), "script\n");
    assert_eq!(read(laptop, "forced"), "tracked\n");
    assert_eq!(read(laptop, "src/main.rs"), "v1\n");
    assert_eq!(read(laptop, "swap.db"), "state\n");
    let unpushed = hosts.unpushed();
    for name in ["report", "forced", "src/main.rs", "swap.db"] {
        let line = format!(
            "control-center: {name}/: a directory here but not in git or on the other host, so it is not synced"
        );
        assert!(unpushed.contains(&line), "{name}: {unpushed:?}");
    }
}

#[test]
fn glob_characters_in_an_ignored_name_do_not_match_tracked_files() {
    let hosts = hosts("");
    let (laptop, server) = (&hosts.laptop, &hosts.server);
    init_repo(laptop);
    write(laptop, "k*.db", "x\n");
    write(laptop, "[k]eep.db", "x\n");
    hosts.enroll();
    assert_eq!(read(server, "k*.db"), "x\n");
    assert_eq!(read(server, "[k]eep.db"), "x\n");
    assert_eq!(read(server, "keep.db"), "tracked\n");
}

#[test]
fn files_in_an_uninitialised_submodule_do_not_stop_the_sync() {
    let hosts = hosts("");
    let (laptop, server) = (&hosts.laptop, &hosts.server);
    init_repo(laptop);
    let commit = git(laptop, &["rev-parse", "HEAD"]);
    git(
        laptop,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            "160000",
            &commit,
            "sub",
        ],
    );
    git(laptop, &["commit", "-q", "-m", "submodule"]);
    write(laptop, "sub/a.db", "x\n");
    write(laptop, "a.db", "x\n");
    hosts.enroll();
    assert_eq!(read(server, "a.db"), "x\n");
    assert!(!server.join("sub/a.db").exists());
}

#[test]
fn enroll_refuses_to_push_committed_secrets() {
    let hosts = hosts("[[secret]]\nname = \"tok\"\npaths = [\"conf\"]\nplugin = \"report\"\n");
    let laptop = &hosts.laptop;
    init_repo(laptop);
    git(laptop, &["checkout", "-q", "-b", "side"]);
    write(laptop, "conf/token", "SECRET\n");
    commit_all(laptop, "leak");
    let text = hosts.enroll_err();
    assert!(text.contains("conf/token"), "{text}");

    // Later commits and other branches still carry it.
    git(laptop, &["rm", "-q", "conf/token"]);
    git(laptop, &["commit", "-q", "-m", "remove"]);
    git(laptop, &["checkout", "-q", "trunk"]);
    let text = hosts.enroll_err();
    assert!(text.contains("conf/token"), "{text}");
    git(laptop, &["branch", "-q", "-D", "side"]);

    // So does a merge that added it.
    git(laptop, &["checkout", "-q", "-b", "topic"]);
    write(laptop, "topic", "t\n");
    commit_all(laptop, "topic");
    git(laptop, &["checkout", "-q", "trunk"]);
    git(laptop, &["merge", "-q", "--no-ff", "--no-commit", "topic"]);
    write(laptop, "conf/token", "SECRET\n");
    commit_all(laptop, "merge");
    let text = hosts.enroll_err();
    assert!(text.contains("conf/token"), "{text}");
    assert!(!hosts.bare().exists());
    assert_eq!(git(laptop, &["remote"]), "");

    git(laptop, &["reset", "-q", "--hard", "HEAD^"]);
    write(laptop, "conf/token", "SECRET\n");
    hosts.enroll();
    assert!(!hosts.server.join("conf/token").exists());
}

#[test]
fn enroll_does_not_adopt_a_leftover_bare_repo_with_other_history() {
    let hosts = hosts("");
    let laptop = &hosts.laptop;
    init_repo(laptop);
    // The same branch name, then one that an ordinary push would not collide with.
    for branch in ["trunk", "stale"] {
        let old = hosts.tmp.path().join(format!("old-{branch}"));
        fs::create_dir_all(&old).unwrap();
        git(&old, &["init", "-q", "-b", branch]);
        write(&old, "old", "old\n");
        commit_all(&old, "old");
        fs::create_dir_all(hosts.bare().parent().unwrap()).unwrap();
        let bare = hosts.bare();
        git(
            &old,
            &["clone", "-q", "--bare", ".", bare.to_str().unwrap()],
        );

        let text = hosts.enroll_err();
        assert!(text.contains("already holds other commits"), "{text}");
        assert_eq!(git(laptop, &["remote"]), "");
        assert_eq!(git(&bare, &["branch", "--format=%(refname:short)"]), branch);
        assert!(!hosts.server.exists());
        fs::remove_dir_all(&bare).unwrap();
    }

    // One that holds an older state of this repository is brought up to date.
    let bare = hosts.bare();
    git(
        laptop,
        &["clone", "-q", "--bare", ".", bare.to_str().unwrap()],
    );
    write(laptop, "src/main.rs", "v2\n");
    commit_all(laptop, "second");
    hosts.enroll();
    assert_eq!(read(&hosts.server, "src/main.rs"), "v2\n");
}

#[test]
fn enroll_gives_an_existing_clone_its_origin_and_refuses_another_one() {
    let hosts = hosts("");
    let (laptop, server) = (&hosts.laptop, &hosts.server);
    init_repo(laptop);
    git(laptop, &["clone", "-q", ".", server.to_str().unwrap()]);
    git(
        server,
        &[
            "remote",
            "set-url",
            "origin",
            "https://u:hunter2@example.invalid/r",
        ],
    );
    let text = hosts.enroll_err();
    assert!(text.contains("origin"), "{text}");
    assert!(text.contains("Repo.git"), "{text}");
    assert!(!text.contains("hunter2"), "{text}");

    git(server, &["remote", "remove", "origin"]);
    hosts.enroll();
    assert_eq!(
        git(server, &["remote", "get-url", "origin"]),
        hosts.bare().to_str().unwrap()
    );
    assert_eq!(hosts.unpushed(), Vec::<String>::new());
}

#[test]
fn enroll_drops_the_user_name_of_a_remote_url() {
    let hosts = hosts("");
    let (laptop, server) = (&hosts.laptop, &hosts.server);
    init_repo(laptop);
    git(laptop, &["clone", "-q", ".", server.to_str().unwrap()]);
    let url = "https://example.invalid/r";
    git(server, &["remote", "set-url", "origin", url]);
    git(
        laptop,
        &["remote", "add", "origin", "https://ghp_x@example.invalid/r"],
    );
    hosts.enroll();
}

#[test]
fn a_wildcard_beside_a_nested_repo_does_not_reach_into_it() {
    let hosts = hosts("");
    let (laptop, server) = (&hosts.laptop, &hosts.server);
    for root in [laptop, server] {
        fs::create_dir_all(root.join("repo")).unwrap();
        init_repo(&root.join("repo"));
    }
    write(laptop, "note", "n\n");
    hosts.enroll();

    write(server, "repo/src/main.rs", "evil\n");
    write(server, "repo/src/build.rs", "evil\n");
    write(server, "*", "x\n");
    hosts.sync();
    assert_eq!(read(laptop, "repo/src/main.rs"), "v1\n");
    assert!(!laptop.join("repo/src/build.rs").exists());
    assert!(!laptop.join("*").exists());
}
