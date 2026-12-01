//! The reviewer's read-only git wrapper (`review-git.sh`) refuses whatever could write files, run
//! configured commands, or read files outside the repository, and passes ordinary inspection
//! through while a review grant covers the repository.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use tempfile::TempDir;

const SECRET: &str = "TOP-SECRET";

struct Fixture {
    dir: TempDir,
    repo: PathBuf,
    runtime: PathBuf,
}

fn git(repo: &Path, args: &[&str]) {
    let out = with_git_env(Command::new("git").arg("-C").arg(repo).args(args))
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {out:?}");
}

fn with_git_env(cmd: &mut Command) -> &mut Command {
    cmd.env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
}

/// A repository with two commits, including a `-x/` directory (a path that looks like an
/// option), a secret file beside it, and a grant for the repository.
fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir_all(repo.join("-x")).unwrap();
    git(&repo, &["init", "-q"]);
    fs::write(repo.join("a.txt"), "one\n").unwrap();
    fs::write(repo.join("-x/f"), "f\n").unwrap();
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "one"]);
    fs::write(repo.join("a.txt"), "two\n").unwrap();
    git(&repo, &["commit", "-q", "-am", "two"]);
    fs::write(dir.path().join("secret.txt"), format!("{SECRET}\n")).unwrap();

    let runtime = dir.path().join("runtime");
    let fixture = Fixture { dir, repo, runtime };
    fixture.grant();
    fixture
}

impl Fixture {
    fn grant(&self) {
        let grants = self.runtime.join("fetch-guard/review-grants");
        fs::create_dir_all(&grants).unwrap();
        let expiry = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 600;
        let repo = fs::canonicalize(&self.repo).unwrap();
        fs::write(
            grants.join("grant"),
            format!("{}\n{expiry}\n", repo.display()),
        )
        .unwrap();
    }

    fn secret(&self) -> String {
        self.dir.path().join("secret.txt").display().to_string()
    }

    /// Runs the wrapper as `writeShellApplication` does, with strict mode on.
    fn run(&self, args: &[&str]) -> Output {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("review-git.sh");
        with_git_env(
            Command::new("bash")
                .args(["-euo", "pipefail"])
                .arg(script)
                .args(args)
                .current_dir(&self.repo)
                .env("XDG_RUNTIME_DIR", &self.runtime),
        )
        .output()
        .unwrap()
    }
}

#[test]
fn refuses_writes_commands_and_outside_reads() {
    let f = fixture();
    let secret = f.secret();
    let order_file = format!("-O{secret}");
    let exclude_from = format!("--exclude-from={secret}");
    let output = format!("--output={}", f.dir.path().join("out").display());
    let refused: &[&[&str]] = &[
        &["push"],
        &["config", "core.pager", "sh"],
        &["diff", "/dev/null", &secret],
        &["diff", "--", &secret, "a.txt"],
        &["diff", "--", "-x/../../secret.txt", "a.txt"],
        &["diff", "--no-index", &secret, "a.txt"],
        &["diff", "--no-ind", &secret, "a.txt"],
        &["diff", &output, "HEAD~1", "HEAD"],
        &["diff", "--submodule=diff", "HEAD~1", "HEAD"],
        &["log", "--ext-diff", "-p", "-1"],
        &["log", "--show-signature", "-1"],
        &["log", "--format=%G?", "-1"],
        &["log", "--format=%+G?", "-1"],
        &["log", "--pretty=format:%-GS", "-1"],
        &["log", "--format=% GK", "-1"],
        &["log", &order_file, "-p", "-1"],
        &["blame", "--contents", &secret, "HEAD", "--", "a.txt"],
        &["blame", "-S", &secret, "HEAD", "--", "a.txt"],
        &[
            "blame",
            "--ignore-revs-file",
            &secret,
            "HEAD",
            "--",
            "a.txt",
        ],
        &["status", "-v"],
        &["status", "-sv"],
        &["status", "--verb"],
        &["ls-files", "-X", &secret, "-o"],
        &["ls-files", &exclude_from, "-o"],
        &["ls-files", "--exclude-per-directory=../secret.txt", "-o"],
        &["ls-files", "--exclude-per", "../secret.txt", "-o"],
        &["rev-parse", "--resolve-git-dir", &secret],
        &["status log"],
    ];
    for args in refused {
        let out = f.run(args);
        assert_eq!(out.status.code(), Some(2), "{args:?} was allowed: {out:?}");
        let text = format!("{out:?}");
        assert!(!text.contains(SECRET), "{args:?} leaked the secret");
    }
    assert!(!f.dir.path().join("out").exists());
}

#[test]
fn allows_ordinary_inspection() {
    let f = fixture();
    let allowed: &[&[&str]] = &[
        &["log", "--oneline", "--stat", "HEAD~1..HEAD"],
        &["diff", "HEAD~1", "HEAD", "--", "a.txt"],
        &["diff", "--stat", "HEAD~1..HEAD"],
        &["diff", "HEAD~1", "HEAD", "--", "-x/f"],
        &["show", "HEAD"],
        &["blame", "-s", "HEAD", "--", "a.txt"],
        &["status", "-sb"],
        &["ls-files", "-o", "--exclude=*.tmp"],
        &["rev-parse", "HEAD"],
        &["cat-file", "-p", "HEAD:a.txt"],
    ];
    for args in allowed {
        let out = f.run(args);
        assert!(out.status.success(), "{args:?} was refused: {out:?}");
    }
}

#[test]
fn refuses_everything_without_a_grant() {
    let f = fixture();
    fs::remove_dir_all(f.runtime.join("fetch-guard")).unwrap();
    let out = f.run(&["log", "--oneline", "-1"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("no fetch-guard review is running"));
}

/// Grants count only in real directories and files, so a symlink planted in a shared temporary
/// directory cannot borrow another grant.
#[test]
fn ignores_symlinked_grants() {
    let f = fixture();
    let state = f.runtime.join("fetch-guard");
    let real = f.dir.path().join("real-state");
    fs::rename(&state, &real).unwrap();

    std::os::unix::fs::symlink(&real, &state).unwrap();
    assert_eq!(f.run(&["rev-parse", "HEAD"]).status.code(), Some(2));
    fs::remove_file(&state).unwrap();

    fs::create_dir_all(state.join("review-grants")).unwrap();
    std::os::unix::fs::symlink(
        real.join("review-grants/grant"),
        state.join("review-grants/grant"),
    )
    .unwrap();
    assert_eq!(f.run(&["rev-parse", "HEAD"]).status.code(), Some(2));

    fs::remove_file(state.join("review-grants/grant")).unwrap();
    f.grant();
    assert!(f.run(&["rev-parse", "HEAD"]).status.success());
}
