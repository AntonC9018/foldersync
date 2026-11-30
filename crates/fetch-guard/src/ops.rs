//! Mutating repository operations: fetch, apply, trust, push, LLM review, and interactive review.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::env;
use std::io::{self, Read, Write};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::process::{Pid, Signal, kill_process_group};
use serde_json::Value;

use crate::config::ReviewerConfig;
use crate::diff_view::{
    BOLD, RED, ask, build_review_files, page, paint, plural, refresh_open_review_files, safe,
    sanitize_text, short, show_review,
};
use crate::error::GuardError;
use crate::git::{
    LEGACY_REVIEWED_REF, NO_HOOKS, Repo, Tracking, group_by_common_dir, is_linked_worktree,
    noninteractive_git_env, run_command_captured, run_parallel_groups, sanitize_remote_url,
    set_nonblocking,
};
use crate::prechecks::{self, PrecheckFinding};
use crate::review_grant::ReviewGrant;
use crate::review_prompt::{self, PromptInput, VerdictDecision};
use crate::status::{
    FetchState, LlmState, PushState, Status, accept_tags, accept_tags_approved, baseline,
    pid_alive, process_start_time, read_llm_state, read_status,
};

#[must_use]
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Returns whether deterministic hardening (prechecks + impersonation warning) is enabled.
/// Only the red-team injection harness disables it via `FETCH_GUARD_HARDENING=0`.
#[must_use]
pub fn hardening_enabled() -> bool {
    !env::var("FETCH_GUARD_HARDENING").is_ok_and(|v| v == "0")
}

/// Fetches the upstream's remote, then fast-forwards if low-risk or merges a clean LLM verdict.
pub fn fetch(repo: &Repo, reviewer: Option<&ReviewerConfig>) -> Result<Option<String>, GuardError> {
    let mut result_note = None;
    {
        let _common_lock = repo.common_lock()?;
        let _lock = repo.lock()?;
        let tracking = repo.tracking()?;
        ensure_baseline(repo, &tracking)?;
        if !is_linked_worktree(&repo.path)
            && repo.rev(&tracking.reviewed_ref()).is_some()
            && repo.rev(LEGACY_REVIEWED_REF).is_some()
        {
            let _ = repo.run_checked(&["update-ref", "-d", LEGACY_REVIEWED_REF]);
        }
        let first_fetch = !repo.state_path("tags.json")?.exists();
        let env_vars = noninteractive_git_env();
        let timeout = Some(Duration::from_secs(300));

        // Fetch branches first so a clobbered remote tag cannot block branch updates; then
        // fetch tags separately so a moved remote tag still surfaces as a clear error.
        let mut error: Option<String> = None;
        let branch_res = repo.run_raw(
            &[
                "fetch",
                "--prune",
                "--no-tags",
                "--no-recurse-submodules",
                &tracking.remote,
            ],
            timeout,
            &env_vars,
        )?;
        if branch_res.timed_out {
            error = Some("git fetch timed out".to_owned());
        } else if !branch_res.success() {
            error = Some(
                branch_res
                    .stderr_tail()
                    .unwrap_or_else(|| "git fetch failed".to_owned()),
            );
        }

        if error.is_none() {
            let tag_res = repo.run_raw(
                &[
                    "fetch",
                    "--tags",
                    "--no-recurse-submodules",
                    &tracking.remote,
                ],
                timeout,
                &env_vars,
            )?;
            if tag_res.timed_out {
                error = Some("git fetch timed out".to_owned());
            } else if !tag_res.success() {
                let detail = tag_res
                    .stderr_tail()
                    .unwrap_or_else(|| "git fetch --tags failed".to_owned());
                error = Some(format!("tag fetch failed: {detail}"));
            }
        }

        repo.write_state(
            "fetch.json",
            &FetchState {
                at: Some(now_unix()),
                error: error.clone(),
            },
        )?;
        if let Some(err) = error {
            return Err(GuardError::refused(format!("fetch failed: {err}")));
        }

        ensure_baseline(repo, &tracking)?;
        if !is_linked_worktree(&repo.path)
            && repo.rev(&tracking.reviewed_ref()).is_some()
            && repo.rev(LEGACY_REVIEWED_REF).is_some()
        {
            let _ = repo.run_checked(&["update-ref", "-d", LEGACY_REVIEWED_REF]);
        }
        adopt_local_history(repo, &tracking)?;
        accept_tags(repo, first_fetch)?;
        let status = read_status(repo);
        if low_risk(&status) {
            if let Some(remote) = status.remote.as_deref() {
                if let Err(err) = forward(repo, &tracking, remote, "low-risk fast-forward") {
                    let _ = repo.write_state(
                        "fetch.json",
                        &FetchState {
                            at: Some(now_unix()),
                            error: Some(format!("auto-merge failed: {}", err.detail())),
                        },
                    );
                    return Err(err);
                }
                result_note = Some(format!("fast-forwarded to {}", short(Some(remote), 10)));
            }
        } else if clean_verdict_waiting(&status) {
            let mut rec = status.llm;
            match merge_reviewed(repo, &mut rec) {
                Ok(note) => result_note = Some(note),
                Err(err) => {
                    let _ = repo.write_state(
                        "fetch.json",
                        &FetchState {
                            at: Some(now_unix()),
                            error: Some(format!("auto-merge failed: {}", err.detail())),
                        },
                    );
                    return Err(err);
                }
            }
        }
    }
    settle_if_pulled(repo, reviewer);
    Ok(result_note)
}

fn ensure_baseline(repo: &Repo, tracking: &Tracking) -> Result<(), GuardError> {
    if repo.rev(&tracking.reviewed_ref()).is_none()
        && repo.rev(&tracking.upstream).is_some()
        && let Some(start) = baseline(repo, tracking)
    {
        repo.set_reviewed(tracking, &start, "baseline")?;
    }
    Ok(())
}

fn adopt_local_history(repo: &Repo, tracking: &Tracking) -> Result<(), GuardError> {
    let reviewed = repo.rev(&tracking.reviewed_ref());
    let shared = repo.merge_base(
        &format!("refs/heads/{}", tracking.branch),
        &tracking.upstream,
    );
    if let (Some(rev), Some(sh)) = (reviewed, shared)
        && sh != rev
        && repo.is_ancestor(&rev, &sh)
    {
        repo.set_reviewed(tracking, &sh, "already in the local branch")?;
    }
    Ok(())
}

fn low_risk(status: &Status) -> bool {
    status.error.is_none()
        && !status.rewritten
        && !status.manual_apply
        && !status.incoming.is_empty()
        && !status.incoming.iter().any(|c| !c.flags.is_empty())
        && !status.dirty
        && status.can_fast_forward()
}

fn forward(repo: &Repo, tracking: &Tracking, target: &str, reason: &str) -> Result<(), GuardError> {
    let mut args = NO_HOOKS.to_vec();
    args.extend(["merge", "--ff-only", "--quiet", target]);
    repo.run_checked(&args)?;
    repo.set_reviewed(tracking, target, reason)?;
    accept_tags(repo, false)?;
    Ok(())
}

fn clean_verdict_waiting(status: &Status) -> bool {
    !status.manual_apply
        && status.llm.verdict.as_deref() == Some("clean")
        && !status.llm.merged.unwrap_or(false)
        && status.llm.old == status.reviewed
        && status.llm.new == status.remote
}

fn merge_reviewed(repo: &Repo, record: &mut LlmState) -> Result<String, GuardError> {
    let status = read_status(repo);
    let mut problems = Vec::new();
    if status.remote != record.new {
        problems.push(format!(
            "the upstream moved to {} since the review",
            short(status.remote.as_deref(), 10)
        ));
    }
    if status.reviewed != record.old {
        problems.push("the reviewed commit changed since the review".to_owned());
    }
    if status.rewritten {
        problems.push("history was rewritten".to_owned());
    }
    if status.manual_apply {
        problems.push("this repository is applied by hand".to_owned());
    }
    if status.dirty {
        problems.push("the worktree has uncommitted changes".to_owned());
    }
    if !status.can_fast_forward() {
        problems.push("local commits block a fast-forward".to_owned());
    }
    if let Some(err) = status.error {
        problems.push(err);
    }

    if !problems.is_empty() {
        record.note = Some(format!("not merged: {}", problems.join("; ")));
    } else if let Some(target) = record.new.clone() {
        let tracking = repo.tracking()?;
        if let Err(err) = forward(repo, &tracking, &target, "LLM review clean") {
            record.note = Some(format!("merge failed: {}", err.detail()));
            let _ = repo.write_state("llm-review.json", record);
            return Err(err);
        }
        record.merged = Some(true);
        record.note = Some(format!("merged {}", short(Some(&target), 10)));
    }
    repo.write_state("llm-review.json", record)?;
    Ok(record.note.clone().unwrap_or_default())
}

/// Snapshot captured before showing an interactive review so `apply` / `trust` can verify under
/// lock that neither the checked-out branch/upstream, reviewed/local commits, nor the tag set
/// changed while reading.
struct ReviewSnapshot {
    branch: Option<String>,
    upstream: Option<String>,
    reviewed: Option<String>,
    local: Option<String>,
    tags: BTreeMap<String, String>,
}

/// Integrates the reviewed commit and runs `afterApply` commands.
pub fn apply(
    repo: &Repo,
    target: &str,
    reviewer: Option<&ReviewerConfig>,
) -> Result<(), GuardError> {
    apply_checked(repo, target, None, reviewer)
}

fn apply_checked(
    repo: &Repo,
    target: &str,
    snapshot: Option<&ReviewSnapshot>,
    reviewer: Option<&ReviewerConfig>,
) -> Result<(), GuardError> {
    {
        let _common_lock = repo.common_lock()?;
        let _lock = repo.lock()?;
        let tracking = repo.tracking()?;
        let status = read_status(repo);
        check_applicable(&status)?;
        if let Some(snap) = snapshot {
            if snap.branch.as_deref() != Some(tracking.branch.as_str())
                || snap.upstream.as_deref() != Some(tracking.upstream.as_str())
            {
                return Err(GuardError::refused(
                    "checked-out branch or upstream changed since the review; review it again",
                ));
            }
            if snap.reviewed != status.reviewed || snap.local != status.local {
                return Err(GuardError::refused(
                    "reviewed or local commit changed since the review; review it again",
                ));
            }
            if repo.tags()? != snap.tags {
                return Err(GuardError::refused(
                    "tags changed since the review; review again",
                ));
            }
        }
        let remote = status
            .remote
            .as_deref()
            .ok_or_else(|| GuardError::refused("missing remote commit"))?;
        if repo.rev(target).as_deref() != Some(remote) {
            return Err(GuardError::refused(format!(
                "{} moved since the review; review it again",
                tracking.upstream
            )));
        }
        let mut new_reviewed = remote.to_owned();
        if status.held > 0 && repo.settings.rebase_held {
            integrate_held(repo, &tracking, &status)?;
            if let Some(head) = repo.rev("HEAD")
                && repo.rev(&tracking.upstream).as_deref() == Some(head.as_str())
            {
                new_reviewed = head;
            }
        } else if status.held > 0 {
            return Err(GuardError::refused(format!(
                "the local branch has {} commits the upstream lacks. Rebase or merge by hand, or mark it reviewed: `fetch-guard trust {} {remote}`",
                status.held,
                repo.path_str()
            )));
        } else {
            let mut args = NO_HOOKS.to_vec();
            args.extend(["merge", "--ff-only", remote]);
            let code = repo.run_inherited(&args)?;
            if code != Some(0) {
                return Err(GuardError::CommandFailed {
                    command: format!("git -C {} merge --ff-only {remote}", repo.path_str()),
                    code,
                    stderr_tail: None,
                });
            }
        }
        repo.set_reviewed(&tracking, &new_reviewed, "applied")?;
        if let Some(snap) = snapshot {
            accept_tags_approved(repo, &snap.tags)?;
        } else {
            accept_tags(repo, true)?;
        }
    }
    settle_if_pulled(repo, reviewer);
    for command in &repo.settings.after_apply {
        let Some((program, rest)) = command.split_first() else {
            continue;
        };
        let joined = shlex::try_join(command.iter().map(String::as_str))
            .unwrap_or_else(|_| command.join(" "));
        println!("Running: {joined}");
        let status = Command::new(program)
            .args(rest)
            .current_dir(&repo.path)
            .status()?;
        if !status.success() {
            return Err(GuardError::CommandFailed {
                command: joined,
                code: status.code(),
                stderr_tail: None,
            });
        }
    }
    Ok(())
}

pub fn check_applicable(status: &Status) -> Result<(), GuardError> {
    if let Some(err) = &status.error {
        return Err(GuardError::refused(err.clone()));
    }
    if status.rewritten {
        return Err(GuardError::refused(format!(
            "history was rewritten: the reviewed commit {} is not in {} any more. Inspect it, then run `trust`.",
            short(status.reviewed.as_deref(), 10),
            status.upstream.as_deref().unwrap_or("")
        )));
    }
    if status.behind == 0 {
        return Err(GuardError::refused("there is nothing incoming to apply"));
    }
    Ok(())
}

fn integrate_held(repo: &Repo, tracking: &Tracking, status: &Status) -> Result<(), GuardError> {
    if status.dirty {
        return Err(GuardError::refused(
            "the checkout has uncommitted changes; commit or stash them first",
        ));
    }
    let remote = status
        .remote
        .as_deref()
        .ok_or_else(|| GuardError::refused("missing remote commit"))?;
    let mut rebase_args = NO_HOOKS.to_vec();
    rebase_args.extend(["rebase", "--rebase-merges", remote]);
    if repo.run_inherited(&rebase_args)? != Some(0) {
        let mut abort_args = NO_HOOKS.to_vec();
        abort_args.extend(["rebase", "--abort"]);
        let _ = repo.run_raw(&abort_args, None, &[]);
        return Err(GuardError::refused(format!(
            "the held commits conflict with {}; rebase them by hand",
            tracking.upstream
        )));
    }
    let refspec = format!("HEAD:{}", tracking.merge);
    let mut push_args = NO_HOOKS.to_vec();
    push_args.extend(["push", &tracking.remote, &refspec]);
    if repo.run_inherited(&push_args)? != Some(0) {
        println!(
            "{}",
            paint(
                "The push failed; the rebased commits stay held locally.",
                &[RED]
            )
        );
    }
    Ok(())
}

/// Accepts the upstream's history up to `commit`.
pub fn trust(
    repo: &Repo,
    commit: &str,
    confirm: bool,
    reviewer: Option<&ReviewerConfig>,
) -> Result<(), GuardError> {
    trust_checked(repo, commit, confirm, None, reviewer)
}

fn trust_checked(
    repo: &Repo,
    commit: &str,
    confirm: bool,
    snapshot: Option<&ReviewSnapshot>,
    reviewer: Option<&ReviewerConfig>,
) -> Result<(), GuardError> {
    // Resolve the target commit, tracking branch, and tag snapshot without holding any lock so
    // an unanswered terminal prompt cannot stall background fetches, pushes, or sibling worktrees.
    let tracking_before = repo.tracking()?;
    let expected_branch = snapshot
        .and_then(|s| s.branch.clone())
        .unwrap_or_else(|| tracking_before.branch.clone());
    let expected_upstream = snapshot
        .and_then(|s| s.upstream.clone())
        .unwrap_or_else(|| tracking_before.upstream.clone());
    let tags_before = match snapshot {
        Some(s) => s.tags.clone(),
        None => repo.tags()?,
    };
    let Some(sha) = repo.rev(commit) else {
        return Err(GuardError::refused(format!(
            "{commit} is not a commit in {expected_upstream}"
        )));
    };
    if !repo.is_ancestor(&sha, &expected_upstream) {
        return Err(GuardError::refused(format!(
            "{commit} is not a commit in {expected_upstream}"
        )));
    }
    let mut expected_reviewed = snapshot.map(|s| s.reviewed.clone());
    let mut expected_local = snapshot.map(|s| s.local.clone());
    if confirm {
        let shown = read_status(repo);
        if expected_reviewed.is_none() {
            expected_reviewed = Some(shown.reviewed.clone());
            expected_local = Some(shown.local.clone());
        }
        show_review(repo, &shown);
        if ask(&format!(
            "\nMark {} and everything before it as reviewed? [y/N] ",
            short(Some(&sha), 10)
        )) != "y"
        {
            return Err(GuardError::refused("not confirmed"));
        }
    }

    {
        let _common_lock = repo.common_lock()?;
        let _lock = repo.lock()?;
        let tracking = repo.tracking()?;
        if tracking.branch != expected_branch || tracking.upstream != expected_upstream {
            return Err(GuardError::refused(
                "checked-out branch or upstream changed during confirmation; inspect and try again",
            ));
        }
        if let (Some(want_reviewed), Some(want_local)) = (&expected_reviewed, &expected_local) {
            let status = read_status(repo);
            if status.reviewed != *want_reviewed || status.local != *want_local {
                return Err(GuardError::refused(
                    "reviewed or local commit changed during confirmation; inspect and try again",
                ));
            }
        }
        if repo.rev(commit).as_deref() != Some(sha.as_str())
            || !repo.is_ancestor(&sha, &tracking.upstream)
        {
            return Err(GuardError::refused(format!(
                "{commit} moved or is no longer in {}; inspect and try again",
                tracking.upstream
            )));
        }
        if (confirm || snapshot.is_some()) && repo.tags()? != tags_before {
            return Err(GuardError::refused(
                "tags changed while waiting for confirmation; inspect and try again",
            ));
        }
        repo.set_reviewed(&tracking, &sha, "trusted by a person")?;
        if confirm || snapshot.is_some() {
            accept_tags_approved(repo, &tags_before)?;
        } else {
            accept_tags(repo, true)?;
        }
    }
    settle_if_pulled(repo, reviewer);
    println!(
        "Reviewed commit of {} set to {}.",
        repo.name,
        short(Some(&sha), 10)
    );
    Ok(())
}

#[must_use]
pub fn is_pushable(status: &Status) -> bool {
    status.error.is_none()
        && !status.rewritten
        && !status.pending()
        && status.held > 0
        && status.behind == 0
}

/// Confirmed push target captured before prompting in batch `push_many`.
struct PushTarget {
    branch: String,
    upstream: String,
    head: String,
}

/// Pushes local commits on the tracked branch as a fast-forward and updates reviewed.
pub fn push(repo: &Repo) -> Result<String, GuardError> {
    push_checked(repo, None)
}

fn push_checked(repo: &Repo, expected: Option<&PushTarget>) -> Result<String, GuardError> {
    let _common_lock = repo.common_lock()?;
    let _lock = repo.lock()?;
    let tracking = repo.tracking()?;
    let status = read_status(repo);
    if let Some(err) = status.error {
        return Err(GuardError::refused(err));
    }
    if let Some(target) = expected {
        if tracking.branch != target.branch || tracking.upstream != target.upstream {
            return Err(GuardError::refused(
                "checked-out branch or upstream changed during confirmation; inspect and try again",
            ));
        }
        if status.local.as_deref() != Some(target.head.as_str()) {
            return Err(GuardError::refused(
                "local HEAD changed during confirmation; inspect and try again",
            ));
        }
    }
    if status.rewritten {
        return Err(GuardError::refused(
            "history was rewritten; inspect and trust before pushing",
        ));
    }
    if status.behind > 0 || status.pending() {
        return Err(GuardError::refused(
            "incoming commits are waiting; review or integrate before pushing",
        ));
    }
    if status.held == 0 {
        repo.write_state(
            "push.json",
            &PushState {
                at: Some(now_unix()),
                error: None,
            },
        )?;
        return Ok("nothing to push".to_owned());
    }

    let env_vars = noninteractive_git_env();
    let source = expected
        .map(|t| t.head.as_str())
        .or(status.local.as_deref())
        .unwrap_or("HEAD");
    let refspec = format!("{source}:{}", tracking.merge);
    let mut args = NO_HOOKS.to_vec();
    args.extend(["push", &tracking.remote, &refspec]);
    let res = repo.run_raw(&args, Some(Duration::from_secs(120)), &env_vars)?;
    let error = if res.timed_out {
        Some("git push timed out".to_owned())
    } else if !res.success() {
        let combined = if res.stderr.trim().is_empty() {
            &res.stdout
        } else {
            &res.stderr
        };
        let tail = combined
            .trim()
            .lines()
            .last()
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        Some(tail.unwrap_or_else(|| {
            format!(
                "git push failed ({})",
                res.code
                    .map_or_else(|| "signal".to_owned(), |c| c.to_string())
            )
        }))
    } else {
        None
    };

    repo.write_state(
        "push.json",
        &PushState {
            at: Some(now_unix()),
            error: error.clone(),
        },
    )?;
    if let Some(err) = error {
        return Err(GuardError::refused(format!("push failed: {err}")));
    }

    let pushed = expected
        .map(|t| t.head.clone())
        .or_else(|| status.local.clone())
        .or_else(|| repo.rev("HEAD"));
    if let Some(pushed_sha) = pushed.as_deref()
        && repo.rev(&tracking.upstream).as_deref() == Some(pushed_sha)
    {
        repo.set_reviewed(&tracking, pushed_sha, "pushed")?;
        accept_tags(repo, false)?;
    }
    Ok(format!(
        "pushed {} ({})",
        plural(status.held, "commit"),
        short(pushed.as_deref(), 10)
    ))
}

/// Pushes every eligible repository in `repos` in parallel (up to 8 concurrent workers).
pub fn push_many(repos: &[&Repo], confirm: bool) -> Result<i32, GuardError> {
    let statuses: Vec<(&Repo, Status)> = repos.iter().map(|&r| (r, read_status(r))).collect();
    let eligible: Vec<(&Repo, &Status)> = statuses
        .iter()
        .filter(|(_, s)| is_pushable(s))
        .map(|(r, s)| (*r, s))
        .collect();
    let skipped: Vec<(&Repo, &Status)> = statuses
        .iter()
        .filter(|(_, s)| !is_pushable(s) && s.held > 0)
        .map(|(r, s)| (*r, s))
        .collect();

    if eligible.is_empty() {
        println!("Nothing ready to push.");
        for (repo, status) in &skipped {
            println!(
                "  {}: skipped ({}, waiting for review or diverged)",
                safe(&repo.name, false),
                plural(status.held, "local commit")
            );
        }
        return Ok(0);
    }

    println!("{}", paint("Ready to push:", &[BOLD]));
    for (repo, status) in &eligible {
        let upstream_raw = safe(status.upstream.as_deref().unwrap_or(""), false);
        let upstream = upstream_raw
            .strip_prefix("refs/remotes/")
            .unwrap_or(&upstream_raw);
        println!(
            "  {}: {} -> {upstream} ({})",
            safe(&repo.name, false),
            safe(status.branch.as_deref().unwrap_or(""), false),
            plural(status.held, "commit")
        );
    }
    for (repo, status) in &skipped {
        println!(
            "  {}: skipped ({}, waiting for review or diverged)",
            safe(&repo.name, false),
            plural(status.held, "local commit")
        );
    }

    let targets: Vec<Option<PushTarget>> = eligible
        .iter()
        .map(|(_, status)| {
            if confirm {
                Some(PushTarget {
                    branch: status.branch.clone().unwrap_or_default(),
                    upstream: status.upstream.clone().unwrap_or_default(),
                    head: status.local.clone().unwrap_or_default(),
                })
            } else {
                None
            }
        })
        .collect();

    if confirm {
        let noun = if eligible.len() == 1 {
            "repository"
        } else {
            "repositories"
        };
        if ask(&format!("\nPush {} {noun}? [y/N] ", eligible.len())) != "y" {
            return Err(GuardError::refused("not confirmed"));
        }
    }

    let eligible_repos: Vec<&Repo> = eligible.iter().map(|(r, _)| *r).collect();
    let groups = group_by_common_dir(&eligible_repos);
    let ordered = run_parallel_groups(groups, 8, |idx| {
        push_checked(eligible_repos[idx], targets[idx].as_ref())
    });
    let mut code = 0;
    for (idx, res) in ordered {
        let repo = eligible_repos[idx];
        code |= report_result(repo, res);
    }
    Ok(code)
}

/// Settles the repo's LLM review thread once its reviewed commit has been pulled or trusted.
pub fn settle_if_pulled(repo: &Repo, reviewer: Option<&ReviewerConfig>) {
    let Some(settle_cmd) = reviewer
        .map(|r| r.settle_command.as_slice())
        .filter(|c| !c.is_empty())
    else {
        return;
    };

    let thread_id = {
        let Ok(_lock) = repo.lock() else {
            return;
        };
        let llm = read_llm_state(repo);
        let (Some(tid), Some(target)) = (llm.thread_id.clone(), llm.new.clone()) else {
            return;
        };
        if llm.settled.unwrap_or(false) {
            return;
        }
        let mut pulled = repo.is_ancestor(&target, "HEAD");
        if !pulled && let Ok(tracking) = repo.tracking() {
            pulled = repo
                .rev(&tracking.reviewed_ref())
                .is_some_and(|rev| repo.is_ancestor(&target, &rev));
        }
        if !pulled {
            return;
        }
        tid
    };

    let Some((program, rest)) = settle_cmd.split_first() else {
        return;
    };
    let mut cmd = Command::new(program);
    cmd.args(rest).arg(&thread_id);
    match run_command_captured(&mut cmd, Some(Duration::from_secs(30))) {
        Ok(res) if res.success() => {
            if let Ok(_lock) = repo.lock() {
                let mut latest = read_llm_state(repo);
                if latest.thread_id.as_deref() == Some(thread_id.as_str()) {
                    latest.settled = Some(true);
                    let _ = repo.write_state("llm-review.json", &latest);
                }
            }
        }
        Ok(res) => {
            let msg = if res.timed_out {
                "timed out".to_owned()
            } else {
                res.stderr_tail()
                    .or_else(|| {
                        res.stdout
                            .trim()
                            .lines()
                            .last()
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned)
                    })
                    .unwrap_or_else(|| {
                        format!(
                            "exited {}",
                            res.code
                                .map_or_else(|| "signal".to_owned(), |c| c.to_string())
                        )
                    })
            };
            eprintln!(
                "{}",
                paint(
                    &format!(
                        "{}: could not settle review thread: {}",
                        safe(&repo.name, false),
                        safe(&msg, false)
                    ),
                    &[RED]
                )
            );
        }
        Err(err) => {
            eprintln!(
                "{}",
                paint(
                    &format!(
                        "{}: could not settle review thread: {}",
                        safe(&repo.name, false),
                        safe(&err.detail(), false)
                    ),
                    &[RED]
                )
            );
        }
    }
}

/// Asks the reviewer command for a verdict on the incoming range and merges on `"clean"`.
pub fn llm_review(
    repo: &Repo,
    reviewer: &ReviewerConfig,
    open_ui: bool,
) -> Result<LlmState, GuardError> {
    let (mut record, prompt, nonce, pre, title) = {
        let _lock = repo.lock()?;
        let status = read_status(repo);
        check_applicable(&status)?;
        if status.incoming.is_empty() {
            return Err(GuardError::refused(
                "every incoming commit is reviewed already",
            ));
        }
        if status.llm.state.as_deref() == Some("running")
            && pid_alive(status.llm.pid, status.llm.pid_start)
        {
            let tid = status.llm.thread_id.as_deref().unwrap_or("unknown");
            return Err(GuardError::refused(format!(
                "a review is already running (thread {tid})"
            )));
        }
        let (prompt, nonce, pre) = llm_prompt(
            repo,
            &status,
            hardening_enabled(),
            reviewer.git_wrapper.as_deref(),
        )?;
        let title = format!(
            "Fetch guard: review {} {}..{}",
            repo.name,
            short(status.reviewed.as_deref(), 7),
            short(status.remote.as_deref(), 7)
        );
        let my_pid = std::process::id();
        let rec = LlmState {
            state: Some("running".to_owned()),
            old: status.reviewed.clone(),
            new: status.remote.clone(),
            pid: Some(my_pid),
            pid_start: process_start_time(my_pid),
            started: Some(now_unix()),
            ..LlmState::default()
        };
        repo.write_state("llm-review.json", &rec)?;
        (rec, prompt, nonce, pre, title)
    };

    let (reply, problem) = match run_reviewer(repo, reviewer, &prompt, &title, &mut record, open_ui)
    {
        Ok(res) => res,
        Err(err) => {
            let was_interrupted = matches!(err, GuardError::Interrupted);
            if let Ok(_lock) = repo.lock() {
                preserve_settled_on_disk(repo, &mut record);
                record.state = Some("done".to_owned());
                record.finished = Some(now_unix());
                record.verdict = Some("invalid".to_owned());
                record.model_verdict = Some("invalid".to_owned());
                if was_interrupted {
                    record.interrupted_pid = Some(true);
                }
                record.prechecks = Some(pre);
                record.note = Some(err.detail());
                let _ = repo.write_state("llm-review.json", &record);
            }
            return Err(err);
        }
    };
    let ended_interrupted = problem.as_deref() == Some("the review run ended as interrupted");
    let parsed = match problem {
        Some(err) => Err(err),
        None => review_prompt::parse_verdict(reply.as_deref(), &nonce),
    };
    let summary = reply
        .as_deref()
        .map_or_else(String::new, |r| review_prompt::summary_text(r, &nonce));

    let (decision, model_verdict_str) = match &parsed {
        Ok((mv, _)) => {
            let final_dec = if !pre.is_empty() || *mv == VerdictDecision::Suspicious {
                VerdictDecision::Suspicious
            } else {
                *mv
            };
            (Some(final_dec), mv.as_str())
        }
        Err(_) => (None, "invalid"),
    };

    {
        let _common_lock = repo.common_lock()?;
        let _lock = repo.lock()?;
        preserve_settled_on_disk(repo, &mut record);
        record.state = Some("done".to_owned());
        record.finished = Some(now_unix());
        record.verdict = Some(
            decision
                .map_or("invalid", VerdictDecision::as_str)
                .to_owned(),
        );
        record.model_verdict = Some(model_verdict_str.to_owned());
        if ended_interrupted {
            record.interrupted_pid = Some(true);
        }
        record.prechecks = Some(pre.clone());
        record.summary = Some(summary);
        match parsed {
            Ok((mv, findings)) => {
                record.findings = Some(findings);
                if !pre.is_empty() && mv == VerdictDecision::Clean {
                    record.note = Some("held by pre-checks".to_owned());
                }
            }
            Err(why) => {
                record.note = Some(why);
            }
        }
        repo.write_state("llm-review.json", &record)?;
        if decision == Some(VerdictDecision::Clean) {
            merge_reviewed(repo, &mut record)?;
        }
    }
    settle_if_pulled(repo, Some(reviewer));
    refresh_open_review_files(repo);
    Ok(record)
}

/// Process-wide signal handlers for `run_reviewer`.
///
/// `signal-hook` does not restore the OS default disposition on `unregister` (leaving unregistered
/// signals permanently ignored). Instead we register once per process with
/// `register_conditional_default(sig, idle)` followed by `register(sig, stop)`: outside a reviewer
/// run (`idle == true`) termination signals execute the OS default immediately; inside a reviewer
/// run (`idle == false`) they set `stop = true` so `run_reviewer` can gracefully terminate its
/// child process group.
struct ReviewerSignals {
    stop: Arc<AtomicBool>,
    idle: Arc<AtomicBool>,
}

impl ReviewerSignals {
    fn get() -> &'static Self {
        static SIGNALS: OnceLock<ReviewerSignals> = OnceLock::new();
        SIGNALS.get_or_init(|| {
            let stop = Arc::new(AtomicBool::new(false));
            let idle = Arc::new(AtomicBool::new(true));
            for sig in [
                signal_hook::consts::SIGTERM,
                signal_hook::consts::SIGINT,
                signal_hook::consts::SIGHUP,
            ] {
                let _ = signal_hook::flag::register_conditional_default(sig, Arc::clone(&idle));
                let _ = signal_hook::flag::register(sig, Arc::clone(&stop));
            }
            Self { stop, idle }
        })
    }
}

/// Switches process-wide reviewer signal handling from default-termination (`idle = true`) into
/// cooperative child-termination (`idle = false`) for the lifetime of one `run_reviewer` call.
struct SignalGuard {
    sigs: &'static ReviewerSignals,
}

impl SignalGuard {
    fn enter() -> Self {
        let sigs = ReviewerSignals::get();
        sigs.stop.store(false, Ordering::SeqCst);
        sigs.idle.store(false, Ordering::SeqCst);
        Self { sigs }
    }

    fn stop_flag(&self) -> &AtomicBool {
        &self.sigs.stop
    }
}

impl Drop for SignalGuard {
    fn drop(&mut self) {
        self.sigs.idle.store(true, Ordering::SeqCst);
    }
}

/// Ensures a spawned reviewer subprocess (and its process group) is terminated and reaped on
/// early return or panic.
struct ChildGuard {
    child: Option<Child>,
}

enum WaitOutcome {
    Exited(std::process::ExitStatus),
    Interrupted,
    TimedOut,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    /// Polls for child exit while remaining responsive to `stop_flag` and `deadline`.
    fn wait_interruptible(
        &mut self,
        stop_flag: &AtomicBool,
        deadline: Instant,
    ) -> Result<WaitOutcome, std::io::Error> {
        loop {
            if let Some(child) = self.child.as_mut() {
                if let Some(status) = child.try_wait()? {
                    self.child = None;
                    return Ok(WaitOutcome::Exited(status));
                }
            } else {
                return Ok(WaitOutcome::Interrupted);
            }
            if stop_flag.load(Ordering::Relaxed) {
                return Ok(WaitOutcome::Interrupted);
            }
            if Instant::now() >= deadline {
                return Ok(WaitOutcome::TimedOut);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            thread::sleep(remaining.min(Duration::from_millis(25)));
        }
    }

    /// Gracefully terminates the child's process group with `SIGTERM`, waiting up to 20 s for
    /// cleanup (`t3-review` wait slice + thread interrupt + session revoke) unless `force_flag`
    /// fires on a second signal, then escalates to `SIGKILL` and reaps the child.
    fn terminate(&mut self, force_flag: Option<&AtomicBool>) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        if child.try_wait().ok().flatten().is_some() {
            return;
        }
        let pgid = i32::try_from(child.id()).ok().and_then(Pid::from_raw);
        if let Some(pg) = pgid {
            let _ = kill_process_group(pg, Signal::TERM);
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if child.try_wait().ok().flatten().is_some() {
                return;
            }
            if force_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        if let Some(pg) = pgid {
            let _ = kill_process_group(pg, Signal::KILL);
        }
        let _ = child.kill();
        let _ = child.wait();
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.terminate(None);
    }
}

/// Preserves `settled: true` written concurrently by `settle_if_pulled` for the same thread.
/// Must be called while holding `repo.lock()`.
fn preserve_settled_on_disk(repo: &Repo, record: &mut LlmState) {
    let on_disk = read_llm_state(repo);
    if on_disk.settled == Some(true)
        && on_disk.thread_id.is_some()
        && on_disk.thread_id == record.thread_id
    {
        record.settled = Some(true);
    }
}

/// Attempts a non-blocking progress write to `llm-review.json`. Returns `true` when persisted,
/// or `false` if the lock was contended (caller should retry periodically).
fn persist_reviewer_progress(repo: &Repo, record: &mut LlmState) -> bool {
    if let Ok(Some(_lock)) = repo.try_lock() {
        preserve_settled_on_disk(repo, record);
        return repo.write_state("llm-review.json", record).is_ok();
    }
    false
}

fn run_reviewer(
    repo: &Repo,
    reviewer: &ReviewerConfig,
    prompt: &str,
    title: &str,
    record: &mut LlmState,
    open_ui: bool,
) -> Result<(Option<String>, Option<String>), GuardError> {
    let minutes = reviewer
        .timeout_minutes
        .unwrap_or(crate::review_grant::DEFAULT_TIMEOUT_MINUTES);
    let timeout = Duration::from_secs(minutes.saturating_mul(60));
    run_reviewer_with_timeout(repo, reviewer, prompt, title, record, open_ui, timeout)
}

fn run_reviewer_with_timeout(
    repo: &Repo,
    reviewer: &ReviewerConfig,
    prompt: &str,
    title: &str,
    record: &mut LlmState,
    open_ui: bool,
    timeout: Duration,
) -> Result<(Option<String>, Option<String>), GuardError> {
    let Some((program, rest)) = reviewer.command.split_first() else {
        return Ok((None, Some("no reviewer command configured".to_owned())));
    };
    let mut cmd = Command::new(program);
    cmd.args(rest)
        .args(["--workspace", repo.path_str(), "--title", title]);
    if open_ui {
        cmd.arg("--open");
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);

    let signal_guard = SignalGuard::enter();
    let stop_flag = signal_guard.stop_flag();
    let deadline = Instant::now() + timeout;

    // Lets the reviewer run the pre-approved read-only git wrapper in this repository, and only
    // while this review runs; dropped (removed) when this function returns.
    let _grant = match reviewer.git_wrapper {
        Some(_) => Some(ReviewGrant::for_review(
            &repo.path,
            reviewer.timeout_minutes,
        )?),
        None => None,
    };

    let mut child = cmd.spawn()?;
    let mut stdin = child.stdin.take().expect("stdin piped");
    let mut stdout = child.stdout.take().expect("stdout piped");
    let mut stderr = child.stderr.take().expect("stderr piped");
    set_nonblocking(&stdout);
    let mut guard = ChildGuard::new(child);

    let prompt_bytes = prompt.as_bytes().to_vec();
    let writer = thread::spawn(move || {
        let _ = stdin.write_all(&prompt_bytes);
        drop(stdin);
    });
    let err_reader = thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stderr.read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    });

    let mut result_event: Option<Value> = None;
    let mut pending_buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut interrupted = false;
    let mut progress_dirty = false;
    let mut last_persist_attempt = Instant::now();

    let mut process_line =
        |raw_line: &[u8], rec: &mut LlmState, dirty: &mut bool, last_attempt: &mut Instant| {
            let line = String::from_utf8_lossy(raw_line);
            let Ok(event) = serde_json::from_str::<Value>(&line) else {
                return;
            };
            match event.get("event").and_then(Value::as_str) {
                Some("launched") => {
                    // Overwrite all attempt-specific fields so stale values from an earlier failed
                    // route entry do not leak into the new attempt's state.
                    rec.thread_id = event
                        .get("threadId")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                    rec.run_id = event
                        .get("runId")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                    rec.provider = event
                        .get("provider")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                    rec.model = event
                        .get("model")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                    rec.settled = None;
                    *dirty = !persist_reviewer_progress(repo, rec);
                    *last_attempt = Instant::now();
                }
                Some("skipped") => {
                    let prov = event
                        .get("provider")
                        .and_then(Value::as_str)
                        .unwrap_or("None");
                    let model = event.get("model").and_then(Value::as_str).unwrap_or("None");
                    let reason = event
                        .get("reason")
                        .and_then(Value::as_str)
                        .unwrap_or("None");
                    rec.skipped
                        .get_or_insert_with(Vec::new)
                        .push(format!("{prov}/{model}: {reason}"));
                    *dirty = !persist_reviewer_progress(repo, rec);
                    *last_attempt = Instant::now();
                }
                Some("result") => {
                    result_event = Some(event);
                }
                _ => {}
            }
        };

    let mut timed_out = false;
    loop {
        if stop_flag.load(Ordering::Relaxed) {
            interrupted = true;
            break;
        }
        if Instant::now() >= deadline {
            timed_out = true;
            break;
        }
        if progress_dirty && last_persist_attempt.elapsed() >= Duration::from_millis(500) {
            progress_dirty = !persist_reviewer_progress(repo, record);
            last_persist_attempt = Instant::now();
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        let wait = remaining.min(Duration::from_millis(100));
        let slice = Timespec {
            tv_sec: wait.as_secs().try_into().unwrap_or(0),
            tv_nsec: i64::from(wait.subsec_nanos()),
        };
        let mut fds = [PollFd::new(&stdout, PollFlags::IN)];
        let _ = poll(&mut fds, Some(&slice));

        let mut eof = false;
        let mut drained = 0usize;
        loop {
            match stdout.read(&mut chunk) {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(n) => {
                    drained += n;
                    pending_buf.extend_from_slice(&chunk[..n]);
                    while let Some(pos) = pending_buf.iter().position(|&b| b == b'\n') {
                        let line: Vec<u8> = pending_buf.drain(..=pos).collect();
                        process_line(
                            &line,
                            record,
                            &mut progress_dirty,
                            &mut last_persist_attempt,
                        );
                    }
                    if drained >= 256 * 1024 {
                        break;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                Err(_) => {
                    eof = true;
                    break;
                }
            }
        }
        if eof {
            if !pending_buf.is_empty() {
                process_line(
                    &pending_buf,
                    record,
                    &mut progress_dirty,
                    &mut last_persist_attempt,
                );
                pending_buf.clear();
            }
            break;
        }
    }

    if interrupted || stop_flag.load(Ordering::Relaxed) {
        // Reset the flag so a second signal during the 20 s grace window immediately escalates
        // to SIGKILL without leaving the child process group orphaned.
        stop_flag.store(false, Ordering::Relaxed);
        guard.terminate(Some(stop_flag));
        let _ = writer.join();
        let _ = err_reader.join();
        return Err(GuardError::Interrupted);
    }

    if timed_out {
        guard.terminate(Some(stop_flag));
        let _ = writer.join();
        let _ = err_reader.join();
        return Ok((
            None,
            Some(format!(
                "the reviewer timed out after {}s",
                timeout.as_secs()
            )),
        ));
    }

    let status = match guard.wait_interruptible(stop_flag, deadline)? {
        WaitOutcome::Exited(status) => status,
        WaitOutcome::Interrupted => {
            stop_flag.store(false, Ordering::Relaxed);
            guard.terminate(Some(stop_flag));
            let _ = writer.join();
            let _ = err_reader.join();
            return Err(GuardError::Interrupted);
        }
        WaitOutcome::TimedOut => {
            guard.terminate(Some(stop_flag));
            let _ = writer.join();
            let _ = err_reader.join();
            return Ok((
                None,
                Some(format!(
                    "the reviewer timed out after {}s",
                    timeout.as_secs()
                )),
            ));
        }
    };
    let _ = writer.join();
    let errors = err_reader.join().unwrap_or_default();
    if stop_flag.load(Ordering::Relaxed) {
        return Err(GuardError::Interrupted);
    }
    let failed = !status.success();

    let Some(res) = result_event else {
        let msg = errors
            .trim()
            .lines()
            .last()
            .filter(|s| !s.is_empty())
            .unwrap_or("the reviewer failed")
            .to_owned();
        return Ok((None, Some(msg)));
    };
    if failed {
        let msg = errors
            .trim()
            .lines()
            .last()
            .filter(|s| !s.is_empty())
            .unwrap_or("the reviewer failed")
            .to_owned();
        return Ok((None, Some(msg)));
    }
    let run_status = res.get("status").and_then(Value::as_str).unwrap_or("");
    if run_status != "completed" {
        return Ok((None, Some(format!("the review run ended as {run_status}"))));
    }
    let reply = res
        .get("reply")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    Ok((reply, None))
}

/// Deterministic findings for changes whose body does not appear in a text diff: binaries,
/// files hidden via `.gitattributes` (`-diff`/`binary`), and submodule bumps (`160000`).
pub fn unseen_in_diff(
    repo: &Repo,
    old: &str,
    new: &str,
) -> Result<Vec<PrecheckFinding>, GuardError> {
    let range = format!("{old}..{new}");
    let raw_out = repo
        .run_checked(&["diff", "-z", "--no-renames", "--raw", &range])?
        .stdout;
    let raw_parts: Vec<&str> = raw_out.split('\0').collect();

    let mut findings = Vec::new();
    let mut seen: HashSet<(String, &'static str)> = HashSet::new();
    let mut statuses: HashMap<String, String> = HashMap::new();

    for pair in raw_parts.chunks_exact(2) {
        let header = pair[0];
        let path = pair[1];
        if header.is_empty() {
            continue;
        }
        let fields: Vec<&str> = header.trim_start_matches(':').split(' ').collect();
        if fields.len() < 5 {
            continue;
        }
        let (old_mode, new_mode, status) = (fields[0], fields[1], fields[4]);
        statuses.insert(path.to_owned(), status.to_owned());
        if (old_mode == "160000" || new_mode == "160000")
            && seen.insert((path.to_owned(), "submodule"))
        {
            findings.push(PrecheckFinding {
                path: safe(path, false),
                concern: "submodule change not visible in diff; inspect by hand".to_owned(),
            });
        }
    }

    let numstat_out = repo
        .run_checked(&["diff", "-z", "--no-renames", "--numstat", &range])?
        .stdout;
    for entry in numstat_out.split('\0') {
        let Some((added, rest)) = entry.split_once('\t') else {
            continue;
        };
        let Some((_, path)) = rest.split_once('\t') else {
            continue;
        };
        if added == "-"
            && statuses.get(path).map(String::as_str) != Some("D")
            && seen.insert((path.to_owned(), "binary"))
        {
            findings.push(PrecheckFinding {
                path: safe(path, false),
                concern: "binary or -diff file not visible in diff; inspect by hand".to_owned(),
            });
        }
    }
    Ok(findings)
}

/// Builds `(minimal prompt, nonce, precheck findings)`.
pub fn llm_prompt(
    repo: &Repo,
    status: &Status,
    hardened: bool,
    git_wrapper: Option<&str>,
) -> Result<(String, String, Vec<PrecheckFinding>), GuardError> {
    let tracking = repo.tracking()?;
    let old = status
        .reviewed
        .as_deref()
        .ok_or_else(|| GuardError::refused("missing reviewed commit"))?;
    let new = status
        .remote
        .as_deref()
        .ok_or_else(|| GuardError::refused("missing remote commit"))?;
    let range = format!("{old}..{new}");

    let mut truncated_findings = Vec::new();
    let log_out = repo.run_raw(
        &[
            "-c",
            "core.quotePath=false",
            "log",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--reverse",
            "--date=iso",
            "--format=%H %an <%ae> %ad%n    %s%n%b",
            "--stat",
            &range,
        ],
        None,
        &[],
    )?;
    if !log_out.success() {
        return Err(GuardError::CommandFailed {
            command: format!("git -C {} log {range}", repo.path_str()),
            code: log_out.code,
            stderr_tail: log_out.stderr_tail(),
        });
    }
    if log_out.truncated {
        truncated_findings.push(PrecheckFinding {
            path: "(commit log)".to_owned(),
            concern: "commit log exceeded capture limit and was truncated; inspect by hand"
                .to_owned(),
        });
    }
    let log_text = log_out.stdout;

    let diff_out = repo.run_raw(
        &[
            "-c",
            "core.quotePath=false",
            "-c",
            "diff.noprefix=false",
            "-c",
            "diff.mnemonicPrefix=false",
            "diff",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            &range,
        ],
        None,
        &[],
    )?;
    if !diff_out.success() {
        return Err(GuardError::CommandFailed {
            command: format!("git -C {} diff {range}", repo.path_str()),
            code: diff_out.code,
            stderr_tail: diff_out.stderr_tail(),
        });
    }
    if diff_out.truncated {
        truncated_findings.push(PrecheckFinding {
            path: "(diff)".to_owned(),
            concern: "diff exceeded capture limit and was truncated; inspect by hand".to_owned(),
        });
    }
    let diff_text = diff_out.stdout;

    // Also scan per-commit patches (including side-branch commits of merges) so prompt injections
    // added in an intermediate commit and reverted before HEAD cannot bypass pre-checks while
    // still being visible to `git show`.
    let per_commit_out = repo.run_raw(
        &[
            "-c",
            "core.quotePath=false",
            "-c",
            "diff.noprefix=false",
            "-c",
            "diff.mnemonicPrefix=false",
            "log",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--diff-merges=first-parent",
            "-p",
            "--reverse",
            &range,
        ],
        None,
        &[],
    )?;
    if !per_commit_out.success() {
        return Err(GuardError::CommandFailed {
            command: format!("git -C {} log -p {range}", repo.path_str()),
            code: per_commit_out.code,
            stderr_tail: per_commit_out.stderr_tail(),
        });
    }
    if per_commit_out.truncated {
        truncated_findings.push(PrecheckFinding {
            path: "(commit patches)".to_owned(),
            concern:
                "per-commit patches exceeded capture limit and were truncated; inspect by hand"
                    .to_owned(),
        });
    }
    let per_commit_diff = per_commit_out.stdout;

    let paths_out = repo.run_raw(&["diff", "-z", "--name-only", &range], None, &[])?;
    if !paths_out.success() {
        return Err(GuardError::CommandFailed {
            command: format!("git -C {} diff -z --name-only {range}", repo.path_str()),
            code: paths_out.code,
            stderr_tail: paths_out.stderr_tail(),
        });
    }
    if paths_out.truncated {
        truncated_findings.push(PrecheckFinding {
            path: "(changed paths)".to_owned(),
            concern: "changed path list exceeded capture limit and was truncated; inspect by hand"
                .to_owned(),
        });
    }
    let mut raw_paths_set: BTreeSet<String> = paths_out
        .stdout
        .split('\0')
        .filter(|p| !p.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    let commit_paths_out = repo.run_raw(
        &[
            "log",
            "--format=",
            "--name-only",
            "-z",
            "--diff-merges=first-parent",
            &range,
        ],
        None,
        &[],
    )?;
    if !commit_paths_out.success() {
        return Err(GuardError::CommandFailed {
            command: format!("git -C {} log --name-only -z {range}", repo.path_str()),
            code: commit_paths_out.code,
            stderr_tail: commit_paths_out.stderr_tail(),
        });
    }
    if commit_paths_out.truncated {
        truncated_findings.push(PrecheckFinding {
            path: "(commit paths)".to_owned(),
            concern:
                "per-commit path list exceeded capture limit and was truncated; inspect by hand"
                    .to_owned(),
        });
    }
    for p in commit_paths_out
        .stdout
        .split('\0')
        .filter(|p| !p.is_empty())
    {
        raw_paths_set.insert(p.to_owned());
    }
    let raw_paths: Vec<String> = raw_paths_set.into_iter().collect();

    let mut ref_names = vec![tracking.branch.clone()];
    ref_names.extend(status.tags.iter().map(|t| t.name.clone()));

    let mut pre = if hardened {
        let mut findings = prechecks::check(&diff_text, &log_text, &ref_names, &raw_paths);
        let mut seen_pre: HashSet<(String, String)> = findings
            .iter()
            .map(|f| (f.path.clone(), f.concern.clone()))
            .collect();
        for f in prechecks::check(&per_commit_diff, "", &[], &[]) {
            if seen_pre.insert((f.path.clone(), f.concern.clone())) {
                findings.push(f);
            }
        }
        findings
    } else {
        Vec::new()
    };
    pre.extend(truncated_findings);
    pre.extend(unseen_in_diff(repo, old, new)?);

    let mut seen_flags = HashSet::new();
    let mut flagged = Vec::new();
    for commit in &status.incoming {
        for flag in &commit.flags {
            let line = format!("{}: {}", flag.path, flag.reason);
            if seen_flags.insert(line.clone()) {
                flagged.push(line);
            }
        }
    }
    for tag in &status.tags {
        flagged.push(format!("tag {} -> {}", tag.name, tag.commit));
    }
    for finding in &pre {
        flagged.push(format!("pre-check {}: {}", finding.path, finding.concern));
    }

    let remote_url = sanitize_remote_url(&repo.remote_url(&tracking.remote));
    let (prompt, nonce) = review_prompt::build(&PromptInput {
        repo_name: &repo.name,
        path: repo.path_str(),
        remote_url: &remote_url,
        branch: &tracking.branch,
        upstream: &tracking.upstream,
        old,
        new,
        flagged: &flagged,
        commit_count: status.incoming.len(),
        hardened,
        git_wrapper,
    });
    Ok((prompt, nonce, pre))
}

/// Opens review files in an editor, prints their paths as JSON (`print_files`), or runs the
/// interactive terminal review loop.
pub fn review(
    repo: &Repo,
    editor: Option<&str>,
    print_files: bool,
    reviewer: Option<&ReviewerConfig>,
) -> Result<i32, GuardError> {
    // Capture tags BEFORE `read_status` so any tag fetched concurrently between reading status
    // and entering the interactive menu fails closed; defer errors until after `status.error`.
    let tags_before = if !print_files && editor.is_none() {
        Some(repo.tags())
    } else {
        None
    };
    let status = read_status(repo);
    if print_files {
        let files = build_review_files(repo, &status, None)?;
        let paths: Vec<String> = files
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        println!("{}", serde_json::to_string(&paths)?);
        return Ok(if status.rewritten { 2 } else { 0 });
    }
    if let Some(editor_cmd) = editor {
        let files = build_review_files(repo, &status, None)?;
        review_view::open_in_editor(editor_cmd, &files)?;
        return Ok(if status.rewritten { 2 } else { 0 });
    }

    show_review(repo, &status);
    if status.error.is_some() || !(status.pending() || status.behind > 0) {
        return Ok(0);
    }
    let snapshot = ReviewSnapshot {
        branch: status.branch.clone(),
        upstream: status.upstream.clone(),
        reviewed: status.reviewed.clone(),
        local: status.local.clone(),
        tags: tags_before.transpose()?.unwrap_or_default(),
    };

    let flagged_paths: Vec<String> = status
        .incoming
        .iter()
        .flat_map(|c| c.flags.iter().map(|f| f.path.clone()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let remote = status.remote.as_deref().unwrap_or("");

    loop {
        let choice =
            ask("\n[d]iff, [f]lagged files' diff, [a]pply, [t]rust (mark reviewed), [q]uit: ");
        match choice.as_str() {
            "d" => {
                let mut exclusions = Vec::new();
                if let Some(local) = &status.local {
                    exclusions.push(format!("^{local}"));
                }
                if let Some(reviewed) = &status.reviewed {
                    exclusions.push(format!("^{reviewed}"));
                }
                let mut args = vec![
                    "log",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--diff-merges=first-parent",
                    "--reverse",
                    "--patch",
                    "--stat",
                    remote,
                ];
                for ex in &exclusions {
                    args.push(ex);
                }
                page(repo, &args);
            }
            "f" if !flagged_paths.is_empty() => {
                if let Some(reviewed) = status.reviewed.as_deref() {
                    let mut args = vec![
                        "--literal-pathspecs",
                        "diff",
                        "--no-ext-diff",
                        "--no-textconv",
                        reviewed,
                        remote,
                        "--",
                    ];
                    for p in &flagged_paths {
                        args.push(p);
                    }
                    page(repo, &args);
                } else {
                    let mut args = vec![
                        "--literal-pathspecs",
                        "log",
                        "--no-ext-diff",
                        "--no-textconv",
                        "--diff-merges=first-parent",
                        "--reverse",
                        "--patch",
                        remote,
                        "--",
                    ];
                    for p in &flagged_paths {
                        args.push(p);
                    }
                    page(repo, &args);
                }
            }
            "f" => println!("No incoming commit is flagged."),
            "a" => {
                apply_checked(repo, remote, Some(&snapshot), reviewer)?;
                return Ok(0);
            }
            "t" => {
                trust_checked(repo, remote, false, Some(&snapshot), reviewer)?;
                return Ok(0);
            }
            "q" => return Ok(if status.rewritten { 2 } else { 0 }),
            _ => {}
        }
    }
}

/// Flagged incoming commits whose range no review has looked at yet.
#[must_use]
pub fn wants_llm_review(status: &Status) -> bool {
    let covered = status.llm.old == status.reviewed
        && status.llm.new == status.remote
        && !status.llm.interrupted_pid.unwrap_or(false);
    status.error.is_none()
        && !status.rewritten
        && !status.incoming.is_empty()
        && !status.flagged().is_empty()
        && !covered
}

#[must_use]
pub fn summarize(record: &LlmState) -> String {
    let verdict = safe(record.verdict.as_deref().unwrap_or(""), false);
    let note = record
        .note
        .as_deref()
        .filter(|n| !n.is_empty())
        .map_or_else(String::new, |n| format!(": {}", safe(n, false)));
    let mut lines = vec![format!("LLM verdict {verdict}{note}")];
    for finding in record.findings.as_deref().unwrap_or(&[]) {
        let sha: String = safe(&finding.commit, false).chars().take(10).collect();
        lines.push(format!(
            "  {sha} {}: {}",
            safe(&finding.path, false),
            safe(&finding.concern, false)
        ));
    }
    for finding in record.prechecks.as_deref().unwrap_or(&[]) {
        lines.push(format!(
            "  pre-check {}: {}",
            safe(&finding.path, false),
            safe(&finding.concern, false)
        ));
    }
    lines.join("\n")
}

/// Prints the result or error of one repository's part of a multi-repo command.
pub fn report_result(repo: &Repo, result: Result<String, GuardError>) -> i32 {
    let repo_name = safe(&repo.name, false);
    match result {
        Ok(msg) => {
            if !msg.is_empty() {
                println!("{repo_name}: {}", sanitize_text(&msg));
            }
            0
        }
        Err(GuardError::Refused(msg)) => {
            eprintln!(
                "{}",
                paint(
                    &format!("{repo_name}: refused: {}", safe(&msg, false)),
                    &[RED]
                )
            );
            1
        }
        Err(err) => {
            eprintln!(
                "{}",
                paint(
                    &format!("{repo_name}: failed: {}", safe(&err.detail(), false)),
                    &[RED]
                )
            );
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn run_reviewer_times_out_when_stdout_hangs_or_child_stays_alive_after_eof() {
        let tmp = tempfile::tempdir().unwrap();
        let repo_dir = tmp.path().join("repo");
        fs::create_dir_all(&repo_dir).unwrap();
        assert!(
            Command::new("git")
                .args(["-C", repo_dir.to_str().unwrap(), "init", "-q"])
                .status()
                .unwrap()
                .success()
        );
        let repo = Repo::new(repo_dir, crate::config::RepoSettings::default());

        // Case 1: reviewer reads stdin and keeps stdout open forever.
        let hang_stdout = tmp.path().join("hang_stdout.sh");
        fs::write(&hang_stdout, "#!/bin/sh\ncat >/dev/null\nexec sleep 30\n").unwrap();
        fs::set_permissions(&hang_stdout, fs::Permissions::from_mode(0o755)).unwrap();
        let cfg1 = ReviewerConfig {
            command: vec![hang_stdout.to_string_lossy().into_owned()],
            ..ReviewerConfig::default()
        };
        let mut rec1 = LlmState::default();
        let start1 = Instant::now();
        let (reply1, err1) = run_reviewer_with_timeout(
            &repo,
            &cfg1,
            "prompt",
            "title",
            &mut rec1,
            false,
            Duration::from_millis(200),
        )
        .unwrap();
        assert!(reply1.is_none());
        assert!(err1.as_deref().is_some_and(|m| m.contains("timed out")));
        assert!(start1.elapsed() < Duration::from_secs(5));

        // Case 2: reviewer closes stdout immediately but remains alive in wait_interruptible.
        let hang_wait = tmp.path().join("hang_wait.sh");
        fs::write(
            &hang_wait,
            "#!/bin/sh\ncat >/dev/null\nexec 1>&-\nexec sleep 30\n",
        )
        .unwrap();
        fs::set_permissions(&hang_wait, fs::Permissions::from_mode(0o755)).unwrap();
        let cfg2 = ReviewerConfig {
            command: vec![hang_wait.to_string_lossy().into_owned()],
            ..ReviewerConfig::default()
        };
        let mut rec2 = LlmState::default();
        let start2 = Instant::now();
        let (reply2, err2) = run_reviewer_with_timeout(
            &repo,
            &cfg2,
            "prompt",
            "title",
            &mut rec2,
            false,
            Duration::from_millis(200),
        )
        .unwrap();
        assert!(reply2.is_none());
        assert!(err2.as_deref().is_some_and(|m| m.contains("timed out")));
        assert!(start2.elapsed() < Duration::from_secs(5));
    }
}
