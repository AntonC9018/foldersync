# Design

This is the design settled in
[aws-infra#26](https://github.com/AntonC9018/aws-infra/issues/26) on 2026-11-30.
Points marked **Proposed** were put to the user in the last round and are not yet confirmed.

## Setting

Two hosts belong to one user:

- **the laptop**, which is trusted and holds the keys that revoke everything else;
- **the control center**, an always-on headless server. Treat it as possibly compromised.

The tools in this repository share one goal. The laptop must be able to work with the control
center without trusting content or credentials that come from it.

- **foldersync** syncs stateful folders (app data, databases, run outputs) between the hosts.
- **fetch-guard** reviews incoming git commits before the laptop merges them.
- **credctl** and the credential plugins create, check and revoke account credentials.
- **The tray** is one shared desktop indicator for everything waiting on the user.

Setup-specific values stay outside this repository: hostnames, roots, provider credentials and
inventories. They live in the user's nix-config and in each folder's manifest.

## Friction budget

On a normal day the tools ask nothing and pop nothing up.

- Nothing the user changes ever needs approval.
- Held items show as a quiet badge on the tray icon. One click shows the diff, one click approves.
- Notifications fire once per change of state, never every hour.

A design that adds daily prompts is a bug.

## foldersync

### Model

- The control center owns each enrolled folder. The laptop keeps a working copy.
- The laptop starts every sync: hourly while both hosts are online, or from the CLI. The control
  center stays passive. The laptop connects with plain OpenSSH over the tailnet, using a
  dedicated key.
- The `unison` program compares and copies. Its archive is the only record of the last sync. Both
  hosts pin the same unison by using the same nixpkgs revision.
- A file changed on one side only is copied to the other side.
- When a file changed on both sides, the control center's version wins. The laptop's version goes
  to `~/.local/state/foldersync/discarded/<folder>/<timestamp>/` for 30 days. One summary
  notification is sent per sync. Confirmation or a manual merge comes later
  ([#1](https://github.com/AntonC9018/foldersync/issues/1)).
- `enroll` adds a folder: it pushes the folder from the laptop once.
- After a lockdown or a reinstall, re-enroll runs `enroll` from the laptop, and the laptop's copy
  becomes the truth.
- A sync that would delete most of a folder stops and notifies.
- A folder maps to the same path relative to home on both hosts. Remaps are a later improvement.
- A local registry caches which folders exist and where. It stays out of Git and backups.

### Discovery

- The configuration lists the `roots` to scan, on both hosts. Moving it to
  `~/.config/foldersync/`, symlinked by nix-config, is a later improvement.
- A scan stops at the first manifest it finds. A nested manifest is an error.

### Manifest: `.sync.toml` at the folder root

```toml
exclude = ["locks/", "remote-locks/", "*.lock"]   # caches are always excluded

[databases]
sqlite = ["private/**/*.db"]

[[secret]]
paths  = ["auth/microsoft/**"]
plugin = "microsoft"
[secret.config]
# plugin-specific settings

[scan]
allow = []        # files cleared as false positives
# rules = [...]   # extra credential-scan rules

[group]           # Proposed shape, see "Groups"
name    = "schedulelib"
members = ["~/.config/ScheduleLib"]
[group.hooks]
lock = "locks/foldersync.lock"
```

- `exclude`: gitignore-style globs that are never copied or backed up. Caches are excluded by
  default: `__pycache__`, `.venv`, `.mypy_cache`, `.pytest_cache`, `.ruff_cache`, `.hypothesis`,
  `node_modules`, `target`, build outputs and `cache/`. The hosts differ in CPU (x86_64 laptop,
  aarch64 control center), so platform-specific builds must never cross between them.
- One pattern matcher feeds both unison's ignore rules and restic's exclude list, so their
  pattern dialects never drift apart.
- `[[secret]]` rules: see [Secrets in folders](#secrets-in-folders).
  - A secret rule beats `exclude`, so a credential in an excluded file is still listed.
  - When two rules match a file, the rule with the more specific (deeper) fixed prefix wins. A tie
    is a manifest error that names both rules.

### Git

- **A repo with a remote:** only gitignored files sync, never tracked files or `.git`. Code moves
  through git (fetch-guard on the laptop).
  - Unpushed commits or uncommitted tracked changes on either host show as a tray state saying
    the hosts may run different code.
  - The next sync clears that state once the work is pushed. Pushing triggers nothing.
    **Proposed.**
- **A repo without a remote:** `enroll` creates a bare repo on the control center under
  `~/.local/share/foldersync/git/<folder>.git` and sets it as the remote on both hosts. The rules
  for repos with a remote then apply.
- Syncing `.git/hooks` and `.git/config` is a later option. It needs an approval story, because
  hooks and config run code on the laptop.

### Locks and hooks

One of three mechanisms keeps the app and the sync apart:

- **`lock`:** a file the app holds with a *shared* `flock` while it runs. foldersync takes it
  *exclusively* on both hosts for the whole run. On the control center the lock is held through
  unison's server command (`flock -n <lock> unison …`), so it cannot drop halfway through.
  - If either side is busy, foldersync skips the folder until the next hour.
  - An app that starts during a sync waits.
  - After 6 skipped hours in a row, foldersync notifies.
- **`stop` / `start`:** shell commands run on both hosts. If `stop` fails, the folder is skipped.
  On the control center they run under a guard, so `start` still runs if the laptop disconnects.
- **`check-running`** (**Proposed**): a command that exits 0 while the app runs. If it does, the
  folder is skipped. foldersync runs it before and after the sync and warns if the app started in
  between. The race in that gap is documented. It is meant for apps that start rarely.

A folder with `[databases]` must declare one of the three.

### Groups

Folders that belong to one app sync together, for example ScheduleLib's
`~/.local/share/ScheduleLib` and `~/.config/ScheduleLib`.

- **Proposed:** the primary folder's manifest has a `[group]` table with the members and the
  hooks. Member folders keep their own `.sync.toml` only for `exclude` and `[[secret]]`.
- A group syncs in one unison run, under one lock. If any member fails, the whole group is
  reported as failed.

### SQLite

This works with either journal mode and imposes no structure on the app.

1. With the lock or `stop` in effect, foldersync runs `PRAGMA wal_checkpoint(TRUNCATE)` on each
   host. This is a no-op in rollback-journal mode. `x.db` alone now holds the whole database.
2. unison copies `x.db` like any other file. It writes a temporary file and renames it into place.
3. `-journal`, `-wal` and `-shm` are never copied. The receiving side deletes stale ones, so
   SQLite never applies an old write-ahead log to a new file.

The control center's Restic job takes a `VACUUM INTO` copy without the lock and backs that copy
up.

### Credential scan

- Before every sync, each host scans the files it is about to send with `gitleaks dir --redact`.
  Secrets never cross the network to be checked. `enroll` runs a full scan.
- Rules come in layers, merged into one generated gitleaks config through gitleaks' own
  `[extend]`:
  - foldersync's built-in rules: gitleaks defaults, plus keys such as `refresh_token`,
    `access_token`, `password` and `client_secret`, plus names such as `*token*`, `*secret*`,
    `*.pem` and `*.key`;
  - a global file;
  - the folder's `[scan] rules`.

  foldersync's own configuration layering uses the `figment` crate.
- A hit that no `[[secret]]` rule covers blocks that folder's sync and notifies with the file and
  the rule, never the value. A false positive is cleared with `[scan] allow`.
- trufflehog is ruled out, because it verifies hits by sending them to live APIs.

### Incoming review on the laptop

Only content that comes from the control center can be held, and only content that would run on
the laptop or leak its secrets:

- changes to `[hooks]` or `[group.hooks]` in a manifest;
- removing or narrowing a `[[secret]]` rule, adding a `[scan] allow` entry, or adding an
  `exclude` that newly covers a secret path. Otherwise the laptop would send its own secret files
  to the control center. **Proposed.**
- `.envrc`;
- new files with the executable bit set;
- symlinks that point outside the folder.

A held file never blocks the rest of the sync. Held items wait in the tray, and a folder can be
marked "trust" to never hold anything. Plugins come only from `PATH` (Nix), never from a synced
folder. There is no LLM auto-clear for now.

### Secrets in folders

- Secret files are never copied between hosts, are excluded from backups, and feed the credential
  ledger's watch list.
- Each host signs in separately. `foldersync status` lists the secrets each host is missing.
- foldersync does not deliver secrets and does not run sign-ins. Delivery and the setup flow
  belong to the credential tooling below.

### Backups

The control center's Restic job covers enrolled folders, minus `exclude` and `[[secret]]` paths,
with databases staged. The laptop gets its copy through the append-only pull. The backup job
itself is set up outside this repository.

### Agent skill

The repository ships a skill. It explains:

- synced folders, status and resync;
- the secret rules: never copy, print or refresh a secret by hand.

## Credentials

**Proposed** as a whole; the user asked for plugins, and this is their shape.

### One plugin system

The same plugin system covers every account credential:

- **delivered:** values that start on the laptop;
- **host-created:** SSH keys, the tailnet identity, provider logins;
- **folder secrets.**

| Caller | Uses plugins to |
|---|---|
| delivery and re-enroll (setup) | create missing credentials, then deliver them |
| lockdown | revoke everything a host holds |
| credential ledger | learn which files to watch |
| `foldersync status` | report what each host is missing |

### Protocol

A plugin is an executable named `credential-<name>`. It reads one JSON request on stdin and writes
one JSON reply on stdout. The request carries:

- the operation;
- the entry's `config`;
- the host;
- paths to the laptop values the plugin declared it needs.

| Op | Does | Returns |
|---|---|---|
| `describe` | Says what the plugin can do | How it creates (`api`, `guided`, `none`), how it revokes (`api`, `api-or-manual`, `manual`), which laptop values it `needs`, and the manual-steps text |
| `create` | Mints through an API into the laptop store; for guided creation, returns commands for the runner to run interactively, such as `ssh -t <host> <app> auth login --paste-url` | An identifier for later revocation |
| `revoke` | Revokes the credential | `revoked`, `manual` (with steps and a link) or `failed` |
| `check` | Optional validity check | `present`, `missing` or `expired` |

- The plugin decides between API and manual revocation at run time. Lockdown records a `manual`
  result as a pending manual step.
  - *Example:* the Microsoft plugin calls Graph `revokeSignInSessions` only when the laptop holds a
    token with `User.RevokeSessions.All`. That permission needs tenant admin consent. Otherwise it
    returns the "Sign out everywhere" step for mysignins.microsoft.com.
  - The control center's own tokens never get that permission.
- Plugins run only on the laptop. They read the laptop values they declared in `needs`, by name,
  from the laptop's private secret directory. A guided login reaches a host only through the
  `ssh -t` command the runner executes.

### Declaration

There are two places, with one shape (`plugin` plus `config`):

- **the host inventory** in nix-config, for delivered and host-created credentials;
- **`[[secret]]` rules** in `.sync.toml`.

Lockdown revokes the union of both. It finds the folder secrets on a host through the credential
ledger.

### Code

- **This repository:**
  - the protocol;
  - `credctl`, a Rust runner with `create`, `revoke` and `check` over an inventory JSON;
  - the TypeScript SDK;
  - the generic plugins: `microsoft`, `google`, `github`, `openrouter`, `aws`, `tailscale`,
    `codex`, `claude`, and `report`, which lists a value for manual change.
- **Each app's repository:** plugins for that app.
- **nix-config:** packages the plugins onto `PATH`, produces the inventory JSON with `nix eval`,
  and holds setup-specific values.
- **Lockdown:** host isolation plus `credctl revoke`.
- **Setup and re-enroll:** `credctl create` plus delivery. For each `login` secret that
  `foldersync status` reports missing, setup runs the guided `ssh -t` login. This is the single
  setup script per host.

### Ledger watch

The control center records each host-created credential file off-host, so lockdown always has the
current one. `foldersync ledger-watch` feeds that ledger for folder secrets:

- It runs on the control center as a systemd service. It is Linux-only for now.
- It reads the folder list from the registry, never by rescanning the roots.
- It uses inotify on each secret glob's fixed folder, such as `auth/microsoft/`.
- It uploads only when a file's content hash changes, after 10 seconds without further writes.

Why it is cheap:

- inotify costs no CPU while nothing changes, and about 1 KB of kernel memory per watched folder.
- Nothing is polled or rescanned.
- One upload per token refresh is at most about 720 a month per secret.

## Repository layout

The repository is one MIT-licensed Cargo workspace:

- **shared crates:** rules, the diff and review view, and the tray, which is a StatusNotifierItem
  with optional KDE integration;
- **binaries:** `foldersync`, `fetch-guard` and `credctl`;
- **a TypeScript package** with the plugin SDK and the generic plugins;
- **the agent skill.**

fetch-guard moves here from nix-config. Its T3 integration (repositories from T3's database,
reviews as T3 threads) becomes optional, and the repository list comes from configuration by
default.

## Out of scope

- T3's database. Each host keeps its own, and threads move with T3's thread handoff.
- The scheme where the control center refreshes and the laptop gets a non-refreshing copy. It is
  shelved, because each app would have to cooperate.
