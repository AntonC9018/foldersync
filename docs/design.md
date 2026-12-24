# Design

This is the design settled in
[aws-infra#26](https://github.com/AntonC9018/aws-infra/issues/26) on 2026-11-30.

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
name   = "microsoft"
paths  = ["auth/microsoft/**"]
plugin = "microsoft"
[secret.config]
# plugin-specific settings

[scan]
allow = []        # files cleared as false positives
# rules = [...]   # extra credential-scan rules

[group]           # see "Groups"
name    = "schedulelib"
members = ["~/.config/ScheduleLib"]
[group.hooks]
lock = "locks/foldersync.lock"
```

- `name` (optional): the preferred folder ID (otherwise taken from `[group].name` or the directory
  basename). If two folders end up with the same ID, discovery and acceptance fall back to a
  path-derived ID instead. The final accepted folder ID prefixes `<folder>/<name>` credential IDs,
  so it can differ from `name` on a collision.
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
  - The laptop's ignore rules decide. The control center's index can only take files out, so an
    edited `.gitignore` there cannot make sync overwrite code.
  - `enroll` clones the repo on the control center when it is missing there, and gives an existing
    one the same `origin` if it has none. It refuses a different `origin`, and a remote with a
    password in its URL. A user name in the URL is left out, as it may be a token.
  - Unpushed commits or uncommitted tracked changes on either host show as a tray state saying
    the hosts may run different code. Only the checked-out branch counts: unpushed work on other
    branches is not reported.
  - The next sync clears that state once the work is pushed. Pushing triggers nothing.
- **A repo without a remote:** `enroll` creates a bare repo on the control center under
  `~/.local/share/foldersync/git/<folder>.git` and sets it as the remote on both hosts. The rules
  for repos with a remote then apply.
  - It refuses to push if any commit holds a `[[secret]]` file, or if a leftover bare repo there
    holds commits the laptop lacks.
- **Repos inside a folder** follow the same rules, each with its own ignore rules. `enroll` does not
  clone them. A repo on only one host does not sync, and shows as unpushed work.
- **A folder inside a repo**, not at its root, gets none of this: all its files sync, tracked ones
  included.
- Untracking an ignored file (`git rm --cached`) makes it sync again. If the control center no
  longer has it, for example because pulling that commit deleted it there, the next sync deletes
  the laptop's copy. No backup is kept, as it is a deletion and not a conflict.
- A file named `*`, which Unison would read as a wildcard, does not sync. Neither does a path that
  is a file on one host, or in git, and a directory on the other. Both show with the unpushed
  work.
- Untracked files that are not ignored stay where they are, since they may be code to commit.
- One sync can name at most 2,000 ignored paths, because Unison slows down with each one. An
  ignored directory counts once.
- Syncing `.git/hooks` and `.git/config` is a later option. It needs an approval story, because
  hooks and config run code on the laptop.

### Locks and hooks

One of three mechanisms keeps the app and the sync apart:

- **`lock`:** a file the app holds with a *shared* `flock` while it runs. foldersync takes it
  *exclusively* on both hosts for the whole run. On the control center the lock is held through
  unison's server command (`flock -n <lock> unison …`), so it cannot drop halfway through.
  - The lock is a path inside the folder. It never syncs, and foldersync creates it if it is
    missing.
  - If either side is busy, foldersync skips the folder until the next hour.
  - An app that starts during a sync waits.
  - After 6 skipped hours in a row, foldersync notifies.
- **`stop` / `start`:** shell commands run on both hosts. If `stop` fails, the sync fails, and
  `start` runs anyway, as the app may have been stopped halfway.
  - They run under a guard on each host that lasts until Unison has exited there. `start` still
    runs, and never too early, if foldersync dies or the laptop disconnects. The control center's
    sshd needs `ClientAliveInterval`, or it takes hours to notice a lost laptop.
  - A failed `start` fails the sync, which names the folder and the host. If the laptop is gone by
    then, the control center only logs it to its journal.
- **`check-running`:** a command that exits 0 while the app runs. If it does, the folder is
  skipped. If the command cannot run or is killed (status 126 or higher), the sync fails. Any other
  status means that the app is not running. foldersync runs it before and after the sync and warns
  if the app started in between. The race in that gap is documented. It is meant for apps that
  start rarely.

Each guard also holds `~/.local/state/foldersync/.app-<folder>.lock` on its host until `start` has
finished. A second sync of the folder that comes too early is skipped as busy, so it cannot start or
stop the app under the first one. The laptop's file is in its configured state directory.

Hooks run with `sh` in the home directory, not in the folder. The control center can put files
into the folder, and many commands pick up files from where they run, such as a compose file. A
hook that names a file in the folder still trusts the control center with what that file says.

A hook's text never shows in a command line, so `check-running = "pgrep -f app"` does not find
itself. It would find the folder's path in `foldersync enroll <folder>`. A folder with
`[databases]` must declare one of the three.

### Groups

Folders that belong to one app sync together, for example ScheduleLib's
`~/.local/share/ScheduleLib` and `~/.config/ScheduleLib`.

- The primary folder's manifest has a `[group]` table with the members and the
  hooks. Member folders keep their own `.sync.toml` only for `exclude` and `[[secret]]`.
- A group syncs in one unison run, under one lock. If any member fails, the whole group is
  reported as failed.

### SQLite

This works with either journal mode and imposes no structure on the app.

1. With the lock or `stop` in effect, foldersync runs `PRAGMA wal_checkpoint(TRUNCATE)` on each
   host, using the `sqlite3` command. This is a no-op in rollback-journal mode. `x.db` alone now
   holds the whole database.
   - A database that is open in WAL mode, or in the middle of a transaction, skips the folder. This
     is checked again right before Unison replaces anything. An app that has a rollback-journal
     database open without using it goes unnoticed.
   - One that fails `PRAGMA quick_check` fails the sync, so that the damage does not spread. A
     database whose schema needs the app's own functions or collations cannot be checked, and syncs
     unchecked.
2. unison copies `x.db` like any other file. It writes a temporary file and renames it into place.
3. `-journal`, `-wal` and `-shm` are never copied. Before the copy, each side deletes the ones
   whose database is missing, so SQLite never applies an old write-ahead log to a new file.
4. After the copy, and before `start`, each side looks for a log beside every database that was
   replaced. One there comes from an app that had the old database open, and would damage the new
   one. It goes to `discarded/` in foldersync's state directory on that host.
   - The sync fails, and the folder stays blocked until the user has checked the database and runs
     `foldersync sync --databases-checked`, or re-enrolls it.
   - An app that starts right after its database was replaced looks the same, so its last changes
     may have to be recovered from that log.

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
  to the control center.
- `.envrc`;
- new files with the executable bit set;
- symlinks that point outside the folder.

A held file never blocks the rest of the sync. Held items wait in the tray, and a folder can be
marked "trust" to never hold anything. Plugins come only from `PATH` (Nix), never from a synced
folder. There is no LLM auto-clear for now.

### Secrets in folders

- Secret files are never copied between hosts and are excluded from backups.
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
- held items and the tray;
- the secret rules: never copy, print or refresh a secret by hand;
- adding a `[[secret]]` rule instead of working around the credential scan;
- when a new credential is needed: propose the inventory entry and ask the user to run
  `credctl create <host> <id>` on the laptop;
- browser sign-ins use only the control center's own Google and Microsoft accounts.

## Credentials

### One plugin system

The same plugin system covers every account credential the control center holds:

- **delivered:** values the laptop makes and copies over, such as API keys, tokens, and Codex and
  Claude logins run on the laptop;
- **host identities:** SSH keys and the tailnet identity;
- **folder secrets:** logins an app makes on the host, such as ScheduleLib's Microsoft sign-in.

| Caller | Uses plugins to |
|---|---|
| setup and re-enroll | create missing credentials on the laptop, then deliver them |
| lockdown | revoke everything a host holds |
| the agent skill | tell an agent which `credctl create` command to suggest |

`foldersync status` needs no plugin: a credential is missing on a host when its delivered file or
its `[[secret]]` path is absent there.

### Rules

- **The control center can't create credentials.** No credential it holds may mint others, because
  revoking a parent does not revoke what it created: SSH keys, deploy keys, access keys and auth
  keys all outlive the token that made them. Each plugin's `create` asks for the narrowest scopes.
- **Its own identity where possible:** an IAM user, a Tailscale tag, keys named `<host>/<id>`, and
  a separate OAuth client ID for apps the user owns, such as ScheduleLib. Revoking it then leaves
  the laptop signed in.
- **No host files at lockdown.** Each plugin revokes either a value the laptop holds or everything
  an identity or account holds. Nothing is read back from the host, so there is no credential
  ledger.
- **New credentials come from the laptop.** When an agent on the control center needs one, the
  skill tells it to propose the inventory entry and ask the user to run
  `credctl create <host> <id>` on the laptop. Browser sign-ins are the one exception; see
  [Browser sign-ins](#browser-sign-ins).

### How each provider is revoked

| Plugin | Lockdown | Setup |
|---|---|---|
| `aws` | Attach `AWSDenyAll` to the host's IAM user, then delete its access keys. The deny policy also ends STS sessions, which deleting keys does not | API |
| `tailscale` | Delete devices and auth keys carrying the host's tag | API |
| `openrouter` | List keys with the management key, delete those named `<host>/…` | API |
| `github` | Revoke the delivered fine-grained token by value; delete SSH keys named `<host>/…`; delete the Coder GitHub App installation with an App JWT | Token made by hand from a template (below) |
| `codex` | Revoke the refresh token the laptop kept from login. This ends the whole session even after the host has rotated it, and the access token stops working at once | `codex login --device-auth` on the laptop into a temporary home; deliver `auth.json` |
| `claude` | Revoke the token by value; it stops working at once | `claude setup-token` on the laptop; deliver the token |
| `microsoft` | Account-wide: Graph `revokeSignInSessions` when the laptop holds a token with `User.RevokeSessions.All` (needs tenant admin consent), otherwise the "Sign out everywhere" step at mysignins.microsoft.com. The laptop signs in again afterwards | The app's paste-URL login through `ssh -t` |
| `google` | Revoking any token revokes the whole grant for that user and client. With a client ID used only by the host, remove that app's access; otherwise revoke with the laptop's own token and sign in again | The app's login |
| `report` | A manual step that names a value to change, such as a registry password | none |

The Codex and Claude rows were tested on 2026-11-30 with throwaway logins. The laptop never
refreshes the Codex copy it keeps, since refreshing would rotate the host's session.

The control center's GitHub token is fine-grained, with no expiry:

- all repositories the user owns, which covers repositories created later;
- read and write on Contents, Pull requests and Issues; write on Repository creation, which also
  allows forks; read on Metadata;
- nothing else: no Administration (deploy keys, collaborators, rulesets, deleting repositories), no
  Workflows, Secrets or Webhooks, no account permissions (SSH and GPG keys).

### Protocol

A plugin is an executable named `credential-<name>`. It reads one JSON request on stdin and writes
results as JSON Lines on stdout, one line per item as each finishes. Every request and every
`describe` reply carries an integer `protocol` version, and `credctl` refuses a mismatch.

The request carries:

- the operation and the host;
- `items`: each with its ID, its own `config` and, for `revoke`, its handle;
- `needs`: a map from each laptop value the plugin declared to that value's file.

| Op | Does | Returns |
|---|---|---|
| `describe` | Says what the plugin can do | How it creates (`api`, `guided`, `none`); how it revokes (`api`, `api-or-manual`, `manual`); whether it covers a whole identity or account; its `needs`; its endpoint hosts; manual-steps text |
| `create` | Makes the credential on the laptop: through an API, or by running a guided login such as a device login in a temporary home | The value to deliver and the handle to keep |
| `revoke` | Revokes every item of this plugin for one host in one call, batching provider requests | Per item: `revoked`, `manual` (steps and a link) or `failed` (a reason) |
| `check` | Optional validity check through the provider's API | `valid`, `invalid` or `unknown` |

- `credctl` writes delivered values and handles atomically with mode 0600 into the laptop's
  private secret directory. Plugins never learn the directory layout.
- A missing `needs` value stops `credctl` before the plugin runs, naming the value.
- `revoke` is idempotent: revoking something already revoked returns `revoked`.
- Presence on a host comes from `foldersync status`, not from `check`.

### Lockdown

- Lockdown isolates the host first, then runs every plugin's `revoke` in parallel.
- Each call times out after 60 seconds plus 1 second per item, at most 10 minutes. `credctl`
  records each result line as it arrives. Items without one become `failed: timeout`, and
  `credctl revoke --retry` runs them again.
- Every `manual` or `failed` item becomes a pending row in `status.json`. The tray shows the rows
  with a "Done" button, and `credctl pending` lists them. Lockdown counts as finished only when
  every row is revoked or confirmed. Both `credctl` and the tray take an exclusive `flock` on the
  sibling `status.json.lock` before reading, modifying, and atomically rewriting `status.json`.

### Browser sign-ins

The control center's browser may sign in to other sites with "Sign in with Google" or "Sign in
with Microsoft", started from anywhere, the phone included. Nothing records these logins, and the
laptop can't revoke them reliably:

- Removing a provider grant doesn't end the site's own session.
- No provider offers a normal user an API that signs out one device.
- Only sites in Google's Cross-Account Protection end their sessions on Google's signal.

So browser sign-ins are best effort, and some leaks are accepted:

- The browser signs in only with a Google account and a Microsoft personal account used for
  nothing else. Lockdown then signs them out everywhere without touching the laptop's accounts.
- Work or school accounts stay off the control center. One used there anyway is signed out
  everywhere at lockdown, the laptop included.
- The control center is never a 2-Step Verification device and never stores passwords.
- `report` entries in the inventory make these lockdown steps:
  - change the separate accounts' passwords and sign out their sessions;
  - remove added recovery methods, second factors and mail forwarding;
  - sign out all sessions on each site that matters;
  - remove the grants last: the linked apps list is the inventory of sites to visit, and removing
    a grant sends Google's final signal.

Research:
[aws-infra docs/browser-signin-revocation.md](https://github.com/AntonC9018/aws-infra/blob/master/docs/browser-signin-revocation.md).

### Plugin rules

These hold for every plugin. The Rust SDK enforces what it can.

- Endpoints and client IDs are compiled in. `describe` lists the endpoint hosts, and the SDK's HTTP
  client refuses any other.
- Account-wide actions target only accounts configured on the laptop.
- No shell. Tokens never appear in results or logs.
- A plugin sees only its own `needs` values, since each runs in its own process.

### Declaration

There are two places, with one shape (`plugin` plus `config`):

- **The host inventory in nix-config**, for delivered credentials and host identities:
  `credentials.hosts.<host>.<id> = { plugin; config; deliver ? { path; mode; owner; }; }`.
  The attribute name is the ID. An entry with `deliver` is copied to the host. The `needs` names
  map to laptop files in `credentials.laptopValues.<name>`. `nix eval --json` produces the
  inventory that `credctl` reads.
- **`[[secret]]` rules in `.sync.toml`**, for folder secrets. Each rule has a `name`; its full ID
  is `<folder>/<name>`. `credctl create` gets the rules from `foldersync secrets --json` on the
  laptop, which reads only manifests the laptop has accepted. When it runs a rule's login, it
  records the rule's `plugin` and `config` in the laptop's private secret directory.

Lockdown revokes the inventory entries and the recorded folder secrets, grouped by plugin. It never
reads the current `.sync.toml`, so a control center that edits or removes a rule can't redirect or
hide a revocation.

### Code

- **This repository:**
  - the protocol;
  - `credctl`, the Rust runner, with `create`, `revoke`, `check` and `pending`;
  - the plugin SDK crate;
  - the generic plugins as one Rust binary, with a `credential-<name>` link for each.
- **Each app's repository:** its plugin, in any language, as the flake output
  `packages.<system>.credential-plugin`.
- **nix-config:** puts the plugins on `PATH`, holds the inventory and the setup-specific values.
- **Lockdown:** host isolation plus `credctl revoke`.
- **Setup and re-enroll:** `credctl create <host>` makes every missing credential and delivers it.
  For each folder secret that `foldersync status` reports missing, it runs the app's login
  through `ssh -t`. This is the single setup script per host.

## Repository layout

The repository is one MIT-licensed Cargo workspace:

- **shared crates:** rules, the diff and review view, and the tray, which is a StatusNotifierItem
  with optional KDE integration;
- **binaries:** `foldersync`, `fetch-guard` and `credctl`;
- **the credential plugin SDK crate** and the generic plugins binary;
- **the agent skill.**

fetch-guard moves here from nix-config. Its T3 integration (repositories from T3's database,
reviews as T3 threads) becomes optional, and the repository list comes from configuration by
default.

## Out of scope

- T3's database. Each host keeps its own, and threads move with T3's thread handoff.
- The scheme where the control center refreshes and the laptop gets a non-refreshing copy. It is
  shelved, because each app would have to cooperate.
