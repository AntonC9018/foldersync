# foldersync

Tools that let a trusted laptop work with a second host, an always-on server, without trusting
the content or credentials that come from it.

- **foldersync:** syncs stateful folders (app data, databases, run outputs) between the two hosts.
  - The server owns each folder, and the laptop keeps a working copy.
  - Secrets never cross between the hosts.
  - Anything that would run on the laptop is held for review.
- **fetch-guard:** reviews incoming git commits before the laptop merges them.
- **credctl and credential plugins:** create, check and revoke account credentials through
  plugins that speak JSON on stdin and stdout.
- **The tray:** one desktop indicator for everything waiting on you.

## Workspace layout

- `crates/review-rules`: shared path and file-mode rules for flagging incoming changes.
- `crates/review-view`: shared text sanitization, terminal paging, and `.diff` review file helpers.
- `crates/foldersync`: `foldersync` core CLI — `.sync.toml` manifest parsing and validation,
  unified glob matcher emitting Unison ignores and Restic excludes, discovery and local cache
  registry, OpenSSH + Unison sync, conflict preservation (`discarded/`), mass-deletion guard,
  `enroll` / `--re-enroll`, `secrets --json`, `status`, and hourly systemd user units.
- `crates/tray`: `foldersync-tray` shared StatusNotifierItem indicator combining `fetch-guard`,
  `foldersync`, and lockdown's `status.json` pending rows with one-click diff/approve/"Done"
  actions and state-change-only notifications. Pass `--features kde` (flake package
  `foldersync-tray-kde`) for optional KDE Plasma integration (`konsole`, `kioclient`, systemd
  transient editor/terminal scopes, rich notification markup).
- `crates/fetch-guard`: `fetch-guard` CLI and standalone tray. Reads repositories from
  configuration by default (`$XDG_CONFIG_HOME/fetch-guard/config.json` or `--config`). Pass
  `--features t3` to enable optional T3 project discovery and `t3-review`.

## fetch-guard configuration notes

- A build without the `t3` feature refuses a configuration that sets `t3StateDb`.
  A `reviewer.command` that runs `fetch-guard t3-review` also needs that feature.
  The flake builds it as `packages.<system>.fetch-guard-t3`; `fetch-guard` is the build without it.
- `reviewer.timeoutMinutes` (default 30, at most 1440) is the limit fetch-guard enforces on a
  review: it kills the reviewer and records a failure.
  Keep any timeout inside `reviewer.command`, such as `t3-review --timeout-minutes`, no higher.

See [docs/design.md](docs/design.md) and the issues for the full design and remaining components.

License: MIT.
