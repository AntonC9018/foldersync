# foldersync

Tools for syncing stateful folders and safely handling code and credentials between a trusted
laptop and a potentially compromised server. The full design is in
[docs/design.md](docs/design.md).

This workspace currently provides:

- `foldersync`: syncs stateful folders over OpenSSH and Unison (only gitignored files inside git
  repositories), validates `.sync.toml` manifests,
  emits unified Unison ignores and Restic excludes, preserves losing laptop conflict copies in
  `discarded/`, guards against mass deletions, exports accepted `[[secret]]` rules via
  `foldersync secrets --json`, and ships hourly systemd user units.
- `foldersync-tray`: shared StatusNotifierItem indicator for `fetch-guard`, `foldersync`, and
  lockdown's `status.json` pending rows.
- `fetch-guard`: fetches project repositories and merges only low-risk or reviewed commits.

Two limits of syncing git repositories:

- Only a repository inside the synced folder, or at its root, is protected. If the synced folder is
  a subdirectory of a repository, every file in it syncs, tracked ones included.
- Untracking an ignored file (`git rm --cached`) makes it sync again. If the control center no
  longer has it, for example because pulling that commit deleted it there, the next sync deletes
  the laptop's copy, without a backup in `discarded/`.

## Develop

Enter the Rust development shell with `nix develop`, then run:

```sh
cargo run -p foldersync -- --help
cargo run -p foldersync-tray -- --help
cargo run -p fetch-guard -- --help
cargo test --workspace
```

The flake provides `foldersync`, `foldersync-tray`, `foldersync-tray-kde` (optional KDE Plasma
integration via `--features kde`), `fetch-guard`, `fetch-guard-t3` (optional `t3` feature for
`t3StateDb` and `fetch-guard t3-review`), and `fetch-guard-review-git`.

For `fetch-guard`, the default config path is `$XDG_CONFIG_HOME/fetch-guard/config.json`, falling
back to `$HOME/.config/fetch-guard/config.json`. `reviewer.timeoutMinutes` defaults to 30 and
accepts values from 1 to 1440; keep any timeout passed to the reviewer at or below this limit.

License: MIT.
