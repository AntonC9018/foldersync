# foldersync

This repository currently contains `fetch-guard`, a Linux tool that fetches project repositories
and merges only low-risk or reviewed commits. It is intended to grow into tools for syncing
stateful folders and safely handling code and credentials between a trusted laptop and a potentially
compromised server. The broader system design is in [docs/design.md](docs/design.md).

## Develop

Enter the Rust development shell with `nix develop`, then run:

```sh
cargo run -p fetch-guard -- --help
cargo test --workspace
```

The flake provides `packages.<system>.fetch-guard` and `packages.<system>.fetch-guard-t3`.
The latter enables the optional `t3` feature; configurations using `t3StateDb` or
`fetch-guard t3-review` need that build. The default config path is
`$XDG_CONFIG_HOME/fetch-guard/config.json`, falling back to
`$HOME/.config/fetch-guard/config.json`. `reviewer.timeoutMinutes` defaults to 30 and accepts values
from 1 to 1440; keep any timeout passed to the reviewer at or below this limit.

License: MIT.
