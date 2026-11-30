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

Status: design only. See [docs/design.md](docs/design.md) and the issues.

License: MIT.
