# The laptop's fetch guard (docs/fetch-guard.md): CLI, T3 MCP reviewer, and native KDE tray.
{ lib, rustPlatform, git }:
rustPlatform.buildRustPackage {
  pname = "fetch-guard";
  version = "0.1.0";

  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./Cargo.toml
      ./Cargo.lock
      ./src
      ./tests/scenario.rs
    ];
  };

  cargoLock.lockFile = ./Cargo.lock;

  nativeCheckInputs = [ git ];

  meta = {
    description = "Fetch project repositories and merge only low-risk or reviewed commits";
    mainProgram = "fetch-guard";
    platforms = lib.platforms.linux;
  };
}
