{
  description = "Tools for working safely across a trusted laptop and an untrusted server";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forEachSystem = f: nixpkgs.lib.genAttrs systems
        (system: f nixpkgs.legacyPackages.${system});

      workspaceVersion = (nixpkgs.lib.importTOML ./Cargo.toml).workspace.package.version;

      workspaceSrc = pkgs: pkgs.lib.fileset.toSource {
        root = ./.;
        fileset = pkgs.lib.fileset.unions [
          ./Cargo.toml
          ./Cargo.lock
          ./rustfmt.toml
          ./crates/review-rules
          ./crates/review-view
          ./crates/fetch-guard/Cargo.toml
          ./crates/fetch-guard/src
          ./crates/fetch-guard/review-git.sh
          ./crates/fetch-guard/tests/scenario.rs
          ./crates/fetch-guard/tests/review_git.rs
        ];
      };

      mkFetchGuard = pkgs: { withT3 ? false }:
        pkgs.rustPlatform.buildRustPackage {
          pname = if withT3 then "fetch-guard-t3" else "fetch-guard";
          version = workspaceVersion;
          src = workspaceSrc pkgs;
          cargoLock.lockFile = ./Cargo.lock;
          cargoBuildFlags = [ "-p" "fetch-guard" ];
          cargoTestFlags = [ "--workspace" ];
          buildFeatures = pkgs.lib.optionals withT3 [ "fetch-guard/t3" ];
          nativeCheckInputs = [ pkgs.git ];
          meta = {
            description = "Fetch project repositories and merge only low-risk or reviewed commits";
            license = pkgs.lib.licenses.mit;
            mainProgram = "fetch-guard";
            platforms = pkgs.lib.platforms.linux;
          };
        };

      mkReviewGit = pkgs: pkgs.writeShellApplication {
        name = "fetch-guard-review-git";
        runtimeInputs = [ pkgs.git pkgs.coreutils ];
        text = builtins.readFile ./crates/fetch-guard/review-git.sh;
      };
    in
    {
      packages = forEachSystem (pkgs:
        let
          fetch-guard = mkFetchGuard pkgs { withT3 = false; };
          fetch-guard-t3 = mkFetchGuard pkgs { withT3 = true; };
          fetch-guard-review-git = mkReviewGit pkgs;
        in
        {
          inherit fetch-guard fetch-guard-t3 fetch-guard-review-git;
          default = fetch-guard;
        });

      checks = forEachSystem (pkgs:
        let
          fetch-guard = mkFetchGuard pkgs { withT3 = false; };
          fetch-guard-t3 = mkFetchGuard pkgs { withT3 = true; };
        in
        {
          inherit fetch-guard fetch-guard-t3;
          # writeShellApplication runs shellcheck on the wrapper while building it.
          fetch-guard-review-git = mkReviewGit pkgs;
          workspace-lint = fetch-guard-t3.overrideAttrs (old: {
            pname = "foldersync-workspace-lint";
            nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ [ pkgs.clippy pkgs.rustfmt ];
            buildPhase = ''
              runHook preBuild
              cargo fmt --check
              cargo clippy --offline --workspace --all-targets -- -D warnings
              cargo clippy --offline --workspace --all-targets --all-features -- -D warnings
              runHook postBuild
            '';
            doCheck = false;
            installPhase = ''
              touch "$out"
            '';
          });
        });

      devShells = forEachSystem (pkgs: {
        default = pkgs.mkShell {
          packages = [ pkgs.rustc pkgs.cargo pkgs.rustfmt pkgs.clippy pkgs.git ];
        };
      });
    };
}
