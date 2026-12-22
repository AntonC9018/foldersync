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
          ./docs/design.md
          ./crates/review-rules
          ./crates/review-view
          ./crates/foldersync
          ./crates/tray
          ./crates/fetch-guard/Cargo.toml
          ./crates/fetch-guard/src
          ./crates/fetch-guard/review-git.sh
          ./crates/fetch-guard/tests/scenario.rs
          ./crates/fetch-guard/tests/review_git.rs
        ];
      };

      mkFoldersync = pkgs:
        pkgs.rustPlatform.buildRustPackage {
          pname = "foldersync";
          version = workspaceVersion;
          src = workspaceSrc pkgs;
          cargoLock.lockFile = ./Cargo.lock;
          cargoBuildFlags = [ "-p" "foldersync" ];
          cargoTestFlags = [ "-p" "foldersync" ];
          nativeBuildInputs = [ pkgs.makeWrapper ];
          nativeCheckInputs = [ pkgs.git pkgs.sqlite pkgs.unison pkgs.util-linux ];
          postInstall = ''
            wrapProgram "$out/bin/foldersync" \
              --suffix PATH : "${pkgs.lib.makeBinPath [ pkgs.git pkgs.openssh pkgs.sqlite pkgs.unison pkgs.util-linux ]}"
            install -Dm644 crates/foldersync/systemd/foldersync.service \
              "$out/share/systemd/user/foldersync.service"
            substituteInPlace "$out/share/systemd/user/foldersync.service" \
              --replace-fail "ExecStart=foldersync" "ExecStart=$out/bin/foldersync"
            install -Dm644 crates/foldersync/systemd/foldersync.timer \
              "$out/share/systemd/user/foldersync.timer"
          '';
          meta = {
            description = "Sync stateful folders between a trusted laptop and an untrusted control center";
            license = pkgs.lib.licenses.mit;
            mainProgram = "foldersync";
            platforms = pkgs.lib.platforms.linux;
          };
        };

      mkSharedTray = pkgs: { withKde ? false, foldersyncPkg, fetchGuardPkg }:
        pkgs.rustPlatform.buildRustPackage {
          pname = if withKde then "foldersync-tray-kde" else "foldersync-tray";
          version = workspaceVersion;
          src = workspaceSrc pkgs;
          cargoLock.lockFile = ./Cargo.lock;
          cargoBuildFlags = [ "-p" "foldersync-tray" ];
          cargoTestFlags = [ "-p" "foldersync-tray" ];
          buildFeatures = pkgs.lib.optionals withKde [ "foldersync-tray/kde" ];
          nativeBuildInputs = [ pkgs.makeWrapper ];
          postInstall = ''
            wrapProgram "$out/bin/foldersync-tray" \
              --suffix PATH : "${pkgs.lib.makeBinPath [ foldersyncPkg fetchGuardPkg pkgs.systemd pkgs.xdg-utils ]}"
          '';
          meta = {
            description = "Shared StatusNotifierItem tray for fetch-guard, foldersync, and lockdown";
            license = pkgs.lib.licenses.mit;
            mainProgram = "foldersync-tray";
            platforms = pkgs.lib.platforms.linux;
          };
        };

      mkFetchGuard = pkgs: { withT3 ? false }:
        pkgs.rustPlatform.buildRustPackage {
          pname = if withT3 then "fetch-guard-t3" else "fetch-guard";
          version = workspaceVersion;
          src = workspaceSrc pkgs;
          cargoLock.lockFile = ./Cargo.lock;
          cargoBuildFlags = [ "-p" "fetch-guard" ];
          cargoTestFlags = [ "-p" "review-rules" "-p" "review-view" "-p" "fetch-guard" ];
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
          foldersync = mkFoldersync pkgs;
          fetch-guard = mkFetchGuard pkgs { withT3 = false; };
          fetch-guard-t3 = mkFetchGuard pkgs { withT3 = true; };
          foldersync-tray = mkSharedTray pkgs {
            withKde = false;
            foldersyncPkg = foldersync;
            fetchGuardPkg = fetch-guard;
          };
          foldersync-tray-kde = mkSharedTray pkgs {
            withKde = true;
            foldersyncPkg = foldersync;
            fetchGuardPkg = fetch-guard;
          };
          fetch-guard-review-git = mkReviewGit pkgs;
        in
        {
          inherit
            foldersync
            foldersync-tray
            foldersync-tray-kde
            fetch-guard
            fetch-guard-t3
            fetch-guard-review-git;
          default = foldersync;
        });

      checks = forEachSystem (pkgs:
        let
          foldersync = mkFoldersync pkgs;
          fetch-guard = mkFetchGuard pkgs { withT3 = false; };
          fetch-guard-t3 = mkFetchGuard pkgs { withT3 = true; };
          foldersync-tray = mkSharedTray pkgs {
            withKde = false;
            foldersyncPkg = foldersync;
            fetchGuardPkg = fetch-guard;
          };
          foldersync-tray-kde = mkSharedTray pkgs {
            withKde = true;
            foldersyncPkg = foldersync;
            fetchGuardPkg = fetch-guard;
          };
        in
        {
          inherit
            foldersync
            foldersync-tray
            foldersync-tray-kde
            fetch-guard
            fetch-guard-t3;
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
          packages = [ pkgs.rustc pkgs.cargo pkgs.rustfmt pkgs.clippy pkgs.git pkgs.unison ];
        };
      });
    };
}
