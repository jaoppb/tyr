{
  description = "tyr developer environment";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    tools = {
      url = "github:jaoppb/tools/v0.7.0";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, rust-overlay, tools }:
    let
      forDevShellSystems = nixpkgs.lib.genAttrs [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      pkgsFor = system: import nixpkgs {
        inherit system;
        overlays = [ rust-overlay.overlays.default ];
      };
    in
    {
      devShells = forDevShellSystems (system:
        let
          pkgs = pkgsFor system;
          rustToolchain = pkgs.rust-bin.fromRustupToolchainFile ./rust-toolchain.toml;
          arch-lint = pkgs.rustPlatform.buildRustPackage rec {
            pname = "arch-lint-cli";
            version = "0.12.0";
            src = pkgs.fetchCrate {
              inherit pname version;
              hash = "sha256-5td8oj6M8TIhj0Faf5tuMBgOmWOrwFwuij8JTYIrsH0=";
            };
            cargoHash = "sha256-4hdvea/gsIo8iKoUIuFEPZauEkL3u+o6f3vSY8/U6vQ=";
            doCheck = false;
            meta.mainProgram = "arch-lint";
          };
          # The release builds (#40): the musl targets need a musl C compiler for aws-lc-sys, which
          # the nixpkgs binary cache serves natively on both Linux systems. No CMake, Go or zig.
          muslCc = pkgs.pkgsStatic.stdenv.cc;
          muslTriple = "${pkgs.stdenv.hostPlatform.parsed.cpu.name}-unknown-linux-musl";
          muslEnvName = builtins.replaceStrings [ "-" ] [ "_" ] muslTriple;
          muslEnv = nixpkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
            "CC_${muslEnvName}" = "${muslCc}/bin/${muslCc.targetPrefix}cc";
            "CARGO_TARGET_${nixpkgs.lib.toUpper muslEnvName}_LINKER" = "${muslCc}/bin/${muslCc.targetPrefix}cc";
          };
        in
        {
          default = pkgs.mkShell ({
            packages = [
              rustToolchain
              pkgs.cargo-nextest
              pkgs.cargo-deny
              pkgs.just
              pkgs.lefthook
              pkgs.rumdl
              pkgs.gh
              pkgs.jq
              pkgs.actionlint
              pkgs.check-jsonschema
              pkgs.shellcheck
              pkgs.oath-toolkit
              # The tests of the completion scripts (#61) run them in the three shells; the
              # plain `bash` of nixpkgs has no programmable completion.
              pkgs.bashInteractive
              pkgs.zsh
              pkgs.fish
            ] ++ nixpkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
              pkgs.binutils
              # What gpui links on Linux; its build scripts find them through pkg-config.
              pkgs.pkg-config
              pkgs.fontconfig
              pkgs.wayland
              pkgs.libxkbcommon
              pkgs.libxcb
            ] ++ [
              (pkgs.python3.withPackages (ps: [ ps.cryptography ps.argon2-cffi ]))
              arch-lint
              tools.packages.${system}.default
            ];
            TYR_DEVSHELL = "1";
          } // muslEnv // nixpkgs.lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
            # The acceptance scenario (#199) preloads it into tyr-agent to move its wall clock.
            TYR_ACC_FAKETIME_LIB = "${pkgs.libfaketime}/lib/libfaketimeMT.so.1";
            # gpui opens these at run time (`dlopen`), so no link line carries them. `just gui` puts
            # them on the loader path of that one process. The C library comes first: a directory
            # of the host may follow them (`TYR_GUI_HOST_LIBRARY_PATH`), and it must not give the
            # process another C library than the one of its loader.
            TYR_GUI_LIBRARY_PATH = nixpkgs.lib.makeLibraryPath [
              pkgs.stdenv.cc.libc
              pkgs.wayland
              pkgs.libxkbcommon
              pkgs.vulkan-loader
            ];
          });
        });
    };
}
