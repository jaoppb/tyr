{
  description = "tyr developer environment";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    tools = {
      url = "github:jaoppb/tools/v0.5.0";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, rust-overlay, tools }:
    let
      forDevShellSystems = nixpkgs.lib.genAttrs [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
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
        in
        {
          default = pkgs.mkShell {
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
              (pkgs.python3.withPackages (ps: [ ps.cryptography ps.argon2-cffi ]))
              arch-lint
              tools.packages.${system}.default
            ];
            TYR_DEVSHELL = "1";
          };
        });
    };
}
