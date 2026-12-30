{
  description = "ZenPeek (zpeek): see what is inside a data file before you write the query";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in {
      packages = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in {
          default = pkgs.rustPlatform.buildRustPackage {
            pname = "zenpeek";
            version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).package.version;
            src = pkgs.lib.cleanSource ./.;
            cargoLock.lockFile = ./Cargo.lock;
            doCheck = false; # the test suite needs duckdb, sqlite3, and python3 with pyarrow
            meta = with pkgs.lib; {
              description = "Fast schema, stats, samples, and hazard checks for Parquet, SQLite, DuckDB, Arrow, CSV, and JSONL files";
              homepage = "https://github.com/PedroACFerreira/ZenPeek";
              license = with licenses; [ mit unlicense ];
              mainProgram = "zpeek";
            };
          };
        });
    };
}
