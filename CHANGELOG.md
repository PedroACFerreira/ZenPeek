# Changelog

All notable changes to [ZenPeek](https://github.com/PedroACFerreira/ZenPeek) (`zpeek`) are documented in this file.

## v0.1.1

### Performance & Bounded `< 12 MiB` Memory

- **SIMD & parallel `--full` engine:** AVX-512BW + `PCLMULQDQ` carryless-multiply CSV quote-parity scanner (`3.43 GiB/s` single-core), 6-worker speculative `pread` striping (`240 ms` on `512 MiB` CSV in `< 5 MiB` RSS), zero-allocation raw-byte JSONL column cursor, and load/cgroup-aware worker throttling.
- **Zstandard & gzip streaming:** `O(1)` skippable-frame seeking, `< 12 MiB` Peak RSS window clamping (`2.5 MiB` streaming prefix with zero false boundary hazards and scaled row estimates across both default and `--full`), and `128 KiB` block-floor thread-local decoder reuse for Zstd-compressed Arrow IPC and Parquet pages.

### Format Boundary, Cross-OS, & Lifecycle Hardening

- **Strict format boundary (`exit 3`):** Consistent refusal of PDFs, Office files, archives, executables, media, prose `.txt`, and source/config/markup files (including `.env`, `.env.*`, and `.env.gz`) on disk, inside `.gz`/`.zst` wrappers, on `stdin`, and in the interactive web format checker.
- **Cross-OS & dotfile safety:** Static Windows MSVC CRT (`+crt-static`), WOW64 native ARM64/x64 detection, locked `.exe` atomic swap, `\\?\` verbatim path handling, BSD/Illumos/Android/WASI compatibility, Nix `/nix/store` and GNU Stow symlink preservation across `~/.config/zpeek` and 9 agent skill directories (including `~/.agents`), and bounded `250 ms` opt-in local telemetry locking.

## v0.1.0

First public release.

### Formats

- **Parquet:** schema, row counts, column statistics, and three sample rows from the footer and first page. Partitioned folders are rolled up, and shards with different columns are flagged.
- **SQLite:** tables, columns, row counts, and samples from B-tree pages, including committed changes in a live `-wal` file. No locks and no side files.
- **Arrow IPC, Feather v2, and Arrow streams:** schema, row counts, and samples from uncompressed and `LZ4_FRAME` / `ZSTD` compressed batches, including `Utf8View`, `DictionaryBatch` (`isDelta` and replacements), and `Decimal256`.
- **DuckDB:** header details, plus tables and columns when the `duckdb` command is available.
- **CSV, TSV, PSV, and JSONL:** type inference, ranges, null rates, and samples, including `.gz` and `.zst` files. `--full` reads every row and adds approximate distinct counts.
- **Out of scope by design:** PDFs and Office documents are refused, and log files are pointed to `zlog`.

### Commands

- Text, `--llm`, and `--json` output, with `--columns`, `--table`, and `--sample` filters.
- `zpeek diff` compares schemas, null rates, and hazards between two datasets.
- `--hazards-only` exits with code `4` on error-severity hazards.
- `--doctor`, `--verify`, `--bench`, `--stats`, `--audit-agents [--fix]`, `--unwire-agents`, `--update [--check] [--force]`, `--auto-update [on | off | status]`, and `--uninstall [--purge]`.

### Packaging

- Prebuilt archives for all 8 targets: static `musl` and `gnu` builds for Linux (`x86_64` and `aarch64`), macOS 11+ (`arm64` and `x86_64`), and Windows 10 / Windows Server 2016+ (`x86_64` and `ARM64`).
- SHA-256-verified GitHub Releases self-update (`zpeek --update`) and opt-out 24h background auto-update (`zpeek --auto-update off`, `ZPEEK_NO_AUTO_UPDATE=1`, `ZPEEK_OFFLINE=1`).
- Install scripts for Unix shells and PowerShell with SHA-256 checks, a Homebrew formula, and a Nix flake.
