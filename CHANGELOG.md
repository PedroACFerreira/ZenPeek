# Changelog

All notable changes to [ZenPeek](https://github.com/PedroACFerreira/ZenPeek) (`zpeek`) are documented in this file.

## v0.1.0

First public release.

### Formats

- **Parquet:** schema, row counts, column statistics, and three sample rows from the footer and first page. Partitioned folders are rolled up, and shards with different columns are flagged.
- **SQLite:** tables, columns, row counts, and samples from B-tree pages, including committed changes in a live `-wal` file. No locks and no side files.
- **Arrow IPC, Feather v2, and Arrow streams:** schema, row counts, and samples from uncompressed batches.
- **DuckDB:** header details, plus tables and columns when the `duckdb` command is available.
- **CSV, TSV, PSV, and JSONL:** type inference, ranges, null rates, and samples, including `.gz` and `.zst` files. `--full` reads every row and adds approximate distinct counts.
- **Out of scope by design:** PDFs and Office documents are refused, and log files are pointed to `zlog`.

### Commands

- Text, `--llm`, and `--json` output, with `--columns`, `--table`, and `--sample` filters.
- `zpeek diff` compares schemas, null rates, and hazards between two datasets.
- `--hazards-only` exits with code `4` on error-severity hazards.
- `--doctor`, `--verify`, `--bench`, `--stats`, `--audit-agents [--fix]`, `--unwire-agents`, `--update`, and `--uninstall [--purge]`.

### Packaging

- Static `musl` builds for Linux `x86_64` and `aarch64`, plus Linux `gnu` (`x86_64`), macOS (`arm64` and `x86_64`), and Windows (`x86_64`).
- Install scripts for Unix shells and PowerShell with SHA-256 checks, a Homebrew formula, and a Nix flake.
