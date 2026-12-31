<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logo-lockup-dark.svg">
  <img alt="ZenPeek" src="assets/brand/logo-lockup-light.svg" height="52">
</picture>

**See what is inside a data file before you write the query.**

[![ci](https://github.com/PedroACFerreira/ZenPeek/actions/workflows/ci.yml/badge.svg)](https://github.com/PedroACFerreira/ZenPeek/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/PedroACFerreira/ZenPeek)](https://github.com/PedroACFerreira/ZenPeek/releases)
[![license](https://img.shields.io/badge/license-MIT%20%2F%20Unlicense-1E6B24)](#credits-and-license)

</div>

<br>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/bench-hero-dark.svg">
    <img alt="zpeek compared with DuckDB, xan, PyArrow, and Pandas. 200-shard Parquet lake: 1.85 to 5.0 ms vs 74.7 ms for DuckDB and 327.8 ms for PyArrow. 128 MiB JSONL full pass: 37.9 ms vs 169.6 ms for DuckDB and 593.9 ms for PyArrow. 512 MiB CSV full pass: 240.1 ms in 3.18 MiB RAM vs 366.3 ms in 756.2 MiB for DuckDB, 3,093.8 ms for xan stats, and 6,857.9 ms for Pandas." src="assets/brand/bench-hero-light.svg" width="760">
  </picture>
</p>

`zpeek` is a `1.3 MiB` Rust binary that prints the schema, row count, column stats, three sample rows, and likely import problems for a data file. It reads Parquet (single files and partitioned folders), SQLite, DuckDB, Arrow / Feather, CSV / TSV / PSV, and JSONL. For most formats it reads only the footer, header, or a few small windows, so a file with millions of rows answers in about a millisecond.

- **Quick on large files.** A 200-shard Parquet lake takes `1.85 ms`: up to 40x faster than DuckDB and up to 177x faster than PyArrow, in under `4 MiB` of memory.
- **Finds problems before your import does.** It flags drifting shard schemas, rows with the wrong column count, `N/A` inside number columns, stray NUL bytes, broken UTF-8, truncated files, and more. `--hazards-only` exits with code `4` on errors, so it works as a pipeline gate.
- **Safe on live databases.** SQLite files are read with plain positional reads, including committed rows still sitting in the `-wal` file. `zpeek` takes no locks and creates no `-shm` or `-wal` files.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenPeek/main/scripts/install.sh | bash
```

This puts `zpeek` in `~/.local/bin`. On Linux it downloads the static `musl` build and checks it against `SHA256SUMS`; if no release is available for your machine, it builds from source.

On Windows 10 / Windows Server 2016 or newer (`x86_64` and `ARM64`), run in PowerShell:

```powershell
irm https://raw.githubusercontent.com/PedroACFerreira/ZenPeek/main/scripts/install.ps1 | iex
```

Other ways to install:

```sh
brew tap pedroacferreira/zenpeek https://github.com/PedroACFerreira/ZenPeek
brew install pedroacferreira/zenpeek/zenpeek
cargo install --locked --git https://github.com/PedroACFerreira/ZenPeek zenpeek
nix profile install github:PedroACFerreira/ZenPeek
```

**Older or minimal Linux, macOS, and Windows.** The `x86_64` (`1.3 MiB`) and `aarch64` (`1.1 MiB`) Linux `musl` builds are fully static and need no system libraries, not even glibc. They are built to run on Debian 8 and later, RHEL / CentOS 7 and later, Alpine, NixOS, Ubuntu, and Fedora. Each [release](https://github.com/PedroACFerreira/ZenPeek/releases) ships all 8 prebuilt targets: Linux `musl` and `gnu` (`x86_64` and `aarch64`), macOS 11+ (`arm64` and `x86_64`), and Windows 10 / Server 2016+ (`x86_64` and `ARM64`).

To remove it, run `zpeek --uninstall` (add `--purge` to delete its cache too).

## Quick tour

```sh
# Schema, stats, samples, and problems for one file or a whole partitioned folder
zpeek events.parquet
zpeek lake/events/

# A shorter, uncolored card for an LLM prompt, or JSON for scripts
zpeek --llm app.sqlite
zpeek --json events.csv

# Narrow it down
zpeek --columns "user_*,amount" --sample 1 events.parquet
zpeek --table orders app.sqlite

# Read every row: exact count and approximate distinct values
zpeek --full events.csv

# Compare two versions of a dataset
zpeek diff events_v1.parquet events_v2.parquet

# Gate a pipeline: exit 0 when there are no errors, exit 4 when there are
zpeek --hazards-only export.csv
```

Here is a messy CRM export (hazard separators shown as colons):

```text
$ zpeek --llm crm_export.csv
zpeek crm_export.csv  [csv | 214.2 KiB | mode:full_scan]
hazards (6):
  ! BOM_PREFIX [warn] offset:0: UTF-8 BOM (`EF BB BF`) prefix on header row
  ! RAGGED_COLUMNS [error] line:1188: row has 7 columns vs 6 header columns
  ! RAGGED_COLUMNS [error] line:2792: row has 4 columns vs 6 header columns
  ! MIXED_CRLF [warn] line_endings: mixed CRLF (3734) and LF (467) line endings
  ! LEADING_ZERO_ID [warn] column:postal_code: leading-zero digits in integer column `postal_code` (e.g. ZIP/account code) -- read as string to preserve leading zeros
  ! TYPE_DRIFT_SENTINEL [warn] column:seats: 131 string null sentinel(s) (e.g. `N/A`) inside numeric `int64` column
dataset `crm_export`  (4200 rows | 6 cols)
  - account_id               int64            nulls=0 ~4109 uniq [1000 .. 5199]
  - company                  utf8             nulls=0 ~6 uniq [Acme, Inc. .. Umbrella Labs]
  - postal_code              int64            nulls=0 ~3257 uniq [503 .. 9999]
  ...
```

Piped input works for CSV and JSONL (`cat rows.csv | zpeek -`), and `.gz` / `.zst` files are read directly.

**Maintenance and coding agents**

```sh
zpeek --doctor               # SIMD backend, auto-update status, cache location, companion tools
zpeek --verify events.csv    # compare the quick answer with a full read
zpeek --bench events.csv     # time and peak memory on your own file
zpeek --audit-agents --fix   # add a zpeek skill file for installed coding agents
zpeek --unwire-agents        # remove those skill files
zpeek --update               # upgrade from GitHub Releases (`--check` to check only, `--force` to reinstall)
zpeek --auto-update off      # toggle or inspect 24h background updates (`on | off | status`)
```

`--audit-agents --fix` only adds a standalone `SKILL.md` for Claude Code, Codex, Cursor, Grok Build, Shared Agents (`~/.agents`), Antigravity, OpenCode, Aider, and Raptor when they are installed. It never edits your existing instruction files.

## Benchmarks

| Task | `zpeek` | Competitor Suite | Result |
| :--- | ---: | :--- | :--- |
| 200-shard Parquet lake (`1M` rows) | **1.85 to 6.79 ms**, **3.13 MiB** | DuckDB 74.67 ms (60.9 MiB) / PyArrow 327.8 ms (128.8 MiB) | **up to 40x faster** than DuckDB, **up to 177x** vs PyArrow |
| 1M-row Parquet file (Zstd) | **0.71 to 12.11 ms**, **3.25 MiB** | DuckDB 143.6 ms / PyArrow 178.3 ms / Pandas 603.4 ms | **up to 202x faster** than DuckDB, **up to 850x** vs Pandas |
| 1M-row Arrow Feather v2 (Zstd) | **0.35 ms**, **3.39 MiB** | PyArrow 212.27 ms (125.4 MiB) | **up to 606x faster**, **37x less RAM** |
| 300k-row live SQLite + WAL | **0.72 ms**, **3.12 MiB** | `sqlite3` CLI 3.98 ms / Python `sqlite3` 17.52 ms | **5.5x faster** than CLI, **up to 24.3x** vs Python, zero locks |
| 128 MiB JSONL (`1.05M` rows), `--full` | **37.86 ms** (`1.19 ms` window), **3.13 MiB** | DuckDB 169.6 ms (248 MiB) / PyArrow 593.9 ms / `jaq` 1,732 ms | **4.5x faster** than DuckDB, **15.7x** vs PyArrow, **45.8x** vs `jaq` |
| 512 MiB CSV (`8.1M` rows), `--full` | **240.1 ms** (`187.4 ms` unloaded; `1.68 ms` window), **3.18 MiB** | DuckDB `SUMMARIZE` 366.3 ms (756 MiB, 4,637 ms CPU) / `xan stats` 3,094 ms / Pandas 6,858 ms (1,579 MiB) | **up to 1.9x faster** (`1.5x` loaded) & **238x less RAM** than DuckDB, **12.9x** vs `xan`, **28.6x** vs Pandas |

AMD Ryzen 9 9950X3D on Fedora Linux, `hyperfine 2.0` medians, hardware PMU instruction counts, CPU time, and peak resident memory. `DuckDB SUMMARIZE` also computes quartiles and standard deviation, whereas `zpeek --full` focuses on exact counts, types, nulls, HyperLogLog distincts, min / max, and import hazards using 6 `pread` workers and AVX-512BW + `PCLMULQDQ` quote parity. Full tables and commands are in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/how-it-works-dark.svg">
    <img alt="An 8 KiB pread probe feeds a native Thrift footer, SQLite B-tree, or PCLMULQDQ quote parser, then 10+ hazard guards, then one compact card with the schema and 3 clamped samples. In a Parquet file only the magic bytes, the first page, and the footer are read." src="assets/brand/how-it-works-light.svg" width="760">
  </picture>
</p>

1. **Identify the file.** `zpeek` checks magic bytes and the extension, and refuses anything outside its scope. All reads are positional (`pread`), never memory-mapped, so a file that shrinks mid-read cannot crash it.
2. **Read the part that already has the answer.** Parquet and Arrow keep schema and row counts in a footer. SQLite keeps them in B-tree pages. Large CSV and JSONL files are sampled at the start, middle, and end. The parsers are pure Rust, with no Arrow or SQLite C library.
3. **Check for hazards.** Every pass looks for the problems that break imports, and each finding has a stable code, a severity, and a location.
4. **Print one bounded card.** Cell widths, column counts, and sample rows are capped, so a very wide table cannot flood a terminal or a prompt.

Results are cached in `~/.cache/zpeek/v1` with private permissions and a per-user key. SQLite, DuckDB, and Parquet folders are always read fresh. There is no daemon and telemetry is off by default. Dataset inspection never uses the network; standalone user installs check GitHub Releases at most once every 24 hours in the background (verifying full archive SHA-256 against `SHA256SUMS` before swap, skipped automatically for Homebrew/Nix/Cargo/system packages and CI). Disable background checks anytime with `zpeek --auto-update off`, `ZPEEK_NO_AUTO_UPDATE=1`, or `ZPEEK_OFFLINE=1`.

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) covers the parsers, limits, and cache format.

## When zpeek won't help

- **PDFs and Office documents: refused on purpose.** `zpeek` reads tabular, columnar, JSON, Arrow, and database files only. It rejects `.pdf`, `.docx`, `.xlsx`, and `.pptx` by magic bytes and extension, with exit code `3`. That boundary is deliberate, and it keeps the tool small and predictable.
- **Log files.** `.log` files also exit with code `3` and point you to [`zlog`](https://github.com/PedroACFerreira/ZenLog).
- **Answering questions about the data.** There are no filters, joins, or aggregates. Use DuckDB, Polars, or SQL once you know what is in the file.
- **Exact answers on big text files.** Above `768 KiB`, the default CSV and JSONL view is a sample, so row counts are estimates and a bad row between windows can be missed. Use `--full` to read everything.
- **IDs that only look like numbers.** Leading-zero values such as `05806` raise `LEADING_ZERO_ID` while still typing as `int64`, and integers above `2^53` are not flagged as unsafe for JavaScript. Import ID columns as text.
- **DuckDB files without DuckDB.** Tables and columns come from the `duckdb` command if it is on your `PATH`. Without it you get file and storage-version details only (`DUCKDB_CLI_UNAVAILABLE`).
- **Deep Arrow detail.** Flat and compressed (`LZ4_FRAME`, `ZSTD`) Arrow IPC / Feather v2 batches (including `Utf8View`, `DictionaryBatch` `isDelta` and replacements, and `Decimal256`) decode sample rows, whereas nested columns (`list<...>`, `struct`, `map`, `union`) omit cell previews and Arrow files carry no column min / max statistics.

## Companion tools

ZenPeek is part of a small family of Rust command-line tools:

- **[ZenLog (`zlog`)](https://github.com/PedroACFerreira/ZenLog)**: log files, where `zpeek` stops.
- **[ZenGrep (`zrg`)](https://github.com/PedroACFerreira/ZenGrep)**: drop-in `rg` accelerator with an automatic trigram cache.
- **[ZenFind (`zf` / `zfd`)](https://github.com/PedroACFerreira/ZenFind)**: fast file discovery and `fd`-compatible search.
- **[ZenGit (`zgit`)](https://github.com/PedroACFerreira/ZenGit)**: a drop-in `git` with fast history search.

## Credits and license

ZenPeek reads formats designed by the [Apache Parquet](https://parquet.apache.org/), [Apache Arrow](https://arrow.apache.org/), [SQLite](https://www.sqlite.org/), and [DuckDB](https://duckdb.org/) projects. Thank you to their maintainers for documenting them so well. It is built on the `flate2`, `memchr`, `ruzstd`, and `libc` crates.

ZenPeek is copyright (c) 2026 Pedro Ferreira and is dual-licensed under the [MIT license](LICENSE-MIT) or [The Unlicense](UNLICENSE), at your option (see [COPYING](COPYING)).
