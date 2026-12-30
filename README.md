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
    <img alt="zpeek compared with DuckDB and PyArrow. 200-shard Parquet lake: 1.85 ms vs 47.4 ms for DuckDB and 311.3 ms for PyArrow. 1M-row Parquet file: 0.71 ms vs 28.4 ms for DuckDB. 512 MiB CSV full pass: 3.74 MiB peak memory vs 507.4 MiB for DuckDB." src="assets/brand/bench-hero-light.svg" width="760">
  </picture>
</p>

`zpeek` is a `1.3 MiB` Rust binary that prints the schema, row count, column stats, three sample rows, and likely import problems for a data file. It reads Parquet (single files and partitioned folders), SQLite, DuckDB, Arrow / Feather, CSV / TSV / PSV, and JSONL. For most formats it reads only the footer, header, or a few small windows, so a file with millions of rows answers in about a millisecond.

- **Quick on large files.** A 200-shard Parquet lake takes `1.85 ms`: up to 26x faster than DuckDB and up to 168x faster than PyArrow, in under `4 MiB` of memory.
- **Finds problems before your import does.** It flags drifting shard schemas, rows with the wrong column count, `N/A` inside number columns, stray NUL bytes, broken UTF-8, truncated files, and more. `--hazards-only` exits with code `4` on errors, so it works as a pipeline gate.
- **Safe on live databases.** SQLite files are read with plain positional reads, including committed rows still sitting in the `-wal` file. `zpeek` takes no locks and creates no `-shm` or `-wal` files.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/PedroACFerreira/ZenPeek/main/scripts/install.sh | bash
```

This puts `zpeek` in `~/.local/bin`. On Linux it downloads the static `musl` build and checks it against `SHA256SUMS`; if no release is available for your machine, it builds from source.

On Windows (`x86_64`), run in PowerShell:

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

**Older or minimal Linux.** The `x86_64` (`1.3 MiB`) and `aarch64` (`1.1 MiB`) `musl` builds are fully static and need no system libraries, not even glibc. They are built to run on Debian 8 and later, RHEL / CentOS 7 and later, Alpine, NixOS, Ubuntu, and Fedora. Each [release](https://github.com/PedroACFerreira/ZenPeek/releases) also carries a Linux `gnu` build, macOS 11+ (`arm64` and `x86_64`), and Windows (`x86_64`).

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
hazards (5):
  ! BOM_PREFIX [warn] offset:0: UTF-8 BOM (`EF BB BF`) prefix on header row
  ! RAGGED_COLUMNS [error] line:1188: row has 7 columns vs 6 header columns
  ! RAGGED_COLUMNS [error] line:2792: row has 4 columns vs 6 header columns
  ! MIXED_CRLF [warn] line_endings: mixed CRLF (3734) and LF (467) line endings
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
zpeek --doctor               # SIMD backend, cache location, companion tools
zpeek --verify events.csv    # compare the quick answer with a full read
zpeek --bench events.csv     # time and peak memory on your own file
zpeek --audit-agents --fix   # add a zpeek skill file for installed coding agents
zpeek --unwire-agents        # remove those skill files
zpeek --update               # check whether a newer release exists
```

`--audit-agents --fix` only adds a standalone `SKILL.md` for Claude Code, Codex, Cursor, Grok Build, Antigravity, OpenCode, Aider, and Raptor when they are installed. It never edits your existing instruction files.

## Benchmarks

| Task | `zpeek` | Compared with | Result |
| :--- | ---: | ---: | :--- |
| 200-shard Parquet lake, cold | **1.85 ms**, 3.78 MiB | DuckDB 47.42 ms, 42.94 MiB | 25.6x faster, 11x less RAM |
| 200-shard Parquet lake, cold | **1.85 ms**, 3.78 MiB | PyArrow 311.26 ms, 126.9 MiB | up to 168x faster, 33x less RAM |
| 1M-row Parquet file, cold | **0.71 ms**, 3.71 MiB | DuckDB 28.35 ms, 40.62 MiB | up to 40x faster, 11x less RAM |
| 300k-row live SQLite + WAL | **2.44 ms**, 3.68 MiB | Python `sqlite3` 13.39 ms, 14.07 MiB | 5.5x faster, no file locks |
| 512 MiB CSV, quick look | **1.86 ms**, 4.02 MiB | no direct equivalent | reads three 256 KiB windows |
| 512 MiB CSV, `--full` | 928.4 ms, 910 ms CPU, **3.74 MiB** | DuckDB `SUMMARIZE`, 2,588 ms CPU, 507.4 MiB | up to 135x less RAM, 2.8x less CPU |

AMD Ryzen 9 9950X3D on Fedora Linux, `hyperfine` medians and peak resident memory.

**DuckDB wins the last row on the clock.** It spreads a full CSV pass over many cores; in a separate check it finished a similar file in about `0.23 s` against `0.80 s` for `zpeek --full`. Choose `--full` when memory or CPU is tight, not when you want the shortest wait. Method and caveats are in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/how-it-works-dark.svg">
    <img alt="A 16 KiB pread probe feeds a native Thrift footer, SQLite B-tree, or PCLMULQDQ quote parser, then 10+ hazard guards, then one compact card with the schema and 3 clamped samples. In a Parquet file only the magic bytes, the first page, and the footer are read." src="assets/brand/how-it-works-light.svg" width="760">
  </picture>
</p>

1. **Identify the file.** `zpeek` checks magic bytes and the extension, and refuses anything outside its scope. All reads are positional (`pread`), never memory-mapped, so a file that shrinks mid-read cannot crash it.
2. **Read the part that already has the answer.** Parquet and Arrow keep schema and row counts in a footer. SQLite keeps them in B-tree pages. Large CSV and JSONL files are sampled at the start, middle, and end. The parsers are pure Rust, with no Arrow or SQLite C library.
3. **Check for hazards.** Every pass looks for the problems that break imports, and each finding has a stable code, a severity, and a location.
4. **Print one bounded card.** Cell widths, column counts, and sample rows are capped, so a very wide table cannot flood a terminal or a prompt.

Results are cached in `~/.cache/zpeek/v1` with private permissions and a per-user key. SQLite files and Parquet folders are always read fresh. There is no daemon, telemetry is off by default, and the only command that uses the network is `--update`.

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) covers the parsers, limits, and cache format.

## When zpeek won't help

- **PDFs and Office documents: refused on purpose.** `zpeek` reads tabular, columnar, JSON, Arrow, and database files only. It rejects `.pdf`, `.docx`, `.xlsx`, and `.pptx` by magic bytes and extension, with exit code `3`. That boundary is deliberate, and it keeps the tool small and predictable.
- **Log files.** `.log` files also exit with code `3` and point you to [`zlog`](https://github.com/PedroACFerreira/ZenLog).
- **Answering questions about the data.** There are no filters, joins, or aggregates. Use DuckDB, Polars, or SQL once you know what is in the file.
- **Exact answers on big text files.** Above `768 KiB`, the default CSV and JSONL view is a sample, so row counts are estimates and a bad row between windows can be missed. Use `--full` to read everything.
- **IDs that only look like numbers.** ZIP codes such as `05806` are typed as `int64`, and integers above `2^53` are not flagged as unsafe for JavaScript. Check the sample rows for those.
- **DuckDB files without DuckDB.** Tables and columns come from the `duckdb` command if it is on your `PATH`. Without it you get file and storage-version details only.
- **Deep Arrow detail.** Nested columns appear as `arrow_any`, Arrow files have no min / max, and compressed Arrow batches show no sample rows.

## Companion tools

ZenPeek is part of a small family of Rust command-line tools:

- **[ZenLog (`zlog`)](https://github.com/PedroACFerreira/ZenLog)**: log files, where `zpeek` stops.
- **[ZenGrep (`zrg`)](https://github.com/PedroACFerreira/ZenGrep)**: drop-in `rg` accelerator with an automatic trigram cache.
- **[ZenFind (`zf` / `zfd`)](https://github.com/PedroACFerreira/ZenFind)**: fast file discovery and `fd`-compatible search.
- **[ZenGit (`zgit`)](https://github.com/PedroACFerreira/ZenGit)**: a drop-in `git` with fast history search.

## Credits and license

ZenPeek reads formats designed by the [Apache Parquet](https://parquet.apache.org/), [Apache Arrow](https://arrow.apache.org/), [SQLite](https://www.sqlite.org/), and [DuckDB](https://duckdb.org/) projects. Thank you to their maintainers for documenting them so well. It is built on the `flate2`, `memchr`, `ruzstd`, and `libc` crates.

ZenPeek is copyright (c) 2026 Pedro Ferreira and is dual-licensed under the [MIT license](LICENSE-MIT) or [The Unlicense](UNLICENSE), at your option (see [COPYING](COPYING)).
