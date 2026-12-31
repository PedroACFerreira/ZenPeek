# ZenPeek Architecture

`zpeek` answers one question: what is in this data file, and what is likely to go wrong when I load it? It does that by reading as little of the file as the format allows, with fixed memory limits.

The crate is one library (`zenpeek`) and one binary (`zpeek`). Direct dependencies are `flate2` (with the pure-Rust `zlib-rs` backend), `memchr`, `ruzstd`, and `libc` on Unix. There is no Arrow, DuckDB, or SQLite library.

## Source map

| File | Job |
| :--- | :--- |
| `src/main.rs`, `src/cli.rs` | Argument parsing, exit codes, output mode |
| `src/tools.rs` | Format dispatch (`inspect_target`), `--doctor`, `--verify`, `--bench`, `--uninstall` |
| `src/self_update.rs` | SHA-256-verified GitHub Releases `--update` and 24h background `--auto-update` |
| `src/hazards.rs` | Format classifier, scope boundary, hazard type |
| `src/parquet.rs` | Thrift Compact footer reader, page decoder, shard rollup |
| `src/sqlite.rs` | B-tree reader and read-only WAL overlay |
| `src/arrow_ipc.rs` | FlatBuffers reader for Arrow IPC files and streams, DuckDB header |
| `src/tabular.rs`, `src/simd.rs` | CSV / TSV / PSV engine, gzip and Zstd streaming, SIMD scanning |
| `src/jsonl.rs` | JSONL / NDJSON field inference |
| `src/sketch.rs` | Shared result types and HyperLogLog |
| `src/render.rs`, `src/diff.rs` | Text, `--llm`, and JSON output, dataset comparison |
| `src/cache.rs`, `src/auth.rs` | Result cache and its authentication |
| `src/sys.rs` | Positional reads, private files, thread limits, terminal escaping |
| `src/agents.rs`, `src/telemetry.rs` | Skill file wiring, opt-in local counters |

## 1. Request flow

1. Open the target read-only and record its device, inode, size, and timestamps. A directory goes straight to the Parquet shard rollup.
2. Read the first 4 KiB and last 4 KiB, then classify the file.
3. If it is out of scope, stop with exit code `3`.
4. Except for SQLite and DuckDB, look for an authenticated cache entry that matches the file.
5. Run the format's parser.
6. If the file did not change while it was being read, save the result.
7. Render the card.

All file reads use positional I/O (`pread` on Unix, `seek_read` on per-worker file handles on Windows 10 / Windows Server 2016+ `x86_64` and `ARM64`). Nothing is memory-mapped, so another process truncating the file cannot raise `SIGBUS`.

### Exit codes

| Code | Meaning |
| ---: | :--- |
| `0` | Success. With `--hazards-only`: no error-severity hazard |
| `1` | Read failure, or `--verify` mismatch |
| `2` | Bad command line |
| `3` | Out of scope: refused format, or a log file for `zlog` |
| `4` | `--hazards-only` found at least one error-severity hazard |

## 2. Format boundary

`classify_file_format` checks refusals first, using both magic bytes and extension:

- **Refused:** PDF, Office and rich-text documents (`.doc`, `.docx`, `.xls`, `.xlsx`, `.ppt`, `.pptx`, OpenDocument, RTF, EPUB), ZIP archives, images and media, and compiled executables.
- **Handed to `zlog`:** `.log`, `.out`, `.err`, compressed logs, and text that looks like timestamped log lines.
- **Accepted:** Parquet, SQLite, DuckDB, Arrow IPC and Feather v2, CSV / TSV / PSV (comma, tab, pipe, or semicolon), and JSONL / NDJSON. CSV and JSONL may be gzip or Zstd compressed.

A renamed PDF is still refused because its first bytes say `%PDF-`. This is a permanent scope decision. Document extraction needs different parsers, different limits, and a different threat model.

Binary formats need a real path because their metadata is found by seeking. Piped input supports CSV and JSONL.

## 3. Engines

### Parquet

- Read a 64 KiB tail probe, check `PAR1`, and find the footer length. Footers that do not fit are read into a bounded buffer, up to 6 MiB (`FOOTER_TOO_LARGE` beyond that).
- Parse the Thrift Compact `FileMetaData` in place and fold row-group statistics into per-column totals. The footer is never expanded into a full object tree.
- Decode sample rows (3 by default, up to 64 with `--sample`) from the first non-empty row group for up to 16 columns. Supported page encodings: `PLAIN`, `RLE` booleans (`DataPageV1` and `DataPageV2`), `RLE_DICTIONARY` / `PLAIN_DICTIONARY`, `DELTA_BINARY_PACKED`, `DELTA_LENGTH_BYTE_ARRAY`, `DELTA_BYTE_ARRAY`, and `BYTE_STREAM_SPLIT` (direct zero-page-allocation file reads when uncompressed), across `UNCOMPRESSED`, `SNAPPY`, `GZIP`, `ZSTD` (thread-local decoder reuse, `<= 32 MiB` window cap), `LZ4`, and `LZ4_RAW`.
- For a folder, collect up to 4,096 shards across at most 6 nested partition levels, skipping symlinks and hidden folders. Up to four workers read footers and merge statistics. Shards whose columns differ from the first shard raise `SCHEMA_DRIFT` (first five shown per run).
- When footers are large, shards are read one at a time so that the shared buffer, not the thread count, sets peak memory.

Broad folders such as `/` or the home directory are refused unless `ZPEEK_ALLOW_UMBRELLA=1` is set.

### SQLite

- Parse the 100-byte header, then walk `sqlite_schema` and each table's B-tree pages directly.
- If a `-wal` file exists, verify its frame checksums and overlay the committed pages in memory (refreshing page 1's header and respecting `commit_db_size` page truncations; `HOT_ROLLBACK_JOURNAL` is raised when an active `-journal` exists). Up to 32,768 frames are considered; beyond that `WAL_TRUNCATED` is reported.
- Take no `fcntl` locks and never open or create `-shm`. The database, `-wal`, and `-shm` files are byte-for-byte unchanged by an inspection.
- Row counts are exact when a table fits within its 512-page limit (and the database-wide 4,096-page budget) and estimated or omitted otherwise. `--full` raises those limits to 32,768 pages per table and 65,536 pages across the database.

Because no lock is taken, a checkpoint that runs during the read can produce a mixed view. Treat the result as a look at the database, not a transactional snapshot.

### Arrow IPC and Feather

- Files: read the footer FlatBuffer (up to 6 MiB, 2,048 fields, 65,536 batches) and record-batch headers.
- Streams (`.arrows`): walk message headers sequentially without full-body scans.
- Samples are decoded from both uncompressed and `LZ4_FRAME` / `ZSTD` compressed batches, including `Utf8View` / `BinaryView` (`variadicBufferCounts`), `DictionaryBatch` (`isDelta` appendages and stream replacements), `Decimal32` / `64` / `128` / `256`, `Duration`, `Float16`, and big-endian buffers. Nested types (`list<…>`, `struct`, `map`, `union`) report structural types without cell previews.

### DuckDB

`zpeek` reads the header and storage version itself (raising `WAL_UNCHECKPOINTED` when a live `.duckdb.wal` sidecar is present). If a `duckdb` executable is on `PATH`, it runs one read-only catalog query against `duckdb_tables()` and `duckdb_columns()` for tables, columns, and estimated row counts. Without it, file-level details are shown alongside `DUCKDB_CLI_UNAVAILABLE`.

### CSV, TSV, PSV

- Files up to 768 KiB, and any file with `--full`, are streamed completely (up to 6 parallel SIMD workers on uncompressed files, falling back to single-stream 2 MiB framing on ultra-wide rows).
- Larger uncompressed UTF-8 files are sampled in three 256 KiB windows (start, middle, end), and the row count is estimated; uncompressed files requiring sequential transcoding (UTF-16LE/BE or CR-only line endings) above 768 KiB sample the first 1 MiB.
- Quoted fields are resolved 64 bytes at a time. A carry-less multiply (`PCLMULQDQ`) turns the quote bitmask into an "inside quotes" mask, so delimiters and newlines inside quotes are ignored without a branch per byte.
- `--full` adds HyperLogLog distinct estimates (1,024 registers) for up to 256 columns.
- Compressed files (`.gz`, `.zst` including concatenated and single-segment frames up to a `32 MiB` window) and UTF-16LE/BE streams are decoded on the fly. Without `--full`, compressed sampling stops after `16 MiB` of decompressed output (`2.5 MiB` on ZSTD frames whose window exceeds `2.75 MiB` so Peak RSS stays `< 12 MiB`).

SIMD level is chosen at run time from CPU features: AVX-512 or AVX2 with `PCLMULQDQ` on x86_64, NEON on aarch64, and a scalar path everywhere else. `zpeek --doctor` prints the one in use.

### JSONL

Uses the same three-window approach (1 MiB prefix cap above 768 KiB on UTF-16, CR-only, top-level JSON array, or multiline JSON inputs, and parallel `--full` worker stripes). Fields are tracked up to 256 keys, and lines over 512 KiB are read as a prefix. A field that mixes value types raises `SCHEMA_DRIFT`; top-level arrays or scalars raise `NON_TABULAR_JSON`, and `NaN` / `Infinity` tokens raise `NONFINITE_NUMBER`.

## 4. Hazard codes

All 28 shipped hazard codes (mirrored in `HAZARD_CODES` in `src/cache.rs`; severities are `"error"` or `"warn"`):

| Code | Severity | Found in | Meaning |
| :--- | :--- | :--- | :--- |
| `SCHEMA_DRIFT` | warn | Parquet folders, JSONL | Shards or records disagree on columns or types |
| `RAGGED_COLUMNS` | error | CSV | Row width differs from the header |
| `UNCLOSED_QUOTE` | error | CSV | A quoted field never closes |
| `TYPE_DRIFT_SENTINEL` | warn | CSV | Text such as `N/A` inside a numeric column |
| `LEADING_ZERO_ID` | warn | CSV | Unquoted numeric values with leading zeros (e.g. ZIP codes like `05806`) |
| `BOM_PREFIX` | warn | CSV, JSONL | UTF-8 or UTF-16 byte order mark at offset 0 |
| `MIXED_CRLF` | warn | CSV, JSONL | Windows and Unix line endings in one file |
| `CR_ONLY_LINE_ENDINGS` | warn | CSV, JSONL | Legacy `\r`-only line endings |
| `EMBEDDED_NUL` | error in text, warn elsewhere | CSV, JSONL, SQLite, Parquet | NUL bytes that break C strings and Postgres `COPY` |
| `INVALID_UTF8` | error in text, warn in SQLite | CSV, JSONL, SQLite | Invalid UTF-8 bytes or unpaired UTF-16 code units |
| `LONE_SURROGATE` | error | JSONL | Unpaired `\uD800`–`\uDFFF` UTF-16 JSON escape |
| `MALFORMED_JSONL` | warn | JSONL | Truncated or syntactically invalid JSON lines |
| `NON_TABULAR_JSON` | warn | JSON / JSONL | Top-level JSON array or scalar instead of newline-delimited objects |
| `NONFINITE_NUMBER` | warn | CSV, JSONL | `NaN`, `Infinity`, `-Infinity`, or float-overflow numeric values |
| `WIDE_CELL_TRAP` | warn | CSV, JSONL, SQLite, Parquet | Cell values exceeding safe buffer sizes |
| `WIDE_SCHEMA` | warn | CSV, JSONL, Parquet, Arrow, SQLite, DuckDB | Column count reaches engine cap |
| `TRUNCATED_TRAILER` | error / warn | Most formats | File or compressed stream ends early or misses its trailer |
| `TRUNCATED_SHARDS` | warn | Parquet folders | Shard count (4,096) or partition depth (6) cap reached |
| `TRUNCATED_SCHEMA` | warn | SQLite | Table or `sqlite_schema` object cap reached |
| `WAL_TRUNCATED` | warn | SQLite | `-wal` exceeds 32,768 frames or ends mid-frame |
| `WAL_UNCHECKPOINTED` | warn | DuckDB | Live `.duckdb.wal` sidecar present alongside database |
| `HOT_ROLLBACK_JOURNAL` | warn | SQLite | Active `-journal` rollback file present alongside database |
| `DUCKDB_CLI_UNAVAILABLE` | warn | DuckDB | `duckdb` CLI not on `PATH`; header-only X-ray returned |
| `ENCRYPTED_PARQUET` | error | Parquet | Parquet Modular Encryption (`PARE`) footer |
| `FOOTER_TOO_LARGE` | error | Parquet, Arrow IPC | Footer exceeds 6 MiB safety bound |
| `CORRUPT_HEADER` | error | Binary formats | File header or magic structure fails validation |
| `CORRUPT_FOOTER` | error | Parquet, Arrow IPC | Footer Thrift / FlatBuffer structure fails validation |
| `CORRUPT_BTREE` | error | SQLite | B-tree page cycle, out-of-bounds cell pointer, or corrupt payload |

Not detected in 0.1.0: integers above `2^53` that JavaScript cannot represent exactly.

## 5. Result cache

Entries live in `${XDG_CACHE_HOME:-~/.cache}/zpeek/v1` (`%LOCALAPPDATA%\zpeek\v1` on Windows).

- An entry matches only if device, inode (or 128-bit ReFS file ID on Windows), size, modification time, change time, format tag, `--full` flag, binary version, and hashes of the first and last 4 KiB all agree.
- Entries (`ZPEEKID1` v5) carry a direct 64-bit keyed `SipHash-2-4` MAC over the serialized entry bytes. The 128-bit key (`zpeek.key`) comes from the operating system's CSPRNG.
- The key is published by atomic rename while holding a file lock, so concurrent readers never see a partial key or an extra hard link.
- Directories are `0700` and files `0600`. Files are opened with `O_NOFOLLOW` and must belong to the current user with a single link.
- Any mismatch is treated as a miss, never as an error. SQLite databases, DuckDB databases, Parquet shard directories, piped `stdin`, `--no-cache`, and custom `--sample` counts (`!= 3`) always bypass the file cache.
- The cache stays under 256 MiB by default (`ZPEEK_CACHE_MAX_MB`), removing the oldest entries first.
- `/tmp` and other shared temporary locations are refused.

## 6. Many agents at once

Worker count is the smallest of the CPU count, the engine's own cap (four for Parquet folders, six for `--full` CSV/JSONL), and the container CPU quota from cgroup v1 or v2. Across Linux (`/proc/loadavg`) and macOS, FreeBSD, NetBSD, OpenBSD, DragonFly, Solaris, and Illumos (`getloadavg`), worker threads scale down to at most two past `max(2.0, 0.20 * cores)` 1-minute load average and to one past `max(4.0, 0.50 * cores)`. `ZPEEK_THREADS=N` sets the count and `ZPEEK_SWARM=1` forces one worker.

Temporary file names include a random per-process value, so containers that all run as PID 1 cannot collide in a shared cache.

## 7. Self-update and 24h auto-update

Standalone user installs check GitHub Releases over HTTPS at most once every 24 hours in a detached background child (`zpeek --update --quiet-auto`), gated by `autoupdate.stamp` and `autoupdate.lock` in the private cache directory. Explicit upgrades run via `zpeek --update [--check] [--force]`.

- Every downloaded archive (`.tar.gz` on Linux and macOS, `.zip` on Windows 10 / Server 2016+ `x86_64` and `ARM64`) is verified in pure Rust (`src/auth.rs`) against `SHA256SUMS`, checked for links/special files and path traversal before extraction, tested with `--version`, synced to disk, and swapped into place atomically.
- Package-managed binaries (Homebrew, Nix, Cargo, Scoop, Chocolatey, Winget, system `/usr/bin` paths), local Cargo `target/` builds, elevated setuid/setgid processes, and CI/test runs are skipped automatically.
- Opt out persistently with `zpeek --auto-update off` (stored in `${XDG_CONFIG_HOME:-~/.config}/zpeek/config` or `%APPDATA%\zpeek\config`), or via `ZPEEK_NO_AUTO_UPDATE=1`, `ZPEEK_AUTO_UPDATE=0`, or `ZPEEK_OFFLINE=1`.

## 8. Environment variables

| Variable | Effect |
| :--- | :--- |
| `ZPEEK_CACHE_DIR` | Absolute path for the cache |
| `ZPEEK_CACHE_MAX_MB` | Cache size limit, default `256` |
| `ZPEEK_CONFIG_DIR` | Absolute path for `zpeek` configuration |
| `ZPEEK_THREADS` | Worker count, up to 16 |
| `ZPEEK_SWARM=1` | One worker, no background auto-update |
| `ZPEEK_ALLOW_UMBRELLA=1` | Allow very broad folders |
| `ZPEEK_EXTRA_UMBRELLA_DIRS` | More folders to refuse, as a path list |
| `ZPEEK_TELEMETRY=1` | Record local counters for `--stats` |
| `ZPEEK_NO_AUTO_UPDATE=1` | Disable background 24h GitHub Releases update checks |
| `ZPEEK_AUTO_UPDATE` | Override persisted auto-update config (`1`/`0`, `on`/`off`) |
| `ZPEEK_OFFLINE=1` | Disable both background auto-update and explicit `--update` |
| `NO_COLOR` | Disable color |
