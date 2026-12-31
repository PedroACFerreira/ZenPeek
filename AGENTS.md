# ZenPeek (`zpeek`) Repository Guide

`ZenPeek` is a small Rust CLI that reports the schema, row count, column stats, sample rows, and import hazards of a data file while reading as little of it as possible. See `docs/ARCHITECTURE.md` for the design and `docs/BENCHMARKS.md` for measurements.

## Architecture Map

- `src/main.rs`, `src/cli.rs`: flags, output mode, exit codes (`0` ok, `1` I/O or verify failure, `2` usage, `3` out of scope, `4` error hazard under `--hazards-only`).
- `src/tools.rs`: `inspect_target` dispatch, `--doctor`, `--verify`, `--bench`, `--update`, `--uninstall`.
- `src/hazards.rs`: format classifier and scope boundary.
- `src/parquet.rs`, `src/sqlite.rs`, `src/arrow_ipc.rs`, `src/tabular.rs`, `src/jsonl.rs`: one engine per format family.
- `src/simd.rs`, `src/sketch.rs`: SIMD scanning, HyperLogLog, shared result types.
- `src/render.rs`, `src/diff.rs`: text, `--llm`, JSON schema v1, and dataset diff.
- `src/cache.rs`, `src/auth.rs`, `src/sys.rs`: authenticated result cache, private files, positional reads, thread limits.
- `src/agents.rs`, `src/self_update.rs`, `src/telemetry.rs`: skill file wiring, verified `--update` and 24-hour standalone auto-update checks, and opt-in local counters.
- `tests/`: differential, corruption, safety, and regression tests. They call `python3` (with `pyarrow`), `duckdb`, and `sqlite3`.

## Invariants

1. **Keep the format boundary.** Tabular, columnar, JSON, Arrow, SQLite, and DuckDB files only. PDFs and Office documents are refused by magic bytes and extension with exit code `3`. Logs go to `zlog`. Do not add document extraction.
2. **Never modify the inspected data.** No SQLite locks, no `-shm` or `-wal` creation, no writes beside the dataset.
3. **Never memory-map user files.** Use `pread_full`.
4. **Bound every allocation** that comes from file contents. Hostile footers, page sizes, and schemas must hit a limit, not the allocator.
5. **Never write to `/tmp`.** Scratch and cache paths go through the helpers in `src/sys.rs`.
6. **Escape terminal output** from file contents with `sanitize_tty_str` or `clamp_cell_str`.
7. **Keep the skill text in sync.** `EMBEDDED_SKILL_MD` in `src/agents.rs`, `skills/zenpeek/SKILL.md`, and `.agents/skills/zenpeek/SKILL.md` must be identical.
8. **Do not publish a number you did not measure**, and do not document a flag or hazard code that is not in `src/`.

## Checks

```bash
./scripts/set-repo-url.sh --check
cargo clippy --locked --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --document-private-items
cargo test --locked --release
```

Public copy (`README.md`, `site/`, brand SVGs) uses no em dashes or en dashes, and maximum speedups are written as "up to".
