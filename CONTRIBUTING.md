# Contributing to ZenPeek (`zpeek`)

Thank you for helping keep [PedroACFerreira/ZenPeek](https://github.com/PedroACFerreira/ZenPeek) fast, small, and honest.

## Ground rules

1. **Stay inside the format boundary.** `zpeek` reads tabular, columnar, JSON, Arrow, and database files. PDF and Office support will be declined, even behind a flag. Log files belong to `zlog`.
2. **Never change the data being inspected.** No locks, no side files, no writes.
3. **Keep memory bounded.** Any size that comes from a file needs a limit and, where useful, a hazard that says the limit was reached.
4. **Keep the dependency list short.** The crate has four direct dependencies. New ones need a strong reason, and C libraries will be declined.
5. **Say when an answer is an estimate.** A sampled or partial result must never be printed as exact.

## Before you open a pull request

The test suite compares `zpeek` with other tools, so you need `python3` with `pyarrow`, `duckdb`, and `sqlite3` on your `PATH`. Rust 1.89 or newer is required.

```bash
./scripts/set-repo-url.sh --check
cargo clippy --locked --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --document-private-items
cargo test --locked --release
```

- **Parser changes** need a differential test against a reference tool, and a corrupt-input case if new offsets or lengths are read.
- **New hazard codes** need a test that triggers them, a test that a clean file does not, and a row in `docs/ARCHITECTURE.md`. Add the code to `static_hazard_code` in `src/cache.rs` too, or cached results will lose its name.
- **Performance changes** need before and after numbers from the same machine and file. See `docs/BENCHMARKS.md`.

## Reporting a wrong answer

A wrong schema, row count, or hazard is the most useful bug report. Include `zpeek --verify <file>` output and the smallest synthetic file that shows the problem. Please do not attach private data.

## Use of AI tools

AI assistants are welcome as tools when a person stays accountable for the result. Read [AI_POLICY.md](AI_POLICY.md) first: write issues and pull requests in your own words, and do not submit code you have not run or numbers you have not measured.

## Licensing

Unless you state otherwise, any contribution you intentionally submit to ZenPeek is dual-licensed under the [MIT License](LICENSE-MIT) and [The Unlicense](UNLICENSE) (see [COPYING](COPYING)), without additional terms.
