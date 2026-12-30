# Security Policy

## What zpeek protects

`zpeek` opens files that may be damaged, hostile, or in use by a production service. It is built around these rules:

- **Read-only inspection.** `zpeek` never writes to a dataset or creates files next to it. SQLite databases are read without locks and without touching `-wal` or `-shm`.
- **Bounded parsing.** Footer sizes, page probes, schema elements, B-tree depth, column counts, and line lengths all have fixed limits. Parsers check offsets before use, and malformed input should produce a hazard, not a crash or runaway memory use.
- **No memory mapping of inspected files.** A file truncated by another process cannot raise `SIGBUS`.
- **Terminal safety.** Control characters from file contents, paths, and column names are escaped before printing.
- **Private, authenticated cache.** Cache directories are `0700` and files `0600` on Unix. Entries are checked with a per-user 128-bit random key (`zpeek.key`). Symlinks, extra hard links, foreign owners, and `/tmp` locations are rejected. A failed check is a cache miss.
- **Minimal, verified network use.** Dataset inspection opens zero network connections. Standalone user installs check GitHub Releases over HTTPS at most once every 24 hours in a detached background process (and on explicit `zpeek --update`), verifying the release archive's SHA-256 against `SHA256SUMS` and rejecting links, special files, and path traversal before atomic binary replacement. Package-managed binaries (Homebrew, Nix, Cargo, Scoop, Chocolatey, Winget, `/usr/bin`), local Cargo builds, and CI environments never auto-update. Opt out permanently with `zpeek --auto-update off`, or per environment with `ZPEEK_NO_AUTO_UPDATE=1` or `ZPEEK_OFFLINE=1` (`ZPEEK_OFFLINE=1` also blocks explicit `--update`).
- **Local, opt-in counters.** Telemetry is off unless `ZPEEK_TELEMETRY=1`. It then records format, size, column count, hazard count, and timing in a local file. Paths, column names, and values are not recorded, and nothing is sent.
- **Limited agent wiring.** `--audit-agents --fix` only creates a `skills/zenpeek/SKILL.md` in the folders of agents that are already installed. `--unwire-agents` removes the file only if it is unmodified.

## Good to know

- **Output contains real data.** Cards include sample rows and minimum and maximum values, and the local cache stores the same. Use `--sample 0` to hide sample rows and `--no-cache` to skip the cache. Minimum and maximum values are still printed, so do not paste a card from sensitive data into a third-party service.
- **DuckDB files start another program.** If `duckdb` is on your `PATH`, `zpeek` runs it in read-only mode to list tables and columns. Remove it from `PATH` if you do not want that.
- **A clean card is not a guarantee.** The default view of large CSV and JSONL files is a sample. Use `--full` for gates that must see every row.

## Supported versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Reporting a vulnerability

Please report security issues privately through [GitHub Security Advisories](https://github.com/PedroACFerreira/ZenPeek/security/advisories/new) rather than a public issue. Include reproduction steps, the output of `zpeek --version`, and a small synthetic file if you can. Do not attach real customer data. You can expect a first response within 72 hours.
