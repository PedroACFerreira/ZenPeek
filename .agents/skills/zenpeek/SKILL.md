---
name: zenpeek
description: Millisecond zero-scan X-ray for Parquet, SQLite, DuckDB, Arrow IPC/Feather, CSV/TSV, and JSONL datasets — schema, row counts, min/max/nulls, 3 width-clamped samples, and pipeline hazards before writing SQL/Polars/Pandas code.
---

# ZenPeek (`zpeek`) — Zero-Scan Dataset X-Ray for Agents

Run `zpeek` **before** spawning Python, DuckDB, Polars, or SQLite queries against unfamiliar `.parquet`, `.sqlite`, `.duckdb`, `.arrow`, `.feather`, `.csv`, `.tsv`, or `.jsonl` files.

## Core Commands

```bash
# 1. Millisecond Turn-1 schema, stats, 3 width-clamped sample rows & hazard check
zpeek --llm path/to/dataset.parquet
zpeek --llm path/to/partitioned_parquet_dir/
zpeek --llm path/to/app.sqlite
zpeek --llm path/to/events.csv

# 2. Exact full-file pass (exact row count + HLL distincts on CSV/JSONL, or deep SQLite B-tree count)
zpeek --full path/to/large.csv

# 3. Schema, null-rate spike & hazard diff between two dataset versions
zpeek diff old_shard.parquet new_shard.parquet

# 4. Filter specific columns/tables or check data-pipeline hazards only
zpeek --columns "user_*,amount" --json path/to/data.parquet
zpeek --hazards-only path/to/messy.csv
```

## Routing & Strict Format Boundary
- Tabular / columnar / DB data (`.parquet`, `.sqlite`, `.duckdb`, `.arrow`, `.csv`, `.tsv`, `.jsonl`) -> **`zpeek`**
- Unstructured / semi-structured logs (`.log`, `.out`, `.err`, `.log.gz`, `.log.zst`, crash tracebacks) -> **`zlog`**
- `zpeek` **strictly refuses** PDFs and Office documents (`.pdf`, `.docx`, `.xlsx`, `.pptx`).
