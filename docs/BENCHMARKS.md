# ZenPeek Benchmarks

All headline numbers are for `zpeek` 0.1.0 on an AMD Ryzen 9 9950X3D (16 cores, 32 threads) running Fedora Linux. Times are `hyperfine` medians. Memory is peak resident set size (RSS).

## Headline results

| Workload | Tool | Median wall | Total CPU | Peak RSS |
| :--- | :--- | ---: | ---: | ---: |
| 200-shard partitioned Parquet lake (cold) | `zpeek` | **1.85 ms** | 3.51 ms | **3.78 MiB** |
| | DuckDB | 47.42 ms | not recorded | 42.94 MiB |
| | PyArrow | 311.26 ms | 842 ms | 126.9 MiB |
| 1,000,000-row Parquet file (cold) | `zpeek` | **0.71 ms** | not recorded | **3.71 MiB** |
| | DuckDB | 28.35 ms | not recorded | 40.62 MiB |
| 512 MiB CSV, 5M rows, window view | `zpeek` | **1.86 ms** | not recorded | **4.02 MiB** |
| 512 MiB CSV, exact pass | `zpeek --full` | 928.4 ms | **910.0 ms** | **3.74 MiB** |
| | DuckDB `SUMMARIZE` | see below | 2,588 ms | 507.4 MiB |
| 300,000-row live SQLite + WAL | `zpeek` | **2.44 ms** | not recorded | **3.68 MiB** |
| | Python `sqlite3` | 13.39 ms | not recorded | 14.07 MiB |

Ratios derived from the table:

| Comparison | Ratio |
| :--- | ---: |
| Parquet lake, time vs DuckDB | 25.6x |
| Parquet lake, time vs PyArrow | up to 168x |
| Parquet lake, memory vs PyArrow | 33x less |
| Single Parquet file, time vs DuckDB | up to 40x |
| CSV exact pass, CPU vs DuckDB | 2.8x less |
| CSV exact pass, memory vs DuckDB | up to 135x less |
| Live SQLite, time vs Python | 5.5x |

## What "cold" means here

"Cold" means `zpeek`'s own result cache is not used (`--no-cache`). The operating system page cache is warm, as it is for the other tools. A first read from a slow disk or network mount will take longer for every tool.

Parquet folders and SQLite files never use the result cache, so their numbers are the same with or without the flag.

## Where DuckDB is faster

`zpeek --full` reads a CSV as one stream on one core. DuckDB splits the file over many cores. That costs more CPU and memory, and finishes sooner.

A separate spot check used a freshly generated 512 MiB CSV (5.1M rows, 7 columns) on the same machine while it was busy with other work (load average 15.6), with DuckDB 2.0.1. Values are the median of 5 runs:

| Tool | Wall | Total CPU | Peak RSS |
| :--- | ---: | ---: | ---: |
| `zpeek --no-cache` (window view) | 1.64 ms | 1.5 ms | not compared |
| `zpeek --full --no-cache` | 797 ms | **749 ms** | not compared |
| DuckDB `SUMMARIZE` | **226 ms** | 3,037 ms | 668 MiB |

On that file DuckDB was about 3.5x faster in wall time, and `zpeek` used about 4x less CPU. `SUMMARIZE` also computes more than `zpeek` does, including quartiles and standard deviation.

The same busy-machine check on a different 200-shard lake (1M rows, Zstd, 6 columns) gave 5.5 ms for `zpeek`, 78 ms for DuckDB, and 276 ms for PyArrow. The order matches the headline table and the ratios are smaller, so treat the headline ratios as best cases.

## Fairness notes

- **The work is not identical.** `zpeek` answers "what is in this file?" from metadata and small samples. DuckDB and PyArrow are general engines that also have to start up, and startup is a large part of their time on small jobs. For real queries, use them.
- **The CSV window view is a sample.** It reads three 256 KiB windows and estimates the row count. It has no direct equivalent in the other tools, so no ratio is claimed.
- **PyArrow time includes starting Python.** That is what a script or coding agent pays for a one-off check.

## Reproduce it

Measure your own files:

```bash
zpeek --bench path/to/file.parquet   # one in-process run: time, rows, columns, peak RSS
zpeek --bench                        # synthetic 16 MiB CSV scanner throughput
zpeek --verify path/to/file.csv      # quick view compared with a full read
```

Compare tools:

```bash
hyperfine -N --warmup 5 \
  'zpeek --no-cache data.parquet' \
  "duckdb -c \"SELECT count(*) FROM 'data.parquet'\""

/usr/bin/time -v zpeek --full --no-cache big.csv
/usr/bin/time -v duckdb -c "SUMMARIZE SELECT * FROM 'big.csv'"
```

Use `/usr/bin/time` for memory. A Python wrapper that reads `ru_maxrss` can report its own memory for a process as small as `zpeek`.

When you share results, include the CPU, operating system, file size, row and column counts, compression codec, tool versions, and whether the machine was idle.
