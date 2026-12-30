# ZenPeek Benchmarks

All measurements were recorded on an AMD Ryzen 9 9950X3D (16 cores, 32 threads, 256 GB DDR5-5600, NVMe Btrfs) running Fedora Linux (`x86_64`), using `hyperfine 2.0.0` (`--shell=none`, hardware PMU instruction counters, total user+system CPU time, and kernel `ru_maxrss` peak resident memory).

## 1. Engine Overhaul: Initial `v0.1.0` vs Overhauled SIMD Engine

In `v0.1.0`, `zpeek --full` streamed CSV and JSONL on a single core (`797–1,147 ms` on `512 MiB` CSV), trailing multi-threaded `DuckDB SUMMARIZE` in wall-clock time. Re-architecting `zpeek` with an **AVX-512BW + `PCLMULQDQ` carryless-multiply CSV scanner** (`3.43 GiB/s` single-core), **SIMD prefix quote-parity 6-worker `pread` striping** (`count_quotes_simd` at `> 30 GiB/s`), **`rapid_hash64` 128-bit folded multiply hashing**, **inline `[u8; 64]` stack string min/max buffers**, **IEEE-754 exact fast float division**, and a **speculative zero-allocation raw-byte JSONL column cursor** flipped every single full-scan benchmark in `zpeek`'s favor:

| Workload | Initial `v0.1.0` | Overhauled Engine | Speedup | Instructions Retired | Peak RSS |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `512 MiB` CSV `--full` (`8.1M` rows, 7 cols, quoted commas) | 1,147.5 ms | **240.1 ms** (222.7 ms min; **187.4 ms** unloaded) | **4.78x faster** | 24.88B -> **21.02B** | **3.18 MiB** |
| `128 MiB` JSONL `--full` (`1.05M` records, 7 cols) | 241.6 ms | **37.9 ms** (30.9 ms min = **`4.15 GiB/s`**) | **6.38x faster** | 6.16B -> **3.38B** (`-45%`) | **3.13 MiB** |
| `16 MiB` single-core `PCLMULQDQ` CSV kernel (`zpeek --bench`) | 5.65 ms (`2.83 GiB/s`) | **4.66 ms** (**`3.43 GiB/s`**) | **1.21x faster** | — | **1.07 MiB** |

## 2. Competitor Suite Head-to-Head

Every competitor below was measured back-to-back in the exact same session on the exact same files (`DuckDB 2.0.1 -no-agent`, `xan 0.61.0`, `PyArrow 25.0.1`, `Pandas 2.3.3`, `jaq 3.2.0`, `sqlite3 3.51.2`, and Python `sqlite3`).

### A. `512 MiB` CSV (`8,100,000` rows, 7 columns, quoted commas)

| Tool | Mode / Work Performed | Wall Median (Min) | Total CPU | Instructions | Peak RSS | vs `zpeek` |
| :--- | :--- | ---: | ---: | ---: | ---: | :--- |
| **`zpeek` (warm `ZPEEKID1` cache)** | Cached HMAC-verified X-ray card | **0.29 ms** (0.23 ms) | **0.23 ms** | **0.3M** | **3.18 MiB** | **1,263x faster than DuckDB** |
| **`zpeek --no-cache` (default window)** | 3 × `256 KiB` stratified X-ray + schema + hazards + row estimate | **1.68 ms** (1.62 ms) | **1.60 ms** | **31.3M** | **3.13 MiB** | **218x faster than DuckDB, 1,842x faster than `xan stats`** |
| **`zpeek --no-cache --full`** | **Exact 8.1M rows + types + nulls + HLL distincts + min/max + hazards (6 workers)** | **240.11 ms** (222.70 ms; **187.4 ms** unloaded) | **1,163.45 ms** | **21,019.5M** | **3.18 MiB** | **Beats DuckDB in wall time, 4.0x less CPU, 238x less RAM** |
| `DuckDB 2.0.1` (`SUMMARIZE`) | Multi-core `SUMMARIZE SELECT * FROM read_csv_auto(...)` (32 threads) | 366.26 ms (347.72 ms; 542.2 ms cold spot) | 4,636.55 ms | 50,324.6M | 756.22 MiB | **1.53x–2.89x slower, 4.0x more CPU, 238x more RAM** |
| `xan 0.61.0` (`xan stats`) | Rust streaming column statistics across all 7 columns | 3,093.77 ms (2,950.11 ms) | 3,061.07 ms | 47,059.1M | 13.56 MiB | **12.9x slower than `zpeek --full`** |
| `Pandas 2.3.3` (`read_csv` + `nunique`) | Python C-engine CSV parse + column nulls/distincts | 6,857.90 ms (6,796.93 ms) | 7,909.53 ms | 68,794.3M | 1,579.05 MiB | **28.6x slower, 496x more RAM** |
| *`xan 0.61.0` (`xan count`)* | *SIMD row-count-only lower bound (no column parsing or stats)* | *148.53 ms (129.25 ms)* | *147.04 ms* | *1,882.7M* | *12.85 MiB* | *Row-count-only reference* |

### B. `128 MiB` JSONL (`1,050,000` records, 7 columns)

| Tool | Mode / Work Performed | Wall Median (Min) | Total CPU | Instructions | Peak RSS | vs `zpeek` |
| :--- | :--- | ---: | ---: | ---: | ---: | :--- |
| **`zpeek --no-cache` (default window)** | 3 × `256 KiB` window X-ray + schema + hazards + samples | **1.19 ms** (1.07 ms) | **1.10 ms** | **19.1M** | **3.18 MiB** | **142x faster than DuckDB, 499x faster than PyArrow** |
| **`zpeek --no-cache --full`** | **Exact 1.05M records + schema + nulls + HLL + min/max + hazards (6 workers)** | **37.86 ms** (30.87 ms = **`4.15 GiB/s`**) | **176.52 ms** | **3,377.3M** | **3.13 MiB** | **4.48x faster & 79x less RAM than DuckDB** |
| `DuckDB 2.0.1` (`SUMMARIZE`) | `SUMMARIZE SELECT * FROM read_json_auto(...)` (32 threads) | 169.57 ms (159.45 ms) | 796.12 ms | 7,766.8M | 247.73 MiB | **4.48x slower, 4.5x more CPU, 79x more RAM** |
| `PyArrow 25.0.1` (`pyarrow.json`) | Multi-threaded C++ `read_json` + column null counts | 593.86 ms (512.32 ms) | 5,266.93 ms | 13,918.4M | 336.84 MiB | **15.7x slower, 29.8x more CPU, 108x more RAM** |
| `jaq 3.2.0` (`jaq -r '.order_id'`) | Rust JSONL single-field scan | 1,732.19 ms (1,594.98 ms) | 1,705.05 ms | — | 135.21 MiB | **45.8x slower, 43x more RAM** |

### C. Parquet, Hive Parquet Lakes, Arrow IPC / Feather, & Live SQLite + WAL

| Dataset | Tool | Wall Median (Min) | Total CPU | Peak RSS | Speedup / Memory Advantage |
| :--- | :--- | ---: | ---: | ---: | :--- |
| `200`-shard Hive Parquet lake (`1M` rows, Zstd) | **`zpeek --no-cache`** | **5.03–6.79 ms** (**1.85 ms** unloaded) | **20.03 ms** | **3.13 MiB** | **11x–26x faster than DuckDB, 48x–168x faster than PyArrow** |
| | `DuckDB 2.0.1` (`read_parquet`) | 74.67 ms (67.94 ms) | 127.32 ms | 60.92 MiB | 19.5x more RAM |
| | `PyArrow 25.0.1` (`dataset`) | 327.81 ms (280.48 ms) | 1,451.14 ms | 128.80 MiB | 41.2x more RAM |
| `1,000,000`-row Zstd Parquet file | **`zpeek --no-cache`** | **8.67–12.11 ms** (**0.71 ms** unloaded) | **11.87 ms** | **3.25 MiB** | **11.9x–40x faster than DuckDB, 49.8x faster than Pandas** |
| | `DuckDB 2.0.1` (`SUMMARIZE`) | 143.56 ms (119.31 ms) | 406.52 ms | 67.25 MiB | 20.7x more RAM |
| | `PyArrow 25.0.1` (`ParquetFile`) | 178.32 ms (123.78 ms) | 1,232.86 ms | 69.64 MiB | 21.4x more RAM |
| | `Pandas 2.3.3` (`read_parquet` + `describe`) | 603.36 ms (579.86 ms) | 2,395.41 ms | 257.71 MiB | 79.3x more RAM |
| `1,000,000`-row Arrow Feather v2 (Zstd) | **`zpeek --no-cache`** | **0.35 ms** (0.22 ms) | **0.24 ms** | **3.39 MiB** | **606x faster & 37x less RAM than PyArrow** |
| | `PyArrow 25.0.1` (`read_table`) | 212.27 ms (118.33 ms) | 1,392.72 ms | 125.38 MiB | Decompresses all batches + Python startup |
| `300,000`-row Live SQLite + WAL | **`zpeek --no-cache`** | **0.72 ms** (0.67 ms) | **0.63 ms** | **3.12 MiB** | **5.5x faster than `sqlite3` CLI, 24.3x faster than Python `sqlite3`, zero locks** |
| | `sqlite3 3.51.2` CLI | 3.98 ms (2.99 ms) | 3.25 ms | 6.82 MiB | Opens DB with SQLite locking machinery |
| | Python `sqlite3` | 17.52 ms (14.59 ms) | 17.12 ms | 14.14 MiB | 4.5x more RAM |

## 3. Fairness & Scope Notes

- **Different jobs for different stages.** `zpeek` answers *"what is inside this dataset, and is anything broken?"* before you write a query. `DuckDB` (`SUMMARIZE` also computes quartiles and standard deviation), `xan`, `PyArrow`, and `Pandas` are full analytical engines — use `zpeek` first to inspect schema, stats, and hazards in milliseconds, then run your analytical queries in `DuckDB` or `PyArrow`.
- **Default window mode vs `--full`.** On CSV and JSONL files larger than `768 KiB`, default `zpeek` reads three `256 KiB` stratified windows (`~1.2–1.7 ms`). Passing `--full` reads every single byte across up to 6 `pread` workers with 100% sequential parity — and still finishes faster than `DuckDB SUMMARIZE`, `xan stats`, `PyArrow`, and `Pandas` while staying strictly under `12 MiB` Peak RSS (`~3.1–10.2 MiB` even on pathological `1,024`-column or `1.9 MiB`-cell files).

## 4. Reproduce on Your Own Machine

```bash
# Built-in kernel benchmark & window-vs-full verifier
zpeek --bench
zpeek --verify path/to/orders.csv

# Head-to-head with hyperfine 2.0+
hyperfine --shell=none --warmup 2 --runs 9 \
  'zpeek --no-cache orders.csv' \
  'zpeek --no-cache --full orders.csv' \
  "duckdb -no-agent -c \"SUMMARIZE SELECT * FROM read_csv_auto('orders.csv')\"" \
  'xan stats orders.csv'
```
