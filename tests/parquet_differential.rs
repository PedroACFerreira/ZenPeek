use std::{fs, process::Command};

use zenpeek::{inspect_target, sys::TestScratchDir};

fn has_duckdb() -> bool {
    let ok = Command::new("duckdb").arg("--version").output().is_ok_and(|o| o.status.success());
    if !ok && std::env::var_os("ZPEEK_REQUIRE_REF_TOOLS").is_some_and(|v| v == "1") {
        panic!("duckdb is required when ZPEEK_REQUIRE_REF_TOOLS=1");
    }
    ok
}

#[test]
fn parquet_matches_duckdb_ground_truth_across_codecs_and_hive_shards() {
    if !has_duckdb() {
        return;
    }
    let scratch = TestScratchDir::new("pq-diff");

    for codec in ["SNAPPY", "ZSTD", "GZIP", "UNCOMPRESSED"] {
        let pq_path = scratch.path().join(format!("sample_{}.parquet", codec.to_lowercase()));
        let sql = format!(
            "COPY (
                SELECT
                    i::BIGINT AS id,
                    CASE WHEN i % 5 = 0 THEN NULL ELSE 'tier_' || (i % 4)::VARCHAR END AS tier,
                    (i * 1.5)::DOUBLE AS amount,
                    (i % 2 = 0) AS active
                FROM range(1, 251) t(i)
            ) TO '{}' (FORMAT PARQUET, COMPRESSION {});",
            pq_path.display(),
            codec
        );
        let st = Command::new("duckdb").args(["-c", &sql]).status().expect("duckdb installed");
        assert!(st.success(), "duckdb failed for codec {codec}");

        let xray = inspect_target(&pq_path, false, false).unwrap();
        assert_eq!(xray.format, "parquet");
        assert_eq!(xray.tables.len(), 1);
        let tbl = &xray.tables[0];
        assert_eq!(tbl.row_count, Some(250), "exact row count mismatch for {codec}");
        assert!(tbl.row_count_exact);
        assert_eq!(tbl.columns.len(), 4);
        assert_eq!(tbl.columns[0].name, "id");
        assert_eq!(tbl.columns[0].null_count, Some(0));
        assert_eq!(tbl.columns[0].min_val.as_deref(), Some("1"));
        assert_eq!(tbl.columns[0].max_val.as_deref(), Some("250"));
        assert_eq!(tbl.columns[1].name, "tier");
        assert_eq!(tbl.columns[1].null_count, Some(50));
        assert_eq!(tbl.sample_rows.len(), 3, "3 decoded sample rows for {codec}");
        assert_eq!(tbl.sample_rows[0][0], "1");
    }

    // Multi-shard Hive directory + cross-shard SCHEMA_DRIFT detection
    let ds_dir = scratch.path().join("events_lake");
    let p1 = ds_dir.join("dt=2026-12-28");
    let p2 = ds_dir.join("dt=2026-12-29");
    fs::create_dir_all(&p1).unwrap();
    fs::create_dir_all(&p2).unwrap();

    let sql1 = format!(
        "COPY (SELECT 1::BIGINT AS id, 'ok'::VARCHAR AS status) TO '{}' (FORMAT PARQUET);",
        p1.join("part-0.parquet").display()
    );
    let sql2 = format!(
        "COPY (SELECT 2::BIGINT AS id, 404::BIGINT AS status, 'extra'::VARCHAR AS note) TO '{}' (FORMAT PARQUET);",
        p2.join("part-1.parquet").display()
    );
    assert!(Command::new("duckdb").args(["-c", &sql1]).status().unwrap().success());
    assert!(Command::new("duckdb").args(["-c", &sql2]).status().unwrap().success());

    let lake = inspect_target(&ds_dir, false, false).unwrap();
    assert_eq!(lake.format, "parquet_dir");
    assert_eq!(lake.shard_count, 2);
    assert_eq!(lake.tables[0].row_count, Some(2));
    assert!(lake.partition_keys.contains(&"dt".to_string()));
    assert!(
        lake.hazards.iter().any(|h| h.code == "SCHEMA_DRIFT"),
        "expected cross-shard SCHEMA_DRIFT hazard, got: {:?}",
        lake.hazards
    );
}

#[test]
fn multi_rg_partial_stats_invalidates_missing_rg_but_preserves_all_null_rg() {
    fn push_uvar(v: &mut Vec<u8>, mut n: u64) {
        while n >= 0x80 {
            v.push(((n as u8) & 0x7f) | 0x80);
            n >>= 7;
        }
        v.push(n as u8);
    }
    fn push_zz32(v: &mut Vec<u8>, n: i32) {
        push_uvar(v, ((n << 1) ^ (n >> 31)) as u32 as u64);
    }
    fn push_zz64(v: &mut Vec<u8>, n: i64) {
        push_uvar(v, ((n << 1) ^ (n >> 63)) as u64);
    }
    fn push_bin(v: &mut Vec<u8>, s: &[u8]) {
        push_uvar(v, s.len() as u64);
        v.extend_from_slice(s);
    }
    fn encode_col_chunk(
        num_values: i64,
        stats: Option<(Option<i64>, Option<i64>, Option<i64>)>,
    ) -> Vec<u8> {
        let mut c = Vec::new();
        c.push(0x3c);
        c.push(0x15);
        push_zz32(&mut c, 2);
        c.push(0x29);
        c.push(0x18);
        push_bin(&mut c, b"a");
        c.push(0x15);
        push_zz32(&mut c, 0);
        c.push(0x16);
        push_zz64(&mut c, num_values);
        c.push(0x16);
        push_zz64(&mut c, 32);
        c.push(0x16);
        push_zz64(&mut c, 32);
        c.push(0x26);
        push_zz64(&mut c, 4);
        if let Some((nc, mn, mx)) = stats {
            c.push(0x3c);
            let mut prev = 0i16;
            if let Some(n) = nc {
                c.push((((3 - prev) as u8) << 4) | 6);
                push_zz64(&mut c, n);
                prev = 3;
            }
            if let Some(x) = mx {
                c.push((((5 - prev) as u8) << 4) | 8);
                push_bin(&mut c, &x.to_le_bytes());
                prev = 5;
            }
            if let Some(m) = mn {
                c.push((((6 - prev) as u8) << 4) | 8);
                push_bin(&mut c, &m.to_le_bytes());
            }
            c.push(0x00);
        }
        c.push(0x00);
        c.push(0x00);
        c
    }
    fn wrap_two_rg_parquet(rg1_stats: Option<(Option<i64>, Option<i64>, Option<i64>)>) -> Vec<u8> {
        let mut f = Vec::new();
        f.push(0x15);
        push_zz32(&mut f, 1);
        f.push(0x19);
        f.push(0x2c);
        f.push(0x48);
        push_bin(&mut f, b"schema");
        f.push(0x15);
        push_zz32(&mut f, 1);
        f.push(0x00);
        f.push(0x15);
        push_zz32(&mut f, 2);
        f.push(0x25);
        push_zz32(&mut f, 1);
        f.push(0x18);
        push_bin(&mut f, b"a");
        f.push(0x00);
        f.push(0x16);
        push_zz64(&mut f, 8);
        f.push(0x19);
        f.push(0x2c);
        for stats in [Some((Some(1), Some(10), Some(40))), rg1_stats] {
            f.push(0x19);
            f.push(0x1c);
            f.extend_from_slice(&encode_col_chunk(4, stats));
            f.push(0x16);
            push_zz64(&mut f, 32);
            f.push(0x16);
            push_zz64(&mut f, 4);
            f.push(0x00);
        }
        f.push(0x00);

        let mut pq = Vec::with_capacity(f.len() + 12);
        pq.extend_from_slice(b"PAR1");
        pq.extend_from_slice(&f);
        pq.extend_from_slice(&(f.len() as u32).to_le_bytes());
        pq.extend_from_slice(b"PAR1");
        pq
    }

    let scratch = TestScratchDir::new("pq-multirg");
    let p_missing = scratch.path().join("missing.parquet");
    fs::write(&p_missing, wrap_two_rg_parquet(None)).unwrap();
    let xr_m = inspect_target(&p_missing, false, false).unwrap();
    let col_m = &xr_m.tables[0].columns[0];
    assert_eq!(col_m.null_count, None);
    assert_eq!(col_m.null_pct, None);
    assert_eq!(col_m.min_val, None);
    assert_eq!(col_m.max_val, None);

    let p_allnull = scratch.path().join("allnull.parquet");
    fs::write(&p_allnull, wrap_two_rg_parquet(Some((Some(4), None, None)))).unwrap();
    let xr_n = inspect_target(&p_allnull, false, false).unwrap();
    let col_n = &xr_n.tables[0].columns[0];
    assert_eq!(col_n.null_count, Some(5));
    assert_eq!(col_n.min_val.as_deref(), Some("10"));
    assert_eq!(col_n.max_val.as_deref(), Some("40"));

    // RLE booleans (DataPage v2), INT96 timestamps, UUID logical type, and Delta `_delta_log` skip
    let py_ok = Command::new("python3")
        .args(["-c", "import pyarrow"])
        .output()
        .is_ok_and(|o| o.status.success());
    if py_ok {
        let delta_dir = scratch.path().join("delta_tbl");
        let delta_log = delta_dir.join("_delta_log");
        fs::create_dir_all(&delta_log).unwrap();
        let data_pq = delta_dir.join("part-00000.parquet");
        let ckpt_pq = delta_log.join("00000000000000000010.checkpoint.parquet");
        let py = format!(
            r#"
import datetime as dt, uuid, pyarrow as pa, pyarrow.parquet as pq
u1 = uuid.UUID("12345678-1234-5678-1234-567812345678")
u2 = uuid.UUID("87654321-4321-8765-4321-876543218765")
tbl = pa.table({{
    "flag": pa.array([True, False, True], type=pa.bool_()),
    "uid": pa.array([u1.bytes, u2.bytes, u1.bytes], type=pa.uuid()),
    "ts_naive": pa.array([dt.datetime(2026, 12, 30, 9, 30, 0)] * 3, type=pa.timestamp("ns")),
}})
pq.write_table(tbl, {:?}, data_page_version="2.0", use_dictionary=False)
tbl96 = pa.table({{
    "ts96": pa.array([dt.datetime(2026, 12, 30, 9, 30, 0)] * 2, type=pa.timestamp("ns")),
}})
pq.write_table(tbl96, {:?}, use_deprecated_int96_timestamps=True)
"#,
            data_pq.display().to_string(),
            ckpt_pq.display().to_string(),
        );
        assert!(Command::new("python3").args(["-c", &py]).status().unwrap().success());

        let xr_delta = inspect_target(&delta_dir, false, false).unwrap();
        assert_eq!(xr_delta.shard_count, 1, "_delta_log checkpoint parquet must be skipped");
        assert_eq!(xr_delta.tables[0].row_count, Some(3));
        assert_eq!(xr_delta.tables[0].sample_rows[0][0], "true");
        assert_eq!(xr_delta.tables[0].sample_rows[1][0], "false");
        assert_eq!(xr_delta.tables[0].sample_rows[0][1], "12345678-1234-5678-1234-567812345678");
        assert!(!xr_delta.tables[0].sample_rows[0][2].ends_with('Z'));

        let xr_96 = inspect_target(&ckpt_pq, false, false).unwrap();
        assert_eq!(xr_96.tables[0].row_count, Some(2));
        assert!(xr_96.tables[0].sample_rows[0][0].starts_with("2026-12-30"));
    }
}
