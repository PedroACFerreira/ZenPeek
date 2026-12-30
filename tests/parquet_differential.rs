use std::{fs, process::Command};

use zenpeek::{inspect_target, sys::TestScratchDir};

#[test]
fn parquet_matches_duckdb_ground_truth_across_codecs_and_hive_shards() {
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
