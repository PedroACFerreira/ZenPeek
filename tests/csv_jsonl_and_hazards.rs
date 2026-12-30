use std::{fs, io::Write};

use flate2::{Compression, write::GzEncoder};
use zenpeek::{diff::diff_datasets, inspect_target, sys::TestScratchDir};

#[test]
fn pclmulqdq_csv_quoted_newlines_and_all_pipeline_hazards() {
    let scratch = TestScratchDir::new("csv-haz");

    // 1. Quoted commas, escaped quotes `""`, and multiline quoted cells + BOM + mixed CRLF + sentinel + ragged row
    let mut dirty_csv = Vec::new();
    dirty_csv.extend_from_slice(b"\xef\xbb\xbfid,note,amount\r\n");
    dirty_csv.extend_from_slice(b"1,\"hello, \"\"world\"\"\nsecond line\",100\n");
    dirty_csv.extend_from_slice(b"2,normal,N/A\n");
    dirty_csv.extend_from_slice(b"3,extra,200,unexpected_col\n");
    let csv_p = scratch.path().join("dirty.csv");
    fs::write(&csv_p, &dirty_csv).unwrap();

    let xr = inspect_target(&csv_p, true, false).unwrap();
    assert_eq!(xr.format, "csv");
    assert_eq!(xr.tables[0].row_count, Some(3));
    let codes: Vec<&str> = xr.hazards.iter().map(|h| h.code).collect();
    assert!(codes.contains(&"BOM_PREFIX"), "got {codes:?}");
    assert!(codes.contains(&"MIXED_CRLF"), "got {codes:?}");
    assert!(codes.contains(&"TYPE_DRIFT_SENTINEL"), "got {codes:?}");
    assert!(codes.contains(&"RAGGED_COLUMNS"), "got {codes:?}");

    // 2. JSONL with lone UTF-16 surrogate, wide cell (>4 KB), embedded NUL, and truncated gzip
    let jsonl_p = scratch.path().join("events.jsonl");
    let big_blob = "X".repeat(5_000);
    let jsonl_raw = format!(
        "{{\"id\":1,\"text\":\"bad \\ud800 surrogate\",\"blob\":\"{big_blob}\"}}\n{{\"id\":\"str_drift\",\"text\":\"ok\",\"extra\":true}}\n"
    );
    let mut bytes = jsonl_raw.into_bytes();
    bytes.push(0); // trailing NUL hazard
    fs::write(&jsonl_p, &bytes).unwrap();

    let jxr = inspect_target(&jsonl_p, true, false).unwrap();
    let jcodes: Vec<&str> = jxr.hazards.iter().map(|h| h.code).collect();
    assert!(jcodes.contains(&"LONE_SURROGATE"), "got {jcodes:?}");
    assert!(jcodes.contains(&"WIDE_CELL_TRAP"), "got {jcodes:?}");
    assert!(jcodes.contains(&"EMBEDDED_NUL"), "got {jcodes:?}");
    assert!(jcodes.contains(&"SCHEMA_DRIFT"), "got {jcodes:?}");

    // 3. Truncated `.csv.gz` recovery without panic
    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    writeln!(enc, "a,b\n1,2\n3,4").unwrap();
    let gz_bytes = enc.finish().unwrap();
    let trunc_gz = scratch.path().join("cut.csv.gz");
    fs::write(&trunc_gz, &gz_bytes[..gz_bytes.len() - 6]).unwrap();
    let txr = inspect_target(&trunc_gz, true, false).unwrap();
    assert!(txr.hazards.iter().any(|h| h.code == "TRUNCATED_TRAILER"));

    // 4. `zpeek diff` contract audit
    let v1_p = scratch.path().join("v1.csv");
    let v2_p = scratch.path().join("v2.csv");
    fs::write(&v1_p, b"id,price,legacy\n1,10.5,a\n2,20.0,b\n").unwrap();
    fs::write(&v2_p, b"id,price,currency\n1,N/A,USD\n2,,USD\n3,30.0,EUR\n").unwrap();
    let x1 = inspect_target(&v1_p, true, false).unwrap();
    let x2 = inspect_target(&v2_p, true, false).unwrap();
    let diff = diff_datasets(&x1, &x2);
    assert!(diff.deltas.iter().any(|c| c.kind == "removed_column" && c.target == "legacy"));
    assert!(diff.deltas.iter().any(|c| c.kind == "added_column" && c.target == "currency"));
}
