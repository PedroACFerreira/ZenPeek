use std::process::Command;

use zenpeek::{inspect_target, sys::TestScratchDir};

fn has_ref_tool(bin: &str, args: &[&str]) -> bool {
    let ok = Command::new(bin).args(args).output().is_ok_and(|o| o.status.success());
    if !ok && std::env::var_os("ZPEEK_REQUIRE_REF_TOOLS").is_some_and(|v| v == "1") {
        panic!("{bin} is required when ZPEEK_REQUIRE_REF_TOOLS=1");
    }
    ok
}

#[test]
fn arrow_feather_ipc_stream_and_duckdb_match_ground_truth() {
    let scratch = TestScratchDir::new("arrow-duck");
    if has_ref_tool("python3", &["-c", "import pyarrow"]) {
        let feather_p = scratch.path().join("metrics.feather");
        let stream_p = scratch.path().join("metrics.arrows");

        let py = format!(
            r#"
import pyarrow as pa
import pyarrow.ipc as ipc

tbl = pa.table({{
    "step": pa.array([1, 2, 3, 4], type=pa.int64()),
    "loss": pa.array([1.25, 0.75, None, 0.125], type=pa.float64()),
    "tag": pa.array(["warmup", "train", "train", "eval"], type=pa.string()),
    "converged": pa.array([False, False, False, True], type=pa.bool_()),
}})
with pa.OSFile({:?}, "wb") as sink:
    with ipc.new_file(sink, tbl.schema) as writer:
        writer.write_table(tbl)
with pa.OSFile({:?}, "wb") as sink:
    with ipc.new_stream(sink, tbl.schema) as writer:
        writer.write_table(tbl)
"#,
            feather_p.display().to_string(),
            stream_p.display().to_string()
        );
        let pst = Command::new("python3").args(["-c", &py]).status().expect("python3 + pyarrow");
        assert!(pst.success());

        for (path, expected_fmt) in [(&feather_p, "arrow_ipc"), (&stream_p, "arrow_stream")] {
            let xr = inspect_target(path, false, false).unwrap();
            assert_eq!(xr.format, expected_fmt);
            assert_eq!(xr.tables[0].row_count, Some(4));
            assert_eq!(xr.tables[0].columns.len(), 4);
            assert_eq!(xr.tables[0].columns[0].name, "step");
            assert_eq!(xr.tables[0].columns[1].name, "loss");
            assert_eq!(xr.tables[0].columns[1].null_count, Some(1));
            assert_eq!(xr.tables[0].sample_rows.len(), 3);
            assert_eq!(xr.tables[0].sample_rows[0][2], "warmup");
        }
    }

    // DuckDB database file
    if !has_ref_tool("duckdb", &["--version"]) {
        return;
    }
    let duck_p = scratch.path().join("warehouse.duckdb");
    let dsql = "
        CREATE TABLE runs (run_id INTEGER, model VARCHAR, score DOUBLE);
        INSERT INTO runs VALUES (1, 'grok', 0.98), (2, 'opus', 0.96), (3, 'gemini', 0.95);
    ";
    let dst = Command::new("duckdb").arg(&duck_p).args(["-c", dsql]).status().unwrap();
    assert!(dst.success());

    let dxr = inspect_target(&duck_p, false, false).unwrap();
    assert_eq!(dxr.format, "duckdb");
    assert_eq!(dxr.tables[0].name, "runs");
    assert_eq!(dxr.tables[0].row_count, Some(3));
    assert_eq!(dxr.tables[0].columns.len(), 3);
}
