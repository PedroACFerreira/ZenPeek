use std::fs;
use std::io::Write as _;
use std::process::Command;

use zenpeek::{
    cli::parse_args_os,
    jsonl::xray_jsonl_reader,
    render::{OutputMode, RenderFilter, render_xray},
    sys::TestScratchDir,
    tools::inspect_target,
};

fn has_ref_tool(bin: &str, args: &[&str]) -> bool {
    let ok = Command::new(bin).args(args).output().is_ok_and(|o| o.status.success());
    if !ok && std::env::var_os("ZPEEK_REQUIRE_REF_TOOLS").is_some_and(|v| v == "1") {
        panic!("{bin} is required when ZPEEK_REQUIRE_REF_TOOLS=1");
    }
    ok
}

fn zpeek_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_zpeek"));
    cmd.env("ZPEEK_NO_AUTO_UPDATE", "1").env("NO_COLOR", "1").env_remove("ZPEEK_TELEMETRY");
    cmd
}

#[test]
fn speculative_parallel_csv_odd_and_even_quote_stripes_and_leading_zero_ids() {
    let scratch = TestScratchDir::new("r1-parallel-csv");
    let csv_path = scratch.path().join("stripes.csv");
    let mut buf = Vec::with_capacity(1_400_000);
    buf.extend_from_slice(b"zip_code,note,amount\n");

    let mut expected_rows = 0u64;
    // Build > 1.2 MiB with multiline quoted fields spanning 256 KiB stripe boundaries
    // so both even-quote and odd-quote speculative stripes are exercised and repaired.
    while buf.len() < 1_250_000 {
        let zip = if expected_rows % 3 == 0 { "00742" } else { "94107" };
        if expected_rows % 17 == 5 {
            writeln!(
                buf,
                "{zip},\"line alpha {}\nline beta \"\"escaped\"\" {}\",12.50",
                expected_rows,
                "x".repeat(96)
            )
            .unwrap();
        } else {
            writeln!(buf, "{zip},\"plain-{}-{}\",42.00", expected_rows, "y".repeat(64)).unwrap();
        }
        expected_rows += 1;
    }
    fs::write(&csv_path, &buf).unwrap();

    let xray = inspect_target(&csv_path, true, false).unwrap();
    let seq = zenpeek::tabular::xray_csv_streaming(
        csv_path.display().to_string(),
        "stripes".into(),
        buf.len() as u64,
        &mut std::io::Cursor::new(&buf[..]),
        Some(b','),
        true,
    )
    .unwrap();
    let tbl = &xray.tables[0];
    assert_eq!(tbl.row_count, Some(expected_rows));
    assert!(tbl.row_count_exact);
    assert_eq!(format!("{:?}", tbl.columns), format!("{:?}", seq.tables[0].columns));
    assert_eq!(format!("{:?}", xray.hazards), format!("{:?}", seq.hazards));
    assert!(xray.hazards.iter().any(|h| h.code == "LEADING_ZERO_ID"));
    assert_eq!(tbl.columns[0].null_count, Some(0));
    assert_eq!(tbl.columns[2].min_val.as_deref(), Some("12.5"));
    assert_eq!(tbl.columns[2].max_val.as_deref(), Some("42"));
}

#[test]
fn utf16_and_cr_only_csv_and_json_array_and_duplicate_keys() {
    let scratch = TestScratchDir::new("r1-encodings-json");

    // 1. UTF-16LE CSV with BOM
    let u16_csv = scratch.path().join("utf16le.csv");
    let text = "id,city\n1,Zürich\n2,São Paulo\n3,Tokyo\n";
    let mut u16_bytes = vec![0xff, 0xfe];
    for u in text.encode_utf16() {
        u16_bytes.extend_from_slice(&u.to_le_bytes());
    }
    fs::write(&u16_csv, &u16_bytes).unwrap();
    let x_u16 = inspect_target(&u16_csv, true, false).unwrap();
    assert_eq!(x_u16.format, "csv");
    assert_eq!(x_u16.tables[0].row_count, Some(3));
    assert!(x_u16.hazards.iter().any(|h| h.code == "BOM_PREFIX"));

    // 2. Classic Mac CR-only CSV
    let cr_csv = scratch.path().join("mac_cr.csv");
    fs::write(&cr_csv, b"a,b\r10,20\r30,40\r").unwrap();
    let x_cr = inspect_target(&cr_csv, true, false).unwrap();
    assert_eq!(x_cr.tables[0].row_count, Some(2));
    assert!(x_cr.hazards.iter().any(|h| h.code == "CR_ONLY_LINE_ENDINGS"));

    // 3. Top-level JSON array `[ {...}, {...} ]` + non-finite number + duplicate keys
    let arr_json = scratch.path().join("records.json");
    fs::write(
        &arr_json,
        br#"[
  {"id": 1, "id": 2, "score": 9.5, "tag": "alpha"},
  {"id": 3, "score": NaN, "tag": "beta"}
]"#,
    )
    .unwrap();
    let x_arr = inspect_target(&arr_json, true, false).unwrap();
    assert_eq!(x_arr.tables[0].row_count, Some(2));
    assert!(x_arr.hazards.iter().any(|h| h.code == "NONFINITE_NUMBER"));
    let id_col = x_arr.tables[0].columns.iter().find(|c| c.name == "id").unwrap();
    assert_eq!(id_col.null_count, Some(0));

    // 4. Pretty-printed single JSON object -> NON_TABULAR_JSON hazard
    let doc_json = scratch.path().join("config.json");
    fs::write(&doc_json, b"{\n  \"version\": 1,\n  \"name\": \"demo\"\n}\n").unwrap();
    let x_doc = inspect_target(&doc_json, true, false).unwrap();
    assert!(x_doc.hazards.iter().any(|h| h.code == "NON_TABULAR_JSON"));

    // 5. `--llm` mode is strictly 7-bit ASCII even on Unicode values & hazard messages
    let mut llm_out = Vec::new();
    render_xray(
        &x_u16,
        &RenderFilter { sample_limit: 3, ..Default::default() },
        OutputMode::Llm,
        &mut llm_out,
    )
    .unwrap();
    assert!(llm_out.iter().all(|&b| b <= 0x7f), "expected strict 7-bit ASCII in --llm mode");
}

#[test]
fn feather_v2_lz4_zstd_dict_and_parquet_delta_encodings() {
    if !has_ref_tool("python3", &["-c", "import pyarrow, pyarrow.feather, pyarrow.parquet"]) {
        return;
    }
    let scratch = TestScratchDir::new("r1-arrow-parquet");
    let py = r#"
import os, sys, datetime, decimal, struct
import pyarrow as pa
import pyarrow.feather as pf
import pyarrow.parquet as pq

def f16_arr(vals):
    buf = pa.py_buffer(struct.pack(f"<{len(vals)}e", *vals))
    return pa.Array.from_buffers(pa.float16(), len(vals), [None, buf])

root = sys.argv[1]

# 1. Feather v2 with LZ4 & ZSTD + dictionary column BEFORE string column + rich types
tbl = pa.table({
    "cat": pa.array(["north", "south", "north", "west"], type=pa.dictionary(pa.int8(), pa.string())),
    "after_dict": pa.array(["ok-0", "ok-1", "ok-2", "ok-3"], type=pa.string()),
    "d32": pa.array([datetime.date(2026, 1, 15), datetime.date(2026, 6, 30), None, datetime.date(2026, 12, 31)], type=pa.date32()),
    "ts_utc": pa.array([1767225600000000, 1767312000000000, 1767398400000000, 1767484800000000], type=pa.timestamp("us", tz="UTC")),
    "dec": pa.array([decimal.Decimal("-12.34"), decimal.Decimal("0.05"), decimal.Decimal("99.99"), decimal.Decimal("1.00")], type=pa.decimal128(10, 2)),
    "f16": f16_arr([1.5, -2.25, 0.0, 4.0]),
})
pf.write_feather(tbl, os.path.join(root, "comp_lz4.feather"), compression="lz4")
pf.write_feather(tbl, os.path.join(root, "comp_zstd.feather"), compression="zstd")

# 2. Parquet directory with _delta_log + _SUCCESS + RLE/DELTA/BYTE_STREAM_SPLIT/FLOAT16
ds_dir = os.path.join(root, "delta_ds")
os.makedirs(os.path.join(ds_dir, "_delta_log"), exist_ok=True)
with open(os.path.join(ds_dir, "_delta_log", "00000.json"), "w") as f:
    f.write('{"commitInfo":{}}\n')
with open(os.path.join(ds_dir, "_SUCCESS"), "w") as f:
    f.write("")

pq_tbl = pa.table({
    "flag": pa.array([True, False, True, True, False]),
    "txt": pa.array(["alpha", "alpine", "albatross", "beta", "gamma"]),
    "val": pa.array([1.25, 2.5, 3.75, 4.0, -0.5], type=pa.float64()),
    "half": f16_arr([0.5, 1.5, 2.5, 3.5, 4.5]),
})
pq.write_table(
    pq_tbl,
    os.path.join(ds_dir, "part-0000.parquet"),
    use_dictionary=False,
    column_encoding={"txt": "DELTA_BYTE_ARRAY", "val": "BYTE_STREAM_SPLIT"},
)
"#;
    let st = Command::new("python3").args(["-c", py]).arg(scratch.path()).status().unwrap();
    assert!(st.success());

    for fname in ["comp_lz4.feather", "comp_zstd.feather"] {
        let xr = inspect_target(&scratch.path().join(fname), false, false).unwrap();
        let t = &xr.tables[0];
        assert_eq!(t.row_count, Some(4));
        assert_eq!(t.sample_rows.len(), 3, "expected decompressed samples for {fname}");
        // Column 0 (`cat` dict<utf8>) decodes real DictionaryBatch strings, and column 1 (`after_dict`) stays aligned!
        assert_eq!(t.sample_rows[0][0], "north");
        assert_eq!(t.sample_rows[1][0], "south");
        assert_eq!(t.sample_rows[0][1], "ok-0");
        assert_eq!(t.sample_rows[2][2], "NULL");
        assert!(t.sample_rows[0][3].ends_with('Z'));
        assert_eq!(t.sample_rows[0][4], "-12.34");
        assert_eq!(t.sample_rows[0][5], "1.5");
    }

    let pq_xr = inspect_target(&scratch.path().join("delta_ds"), false, false).unwrap();
    let pt = &pq_xr.tables[0];
    assert_eq!(pt.row_count, Some(5));
    assert_eq!(pt.sample_rows.len(), 3);
    assert_eq!(pt.sample_rows[0][0], "true");
    assert_eq!(pt.sample_rows[2][1], "albatross");
    assert_eq!(pt.sample_rows[0][2], "1.25");
    assert_eq!(pt.sample_rows[0][3], "0.5");
}

#[test]
fn sqlite_without_rowid_samples_and_hot_journal_and_duckdb_schemas() {
    let scratch = TestScratchDir::new("r1-sqlite-duckdb");

    if has_ref_tool("sqlite3", &["--version"]) {
        let db = scratch.path().join("wor.sqlite");
        let sql = "
            CREATE TABLE wor_items (
                tenant TEXT NOT NULL,
                code INTEGER NOT NULL,
                label TEXT NOT NULL,
                PRIMARY KEY (code, tenant)
            ) WITHOUT ROWID;
            INSERT INTO wor_items (tenant, code, label) VALUES ('acme', 10, 'widget'), ('globex', 20, 'gear');
        ";
        assert!(Command::new("sqlite3").arg(&db).arg(sql).status().unwrap().success());
        // Plant non-zero hot rollback journal header alongside `wor.sqlite`
        let mut jhdr = vec![0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];
        jhdr.extend_from_slice(&1u32.to_be_bytes()); // page count = 1 (active!)
        jhdr.resize(512, 0);
        fs::write(scratch.path().join("wor.sqlite-journal"), &jhdr).unwrap();

        let xr = inspect_target(&db, false, true).unwrap();
        assert_eq!(xr.cache_status, "bypassed");
        assert!(xr.hazards.iter().any(|h| h.code == "HOT_ROLLBACK_JOURNAL"));
        let tbl = xr.tables.iter().find(|t| t.name == "wor_items").unwrap();
        assert_eq!(tbl.row_count, Some(2));
        assert_eq!(tbl.sample_rows.len(), 2);
        // DDL order is (tenant, code, label) whereas PK order on disk is (code, tenant, label)!
        assert_eq!(tbl.sample_rows[0], vec!["acme", "10", "widget"]);
    }

    if has_ref_tool("duckdb", &["--version"]) {
        let ddb = scratch.path().join("multi.duckdb");
        let sql = "
            CREATE SCHEMA analytics;
            CREATE TABLE analytics.events (id INTEGER, kind VARCHAR);
            INSERT INTO analytics.events VALUES (1, 'click'), (2, 'signup');
        ";
        assert!(
            Command::new("duckdb")
                .env_remove("CURSOR_AGENT")
                .arg(&ddb)
                .args(["-c", sql])
                .status()
                .unwrap()
                .success()
        );
        fs::write(scratch.path().join("multi.duckdb.wal"), b"uncheckpointed wal bytes").unwrap();

        let xr = inspect_target(&ddb, false, true).unwrap();
        assert_eq!(xr.cache_status, "bypassed");
        assert!(xr.hazards.iter().any(|h| h.code == "WAL_UNCHECKPOINTED"));
        assert!(xr.tables.iter().any(|t| t.name == "analytics.events" && t.row_count == Some(2)));
    }
}

#[test]
fn cli_json_envelope_table_missing_non_utf8_os_args_and_telemetry_rotation() {
    let scratch = TestScratchDir::new("r1-cli-telem");
    let cache_dir = scratch.path().join("cache");
    fs::create_dir_all(&cache_dir).unwrap();

    let csv_a = scratch.path().join("a.csv");
    let csv_b = scratch.path().join("b.csv");
    fs::write(&csv_a, b"id,val\n1,10\n2,20\n").unwrap();
    fs::write(&csv_b, b"id,val,extra\n1,10,x\n").unwrap();

    // 1. Missing `--table` exits with code 1
    let miss = zpeek_bin()
        .env("ZPEEK_CACHE_DIR", &cache_dir)
        .args(["--table", "does_not_exist"])
        .arg(&csv_a)
        .output()
        .unwrap();
    assert_eq!(miss.status.code(), Some(1));

    // 2. JSON envelope consistency (`"schema_version":1,"tool":"zpeek"`) across subcommands & boundaries
    let pdf = scratch.path().join("doc.pdf");
    fs::write(&pdf, b"%PDF-1.7\n1 0 obj\n").unwrap();
    let pdf_out =
        zpeek_bin().env("ZPEEK_CACHE_DIR", &cache_dir).arg("--json").arg(&pdf).output().unwrap();
    assert_eq!(pdf_out.status.code(), Some(3));
    let pdf_json = String::from_utf8(pdf_out.stdout).unwrap();
    assert!(pdf_json.starts_with("{\"schema_version\":1,\"tool\":\"zpeek\","));

    for args in [vec!["--doctor", "--json"], vec!["--verify", "--json"], vec!["--bench", "--json"]]
    {
        let o = zpeek_bin().env("ZPEEK_CACHE_DIR", &cache_dir).args(&args).output().unwrap();
        assert!(o.status.success(), "failed args: {args:?}");
        let s = String::from_utf8(o.stdout).unwrap();
        assert!(s.trim().starts_with("{\"schema_version\":1,\"tool\":\"zpeek\","), "got: {s}");
        if args[0] == "--bench" {
            assert!(s.trim().ends_with('}') && s.contains("\"peak_rss_mib\":"), "got: {s}");
        }
    }

    // 3. Telemetry rotation (`telemetry.jsonl.1` + `telemetry.jsonl`) + `diff --json`
    fs::write(
        cache_dir.join("telemetry.jsonl.1"),
        b"{\"ts\":1,\"format\":\"csv\",\"bytes\":100,\"cols\":2,\"hazards\":1,\"us\":500,\"cache\":\"miss\"}\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&cache_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(cache_dir.join("telemetry.jsonl.1"), fs::Permissions::from_mode(0o600))
            .unwrap();
    }

    let diff_out = zpeek_bin()
        .env("ZPEEK_CACHE_DIR", &cache_dir)
        .env("ZPEEK_TELEMETRY", "true")
        .args(["diff", "--json"])
        .arg(&csv_a)
        .arg(&csv_b)
        .output()
        .unwrap();
    assert!(diff_out.status.success());
    let diff_s = String::from_utf8(diff_out.stdout).unwrap();
    assert!(diff_s.starts_with("{\"schema_version\":1,\"tool\":\"zpeek\",\"mode\":\"diff\""));

    let st_out = zpeek_bin()
        .env("ZPEEK_CACHE_DIR", &cache_dir)
        .env("ZPEEK_TELEMETRY", "YES")
        .args(["--stats", "--json"])
        .output()
        .unwrap();
    assert!(st_out.status.success());
    let st_s = String::from_utf8(st_out.stdout).unwrap();
    assert!(st_s.contains("\"runs\":2") && st_s.contains("\"p50_ms\":"), "stats: {st_s}");

    // 4. Non-UTF-8 `OsString` path preservation on Unix (APFS rejects non-UTF-8 filenames)
    #[cfg(unix)]
    {
        use std::ffi::{OsStr, OsString};
        use std::os::unix::ffi::OsStrExt;
        let non_utf8 = scratch.path().join(OsStr::from_bytes(b"raw_\xff_data.csv"));
        let parsed =
            parse_args_os([OsString::from("--json"), non_utf8.as_os_str().to_owned()]).unwrap();
        assert!(parsed.json);
        match fs::write(&non_utf8, b"k,v\n1,ok\n") {
            Ok(()) => {
                let run = zpeek_bin()
                    .env("ZPEEK_CACHE_DIR", &cache_dir)
                    .arg("--json")
                    .arg(&non_utf8)
                    .output()
                    .unwrap();
                assert!(run.status.success());
                let js = String::from_utf8(run.stdout).unwrap();
                assert!(js.contains("\"row_count\":1"));
            }
            Err(_) if cfg!(target_os = "macos") => {}
            Err(e) => panic!("unexpected non-UTF-8 write error: {e}"),
        }
    }

    // Ensure JSONL reader also handles empty/whitespace trailing lines cleanly
    let mut cur = std::io::Cursor::new(&b"{\"a\":1}\n   \n"[..]);
    let jx = xray_jsonl_reader("mem.jsonl".into(), 12, &mut cur, true).unwrap();
    assert_eq!(jx.tables[0].row_count, Some(1));
}

#[test]
fn window_csv_over_768k_skips_blank_lines_and_counts_crlf_accurately() {
    let scratch = TestScratchDir::new("r2-window-crlf");
    let p = scratch.path().join("big_crlf.csv");
    let mut raw = Vec::with_capacity(900 * 1024);
    raw.extend_from_slice(b"\r\n\r\nid,label,score\r\n");
    let mut rows = 0u64;
    while raw.len() < 860 * 1024 {
        rows += 1;
        writeln!(raw, "{rows},item-{rows:06},99.5\r").unwrap();
    }
    fs::write(&p, &raw).unwrap();

    let fast = inspect_target(&p, false, false).unwrap();
    let full = inspect_target(&p, true, false).unwrap();
    assert_eq!(full.tables[0].row_count, Some(rows));
    assert!(full.tables[0].row_count_exact);
    assert_eq!(fast.tables[0].columns[0].name, "id");
    assert!(!fast.tables[0].row_count_exact);
    let est = fast.tables[0].row_count.unwrap() as f64;
    assert!((est - rows as f64).abs() / (rows as f64) < 0.05, "est={est} vs actual={rows}");
}

#[test]
fn exact_512_kib_jsonl_line_split_across_seams_matches_unsplit() {
    struct ChunkedSliceReader<'a> {
        data: &'a [u8],
        pos: usize,
        step: usize,
    }
    impl std::io::Read for ChunkedSliceReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = buf.len().min(self.step).min(self.data.len() - self.pos);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    let mut raw = Vec::with_capacity(560 * 1024);
    raw.extend_from_slice(b"{\"id\":1,\"blob\":\"");
    while raw.len() < 512 * 1024 - 3 {
        raw.push(b'a');
    }
    raw.extend_from_slice(b"\"}\n{\"id\":2,\"blob\":\"ok\"}\n");

    let mut unsplit = std::io::Cursor::new(&raw[..]);
    let x_unsplit =
        xray_jsonl_reader("s.jsonl".into(), raw.len() as u64, &mut unsplit, true).unwrap();
    let mut split = ChunkedSliceReader { data: &raw, pos: 0, step: 7919 };
    let x_split = xray_jsonl_reader("s.jsonl".into(), raw.len() as u64, &mut split, true).unwrap();
    assert_eq!(x_unsplit.tables[0].row_count, Some(2));
    assert_eq!(x_split.tables[0].row_count, Some(2));
    assert_eq!(
        format!("{:?}", x_unsplit.tables[0].columns),
        format!("{:?}", x_split.tables[0].columns)
    );
    assert_eq!(x_unsplit.hazards, x_split.hazards);
}

#[test]
fn round2_arrow_utf8view_uint64_notnull_64k_string_uncomp_neg1_and_dict_samples() {
    if !has_ref_tool("python3", &["-c", "import pyarrow, pyarrow.feather, pyarrow.ipc"]) {
        return;
    }
    let scratch = TestScratchDir::new("r2-arrow-view");
    let py = r#"
import os, sys
import pyarrow as pa
import pyarrow.feather as pf

root = sys.argv[1]
big_str = "BIG-" + ("x" * 70000)
schema = pa.schema([
    pa.field("view_col", pa.string_view(), nullable=True),
    pa.field("u64_nn", pa.uint64(), nullable=False),
    pa.field("cat_col", pa.dictionary(pa.int16(), pa.string()), nullable=True),
    pa.field("huge_txt", pa.string(), nullable=False),
])
tbl = pa.Table.from_arrays([
    pa.array(["tiny-inline", "variadic-long-view-string-payload-01", "short-2"], type=pa.string_view()),
    pa.array([18446744073709551610, 42, 9001], type=pa.uint64()),
    pa.array(["alpha-cat", "beta-cat", "alpha-cat"], type=pa.dictionary(pa.int16(), pa.string())),
    pa.array([big_str, "row-1", "row-2"], type=pa.string()),
], schema=schema)

pf.write_feather(tbl, os.path.join(root, "uncomp_view.feather"), compression="uncompressed")
# Compressed ZSTD Feather v2: small buffers stay incompressible so pyarrow writes `-1` uncompressed_len sentinel!
pf.write_feather(tbl, os.path.join(root, "zstd_view.feather"), compression="zstd")
"#;
    assert!(
        Command::new("python3").args(["-c", py]).arg(scratch.path()).status().unwrap().success()
    );

    for (fname, is_uncomp) in [("uncomp_view.feather", true), ("zstd_view.feather", false)] {
        let xr = inspect_target(&scratch.path().join(fname), false, false).unwrap();
        let t = &xr.tables[0];
        assert_eq!(t.row_count, Some(3));
        assert_eq!(t.columns[0].data_type, "utf8_view");
        assert!(t.columns[0].nullable);
        // FlatBuffers wire defaults: omitted `is_signed=false` and `nullable=false` must be uint64 + NOT NULL!
        assert_eq!(t.columns[1].data_type, "uint64");
        assert!(!t.columns[1].nullable, "expected u64_nn nullable=false in {fname}");
        assert_eq!(t.columns[2].data_type, "dict<utf8>");
        assert!(!t.columns[3].nullable);

        assert_eq!(t.sample_rows.len(), 3);
        assert_eq!(t.sample_rows[0][0], "tiny-inline");
        assert_eq!(t.sample_rows[1][0], "variadic-long-view-string-payload-01");
        assert_eq!(t.sample_rows[0][1], "18446744073709551610");
        assert_eq!(t.sample_rows[1][1], "42");
        assert_eq!(t.sample_rows[0][2], "alpha-cat");
        assert_eq!(t.sample_rows[1][2], "beta-cat");
        // >64 KiB string cell decoded via direct per-row pread (uncompressed) and prefix clamp (compressed)!
        assert!(
            t.sample_rows[0][3].starts_with("BIG-xxxx"),
            "expected >64 KiB sample prefix in {fname} (uncomp={is_uncomp}), got: {}",
            t.sample_rows[0][3]
        );
    }
}

#[test]
fn round2_parquet_v2_rle_bool_bss_over_2mib_dict_at_data_off_and_hive_parent() {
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

    // 1. Pure-Rust Spark/Hive/`fastparquet`-style Parquet with `DICTIONARY_PAGE` at `data_page_offset`
    //    (and `dictionary_page_offset` omitted from `ColumnMetaData`) + `run=1/` parent directory!
    let scratch = TestScratchDir::new("r2-parquet");
    let ds_root = scratch.path().join("run=1").join("lake_root");
    let part_dir = ds_root.join("year=2026").join("region=eu");
    fs::create_dir_all(&part_dir).unwrap();
    let shard_path = part_dir.join("part=0.parquet");

    let mut dict_payload = Vec::new();
    for s in [b"spark-a".as_slice(), b"spark-b", b"spark-c"] {
        dict_payload.extend_from_slice(&(s.len() as u32).to_le_bytes());
        dict_payload.extend_from_slice(s);
    }
    let mut dict_hdr = Vec::new();
    dict_hdr.push(0x15);
    push_zz32(&mut dict_hdr, 2); // page_type = DICTIONARY_PAGE (2)
    dict_hdr.push(0x15);
    push_zz32(&mut dict_hdr, dict_payload.len() as i32);
    dict_hdr.push(0x15);
    push_zz32(&mut dict_hdr, dict_payload.len() as i32);
    dict_hdr.push(0x4c); // field 7 (delta 4): dictionary_page_header
    dict_hdr.push(0x15);
    push_zz32(&mut dict_hdr, 3); // num_values = 3
    dict_hdr.push(0x15);
    push_zz32(&mut dict_hdr, 0); // encoding = PLAIN (0)
    dict_hdr.push(0x00);
    dict_hdr.push(0x00);

    // REQUIRED leaf (max_def=0): bit_width=2, 1 bit-packed group of 8 values (`(1<<1)|1 = 3`), indices [2, 0, 1] => 0b01_00_10 = 0x12, 0x00
    let data_payload = [0x02u8, 0x03, 0x12, 0x00];
    let mut data_hdr = Vec::new();
    data_hdr.push(0x15);
    push_zz32(&mut data_hdr, 0); // page_type = DATA_PAGE (0)
    data_hdr.push(0x15);
    push_zz32(&mut data_hdr, data_payload.len() as i32);
    data_hdr.push(0x15);
    push_zz32(&mut data_hdr, data_payload.len() as i32);
    data_hdr.push(0x2c); // field 5 (delta 2): data_page_header
    data_hdr.push(0x15);
    push_zz32(&mut data_hdr, 3); // num_values = 3
    data_hdr.push(0x15);
    push_zz32(&mut data_hdr, 8); // encoding = RLE_DICTIONARY (8)
    data_hdr.push(0x15);
    push_zz32(&mut data_hdr, 3); // def_encoding = RLE
    data_hdr.push(0x15);
    push_zz32(&mut data_hdr, 3); // rep_encoding = RLE
    data_hdr.push(0x00);
    data_hdr.push(0x00);

    let total_chunk_bytes =
        (dict_hdr.len() + dict_payload.len() + data_hdr.len() + data_payload.len()) as i64;
    let mut footer = Vec::new();
    footer.push(0x15);
    push_zz32(&mut footer, 1); // version = 1
    footer.push(0x19);
    footer.push(0x2c); // schema: list of 2 structs
    footer.push(0x48);
    push_bin(&mut footer, b"schema");
    footer.push(0x15);
    push_zz32(&mut footer, 1);
    footer.push(0x00);
    footer.push(0x15);
    push_zz32(&mut footer, 6); // type = BYTE_ARRAY (6)
    footer.push(0x25);
    push_zz32(&mut footer, 0); // repetition_type = REQUIRED (0)
    footer.push(0x18);
    push_bin(&mut footer, b"tag");
    footer.push(0x15);
    push_zz32(&mut footer, 0); // converted_type = UTF8 (0)
    footer.push(0x00);
    footer.push(0x16);
    push_zz64(&mut footer, 3); // num_rows = 3
    footer.push(0x19);
    footer.push(0x1c); // row_groups: list of 1 struct
    footer.push(0x19);
    footer.push(0x1c); // columns: list of 1 ColumnChunk
    footer.push(0x3c); // field 3: meta_data
    footer.push(0x15);
    push_zz32(&mut footer, 6); // type = BYTE_ARRAY
    footer.push(0x29);
    footer.push(0x18);
    push_bin(&mut footer, b"tag");
    footer.push(0x15);
    push_zz32(&mut footer, 0); // codec = UNCOMPRESSED
    footer.push(0x16);
    push_zz64(&mut footer, 3); // num_values = 3
    footer.push(0x16);
    push_zz64(&mut footer, total_chunk_bytes);
    footer.push(0x16);
    push_zz64(&mut footer, total_chunk_bytes);
    footer.push(0x26);
    push_zz64(&mut footer, 4); // data_page_offset = 4 (points to DICTIONARY_PAGE; dictionary_page_offset omitted!)
    footer.push(0x00);
    footer.push(0x00);
    footer.push(0x16);
    push_zz64(&mut footer, total_chunk_bytes);
    footer.push(0x16);
    push_zz64(&mut footer, 3);
    footer.push(0x00);
    footer.push(0x00);

    let mut pq_bytes = Vec::new();
    pq_bytes.extend_from_slice(b"PAR1");
    pq_bytes.extend_from_slice(&dict_hdr);
    pq_bytes.extend_from_slice(&dict_payload);
    pq_bytes.extend_from_slice(&data_hdr);
    pq_bytes.extend_from_slice(&data_payload);
    pq_bytes.extend_from_slice(&footer);
    pq_bytes.extend_from_slice(&(footer.len() as u32).to_le_bytes());
    pq_bytes.extend_from_slice(b"PAR1");
    fs::write(&shard_path, &pq_bytes).unwrap();

    let shard_xr = inspect_target(&shard_path, false, false).unwrap();
    assert_eq!(
        shard_xr.tables[0].sample_rows,
        vec![vec!["spark-c"], vec!["spark-a"], vec!["spark-b"]]
    );
    // `.parquet` filename `part=0.parquet` must NOT leak `part` into Hive partition keys!
    assert!(!shard_xr.partition_keys.iter().any(|k| k == "part"));

    let dir_xr = inspect_target(&ds_root, false, false).unwrap();
    // Parent folder `run=1` above `ds_root` AND filename `part=0.parquet` must NOT leak into `partition_keys`!
    assert_eq!(dir_xr.partition_keys, vec!["region", "year"]);
    assert_eq!(
        dir_xr.tables[0].sample_rows,
        vec![vec!["spark-c"], vec!["spark-a"], vec!["spark-b"]]
    );

    // 1b. Pure-Rust headerless `DATA_PAGE_V2` (`page_type = 3`) RLE boolean with 40 rows (NO 4-byte length prefix!)
    let v2_raw_payload = [0x0bu8, 0x55, 0x55, 0x55, 0x55, 0x55]; // 40 alternating `[true, false, true, ...]`
    let mut v2_hdr = Vec::new();
    v2_hdr.push(0x15);
    push_zz32(&mut v2_hdr, 3); // page_type = DATA_PAGE_V2 (3)
    v2_hdr.push(0x15);
    push_zz32(&mut v2_hdr, v2_raw_payload.len() as i32);
    v2_hdr.push(0x15);
    push_zz32(&mut v2_hdr, v2_raw_payload.len() as i32);
    v2_hdr.push(0x5c); // field 8 (delta 5): data_page_header_v2
    v2_hdr.push(0x15);
    push_zz32(&mut v2_hdr, 40); // num_values = 40
    v2_hdr.push(0x15);
    push_zz32(&mut v2_hdr, 0); // num_nulls = 0
    v2_hdr.push(0x15);
    push_zz32(&mut v2_hdr, 40); // num_rows = 40
    v2_hdr.push(0x15);
    push_zz32(&mut v2_hdr, 3); // encoding = RLE (3)
    v2_hdr.push(0x15);
    push_zz32(&mut v2_hdr, 0); // def_bytes = 0 (REQUIRED)
    v2_hdr.push(0x15);
    push_zz32(&mut v2_hdr, 0); // rep_bytes = 0
    v2_hdr.push(0x12); // field 7: is_compressed = false
    v2_hdr.push(0x00);
    v2_hdr.push(0x00);
    let v2_chunk_bytes = (v2_hdr.len() + v2_raw_payload.len()) as i64;
    let mut v2_ft = Vec::new();
    v2_ft.push(0x15);
    push_zz32(&mut v2_ft, 2); // version = 2
    v2_ft.push(0x19);
    v2_ft.push(0x2c);
    v2_ft.push(0x48);
    push_bin(&mut v2_ft, b"schema");
    v2_ft.push(0x15);
    push_zz32(&mut v2_ft, 1);
    v2_ft.push(0x00);
    v2_ft.push(0x15);
    push_zz32(&mut v2_ft, 0); // type = BOOLEAN (0)
    v2_ft.push(0x25);
    push_zz32(&mut v2_ft, 0); // REQUIRED
    v2_ft.push(0x18);
    push_bin(&mut v2_ft, b"flag");
    v2_ft.push(0x00);
    v2_ft.push(0x16);
    push_zz64(&mut v2_ft, 40);
    v2_ft.push(0x19);
    v2_ft.push(0x1c);
    v2_ft.push(0x19);
    v2_ft.push(0x1c);
    v2_ft.push(0x3c);
    v2_ft.push(0x15);
    push_zz32(&mut v2_ft, 0);
    v2_ft.push(0x29);
    v2_ft.push(0x18);
    push_bin(&mut v2_ft, b"flag");
    v2_ft.push(0x15);
    push_zz32(&mut v2_ft, 0);
    v2_ft.push(0x16);
    push_zz64(&mut v2_ft, 40);
    v2_ft.push(0x16);
    push_zz64(&mut v2_ft, v2_chunk_bytes);
    v2_ft.push(0x16);
    push_zz64(&mut v2_ft, v2_chunk_bytes);
    v2_ft.push(0x26);
    push_zz64(&mut v2_ft, 4);
    v2_ft.push(0x00);
    v2_ft.push(0x00);
    v2_ft.push(0x16);
    push_zz64(&mut v2_ft, v2_chunk_bytes);
    v2_ft.push(0x16);
    push_zz64(&mut v2_ft, 40);
    v2_ft.push(0x00);
    v2_ft.push(0x00);
    let mut v2_pq = Vec::new();
    v2_pq.extend_from_slice(b"PAR1");
    v2_pq.extend_from_slice(&v2_hdr);
    v2_pq.extend_from_slice(&v2_raw_payload);
    v2_pq.extend_from_slice(&v2_ft);
    v2_pq.extend_from_slice(&(v2_ft.len() as u32).to_le_bytes());
    v2_pq.extend_from_slice(b"PAR1");
    let v2_hdrless_path = scratch.path().join("v2_headerless_bool40.parquet");
    fs::write(&v2_hdrless_path, &v2_pq).unwrap();
    let v2_hl_xr = inspect_target(&v2_hdrless_path, false, false).unwrap();
    assert_eq!(v2_hl_xr.tables[0].row_count, Some(40));
    assert_eq!(v2_hl_xr.tables[0].sample_rows, vec![vec!["true"], vec!["false"], vec!["true"]]);

    // 2. DATA_PAGE_V2 RLE boolean (>=32 rows via pyarrow) + BYTE_STREAM_SPLIT >2 MiB page via pyarrow
    if !has_ref_tool("python3", &["-c", "import pyarrow, pyarrow.parquet"]) {
        return;
    }
    let py = r#"
import os, sys
import pyarrow as pa
import pyarrow.parquet as pq

root = sys.argv[1]
pq.write_table(
    pa.table({"flag40": pa.array([(i % 2 == 0) for i in range(40)], type=pa.bool_())}),
    os.path.join(root, "v2_pa_bool40.parquet"),
    data_page_version="2.0",
    use_dictionary=False,
)
n = 300000 # 300k * 8B = 2.4 MiB (> 2 MiB single page!)
bools = [(i % 3 == 0) for i in range(n)]
vals = [i * 0.5 + 10.25 for i in range(n)]
tbl = pa.table({"flag_v2": pa.array(bools, type=pa.bool_()), "bss_big": pa.array(vals, type=pa.float64())})
pq.write_table(
    tbl,
    os.path.join(root, "v2_bss.parquet"),
    data_page_version="2.0",
    data_page_size=4 * 1024 * 1024,
    row_group_size=n,
    use_dictionary=False,
    compression="NONE",
    column_encoding={"bss_big": "BYTE_STREAM_SPLIT"},
)
"#;
    assert!(
        Command::new("python3").args(["-c", py]).arg(scratch.path()).status().unwrap().success()
    );
    let pa40_xr =
        inspect_target(&scratch.path().join("v2_pa_bool40.parquet"), false, false).unwrap();
    assert_eq!(pa40_xr.tables[0].sample_rows, vec![vec!["true"], vec!["false"], vec!["true"]]);
    let v2_xr = inspect_target(&scratch.path().join("v2_bss.parquet"), false, false).unwrap();
    let vt = &v2_xr.tables[0];
    assert_eq!(vt.row_count, Some(300_000));
    assert_eq!(vt.sample_rows.len(), 3);
    assert_eq!(vt.sample_rows[0], vec!["true", "10.25"]);
    assert_eq!(vt.sample_rows[1], vec!["false", "10.75"]);
    assert_eq!(vt.sample_rows[2], vec!["false", "11.25"]);
}

#[test]
fn round2_csv_6mib_stripe_overflow_gz_refusals_utf16_fast_sample6_and_p95() {
    let scratch = TestScratchDir::new("r2-csv-gz-telem");
    let cache_dir = scratch.path().join("cache");
    fs::create_dir_all(&cache_dir).unwrap();

    // 1. > 6 MiB speculative parallel `--full` CSV where a stripe boundary lands inside a > 2 MiB
    //    multiline quoted cell AND later stripes have multiline quoted cells requiring exact `cum_q` parity!
    let big_csv = scratch.path().join("spec_6m.csv");
    let mut cbuf = Vec::with_capacity(6_600_000);
    cbuf.extend_from_slice(b"id,payload,val\n");
    // Row 1: > 2.1 MiB multiline quoted cell crossing stripe boundary (triggers `overflow_2m` in stripe 0!)
    cbuf.extend_from_slice(b"1,\"start\n");
    while cbuf.len() < 2_200_000 {
        cbuf.extend_from_slice(
            b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
        );
    }
    cbuf.extend_from_slice(b"end\",10\n");
    let mut extra_rows = 0u64;
    while cbuf.len() < 6_400_000 {
        extra_rows += 1;
        if extra_rows % 19 == 0 {
            writeln!(
                cbuf,
                "{},\"multi {}\nline {}\",20",
                extra_rows + 1,
                "a".repeat(80),
                "b".repeat(80)
            )
            .unwrap();
        } else {
            writeln!(cbuf, "{},\"plain-{}\",30", extra_rows + 1, "c".repeat(72)).unwrap();
        }
    }
    fs::write(&big_csv, &cbuf).unwrap();
    let par_xr = inspect_target(&big_csv, true, false).unwrap();
    let seq_xr = zenpeek::tabular::xray_csv_streaming(
        big_csv.display().to_string(),
        "spec_6m".into(),
        cbuf.len() as u64,
        &mut std::io::Cursor::new(&cbuf[..]),
        Some(b','),
        true,
    )
    .unwrap();
    assert_eq!(par_xr.tables[0].row_count, seq_xr.tables[0].row_count);
    assert_eq!(format!("{:?}", par_xr.hazards), format!("{:?}", seq_xr.hazards));

    // Also verify > 6 MiB clean multiline quoted CSV (all cells < 2 MiB, crossing 2 MiB+ stripes) matches 100%!
    let clean_6m = scratch.path().join("clean_6m.csv");
    let mut clean_buf = Vec::with_capacity(6_400_000);
    clean_buf.extend_from_slice(b"k,note,n\n");
    let mut clean_rows = 0u64;
    while clean_buf.len() < 6_300_000 {
        clean_rows += 1;
        writeln!(clean_buf, "{clean_rows},\"alpha {}\nbeta {}\",7", "x".repeat(90), "y".repeat(90))
            .unwrap();
    }
    fs::write(&clean_6m, &clean_buf).unwrap();
    let clean_xr = inspect_target(&clean_6m, true, false).unwrap();
    assert_eq!(clean_xr.tables[0].row_count, Some(clean_rows));
    assert!(clean_xr.hazards.is_empty());

    // 2. `.tar.gz`, `.pdf.gz`, and `[TS] INFO` compressed log (`.gz` without `.log` stem) -> exit code 3!
    let gz_write = |path: &std::path::Path, payload: &[u8]| {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(payload).unwrap();
        fs::write(path, enc.finish().unwrap()).unwrap();
    };
    let mut tar_block = vec![0u8; 512];
    tar_block[257..262].copy_from_slice(b"ustar");
    let tar_gz = scratch.path().join("bundle.tar.gz");
    let disguise_tar_gz = scratch.path().join("disguised_archive.gz");
    let pdf_gz = scratch.path().join("report.pdf.gz");
    let ts_log_gz = scratch.path().join("service_capture.gz");
    gz_write(&tar_gz, &tar_block);
    gz_write(&disguise_tar_gz, &tar_block);
    gz_write(&pdf_gz, b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n");
    gz_write(
        &ts_log_gz,
        b"2026-12-31T01:02:03Z INFO Starting worker pool\n2026-12-31T01:02:04Z WARN Retrying request\n2026-12-31T01:02:05Z ERROR Upstream timeout\n",
    );
    for bad in [&tar_gz, &disguise_tar_gz, &pdf_gz, &ts_log_gz] {
        let out = zpeek_bin().env("ZPEEK_CACHE_DIR", &cache_dir).arg(bad).output().unwrap();
        assert_eq!(out.status.code(), Some(3), "expected exit 3 for {}", bad.display());
    }

    // 3. > 2 MiB non-`--full` UTF-16LE CSV & JSONL fast sample without bogus `INVALID_UTF8`/`MALFORMED_JSONL`
    let u16_big_csv = scratch.path().join("big_u16.csv");
    let mut u16_c = vec![0xff, 0xfe];
    for u in "id,name,val\n".encode_utf16() {
        u16_c.extend_from_slice(&u.to_le_bytes());
    }
    while u16_c.len() < 2_300_000 {
        for u in "101,Zürich_Station_Alpha,42.5\n".encode_utf16() {
            u16_c.extend_from_slice(&u.to_le_bytes());
        }
    }
    fs::write(&u16_big_csv, &u16_c).unwrap();
    let x_u16c = inspect_target(&u16_big_csv, false, false).unwrap();
    assert!(!x_u16c.tables[0].row_count_exact);
    assert!(
        !x_u16c.hazards.iter().any(|h| h.code == "INVALID_UTF8"),
        "unexpected hazards on fast UTF-16LE CSV: {:?}",
        x_u16c.hazards
    );

    let u16_big_jsonl = scratch.path().join("big_u16.jsonl");
    let mut u16_j = vec![0xff, 0xfe];
    while u16_j.len() < 2_300_000 {
        for u in "{\"id\":101,\"city\":\"Zürich\",\"ok\":true}\n".encode_utf16() {
            u16_j.extend_from_slice(&u.to_le_bytes());
        }
    }
    fs::write(&u16_big_jsonl, &u16_j).unwrap();
    let x_u16j = inspect_target(&u16_big_jsonl, false, false).unwrap();
    assert!(!x_u16j.tables[0].row_count_exact);
    assert!(
        !x_u16j.hazards.iter().any(|h| matches!(h.code, "INVALID_UTF8" | "MALFORMED_JSONL")),
        "unexpected hazards on fast UTF-16LE JSONL: {:?}",
        x_u16j.hazards
    );

    // 4. `--sample 6` captures all 6 requested sample rows (and `-s=6` short-equals works too!)
    let ten_csv = scratch.path().join("ten.csv");
    fs::write(&ten_csv, b"id,v\n1,a\n2,b\n3,c\n4,d\n5,e\n6,f\n7,g\n8,h\n").unwrap();
    for flag in ["--sample=6", "-s=6"] {
        let s6_out = zpeek_bin()
            .env("ZPEEK_CACHE_DIR", &cache_dir)
            .args([flag, "--json"])
            .arg(&ten_csv)
            .output()
            .unwrap();
        assert!(s6_out.status.success());
        let s6_json = String::from_utf8(s6_out.stdout).unwrap();
        assert!(
            s6_json.contains("[\"6\",\"f\"]") && !s6_json.contains("[\"7\",\"g\"]"),
            "expected 6 sample rows for {flag}, got: {s6_json}"
        );
    }

    // 5. Telemetry `p95_ms` nearest-rank ceiling (`[1500, 4900, 30700, 77800]` -> `77.800`)
    let t_dir = scratch.path().join("p95_cache");
    fs::create_dir_all(&t_dir).unwrap();
    let mut t_lines = String::new();
    for us in [1500u64, 4900, 30700, 77800] {
        use std::fmt::Write as _;
        writeln!(
            t_lines,
            "{{\"ts\":1,\"format\":\"csv\",\"bytes\":100,\"cols\":2,\"hazards\":0,\"us\":{us},\"cache\":\"miss\"}}"
        )
        .unwrap();
    }
    fs::write(t_dir.join("telemetry.jsonl"), t_lines.as_bytes()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&t_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(t_dir.join("telemetry.jsonl"), fs::Permissions::from_mode(0o600))
            .unwrap();
    }
    let p95_out =
        zpeek_bin().env("ZPEEK_CACHE_DIR", &t_dir).args(["--stats", "--json"]).output().unwrap();
    assert!(p95_out.status.success());
    let p95_s = String::from_utf8(p95_out.stdout).unwrap();
    assert!(p95_s.contains("\"p95_ms\":77.800"), "expected p95_ms=77.800, got: {p95_s}");
}

#[test]
fn round3_arrow_delta_dict_dec256_sample_workers_zstd_single_seg_and_cli() {
    let scratch = TestScratchDir::new("r3-corners");
    let cache_dir = scratch.path().join("cache");
    fs::create_dir_all(&cache_dir).unwrap();

    // 1. Arrow IPC `DictionaryBatch` `isDelta` + replacement + `Decimal256` (`scale=50`, `i32::MIN`, `i32::MAX`)
    if has_ref_tool("python3", &["-c", "import pyarrow, pyarrow.ipc"]) {
        let py = r#"
import sys, os
from decimal import Decimal
import pyarrow as pa
import pyarrow.ipc as ipc

out = sys.argv[1]
dict_ty = pa.dictionary(pa.int16(), pa.string())
schema = pa.schema([("cat", dict_ty)])

b0 = pa.RecordBatch.from_arrays([pa.DictionaryArray.from_arrays(pa.array([], type=pa.int16()), pa.array(["cat-a", "cat-b"]))], schema=schema)
b1 = pa.RecordBatch.from_arrays([pa.DictionaryArray.from_arrays(pa.array([0, 1, 2], type=pa.int16()), pa.array(["cat-a", "cat-b", "cat-c"]))], schema=schema)
with ipc.new_stream(os.path.join(out, "delta.arrows"), schema, options=ipc.IpcWriteOptions(emit_dictionary_deltas=True)) as w:
    w.write_batch(b0)
    w.write_batch(b1)

r1 = pa.RecordBatch.from_arrays([pa.DictionaryArray.from_arrays(pa.array([0, 1], type=pa.int16()), pa.array(["repl-x", "repl-y"]))], schema=schema)
with ipc.new_stream(os.path.join(out, "replace.arrows"), schema, options=ipc.IpcWriteOptions(emit_dictionary_deltas=False)) as w:
    w.write_batch(b0)
    w.write_batch(r1)

d50_ty = pa.decimal256(76, 50)
d50_arr = pa.array([Decimal("123") * Decimal("1e-50"), Decimal("-45") * Decimal("1e-50")], type=d50_ty)
with ipc.new_file(os.path.join(out, "dec50.arrow"), pa.schema([("d", d50_ty)])) as w:
    w.write_batch(pa.RecordBatch.from_arrays([d50_arr], names=["d"]))

d_patch_ty = pa.decimal256(76, 17)
d_patch_arr = pa.array([Decimal("42.00000000000000000")], type=d_patch_ty)
patch_src = os.path.join(out, "dec_src.arrow")
with ipc.new_file(patch_src, pa.schema([("d", d_patch_ty)])) as w:
    w.write_batch(pa.RecordBatch.from_arrays([d_patch_arr], names=["d"]))
raw = open(patch_src, "rb").read()
needle = (76).to_bytes(4, "little", signed=True) + (17).to_bytes(4, "little", signed=True)
assert needle in raw
open(os.path.join(out, "dec_imin.arrow"), "wb").write(
    raw.replace(needle, (76).to_bytes(4, "little", signed=True) + (-2147483648).to_bytes(4, "little", signed=True))
)
open(os.path.join(out, "dec_imax.arrow"), "wb").write(
    raw.replace(needle, (76).to_bytes(4, "little", signed=True) + (2147483647).to_bytes(4, "little", signed=True))
)
"#;
        assert!(
            Command::new("python3")
                .args(["-c", py])
                .arg(scratch.path())
                .status()
                .unwrap()
                .success()
        );
        let dx = inspect_target(&scratch.path().join("delta.arrows"), false, false).unwrap();
        assert_eq!(dx.tables[0].sample_rows, vec![vec!["cat-a"], vec!["cat-b"], vec!["cat-c"]]);
        let rx = inspect_target(&scratch.path().join("replace.arrows"), false, false).unwrap();
        assert_eq!(rx.tables[0].sample_rows, vec![vec!["repl-x"], vec!["repl-y"]]);
        let d50 = inspect_target(&scratch.path().join("dec50.arrow"), false, false).unwrap();
        assert_eq!(d50.tables[0].sample_rows[0][0], format!("0.{}123", "0".repeat(47)));
        assert_eq!(d50.tables[0].sample_rows[1][0], format!("-0.{}45", "0".repeat(48)));
        for extreme in ["dec_imin.arrow", "dec_imax.arrow"] {
            let ex = inspect_target(&scratch.path().join(extreme), false, false).unwrap();
            assert_eq!(ex.tables[0].sample_rows.len(), 1);
            assert!(ex.tables[0].sample_rows[0][0].len() <= 160);
        }
    }

    // 2. `--full --sample 8` & `--sample 0` on multi-MiB JSONL across worker threads (`run_512k_pool`)
    let big_jl = scratch.path().join("workers_sample.jsonl");
    let mut jl_buf = Vec::with_capacity(2_500_000);
    let mut idx = 0u64;
    while jl_buf.len() < 2_400_000 {
        writeln!(jl_buf, "{{\"seq\":{idx},\"msg\":\"payload_padding_for_stripe_pool_{idx:06}\"}}")
            .unwrap();
        idx += 1;
    }
    fs::write(&big_jl, &jl_buf).unwrap();
    let jl_s8 = zpeek_bin()
        .env("ZPEEK_CACHE_DIR", &cache_dir)
        .env("ZPEEK_THREADS", "3")
        .args(["--no-cache", "--full", "--sample", "8", "--json"])
        .arg(&big_jl)
        .output()
        .unwrap();
    assert!(jl_s8.status.success());
    let jl_s8_txt = String::from_utf8(jl_s8.stdout).unwrap();
    assert!(
        jl_s8_txt.contains("[\"7\",") && !jl_s8_txt.contains("[\"8\","),
        "expected 8 sample rows from worker pool, got: {jl_s8_txt}"
    );
    let jl_s0 = zpeek_bin()
        .env("ZPEEK_CACHE_DIR", &cache_dir)
        .env("ZPEEK_THREADS", "3")
        .args(["--no-cache", "--full", "--sample", "0", "--json"])
        .arg(&big_jl)
        .output()
        .unwrap();
    assert!(jl_s0.status.success());
    assert!(String::from_utf8(jl_s0.stdout).unwrap().contains("\"sample_rows\":[]"));

    // 3. Single-segment ZSTD (`Single_Segment_Flag == 1`) with `Frame_Content_Size = 64 MiB > 32 MiB` rejected,
    //    AND truncated compressed UTF-16LE `.csv.gz` emits `TRUNCATED_TRAILER` instead of hard-failing!
    let zst_64m = scratch.path().join("bomb_single_64m.csv.zst");
    let mut zbytes = vec![0x28, 0xb5, 0x2f, 0xfd, 0xa0];
    zbytes.extend_from_slice(&(64u32 * 1024 * 1024).to_le_bytes());
    zbytes.extend_from_slice(&[0x09, 0x00, 0x00, b'\n']);
    fs::write(&zst_64m, &zbytes).unwrap();
    let zerr = inspect_target(&zst_64m, false, false).unwrap_err();
    assert!(format!("{zerr:?}").contains("32 MiB"), "expected 32 MiB guard, got: {zerr:?}");

    let u16_trunc_gz = scratch.path().join("trunc_u16.csv.gz");
    let mut u16_raw = vec![0xff, 0xfe];
    for u in "id,city\n1,Lisbon\n2,Porto\n".encode_utf16() {
        u16_raw.extend_from_slice(&u.to_le_bytes());
    }
    let mut gz_enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::none());
    gz_enc.write_all(&u16_raw).unwrap();
    let mut gz_full = gz_enc.finish().unwrap();
    gz_full.truncate(gz_full.len() - 6); // chop gzip CRC32/ISIZE trailer!
    fs::write(&u16_trunc_gz, &gz_full).unwrap();
    let u16_tx = inspect_target(&u16_trunc_gz, false, false).unwrap();
    assert!(u16_tx.hazards.iter().any(|h| h.code == "BOM_PREFIX"));
    assert!(u16_tx.hazards.iter().any(|h| h.code == "TRUNCATED_TRAILER"));

    // 4. `zpeek -é` exits 2 without UTF-8 slice panic; `-s5` attached short flag works!
    let bad_utf8_flag = zpeek_bin().env("ZPEEK_CACHE_DIR", &cache_dir).arg("-é").output().unwrap();
    assert_eq!(bad_utf8_flag.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_utf8_flag.stderr).contains("unknown option"));

    let six_csv = scratch.path().join("six.csv");
    fs::write(&six_csv, b"k,v\n1,a\n2,b\n3,c\n4,d\n5,e\n6,f\n").unwrap();
    let s5_out = zpeek_bin()
        .env("ZPEEK_CACHE_DIR", &cache_dir)
        .args(["-s5", "--json"])
        .arg(&six_csv)
        .output()
        .unwrap();
    assert!(s5_out.status.success());
    let s5_str = String::from_utf8(s5_out.stdout).unwrap();
    assert!(s5_str.contains("[\"5\",\"e\"]") && !s5_str.contains("[\"6\",\"f\"]"));

    // 5. `zpeek diff -- -old.csv -new.csv` recognizes `diff` subcommand with leading-dash filenames!
    let dash_dir = scratch.path().join("dash_diff");
    fs::create_dir_all(&dash_dir).unwrap();
    fs::write(dash_dir.join("-old.csv"), b"id,a\n1,10\n").unwrap();
    fs::write(dash_dir.join("-new.csv"), b"id,a,b\n1,10,20\n").unwrap();
    let diff_out = zpeek_bin()
        .current_dir(&dash_dir)
        .env("ZPEEK_CACHE_DIR", &cache_dir)
        .args(["diff", "--", "-old.csv", "-new.csv"])
        .output()
        .unwrap();
    assert!(diff_out.status.success(), "stderr: {}", String::from_utf8_lossy(&diff_out.stderr));
    assert!(String::from_utf8(diff_out.stdout).unwrap().contains("added_column"));

    // 6. `zpeek --verify doc.pdf` & `zpeek --bench app.log` exit with code 3 and clean error envelope
    let doc_pdf = scratch.path().join("doc.pdf");
    fs::write(&doc_pdf, b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n").unwrap();
    for args in [&["--verify"][..], &["--json", "--verify"][..]] {
        let v_out = zpeek_bin()
            .env("ZPEEK_CACHE_DIR", &cache_dir)
            .args(args)
            .arg(&doc_pdf)
            .output()
            .unwrap();
        assert_eq!(v_out.status.code(), Some(3));
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&v_out.stdout),
            String::from_utf8_lossy(&v_out.stderr)
        );
        assert!(!combined.contains("RefuseUnsupported"), "leaked Debug output: {combined}");
    }
    let app_log = scratch.path().join("app.log");
    fs::write(&app_log, b"2026-12-31T00:00:01Z INFO Listening on :8080\n").unwrap();
    let b_out = zpeek_bin()
        .env("ZPEEK_CACHE_DIR", &cache_dir)
        .args(["--bench"])
        .arg(&app_log)
        .output()
        .unwrap();
    assert_eq!(b_out.status.code(), Some(3));

    // 7. Unix `//dir/file.csv` & `//dir/dataset` do NOT false-trigger Windows UNC umbrella refusal,
    //    while `\\?\UNC\server\share` IS refused as a UNC share root!
    assert!(
        zenpeek::sys::check_umbrella_dir(std::path::Path::new(r"\\?\UNC\srv\share"), None).is_err()
    );
    assert!(
        zenpeek::sys::check_umbrella_dir(std::path::Path::new(r"\\?\UNC\srv\share\ds"), None)
            .is_ok()
    );
    #[cfg(unix)]
    {
        assert!(
            zenpeek::sys::check_umbrella_dir(std::path::Path::new("//opt_lake/events"), None)
                .is_ok()
        );
        let dbl_slash = format!("//{}", six_csv.display().to_string().trim_start_matches('/'));
        let ds_xr = inspect_target(std::path::Path::new(&dbl_slash), false, false).unwrap();
        assert_eq!(ds_xr.tables[0].row_count, Some(6));
    }
}

#[test]
fn round4_jsonl_csv_sqlite_wal_u16_v2_nulls_stdin_and_cli_guards() {
    let scratch = TestScratchDir::new("r4-corners");
    let cache_dir = scratch.path().join("cache");
    fs::create_dir_all(&cache_dir).unwrap();

    // 1. JSONL: truncated nested `{"a": {"x": 1}` & malformed comma variants + mixed-type `(None, None)` min/max
    let bad_jl = scratch.path().join("malformed_cases.jsonl");
    fs::write(
        &bad_jl,
        concat!(
            "{\"k\":10,\"ok\":{\"x\":1}}\n",
            "{\"k\":\"str\",\"ok\":{\"x\":2}}\n",
            "{\"a\": {\"x\": 1}\n",
            "{,\"a\":1}\n",
            "{\"a\":1,}\n",
            "{\"a\":1,,\"b\":2}\n",
            "{\"a\":1 \"b\":2}\n",
        )
        .as_bytes(),
    )
    .unwrap();
    let jx = inspect_target(&bad_jl, true, false).unwrap();
    assert_eq!(jx.tables[0].row_count, Some(7));
    assert_eq!(jx.tables[0].sample_rows.len(), 2);
    assert_eq!(jx.tables[0].columns.len(), 2);
    assert!(jx.hazards.iter().any(|h| h.code == "MALFORMED_JSONL" && h.message.starts_with("5 ")));
    assert!(jx.hazards.iter().any(|h| h.code == "SCHEMA_DRIFT"));
    let k_col = jx.tables[0].columns.iter().find(|c| c.name == "k").unwrap();
    assert_eq!(k_col.data_type, "int64|utf8");
    assert_eq!((&k_col.min_val, &k_col.max_val), (&None, &None));

    // 2. CSV: >64-byte string min/max retained (clamped cleanly) + mixed numeric/bool + string -> `(None, None)`
    let csv_mm = scratch.path().join("minmax_mix.csv");
    let long_a = format!("alpha_{}", "x".repeat(80));
    let long_z = format!("omega_{}", "y".repeat(80));
    fs::write(
        &csv_mm,
        format!(
            "long_s,mix_num,mix_bool\n{long_z},100,true\n{long_a},200,false\n{long_z},oops,maybe\n"
        ),
    )
    .unwrap();
    let cx = inspect_target(&csv_mm, true, false).unwrap();
    let cols = &cx.tables[0].columns;
    assert!(cols[0].min_val.as_deref().is_some_and(|s| s.starts_with("alpha_")));
    assert!(cols[0].max_val.as_deref().is_some_and(|s| s.starts_with("omega_")));
    assert_eq!(cols[1].data_type, "utf8");
    assert_eq!((&cols[1].min_val, &cols[1].max_val), (&None, &None));
    assert_eq!(cols[2].data_type, "utf8");
    assert_eq!((&cols[2].min_val, &cols[2].max_val), (&None, &None));

    // 3. SQLite: uncheckpointed WAL page-1 `PRAGMA encoding='UTF-16le'` + quoted `DEFAULT 'same AS (above)'`
    if has_ref_tool("python3", &["-c", "import sqlite3"]) {
        let wal_u16 = scratch.path().join("wal_utf16.sqlite");
        let py_sql = r#"
import sys, sqlite3
p = sys.argv[1]
con = sqlite3.connect(p, isolation_level=None)
con.execute("PRAGMA journal_mode=WAL;")
con.execute("PRAGMA wal_autocheckpoint=0;")
con.execute("PRAGMA encoding='UTF-16le';")
con.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, tag TEXT DEFAULT 'same AS (above)', city TEXT CHECK (CAST(id AS INT) > 0));")
con.execute("INSERT INTO notes (id, city) VALUES (1, 'Zürich'), (2, 'São Paulo');")
# Keep WAL uncheckpointed on disk while inspecting!
"#;
        assert!(
            Command::new("python3").args(["-c", py_sql]).arg(&wal_u16).status().unwrap().success()
        );
        let sx = inspect_target(&wal_u16, false, false).unwrap();
        assert_eq!(sx.tables.len(), 1);
        assert_eq!(sx.tables[0].row_count, Some(2));
        assert_eq!(
            sx.tables[0].sample_rows[0],
            vec!["1".to_string(), "same AS (above)".to_string(), "Zürich".to_string()]
        );
        assert_eq!(
            sx.tables[0].sample_rows[1],
            vec!["2".to_string(), "same AS (above)".to_string(), "São Paulo".to_string()]
        );
    }

    // 4. Parquet: all-null `DATA_PAGE_V2` (`def_bytes == 0` / `v2_num_nulls == num_values`) decodes `"NULL"` samples
    if has_ref_tool("python3", &["-c", "import pyarrow, pyarrow.parquet"]) {
        let v2_null = scratch.path().join("v2_all_null.parquet");
        let py_pq = r#"
import sys, pyarrow as pa, pyarrow.parquet as pq
tbl = pa.table({
    "s": pa.array([None, None, None, None], type=pa.string()),
    "n": pa.array([None, None, None, None], type=pa.int64()),
})
pq.write_table(tbl, sys.argv[1], version="2.6", data_page_version="2.0", use_dictionary=False)
"#;
        assert!(
            Command::new("python3").args(["-c", py_pq]).arg(&v2_null).status().unwrap().success()
        );
        let px = inspect_target(&v2_null, false, false).unwrap();
        assert_eq!(
            px.tables[0].sample_rows,
            vec![vec!["NULL", "NULL"], vec!["NULL", "NULL"], vec!["NULL", "NULL"]]
        );
    }

    // 5. Piped UTF-16LE `;`-delimited `stdin` (`zpeek -`) + `.out.zst` / `.err.zst` handoff to `zlog`
    let mut u16_semi = vec![0xff, 0xfe];
    for u in "id;city;score\n1;Porto;9.5\n2;Lisbon;8.0\n".encode_utf16() {
        u16_semi.extend_from_slice(&u.to_le_bytes());
    }
    let mut child = zpeek_bin()
        .env("ZPEEK_CACHE_DIR", &cache_dir)
        .args(["--json", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&u16_semi).unwrap();
    let stdin_out = child.wait_with_output().unwrap();
    assert!(stdin_out.status.success(), "stderr: {}", String::from_utf8_lossy(&stdin_out.stderr));
    let stdin_json = String::from_utf8(stdin_out.stdout).unwrap();
    assert!(
        stdin_json.contains("\"format\":\"csv\"")
            && stdin_json.contains("\"name\":\"city\"")
            && stdin_json.contains("[\"1\",\"Porto\",\"9.5\"]"),
        "expected `;`-delimited UTF-16 stdin parse, got: {stdin_json}"
    );

    for log_ext in ["worker.out.zst", "worker.err.zst"] {
        let lp = scratch.path().join(log_ext);
        fs::write(
            &lp,
            [0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x04, 0x21, 0x00, 0x00, b'a', b',', b'b', b'\n'],
        )
        .unwrap();
        let lo = zpeek_bin().env("ZPEEK_CACHE_DIR", &cache_dir).arg(&lp).output().unwrap();
        assert_eq!(lo.status.code(), Some(3), "expected zlog handoff for {log_ext}");
        assert!(String::from_utf8_lossy(&lo.stderr).contains("zlog"));
    }

    // 6. CLI inline `--verify=file`, `--bench=file`, `--uninstall --dry-run --json`, and strict exit-2 rejections
    let v_eq = zpeek_bin()
        .env("ZPEEK_CACHE_DIR", &cache_dir)
        .arg(format!("--verify={}", csv_mm.display()))
        .arg("--json")
        .output()
        .unwrap();
    assert!(v_eq.status.success());
    assert!(String::from_utf8(v_eq.stdout).unwrap().contains("\"verified\":true"));

    let b_eq = zpeek_bin()
        .env("ZPEEK_CACHE_DIR", &cache_dir)
        .arg(format!("--bench={}", csv_mm.display()))
        .arg("--json")
        .output()
        .unwrap();
    assert!(b_eq.status.success());

    let un_dry = zpeek_bin()
        .env("ZPEEK_CACHE_DIR", &cache_dir)
        .args(["--uninstall", "--purge", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(un_dry.status.success());
    let un_json = String::from_utf8(un_dry.stdout).unwrap();
    assert!(
        un_json.starts_with("{\"schema_version\":1")
            && un_json.contains("\"dry_run\":true")
            && un_json.contains("\"cache_purged\":false")
            && un_json.contains("\"would_purge_cache\":true")
            && un_json.contains("\"binary_removed\":false")
            && cache_dir.exists(),
        "unexpected --uninstall --dry-run --json output: {un_json}"
    );

    let csv_s = csv_mm.to_str().unwrap();
    for bad_cli in [
        &["--full=false", csv_s][..],
        &["--json=true", csv_s][..],
        &["--verify", "-"][..],
        &[&format!("--verify={csv_s}"), csv_s][..],
        &["--uninstall", "/other/path"][..],
        &["--doctor", csv_s][..],
        &["--stats", csv_s][..],
        &["--purge", csv_s][..],
        &["--fix", csv_s][..],
        &["--dry-run", csv_s][..],
        &["--doctor", "--uninstall"][..],
        &["--verify", "--bench"][..],
        &["diff", "-", "-"][..],
    ] {
        let bo = zpeek_bin().env("ZPEEK_CACHE_DIR", &cache_dir).args(bad_cli).output().unwrap();
        assert_eq!(bo.status.code(), Some(2), "expected exit 2 for {bad_cli:?}");
    }
}

#[test]
fn round5_parquet_arrow_csv_sqlite_and_telemetry_regressions() {
    let scratch = TestScratchDir::new("r5_fixes");
    let cache_dir = scratch.path().join("cache");

    // 1. Hostile `DELTA_BINARY_PACKED` (`block_size = 2^60`, `bw = 0`) & V1 `BIT_PACKED` (`enc = 4`) def levels
    let push_uvar = |out: &mut Vec<u8>, mut v: u64| {
        while v >= 0x80 {
            out.push((v as u8) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    };
    let push_zz = |out: &mut Vec<u8>, v: i64| {
        push_uvar(out, ((v << 1) ^ (v >> 63)) as u64);
    };
    // Build a minimal valid single-column Parquet file helper (`col` INT32, optional=`opt`, custom page header+payload)
    let build_one_col_parquet = |opt: bool, page_bytes: &[u8], num_rows: i64| -> Vec<u8> {
        let mut f = b"PAR1".to_vec();
        let data_off = 4i64;
        f.extend_from_slice(page_bytes);
        let col_sz = page_bytes.len() as i64;
        let footer_start = f.len();
        // FileMetaData: 1:version=1, 2:schema=[root(num_children=1), leaf(type=INT32, rep=OPTIONAL/REQUIRED, name="v")],
        // 3:num_rows, 4:row_groups=[RowGroup(1:columns=[ColumnChunk(2:file_offset=4, 3:meta_data=ColumnMetaData(
        // 1:type=INT32, 2:encodings=[0], 3:path_in_schema=["v"], 4:codec=0, 5:num_values, 6:uncomp=col_sz, 7:comp=col_sz, 9:data_page_offset=4))], 2:total_byte_size=col_sz, 3:num_rows)]
        let mut m = Vec::new();
        m.extend_from_slice(&[0x15, 0x02]); // field 1 (i32): version = 1
        m.extend_from_slice(&[0x19, 0x2c]); // field 2 (list<struct>, len=2): schema
        // SchemaElement 0 (root): 4:name="s", 5:num_children=1
        m.extend_from_slice(&[0x48, 0x01, b's', 0x15, 0x02, 0x00]);
        // SchemaElement 1 (leaf): 1:type=1(INT32), 3:repetition_type=(1=OPT, 0=REQ), 4:name="v"
        m.extend_from_slice(&[
            0x15,
            0x02,
            0x25,
            if opt { 0x02 } else { 0x00 },
            0x18,
            0x01,
            b'v',
            0x00,
        ]);
        m.push(0x16); // field 3 (i64): num_rows
        push_zz(&mut m, num_rows);
        m.extend_from_slice(&[0x19, 0x1c]); // field 4 (list<RowGroup>, len=1)
        // RowGroup: 1:columns (list<ColumnChunk>, len=1)
        m.extend_from_slice(&[0x19, 0x1c]);
        // ColumnChunk: 2:file_offset, 3:meta_data
        m.push(0x26);
        push_zz(&mut m, data_off);
        m.push(0x1c); // field 3 struct ColumnMetaData
        m.extend_from_slice(&[0x15, 0x02]); // 1:type = INT32 (1)
        m.extend_from_slice(&[0x19, 0x15, 0x00]); // 2:encodings = [PLAIN(0)]
        m.extend_from_slice(&[0x19, 0x18, 0x01, b'v']); // 3:path = ["v"]
        m.extend_from_slice(&[0x15, 0x00]); // 4:codec = UNCOMPRESSED (0)
        m.push(0x16); // 5:num_values
        push_zz(&mut m, num_rows);
        m.push(0x16); // 6:total_uncompressed_size
        push_zz(&mut m, col_sz);
        m.push(0x16); // 7:total_compressed_size
        push_zz(&mut m, col_sz);
        m.push(0x26); // 9:data_page_offset (delta 2 from field 7)
        push_zz(&mut m, data_off);
        m.extend_from_slice(&[0x00, 0x00]); // end ColumnMetaData, end ColumnChunk
        m.push(0x16); // RowGroup 2:total_byte_size
        push_zz(&mut m, col_sz);
        m.push(0x16); // RowGroup 3:num_rows
        push_zz(&mut m, num_rows);
        m.extend_from_slice(&[0x00, 0x00]); // end RowGroup, end FileMetaData
        f.extend_from_slice(&m);
        let flen = (f.len() - footer_start) as u32;
        f.extend_from_slice(&flen.to_le_bytes());
        f.extend_from_slice(b"PAR1");
        f
    };

    // 1a. Hostile `DELTA_BINARY_PACKED` with `block_size = 1 << 60`, `miniblocks = 1`, `bw = 0` must finish in < 200ms
    let mut delta_evil = Vec::new();
    push_uvar(&mut delta_evil, 1u64 << 60); // block_size = 2^60
    push_uvar(&mut delta_evil, 1); // miniblocks = 1
    push_uvar(&mut delta_evil, 1u64 << 50); // total_count = 2^50
    push_zz(&mut delta_evil, 42); // first_val = 42
    push_zz(&mut delta_evil, 1); // min_delta = 1
    delta_evil.push(0); // bw = 0
    let mut ph_evil = vec![0x15, 0x00, 0x15]; // 1:page_type=DATA_PAGE(0), 2:uncomp
    push_zz(&mut ph_evil, delta_evil.len() as i64);
    ph_evil.push(0x15); // 3:comp
    push_zz(&mut ph_evil, delta_evil.len() as i64);
    // 5:data_page_header (delta=2 -> 0x2c): 1:num_values=10, 2:encoding=DELTA_BINARY_PACKED(5), 3:def_enc=RLE(3), 4:rep_enc=RLE(3)
    ph_evil.extend_from_slice(&[0x2c, 0x15, 0x14, 0x15, 0x0a, 0x15, 0x06, 0x15, 0x06, 0x00, 0x00]);
    ph_evil.extend_from_slice(&delta_evil);
    let evil_pq = scratch.path().join("hostile_delta.parquet");
    fs::write(&evil_pq, build_one_col_parquet(false, &ph_evil, 10)).unwrap();
    let t0 = std::time::Instant::now();
    let ex = inspect_target(&evil_pq, false, false).unwrap();
    assert!(t0.elapsed().as_millis() < 1500, "hostile DELTA_BINARY_PACKED hung!");
    assert_eq!(ex.tables[0].row_count, Some(10));

    // 1b. Valid `DELTA_BINARY_PACKED` with large `bw = 0` miniblock (`block_size = 65536`, `total_count = 100_000`)
    let mut delta_bw0 = Vec::new();
    push_uvar(&mut delta_bw0, 65_536);
    push_uvar(&mut delta_bw0, 1);
    push_uvar(&mut delta_bw0, 100_000);
    push_zz(&mut delta_bw0, 100); // first_val = 100
    push_zz(&mut delta_bw0, 5); // min_delta = 5
    delta_bw0.push(0); // bw = 0 -> 100, 105, 110, ...
    push_zz(&mut delta_bw0, 5);
    delta_bw0.push(0);
    let mut ph_bw0 = vec![0x15, 0x00, 0x15];
    push_zz(&mut ph_bw0, delta_bw0.len() as i64);
    ph_bw0.push(0x15);
    push_zz(&mut ph_bw0, delta_bw0.len() as i64);
    ph_bw0.push(0x2c);
    ph_bw0.push(0x15);
    push_zz(&mut ph_bw0, 100_000);
    ph_bw0.extend_from_slice(&[0x15, 0x0a, 0x15, 0x06, 0x15, 0x06, 0x00, 0x00]);
    ph_bw0.extend_from_slice(&delta_bw0);
    let bw0_pq = scratch.path().join("fast_bw0.parquet");
    fs::write(&bw0_pq, build_one_col_parquet(false, &ph_bw0, 100_000)).unwrap();
    let bx = inspect_target(&bw0_pq, false, false).unwrap();
    assert_eq!(bx.tables[0].sample_rows, vec![vec!["100"], vec!["105"], vec!["110"]]);

    // 2. `DATA_PAGE_V1` with `BIT_PACKED` (`encoding = 4`) definition levels (no 4-byte length prefix!)
    // 4 values: [Some(10), None, Some(30), Some(40)] -> def levels [1, 0, 1, 1] LSB-first = 0b0000_1101 = 0x0d
    let mut bp_payload = vec![0b0000_1101u8];
    for v in [10i32, 30, 40] {
        bp_payload.extend_from_slice(&v.to_le_bytes());
    }
    let mut ph_bp = vec![0x15, 0x00, 0x15];
    push_zz(&mut ph_bp, bp_payload.len() as i64);
    ph_bp.push(0x15);
    push_zz(&mut ph_bp, bp_payload.len() as i64);
    // DataPageHeader: 1:num_values=4 (0x08), 2:encoding=PLAIN(0), 3:def_enc=BIT_PACKED(4 -> zz 0x08), 4:rep_enc=BIT_PACKED(4 -> zz 0x08)
    ph_bp.extend_from_slice(&[0x2c, 0x15, 0x08, 0x15, 0x00, 0x15, 0x08, 0x15, 0x08, 0x00, 0x00]);
    ph_bp.extend_from_slice(&bp_payload);
    let bp_pq = scratch.path().join("v1_bitpacked_def.parquet");
    fs::write(&bp_pq, build_one_col_parquet(true, &ph_bp, 4)).unwrap();
    let bpx = inspect_target(&bp_pq, false, false).unwrap();
    assert_eq!(bpx.tables[0].sample_rows, vec![vec!["10"], vec!["NULL"], vec!["30"]]);

    // 3. Arrow IPC batch-0 vs batch-1 replacement `DictionaryBatch` (`isDelta = false`) + missing `Schema` -> `CORRUPT_FOOTER`
    if has_ref_tool("python3", &["-c", "import pyarrow, pyarrow.ipc"]) {
        let rep_arrow = scratch.path().join("dict_replace.arrow");
        let py_arrow = r#"
import sys, struct, pyarrow as pa, pyarrow.ipc as ipc

# Generate valid framed IPC messages via stream writer with replacement dictionaries
sink = pa.BufferOutputStream()
b0 = pa.record_batch([pa.DictionaryArray.from_arrays(pa.array([0, 1], pa.int8()), pa.array(["alpha", "beta"]))], names=["tag"])
b1 = pa.record_batch([pa.DictionaryArray.from_arrays(pa.array([0, 1], pa.int8()), pa.array(["WRONG_A", "WRONG_B"]))], names=["tag"])
with ipc.new_stream(sink, b0.schema) as w:
    w.write_batch(b0)
    w.write_batch(b1)
raw = sink.getvalue().to_pybytes()

# Parse framed stream messages: [Schema, Dict0, Batch0, Dict1(isDelta=False), Batch1]
msgs = []
pos = 0
while pos + 8 <= len(raw):
    cont, mlen = struct.unpack_from("<Ii", raw, pos)
    if mlen == 0:
        break
    # Read bodyLength from Message FlatBuffer isn't even needed: align next 0xFFFFFFFF!
    hdr_end = pos + 8 + mlen
    # Find next message boundary by scanning or computing exact body sizes:
    msgs.append((pos, mlen, hdr_end))
    # Walk Message FlatBuffer to get bodyLength (field 3 -> vtable slot 3 -> offset 10)
    fb = raw[pos + 8 : hdr_end]
    root = struct.unpack_from("<I", fb, 0)[0]
    vt = root - struct.unpack_from("<i", fb, root)[0]
    vlen = struct.unpack_from("<H", fb, vt)[0]
    htype = fb[root + struct.unpack_from("<H", fb, vt + 6)[0]] if vlen > 6 and struct.unpack_from("<H", fb, vt + 6)[0] else 0
    blen = struct.unpack_from("<q", fb, root + struct.unpack_from("<H", fb, vt + 10)[0])[0] if vlen > 10 and struct.unpack_from("<H", fb, vt + 10)[0] else 0
    msgs[-1] = (htype, raw[pos : hdr_end + blen], 8 + mlen, blen)
    pos = hdr_end + blen

# Write standard Feather file first to borrow its exact Schema bytes, then build custom Footer
ref_sink = pa.BufferOutputStream()
with ipc.new_file(ref_sink, b0.schema) as fw:
    fw.write_batch(b0)
ref_bytes = ref_sink.getvalue().to_pybytes()
ref_flen = struct.unpack_from("<i", ref_bytes, len(ref_bytes) - 10)[0]
ref_footer = ref_bytes[len(ref_bytes) - 10 - ref_flen : len(ref_bytes) - 10]

# Extract Schema bytes from msgs[0] (Message.header table) or write [Dict0, Batch0, Dict1, Batch1]
# Simpler: take `ref_bytes` (which has `[ARROW1\0\0, Dict0, Batch0, Footer, flen, ARROW1]`)
# and splice `Dict1` + `Batch1` right after `Batch0`, appending both blocks to a rebuilt Footer!
out = bytearray(b"ARROW1\x00\x00")
dict_blks, rec_blks = [], []
for htype, chunk, meta_len, body_len in msgs[1:]:
    off = len(out)
    out.extend(chunk)
    if len(out) % 8:
        out.extend(b"\x00" * (8 - (len(out) % 8)))
    if htype == 2:
        dict_blks.append((off, meta_len, body_len))
    elif htype == 3:
        rec_blks.append((off, meta_len, body_len))

# Locate Schema sub-buffer inside ref_footer: copy entire ref_footer and append new block vectors
# Build a clean FlatBuffer Footer referencing the exact Schema table inside a combined buffer:
# Put ref_footer at offset 32 of new footer, read its Schema absolute pos, and point our new root table at it!
r_root = struct.unpack_from("<I", ref_footer, 0)[0]
r_vt = r_root - struct.unpack_from("<i", ref_footer, r_root)[0]
s_field_off = struct.unpack_from("<H", ref_footer, r_vt + 6)[0]
s_ref_pos = r_root + s_field_off + struct.unpack_from("<I", ref_footer, r_root + s_field_off)[0]

fb_out = bytearray()
# Placeholder root uoffset at 0..4
fb_out.extend(b"\x00" * 4)
# VTable for Footer (4 fields: version=0, schema=1, dictionaries=2, recordBatches=3):
# vtable_len = 12, table_len = 20, slots = [4, 8, 12, 16]
vt_pos = len(fb_out)
fb_out.extend(struct.pack("<HHHHHH", 12, 20, 4, 8, 12, 16))
root_pos = len(fb_out)
struct.pack_into("<I", fb_out, 0, root_pos)
fb_out.extend(struct.pack("<i", root_pos - vt_pos)) # soffset to vtable
fb_out.extend(struct.pack("<hH", 4, 0)) # version = V5 (4), pad
fb_out.extend(b"\x00" * 12) # placeholders for schema, dicts, batches uoffsets

def write_blks(blks):
    if len(fb_out) % 8:
        fb_out.extend(b"\x00" * (8 - (len(fb_out) % 8)))
    vpos = len(fb_out)
    fb_out.extend(struct.pack("<I", len(blks)))
    for o, m, b in blks:
        fb_out.extend(struct.pack("<qiiq", o, m, 0, b))
    return vpos

d_pos = write_blks(dict_blks)
b_pos = write_blks(rec_blks)
if len(fb_out) % 8:
    fb_out.extend(b"\x00" * (8 - (len(fb_out) % 8)))
base_ref = len(fb_out)
fb_out.extend(ref_footer)
s_abs = base_ref + s_ref_pos

struct.pack_into("<I", fb_out, root_pos + 8, s_abs - (root_pos + 8))
struct.pack_into("<I", fb_out, root_pos + 12, d_pos - (root_pos + 12))
struct.pack_into("<I", fb_out, root_pos + 16, b_pos - (root_pos + 16))

out.extend(fb_out)
out.extend(struct.pack("<i", len(fb_out)))
out.extend(b"ARROW1")
open(sys.argv[1], "wb").write(out)
"#;
        assert!(
            Command::new("python3")
                .args(["-c", py_arrow])
                .arg(&rep_arrow)
                .status()
                .unwrap()
                .success()
        );
        let ax = inspect_target(&rep_arrow, false, false).unwrap();
        assert_eq!(ax.tables[0].row_count, Some(4));
        assert_eq!(
            ax.tables[0].sample_rows,
            vec![vec!["alpha"], vec!["beta"]],
            "batch 0 must use Dict0 before replacement Dict1!"
        );
    }

    // Arrow IPC file & stream missing Schema table -> `CORRUPT_FOOTER` + `exact == false`
    let mut no_schema_arrow = b"ARROW1\x00\x00".to_vec();
    // Minimal FlatBuffer root table with empty vtable `[4, 4]` (0 fields -> Schema is None!)
    let empty_fb: [u8; 12] = [8, 0, 0, 0, 4, 0, 4, 0, 4, 0, 0, 0];
    no_schema_arrow.extend_from_slice(&empty_fb);
    no_schema_arrow.extend_from_slice(&(empty_fb.len() as i32).to_le_bytes());
    no_schema_arrow.extend_from_slice(b"ARROW1");
    let ns_arrow_p = scratch.path().join("no_schema.arrow");
    fs::write(&ns_arrow_p, &no_schema_arrow).unwrap();
    let nsx = inspect_target(&ns_arrow_p, false, false).unwrap();
    assert!(nsx.hazards.iter().any(|h| h.code == "CORRUPT_FOOTER"));

    let ns_stream_p = scratch.path().join("no_schema.arrows");
    // Stream with only EOS marker `[0xFFFFFFFF, 0]` and no Schema message
    let mut eos_only = vec![0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0];
    // Or a valid empty-table message followed by EOS so it enters `xray_arrow_ipc_stream_opened`:
    let mut valid_msg = vec![0xff, 0xff, 0xff, 0xff, 12, 0, 0, 0];
    valid_msg.extend_from_slice(&empty_fb);
    valid_msg.append(&mut eos_only);
    fs::write(&ns_stream_p, &valid_msg).unwrap();
    let nss = inspect_target(&ns_stream_p, false, false).unwrap();
    assert!(nss.hazards.iter().any(|h| h.code == "CORRUPT_FOOTER"));
    assert!(!nss.tables[0].row_count_exact);

    // 4. Truncated `.csv.gz` preserving pre-error rows + `TRUNCATED_TRAILER` + `row_count_exact == false`
    {
        use flate2::{Compression, write::GzEncoder};
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(b"id,city\n1,Porto\n2,Lisbon\n3,Braga").unwrap();
        let mut gz_bytes = enc.finish().unwrap();
        gz_bytes.truncate(gz_bytes.len() - 6); // chop CRC32/ISIZE trailer
        let trunc_gz = scratch.path().join("trunc_rows.csv.gz");
        fs::write(&trunc_gz, &gz_bytes).unwrap();
        let gx = inspect_target(&trunc_gz, false, false).unwrap();
        assert!(gx.hazards.iter().any(|h| h.code == "TRUNCATED_TRAILER"));
        assert!(!gx.tables[0].row_count_exact);
        assert_eq!(gx.tables[0].row_count, Some(3));
        assert_eq!(
            gx.tables[0].sample_rows,
            vec![vec!["1", "Porto"], vec!["2", "Lisbon"], vec!["3", "Braga"]]
        );
    }

    // 5. CSV with ISO timestamps + `[ERROR]` cells NOT exiting `3`, plus `PAR1,val\n` CSV staying CSV
    let log_like_csv = scratch.path().join("events_with_levels.csv");
    fs::write(
        &log_like_csv,
        "ts,level,detail\n2026-12-31T01:02:03Z,[ERROR],connection timeout\n2026-12-31T01:02:04Z,[INFO],retry succeeded\n",
    )
    .unwrap();
    let lc_out = zpeek_bin()
        .env("ZPEEK_CACHE_DIR", &cache_dir)
        .args(["--json", log_like_csv.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(lc_out.status.success(), "CSV with timestamps + [ERROR] falsely exited 3!");
    assert!(String::from_utf8(lc_out.stdout).unwrap().contains("\"format\":\"csv\""));

    let par_csv = scratch.path().join("par1_header.csv");
    fs::write(&par_csv, "PAR1,amount\nalpha,42\nbeta,99\n").unwrap();
    let pcx = inspect_target(&par_csv, false, false).unwrap();
    assert_eq!(pcx.format, "csv");
    assert_eq!(pcx.tables[0].row_count, Some(2));

    // 6. Quoted `"05806"` (`utf8`, NO `LEADING_ZERO_ID`) vs unquoted `05806` (`int64` + `LEADING_ZERO_ID`) + `Infinity` -> `NONFINITE_NUMBER`
    let qz_csv = scratch.path().join("quoted_vs_unquoted_zip.csv");
    fs::write(
        &qz_csv,
        "zip_quoted,zip_raw,metric\n\"05806\",05806,1.25\n\"09280\",09280,Infinity\n\"04018\",04018,-1e500\n",
    )
    .unwrap();
    let qzx = inspect_target(&qz_csv, true, false).unwrap();
    assert_eq!(qzx.tables[0].columns[0].data_type, "utf8");
    assert_eq!(qzx.tables[0].columns[1].data_type, "int64");
    assert_eq!(qzx.tables[0].columns[2].data_type, "float64");
    assert!(
        !qzx.hazards
            .iter()
            .any(|h| h.code == "LEADING_ZERO_ID" && h.location == "column:zip_quoted")
    );
    assert!(
        qzx.hazards.iter().any(|h| h.code == "LEADING_ZERO_ID" && h.location == "column:zip_raw")
    );
    assert!(
        qzx.hazards.iter().any(|h| h.code == "NONFINITE_NUMBER" && h.location == "column:metric")
    );

    // 7. SQLite multi-space / newline `WITHOUT   ROWID`, `PRIMARY\n  KEY`, and `NOT  \t NULL`
    if has_ref_tool("python3", &["-c", "import sqlite3"]) {
        let ws_db = scratch.path().join("ws_ddl.sqlite");
        let py_ws = r#"
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
con.execute("CREATE TABLE kv (\n  k TEXT NOT  \t\n  NULL,\n  v INTEGER,\n  PRIMARY\n    KEY (k)\n) WITHOUT   \n\t ROWID")
con.executemany("INSERT INTO kv VALUES (?, ?)", [("a", 1), ("b", 2)])
con.commit()
con.close()
"#;
        assert!(
            Command::new("python3").args(["-c", py_ws]).arg(&ws_db).status().unwrap().success()
        );
        let wsx = inspect_target(&ws_db, false, false).unwrap();
        assert_eq!(wsx.tables[0].columns.len(), 2);
        assert!(wsx.tables[0].columns[0].is_primary_key);
        assert!(!wsx.tables[0].columns[0].nullable);
        assert_eq!(wsx.tables[0].row_count, Some(2));
    }

    // 8. Pretty-printed JSON `{"a": 1,\n  "b": 2}`, bidi spoofing escape, & exact `--columns id`
    assert_eq!(zenpeek::sys::sanitize_tty_str("ok\u{202E}spoof", false), "ok\\u{202e}spoof");
    let pretty_json = scratch.path().join("pretty_inline.json");
    fs::write(&pretty_json, "{\"id\": 7,\n  \"id_extra\": 99,\n  \"name\": \"Ada\"}\n").unwrap();
    let pjx = inspect_target(&pretty_json, false, false).unwrap();
    assert!(!pjx.hazards.iter().any(|h| h.code == "MALFORMED_JSONL"));
    assert_eq!(pjx.tables[0].row_count, Some(1));

    let col_exact = zpeek_bin()
        .env("ZPEEK_CACHE_DIR", &cache_dir)
        .args(["--json", "--columns", "id", pretty_json.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(col_exact.status.success());
    let ce_s = String::from_utf8(col_exact.stdout).unwrap();
    assert!(ce_s.contains("\"name\":\"id\"") && !ce_s.contains("\"name\":\"id_extra\""));

    // 9. Telemetry `dataset_bytes_inspected` excludes refused `.tar.gz` and handed-off `.log` bytes
    let tel_cache = scratch.path().join("tel_cache");
    let big_tgz = scratch.path().join("bundle.tar.gz");
    fs::write(&big_tgz, vec![0x1f; 2048]).unwrap();
    let tiny_csv = scratch.path().join("tiny.csv");
    fs::write(&tiny_csv, b"a,b\n1,2\n").unwrap(); // 8 bytes

    let r_tgz = zpeek_bin()
        .env("ZPEEK_CACHE_DIR", &tel_cache)
        .env("ZPEEK_TELEMETRY", "1")
        .arg(&big_tgz)
        .output()
        .unwrap();
    assert_eq!(r_tgz.status.code(), Some(3));

    let r_csv = zpeek_bin()
        .env("ZPEEK_CACHE_DIR", &tel_cache)
        .env("ZPEEK_TELEMETRY", "1")
        .arg(&tiny_csv)
        .output()
        .unwrap();
    assert!(r_csv.status.success());

    let st_out = zpeek_bin()
        .env("ZPEEK_CACHE_DIR", &tel_cache)
        .args(["--stats", "--json"])
        .output()
        .unwrap();
    assert!(st_out.status.success());
    let st_json = String::from_utf8(st_out.stdout).unwrap();
    assert!(
        st_json.contains("\"runs\":2")
            && st_json.contains("\"handoffs\":1")
            && st_json.contains("\"dataset_bytes_inspected\":8"),
        "expected refused .tar.gz bytes excluded from dataset_bytes_inspected, got: {st_json}"
    );
}
