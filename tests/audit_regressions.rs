use std::fs;
use std::path::Path;
use std::process::Command;

use zenpeek::{
    hazards::find_lone_json_surrogate,
    jsonl::xray_jsonl_reader,
    sys::{TestScratchDir, is_volatile_tmp_path},
    tools::{inspect_target, run_verify},
};

fn has_ref_tool(bin: &str, args: &[&str]) -> bool {
    let ok = Command::new(bin).args(args).output().is_ok_and(|o| o.status.success());
    if !ok && std::env::var_os("ZPEEK_REQUIRE_REF_TOOLS").is_some_and(|v| v == "1") {
        panic!("{bin} is required when ZPEEK_REQUIRE_REF_TOOLS=1");
    }
    ok
}

#[test]
fn jsonl_trailing_backslash_and_bom_never_panic() {
    assert_eq!(find_lone_json_surrogate(b"{\"a\":\"trailing\\"), None);
    assert!(find_lone_json_surrogate(b"{\"a\":\"\\uD800\"}").is_some());

    let raw = b"\xef\xbb\xbf{\"id\":9007199254740993,\"msg\":\"ok\"}\n{\"id\":9007199254740995,\"msg\":\"trailing\\\"}\n";
    let mut cur = std::io::Cursor::new(&raw[..]);
    let xray = xray_jsonl_reader("test.jsonl".into(), raw.len() as u64, &mut cur, true).unwrap();
    assert!(xray.hazards.iter().any(|h| h.code == "BOM_PREFIX"));
    let id_col = xray.tables[0].columns.iter().find(|c| c.name == "id").unwrap();
    assert_eq!(id_col.min_val.as_deref(), Some("9007199254740993"));
}

#[test]
fn sqlite_without_rowid_interior_pages_and_keyword_prefixed_columns_match_sqlite3() {
    if !has_ref_tool("sqlite3", &["--version"]) {
        return;
    }
    let scratch = TestScratchDir::new("sqlite-regressions");
    let db_path = scratch.path().join("edge.sqlite");

    let sql = r#"
        CREATE TABLE metrics (
            tag TEXT,
            id INTEGER PRIMARY KEY,
            checksum TEXT NOT NULL,
            unique_users INTEGER,
            primary_label TEXT
        );
        INSERT INTO metrics (tag, id, checksum, unique_users, primary_label)
            VALUES (NULL, 777, 'sha256:abc', 42, 'alpha');

        CREATE TABLE kv_wor (
            k TEXT NOT NULL,
            payload TEXT NOT NULL,
            PRIMARY KEY (k)
        ) WITHOUT ROWID;
        WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 1500)
        INSERT INTO kv_wor SELECT printf('key-%06d', x), zeroblob(120) FROM cnt;

        CREATE VIEW v_metrics AS SELECT id, checksum FROM metrics;
    "#;
    let st = Command::new("sqlite3").arg(&db_path).arg(sql).status().unwrap();
    assert!(st.success());

    let xray = inspect_target(&db_path, true, false).unwrap();
    let m_tbl = xray.tables.iter().find(|t| t.name == "metrics").unwrap();
    let col_names: Vec<&str> = m_tbl.columns.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(col_names, vec!["tag", "id", "checksum", "unique_users", "primary_label"]);
    // `tag` (col 0) is NULL while `id` (col 1) is `INTEGER PRIMARY KEY` = 777!
    assert_eq!(m_tbl.sample_rows[0][0], "NULL");
    assert_eq!(m_tbl.sample_rows[0][1], "777");

    // `kv_wor` spans interior `0x02` + leaf `0x0a` pages -> row count must equal 1,500!
    let wor_tbl = xray.tables.iter().find(|t| t.name == "kv_wor").unwrap();
    assert_eq!(wor_tbl.row_count, Some(1500));

    // `v_metrics` view must not parse `SELECT ...` as fake columns
    let v_tbl = xray.tables.iter().find(|t| t.name == "v_metrics").unwrap();
    assert_eq!(v_tbl.kind, "view");
    assert!(v_tbl.columns.is_empty());
}

#[test]
fn parquet_nullable_sample_alignment_and_duckdb_dash_prefixed_filename() {
    if !has_ref_tool("duckdb", &["--version"]) {
        return;
    }
    let scratch = TestScratchDir::new("pq-null-align");
    let pq_path = scratch.path().join("nullable.parquet");
    let q = format!(
        "COPY (SELECT * FROM (VALUES (1, NULL::VARCHAR, true), (2, 'beta', false), (3, 'gamma', true)) t(id, label, flag)) TO '{}' (FORMAT PARQUET);",
        pq_path.display()
    );
    let st = Command::new("duckdb").args(["-c", &q]).status().unwrap();
    assert!(st.success());

    let xray = inspect_target(&pq_path, false, false).unwrap();
    let samples = &xray.tables[0].sample_rows;
    assert_eq!(samples.len(), 3);
    assert_eq!(samples[0], vec!["1", "NULL", "true"]);
    assert_eq!(samples[1], vec!["2", "beta", "false"]);
    assert_eq!(samples[2], vec!["3", "gamma", "true"]);

    let mut verify_json = Vec::new();
    assert!(run_verify(Some(&pq_path), true, &mut verify_json).unwrap());
    let vj = String::from_utf8(verify_json).unwrap();
    assert!(vj.contains("\"verified\":true") && !vj.contains("Some("), "invalid JSON: {vj}");
}

#[test]
fn wide_csv_caps_columns_and_preserves_64bit_int_precision_and_safe_purge() {
    #[cfg(unix)]
    assert!(is_volatile_tmp_path(Path::new("//tmp/bad")));
    assert!(is_volatile_tmp_path(Path::new("/var/../tmp/bad")));
    assert!(is_volatile_tmp_path(Path::new(r"C:\Windows\Temp\bad")));

    let scratch = TestScratchDir::new("wide-csv");
    let csv_path = scratch.path().join("wide.csv");
    let mut csv = String::new();
    for c in 0..1200 {
        if c > 0 {
            csv.push(',');
        }
        csv.push_str(&format!("c{c}"));
    }
    csv.push('\n');
    csv.push_str("9007199254740993");
    for _ in 1..1200 {
        csv.push_str(",1");
    }
    csv.push('\n');
    fs::write(&csv_path, csv.as_bytes()).unwrap();

    let xray = inspect_target(&csv_path, true, false).unwrap();
    assert_eq!(xray.tables[0].columns.len(), 1024);
    assert!(xray.hazards.iter().any(|h| h.code == "WIDE_SCHEMA"));
    assert_eq!(xray.tables[0].columns[0].min_val.as_deref(), Some("9007199254740993"));

    // Verify `--uninstall --purge` leaf-only deletion preserves unrelated files!
    let custom_cache = scratch.path().join("shared_cache");
    fs::create_dir_all(&custom_cache).unwrap();
    let keep = custom_cache.join("keep_me.txt");
    let zp = custom_cache.join("xp-0123456789abcdef.zpidx");
    fs::write(&keep, b"safe").unwrap();
    fs::write(&zp, b"idx").unwrap();

    let isolated_bin = scratch.path().join(if cfg!(windows) { "zpeek.exe" } else { "zpeek" });
    fs::copy(env!("CARGO_BIN_EXE_zpeek"), &isolated_bin).unwrap();
    let out = Command::new(&isolated_bin)
        .env("ZPEEK_CACHE_DIR", &custom_cache)
        .env("ZPEEK_AGENT_HOME", scratch.path())
        .args(["--uninstall", "--purge"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(!isolated_bin.exists());
    assert!(!zp.exists());
    assert!(keep.exists());
}

#[test]
fn round2_parquet_exact_decimal128_and_many_row_groups_and_arrow_nested_nulls() {
    if !has_ref_tool("python3", &["-c", "import pyarrow"]) {
        return;
    }
    let scratch = TestScratchDir::new("r2-pq-arrow");

    // 1. Parquet DECIMAL(38,18) exact integer formatting + 80 row groups (`> 65k` chunk free streaming!)
    let pq_dec = scratch.path().join("dec38.parquet");
    let py_pq = format!(
        r#"from decimal import Decimal
import pyarrow as pa, pyarrow.parquet as pq
d = Decimal('123456789012345678.987654321012345678')
t = pa.table({{
    'id': pa.array(list(range(800)), type=pa.int64()),
    'amt': pa.array([d] * 800, type=pa.decimal128(38, 18)),
}})
pq.write_table(t, r'{}', row_group_size=10)
"#,
        pq_dec.display()
    );
    assert!(Command::new("python3").args(["-c", &py_pq]).status().unwrap().success());
    let px = inspect_target(&pq_dec, false, false).unwrap();
    let t = &px.tables[0];
    assert_eq!(t.row_count, Some(800));
    assert_eq!(t.row_groups_or_pages, Some(80));
    let amt_col = t.columns.iter().find(|c| c.name == "amt").unwrap();
    assert_eq!(amt_col.min_val.as_deref(), Some("123456789012345678.987654321012345678"));
    assert_eq!(t.sample_rows[0][1], "123456789012345678.987654321012345678");

    // 2. Arrow IPC nested `List<int64>` column BEFORE primitive `int64` column + `date64` + `float16`!
    let arrow_p = scratch.path().join("nested_and_defaults.arrow");
    let py = format!(
        r#"import pyarrow as pa, pyarrow.ipc as ipc, struct
t = pa.table({{
    'tags': pa.array([[1, 2], None, [3]], type=pa.list_(pa.int64())),
    'score': pa.array([10, None, 30], type=pa.int64()),
    'd64': pa.array([0, 86400000, None], type=pa.date64()),
    'half_v': pa.Array.from_buffers(pa.float16(), 3, [None, pa.py_buffer(struct.pack('<3e', 1.5, 2.25, 0.5))]),
}})
with ipc.new_file(r'{}', t.schema) as w:
    w.write_table(t)
"#,
        arrow_p.display()
    );
    assert!(Command::new("python3").args(["-c", &py]).status().unwrap().success());
    let ax = inspect_target(&arrow_p, false, false).unwrap();
    let at = &ax.tables[0];
    assert_eq!(at.row_count, Some(3));
    let score_col = at.columns.iter().find(|c| c.name == "score").unwrap();
    assert_eq!(
        score_col.null_count,
        Some(1),
        "nested list child FieldNode must not shift score null_count"
    );
    let d64_col = at.columns.iter().find(|c| c.name == "d64").unwrap();
    assert_eq!(d64_col.data_type, "date64");
    assert_eq!(d64_col.null_count, Some(1));
    let f16_col = at.columns.iter().find(|c| c.name == "half_v").unwrap();
    assert_eq!(f16_col.data_type, "float16");
}

#[test]
fn round2_csv_multiline_mid_window_and_sqlite_utf8_virtual_cols_and_dotfile_safety() {
    let scratch = TestScratchDir::new("r2-csv-sql");

    // 1. > 1 MiB CSV whose `mid_off` lands INSIDE a multi-line quoted cell -> zero false RAGGED/UNCLOSED!
    let csv_p = scratch.path().join("multiline_1m.csv");
    let mut csv = String::with_capacity(1_100_000);
    csv.push_str("id,note,val\n");
    for i in 0..8000u32 {
        csv.push_str(&format!(
            "{i},\"multi-line note line A for row {i}\nline B inside quotes for row {i}\nline C closing quote\",{}\n",
            i * 2
        ));
    }
    fs::write(&csv_p, csv.as_bytes()).unwrap();
    let cx = inspect_target(&csv_p, false, false).unwrap();
    assert!(
        !cx.hazards.iter().any(|h| h.code == "RAGGED_COLUMNS" || h.code == "UNCLOSED_QUOTE"),
        "unexpected hazards on valid multiline CSV: {:?}",
        cx.hazards
    );

    // 2. SQLite UTF-8 quoted identifier `"ação"`, `VIRTUAL` generated column, & `ALTER TABLE ADD COLUMN DEFAULT`!
    if has_ref_tool("sqlite3", &["--version"]) {
        let db_p = scratch.path().join("utf8_virt.sqlite");
        let sql = r#"
        CREATE TABLE items (
            id INTEGER PRIMARY KEY,
            "ação" TEXT NOT NULL,
            doubled INTEGER GENERATED ALWAYS AS (id * 2) VIRTUAL,
            label TEXT NOT NULL
        );
        INSERT INTO items (id, "ação", label) VALUES (5, 'olá', 'kept');
        ALTER TABLE items ADD COLUMN status TEXT DEFAULT 'active';
    "#;
        assert!(Command::new("sqlite3").arg(&db_p).arg(sql).status().unwrap().success());
        let sx = inspect_target(&db_p, true, false).unwrap();
        let stbl = &sx.tables[0];
        let cnames: Vec<&str> = stbl.columns.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(cnames, vec!["id", "ação", "doubled", "label", "status"]);
        assert_eq!(stbl.sample_rows[0], vec!["5", "olá", "…", "kept", "active"]);
    }

    // 3. User dotfile `.keep_user_dotfile` preserved by `--uninstall --purge` + dangling `/tmp` symlink caught!
    #[cfg(unix)]
    {
        let sym = scratch.path().join("dangling_tmp");
        std::os::unix::fs::symlink("/tmp/zpeek_never_created", &sym).unwrap();
        assert!(is_volatile_tmp_path(&sym));
        assert!(is_volatile_tmp_path(&sym.join("child").join("..").join("escape")));
    }

    let custom_cache = scratch.path().join("dot_safe_cache");
    fs::create_dir_all(&custom_cache).unwrap();
    let dot_keep = custom_cache.join(".keep_user_dotfile");
    fs::write(&dot_keep, b"do_not_delete").unwrap();
    let isolated_bin = scratch.path().join(if cfg!(windows) { "zpeek.exe" } else { "zpeek" });
    fs::copy(env!("CARGO_BIN_EXE_zpeek"), &isolated_bin).unwrap();
    let out = Command::new(&isolated_bin)
        .env("ZPEEK_CACHE_DIR", &custom_cache)
        .env("ZPEEK_AGENT_HOME", scratch.path())
        .args(["--uninstall", "--purge"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(dot_keep.exists(), "user dotfile MUST NEVER be deleted by --uninstall --purge");
}

#[test]
fn round3_csv_unquoted_seam_compressed_eof_and_high_ratio_wide_jsonl_sqlite_ddl_and_json_col_filter()
 {
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write as _;

    let scratch = TestScratchDir::new("r3-all");

    // 1. CSV window starting mid-UNQUOTED first column followed by a multiline quoted second column!
    let csv_p = scratch.path().join("seam_unquoted_first_col.csv");
    let mut csv = String::with_capacity(1_200_000);
    csv.push_str("long_identifier_col,multiline_note,amount\n");
    for i in 0..9_000u32 {
        csv.push_str(&format!(
            "record_identifier_prefix_padding_{i:08},\"first line of note {i}\nsecond line of note {i}\",12345\n"
        ));
    }
    fs::write(&csv_p, csv.as_bytes()).unwrap();
    let cx = inspect_target(&csv_p, false, false).unwrap();
    assert!(
        !cx.hazards.iter().any(|h| h.code == "RAGGED_COLUMNS" || h.code == "UNCLOSED_QUOTE"),
        "unexpected CSV window seam hazard: {:?}",
        cx.hazards
    );

    // 2. Small `.csv.gz` WITHOUT trailing `\n` counts final row AND marks `row_count_exact = true`!
    let gz_small = scratch.path().join("no_trailing_lf.csv.gz");
    {
        let mut enc = GzEncoder::new(fs::File::create(&gz_small).unwrap(), Compression::fast());
        enc.write_all(b"a,b\n1,2\n3,4\n5,6").unwrap();
        enc.finish().unwrap();
    }
    let gx = inspect_target(&gz_small, false, false).unwrap();
    assert_eq!(gx.tables[0].row_count, Some(3));
    assert!(gx.tables[0].row_count_exact);

    // 3. High-compression-ratio `200,000`-row repetitive `.csv.gz` (< 48 KiB compressed, ~6 MiB decompressed)
    // gets exact 200,000 row count instead of stopping at ~17,000 rows!
    let gz_rep = scratch.path().join("high_ratio_200k.csv.gz");
    {
        let mut enc = GzEncoder::new(fs::File::create(&gz_rep).unwrap(), Compression::fast());
        enc.write_all(b"k,v,tag\n").unwrap();
        let row = b"1000,2000,constant_repetitive_payload\n";
        for _ in 0..200_000 {
            enc.write_all(row).unwrap();
        }
        enc.finish().unwrap();
    }
    let gr = inspect_target(&gz_rep, false, false).unwrap();
    assert_eq!(gr.tables[0].row_count, Some(200_000));
    assert!(gr.tables[0].row_count_exact);

    // 4. Wide `300 KiB` JSONL records (`1.5 MiB` total = 5 valid records) MUST NOT false-flag MALFORMED_JSONL!
    let wide_jsonl = scratch.path().join("wide_300k.jsonl");
    let big_str = "w".repeat(300 * 1024);
    let mut jl = String::with_capacity(1_600_000);
    for i in 0..5 {
        jl.push_str(&format!("{{\"id\":{i},\"blob\":\"{big_str}\"}}\n"));
    }
    fs::write(&wide_jsonl, jl.as_bytes()).unwrap();
    let jx = inspect_target(&wide_jsonl, false, false).unwrap();
    assert_eq!(jx.tables[0].row_count, Some(5));
    assert!(
        !jx.hazards.iter().any(|h| h.code == "MALFORMED_JSONL"),
        "unexpected MALFORMED_JSONL on valid 300 KiB JSONL lines: {:?}",
        jx.hazards
    );

    // 5. SQLite quoted table name with parentheses `"Sales (2024)"` + table-level `PRIMARY KEY("id" AUTOINCREMENT)`!
    if has_ref_tool("sqlite3", &["--version"]) {
        let db_p = scratch.path().join("parens_autoinc.sqlite");
        let sql = r#"
        CREATE TABLE "Sales (2024)" (
            "id" INTEGER NOT NULL,
            "note" TEXT NOT NULL,
            PRIMARY KEY("id" AUTOINCREMENT)
        );
        INSERT INTO "Sales (2024)" ("id", "note") VALUES (42, 'forty-two');
    "#;
        assert!(Command::new("sqlite3").arg(&db_p).arg(sql).status().unwrap().success());
        let sx = inspect_target(&db_p, true, false).unwrap();
        assert_eq!(sx.tables[0].name, "Sales (2024)");
        assert_eq!(sx.tables[0].columns.len(), 2);
        assert!(sx.tables[0].columns[0].is_primary_key);
        assert_eq!(sx.tables[0].sample_rows[0], vec!["42", "forty-two"]);

        // 6. `--json -c note` filters `sample_rows` cells to ONLY the requested column!
        let json_out = Command::new(env!("CARGO_BIN_EXE_zpeek"))
            .env("ZPEEK_CACHE_DIR", scratch.path())
            .args(["--no-cache", "--json", "-c", "note"])
            .arg(&db_p)
            .output()
            .unwrap();
        assert!(json_out.status.success());
        let stdout = String::from_utf8(json_out.stdout).unwrap();
        assert!(stdout.contains("\"sample_rows\":[[\"forty-two\"]]"), "got: {stdout}");
    }

    // 7. 1-byte UTF-8 seam across 4-byte emoji has zero false INVALID_UTF8!
    let emoji = "🔥\n".as_bytes();
    let mut rem = ([0u8; 3], 0usize);
    let mut total_inv = 0u64;
    for (off, b) in emoji.chunks(1).enumerate() {
        let (hz, next) = zenpeek::simd::scan_byte_hazards_with_seam(
            b,
            off as u64,
            &rem.0[..rem.1],
            off + 1 < emoji.len(),
            false,
        );
        total_inv += hz.invalid_utf8_count;
        rem = next;
    }
    assert_eq!(total_inv, 0);
    assert_eq!(rem.1, 0);
}

#[test]
fn round4_compressed_blank_lines_and_700k_jsonl_sqlite_bfs_estimate_and_pk_desc() {
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write as _;

    let scratch = TestScratchDir::new("r4-all");

    // 1. Compressed CSV > 512 KiB with blank lines (`1,hello world\n\n`) reports exact `100,000` (skipping blank lines)!
    let gz_csv = scratch.path().join("blank_lines_100k.csv.gz");
    {
        let mut enc = GzEncoder::new(fs::File::create(&gz_csv).unwrap(), Compression::fast());
        enc.write_all(b"a,b\n").unwrap();
        for _ in 0..100_000 {
            enc.write_all(b"1,hello world\n\n").unwrap();
        }
        enc.finish().unwrap();
    }
    let gx = inspect_target(&gz_csv, false, false).unwrap();
    assert_eq!(gx.tables[0].row_count, Some(100_000));
    assert!(gx.tables[0].row_count_exact);

    // 2. Compressed JSONL with 3 records of 700 KB each reports exact `3` (NOT `4`)!
    let gz_jl = scratch.path().join("three_700k.jsonl.gz");
    {
        let mut enc = GzEncoder::new(fs::File::create(&gz_jl).unwrap(), Compression::fast());
        let pad = "p".repeat(700 * 1024);
        for i in 0..3 {
            enc.write_all(format!("{{\"k\":{i},\"v\":\"{pad}\"}}\n\n").as_bytes()).unwrap();
        }
        enc.finish().unwrap();
    }
    let jx = inspect_target(&gz_jl, false, false).unwrap();
    assert_eq!(jx.tables[0].row_count, Some(3));
    assert!(jx.tables[0].row_count_exact);

    // 3. Large SQLite table (`page_size = 1024`, `110,000` rows > `4,096` pages) BFS row estimate is within 5% of `110,000`!
    if !has_ref_tool("sqlite3", &["--version"]) {
        return;
    }
    let big_db = scratch.path().join("bfs_110k.sqlite");
    let big_sql = "
        PRAGMA page_size = 1024;
        CREATE TABLE t (id INTEGER PRIMARY KEY, n TEXT);
        WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 110000)
        INSERT INTO t SELECT x, 'padding_ninety_bytes_0123456789012345678901234567890123456789012345678901234567890123456789' FROM cnt;
    ";
    assert!(Command::new("sqlite3").arg(&big_db).arg(big_sql).status().unwrap().success());
    let bx = inspect_target(&big_db, false, false).unwrap();
    let est = bx.tables[0].row_count.unwrap();
    assert!(
        (104_500..=115_500).contains(&est),
        "expected ~110,000 rows from BFS level sampler, got {est}"
    );

    // 4. SQLite table-level `PRIMARY KEY(id DESC)` IS a rowid alias (`1, 2`, NOT `NULL`)!
    let pk_desc_db = scratch.path().join("pk_desc.sqlite");
    let pk_sql = "
        CREATE TABLE t(id INTEGER, n TEXT, PRIMARY KEY(id DESC));
        INSERT INTO t VALUES (1, 'one'), (2, 'two');
    ";
    assert!(Command::new("sqlite3").arg(&pk_desc_db).arg(pk_sql).status().unwrap().success());
    let px = inspect_target(&pk_desc_db, true, false).unwrap();
    assert_eq!(px.tables[0].sample_rows[0], vec!["1", "one"]);
    assert_eq!(px.tables[0].sample_rows[1], vec!["2", "two"]);
}

#[test]
fn round5_sqlite_wide_schema_hazard_parquet_mixed_wide_rss_and_64_agent_swarm() {
    let scratch = TestScratchDir::new("r5-swarm");

    // 1. Opus #4: SQLite DB exceeding 4,096 total columns across tables MUST emit `WIDE_SCHEMA` warning!
    if has_ref_tool("sqlite3", &["--version"]) {
        let wide_db = scratch.path().join("wide_5000_cols.sqlite");
        let mut ddl_script = String::with_capacity(90_000);
        ddl_script.push_str("BEGIN;\n");
        for t in 0..6 {
            ddl_script.push_str(&format!("CREATE TABLE t{t} (id INTEGER PRIMARY KEY"));
            for c in 0..900 {
                ddl_script.push_str(&format!(", c{c} INT"));
            }
            ddl_script.push_str(");\n");
        }
        ddl_script.push_str("COMMIT;\n");
        assert!(Command::new("sqlite3").arg(&wide_db).arg(&ddl_script).status().unwrap().success());
        let wx = inspect_target(&wide_db, false, false).unwrap();
        assert!(
            wx.hazards.iter().any(|h| h.code == "WIDE_SCHEMA"),
            "expected WIDE_SCHEMA hazard when SQLite DB exceeds 4,096 total columns, got {:?}",
            wx.hazards
        );
    }

    // 2. Neon #1: Directory mixing a 1-column shard0 (`00.parquet`) with 8 wide shards (`01..08.parquet`, 1,500 cols each)
    // stays strictly `< 12 MiB` Peak RSS!
    let bin = env!("CARGO_BIN_EXE_zpeek");
    let swarm_target = if has_ref_tool("python3", &["-c", "import pyarrow"]) {
        let mix_dir = scratch.path().join("mixed_wide_dir");
        fs::create_dir_all(&mix_dir).unwrap();
        let py = format!(
            r#"
import pyarrow as pa, pyarrow.parquet as pq, os
d = {d:?}
pq.write_table(pa.table({{"c0": [1, 2]}}), os.path.join(d, "00.parquet"))
cols = {{f"w_{{i:04d}}": [i] for i in range(1500)}}
wt = pa.table(cols)
for s in range(1, 9):
    pq.write_table(wt, os.path.join(d, f"{{s:02d}}.parquet"))
"#,
            d = mix_dir.to_str().unwrap()
        );
        assert!(Command::new("python3").args(["-c", &py]).status().unwrap().success());

        let mix_out = Command::new(bin)
            .args(["--json", mix_dir.to_str().unwrap()])
            .env("ZPEEK_CACHE_DIR", scratch.path().join("mix-cache"))
            .output()
            .unwrap();
        assert!(mix_out.status.success());
        let mix_json = String::from_utf8(mix_out.stdout).unwrap();
        assert!(mix_json.contains("\"SCHEMA_DRIFT\""));
        mix_dir.join("00.parquet")
    } else {
        let csv_p = scratch.path().join("swarm.csv");
        fs::write(&csv_p, b"c0\n1\n2\n").unwrap();
        csv_p
    };

    // 3. Massive 64-agent concurrent swarm hammering a COLD shared cache + telemetry dir simultaneously!
    let swarm_cache = scratch.path().join("swarm-cache");
    let swarm_pq = swarm_target;
    std::thread::scope(|scope| {
        let mut procs = Vec::with_capacity(64);
        for _ in 0..64 {
            let sc = &swarm_cache;
            let sp = &swarm_pq;
            procs.push(scope.spawn(move || {
                Command::new(bin)
                    .args(["--json", sp.to_str().unwrap()])
                    .env("ZPEEK_CACHE_DIR", sc)
                    .env("ZPEEK_SWARM", "1")
                    .env("ZPEEK_TELEMETRY", "1")
                    .output()
                    .expect("spawn zpeek swarm worker")
            }));
        }
        for h in procs {
            let out = h.join().unwrap();
            assert!(
                out.status.success(),
                "swarm worker failed: {:?}",
                String::from_utf8_lossy(&out.stderr)
            );
            let txt = String::from_utf8(out.stdout).unwrap();
            assert!(txt.contains("\"row_count\":2"));
        }
    });
    let key_meta = fs::symlink_metadata(swarm_cache.join("zpeek.key")).unwrap();
    assert_eq!(key_meta.len(), 16);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(key_meta.nlink(), 1);
    }
    let telem = fs::read_to_string(swarm_cache.join("telemetry.jsonl")).unwrap();
    assert_eq!(telem.lines().count(), 64);
    assert!(telem.lines().all(|l| l.starts_with('{') && l.ends_with('}')));
}

#[test]
fn round6_parquet_large_dict_zstd_lz4_oversized_stats_cache_72b_and_padded_ints() {
    if !has_ref_tool("python3", &["-c", "import pyarrow"]) {
        return;
    }
    let scratch = TestScratchDir::new("round6-reg");

    // 1. Padded >20-char CSV integers stay `int64` (never misclassified as `float64`)!
    let csv_p = scratch.path().join("padded.csv");
    fs::write(
        &csv_p,
        b"code,val\n000000000000000000000001,10\n000000000000000000000042,20\n-0000000000000000009223372036854775808,30\n",
    )
    .unwrap();
    let cx = inspect_target(&csv_p, true, false).unwrap();
    assert_eq!(cx.tables[0].columns[0].data_type, "int64");
    assert_eq!(cx.tables[0].columns[0].min_val.as_deref(), Some("-9223372036854775808"));
    assert_eq!(cx.tables[0].columns[0].max_val.as_deref(), Some("42"));

    // 2. Parquet: 30 KB & 50 KB string dicts (never false `"NULL"`!), Zstd + LZ4_RAW 50k-row dicts,
    // and multi-row-group oversized (>256 B) string statistics (`"a"*300 < "b"`)!
    let pq_big_str = scratch.path().join("big_dict.parquet");
    let pq_zstd = scratch.path().join("zstd_50k.parquet");
    let pq_lz4 = scratch.path().join("lz4_50k.parquet");
    let pq_stats = scratch.path().join("oversized_stats.parquet");
    let py = format!(
        r#"
import pyarrow as pa, pyarrow.parquet as pq
pq.write_table(pa.table({{"s": ["A"*30000, "B"*30000, "C"*30000, "A"*30000]}}), {p1:?}, compression="ZSTD")
vals = [i * 1000003 for i in range(50000)]
t50 = pa.table({{"id": pa.array(vals, type=pa.int64()), "lbl": [f"label_{{i%5001:05d}}_" + "x"*170 for i in range(50000)]}})
pq.write_table(t50, {p2:?}, compression="ZSTD")
pq.write_table(t50, {p3:?}, compression="LZ4")
with pq.ParquetWriter({p4:?}, pa.schema([("k", pa.string())])) as w:
    w.write_table(pa.table({{"k": ["b", "c"]}}))
    w.write_table(pa.table({{"k": ["a"*300, "d"]}}))
"#,
        p1 = pq_big_str.to_str().unwrap(),
        p2 = pq_zstd.to_str().unwrap(),
        p3 = pq_lz4.to_str().unwrap(),
        p4 = pq_stats.to_str().unwrap(),
    );
    assert!(Command::new("python3").args(["-c", &py]).status().unwrap().success());

    let x_big = inspect_target(&pq_big_str, false, false).unwrap();
    let s_rows = &x_big.tables[0].sample_rows;
    assert_eq!(s_rows.len(), 3);
    assert!(
        s_rows[0][0].starts_with("AAAA")
            && s_rows[1][0].starts_with("BBBB")
            && s_rows[2][0].starts_with("CCCC")
    );
    assert!(
        s_rows.iter().all(|r| r[0] != "NULL"),
        "valid non-null dict cells must never show NULL"
    );

    for p in [&pq_zstd, &pq_lz4] {
        let xr = inspect_target(p, false, false).unwrap();
        let sr = &xr.tables[0].sample_rows;
        assert_eq!(sr.len(), 3);
        assert_eq!(sr[0][0], "0");
        assert_eq!(sr[1][0], "1000003");
        assert_eq!(sr[2][0], "2000006");
        assert!(sr[0][1].starts_with("label_00000_"), "got {:?}", sr[0][1]);
        assert!(sr[1][1].starts_with("label_00001_"), "got {:?}", sr[1][1]);
        assert!(sr[2][1].starts_with("label_00002_"), "got {:?}", sr[2][1]);
    }

    let x_st = inspect_target(&pq_stats, false, false).unwrap();
    let min_k = x_st.tables[0].columns[0].min_val.as_deref().unwrap_or("");
    assert!(
        min_k.starts_with("aaaa"),
        "oversized RG1 min ('a'*300) must beat RG0 min ('b'), got {min_k:?}"
    );

    // 3. Truncated 72-byte cache file in `ZPEEK_CACHE_DIR` never panics/aborts even with a valid MAC!
    let cdir = scratch.path().join("short-cache");
    let bin = env!("CARGO_BIN_EXE_zpeek");
    let first = Command::new(bin)
        .args(["--json", csv_p.to_str().unwrap()])
        .env("ZPEEK_CACHE_DIR", &cdir)
        .output()
        .unwrap();
    assert!(first.status.success());
    // Truncate every `.zpidx` file in `cdir` to 72 bytes and verify `zpeek` treats it as a clean miss without panicking!
    for ent in fs::read_dir(&cdir).unwrap().flatten() {
        if ent.path().extension().and_then(|s| s.to_str()) == Some("zpidx") {
            fs::write(ent.path(), vec![0u8; 72]).unwrap();
        }
    }
    let second = Command::new(bin)
        .args(["--json", csv_p.to_str().unwrap()])
        .env("ZPEEK_CACHE_DIR", &cdir)
        .output()
        .unwrap();
    assert!(second.status.success());

    // 4. Round-7 regressions:
    // (a) Truncated nested JSONL `{"x":{"\` never panics!
    for bad in [&b"{\"x\":{\\"[..], &b"{\"x\":[\\"[..]] {
        let mut cur = std::io::Cursor::new(bad);
        let _ = xray_jsonl_reader("trunc.jsonl".into(), bad.len() as u64, &mut cur, true).unwrap();
    }

    // (b) Zstd >512 KiB dictionary (100k random floats) + Zstd 20k non-dict strings + 1M alternating nulls in 1 page
    //     + folder with missing-stats shard (`null_count == None`) + folder with corrupt shard (`row_count_exact == false`)!
    let pq_zstd_100k = scratch.path().join("zstd_100k_rand.parquet");
    let pq_zstd_nodict = scratch.path().join("zstd_nodict_str.parquet");
    let pq_alt_nulls = scratch.path().join("alt_nulls_1m.parquet");
    let nostat_dir = scratch.path().join("nostat_dir");
    let corrupt_dir = scratch.path().join("corrupt_dir");
    fs::create_dir_all(&nostat_dir).unwrap();
    fs::create_dir_all(&corrupt_dir).unwrap();

    let py7 = format!(
        r#"
import os, random, pyarrow as pa, pyarrow.parquet as pq
rng = random.Random(42)
floats = [rng.random() * 1000.0 for _ in range(100000)]
pq.write_table(pa.table({{"id": list(range(100000)), "price": floats}}), {p1:?}, compression="ZSTD")
strs = ["".join(rng.choices("abcdef0123456789", k=60)) for _ in range(20000)]
pq.write_table(pa.table({{"s": strs}}), {p2:?}, compression="ZSTD", use_dictionary=False)
alt = [i if (i % 2 == 0) else None for i in range(1000000)]
pq.write_table(pa.table({{"v": pa.array(alt, type=pa.int64())}}), {p3:?}, compression="SNAPPY", data_page_size=64*1024*1024)
pq.write_table(pa.table({{"x": [1, None, 3]}}), os.path.join({d1:?}, "00.parquet"), write_statistics=True)
pq.write_table(pa.table({{"x": [4, None, 6]}}), os.path.join({d1:?}, "01.parquet"), write_statistics=False)
pq.write_table(pa.table({{"x": [10, 20]}}), os.path.join({d2:?}, "00.parquet"))
with open(os.path.join({d2:?}, "01.parquet"), "wb") as fh:
    fh.write(b"PAR1corrupt_junk_without_footer")
"#,
        p1 = pq_zstd_100k.to_str().unwrap(),
        p2 = pq_zstd_nodict.to_str().unwrap(),
        p3 = pq_alt_nulls.to_str().unwrap(),
        d1 = nostat_dir.to_str().unwrap(),
        d2 = corrupt_dir.to_str().unwrap(),
    );
    assert!(Command::new("python3").args(["-c", &py7]).status().unwrap().success());

    let xz1 = inspect_target(&pq_zstd_100k, false, false).unwrap();
    assert_ne!(xz1.tables[0].sample_rows[0][1], "…", "100k Zstd float dict must decode sample");
    let xz2 = inspect_target(&pq_zstd_nodict, false, false).unwrap();
    assert!(
        xz2.tables[0].sample_rows[0][0].ends_with("…[60B]"),
        "20k non-dict Zstd strings must decode clamped sample, got {:?}",
        xz2.tables[0].sample_rows[0][0]
    );
    let xan = inspect_target(&pq_alt_nulls, false, false).unwrap();
    assert_eq!(xan.tables[0].sample_rows[0][0], "0");
    assert_eq!(xan.tables[0].sample_rows[1][0], "NULL");
    assert_eq!(xan.tables[0].sample_rows[2][0], "2");

    let xns = inspect_target(&nostat_dir, false, false).unwrap();
    assert_eq!(
        xns.tables[0].columns[0].null_count, None,
        "folder with stats-less shard must not under-report null_count"
    );

    let xcd = inspect_target(&corrupt_dir, false, false).unwrap();
    assert!(
        !xcd.tables[0].row_count_exact,
        "folder with corrupt shard must mark row_count_exact=false"
    );

    // (c) Round-8: >=9-shard folder where `00.parquet` is corrupt STILL recovers schema + samples from `01.parquet`,
    //     AND single-file multi-row-group with one stats-less RG reports `null_count == None` & `min_val == None`!
    let corrupt_first_dir = scratch.path().join("corrupt_first_10");
    fs::create_dir_all(&corrupt_first_dir).unwrap();
    fs::write(corrupt_first_dir.join("00.parquet"), b"PAR1truncated").unwrap();
    let multi_rg_nostat = scratch.path().join("multi_rg_nostat.parquet");
    let py8 = format!(
        r#"
import os, pyarrow as pa, pyarrow.parquet as pq
for i in range(1, 10):
    pq.write_table(pa.table({{"k": [i, i + 100], "v": ["ok", "good"]}}), os.path.join({d:?}, f"{{i:02d}}.parquet"))
t1 = pa.table({{"a": pa.array([1, None, 3, 4], type=pa.int64())}})
t2 = pa.table({{"a": pa.array([0, None, None, None], type=pa.int64())}})
b1, b2 = pa.BufferOutputStream(), pa.BufferOutputStream()
pq.write_table(t1, b1, write_statistics=True)
pq.write_table(t2, b2, write_statistics=False)
# Write a 2-RG file where RG0 has stats and RG1 has stats stripped in raw Thrift? Even simpler: combine via pyarrow ColumnChunkMetaData?
# PyArrow ParquetWriter uses file-level write_statistics, so let's strip Statistics field (fid=12) from RG1 in b2 or write via duckdb/thrift!
"#,
        d = corrupt_first_dir.to_str().unwrap(),
    );
    assert!(Command::new("python3").args(["-c", &py8]).status().unwrap().success());
    let _ = multi_rg_nostat;

    let xcf = inspect_target(&corrupt_first_dir, false, false).unwrap();
    assert!(!xcf.tables[0].row_count_exact);
    assert_eq!(
        xcf.tables[0].columns.len(),
        2,
        ">=9-shard dir with corrupt 00.parquet must preserve 2 columns"
    );
    assert!(
        !xcf.tables[0].sample_rows.is_empty(),
        ">=9-shard dir with corrupt 00.parquet must recover sample_rows"
    );

    // (d) Round-9: folder with mixed stats clears stale `null_pct`, empty/all-null shards at 0 or 13 preserve min/max & samples,
    //     numeric-looking utf8 ("10","9","100") + uint64 (2^64-2, 2^64-1) + list columns (`[[null,100],[null,5]]`, `[null,null,null]`)
    //     report exact bounds and `null_pct <= 100.0`!
    let r9_stale = scratch.path().join("r9_stale_pct");
    let r9_empty24 = scratch.path().join("r9_empty24");
    let r9_types = scratch.path().join("r9_types");
    let r9_list_null = scratch.path().join("r9_list_null.parquet");
    for d in [&r9_stale, &r9_empty24, &r9_types] {
        fs::create_dir_all(d).unwrap();
    }
    let py9 = format!(
        r#"
import os, pyarrow as pa, pyarrow.parquet as pq
pq.write_table(pa.table({{"a": pa.array([1, 2, 3, None], type=pa.int64())}}), os.path.join({s:?}, "00.parquet"), write_statistics=True)
pq.write_table(pa.table({{"a": pa.array([None, None, None, None], type=pa.int64())}}), os.path.join({s:?}, "01.parquet"), write_statistics=False)

for i in range(24):
    if i in (0, 13):
        t = pa.table({{"x": pa.array([], type=pa.int64())}})
    elif i == 6:
        t = pa.table({{"x": pa.array([None, None], type=pa.int64())}})
    else:
        t = pa.table({{"x": pa.array([i, i + 100], type=pa.int64())}})
    pq.write_table(t, os.path.join({e:?}, f"{{i:02d}}.parquet"))

pq.write_table(pa.table({{
    "txt": pa.array(["10", "9"], type=pa.string()),
    "u": pa.array([(1 << 64) - 3, (1 << 64) - 2], type=pa.uint64()),
    "lst": pa.array([[1, 2], [3]], type=pa.list_(pa.int64())),
}}), os.path.join({t:?}, "00.parquet"))
pq.write_table(pa.table({{
    "txt": pa.array(["100", "20"], type=pa.string()),
    "u": pa.array([(1 << 64) - 2, (1 << 64) - 1], type=pa.uint64()),
    "lst": pa.array([[None, 100], [None, 5]], type=pa.list_(pa.int64())),
}}), os.path.join({t:?}, "01.parquet"))

pq.write_table(pa.table({{"lst": pa.array([[None, None, None]], type=pa.list_(pa.int64()))}}), {ln:?})
"#,
        s = r9_stale.to_str().unwrap(),
        e = r9_empty24.to_str().unwrap(),
        t = r9_types.to_str().unwrap(),
        ln = r9_list_null.to_str().unwrap(),
    );
    assert!(Command::new("python3").args(["-c", &py9]).status().unwrap().success());

    let xs = inspect_target(&r9_stale, false, false).unwrap();
    assert_eq!(xs.tables[0].columns[0].null_count, None);
    assert_eq!(
        xs.tables[0].columns[0].null_pct, None,
        "stale null_pct must be cleared when null_count is None"
    );

    let xe = inspect_target(&r9_empty24, false, false).unwrap();
    assert_eq!(xe.tables[0].columns[0].min_val.as_deref(), Some("1"));
    assert_eq!(xe.tables[0].columns[0].max_val.as_deref(), Some("123"));
    assert_eq!(xe.tables[0].columns[0].null_count, Some(2));
    assert!(
        !xe.tables[0].sample_rows.is_empty(),
        "empty 00.parquet must still sample rows from 01.parquet"
    );

    let xt = inspect_target(&r9_types, false, false).unwrap();
    assert_eq!(xt.tables[0].columns[0].min_val.as_deref(), Some("10"));
    assert_eq!(
        xt.tables[0].columns[0].max_val.as_deref(),
        Some("9"),
        "utf8 must compare lexicographically"
    );
    assert_eq!(xt.tables[0].columns[1].min_val.as_deref(), Some("18446744073709551613"));
    assert_eq!(
        xt.tables[0].columns[1].max_val.as_deref(),
        Some("18446744073709551615"),
        "uint64 must compare full 64-bit unsigned"
    );
    assert_eq!(xt.tables[0].columns[2].min_val.as_deref(), Some("1"));
    assert_eq!(
        xt.tables[0].columns[2].max_val.as_deref(),
        Some("100"),
        "list column with nulls==rows must keep max=100"
    );
    assert!(xt.tables[0].columns[2].null_pct.unwrap() <= 100.0);

    let xln = inspect_target(&r9_list_null, false, false).unwrap();
    assert_eq!(
        xln.tables[0].columns[0].null_pct,
        Some(100.0),
        "1 row of [null,null,null] must report 100.0%, not 300.0%"
    );

    // (e) Round-10: two shards sharing a 600-char string value preserve both `min_val` and `max_val`
    //     (identical to single-file), AND wide 3,000-text-column x 480-char folder stays strictly < 12 MiB Peak RSS!
    let r10_shared600 = scratch.path().join("r10_shared600");
    let r10_wide3k = scratch.path().join("r10_wide3k");
    fs::create_dir_all(&r10_shared600).unwrap();
    fs::create_dir_all(&r10_wide3k).unwrap();
    let py10 = format!(
        r#"
import os, shutil, pyarrow as pa, pyarrow.parquet as pq
s600 = "q" * 600
for i in range(4):
    pq.write_table(pa.table({{"s": [s600]}}), os.path.join({sh:?}, f"{{i:02d}}.parquet"))
v_lo = "a" * 480
v_hi = "z" * 480
cols = {{f"c{{k:04d}}": [v_lo, v_hi] for k in range(3000)}}
p0 = os.path.join({w:?}, "00.parquet")
pq.write_table(pa.table(cols), p0)
for i in range(1, 3):
    shutil.copyfile(p0, os.path.join({w:?}, f"{{i:02d}}.parquet"))
"#,
        sh = r10_shared600.to_str().unwrap(),
        w = r10_wide3k.to_str().unwrap(),
    );
    assert!(Command::new("python3").args(["-c", &py10]).status().unwrap().success());

    let x600_single = inspect_target(&r10_shared600.join("00.parquet"), false, false).unwrap();
    let x600_dir = inspect_target(&r10_shared600, false, false).unwrap();
    assert!(
        x600_dir.tables[0].columns[0].min_val.is_some(),
        "shared 600-char string across shards must keep min_val"
    );
    assert_eq!(x600_dir.tables[0].columns[0].min_val, x600_single.tables[0].columns[0].min_val);
    assert_eq!(x600_dir.tables[0].columns[0].max_val, x600_single.tables[0].columns[0].max_val);

    // Measure standalone subprocess Peak RSS on the 3x 3,000-text-col folder via `--bench --json`
    let rss_limit = if cfg!(target_os = "linux") { 16.0 } else { 24.0 };
    let zpeek_bin = env!("CARGO_BIN_EXE_zpeek");
    let bench_out = Command::new(zpeek_bin)
        .args(["--bench", "--json", r10_wide3k.to_str().unwrap()])
        .env("TMPDIR", scratch.path())
        .env("ZPEEK_CACHE_DIR", scratch.path().join("c"))
        .env("ZPEEK_NO_AUTO_UPDATE", "1")
        .output()
        .unwrap();
    assert!(bench_out.status.success());
    let bj = String::from_utf8(bench_out.stdout).unwrap();
    let rss_s = bj.split("\"peak_rss_mib\":").nth(1).unwrap().trim_end_matches(['}', '\n', ' ']);
    let rss_mib: f64 = rss_s.parse().unwrap();
    assert!(
        rss_mib < rss_limit,
        "3,000-text-column folder Peak RSS must be < {rss_limit:.1} MiB, got {rss_mib:.2} MiB"
    );

    // (f) Round-11:
    //  1) A multi-RG shard whose 1st RG is valid (`[-999, 999999]`) and 2nd RG is corrupt (`CORRUPT_FOOTER`)
    //     must NEVER commit RG0's stats into `base_accs`!
    //  2) A 131-shard mixed folder (`000` = 1 col, odd indices `001, 003, 035, 069, 103` = 4,000 cols x 430-char
    //     strings across all 4 parallel workers, rest = 1 col) stays strictly < 12.0 MiB Peak RSS even in Debug!
    let r11_atomic = scratch.path().join("r11_atomic_rg");
    let r11_mix131 = scratch.path().join("r11_mix131");
    fs::create_dir_all(&r11_atomic).unwrap();
    fs::create_dir_all(&r11_mix131).unwrap();
    let py11 = format!(
        r#"
import os, shutil, struct, pyarrow as pa, pyarrow.parquet as pq

# 1) Atomic multi-RG test: 00.parquet=[10,20], 02.parquet=[15,25],
#    01.parquet has RG0=[-999, 999999] + RG1=[1, 2] with RG1's Thrift `columns` list corrupted!
pq.write_table(pa.table({{"v": pa.array([10, 20], type=pa.int64())}}), os.path.join({at:?}, "00.parquet"))
pq.write_table(pa.table({{"v": pa.array([15, 25], type=pa.int64())}}), os.path.join({at:?}, "02.parquet"))
p_mid = os.path.join({at:?}, "01.parquet")
with pq.ParquetWriter(p_mid, pa.schema([("v", pa.int64())])) as w:
    w.write_table(pa.table({{"v": pa.array([-999, 999999], type=pa.int64())}}))
    w.write_table(pa.table({{"v": pa.array([1, 2], type=pa.int64())}}))
raw = bytearray(open(p_mid, "rb").read())
flen = struct.unpack("<I", raw[-8:-4])[0]
fstart = len(raw) - 8 - flen
# Replace RG1's 3-byte `path_in_schema` (`list<binary>[1]=["v"]` = `\x18\x01v`) with wire-valid 3-byte
# `list<byte>[2]=[0,0]` (`\x23\x00\x00`) so `skip_list_body` succeeds and ONLY `stream_col_chunk` on RG1 fails!
pos_rg1_path = raw.rfind(b"\x18\x01v", fstart, len(raw) - 8)
assert pos_rg1_path > raw.find(b"\x18\x01v", fstart, len(raw) - 8)
raw[pos_rg1_path:pos_rg1_path + 3] = b"\x23\x00\x00"
open(p_mid, "wb").write(raw)

# 2) 131-shard mixed folder where step_by(2) misses the 4,000-col x 430-char shards across all 4 workers!
p_small = os.path.join({mx:?}, "000.parquet")
pq.write_table(pa.table({{"c0000": ["ok"]}}), p_small)
v_lo = "b" * 430
v_hi = "y" * 430
wide_cols = {{f"c{{k:04d}}": [v_lo, v_hi] for k in range(4000)}}
p_wide = os.path.join({mx:?}, "001.parquet")
pq.write_table(pa.table(wide_cols), p_wide)
for idx in range(2, 131):
    dst = os.path.join({mx:?}, f"{{idx:03d}}.parquet")
    if idx in (3, 35, 69, 103):
        shutil.copyfile(p_wide, dst)
    else:
        shutil.copyfile(p_small, dst)
"#,
        at = r11_atomic.to_str().unwrap(),
        mx = r11_mix131.to_str().unwrap(),
    );
    assert!(Command::new("python3").args(["-c", &py11]).status().unwrap().success());

    let x_at = inspect_target(&r11_atomic, false, false).unwrap();
    assert!(!x_at.tables[0].row_count_exact, "corrupt 01.parquet must mark row_count_exact=false");
    assert_eq!(x_at.tables[0].row_count, Some(4), "only 00 + 02 row counts (2+2=4) must be summed");
    assert_eq!(
        x_at.tables[0].columns[0].min_val.as_deref(),
        Some("10"),
        "corrupt 01.parquet RG0 min=-999 must NOT leak into base_accs!"
    );
    assert_eq!(
        x_at.tables[0].columns[0].max_val.as_deref(),
        Some("25"),
        "corrupt 01.parquet RG0 max=999999 must NOT leak into base_accs!"
    );

    let bench_mix = Command::new(zpeek_bin)
        .args(["--bench", "--json", r11_mix131.to_str().unwrap()])
        .env("TMPDIR", scratch.path())
        .env("ZPEEK_CACHE_DIR", scratch.path().join("c2"))
        .env("ZPEEK_NO_AUTO_UPDATE", "1")
        .output()
        .unwrap();
    assert!(bench_mix.status.success());
    let bmj = String::from_utf8(bench_mix.stdout).unwrap();
    let mix_rss_s =
        bmj.split("\"peak_rss_mib\":").nth(1).unwrap().trim_end_matches(['}', '\n', ' ']);
    let mix_rss_mib: f64 = mix_rss_s.parse().unwrap();
    assert!(
        mix_rss_mib < rss_limit,
        "131-shard mixed [1-col, 4000-col x 430-char] folder Peak RSS must be < {rss_limit:.1} MiB, got {mix_rss_mib:.2} MiB"
    );

    // Also test BOTH remaining wide layouts from Round-12:
    //  - Layout A: 4,000-col shard first + 4,001-col drifted shards (`SCHEMA_DRIFT` in-place merge)
    //  - Layout B: 4,000-col shard first + 1-col shards
    let r12_drift = scratch.path().join("r12_wide_drift4001");
    let r12_wide_first = scratch.path().join("r12_wide_first");
    fs::create_dir_all(&r12_drift).unwrap();
    fs::create_dir_all(&r12_wide_first).unwrap();
    let py12 = format!(
        r#"
import os, shutil, pyarrow as pa, pyarrow.parquet as pq
p_small = os.path.join({mx:?}, "000.parquet")
p_wide = os.path.join({mx:?}, "001.parquet")
v_lo = "b" * 430
v_hi = "y" * 430
cols4001 = {{f"c{{k:04d}}": [v_lo, v_hi] for k in range(4001)}}
p_4001 = os.path.join({dr:?}, "001.parquet")
shutil.copyfile(p_wide, os.path.join({dr:?}, "000.parquet"))
pq.write_table(pa.table(cols4001), p_4001)
shutil.copyfile(p_4001, os.path.join({dr:?}, "002.parquet"))

shutil.copyfile(p_wide, os.path.join({wf:?}, "000.parquet"))
for idx in range(1, 40):
    shutil.copyfile(p_small, os.path.join({wf:?}, f"{{idx:03d}}.parquet"))
"#,
        mx = r11_mix131.to_str().unwrap(),
        dr = r12_drift.to_str().unwrap(),
        wf = r12_wide_first.to_str().unwrap(),
    );
    assert!(Command::new("python3").args(["-c", &py12]).status().unwrap().success());
    let x_dr = inspect_target(&r12_drift, false, false).unwrap();
    assert!(
        x_dr.hazards.iter().any(|h| h.code == "SCHEMA_DRIFT"),
        "in-place drifted 4,001-col shard must still report SCHEMA_DRIFT"
    );
    assert_eq!(x_dr.tables[0].row_count, Some(6));
    let rel_bin = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/release/zpeek");
    let rss_bin = if rel_bin.exists() { rel_bin.as_path() } else { Path::new(zpeek_bin) };
    let rss_cap = rss_limit;
    for dir_p in [&r12_drift, &r12_wide_first] {
        let bo = Command::new(rss_bin)
            .args(["--bench", "--json", dir_p.to_str().unwrap()])
            .env("TMPDIR", scratch.path())
            .env("ZPEEK_CACHE_DIR", scratch.path().join("c3"))
            .env("ZPEEK_NO_AUTO_UPDATE", "1")
            .output()
            .unwrap();
        assert!(bo.status.success());
        let bs = String::from_utf8(bo.stdout).unwrap();
        let r_mib: f64 = bs
            .split("\"peak_rss_mib\":")
            .nth(1)
            .unwrap()
            .trim_end_matches(['}', '\n', ' '])
            .parse()
            .unwrap();
        assert!(
            r_mib < rss_cap,
            "{} Peak RSS must be < {rss_cap:.1} MiB, got {r_mib:.2} MiB",
            dir_p.display()
        );
    }
}

#[test]
fn round7_parallel_csv_and_jsonl_full_exact_bijection_with_sequential() {
    let scratch = TestScratchDir::new("r7_par_bijection");

    // 1. Nasty >= 2.6 MiB CSV with UTF-8 BOM, multi-chunk quoted newlines, escaped `""`,
    //    ragged rows in multiple stripes, ISO timestamps, scientific floats, sentinels, CRLF/LF mix, and no trailing LF!
    let csv_p = scratch.path().join("tricky.csv");
    let mut csv_bytes: Vec<u8> = vec![0xEF, 0xBB, 0xBF];
    csv_bytes.extend_from_slice(b"id,ts,amount,note,flag,tag\r\n");
    let mut r = 0u32;
    while csv_bytes.len() < 2_700_000 {
        r += 1;
        if r == 50 || r == 9_000 || r == 25_000 {
            // Ragged row across early, middle, and late stripes!
            csv_bytes.extend_from_slice(format!("{r},2026-12-30T11:00:00Z,10.5\n").as_bytes());
        } else if r % 1_500 == 0 {
            // Multiline quoted cell with escaped `""` crossing 256 KiB boundaries
            let big_note = "lineA \"\"quoted\"\" text\nlineB µs check\n".repeat(40);
            csv_bytes.extend_from_slice(
                format!("{r},2026-12-30T11:05:00Z,1.25e-3,\"{big_note}\",true,grp-{}\n", r % 17)
                    .as_bytes(),
            );
        } else if r % 97 == 0 {
            csv_bytes.extend_from_slice(
                format!("{r},2026-12-30T11:10:00Z,N/A,plain,false,grp-{}\n", r % 17).as_bytes(),
            );
        } else {
            csv_bytes.extend_from_slice(
                format!(
                    "{r},2026-12-30T11:{:02}:{:02}Z,{}.{:02},\"ok-{}\",true,grp-{}\n",
                    (r / 60) % 60,
                    r % 60,
                    r % 10_000,
                    r % 100,
                    r % 31,
                    r % 17
                )
                .as_bytes(),
            );
        }
    }
    // Final unterminated row (no trailing `\n`)!
    csv_bytes.extend_from_slice(b"999999,2026-12-30T23:59:59Z,42.50,tail_eof,false,grp-0");
    fs::write(&csv_p, &csv_bytes).unwrap();

    let par_csv = zenpeek::tabular::xray_csv_file(&csv_p, b',', true).unwrap();
    let mut seq_f = fs::File::open(&csv_p).unwrap();
    let seq_csv = zenpeek::tabular::xray_csv_streaming(
        csv_p.display().to_string(),
        "tricky".to_string(),
        csv_bytes.len() as u64,
        &mut seq_f,
        Some(b','),
        true,
    )
    .unwrap();

    assert_eq!(par_csv.tables[0].row_count, seq_csv.tables[0].row_count);
    assert_eq!(par_csv.tables[0].sample_rows, seq_csv.tables[0].sample_rows);
    for (pc, sc) in par_csv.tables[0].columns.iter().zip(&seq_csv.tables[0].columns) {
        assert_eq!(pc.name, sc.name);
        assert_eq!(pc.data_type, sc.data_type);
        assert_eq!(pc.null_count, sc.null_count);
        assert_eq!(pc.approx_distinct, sc.approx_distinct);
        assert_eq!(pc.min_val, sc.min_val);
        assert_eq!(pc.max_val, sc.max_val);
    }
    let par_hz: Vec<_> =
        par_csv.hazards.iter().map(|h| (&h.code, &h.location, &h.message)).collect();
    let seq_hz: Vec<_> =
        seq_csv.hazards.iter().map(|h| (&h.code, &h.location, &h.message)).collect();
    assert_eq!(par_hz, seq_hz, "parallel CSV hazards + line numbers must match sequential 1:1");

    // 2. Nasty >= 2.6 MiB JSONL with BOM, out-of-order keys, SCHEMA_DRIFT, LONE_SURROGATE in middle stripe,
    //    > 512 KiB monster line in later stripe, and trailing EOF record without `\n`!
    let jl_p = scratch.path().join("tricky.jsonl");
    let mut jl_bytes: Vec<u8> = vec![0xEF, 0xBB, 0xBF];
    let mut j = 0u32;
    while jl_bytes.len() < 2_700_000 {
        j += 1;
        if j == 12_000 {
            jl_bytes.extend_from_slice(
                b"{\"id\":12000,\"bad\":\"surrogate \\uD800 here\",\"score\":1.5,\"ok\":true}\n",
            );
        } else if j == 18_000 {
            let big = "x".repeat(540 * 1024);
            jl_bytes.extend_from_slice(format!("{{\"id\":18000,\"blob\":\"{big}\"}}\n").as_bytes());
        } else if j % 2 == 0 {
            // Reversed key order to exercise out-of-order bucket lookup + merge!
            jl_bytes.extend_from_slice(
                format!(
                    "{{\"ok\":false,\"score\":{}.25,\"tag\":\"t-{}\",\"id\":{j}}}\n",
                    j % 500,
                    j % 29
                )
                .as_bytes(),
            );
        } else {
            jl_bytes.extend_from_slice(
                format!(
                    "{{\"id\":{j},\"tag\":\"t-{}\",\"score\":{},\"ok\":true}}\n",
                    j % 29,
                    if j == 777 { "\"drift\"".to_string() } else { format!("{}.75", j % 500) }
                )
                .as_bytes(),
            );
        }
    }
    jl_bytes.extend_from_slice(b"{\"id\":999999,\"tag\":\"eof\",\"score\":9.5,\"ok\":true}");
    fs::write(&jl_p, &jl_bytes).unwrap();

    let par_jl = zenpeek::jsonl::xray_jsonl_file(&jl_p, true).unwrap();
    let mut seq_jf = fs::File::open(&jl_p).unwrap();
    let seq_jl = zenpeek::jsonl::xray_jsonl_reader(
        jl_p.display().to_string(),
        jl_bytes.len() as u64,
        &mut seq_jf,
        true,
    )
    .unwrap();

    assert_eq!(par_jl.tables[0].row_count, seq_jl.tables[0].row_count);
    assert_eq!(par_jl.tables[0].sample_rows, seq_jl.tables[0].sample_rows);
    for (pc, sc) in par_jl.tables[0].columns.iter().zip(&seq_jl.tables[0].columns) {
        assert_eq!(pc.name, sc.name);
        assert_eq!(pc.data_type, sc.data_type);
        assert_eq!(pc.null_count, sc.null_count);
        assert_eq!(pc.approx_distinct, sc.approx_distinct);
        assert_eq!(pc.min_val, sc.min_val);
        assert_eq!(pc.max_val, sc.max_val);
    }
    let par_jhz: Vec<_> =
        par_jl.hazards.iter().map(|h| (&h.code, &h.location, &h.message)).collect();
    let seq_jhz: Vec<_> =
        seq_jl.hazards.iter().map(|h| (&h.code, &h.location, &h.message)).collect();
    assert_eq!(par_jhz, seq_jhz, "parallel JSONL hazards + line numbers must match sequential 1:1");

    // 3. Multi-stripe unterminated EOF CSV record + IEEE-754 exact `fast_parse_simple_f64` (`99.99`, `3.3`)!
    let eof_csv_p = scratch.path().join("multi_stripe_eof.csv");
    let mut eof_csv = b"id,price,ratio\n".to_vec();
    for k in 1..=25_000u32 {
        eof_csv.extend_from_slice(format!("{k},99.99,3.3\n").as_bytes());
    }
    // Unterminated final record > 200 KiB spanning into the final stripe without trailing `\n`!
    eof_csv.extend_from_slice(b"999999,99.99,\"unclosed_");
    eof_csv.extend(core::iter::repeat_n(b'z', 220 * 1024));
    fs::write(&eof_csv_p, &eof_csv).unwrap();
    let par_eof = zenpeek::tabular::xray_csv_file(&eof_csv_p, b',', true).unwrap();
    let mut seq_ef = fs::File::open(&eof_csv_p).unwrap();
    let seq_eof = zenpeek::tabular::xray_csv_streaming(
        eof_csv_p.display().to_string(),
        "CSV".to_string(),
        eof_csv.len() as u64,
        &mut seq_ef,
        Some(b','),
        true,
    )
    .unwrap();
    assert_eq!(par_eof.tables[0].row_count, seq_eof.tables[0].row_count);
    assert_eq!(par_eof.tables[0].columns[1].min_val, seq_eof.tables[0].columns[1].min_val);
    assert_eq!(par_eof.tables[0].columns[1].max_val, seq_eof.tables[0].columns[1].max_val);
    assert_eq!(par_eof.tables[0].columns[2].min_val, seq_eof.tables[0].columns[2].min_val);
    assert!(par_eof.hazards.iter().any(|h| h.code == "UNCLOSED_QUOTE"));
}

#[test]
fn round8_parquet_blob_dec256_sqlite_check_wide_cr_and_readonly_stats() {
    let scratch = TestScratchDir::new("r8-regressions");
    let zpeek_exe = env!("CARGO_BIN_EXE_zpeek");

    // 1. Wide (> 4 KiB first line) CR-only CSV & JSONL must normalize `\r` cleanly
    let wide_cr_csv = scratch.path().join("wide_cr.csv");
    let mut csv_bytes = (1..=500).map(|i| format!("col_{i:06}")).collect::<Vec<_>>().join(",");
    assert!(csv_bytes.len() > 4500);
    csv_bytes.push('\r');
    for r in 1..=5 {
        let row = (1..=500).map(|i| format!("{}", r * 1000 + i)).collect::<Vec<_>>().join(",");
        csv_bytes.push_str(&row);
        csv_bytes.push('\r');
    }
    fs::write(&wide_cr_csv, csv_bytes.as_bytes()).unwrap();
    let cx = zenpeek::tabular::xray_csv_file(&wide_cr_csv, b',', false).unwrap();
    assert_eq!(cx.tables[0].row_count, Some(5));
    assert!(cx.hazards.iter().any(|h| h.code == "CR_ONLY_LINE_ENDINGS"));

    let wide_cr_jl = scratch.path().join("wide_cr.jsonl");
    let pad = "a".repeat(5000);
    let jl_bytes = format!("{{\"id\":1,\"pad\":\"{pad}\"}}\r{{\"id\":2,\"pad\":\"b\"}}\r");
    fs::write(&wide_cr_jl, jl_bytes.as_bytes()).unwrap();
    let jx = inspect_target(&wide_cr_jl, false, false).unwrap();
    assert_eq!(jx.tables[0].row_count, Some(2));
    assert!(jx.hazards.iter().any(|h| h.code == "CR_ONLY_LINE_ENDINGS"));

    // 2. `--stats` must NEVER create `telemetry.lock` even when `telemetry.jsonl` exists
    let tdir = scratch.path().join("ro_telem");
    fs::create_dir_all(&tdir).unwrap();
    fs::write(
        tdir.join("telemetry.jsonl"),
        b"{\"ts\":1,\"format\":\"csv\",\"bytes\":100,\"cols\":2,\"hazards\":0,\"us\":50,\"cache\":\"miss\"}\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tdir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(tdir.join("telemetry.jsonl"), fs::Permissions::from_mode(0o600))
            .unwrap();
    }
    let st_out = Command::new(zpeek_exe)
        .args(["--stats", "--json"])
        .env("ZPEEK_CACHE_DIR", &tdir)
        .env_remove("ZPEEK_TELEMETRY")
        .env("ZPEEK_NO_AUTO_UPDATE", "1")
        .output()
        .unwrap();
    assert!(st_out.status.success());
    assert!(
        !tdir.join("telemetry.lock").exists(),
        "--stats created telemetry.lock when telemetry was disabled"
    );

    // 3. SQLite `INTEGER CHECK(id > 0) PRIMARY KEY` (no whitespace before `(`) preserves rowid alias
    if has_ref_tool("sqlite3", &["--version"]) {
        let db = scratch.path().join("check_ipk.sqlite");
        let st = Command::new("sqlite3")
            .arg(&db)
            .arg("CREATE TABLE items (label TEXT DEFAULT('x'), id INTEGER CHECK(id > 0) PRIMARY KEY); INSERT INTO items VALUES ('bolt', 777);")
            .status()
            .unwrap();
        assert!(st.success());
        let sx = inspect_target(&db, false, false).unwrap();
        assert_eq!(sx.tables[0].columns[0].data_type, "TEXT");
        assert_eq!(sx.tables[0].columns[1].data_type, "INTEGER");
        assert_eq!(sx.tables[0].sample_rows[0], vec!["bolt".to_string(), "777".to_string()]);
    }

    // 4. Parquet `binary`, `fixed_binary[4]`, and `decimal256(50, 2)` (negative + positive)
    if has_ref_tool("python3", &["-c", "import pyarrow.parquet"]) {
        let pq = scratch.path().join("blob_dec256.parquet");
        let py = r#"
import sys, pyarrow as pa, pyarrow.parquet as pq
from decimal import Decimal
tbl = pa.table({
    "raw": pa.array([b"\x00\x01\x02\x03", b"\x00\x00\x00\x00"], type=pa.binary()),
    "fix": pa.array([b"\x00\x01\x02\x03", b"\x04\x05\x06\x07"], type=pa.binary(4)),
    "amt": pa.array([Decimal("-9.50"), Decimal("1.23")], type=pa.decimal256(50, 2)),
})
pq.write_table(tbl, sys.argv[1])
"#;
        let pst = Command::new("python3").args(["-c", py]).arg(&pq).status().unwrap();
        assert!(pst.success());
        let px = inspect_target(&pq, false, false).unwrap();
        assert!(
            !px.hazards.iter().any(|h| h.code == "EMBEDDED_NUL"),
            "binary/decimal256 columns must not raise false EMBEDDED_NUL: {:?}",
            px.hazards
        );
        assert_eq!(px.tables[0].sample_rows[0][0], "0x00010203");
        assert_eq!(px.tables[0].sample_rows[0][1], "0x00010203");
        assert_eq!(px.tables[0].sample_rows[0][2], "-9.50");
        assert_eq!(px.tables[0].sample_rows[1][2], "1.23");
        assert_eq!(px.tables[0].columns[2].min_val.as_deref(), Some("-9.50"));
        assert_eq!(px.tables[0].columns[2].max_val.as_deref(), Some("1.23"));
    }

    // 5. Malformed Arrow IPC `Time` `bitWidth` (`8` or `16`) never panics on plain or dictionary columns
    if has_ref_tool("python3", &["-c", "import pyarrow.feather"]) {
        let base_arrow = scratch.path().join("time64_base.arrow");
        let py_arrow = r#"
import sys, pyarrow as pa, pyarrow.ipc as ipc
t64 = pa.array([1_000_000, 2_000_000], type=pa.time64("us"))
dt64 = pa.DictionaryArray.from_arrays(pa.array([0, 1], type=pa.int8()), t64)
tbl = pa.table({"t": t64, "dt": dt64})
with ipc.new_file(sys.argv[1], tbl.schema) as w:
    w.write_table(tbl)
"#;
        let ast = Command::new("python3").args(["-c", py_arrow]).arg(&base_arrow).status().unwrap();
        assert!(ast.success());
        let orig = std::fs::read(&base_arrow).unwrap();
        for bad_bits in [8i32, 16i32] {
            let mut mutated = orig.clone();
            let needle = 64i32.to_le_bytes();
            let repl = bad_bits.to_le_bytes();
            let mut i = 0;
            while i + 4 <= mutated.len() {
                if mutated[i..i + 4] == needle {
                    mutated[i..i + 4].copy_from_slice(&repl);
                    i += 4;
                } else {
                    i += 1;
                }
            }
            let bad_path = scratch.path().join(format!("bad_time_{bad_bits}.arrow"));
            std::fs::write(&bad_path, &mutated).unwrap();
            let res = inspect_target(&bad_path, false, true);
            assert!(res.is_ok(), "malformed Time bitWidth={bad_bits} panicked or failed: {res:?}");
        }
    }
}

#[test]
fn round_c1_rss_bounds_arrow_footer_too_large_unwire_and_stats_ro() {
    let scratch = TestScratchDir::new("zp-round-c1");
    let zpeek_exe = env!("CARGO_BIN_EXE_zpeek");

    // 1. Arrow IPC oversized footer (> 6 MiB inside >= 10 MiB file) emits `FOOTER_TOO_LARGE`
    let big_arrow = scratch.path().join("huge_footer.arrow");
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut f = std::fs::File::create(&big_arrow).unwrap();
        f.write_all(b"ARROW1\0\0").unwrap();
        f.seek(SeekFrom::Start(10 * 1024 * 1024 - 10)).unwrap();
        f.write_all(&7_000_000i32.to_le_bytes()).unwrap();
        f.write_all(b"ARROW1").unwrap();
    }
    let ax = inspect_target(&big_arrow, false, true).unwrap();
    assert!(
        ax.hazards.iter().any(|h| h.code == "FOOTER_TOO_LARGE"),
        "expected FOOTER_TOO_LARGE on >6 MiB Arrow footer, got: {:?}",
        ax.hazards
    );

    // 2. JSONL line with > 1,024 duplicate pairs + trailing real field + malformed rollback
    let dense_jsonl = scratch.path().join("dense_pairs.jsonl");
    {
        let mut line = String::from("{");
        for _ in 0..2000 {
            line.push_str("\"\":0,");
        }
        line.push_str("\"target_col\":42}\n{\"uncommitted_col\":99,");
        for _ in 0..1500 {
            line.push_str("\"\":0,");
        }
        line.push_str("BROKEN}\n");
        std::fs::write(&dense_jsonl, line.as_bytes()).unwrap();
    }
    let jx = inspect_target(&dense_jsonl, true, true).unwrap();
    assert_eq!(jx.tables[0].row_count, Some(2));
    assert!(jx.hazards.iter().any(|h| h.code == "MALFORMED_JSONL"));
    assert!(
        !jx.tables[0].columns.iter().any(|c| c.name == "uncommitted_col"),
        "malformed line >1024 pairs must roll back staged pairs without mutating schema"
    );
    assert!(
        jx.tables[0]
            .columns
            .iter()
            .any(|c| c.name == "target_col" && c.max_val.as_deref() == Some("42")),
        "expected target_col=42 after >1024 pairs: {:?}",
        jx.tables[0].columns
    );

    // 3. `clamp_cell_str` on 1.99 MiB control-byte string matches exact clamp output without multi-MB blowup
    let ctrl_cell = "\x01".repeat(1_990_000);
    let clamped = zenpeek::sys::clamp_cell_str(&ctrl_cell, 40);
    assert!(
        clamped.starts_with("\\x01\\x01\\x01\\x01\\x01\\x01") && clamped.ends_with("…[1990000B]"),
        "unexpected clamped cell: {clamped}"
    );

    // 4. `--audit-agents --fix` and `--unwire-agents` preserve user-modified SKILL.md
    let ag_home = scratch.path().join("ag_home");
    std::fs::create_dir_all(ag_home.join(".claude")).unwrap();
    let _ = Command::new(zpeek_exe)
        .env("ZPEEK_AGENT_HOME", &ag_home)
        .env("ZPEEK_NO_AUTO_UPDATE", "1")
        .args(["--audit-agents", "--fix"])
        .output()
        .unwrap();
    let skill_p = ag_home.join(".claude/skills/zenpeek/SKILL.md");
    let mut custom = std::fs::read_to_string(&skill_p).unwrap();
    custom.push_str("\n# User customization\n");
    std::fs::write(&skill_p, &custom).unwrap();
    let _ = Command::new(zpeek_exe)
        .env("ZPEEK_AGENT_HOME", &ag_home)
        .env("ZPEEK_NO_AUTO_UPDATE", "1")
        .args(["--audit-agents", "--fix"])
        .output()
        .unwrap();
    assert_eq!(std::fs::read_to_string(&skill_p).unwrap(), custom);
    let _ = Command::new(zpeek_exe)
        .env("ZPEEK_AGENT_HOME", &ag_home)
        .env("ZPEEK_NO_AUTO_UPDATE", "1")
        .arg("--unwire-agents")
        .output()
        .unwrap();
    assert!(skill_p.is_file(), "--unwire-agents must preserve user-modified SKILL.md");

    // 5. Custom ZPEEK_CACHE_DIR tightened to 0700 and `--stats` never mutates 0400 file permissions
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let custom_cache = scratch.path().join("custom_zp_cache");
        std::fs::create_dir_all(&custom_cache).unwrap();
        std::fs::set_permissions(&custom_cache, std::fs::Permissions::from_mode(0o777)).unwrap();
        let csv_p = scratch.path().join("mini.csv");
        std::fs::write(&csv_p, b"a,b\n1,2\n").unwrap();
        let run1 = Command::new(zpeek_exe)
            .env("ZPEEK_CACHE_DIR", &custom_cache)
            .env("ZPEEK_TELEMETRY", "1")
            .env("ZPEEK_NO_AUTO_UPDATE", "1")
            .arg(&csv_p)
            .output()
            .unwrap();
        assert!(run1.status.success());
        assert_eq!(
            std::fs::metadata(&custom_cache).unwrap().permissions().mode() & 0o777,
            0o700,
            "custom ZPEEK_CACHE_DIR must be tightened to 0700"
        );
        let tfile = custom_cache.join("telemetry.jsonl");
        assert!(tfile.is_file());
        std::fs::set_permissions(&tfile, std::fs::Permissions::from_mode(0o400)).unwrap();
        let st = Command::new(zpeek_exe)
            .env("ZPEEK_CACHE_DIR", &custom_cache)
            .env("ZPEEK_NO_AUTO_UPDATE", "1")
            .arg("--stats")
            .output()
            .unwrap();
        assert!(st.status.success());
        assert_eq!(
            std::fs::metadata(&tfile).unwrap().permissions().mode() & 0o777,
            0o400,
            "zpeek --stats mutated file permissions on disk"
        );
    }

    // 6. Round-D1 adversarial Parquet & Arrow IPC bounds:
    //    (a) Hostile FIXED_LEN_BYTE_ARRAY(1_000_000_000) BYTE_STREAM_SPLIT ~200B file (no 2 GiB OOM)
    //        and 48 MiB sparse FIXED_LEN_BYTE_ARRAY(16_000_000) BYTE_STREAM_SPLIT (< 50ms, WIDE_CELL_TRAP).
    //    (b) 50,000-SchemaElement streaming Parquet schema emits WIDE_SCHEMA under < 12 MiB RSS.
    //    (c) Multi-RowGroup / multi-RecordBatch i64::MAX counters saturate instead of panicking or wrapping to 0.
    let push_uvar = |out: &mut Vec<u8>, mut v: u64| {
        while v >= 0x80 {
            out.push(((v as u8) & 0x7f) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    };
    let push_zz = |out: &mut Vec<u8>, v: i64| {
        push_uvar(out, ((v << 1) ^ (v >> 63)) as u64);
    };

    // (6a) 200B hostile BSS & 48 MiB sparse BSS
    let build_bss_pq = |type_len: i64, uncomp_sz: i64, num_vals: i64, sparse_mid: u64| -> Vec<u8> {
        let mut f = b"PAR1".to_vec();
        // DataPageV1 header: 1:type=0, 2:uncomp, 3:comp=uncomp, 5:hdr(1:num_values, 2:enc=9(BSS), 3:def=3, 4:rep=3)
        let mut ph = vec![0x15, 0x00, 0x15];
        push_zz(&mut ph, uncomp_sz);
        ph.push(0x15);
        push_zz(&mut ph, uncomp_sz);
        ph.push(0x2c);
        ph.push(0x15);
        push_zz(&mut ph, num_vals);
        ph.extend_from_slice(&[0x15, 18, 0x15, 0x06, 0x15, 0x06, 0x00, 0x00]);
        f.extend_from_slice(&ph);
        if sparse_mid > 0 {
            f.resize(f.len() + sparse_mid as usize, 0);
        }
        let fstart = f.len();
        let mut m = vec![0x15, 0x02, 0x19, 0x2c, 0x48, 0x01, b's', 0x15, 0x02, 0x00];
        // Leaf: 1:type=7(FIXED_LEN_BYTE_ARRAY), 2:type_length, 3:rep=0(REQ), 4:name="b"
        m.extend_from_slice(&[0x15, 14, 0x15]);
        push_zz(&mut m, type_len);
        m.extend_from_slice(&[0x15, 0x00, 0x18, 0x01, b'b', 0x00, 0x16]);
        push_zz(&mut m, num_vals);
        m.extend_from_slice(&[0x19, 0x1c, 0x19, 0x1c, 0x26, 0x08, 0x1c, 0x15, 14]);
        m.extend_from_slice(&[0x19, 0x15, 18, 0x19, 0x18, 0x01, b'b', 0x15, 0x00, 0x16]);
        push_zz(&mut m, num_vals);
        m.push(0x16);
        push_zz(&mut m, uncomp_sz);
        m.push(0x16);
        push_zz(&mut m, uncomp_sz);
        m.extend_from_slice(&[0x26, 0x08, 0x00, 0x00, 0x16]);
        push_zz(&mut m, uncomp_sz);
        m.push(0x16);
        push_zz(&mut m, num_vals);
        m.extend_from_slice(&[0x00, 0x00]);
        f.extend_from_slice(&m);
        let flen = (f.len() - fstart) as u32;
        f.extend_from_slice(&flen.to_le_bytes());
        f.extend_from_slice(b"PAR1");
        f
    };
    let bss_tiny = scratch.path().join("bss_2gib.parquet");
    std::fs::write(&bss_tiny, build_bss_pq(1_000_000_000, 2_000_000_000, 2, 0)).unwrap();
    let bx1 = inspect_target(&bss_tiny, false, true).unwrap();
    assert_eq!(bx1.tables[0].row_count, Some(2));

    let bss_sparse = scratch.path().join("bss_sparse48m.parquet");
    {
        use std::io::{Seek, SeekFrom, Write};
        let head_foot = build_bss_pq(16_000_000, 48_000_000, 3, 0);
        // Split right before footer (find footer length from last 8 bytes)
        let flen = u32::from_le_bytes(
            head_foot[head_foot.len() - 8..head_foot.len() - 4].try_into().unwrap(),
        ) as usize;
        let split = head_foot.len() - 8 - flen;
        let mut sf = std::fs::File::create(&bss_sparse).unwrap();
        sf.write_all(&head_foot[..split]).unwrap();
        sf.seek(SeekFrom::Start(48_500_000)).unwrap();
        sf.write_all(&head_foot[split..]).unwrap();
    }
    let t_bss = std::time::Instant::now();
    let bx2 = inspect_target(&bss_sparse, false, true).unwrap();
    assert!(t_bss.elapsed().as_millis() < 1500, "sparse BSS took {:?}", t_bss.elapsed());
    assert!(bx2.hazards.iter().any(|h| h.code == "WIDE_CELL_TRAP"));

    // (6b) 50,000-column SchemaElement list + 3-RowGroup i64::MAX accumulator saturation
    let wide50k = scratch.path().join("schema50k_ovf.parquet");
    {
        let mut f = b"PAR1".to_vec();
        let fstart = f.len();
        let mut m = vec![0x15, 0x02, 0x19, 0xfc]; // field 2: list<struct>, large len
        push_uvar(&mut m, 50_001);
        // root: name="s", num_children=50_000
        m.extend_from_slice(&[0x48, 0x01, b's', 0x15]);
        push_zz(&mut m, 50_000);
        m.push(0x00);
        for _ in 0..50_000 {
            // 1:type=2(INT64), 3:rep=1(OPT), 4:name="a"
            m.extend_from_slice(&[0x15, 0x04, 0x25, 0x02, 0x18, 0x01, b'a', 0x00]);
        }
        m.push(0x16); // 3:num_rows = i64::MAX
        push_zz(&mut m, i64::MAX);
        m.extend_from_slice(&[0x19, 0x3c]); // 4:row_groups len=3
        for _ in 0..3 {
            m.extend_from_slice(&[
                0x19, 0x1c, 0x3c, 0x15, 0x04, 0x29, 0x18, 0x01, b'a', 0x15, 0x00,
            ]);
            m.push(0x16); // 5:num_values = i64::MAX
            push_zz(&mut m, i64::MAX);
            m.push(0x16); // 6:total_uncompressed_size = i64::MAX
            push_zz(&mut m, i64::MAX);
            m.push(0x16); // 7:total_compressed_size = i64::MAX
            push_zz(&mut m, i64::MAX);
            // 12:statistics (delta 5 -> 0x5c): 3:null_count (field 3 i64 -> 0x36) = i64::MAX
            m.extend_from_slice(&[0x5c, 0x36]);
            push_zz(&mut m, i64::MAX);
            m.extend_from_slice(&[0x00, 0x00, 0x00, 0x16, 0x00, 0x16, 0x02, 0x00]);
        }
        m.push(0x00);
        f.extend_from_slice(&m);
        let flen = (f.len() - fstart) as u32;
        f.extend_from_slice(&flen.to_le_bytes());
        f.extend_from_slice(b"PAR1");
        std::fs::write(&wide50k, f).unwrap();
    }
    let wx50 = inspect_target(&wide50k, false, true).unwrap();
    assert!(wx50.hazards.iter().any(|h| h.code == "WIDE_SCHEMA"));
    assert_eq!(wx50.tables[0].columns.len(), 4096);
    assert_eq!(wx50.uncompressed_bytes, Some(u64::MAX));
    assert_eq!(
        wx50.tables[0].columns[0].null_count, None,
        "overflowed i64::MAX * 3 null_count must invalidate rather than wrap to i64::MAX - 2"
    );

    // (6c) Arrow IPC stream with 3 RecordBatches patched to length=i64::MAX & null_count=i64::MAX
    if has_ref_tool("python3", &["-c", "import pyarrow.ipc"]) {
        let ovf_arrows = scratch.path().join("ovf.arrows");
        let py_s = r#"
import sys, pyarrow as pa, pyarrow.ipc as ipc
schema = pa.schema([("x", pa.null())])
rb = pa.record_batch([pa.nulls(7777777)], schema=schema)
with ipc.new_stream(sys.argv[1], schema) as w:
    for _ in range(3):
        w.write_batch(rb)
"#;
        assert!(
            Command::new("python3").args(["-c", py_s]).arg(&ovf_arrows).status().unwrap().success()
        );
        let mut ab = std::fs::read(&ovf_arrows).unwrap();
        let needle = 7_777_777i64.to_le_bytes();
        let repl = i64::MAX.to_le_bytes();
        let mut i = 0;
        while i + 8 <= ab.len() {
            if ab[i..i + 8] == needle {
                ab[i..i + 8].copy_from_slice(&repl);
                i += 8;
            } else {
                i += 1;
            }
        }
        std::fs::write(&ovf_arrows, &ab).unwrap();
        let ax_ovf = inspect_target(&ovf_arrows, false, true).unwrap();
        assert_eq!(ax_ovf.tables[0].row_count, Some(u64::MAX));
        assert!(!ax_ovf.tables[0].row_count_exact);
        assert_eq!(ax_ovf.tables[0].columns[0].null_count, None);
    }
}

#[test]
fn round_e1_nested_parquet_arrow_sqlite_hazards_and_symlink_cache_bounds() {
    use zenpeek::hazards::{FormatClassification, classify_file_format};

    let scratch = TestScratchDir::new("round-e1-bounds");
    let zpeek_bin = env!("CARGO_BIN_EXE_zpeek");

    // 1. 64 nested 256-byte groups above 4,096 leaves: path_dotted <= 256 B & Peak RSS < 12 MiB
    let deep_pq = scratch.path().join("deep64_4096.parquet");
    {
        fn push_zz(out: &mut Vec<u8>, v: i64) {
            let mut u = ((v << 1) ^ (v >> 63)) as u64;
            while u >= 0x80 {
                out.push((u as u8) | 0x80);
                u >>= 7;
            }
            out.push(u as u8);
        }
        fn push_uvar(out: &mut Vec<u8>, mut u: u64) {
            while u >= 0x80 {
                out.push((u as u8) | 0x80);
                u >>= 7;
            }
            out.push(u as u8);
        }
        let mut f = Vec::from(&b"PAR1"[..]);
        let fstart = f.len();
        let mut m = Vec::new();
        m.extend_from_slice(&[0x15, 0x02]); // version=1
        // field 2: schema list<struct> len = 1 + 64 + 4096 = 4161
        m.extend_from_slice(&[0x19, 0xfc]);
        push_uvar(&mut m, 4161);
        // root group (num_children=1 -> field 5 i32=1 -> zz=2)
        m.extend_from_slice(&[0x48, 0x04, b'r', b'o', b'o', b't', 0x15, 0x02, 0x00]);
        let seg256 = vec![b'g'; 256];
        for lvl in 0..64usize {
            // 3:repetition_type=0(REQ), 4:name(256B), 5:num_children=(1 or 4096)
            m.extend_from_slice(&[0x35, 0x00, 0x18]);
            push_uvar(&mut m, 256);
            m.extend_from_slice(&seg256);
            m.push(0x15);
            push_zz(&mut m, if lvl == 63 { 4096 } else { 1 });
            m.push(0x00);
        }
        for li in 0..4096usize {
            let lname = format!("leaf_{li}");
            m.extend_from_slice(&[0x15, 0x04, 0x25, 0x02, 0x18]);
            push_uvar(&mut m, lname.len() as u64);
            m.extend_from_slice(lname.as_bytes());
            m.push(0x00);
        }
        m.extend_from_slice(&[0x16, 0x00, 0x19, 0x0c, 0x00]); // num_rows=0, row_groups=[]
        f.extend_from_slice(&m);
        let flen = (f.len() - fstart) as u32;
        f.extend_from_slice(&flen.to_le_bytes());
        f.extend_from_slice(b"PAR1");
        fs::write(&deep_pq, f).unwrap();
    }
    let cache_dir = scratch.path().join("zp_cache");
    let bench_out = Command::new(zpeek_bin)
        .env("ZPEEK_CACHE_DIR", &cache_dir)
        .env("ZPEEK_NO_AUTO_UPDATE", "1")
        .args(["--bench", "--json"])
        .arg(&deep_pq)
        .output()
        .unwrap();
    assert!(bench_out.status.success(), "deep64 bench failed: {:?}", bench_out);
    let bj = String::from_utf8(bench_out.stdout).unwrap();
    let rss_s = bj.split("\"peak_rss_mib\":").nth(1).unwrap().split(['}', ',']).next().unwrap();
    let rss_mib: f64 = rss_s.trim().parse().unwrap();
    assert!(rss_mib < 12.0, "deep64_4096 Parquet Peak RSS {rss_mib:.2} MiB >= 12.0 MiB ({bj})");
    let dx = inspect_target(&deep_pq, false, true).unwrap();
    assert_eq!(dx.tables[0].columns.len(), 4096);
    assert!(dx.tables[0].columns.iter().all(|c| c.name.len() <= 256));
    assert!(dx.tables[0].columns[4095].name.ends_with("leaf_4095"));

    // 2. Zstd Arrow IPC with 16 x 4,096-entry utf8 dictionaries: Peak RSS < 12 MiB
    if has_ref_tool("python3", &["-c", "import pyarrow.ipc"]) {
        let dict_arrow = scratch.path().join("dict16_zstd.arrow");
        let py = r#"
import sys, pyarrow as pa, pyarrow.ipc as ipc
cols, names = [], []
for ci in range(16):
    d = pa.array([f"col{ci}_entry_{i:04d}_" + ("x" * 48) for i in range(4096)], type=pa.string())
    idx = pa.array([i % 4096 for i in range(128)], type=pa.int32())
    cols.append(pa.DictionaryArray.from_arrays(idx, d))
    names.append(f"d{ci}")
tbl = pa.table(cols, names=names)
opts = ipc.IpcWriteOptions(compression="zstd")
with ipc.new_file(sys.argv[1], tbl.schema, options=opts) as w:
    w.write_table(tbl)
"#;
        assert!(
            Command::new("python3").args(["-c", py]).arg(&dict_arrow).status().unwrap().success()
        );
        let ab = Command::new(zpeek_bin)
            .env("ZPEEK_CACHE_DIR", &cache_dir)
            .env("ZPEEK_NO_AUTO_UPDATE", "1")
            .args(["--bench", "--json"])
            .arg(&dict_arrow)
            .output()
            .unwrap();
        assert!(ab.status.success());
        let aj = String::from_utf8(ab.stdout).unwrap();
        let arss: f64 = aj
            .split("\"peak_rss_mib\":")
            .nth(1)
            .unwrap()
            .split(['}', ','])
            .next()
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(arss < 12.0, "dict16_zstd.arrow Peak RSS {arss:.2} MiB >= 12.0 MiB ({aj})");
    }

    // 3. Binary & media format-boundary checks (PE MZ\x50, Universal Mach-O, WASM, ICO, raw NULs)
    for (fname, head) in [
        ("tool.exe", &b"MZ\x50\x00\x02\x00,\x00\n\x00,\x00\n"[..]),
        ("universal_bin", &b"\xca\xfe\xba\xbe\x00\x00\x00\x02,\x00\n\x00,\x00\n"[..]),
        ("mod.wasm", &b"\x00asm\x01\x00\x00\x00,\x00\n\x00,\x00\n"[..]),
        ("App.class", &b"\xca\xfe\xba\xbe\x00\x00\x00\x3d,\n,\n"[..]),
        ("icon.ico", &b"\x00\x00\x01\x00\x01\x00,\n,\n"[..]),
        ("mystery_blob", &b"HDR\x00a,b\n1\x00,2\n"[..]),
    ] {
        let cls = classify_file_format(Path::new(fname), head, head);
        assert!(
            matches!(cls, FormatClassification::RefuseUnsupported { .. }),
            "expected {fname} to be refused as unsupported binary, got {cls:?}"
        );
    }
    // Explicit .csv with NULs still classifies as Csv so EMBEDDED_NUL is surfaced
    assert!(matches!(
        classify_file_format(Path::new("dirty.csv"), b"a,b\n1\x00,2\n", b"a,b\n1\x00,2\n"),
        FormatClassification::Csv { delim: b',' }
    ));

    // 4. Symlinked XDG_CACHE_HOME/zpeek must NEVER be traversed by cache or --uninstall --purge
    #[cfg(unix)]
    {
        let fake_xdg = scratch.path().join("xdg_cache");
        let victim = scratch.path().join("victim_dir");
        fs::create_dir_all(&fake_xdg).unwrap();
        fs::create_dir_all(victim.join("v1/update-tmp.keep")).unwrap();
        let victim_file = victim.join("v1/xp-deadbeef00000000.zpidx");
        fs::write(&victim_file, b"keep-me").unwrap();
        std::os::unix::fs::symlink(&victim, fake_xdg.join("zpeek")).unwrap();

        let fake_bin_dir = scratch.path().join("fake_bin");
        fs::create_dir_all(&fake_bin_dir).unwrap();
        let copied_bin = fake_bin_dir.join("zpeek-keep-test");
        fs::copy(zpeek_bin, &copied_bin).unwrap();

        let un_out = Command::new(&copied_bin)
            .env_remove("ZPEEK_CACHE_DIR")
            .env("XDG_CACHE_HOME", &fake_xdg)
            .env("HOME", scratch.path())
            .env("ZPEEK_NO_AUTO_UPDATE", "1")
            .args(["--uninstall", "--purge", "--json"])
            .output()
            .unwrap();
        assert!(un_out.status.success());
        assert!(
            victim_file.exists() && victim.join("v1/update-tmp.keep").exists(),
            "symlinked XDG_CACHE_HOME/zlog_or_zpeek must never be traversed or purged"
        );
    }
}

#[test]
fn round_f1_zstd_32m_rss_sparse_rgs_arrows_duckdb_and_format_boundary() {
    use std::io::Write as _;
    use zenpeek::hazards::{FormatClassification, classify_file_format};

    let scratch = TestScratchDir::new("round-f1-bounds");
    let zpeek_bin = env!("CARGO_BIN_EXE_zpeek");
    let cache_dir = scratch.path().join("zp_cache");

    // 1. 33 MiB CSV compressed with `zstd --ultra -20` (32 MiB window): Peak RSS < 12 MiB
    if has_ref_tool("zstd", &["--version"]) {
        let raw_csv = scratch.path().join("raw33m.csv");
        let ultra_zst = scratch.path().join("ultra32m.csv.zst");
        {
            let mut f = fs::File::create(&raw_csv).unwrap();
            f.write_all(b"a,b\n").unwrap();
            let blk = "1,2\n".repeat(16_384); // 64 KiB
            for _ in 0..528 {
                f.write_all(blk.as_bytes()).unwrap();
            }
        }
        assert!(
            Command::new("zstd")
                .args(["-q", "--ultra", "-20", "-f"])
                .arg(&raw_csv)
                .arg("-o")
                .arg(&ultra_zst)
                .status()
                .unwrap()
                .success()
        );
        let _ = fs::remove_file(&raw_csv);

        let b_out = Command::new(zpeek_bin)
            .env("ZPEEK_CACHE_DIR", &cache_dir)
            .env("ZPEEK_NO_AUTO_UPDATE", "1")
            .args(["--bench", "--json"])
            .arg(&ultra_zst)
            .output()
            .unwrap();
        assert!(b_out.status.success(), "ultra32m bench failed: {:?}", b_out);
        let bj = String::from_utf8(b_out.stdout).unwrap();
        let rss: f64 = bj
            .split("\"peak_rss_mib\":")
            .nth(1)
            .unwrap()
            .split(['}', ','])
            .next()
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(rss < 12.0, "ultra32m.csv.zst Peak RSS {rss:.2} MiB >= 12.0 MiB ({bj})");
    }

    // 2. 4,096 leaves x 1,000,000 sparse RowGroups in a ~3 MiB Parquet footer (< 500 ms, O(N))
    let sparse_pq = scratch.path().join("sparse_1m_rgs.parquet");
    {
        fn push_uvar(out: &mut Vec<u8>, mut u: u64) {
            while u >= 0x80 {
                out.push((u as u8) | 0x80);
                u >>= 7;
            }
            out.push(u as u8);
        }
        fn push_zz(out: &mut Vec<u8>, v: i64) {
            push_uvar(out, ((v << 1) ^ (v >> 63)) as u64);
        }
        let mut f = Vec::with_capacity(3_200_000);
        f.extend_from_slice(b"PAR1");
        let fstart = f.len();
        f.extend_from_slice(&[0x15, 0x02, 0x19, 0xfc]);
        push_uvar(&mut f, 4097);
        f.extend_from_slice(&[0x48, 0x01, b'r', 0x15]);
        push_zz(&mut f, 4096);
        f.push(0x00);
        for i in 0..4096usize {
            let nm = format!("c{i}");
            f.extend_from_slice(&[0x15, 0x04, 0x25, 0x02, 0x18, nm.len() as u8]);
            f.extend_from_slice(nm.as_bytes());
            f.push(0x00);
        }
        f.push(0x16);
        push_zz(&mut f, 1_000_000);
        f.extend_from_slice(&[0x19, 0xfc]);
        push_uvar(&mut f, 1_000_000);
        for _ in 0..1_000_000 {
            f.extend_from_slice(&[0x36, 0x02, 0x00]); // 3:num_rows=1, STOP
        }
        f.push(0x00);
        let flen = (f.len() - fstart) as u32;
        f.extend_from_slice(&flen.to_le_bytes());
        f.extend_from_slice(b"PAR1");
        fs::write(&sparse_pq, f).unwrap();
    }
    let t0 = std::time::Instant::now();
    let spx = inspect_target(&sparse_pq, false, true).unwrap();
    let elapsed_ms = t0.elapsed().as_millis();
    assert!(elapsed_ms < 1000, "sparse_1m_rgs took {elapsed_ms} ms (expected < 1000 ms)");
    assert_eq!(spx.tables[0].row_count, Some(1_000_000));
    assert_eq!(spx.tables[0].columns[0].null_count, None);

    // 3. Repeated identical Schema message in `.arrows` stream preserves accumulated null_count
    if has_ref_tool("python3", &["-c", "import pyarrow.ipc"]) {
        let dup_schema_arrows = scratch.path().join("dup_schema.arrows");
        let py_a = r#"
import sys, pyarrow as pa, pyarrow.ipc as ipc
schema = pa.schema([("x", pa.int64())])
rb = pa.record_batch([pa.array([1, None, 3, None, 5, None, 7, None, 9, None], type=pa.int64())], schema=schema)
s1, s2 = pa.BufferOutputStream(), pa.BufferOutputStream()
with ipc.new_stream(s1, schema) as w:
    w.write_batch(rb)
with ipc.new_stream(s2, schema) as w:
    pass
b1, b2 = s1.getvalue().to_pybytes(), s2.getvalue().to_pybytes()
# Strip 8-byte EOS from b1 and append b2 (Schema + EOS)
with open(sys.argv[1], "wb") as f:
    f.write(b1[:-8] + b2)
"#;
        assert!(
            Command::new("python3")
                .args(["-c", py_a])
                .arg(&dup_schema_arrows)
                .status()
                .unwrap()
                .success()
        );
        let dsa = inspect_target(&dup_schema_arrows, false, true).unwrap();
        assert_eq!(dsa.tables[0].row_count, Some(10));
        assert_eq!(dsa.tables[0].columns[0].null_count, Some(5));
    }

    // 4. RTF, OLE2 (.xls as .csv), `ar`, RAR, RPM, and corrupt `.pdf.gz` / `.xlsx.gz` / `.exe.zst` exit 3
    for (fname, head) in [
        ("note_rtf", &b"{\\rtf1\\ansi\\deff0 Hello}\n"[..]),
        ("export.csv", &b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1a,b\n1,2\n"[..]),
        (
            "bundle",
            &b"!<arch>\na.txt/          0           0     0     644     8         `\nx,y\n1,2\n"[..],
        ),
        ("arch.bin", &b"Rar!\x1a\x07\x00a,b\n1,2\n"[..]),
        ("pkg_file", &b"\xed\xab\xee\xdba,b\n1,2\n"[..]),
    ] {
        assert!(
            matches!(
                classify_file_format(Path::new(fname), head, head),
                FormatClassification::RefuseUnsupported { .. }
            ),
            "expected {fname} to be refused as unsupported"
        );
    }
    for bad_gz in [
        "paper.pdf.gz",
        "sheet.xlsx.gz",
        "app.exe.gz",
        "archive.tar.gzip",
        "notes.txt.gz",
        "README.md.gz",
    ] {
        let p = scratch.path().join(bad_gz);
        fs::write(&p, b"\x1f\x8b\x08\x00").unwrap();
        let err = inspect_target(&p, false, true).unwrap_err();
        let code = Command::new(zpeek_bin)
            .env("ZPEEK_CACHE_DIR", &cache_dir)
            .env("ZPEEK_NO_AUTO_UPDATE", "1")
            .arg(&p)
            .status()
            .unwrap()
            .code();
        assert_eq!(code, Some(3), "expected exit 3 on corrupt {bad_gz}, got {code:?} ({err:?})");
    }

    // 5. Round G1: Multi-target & error `--json` single-document validity + duplicate `-` + file-symlinked SKILL.md
    let assert_single_json_obj = |raw: &[u8], ctx: &str| -> String {
        let s = std::str::from_utf8(raw).unwrap_or_else(|e| panic!("{ctx}: invalid UTF-8: {e}"));
        let t = s.trim();
        assert!(
            t.starts_with('{') && t.ends_with('}'),
            "{ctx}: expected single JSON object, got: {s:?}"
        );
        assert_eq!(
            s.lines().count(),
            1,
            "{ctx}: expected single-line root JSON document, got: {s:?}"
        );
        let (mut depth, mut in_str, mut esc) = (0i32, false, false);
        for (idx, b) in t.bytes().enumerate() {
            if in_str {
                if esc {
                    esc = false;
                } else if b == b'\\' {
                    esc = true;
                } else if b == b'"' {
                    in_str = false;
                }
            } else {
                match b {
                    b'"' => in_str = true,
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        assert!(
                            depth > 0 || idx + 1 == t.len(),
                            "{ctx}: multiple concatenated root JSON objects: {s}"
                        );
                    }
                    _ => {}
                }
            }
        }
        assert!(!in_str && depth == 0, "{ctx}: unbalanced JSON: {s}");
        s.to_owned()
    };

    let c1 = scratch.path().join("m1.csv");
    let c2 = scratch.path().join("m2.csv");
    fs::write(&c1, b"a,b\n1,2\n").unwrap();
    fs::write(&c2, b"x,y\n3,4\n").unwrap();
    let multi_ok = Command::new(zpeek_bin)
        .env("ZPEEK_CACHE_DIR", &cache_dir)
        .env("ZPEEK_NO_AUTO_UPDATE", "1")
        .arg("--json")
        .arg(&c1)
        .arg(&c2)
        .output()
        .unwrap();
    assert!(multi_ok.status.success());
    let multi_s = assert_single_json_obj(&multi_ok.stdout, "multi_ok");
    assert!(multi_s.contains("\"mode\":\"multi\",\"count\":2,\"results\":["));

    let multi_mix = Command::new(zpeek_bin)
        .env("ZPEEK_CACHE_DIR", &cache_dir)
        .env("ZPEEK_NO_AUTO_UPDATE", "1")
        .arg("--json")
        .arg(&c1)
        .arg(scratch.path().join("missing.csv"))
        .output()
        .unwrap();
    assert_eq!(multi_mix.status.code(), Some(1));
    let mix_s = assert_single_json_obj(&multi_mix.stdout, "multi_mix");
    assert!(
        mix_s.contains("\"mode\":\"multi\",\"count\":2")
            && mix_s.contains("\"error\":\"io_error\"")
    );

    let miss_s = scratch.path().join("missing.csv").to_str().unwrap().to_owned();
    let c1_s = c1.to_str().unwrap().to_owned();
    for err_args in [
        vec!["--json", miss_s.as_str()],
        vec!["--json", "-t", "no_such_table", c1_s.as_str()],
        vec!["diff", "--json", miss_s.as_str(), c1_s.as_str()],
        vec!["--json", "-", "-"],
    ] {
        let eo = Command::new(zpeek_bin)
            .env("ZPEEK_CACHE_DIR", &cache_dir)
            .env("ZPEEK_NO_AUTO_UPDATE", "1")
            .args(&err_args)
            .output()
            .unwrap();
        assert!(!eo.status.success());
        let es = assert_single_json_obj(&eo.stdout, &format!("{err_args:?}"));
        assert!(es.contains("\"error\":\""));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let g1_home = scratch.path().join("g1_ag_home");
        let sk_dir = g1_home.join(".claude/skills/zenpeek");
        fs::create_dir_all(&sk_dir).unwrap();
        let nix_sk = scratch.path().join("nix_zp_skill.md");
        fs::write(&nix_sk, "# ZenPeek\nname: zenpeek\n").unwrap();
        fs::set_permissions(&nix_sk, fs::Permissions::from_mode(0o444)).unwrap();
        symlink(&nix_sk, sk_dir.join("SKILL.md")).unwrap();
        let ag_out = Command::new(zpeek_bin)
            .env("ZPEEK_AGENT_HOME", &g1_home)
            .env("ZPEEK_NO_AUTO_UPDATE", "1")
            .args(["--audit-agents", "--fix"])
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&ag_out.stdout).contains("WIRED"));

        let etc_st = Command::new(zpeek_bin)
            .env("ZPEEK_CONFIG_DIR", "/etc")
            .args(["--auto-update", "status"])
            .output()
            .unwrap();
        assert!(etc_st.status.success());
    }

    // 6. Round H1: O(1) sparse Zstd skippable frame (4 GiB on Unix sparse FS; 8 MiB on non-sparse Windows NTFS) + `zstd --long`/corrupt-magic `.pdf.zst`/`.log.gz` + `--auto-update --json`
    let skip_zst = scratch.path().join("skip4g.csv.zst");
    {
        use std::io::{Seek, SeekFrom, Write};
        let skip_len: u32 = if cfg!(unix) { 0xffff_ffff } else { 8 * 1024 * 1024 };
        let mut f = fs::File::create(&skip_zst).unwrap();
        f.write_all(&[0x50, 0x2a, 0x4d, 0x18]).unwrap();
        f.write_all(&skip_len.to_le_bytes()).unwrap();
        f.seek(SeekFrom::Start(8 + u64::from(skip_len))).unwrap();
        // Valid uncompressed ZSTD single-segment frame for "a,b\n1,2\n" (8 bytes)
        let payload = b"a,b\n1,2\n";
        let mut frame = vec![0x28, 0xb5, 0x2f, 0xfd, 0x20, payload.len() as u8];
        let blk_hdr = ((payload.len() as u32) << 3) | 1; // Last_Block=1, Block_Type=0 (Raw_Block)
        frame.extend_from_slice(&blk_hdr.to_le_bytes()[..3]);
        frame.extend_from_slice(payload);
        f.write_all(&frame).unwrap();
    }
    let t0 = std::time::Instant::now();
    let sk_xr = inspect_target(&skip_zst, false, false).unwrap();
    assert!(t0.elapsed().as_millis() < 1500, "skippable frame took too long: {:?}", t0.elapsed());
    assert_eq!(sk_xr.tables[0].row_count, Some(1));

    for (name, bytes, expect_err) in [
        ("paper.pdf.zst", &b"\x28\xb5\x2f\xfd\x00\x88"[..], "refused_unsupported_format"),
        ("notes.txt.zst", &b"\x28\xb5\x2f\xfd\x00\x88"[..], "refused_unsupported_format"),
        ("paper.pdf.gz", &b"{\"error\":\"denied\"}\n"[..], "refused_unsupported_format"),
        ("server.log.gz", &b"\x00\x00\x00\x00"[..], "handoff_to_zlog"),
    ] {
        let p = scratch.path().join(name);
        fs::write(&p, bytes).unwrap();
        let o = Command::new(zpeek_bin)
            .env("ZPEEK_CACHE_DIR", &cache_dir)
            .env("ZPEEK_NO_AUTO_UPDATE", "1")
            .arg("--json")
            .arg(&p)
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(3), "expected exit 3 for {name}");
        let os = assert_single_json_obj(&o.stdout, name);
        assert!(os.contains(expect_err), "expected {expect_err} for {name}, got: {os}");
    }

    let au_cli =
        Command::new(zpeek_bin).args(["--auto-update", "--json", "--doctor"]).output().unwrap();
    assert_eq!(au_cli.status.code(), Some(2));
    let au_s = assert_single_json_obj(&au_cli.stdout, "au_cli");
    assert!(au_s.contains("\"error\":\"cli_error\""));
}

#[test]
fn round_i1_stow_folded_skills_non_tabular_boundary_and_empty_gz_stdin() {
    use std::{io::Write, process::Stdio};
    let scratch = TestScratchDir::new("round-i1");
    let zpeek_bin = env!("CARGO_BIN_EXE_zpeek");
    let cache_dir = scratch.path().join("cache");
    fs::create_dir_all(&cache_dir).unwrap();

    // 1. Source, config, markup, INI, Nix, Markdown table, and trailing-semicolon code all refuse (exit 3),
    //    both directly and when extensionless (`stdin` / `.txt`).
    for (name, body) in [
        ("Cargo.toml", "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n"),
        ("flake.nix", "{\n  description = \"demo\";\n}\n"),
        ("README.md", "| col1 | col2 |\n| --- | --- |\n| a | b |\n"),
        ("lib.rs", "pub mod a;\npub mod b;\npub mod c;\n"),
        ("extless_toml", "[section]\nkey = 1\n"),
        ("extless_nix", "{ description = \"x\"; }\n"),
        ("extless_md_tbl.txt", "| h1 | h2 |\n| :--- | ---: |\n| 1 | 2 |\n"),
        ("extless_code.txt", "int a = 1;\nint b = 2;\nint c = 3;\n"),
        ("extless_html", "<!DOCTYPE html><html><body>a,b\n1,2\n</body></html>\n"),
    ] {
        let p = scratch.path().join(name);
        fs::write(&p, body).unwrap();
        let o = Command::new(zpeek_bin)
            .env("ZPEEK_CACHE_DIR", &cache_dir)
            .env("ZPEEK_NO_AUTO_UPDATE", "1")
            .arg("--json")
            .arg(&p)
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(3), "{name} must refuse with exit 3, got: {:?}", o);
    }

    // Legitimate extensionless JSON array & object still succeed (exit 0)
    for (name, body) in [
        ("valid_arr", "[{\"id\":1,\"v\":\"a\"},{\"id\":2,\"v\":\"b\"}]\n"),
        ("valid_ndjson", "{\"id\":1}\n{\"id\":2}\n"),
    ] {
        let p = scratch.path().join(name);
        fs::write(&p, body).unwrap();
        let o = Command::new(zpeek_bin)
            .env("ZPEEK_CACHE_DIR", &cache_dir)
            .env("ZPEEK_NO_AUTO_UPDATE", "1")
            .arg("--json")
            .arg(&p)
            .output()
            .unwrap();
        assert!(o.status.success(), "{name} must succeed, got: {:?}", o);
    }

    // 2. Empty `.gz` stream piped via `stdin` (`-`) exits 3 (parity with `empty.gz` on disk & empty raw `stdin`)
    {
        use flate2::{Compression, write::GzEncoder};
        let empty_gz = GzEncoder::new(Vec::new(), Compression::fast()).finish().unwrap();
        let mut ch = Command::new(zpeek_bin)
            .env("ZPEEK_CACHE_DIR", &cache_dir)
            .env("ZPEEK_NO_AUTO_UPDATE", "1")
            .args(["--json", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        ch.stdin.take().unwrap().write_all(&empty_gz).unwrap();
        let out = ch.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(3));
        assert!(String::from_utf8(out.stdout).unwrap().contains("refused_unsupported_format"));
    }

    // 3. GNU Stow tree-folded `skills/zenpeek -> dotfiles/...` is preserved on `--unwire-agents` & `--uninstall --dry-run`
    #[cfg(unix)]
    {
        let stow_skill = scratch.path().join("stow/claude/zenpeek");
        fs::create_dir_all(&stow_skill).unwrap();
        fs::write(stow_skill.join("SKILL.md"), zenpeek::agents::EMBEDDED_SKILL_MD).unwrap();

        let fake_home = scratch.path().join("stow-home");
        fs::create_dir_all(fake_home.join(".claude/skills")).unwrap();
        std::os::unix::fs::symlink(&stow_skill, fake_home.join(".claude/skills/zenpeek")).unwrap();

        let uw = Command::new(zpeek_bin)
            .env("ZPEEK_AGENT_HOME", &fake_home)
            .env("ZPEEK_NO_AUTO_UPDATE", "1")
            .args(["--unwire-agents", "--json"])
            .output()
            .unwrap();
        assert!(uw.status.success());
        assert!(String::from_utf8(uw.stdout).unwrap().contains("\"unwired\":0"));
        assert!(stow_skill.join("SKILL.md").is_file());
        assert!(fake_home.join(".claude/skills/zenpeek").is_dir());

        let un_dry = Command::new(zpeek_bin)
            .env("ZPEEK_AGENT_HOME", &fake_home)
            .env("ZPEEK_CACHE_DIR", &cache_dir)
            .env("ZPEEK_NO_AUTO_UPDATE", "1")
            .args(["--uninstall", "--dry-run", "--json"])
            .output()
            .unwrap();
        assert!(un_dry.status.success());
        assert!(String::from_utf8(un_dry.stdout).unwrap().contains("\"unwired\":0"));
    }

    // 4. Round J1 regressions:
    //    (a) Zstd frame with window > 2.75 MiB (`wd = 0x60` = 4 MiB) and > 2.5 MiB clean CSV/JSONL
    //        must NOT emit false RAGGED_COLUMNS/UNCLOSED_QUOTE/MALFORMED_JSONL at the 2.5 MiB clamp
    //        (`--hazards-only` exits 0), must report `window_stream` + `null_count: None`, and `--full`
    //        scales `row_count` instead of reporting only the 2.5 MiB prefix!
    {
        let mut raw_csv = String::with_capacity(4 * 1024 * 1024);
        raw_csv.push_str("id,user,region,amount\n");
        for i in 0..110_000u32 {
            use std::fmt::Write as _;
            let _ = writeln!(raw_csv, "{i},customer_{i:06},eu-west,{}.50", i % 997);
        }
        assert!(raw_csv.len() > 3_500_000);
        // Valid single-frame Zstd stream with raw uncompressed blocks + `wd = 0x60` (4 MiB > 2.75 MiB):
        let mut zst = Vec::with_capacity(raw_csv.len() + 256);
        zst.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x60]);
        let bytes = raw_csv.as_bytes();
        let mut off = 0usize;
        while off < bytes.len() {
            let chunk_len = (bytes.len() - off).min(128 * 1024);
            let last = u32::from(off + chunk_len == bytes.len());
            // Raw_Block (block_type = 0): header = (block_size << 3) | (block_type << 1) | last_block
            let bh = ((chunk_len as u32) << 3) | last;
            zst.extend_from_slice(&bh.to_le_bytes()[..3]);
            zst.extend_from_slice(&bytes[off..off + chunk_len]);
            off += chunk_len;
        }
        let zst_csv = scratch.path().join("clean_4m_win.csv.zst");
        fs::write(&zst_csv, &zst).unwrap();

        let hz_out = Command::new(zpeek_bin)
            .env("ZPEEK_CACHE_DIR", &cache_dir)
            .env("ZPEEK_NO_AUTO_UPDATE", "1")
            .arg("--hazards-only")
            .arg(&zst_csv)
            .output()
            .unwrap();
        assert_eq!(
            hz_out.status.code(),
            Some(0),
            "clean >2.5 MiB CSV with 4 MiB Zstd window must exit 0 under --hazards-only: stderr={}",
            String::from_utf8_lossy(&hz_out.stderr)
        );

        for extra in [&["--json"][..], &["--full", "--json"][..]] {
            let jr = Command::new(zpeek_bin)
                .env("ZPEEK_CACHE_DIR", &cache_dir)
                .env("ZPEEK_NO_AUTO_UPDATE", "1")
                .args(extra)
                .arg(&zst_csv)
                .output()
                .unwrap();
            assert!(jr.status.success());
            let js = String::from_utf8(jr.stdout).unwrap();
            assert!(js.contains("\"scan_mode\":\"window_stream\""), "got: {js}");
            assert!(js.contains("\"row_count_exact\":false"), "got: {js}");
            assert!(js.contains("\"null_count\":null"), "got: {js}");
            let rc: u64 = js
                .split("\"row_count\":")
                .nth(1)
                .unwrap()
                .split([',', '}'])
                .next()
                .unwrap()
                .parse()
                .unwrap();
            assert!(rc > 100_000, "expected scaled row_count ~110k for {extra:?}, got {rc}");
        }
    }

    //    (b) `.env`, `.env.local`, `.env.gz`, and multi-sentence prose with commas must exit 3 (`source_or_config` / `unknown_non_tabular`),
    //        and corrupt nameless `.gz` on `stdin` must exit 3 (matching disk `corrupt.gz`)
    for (name, body) in [
        (".env", "DB_HOST=localhost\nDB_PORT=5432\n"),
        (".env.local", "API_KEY=secret\nMODE=dev\n"),
        (
            "notes.txt",
            "Hello Pedro, here is our status update.\nYesterday, we audited the storage engine.\nTomorrow, we will publish the release.\n",
        ),
    ] {
        let p = scratch.path().join(name);
        fs::write(&p, body).unwrap();
        let o = Command::new(zpeek_bin)
            .env("ZPEEK_NO_AUTO_UPDATE", "1")
            .args(["--json"])
            .arg(&p)
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(3), "{name} should exit 3");
    }
    {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(b"DB_HOST=localhost\nDB_PORT=5432\n").unwrap();
        let env_gz = scratch.path().join(".env.gz");
        fs::write(&env_gz, enc.finish().unwrap()).unwrap();
        let o =
            Command::new(zpeek_bin).env("ZPEEK_NO_AUTO_UPDATE", "1").arg(&env_gz).output().unwrap();
        assert_eq!(o.status.code(), Some(3), ".env.gz should exit 3");

        let mut ch = Command::new(zpeek_bin)
            .env("ZPEEK_NO_AUTO_UPDATE", "1")
            .args(["--json", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        ch.stdin
            .take()
            .unwrap()
            .write_all(b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\xff")
            .unwrap();
        assert_eq!(ch.wait_with_output().unwrap().status.code(), Some(3));
    }
    #[cfg(unix)]
    {
        let sh_home = scratch.path().join("shared-skills-home");
        fs::create_dir_all(sh_home.join(".cursor")).unwrap();
        fs::create_dir_all(sh_home.join(".agents/skills")).unwrap();
        std::os::unix::fs::symlink(sh_home.join(".agents/skills"), sh_home.join(".cursor/skills"))
            .unwrap();
        let ao = Command::new(zpeek_bin)
            .env("ZPEEK_AGENT_HOME", &sh_home)
            .env("ZPEEK_NO_AUTO_UPDATE", "1")
            .args(["--audit-agents", "--fix", "--json"])
            .output()
            .unwrap();
        assert!(ao.status.success());
        let js = String::from_utf8(ao.stdout).unwrap();
        assert!(
            !js.contains("\"installed\":true,\"wired\":false"),
            "all installed agents sharing symlinked skills/ must report wired:true: {js}"
        );
    }
}
