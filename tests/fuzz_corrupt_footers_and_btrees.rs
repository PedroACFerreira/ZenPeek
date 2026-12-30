use std::fs;

use zenpeek::{
    inspect_target,
    render::{OutputMode, RenderFilter, render_xray},
    sys::TestScratchDir,
};

#[test]
fn survives_corrupt_parquet_footers_sqlite_cycles_bad_flatbuffers_and_monster_jsonl() {
    let scratch = TestScratchDir::new("fuzz-corrupt");

    // 1. Parquet u32::MAX footer_len bomb
    let pq_bomb = scratch.path().join("bomb.parquet");
    let mut b = Vec::new();
    b.extend_from_slice(b"PAR1");
    b.extend_from_slice(&[0u8; 64]);
    b.extend_from_slice(&u32::MAX.to_le_bytes());
    b.extend_from_slice(b"PAR1");
    fs::write(&pq_bomb, &b).unwrap();
    let r = inspect_target(&pq_bomb, false, false).unwrap();
    assert!(r.hazards.iter().any(|h| h.code == "TRUNCATED_TRAILER"));

    // 2. Truncated Parquet missing trailing PAR1
    let pq_trunc = scratch.path().join("trunc.parquet");
    fs::write(&pq_trunc, b"PAR1\x15\x00\x15\x02truncated_no_magic").unwrap();
    let r2 = inspect_target(&pq_trunc, false, false).unwrap();
    assert!(r2.hazards.iter().any(|h| h.code == "TRUNCATED_TRAILER"));

    // 3. Corrupt SQLite interior B-tree self-loop (root page 1 pointing back to page 1!)
    let sq_loop = scratch.path().join("loop.sqlite");
    let mut page = vec![0u8; 4096];
    page[..16].copy_from_slice(b"SQLite format 3\0");
    page[16..18].copy_from_slice(&4096u16.to_be_bytes()); // page_size = 4096
    page[28..32].copy_from_slice(&1u32.to_be_bytes()); // db_size = 1 page
    // Interior table B-tree at byte 100 with right-most pointer = page 1 (self-cycle!)
    page[100] = 0x05;
    page[103..105].copy_from_slice(&0u16.to_be_bytes()); // 0 cells
    page[108..112].copy_from_slice(&1u32.to_be_bytes()); // right-most child = page 1!
    fs::write(&sq_loop, &page).unwrap();
    let _ = inspect_target(&sq_loop, false, false).unwrap();

    // 4. Malformed Arrow IPC file with garbage FlatBuffer offsets
    let bad_arrow = scratch.path().join("bad.feather");
    let mut ab = Vec::new();
    ab.extend_from_slice(b"ARROW1\0\0");
    ab.extend_from_slice(&[0xff; 64]);
    ab.extend_from_slice(&16i32.to_le_bytes());
    ab.extend_from_slice(b"ARROW1");
    fs::write(&bad_arrow, &ab).unwrap();
    let ar = inspect_target(&bad_arrow, false, false).unwrap();
    assert!(ar.hazards.iter().any(|h| matches!(h.code, "CORRUPT_FOOTER" | "TRUNCATED_TRAILER")));

    // 5. 3 MiB single-line JSONL monster without newlines -> bounded memory & valid UTF-8 JSON output!
    let monster_p = scratch.path().join("monster.jsonl");
    let mut m = Vec::with_capacity(3 * 1024 * 1024);
    m.extend_from_slice(b"{\"k\":\"");
    m.resize(3 * 1024 * 1024 - 3, b'Z');
    m.extend_from_slice(b"\"}");
    fs::write(&monster_p, &m).unwrap();
    let mxr = inspect_target(&monster_p, false, false).unwrap();
    let rf = RenderFilter {
        table_filter: None,
        col_filters: Vec::new(),
        hazards_only: false,
        sample_limit: 3,
    };
    let mut out = Vec::new();
    render_xray(&mxr, &rf, OutputMode::Json, &mut out).unwrap();
    assert!(core::str::from_utf8(&out).is_ok());
}
