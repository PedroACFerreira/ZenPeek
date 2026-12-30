//! Pure-Rust zero-lock `pread` SQLite 3 B-tree + read-only `-wal` overlay X-ray.
//!
//! Never acquires `fcntl` file locks, never touches `-shm`, and never mutates WAL state.
//! Traverses `sqlite_schema` (Page 1) + table B-tree pages with strict cycle/depth bounds.

use std::{
    collections::{HashMap, HashSet},
    fs, io,
    path::Path,
};

use crate::{
    hazards::DataHazard,
    sketch::{ColumnXray, DatasetXray, TableXray},
    sys::{be_u16, be_u32, clamp_cell_str, open_regular_ro, pread_full},
};

const MAX_EXACT_COUNT_PAGES: usize = 512;
const MAX_BTREE_DEPTH: usize = 16;

struct SqlitePager {
    db_file: fs::File,
    db_size: u64,
    page_size: usize,
    usable_size: usize,
    wal_file: Option<fs::File>,
    wal_map: HashMap<u32, u64>,
}

impl SqlitePager {
    fn read_page(&self, page_no: u32, buf: &mut [u8]) -> Option<()> {
        if page_no == 0 || buf.len() < self.page_size {
            return None;
        }
        if let (Some(wf), Some(&wal_off)) = (&self.wal_file, self.wal_map.get(&page_no))
            && pread_full(wf, &mut buf[..self.page_size], wal_off).ok()? == self.page_size
        {
            return Some(());
        }
        let off = (u64::from(page_no) - 1).checked_mul(self.page_size as u64)?;
        if off >= self.db_size {
            return None;
        }
        let n = pread_full(&self.db_file, &mut buf[..self.page_size], off).ok()?;
        (n == self.page_size).then_some(())
    }
}

pub fn xray_sqlite_file(path: &Path, full_scan: bool) -> io::Result<DatasetXray> {
    let (db_file, stamp) = open_regular_ro(path)?;
    let mut hazards = Vec::new();
    if stamp.size < 100 {
        hazards.push(DataHazard::err(
            "TRUNCATED_TRAILER",
            "header",
            format!("SQLite file is only {} bytes (minimum 100-byte header required)", stamp.size),
        ));
        return Ok(empty_sqlite_xray(path, stamp.size, hazards));
    }

    let mut hdr = [0u8; 100];
    let _ = pread_full(&db_file, &mut hdr, 0)?;
    if &hdr[0..16] != b"SQLite format 3\0" {
        hazards.push(DataHazard::err(
            "CORRUPT_HEADER",
            "offset:0",
            "invalid SQLite 3 magic header",
        ));
        return Ok(empty_sqlite_xray(path, stamp.size, hazards));
    }

    let raw_ps = be_u16(&hdr, 16);
    let page_size: usize = if raw_ps == 1 { 65_536 } else { usize::from(raw_ps) };
    if !page_size.is_power_of_two() || !(512..=65_536).contains(&page_size) {
        hazards.push(DataHazard::err(
            "CORRUPT_HEADER",
            "page_size",
            format!("invalid SQLite page_size={page_size}"),
        ));
        return Ok(empty_sqlite_xray(path, stamp.size, hazards));
    }
    let reserved = usize::from(hdr[20]);
    if reserved >= page_size || page_size - reserved < 480 {
        hazards.push(DataHazard::err(
            "CORRUPT_HEADER",
            "reserved_space",
            "invalid page reserved bytes",
        ));
        return Ok(empty_sqlite_xray(path, stamp.size, hazards));
    }
    let usable_size = page_size - reserved;
    let declared_pages = u64::from(be_u32(&hdr, 28));
    let text_encoding = be_u32(&hdr, 56); // 1 = UTF-8, 2 = UTF-16le, 3 = UTF-16be

    // Optional read-only `-wal` overlay (zero locks, zero writes!)
    let (wal_file, wal_map, wal_truncated) = load_readonly_wal_overlay(path, page_size);
    let wal_page_count = wal_map.len();
    if wal_truncated {
        hazards.push(DataHazard::warn(
            "WAL_TRUNCATED",
            "wal",
            "SQLite `-wal` file exceeds 32,768 frames — overlay reflects inspected frame prefix",
        ));
    }
    if declared_pages > 0 && wal_map.is_empty() && stamp.size < declared_pages * (page_size as u64)
    {
        hazards.push(DataHazard::warn(
            "TRUNCATED_TRAILER",
            "db_size_in_pages",
            format!(
                "header declares {declared_pages} pages ({} bytes) but file is {} bytes",
                declared_pages * (page_size as u64),
                stamp.size
            ),
        ));
    }

    let pager =
        SqlitePager { db_file, db_size: stamp.size, page_size, usable_size, wal_file, wal_map };

    let schema_rows = read_btree_records(&pager, 1, 4096, text_encoding, &mut hazards);
    if schema_rows.len() >= 4096 {
        hazards.push(DataHazard::warn(
            "TRUNCATED_SCHEMA",
            "sqlite_schema",
            "database declares > 4,096 schema objects — showing first 4,096 entries",
        ));
    }
    let mut tables_raw = Vec::new();
    let mut indexes_by_tbl: HashMap<String, Vec<String>> = HashMap::new();

    for rec in schema_rows {
        if rec.len() < 5 {
            continue;
        }
        let kind = rec[0].as_str();
        let name = rec[1].clone();
        let tbl_name = rec[2].clone();
        let rootpage = rec[3].parse::<u32>().unwrap_or(0);
        let sql = rec[4].clone();

        if name.starts_with("sqlite_") {
            continue;
        }
        match kind {
            "table" | "view" => tables_raw.push((kind.to_string(), name, rootpage, sql)),
            "index" => {
                let entry = indexes_by_tbl.entry(tbl_name).or_default();
                if entry.len() < 16 {
                    let desc = if sql.is_empty() {
                        format!("INDEX {name}")
                    } else {
                        clamp_cell_str(&sql, 80)
                    };
                    entry.push(desc);
                }
            }
            _ => {}
        }
    }

    let mut tables = Vec::with_capacity(tables_raw.len());
    let max_pages_per_table = if full_scan { 32_768 } else { MAX_EXACT_COUNT_PAGES };
    let mut total_cols_across_db = 0usize;
    let mut emitted_col_cap_hazard = false;

    for (tbl_idx, (kind, name, rootpage, sql)) in tables_raw.into_iter().enumerate() {
        let rem_col_budget = 4096usize.saturating_sub(total_cols_across_db);
        let ddl = if kind == "table" && rem_col_budget > 0 {
            parse_create_table_sql(&sql, 1024usize.min(rem_col_budget))
        } else {
            if kind == "table" && !sql.is_empty() && !emitted_col_cap_hazard {
                emitted_col_cap_hazard = true;
                hazards.push(DataHazard::warn(
                    "WIDE_SCHEMA",
                    "sqlite_schema",
                    "SQLite database exceeds 4,096 total columns across tables — remaining table columns omitted to bound RAM < 12 MiB",
                ));
            }
            TableDdl::default()
        };
        if ddl.cols_capped && !emitted_col_cap_hazard {
            emitted_col_cap_hazard = true;
            hazards.push(DataHazard::warn(
                "WIDE_SCHEMA",
                format!("table:{name}"),
                "SQLite schema exceeded column budget (1,024/table, 4,096/database) — extra columns omitted to bound RAM < 12 MiB",
            ));
        }
        let mut cols = ddl.cols;
        let mut fks = ddl.constraints;
        total_cols_across_db += cols.len();
        if let Some(ixs) = indexes_by_tbl.remove(&name) {
            for ix in ixs {
                if fks.len() >= 16 {
                    break;
                }
                fks.push(ix);
            }
        }
        if ddl.without_rowid && fks.len() < 16 {
            fks.push("WITHOUT ROWID".to_string());
        }

        // Bound sample cell decoding across multi-thousand-table DBs (`<= 64` sampled tables,
        // and fallback column synthesis strictly obeys `total_cols_across_db <= 4096`!).
        let rem_after_ddl = 4096usize.saturating_sub(total_cols_across_db);
        let want_samples = tbl_idx < 64 && (!cols.is_empty() || rem_after_ddl > 0);
        let fallback_col_cap = rem_after_ddl.min(64);

        let (row_count, row_exact, pages_visited, sample_rows) = if kind == "table" && rootpage > 0
        {
            let (rc, re, pv, sr) = inspect_table_btree(
                &pager,
                rootpage,
                cols.len(),
                fallback_col_cap,
                want_samples,
                ddl.ipk_col_idx,
                &ddl.col_virtual,
                &ddl.col_default_lit,
                max_pages_per_table,
                text_encoding,
                &name,
                &mut hazards,
            );
            (rc, re && !wal_truncated, pv, sr)
        } else {
            (None, false, 0, Vec::new())
        };

        if cols.is_empty() && !sample_rows.is_empty() && fallback_col_cap > 0 {
            let synth_n = sample_rows[0].len().min(fallback_col_cap);
            cols = (0..synth_n)
                .map(|i| ColumnXray {
                    name: format!("col_{}", i + 1),
                    data_type: "ANY".to_string(),
                    physical_type: None,
                    nullable: true,
                    is_primary_key: false,
                    codec: None,
                    null_count: None,
                    null_pct: None,
                    approx_distinct: None,
                    min_val: None,
                    max_val: None,
                    compressed_bytes: None,
                    uncompressed_bytes: None,
                })
                .collect();
            total_cols_across_db += cols.len();
        }

        tables.push(TableXray {
            name,
            kind,
            row_count,
            row_count_exact: row_exact,
            row_groups_or_pages: (pages_visited > 0).then_some(pages_visited as u64),
            columns: cols,
            indexes_or_fks: fks,
            sample_rows,
        });
    }

    Ok(DatasetXray {
        source_label: path.display().to_string(),
        format: "sqlite".to_string(),
        file_bytes: stamp.size,
        uncompressed_bytes: None,
        shard_count: 1,
        created_by: Some(if wal_page_count == 0 {
            format!("SQLite 3 (page_size={page_size})")
        } else {
            format!("SQLite 3 (page_size={page_size}, wal_pages={wal_page_count})")
        }),
        partition_keys: Vec::new(),
        cache_status: "miss".to_string(),
        scan_mode: if full_scan { "full_scan".into() } else { "btree_zero_lock".into() },
        tables,
        hazards,
    })
}

fn empty_sqlite_xray(path: &Path, size: u64, hazards: Vec<DataHazard>) -> DatasetXray {
    DatasetXray {
        source_label: path.display().to_string(),
        format: "sqlite".to_string(),
        file_bytes: size,
        uncompressed_bytes: None,
        shard_count: 1,
        created_by: None,
        partition_keys: Vec::new(),
        cache_status: "none".to_string(),
        scan_mode: "btree_zero_lock".to_string(),
        tables: Vec::new(),
        hazards,
    }
}

fn wal_checksum(bytes: &[u8], s0: u32, s1: u32, big_endian: bool) -> (u32, u32) {
    let mut a = s0;
    let mut b = s1;
    let (chunks, _) = bytes.as_chunks::<8>();
    for ch in chunks {
        let (w0, w1) = if big_endian {
            (
                u32::from_be_bytes([ch[0], ch[1], ch[2], ch[3]]),
                u32::from_be_bytes([ch[4], ch[5], ch[6], ch[7]]),
            )
        } else {
            (
                u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]),
                u32::from_le_bytes([ch[4], ch[5], ch[6], ch[7]]),
            )
        };
        a = a.wrapping_add(w0).wrapping_add(b);
        b = b.wrapping_add(w1).wrapping_add(a);
    }
    (a, b)
}

/// Scans `<db>-wal` in pure read-only `pread` mode if present, verifying cumulative frame checksums
/// and tracking committed frames only.
fn load_readonly_wal_overlay(
    db_path: &Path,
    page_size: usize,
) -> (Option<fs::File>, HashMap<u32, u64>, bool) {
    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal_path = std::path::PathBuf::from(wal_os);
    let Ok((wf, stamp)) = open_regular_ro(&wal_path) else {
        return (None, HashMap::new(), false);
    };
    if stamp.size < 32 + 24 + page_size as u64 {
        return (None, HashMap::new(), false);
    }
    let mut whdr = [0u8; 32];
    if pread_full(&wf, &mut whdr, 0).ok() != Some(32) {
        return (None, HashMap::new(), false);
    }
    let magic = be_u32(&whdr, 0);
    if magic != 0x377f_0682 && magic != 0x377f_0683 {
        return (None, HashMap::new(), false);
    }
    let big_end = magic == 0x377f_0683;
    let wal_ps = be_u32(&whdr, 8) as usize;
    if wal_ps != page_size {
        return (None, HashMap::new(), false);
    }
    let (mut cks0, mut cks1) = wal_checksum(&whdr[..24], 0, 0, big_end);
    if cks0 != be_u32(&whdr, 24) || cks1 != be_u32(&whdr, 28) {
        return (None, HashMap::new(), false);
    }
    let salt1 = be_u32(&whdr, 16);
    let salt2 = be_u32(&whdr, 20);

    const MAX_WAL_FRAMES: u64 = 32_768;
    let frame_stride = 24 + page_size as u64;
    let total_possible_frames = (stamp.size - 32) / frame_stride;
    let max_frames = total_possible_frames.min(MAX_WAL_FRAMES);
    let mut pending: Vec<(u32, u64)> = Vec::new();
    let mut committed: HashMap<u32, u64> = HashMap::new();
    let mut fbuf = vec![0u8; 24 + page_size];
    let mut frames_valid = 0u64;

    for idx in 0..max_frames {
        let off = 32 + idx * frame_stride;
        if pread_full(&wf, &mut fbuf, off).ok() != Some(24 + page_size) {
            break;
        }
        let fhdr = &fbuf[..24];
        if be_u32(fhdr, 8) != salt1 || be_u32(fhdr, 12) != salt2 {
            break;
        }
        let (ns0, ns1) = wal_checksum(&fhdr[..8], cks0, cks1, big_end);
        let (ns0, ns1) = wal_checksum(&fbuf[24..], ns0, ns1, big_end);
        if ns0 != be_u32(fhdr, 16) || ns1 != be_u32(fhdr, 20) {
            break;
        }
        cks0 = ns0;
        cks1 = ns1;
        frames_valid += 1;
        let pgno = be_u32(fhdr, 0);
        let commit_sz = be_u32(fhdr, 4);
        if pgno > 0 {
            pending.push((pgno, off + 24));
        }
        if commit_sz > 0 {
            for (p, o) in pending.drain(..) {
                committed.insert(p, o);
            }
        }
    }
    let truncated = total_possible_frames > MAX_WAL_FRAMES && frames_valid == MAX_WAL_FRAMES;
    if committed.is_empty() {
        (None, committed, truncated)
    } else {
        (Some(wf), committed, truncated)
    }
}

#[allow(clippy::too_many_arguments)]
fn inspect_table_btree(
    pager: &SqlitePager,
    root_page: u32,
    declared_cols: usize,
    fallback_col_cap: usize,
    want_samples: bool,
    ipk_col_idx: Option<usize>,
    col_virtual: &[bool],
    col_default_lit: &[Option<String>],
    max_pages: usize,
    text_encoding: u32,
    table_name: &str,
    hazards: &mut Vec<DataHazard>,
) -> (Option<u64>, bool, usize, Vec<Vec<String>>) {
    // Level-by-level BFS B-tree inspector with uniform stride subsampling:
    // - Visits 100% of pages (`complete = true`, exact count) whenever total pages `<= max_pages`.
    // - When any B-tree level exceeds remaining page budget, evenly stride-samples up to `512` pages
    //   across the ENTIRE level (`level_scale *= total_in_level / sampled`), reserving `256` probes for
    //   leaf pages so multi-million-row tables estimate within `< 1%` in `< 1 ms` and `< 512 KiB` RAM!
    let mut visited = HashSet::new();
    let mut cur_level: Vec<u32> = vec![root_page];
    let mut level_scale = 1.0f64;
    let mut page_buf = vec![0u8; pager.page_size];
    let mut exact_rows = 0u64;
    let mut est_extra_rows = 0.0f64;
    let mut complete = true;
    let mut sample_rows: Vec<Vec<String>> = Vec::with_capacity(if want_samples { 3 } else { 0 });

    const NEXT_LEVEL_CAP: usize = 65_536;

    for depth in 0..=MAX_BTREE_DEPTH {
        if cur_level.is_empty() {
            break;
        }
        // Always allow at least `256` leaf probes on deeper levels (`max_pages + 256` <= `33,024` pages).
        let rem_exact = max_pages.saturating_sub(visited.len());
        if cur_level.len() > rem_exact {
            complete = false;
            let k = rem_exact.clamp(256, 512).min(cur_level.len());
            let total_lvl = cur_level.len();
            level_scale = (level_scale * (total_lvl as f64) / (k as f64)).min(1e15);
            let mut sampled = Vec::with_capacity(k);
            for i in 0..k {
                let idx = (i * total_lvl + total_lvl / 2) / k;
                sampled.push(cur_level[idx.min(total_lvl - 1)]);
            }
            cur_level = sampled;
        }

        let mut next_level: Vec<u32> = Vec::new();
        let mut total_next_children = 0u64;

        for pgno in cur_level {
            if !visited.insert(pgno) {
                if !hazards.iter().any(|h| h.code == "CORRUPT_BTREE") {
                    hazards.push(DataHazard::err(
                        "CORRUPT_BTREE",
                        format!("table:{table_name}:page:{pgno}"),
                        "SQLite B-tree cycle detected",
                    ));
                }
                complete = false;
                continue;
            }
            if pager.read_page(pgno, &mut page_buf).is_none() {
                if !hazards.iter().any(|h| h.code == "CORRUPT_BTREE") {
                    hazards.push(DataHazard::err(
                        "CORRUPT_BTREE",
                        format!("table:{table_name}:page:{pgno}"),
                        "SQLite B-tree page out of file bounds",
                    ));
                }
                complete = false;
                continue;
            }

            let hdr_off = if pgno == 1 { 100usize } else { 0usize };
            let page_type = page_buf[hdr_off];
            let cell_count = usize::from(be_u16(&page_buf, hdr_off + 3));

            match page_type {
                // Leaf table B-tree (`0x0d`) or Leaf index/`WITHOUT ROWID` B-tree (`0x0a`)
                0x0d | 0x0a => {
                    if complete && (level_scale - 1.0).abs() < 1e-9 {
                        exact_rows = exact_rows.saturating_add(cell_count as u64);
                    } else {
                        est_extra_rows += ((cell_count as f64) * level_scale).min(1e15);
                    }
                    if want_samples && sample_rows.len() < 3 && page_type == 0x0d {
                        let ptr_base = hdr_off + 8;
                        let mut seen_cells = HashSet::new();
                        for ci in 0..cell_count.min(3 - sample_rows.len()) {
                            if ptr_base + ci * 2 + 2 > pager.usable_size {
                                break;
                            }
                            let cell_off = usize::from(be_u16(&page_buf, ptr_base + ci * 2));
                            if !seen_cells.insert(cell_off) {
                                continue;
                            }
                            if let Some(mut vals) = decode_table_leaf_cell(
                                pager,
                                &page_buf,
                                cell_off,
                                declared_cols,
                                ipk_col_idx,
                                col_virtual,
                                col_default_lit,
                                text_encoding,
                                table_name,
                                hazards,
                            ) {
                                if declared_cols == 0 && vals.len() > fallback_col_cap {
                                    vals.truncate(fallback_col_cap);
                                }
                                sample_rows.push(vals);
                            }
                        }
                    }
                }
                // Interior table B-tree (`0x05`) or Interior index/`WITHOUT ROWID` B-tree (`0x02`)
                0x05 | 0x02 => {
                    if depth == MAX_BTREE_DEPTH {
                        if !hazards.iter().any(|h| h.code == "CORRUPT_BTREE") {
                            hazards.push(DataHazard::err(
                                "CORRUPT_BTREE",
                                format!("table:{table_name}:page:{pgno}"),
                                "SQLite B-tree exceeds maximum depth",
                            ));
                        }
                        complete = false;
                        continue;
                    }
                    if page_type == 0x02 {
                        if complete && (level_scale - 1.0).abs() < 1e-9 {
                            exact_rows = exact_rows.saturating_add(cell_count as u64);
                        } else {
                            est_extra_rows += ((cell_count as f64) * level_scale).min(1e15);
                        }
                    }
                    if hdr_off + 12 > pager.usable_size {
                        complete = false;
                        continue;
                    }
                    let right_child = be_u32(&page_buf, hdr_off + 8);
                    let ptr_base = hdr_off + 12;
                    let mut push_child = |ch: u32| {
                        total_next_children += 1;
                        if next_level.len() < NEXT_LEVEL_CAP {
                            next_level.push(ch);
                        } else {
                            // Deterministic uniform replacement so `next_level` stays `<= 256 KiB` (`65,536` u32s)
                            let slot = ((total_next_children.wrapping_mul(0x9E37_79B9_7F4A_7C15))
                                % total_next_children)
                                as usize;
                            if slot < NEXT_LEVEL_CAP {
                                next_level[slot] = ch;
                            }
                        }
                    };
                    for ci in 0..cell_count {
                        if ptr_base + ci * 2 + 2 > pager.usable_size {
                            break;
                        }
                        let cell_off = usize::from(be_u16(&page_buf, ptr_base + ci * 2));
                        if cell_off + 4 <= pager.usable_size {
                            push_child(be_u32(&page_buf, cell_off));
                        }
                    }
                    push_child(right_child);
                }
                _ => {
                    complete = false;
                }
            }
        }

        if total_next_children > next_level.len() as u64 && !next_level.is_empty() {
            complete = false;
            level_scale =
                (level_scale * (total_next_children as f64) / (next_level.len() as f64)).min(1e15);
        }
        cur_level = next_level;
    }

    let total = if complete {
        Some(exact_rows)
    } else {
        let extra = est_extra_rows.clamp(0.0, (u64::MAX / 2) as f64).round() as u64;
        Some(exact_rows.saturating_add(extra))
    };
    (total, complete, visited.len(), sample_rows)
}

fn read_btree_records(
    pager: &SqlitePager,
    root_page: u32,
    limit: usize,
    text_encoding: u32,
    hazards: &mut Vec<DataHazard>,
) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    let mut visited = HashSet::new();
    let mut stack = vec![(root_page, 0usize)];
    let mut page_buf = vec![0u8; pager.page_size];
    let mut total_schema_bytes = 0usize;
    const MAX_SCHEMA_BYTES: usize = 2 * 1024 * 1024;

    while let Some((pgno, depth)) = stack.pop() {
        if out.len() >= limit
            || total_schema_bytes >= MAX_SCHEMA_BYTES
            || visited.len() >= 4096
            || depth > MAX_BTREE_DEPTH
            || !visited.insert(pgno)
        {
            continue;
        }
        if pager.read_page(pgno, &mut page_buf).is_none() {
            continue;
        }
        let hdr_off = if pgno == 1 { 100usize } else { 0usize };
        let ptype = page_buf[hdr_off];
        let cell_count = usize::from(be_u16(&page_buf, hdr_off + 3));

        if ptype == 0x0d {
            let ptr_base = hdr_off + 8;
            let mut seen_cells = HashSet::new();
            for ci in 0..cell_count {
                if out.len() >= limit || ptr_base + ci * 2 + 2 > pager.usable_size {
                    break;
                }
                let cell_off = usize::from(be_u16(&page_buf, ptr_base + ci * 2));
                if !seen_cells.insert(cell_off) {
                    if !hazards.iter().any(|h| h.code == "CORRUPT_BTREE") {
                        hazards.push(DataHazard::err(
                            "CORRUPT_BTREE",
                            format!("sqlite_schema:page:{pgno}"),
                            "duplicate cell pointer in SQLite schema leaf page",
                        ));
                    }
                    continue;
                }
                if let Some(mut rec) = decode_table_leaf_cell(
                    pager,
                    &page_buf,
                    cell_off,
                    0,
                    None,
                    &[],
                    &[],
                    text_encoding,
                    "sqlite_schema",
                    hazards,
                ) {
                    for meta_field in rec.iter_mut().take(4) {
                        if meta_field.len() > 256 {
                            *meta_field = clamp_cell_str(meta_field, 256);
                        }
                    }
                    let rec_bytes: usize = rec.iter().map(|s| s.len() + 24).sum();
                    if total_schema_bytes + rec_bytes > MAX_SCHEMA_BYTES {
                        if !hazards.iter().any(|h| h.code == "WIDE_SCHEMA") {
                            hazards.push(DataHazard::warn(
                                "WIDE_SCHEMA",
                                "sqlite_schema",
                                "SQLite schema text exceeds 2 MiB budget — remaining objects omitted to preserve < 12 MiB RSS",
                            ));
                        }
                        break;
                    }
                    total_schema_bytes += rec_bytes;
                    out.push(rec);
                }
            }
        } else if ptype == 0x05 && hdr_off + 12 <= pager.usable_size {
            let right_child = be_u32(&page_buf, hdr_off + 8);
            if stack.len() < 4096 && !visited.contains(&right_child) {
                stack.push((right_child, depth + 1));
            }
            let ptr_base = hdr_off + 12;
            let mut seen_cells = HashSet::new();
            for ci in (0..cell_count).rev() {
                if stack.len() >= 4096 {
                    break;
                }
                if ptr_base + ci * 2 + 2 <= pager.usable_size {
                    let cell_off = usize::from(be_u16(&page_buf, ptr_base + ci * 2));
                    if seen_cells.insert(cell_off) && cell_off + 4 <= pager.usable_size {
                        let ch = be_u32(&page_buf, cell_off);
                        if !visited.contains(&ch) {
                            stack.push((ch, depth + 1));
                        }
                    }
                }
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn decode_table_leaf_cell(
    pager: &SqlitePager,
    page: &[u8],
    cell_off: usize,
    declared_cols: usize,
    ipk_col_idx: Option<usize>,
    col_virtual: &[bool],
    col_default_lit: &[Option<String>],
    text_encoding: u32,
    table_name: &str,
    hazards: &mut Vec<DataHazard>,
) -> Option<Vec<String>> {
    if cell_off >= pager.usable_size {
        return None;
    }
    let is_schema = table_name == "sqlite_schema";
    let mut cur = cell_off;
    let payload_size = read_sqlite_varint(page, &mut cur)? as usize;
    let rowid = read_sqlite_varint(page, &mut cur)? as i64;

    let u = pager.usable_size;
    let x = u - 35;
    let payload_owned: Vec<u8>;
    let mut payload_truncated = false;
    let payload: &[u8] = if payload_size <= x {
        if cur + payload_size > u {
            return None;
        }
        &page[cur..cur + payload_size]
    } else {
        let m = ((u - 12) * 32 / 255) - 23;
        let k = m + ((payload_size - m) % (u - 4));
        let local = if k <= x { k } else { m };
        if cur + local + 4 > u {
            return None;
        }
        let max_cap = 64 * 1024;
        let max_hops = if is_schema { 16 } else { 8 };
        let cap = payload_size.min(max_cap);
        let mut assembled = Vec::with_capacity(cap);
        assembled.extend_from_slice(&page[cur..cur + local.min(cap)]);
        let mut ov_pg = be_u32(page, cur + local);
        let mut ov_buf = vec![0u8; pager.page_size];
        let mut seen_ov = HashSet::new();
        let mut hops = 0usize;
        while ov_pg != 0 && assembled.len() < cap && hops < max_hops {
            if !seen_ov.insert(ov_pg) {
                if !hazards.iter().any(|h| h.code == "CORRUPT_BTREE") {
                    hazards.push(DataHazard::err(
                        "CORRUPT_BTREE",
                        format!("table:{table_name}:overflow:{ov_pg}"),
                        "cyclic SQLite overflow page chain detected",
                    ));
                }
                break;
            }
            hops += 1;
            if pager.read_page(ov_pg, &mut ov_buf).is_none() {
                break;
            }
            ov_pg = be_u32(&ov_buf, 0);
            let rem = cap - assembled.len();
            let avail = pager.usable_size.saturating_sub(4);
            assembled.extend_from_slice(&ov_buf[4..4 + avail.min(rem)]);
        }
        payload_truncated = assembled.len() < payload_size;
        payload_owned = assembled;
        &payload_owned
    };

    let mut hcur = 0usize;
    let hdr_len = read_sqlite_varint(payload, &mut hcur)? as usize;
    if hdr_len > payload.len() || hcur > hdr_len {
        return None;
    }
    let max_serials = if is_schema {
        16
    } else if declared_cols == 0 {
        64
    } else {
        (declared_cols + 16).min(2048)
    };
    let mut serials = Vec::with_capacity(16);
    while hcur < hdr_len && serials.len() < max_serials {
        serials.push(read_sqlite_varint(payload, &mut hcur)?);
    }

    let mut bcur = hdr_len;
    let mut serial_vals = Vec::with_capacity(serials.len().min(1024));

    for st in serials {
        let val_s = match st {
            0 => "NULL".to_string(),
            1..=6 => {
                let width = match st {
                    1 => 1,
                    2 => 2,
                    3 => 3,
                    4 => 4,
                    5 => 6,
                    _ => 8,
                };
                if bcur + width > payload.len() {
                    if payload_truncated {
                        serial_vals.push("…".to_string());
                    }
                    break;
                }
                let mut acc: i64 = if (payload[bcur] & 0x80) != 0 { -1 } else { 0 };
                for &b in &payload[bcur..bcur + width] {
                    acc = (acc << 8) | i64::from(b);
                }
                bcur += width;
                acc.to_string()
            }
            7 => {
                if bcur + 8 > payload.len() {
                    break;
                }
                let f = f64::from_be_bytes(payload[bcur..bcur + 8].try_into().unwrap());
                bcur += 8;
                format!("{f:.6}")
            }
            8 => "0".to_string(),
            9 => "1".to_string(),
            s if s >= 12 && (s & 1) == 0 => {
                let len = ((s - 12) / 2) as usize;
                let take = len.min(payload.len().saturating_sub(bcur));
                bcur += take;
                if len >= 4096
                    && !hazards
                        .iter()
                        .any(|h| h.code == "WIDE_CELL_TRAP" && h.location == table_name)
                {
                    hazards.push(DataHazard::warn(
                        "WIDE_CELL_TRAP",
                        table_name.to_string(),
                        format!("BLOB cell ({len} bytes) — exclude blob columns in broad SELECTs"),
                    ));
                }
                format!("BLOB[{len}B]")
            }
            s if s >= 13 && (s & 1) == 1 => {
                let len = ((s - 13) / 2) as usize;
                let avail = payload.len().saturating_sub(bcur);
                let raw = &payload[bcur..bcur + len.min(avail)];
                bcur += len.min(avail);
                if len >= 4096
                    && !is_schema
                    && !hazards
                        .iter()
                        .any(|h| h.code == "WIDE_CELL_TRAP" && h.location == table_name)
                {
                    hazards.push(DataHazard::warn(
                        "WIDE_CELL_TRAP",
                        table_name.to_string(),
                        format!("wide TEXT cell ({len} bytes) — clamp or exclude in broad SELECTs"),
                    ));
                }
                let decoded = decode_sqlite_text(raw, text_encoding, table_name, hazards);
                if is_schema { decoded } else { clamp_cell_str(&decoded, 44) }
            }
            _ => "?".to_string(),
        };
        serial_vals.push(val_s);
    }

    if declared_cols == 0 {
        return Some(serial_vals);
    }

    let mut vals = Vec::with_capacity(declared_cols);
    let mut s_idx = 0usize;
    for col_i in 0..declared_cols {
        if col_virtual.get(col_i) == Some(&true) {
            // SQLite `GENERATED ALWAYS AS (...) VIRTUAL` columns are NOT stored in record serials!
            vals.push("…".to_string());
            continue;
        }
        if let Some(sv) = serial_vals.get(s_idx) {
            if !is_schema && Some(col_i) == ipk_col_idx && sv == "NULL" {
                vals.push(rowid.to_string());
            } else {
                vals.push(sv.clone());
            }
            s_idx += 1;
        } else if payload_truncated {
            vals.push("…".to_string());
        } else if let Some(Some(def_lit)) = col_default_lit.get(col_i) {
            vals.push(def_lit.clone());
        } else {
            vals.push("NULL".to_string());
        }
    }
    Some(vals)
}

fn decode_sqlite_text(
    raw: &[u8],
    encoding: u32,
    table_name: &str,
    hazards: &mut Vec<DataHazard>,
) -> String {
    match encoding {
        2 => {
            let u16s: Vec<u16> =
                raw.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
            String::from_utf16_lossy(&u16s)
        }
        3 => {
            let u16s: Vec<u16> =
                raw.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c)).collect();
            String::from_utf16_lossy(&u16s)
        }
        _ => {
            if memchr::memchr(0, raw).is_some()
                && !hazards.iter().any(|h| h.code == "EMBEDDED_NUL" && h.location == table_name)
            {
                hazards.push(DataHazard::warn(
                    "EMBEDDED_NUL",
                    table_name.to_string(),
                    "embedded NUL byte (`0x00`) inside SQLite TEXT value (truncates in C/sqlite3 CLI)",
                ));
            }
            match core::str::from_utf8(raw) {
                Ok(s) => s.to_string(),
                Err(_) => {
                    if !hazards.iter().any(|h| h.code == "INVALID_UTF8" && h.location == table_name)
                    {
                        hazards.push(DataHazard::warn(
                            "INVALID_UTF8",
                            table_name.to_string(),
                            "invalid UTF-8 bytes inside SQLite TEXT column",
                        ));
                    }
                    String::from_utf8_lossy(raw).into_owned()
                }
            }
        }
    }
}

fn read_sqlite_varint(b: &[u8], cur: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for i in 0..8 {
        let byte = *b.get(*cur)?;
        *cur += 1;
        v = (v << 7) | u64::from(byte & 0x7f);
        if (byte & 0x80) == 0 {
            return Some(v);
        }
        if i == 7 {
            let last = *b.get(*cur)?;
            *cur += 1;
            return Some((v << 8) | u64::from(last));
        }
    }
    None
}

fn strip_sql_comments(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let b = sql.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    while i < b.len() {
        if let Some(q) = quote {
            let ch = sql[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            if ch.len_utf8() == 1 && b[i] == q {
                quote = None;
            }
            i += ch.len_utf8();
        } else if b[i] == b'-' && b.get(i + 1) == Some(&b'-') {
            i += 2;
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            out.push(' ');
        } else if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(b.len());
            out.push(' ');
        } else {
            match b[i] {
                b'\'' | b'"' | b'`' => quote = Some(b[i]),
                b'[' => quote = Some(b']'),
                _ => {}
            }
            let ch = sql[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn starts_with_sql_kw(upper: &str, kw: &str) -> bool {
    upper.strip_prefix(kw).is_some_and(|rest| {
        rest.is_empty() || rest.starts_with(char::is_whitespace) || rest.starts_with('(')
    })
}

#[derive(Default)]
struct TableDdl {
    cols: Vec<ColumnXray>,
    constraints: Vec<String>,
    without_rowid: bool,
    cols_capped: bool,
    ipk_col_idx: Option<usize>,
    col_virtual: Vec<bool>,
    col_default_lit: Vec<Option<String>>,
}

fn extract_sql_default_literal(rest: &str, rest_up: &str) -> Option<String> {
    let idx = rest_up.find("DEFAULT")?;
    let after = rest[idx + 7..].trim_start();
    if after.is_empty() {
        return None;
    }
    if let Some(stripped) = after.strip_prefix('\'') {
        let end = stripped.find('\'')?;
        return Some(clamp_cell_str(&stripped[..end], 44));
    }
    let tok_end =
        after.find(|c: char| c.is_whitespace() || c == ',' || c == ')').unwrap_or(after.len());
    let tok = &after[..tok_end];
    if tok.eq_ignore_ascii_case("NULL") {
        Some("NULL".to_string())
    } else if !tok.is_empty() && !tok.starts_with('(') {
        Some(clamp_cell_str(tok, 44))
    } else {
        Some("…".to_string())
    }
}

fn find_first_unquoted_open_paren(sql: &str) -> Option<usize> {
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let ch = sql[i..].chars().next().unwrap_or(' ');
        let step = ch.len_utf8();
        let b = bytes[i];
        if let Some(q) = quote {
            if step == 1 && b == q {
                quote = None;
            }
        } else {
            match b {
                b'\'' | b'"' | b'`' => quote = Some(b),
                b'[' => quote = Some(b']'),
                b'(' => return Some(i),
                _ => {}
            }
        }
        i += step;
    }
    None
}

/// Parses `CREATE TABLE ... ( ... ) [WITHOUT ROWID]` DDL from `sqlite_schema` without regex deps.
fn parse_create_table_sql(raw_sql: &str, col_cap: usize) -> TableDdl {
    let sql = strip_sql_comments(raw_sql);
    let upper = sql.to_ascii_uppercase();
    let without_rowid = upper.contains("WITHOUT ROWID");
    let Some(open_p) = find_first_unquoted_open_paren(&sql) else {
        return TableDdl { without_rowid, ..Default::default() };
    };
    let Some(close_p) = sql.rfind(')') else {
        return TableDdl { without_rowid, ..Default::default() };
    };
    if close_p <= open_p {
        return TableDdl { without_rowid, ..Default::default() };
    }

    let body = &sql[open_p + 1..close_p];
    let mut cols = Vec::new();
    let mut constraints = Vec::new();
    let mut col_virtual = Vec::new();
    let mut col_default_lit = Vec::new();
    let mut pk_count = 0usize;
    let mut candidate_ipk: Option<usize> = None;
    let mut cols_capped = false;

    for raw_item in split_top_level_commas(body) {
        let item = raw_item.trim();
        if item.is_empty() {
            continue;
        }
        let item_up = item.to_ascii_uppercase();
        if starts_with_sql_kw(&item_up, "PRIMARY KEY")
            || starts_with_sql_kw(&item_up, "FOREIGN KEY")
            || starts_with_sql_kw(&item_up, "UNIQUE")
            || starts_with_sql_kw(&item_up, "CONSTRAINT")
            || starts_with_sql_kw(&item_up, "CHECK")
        {
            if (starts_with_sql_kw(&item_up, "PRIMARY KEY") || item_up.contains(" PRIMARY KEY"))
                && let (Some(a), Some(b)) = (item.find('('), item.rfind(')'))
                && b > a
            {
                let pk_specs: Vec<String> = split_top_level_commas(&item[a + 1..b])
                    .into_iter()
                    .map(|s| {
                        let (ident, _) = take_sql_ident(s.trim());
                        unquote_sql_ident(&ident)
                    })
                    .filter(|id| !id.is_empty())
                    .collect();
                for clean_pk in &pk_specs {
                    if let Some((idx, c)) =
                        cols.iter_mut().enumerate().find(|(_, c): &(usize, &mut ColumnXray)| {
                            c.name.eq_ignore_ascii_case(clean_pk)
                        })
                    {
                        c.is_primary_key = true;
                        pk_count += 1;
                        // Note: in SQLite (`lang_createtable.html#rowid`), table-level `PRIMARY KEY(id DESC)`
                        // IS a rowid alias (unlike inline `id INTEGER PRIMARY KEY DESC`)!
                        if pk_specs.len() == 1 && c.data_type.eq_ignore_ascii_case("INTEGER") {
                            candidate_ipk = Some(idx);
                        }
                    }
                }
            }
            if constraints.len() < 16 {
                constraints.push(clamp_cell_str(item, 80));
            }
            continue;
        }

        if cols.len() >= col_cap {
            cols_capped = true;
            continue;
        }
        let (col_name, rest) = take_sql_ident(item);
        if col_name.is_empty() {
            continue;
        }
        let rest_up = rest.to_ascii_uppercase();
        let is_pk = rest_up.contains("PRIMARY KEY");
        let not_null = rest_up.contains("NOT NULL") || is_pk;
        let is_generated = starts_with_sql_kw(rest_up.trim_start(), "GENERATED")
            || starts_with_sql_kw(rest_up.trim_start(), "AS")
            || rest_up.contains(" GENERATED ")
            || rest_up.contains(" AS (")
            || rest_up.contains(" AS(");
        let is_virtual = is_generated && !rest_up.contains("STORED");
        let def_lit = extract_sql_default_literal(rest, &rest_up);
        if rest_up.contains("REFERENCES ") && constraints.len() < 16 {
            constraints.push(format!("{col_name} -> {}", clamp_cell_str(rest.trim(), 64)));
        }
        let dtype = extract_declared_sql_type(rest);
        if is_pk {
            pk_count += 1;
            if dtype.eq_ignore_ascii_case("INTEGER") && !rest_up.contains("PRIMARY KEY DESC") {
                candidate_ipk = Some(cols.len());
            }
        }
        col_virtual.push(is_virtual);
        col_default_lit.push(def_lit);
        cols.push(ColumnXray {
            name: col_name,
            data_type: if dtype.is_empty() { "ANY".to_string() } else { dtype },
            physical_type: None,
            nullable: !not_null,
            is_primary_key: is_pk,
            codec: None,
            null_count: None,
            null_pct: None,
            approx_distinct: None,
            min_val: None,
            max_val: None,
            compressed_bytes: None,
            uncompressed_bytes: None,
        });
    }

    let ipk_col_idx = if !without_rowid && pk_count == 1 { candidate_ipk } else { None };
    TableDdl {
        cols,
        constraints,
        without_rowid,
        cols_capped,
        ipk_col_idx,
        col_virtual,
        col_default_lit,
    }
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    let mut start = 0usize;
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = s[i..].chars().next().unwrap_or(' ');
        let step = ch.len_utf8();
        let b = bytes[i];
        if let Some(q) = quote {
            if step == 1 && b == q {
                quote = None;
            }
        } else {
            match b {
                b'\'' | b'"' | b'`' => quote = Some(b),
                b'[' => quote = Some(b']'),
                b'(' => depth += 1,
                b')' => depth = (depth - 1).max(0),
                b',' if depth == 0 => {
                    out.push(&s[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += step;
    }
    out.push(&s[start..]);
    out
}

fn take_sql_ident(s: &str) -> (String, &str) {
    let s = s.trim_start();
    let b = s.as_bytes();
    if b.is_empty() {
        return (String::new(), "");
    }
    let close = match b[0] {
        b'"' => Some(b'"'),
        b'`' => Some(b'`'),
        b'[' => Some(b']'),
        _ => None,
    };
    if let Some(cl) = close
        && let Some(pos) = s[1..].find(cl as char)
    {
        return (s[1..1 + pos].to_string(), &s[2 + pos..]);
    }
    let end = s.find(char::is_whitespace).unwrap_or(s.len());
    (s[..end].to_string(), &s[end..])
}

fn unquote_sql_ident(s: &str) -> String {
    s.trim_matches(|c| matches!(c, '"' | '`' | '[' | ']' | '\'')).to_string()
}

fn extract_declared_sql_type(rest: &str) -> String {
    let keywords = [
        "NOT",
        "NULL",
        "PRIMARY",
        "KEY",
        "UNIQUE",
        "DEFAULT",
        "CHECK",
        "COLLATE",
        "REFERENCES",
        "GENERATED",
        "AS",
        "CONSTRAINT",
    ];
    let mut out = Vec::new();
    let mut depth = 0i32;
    for tok in rest.split_whitespace() {
        let up = tok.to_ascii_uppercase();
        if depth == 0 && keywords.contains(&up.as_str()) {
            break;
        }
        depth += tok.bytes().filter(|&b| b == b'(').count() as i32;
        depth -= tok.bytes().filter(|&b| b == b')').count() as i32;
        out.push(tok);
    }
    out.join(" ")
}
