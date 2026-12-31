//! Pure-Rust zero-lock `pread` SQLite 3 B-tree + read-only `-wal` overlay X-ray.
//!
//! Never acquires `fcntl` file locks, never touches `-shm`, and never mutates WAL state.
//! Traverses `sqlite_schema` (Page 1) + table B-tree pages with strict cycle/depth bounds.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs, io,
    path::{Path, PathBuf},
};

use crate::{
    hazards::DataHazard,
    sketch::{ColumnXray, DatasetXray, TableXray},
    sys::{
        FileStamp, be_u16, be_u32, clamp_cell_str, format_clean_f64, is_symlink_or_reparse,
        open_regular_ro, open_regular_ro_nofollow, pread_full,
    },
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
    commit_pages: Option<u32>,
}

impl SqlitePager {
    fn read_page(&self, page_no: u32, buf: &mut [u8]) -> Option<()> {
        if page_no == 0
            || buf.len() < self.page_size
            || self.commit_pages.is_some_and(|csz| page_no > csz)
        {
            return None;
        }
        if let (Some(wf), Some(&wal_off)) = (&self.wal_file, self.wal_map.get(&page_no))
            && pread_full(wf, &mut buf[..self.page_size], wal_off).ok()? == self.page_size
        {
            return Some(());
        }
        let off = (u64::from(page_no) - 1).checked_mul(self.page_size as u64)?;
        (off < self.db_size
            && pread_full(&self.db_file, &mut buf[..self.page_size], off).ok()? == self.page_size)
            .then_some(())
    }
}

fn push_hz_once(
    hazards: &mut Vec<DataHazard>,
    err: bool,
    code: &'static str,
    loc: impl Into<String>,
    msg: impl Into<String>,
) {
    let loc = loc.into();
    let dup = if err {
        hazards.iter().any(|h| h.code == code)
    } else {
        hazards.iter().any(|h| h.code == code && h.location == loc)
    };
    if !dup {
        hazards.push(if err {
            DataHazard::err(code, loc, msg)
        } else {
            DataHazard::warn(code, loc, msg)
        });
    }
}

fn push_corrupt(hazards: &mut Vec<DataHazard>, loc: impl Into<String>, msg: &'static str) {
    push_hz_once(hazards, true, "CORRUPT_BTREE", loc, msg);
}

fn push_warn_once(
    hazards: &mut Vec<DataHazard>,
    code: &'static str,
    loc: impl Into<String>,
    msg: impl Into<String>,
) {
    push_hz_once(hazards, false, code, loc, msg);
}

pub fn xray_sqlite_file(path: &Path, full_scan: bool) -> io::Result<DatasetXray> {
    let (db_file, stamp) = open_regular_ro(path)?;
    xray_sqlite_opened(path, db_file, &stamp, &[], full_scan)
}

pub fn xray_sqlite_opened(
    path: &Path,
    db_file: fs::File,
    stamp: &FileStamp,
    head: &[u8],
    full_scan: bool,
) -> io::Result<DatasetXray> {
    let hdr_err = |code, loc, msg: String| {
        let hz = vec![DataHazard::err(code, loc, msg)];
        Ok(DatasetXray::empty(path, "sqlite", stamp.size, "btree_zero_lock", hz))
    };
    if stamp.size < 100 {
        let msg =
            format!("SQLite file is only {} bytes (minimum 100-byte header required)", stamp.size);
        return hdr_err("TRUNCATED_TRAILER", "header", msg);
    }
    let mut hdr = [0u8; 100];
    if head.len() >= 100 {
        hdr.copy_from_slice(&head[..100]);
    } else {
        let _ = pread_full(&db_file, &mut hdr, 0)?;
    }
    if &hdr[0..16] != b"SQLite format 3\0" {
        return hdr_err("CORRUPT_HEADER", "offset:0", "invalid SQLite 3 magic header".into());
    }
    let raw_ps = be_u16(&hdr, 16);
    let page_size: usize = if raw_ps == 1 { 65_536 } else { usize::from(raw_ps) };
    if !page_size.is_power_of_two() || !(512..=65_536).contains(&page_size) {
        return hdr_err(
            "CORRUPT_HEADER",
            "page_size",
            format!("invalid SQLite page_size={page_size}"),
        );
    }
    let reserved = usize::from(hdr[20]);
    if reserved >= page_size || page_size - reserved < 480 {
        return hdr_err("CORRUPT_HEADER", "reserved_space", "invalid page reserved bytes".into());
    }
    let mut usable_size = page_size - reserved;
    let (mut declared_pages, mut text_encoding) = (u64::from(be_u32(&hdr, 28)), be_u32(&hdr, 56));

    let mut hazards = Vec::new();
    let hot_journal = has_hot_rollback_journal(path);
    if hot_journal {
        hazards.push(DataHazard::warn("HOT_ROLLBACK_JOURNAL", "journal", "active SQLite rollback journal (`-journal`) detected — uncommitted or crashed transaction in progress"));
    }
    let (wal_file, wal_map, wal_truncated, commit_pages) =
        load_readonly_wal_overlay(path, page_size);
    if let (Some(wf), Some(&p1_off)) = (&wal_file, wal_map.get(&1)) {
        let mut wh1 = [0u8; 100];
        if pread_full(wf, &mut wh1, p1_off).ok() == Some(100) && &wh1[0..16] == b"SQLite format 3\0"
        {
            let w_res = usize::from(wh1[20]);
            if w_res < page_size && page_size - w_res >= 480 {
                usable_size = page_size - w_res;
            }
            declared_pages = u64::from(be_u32(&wh1, 28));
            text_encoding = be_u32(&wh1, 56);
        }
    }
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
        let exp = declared_pages * (page_size as u64);
        let msg = format!(
            "header declares {declared_pages} pages ({exp} bytes) but file is {} bytes",
            stamp.size
        );
        hazards.push(DataHazard::warn("TRUNCATED_TRAILER", "db_size_in_pages", msg));
    }

    let pager = SqlitePager {
        db_file,
        db_size: stamp.size,
        page_size,
        usable_size,
        wal_file,
        wal_map,
        commit_pages,
    };
    let schema_q = BtreeQuery {
        declared_cols: 0,
        fallback_col_cap: 64,
        sample_cap: 4096,
        ipk_col_idx: None,
        ddl_to_phys: &[],
        col_default_lit: &[],
        max_pages: 4096,
        text_encoding,
        table_name: "sqlite_schema",
    };
    let (_, _, _, schema_rows) = schema_q.inspect(&pager, 1, &mut hazards);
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
        if rec.len() < 5 || rec[1].starts_with("sqlite_") {
            continue;
        }
        let (kind, name, tbl_name, sql) =
            (&rec[0], clamp_cell_str(&rec[1], 256), clamp_cell_str(&rec[2], 256), rec[4].clone());
        let rootpage = rec[3].parse::<u32>().unwrap_or(0);
        match kind.as_str() {
            "table" | "view" => tables_raw.push((kind.clone(), name, rootpage, sql)),
            "index" => {
                let entry = indexes_by_tbl.entry(tbl_name).or_default();
                if entry.len() < 16 {
                    entry.push(if sql.is_empty() {
                        format!("INDEX {name}")
                    } else {
                        clamp_cell_str(&sql, 80)
                    });
                }
            }
            _ => {}
        }
    }

    let mut tables = Vec::with_capacity(tables_raw.len());
    let max_pages_per_table = if full_scan { 32_768 } else { MAX_EXACT_COUNT_PAGES };
    let mut rem_db_pages: usize = if full_scan { 65_536 } else { 4_096 };
    let (mut total_cols_across_db, mut emitted_col_cap_hazard) = (0usize, false);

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
        let (mut cols, mut fks) = (ddl.cols, ddl.constraints);
        total_cols_across_db += cols.len();
        if let Some(ixs) = indexes_by_tbl.remove(&name) {
            fks.extend(ixs.into_iter().take(16usize.saturating_sub(fks.len())));
        }
        if ddl.without_rowid && fks.len() < 16 {
            fks.push("WITHOUT ROWID".into());
        }
        if ddl.strict && fks.len() < 16 {
            fks.push("STRICT".into());
        }
        let rem_after_ddl = 4096usize.saturating_sub(total_cols_across_db);
        let sample_cap = if tbl_idx < 64 && (!cols.is_empty() || rem_after_ddl > 0) {
            crate::sketch::current_sample_cap()
        } else {
            0
        };
        let fallback_col_cap = rem_after_ddl.min(64);
        let (row_count, row_exact, pages_visited, sample_rows) =
            if kind == "table" && rootpage > 0 && rem_db_pages > 0 {
                let (rc, re, pv, sr) = BtreeQuery {
                    declared_cols: cols.len(),
                    fallback_col_cap,
                    sample_cap,
                    ipk_col_idx: ddl.ipk_col_idx,
                    ddl_to_phys: &ddl.ddl_to_phys,
                    col_default_lit: &ddl.col_default_lit,
                    max_pages: max_pages_per_table.min(rem_db_pages),
                    text_encoding,
                    table_name: &name,
                }
                .inspect(&pager, rootpage, &mut hazards);
                rem_db_pages = rem_db_pages.saturating_sub(pv);
                (rc, re && !wal_truncated && !hot_journal, pv, sr)
            } else {
                (None, false, 0, Vec::new())
            };
        if cols.is_empty() && !sample_rows.is_empty() && fallback_col_cap > 0 {
            cols = (1..=sample_rows[0].len().min(fallback_col_cap))
                .map(|n| ColumnXray {
                    name: format!("col_{n}"),
                    data_type: "ANY".into(),
                    nullable: true,
                    ..Default::default()
                })
                .collect();
            total_cols_across_db += cols.len();
        }
        let pages = (pages_visited > 0).then_some(pages_visited as u64);
        tables.push(TableXray {
            name,
            kind,
            row_count,
            row_count_exact: row_exact,
            row_groups_or_pages: pages,
            columns: cols,
            indexes_or_fks: fks,
            sample_rows,
        });
    }

    Ok(DatasetXray {
        source_label: path.display().to_string(),
        format: "sqlite".to_string(),
        file_bytes: stamp.size,
        shard_count: 1,
        created_by: Some(if wal_page_count == 0 {
            format!("SQLite 3 (page_size={page_size})")
        } else {
            format!("SQLite 3 (page_size={page_size}, wal_pages={wal_page_count})")
        }),
        cache_status: "bypassed".to_string(),
        scan_mode: if full_scan { "full_scan".into() } else { "btree_zero_lock".into() },
        tables,
        hazards,
        ..Default::default()
    })
}

fn wal_checksum(bytes: &[u8], s0: u32, s1: u32, big_endian: bool) -> (u32, u32) {
    let (mut a, mut b) = (s0, s1);
    for ch in bytes.as_chunks::<8>().0 {
        let (w0, w1) = if big_endian {
            (be_u32(ch, 0), be_u32(ch, 4))
        } else {
            (crate::sys::le_u32(ch, 0), crate::sys::le_u32(ch, 4))
        };
        a = a.wrapping_add(w0).wrapping_add(b);
        b = b.wrapping_add(w1).wrapping_add(a);
    }
    (a, b)
}

fn with_sqlite_sidecar<T>(
    db_path: &Path,
    suffix: &str,
    mut f: impl FnMut(PathBuf) -> Option<T>,
) -> Option<T> {
    let sidecar = |p: &Path| {
        let mut os = p.as_os_str().to_os_string();
        os.push(suffix);
        PathBuf::from(os)
    };
    if let Some(v) = f(sidecar(db_path)) {
        return Some(v);
    }
    fs::symlink_metadata(db_path)
        .is_ok_and(|m| is_symlink_or_reparse(&m))
        .then(|| fs::canonicalize(db_path).ok())
        .flatten()
        .and_then(|c| f(sidecar(&c)))
}

fn has_hot_rollback_journal(db_path: &Path) -> bool {
    const JOURNAL_MAGIC: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];
    with_sqlite_sidecar(db_path, "-journal", |jp| {
        let (jf, meta) = open_regular_ro_nofollow(&jp)?;
        if meta.len() < 8 {
            return Some(false);
        }
        let mut hdr = [0u8; 12];
        let got = pread_full(&jf, &mut hdr, 0).ok()?;
        if got < 8 || hdr[..8] != JOURNAL_MAGIC {
            return Some(false);
        }
        Some(got < 12 || be_u32(&hdr, 8) != 0)
    })
    .unwrap_or(false)
}

/// Scans `<db>-wal` (or `<canonical_db>-wal` when `<db>` is a symlink) in pure read-only `pread` mode
/// using `256 KiB` multi-frame buffered reads.
fn load_readonly_wal_overlay(
    db_path: &Path,
    page_size: usize,
) -> (Option<fs::File>, HashMap<u32, u64>, bool, Option<u32>) {
    let Some((wf, stamp)) = with_sqlite_sidecar(db_path, "-wal", |wp| open_regular_ro(&wp).ok())
    else {
        return (None, HashMap::new(), false, None);
    };
    let mut whdr = [0u8; 32];
    if stamp.size < 56 + page_size as u64 || pread_full(&wf, &mut whdr, 0).ok() != Some(32) {
        return (None, HashMap::new(), false, None);
    }
    let magic = be_u32(&whdr, 0);
    if (magic != 0x377f_0682 && magic != 0x377f_0683) || be_u32(&whdr, 8) as usize != page_size {
        return (None, HashMap::new(), false, None);
    }
    let big_end = magic == 0x377f_0683;
    let (mut cks0, mut cks1) = wal_checksum(&whdr[..24], 0, 0, big_end);
    if cks0 != be_u32(&whdr, 24) || cks1 != be_u32(&whdr, 28) {
        return (None, HashMap::new(), false, None);
    }
    let (salt1, salt2) = (be_u32(&whdr, 16), be_u32(&whdr, 20));

    const MAX_WAL_FRAMES: u64 = 32_768;
    let fsz = 24 + page_size;
    let frame_stride = fsz as u64;
    let total_possible = (stamp.size - 32) / frame_stride;
    let max_frames = total_possible.min(MAX_WAL_FRAMES);
    let chunk_cap = ((256 * 1024) / fsz).max(1) * fsz;
    let mut chunk_buf = vec![0u8; chunk_cap];
    let (mut buf_off, mut buf_pos, mut buf_len) = (32u64, 0usize, 0usize);
    let (mut pending, mut committed, mut valid, mut commit_pages) =
        (Vec::new(), BTreeMap::new(), 0u64, None);

    for idx in 0..max_frames {
        let off = 32 + idx * frame_stride;
        if buf_pos + fsz > buf_len {
            let rem = ((32 + max_frames * frame_stride) - off) as usize;
            let want = rem.min(chunk_cap);
            let got = pread_full(&wf, &mut chunk_buf[..want], off).unwrap_or(0);
            if got < fsz {
                break;
            }
            (buf_off, buf_pos, buf_len) = (off, 0, got);
        }
        let fbuf = &chunk_buf[buf_pos..buf_pos + fsz];
        let frame_file_off = buf_off + buf_pos as u64;
        buf_pos += fsz;
        let fhdr = &fbuf[..24];
        if be_u32(fhdr, 8) != salt1 || be_u32(fhdr, 12) != salt2 {
            break;
        }
        let (ns0, ns1) = wal_checksum(&fhdr[..8], cks0, cks1, big_end);
        let (ns0, ns1) = wal_checksum(&fbuf[24..], ns0, ns1, big_end);
        if ns0 != be_u32(fhdr, 16) || ns1 != be_u32(fhdr, 20) {
            break;
        }
        (cks0, cks1, valid) = (ns0, ns1, valid + 1);
        let pgno = be_u32(fhdr, 0);
        if pgno > 0 {
            pending.push((pgno, frame_file_off + 24));
        }
        let csz = be_u32(fhdr, 4);
        if csz > 0 {
            for (pg, foff) in pending.drain(..) {
                if pg <= csz {
                    committed.insert(pg, foff);
                }
            }
            if let Some(cut) = csz.checked_add(1) {
                let _ = committed.split_off(&cut);
            }
            commit_pages = Some(csz);
        }
    }
    let committed_map: HashMap<u32, u64> = committed.into_iter().collect();
    (
        (commit_pages.is_some() && !committed_map.is_empty()).then_some(wf),
        committed_map,
        total_possible > MAX_WAL_FRAMES && valid == MAX_WAL_FRAMES,
        commit_pages,
    )
}

struct BtreeQuery<'a> {
    declared_cols: usize,
    fallback_col_cap: usize,
    sample_cap: usize,
    ipk_col_idx: Option<usize>,
    ddl_to_phys: &'a [Option<usize>],
    col_default_lit: &'a [Option<String>],
    max_pages: usize,
    text_encoding: u32,
    table_name: &'a str,
}

impl BtreeQuery<'_> {
    fn inspect(
        &self,
        pager: &SqlitePager,
        root_page: u32,
        hazards: &mut Vec<DataHazard>,
    ) -> (Option<u64>, bool, usize, Vec<Vec<String>>) {
        const NEXT_LEVEL_CAP: usize = 65_536;
        const MAX_SCHEMA_BYTES: usize = 2 * 1024 * 1024;
        let is_schema = self.table_name == "sqlite_schema";
        let (mut visited, mut cur_level, mut level_scale) =
            (HashSet::new(), vec![root_page], 1.0f64);
        let mut page_buf = vec![0u8; pager.page_size];
        let mut ov_buf: Vec<u8> = Vec::new();
        let mut seen_bits = vec![0u64; pager.usable_size.div_ceil(64)];
        let mut dirty_words: Vec<usize> = Vec::with_capacity(64);
        let mark_cell =
            |off: usize, min_off: usize, bits: &mut [u64], dirty: &mut Vec<usize>| -> bool {
                if off < min_off || off >= pager.usable_size {
                    return false;
                }
                let slot = &mut bits[off >> 6];
                let mask = 1u64 << (off & 63);
                if (*slot & mask) != 0 {
                    return false;
                }
                if *slot == 0 {
                    dirty.push(off >> 6);
                }
                *slot |= mask;
                true
            };
        let clear_seen = |bits: &mut [u64], dirty: &mut Vec<usize>| {
            for w in dirty.drain(..) {
                bits[w] = 0;
            }
        };
        let (mut exact_rows, mut est_extra_rows, mut complete) = (0u64, 0.0f64, true);
        let mut sample_rows: Vec<Vec<String>> = Vec::with_capacity(self.sample_cap.min(16));
        let (mut total_schema_bytes, mut schema_capped) = (0usize, false);

        for depth in 0..=MAX_BTREE_DEPTH {
            if cur_level.is_empty() || schema_capped {
                break;
            }
            let rem_exact = self.max_pages.saturating_sub(visited.len());
            if rem_exact == 0 {
                complete = false;
                break;
            }
            if cur_level.len() > rem_exact {
                complete = false;
                let (k, total_lvl) =
                    (rem_exact.clamp(1, 512).min(cur_level.len()), cur_level.len());
                level_scale = (level_scale * (total_lvl as f64) / (k as f64)).min(1e15);
                cur_level = (0..k)
                    .map(|i| cur_level[((i * total_lvl + total_lvl / 2) / k).min(total_lvl - 1)])
                    .collect();
            }

            let (mut next_level, mut total_next_children) = (Vec::new(), 0u64);
            for pgno in cur_level {
                let fresh = visited.insert(pgno);
                if !fresh || pager.read_page(pgno, &mut page_buf).is_none() {
                    if !is_schema {
                        let msg = if !fresh {
                            "SQLite B-tree cycle detected"
                        } else {
                            "SQLite B-tree page out of file bounds"
                        };
                        push_corrupt(
                            hazards,
                            format!("table:{}:page:{pgno}", self.table_name),
                            msg,
                        );
                    }
                    complete = false;
                    continue;
                }

                let hdr_off = if pgno == 1 { 100usize } else { 0usize };
                let (page_type, cell_count) =
                    (page_buf[hdr_off], usize::from(be_u16(&page_buf, hdr_off + 3)));
                let mut add_cells = |c: usize, ok: bool| {
                    if ok && (level_scale - 1.0).abs() < 1e-9 {
                        exact_rows = exact_rows.saturating_add(c as u64);
                    } else {
                        est_extra_rows += ((c as f64) * level_scale).min(1e15);
                    }
                };

                match page_type {
                    0x0d | 0x0a => {
                        add_cells(cell_count, complete);
                        let is_index_leaf = page_type == 0x0a;
                        if sample_rows.len() < self.sample_cap && !schema_capped {
                            let ptr_base = hdr_off + 8;
                            clear_seen(&mut seen_bits, &mut dirty_words);
                            let scan_n = if is_schema {
                                cell_count
                            } else {
                                cell_count.min(self.sample_cap - sample_rows.len())
                            };
                            for ci in 0..scan_n {
                                if sample_rows.len() >= self.sample_cap
                                    || ptr_base + ci * 2 + 2 > pager.usable_size
                                {
                                    break;
                                }
                                let cell_off = usize::from(be_u16(&page_buf, ptr_base + ci * 2));
                                if !mark_cell(cell_off, ptr_base, &mut seen_bits, &mut dirty_words)
                                {
                                    push_corrupt(
                                        hazards,
                                        format!("{}:page:{pgno}", self.table_name),
                                        "duplicate or out-of-bounds cell pointer in SQLite leaf page",
                                    );
                                    continue;
                                }
                                if let Some(mut vals) = self.decode_leaf_cell(
                                    pager,
                                    &page_buf,
                                    &mut ov_buf,
                                    cell_off,
                                    is_index_leaf,
                                    hazards,
                                ) {
                                    if is_schema {
                                        for mf in vals.iter_mut().take(4).filter(|m| m.len() > 256)
                                        {
                                            *mf = clamp_cell_str(mf, 256);
                                        }
                                        let rb: usize = vals.iter().map(|s| s.len() + 24).sum();
                                        if total_schema_bytes + rb > MAX_SCHEMA_BYTES {
                                            push_warn_once(
                                                hazards,
                                                "WIDE_SCHEMA",
                                                "sqlite_schema",
                                                "SQLite schema text exceeds 2 MiB budget — remaining objects omitted to preserve < 12 MiB RSS",
                                            );
                                            schema_capped = true;
                                            break;
                                        }
                                        total_schema_bytes += rb;
                                    } else if self.declared_cols == 0
                                        && vals.len() > self.fallback_col_cap
                                    {
                                        vals.truncate(self.fallback_col_cap);
                                    }
                                    sample_rows.push(vals);
                                }
                            }
                        }
                    }
                    0x05 | 0x02 => {
                        if depth == MAX_BTREE_DEPTH {
                            if !is_schema {
                                push_corrupt(
                                    hazards,
                                    format!("table:{}:page:{pgno}", self.table_name),
                                    "SQLite B-tree exceeds maximum depth",
                                );
                            }
                            complete = false;
                            continue;
                        }
                        if page_type == 0x02 {
                            add_cells(cell_count, complete);
                        }
                        if hdr_off + 12 > pager.usable_size {
                            complete = false;
                            continue;
                        }
                        let (right_child, ptr_base) =
                            (be_u32(&page_buf, hdr_off + 8), hdr_off + 12);
                        let mut push_child = |ch: u32| {
                            total_next_children += 1;
                            if next_level.len() < NEXT_LEVEL_CAP {
                                next_level.push(ch);
                            } else {
                                let slot = (crate::auth::mix64(total_next_children)
                                    % total_next_children)
                                    as usize;
                                if slot < NEXT_LEVEL_CAP {
                                    next_level[slot] = ch;
                                }
                            }
                        };
                        clear_seen(&mut seen_bits, &mut dirty_words);
                        for ci in 0..cell_count {
                            if ptr_base + ci * 2 + 2 > pager.usable_size {
                                break;
                            }
                            let cell_off = usize::from(be_u16(&page_buf, ptr_base + ci * 2));
                            if !mark_cell(cell_off, ptr_base, &mut seen_bits, &mut dirty_words) {
                                push_corrupt(
                                    hazards,
                                    format!("{}:page:{pgno}", self.table_name),
                                    "duplicate or out-of-bounds cell pointer in SQLite interior page",
                                );
                                continue;
                            }
                            if cell_off + 4 <= pager.usable_size {
                                push_child(be_u32(&page_buf, cell_off));
                            }
                        }
                        push_child(right_child);
                    }
                    _ => complete = false,
                }
            }

            if total_next_children > next_level.len() as u64 && !next_level.is_empty() {
                complete = false;
                level_scale = (level_scale * (total_next_children as f64)
                    / (next_level.len() as f64))
                    .min(1e15);
            }
            cur_level = next_level;
        }

        let total = if complete {
            Some(exact_rows)
        } else {
            Some(exact_rows.saturating_add(est_extra_rows.clamp(0.0, (u64::MAX / 2) as f64).round() as u64))
        };
        (total, complete, visited.len(), sample_rows)
    }

    fn decode_leaf_cell(
        &self,
        pager: &SqlitePager,
        page: &[u8],
        ov_buf: &mut Vec<u8>,
        cell_off: usize,
        is_index_leaf: bool,
        hazards: &mut Vec<DataHazard>,
    ) -> Option<Vec<String>> {
        if cell_off >= pager.usable_size {
            return None;
        }
        let is_schema = self.table_name == "sqlite_schema";
        let mut cur = cell_off;
        let payload_size = usize::try_from(read_sqlite_varint(page, &mut cur)?).ok()?;
        let rowid = if is_index_leaf { 0 } else { read_sqlite_varint(page, &mut cur)? as i64 };

        let u = pager.usable_size;
        let x = if is_index_leaf { ((u - 12) * 64 / 255) - 23 } else { u - 35 };
        let payload_owned: Vec<u8>;
        let mut payload_truncated = false;
        let payload: &[u8] = if payload_size <= x {
            if cur.checked_add(payload_size)? > u {
                return None;
            }
            &page[cur..cur + payload_size]
        } else {
            let m = ((u - 12) * 32 / 255) - 23;
            let k = m + ((payload_size - m) % (u - 4));
            let local = if k <= x { k } else { m };
            if cur.checked_add(local)?.checked_add(4)? > u {
                return None;
            }
            let cap = payload_size.min(if is_schema { 256 * 1024 } else { 64 * 1024 });
            let step = u.saturating_sub(4).max(1);
            let max_hops = cap.saturating_sub(local).div_ceil(step).max(1);
            let mut assembled = Vec::with_capacity(cap);
            assembled.extend_from_slice(&page[cur..cur + local.min(cap)]);
            if ov_buf.len() < pager.page_size {
                ov_buf.resize(pager.page_size, 0);
            }
            let (mut ov_pg, mut seen_ov, mut hops) =
                (be_u32(page, cur + local), HashSet::new(), 0usize);
            while ov_pg != 0 && assembled.len() < cap && hops < max_hops {
                if !seen_ov.insert(ov_pg) {
                    push_corrupt(
                        hazards,
                        format!("table:{}:overflow:{ov_pg}", self.table_name),
                        "cyclic SQLite overflow page chain detected",
                    );
                    break;
                }
                hops += 1;
                if pager.read_page(ov_pg, ov_buf).is_none() {
                    push_corrupt(
                        hazards,
                        format!("table:{}:overflow:{ov_pg}", self.table_name),
                        "truncated or out-of-bounds SQLite overflow page chain",
                    );
                    break;
                }
                ov_pg = be_u32(ov_buf, 0);
                let avail = step.min(cap - assembled.len());
                assembled.extend_from_slice(&ov_buf[4..4 + avail]);
            }
            if assembled.len() < cap && ov_pg == 0 {
                push_corrupt(
                    hazards,
                    format!("table:{}:overflow", self.table_name),
                    "premature end of SQLite overflow page chain",
                );
            }
            payload_truncated = assembled.len() < payload_size;
            payload_owned = assembled;
            &payload_owned
        };

        let mut hcur = 0usize;
        let hdr_len = usize::try_from(read_sqlite_varint(payload, &mut hcur)?).ok()?;
        if hdr_len > payload.len() || hcur > hdr_len {
            return None;
        }
        let max_serials = if is_schema {
            16
        } else if self.declared_cols == 0 {
            64
        } else {
            (self.declared_cols + 16).min(2048)
        };
        let mut serials = Vec::with_capacity(16);
        while hcur < hdr_len && serials.len() < max_serials {
            serials.push(read_sqlite_varint(payload, &mut hcur)?);
        }

        let (mut bcur, mut serial_vals) = (hdr_len, Vec::with_capacity(serials.len().min(1024)));
        for st in serials {
            let val_s = match st {
                0 => "NULL".into(),
                1..=6 => {
                    let w = [0, 1, 2, 3, 4, 6, 8][st as usize];
                    if bcur + w > payload.len() {
                        if payload_truncated {
                            serial_vals.push("…".into());
                        }
                        break;
                    }
                    let mut acc: i64 = if (payload[bcur] & 0x80) != 0 { -1 } else { 0 };
                    for &b in &payload[bcur..bcur + w] {
                        acc = (acc << 8) | i64::from(b);
                    }
                    bcur += w;
                    acc.to_string()
                }
                7 => {
                    if bcur + 8 > payload.len() {
                        break;
                    }
                    let f = f64::from_be_bytes(payload[bcur..bcur + 8].try_into().unwrap());
                    bcur += 8;
                    format_clean_f64(f)
                }
                8 => "0".into(),
                9 => "1".into(),
                s if s >= 12 => {
                    let is_text = (s & 1) == 1;
                    let len = usize::try_from((s - if is_text { 13 } else { 12 }) / 2).ok()?;
                    let take = len.min(payload.len().saturating_sub(bcur));
                    let raw = &payload[bcur..bcur + take];
                    bcur += take;
                    if len >= 4096 && (!is_text || !is_schema) {
                        let kind = if is_text { "wide TEXT" } else { "BLOB" };
                        let msg = format!(
                            "{kind} cell ({len} bytes) — clamp or exclude in broad SELECTs"
                        );
                        push_warn_once(hazards, "WIDE_CELL_TRAP", self.table_name, msg);
                    }
                    if !is_text {
                        format!("BLOB[{len}B]")
                    } else {
                        let d = decode_sqlite_text(
                            raw,
                            self.text_encoding,
                            payload_truncated && take < len,
                            self.table_name,
                            hazards,
                        );
                        if is_schema { d } else { clamp_cell_str(&d, 44) }
                    }
                }
                _ => "?".into(),
            };
            serial_vals.push(val_s);
        }

        if self.declared_cols == 0 {
            return Some(serial_vals);
        }
        let mut vals = Vec::with_capacity(self.declared_cols);
        for col_i in 0..self.declared_cols {
            let Some(phys_slot) = self.ddl_to_phys.get(col_i).copied().flatten() else {
                vals.push("…".into());
                continue;
            };
            if let Some(sv) = serial_vals.get(phys_slot) {
                vals.push(
                    if !is_schema
                        && !is_index_leaf
                        && Some(col_i) == self.ipk_col_idx
                        && sv == "NULL"
                    {
                        rowid.to_string()
                    } else {
                        sv.clone()
                    },
                );
            } else if payload_truncated {
                vals.push("…".into());
            } else if let Some(Some(def_lit)) = self.col_default_lit.get(col_i) {
                vals.push(def_lit.clone());
            } else {
                vals.push("NULL".into());
            }
        }
        Some(vals)
    }
}

fn decode_sqlite_text(
    raw: &[u8],
    encoding: u32,
    truncated: bool,
    table_name: &str,
    hazards: &mut Vec<DataHazard>,
) -> String {
    match encoding {
        2 | 3 => {
            let conv = if encoding == 2 { u16::from_le_bytes } else { u16::from_be_bytes };
            let mut work = if truncated { &raw[..raw.len() & !1] } else { raw };
            if truncated
                && work.len() >= 2
                && (0xD800..=0xDBFF).contains(&conv([work[work.len() - 2], work[work.len() - 1]]))
            {
                work = &work[..work.len() - 2];
            }
            let mut out = String::with_capacity(work.len() / 2);
            let (mut saw_nul, mut saw_bad) = (false, !truncated && work.len() % 2 != 0);
            for r in char::decode_utf16(work.as_chunks::<2>().0.iter().map(|c| conv(*c))) {
                match r {
                    Ok('\0') => {
                        saw_nul = true;
                        out.push('\0');
                    }
                    Ok(ch) => out.push(ch),
                    Err(_) => {
                        saw_bad = true;
                        out.push('\u{FFFD}');
                    }
                }
            }
            if saw_bad && work.len() % 2 != 0 {
                out.push('\u{FFFD}');
            }
            if saw_nul {
                push_warn_once(
                    hazards,
                    "EMBEDDED_NUL",
                    table_name,
                    "embedded NUL code unit inside UTF-16 SQLite TEXT value",
                );
            }
            if saw_bad {
                push_warn_once(
                    hazards,
                    "INVALID_UTF8",
                    table_name,
                    "unpaired surrogate or odd byte length in UTF-16 SQLite TEXT column",
                );
            }
            out
        }
        _ => {
            if memchr::memchr(0, raw).is_some() {
                push_warn_once(
                    hazards,
                    "EMBEDDED_NUL",
                    table_name,
                    "embedded NUL byte (`0x00`) inside SQLite TEXT value (truncates in C/sqlite3 CLI)",
                );
            }
            match core::str::from_utf8(crate::sys::trim_utf8_trunc(raw, truncated)) {
                Ok(s) => s.to_string(),
                Err(_) => {
                    push_warn_once(
                        hazards,
                        "INVALID_UTF8",
                        table_name,
                        "invalid UTF-8 bytes inside SQLite TEXT column",
                    );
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

/// Advances one SQL character/escaped-quote unit (`'it''s'`, `"a""b"`, `` `a``b` ``, `[...]`).
/// Returns `(next_byte_idx, Some(unquoted_ascii_byte))` when outside quotes, or `(next_idx, None)`.
#[inline]
fn step_sql_bytes(b: &[u8], i: usize, quote: &mut Option<u8>) -> (usize, Option<u8>) {
    let cur = b[i];
    if let Some(q) = *quote {
        if cur == q {
            if q != b']' && b.get(i + 1) == Some(&q) {
                return (i + 2, None);
            }
            *quote = None;
        }
        (i + 1, None)
    } else {
        match cur {
            b'\'' | b'"' | b'`' => (*quote = Some(cur), (i + 1, None)).1,
            b'[' => (*quote = Some(b']'), (i + 1, None)).1,
            _ => (i + 1, Some(cur)),
        }
    }
}

fn strip_sql_comments(sql: &str) -> String {
    let (mut out, b, mut i, mut quote) =
        (Vec::with_capacity(sql.len()), sql.as_bytes(), 0usize, None);
    while i < b.len() {
        if quote.is_none() && b[i] == b'-' && b.get(i + 1) == Some(&b'-') {
            i += 2 + b[i + 2..].iter().position(|&c| c == b'\n').unwrap_or(b.len() - i - 2);
            out.push(b' ');
        } else if quote.is_none() && b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(b.len());
            out.push(b' ');
        } else {
            let (next_i, _) = step_sql_bytes(b, i, &mut quote);
            out.extend_from_slice(&b[i..next_i]);
            i = next_i;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let (mut out, b, mut i, mut depth, mut quote, mut start) =
        (Vec::new(), s.as_bytes(), 0usize, 0i32, None, 0usize);
    while i < b.len() {
        let (next_i, unq) = step_sql_bytes(b, i, &mut quote);
        match unq {
            Some(b'(') => depth += 1,
            Some(b')') => depth = (depth - 1).max(0),
            Some(b',') if depth == 0 => {
                out.push(&s[start..i]);
                start = next_i;
            }
            _ => {}
        }
        i = next_i;
    }
    out.push(&s[start..]);
    out
}

fn starts_with_sql_kw(upper: &str, kw: &str) -> bool {
    upper
        .strip_prefix(kw)
        .is_some_and(|r| r.is_empty() || r.starts_with(char::is_whitespace) || r.starts_with('('))
}

#[derive(Default)]
struct TableDdl {
    cols: Vec<ColumnXray>,
    constraints: Vec<String>,
    without_rowid: bool,
    strict: bool,
    cols_capped: bool,
    ipk_col_idx: Option<usize>,
    ddl_to_phys: Vec<Option<usize>>,
    col_default_lit: Vec<Option<String>>,
}

fn find_top_level_kw(s: &str, kw: &str) -> Option<usize> {
    let (b, kb, mut i, mut depth, mut quote) = (s.as_bytes(), kw.as_bytes(), 0usize, 0i32, None);
    let is_id = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    while i < b.len() {
        let (next_i, unq) = step_sql_bytes(b, i, &mut quote);
        match unq {
            Some(b'(') => depth += 1,
            Some(b')') => depth = (depth - 1).max(0),
            Some(_)
                if depth == 0
                    && i + kb.len() <= b.len()
                    && b[i..i + kb.len()].eq_ignore_ascii_case(kb)
                    && (i == 0 || !is_id(b[i - 1]))
                    && (i + kb.len() == b.len() || !is_id(b[i + kb.len()])) =>
            {
                return Some(i + kb.len());
            }
            _ => {}
        }
        i = next_i;
    }
    None
}

fn extract_sql_default_literal(rest: &str) -> Option<String> {
    let after = rest[find_top_level_kw(rest, "DEFAULT")?..].trim_start();
    if after.is_empty() {
        return None;
    }
    if matches!(after.as_bytes()[0], b'\'' | b'"') {
        let (lit, _) = take_sql_ident(after);
        return Some(clamp_cell_str(&lit, 44));
    }
    let tok = &after
        [..after.find(|c: char| c.is_whitespace() || c == ',' || c == ')').unwrap_or(after.len())];
    Some(if tok.eq_ignore_ascii_case("NULL") {
        "NULL".into()
    } else if !tok.is_empty() && !tok.starts_with('(') {
        clamp_cell_str(tok, 44)
    } else {
        "…".into()
    })
}

fn collapse_sql_ws_upper(s: &str) -> String {
    let b = s.as_bytes();
    let (mut out, mut i, mut quote, mut prev_sp) =
        (Vec::with_capacity(b.len()), 0usize, None, true);
    while i < b.len() {
        let prev_i = i;
        let (next_i, unq) = step_sql_bytes(b, i, &mut quote);
        if let Some(ch) = unq {
            if ch.is_ascii_whitespace() {
                if !prev_sp {
                    out.push(b' ');
                    prev_sp = true;
                }
            } else {
                out.push(ch.to_ascii_uppercase());
                prev_sp = false;
            }
        } else {
            out.extend_from_slice(&b[prev_i..next_i]);
            prev_sp = false;
        }
        i = next_i;
    }
    if out.last() == Some(&b' ') {
        out.pop();
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses `CREATE TABLE ... ( ... ) [WITHOUT ROWID] [STRICT]` DDL from `sqlite_schema`.
fn parse_create_table_sql(raw_sql: &str, col_cap: usize) -> TableDdl {
    let sql = strip_sql_comments(raw_sql);
    let b = sql.as_bytes();
    let (mut i, mut depth, mut quote, mut open_opt, mut close_opt) =
        (0usize, 0i32, None, None, None);
    while i < b.len() {
        let (next_i, unq) = step_sql_bytes(b, i, &mut quote);
        if unq == Some(b'(') {
            if depth == 0 && open_opt.is_none() {
                open_opt = Some(i);
            }
            depth += 1;
        } else if unq == Some(b')') && depth > 0 {
            depth -= 1;
            if depth == 0 && open_opt.is_some() {
                close_opt = Some(i);
                break;
            }
        }
        i = next_i;
    }
    let (Some(open_p), Some(close_p)) = (open_opt, close_opt) else {
        return TableDdl::default();
    };
    let trailer_up = collapse_sql_ws_upper(&sql[close_p + 1..]);
    let without_rowid = find_top_level_kw(&trailer_up, "WITHOUT")
        .is_some_and(|p| starts_with_sql_kw(trailer_up[p..].trim_start(), "ROWID"));
    let strict = find_top_level_kw(&trailer_up, "STRICT").is_some();

    let (mut cols, mut constraints) = (Vec::<ColumnXray>::new(), Vec::new());
    let (mut col_virtual, mut col_default_lit, mut pk_order) = (Vec::new(), Vec::new(), Vec::new());
    let (mut pk_count, mut candidate_ipk, mut cols_capped) = (0usize, None, false);
    let mut deferred_pks: Vec<Vec<String>> = Vec::new();

    for raw_item in split_top_level_commas(&sql[open_p + 1..close_p]) {
        let item = raw_item.trim();
        if item.is_empty() {
            continue;
        }
        let item_up = collapse_sql_ws_upper(item);
        if ["PRIMARY KEY", "FOREIGN KEY", "UNIQUE", "CONSTRAINT", "CHECK"]
            .into_iter()
            .any(|kw| starts_with_sql_kw(&item_up, kw))
        {
            if let Some(after_p) = find_top_level_kw(item, "PRIMARY")
                && let Some(after_k) = find_top_level_kw(&item[after_p..], "KEY")
            {
                let tail = &item[after_p + after_k..];
                if let (Some(a), Some(b)) = (tail.find('('), tail.rfind(')'))
                    && b > a
                {
                    let pk_specs: Vec<String> = split_top_level_commas(&tail[a + 1..b])
                        .into_iter()
                        .map(|s| take_sql_ident(s.trim()).0)
                        .filter(|id| !id.is_empty())
                        .collect();
                    if !pk_specs.is_empty() {
                        deferred_pks.push(pk_specs);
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
        let (raw_col_name, rest) = take_sql_ident(item);
        if raw_col_name.is_empty() {
            continue;
        }
        let col_name = clamp_cell_str(&raw_col_name, 256);
        let rest_up = collapse_sql_ws_upper(rest);
        let is_pk = find_top_level_kw(&rest_up, "PRIMARY")
            .is_some_and(|p| starts_with_sql_kw(rest_up[p..].trim_start(), "KEY"));
        let not_null = find_top_level_kw(&rest_up, "NOT")
            .is_some_and(|p| starts_with_sql_kw(rest_up[p..].trim_start(), "NULL"))
            || is_pk;
        let is_gen = find_top_level_kw(rest, "GENERATED").is_some()
            || find_top_level_kw(rest, "AS").is_some();
        if find_top_level_kw(&rest_up, "REFERENCES").is_some() && constraints.len() < 16 {
            constraints.push(format!("{col_name} -> {}", clamp_cell_str(rest.trim(), 64)));
        }
        let dtype = extract_declared_sql_type(rest);
        if is_pk {
            pk_count += 1;
            pk_order.push(cols.len());
            let pk_desc = find_top_level_kw(&rest_up, "PRIMARY")
                .is_some_and(|p| starts_with_sql_kw(rest_up[p..].trim_start(), "KEY DESC"));
            if dtype.eq_ignore_ascii_case("INTEGER") && !pk_desc {
                candidate_ipk = Some(cols.len());
            }
        }
        col_virtual.push(is_gen && find_top_level_kw(&rest_up, "STORED").is_none());
        col_default_lit.push(extract_sql_default_literal(rest));
        cols.push(ColumnXray {
            name: col_name,
            data_type: if dtype.is_empty() { "ANY".into() } else { dtype },
            nullable: !not_null,
            is_primary_key: is_pk,
            ..Default::default()
        });
    }

    for pk_specs in deferred_pks {
        for clean_pk in &pk_specs {
            if let Some((idx, c)) =
                cols.iter_mut().enumerate().find(|(_, c)| c.name.eq_ignore_ascii_case(clean_pk))
            {
                if !c.is_primary_key {
                    c.is_primary_key = true;
                    c.nullable = false;
                    pk_count += 1;
                    pk_order.push(idx);
                }
                if pk_specs.len() == 1 && c.data_type.eq_ignore_ascii_case("INTEGER") {
                    candidate_ipk = Some(idx);
                }
            }
        }
    }

    let mut ddl_to_phys = vec![None; cols.len()];
    let mut phys_idx = 0usize;
    if without_rowid && !pk_order.is_empty() {
        for &pk_i in &pk_order {
            if pk_i < cols.len() && !col_virtual[pk_i] && ddl_to_phys[pk_i].is_none() {
                ddl_to_phys[pk_i] = Some(phys_idx);
                phys_idx += 1;
            }
        }
    }
    for col_i in 0..cols.len() {
        if !col_virtual[col_i] && ddl_to_phys[col_i].is_none() {
            ddl_to_phys[col_i] = Some(phys_idx);
            phys_idx += 1;
        }
    }

    let ipk_col_idx = (!without_rowid && pk_count == 1).then_some(candidate_ipk).flatten();
    TableDdl {
        cols,
        constraints,
        without_rowid,
        strict,
        cols_capped,
        ipk_col_idx,
        ddl_to_phys,
        col_default_lit,
    }
}

fn take_sql_ident(s: &str) -> (String, &str) {
    let s = s.trim_start();
    let b = s.as_bytes();
    let Some(&b0) = b.first() else { return (String::new(), "") };
    if matches!(b0, b'"' | b'`' | b'\'' | b'[') {
        let cl = if b0 == b'[' { b']' } else { b0 };
        let (mut out, mut i) = (Vec::new(), 1usize);
        while i < b.len() {
            if b[i] == cl {
                if cl != b']' && b.get(i + 1) == Some(&cl) {
                    out.push(cl);
                    i += 2;
                    continue;
                }
                return (String::from_utf8_lossy(&out).into_owned(), &s[i + 1..]);
            }
            out.push(b[i]);
            i += 1;
        }
        return (String::from_utf8_lossy(&out).into_owned(), "");
    }
    let end =
        s.find(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | ',')).unwrap_or(s.len());
    (s[..end].to_string(), &s[end..])
}

fn extract_declared_sql_type(rest: &str) -> String {
    const KWS: &str =
        "NOT NULL PRIMARY KEY UNIQUE DEFAULT CHECK COLLATE REFERENCES GENERATED AS CONSTRAINT";
    let (mut out, mut depth) = (Vec::new(), 0i32);
    for tok in rest.split_whitespace() {
        let head_kw = tok.split('(').next().unwrap_or(tok);
        if depth == 0 && KWS.split_whitespace().any(|k| head_kw.eq_ignore_ascii_case(k)) {
            break;
        }
        depth += tok.bytes().fold(0i32, |d, b| d + i32::from(b == b'(') - i32::from(b == b')'));
        out.push(tok);
    }
    out.join(" ")
}
