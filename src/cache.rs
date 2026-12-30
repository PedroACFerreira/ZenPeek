//! Authenticated `ZPEEKIDX1` `< 0.5 ms` dataset fingerprint cache (`~/.cache/zpeek/v1`).
//! Keyed by `(dev, ino, size, mtime_ns, ctime_ns, head_4k_hash, tail_4k_hash, full_flag)`
//! and authenticated with per-user `0600` `SipHash-2-4` key (`zpeek.key`).

use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};

use crate::{
    auth::{cache_secret_for_dir, fast_hash64, keyed_fast_hash64, siphash24_keyed},
    hazards::DataHazard,
    sketch::{ColumnXray, DatasetXray, TableXray},
    sys::{
        FileStamp, atomic_write_private, cache_root_dir, create_private_dir_all, le_u16, le_u32,
        le_u64, open_private_ro, pread_full,
    },
};

const MAGIC: &[u8; 8] = b"ZPEEKID1";
const VERSION: u32 = 3;
const DEFAULT_MAX_CACHE_MB: u64 = 256;
const MAX_CACHE_FILE_BYTES: u64 = 4 * 1024 * 1024;

fn cache_entry_path(canon: &Path, full_scan: bool) -> Option<(PathBuf, PathBuf)> {
    let root = cache_root_dir()?;
    let h = crate::auth::mix64(
        fast_hash64(canon.as_os_str().as_encoded_bytes())
            ^ (if full_scan { 0x9e37_79b9_7f4a_7c15 } else { 0 }),
    );
    let file = root.join(format!("xp-{h:016x}.zpidx"));
    Some((root, file))
}

fn head_tail_hashes(file: &fs::File, size: u64) -> Option<(u64, u64)> {
    let hlen = (size.min(4096)) as usize;
    let mut buf = [0u8; 4096];
    let gh = pread_full(file, &mut buf[..hlen], 0).ok()?;
    let hh = fast_hash64(&buf[..gh]);
    if size <= 4096 {
        return Some((hh, hh));
    }
    let tlen = 4096usize;
    let toff = size - 4096;
    let gt = pread_full(file, &mut buf[..tlen], toff).ok()?;
    let th = fast_hash64(&buf[..gt]);
    Some((hh, th))
}

const HEADER_LEN: usize = 72;
const MIN_CACHE_FILE_BYTES: u64 = (HEADER_LEN + 8) as u64;

pub fn load_cached_xray(
    canon: &Path,
    file: &fs::File,
    stamp: &FileStamp,
    full_scan: bool,
) -> Option<DatasetXray> {
    if stamp.size == 0 {
        return None;
    }
    let (root, cpath) = cache_entry_path(canon, full_scan)?;
    let secret = cache_secret_for_dir(&root)?;
    let (cf, meta) = open_private_ro(&cpath)?;
    if meta.len() < MIN_CACHE_FILE_BYTES || meta.len() > MAX_CACHE_FILE_BYTES {
        return None;
    }
    let mut raw = Vec::with_capacity(meta.len() as usize);
    cf.take(MAX_CACHE_FILE_BYTES + 1).read_to_end(&mut raw).ok()?;
    if (raw.len() as u64) < MIN_CACHE_FILE_BYTES || (raw.len() as u64) > MAX_CACHE_FILE_BYTES {
        return None;
    }
    if &raw[0..8] != MAGIC || le_u32(&raw, 8) != VERSION {
        return None;
    }
    let stored_mac = le_u64(&raw, raw.len() - 8);
    let body = &raw[..raw.len() - 8];
    if body.len() < HEADER_LEN {
        return None;
    }
    let expected_mac = siphash24_keyed(&secret, &keyed_fast_hash64(&secret, body).to_le_bytes());
    if stored_mac != expected_mac {
        return None;
    }

    if le_u64(body, 16) != stamp.dev
        || le_u64(body, 24) != stamp.ino
        || le_u64(body, 32) != stamp.size
        || le_u64(body, 40) != stamp.mtime_ns
        || le_u64(body, 48) != stamp.ctime_ns
    {
        return None;
    }

    let (hh, th) = head_tail_hashes(file, stamp.size)?;
    if le_u64(body, 56) != hh || le_u64(body, 64) != th {
        return None;
    }

    let mut xray = deserialize_xray(&body[72..])?;
    xray.cache_status = "hit".to_string();
    Some(xray)
}

pub fn save_cached_xray(
    canon: &Path,
    file: &fs::File,
    stamp: &FileStamp,
    full_scan: bool,
    xray: &DatasetXray,
) -> Option<()> {
    if stamp.size == 0 {
        return None;
    }
    let (root, cpath) = cache_entry_path(canon, full_scan)?;
    create_private_dir_all(&root).ok()?;
    let secret = cache_secret_for_dir(&root)?;
    let (hh, th) = head_tail_hashes(file, stamp.size)?;

    let mut buf = Vec::with_capacity(4096);
    buf.extend_from_slice(MAGIC);
    buf.extend_from_slice(&VERSION.to_le_bytes());
    buf.extend_from_slice(&u32::from(full_scan).to_le_bytes());
    buf.extend_from_slice(&stamp.dev.to_le_bytes());
    buf.extend_from_slice(&stamp.ino.to_le_bytes());
    buf.extend_from_slice(&stamp.size.to_le_bytes());
    buf.extend_from_slice(&stamp.mtime_ns.to_le_bytes());
    buf.extend_from_slice(&stamp.ctime_ns.to_le_bytes());
    buf.extend_from_slice(&hh.to_le_bytes());
    buf.extend_from_slice(&th.to_le_bytes());
    debug_assert_eq!(buf.len(), 72);

    serialize_xray(xray, &mut buf);
    if (buf.len() + 8) as u64 > MAX_CACHE_FILE_BYTES {
        return None;
    }
    let mac = siphash24_keyed(&secret, &keyed_fast_hash64(&secret, &buf).to_le_bytes());
    buf.extend_from_slice(&mac.to_le_bytes());

    atomic_write_private(&cpath, "zpidx", &buf).ok()?;
    if crate::sys::should_sweep_cache("ZPEEK_CACHE_MAX_MB") {
        enforce_budget(&root);
    }
    Some(())
}

fn enforce_budget(root: &Path) {
    let max_mb = std::env::var_os("ZPEEK_CACHE_MAX_MB")
        .and_then(|s| s.to_str()?.parse::<u64>().ok())
        .unwrap_or(DEFAULT_MAX_CACHE_MB);
    let max_bytes = max_mb.saturating_mul(1024 * 1024);
    let Ok(rd) = fs::read_dir(root) else { return };
    let mut items = Vec::new();
    let mut total = 0u64;
    for ent in rd.flatten() {
        let p = ent.path();
        if p.extension().and_then(|e| e.to_str()) != Some("zpidx") {
            continue;
        }
        if let Ok(m) = ent.metadata()
            && m.is_file()
        {
            total += m.len();
            let mt = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_secs());
            items.push((mt, m.len(), p));
        }
    }
    if total <= max_bytes {
        return;
    }
    items.sort_by_key(|(mt, _, _)| *mt);
    for (_, len, p) in items {
        if total <= max_bytes {
            break;
        }
        if fs::remove_file(&p).is_ok() {
            total = total.saturating_sub(len);
        }
    }
}

fn w_str(b: &mut Vec<u8>, s: &str) {
    b.extend_from_slice(&(s.len() as u32).to_le_bytes());
    b.extend_from_slice(s.as_bytes());
}

fn r_str(b: &[u8], cur: &mut usize) -> Option<String> {
    if *cur + 4 > b.len() {
        return None;
    }
    let n = le_u32(b, *cur) as usize;
    *cur += 4;
    if *cur + n > b.len() {
        return None;
    }
    let s = core::str::from_utf8(&b[*cur..*cur + n]).ok()?.to_string();
    *cur += n;
    Some(s)
}

fn w_opt_str(b: &mut Vec<u8>, v: &Option<String>) {
    match v {
        None => b.push(0),
        Some(s) => {
            b.push(1);
            w_str(b, s);
        }
    }
}

fn r_opt_str(b: &[u8], cur: &mut usize) -> Option<Option<String>> {
    let t = *b.get(*cur)?;
    *cur += 1;
    if t == 0 { Some(None) } else { Some(Some(r_str(b, cur)?)) }
}

fn w_opt_u64(b: &mut Vec<u8>, v: Option<u64>) {
    match v {
        None => b.push(0),
        Some(x) => {
            b.push(1);
            b.extend_from_slice(&x.to_le_bytes());
        }
    }
}

fn r_opt_u64(b: &[u8], cur: &mut usize) -> Option<Option<u64>> {
    let t = *b.get(*cur)?;
    *cur += 1;
    if t == 0 {
        Some(None)
    } else if *cur + 8 <= b.len() {
        let v = le_u64(b, *cur);
        *cur += 8;
        Some(Some(v))
    } else {
        None
    }
}

fn serialize_xray(x: &DatasetXray, b: &mut Vec<u8>) {
    w_str(b, &x.source_label);
    w_str(b, &x.format);
    b.extend_from_slice(&x.file_bytes.to_le_bytes());
    w_opt_u64(b, x.uncompressed_bytes);
    b.extend_from_slice(&(x.shard_count as u32).to_le_bytes());
    w_opt_str(b, &x.created_by);
    w_str(b, &x.scan_mode);
    b.extend_from_slice(&(x.partition_keys.len() as u16).to_le_bytes());
    for pk in &x.partition_keys {
        w_str(b, pk);
    }
    b.extend_from_slice(&(x.hazards.len() as u16).to_le_bytes());
    for h in &x.hazards {
        w_str(b, h.code);
        w_str(b, h.severity);
        w_str(b, &h.location);
        w_str(b, &h.message);
    }
    b.extend_from_slice(&(x.tables.len() as u16).to_le_bytes());
    for t in &x.tables {
        w_str(b, &t.name);
        w_str(b, &t.kind);
        w_opt_u64(b, t.row_count);
        b.push(u8::from(t.row_count_exact));
        w_opt_u64(b, t.row_groups_or_pages);
        b.extend_from_slice(&(t.indexes_or_fks.len() as u16).to_le_bytes());
        for ix in &t.indexes_or_fks {
            w_str(b, ix);
        }
        b.extend_from_slice(&(t.columns.len() as u32).to_le_bytes());
        for c in &t.columns {
            w_str(b, &c.name);
            w_str(b, &c.data_type);
            w_opt_str(b, &c.physical_type);
            b.push(u8::from(c.nullable) | (u8::from(c.is_primary_key) << 1));
            w_opt_str(b, &c.codec);
            w_opt_u64(b, c.null_count);
            w_opt_u64(b, c.null_pct.map(f64::to_bits));
            w_opt_u64(b, c.approx_distinct);
            w_opt_str(b, &c.min_val);
            w_opt_str(b, &c.max_val);
            w_opt_u64(b, c.compressed_bytes);
            w_opt_u64(b, c.uncompressed_bytes);
        }
        b.extend_from_slice(&(t.sample_rows.len() as u16).to_le_bytes());
        for sr in &t.sample_rows {
            b.extend_from_slice(&(sr.len() as u32).to_le_bytes());
            for cell in sr {
                w_str(b, cell);
            }
        }
    }
}

fn static_hazard_code(s: &str) -> &'static str {
    match s {
        "EMBEDDED_NUL" => "EMBEDDED_NUL",
        "INVALID_UTF8" => "INVALID_UTF8",
        "LONE_SURROGATE" => "LONE_SURROGATE",
        "BOM_PREFIX" => "BOM_PREFIX",
        "MIXED_CRLF" => "MIXED_CRLF",
        "RAGGED_COLUMNS" => "RAGGED_COLUMNS",
        "UNCLOSED_QUOTE" => "UNCLOSED_QUOTE",
        "TYPE_DRIFT_SENTINEL" => "TYPE_DRIFT_SENTINEL",
        "TRUNCATED_TRAILER" => "TRUNCATED_TRAILER",
        "WIDE_CELL_TRAP" => "WIDE_CELL_TRAP",
        "WIDE_SCHEMA" => "WIDE_SCHEMA",
        "ENCRYPTED_PARQUET" => "ENCRYPTED_PARQUET",
        "TRUNCATED_SHARDS" => "TRUNCATED_SHARDS",
        "SCHEMA_DRIFT" => "SCHEMA_DRIFT",
        "CORRUPT_FOOTER" => "CORRUPT_FOOTER",
        "CORRUPT_HEADER" => "CORRUPT_HEADER",
        "CORRUPT_BTREE" => "CORRUPT_BTREE",
        "MALFORMED_JSONL" => "MALFORMED_JSONL",
        "WAL_TRUNCATED" => "WAL_TRUNCATED",
        "TRUNCATED_SCHEMA" => "TRUNCATED_SCHEMA",
        _ => "DATA_HAZARD",
    }
}

fn deserialize_xray(b: &[u8]) -> Option<DatasetXray> {
    let mut cur = 0usize;
    let source_label = r_str(b, &mut cur)?;
    let format = r_str(b, &mut cur)?;
    if cur + 8 > b.len() {
        return None;
    }
    let file_bytes = le_u64(b, cur);
    cur += 8;
    let uncompressed_bytes = r_opt_u64(b, &mut cur)?;
    if cur + 4 > b.len() {
        return None;
    }
    let shard_count = le_u32(b, cur) as usize;
    cur += 4;
    let created_by = r_opt_str(b, &mut cur)?;
    let scan_mode = r_str(b, &mut cur)?;
    if cur + 2 > b.len() {
        return None;
    }
    let npk = le_u16(b, cur) as usize;
    cur += 2;
    let mut partition_keys = Vec::with_capacity(npk.min(64));
    for _ in 0..npk {
        partition_keys.push(r_str(b, &mut cur)?);
    }
    if cur + 2 > b.len() {
        return None;
    }
    let nhz = le_u16(b, cur) as usize;
    cur += 2;
    let mut hazards = Vec::with_capacity(nhz.min(64));
    for _ in 0..nhz {
        let code_s = r_str(b, &mut cur)?;
        let sev_s = r_str(b, &mut cur)?;
        let location = r_str(b, &mut cur)?;
        let message = r_str(b, &mut cur)?;
        hazards.push(DataHazard {
            code: static_hazard_code(&code_s),
            severity: if sev_s == "error" { "error" } else { "warn" },
            location,
            message,
        });
    }
    if cur + 2 > b.len() {
        return None;
    }
    let ntbl = le_u16(b, cur) as usize;
    cur += 2;
    let mut tables = Vec::with_capacity(ntbl.min(256));
    for _ in 0..ntbl {
        let name = r_str(b, &mut cur)?;
        let kind = r_str(b, &mut cur)?;
        let row_count = r_opt_u64(b, &mut cur)?;
        let row_count_exact = *b.get(cur)? != 0;
        cur += 1;
        let row_groups_or_pages = r_opt_u64(b, &mut cur)?;
        if cur + 2 > b.len() {
            return None;
        }
        let nix = le_u16(b, cur) as usize;
        cur += 2;
        let mut indexes_or_fks = Vec::with_capacity(nix.min(64));
        for _ in 0..nix {
            indexes_or_fks.push(r_str(b, &mut cur)?);
        }
        if cur + 4 > b.len() {
            return None;
        }
        let ncol = le_u32(b, cur) as usize;
        cur += 4;
        if ncol > 16_384 {
            return None;
        }
        let mut columns = Vec::with_capacity(ncol.min(1024));
        for _ in 0..ncol {
            let cname = r_str(b, &mut cur)?;
            let data_type = r_str(b, &mut cur)?;
            let physical_type = r_opt_str(b, &mut cur)?;
            let flags = *b.get(cur)?;
            cur += 1;
            let codec = r_opt_str(b, &mut cur)?;
            let null_count = r_opt_u64(b, &mut cur)?;
            let null_pct = r_opt_u64(b, &mut cur)?.map(f64::from_bits);
            let approx_distinct = r_opt_u64(b, &mut cur)?;
            let min_val = r_opt_str(b, &mut cur)?;
            let max_val = r_opt_str(b, &mut cur)?;
            let compressed_bytes = r_opt_u64(b, &mut cur)?;
            let uncompressed_bytes = r_opt_u64(b, &mut cur)?;
            columns.push(ColumnXray {
                name: cname,
                data_type,
                physical_type,
                nullable: (flags & 1) != 0,
                is_primary_key: (flags & 2) != 0,
                codec,
                null_count,
                null_pct,
                approx_distinct,
                min_val,
                max_val,
                compressed_bytes,
                uncompressed_bytes,
            });
        }
        if cur + 2 > b.len() {
            return None;
        }
        let nsr = le_u16(b, cur) as usize;
        cur += 2;
        let mut sample_rows = Vec::with_capacity(nsr.min(8));
        for _ in 0..nsr {
            if cur + 4 > b.len() {
                return None;
            }
            let ncell = le_u32(b, cur) as usize;
            cur += 4;
            if ncell > 16_384 {
                return None;
            }
            let mut row = Vec::with_capacity(ncell.min(1024));
            for _ in 0..ncell {
                row.push(r_str(b, &mut cur)?);
            }
            sample_rows.push(row);
        }
        tables.push(TableXray {
            name,
            kind,
            row_count,
            row_count_exact,
            row_groups_or_pages,
            columns,
            indexes_or_fks,
            sample_rows,
        });
    }

    Some(DatasetXray {
        source_label,
        format,
        file_bytes,
        uncompressed_bytes,
        shard_count,
        created_by,
        partition_keys,
        cache_status: "hit".to_string(),
        scan_mode,
        tables,
        hazards,
    })
}
