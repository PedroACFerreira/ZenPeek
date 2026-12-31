//! Authenticated `ZPEEKID1` `< 0.5 ms` dataset fingerprint cache (`~/.cache/zpeek/v1`).
//! Keyed by `(dev, ino, size, mtime_ns, ctime_ns, head_4k_hash, tail_4k_hash, full_flag)`
//! and authenticated with per-user `0600` `SipHash-2-4` key (`zpeek.key`).

use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
};

use crate::{
    auth::{cache_secret_for_dir, rapid_hash64, siphash24_keyed},
    hazards::DataHazard,
    sketch::{ColumnXray, DatasetXray, TableXray},
    sys::{
        FileStamp, atomic_write_private, cache_root_dir, create_private_dir_all, le_u16, le_u32,
        le_u64, open_private_ro,
    },
};

const MAGIC: &[u8; 8] = b"ZPEEKID1";
const VERSION: u32 = 5;
const DEFAULT_MAX_CACHE_MB: u64 = 256;
const MAX_CACHE_FILE_BYTES: u64 = 4 * 1024 * 1024;
const HEADER_LEN: usize = 72;
const MIN_CACHE_FILE_BYTES: u64 = (HEADER_LEN + 8) as u64;

const HAZARD_CODES: &str = "
    EMBEDDED_NUL INVALID_UTF8 LONE_SURROGATE BOM_PREFIX MIXED_CRLF CR_ONLY_LINE_ENDINGS
    RAGGED_COLUMNS UNCLOSED_QUOTE TYPE_DRIFT_SENTINEL TRUNCATED_TRAILER WIDE_CELL_TRAP
    WIDE_SCHEMA ENCRYPTED_PARQUET TRUNCATED_SHARDS SCHEMA_DRIFT CORRUPT_FOOTER
    FOOTER_TOO_LARGE CORRUPT_HEADER CORRUPT_BTREE MALFORMED_JSONL NON_TABULAR_JSON
    NONFINITE_NUMBER LEADING_ZERO_ID WAL_TRUNCATED WAL_UNCHECKPOINTED
    HOT_ROLLBACK_JOURNAL TRUNCATED_SCHEMA DUCKDB_CLI_UNAVAILABLE";

fn cache_entry_path(canon: &Path, full_scan: bool, format_tag: u8) -> Option<(PathBuf, PathBuf)> {
    let root = cache_root_dir()?;
    let ver_h = rapid_hash64(env!("CARGO_PKG_VERSION").as_bytes());
    let h = crate::auth::mix64(
        rapid_hash64(canon.as_os_str().as_encoded_bytes())
            ^ ver_h
            ^ u64::from(format_tag).wrapping_mul(0x517c_c1b7_2722_0a95)
            ^ (if full_scan { 0x9e37_79b9_7f4a_7c15 } else { 0 }),
    );
    Some((root.clone(), root.join(format!("xp-{h:016x}.zpidx"))))
}

fn head_tail_hashes(size: u64, head: &[u8], tail: &[u8]) -> Option<(u64, u64)> {
    let want = (size.min(4096)) as usize;
    if head.len() < want || tail.len() < want {
        return None;
    }
    let hh = rapid_hash64(&head[..want]);
    let th = if size <= 4096 { hh } else { rapid_hash64(&tail[tail.len() - want..]) };
    Some((hh, th))
}

pub fn load_cached_xray(
    display_path: &Path,
    canon: &Path,
    stamp: &FileStamp,
    (head, tail): (&[u8], &[u8]),
    full_scan: bool,
    format_tag: u8,
) -> Option<DatasetXray> {
    if stamp.size == 0 {
        return None;
    }
    let (root, cpath) = cache_entry_path(canon, full_scan, format_tag)?;
    let secret = cache_secret_for_dir(&root)?;
    let (cf, meta) = open_private_ro(&cpath)?;
    if !(MIN_CACHE_FILE_BYTES..=MAX_CACHE_FILE_BYTES).contains(&meta.len()) {
        return None;
    }
    let mut raw = Vec::with_capacity(usize::try_from(meta.len()).ok()?);
    cf.take(MAX_CACHE_FILE_BYTES + 1).read_to_end(&mut raw).ok()?;
    let flags_want = u32::from(full_scan) | (u32::from(format_tag) << 8);
    if !(MIN_CACHE_FILE_BYTES..=MAX_CACHE_FILE_BYTES).contains(&(raw.len() as u64))
        || &raw[0..8] != MAGIC
        || le_u32(&raw, 8) != VERSION
        || le_u32(&raw, 12) != flags_want
    {
        return None;
    }
    let body = &raw[..raw.len() - 8];
    let expected_mac = siphash24_keyed(&secret, body);
    if le_u64(&raw, raw.len() - 8) != expected_mac
        || le_u64(body, 16) != stamp.dev
        || le_u64(body, 24) != stamp.ino
        || le_u64(body, 32) != stamp.size
        || le_u64(body, 40) != stamp.mtime_ns
        || le_u64(body, 48) != stamp.ctime_ns
    {
        return None;
    }
    let (hh, th) = head_tail_hashes(stamp.size, head, tail)?;
    if le_u64(body, 56) != hh || le_u64(body, 64) != th {
        return None;
    }
    let mut xr = deserialize_xray(&body[HEADER_LEN..])?;
    xr.source_label = display_path.display().to_string();
    Some(xr)
}

pub fn save_cached_xray(
    canon: &Path,
    stamp: &FileStamp,
    (head, tail): (&[u8], &[u8]),
    full_scan: bool,
    format_tag: u8,
    xray: &DatasetXray,
) -> Option<()> {
    if stamp.size == 0 {
        return None;
    }
    let (root, cpath) = cache_entry_path(canon, full_scan, format_tag)?;
    create_private_dir_all(&root).ok()?;
    let secret = cache_secret_for_dir(&root)?;
    let (hh, th) = head_tail_hashes(stamp.size, head, tail)?;

    let flags = u32::from(full_scan) | (u32::from(format_tag) << 8);
    let mut buf = Vec::with_capacity(4096);
    buf.extend_from_slice(MAGIC);
    buf.extend_from_slice(&VERSION.to_le_bytes());
    buf.extend_from_slice(&flags.to_le_bytes());
    for v in [stamp.dev, stamp.ino, stamp.size, stamp.mtime_ns, stamp.ctime_ns, hh, th] {
        buf.extend_from_slice(&v.to_le_bytes());
    }
    debug_assert_eq!(buf.len(), HEADER_LEN);

    if !serialize_xray(xray, &mut buf) || (buf.len() + 8) as u64 > MAX_CACHE_FILE_BYTES {
        return None;
    }
    let mac = siphash24_keyed(&secret, &buf);
    buf.extend_from_slice(&mac.to_le_bytes());

    atomic_write_private(&cpath, "zpidx", &buf).ok()?;
    if crate::sys::should_sweep_cache("ZPEEK_CACHE_MAX_MB") {
        enforce_budget(&root);
    }
    Some(())
}

fn enforce_budget(root: &Path) {
    if !crate::sys::is_owned_real_dir(root) {
        return;
    }
    let max_mb = std::env::var_os("ZPEEK_CACHE_MAX_MB")
        .and_then(|s| s.to_str()?.parse::<u64>().ok())
        .unwrap_or(DEFAULT_MAX_CACHE_MB);
    let max_bytes = max_mb.saturating_mul(1024 * 1024);
    let Ok(rd) = fs::read_dir(root) else { return };
    let (mut items, mut total) = (Vec::new(), 0u64);
    for ent in rd.flatten() {
        let p = ent.path();
        if p.extension().and_then(|e| e.to_str()) == Some("zpidx")
            && let Ok(m) = fs::symlink_metadata(&p)
            && !crate::sys::is_symlink_or_reparse(&m)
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

fn w_opt<T>(b: &mut Vec<u8>, v: Option<T>, f: impl FnOnce(&mut Vec<u8>, T)) {
    b.push(u8::from(v.is_some()));
    if let Some(x) = v {
        f(b, x);
    }
}
fn w_opt_str(b: &mut Vec<u8>, v: Option<&str>) {
    w_opt(b, v, w_str);
}
fn w_opt_u64(b: &mut Vec<u8>, v: Option<u64>) {
    w_opt(b, v, |b, x| b.extend_from_slice(&x.to_le_bytes()));
}

struct Dec<'a> {
    b: &'a [u8],
    cur: usize,
}

impl<'a> Dec<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.cur.checked_add(n)?;
        let s = self.b.get(self.cur..end)?;
        self.cur = end;
        Some(s)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        Some(le_u16(self.take(2)?, 0))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(le_u32(self.take(4)?, 0))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(le_u64(self.take(8)?, 0))
    }
    fn str(&mut self) -> Option<String> {
        let n = usize::try_from(self.u32()?).ok()?;
        Some(core::str::from_utf8(self.take(n)?).ok()?.to_string())
    }
    fn opt_str(&mut self) -> Option<Option<String>> {
        if self.u8()? == 0 { Some(None) } else { Some(Some(self.str()?)) }
    }
    fn opt_u64(&mut self) -> Option<Option<u64>> {
        if self.u8()? == 0 { Some(None) } else { Some(Some(self.u64()?)) }
    }
    fn list<T>(
        &mut self,
        n: usize,
        cap: usize,
        mut f: impl FnMut(&mut Self) -> Option<T>,
    ) -> Option<Vec<T>> {
        let rem = self.b.len().saturating_sub(self.cur);
        if n > rem {
            return None;
        }
        let mut out = Vec::with_capacity(n.min(cap).min(rem));
        for _ in 0..n {
            out.push(f(self)?);
        }
        Some(out)
    }
}

fn serialize_xray(x: &DatasetXray, b: &mut Vec<u8>) -> bool {
    const CAP: usize = MAX_CACHE_FILE_BYTES as usize;
    w_str(b, &x.source_label);
    w_str(b, &x.format);
    b.extend_from_slice(&x.file_bytes.to_le_bytes());
    w_opt_u64(b, x.uncompressed_bytes);
    b.extend_from_slice(&(x.shard_count as u32).to_le_bytes());
    w_opt_str(b, x.created_by.as_deref());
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
        if b.len() > CAP {
            return false;
        }
    }
    b.extend_from_slice(&(x.tables.len() as u16).to_le_bytes());
    for t in &x.tables {
        if b.len() > CAP {
            return false;
        }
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
            if b.len() > CAP {
                return false;
            }
            w_str(b, &c.name);
            w_str(b, &c.data_type);
            w_opt_str(b, c.physical_type.as_deref());
            b.push(u8::from(c.nullable) | (u8::from(c.is_primary_key) << 1));
            w_opt_str(b, c.codec.as_deref());
            w_opt_u64(b, c.null_count);
            w_opt_u64(b, c.null_pct.map(f64::to_bits));
            w_opt_u64(b, c.approx_distinct);
            w_opt_str(b, c.min_val.as_deref());
            w_opt_str(b, c.max_val.as_deref());
            w_opt_u64(b, c.compressed_bytes);
            w_opt_u64(b, c.uncompressed_bytes);
        }
        b.extend_from_slice(&(t.sample_rows.len() as u16).to_le_bytes());
        for sr in &t.sample_rows {
            b.extend_from_slice(&(sr.len() as u32).to_le_bytes());
            for cell in sr {
                w_str(b, cell);
                if b.len() > CAP {
                    return false;
                }
            }
        }
    }
    b.len() <= CAP
}

fn deserialize_xray(b: &[u8]) -> Option<DatasetXray> {
    let mut d = Dec { b, cur: 0 };
    let (source_label, format, file_bytes) = (d.str()?, d.str()?, d.u64()?);
    let (uncompressed_bytes, shard_count) = (d.opt_u64()?, d.u32()?);
    let shard_count = usize::try_from(shard_count).ok()?;
    let (created_by, scan_mode) = (d.opt_str()?, d.str()?);
    let npk = usize::from(d.u16()?);
    let partition_keys = d.list(npk, 64, Dec::str)?;
    let nhz = usize::from(d.u16()?);
    let hazards = d.list(nhz, 64, |d| {
        let (code_s, sev_s) = (d.str()?, d.str()?);
        Some(DataHazard {
            code: HAZARD_CODES
                .split_ascii_whitespace()
                .find(|&c| c == code_s)
                .unwrap_or("DATA_HAZARD"),
            severity: if sev_s == "error" { "error" } else { "warn" },
            location: d.str()?,
            message: d.str()?,
        })
    })?;
    let ntbl = usize::from(d.u16()?);
    let tables = d.list(ntbl, 256, |d| {
        let (name, kind, row_count) = (d.str()?, d.str()?, d.opt_u64()?);
        let (row_count_exact, row_groups_or_pages) = (d.u8()? != 0, d.opt_u64()?);
        let nix = usize::from(d.u16()?);
        let indexes_or_fks = d.list(nix, 64, Dec::str)?;
        let ncol = usize::try_from(d.u32()?).ok()?;
        if ncol > 16_384 {
            return None;
        }
        let columns = d.list(ncol, 1024, |d| {
            let (name, data_type, physical_type, flags) =
                (d.str()?, d.str()?, d.opt_str()?, d.u8()?);
            Some(ColumnXray {
                name,
                data_type,
                physical_type,
                nullable: (flags & 1) != 0,
                is_primary_key: (flags & 2) != 0,
                codec: d.opt_str()?,
                null_count: d.opt_u64()?,
                null_pct: d.opt_u64()?.map(f64::from_bits),
                approx_distinct: d.opt_u64()?,
                min_val: d.opt_str()?,
                max_val: d.opt_str()?,
                compressed_bytes: d.opt_u64()?,
                uncompressed_bytes: d.opt_u64()?,
            })
        })?;
        let nsr = usize::from(d.u16()?);
        let sample_rows = d.list(nsr, 8, |d| {
            let ncell = usize::try_from(d.u32()?).ok()?;
            (ncell <= 16_384).then(|| d.list(ncell, 1024, Dec::str))?
        })?;
        Some(TableXray {
            name,
            kind,
            row_count,
            row_count_exact,
            row_groups_or_pages,
            columns,
            indexes_or_fks,
            sample_rows,
        })
    })?;
    if d.cur != d.b.len() {
        return None;
    }

    Some(DatasetXray {
        source_label,
        format,
        file_bytes,
        uncompressed_bytes,
        shard_count,
        created_by,
        partition_keys,
        cache_status: "hit".into(),
        scan_mode,
        tables,
        hazards,
    })
}
