//! Safe zero-copy FlatBuffer reader for Apache Arrow IPC File (`.arrow` / `.feather` v2)
//! and Arrow IPC Stream (`.arrows`), plus read-only DuckDB (`.duckdb`) inspector.

use std::{
    collections::{HashMap, HashSet},
    fs, io,
    path::Path,
    process::{Command, Stdio},
};

use crate::{
    hazards::DataHazard,
    sketch::{ColumnXray, DatasetXray, TableXray},
    sys::{
        clamp_cell_str, le_i32, le_i64, le_u16, le_u32, le_u64, open_regular_ro, pread_full,
        strip_verbatim_prefix,
    },
};

const MAX_ARROW_FOOTER: usize = 4 * 1024 * 1024;
const MAX_ARROW_FIELDS: usize = 2048;

#[derive(Clone, Debug)]
struct ArrowFieldMeta {
    name: String,
    dtype: String,
    type_tag: u8,
    int_bits: i32,
    int_signed: bool,
    fp_prec: i16,
    nullable: bool,
    has_dict_or_children: bool,
    node_offset: usize,
}

type IpcBatchInfo = (u64, Vec<u64>, Option<&'static str>, Vec<(u64, u64)>);

#[derive(Default)]
struct ArrowScanAcc {
    fields: Vec<ArrowFieldMeta>,
    total_rows: u64,
    batches: u64,
    exact: bool,
    null_sums: Vec<u64>,
    null_known: Vec<bool>,
    codec_label: Option<String>,
    sample_rows: Vec<Vec<String>>,
    hazards: Vec<DataHazard>,
}

impl ArrowScanAcc {
    fn new() -> Self {
        Self { exact: true, ..Default::default() }
    }

    fn load_schema(&mut self, buf: &[u8], sp: usize) {
        let (parsed, capped) = parse_fb_schema(buf, sp);
        self.fields = parsed;
        if capped && !self.hazards.iter().any(|h| h.code == "WIDE_SCHEMA") {
            self.hazards.push(DataHazard::warn(
                "WIDE_SCHEMA",
                "Schema",
                format!("Arrow IPC schema exceeds {MAX_ARROW_FIELDS} fields — truncated to {MAX_ARROW_FIELDS} columns to bound RAM < 12 MiB"),
            ));
        }
        self.null_sums = vec![0; self.fields.len()];
        self.null_known = vec![true; self.fields.len()];
    }

    fn absorb_batch(
        &mut self,
        file: &fs::File,
        file_size: u64,
        info: IpcBatchInfo,
        body_off: u64,
        body_len: u64,
    ) {
        let (b_rows, b_nulls, comp, bufs) = info;
        self.total_rows += b_rows;
        self.batches += 1;
        for (i, fm) in self.fields.iter().enumerate() {
            if let (Some(&nc), Some(slot)) =
                (b_nulls.get(fm.node_offset), self.null_sums.get_mut(i))
            {
                *slot += nc;
            } else if let Some(k) = self.null_known.get_mut(i) {
                *k = false;
            }
        }
        if self.codec_label.is_none() {
            self.codec_label = Some(comp.unwrap_or("UNCOMPRESSED").to_string());
        }
        if self.sample_rows.is_empty() && b_rows > 0 && comp.is_none() {
            self.sample_rows = decode_uncompressed_arrow_samples(
                file,
                file_size,
                body_off,
                body_len,
                &self.fields,
                &bufs,
                (b_rows.min(3)) as usize,
            );
        }
    }

    fn finish(
        self,
        path: &Path,
        fmt: &str,
        stem: &str,
        created_by: &str,
        scan_mode: &str,
        file_bytes: u64,
    ) -> DatasetXray {
        let exact = self.exact;
        let total_rows = self.total_rows;
        let columns = self
            .fields
            .into_iter()
            .enumerate()
            .map(|(i, fm)| {
                let nc = (self.null_known.get(i) == Some(&true) && exact)
                    .then(|| self.null_sums.get(i).copied().unwrap_or(0));
                ColumnXray {
                    name: fm.name,
                    data_type: fm.dtype,
                    nullable: fm.nullable,
                    codec: self.codec_label.clone(),
                    null_count: nc,
                    null_pct: nc
                        .filter(|_| total_rows > 0)
                        .map(|v| (v as f64 * 100.0) / (total_rows as f64)),
                    ..Default::default()
                }
            })
            .collect();

        DatasetXray {
            source_label: path.display().to_string(),
            format: fmt.to_string(),
            file_bytes,
            shard_count: 1,
            created_by: Some(created_by.to_string()),
            cache_status: "miss".to_string(),
            scan_mode: scan_mode.to_string(),
            tables: vec![TableXray {
                name: path.file_stem().and_then(|s| s.to_str()).unwrap_or(stem).to_string(),
                kind: "dataset".to_string(),
                row_count: Some(total_rows),
                row_count_exact: exact,
                row_groups_or_pages: Some(self.batches),
                columns,
                sample_rows: self.sample_rows,
                ..Default::default()
            }],
            hazards: self.hazards,
            ..Default::default()
        }
    }
}

pub fn xray_arrow_ipc_file(path: &Path) -> io::Result<DatasetXray> {
    let (file, stamp) = open_regular_ro(path)?;
    let err = |code, loc: &str, msg: String| {
        let hz = vec![DataHazard::err(code, loc, msg)];
        Ok(DatasetXray::empty(path, "arrow_ipc", stamp.size, "footer_zero_scan", hz))
    };
    if stamp.size < 18 {
        return err(
            "TRUNCATED_TRAILER",
            "file",
            format!("Arrow IPC file is only {} bytes", stamp.size),
        );
    }
    let (mut head, mut tail) = ([0u8; 8], [0u8; 10]);
    let _ = pread_full(&file, &mut head, 0)?;
    if &head[0..6] != b"ARROW1" {
        return err("CORRUPT_HEADER", "offset:0", "missing leading `ARROW1` magic".into());
    }
    let _ = pread_full(&file, &mut tail, stamp.size - 10)?;
    if &tail[4..10] != b"ARROW1" {
        return err(
            "TRUNCATED_TRAILER",
            &format!("offset:{}", stamp.size - 6),
            "missing trailing `ARROW1` magic — incomplete or truncated Feather/Arrow write".into(),
        );
    }
    let footer_len = le_i32(&tail, 0);
    if footer_len <= 0
        || (footer_len as usize) > MAX_ARROW_FOOTER
        || (footer_len as u64) + 18 > stamp.size
    {
        return err(
            "CORRUPT_FOOTER",
            "footer_len",
            format!("invalid Arrow IPC footer length ({footer_len})"),
        );
    }

    let flen = footer_len as usize;
    let mut acc = ArrowScanAcc::new();
    let blocks: Vec<(i64, i32, i64)> = {
        let mut fbuf = vec![0u8; flen];
        if pread_full(&file, &mut fbuf, stamp.size - 10 - flen as u64)? < flen {
            return err("TRUNCATED_TRAILER", "footer", "short read on Arrow IPC footer".into());
        }
        let Some(root_pos) = fb_root_table(&fbuf) else {
            return err("CORRUPT_FOOTER", "Footer", "invalid FlatBuffer root offset".into());
        };
        if let Some(sp) = fb_table_field_table(&fbuf, root_pos, 1) {
            acc.load_schema(&fbuf, sp);
        }
        const MAX_BLOCKS: usize = 131_072;
        match fb_map_structs(&fbuf, root_pos, 3, 24, MAX_BLOCKS, |blk| {
            (le_i64(blk, 0), le_i32(blk, 8), le_i64(blk, 16))
        }) {
            Some((parsed, raw_total)) => {
                if raw_total > MAX_BLOCKS {
                    acc.exact = false;
                    acc.hazards.push(DataHazard::warn(
                        "TRUNCATED_TRAILER",
                        "Footer.recordBatches",
                        format!("Arrow IPC footer has {raw_total} RecordBatches — capped at {MAX_BLOCKS} blocks to bound RAM < 12 MiB"),
                    ));
                }
                parsed
            }
            None => Vec::new(),
        }
    };

    let n_blocks = blocks.len() as u64;
    for (b_idx, &(b_off, meta_len, body_len)) in blocks.iter().enumerate() {
        if b_off < 0
            || meta_len <= 0
            || (meta_len as usize) > MAX_ARROW_FOOTER
            || (b_off as u64).checked_add(meta_len as u64).is_none_or(|end| end > stamp.size)
        {
            acc.exact = false;
            if acc.hazards.len() < 16 {
                acc.hazards.push(DataHazard::warn(
                    "TRUNCATED_TRAILER",
                    format!("batch:{b_idx}"),
                    "Arrow IPC RecordBatch metadata block out of bounds or exceeds 4 MiB",
                ));
            }
            continue;
        }
        let mlen = meta_len as usize;
        let mut mbuf = vec![0u8; mlen];
        if pread_full(&file, &mut mbuf, b_off as u64).ok() == Some(mlen)
            && let Some(info) = parse_ipc_message_batch(&mbuf)
        {
            acc.absorb_batch(
                &file,
                stamp.size,
                info,
                (b_off as u64) + (meta_len as u64),
                body_len.max(0) as u64,
            );
        } else {
            acc.exact = false;
        }
    }
    acc.batches = n_blocks;
    Ok(acc.finish(
        path,
        "arrow_ipc",
        "arrow",
        "Apache Arrow IPC v2 / Feather",
        "footer_zero_scan",
        stamp.size,
    ))
}

pub fn xray_arrow_ipc_stream(path: &Path) -> io::Result<DatasetXray> {
    let (file, stamp) = open_regular_ro(path)?;
    let mut acc = ArrowScanAcc::new();
    let (mut pos, mut hit_eos) = (0u64, false);
    let mut hdr8 = [0u8; 8];

    while pos + 8 <= stamp.size && acc.batches < 65_536 {
        if pread_full(&file, &mut hdr8, pos)? < 8 {
            acc.exact = false;
            break;
        }
        let first = le_u32(&hdr8, 0);
        let (meta_len, msg_off) = if first == 0xffff_ffff {
            let ml = le_i32(&hdr8, 4);
            if ml == 0 {
                hit_eos = true;
                pos += 8;
                break;
            }
            (ml, pos + 8)
        } else {
            (first as i32, pos + 4)
        };
        if meta_len <= 0
            || (meta_len as usize) > MAX_ARROW_FOOTER
            || msg_off.saturating_add(meta_len as u64) > stamp.size
        {
            acc.exact = false;
            acc.hazards.push(DataHazard::warn(
                "TRUNCATED_TRAILER",
                format!("offset:{pos}"),
                "truncated or malformed Arrow IPC stream message",
            ));
            break;
        }
        let mut mbuf = vec![0u8; meta_len as usize];
        if pread_full(&file, &mut mbuf, msg_off)? < meta_len as usize {
            acc.exact = false;
            break;
        }
        let Some(mroot) = fb_root_table(&mbuf) else {
            acc.exact = false;
            break;
        };
        let htype = fb_table_u8(&mbuf, mroot, 1).unwrap_or(0);
        let body_len = fb_table_i64(&mbuf, mroot, 3).unwrap_or(0).max(0) as u64;
        let Some(next_pos) = msg_off
            .checked_add(meta_len as u64)
            .and_then(|v| v.checked_add(body_len))
            .filter(|&e| e <= stamp.size)
        else {
            acc.exact = false;
            acc.hazards.push(DataHazard::warn(
                "TRUNCATED_TRAILER",
                format!("offset:{msg_off}"),
                "truncated Arrow IPC stream message body",
            ));
            break;
        };
        if htype == 1
            && let Some(sp) = fb_table_field_table(&mbuf, mroot, 2)
        {
            acc.load_schema(&mbuf, sp);
        } else if htype == 3
            && let Some(info) = parse_ipc_message_batch_inner(&mbuf, mroot)
        {
            acc.absorb_batch(&file, stamp.size, info, msg_off + (meta_len as u64), body_len);
        }
        pos = next_pos;
    }
    if acc.batches >= 65_536 && !hit_eos && pos < stamp.size {
        acc.exact = false;
        acc.hazards.push(DataHazard::warn(
            "TRUNCATED_TRAILER",
            "stream",
            "Arrow IPC stream exceeds 65,536 batches — row count reflects inspected prefix",
        ));
    }
    Ok(acc.finish(
        path,
        "arrow_stream",
        "arrows",
        "Apache Arrow IPC Stream",
        "stream_headers",
        stamp.size,
    ))
}

/// Inspects a `.duckdb` database file (`DUCK` magic at offset `8..12`), resolving `duckdb`
/// strictly via `PATH` (preventing Windows CWD planting) and stripping `\\?\` verbatim prefixes.
pub fn xray_duckdb_file(path: &Path) -> io::Result<DatasetXray> {
    let (file, stamp) = open_regular_ro(path)?;
    let mut hdr = [0u8; 64];
    let got = pread_full(&file, &mut hdr, 0)?;
    if got < 20 || &hdr[8..12] != b"DUCK" {
        let hz = vec![DataHazard::err(
            "CORRUPT_HEADER",
            "offset:8",
            "missing `DUCK` magic signature in `.duckdb` header",
        )];
        return Ok(DatasetXray::empty(path, "duckdb", stamp.size, "header_readonly", hz));
    }
    let storage_ver = le_u64(&hdr, 12);
    let mut tables = Vec::new();
    let abs_path = strip_verbatim_prefix(&fs::canonicalize(path).unwrap_or_else(|_| {
        std::env::current_dir().map_or_else(|_| path.to_path_buf(), |cwd| cwd.join(path))
    }));
    const SQL: &str = "SELECT c.table_name, c.column_name, c.data_type, c.is_nullable, COALESCE(t.estimated_size, 0)::VARCHAR AS est_rows FROM information_schema.columns c LEFT JOIN duckdb_tables() t ON c.table_name = t.table_name WHERE c.table_schema NOT IN ('information_schema','pg_catalog') ORDER BY c.table_name, c.ordinal_position LIMIT 500;";
    if abs_path.is_absolute()
        && let Some(duckdb_bin) = crate::tools::find_companion_bin("duckdb")
        && let Ok(mut child) = Command::new(duckdb_bin)
            .args(["-readonly", "-json"])
            .arg(&abs_path)
            .arg(SQL)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
    {
        use std::io::Read as _;
        let mut raw_out = Vec::new();
        if let Some(so) = child.stdout.take() {
            let _ = so.take(2 * 1024 * 1024).read_to_end(&mut raw_out);
        }
        if child.wait().is_ok_and(|s| s.success()) {
            tables = parse_duckdb_info_columns(&String::from_utf8_lossy(&raw_out));
        }
    }

    Ok(DatasetXray {
        source_label: path.display().to_string(),
        format: "duckdb".to_string(),
        file_bytes: stamp.size,
        shard_count: 1,
        created_by: Some(format!("DuckDB (storage_version={storage_ver})")),
        cache_status: "miss".to_string(),
        scan_mode: "header_readonly".to_string(),
        tables,
        ..Default::default()
    })
}

fn parse_duckdb_info_columns(json_arr: &str) -> Vec<TableXray> {
    let extract = |s: &str, key: &str| -> Option<String> {
        let rest = s[s.find(key)? + key.len()..].trim_start().strip_prefix('"')?;
        Some(rest[..rest.find('"')?].to_string())
    };
    let mut map: Vec<(String, Option<u64>, Vec<ColumnXray>)> = Vec::new();
    for obj in json_arr.split('{').skip(1) {
        let (Some(tname), Some(cname)) =
            (extract(obj, "\"table_name\":"), extract(obj, "\"column_name\":"))
        else {
            continue;
        };
        let dtype = extract(obj, "\"data_type\":").unwrap_or_else(|| "ANY".into());
        let nullable =
            extract(obj, "\"is_nullable\":").is_none_or(|s| !s.eq_ignore_ascii_case("NO"));
        let est_rows = extract(obj, "\"est_rows\":").and_then(|s| s.parse().ok());
        let cols = match map.iter_mut().find(|(n, _, _)| *n == tname) {
            Some(e) => &mut e.2,
            None => {
                map.push((tname, est_rows, Vec::new()));
                &mut map.last_mut().unwrap().2
            }
        };
        cols.push(ColumnXray { name: cname, data_type: dtype, nullable, ..Default::default() });
    }
    map.into_iter()
        .map(|(name, row_count, columns)| TableXray {
            name,
            kind: "table".into(),
            row_count,
            columns,
            ..Default::default()
        })
        .collect()
}

fn fb_root_table(buf: &[u8]) -> Option<usize> {
    (buf.len() >= 8).then(|| le_u32(buf, 0) as usize).filter(|&o| o + 4 <= buf.len())
}

fn fb_slot_offset(buf: &[u8], table_pos: usize, slot: usize) -> Option<usize> {
    if table_pos + 4 > buf.len() {
        return None;
    }
    let vt_pos =
        usize::try_from((table_pos as isize).checked_sub(le_i32(buf, table_pos) as isize)?).ok()?;
    let entry = 4 + slot * 2;
    if vt_pos + 4 > buf.len()
        || entry + 2 > (le_u16(buf, vt_pos) as usize)
        || vt_pos + entry + 2 > buf.len()
    {
        return None;
    }
    let field_rel = le_u16(buf, vt_pos + entry) as usize;
    (field_rel != 0).then(|| table_pos.checked_add(field_rel))?.filter(|&abs| abs <= buf.len())
}

fn fb_deref(buf: &[u8], pos: usize) -> Option<usize> {
    (pos + 4 <= buf.len())
        .then(|| pos.checked_add(le_u32(buf, pos) as usize))?
        .filter(|&t| t <= buf.len())
}

fn fb_table_field_table(buf: &[u8], table_pos: usize, slot: usize) -> Option<usize> {
    fb_deref(buf, fb_slot_offset(buf, table_pos, slot)?)
}

fn fb_slot_bytes(buf: &[u8], table_pos: usize, slot: usize, n: usize) -> Option<&[u8]> {
    let p = fb_slot_offset(buf, table_pos, slot)?;
    buf.get(p..p.checked_add(n)?)
}
fn fb_table_u8(buf: &[u8], t: usize, s: usize) -> Option<u8> {
    fb_slot_bytes(buf, t, s, 1).map(|b| b[0])
}
fn fb_table_i16(buf: &[u8], t: usize, s: usize) -> Option<i16> {
    fb_slot_bytes(buf, t, s, 2).map(|b| i16::from_le_bytes([b[0], b[1]]))
}
fn fb_table_i32(buf: &[u8], t: usize, s: usize) -> Option<i32> {
    fb_slot_bytes(buf, t, s, 4).map(|b| le_i32(b, 0))
}
fn fb_table_i64(buf: &[u8], t: usize, s: usize) -> Option<i64> {
    fb_slot_bytes(buf, t, s, 8).map(|b| le_i64(b, 0))
}

fn fb_table_str(buf: &[u8], table_pos: usize, slot: usize) -> Option<&str> {
    let spos = fb_table_field_table(buf, table_pos, slot)?;
    let len = (spos + 4 <= buf.len()).then(|| le_u32(buf, spos) as usize)?;
    (spos.checked_add(4)?.checked_add(len)? <= buf.len())
        .then(|| core::str::from_utf8(&buf[spos + 4..spos + 4 + len.min(512)]).ok())?
}

fn fb_map_structs<T>(
    buf: &[u8],
    table_pos: usize,
    slot: usize,
    elem_bytes: usize,
    cap: usize,
    mut f: impl FnMut(&[u8]) -> T,
) -> Option<(Vec<T>, usize)> {
    let vpos = fb_table_field_table(buf, table_pos, slot)?;
    let raw_cnt = (vpos + 4 <= buf.len()).then(|| le_u32(buf, vpos) as usize)?;
    let cnt = raw_cnt.min(cap);
    let data_start = vpos + 4;
    if data_start.checked_add(cnt.checked_mul(elem_bytes)?)? > buf.len() {
        return None;
    }
    let out = (0..cnt)
        .map(|i| f(&buf[data_start + i * elem_bytes..data_start + (i + 1) * elem_bytes]))
        .collect();
    Some((out, raw_cnt))
}

fn fb_table_offset_vec(buf: &[u8], table_pos: usize, slot: usize) -> Option<(Vec<usize>, usize)> {
    let vpos = fb_table_field_table(buf, table_pos, slot)?;
    let raw_cnt = (vpos + 4 <= buf.len()).then(|| le_u32(buf, vpos) as usize)?;
    let cnt = raw_cnt.min(MAX_ARROW_FIELDS);
    let data_start = vpos + 4;
    if data_start.checked_add(cnt.checked_mul(4)?)? > buf.len() {
        return None;
    }
    let out = (0..cnt).filter_map(|i| fb_deref(buf, data_start + i * 4)).collect();
    Some((out, raw_cnt))
}

fn fb_field_node_span(
    buf: &[u8],
    field_pos: usize,
    depth: usize,
    memo: &mut HashMap<usize, (usize, bool)>,
    visiting: &mut HashSet<usize>,
    visits: &mut usize,
) -> (usize, bool) {
    if let Some(&cached) = memo.get(&field_pos) {
        return cached;
    }
    if depth > 16 || *visits >= 32_768 || !visiting.insert(field_pos) {
        return (1, true);
    }
    *visits += 1;
    let (children, raw_ch_cnt) = fb_table_offset_vec(buf, field_pos, 5).unwrap_or_default();
    let (mut span, mut truncated) = (1usize, raw_ch_cnt > MAX_ARROW_FIELDS);
    for cp in children {
        let (cs, ct) = fb_field_node_span(buf, cp, depth + 1, memo, visiting, visits);
        (span, truncated) = (span.saturating_add(cs), truncated | ct);
    }
    visiting.remove(&field_pos);
    memo.insert(field_pos, (span, truncated));
    (span, truncated)
}

fn parse_fb_schema(buf: &[u8], schema_pos: usize) -> (Vec<ArrowFieldMeta>, bool) {
    let Some((field_positions, raw_total)) = fb_table_offset_vec(buf, schema_pos, 1) else {
        return (Vec::new(), false);
    };
    let mut schema_capped = raw_total > MAX_ARROW_FIELDS;
    let mut out = Vec::with_capacity(field_positions.len());
    let (mut cum_node_offset, mut offsets_invalid, mut span_visits) = (0usize, false, 0usize);
    let (mut span_memo, mut span_visiting) = (HashMap::new(), HashSet::new());

    for fp in field_positions {
        let node_offset = if offsets_invalid { usize::MAX } else { cum_node_offset };
        if !offsets_invalid {
            let (fspan, ftrunc) = fb_field_node_span(
                buf,
                fp,
                0,
                &mut span_memo,
                &mut span_visiting,
                &mut span_visits,
            );
            if ftrunc {
                (offsets_invalid, schema_capped) = (true, true);
            } else {
                cum_node_offset = cum_node_offset.saturating_add(fspan);
            }
        }
        let name = fb_table_str(buf, fp, 0).unwrap_or("col").to_string();
        let nullable = fb_table_u8(buf, fp, 1).unwrap_or(0) != 0;
        let type_tag = fb_table_u8(buf, fp, 2).unwrap_or(0);
        let type_tbl = fb_table_field_table(buf, fp, 3);
        let has_dict_or_children = fb_slot_offset(buf, fp, 4).is_some()
            || fb_table_offset_vec(buf, fp, 5).is_some_and(|(v, _)| !v.is_empty());
        let (mut int_bits, mut int_signed, mut fp_prec) = (64, true, 0i16);
        let dtype: String = match type_tag {
            2 => {
                if let Some(tp) = type_tbl {
                    int_bits = fb_table_i32(buf, tp, 0).unwrap_or(0);
                    int_signed = fb_table_u8(buf, tp, 1).unwrap_or(0) != 0;
                }
                format!("{}{int_bits}", if int_signed { "int" } else { "uint" })
            }
            3 => {
                fp_prec = type_tbl.and_then(|tp| fb_table_i16(buf, tp, 0)).unwrap_or(0);
                match fp_prec {
                    0 => "float16",
                    1 => "float32",
                    _ => "float64",
                }
                .into()
            }
            8 => {
                let unit = type_tbl.and_then(|tp| fb_table_i16(buf, tp, 0)).unwrap_or(1);
                int_bits = if unit == 0 { 32 } else { 64 };
                if unit == 0 { "date32" } else { "date64" }.into()
            }
            t => match t {
                1 => "null",
                4 => "binary",
                5 => "utf8",
                6 => "bool",
                7 => "decimal",
                9 => "time",
                10 => "timestamp",
                12 | 21 => "list",
                13 => "struct",
                15 => "fixed_binary",
                17 => "map",
                19 => "large_binary",
                20 => "large_utf8",
                24 => "utf8_view",
                _ => "arrow_any",
            }
            .into(),
        };
        out.push(ArrowFieldMeta {
            name,
            dtype,
            type_tag,
            int_bits,
            int_signed,
            fp_prec,
            nullable,
            has_dict_or_children,
            node_offset,
        });
    }
    (out, schema_capped)
}

fn parse_ipc_message_batch(mbuf: &[u8]) -> Option<IpcBatchInfo> {
    let start = if mbuf.len() >= 8 && le_u32(mbuf, 0) == 0xffff_ffff { 8 } else { 4 };
    let slice = mbuf.get(start..)?;
    parse_ipc_message_batch_inner(slice, fb_root_table(slice)?)
}

fn parse_ipc_message_batch_inner(slice: &[u8], mroot: usize) -> Option<IpcBatchInfo> {
    if fb_table_u8(slice, mroot, 1).unwrap_or(0) != 3 {
        return None;
    }
    let rb = fb_table_field_table(slice, mroot, 2)?;
    let length = fb_table_i64(slice, rb, 0).unwrap_or(0).max(0) as u64;
    let nulls = fb_map_structs(slice, rb, 1, 16, 32_768, |n| le_i64(n, 8).max(0) as u64)
        .map_or_else(Vec::new, |(v, _)| v);
    let bufs = fb_map_structs(slice, rb, 2, 16, 32_768, |b| {
        (le_i64(b, 0).max(0) as u64, le_i64(b, 8).max(0) as u64)
    })
    .map_or_else(Vec::new, |(v, _)| v);
    let comp =
        fb_table_field_table(slice, rb, 3).map(|cp| match fb_table_u8(slice, cp, 0).unwrap_or(0) {
            0 => "LZ4_FRAME",
            1 => "ZSTD",
            _ => "COMPRESSED",
        });
    Some((length, nulls, comp, bufs))
}

fn decode_uncompressed_arrow_samples(
    file: &fs::File,
    file_len: u64,
    body_off: u64,
    body_len: u64,
    fields: &[ArrowFieldMeta],
    bufs: &[(u64, u64)],
    want: usize,
) -> Vec<Vec<String>> {
    if want == 0
        || fields.is_empty()
        || body_off.checked_add(body_len).is_none_or(|end| end > file_len)
    {
        return Vec::new();
    }
    let mut buf_idx = 0usize;
    let mut per_col: Vec<Vec<String>> = Vec::with_capacity(fields.len());

    for fm in fields.iter().take(16) {
        let nb = if fm.has_dict_or_children {
            usize::MAX
        } else {
            match fm.type_tag {
                1 => 0,
                2 | 3 | 6 | 8 | 10 => 2,
                5 | 4 | 20 | 19 => 3,
                _ => usize::MAX,
            }
        };
        if nb == usize::MAX || buf_idx + nb > bufs.len() {
            per_col.push(vec!["…".into(); want]);
            break;
        }
        let col_bufs = &bufs[buf_idx..buf_idx + nb];
        buf_idx += nb;
        let vals = if fm.type_tag == 1 {
            vec!["NULL".into(); want]
        } else {
            decode_one_arrow_col(file, body_off, body_len, fm, col_bufs, want).unwrap_or_default()
        };
        per_col.push(vals);
    }
    crate::sketch::transpose_col_samples(&per_col, want, fields.len())
}

fn decode_one_arrow_col(
    file: &fs::File,
    body_off: u64,
    body_len: u64,
    fm: &ArrowFieldMeta,
    col_bufs: &[(u64, u64)],
    want: usize,
) -> Option<Vec<String>> {
    if col_bufs.iter().any(|&(off, sz)| off.saturating_add(sz) > body_len) {
        return None;
    }
    let mut valid_byte = [0xffu8; 1];
    if col_bufs[0].1 > 0 {
        let _ = pread_full(file, &mut valid_byte, body_off + col_bufs[0].0).ok()?;
    }
    let is_valid = |r: usize| ((valid_byte[0] >> r) & 1) != 0;

    let read_exact_at = |off: u64, n: usize| -> Option<Vec<u8>> {
        let mut b = vec![0u8; n];
        (pread_full(file, &mut b, off).ok()? >= n).then_some(b)
    };
    let mut out = Vec::with_capacity(want);
    match fm.type_tag {
        6 => {
            let db = read_exact_at(body_off + col_bufs[1].0, 1)?;
            for r in 0..want {
                out.push(if !is_valid(r) {
                    "NULL".into()
                } else {
                    (((db[0] >> r) & 1) != 0).to_string()
                });
            }
        }
        2 | 8 | 10 => {
            if !matches!(fm.int_bits, 8 | 16 | 32 | 64) {
                return None;
            }
            let w = (fm.int_bits as usize) / 8;
            let db = read_exact_at(body_off + col_bufs[1].0, w * want)?;
            for r in 0..want {
                if !is_valid(r) {
                    out.push("NULL".into());
                    continue;
                }
                let s = &db[r * w..(r + 1) * w];
                out.push(match (w, fm.int_signed) {
                    (1, true) => (s[0] as i8).to_string(),
                    (1, false) => s[0].to_string(),
                    (2, true) => i16::from_le_bytes([s[0], s[1]]).to_string(),
                    (2, false) => le_u16(s, 0).to_string(),
                    (4, true) => le_i32(s, 0).to_string(),
                    (4, false) => le_u32(s, 0).to_string(),
                    (8, true) => le_i64(s, 0).to_string(),
                    _ => le_u64(s, 0).to_string(),
                });
            }
        }
        3 => {
            let w = match fm.fp_prec {
                0 => 2,
                1 => 4,
                _ => 8,
            };
            let db = read_exact_at(body_off + col_bufs[1].0, w * want)?;
            for r in 0..want {
                out.push(if !is_valid(r) {
                    "NULL".into()
                } else if w == 2 {
                    format!("{:.4}", f16_to_f32(le_u16(&db, r * 2)))
                } else if w == 4 {
                    format!("{:.4}", f32::from_le_bytes(db[r * 4..r * 4 + 4].try_into().unwrap()))
                } else {
                    format!("{:.4}", f64::from_le_bytes(db[r * 8..r * 8 + 8].try_into().unwrap()))
                });
            }
        }
        5 | 4 | 20 | 19 => {
            let off_w = if matches!(fm.type_tag, 5 | 4) { 4usize } else { 8usize };
            let ob = read_exact_at(body_off + col_bufs[1].0, (want + 1) * off_w)?;
            let read_off = |i: usize| {
                if off_w == 4 {
                    le_i32(&ob, i * 4).max(0) as u64
                } else {
                    le_i64(&ob, i * 8).max(0) as u64
                }
            };
            let (o0, o_end) = (read_off(0), read_off(want));
            let mut str_buf = vec![0u8; o_end.saturating_sub(o0).min(16 * 1024) as usize];
            let _ = pread_full(file, &mut str_buf, body_off + col_bufs[2].0 + o0).ok()?;
            for r in 0..want {
                let (a, b) = (
                    read_off(r).saturating_sub(o0) as usize,
                    read_off(r + 1).saturating_sub(o0) as usize,
                );
                out.push(if !is_valid(r) {
                    "NULL".into()
                } else if b <= str_buf.len() && a <= b {
                    clamp_cell_str(&String::from_utf8_lossy(&str_buf[a..b]), 40)
                } else {
                    "…".into()
                });
            }
        }
        _ => return None,
    }
    Some(out)
}

fn f16_to_f32(bits: u16) -> f32 {
    let (sign, exp, mant) =
        (u32::from(bits >> 15) << 31, u32::from((bits >> 10) & 0x1f), u32::from(bits & 0x03ff));
    if exp == 0 {
        if mant == 0 {
            return f32::from_bits(sign);
        }
        let mag = (mant as f32) * f32::from_bits(0x3380_0000);
        return if sign != 0 { -mag } else { mag };
    }
    f32::from_bits(if exp == 31 {
        sign | (0xff << 23) | (mant << 13)
    } else {
        sign | ((exp + 112) << 23) | (mant << 13)
    })
}
