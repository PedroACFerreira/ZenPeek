//! Safe zero-copy FlatBuffer reader for Apache Arrow IPC File (`.arrow` / `.feather` v2)
//! and Arrow IPC Stream (`.arrows`), plus read-only DuckDB (`.duckdb`) inspector.

use std::{
    fs, io,
    path::Path,
    process::{Command, Stdio},
};

use crate::{
    hazards::DataHazard,
    sketch::{ColumnXray, DatasetXray, TableXray},
    sys::{clamp_cell_str, le_i32, le_i64, le_u16, le_u32, open_regular_ro, pread_full},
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

pub fn xray_arrow_ipc_file(path: &Path) -> io::Result<DatasetXray> {
    let (file, stamp) = open_regular_ro(path)?;
    let mut hazards = Vec::new();
    if stamp.size < 18 {
        hazards.push(DataHazard::err(
            "TRUNCATED_TRAILER",
            "file",
            format!("Arrow IPC file is only {} bytes", stamp.size),
        ));
        return Ok(empty_arrow_xray(path, "arrow_ipc", stamp.size, hazards));
    }

    let mut head = [0u8; 8];
    let _ = pread_full(&file, &mut head, 0)?;
    if &head[0..6] != b"ARROW1" {
        hazards.push(DataHazard::err(
            "CORRUPT_HEADER",
            "offset:0",
            "missing leading `ARROW1` magic",
        ));
        return Ok(empty_arrow_xray(path, "arrow_ipc", stamp.size, hazards));
    }

    let mut tail = [0u8; 10];
    let _ = pread_full(&file, &mut tail, stamp.size - 10)?;
    if &tail[4..10] != b"ARROW1" {
        hazards.push(DataHazard::err(
            "TRUNCATED_TRAILER",
            format!("offset:{}", stamp.size - 6),
            "missing trailing `ARROW1` magic — incomplete or truncated Feather/Arrow write",
        ));
        return Ok(empty_arrow_xray(path, "arrow_ipc", stamp.size, hazards));
    }

    let footer_len = le_i32(&tail, 0);
    if footer_len <= 0
        || (footer_len as usize) > MAX_ARROW_FOOTER
        || (footer_len as u64) + 18 > stamp.size
    {
        hazards.push(DataHazard::err(
            "CORRUPT_FOOTER",
            "footer_len",
            format!("invalid Arrow IPC footer length ({footer_len})"),
        ));
        return Ok(empty_arrow_xray(path, "arrow_ipc", stamp.size, hazards));
    }

    let flen = footer_len as usize;
    let mut fields = Vec::new();
    let mut blocks: Vec<(i64, i32, i64)> = Vec::new();
    let mut all_batches_exact = true;
    {
        let mut fbuf = vec![0u8; flen];
        let f_off = stamp.size - 10 - flen as u64;
        if pread_full(&file, &mut fbuf, f_off)? < flen {
            hazards.push(DataHazard::err(
                "TRUNCATED_TRAILER",
                "footer",
                "short read on Arrow IPC footer",
            ));
            return Ok(empty_arrow_xray(path, "arrow_ipc", stamp.size, hazards));
        }

        let Some(root_pos) = fb_root_table(&fbuf) else {
            hazards.push(DataHazard::err(
                "CORRUPT_FOOTER",
                "Footer",
                "invalid FlatBuffer root offset",
            ));
            return Ok(empty_arrow_xray(path, "arrow_ipc", stamp.size, hazards));
        };

        if let Some(sp) = fb_table_field_table(&fbuf, root_pos, 1) {
            let (parsed_fields, schema_capped) = parse_fb_schema(&fbuf, sp);
            fields = parsed_fields;
            if schema_capped {
                hazards.push(DataHazard::warn(
                    "WIDE_SCHEMA",
                    "Schema",
                    format!(
                        "Arrow IPC schema exceeds {MAX_ARROW_FIELDS} fields — truncated to {MAX_ARROW_FIELDS} columns to bound RAM < 12 MiB"
                    ),
                ));
            }
        }

        // `recordBatches: [Block]` at slot 3 (each `Block` is a 24-byte inline struct).
        // Parse `(offset, meta_len, body_len)` directly without allocating `Vec<&[u8]>` and drop `fbuf`!
        const MAX_ARROW_BLOCKS: usize = 131_072;
        if let Some((parsed_blocks, raw_total)) =
            fb_read_block_tuples(&fbuf, root_pos, 3, MAX_ARROW_BLOCKS)
        {
            if raw_total > MAX_ARROW_BLOCKS {
                all_batches_exact = false;
                hazards.push(DataHazard::warn(
                    "TRUNCATED_TRAILER",
                    "Footer.recordBatches",
                    format!(
                        "Arrow IPC footer has {raw_total} RecordBatches — capped at {MAX_ARROW_BLOCKS} blocks to bound RAM < 12 MiB"
                    ),
                ));
            }
            blocks = parsed_blocks;
        }
    }

    let mut total_rows = 0u64;
    let mut null_sums = vec![0u64; fields.len()];
    let mut null_known = vec![true; fields.len()];
    let mut codec_label: Option<String> = None;
    let mut sample_rows: Vec<Vec<String>> = Vec::new();

    for (b_idx, &(b_off, meta_len, body_len)) in blocks.iter().enumerate() {
        if b_off < 0
            || meta_len <= 0
            || (meta_len as usize) > MAX_ARROW_FOOTER
            || (b_off as u64).checked_add(meta_len as u64).is_none_or(|end| end > stamp.size)
        {
            all_batches_exact = false;
            if hazards.len() < 16 {
                hazards.push(DataHazard::warn(
                    "TRUNCATED_TRAILER",
                    format!("batch:{b_idx}"),
                    "Arrow IPC RecordBatch metadata block out of bounds or exceeds 4 MiB",
                ));
            }
            continue;
        }
        let mlen = meta_len as usize;
        let mut mbuf = vec![0u8; mlen];
        if pread_full(&file, &mut mbuf, b_off as u64).ok() != Some(mlen) {
            all_batches_exact = false;
            continue;
        }
        if let Some((batch_rows, batch_nulls, comp_codec, bufs)) = parse_ipc_message_batch(&mbuf) {
            total_rows += batch_rows;
            for (i, fm) in fields.iter().enumerate() {
                if let Some(&nc) = batch_nulls.get(fm.node_offset) {
                    null_sums[i] += nc;
                } else {
                    null_known[i] = false;
                }
            }
            if codec_label.is_none() {
                codec_label = Some(comp_codec.unwrap_or("UNCOMPRESSED").to_string());
            }
            if b_idx == 0 && sample_rows.is_empty() && batch_rows > 0 && comp_codec.is_none() {
                let body_off = (b_off as u64) + (meta_len as u64);
                sample_rows = decode_uncompressed_arrow_samples(
                    &file,
                    stamp.size,
                    body_off,
                    body_len.max(0) as u64,
                    &fields,
                    &bufs,
                    (batch_rows.min(3)) as usize,
                );
            }
        } else {
            all_batches_exact = false;
        }
    }

    let columns = fields
        .into_iter()
        .enumerate()
        .map(|(i, fm)| {
            let known = null_known.get(i).copied().unwrap_or(false) && all_batches_exact;
            let nc = known.then(|| null_sums.get(i).copied().unwrap_or(0));
            ColumnXray {
                name: fm.name,
                data_type: fm.dtype,
                physical_type: None,
                nullable: fm.nullable,
                is_primary_key: false,
                codec: codec_label.clone(),
                null_count: nc,
                null_pct: nc
                    .filter(|_| total_rows > 0)
                    .map(|v| (v as f64 * 100.0) / (total_rows as f64)),
                approx_distinct: None,
                min_val: None,
                max_val: None,
                compressed_bytes: None,
                uncompressed_bytes: None,
            }
        })
        .collect();

    Ok(DatasetXray {
        source_label: path.display().to_string(),
        format: "arrow_ipc".to_string(),
        file_bytes: stamp.size,
        uncompressed_bytes: None,
        shard_count: 1,
        created_by: Some("Apache Arrow IPC v2 / Feather".to_string()),
        partition_keys: Vec::new(),
        cache_status: "miss".to_string(),
        scan_mode: "footer_zero_scan".to_string(),
        tables: vec![TableXray {
            name: path.file_stem().and_then(|s| s.to_str()).unwrap_or("arrow").to_string(),
            kind: "dataset".to_string(),
            row_count: Some(total_rows),
            row_count_exact: all_batches_exact,
            row_groups_or_pages: Some(blocks.len() as u64),
            columns,
            indexes_or_fks: Vec::new(),
            sample_rows,
        }],
        hazards,
    })
}

pub fn xray_arrow_ipc_stream(path: &Path) -> io::Result<DatasetXray> {
    let (file, stamp) = open_regular_ro(path)?;
    let mut hazards = Vec::new();
    let mut pos = 0u64;
    let mut fields: Vec<ArrowFieldMeta> = Vec::new();
    let mut total_rows = 0u64;
    let mut batches = 0u64;
    let mut null_sums: Vec<u64> = Vec::new();
    let mut null_known: Vec<bool> = Vec::new();
    let mut stream_exact = true;
    let mut hit_eos = false;
    let mut codec_label: Option<String> = None;
    let mut sample_rows: Vec<Vec<String>> = Vec::new();
    let mut hdr8 = [0u8; 8];

    while pos + 8 <= stamp.size && batches < 65_536 {
        if pread_full(&file, &mut hdr8, pos)? < 8 {
            stream_exact = false;
            break;
        }
        let first = le_u32(&hdr8, 0);
        let (meta_len, msg_off) = if first == 0xffff_ffff {
            let ml = le_i32(&hdr8, 4);
            if ml == 0 {
                // Clean EOS `[0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0]`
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
            stream_exact = false;
            hazards.push(DataHazard::warn(
                "TRUNCATED_TRAILER",
                format!("offset:{pos}"),
                "truncated or malformed Arrow IPC stream message",
            ));
            break;
        }
        let mut mbuf = vec![0u8; meta_len as usize];
        if pread_full(&file, &mut mbuf, msg_off)? < meta_len as usize {
            stream_exact = false;
            break;
        }
        if let Some(mroot) = fb_root_table(&mbuf) {
            let htype = fb_table_u8(&mbuf, mroot, 1).unwrap_or(0);
            let body_len = fb_table_i64(&mbuf, mroot, 3).unwrap_or(0).max(0) as u64;
            let Some(next_pos) = msg_off
                .checked_add(meta_len as u64)
                .and_then(|v| v.checked_add(body_len))
                .filter(|&end| end <= stamp.size)
            else {
                stream_exact = false;
                hazards.push(DataHazard::warn(
                    "TRUNCATED_TRAILER",
                    format!("offset:{msg_off}"),
                    "truncated Arrow IPC stream message body",
                ));
                break;
            };
            if htype == 1
                && let Some(sp) = fb_table_field_table(&mbuf, mroot, 2)
            {
                let (parsed_fields, schema_capped) = parse_fb_schema(&mbuf, sp);
                fields = parsed_fields;
                if schema_capped && !hazards.iter().any(|h| h.code == "WIDE_SCHEMA") {
                    hazards.push(DataHazard::warn(
                        "WIDE_SCHEMA",
                        "Schema",
                        format!(
                            "Arrow IPC stream schema exceeds {MAX_ARROW_FIELDS} fields — truncated to {MAX_ARROW_FIELDS} columns"
                        ),
                    ));
                }
                null_sums.resize(fields.len(), 0);
                null_known.resize(fields.len(), true);
            } else if htype == 3
                && let Some((b_rows, b_nulls, comp, bufs)) =
                    parse_ipc_message_batch_inner(&mbuf, mroot)
            {
                total_rows += b_rows;
                batches += 1;
                for (i, fm) in fields.iter().enumerate() {
                    if let Some(&nc) = b_nulls.get(fm.node_offset) {
                        null_sums[i] += nc;
                    } else if let Some(k) = null_known.get_mut(i) {
                        *k = false;
                    }
                }
                if codec_label.is_none() {
                    codec_label = Some(comp.unwrap_or("UNCOMPRESSED").to_string());
                }
                if sample_rows.is_empty() && b_rows > 0 && comp.is_none() {
                    let body_off = msg_off + (meta_len as u64);
                    sample_rows = decode_uncompressed_arrow_samples(
                        &file,
                        stamp.size,
                        body_off,
                        body_len,
                        &fields,
                        &bufs,
                        (b_rows.min(3)) as usize,
                    );
                }
            }
            pos = next_pos;
        } else {
            stream_exact = false;
            break;
        }
    }
    if batches >= 65_536 && !hit_eos && pos < stamp.size {
        stream_exact = false;
        hazards.push(DataHazard::warn(
            "TRUNCATED_TRAILER",
            "stream",
            "Arrow IPC stream exceeds 65,536 batches — row count reflects inspected prefix",
        ));
    }

    let columns = fields
        .into_iter()
        .enumerate()
        .map(|(i, fm)| {
            let known = null_known.get(i).copied().unwrap_or(false) && stream_exact;
            let nc = known.then(|| null_sums.get(i).copied().unwrap_or(0));
            ColumnXray {
                name: fm.name,
                data_type: fm.dtype,
                physical_type: None,
                nullable: fm.nullable,
                is_primary_key: false,
                codec: codec_label.clone(),
                null_count: nc,
                null_pct: nc
                    .filter(|_| total_rows > 0)
                    .map(|v| (v as f64 * 100.0) / (total_rows as f64)),
                approx_distinct: None,
                min_val: None,
                max_val: None,
                compressed_bytes: None,
                uncompressed_bytes: None,
            }
        })
        .collect();

    Ok(DatasetXray {
        source_label: path.display().to_string(),
        format: "arrow_stream".to_string(),
        file_bytes: stamp.size,
        uncompressed_bytes: None,
        shard_count: 1,
        created_by: Some("Apache Arrow IPC Stream".to_string()),
        partition_keys: Vec::new(),
        cache_status: "miss".to_string(),
        scan_mode: "stream_headers".to_string(),
        tables: vec![TableXray {
            name: path.file_stem().and_then(|s| s.to_str()).unwrap_or("arrows").to_string(),
            kind: "dataset".to_string(),
            row_count: Some(total_rows),
            row_count_exact: stream_exact,
            row_groups_or_pages: Some(batches),
            columns,
            indexes_or_fks: Vec::new(),
            sample_rows,
        }],
        hazards,
    })
}

/// Inspects a `.duckdb` database file (`DUCK` magic at offset `8..12`), using read-only `duckdb -json`
/// bridge if `duckdb` CLI is installed on `PATH`, or reporting header metadata cleanly otherwise.
pub fn xray_duckdb_file(path: &Path) -> io::Result<DatasetXray> {
    let (file, stamp) = open_regular_ro(path)?;
    let mut hazards = Vec::new();
    let mut hdr = [0u8; 64];
    let got = pread_full(&file, &mut hdr, 0)?;
    if got < 20 || &hdr[8..12] != b"DUCK" {
        hazards.push(DataHazard::err(
            "CORRUPT_HEADER",
            "offset:8",
            "missing `DUCK` magic signature in `.duckdb` header",
        ));
        return Ok(empty_arrow_xray(path, "duckdb", stamp.size, hazards));
    }
    let storage_ver = crate::sys::le_u64(&hdr, 12);

    // Optional read-only bridge to `duckdb` CLI (`-readonly -json`) using canonical absolute path
    // so `-`-prefixed filenames cannot be parsed as `duckdb` CLI flags!
    let mut tables = Vec::new();
    let abs_path = fs::canonicalize(path).unwrap_or_else(|_| {
        std::env::current_dir().map_or_else(|_| path.to_path_buf(), |cwd| cwd.join(path))
    });
    if abs_path.is_absolute()
        && let Ok(mut child) = Command::new("duckdb")
            .arg("-readonly")
            .arg("-json")
            .arg(&abs_path)
            .arg("SELECT c.table_name, c.column_name, c.data_type, c.is_nullable, COALESCE(t.estimated_size, 0)::VARCHAR AS est_rows FROM information_schema.columns c LEFT JOIN duckdb_tables() t ON c.table_name = t.table_name WHERE c.table_schema NOT IN ('information_schema','pg_catalog') ORDER BY c.table_name, c.ordinal_position LIMIT 500;")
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
            let text = String::from_utf8_lossy(&raw_out);
            tables = parse_duckdb_info_columns(&text);
        }
    }

    Ok(DatasetXray {
        source_label: path.display().to_string(),
        format: "duckdb".to_string(),
        file_bytes: stamp.size,
        uncompressed_bytes: None,
        shard_count: 1,
        created_by: Some(format!("DuckDB (storage_version={storage_ver})")),
        partition_keys: Vec::new(),
        cache_status: "miss".to_string(),
        scan_mode: "header_readonly".to_string(),
        tables,
        hazards,
    })
}

fn parse_duckdb_info_columns(json_arr: &str) -> Vec<TableXray> {
    let mut map: Vec<(String, Option<u64>, Vec<ColumnXray>)> = Vec::new();
    for obj in json_arr.split('{').skip(1) {
        let Some(tname) = extract_json_str_prop(obj, "\"table_name\":") else { continue };
        let Some(cname) = extract_json_str_prop(obj, "\"column_name\":") else { continue };
        let dtype = extract_json_str_prop(obj, "\"data_type\":").unwrap_or_else(|| "ANY".into());
        let nullable = extract_json_str_prop(obj, "\"is_nullable\":")
            .is_none_or(|s| !s.eq_ignore_ascii_case("NO"));
        let est_rows =
            extract_json_str_prop(obj, "\"est_rows\":").and_then(|s| s.parse::<u64>().ok());
        let entry = match map.iter_mut().find(|(n, _, _)| *n == tname) {
            Some(e) => &mut e.2,
            None => {
                map.push((tname, est_rows, Vec::new()));
                &mut map.last_mut().unwrap().2
            }
        };
        entry.push(ColumnXray {
            name: cname,
            data_type: dtype,
            physical_type: None,
            nullable,
            is_primary_key: false,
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
    map.into_iter()
        .map(|(name, row_count, columns)| TableXray {
            name,
            kind: "table".to_string(),
            row_count,
            row_count_exact: false,
            row_groups_or_pages: None,
            columns,
            indexes_or_fks: Vec::new(),
            sample_rows: Vec::new(),
        })
        .collect()
}

fn extract_json_str_prop(s: &str, key: &str) -> Option<String> {
    let idx = s.find(key)? + key.len();
    let rest = s[idx..].trim_start();
    if !rest.starts_with('"') {
        return None;
    }
    let end = rest[1..].find('"')?;
    Some(rest[1..1 + end].to_string())
}

fn empty_arrow_xray(path: &Path, fmt: &str, size: u64, hazards: Vec<DataHazard>) -> DatasetXray {
    DatasetXray {
        source_label: path.display().to_string(),
        format: fmt.to_string(),
        file_bytes: size,
        uncompressed_bytes: None,
        shard_count: 1,
        created_by: None,
        partition_keys: Vec::new(),
        cache_status: "none".to_string(),
        scan_mode: "footer_zero_scan".to_string(),
        tables: Vec::new(),
        hazards,
    }
}

// ============================================================================
// Bounds-checked FlatBuffers Navigation Helpers
// ============================================================================

fn fb_root_table(buf: &[u8]) -> Option<usize> {
    if buf.len() < 8 {
        return None;
    }
    let off = le_u32(buf, 0) as usize;
    (off + 4 <= buf.len()).then_some(off)
}

fn fb_slot_offset(buf: &[u8], table_pos: usize, slot: usize) -> Option<usize> {
    if table_pos + 4 > buf.len() {
        return None;
    }
    let vt_rel = le_i32(buf, table_pos);
    let vt_pos = (table_pos as isize).checked_sub(vt_rel as isize)?;
    if vt_pos < 0 {
        return None;
    }
    let vt_pos = vt_pos as usize;
    if vt_pos + 4 > buf.len() {
        return None;
    }
    let vt_len = le_u16(buf, vt_pos) as usize;
    let entry = 4 + slot * 2;
    if entry + 2 > vt_len || vt_pos + entry + 2 > buf.len() {
        return None;
    }
    let field_rel = le_u16(buf, vt_pos + entry) as usize;
    if field_rel == 0 {
        return None;
    }
    let abs = table_pos.checked_add(field_rel)?;
    (abs <= buf.len()).then_some(abs)
}

fn fb_deref(buf: &[u8], pos: usize) -> Option<usize> {
    if pos + 4 > buf.len() {
        return None;
    }
    let rel = le_u32(buf, pos) as usize;
    let target = pos.checked_add(rel)?;
    (target <= buf.len()).then_some(target)
}

fn fb_table_field_table(buf: &[u8], table_pos: usize, slot: usize) -> Option<usize> {
    let fpos = fb_slot_offset(buf, table_pos, slot)?;
    fb_deref(buf, fpos)
}

fn fb_table_u8(buf: &[u8], table_pos: usize, slot: usize) -> Option<u8> {
    let fpos = fb_slot_offset(buf, table_pos, slot)?;
    buf.get(fpos).copied()
}

fn fb_table_i16(buf: &[u8], table_pos: usize, slot: usize) -> Option<i16> {
    let fpos = fb_slot_offset(buf, table_pos, slot)?;
    (fpos + 2 <= buf.len()).then(|| i16::from_le_bytes([buf[fpos], buf[fpos + 1]]))
}

fn fb_table_i32(buf: &[u8], table_pos: usize, slot: usize) -> Option<i32> {
    let fpos = fb_slot_offset(buf, table_pos, slot)?;
    (fpos + 4 <= buf.len()).then(|| le_i32(buf, fpos))
}

fn fb_table_i64(buf: &[u8], table_pos: usize, slot: usize) -> Option<i64> {
    let fpos = fb_slot_offset(buf, table_pos, slot)?;
    (fpos + 8 <= buf.len()).then(|| le_i64(buf, fpos))
}

fn fb_table_str(buf: &[u8], table_pos: usize, slot: usize) -> Option<&str> {
    let spos = fb_table_field_table(buf, table_pos, slot)?;
    if spos + 4 > buf.len() {
        return None;
    }
    let len = le_u32(buf, spos) as usize;
    let end = spos.checked_add(4)?.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    let capped = len.min(512);
    core::str::from_utf8(&buf[spos + 4..spos + 4 + capped]).ok()
}

fn fb_table_struct_vec(
    buf: &[u8],
    table_pos: usize,
    slot: usize,
    elem_bytes: usize,
) -> Option<Vec<&[u8]>> {
    fb_table_struct_vec_counted(buf, table_pos, slot, elem_bytes, 32_768).map(|(v, _)| v)
}

fn fb_table_struct_vec_counted(
    buf: &[u8],
    table_pos: usize,
    slot: usize,
    elem_bytes: usize,
    cap: usize,
) -> Option<(Vec<&[u8]>, usize)> {
    let vpos = fb_table_field_table(buf, table_pos, slot)?;
    if vpos + 4 > buf.len() {
        return None;
    }
    let raw_cnt = le_u32(buf, vpos) as usize;
    let cnt = raw_cnt.min(cap);
    let data_start = vpos + 4;
    let total = cnt.checked_mul(elem_bytes)?;
    if data_start.checked_add(total)? > buf.len() {
        return None;
    }
    let mut out = Vec::with_capacity(cnt.min(512));
    for i in 0..cnt {
        let s = data_start + i * elem_bytes;
        out.push(&buf[s..s + elem_bytes]);
    }
    Some((out, raw_cnt))
}

fn fb_table_offset_vec(buf: &[u8], table_pos: usize, slot: usize) -> Option<(Vec<usize>, usize)> {
    let vpos = fb_table_field_table(buf, table_pos, slot)?;
    if vpos + 4 > buf.len() {
        return None;
    }
    let raw_cnt = le_u32(buf, vpos) as usize;
    let cnt = raw_cnt.min(MAX_ARROW_FIELDS);
    let data_start = vpos + 4;
    if data_start.checked_add(cnt.checked_mul(4)?)? > buf.len() {
        return None;
    }
    let mut out = Vec::with_capacity(cnt.min(256));
    for i in 0..cnt {
        if let Some(t) = fb_deref(buf, data_start + i * 4) {
            out.push(t);
        }
    }
    Some((out, raw_cnt))
}

type ArrowBlockTuple = (i64, i32, i64);

fn fb_read_block_tuples(
    buf: &[u8],
    table_pos: usize,
    slot: usize,
    cap: usize,
) -> Option<(Vec<ArrowBlockTuple>, usize)> {
    let vpos = fb_table_field_table(buf, table_pos, slot)?;
    if vpos + 4 > buf.len() {
        return None;
    }
    let raw_cnt = le_u32(buf, vpos) as usize;
    let cnt = raw_cnt.min(cap);
    let data_start = vpos + 4;
    let total = cnt.checked_mul(24)?;
    if data_start.checked_add(total)? > buf.len() {
        return None;
    }
    let mut out = Vec::with_capacity(cnt.min(512));
    for i in 0..cnt {
        let s = data_start + i * 24;
        let blk = &buf[s..s + 24];
        out.push((le_i64(blk, 0), le_i32(blk, 8), le_i64(blk, 16)));
    }
    Some((out, raw_cnt))
}

fn fb_field_node_span(
    buf: &[u8],
    field_pos: usize,
    depth: usize,
    memo: &mut std::collections::HashMap<usize, (usize, bool)>,
    visiting: &mut std::collections::HashSet<usize>,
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
    let mut truncated = raw_ch_cnt > MAX_ARROW_FIELDS;
    let mut span = 1usize;
    for cp in children {
        let (cs, ct) = fb_field_node_span(buf, cp, depth + 1, memo, visiting, visits);
        span = span.saturating_add(cs);
        truncated |= ct;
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
    let mut cum_node_offset = 0usize;
    let mut offsets_invalid = false;
    let mut span_memo = std::collections::HashMap::new();
    let mut span_visiting = std::collections::HashSet::new();
    let mut span_visits = 0usize;
    for fp in field_positions {
        // Once any preceding nested struct/list exceeded child/visit caps, mark subsequent
        // `node_offset`s unknown (`usize::MAX`) so we report `null_count: None` instead of false `0`!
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
                offsets_invalid = true;
                schema_capped = true;
            } else {
                cum_node_offset = cum_node_offset.saturating_add(fspan);
            }
        }
        let name = fb_table_str(buf, fp, 0).unwrap_or("col").to_string();
        let nullable = fb_table_u8(buf, fp, 1).unwrap_or(0) != 0;
        let type_tag = fb_table_u8(buf, fp, 2).unwrap_or(0);
        let type_tbl = fb_table_field_table(buf, fp, 3);
        let has_dict = fb_slot_offset(buf, fp, 4).is_some();
        let has_children = fb_table_offset_vec(buf, fp, 5).is_some_and(|(v, _)| !v.is_empty());
        let mut int_bits = 64;
        let mut int_signed = true;
        // FlatBuffers Schema.fbs default for `FloatingPoint.precision` is `HALF` (`0`)!
        let mut fp_prec = 0i16;
        let dtype = match type_tag {
            1 => "null".to_string(),
            2 => {
                if let Some(tp) = type_tbl {
                    int_bits = fb_table_i32(buf, tp, 0).unwrap_or(0);
                    int_signed = fb_table_u8(buf, tp, 1).unwrap_or(0) != 0;
                }
                format!("{}{int_bits}", if int_signed { "int" } else { "uint" })
            }
            3 => {
                if let Some(tp) = type_tbl {
                    fp_prec = fb_table_i16(buf, tp, 0).unwrap_or(0);
                }
                match fp_prec {
                    0 => "float16".to_string(),
                    1 => "float32".to_string(),
                    _ => "float64".to_string(),
                }
            }
            4 => "binary".to_string(),
            5 => "utf8".to_string(),
            6 => "bool".to_string(),
            7 => "decimal".to_string(),
            8 => {
                // FlatBuffers Schema.fbs default for `Date.unit` is `MILLISECOND` (`1` = `date64`)!
                let unit = type_tbl.and_then(|tp| fb_table_i16(buf, tp, 0)).unwrap_or(1);
                int_bits = if unit == 0 { 32 } else { 64 };
                if unit == 0 { "date32".to_string() } else { "date64".to_string() }
            }
            9 => "time".to_string(),
            10 => "timestamp".to_string(),
            12 | 21 => "list".to_string(),
            13 => "struct".to_string(),
            15 => "fixed_binary".to_string(),
            17 => "map".to_string(),
            19 => "large_binary".to_string(),
            20 => "large_utf8".to_string(),
            24 => "utf8_view".to_string(),
            _ => "arrow_any".to_string(),
        };
        out.push(ArrowFieldMeta {
            name,
            dtype,
            type_tag,
            int_bits,
            int_signed,
            fp_prec,
            nullable,
            has_dict_or_children: has_dict || has_children,
            node_offset,
        });
    }
    (out, schema_capped)
}

type IpcBatchInfo = (u64, Vec<u64>, Option<&'static str>, Vec<(u64, u64)>);

fn parse_ipc_message_batch(mbuf: &[u8]) -> Option<IpcBatchInfo> {
    let start = if mbuf.len() >= 8 && le_u32(mbuf, 0) == 0xffff_ffff { 8 } else { 4 };
    if start >= mbuf.len() {
        return None;
    }
    let slice = &mbuf[start..];
    let mroot = fb_root_table(slice)?;
    parse_ipc_message_batch_inner(slice, mroot)
}

fn parse_ipc_message_batch_inner(slice: &[u8], mroot: usize) -> Option<IpcBatchInfo> {
    let htype = fb_table_u8(slice, mroot, 1).unwrap_or(0);
    if htype != 3 {
        return None;
    }
    let rb = fb_table_field_table(slice, mroot, 2)?;
    let length = fb_table_i64(slice, rb, 0).unwrap_or(0).max(0) as u64;
    let nodes = fb_table_struct_vec(slice, rb, 1, 16).unwrap_or_default();
    let nulls: Vec<u64> = nodes.iter().map(|n| le_i64(n, 8).max(0) as u64).collect();
    let bufs_raw = fb_table_struct_vec(slice, rb, 2, 16).unwrap_or_default();
    let bufs: Vec<(u64, u64)> =
        bufs_raw.iter().map(|b| (le_i64(b, 0).max(0) as u64, le_i64(b, 8).max(0) as u64)).collect();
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
        if fm.has_dict_or_children {
            per_col.push(vec!["…".to_string(); want]);
            break;
        }
        let nb = match fm.type_tag {
            1 => 0,                  // Null array has 0 buffers
            2 | 3 | 6 | 8 | 10 => 2, // [validity, values]
            5 | 4 | 20 | 19 => 3,    // [validity, offsets, data]
            _ => {
                per_col.push(vec!["…".to_string(); want]);
                break;
            }
        };
        if buf_idx + nb > bufs.len() {
            per_col.push(vec!["…".to_string(); want]);
            break;
        }
        let col_bufs = &bufs[buf_idx..buf_idx + nb];
        buf_idx += nb;

        let vals = if fm.type_tag == 1 {
            vec!["NULL".to_string(); want]
        } else {
            decode_one_arrow_col(file, body_off, body_len, fm, col_bufs, want).unwrap_or_default()
        };
        per_col.push(vals);
    }

    if per_col.iter().all(Vec::is_empty) {
        return Vec::new();
    }
    let mut rows = Vec::with_capacity(want);
    for r in 0..want {
        let mut row = Vec::with_capacity(fields.len());
        for c in 0..fields.len() {
            row.push(
                per_col.get(c).and_then(|v| v.get(r)).cloned().unwrap_or_else(|| "…".to_string()),
            );
        }
        rows.push(row);
    }
    rows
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

    let mut out = Vec::with_capacity(want);
    match fm.type_tag {
        6 => {
            let mut db = [0u8; 1];
            let _ = pread_full(file, &mut db, body_off + col_bufs[1].0).ok()?;
            for r in 0..want {
                if !is_valid(r) {
                    out.push("NULL".into());
                } else {
                    out.push((((db[0] >> r) & 1) != 0).to_string());
                }
            }
        }
        2 | 8 | 10 => {
            if !matches!(fm.int_bits, 8 | 16 | 32 | 64) {
                return None;
            }
            let width = (fm.int_bits as usize) / 8;
            let mut db = vec![0u8; width * want];
            let got = pread_full(file, &mut db, body_off + col_bufs[1].0).ok()?;
            if got < width * want {
                return None;
            }
            for r in 0..want {
                if !is_valid(r) {
                    out.push("NULL".into());
                    continue;
                }
                let s = &db[r * width..(r + 1) * width];
                let txt = match (width, fm.int_signed) {
                    (1, true) => (s[0] as i8).to_string(),
                    (1, false) => s[0].to_string(),
                    (2, true) => i16::from_le_bytes([s[0], s[1]]).to_string(),
                    (2, false) => u16::from_le_bytes([s[0], s[1]]).to_string(),
                    (4, true) => le_i32(s, 0).to_string(),
                    (4, false) => le_u32(s, 0).to_string(),
                    (8, true) => le_i64(s, 0).to_string(),
                    (8, false) => crate::sys::le_u64(s, 0).to_string(),
                    _ => "?".into(),
                };
                out.push(txt);
            }
        }
        3 => {
            let width = match fm.fp_prec {
                0 => 2,
                1 => 4,
                _ => 8,
            };
            let mut db = vec![0u8; width * want];
            if pread_full(file, &mut db, body_off + col_bufs[1].0).ok()? < width * want {
                return None;
            }
            for r in 0..want {
                if !is_valid(r) {
                    out.push("NULL".into());
                } else if width == 2 {
                    let bits = u16::from_le_bytes([db[r * 2], db[r * 2 + 1]]);
                    out.push(format!("{:.4}", f16_to_f32(bits)));
                } else if width == 4 {
                    let f = f32::from_le_bytes(db[r * 4..r * 4 + 4].try_into().unwrap());
                    out.push(format!("{f:.4}"));
                } else {
                    let f = f64::from_le_bytes(db[r * 8..r * 8 + 8].try_into().unwrap());
                    out.push(format!("{f:.4}"));
                }
            }
        }
        5 | 4 => {
            let mut ob = vec![0u8; (want + 1) * 4];
            if pread_full(file, &mut ob, body_off + col_bufs[1].0).ok()? < (want + 1) * 4 {
                return None;
            }
            let o0 = le_i32(&ob, 0).max(0) as u64;
            let o_end = le_i32(&ob, want * 4).max(0) as u64;
            let span = (o_end.saturating_sub(o0)).min(16 * 1024) as usize;
            let mut str_buf = vec![0u8; span];
            let _ = pread_full(file, &mut str_buf, body_off + col_bufs[2].0 + o0).ok()?;
            for r in 0..want {
                if !is_valid(r) {
                    out.push("NULL".into());
                    continue;
                }
                let a = (le_i32(&ob, r * 4).max(0) as u64).saturating_sub(o0) as usize;
                let b = (le_i32(&ob, (r + 1) * 4).max(0) as u64).saturating_sub(o0) as usize;
                if b <= str_buf.len() && a <= b {
                    out.push(clamp_cell_str(&String::from_utf8_lossy(&str_buf[a..b]), 40));
                } else {
                    out.push("…".into());
                }
            }
        }
        20 | 19 => {
            let mut ob = vec![0u8; (want + 1) * 8];
            if pread_full(file, &mut ob, body_off + col_bufs[1].0).ok()? < (want + 1) * 8 {
                return None;
            }
            let o0 = le_i64(&ob, 0).max(0) as u64;
            let o_end = le_i64(&ob, want * 8).max(0) as u64;
            let span = (o_end.saturating_sub(o0)).min(16 * 1024) as usize;
            let mut str_buf = vec![0u8; span];
            let _ = pread_full(file, &mut str_buf, body_off + col_bufs[2].0 + o0).ok()?;
            for r in 0..want {
                if !is_valid(r) {
                    out.push("NULL".into());
                    continue;
                }
                let a = (le_i64(&ob, r * 8).max(0) as u64).saturating_sub(o0) as usize;
                let b = (le_i64(&ob, (r + 1) * 8).max(0) as u64).saturating_sub(o0) as usize;
                if b <= str_buf.len() && a <= b {
                    out.push(clamp_cell_str(&String::from_utf8_lossy(&str_buf[a..b]), 40));
                } else {
                    out.push("…".into());
                }
            }
        }
        _ => return None,
    }
    Some(out)
}

fn f16_to_f32(bits: u16) -> f32 {
    let sign = u32::from(bits >> 15) << 31;
    let exp = u32::from((bits >> 10) & 0x1f);
    let mant = u32::from(bits & 0x03ff);
    if exp == 0 {
        if mant == 0 {
            return f32::from_bits(sign);
        }
        let mag = (mant as f32) * f32::from_bits(0x3380_0000); // exact 2^-24
        return if sign != 0 { -mag } else { mag };
    }
    let f_bits = if exp == 31 {
        sign | (0xff << 23) | (mant << 13)
    } else {
        sign | ((exp + 112) << 23) | (mant << 13)
    };
    f32::from_bits(f_bits)
}
