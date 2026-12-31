//! Safe zero-copy FlatBuffer reader for Apache Arrow IPC File (`.arrow` / `.feather` v2)
//! and Arrow IPC Stream (`.arrows`), plus read-only DuckDB (`.duckdb`) inspector.

use std::{
    collections::HashMap,
    fs,
    io::{self, Read as _},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use crate::{
    hazards::DataHazard,
    sketch::{
        ColumnXray, DatasetXray, TableXray, current_sample_cap, decompress_lz4_frame_into,
        decompress_zstd_into, f16_to_f32, format_epoch_days, format_epoch_ts,
        format_scaled_decimal, format_time_hms_ms,
    },
    sys::{
        FileStamp, be_i16, be_i32, be_i64, be_u16, be_u32, be_u64, clamp_cell_str,
        floor_char_boundary, format_clean_f32, format_clean_f64, le_i16, le_i32, le_i64, le_u16,
        le_u32, le_u64, open_regular_ro_nofollow, pread_full, spawn_without_std_handle_inherit,
        strip_verbatim_prefix, trim_utf8_trunc,
    },
};

const MAX_ARROW_FOOTER: usize = 6 * 1024 * 1024;
const MAX_IPC_MSG_META: usize = 2 * 1024 * 1024;
const MAX_ARROW_FIELDS: usize = 2048;
const MAX_COMP_SAMPLE_READ: usize = 2 * 1024 * 1024 + 64;
const MAX_DICT_ENTRIES: usize = 1024;
const MAX_TOTAL_DICT_STRINGS: usize = 4096;

#[derive(Clone, Debug, Default)]
struct ArrowFieldMeta {
    name: String,
    dtype: String,
    type_tag: u8,
    int_bits: i32,
    int_signed: bool,
    fp_prec: i16,
    dec_scale: i32,
    time_ups: i64,
    ts_utc: bool,
    fixed_width: usize,
    nullable: bool,
    dict_id: Option<i64>,
    dict_idx_bits: i32,
    dict_idx_signed: bool,
    has_children: bool,
    node_offset: usize,
    buf_span: Option<usize>,
    var_slots: usize,
}

type IpcBatchInfo = (u64, Vec<u64>, Option<(&'static str, u8)>, Vec<(u64, u64)>, Vec<usize>);

#[derive(Default)]
struct ArrowScanAcc {
    fields: Vec<ArrowFieldMeta>,
    big_endian: bool,
    total_rows: u64,
    batches: u64,
    exact: bool,
    has_schema: bool,
    null_sums: Vec<u64>,
    null_known: Vec<bool>,
    codec_label: Option<String>,
    dict_map: DictMap,
    dict_strings_total: usize,
    sample_attempted: bool,
    sample_rows: Vec<Vec<String>>,
    hazards: Vec<DataHazard>,
    raw_scratch: Vec<u8>,
    val_buf: Vec<u8>,
    off_buf: Vec<u8>,
    dat_buf: Vec<u8>,
}

impl ArrowScanAcc {
    fn new() -> Self {
        Self { exact: true, ..Default::default() }
    }

    fn mark_trunc(&mut self, loc: impl Into<String>, msg: impl Into<String>) {
        self.exact = false;
        self.hazards.push(DataHazard::warn("TRUNCATED_TRAILER", loc, msg));
    }

    fn load_schema(&mut self, buf: &[u8], sp: usize, meta_ver: i16) {
        self.has_schema = true;
        self.big_endian = fb_table_i16(buf, sp, 0).unwrap_or(0) != 0;
        let (parsed, capped) = parse_fb_schema(buf, sp, meta_ver);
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

    fn absorb_dict_batch(
        &mut self,
        file: &fs::File,
        (file_size, body_off, body_len): (u64, u64, u64),
        dict_id: i64,
        is_delta: bool,
        info: IpcBatchInfo,
    ) {
        if self.sample_attempted || !self.sample_rows.is_empty() || current_sample_cap() == 0 {
            return;
        }
        let Some(fm) = self
            .fields
            .iter()
            .take(16)
            .find(|f| f.dict_id == Some(dict_id) && !f.has_children)
            .cloned()
        else {
            return;
        };
        let (d_rows, _, comp, bufs, var_cnts) = info;
        let on_fail = |map: &mut DictMap, total: &mut usize| {
            if !is_delta {
                if d_rows > 0
                    && let Some(old) = map.remove(&dict_id)
                {
                    *total = total.saturating_sub(old.0.len());
                }
            } else if let Some(e) = map.get_mut(&dict_id) {
                e.1 = false;
            }
        };
        if body_off.checked_add(body_len).is_none_or(|e| e > file_size) {
            on_fail(&mut self.dict_map, &mut self.dict_strings_total);
            return;
        }
        if d_rows == 0 {
            if !is_delta && let Some(old) = self.dict_map.insert(dict_id, (Vec::new(), true)) {
                self.dict_strings_total = self.dict_strings_total.saturating_sub(old.0.len());
            }
            return;
        }
        let d_usize = usize::try_from(d_rows).unwrap_or(usize::MAX);
        let rem_global = MAX_TOTAL_DICT_STRINGS.saturating_sub(self.dict_strings_total);
        let want = if is_delta {
            let Some(e) = self.dict_map.get_mut(&dict_id) else { return };
            if !e.1 {
                return;
            }
            let rem = MAX_DICT_ENTRIES.saturating_sub(e.0.len()).min(rem_global);
            if rem == 0 {
                e.1 = false;
                return;
            }
            d_usize.min(rem)
        } else {
            let prev_len = self.dict_map.get(&dict_id).map_or(0, |e| e.0.len());
            let cap_here = MAX_DICT_ENTRIES.min(rem_global.saturating_add(prev_len));
            if cap_here == 0 {
                if let Some(old) = self.dict_map.insert(dict_id, (Vec::new(), false)) {
                    self.dict_strings_total = self.dict_strings_total.saturating_sub(old.0.len());
                }
                return;
            }
            d_usize.min(cap_here)
        };
        let mut val_fm = fm;
        val_fm.dict_id = None;
        let v_slots = usize::from(matches!(val_fm.type_tag, 23 | 24));
        let fixed_nb: usize = match val_fm.type_tag {
            1 => 0,
            2 | 3 | 6 | 7 | 8 | 9 | 10 | 11 | 15 | 18 | 23 | 24 => 2,
            4 | 5 | 19 | 20 => 3,
            _ => {
                on_fail(&mut self.dict_map, &mut self.dict_strings_total);
                return;
            }
        };
        if var_cnts.len() < v_slots {
            on_fail(&mut self.dict_map, &mut self.dict_strings_total);
            return;
        }
        let nb = fixed_nb
            .saturating_add(var_cnts[..v_slots].iter().fold(0usize, |a, &c| a.saturating_add(c)));
        let decoded = (bufs.len() >= nb)
            .then(|| {
                decode_one_arrow_col(
                    &mut IpcColCtx::new(
                        file,
                        (body_off, body_len),
                        comp.map(|(_, c)| c),
                        self.big_endian,
                        &mut self.raw_scratch,
                    ),
                    &val_fm,
                    &bufs[..nb],
                    want,
                    (&mut self.val_buf, &mut self.off_buf, &mut self.dat_buf),
                )
            })
            .flatten()
            .map(|vals| vals.into_iter().map(|s| clamp_cell_str(&s, 64)).collect::<Vec<_>>());
        match (is_delta, decoded) {
            (false, Some(vals)) => {
                let n_new = vals.len();
                let complete = d_usize <= n_new;
                if let Some(old) = self.dict_map.insert(dict_id, (vals, complete)) {
                    self.dict_strings_total = self.dict_strings_total.saturating_sub(old.0.len());
                }
                self.dict_strings_total += n_new;
            }
            (true, Some(vals)) => {
                let n_new = vals.len();
                if let Some(e) = self.dict_map.get_mut(&dict_id) {
                    e.1 = d_usize <= n_new && e.0.len().saturating_add(n_new) <= MAX_DICT_ENTRIES;
                    e.0.extend(vals);
                    self.dict_strings_total += n_new;
                }
            }
            (_, None) => on_fail(&mut self.dict_map, &mut self.dict_strings_total),
        }
    }

    fn absorb_batch(
        &mut self,
        file: &fs::File,
        file_size: u64,
        info: IpcBatchInfo,
        body_off: u64,
        body_len: u64,
    ) {
        let (b_rows, b_nulls, comp, bufs, var_cnts) = info;
        if let Some(rsum) = self.total_rows.checked_add(b_rows) {
            self.total_rows = rsum;
        } else {
            self.total_rows = u64::MAX;
            self.exact = false;
        }
        self.batches = self.batches.saturating_add(1);
        for (i, fm) in self.fields.iter().enumerate() {
            if let (Some(&nc), Some(slot)) =
                (b_nulls.get(fm.node_offset), self.null_sums.get_mut(i))
            {
                if nc <= b_rows
                    && let Some(ns) = slot.checked_add(nc)
                {
                    *slot = ns;
                } else {
                    *slot = u64::MAX;
                    if let Some(k) = self.null_known.get_mut(i) {
                        *k = false;
                    }
                }
            } else if let Some(k) = self.null_known.get_mut(i) {
                *k = false;
            }
        }
        if self.codec_label.is_none() {
            self.codec_label = Some(comp.map_or("UNCOMPRESSED", |(lbl, _)| lbl).to_string());
        }
        let scap = current_sample_cap();
        if !self.sample_attempted
            && self.sample_rows.is_empty()
            && scap > 0
            && b_rows > 0
            && body_off.checked_add(body_len).is_some_and(|e| e <= file_size)
        {
            self.sample_attempted = true;
            let want = usize::try_from(b_rows).unwrap_or(usize::MAX).min(scap);
            self.sample_rows = decode_arrow_samples(
                &mut IpcColCtx::new(
                    file,
                    (body_off, body_len),
                    comp.map(|(_, c)| c),
                    self.big_endian,
                    &mut self.raw_scratch,
                ),
                &self.fields,
                (&bufs, &var_cnts, &self.dict_map),
                want,
                (&mut self.val_buf, &mut self.off_buf, &mut self.dat_buf),
            );
            (self.dict_map, self.dict_strings_total, self.raw_scratch) =
                (HashMap::new(), 0, Vec::new());
            (self.val_buf, self.off_buf, self.dat_buf) = (Vec::new(), Vec::new(), Vec::new());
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
                        .map(|v| ((v as f64 * 100.0) / (total_rows as f64)).min(100.0)),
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

pub fn xray_arrow_ipc_file_opened(
    path: &Path,
    file: &fs::File,
    stamp: &FileStamp,
) -> io::Result<DatasetXray> {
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
    let probe_len = stamp.size.min(65_536) as usize;
    let probe_off = stamp.size - probe_len as u64;
    let mut probe = vec![0u8; probe_len];
    if pread_full(file, &mut probe, probe_off)? < probe_len {
        return err("TRUNCATED_TRAILER", "file", "short read on Arrow IPC trailer".into());
    }
    let head_ok = if probe_off == 0 {
        &probe[0..6] == b"ARROW1"
    } else {
        let mut head = [0u8; 8];
        let _ = pread_full(file, &mut head, 0)?;
        &head[0..6] == b"ARROW1"
    };
    if !head_ok {
        return err("CORRUPT_HEADER", "offset:0", "missing leading `ARROW1` magic".into());
    }
    let tail = &probe[probe_len - 10..];
    if &tail[4..10] != b"ARROW1" {
        let loc = format!("offset:{}", stamp.size - 6);
        let msg = "missing trailing `ARROW1` magic — incomplete or truncated Feather/Arrow write";
        return err("TRUNCATED_TRAILER", &loc, msg.into());
    }
    let footer_len = le_i32(tail, 0);
    let flen = usize::try_from(footer_len).unwrap_or(usize::MAX);
    if footer_len <= 0 {
        return err(
            "CORRUPT_FOOTER",
            "footer_len",
            format!("invalid Arrow IPC footer length ({footer_len})"),
        );
    }
    if (footer_len as u64) + 18 > stamp.size {
        return err(
            "TRUNCATED_TRAILER",
            "footer_len",
            format!(
                "corrupt Arrow IPC footer length ({footer_len} bytes vs file size {})",
                stamp.size
            ),
        );
    }
    if flen > MAX_ARROW_FOOTER {
        return err(
            "FOOTER_TOO_LARGE",
            "footer_len",
            format!("Arrow IPC footer ({footer_len} bytes) exceeds 6 MiB safety cap"),
        );
    }

    let mut acc = ArrowScanAcc::new();
    let (dict_blocks, blocks) = {
        let mut fbuf_owned = Vec::new();
        let fbuf: &[u8] = if flen + 10 <= probe_len {
            let start = probe_len - 10 - flen;
            &probe[start..start + flen]
        } else {
            probe = Vec::new();
            crate::sys::resize_exact_zeroed(&mut fbuf_owned, flen);
            if pread_full(file, &mut fbuf_owned, stamp.size - 10 - flen as u64)? < flen {
                return err("TRUNCATED_TRAILER", "footer", "short read on Arrow IPC footer".into());
            }
            &fbuf_owned
        };
        let Some(root_pos) = fb_root_table(fbuf) else {
            return err("CORRUPT_FOOTER", "Footer", "invalid FlatBuffer root offset".into());
        };
        let meta_ver = fb_table_i16(fbuf, root_pos, 0).unwrap_or(0);
        let Some(sp) = fb_table_field_table(fbuf, root_pos, 1) else {
            return err(
                "CORRUPT_FOOTER",
                "Footer.schema",
                "Arrow IPC footer is missing Schema table".into(),
            );
        };
        acc.load_schema(fbuf, sp, meta_ver);
        const MAX_BLOCKS: usize = 65_536;
        let read_blks = |slot: usize, cap: usize| {
            fb_map_structs(fbuf, root_pos, slot, 24, cap, |blk| {
                (le_i64(blk, 0), le_i32(blk, 8), le_i64(blk, 16))
            })
        };
        let d_blks = read_blks(2, 256).map_or_else(Vec::new, |(v, _)| v);
        let r_blks = match read_blks(3, MAX_BLOCKS) {
            Some((parsed, raw_total)) => {
                if raw_total > MAX_BLOCKS {
                    acc.mark_trunc(
                        "Footer.recordBatches",
                        format!("Arrow IPC footer has {raw_total} RecordBatches — capped at {MAX_BLOCKS} blocks to bound RAM < 12 MiB"),
                    );
                }
                parsed
            }
            None => Vec::new(),
        };
        (d_blks, r_blks)
    };
    drop(probe);

    let mut mbuf = Vec::new();
    let read_blk = |blk: (i64, i32, i64), mb: &mut Vec<u8>| -> Option<u64> {
        let (b_off, meta_len, body_len) = blk;
        let mlen = usize::try_from(meta_len).ok().filter(|&m| m > 0 && m <= MAX_IPC_MSG_META)?;
        let (uo, ub) = (u64::try_from(b_off).ok()?, u64::try_from(body_len).ok()?);
        let body_off = uo.checked_add(meta_len as u64)?;
        if body_off.checked_add(ub)? > stamp.size {
            return None;
        }
        crate::sys::resize_exact_zeroed(mb, mlen);
        (pread_full(file, mb, uo).ok() == Some(mlen)).then_some(body_off)
    };
    let mut dict_sorted: Vec<(i64, i32, i64)> = dict_blocks.into_iter().take(256).collect();
    dict_sorted.sort_by_key(|b| b.0);
    let mut d_cur = 0usize;

    let n_blocks = blocks.len() as u64;
    for (b_idx, &blk) in blocks.iter().enumerate() {
        while d_cur < dict_sorted.len() && dict_sorted[d_cur].0 < blk.0 {
            let dblk = dict_sorted[d_cur];
            d_cur += 1;
            if !acc.sample_attempted
                && acc.sample_rows.is_empty()
                && current_sample_cap() > 0
                && let Some(body_off) = read_blk(dblk, &mut mbuf)
                && let Some((dict_id, is_delta, info, msg_blen)) = parse_ipc_message_dict(&mbuf)
            {
                if mbuf.capacity() > 64 * 1024 {
                    mbuf = Vec::new();
                }
                let blk_end = body_off.saturating_add(dblk.2 as u64).min(stamp.size);
                acc.absorb_dict_batch(file, (blk_end, body_off, msg_blen), dict_id, is_delta, info);
            }
        }
        let need_bufs = !acc.sample_attempted && current_sample_cap() > 0;
        if let Some(body_off) = read_blk(blk, &mut mbuf)
            && let Some((info, msg_blen)) = parse_ipc_message_batch(&mbuf, need_bufs)
            && msg_blen <= blk.2 as u64
        {
            if need_bufs && mbuf.capacity() > 64 * 1024 {
                mbuf = Vec::new();
            }
            acc.absorb_batch(file, stamp.size, info, body_off, msg_blen);
        } else if acc.hazards.len() < 16 {
            acc.mark_trunc(
                format!("batch:{b_idx}"),
                "corrupt, truncated, or out-of-bounds Arrow IPC RecordBatch block",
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

pub fn xray_arrow_ipc_stream_opened(
    path: &Path,
    file: &fs::File,
    stamp: &FileStamp,
) -> io::Result<DatasetXray> {
    let mut acc = ArrowScanAcc::new();
    let (mut pos, mut hit_eos, mut msgs) = (0u64, false, 0u64);
    let mut hdr8 = [0u8; 8];
    let mut mbuf = Vec::new();

    while pos + 4 <= stamp.size && acc.batches < 65_536 && msgs < 65_536 {
        let want_hdr = ((stamp.size - pos).min(8)) as usize;
        let got_hdr = pread_full(file, &mut hdr8[..want_hdr], pos)?;
        if got_hdr < 4 {
            acc.exact = false;
            break;
        }
        let first = le_u32(&hdr8, 0);
        if first == 0 {
            hit_eos = true;
            pos += 4;
            break;
        }
        let (meta_len, msg_off) = if first == 0xffff_ffff {
            if got_hdr < 8 {
                acc.mark_trunc(
                    format!("offset:{pos}"),
                    "truncated 8-byte Arrow IPC stream continuation header",
                );
                break;
            }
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
        let mlen = usize::try_from(meta_len).unwrap_or(usize::MAX);
        if meta_len <= 0
            || mlen > MAX_IPC_MSG_META
            || msg_off.saturating_add(meta_len as u64) > stamp.size
        {
            acc.mark_trunc(
                format!("offset:{pos}"),
                "truncated or malformed Arrow IPC stream message",
            );
            break;
        }
        crate::sys::resize_exact_zeroed(&mut mbuf, mlen);
        if pread_full(file, &mut mbuf, msg_off)? < mlen {
            acc.exact = false;
            break;
        }
        let Some(mroot) = fb_root_table(&mbuf) else {
            acc.exact = false;
            break;
        };
        let meta_ver = fb_table_i16(&mbuf, mroot, 0).unwrap_or(0);
        let htype = fb_table_u8(&mbuf, mroot, 1).unwrap_or(0);
        let Ok(body_len) = u64::try_from(fb_table_i64(&mbuf, mroot, 3).unwrap_or(0)) else {
            acc.mark_trunc(
                format!("offset:{msg_off}"),
                "negative Arrow IPC stream message bodyLength",
            );
            break;
        };
        let Some(next_pos) = msg_off
            .checked_add(meta_len as u64)
            .and_then(|v| v.checked_add(body_len))
            .filter(|&e| e <= stamp.size)
        else {
            acc.mark_trunc(format!("offset:{msg_off}"), "truncated Arrow IPC stream message body");
            break;
        };
        let need_bufs = !acc.sample_attempted && current_sample_cap() > 0;
        if htype == 1 {
            if let Some(sp) = fb_table_field_table(&mbuf, mroot, 2) {
                if !acc.has_schema {
                    acc.load_schema(&mbuf, sp, meta_ver);
                } else {
                    let (next_fields, _) = parse_fb_schema(&mbuf, sp, meta_ver);
                    let drifted = next_fields.len() != acc.fields.len()
                        || next_fields
                            .iter()
                            .zip(&acc.fields)
                            .any(|(a, b)| a.name != b.name || a.dtype != b.dtype);
                    if drifted {
                        acc.null_known.fill(false);
                        if !acc.hazards.iter().any(|h| h.code == "SCHEMA_DRIFT") {
                            acc.hazards.push(DataHazard::warn(
                                "SCHEMA_DRIFT",
                                format!("offset:{msg_off}"),
                                "Arrow IPC stream contains multiple differing Schema messages",
                            ));
                        }
                    }
                }
            }
        } else if htype == 2 {
            let parsed = need_bufs.then(|| parse_ipc_message_dict_inner(&mbuf, mroot)).flatten();
            if let Some((did, delta, info, _)) = parsed {
                if mbuf.capacity() > 64 * 1024 {
                    mbuf = Vec::new();
                }
                acc.absorb_dict_batch(
                    file,
                    (stamp.size, msg_off + (meta_len as u64), body_len),
                    did,
                    delta,
                    info,
                );
            }
        } else if htype == 3
            && let Some((info, _)) = parse_ipc_message_batch_inner(&mbuf, mroot, need_bufs)
        {
            if need_bufs && mbuf.capacity() > 64 * 1024 {
                mbuf = Vec::new();
            }
            acc.absorb_batch(file, stamp.size, info, msg_off + (meta_len as u64), body_len);
        }
        msgs += 1;
        pos = next_pos;
    }
    if !acc.has_schema {
        acc.exact = false;
        acc.hazards.push(DataHazard::err(
            "CORRUPT_FOOTER",
            "stream.schema",
            "Arrow IPC stream is missing Schema message",
        ));
    }
    if (acc.batches >= 65_536 || msgs >= 65_536) && !hit_eos && pos < stamp.size {
        acc.mark_trunc(
            "stream",
            "Arrow IPC stream exceeds 65,536 messages — row count reflects inspected prefix",
        );
    } else if !hit_eos && pos < stamp.size && acc.hazards.is_empty() {
        acc.mark_trunc(
            format!("offset:{pos}"),
            "Arrow IPC stream ended with trailing incomplete bytes",
        );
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
pub fn xray_duckdb_opened(
    path: &Path,
    file: &fs::File,
    stamp: &FileStamp,
    head: &[u8],
) -> io::Result<DatasetXray> {
    let mut hdr = [0u8; 64];
    let got = if head.len() >= 64 {
        hdr.copy_from_slice(&head[..64]);
        64
    } else {
        pread_full(file, &mut hdr, 0)?
    };
    if got < 20 || &hdr[8..12] != b"DUCK" {
        let hz = vec![DataHazard::err(
            "CORRUPT_HEADER",
            "offset:8",
            "missing `DUCK` magic signature in `.duckdb` header",
        )];
        return Ok(DatasetXray::empty(path, "duckdb", stamp.size, "header_readonly", hz));
    }
    let storage_ver = le_u64(&hdr, 12);
    let mut hazards = Vec::new();
    let abs_path = strip_verbatim_prefix(&fs::canonicalize(path).unwrap_or_else(|_| {
        std::env::current_dir().map_or_else(|_| path.to_path_buf(), |cwd| cwd.join(path))
    }));

    let has_wal = |base: &Path| {
        let mut wal_os = base.as_os_str().to_os_string();
        wal_os.push(".wal");
        open_regular_ro_nofollow(&PathBuf::from(wal_os)).is_some_and(|(_, m)| m.len() > 0)
    };
    let wal_active = has_wal(&abs_path) || (path != abs_path && has_wal(path));
    if wal_active {
        hazards.push(DataHazard::warn(
            "WAL_UNCHECKPOINTED",
            "wal",
            "active DuckDB `.wal` file detected alongside database — table counts may reflect uncheckpointed writes",
        ));
    }

    const SQL: &str = "SELECT t.schema_name AS s, t.table_name AS n, COALESCE(t.estimated_size, 0)::VARCHAR AS r, \
        COALESCE(list({'c': c.column_name, 't': c.data_type, 'u': c.is_nullable} ORDER BY c.column_index), [])[1:501] AS cols \
        FROM duckdb_tables() t \
        LEFT JOIN duckdb_columns() c ON c.database_name = t.database_name AND c.schema_name = t.schema_name AND c.table_name = t.table_name \
        WHERE NOT t.internal \
        GROUP BY t.database_name, t.schema_name, t.table_name, t.estimated_size \
        ORDER BY t.schema_name, t.table_name LIMIT 4097;";

    let mut tables = Vec::new();
    let mut scan_mode = "header_readonly";
    let mut warn_cli = |msg: &'static str| {
        hazards.push(DataHazard::warn("DUCKDB_CLI_UNAVAILABLE", "duckdb", msg));
    };
    if abs_path.is_absolute()
        && let Some(duckdb_bin) = crate::tools::find_companion_bin("duckdb")
    {
        let mut cmd = Command::new(duckdb_bin);
        cmd.args(["-readonly", "-json"])
            .arg(&abs_path)
            .args(["-c", SQL])
            .env_remove("CURSOR_AGENT")
            .env_remove("CLAUDECODE")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        match spawn_without_std_handle_inherit(&mut cmd) {
            Ok(mut child) => {
                let mut so = child.stdout.take();
                let reader = std::thread::spawn(move || {
                    const CAP: usize = 2 * 1024 * 1024;
                    let (mut raw_out, mut capped) = (Vec::new(), false);
                    if let Some(ref mut r) = so {
                        let mut buf = [0u8; 8192];
                        while let Ok(n) = r.read(&mut buf) {
                            if n == 0 {
                                break;
                            }
                            let keep = n.min(CAP.saturating_sub(raw_out.len()));
                            if keep > 0 {
                                if raw_out.len() + keep > raw_out.capacity() {
                                    let target =
                                        (raw_out.capacity().saturating_mul(2)).clamp(65_536, CAP);
                                    raw_out.reserve_exact(
                                        target.max(raw_out.len() + keep) - raw_out.len(),
                                    );
                                }
                                raw_out.extend_from_slice(&buf[..keep]);
                            }
                            if keep < n {
                                capped = true;
                                let _ = io::copy(r, &mut io::sink());
                                break;
                            }
                        }
                    }
                    (raw_out, capped)
                });
                let deadline = std::time::Instant::now() + std::time::Duration::from_millis(10_000);
                let ok = loop {
                    match child.try_wait() {
                        Ok(Some(st)) => break st.success(),
                        Ok(None) if std::time::Instant::now() < deadline => {
                            std::thread::sleep(std::time::Duration::from_millis(10));
                        }
                        _ => {
                            let _ = child.kill();
                            let _ = child.wait();
                            break false;
                        }
                    }
                };
                if ok && let Ok((raw_out, out_capped)) = reader.join() {
                    let (t, hz) = parse_duckdb_tables_json(&raw_out, wal_active, out_capped);
                    tables = t;
                    hazards.extend(hz);
                    scan_mode = "duckdb_readonly_catalog";
                } else {
                    warn_cli(
                        "read-only `duckdb` CLI catalog query failed or timed out; returning header metadata only",
                    );
                }
            }
            Err(_) => warn_cli("failed to spawn `duckdb` CLI; returning header metadata only"),
        }
    } else {
        warn_cli("`duckdb` CLI not found in PATH; returning header metadata only");
    }

    Ok(DatasetXray {
        source_label: path.display().to_string(),
        format: "duckdb".to_string(),
        file_bytes: stamp.size,
        shard_count: 1,
        created_by: Some(format!("DuckDB (storage_version={storage_ver})")),
        cache_status: "bypassed".to_string(),
        scan_mode: scan_mode.to_string(),
        tables,
        hazards,
        ..Default::default()
    })
}

fn j_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn j_str(b: &[u8], i: usize) -> Option<(String, usize)> {
    if b.get(i) != Some(&b'"') {
        return None;
    }
    let (mut p, mut s) = (i + 1, String::new());
    while p < b.len() {
        match b[p] {
            b'"' => return Some((s, p + 1)),
            b'\\' => {
                p += 1;
                let esc = *b.get(p)?;
                p += 1;
                match esc {
                    b'"' | b'\\' | b'/' => s.push(esc as char),
                    b'b' => s.push('\x08'),
                    b'f' => s.push('\x0c'),
                    b'n' => s.push('\n'),
                    b'r' => s.push('\r'),
                    b't' => s.push('\t'),
                    b'u' if p + 4 <= b.len() => {
                        let hex4 = |sl: &[u8]| {
                            core::str::from_utf8(sl)
                                .ok()
                                .and_then(|h| u16::from_str_radix(h, 16).ok())
                        };
                        if let Some(u1) = hex4(&b[p..p + 4]) {
                            p += 4;
                            if (0xD800..=0xDBFF).contains(&u1)
                                && b.get(p..p + 2) == Some(b"\\u")
                                && p + 6 <= b.len()
                                && let Some(u2) = hex4(&b[p + 2..p + 6])
                                && (0xDC00..=0xDFFF).contains(&u2)
                            {
                                let cp = 0x10000
                                    + (u32::from(u1 - 0xD800) << 10)
                                    + u32::from(u2 - 0xDC00);
                                s.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                                p += 6;
                            } else {
                                s.push(char::from_u32(u32::from(u1)).unwrap_or('\u{FFFD}'));
                            }
                        } else {
                            p += 4;
                        }
                    }
                    other => s.push(other as char),
                }
            }
            _ => {
                let start = p;
                while p < b.len() && b[p] != b'"' && b[p] != b'\\' {
                    p += 1;
                }
                s.push_str(&String::from_utf8_lossy(&b[start..p]));
            }
        }
    }
    None
}

fn j_walk_obj(
    b: &[u8],
    i: usize,
    mut on_kv: impl FnMut(&str, usize) -> Option<usize>,
) -> Option<usize> {
    if b.get(i) != Some(&b'{') {
        return None;
    }
    let mut p = j_ws(b, i + 1);
    if b.get(p) == Some(&b'}') {
        return Some(p + 1);
    }
    loop {
        let (k, ke) = j_str(b, j_ws(b, p))?;
        let c = j_ws(b, ke);
        if b.get(c) != Some(&b':') {
            return None;
        }
        p = j_ws(b, on_kv(&k, j_ws(b, c + 1))?);
        match b.get(p)? {
            b',' => {
                p = j_ws(b, p + 1);
                if b.get(p) == Some(&b'}') {
                    return Some(p + 1);
                }
            }
            b'}' => return Some(p + 1),
            _ => return None,
        }
    }
}

fn j_skip(b: &[u8], i: usize) -> Option<usize> {
    let i = j_ws(b, i);
    match *b.get(i)? {
        b'"' => j_str(b, i).map(|(_, n)| n),
        b'{' => j_walk_obj(b, i, |_, vp| j_skip(b, vp)),
        b'[' => {
            let mut p = j_ws(b, i + 1);
            if b.get(p) == Some(&b']') {
                return Some(p + 1);
            }
            loop {
                p = j_ws(b, j_skip(b, p)?);
                match b.get(p)? {
                    b',' => p = j_ws(b, p + 1),
                    b']' => return Some(p + 1),
                    _ => return None,
                }
            }
        }
        _ => {
            let mut p = i;
            while p < b.len() && !b[p].is_ascii_whitespace() && !b",}]".contains(&b[p]) {
                p += 1;
            }
            (p > i).then_some(p)
        }
    }
}

fn quote_sql_ident(s: &str) -> String {
    let bare = !s.is_empty()
        && s.bytes()
            .enumerate()
            .all(|(i, b)| b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit()));
    if bare { s.to_string() } else { format!("\"{}\"", s.replace('"', "\"\"")) }
}

fn parse_duckdb_tables_json(
    raw: &[u8],
    wal_active: bool,
    stdout_capped: bool,
) -> (Vec<TableXray>, Vec<DataHazard>) {
    let (mut tables, mut hazards) = (Vec::new(), Vec::new());
    let trimmed = raw.trim_ascii();
    let b = if trimmed.starts_with(b"[") {
        trimmed
    } else if let Some(idx) = memchr::memmem::find(trimmed, b"\n[") {
        &trimmed[idx + 1..]
    } else {
        trimmed
    };
    let mut p = j_ws(b, 0);
    if b.get(p) != Some(&b'[') {
        if stdout_capped {
            hazards.push(DataHazard::warn(
                "TRUNCATED_SCHEMA",
                "duckdb_tables",
                "DuckDB catalog JSON exceeded 2 MiB streaming cap — returning partial metadata",
            ));
        }
        return (tables, hazards);
    }
    p = j_ws(b, p + 1);
    let set_str = |dst: &mut String, vp: usize| {
        j_str(b, vp).map(|(v, np)| {
            *dst = clamp_cell_str(&v, 256);
            np
        })
    };
    let (mut total_cols, mut col_cap_warned, mut tbl_cap_hit) = (0usize, false, false);
    while p < b.len() && b[p] == b'{' {
        if tables.len() >= 4096 {
            tbl_cap_hit = true;
            break;
        }
        let rem_db_cols = 4096usize.saturating_sub(total_cols);
        let (mut schema, mut name, mut rows, mut cols) =
            (String::new(), String::new(), 0u64, Vec::new());
        let mut this_tbl_capped = false;
        let Some(next_p) = j_walk_obj(b, p, |k, vp| match k {
            "s" => set_str(&mut schema, vp),
            "n" => set_str(&mut name, vp),
            "r" => j_skip(b, vp).inspect(|&np| {
                rows = core::str::from_utf8(&b[vp..np])
                    .ok()
                    .and_then(|s| s.trim_matches('"').parse::<u64>().ok())
                    .unwrap_or(0);
            }),
            "cols" if b.get(vp) == Some(&b'[') => {
                let mut ap = j_ws(b, vp + 1);
                while ap < b.len() && b[ap] == b'{' {
                    let (mut cn, mut ct, mut cu) = (String::new(), "ANY".to_string(), true);
                    ap = j_walk_obj(b, ap, |ck, cvp| match ck {
                        "c" => set_str(&mut cn, cvp),
                        "t" => set_str(&mut ct, cvp),
                        "u" => j_skip(b, cvp).inspect(|&np| {
                            cu = !b[cvp..np].eq_ignore_ascii_case(b"false")
                                && !b[cvp..np].eq_ignore_ascii_case(b"\"NO\"");
                        }),
                        _ => j_skip(b, cvp),
                    })?;
                    if !cn.is_empty() {
                        if cols.len() < 500 && cols.len() < rem_db_cols {
                            cols.push(ColumnXray {
                                name: cn,
                                data_type: ct,
                                nullable: cu,
                                ..Default::default()
                            });
                        } else {
                            this_tbl_capped = true;
                        }
                    }
                    ap = j_ws(b, ap);
                    if b.get(ap) == Some(&b',') {
                        ap = j_ws(b, ap + 1);
                    }
                }
                Some(if b.get(ap) == Some(&b']') { ap + 1 } else { ap })
            }
            _ => j_skip(b, vp),
        }) else {
            hazards.push(DataHazard::warn(
                "TRUNCATED_SCHEMA",
                "duckdb_tables",
                "DuckDB catalog JSON exceeded 2 MiB streaming cap — showing partial table list",
            ));
            return (tables, hazards);
        };
        p = next_p;
        if !name.is_empty() {
            let qn = quote_sql_ident(&name);
            let full_name = if schema.is_empty() || schema == "main" {
                qn
            } else {
                format!("{}.{qn}", quote_sql_ident(&schema))
            };
            if this_tbl_capped && !col_cap_warned {
                col_cap_warned = true;
                hazards.push(DataHazard::warn(
                    "WIDE_SCHEMA",
                    format!("table:{full_name}"),
                    "DuckDB schema exceeded column budget (500/table, 4,096/database) — extra columns omitted to bound RAM < 12 MiB",
                ));
            }
            total_cols += cols.len();
            tables.push(TableXray {
                name: full_name,
                kind: "table".into(),
                row_count: Some(rows),
                row_count_exact: !wal_active && rows == 0,
                columns: cols,
                ..Default::default()
            });
        }
        p = j_ws(b, p);
        if b.get(p) == Some(&b',') {
            p = j_ws(b, p + 1);
        }
    }
    if tbl_cap_hit || stdout_capped {
        hazards.push(DataHazard::warn(
            "TRUNCATED_SCHEMA",
            "duckdb_tables",
            "DuckDB database exceeds 4,096 tables or 2 MiB catalog cap — showing partial table list",
        ));
    }
    (tables, hazards)
}

fn fb_root_table(buf: &[u8]) -> Option<usize> {
    let o = (buf.len() >= 8).then(|| usize::try_from(le_u32(buf, 0)).ok())??;
    (o >= 4 && o.checked_add(4)? <= buf.len()).then_some(o)
}

fn fb_slot_offset(buf: &[u8], table_pos: usize, slot: usize) -> Option<usize> {
    if table_pos + 4 > buf.len() {
        return None;
    }
    let vt_pos =
        usize::try_from((table_pos as isize).checked_sub(le_i32(buf, table_pos) as isize)?).ok()?;
    let entry = 4 + slot.checked_mul(2)?;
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
    let rel = (pos + 4 <= buf.len()).then(|| usize::try_from(le_u32(buf, pos)).ok())??;
    (rel >= 4).then(|| pos.checked_add(rel))?.filter(|&t| t <= buf.len())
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
    let len = (spos + 4 <= buf.len()).then(|| usize::try_from(le_u32(buf, spos)).ok())??;
    let raw = buf.get(spos.checked_add(4)?..spos.checked_add(4)?.checked_add(len)?)?;
    let s = core::str::from_utf8(raw).ok()?;
    Some(&s[..floor_char_boundary(s, 512)])
}

fn fb_vec_hdr(
    buf: &[u8],
    table_pos: usize,
    slot: usize,
    elem_bytes: usize,
    cap: usize,
) -> Option<(usize, usize, usize)> {
    let vpos = fb_table_field_table(buf, table_pos, slot)?;
    let raw_cnt = (vpos + 4 <= buf.len()).then(|| usize::try_from(le_u32(buf, vpos)).ok())??;
    let cnt = raw_cnt.min(cap);
    let start = vpos.checked_add(4)?;
    (start.checked_add(cnt.checked_mul(elem_bytes)?)? <= buf.len()).then_some((start, cnt, raw_cnt))
}

fn fb_map_structs<T>(
    buf: &[u8],
    table_pos: usize,
    slot: usize,
    elem_bytes: usize,
    cap: usize,
    mut f: impl FnMut(&[u8]) -> T,
) -> Option<(Vec<T>, usize)> {
    let (s, cnt, raw_cnt) = fb_vec_hdr(buf, table_pos, slot, elem_bytes, cap)?;
    Some((
        (0..cnt).map(|i| f(&buf[s + i * elem_bytes..s + (i + 1) * elem_bytes])).collect(),
        raw_cnt,
    ))
}

fn fb_table_offset_vec(buf: &[u8], table_pos: usize, slot: usize) -> Option<(Vec<usize>, usize)> {
    let (s, cnt, raw_cnt) = fb_vec_hdr(buf, table_pos, slot, 4, MAX_ARROW_FIELDS)?;
    Some(((0..cnt).filter_map(|i| fb_deref(buf, s + i * 4)).collect(), raw_cnt))
}

type SpanInfo = (usize, Option<usize>, usize, bool);

fn fb_field_spans(
    buf: &[u8],
    field_pos: usize,
    meta_ver: i16,
    depth: usize,
    memo: &mut HashMap<usize, SpanInfo>,
    visiting: &mut [usize; 17],
    visits: &mut usize,
) -> SpanInfo {
    if let Some(&cached) = memo.get(&field_pos) {
        return cached;
    }
    if depth > 16 || *visits >= 32_768 || visiting[..depth].contains(&field_pos) {
        return (1, None, 0, true);
    }
    visiting[depth] = field_pos;
    *visits += 1;
    if fb_slot_offset(buf, field_pos, 4).is_some() {
        let res = (1, Some(2), 0, false);
        memo.insert(field_pos, res);
        return res;
    }
    let tt = fb_table_u8(buf, field_pos, 2).unwrap_or(0);
    let (children, raw_ch_cnt) = fb_table_offset_vec(buf, field_pos, 5).unwrap_or_default();
    let (mut span, mut ch_bufs, mut var_slots, mut truncated) =
        (1usize, Some(0usize), 0usize, raw_ch_cnt > MAX_ARROW_FIELDS);
    for cp in children {
        let (cs, cb, cv, ct) = fb_field_spans(buf, cp, meta_ver, depth + 1, memo, visiting, visits);
        span = span.saturating_add(cs);
        ch_bufs = ch_bufs.zip(cb).map(|(a, b)| a.saturating_add(b));
        var_slots = var_slots.saturating_add(cv);
        truncated |= ct;
    }
    let (bspan, vslots) = if truncated {
        (None, 0)
    } else {
        match tt {
            1 => (Some(0), var_slots),
            2 | 3 | 6 | 7 | 8 | 9 | 10 | 11 | 15 | 18 => (Some(2), var_slots),
            4 | 5 | 19 | 20 => (Some(3), var_slots),
            23 | 24 => (Some(2), var_slots.saturating_add(1)),
            12 | 17 | 21 => (ch_bufs.map(|b| 2 + b), var_slots),
            25 | 26 => (ch_bufs.map(|b| 3 + b), var_slots),
            13 | 16 => (ch_bufs.map(|b| 1 + b), var_slots),
            14 => {
                let mode = fb_table_field_table(buf, field_pos, 3)
                    .and_then(|tp| fb_table_i16(buf, tp, 0))
                    .unwrap_or(0);
                let own = (if mode == 1 { 2 } else { 1 }) + usize::from(meta_ver < 4);
                (ch_bufs.map(|b| own + b), var_slots)
            }
            22 => (ch_bufs, var_slots),
            _ => (None, var_slots),
        }
    };
    let res = (span, bspan, vslots, truncated);
    memo.insert(field_pos, res);
    res
}

fn parse_fb_schema(buf: &[u8], schema_pos: usize, meta_ver: i16) -> (Vec<ArrowFieldMeta>, bool) {
    let Some((field_positions, raw_total)) = fb_table_offset_vec(buf, schema_pos, 1) else {
        return (Vec::new(), false);
    };
    let mut schema_capped = raw_total > MAX_ARROW_FIELDS;
    let mut out = Vec::with_capacity(field_positions.len());
    let (mut cum_node_offset, mut offsets_invalid, mut span_visits) = (0usize, false, 0usize);
    let (mut span_memo, mut span_visiting) = (HashMap::new(), [0usize; 17]);

    for fp in field_positions {
        let node_offset = if offsets_invalid { usize::MAX } else { cum_node_offset };
        let (mut buf_span, mut var_slots) = (None, 0usize);
        if !offsets_invalid {
            let (fspan, bspan, vslots, ftrunc) = fb_field_spans(
                buf,
                fp,
                meta_ver,
                0,
                &mut span_memo,
                &mut span_visiting,
                &mut span_visits,
            );
            if ftrunc {
                (offsets_invalid, schema_capped) = (true, true);
            } else {
                cum_node_offset = cum_node_offset.saturating_add(fspan);
                (buf_span, var_slots) = (bspan, vslots);
            }
        }
        let mut fm = ArrowFieldMeta {
            name: fb_table_str(buf, fp, 0).unwrap_or("col").to_string(),
            nullable: fb_table_u8(buf, fp, 1).unwrap_or(0) != 0,
            type_tag: fb_table_u8(buf, fp, 2).unwrap_or(0),
            int_bits: 64,
            int_signed: true,
            time_ups: 1,
            dict_idx_bits: 32,
            dict_idx_signed: true,
            has_children: fb_table_offset_vec(buf, fp, 5).is_some_and(|(v, _)| !v.is_empty()),
            node_offset,
            buf_span,
            var_slots,
            ..Default::default()
        };
        let type_tbl = fb_table_field_table(buf, fp, 3);
        if let Some(dp) = fb_table_field_table(buf, fp, 4) {
            fm.dict_id = Some(fb_table_i64(buf, dp, 0).unwrap_or(0));
            if let Some(ip) = fb_table_field_table(buf, dp, 1) {
                fm.dict_idx_bits = fb_table_i32(buf, ip, 0).unwrap_or(32);
                fm.dict_idx_signed = fb_table_u8(buf, ip, 1).unwrap_or(0) != 0;
            }
        }
        fm.dtype = match fm.type_tag {
            2 => {
                if let Some(tp) = type_tbl {
                    fm.int_bits = fb_table_i32(buf, tp, 0).unwrap_or(64);
                    fm.int_signed = fb_table_u8(buf, tp, 1).unwrap_or(0) != 0;
                }
                format!("{}{}", if fm.int_signed { "int" } else { "uint" }, fm.int_bits)
            }
            3 => {
                fm.fp_prec = type_tbl.and_then(|tp| fb_table_i16(buf, tp, 0)).unwrap_or(0);
                ["float16", "float32", "float64"][fm.fp_prec.clamp(0, 2) as usize].into()
            }
            7 => {
                let prec = type_tbl.and_then(|tp| fb_table_i32(buf, tp, 0)).unwrap_or(0);
                fm.dec_scale = type_tbl.and_then(|tp| fb_table_i32(buf, tp, 1)).unwrap_or(0);
                fm.int_bits = type_tbl.and_then(|tp| fb_table_i32(buf, tp, 2)).unwrap_or(128);
                format!("decimal({prec},{})", fm.dec_scale)
            }
            8 => {
                let unit = type_tbl.and_then(|tp| fb_table_i16(buf, tp, 0)).unwrap_or(1);
                fm.int_bits = if unit == 0 { 32 } else { 64 };
                if unit == 0 { "date32" } else { "date64" }.into()
            }
            9 => {
                let unit = type_tbl.and_then(|tp| fb_table_i16(buf, tp, 0)).unwrap_or(1);
                fm.int_bits = type_tbl
                    .and_then(|tp| fb_table_i32(buf, tp, 1))
                    .unwrap_or(if unit <= 1 { 32 } else { 64 });
                let (u_s, ups) =
                    [("s", 1), ("ms", 1_000), ("us", 1_000_000), ("ns", 1_000_000_000)]
                        [unit.clamp(0, 3) as usize];
                fm.time_ups = ups;
                format!("time[{u_s}]")
            }
            10 => {
                let unit = type_tbl.and_then(|tp| fb_table_i16(buf, tp, 0)).unwrap_or(0);
                fm.ts_utc =
                    !type_tbl.and_then(|tp| fb_table_str(buf, tp, 1)).unwrap_or("").is_empty();
                fm.time_ups = [1, 1_000, 1_000_000, 1_000_000_000][unit.clamp(0, 3) as usize];
                "timestamp".into()
            }
            15 => {
                let raw_fw = type_tbl.and_then(|tp| fb_table_i32(buf, tp, 0)).unwrap_or(0).max(0);
                fm.fixed_width = usize::try_from(raw_fw).unwrap_or(usize::MAX);
                format!("fixed_binary[{}]", fm.fixed_width)
            }
            18 => {
                fm.time_ups = i64::from(
                    type_tbl.and_then(|tp| fb_table_i16(buf, tp, 0)).unwrap_or(1).clamp(0, 3),
                );
                "duration".into()
            }
            t => {
                const TAGS: &str = "_ null _ _ binary utf8 bool _ _ _ _ interval list struct \
                    union _ fixed_size_list map _ large_binary large_utf8 list run_end_encoded \
                    binary_view utf8_view list_view large_list_view";
                TAGS.split_ascii_whitespace()
                    .nth(usize::from(t))
                    .filter(|&s| s != "_")
                    .unwrap_or("arrow_any")
                    .into()
            }
        };
        if fm.dict_id.is_some() {
            fm.dtype = format!("dict<{}>", fm.dtype);
        }
        out.push(fm);
    }
    (out, schema_capped)
}

fn parse_fb_record_batch(slice: &[u8], rb: usize, need_buffers: bool) -> IpcBatchInfo {
    let length = fb_table_i64(slice, rb, 0).unwrap_or(0).max(0) as u64;
    let nulls = fb_map_structs(slice, rb, 1, 16, 8192, |n| le_i64(n, 8).max(0) as u64)
        .map_or_else(Vec::new, |(v, _)| v);
    let bufs = if need_buffers {
        fb_map_structs(slice, rb, 2, 16, 8192, |b| {
            (le_i64(b, 0).max(0) as u64, le_i64(b, 8).max(0) as u64)
        })
        .map_or_else(Vec::new, |(v, _)| v)
    } else {
        Vec::new()
    };
    let comp = fb_table_field_table(slice, rb, 3).map(|cp| {
        let codec = fb_table_u8(slice, cp, 0).unwrap_or(0);
        let method = fb_table_u8(slice, cp, 1).unwrap_or(0);
        let lbl = match codec {
            0 => "LZ4_FRAME",
            1 => "ZSTD",
            _ => "COMPRESSED",
        };
        (lbl, if method == 0 { codec } else { u8::MAX })
    });
    let var_cnts = if need_buffers {
        fb_map_structs(slice, rb, 4, 8, 8192, |b| {
            usize::try_from(le_i64(b, 0).max(0)).unwrap_or(usize::MAX)
        })
        .map_or_else(Vec::new, |(v, _)| v)
    } else {
        Vec::new()
    };
    (length, nulls, comp, bufs, var_cnts)
}

fn ipc_msg_hdr(slice: &[u8], mroot: usize, want_ht: u8) -> Option<(usize, u64)> {
    (fb_table_u8(slice, mroot, 1).unwrap_or(0) == want_ht).then_some(())?;
    let body_len = u64::try_from(fb_table_i64(slice, mroot, 3).unwrap_or(0)).ok()?;
    Some((fb_table_field_table(slice, mroot, 2)?, body_len))
}

fn ipc_msg_root(mbuf: &[u8]) -> Option<(&[u8], usize)> {
    let s = mbuf.get(if mbuf.len() >= 8 && le_u32(mbuf, 0) == 0xffff_ffff { 8 } else { 4 }..)?;
    Some((s, fb_root_table(s)?))
}

fn parse_ipc_message_batch(mbuf: &[u8], need_buffers: bool) -> Option<(IpcBatchInfo, u64)> {
    let (s, mroot) = ipc_msg_root(mbuf)?;
    parse_ipc_message_batch_inner(s, mroot, need_buffers)
}

fn parse_ipc_message_batch_inner(
    slice: &[u8],
    mroot: usize,
    need_buffers: bool,
) -> Option<(IpcBatchInfo, u64)> {
    let (rb, body_len) = ipc_msg_hdr(slice, mroot, 3)?;
    Some((parse_fb_record_batch(slice, rb, need_buffers), body_len))
}

fn parse_ipc_message_dict(mbuf: &[u8]) -> Option<(i64, bool, IpcBatchInfo, u64)> {
    let (s, mroot) = ipc_msg_root(mbuf)?;
    parse_ipc_message_dict_inner(s, mroot)
}

fn parse_ipc_message_dict_inner(
    slice: &[u8],
    mroot: usize,
) -> Option<(i64, bool, IpcBatchInfo, u64)> {
    let (db, body_len) = ipc_msg_hdr(slice, mroot, 2)?;
    let (dict_id, is_delta) =
        (fb_table_i64(slice, db, 0).unwrap_or(0), fb_table_u8(slice, db, 2).unwrap_or(0) != 0);
    Some((
        dict_id,
        is_delta,
        parse_fb_record_batch(slice, fb_table_field_table(slice, db, 1)?, true),
        body_len,
    ))
}

struct IpcColCtx<'a> {
    file: &'a fs::File,
    body_off: u64,
    body_len: u64,
    comp: Option<u8>,
    be: bool,
    scratch: &'a mut Vec<u8>,
}

macro_rules! ctx_rd {
    ($($fn:ident -> $t:ty: $be_f:ident, $le_f:ident);+ $(;)?) => {
        $(#[inline] fn $fn(&self, b: &[u8], o: usize) -> $t {
            if self.be { $be_f(b, o) } else { $le_f(b, o) }
        })+
    };
}

impl<'a> IpcColCtx<'a> {
    fn new(
        file: &'a fs::File,
        (body_off, body_len): (u64, u64),
        comp: Option<u8>,
        be: bool,
        scratch: &'a mut Vec<u8>,
    ) -> Self {
        Self { file, body_off, body_len, comp, be, scratch }
    }

    ctx_rd! {
        u16 -> u16: be_u16, le_u16; i16 -> i16: be_i16, le_i16;
        u32 -> u32: be_u32, le_u32; i32 -> i32: be_i32, le_i32;
        u64 -> u64: be_u64, le_u64; i64 -> i64: be_i64, le_i64;
    }

    fn load(&mut self, (off, sz): (u64, u64), max_out: usize, out: &mut Vec<u8>) -> Option<()> {
        self.load_raw((off, sz), self.comp, max_out, out)
    }

    fn load_raw(
        &mut self,
        (off, sz): (u64, u64),
        comp_override: Option<u8>,
        max_out: usize,
        out: &mut Vec<u8>,
    ) -> Option<()> {
        out.clear();
        if off.checked_add(sz)? > self.body_len {
            return None;
        }
        if sz == 0 || max_out == 0 {
            return Some(());
        }
        let abs = self.body_off.checked_add(off)?;
        let sz_usize = usize::try_from(sz).unwrap_or(usize::MAX);
        let Some(codec) = comp_override else {
            let want = sz_usize.min(max_out);
            crate::sys::resize_exact_zeroed(out, want);
            let got = pread_full(self.file, out, abs).ok()?;
            out.truncate(got);
            return (got == want).then_some(());
        };
        if sz < 8 || !matches!(codec, 0 | 1) {
            return None;
        }
        let read_n = sz_usize.min(MAX_COMP_SAMPLE_READ);
        crate::sys::resize_exact_zeroed(self.scratch, read_n);
        let got = pread_full(self.file, self.scratch, abs).ok()?;
        self.scratch.truncate(got);
        if got < 8 {
            return None;
        }
        let uncomp_len = le_i64(self.scratch, 0);
        if uncomp_len == 0 {
            return Some(());
        }
        if uncomp_len == -1 {
            out.extend_from_slice(
                &self.scratch[8..self.scratch.len().min(8usize.saturating_add(max_out))],
            );
            return Some(());
        }
        let want = usize::try_from(uncomp_len).ok()?.min(max_out);
        if codec == 0 {
            decompress_lz4_frame_into(&self.scratch[8..], out, want)
        } else {
            decompress_zstd_into(
                &self.scratch[8..],
                out,
                want,
                u64::try_from(read_n).unwrap_or(u64::MAX) < sz,
            )
        }
    }

    fn load_exact(&mut self, buf: (u64, u64), need: usize, out: &mut Vec<u8>) -> Option<()> {
        self.load(buf, need, out)?;
        (out.len() >= need).then_some(())
    }

    fn load_validity(
        &mut self,
        vbuf: (u64, u64),
        want: usize,
        val_buf: &mut Vec<u8>,
    ) -> Option<bool> {
        if vbuf.1 == 0 {
            return Some(false);
        }
        self.load_exact(vbuf, want.div_ceil(8), val_buf).map(|()| true)
    }

    fn read_int_i128(&self, s: &[u8], w: usize, signed: bool) -> i128 {
        match (w, signed) {
            (1, true) => i128::from(s[0] as i8),
            (1, false) => i128::from(s[0]),
            (2, true) => i128::from(self.i16(s, 0)),
            (2, false) => i128::from(self.u16(s, 0)),
            (4, true) => i128::from(self.i32(s, 0)),
            (4, false) => i128::from(self.u32(s, 0)),
            (8, true) => i128::from(self.i64(s, 0)),
            _ => i128::from(self.u64(s, 0)),
        }
    }

    fn decode_remote_cell(
        &mut self,
        (vb_off, vb_sz): (u64, u64),
        boff: u64,
        len: u64,
        is_utf8: bool,
        dat_buf: &mut Vec<u8>,
    ) -> String {
        if !is_utf8 {
            return if self.comp.is_some() || boff.saturating_add(len) <= vb_sz {
                format!("<{len} bytes>")
            } else {
                "…".into()
            };
        }
        if self.comp.is_none() {
            let take = len.min(256) as usize;
            return boff
                .checked_add(len)
                .filter(|&e| e <= vb_sz)
                .and_then(|_| self.load_raw((vb_off + boff, vb_sz - boff), None, take, dat_buf))
                .map_or_else(
                    || "…".into(),
                    |()| clamp_utf8_bytes(&dat_buf[..take], (take as u64) < len),
                );
        }
        let want_p =
            usize::try_from(boff.saturating_add(256).min(256 * 1024)).unwrap_or(256 * 1024);
        let uo = usize::try_from(boff).unwrap_or(usize::MAX);
        let ul = usize::try_from(len).unwrap_or(usize::MAX);
        self.load((vb_off, vb_sz), want_p, dat_buf)
            .filter(|()| uo < dat_buf.len() || (ul == 0 && uo <= dat_buf.len()))
            .map_or_else(
                || "…".into(),
                |()| {
                    let end = uo.saturating_add(ul).min(dat_buf.len());
                    clamp_utf8_bytes(&dat_buf[uo..end], end - uo < ul)
                },
            )
    }
}

fn clamp_utf8_bytes(b: &[u8], truncated: bool) -> String {
    clamp_cell_str(&String::from_utf8_lossy(trim_utf8_trunc(b, truncated)), 40)
}

pub(crate) fn format_decimal256(s: &[u8], scale: i32, be: bool) -> String {
    let (lo, hi) = if be {
        (
            i128::from_be_bytes(s[16..32].try_into().unwrap()),
            i128::from_be_bytes(s[0..16].try_into().unwrap()),
        )
    } else {
        (
            i128::from_le_bytes(s[0..16].try_into().unwrap()),
            i128::from_le_bytes(s[16..32].try_into().unwrap()),
        )
    };
    if (-38..=38).contains(&scale) && ((lo >= 0 && hi == 0) || (lo < 0 && hi == -1)) {
        return format_scaled_decimal(lo, scale);
    }
    let mut limbs = if be {
        [be_u64(s, 24), be_u64(s, 16), be_u64(s, 8), be_u64(s, 0)]
    } else {
        [le_u64(s, 0), le_u64(s, 8), le_u64(s, 16), le_u64(s, 24)]
    };
    let neg = (limbs[3] >> 63) != 0;
    if neg {
        let mut carry = 1u128;
        for w in &mut limbs {
            let v = u128::from(!*w) + carry;
            (*w, carry) = (v as u64, v >> 64);
        }
    }
    let mut digits = Vec::with_capacity(78);
    while limbs.iter().any(|&w| w != 0) {
        let mut rem = 0u128;
        for w in limbs.iter_mut().rev() {
            let cur = (rem << 64) | u128::from(*w);
            (*w, rem) = ((cur / 10) as u64, cur % 10);
        }
        digits.push(b'0' + rem as u8);
    }
    if digits.is_empty() {
        return "0".into();
    }
    digits.reverse();
    let (raw, sign) = (String::from_utf8(digits).unwrap_or_default(), if neg { "-" } else { "" });
    if scale <= 0 {
        format!("{sign}{raw}{}", "0".repeat(scale.unsigned_abs().min(76) as usize))
    } else {
        let sc = (scale as u32).min(76) as usize;
        if raw.len() <= sc {
            format!("{sign}0.{}{raw}", "0".repeat(sc - raw.len()))
        } else {
            let split = raw.len() - sc;
            format!("{sign}{}.{}", &raw[..split], &raw[split..])
        }
    }
}

type DictMap = HashMap<i64, (Vec<String>, bool)>;

fn decode_arrow_samples(
    ctx: &mut IpcColCtx<'_>,
    fields: &[ArrowFieldMeta],
    (bufs, var_cnts, dict_map): (&[(u64, u64)], &[usize], &DictMap),
    want: usize,
    (val_buf, off_buf, dat_buf): (&mut Vec<u8>, &mut Vec<u8>, &mut Vec<u8>),
) -> Vec<Vec<String>> {
    if want == 0 || fields.is_empty() {
        return Vec::new();
    }
    let (mut buf_idx, mut var_idx, mut per_col) =
        (0usize, 0usize, Vec::with_capacity(fields.len()));
    for fm in fields.iter().take(16) {
        let Some(fixed_nb) = fm.buf_span else {
            per_col.push(vec!["…".into(); want]);
            break;
        };
        if var_idx.saturating_add(fm.var_slots) > var_cnts.len() {
            break;
        }
        let extra = var_cnts[var_idx..var_idx + fm.var_slots]
            .iter()
            .fold(0usize, |a, &c| a.saturating_add(c));
        var_idx += fm.var_slots;
        let nb = fixed_nb.saturating_add(extra);
        if buf_idx.saturating_add(nb) > bufs.len() {
            break;
        }
        let col_bufs = &bufs[buf_idx..buf_idx + nb];
        buf_idx += nb;
        let vals = if let Some(did) = fm.dict_id {
            decode_dict_col_samples(ctx, fm, col_bufs, dict_map, did, want, (val_buf, dat_buf))
                .unwrap_or_else(|| vec!["…".into(); want])
        } else if fm.has_children {
            vec!["…".into(); want]
        } else if fm.type_tag == 1 {
            vec!["NULL".into(); want]
        } else {
            decode_one_arrow_col(ctx, fm, col_bufs, want, (val_buf, off_buf, dat_buf))
                .unwrap_or_else(|| vec!["…".into(); want])
        };
        per_col.push(vals);
    }
    crate::sketch::transpose_col_samples(&per_col, want, fields.len())
}

fn decode_dict_col_samples(
    ctx: &mut IpcColCtx<'_>,
    fm: &ArrowFieldMeta,
    col_bufs: &[(u64, u64)],
    dict_map: &DictMap,
    dict_id: i64,
    want: usize,
    (val_buf, dat_buf): (&mut Vec<u8>, &mut Vec<u8>),
) -> Option<Vec<String>> {
    let (dict_vals, _) = dict_map.get(&dict_id)?;
    if col_bufs.len() < 2 || !matches!(fm.dict_idx_bits, 8 | 16 | 32 | 64) {
        return None;
    }
    let has_v = ctx.load_validity(col_bufs[0], want, val_buf)?;
    let w = (fm.dict_idx_bits as usize) / 8;
    ctx.load_exact(col_bufs[1], w * want, dat_buf)?;
    Some(
        (0..want)
            .map(|r| {
                if has_v && (val_buf[r / 8] & (1 << (r % 8))) == 0 {
                    return "NULL".into();
                }
                let ix = usize::try_from(ctx.read_int_i128(
                    &dat_buf[r * w..(r + 1) * w],
                    w,
                    fm.dict_idx_signed,
                ))
                .ok();
                ix.and_then(|i| dict_vals.get(i)).cloned().unwrap_or_else(|| "…".into())
            })
            .collect(),
    )
}

fn decode_one_arrow_col(
    ctx: &mut IpcColCtx<'_>,
    fm: &ArrowFieldMeta,
    col_bufs: &[(u64, u64)],
    want: usize,
    (val_buf, off_buf, dat_buf): (&mut Vec<u8>, &mut Vec<u8>, &mut Vec<u8>),
) -> Option<Vec<String>> {
    let has_v = ctx.load_validity(col_bufs[0], want, val_buf)?;
    let is_valid = |r: usize, vb: &[u8]| !has_v || ((vb[r / 8] >> (r % 8)) & 1) != 0;
    let mut out = Vec::with_capacity(want);
    match fm.type_tag {
        6 => {
            ctx.load_exact(col_bufs[1], want.div_ceil(8), dat_buf)?;
            for r in 0..want {
                out.push(if !is_valid(r, val_buf) {
                    "NULL".into()
                } else {
                    (((dat_buf[r / 8] >> (r % 8)) & 1) != 0).to_string()
                });
            }
        }
        2 | 8 | 9 | 10 | 18 => {
            if !matches!(fm.int_bits, 8 | 16 | 32 | 64) {
                return None;
            }
            let w = (fm.int_bits as usize) / 8;
            if (matches!(fm.type_tag, 8 | 9) && !matches!(w, 4 | 8))
                || (matches!(fm.type_tag, 10 | 18) && w != 8)
            {
                return None;
            }
            ctx.load_exact(col_bufs[1], w * want, dat_buf)?;
            for r in 0..want {
                if !is_valid(r, val_buf) {
                    out.push("NULL".into());
                    continue;
                }
                let s = &dat_buf[r * w..(r + 1) * w];
                out.push(match fm.type_tag {
                    8 if w == 4 => format_epoch_days(i64::from(ctx.i32(s, 0))),
                    8 => format_epoch_days(ctx.i64(s, 0).div_euclid(86_400_000)),
                    9 if w == 4 => format_time_hms_ms(i64::from(ctx.i32(s, 0)), fm.time_ups),
                    9 => format_time_hms_ms(ctx.i64(s, 0), fm.time_ups),
                    10 => format_epoch_ts(ctx.i64(s, 0), fm.time_ups, fm.ts_utc),
                    18 => format!(
                        "{}{}",
                        ctx.i64(s, 0),
                        ["s", "ms", "us", "ns"][fm.time_ups.clamp(0, 3) as usize]
                    ),
                    _ => ctx.read_int_i128(s, w, fm.int_signed).to_string(),
                });
            }
        }
        3 => {
            let w = [2, 4, 8][fm.fp_prec.clamp(0, 2) as usize];
            ctx.load_exact(col_bufs[1], w * want, dat_buf)?;
            for r in 0..want {
                out.push(if !is_valid(r, val_buf) {
                    "NULL".into()
                } else if w == 2 {
                    format_clean_f32(f16_to_f32(ctx.u16(dat_buf, r * 2)))
                } else if w == 4 {
                    format_clean_f32(f32::from_bits(ctx.u32(dat_buf, r * 4)))
                } else {
                    format_clean_f64(f64::from_bits(ctx.u64(dat_buf, r * 8)))
                });
            }
        }
        7 if matches!(fm.int_bits, 32 | 64 | 128 | 256) => {
            let w = (fm.int_bits as usize) / 8;
            ctx.load_exact(col_bufs[1], w * want, dat_buf)?;
            for r in 0..want {
                if !is_valid(r, val_buf) {
                    out.push("NULL".into());
                    continue;
                }
                let s = &dat_buf[r * w..(r + 1) * w];
                out.push(match w {
                    4 => format_scaled_decimal(i128::from(ctx.i32(s, 0)), fm.dec_scale),
                    8 => format_scaled_decimal(i128::from(ctx.i64(s, 0)), fm.dec_scale),
                    16 => {
                        let raw: [u8; 16] = s.try_into().unwrap();
                        let v = if ctx.be {
                            i128::from_be_bytes(raw)
                        } else {
                            i128::from_le_bytes(raw)
                        };
                        format_scaled_decimal(v, fm.dec_scale)
                    }
                    _ => format_decimal256(s, fm.dec_scale, ctx.be),
                });
            }
        }
        15 => {
            ctx.load_exact(
                col_bufs[1],
                fm.fixed_width.saturating_mul(want).min(16 * 1024),
                dat_buf,
            )?;
            for r in 0..want {
                out.push(if !is_valid(r, val_buf) {
                    "NULL".into()
                } else {
                    format!("<{} bytes>", fm.fixed_width)
                });
            }
        }
        23 | 24 => {
            let is_utf8 = fm.type_tag == 24;
            ctx.load_exact(col_bufs[1], 16 * want, off_buf)?;
            for r in 0..want {
                if !is_valid(r, val_buf) {
                    out.push("NULL".into());
                    continue;
                }
                let v = &off_buf[r * 16..(r + 1) * 16];
                let Ok(len) = usize::try_from(ctx.i32(v, 0)) else {
                    out.push("…".into());
                    continue;
                };
                if len <= 12 {
                    out.push(if is_utf8 {
                        clamp_utf8_bytes(&v[4..4 + len], false)
                    } else {
                        format!("<{len} bytes>")
                    });
                    continue;
                }
                let cell = usize::try_from(ctx.i32(v, 8))
                    .ok()
                    .zip(u64::try_from(ctx.i32(v, 12)).ok())
                    .and_then(|(bi, bo)| col_bufs.get(2 + bi).map(|&vb| (vb, bo)))
                    .map(|(vb, bo)| ctx.decode_remote_cell(vb, bo, len as u64, is_utf8, dat_buf));
                out.push(cell.unwrap_or_else(|| "…".into()));
            }
        }
        5 | 4 | 20 | 19 => {
            let (is_utf8, off_w) =
                (matches!(fm.type_tag, 5 | 20), if matches!(fm.type_tag, 5 | 4) { 4 } else { 8 });
            ctx.load_exact(col_bufs[1], (want + 1) * off_w, off_buf)?;
            let read_off = |i: usize, ob: &[u8], be: bool| -> Option<u64> {
                if off_w == 4 {
                    u64::try_from(if be { be_i32(ob, i * 4) } else { le_i32(ob, i * 4) }).ok()
                } else {
                    u64::try_from(if be { be_i64(ob, i * 8) } else { le_i64(ob, i * 8) }).ok()
                }
            };
            let (o0, o_end) = (read_off(0, off_buf, ctx.be)?, read_off(want, off_buf, ctx.be)?);
            if o_end < o0 || (ctx.comp.is_none() && o0 > col_bufs[2].1) {
                return None;
            }
            if ctx.comp.is_none() && o_end.saturating_sub(o0) > 64 * 1024 {
                if col_bufs[2].0.checked_add(col_bufs[2].1)? > ctx.body_len {
                    return None;
                }
                for r in 0..want {
                    if !is_valid(r, val_buf) {
                        out.push("NULL".into());
                    } else if let (Some(a), Some(b)) =
                        (read_off(r, off_buf, ctx.be), read_off(r + 1, off_buf, ctx.be))
                        && a <= b
                    {
                        out.push(ctx.decode_remote_cell(col_bufs[2], a, b - a, is_utf8, dat_buf));
                    } else {
                        out.push("…".into());
                    }
                }
                return Some(out);
            }
            let base = if ctx.comp.is_some() { 0 } else { o0 };
            let max_d =
                usize::try_from(o_end.saturating_sub(base).min(256 * 1024)).unwrap_or(256 * 1024);
            ctx.load(
                (col_bufs[2].0.saturating_add(base), col_bufs[2].1.saturating_sub(base)),
                max_d,
                dat_buf,
            )?;
            for r in 0..want {
                if !is_valid(r, val_buf) {
                    out.push("NULL".into());
                    continue;
                }
                let Some((ra, rb)) = read_off(r, off_buf, ctx.be)
                    .zip(read_off(r + 1, off_buf, ctx.be))
                    .filter(|&(ra, rb)| ra >= base && rb >= ra)
                else {
                    out.push("…".into());
                    continue;
                };
                let (a, b) = (
                    usize::try_from(ra - base).unwrap_or(usize::MAX),
                    usize::try_from(rb - base).unwrap_or(usize::MAX),
                );
                if !is_utf8 {
                    out.push(if ctx.comp.is_some() || b <= dat_buf.len() {
                        format!("<{} bytes>", rb - ra)
                    } else {
                        "…".into()
                    });
                } else if a < dat_buf.len() || (a == b && a <= dat_buf.len()) {
                    let end = b.min(dat_buf.len());
                    out.push(clamp_utf8_bytes(&dat_buf[a..end], end < b));
                } else {
                    out.push("…".into());
                }
            }
        }
        _ => return None,
    }
    Some(out)
}
