//! Zero-DOM JSONL / NDJSON X-ray (`head`/`mid`/`tail` `256 KiB` windows + parallel `--full` engine).
//! Discovers top-level union schema, presence %, inferred types, unpaired `\uD800`..`\uDFFF`
//! lone surrogates, `WIDE_CELL_TRAP`, `EMBEDDED_NUL`, and width-clamped sample records.

use std::{
    collections::HashMap,
    hash::{BuildHasherDefault, Hasher},
    io::{self, Read, Seek, SeekFrom},
    path::Path,
};

use crate::{
    auth::rapid_hash64,
    hazards::{DataHazard, find_lone_json_surrogate},
    simd::{ByteHazards, scan_byte_hazards_with_seam},
    sketch::{ColumnXray, DatasetXray, Hll10, TableXray},
    sys::{FileStamp, clamp_cell_str, open_regular_ro, pread_full},
    tabular::{
        ParsedNum, WINDOW_BYTES, fast_parse_number, fold_opt, read_three_windows,
        record_byte_hazards,
    },
};

const PARALLEL_JSONL_MIN_BYTES: u64 = 2 * 1024 * 1024;
const WORKER_READ_BYTES: usize = 128 * 1024;
const MAX_SCHEMA_KEYS: usize = 256;
const MAX_JSON_KEY_BYTES: usize = 256;
const MAX_JSONL_LINE_BYTES: usize = 512 * 1024;
const SURROGATE_MSG: &str = "unpaired UTF-16 JSON surrogate escape (`\\uD800`..`\\uDFFF`) — crashes strict JSONB/Rust decoders";

#[derive(Default)]
struct IdentityU64Hasher(u64);

impl Hasher for IdentityU64Hasher {
    #[inline(always)]
    fn finish(&self) -> u64 {
        self.0
    }
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
        self.0 = rapid_hash64(bytes);
    }
    #[inline(always)]
    fn write_u64(&mut self, i: u64) {
        self.0 = i;
    }
}

type FastKeyBuckets = HashMap<u64, Vec<usize>, BuildHasherDefault<IdentityU64Hasher>>;

#[derive(Clone, Default)]
struct JsonFieldStats {
    raw_key: Box<[u8]>,
    name: String,
    present_rows: u64,
    null_rows: u64,
    t_int: u64,
    t_float: u64,
    t_bool: u64,
    t_str: u64,
    t_arr: u64,
    t_obj: u64,
    min_int: Option<i64>,
    max_int: Option<i64>,
    min_num: Option<f64>,
    max_num: Option<f64>,
    max_val_bytes: usize,
    hll: Option<Box<Hll10>>,
}

impl JsonFieldStats {
    fn inferred_type(&self) -> String {
        let mut kinds = Vec::with_capacity(5);
        if self.t_int > 0 && self.t_float == 0 {
            kinds.push("int64");
        } else if self.t_float > 0 || self.t_int > 0 {
            kinds.push("float64");
        }
        for (cnt, lbl) in [
            (self.t_bool, "bool"),
            (self.t_str, "utf8"),
            (self.t_arr, "array"),
            (self.t_obj, "object"),
        ] {
            if cnt > 0 {
                kinds.push(lbl);
            }
        }
        if kinds.is_empty() { "null".into() } else { kinds.join("|") }
    }

    fn merge_from(&mut self, other: Self) {
        self.present_rows += other.present_rows;
        self.null_rows += other.null_rows;
        self.t_int += other.t_int;
        self.t_float += other.t_float;
        self.t_bool += other.t_bool;
        self.t_str += other.t_str;
        self.t_arr += other.t_arr;
        self.t_obj += other.t_obj;
        fold_opt(&mut self.min_int, other.min_int, i64::min);
        fold_opt(&mut self.max_int, other.max_int, i64::max);
        fold_opt(&mut self.min_num, other.min_num, f64::min);
        fold_opt(&mut self.max_num, other.max_num, f64::max);
        self.max_val_bytes = self.max_val_bytes.max(other.max_val_bytes);
        if let (Some(dh), Some(sh)) = (&mut self.hll, &other.hll) {
            dh.merge(sh);
        }
    }
}

#[derive(Default)]
struct JsonlAccumulator {
    fields: Vec<JsonFieldStats>,
    key_buckets: FastKeyBuckets,
    sampled_rows: u64,
    sampled_bytes: u64,
    malformed_lines: u64,
    sample_records: Vec<Vec<(usize, String)>>,
    track_hll: bool,
    bom_hazard: bool,
    surrogate: Option<(u64, usize)>,
}

impl JsonlAccumulator {
    fn new(track_hll: bool) -> Self {
        Self { track_hll, sample_records: Vec::with_capacity(3), ..Default::default() }
    }

    #[inline(always)]
    fn lookup_or_insert_field(&mut self, key_raw: &[u8], expected_col: usize) -> Option<usize> {
        if let Some(f) = self.fields.get(expected_col)
            && f.raw_key.as_ref() == key_raw
        {
            return Some(expected_col);
        }
        let kh = rapid_hash64(key_raw);
        if let Some(idx) = self
            .key_buckets
            .get(&kh)
            .and_then(|b| b.iter().copied().find(|&i| self.fields[i].raw_key.as_ref() == key_raw))
        {
            return Some(idx);
        }
        if self.fields.len() >= MAX_SCHEMA_KEYS || key_raw.len() > MAX_JSON_KEY_BYTES {
            return None;
        }
        let idx = self.fields.len();
        self.fields.push(JsonFieldStats {
            raw_key: key_raw.into(),
            name: String::from_utf8_lossy(key_raw).into_owned(),
            hll: self.track_hll.then(|| Box::new(Hll10::default())),
            ..Default::default()
        });
        self.key_buckets.entry(kh).or_default().push(idx);
        Some(idx)
    }

    fn merge_stripe(&mut self, other: Self) -> bool {
        self.sampled_rows += other.sampled_rows;
        self.sampled_bytes += other.sampled_bytes;
        self.malformed_lines += other.malformed_lines;
        let need_samples = self.sample_records.len() < 3 && !other.sample_records.is_empty();
        let mut remap =
            if need_samples { Vec::with_capacity(other.fields.len()) } else { Vec::new() };

        for of in other.fields {
            let kh = rapid_hash64(&of.raw_key);
            let existing = self
                .key_buckets
                .get(&kh)
                .and_then(|b| b.iter().copied().find(|&i| self.fields[i].raw_key == of.raw_key));
            let dst_idx = if let Some(idx) = existing {
                self.fields[idx].merge_from(of);
                idx
            } else if self.fields.len() < MAX_SCHEMA_KEYS {
                let idx = self.fields.len();
                self.key_buckets.entry(kh).or_default().push(idx);
                self.fields.push(of);
                idx
            } else {
                return false;
            };
            if need_samples {
                remap.push(dst_idx);
            }
        }
        if need_samples {
            for rec in other.sample_records {
                if self.sample_records.len() >= 3 {
                    break;
                }
                self.sample_records.push(
                    rec.into_iter().filter_map(|(oi, v)| Some((*remap.get(oi)?, v))).collect(),
                );
            }
        }
        true
    }

    fn ingest_line(&mut self, mut raw_line: &[u8], rel_line: u64, is_first_line: bool) {
        if is_first_line && raw_line.starts_with(&[0xef, 0xbb, 0xbf]) {
            raw_line = &raw_line[3..];
            self.bom_hazard = true;
        }
        let trimmed = raw_line.trim_ascii();
        if trimmed.is_empty() {
            return;
        }
        self.sampled_rows += 1;
        self.sampled_bytes += (raw_line.len() + 1) as u64;

        if self.surrogate.is_none()
            && memchr::memchr(b'\\', trimmed).is_some()
            && let Some(sur_off) = find_lone_json_surrogate(trimmed)
        {
            self.surrogate = Some((rel_line, sur_off));
        }
        if trimmed.len() < 2
            || trimmed[0] != b'{'
            || trimmed[trimmed.len() - 1] != b'}'
            || !self.parse_obj_body(trimmed)
        {
            self.malformed_lines += 1;
        }
    }

    fn parse_obj_body(&mut self, trimmed: &[u8]) -> bool {
        let want_sample = self.sample_records.len() < 3;
        let mut srec = if want_sample { Vec::with_capacity(8) } else { Vec::new() };
        let (mut i, end, mut expected_col) = (1usize, trimmed.len() - 1, 0usize);
        while i < end {
            while i < end && (trimmed[i].is_ascii_whitespace() || trimmed[i] == b',') {
                i += 1;
            }
            if i >= end {
                break;
            }
            if trimmed[i] != b'"' {
                return false;
            }
            let Some(after_k) = skip_json_str(trimmed, i) else { return false };
            let key_raw = &trimmed[i + 1..after_k - 1];
            i = after_k;
            while i < end && trimmed[i].is_ascii_whitespace() {
                i += 1;
            }
            if trimmed.get(i) != Some(&b':') {
                return false;
            }
            i += 1;
            while i < end && trimmed[i].is_ascii_whitespace() {
                i += 1;
            }
            let Some((val_slice, kind, after_v)) =
                (i < end).then(|| scan_json_val(trimmed, i)).flatten()
            else {
                return false;
            };
            i = after_v;

            let Some(fidx) = self.lookup_or_insert_field(key_raw, expected_col) else { continue };
            expected_col = fidx + 1;
            let st = &mut self.fields[fidx];
            st.max_val_bytes = st.max_val_bytes.max(val_slice.len());
            if matches!(kind, JsonValKind::Null) {
                st.null_rows += 1;
            } else {
                st.present_rows += 1;
                match kind {
                    JsonValKind::Bool => st.t_bool += 1,
                    JsonValKind::Int(iv) => {
                        st.t_int += 1;
                        fold_opt(&mut st.min_int, Some(iv), i64::min);
                        fold_opt(&mut st.max_int, Some(iv), i64::max);
                        fold_opt(&mut st.min_num, Some(iv as f64), f64::min);
                        fold_opt(&mut st.max_num, Some(iv as f64), f64::max);
                    }
                    JsonValKind::Float(fv) => {
                        st.t_float += 1;
                        fold_opt(&mut st.min_num, Some(fv), f64::min);
                        fold_opt(&mut st.max_num, Some(fv), f64::max);
                    }
                    JsonValKind::Str => st.t_str += 1,
                    JsonValKind::Arr => st.t_arr += 1,
                    JsonValKind::Obj => st.t_obj += 1,
                    JsonValKind::Null => {}
                }
                if let Some(ref mut hll) = st.hll {
                    hll.insert_hash(rapid_hash64(val_slice));
                }
            }
            if want_sample {
                let inner = if kind == JsonValKind::Str && val_slice.len() >= 2 {
                    &val_slice[1..val_slice.len() - 1]
                } else {
                    val_slice
                };
                srec.push((fidx, clamp_cell_str(&String::from_utf8_lossy(inner), 40)));
            }
        }
        if want_sample && !srec.is_empty() {
            self.sample_records.push(srec);
        }
        true
    }

    fn flush_line_hazards(&self, line_base: u64, hazards: &mut Vec<DataHazard>) {
        if self.bom_hazard && !hazards.iter().any(|h| h.code == "BOM_PREFIX") {
            hazards.push(DataHazard::warn(
                "BOM_PREFIX",
                "offset:0",
                "UTF-8 BOM (`EF BB BF`) prefix on first JSONL line",
            ));
        }
        if let Some((rel_l, col_n)) = self.surrogate
            && !hazards.iter().any(|h| h.code == "LONE_SURROGATE")
        {
            let loc = if rel_l > 0 {
                format!("line:{}:col:{col_n}", line_base + rel_l)
            } else {
                format!("col:{col_n}")
            };
            hazards.push(DataHazard::err("LONE_SURROGATE", loc, SURROGATE_MSG));
        }
    }
}

/// Shared line-framing state machine handling chunk seams, UTF-8 splits, and `> 512 KiB` monster records.
#[derive(Default)]
struct JsonlLineFramer {
    carry: Vec<u8>,
    hz: ByteHazards,
    raw_lines: u64,
    is_first_stripe: bool,
    dropping_monster: bool,
    utf8_rem: [u8; 3],
    utf8_rem_len: usize,
    prev_cr: bool,
    wide_line: Option<(u64, &'static str)>,
}

impl JsonlLineFramer {
    fn new(is_first_stripe: bool) -> Self {
        Self { is_first_stripe, ..Default::default() }
    }

    fn feed_chunk(
        &mut self,
        chunk: &[u8],
        abs_off: u64,
        acc: &mut JsonlAccumulator,
        abort_on_cap: bool,
    ) -> bool {
        let (hz_chunk, (next_rem, next_rem_len)) = scan_byte_hazards_with_seam(
            chunk,
            abs_off,
            &self.utf8_rem[..self.utf8_rem_len],
            true,
            self.prev_cr,
        );
        self.utf8_rem = next_rem;
        self.utf8_rem_len = next_rem_len;
        self.prev_cr = chunk.last() == Some(&b'\r');
        self.hz.merge(&hz_chunk);

        let mut pos = 0usize;
        while pos < chunk.len() {
            if let Some(rel) = memchr::memchr(b'\n', &chunk[pos..]) {
                let seg = &chunk[pos..pos + rel];
                self.raw_lines += 1;
                let first_line = self.is_first_stripe && self.raw_lines == 1;
                if !self.dropping_monster {
                    if self.carry.is_empty() && seg.len() <= MAX_JSONL_LINE_BYTES {
                        acc.ingest_line(seg, self.raw_lines, first_line);
                    } else if self.carry.len() + seg.len() <= MAX_JSONL_LINE_BYTES {
                        self.carry.extend_from_slice(seg);
                        acc.ingest_line(&self.carry, self.raw_lines, first_line);
                        self.reset_carry();
                    } else {
                        self.wide_line.get_or_insert((
                            self.raw_lines,
                            "JSONL record exceeds 512 KiB on a single line — skipping oversized record body to preserve < 12 MiB RSS",
                        ));
                        acc.sampled_rows += 1;
                        self.reset_carry();
                    }
                } else {
                    self.reset_carry();
                    self.dropping_monster = false;
                }
                if abort_on_cap && acc.fields.len() >= MAX_SCHEMA_KEYS {
                    return false;
                }
                pos += rel + 1;
            } else {
                if !self.dropping_monster {
                    let seg = &chunk[pos..];
                    if self.carry.len() + seg.len() > MAX_JSONL_LINE_BYTES {
                        self.wide_line.get_or_insert((
                            self.raw_lines + 1,
                            "JSONL record exceeds 512 KiB on a single line — streaming prefix only to preserve < 12 MiB RSS",
                        ));
                        acc.sampled_rows += 1;
                        self.reset_carry();
                        self.dropping_monster = true;
                    } else {
                        self.carry.extend_from_slice(seg);
                    }
                }
                break;
            }
        }
        true
    }

    fn finish_eof(&mut self, end_off: u64, acc: &mut JsonlAccumulator) {
        if self.utf8_rem_len > 0 {
            self.hz
                .first_invalid_utf8_off
                .get_or_insert(end_off.saturating_sub(self.utf8_rem_len as u64));
            self.hz.invalid_utf8_count += 1;
        }
        if !self.dropping_monster && !self.carry.is_empty() {
            self.raw_lines += 1;
            acc.ingest_line(
                &self.carry,
                self.raw_lines,
                self.is_first_stripe && self.raw_lines == 1,
            );
            self.reset_carry();
        }
    }

    fn reset_carry(&mut self) {
        self.carry.clear();
        if self.carry.capacity() > 64 * 1024 {
            self.carry.shrink_to(16 * 1024);
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum JsonValKind {
    Null,
    Bool,
    Int(i64),
    Float(f64),
    Str,
    Arr,
    Obj,
}

pub fn xray_jsonl_file(path: &Path, full_scan: bool) -> io::Result<DatasetXray> {
    let (file, stamp) = open_regular_ro(path)?;
    if full_scan
        && stamp.size >= PARALLEL_JSONL_MIN_BYTES
        && let Some(xr) = xray_jsonl_parallel_full(path, &file, &stamp)?
    {
        return Ok(xr);
    }
    if full_scan || stamp.size <= (WINDOW_BYTES * 3) as u64 {
        let mut rdr = file;
        Seek::seek(&mut rdr, SeekFrom::Start(0))?;
        return xray_jsonl_reader(path.display().to_string(), stamp.size, &mut rdr, true);
    }

    let (head, mid, tail, hz) = read_three_windows(&file, stamp.size)?;
    let mut hazards = Vec::new();
    record_byte_hazards(&hz, &mut hazards);

    let mut acc = JsonlAccumulator::new(false);
    let mut line_no = 0u64;
    if let Some(last_lf) = head.iter().rposition(|&b| b == b'\n') {
        for raw in head[..last_lf].split(|&b| b == b'\n') {
            line_no += 1;
            acc.ingest_line(raw, line_no, line_no == 1);
        }
    }
    for win in [&mid[..], &tail[..]] {
        if let Some(first_lf) = memchr::memchr(b'\n', win) {
            let last_lf = win.iter().rposition(|&b| b == b'\n').unwrap_or(first_lf);
            if last_lf > first_lf {
                for raw in win[first_lf + 1..last_lf].split(|&b| b == b'\n') {
                    acc.ingest_line(raw, 0, false);
                }
            }
        }
    }
    acc.flush_line_hazards(0, &mut hazards);

    if acc.sampled_rows == 0 && stamp.size > WINDOW_BYTES as u64 {
        const CAP: u64 = 2 * 1024 * 1024;
        struct PreadCap<'a> {
            file: &'a std::fs::File,
            pos: u64,
            end: u64,
        }
        impl Read for PreadCap<'_> {
            fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
                let want = ((self.end.saturating_sub(self.pos)).min(dst.len() as u64)) as usize;
                let n =
                    if want == 0 { 0 } else { pread_full(self.file, &mut dst[..want], self.pos)? };
                self.pos += n as u64;
                Ok(n)
            }
        }
        let mut rdr = PreadCap { file: &file, pos: 0, end: stamp.size.min(CAP + 1) };
        let mut fb = xray_jsonl_reader_with_cap(
            path.display().to_string(),
            stamp.size,
            &mut rdr,
            stamp.size <= CAP,
            Some(CAP),
        )?;
        if stamp.size > CAP
            && rdr.pos > 0
            && let Some(tbl) = fb.tables.first_mut()
            && let Some(sr) = tbl.row_count
        {
            if sr == 0 {
                if !fb.hazards.iter().any(|h| h.code == "WIDE_CELL_TRAP") {
                    fb.hazards.push(DataHazard::warn(
                        "WIDE_CELL_TRAP",
                        "line:1",
                        "single-line JSON document / record exceeds 2 MiB without newline",
                    ));
                }
            } else {
                tbl.row_count = Some(
                    (((sr as f64) * (stamp.size as f64) / (rdr.pos as f64)).round() as u64).max(sr),
                );
                tbl.row_count_exact = false;
            }
        }
        return Ok(fb);
    }

    let est_rows = if acc.sampled_rows > 0 && acc.sampled_bytes > 0 {
        Some(
            ((stamp.size as f64) / ((acc.sampled_bytes as f64) / (acc.sampled_rows as f64))).round()
                as u64,
        )
    } else {
        Some(0)
    };
    finalize_jsonl_xray(
        path.display().to_string(),
        stamp.size,
        est_rows,
        false,
        "window_xray",
        acc,
        hazards,
    )
}

fn find_first_lf_after(file: &std::fs::File, mut pos: u64, file_size: u64) -> io::Result<u64> {
    let mut buf = vec![0u8; 64 * 1024];
    while pos < file_size {
        let want = ((file_size - pos).min(buf.len() as u64)) as usize;
        let got = pread_full(file, &mut buf[..want], pos)?;
        if got == 0 {
            return Ok(pos);
        }
        if let Some(rel) = memchr::memchr(b'\n', &buf[..got]) {
            return Ok(pos + rel as u64 + 1);
        }
        pos += got as u64;
    }
    Ok(file_size)
}

fn xray_jsonl_parallel_full(
    path: &Path,
    file: &std::fs::File,
    stamp: &FileStamp,
) -> io::Result<Option<DatasetXray>> {
    let file_size = stamp.size;
    let max_stripes = (file_size / (WINDOW_BYTES as u64)).max(1) as usize;
    let n_workers = crate::sys::effective_worker_threads(6, max_stripes.min(6));
    if n_workers <= 1 {
        return Ok(None);
    }

    #[cfg(windows)]
    let mut win_files: Vec<Option<std::fs::File>> = {
        let mut v = Vec::with_capacity(n_workers);
        for _ in 0..n_workers {
            let Some(wf) = crate::sys::reopen_for_worker(path, stamp) else { return Ok(None) };
            v.push(Some(wf));
        }
        v
    };
    #[cfg(not(windows))]
    let _ = stamp;

    let mut bounds = vec![0u64; n_workers + 1];
    bounds[n_workers] = file_size;
    for w in 1..n_workers {
        let raw_off = ((file_size as u128 * w as u128) / (n_workers as u128)) as u64;
        bounds[w] = find_first_lf_after(file, raw_off, file_size)?.max(bounds[w - 1]);
    }

    let Some(worker_outs) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(n_workers);
        for w in 0..n_workers {
            let (b0, b1, is_first, is_last) =
                (bounds[w], bounds[w + 1], w == 0, bounds[w + 1] == file_size);
            #[cfg(windows)]
            let wfile_owned = win_files[w].take().expect("worker file handle");
            handles.push(std::thread::Builder::new().stack_size(512 * 1024).spawn_scoped(
                scope,
                move || -> io::Result<(JsonlAccumulator, JsonlLineFramer, bool)> {
                    #[cfg(windows)]
                    let wfile = &wfile_owned;
                    #[cfg(not(windows))]
                    let wfile = file;
                    let (mut acc, mut framer, mut fb) =
                        (JsonlAccumulator::new(true), JsonlLineFramer::new(is_first), false);
                    if b0 < b1 {
                        let (mut buf, mut pos, mut eof) = (vec![0u8; WORKER_READ_BYTES], b0, false);
                        while pos < b1 {
                            let got = pread_full(
                                wfile,
                                &mut buf[..((b1 - pos).min(WORKER_READ_BYTES as u64)) as usize],
                                pos,
                            )?;
                            if got == 0 {
                                eof = true;
                                break;
                            }
                            if !framer.feed_chunk(&buf[..got], pos, &mut acc, true) {
                                fb = true;
                                break;
                            }
                            pos += got as u64;
                        }
                        if !fb && (is_last || eof) {
                            framer.finish_eof(pos, &mut acc);
                        }
                    }
                    Ok((acc, framer, fb))
                },
            ));
        }
        crate::tabular::collect_scoped(handles)
    })?
    else {
        return Ok(None);
    };
    if worker_outs.iter().any(|w| w.2) {
        return Ok(None);
    }

    let (mut merged_acc, mut hz_bytes, mut hazards) =
        (JsonlAccumulator::new(true), ByteHazards::default(), Vec::new());
    let (mut cum_lines, mut emitted_wide) = (0u64, false);
    for (acc, framer, _) in worker_outs {
        acc.flush_line_hazards(cum_lines, &mut hazards);
        if !emitted_wide && let Some((rel_l, msg)) = framer.wide_line {
            emitted_wide = true;
            hazards.push(DataHazard::warn(
                "WIDE_CELL_TRAP",
                format!("line:{}", cum_lines + rel_l),
                msg,
            ));
        }
        hz_bytes.merge(&framer.hz);
        cum_lines += framer.raw_lines;
        if !merged_acc.merge_stripe(acc) {
            return Ok(None);
        }
    }
    record_byte_hazards(&hz_bytes, &mut hazards);
    finalize_jsonl_xray(
        path.display().to_string(),
        file_size,
        Some(merged_acc.sampled_rows),
        true,
        "full_scan",
        merged_acc,
        hazards,
    )
    .map(Some)
}

pub fn xray_jsonl_reader<R: Read + ?Sized>(
    source_label: String,
    file_bytes: u64,
    reader: &mut R,
    exact_complete: bool,
) -> io::Result<DatasetXray> {
    xray_jsonl_reader_with_cap(source_label, file_bytes, reader, exact_complete, None)
}

pub fn xray_jsonl_reader_with_cap<R: Read + ?Sized>(
    source_label: String,
    file_bytes: u64,
    reader: &mut R,
    exact_complete: bool,
    sample_cap: Option<u64>,
) -> io::Result<DatasetXray> {
    let mut buf = vec![0u8; WINDOW_BYTES];
    let mut framer = JsonlLineFramer::new(true);
    let mut hazards = Vec::new();
    let mut acc = JsonlAccumulator::new(exact_complete);
    let (mut total_read, mut saw_io_err) = (0u64, false);

    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let _ = framer.feed_chunk(&buf[..n], total_read, &mut acc, false);
                total_read += n as u64;
            }
            Err(_) => {
                saw_io_err = true;
                hazards.push(DataHazard::err(
                    "TRUNCATED_TRAILER",
                    format!("offset:{total_read}"),
                    "truncated or corrupt compressed JSONL stream",
                ));
                break;
            }
        }
    }
    acc.flush_line_hazards(0, &mut hazards);
    if let Some((rel_l, msg)) = framer.wide_line {
        hazards.push(DataHazard::warn("WIDE_CELL_TRAP", format!("line:{rel_l}"), msg));
    }
    let reached_eof = !saw_io_err && sample_cap.map_or(exact_complete, |cap| total_read <= cap);
    if reached_eof {
        framer.finish_eof(total_read, &mut acc);
        acc.flush_line_hazards(0, &mut hazards);
    }
    record_byte_hazards(&framer.hz, &mut hazards);
    finalize_jsonl_xray(
        source_label,
        if file_bytes > 0 { file_bytes } else { total_read },
        Some(acc.sampled_rows),
        reached_eof,
        if reached_eof { "full_scan" } else { "window_stream" },
        acc,
        hazards,
    )
}

fn finalize_jsonl_xray(
    source_label: String,
    file_bytes: u64,
    row_count: Option<u64>,
    row_exact: bool,
    scan_mode: &str,
    acc: JsonlAccumulator,
    mut hazards: Vec<DataHazard>,
) -> io::Result<DatasetXray> {
    if acc.malformed_lines > 0 {
        hazards.push(DataHazard::warn(
            "MALFORMED_JSONL",
            "records",
            format!("{} malformed or non-object JSONL line(s) encountered", acc.malformed_lines),
        ));
    }
    let valid_objs = acc.sampled_rows.saturating_sub(acc.malformed_lines).max(1);
    let ncols = acc.fields.len();
    let mut columns = Vec::with_capacity(ncols);

    for f in acc.fields {
        if f.max_val_bytes >= 4096 {
            hazards.push(DataHazard::warn(
                "WIDE_CELL_TRAP",
                format!("field:{}", f.name),
                format!(
                    "field `{}` reaches {} bytes — omit or slice when loading into context",
                    f.name, f.max_val_bytes
                ),
            ));
        }
        let missing = valid_objs.saturating_sub(f.present_rows);
        let null_pct =
            (acc.sampled_rows > 0).then_some((missing as f64 * 100.0) / (valid_objs as f64));
        let dtype = f.inferred_type();
        if dtype.contains('|') {
            hazards.push(DataHazard::warn(
                "SCHEMA_DRIFT",
                format!("field:{}", f.name),
                format!("field `{}` mixes incompatible JSON value types ({dtype})", f.name),
            ));
        }
        let (min_val, max_val) = if dtype == "int64" {
            (f.min_int.map(|v| v.to_string()), f.max_int.map(|v| v.to_string()))
        } else {
            (f.min_num.map(|v| format!("{v:.4}")), f.max_num.map(|v| format!("{v:.4}")))
        };
        columns.push(ColumnXray {
            name: f.name,
            data_type: dtype,
            nullable: missing > 0,
            null_count: row_exact.then_some(missing),
            null_pct,
            approx_distinct: f.hll.as_ref().map(|h| h.estimate()),
            min_val,
            max_val,
            ..Default::default()
        });
    }

    let sample_rows = acc
        .sample_records
        .into_iter()
        .map(|rec| {
            let mut row = vec!["null".to_string(); ncols];
            for (idx, val) in rec {
                if let Some(slot) = row.get_mut(idx) {
                    *slot = val;
                }
            }
            row
        })
        .collect();

    Ok(DatasetXray {
        source_label,
        format: "jsonl".into(),
        file_bytes,
        shard_count: 1,
        cache_status: "miss".into(),
        scan_mode: scan_mode.into(),
        tables: vec![TableXray {
            name: "records".into(),
            kind: "dataset".into(),
            row_count,
            row_count_exact: row_exact,
            columns,
            sample_rows,
            ..Default::default()
        }],
        hazards,
        ..Default::default()
    })
}

/// SIMD-accelerated JSON string skipper (`memchr2(b'"', b'\\')`) returning index after closing `"`.
#[inline(always)]
fn skip_json_str(b: &[u8], open_quote: usize) -> Option<usize> {
    let mut i = open_quote + 1;
    while i < b.len() {
        let pos = i + memchr::memchr2(b'"', b'\\', &b[i..])?;
        if b[pos] == b'"' {
            return Some(pos + 1);
        }
        i = pos + 2;
    }
    None
}

#[inline]
fn scan_json_val(b: &[u8], start: usize) -> Option<(&[u8], JsonValKind, usize)> {
    match b[start] {
        b'"' => skip_json_str(b, start).map(|end| (&b[start..end], JsonValKind::Str, end)),
        b'{' | b'[' => {
            let (open, close) = (b[start], if b[start] == b'{' { b'}' } else { b']' });
            let (mut depth, mut i) = (1usize, start + 1);
            while depth > 0 {
                let pos = i + memchr::memchr3(b'"', open, close, b.get(i..)?)?;
                match b[pos] {
                    b'"' => i = skip_json_str(b, pos)?,
                    c if c == open => {
                        depth += 1;
                        i = pos + 1;
                    }
                    _ => {
                        depth -= 1;
                        i = pos + 1;
                    }
                }
            }
            Some((&b[start..i], if open == b'{' { JsonValKind::Obj } else { JsonValKind::Arr }, i))
        }
        _ => {
            let mut i = start;
            while i < b.len() && !matches!(b[i], b',' | b'}' | b']') && !b[i].is_ascii_whitespace()
            {
                i += 1;
            }
            let raw = &b[start..i];
            match raw {
                b"null" => Some((raw, JsonValKind::Null, i)),
                b"true" | b"false" => Some((raw, JsonValKind::Bool, i)),
                _ => match fast_parse_number(raw) {
                    ParsedNum::Int(iv) => Some((raw, JsonValKind::Int(iv), i)),
                    ParsedNum::Float(fv) => Some((raw, JsonValKind::Float(fv), i)),
                    ParsedNum::NotNum => None,
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct StepReader<'a> {
        data: &'a [u8],
        pos: usize,
        step: usize,
    }

    impl Read for StepReader<'_> {
        fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
            let n = (self.data.len() - self.pos).min(dst.len()).min(self.step);
            dst[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    #[test]
    fn exact_512_kib_jsonl_line_split_across_seams_matches_unsplit() {
        let prefix = br#"{"id":1,"blob":""#;
        let suffix = br#"","tail":99}"#;
        let pad_len = MAX_JSONL_LINE_BYTES - prefix.len() - suffix.len();
        let mut line = Vec::with_capacity(MAX_JSONL_LINE_BYTES + 1);
        line.extend_from_slice(prefix);
        line.resize(prefix.len() + pad_len, b'a');
        line.extend_from_slice(suffix);
        assert_eq!(line.len(), MAX_JSONL_LINE_BYTES);

        let mut payload = Vec::new();
        payload.extend_from_slice(b"{\"id\":0,\"blob\":\"hi\",\"tail\":1}\n");
        let rec2_start = payload.len();
        payload.extend_from_slice(&line);
        payload.push(b'\n');
        payload.extend_from_slice(b"{\"id\":2,\"blob\":\"ok\",\"tail\":3}\n");

        let unsplit = xray_jsonl_reader(
            "mem".into(),
            payload.len() as u64,
            &mut io::Cursor::new(&payload),
            true,
        )
        .unwrap();
        // Force a chunk seam to land right at the end of the 512 KiB record before `\n`.
        let mut seam_rdr =
            StepReader { data: &payload, pos: 0, step: rec2_start + MAX_JSONL_LINE_BYTES };
        let split_exact =
            xray_jsonl_reader("mem".into(), payload.len() as u64, &mut seam_rdr, true).unwrap();
        let mut fine_rdr = StepReader { data: &payload, pos: 0, step: 17_777 };
        let split_fine =
            xray_jsonl_reader("mem".into(), payload.len() as u64, &mut fine_rdr, true).unwrap();

        for got in [&split_exact, &split_fine] {
            assert_eq!(got.tables[0].row_count, Some(3));
            assert_eq!(got.tables[0].columns.len(), 3);
            assert_eq!(got.tables[0].columns[2].min_val, unsplit.tables[0].columns[2].min_val);
            assert_eq!(got.tables[0].columns[2].max_val, unsplit.tables[0].columns[2].max_val);
            assert!(!got.hazards.iter().any(|h| h.message.contains("exceeds 512 KiB")));
        }
    }
}
