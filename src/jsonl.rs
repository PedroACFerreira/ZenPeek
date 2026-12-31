//! Zero-DOM JSONL / NDJSON X-ray (`head`/`mid`/`tail` `256 KiB` windows + parallel `--full` engine).
//! Discovers top-level union schema, presence %, inferred types, unpaired `\uD800`..`\uDFFF`
//! lone surrogates, `WIDE_CELL_TRAP`, `EMBEDDED_NUL`, and width-clamped sample records.

use std::{
    collections::HashMap,
    hash::{BuildHasherDefault, Hasher},
    io::{self, Read, Seek, SeekFrom},
    ops::Range,
    path::Path,
};

use crate::{
    auth::rapid_hash64,
    hazards::{DataHazard, detect_utf16_bom, find_lone_json_surrogate},
    simd::ByteHazards,
    sketch::{ColumnXray, DatasetXray, Hll10, TableXray, current_sample_cap},
    sys::{CountingReader, FileStamp, format_clean_f64, open_regular_ro, pread_full},
    tabular::{
        ParsedNum, SeamHazards, WINDOW_BYTES, fast_parse_number, fold_opt, read_capped_stream,
        read_three_windows, record_byte_hazards, run_decoded_utf8_stream, run_special_capped_file,
        run_with_cr_norm, scale_sampled_row_count,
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
    staged: Vec<(Range<usize>, Range<usize>, JsonValKind)>,
    sampled_rows: u64,
    valid_rows: u64,
    sampled_bytes: u64,
    malformed_lines: u64,
    sample_records: Vec<Vec<(usize, String)>>,
    sample_cap: usize,
    track_hll: bool,
    bom_hazard: bool,
    wide_schema: bool,
    nonfinite_num: bool,
    surrogate: Option<(u64, usize)>,
}

impl JsonlAccumulator {
    fn new(track_hll: bool) -> Self {
        let sample_cap = current_sample_cap();
        Self {
            track_hll,
            sample_cap,
            sample_records: Vec::with_capacity(sample_cap.min(8)),
            ..Default::default()
        }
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
        if key_raw.len() > MAX_JSON_KEY_BYTES {
            return None;
        }
        if self.fields.len() >= MAX_SCHEMA_KEYS {
            self.wide_schema = true;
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

    fn merge_stripe(&mut self, other: Self) {
        self.sampled_rows += other.sampled_rows;
        self.valid_rows += other.valid_rows;
        self.sampled_bytes += other.sampled_bytes;
        self.malformed_lines += other.malformed_lines;
        self.wide_schema |= other.wide_schema;
        self.nonfinite_num |= other.nonfinite_num;
        let need_samples =
            self.sample_records.len() < self.sample_cap && !other.sample_records.is_empty();
        let mut remap: Vec<Option<usize>> =
            if need_samples { Vec::with_capacity(other.fields.len()) } else { Vec::new() };

        for of in other.fields {
            let kh = rapid_hash64(&of.raw_key);
            let existing = self
                .key_buckets
                .get(&kh)
                .and_then(|b| b.iter().copied().find(|&i| self.fields[i].raw_key == of.raw_key));
            let dst_idx = if let Some(idx) = existing {
                self.fields[idx].merge_from(of);
                Some(idx)
            } else if self.fields.len() < MAX_SCHEMA_KEYS {
                let idx = self.fields.len();
                self.key_buckets.entry(kh).or_default().push(idx);
                self.fields.push(of);
                Some(idx)
            } else {
                self.wide_schema = true;
                None
            };
            if need_samples {
                remap.push(dst_idx);
            }
        }
        if need_samples {
            for rec in other.sample_records {
                if self.sample_records.len() >= self.sample_cap {
                    break;
                }
                self.sample_records.push(
                    rec.into_iter().filter_map(|(oi, v)| Some(((*remap.get(oi)?)?, v))).collect(),
                );
            }
        }
    }

    fn ingest_line(&mut self, mut raw_line: &[u8], rel_line: u64, is_first_line: bool) {
        if is_first_line && raw_line.starts_with(&[0xef, 0xbb, 0xbf]) {
            raw_line = &raw_line[3..];
            self.bom_hazard = true;
        }
        let line_bytes = (raw_line.len() + 1) as u64;
        let trimmed = raw_line.trim_ascii();
        if trimmed.is_empty() {
            self.sampled_bytes += line_bytes;
            return;
        }
        self.sampled_rows += 1;
        self.sampled_bytes += line_bytes;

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
        } else {
            self.valid_rows += 1;
        }
    }

    fn parse_obj_body(&mut self, trimmed: &[u8]) -> bool {
        const MAX_STAGED_PAIRS: usize = 1024;
        self.staged.clear();
        let (mut i, end) = (1usize, trimmed.len() - 1);
        let body = &trimmed[..end];
        let mut need_comma = false;
        let mut streamed = false;
        let want_sample = self.sample_records.len() < self.sample_cap;
        let mut srec = Vec::new();
        let mut expected_col = 0usize;
        let mut seen_present = [0u64; 4];
        let mut seen_null = [0u64; 4];

        while i < end {
            while i < end && body[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= end {
                break;
            }
            if need_comma {
                if body[i] != b',' {
                    return false;
                }
                i += 1;
                while i < end && body[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i >= end {
                    return false;
                }
            }
            if !streamed && self.staged.len() == MAX_STAGED_PAIRS {
                if !validate_remaining_json_pairs(body, i, end) {
                    self.staged.clear();
                    return false;
                }
                if want_sample {
                    srec.reserve(16);
                }
                for idx_s in 0..self.staged.len() {
                    let (kr, vr, knd) = self.staged[idx_s].clone();
                    self.ingest_pair(
                        &trimmed[kr],
                        &trimmed[vr],
                        knd,
                        &mut expected_col,
                        &mut seen_present,
                        &mut seen_null,
                        want_sample,
                        &mut srec,
                    );
                }
                self.staged.clear();
                streamed = true;
            }
            if body[i] != b'"' {
                return false;
            }
            let Some(after_k) = skip_json_str(body, i) else { return false };
            let key_range = (i + 1)..(after_k - 1);
            i = after_k;
            while i < end && body[i].is_ascii_whitespace() {
                i += 1;
            }
            if body.get(i) != Some(&b':') {
                return false;
            }
            i += 1;
            while i < end && body[i].is_ascii_whitespace() {
                i += 1;
            }
            let Some((val_slice, kind, after_v)) =
                (i < end).then(|| scan_json_val(body, i)).flatten()
            else {
                return false;
            };
            if streamed {
                self.ingest_pair(
                    &trimmed[key_range],
                    val_slice,
                    kind,
                    &mut expected_col,
                    &mut seen_present,
                    &mut seen_null,
                    want_sample,
                    &mut srec,
                );
            } else {
                let val_start = val_slice.as_ptr() as usize - trimmed.as_ptr() as usize;
                self.staged.push((key_range, val_start..(val_start + val_slice.len()), kind));
            }
            i = after_v;
            need_comma = true;
        }

        if !streamed {
            if want_sample {
                srec.reserve(self.staged.len().min(16));
            }
            for idx_s in 0..self.staged.len() {
                let (kr, vr, kind) = self.staged[idx_s].clone();
                self.ingest_pair(
                    &trimmed[kr],
                    &trimmed[vr],
                    kind,
                    &mut expected_col,
                    &mut seen_present,
                    &mut seen_null,
                    want_sample,
                    &mut srec,
                );
            }
            self.staged.clear();
        }
        if want_sample && !srec.is_empty() {
            self.sample_records.push(srec);
        }
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn ingest_pair(
        &mut self,
        key_raw: &[u8],
        val_slice: &[u8],
        kind: JsonValKind,
        expected_col: &mut usize,
        seen_present: &mut [u64; 4],
        seen_null: &mut [u64; 4],
        want_sample: bool,
        srec: &mut Vec<(usize, String)>,
    ) {
        if matches!(kind, JsonValKind::NonFinite) {
            self.nonfinite_num = true;
        }
        let Some(fidx) = self.lookup_or_insert_field(key_raw, *expected_col) else { return };
        *expected_col = fidx + 1;
        let (word, bit) = (fidx >> 6, 1u64 << (fidx & 63));
        let st = &mut self.fields[fidx];
        st.max_val_bytes = st.max_val_bytes.max(val_slice.len());
        if matches!(kind, JsonValKind::Null) {
            if (seen_null[word] & bit) == 0 && (seen_present[word] & bit) == 0 {
                seen_null[word] |= bit;
                st.null_rows += 1;
            }
        } else {
            if (seen_present[word] & bit) == 0 {
                seen_present[word] |= bit;
                st.present_rows += 1;
                if (seen_null[word] & bit) != 0 {
                    seen_null[word] &= !bit;
                    st.null_rows = st.null_rows.saturating_sub(1);
                }
            }
            match kind {
                JsonValKind::Bool => st.t_bool += 1,
                JsonValKind::Int(iv) => {
                    st.t_int += 1;
                    fold_opt(&mut st.min_int, Some(iv), i64::min);
                    fold_opt(&mut st.max_int, Some(iv), i64::max);
                }
                JsonValKind::Float(fv) => {
                    st.t_float += 1;
                    fold_opt(&mut st.min_num, Some(fv), f64::min);
                    fold_opt(&mut st.max_num, Some(fv), f64::max);
                }
                JsonValKind::NonFinite => st.t_float += 1,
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
            let clamped = crate::sys::clamp_bytes_lossy(inner, 40, inner.len());
            if let Some(prev) = srec.iter_mut().find(|(fi, _)| *fi == fidx) {
                prev.1 = clamped;
            } else {
                srec.push((fidx, clamped));
            }
        }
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

fn validate_remaining_json_pairs(body: &[u8], mut i: usize, end: usize) -> bool {
    let mut need_comma = false;
    while i < end {
        while i < end && body[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= end {
            break;
        }
        if need_comma {
            if body[i] != b',' {
                return false;
            }
            i += 1;
            while i < end && body[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= end {
                return false;
            }
        }
        if body[i] != b'"' {
            return false;
        }
        let Some(after_k) = skip_json_str(body, i) else { return false };
        i = after_k;
        while i < end && body[i].is_ascii_whitespace() {
            i += 1;
        }
        if body.get(i) != Some(&b':') {
            return false;
        }
        i += 1;
        while i < end && body[i].is_ascii_whitespace() {
            i += 1;
        }
        let Some((_, _, after_v)) = (i < end).then(|| scan_json_val(body, i)).flatten() else {
            return false;
        };
        i = after_v;
        need_comma = true;
    }
    true
}

/// Shared line-framing state machine handling chunk seams, UTF-8 splits, and `> 512 KiB` monster records.
#[derive(Default)]
struct JsonlLineFramer {
    carry: Vec<u8>,
    seam: SeamHazards,
    raw_lines: u64,
    is_first_stripe: bool,
    dropping_monster: bool,
    wide_line: Option<(u64, &'static str)>,
}

impl JsonlLineFramer {
    fn new(is_first_stripe: bool) -> Self {
        Self { is_first_stripe, ..Default::default() }
    }

    fn feed_chunk(&mut self, chunk: &[u8], abs_off: u64, acc: &mut JsonlAccumulator) {
        const WIDE_MSG: &str = "JSONL record exceeds 512 KiB on a single line — skipping oversized record body to preserve < 12 MiB RSS";
        self.seam.feed(chunk, abs_off);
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
                        self.wide_line.get_or_insert((self.raw_lines, WIDE_MSG));
                        acc.sampled_rows += 1;
                        self.reset_carry();
                    }
                } else {
                    self.reset_carry();
                    self.dropping_monster = false;
                }
                pos += rel + 1;
            } else {
                if !self.dropping_monster {
                    let seg = &chunk[pos..];
                    if self.carry.len() + seg.len() > MAX_JSONL_LINE_BYTES {
                        self.wide_line.get_or_insert((self.raw_lines + 1, WIDE_MSG));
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
    }

    fn finish_eof(&mut self, end_off: u64, acc: &mut JsonlAccumulator) {
        self.seam.finish_eof(end_off);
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
    NonFinite,
    Str,
    Arr,
    Obj,
}

fn is_pretty_json_obj(trimmed: &[u8]) -> bool {
    let mut lines = trimmed
        .split(|&b| b == b'\n' || b == b'\r')
        .map(|l| l.trim_ascii())
        .filter(|l| !l.is_empty());
    let Some(l1) = lines.next() else { return false };
    if l1 == b"{" {
        return true;
    }
    l1.starts_with(b"{")
        && l1.ends_with(b",")
        && lines.next().is_some_and(|l2| l2.starts_with(b"\""))
}

pub fn xray_jsonl_file(path: &Path, full_scan: bool) -> io::Result<DatasetXray> {
    let (file, stamp) = open_regular_ro(path)?;
    xray_jsonl_opened(path, &file, &stamp, full_scan)
}

pub fn xray_jsonl_opened(
    path: &Path,
    mut file: &std::fs::File,
    stamp: &FileStamp,
    full_scan: bool,
) -> io::Result<DatasetXray> {
    let mut peek16k = [0u8; 16384];
    let n_peek = pread_full(file, &mut peek16k, 0)?;
    let peek = &peek16k[..n_peek];
    let u8_trim = peek.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(peek).trim_ascii_start();
    let is_pretty_obj = is_pretty_json_obj(u8_trim);
    let is_special = detect_utf16_bom(peek).is_some()
        || u8_trim.starts_with(b"[")
        || is_pretty_obj
        || crate::tabular::is_cr_only_peek(peek, peek16k.len());

    if is_special {
        return run_special_capped_file(file, stamp.size, full_scan, |r, exact, cap| {
            xray_jsonl_reader_with_cap(path.display().to_string(), stamp.size, r, exact, cap)
        });
    }

    if full_scan
        && stamp.size >= PARALLEL_JSONL_MIN_BYTES
        && let Some(xr) = xray_jsonl_parallel_full(path, file, stamp)?
    {
        return Ok(xr);
    }
    if full_scan || stamp.size <= (WINDOW_BYTES * 3) as u64 {
        Seek::seek(&mut file, SeekFrom::Start(0))?;
        return xray_jsonl_reader(path.display().to_string(), stamp.size, &mut file, true);
    }

    let (head, mid, tail, hz) = read_three_windows(file, stamp.size)?;
    let mut hazards = Vec::new();
    record_byte_hazards(&hz, &mut hazards);

    let mut acc = JsonlAccumulator::new(false);
    let mut line_no = 0u64;
    if let Some(last_lf) = memchr::memrchr(b'\n', &head) {
        for raw in head[..last_lf].split(|&b| b == b'\n') {
            line_no += 1;
            acc.ingest_line(raw, line_no, line_no == 1);
        }
    }
    for (is_tail, win) in [(false, &mid[..]), (true, &tail[..])] {
        if let Some(first_lf) = memchr::memchr(b'\n', win) {
            let last_lf = memchr::memrchr(b'\n', win).unwrap_or(first_lf);
            if last_lf > first_lf {
                for raw in win[first_lf + 1..last_lf].split(|&b| b == b'\n') {
                    acc.ingest_line(raw, 0, false);
                }
            }
            if is_tail && last_lf + 1 < win.len() && !win[last_lf + 1..].trim_ascii().is_empty() {
                acc.ingest_line(&win[last_lf + 1..], 0, false);
            }
        }
    }
    acc.flush_line_hazards(0, &mut hazards);

    if acc.sampled_rows == 0 && stamp.size > WINDOW_BYTES as u64 {
        const CAP: u64 = 2 * 1024 * 1024;
        Seek::seek(&mut file, SeekFrom::Start(0))?;
        let mut raw_pos = 0u64;
        let mut crdr = CountingReader { inner: file, bytes: &mut raw_pos };
        let mut fb = xray_jsonl_reader_with_cap(
            path.display().to_string(),
            stamp.size,
            &mut crdr,
            stamp.size <= CAP,
            Some(CAP),
        )?;
        if stamp.size > CAP && raw_pos > 0 {
            if fb.tables.first().and_then(|t| t.row_count) == Some(0)
                && !fb.hazards.iter().any(|h| h.code == "WIDE_CELL_TRAP")
            {
                fb.hazards.push(DataHazard::warn(
                    "WIDE_CELL_TRAP",
                    "line:1",
                    "single-line JSON document / record exceeds 2 MiB without newline",
                ));
            } else {
                scale_sampled_row_count(&mut fb, stamp.size, raw_pos);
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
    let max_stripes =
        usize::try_from(file_size / (WINDOW_BYTES as u64)).unwrap_or(usize::MAX).clamp(1, 6);
    let n_workers = crate::sys::effective_worker_threads(6, max_stripes);
    if n_workers <= 1 {
        return Ok(None);
    }

    #[cfg(windows)]
    let Some(win_files) = crate::tabular::reopen_worker_pool(path, stamp, n_workers) else {
        return Ok(None);
    };
    #[cfg(not(windows))]
    let _ = (path, stamp);

    let mut bounds = vec![0u64; n_workers + 1];
    bounds[n_workers] = file_size;
    for w in 1..n_workers {
        let raw_off = ((file_size as u128 * w as u128) / (n_workers as u128)) as u64;
        bounds[w] = find_first_lf_after(file, raw_off, file_size)?.max(bounds[w - 1]);
    }

    let Some(worker_outs) = crate::tabular::run_512k_pool(0..n_workers, |w| {
        let (b0, b1) = (bounds[w], bounds[w + 1]);
        #[cfg(windows)]
        let wfile = &win_files[w];
        #[cfg(not(windows))]
        let wfile = file;
        let (mut acc, mut framer) = (JsonlAccumulator::new(true), JsonlLineFramer::new(w == 0));
        if b0 < b1 {
            let (mut buf, mut pos, mut eof) = (vec![0u8; WORKER_READ_BYTES], b0, false);
            while pos < b1 {
                let want = ((b1 - pos).min(WORKER_READ_BYTES as u64)) as usize;
                let got = pread_full(wfile, &mut buf[..want], pos)?;
                if got == 0 {
                    eof = true;
                    break;
                }
                framer.feed_chunk(&buf[..got], pos, &mut acc);
                pos += got as u64;
            }
            if b1 == file_size || eof {
                framer.finish_eof(pos, &mut acc);
            }
        }
        Ok((acc, framer))
    })?
    else {
        return Ok(None);
    };

    let (mut merged_acc, mut hz_bytes, mut hazards) =
        (JsonlAccumulator::new(true), ByteHazards::default(), Vec::new());
    let (mut cum_lines, mut emitted_wide) = (0u64, false);
    for (acc, framer) in worker_outs {
        acc.flush_line_hazards(cum_lines, &mut hazards);
        if !emitted_wide && let Some((rel_l, msg)) = framer.wide_line {
            emitted_wide = true;
            hazards.push(DataHazard::warn(
                "WIDE_CELL_TRAP",
                format!("line:{}", cum_lines + rel_l),
                msg,
            ));
        }
        hz_bytes.merge(&framer.seam.hz);
        cum_lines += framer.raw_lines;
        merged_acc.merge_stripe(acc);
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
    run_decoded_utf8_stream(reader, |head, rdr, peek_err, hazards| {
        dispatch_utf8_json_stream(
            (source_label, file_bytes),
            head,
            rdr,
            (exact_complete, sample_cap, peek_err),
            hazards,
        )
    })
}

fn dispatch_utf8_json_stream(
    (source_label, file_bytes): (String, u64),
    head: &[u8],
    reader: &mut dyn Read,
    (exact_complete, sample_cap, initial_err): (bool, Option<u64>, bool),
    hazards: Vec<DataHazard>,
) -> io::Result<DatasetXray> {
    let trimmed = head.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(head).trim_ascii_start();
    let is_array = trimmed.starts_with(b"[");
    let is_pretty_obj = is_pretty_json_obj(trimmed);
    if is_array || is_pretty_obj {
        return xray_json_doc_or_array_stream(
            (source_label, file_bytes),
            reader,
            is_array,
            (exact_complete, sample_cap, initial_err),
            hazards,
        );
    }

    run_with_cr_norm(head, reader, hazards, |r, hz| {
        run_jsonl_line_stream(
            (source_label, file_bytes),
            r,
            (exact_complete, sample_cap, initial_err),
            hz,
        )
    })
}

fn push_stream_trunc(saw_err: bool, off: u64, msg: &'static str, hazards: &mut Vec<DataHazard>) {
    if saw_err && !hazards.iter().any(|h| h.code == "TRUNCATED_TRAILER") {
        hazards.push(DataHazard::err("TRUNCATED_TRAILER", format!("offset:{off}"), msg));
    }
}

fn run_jsonl_line_stream<R: Read + ?Sized>(
    (source_label, file_bytes): (String, u64),
    reader: &mut R,
    (exact_complete, sample_cap, initial_err): (bool, Option<u64>, bool),
    mut hazards: Vec<DataHazard>,
) -> io::Result<DatasetXray> {
    let (mut buf, mut framer, mut acc, mut total_read) = (
        vec![0u8; WINDOW_BYTES],
        JsonlLineFramer::new(true),
        JsonlAccumulator::new(exact_complete),
        0u64,
    );
    let (_, read_err) = read_capped_stream(reader, &mut buf, sample_cap, |slice| {
        framer.feed_chunk(slice, total_read, &mut acc);
        total_read += slice.len() as u64;
        true
    })?;
    let saw_io_err = initial_err || read_err;
    push_stream_trunc(
        saw_io_err,
        total_read,
        "truncated or corrupt compressed JSONL stream",
        &mut hazards,
    );
    acc.flush_line_hazards(0, &mut hazards);
    if let Some((rel_l, msg)) = framer.wide_line {
        hazards.push(DataHazard::warn("WIDE_CELL_TRAP", format!("line:{rel_l}"), msg));
    }
    let hit_cap =
        crate::sketch::is_stream_capped() || sample_cap.is_some_and(|cap| total_read > cap);
    let reached_eof = !saw_io_err && !hit_cap && (sample_cap.is_some() || exact_complete);
    if reached_eof {
        framer.finish_eof(total_read, &mut acc);
        acc.flush_line_hazards(0, &mut hazards);
    }
    record_byte_hazards(&framer.seam.hz, &mut hazards);
    let fbytes = if file_bytes > 0 { file_bytes } else { total_read };
    let mode = if reached_eof { "full_scan" } else { "window_stream" };
    finalize_jsonl_xray(
        source_label,
        fbytes,
        Some(acc.sampled_rows),
        reached_eof,
        mode,
        acc,
        hazards,
    )
}

fn xray_json_doc_or_array_stream<R: Read + ?Sized>(
    (source_label, file_bytes): (String, u64),
    reader: &mut R,
    expect_array: bool,
    (exact_complete, sample_cap, initial_err): (bool, Option<u64>, bool),
    mut hazards: Vec<DataHazard>,
) -> io::Result<DatasetXray> {
    let (mut buf, mut acc, mut seam) =
        (vec![0u8; 64 * 1024], JsonlAccumulator::new(exact_complete), SeamHazards::default());
    let (mut total_read, mut first_chunk) = (0u64, true);
    let (mut started_arr, mut finished_arr, mut non_tabular, mut wide_elem) =
        (!expect_array, false, !expect_array, false);
    let (mut in_obj, mut brace_depth, mut in_str, mut esc, mut dropping_big) =
        (false, 0usize, false, false, false);
    let (mut skip_scalar_depth, mut in_scalar_token, mut obj_buf) =
        (0usize, false, Vec::with_capacity(4096));

    let (raw_seen, read_err) = read_capped_stream(reader, &mut buf, sample_cap, |raw| {
        let mut slice = raw;
        if first_chunk {
            first_chunk = false;
            if let Some(rest) = slice.strip_prefix(&[0xef, 0xbb, 0xbf]) {
                acc.bom_hazard = true;
                slice = rest;
                total_read += 3;
            }
        }
        seam.feed(slice, total_read);
        total_read += slice.len() as u64;

        let step_str = |b: u8, in_str: &mut bool, esc: &mut bool| -> bool {
            if *esc {
                *esc = false;
            } else if b == b'\\' {
                *esc = true;
            } else if b == b'"' {
                *in_str = false;
                return true;
            }
            false
        };
        for &b in slice {
            if finished_arr {
                if !b.is_ascii_whitespace() {
                    (acc.malformed_lines, finished_arr) = (acc.malformed_lines + 1, false);
                }
                continue;
            }
            if !started_arr {
                if !b.is_ascii_whitespace() {
                    if b == b'[' {
                        started_arr = true;
                    } else {
                        (acc.malformed_lines, finished_arr) = (acc.malformed_lines + 1, true);
                    }
                }
                continue;
            }
            if in_obj {
                if !dropping_big {
                    if obj_buf.len() < MAX_JSONL_LINE_BYTES {
                        obj_buf.push(b);
                    } else {
                        (wide_elem, dropping_big) = (true, true);
                        obj_buf.clear();
                    }
                }
                if in_str {
                    let _ = step_str(b, &mut in_str, &mut esc);
                } else if b == b'"' {
                    in_str = true;
                } else if b == b'{' {
                    brace_depth += 1;
                } else if b == b'}' {
                    brace_depth -= 1;
                    if brace_depth == 0 {
                        in_obj = false;
                        if dropping_big {
                            (acc.sampled_rows, dropping_big) = (acc.sampled_rows + 1, false);
                        } else {
                            acc.ingest_line(&obj_buf, acc.sampled_rows + 1, false);
                            obj_buf.clear();
                            if obj_buf.capacity() > 64 * 1024 {
                                obj_buf.shrink_to(16 * 1024);
                            }
                        }
                    }
                }
                continue;
            }
            if skip_scalar_depth > 0 || in_scalar_token {
                if in_str {
                    if step_str(b, &mut in_str, &mut esc) && skip_scalar_depth == 0 {
                        in_scalar_token = false;
                    }
                } else if b == b'"' {
                    in_str = true;
                } else if matches!(b, b'[' | b'{') {
                    skip_scalar_depth += 1;
                } else if matches!(b, b']' | b'}') {
                    if skip_scalar_depth > 0 {
                        skip_scalar_depth -= 1;
                        in_scalar_token &= skip_scalar_depth > 0;
                    } else {
                        in_scalar_token = false;
                        finished_arr |= expect_array && b == b']';
                    }
                } else if skip_scalar_depth == 0 && (b == b',' || b.is_ascii_whitespace()) {
                    in_scalar_token = false;
                }
                continue;
            }
            if b.is_ascii_whitespace() || (expect_array && b == b',') {
                continue;
            }
            if expect_array && b == b']' {
                finished_arr = true;
                continue;
            }
            if b == b'{' {
                (in_obj, brace_depth, in_str, esc, dropping_big) = (true, 1, false, false, false);
                obj_buf.clear();
                obj_buf.push(b'{');
            } else {
                non_tabular = true;
                if b == b'[' {
                    skip_scalar_depth = 1;
                } else {
                    (in_scalar_token, in_str) = (true, b == b'"');
                }
            }
        }
        true
    })?;
    let saw_io_err = initial_err || read_err;
    push_stream_trunc(saw_io_err, total_read, "truncated or corrupt JSON stream", &mut hazards);
    let hit_cap = crate::sketch::is_stream_capped() || sample_cap.is_some_and(|cap| raw_seen > cap);
    let reached_eof = !saw_io_err && !hit_cap && (sample_cap.is_some() || exact_complete);
    if reached_eof {
        seam.finish_eof(total_read);
        if in_obj || (expect_array && started_arr && !finished_arr) {
            acc.malformed_lines += 1;
        }
    }
    acc.flush_line_hazards(0, &mut hazards);
    if wide_elem {
        let msg = "JSON object element exceeds 512 KiB — body skipped to bound RAM < 12 MiB";
        hazards.push(DataHazard::warn("WIDE_CELL_TRAP", "records", msg));
    }
    if non_tabular {
        let msg = if expect_array {
            "JSON array contains scalar/non-object elements — expected array of record objects"
        } else {
            "multi-line JSON document detected (not newline-delimited JSONL)"
        };
        hazards.push(DataHazard::warn("NON_TABULAR_JSON", "root", msg));
    }
    record_byte_hazards(&seam.hz, &mut hazards);
    let fbytes = if file_bytes > 0 { file_bytes } else { total_read };
    let mode = if reached_eof { "full_scan" } else { "window_stream" };
    finalize_jsonl_xray(
        source_label,
        fbytes,
        Some(acc.sampled_rows),
        reached_eof,
        mode,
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
    if acc.wide_schema && !hazards.iter().any(|h| h.code == "WIDE_SCHEMA") {
        hazards.push(DataHazard::warn(
            "WIDE_SCHEMA",
            "schema",
            format!(
                "JSONL union schema exceeds {MAX_SCHEMA_KEYS} keys — profiling capped at first {MAX_SCHEMA_KEYS} fields"
            ),
        ));
    }
    if acc.nonfinite_num && !hazards.iter().any(|h| h.code == "NONFINITE_NUMBER") {
        hazards.push(DataHazard::warn(
            "NONFINITE_NUMBER",
            "records",
            "non-finite JSON number (`NaN`, `Infinity`, or float overflow) encountered",
        ));
    }
    let valid_count = acc.valid_rows;
    let valid_objs = valid_count.max(1);
    let ncols = acc.fields.len();
    let mut columns = Vec::with_capacity(ncols);

    for f in acc.fields {
        let mut warn_f =
            |c, msg| hazards.push(DataHazard::warn(c, format!("field:{}", f.name), msg));
        if f.max_val_bytes >= 4096 {
            warn_f(
                "WIDE_CELL_TRAP",
                format!(
                    "field `{}` reaches {} bytes — omit or slice when loading into context",
                    f.name, f.max_val_bytes
                ),
            );
        }
        let missing = valid_count.saturating_sub(f.present_rows);
        let null_pct = (valid_count > 0)
            .then_some(((missing as f64 * 100.0) / (valid_objs as f64)).min(100.0));
        let dtype = f.inferred_type();
        if dtype.contains('|') {
            warn_f(
                "SCHEMA_DRIFT",
                format!("field `{}` mixes incompatible JSON value types ({dtype})", f.name),
            );
        }
        let (min_val, max_val) = if dtype == "int64" {
            (f.min_int.map(|v| v.to_string()), f.max_int.map(|v| v.to_string()))
        } else if dtype == "float64" {
            let (mut mn, mut mx) = (f.min_num, f.max_num);
            fold_opt(&mut mn, f.min_int.map(|v| v as f64), f64::min);
            fold_opt(&mut mx, f.max_int.map(|v| v as f64), f64::max);
            (mn.map(format_clean_f64), mx.map(format_clean_f64))
        } else {
            (None, None)
        };
        columns.push(ColumnXray {
            name: f.name,
            data_type: dtype,
            nullable: missing > 0,
            null_count: row_exact.then_some(missing),
            null_pct,
            approx_distinct: f.hll.as_ref().map(|h| h.estimate().min(valid_count)),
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
                b"NaN" | b"-NaN" | b"Infinity" | b"-Infinity" | b"+Infinity" => {
                    Some((raw, JsonValKind::NonFinite, i))
                }
                _ => match fast_parse_number(raw) {
                    ParsedNum::Int(iv) => Some((raw, JsonValKind::Int(iv), i)),
                    ParsedNum::Float(fv) => Some((raw, JsonValKind::Float(fv), i)),
                    ParsedNum::NonFinite => Some((raw, JsonValKind::NonFinite, i)),
                    ParsedNum::NotNum => None,
                },
            }
        }
    }
}
