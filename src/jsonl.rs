//! Zero-DOM JSONL / NDJSON X-ray (`head`/`mid`/`tail` `256 KiB` windows + parallel `--full` engine).
//! Discovers top-level union schema, presence %, inferred types, unpaired `\uD800`..`\uDFFF`
//! lone surrogates, `WIDE_CELL_TRAP`, `EMBEDDED_NUL`, and width-clamped sample records.

use std::{
    collections::HashMap,
    hash::{BuildHasherDefault, Hasher},
    io::{self, Read},
    path::Path,
};

use crate::{
    auth::rapid_hash64,
    hazards::{DataHazard, find_lone_json_surrogate},
    simd::{ByteHazards, scan_byte_hazards, scan_byte_hazards_with_seam},
    sketch::{ColumnXray, DatasetXray, Hll10, TableXray},
    sys::{clamp_cell_str, open_regular_ro, pread_full},
    tabular::{fast_parse_f64_bytes, fast_parse_i64, record_byte_hazards},
};

const WINDOW_BYTES: usize = 256 * 1024;
const PARALLEL_JSONL_MIN_BYTES: u64 = 2 * 1024 * 1024;
const MAX_SCHEMA_KEYS: usize = 256;
const MAX_JSON_KEY_BYTES: usize = 256;
const MAX_JSONL_LINE_BYTES: usize = 512 * 1024;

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
        if self.t_bool > 0 {
            kinds.push("bool");
        }
        if self.t_str > 0 {
            kinds.push("utf8");
        }
        if self.t_arr > 0 {
            kinds.push("array");
        }
        if self.t_obj > 0 {
            kinds.push("object");
        }
        if kinds.is_empty() { "null".to_string() } else { kinds.join("|") }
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
        if let Some(v) = other.min_int {
            self.min_int = Some(self.min_int.map_or(v, |c| c.min(v)));
        }
        if let Some(v) = other.max_int {
            self.max_int = Some(self.max_int.map_or(v, |c| c.max(v)));
        }
        if let Some(v) = other.min_num {
            self.min_num = Some(self.min_num.map_or(v, |c| c.min(v)));
        }
        if let Some(v) = other.max_num {
            self.max_num = Some(self.max_num.map_or(v, |c| c.max(v)));
        }
        if other.max_val_bytes > self.max_val_bytes {
            self.max_val_bytes = other.max_val_bytes;
        }
        if let (Some(dh), Some(sh)) = (&mut self.hll, &other.hll) {
            dh.merge(sh);
        }
    }
}

struct JsonlAccumulator {
    fields: Vec<JsonFieldStats>,
    key_buckets: FastKeyBuckets,
    sampled_rows: u64,
    sampled_bytes: u64,
    malformed_lines: u64,
    sample_records: Vec<HashMap<String, String>>,
    track_hll: bool,
    saw_lone_surrogate: bool,
}

impl JsonlAccumulator {
    fn new(track_hll: bool) -> Self {
        Self {
            fields: Vec::new(),
            key_buckets: FastKeyBuckets::default(),
            sampled_rows: 0,
            sampled_bytes: 0,
            malformed_lines: 0,
            sample_records: Vec::with_capacity(3),
            track_hll,
            saw_lone_surrogate: false,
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
        if let Some(bucket) = self.key_buckets.get(&kh) {
            for &idx in bucket {
                if self.fields[idx].raw_key.as_ref() == key_raw {
                    return Some(idx);
                }
            }
        }
        if self.fields.len() >= MAX_SCHEMA_KEYS || key_raw.len() > MAX_JSON_KEY_BYTES {
            return None;
        }
        let idx = self.fields.len();
        let name = String::from_utf8_lossy(key_raw).into_owned();
        self.fields.push(JsonFieldStats {
            raw_key: key_raw.into(),
            name,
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
        for rec in other.sample_records {
            if self.sample_records.len() < 3 {
                self.sample_records.push(rec);
            }
        }
        for of in other.fields {
            let kh = rapid_hash64(&of.raw_key);
            let mut existing = None;
            if let Some(bucket) = self.key_buckets.get(&kh) {
                for &idx in bucket {
                    if self.fields[idx].raw_key == of.raw_key {
                        existing = Some(idx);
                        break;
                    }
                }
            }
            if let Some(idx) = existing {
                self.fields[idx].merge_from(of);
            } else if self.fields.len() < MAX_SCHEMA_KEYS {
                let idx = self.fields.len();
                self.key_buckets.entry(kh).or_default().push(idx);
                self.fields.push(of);
            } else {
                return false;
            }
        }
        true
    }

    fn ingest_line(&mut self, mut raw_line: &[u8], line_no: u64, hazards: &mut Vec<DataHazard>) {
        if line_no == 1 && raw_line.starts_with(&[0xef, 0xbb, 0xbf]) {
            raw_line = &raw_line[3..];
            if !hazards.iter().any(|h| h.code == "BOM_PREFIX") {
                hazards.push(DataHazard::warn(
                    "BOM_PREFIX",
                    "offset:0",
                    "UTF-8 BOM (`EF BB BF`) prefix on first JSONL line",
                ));
            }
        }
        let trimmed = trim_ascii(raw_line);
        if trimmed.is_empty() {
            return;
        }
        self.sampled_rows += 1;
        self.sampled_bytes += (raw_line.len() + 1) as u64;

        if !self.saw_lone_surrogate
            && memchr::memchr(b'\\', trimmed).is_some()
            && let Some(sur_off) = find_lone_json_surrogate(trimmed)
        {
            self.saw_lone_surrogate = true;
            if !hazards.iter().any(|h| h.code == "LONE_SURROGATE") {
                hazards.push(DataHazard::err(
                    "LONE_SURROGATE",
                    if line_no > 0 {
                        format!("line:{line_no}:col:{sur_off}")
                    } else {
                        format!("col:{sur_off}")
                    },
                    "unpaired UTF-16 JSON surrogate escape (`\\uD800`..`\\uDFFF`) — crashes strict JSONB/Rust decoders",
                ));
            }
        }

        if trimmed.len() < 2 || trimmed[0] != b'{' || trimmed[trimmed.len() - 1] != b'}' {
            self.malformed_lines += 1;
            return;
        }

        let want_sample = self.sample_records.len() < 3;
        let mut srec = if want_sample { HashMap::new() } else { HashMap::default() };

        let mut i = 1usize;
        let end = trimmed.len() - 1;
        let mut expected_col = 0usize;
        while i < end {
            while i < end && (trimmed[i].is_ascii_whitespace() || trimmed[i] == b',') {
                i += 1;
            }
            if i >= end {
                break;
            }
            if trimmed[i] != b'"' {
                self.malformed_lines += 1;
                return;
            }
            let Some((key_raw, after_k)) = scan_json_key_raw(trimmed, i) else {
                self.malformed_lines += 1;
                return;
            };
            i = after_k;
            while i < end && trimmed[i].is_ascii_whitespace() {
                i += 1;
            }
            if trimmed.get(i) != Some(&b':') {
                self.malformed_lines += 1;
                return;
            }
            i += 1;
            while i < end && trimmed[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= end {
                self.malformed_lines += 1;
                return;
            }
            let Some((val_slice, kind, after_v)) = scan_json_val(trimmed, i) else {
                self.malformed_lines += 1;
                return;
            };
            i = after_v;

            let Some(fidx) = self.lookup_or_insert_field(key_raw, expected_col) else {
                continue;
            };
            expected_col = fidx + 1;

            let st = &mut self.fields[fidx];
            if val_slice.len() > st.max_val_bytes {
                st.max_val_bytes = val_slice.len();
            }
            match kind {
                JsonValKind::Null => st.null_rows += 1,
                JsonValKind::Bool => {
                    st.present_rows += 1;
                    st.t_bool += 1;
                }
                JsonValKind::Int(iv) => {
                    st.present_rows += 1;
                    st.t_int += 1;
                    st.min_int = Some(st.min_int.map_or(iv, |c| c.min(iv)));
                    st.max_int = Some(st.max_int.map_or(iv, |c| c.max(iv)));
                    let fv = iv as f64;
                    st.min_num = Some(st.min_num.map_or(fv, |c| c.min(fv)));
                    st.max_num = Some(st.max_num.map_or(fv, |c| c.max(fv)));
                }
                JsonValKind::Float(fv) => {
                    st.present_rows += 1;
                    st.t_float += 1;
                    st.min_num = Some(st.min_num.map_or(fv, |c| c.min(fv)));
                    st.max_num = Some(st.max_num.map_or(fv, |c| c.max(fv)));
                }
                JsonValKind::Str => {
                    st.present_rows += 1;
                    st.t_str += 1;
                }
                JsonValKind::Arr => {
                    st.present_rows += 1;
                    st.t_arr += 1;
                }
                JsonValKind::Obj => {
                    st.present_rows += 1;
                    st.t_obj += 1;
                }
            }
            if !matches!(kind, JsonValKind::Null)
                && let Some(ref mut hll) = st.hll
            {
                hll.insert_hash(rapid_hash64(val_slice));
            }
            if want_sample {
                let disp = if kind == JsonValKind::Str && val_slice.len() >= 2 {
                    clamp_cell_str(&String::from_utf8_lossy(&val_slice[1..val_slice.len() - 1]), 40)
                } else {
                    clamp_cell_str(&String::from_utf8_lossy(val_slice), 40)
                };
                srec.insert(st.name.clone(), disp);
            }
        }

        if want_sample && !srec.is_empty() {
            self.sample_records.push(srec);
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
        && let Some(xr) = xray_jsonl_parallel_full(path, &file, stamp.size)?
    {
        return Ok(xr);
    }
    if full_scan || stamp.size <= (WINDOW_BYTES * 3) as u64 {
        let mut rdr = file;
        return xray_jsonl_reader(path.display().to_string(), stamp.size, &mut rdr, true);
    }

    let mut head = vec![0u8; WINDOW_BYTES];
    let n_head = pread_full(&file, &mut head, 0)?;
    head.truncate(n_head);

    let mid_off = (stamp.size / 2).saturating_sub((WINDOW_BYTES / 2) as u64);
    let mut mid = vec![0u8; WINDOW_BYTES];
    let n_mid = pread_full(&file, &mut mid, mid_off)?;
    mid.truncate(n_mid);

    let tail_off = stamp.size.saturating_sub(WINDOW_BYTES as u64);
    let mut tail = vec![0u8; WINDOW_BYTES];
    let n_tail = pread_full(&file, &mut tail, tail_off)?;
    tail.truncate(n_tail);

    let mut hazards = Vec::new();
    let mut hz = scan_byte_hazards(&head, 0, true);
    if let Some(first_lf) = memchr::memchr(b'\n', &mid) {
        hz.merge(&scan_byte_hazards(&mid[first_lf + 1..], mid_off + (first_lf + 1) as u64, true));
    }
    if let Some(first_lf) = memchr::memchr(b'\n', &tail) {
        hz.merge(&scan_byte_hazards(
            &tail[first_lf + 1..],
            tail_off + (first_lf + 1) as u64,
            false,
        ));
    }
    record_byte_hazards(&hz, &mut hazards);

    let mut acc = JsonlAccumulator::new(false);
    let mut line_no = 0u64;
    if let Some(last_lf) = head.iter().rposition(|&b| b == b'\n') {
        for raw in head[..last_lf].split(|&b| b == b'\n') {
            line_no += 1;
            acc.ingest_line(raw, line_no, &mut hazards);
        }
    }

    for win in [&mid[..], &tail[..]] {
        if let Some(first_lf) = memchr::memchr(b'\n', win) {
            let last_lf = win.iter().rposition(|&b| b == b'\n').unwrap_or(first_lf);
            if last_lf > first_lf {
                for raw in win[first_lf + 1..last_lf].split(|&b| b == b'\n') {
                    acc.ingest_line(raw, 0, &mut hazards);
                }
            }
        }
    }

    if acc.sampled_rows == 0 && stamp.size > WINDOW_BYTES as u64 {
        const WIDE_FALLBACK_CAP: u64 = 2 * 1024 * 1024;
        struct PreadCapReader<'a> {
            file: &'a std::fs::File,
            pos: u64,
            end: u64,
        }
        impl Read for PreadCapReader<'_> {
            fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
                if self.pos >= self.end {
                    return Ok(0);
                }
                let cap = ((self.end - self.pos).min(dst.len() as u64)) as usize;
                let n = pread_full(self.file, &mut dst[..cap], self.pos)?;
                self.pos += n as u64;
                Ok(n)
            }
        }
        let end_cap = stamp.size.min(WIDE_FALLBACK_CAP.saturating_add(1));
        let mut prefix_rdr = PreadCapReader { file: &file, pos: 0, end: end_cap };
        let mut fb = xray_jsonl_reader_with_cap(
            path.display().to_string(),
            stamp.size,
            &mut prefix_rdr,
            stamp.size <= WIDE_FALLBACK_CAP,
            Some(WIDE_FALLBACK_CAP),
        )?;
        let read_bytes = prefix_rdr.pos;
        if stamp.size > WIDE_FALLBACK_CAP
            && read_bytes > 0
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
                let scaled =
                    ((sr as f64) * (stamp.size as f64) / (read_bytes as f64)).round() as u64;
                tbl.row_count = Some(scaled.max(sr));
                tbl.row_count_exact = false;
            }
        }
        return Ok(fb);
    }

    let est_rows = if acc.sampled_rows > 0 && acc.sampled_bytes > 0 {
        let avg = (acc.sampled_bytes as f64) / (acc.sampled_rows as f64);
        Some(((stamp.size as f64) / avg).round() as u64)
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

struct JsonlWorkerOut {
    acc: JsonlAccumulator,
    hz: ByteHazards,
    raw_lines: u64,
    bom_hazard: bool,
    surrogate_loc: Option<(u64, usize)>,
    wide_line: Option<(u64, &'static str)>,
    fallback_seq: bool,
}

fn find_first_lf_after(file: &std::fs::File, start_off: u64, file_size: u64) -> io::Result<u64> {
    let mut pos = start_off;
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
    file_size: u64,
) -> io::Result<Option<DatasetXray>> {
    let max_stripes = (file_size / (WINDOW_BYTES as u64)).max(1) as usize;
    let n_workers = crate::sys::effective_worker_threads(6, max_stripes.min(6));
    if n_workers <= 1 {
        return Ok(None);
    }

    let mut bounds = vec![0u64; n_workers + 1];
    bounds[0] = 0;
    bounds[n_workers] = file_size;
    for w in 1..n_workers {
        let raw_off = ((file_size as u128 * w as u128) / (n_workers as u128)) as u64;
        let aligned = find_first_lf_after(file, raw_off, file_size)?;
        bounds[w] = aligned.max(bounds[w - 1]);
    }

    let mut worker_outs: Vec<JsonlWorkerOut> = Vec::with_capacity(n_workers);
    let mut scan_err: Option<io::Error> = None;
    let mut spawn_failed = false;

    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(n_workers);
        for w in 0..n_workers {
            let b0 = bounds[w];
            let b1 = bounds[w + 1];
            let is_first = w == 0;
            let is_last = b1 == file_size;
            handles.push(
                std::thread::Builder::new().stack_size(512 * 1024).spawn_scoped(
                    scope,
                    move || -> io::Result<JsonlWorkerOut> {
                        let mut out = JsonlWorkerOut {
                            acc: JsonlAccumulator::new(true),
                            hz: ByteHazards::default(),
                            raw_lines: 0,
                            bom_hazard: false,
                            surrogate_loc: None,
                            wide_line: None,
                            fallback_seq: false,
                        };
                        if b0 >= b1 {
                            return Ok(out);
                        }
                        let mut buf = vec![0u8; WINDOW_BYTES];
                        let mut carry: Vec<u8> = Vec::new();
                        let mut local_hazards: Vec<DataHazard> = Vec::new();
                        let mut pos = b0;
                        let mut dropping_monster = false;
                        let mut utf8_rem = [0u8; 3];
                        let mut utf8_rem_len = 0usize;
                        let mut prev_cr = false;
                        let mut reached_eof_early = false;

                        while pos < b1 {
                            let want = ((b1 - pos).min(buf.len() as u64)) as usize;
                            let got = pread_full(file, &mut buf[..want], pos)?;
                            if got == 0 {
                                reached_eof_early = true;
                                break;
                            }
                            let chunk = &buf[..got];
                            let (hz_chunk, (next_rem, next_rem_len)) = scan_byte_hazards_with_seam(
                                chunk,
                                pos,
                                &utf8_rem[..utf8_rem_len],
                                true,
                                prev_cr,
                            );
                            utf8_rem = next_rem;
                            utf8_rem_len = next_rem_len;
                            prev_cr = chunk.last() == Some(&b'\r');
                            out.hz.merge(&hz_chunk);
                            pos += got as u64;

                            let mut cpos = 0usize;
                            while cpos < got {
                                if let Some(rel) = memchr::memchr(b'\n', &chunk[cpos..got]) {
                                    let seg = &chunk[cpos..cpos + rel];
                                    out.raw_lines += 1;
                                    let eff_line = if is_first {
                                        out.raw_lines
                                    } else {
                                        out.raw_lines.saturating_add(1)
                                    };
                                    if !dropping_monster {
                                        if seg.len() > 128 * 1024
                                            || carry.len() + seg.len() > 128 * 1024
                                        {
                                            out.fallback_seq = true;
                                            break;
                                        }
                                        if carry.is_empty() {
                                            out.acc.ingest_line(seg, eff_line, &mut local_hazards);
                                        } else {
                                            carry.extend_from_slice(seg);
                                            out.acc.ingest_line(
                                                &carry,
                                                eff_line,
                                                &mut local_hazards,
                                            );
                                            carry.clear();
                                        }
                                    } else {
                                        carry.clear();
                                        dropping_monster = false;
                                    }
                                    if out.surrogate_loc.is_none()
                                        && let Some(sh) = local_hazards
                                            .iter()
                                            .find(|h| h.code == "LONE_SURROGATE")
                                        && let Some(col_s) = sh.location.rsplit(":col:").next()
                                        && let Ok(col_n) = col_s.parse::<usize>()
                                    {
                                        out.surrogate_loc = Some((out.raw_lines, col_n));
                                    }
                                    if out.acc.fields.len() >= MAX_SCHEMA_KEYS {
                                        out.fallback_seq = true;
                                        break;
                                    }
                                    cpos += rel + 1;
                                } else {
                                    let seg = &chunk[cpos..got];
                                    if !dropping_monster {
                                        if carry.len() + seg.len() > 128 * 1024 {
                                            out.fallback_seq = true;
                                            break;
                                        }
                                        let rem = MAX_JSONL_LINE_BYTES.saturating_sub(carry.len());
                                        carry.extend_from_slice(&seg[..seg.len().min(rem)]);
                                        if carry.len() >= MAX_JSONL_LINE_BYTES {
                                            if out.wide_line.is_none() {
                                                out.wide_line = Some((
                                                    out.raw_lines + 1,
                                                    "JSONL record exceeds 512 KiB on a single line — streaming prefix only to preserve < 12 MiB RSS",
                                                ));
                                            }
                                            out.acc.sampled_rows += 1;
                                            carry.clear();
                                            dropping_monster = true;
                                        }
                                    }
                                    break;
                                }
                            }
                            if out.fallback_seq {
                                break;
                            }
                        }

                        if is_last || reached_eof_early {
                            if utf8_rem_len > 0 {
                                if out.hz.first_invalid_utf8_off.is_none() {
                                    out.hz.first_invalid_utf8_off =
                                        Some(pos.saturating_sub(utf8_rem_len as u64));
                                }
                                out.hz.invalid_utf8_count += 1;
                            }
                            if !dropping_monster && !carry.is_empty() {
                                out.raw_lines += 1;
                                let eff_line =
                                    if is_first { out.raw_lines } else { out.raw_lines + 1 };
                                out.acc.ingest_line(&carry, eff_line, &mut local_hazards);
                                if out.surrogate_loc.is_none()
                                    && let Some(sh) =
                                        local_hazards.iter().find(|h| h.code == "LONE_SURROGATE")
                                    && let Some(col_s) = sh.location.rsplit(":col:").next()
                                    && let Ok(col_n) = col_s.parse::<usize>()
                                {
                                    out.surrogate_loc = Some((out.raw_lines, col_n));
                                }
                            }
                        }

                        out.bom_hazard = local_hazards.iter().any(|h| h.code == "BOM_PREFIX");
                        Ok(out)
                    },
                ),
            );
        }

        for h_res in handles {
            match h_res {
                Ok(h) => match h.join().unwrap_or_else(|_| Err(io::Error::other("worker panic"))) {
                    Ok(wo) => worker_outs.push(wo),
                    Err(e) if scan_err.is_none() => scan_err = Some(e),
                    Err(_) => {}
                },
                Err(_) => spawn_failed = true,
            }
        }
    });
    if spawn_failed {
        return Ok(None);
    }
    if let Some(e) = scan_err {
        return Err(e);
    }
    if worker_outs.iter().any(|wo| wo.fallback_seq) {
        return Ok(None);
    }

    let mut merged_acc = JsonlAccumulator::new(true);
    let mut hz_bytes = ByteHazards::default();
    let mut hazards: Vec<DataHazard> = Vec::new();
    let mut cum_lines = 0u64;
    let mut emitted_surrogate = false;
    let mut emitted_wide_line = false;

    for wo in worker_outs {
        if wo.bom_hazard && !hazards.iter().any(|h| h.code == "BOM_PREFIX") {
            hazards.push(DataHazard::warn(
                "BOM_PREFIX",
                "offset:0",
                "UTF-8 BOM (`EF BB BF`) prefix on first JSONL line",
            ));
        }
        if !emitted_surrogate && let Some((rel_l, col_n)) = wo.surrogate_loc {
            emitted_surrogate = true;
            hazards.push(DataHazard::err(
                "LONE_SURROGATE",
                format!("line:{}:col:{col_n}", cum_lines + rel_l),
                "unpaired UTF-16 JSON surrogate escape (`\\uD800`..`\\uDFFF`) — crashes strict JSONB/Rust decoders",
            ));
        }
        if !emitted_wide_line && let Some((rel_l, msg)) = wo.wide_line {
            emitted_wide_line = true;
            hazards.push(DataHazard::warn(
                "WIDE_CELL_TRAP",
                format!("line:{}", cum_lines + rel_l),
                msg,
            ));
        }
        hz_bytes.merge(&wo.hz);
        cum_lines += wo.raw_lines;
        if !merged_acc.merge_stripe(wo.acc) {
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

pub fn xray_jsonl_reader<R: Read>(
    source_label: String,
    file_bytes: u64,
    reader: &mut R,
    exact_complete: bool,
) -> io::Result<DatasetXray> {
    xray_jsonl_reader_with_cap(source_label, file_bytes, reader, exact_complete, None)
}

pub fn xray_jsonl_reader_with_cap<R: Read>(
    source_label: String,
    file_bytes: u64,
    reader: &mut R,
    exact_complete: bool,
    sample_cap: Option<u64>,
) -> io::Result<DatasetXray> {
    let mut buf = vec![0u8; WINDOW_BYTES];
    let mut carry: Vec<u8> = Vec::with_capacity(16 * 1024);
    let mut hazards = Vec::new();
    let mut hz = ByteHazards::default();
    let mut acc = JsonlAccumulator::new(exact_complete);
    let mut total_read = 0u64;
    let mut line_no = 0u64;
    let mut dropping_monster = false;
    let mut utf8_rem = [0u8; 3];
    let mut utf8_rem_len = 0usize;
    let mut prev_cr = false;
    let mut saw_io_err = false;

    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => {
                saw_io_err = true;
                hazards.push(DataHazard::err(
                    "TRUNCATED_TRAILER",
                    format!("offset:{total_read}"),
                    "truncated or corrupt compressed JSONL stream",
                ));
                break;
            }
        };
        let chunk = &buf[..n];
        let (hz_chunk, (next_rem, next_rem_len)) = scan_byte_hazards_with_seam(
            chunk,
            total_read,
            &utf8_rem[..utf8_rem_len],
            true,
            prev_cr,
        );
        utf8_rem = next_rem;
        utf8_rem_len = next_rem_len;
        prev_cr = chunk.last() == Some(&b'\r');
        hz.merge(&hz_chunk);
        total_read += n as u64;

        let mut pos = 0usize;
        while pos < n {
            if let Some(rel) = memchr::memchr(b'\n', &chunk[pos..n]) {
                let seg = &chunk[pos..pos + rel];
                line_no += 1;
                if !dropping_monster {
                    if carry.is_empty() {
                        acc.ingest_line(seg, line_no, &mut hazards);
                    } else if carry.len() + seg.len() <= MAX_JSONL_LINE_BYTES {
                        carry.extend_from_slice(seg);
                        acc.ingest_line(&carry, line_no, &mut hazards);
                        carry.clear();
                    } else {
                        if !hazards.iter().any(|h| h.code == "WIDE_CELL_TRAP") {
                            hazards.push(DataHazard::warn(
                                "WIDE_CELL_TRAP",
                                format!("line:{line_no}"),
                                "JSONL record exceeds 512 KiB on a single line — skipping oversized record body to preserve < 12 MiB RSS",
                            ));
                        }
                        acc.sampled_rows += 1;
                        carry.clear();
                    }
                } else {
                    carry.clear();
                    dropping_monster = false;
                }
                pos += rel + 1;
            } else {
                let seg = &chunk[pos..n];
                if !dropping_monster {
                    let rem = MAX_JSONL_LINE_BYTES.saturating_sub(carry.len());
                    carry.extend_from_slice(&seg[..seg.len().min(rem)]);
                    if carry.len() >= MAX_JSONL_LINE_BYTES {
                        if !hazards.iter().any(|h| h.code == "WIDE_CELL_TRAP") {
                            hazards.push(DataHazard::warn(
                                "WIDE_CELL_TRAP",
                                format!("line:{}", line_no + 1),
                                "JSONL record exceeds 512 KiB on a single line — streaming prefix only to preserve < 12 MiB RSS",
                            ));
                        }
                        acc.sampled_rows += 1;
                        carry.clear();
                        dropping_monster = true;
                    }
                }
                break;
            }
        }
    }

    let reached_true_eof = !saw_io_err
        && match sample_cap {
            Some(cap) => total_read <= cap,
            None => exact_complete,
        };
    if reached_true_eof && utf8_rem_len > 0 {
        if hz.first_invalid_utf8_off.is_none() {
            hz.first_invalid_utf8_off = Some(total_read.saturating_sub(utf8_rem_len as u64));
        }
        hz.invalid_utf8_count += 1;
    }

    if reached_true_eof && !dropping_monster && !carry.is_empty() {
        line_no += 1;
        acc.ingest_line(&carry, line_no, &mut hazards);
    }

    record_byte_hazards(&hz, &mut hazards);
    finalize_jsonl_xray(
        source_label,
        if file_bytes > 0 { file_bytes } else { total_read },
        Some(acc.sampled_rows),
        reached_true_eof,
        if reached_true_eof { "full_scan" } else { "window_stream" },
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
    let mut columns = Vec::with_capacity(acc.fields.len());
    let key_names: Vec<String> = acc.fields.iter().map(|f| f.name.clone()).collect();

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
        let missing_or_null = valid_objs.saturating_sub(f.present_rows);
        let null_pct = (acc.sampled_rows > 0)
            .then_some((missing_or_null as f64 * 100.0) / (valid_objs as f64));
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
            physical_type: None,
            nullable: missing_or_null > 0,
            is_primary_key: false,
            codec: None,
            null_count: row_exact.then_some(missing_or_null),
            null_pct,
            approx_distinct: f.hll.as_ref().map(|h| h.estimate()),
            min_val,
            max_val,
            compressed_bytes: None,
            uncompressed_bytes: None,
        });
    }

    let mut sample_rows = Vec::with_capacity(acc.sample_records.len());
    for rec in acc.sample_records {
        let row: Vec<String> = key_names
            .iter()
            .map(|k| rec.get(k).cloned().unwrap_or_else(|| "null".to_string()))
            .collect();
        sample_rows.push(row);
    }

    Ok(DatasetXray {
        source_label,
        format: "jsonl".to_string(),
        file_bytes,
        uncompressed_bytes: None,
        shard_count: 1,
        created_by: None,
        partition_keys: Vec::new(),
        cache_status: "miss".to_string(),
        scan_mode: scan_mode.to_string(),
        tables: vec![TableXray {
            name: "records".to_string(),
            kind: "dataset".to_string(),
            row_count,
            row_count_exact: row_exact,
            row_groups_or_pages: None,
            columns,
            indexes_or_fks: Vec::new(),
            sample_rows,
        }],
        hazards,
    })
}

#[inline]
fn trim_ascii(b: &[u8]) -> &[u8] {
    let mut s = 0usize;
    let mut e = b.len();
    while s < e && b[s].is_ascii_whitespace() {
        s += 1;
    }
    while e > s && b[e - 1].is_ascii_whitespace() {
        e -= 1;
    }
    &b[s..e]
}

#[inline(always)]
fn find_quote_or_esc(s: &[u8]) -> Option<usize> {
    let mut off = 0usize;
    #[cfg(target_arch = "x86_64")]
    unsafe {
        use core::arch::x86_64::*;
        let v_q = _mm_set1_epi8(b'"' as i8);
        let v_e = _mm_set1_epi8(b'\\' as i8);
        while off + 16 <= s.len() {
            let chunk = _mm_loadu_si128(s.as_ptr().add(off) as *const __m128i);
            let m = _mm_movemask_epi8(_mm_or_si128(
                _mm_cmpeq_epi8(chunk, v_q),
                _mm_cmpeq_epi8(chunk, v_e),
            ));
            if m != 0 {
                return Some(off + (m as u32).trailing_zeros() as usize);
            }
            off += 16;
        }
    }
    while off < s.len() {
        let b = s[off];
        if b == b'"' || b == b'\\' {
            return Some(off);
        }
        off += 1;
    }
    None
}

#[inline(always)]
fn scan_json_key_raw(b: &[u8], start_q: usize) -> Option<(&[u8], usize)> {
    let mut i = start_q + 1;
    while i < b.len() {
        let rel = find_quote_or_esc(&b[i..])?;
        let pos = i + rel;
        if b[pos] == b'"' {
            return Some((&b[start_q + 1..pos], pos + 1));
        }
        i = pos + 2;
    }
    None
}

#[inline]
fn scan_json_val(b: &[u8], start: usize) -> Option<(&[u8], JsonValKind, usize)> {
    match b[start] {
        b'"' => {
            let mut i = start + 1;
            while i < b.len() {
                let rel = find_quote_or_esc(&b[i..])?;
                let pos = i + rel;
                if b[pos] == b'"' {
                    return Some((&b[start..pos + 1], JsonValKind::Str, pos + 1));
                }
                i = pos + 2;
            }
            None
        }
        b'{' | b'[' => {
            let open = b[start];
            let close = if open == b'{' { b'}' } else { b']' };
            let mut depth = 1usize;
            let mut i = start + 1;
            while i < b.len() && depth > 0 {
                match b[i] {
                    b'"' => {
                        i += 1;
                        while i < b.len() {
                            let rel = find_quote_or_esc(&b[i..])?;
                            let pos = i + rel;
                            if b[pos] == b'"' {
                                i = pos + 1;
                                break;
                            }
                            i = pos + 2;
                        }
                    }
                    c if c == open => {
                        depth += 1;
                        i += 1;
                    }
                    c if c == close => {
                        depth -= 1;
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            let kind = if open == b'{' { JsonValKind::Obj } else { JsonValKind::Arr };
            if depth == 0 && i <= b.len() { Some((&b[start..i], kind, i)) } else { None }
        }
        _ => {
            let mut i = start;
            while i < b.len() && !matches!(b[i], b',' | b'}' | b']') && !b[i].is_ascii_whitespace()
            {
                i += 1;
            }
            let raw = &b[start..i];
            if raw == b"null" {
                return Some((raw, JsonValKind::Null, i));
            }
            if raw == b"true" || raw == b"false" {
                return Some((raw, JsonValKind::Bool, i));
            }
            if let Some(iv) = fast_parse_i64(raw) {
                return Some((raw, JsonValKind::Int(iv), i));
            }
            if let Some(fv) = fast_parse_f64_bytes(raw) {
                return Some((raw, JsonValKind::Float(fv), i));
            }
            None
        }
    }
}
