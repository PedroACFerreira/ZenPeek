//! Zero-DOM JSONL / NDJSON X-ray (`head`/`mid`/`tail` `256 KiB` windows + `--full` stream).
//! Discovers top-level union schema, presence %, inferred types, unpaired `\uD800`..`\uDFFF`
//! lone surrogates, `WIDE_CELL_TRAP`, `EMBEDDED_NUL`, and width-clamped sample records.

use std::{
    collections::HashMap,
    io::{self, Read},
    path::Path,
};

use crate::{
    auth::fast_hash64,
    hazards::{DataHazard, find_lone_json_surrogate},
    simd::{ByteHazards, scan_byte_hazards, scan_byte_hazards_with_seam},
    sketch::{ColumnXray, DatasetXray, Hll10, TableXray},
    sys::{clamp_cell_str, open_regular_ro, pread_full},
    tabular::record_byte_hazards,
};

const WINDOW_BYTES: usize = 256 * 1024;
const MAX_SCHEMA_KEYS: usize = 256;
const MAX_JSON_KEY_BYTES: usize = 256;
const MAX_JSONL_LINE_BYTES: usize = 512 * 1024;

#[derive(Clone, Default)]
struct JsonFieldStats {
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
}

struct JsonlAccumulator {
    fields: Vec<JsonFieldStats>,
    field_idx: HashMap<String, usize>,
    sampled_rows: u64,
    sampled_bytes: u64,
    malformed_lines: u64,
    sample_records: Vec<HashMap<String, String>>,
    track_hll: bool,
}

impl JsonlAccumulator {
    fn new(track_hll: bool) -> Self {
        Self {
            fields: Vec::new(),
            field_idx: HashMap::new(),
            sampled_rows: 0,
            sampled_bytes: 0,
            malformed_lines: 0,
            sample_records: Vec::with_capacity(3),
            track_hll,
        }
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

        if let Some(sur_off) = find_lone_json_surrogate(trimmed)
            && !hazards.iter().any(|h| h.code == "LONE_SURROGATE")
        {
            hazards.push(DataHazard::err(
                "LONE_SURROGATE",
                if line_no > 0 { format!("line:{line_no}:col:{sur_off}") } else { format!("col:{sur_off}") },
                "unpaired UTF-16 JSON surrogate escape (`\\uD800`..`\\uDFFF`) — crashes strict JSONB/Rust decoders",
            ));
        }

        if trimmed.len() < 2 || trimmed[0] != b'{' || trimmed[trimmed.len() - 1] != b'}' {
            self.malformed_lines += 1;
            return;
        }

        let want_sample = self.sample_records.len() < 3;
        let mut srec = if want_sample { HashMap::new() } else { HashMap::default() };

        let mut i = 1usize;
        let end = trimmed.len() - 1;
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
            let Some((key, after_k)) = scan_json_str(trimmed, i) else {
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

            let fidx = match self.field_idx.get(key.as_ref()) {
                Some(&idx) => idx,
                None if self.fields.len() < MAX_SCHEMA_KEYS && key.len() <= MAX_JSON_KEY_BYTES => {
                    let idx = self.fields.len();
                    let owned_k = key.clone().into_owned();
                    self.field_idx.insert(owned_k.clone(), idx);
                    self.fields.push(JsonFieldStats {
                        name: owned_k,
                        hll: self.track_hll.then(|| Box::new(Hll10::default())),
                        ..Default::default()
                    });
                    idx
                }
                None => continue,
            };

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
                hll.insert_hash(fast_hash64(val_slice));
            }
            if want_sample {
                let disp = if kind == JsonValKind::Str && val_slice.len() >= 2 {
                    clamp_cell_str(&String::from_utf8_lossy(&val_slice[1..val_slice.len() - 1]), 40)
                } else {
                    clamp_cell_str(&String::from_utf8_lossy(val_slice), 40)
                };
                srec.insert(key.into_owned(), disp);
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

    // Fallback when individual JSONL records are wider than a `256 KiB` window (`acc.sampled_rows == 0`):
    // stream up to `2 MiB` so `256..512 KiB` wide JSONL records get real schema + row estimates instead of `0`!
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
                        // Bounded RAM even on a 50 MB single-line JSONL monster!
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

fn trim_ascii(b: &[u8]) -> &[u8] {
    let s = b.iter().position(|x| !x.is_ascii_whitespace()).unwrap_or(b.len());
    let e = b.iter().rposition(|x| !x.is_ascii_whitespace()).map_or(s, |p| p + 1);
    &b[s..e]
}

#[inline]
fn scan_json_str(b: &[u8], start_q: usize) -> Option<(std::borrow::Cow<'_, str>, usize)> {
    let mut i = start_q + 1;
    while i < b.len() {
        let rel = memchr::memchr2(b'"', b'\\', &b[i..])?;
        let pos = i + rel;
        if b[pos] == b'"' {
            return Some((String::from_utf8_lossy(&b[start_q + 1..pos]), pos + 1));
        }
        i = pos + 2;
    }
    None
}

fn scan_json_val(b: &[u8], start: usize) -> Option<(&[u8], JsonValKind, usize)> {
    match b[start] {
        b'"' => {
            let mut i = start + 1;
            while i < b.len() {
                let rel = memchr::memchr2(b'"', b'\\', &b[i..])?;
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
                            if b[i] == b'\\' {
                                i += 2;
                            } else if b[i] == b'"' {
                                i += 1;
                                break;
                            } else {
                                i += 1;
                            }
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
            let s = core::str::from_utf8(raw).ok()?;
            let kind = match s {
                "null" => JsonValKind::Null,
                "true" | "false" => JsonValKind::Bool,
                _ if let Ok(iv) = s.parse::<i64>() => JsonValKind::Int(iv),
                _ if let Ok(fv) = s.parse::<f64>()
                    && fv.is_finite() =>
                {
                    JsonValKind::Float(fv)
                }
                _ => return None,
            };
            Some((raw, kind, i))
        }
    }
}
