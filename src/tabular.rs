//! Millisecond CSV / TSV / PSV X-ray (`head`/`mid`/`tail` `256 KiB` SIMD/PCLMULQDQ windows)
//! plus `--full` streaming/parallel exact mode and `.gz` / `.zst` support.

use std::{
    io::{self, Read},
    path::Path,
};

use flate2::read::MultiGzDecoder;

use crate::{
    auth::fast_hash64,
    hazards::{DataHazard, sniff_csv_delimiter},
    simd::{ByteHazards, scan_byte_hazards, scan_byte_hazards_with_seam, scan_csv_records_ex},
    sketch::{ColumnXray, DatasetXray, Hll10, TableXray},
    sys::{clamp_cell_str, open_regular_ro, pread_full},
};

const WINDOW_BYTES: usize = 256 * 1024;
const MAX_CSV_COLS: usize = 1024;
const MAX_HLL_COLS: usize = 256;

pub struct PrefixedReader<R> {
    prefix: [u8; 8],
    pos: usize,
    len: usize,
    inner: R,
}

impl<R: Read> PrefixedReader<R> {
    fn new(inner: R) -> Self {
        Self { prefix: [0u8; 8], pos: 0, len: 0, inner }
    }

    fn unread(&mut self, bytes: &[u8]) {
        let n = bytes.len().min(8);
        self.prefix[..n].copy_from_slice(&bytes[..n]);
        self.pos = 0;
        self.len = n;
    }

    fn read_up_to_8(&mut self, out: &mut [u8; 8]) -> io::Result<usize> {
        let mut got = 0usize;
        while got < 8 {
            let n = self.read(&mut out[got..])?;
            if n == 0 {
                break;
            }
            got += n;
        }
        Ok(got)
    }
}

impl<R: Read> Read for PrefixedReader<R> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.len {
            let avail = (self.len - self.pos).min(dst.len());
            dst[..avail].copy_from_slice(&self.prefix[self.pos..self.pos + avail]);
            self.pos += avail;
            if self.pos == self.len {
                self.pos = 0;
                self.len = 0;
            }
            return Ok(avail);
        }
        self.inner.read(dst)
    }
}

/// Multi-frame Zstd stream decoder supporting concatenated `.zst` frames and skippable frames
/// across arbitrary or 1-byte reader refills.
pub struct MultiZstdReader<R: Read> {
    inner: Option<PrefixedReader<R>>,
    dec: Option<
        ruzstd::decoding::StreamingDecoder<PrefixedReader<R>, ruzstd::decoding::FrameDecoder>,
    >,
}

impl<R: Read> MultiZstdReader<R> {
    pub fn new(inner: R) -> Self {
        Self { inner: Some(PrefixedReader::new(inner)), dec: None }
    }
}

impl<R: Read> Read for MultiZstdReader<R> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        loop {
            if let Some(ref mut d) = self.dec {
                let n = d.read(dst)?;
                if n > 0 {
                    return Ok(n);
                }
                let r = self.dec.take().expect("dec present").into_inner();
                self.inner = Some(r);
            }
            let Some(mut r) = self.inner.take() else {
                return Ok(0);
            };
            loop {
                let mut hdr = [0u8; 8];
                let got = r.read_up_to_8(&mut hdr)?;
                if got == 0 {
                    self.inner = Some(r);
                    return Ok(0);
                }
                if got == 8 {
                    let magic = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
                    if (magic & 0xFFFF_FFF0) == 0x184D_2A50 {
                        let skip_len = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as u64;
                        let copied = io::copy(&mut (&mut r).take(skip_len), &mut io::sink())?;
                        if copied < skip_len {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated zstd skippable frame",
                            ));
                        }
                        continue;
                    }
                }
                r.unread(&hdr[..got]);
                break;
            }
            let d = ruzstd::decoding::StreamingDecoder::new(r)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
            self.dec = Some(d);
        }
    }
}

#[derive(Clone, Default)]
struct ColProfile {
    name: String,
    non_null: u64,
    null_empty: u64,
    sentinel_nulls: u64,
    sentinel_example: Option<String>,
    int_ok: u64,
    float_ok: u64,
    bool_ok: u64,
    iso_date_ok: u64,
    string_other: u64,
    min_int: Option<i64>,
    max_int: Option<i64>,
    min_num: Option<f64>,
    max_num: Option<f64>,
    min_str: Option<String>,
    max_str: Option<String>,
    max_cell_bytes: usize,
    hll: Option<Box<Hll10>>,
}

impl ColProfile {
    #[inline]
    fn observe(&mut self, raw_cell: &[u8], track_hll: bool) {
        // Zero-UTF8-validation byte-slice fast path (handles 99.999% of unquoted and simple `"..."` cells!)
        let mut unescaped_buf: Vec<u8> = Vec::new();
        let b: &[u8] =
            if raw_cell.len() >= 2 && raw_cell[0] == b'"' && raw_cell[raw_cell.len() - 1] == b'"' {
                let inner = &raw_cell[1..raw_cell.len() - 1];
                if memchr::memchr(b'"', inner).is_some() {
                    unescaped_buf.reserve(inner.len());
                    let mut k = 0usize;
                    while k < inner.len() {
                        if inner[k] == b'"' && inner.get(k + 1) == Some(&b'"') {
                            unescaped_buf.push(b'"');
                            k += 2;
                        } else {
                            unescaped_buf.push(inner[k]);
                            k += 1;
                        }
                    }
                    unescaped_buf.as_slice()
                } else {
                    inner
                }
            } else {
                raw_cell
            };

        if b.len() > self.max_cell_bytes {
            self.max_cell_bytes = b.len();
        }
        let tb = trim_ascii_bytes(b);
        if tb.is_empty() {
            self.null_empty += 1;
            return;
        }
        if is_null_like_sentinel_bytes(tb) {
            self.sentinel_nulls += 1;
            if self.sentinel_example.is_none() {
                self.sentinel_example = Some(String::from_utf8_lossy(tb).into_owned());
            }
            return;
        }

        self.non_null += 1;
        if track_hll && let Some(ref mut hll) = self.hll {
            hll.insert_hash(fast_hash64(tb));
        }

        if matches!(tb[0], b'0'..=b'9' | b'+' | b'-' | b'.') {
            if let Some(iv) = fast_parse_i64(tb) {
                self.int_ok += 1;
                self.float_ok += 1;
                self.min_int = Some(self.min_int.map_or(iv, |c| c.min(iv)));
                self.max_int = Some(self.max_int.map_or(iv, |c| c.max(iv)));
                let fv = iv as f64;
                self.min_num = Some(self.min_num.map_or(fv, |c| c.min(fv)));
                self.max_num = Some(self.max_num.map_or(fv, |c| c.max(fv)));
                return;
            }
            if let Some(fv) = fast_parse_simple_f64(tb).or_else(|| {
                core::str::from_utf8(tb)
                    .ok()
                    .and_then(|s| s.parse::<f64>().ok())
                    .filter(|v| v.is_finite())
            }) {
                self.float_ok += 1;
                self.min_num = Some(self.min_num.map_or(fv, |c| c.min(fv)));
                self.max_num = Some(self.max_num.map_or(fv, |c| c.max(fv)));
                return;
            }
        }
        if matches!(tb, b"true" | b"false" | b"TRUE" | b"FALSE" | b"True" | b"False") {
            self.bool_ok += 1;
            return;
        }
        if looks_like_iso_date_or_ts(tb) {
            self.iso_date_ok += 1;
        } else {
            self.string_other += 1;
        }

        if tb.len() <= 64 {
            if self.min_str.as_ref().is_none_or(|c| tb < c.as_bytes()) {
                self.min_str = Some(String::from_utf8_lossy(tb).into_owned());
            }
            if self.max_str.as_ref().is_none_or(|c| tb > c.as_bytes()) {
                self.max_str = Some(String::from_utf8_lossy(tb).into_owned());
            }
        }
    }

    fn inferred_type(&self) -> &'static str {
        if self.non_null == 0 {
            return "null";
        }
        if self.int_ok == self.non_null {
            "int64"
        } else if self.float_ok == self.non_null {
            "float64"
        } else if self.bool_ok == self.non_null {
            "bool"
        } else if self.iso_date_ok == self.non_null {
            "timestamp"
        } else {
            "utf8"
        }
    }
}

#[inline]
fn trim_ascii_bytes(b: &[u8]) -> &[u8] {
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

#[inline]
fn is_null_like_sentinel_bytes(tb: &[u8]) -> bool {
    matches!(
        tb,
        b"N/A"
            | b"n/a"
            | b"NA"
            | b"null"
            | b"NULL"
            | b"None"
            | b"none"
            | b"nan"
            | b"NaN"
            | b"NAN"
            | b"-"
            | b"--"
            | b"#N/A"
            | b"nil"
    )
}

#[inline]
fn fast_parse_simple_f64(b: &[u8]) -> Option<f64> {
    const POW10_NEG: [f64; 10] = [1.0, 1e-1, 1e-2, 1e-3, 1e-4, 1e-5, 1e-6, 1e-7, 1e-8, 1e-9];
    let (neg, body) = match b.first()? {
        b'-' => (true, &b[1..]),
        b'+' => (false, &b[1..]),
        _ => (false, b),
    };
    if body.len() < 2 || body.len() > 15 {
        return None;
    }
    let mut mant = 0u64;
    let mut frac_digits: Option<usize> = None;
    for &c in body {
        if c == b'.' {
            if frac_digits.is_some() {
                return None;
            }
            frac_digits = Some(0);
        } else {
            let d = c.wrapping_sub(b'0');
            if d > 9 {
                return None;
            }
            mant = mant * 10 + u64::from(d);
            if let Some(ref mut fd) = frac_digits {
                *fd += 1;
            }
        }
    }
    let fd = frac_digits?;
    if fd >= POW10_NEG.len() {
        return None;
    }
    let v = (mant as f64) * POW10_NEG[fd];
    Some(if neg { -v } else { v })
}

#[inline]
fn fast_parse_i64(b: &[u8]) -> Option<i64> {
    let (neg, mut digits) = match b.first()? {
        b'-' => (true, &b[1..]),
        b'+' => (false, &b[1..]),
        _ => (false, b),
    };
    if digits.is_empty() {
        return None;
    }
    while digits.len() > 1 && digits[0] == b'0' {
        digits = &digits[1..];
    }
    if digits.len() > 19 {
        return None;
    }
    if digits.len() == 19 {
        let mut acc128 = 0i128;
        for &d in digits {
            let v = d.wrapping_sub(b'0');
            if v > 9 {
                return None;
            }
            acc128 = acc128 * 10 + i128::from(v);
        }
        return i64::try_from(if neg { -acc128 } else { acc128 }).ok();
    }
    let mut acc = 0i64;
    for &d in digits {
        let v = d.wrapping_sub(b'0');
        if v > 9 {
            return None;
        }
        acc = acc * 10 + i64::from(v);
    }
    Some(if neg { -acc } else { acc })
}

fn looks_like_iso_date_or_ts(b: &[u8]) -> bool {
    b.len() >= 10
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit)
}

fn unquote_csv_cell(raw: &[u8]) -> std::borrow::Cow<'_, str> {
    if raw.len() >= 2 && raw[0] == b'"' && raw[raw.len() - 1] == b'"' {
        let inner = &raw[1..raw.len() - 1];
        if memchr::memchr(b'"', inner).is_some() {
            let s = String::from_utf8_lossy(inner).replace("\"\"", "\"");
            return std::borrow::Cow::Owned(s);
        }
        return String::from_utf8_lossy(inner);
    }
    String::from_utf8_lossy(raw)
}

fn format_name_for_delim(delim: u8) -> &'static str {
    match delim {
        b'\t' => "tsv",
        b'|' => "psv",
        _ => "csv",
    }
}

pub fn xray_csv_file(path: &Path, delim_hint: u8, full_scan: bool) -> io::Result<DatasetXray> {
    let (file, stamp) = open_regular_ro(path)?;
    if full_scan || stamp.size <= (WINDOW_BYTES * 3) as u64 {
        let mut rdr = file;
        return xray_csv_streaming(
            path.display().to_string(),
            path.file_stem().and_then(|s| s.to_str()).unwrap_or("csv").to_string(),
            stamp.size,
            &mut rdr,
            Some(delim_hint),
            true,
        );
    }

    // Fast `< 1.5 ms` Head + Mid + Tail `256 KiB` window X-ray!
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
    let mut start_head = 0usize;
    if head.starts_with(&[0xef, 0xbb, 0xbf]) {
        hazards.push(DataHazard::warn(
            "BOM_PREFIX",
            "offset:0",
            "UTF-8 BOM (`EF BB BF`) prefix — corrupts first header column name in naive parsers",
        ));
        start_head = 3;
    }

    let delim = sniff_csv_delimiter(&head[start_head..]).unwrap_or(delim_hint);
    let mut hz_bytes = scan_byte_hazards(&head, 0, true);
    if let Some(first_lf) = memchr::memchr(b'\n', &mid) {
        hz_bytes.merge(&scan_byte_hazards(
            &mid[first_lf + 1..],
            mid_off + (first_lf + 1) as u64,
            true,
        ));
    }
    if let Some(first_lf) = memchr::memchr(b'\n', &tail) {
        hz_bytes.merge(&scan_byte_hazards(
            &tail[first_lf + 1..],
            tail_off + (first_lf + 1) as u64,
            false,
        ));
    }
    record_byte_hazards(&hz_bytes, &mut hazards);

    let mut profiles: Vec<ColProfile> = Vec::new();
    let mut expected_ncols = 0usize;
    let mut sample_rows: Vec<Vec<String>> = Vec::with_capacity(3);
    let mut sampled_rows = 0u64;
    let mut sampled_row_bytes = 0u64;
    let mut header_bytes = 0u64;
    let mut row_line_no = 0u64;

    // 1. Head window (includes header row!)
    let (_, head_unclosed) =
        scan_csv_records_ex(&head[start_head..], delim, false, |row, delims, total_delims| {
            row_line_no += 1;
            if profiles.is_empty() {
                header_bytes = (row.len() + 1) as u64;
                expected_ncols = total_delims + 1;
                profiles = build_headers_from_row(row, delims, total_delims, false, &mut hazards);
                return;
            }
            sampled_rows += 1;
            sampled_row_bytes += (row.len() + 1) as u64;
            observe_csv_row(
                row,
                delims,
                total_delims,
                expected_ncols,
                row_line_no,
                &mut profiles,
                &mut sample_rows,
                false,
                &mut hazards,
            );
        });
    if head_unclosed && n_head < WINDOW_BYTES {
        hazards.push(DataHazard::err(
            "UNCLOSED_QUOTE",
            "head",
            "unclosed CSV double-quote extends to EOF",
        ));
    }

    // 2. Mid & Tail windows (disambiguating whether `win_buf[0]` landed inside a multi-line quoted cell!)
    for (win_name, win_buf) in [("mid", &mid[..]), ("tail", &tail[..])] {
        if let Some(aligned) = select_window_csv_slice(win_buf, delim, expected_ncols) {
            let (_, unclosed) =
                scan_csv_records_ex(aligned, delim, false, |row, delims, total_delims| {
                    if row.is_empty() || profiles.is_empty() {
                        return;
                    }
                    sampled_rows += 1;
                    sampled_row_bytes += (row.len() + 1) as u64;
                    observe_csv_row(
                        row,
                        delims,
                        total_delims,
                        expected_ncols,
                        0,
                        &mut profiles,
                        &mut sample_rows,
                        false,
                        &mut hazards,
                    );
                });
            if win_name == "tail" && unclosed {
                hazards.push(DataHazard::err(
                    "UNCLOSED_QUOTE",
                    "tail",
                    "unclosed CSV double-quote reaches end of file",
                ));
            }
        }
    }

    let data_bytes = stamp.size.saturating_sub(header_bytes + start_head as u64);
    let est_rows = if sampled_rows > 0 && sampled_row_bytes > 0 {
        let avg = (sampled_row_bytes as f64) / (sampled_rows as f64);
        Some(((data_bytes as f64) / avg).round() as u64)
    } else {
        Some(0)
    };

    finalize_csv_xray(
        path.display().to_string(),
        path.file_stem().and_then(|s| s.to_str()).unwrap_or("csv").to_string(),
        format_name_for_delim(delim),
        stamp.size,
        est_rows,
        false,
        sampled_rows,
        "window_xray",
        false,
        profiles,
        sample_rows,
        hazards,
    )
}

fn first_csv_record_end(buf: &[u8], mut in_q: bool) -> Option<usize> {
    for (i, &b) in buf.iter().enumerate() {
        if b == b'"' {
            in_q = !in_q;
        } else if !in_q && b == b'\n' {
            return Some(i + 1);
        }
    }
    None
}

fn select_window_csv_slice(win_buf: &[u8], delim: u8, expected_ncols: usize) -> Option<&[u8]> {
    let end_unquoted = first_csv_record_end(win_buf, false);
    let end_quoted = first_csv_record_end(win_buf, true);
    if expected_ncols < 2 {
        return end_unquoted.filter(|&p| p < win_buf.len()).map(|p| &win_buf[p..]);
    }

    let score_slice = |cand: &[u8]| -> (usize, usize, bool) {
        let mut good = 0usize;
        let mut bad = 0usize;
        let (_, trailing_q) = scan_csv_records_ex(cand, delim, false, |row, _, total_delims| {
            if !row.is_empty() {
                if total_delims + 1 == expected_ncols {
                    good += 1;
                } else {
                    bad += 1;
                }
            }
        });
        (good, bad, !trailing_q)
    };

    let cand_a = end_unquoted.filter(|&p| p < win_buf.len()).map(|p| &win_buf[p..]);
    let cand_b = end_quoted.filter(|&p| p < win_buf.len()).map(|p| &win_buf[p..]);
    match (cand_a, cand_b) {
        (Some(a), Some(b)) if a.len() != b.len() => {
            let (ga, ba, ca) = score_slice(a);
            if ga > 0 && ba == 0 && ca {
                return Some(a);
            }
            let (gb, bb, cb) = score_slice(b);
            if (gb > 0 && bb == 0 && !(ga > 0 && ba == 0))
                || (gb > ga && bb <= ba)
                || (gb > 0 && bb < ba)
                || (gb == ga && bb == ba && cb && !ca)
            {
                Some(b)
            } else {
                Some(a)
            }
        }
        (Some(a), _) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

struct CountingReader<'a, R> {
    inner: R,
    bytes: &'a mut u64,
}

impl<R: Read> Read for CountingReader<'_, R> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(dst)?;
        *self.bytes += n as u64;
        Ok(n)
    }
}

pub fn xray_compressed_tabular_or_jsonl(
    path: &Path,
    is_gzip: bool,
    full_scan: bool,
) -> io::Result<DatasetXray> {
    let (file, stamp) = open_regular_ro(path)?;
    let mut comp_consumed = 0u64;
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("dataset").to_string();
    let label = path.display().to_string();

    let mut xray = if is_gzip {
        let dec = MultiGzDecoder::new(CountingReader { inner: file, bytes: &mut comp_consumed });
        xray_compressed_stream(&label, &stem, stamp.size, dec, full_scan)?
    } else {
        // Use a small 8 KiB compressed read buffer so `comp_consumed` closely tracks decompressed progress!
        let dec = MultiZstdReader::new(io::BufReader::with_capacity(
            8 * 1024,
            CountingReader { inner: file, bytes: &mut comp_consumed },
        ));
        xray_compressed_stream(&label, &stem, stamp.size, dec, full_scan)?
    };

    if !full_scan
        && stamp.size > 0
        && comp_consumed > 0
        && comp_consumed < stamp.size
        && let Some(tbl) = xray.tables.first_mut()
        && !tbl.row_count_exact
        && let Some(sampled) = tbl.row_count
    {
        let scaled =
            ((sampled as f64) * (stamp.size as f64) / (comp_consumed as f64)).round() as u64;
        tbl.row_count = Some(scaled.max(sampled));
    }
    Ok(xray)
}

pub fn xray_compressed_stream<R: Read>(
    label: &str,
    stem: &str,
    file_bytes: u64,
    mut rdr: R,
    full_scan: bool,
) -> io::Result<DatasetXray> {
    const COMPRESSED_SAMPLE_CAP: u64 = 16 * 1024 * 1024;
    let mut head_peek = [0u8; 4096];
    let (n_peek, peek_truncated) = read_up_to(&mut rdr, &mut head_peek);
    let is_jsonl = detect_jsonl_prefix(&head_peek[..n_peek]);
    let delim =
        if is_jsonl { b'\n' } else { sniff_csv_delimiter(&head_peek[..n_peek]).unwrap_or(b',') };
    let sample_cap = (!full_scan).then_some(COMPRESSED_SAMPLE_CAP);

    let mut xr = if peek_truncated {
        let mut only_head = io::Cursor::new(&head_peek[..n_peek]);
        if is_jsonl {
            crate::jsonl::xray_jsonl_reader_with_cap(
                label.to_string(),
                file_bytes,
                &mut only_head,
                false,
                Some(0),
            )?
        } else {
            xray_csv_streaming_with_cap(
                label.to_string(),
                stem.to_string(),
                file_bytes,
                &mut only_head,
                Some(delim),
                false,
                Some(0),
            )?
        }
    } else {
        let cap_plus_one = sample_cap.map_or(u64::MAX, |c| c.saturating_add(1));
        let mut chained =
            io::Cursor::new(head_peek[..n_peek].to_vec()).chain(rdr).take(cap_plus_one);
        if is_jsonl {
            crate::jsonl::xray_jsonl_reader_with_cap(
                label.to_string(),
                file_bytes,
                &mut chained,
                full_scan,
                sample_cap,
            )?
        } else {
            xray_csv_streaming_with_cap(
                label.to_string(),
                stem.to_string(),
                file_bytes,
                &mut chained,
                Some(delim),
                full_scan,
                sample_cap,
            )?
        }
    };

    if peek_truncated {
        if !xr.hazards.iter().any(|h| h.code == "TRUNCATED_TRAILER") {
            xr.hazards.push(DataHazard::err(
                "TRUNCATED_TRAILER",
                format!("decompressed_byte:{n_peek}"),
                "truncated or corrupt compressed stream trailer",
            ));
        }
        if let Some(tbl) = xr.tables.first_mut() {
            tbl.row_count_exact = false;
        }
    }
    Ok(xr)
}

fn detect_jsonl_prefix(buf: &[u8]) -> bool {
    let trimmed = buf.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(buf);
    let non_ws = trimmed.iter().position(|b| !b.is_ascii_whitespace()).unwrap_or(trimmed.len());
    trimmed.get(non_ws) == Some(&b'{')
}

fn read_up_to<R: Read>(r: &mut R, buf: &mut [u8]) -> (usize, bool) {
    let mut tot = 0usize;
    while tot < buf.len() {
        match r.read(&mut buf[tot..]) {
            Ok(0) => return (tot, false),
            Ok(n) => tot += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return (tot, true),
        }
    }
    (tot, false)
}

pub fn xray_csv_streaming<R: Read>(
    source_label: String,
    table_name: String,
    file_bytes: u64,
    reader: &mut R,
    delim_opt: Option<u8>,
    exact_complete: bool,
) -> io::Result<DatasetXray> {
    xray_csv_streaming_with_cap(
        source_label,
        table_name,
        file_bytes,
        reader,
        delim_opt,
        exact_complete,
        None,
    )
}

pub fn xray_csv_streaming_with_cap<R: Read>(
    source_label: String,
    table_name: String,
    file_bytes: u64,
    reader: &mut R,
    delim_opt: Option<u8>,
    exact_complete: bool,
    sample_cap: Option<u64>,
) -> io::Result<DatasetXray> {
    let mut buf = vec![0u8; WINDOW_BYTES];
    let mut carry: Vec<u8> = Vec::with_capacity(64 * 1024);
    let mut hazards = Vec::new();
    let mut hz_bytes = ByteHazards::default();
    let mut total_read = 0u64;
    let mut first_chunk = true;
    let mut delim = delim_opt.unwrap_or(b',');
    let mut profiles: Vec<ColProfile> = Vec::new();
    let mut expected_ncols = 0usize;
    let mut sample_rows: Vec<Vec<String>> = Vec::with_capacity(3);
    let mut data_rows = 0u64;
    let mut phys_line = 0u64;
    let mut last_unclosed = false;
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
                    "truncated or corrupt compressed stream",
                ));
                break;
            }
        };
        let mut slice = &buf[..n];
        if first_chunk {
            first_chunk = false;
            if slice.starts_with(&[0xef, 0xbb, 0xbf]) {
                hazards.push(DataHazard::warn(
                    "BOM_PREFIX",
                    "offset:0",
                    "UTF-8 BOM (`EF BB BF`) prefix on header row",
                ));
                slice = &slice[3..];
                total_read += 3;
            }
            if delim_opt.is_none() {
                delim = sniff_csv_delimiter(slice).unwrap_or(b',');
            }
        }
        let (hz_chunk, (next_rem, next_rem_len)) = scan_byte_hazards_with_seam(
            slice,
            total_read,
            &utf8_rem[..utf8_rem_len],
            true,
            prev_cr,
        );
        utf8_rem = next_rem;
        utf8_rem_len = next_rem_len;
        prev_cr = slice.last() == Some(&b'\r');
        hz_bytes.merge(&hz_chunk);
        total_read += slice.len() as u64;

        let mut handle_csv_row = |row: &[u8], delims: &[usize], total_delims: usize| {
            phys_line += 1;
            if profiles.is_empty() {
                expected_ncols = total_delims + 1;
                profiles =
                    build_headers_from_row(row, delims, total_delims, exact_complete, &mut hazards);
                return;
            }
            if row.is_empty() && total_delims == 0 {
                return;
            }
            data_rows += 1;
            observe_csv_row(
                row,
                delims,
                total_delims,
                expected_ncols,
                phys_line,
                &mut profiles,
                &mut sample_rows,
                exact_complete,
                &mut hazards,
            );
        };

        // Zero-`memcpy` fast path when `carry` is empty or finishes on an unquoted newline!
        if carry.is_empty() {
            let (consumed, in_q) = scan_csv_records_ex(slice, delim, false, &mut handle_csv_row);
            last_unclosed = in_q;
            if consumed < slice.len() {
                carry.extend_from_slice(&slice[consumed..]);
            }
        } else if !last_unclosed
            && memchr::memchr(b'"', &carry).is_none()
            && let Some(nl) = memchr::memchr(b'\n', slice)
            && memchr::memchr(b'"', &slice[..=nl]).is_none()
        {
            carry.extend_from_slice(&slice[..=nl]);
            let _ = scan_csv_records_ex(&carry, delim, false, &mut handle_csv_row);
            carry.clear();
            let rest = &slice[nl + 1..];
            let (consumed, in_q) = scan_csv_records_ex(rest, delim, false, &mut handle_csv_row);
            last_unclosed = in_q;
            if consumed < rest.len() {
                carry.extend_from_slice(&rest[consumed..]);
            }
        } else {
            carry.extend_from_slice(slice);
            let (consumed, in_q) = scan_csv_records_ex(&carry, delim, false, &mut handle_csv_row);
            last_unclosed = in_q;
            if consumed > 0 {
                carry.drain(..consumed);
            } else if carry.len() > 2 * 1024 * 1024 {
                hazards.push(DataHazard::err(
                    "UNCLOSED_QUOTE",
                    format!("line:{}", phys_line + 1),
                    "CSV record exceeds 2 MiB without closing quote / newline",
                ));
                carry.clear();
                if in_q {
                    carry.push(b'"');
                }
            }
        }
    }

    let reached_true_eof = !saw_io_err
        && match sample_cap {
            Some(cap) => total_read <= cap,
            None => exact_complete,
        };
    if reached_true_eof && utf8_rem_len > 0 {
        if hz_bytes.first_invalid_utf8_off.is_none() {
            hz_bytes.first_invalid_utf8_off = Some(total_read.saturating_sub(utf8_rem_len as u64));
        }
        hz_bytes.invalid_utf8_count += 1;
    }

    // Only parse an un-terminated trailing `carry` when true EOF was reached (`reached_true_eof == true`)!
    if reached_true_eof && !carry.is_empty() {
        let tail_row = carry.strip_suffix(b"\r").unwrap_or(&carry);
        if !tail_row.is_empty() {
            let mut delims = Vec::new();
            let mut total_delims = 0usize;
            let mut in_q = false;
            for (i, &b) in tail_row.iter().enumerate() {
                if b == b'"' {
                    in_q = !in_q;
                } else if !in_q && b == delim {
                    total_delims += 1;
                    if delims.len() < MAX_CSV_COLS {
                        delims.push(i);
                    }
                }
            }
            if in_q || last_unclosed {
                hazards.push(DataHazard::err(
                    "UNCLOSED_QUOTE",
                    "eof",
                    "unclosed CSV double-quote at end of stream",
                ));
            }
            phys_line += 1;
            if profiles.is_empty() {
                profiles = build_headers_from_row(
                    tail_row,
                    &delims,
                    total_delims,
                    exact_complete,
                    &mut hazards,
                );
            } else {
                data_rows += 1;
                observe_csv_row(
                    tail_row,
                    &delims,
                    total_delims,
                    expected_ncols,
                    phys_line,
                    &mut profiles,
                    &mut sample_rows,
                    exact_complete,
                    &mut hazards,
                );
            }
        }
    }

    record_byte_hazards(&hz_bytes, &mut hazards);
    finalize_csv_xray(
        source_label,
        table_name,
        format_name_for_delim(delim),
        if file_bytes > 0 { file_bytes } else { total_read },
        Some(data_rows),
        reached_true_eof,
        data_rows,
        if reached_true_eof { "full_scan" } else { "window_stream" },
        exact_complete && reached_true_eof,
        profiles,
        sample_rows,
        hazards,
    )
}

fn build_headers_from_row(
    row: &[u8],
    delims: &[usize],
    total_delims: usize,
    track_hll: bool,
    hazards: &mut Vec<DataHazard>,
) -> Vec<ColProfile> {
    let ncols = total_delims + 1;
    if ncols > MAX_CSV_COLS {
        hazards.push(DataHazard::warn(
            "WIDE_SCHEMA",
            "header",
            format!(
                "CSV header declares {ncols} columns — profiling first {MAX_CSV_COLS} columns to bound RAM < 12 MiB"
            ),
        ));
    }
    let keep = ncols.min(MAX_CSV_COLS);
    let mut out = Vec::with_capacity(keep);
    let mut start = 0usize;
    for (idx, &dpos) in delims.iter().chain(core::iter::once(&row.len())).take(keep).enumerate() {
        let raw = &row[start..dpos];
        let name = unquote_csv_cell(raw).trim().to_string();
        out.push(ColProfile {
            name: if name.is_empty() { format!("col_{}", idx + 1) } else { name },
            hll: (track_hll && idx < MAX_HLL_COLS).then(|| Box::new(Hll10::default())),
            ..Default::default()
        });
        start = dpos + 1;
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn observe_csv_row(
    row: &[u8],
    delims: &[usize],
    total_delims: usize,
    expected_ncols: usize,
    line_no: u64,
    profiles: &mut [ColProfile],
    sample_rows: &mut Vec<Vec<String>>,
    track_hll: bool,
    hazards: &mut Vec<DataHazard>,
) {
    let ncols = total_delims + 1;
    if expected_ncols > 0
        && ncols != expected_ncols
        && hazards.iter().filter(|h| h.code == "RAGGED_COLUMNS").count() < 3
    {
        let loc = if line_no > 0 { format!("line:{line_no}") } else { "sampled_window".into() };
        hazards.push(DataHazard::err(
            "RAGGED_COLUMNS",
            loc,
            format!("row has {ncols} columns vs {expected_ncols} header columns"),
        ));
    }

    let collect_sample = sample_rows.len() < 3 && ncols == expected_ncols;
    let mut srow = if collect_sample { Vec::with_capacity(profiles.len()) } else { Vec::new() };

    let mut start = 0usize;
    for (idx, &dpos) in
        delims.iter().chain(core::iter::once(&row.len())).take(profiles.len()).enumerate()
    {
        let cell_raw = &row[start..dpos];
        if let Some(prof) = profiles.get_mut(idx) {
            prof.observe(cell_raw, track_hll);
            if collect_sample {
                srow.push(clamp_cell_str(&unquote_csv_cell(cell_raw), 40));
            }
        }
        start = dpos + 1;
    }
    if collect_sample {
        sample_rows.push(srow);
    }
}

pub fn record_byte_hazards(hz: &ByteHazards, hazards: &mut Vec<DataHazard>) {
    if hz.nul_count > 0 {
        hazards.push(DataHazard::err(
            "EMBEDDED_NUL",
            format!("byte_offset:{}", hz.first_nul_off.unwrap_or(0)),
            format!(
                "{} embedded NUL byte(s) (`0x00`) — breaks C/SQLite/Postgres COPY imports",
                hz.nul_count
            ),
        ));
    }
    if hz.invalid_utf8_count > 0 {
        hazards.push(DataHazard::err(
            "INVALID_UTF8",
            format!("byte_offset:{}", hz.first_invalid_utf8_off.unwrap_or(0)),
            format!("{} invalid UTF-8 byte sequence(s) detected", hz.invalid_utf8_count),
        ));
    }
    if hz.has_mixed_crlf() {
        hazards.push(DataHazard::warn(
            "MIXED_CRLF",
            "line_endings",
            format!(
                "mixed CRLF ({}) and LF ({}) line endings",
                hz.crlf_count,
                hz.lf_count.saturating_sub(hz.crlf_count)
            ),
        ));
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_csv_xray(
    source_label: String,
    table_name: String,
    fmt: &str,
    file_bytes: u64,
    row_count: Option<u64>,
    row_exact: bool,
    sampled_rows: u64,
    scan_mode: &str,
    has_hll: bool,
    profiles: Vec<ColProfile>,
    sample_rows: Vec<Vec<String>>,
    mut hazards: Vec<DataHazard>,
) -> io::Result<DatasetXray> {
    let mut columns = Vec::with_capacity(profiles.len());
    for p in profiles {
        let dtype = p.inferred_type();
        if (dtype == "int64" || dtype == "float64") && p.sentinel_nulls > 0 {
            hazards.push(DataHazard::warn(
                "TYPE_DRIFT_SENTINEL",
                format!("column:{}", p.name),
                format!(
                    "{} string null sentinel(s) (e.g. `{}`) inside numeric `{dtype}` column",
                    p.sentinel_nulls,
                    p.sentinel_example.as_deref().unwrap_or("N/A")
                ),
            ));
        } else if dtype == "utf8"
            && p.float_ok > 0
            && p.string_other > 0
            && p.float_ok * 5 >= p.non_null * 4
        {
            hazards.push(DataHazard::warn(
                "TYPE_DRIFT_SENTINEL",
                format!("column:{}", p.name),
                format!(
                    "mostly numeric column ({}/{}) polluted by {} non-numeric string value(s)",
                    p.float_ok, p.non_null, p.string_other
                ),
            ));
        }
        if p.max_cell_bytes >= 4096 {
            hazards.push(DataHazard::warn(
                "WIDE_CELL_TRAP",
                format!("column:{}", p.name),
                format!(
                    "cell width up to {} bytes — exclude or truncate `{}` in broad queries",
                    p.max_cell_bytes, p.name
                ),
            ));
        }

        let nulls = p.null_empty + p.sentinel_nulls;
        let null_pct = (sampled_rows > 0).then_some((nulls as f64 * 100.0) / (sampled_rows as f64));
        let (min_val, max_val) = if dtype == "int64" {
            (p.min_int.map(|v| v.to_string()), p.max_int.map(|v| v.to_string()))
        } else if dtype == "float64" {
            (p.min_num.map(|v| format!("{v:.4}")), p.max_num.map(|v| format!("{v:.4}")))
        } else {
            (p.min_str.map(|s| clamp_cell_str(&s, 36)), p.max_str.map(|s| clamp_cell_str(&s, 36)))
        };

        columns.push(ColumnXray {
            name: p.name,
            data_type: dtype.to_string(),
            physical_type: None,
            nullable: nulls > 0,
            is_primary_key: false,
            codec: None,
            null_count: row_exact.then_some(nulls),
            null_pct,
            approx_distinct: if has_hll { p.hll.as_ref().map(|h| h.estimate()) } else { None },
            min_val,
            max_val,
            compressed_bytes: None,
            uncompressed_bytes: None,
        });
    }

    Ok(DatasetXray {
        source_label,
        format: fmt.to_string(),
        file_bytes,
        uncompressed_bytes: None,
        shard_count: 1,
        created_by: None,
        partition_keys: Vec::new(),
        cache_status: "miss".to_string(),
        scan_mode: scan_mode.to_string(),
        tables: vec![TableXray {
            name: table_name,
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
