//! Millisecond CSV / TSV / PSV X-ray (`head`/`mid`/`tail` `256 KiB` SIMD/PCLMULQDQ windows)
//! plus `--full` streaming/parallel exact mode and `.gz` / `.zst` support.

use std::{
    io::{self, Read},
    path::Path,
};

use flate2::read::MultiGzDecoder;

use crate::{
    auth::rapid_hash64,
    hazards::{DataHazard, sniff_csv_delimiter},
    simd::{
        ByteHazards, count_quotes_simd, scan_byte_hazards, scan_byte_hazards_with_seam,
        scan_csv_records_ex, scan_csv_records_reuse,
    },
    sketch::{ColumnXray, DatasetXray, Hll10, TableXray},
    sys::{clamp_cell_str, open_regular_ro, pread_full},
};

const WINDOW_BYTES: usize = 256 * 1024;
const FULL_BUF_BYTES: usize = 512 * 1024;
const PARALLEL_CSV_MIN_BYTES: u64 = 2 * 1024 * 1024;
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

#[derive(Clone)]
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
    has_str_minmax: bool,
    min_str_len: u8,
    min_str_buf: [u8; 64],
    max_str_len: u8,
    max_str_buf: [u8; 64],
    max_cell_bytes: usize,
    hll: Option<Box<Hll10>>,
}

impl Default for ColProfile {
    fn default() -> Self {
        Self {
            name: String::new(),
            non_null: 0,
            null_empty: 0,
            sentinel_nulls: 0,
            sentinel_example: None,
            int_ok: 0,
            float_ok: 0,
            bool_ok: 0,
            iso_date_ok: 0,
            string_other: 0,
            min_int: None,
            max_int: None,
            min_num: None,
            max_num: None,
            has_str_minmax: false,
            min_str_len: 0,
            min_str_buf: [0u8; 64],
            max_str_len: 0,
            max_str_buf: [0u8; 64],
            max_cell_bytes: 0,
            hll: None,
        }
    }
}

impl ColProfile {
    #[inline]
    fn observe(&mut self, raw_cell: &[u8], track_hll: bool) {
        let b: &[u8] =
            if raw_cell.len() >= 2 && raw_cell[0] == b'"' && raw_cell[raw_cell.len() - 1] == b'"' {
                let inner = &raw_cell[1..raw_cell.len() - 1];
                if memchr::memchr(b'"', inner).is_some() {
                    self.observe_escaped_quoted(inner, track_hll);
                    return;
                }
                inner
            } else {
                raw_cell
            };
        self.observe_unescaped_bytes(b, track_hll);
    }

    #[cold]
    fn observe_escaped_quoted(&mut self, inner: &[u8], track_hll: bool) {
        let mut unescaped_buf = Vec::with_capacity(inner.len());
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
        self.observe_unescaped_bytes(&unescaped_buf, track_hll);
    }

    #[inline(always)]
    fn observe_unescaped_bytes(&mut self, b: &[u8], track_hll: bool) {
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
            hll.insert_hash(rapid_hash64(tb));
        }

        let b0 = tb[0];
        if matches!(b0, b'0'..=b'9' | b'+' | b'-' | b'.') {
            // Fast-reject ISO-8601 dates/timestamps (`2026-12-29...`) before numeric parsing!
            if b0.is_ascii_digit()
                && tb.len() >= 10
                && tb[4] == b'-'
                && tb[7] == b'-'
                && looks_like_iso_date_or_ts(tb)
            {
                self.iso_date_ok += 1;
                self.record_str_minmax(tb);
                return;
            }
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
            if let Some(fv) = fast_parse_f64_bytes(tb) {
                self.float_ok += 1;
                self.min_num = Some(self.min_num.map_or(fv, |c| c.min(fv)));
                self.max_num = Some(self.max_num.map_or(fv, |c| c.max(fv)));
                return;
            }
            self.string_other += 1;
            self.record_str_minmax(tb);
            return;
        }

        if matches!(tb, b"true" | b"false" | b"TRUE" | b"FALSE" | b"True" | b"False") {
            self.bool_ok += 1;
            return;
        }
        self.string_other += 1;
        self.record_str_minmax(tb);
    }

    #[inline(always)]
    fn record_str_minmax(&mut self, tb: &[u8]) {
        if tb.len() <= 64 {
            if !self.has_str_minmax {
                self.min_str_buf[..tb.len()].copy_from_slice(tb);
                self.min_str_len = tb.len() as u8;
                self.max_str_buf[..tb.len()].copy_from_slice(tb);
                self.max_str_len = tb.len() as u8;
                self.has_str_minmax = true;
            } else {
                if tb < &self.min_str_buf[..self.min_str_len as usize] {
                    self.min_str_buf[..tb.len()].copy_from_slice(tb);
                    self.min_str_len = tb.len() as u8;
                }
                if tb > &self.max_str_buf[..self.max_str_len as usize] {
                    self.max_str_buf[..tb.len()].copy_from_slice(tb);
                    self.max_str_len = tb.len() as u8;
                }
            }
        }
    }

    fn merge(&mut self, other: Self) {
        self.non_null += other.non_null;
        self.null_empty += other.null_empty;
        self.sentinel_nulls += other.sentinel_nulls;
        if self.sentinel_example.is_none() {
            self.sentinel_example = other.sentinel_example;
        }
        self.int_ok += other.int_ok;
        self.float_ok += other.float_ok;
        self.bool_ok += other.bool_ok;
        self.iso_date_ok += other.iso_date_ok;
        self.string_other += other.string_other;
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
        if other.has_str_minmax {
            self.record_str_minmax(&other.min_str_buf[..other.min_str_len as usize]);
            self.record_str_minmax(&other.max_str_buf[..other.max_str_len as usize]);
        }
        if other.max_cell_bytes > self.max_cell_bytes {
            self.max_cell_bytes = other.max_cell_bytes;
        }
        if let (Some(dst_h), Some(src_h)) = (&mut self.hll, &other.hll) {
            dst_h.merge(src_h);
        }
    }

    fn min_max_strings(&self) -> (Option<String>, Option<String>) {
        if !self.has_str_minmax {
            return (None, None);
        }
        let smin =
            String::from_utf8_lossy(&self.min_str_buf[..self.min_str_len as usize]).into_owned();
        let smax =
            String::from_utf8_lossy(&self.max_str_buf[..self.max_str_len as usize]).into_owned();
        (Some(smin), Some(smax))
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
pub(crate) fn fast_parse_f64_bytes(tb: &[u8]) -> Option<f64> {
    if let Some(v) = fast_parse_simple_f64(tb) {
        return Some(v);
    }
    // Only invoke slow `dec2flt` if EVERY byte is a valid ASCII float character (`0-9 . + - e E`)!
    // Never waste `dec2flt` cycles on UUIDs (`42a8f9...`), dates (`2026/12/29`), or versions (`1.2.3`)!
    if tb.is_empty() {
        return None;
    }
    let mut dots = 0u8;
    let mut exps = 0u8;
    for &c in tb {
        if c.is_ascii_digit() || matches!(c, b'+' | b'-') {
            continue;
        } else if c == b'.' {
            dots += 1;
            if dots > 1 || exps > 0 {
                return None;
            }
        } else if matches!(c, b'e' | b'E') {
            exps += 1;
            if exps > 1 {
                return None;
            }
        } else {
            return None;
        }
    }
    // SAFETY: every byte of `tb` was just verified to be ASCII (`0-9 . + - e E`)!
    let s = unsafe { core::str::from_utf8_unchecked(tb) };
    s.parse::<f64>().ok().filter(|v| v.is_finite())
}

#[inline]
fn fast_parse_simple_f64(b: &[u8]) -> Option<f64> {
    const POW10_POS: [f64; 13] =
        [1.0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12];
    let (neg, body) = match b.first()? {
        b'-' => (true, &b[1..]),
        b'+' => (false, &b[1..]),
        _ => (false, b),
    };
    if body.len() < 2 || body.len() > 16 {
        return None;
    }
    let mut mant = 0u64;
    let mut total_digits = 0usize;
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
            total_digits += 1;
            if let Some(ref mut fd) = frac_digits {
                *fd += 1;
            }
        }
    }
    let fd = frac_digits?;
    if total_digits == 0 || total_digits > 15 || fd >= POW10_POS.len() {
        return None;
    }
    let v = (mant as f64) / POW10_POS[fd];
    Some(if neg { -v } else { v })
}

#[inline]
pub(crate) fn fast_parse_i64(b: &[u8]) -> Option<i64> {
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
    if full_scan
        && stamp.size >= PARALLEL_CSV_MIN_BYTES
        && let Some(xr) = xray_csv_parallel_full(path, &file, stamp.size, delim_hint)?
    {
        return Ok(xr);
    }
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

struct CsvWorkerOut {
    profiles: Vec<ColProfile>,
    sample_rows: Vec<Vec<String>>,
    ragged: Vec<(u64, usize)>,
    raw_records: u64,
    data_rows: u64,
    hz: ByteHazards,
    unclosed_eof: bool,
    overflow_2m: bool,
}

fn find_first_unquoted_record_after_buf(
    file: &std::fs::File,
    start_off: u64,
    file_size: u64,
    mut in_q: bool,
    buf: &mut [u8],
) -> io::Result<u64> {
    let mut pos = start_off;
    while pos < file_size {
        let want = ((file_size - pos).min(buf.len() as u64)) as usize;
        let got = pread_full(file, &mut buf[..want], pos)?;
        if got == 0 {
            return Ok(pos);
        }
        let chunk = &buf[..got];
        if let Some(rel_end) = first_csv_record_end(chunk, in_q) {
            return Ok(pos + rel_end as u64);
        }
        if (count_quotes_simd(chunk) & 1) != 0 {
            in_q = !in_q;
        }
        pos += got as u64;
    }
    Ok(file_size)
}

fn xray_csv_parallel_full(
    path: &Path,
    file: &std::fs::File,
    file_size: u64,
    delim: u8,
) -> io::Result<Option<DatasetXray>> {
    let mut head = vec![0u8; FULL_BUF_BYTES];
    let n_head = pread_full(file, &mut head, 0)?;
    if n_head == 0 {
        return Ok(None);
    }
    head.truncate(n_head);

    let mut hazards = Vec::new();
    let bom_skip = if head.starts_with(&[0xef, 0xbb, 0xbf]) {
        hazards.push(DataHazard::warn(
            "BOM_PREFIX",
            "offset:0",
            "UTF-8 BOM (`EF BB BF`) prefix on header row",
        ));
        3usize
    } else {
        0usize
    };

    let Some(hdr_rel_end) = first_csv_record_end(&head[bom_skip..], false) else {
        return Ok(None);
    };
    let hdr_slice = &head[bom_skip..bom_skip + hdr_rel_end];
    let mut hz_bytes = scan_byte_hazards(hdr_slice, bom_skip as u64, false);

    let mut base_profiles: Vec<ColProfile> = Vec::new();
    let mut expected_ncols = 0usize;
    let _ = scan_csv_records_ex(hdr_slice, delim, false, |row, delims, total_delims| {
        if base_profiles.is_empty() {
            expected_ncols = total_delims + 1;
            base_profiles = build_headers_from_row(row, delims, total_delims, true, &mut hazards);
        }
    });
    if base_profiles.is_empty() {
        return Ok(None);
    }

    let data_off = (bom_skip + hdr_rel_end) as u64;
    drop(head);
    if file_size <= data_off {
        record_byte_hazards(&hz_bytes, &mut hazards);
        return finalize_csv_xray(
            path.display().to_string(),
            path.file_stem().and_then(|s| s.to_str()).unwrap_or("csv").to_string(),
            format_name_for_delim(delim),
            file_size,
            Some(0),
            true,
            0,
            "full_scan",
            true,
            base_profiles,
            Vec::new(),
            hazards,
        )
        .map(Some);
    }

    let data_bytes = file_size - data_off;
    let prof_vec_bytes: usize = base_profiles
        .iter()
        .map(|p| core::mem::size_of::<ColProfile>() + 1024 + p.name.capacity())
        .sum();
    let max_by_prof = ((1536 * 1024) / prof_vec_bytes.max(1)).min(6);
    if max_by_prof < 2 {
        return Ok(None);
    }
    let max_stripes = (data_bytes / (WINDOW_BYTES as u64)).max(1) as usize;
    let n_workers = crate::sys::effective_worker_threads(max_by_prof, max_stripes.min(max_by_prof));
    if n_workers <= 1 {
        return Ok(None);
    }

    let mut raw_s = Vec::with_capacity(n_workers + 1);
    for w in 0..n_workers {
        raw_s.push(data_off + ((data_bytes as u128 * w as u128) / (n_workers as u128)) as u64);
    }
    raw_s.push(file_size);

    // Single 8-thread pool with `Barrier` reusing ONE `256 KiB` buffer per worker across Pass 1 & Pass 2 (< 8 MiB Peak RSS!)
    let stripe_quotes: Vec<core::sync::atomic::AtomicU64> =
        (0..n_workers).map(|_| core::sync::atomic::AtomicU64::new(0)).collect();
    let rec_bounds: Vec<core::sync::atomic::AtomicU64> =
        (0..=n_workers).map(|_| core::sync::atomic::AtomicU64::new(0)).collect();
    rec_bounds[0].store(data_off, core::sync::atomic::Ordering::Relaxed);
    rec_bounds[n_workers].store(file_size, core::sync::atomic::Ordering::Relaxed);
    let pass1_failed = core::sync::atomic::AtomicBool::new(false);
    let barrier = std::sync::Barrier::new(n_workers);
    let start_gate = (std::sync::Mutex::new((false, false)), std::sync::Condvar::new());

    let mut worker_outs: Vec<CsvWorkerOut> = Vec::with_capacity(n_workers);
    let mut scan_err: Option<io::Error> = None;
    let mut scan_spawn_failed = false;
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(n_workers);
        for w in 0..n_workers {
            let mut profs = base_profiles.clone();
            let raw_s_ref = &raw_s;
            let sq_ref = &stripe_quotes;
            let rb_ref = &rec_bounds;
            let p1_fail_ref = &pass1_failed;
            let bar_ref = &barrier;
            let gate_ref = &start_gate;
            match std::thread::Builder::new().stack_size(512 * 1024).spawn_scoped(
                scope,
                move || -> io::Result<CsvWorkerOut> {
                    {
                        let mut st = gate_ref.0.lock().unwrap();
                        while !st.0 && !st.1 {
                            st = gate_ref.1.wait(st).unwrap();
                        }
                        if st.1 {
                            return Ok(CsvWorkerOut {
                                profiles: profs,
                                sample_rows: Vec::new(),
                                ragged: Vec::new(),
                                raw_records: 0,
                                data_rows: 0,
                                hz: ByteHazards::default(),
                                unclosed_eof: false,
                                overflow_2m: false,
                            });
                        }
                    }
                    let mut buf = vec![0u8; 128 * 1024];

                    // Pass 1: SIMD quote popcount on stripes `0 .. n_workers - 1`
                    let mut p1_err: Option<io::Error> = None;
                    if w + 1 < n_workers {
                        let s0 = raw_s_ref[w];
                        let s1 = raw_s_ref[w + 1];
                        let mut pos = s0;
                        let mut q = 0u64;
                        while pos < s1 {
                            let want = ((s1 - pos).min(buf.len() as u64)) as usize;
                            match pread_full(file, &mut buf[..want], pos) {
                                Ok(0) => break,
                                Ok(got) => {
                                    q += count_quotes_simd(&buf[..got]);
                                    pos += got as u64;
                                }
                                Err(e) => {
                                    p1_fail_ref.store(true, core::sync::atomic::Ordering::Release);
                                    p1_err = Some(e);
                                    break;
                                }
                            }
                        }
                        sq_ref[w].store(q, core::sync::atomic::Ordering::Release);
                    }
                    bar_ref.wait();

                    if w == 0 && !p1_fail_ref.load(core::sync::atomic::Ordering::Acquire) {
                        let mut cum_q = 0u64;
                        let mut prev_b = data_off;
                        for k in 1..n_workers {
                            cum_q += sq_ref[k - 1].load(core::sync::atomic::Ordering::Acquire);
                            let in_q = (cum_q & 1) != 0;
                            match find_first_unquoted_record_after_buf(
                                file,
                                raw_s_ref[k],
                                file_size,
                                in_q,
                                &mut buf[..64 * 1024],
                            ) {
                                Ok(bound) => {
                                    prev_b = bound.max(prev_b);
                                    rb_ref[k].store(prev_b, core::sync::atomic::Ordering::Release);
                                }
                                Err(e) => {
                                    p1_fail_ref.store(true, core::sync::atomic::Ordering::Release);
                                    p1_err = Some(e);
                                    break;
                                }
                            }
                        }
                    }
                    bar_ref.wait();

                    if let Some(e) = p1_err {
                        return Err(e);
                    }
                    if p1_fail_ref.load(core::sync::atomic::Ordering::Acquire) {
                        return Ok(CsvWorkerOut {
                            profiles: profs,
                            sample_rows: Vec::new(),
                            ragged: Vec::new(),
                            raw_records: 0,
                            data_rows: 0,
                            hz: ByteHazards::default(),
                            unclosed_eof: false,
                            overflow_2m: false,
                        });
                    }

                    let b0 = rb_ref[w].load(core::sync::atomic::Ordering::Acquire);
                    let b1 = rb_ref[w + 1].load(core::sync::atomic::Ordering::Acquire);
                    let is_last = b1 == file_size;
                    let mut out = CsvWorkerOut {
                        profiles: Vec::new(),
                        sample_rows: Vec::new(),
                        ragged: Vec::new(),
                        raw_records: 0,
                        data_rows: 0,
                        hz: ByteHazards::default(),
                        unclosed_eof: false,
                        overflow_2m: false,
                    };
                    if b0 >= b1 {
                        out.profiles = profs;
                        return Ok(out);
                    }
                    let mut carry: Vec<u8> = Vec::new();
                    let mut delims: Vec<usize> = Vec::with_capacity(64);
                    let mut pos = b0;
                    let mut utf8_rem = [0u8; 3];
                    let mut utf8_rem_len = 0usize;
                    let mut prev_cr = false;
                    let mut last_unclosed = false;
                    let mut reached_eof_early = false;

                    while pos < b1 {
                        let want = ((b1 - pos).min(buf.len() as u64)) as usize;
                        let got = pread_full(file, &mut buf[..want], pos)?;
                        if got == 0 {
                            reached_eof_early = true;
                            break;
                        }
                        let slice = &buf[..got];
                        let (hz_chunk, (next_rem, next_rem_len)) = scan_byte_hazards_with_seam(
                            slice,
                            pos,
                            &utf8_rem[..utf8_rem_len],
                            true,
                            prev_cr,
                        );
                        utf8_rem = next_rem;
                        utf8_rem_len = next_rem_len;
                        prev_cr = slice.last() == Some(&b'\r');
                        out.hz.merge(&hz_chunk);
                        pos += got as u64;

                        let mut on_row = |row: &[u8], d_pos: &[usize], total_delims: usize| {
                            out.raw_records += 1;
                            if row.is_empty() && total_delims == 0 {
                                return;
                            }
                            out.data_rows += 1;
                            let ncols = total_delims + 1;
                            if expected_ncols > 0 && ncols != expected_ncols && out.ragged.len() < 3
                            {
                                out.ragged.push((out.raw_records, ncols));
                            }
                            let collect_sample =
                                out.sample_rows.len() < 3 && ncols == expected_ncols;
                            let mut srow = if collect_sample {
                                Vec::with_capacity(profs.len())
                            } else {
                                Vec::new()
                            };
                            let mut start = 0usize;
                            for (idx, &dpos) in d_pos
                                .iter()
                                .chain(core::iter::once(&row.len()))
                                .take(profs.len())
                                .enumerate()
                            {
                                let cell_raw = &row[start..dpos];
                                profs[idx].observe(cell_raw, true);
                                if collect_sample {
                                    srow.push(clamp_cell_str(&unquote_csv_cell(cell_raw), 40));
                                }
                                start = dpos + 1;
                            }
                            if collect_sample {
                                out.sample_rows.push(srow);
                            }
                        };

                        if carry.is_empty() {
                            let (consumed, in_q) = scan_csv_records_reuse(
                                slice,
                                delim,
                                false,
                                &mut delims,
                                &mut on_row,
                            );
                            last_unclosed = in_q;
                            if consumed < slice.len() {
                                if slice.len() - consumed > 128 * 1024 {
                                    out.overflow_2m = true;
                                    break;
                                }
                                carry.extend_from_slice(&slice[consumed..]);
                            }
                        } else if !last_unclosed
                            && memchr::memchr(b'"', &carry).is_none()
                            && let Some(nl) = memchr::memchr(b'\n', slice)
                            && memchr::memchr(b'"', &slice[..=nl]).is_none()
                        {
                            if carry.len() + nl + 1 > 128 * 1024 {
                                out.overflow_2m = true;
                                break;
                            }
                            carry.extend_from_slice(&slice[..=nl]);
                            let _ = scan_csv_records_reuse(
                                &carry,
                                delim,
                                false,
                                &mut delims,
                                &mut on_row,
                            );
                            carry.clear();
                            let rest = &slice[nl + 1..];
                            let (consumed, in_q) = scan_csv_records_reuse(
                                rest,
                                delim,
                                false,
                                &mut delims,
                                &mut on_row,
                            );
                            last_unclosed = in_q;
                            if consumed < rest.len() {
                                if rest.len() - consumed > 128 * 1024 {
                                    out.overflow_2m = true;
                                    break;
                                }
                                carry.extend_from_slice(&rest[consumed..]);
                            }
                        } else {
                            if carry.len() > 128 * 1024 {
                                out.overflow_2m = true;
                                break;
                            }
                            carry.extend_from_slice(slice);
                            let (consumed, in_q) = scan_csv_records_reuse(
                                &carry,
                                delim,
                                false,
                                &mut delims,
                                &mut on_row,
                            );
                            last_unclosed = in_q;
                            if consumed > 0 {
                                carry.drain(..consumed);
                            }
                            if carry.len() > 128 * 1024 {
                                out.overflow_2m = true;
                                break;
                            }
                        }
                    }

                    if !out.overflow_2m && (is_last || reached_eof_early) {
                        if utf8_rem_len > 0 {
                            if out.hz.first_invalid_utf8_off.is_none() {
                                out.hz.first_invalid_utf8_off =
                                    Some(pos.saturating_sub(utf8_rem_len as u64));
                            }
                            out.hz.invalid_utf8_count += 1;
                        }
                        if !carry.is_empty() {
                            let tail_row = carry.strip_suffix(b"\r").unwrap_or(&carry);
                            if !tail_row.is_empty() {
                                delims.clear();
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
                                    out.unclosed_eof = true;
                                }
                                out.raw_records += 1;
                                out.data_rows += 1;
                                let ncols = total_delims + 1;
                                if expected_ncols > 0
                                    && ncols != expected_ncols
                                    && out.ragged.len() < 3
                                {
                                    out.ragged.push((out.raw_records, ncols));
                                }
                                let collect_sample =
                                    out.sample_rows.len() < 3 && ncols == expected_ncols;
                                let mut srow = if collect_sample {
                                    Vec::with_capacity(profs.len())
                                } else {
                                    Vec::new()
                                };
                                let mut start = 0usize;
                                for (idx, &dpos) in delims
                                    .iter()
                                    .chain(core::iter::once(&tail_row.len()))
                                    .take(profs.len())
                                    .enumerate()
                                {
                                    let cell_raw = &tail_row[start..dpos];
                                    profs[idx].observe(cell_raw, true);
                                    if collect_sample {
                                        srow.push(clamp_cell_str(&unquote_csv_cell(cell_raw), 40));
                                    }
                                    start = dpos + 1;
                                }
                                if collect_sample {
                                    out.sample_rows.push(srow);
                                }
                            }
                        }
                    }

                    out.profiles = profs;
                    Ok(out)
                },
            ) {
                Ok(h) => handles.push(h),
                Err(_) => {
                    scan_spawn_failed = true;
                    break;
                }
            }
        }

        {
            let mut st = start_gate.0.lock().unwrap();
            if scan_spawn_failed {
                st.1 = true;
            } else {
                st.0 = true;
            }
            start_gate.1.notify_all();
        }

        for h in handles {
            match h.join().unwrap_or_else(|_| Err(io::Error::other("worker panic"))) {
                Ok(wo) => worker_outs.push(wo),
                Err(e) if scan_err.is_none() => scan_err = Some(e),
                Err(_) => {}
            }
        }
    });
    if scan_spawn_failed {
        return Ok(None);
    }
    if let Some(e) = scan_err {
        return Err(e);
    }
    if worker_outs.iter().any(|w| w.overflow_2m) {
        return Ok(None);
    }

    let mut merged_profiles = base_profiles;
    let mut sample_rows: Vec<Vec<String>> = Vec::with_capacity(3);
    let mut cum_raw_records = 1u64; // header row = 1
    let mut total_data_rows = 0u64;
    let mut ragged_emitted = 0usize;
    let mut emitted_unclosed = false;

    for wo in worker_outs {
        hz_bytes.merge(&wo.hz);
        for srow in wo.sample_rows {
            if sample_rows.len() < 3 {
                sample_rows.push(srow);
            }
        }
        for (rel_rec, ncols) in wo.ragged {
            if wo.unclosed_eof && rel_rec == wo.raw_records && !emitted_unclosed {
                emitted_unclosed = true;
                hazards.push(DataHazard::err(
                    "UNCLOSED_QUOTE",
                    "eof",
                    "unclosed CSV double-quote at end of stream",
                ));
            }
            if ragged_emitted < 3 {
                ragged_emitted += 1;
                let line_no = cum_raw_records + rel_rec;
                hazards.push(DataHazard::err(
                    "RAGGED_COLUMNS",
                    format!("line:{line_no}"),
                    format!("row has {ncols} columns vs {expected_ncols} header columns"),
                ));
            }
        }
        if wo.unclosed_eof && !emitted_unclosed {
            emitted_unclosed = true;
            hazards.push(DataHazard::err(
                "UNCLOSED_QUOTE",
                "eof",
                "unclosed CSV double-quote at end of stream",
            ));
        }
        cum_raw_records += wo.raw_records;
        total_data_rows += wo.data_rows;
        for (dst, src) in merged_profiles.iter_mut().zip(wo.profiles) {
            dst.merge(src);
        }
    }

    record_byte_hazards(&hz_bytes, &mut hazards);
    finalize_csv_xray(
        path.display().to_string(),
        path.file_stem().and_then(|s| s.to_str()).unwrap_or("csv").to_string(),
        format_name_for_delim(delim),
        file_size,
        Some(total_data_rows),
        true,
        total_data_rows,
        "full_scan",
        true,
        merged_profiles,
        sample_rows,
        hazards,
    )
    .map(Some)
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
            let (smin, smax) = p.min_max_strings();
            (smin.map(|s| clamp_cell_str(&s, 36)), smax.map(|s| clamp_cell_str(&s, 36)))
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
