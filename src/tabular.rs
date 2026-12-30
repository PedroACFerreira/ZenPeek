//! Millisecond CSV / TSV / PSV X-ray (`head`/`mid`/`tail` `256 KiB` SIMD/PCLMULQDQ windows)
//! plus `--full` streaming/parallel exact mode and `.gz` / `.zst` support.

use std::{
    borrow::Cow,
    io::{self, Read, Seek, SeekFrom},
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
    sys::{FileStamp, clamp_cell_str, open_regular_ro, pread_full},
};

pub(crate) const WINDOW_BYTES: usize = 256 * 1024;
const FULL_BUF_BYTES: usize = 512 * 1024;
const WORKER_BUF_BYTES: usize = 256 * 1024;
const PARALLEL_CSV_MIN_BYTES: u64 = 2 * 1024 * 1024;
const MAX_CSV_COLS: usize = 1024;
const MAX_HLL_COLS: usize = 256;

#[inline(always)]
pub(crate) fn fold_opt<T: Copy>(dst: &mut Option<T>, src: Option<T>, f: fn(T, T) -> T) {
    if let Some(v) = src {
        *dst = Some(dst.map_or(v, |c| f(c, v)));
    }
}

pub struct PrefixedReader<R> {
    prefix: [u8; 8],
    pos: usize,
    len: usize,
    inner: R,
}

impl<R: Read> Read for PrefixedReader<R> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.len {
            let n = (self.len - self.pos).min(dst.len());
            dst[..n].copy_from_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            if self.pos == self.len {
                (self.pos, self.len) = (0, 0);
            }
            return Ok(n);
        }
        self.inner.read(dst)
    }
}

/// Multi-frame Zstd stream decoder supporting concatenated `.zst` frames and skippable frames.
pub struct MultiZstdReader<R: Read> {
    inner: Option<PrefixedReader<R>>,
    dec: Option<
        ruzstd::decoding::StreamingDecoder<PrefixedReader<R>, ruzstd::decoding::FrameDecoder>,
    >,
}

impl<R: Read> MultiZstdReader<R> {
    pub fn new(inner: R) -> Self {
        Self { inner: Some(PrefixedReader { prefix: [0; 8], pos: 0, len: 0, inner }), dec: None }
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
                self.inner = Some(self.dec.take().expect("dec").into_inner());
            }
            let Some(mut r) = self.inner.take() else { return Ok(0) };
            loop {
                let (mut hdr, mut got) = ([0u8; 8], 0usize);
                while got < 8 {
                    let n = r.read(&mut hdr[got..])?;
                    if n == 0 {
                        break;
                    }
                    got += n;
                }
                if got == 0 {
                    self.inner = Some(r);
                    return Ok(0);
                }
                if got == 8
                    && (u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) & 0xFFFF_FFF0)
                        == 0x184D_2A50
                {
                    let skip = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as u64;
                    if io::copy(&mut (&mut r).take(skip), &mut io::sink())? < skip {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated zstd skippable frame",
                        ));
                    }
                    continue;
                }
                r.prefix[..got].copy_from_slice(&hdr[..got]);
                (r.pos, r.len) = (0, got);
                break;
            }
            self.dec = Some(
                ruzstd::decoding::StreamingDecoder::new(r)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?,
            );
        }
    }
}

#[inline(always)]
fn pack_prefix8(b: &[u8]) -> u64 {
    if b.len() >= 8 {
        u64::from_be_bytes(b[..8].try_into().unwrap())
    } else {
        let mut buf = [0u8; 8];
        buf[..b.len()].copy_from_slice(b);
        u64::from_be_bytes(buf)
    }
}

#[derive(Clone)]
struct FixedStr64 {
    len: u8,
    buf: [u8; 64],
}

impl Default for FixedStr64 {
    fn default() -> Self {
        Self { len: 0, buf: [0; 64] }
    }
}

impl FixedStr64 {
    #[inline(always)]
    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len as usize]
    }
    #[inline(always)]
    fn set(&mut self, s: &[u8]) {
        self.buf[..s.len()].copy_from_slice(s);
        self.len = s.len() as u8;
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
    has_str_minmax: bool,
    min_p8: u64,
    max_p8: u64,
    min_str: FixedStr64,
    max_str: FixedStr64,
    max_cell_bytes: usize,
    hll: Option<Box<Hll10>>,
}

impl ColProfile {
    #[inline(always)]
    fn observe(&mut self, raw_cell: &[u8], row_has_quotes: bool, track_hll: bool) {
        if row_has_quotes
            && raw_cell.len() >= 2
            && raw_cell[0] == b'"'
            && raw_cell[raw_cell.len() - 1] == b'"'
        {
            let inner = &raw_cell[1..raw_cell.len() - 1];
            if memchr::memchr(b'"', inner).is_some() {
                return self.observe_escaped_quoted(inner, track_hll);
            }
            self.observe_unescaped_bytes(inner, track_hll);
        } else {
            self.observe_unescaped_bytes(raw_cell, track_hll);
        }
    }

    #[cold]
    fn observe_escaped_quoted(&mut self, inner: &[u8], track_hll: bool) {
        let (mut unescaped, mut k) = (Vec::with_capacity(inner.len()), 0usize);
        while k < inner.len() {
            unescaped.push(inner[k]);
            k += if inner[k] == b'"' && inner.get(k + 1) == Some(&b'"') { 2 } else { 1 };
        }
        self.observe_unescaped_bytes(&unescaped, track_hll);
    }

    #[inline(always)]
    fn observe_unescaped_bytes(&mut self, b: &[u8], track_hll: bool) {
        const SENTINELS: &[&[u8]] = &[
            b"N/A", b"n/a", b"NA", b"null", b"NULL", b"None", b"none", b"nan", b"NaN", b"NAN",
            b"-", b"--", b"#N/A", b"nil",
        ];
        self.max_cell_bytes = self.max_cell_bytes.max(b.len());
        let tb = b.trim_ascii();
        if tb.is_empty() {
            self.null_empty += 1;
            return;
        }
        if tb.len() <= 4 && SENTINELS.contains(&tb) {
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

        if matches!(tb[0], b'0'..=b'9' | b'+' | b'-' | b'.') {
            if tb[0].is_ascii_digit()
                && tb.len() >= 10
                && tb[4] == b'-'
                && tb[7] == b'-'
                && tb[0..4].iter().all(u8::is_ascii_digit)
                && tb[5..7].iter().all(u8::is_ascii_digit)
                && tb[8..10].iter().all(u8::is_ascii_digit)
            {
                self.iso_date_ok += 1;
                return self.record_str_minmax(tb);
            }
            match fast_parse_number(tb) {
                ParsedNum::Int(iv) => {
                    (self.int_ok, self.float_ok) = (self.int_ok + 1, self.float_ok + 1);
                    fold_opt(&mut self.min_int, Some(iv), i64::min);
                    fold_opt(&mut self.max_int, Some(iv), i64::max);
                    fold_opt(&mut self.min_num, Some(iv as f64), f64::min);
                    fold_opt(&mut self.max_num, Some(iv as f64), f64::max);
                    return;
                }
                ParsedNum::Float(fv) => {
                    self.float_ok += 1;
                    fold_opt(&mut self.min_num, Some(fv), f64::min);
                    fold_opt(&mut self.max_num, Some(fv), f64::max);
                    return;
                }
                ParsedNum::NotNum => {}
            }
            self.string_other += 1;
            return self.record_str_minmax(tb);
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
            let p8 = pack_prefix8(tb);
            if !self.has_str_minmax {
                self.min_str.set(tb);
                self.max_str.set(tb);
                (self.min_p8, self.max_p8, self.has_str_minmax) = (p8, p8, true);
            } else if p8 < self.min_p8 || (p8 == self.min_p8 && tb < self.min_str.as_slice()) {
                self.min_str.set(tb);
                self.min_p8 = p8;
            } else if p8 > self.max_p8 || (p8 == self.max_p8 && tb > self.max_str.as_slice()) {
                self.max_str.set(tb);
                self.max_p8 = p8;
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
        fold_opt(&mut self.min_int, other.min_int, i64::min);
        fold_opt(&mut self.max_int, other.max_int, i64::max);
        fold_opt(&mut self.min_num, other.min_num, f64::min);
        fold_opt(&mut self.max_num, other.max_num, f64::max);
        if other.has_str_minmax {
            self.record_str_minmax(other.min_str.as_slice());
            self.record_str_minmax(other.max_str.as_slice());
        }
        self.max_cell_bytes = self.max_cell_bytes.max(other.max_cell_bytes);
        if let (Some(dst_h), Some(src_h)) = (&mut self.hll, &other.hll) {
            dst_h.merge(src_h);
        }
    }

    fn inferred_type(&self) -> &'static str {
        if self.non_null == 0 {
            "null"
        } else if self.int_ok == self.non_null {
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

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum ParsedNum {
    Int(i64),
    Float(f64),
    NotNum,
}

/// Fused single-pass number parser: scans integer digits once, continuing in place at `.` / `e`
/// instead of failing `i64` and restarting from byte 0. Preserves IEEE-754 `<= 15`-digit division.
#[inline]
pub(crate) fn fast_parse_number(tb: &[u8]) -> ParsedNum {
    const POW10: [f64; 13] = [1.0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12];
    let Some(&first) = tb.first() else { return ParsedNum::NotNum };
    let (neg, body) = match first {
        b'-' => (true, &tb[1..]),
        b'+' => (false, &tb[1..]),
        _ => (false, tb),
    };
    if body.is_empty() {
        return ParsedNum::NotNum;
    }

    let (mut acc, mut sig, mut any_d, mut i) = (0u64, 0usize, false, 0usize);
    while i < body.len() {
        let d = body[i].wrapping_sub(b'0');
        if d > 9 {
            break;
        }
        any_d = true;
        if acc != 0 || d != 0 {
            sig += 1;
            if sig <= 19 {
                acc = acc * 10 + u64::from(d);
            }
        }
        i += 1;
    }

    let fallback_f64 = |raw: &[u8]| {
        unsafe { core::str::from_utf8_unchecked(raw) }
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite())
            .map_or(ParsedNum::NotNum, ParsedNum::Float)
    };

    if i == body.len() {
        if !any_d {
            return ParsedNum::NotNum;
        }
        if sig < 19 || (sig == 19 && !neg && acc <= i64::MAX as u64) {
            let v = acc as i64;
            return ParsedNum::Int(if neg { -v } else { v });
        }
        if sig == 19 && neg && acc <= (i64::MAX as u64) + 1 {
            return ParsedNum::Int((acc as i64).wrapping_neg());
        }
        return fallback_f64(tb);
    }

    if body[i] == b'.' {
        i += 1;
        let (mut frac_d, mut mant, mut tot_sig) = (0usize, acc, sig);
        while i < body.len() {
            let d = body[i].wrapping_sub(b'0');
            if d > 9 {
                break;
            }
            (any_d, frac_d) = (true, frac_d + 1);
            if mant != 0 || d != 0 {
                tot_sig += 1;
                if tot_sig <= 15 {
                    mant = mant * 10 + u64::from(d);
                }
            }
            i += 1;
        }
        if i == body.len() {
            if !any_d {
                return ParsedNum::NotNum;
            }
            if tot_sig <= 15 && frac_d < POW10.len() {
                let v = (mant as f64) / POW10[frac_d];
                return ParsedNum::Float(if neg { -v } else { v });
            }
            return fallback_f64(tb);
        }
    }

    if !any_d || !matches!(body[i], b'e' | b'E') {
        return ParsedNum::NotNum;
    }
    i += 1 + usize::from(i + 1 < body.len() && matches!(body[i + 1], b'+' | b'-'));
    if i == body.len() || !body[i..].iter().all(u8::is_ascii_digit) {
        return ParsedNum::NotNum;
    }
    fallback_f64(tb)
}

fn unquote_csv_cell(raw: &[u8]) -> Cow<'_, str> {
    if raw.len() >= 2 && raw[0] == b'"' && raw[raw.len() - 1] == b'"' {
        let inner = &raw[1..raw.len() - 1];
        if memchr::memchr(b'"', inner).is_some() {
            return Cow::Owned(String::from_utf8_lossy(inner).replace("\"\"", "\""));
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

fn strip_utf8_bom<'a>(s: &'a [u8], hazards: &mut Vec<DataHazard>) -> (&'a [u8], usize) {
    if let Some(rest) = s.strip_prefix(&[0xef, 0xbb, 0xbf]) {
        hazards.push(DataHazard::warn(
            "BOM_PREFIX",
            "offset:0",
            "UTF-8 BOM (`EF BB BF`) prefix on header row",
        ));
        (rest, 3)
    } else {
        (s, 0)
    }
}

pub(crate) type ThreeWindows = (Vec<u8>, Vec<u8>, Vec<u8>, ByteHazards);

/// Shared `head`/`mid`/`tail` `256 KiB` window loader and byte-hazard merger for CSV & JSONL.
pub(crate) fn read_three_windows(file: &std::fs::File, file_size: u64) -> io::Result<ThreeWindows> {
    let read_win = |off: u64| -> io::Result<Vec<u8>> {
        let mut b = vec![0u8; WINDOW_BYTES];
        let n = pread_full(file, &mut b, off)?;
        b.truncate(n);
        Ok(b)
    };
    let head = read_win(0)?;
    let mid_off = (file_size / 2).saturating_sub((WINDOW_BYTES / 2) as u64);
    let mid = read_win(mid_off)?;
    let tail_off = file_size.saturating_sub(WINDOW_BYTES as u64);
    let tail = read_win(tail_off)?;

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
    Ok((head, mid, tail, hz))
}

#[derive(Default)]
struct CsvTableAcc {
    expected_ncols: usize,
    profiles: Vec<ColProfile>,
    sample_rows: Vec<Vec<String>>,
    track_hll: bool,
}

impl CsvTableAcc {
    fn new(track_hll: bool) -> Self {
        Self {
            expected_ncols: 0,
            profiles: Vec::new(),
            sample_rows: Vec::with_capacity(3),
            track_hll,
        }
    }

    fn init_headers(
        &mut self,
        row: &[u8],
        delims: &[usize],
        total_delims: usize,
        hazards: &mut Vec<DataHazard>,
    ) {
        self.expected_ncols = total_delims + 1;
        self.profiles = build_headers_from_row(row, delims, total_delims, self.track_hll, hazards);
    }

    #[inline]
    fn observe_cells(
        &mut self,
        row: &[u8],
        delims: &[usize],
        total_delims: usize,
        row_q: bool,
    ) -> Option<usize> {
        let ncols = total_delims + 1;
        let ragged = (self.expected_ncols > 0 && ncols != self.expected_ncols).then_some(ncols);
        let collect_sample = self.sample_rows.len() < 3 && ncols == self.expected_ncols;
        let mut srow =
            if collect_sample { Vec::with_capacity(self.profiles.len()) } else { Vec::new() };

        let mut start = 0usize;
        for (idx, &dpos) in
            delims.iter().chain(core::iter::once(&row.len())).take(self.profiles.len()).enumerate()
        {
            let cell_raw = &row[start..dpos];
            self.profiles[idx].observe(cell_raw, row_q, self.track_hll);
            if collect_sample {
                let disp = if row_q {
                    unquote_csv_cell(cell_raw)
                } else {
                    String::from_utf8_lossy(cell_raw)
                };
                srow.push(clamp_cell_str(&disp, 40));
            }
            start = dpos + 1;
        }
        if collect_sample {
            self.sample_rows.push(srow);
        }
        ragged
    }

    #[inline]
    fn observe_row_hazards(
        &mut self,
        row: &[u8],
        delims: &[usize],
        total_delims: usize,
        row_q: bool,
        line_no: u64,
        hazards: &mut Vec<DataHazard>,
    ) {
        let expected = self.expected_ncols;
        if let Some(ncols) = self.observe_cells(row, delims, total_delims, row_q)
            && hazards.iter().filter(|h| h.code == "RAGGED_COLUMNS").count() < 3
        {
            let loc = if line_no > 0 { format!("line:{line_no}") } else { "sampled_window".into() };
            hazards.push(DataHazard::err(
                "RAGGED_COLUMNS",
                loc,
                format!("row has {ncols} columns vs {expected} header columns"),
            ));
        }
    }

    fn finish(
        self,
        (source_label, table_name): (String, String),
        delim: u8,
        file_bytes: u64,
        (row_count, row_exact, sampled_rows): (Option<u64>, bool, u64),
        scan_mode: &str,
        mut hazards: Vec<DataHazard>,
    ) -> io::Result<DatasetXray> {
        let mut columns = Vec::with_capacity(self.profiles.len());
        for p in self.profiles {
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
            let null_pct =
                (sampled_rows > 0).then_some((nulls as f64 * 100.0) / (sampled_rows as f64));
            let (min_val, max_val) = if dtype == "int64" {
                (p.min_int.map(|v| v.to_string()), p.max_int.map(|v| v.to_string()))
            } else if dtype == "float64" {
                (p.min_num.map(|v| format!("{v:.4}")), p.max_num.map(|v| format!("{v:.4}")))
            } else if p.has_str_minmax {
                (
                    Some(clamp_cell_str(&String::from_utf8_lossy(p.min_str.as_slice()), 36)),
                    Some(clamp_cell_str(&String::from_utf8_lossy(p.max_str.as_slice()), 36)),
                )
            } else {
                (None, None)
            };

            columns.push(ColumnXray {
                name: p.name,
                data_type: dtype.into(),
                nullable: nulls > 0,
                null_count: row_exact.then_some(nulls),
                null_pct,
                approx_distinct: self
                    .track_hll
                    .then(|| p.hll.as_ref().map(|h| h.estimate()))
                    .flatten(),
                min_val,
                max_val,
                ..Default::default()
            });
        }

        Ok(DatasetXray {
            source_label,
            format: format_name_for_delim(delim).into(),
            file_bytes,
            shard_count: 1,
            cache_status: "miss".into(),
            scan_mode: scan_mode.into(),
            tables: vec![TableXray {
                name: table_name,
                kind: "dataset".into(),
                row_count,
                row_count_exact: row_exact,
                columns,
                sample_rows: self.sample_rows,
                ..Default::default()
            }],
            hazards,
            ..Default::default()
        })
    }
}

type EofTailRow<'a> = (&'a [u8], &'a [usize], usize, bool, bool);

#[derive(Default)]
struct CsvChunkFramer {
    carry: Vec<u8>,
    delims: Vec<usize>,
    hz: ByteHazards,
    utf8_rem: [u8; 3],
    utf8_rem_len: usize,
    prev_cr: bool,
    last_unclosed: bool,
}

impl CsvChunkFramer {
    fn feed_chunk<F>(
        &mut self,
        slice: &[u8],
        abs_off: u64,
        delim: u8,
        max_carry: usize,
        mut on_row: F,
    ) -> bool
    where
        F: FnMut(&[u8], &[usize], usize, bool),
    {
        let (hz_c, (nr, nrl)) = scan_byte_hazards_with_seam(
            slice,
            abs_off,
            &self.utf8_rem[..self.utf8_rem_len],
            true,
            self.prev_cr,
        );
        (self.utf8_rem, self.utf8_rem_len, self.prev_cr) = (nr, nrl, slice.last() == Some(&b'\r'));
        self.hz.merge(&hz_c);

        let keep_tail = |rest: &[u8], carry: &mut Vec<u8>| -> bool {
            if rest.len() > max_carry {
                return false;
            }
            carry.extend_from_slice(rest);
            true
        };
        if self.carry.is_empty() {
            let (consumed, in_q) =
                scan_csv_records_reuse(slice, delim, false, &mut self.delims, &mut on_row);
            self.last_unclosed = in_q;
            keep_tail(&slice[consumed..], &mut self.carry)
        } else if !self.last_unclosed
            && memchr::memchr(b'"', &self.carry).is_none()
            && let Some(nl) = memchr::memchr(b'\n', slice)
            && memchr::memchr(b'"', &slice[..=nl]).is_none()
        {
            if self.carry.len() + nl + 1 > max_carry {
                return false;
            }
            self.carry.extend_from_slice(&slice[..=nl]);
            let _ =
                scan_csv_records_reuse(&self.carry, delim, false, &mut self.delims, &mut on_row);
            self.clear_carry();
            let rest = &slice[nl + 1..];
            let (consumed, in_q) =
                scan_csv_records_reuse(rest, delim, false, &mut self.delims, &mut on_row);
            self.last_unclosed = in_q;
            keep_tail(&rest[consumed..], &mut self.carry)
        } else {
            if self.carry.len() > max_carry {
                return false;
            }
            self.carry.extend_from_slice(slice);
            let (consumed, in_q) =
                scan_csv_records_reuse(&self.carry, delim, false, &mut self.delims, &mut on_row);
            self.last_unclosed = in_q;
            if consumed > 0 {
                self.carry.drain(..consumed);
                if self.carry.len() <= 64 * 1024 && self.carry.capacity() > 64 * 1024 {
                    self.carry.shrink_to(64 * 1024);
                }
            }
            self.carry.len() <= max_carry
        }
    }

    fn clear_carry(&mut self) {
        self.carry.clear();
        if self.carry.capacity() > 64 * 1024 {
            self.carry.shrink_to(64 * 1024);
        }
    }

    fn finish_eof(&mut self, end_off: u64, delim: u8) -> Option<EofTailRow<'_>> {
        if self.utf8_rem_len > 0 {
            self.hz
                .first_invalid_utf8_off
                .get_or_insert(end_off.saturating_sub(self.utf8_rem_len as u64));
            self.hz.invalid_utf8_count += 1;
        }
        let tail_row = self.carry.strip_suffix(b"\r").unwrap_or(&self.carry);
        if tail_row.is_empty() {
            return None;
        }
        self.delims.clear();
        let (mut total_delims, mut in_q, mut has_q) = (0usize, false, false);
        for (i, &b) in tail_row.iter().enumerate() {
            if b == b'"' {
                (in_q, has_q) = (!in_q, true);
            } else if !in_q && b == delim {
                total_delims += 1;
                if self.delims.len() < MAX_CSV_COLS {
                    self.delims.push(i);
                }
            }
        }
        Some((tail_row, &self.delims, total_delims, in_q || self.last_unclosed, has_q))
    }
}

pub fn xray_csv_file(path: &Path, delim_hint: u8, full_scan: bool) -> io::Result<DatasetXray> {
    let (file, stamp) = open_regular_ro(path)?;
    if full_scan
        && stamp.size >= PARALLEL_CSV_MIN_BYTES
        && let Some(xr) = xray_csv_parallel_full(path, &file, &stamp, delim_hint)?
    {
        return Ok(xr);
    }
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("csv").to_string();
    if full_scan || stamp.size <= (WINDOW_BYTES * 3) as u64 {
        let mut rdr = file;
        Seek::seek(&mut rdr, SeekFrom::Start(0))?;
        return xray_csv_streaming(
            path.display().to_string(),
            stem,
            stamp.size,
            &mut rdr,
            Some(delim_hint),
            true,
        );
    }

    let (head, mid, tail, hz_bytes) = read_three_windows(&file, stamp.size)?;
    let mut hazards = Vec::new();
    let (head_body, start_head) = strip_utf8_bom(&head, &mut hazards);
    let delim = sniff_csv_delimiter(head_body).unwrap_or(delim_hint);
    record_byte_hazards(&hz_bytes, &mut hazards);

    let mut acc = CsvTableAcc::new(false);
    let (mut sampled_rows, mut sampled_row_bytes, mut header_bytes, mut row_line_no) =
        (0u64, 0u64, 0u64, 0u64);
    let nl_bytes = |parent: &[u8], row: &[u8]| -> u64 {
        let end = (row.as_ptr() as usize - parent.as_ptr() as usize) + row.len();
        if parent.get(end) == Some(&b'\r') { 2 } else { 1 }
    };

    let (_, head_unclosed) =
        scan_csv_records_ex(head_body, delim, false, |row, delims, total_delims, row_q| {
            row_line_no += 1;
            let rec_bytes = row.len() as u64 + nl_bytes(head_body, row);
            if row.is_empty() && total_delims == 0 {
                if acc.profiles.is_empty() {
                    header_bytes += rec_bytes;
                } else {
                    sampled_row_bytes += rec_bytes;
                }
                return;
            }
            if acc.profiles.is_empty() {
                header_bytes += rec_bytes;
                acc.init_headers(row, delims, total_delims, &mut hazards);
                return;
            }
            sampled_rows += 1;
            sampled_row_bytes += rec_bytes;
            acc.observe_row_hazards(row, delims, total_delims, row_q, row_line_no, &mut hazards);
        });
    if head_unclosed && head.len() < WINDOW_BYTES {
        hazards.push(DataHazard::err(
            "UNCLOSED_QUOTE",
            "head",
            "unclosed CSV double-quote extends to EOF",
        ));
    }

    for (win_name, win_buf) in [("mid", &mid[..]), ("tail", &tail[..])] {
        if let Some(aligned) = select_window_csv_slice(win_buf, delim, acc.expected_ncols) {
            let (_, unclosed) =
                scan_csv_records_ex(aligned, delim, false, |row, delims, total_delims, row_q| {
                    if acc.profiles.is_empty() {
                        return;
                    }
                    let rec_bytes = row.len() as u64 + nl_bytes(aligned, row);
                    if row.is_empty() && total_delims == 0 {
                        sampled_row_bytes += rec_bytes;
                        return;
                    }
                    sampled_rows += 1;
                    sampled_row_bytes += rec_bytes;
                    acc.observe_row_hazards(row, delims, total_delims, row_q, 0, &mut hazards);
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
        Some(((data_bytes as f64) / ((sampled_row_bytes as f64) / (sampled_rows as f64))).round()
            as u64)
    } else {
        Some(0)
    };
    acc.finish(
        (path.display().to_string(), stem),
        delim,
        stamp.size,
        (est_rows, false, sampled_rows),
        "window_xray",
        hazards,
    )
}

#[derive(Default)]
struct CsvWorkerOut {
    acc: CsvTableAcc,
    ragged: Vec<(u64, usize)>,
    raw_records: u64,
    data_rows: u64,
    hz: ByteHazards,
    unclosed_eof: bool,
    overflow_2m: bool,
}

impl CsvWorkerOut {
    #[inline]
    fn push_row(&mut self, row: &[u8], d_pos: &[usize], total_delims: usize, row_q: bool) {
        self.raw_records += 1;
        if !row.is_empty() || total_delims > 0 {
            self.data_rows += 1;
            if let Some(nc) = self.acc.observe_cells(row, d_pos, total_delims, row_q)
                && self.ragged.len() < 3
            {
                self.ragged.push((self.raw_records, nc));
            }
        }
    }
}

pub(crate) fn collect_scoped<T>(
    handles: Vec<io::Result<std::thread::ScopedJoinHandle<'_, io::Result<T>>>>,
) -> io::Result<Option<Vec<T>>> {
    let (mut out, mut err, mut spawn_failed) = (Vec::with_capacity(handles.len()), None, false);
    for h_res in handles {
        match h_res {
            Ok(h) => match h.join().unwrap_or_else(|_| Err(io::Error::other("worker panic"))) {
                Ok(v) => out.push(v),
                Err(e) if err.is_none() => err = Some(e),
                Err(_) => {}
            },
            Err(_) => spawn_failed = true,
        }
    }
    if spawn_failed {
        return Ok(None);
    }
    err.map_or(Ok(Some(out)), Err)
}

fn find_first_unquoted_record_after_buf(
    file: &std::fs::File,
    mut pos: u64,
    file_size: u64,
    mut in_q: bool,
    buf: &mut [u8],
) -> io::Result<u64> {
    let cap = buf.len() as u64;
    while pos < file_size {
        let got = pread_full(file, &mut buf[..((file_size - pos).min(cap)) as usize], pos)?;
        if got == 0 {
            return Ok(pos);
        }
        let chunk = &buf[..got];
        if let Some(rel_end) = first_csv_record_end(chunk, in_q) {
            return Ok(pos + rel_end as u64);
        }
        in_q ^= (count_quotes_simd(chunk) & 1) != 0;
        pos += got as u64;
    }
    Ok(file_size)
}

fn xray_csv_parallel_full(
    path: &Path,
    file: &std::fs::File,
    stamp: &FileStamp,
    delim: u8,
) -> io::Result<Option<DatasetXray>> {
    let file_size = stamp.size;
    let mut head = vec![0u8; FULL_BUF_BYTES];
    let n_head = pread_full(file, &mut head, 0)?;
    if n_head == 0 {
        return Ok(None);
    }
    head.truncate(n_head);

    let mut hazards = Vec::new();
    let (head_body, bom_skip) = strip_utf8_bom(&head, &mut hazards);
    let Some(hdr_rel_end) = first_csv_record_end(head_body, false) else { return Ok(None) };
    let hdr_slice = &head_body[..hdr_rel_end];
    let mut hz_bytes = scan_byte_hazards(hdr_slice, bom_skip as u64, false);

    let mut base_acc = CsvTableAcc::new(true);
    let _ = scan_csv_records_ex(hdr_slice, delim, false, |row, delims, total_delims, _| {
        if base_acc.profiles.is_empty() && (!row.is_empty() || total_delims > 0) {
            base_acc.init_headers(row, delims, total_delims, &mut hazards);
        }
    });
    if base_acc.profiles.is_empty() {
        return Ok(None);
    }

    let data_off = (bom_skip + hdr_rel_end) as u64;
    drop(head);
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("csv").to_string();
    if file_size <= data_off {
        record_byte_hazards(&hz_bytes, &mut hazards);
        return base_acc
            .finish(
                (path.display().to_string(), stem),
                delim,
                file_size,
                (Some(0), true, 0),
                "full_scan",
                hazards,
            )
            .map(Some);
    }

    let data_bytes = file_size - data_off;
    let prof_vec_bytes: usize = base_acc
        .profiles
        .iter()
        .map(|p| core::mem::size_of::<ColProfile>() + 1024 + p.name.capacity())
        .sum();
    let max_by_prof = ((1536 * 1024) / prof_vec_bytes.max(1)).min(6);
    if max_by_prof < 2 {
        return Ok(None);
    }
    let n_workers = crate::sys::effective_worker_threads(
        max_by_prof,
        ((data_bytes / (WINDOW_BYTES as u64)).max(1) as usize).min(max_by_prof),
    );
    if n_workers <= 1 {
        return Ok(None);
    }

    #[cfg(windows)]
    let win_files: Vec<std::fs::File> = {
        let mut v = Vec::with_capacity(n_workers);
        for _ in 0..n_workers {
            let Some(wf) = crate::sys::reopen_for_worker(path, stamp) else { return Ok(None) };
            v.push(wf);
        }
        v
    };
    #[cfg(not(windows))]
    let _ = stamp;

    let raw_s: Vec<u64> = (0..=n_workers)
        .map(|w| {
            if w == n_workers {
                file_size
            } else {
                data_off + ((data_bytes as u128 * w as u128) / (n_workers as u128)) as u64
            }
        })
        .collect();

    let Some(stripe_q) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(n_workers - 1);
        for w in 0..(n_workers - 1) {
            let (s0, s1) = (raw_s[w], raw_s[w + 1]);
            #[cfg(windows)]
            let wfile = &win_files[w];
            #[cfg(not(windows))]
            let wfile = file;
            handles.push(std::thread::Builder::new().stack_size(256 * 1024).spawn_scoped(
                scope,
                move || -> io::Result<u64> {
                    let (mut buf, mut pos, mut q) = (vec![0u8; WORKER_BUF_BYTES], s0, 0u64);
                    while pos < s1 {
                        let got = pread_full(
                            wfile,
                            &mut buf[..((s1 - pos).min(WORKER_BUF_BYTES as u64)) as usize],
                            pos,
                        )?;
                        if got == 0 {
                            break;
                        }
                        q += count_quotes_simd(&buf[..got]);
                        pos += got as u64;
                    }
                    Ok(q)
                },
            ));
        }
        collect_scoped(handles)
    })?
    else {
        return Ok(None);
    };

    let mut bounds = vec![data_off; n_workers + 1];
    bounds[n_workers] = file_size;
    {
        let (mut probe_buf, mut cum_q) = (vec![0u8; 64 * 1024], 0u64);
        for k in 1..n_workers {
            cum_q += stripe_q[k - 1];
            bounds[k] = find_first_unquoted_record_after_buf(
                file,
                raw_s[k],
                file_size,
                (cum_q & 1) != 0,
                &mut probe_buf,
            )?
            .max(bounds[k - 1]);
        }
    }

    let expected_ncols = base_acc.expected_ncols;
    let Some(worker_outs) = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(n_workers);
        for w in 0..n_workers {
            let (b0, b1) = (bounds[w], bounds[w + 1]);
            let wacc = CsvTableAcc {
                expected_ncols,
                profiles: base_acc.profiles.clone(),
                sample_rows: Vec::with_capacity(3),
                track_hll: true,
            };
            #[cfg(windows)]
            let wfile = &win_files[w];
            #[cfg(not(windows))]
            let wfile = file;
            handles.push(std::thread::Builder::new().stack_size(512 * 1024).spawn_scoped(
                scope,
                move || -> io::Result<CsvWorkerOut> {
                    let mut out = CsvWorkerOut { acc: wacc, ..Default::default() };
                    if b0 >= b1 {
                        return Ok(out);
                    }
                    let (mut buf, mut framer, mut pos, mut early_eof) =
                        (vec![0u8; WORKER_BUF_BYTES], CsvChunkFramer::default(), b0, false);
                    while pos < b1 {
                        let got = pread_full(
                            wfile,
                            &mut buf[..((b1 - pos).min(WORKER_BUF_BYTES as u64)) as usize],
                            pos,
                        )?;
                        if got == 0 {
                            early_eof = true;
                            break;
                        }
                        let ok = framer.feed_chunk(
                            &buf[..got],
                            pos,
                            delim,
                            WORKER_BUF_BYTES,
                            |r, d, td, rq| {
                                out.push_row(r, d, td, rq);
                            },
                        );
                        pos += got as u64;
                        if !ok {
                            out.overflow_2m = true;
                            break;
                        }
                    }
                    if !out.overflow_2m
                        && (b1 == file_size || early_eof)
                        && let Some((tr, d, td, unc, rq)) = framer.finish_eof(pos, delim)
                    {
                        out.unclosed_eof = unc;
                        out.push_row(tr, d, td, rq);
                    }
                    out.hz = framer.hz;
                    Ok(out)
                },
            ));
        }
        collect_scoped(handles)
    })?
    else {
        return Ok(None);
    };
    if worker_outs.iter().any(|w| w.overflow_2m) {
        return Ok(None);
    }

    let (mut cum_raw, mut total_data_rows, mut ragged_emitted, mut emitted_unclosed) =
        (1u64, 0u64, 0usize, false);
    for wo in worker_outs {
        hz_bytes.merge(&wo.hz);
        base_acc.sample_rows.extend(
            wo.acc.sample_rows.into_iter().take(3usize.saturating_sub(base_acc.sample_rows.len())),
        );
        for (rel_rec, ncols) in wo.ragged {
            if wo.unclosed_eof
                && rel_rec == wo.raw_records
                && !core::mem::replace(&mut emitted_unclosed, true)
            {
                hazards.push(DataHazard::err(
                    "UNCLOSED_QUOTE",
                    "eof",
                    "unclosed CSV double-quote at end of stream",
                ));
            }
            if ragged_emitted < 3 {
                ragged_emitted += 1;
                hazards.push(DataHazard::err(
                    "RAGGED_COLUMNS",
                    format!("line:{}", cum_raw + rel_rec),
                    format!("row has {ncols} columns vs {expected_ncols} header columns"),
                ));
            }
        }
        if wo.unclosed_eof && !core::mem::replace(&mut emitted_unclosed, true) {
            hazards.push(DataHazard::err(
                "UNCLOSED_QUOTE",
                "eof",
                "unclosed CSV double-quote at end of stream",
            ));
        }
        (cum_raw, total_data_rows) = (cum_raw + wo.raw_records, total_data_rows + wo.data_rows);
        for (dst, src) in base_acc.profiles.iter_mut().zip(wo.acc.profiles) {
            dst.merge(src);
        }
    }

    record_byte_hazards(&hz_bytes, &mut hazards);
    base_acc
        .finish(
            (path.display().to_string(), stem),
            delim,
            file_size,
            (Some(total_data_rows), true, total_data_rows),
            "full_scan",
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
    let (end_u, end_q) =
        (first_csv_record_end(win_buf, false), first_csv_record_end(win_buf, true));
    if expected_ncols < 2 {
        return end_u.filter(|&p| p < win_buf.len()).map(|p| &win_buf[p..]);
    }
    let score = |cand: &[u8]| {
        let (mut good, mut bad) = (0usize, 0usize);
        let (_, tq) = scan_csv_records_ex(cand, delim, false, |row, _, td, _| {
            if !row.is_empty() {
                if td + 1 == expected_ncols {
                    good += 1;
                } else {
                    bad += 1;
                }
            }
        });
        (good, bad, !tq)
    };
    let (ca_opt, cb_opt) = (
        end_u.filter(|&p| p < win_buf.len()).map(|p| &win_buf[p..]),
        end_q.filter(|&p| p < win_buf.len()).map(|p| &win_buf[p..]),
    );
    match (ca_opt, cb_opt) {
        (Some(a), Some(b)) if a.len() != b.len() => {
            let (ga, ba, ca) = score(a);
            if ga > 0 && ba == 0 && ca {
                return Some(a);
            }
            let (gb, bb, cb) = score(b);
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
        xray_compressed_stream(
            &label,
            &stem,
            stamp.size,
            MultiGzDecoder::new(CountingReader { inner: file, bytes: &mut comp_consumed }),
            full_scan,
        )?
    } else {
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
        tbl.row_count = Some(
            (((sampled as f64) * (stamp.size as f64) / (comp_consumed as f64)).round() as u64)
                .max(sampled),
        );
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
    const CAP: u64 = 16 * 1024 * 1024;
    let mut peek = [0u8; 4096];
    let (mut n_peek, mut peek_trunc) = (0usize, false);
    while n_peek < peek.len() {
        match rdr.read(&mut peek[n_peek..]) {
            Ok(0) => break,
            Ok(n) => n_peek += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                peek_trunc = true;
                break;
            }
        }
    }
    let head = &peek[..n_peek];
    let is_jsonl =
        head.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(head).trim_ascii_start().first()
            == Some(&b'{');
    let delim = if is_jsonl { b'\n' } else { sniff_csv_delimiter(head).unwrap_or(b',') };
    let sample_cap = (!full_scan).then_some(CAP);

    let run_on = |r: &mut dyn Read, full: bool, cap: Option<u64>| -> io::Result<DatasetXray> {
        if is_jsonl {
            crate::jsonl::xray_jsonl_reader_with_cap(label.to_string(), file_bytes, r, full, cap)
        } else {
            xray_csv_streaming_with_cap(
                label.to_string(),
                stem.to_string(),
                file_bytes,
                r,
                Some(delim),
                full,
                cap,
            )
        }
    };

    let mut xr = if peek_trunc {
        run_on(&mut io::Cursor::new(head), false, Some(0))?
    } else {
        let mut chained = io::Cursor::new(head.to_vec())
            .chain(rdr)
            .take(sample_cap.map_or(u64::MAX, |c| c.saturating_add(1)));
        run_on(&mut chained, full_scan, sample_cap)?
    };

    if peek_trunc {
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

pub fn xray_csv_streaming<R: Read + ?Sized>(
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

pub fn xray_csv_streaming_with_cap<R: Read + ?Sized>(
    source_label: String,
    table_name: String,
    file_bytes: u64,
    reader: &mut R,
    delim_opt: Option<u8>,
    exact_complete: bool,
    sample_cap: Option<u64>,
) -> io::Result<DatasetXray> {
    let (mut buf, mut framer, mut hazards) =
        (vec![0u8; WINDOW_BYTES], CsvChunkFramer::default(), Vec::new());
    let (mut total_read, mut first_chunk, mut delim) = (0u64, true, delim_opt.unwrap_or(b','));
    let (mut acc, mut data_rows, mut phys_line, mut saw_io_err) =
        (CsvTableAcc::new(exact_complete), 0u64, 0u64, false);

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
            let (rest, skipped) = strip_utf8_bom(slice, &mut hazards);
            (slice, total_read) = (rest, total_read + skipped as u64);
            if delim_opt.is_none() {
                delim = sniff_csv_delimiter(slice).unwrap_or(b',');
            }
        }
        let ok = framer.feed_chunk(
            slice,
            total_read,
            delim,
            2 * 1024 * 1024,
            |row, delims, total_delims, row_q| {
                phys_line += 1;
                if acc.profiles.is_empty() {
                    if !row.is_empty() || total_delims > 0 {
                        acc.init_headers(row, delims, total_delims, &mut hazards);
                    }
                } else if !row.is_empty() || total_delims > 0 {
                    data_rows += 1;
                    acc.observe_row_hazards(
                        row,
                        delims,
                        total_delims,
                        row_q,
                        phys_line,
                        &mut hazards,
                    );
                }
            },
        );
        total_read += slice.len() as u64;
        if !ok {
            hazards.push(DataHazard::err(
                "UNCLOSED_QUOTE",
                format!("line:{}", phys_line + 1),
                "CSV record exceeds 2 MiB without closing quote / newline",
            ));
            framer.clear_carry();
            if framer.last_unclosed {
                framer.carry.push(b'"');
            }
        }
    }

    let reached_eof = !saw_io_err && sample_cap.map_or(exact_complete, |cap| total_read <= cap);
    if reached_eof
        && let Some((tail_row, d_pos, total_delims, unclosed, row_q)) =
            framer.finish_eof(total_read, delim)
    {
        if unclosed {
            hazards.push(DataHazard::err(
                "UNCLOSED_QUOTE",
                "eof",
                "unclosed CSV double-quote at end of stream",
            ));
        }
        phys_line += 1;
        if acc.profiles.is_empty() {
            acc.init_headers(tail_row, d_pos, total_delims, &mut hazards);
        } else {
            data_rows += 1;
            acc.observe_row_hazards(tail_row, d_pos, total_delims, row_q, phys_line, &mut hazards);
        }
    }

    record_byte_hazards(&framer.hz, &mut hazards);
    acc.track_hll = exact_complete && reached_eof;
    acc.finish(
        (source_label, table_name),
        delim,
        if file_bytes > 0 { file_bytes } else { total_read },
        (Some(data_rows), reached_eof, data_rows),
        if reached_eof { "full_scan" } else { "window_stream" },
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
            format!("CSV header declares {ncols} columns — profiling first {MAX_CSV_COLS} columns to bound RAM < 12 MiB"),
        ));
    }
    let keep = ncols.min(MAX_CSV_COLS);
    let (mut out, mut start) = (Vec::with_capacity(keep), 0usize);
    for (idx, &dpos) in delims.iter().chain(core::iter::once(&row.len())).take(keep).enumerate() {
        let name = unquote_csv_cell(&row[start..dpos]).trim().to_string();
        out.push(ColProfile {
            name: if name.is_empty() { format!("col_{}", idx + 1) } else { name },
            hll: (track_hll && idx < MAX_HLL_COLS).then(|| Box::new(Hll10::default())),
            ..Default::default()
        });
        start = dpos + 1;
    }
    out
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::TestScratchDir;

    #[test]
    fn window_csv_over_768k_skips_blank_lines_and_counts_crlf_accurately() {
        let scratch = TestScratchDir::new("csv-blank-crlf");
        let csv_p = scratch.path().join("blank_crlf.csv");
        let mut raw = Vec::with_capacity(900 * 1024);
        raw.extend_from_slice(b"\r\nid,city,score\r\n\r\n");
        let mut real_rows = 0u64;
        while raw.len() < 860 * 1024 {
            raw.extend_from_slice(b"1001,Lisbon,42.50\r\n");
            real_rows += 1;
            if real_rows.is_multiple_of(8) {
                raw.extend_from_slice(b"\r\n");
            }
        }
        std::fs::write(&csv_p, &raw).unwrap();

        let xr = xray_csv_file(&csv_p, b',', false).unwrap();
        assert_eq!(xr.scan_mode, "window_xray");
        assert!(!xr.hazards.iter().any(|h| h.code == "RAGGED_COLUMNS"));
        let est = xr.tables[0].row_count.unwrap();
        let diff = est.abs_diff(real_rows);
        assert!(diff * 100 <= real_rows, "expected ~{real_rows} rows on CRLF CSV, got {est}");
    }
}
