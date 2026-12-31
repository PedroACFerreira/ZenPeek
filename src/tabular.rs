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
    hazards::{
        DataHazard, FormatClassification, classify_file_format, detect_utf16_bom,
        sniff_csv_delimiter_ext, strip_comp_ext,
    },
    simd::{
        ByteHazards, count_quotes_simd, scan_byte_hazards, scan_byte_hazards_with_seam,
        scan_csv_records_ex, scan_csv_records_reuse_q,
    },
    sketch::{
        ColumnXray, DatasetXray, Hll10, TableXray, check_zstd_window_32m, current_sample_cap,
    },
    sys::{
        CountingReader, FileStamp, clamp_cell_str, format_clean_f64, open_regular_ro, pread_full,
        read_peek_buf,
    },
    tools::InspectError,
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
    prefix: [u8; 18],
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

pub trait ZstdSkip: Read {
    fn skip_zstd_bytes(
        &mut self,
        skip: u64,
        stream_cap: Option<u64>,
        stream_used: &mut u64,
    ) -> io::Result<()>;
}

pub(crate) struct BoundedZstdFile<'a, F: Read + Seek> {
    pub(crate) inner: CountingReader<'a, io::BufReader<F>>,
    pub(crate) file_len: u64,
}

impl<F: Read + Seek> Read for BoundedZstdFile<'_, F> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        self.inner.read(dst)
    }
}

impl<F: Read + Seek> ZstdSkip for BoundedZstdFile<'_, F> {
    fn skip_zstd_bytes(&mut self, skip: u64, _: Option<u64>, _: &mut u64) -> io::Result<()> {
        *self.inner.bytes = self.inner.bytes.saturating_sub(8);
        let br = &mut self.inner.inner;
        let cur = br.stream_position()?;
        let end = cur.checked_add(skip).filter(|&e| e <= self.file_len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "truncated zstd skippable frame")
        })?;
        if let Ok(rel) = i64::try_from(skip) {
            br.seek_relative(rel)?;
        } else {
            br.seek(SeekFrom::Start(end))?;
        }
        Ok(())
    }
}

impl ZstdSkip for &[u8] {
    fn skip_zstd_bytes(&mut self, skip: u64, _: Option<u64>, _: &mut u64) -> io::Result<()> {
        if (self.len() as u64) < skip {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated zstd skippable frame",
            ));
        }
        *self = &self[skip as usize..];
        Ok(())
    }
}

impl<T: AsRef<[u8]>, R: Read> ZstdSkip for io::Chain<io::Cursor<T>, R> {
    fn skip_zstd_bytes(
        &mut self,
        skip: u64,
        stream_cap: Option<u64>,
        stream_used: &mut u64,
    ) -> io::Result<()> {
        if let Some(cap) = stream_cap {
            let next = stream_used.saturating_add(skip);
            if next > cap {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "zstd skippable frame exceeds 16 MiB stream budget",
                ));
            }
            *stream_used = next;
        }
        if io::copy(&mut self.take(skip), &mut io::sink())? < skip {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated zstd skippable frame",
            ));
        }
        Ok(())
    }
}

/// Multi-frame Zstd stream decoder supporting concatenated `.zst` frames, skippable frames,
/// bounded `<= 256 KiB` thread-local `FrameDecoder` reuse, and `< 12 MiB` window bounding.
pub struct MultiZstdReader<R: ZstdSkip> {
    inner: Option<PrefixedReader<R>>,
    frame_dec: Option<ruzstd::decoding::FrameDecoder>,
    active_src: Option<PrefixedReader<R>>,
    hard_prefix_cap: Option<u64>,
    frame_rem: Option<u64>,
    clamped_frame: bool,
    clamped_eof: bool,
    max_win_used: u64,
    win_capped_flag: Option<std::rc::Rc<std::cell::Cell<bool>>>,
    skipped_out: Option<std::rc::Rc<std::cell::Cell<u64>>>,
    skip_stream_cap: Option<u64>,
    skipped_stream_bytes: u64,
    skipped_frames: usize,
    had_err: bool,
}

impl<R: ZstdSkip> MultiZstdReader<R> {
    pub fn new(inner: R) -> Self {
        Self::new_with_budget(inner, None, None)
    }

    pub fn new_with_budget(
        inner: R,
        hard_prefix_cap: Option<u64>,
        win_capped_flag: Option<std::rc::Rc<std::cell::Cell<bool>>>,
    ) -> Self {
        Self::new_full(inner, hard_prefix_cap, None, win_capped_flag, None)
    }

    pub fn new_stream_with_budget(
        inner: R,
        skip_stream_cap: Option<u64>,
        win_capped_flag: Option<std::rc::Rc<std::cell::Cell<bool>>>,
    ) -> Self {
        Self::new_full(inner, None, skip_stream_cap, win_capped_flag, None)
    }

    pub fn new_full(
        inner: R,
        hard_prefix_cap: Option<u64>,
        skip_stream_cap: Option<u64>,
        win_capped_flag: Option<std::rc::Rc<std::cell::Cell<bool>>>,
        skipped_out: Option<std::rc::Rc<std::cell::Cell<u64>>>,
    ) -> Self {
        let frame_dec = if hard_prefix_cap.is_some_and(|c| c <= 256 * 1024) {
            crate::sketch::checkout_tl_zstd_dec()
        } else {
            None
        };
        Self {
            inner: Some(PrefixedReader { prefix: [0; 18], pos: 0, len: 0, inner }),
            frame_dec,
            active_src: None,
            hard_prefix_cap,
            frame_rem: hard_prefix_cap,
            clamped_frame: false,
            clamped_eof: false,
            max_win_used: 0,
            win_capped_flag,
            skipped_out,
            skip_stream_cap,
            skipped_stream_bytes: 0,
            skipped_frames: 0,
            had_err: false,
        }
    }
}

impl<R: ZstdSkip> Drop for MultiZstdReader<R> {
    fn drop(&mut self) {
        if !self.had_err
            && self.max_win_used > 0
            && self.max_win_used <= 256 * 1024
            && let Some(fd) = self.frame_dec.take()
        {
            crate::sketch::return_tl_zstd_dec(fd);
        }
    }
}

impl<R: ZstdSkip> Read for MultiZstdReader<R> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        use ruzstd::decoding::BlockDecodingStrategy;
        if dst.is_empty() {
            return Ok(0);
        }
        loop {
            if let (Some(src), Some(fd)) = (self.active_src.as_mut(), self.frame_dec.as_mut()) {
                if self.frame_rem == Some(0) {
                    return Ok(0);
                }
                // Note: in `ruzstd 0.8.3`, `fd.can_collect()` returns `buffer.len().saturating_sub(clamped_win)`
                // while `!fd.is_finished()`, so it stays `0` across blocks until `buffer.len() > clamped_win`
                // (`>= 2.5 MiB` for stream clamping or `>= out_cap.max(131_072)` for prefix probes); and with
                // zero bytes drained, `buffer.len() == total_output_counter` resolves every RFC-8878 offset.
                while fd.can_collect() == 0 && !fd.is_finished() {
                    let strat = if self.clamped_frame {
                        BlockDecodingStrategy::UptoBlocks(1)
                    } else {
                        BlockDecodingStrategy::UptoBytes(dst.len().max(65_536))
                    };
                    if let Err(e) = fd.decode_blocks(&mut *src, strat) {
                        self.had_err = true;
                        return Err(io::Error::new(io::ErrorKind::InvalidData, e.to_string()));
                    }
                    if self.clamped_frame && !fd.is_finished() && fd.can_collect() > 0 {
                        let mut synth_eof: &[u8] = &[0x01, 0, 0, 0, 0, 0, 0];
                        let _ =
                            fd.decode_blocks(&mut synth_eof, BlockDecodingStrategy::UptoBlocks(1));
                        self.clamped_eof = true;
                        if self.hard_prefix_cap.is_none() {
                            crate::sketch::mark_stream_capped();
                            if let Some(ref fl) = self.win_capped_flag {
                                fl.set(true);
                            }
                        }
                        break;
                    }
                }
                let cap_dst = match self.frame_rem {
                    Some(rem) => dst.len().min(usize::try_from(rem).unwrap_or(usize::MAX)),
                    None => dst.len(),
                };
                match fd.read(&mut dst[..cap_dst]) {
                    Ok(n) if n > 0 => {
                        if let Some(ref mut rem) = self.frame_rem {
                            *rem = rem.saturating_sub(n as u64);
                        }
                        return Ok(n);
                    }
                    Ok(_) => {}
                    Err(e) => {
                        self.had_err = true;
                        return Err(e);
                    }
                }
                let r = self.active_src.take().expect("active_src");
                if self.max_win_used > 256 * 1024 {
                    self.frame_dec = None;
                }
                if self.clamped_eof || (self.hard_prefix_cap.is_some() && self.frame_rem == Some(0))
                {
                    return Ok(0);
                }
                self.inner = Some(r);
            }
            let Some(mut r) = self.inner.take() else { return Ok(0) };
            self.clamped_frame = false;
            self.clamped_eof = false;
            loop {
                let (mut hdr, mut got) = ([0u8; 18], 0usize);
                while got < 8 {
                    let n = r.read(&mut hdr[got..8]).inspect_err(|_| self.had_err = true)?;
                    if n == 0 {
                        break;
                    }
                    got += n;
                }
                if got == 0 {
                    self.inner = Some(r);
                    return Ok(0);
                }
                if got >= 5 && hdr[0..4] == [0x28, 0xb5, 0x2f, 0xfd] {
                    let desc = hdr[4];
                    let single = (desc & 0x20) != 0;
                    let fcs_len = match ((desc >> 6) as usize, single) {
                        (0, false) => 0,
                        (0, true) => 1,
                        (1, _) => 2,
                        (2, _) => 4,
                        _ => 8,
                    };
                    let need =
                        5 + usize::from(!single) + [0, 1, 2, 4][(desc & 3) as usize] + fcs_len;
                    while got < need {
                        let n = r.read(&mut hdr[got..need]).inspect_err(|_| self.had_err = true)?;
                        if n == 0 {
                            break;
                        }
                        got += n;
                    }
                }
                if got == 8
                    && (u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) & 0xFFFF_FFF0)
                        == 0x184D_2A50
                {
                    self.skipped_frames += 1;
                    if self.skipped_frames > 4096 {
                        self.had_err = true;
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "excessive zstd skippable frames",
                        ));
                    }
                    let skip = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as u64;
                    let mut rem_skip = skip;
                    if r.pos < r.len {
                        let avail = ((r.len - r.pos) as u64).min(rem_skip);
                        r.pos += avail as usize;
                        if r.pos == r.len {
                            (r.pos, r.len) = (0, 0);
                        }
                        rem_skip -= avail;
                    }
                    r.inner
                        .skip_zstd_bytes(
                            rem_skip,
                            self.skip_stream_cap,
                            &mut self.skipped_stream_bytes,
                        )
                        .inspect_err(|_| self.had_err = true)?;
                    if let Some(ref so) = self.skipped_out {
                        so.set(so.get().saturating_add(8 + skip));
                    }
                    continue;
                }
                let parsed =
                    check_zstd_window_32m(&hdr[..got]).inspect_err(|_| self.had_err = true)?;
                const STREAM_WIN_BUDGET: u64 = 2_883_584; // 2.75 MiB
                const CLAMPED_STREAM_OUT: u64 = 2_621_440; // 2.5 MiB (wd=0x5A)
                if let Some((hdr_len, win, has_dict)) = parsed {
                    let want_out = match self.hard_prefix_cap {
                        Some(_) => self.frame_rem,
                        None if !has_dict && win > STREAM_WIN_BUDGET => Some(CLAMPED_STREAM_OUT),
                        None => None,
                    };
                    if let Some(out_cap) = want_out
                        && !has_dict
                    {
                        // Floor at RFC 8878 `MAX_BLOCK_SIZE` (128 KiB; still <= 256 KiB for
                        // thread-local decoder reuse) so 128 KiB Arrow/Parquet blocks never
                        // trigger mid-block ring-buffer reallocation.
                        let wd = crate::sketch::zstd_min_wd_for(out_cap.max(131_072));
                        let clamped_win = crate::sketch::zstd_wd_to_window(wd);
                        if clamped_win < win {
                            let tail_n = got - hdr_len;
                            r.prefix[0..4].copy_from_slice(&[0x28, 0xb5, 0x2f, 0xfd]);
                            r.prefix[4] = hdr[4] & 0x04;
                            r.prefix[5] = wd;
                            r.prefix[6..6 + tail_n].copy_from_slice(&hdr[hdr_len..got]);
                            (r.pos, r.len) = (0, 6 + tail_n);
                            self.clamped_frame = true;
                            self.max_win_used = self.max_win_used.max(clamped_win);
                            break;
                        }
                    }
                    self.max_win_used = self.max_win_used.max(win);
                }
                r.prefix[..got].copy_from_slice(&hdr[..got]);
                (r.pos, r.len) = (0, got);
                break;
            }
            let mut fd = if self.max_win_used <= 256 * 1024 {
                self.frame_dec.take().unwrap_or_default()
            } else {
                self.frame_dec = None;
                ruzstd::decoding::FrameDecoder::new()
            };
            fd.init(&mut r).map_err(|e| {
                self.had_err = true;
                io::Error::new(io::ErrorKind::InvalidData, e.to_string())
            })?;
            self.frame_dec = Some(fd);
            self.active_src = Some(r);
        }
    }
}

/// Streaming UTF-16LE / UTF-16BE to UTF-8 transcoder handling odd-byte and surrogate seams.
pub(crate) struct Utf16ToUtf8Reader<R> {
    inner: R,
    is_le: bool,
    raw_buf: [u8; 8192],
    odd_byte: Option<u8>,
    high_surr: Option<u16>,
    out_buf: Vec<u8>,
    out_pos: usize,
    pub(crate) had_invalid_utf16: bool,
    pub(crate) had_eof_trunc: bool,
}

impl<R: Read> Utf16ToUtf8Reader<R> {
    pub(crate) fn new(inner: R, is_le: bool) -> Self {
        Self {
            inner,
            is_le,
            raw_buf: [0; 8192],
            odd_byte: None,
            high_surr: None,
            out_buf: Vec::with_capacity(12 * 1024),
            out_pos: 0,
            had_invalid_utf16: false,
            had_eof_trunc: false,
        }
    }
}

impl<R: Read> Read for Utf16ToUtf8Reader<R> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        while self.out_pos >= self.out_buf.len() {
            self.out_buf.clear();
            self.out_pos = 0;
            let start = usize::from(self.odd_byte.is_some());
            if let Some(b0) = self.odd_byte.take() {
                self.raw_buf[0] = b0;
            }
            let n = loop {
                match self.inner.read(&mut self.raw_buf[start..]) {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    res => break res?,
                }
            };
            let total = start + n;
            if n == 0 {
                if self.high_surr.take().is_some() || total == 1 {
                    self.had_eof_trunc = true;
                    self.out_buf.extend_from_slice("\u{FFFD}".as_bytes());
                }
                if self.out_buf.is_empty() {
                    return Ok(0);
                }
                break;
            }
            let even = total & !1;
            if total & 1 == 1 {
                self.odd_byte = Some(self.raw_buf[total - 1]);
            }
            let mut ch_tmp = [0u8; 4];
            for &pair in self.raw_buf[..even].as_chunks::<2>().0 {
                let u =
                    if self.is_le { u16::from_le_bytes(pair) } else { u16::from_be_bytes(pair) };
                if let Some(hi) = self.high_surr.take() {
                    if (0xDC00..=0xDFFF).contains(&u) {
                        let cp =
                            0x10000 + (((u32::from(hi) - 0xD800) << 10) | (u32::from(u) - 0xDC00));
                        if let Some(c) = char::from_u32(cp) {
                            self.out_buf.extend_from_slice(c.encode_utf8(&mut ch_tmp).as_bytes());
                            continue;
                        }
                    }
                    self.had_invalid_utf16 = true;
                    self.out_buf.extend_from_slice("\u{FFFD}".as_bytes());
                }
                if (0xD800..=0xDBFF).contains(&u) {
                    self.high_surr = Some(u);
                } else if (0xDC00..=0xDFFF).contains(&u) {
                    self.had_invalid_utf16 = true;
                    self.out_buf.extend_from_slice("\u{FFFD}".as_bytes());
                } else if let Some(c) = char::from_u32(u32::from(u)) {
                    self.out_buf.extend_from_slice(c.encode_utf8(&mut ch_tmp).as_bytes());
                }
            }
        }
        let take = (self.out_buf.len() - self.out_pos).min(dst.len());
        dst[..take].copy_from_slice(&self.out_buf[self.out_pos..self.out_pos + take]);
        self.out_pos += take;
        Ok(take)
    }
}

/// Normalizes classic CR-only (`\r`) streams to `\n`, collapsing `\r\n` across chunk seams.
pub(crate) struct CrToLfReader<R> {
    pub(crate) inner: R,
    pub(crate) skip_lf: bool,
}

impl<R: Read> Read for CrToLfReader<R> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        loop {
            let n = self.inner.read(dst)?;
            if n == 0 {
                return Ok(0);
            }
            let mut w = 0usize;
            for i in 0..n {
                let b = dst[i];
                if self.skip_lf {
                    self.skip_lf = false;
                    if b == b'\n' {
                        continue;
                    }
                }
                if b == b'\r' {
                    dst[w] = b'\n';
                    self.skip_lf = true;
                } else {
                    dst[w] = b;
                }
                w += 1;
            }
            if w > 0 {
                return Ok(w);
            }
        }
    }
}

#[inline]
pub(crate) fn is_cr_only_peek(head: &[u8], full_peek_cap: usize) -> bool {
    let probe =
        if head.len() >= full_peek_cap { head.strip_suffix(b"\r").unwrap_or(head) } else { head };
    !probe.is_empty()
        && memchr::memchr(b'\n', probe).is_none()
        && memchr::memchr(b'\r', probe).is_some()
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

#[inline]
fn floor_utf8_bytes(b: &[u8], idx: usize) -> usize {
    if idx >= b.len() {
        return b.len();
    }
    (0..=idx).rev().find(|&i| (b[i] & 0xC0) != 0x80).unwrap_or(0)
}

#[derive(Clone)]
struct FixedStr {
    len: u8,
    buf: [u8; 148],
}

impl Default for FixedStr {
    fn default() -> Self {
        Self { len: 0, buf: [0; 148] }
    }
}

impl FixedStr {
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
    min_str: FixedStr,
    max_str: FixedStr,
    max_cell_bytes: usize,
    has_leading_zero_id: bool,
    has_nonfinite: bool,
    hll: Option<Box<Hll10>>,
}

#[inline]
fn is_iso_date_or_ts(tb: &[u8]) -> bool {
    if tb.len() < 10
        || tb[4] != b'-'
        || tb[7] != b'-'
        || !tb[0..4].iter().all(u8::is_ascii_digit)
        || !tb[5..7].iter().all(u8::is_ascii_digit)
        || !tb[8..10].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let mm = (tb[5] - b'0') * 10 + (tb[6] - b'0');
    let dd = (tb[8] - b'0') * 10 + (tb[9] - b'0');
    if !(1..=12).contains(&mm) || !(1..=31).contains(&dd) {
        return false;
    }
    tb.len() == 10 || (tb.len() >= 16 && matches!(tb[10], b'T' | b't' | b' ') && tb[13] == b':')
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
            self.observe_unescaped_bytes(inner, true, track_hll);
        } else {
            self.observe_unescaped_bytes(raw_cell, false, track_hll);
        }
    }

    #[cold]
    fn observe_escaped_quoted(&mut self, inner: &[u8], track_hll: bool) {
        let (mut unescaped, mut k) = (Vec::with_capacity(inner.len()), 0usize);
        while k < inner.len() {
            unescaped.push(inner[k]);
            k += if inner[k] == b'"' && inner.get(k + 1) == Some(&b'"') { 2 } else { 1 };
        }
        self.observe_unescaped_bytes(&unescaped, true, track_hll);
    }

    #[inline(always)]
    fn observe_unescaped_bytes(&mut self, b: &[u8], was_quoted: bool, track_hll: bool) {
        self.max_cell_bytes = self.max_cell_bytes.max(b.len());
        let tb = b.trim_ascii();
        if tb.is_empty() {
            self.null_empty += 1;
            return;
        }
        if matches!(tb, b"N/A" | b"n/a" | b"NA" | b"null" | b"NULL" | b"None" | b"none")
            || matches!(tb, b"nan" | b"NaN" | b"NAN" | b"-" | b"--" | b"#N/A" | b"nil")
        {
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

        if was_quoted && tb.len() >= 2 && tb[0] == b'0' && tb[1..].iter().all(u8::is_ascii_digit) {
            self.string_other += 1;
            return self.record_str_minmax(tb);
        }

        let inf_body = tb.strip_prefix(b"+").or_else(|| tb.strip_prefix(b"-")).unwrap_or(tb);
        if inf_body.eq_ignore_ascii_case(b"inf") || inf_body.eq_ignore_ascii_case(b"infinity") {
            self.float_ok += 1;
            self.has_nonfinite = true;
            return;
        }

        if matches!(tb[0], b'0'..=b'9' | b'+' | b'-' | b'.') {
            if tb[0].is_ascii_digit() && is_iso_date_or_ts(tb) {
                self.iso_date_ok += 1;
                return self.record_str_minmax(tb);
            }
            match fast_parse_number(tb) {
                ParsedNum::Int(iv) => {
                    if !was_quoted && tb.len() >= 2 && tb[0] == b'0' && tb[1].is_ascii_digit() {
                        self.has_leading_zero_id = true;
                    }
                    (self.int_ok, self.float_ok) = (self.int_ok + 1, self.float_ok + 1);
                    fold_opt(&mut self.min_int, Some(iv), i64::min);
                    fold_opt(&mut self.max_int, Some(iv), i64::max);
                    return;
                }
                ParsedNum::Float(fv) => {
                    self.float_ok += 1;
                    fold_opt(&mut self.min_num, Some(fv), f64::min);
                    fold_opt(&mut self.max_num, Some(fv), f64::max);
                    return;
                }
                ParsedNum::NonFinite => {
                    self.float_ok += 1;
                    self.has_nonfinite = true;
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
        let tb = if tb.len() > 148 { &tb[..floor_utf8_bytes(tb, 148)] } else { tb };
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
        self.has_leading_zero_id |= other.has_leading_zero_id;
        self.has_nonfinite |= other.has_nonfinite;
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
    NonFinite,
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

    let fallback_f64 =
        |raw: &[u8]| match core::str::from_utf8(raw).ok().and_then(|s| s.parse::<f64>().ok()) {
            Some(v) if v.is_finite() => ParsedNum::Float(v),
            Some(_) => ParsedNum::NonFinite,
            None => ParsedNum::NotNum,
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

fn clamp_csv_sample_cell(raw: &[u8], row_q: bool, max_chars: usize) -> String {
    if raw.len() <= 512 {
        let disp = if row_q { unquote_csv_cell(raw) } else { String::from_utf8_lossy(raw) };
        return clamp_cell_str(&disp, max_chars);
    }
    if row_q && raw.len() >= 2 && raw[0] == b'"' && raw[raw.len() - 1] == b'"' {
        let inner = &raw[1..raw.len() - 1];
        let mut esc_pairs = 0usize;
        let mut k = 0usize;
        while let Some(rel) = memchr::memchr(b'"', &inner[k..]) {
            let p = k + rel;
            if inner.get(p + 1) == Some(&b'"') {
                esc_pairs += 1;
                k = p + 2;
            } else {
                k = p + 1;
            }
        }
        let orig_bytes = inner.len() - esc_pairs;
        let pfx = crate::sys::trim_utf8_trunc(&inner[..inner.len().min(256)], inner.len() > 256);
        let pfx_str = String::from_utf8_lossy(pfx);
        let unq =
            if pfx.contains(&b'"') { Cow::Owned(pfx_str.replace("\"\"", "\"")) } else { pfx_str };
        return crate::sys::clamp_cell_with_byte_len(&unq, max_chars, orig_bytes);
    }
    crate::sys::clamp_bytes_lossy(raw, max_chars, raw.len())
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
    sample_cap: usize,
    track_hll: bool,
    ragged_emitted: u8,
}

impl CsvTableAcc {
    fn new(track_hll: bool) -> Self {
        let sample_cap = current_sample_cap();
        Self {
            expected_ncols: 0,
            profiles: Vec::new(),
            sample_rows: Vec::with_capacity(sample_cap.min(8)),
            sample_cap,
            track_hll,
            ragged_emitted: 0,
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
        let collect_sample =
            self.sample_rows.len() < self.sample_cap && ncols == self.expected_ncols;
        let mut srow =
            if collect_sample { Vec::with_capacity(self.profiles.len()) } else { Vec::new() };

        let mut start = 0usize;
        for (idx, &dpos) in
            delims.iter().chain(core::iter::once(&row.len())).take(self.profiles.len()).enumerate()
        {
            let cell_raw = &row[start..dpos];
            self.profiles[idx].observe(cell_raw, row_q, self.track_hll);
            if collect_sample {
                srow.push(clamp_csv_sample_cell(cell_raw, row_q, 40));
            }
            start = dpos + 1;
        }
        if ncols < self.profiles.len() {
            for p in &mut self.profiles[ncols..] {
                p.null_empty += 1;
            }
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
            && self.ragged_emitted < 3
        {
            self.ragged_emitted += 1;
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
            let col_loc = || format!("column:{}", p.name);
            let mut warn_col = |code, msg| hazards.push(DataHazard::warn(code, col_loc(), msg));
            if (dtype == "int64" || dtype == "float64") && p.sentinel_nulls > 0 {
                let ex = p.sentinel_example.as_deref().unwrap_or("N/A");
                warn_col(
                    "TYPE_DRIFT_SENTINEL",
                    format!(
                        "{} string null sentinel(s) (e.g. `{ex}`) inside numeric `{dtype}` column",
                        p.sentinel_nulls
                    ),
                );
            } else if dtype == "utf8"
                && p.float_ok > 0
                && p.string_other > 0
                && p.float_ok * 5 >= p.non_null * 4
            {
                warn_col(
                    "TYPE_DRIFT_SENTINEL",
                    format!(
                        "mostly numeric column ({}/{}) polluted by {} non-numeric string value(s)",
                        p.float_ok, p.non_null, p.string_other
                    ),
                );
            }
            if p.has_nonfinite {
                warn_col(
                    "NONFINITE_NUMBER",
                    format!(
                        "non-finite IEEE-754 float (`Infinity` or exponent overflow) in column `{}`",
                        p.name
                    ),
                );
            }
            if dtype == "int64" && p.has_leading_zero_id {
                warn_col(
                    "LEADING_ZERO_ID",
                    format!(
                        "leading-zero digits in integer column `{}` (e.g. ZIP/account code) — read as string to preserve leading zeros",
                        p.name
                    ),
                );
            }
            if p.max_cell_bytes >= 4096 {
                warn_col(
                    "WIDE_CELL_TRAP",
                    format!(
                        "cell width up to {} bytes — exclude or truncate `{}` in broad queries",
                        p.max_cell_bytes, p.name
                    ),
                );
            }

            let nulls = p.null_empty + p.sentinel_nulls;
            let null_pct = (sampled_rows > 0)
                .then_some(((nulls as f64 * 100.0) / (sampled_rows as f64)).min(100.0));
            let (min_val, max_val) = if dtype == "int64" {
                (p.min_int.map(|v| v.to_string()), p.max_int.map(|v| v.to_string()))
            } else if dtype == "float64" {
                let (mut mn, mut mx) = (p.min_num, p.max_num);
                fold_opt(&mut mn, p.min_int.map(|v| v as f64), f64::min);
                fold_opt(&mut mx, p.max_int.map(|v| v as f64), f64::max);
                (mn.map(format_clean_f64), mx.map(format_clean_f64))
            } else if p.has_str_minmax && p.float_ok == 0 && p.bool_ok == 0 {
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
                    .then(|| p.hll.as_ref().map(|h| h.estimate().min(sampled_rows)))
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

#[derive(Default)]
pub(crate) struct SeamHazards {
    pub(crate) hz: ByteHazards,
    utf8_rem: [u8; 3],
    utf8_rem_len: usize,
    prev_cr: bool,
}

impl SeamHazards {
    #[inline]
    pub(crate) fn feed(&mut self, slice: &[u8], abs_off: u64) {
        let (hz_c, (nr, nrl)) = scan_byte_hazards_with_seam(
            slice,
            abs_off,
            &self.utf8_rem[..self.utf8_rem_len],
            true,
            self.prev_cr,
        );
        (self.utf8_rem, self.utf8_rem_len, self.prev_cr) = (nr, nrl, slice.last() == Some(&b'\r'));
        self.hz.merge(&hz_c);
    }

    #[inline]
    pub(crate) fn finish_eof(&mut self, end_off: u64) {
        if self.utf8_rem_len > 0 {
            self.hz
                .first_invalid_utf8_off
                .get_or_insert(end_off.saturating_sub(self.utf8_rem_len as u64));
            self.hz.invalid_utf8_count += 1;
        }
    }
}

fn scan_unterminated_csv_row(
    row: &[u8],
    delim: u8,
    delims: &mut Vec<usize>,
) -> (usize, bool, bool) {
    delims.clear();
    let (mut total_delims, mut in_q, mut has_q) = (0usize, false, false);
    for (i, &b) in row.iter().enumerate() {
        if b == b'"' {
            (in_q, has_q) = (!in_q, true);
        } else if !in_q && b == delim {
            total_delims += 1;
            if delims.len() < MAX_CSV_COLS {
                delims.push(i);
            }
        }
    }
    (total_delims, in_q, has_q)
}

type EofTailRow<'a> = (&'a [u8], &'a [usize], usize, bool, bool);

#[derive(Default)]
struct CsvChunkFramer {
    carry: Vec<u8>,
    delims: Vec<usize>,
    seam: SeamHazards,
    last_unclosed: bool,
    quote_count: u64,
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
        self.seam.feed(slice, abs_off);
        let keep_tail = |rest: &[u8], carry: &mut Vec<u8>| -> bool {
            (rest.len() <= max_carry).then(|| carry.extend_from_slice(rest)).is_some()
        };
        if self.carry.is_empty() {
            let (consumed, in_q, q_n) =
                scan_csv_records_reuse_q(slice, delim, false, &mut self.delims, &mut on_row);
            self.quote_count += q_n;
            self.last_unclosed = in_q;
            keep_tail(&slice[consumed..], &mut self.carry)
        } else if !self.last_unclosed
            && memchr::memchr(b'"', &self.carry).is_none()
            && let Some(nl) = memchr::memchr(b'\n', slice)
            && memchr::memchr(b'"', &slice[..=nl]).is_none()
        {
            if self.carry.len() + nl + 1 > max_carry {
                self.quote_count += count_quotes_simd(&slice[nl + 1..]);
                return false;
            }
            self.carry.extend_from_slice(&slice[..=nl]);
            let _ =
                scan_csv_records_reuse_q(&self.carry, delim, false, &mut self.delims, &mut on_row);
            self.clear_carry();
            let rest = &slice[nl + 1..];
            let (consumed, in_q, q_n) =
                scan_csv_records_reuse_q(rest, delim, false, &mut self.delims, &mut on_row);
            self.quote_count += q_n;
            self.last_unclosed = in_q;
            keep_tail(&rest[consumed..], &mut self.carry)
        } else {
            self.quote_count += count_quotes_simd(slice);
            if self.carry.len() > max_carry {
                return false;
            }
            self.carry.extend_from_slice(slice);
            let (consumed, in_q, _) =
                scan_csv_records_reuse_q(&self.carry, delim, false, &mut self.delims, &mut on_row);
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
        self.seam.finish_eof(end_off);
        let tail_row = self.carry.strip_suffix(b"\r").unwrap_or(&self.carry);
        if tail_row.is_empty() {
            return None;
        }
        let (total_delims, in_q, has_q) =
            scan_unterminated_csv_row(tail_row, delim, &mut self.delims);
        Some((tail_row, &self.delims, total_delims, in_q || self.last_unclosed, has_q))
    }
}

pub fn xray_csv_file(path: &Path, delim_hint: u8, full_scan: bool) -> io::Result<DatasetXray> {
    let (file, stamp) = open_regular_ro(path)?;
    xray_csv_opened(path, &file, &stamp, delim_hint, full_scan)
}

pub fn xray_csv_opened(
    path: &Path,
    mut file: &std::fs::File,
    stamp: &FileStamp,
    delim_hint: u8,
    full_scan: bool,
) -> io::Result<DatasetXray> {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("csv").to_string();
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    let explicit_delim = ext.eq_ignore_ascii_case("tsv")
        || ext.eq_ignore_ascii_case("tab")
        || ext.eq_ignore_ascii_case("psv");
    let mut peek16k = [0u8; 16_384];
    let n_peek = pread_full(file, &mut peek16k, 0)?;
    let peek = &peek16k[..n_peek];
    if detect_utf16_bom(peek).is_some() || is_cr_only_peek(peek, peek16k.len()) {
        return run_special_capped_file(file, stamp.size, full_scan, |r, exact, cap| {
            xray_csv_streaming_with_cap(
                path.display().to_string(),
                stem,
                stamp.size,
                r,
                explicit_delim.then_some(delim_hint),
                exact,
                cap,
            )
        });
    }

    let delim = if explicit_delim {
        delim_hint
    } else {
        let peek_body = peek.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(peek);
        sniff_csv_delimiter_ext(peek_body, true).unwrap_or(delim_hint)
    };

    if full_scan
        && stamp.size >= PARALLEL_CSV_MIN_BYTES
        && let Some(xr) = xray_csv_parallel_full(path, file, stamp, delim)?
    {
        return Ok(xr);
    }
    if full_scan || stamp.size <= (WINDOW_BYTES * 3) as u64 {
        Seek::seek(&mut file, SeekFrom::Start(0))?;
        return xray_csv_streaming(
            path.display().to_string(),
            stem,
            stamp.size,
            &mut file,
            Some(delim),
            true,
        );
    }

    let (head, mid, tail, hz_bytes) = read_three_windows(file, stamp.size)?;
    let mut hazards = Vec::new();
    let (head_body, start_head) = strip_utf8_bom(&head, &mut hazards);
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
            let (consumed, unclosed) =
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
            if win_name == "tail" {
                if unclosed {
                    hazards.push(DataHazard::err(
                        "UNCLOSED_QUOTE",
                        "tail",
                        "unclosed CSV double-quote reaches end of file",
                    ));
                } else if consumed < aligned.len() && !acc.profiles.is_empty() {
                    let rem =
                        aligned[consumed..].strip_suffix(b"\r").unwrap_or(&aligned[consumed..]);
                    if !rem.is_empty() {
                        let mut dvec = Vec::new();
                        let (td, in_q, rq) = scan_unterminated_csv_row(rem, delim, &mut dvec);
                        if in_q {
                            hazards.push(DataHazard::err(
                                "UNCLOSED_QUOTE",
                                "tail",
                                "unclosed CSV double-quote reaches end of file",
                            ));
                        }
                        sampled_rows += 1;
                        sampled_row_bytes += rem.len() as u64;
                        acc.observe_row_hazards(rem, &dvec, td, rq, 0, &mut hazards);
                    }
                }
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
    quote_count: u64,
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

#[cfg(windows)]
pub(crate) fn reopen_worker_pool(
    path: &Path,
    stamp: &FileStamp,
    n: usize,
) -> Option<Vec<std::fs::File>> {
    (0..n).map(|_| crate::sys::reopen_for_worker(path, stamp)).collect()
}

pub(crate) fn run_512k_pool<'env, I, T, F>(
    items: impl IntoIterator<Item = I>,
    f: F,
) -> io::Result<Option<Vec<T>>>
where
    I: Send + 'env,
    T: Send + 'env,
    F: Fn(I) -> io::Result<T> + Sync + 'env,
{
    let f_ref = &f;
    let scap = crate::sketch::current_sample_cap();
    std::thread::scope(|scope| {
        let handles = items
            .into_iter()
            .map(|it| {
                std::thread::Builder::new().stack_size(512 * 1024).spawn_scoped(scope, move || {
                    let _g = crate::sketch::SampleCapGuard::set(scap);
                    f_ref(it)
                })
            })
            .collect();
        collect_scoped(handles)
    })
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
    let (mut hdr_search, mut hdr_rel_end, mut leading_blank_lines) = (0usize, None, 0u64);
    while hdr_search < head_body.len() {
        let Some(rel) = first_csv_record_end(&head_body[hdr_search..], false) else { break };
        let line = &head_body[hdr_search..hdr_search + rel];
        let body = line.strip_suffix(b"\n").unwrap_or(line);
        let body = body.strip_suffix(b"\r").unwrap_or(body);
        hdr_search += rel;
        if !body.is_empty() {
            hdr_rel_end = Some(hdr_search);
            break;
        }
        leading_blank_lines += 1;
    }
    let Some(hdr_rel_end) = hdr_rel_end else { return Ok(None) };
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
        .enumerate()
        .map(|(i, p)| {
            core::mem::size_of::<ColProfile>()
                + if i < MAX_HLL_COLS { 1024 } else { 0 }
                + p.name.capacity()
        })
        .sum();
    let max_by_prof = ((1536 * 1024) / prof_vec_bytes.max(1)).min(6);
    if max_by_prof < 2 {
        return Ok(None);
    }
    let n_workers = crate::sys::effective_worker_threads(
        max_by_prof,
        usize::try_from(data_bytes / (WINDOW_BYTES as u64))
            .unwrap_or(usize::MAX)
            .clamp(1, max_by_prof),
    );
    if n_workers <= 1 {
        return Ok(None);
    }

    #[cfg(windows)]
    let Some(win_files) = reopen_worker_pool(path, stamp, n_workers) else { return Ok(None) };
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

    let mut probe_buf = vec![0u8; 64 * 1024];
    let mut spec_bounds = vec![data_off; n_workers + 1];
    spec_bounds[n_workers] = file_size;
    for k in 1..n_workers {
        spec_bounds[k] =
            find_first_unquoted_record_after_buf(file, raw_s[k], file_size, false, &mut probe_buf)?
                .max(spec_bounds[k - 1]);
    }

    let expected_ncols = base_acc.expected_ncols;
    let sample_cap = base_acc.sample_cap;
    let run_stripe = |wfile: &std::fs::File,
                      b0: u64,
                      b1: u64,
                      profiles_seed: Vec<ColProfile>,
                      speculative: bool|
     -> io::Result<CsvWorkerOut> {
        let wacc = CsvTableAcc {
            expected_ncols,
            profiles: profiles_seed,
            sample_rows: Vec::with_capacity(sample_cap.min(8)),
            sample_cap,
            track_hll: true,
            ragged_emitted: 0,
        };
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
            let ok = framer.feed_chunk(&buf[..got], pos, delim, 512 * 1024, |r, d, td, rq| {
                out.push_row(r, d, td, rq);
            });
            pos += got as u64;
            if !ok {
                out.overflow_2m = true;
                if speculative {
                    while pos < b1 {
                        let rem = pread_full(
                            wfile,
                            &mut buf[..((b1 - pos).min(WORKER_BUF_BYTES as u64)) as usize],
                            pos,
                        )?;
                        if rem == 0 {
                            break;
                        }
                        framer.quote_count += count_quotes_simd(&buf[..rem]);
                        pos += rem as u64;
                    }
                }
                break;
            }
        }
        out.quote_count = framer.quote_count;
        if !out.overflow_2m
            && (b1 == file_size || early_eof)
            && let Some((tr, d, td, unc, rq)) = framer.finish_eof(pos, delim)
        {
            out.unclosed_eof = unc;
            out.push_row(tr, d, td, rq);
        }
        out.hz = framer.seam.hz;
        Ok(out)
    };

    let spawn_stripes = |idxs: &[usize], bnds: &[u64], spec: bool| {
        run_512k_pool(idxs.iter().copied(), |w| {
            #[cfg(windows)]
            let wfile = &win_files[w];
            #[cfg(not(windows))]
            let wfile = file;
            run_stripe(wfile, bnds[w], bnds[w + 1], base_acc.profiles.clone(), spec)
        })
    };
    let all_idxs: Vec<usize> = (0..n_workers).collect();
    let Some(mut worker_outs) = spawn_stripes(&all_idxs, &spec_bounds, true)? else {
        return Ok(None);
    };

    // Verify speculative even-quote-parity boundaries BEFORE checking `overflow_2m`: a stripe
    // split inside a multiline quoted cell flips quote parity and can exceed 2 MiB speculatively.
    let mut cum_q = vec![0u64; n_workers + 1];
    for k in 1..=n_workers {
        cum_q[k] = cum_q[k - 1] + worker_outs[k - 1].quote_count;
    }
    if (1..n_workers).any(|k| spec_bounds[k] < file_size && (cum_q[k] & 1) != 0) {
        let mut true_bounds = vec![data_off; n_workers + 1];
        true_bounds[n_workers] = file_size;
        for k in 1..n_workers {
            true_bounds[k] = if true_bounds[k - 1] > spec_bounds[k] {
                true_bounds[k - 1]
            } else if (cum_q[k] & 1) == 0 {
                spec_bounds[k]
            } else {
                find_first_unquoted_record_after_buf(
                    file,
                    spec_bounds[k],
                    file_size,
                    true,
                    &mut probe_buf,
                )?
                .max(true_bounds[k - 1])
            };
        }
        drop(probe_buf);
        let redo: Vec<usize> = (0..n_workers)
            .filter(|&w| {
                (true_bounds[w], true_bounds[w + 1]) != (spec_bounds[w], spec_bounds[w + 1])
            })
            .collect();
        let Some(repaired) = spawn_stripes(&redo, &true_bounds, false)? else {
            return Ok(None);
        };
        for (w, out_w) in redo.into_iter().zip(repaired) {
            worker_outs[w] = out_w;
        }
    } else {
        drop(probe_buf);
    }
    if worker_outs.iter().any(|w| w.overflow_2m) {
        return Ok(None);
    }

    let (mut cum_raw, mut total_data_rows, mut ragged_emitted, mut emitted_unclosed) =
        (1 + leading_blank_lines, 0u64, 0usize, false);
    for wo in worker_outs {
        hz_bytes.merge(&wo.hz);
        base_acc.sample_rows.extend(
            wo.acc
                .sample_rows
                .into_iter()
                .take(sample_cap.saturating_sub(base_acc.sample_rows.len())),
        );
        let push_eof_unclosed = |emitted: &mut bool, hz: &mut Vec<DataHazard>| {
            if !core::mem::replace(emitted, true) {
                hz.push(DataHazard::err(
                    "UNCLOSED_QUOTE",
                    "eof",
                    "unclosed CSV double-quote at end of stream",
                ));
            }
        };
        for (rel_rec, ncols) in wo.ragged {
            if wo.unclosed_eof && rel_rec == wo.raw_records {
                push_eof_unclosed(&mut emitted_unclosed, &mut hazards);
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
        if wo.unclosed_eof {
            push_eof_unclosed(&mut emitted_unclosed, &mut hazards);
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

pub fn xray_compressed_opened(
    path: &Path,
    mut file: &std::fs::File,
    stamp: &FileStamp,
    is_gzip: bool,
    full_scan: bool,
) -> Result<DatasetXray, InspectError> {
    let label = path.display().to_string();
    Seek::seek(&mut file, SeekFrom::Start(0))?;
    let mut comp_consumed = 0u64;
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("dataset").to_string();
    let counted_in = CountingReader {
        inner: io::BufReader::with_capacity(64 * 1024, file),
        bytes: &mut comp_consumed,
    };

    let zstd_win_capped = std::rc::Rc::new(std::cell::Cell::new(false));
    let zstd_skipped = std::rc::Rc::new(std::cell::Cell::new(0u64));
    let mut xray = if is_gzip {
        xray_compressed_stream(
            &label,
            &stem,
            stamp.size,
            MultiGzDecoder::new(counted_in),
            full_scan,
        )?
    } else {
        let zs = MultiZstdReader::new_full(
            BoundedZstdFile { inner: counted_in, file_len: stamp.size },
            None,
            None,
            Some(zstd_win_capped.clone()),
            Some(zstd_skipped.clone()),
        );
        xray_compressed_stream(&label, &stem, stamp.size, zs, full_scan)?
    };
    if zstd_win_capped.get() {
        if let Some(tbl) = xray.tables.first_mut() {
            tbl.row_count_exact = false;
        }
        if full_scan && !xray.hazards.iter().any(|h| h.code == "TRUNCATED_TRAILER") {
            xray.hazards.push(DataHazard::warn(
                "TRUNCATED_TRAILER",
                "zstd_window",
                "ZSTD frame window exceeds 2.75 MiB streaming budget — sampled first 2.5 MiB to bound RAM < 12 MiB",
            ));
        }
    }

    if xray.tables.first().is_some_and(|t| !t.row_count_exact) {
        let data_file_bytes = stamp.size.saturating_sub(zstd_skipped.get());
        scale_sampled_row_count(&mut xray, data_file_bytes, comp_consumed);
    }
    Ok(xray)
}

pub fn xray_compressed_stream<R: Read>(
    label: &str,
    stem: &str,
    file_bytes: u64,
    mut rdr: R,
    full_scan: bool,
) -> Result<DatasetXray, InspectError> {
    const CAP: u64 = 16 * 1024 * 1024;
    let _cap_guard = crate::sketch::StreamCapGuard::arm();
    let mut peek = [0u8; 4096];
    let (n_peek, peek_eof, mut peek_err) = read_peek_buf(&mut rdr, &mut peek);
    let head = &peek[..n_peek];
    let inner_name = strip_comp_ext(label);
    let inner_path = Path::new(inner_name);
    let is_win32m_err = peek_err.as_ref().is_some_and(|e| e.to_string().contains("32 MiB"));
    let has_peek_err = peek_err.is_some();

    let (is_jsonl, delim) = match classify_file_format(inner_path, head, &[]) {
        FormatClassification::HandoffZlog { reason } => {
            return Err(InspectError::HandoffZlog { reason });
        }
        FormatClassification::RefuseUnsupported { kind, reason } => {
            return Err(InspectError::RefuseUnsupported { kind, reason });
        }
        FormatClassification::Parquet
        | FormatClassification::Sqlite
        | FormatClassification::DuckDb
        | FormatClassification::ArrowIpcFile
        | FormatClassification::ArrowIpcStream
        | FormatClassification::GzipWrapped
        | FormatClassification::ZstdWrapped => {
            return Err(InspectError::RefuseUnsupported {
                kind: "compressed_binary",
                reason: "random-access binary dataset or nested archive wrapped in `.gz`/`.zst` cannot be zero-scan seeked — decompress first",
            });
        }
        FormatClassification::Jsonl => {
            if is_win32m_err {
                return Err(InspectError::Io(peek_err.take().unwrap()));
            }
            (true, b'\n')
        }
        FormatClassification::Csv { delim } => {
            if is_win32m_err {
                return Err(InspectError::Io(peek_err.take().unwrap()));
            }
            (false, delim)
        }
    };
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

    let mut xr = if has_peek_err {
        run_on(&mut io::Cursor::new(head), false, None)?
    } else {
        let mut chained =
            io::Cursor::new(head).chain(rdr.take(if peek_eof { 0 } else { u64::MAX }));
        run_on(&mut chained, full_scan, sample_cap)?
    };

    if has_peek_err {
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
    if crate::sketch::is_stream_capped() {
        if let Some(tbl) = xr.tables.first_mut() {
            tbl.row_count_exact = false;
        }
        if full_scan && !xr.hazards.iter().any(|h| h.code == "TRUNCATED_TRAILER") {
            xr.hazards.push(DataHazard::warn(
                "TRUNCATED_TRAILER",
                "zstd_window",
                "ZSTD frame window exceeds 2.75 MiB streaming budget — sampled first 2.5 MiB to bound RAM < 12 MiB",
            ));
        }
    }
    Ok(xr)
}

pub(crate) fn scale_sampled_row_count(xr: &mut DatasetXray, file_size: u64, consumed: u64) {
    if file_size > 0
        && consumed > 0
        && consumed < file_size
        && let Some(tbl) = xr.tables.first_mut()
        && let Some(sr) = tbl.row_count
    {
        tbl.row_count =
            Some((((sr as f64) * (file_size as f64) / (consumed as f64)).round() as u64).max(sr));
        tbl.row_count_exact = false;
    }
}

pub(crate) fn read_capped_stream<R: Read + ?Sized>(
    reader: &mut R,
    buf: &mut [u8],
    sample_cap: Option<u64>,
    mut on_chunk: impl FnMut(&[u8]) -> bool,
) -> io::Result<(u64, bool)> {
    let (mut raw_seen, mut saw_err) = (0u64, false);
    loop {
        let max_want = match sample_cap {
            Some(cap) if raw_seen > cap => break,
            Some(cap) => ((cap + 1 - raw_seen).min(buf.len() as u64)) as usize,
            None => buf.len(),
        };
        match reader.read(&mut buf[..max_want]) {
            Ok(0) => break,
            Ok(n) => {
                raw_seen += n as u64;
                if !on_chunk(&buf[..n]) {
                    break;
                }
            }
            Err(e)
                if e.kind() == io::ErrorKind::InvalidData && e.to_string().contains("32 MiB") =>
            {
                return Err(e);
            }
            Err(_) => {
                saw_err = true;
                break;
            }
        }
    }
    Ok((raw_seen, saw_err))
}

pub(crate) fn run_decoded_utf8_stream<R: Read + ?Sized>(
    reader: &mut R,
    f: impl FnOnce(&[u8], &mut dyn Read, bool, Vec<DataHazard>) -> io::Result<DatasetXray>,
) -> io::Result<DatasetXray> {
    let mut peek = [0u8; 16384];
    let (n_peek, peek_eof, peek_err_opt) = read_peek_buf(reader, &mut peek);
    let peek_err = match peek_err_opt {
        Some(e) if e.to_string().contains("32 MiB") => return Err(e),
        Some(_) => true,
        None => false,
    };
    let head = &peek[..n_peek];
    let mut pre_hazards = Vec::new();
    if let Some(is_le) = detect_utf16_bom(head) {
        pre_hazards.push(DataHazard::warn(
            "BOM_PREFIX",
            "offset:0",
            if is_le {
                "UTF-16LE BOM (`FF FE`) — transcoded to UTF-8 for inspection"
            } else {
                "UTF-16BE BOM (`FE FF`) — transcoded to UTF-8 for inspection"
            },
        ));
        let mut u16_rdr = Utf16ToUtf8Reader::new(
            io::Cursor::new(head.get(2..).unwrap_or(&[])).chain(reader.take(if peek_eof {
                0
            } else {
                u64::MAX
            })),
            is_le,
        );
        let mut u8_peek = [0u8; 16384];
        let (nu8, u8_eof, u8_err) = read_peek_buf(&mut u16_rdr, &mut u8_peek);
        if let Some(ref e) = u8_err
            && e.to_string().contains("32 MiB")
        {
            return Err(u8_err.unwrap());
        }
        let u8_head = &u8_peek[..nu8];
        let mut xr = if peek_err || u8_err.is_some() {
            f(u8_head, &mut io::Cursor::new(u8_head), true, pre_hazards)?
        } else {
            let mut chain_u8 = io::Cursor::new(u8_head).chain((&mut u16_rdr).take(if u8_eof {
                0
            } else {
                u64::MAX
            }));
            f(u8_head, &mut chain_u8, false, pre_hazards)?
        };
        let reached_eof = xr.tables.first().is_some_and(|t| t.row_count_exact);
        if (u16_rdr.had_invalid_utf16 || (reached_eof && u16_rdr.had_eof_trunc))
            && !xr.hazards.iter().any(|h| h.code == "INVALID_UTF8")
        {
            xr.hazards.push(DataHazard::err(
                "INVALID_UTF8",
                "utf16",
                "unpaired surrogate or truncated UTF-16 code unit encountered",
            ));
        }
        return Ok(xr);
    }
    let mut chained = io::Cursor::new(head).chain(reader.take(if peek_eof { 0 } else { u64::MAX }));
    f(head, &mut chained, peek_err, pre_hazards)
}

pub(crate) fn run_special_capped_file(
    mut file: &std::fs::File,
    size: u64,
    full_scan: bool,
    f: impl FnOnce(&mut dyn Read, bool, Option<u64>) -> io::Result<DatasetXray>,
) -> io::Result<DatasetXray> {
    Seek::seek(&mut file, SeekFrom::Start(0))?;
    let cap = (!full_scan && size > (WINDOW_BYTES * 3) as u64).then_some(1024 * 1024);
    let mut raw_pos = 0u64;
    let mut crdr = CountingReader { inner: file, bytes: &mut raw_pos };
    let mut xr = f(&mut crdr, full_scan || cap.is_none(), cap)?;
    if cap.is_some() {
        scale_sampled_row_count(&mut xr, size, raw_pos);
    }
    Ok(xr)
}

pub(crate) fn run_with_cr_norm(
    head: &[u8],
    rdr: &mut dyn Read,
    mut hazards: Vec<DataHazard>,
    f: impl FnOnce(&mut dyn Read, Vec<DataHazard>) -> io::Result<DatasetXray>,
) -> io::Result<DatasetXray> {
    if is_cr_only_peek(head, 16384) {
        hazards.push(DataHazard::warn(
            "CR_ONLY_LINE_ENDINGS",
            "line_endings",
            "CR-only (`\\r`) line endings normalized to `\\n`",
        ));
        let mut cr_rdr = CrToLfReader { inner: rdr, skip_lf: false };
        f(&mut cr_rdr, hazards)
    } else {
        f(rdr, hazards)
    }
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
    run_decoded_utf8_stream(reader, |head, rdr, peek_err, pre_hazards| {
        run_with_cr_norm(head, rdr, pre_hazards, |r, hz| {
            run_csv_utf8_stream(
                (source_label, table_name, file_bytes),
                r,
                delim_opt,
                (exact_complete, sample_cap, peek_err),
                hz,
            )
        })
    })
}

fn run_csv_utf8_stream<R: Read + ?Sized>(
    (source_label, table_name, file_bytes): (String, String, u64),
    reader: &mut R,
    delim_opt: Option<u8>,
    (exact_complete, sample_cap, initial_err): (bool, Option<u64>, bool),
    mut hazards: Vec<DataHazard>,
) -> io::Result<DatasetXray> {
    let (mut buf, mut framer) = (vec![0u8; WINDOW_BYTES], CsvChunkFramer::default());
    let (mut total_read, mut first_chunk, mut delim) = (0u64, true, delim_opt.unwrap_or(b','));
    let (mut acc, mut data_rows, mut phys_line) = (CsvTableAcc::new(exact_complete), 0u64, 0u64);

    let (raw_seen, read_err) = read_capped_stream(reader, &mut buf, sample_cap, |raw| {
        let mut slice = raw;
        if first_chunk {
            first_chunk = false;
            let (rest, skipped) = strip_utf8_bom(slice, &mut hazards);
            (slice, total_read) = (rest, total_read + skipped as u64);
            if delim_opt.is_none() {
                delim = sniff_csv_delimiter_ext(slice, true).unwrap_or(b',');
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
        true
    })?;
    let saw_io_err = initial_err || read_err;
    if saw_io_err && !hazards.iter().any(|h| h.code == "TRUNCATED_TRAILER") {
        hazards.push(DataHazard::err(
            "TRUNCATED_TRAILER",
            format!("offset:{total_read}"),
            "truncated or corrupt compressed stream",
        ));
    }

    let ext_capped = crate::sketch::is_stream_capped();
    let hit_cap = ext_capped || sample_cap.is_some_and(|cap| raw_seen > cap);
    let reached_eof = !saw_io_err && !hit_cap && (sample_cap.is_some() || exact_complete);
    if !hit_cap
        && let Some((tail_row, d_pos, total_delims, unclosed, row_q)) =
            framer.finish_eof(total_read, delim)
        && (reached_eof
            || (!unclosed && (acc.profiles.is_empty() || total_delims + 1 == acc.profiles.len())))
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

    record_byte_hazards(&framer.seam.hz, &mut hazards);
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
        let raw_cell = &row[start..dpos.min(start + 2048)];
        let name = crate::sys::clamp_cell_str(unquote_csv_cell(raw_cell).trim(), 256);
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
        let loc = format!("byte_offset:{}", hz.first_nul_off.unwrap_or(0));
        let msg = format!(
            "{} embedded NUL byte(s) (`0x00`) — breaks C/SQLite/Postgres COPY imports",
            hz.nul_count
        );
        hazards.push(DataHazard::err("EMBEDDED_NUL", loc, msg));
    }
    if hz.invalid_utf8_count > 0 {
        let loc = format!("byte_offset:{}", hz.first_invalid_utf8_off.unwrap_or(0));
        let msg = format!("{} invalid UTF-8 byte sequence(s) detected", hz.invalid_utf8_count);
        hazards.push(DataHazard::err("INVALID_UTF8", loc, msg));
    }
    if hz.has_mixed_crlf() {
        let bare = hz.lf_count.saturating_sub(hz.crlf_count);
        let msg = format!("mixed CRLF ({}) and LF ({bare}) line endings", hz.crlf_count);
        hazards.push(DataHazard::warn("MIXED_CRLF", "line_endings", msg));
    } else if hz.has_cr_only() && !hazards.iter().any(|h| h.code == "CR_ONLY_LINE_ENDINGS") {
        let msg = format!("CR-only (`\\r`) line endings ({} lines)", hz.cr_count);
        hazards.push(DataHazard::warn("CR_ONLY_LINE_ENDINGS", "line_endings", msg));
    }
}
