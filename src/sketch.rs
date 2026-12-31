//! Unified dataset X-ray model (`DatasetXray`, `TableXray`, `ColumnXray`) and
//! `Hll10` HyperLogLog distinct-value sketch (`1,024` registers).

use std::{
    cell::{Cell, RefCell},
    io::{self, Read as _},
    path::Path,
};

use crate::hazards::DataHazard;

thread_local! {
    static TL_SAMPLE_CAP: Cell<usize> = const { Cell::new(3) };
    static TL_STREAM_CAPPED: Cell<bool> = const { Cell::new(false) };
    static TL_ZSTD_DEC: RefCell<Option<ruzstd::decoding::FrameDecoder>> = const { RefCell::new(None) };
}

#[inline]
pub(crate) fn mark_stream_capped() {
    TL_STREAM_CAPPED.with(|c| c.set(true));
}

#[inline]
pub(crate) fn is_stream_capped() -> bool {
    TL_STREAM_CAPPED.with(Cell::get)
}

pub(crate) struct StreamCapGuard;

impl StreamCapGuard {
    pub(crate) fn arm() -> Self {
        TL_STREAM_CAPPED.with(|c| c.set(false));
        Self
    }
}

impl Drop for StreamCapGuard {
    fn drop(&mut self) {
        TL_STREAM_CAPPED.with(|c| c.set(false));
    }
}

#[inline]
pub(crate) fn current_sample_cap() -> usize {
    TL_SAMPLE_CAP.with(Cell::get)
}

pub(crate) struct SampleCapGuard(usize);

impl SampleCapGuard {
    pub(crate) fn set(cap: usize) -> Self {
        Self(TL_SAMPLE_CAP.with(|c| c.replace(cap.min(64))))
    }
}

impl Drop for SampleCapGuard {
    fn drop(&mut self) {
        TL_SAMPLE_CAP.with(|c| c.set(self.0));
    }
}

#[inline]
pub(crate) fn zstd_wd_to_window(wd: u8) -> u64 {
    let (exp, mant) = (u32::from(wd >> 3), u64::from(wd & 7));
    (1u64.checked_shl(10 + exp).unwrap_or(u64::MAX))
        .saturating_add((1u64.checked_shl(7 + exp).unwrap_or(u64::MAX)).saturating_mul(mant))
}

#[inline]
pub(crate) fn zstd_min_wd_for(need_bytes: u64) -> u8 {
    let target = need_bytes.max(1024);
    for wd in 0u8..=0x78 {
        if zstd_wd_to_window(wd) >= target {
            return wd;
        }
    }
    0x78
}

/// Parses a ZSTD frame header (`hdr`, 5..=18 bytes), returning `(hdr_len, window_bytes, has_dict)`.
pub(crate) fn parse_zstd_frame_hdr(hdr: &[u8]) -> Option<(usize, u64, bool)> {
    if hdr.len() < 5 || hdr[0..4] != [0x28, 0xb5, 0x2f, 0xfd] {
        return None;
    }
    let desc = hdr[4];
    let single = (desc & 0x20) != 0;
    let win_len = usize::from(!single);
    let dict_len = [0usize, 1, 2, 4][(desc & 3) as usize];
    let fcs_len = match ((desc >> 6) as usize, single) {
        (0, false) => 0,
        (0, true) => 1,
        (1, _) => 2,
        (2, _) => 4,
        _ => 8,
    };
    let hdr_len = 5 + win_len + dict_len + fcs_len;
    if hdr.len() < hdr_len {
        return None;
    }
    let has_dict = dict_len > 0 && hdr[5 + win_len..5 + win_len + dict_len].iter().any(|&b| b != 0);
    let win = if !single {
        zstd_wd_to_window(hdr[5])
    } else {
        let fcs_off = 5 + win_len + dict_len;
        match fcs_len {
            1 => u64::from(hdr[fcs_off]),
            2 => u64::from(crate::sys::le_u16(hdr, fcs_off)) + 256,
            4 => u64::from(crate::sys::le_u32(hdr, fcs_off)),
            _ => crate::sys::le_u64(hdr, fcs_off),
        }
    };
    Some((hdr_len, win, has_dict))
}

#[inline]
pub(crate) fn check_zstd_window_32m(hdr: &[u8]) -> io::Result<Option<(usize, u64, bool)>> {
    let parsed = parse_zstd_frame_hdr(hdr);
    if let Some((_, win, _)) = parsed
        && win > 32 * 1024 * 1024
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ZSTD frame window exceeds 32 MiB safety limit",
        ));
    }
    Ok(parsed)
}

#[inline]
pub(crate) fn checkout_tl_zstd_dec() -> Option<ruzstd::decoding::FrameDecoder> {
    TL_ZSTD_DEC.with(|cell| cell.borrow_mut().take())
}

#[inline]
pub(crate) fn return_tl_zstd_dec(fd: ruzstd::decoding::FrameDecoder) {
    TL_ZSTD_DEC.with(|cell| *cell.borrow_mut() = Some(fd));
}

pub fn decompress_zstd_into(
    src: &[u8],
    out: &mut Vec<u8>,
    cap: usize,
    allow_trunc_err: bool,
) -> Option<()> {
    out.clear();
    if cap == 0 {
        return Some(());
    }
    out.reserve(cap.min(64 * 1024));
    let mut dec = crate::tabular::MultiZstdReader::new_with_budget(src, Some(cap as u64), None);
    let mut chunk = [0u8; 8192];
    while out.len() < cap {
        let want = (cap - out.len()).min(chunk.len());
        match dec.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&chunk[..n]),
            Err(_) if allow_trunc_err && !out.is_empty() => break,
            Err(_) => return None,
        }
    }
    (!out.is_empty()).then_some(())
}

#[derive(Clone)]
pub struct Hll10 {
    pub regs: [u8; 1024],
}

impl Default for Hll10 {
    fn default() -> Self {
        Self { regs: [0u8; 1024] }
    }
}

impl Hll10 {
    #[inline]
    pub fn insert_hash(&mut self, hash: u64) {
        let idx = (hash >> 54) as usize;
        let rem = (hash << 10) | (1u64 << 9);
        let rho = (rem.leading_zeros() as u8).saturating_add(1);
        if rho > self.regs[idx] {
            self.regs[idx] = rho;
        }
    }

    pub fn merge(&mut self, other: &Self) {
        for (dst, &src) in self.regs.iter_mut().zip(&other.regs) {
            *dst = (*dst).max(src);
        }
    }

    pub fn estimate(&self) -> u64 {
        const M: f64 = 1024.0;
        const ALPHA: f64 = 0.720_54;
        let mut sum = 0.0f64;
        let mut zeros = 0usize;
        for &r in &self.regs {
            sum += f64::from_bits((1023u64 - u64::from(r)) << 52);
            zeros += usize::from(r == 0);
        }
        let raw = ALPHA * M * M / sum;
        let est = if raw <= 2.5 * M && zeros > 0 { M * (M / (zeros as f64)).ln() } else { raw };
        est.round() as u64
    }
}

#[inline]
pub fn f16_to_f32(bits: u16) -> f32 {
    let (sign, exp, mant) =
        (u32::from(bits >> 15) << 31, u32::from((bits >> 10) & 0x1f), u32::from(bits & 0x03ff));
    if exp == 0 {
        if mant == 0 {
            return f32::from_bits(sign);
        }
        let mag = (mant as f32) * f32::from_bits(0x3380_0000);
        return if sign != 0 { -mag } else { mag };
    }
    f32::from_bits(if exp == 31 {
        sign | (0xff << 23) | (mant << 13)
    } else {
        sign | ((exp + 112) << 23) | (mant << 13)
    })
}

pub fn format_epoch_days(days: i64) -> String {
    let z = i128::from(days) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i128) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = y + i128::from(m <= 2);
    if (0..=9999).contains(&yr) {
        format!("{yr:04}-{m:02}-{d:02}")
    } else {
        format!("{yr:+05}-{m:02}-{d:02}")
    }
}

pub fn format_epoch_ts(val: i64, unit_per_sec: i64, is_utc: bool) -> String {
    let ups = unit_per_sec.max(1);
    let (secs, sub) = (val.div_euclid(ups), val.rem_euclid(ups));
    let (days, sod) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let date = format_epoch_days(days);
    let (hh, mm, ss) = (sod / 3600, (sod % 3600) / 60, sod % 60);
    let z = if is_utc { "Z" } else { "" };
    if sub == 0 {
        format!("{date}T{hh:02}:{mm:02}:{ss:02}{z}")
    } else {
        let w = match ups {
            1_000 => 3,
            1_000_000 => 6,
            _ => 9,
        };
        let frac = format!("{sub:0w$}");
        format!("{date}T{hh:02}:{mm:02}:{ss:02}.{}{z}", frac.trim_end_matches('0'))
    }
}

pub fn format_time_hms_ms(val: i64, unit_per_sec: i64) -> String {
    if val < 0 {
        return val.to_string();
    }
    let ups = unit_per_sec.max(1) as u128;
    let v = val as u128;
    let (secs, ms) = (v / ups, ((v % ups) * 1_000) / ups);
    format!("{:02}:{:02}:{:02}.{ms:03}", secs / 3600, (secs % 3600) / 60, secs % 60)
}

pub fn format_scaled_decimal(val: i128, scale: i32) -> String {
    if scale <= 0 {
        let neg_sc = scale.unsigned_abs().min(38);
        return if neg_sc == 0 || val == 0 {
            val.to_string()
        } else {
            format!("{val}{}", "0".repeat(neg_sc as usize))
        };
    }
    let sc = scale.min(38) as u32;
    let sign = if val < 0 { "-" } else { "" };
    let abs = val.unsigned_abs();
    let pow = 10u128.pow(sc);
    format!("{sign}{}.{frac:0w$}", abs / pow, frac = abs % pow, w = sc as usize)
}

/// Vectorized LZ77 back-reference copy using `resize` (`offset == 1`) and `extend_from_within`
/// exponential RLE doubling for overlapping short offsets.
#[inline]
pub fn lz_copy_within(out: &mut Vec<u8>, offset: usize, len: usize, cap: usize) -> Option<()> {
    let mut rem = len.min(cap.saturating_sub(out.len()));
    if offset == 0 || offset > out.len() {
        return None;
    }
    if rem == 0 {
        return Some(());
    }
    if offset == 1 {
        let b = out[out.len() - 1];
        out.resize(out.len() + rem, b);
        return Some(());
    }
    let start = out.len() - offset;
    if rem <= offset {
        out.extend_from_within(start..start + rem);
        return Some(());
    }
    out.extend_from_within(start..start + offset);
    rem -= offset;
    let mut span = offset;
    while rem > 0 {
        let chunk = rem.min(span);
        let src = out.len() - span;
        out.extend_from_within(src..src + chunk);
        rem -= chunk;
        span = span.saturating_mul(2);
    }
    Some(())
}

fn read_lz4_ext(src: &[u8], cur: &mut usize, mut len: usize) -> Result<usize, usize> {
    loop {
        let Some(&ext) = src.get(*cur) else { return Err(len) };
        *cur += 1;
        len = len.checked_add(ext as usize).ok_or(0usize)?;
        if ext != 255 {
            return Ok(len);
        }
    }
}

pub fn decompress_lz4_raw_into(src: &[u8], out: &mut Vec<u8>, max_out: usize) -> Option<()> {
    let mut cur = 0usize;
    while cur < src.len() && out.len() < max_out {
        let token = src[cur];
        cur += 1;
        let lit_len = match token >> 4 {
            15 => match read_lz4_ext(src, &mut cur, 15) {
                Ok(n) => n,
                Err(0) => return None,
                Err(_) => return (!out.is_empty()).then_some(()),
            },
            n => n as usize,
        };
        let avail_lit = src.len().saturating_sub(cur).min(lit_len);
        out.extend_from_slice(&src[cur..cur + avail_lit.min(max_out - out.len())]);
        cur += avail_lit;
        if avail_lit < lit_len
            || out.len() >= max_out
            || cur.checked_add(2).is_none_or(|e| e > src.len())
        {
            break;
        }
        let offset = u16::from_le_bytes([src[cur], src[cur + 1]]) as usize;
        cur += 2;
        if offset == 0 || offset > out.len() {
            return (!out.is_empty()).then_some(());
        }
        let match_len = match token & 0x0f {
            15 => match read_lz4_ext(src, &mut cur, 19) {
                Ok(n) => n,
                Err(0) => return None,
                Err(partial) => {
                    let _ = lz_copy_within(out, offset, partial, max_out);
                    return (!out.is_empty()).then_some(());
                }
            },
            n => (n as usize) + 4,
        };
        lz_copy_within(out, offset, match_len, max_out)?;
    }
    Some(())
}

pub fn decompress_lz4_raw_prefix(src: &[u8], max_out: usize) -> Option<Vec<u8>> {
    if max_out == 0 {
        return Some(Vec::new());
    }
    let mut out = Vec::with_capacity(max_out.min(64 * 1024));
    decompress_lz4_raw_into(src, &mut out, max_out)?;
    (!out.is_empty()).then_some(out)
}

/// Pure-Rust LZ4 Frame (`0x184D2204` + skippable `0x184D2A50..=0x184D2A5F`) prefix decompressor
/// reusing `out` and decoding partial trailing blocks when prefix-capped.
pub fn decompress_lz4_frame_into(src: &[u8], out: &mut Vec<u8>, max_out: usize) -> Option<()> {
    out.clear();
    if max_out == 0 {
        return Some(());
    }
    out.reserve(max_out.min(64 * 1024));
    let (mut pos, mut saw_frame) = (0usize, false);
    while pos + 4 <= src.len() && out.len() < max_out {
        let magic = u32::from_le_bytes(src[pos..pos + 4].try_into().ok()?);
        if (magic & 0xffff_fff0) == 0x184d_2a50 {
            if pos + 8 > src.len() {
                break;
            }
            let skip =
                usize::try_from(u32::from_le_bytes(src[pos + 4..pos + 8].try_into().ok()?)).ok()?;
            let Some(next) = pos.checked_add(8)?.checked_add(skip) else { break };
            if next > src.len() {
                break;
            }
            pos = next;
            continue;
        }
        if magic != 0x184d_2204 {
            break;
        }
        if pos + 7 > src.len() {
            return (!out.is_empty()).then_some(());
        }
        saw_frame = true;
        let flg = src[pos + 4];
        if (flg >> 6) != 0b01 {
            return None;
        }
        let (b_csum, c_size, c_csum, dict_id) =
            ((flg & 0x10) != 0, (flg & 0x08) != 0, (flg & 0x04) != 0, (flg & 0x01) != 0);
        let hdr_len = 7 + usize::from(c_size) * 8 + usize::from(dict_id) * 4;
        if pos + hdr_len > src.len() {
            return (!out.is_empty()).then_some(());
        }
        pos += hdr_len;
        while out.len() < max_out && pos + 4 <= src.len() {
            let b_raw = u32::from_le_bytes(src[pos..pos + 4].try_into().ok()?);
            pos += 4;
            if b_raw == 0 {
                pos = pos.saturating_add(usize::from(c_csum) * 4);
                break;
            }
            let (uncomp, blen) = ((b_raw & 0x8000_0000) != 0, (b_raw & 0x7fff_ffff) as usize);
            let step = blen.checked_add(usize::from(b_csum) * 4)?;
            if pos.checked_add(step).is_none_or(|e| e > src.len()) {
                let avail = &src[pos..src.len().min(pos.saturating_add(blen))];
                if !avail.is_empty() {
                    if uncomp {
                        out.extend_from_slice(&avail[..avail.len().min(max_out - out.len())]);
                    } else {
                        let _ = decompress_lz4_raw_into(avail, out, max_out);
                    }
                }
                return (!out.is_empty()).then_some(());
            }
            let blk = &src[pos..pos + blen];
            pos += step;
            if uncomp {
                out.extend_from_slice(&blk[..blk.len().min(max_out - out.len())]);
            } else {
                decompress_lz4_raw_into(blk, out, max_out)?;
            }
        }
    }
    saw_frame.then_some(())
}

#[derive(Clone, Debug, Default)]
pub struct ColumnXray {
    pub name: String,
    pub data_type: String,
    pub physical_type: Option<String>,
    pub nullable: bool,
    pub is_primary_key: bool,
    pub codec: Option<String>,
    pub null_count: Option<u64>,
    pub null_pct: Option<f64>,
    pub approx_distinct: Option<u64>,
    pub min_val: Option<String>,
    pub max_val: Option<String>,
    pub compressed_bytes: Option<u64>,
    pub uncompressed_bytes: Option<u64>,
}

#[derive(Clone, Debug, Default)]
pub struct TableXray {
    pub name: String,
    pub kind: String,
    pub row_count: Option<u64>,
    pub row_count_exact: bool,
    pub row_groups_or_pages: Option<u64>,
    pub columns: Vec<ColumnXray>,
    pub indexes_or_fks: Vec<String>,
    pub sample_rows: Vec<Vec<String>>,
}

#[derive(Clone, Debug, Default)]
pub struct DatasetXray {
    pub source_label: String,
    pub format: String,
    pub file_bytes: u64,
    pub uncompressed_bytes: Option<u64>,
    pub shard_count: usize,
    pub created_by: Option<String>,
    pub partition_keys: Vec<String>,
    pub cache_status: String,
    pub scan_mode: String,
    pub tables: Vec<TableXray>,
    pub hazards: Vec<DataHazard>,
}

pub fn transpose_col_samples(
    per_col: &[Vec<String>],
    rows: usize,
    cols: usize,
) -> Vec<Vec<String>> {
    if per_col.iter().all(Vec::is_empty) {
        return Vec::new();
    }
    (0..rows)
        .map(|r| {
            (0..cols)
                .map(|c| {
                    per_col.get(c).and_then(|v| v.get(r)).cloned().unwrap_or_else(|| "…".into())
                })
                .collect()
        })
        .collect()
}

impl DatasetXray {
    pub fn empty(
        path: &Path,
        fmt: &str,
        file_bytes: u64,
        scan_mode: &str,
        hazards: Vec<DataHazard>,
    ) -> Self {
        Self {
            source_label: path.display().to_string(),
            format: fmt.to_string(),
            file_bytes,
            shard_count: 1,
            cache_status: "none".to_string(),
            scan_mode: scan_mode.to_string(),
            hazards,
            ..Default::default()
        }
    }
}
