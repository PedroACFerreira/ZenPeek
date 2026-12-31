//! Runtime-dispatched `AVX-512` / `AVX2` / `NEON` / SWAR hazard scanner and
//! hardware `PCLMULQDQ` / `NEON` CSV quote-parity & unquoted delimiter splitter.

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ByteHazards {
    pub lf_count: u64,
    pub cr_count: u64,
    pub crlf_count: u64,
    pub nul_count: u64,
    pub first_nul_off: Option<u64>,
    pub invalid_utf8_count: u64,
    pub first_invalid_utf8_off: Option<u64>,
}

impl ByteHazards {
    pub fn merge(&mut self, other: &Self) {
        self.lf_count += other.lf_count;
        self.cr_count += other.cr_count;
        self.crlf_count += other.crlf_count;
        self.nul_count += other.nul_count;
        if let Some(o) = other.first_nul_off {
            self.first_nul_off = Some(self.first_nul_off.map_or(o, |c| c.min(o)));
        }
        self.invalid_utf8_count += other.invalid_utf8_count;
        if let Some(o) = other.first_invalid_utf8_off {
            self.first_invalid_utf8_off = Some(self.first_invalid_utf8_off.map_or(o, |c| c.min(o)));
        }
    }

    pub fn has_mixed_crlf(&self) -> bool {
        self.crlf_count > 0 && self.lf_count > self.crlf_count
    }

    pub fn has_cr_only(&self) -> bool {
        self.cr_count > 0 && self.lf_count == 0
    }
}

pub fn simd_tier_name() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("avx512bw") && std::is_x86_feature_detected!("pclmulqdq") {
            return "avx512+pclmulqdq";
        }
        if std::is_x86_feature_detected!("avx2") {
            return if std::is_x86_feature_detected!("pclmulqdq") {
                "avx2+pclmulqdq"
            } else {
                "avx2"
            };
        }
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        return "neon";
    }
    #[allow(unreachable_code)]
    "swar"
}

pub fn scan_byte_hazards(buf: &[u8], base_offset: u64, allow_split: bool) -> ByteHazards {
    scan_byte_hazards_with_seam(buf, base_offset, &[], allow_split, false).0
}

pub fn scan_byte_hazards_with_seam(
    buf: &[u8],
    base_offset: u64,
    prev_utf8_tail: &[u8],
    allow_trailing_utf8_split: bool,
    prev_ended_with_cr: bool,
) -> (ByteHazards, ([u8; 3], usize)) {
    let mut out = scan_dispatched(buf, base_offset);
    if prev_ended_with_cr && buf.first() == Some(&b'\n') {
        out.crlf_count += 1;
    }
    let mut next_tail = ([0u8; 3], 0usize);
    let mut body_start = 0usize;
    if !prev_utf8_tail.is_empty() {
        let cont_n = buf.iter().take(3).take_while(|&&b| (b & 0xC0) == 0x80).count();
        let look = cont_n + usize::from(cont_n < buf.len());
        let mut seam = [0u8; 8];
        let plen = prev_utf8_tail.len().min(3);
        seam[..plen].copy_from_slice(&prev_utf8_tail[..plen]);
        seam[plen..plen + look].copy_from_slice(&buf[..look]);
        let (total_s, look_s) = (plen + cont_n, plen + look);
        match core::str::from_utf8(&seam[..total_s]) {
            Ok(_) => body_start = cont_n,
            Err(e) if e.valid_up_to() >= plen => body_start = e.valid_up_to() - plen,
            Err(e)
                if e.error_len().is_none()
                    && buf.len() == cont_n
                    && total_s <= 3
                    && allow_trailing_utf8_split =>
            {
                out.invalid_utf8_count = 0;
                let mut comb = [0u8; 3];
                comb[..total_s].copy_from_slice(&seam[..total_s]);
                return (out, (comb, total_s));
            }
            Err(_) => {
                if out.first_invalid_utf8_off.is_none() {
                    out.first_invalid_utf8_off = Some(base_offset.saturating_sub(plen as u64));
                }
                out.invalid_utf8_count = 1;
                let step = match core::str::from_utf8(&seam[..look_s]) {
                    Err(e2) => (e2.valid_up_to() + e2.error_len().unwrap_or(total_s)).max(1),
                    Ok(_) => total_s,
                };
                body_start = step.saturating_sub(plen).min(cont_n);
            }
        }
    }

    let seam_errors = u64::from(out.first_invalid_utf8_off.is_some());
    if out.invalid_utf8_count > 0 || !prev_utf8_tail.is_empty() {
        out.invalid_utf8_count = seam_errors;
        let trailing = validate_utf8(
            &buf[body_start..],
            base_offset + body_start as u64,
            allow_trailing_utf8_split,
            &mut out,
        );
        let tlen = trailing.len().min(3);
        next_tail.0[..tlen].copy_from_slice(&trailing[..tlen]);
        next_tail.1 = tlen;
    }
    (out, next_tail)
}

fn validate_utf8<'a>(
    mut rest: &'a [u8],
    mut cur_off: u64,
    allow_split: bool,
    out: &mut ByteHazards,
) -> &'a [u8] {
    while let Err(e) = core::str::from_utf8(rest) {
        let valid = e.valid_up_to();
        rest = &rest[valid..];
        cur_off += valid as u64;
        let Some(bad_len) = e.error_len() else {
            if allow_split {
                return rest;
            }
            if out.first_invalid_utf8_off.is_none() {
                out.first_invalid_utf8_off = Some(cur_off);
            }
            out.invalid_utf8_count += 1;
            return &[];
        };
        if out.first_invalid_utf8_off.is_none() {
            out.first_invalid_utf8_off = Some(cur_off);
        }
        out.invalid_utf8_count += 1;
        rest = &rest[bad_len..];
        cur_off += bad_len as u64;
    }
    &[]
}

fn scan_dispatched(buf: &[u8], base_offset: u64) -> ByteHazards {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("avx512bw") {
            return unsafe { scan_avx512(buf, base_offset) };
        }
        if std::is_x86_feature_detected!("avx2") {
            return unsafe { scan_avx2(buf, base_offset) };
        }
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        return unsafe { scan_neon(buf, base_offset) };
    }
    #[allow(unreachable_code)]
    scan_scalar(buf, base_offset)
}

#[inline]
fn scan_scalar_tail(
    tail: &[u8],
    abs_base: u64,
    mut prev_cr: bool,
    mut non_ascii: bool,
    h: &mut ByteHazards,
) {
    for (i, &b) in tail.iter().enumerate() {
        if b == b'\n' {
            h.lf_count += 1;
            h.crlf_count += u64::from(prev_cr);
        } else if b == b'\r' {
            h.cr_count += 1;
        } else if b == 0 {
            h.nul_count += 1;
            if h.first_nul_off.is_none() {
                h.first_nul_off = Some(abs_base + i as u64);
            }
        }
        non_ascii |= b >= 0x80;
        prev_cr = b == b'\r';
    }
    if non_ascii {
        h.invalid_utf8_count = 1;
    }
}

pub fn scan_scalar(buf: &[u8], base_offset: u64) -> ByteHazards {
    let mut h = ByteHazards::default();
    scan_scalar_tail(buf, base_offset, false, false, &mut h);
    h
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn accum_x86_hazards(
    lf_m: u64,
    cr_m: u64,
    nul_m: u64,
    shift_last: u32,
    abs_off: u64,
    prev_cr_bit: &mut u64,
    h: &mut ByteHazards,
) {
    h.lf_count += lf_m.count_ones() as u64;
    h.cr_count += cr_m.count_ones() as u64;
    h.crlf_count += (lf_m & ((cr_m << 1) | *prev_cr_bit)).count_ones() as u64;
    *prev_cr_bit = cr_m >> shift_last;
    if nul_m != 0 {
        h.nul_count += nul_m.count_ones() as u64;
        h.first_nul_off.get_or_insert(abs_off + nul_m.trailing_zeros() as u64);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn scan_avx2(buf: &[u8], base_offset: u64) -> ByteHazards {
    use core::arch::x86_64::*;
    let mut h = ByteHazards::default();
    let (mut prev_cr, mut off) = (0u64, 0usize);
    let mut v_or = _mm256_setzero_si256();
    let (v_lf, v_cr, v_z) =
        (_mm256_set1_epi8(b'\n' as i8), _mm256_set1_epi8(b'\r' as i8), _mm256_setzero_si256());
    while off + 32 <= buf.len() {
        let v = unsafe { _mm256_loadu_si256(buf.as_ptr().add(off) as *const __m256i) };
        v_or = _mm256_or_si256(v_or, v);
        let mm = |t| _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, t)) as u32 as u64;
        accum_x86_hazards(
            mm(v_lf),
            mm(v_cr),
            mm(v_z),
            31,
            base_offset + off as u64,
            &mut prev_cr,
            &mut h,
        );
        off += 32;
    }
    let non_ascii = _mm256_movemask_epi8(v_or) != 0;
    scan_scalar_tail(&buf[off..], base_offset + off as u64, prev_cr != 0, non_ascii, &mut h);
    h
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw")]
unsafe fn scan_avx512(buf: &[u8], base_offset: u64) -> ByteHazards {
    use core::arch::x86_64::*;
    let mut h = ByteHazards::default();
    let (mut non_ascii, mut prev_cr, mut off) = (0u64, 0u64, 0usize);
    let (v_lf, v_cr, v_z) =
        (_mm512_set1_epi8(b'\n' as i8), _mm512_set1_epi8(b'\r' as i8), _mm512_setzero_si512());
    while off + 64 <= buf.len() {
        let v = unsafe { _mm512_loadu_si512(buf.as_ptr().add(off) as *const _) };
        non_ascii |= _mm512_movepi8_mask(v);
        accum_x86_hazards(
            _mm512_cmpeq_epi8_mask(v, v_lf),
            _mm512_cmpeq_epi8_mask(v, v_cr),
            _mm512_cmpeq_epi8_mask(v, v_z),
            63,
            base_offset + off as u64,
            &mut prev_cr,
            &mut h,
        );
        off += 64;
    }
    scan_scalar_tail(&buf[off..], base_offset + off as u64, prev_cr != 0, non_ascii != 0, &mut h);
    h
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[inline(always)]
unsafe fn neon_nibble_mask16(eq: core::arch::aarch64::uint8x16_t) -> u64 {
    use core::arch::aarch64::*;
    unsafe { vget_lane_u64::<0>(vreinterpret_u64_u8(vshrn_n_u16::<4>(vreinterpretq_u16_u8(eq)))) }
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
unsafe fn scan_neon(buf: &[u8], base_offset: u64) -> ByteHazards {
    use core::arch::aarch64::*;
    let mut h = ByteHazards::default();
    let (mut prev_cr_nib, mut off) = (0u64, 0usize);
    let mut v_or = unsafe { vdupq_n_u8(0) };
    let (v_lf, v_cr, v_zero, v_hi) =
        unsafe { (vdupq_n_u8(b'\n'), vdupq_n_u8(b'\r'), vdupq_n_u8(0), vdupq_n_u8(0x80)) };
    while off + 16 <= buf.len() {
        let v = unsafe { vld1q_u8(buf.as_ptr().add(off)) };
        v_or = unsafe { vorrq_u8(v_or, v) };
        let lf_m = unsafe { neon_nibble_mask16(vceqq_u8(v, v_lf)) };
        let cr_m = unsafe { neon_nibble_mask16(vceqq_u8(v, v_cr)) };
        let nul_m = unsafe { neon_nibble_mask16(vceqq_u8(v, v_zero)) };
        h.lf_count += (lf_m.count_ones() >> 2) as u64;
        h.cr_count += (cr_m.count_ones() >> 2) as u64;
        h.crlf_count += ((lf_m & ((cr_m << 4) | prev_cr_nib)).count_ones() >> 2) as u64;
        prev_cr_nib = cr_m >> 60;
        if nul_m != 0 {
            h.nul_count += (nul_m.count_ones() >> 2) as u64;
            if h.first_nul_off.is_none() {
                h.first_nul_off =
                    Some(base_offset + off as u64 + (nul_m.trailing_zeros() >> 2) as u64);
            }
        }
        off += 16;
    }
    let has_non_ascii = unsafe { vmaxvq_u8(vandq_u8(v_or, v_hi)) } != 0;
    scan_scalar_tail(
        &buf[off..],
        base_offset + off as u64,
        prev_cr_nib != 0,
        has_non_ascii,
        &mut h,
    );
    h
}

#[inline(always)]
pub fn prefix_xor_swar(mut x: u64) -> u64 {
    x ^= x << 1;
    x ^= x << 2;
    x ^= x << 4;
    x ^= x << 8;
    x ^= x << 16;
    x ^ (x << 32)
}

const MAX_CAPTURED_DELIMS: usize = 1024;

struct CsvScanState<'a> {
    off: usize,
    in_quotes_mask: u64,
    row_has_quotes: bool,
    row_start: usize,
    delims: &'a mut Vec<usize>,
    total_delims: usize,
    quote_count: u64,
}

/// Fast SIMD/PCLMULQDQ/NEON CSV row & unquoted delimiter scanner over `buf`.
pub fn scan_csv_records<F>(buf: &[u8], delim: u8, mut on_row: F) -> (usize, bool)
where
    F: FnMut(&[u8], &[usize]),
{
    scan_csv_records_ex(buf, delim, false, |row, delims, _, _| on_row(row, delims))
}

/// Extended CSV scanner propagating `(row, delims, total_delims, row_has_quotes)`.
pub fn scan_csv_records_ex<F>(
    buf: &[u8],
    delim: u8,
    initial_in_quotes: bool,
    on_row: F,
) -> (usize, bool)
where
    F: FnMut(&[u8], &[usize], usize, bool),
{
    let mut delims = Vec::with_capacity(64);
    let (consumed, in_q, _) =
        scan_csv_records_reuse_q(buf, delim, initial_in_quotes, &mut delims, on_row);
    (consumed, in_q)
}

/// Reusable CSV scanner returning `(consumed_bytes, ending_in_quotes, total_quote_bytes_in_buf)`.
pub fn scan_csv_records_reuse_q<F>(
    buf: &[u8],
    delim: u8,
    initial_in_quotes: bool,
    delims: &mut Vec<usize>,
    mut on_row: F,
) -> (usize, bool, u64)
where
    F: FnMut(&[u8], &[usize], usize, bool),
{
    delims.clear();
    let mut st = CsvScanState {
        off: 0,
        in_quotes_mask: if initial_in_quotes { u64::MAX } else { 0 },
        row_has_quotes: initial_in_quotes,
        row_start: 0,
        delims,
        total_delims: 0,
        quote_count: 0,
    };

    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("avx512bw") && std::is_x86_feature_detected!("pclmulqdq") {
            unsafe { scan_csv_avx512_loop(buf, delim, &mut st, &mut on_row) };
        } else if std::is_x86_feature_detected!("avx2") {
            if std::is_x86_feature_detected!("pclmulqdq") {
                unsafe { scan_csv_avx2_pclmul_loop(buf, delim, &mut st, &mut on_row) };
            } else {
                unsafe { scan_csv_avx2_swar_loop(buf, delim, &mut st, &mut on_row) };
            }
        }
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    unsafe {
        scan_csv_neon_loop(buf, delim, &mut st, &mut on_row);
    }

    let mut in_q = st.in_quotes_mask != 0;
    while st.off < buf.len() {
        let b = buf[st.off];
        if b == b'"' {
            in_q = !in_q;
            st.row_has_quotes = true;
            st.quote_count += 1;
        } else if !in_q {
            if b == delim {
                st.total_delims += 1;
                if st.delims.len() < MAX_CAPTURED_DELIMS {
                    st.delims.push(st.off - st.row_start);
                }
            } else if b == b'\n' {
                let row = buf[st.row_start..st.off]
                    .strip_suffix(b"\r")
                    .unwrap_or(&buf[st.row_start..st.off]);
                on_row(row, st.delims, st.total_delims, st.row_has_quotes);
                st.delims.clear();
                st.total_delims = 0;
                st.row_has_quotes = false;
                st.row_start = st.off + 1;
            }
        }
        st.off += 1;
    }
    (st.row_start, in_q, st.quote_count)
}

#[cfg(any(target_arch = "x86_64", all(target_arch = "aarch64", target_endian = "little")))]
#[inline(always)]
fn consume_csv_mask64<F>(
    buf: &[u8],
    q64: u64,
    d64: u64,
    lf64: u64,
    quoted_bits: u64,
    st: &mut CsvScanState<'_>,
    on_row: &mut F,
) where
    F: FnMut(&[u8], &[usize], usize, bool),
{
    if q64 != 0 {
        st.quote_count += q64.count_ones() as u64;
    }
    st.in_quotes_mask = ((quoted_bits as i64) >> 63) as u64;
    let unquoted_lf = lf64 & !quoted_bits;
    let mut events = (d64 & !quoted_bits) | unquoted_lf;
    let mut prev_lf_end = 0usize;

    while events != 0 {
        let bit = events.trailing_zeros() as usize;
        let abs_pos = st.off + bit;
        if (unquoted_lf & (1u64 << bit)) != 0 {
            let has_q = if q64 == 0 {
                core::mem::replace(&mut st.row_has_quotes, false)
            } else {
                let seg_mask = ((1u64 << bit) - 1) & !((1u64 << prev_lf_end) - 1);
                let q = st.row_has_quotes || ((q64 & seg_mask) != 0);
                (st.row_has_quotes, prev_lf_end) = (false, bit + 1);
                q
            };
            let raw = &buf[st.row_start..abs_pos];
            on_row(raw.strip_suffix(b"\r").unwrap_or(raw), st.delims, st.total_delims, has_q);
            st.delims.clear();
            (st.total_delims, st.row_start) = (0, abs_pos + 1);
        } else {
            st.total_delims += 1;
            if st.delims.len() < MAX_CAPTURED_DELIMS {
                st.delims.push(abs_pos - st.row_start);
            }
        }
        events &= events - 1;
    }
    if q64 != 0 && prev_lf_end < 64 {
        st.row_has_quotes |= (q64 & (u64::MAX << prev_lf_end)) != 0;
    }
}

/// Counts `"` (`0x22`) bytes in `buf` via `AVX-512BW` / `AVX2` / `NEON` / scalar.
pub fn count_quotes_simd(buf: &[u8]) -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("avx512bw") {
            return unsafe { count_quotes_avx512(buf) };
        }
        if std::is_x86_feature_detected!("avx2") {
            return unsafe { count_quotes_avx2(buf) };
        }
    }
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        return unsafe { count_quotes_neon(buf) };
    }
    #[allow(unreachable_code)]
    {
        buf.iter().filter(|&&b| b == b'"').count() as u64
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw")]
unsafe fn count_quotes_avx512(buf: &[u8]) -> u64 {
    use core::arch::x86_64::*;
    let v_q = _mm512_set1_epi8(b'"' as i8);
    let (mut n, mut off) = (0u64, 0usize);
    while off + 64 <= buf.len() {
        let v = unsafe { _mm512_loadu_si512(buf.as_ptr().add(off) as *const _) };
        n += _mm512_cmpeq_epi8_mask(v, v_q).count_ones() as u64;
        off += 64;
    }
    n + buf[off..].iter().filter(|&&b| b == b'"').count() as u64
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn count_quotes_avx2(buf: &[u8]) -> u64 {
    use core::arch::x86_64::*;
    let v_q = _mm256_set1_epi8(b'"' as i8);
    let (mut n, mut off) = (0u64, 0usize);
    while off + 32 <= buf.len() {
        let v = unsafe { _mm256_loadu_si256(buf.as_ptr().add(off) as *const __m256i) };
        n += (_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_q)) as u32).count_ones() as u64;
        off += 32;
    }
    n + buf[off..].iter().filter(|&&b| b == b'"').count() as u64
}

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
unsafe fn count_quotes_neon(buf: &[u8]) -> u64 {
    use core::arch::aarch64::*;
    let v_q = unsafe { vdupq_n_u8(b'"') };
    let (mut n, mut off) = (0u64, 0usize);
    while off + 16 <= buf.len() {
        let batches = ((buf.len() - off) / 16).min(255);
        let mut acc = unsafe { vdupq_n_u8(0) };
        for _ in 0..batches {
            let v = unsafe { vld1q_u8(buf.as_ptr().add(off)) };
            acc = unsafe { vsubq_u8(acc, vceqq_u8(v, v_q)) };
            off += 16;
        }
        n += unsafe { vaddlvq_u8(acc) } as u64;
    }
    n + buf[off..].iter().filter(|&&b| b == b'"').count() as u64
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "pclmulqdq")]
#[inline]
unsafe fn clmul_prefix_xor(q64: u64) -> u64 {
    use core::arch::x86_64::*;
    _mm_cvtsi128_si64(_mm_clmulepi64_si128(_mm_cvtsi64_si128(q64 as i64), _mm_set1_epi8(-1i8), 0))
        as u64
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,pclmulqdq")]
unsafe fn scan_csv_avx512_loop<F>(buf: &[u8], delim: u8, st: &mut CsvScanState<'_>, on_row: &mut F)
where
    F: FnMut(&[u8], &[usize], usize, bool),
{
    use core::arch::x86_64::*;
    let (v_q, v_d, v_lf) = (
        _mm512_set1_epi8(b'"' as i8),
        _mm512_set1_epi8(delim as i8),
        _mm512_set1_epi8(b'\n' as i8),
    );
    while st.off + 64 <= buf.len() {
        let v = unsafe { _mm512_loadu_si512(buf.as_ptr().add(st.off) as *const _) };
        let (q64, d64, lf64) = (
            _mm512_cmpeq_epi8_mask(v, v_q),
            _mm512_cmpeq_epi8_mask(v, v_d),
            _mm512_cmpeq_epi8_mask(v, v_lf),
        );
        let quoted = if q64 == 0 {
            st.in_quotes_mask
        } else {
            unsafe { clmul_prefix_xor(q64) ^ st.in_quotes_mask }
        };
        consume_csv_mask64(buf, q64, d64, lf64, quoted, st, on_row);
        st.off += 64;
    }
}

#[cfg(target_arch = "x86_64")]
macro_rules! def_avx2_csv_loop {
    ($fn_name:ident, $feat:literal, |$q:ident| $pxor:expr) => {
        #[target_feature(enable = $feat)]
        unsafe fn $fn_name<F>(buf: &[u8], delim: u8, st: &mut CsvScanState<'_>, on_row: &mut F)
        where
            F: FnMut(&[u8], &[usize], usize, bool),
        {
            use core::arch::x86_64::*;
            let (v_q, v_d, v_lf) = (
                _mm256_set1_epi8(b'"' as i8),
                _mm256_set1_epi8(delim as i8),
                _mm256_set1_epi8(b'\n' as i8),
            );
            while st.off + 64 <= buf.len() {
                let p = unsafe { buf.as_ptr().add(st.off) };
                let v0 = unsafe { _mm256_loadu_si256(p as *const __m256i) };
                let v1 = unsafe { _mm256_loadu_si256(p.add(32) as *const __m256i) };
                let pair = |vt| {
                    (_mm256_movemask_epi8(_mm256_cmpeq_epi8(v0, vt)) as u32 as u64)
                        | ((_mm256_movemask_epi8(_mm256_cmpeq_epi8(v1, vt)) as u32 as u64) << 32)
                };
                let ($q, d64, lf64) = (pair(v_q), pair(v_d), pair(v_lf));
                let quoted = if $q == 0 { st.in_quotes_mask } else { ($pxor) ^ st.in_quotes_mask };
                consume_csv_mask64(buf, $q, d64, lf64, quoted, st, on_row);
                st.off += 64;
            }
        }
    };
}
#[cfg(target_arch = "x86_64")]
def_avx2_csv_loop!(scan_csv_avx2_pclmul_loop, "avx2,pclmulqdq", |q64| unsafe {
    clmul_prefix_xor(q64)
});
#[cfg(target_arch = "x86_64")]
def_avx2_csv_loop!(scan_csv_avx2_swar_loop, "avx2", |q64| prefix_xor_swar(q64));

#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
unsafe fn scan_csv_neon_loop<F>(buf: &[u8], delim: u8, st: &mut CsvScanState<'_>, on_row: &mut F)
where
    F: FnMut(&[u8], &[usize], usize, bool),
{
    use core::arch::aarch64::*;
    const BM: [u8; 16] = [1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128];
    let (v_q, v_d, v_lf, bmask) =
        unsafe { (vdupq_n_u8(b'"'), vdupq_n_u8(delim), vdupq_n_u8(b'\n'), vld1q_u8(BM.as_ptr())) };
    while st.off + 64 <= buf.len() {
        let p = unsafe { buf.as_ptr().add(st.off) };
        let (v0, v1, v2, v3) =
            unsafe { (vld1q_u8(p), vld1q_u8(p.add(16)), vld1q_u8(p.add(32)), vld1q_u8(p.add(48))) };
        let pack = |vt| unsafe {
            let p0 =
                vpaddq_u8(vandq_u8(vceqq_u8(v0, vt), bmask), vandq_u8(vceqq_u8(v1, vt), bmask));
            let p1 =
                vpaddq_u8(vandq_u8(vceqq_u8(v2, vt), bmask), vandq_u8(vceqq_u8(v3, vt), bmask));
            let q = vpaddq_u8(p0, p1);
            vgetq_lane_u64::<0>(vreinterpretq_u64_u8(vpaddq_u8(q, q)))
        };
        let (q64, d64, lf64) = (pack(v_q), pack(v_d), pack(v_lf));
        let quoted =
            if q64 == 0 { st.in_quotes_mask } else { prefix_xor_swar(q64) ^ st.in_quotes_mask };
        consume_csv_mask64(buf, q64, d64, lf64, quoted, st, on_row);
        st.off += 64;
    }
}
