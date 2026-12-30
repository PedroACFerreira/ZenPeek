//! Runtime-dispatched `AVX-512` / `AVX2` / `NEON` / SWAR hazard scanner and
//! hardware `PCLMULQDQ` carryless-multiply CSV quote-parity & unquoted delimiter splitter.

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ByteHazards {
    pub lf_count: u64,
    pub crlf_count: u64,
    pub nul_count: u64,
    pub first_nul_off: Option<u64>,
    pub invalid_utf8_count: u64,
    pub first_invalid_utf8_off: Option<u64>,
}

impl ByteHazards {
    pub fn merge(&mut self, other: &Self) {
        self.lf_count += other.lf_count;
        self.crlf_count += other.crlf_count;
        self.nul_count += other.nul_count;
        if let Some(o) = other.first_nul_off {
            self.first_nul_off = Some(self.first_nul_off.map_or(o, |cur| cur.min(o)));
        }
        self.invalid_utf8_count += other.invalid_utf8_count;
        if let Some(o) = other.first_invalid_utf8_off {
            self.first_invalid_utf8_off =
                Some(self.first_invalid_utf8_off.map_or(o, |cur| cur.min(o)));
        }
    }

    pub fn has_mixed_crlf(&self) -> bool {
        self.crlf_count > 0 && self.lf_count > self.crlf_count
    }
}

pub fn simd_tier_name() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("avx512bw") && std::is_x86_feature_detected!("pclmulqdq") {
            return "avx512+pclmulqdq";
        }
        if std::is_x86_feature_detected!("avx2") && std::is_x86_feature_detected!("pclmulqdq") {
            return "avx2+pclmulqdq";
        }
        if std::is_x86_feature_detected!("avx2") {
            return "avx2";
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        return "neon";
    }
    #[allow(unreachable_code)]
    "swar"
}

pub fn scan_byte_hazards(
    buf: &[u8],
    base_offset: u64,
    allow_trailing_utf8_split: bool,
) -> ByteHazards {
    scan_byte_hazards_with_seam(buf, base_offset, &[], allow_trailing_utf8_split, false).0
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
        let total_s = plen + cont_n;
        let look_s = plen + look;
        match core::str::from_utf8(&seam[..total_s]) {
            Ok(_) => body_start = cont_n,
            Err(e) if e.valid_up_to() >= plen => {
                body_start = e.valid_up_to() - plen;
            }
            Err(e)
                if e.error_len().is_none()
                    && buf.len() == cont_n
                    && total_s <= 3
                    && allow_trailing_utf8_split =>
            {
                // Tiny chunk (`1..=2` continuation bytes) still mid-char: preserve `prev_utf8_tail + buf`!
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
    let rest = &buf[body_start..];
    let rest_off = base_offset + body_start as u64;
    if out.invalid_utf8_count > 0 || !prev_utf8_tail.is_empty() {
        out.invalid_utf8_count = seam_errors;
        let trailing = validate_utf8(rest, rest_off, allow_trailing_utf8_split, &mut out);
        let tlen = trailing.len().min(3);
        next_tail.0[..tlen].copy_from_slice(&trailing[..tlen]);
        next_tail.1 = tlen;
    }
    (out, next_tail)
}

fn validate_utf8<'a>(
    mut rest: &'a [u8],
    mut cur_off: u64,
    allow_trailing_split: bool,
    out: &mut ByteHazards,
) -> &'a [u8] {
    while !rest.is_empty() {
        match core::str::from_utf8(rest) {
            Ok(_) => return &[],
            Err(e) => {
                let valid = e.valid_up_to();
                rest = &rest[valid..];
                cur_off += valid as u64;
                match e.error_len() {
                    None if allow_trailing_split => return rest,
                    None => {
                        if out.first_invalid_utf8_off.is_none() {
                            out.first_invalid_utf8_off = Some(cur_off);
                        }
                        out.invalid_utf8_count += 1;
                        return &[];
                    }
                    Some(bad_len) => {
                        if out.first_invalid_utf8_off.is_none() {
                            out.first_invalid_utf8_off = Some(cur_off);
                        }
                        out.invalid_utf8_count += 1;
                        rest = &rest[bad_len..];
                        cur_off += bad_len as u64;
                    }
                }
            }
        }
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
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { scan_neon(buf, base_offset) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        scan_scalar(buf, base_offset)
    }
}

pub fn scan_scalar(buf: &[u8], base_offset: u64) -> ByteHazards {
    let mut h = ByteHazards::default();
    let mut has_non_ascii = false;
    let mut prev_cr = false;
    for (i, &b) in buf.iter().enumerate() {
        if b == b'\n' {
            h.lf_count += 1;
            if prev_cr {
                h.crlf_count += 1;
            }
        } else if b == 0 {
            h.nul_count += 1;
            if h.first_nul_off.is_none() {
                h.first_nul_off = Some(base_offset + i as u64);
            }
        }
        has_non_ascii |= b >= 0x80;
        prev_cr = b == b'\r';
    }
    if has_non_ascii {
        h.invalid_utf8_count = 1;
    }
    h
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn scan_avx2(buf: &[u8], base_offset: u64) -> ByteHazards {
    use core::arch::x86_64::*;
    let mut h = ByteHazards::default();
    let mut has_non_ascii = 0i32;
    let mut prev_cr_bit = 0u32;
    let v_lf = _mm256_set1_epi8(b'\n' as i8);
    let v_cr = _mm256_set1_epi8(b'\r' as i8);
    let v_zero = _mm256_setzero_si256();
    let mut off = 0usize;
    while off + 32 <= buf.len() {
        let v = unsafe { _mm256_loadu_si256(buf.as_ptr().add(off) as *const __m256i) };
        let lf_m = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_lf)) as u32;
        let cr_m = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_cr)) as u32;
        let nul_m = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_zero)) as u32;
        has_non_ascii |= _mm256_movemask_epi8(v);
        h.lf_count += lf_m.count_ones() as u64;
        h.crlf_count += (lf_m & ((cr_m << 1) | prev_cr_bit)).count_ones() as u64;
        prev_cr_bit = cr_m >> 31;
        if nul_m != 0 {
            h.nul_count += nul_m.count_ones() as u64;
            if h.first_nul_off.is_none() {
                h.first_nul_off = Some(base_offset + off as u64 + nul_m.trailing_zeros() as u64);
            }
        }
        off += 32;
    }
    let mut prev_cr = prev_cr_bit != 0;
    for (i, &b) in buf[off..].iter().enumerate() {
        if b == b'\n' {
            h.lf_count += 1;
            if prev_cr {
                h.crlf_count += 1;
            }
        } else if b == 0 {
            h.nul_count += 1;
            if h.first_nul_off.is_none() {
                h.first_nul_off = Some(base_offset + (off + i) as u64);
            }
        }
        if b >= 0x80 {
            has_non_ascii = 1;
        }
        prev_cr = b == b'\r';
    }
    if has_non_ascii != 0 {
        h.invalid_utf8_count = 1;
    }
    h
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw")]
unsafe fn scan_avx512(buf: &[u8], base_offset: u64) -> ByteHazards {
    use core::arch::x86_64::*;
    let mut h = ByteHazards::default();
    let mut has_non_ascii = 0u64;
    let mut prev_cr_bit = 0u64;
    let v_lf = _mm512_set1_epi8(b'\n' as i8);
    let v_cr = _mm512_set1_epi8(b'\r' as i8);
    let v_zero = _mm512_setzero_si512();
    let mut off = 0usize;
    while off + 64 <= buf.len() {
        let v = unsafe { _mm512_loadu_si512(buf.as_ptr().add(off) as *const _) };
        let lf_m = _mm512_cmpeq_epi8_mask(v, v_lf);
        let cr_m = _mm512_cmpeq_epi8_mask(v, v_cr);
        let nul_m = _mm512_cmpeq_epi8_mask(v, v_zero);
        has_non_ascii |= _mm512_movepi8_mask(v);
        h.lf_count += lf_m.count_ones() as u64;
        h.crlf_count += (lf_m & ((cr_m << 1) | prev_cr_bit)).count_ones() as u64;
        prev_cr_bit = cr_m >> 63;
        if nul_m != 0 {
            h.nul_count += nul_m.count_ones() as u64;
            if h.first_nul_off.is_none() {
                h.first_nul_off = Some(base_offset + off as u64 + nul_m.trailing_zeros() as u64);
            }
        }
        off += 64;
    }
    let mut prev_cr = prev_cr_bit != 0;
    for (i, &b) in buf[off..].iter().enumerate() {
        if b == b'\n' {
            h.lf_count += 1;
            if prev_cr {
                h.crlf_count += 1;
            }
        } else if b == 0 {
            h.nul_count += 1;
            if h.first_nul_off.is_none() {
                h.first_nul_off = Some(base_offset + (off + i) as u64);
            }
        }
        if b >= 0x80 {
            has_non_ascii = 1;
        }
        prev_cr = b == b'\r';
    }
    if has_non_ascii != 0 {
        h.invalid_utf8_count = 1;
    }
    h
}

#[cfg(target_arch = "aarch64")]
unsafe fn scan_neon(buf: &[u8], base_offset: u64) -> ByteHazards {
    use core::arch::aarch64::*;
    let mut h = ByteHazards::default();
    let mut has_non_ascii = false;
    let mut prev_cr = false;
    let v_lf = unsafe { vdupq_n_u8(b'\n') };
    let v_zero = unsafe { vdupq_n_u8(0) };
    let v_hi = unsafe { vdupq_n_u8(0x80) };
    let mut off = 0usize;
    while off + 16 <= buf.len() {
        let v = unsafe { vld1q_u8(buf.as_ptr().add(off)) };
        let eq_lf = unsafe { vceqq_u8(v, v_lf) };
        let eq_z = unsafe { vceqq_u8(v, v_zero) };
        let hi = unsafe { vandq_u8(v, v_hi) };
        if unsafe { vmaxvq_u8(hi) } != 0 {
            has_non_ascii = true;
        }
        if unsafe { vmaxvq_u8(eq_z) } != 0 {
            for i in 0..16 {
                if buf[off + i] == 0 {
                    h.nul_count += 1;
                    if h.first_nul_off.is_none() {
                        h.first_nul_off = Some(base_offset + (off + i) as u64);
                    }
                }
            }
        }
        if unsafe { vmaxvq_u8(eq_lf) } != 0 {
            for i in 0..16 {
                let b = buf[off + i];
                if b == b'\n' {
                    h.lf_count += 1;
                    if prev_cr {
                        h.crlf_count += 1;
                    }
                }
                prev_cr = b == b'\r';
            }
        } else {
            prev_cr = buf[off + 15] == b'\r';
        }
        off += 16;
    }
    for (i, &b) in buf[off..].iter().enumerate() {
        if b == b'\n' {
            h.lf_count += 1;
            if prev_cr {
                h.crlf_count += 1;
            }
        } else if b == 0 {
            h.nul_count += 1;
            if h.first_nul_off.is_none() {
                h.first_nul_off = Some(base_offset + (off + i) as u64);
            }
        }
        has_non_ascii |= b >= 0x80;
        prev_cr = b == b'\r';
    }
    if has_non_ascii {
        h.invalid_utf8_count = 1;
    }
    h
}

/// Prefix-XOR over 64-bit quote mask: uses `PCLMULQDQ` carryless multiply on x86_64 when available,
/// falling back to 6-shift SWAR prefix-XOR (`O(1)` register ops).
#[inline(always)]
pub fn prefix_xor_u64(quote_mask: u64) -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("pclmulqdq") {
            return unsafe { prefix_xor_pclmul(quote_mask) };
        }
    }
    prefix_xor_swar(quote_mask)
}

#[inline(always)]
pub fn prefix_xor_swar(mut x: u64) -> u64 {
    x ^= x << 1;
    x ^= x << 2;
    x ^= x << 4;
    x ^= x << 8;
    x ^= x << 16;
    x ^= x << 32;
    x
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "pclmulqdq,sse2")]
unsafe fn prefix_xor_pclmul(quote_mask: u64) -> u64 {
    use core::arch::x86_64::*;
    let a = _mm_cvtsi64_si128(quote_mask as i64);
    let ones = _mm_set1_epi8(-1i8);
    let prod = _mm_clmulepi64_si128(a, ones, 0);
    _mm_cvtsi128_si64(prod) as u64
}

const MAX_CAPTURED_DELIMS: usize = 1024;

/// Fast SIMD/PCLMULQDQ CSV row & unquoted delimiter scanner over `buf`.
/// Calls `on_row(row_bytes, unquoted_delim_positions)` for each complete unquoted `\n` row.
/// Returns `(bytes_consumed_up_to_last_unquoted_lf, ended_inside_unclosed_quote)`.
pub fn scan_csv_records<F>(buf: &[u8], delim: u8, mut on_row: F) -> (usize, bool)
where
    F: FnMut(&[u8], &[usize]),
{
    scan_csv_records_ex(buf, delim, false, |row, delims, _| on_row(row, delims))
}

/// Extended SIMD/PCLMULQDQ CSV scanner supporting an initial `in_quotes` polarity and tracking
/// `total_delims` even when a pathological row has > 1,024 columns (keeping `delims` `<= 8 KiB`).
pub fn scan_csv_records_ex<F>(
    buf: &[u8],
    delim: u8,
    initial_in_quotes: bool,
    on_row: F,
) -> (usize, bool)
where
    F: FnMut(&[u8], &[usize], usize),
{
    let mut delims: Vec<usize> = Vec::with_capacity(64);
    scan_csv_records_reuse(buf, delim, initial_in_quotes, &mut delims, on_row)
}

/// Zero-allocation reusable delimiter-buffer variant of `scan_csv_records_ex`.
pub fn scan_csv_records_reuse<F>(
    buf: &[u8],
    delim: u8,
    initial_in_quotes: bool,
    delims: &mut Vec<usize>,
    mut on_row: F,
) -> (usize, bool)
where
    F: FnMut(&[u8], &[usize], usize),
{
    delims.clear();
    #[cfg_attr(not(target_arch = "x86_64"), allow(unused_mut))]
    let mut in_quotes_mask = if initial_in_quotes { u64::MAX } else { 0u64 };
    let mut row_start = 0usize;
    let mut total_delims = 0usize;
    let mut off = 0usize;

    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("avx512bw") && std::is_x86_feature_detected!("pclmulqdq") {
            unsafe {
                scan_csv_avx512_pclmul_loop(
                    buf,
                    delim,
                    &mut off,
                    &mut in_quotes_mask,
                    &mut row_start,
                    delims,
                    &mut total_delims,
                    &mut on_row,
                );
            }
        } else if std::is_x86_feature_detected!("avx2") {
            if std::is_x86_feature_detected!("pclmulqdq") {
                unsafe {
                    scan_csv_avx2_pclmul_loop(
                        buf,
                        delim,
                        &mut off,
                        &mut in_quotes_mask,
                        &mut row_start,
                        delims,
                        &mut total_delims,
                        &mut on_row,
                    );
                }
            } else {
                unsafe {
                    scan_csv_avx2_swar_loop(
                        buf,
                        delim,
                        &mut off,
                        &mut in_quotes_mask,
                        &mut row_start,
                        delims,
                        &mut total_delims,
                        &mut on_row,
                    );
                }
            }
        }
    }

    let mut in_q = in_quotes_mask != 0;
    while off < buf.len() {
        let b = buf[off];
        if b == b'"' {
            in_q = !in_q;
        } else if !in_q {
            if b == delim {
                total_delims += 1;
                if delims.len() < MAX_CAPTURED_DELIMS {
                    delims.push(off - row_start);
                }
            } else if b == b'\n' {
                let mut row = &buf[row_start..off];
                if row.last() == Some(&b'\r') {
                    row = &row[..row.len() - 1];
                }
                on_row(row, delims, total_delims);
                delims.clear();
                total_delims = 0;
                row_start = off + 1;
            }
        }
        off += 1;
    }

    (row_start, in_q)
}

/// Counts `"` (`0x22`) bytes in `buf` via `AVX-512BW` / `AVX2` / scalar (`> 30 GiB/s`) for exact parallel CSV stripe quote parity.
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
    buf.iter().filter(|&&b| b == b'"').count() as u64
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw")]
unsafe fn count_quotes_avx512(buf: &[u8]) -> u64 {
    use core::arch::x86_64::*;
    let v_q = _mm512_set1_epi8(b'"' as i8);
    let mut n = 0u64;
    let mut off = 0usize;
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
    let mut n = 0u64;
    let mut off = 0usize;
    while off + 32 <= buf.len() {
        let v = unsafe { _mm256_loadu_si256(buf.as_ptr().add(off) as *const __m256i) };
        n += (_mm256_movemask_epi8(_mm256_cmpeq_epi8(v, v_q)) as u32).count_ones() as u64;
        off += 32;
    }
    n + buf[off..].iter().filter(|&&b| b == b'"').count() as u64
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,pclmulqdq")]
#[allow(clippy::too_many_arguments)]
unsafe fn scan_csv_avx512_pclmul_loop<F>(
    buf: &[u8],
    delim: u8,
    off: &mut usize,
    in_quotes_mask: &mut u64,
    row_start: &mut usize,
    delims: &mut Vec<usize>,
    total_delims: &mut usize,
    on_row: &mut F,
) where
    F: FnMut(&[u8], &[usize], usize),
{
    use core::arch::x86_64::*;
    let v_q = _mm512_set1_epi8(b'"' as i8);
    let v_d = _mm512_set1_epi8(delim as i8);
    let v_lf = _mm512_set1_epi8(b'\n' as i8);
    let ones128 = _mm_set1_epi8(-1i8);

    while *off + 64 <= buf.len() {
        let v = unsafe { _mm512_loadu_si512(buf.as_ptr().add(*off) as *const _) };
        let q64 = _mm512_cmpeq_epi8_mask(v, v_q);
        let d64 = _mm512_cmpeq_epi8_mask(v, v_d);
        let lf64 = _mm512_cmpeq_epi8_mask(v, v_lf);

        let quoted_bits = if q64 == 0 {
            *in_quotes_mask
        } else {
            let prod = _mm_clmulepi64_si128(_mm_cvtsi64_si128(q64 as i64), ones128, 0);
            (_mm_cvtsi128_si64(prod) as u64) ^ *in_quotes_mask
        };
        *in_quotes_mask = ((quoted_bits as i64) >> 63) as u64;

        let unquoted_d = d64 & !quoted_bits;
        let unquoted_lf = lf64 & !quoted_bits;

        let mut events = unquoted_d | unquoted_lf;
        while events != 0 {
            let bit = events.trailing_zeros() as usize;
            let mask = 1u64 << bit;
            let abs_pos = *off + bit;
            if (unquoted_lf & mask) != 0 {
                let mut row = &buf[*row_start..abs_pos];
                if row.last() == Some(&b'\r') {
                    row = &row[..row.len() - 1];
                }
                on_row(row, delims, *total_delims);
                delims.clear();
                *total_delims = 0;
                *row_start = abs_pos + 1;
            } else {
                *total_delims += 1;
                if delims.len() < MAX_CAPTURED_DELIMS {
                    delims.push(abs_pos - *row_start);
                }
            }
            events &= events - 1;
        }

        *off += 64;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,pclmulqdq")]
#[allow(clippy::too_many_arguments)]
unsafe fn scan_csv_avx2_pclmul_loop<F>(
    buf: &[u8],
    delim: u8,
    off: &mut usize,
    in_quotes_mask: &mut u64,
    row_start: &mut usize,
    delims: &mut Vec<usize>,
    total_delims: &mut usize,
    on_row: &mut F,
) where
    F: FnMut(&[u8], &[usize], usize),
{
    use core::arch::x86_64::*;
    let v_q = _mm256_set1_epi8(b'"' as i8);
    let v_d = _mm256_set1_epi8(delim as i8);
    let v_lf = _mm256_set1_epi8(b'\n' as i8);
    let ones128 = _mm_set1_epi8(-1i8);

    while *off + 64 <= buf.len() {
        let p = unsafe { buf.as_ptr().add(*off) };
        let v0 = unsafe { _mm256_loadu_si256(p as *const __m256i) };
        let v1 = unsafe { _mm256_loadu_si256(p.add(32) as *const __m256i) };

        let q0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v0, v_q)) as u32 as u64;
        let q1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v1, v_q)) as u32 as u64;
        let d0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v0, v_d)) as u32 as u64;
        let d1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v1, v_d)) as u32 as u64;
        let lf0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v0, v_lf)) as u32 as u64;
        let lf1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v1, v_lf)) as u32 as u64;

        let q64 = q0 | (q1 << 32);
        let d64 = d0 | (d1 << 32);
        let lf64 = lf0 | (lf1 << 32);

        let quoted_bits = if q64 == 0 {
            *in_quotes_mask
        } else {
            let prod = _mm_clmulepi64_si128(_mm_cvtsi64_si128(q64 as i64), ones128, 0);
            (_mm_cvtsi128_si64(prod) as u64) ^ *in_quotes_mask
        };
        *in_quotes_mask = ((quoted_bits as i64) >> 63) as u64;

        let unquoted_d = d64 & !quoted_bits;
        let unquoted_lf = lf64 & !quoted_bits;

        let mut events = unquoted_d | unquoted_lf;
        while events != 0 {
            let bit = events.trailing_zeros() as usize;
            let mask = 1u64 << bit;
            let abs_pos = *off + bit;
            if (unquoted_lf & mask) != 0 {
                let mut row = &buf[*row_start..abs_pos];
                if row.last() == Some(&b'\r') {
                    row = &row[..row.len() - 1];
                }
                on_row(row, delims, *total_delims);
                delims.clear();
                *total_delims = 0;
                *row_start = abs_pos + 1;
            } else {
                *total_delims += 1;
                if delims.len() < MAX_CAPTURED_DELIMS {
                    delims.push(abs_pos - *row_start);
                }
            }
            events &= events - 1;
        }

        *off += 64;
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[allow(clippy::too_many_arguments)]
unsafe fn scan_csv_avx2_swar_loop<F>(
    buf: &[u8],
    delim: u8,
    off: &mut usize,
    in_quotes_mask: &mut u64,
    row_start: &mut usize,
    delims: &mut Vec<usize>,
    total_delims: &mut usize,
    on_row: &mut F,
) where
    F: FnMut(&[u8], &[usize], usize),
{
    use core::arch::x86_64::*;
    let v_q = _mm256_set1_epi8(b'"' as i8);
    let v_d = _mm256_set1_epi8(delim as i8);
    let v_lf = _mm256_set1_epi8(b'\n' as i8);

    while *off + 64 <= buf.len() {
        let p = unsafe { buf.as_ptr().add(*off) };
        let v0 = unsafe { _mm256_loadu_si256(p as *const __m256i) };
        let v1 = unsafe { _mm256_loadu_si256(p.add(32) as *const __m256i) };

        let q0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v0, v_q)) as u32 as u64;
        let q1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v1, v_q)) as u32 as u64;
        let d0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v0, v_d)) as u32 as u64;
        let d1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v1, v_d)) as u32 as u64;
        let lf0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v0, v_lf)) as u32 as u64;
        let lf1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(v1, v_lf)) as u32 as u64;

        let q64 = q0 | (q1 << 32);
        let d64 = d0 | (d1 << 32);
        let lf64 = lf0 | (lf1 << 32);

        let quoted_bits =
            if q64 == 0 { *in_quotes_mask } else { prefix_xor_swar(q64) ^ *in_quotes_mask };
        *in_quotes_mask = ((quoted_bits as i64) >> 63) as u64;

        let unquoted_d = d64 & !quoted_bits;
        let unquoted_lf = lf64 & !quoted_bits;

        let mut events = unquoted_d | unquoted_lf;
        while events != 0 {
            let bit = events.trailing_zeros() as usize;
            let mask = 1u64 << bit;
            let abs_pos = *off + bit;
            if (unquoted_lf & mask) != 0 {
                let mut row = &buf[*row_start..abs_pos];
                if row.last() == Some(&b'\r') {
                    row = &row[..row.len() - 1];
                }
                on_row(row, delims, *total_delims);
                delims.clear();
                *total_delims = 0;
                *row_start = abs_pos + 1;
            } else {
                *total_delims += 1;
                if delims.len() < MAX_CAPTURED_DELIMS {
                    delims.push(abs_pos - *row_start);
                }
            }
            events &= events - 1;
        }

        *off += 64;
    }
}
