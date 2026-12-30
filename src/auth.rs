//! Keyed cache authentication (`SipHash-2-4` + superscalar `keyed_fast_hash64`),
//! pure-Rust FIPS 180-4 `sha256` release verification, and per-user CSPRNG key management.

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::{
    fs::{self, OpenOptions},
    io::{self, ErrorKind, Read, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};

use crate::sys::{
    atomic_replace_file, create_private_dir_all, le_u64, open_private_rw, open_private_temp,
};

#[inline(always)]
pub const fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

#[inline(always)]
const fn fold_mul128(a: u64, b: u64) -> u64 {
    let p = (a as u128).wrapping_mul(b as u128);
    (p as u64) ^ ((p >> 64) as u64)
}

#[inline(always)]
const fn const_u32_le(b: &[u8], i: usize) -> u64 {
    (b[i] as u64) | ((b[i + 1] as u64) << 8) | ((b[i + 2] as u64) << 16) | ((b[i + 3] as u64) << 24)
}

#[inline(always)]
const fn const_u64_le(b: &[u8], i: usize) -> u64 {
    const_u32_le(b, i) | (const_u32_le(b, i + 4) << 32)
}

/// Ultra-low-latency `wyhash`-style 64-bit hash (`1..=4` `mulx` instructions for cells, keys & values).
#[inline(always)]
pub const fn rapid_hash64(bytes: &[u8]) -> u64 {
    const W0: u64 = 0xa076_1d64_78bd_642f;
    const W1: u64 = 0xe703_7ed1_a0b4_28db;
    const W2: u64 = 0x8ebc_6af0_9c88_c6e3;
    let len = bytes.len();
    let mut seed = 0x9e37_79b9_7f4a_7c15u64 ^ fold_mul128(len as u64, W0);
    let (a, b) = if len <= 16 {
        if len >= 4 {
            let delta = (len & 24) >> (len >> 3);
            let a0 = (const_u32_le(bytes, 0) << 32) | const_u32_le(bytes, len - 4);
            let b0 = (const_u32_le(bytes, delta) << 32) | const_u32_le(bytes, len - 4 - delta);
            (a0, b0)
        } else if len > 0 {
            let a0 = ((bytes[0] as u64) << 16)
                | ((bytes[len >> 1] as u64) << 8)
                | (bytes[len - 1] as u64);
            (a0, 0)
        } else {
            (0, 0)
        }
    } else {
        let mut i = len;
        let mut p = 0usize;
        if i > 48 {
            let mut see1 = seed;
            let mut see2 = seed;
            while i > 48 {
                seed = fold_mul128(const_u64_le(bytes, p) ^ W1, const_u64_le(bytes, p + 8) ^ seed);
                see1 = fold_mul128(
                    const_u64_le(bytes, p + 16) ^ W2,
                    const_u64_le(bytes, p + 24) ^ see1,
                );
                see2 = fold_mul128(
                    const_u64_le(bytes, p + 32) ^ W0,
                    const_u64_le(bytes, p + 40) ^ see2,
                );
                p += 48;
                i -= 48;
            }
            seed ^= see1 ^ see2;
        }
        while i > 16 {
            seed = fold_mul128(const_u64_le(bytes, p) ^ W1, const_u64_le(bytes, p + 8) ^ seed);
            p += 16;
            i -= 16;
        }
        (const_u64_le(bytes, len - 16), const_u64_le(bytes, len - 8))
    };
    fold_mul128(W1 ^ (len as u64), fold_mul128(a ^ W1, b ^ seed))
}

#[inline]
pub fn fast_hash64(bytes: &[u8]) -> u64 {
    const K0: [u8; 16] = [
        0x9e, 0x37, 0x79, 0xb9, 0x7f, 0x4a, 0x7c, 0x15, 0xf3, 0x9c, 0xc0, 0x60, 0x5c, 0xed, 0xc8,
        0x34,
    ];
    keyed_fast_hash64(&K0, bytes)
}

pub fn keyed_fast_hash64(key: &[u8; 16], bytes: &[u8]) -> u64 {
    const P1: u64 = 0x9e37_79b1_85eb_ca87;
    const P2: u64 = 0xc2b2_ae3d_27d4_eb4f;
    let k0 = le_u64(key, 0);
    let k1 = le_u64(key, 8);

    let mut off = 0usize;
    let mut acc = if bytes.len() >= 64 {
        let mut s = [
            k0 ^ P1,
            k1 ^ P2,
            k0.rotate_left(17) ^ P2,
            k1.rotate_left(31) ^ P1,
            k0.wrapping_add(P1),
            k1.wrapping_add(P2),
            k0 ^ 0x517c_c1b7_2722_0a95,
            k1 ^ 0x94d0_49bb_1331_11eb,
        ];
        while off + 64 <= bytes.len() {
            for (lane, state) in s.iter_mut().enumerate() {
                let w = le_u64(bytes, off + lane * 8);
                *state = state.wrapping_add(w.wrapping_mul(P2)).rotate_left(31).wrapping_mul(P1);
            }
            off += 64;
        }
        let a = s[0].rotate_left(1).wrapping_add(s[1].rotate_left(7));
        let b = s[2].rotate_left(12).wrapping_add(s[3].rotate_left(18));
        let c = s[4].rotate_left(23).wrapping_add(s[5].rotate_left(29));
        let d = s[6].rotate_left(37).wrapping_add(s[7].rotate_left(43));
        mix64(a ^ b ^ c ^ d ^ (bytes.len() as u64))
    } else {
        mix64(k0 ^ k1.rotate_left(23) ^ (bytes.len() as u64).wrapping_mul(P1))
    };

    while off + 8 <= bytes.len() {
        acc = mix64(acc ^ le_u64(bytes, off).wrapping_mul(P2));
        off += 8;
    }
    if off < bytes.len() {
        let mut tail = 0u64;
        for (i, &b) in bytes[off..].iter().enumerate() {
            tail |= u64::from(b) << (i * 8);
        }
        acc = mix64(acc ^ tail.wrapping_mul(P1));
    }
    mix64(acc ^ k1)
}

pub fn siphash24_keyed(key: &[u8; 16], data: &[u8]) -> u64 {
    let k0 = le_u64(key, 0);
    let k1 = le_u64(key, 8);
    let mut v0 = k0 ^ 0x736f_6d65_7073_6575;
    let mut v1 = k1 ^ 0x646f_7261_6e64_6f6d;
    let mut v2 = k0 ^ 0x6c79_6765_6e65_7261;
    let mut v3 = k1 ^ 0x7465_6462_7974_6573;

    macro_rules! sipround {
        () => {
            v0 = v0.wrapping_add(v1);
            v1 = v1.rotate_left(13) ^ v0;
            v0 = v0.rotate_left(32);
            v2 = v2.wrapping_add(v3);
            v3 = v3.rotate_left(16) ^ v2;
            v0 = v0.wrapping_add(v3);
            v3 = v3.rotate_left(21) ^ v0;
            v2 = v2.wrapping_add(v1);
            v1 = v1.rotate_left(17) ^ v2;
            v2 = v2.rotate_left(32);
        };
    }

    let mut off = 0usize;
    while off + 8 <= data.len() {
        let m = le_u64(data, off);
        v3 ^= m;
        sipround!();
        sipround!();
        v0 ^= m;
        off += 8;
    }
    let mut b = ((data.len() & 0xff) as u64) << 56;
    for (i, &byte) in data[off..].iter().enumerate() {
        b |= u64::from(byte) << (i * 8);
    }
    v3 ^= b;
    sipround!();
    sipround!();
    v0 ^= b;
    v2 ^= 0xff;
    sipround!();
    sipround!();
    sipround!();
    sipround!();
    v0 ^ v1 ^ v2 ^ v3
}

/// Pure-Rust FIPS 180-4 SHA-256 returning lowercase 64-character hex digest.
pub fn sha256(mut src: impl Read) -> io::Result<String> {
    #[rustfmt::skip]
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    const CHUNK: usize = 64 * 1024;
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let (mut buf, mut total) = (Vec::with_capacity(CHUNK + 72), 0u64);
    loop {
        buf.clear();
        src.by_ref().take(CHUNK as u64).read_to_end(&mut buf)?;
        total += buf.len() as u64;
        let last = buf.len() < CHUNK;
        if last {
            buf.push(0x80);
            while buf.len() % 64 != 56 {
                buf.push(0);
            }
            buf.extend_from_slice(&(total * 8).to_be_bytes());
        }
        for block in buf.as_chunks::<64>().0 {
            let mut w = [0u32; 64];
            for (slot, word) in w.iter_mut().zip(block.as_chunks::<4>().0) {
                *slot = u32::from_be_bytes(*word);
            }
            for i in 16..64 {
                let (x, y) = (w[i - 15], w[i - 2]);
                let s0 = x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
                let s1 = y.rotate_right(17) ^ y.rotate_right(19) ^ (y >> 10);
                w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
            }
            let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
            for (k, wi) in K.iter().zip(w) {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ (!e & g);
                let t1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(*k).wrapping_add(wi);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
                (h, g, f, e) = (g, f, e, d.wrapping_add(t1));
                (d, c, b, a) = (c, b, a, t1.wrapping_add(t2));
            }
            for (st, add) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
                *st = st.wrapping_add(add);
            }
        }
        if last {
            return Ok(state.map(|word| format!("{word:08x}")).concat());
        }
    }
}

static SECRET_CACHE: Mutex<Option<(PathBuf, [u8; 16])>> = Mutex::new(None);

pub(crate) fn fill_os_random(out: &mut [u8]) -> bool {
    #[cfg(unix)]
    {
        OpenOptions::new()
            .read(true)
            .open("/dev/urandom")
            .is_ok_and(|mut f| f.read_exact(out).is_ok() && out.iter().any(|&b| b != 0))
    }
    #[cfg(windows)]
    {
        #[link(name = "bcrypt")]
        unsafe extern "system" {
            fn BCryptGenRandom(h: *mut core::ffi::c_void, p: *mut u8, n: u32, f: u32) -> i32;
        }
        #[link(name = "advapi32")]
        unsafe extern "system" {
            fn SystemFunction036(p: *mut u8, n: u32) -> u8;
        }
        let n = out.len() as u32;
        let ok = unsafe { BCryptGenRandom(core::ptr::null_mut(), out.as_mut_ptr(), n, 2) == 0 }
            || unsafe { SystemFunction036(out.as_mut_ptr(), n) != 0 };
        ok && out.iter().any(|&b| b != 0)
    }
    #[cfg(target_os = "wasi")]
    {
        #[link(wasm_import_module = "wasi_snapshot_preview1")]
        unsafe extern "C" {
            fn random_get(buf: *mut u8, buf_len: usize) -> u16;
        }
        (unsafe { random_get(out.as_mut_ptr(), out.len()) == 0 }) && out.iter().any(|&b| b != 0)
    }
    #[cfg(not(any(unix, windows, target_os = "wasi")))]
    {
        let _ = out;
        false
    }
}

#[cfg(unix)]
fn is_nofollow_symlink_err(raw: Option<i32>) -> bool {
    #[cfg(any(
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
        target_os = "macos",
        target_os = "ios"
    ))]
    if raw == Some(libc::EFTYPE) {
        return true;
    }
    matches!(raw, Some(libc::ELOOP | libc::EMLINK))
}

pub fn cache_secret_for_dir(cache_dir: &Path) -> Option<[u8; 16]> {
    if crate::sys::is_elevated_setid() {
        return None;
    }
    enum State {
        Valid([u8; 16]),
        Missing,
        Invalid,
        Transient,
    }
    if let Ok(g) = SECRET_CACHE.lock()
        && let Some((ref d, k)) = *g
        && d == cache_dir
    {
        return Some(k);
    }
    let key_path = cache_dir.join("zpeek.key");
    let read_existing = |kp: &Path| -> State {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let mut f = match opts.open(kp) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return State::Missing,
            #[cfg(unix)]
            Err(e) if is_nofollow_symlink_err(e.raw_os_error()) => return State::Invalid,
            Err(e) if e.kind() == ErrorKind::PermissionDenied => return State::Invalid,
            Err(_) => return State::Transient,
        };
        #[cfg(unix)]
        {
            let Ok(m) = f.metadata() else { return State::Transient };
            if !m.is_file()
                || m.len() != 16
                || m.uid() != crate::sys::euid()
                || m.nlink() != 1
                || (m.permissions().mode() & 0o077) != 0
            {
                return State::Invalid;
            }
        }
        #[cfg(not(unix))]
        if !f
            .metadata()
            .is_ok_and(|m| !crate::sys::is_symlink_or_reparse(&m) && m.is_file() && m.len() == 16)
        {
            return State::Invalid;
        }
        let mut k = [0u8; 16];
        match f.read_exact(&mut k) {
            Ok(()) if k != [0u8; 16] => State::Valid(k),
            Ok(()) => State::Invalid,
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => State::Invalid,
            Err(_) => State::Transient,
        }
    };
    let valid_opt = |s| if let State::Valid(v) = s { Some(v) } else { None };
    let k = match read_existing(&key_path) {
        State::Valid(v) => v,
        State::Transient => return None,
        State::Missing | State::Invalid => {
            create_private_dir_all(cache_dir).ok()?;
            let lock_file = open_private_rw(&cache_dir.join("zpeek.key.lock"), false).ok()?;
            let dl = Instant::now() + Duration::from_secs(2);
            while let Err(fs::TryLockError::WouldBlock) = lock_file.try_lock() {
                if Instant::now() >= dl {
                    return valid_opt(read_existing(&key_path));
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            let rechecked = match read_existing(&key_path) {
                State::Valid(v) => Some(v),
                State::Transient => return None,
                State::Missing | State::Invalid => {
                    let mut fresh = [0u8; 16];
                    if !fill_os_random(&mut fresh) {
                        return None;
                    }
                    let (mut f, tmp) = open_private_temp(&key_path, "key").ok()?;
                    let ok = f.write_all(&fresh).and_then(|()| f.sync_data()).is_ok();
                    drop(f);
                    if !ok || atomic_replace_file(&tmp, &key_path).is_err() {
                        let _ = fs::remove_file(&tmp);
                        if !ok {
                            return None;
                        }
                    }
                    valid_opt(read_existing(&key_path))
                }
            };
            drop(lock_file);
            rechecked?
        }
    };
    if let Ok(mut g) = SECRET_CACHE.lock() {
        *g = Some((cache_dir.to_path_buf(), k));
    }
    Some(k)
}
