//! Cross-platform SIGBUS-proof positional I/O, `0700`/`0600` private cache primitives,
//! umbrella directory guards, terminal control-byte sanitization, and isolated scratch helpers.

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(windows)]
use std::os::windows::fs::FileExt;
use std::{
    env,
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{self, ErrorKind, Read, Write},
    path::{Component, Path, PathBuf},
    sync::{
        OnceLock,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, UNIX_EPOCH},
};

pub(crate) struct CountingReader<'a, R> {
    pub inner: R,
    pub bytes: &'a mut u64,
}

impl<R: Read> Read for CountingReader<'_, R> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(dst)?;
        *self.bytes += n as u64;
        Ok(n)
    }
}

impl<R: io::Seek> io::Seek for CountingReader<'_, R> {
    fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

pub(crate) fn read_peek_buf<R: Read + ?Sized>(
    r: &mut R,
    dst: &mut [u8],
) -> (usize, bool, Option<io::Error>) {
    let mut n = 0usize;
    while n < dst.len() {
        match r.read(&mut dst[n..]) {
            Ok(0) => return (n, true, None),
            Ok(k) => n += k,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return (n, false, Some(e)),
        }
    }
    (n, false, None)
}

static TEMP_SEQ: AtomicU32 = AtomicU32::new(1);
static PROC_NONCE: OnceLock<u64> = OnceLock::new();

pub fn proc_nonce() -> u64 {
    *PROC_NONCE.get_or_init(|| {
        let mut raw = [0u8; 8];
        let _ = crate::auth::fill_os_random(&mut raw);
        let nanos = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        let stack_addr = (&raw as *const [u8; 8] as usize) as u64;
        let pid = u64::from(std::process::id()).rotate_left(17);
        crate::auth::mix64(
            u64::from_ne_bytes(raw)
                ^ nanos.rotate_left(29)
                ^ stack_addr.rotate_left(11)
                ^ pid
                ^ 0x9e37_79b9_7f4a_7c15,
        )
        .max(1)
    })
}

#[inline]
pub fn should_sweep_cache(env_override_var: &str) -> bool {
    env::var_os(env_override_var).is_some()
        || (proc_nonce().wrapping_add(u64::from(TEMP_SEQ.fetch_add(1, Ordering::Relaxed))) & 63)
            == 0
}

macro_rules! endian_rd {
    ($($fn:ident($ty:ty, $m:ident, $n:literal);)+) => {$(
        #[inline(always)]
        pub fn $fn(b: &[u8], o: usize) -> $ty { <$ty>::$m(b[o..o + $n].try_into().unwrap()) }
    )+};
}
endian_rd! {
    le_u16(u16, from_le_bytes, 2); le_i16(i16, from_le_bytes, 2);
    le_u32(u32, from_le_bytes, 4); le_i32(i32, from_le_bytes, 4);
    le_u64(u64, from_le_bytes, 8); le_i64(i64, from_le_bytes, 8);
    be_u16(u16, from_be_bytes, 2); be_i16(i16, from_be_bytes, 2);
    be_u32(u32, from_be_bytes, 4); be_i32(i32, from_be_bytes, 4);
    be_u64(u64, from_be_bytes, 8); be_i64(i64, from_be_bytes, 8);
}

#[cfg(unix)]
#[inline]
pub fn euid() -> u32 {
    unsafe { libc::geteuid() }
}

#[inline]
pub fn is_elevated_setid() -> bool {
    #[cfg(unix)]
    {
        static ELEVATED: OnceLock<bool> = OnceLock::new();
        *ELEVATED.get_or_init(|| {
            if unsafe { libc::getuid() != libc::geteuid() || libc::getgid() != libc::getegid() } {
                return true;
            }
            #[cfg(any(target_os = "linux", target_os = "android"))]
            if unsafe { libc::getauxval(libc::AT_SECURE) != 0 } {
                return true;
            }
            false
        })
    }
    #[cfg(not(unix))]
    false
}

pub fn ignore_benign_signals() {
    #[cfg(unix)]
    {
        static ONCE: OnceLock<()> = OnceLock::new();
        ONCE.get_or_init(|| unsafe {
            let _ = libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            let _ = libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        });
    }
}

/// Marks inherited descriptors `>= 3` `FD_CLOEXEC` before exec so detached children never hold pipes/locks.
#[cfg(unix)]
pub(crate) unsafe fn mark_inherited_fds_cloexec() {
    unsafe {
        #[cfg(target_os = "linux")]
        if libc::syscall(libc::SYS_close_range, 3 as libc::c_uint, u32::MAX, 4 as libc::c_uint) == 0
        {
            return;
        }
        let mut rl = core::mem::zeroed::<libc::rlimit>();
        #[allow(clippy::useless_conversion)]
        let upper = if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) == 0 {
            u64::try_from(rl.rlim_cur).unwrap_or(4096).min(4096) as libc::c_int
        } else {
            1024
        };
        for fd in 3..upper {
            let fl = libc::fcntl(fd, libc::F_GETFD);
            if fl >= 0 && (fl & libc::FD_CLOEXEC) == 0 {
                let _ = libc::fcntl(fd, libc::F_SETFD, fl | libc::FD_CLOEXEC);
            }
        }
    }
}

pub fn effective_worker_threads(default_cap: usize, max_needed: usize) -> usize {
    if cfg!(target_os = "wasi") {
        return 1;
    }
    for var in ["ZPEEK_THREADS", "RAYON_NUM_THREADS"] {
        if let Some(n) =
            env::var_os(var).and_then(|v| v.to_str()?.parse::<usize>().ok()).filter(|&n| n >= 1)
        {
            return n.min(16).min(max_needed.max(1));
        }
    }
    if env::var_os("ZPEEK_SWARM").is_some_and(|v| v == "1" || v == "true") {
        return 1;
    }
    let host_cpus = std::thread::available_parallelism().map_or(2, |n| n.get());
    #[cfg_attr(any(not(unix), target_os = "android"), allow(unused_mut))]
    let mut cap = host_cpus.min(default_cap.clamp(1, 16));

    #[cfg(target_os = "linux")]
    {
        if let Ok(s) = fs::read_to_string("/sys/fs/cgroup/cpu.max") {
            let mut it = s.split_whitespace();
            if let (Some(qs), Some(ps)) = (it.next(), it.next())
                && let (Ok(q), Ok(p)) = (qs.parse::<u64>(), ps.parse::<u64>())
                && p > 0
            {
                cap = cap.min(usize::try_from(q.div_ceil(p).max(1)).unwrap_or(usize::MAX));
            }
        } else if let (Ok(qs), Ok(ps)) = (
            fs::read_to_string("/sys/fs/cgroup/cpu/cpu.cfs_quota_us"),
            fs::read_to_string("/sys/fs/cgroup/cpu/cpu.cfs_period_us"),
        ) && let (Ok(q), Ok(p)) = (qs.trim().parse::<i64>(), ps.trim().parse::<i64>())
            && q > 0
            && p > 0
        {
            cap = cap.min(usize::try_from(((q + p - 1) / p).max(1)).unwrap_or(usize::MAX));
        }
    }

    #[cfg(all(unix, not(target_os = "android")))]
    {
        let phys = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) }.max(host_cpus as _) as f64;
        #[cfg(target_os = "linux")]
        let load1 = fs::read_to_string("/proc/loadavg")
            .ok()
            .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok());
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly",
            target_os = "solaris",
            target_os = "illumos",
        ))]
        let load1 = {
            let mut avg = [0.0f64; 1];
            (unsafe { libc::getloadavg(avg.as_mut_ptr(), 1) } == 1).then_some(avg[0])
        };
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly",
            target_os = "solaris",
            target_os = "illumos",
        )))]
        let load1 = None::<f64>;
        if let Some(l1) = load1 {
            if l1 >= (phys * 0.50).max(4.0) {
                cap = 1;
            } else if l1 >= (phys * 0.20).max(2.0) {
                cap = cap.min(2);
            }
        }
    }
    cap.min(max_needed.max(1)).max(1)
}

/// Positional read loop that never uses `mmap` (immune to `SIGBUS` on live-truncated files).
pub fn pread_full(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<usize> {
    let mut total = 0usize;
    while !buf.is_empty() {
        #[cfg(unix)]
        let res = file.read_at(buf, offset);
        #[cfg(target_os = "wasi")]
        let res = {
            #[repr(C)]
            struct Iov(*mut u8, usize);
            #[link(wasm_import_module = "wasi_snapshot_preview1")]
            unsafe extern "C" {
                fn fd_pread(fd: i32, iovs: *const Iov, len: usize, off: u64, n: *mut usize) -> u16;
            }
            let (iov, mut n) = (Iov(buf.as_mut_ptr(), buf.len()), 0usize);
            let rc =
                unsafe { fd_pread(std::os::fd::AsRawFd::as_raw_fd(file), &iov, 1, offset, &mut n) };
            if rc == 0 { Ok(n) } else { Err(io::Error::from_raw_os_error(i32::from(rc))) }
        };
        #[cfg(windows)]
        let res = file.seek_read(buf, offset);
        #[cfg(not(any(unix, windows, target_os = "wasi")))]
        let res = {
            use std::io::{Seek, SeekFrom};
            let mut clone = file.try_clone()?;
            clone.seek(SeekFrom::Start(offset)).and_then(|_| clone.read(buf))
        };
        match res {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                offset = offset.saturating_add(n as u64);
                buf = &mut buf[n..];
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

/// Checks whether a path resolves to a Windows Win32 device prefix (`\\.\` / `//./`) or a
/// legacy DOS reserved device stem (`CON`, `CON .csv`, `LPT1 .txt`, `NUL:stream`).
pub fn is_dos_reserved_name(path: &Path) -> bool {
    let s = path.to_string_lossy();
    if s.starts_with(r"\\.\") || s.starts_with("//./") {
        return true;
    }
    let leaf = s.rsplit(['/', '\\']).next().unwrap_or(&s);
    let stem = leaf.split(['.', ':']).next().unwrap_or("").trim_end_matches([' ', '.']);
    let up = stem.to_ascii_uppercase();
    matches!(up.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || ((up.starts_with("COM") || up.starts_with("LPT"))
            && (up.len() == 4 && matches!(up.as_bytes()[3], b'1'..=b'9')
                || matches!(
                    up.strip_prefix("COM").or_else(|| up.strip_prefix("LPT")),
                    Some("\u{00b9}" | "\u{00b2}" | "\u{00b3}")
                )))
}

/// Opens a regular file read-only without blocking on FIFOs/DOS devices and without acquiring locks.
pub fn open_regular_ro(path: &Path) -> io::Result<(File, FileStamp)> {
    if (cfg!(windows) || path.to_string_lossy().starts_with(r"\\.\")) && is_dos_reserved_name(path)
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("refusing reserved Windows device name '{}'", path.display()),
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NONBLOCK);
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("'{}' is not a regular file", path.display()),
        ));
    }
    let stamp = FileStamp::from_file_and_meta(&file, &meta);
    Ok((file, stamp))
}

/// Opens a regular file read-only without following leaf symlinks/reparse points and without
/// mutating file permissions (used by read-only `--audit-agents` checks on `0644` skill files).
pub fn open_regular_ro_nofollow(path: &Path) -> Option<(File, fs::Metadata)> {
    if fs::symlink_metadata(path).map_or(true, |m| is_symlink_or_reparse(&m)) {
        return None;
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let f = opts.open(path).ok()?;
    let m = f.metadata().ok().filter(|m| m.is_file() && !is_symlink_or_reparse(m))?;
    Some((f, m))
}

pub fn reopen_for_worker(path: &Path, expected: &FileStamp) -> Option<File> {
    if !cfg!(windows) {
        return None;
    }
    let (f, got) = open_regular_ro(path).ok()?;
    let id_missing = |i: u64| i == 0 || i == u64::MAX;
    let same_id = got.dev == expected.dev
        && (id_missing(expected.ino) || id_missing(got.ino) || got.ino == expected.ino);
    (same_id && got.size == expected.size && got.mtime_ns == expected.mtime_ns).then_some(f)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct FileStamp {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_ns: u64,
    pub ctime_ns: u64,
}

#[cfg(not(unix))]
fn to_epoch_ns(r: io::Result<std::time::SystemTime>, def: u64) -> u64 {
    r.ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(def, |d| d.as_nanos() as u64)
}

impl FileStamp {
    pub fn from_file_and_meta(file: &File, meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            let _ = file;
            let mtime_ns = (meta.mtime() as u64)
                .wrapping_mul(1_000_000_000)
                .wrapping_add(meta.mtime_nsec() as u64);
            let ctime_ns = (meta.ctime() as u64)
                .wrapping_mul(1_000_000_000)
                .wrapping_add(meta.ctime_nsec() as u64);
            Self { dev: meta.dev(), ino: meta.ino(), size: meta.len(), mtime_ns, ctime_ns }
        }
        #[cfg(not(unix))]
        {
            let mtime_ns = to_epoch_ns(meta.modified(), 0);
            #[cfg(windows)]
            {
                let (dev, ino) = win_file_id(file).unwrap_or((0, 0));
                return Self {
                    dev,
                    ino,
                    size: meta.len(),
                    mtime_ns,
                    ctime_ns: to_epoch_ns(meta.created(), mtime_ns),
                };
            }
            #[cfg(not(windows))]
            {
                let _ = file;
                Self { dev: 0, ino: 0, size: meta.len(), mtime_ns, ctime_ns: mtime_ns }
            }
        }
    }
}

#[cfg(windows)]
fn win_file_id(file: &File) -> Option<(u64, u64)> {
    use std::os::windows::io::AsRawHandle;
    #[repr(C)]
    struct FileIdInfo {
        vol: u64,
        id: [u8; 16],
    }
    #[repr(C)]
    struct ByHandleFileInfo {
        attrs: u32,
        times: [u32; 6],
        vol: u32,
        size: [u32; 2],
        links: u32,
        idx_hi: u32,
        idx_lo: u32,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetFileInformationByHandleEx(
            f: *mut core::ffi::c_void,
            cls: u32,
            info: *mut core::ffi::c_void,
            sz: u32,
        ) -> i32;
        fn GetFileInformationByHandle(
            f: *mut core::ffi::c_void,
            info: *mut ByHandleFileInfo,
        ) -> i32;
    }
    let mut id128 = FileIdInfo { vol: 0, id: [0; 16] };
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            18, // FileIdInfo (supports 128-bit ReFS / Dev Drive IDs)
            (&raw mut id128).cast(),
            core::mem::size_of::<FileIdInfo>() as u32,
        )
    } != 0
    {
        let (lo, hi) = (le_u64(&id128.id, 0), le_u64(&id128.id, 8));
        let ino = if hi == 0 {
            lo
        } else {
            crate::auth::mix64(lo ^ hi.rotate_left(31) ^ 0x517c_c1b7_2722_0a95)
        };
        return Some((id128.vol, ino));
    }
    let mut info = unsafe { core::mem::zeroed::<ByHandleFileInfo>() };
    (unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } != 0)
        .then(|| (u64::from(info.vol), (u64::from(info.idx_hi) << 32) | u64::from(info.idx_lo)))
}

#[inline]
pub fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    if (std::os::windows::fs::MetadataExt::file_attributes(meta) & 0x400) != 0 {
        return true;
    }
    meta.file_type().is_symlink()
}

/// Strips Windows `\\?\` verbatim prefixes (`\\?\C:\...` -> `C:\...`, `\\?\UNC\srv\sh` -> `\\srv\sh`),
/// preserving `\\?\Volume{GUID}\...` mount-point paths.
pub fn strip_verbatim_prefix(p: &Path) -> PathBuf {
    let Some(s) = p.to_str() else { return p.to_path_buf() };
    if let Some(unc) = s.strip_prefix(r"\\?\UNC\").or_else(|| s.strip_prefix(r"\\?\unc\")) {
        return PathBuf::from(format!(r"\\{unc}"));
    }
    if let Some(rest) = s.strip_prefix(r"\\?\")
        && rest.len() >= 2
        && rest.as_bytes()[0].is_ascii_alphabetic()
        && rest.as_bytes()[1] == b':'
    {
        return PathBuf::from(rest);
    }
    p.to_path_buf()
}

pub fn user_home_dir() -> Option<PathBuf> {
    env_abs_dir("HOME").or_else(|| env_abs_dir("USERPROFILE"))
}

pub fn env_abs_dir(key: &str) -> Option<PathBuf> {
    let p = PathBuf::from(env::var_os(key).filter(|v| !is_elevated_setid() && !v.is_empty())?);
    (p.is_absolute() && p.parent().is_some() && !is_volatile_tmp_path(&p)).then_some(p)
}

fn is_volatile_slash_str(raw: &str) -> bool {
    let slash = raw.replace('\\', "/");
    let s = slash.strip_prefix("//?/").unwrap_or(&slash);
    if ["/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp", "/dev/shm", "/run/shm"]
        .iter()
        .any(|bad| s == *bad || s.strip_prefix(bad).is_some_and(|r| r.starts_with('/')))
    {
        return true;
    }
    let after = if s.len() >= 2 && s.as_bytes()[0].is_ascii_alphabetic() && s.as_bytes()[1] == b':'
    {
        &s[2..]
    } else {
        s
    };
    let low = after.to_ascii_lowercase();
    low == "/windows/temp" || low.starts_with("/windows/temp/")
}

fn is_volatile_lexical(cand: &Path) -> bool {
    is_volatile_slash_str(&cand.to_string_lossy())
        || is_volatile_slash_str(&normalize_lexical(cand).to_string_lossy())
}

fn walk_volatile_check(p: &Path, acc: &mut PathBuf, hops: &mut usize) -> bool {
    for comp in p.components() {
        match comp {
            Component::Prefix(pre) => {
                acc.clear();
                acc.push(pre.as_os_str());
            }
            Component::RootDir => {
                let saved = acc.components().find_map(|c| match c {
                    Component::Prefix(pre) => Some(PathBuf::from(pre.as_os_str())),
                    _ => None,
                });
                acc.clear();
                if let Some(pre) = saved {
                    acc.push(pre);
                }
                acc.push(comp.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if is_volatile_lexical(acc) {
                    return true;
                }
                acc.pop();
            }
            Component::Normal(seg) => {
                acc.push(seg);
                if is_volatile_lexical(acc) {
                    return true;
                }
                if let Ok(target) = fs::read_link(&*acc) {
                    if *hops >= 16 {
                        return true;
                    }
                    *hops += 1;
                    if !target.is_absolute() {
                        acc.pop();
                    }
                    if walk_volatile_check(&target, acc, hops) {
                        return true;
                    }
                }
            }
        }
        if is_volatile_lexical(acc) {
            return true;
        }
    }
    false
}

pub fn is_volatile_tmp_path(p: &Path) -> bool {
    is_volatile_lexical(p) || walk_volatile_check(p, &mut PathBuf::new(), &mut 0)
}

/// Resolves symlinks in the deepest existing ancestor prefix of `p` (e.g. macOS `/var -> /private/var`
/// or dotfile-symlinked `~/.config`), then re-attaches any non-existent trailing components.
pub fn canonicalize_existing_prefix(p: &Path) -> PathBuf {
    let mut cur = p;
    let mut tail = Vec::new();
    while fs::metadata(cur).is_err() {
        let (Some(name), Some(parent)) = (cur.file_name(), cur.parent()) else {
            return strip_verbatim_prefix(p);
        };
        tail.push(name.to_os_string());
        cur = parent;
    }
    let mut base =
        strip_verbatim_prefix(&fs::canonicalize(cur).unwrap_or_else(|_| cur.to_path_buf()));
    for seg in tail.into_iter().rev() {
        base.push(seg);
    }
    base
}

fn local_cache_base() -> Option<PathBuf> {
    let raw = if cfg!(windows) {
        env_abs_dir("LOCALAPPDATA").or_else(|| Some(user_home_dir()?.join("AppData/Local")))?
    } else {
        env_abs_dir("XDG_CACHE_HOME").or_else(|| Some(user_home_dir()?.join(".cache")))?
    };
    let canon = canonicalize_existing_prefix(&raw);
    (!is_volatile_tmp_path(&canon)).then_some(canon)
}

fn is_dangling_link(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok_and(|m| is_symlink_or_reparse(&m) && fs::metadata(p).is_err())
}

pub fn scratch_base_dir() -> Option<PathBuf> {
    if is_elevated_setid() {
        return None;
    }
    if let Some(p) = env_abs_dir("TMPDIR") {
        if is_dangling_link(&p) {
            return None;
        }
        let canon = canonicalize_existing_prefix(&p);
        return (!is_volatile_tmp_path(&canon)).then_some(canon);
    }
    let sub = if cfg!(windows) && env_abs_dir("XDG_CACHE_HOME").is_none() {
        "zpeek/scratch"
    } else {
        "scratch"
    };
    let base = env_abs_dir("XDG_CACHE_HOME")
        .map(|p| canonicalize_existing_prefix(&p))
        .or_else(local_cache_base)?
        .join(sub);
    (!is_volatile_tmp_path(&base)).then_some(base)
}

/// Resizes `v` to `len` zeroed bytes for a fresh overwrite without `Vec` 2x capacity doubling
/// or transient `realloc` overlap when growing.
#[inline]
pub fn resize_exact_zeroed(v: &mut Vec<u8>, len: usize) {
    v.clear();
    if v.capacity() < len {
        *v = Vec::new();
        v.reserve_exact(len);
    }
    v.resize(len, 0);
}

pub fn reject_symlink_or_other_uid(path: &Path) -> bool {
    let Ok(m) = fs::symlink_metadata(path) else {
        return false;
    };
    if is_symlink_or_reparse(&m) {
        return true;
    }
    #[cfg(unix)]
    if m.uid() != euid() {
        return true;
    }
    false
}

pub fn is_owned_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| {
        m.is_dir() && !is_symlink_or_reparse(&m) && {
            #[cfg(unix)]
            {
                m.uid() == euid()
            }
            #[cfg(not(unix))]
            {
                true
            }
        }
    })
}

pub fn zpeek_config_dir() -> Option<PathBuf> {
    if is_elevated_setid() {
        return None;
    }
    let raw = if env::var_os("ZPEEK_CONFIG_DIR").is_some_and(|v| !v.is_empty()) {
        env_abs_dir("ZPEEK_CONFIG_DIR")?
    } else {
        let (ek, rel) = if cfg!(windows) {
            ("APPDATA", "AppData/Roaming")
        } else {
            ("XDG_CONFIG_HOME", ".config")
        };
        env_abs_dir(ek).or_else(|| Some(user_home_dir()?.join(rel)))?.join("zpeek")
    };
    if is_dangling_link(&raw) || is_volatile_tmp_path(&raw) {
        return None;
    }
    let dir = canonicalize_existing_prefix(&raw);
    if is_volatile_tmp_path(&dir) {
        return None;
    }
    #[cfg(unix)]
    if fs::symlink_metadata(&dir)
        .is_ok_and(|m| (m.uid() != euid() && m.uid() != 0) || (m.permissions().mode() & 0o002) != 0)
    {
        return None;
    }
    Some(dir)
}

/// Isolated test scratch directory that never writes to `/tmp` or live `~/.cache/zpeek`,
/// and removes ONLY its own leaf child directory on `Drop`.
pub struct TestScratchDir {
    path: PathBuf,
}

impl TestScratchDir {
    pub fn new(tag: &str) -> Self {
        let base = scratch_base_dir().expect("cannot resolve non-/tmp scratch base dir");
        create_private_dir_all(&base).expect("create scratch base");
        let nonce = proc_nonce();
        let clean: String =
            tag.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
        for _ in 0..128 {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = base.join(format!("zpeek-test-{clean}-{nonce:016x}-{seq}"));
            assert!(!is_volatile_tmp_path(&dir), "refusing volatile tmp path");
            if create_private_dir_new(&dir).is_ok() {
                return Self { path: dir };
            }
        }
        panic!("exhausted TestScratchDir slots");
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestScratchDir {
    fn drop(&mut self) {
        if self.path.is_absolute()
            && self.path.components().count() >= 4
            && !is_volatile_tmp_path(&self.path)
            && self
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("zpeek-test-"))
        {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn create_private_dir_new(dir: &Path) -> io::Result<()> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut b = fs::DirBuilder::new();
    #[cfg(unix)]
    b.mode(0o700);
    b.create(dir)
}

pub fn cache_root_dir() -> Option<PathBuf> {
    if is_elevated_setid() {
        return None;
    }
    if env::var_os("ZPEEK_CACHE_DIR").is_some_and(|v| !v.is_empty()) {
        let p = env_abs_dir("ZPEEK_CACHE_DIR")?;
        if reject_symlink_or_other_uid(&p) || is_dangling_link(&p) || is_volatile_tmp_path(&p) {
            return None;
        }
        let canon = canonicalize_existing_prefix(&p);
        return (!is_volatile_tmp_path(&canon)).then_some(canon);
    }
    let raw_base = local_cache_base()?;
    if is_dangling_link(&raw_base) || is_volatile_tmp_path(&raw_base) {
        return None;
    }
    let base = canonicalize_existing_prefix(&raw_base);
    let zdir = base.join("zpeek");
    let root = zdir.join("v1");
    if reject_symlink_or_other_uid(&zdir)
        || reject_symlink_or_other_uid(&root)
        || is_volatile_tmp_path(&root)
    {
        return None;
    }
    Some(root)
}

pub fn modified_within(path: &Path, window: Duration) -> Option<bool> {
    let mtime = fs::symlink_metadata(path).ok()?.modified().ok()?;
    Some(match std::time::SystemTime::now().duration_since(mtime) {
        Ok(age) => age < window,
        Err(future) => future.duration() <= Duration::from_secs(60),
    })
}

fn is_zpeek_owned_leaf(name: &str) -> bool {
    matches!(name, "zpeek" | "v1")
        || name.starts_with("zpeek-test-")
        || name.starts_with("update-tmp.")
}

fn perm_err(msg: &'static str) -> io::Error {
    io::Error::new(ErrorKind::PermissionDenied, msg)
}

pub fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    if is_volatile_tmp_path(dir) {
        return Err(perm_err("refusing volatile /tmp path"));
    }
    let mut cur = PathBuf::new();
    let mut created_leaf = false;
    for comp in dir.components() {
        cur.push(comp);
        if matches!(comp, Component::Prefix(_) | Component::RootDir) {
            continue;
        }
        let leaf_s = cur.file_name().and_then(|s| s.to_str()).unwrap_or("");
        match fs::symlink_metadata(&cur) {
            Ok(m) if !is_symlink_or_reparse(&m) && m.is_dir() => created_leaf = false,
            // Allow OS ancestor symlinks (e.g. macOS `/var -> /private/var`) above non-zpeek dirs.
            Ok(m)
                if cur != dir
                    && !is_zpeek_owned_leaf(leaf_s)
                    && m.file_type().is_symlink()
                    && fs::metadata(&cur).is_ok_and(|tm| tm.is_dir())
                    && !is_volatile_tmp_path(&cur) =>
            {
                created_leaf = false;
            }
            Ok(_) => return Err(perm_err("refusing symlink/junction in private path")),
            Err(e) if e.kind() == ErrorKind::NotFound => match create_private_dir_new(&cur) {
                Ok(()) => created_leaf = true,
                Err(ce) if ce.kind() == ErrorKind::AlreadyExists => {
                    let m = fs::symlink_metadata(&cur)?;
                    if is_symlink_or_reparse(&m) || !m.is_dir() {
                        return Err(perm_err("race with non-directory"));
                    }
                    created_leaf = false;
                }
                Err(ce) => return Err(ce),
            },
            Err(e) => return Err(e),
        }
    }
    #[cfg(not(unix))]
    let _ = created_leaf;
    #[cfg(unix)]
    {
        let mut dir_opts = OpenOptions::new();
        dir_opts.read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
        let dir_fd = dir_opts.open(dir)?;
        let meta = dir_fd.metadata()?;
        if !meta.is_dir() {
            return Err(perm_err("private path is not a directory"));
        }
        let own_leaf =
            created_leaf || (dir.parent().is_some() && user_home_dir().as_deref() != Some(dir));
        if own_leaf {
            if meta.uid() != euid() {
                return Err(perm_err("private cache directory owned by another user"));
            }
            if (meta.permissions().mode() & 0o077) != 0 {
                dir_fd.set_permissions(fs::Permissions::from_mode(0o700))?;
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn check_unix_private_file_mode(f: &File, m: &fs::Metadata, allow_chmod: bool) -> bool {
    if m.uid() != euid() || m.nlink() != 1 {
        return false;
    }
    let mode = m.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return allow_chmod && f.set_permissions(fs::Permissions::from_mode(0o600)).is_ok();
    }
    if allow_chmod && mode != 0o600 {
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
    }
    true
}

pub fn open_private_ro(path: &Path) -> Option<(File, fs::Metadata)> {
    #[cfg(not(unix))]
    if fs::symlink_metadata(path).is_ok_and(|m| is_symlink_or_reparse(&m)) {
        return None;
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let f = opts.open(path).ok()?;
    let m = f.metadata().ok().filter(|m| !is_symlink_or_reparse(m) && m.is_file())?;
    #[cfg(unix)]
    if !check_unix_private_file_mode(&f, &m, false) {
        return None;
    }
    Some((f, m))
}

pub fn open_trusted_config_ro(path: &Path) -> Option<File> {
    let canon = fs::canonicalize(path).ok()?;
    if is_volatile_tmp_path(&canon) {
        return None;
    }
    let (f, m) = open_regular_ro_nofollow(&canon)?;
    #[cfg(unix)]
    {
        if (m.uid() != euid() && m.uid() != 0) || (m.permissions().mode() & 0o002) != 0 {
            return None;
        }
    }
    #[cfg(not(unix))]
    let _ = m;
    Some(f)
}

pub fn open_private_rw(path: &Path, append: bool) -> io::Result<File> {
    ignore_benign_signals();
    if is_volatile_tmp_path(path) {
        return Err(perm_err("refusing volatile /tmp path"));
    }
    #[cfg(not(unix))]
    if fs::symlink_metadata(path).is_ok_and(|m| is_symlink_or_reparse(&m)) {
        return Err(perm_err("untrusted cache symlink/reparse"));
    }
    let mut opts = OpenOptions::new();
    opts.read(true).create(true);
    if append {
        opts.append(true)
    } else {
        opts.write(true)
    };
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let f = opts.open(path)?;
    let m = f.metadata()?;
    if !m.is_file() || is_symlink_or_reparse(&m) {
        return Err(perm_err("untrusted cache file"));
    }
    #[cfg(unix)]
    if !check_unix_private_file_mode(&f, &m, true) {
        return Err(perm_err("untrusted cache file"));
    }
    Ok(f)
}

pub fn open_private_temp(target: &Path, tag: &str) -> io::Result<(File, PathBuf)> {
    ignore_benign_signals();
    if is_volatile_tmp_path(target) {
        return Err(perm_err("refusing volatile /tmp path"));
    }
    let nonce = proc_nonce();
    let base_name = target.file_name().and_then(|n| n.to_str()).unwrap_or("cache");
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    for _ in 0..128 {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".{base_name}.{tag}.tmp.{nonce:016x}.{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        match opts.open(&tmp) {
            Ok(f) => return Ok((f, tmp)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(ErrorKind::AlreadyExists, "exhausted temp file slots"))
}

pub fn try_lock_bounded(file: &File, exclusive: bool, timeout: std::time::Duration) -> bool {
    let dl = std::time::Instant::now() + timeout;
    loop {
        let res = if exclusive { file.try_lock() } else { file.try_lock_shared() };
        match res {
            Ok(()) => return true,
            Err(fs::TryLockError::WouldBlock) if std::time::Instant::now() < dl => {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
            Err(fs::TryLockError::Error(e)) if e.kind() == ErrorKind::Interrupted => {}
            Err(fs::TryLockError::Error(e)) if e.kind() == ErrorKind::Unsupported => return true,
            Err(_) => return false,
        }
    }
}

pub fn atomic_replace_file(staged: &Path, target: &Path) -> io::Result<()> {
    match fs::rename(staged, target) {
        Ok(()) => Ok(()),
        #[cfg(windows)]
        Err(_) if target.exists() => {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let old = target.with_file_name(format!(
                ".{}.old.{}.{:016x}.{seq}",
                target.file_name().and_then(|n| n.to_str()).unwrap_or("zpeek.exe"),
                std::process::id(),
                proc_nonce()
            ));
            let _ = fs::remove_file(&old);
            fs::rename(target, &old)?;
            match fs::rename(staged, target) {
                Ok(()) => {
                    let _ = fs::remove_file(&old);
                    Ok(())
                }
                Err(re) => {
                    let _ = fs::rename(&old, target);
                    Err(re)
                }
            }
        }
        Err(e) => Err(e),
    }
}

pub fn atomic_write_private(target: &Path, tag: &str, payload: &[u8]) -> io::Result<()> {
    if let Some(parent) = target.parent() {
        create_private_dir_all(parent)?;
    }
    let (mut f, tmp) = open_private_temp(target, tag)?;
    let res = f.write_all(payload).and_then(|()| f.flush());
    drop(f);
    let res = res.and_then(|()| atomic_replace_file(&tmp, target));
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

pub(crate) fn is_win_umbrella_str(raw: &str) -> bool {
    let slash = raw.replace('\\', "/");
    let low = slash.trim_end_matches('/').to_ascii_lowercase();
    if (cfg!(windows) || raw.starts_with(r"\\"))
        && let Some(unc) = low.strip_prefix("//?/unc/").or_else(|| {
            (!low.starts_with("//?/") && !low.starts_with("//./"))
                .then(|| low.strip_prefix("//"))
                .flatten()
        })
    {
        return unc.split('/').filter(|x| !x.is_empty()).count() <= 2;
    }
    let s = low.strip_prefix("//?/").unwrap_or(&low);
    if s.len() >= 2 && s.as_bytes()[0].is_ascii_alphabetic() && s.as_bytes()[1] == b':' {
        let after = s[2..].trim_matches('/');
        return after.is_empty()
            || after == "windows"
            || after.starts_with("windows/")
            || matches!(after, "users" | "programdata" | "program files" | "program files (x86)");
    }
    false
}

fn resolve_for_umbrella(dir: &Path) -> PathBuf {
    let base = if dir.is_absolute() {
        strip_verbatim_prefix(dir)
    } else {
        env::current_dir()
            .map_or_else(|_| dir.to_path_buf(), |c| strip_verbatim_prefix(&c).join(dir))
    };
    let mut acc = PathBuf::new();
    for comp in base.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                acc = fs::canonicalize(&acc).map_or(acc, |c| strip_verbatim_prefix(&c));
                acc.pop();
            }
            other => {
                acc.push(other.as_os_str());
                if let Ok(c) = fs::canonicalize(&acc) {
                    acc = strip_verbatim_prefix(&c);
                }
            }
        }
    }
    fs::canonicalize(&acc).map_or(acc, |c| strip_verbatim_prefix(&c))
}

pub fn check_umbrella_dir(dir: &Path, max_depth: Option<usize>) -> Result<(), String> {
    if max_depth.is_some_and(|d| d <= 2)
        || env::var_os("ZPEEK_ALLOW_UMBRELLA").is_some_and(|v| v == "1")
    {
        return Ok(());
    }
    let canon = resolve_for_umbrella(dir);
    let home = user_home_dir().map(|h| strip_verbatim_prefix(&fs::canonicalize(&h).unwrap_or(h)));
    let raw = dir.to_string_lossy();
    let s = canon.to_string_lossy();
    const SYS_ROOTS: &str =
        "/ /home /Users /Volumes /mnt /media /run /run/media /proc /sys /dev /var";
    let is_sys = canon.parent().is_none()
        || SYS_ROOTS.split_ascii_whitespace().any(|r| r == s || r == raw)
        || s.starts_with("/proc/")
        || s.starts_with("/sys/")
        || raw.starts_with("/proc/")
        || raw.starts_with("/sys/")
        || is_win_umbrella_str(&raw)
        || is_win_umbrella_str(&s);
    let is_home = home.as_ref().is_some_and(|h| {
        ["", "Desktop", "Desktop/Personal_Projects", ".cache", ".local/share", "Library", "AppData"]
            .iter()
            .any(|rel| if rel.is_empty() { canon == *h } else { canon == h.join(rel) })
    });
    let is_extra = env::var_os("ZPEEK_EXTRA_UMBRELLA_DIRS").is_some_and(|raw| {
        env::split_paths(&raw).any(|p| {
            !p.as_os_str().is_empty()
                && canon == strip_verbatim_prefix(&fs::canonicalize(&p).unwrap_or(p))
        })
    });
    if is_sys || is_home || is_extra {
        return Err(format!(
            "refusing unbounded recursive scan on umbrella path '{}' (pass a specific dataset directory or `ZPEEK_ALLOW_UMBRELLA=1`)",
            dir.display()
        ));
    }
    Ok(())
}

fn normalize_lexical(p: &Path) -> PathBuf {
    let mut out = if p.is_absolute() {
        PathBuf::new()
    } else {
        env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    };
    for comp in p.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

#[inline]
pub fn floor_char_boundary(s: &str, idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    (0..=idx).rev().find(|&i| (s.as_bytes()[i] & 0xC0) != 0x80).unwrap_or(0)
}

fn trim_float_str(s: String, sci: bool) -> String {
    if sci && let Some((m, e)) = s.split_once('e') {
        return format!("{}e{e}", m.trim_end_matches('0').trim_end_matches('.'));
    }
    let t = s.trim_end_matches('0').trim_end_matches('.');
    if t == "-0" || t.is_empty() { "0".into() } else { t.into() }
}

fn format_clean_flt<T: core::fmt::Display + core::fmt::LowerExp>(
    v: T,
    fin: bool,
    zero: bool,
    sci: bool,
    prec: usize,
) -> String {
    if !fin || zero {
        return if zero { "0".into() } else { v.to_string() };
    }
    trim_float_str(if sci { format!("{v:.prec$e}") } else { format!("{v:.prec$}") }, sci)
}

pub fn format_clean_f64(v: f64) -> String {
    format_clean_flt(v, v.is_finite(), v == 0.0, !(1e-4..1e15).contains(&v.abs()), 6)
}

pub fn format_clean_f32(v: f32) -> String {
    format_clean_flt(v, v.is_finite(), v == 0.0, !(1e-4..1e7).contains(&v.abs()), 5)
}

pub fn shell_quote(s: &str) -> String {
    let arg = if !cfg!(windows) && s.starts_with('-') { format!("./{s}") } else { s.to_string() };
    if !arg.is_empty() && arg.bytes().all(|b| b.is_ascii_alphanumeric() || b"_./:@+-".contains(&b))
    {
        return arg;
    }
    #[cfg(windows)]
    {
        format!("\"{}\"", arg.replace('"', "\\\""))
    }
    #[cfg(not(windows))]
    {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

pub fn sanitize_tty_str(input: &str, is_tty: bool) -> String {
    let is_bidi_or_sep = |ch: char| {
        matches!(
            ch,
            '\u{200E}' | '\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
    };
    let is_ctrl = |ch: char| {
        let c = ch as u32;
        (ch != '\n' && ch != '\t' && (c < 0x20 || c == 0x7f || (0x80..=0x9f).contains(&c)))
            || is_bidi_or_sep(ch)
    };
    if !is_tty && !input.chars().any(is_ctrl) {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let c = ch as u32;
        match ch {
            '\n' | '\t' => out.push(' '),
            _ if is_bidi_or_sep(ch) => {
                let _ = write!(out, "\\u{{{c:04x}}}");
            }
            _ if c < 0x20 || c == 0x7f || (0x80..=0x9f).contains(&c) => {
                let _ = write!(out, "\\x{c:02x}");
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Width-clamps sample values in O(`max_chars`) memory so multi-megabyte cells never allocate full copies.
pub fn clamp_cell_str(s: &str, max_chars: usize) -> String {
    clamp_cell_with_byte_len(s, max_chars, s.len())
}

pub fn clamp_cell_with_byte_len(s: &str, max_chars: usize, orig_bytes: usize) -> String {
    let is_bidi_or_sep = |ch: char| {
        matches!(
            ch,
            '\u{200E}' | '\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
    };
    let mut out = String::with_capacity(s.len().min(max_chars.saturating_mul(4) + 16));
    let mut out_chars = 0usize;
    let mut head_byte_end = 0usize;
    let head_cap = max_chars.saturating_sub(14);
    for ch in s.chars() {
        let prev_len = out.len();
        let c = ch as u32;
        match ch {
            '\n' | '\t' => out.push(' '),
            _ if is_bidi_or_sep(ch) => {
                let _ = write!(out, "\\u{{{c:04x}}}");
            }
            _ if c < 0x20 || c == 0x7f || (0x80..=0x9f).contains(&c) => {
                let _ = write!(out, "\\x{c:02x}");
            }
            _ => out.push(ch),
        }
        let added = out[prev_len..].chars().count();
        for k in 0..added {
            if out_chars + k < head_cap {
                head_byte_end = prev_len
                    + out[prev_len..]
                        .char_indices()
                        .nth(k + 1)
                        .map_or(out.len() - prev_len, |(idx, _)| idx);
            }
        }
        out_chars += added;
        if out_chars > max_chars {
            out.truncate(head_byte_end);
            let _ = write!(out, "…[{orig_bytes}B]");
            return out;
        }
    }
    if orig_bytes > s.len() {
        out.truncate(head_byte_end);
        let _ = write!(out, "…[{orig_bytes}B]");
    }
    out
}

pub fn clamp_bytes_lossy(raw: &[u8], max_chars: usize, orig_bytes: usize) -> String {
    if raw.len() <= 512 && orig_bytes == raw.len() {
        return clamp_cell_str(&String::from_utf8_lossy(raw), max_chars);
    }
    let head_raw = trim_utf8_trunc(&raw[..raw.len().min(256)], raw.len() > 256);
    clamp_cell_with_byte_len(&String::from_utf8_lossy(head_raw), max_chars, orig_bytes)
}

#[inline]
pub fn trim_utf8_trunc(b: &[u8], truncated: bool) -> &[u8] {
    match core::str::from_utf8(b) {
        Err(e) if truncated && e.error_len().is_none() => &b[..e.valid_up_to()],
        _ => b,
    }
}

pub fn json_escape_into(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}

/// Zero-overhead single-buffer JSON builder eliminating intermediate `String` allocations.
pub struct JsonBuf(pub String);

impl JsonBuf {
    pub fn with_capacity(cap: usize) -> Self {
        Self(String::with_capacity(cap))
    }
    pub fn root(cap: usize) -> Self {
        let mut jb = Self(String::with_capacity(cap));
        jb.raw("{\"schema_version\":1,\"tool\":\"zpeek\"");
        jb
    }
    pub fn raw(&mut self, s: &str) -> &mut Self {
        self.0.push_str(s);
        self
    }
    pub fn ch(&mut self, c: char) -> &mut Self {
        self.0.push(c);
        self
    }
    pub fn str(&mut self, s: &str) -> &mut Self {
        self.0.push('"');
        json_escape_into(&mut self.0, s);
        self.0.push('"');
        self
    }
    pub fn kv_str(&mut self, p: &str, k: &str, v: &str) -> &mut Self {
        let _ = write!(self.0, "{p}\"{k}\":");
        self.str(v)
    }
    pub fn kv_opt_str(&mut self, p: &str, k: &str, v: Option<&str>) -> &mut Self {
        let _ = write!(self.0, "{p}\"{k}\":");
        if let Some(s) = v { self.str(s) } else { self.raw("null") }
    }
    pub fn kv_u64(&mut self, p: &str, k: &str, v: u64) -> &mut Self {
        let _ = write!(self.0, "{p}\"{k}\":{v}");
        self
    }
    pub fn kv_opt_u64(&mut self, p: &str, k: &str, v: Option<u64>) -> &mut Self {
        match v {
            Some(n) => self.kv_u64(p, k, n),
            None => self.raw(&format!("{p}\"{k}\":null")),
        }
    }
    pub fn kv_bool(&mut self, p: &str, k: &str, v: bool) -> &mut Self {
        let _ = write!(self.0, "{p}\"{k}\":{v}");
        self
    }
    pub fn arr<T>(
        &mut self,
        it: impl IntoIterator<Item = T>,
        mut f: impl FnMut(&mut Self, T),
    ) -> &mut Self {
        for (i, item) in it.into_iter().enumerate() {
            if i > 0 {
                self.0.push(',');
            }
            f(self, item);
        }
        self
    }
}

pub fn peak_rss_kib() -> u64 {
    #[cfg(target_os = "linux")]
    if let Ok(s) = fs::read_to_string("/proc/self/status") {
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix("VmHWM:") {
                let d: String =
                    rest.trim_start().chars().take_while(char::is_ascii_digit).collect();
                if let Ok(v) = d.parse::<u64>() {
                    return v;
                }
            }
        }
    }
    #[cfg(unix)]
    unsafe {
        let mut ru = core::mem::zeroed::<libc::rusage>();
        if libc::getrusage(libc::RUSAGE_SELF, &mut ru) == 0 {
            return if cfg!(target_vendor = "apple") {
                (ru.ru_maxrss as u64) / 1024
            } else {
                ru.ru_maxrss as u64
            };
        }
    }
    #[cfg(windows)]
    unsafe {
        #[repr(C)]
        struct Pmc {
            cb: u32,
            pf: u32,
            peak_ws: usize,
            rest: [usize; 7],
        }
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn GetCurrentProcess() -> *mut core::ffi::c_void;
            fn K32GetProcessMemoryInfo(p: *mut core::ffi::c_void, pmc: *mut Pmc, cb: u32) -> i32;
        }
        let mut pmc =
            Pmc { cb: core::mem::size_of::<Pmc>() as u32, pf: 0, peak_ws: 0, rest: [0; 7] };
        if K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb) != 0 {
            return (pmc.peak_ws / 1024) as u64;
        }
    }
    0
}

#[cfg(windows)]
pub fn spawn_without_std_handle_inherit(
    cmd: &mut std::process::Command,
) -> io::Result<std::process::Child> {
    static STD_HANDLE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetStdHandle(id: u32) -> isize;
        fn GetHandleInformation(h: isize, flags: *mut u32) -> i32;
        fn SetHandleInformation(h: isize, mask: u32, flags: u32) -> i32;
    }
    let _guard = STD_HANDLE_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut saved = [(0isize, false); 3];
    for (slot, id) in saved.iter_mut().zip([(-10i32) as u32, (-11i32) as u32, (-12i32) as u32]) {
        let h = unsafe { GetStdHandle(id) };
        let mut flags = 0u32;
        if h != 0
            && h != -1
            && unsafe { GetHandleInformation(h, &mut flags) } != 0
            && (flags & 1) != 0
            && unsafe { SetHandleInformation(h, 1, 0) } != 0
        {
            *slot = (h, true);
        }
    }
    let res = cmd.spawn();
    for (h, restore) in saved {
        if restore {
            unsafe {
                let _ = SetHandleInformation(h, 1, 1);
            }
        }
    }
    res
}

#[cfg(not(windows))]
pub fn spawn_without_std_handle_inherit(
    cmd: &mut std::process::Command,
) -> io::Result<std::process::Child> {
    cmd.spawn()
}
