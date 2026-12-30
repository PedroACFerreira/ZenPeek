//! Cross-platform SIGBUS-proof positional I/O, `0700`/`0600` private cache primitives,
//! umbrella directory guards, terminal control-byte sanitization, and isolated scratch helpers.

#[cfg_attr(windows, allow(unused_imports))]
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[cfg(windows)]
use std::os::windows::fs::FileExt;
use std::{
    env,
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{self, ErrorKind, Write},
    path::{Component, Path, PathBuf},
    sync::{
        OnceLock,
        atomic::{AtomicU32, Ordering},
    },
    time::UNIX_EPOCH,
};

static TEMP_SEQ: AtomicU32 = AtomicU32::new(1);
static PROC_NONCE: OnceLock<u64> = OnceLock::new();

pub fn proc_nonce() -> u64 {
    *PROC_NONCE.get_or_init(|| {
        #[cfg_attr(not(any(unix, windows)), allow(unused_mut))]
        let mut raw = [0u8; 8];
        #[cfg(unix)]
        if let Ok(mut u) = File::open("/dev/urandom") {
            let _ = u.read_exact(&mut raw);
        }
        #[cfg(windows)]
        {
            #[link(name = "bcrypt")]
            unsafe extern "system" {
                fn BCryptGenRandom(h: *mut core::ffi::c_void, p: *mut u8, n: u32, f: u32) -> i32;
            }
            let _ = unsafe { BCryptGenRandom(core::ptr::null_mut(), raw.as_mut_ptr(), 8, 2) };
        }
        let os_rand = u64::from_ne_bytes(raw);
        let nanos = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0u64, |d| d.as_nanos() as u64);
        let stack_addr = (&raw as *const [u8; 8] as usize) as u64;
        let pid = u64::from(std::process::id()).rotate_left(17);
        let mut z = os_rand
            ^ nanos.rotate_left(29)
            ^ stack_addr.rotate_left(11)
            ^ pid
            ^ 0x9e37_79b9_7f4a_7c15;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)).max(1)
    })
}

#[inline]
pub fn should_sweep_cache(env_override_var: &str) -> bool {
    if env::var_os(env_override_var).is_some() {
        return true;
    }
    let seq = u64::from(TEMP_SEQ.fetch_add(1, Ordering::Relaxed));
    (proc_nonce().wrapping_add(seq) & 63) == 0
}

#[inline(always)]
pub fn le_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}

#[inline(always)]
pub fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

#[inline(always)]
pub fn le_i32(b: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

#[inline(always)]
pub fn le_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

#[inline(always)]
pub fn le_i64(b: &[u8], off: usize) -> i64 {
    i64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

#[inline(always)]
pub fn be_u16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes(b[off..off + 2].try_into().unwrap())
}

#[inline(always)]
pub fn be_u32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(b[off..off + 4].try_into().unwrap())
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
            let ugid_diff =
                unsafe { libc::getuid() != libc::geteuid() || libc::getgid() != libc::getegid() };
            if ugid_diff {
                return true;
            }
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                let mut buf = [0u8; 512];
                match File::open("/proc/self/auxv") {
                    Ok(mut f) => {
                        if let Ok(n) = f.read(&mut buf) {
                            let ws = core::mem::size_of::<usize>();
                            let pair = ws * 2;
                            let mut off = 0usize;
                            while off + pair <= n {
                                let mut tb = [0u8; core::mem::size_of::<usize>()];
                                let mut vb = [0u8; core::mem::size_of::<usize>()];
                                tb.copy_from_slice(&buf[off..off + ws]);
                                vb.copy_from_slice(&buf[off + ws..off + pair]);
                                let tag = usize::from_ne_bytes(tb);
                                let val = usize::from_ne_bytes(vb);
                                if tag == 0 {
                                    break;
                                }
                                if tag == 23 && val != 0 {
                                    return true;
                                }
                                off += pair;
                            }
                        }
                    }
                    // Non-dumpable processes (e.g. Linux `setcap` file capabilities) deny reading `/proc/self/auxv`;
                    // fail closed (`true`) while allowing `NotFound` when `/proc` is unmounted in scratch containers.
                    Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return true,
                    Err(_) => {}
                }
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

pub fn effective_worker_threads(default_cap: usize, max_needed: usize) -> usize {
    for var in ["ZPEEK_THREADS", "RAYON_NUM_THREADS"] {
        if let Some(v) = env::var_os(var)
            && let Some(n) = v.to_str().and_then(|s| s.parse::<usize>().ok())
            && n >= 1
        {
            return n.min(16).min(max_needed.max(1));
        }
    }
    if env::var_os("ZPEEK_SWARM").is_some_and(|v| v == "1" || v == "true") {
        return 1;
    }
    let host_cpus = std::thread::available_parallelism().map_or(2, |n| n.get());
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut cap = host_cpus.min(default_cap.max(1));

    #[cfg(target_os = "linux")]
    {
        let mut cbuf = [0u8; 64];
        if let Ok(mut f) = File::open("/sys/fs/cgroup/cpu.max")
            && let Ok(n) = f.read(&mut cbuf)
            && let Ok(s) = core::str::from_utf8(&cbuf[..n])
        {
            let mut it = s.split_whitespace();
            if let (Some(q_s), Some(p_s)) = (it.next(), it.next())
                && let (Ok(q), Ok(p)) = (q_s.parse::<u64>(), p_s.parse::<u64>())
                && p > 0
            {
                let cg_cpus = q.div_ceil(p).max(1) as usize;
                cap = cap.min(cg_cpus);
            }
        } else if let (Ok(mut qf), Ok(mut pf)) = (
            File::open("/sys/fs/cgroup/cpu/cpu.cfs_quota_us"),
            File::open("/sys/fs/cgroup/cpu/cpu.cfs_period_us"),
        ) {
            let (mut qb, mut pb) = ([0u8; 32], [0u8; 32]);
            if let (Ok(qn), Ok(pn)) = (qf.read(&mut qb), pf.read(&mut pb))
                && let (Ok(qs), Ok(ps)) =
                    (core::str::from_utf8(&qb[..qn]), core::str::from_utf8(&pb[..pn]))
                && let (Ok(q), Ok(p)) = (qs.trim().parse::<i64>(), ps.trim().parse::<i64>())
                && q > 0
                && p > 0
            {
                let cg_cpus = ((q + p - 1) / p).max(1) as usize;
                cap = cap.min(cg_cpus);
            }
        }

        let phys_cpus =
            unsafe { libc::sysconf(libc::_SC_NPROCESSORS_ONLN) }.max(host_cpus as _) as f64;
        let mut lbuf = [0u8; 64];
        if let Ok(mut lf) = File::open("/proc/loadavg")
            && let Ok(n) = lf.read(&mut lbuf)
            && let Ok(s) = core::str::from_utf8(&lbuf[..n])
            && let Some(first) = s.split_whitespace().next()
            && let Ok(load1) = first.parse::<f64>()
        {
            if load1 >= phys_cpus * 2.0 {
                cap = 1;
            } else if load1 >= phys_cpus * 1.25 {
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
        #[cfg(windows)]
        let res = file.seek_read(buf, offset);
        #[cfg(not(any(unix, windows)))]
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

/// Opens a regular file read-only without blocking on FIFOs/named pipes and without acquiring locks.
pub fn open_regular_ro(path: &Path) -> io::Result<(File, FileStamp)> {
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

pub fn reopen_for_worker(path: &Path, expected: &FileStamp) -> Option<File> {
    if !cfg!(windows) {
        return None;
    }
    let f = File::open(path).ok()?;
    let m = f.metadata().ok().filter(|m| m.is_file())?;
    let got = FileStamp::from_file_and_meta(&f, &m);
    ((expected.ino == 0 && got.ino == 0) || (got.dev == expected.dev && got.ino == expected.ino))
        .then_some(f)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct FileStamp {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_ns: u64,
    pub ctime_ns: u64,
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
        #[cfg(windows)]
        {
            let (dev, ino) = win_file_id(file).unwrap_or((0, 0));
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos() as u64);
            let ctime_ns = meta
                .created()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(mtime_ns, |d| d.as_nanos() as u64);
            Self { dev, ino, size: meta.len(), mtime_ns, ctime_ns }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = file;
            let mtime_ns = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos() as u64);
            Self { dev: 0, ino: 0, size: meta.len(), mtime_ns, ctime_ns: mtime_ns }
        }
    }
}

#[cfg(windows)]
fn win_file_id(file: &File) -> Option<(u64, u64)> {
    use std::os::windows::io::AsRawHandle;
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
        fn GetFileInformationByHandle(
            f: *mut core::ffi::c_void,
            info: *mut ByHandleFileInfo,
        ) -> i32;
    }
    let mut info = unsafe { core::mem::zeroed::<ByHandleFileInfo>() };
    (unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } != 0)
        .then(|| (u64::from(info.vol), (u64::from(info.idx_hi) << 32) | u64::from(info.idx_lo)))
}

pub fn user_home_dir() -> Option<PathBuf> {
    if is_elevated_setid() {
        return None;
    }
    env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| env::var_os("USERPROFILE").filter(|v| !v.is_empty()).map(PathBuf::from))
        .filter(|p| p.is_absolute() && p != Path::new("/"))
}

fn is_volatile_lexical(cand: &Path) -> bool {
    let norm = normalize_lexical(cand);
    let s = norm.to_string_lossy();
    for bad in ["/tmp", "/private/tmp", "/dev/shm", "/run/shm"] {
        if s == bad || s.strip_prefix(bad).is_some_and(|r| r.starts_with('/')) {
            return true;
        }
    }
    false
}

fn walk_volatile_check(p: &Path, acc: &mut PathBuf, hops: &mut usize) -> bool {
    use std::path::Component;
    for comp in p.components() {
        match comp {
            Component::Prefix(pre) => {
                acc.clear();
                acc.push(pre.as_os_str());
            }
            Component::RootDir => {
                acc.clear();
                acc.push(Path::new("/"));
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
                    if target.is_absolute() {
                        acc.clear();
                    } else {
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
    if is_volatile_lexical(p) {
        return true;
    }
    let mut acc = PathBuf::new();
    let mut hops = 0usize;
    walk_volatile_check(p, &mut acc, &mut hops)
}

pub fn scratch_base_dir() -> Option<PathBuf> {
    if !is_elevated_setid()
        && let Some(raw) = env::var_os("TMPDIR").filter(|v| !v.is_empty())
    {
        let p = PathBuf::from(raw);
        if p.is_absolute() && !is_volatile_tmp_path(&p) {
            return Some(p);
        }
    }
    let base = if !is_elevated_setid()
        && let Some(xdg) = env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty())
    {
        PathBuf::from(xdg).join("scratch")
    } else if cfg!(windows) {
        env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| user_home_dir().map(|h| h.join("AppData").join("Local")))?
            .join("zpeek")
            .join("scratch")
    } else {
        user_home_dir()?.join(".cache").join("scratch")
    };
    (!is_volatile_tmp_path(&base)).then_some(base)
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
        for _ in 0..128 {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let clean_tag: String =
                tag.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
            let dir = base.join(format!("zpeek-test-{clean_tag}-{nonce:016x}-{seq}"));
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
    #[cfg(unix)]
    {
        fs::DirBuilder::new().mode(0o700).create(dir)
    }
    #[cfg(not(unix))]
    {
        fs::DirBuilder::new().create(dir)
    }
}

pub fn cache_root_dir() -> Option<PathBuf> {
    if is_elevated_setid() {
        return None;
    }
    if let Some(ov) = env::var_os("ZPEEK_CACHE_DIR").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(ov);
        return (p.is_absolute() && !is_volatile_tmp_path(&p)).then_some(p);
    }
    let root = if cfg!(windows) {
        env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| user_home_dir().map(|h| h.join("AppData").join("Local")))?
            .join("zpeek")
            .join("v1")
    } else if let Some(xdg) = env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
        let xp = PathBuf::from(xdg);
        if !xp.is_absolute() {
            return None;
        }
        xp.join("zpeek").join("v1")
    } else {
        user_home_dir()?.join(".cache").join("zpeek").join("v1")
    };
    (!is_volatile_tmp_path(&root)).then_some(root)
}

pub fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    if is_volatile_tmp_path(dir) {
        return Err(io::Error::new(ErrorKind::PermissionDenied, "refusing volatile /tmp path"));
    }
    #[cfg(unix)]
    {
        let mut cur = PathBuf::new();
        for comp in dir.components() {
            cur.push(comp);
            if cur == Path::new("/") {
                continue;
            }
            match fs::symlink_metadata(&cur) {
                Ok(m) => {
                    if m.file_type().is_symlink() || !m.is_dir() {
                        return Err(io::Error::new(
                            ErrorKind::PermissionDenied,
                            "refusing symlink or non-directory in private cache path",
                        ));
                    }
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    match fs::DirBuilder::new().mode(0o700).create(&cur) {
                        Ok(()) => {}
                        Err(ce) if ce.kind() == ErrorKind::AlreadyExists => {
                            let m = fs::symlink_metadata(&cur)?;
                            if m.file_type().is_symlink() || !m.is_dir() {
                                return Err(io::Error::new(
                                    ErrorKind::PermissionDenied,
                                    "race with non-directory",
                                ));
                            }
                        }
                        Err(ce) => return Err(ce),
                    }
                }
                Err(e) => return Err(e),
            }
        }
        let mut dir_opts = OpenOptions::new();
        dir_opts.read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
        let dir_fd = dir_opts.open(dir)?;
        let meta = dir_fd.metadata()?;
        if !meta.is_dir() || meta.uid() != euid() {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                "private cache directory is owned by a different user",
            ));
        }
        if (meta.permissions().mode() & 0o077) != 0 {
            dir_fd.set_permissions(fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

pub fn open_private_ro(path: &Path) -> Option<(File, fs::Metadata)> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let f = opts.open(path).ok()?;
    let m = f.metadata().ok().filter(|m| m.is_file())?;
    #[cfg(unix)]
    {
        if m.uid() != euid() || m.nlink() != 1 {
            return None;
        }
        if (m.permissions().mode() & 0o077) != 0 {
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
    }
    Some((f, m))
}

pub fn open_private_rw(path: &Path, truncate: bool) -> io::Result<File> {
    ignore_benign_signals();
    if is_volatile_tmp_path(path) {
        return Err(io::Error::new(ErrorKind::PermissionDenied, "refusing volatile /tmp path"));
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let f = opts.open(path)?;
    #[cfg(unix)]
    {
        let m = f.metadata()?;
        if !m.is_file() || m.uid() != euid() || m.nlink() != 1 {
            return Err(io::Error::new(ErrorKind::PermissionDenied, "untrusted cache file"));
        }
        if (m.permissions().mode() & 0o777) != 0o600 {
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
    }
    if truncate {
        f.set_len(0)?;
    }
    Ok(f)
}

pub fn open_private_temp(target: &Path, tag: &str) -> io::Result<(File, PathBuf)> {
    ignore_benign_signals();
    if is_volatile_tmp_path(target) {
        return Err(io::Error::new(ErrorKind::PermissionDenied, "refusing volatile /tmp path"));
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

pub fn atomic_replace_file(staged: &Path, target: &Path) -> io::Result<()> {
    match fs::rename(staged, target) {
        Ok(()) => Ok(()),
        #[cfg(windows)]
        Err(e) if e.kind() == ErrorKind::PermissionDenied && target.exists() => {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let retired = target.with_extension(format!("retire.{}.{seq}", std::process::id()));
            let _ = fs::remove_file(&retired);
            fs::rename(target, &retired)?;
            match fs::rename(staged, target) {
                Ok(()) => {
                    let _ = fs::remove_file(&retired);
                    Ok(())
                }
                Err(re) => {
                    let _ = fs::rename(&retired, target);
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

pub fn check_umbrella_dir(dir: &Path, max_depth: Option<usize>) -> Result<(), String> {
    if max_depth.is_some_and(|d| d <= 2)
        || env::var_os("ZPEEK_ALLOW_UMBRELLA").is_some_and(|v| v == "1")
    {
        return Ok(());
    }
    let canon = fs::canonicalize(dir).unwrap_or_else(|_| normalize_lexical(dir));
    let home = user_home_dir().map(|h| fs::canonicalize(&h).unwrap_or(h));

    let s = canon.to_string_lossy();
    let is_sys_umbrella = matches!(
        s.as_ref(),
        "/" | "/home"
            | "/Users"
            | "/Volumes"
            | "/mnt"
            | "/media"
            | "/run"
            | "/run/media"
            | "/proc"
            | "/sys"
            | "/dev"
            | "/var"
    ) || s.starts_with("/proc/")
        || s.starts_with("/sys/");

    let is_home_umbrella = home.as_ref().is_some_and(|h| {
        canon == *h
            || canon == h.join("Desktop")
            || canon == h.join("Desktop").join("Personal_Projects")
            || canon == h.join(".cache")
            || canon == h.join(".local").join("share")
            || canon == h.join("Library")
            || canon == h.join("AppData")
    });

    let is_extra = env::var_os("ZPEEK_EXTRA_UMBRELLA_DIRS")
        .is_some_and(|raw| env::split_paths(&raw).any(|p| !p.as_os_str().is_empty() && canon == p));

    if is_sys_umbrella || is_home_umbrella || is_extra {
        return Err(format!(
            "refusing unbounded recursive scan on umbrella path '{}' (pass a specific dataset directory or `ZPEEK_ALLOW_UMBRELLA=1`)",
            dir.display()
        ));
    }
    Ok(())
}

fn normalize_lexical(p: &Path) -> PathBuf {
    let base = if p.is_absolute() {
        PathBuf::new()
    } else {
        env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    };
    let mut out = base;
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

pub fn sanitize_tty_str(input: &str, is_tty: bool) -> String {
    let needs_escape = input.chars().any(|ch| {
        let code = ch as u32;
        if ch == '\n' || ch == '\t' {
            false
        } else {
            code < 0x20 || code == 0x7f || (0x80..=0x9f).contains(&code)
        }
    });
    if !is_tty && !needs_escape {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let code = ch as u32;
        if ch == '\n' || ch == '\t' {
            out.push(' ');
        } else if code < 0x20 || code == 0x7f || (0x80..=0x9f).contains(&code) {
            let _ = write!(out, "\\x{code:02x}");
        } else {
            out.push(ch);
        }
    }
    out
}

/// Width-clamps sample values so a 50 KB JSON/embedding cell never floods context.
pub fn clamp_cell_str(s: &str, max_chars: usize) -> String {
    let clean = sanitize_tty_str(s, true);
    if clean.chars().count() <= max_chars {
        return clean;
    }
    let byte_len = s.len();
    let head: String = clean.chars().take(max_chars.saturating_sub(14)).collect();
    format!("{head}…[{byte_len}B]")
}

pub fn json_escape_into(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}

pub fn json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    json_escape_into(&mut out, s);
    out.push('"');
    out
}

pub fn peak_rss_kib() -> u64 {
    #[cfg(target_os = "linux")]
    {
        let mut buf = Vec::with_capacity(4096);
        if let Ok(f) = File::open("/proc/self/status")
            && f.take(16384).read_to_end(&mut buf).is_ok()
        {
            for line in String::from_utf8_lossy(&buf).lines() {
                if let Some(rest) = line.strip_prefix("VmHWM:") {
                    let digits: String =
                        rest.trim_start().chars().take_while(|c| c.is_ascii_digit()).collect();
                    if let Ok(v) = digits.parse::<u64>() {
                        return v;
                    }
                }
            }
        }
    }
    #[cfg(unix)]
    unsafe {
        let mut ru = core::mem::zeroed::<libc::rusage>();
        if libc::getrusage(libc::RUSAGE_SELF, &mut ru) == 0 {
            #[cfg(target_os = "macos")]
            return (ru.ru_maxrss as u64) / 1024;
            #[cfg(not(target_os = "macos"))]
            return ru.ru_maxrss as u64;
        }
    }
    0
}

pub fn utf8_floor_boundary(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}
