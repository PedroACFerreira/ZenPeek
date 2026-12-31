//! Verified GitHub Releases `--update` and opt-out 24h background `--auto-update`.

use std::{
    env,
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::sys::{
    JsonBuf, atomic_replace_file, atomic_write_private, cache_root_dir, create_private_dir_all,
    env_abs_dir, is_elevated_setid, is_symlink_or_reparse, modified_within, open_private_ro,
    open_private_rw, proc_nonce, sanitize_tty_str, zpeek_config_dir,
};

const REPO_URL: &str = env!("CARGO_PKG_REPOSITORY");
const VER: &str = env!("CARGO_PKG_VERSION");
const STAMP: &str = "autoupdate.stamp";
const LAST_ERR: &str = "autoupdate.last_error";
const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 3600);
const FAIL_BACKOFF: Duration = Duration::from_secs(3600);
const STALE_AFTER: Duration = Duration::from_secs(600);
const EXE: &str = env::consts::EXE_SUFFIX;
pub const RELEASE_TARGETS: &str = "x86_64-unknown-linux-musl x86_64-unknown-linux-gnu aarch64-unknown-linux-musl aarch64-unknown-linux-gnu aarch64-apple-darwin x86_64-apple-darwin x86_64-pc-windows-msvc aarch64-pc-windows-msvc";

fn parse_bool(s: &str) -> Option<bool> {
    let t = s.trim();
    let u = t
        .strip_prefix('"')
        .and_then(|r| r.strip_suffix('"'))
        .or_else(|| t.strip_prefix('\'').and_then(|r| r.strip_suffix('\'')))
        .unwrap_or(t)
        .trim();
    match u.to_ascii_lowercase().as_str() {
        "1" | "true" | "on" | "yes" | "enable" | "enabled" => Some(true),
        "0" | "false" | "off" | "no" | "disable" | "disabled" => Some(false),
        _ => None,
    }
}

fn env_bool(k: &str) -> Option<bool> {
    parse_bool(&env::var_os(k)?.to_string_lossy())
}

fn config_file() -> Option<PathBuf> {
    Some(zpeek_config_dir()?.join("config"))
}

pub fn autoupdate_status_detail() -> (bool, &'static str) {
    for (k, msg) in [
        ("ZPEEK_OFFLINE", "disabled via ZPEEK_OFFLINE=1"),
        ("ZPEEK_NO_AUTO_UPDATE", "disabled via ZPEEK_NO_AUTO_UPDATE=1"),
    ] {
        if env_bool(k) == Some(true) {
            return (false, msg);
        }
    }
    if let Some(b) = env_bool("ZPEEK_AUTO_UPDATE") {
        return (
            b,
            if b { "enabled via ZPEEK_AUTO_UPDATE" } else { "disabled via ZPEEK_AUTO_UPDATE" },
        );
    }
    let Some(p) = config_file() else {
        return (false, "disabled (no safe config directory)");
    };
    match fs::symlink_metadata(&p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return (true, "enabled by default (24h background check)");
        }
        Err(_) => return (false, "disabled via unreadable or unrecognized config"),
        Ok(_) => {}
    }
    let parsed = crate::sys::open_trusted_config_ro(&p).and_then(|f| {
        let mut s = String::new();
        f.take(4097).read_to_string(&mut s).ok().filter(|&n| n <= 4096)?;
        let mut val = None;
        for line in s.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let rhs = line.split_once('=').map_or(line, |(_, v)| v);
            val = Some(parse_bool(rhs)?);
        }
        val
    });
    match parsed {
        Some(true) => (true, "enabled in config"),
        Some(false) => (false, "disabled in config"),
        None => (false, "disabled via unreadable or unrecognized config"),
    }
}

fn lower_slash_path(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/").to_ascii_lowercase()
}

pub fn is_package_managed_binary(exe: &Path) -> bool {
    pkg_mgr_reason(exe).is_some()
}

fn pkg_mgr_reason(exe: &Path) -> Option<&'static str> {
    const PFX: &str =
        "/nix/store/ /opt/homebrew/ /home/linuxbrew/ /usr/bin/ /bin/ /sbin/ /usr/sbin/ /snap/";
    const SUB: &str = "/cellar/ /.cargo/bin/ /cargo/bin/ /scoop/apps/ /scoop/shims/ /chocolatey/ /microsoft/winget/";
    let canon = fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
    let s = lower_slash_path(&canon);
    if s.contains("/cellar/")
        || s.starts_with("/opt/homebrew/")
        || s.starts_with("/home/linuxbrew/")
    {
        return Some("managed by Homebrew (`brew upgrade zenpeek`)");
    }
    if s.starts_with("/nix/store/") {
        return Some("managed by Nix");
    }
    if PFX.split_ascii_whitespace().any(|p| s.starts_with(p))
        || SUB.split_ascii_whitespace().any(|p| s.contains(p))
    {
        return Some("managed by package manager");
    }
    // `cargo install --root <custom>` writes `<root>/.crates.toml` alongside `<root>/bin/zpeek`.
    let crates_toml = canon.parent().and_then(Path::parent).map(|r| r.join(".crates.toml"));
    if let Some(ct) = crates_toml
        && let Ok(f) = File::open(ct)
    {
        let mut raw = String::new();
        if f.take(262_144).read_to_string(&mut raw).is_ok() && raw.contains("zenpeek ") {
            return Some("managed by Cargo (`cargo install`)");
        }
    }
    None
}

fn is_dev_exe(exe: &Path) -> bool {
    let p = lower_slash_path(exe);
    p.split_once("/target/").is_some_and(|(_, r)| r.contains("debug/") || r.contains("release/"))
        || p.contains("/deps/zpeek")
        || exe.parent().is_some_and(|d| d.join("deps").is_dir() && d.join(".fingerprint").is_dir())
}

fn has_prebuilt_host_target() -> bool {
    !host_targets().is_empty()
        || env::var_os("ZPEEK_UPDATE_TARGET")
            .and_then(|v| v.into_string().ok())
            .is_some_and(|s| !s.trim().is_empty())
}

pub fn doctor_autoupdate_summary(exe: &Path) -> String {
    let base = if let Some(mgr) = pkg_mgr_reason(exe) {
        format!("skipped ({mgr})")
    } else if is_dev_exe(exe) {
        "skipped (cargo target build)".into()
    } else if !has_prebuilt_host_target() {
        "skipped (source build; no prebuilt release archive)".into()
    } else {
        let (on, src) = autoupdate_status_detail();
        format!("{} ({src})", if on { "on" } else { "off" })
    };
    if let Some((f, _)) = cache_root_dir().and_then(|c| open_private_ro(&c.join(LAST_ERR))) {
        let mut s = String::new();
        if f.take(512).read_to_string(&mut s).is_ok() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return format!("{base} [last_error: {}]", sanitize_tty_str(trimmed, true));
            }
        }
    }
    base
}

fn emit_line(out: &mut dyn Write, s: &str) -> Result<(), String> {
    match writeln!(out, "{s}") {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

pub fn run_autoupdate_cli(
    args: &[OsString],
    json: bool,
    out: &mut dyn Write,
) -> Result<i32, String> {
    if args.len() > 1 {
        return Err("usage: zpeek --auto-update [on | off | status]".into());
    }
    match args.first().and_then(|s| s.to_str()).unwrap_or("status") {
        "status" => {
            let exe = env::current_exe().unwrap_or_default();
            let summary = doctor_autoupdate_summary(&exe);
            if json {
                let mut jb = JsonBuf::root(160);
                jb.kv_str(",", "auto_update", &summary).ch('}');
                emit_line(out, &jb.0)?;
            } else {
                emit_line(out, &format!("auto-update: {}", sanitize_tty_str(&summary, true)))?;
            }
            Ok(0)
        }
        m @ ("on" | "off") => {
            let on = m == "on";
            let cfg = config_file().ok_or("cannot resolve safe config directory")?;
            atomic_write_private(&cfg, "cfg", format!("auto_update = {on}\n").as_bytes())
                .map_err(|e| e.to_string())?;
            if on && let Some(cdir) = cache_root_dir() {
                let _ = fs::remove_file(cdir.join(STAMP));
                let _ = fs::remove_file(cdir.join(LAST_ERR));
            }
            if json {
                let mut jb = JsonBuf::root(160);
                jb.kv_str(",", "auto_update", m)
                    .kv_str(",", "config", &cfg.display().to_string())
                    .ch('}');
                emit_line(out, &jb.0)?;
            } else {
                let cp = sanitize_tty_str(&cfg.display().to_string(), true);
                emit_line(out, &format!("zpeek: auto-update {m} ({cp})"))?;
            }
            Ok(0)
        }
        o => Err(format!("unknown `--auto-update` mode `{o}` (expected `on`, `off`, `status`)")),
    }
}

pub fn run_update_cli(args: &[OsString], json: bool, out: &mut dyn Write) -> Result<i32, String> {
    let (mut check, mut force, mut quiet) = (false, false, false);
    for raw in args {
        match raw.to_str().unwrap_or("") {
            "--check" => check = true,
            "--force" => force = true,
            "--quiet-auto" => quiet = true,
            o => return Err(format!("unknown `--update` flag `{o}`")),
        }
    }
    if !quiet {
        let _fg_lock = (!check)
            .then(cache_root_dir)
            .flatten()
            .filter(|d| create_private_dir_all(d).is_ok())
            .and_then(|d| open_private_rw(&d.join("autoupdate.lock"), false).ok())
            .inspect(|lf| {
                let _ = lf.lock();
            });
        return perform_update(check, force, false, json, out).map(|()| 0);
    }
    let claimed = env::var_os("ZPEEK_SPAWN_CLAIMED").is_some_and(|v| v == "1");
    if let Some(cdir) = cache_root_dir().filter(|d| create_private_dir_all(d).is_ok())
        && let Ok(lf) = open_private_rw(&cdir.join("autoupdate.lock"), false)
        && lf.try_lock().is_ok()
        && (claimed || modified_within(&cdir.join(STAMP), CHECK_INTERVAL) != Some(true))
        && modified_within(&cdir.join(LAST_ERR), FAIL_BACKOFF) != Some(true)
    {
        touch_stamp(&cdir);
        match perform_update(false, false, true, false, out) {
            Ok(()) => {
                let _ = fs::remove_file(cdir.join(LAST_ERR));
                touch_stamp(&cdir);
            }
            Err(e) => {
                record_last_error(&cdir, &e);
                set_stamp_backoff(&cdir, FAIL_BACKOFF);
            }
        }
    }
    Ok(0)
}

fn background_updatable_exe() -> Option<PathBuf> {
    if !has_prebuilt_host_target() {
        return None;
    }
    let exe = env::current_exe().ok()?;
    let exe = fs::canonicalize(&exe).unwrap_or(exe);
    if is_dev_exe(&exe) || is_package_managed_binary(&exe) {
        return None;
    }
    let parent = exe.parent()?;
    #[cfg(unix)]
    {
        use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
        let c_dir = std::ffi::CString::new(parent.as_os_str().as_bytes()).ok()?;
        if fs::metadata(&exe).ok()?.uid() != crate::sys::euid()
            || unsafe { libc::access(c_dir.as_ptr(), libc::W_OK) } != 0
        {
            return None;
        }
    }
    #[cfg(not(unix))]
    if !parent.is_dir() {
        return None;
    }
    Some(exe)
}

pub fn maybe_spawn_background_autoupdate() {
    const SKIP: &str = "CI RUST_TEST_THREADS NEXTEST NEXTEST_EXECUTION_MODE CARGO_MANIFEST_DIR \
        ZPEEK_TEST_NO_SPAWN ZPEEK_SWARM";
    if cfg!(test) || cfg!(not(any(unix, windows))) {
        return;
    }
    let Some(cdir) = cache_root_dir() else { return };
    if modified_within(&cdir.join(STAMP), CHECK_INTERVAL) == Some(true)
        || modified_within(&cdir.join(LAST_ERR), FAIL_BACKOFF) == Some(true)
        || !autoupdate_status_detail().0
        || is_elevated_setid()
        || SKIP.split_ascii_whitespace().any(|k| env::var_os(k).is_some())
    {
        return;
    }
    let Some(exe) = background_updatable_exe() else { return };
    if create_private_dir_all(&cdir).is_err() {
        return;
    }
    {
        let Ok(lf) = open_private_rw(&cdir.join("autoupdate.lock"), false) else { return };
        if lf.try_lock().is_err()
            || modified_within(&cdir.join(STAMP), CHECK_INTERVAL) == Some(true)
            || modified_within(&cdir.join(LAST_ERR), FAIL_BACKOFF) == Some(true)
        {
            return;
        }
        set_stamp_backoff(&cdir, Duration::from_secs(120));
    }
    let mut cmd = Command::new(&exe);
    cmd.current_dir(&cdir);
    cmd.args(["--update", "--quiet-auto"])
        .env("ZPEEK_NO_AUTO_UPDATE", "1")
        .env("ZPEEK_SPAWN_CLAIMED", "1")
        .env_remove("ZPEEK_TELEMETRY");
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    #[cfg(unix)]
    {
        unsafe {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0).pre_exec(|| {
                libc::signal(libc::SIGPIPE, libc::SIG_DFL);
                libc::signal(libc::SIGCHLD, libc::SIG_DFL);
                libc::signal(libc::SIGXFSZ, libc::SIG_DFL);
                crate::sys::mark_inherited_fds_cloexec();
                Ok(())
            });
        }
        let _ = cmd.spawn();
    }
    #[cfg(windows)]
    {
        // CREATE_NO_WINDOW (0x0800_0000) | CREATE_NEW_PROCESS_GROUP (0x0000_0200)
        std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0200);
        let _ = crate::sys::spawn_without_std_handle_inherit(&mut cmd);
    }
}

fn is_safe_tok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_+".contains(&b))
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PreIdent {
    Number(u64),
    Word(String),
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SemverKey {
    core: [u64; 3],
    is_release: bool,
    pre: Vec<PreIdent>,
}

fn parse_semver(raw: &str) -> Option<SemverKey> {
    let idents_ok = |s: &str| {
        s.split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    };
    let t = raw.strip_prefix('v').unwrap_or(raw);
    let (rest, build) = t.split_once('+').map_or((t, None), |(r, b)| (r, Some(b)));
    let (core, pre) = rest.split_once('-').map_or((rest, None), |(c, p)| (c, Some(p)));
    if t.is_empty() || t.len() > 64 || [build, pre].into_iter().flatten().any(|s| !idents_ok(s)) {
        return None;
    }
    let nums = core.split('.').map(|n| n.parse().ok()).collect::<Option<Vec<u64>>>()?;
    let ident = |s: &str| s.parse().map_or_else(|_| PreIdent::Word(s.into()), PreIdent::Number);
    let pre_idents = pre.map_or_else(Vec::new, |p| p.split('.').map(ident).collect());
    Some(SemverKey { core: nums.try_into().ok()?, is_release: pre.is_none(), pre: pre_idents })
}

fn is_valid_release_tag(tag: &str) -> bool {
    parse_semver(tag).is_some()
}

fn run_clean(cmd: &mut Command) -> Option<String> {
    let out =
        cmd.env("LC_ALL", "C").env_remove("TAR_OPTIONS").stdin(Stdio::null()).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(windows)]
fn windows_native_arch() -> Option<&'static str> {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(name: *const u16) -> *mut core::ffi::c_void;
        fn GetProcAddress(
            module: *mut core::ffi::c_void,
            proc_name: *const u8,
        ) -> *const core::ffi::c_void;
    }
    type IsWow64Process2Fn = unsafe extern "system" fn(isize, *mut u16, *mut u16) -> i32;
    const K32: [u16; 13] = [
        b'k' as u16,
        b'e' as u16,
        b'r' as u16,
        b'n' as u16,
        b'e' as u16,
        b'l' as u16,
        b'3' as u16,
        b'2' as u16,
        b'.' as u16,
        b'd' as u16,
        b'l' as u16,
        b'l' as u16,
        0,
    ];
    let k32 = unsafe { GetModuleHandleW(K32.as_ptr()) };
    if !k32.is_null() {
        let sym = unsafe { GetProcAddress(k32, b"IsWow64Process2\0".as_ptr()) };
        if !sym.is_null() {
            let f =
                unsafe { core::mem::transmute::<*const core::ffi::c_void, IsWow64Process2Fn>(sym) };
            let (mut proc_m, mut native_m) = (0u16, 0u16);
            if unsafe { f(-1isize, &mut proc_m, &mut native_m) } != 0 {
                return match native_m {
                    0xAA64 => Some("aarch64"),
                    0x8664 => Some("x86_64"),
                    _ => None,
                };
            }
        }
    }
    let wow = env::var_os("PROCESSOR_ARCHITEW6432")?;
    if wow.eq_ignore_ascii_case("ARM64") {
        Some("aarch64")
    } else if wow.eq_ignore_ascii_case("AMD64") {
        Some("x86_64")
    } else {
        None
    }
}

fn host_targets() -> Vec<&'static str> {
    #[cfg(windows)]
    {
        return match windows_native_arch().unwrap_or(env::consts::ARCH) {
            "aarch64" => vec!["aarch64-pc-windows-msvc", "x86_64-pc-windows-msvc"],
            "x86_64" => vec!["x86_64-pc-windows-msvc"],
            _ => Vec::new(),
        };
    }
    #[cfg(not(windows))]
    {
        let (os, arch) = (env::consts::OS, env::consts::ARCH);
        if (os, arch) == ("macos", "x86_64")
            && run_clean(Command::new("/usr/sbin/sysctl").args(["-n", "hw.optional.arm64"]))
                .is_some_and(|o| o.trim() == "1")
        {
            return vec!["aarch64-apple-darwin", "x86_64-apple-darwin"];
        }
        let pat = match os {
            "linux" => format!("{arch}-unknown-linux-"),
            "macos" => format!("{arch}-apple-darwin"),
            _ => return Vec::new(),
        };
        RELEASE_TARGETS.split_ascii_whitespace().filter(|t| t.starts_with(&pat)).collect()
    }
}

fn release_targets_for(override_raw: Option<&str>) -> Result<Vec<&'static str>, String> {
    let Some(raw) = override_raw.map(str::trim).filter(|s| !s.is_empty()) else {
        let v = host_targets();
        return (!v.is_empty())
            .then_some(v)
            .ok_or_else(|| "no prebuilt release target for this host".into());
    };
    if !is_safe_tok(raw) {
        return Err(format!("invalid ZPEEK_UPDATE_TARGET `{raw}`"));
    }
    let has_os_suffix = raw.ends_with("-linux")
        || raw.ends_with("-linux-")
        || raw.ends_with("-darwin")
        || raw.ends_with("-msvc");
    let hits: Vec<&'static str> = RELEASE_TARGETS
        .split_ascii_whitespace()
        .filter(|&t| {
            if raw.ends_with("-linux") || raw.ends_with("-linux-") {
                let pfx = format!("{}-", raw.trim_end_matches('-'));
                t.starts_with(&pfx)
            } else {
                has_os_suffix && t == raw
            }
        })
        .collect();
    if hits.is_empty() {
        let exact: Vec<&'static str> =
            RELEASE_TARGETS.split_ascii_whitespace().filter(|&t| t == raw).collect();
        if !exact.is_empty() {
            return Ok(exact);
        }
        return Err(format!("unsupported ZPEEK_UPDATE_TARGET `{raw}`"));
    }
    Ok(hits)
}

#[cfg(windows)]
fn win_sys32_bin(rel: &str) -> Option<PathBuf> {
    env_abs_dir("SystemRoot")
        .or_else(|| env_abs_dir("WINDIR"))
        .map(|s| s.join("System32").join(rel))
        .filter(|p| p.is_file())
}

fn resolve_curl_bin() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        win_sys32_bin("curl.exe").or_else(|| crate::tools::find_companion_bin("curl"))
    }
    #[cfg(not(windows))]
    {
        crate::tools::find_companion_bin("curl")
    }
}

#[cfg(windows)]
fn powershell_cmd(script: &str) -> Result<Command, String> {
    let ps = win_sys32_bin(r"WindowsPowerShell\v1.0\powershell.exe")
        .or_else(|| crate::tools::find_companion_bin("pwsh"))
        .ok_or("System32 powershell.exe or pwsh not found")?;
    let mut cmd = Command::new(ps);
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", script]);
    Ok(cmd)
}

fn file_url_path(url: &str) -> Option<PathBuf> {
    (env::var_os("ZPEEK_UPDATE_BASE_URL").is_some() && url.starts_with("file:///")).then(|| {
        let r = &url["file://".len()..];
        let win = cfg!(windows)
            && r.len() >= 3
            && r.as_bytes()[1].is_ascii_alphabetic()
            && r.as_bytes()[2] == b':';
        PathBuf::from(if win { &r[1..] } else { r })
    })
}

fn download_to(url: &str, dest: &Path) -> Result<(), String> {
    if url.is_empty() || url.starts_with('-') || url.chars().any(char::is_whitespace) {
        return Err(format!("refusing malformed update URL `{url}`"));
    }
    if let Some(p) = file_url_path(url) {
        return fs::copy(&p, dest).map(drop).map_err(|e| format!("read `{}`: {e}", p.display()));
    }
    if !url.strip_prefix("https://").is_some_and(|r| !r.is_empty() && !r.starts_with('-')) {
        return Err(format!("refusing non-HTTPS update URL `{url}`"));
    }
    let curl_bin = resolve_curl_bin();
    if let Some(ref curl) = curl_bin {
        let mut c = Command::new(curl);
        let flags = "--proto =https --tlsv1.2 -fsSL --connect-timeout 10 --max-time 180 -o";
        c.args(flags.split_ascii_whitespace()).arg(dest).args(["--", url]);
        if run_clean(&mut c).is_some() {
            return Ok(());
        }
    }
    #[cfg(unix)]
    {
        let mut had_https_client = curl_bin.is_some();
        let mut saw_insecure_wget = false;
        if let Some(wget) = crate::tools::find_companion_bin("wget") {
            if run_clean(Command::new(&wget).arg("--help"))
                .is_some_and(|h| h.contains("--https-only"))
            {
                had_https_client = true;
                if run_clean(
                    Command::new(wget)
                        .args(["-q", "--https-only", "-T", "30", "-O"])
                        .arg(dest)
                        .args(["--", url]),
                )
                .is_some()
                {
                    return Ok(());
                }
            } else {
                saw_insecure_wget = true;
            }
        }
        #[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
        if let Some(fetch) = crate::tools::find_companion_bin("fetch") {
            had_https_client = true;
            if run_clean(Command::new(fetch).args(["-q", "-T", "30", "-o"]).arg(dest).arg(url))
                .is_some()
            {
                return Ok(());
            }
        }
        #[cfg(any(target_os = "openbsd", target_os = "netbsd"))]
        if let Some(ftp) = crate::tools::find_companion_bin("ftp") {
            had_https_client = true;
            if run_clean(Command::new(ftp).args(["-V", "-o"]).arg(dest).arg(url)).is_some() {
                return Ok(());
            }
        }
        if saw_insecure_wget && !had_https_client {
            return Err("refusing wget without --https-only (install curl or GNU wget)".into());
        }
    }
    #[cfg(windows)]
    {
        const PS_GET: &str = "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{};Invoke-WebRequest -UseBasicParsing -TimeoutSec 180 -Uri $env:ZPEEK_UPD_URL -OutFile $env:ZPEEK_UPD_OUT";
        if let Ok(mut ps) = powershell_cmd(PS_GET)
            && run_clean(ps.env("ZPEEK_UPD_URL", url).env("ZPEEK_UPD_OUT", dest)).is_some()
        {
            return Ok(());
        }
    }
    Err(format!("download failed for `{url}`"))
}

fn extract_json_tag_name(json: &str) -> Option<&str> {
    json.split("\"tag_name\"").skip(1).find_map(|rest| {
        let val = rest.trim_start().strip_prefix(':')?.trim_start().strip_prefix('"')?;
        val.split_once('"').map(|(tag, _)| tag).filter(|t| is_valid_release_tag(t))
    })
}

fn resolve_latest_tag(base: &str, staging: &Path) -> Result<String, String> {
    if let Ok(t) = env::var("ZPEEK_UPDATE_LATEST_TAG")
        && !t.trim().is_empty()
    {
        let t = t.trim().to_string();
        return is_valid_release_tag(&t)
            .then_some(t)
            .ok_or_else(|| "invalid ZPEEK_UPDATE_LATEST_TAG".into());
    }
    let probe = format!("{base}/releases/latest");
    if file_url_path(&probe).is_some() {
        let dst = staging.join("latest.tag");
        download_to(&probe, &dst)?;
        let t = fs::read_to_string(&dst).map_err(|e| e.to_string())?.trim().to_string();
        return is_valid_release_tag(&t).then_some(t).ok_or_else(|| "invalid release tag".into());
    }
    if let Some(curl) = resolve_curl_bin() {
        let null = if cfg!(windows) { "NUL" } else { "/dev/null" };
        let mut c = Command::new(curl);
        c.args("--proto =https --tlsv1.2 -fsSLI --max-time 15 -o".split_ascii_whitespace()).args([
            null,
            "-w",
            "%{url_effective}",
            "--",
            &probe,
        ]);
        if let Some(eff) = run_clean(&mut c) {
            let base_url = eff.trim().split(['?', '#']).next().unwrap_or("");
            let tag = base_url.rsplit('/').next().unwrap_or("").trim();
            if tag.starts_with('v') && is_valid_release_tag(tag) {
                return Ok(tag.to_string());
            }
        }
    }
    let api = base.replace("https://github.com/", "https://api.github.com/repos/");
    let json_p = staging.join("latest.json");
    download_to(&format!("{api}/releases/latest"), &json_p)?;
    let body = fs::read_to_string(&json_p).map_err(|e| e.to_string())?;
    extract_json_tag_name(&body)
        .map(str::to_string)
        .ok_or_else(|| "could not resolve latest release tag".into())
}

struct Staging(PathBuf);

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sweep_stale_update_dirs(cache_root: &Path) {
    for ent in fs::read_dir(cache_root).into_iter().flatten().flatten() {
        if ent.file_name().to_str().is_some_and(|n| n.starts_with("update-tmp."))
            && modified_within(&ent.path(), STALE_AFTER) == Some(false)
        {
            let _ = fs::remove_dir_all(ent.path());
        }
    }
}

pub(crate) fn is_retired_zpeek_temp_name(name: &str) -> bool {
    const PFX: &str = ".zpeek.new. .zpeek.old. .zpeek.exe.new. .zpeek.exe.old. .zpeek.exe.retire. .zpeek.retire. .zpeek-new-";
    PFX.split_ascii_whitespace().any(|pfx| {
        name.strip_prefix(pfx).is_some_and(|rest| {
            let tail =
                if pfx == ".zpeek-new-" { rest.strip_suffix(".exe").unwrap_or(rest) } else { rest };
            !tail.is_empty()
                && tail.bytes().all(|b| b.is_ascii_hexdigit() || b == b'.' || b == b'-')
        })
    })
}

fn sweep_retired_binaries(dir: &Path) {
    for ent in fs::read_dir(dir).into_iter().flatten().flatten() {
        let Some(name) = ent.file_name().to_str().map(str::to_owned) else { continue };
        if !is_retired_zpeek_temp_name(&name) {
            continue;
        }
        let p = ent.path();
        if let Ok(m) = fs::symlink_metadata(&p)
            && m.file_type().is_file()
            && !m.file_type().is_symlink()
            && !is_symlink_or_reparse(&m)
            && modified_within(&p, STALE_AFTER) == Some(false)
        {
            let _ = fs::remove_file(&p);
        }
    }
}

fn touch_stamp(root: &Path) {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let _ = atomic_write_private(&root.join(STAMP), "stamp", format!("{now}\n").as_bytes());
}

fn set_stamp_backoff(root: &Path, window: Duration) {
    let sp = root.join(STAMP);
    if let Some(back) = SystemTime::now().checked_sub(CHECK_INTERVAL.saturating_sub(window))
        && let Ok(f) = open_private_rw(&sp, false)
    {
        let _ = f.set_times(fs::FileTimes::new().set_modified(back));
    }
}

fn record_last_error(root: &Path, err: &str) {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let clean = sanitize_tty_str(err, true);
    let _ =
        atomic_write_private(&root.join(LAST_ERR), "err", format!("{now} {clean}\n").as_bytes());
}

fn lookup_expected_sha256(sums: &str, archive_name: &str) -> Option<String> {
    sums.lines().find_map(|l| {
        let mut it = l.split_whitespace();
        let (h, f) = (it.next()?, it.next()?.trim_start_matches('*'));
        (f.rsplit('/').next() == Some(archive_name)
            && h.len() == 64
            && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| h.to_ascii_lowercase())
    })
}

fn only_regular_tree(dir: &Path) -> bool {
    fs::read_dir(dir).is_ok_and(|mut rd| {
        rd.all(|ent| {
            ent.and_then(|e| {
                let p = e.path();
                let m = fs::symlink_metadata(&p)?;
                Ok(!is_symlink_or_reparse(&m)
                    && (m.is_file() || (m.is_dir() && only_regular_tree(&p))))
            })
            .unwrap_or(false)
        })
    })
}

fn stage_target(
    base: &str,
    tag: &str,
    ver: &str,
    target: &'static str,
    sums: &str,
    staging: &Path,
) -> Result<Result<PathBuf, String>, String> {
    let ext = if target.contains("windows") { "zip" } else { "tar.gz" };
    let stem = format!("zenpeek-{ver}-{target}");
    let archive_name = format!("{stem}.{ext}");
    let Some(want_sha) = lookup_expected_sha256(sums, &archive_name) else {
        return Ok(Err(format!("no asset `{archive_name}` in {tag} SHA256SUMS")));
    };
    let archive = staging.join(&archive_name);
    if let Err(e) = download_to(&format!("{base}/releases/download/{tag}/{archive_name}"), &archive)
    {
        return Ok(Err(e));
    }
    let got_sha = File::open(&archive).and_then(crate::auth::sha256).map_err(|e| e.to_string())?;
    if got_sha != want_sha {
        return Err(format!(
            "SHA-256 mismatch for {archive_name}: expected {want_sha}, got {got_sha}"
        ));
    }
    let unpack = staging.join(format!("unpack-{target}"));
    let _ = fs::remove_dir_all(&unpack);
    create_private_dir_all(&unpack).map_err(|e| e.to_string())?;
    unpack_verified_archive(&archive, &unpack)?;
    if !only_regular_tree(&unpack) {
        return Err(format!("refusing `{archive_name}`: unpacked links or special files"));
    }
    let bin_name = format!("zpeek{EXE}");
    let extracted = unpack.join(&stem).join(&bin_name);
    let safe_meta = |p: &Path| fs::symlink_metadata(p).ok().filter(|m| !is_symlink_or_reparse(m));
    if !safe_meta(&unpack.join(&stem)).is_some_and(|m| m.is_dir())
        || !safe_meta(&extracted).is_some_and(|m| m.is_file())
    {
        return Err(format!("archive missing regular file `{stem}/{bin_name}`"));
    }
    #[cfg(unix)]
    fs::set_permissions(&extracted, std::os::unix::fs::PermissionsExt::from_mode(0o755))
        .map_err(|e| e.to_string())?;
    let vo = Command::new(&extracted)
        .arg("--version")
        .env("ZPEEK_NO_AUTO_UPDATE", "1")
        .stdin(Stdio::null())
        .output();
    match vo {
        Ok(o) => {
            let vt = String::from_utf8_lossy(&o.stdout);
            if o.status.success() && vt.contains("zpeek") && vt.contains(ver) {
                Ok(Ok(extracted))
            } else {
                Ok(Err(format!("`{target}` binary reported unexpected version `{}`", vt.trim())))
            }
        }
        Err(e) => Ok(Err(format!("`{target}` binary cannot execute here: {e}"))),
    }
}

fn perform_update(
    check_only: bool,
    force: bool,
    quiet: bool,
    json: bool,
    out: &mut dyn Write,
) -> Result<(), String> {
    if env_bool("ZPEEK_OFFLINE") == Some(true) || is_elevated_setid() {
        return Err("refusing self-update while offline or elevated".into());
    }
    let target_override = env::var("ZPEEK_UPDATE_TARGET").ok();
    let targets =
        if check_only { Vec::new() } else { release_targets_for(target_override.as_deref())? };
    let root = cache_root_dir().ok_or("cannot resolve safe private cache directory")?;
    create_private_dir_all(&root).map_err(|e| format!("cannot prepare cache dir: {e}"))?;
    sweep_stale_update_dirs(&root);
    let staging =
        Staging(root.join(format!("update-tmp.{}.{:016x}", std::process::id(), proc_nonce())));
    let _ = fs::remove_dir_all(&staging.0);
    create_private_dir_all(&staging.0).map_err(|e| format!("cannot create staging dir: {e}"))?;

    let base_s = env::var("ZPEEK_UPDATE_BASE_URL")
        .ok()
        .map(|s| s.trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| REPO_URL.into());
    let base = base_s.as_str();
    let tag = resolve_latest_tag(base, &staging.0)?;
    let ver = tag.strip_prefix('v').unwrap_or(&tag);
    if !is_valid_release_tag(&tag) || !is_safe_tok(ver) {
        return Err(format!("refusing malformed version `{ver}`"));
    }
    touch_stamp(&root);
    let _ = fs::remove_file(root.join(LAST_ERR));
    let emit_status = |out: &mut dyn Write, st: &str, txt: String| -> Result<(), String> {
        if json {
            let mut jb = JsonBuf::root(160);
            jb.kv_str(",", "status", st)
                .kv_str(",", "current", VER)
                .kv_str(",", "latest", ver)
                .ch('}');
            emit_line(out, &jb.0)
        } else {
            emit_line(out, &txt)
        }
    };
    if parse_semver(ver) <= parse_semver(VER) && (check_only || !force) {
        let msg = format!("zpeek v{VER} is already up to date (latest: v{ver}).");
        return if quiet { Ok(()) } else { emit_status(out, "up_to_date", msg) };
    }
    if check_only {
        return emit_status(
            out,
            "update_available",
            format!("update available: zpeek v{VER} -> v{ver}"),
        );
    }
    let exe = env::current_exe().map_err(|e| e.to_string())?;
    let bin_name = format!("zpeek{EXE}");
    let install_target = match env_abs_dir("ZPEEK_UPDATE_INSTALL_DIR") {
        Some(dir) => dir.join(&bin_name),
        None => match (!force).then(|| pkg_mgr_reason(&exe)).flatten() {
            Some(r) => return Err(format!("skipping self-update: binary is {r}")),
            None if fs::canonicalize(&exe).is_ok() => {
                crate::sys::canonicalize_existing_prefix(&exe)
            }
            None => exe,
        },
    };

    let sums_p = staging.0.join("SHA256SUMS");
    download_to(&format!("{base}/releases/download/{tag}/SHA256SUMS"), &sums_p)?;
    let sums = fs::read_to_string(&sums_p).map_err(|e| e.to_string())?;

    let mut reasons = Vec::new();
    let mut chosen = None;
    for t in targets {
        match stage_target(base, &tag, ver, t, &sums, &staging.0)? {
            Ok(bin) => {
                chosen = Some((t, bin));
                break;
            }
            Err(why) => reasons.push(why),
        }
    }
    let (target, extracted) = chosen.ok_or_else(|| reasons.join("; "))?;

    let parent = install_target.parent().ok_or("invalid install target parent")?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    sweep_retired_binaries(parent);
    let staged =
        parent.join(format!(".{bin_name}.new.{}.{:016x}", std::process::id(), proc_nonce()));
    let _ = fs::remove_file(&staged);
    let stage_and_swap = || -> std::io::Result<()> {
        fs::copy(&extracted, &staged)?;
        #[cfg(unix)]
        fs::set_permissions(&staged, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
        OpenOptions::new().write(true).open(&staged)?.sync_all()?;
        atomic_replace_file(&staged, &install_target)
    };
    if let Err(e) = stage_and_swap() {
        let _ = fs::remove_file(&staged);
        return Err(format!("atomic replace failed: {e}"));
    }
    if !quiet {
        let disp = install_target.display().to_string();
        if json {
            let mut jb = JsonBuf::root(256);
            jb.kv_str(",", "status", "updated")
                .kv_str(",", "from", VER)
                .kv_str(",", "to", ver)
                .kv_str(",", "target", target)
                .kv_str(",", "path", &disp)
                .ch('}');
            emit_line(out, &jb.0)?;
        } else {
            let clean_p = sanitize_tty_str(&disp, true);
            emit_line(out, &format!("updated zpeek v{VER} -> v{ver} ({target}) at {clean_p}"))?;
        }
    }
    Ok(())
}

#[cfg(any(not(windows), test))]
fn is_safe_archive_entry(entry: &str) -> bool {
    let s = entry.trim_matches(['\r', '\n']);
    !s.is_empty()
        && !s.starts_with(['/', '\\', ' '])
        && !s.contains(':')
        && !s.bytes().any(|b| b < 0x20)
        && !s.split(['/', '\\']).any(|seg| seg.trim() == "..")
}

#[cfg(not(windows))]
fn unpack_verified_archive(archive: &Path, unpack_dir: &Path) -> Result<(), String> {
    let candidates: &[&str] = if cfg!(any(target_os = "solaris", target_os = "illumos")) {
        &["gtar", "bsdtar", "tar"]
    } else {
        &["tar", "bsdtar", "gtar"]
    };
    let tar_bin = candidates
        .iter()
        .find_map(|n| crate::tools::find_companion_bin(n))
        .ok_or_else(|| "no `tar` (`gtar`/`bsdtar`) executable found on PATH".to_string())?;
    let tar_ls =
        |f: &str| run_clean(Command::new(&tar_bin).arg(f).arg(archive)).filter(|s| !s.is_empty());
    if !tar_ls("-tvzf").is_some_and(|s| {
        s.lines().filter(|l| !l.trim().is_empty()).all(|l| l.starts_with(['-', 'd']))
    }) {
        return Err("refusing tar archive with non-regular entries".into());
    }
    if !tar_ls("-tzf").is_some_and(|s| s.lines().all(is_safe_archive_entry)) {
        return Err("refusing tar archive with unsafe traversal entry".into());
    }
    let untar = |flags: &[&str]| {
        run_clean(Command::new(&tar_bin).args(flags).arg(archive).arg("-C").arg(unpack_dir))
            .is_some()
    };
    let ok = untar(&["--no-same-owner", "--no-same-permissions", "-xzf"]) || untar(&["-o", "-xzf"]);
    ok.then_some(()).ok_or_else(|| "`tar -xzf` failed".into())
}

#[cfg(windows)]
fn unpack_verified_archive(archive: &Path, unpack_dir: &Path) -> Result<(), String> {
    const PS: &str = "$ErrorActionPreference='Stop';Add-Type -AssemblyName System.IO.Compression.FileSystem;$d=[IO.Path]::GetFullPath($env:ZPEEK_DST).TrimEnd('\\')+'\\';$z=[IO.Compression.ZipFile]::OpenRead($env:ZPEEK_ZIP);try{foreach($e in $z.Entries){if(($e.FullName -match '^[\\\\/ ]|:|(^|[\\\\/])\\s*\\.\\.\\s*([\\\\/]|$)') -or (-not [IO.Path]::GetFullPath([IO.Path]::Combine($d,$e.FullName)).StartsWith($d,[StringComparison]::OrdinalIgnoreCase))){throw 'unsafe traversal'}}[IO.Compression.ZipFile]::ExtractToDirectory($env:ZPEEK_ZIP,$env:ZPEEK_DST)}finally{$z.Dispose()}";
    let mut ps = powershell_cmd(PS)?;
    run_clean(ps.env("ZPEEK_ZIP", archive).env("ZPEEK_DST", unpack_dir))
        .map(drop)
        .ok_or_else(|| "refusing unsafe traversal or corrupt zip".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_manager_semver_and_archive_safety_invariants() {
        for user_p in [
            "/home/alice/.local/bin/zpeek",
            r"C:\Users\alice\.local\bin\zpeek.exe",
            "/Users/alice/bin/zpeek",
        ] {
            assert!(!is_package_managed_binary(Path::new(user_p)));
        }
        let pkg_paths = "/usr/bin/zpeek|/bin/zpeek|/sbin/zpeek|/usr/sbin/zpeek|/snap/bin/zpeek|\
            /nix/store/abc123-zenpeek/bin/zpeek|/opt/homebrew/bin/zpeek|/home/linuxbrew/.linuxbrew/bin/zpeek|\
            /usr/local/Cellar/zenpeek/0.1.0/bin/zpeek|/home/alice/.cargo/bin/zpeek|\
            C:\\ProgramData\\chocolatey\\bin\\zpeek.exe|C:\\Users\\alice\\scoop\\shims\\zpeek.exe";
        for pkg_p in pkg_paths.split('|') {
            assert!(is_package_managed_binary(Path::new(pkg_p)));
        }
        let ord = ["0.1.0-alpha.1", "0.1.0-rc.1", "0.1.0-rc.2", "0.1.0-rc.10", "v0.1.0", "0.1.1"];
        assert!(ord.windows(2).all(|w| parse_semver(w[0]) < parse_semver(w[1])));
        assert_eq!(
            release_targets_for(Some("x86_64-unknown-linux-musl")).unwrap(),
            vec!["x86_64-unknown-linux-musl"]
        );
        assert_eq!(
            release_targets_for(Some("x86_64-unknown-linux")).unwrap(),
            vec!["x86_64-unknown-linux-musl", "x86_64-unknown-linux-gnu"]
        );
        assert!(release_targets_for(Some("x86_64")).is_err());
        assert!(is_safe_archive_entry("zenpeek-0.1.0-x86_64-unknown-linux-musl/zpeek"));
        for bad in ["", "/etc/passwd", "../evil", "a/../../b", "a/ .. /b", r"C:\evil", " ../x"] {
            assert!(!is_safe_archive_entry(bad), "expected unsafe entry: {bad}");
        }
        assert_eq!(
            (parse_bool("\"off\""), parse_bool("'on'"), parse_bool("unrecognized")),
            (Some(false), Some(true), None)
        );
        let scratch = crate::sys::TestScratchDir::new("sweep-retired");
        let old_time = SystemTime::now() - Duration::from_secs(3600);
        let mk_old = |name: &str| {
            let p = scratch.path().join(name);
            fs::write(&p, b"x").unwrap();
            let ft = fs::FileTimes::new().set_modified(old_time);
            File::options().write(true).open(&p).unwrap().set_times(ft).unwrap();
            p
        };
        let keeps = ["my-zpeek.old.bak", "zpeek.old.notes", ".zpeek.exe.old.notes"].map(mk_old);
        let drops = [
            ".zpeek.new.4242",
            ".zpeek.exe.old.4242.1",
            ".zpeek.retire.99",
            ".zpeek-new-0123456789abcdef.exe",
        ]
        .map(mk_old);
        sweep_retired_binaries(scratch.path());
        assert!(keeps.iter().all(|p| p.is_file()) && drops.iter().all(|p| !p.exists()));
    }
}
