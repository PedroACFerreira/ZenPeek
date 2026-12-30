//! Verified GitHub Releases `--update` and opt-out 24h background `--auto-update`.

use std::{
    env,
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crate::sys::{
    atomic_replace_file, atomic_write_private, cache_root_dir, create_private_dir_all, env_abs_dir,
    is_elevated_setid, is_symlink_or_reparse, modified_within, open_private_ro, open_private_rw,
    zpeek_config_dir,
};

const REPO_URL: &str = env!("CARGO_PKG_REPOSITORY");
const VER: &str = env!("CARGO_PKG_VERSION");
const STAMP: &str = "autoupdate.stamp";
const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 3600);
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
    let parsed = open_private_ro(&p).and_then(|(f, _)| {
        let mut s = String::new();
        f.take(4096).read_to_string(&mut s).ok()?;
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
    const PREFIXES: [&str; 7] =
        ["/nix/store/", "/opt/homebrew/", "/usr/bin/", "/bin/", "/sbin/", "/usr/sbin/", "/snap/"];
    const PARTS: [&str; 7] = [
        "/cellar/",
        "/.cargo/bin/",
        "/cargo/bin/",
        "/scoop/apps/",
        "/scoop/shims/",
        "/chocolatey/",
        "/microsoft/winget/",
    ];
    let canon = fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
    let s = lower_slash_path(&canon);
    if s.contains("/cellar/") || s.starts_with("/opt/homebrew/") {
        return Some("managed by Homebrew (`brew upgrade zenpeek`)");
    }
    if s.starts_with("/nix/store/") {
        return Some("managed by Nix");
    }
    if PREFIXES.iter().any(|p| s.starts_with(p)) || PARTS.iter().any(|p| s.contains(p)) {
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

pub fn doctor_autoupdate_summary(exe: &Path) -> String {
    if let Some(mgr) = pkg_mgr_reason(exe) {
        format!("skipped ({mgr})")
    } else if is_dev_exe(exe) {
        "skipped (cargo target build)".into()
    } else {
        let (on, src) = autoupdate_status_detail();
        format!("{} ({src})", if on { "on" } else { "off" })
    }
}

pub fn run_autoupdate_cli(args: &[OsString]) -> Result<i32, String> {
    if args.len() > 1 {
        return Err("usage: zpeek --auto-update [on | off | status]".into());
    }
    match args.first().and_then(|s| s.to_str()).unwrap_or("status") {
        "status" => {
            println!(
                "auto-update: {}",
                doctor_autoupdate_summary(&env::current_exe().unwrap_or_default())
            );
            Ok(0)
        }
        m @ ("on" | "off") => {
            let on = m == "on";
            let cfg = config_file().ok_or("cannot resolve safe config directory")?;
            atomic_write_private(&cfg, "cfg", format!("auto_update = {on}\n").as_bytes())
                .map_err(|e| e.to_string())?;
            if on && let Some(cdir) = cache_root_dir() {
                let _ = fs::remove_file(cdir.join(STAMP));
            }
            println!("zpeek: auto-update {m} ({})", cfg.display());
            Ok(0)
        }
        o => Err(format!("unknown `--auto-update` mode `{o}` (expected `on`, `off`, `status`)")),
    }
}

pub fn run_update_cli(args: &[OsString]) -> Result<i32, String> {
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
        return perform_update(check, force, false).map(|()| 0);
    }
    if let Some(cdir) = cache_root_dir().filter(|d| create_private_dir_all(d).is_ok())
        && let Ok(lf) = open_private_rw(&cdir.join("autoupdate.lock"), false)
        && lf.try_lock().is_ok()
        && modified_within(&cdir.join(STAMP), CHECK_INTERVAL) != Some(true)
    {
        touch_stamp(&cdir);
        let _ = perform_update(false, false, true);
    }
    Ok(0)
}

fn background_updatable_exe() -> Option<PathBuf> {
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
    let mut cmd = Command::new(&exe);
    cmd.current_dir(&cdir);
    cmd.args(["--update", "--quiet-auto"]).env("ZPEEK_NO_AUTO_UPDATE", "1");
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
        crate::sys::spawn_without_std_handle_inherit(&mut cmd);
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

fn host_targets() -> Vec<&'static str> {
    let (os, arch) = (env::consts::OS, env::consts::ARCH);
    if (os, arch) == ("macos", "x86_64")
        && run_clean(Command::new("/usr/sbin/sysctl").args(["-n", "hw.optional.arm64"]))
            .is_some_and(|o| o.trim() == "1")
    {
        return vec!["aarch64-apple-darwin", "x86_64-apple-darwin"];
    }
    if (os, arch) == ("windows", "aarch64") {
        return vec!["aarch64-pc-windows-msvc", "x86_64-pc-windows-msvc"];
    }
    let pat = match os {
        "linux" => format!("{arch}-unknown-linux-"),
        "macos" => format!("{arch}-apple-darwin"),
        "windows" => format!("{arch}-pc-windows-msvc"),
        _ => return Vec::new(),
    };
    RELEASE_TARGETS.split_ascii_whitespace().filter(|t| t.starts_with(&pat)).collect()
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
        .ok_or("System32 powershell.exe not found")?;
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
    if let Some(curl) = resolve_curl_bin() {
        let mut c = Command::new(curl);
        c.args([
            "--proto",
            "=https",
            "--tlsv1.2",
            "-fsSL",
            "--connect-timeout",
            "10",
            "--max-time",
            "180",
            "-o",
        ])
        .arg(dest)
        .args(["--", url]);
        if run_clean(&mut c).is_some() {
            return Ok(());
        }
    }
    #[cfg(unix)]
    {
        if let Some(wget) = crate::tools::find_companion_bin("wget") {
            let https_only = run_clean(Command::new(&wget).arg("--help"))
                .is_some_and(|h| h.contains("--https-only"));
            let mut c = Command::new(wget);
            c.arg("-q");
            if https_only {
                c.arg("--https-only");
            }
            c.args(["-T", "30", "-O"]).arg(dest).args(["--", url]);
            if run_clean(&mut c).is_some() {
                return Ok(());
            }
        }
        #[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
        if let Some(fetch) = crate::tools::find_companion_bin("fetch")
            && run_clean(Command::new(fetch).args(["-q", "-T", "30", "-o"]).arg(dest).arg(url))
                .is_some()
        {
            return Ok(());
        }
        #[cfg(target_os = "openbsd")]
        if let Some(ftp) = crate::tools::find_companion_bin("ftp")
            && run_clean(Command::new(ftp).args(["-V", "-o"]).arg(dest).arg(url)).is_some()
        {
            return Ok(());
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
        c.args([
            "--proto",
            "=https",
            "--tlsv1.2",
            "-fsSLI",
            "--max-time",
            "15",
            "-o",
            null,
            "-w",
            "%{url_effective}",
            "--",
            &probe,
        ]);
        if let Some(eff) = run_clean(&mut c) {
            let tag = eff
                .trim()
                .split(['?', '#'])
                .next()
                .unwrap_or("")
                .rsplit('/')
                .next()
                .unwrap_or("")
                .trim();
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

fn is_retired_zpeek_temp_name(name: &str) -> bool {
    const PREFIXES: [&str; 6] = [
        ".zpeek.new.",
        ".zpeek.exe.new.",
        ".zpeek.exe.old.",
        ".zpeek.exe.retire.",
        ".zpeek.retire.",
        ".zpeek-new-",
    ];
    PREFIXES.iter().any(|pfx| {
        name.strip_prefix(pfx).is_some_and(|rest| {
            let tail = if *pfx == ".zpeek-new-" {
                rest.strip_suffix(".exe").unwrap_or(rest)
            } else {
                rest
            };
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

fn perform_update(check_only: bool, force: bool, quiet: bool) -> Result<(), String> {
    if env_bool("ZPEEK_OFFLINE") == Some(true) || is_elevated_setid() {
        return Err("refusing self-update while offline or elevated".into());
    }
    let root = cache_root_dir().ok_or("cannot resolve safe private cache directory")?;
    create_private_dir_all(&root).map_err(|e| format!("cannot prepare cache dir: {e}"))?;
    sweep_stale_update_dirs(&root);
    let staging = Staging(root.join(format!("update-tmp.{}", std::process::id())));
    let _ = fs::remove_dir_all(&staging.0);
    create_private_dir_all(&staging.0).map_err(|e| format!("cannot create staging dir: {e}"))?;

    let base_s = env::var("ZPEEK_UPDATE_BASE_URL")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| REPO_URL.into());
    let base = base_s.trim_end_matches('/');
    let tag = resolve_latest_tag(base, &staging.0)?;
    let ver = tag.strip_prefix('v').unwrap_or(&tag);
    if !is_valid_release_tag(&tag) || !is_safe_tok(ver) {
        return Err(format!("refusing malformed version `{ver}`"));
    }
    touch_stamp(&root);
    if parse_semver(ver) <= parse_semver(VER) && (check_only || !force) {
        if !quiet {
            println!("zpeek v{VER} is already up to date (latest: v{ver}).");
        }
        return Ok(());
    }
    if check_only {
        println!("update available: zpeek v{VER} -> v{ver}");
        return Ok(());
    }
    let exe = env::current_exe().map_err(|e| e.to_string())?;
    let bin_name = format!("zpeek{EXE}");
    let install_target = match env_abs_dir("ZPEEK_UPDATE_INSTALL_DIR") {
        Some(dir) => dir.join(&bin_name),
        None => match (!force).then(|| pkg_mgr_reason(&exe)).flatten() {
            Some(r) => return Err(format!("skipping self-update: binary is {r}")),
            None => fs::canonicalize(&exe).unwrap_or(exe),
        },
    };
    let target_override = env::var("ZPEEK_UPDATE_TARGET").ok();
    let targets = release_targets_for(target_override.as_deref())?;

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
    let staged = parent.join(format!(".{bin_name}.new.{}", std::process::id()));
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
        println!("updated zpeek v{VER} -> v{ver} ({target}) at {}", install_target.display());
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
    let tar_ls =
        |f: &str| run_clean(Command::new("tar").arg(f).arg(archive)).filter(|s| !s.is_empty());
    if !tar_ls("-tvzf").is_some_and(|s| {
        s.lines().filter(|l| !l.trim().is_empty()).all(|l| l.starts_with(['-', 'd']))
    }) {
        return Err("refusing tar archive with non-regular entries".into());
    }
    if !tar_ls("-tzf").is_some_and(|s| s.lines().all(is_safe_archive_entry)) {
        return Err("refusing tar archive with unsafe traversal entry".into());
    }
    let ok = run_clean(
        Command::new("tar")
            .args(["--no-same-owner", "--no-same-permissions", "-xzf"])
            .arg(archive)
            .arg("-C")
            .arg(unpack_dir),
    )
    .is_some()
        || run_clean(
            Command::new("tar").args(["-o", "-xzf"]).arg(archive).arg("-C").arg(unpack_dir),
        )
        .is_some();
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
        assert!(!is_package_managed_binary(Path::new("/home/alice/.local/bin/zpeek")));
        assert!(!is_package_managed_binary(Path::new(r"C:\Users\alice\.local\bin\zpeek.exe")));
        assert!(!is_package_managed_binary(Path::new("/Users/alice/bin/zpeek")));
        assert!(is_package_managed_binary(Path::new("/usr/bin/zpeek")));
        assert!(is_package_managed_binary(Path::new("/bin/zpeek")));
        assert!(is_package_managed_binary(Path::new("/sbin/zpeek")));
        assert!(is_package_managed_binary(Path::new("/usr/sbin/zpeek")));
        assert!(is_package_managed_binary(Path::new("/snap/bin/zpeek")));
        assert!(is_package_managed_binary(Path::new("/nix/store/abc123-zenpeek/bin/zpeek")));
        assert!(is_package_managed_binary(Path::new("/opt/homebrew/bin/zpeek")));
        assert!(is_package_managed_binary(Path::new("/usr/local/Cellar/zenpeek/0.1.0/bin/zpeek")));
        assert!(is_package_managed_binary(Path::new("/home/alice/.cargo/bin/zpeek")));
        assert!(is_package_managed_binary(Path::new(r"C:\ProgramData\chocolatey\bin\zpeek.exe")));
        assert!(is_package_managed_binary(Path::new(r"C:\Users\alice\scoop\shims\zpeek.exe")));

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

        assert_eq!(parse_bool("\"off\""), Some(false));
        assert_eq!(parse_bool("'on'"), Some(true));
        assert_eq!(parse_bool("unrecognized"), None);

        let scratch = crate::sys::TestScratchDir::new("sweep-retired");
        let old_time = SystemTime::now() - Duration::from_secs(3600);
        let mk_old = |name: &str| {
            let p = scratch.path().join(name);
            fs::write(&p, b"x").unwrap();
            File::options()
                .write(true)
                .open(&p)
                .unwrap()
                .set_times(fs::FileTimes::new().set_modified(old_time))
                .unwrap();
            p
        };
        let keep_a = mk_old("my-zpeek.old.bak");
        let keep_b = mk_old("zpeek.old.notes");
        let keep_c = mk_old(".zpeek.exe.old.notes");
        let drop_a = mk_old(".zpeek.new.4242");
        let drop_b = mk_old(".zpeek.exe.old.4242.1");
        let drop_c = mk_old(".zpeek.retire.99");
        let drop_d = mk_old(".zpeek-new-0123456789abcdef.exe");
        sweep_retired_binaries(scratch.path());
        assert!(keep_a.is_file() && keep_b.is_file() && keep_c.is_file());
        assert!(!drop_a.exists() && !drop_b.exists() && !drop_c.exists() && !drop_d.exists());
    }
}
