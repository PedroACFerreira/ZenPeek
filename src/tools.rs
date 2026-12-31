//! Unified dataset X-ray dispatcher + operational tools (`--doctor`, `--verify`, `--bench`,
//! `--uninstall`).

use std::{
    env,
    fmt::Write as _,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    time::Instant,
};

use crate::{
    agents::{count_or_unwire_agents, discover_agents},
    arrow_ipc::{xray_arrow_ipc_file_opened, xray_arrow_ipc_stream_opened, xray_duckdb_opened},
    cache::{load_cached_xray, save_cached_xray},
    hazards::{FormatClassification, classify_file_format},
    jsonl::{xray_jsonl_opened, xray_jsonl_reader},
    parquet::{xray_parquet_directory, xray_parquet_opened},
    self_update::{doctor_autoupdate_summary, is_retired_zpeek_temp_name},
    simd::simd_tier_name,
    sketch::{DatasetXray, SampleCapGuard},
    sqlite::xray_sqlite_opened,
    sys::{
        FileStamp, JsonBuf, cache_root_dir, open_regular_ro, peak_rss_kib, pread_full, proc_nonce,
        read_peek_buf, sanitize_tty_str,
    },
    tabular::{
        xray_compressed_opened, xray_compressed_stream, xray_csv_opened, xray_csv_streaming,
    },
};

pub const REPO_SLUG: &str = "PedroACFerreira/ZenPeek";

#[derive(Debug)]
pub enum InspectError {
    Io(io::Error),
    HandoffZlog { reason: &'static str },
    RefuseUnsupported { kind: &'static str, reason: &'static str },
}

impl From<io::Error> for InspectError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

pub fn inspect_target(
    path: &Path,
    full_scan: bool,
    use_cache: bool,
) -> Result<DatasetXray, InspectError> {
    inspect_target_with_samples(path, full_scan, use_cache, 3)
}

pub fn inspect_target_with_samples(
    path: &Path,
    full_scan: bool,
    use_cache: bool,
    sample_limit: usize,
) -> Result<DatasetXray, InspectError> {
    let _cap_guard = SampleCapGuard::set(sample_limit);
    if path == Path::new("-") {
        use std::io::Read as _;
        let stdin = io::stdin();
        let mut lock = stdin.lock();
        let mut head = [0u8; 4096];
        let (n_head, hit_eof, err) = read_peek_buf(&mut lock, &mut head);
        if let Some(e) = err {
            return Err(InspectError::Io(e));
        }
        let prefix = &head[..n_head];
        let mut ch = io::Cursor::new(prefix).chain(lock.take(if hit_eof { 0 } else { u64::MAX }));
        let mut xr = match classify_file_format(Path::new("stdin"), prefix, &[]) {
            FormatClassification::HandoffZlog { reason } => {
                return Err(InspectError::HandoffZlog { reason });
            }
            FormatClassification::RefuseUnsupported { kind, reason } => {
                return Err(InspectError::RefuseUnsupported { kind, reason });
            }
            FormatClassification::Jsonl => xray_jsonl_reader("stdin".into(), 0, &mut ch, true)?,
            FormatClassification::Parquet
            | FormatClassification::Sqlite
            | FormatClassification::DuckDb
            | FormatClassification::ArrowIpcFile
            | FormatClassification::ArrowIpcStream => {
                return Err(InspectError::RefuseUnsupported {
                    kind: "stdin_seekable_binary",
                    reason: "columnar/database format requires a seekable file path (footer/B-tree `pread`) rather than piped `stdin`",
                });
            }
            FormatClassification::GzipWrapped => {
                let gz = flate2::read::MultiGzDecoder::new(ch);
                xray_compressed_stream("stdin.gz", "stdin", 0, gz, full_scan)?
            }
            FormatClassification::ZstdWrapped => {
                let zc = std::rc::Rc::new(std::cell::Cell::new(false));
                let zs = crate::tabular::MultiZstdReader::new_stream_with_budget(
                    ch,
                    (!full_scan).then_some(16 * 1024 * 1024),
                    Some(zc.clone()),
                );
                let mut x = xray_compressed_stream("stdin.zst", "stdin", 0, zs, full_scan)?;
                if zc.get() {
                    if let Some(tbl) = x.tables.first_mut() {
                        tbl.row_count_exact = false;
                    }
                    if full_scan && !x.hazards.iter().any(|h| h.code == "TRUNCATED_TRAILER") {
                        x.hazards.push(crate::hazards::DataHazard::warn(
                            "TRUNCATED_TRAILER",
                            "zstd_window",
                            "ZSTD frame window exceeds 2.75 MiB streaming budget — sampled first 2.5 MiB to bound RAM < 12 MiB",
                        ));
                    }
                }
                x
            }
            FormatClassification::Csv { delim } => {
                xray_csv_streaming("stdin".into(), "stdin".into(), 0, &mut ch, Some(delim), true)?
            }
        };
        xr.cache_status = "bypassed".into();
        return Ok(xr);
    }

    if path.is_dir() {
        return Ok(xray_parquet_directory(path)?);
    }

    let (file, stamp) = open_regular_ro(path)?;
    let (mut head, mut tail_buf) = ([0u8; 4096], [0u8; 4096]);
    let n_head = pread_full(&file, &mut head, 0)?;
    let head_slice = &head[..n_head];
    let tail_slice: &[u8] = if stamp.size == 0 {
        &[]
    } else if stamp.size <= n_head as u64 {
        head_slice
    } else {
        let want = (stamp.size.min(4096)) as usize;
        let n_tail = pread_full(&file, &mut tail_buf[..want], stamp.size - want as u64)?;
        &tail_buf[..n_tail]
    };

    let cls = classify_file_format(path, head_slice, tail_slice);
    if let FormatClassification::HandoffZlog { reason } = cls {
        return Err(InspectError::HandoffZlog { reason });
    }
    if let FormatClassification::RefuseUnsupported { kind, reason } = cls {
        return Err(InspectError::RefuseUnsupported { kind, reason });
    }

    let format_tag = match cls {
        FormatClassification::Parquet => 1,
        FormatClassification::ArrowIpcFile => 2,
        FormatClassification::ArrowIpcStream => 3,
        FormatClassification::Jsonl => 5,
        FormatClassification::GzipWrapped => 6,
        FormatClassification::ZstdWrapped => 7,
        FormatClassification::Csv { delim } => 0x80 | delim,
        _ => 0,
    };
    let cacheable = format_tag != 0;
    let eff_cache = use_cache && sample_limit == 3 && cacheable;
    let canon = eff_cache.then(|| fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()));
    if let Some(ref cp) = canon
        && let Some(cached) =
            load_cached_xray(path, cp, &stamp, (head_slice, tail_slice), full_scan, format_tag)
    {
        return Ok(cached);
    }

    let mut xray = match cls {
        FormatClassification::Parquet => xray_parquet_opened(path, &file, &stamp)?,
        FormatClassification::Sqlite => {
            return xray_sqlite_opened(path, file, &stamp, head_slice, full_scan)
                .map_err(Into::into);
        }
        FormatClassification::DuckDb => {
            return xray_duckdb_opened(path, &file, &stamp, head_slice).map_err(Into::into);
        }
        FormatClassification::ArrowIpcFile => xray_arrow_ipc_file_opened(path, &file, &stamp)?,
        FormatClassification::ArrowIpcStream => xray_arrow_ipc_stream_opened(path, &file, &stamp)?,
        FormatClassification::Csv { delim } => {
            xray_csv_opened(path, &file, &stamp, delim, full_scan)?
        }
        FormatClassification::Jsonl => xray_jsonl_opened(path, &file, &stamp, full_scan)?,
        FormatClassification::GzipWrapped => {
            xray_compressed_opened(path, &file, &stamp, true, full_scan)?
        }
        FormatClassification::ZstdWrapped => {
            xray_compressed_opened(path, &file, &stamp, false, full_scan)?
        }
        FormatClassification::HandoffZlog { .. }
        | FormatClassification::RefuseUnsupported { .. } => unreachable!(),
    };

    if let Some(ref cp) = canon {
        if file.metadata().is_ok_and(|m| FileStamp::from_file_and_meta(&file, &m) == stamp)
            && save_cached_xray(cp, &stamp, (head_slice, tail_slice), full_scan, format_tag, &xray)
                .is_some()
        {
            xray.cache_status = "cold_saved".to_string();
        }
    } else if xray.cache_status == "miss" {
        xray.cache_status = "bypassed".to_string();
    }
    Ok(xray)
}

/// Resolves an external companion binary strictly via `PATH` (skipping empty, `.`, and relative
/// entries so CWD / Downloads binary planting on Windows is impossible).
pub fn find_companion_bin(name: &str) -> Option<PathBuf> {
    let bin = if cfg!(windows) && !name.ends_with(".exe") {
        format!("{name}.exe")
    } else {
        name.to_string()
    };
    for dir in env::split_paths(&env::var_os("PATH")?) {
        if dir.as_os_str().is_empty() || dir == Path::new(".") || !dir.is_absolute() {
            continue;
        }
        let cand = dir.join(&bin);
        if is_executable_file(&cand) {
            return Some(cand);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(m) = fs::metadata(path) else { return false };
    #[cfg(unix)]
    {
        m.is_file() && (std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o111) != 0
    }
    #[cfg(not(unix))]
    m.is_file()
}

pub fn run_doctor(json: bool, out: &mut dyn Write) -> io::Result<()> {
    let simd = simd_tier_name();
    let (zlog, zrg, zfd) = (
        find_companion_bin("zlog"),
        find_companion_bin("zrg"),
        find_companion_bin("zfd").or_else(|| find_companion_bin("zf")),
    );
    let cache_dir = cache_root_dir();
    let agents = discover_agents();
    let (wired, installed) = (
        agents.iter().filter(|a| a.skill_wired).count(),
        agents.iter().filter(|a| a.root_present).count(),
    );
    let autoupdate =
        doctor_autoupdate_summary(&env::current_exe().unwrap_or_else(|_| PathBuf::from("zpeek")));

    if json {
        let cstr = cache_dir.as_ref().map_or_else(String::new, |p| p.display().to_string());
        let mut jb = JsonBuf::root(320);
        jb.kv_str(",", "version", env!("CARGO_PKG_VERSION"))
            .kv_str(",", "simd", simd)
            .kv_str(",", "auto_update", &autoupdate)
            .kv_str(",", "cache_dir", &cstr);
        let (zl, zr, zf) = (zlog.is_some(), zrg.is_some(), zfd.is_some());
        let _ = writeln!(
            jb.0,
            ",\"companions\":{{\"zlog\":{zl},\"zrg\":{zr},\"zfd\":{zf}}},\"agents_installed\":{installed},\"agents_wired\":{wired}}}"
        );
        out.write_all(jb.0.as_bytes())
    } else {
        let fmt_opt = |o: Option<PathBuf>| {
            o.map_or_else(|| "missing".into(), |p| sanitize_tty_str(&p.display().to_string(), true))
        };
        let cdisp = cache_dir.map_or_else(
            || "unavailable".into(),
            |p| sanitize_tty_str(&p.display().to_string(), true),
        );
        let (zl, zr, zf) = (fmt_opt(zlog), fmt_opt(zrg), fmt_opt(zfd));
        writeln!(out, "zpeek {} --doctor", env!("CARGO_PKG_VERSION"))?;
        writeln!(out, "  simd backend:    {simd}")?;
        writeln!(out, "  auto-update:     {}", sanitize_tty_str(&autoupdate, true))?;
        writeln!(out, "  cache root:      {cdisp}")?;
        writeln!(out, "  companions:      zlog={zl}  zrg={zr}  zfd={zf}")?;
        writeln!(out, "  agent skills:    {wired}/{installed} installed agents wired")
    }
}

pub fn run_verify(
    target: Option<&Path>,
    json: bool,
    out: &mut dyn Write,
) -> Result<bool, InspectError> {
    if let Some(path) = target {
        let fast = inspect_target(path, false, false)?;
        let full = inspect_target(path, true, false)?;
        let (ft, ut) = (fast.tables.first(), full.tables.first());
        let verified = !fast.tables.is_empty()
            && fast.tables.len() == full.tables.len()
            && fast.tables.iter().zip(&full.tables).all(|(a, b)| {
                let cols_ok = a.name == b.name
                    && a.columns.len() == b.columns.len()
                    && a.columns
                        .iter()
                        .zip(&b.columns)
                        .all(|(ca, cb)| ca.name == cb.name && ca.data_type == cb.data_type);
                let rows_ok =
                    !(a.row_count_exact && b.row_count_exact) || a.row_count == b.row_count;
                cols_ok && rows_ok
            });
        let fr = ft.and_then(|t| t.row_count).map_or_else(|| "null".into(), |n| n.to_string());
        let ur = ut.and_then(|t| t.row_count).map_or_else(|| "null".into(), |n| n.to_string());
        if json {
            let mut jb = JsonBuf::root(160);
            jb.kv_bool(",", "verified", verified).kv_str(",", "format", &fast.format);
            let _ = writeln!(jb.0, ",\"fast_rows\":{fr},\"full_rows\":{ur}}}");
            out.write_all(jb.0.as_bytes())?;
        } else {
            let sp = sanitize_tty_str(&path.display().to_string(), true);
            let st = if verified { "OK" } else { "MISMATCH" };
            writeln!(
                out,
                "zpeek --verify {sp}: {st} (format={}, fast={fr} rows, full={ur} rows)",
                fast.format
            )?;
        }
        return Ok(verified);
    }

    let csv_b = b"\xef\xbb\xbfid,name,amount\n1,\"Ada, Lovelace\",42.5\n2,\"Grace \"\"Hopper\"\"\",N/A\n3,Alan,19.0\n";
    let mut ccur = io::Cursor::new(&csv_b[..]);
    let cx = xray_csv_streaming(
        "selftest.csv".into(),
        "selftest".into(),
        csv_b.len() as u64,
        &mut ccur,
        Some(b','),
        true,
    )?;
    let has_bom = cx.hazards.iter().any(|h| h.code == "BOM_PREFIX");
    let has_sent = cx.hazards.iter().any(|h| h.code == "TYPE_DRIFT_SENTINEL");
    let jsonl_b = b"{\"id\":1,\"txt\":\"bad \\uD800 surrogate\"}\n{\"id\":2,\"txt\":\"ok\"}\n";
    let mut jcur = io::Cursor::new(&jsonl_b[..]);
    let jx = xray_jsonl_reader("selftest.jsonl".into(), jsonl_b.len() as u64, &mut jcur, true)?;
    let has_sur = jx.hazards.iter().any(|h| h.code == "LONE_SURROGATE");
    let ok = cx.tables[0].row_count == Some(3)
        && cx.tables[0].columns.len() == 3
        && has_bom
        && has_sent
        && jx.tables[0].row_count == Some(2)
        && has_sur;
    if json {
        writeln!(
            out,
            "{{\"schema_version\":1,\"tool\":\"zpeek\",\"verified\":{ok},\"csv_rows\":3,\"bom_detected\":{has_bom},\"sentinel_detected\":{has_sent},\"lone_surrogate_detected\":{has_sur}}}"
        )?;
    } else {
        let st = if ok { "OK" } else { "FAILED" };
        writeln!(out, "zpeek --verify (built-in PCLMULQDQ CSV + JSONL hazard self-test): {st}")?;
    }
    Ok(ok)
}

pub fn run_bench(
    target: Option<&Path>,
    json: bool,
    out: &mut dyn Write,
) -> Result<(), InspectError> {
    if let Some(path) = target {
        let t0 = Instant::now();
        let xray = inspect_target(path, false, false)?;
        let (ms, rss_mib) = (t0.elapsed().as_secs_f64() * 1000.0, peak_rss_kib() as f64 / 1024.0);
        let (rows, cols) = (
            xray.tables.first().and_then(|t| t.row_count).unwrap_or(0),
            xray.tables.first().map_or(0, |t| t.columns.len()),
        );
        if json {
            let mut jb = JsonBuf::root(256);
            jb.kv_str(",", "target", &xray.source_label)
                .kv_str(",", "format", &xray.format)
                .kv_u64(",", "file_bytes", xray.file_bytes)
                .kv_u64(",", "rows", rows)
                .kv_u64(",", "cols", cols as u64);
            let _ = writeln!(jb.0, ",\"ms\":{ms:.3},\"peak_rss_mib\":{rss_mib:.2}}}");
            out.write_all(jb.0.as_bytes())?;
        } else {
            let mib = xray.file_bytes as f64 / (1024.0 * 1024.0);
            let sl = sanitize_tty_str(&xray.source_label, true);
            writeln!(
                out,
                "zpeek --bench {sl}: [{}, {mib:.1} MiB] X-rayed in {ms:.3} ms ({rows} rows, {cols} cols | Peak RSS {rss_mib:.2} MiB)",
                xray.format
            )?;
        }
    } else {
        let mut block = Vec::with_capacity(256 * 1024);
        block.extend_from_slice(b"user_id,org,country,latency_ms,status\n");
        while block.len() + 40 <= 256 * 1024 {
            block.extend_from_slice(b"104928,\"Acme, Inc.\",US,14.25,true\n");
        }
        let (iters, mut rows) = (64usize, 0u64);
        let total_bytes = block.len() * iters;
        let t0 = Instant::now();
        for _ in 0..iters {
            let _ = crate::simd::scan_csv_records(&block, b',', |_, _| rows += 1);
        }
        let sec = t0.elapsed().as_secs_f64();
        let (mib, rss_mib) =
            (total_bytes as f64 / (1024.0 * 1024.0), peak_rss_kib() as f64 / 1024.0);
        let (ms, mib_s) = (sec * 1000.0, mib / sec.max(1e-9));
        if json {
            writeln!(
                out,
                "{{\"schema_version\":1,\"tool\":\"zpeek\",\"synthetic_csv_bytes\":{total_bytes},\"rows\":{rows},\"ms\":{ms:.2},\"mib_per_sec\":{mib_s:.1},\"peak_rss_mib\":{rss_mib:.2}}}"
            )?;
        } else {
            writeln!(
                out,
                "zpeek --bench (PCLMULQDQ CSV scanner, {mib:.1} MiB): {ms:.2} ms ({mib_s:.0} MiB/s | {rows} rows | Peak RSS {rss_mib:.2} MiB)"
            )?;
        }
    }
    Ok(())
}

fn purge_matching_files(dir: &Path, allow_cache_entries: bool) {
    if !crate::sys::is_owned_real_dir(dir) {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    for ent in rd.flatten() {
        let fname = ent.file_name();
        let Some(s) = fname.to_str() else { continue };
        let base_match = s.starts_with("zpeek.key")
            || s.starts_with("telemetry.jsonl")
            || matches!(
                s,
                "telemetry.lock" | "autoupdate.stamp" | "autoupdate.lock" | "autoupdate.last_error"
            )
            || is_retired_zpeek_temp_name(s);
        let cache_match = allow_cache_entries
            && ((s.starts_with("xp-") && s.ends_with(".zpidx"))
                || s.starts_with(".zpeek-tmp-")
                || s.starts_with("update-tmp.")
                || (s.starts_with(['.']) && s.contains(".tmp.")));
        if base_match || cache_match {
            let p = ent.path();
            if let Ok(m) = fs::symlink_metadata(&p)
                && !crate::sys::is_symlink_or_reparse(&m)
            {
                let _ = if m.is_dir() && crate::sys::is_owned_real_dir(&p) {
                    fs::remove_dir_all(&p)
                } else if m.is_file() {
                    fs::remove_file(&p)
                } else {
                    Ok(())
                };
            }
        }
    }
    let _ = fs::remove_dir(dir);
}

pub fn run_uninstall(
    purge_cache: bool,
    dry_run: bool,
    json: bool,
    out: &mut dyn Write,
) -> io::Result<()> {
    let unwired = count_or_unwire_agents(dry_run);
    let cache_root = cache_root_dir();
    if purge_cache
        && !dry_run
        && let Some(ref root) = cache_root
    {
        purge_matching_files(root, true);
        if let Some(parent) =
            root.parent().filter(|p| p.file_name().and_then(|s| s.to_str()) == Some("zpeek"))
        {
            purge_matching_files(parent, false);
        }
    }
    let exe = env::current_exe().ok();
    let removable = exe.as_ref().is_some_and(|p| {
        p.file_name().and_then(|s| s.to_str()).is_some_and(|n| matches!(n, "zpeek" | "zpeek.exe"))
            && !crate::self_update::is_package_managed_binary(p)
            && fs::symlink_metadata(p)
                .is_ok_and(|m| m.file_type().is_file() && !m.file_type().is_symlink())
            && {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    fs::symlink_metadata(p).is_ok_and(|m| m.uid() == crate::sys::euid())
                        && p.parent().and_then(|d| fs::metadata(d).ok()).is_some_and(|dm| {
                            dm.uid() == crate::sys::euid() && (dm.mode() & 0o200) != 0
                        })
                }
                #[cfg(not(unix))]
                {
                    true
                }
            }
    });
    let would_purge_cache = purge_cache && cache_root.is_some();
    let cache_purged = !dry_run && would_purge_cache;
    let binary_removed = if dry_run {
        false
    } else if let Some(ref p) = exe
        && removable
    {
        remove_self_exe(p)
    } else {
        false
    };
    if json {
        let cstr = cache_root.as_ref().map_or_else(String::new, |p| p.display().to_string());
        let estr = exe.as_ref().map_or_else(String::new, |p| p.display().to_string());
        let mut jb = JsonBuf::root(320);
        jb.kv_bool(",", "dry_run", dry_run)
            .kv_u64(",", "unwired", unwired as u64)
            .kv_bool(",", "cache_purged", cache_purged)
            .kv_bool(",", "would_purge_cache", would_purge_cache)
            .kv_str(",", "cache_dir", &cstr)
            .kv_str(",", "binary", &estr)
            .kv_bool(",", "binary_removed", binary_removed)
            .kv_bool(",", "would_remove_binary", removable)
            .raw("}\n");
        return out.write_all(jb.0.as_bytes());
    }
    let pfx = if dry_run { "[dry-run] " } else { "" };
    writeln!(
        out,
        "{pfx}zpeek --unwire-agents: {} {unwired} skill file(s).",
        if dry_run { "would remove" } else { "removed" }
    )?;
    if purge_cache && let Some(ref root) = cache_root {
        writeln!(
            out,
            "{pfx}zpeek --uninstall: {} zpeek cache entries in {}",
            if dry_run { "would purge" } else { "purged" },
            sanitize_tty_str(&root.display().to_string(), true)
        )?;
    }
    if let Some(ref p) = exe {
        let disp = sanitize_tty_str(&p.display().to_string(), true);
        if if dry_run { removable } else { binary_removed } {
            return writeln!(
                out,
                "{pfx}zpeek --uninstall: {} binary {disp}",
                if dry_run { "would remove" } else { "removed" }
            );
        }
        writeln!(out, "{pfx}zpeek --uninstall: binary location is {disp}")?;
    }
    Ok(())
}

fn remove_self_exe(exe: &Path) -> bool {
    #[cfg(windows)]
    if fs::remove_file(exe).is_err() {
        let old = exe.with_file_name(format!(
            ".{}.old.{}.{:016x}",
            exe.file_name().and_then(|s| s.to_str()).unwrap_or("zpeek.exe"),
            std::process::id(),
            proc_nonce()
        ));
        let _ = fs::remove_file(&old);
        if fs::rename(exe, &old).is_ok() {
            let _ = fs::remove_file(&old);
            return true;
        }
        return false;
    }
    let _ = proc_nonce;
    fs::remove_file(exe).is_ok()
}
