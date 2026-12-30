//! Unified dataset X-ray dispatcher + operational tools (`--doctor`, `--verify`, `--bench`,
//! `--uninstall`).

use std::{
    env, fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::Instant,
};

use crate::{
    agents::{discover_agents, unwire_all_agents},
    arrow_ipc::{xray_arrow_ipc_file, xray_arrow_ipc_stream, xray_duckdb_file},
    cache::{load_cached_xray, save_cached_xray},
    hazards::{FormatClassification, classify_file_format, sniff_csv_delimiter},
    jsonl::{xray_jsonl_file, xray_jsonl_reader},
    parquet::{xray_parquet_directory, xray_parquet_file},
    self_update::doctor_autoupdate_summary,
    simd::simd_tier_name,
    sketch::DatasetXray,
    sqlite::xray_sqlite_file,
    sys::{
        FileStamp, cache_root_dir, json_quote, open_regular_ro, peak_rss_kib, pread_full,
        sanitize_tty_str,
    },
    tabular::{
        xray_compressed_stream, xray_compressed_tabular_or_jsonl, xray_csv_file, xray_csv_streaming,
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
    if path == Path::new("-") {
        let stdin = io::stdin();
        let mut lock = stdin.lock();
        let (mut head, mut n_head) = ([0u8; 4096], 0usize);
        while n_head < head.len() {
            match lock.read(&mut head[n_head..]) {
                Ok(0) => break,
                Ok(n) => n_head += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(InspectError::Io(e)),
            }
        }
        let prefix = &head[..n_head];
        let mut ch = io::Cursor::new(prefix.to_vec()).chain(lock);
        return match classify_file_format(Path::new("stdin"), prefix, &[]) {
            FormatClassification::HandoffZlog { reason } => {
                Err(InspectError::HandoffZlog { reason })
            }
            FormatClassification::RefuseUnsupported { kind, reason } => {
                Err(InspectError::RefuseUnsupported { kind, reason })
            }
            FormatClassification::Jsonl => Ok(xray_jsonl_reader("stdin".into(), 0, &mut ch, true)?),
            FormatClassification::Parquet
            | FormatClassification::Sqlite
            | FormatClassification::DuckDb
            | FormatClassification::ArrowIpcFile
            | FormatClassification::ArrowIpcStream => Err(InspectError::RefuseUnsupported {
                kind: "stdin_seekable_binary",
                reason: "columnar/database format requires a seekable file path (footer/B-tree `pread`) rather than piped `stdin`",
            }),
            FormatClassification::GzipWrapped => Ok(xray_compressed_stream(
                "stdin.gz",
                "stdin",
                0,
                flate2::read::MultiGzDecoder::new(ch),
                full_scan,
            )?),
            FormatClassification::ZstdWrapped => Ok(xray_compressed_stream(
                "stdin.zst",
                "stdin",
                0,
                crate::tabular::MultiZstdReader::new(ch),
                full_scan,
            )?),
            _ => {
                let d = sniff_csv_delimiter(prefix).unwrap_or(b',');
                Ok(xray_csv_streaming("stdin".into(), "stdin".into(), 0, &mut ch, Some(d), true)?)
            }
        };
    }

    if path.is_dir() {
        return Ok(xray_parquet_directory(path)?);
    }

    let (file, stamp) = open_regular_ro(path)?;
    let (mut head, mut tail) = ([0u8; 4096], [0u8; 32]);
    let n_head = pread_full(&file, &mut head, 0)?;
    let n_tail = if stamp.size > 0 {
        pread_full(&file, &mut tail, stamp.size.saturating_sub(32))?
    } else {
        0
    };

    let cls = classify_file_format(path, &head[..n_head], &tail[..n_tail]);
    if let FormatClassification::HandoffZlog { reason } = cls {
        return Err(InspectError::HandoffZlog { reason });
    }
    if let FormatClassification::RefuseUnsupported { kind, reason } = cls {
        return Err(InspectError::RefuseUnsupported { kind, reason });
    }

    let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if use_cache
        && cls != FormatClassification::Sqlite
        && let Some(cached) = load_cached_xray(&canon, &file, &stamp, full_scan)
    {
        return Ok(cached);
    }

    let mut xray = match cls {
        FormatClassification::Parquet => xray_parquet_file(path)?,
        FormatClassification::Sqlite => xray_sqlite_file(path, full_scan)?,
        FormatClassification::DuckDb => xray_duckdb_file(path)?,
        FormatClassification::ArrowIpcFile => xray_arrow_ipc_file(path)?,
        FormatClassification::ArrowIpcStream => xray_arrow_ipc_stream(path)?,
        FormatClassification::Csv { delim } => xray_csv_file(path, delim, full_scan)?,
        FormatClassification::Jsonl => xray_jsonl_file(path, full_scan)?,
        FormatClassification::GzipWrapped => {
            xray_compressed_tabular_or_jsonl(path, true, full_scan)?
        }
        FormatClassification::ZstdWrapped => {
            xray_compressed_tabular_or_jsonl(path, false, full_scan)?
        }
        FormatClassification::HandoffZlog { .. }
        | FormatClassification::RefuseUnsupported { .. } => unreachable!(),
    };

    if use_cache
        && cls != FormatClassification::Sqlite
        && file.metadata().is_ok_and(|m| FileStamp::from_file_and_meta(&file, &m) == stamp)
        && save_cached_xray(&canon, &file, &stamp, full_scan, &xray).is_some()
    {
        xray.cache_status = "cold_saved".to_string();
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
        writeln!(
            out,
            "{{\"tool\":\"zpeek\",\"version\":{},\"simd\":{},\"auto_update\":{},\"cache_dir\":{},\"companions\":{{\"zlog\":{},\"zrg\":{},\"zfd\":{}}},\"agents_installed\":{installed},\"agents_wired\":{wired}}}",
            json_quote(env!("CARGO_PKG_VERSION")),
            json_quote(simd),
            json_quote(&autoupdate),
            json_quote(&cstr),
            zlog.is_some(),
            zrg.is_some(),
            zfd.is_some(),
        )
    } else {
        let fmt_opt = |o: Option<PathBuf>| {
            o.map_or_else(|| "missing".into(), |p| sanitize_tty_str(&p.display().to_string(), true))
        };
        let cdisp = cache_dir.map_or_else(
            || "unavailable".into(),
            |p| sanitize_tty_str(&p.display().to_string(), true),
        );
        writeln!(out, "zpeek {} --doctor", env!("CARGO_PKG_VERSION"))?;
        writeln!(out, "  simd backend:    {simd}")?;
        writeln!(out, "  auto-update:     {}", sanitize_tty_str(&autoupdate, true))?;
        writeln!(out, "  cache root:      {cdisp}")?;
        writeln!(
            out,
            "  companions:      zlog={}  zrg={}  zfd={}",
            fmt_opt(zlog),
            fmt_opt(zrg),
            fmt_opt(zfd)
        )?;
        writeln!(out, "  agent skills:    {wired}/{installed} installed agents wired")
    }
}

pub fn run_verify(target: Option<&Path>, json: bool, out: &mut dyn Write) -> io::Result<bool> {
    if let Some(path) = target {
        let fast = inspect_target(path, false, false)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
        let full = inspect_target(path, true, false)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
        let (ft, ut) = (fast.tables.first(), full.tables.first());
        let rows_ok = match (ft, ut) {
            (Some(a), Some(b)) if a.row_count_exact && b.row_count_exact => {
                a.row_count == b.row_count
            }
            _ => true,
        };
        let verified = ft.map(|t| t.columns.len()) == ut.map(|t| t.columns.len()) && rows_ok;
        let fr = ft.and_then(|t| t.row_count).map_or_else(|| "null".into(), |n| n.to_string());
        let ur = ut.and_then(|t| t.row_count).map_or_else(|| "null".into(), |n| n.to_string());
        if json {
            writeln!(
                out,
                "{{\"verified\":{verified},\"format\":{},\"fast_rows\":{fr},\"full_rows\":{ur}}}",
                json_quote(&fast.format)
            )?;
        } else {
            writeln!(
                out,
                "zpeek --verify {}: {} (format={}, fast={fr} rows, full={ur} rows)",
                sanitize_tty_str(&path.display().to_string(), true),
                if verified { "OK" } else { "MISMATCH" },
                fast.format
            )?;
        }
        return Ok(verified);
    }

    let csv_b = b"\xef\xbb\xbfid,name,amount\n1,\"Ada, Lovelace\",42.5\n2,\"Grace \"\"Hopper\"\"\",N/A\n3,Alan,19.0\n";
    let cx = xray_csv_streaming(
        "selftest.csv".into(),
        "selftest".into(),
        csv_b.len() as u64,
        &mut io::Cursor::new(&csv_b[..]),
        Some(b','),
        true,
    )?;
    let has_bom = cx.hazards.iter().any(|h| h.code == "BOM_PREFIX");
    let has_sent = cx.hazards.iter().any(|h| h.code == "TYPE_DRIFT_SENTINEL");
    let jsonl_b = b"{\"id\":1,\"txt\":\"bad \\uD800 surrogate\"}\n{\"id\":2,\"txt\":\"ok\"}\n";
    let jx = xray_jsonl_reader(
        "selftest.jsonl".into(),
        jsonl_b.len() as u64,
        &mut io::Cursor::new(&jsonl_b[..]),
        true,
    )?;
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
            "{{\"verified\":{ok},\"csv_rows\":3,\"bom_detected\":{has_bom},\"sentinel_detected\":{has_sent},\"lone_surrogate_detected\":{has_sur}}}"
        )?;
    } else {
        writeln!(
            out,
            "zpeek --verify (built-in PCLMULQDQ CSV + JSONL hazard self-test): {}",
            if ok { "OK" } else { "FAILED" }
        )?;
    }
    Ok(ok)
}

pub fn run_bench(target: Option<&Path>, json: bool, out: &mut dyn Write) -> io::Result<()> {
    if let Some(path) = target {
        let t0 = Instant::now();
        let xray = inspect_target(path, false, false)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
        let (ms, rss_mib) = (t0.elapsed().as_secs_f64() * 1000.0, peak_rss_kib() as f64 / 1024.0);
        let (rows, cols) = (
            xray.tables.first().and_then(|t| t.row_count).unwrap_or(0),
            xray.tables.first().map_or(0, |t| t.columns.len()),
        );
        if json {
            writeln!(
                out,
                "{{\"target\":{},\"format\":{},\"file_bytes\":{},\"rows\":{rows},\"cols\":{cols},\"ms\":{ms:.3},\"peak_rss_mib\":{rss_mib:.2}}}",
                json_quote(&xray.source_label),
                json_quote(&xray.format),
                xray.file_bytes
            )
        } else {
            let mib = xray.file_bytes as f64 / (1024.0 * 1024.0);
            writeln!(
                out,
                "zpeek --bench {}: [{}, {mib:.1} MiB] X-rayed in {ms:.3} ms ({rows} rows, {cols} cols | Peak RSS {rss_mib:.2} MiB)",
                sanitize_tty_str(&xray.source_label, true),
                xray.format
            )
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
                "{{\"synthetic_csv_bytes\":{total_bytes},\"rows\":{rows},\"ms\":{ms:.2},\"mib_per_sec\":{mib_s:.1},\"peak_rss_mib\":{rss_mib:.2}}}"
            )
        } else {
            writeln!(
                out,
                "zpeek --bench (PCLMULQDQ CSV scanner, {mib:.1} MiB): {ms:.2} ms ({mib_s:.0} MiB/s | {rows} rows | Peak RSS {rss_mib:.2} MiB)"
            )
        }
    }
}

fn purge_matching_files(dir: &Path, allow_cache_entries: bool) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for ent in rd.flatten() {
        let fname = ent.file_name();
        let Some(s) = fname.to_str() else { continue };
        let base_match = s.starts_with("zpeek.key")
            || s.starts_with("telemetry.jsonl")
            || matches!(s, "autoupdate.stamp" | "autoupdate.lock");
        let cache_match = allow_cache_entries
            && ((s.starts_with("xp-") && s.ends_with(".zpidx"))
                || s.starts_with(".zpeek-tmp-")
                || (s.starts_with(['.']) && s.contains(".tmp.")));
        if base_match || cache_match {
            let _ = fs::remove_file(ent.path());
        }
    }
    let _ = fs::remove_dir(dir);
}

pub fn run_uninstall(purge_cache: bool, out: &mut dyn Write) -> io::Result<()> {
    let _ = unwire_all_agents(false, out)?;
    if purge_cache && let Some(root) = cache_root_dir() {
        purge_matching_files(&root, true);
        if let Some(parent) =
            root.parent().filter(|p| p.file_name().and_then(|s| s.to_str()) == Some("zpeek"))
        {
            purge_matching_files(parent, false);
        }
        writeln!(
            out,
            "zpeek --uninstall: purged zpeek cache entries in {}",
            sanitize_tty_str(&root.display().to_string(), true)
        )?;
    }
    if let Ok(exe) = env::current_exe() {
        let name = exe.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let disp = sanitize_tty_str(&exe.display().to_string(), true);
        if matches!(name, "zpeek" | "zpeek.exe") && remove_self_exe(&exe) {
            return writeln!(out, "zpeek --uninstall: removed binary {disp}");
        }
        writeln!(out, "zpeek --uninstall: binary location is {disp}")?;
    }
    Ok(())
}

fn remove_self_exe(exe: &Path) -> bool {
    #[cfg(windows)]
    if fs::remove_file(exe).is_err() {
        let old = exe.with_file_name(format!(
            ".{}.old.{}",
            exe.file_name().and_then(|s| s.to_str()).unwrap_or("zpeek.exe"),
            std::process::id()
        ));
        let _ = fs::remove_file(&old);
        if fs::rename(exe, &old).is_ok() {
            let _ = fs::remove_file(&old);
            return true;
        }
        return false;
    }
    fs::remove_file(exe).is_ok()
}
