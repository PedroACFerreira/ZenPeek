//! Unified dataset X-ray dispatcher + operational tools (`--doctor`, `--verify`, `--bench`,
//! `--update`, `--uninstall`).

use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Instant,
};

use crate::{
    agents::{discover_agents, unwire_all_agents},
    arrow_ipc::{xray_arrow_ipc_file, xray_arrow_ipc_stream, xray_duckdb_file},
    cache::{load_cached_xray, save_cached_xray},
    hazards::{FormatClassification, classify_file_format, sniff_csv_delimiter},
    jsonl::{xray_jsonl_file, xray_jsonl_reader},
    parquet::{xray_parquet_directory, xray_parquet_file},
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
        let mut head = [0u8; 4096];
        let mut n_head = 0usize;
        while n_head < head.len() {
            match lock.read(&mut head[n_head..]) {
                Ok(0) => break,
                Ok(n) => n_head += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(InspectError::Io(e)),
            }
        }
        let cls = classify_file_format(Path::new("stdin"), &head[..n_head], &[]);
        match cls {
            FormatClassification::HandoffZlog { reason } => {
                return Err(InspectError::HandoffZlog { reason });
            }
            FormatClassification::RefuseUnsupported { kind, reason } => {
                return Err(InspectError::RefuseUnsupported { kind, reason });
            }
            FormatClassification::Jsonl => {
                let mut chained = io::Cursor::new(head[..n_head].to_vec()).chain(lock);
                return Ok(xray_jsonl_reader("stdin".into(), 0, &mut chained, true)?);
            }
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
                let chained = io::Cursor::new(head[..n_head].to_vec()).chain(lock);
                let gz = flate2::read::MultiGzDecoder::new(chained);
                return Ok(xray_compressed_stream("stdin.gz", "stdin", 0, gz, full_scan)?);
            }
            FormatClassification::ZstdWrapped => {
                let chained = io::Cursor::new(head[..n_head].to_vec()).chain(lock);
                let zst = crate::tabular::MultiZstdReader::new(chained);
                return Ok(xray_compressed_stream("stdin.zst", "stdin", 0, zst, full_scan)?);
            }
            _ => {
                let delim = sniff_csv_delimiter(&head[..n_head]).unwrap_or(b',');
                let mut chained = io::Cursor::new(head[..n_head].to_vec()).chain(lock);
                return Ok(xray_csv_streaming(
                    "stdin".into(),
                    "stdin".into(),
                    0,
                    &mut chained,
                    Some(delim),
                    true,
                )?);
            }
        }
    }

    if path.is_dir() {
        return Ok(xray_parquet_directory(path)?);
    }

    let (file, stamp) = open_regular_ro(path)?;
    let mut head = [0u8; 4096];
    let n_head = pread_full(&file, &mut head, 0)?;
    let mut tail = [0u8; 32];
    let n_tail = if stamp.size > 0 {
        pread_full(&file, &mut tail, stamp.size.saturating_sub(32))?
    } else {
        0
    };

    let cls = classify_file_format(path, &head[..n_head], &tail[..n_tail]);
    match cls {
        FormatClassification::HandoffZlog { reason } => {
            return Err(InspectError::HandoffZlog { reason });
        }
        FormatClassification::RefuseUnsupported { kind, reason } => {
            return Err(InspectError::RefuseUnsupported { kind, reason });
        }
        _ => {}
    }

    let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if use_cache
        && cls != FormatClassification::Sqlite // SQLite may have external `-wal` mutations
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
        FormatClassification::HandoffZlog { reason } => {
            return Err(InspectError::HandoffZlog { reason });
        }
        FormatClassification::RefuseUnsupported { kind, reason } => {
            return Err(InspectError::RefuseUnsupported { kind, reason });
        }
    };

    // Verify `file` stamp did not change concurrently during `inspect` before persisting cache!
    if use_cache
        && cls != FormatClassification::Sqlite
        && file.metadata().is_ok_and(|m| FileStamp::from_file_and_meta(&file, &m) == stamp)
        && save_cached_xray(&canon, &file, &stamp, full_scan, &xray).is_some()
    {
        xray.cache_status = "cold_saved".to_string();
    }
    Ok(xray)
}

pub fn find_companion_bin(name: &str) -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sib = dir.join(if cfg!(windows) { format!("{name}.exe") } else { name.to_string() });
        if sib.is_file() {
            return Some(sib);
        }
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(if cfg!(windows) { format!("{name}.exe") } else { name.to_string() });
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

pub fn run_doctor(json: bool, out: &mut dyn Write) -> io::Result<()> {
    let simd = simd_tier_name();
    let zlog = find_companion_bin("zlog");
    let zrg = find_companion_bin("zrg");
    let zfd = find_companion_bin("zfd").or_else(|| find_companion_bin("zf"));
    let cache_dir = cache_root_dir();
    let agents = discover_agents();
    let wired = agents.iter().filter(|a| a.skill_wired).count();
    let installed = agents.iter().filter(|a| a.root_present).count();

    if json {
        writeln!(
            out,
            "{{\"tool\":\"zpeek\",\"version\":{},\"simd\":{},\"cache_dir\":{},\"companions\":{{\"zlog\":{},\"zrg\":{},\"zfd\":{}}},\"agents_installed\":{installed},\"agents_wired\":{wired}}}",
            json_quote(env!("CARGO_PKG_VERSION")),
            json_quote(simd),
            json_quote(&cache_dir.as_ref().map_or_else(String::new, |p| p.display().to_string())),
            zlog.is_some(),
            zrg.is_some(),
            zfd.is_some(),
        )
    } else {
        writeln!(out, "zpeek {} --doctor", env!("CARGO_PKG_VERSION"))?;
        writeln!(out, "  simd backend:    {simd}")?;
        writeln!(
            out,
            "  cache root:      {}",
            cache_dir.map_or_else(
                || "unavailable".into(),
                |p| sanitize_tty_str(&p.display().to_string(), true)
            )
        )?;
        writeln!(
            out,
            "  companions:      zlog={}  zrg={}  zfd={}",
            zlog.map_or_else(
                || "missing".into(),
                |p| sanitize_tty_str(&p.display().to_string(), true)
            ),
            zrg.map_or_else(
                || "missing".into(),
                |p| sanitize_tty_str(&p.display().to_string(), true)
            ),
            zfd.map_or_else(
                || "missing".into(),
                |p| sanitize_tty_str(&p.display().to_string(), true)
            ),
        )?;
        writeln!(out, "  agent skills:    {wired}/{installed} installed agents wired")?;
        Ok(())
    }
}

pub fn run_verify(target: Option<&Path>, json: bool, out: &mut dyn Write) -> io::Result<bool> {
    if let Some(path) = target {
        let fast = inspect_target(path, false, false)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
        let full = inspect_target(path, true, false)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))?;
        let fast_t = fast.tables.first();
        let full_t = full.tables.first();
        let cols_match = fast_t.map(|t| t.columns.len()) == full_t.map(|t| t.columns.len());
        let rows_ok = match (fast_t, full_t) {
            (Some(ft), Some(ut)) if ft.row_count_exact && ut.row_count_exact => {
                ft.row_count == ut.row_count
            }
            _ => true,
        };
        let verified = cols_match && rows_ok;
        let fr_json =
            fast_t.and_then(|t| t.row_count).map_or_else(|| "null".to_string(), |n| n.to_string());
        let ur_json =
            full_t.and_then(|t| t.row_count).map_or_else(|| "null".to_string(), |n| n.to_string());
        if json {
            writeln!(
                out,
                "{{\"verified\":{verified},\"format\":{},\"fast_rows\":{fr_json},\"full_rows\":{ur_json}}}",
                json_quote(&fast.format),
            )?;
        } else {
            writeln!(
                out,
                "zpeek --verify {}: {} (format={}, fast={} rows, full={} rows)",
                sanitize_tty_str(&path.display().to_string(), true),
                if verified { "OK" } else { "MISMATCH" },
                fast.format,
                fr_json,
                ur_json,
            )?;
        }
        return Ok(verified);
    }

    // In-memory self-test: CSV with quoted commas, BOM, and `N/A` sentinel + JSONL with lone surrogate!
    let csv_bytes = b"\xef\xbb\xbfid,name,amount\n1,\"Ada, Lovelace\",42.5\n2,\"Grace \"\"Hopper\"\"\",N/A\n3,Alan,19.0\n";
    let mut cur = io::Cursor::new(&csv_bytes[..]);
    let cx = xray_csv_streaming(
        "selftest.csv".into(),
        "selftest".into(),
        csv_bytes.len() as u64,
        &mut cur,
        Some(b','),
        true,
    )?;
    let has_bom = cx.hazards.iter().any(|h| h.code == "BOM_PREFIX");
    let has_sent = cx.hazards.iter().any(|h| h.code == "TYPE_DRIFT_SENTINEL");

    let jsonl_bytes = b"{\"id\":1,\"txt\":\"bad \\uD800 surrogate\"}\n{\"id\":2,\"txt\":\"ok\"}\n";
    let mut jcur = io::Cursor::new(&jsonl_bytes[..]);
    let jx = xray_jsonl_reader("selftest.jsonl".into(), jsonl_bytes.len() as u64, &mut jcur, true)?;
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
        let elapsed = t0.elapsed();
        let rss_mib = peak_rss_kib() as f64 / 1024.0;
        let rows = xray.tables.first().and_then(|t| t.row_count).unwrap_or(0);
        let cols = xray.tables.first().map_or(0, |t| t.columns.len());
        if json {
            writeln!(
                out,
                "{{\"target\":{},\"format\":{},\"file_bytes\":{},\"rows\":{rows},\"cols\":{cols},\"ms\":{:.3},\"peak_rss_mib\":{:.2}}}",
                json_quote(&xray.source_label),
                json_quote(&xray.format),
                xray.file_bytes,
                elapsed.as_secs_f64() * 1000.0,
                rss_mib,
            )
        } else {
            writeln!(
                out,
                "zpeek --bench {}: [{}, {:.1} MiB] X-rayed in {:.3} ms ({rows} rows, {cols} cols | Peak RSS {:.2} MiB)",
                sanitize_tty_str(&xray.source_label, true),
                xray.format,
                xray.file_bytes as f64 / (1024.0 * 1024.0),
                elapsed.as_secs_f64() * 1000.0,
                rss_mib,
            )
        }
    } else {
        // Synthetic 16 MiB PCLMULQDQ CSV scan throughput probe using a 256 KiB working buffer (< 4 MiB RSS)
        let mut block = Vec::with_capacity(256 * 1024);
        block.extend_from_slice(b"user_id,org,country,latency_ms,status\n");
        while block.len() + 40 <= 256 * 1024 {
            block.extend_from_slice(b"104928,\"Acme, Inc.\",US,14.25,true\n");
        }
        let iters = 64usize;
        let total_bytes = block.len() * iters;
        let t0 = Instant::now();
        let mut rows = 0u64;
        for _ in 0..iters {
            let _ = crate::simd::scan_csv_records(&block, b',', |_, _| {
                rows += 1;
            });
        }
        let elapsed = t0.elapsed();
        let mib = total_bytes as f64 / (1024.0 * 1024.0);
        let mib_s = mib / elapsed.as_secs_f64().max(1e-9);
        let rss_mib = peak_rss_kib() as f64 / 1024.0;
        if json {
            writeln!(
                out,
                "{{\"synthetic_csv_bytes\":{total_bytes},\"rows\":{rows},\"ms\":{:.2},\"mib_per_sec\":{:.1},\"peak_rss_mib\":{:.2}}}",
                elapsed.as_secs_f64() * 1000.0,
                mib_s,
                rss_mib,
            )
        } else {
            writeln!(
                out,
                "zpeek --bench (PCLMULQDQ CSV scanner, {:.1} MiB): {:.2} ms ({:.0} MiB/s | {rows} rows | Peak RSS {:.2} MiB)",
                mib,
                elapsed.as_secs_f64() * 1000.0,
                mib_s,
                rss_mib,
            )
        }
    }
}

pub fn run_self_update(out: &mut dyn Write) -> io::Result<()> {
    if std::env::var_os("ZPEEK_OFFLINE").is_some_and(|v| v == "1") {
        writeln!(out, "zpeek --update: skipped (ZPEEK_OFFLINE=1)")?;
        return Ok(());
    }
    let api_url = format!("https://api.github.com/repos/{REPO_SLUG}/releases/latest");
    let probe = Command::new("curl")
        .args(["--proto", "=https", "--tlsv1.2", "-fsSL", "--max-time", "10", &api_url])
        .stdin(Stdio::null())
        .output();
    match probe {
        Ok(o) if o.status.success() => {
            let body = String::from_utf8_lossy(&o.stdout);
            let cur = format!("v{}", env!("CARGO_PKG_VERSION"));
            if body.contains(&format!("\"tag_name\":\"{cur}\""))
                || body.contains(&format!("\"tag_name\": \"{cur}\""))
            {
                writeln!(out, "zpeek --update: already up to date ({cur}).")?;
            } else {
                writeln!(
                    out,
                    "zpeek --update: new release available at https://github.com/{REPO_SLUG}/releases — re-run install.sh to verify SHA256SUMS and upgrade."
                )?;
            }
            Ok(())
        }
        _ => writeln!(
            out,
            "zpeek --update: release endpoint https://github.com/{REPO_SLUG}/releases is not reachable yet (current build: v{}).",
            env!("CARGO_PKG_VERSION")
        ),
    }
}

pub fn run_uninstall(purge_cache: bool, out: &mut dyn Write) -> io::Result<()> {
    let _ = unwire_all_agents(false, out)?;
    if purge_cache && let Some(root) = cache_root_dir() {
        // Leaf-only cleanup: NEVER call `remove_dir_all`! Delete only zpeek's own leaf artifacts.
        if let Ok(rd) = fs::read_dir(&root) {
            for ent in rd.flatten() {
                let name = ent.file_name();
                let Some(s) = name.to_str() else { continue };
                if (s.starts_with("xp-") && s.ends_with(".zpidx"))
                    || s.starts_with("zpeek.key")
                    || s.starts_with("telemetry.jsonl")
                    || s.starts_with(".zpeek-tmp-")
                    || ((s.starts_with(".xp-")
                        || s.starts_with(".zpeek.key.")
                        || s.starts_with(".telemetry."))
                        && s.contains(".tmp."))
                {
                    let _ = fs::remove_file(ent.path());
                }
            }
        }
        let _ = fs::remove_dir(&root);
        if let Some(parent) = root.parent()
            && parent.file_name().and_then(|s| s.to_str()) == Some("zpeek")
        {
            if let Ok(rd) = fs::read_dir(parent) {
                for ent in rd.flatten() {
                    let name = ent.file_name();
                    let Some(s) = name.to_str() else { continue };
                    if s.starts_with("telemetry.jsonl") || s.starts_with("zpeek.key") {
                        let _ = fs::remove_file(ent.path());
                    }
                }
            }
            let _ = fs::remove_dir(parent);
        }
        writeln!(
            out,
            "zpeek --uninstall: purged zpeek cache entries in {}",
            sanitize_tty_str(&root.display().to_string(), true)
        )?;
    }
    if let Ok(exe) = std::env::current_exe() {
        let name = exe.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let disp = sanitize_tty_str(&exe.display().to_string(), true);
        if matches!(name, "zpeek" | "zpeek.exe") && fs::remove_file(&exe).is_ok() {
            writeln!(out, "zpeek --uninstall: removed binary {disp}")?;
            return Ok(());
        }
        writeln!(out, "zpeek --uninstall: binary location is {disp}")?;
    }
    Ok(())
}
