//! Strictly opt-in (`ZPEEK_TELEMETRY=1`, off by default, zero network calls) local
//! invocation telemetry & `--stats` rollup under `~/.cache/zpeek/v1/telemetry.jsonl`.

use std::{
    fs,
    io::{self, Read, Write},
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use crate::sys::{cache_root_dir, create_private_dir_all, open_private_ro};

const MAX_TELEMETRY_BYTES: u64 = 2 * 1024 * 1024;

pub fn telemetry_enabled() -> bool {
    std::env::var_os("ZPEEK_TELEMETRY").is_some_and(|v| v == "1" || v == "true")
}

pub fn telemetry_path() -> Option<PathBuf> {
    Some(cache_root_dir()?.join("telemetry.jsonl"))
}

pub fn record_run(
    format: &str,
    file_bytes: u64,
    cols: usize,
    hazards: usize,
    elapsed_us: u64,
    cache: &str,
) {
    if !telemetry_enabled() {
        return;
    }
    let Some(root) = cache_root_dir() else { return };
    if create_private_dir_all(&root).is_err() {
        return;
    }
    let path = root.join("telemetry.jsonl");
    #[cfg(unix)]
    if let Ok(meta) = fs::symlink_metadata(&path) {
        use std::os::unix::fs::MetadataExt;
        if meta.file_type().is_symlink() || meta.nlink() != 1 || meta.uid() != crate::sys::euid() {
            return;
        }
        if meta.len() > MAX_TELEMETRY_BYTES {
            let bak = root.join("telemetry.jsonl.1");
            if fs::symlink_metadata(&bak).is_ok_and(|bm| bm.file_type().is_symlink()) {
                return;
            }
            let _ = fs::rename(&path, bak);
        }
    }
    #[cfg(not(unix))]
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if meta.file_type().is_symlink() {
            return;
        }
        if meta.len() > MAX_TELEMETRY_BYTES {
            let _ = fs::rename(&path, root.join("telemetry.jsonl.1"));
        }
    }
    let ts = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let line = format!(
        "{{\"ts\":{ts},\"format\":\"{format}\",\"bytes\":{file_bytes},\"cols\":{cols},\"hazards\":{hazards},\"us\":{elapsed_us},\"cache\":\"{cache}\"}}\n"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        if let Ok(mut f) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
            && let Ok(m) = f.metadata()
            && m.is_file()
            && m.nlink() == 1
            && m.uid() == crate::sys::euid()
        {
            if (m.permissions().mode() & 0o077) != 0 {
                let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
            }
            let _ = f.write_all(line.as_bytes());
        }
    }
    #[cfg(not(unix))]
    {
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&path) {
            let _ = f.write_all(line.as_bytes());
        }
    }
}

pub fn render_stats(json: bool, out: &mut dyn Write) -> io::Result<()> {
    let enabled = telemetry_enabled();
    let Some(path) = telemetry_path() else {
        if json {
            writeln!(
                out,
                "{{\"telemetry_enabled\":{enabled},\"error\":\"cache_unavailable\",\"runs\":0}}"
            )?;
        } else {
            writeln!(out, "zpeek stats: cache directory unavailable")?;
        }
        return Ok(());
    };
    let mut runs = 0u64;
    let mut total_bytes = 0u64;
    let mut total_hazards = 0u64;
    let mut cache_hits = 0u64;

    if let Some((f, _)) = open_private_ro(&path) {
        let mut raw = String::new();
        let _ = f.take(MAX_TELEMETRY_BYTES + 4096).read_to_string(&mut raw);
        for line in raw.lines() {
            runs += 1;
            total_bytes += extract_u64(line, "\"bytes\":").unwrap_or(0);
            total_hazards += extract_u64(line, "\"hazards\":").unwrap_or(0);
            if line.contains("\"cache\":\"hit\"") {
                cache_hits += 1;
            }
        }
    }

    if json {
        writeln!(
            out,
            "{{\"telemetry_enabled\":{enabled},\"runs\":{runs},\"dataset_bytes_inspected\":{total_bytes},\"hazards_caught\":{total_hazards},\"cache_hits\":{cache_hits}}}"
        )
    } else {
        writeln!(
            out,
            "zpeek --stats (local opt-in telemetry: {})",
            if enabled {
                "ENABLED via ZPEEK_TELEMETRY=1"
            } else {
                "OFF by default (set ZPEEK_TELEMETRY=1 to record)"
            }
        )?;
        writeln!(
            out,
            "  recorded runs:      {runs} (cache hits: {cache_hits})\n  datasets x-rayed:   {:.2} MiB\n  hazards caught:     {total_hazards}",
            total_bytes as f64 / (1024.0 * 1024.0),
        )
    }
}

fn extract_u64(line: &str, key: &str) -> Option<u64> {
    let idx = line.find(key)? + key.len();
    let tail = &line.as_bytes()[idx..];
    let len = tail.iter().take_while(|b| b.is_ascii_digit()).count();
    core::str::from_utf8(&tail[..len]).ok()?.parse().ok()
}
