//! Strictly opt-in (`ZPEEK_TELEMETRY=1`, off by default, zero network calls) local
//! invocation telemetry & `--stats` rollup under `~/.cache/zpeek/v1/telemetry.jsonl`.

use std::{
    fs,
    io::{self, Read, Write},
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use crate::sys::{
    cache_root_dir, create_private_dir_all, is_symlink_or_reparse, open_private_ro, open_private_rw,
};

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
    let Some(root) = cache_root_dir().filter(|r| create_private_dir_all(r).is_ok()) else { return };
    let path = root.join("telemetry.jsonl");
    if let Ok(meta) = fs::symlink_metadata(&path) {
        if is_symlink_or_reparse(&meta) {
            return;
        }
        #[cfg(unix)]
        if std::os::unix::fs::MetadataExt::nlink(&meta) != 1
            || std::os::unix::fs::MetadataExt::uid(&meta) != crate::sys::euid()
        {
            return;
        }
        if meta.len() > MAX_TELEMETRY_BYTES {
            let bak = root.join("telemetry.jsonl.1");
            if fs::symlink_metadata(&bak).is_ok_and(|bm| is_symlink_or_reparse(&bm)) {
                return;
            }
            let _ = fs::rename(&path, bak);
        }
    }
    let ts = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let line = format!(
        "{{\"ts\":{ts},\"format\":\"{format}\",\"bytes\":{file_bytes},\"cols\":{cols},\"hazards\":{hazards},\"us\":{elapsed_us},\"cache\":\"{cache}\"}}\n"
    );
    if let Ok(mut f) = open_private_rw(&path, true) {
        let _ = f.write_all(line.as_bytes());
    }
}

pub fn render_stats(json: bool, out: &mut dyn Write) -> io::Result<()> {
    let enabled = telemetry_enabled();
    let Some(path) = telemetry_path() else {
        return if json {
            writeln!(
                out,
                "{{\"telemetry_enabled\":{enabled},\"error\":\"cache_unavailable\",\"runs\":0}}"
            )
        } else {
            writeln!(out, "zpeek stats: cache directory unavailable")
        };
    };
    let (mut runs, mut total_bytes, mut total_hazards, mut hits) = (0u64, 0u64, 0u64, 0u64);
    if let Some((f, _)) = open_private_ro(&path) {
        let mut raw = String::new();
        let _ = f.take(MAX_TELEMETRY_BYTES + 4096).read_to_string(&mut raw);
        for line in raw.lines() {
            runs += 1;
            total_bytes += extract_u64(line, "\"bytes\":").unwrap_or(0);
            total_hazards += extract_u64(line, "\"hazards\":").unwrap_or(0);
            hits += u64::from(line.contains("\"cache\":\"hit\""));
        }
    }
    if json {
        writeln!(
            out,
            "{{\"telemetry_enabled\":{enabled},\"runs\":{runs},\"dataset_bytes_inspected\":{total_bytes},\"hazards_caught\":{total_hazards},\"cache_hits\":{hits}}}"
        )
    } else {
        let st = if enabled {
            "ENABLED via ZPEEK_TELEMETRY=1"
        } else {
            "OFF by default (set ZPEEK_TELEMETRY=1 to record)"
        };
        writeln!(
            out,
            "zpeek --stats (local opt-in telemetry: {st})\n  recorded runs:      {runs} (cache hits: {hits})\n  datasets x-rayed:   {:.2} MiB\n  hazards caught:     {total_hazards}",
            total_bytes as f64 / (1024.0 * 1024.0),
        )
    }
}

fn extract_u64(line: &str, key: &str) -> Option<u64> {
    let tail = &line.as_bytes()[line.find(key)? + key.len()..];
    let len = tail.iter().take_while(|b| b.is_ascii_digit()).count();
    core::str::from_utf8(&tail[..len]).ok()?.parse().ok()
}
