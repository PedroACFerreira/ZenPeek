//! Strictly opt-in (`ZPEEK_TELEMETRY=1`, off by default, zero network calls) local
//! invocation telemetry & `--stats` rollup under `~/.cache/zpeek/v1/telemetry.jsonl`.

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use crate::sys::{
    JsonBuf, cache_root_dir, create_private_dir_all, is_symlink_or_reparse, open_private_ro,
    open_private_rw,
};

const MAX_TELEMETRY_BYTES: u64 = 2 * 1024 * 1024;

pub fn telemetry_enabled() -> bool {
    std::env::var_os("ZPEEK_TELEMETRY").is_some_and(|v| {
        matches!(
            v.to_string_lossy().trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

pub fn telemetry_path() -> Option<PathBuf> {
    Some(cache_root_dir()?.join("telemetry.jsonl"))
}

fn is_valid_ident(s: &str) -> bool {
    (1..=32).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

pub fn record_run(
    format: &str,
    file_bytes: u64,
    cols: usize,
    hazards: usize,
    elapsed_us: u64,
    cache: &str,
) {
    if !telemetry_enabled() || !is_valid_ident(format) || !is_valid_ident(cache) {
        return;
    }
    let Some(root) = cache_root_dir().filter(|r| create_private_dir_all(r).is_ok()) else { return };
    let Ok(lf) = open_private_rw(&root.join("telemetry.lock"), false) else { return };
    if !crate::sys::try_lock_bounded(&lf, true, std::time::Duration::from_millis(250)) {
        return;
    }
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
        if meta.len() >= MAX_TELEMETRY_BYTES {
            let bak = root.join("telemetry.jsonl.1");
            if let Ok(bm) = fs::symlink_metadata(&bak) {
                if is_symlink_or_reparse(&bm) || !bm.is_file() {
                    return;
                }
                let _ = fs::remove_file(&bak);
            }
            let _ = fs::rename(&path, bak);
        }
    }
    let ts = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let mut jb = JsonBuf::with_capacity(160);
    jb.kv_u64("{", "ts", ts)
        .kv_str(",", "format", format)
        .kv_u64(",", "bytes", file_bytes)
        .kv_u64(",", "cols", cols as u64)
        .kv_u64(",", "hazards", hazards as u64)
        .kv_u64(",", "us", elapsed_us)
        .kv_str(",", "cache", cache)
        .raw("}\n");
    if let Ok(mut f) = open_private_rw(&path, true) {
        let _ = f.write_all(jb.0.as_bytes());
    }
}

#[derive(Default)]
struct StatsRollup {
    runs: u64,
    total_bytes: u64,
    total_hazards: u64,
    total_us: u64,
    hits: u64,
    misses: u64,
    bypassed: u64,
    handoffs: u64,
    diffs: u64,
    latencies_us: Vec<u64>,
    formats: BTreeMap<String, u64>,
}

impl StatsRollup {
    fn ingest_file(&mut self, path: &Path) {
        let Some((f, _)) = open_private_ro(path) else { return };
        let mut raw = Vec::new();
        if f.take(MAX_TELEMETRY_BYTES + 4096).read_to_end(&mut raw).is_err() {
            return;
        }
        for raw_line in raw.split(|&b| b == b'\n') {
            let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line).trim_ascii();
            if !line.starts_with(b"{") || !line.ends_with(b"}") {
                continue;
            }
            let (Some(c_tag), Some(fb)) = (
                extract_ascii_str(line, b"\"cache\":\""),
                extract_ascii_str(line, b"\"format\":\""),
            ) else {
                continue;
            };
            self.runs += 1;
            self.total_hazards += extract_u64(line, b"\"hazards\":").unwrap_or(0);
            if let Some(us) = extract_u64(line, b"\"us\":") {
                self.total_us = self.total_us.saturating_add(us);
                if self.latencies_us.len() < 262_144 {
                    self.latencies_us.push(us);
                }
            }
            match c_tag {
                b"hit" => self.hits += 1,
                b"miss" | b"cold_saved" => self.misses += 1,
                b"bypassed" | b"dir_footer_rollup" => self.bypassed += 1,
                _ => {}
            }
            if matches!(c_tag, b"handoff" | b"refused")
                || matches!(fb, b"handoff_zlog" | b"refused")
            {
                self.handoffs += 1;
            } else {
                self.total_bytes += extract_u64(line, b"\"bytes\":").unwrap_or(0);
            }
            if fb == b"diff" {
                self.diffs += 1;
            }
            *self.formats.entry(String::from_utf8_lossy(fb).into_owned()).or_insert(0) += 1;
        }
    }

    fn pct_ms(&self, pct: usize) -> f64 {
        if self.latencies_us.is_empty() {
            0.0
        } else {
            let idx = (self.latencies_us.len() * pct)
                .div_ceil(100)
                .saturating_sub(1)
                .min(self.latencies_us.len() - 1);
            self.latencies_us[idx] as f64 / 1000.0
        }
    }
}

pub fn render_stats(json: bool, out: &mut dyn Write) -> io::Result<()> {
    let enabled = telemetry_enabled();
    let Some(path) = telemetry_path() else {
        return if json {
            writeln!(
                out,
                "{{\"schema_version\":1,\"tool\":\"zpeek\",\"telemetry_enabled\":{enabled},\"error\":\"cache_unavailable\",\"runs\":0}}"
            )
        } else {
            writeln!(out, "zpeek stats: cache directory unavailable")
        };
    };

    let has_files =
        path.exists() || path.parent().is_some_and(|p| p.join("telemetry.jsonl.1").exists());
    let lock_f = if has_files {
        path.parent()
            .and_then(|p| crate::sys::open_private_ro(&p.join("telemetry.lock")))
            .map(|(f, _)| f)
    } else {
        None
    };
    if let Some(ref lf) = lock_f {
        let _ = crate::sys::try_lock_bounded(lf, false, std::time::Duration::from_millis(250));
    }
    let mut st = StatsRollup::default();
    if let Some(parent) = path.parent() {
        st.ingest_file(&parent.join("telemetry.jsonl.1"));
    }
    st.ingest_file(&path);
    drop(lock_f);
    st.latencies_us.sort_unstable();
    let (total_ms, p50_ms, p95_ms) = (st.total_us as f64 / 1000.0, st.pct_ms(50), st.pct_ms(95));

    if json {
        let mut jb = JsonBuf::root(384);
        jb.kv_bool(",", "telemetry_enabled", enabled)
            .kv_u64(",", "runs", st.runs)
            .kv_u64(",", "dataset_bytes_inspected", st.total_bytes)
            .kv_u64(",", "hazards_caught", st.total_hazards)
            .kv_u64(",", "cache_hits", st.hits)
            .kv_u64(",", "cache_misses", st.misses)
            .kv_u64(",", "cache_bypassed", st.bypassed)
            .kv_u64(",", "handoffs", st.handoffs)
            .kv_u64(",", "diffs", st.diffs);
        let _ = write!(
            jb.0,
            ",\"total_ms\":{total_ms:.3},\"p50_ms\":{p50_ms:.3},\"p95_ms\":{p95_ms:.3},\"formats\":{{"
        );
        for (i, (k, v)) in st.formats.iter().enumerate() {
            jb.kv_u64(if i == 0 { "" } else { "," }, k, *v);
        }
        jb.raw("}}\n");
        out.write_all(jb.0.as_bytes())
    } else {
        let state = if enabled {
            "ENABLED via ZPEEK_TELEMETRY=1"
        } else {
            "OFF by default (set ZPEEK_TELEMETRY=1 to record)"
        };
        let fmts = if st.formats.is_empty() {
            "none".to_string()
        } else {
            st.formats.iter().map(|(k, v)| format!("{k}:{v}")).collect::<Vec<_>>().join(", ")
        };
        writeln!(
            out,
            "zpeek --stats (local opt-in telemetry: {state})\n  recorded runs:      {} (hits: {}, misses: {}, bypassed: {}, diffs: {}, handoffs: {})\n  datasets x-rayed:   {:.2} MiB\n  hazards caught:     {}\n  latency:            total {total_ms:.2} ms | p50 {p50_ms:.2} ms | p95 {p95_ms:.2} ms\n  formats:            {fmts}",
            st.runs,
            st.hits,
            st.misses,
            st.bypassed,
            st.diffs,
            st.handoffs,
            st.total_bytes as f64 / (1024.0 * 1024.0),
            st.total_hazards,
        )
    }
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn extract_u64(line: &[u8], key: &[u8]) -> Option<u64> {
    let tail = &line[find_subslice(line, key)? + key.len()..];
    let digits = tail.iter().take_while(|b| b.is_ascii_digit()).count();
    core::str::from_utf8(&tail[..digits]).ok()?.parse().ok()
}

fn extract_ascii_str<'a>(line: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let tail = &line[find_subslice(line, key)? + key.len()..];
    let end = tail.iter().position(|&b| b == b'"' || b == b'\\')?;
    let s = &tail[..end];
    ((1..=32).contains(&s.len()) && s.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_'))
        .then_some(s)
}
