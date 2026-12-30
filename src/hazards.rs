//! Strict dataset format boundary guard + first-class data-pipeline hazard detector.
//!
//! Boundary contract:
//! - Inspects ONLY structured data files (Parquet, SQLite, DuckDB, Arrow IPC/Feather, CSV/TSV/PSV, JSONL/NDJSON).
//! - Explicitly REFUSES PDFs, Office docs (`.docx`/`.xlsx`/`.pptx`), images, archives, and ELF/PE binaries.
//! - Hands off unstructured plain-text `.log` files to `zlog`.

use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataHazard {
    pub code: &'static str,
    pub severity: &'static str, // "error" | "warn"
    pub location: String,
    pub message: String,
}

impl DataHazard {
    pub fn err(code: &'static str, loc: impl Into<String>, msg: impl Into<String>) -> Self {
        Self { code, severity: "error", location: loc.into(), message: msg.into() }
    }
    pub fn warn(code: &'static str, loc: impl Into<String>, msg: impl Into<String>) -> Self {
        Self { code, severity: "warn", location: loc.into(), message: msg.into() }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FormatClassification {
    Parquet,
    Sqlite,
    DuckDb,
    ArrowIpcFile,
    ArrowIpcStream,
    Csv { delim: u8 },
    Jsonl,
    GzipWrapped,
    ZstdWrapped,
    HandoffZlog { reason: &'static str },
    RefuseUnsupported { kind: &'static str, reason: &'static str },
}

pub fn classify_file_format(path: &Path, head: &[u8], tail: &[u8]) -> FormatClassification {
    let ext =
        path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).unwrap_or_default();
    let refuse = |kind, reason| FormatClassification::RefuseUnsupported { kind, reason };

    if head.starts_with(b"%PDF-") || ext == "pdf" {
        return refuse(
            "pdf",
            "PDF documents are outside `zpeek`'s strict tabular/columnar/DB boundary (`zpeek` never extracts document prose)",
        );
    }
    if "doc docx xls xlsx ppt pptx odt ods odp rtf epub".split_ascii_whitespace().any(|e| ext == e)
    {
        return refuse(
            "office_document",
            "Office / rich-text documents are outside `zpeek`'s strict tabular/columnar/DB boundary",
        );
    }
    if head.starts_with(b"PK\x03\x04") {
        let ooxml = [b"[Content_Types].xml".as_slice(), b"word/", b"xl/"]
            .into_iter()
            .any(|p| memchr::memmem::find(head, p).is_some());
        return if ooxml {
            refuse(
                "office_document",
                "OOXML Office document (.docx/.xlsx/.pptx) refused — `zpeek` inspects Parquet, SQLite, Arrow, CSV/TSV, and JSONL only",
            )
        } else {
            refuse(
                "zip_archive",
                "ZIP archive refused — pass `.parquet`, `.sqlite`, `.arrow`, `.csv`, `.tsv`, or `.jsonl` (`.gz`/`.zst` supported)",
            )
        };
    }
    if head.starts_with(b"\x89PNG\r\n\x1a\n")
        || head.starts_with(b"\xff\xd8\xff")
        || head.starts_with(b"GIF87a")
        || head.starts_with(b"GIF89a")
        || (head.len() >= 12 && &head[0..4] == b"RIFF" && &head[8..12] == b"WEBP")
        || "png jpg jpeg gif webp mp4 mp3 wav".split_ascii_whitespace().any(|e| ext == e)
    {
        return refuse(
            "media_binary",
            "image/media binary refused — `zpeek` inspects tabular, columnar, JSONL, and SQLite/DuckDB datasets only",
        );
    }
    if head.starts_with(b"\x7fELF")
        || head.starts_with(b"MZ\x90\x00")
        || head.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
    {
        return refuse(
            "executable_binary",
            "compiled executable binary refused — pass structured data files to `zpeek`",
        );
    }

    // 2. Columnar / Embedded DB binary magics
    if head.starts_with(b"PAR1")
        || tail.ends_with(b"PAR1")
        || matches!(ext.as_str(), "parquet" | "pq")
    {
        return FormatClassification::Parquet;
    }
    if head.starts_with(b"SQLite format 3\0") || matches!(ext.as_str(), "sqlite" | "sqlite3") {
        return FormatClassification::Sqlite;
    }
    if ext == "duckdb"
        || (!matches!(
            ext.as_str(),
            "csv" | "tsv" | "psv" | "tab" | "jsonl" | "ndjson" | "json" | "log"
        ) && head.get(8..12) == Some(b"DUCK"))
    {
        return FormatClassification::DuckDb;
    }
    if head.starts_with(b"ARROW1\0\0")
        || tail.ends_with(b"ARROW1")
        || matches!(ext.as_str(), "arrow" | "feather")
    {
        return FormatClassification::ArrowIpcFile;
    }
    if (head.len() >= 8 && head[0..4] == [0xff, 0xff, 0xff, 0xff]) || ext == "arrows" {
        return FormatClassification::ArrowIpcStream;
    }

    // 3. Compressed `.gz` / `.zst` wrappers (CSV.gz, TSV.gz, JSONL.gz, JSONL.zst)
    if head.starts_with(&[0x1f, 0x8b]) {
        if stem_looks_like_log(path) {
            return FormatClassification::HandoffZlog {
                reason: "compressed log file (`.log.gz`) detected — use `zlog` for flight-recorder log clustering & root-cause ranking",
            };
        }
        return FormatClassification::GzipWrapped;
    }
    if head.len() >= 4
        && (head[0..4] == [0x28, 0xb5, 0x2f, 0xfd]
            || (u32::from_le_bytes([head[0], head[1], head[2], head[3]]) & 0xFFFF_FFF0)
                == 0x184D_2A50)
    {
        if stem_looks_like_log(path) {
            return FormatClassification::HandoffZlog {
                reason: "compressed log file (`.log.zst`) detected — use `zlog` for flight-recorder log clustering & root-cause ranking",
            };
        }
        return FormatClassification::ZstdWrapped;
    }

    // 4. Handoff unstructured plain-text logs (`.log`, `.out`, `.err`, or timestamped log lines) to `zlog`
    if matches!(ext.as_str(), "log" | "out" | "err") || looks_like_unstructured_log(head) {
        return FormatClassification::HandoffZlog {
            reason: "unstructured log stream detected — use `zlog` for Drain template clustering, traceback stitching & first-failure ranking",
        };
    }

    // 5. Explicit CSV / TSV / PSV / JSONL extensions or content sniffing
    match ext.as_str() {
        "jsonl" | "ndjson" | "json" => return FormatClassification::Jsonl,
        "tsv" | "tab" => return FormatClassification::Csv { delim: b'\t' },
        "psv" => return FormatClassification::Csv { delim: b'|' },
        "csv" => {
            return FormatClassification::Csv { delim: sniff_csv_delimiter(head).unwrap_or(b',') };
        }
        _ => {}
    }

    let trimmed = trim_bom_and_ws(head);
    if trimmed.starts_with(b"{") || trimmed.starts_with(b"[") {
        return FormatClassification::Jsonl;
    }
    if let Some(delim) = sniff_csv_delimiter(head) {
        return FormatClassification::Csv { delim };
    }

    FormatClassification::RefuseUnsupported {
        kind: "unknown_non_tabular",
        reason: "unrecognized non-tabular file — `zpeek` inspects Parquet, SQLite, DuckDB, Arrow IPC, CSV/TSV, and JSONL datasets",
    }
}

fn stem_looks_like_log(path: &Path) -> bool {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
    [".log.gz", ".log.zst", ".out.gz", ".err.gz"].into_iter().any(|s| name.ends_with(s))
}

fn trim_bom_and_ws(b: &[u8]) -> &[u8] {
    b.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(b).trim_ascii_start()
}

fn looks_like_unstructured_log(head: &[u8]) -> bool {
    let mut log_lines = 0usize;
    let mut checked = 0usize;
    for raw in head.split(|&b| b == b'\n').take(8) {
        let line = trim_bom_and_ws(raw);
        if line.is_empty() || line.starts_with(b"{") {
            continue;
        }
        checked += 1;
        let cand = line.strip_prefix(b"[").unwrap_or(line);
        let has_iso_ts = cand.len() >= 19
            && cand[4] == b'-'
            && cand[7] == b'-'
            && matches!(cand[10], b'T' | b' ')
            && cand[13] == b':'
            && cand[16] == b':';
        let has_lvl =
            [b" INFO ".as_slice(), b" WARN ", b" ERROR ", b"[INFO]", b"[WARN]", b"[ERROR]"]
                .into_iter()
                .any(|p| memchr::memmem::find(line, p).is_some());
        if has_iso_ts && has_lvl {
            log_lines += 1;
        }
    }
    checked >= 2 && log_lines * 2 >= checked
}

/// Sniffs `,`, `\t`, `|`, or `;` when the first 2..12 lines have a consistent `>= 2` column count.
pub fn sniff_csv_delimiter(head: &[u8]) -> Option<u8> {
    let sample = &head[..head.len().min(16 * 1024)];
    for cand in *b"\t,|;" {
        let mut counts = Vec::with_capacity(12);
        let mut in_q = false;
        let mut cur_cols = 1usize;
        let mut line_nonempty = false;
        for &b in sample {
            if b == b'"' {
                in_q = !in_q;
                line_nonempty = true;
            } else if !in_q && b == cand {
                cur_cols += 1;
                line_nonempty = true;
            } else if !in_q && b == b'\n' {
                if line_nonempty {
                    counts.push(cur_cols);
                    if counts.len() >= 10 {
                        break;
                    }
                }
                cur_cols = 1;
                line_nonempty = false;
            } else if !b.is_ascii_whitespace() {
                line_nonempty = true;
            }
        }
        if counts.len() >= 2 && counts[0] >= 2 {
            let hdr = counts[0];
            let agree = counts.iter().filter(|&&c| c == hdr).count();
            if agree * 4 >= counts.len() * 3 {
                return Some(cand);
            }
        }
    }
    None
}

/// Detects unpaired JSON UTF-16 surrogates (`\uD800`..`\uDFFF` without a valid low-surrogate pair).
pub fn find_lone_json_surrogate(line: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    while i < line.len() {
        let pos = i + memchr::memchr(b'\\', &line[i..])?;
        if pos + 6 <= line.len()
            && line[pos + 1] == b'u'
            && let Ok(hex) = core::str::from_utf8(&line[pos + 2..pos + 6])
            && let Ok(code) = u16::from_str_radix(hex, 16)
        {
            if (0xDC00..=0xDFFF).contains(&code) {
                return Some(pos);
            }
            if (0xD800..=0xDBFF).contains(&code) {
                let valid_pair = pos + 12 <= line.len()
                    && line[pos + 6] == b'\\'
                    && line[pos + 7] == b'u'
                    && core::str::from_utf8(&line[pos + 8..pos + 12])
                        .ok()
                        .and_then(|h2| u16::from_str_radix(h2, 16).ok())
                        .is_some_and(|lo| (0xDC00..=0xDFFF).contains(&lo));
                if !valid_pair {
                    return Some(pos);
                }
                i = pos + 12;
                continue;
            }
        }
        i = (pos + 2).min(line.len());
    }
    None
}
