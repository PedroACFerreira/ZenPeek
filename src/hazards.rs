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

pub fn strip_comp_ext(s: &str) -> &str {
    let bytes = s.as_bytes();
    for sfx in [".gz", ".gzip", ".zst", ".zstd"] {
        if bytes.len() > sfx.len()
            && bytes[bytes.len() - sfx.len()..].eq_ignore_ascii_case(sfx.as_bytes())
        {
            return &s[..bytes.len() - sfx.len()];
        }
    }
    s
}

pub fn classify_file_format(path: &Path, head: &[u8], tail: &[u8]) -> FormatClassification {
    let fname_low =
        path.file_name().and_then(|n| n.to_str()).map(str::to_ascii_lowercase).unwrap_or_default();
    let ext =
        path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).unwrap_or_default();
    let refuse = |kind, reason| FormatClassification::RefuseUnsupported { kind, reason };
    let zlog = |reason| FormatClassification::HandoffZlog { reason };
    if head.starts_with(b"%PDF-") || ext == "pdf" {
        return refuse(
            "pdf",
            "PDF documents are outside `zpeek`'s strict tabular/columnar/DB boundary (`zpeek` never extracts document prose)",
        );
    }
    if "doc docx xls xlsx ppt pptx odt ods odp rtf epub".split_ascii_whitespace().any(|e| ext == e)
        || head.starts_with(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])
        || trim_bom_and_ws(head).starts_with(b"{\\rtf")
    {
        return refuse(
            "office_document",
            "Office / rich-text documents are outside `zpeek`'s strict tabular/columnar/DB boundary",
        );
    }
    if "tar tgz tzst tbz2 txz 7z xz bz2 rar ar deb rpm".split_ascii_whitespace().any(|e| ext == e)
        || [".tar.gz", ".tar.gzip", ".tar.zst", ".tar.zstd", ".tar.bz2", ".tar.xz"]
            .iter()
            .any(|s| fname_low.ends_with(s))
        || head.get(257..262) == Some(b"ustar")
        || head.starts_with(&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])
        || head.starts_with(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00])
        || head.starts_with(b"Rar!\x1a\x07")
        || head.starts_with(b"!<arch>\n")
        || head.starts_with(&[0xed, 0xab, 0xee, 0xdb])
        || (head.starts_with(b"BZh") && head.get(3).is_some_and(|b| (b'1'..=b'9').contains(b)))
    {
        return refuse(
            "archive",
            "archive/unsupported compression container refused — pass `.parquet`, `.sqlite`, `.arrow`, `.csv`, `.tsv`, or `.jsonl` (`.gz`/`.zst` single-file streams supported)",
        );
    }
    if head.starts_with(b"PK\x03\x04")
        || head.starts_with(b"PK\x05\x06")
        || head.starts_with(b"PK\x07\x08")
        || ext == "zip"
    {
        let ooxml = ext != "zip"
            && head.starts_with(b"PK\x03\x04")
            && [b"[Content_Types].xml".as_slice(), b"word/", b"xl/", b"ppt/"]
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
    let is_bmp = ext == "bmp"
        || (head.len() >= 14
            && &head[0..2] == b"BM"
            && head[6..10] == [0, 0, 0, 0]
            && (14..=1078).contains(&(crate::sys::le_u32(head, 10) as usize))
            && crate::sys::le_u32(head, 2) >= 26);
    let is_ico = head.starts_with(b"\x00\x00\x01\x00")
        && (ext == "ico" || (head.len() >= 6 && (1..=64).contains(&crate::sys::le_u16(head, 4))));
    let is_riff_media = head.len() >= 12
        && &head[0..4] == b"RIFF"
        && matches!(&head[8..12], b"WEBP" | b"WAVE" | b"AVI ");
    if head.starts_with(b"\x89PNG\r\n\x1a\n")
        || head.starts_with(b"\xff\xd8\xff")
        || head.starts_with(b"GIF87a")
        || head.starts_with(b"GIF89a")
        || is_bmp
        || is_ico
        || head.starts_with(b"II*\x00")
        || head.starts_with(b"MM\x00*")
        || is_riff_media
        || head.starts_with(b"OggS")
        || head.starts_with(b"fLaC")
        || head.starts_with(b"MThd")
        || head.starts_with(b"\x1a\x45\xdf\xa3")
        || (head.len() >= 12 && &head[4..8] == b"ftyp")
        || "png jpg jpeg gif webp bmp ico tif tiff avif heic mp4 m4v mov avi mkv webm mp3 m4a wav flac ogg aac"
            .split_ascii_whitespace()
            .any(|e| ext == e)
    {
        return refuse(
            "media_binary",
            "image/media binary refused — `zpeek` inspects tabular, columnar, JSONL, and SQLite/DuckDB datasets only",
        );
    }
    let is_text_or_log_ext = matches!(
        ext.as_str(),
        "csv" | "tsv" | "psv" | "tab" | "jsonl" | "ndjson" | "json" | "txt" | "log" | "out" | "err"
    );
    let is_macho = head.len() >= 4
        && matches!(
            &head[..4],
            b"\xcf\xfa\xed\xfe" | b"\xfe\xed\xfa\xcf" | b"\xce\xfa\xed\xfe" | b"\xfe\xed\xfa\xce"
        );
    let is_fat_or_class = head.len() >= 8
        && matches!(&head[..4], b"\xca\xfe\xba\xbe" | b"\xca\xfe\xba\xbf")
        && (ext == "class"
            || (1..=32).contains(&crate::sys::be_u32(head, 4))
            || memchr::memchr(0, &head[..head.len().min(64)]).is_some());
    let is_pe_or_mz = head.starts_with(b"MZ\x90\x00")
        || (head.starts_with(b"MZ")
            && ((head.len() >= 0x40 && {
                let pe = crate::sys::le_u32(head, 0x3c) as usize;
                head.get(pe..pe.saturating_add(4)) == Some(b"PE\0\0")
            }) || (!is_text_or_log_ext
                && memchr::memchr(0, &head[..head.len().min(64)]).is_some())));
    if head.starts_with(b"\x7fELF")
        || is_macho
        || is_fat_or_class
        || is_pe_or_mz
        || head.starts_with(b"\x00asm")
        || "exe dll so dylib wasm class pyc o obj a lib pdb sys efi"
            .split_ascii_whitespace()
            .any(|e| ext == e)
    {
        return refuse(
            "executable_binary",
            "compiled executable binary refused — pass structured data files to `zpeek`",
        );
    }

    // 2. Columnar / Embedded DB binary magics
    let is_text_ext = matches!(
        ext.as_str(),
        "csv" | "tsv" | "psv" | "tab" | "jsonl" | "ndjson" | "json" | "log" | "out" | "err"
    );
    let pq_tail = tail.ends_with(b"PAR1") || tail.ends_with(b"PARE");
    let pq_head = head.starts_with(b"PAR1") || head.starts_with(b"PARE");
    if matches!(ext.as_str(), "parquet" | "pq") || pq_tail || (pq_head && !is_text_ext) {
        return FormatClassification::Parquet;
    }
    if ext == "duckdb" || (!is_text_ext && head.get(8..12) == Some(b"DUCK")) {
        return FormatClassification::DuckDb;
    }
    if head.starts_with(b"SQLite format 3\0") || matches!(ext.as_str(), "sqlite" | "sqlite3") {
        return FormatClassification::Sqlite;
    }
    if head.starts_with(b"ARROW1\0\0")
        || tail.ends_with(b"ARROW1")
        || matches!(ext.as_str(), "arrow" | "feather")
    {
        return FormatClassification::ArrowIpcFile;
    }
    if ext == "arrows"
        || (head.len() >= 12
            && head[0..4] == [0xff, 0xff, 0xff, 0xff]
            && (1..=16_777_216).contains(&crate::sys::le_i32(head, 4)))
    {
        return FormatClassification::ArrowIpcStream;
    }

    // 3. Compressed `.gz` / `.zst` wrappers (CSV.gz, TSV.gz, JSONL.gz, JSONL.zst)
    let is_gz_ext = matches!(ext.as_str(), "gz" | "gzip");
    let is_zst_ext = matches!(ext.as_str(), "zst" | "zstd");
    if is_gz_ext || is_zst_ext {
        if stem_looks_like_log(path) {
            return zlog(if is_gz_ext {
                "compressed log file (`.log.gz`) detected — use `zlog` for flight-recorder log clustering & root-cause ranking"
            } else {
                "compressed log file (`.log.zst`) detected — use `zlog` for flight-recorder log clustering & root-cause ranking"
            });
        }
        let path_s = path.to_string_lossy();
        let inner_path = Path::new(strip_comp_ext(&path_s));
        if inner_path != path {
            match classify_file_format(inner_path, &[], &[]) {
                FormatClassification::HandoffZlog { reason } => return zlog(reason),
                FormatClassification::RefuseUnsupported { kind, reason }
                    if kind != "unknown_non_tabular" =>
                {
                    return refuse(kind, reason);
                }
                FormatClassification::Parquet
                | FormatClassification::Sqlite
                | FormatClassification::DuckDb
                | FormatClassification::ArrowIpcFile
                | FormatClassification::ArrowIpcStream
                | FormatClassification::GzipWrapped
                | FormatClassification::ZstdWrapped => {
                    return refuse(
                        "compressed_binary",
                        "random-access binary dataset or nested archive wrapped in `.gz`/`.zst` cannot be zero-scan seeked — decompress first",
                    );
                }
                _ => {}
            }
        }
        return if is_gz_ext {
            FormatClassification::GzipWrapped
        } else {
            FormatClassification::ZstdWrapped
        };
    }
    if head.starts_with(&[0x1f, 0x8b]) {
        return FormatClassification::GzipWrapped;
    }
    if head.len() >= 4
        && (head[0..4] == [0x28, 0xb5, 0x2f, 0xfd]
            || (crate::sys::le_u32(head, 0) & 0xFFFF_FFF0) == 0x184D_2A50)
    {
        return FormatClassification::ZstdWrapped;
    }

    // 4. Decode UTF-16 BOM preview when present so UTF-16LE/BE CSV/TSV/JSONL/logs classify accurately
    let utf16_preview = detect_utf16_bom(head).map(|is_le| decode_utf16_preview(head, is_le, 2048));
    let text_head: &[u8] = utf16_preview.as_deref().unwrap_or(head);

    // 5. Explicit log extensions hand off to `zlog`
    if matches!(ext.as_str(), "log" | "out" | "err") {
        return zlog(
            "unstructured log stream detected — use `zlog` for Drain template clustering, traceback stitching & first-failure ranking",
        );
    }

    // 6. Explicit CSV / TSV / PSV / JSONL extensions
    match ext.as_str() {
        "jsonl" | "ndjson" | "json" => return FormatClassification::Jsonl,
        "tsv" | "tab" => return FormatClassification::Csv { delim: b'\t' },
        "psv" => return FormatClassification::Csv { delim: b'|' },
        "csv" => {
            let delim = sniff_csv_delimiter_ext(text_head, true).unwrap_or(b',');
            return FormatClassification::Csv { delim };
        }
        _ => {}
    }

    // 6b. Explicit source code, configuration, and markup files are outside the dataset boundary
    if "md markdown rst adoc tex html htm xhtml xml svg css scss less toml yaml yml ini cfg conf properties env nix tf hcl lock rs py rb js mjs cjs jsx ts tsx go c cc cpp cxx h hh hpp cs java kt swift php pl lua r sh bash zsh fish ps1 bat cmd sql proto graphql"
        .split_ascii_whitespace()
        .any(|e| ext == e)
        || matches!(fname_low.as_str(), "makefile" | "dockerfile" | "justfile" | "cmakelists.txt" | ".env")
        || fname_low.starts_with(".env.")
    {
        return refuse(
            "source_or_config",
            "source code, configuration, or markup document refused — `zpeek` inspects Parquet, SQLite, DuckDB, Arrow IPC, CSV/TSV, and JSONL datasets",
        );
    }

    // 7. Extensionless / `.txt` / `stdin` unstructured plain-text log streams hand off to `zlog`
    if looks_like_unstructured_log(text_head) {
        return zlog(
            "unstructured log stream detected — use `zlog` for Drain template clustering, traceback stitching & first-failure ranking",
        );
    }

    if utf16_preview.is_none()
        && memchr::memchr(0, &text_head[..text_head.len().min(4096)]).is_some()
    {
        return refuse(
            "binary_blob",
            "binary file containing NUL (`0x00`) bytes refused — pass `.parquet`, `.sqlite`, `.arrow`, `.csv`, `.tsv`, or `.jsonl` to `zpeek`",
        );
    }
    let trimmed = trim_bom_and_ws(text_head);
    if looks_like_json_start(trimmed) {
        return FormatClassification::Jsonl;
    }
    if looks_like_markup_or_script(trimmed) {
        return refuse(
            "source_or_config",
            "source code, configuration, or markup document refused — `zpeek` inspects Parquet, SQLite, DuckDB, Arrow IPC, CSV/TSV, and JSONL datasets",
        );
    }
    if let Some(delim) = sniff_csv_delimiter_ext(text_head, false) {
        return FormatClassification::Csv { delim };
    }

    refuse(
        "unknown_non_tabular",
        "unrecognized non-tabular file — `zpeek` inspects Parquet, SQLite, DuckDB, Arrow IPC, CSV/TSV, and JSONL datasets",
    )
}

/// Returns `Some(true)` for UTF-16LE BOM (`FF FE`, excluding UTF-32LE `FF FE 00 00`)
/// and `Some(false)` for UTF-16BE BOM (`FE FF`).
pub fn detect_utf16_bom(head: &[u8]) -> Option<bool> {
    if head.starts_with(&[0xff, 0xfe]) && !head.starts_with(&[0xff, 0xfe, 0x00, 0x00]) {
        Some(true)
    } else if head.starts_with(&[0xfe, 0xff]) {
        Some(false)
    } else {
        None
    }
}

pub fn decode_utf16_preview(head: &[u8], is_le: bool, max_units: usize) -> Vec<u8> {
    let conv = if is_le { u16::from_le_bytes } else { u16::from_be_bytes };
    let units = head.get(2..).unwrap_or(&[]).as_chunks::<2>().0.iter().take(max_units);
    char::decode_utf16(units.map(|&p| conv(p)))
        .map(|r| r.unwrap_or('\u{FFFD}'))
        .collect::<String>()
        .into_bytes()
}

fn stem_looks_like_log(path: &Path) -> bool {
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
    let inner = [".gz", ".gzip", ".zst", ".zstd"]
        .into_iter()
        .find_map(|sfx| name.strip_suffix(sfx))
        .unwrap_or("");
    [".log", ".out", ".err"].into_iter().any(|s| inner.ends_with(s))
}

fn trim_bom_and_ws(b: &[u8]) -> &[u8] {
    b.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(b).trim_ascii_start()
}

fn after_json_string(s: &[u8]) -> Option<&[u8]> {
    if !s.starts_with(b"\"") {
        return None;
    }
    let mut i = 1usize;
    while i < s.len() {
        match s[i] {
            b'\\' => i = (i + 2).min(s.len()),
            b'"' => return Some(s[i + 1..].trim_ascii_start()),
            0..=0x1f => return None,
            _ => i += 1,
        }
    }
    Some(&[])
}

fn looks_like_json_start(trimmed: &[u8]) -> bool {
    if let Some(rest) = trimmed.strip_prefix(b"{") {
        let a = rest.trim_ascii_start();
        return a.starts_with(b"}")
            || after_json_string(a).is_some_and(|t| t.is_empty() || t.starts_with(b":"));
    }
    let Some(rest) = trimmed.strip_prefix(b"[") else {
        return false;
    };
    let a = rest.trim_ascii_start();
    if a.starts_with(b"]") || a.starts_with(b"[") {
        return true;
    }
    if a.starts_with(b"{") {
        return looks_like_json_start(a);
    }
    if a.starts_with(b"\"") {
        return after_json_string(a).is_some_and(|t| t.is_empty() || matches!(t[0], b',' | b']'));
    }
    for kw in [b"true".as_slice(), b"false", b"null"] {
        if let Some(t) = a.strip_prefix(kw) {
            let t = t.trim_ascii_start();
            return t.is_empty() || matches!(t[0], b',' | b']');
        }
    }
    if a.first().is_some_and(|b| b.is_ascii_digit() || *b == b'-') {
        let mut i = usize::from(a[0] == b'-');
        if i >= a.len() || !a[i].is_ascii_digit() {
            return false;
        }
        while i < a.len() && a[i].is_ascii_digit() {
            i += 1;
        }
        if i < a.len() && a[i] == b'.' {
            i += 1;
            if i < a.len() && !a[i].is_ascii_digit() {
                return false;
            }
            while i < a.len() && a[i].is_ascii_digit() {
                i += 1;
            }
        }
        if i < a.len() && matches!(a[i], b'e' | b'E') {
            i += 1;
            if i < a.len() && matches!(a[i], b'+' | b'-') {
                i += 1;
            }
            if i < a.len() && !a[i].is_ascii_digit() {
                return false;
            }
            while i < a.len() && a[i].is_ascii_digit() {
                i += 1;
            }
        }
        let t = a[i..].trim_ascii_start();
        return t.is_empty() || matches!(t[0], b',' | b']');
    }
    false
}

fn looks_like_markup_or_script(trimmed: &[u8]) -> bool {
    if trimmed.starts_with(b"#!")
        || trimmed.starts_with(b"---\n")
        || trimmed.starts_with(b"---\r\n")
        || trimmed.starts_with(b"<?xml")
    {
        return true;
    }
    let pfx_len = trimmed.len().min(16);
    let mut low = [0u8; 16];
    for (d, &s) in low[..pfx_len].iter_mut().zip(&trimmed[..pfx_len]) {
        *d = s.to_ascii_lowercase();
    }
    let pfx = &low[..pfx_len];
    pfx.starts_with(b"<!doctype") || pfx.starts_with(b"<html") || pfx.starts_with(b"<svg")
}

fn is_markdown_pipe_divider(line: &[u8]) -> bool {
    let t = line.trim_ascii();
    if !t.contains(&b'|') {
        return false;
    }
    let inner = t.strip_prefix(b"|").unwrap_or(t);
    let inner = inner.strip_suffix(b"|").unwrap_or(inner);
    let mut cells = 0usize;
    for cell in inner.split(|&b| b == b'|') {
        let c = cell.trim_ascii();
        if c.is_empty() || !c.contains(&b'-') || !c.iter().all(|&b| b == b'-' || b == b':') {
            return false;
        }
        cells += 1;
    }
    cells >= 1
}

fn looks_like_unstructured_log(head: &[u8]) -> bool {
    let eol = if memchr::memchr(b'\n', head).is_some() { b'\n' } else { b'\r' };
    let mut log_lines = 0usize;
    let mut checked = 0usize;
    for raw in head.split(|&b| b == eol).take(8) {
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

/// Sniffs `,`, `\t`, `|`, or `;` when the first 2..10 lines have a consistent `>= 2` column count.
pub fn sniff_csv_delimiter_ext(head: &[u8], allow_single_header: bool) -> Option<u8> {
    let decoded;
    let raw = if let Some(is_le) = detect_utf16_bom(head) {
        decoded = decode_utf16_preview(head, is_le, 4096);
        decoded.as_slice()
    } else {
        head.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(head)
    };
    let sample = &raw[..raw.len().min(16 * 1024)];
    let eol = if memchr::memchr(b'\n', sample).is_some() { b'\n' } else { b'\r' };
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
            } else if !in_q && b == eol {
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
        if line_nonempty && !in_q && counts.len() < 10 {
            counts.push(cur_cols);
        }
        if counts.len() >= 2 && counts[0] >= 2 {
            let hdr = counts[0];
            let agree = counts.iter().filter(|&&c| c == hdr).count();
            if agree * 4 >= counts.len() * 3 {
                if !allow_single_header {
                    if cand == b'|'
                        && sample
                            .split(|&b| b == eol)
                            .filter(|l| !l.trim_ascii().is_empty())
                            .take(4)
                            .any(is_markdown_pipe_divider)
                    {
                        continue;
                    }
                    if cand == b';'
                        && hdr == 2
                        && sample
                            .split(|&b| b == eol)
                            .filter(|l| !l.trim_ascii().is_empty())
                            .take(10)
                            .all(|l| l.trim_ascii_end().ends_with(b";"))
                    {
                        continue;
                    }
                    if cand == b',' && hdr <= 4 && is_prose_comma_sample(sample, eol) {
                        continue;
                    }
                }
                return Some(cand);
            }
        } else if allow_single_header && counts.len() == 1 && counts[0] >= 2 {
            return Some(cand);
        }
    }
    None
}

fn is_prose_comma_sample(sample: &[u8], eol: u8) -> bool {
    let mut lines =
        sample.split(|&b| b == eol).map(<[u8]>::trim_ascii).filter(|l| !l.is_empty()).take(10);
    let Some(first) = lines.next() else { return false };
    let ends_punct = |l: &[u8]| matches!(l.last(), Some(b'.' | b'!' | b'?'));
    let has_multiword_cell = first.split(|&b| b == b',').any(|c| c.trim_ascii().contains(&b' '));
    ends_punct(first)
        && memchr::memmem::find(first, b", ").is_some()
        && has_multiword_cell
        && lines.all(|l| ends_punct(l) && memchr::memmem::find(l, b", ").is_some())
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
