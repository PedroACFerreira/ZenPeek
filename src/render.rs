//! Compact TTY (`NO_COLOR`-aware), `--llm` (`~25` line prompt card), and `--json`
//! schema v1 renderers for `ZenPeek` (`zpeek`).

use std::{
    fmt::Write as _,
    io::{self, Write},
};

use crate::{
    diff::DatasetDiffReport,
    sketch::{ColumnXray, DatasetXray, TableXray},
    sys::{JsonBuf, clamp_cell_str, sanitize_tty_str},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputMode {
    Human { color: bool },
    Llm,
    Json,
}

#[derive(Clone, Debug, Default)]
pub struct RenderFilter {
    pub table_filter: Option<String>,
    pub col_filters: Vec<String>,
    pub hazards_only: bool,
    pub sample_limit: usize,
}

fn human_bytes(b: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let bf = b as f64;
    if bf >= GIB {
        format!("{:.2} GiB", bf / GIB)
    } else if bf >= MIB {
        format!("{:.1} MiB", bf / MIB)
    } else if bf >= KIB {
        format!("{:.1} KiB", bf / KIB)
    } else {
        format!("{b} B")
    }
}

fn wildcard_match(pat: &[u8], txt: &[u8]) -> bool {
    let (mut pi, mut ti, mut star_p, mut star_t) = (0usize, 0usize, None, 0usize);
    while ti < txt.len() {
        if pi < pat.len() && pat[pi] == txt[ti] {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

fn col_matches(name: &str, filters: &[String]) -> bool {
    if filters.is_empty() {
        return true;
    }
    let nl = name.to_ascii_lowercase();
    filters.iter().any(|f| {
        let fl = f.to_ascii_lowercase();
        if fl.contains('*') { wildcard_match(fl.as_bytes(), nl.as_bytes()) } else { nl == fl }
    })
}

fn clean_text(s: &str, llm_compact: bool) -> String {
    let san = sanitize_tty_str(s, true);
    if !llm_compact || san.is_ascii() {
        return san;
    }
    let mut out = String::with_capacity(san.len());
    for ch in san.chars() {
        match ch {
            '…' => out.push_str("..."),
            '—' | '–' => out.push_str("--"),
            '≠' => out.push_str("!="),
            c if c.is_ascii() => out.push(c),
            c => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
        }
    }
    out
}

fn clamp_text(s: &str, max_chars: usize, llm_compact: bool) -> String {
    let clamped = clamp_cell_str(s, max_chars);
    if llm_compact { clean_text(&clamped, true) } else { clamped }
}

pub fn render_xray(
    xray: &DatasetXray,
    rf: &RenderFilter,
    mode: OutputMode,
    out: &mut dyn Write,
) -> io::Result<()> {
    match mode {
        OutputMode::Json => render_xray_json(xray, rf, out),
        OutputMode::Llm => render_xray_text(xray, rf, false, true, out),
        OutputMode::Human { color } => render_xray_text(xray, rf, color, false, out),
    }
}

fn render_xray_text(
    x: &DatasetXray,
    rf: &RenderFilter,
    color: bool,
    llm_compact: bool,
    out: &mut dyn Write,
) -> io::Result<()> {
    let [bold, dim, red, yel, reset] =
        if color { ["\x1b[1m", "\x1b[2m", "\x1b[31m", "\x1b[33m", "\x1b[0m"] } else { [""; 5] };

    let uncomp_s =
        x.uncompressed_bytes.map(|u| format!(" -> {} uncomp", human_bytes(u))).unwrap_or_default();
    let cache_s = if x.cache_status == "hit" { " [cache:hit]" } else { "" };

    let src_s = clean_text(&x.source_label, llm_compact);
    let fb_s = human_bytes(x.file_bytes);
    writeln!(
        out,
        "{bold}zpeek{reset} {src_s}  [{} | {fb_s}{uncomp_s} | mode:{}{cache_s}]",
        x.format, x.scan_mode
    )?;

    if !x.partition_keys.is_empty() {
        let clean_pks: Vec<String> =
            x.partition_keys.iter().map(|pk| clean_text(pk, llm_compact)).collect();
        writeln!(out, "partitions: {}", clean_pks.join(", "))?;
    }

    if !x.hazards.is_empty() {
        let sep = if llm_compact { "--" } else { "—" };
        writeln!(out, "{bold}hazards ({}):{reset}", x.hazards.len())?;
        for h in &x.hazards {
            let col_tag = if h.severity == "error" { red } else { yel };
            let (loc, msg) =
                (clean_text(&h.location, llm_compact), clean_text(&h.message, llm_compact));
            writeln!(out, "  {col_tag}! {} [{}]{reset} {loc} {sep} {msg}", h.code, h.severity)?;
        }
    } else if rf.hazards_only {
        writeln!(out, "hazards: 0 (clean)")?;
    }

    if rf.hazards_only {
        return Ok(());
    }

    let max_cols_shown = if llm_compact { 24usize } else { 48usize };
    for tbl in &x.tables {
        if rf.table_filter.as_ref().is_none_or(|tf| tbl.name.eq_ignore_ascii_case(tf)) {
            render_one_table(tbl, rf, max_cols_shown, [bold, dim, reset], llm_compact, out)?;
        }
    }
    Ok(())
}

fn render_one_table(
    tbl: &TableXray,
    rf: &RenderFilter,
    max_cols_shown: usize,
    [bold, dim, reset]: [&str; 3],
    llm_compact: bool,
    out: &mut dyn Write,
) -> io::Result<()> {
    let row_s = match (tbl.row_count, tbl.row_count_exact) {
        (Some(r), true) => format!("{r} rows"),
        (Some(r), false) => format!("~{r} rows (est)"),
        (None, _) => "view/uncounted".to_string(),
    };
    let rg_s = tbl.row_groups_or_pages.map(|n| format!(" | {n} rg/pages")).unwrap_or_default();

    let tname = clean_text(&tbl.name, llm_compact);
    writeln!(
        out,
        "{bold}{} `{tname}`{reset}  ({row_s} | {} cols{rg_s})",
        tbl.kind,
        tbl.columns.len()
    )?;

    if !llm_compact {
        for ix in tbl.indexes_or_fks.iter().take(4) {
            writeln!(out, "  {dim}meta: {}{reset}", sanitize_tty_str(ix, true))?;
        }
    }

    let matching_cols: Vec<(usize, &ColumnXray)> = tbl
        .columns
        .iter()
        .enumerate()
        .filter(|(_, c)| col_matches(&c.name, &rf.col_filters))
        .collect();

    for (_, c) in matching_cols.iter().take(max_cols_shown) {
        let pk = if c.is_primary_key { " PK" } else { "" };
        let null_s = match (c.null_count, c.null_pct) {
            (Some(nc), Some(pct)) if nc > 0 => format!(" nulls={nc} ({pct:.1}%)"),
            (None, Some(pct)) if pct > 0.0 => format!(" nulls~{pct:.1}%"),
            (Some(0), _) => " nulls=0".to_string(),
            _ => String::new(),
        };
        let dist_s = c.approx_distinct.map(|d| format!(" ~{d} uniq")).unwrap_or_default();
        let range_s = match (&c.min_val, &c.max_val) {
            (Some(mn), Some(mx)) => {
                format!(" [{} .. {}]", clean_text(mn, llm_compact), clean_text(mx, llm_compact))
            }
            _ => String::new(),
        };
        let codec_s = c
            .codec
            .as_deref()
            .filter(|&cd| !llm_compact && cd != "UNCOMPRESSED")
            .map(|cd| format!(" ({cd})"))
            .unwrap_or_default();

        let (cn, ct) =
            (clamp_text(&c.name, 24, llm_compact), clamp_text(&c.data_type, 16, llm_compact));
        writeln!(out, "  - {cn:<24} {ct:<16}{pk}{codec_s}{null_s}{dist_s}{range_s}")?;
    }

    if matching_cols.len() > max_cols_shown {
        let rem = matching_cols.len() - max_cols_shown;
        writeln!(
            out,
            "  {dim}... +{rem} more columns (use `--columns <pattern>` or `--json`){reset}"
        )?;
    }

    if rf.sample_limit > 0 && !tbl.sample_rows.is_empty() {
        let kept_indices: Vec<usize> = matching_cols.iter().take(10).map(|(i, _)| *i).collect();
        writeln!(out, "  {dim}samples ({}):{reset}", tbl.sample_rows.len().min(rf.sample_limit))?;
        for (ri, srow) in tbl.sample_rows.iter().take(rf.sample_limit).enumerate() {
            let mut pairs = Vec::with_capacity(kept_indices.len() + 1);
            for &ci in &kept_indices {
                if let (Some(col), Some(val)) = (tbl.columns.get(ci), srow.get(ci)) {
                    let (cn, cv) =
                        (clamp_text(&col.name, 18, llm_compact), clamp_text(val, 32, llm_compact));
                    pairs.push(format!("{cn}={cv}"));
                }
            }
            if matching_cols.len() > kept_indices.len() {
                pairs.push(if llm_compact { "...".to_string() } else { "…".to_string() });
            }
            writeln!(out, "    [{ri}] {}", pairs.join(", "))?;
        }
    }
    Ok(())
}

pub fn format_xray_json(x: &DatasetXray, rf: &RenderFilter) -> String {
    let mut jb = JsonBuf::with_capacity(4096);
    jb.raw("{\"schema_version\":1,\"tool\":\"zpeek\"")
        .kv_str(",", "source", &x.source_label)
        .kv_str(",", "format", &x.format)
        .kv_u64(",", "file_bytes", x.file_bytes)
        .kv_u64(",", "shard_count", x.shard_count as u64)
        .kv_str(",", "scan_mode", &x.scan_mode)
        .kv_str(",", "cache_status", &x.cache_status)
        .kv_opt_u64(",", "uncompressed_bytes", x.uncompressed_bytes)
        .kv_opt_str(",", "created_by", x.created_by.as_deref())
        .raw(",\"partition_keys\":[")
        .arr(&x.partition_keys, |jb, pk| {
            jb.str(pk);
        })
        .raw("],\"hazards\":[")
        .arr(&x.hazards, |jb, h| {
            jb.kv_str("{", "code", h.code)
                .kv_str(",", "severity", h.severity)
                .kv_str(",", "location", &h.location)
                .kv_str(",", "message", &h.message)
                .ch('}');
        })
        .raw("],\"tables\":[");
    if !rf.hazards_only {
        let tbls = x
            .tables
            .iter()
            .filter(|t| rf.table_filter.as_ref().is_none_or(|tf| t.name.eq_ignore_ascii_case(tf)));
        jb.arr(tbls, |jb, t| {
            jb.kv_str("{", "name", &t.name)
                .kv_str(",", "kind", &t.kind)
                .kv_bool(",", "row_count_exact", t.row_count_exact)
                .kv_opt_u64(",", "row_count", t.row_count)
                .raw(",\"columns\":[");
            let mut kept = Vec::new();
            jb.arr(
                t.columns.iter().enumerate().filter(|(_, c)| col_matches(&c.name, &rf.col_filters)),
                |jb, (ci, c)| {
                    kept.push(ci);
                    jb.kv_str("{", "name", &c.name)
                        .kv_str(",", "type", &c.data_type)
                        .kv_bool(",", "nullable", c.nullable)
                        .kv_bool(",", "primary_key", c.is_primary_key)
                        .kv_opt_str(",", "codec", c.codec.as_deref())
                        .kv_opt_u64(",", "null_count", c.null_count);
                    match c.null_pct.filter(|np| np.is_finite()) {
                        Some(np) => drop(write!(jb.0, ",\"null_pct\":{np:.2}")),
                        None => drop(jb.raw(",\"null_pct\":null")),
                    }
                    jb.kv_opt_u64(",", "approx_distinct", c.approx_distinct)
                        .kv_opt_str(",", "min", c.min_val.as_deref())
                        .kv_opt_str(",", "max", c.max_val.as_deref())
                        .ch('}');
                },
            );
            jb.raw("],\"sample_rows\":[")
                .arr(t.sample_rows.iter().take(rf.sample_limit), |jb, sr| {
                    jb.ch('[')
                        .arr(kept.iter().filter_map(|&ci| sr.get(ci)), |jb, cell| {
                            jb.str(cell);
                        })
                        .ch(']');
                })
                .raw("]}");
        });
    }
    jb.raw("]}");
    jb.0
}

fn render_xray_json(x: &DatasetXray, rf: &RenderFilter, out: &mut dyn Write) -> io::Result<()> {
    let mut s = format_xray_json(x, rf);
    s.push('\n');
    out.write_all(s.as_bytes())
}

pub fn render_diff(
    rep: &DatasetDiffReport,
    mode: OutputMode,
    out: &mut dyn Write,
) -> io::Result<()> {
    if mode == OutputMode::Json {
        let mut jb = JsonBuf::root(512);
        jb.kv_str(",", "mode", "diff")
            .kv_str(",", "left", &rep.left_label)
            .kv_str(",", "right", &rep.right_label)
            .kv_str(",", "left_format", &rep.left_format)
            .kv_str(",", "right_format", &rep.right_format)
            .kv_u64(",", "unchanged_columns", rep.unchanged_columns as u64)
            .kv_opt_u64(",", "left_rows", rep.left_rows)
            .kv_opt_u64(",", "right_rows", rep.right_rows)
            .raw(",\"deltas\":[")
            .arr(&rep.deltas, |jb, d| {
                jb.kv_str("{", "kind", d.kind)
                    .kv_str(",", "target", &d.target)
                    .kv_str(",", "detail", &d.detail)
                    .ch('}');
            })
            .raw("]}\n");
        return out.write_all(jb.0.as_bytes());
    }

    let llm_compact = mode == OutputMode::Llm;
    let left_rows_lbl = rep.left_rows.map_or_else(|| "?".to_string(), |r| r.to_string());
    let right_rows_lbl = rep.right_rows.map_or_else(|| "?".to_string(), |r| r.to_string());
    writeln!(
        out,
        "zpeek diff: {} ({left_rows_lbl} rows) -> {} ({right_rows_lbl} rows)  [{} unchanged cols]",
        clean_text(&rep.left_label, llm_compact),
        clean_text(&rep.right_label, llm_compact),
        rep.unchanged_columns,
    )?;
    if rep.deltas.is_empty() {
        return writeln!(out, "  no schema, null-rate, or hazard deltas detected.");
    }
    for d in &rep.deltas {
        writeln!(
            out,
            "  {:<16} {:<28} {}",
            d.kind,
            clean_text(&d.target, llm_compact),
            clean_text(&d.detail, llm_compact),
        )?;
    }
    Ok(())
}
