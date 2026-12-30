//! Compact TTY (`NO_COLOR`-aware), `--llm` (`~25` line prompt card), and `--json`
//! schema v1 renderers for `ZenPeek` (`zpeek`).

use std::io::{self, Write};

use crate::{
    diff::DatasetDiffReport,
    sketch::{ColumnXray, DatasetXray, TableXray},
    sys::{clamp_cell_str, json_quote, sanitize_tty_str},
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

fn col_matches(name: &str, filters: &[String]) -> bool {
    if filters.is_empty() {
        return true;
    }
    let nl = name.to_ascii_lowercase();
    filters.iter().any(|f| {
        let fl = f.to_ascii_lowercase();
        if let Some(pref) = fl.strip_suffix('*') {
            nl.starts_with(pref)
        } else if let Some(suf) = fl.strip_prefix('*') {
            nl.ends_with(suf)
        } else {
            nl == fl || nl.contains(&fl)
        }
    })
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
    let bold = if color { "\x1b[1m" } else { "" };
    let dim = if color { "\x1b[2m" } else { "" };
    let red = if color { "\x1b[31m" } else { "" };
    let yel = if color { "\x1b[33m" } else { "" };
    let reset = if color { "\x1b[0m" } else { "" };

    let uncomp_s =
        x.uncompressed_bytes.map(|u| format!(" -> {} uncomp", human_bytes(u))).unwrap_or_default();
    let cache_s = if x.cache_status == "hit" { " [cache:hit]" } else { "" };

    writeln!(
        out,
        "{bold}zpeek{reset} {}  [{} | {}{} | mode:{}{cache_s}]",
        sanitize_tty_str(&x.source_label, true),
        x.format,
        human_bytes(x.file_bytes),
        uncomp_s,
        x.scan_mode,
    )?;

    if !x.partition_keys.is_empty() {
        let clean_pks: Vec<String> =
            x.partition_keys.iter().map(|pk| sanitize_tty_str(pk, true)).collect();
        writeln!(out, "partitions: {}", clean_pks.join(", "))?;
    }

    if !x.hazards.is_empty() {
        writeln!(out, "{bold}hazards ({}):{reset}", x.hazards.len())?;
        for h in &x.hazards {
            let col_tag = if h.severity == "error" { red } else { yel };
            writeln!(
                out,
                "  {col_tag}! {} [{}]{reset} {} — {}",
                h.code,
                h.severity,
                sanitize_tty_str(&h.location, true),
                sanitize_tty_str(&h.message, true),
            )?;
        }
    } else if rf.hazards_only {
        writeln!(out, "hazards: 0 (clean)")?;
    }

    if rf.hazards_only {
        return Ok(());
    }

    let max_cols_shown = if llm_compact { 24usize } else { 48usize };

    for tbl in &x.tables {
        if let Some(ref tf) = rf.table_filter
            && !tbl.name.eq_ignore_ascii_case(tf)
        {
            continue;
        }
        render_one_table(tbl, rf, max_cols_shown, bold, dim, reset, llm_compact, out)?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn render_one_table(
    tbl: &TableXray,
    rf: &RenderFilter,
    max_cols_shown: usize,
    bold: &str,
    dim: &str,
    reset: &str,
    llm_compact: bool,
    out: &mut dyn Write,
) -> io::Result<()> {
    let row_s = match (tbl.row_count, tbl.row_count_exact) {
        (Some(r), true) => format!("{r} rows"),
        (Some(r), false) => format!("~{r} rows (est)"),
        (None, _) => "view/uncounted".to_string(),
    };
    let rg_s = tbl.row_groups_or_pages.map(|n| format!(" | {n} rg/pages")).unwrap_or_default();

    writeln!(
        out,
        "{bold}{} `{}`{reset}  ({} | {} cols{rg_s})",
        tbl.kind,
        sanitize_tty_str(&tbl.name, true),
        row_s,
        tbl.columns.len(),
    )?;

    if !tbl.indexes_or_fks.is_empty() && !llm_compact {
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
            (Some(mn), Some(mx)) => format!(" [{mn} .. {mx}]"),
            _ => String::new(),
        };
        let codec_s = c
            .codec
            .as_deref()
            .filter(|&cd| !llm_compact && cd != "UNCOMPRESSED")
            .map(|cd| format!(" ({cd})"))
            .unwrap_or_default();

        writeln!(
            out,
            "  - {:<24} {:<16}{}{}{}{}{}",
            clamp_cell_str(&c.name, 24),
            clamp_cell_str(&c.data_type, 16),
            pk,
            codec_s,
            null_s,
            dist_s,
            range_s,
        )?;
    }

    if matching_cols.len() > max_cols_shown {
        writeln!(
            out,
            "  {dim}... +{} more columns (use `--columns <pattern>` or `--json`){reset}",
            matching_cols.len() - max_cols_shown
        )?;
    }

    let sample_take = rf.sample_limit;
    if sample_take > 0 && !tbl.sample_rows.is_empty() {
        let kept_indices: Vec<usize> = matching_cols.iter().take(10).map(|(i, _)| *i).collect();
        writeln!(out, "  {dim}samples ({}):{reset}", tbl.sample_rows.len().min(sample_take))?;
        for (ri, srow) in tbl.sample_rows.iter().take(sample_take).enumerate() {
            let mut pairs = Vec::with_capacity(kept_indices.len());
            for &ci in &kept_indices {
                if let (Some(col), Some(val)) = (tbl.columns.get(ci), srow.get(ci)) {
                    pairs.push(format!(
                        "{}={}",
                        clamp_cell_str(&col.name, 18),
                        clamp_cell_str(val, 32)
                    ));
                }
            }
            if matching_cols.len() > kept_indices.len() {
                pairs.push("…".to_string());
            }
            writeln!(out, "    [{ri}] {}", pairs.join(", "))?;
        }
    }

    Ok(())
}

fn render_xray_json(x: &DatasetXray, rf: &RenderFilter, out: &mut dyn Write) -> io::Result<()> {
    let mut s = String::with_capacity(4096);
    s.push_str("{\"schema_version\":1,\"tool\":\"zpeek\",\"source\":");
    s.push_str(&json_quote(&x.source_label));
    s.push_str(",\"format\":");
    s.push_str(&json_quote(&x.format));
    s.push_str(&format!(
        ",\"file_bytes\":{},\"shard_count\":{},\"scan_mode\":{},\"cache_status\":{}",
        x.file_bytes,
        x.shard_count,
        json_quote(&x.scan_mode),
        json_quote(&x.cache_status),
    ));
    match x.uncompressed_bytes {
        Some(u) => s.push_str(&format!(",\"uncompressed_bytes\":{u}")),
        None => s.push_str(",\"uncompressed_bytes\":null"),
    }
    match &x.created_by {
        Some(cb) => s.push_str(&format!(",\"created_by\":{}", json_quote(cb))),
        None => s.push_str(",\"created_by\":null"),
    }
    s.push_str(",\"partition_keys\":[");
    for (i, pk) in x.partition_keys.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&json_quote(pk));
    }
    s.push_str("],\"hazards\":[");
    for (i, h) in x.hazards.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!(
            "{{\"code\":{},\"severity\":{},\"location\":{},\"message\":{}}}",
            json_quote(h.code),
            json_quote(h.severity),
            json_quote(&h.location),
            json_quote(&h.message),
        ));
    }
    s.push_str("],\"tables\":[");
    if !rf.hazards_only {
        let mut first_tbl = true;
        for t in &x.tables {
            if let Some(ref tf) = rf.table_filter
                && !t.name.eq_ignore_ascii_case(tf)
            {
                continue;
            }
            if !first_tbl {
                s.push(',');
            }
            first_tbl = false;
            s.push_str(&format!(
                "{{\"name\":{},\"kind\":{},\"row_count_exact\":{}",
                json_quote(&t.name),
                json_quote(&t.kind),
                t.row_count_exact,
            ));
            match t.row_count {
                Some(r) => s.push_str(&format!(",\"row_count\":{r}")),
                None => s.push_str(",\"row_count\":null"),
            }
            s.push_str(",\"columns\":[");
            let mut kept_col_indices = Vec::new();
            let mut first_col = true;
            for (ci, c) in t.columns.iter().enumerate() {
                if !col_matches(&c.name, &rf.col_filters) {
                    continue;
                }
                kept_col_indices.push(ci);
                if !first_col {
                    s.push(',');
                }
                first_col = false;
                s.push_str(&format!(
                    "{{\"name\":{},\"type\":{},\"nullable\":{},\"primary_key\":{}",
                    json_quote(&c.name),
                    json_quote(&c.data_type),
                    c.nullable,
                    c.is_primary_key,
                ));
                match &c.codec {
                    Some(cd) => s.push_str(&format!(",\"codec\":{}", json_quote(cd))),
                    None => s.push_str(",\"codec\":null"),
                }
                match c.null_count {
                    Some(nc) => s.push_str(&format!(",\"null_count\":{nc}")),
                    None => s.push_str(",\"null_count\":null"),
                }
                match c.null_pct {
                    Some(np) if np.is_finite() => s.push_str(&format!(",\"null_pct\":{np:.2}")),
                    _ => s.push_str(",\"null_pct\":null"),
                }
                match c.approx_distinct {
                    Some(ad) => s.push_str(&format!(",\"approx_distinct\":{ad}")),
                    None => s.push_str(",\"approx_distinct\":null"),
                }
                match &c.min_val {
                    Some(mn) => s.push_str(&format!(",\"min\":{}", json_quote(mn))),
                    None => s.push_str(",\"min\":null"),
                }
                match &c.max_val {
                    Some(mx) => s.push_str(&format!(",\"max\":{}", json_quote(mx))),
                    None => s.push_str(",\"max\":null"),
                }
                s.push('}');
            }
            s.push_str("],\"sample_rows\":[");
            for (ri, sr) in t.sample_rows.iter().take(rf.sample_limit).enumerate() {
                if ri > 0 {
                    s.push(',');
                }
                s.push('[');
                let mut first_cell = true;
                for &ci in &kept_col_indices {
                    if let Some(cell) = sr.get(ci) {
                        if !first_cell {
                            s.push(',');
                        }
                        first_cell = false;
                        s.push_str(&json_quote(cell));
                    }
                }
                s.push(']');
            }
            s.push_str("]}");
        }
    }
    s.push_str("]}\n");
    out.write_all(s.as_bytes())
}

pub fn render_diff(
    rep: &DatasetDiffReport,
    mode: OutputMode,
    out: &mut dyn Write,
) -> io::Result<()> {
    if mode == OutputMode::Json {
        let mut s = String::from("{\"schema_version\":1,\"mode\":\"diff\",\"left\":");
        s.push_str(&json_quote(&rep.left_label));
        s.push_str(",\"right\":");
        s.push_str(&json_quote(&rep.right_label));
        s.push_str(&format!(",\"unchanged_columns\":{}", rep.unchanged_columns));
        match rep.left_rows {
            Some(r) => s.push_str(&format!(",\"left_rows\":{r}")),
            None => s.push_str(",\"left_rows\":null"),
        }
        match rep.right_rows {
            Some(r) => s.push_str(&format!(",\"right_rows\":{r}")),
            None => s.push_str(",\"right_rows\":null"),
        }
        s.push_str(",\"deltas\":[");
        for (i, d) in rep.deltas.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!(
                "{{\"kind\":{},\"target\":{},\"detail\":{}}}",
                json_quote(d.kind),
                json_quote(&d.target),
                json_quote(&d.detail),
            ));
        }
        s.push_str("]}\n");
        return out.write_all(s.as_bytes());
    }

    let left_rows_lbl = rep.left_rows.map_or_else(|| "?".to_string(), |r| r.to_string());
    let right_rows_lbl = rep.right_rows.map_or_else(|| "?".to_string(), |r| r.to_string());
    writeln!(
        out,
        "zpeek diff: {} ({} rows) -> {} ({} rows)  [{} unchanged cols]",
        sanitize_tty_str(&rep.left_label, true),
        left_rows_lbl,
        sanitize_tty_str(&rep.right_label, true),
        right_rows_lbl,
        rep.unchanged_columns,
    )?;
    if rep.deltas.is_empty() {
        writeln!(out, "  no schema, null-rate, or hazard deltas detected.")?;
        return Ok(());
    }
    for d in &rep.deltas {
        writeln!(
            out,
            "  {:<16} {:<28} {}",
            d.kind,
            sanitize_tty_str(&d.target, true),
            sanitize_tty_str(&d.detail, true),
        )?;
    }
    Ok(())
}
