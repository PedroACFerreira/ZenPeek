//! Schema, row-count, null-rate, and hazard diff (`zpeek diff <old> <new>`).

use std::collections::HashMap;

use crate::sketch::{ColumnXray, DatasetXray};

#[derive(Clone, Debug)]
pub struct SchemaDelta {
    pub kind: &'static str,
    pub target: String,
    pub detail: String,
}

#[derive(Clone, Debug)]
pub struct DatasetDiffReport {
    pub left_label: String,
    pub right_label: String,
    pub left_format: String,
    pub right_format: String,
    pub left_rows: Option<u64>,
    pub right_rows: Option<u64>,
    pub unchanged_columns: usize,
    pub deltas: Vec<SchemaDelta>,
}

impl SchemaDelta {
    fn new(kind: &'static str, target: impl Into<String>, detail: impl Into<String>) -> Self {
        Self { kind, target: target.into(), detail: detail.into() }
    }
}

pub fn diff_datasets(left: &DatasetXray, right: &DatasetXray) -> DatasetDiffReport {
    let (mut deltas, mut unchanged_columns) = (Vec::new(), 0usize);
    let sum_rows =
        |x: &DatasetXray| x.tables.iter().filter_map(|t| t.row_count).reduce(u64::saturating_add);

    if left.tables.len() == 1 && right.tables.len() == 1 {
        let (lt, rt) = (&left.tables[0], &right.tables[0]);
        let is_db = matches!(left.format.as_str(), "sqlite" | "duckdb")
            || matches!(right.format.as_str(), "sqlite" | "duckdb");
        if is_db && !lt.name.eq_ignore_ascii_case(&rt.name) {
            deltas.push(SchemaDelta::new(
                "renamed_table",
                &rt.name,
                format!("`{}` -> `{}`", lt.name, rt.name),
            ));
        }
        let pfx =
            if is_db && !rt.name.is_empty() { format!("{}.", rt.name) } else { String::new() };
        diff_column_sets(&pfx, &lt.columns, &rt.columns, &mut unchanged_columns, &mut deltas);
    } else {
        let lmap: HashMap<&str, &[ColumnXray]> =
            left.tables.iter().map(|t| (t.name.as_str(), t.columns.as_slice())).collect();
        let rmap: HashMap<&str, &[ColumnXray]> =
            right.tables.iter().map(|t| (t.name.as_str(), t.columns.as_slice())).collect();
        for t in &right.tables {
            if let Some(&lcols) = lmap.get(t.name.as_str()) {
                diff_column_sets(
                    &format!("{}.", t.name),
                    lcols,
                    &t.columns,
                    &mut unchanged_columns,
                    &mut deltas,
                );
            } else {
                let r = t.row_count.map_or_else(|| "?".into(), |n| n.to_string());
                let det = format!("new table ({} columns, {r} rows)", t.columns.len());
                deltas.push(SchemaDelta::new("added_table", &t.name, det));
            }
        }
        for t in left.tables.iter().filter(|t| !rmap.contains_key(t.name.as_str())) {
            let det = format!("table removed (had {} columns)", t.columns.len());
            deltas.push(SchemaDelta::new("removed_table", &t.name, det));
        }
    }

    for rh in right.hazards.iter().filter(|rh| {
        !left.hazards.iter().any(|lh| lh.code == rh.code && lh.location == rh.location)
    }) {
        deltas.push(SchemaDelta::new(
            "new_hazard",
            format!("{}:{}", rh.code, rh.location),
            &rh.message,
        ));
    }

    DatasetDiffReport {
        left_label: left.source_label.clone(),
        right_label: right.source_label.clone(),
        left_format: left.format.clone(),
        right_format: right.format.clone(),
        left_rows: sum_rows(left),
        right_rows: sum_rows(right),
        unchanged_columns,
        deltas,
    }
}

fn diff_column_sets(
    prefix: &str,
    lcols: &[ColumnXray],
    rcols: &[ColumnXray],
    unchanged: &mut usize,
    deltas: &mut Vec<SchemaDelta>,
) {
    let lmap: HashMap<&str, &ColumnXray> = lcols.iter().map(|c| (c.name.as_str(), c)).collect();
    let rmap: HashMap<&str, &ColumnXray> = rcols.iter().map(|c| (c.name.as_str(), c)).collect();

    for rc in rcols {
        let target = format!("{prefix}{}", rc.name);
        if let Some(&lc) = lmap.get(rc.name.as_str()) {
            let mut changed = false;
            if !lc.data_type.eq_ignore_ascii_case(&rc.data_type) {
                changed = true;
                let det = format!("`{}` -> `{}`", lc.data_type, rc.data_type);
                deltas.push(SchemaDelta::new("type_changed", &target, det));
            }
            if let (Some(lp), Some(rp)) = (lc.null_pct, rc.null_pct)
                && rp - lp >= 5.0
            {
                changed = true;
                let det = format!("null rate {lp:.1}% -> {rp:.1}% (+{:.1}pp)", rp - lp);
                deltas.push(SchemaDelta::new("null_spike", target, det));
            }
            *unchanged += usize::from(!changed);
        } else {
            deltas.push(SchemaDelta::new(
                "added_column",
                target,
                format!("type `{}`", rc.data_type),
            ));
        }
    }
    for lc in lcols.iter().filter(|c| !rmap.contains_key(c.name.as_str())) {
        deltas.push(SchemaDelta::new(
            "removed_column",
            format!("{prefix}{}", lc.name),
            format!("was `{}`", lc.data_type),
        ));
    }
}
