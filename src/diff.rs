//! Schema, row-count, null-rate, and hazard diff (`zpeek diff <old> <new>`).

use std::collections::HashMap;

use crate::sketch::{ColumnXray, DatasetXray};

#[derive(Clone, Debug)]
pub struct SchemaDelta {
    pub kind: &'static str, // "added_column", "removed_column", "type_changed", "null_spike", "new_hazard", "added_table", "removed_table"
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

pub fn diff_datasets(left: &DatasetXray, right: &DatasetXray) -> DatasetDiffReport {
    let mut deltas = Vec::new();
    let mut unchanged_columns = 0usize;

    let left_rows: Option<u64> =
        left.tables.iter().filter_map(|t| t.row_count).reduce(|a, b| a + b);
    let right_rows: Option<u64> =
        right.tables.iter().filter_map(|t| t.row_count).reduce(|a, b| a + b);

    // Compare single-dataset tables directly even when filenames differ (`v1.parquet` vs `v2.parquet`).
    if left.tables.len() == 1 && right.tables.len() == 1 {
        diff_column_sets(
            "",
            &left.tables[0].columns,
            &right.tables[0].columns,
            &mut unchanged_columns,
            &mut deltas,
        );
    } else {
        let mut lmap: HashMap<&str, &[ColumnXray]> = HashMap::new();
        for t in &left.tables {
            lmap.insert(t.name.as_str(), &t.columns);
        }
        let mut rmap: HashMap<&str, &[ColumnXray]> = HashMap::new();
        for t in &right.tables {
            rmap.insert(t.name.as_str(), &t.columns);
        }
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
                let row_lbl = t.row_count.map_or_else(|| "?".to_string(), |r| r.to_string());
                deltas.push(SchemaDelta {
                    kind: "added_table",
                    target: t.name.clone(),
                    detail: format!("new table ({} columns, {row_lbl} rows)", t.columns.len()),
                });
            }
        }
        for t in &left.tables {
            if !rmap.contains_key(t.name.as_str()) {
                deltas.push(SchemaDelta {
                    kind: "removed_table",
                    target: t.name.clone(),
                    detail: format!("table removed (had {} columns)", t.columns.len()),
                });
            }
        }
    }

    for rh in &right.hazards {
        if !left.hazards.iter().any(|lh| lh.code == rh.code && lh.location == rh.location) {
            deltas.push(SchemaDelta {
                kind: "new_hazard",
                target: format!("{}:{}", rh.code, rh.location),
                detail: rh.message.clone(),
            });
        }
    }

    DatasetDiffReport {
        left_label: left.source_label.clone(),
        right_label: right.source_label.clone(),
        left_format: left.format.clone(),
        right_format: right.format.clone(),
        left_rows,
        right_rows,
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
    let mut lmap: HashMap<&str, &ColumnXray> = HashMap::with_capacity(lcols.len());
    for c in lcols {
        lmap.insert(c.name.as_str(), c);
    }
    let mut rmap: HashMap<&str, &ColumnXray> = HashMap::with_capacity(rcols.len());
    for c in rcols {
        rmap.insert(c.name.as_str(), c);
    }

    for rc in rcols {
        if let Some(&lc) = lmap.get(rc.name.as_str()) {
            let mut changed = false;
            if !lc.data_type.eq_ignore_ascii_case(&rc.data_type) {
                changed = true;
                deltas.push(SchemaDelta {
                    kind: "type_changed",
                    target: format!("{prefix}{}", rc.name),
                    detail: format!("`{}` -> `{}`", lc.data_type, rc.data_type),
                });
            }
            if let (Some(lp), Some(rp)) = (lc.null_pct, rc.null_pct)
                && rp - lp >= 5.0
            {
                changed = true;
                deltas.push(SchemaDelta {
                    kind: "null_spike",
                    target: format!("{prefix}{}", rc.name),
                    detail: format!("null rate {:.1}% -> {:.1}% (+{:.1}pp)", lp, rp, rp - lp),
                });
            }
            if !changed {
                *unchanged += 1;
            }
        } else {
            deltas.push(SchemaDelta {
                kind: "added_column",
                target: format!("{prefix}{}", rc.name),
                detail: format!("type `{}`", rc.data_type),
            });
        }
    }

    for lc in lcols {
        if !rmap.contains_key(lc.name.as_str()) {
            deltas.push(SchemaDelta {
                kind: "removed_column",
                target: format!("{prefix}{}", lc.name),
                detail: format!("was `{}`", lc.data_type),
            });
        }
    }
}
