//! Unified dataset X-ray model (`DatasetXray`, `TableXray`, `ColumnXray`) and
//! `Hll10` HyperLogLog distinct-value sketch (`1,024` registers).

use crate::hazards::DataHazard;

#[derive(Clone)]
pub struct Hll10 {
    pub regs: [u8; 1024],
}

impl Default for Hll10 {
    fn default() -> Self {
        Self { regs: [0u8; 1024] }
    }
}

impl Hll10 {
    #[inline]
    pub fn insert_hash(&mut self, hash: u64) {
        let idx = (hash >> 54) as usize;
        let rem = (hash << 10) | (1u64 << 9);
        let rho = (rem.leading_zeros() as u8).saturating_add(1);
        if rho > self.regs[idx] {
            self.regs[idx] = rho;
        }
    }

    pub fn merge(&mut self, other: &Self) {
        for i in 0..1024 {
            if other.regs[i] > self.regs[i] {
                self.regs[i] = other.regs[i];
            }
        }
    }

    pub fn estimate(&self) -> u64 {
        const M: f64 = 1024.0;
        const ALPHA: f64 = 0.720_54;
        let mut sum = 0.0f64;
        let mut zeros = 0usize;
        for &r in &self.regs {
            sum += f64::exp2(-(r as f64));
            if r == 0 {
                zeros += 1;
            }
        }
        let raw = ALPHA * M * M / sum;
        let est = if raw <= 2.5 * M && zeros > 0 { M * (M / (zeros as f64)).ln() } else { raw };
        est.round() as u64
    }
}

#[derive(Clone, Debug)]
pub struct ColumnXray {
    pub name: String,
    pub data_type: String,
    pub physical_type: Option<String>,
    pub nullable: bool,
    pub is_primary_key: bool,
    pub codec: Option<String>,
    pub null_count: Option<u64>,
    pub null_pct: Option<f64>,
    pub approx_distinct: Option<u64>,
    pub min_val: Option<String>,
    pub max_val: Option<String>,
    pub compressed_bytes: Option<u64>,
    pub uncompressed_bytes: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct TableXray {
    pub name: String,
    pub kind: String, // "table", "view", "dataset", "partitioned_parquet"
    pub row_count: Option<u64>,
    pub row_count_exact: bool,
    pub row_groups_or_pages: Option<u64>,
    pub columns: Vec<ColumnXray>,
    pub indexes_or_fks: Vec<String>,
    pub sample_rows: Vec<Vec<String>>,
}

#[derive(Clone, Debug)]
pub struct DatasetXray {
    pub source_label: String,
    pub format: String, // "parquet", "parquet_dir", "sqlite", "duckdb", "arrow_ipc", "csv", "tsv", "psv", "jsonl"
    pub file_bytes: u64,
    pub uncompressed_bytes: Option<u64>,
    pub shard_count: usize,
    pub created_by: Option<String>,
    pub partition_keys: Vec<String>,
    pub cache_status: String,
    pub scan_mode: String, // "footer_zero_scan", "btree_zero_lock", "window_xray", "full_scan"
    pub tables: Vec<TableXray>,
    pub hazards: Vec<DataHazard>,
}

impl DatasetXray {
    pub fn primary_table(&self) -> Option<&TableXray> {
        self.tables.first()
    }
}
