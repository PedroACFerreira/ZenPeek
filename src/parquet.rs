//! Pure-Rust zero-scan Apache Parquet X-ray (`TCompactProtocol` Thrift footer reader +
//! bounded first-page `PLAIN`/`RLE_DICTIONARY` 3-row sample decoder + partitioned shard rollup).
//!
//! Reads ONLY the trailing `64 KiB` footer via `pread` (`< 1–3 ms` even on a `100 GiB` file)
//! plus at most one `<= 256 KiB` first-page probe per sampled column.

use std::{
    collections::{BTreeSet, HashMap},
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

use flate2::read::GzDecoder;

use crate::{
    hazards::DataHazard,
    sketch::{ColumnXray, DatasetXray, TableXray},
    sys::{
        check_umbrella_dir, clamp_cell_str, le_i32, le_i64, le_u32, open_regular_ro, pread_full,
    },
};

const MAX_FOOTER_BYTES: usize = 4 * 1024 * 1024;
const INITIAL_TAIL_PROBE: usize = 64 * 1024;
const MAX_SAMPLE_COLS: usize = 16;
const MAX_PAGE_PROBE_BYTES: usize = 256 * 1024;
const MAX_SCHEMA_ELEMS: usize = 4096;
const STAT_RAW_CAP: usize = 136;

static LARGE_FOOTER_BUF: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());

fn release_large_footer_buf() {
    let mut g = LARGE_FOOTER_BUF.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    *g = Vec::new();
}

#[derive(Clone, Debug, Default)]
struct RawSchemaElem {
    phys_type: Option<i32>,
    type_length: Option<i32>,
    repetition: Option<i32>,
    name: String,
    num_children: Option<i32>,
    converted_type: Option<i32>,
    scale: Option<i32>,
    precision: Option<i32>,
    logical_label: Option<String>,
}

#[derive(Clone, Debug)]
struct LeafColSchema {
    path_dotted: String,
    phys_type: i32,
    type_length: i32,
    nullable: bool,
    max_def_level: u16,
    max_rep_level: u16,
    display_type: String,
    scale: i32,
}

#[derive(Clone, Copy, Debug, Default)]
struct Rg0SampleChunk {
    codec: i32,
    data_page_off: Option<i64>,
    dict_page_off: Option<i64>,
}

#[derive(Clone, Default)]
struct ColStatAcc {
    val_sum: u64,
    null_sum: u64,
    has_null: bool,
    null_invalid: bool,
    distinct_max: Option<u64>,
    comp_sum: u64,
    uncomp_sum: u64,
    codec_id: Option<i8>,
    min_raw: Option<Box<[u8]>>,
    max_raw: Option<Box<[u8]>>,
    min_capped: bool,
    max_capped: bool,
    min_orig_len: Option<u32>,
    max_orig_len: Option<u32>,
    min_invalid: bool,
    max_invalid: bool,
}

struct StreamingFooterSummary {
    leaves: Vec<LeafColSchema>,
    accs: Vec<ColStatAcc>,
    num_rows: u64,
    row_group_count: usize,
    created_by: Option<String>,
    rg0_chunks: Vec<Option<Rg0SampleChunk>>,
}

struct ShardOk {
    leaves: Vec<LeafColSchema>,
    accs: Vec<ColStatAcc>,
    orig_col_count: usize,
    merged_in_place: bool,
    schema_drifted: bool,
    num_rows: u64,
    row_group_count: u64,
    created_by: Option<String>,
    sample_rows: Vec<Vec<String>>,
}

struct ShardInspection {
    file_bytes: u64,
    hazards: Vec<DataHazard>,
    ok: Option<ShardOk>,
}

pub fn xray_parquet_file(path: &Path) -> io::Result<DatasetXray> {
    let mut tail_buf = Vec::with_capacity(INITIAL_TAIL_PROBE);
    xray_parquet_file_inner(path, true, &mut tail_buf)
}

fn inspect_parquet_shard(
    path: &Path,
    decode_samples: bool,
    in_place: Option<(&[LeafColSchema], &mut [ColStatAcc])>,
    tail: &mut Vec<u8>,
) -> io::Result<ShardInspection> {
    let (file, stamp) = open_regular_ro(path)?;
    let mut hazards = Vec::new();
    if stamp.size < 12 {
        hazards.push(DataHazard::err(
            "TRUNCATED_TRAILER",
            "file",
            format!(
                "Parquet file is only {} bytes (minimum valid Parquet is 12 bytes)",
                stamp.size
            ),
        ));
        return Ok(ShardInspection { file_bytes: stamp.size, hazards, ok: None });
    }

    let probe_len = (stamp.size.min(16 * 1024)) as usize;
    let probe_off = stamp.size - probe_len as u64;
    tail.resize(probe_len, 0);
    let got = pread_full(&file, &mut tail[..probe_len], probe_off)?;
    let head_ok = if probe_off == 0 {
        got >= 4 && &tail[0..4] == b"PAR1"
    } else {
        let mut magic_head = [0u8; 4];
        pread_full(&file, &mut magic_head, 0)? >= 4 && &magic_head == b"PAR1"
    };
    if !head_ok {
        hazards.push(DataHazard::err(
            "TRUNCATED_TRAILER",
            "offset:0",
            "missing leading `PAR1` magic bytes",
        ));
    }
    if got < 8 || &tail[got - 4..got] != b"PAR1" {
        if tail.get(got.saturating_sub(4)..got) == Some(b"PARE") {
            hazards.push(DataHazard::err(
                "ENCRYPTED_PARQUET",
                "trailer",
                "Parquet Modular Encryption (`PARE`) detected — key required to read footer",
            ));
        } else {
            hazards.push(DataHazard::err(
                "TRUNCATED_TRAILER",
                format!("offset:{}", stamp.size.saturating_sub(4)),
                "missing trailing `PAR1` magic — incomplete or crashed Parquet write",
            ));
        }
        return Ok(ShardInspection { file_bytes: stamp.size, hazards, ok: None });
    }

    let footer_len = le_u32(tail, got - 8) as usize;
    if footer_len == 0 || footer_len > MAX_FOOTER_BYTES || (footer_len as u64) + 8 > stamp.size {
        hazards.push(DataHazard::err(
            "TRUNCATED_TRAILER",
            "footer_len",
            format!(
                "corrupt Parquet footer length ({footer_len} bytes vs file size {})",
                stamp.size
            ),
        ));
        return Ok(ShardInspection { file_bytes: stamp.size, hazards, ok: None });
    }

    // Reuse a single shared buffer across all workers for footers exceeding the 16 KiB tail probe
    // so multi-MB wide-schema footers never allocate per-thread glibc arena blocks!
    let sample_leaves_ref = in_place.as_ref().map(|(bl, _)| *bl);
    let parsed_res = if footer_len + 8 <= got {
        parse_and_aggregate_footer_into(
            &tail[got - 8 - footer_len..got - 8],
            decode_samples,
            in_place,
        )
    } else {
        let mut shared = LARGE_FOOTER_BUF.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if shared.len() < footer_len {
            shared.resize(footer_len, 0);
        }
        let f_off = stamp.size - 8 - footer_len as u64;
        let n = pread_full(&file, &mut shared[..footer_len], f_off)?;
        if n < footer_len {
            drop(shared);
            hazards.push(DataHazard::err(
                "TRUNCATED_TRAILER",
                "footer",
                "short read on Parquet FileMetaData footer",
            ));
            return Ok(ShardInspection { file_bytes: stamp.size, hazards, ok: None });
        }
        parse_and_aggregate_footer_into(&shared[..footer_len], decode_samples, in_place)
    };
    let (summary, orig_col_count, merged_in_place, schema_drifted) = match parsed_res {
        Ok(s) => s,
        Err(msg) => {
            hazards.push(DataHazard::err("CORRUPT_FOOTER", "FileMetaData", msg));
            return Ok(ShardInspection { file_bytes: stamp.size, hazards, ok: None });
        }
    };

    let sample_rows = if decode_samples && summary.num_rows > 0 {
        let sl = if merged_in_place {
            sample_leaves_ref.unwrap_or(&summary.leaves)
        } else {
            &summary.leaves
        };
        decode_sample_rows(
            &file,
            stamp.size,
            sl,
            summary.num_rows,
            &summary.rg0_chunks,
            &mut hazards,
        )
    } else {
        Vec::new()
    };

    Ok(ShardInspection {
        file_bytes: stamp.size,
        hazards,
        ok: Some(ShardOk {
            leaves: summary.leaves,
            accs: summary.accs,
            orig_col_count,
            merged_in_place,
            schema_drifted,
            num_rows: summary.num_rows,
            row_group_count: summary.row_group_count as u64,
            created_by: summary.created_by,
            sample_rows,
        }),
    })
}

fn xray_parquet_file_inner(
    path: &Path,
    decode_samples: bool,
    tail: &mut Vec<u8>,
) -> io::Result<DatasetXray> {
    let ins = inspect_parquet_shard(path, decode_samples, None, tail)?;
    let Some(ok) = ins.ok else {
        release_large_footer_buf();
        return Ok(empty_corrupt_parquet(path, ins.file_bytes, ins.hazards));
    };
    release_large_footer_buf();
    let (columns, total_comp, total_uncomp) =
        finalize_parquet_columns(ok.leaves, ok.accs, ok.num_rows);
    let table_name = path.file_stem().and_then(|s| s.to_str()).unwrap_or("parquet").to_string();

    Ok(DatasetXray {
        source_label: path.display().to_string(),
        format: "parquet".to_string(),
        file_bytes: ins.file_bytes,
        uncompressed_bytes: (total_uncomp > 0).then_some(total_uncomp),
        shard_count: 1,
        created_by: ok.created_by,
        partition_keys: extract_hive_partitions(path),
        cache_status: "miss".to_string(),
        scan_mode: "footer_zero_scan".to_string(),
        tables: vec![TableXray {
            name: table_name,
            kind: "dataset".to_string(),
            row_count: Some(ok.num_rows),
            row_count_exact: true,
            row_groups_or_pages: Some(ok.row_group_count),
            columns,
            indexes_or_fks: if total_comp > 0 && total_uncomp > 0 {
                vec![format!(
                    "compression_ratio={:.2}x ({} row_groups)",
                    total_uncomp as f64 / (total_comp.max(1) as f64),
                    ok.row_group_count
                )]
            } else {
                Vec::new()
            },
            sample_rows: ok.sample_rows,
        }],
        hazards: ins.hazards,
    })
}

fn peek_parquet_footer_len(path: &Path) -> Option<usize> {
    let (file, stamp) = open_regular_ro(path).ok()?;
    if stamp.size < 12 {
        return None;
    }
    let mut tr = [0u8; 8];
    if pread_full(&file, &mut tr, stamp.size - 8).ok()? < 8 || &tr[4..8] != b"PAR1" {
        return None;
    }
    Some(le_u32(&tr, 0) as usize)
}

/// Rolls up a directory of partitioned `.parquet` shards (`dir/**/*.parquet`) via footer-only `pread`
/// and flags cross-shard schema drift (`SCHEMA_DRIFT`).
pub fn xray_parquet_directory(dir: &Path) -> io::Result<DatasetXray> {
    check_umbrella_dir(dir, None)
        .map_err(|m| io::Error::new(io::ErrorKind::PermissionDenied, m))?;
    let mut shards = Vec::new();
    let mut cap_truncated = false;
    collect_parquet_shards(dir, 0, &mut shards, &mut cap_truncated)?;
    shards.sort();

    if shards.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no `.parquet` dataset files found inside '{}'", dir.display()),
        ));
    }

    #[derive(Default)]
    struct ShardFold {
        file_bytes: u64,
        rows: u64,
        rgs: u64,
        shards_ok: usize,
        had_corrupt_shard: bool,
        part_keys: BTreeSet<String>,
        hazards: Vec<DataHazard>,
        base_leaves: Option<Vec<LeafColSchema>>,
        base_accs: Vec<ColStatAcc>,
        sample_rows: Vec<Vec<String>>,
        created_by: Option<String>,
    }

    impl ShardFold {
        fn absorb(&mut self, shard_path: &Path, ins: ShardInspection) {
            for pk in extract_hive_partitions(shard_path) {
                if let Some((k, _)) = pk.split_once('=') {
                    self.part_keys.insert(k.to_string());
                }
            }
            self.file_bytes += ins.file_bytes;
            if ins.hazards.iter().any(|h| h.severity == "error") {
                self.had_corrupt_shard = true;
            }
            for hz in ins.hazards {
                if self.hazards.len() < 16 {
                    self.hazards.push(DataHazard {
                        location: format!(
                            "{}:{}",
                            shard_path.file_name().and_then(|n| n.to_str()).unwrap_or("shard"),
                            hz.location
                        ),
                        ..hz
                    });
                }
            }
            let Some(ok) = ins.ok else {
                self.had_corrupt_shard = true;
                return;
            };
            self.rows += ok.num_rows;
            self.rgs += ok.row_group_count;
            if self.created_by.is_none() {
                self.created_by = ok.created_by;
            }
            self.shards_ok += 1;
            if ok.merged_in_place {
                if ok.schema_drifted
                    && self.hazards.iter().filter(|h| h.code == "SCHEMA_DRIFT").count() < 5
                {
                    self.hazards.push(DataHazard::warn(
                        "SCHEMA_DRIFT",
                        shard_path.file_name().and_then(|s| s.to_str()).unwrap_or("shard"),
                        format!(
                            "shard schema ({} cols) differs from first shard ({} cols)",
                            ok.orig_col_count,
                            self.base_leaves.as_ref().map_or(0, Vec::len)
                        ),
                    ));
                }
                if self.sample_rows.is_empty() && !ok.sample_rows.is_empty() {
                    self.sample_rows = ok.sample_rows;
                }
                return;
            }
            match &self.base_leaves {
                None => {
                    if self.sample_rows.is_empty() && !ok.sample_rows.is_empty() {
                        self.sample_rows = ok.sample_rows;
                    }
                    self.base_leaves = Some(ok.leaves);
                    self.base_accs = ok.accs;
                }
                Some(bleaves) => {
                    let exact_schema = bleaves.len() == ok.orig_col_count
                        && bleaves.len() == ok.leaves.len()
                        && bleaves.iter().zip(&ok.leaves).all(|(a, b)| {
                            a.path_dotted == b.path_dotted
                                && a.display_type == b.display_type
                                && a.phys_type == b.phys_type
                                && a.scale == b.scale
                        });
                    if exact_schema {
                        if self.sample_rows.is_empty() && !ok.sample_rows.is_empty() {
                            self.sample_rows = ok.sample_rows;
                        }
                        for ((bl, dst), src) in bleaves.iter().zip(&mut self.base_accs).zip(ok.accs)
                        {
                            merge_col_stat_acc(dst, src, bl);
                        }
                    } else {
                        let sig_differs = bleaves.len() != ok.orig_col_count
                            || bleaves.len() != ok.leaves.len()
                            || bleaves.iter().zip(&ok.leaves).any(|(a, b)| {
                                a.path_dotted != b.path_dotted || a.display_type != b.display_type
                            });
                        if sig_differs
                            && self.hazards.iter().filter(|h| h.code == "SCHEMA_DRIFT").count() < 5
                        {
                            self.hazards.push(DataHazard::warn(
                                "SCHEMA_DRIFT",
                                shard_path.file_name().and_then(|s| s.to_str()).unwrap_or("shard"),
                                format!(
                                    "shard schema ({} cols) differs from first shard ({} cols)",
                                    ok.orig_col_count,
                                    bleaves.len()
                                ),
                            ));
                        }
                        let mut ok_accs = ok.accs;
                        let other_idx: Option<HashMap<&str, usize>> =
                            (bleaves.len() > 8).then(|| {
                                ok.leaves
                                    .iter()
                                    .enumerate()
                                    .map(|(i, l)| (l.path_dotted.as_str(), i))
                                    .collect()
                            });
                        for (idx, bl) in bleaves.iter().enumerate() {
                            let dst = &mut self.base_accs[idx];
                            let found_i = match &other_idx {
                                Some(m) => m.get(bl.path_dotted.as_str()).copied(),
                                None => {
                                    ok.leaves.iter().position(|l| l.path_dotted == bl.path_dotted)
                                }
                            };
                            if let Some(oi) = found_i {
                                let ol = &ok.leaves[oi];
                                let src = core::mem::take(&mut ok_accs[oi]);
                                if ol.phys_type == bl.phys_type
                                    && ol.display_type == bl.display_type
                                    && ol.scale == bl.scale
                                {
                                    merge_col_stat_acc(dst, src, bl);
                                } else {
                                    dst.val_sum += src.val_sum;
                                    dst.null_sum += src.null_sum;
                                    dst.has_null |= src.has_null;
                                    dst.null_invalid |= src.null_invalid;
                                    dst.comp_sum += src.comp_sum;
                                    dst.uncomp_sum += src.uncomp_sum;
                                    let src_has_non_null = src.val_sum > 0
                                        && !(src.has_null
                                            && !src.null_invalid
                                            && src.null_sum == src.val_sum);
                                    if ok.num_rows > 0 && src_has_non_null {
                                        dst.min_invalid = true;
                                        dst.max_invalid = true;
                                    }
                                }
                            } else if ok.num_rows > 0 {
                                dst.null_invalid = true;
                            }
                        }
                    }
                }
            }
        }

        fn merge(&mut self, other: Self) {
            self.file_bytes += other.file_bytes;
            self.rows += other.rows;
            self.rgs += other.rgs;
            self.had_corrupt_shard |= other.had_corrupt_shard;
            self.part_keys.extend(other.part_keys);
            if self.created_by.is_none() {
                self.created_by = other.created_by;
            }
            for hz in other.hazards {
                if self.hazards.len() < 16
                    && (hz.code != "SCHEMA_DRIFT"
                        || self.hazards.iter().filter(|h| h.code == "SCHEMA_DRIFT").count() < 5)
                {
                    self.hazards.push(hz);
                }
            }
            if other.shards_ok == 0 {
                return;
            }
            if self.base_leaves.is_none() {
                self.shards_ok = other.shards_ok;
                self.base_leaves = other.base_leaves;
                self.base_accs = other.base_accs;
                if self.sample_rows.is_empty() {
                    self.sample_rows = other.sample_rows;
                }
                return;
            }
            self.shards_ok += other.shards_ok;
            if self.sample_rows.is_empty() && !other.sample_rows.is_empty() {
                self.sample_rows = other.sample_rows;
            }
            if let Some(ref bleaves) = self.base_leaves {
                for ((bl, dst), src) in bleaves.iter().zip(&mut self.base_accs).zip(other.base_accs)
                {
                    merge_col_stat_acc(dst, src, bl);
                }
            }
        }
        fn inspect_and_absorb(
            &mut self,
            sp: &Path,
            need_samples: bool,
            tail: &mut Vec<u8>,
        ) -> io::Result<()> {
            let ins = match &self.base_leaves {
                Some(bl) => {
                    inspect_parquet_shard(sp, need_samples, Some((bl, &mut self.base_accs)), tail)?
                }
                None => inspect_parquet_shard(sp, need_samples, None, tail)?,
            };
            self.absorb(sp, ins);
            Ok(())
        }
    }

    let mut acc = ShardFold::default();
    let mut tail0 = Vec::with_capacity(INITIAL_TAIL_PROBE);
    // Advance sequentially until we have BOTH a baseline schema AND sample rows from the first non-empty shard
    // (capped at 16 non-corrupt empty shards so a 1,000-empty-shard prefix still parallelizes).
    let mut rest_start = 0usize;
    while rest_start < shards.len() && (acc.base_leaves.is_none() || acc.sample_rows.is_empty()) {
        let need_samples = acc.sample_rows.is_empty();
        acc.inspect_and_absorb(&shards[rest_start], need_samples, &mut tail0)?;
        rest_start += 1;
        if acc.base_leaves.is_some() && acc.shards_ok >= 16 {
            break;
        }
    }

    let rest = &shards[rest_start..];
    let sample_step = (rest.len() / 64).max(1);
    let any_sampled_large_footer = rest
        .iter()
        .step_by(sample_step)
        .any(|p| peek_parquet_footer_len(p).is_some_and(|flen| flen > 128 * 1024));
    let wide_shard =
        acc.base_leaves.as_ref().is_some_and(|c| c.len() > 256) || any_sampled_large_footer;
    if rest.len() < 8 || wide_shard {
        for sp in rest {
            let need_samples = acc.sample_rows.is_empty();
            acc.inspect_and_absorb(sp, need_samples, &mut tail0)?;
        }
    } else {
        let seed_leaves = acc.base_leaves.clone();
        let seed_ncols = seed_leaves.as_ref().map_or(0, Vec::len);
        let workers_need_samples = acc.sample_rows.is_empty();
        let n_workers = crate::sys::effective_worker_threads(8, rest.len().div_ceil(4).max(1));
        let chunk_sz = rest.len().div_ceil(n_workers);
        let mut worker_outs: Vec<io::Result<ShardFold>> = Vec::with_capacity(n_workers);
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(n_workers);
            for slice in rest.chunks(chunk_sz) {
                let w_leaves = seed_leaves.clone();
                match std::thread::Builder::new().stack_size(512 * 1024).spawn_scoped(
                    scope,
                    move || -> io::Result<ShardFold> {
                        let mut tbuf = Vec::with_capacity(INITIAL_TAIL_PROBE);
                        let mut fold = ShardFold {
                            base_leaves: w_leaves,
                            base_accs: vec![ColStatAcc::default(); seed_ncols],
                            ..Default::default()
                        };
                        for sp in slice {
                            let want_samples = workers_need_samples && fold.sample_rows.is_empty();
                            fold.inspect_and_absorb(sp, want_samples, &mut tbuf)?;
                        }
                        Ok(fold)
                    },
                ) {
                    Ok(h) => handles.push(h),
                    Err(_) => {
                        let mut fold = ShardFold {
                            base_leaves: seed_leaves.clone(),
                            base_accs: vec![ColStatAcc::default(); seed_ncols],
                            ..Default::default()
                        };
                        let mut tbuf = Vec::with_capacity(INITIAL_TAIL_PROBE);
                        let res = (|| -> io::Result<ShardFold> {
                            for sp in slice {
                                let want_samples =
                                    workers_need_samples && fold.sample_rows.is_empty();
                                fold.inspect_and_absorb(sp, want_samples, &mut tbuf)?;
                            }
                            Ok(fold)
                        })();
                        worker_outs.push(res);
                    }
                }
            }
            for h in handles {
                worker_outs.push(
                    h.join()
                        .unwrap_or_else(|_| Err(io::Error::other("zpeek shard worker panicked"))),
                );
            }
        });
        for wo in worker_outs {
            acc.merge(wo?);
        }
    }

    if cap_truncated {
        acc.hazards.push(DataHazard::warn(
            "TRUNCATED_SHARDS",
            "directory",
            "directory exceeds 4,096 shards or 6 nested partition levels — row count reflects inspected prefix",
        ));
    }

    release_large_footer_buf();
    let (cols, _total_comp, total_uncomp) = match acc.base_leaves {
        Some(bleaves) => finalize_parquet_columns(bleaves, acc.base_accs, acc.rows),
        None => (Vec::new(), 0, 0),
    };

    Ok(DatasetXray {
        source_label: format!("{} ({} shards)", dir.display(), shards.len()),
        format: "parquet_dir".to_string(),
        file_bytes: acc.file_bytes,
        uncompressed_bytes: (total_uncomp > 0).then_some(total_uncomp),
        shard_count: shards.len(),
        created_by: acc.created_by,
        partition_keys: acc.part_keys.into_iter().collect(),
        cache_status: "dir_footer_rollup".to_string(),
        scan_mode: "footer_zero_scan".to_string(),
        tables: vec![TableXray {
            name: dir.file_name().and_then(|s| s.to_str()).unwrap_or("dataset").to_string(),
            kind: "partitioned_parquet".to_string(),
            row_count: Some(acc.rows),
            row_count_exact: !cap_truncated && !acc.had_corrupt_shard,
            row_groups_or_pages: Some(acc.rgs),
            columns: cols,
            indexes_or_fks: vec![format!("{} parquet shards", shards.len())],
            sample_rows: acc.sample_rows,
        }],
        hazards: acc.hazards,
    })
}

fn collect_parquet_shards(
    dir: &Path,
    depth: usize,
    out: &mut Vec<PathBuf>,
    cap_truncated: &mut bool,
) -> io::Result<()> {
    if depth > 6 || out.len() >= 4096 {
        *cap_truncated = true;
        return Ok(());
    }
    for ent in fs::read_dir(dir)?.flatten() {
        if out.len() >= 4096 {
            *cap_truncated = true;
            return Ok(());
        }
        let Ok(ft) = ent.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let p = ent.path();
        if ft.is_dir() {
            let name = ent.file_name();
            if name.to_str().is_some_and(|s| s.starts_with('.')) {
                continue;
            }
            let _ = collect_parquet_shards(&p, depth + 1, out, cap_truncated);
        } else if ft.is_file()
            && p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("parquet") || e.eq_ignore_ascii_case("pq"))
        {
            out.push(p);
        }
    }
    Ok(())
}

fn extract_hive_partitions(path: &Path) -> Vec<String> {
    let mut parts = Vec::new();
    for comp in path.components() {
        if let Some(s) = comp.as_os_str().to_str()
            && let Some((k, v)) = s.split_once('=')
            && !k.is_empty()
            && !v.is_empty()
            && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            parts.push(s.to_string());
        }
    }
    parts
}

fn empty_corrupt_parquet(path: &Path, size: u64, hazards: Vec<DataHazard>) -> DatasetXray {
    DatasetXray {
        source_label: path.display().to_string(),
        format: "parquet".to_string(),
        file_bytes: size,
        uncompressed_bytes: None,
        shard_count: 1,
        created_by: None,
        partition_keys: Vec::new(),
        cache_status: "none".to_string(),
        scan_mode: "footer_zero_scan".to_string(),
        tables: Vec::new(),
        hazards,
    }
}

fn flatten_parquet_schema(elems: &[RawSchemaElem]) -> Vec<LeafColSchema> {
    if elems.len() <= 1 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut idx = 1usize; // skip root `SchemaElement[0]`
    let root_children = (elems[0].num_children.unwrap_or((elems.len() - 1) as i32).max(0) as usize)
        .min(elems.len());
    let mut path_stack = Vec::new();
    for _ in 0..root_children {
        if idx >= elems.len() {
            break;
        }
        walk_schema_node(elems, &mut idx, &mut path_stack, 0, 0, &mut out, 0);
    }
    out
}

fn walk_schema_node(
    elems: &[RawSchemaElem],
    idx: &mut usize,
    stack: &mut Vec<String>,
    parent_def: u16,
    parent_rep: u16,
    out: &mut Vec<LeafColSchema>,
    depth: usize,
) {
    if *idx >= elems.len() || depth > 24 || out.len() >= MAX_SCHEMA_ELEMS {
        return;
    }
    let cur = &elems[*idx];
    *idx += 1;
    // Parquet FieldRepetitionType: 0 = REQUIRED, 1 = OPTIONAL, 2 = REPEATED
    let rep = cur.repetition.unwrap_or(1);
    let def_lv = parent_def + u16::from(rep != 0);
    let rep_lv = parent_rep + u16::from(rep == 2);
    let nullable = def_lv > 0;
    stack.push(cur.name.clone());

    if let Some(nc) = cur.num_children.filter(|&n| n > 0 && cur.phys_type.is_none()) {
        let cap = (nc as usize).min(elems.len().saturating_sub(*idx));
        for _ in 0..cap {
            if *idx >= elems.len() {
                break;
            }
            walk_schema_node(elems, idx, stack, def_lv, rep_lv, out, depth + 1);
        }
    } else {
        let phys = cur.phys_type.unwrap_or(6);
        let disp = format_parquet_type(
            phys,
            cur.type_length.unwrap_or(0),
            cur.converted_type,
            cur.scale.unwrap_or(0),
            cur.precision.unwrap_or(0),
            cur.logical_label.as_deref(),
        );
        out.push(LeafColSchema {
            path_dotted: stack.join("."),
            phys_type: phys,
            type_length: cur.type_length.unwrap_or(0),
            nullable,
            max_def_level: def_lv,
            max_rep_level: rep_lv,
            display_type: disp,
            scale: cur.scale.unwrap_or(0),
        });
    }
    stack.pop();
}

fn phys_type_name(t: i32) -> &'static str {
    match t {
        0 => "BOOLEAN",
        1 => "INT32",
        2 => "INT64",
        3 => "INT96",
        4 => "FLOAT",
        5 => "DOUBLE",
        6 => "BYTE_ARRAY",
        7 => "FIXED_LEN_BYTE_ARRAY",
        _ => "UNKNOWN",
    }
}

fn codec_name(c: i32) -> &'static str {
    match c {
        0 => "UNCOMPRESSED",
        1 => "SNAPPY",
        2 => "GZIP",
        3 => "LZO",
        4 => "BROTLI",
        5 => "LZ4",
        6 => "ZSTD",
        7 => "LZ4_RAW",
        _ => "OTHER",
    }
}

fn format_parquet_type(
    phys: i32,
    type_len: i32,
    conv: Option<i32>,
    scale: i32,
    prec: i32,
    logical: Option<&str>,
) -> String {
    if let Some(l) = logical {
        return l.to_string();
    }
    if let Some(ct) = conv {
        return match ct {
            0 => "utf8".to_string(),
            5 => format!("decimal({prec},{scale})"),
            6 => "date32".to_string(),
            7 => "time32_ms".to_string(),
            8 => "time64_us".to_string(),
            9 => "timestamp_ms".to_string(),
            10 => "timestamp_us".to_string(),
            11 => "uint8".to_string(),
            12 => "uint16".to_string(),
            13 => "uint32".to_string(),
            14 => "uint64".to_string(),
            15 => "int8".to_string(),
            16 => "int16".to_string(),
            17 => "int32".to_string(),
            18 => "int64".to_string(),
            19 => "json".to_string(),
            _ => phys_type_name(phys).to_ascii_lowercase(),
        };
    }
    match phys {
        0 => "bool".to_string(),
        1 => "int32".to_string(),
        2 => "int64".to_string(),
        3 => "int96_ts".to_string(),
        4 => "float32".to_string(),
        5 => "float64".to_string(),
        6 => "binary".to_string(),
        7 => format!("fixed_binary[{type_len}]"),
        _ => "unknown".to_string(),
    }
}

fn finalize_parquet_columns(
    leaves: Vec<LeafColSchema>,
    accs: Vec<ColStatAcc>,
    num_rows: u64,
) -> (Vec<ColumnXray>, u64, u64) {
    let mut cols = Vec::with_capacity(leaves.len());
    let mut grand_comp = 0u64;
    let mut grand_uncomp = 0u64;

    for (leaf, ac) in leaves.into_iter().zip(accs) {
        grand_comp += ac.comp_sum;
        grand_uncomp += ac.uncomp_sum;
        let has_exact_nulls = ac.has_null && !ac.null_invalid;
        let denom = ac.val_sum.max(num_rows);
        let null_pct = if has_exact_nulls && denom > 0 {
            Some(((ac.null_sum as f64 * 100.0) / (denom as f64)).min(100.0))
        } else {
            None
        };
        let min_val = (!ac.min_invalid)
            .then(|| {
                ac.min_raw.as_deref().and_then(|b| {
                    format_parquet_stat_value_ex(&leaf, b, ac.min_capped, ac.min_orig_len)
                })
            })
            .flatten();
        let max_val = (!ac.max_invalid)
            .then(|| {
                ac.max_raw.as_deref().and_then(|b| {
                    format_parquet_stat_value_ex(&leaf, b, ac.max_capped, ac.max_orig_len)
                })
            })
            .flatten();
        drop(ac.min_raw);
        drop(ac.max_raw);
        cols.push(ColumnXray {
            name: leaf.path_dotted,
            data_type: leaf.display_type,
            physical_type: Some(phys_type_name(leaf.phys_type).to_string()),
            nullable: leaf.nullable,
            is_primary_key: false,
            codec: ac.codec_id.map(|c| codec_name(i32::from(c)).to_string()),
            null_count: has_exact_nulls.then_some(ac.null_sum),
            null_pct,
            approx_distinct: ac.distinct_max,
            min_val,
            max_val,
            compressed_bytes: (ac.comp_sum > 0).then_some(ac.comp_sum),
            uncompressed_bytes: (ac.uncomp_sum > 0).then_some(ac.uncomp_sum),
        });
    }

    (cols, grand_comp, grand_uncomp)
}

fn update_min_stat(
    ac: &mut ColStatAcc,
    leaf: &LeafColSchema,
    mn: &[u8],
    already_capped: bool,
    orig_len: Option<u32>,
) {
    if (leaf.phys_type != 6 && leaf.phys_type != 7 && mn.len() > 256)
        || (leaf.display_type.starts_with("decimal(") && mn.len() > 16)
    {
        ac.min_invalid = true;
        return;
    }
    let (cand_capped, cand, cand_orig) = if mn.len() > STAT_RAW_CAP {
        (true, &mn[..STAT_RAW_CAP], Some(mn.len().min(u32::MAX as usize) as u32))
    } else {
        (already_capped, mn, orig_len)
    };
    if let Some(ref cur) = ac.min_raw {
        let ord = if cand_capped || ac.min_capped {
            (cand, cand_capped).cmp(&(cur.as_ref(), ac.min_capped))
        } else {
            compare_stat_bytes(leaf, cand, cur)
        };
        match ord {
            core::cmp::Ordering::Less => {
                ac.min_raw = Some(cand.into());
                ac.min_capped = cand_capped;
                ac.min_orig_len = cand_orig;
            }
            core::cmp::Ordering::Equal
                if cand_capped && ac.min_capped && ac.min_orig_len != cand_orig =>
            {
                ac.min_orig_len = None;
            }
            _ => {}
        }
    } else {
        ac.min_raw = Some(cand.into());
        ac.min_capped = cand_capped;
        ac.min_orig_len = cand_orig;
    }
}

fn update_max_stat(
    ac: &mut ColStatAcc,
    leaf: &LeafColSchema,
    mx: &[u8],
    already_capped: bool,
    orig_len: Option<u32>,
) {
    if (leaf.phys_type != 6 && leaf.phys_type != 7 && mx.len() > 256)
        || (leaf.display_type.starts_with("decimal(") && mx.len() > 16)
    {
        ac.max_invalid = true;
        return;
    }
    let (cand_capped, cand, cand_orig) = if mx.len() > STAT_RAW_CAP {
        (true, &mx[..STAT_RAW_CAP], Some(mx.len().min(u32::MAX as usize) as u32))
    } else {
        (already_capped, mx, orig_len)
    };
    if let Some(ref cur) = ac.max_raw {
        let ord = if cand_capped || ac.max_capped {
            (cand, cand_capped).cmp(&(cur.as_ref(), ac.max_capped))
        } else {
            compare_stat_bytes(leaf, cand, cur)
        };
        match ord {
            core::cmp::Ordering::Greater => {
                ac.max_raw = Some(cand.into());
                ac.max_capped = cand_capped;
                ac.max_orig_len = cand_orig;
            }
            core::cmp::Ordering::Equal
                if cand_capped && ac.max_capped && ac.max_orig_len != cand_orig =>
            {
                ac.max_orig_len = None;
            }
            _ => {}
        }
    } else {
        ac.max_raw = Some(cand.into());
        ac.max_capped = cand_capped;
        ac.max_orig_len = cand_orig;
    }
}

fn merge_col_stat_acc(dst: &mut ColStatAcc, src: ColStatAcc, leaf: &LeafColSchema) {
    dst.val_sum += src.val_sum;
    dst.null_sum += src.null_sum;
    dst.has_null |= src.has_null;
    dst.null_invalid |= src.null_invalid;
    dst.min_invalid |= src.min_invalid;
    dst.max_invalid |= src.max_invalid;
    dst.comp_sum += src.comp_sum;
    dst.uncomp_sum += src.uncomp_sum;
    if dst.codec_id.is_none() {
        dst.codec_id = src.codec_id;
    }
    if let Some(dc) = src.distinct_max {
        dst.distinct_max = Some(dst.distinct_max.map_or(dc, |c| c.max(dc)));
    }
    if let Some(mn) = src.min_raw {
        update_min_stat(dst, leaf, &mn, src.min_capped, src.min_orig_len);
    }
    if let Some(mx) = src.max_raw {
        update_max_stat(dst, leaf, &mx, src.max_capped, src.max_orig_len);
    }
}

fn signed_be_i128(b: &[u8]) -> i128 {
    let mut acc: i128 = if b.first().is_some_and(|x| x & 0x80 != 0) { -1 } else { 0 };
    for &byte in b {
        acc = (acc << 8) | i128::from(byte);
    }
    acc
}

fn compare_stat_bytes(leaf: &LeafColSchema, a: &[u8], b: &[u8]) -> core::cmp::Ordering {
    match leaf.phys_type {
        1 if a.len() == 4 && b.len() == 4 => {
            if leaf.display_type.starts_with("uint") {
                le_u32(a, 0).cmp(&le_u32(b, 0))
            } else {
                le_i32(a, 0).cmp(&le_i32(b, 0))
            }
        }
        2 if a.len() == 8 && b.len() == 8 => {
            if leaf.display_type.starts_with("uint") {
                crate::sys::le_u64(a, 0).cmp(&crate::sys::le_u64(b, 0))
            } else {
                le_i64(a, 0).cmp(&le_i64(b, 0))
            }
        }
        3 if a.len() == 12 && b.len() == 12 => {
            (le_i32(a, 8), crate::sys::le_u64(a, 0)).cmp(&(le_i32(b, 8), crate::sys::le_u64(b, 0)))
        }
        4 if a.len() == 4 && b.len() == 4 => {
            let fa = f32::from_le_bytes(a.try_into().unwrap());
            let fb = f32::from_le_bytes(b.try_into().unwrap());
            fa.total_cmp(&fb)
        }
        5 if a.len() == 8 && b.len() == 8 => {
            let fa = f64::from_le_bytes(a.try_into().unwrap());
            let fb = f64::from_le_bytes(b.try_into().unwrap());
            fa.total_cmp(&fb)
        }
        6 | 7 if leaf.display_type.starts_with("decimal(") && a.len() <= 16 && b.len() <= 16 => {
            signed_be_i128(a).cmp(&signed_be_i128(b))
        }
        _ => a.cmp(b),
    }
}

fn format_scaled_decimal(val: i128, scale: i32) -> String {
    if scale <= 0 {
        let neg_sc = scale.unsigned_abs().min(38);
        if neg_sc == 0 || val == 0 {
            return val.to_string();
        }
        return format!("{val}{}", "0".repeat(neg_sc as usize));
    }
    let sc = scale.min(38) as u32;
    let sign = if val < 0 { "-" } else { "" };
    let abs: u128 = val.unsigned_abs();
    let pow = 10u128.pow(sc);
    let int_part = abs / pow;
    let frac_part = abs % pow;
    format!("{sign}{int_part}.{frac_part:0width$}", width = sc as usize)
}

fn format_parquet_stat_value(leaf: &LeafColSchema, b: &[u8]) -> Option<String> {
    format_parquet_stat_value_ex(leaf, b, false, None)
}

fn format_parquet_stat_value_ex(
    leaf: &LeafColSchema,
    b: &[u8],
    capped: bool,
    orig_len: Option<u32>,
) -> Option<String> {
    if b.is_empty() && leaf.phys_type != 6 {
        return None;
    }
    Some(match leaf.phys_type {
        0 => (b.first().copied().unwrap_or(0) != 0).to_string(),
        1 if b.len() == 4 => {
            if leaf.display_type.starts_with("uint") {
                le_u32(b, 0).to_string()
            } else {
                let v = le_i32(b, 0);
                if leaf.display_type == "date32" {
                    format_epoch_days(i64::from(v))
                } else if leaf.display_type.starts_with("decimal(") {
                    format_scaled_decimal(i128::from(v), leaf.scale)
                } else {
                    v.to_string()
                }
            }
        }
        2 if b.len() == 8 => {
            if leaf.display_type.starts_with("uint") {
                crate::sys::le_u64(b, 0).to_string()
            } else {
                let v = le_i64(b, 0);
                if leaf.display_type.starts_with("timestamp_ms") {
                    format_epoch_ms(v)
                } else if leaf.display_type.starts_with("timestamp_us") {
                    format_epoch_ms(v.div_euclid(1_000))
                } else if leaf.display_type.starts_with("timestamp_ns") {
                    format_epoch_ms(v.div_euclid(1_000_000))
                } else if leaf.display_type.starts_with("decimal(") {
                    format_scaled_decimal(i128::from(v), leaf.scale)
                } else {
                    v.to_string()
                }
            }
        }
        4 if b.len() == 4 => format!("{:.6}", f32::from_le_bytes(b.try_into().unwrap())),
        5 if b.len() == 8 => format!("{:.6}", f64::from_le_bytes(b.try_into().unwrap())),
        6 | 7 => {
            if leaf.display_type.starts_with("decimal(") && b.len() <= 16 && !capped {
                format_scaled_decimal(signed_be_i128(b), leaf.scale)
            } else {
                let utf8_opt = match core::str::from_utf8(b) {
                    Ok(s) => Some(s),
                    Err(e) if capped && e.error_len().is_none() => {
                        core::str::from_utf8(&b[..e.valid_up_to()]).ok()
                    }
                    Err(_) => None,
                };
                if let Some(s) = utf8_opt {
                    if !capped {
                        clamp_cell_str(s, 44)
                    } else {
                        let clean = crate::sys::sanitize_tty_str(s, true);
                        let head: String = clean.chars().take(30).collect();
                        match orig_len {
                            Some(ol) => format!("{head}…[{ol}B]"),
                            None => format!("{head}…"),
                        }
                    }
                } else {
                    hex_preview(b, 16)
                }
            }
        }
        _ => hex_preview(b, 16),
    })
}

fn hex_preview(b: &[u8], cap: usize) -> String {
    let mut s = String::from("0x");
    for &byte in b.iter().take(cap) {
        use core::fmt::Write as _;
        let _ = write!(s, "{byte:02x}");
    }
    if b.len() > cap {
        s.push('…');
    }
    s
}

fn format_epoch_days(days: i64) -> String {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}")
}

fn format_epoch_ms(ts_ms: i64) -> String {
    let secs = ts_ms.div_euclid(1_000);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let date = format_epoch_days(days);
    format!("{date}T{:02}:{:02}:{:02}Z", sod / 3600, (sod % 3600) / 60, sod % 60)
}

// ============================================================================
// Bounded First-Page 3-Row Sample Decoder (`PLAIN` + `RLE_DICTIONARY`)
// ============================================================================

fn decode_sample_rows(
    file: &fs::File,
    file_len: u64,
    leaves: &[LeafColSchema],
    num_rows: u64,
    rg0_chunks: &[Option<Rg0SampleChunk>],
    hazards: &mut Vec<DataHazard>,
) -> Vec<Vec<String>> {
    if num_rows == 0 || leaves.is_empty() || rg0_chunks.is_empty() {
        return Vec::new();
    }
    let want_rows = (num_rows.min(3)) as usize;
    let n_cols = leaves.len().min(MAX_SAMPLE_COLS);
    let mut per_col: Vec<Vec<String>> = Vec::with_capacity(n_cols);

    for (col_idx, leaf) in leaves.iter().enumerate().take(n_cols) {
        let vals = rg0_chunks
            .get(col_idx)
            .and_then(|opt| opt.as_ref())
            .and_then(|ch| decode_column_top_k(file, file_len, leaf, ch, want_rows, hazards))
            .unwrap_or_default();
        per_col.push(vals);
    }

    if per_col.iter().all(Vec::is_empty) {
        return Vec::new();
    }

    let mut rows = Vec::with_capacity(want_rows);
    for r in 0..want_rows {
        let mut row = Vec::with_capacity(leaves.len());
        for c in 0..leaves.len() {
            if let Some(col_vals) = per_col.get(c) {
                row.push(col_vals.get(r).cloned().unwrap_or_else(|| "…".to_string()));
            } else {
                row.push("…".to_string());
            }
        }
        rows.push(row);
    }
    rows
}

fn decode_column_top_k(
    file: &fs::File,
    file_len: u64,
    leaf: &LeafColSchema,
    ch: &Rg0SampleChunk,
    want: usize,
    hazards: &mut Vec<DataHazard>,
) -> Option<Vec<String>> {
    // Repeated (array/list/map) columns have variable values per row; show `"…"` rather than misaligned rows.
    if leaf.max_rep_level > 0 || want == 0 {
        return None;
    }

    // Locate the first data page directly when `data_page_off` is present in column metadata;
    // otherwise step past any leading dictionary page header at `dict_page_off`.
    let dict_off = ch.dict_page_off.filter(|&o| o > 0).map(|o| o as u64);
    let data_off = if let Some(doff) = ch.data_page_off.filter(|&o| o >= 4) {
        doff as u64
    } else {
        let doff0 = dict_off?;
        if doff0 >= file_len {
            return None;
        }
        let mut hdr_buf = [0u8; 96];
        let got = pread_full(file, &mut hdr_buf, doff0).ok()?;
        let ph0 = parse_page_header(&hdr_buf[..got]).ok()?;
        if ph0.page_type == 2 {
            doff0
                .checked_add(ph0.header_bytes as u64)?
                .checked_add(ph0.compressed_size.max(0) as u64)?
        } else {
            doff0
        }
    };
    if data_off >= file_len {
        return None;
    }

    // Probe a bounded compressed window of the first data page (up to 2 MiB for Zstd so full
    // single-frame Zstd blocks decode cleanly; 256 KiB for Snappy/LZ4/Gzip/Uncompressed).
    // Drop the compressed page window immediately after extracting `(def_levels, payload_buf)`
    // so data and dictionary buffers never coexist in RAM!
    let data_probe_cap = if ch.codec == 6 { 2 * 1024 * 1024 } else { MAX_PAGE_PROBE_BYTES };
    let (ph, def_levels, payload_buf) = {
        let (ph, data_raw_prefix) = pread_page_window(file, file_len, data_off, data_probe_cap)?;
        if ph.page_type != 0 && ph.page_type != 3 {
            return None;
        }
        let page_n = (ph.num_values.max(0) as usize).min(want);
        if page_n == 0 {
            return Some(Vec::new());
        }
        let uncomp_len = ph.uncompressed_size.max(0) as usize;
        if ph.page_type == 0 {
            let mut decomp =
                decompress_parquet_prefix(ch.codec, &data_raw_prefix, uncomp_len, 64 * 1024)?;
            // If v1 definition levels alone exceed 64 KiB (e.g. 1M alternating nulls in a single page),
            // widen once up to 1.5 MiB so top-k values right after `def_levels` are still reachable!
            if leaf.max_def_level > 0 && decomp.len() >= 4 {
                let def_b_v1 = le_u32(&decomp, 0) as usize;
                if let Some(need) = def_b_v1.checked_add(16 * 1024)
                    && 4usize.saturating_add(def_b_v1) > decomp.len()
                    && need <= 1_572_864
                {
                    drop(decomp);
                    drop(data_raw_prefix);
                    let (_, wider_comp) =
                        pread_page_window(file, file_len, data_off, 2 * 1024 * 1024)?;
                    decomp = decompress_parquet_prefix(ch.codec, &wider_comp, uncomp_len, need)?;
                }
            }
            let mut vpos = 0usize;
            let defs = if leaf.max_def_level > 0 {
                let (end_pos, d) = decode_def_levels_v1(&decomp, leaf.max_def_level, page_n)?;
                vpos = end_pos;
                Some(d)
            } else {
                None
            };
            let tail = decomp.get(vpos..)?;
            let keep = tail.len().min(64 * 1024);
            (ph, defs, tail[..keep].to_vec())
        } else {
            let rep_b = ph.rep_bytes.max(0) as usize;
            let def_b = ph.def_bytes.max(0) as usize;
            let lvl_bytes = rep_b.checked_add(def_b)?;
            if lvl_bytes > 1_572_864 {
                return None;
            }
            let need_comp = lvl_bytes.saturating_add(data_probe_cap).min(2 * 1024 * 1024);
            let raw_cow = if need_comp > data_raw_prefix.len()
                && lvl_bytes.saturating_add(64 * 1024) > data_raw_prefix.len()
            {
                drop(data_raw_prefix);
                pread_page_window(file, file_len, data_off, need_comp)?.1
            } else {
                data_raw_prefix
            };
            if lvl_bytes > raw_cow.len() {
                return None;
            }
            let defs = if leaf.max_def_level > 0 && def_b > 0 {
                let def_slice = &raw_cow[rep_b..lvl_bytes];
                let bw = (16 - leaf.max_def_level.leading_zeros()) as usize;
                Some(decode_rle_stream_no_width(def_slice, bw, page_n)?)
            } else {
                None
            };
            let val_comp = &raw_cow[lvl_bytes..];
            let val_uncomp_len = uncomp_len.saturating_sub(lvl_bytes);
            let decomp = if ph.v2_is_compressed && ch.codec != 0 {
                decompress_parquet_prefix(ch.codec, val_comp, val_uncomp_len, 64 * 1024)?
            } else {
                val_comp[..val_comp.len().min(64 * 1024)].to_vec()
            };
            (ph, defs, decomp)
        }
    };

    let page_n = (ph.num_values.max(0) as usize).min(want);
    let non_null_want = match &def_levels {
        Some(defs) => defs.iter().filter(|&&d| d == leaf.max_def_level).count(),
        None => page_n,
    };
    if non_null_want == 0 {
        return Some(interleave_null_samples(
            def_levels.as_deref(),
            leaf.max_def_level,
            Vec::new(),
        ));
    }

    // Only touch `dict_page_off` when the data page actually uses dictionary encoding (`2` or `8`).
    let dict_loaded: Option<(Vec<u8>, usize)> = if matches!(ph.encoding, 2 | 8) {
        let doff = dict_off?;
        if doff >= file_len {
            return None;
        }
        let indices = decode_rle_dict_indices(&payload_buf, non_null_want)?;
        let max_idx = indices.iter().copied().max().unwrap_or(0);
        let mut dhdr_buf = [0u8; 96];
        let dgot = pread_full(file, &mut dhdr_buf, doff).ok()?;
        let dph = parse_page_header(&dhdr_buf[..dgot]).ok()?;
        if dph.page_type != 2 {
            return None;
        }
        let dict_full_uncomp = dph.uncompressed_size.max(0) as usize;
        let dict_full_comp = dph.compressed_size.max(0) as usize;
        let fixed_stride = match leaf.phys_type {
            1 | 4 => Some(4usize),
            2 | 5 => Some(8usize),
            3 => Some(12usize),
            7 if leaf.type_length > 0 => Some(leaf.type_length as usize),
            _ => None,
        };
        let want_dict_uncomp = match fixed_stride {
            Some(st) => max_idx
                .saturating_add(1)
                .saturating_mul(st)
                .clamp(256, 2 * 1024 * 1024)
                .min(dict_full_uncomp.max(1)),
            None => dict_full_uncomp.min(2 * 1024 * 1024),
        };
        // Zstd frames/blocks up to 2 MiB must be read completely so `StreamingDecoder` never starves mid-block.
        let want_dict_comp = if ch.codec == 6 {
            dict_full_comp.min(2 * 1024 * 1024)
        } else {
            dict_full_comp.min(want_dict_uncomp.saturating_add(64 * 1024)).min(2 * 1024 * 1024)
        };
        let dict_uncomp = {
            let (_, dict_comp_prefix) = pread_page_window(file, file_len, doff, want_dict_comp)?;
            decompress_parquet_prefix(
                ch.codec,
                &dict_comp_prefix,
                dict_full_uncomp,
                want_dict_uncomp,
            )?
        };
        let n_dict = dph.num_values.max(0) as usize;
        Some((dict_uncomp, n_dict))
    } else {
        None
    };

    let non_null_vals = decode_data_payload(
        leaf,
        &payload_buf,
        ph.encoding,
        dict_loaded.as_ref().map(|(b, n)| (b.as_slice(), *n)),
        non_null_want,
        hazards,
    )?;
    Some(interleave_null_samples(def_levels.as_deref(), leaf.max_def_level, non_null_vals))
}

fn pread_page_window(
    file: &fs::File,
    file_len: u64,
    page_off: u64,
    max_payload_bytes: usize,
) -> Option<(ParsedPageHdr, Vec<u8>)> {
    if page_off >= file_len {
        return None;
    }
    let probe_cap = ((file_len - page_off).min((max_payload_bytes + 128) as u64)) as usize;
    let mut buf = vec![0u8; probe_cap];
    let got = pread_full(file, &mut buf, page_off).ok()?;
    let slice = &buf[..got];
    let ph = parse_page_header(slice).ok()?;
    let hb = ph.header_bytes;
    let comp_len = ph.compressed_size.max(0) as usize;
    let avail = slice.len().saturating_sub(hb);
    let take = comp_len.min(avail);
    Some((ph, slice[hb..hb + take].to_vec()))
}

fn interleave_null_samples(
    defs: Option<&[u16]>,
    present_def: u16,
    non_null_vals: Vec<String>,
) -> Vec<String> {
    let Some(defs) = defs else {
        return non_null_vals;
    };
    let mut it = non_null_vals.into_iter();
    let mut out = Vec::with_capacity(defs.len());
    for &d in defs {
        if d == present_def {
            out.push(it.next().unwrap_or_else(|| "…".to_string()));
        } else {
            out.push("NULL".to_string());
        }
    }
    out
}

fn decode_def_levels_v1(buf: &[u8], max_def: u16, want: usize) -> Option<(usize, Vec<u16>)> {
    if want == 0 {
        return Some((0, Vec::new()));
    }
    if buf.len() < 4 {
        return None;
    }
    let byte_len = le_u32(buf, 0) as usize;
    let end = 4usize.checked_add(byte_len)?;
    if end > buf.len() {
        return None;
    }
    let bw = (16 - max_def.leading_zeros()) as usize;
    let defs = decode_rle_stream_no_width(&buf[4..end], bw, want)?;
    Some((end, defs))
}

fn decode_rle_stream_no_width(buf: &[u8], bit_width: usize, want: usize) -> Option<Vec<u16>> {
    if bit_width == 0 {
        return Some(vec![0; want]);
    }
    let mut cur = 0usize;
    let mut out = Vec::with_capacity(want);
    while out.len() < want && cur < buf.len() {
        let hdr = read_uvarint(buf, &mut cur).ok()? as usize;
        if (hdr & 1) == 0 {
            let run_len = hdr >> 1;
            let nbytes = bit_width.div_ceil(8);
            if cur.checked_add(nbytes)? > buf.len() {
                break;
            }
            let mut val = 0u16;
            for i in 0..nbytes.min(2) {
                val |= (buf[cur + i] as u16) << (i * 8);
            }
            cur += nbytes;
            for _ in 0..run_len.min(want - out.len()) {
                out.push(val);
            }
        } else {
            let groups = hdr >> 1;
            let total_vals = groups.checked_mul(8)?;
            let total_bytes = groups.checked_mul(bit_width)?;
            if cur.checked_add(total_bytes)? > buf.len() {
                break;
            }
            let pack = &buf[cur..cur + total_bytes];
            cur += total_bytes;
            let mask = (1u64 << bit_width) - 1;
            let mut bit_pos = 0usize;
            for _ in 0..total_vals.min(want - out.len()) {
                let byte_idx = bit_pos / 8;
                let bit_off = bit_pos % 8;
                let mut raw = 0u64;
                for b_i in 0..8.min(pack.len().saturating_sub(byte_idx)) {
                    raw |= u64::from(pack[byte_idx + b_i]) << (b_i * 8);
                }
                out.push(((raw >> bit_off) & mask) as u16);
                bit_pos += bit_width;
            }
        }
    }
    Some(out)
}

fn decode_data_payload(
    leaf: &LeafColSchema,
    payload: &[u8],
    encoding: i32,
    dict: Option<(&[u8], usize)>,
    want: usize,
    hazards: &mut Vec<DataHazard>,
) -> Option<Vec<String>> {
    match encoding {
        // PLAIN = 0
        0 => {
            let v = decode_plain_values(leaf, payload, want, hazards);
            (!v.is_empty()).then_some(v)
        }
        // PLAIN_DICTIONARY = 2, RLE_DICTIONARY = 8
        // Non-null cells whose dictionary entry lies past our 2 MiB safety window MUST render as `"…"`, NEVER `"NULL"`.
        2 | 8 => {
            let (dict_bytes, n_dict) = dict?;
            let indices = decode_rle_dict_indices(payload, want)?;
            let out: Vec<String> = indices
                .into_iter()
                .map(|idx| {
                    if idx >= n_dict {
                        "…".to_string()
                    } else {
                        decode_single_dict_entry(leaf, dict_bytes, idx, hazards)
                            .unwrap_or_else(|| "…".to_string())
                    }
                })
                .collect();
            (!out.is_empty()).then_some(out)
        }
        // DELTA_BINARY_PACKED = 5 (Parquet v2 integer/timestamp encoding)
        5 if matches!(leaf.phys_type, 1 | 2) => decode_delta_binary_packed(leaf, payload, want),
        _ => None,
    }
}

fn decode_delta_binary_packed(
    leaf: &LeafColSchema,
    payload: &[u8],
    want: usize,
) -> Option<Vec<String>> {
    let mut cur = 0usize;
    let block_size = read_uvarint(payload, &mut cur).ok()? as usize;
    let miniblocks = read_uvarint(payload, &mut cur).ok()? as usize;
    let total_count = read_uvarint(payload, &mut cur).ok()? as usize;
    let first_val = read_i64_zz(payload, &mut cur).ok()?;
    if block_size == 0
        || miniblocks == 0
        || !block_size.is_multiple_of(miniblocks)
        || !(block_size / miniblocks).is_multiple_of(8)
    {
        return None;
    }
    let target = want.min(total_count);
    if target == 0 {
        return Some(Vec::new());
    }
    let fmt_val = |v: i64| -> String {
        if leaf.phys_type == 1 {
            let v32 = v as i32;
            format_parquet_stat_value(leaf, &v32.to_le_bytes()).unwrap_or_else(|| v32.to_string())
        } else {
            format_parquet_stat_value(leaf, &v.to_le_bytes()).unwrap_or_else(|| v.to_string())
        }
    };
    let mut out = Vec::with_capacity(target);
    let mut acc = if leaf.phys_type == 1 { (first_val as i32) as i64 } else { first_val };
    out.push(fmt_val(acc));

    let vals_per_mb = block_size / miniblocks;
    while out.len() < target && cur < payload.len() {
        let min_delta = read_i64_zz(payload, &mut cur).ok()?;
        let bws = payload.get(cur..cur.checked_add(miniblocks)?)?;
        cur += miniblocks;
        for &bw_u8 in bws {
            if out.len() >= target {
                break;
            }
            let bw = bw_u8 as usize;
            if bw > 64 {
                return None;
            }
            let mb_bytes = vals_per_mb.checked_mul(bw)? / 8;
            let mb_slice = payload.get(cur..cur.checked_add(mb_bytes)?)?;
            cur += mb_bytes;
            for i in 0..vals_per_mb {
                if out.len() >= target {
                    break;
                }
                let delta_u: u64 = if bw == 0 {
                    0
                } else if bw == 64 {
                    u64::from_le_bytes(mb_slice[i * 8..i * 8 + 8].try_into().ok()?)
                } else {
                    let bit_pos = i * bw;
                    let byte_idx = bit_pos / 8;
                    let bit_off = bit_pos % 8;
                    let mut raw = 0u128;
                    for b_i in 0..9.min(mb_slice.len().saturating_sub(byte_idx)) {
                        raw |= u128::from(mb_slice[byte_idx + b_i]) << (b_i * 8);
                    }
                    ((raw >> bit_off) as u64) & ((1u64 << bw) - 1)
                };
                acc = if leaf.phys_type == 1 {
                    ((acc as i32).wrapping_add(min_delta as i32).wrapping_add(delta_u as i32))
                        as i64
                } else {
                    acc.wrapping_add(min_delta).wrapping_add(delta_u as i64)
                };
                out.push(fmt_val(acc));
            }
        }
    }
    (!out.is_empty()).then_some(out)
}

fn decode_single_dict_entry(
    leaf: &LeafColSchema,
    dict_bytes: &[u8],
    target_idx: usize,
    hazards: &mut Vec<DataHazard>,
) -> Option<String> {
    let fixed_stride = match leaf.phys_type {
        1 | 4 => Some(4usize),
        2 | 5 => Some(8usize),
        3 => Some(12usize),
        7 if leaf.type_length > 0 => Some(leaf.type_length as usize),
        _ => None,
    };
    if let Some(stride) = fixed_stride {
        let start = target_idx.checked_mul(stride)?;
        let slice = dict_bytes.get(start..start.checked_add(stride)?)?;
        return decode_plain_values(leaf, slice, 1, hazards).into_iter().next();
    }
    if leaf.phys_type == 6 {
        let mut pos = 0usize;
        for i in 0..=target_idx {
            let len_b = dict_bytes.get(pos..pos.checked_add(4)?)?;
            let blen = u32::from_le_bytes([len_b[0], len_b[1], len_b[2], len_b[3]]) as usize;
            let end = pos.checked_add(4)?.checked_add(blen)?;
            if end > dict_bytes.len() {
                return None;
            }
            if i == target_idx {
                return decode_plain_values(leaf, &dict_bytes[pos..end], 1, hazards)
                    .into_iter()
                    .next();
            }
            pos = end;
        }
    }
    None
}

fn decode_rle_dict_indices(buf: &[u8], want: usize) -> Option<Vec<usize>> {
    if buf.is_empty() {
        return None;
    }
    let bit_width = buf[0] as usize;
    if bit_width > 32 {
        return None;
    }
    if bit_width == 0 {
        return Some(vec![0; want]);
    }
    let mut cur = 1usize;
    let mut out = Vec::with_capacity(want);
    while out.len() < want && cur < buf.len() {
        let hdr = read_uvarint(buf, &mut cur).ok()? as usize;
        if (hdr & 1) == 0 {
            // RLE run: `count = hdr >> 1`, followed by `ceil(bit_width / 8)` little-endian bytes
            let run_len = hdr >> 1;
            let nbytes = bit_width.div_ceil(8);
            if cur + nbytes > buf.len() {
                break;
            }
            let mut val = 0usize;
            for i in 0..nbytes {
                val |= (buf[cur + i] as usize) << (i * 8);
            }
            cur += nbytes;
            for _ in 0..run_len.min(want - out.len()) {
                out.push(val);
            }
        } else {
            // Bit-packed group: `groups = hdr >> 1`, `total_vals = groups * 8`
            let groups = hdr >> 1;
            let total_vals = groups.checked_mul(8)?;
            let total_bytes = groups.checked_mul(bit_width)?;
            if cur.checked_add(total_bytes)? > buf.len() {
                break;
            }
            let pack = &buf[cur..cur + total_bytes];
            cur += total_bytes;
            let mask = if bit_width == 32 { u32::MAX as u64 } else { (1u64 << bit_width) - 1 };
            let mut bit_pos = 0usize;
            for _ in 0..total_vals.min(want - out.len()) {
                let byte_idx = bit_pos / 8;
                let bit_off = bit_pos % 8;
                let mut raw = 0u64;
                for b_i in 0..8.min(pack.len().saturating_sub(byte_idx)) {
                    raw |= u64::from(pack[byte_idx + b_i]) << (b_i * 8);
                }
                out.push(((raw >> bit_off) & mask) as usize);
                bit_pos += bit_width;
            }
        }
    }
    Some(out)
}

fn decode_plain_values(
    leaf: &LeafColSchema,
    buf: &[u8],
    want: usize,
    hazards: &mut Vec<DataHazard>,
) -> Vec<String> {
    let mut out = Vec::with_capacity(want.min(64));
    let mut cur = 0usize;
    for row_i in 0..want {
        if cur >= buf.len() {
            break;
        }
        match leaf.phys_type {
            0 => {
                let byte_i = row_i / 8;
                if byte_i >= buf.len() {
                    break;
                }
                let bit = (buf[byte_i] >> (row_i % 8)) & 1;
                out.push((bit != 0).to_string());
                cur = byte_i + usize::from(row_i % 8 == 7);
            }
            1 => {
                if cur + 4 > buf.len() {
                    break;
                }
                out.push(
                    format_parquet_stat_value(leaf, &buf[cur..cur + 4])
                        .unwrap_or_else(|| le_i32(buf, cur).to_string()),
                );
                cur += 4;
            }
            2 => {
                if cur + 8 > buf.len() {
                    break;
                }
                out.push(
                    format_parquet_stat_value(leaf, &buf[cur..cur + 8])
                        .unwrap_or_else(|| le_i64(buf, cur).to_string()),
                );
                cur += 8;
            }
            3 => {
                if cur + 12 > buf.len() {
                    break;
                }
                out.push(hex_preview(&buf[cur..cur + 12], 12));
                cur += 12;
            }
            4 => {
                if cur + 4 > buf.len() {
                    break;
                }
                out.push(format!(
                    "{:.4}",
                    f32::from_le_bytes(buf[cur..cur + 4].try_into().unwrap())
                ));
                cur += 4;
            }
            5 => {
                if cur + 8 > buf.len() {
                    break;
                }
                out.push(format!(
                    "{:.4}",
                    f64::from_le_bytes(buf[cur..cur + 8].try_into().unwrap())
                ));
                cur += 8;
            }
            6 => {
                if cur.checked_add(4).is_none_or(|e| e > buf.len()) {
                    break;
                }
                let len = le_u32(buf, cur) as usize;
                cur += 4;
                let Some(val_end) = cur.checked_add(len).filter(|&e| e <= buf.len()) else {
                    break;
                };
                let val_b = &buf[cur..val_end];
                cur = val_end;
                if len >= 4096
                    && !hazards
                        .iter()
                        .any(|h| h.code == "WIDE_CELL_TRAP" && h.location == leaf.path_dotted)
                {
                    hazards.push(DataHazard::warn(
                        "WIDE_CELL_TRAP",
                        leaf.path_dotted.clone(),
                        format!("wide binary/string cell ({len} bytes) — exclude or slice column in queries"),
                    ));
                }
                if leaf.display_type.starts_with("decimal(") && val_b.len() <= 16 {
                    out.push(format_scaled_decimal(signed_be_i128(val_b), leaf.scale));
                } else if let Ok(s) = core::str::from_utf8(val_b) {
                    if memchr::memchr(0, val_b).is_some()
                        && !hazards.iter().any(|h| h.code == "EMBEDDED_NUL")
                    {
                        hazards.push(DataHazard::warn(
                            "EMBEDDED_NUL",
                            leaf.path_dotted.clone(),
                            "embedded NUL byte (`0x00`) inside string column",
                        ));
                    }
                    out.push(clamp_cell_str(s, 40));
                } else {
                    out.push(hex_preview(val_b, 12));
                }
            }
            7 => {
                let fl = leaf.type_length.max(1) as usize;
                let Some(val_end) = cur.checked_add(fl).filter(|&e| e <= buf.len()) else {
                    break;
                };
                out.push(
                    format_parquet_stat_value(leaf, &buf[cur..val_end])
                        .unwrap_or_else(|| hex_preview(&buf[cur..val_end], 12)),
                );
                cur = val_end;
            }
            _ => break,
        }
    }
    out
}

fn decompress_parquet_prefix(
    codec: i32,
    comp_prefix: &[u8],
    full_uncomp_len: usize,
    max_out: usize,
) -> Option<Vec<u8>> {
    let cap = full_uncomp_len.min(max_out);
    if cap == 0 {
        return Some(Vec::new());
    }
    match codec {
        0 => Some(comp_prefix[..comp_prefix.len().min(cap)].to_vec()),
        1 => decompress_snappy_prefix(comp_prefix, cap),
        2 => {
            let mut dec = GzDecoder::new(comp_prefix);
            let mut out = Vec::with_capacity(cap.min(64 * 1024));
            let mut tmp = [0u8; 4096];
            while out.len() < cap {
                let want = (cap - out.len()).min(tmp.len());
                match dec.read(&mut tmp[..want]) {
                    Ok(0) => break,
                    Ok(n) => out.extend_from_slice(&tmp[..n]),
                    Err(_) if !out.is_empty() => break,
                    Err(_) => return None,
                }
            }
            (!out.is_empty()).then_some(out)
        }
        6 => {
            let mut dec = ruzstd::decoding::StreamingDecoder::new(comp_prefix).ok()?;
            let mut out = Vec::with_capacity(cap.min(64 * 1024));
            let mut tmp = [0u8; 4096];
            while out.len() < cap {
                let want = (cap - out.len()).min(tmp.len());
                match dec.read(&mut tmp[..want]) {
                    Ok(0) => break,
                    Ok(n) => out.extend_from_slice(&tmp[..n]),
                    Err(_) if !out.is_empty() => break,
                    Err(_) => return None,
                }
            }
            (!out.is_empty()).then_some(out)
        }
        7 => decompress_lz4_raw_prefix(comp_prefix, cap),
        _ => None,
    }
}

/// Pure-Rust streaming LZ4_RAW block prefix decompressor: decodes at most `max_out` bytes
/// from a (potentially truncated) compressed LZ4_RAW Parquet page window in O(max_out) RAM.
fn decompress_lz4_raw_prefix(src: &[u8], max_out: usize) -> Option<Vec<u8>> {
    if max_out == 0 {
        return Some(Vec::new());
    }
    let mut out = Vec::with_capacity(max_out.min(64 * 1024));
    let mut cur = 0usize;
    while cur < src.len() && out.len() < max_out {
        let token = src[cur];
        cur += 1;
        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            loop {
                let Some(&ext) = src.get(cur) else {
                    return (!out.is_empty()).then_some(out);
                };
                cur += 1;
                lit_len = lit_len.checked_add(ext as usize)?;
                if ext != 255 {
                    break;
                }
            }
        }
        let avail_lit = src.len().saturating_sub(cur).min(lit_len);
        let take_lit = avail_lit.min(max_out - out.len());
        out.extend_from_slice(&src[cur..cur + take_lit]);
        cur += avail_lit;
        if avail_lit < lit_len || out.len() >= max_out || cur >= src.len() {
            break;
        }
        if cur.checked_add(2).is_none_or(|e| e > src.len()) {
            break;
        }
        let offset = u16::from_le_bytes([src[cur], src[cur + 1]]) as usize;
        cur += 2;
        if offset == 0 || offset > out.len() {
            return (!out.is_empty()).then_some(out);
        }
        let mut match_len = ((token & 0x0f) as usize) + 4;
        if (token & 0x0f) == 15 {
            loop {
                let Some(&ext) = src.get(cur) else {
                    let take = match_len.min(max_out - out.len());
                    let _ = snappy_copy(&mut out, offset, take, max_out);
                    return (!out.is_empty()).then_some(out);
                };
                cur += 1;
                match_len = match_len.checked_add(ext as usize)?;
                if ext != 255 {
                    break;
                }
            }
        }
        let take_match = match_len.min(max_out - out.len());
        snappy_copy(&mut out, offset, take_match, max_out)?;
    }
    (!out.is_empty()).then_some(out)
}

/// Streaming prefix Snappy block decompressor: decodes at most `max_out` bytes
/// from a (potentially truncated) compressed Snappy page prefix in O(max_out) RAM.
fn decompress_snappy_prefix(src: &[u8], max_out: usize) -> Option<Vec<u8>> {
    let mut cur = 0usize;
    let target_len = usize::try_from(read_uvarint(src, &mut cur).ok()?).ok()?;
    let cap = target_len.min(max_out);
    if cap == 0 {
        return Some(Vec::new());
    }
    let mut out = Vec::with_capacity(cap.min(64 * 1024));
    while cur < src.len() && out.len() < cap {
        let tag = src[cur];
        cur += 1;
        match tag & 0x03 {
            0 => {
                let len_code = (tag >> 2) as usize;
                let lit_len = if len_code < 60 {
                    len_code + 1
                } else {
                    let extra = len_code - 59;
                    if cur.checked_add(extra).is_none_or(|e| e > src.len()) {
                        break;
                    }
                    let mut n = 0usize;
                    for i in 0..extra {
                        n |= (src[cur + i] as usize) << (i * 8);
                    }
                    cur += extra;
                    n.checked_add(1)?
                };
                let avail = src.len().saturating_sub(cur).min(lit_len);
                let take = avail.min(cap - out.len());
                out.extend_from_slice(&src[cur..cur + take]);
                cur += avail;
                if avail < lit_len {
                    break;
                }
            }
            1 => {
                let Some(&lo_b) = src.get(cur) else {
                    break;
                };
                cur += 1;
                let copy_len = (((tag >> 2) & 0x07) as usize) + 4;
                let hi = ((tag >> 5) as usize) << 8;
                let offset = hi | (lo_b as usize);
                if offset == 0 || offset > out.len() {
                    return (!out.is_empty()).then_some(out);
                }
                let take = copy_len.min(cap - out.len());
                snappy_copy(&mut out, offset, take, cap)?;
            }
            2 => {
                if cur + 2 > src.len() {
                    break;
                }
                let copy_len = ((tag >> 2) as usize) + 1;
                let offset = u16::from_le_bytes([src[cur], src[cur + 1]]) as usize;
                cur += 2;
                if offset == 0 || offset > out.len() {
                    return (!out.is_empty()).then_some(out);
                }
                let take = copy_len.min(cap - out.len());
                snappy_copy(&mut out, offset, take, cap)?;
            }
            _ => {
                if cur + 4 > src.len() {
                    break;
                }
                let copy_len = ((tag >> 2) as usize) + 1;
                let offset = le_u32(src, cur) as usize;
                cur += 4;
                if offset == 0 || offset > out.len() {
                    return (!out.is_empty()).then_some(out);
                }
                let take = copy_len.min(cap - out.len());
                snappy_copy(&mut out, offset, take, cap)?;
            }
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Pure-Rust Snappy block decompressor (~50 lines, zero external crate needed).
pub fn decompress_snappy_raw(src: &[u8], max_uncomp: usize) -> Option<Vec<u8>> {
    let mut cur = 0usize;
    let target_len = usize::try_from(read_uvarint(src, &mut cur).ok()?).ok()?;
    if target_len > max_uncomp.max(2 * 1024 * 1024) {
        return None;
    }
    let mut out = Vec::with_capacity(target_len);
    while cur < src.len() && out.len() < target_len {
        let tag = src[cur];
        cur += 1;
        match tag & 0x03 {
            0 => {
                let len_code = (tag >> 2) as usize;
                let lit_len = if len_code < 60 {
                    len_code + 1
                } else {
                    let extra = len_code - 59;
                    if cur.checked_add(extra).is_none_or(|e| e > src.len()) {
                        return None;
                    }
                    let mut n = 0usize;
                    for i in 0..extra {
                        n |= (src[cur + i] as usize) << (i * 8);
                    }
                    cur += extra;
                    n.checked_add(1)?
                };
                if cur.checked_add(lit_len).is_none_or(|e| e > src.len())
                    || out.len().checked_add(lit_len).is_none_or(|e| e > target_len)
                {
                    return None;
                }
                out.extend_from_slice(&src[cur..cur + lit_len]);
                cur += lit_len;
            }
            1 => {
                let copy_len = (((tag >> 2) & 0x07) as usize) + 4;
                let hi = ((tag >> 5) as usize) << 8;
                let lo = *src.get(cur)? as usize;
                cur += 1;
                snappy_copy(&mut out, hi | lo, copy_len, target_len)?;
            }
            2 => {
                if cur + 2 > src.len() {
                    return None;
                }
                let copy_len = ((tag >> 2) as usize) + 1;
                let offset = u16::from_le_bytes([src[cur], src[cur + 1]]) as usize;
                cur += 2;
                snappy_copy(&mut out, offset, copy_len, target_len)?;
            }
            _ => {
                if cur + 4 > src.len() {
                    return None;
                }
                let copy_len = ((tag >> 2) as usize) + 1;
                let offset = le_u32(src, cur) as usize;
                cur += 4;
                snappy_copy(&mut out, offset, copy_len, target_len)?;
            }
        }
    }
    (out.len() == target_len).then_some(out)
}

fn snappy_copy(out: &mut Vec<u8>, offset: usize, len: usize, cap: usize) -> Option<()> {
    if offset == 0 || offset > out.len() || out.len() + len > cap {
        return None;
    }
    let start = out.len() - offset;
    for i in 0..len {
        let b = out[start + i];
        out.push(b);
    }
    Some(())
}

// ============================================================================
// Compact-Binary Thrift (`TCompactProtocol`) Reader
// ============================================================================

#[derive(Default)]
struct ParsedPageHdr {
    page_type: i32,
    uncompressed_size: i32,
    compressed_size: i32,
    num_values: i32,
    encoding: i32,
    def_bytes: i32,
    rep_bytes: i32,
    v2_is_compressed: bool,
    header_bytes: usize,
}

fn parse_page_header(b: &[u8]) -> Result<ParsedPageHdr, &'static str> {
    let mut cur = 0usize;
    let mut prev_fid = 0i16;
    let mut seen_type = false;
    let mut seen_uncomp = false;
    let mut seen_comp = false;
    let mut out = ParsedPageHdr { v2_is_compressed: true, ..Default::default() };
    while let Some((fid, tcode)) = read_field_header(b, &mut cur, &mut prev_fid)? {
        match (fid, tcode) {
            (1, 5) => {
                out.page_type = read_i32_zz(b, &mut cur)?;
                seen_type = true;
            }
            (2, 5) => {
                out.uncompressed_size = read_i32_zz(b, &mut cur)?;
                seen_uncomp = true;
            }
            (3, 5) => {
                out.compressed_size = read_i32_zz(b, &mut cur)?;
                seen_comp = true;
            }
            (5, 12) | (7, 12) => {
                // DataPageHeader or DictionaryPageHeader
                let mut pf = 0i16;
                while let Some((sf, st)) = read_field_header(b, &mut cur, &mut pf)? {
                    match (sf, st) {
                        (1, 5) => out.num_values = read_i32_zz(b, &mut cur)?,
                        (2, 5) => out.encoding = read_i32_zz(b, &mut cur)?,
                        _ => skip_value(b, &mut cur, st, 0)?,
                    }
                }
            }
            (8, 12) => {
                // DataPageHeaderV2
                let mut pf = 0i16;
                while let Some((sf, st)) = read_field_header(b, &mut cur, &mut pf)? {
                    match (sf, st) {
                        (1, 5) => out.num_values = read_i32_zz(b, &mut cur)?,
                        (4, 5) => out.encoding = read_i32_zz(b, &mut cur)?,
                        (5, 5) => out.def_bytes = read_i32_zz(b, &mut cur)?,
                        (6, 5) => out.rep_bytes = read_i32_zz(b, &mut cur)?,
                        (7, 1) => out.v2_is_compressed = true,
                        (7, 2) => out.v2_is_compressed = false,
                        _ => skip_value(b, &mut cur, st, 0)?,
                    }
                }
            }
            _ => skip_value(b, &mut cur, tcode, 0)?,
        }
    }
    if !seen_type
        || !seen_uncomp
        || !seen_comp
        || out.uncompressed_size < 0
        || out.compressed_size < 0
    {
        return Err("incomplete or negative Parquet PageHeader");
    }
    out.header_bytes = cur;
    Ok(out)
}

#[cfg(test)]
fn parse_and_aggregate_footer(b: &[u8]) -> Result<StreamingFooterSummary, &'static str> {
    parse_and_aggregate_footer_into(b, true, None).map(|(s, _, _, _)| s)
}

fn parse_and_aggregate_footer_into(
    b: &[u8],
    decode_samples: bool,
    in_place: Option<(&[LeafColSchema], &mut [ColStatAcc])>,
) -> Result<(StreamingFooterSummary, usize, bool, bool), &'static str> {
    let mut cur = 0usize;
    let mut prev_fid = 0i16;
    let mut schema_elems: Vec<RawSchemaElem> = Vec::new();
    let mut seen_schema = false;
    let mut seen_row_groups = false;
    let mut num_rows = 0u64;
    let mut row_group_count = 0usize;
    let mut created_by: Option<String> = None;
    let mut rg_list_pos: Option<(usize, usize)> = None;

    while let Some((fid, tcode)) = read_field_header(b, &mut cur, &mut prev_fid)? {
        match (fid, tcode) {
            (2, 9) => {
                if seen_schema {
                    return Err("duplicate schema in FileMetaData");
                }
                seen_schema = true;
                let (cnt, et) = read_list_header(b, &mut cur)?;
                if et != 12 || cnt > MAX_SCHEMA_ELEMS {
                    return Err("invalid or oversized schema list");
                }
                schema_elems.reserve(cnt.min(512));
                for _ in 0..cnt {
                    schema_elems.push(parse_schema_elem(b, &mut cur)?);
                }
            }
            (3, 6) => num_rows = read_i64_zz(b, &mut cur)?.max(0) as u64,
            (4, 9) => {
                if seen_row_groups {
                    return Err("duplicate row_groups in FileMetaData");
                }
                seen_row_groups = true;
                let (cnt, et) = read_list_header(b, &mut cur)?;
                if et != 12 || cnt > 1_000_000 {
                    return Err("invalid row_groups list");
                }
                row_group_count = cnt;
                rg_list_pos = Some((cur, cnt));
                for _ in 0..cnt {
                    skip_value(b, &mut cur, 12, 0)?;
                }
            }
            (6, 8) => {
                let raw = read_binary_capped(b, &mut cur, 512)?;
                created_by = Some(String::from_utf8_lossy(raw).into_owned());
            }
            _ => skip_value(b, &mut cur, tcode, 0)?,
        }
    }

    let mut leaves = flatten_parquet_schema(&schema_elems);
    drop(schema_elems);
    let orig_leaf_count = leaves.len();

    if let Some((bleaves, baccs)) = in_place {
        let exact = bleaves.len() == leaves.len()
            && bleaves.iter().zip(&leaves).all(|(a, o)| {
                a.path_dotted == o.path_dotted
                    && a.display_type == o.display_type
                    && a.phys_type == o.phys_type
                    && a.scale == o.scale
            });
        let sig_differs = bleaves.len() != orig_leaf_count
            || bleaves
                .iter()
                .zip(&leaves)
                .any(|(a, o)| a.path_dotted != o.path_dotted || a.display_type != o.display_type);
        let mut leaf_by_path: HashMap<&str, usize> = HashMap::with_capacity(bleaves.len());
        for (idx, lf) in bleaves.iter().enumerate() {
            leaf_by_path.insert(lf.path_dotted.as_str(), idx);
        }
        let type_compat = exact
            || (!decode_samples
                && leaves.iter().all(|o| {
                    leaf_by_path.get(o.path_dotted.as_str()).is_none_or(|&bi| {
                        bleaves[bi].phys_type == o.phys_type
                            && bleaves[bi].display_type == o.display_type
                            && bleaves[bi].scale == o.scale
                    })
                }));
        if type_compat {
            let mut present = vec![true; if exact { 0 } else { bleaves.len() }];
            let col_map: Option<Vec<Option<usize>>> = (!exact).then(|| {
                present.fill(false);
                leaves
                    .iter()
                    .map(|o| {
                        let m = leaf_by_path.get(o.path_dotted.as_str()).copied();
                        if let Some(bi) = m {
                            present[bi] = true;
                        }
                        m
                    })
                    .collect()
            });
            drop(leaves);
            let mut rg0_chunks =
                vec![None; if exact { bleaves.len().min(MAX_SAMPLE_COLS) } else { 0 }];
            // Validate all RowGroups/ColumnChunks before mutating `baccs` in place!
            stream_all_row_groups(
                b,
                rg_list_pos,
                num_rows,
                row_group_count,
                !exact,
                true,
                col_map.as_deref(),
                (!exact).then_some(present.as_slice()),
                bleaves,
                &leaf_by_path,
                baccs,
                &mut rg0_chunks,
            )?;
            stream_all_row_groups(
                b,
                rg_list_pos,
                num_rows,
                row_group_count,
                !exact,
                false,
                col_map.as_deref(),
                (!exact).then_some(present.as_slice()),
                bleaves,
                &leaf_by_path,
                baccs,
                &mut rg0_chunks,
            )?;
            return Ok((
                StreamingFooterSummary {
                    leaves: Vec::new(),
                    accs: Vec::new(),
                    num_rows,
                    row_group_count,
                    created_by,
                    rg0_chunks,
                },
                orig_leaf_count,
                true,
                sig_differs,
            ));
        }
        // `SCHEMA_DRIFT` with type conflict: prune unused columns BEFORE allocating `accs`!
        if leaves.len() > bleaves.len() {
            leaves.retain(|l| leaf_by_path.contains_key(l.path_dotted.as_str()));
            leaves.shrink_to_fit();
        }
    }

    let was_pruned = leaves.len() != orig_leaf_count;
    let mut leaf_by_path: HashMap<&str, usize> = HashMap::with_capacity(leaves.len());
    for (idx, lf) in leaves.iter().enumerate() {
        leaf_by_path.insert(lf.path_dotted.as_str(), idx);
    }

    let mut accs: Vec<ColStatAcc> = (0..leaves.len()).map(|_| ColStatAcc::default()).collect();
    let mut rg0_chunks: Vec<Option<Rg0SampleChunk>> = vec![None; leaves.len().min(MAX_SAMPLE_COLS)];
    stream_all_row_groups(
        b,
        rg_list_pos,
        num_rows,
        row_group_count,
        was_pruned,
        false,
        None,
        None,
        &leaves,
        &leaf_by_path,
        &mut accs,
        &mut rg0_chunks,
    )?;

    Ok((
        StreamingFooterSummary { leaves, accs, num_rows, row_group_count, created_by, rg0_chunks },
        orig_leaf_count,
        false,
        false,
    ))
}

#[allow(clippy::too_many_arguments)]
fn stream_all_row_groups(
    b: &[u8],
    rg_list_pos: Option<(usize, usize)>,
    num_rows: u64,
    row_group_count: usize,
    was_pruned: bool,
    dry_run: bool,
    col_map: Option<&[Option<usize>]>,
    present_in_shard: Option<&[bool]>,
    leaves: &[LeafColSchema],
    leaf_by_path: &HashMap<&str, usize>,
    accs: &mut [ColStatAcc],
    rg0_chunks: &mut [Option<Rg0SampleChunk>],
) -> Result<(), &'static str> {
    let mut cand_rg_chunks: Vec<Option<Rg0SampleChunk>> =
        vec![None; if dry_run { 0 } else { rg0_chunks.len() }];
    let mut seen_in_rg: Vec<bool> = vec![false; if dry_run { 0 } else { leaves.len() }];
    let mut sample_rg_found = false;
    let mut path_scratch = String::with_capacity(64);

    if let Some((mut rg_cur, rg_cnt)) = rg_list_pos {
        for _ in 0..rg_cnt {
            if !dry_run {
                if !sample_rg_found {
                    cand_rg_chunks.fill(None);
                }
                seen_in_rg.fill(false);
            }
            let rg_rows = stream_row_group(
                b,
                &mut rg_cur,
                !dry_run && !sample_rg_found && !rg0_chunks.is_empty(),
                was_pruned,
                dry_run,
                col_map,
                leaves,
                leaf_by_path,
                accs,
                &mut cand_rg_chunks,
                &mut seen_in_rg,
                &mut path_scratch,
            )?;
            if !dry_run {
                if !sample_rg_found && rg_rows > 0 {
                    rg0_chunks.copy_from_slice(&cand_rg_chunks);
                    sample_rg_found = true;
                }
                if rg_rows > 0 {
                    for (li, &seen) in seen_in_rg.iter().enumerate() {
                        if !seen {
                            accs[li].null_invalid = true;
                            if present_in_shard.is_none_or(|p| p[li]) {
                                accs[li].min_invalid = true;
                                accs[li].max_invalid = true;
                            }
                        }
                    }
                }
            }
        }
    }
    if !dry_run && num_rows > 0 {
        if let Some(pres) = present_in_shard {
            for (li, &is_pres) in pres.iter().enumerate() {
                if !is_pres {
                    accs[li].null_invalid = true;
                }
            }
        }
        if row_group_count == 0 {
            for (li, ac) in accs.iter_mut().enumerate() {
                ac.null_invalid = true;
                if present_in_shard.is_none_or(|p| p[li]) {
                    ac.min_invalid = true;
                    ac.max_invalid = true;
                }
            }
        }
    }
    Ok(())
}

fn parse_schema_elem(b: &[u8], cur: &mut usize) -> Result<RawSchemaElem, &'static str> {
    let mut pf = 0i16;
    let mut el = RawSchemaElem::default();
    while let Some((fid, tc)) = read_field_header(b, cur, &mut pf)? {
        match (fid, tc) {
            (1, 5) => el.phys_type = Some(read_i32_zz(b, cur)?),
            (2, 5) => el.type_length = Some(read_i32_zz(b, cur)?),
            (3, 5) => el.repetition = Some(read_i32_zz(b, cur)?),
            (4, 8) => {
                el.name = String::from_utf8_lossy(read_binary_capped(b, cur, 256)?).into_owned()
            }
            (5, 5) => el.num_children = Some(read_i32_zz(b, cur)?),
            (6, 5) => el.converted_type = Some(read_i32_zz(b, cur)?),
            (7, 5) => el.scale = Some(read_i32_zz(b, cur)?),
            (8, 5) => el.precision = Some(read_i32_zz(b, cur)?),
            (10, 12) => {
                let (lbl, l_sc, l_pr) = parse_logical_type(b, cur)?;
                el.logical_label = lbl;
                if el.scale.is_none() {
                    el.scale = l_sc;
                }
                if el.precision.is_none() {
                    el.precision = l_pr;
                }
            }
            _ => skip_value(b, cur, tc, 0)?,
        }
    }
    Ok(el)
}

type LogicalTypeParsed = (Option<String>, Option<i32>, Option<i32>);

fn parse_logical_type(b: &[u8], cur: &mut usize) -> Result<LogicalTypeParsed, &'static str> {
    let mut pf = 0i16;
    let mut label = None;
    let mut out_sc = None;
    let mut out_pr = None;
    while let Some((fid, tc)) = read_field_header(b, cur, &mut pf)? {
        match (fid, tc) {
            (1, 12) => {
                skip_value(b, cur, 12, 0)?;
                label = Some("utf8".to_string());
            }
            (2, 12) => {
                skip_value(b, cur, 12, 0)?;
                label = Some("map".to_string());
            }
            (3, 12) => {
                skip_value(b, cur, 12, 0)?;
                label = Some("list".to_string());
            }
            (5, 12) => {
                let mut dpf = 0i16;
                let mut sc = 0;
                let mut pr = 0;
                while let Some((df, dt)) = read_field_header(b, cur, &mut dpf)? {
                    match (df, dt) {
                        (1, 5) => sc = read_i32_zz(b, cur)?,
                        (2, 5) => pr = read_i32_zz(b, cur)?,
                        _ => skip_value(b, cur, dt, 0)?,
                    }
                }
                out_sc = Some(sc);
                out_pr = Some(pr);
                label = Some(format!("decimal({pr},{sc})"));
            }
            (6, 12) => {
                skip_value(b, cur, 12, 0)?;
                label = Some("date32".to_string());
            }
            (8, 12) => {
                let mut tpf = 0i16;
                let mut unit = "us";
                while let Some((tf, tt)) = read_field_header(b, cur, &mut tpf)? {
                    if tf == 2 && tt == 12 {
                        let mut upf = 0i16;
                        while let Some((uf, ut)) = read_field_header(b, cur, &mut upf)? {
                            if uf == 1 {
                                unit = "ms";
                            } else if uf == 2 {
                                unit = "us";
                            } else if uf == 3 {
                                unit = "ns";
                            }
                            skip_value(b, cur, ut, 0)?;
                        }
                    } else {
                        skip_value(b, cur, tt, 0)?;
                    }
                }
                label = Some(format!("timestamp_{unit}"));
            }
            (10, 12) => {
                let mut ipf = 0i16;
                let mut bits = 32;
                let mut signed = true;
                while let Some((inf, it)) = read_field_header(b, cur, &mut ipf)? {
                    match (inf, it) {
                        (1, 3) => {
                            bits = *b.get(*cur).ok_or("eof")? as i32;
                            *cur += 1;
                        }
                        (2, 1) => signed = true,
                        (2, 2) => signed = false,
                        _ => skip_value(b, cur, it, 0)?,
                    }
                }
                label = Some(format!("{}{bits}", if signed { "int" } else { "uint" }));
            }
            (12, 12) => {
                skip_value(b, cur, 12, 0)?;
                label = Some("json".to_string());
            }
            (14, 12) => {
                skip_value(b, cur, 12, 0)?;
                label = Some("uuid".to_string());
            }
            _ => skip_value(b, cur, tc, 0)?,
        }
    }
    Ok((label, out_sc, out_pr))
}

#[allow(clippy::too_many_arguments)]
fn stream_row_group(
    b: &[u8],
    cur: &mut usize,
    capture_samples: bool,
    was_pruned: bool,
    dry_run: bool,
    col_map: Option<&[Option<usize>]>,
    leaves: &[LeafColSchema],
    leaf_by_path: &HashMap<&str, usize>,
    accs: &mut [ColStatAcc],
    rg0_chunks: &mut [Option<Rg0SampleChunk>],
    seen_in_rg: &mut [bool],
    path_scratch: &mut String,
) -> Result<u64, &'static str> {
    let mut pf = 0i16;
    let mut seen_cols = false;
    let mut rg_rows = 0u64;
    while let Some((fid, tc)) = read_field_header(b, cur, &mut pf)? {
        if fid == 1 && tc == 9 {
            if seen_cols {
                return Err("duplicate columns list in RowGroup");
            }
            seen_cols = true;
            let (cnt, et) = read_list_header(b, cur)?;
            if et != 12 || cnt > MAX_SCHEMA_ELEMS {
                return Err("invalid column chunk list");
            }
            for c_pos in 0..cnt {
                stream_col_chunk(
                    b,
                    cur,
                    c_pos,
                    capture_samples,
                    was_pruned,
                    dry_run,
                    col_map,
                    leaves,
                    leaf_by_path,
                    accs,
                    rg0_chunks,
                    seen_in_rg,
                    path_scratch,
                )?;
            }
        } else if fid == 3 && tc == 6 {
            rg_rows = read_i64_zz(b, cur)?.max(0) as u64;
        } else {
            skip_value(b, cur, tc, 0)?
        }
    }
    Ok(rg_rows)
}

#[allow(clippy::too_many_arguments)]
fn stream_col_chunk(
    b: &[u8],
    cur: &mut usize,
    c_pos: usize,
    capture_samples: bool,
    was_pruned: bool,
    dry_run: bool,
    col_map: Option<&[Option<usize>]>,
    leaves: &[LeafColSchema],
    leaf_by_path: &HashMap<&str, usize>,
    accs: &mut [ColStatAcc],
    rg0_chunks: &mut [Option<Rg0SampleChunk>],
    seen_in_rg: &mut [bool],
    path_scratch: &mut String,
) -> Result<(), &'static str> {
    let mut pf = 0i16;
    let mut codec = 0i32;
    let mut chunk_num_values = 0u64;
    let mut total_uncompressed = 0i64;
    let mut total_compressed = 0i64;
    let mut data_page_off = None;
    let mut dict_page_off = None;
    let mut null_count = None;
    let mut distinct_count = None;
    let mut min_slice: Option<&[u8]> = None;
    let mut max_slice: Option<&[u8]> = None;
    let mut has_v2_min = false;
    let mut has_v2_max = false;
    let mut seen_path = false;
    path_scratch.clear();

    while let Some((fid, tc)) = read_field_header(b, cur, &mut pf)? {
        if fid == 3 && tc == 12 {
            let mut mpf = 0i16;
            while let Some((mf, mt)) = read_field_header(b, cur, &mut mpf)? {
                match (mf, mt) {
                    (1, 5) => {
                        let _ = read_i32_zz(b, cur)?;
                    }
                    (3, 9) => {
                        if seen_path {
                            return Err("duplicate path_in_schema");
                        }
                        seen_path = true;
                        let (cnt, et) = read_list_header(b, cur)?;
                        if et != 8 || cnt > 32 {
                            return Err("invalid path_in_schema");
                        }
                        for seg_i in 0..cnt {
                            if seg_i > 0 {
                                path_scratch.push('.');
                            }
                            let seg = read_binary_capped(b, cur, 256)?;
                            path_scratch.push_str(&String::from_utf8_lossy(seg));
                        }
                    }
                    (4, 5) => codec = read_i32_zz(b, cur)?,
                    (5, 6) => {
                        chunk_num_values = read_i64_zz(b, cur)?.max(0) as u64;
                    }
                    (6, 6) => total_uncompressed = read_i64_zz(b, cur)?,
                    (7, 6) => total_compressed = read_i64_zz(b, cur)?,
                    (9, 6) => data_page_off = Some(read_i64_zz(b, cur)?),
                    (11, 6) => dict_page_off = Some(read_i64_zz(b, cur)?),
                    (12, 12) => parse_statistics_slices(
                        b,
                        cur,
                        &mut null_count,
                        &mut distinct_count,
                        &mut min_slice,
                        &mut max_slice,
                        &mut has_v2_min,
                        &mut has_v2_max,
                    )?,
                    _ => skip_value(b, cur, mt, 0)?,
                }
            }
        } else {
            skip_value(b, cur, tc, 0)?;
        }
    }
    if dry_run {
        return Ok(());
    }

    let target_idx = if path_scratch.is_empty() {
        if let Some(cm) = col_map {
            cm.get(c_pos).copied().flatten()
        } else {
            (!was_pruned && c_pos < leaves.len()).then_some(c_pos)
        }
    } else if !was_pruned && c_pos < leaves.len() && leaves[c_pos].path_dotted == *path_scratch {
        Some(c_pos)
    } else {
        leaf_by_path.get(path_scratch.as_str()).copied()
    };
    let Some(li) = target_idx else { return Ok(()) };
    seen_in_rg[li] = true;
    let leaf = &leaves[li];
    if leaf.display_type.starts_with("uint") {
        if !has_v2_min {
            min_slice = None;
        }
        if !has_v2_max {
            max_slice = None;
        }
    }
    let ac = &mut accs[li];
    ac.val_sum += chunk_num_values;
    ac.comp_sum += total_compressed.max(0) as u64;
    ac.uncomp_sum += total_uncompressed.max(0) as u64;
    if ac.codec_id.is_none() {
        ac.codec_id = Some(codec.clamp(-1, 127) as i8);
    }
    if let Some(nc) = null_count {
        ac.null_sum += nc;
        ac.has_null = true;
    } else if chunk_num_values > 0 {
        ac.null_invalid = true;
    }
    let chunk_has_non_null = chunk_num_values > 0 && null_count != Some(chunk_num_values);
    if chunk_has_non_null {
        if min_slice.is_none() {
            ac.min_invalid = true;
        }
        if max_slice.is_none() {
            ac.max_invalid = true;
        }
    }
    if let Some(dc) = distinct_count {
        ac.distinct_max = Some(ac.distinct_max.map_or(dc, |cur| cur.max(dc)));
    }
    if let Some(mn) = min_slice {
        update_min_stat(ac, leaf, mn, false, None);
    }
    if let Some(mx) = max_slice {
        update_max_stat(ac, leaf, mx, false, None);
    }
    if capture_samples
        && let Some(slot) = rg0_chunks.get_mut(li)
        && slot.is_none()
    {
        *slot = Some(Rg0SampleChunk { codec, data_page_off, dict_page_off });
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_statistics_slices<'a>(
    b: &'a [u8],
    cur: &mut usize,
    null_count: &mut Option<u64>,
    distinct_count: &mut Option<u64>,
    min_slice: &mut Option<&'a [u8]>,
    max_slice: &mut Option<&'a [u8]>,
    has_v2_min: &mut bool,
    has_v2_max: &mut bool,
) -> Result<(), &'static str> {
    let mut pf = 0i16;
    while let Some((fid, tc)) = read_field_header(b, cur, &mut pf)? {
        match (fid, tc) {
            (1, 8) => {
                let v = read_binary(b, cur)?;
                if max_slice.is_none() {
                    *max_slice = Some(v);
                }
            }
            (2, 8) => {
                let v = read_binary(b, cur)?;
                if min_slice.is_none() {
                    *min_slice = Some(v);
                }
            }
            (3, 6) => {
                let nc = read_i64_zz(b, cur)?;
                if nc >= 0 {
                    *null_count = Some(nc as u64);
                }
            }
            (4, 6) => {
                let dc = read_i64_zz(b, cur)?;
                if dc >= 0 {
                    *distinct_count = Some(dc as u64);
                }
            }
            (5, 8) => {
                *max_slice = Some(read_binary(b, cur)?);
                *has_v2_max = true;
            }
            (6, 8) => {
                *min_slice = Some(read_binary(b, cur)?);
                *has_v2_min = true;
            }
            _ => skip_value(b, cur, tc, 0)?,
        }
    }
    Ok(())
}

fn read_uvarint(b: &[u8], cur: &mut usize) -> Result<u64, &'static str> {
    let mut res = 0u64;
    for shift in (0..70).step_by(7) {
        let byte = *b.get(*cur).ok_or("unexpected EOF in Thrift varint")?;
        *cur += 1;
        res |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok(res);
        }
    }
    Err("Thrift varint overflow")
}

#[inline]
fn read_i32_zz(b: &[u8], cur: &mut usize) -> Result<i32, &'static str> {
    let u = read_uvarint(b, cur)? as u32;
    Ok(((u >> 1) as i32) ^ -((u & 1) as i32))
}

#[inline]
fn read_i64_zz(b: &[u8], cur: &mut usize) -> Result<i64, &'static str> {
    let u = read_uvarint(b, cur)?;
    Ok(((u >> 1) as i64) ^ -((u & 1) as i64))
}

fn read_binary<'a>(b: &'a [u8], cur: &mut usize) -> Result<&'a [u8], &'static str> {
    let len =
        usize::try_from(read_uvarint(b, cur)?).map_err(|_| "Thrift binary length overflow")?;
    let end = cur.checked_add(len).ok_or("Thrift binary offset overflow")?;
    if end > b.len() {
        return Err("Thrift binary exceeds footer bounds");
    }
    let s = &b[*cur..end];
    *cur = end;
    Ok(s)
}

fn read_binary_capped<'a>(
    b: &'a [u8],
    cur: &mut usize,
    cap: usize,
) -> Result<&'a [u8], &'static str> {
    let s = read_binary(b, cur)?;
    Ok(&s[..s.len().min(cap)])
}

fn read_field_header(
    b: &[u8],
    cur: &mut usize,
    prev_fid: &mut i16,
) -> Result<Option<(i16, u8)>, &'static str> {
    let hdr = *b.get(*cur).ok_or("unexpected EOF in Thrift struct")?;
    *cur += 1;
    let tc = hdr & 0x0f;
    if tc == 0 {
        return Ok(None);
    }
    let delta = (hdr >> 4) as i16;
    let fid = if delta == 0 {
        let u = read_uvarint(b, cur)? as u16;
        ((u >> 1) as i16) ^ -((u & 1) as i16)
    } else {
        prev_fid.saturating_add(delta)
    };
    *prev_fid = fid;
    Ok(Some((fid, tc)))
}

fn read_list_header(b: &[u8], cur: &mut usize) -> Result<(usize, u8), &'static str> {
    let hdr = *b.get(*cur).ok_or("unexpected EOF in Thrift list")?;
    *cur += 1;
    let sz_nib = (hdr >> 4) & 0x0f;
    let et = hdr & 0x0f;
    let cnt = if sz_nib == 15 { read_uvarint(b, cur)? as usize } else { sz_nib as usize };
    Ok((cnt, et))
}

fn skip_value(b: &[u8], cur: &mut usize, tc: u8, depth: usize) -> Result<(), &'static str> {
    if depth > 24 {
        return Err("Thrift nesting depth exceeded");
    }
    match tc {
        1 | 2 => Ok(()),
        3 => {
            if *cur + 1 > b.len() {
                return Err("EOF skipping byte");
            }
            *cur += 1;
            Ok(())
        }
        4..=6 => {
            let _ = read_uvarint(b, cur)?;
            Ok(())
        }
        7 => {
            if *cur + 8 > b.len() {
                return Err("EOF skipping f64");
            }
            *cur += 8;
            Ok(())
        }
        8 => {
            let _ = read_binary(b, cur)?;
            Ok(())
        }
        9 | 10 => {
            let (cnt, et) = read_list_header(b, cur)?;
            if cnt > 4_000_000 {
                return Err("oversized Thrift list");
            }
            for _ in 0..cnt {
                if matches!(et, 1 | 2) {
                    if *cur + 1 > b.len() {
                        return Err("EOF in bool list");
                    }
                    *cur += 1;
                } else {
                    skip_value(b, cur, et, depth + 1)?;
                }
            }
            Ok(())
        }
        11 => {
            let cnt = read_uvarint(b, cur)? as usize;
            if cnt == 0 {
                return Ok(());
            }
            if cnt > 1_000_000 {
                return Err("oversized Thrift map");
            }
            let kv = *b.get(*cur).ok_or("EOF in map header")?;
            *cur += 1;
            let kt = (kv >> 4) & 0x0f;
            let vt = kv & 0x0f;
            for _ in 0..cnt {
                if matches!(kt, 1 | 2) {
                    if *cur >= b.len() {
                        return Err("EOF in map bool key");
                    }
                    *cur += 1;
                } else {
                    skip_value(b, cur, kt, depth + 1)?;
                }
                if matches!(vt, 1 | 2) {
                    if *cur >= b.len() {
                        return Err("EOF in map bool val");
                    }
                    *cur += 1;
                } else {
                    skip_value(b, cur, vt, depth + 1)?;
                }
            }
            Ok(())
        }
        12 => {
            let mut pf = 0i16;
            while let Some((_, stc)) = read_field_header(b, cur, &mut pf)? {
                skip_value(b, cur, stc, depth + 1)?;
            }
            Ok(())
        }
        13 => {
            if *cur + 16 > b.len() {
                return Err("EOF skipping uuid");
            }
            *cur += 16;
            Ok(())
        }
        _ => Err("unknown Thrift compact type code"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_uvar(v: &mut Vec<u8>, mut n: u64) {
        while n >= 0x80 {
            v.push(((n as u8) & 0x7f) | 0x80);
            n >>= 7;
        }
        v.push(n as u8);
    }
    fn push_zz32(v: &mut Vec<u8>, n: i32) {
        push_uvar(v, ((n << 1) ^ (n >> 31)) as u32 as u64);
    }
    fn push_zz64(v: &mut Vec<u8>, n: i64) {
        push_uvar(v, ((n << 1) ^ (n >> 63)) as u64);
    }
    fn push_bin(v: &mut Vec<u8>, s: &[u8]) {
        push_uvar(v, s.len() as u64);
        v.extend_from_slice(s);
    }
    fn encode_col_chunk(
        num_values: i64,
        stats: Option<(Option<i64>, Option<i64>, Option<i64>)>,
    ) -> Vec<u8> {
        let mut c = Vec::new();
        // ColumnChunk field 3 = meta_data (STRUCT = 12) => delta 3 => 0x3c
        c.push(0x3c);
        c.push(0x15); // mf=1 type (i32=5): INT64 = 2
        push_zz32(&mut c, 2);
        c.push(0x29); // mf=3 (delta 2) path_in_schema (LIST=9): 1 elem of BINARY(8) => 0x18
        c.push(0x18);
        push_bin(&mut c, b"a");
        c.push(0x15); // mf=4 (delta 1) codec = UNCOMPRESSED(0)
        push_zz32(&mut c, 0);
        c.push(0x16); // mf=5 (delta 1) num_values (i64=6)
        push_zz64(&mut c, num_values);
        c.push(0x16); // mf=6 total_uncompressed_size
        push_zz64(&mut c, 32);
        c.push(0x16); // mf=7 total_compressed_size
        push_zz64(&mut c, 32);
        c.push(0x26); // mf=9 (delta 2) data_page_offset
        push_zz64(&mut c, 4);
        if let Some((nc, mn, mx)) = stats {
            c.push(0x3c); // mf=12 (delta 3) statistics (STRUCT=12)
            let mut prev = 0i16;
            if let Some(n) = nc {
                c.push((((3 - prev) as u8) << 4) | 6);
                push_zz64(&mut c, n);
                prev = 3;
            }
            if let Some(x) = mx {
                c.push((((5 - prev) as u8) << 4) | 8);
                push_bin(&mut c, &x.to_le_bytes());
                prev = 5;
            }
            if let Some(m) = mn {
                c.push((((6 - prev) as u8) << 4) | 8);
                push_bin(&mut c, &m.to_le_bytes());
            }
            c.push(0x00); // end Statistics
        }
        c.push(0x00); // end ColumnMetaData
        c.push(0x00); // end ColumnChunk
        c
    }
    fn encode_two_rg_footer(rg1_stats: Option<(Option<i64>, Option<i64>, Option<i64>)>) -> Vec<u8> {
        let mut f = Vec::new();
        f.push(0x15); // version = 1
        push_zz32(&mut f, 1);
        f.push(0x19); // schema (fid=2, LIST=9): 2 elements of STRUCT(12) => 0x2c
        f.push(0x2c);
        // root schema element: name="schema" (fid=4, bin=8 => 0x48), num_children=1 (fid=5, i32=5 => 0x15)
        f.push(0x48);
        push_bin(&mut f, b"schema");
        f.push(0x15);
        push_zz32(&mut f, 1);
        f.push(0x00);
        // leaf schema element: type=INT64(2) (fid=1 => 0x15), repetition=OPTIONAL(1) (fid=3 => 0x25), name="a" (fid=4 => 0x18)
        f.push(0x15);
        push_zz32(&mut f, 2);
        f.push(0x25);
        push_zz32(&mut f, 1);
        f.push(0x18);
        push_bin(&mut f, b"a");
        f.push(0x00);
        // num_rows = 8 (fid=3, i64=6 => 0x16)
        f.push(0x16);
        push_zz64(&mut f, 8);
        // row_groups (fid=4, LIST=9 => 0x19): 2 elements of STRUCT(12) => 0x2c
        f.push(0x19);
        f.push(0x2c);
        for stats in [Some((Some(1), Some(10), Some(40))), rg1_stats] {
            f.push(0x19); // columns (fid=1, LIST=9): 1 STRUCT => 0x1c
            f.push(0x1c);
            f.extend_from_slice(&encode_col_chunk(4, stats));
            f.push(0x16); // total_byte_size (fid=2)
            push_zz64(&mut f, 32);
            f.push(0x16); // num_rows (fid=3)
            push_zz64(&mut f, 4);
            f.push(0x00); // end RowGroup
        }
        f.push(0x00); // end FileMetaData
        f
    }

    #[test]
    fn multi_rg_partial_stats_invalidates_missing_rg_but_preserves_all_null_rg() {
        // Case 1: RG1 omits statistics entirely despite 4 values -> null_count, min_val, max_val MUST be None!
        let f_missing = encode_two_rg_footer(None);
        let m_missing = parse_and_aggregate_footer(&f_missing).unwrap();
        let (cols_m, _, _) =
            finalize_parquet_columns(m_missing.leaves, m_missing.accs, m_missing.num_rows);
        assert_eq!(cols_m[0].null_count, None);
        assert_eq!(cols_m[0].null_pct, None);
        assert_eq!(cols_m[0].min_val, None);
        assert_eq!(cols_m[0].max_val, None);

        // Case 2: RG1 is 100% null (num_values=4, null_count=4, no min/max) -> null_count=5 AND min=10, max=40 preserved!
        let f_allnull = encode_two_rg_footer(Some((Some(4), None, None)));
        let m_allnull = parse_and_aggregate_footer(&f_allnull).unwrap();
        let (cols_n, _, _) =
            finalize_parquet_columns(m_allnull.leaves, m_allnull.accs, m_allnull.num_rows);
        assert_eq!(cols_n[0].null_count, Some(5));
        assert_eq!(cols_n[0].min_val.as_deref(), Some("10"));
        assert_eq!(cols_n[0].max_val.as_deref(), Some("40"));
    }
}
