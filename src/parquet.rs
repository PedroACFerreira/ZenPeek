//! Pure-Rust zero-scan Apache Parquet X-ray (`TCompactProtocol` Thrift footer reader +
//! bounded first-page `PLAIN`/`RLE_DICTIONARY` 3-row sample decoder + partitioned shard rollup).
//!
//! Reads ONLY the trailing `64 KiB` footer via `pread` (`< 1–3 ms` even on a `100 GiB` file)
//! plus at most one `<= 256 KiB` first-page probe per sampled column.

use std::{
    cmp::Ordering,
    collections::{BTreeSet, HashMap},
    fmt::Write as _,
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

use flate2::read::GzDecoder;

use crate::{
    hazards::DataHazard,
    sketch::{ColumnXray, DatasetXray, TableXray},
    sys::{
        check_umbrella_dir, clamp_cell_str, is_symlink_or_reparse, le_i32, le_i64, le_u32, le_u64,
        open_regular_ro, pread_full, sanitize_tty_str,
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
    *LARGE_FOOTER_BUF.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Vec::new();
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
struct StatBound {
    raw: Option<Box<[u8]>>,
    capped: bool,
    orig_len: Option<u32>,
    invalid: bool,
}

impl StatBound {
    fn update(
        &mut self,
        leaf: &LeafColSchema,
        val: &[u8],
        already_capped: bool,
        orig_len: Option<u32>,
        want_ord: Ordering,
    ) {
        if (leaf.phys_type != 6 && leaf.phys_type != 7 && val.len() > 256)
            || (leaf.display_type.starts_with("decimal(") && val.len() > 16)
        {
            self.invalid = true;
            return;
        }
        let (cand_capped, cand, cand_orig) = if val.len() > STAT_RAW_CAP {
            (true, &val[..STAT_RAW_CAP], Some(val.len().min(u32::MAX as usize) as u32))
        } else {
            (already_capped, val, orig_len)
        };
        if let Some(ref cur) = self.raw {
            let ord = if cand_capped || self.capped {
                (cand, cand_capped).cmp(&(cur.as_ref(), self.capped))
            } else {
                compare_stat_bytes(leaf, cand, cur)
            };
            if ord == want_ord {
                self.raw = Some(cand.into());
                self.capped = cand_capped;
                self.orig_len = cand_orig;
            } else if ord == Ordering::Equal
                && cand_capped
                && self.capped
                && self.orig_len != cand_orig
            {
                self.orig_len = None;
            }
        } else {
            self.raw = Some(cand.into());
            self.capped = cand_capped;
            self.orig_len = cand_orig;
        }
    }

    fn format_opt(&self, leaf: &LeafColSchema) -> Option<String> {
        (!self.invalid)
            .then(|| {
                self.raw
                    .as_deref()
                    .and_then(|b| format_parquet_stat_value_ex(leaf, b, self.capped, self.orig_len))
            })
            .flatten()
    }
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
    min: StatBound,
    max: StatBound,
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

#[inline]
fn schemas_match_exact(a: &[LeafColSchema], b: &[LeafColSchema]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(x, y)| {
            x.path_dotted == y.path_dotted
                && x.display_type == y.display_type
                && x.phys_type == y.phys_type
                && x.scale == y.scale
        })
}

#[inline]
fn schemas_sig_differ(a: &[LeafColSchema], b: &[LeafColSchema], orig_b_len: usize) -> bool {
    a.len() != orig_b_len
        || a.len() != b.len()
        || a.iter()
            .zip(b)
            .any(|(x, y)| x.path_dotted != y.path_dotted || x.display_type != y.display_type)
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
    let fail = |hz| Ok(ShardInspection { file_bytes: stamp.size, hazards: hz, ok: None });
    if stamp.size < 12 {
        return fail(vec![DataHazard::err(
            "TRUNCATED_TRAILER",
            "file",
            format!(
                "Parquet file is only {} bytes (minimum valid Parquet is 12 bytes)",
                stamp.size
            ),
        )]);
    }
    let probe_len = stamp.size.min(INITIAL_TAIL_PROBE as u64) as usize;
    let probe_off = stamp.size - probe_len as u64;
    tail.resize(probe_len, 0);
    let got = pread_full(&file, &mut tail[..probe_len], probe_off)?;
    let mut magic_head = [0u8; 4];
    let head_ok = if probe_off == 0 {
        got >= 4 && &tail[0..4] == b"PAR1"
    } else {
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
        let enc = tail.get(got.saturating_sub(4)..got) == Some(b"PARE");
        hazards.push(if enc {
            DataHazard::err(
                "ENCRYPTED_PARQUET",
                "trailer",
                "Parquet Modular Encryption (`PARE`) detected — key required to read footer",
            )
        } else {
            DataHazard::err(
                "TRUNCATED_TRAILER",
                format!("offset:{}", stamp.size.saturating_sub(4)),
                "missing trailing `PAR1` magic — incomplete or crashed Parquet write",
            )
        });
        return fail(hazards);
    }
    let footer_len = le_u32(tail, got - 8) as usize;
    if footer_len == 0 || footer_len > MAX_FOOTER_BYTES || (footer_len as u64) + 8 > stamp.size {
        let msg = format!(
            "corrupt Parquet footer length ({footer_len} bytes vs file size {})",
            stamp.size
        );
        hazards.push(DataHazard::err("TRUNCATED_TRAILER", "footer_len", msg));
        return fail(hazards);
    }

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
        if pread_full(&file, &mut shared[..footer_len], stamp.size - 8 - footer_len as u64)?
            < footer_len
        {
            drop(shared);
            hazards.push(DataHazard::err(
                "TRUNCATED_TRAILER",
                "footer",
                "short read on Parquet FileMetaData footer",
            ));
            return fail(hazards);
        }
        parse_and_aggregate_footer_into(&shared[..footer_len], decode_samples, in_place)
    };
    let (summary, orig_col_count, merged_in_place, schema_drifted) = match parsed_res {
        Ok(s) => s,
        Err(msg) => {
            hazards.push(DataHazard::err("CORRUPT_FOOTER", "FileMetaData", msg));
            return fail(hazards);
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
    release_large_footer_buf();
    let Some(ok) = ins.ok else {
        return Ok(DatasetXray::empty(
            path,
            "parquet",
            ins.file_bytes,
            "footer_zero_scan",
            ins.hazards,
        ));
    };
    let (columns, total_comp, total_uncomp) =
        finalize_parquet_columns(ok.leaves, ok.accs, ok.num_rows);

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
            name: path.file_stem().and_then(|s| s.to_str()).unwrap_or("parquet").to_string(),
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
        fn take_samples(&mut self, rows: Vec<Vec<String>>) {
            if self.sample_rows.is_empty() && !rows.is_empty() {
                self.sample_rows = rows;
            }
        }
        fn push_hz(&mut self, hz: DataHazard) {
            if self.hazards.len() < 16
                && (hz.code != "SCHEMA_DRIFT"
                    || self.hazards.iter().filter(|h| h.code == "SCHEMA_DRIFT").count() < 5)
            {
                self.hazards.push(hz);
            }
        }
        fn push_schema_drift(&mut self, shard_path: &Path, shard_cols: usize, base_cols: usize) {
            self.push_hz(DataHazard::warn(
                "SCHEMA_DRIFT",
                shard_path.file_name().and_then(|s| s.to_str()).unwrap_or("shard"),
                format!(
                    "shard schema ({shard_cols} cols) differs from first shard ({base_cols} cols)"
                ),
            ));
        }

        fn absorb(&mut self, shard_path: &Path, ins: ShardInspection) {
            for pk in extract_hive_partitions(shard_path) {
                if let Some((k, _)) = pk.split_once('=') {
                    self.part_keys.insert(k.to_string());
                }
            }
            self.file_bytes += ins.file_bytes;
            self.had_corrupt_shard |= ins.hazards.iter().any(|h| h.severity == "error");
            let sname = shard_path.file_name().and_then(|n| n.to_str()).unwrap_or("shard");
            for hz in ins.hazards {
                self.push_hz(DataHazard { location: format!("{sname}:{}", hz.location), ..hz });
            }
            let Some(ok) = ins.ok else {
                self.had_corrupt_shard = true;
                return;
            };
            (self.rows, self.rgs, self.shards_ok) =
                (self.rows + ok.num_rows, self.rgs + ok.row_group_count, self.shards_ok + 1);
            if self.created_by.is_none() {
                self.created_by = ok.created_by;
            }
            if ok.merged_in_place {
                if ok.schema_drifted {
                    self.push_schema_drift(
                        shard_path,
                        ok.orig_col_count,
                        self.base_leaves.as_ref().map_or(0, Vec::len),
                    );
                }
                return self.take_samples(ok.sample_rows);
            }
            let Some(bleaves) = self.base_leaves.take() else {
                self.take_samples(ok.sample_rows);
                (self.base_leaves, self.base_accs) = (Some(ok.leaves), ok.accs);
                return;
            };
            if bleaves.len() == ok.orig_col_count && schemas_match_exact(&bleaves, &ok.leaves) {
                self.take_samples(ok.sample_rows);
                for ((bl, dst), src) in bleaves.iter().zip(&mut self.base_accs).zip(ok.accs) {
                    merge_col_stat_acc(dst, src, bl);
                }
            } else {
                if schemas_sig_differ(&bleaves, &ok.leaves, ok.orig_col_count) {
                    self.push_schema_drift(shard_path, ok.orig_col_count, bleaves.len());
                }
                let mut ok_accs = ok.accs;
                let other_idx: Option<HashMap<&str, usize>> = (bleaves.len() > 8).then(|| {
                    ok.leaves.iter().enumerate().map(|(i, l)| (l.path_dotted.as_str(), i)).collect()
                });
                for (idx, bl) in bleaves.iter().enumerate() {
                    let dst = &mut self.base_accs[idx];
                    let found_i = match &other_idx {
                        Some(m) => m.get(bl.path_dotted.as_str()).copied(),
                        None => ok.leaves.iter().position(|l| l.path_dotted == bl.path_dotted),
                    };
                    if let Some(oi) = found_i {
                        let (ol, src) = (&ok.leaves[oi], core::mem::take(&mut ok_accs[oi]));
                        if (ol.phys_type, &ol.display_type, ol.scale)
                            == (bl.phys_type, &bl.display_type, bl.scale)
                        {
                            merge_col_stat_acc(dst, src, bl);
                        } else {
                            (dst.val_sum, dst.null_sum, dst.comp_sum, dst.uncomp_sum) = (
                                dst.val_sum + src.val_sum,
                                dst.null_sum + src.null_sum,
                                dst.comp_sum + src.comp_sum,
                                dst.uncomp_sum + src.uncomp_sum,
                            );
                            (dst.has_null, dst.null_invalid) =
                                (dst.has_null | src.has_null, dst.null_invalid | src.null_invalid);
                            if ok.num_rows > 0
                                && src.val_sum > 0
                                && !(src.has_null
                                    && !src.null_invalid
                                    && src.null_sum == src.val_sum)
                            {
                                (dst.min.invalid, dst.max.invalid) = (true, true);
                            }
                        }
                    } else if ok.num_rows > 0 {
                        dst.null_invalid = true;
                    }
                }
            }
            self.base_leaves = Some(bleaves);
        }

        fn merge(&mut self, other: Self) {
            (self.file_bytes, self.rows, self.rgs) =
                (self.file_bytes + other.file_bytes, self.rows + other.rows, self.rgs + other.rgs);
            self.had_corrupt_shard |= other.had_corrupt_shard;
            self.part_keys.extend(other.part_keys);
            if self.created_by.is_none() {
                self.created_by = other.created_by;
            }
            for hz in other.hazards {
                self.push_hz(hz);
            }
            if other.shards_ok == 0 {
                return;
            }
            self.take_samples(other.sample_rows);
            if let Some(ref bleaves) = self.base_leaves {
                self.shards_ok += other.shards_ok;
                for ((bl, dst), src) in bleaves.iter().zip(&mut self.base_accs).zip(other.base_accs)
                {
                    merge_col_stat_acc(dst, src, bl);
                }
            } else {
                (self.shards_ok, self.base_leaves, self.base_accs) =
                    (other.shards_ok, other.base_leaves, other.base_accs);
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
    let wide_shard = acc.base_leaves.as_ref().is_some_and(|c| c.len() > 256);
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
        let run_slice =
            |slice: &[PathBuf], wl: Option<Vec<LeafColSchema>>| -> io::Result<ShardFold> {
                let mut tbuf = Vec::with_capacity(INITIAL_TAIL_PROBE);
                let mut fold = ShardFold {
                    base_leaves: wl,
                    base_accs: vec![ColStatAcc::default(); seed_ncols],
                    ..Default::default()
                };
                for sp in slice {
                    fold.inspect_and_absorb(
                        sp,
                        workers_need_samples && fold.sample_rows.is_empty(),
                        &mut tbuf,
                    )?;
                }
                Ok(fold)
            };
        let scoped = std::thread::scope(|scope| {
            let handles = rest
                .chunks(chunk_sz)
                .map(|slice| {
                    let wl = seed_leaves.clone();
                    std::thread::Builder::new()
                        .stack_size(512 * 1024)
                        .spawn_scoped(scope, move || run_slice(slice, wl))
                })
                .collect();
            crate::tabular::collect_scoped(handles)
        })?;
        match scoped {
            Some(outs) => outs.into_iter().for_each(|wo| acc.merge(wo)),
            None => rest.iter().try_for_each(|sp| {
                acc.inspect_and_absorb(sp, acc.sample_rows.is_empty(), &mut tail0)
            })?,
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
        let p = ent.path();
        let Ok(meta) = fs::symlink_metadata(&p) else { continue };
        if is_symlink_or_reparse(&meta) {
            continue;
        }
        if meta.is_dir() {
            if ent.file_name().to_str().is_some_and(|s| s.starts_with('.')) {
                continue;
            }
            let _ = collect_parquet_shards(&p, depth + 1, out, cap_truncated);
        } else if meta.is_file()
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
    path.components()
        .filter_map(|c| {
            let s = c.as_os_str().to_str()?;
            let (k, v) = s.split_once('=')?;
            (!k.is_empty()
                && !v.is_empty()
                && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
            .then(|| s.to_string())
        })
        .collect()
}

fn flatten_parquet_schema(elems: &[RawSchemaElem]) -> Vec<LeafColSchema> {
    if elems.len() <= 1 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut idx = 1usize;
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
    let rep = cur.repetition.unwrap_or(1);
    let def_lv = parent_def + u16::from(rep != 0);
    let rep_lv = parent_rep + u16::from(rep == 2);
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
            nullable: def_lv > 0,
            max_def_level: def_lv,
            max_rep_level: rep_lv,
            display_type: disp,
            scale: cur.scale.unwrap_or(0),
        });
    }
    stack.pop();
}

const PHYS_NAMES: [&str; 8] =
    ["BOOLEAN", "INT32", "INT64", "INT96", "FLOAT", "DOUBLE", "BYTE_ARRAY", "FIXED_LEN_BYTE_ARRAY"];
const CODEC_NAMES: [&str; 8] =
    ["UNCOMPRESSED", "SNAPPY", "GZIP", "LZO", "BROTLI", "LZ4", "ZSTD", "LZ4_RAW"];

fn phys_type_name(t: i32) -> &'static str {
    usize::try_from(t).ok().and_then(|i| PHYS_NAMES.get(i).copied()).unwrap_or("UNKNOWN")
}

fn codec_name(c: i32) -> &'static str {
    usize::try_from(c).ok().and_then(|i| CODEC_NAMES.get(i).copied()).unwrap_or("OTHER")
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
            0 => "utf8".into(),
            5 => format!("decimal({prec},{scale})"),
            6 => "date32".into(),
            7 => "time32_ms".into(),
            8 => "time64_us".into(),
            9 => "timestamp_ms".into(),
            10 => "timestamp_us".into(),
            11..=18 => ["uint8", "uint16", "uint32", "uint64", "int8", "int16", "int32", "int64"]
                [(ct - 11) as usize]
                .into(),
            19 => "json".into(),
            _ => phys_type_name(phys).to_ascii_lowercase(),
        };
    }
    match phys {
        0..=6 => ["bool", "int32", "int64", "int96_ts", "float32", "float64", "binary"]
            [phys as usize]
            .into(),
        7 => format!("fixed_binary[{type_len}]"),
        _ => "unknown".into(),
    }
}

fn finalize_parquet_columns(
    leaves: Vec<LeafColSchema>,
    accs: Vec<ColStatAcc>,
    num_rows: u64,
) -> (Vec<ColumnXray>, u64, u64) {
    let mut cols = Vec::with_capacity(leaves.len());
    let (mut grand_comp, mut grand_uncomp) = (0u64, 0u64);

    for (leaf, ac) in leaves.into_iter().zip(accs) {
        grand_comp += ac.comp_sum;
        grand_uncomp += ac.uncomp_sum;
        let has_exact_nulls = ac.has_null && !ac.null_invalid;
        let denom = ac.val_sum.max(num_rows);
        let null_pct = (has_exact_nulls && denom > 0)
            .then(|| ((ac.null_sum as f64 * 100.0) / (denom as f64)).min(100.0));
        let min_val = ac.min.format_opt(&leaf);
        let max_val = ac.max.format_opt(&leaf);
        cols.push(ColumnXray {
            name: leaf.path_dotted,
            data_type: leaf.display_type,
            physical_type: Some(phys_type_name(leaf.phys_type).to_string()),
            nullable: leaf.nullable,
            codec: ac.codec_id.map(|c| codec_name(i32::from(c)).to_string()),
            null_count: has_exact_nulls.then_some(ac.null_sum),
            null_pct,
            approx_distinct: ac.distinct_max,
            min_val,
            max_val,
            compressed_bytes: (ac.comp_sum > 0).then_some(ac.comp_sum),
            uncompressed_bytes: (ac.uncomp_sum > 0).then_some(ac.uncomp_sum),
            ..Default::default()
        });
    }
    (cols, grand_comp, grand_uncomp)
}

fn merge_col_stat_acc(dst: &mut ColStatAcc, src: ColStatAcc, leaf: &LeafColSchema) {
    dst.val_sum += src.val_sum;
    dst.null_sum += src.null_sum;
    dst.has_null |= src.has_null;
    dst.null_invalid |= src.null_invalid;
    dst.min.invalid |= src.min.invalid;
    dst.max.invalid |= src.max.invalid;
    dst.comp_sum += src.comp_sum;
    dst.uncomp_sum += src.uncomp_sum;
    if dst.codec_id.is_none() {
        dst.codec_id = src.codec_id;
    }
    if let Some(dc) = src.distinct_max {
        dst.distinct_max = Some(dst.distinct_max.map_or(dc, |c| c.max(dc)));
    }
    if let Some(mn) = src.min.raw {
        dst.min.update(leaf, &mn, src.min.capped, src.min.orig_len, Ordering::Less);
    }
    if let Some(mx) = src.max.raw {
        dst.max.update(leaf, &mx, src.max.capped, src.max.orig_len, Ordering::Greater);
    }
}

fn signed_be_i128(b: &[u8]) -> i128 {
    let mut acc: i128 = if b.first().is_some_and(|x| x & 0x80 != 0) { -1 } else { 0 };
    for &byte in b {
        acc = (acc << 8) | i128::from(byte);
    }
    acc
}

fn compare_stat_bytes(leaf: &LeafColSchema, a: &[u8], b: &[u8]) -> Ordering {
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
                le_u64(a, 0).cmp(&le_u64(b, 0))
            } else {
                le_i64(a, 0).cmp(&le_i64(b, 0))
            }
        }
        3 if a.len() == 12 && b.len() == 12 => {
            (le_i32(a, 8), le_u64(a, 0)).cmp(&(le_i32(b, 8), le_u64(b, 0)))
        }
        4 if a.len() == 4 && b.len() == 4 => f32::from_le_bytes(a.try_into().unwrap())
            .total_cmp(&f32::from_le_bytes(b.try_into().unwrap())),
        5 if a.len() == 8 && b.len() == 8 => f64::from_le_bytes(a.try_into().unwrap())
            .total_cmp(&f64::from_le_bytes(b.try_into().unwrap())),
        6 | 7 if leaf.display_type.starts_with("decimal(") && a.len() <= 16 && b.len() <= 16 => {
            signed_be_i128(a).cmp(&signed_be_i128(b))
        }
        _ => a.cmp(b),
    }
}

fn format_scaled_decimal(val: i128, scale: i32) -> String {
    if scale <= 0 {
        let neg_sc = scale.unsigned_abs().min(38);
        return if neg_sc == 0 || val == 0 {
            val.to_string()
        } else {
            format!("{val}{}", "0".repeat(neg_sc as usize))
        };
    }
    let sc = scale.min(38) as u32;
    let sign = if val < 0 { "-" } else { "" };
    let abs = val.unsigned_abs();
    let pow = 10u128.pow(sc);
    format!("{sign}.{frac:0w$}", frac = abs % pow, w = sc as usize).replacen(
        '.',
        &format!("{}.", abs / pow),
        1,
    )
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
                le_u64(b, 0).to_string()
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
                        let head: String = sanitize_tty_str(s, true).chars().take(30).collect();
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
    format!("{:04}-{m:02}-{d:02}", y + i64::from(m <= 2))
}

fn format_epoch_ms(ts_ms: i64) -> String {
    let secs = ts_ms.div_euclid(1_000);
    let sod = secs.rem_euclid(86_400);
    format!(
        "{}T{:02}:{:02}:{:02}Z",
        format_epoch_days(secs.div_euclid(86_400)),
        sod / 3600,
        (sod % 3600) / 60,
        sod % 60
    )
}

// ============================================================================
// Bounded First-Page 3-Row Sample Decoder (`PLAIN` + `RLE_DICTIONARY` + `DELTA`)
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
    let per_col: Vec<Vec<String>> = leaves
        .iter()
        .enumerate()
        .take(n_cols)
        .map(|(col_idx, leaf)| {
            rg0_chunks
                .get(col_idx)
                .and_then(|opt| opt.as_ref())
                .and_then(|ch| decode_column_top_k(file, file_len, leaf, ch, want_rows, hazards))
                .unwrap_or_default()
        })
        .collect();

    crate::sketch::transpose_col_samples(&per_col, want_rows, leaves.len())
}

fn pread_page_hdr(file: &fs::File, off: u64) -> Option<ParsedPageHdr> {
    let mut b = [0u8; 96];
    let got = pread_full(file, &mut b, off).ok()?;
    parse_page_header(&b[..got]).ok()
}

fn decode_column_top_k(
    file: &fs::File,
    file_len: u64,
    leaf: &LeafColSchema,
    ch: &Rg0SampleChunk,
    want: usize,
    hazards: &mut Vec<DataHazard>,
) -> Option<Vec<String>> {
    if leaf.max_rep_level > 0 || want == 0 {
        return None;
    }
    let dict_off = ch.dict_page_off.filter(|&o| o > 0).map(|o| o as u64);
    let data_off = if let Some(doff) = ch.data_page_off.filter(|&o| o >= 4) {
        doff as u64
    } else {
        let doff0 = dict_off.filter(|&o| o < file_len)?;
        let ph0 = pread_page_hdr(file, doff0)?;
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
            (ph, defs, tail[..tail.len().min(64 * 1024)].to_vec())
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
                let bw = (16 - leaf.max_def_level.leading_zeros()) as usize;
                Some(decode_parquet_rle(&raw_cow[rep_b..lvl_bytes], bw, page_n)?)
            } else {
                None
            };
            let val_comp = &raw_cow[lvl_bytes..];
            let decomp = if ph.v2_is_compressed && ch.codec != 0 {
                decompress_parquet_prefix(
                    ch.codec,
                    val_comp,
                    uncomp_len.saturating_sub(lvl_bytes),
                    64 * 1024,
                )?
            } else {
                val_comp[..val_comp.len().min(64 * 1024)].to_vec()
            };
            (ph, defs, decomp)
        }
    };

    let page_n = (ph.num_values.max(0) as usize).min(want);
    let present_def = u32::from(leaf.max_def_level);
    let non_null_want = match &def_levels {
        Some(defs) => defs.iter().filter(|&&d| d == present_def).count(),
        None => page_n,
    };
    if non_null_want == 0 {
        return Some(interleave_null_samples(def_levels.as_deref(), present_def, Vec::new()));
    }

    let dict_loaded: Option<(Vec<u8>, usize, Vec<u32>)> = if matches!(ph.encoding, 2 | 8) {
        let doff = dict_off.filter(|&o| o < file_len && !payload_buf.is_empty())?;
        let indices =
            decode_parquet_rle(&payload_buf[1..], payload_buf[0] as usize, non_null_want)?;
        let max_idx = indices.iter().copied().max().unwrap_or(0) as usize;
        let dph = pread_page_hdr(file, doff).filter(|p| p.page_type == 2)?;
        let (du, dc) = (dph.uncompressed_size.max(0) as usize, dph.compressed_size.max(0) as usize);
        let want_du = fixed_phys_stride(leaf).map_or(du.min(2 * 1024 * 1024), |st| {
            max_idx.saturating_add(1).saturating_mul(st).clamp(256, 2 * 1024 * 1024).min(du.max(1))
        });
        let want_dc = dc.min(if ch.codec == 6 {
            2 * 1024 * 1024
        } else {
            want_du.saturating_add(64 * 1024).min(2 * 1024 * 1024)
        });
        let (_, dcomp) = pread_page_window(file, file_len, doff, want_dc)?;
        Some((
            decompress_parquet_prefix(ch.codec, &dcomp, du, want_du)?,
            dph.num_values.max(0) as usize,
            indices,
        ))
    } else {
        None
    };

    let non_null_vals = decode_data_payload(
        leaf,
        &payload_buf,
        ph.encoding,
        dict_loaded.as_ref().map(|(b, n, ix)| (b.as_slice(), *n, ix.as_slice())),
        non_null_want,
        hazards,
    )?;
    Some(interleave_null_samples(def_levels.as_deref(), present_def, non_null_vals))
}

#[inline]
fn fixed_phys_stride(leaf: &LeafColSchema) -> Option<usize> {
    match leaf.phys_type {
        1 | 4 => Some(4),
        2 | 5 => Some(8),
        3 => Some(12),
        7 if leaf.type_length > 0 => Some(leaf.type_length as usize),
        _ => None,
    }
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
    let take = (ph.compressed_size.max(0) as usize).min(slice.len().saturating_sub(hb));
    Some((ph, slice[hb..hb + take].to_vec()))
}

fn interleave_null_samples(
    defs: Option<&[u32]>,
    present_def: u32,
    non_null_vals: Vec<String>,
) -> Vec<String> {
    let Some(defs) = defs else { return non_null_vals };
    let mut it = non_null_vals.into_iter();
    defs.iter()
        .map(|&d| {
            if d == present_def { it.next().unwrap_or_else(|| "…".into()) } else { "NULL".into() }
        })
        .collect()
}

fn decode_def_levels_v1(buf: &[u8], max_def: u16, want: usize) -> Option<(usize, Vec<u32>)> {
    if want == 0 {
        return Some((0, Vec::new()));
    }
    if buf.len() < 4 {
        return None;
    }
    let end = 4usize.checked_add(le_u32(buf, 0) as usize)?;
    if end > buf.len() {
        return None;
    }
    let bw = (16 - max_def.leading_zeros()) as usize;
    Some((end, decode_parquet_rle(&buf[4..end], bw, want)?))
}

/// Unified Parquet RLE / Bit-Packed hybrid decoder for both definition levels and dictionary indices.
fn decode_parquet_rle(buf: &[u8], bit_width: usize, want: usize) -> Option<Vec<u32>> {
    if bit_width > 32 {
        return None;
    }
    if bit_width == 0 {
        return Some(vec![0; want]);
    }
    let mut cur = 0usize;
    let mut out = Vec::with_capacity(want);
    let mask = if bit_width == 32 { u32::MAX as u64 } else { (1u64 << bit_width) - 1 };
    while out.len() < want && cur < buf.len() {
        let hdr = read_uvarint(buf, &mut cur).ok()? as usize;
        if (hdr & 1) == 0 {
            let run_len = hdr >> 1;
            let nbytes = bit_width.div_ceil(8);
            if cur.checked_add(nbytes)? > buf.len() {
                break;
            }
            let mut val = 0u32;
            for i in 0..nbytes {
                val |= u32::from(buf[cur + i]) << (i * 8);
            }
            cur += nbytes;
            out.extend(core::iter::repeat_n(val, run_len.min(want - out.len())));
        } else {
            let groups = hdr >> 1;
            let total_vals = groups.checked_mul(8)?;
            let total_bytes = groups.checked_mul(bit_width)?;
            if cur.checked_add(total_bytes)? > buf.len() {
                break;
            }
            let pack = &buf[cur..cur + total_bytes];
            cur += total_bytes;
            let mut bit_pos = 0usize;
            for _ in 0..total_vals.min(want - out.len()) {
                let (byte_idx, bit_off) = (bit_pos / 8, bit_pos % 8);
                let mut raw = 0u64;
                for b_i in 0..8.min(pack.len().saturating_sub(byte_idx)) {
                    raw |= u64::from(pack[byte_idx + b_i]) << (b_i * 8);
                }
                out.push(((raw >> bit_off) & mask) as u32);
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
    dict: Option<(&[u8], usize, &[u32])>,
    want: usize,
    hazards: &mut Vec<DataHazard>,
) -> Option<Vec<String>> {
    match encoding {
        0 => {
            let v = decode_plain_values(leaf, payload, want, hazards);
            (!v.is_empty()).then_some(v)
        }
        2 | 8 => {
            let (dict_bytes, n_dict, indices) = dict?;
            let out: Vec<String> = indices
                .iter()
                .map(|&idx| {
                    let idx = idx as usize;
                    if idx >= n_dict {
                        "…".into()
                    } else {
                        decode_single_dict_entry(leaf, dict_bytes, idx, hazards)
                            .unwrap_or_else(|| "…".into())
                    }
                })
                .collect();
            (!out.is_empty()).then_some(out)
        }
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
    let mut acc = if leaf.phys_type == 1 { i64::from(first_val as i32) } else { first_val };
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
                    le_u64(mb_slice, i * 8)
                } else {
                    let (byte_idx, bit_off) = ((i * bw) / 8, (i * bw) % 8);
                    let mut raw = 0u128;
                    for b_i in 0..9.min(mb_slice.len().saturating_sub(byte_idx)) {
                        raw |= u128::from(mb_slice[byte_idx + b_i]) << (b_i * 8);
                    }
                    ((raw >> bit_off) as u64) & ((1u64 << bw) - 1)
                };
                acc = if leaf.phys_type == 1 {
                    i64::from(
                        (acc as i32).wrapping_add(min_delta as i32).wrapping_add(delta_u as i32),
                    )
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
    if let Some(stride) = fixed_phys_stride(leaf) {
        let start = target_idx.checked_mul(stride)?;
        let slice = dict_bytes.get(start..start.checked_add(stride)?)?;
        return decode_plain_values(leaf, slice, 1, hazards).into_iter().next();
    }
    if leaf.phys_type == 6 {
        let mut pos = 0usize;
        for i in 0..=target_idx {
            if pos.checked_add(4)? > dict_bytes.len() {
                return None;
            }
            let blen = le_u32(dict_bytes, pos) as usize;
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

fn decode_plain_values(
    leaf: &LeafColSchema,
    buf: &[u8],
    want: usize,
    hazards: &mut Vec<DataHazard>,
) -> Vec<String> {
    let (mut out, mut cur) = (Vec::with_capacity(want.min(64)), 0usize);
    for row_i in 0..want {
        if cur >= buf.len() {
            break;
        }
        match leaf.phys_type {
            0 => {
                let Some(&byte) = buf.get(row_i / 8) else { break };
                out.push((((byte >> (row_i % 8)) & 1) != 0).to_string());
                cur = row_i / 8 + usize::from(row_i % 8 == 7);
            }
            1..=5 => {
                let w = [0, 4, 8, 12, 4, 8][leaf.phys_type as usize];
                let Some(s) = buf.get(cur..cur + w) else { break };
                cur += w;
                out.push(match leaf.phys_type {
                    3 => hex_preview(s, 12),
                    4 => format!("{:.4}", f32::from_le_bytes(s.try_into().unwrap())),
                    5 => format!("{:.4}", f64::from_le_bytes(s.try_into().unwrap())),
                    _ => format_parquet_stat_value(leaf, s).unwrap_or_else(|| {
                        if w == 4 { le_i32(s, 0).to_string() } else { le_i64(s, 0).to_string() }
                    }),
                });
            }
            6 | 7 => {
                let val_b = if leaf.phys_type == 6 {
                    if cur + 4 > buf.len() {
                        break;
                    }
                    let len = le_u32(buf, cur) as usize;
                    let Some(s) = (cur + 4).checked_add(len).and_then(|e| buf.get(cur + 4..e))
                    else {
                        break;
                    };
                    cur += 4 + len;
                    if len >= 4096
                        && !hazards
                            .iter()
                            .any(|h| h.code == "WIDE_CELL_TRAP" && h.location == leaf.path_dotted)
                    {
                        hazards.push(DataHazard::warn("WIDE_CELL_TRAP", leaf.path_dotted.clone(), format!("wide binary/string cell ({len} bytes) — exclude or slice column in queries")));
                    }
                    s
                } else {
                    let fl = leaf.type_length.max(1) as usize;
                    let Some(s) = cur.checked_add(fl).and_then(|e| buf.get(cur..e)) else { break };
                    cur += fl;
                    out.push(
                        format_parquet_stat_value(leaf, s).unwrap_or_else(|| hex_preview(s, 12)),
                    );
                    continue;
                };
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
            _ => break,
        }
    }
    out
}

fn read_stream_capped(mut dec: impl Read, cap: usize) -> Option<Vec<u8>> {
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
        2 => read_stream_capped(GzDecoder::new(comp_prefix), cap),
        6 => read_stream_capped(ruzstd::decoding::StreamingDecoder::new(comp_prefix).ok()?, cap),
        7 => decompress_lz4_raw_prefix(comp_prefix, cap),
        _ => None,
    }
}

fn read_lz4_ext(src: &[u8], cur: &mut usize, mut len: usize) -> Result<usize, usize> {
    loop {
        let Some(&ext) = src.get(*cur) else { return Err(len) };
        *cur += 1;
        len = len.checked_add(ext as usize).ok_or(0usize)?;
        if ext != 255 {
            return Ok(len);
        }
    }
}

fn decompress_lz4_raw_prefix(src: &[u8], max_out: usize) -> Option<Vec<u8>> {
    if max_out == 0 {
        return Some(Vec::new());
    }
    let (mut out, mut cur) = (Vec::with_capacity(max_out.min(64 * 1024)), 0usize);
    while cur < src.len() && out.len() < max_out {
        let token = src[cur];
        cur += 1;
        let lit_len = match token >> 4 {
            15 => match read_lz4_ext(src, &mut cur, 15) {
                Ok(n) => n,
                Err(0) => return None,
                Err(_) => return (!out.is_empty()).then_some(out),
            },
            n => n as usize,
        };
        let avail_lit = src.len().saturating_sub(cur).min(lit_len);
        out.extend_from_slice(&src[cur..cur + avail_lit.min(max_out - out.len())]);
        cur += avail_lit;
        if avail_lit < lit_len
            || out.len() >= max_out
            || cur.checked_add(2).is_none_or(|e| e > src.len())
        {
            break;
        }
        let offset = u16::from_le_bytes([src[cur], src[cur + 1]]) as usize;
        cur += 2;
        if offset == 0 || offset > out.len() {
            return (!out.is_empty()).then_some(out);
        }
        let match_len = match token & 0x0f {
            15 => match read_lz4_ext(src, &mut cur, 19) {
                Ok(n) => n,
                Err(0) => return None,
                Err(partial) => {
                    let _ = snappy_copy(&mut out, offset, partial, max_out);
                    return (!out.is_empty()).then_some(out);
                }
            },
            n => (n as usize) + 4,
        };
        snappy_copy(&mut out, offset, match_len, max_out)?;
    }
    (!out.is_empty()).then_some(out)
}

fn decompress_snappy_prefix(src: &[u8], max_out: usize) -> Option<Vec<u8>> {
    let mut cur = 0usize;
    let cap = usize::try_from(read_uvarint(src, &mut cur).ok()?).ok()?.min(max_out);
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
                out.extend_from_slice(&src[cur..cur + avail.min(cap - out.len())]);
                cur += avail;
                if avail < lit_len {
                    break;
                }
            }
            mode => {
                let (copy_len, offset) = match mode {
                    1 => {
                        let Some(&lo_b) = src.get(cur) else { break };
                        cur += 1;
                        (
                            (((tag >> 2) & 0x07) as usize) + 4,
                            (((tag >> 5) as usize) << 8) | (lo_b as usize),
                        )
                    }
                    2 => {
                        if cur + 2 > src.len() {
                            break;
                        }
                        let off = u16::from_le_bytes([src[cur], src[cur + 1]]) as usize;
                        cur += 2;
                        (((tag >> 2) as usize) + 1, off)
                    }
                    _ => {
                        if cur + 4 > src.len() {
                            break;
                        }
                        let off = le_u32(src, cur) as usize;
                        cur += 4;
                        (((tag >> 2) as usize) + 1, off)
                    }
                };
                if offset == 0 || offset > out.len() {
                    return (!out.is_empty()).then_some(out);
                }
                snappy_copy(&mut out, offset, copy_len, cap)?;
            }
        }
    }
    (!out.is_empty()).then_some(out)
}

fn snappy_copy(out: &mut Vec<u8>, offset: usize, len: usize, cap: usize) -> Option<()> {
    let len = len.min(cap.saturating_sub(out.len()));
    if offset == 0 || offset > out.len() {
        return None;
    }
    let start = out.len() - offset;
    for i in 0..len {
        out.push(out[start + i]);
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
    let (mut cur, mut mask) = (0usize, 0u8);
    let mut out = ParsedPageHdr { v2_is_compressed: true, ..Default::default() };
    walk_struct(b, &mut cur, |fid, tc, cur| {
        match (fid, tc) {
            (1, 5) => (out.page_type, mask) = (read_i32_zz(b, cur)?, mask | 1),
            (2, 5) => (out.uncompressed_size, mask) = (read_i32_zz(b, cur)?, mask | 2),
            (3, 5) => (out.compressed_size, mask) = (read_i32_zz(b, cur)?, mask | 4),
            (5 | 7 | 8, 12) => {
                let v2 = fid == 8;
                walk_struct(b, cur, |sf, st, cur| {
                    match (v2, sf, st) {
                        (_, 1, 5) => out.num_values = read_i32_zz(b, cur)?,
                        (false, 2, 5) | (true, 4, 5) => out.encoding = read_i32_zz(b, cur)?,
                        (true, 5, 5) => out.def_bytes = read_i32_zz(b, cur)?,
                        (true, 6, 5) => out.rep_bytes = read_i32_zz(b, cur)?,
                        (true, 7, 1 | 2) => out.v2_is_compressed = st == 1,
                        _ => skip_value(b, cur, st, 0)?,
                    }
                    Ok(())
                })?;
            }
            _ => skip_value(b, cur, tc, 0)?,
        }
        Ok(())
    })?;
    if mask != 7 || out.uncompressed_size < 0 || out.compressed_size < 0 {
        return Err("incomplete or negative Parquet PageHeader");
    }
    out.header_bytes = cur;
    Ok(out)
}

fn validate_and_skip_row_group(b: &[u8], cur: &mut usize) -> Result<(), &'static str> {
    let mut seen_cols = false;
    walk_struct(b, cur, |fid, tc, cur| {
        if fid != 1 || tc != 9 {
            return skip_value(b, cur, tc, 0);
        }
        if core::mem::replace(&mut seen_cols, true) {
            return Err("duplicate columns list in RowGroup");
        }
        let (cnt, et) = read_list_header(b, cur)?;
        if et != 12 || cnt > MAX_SCHEMA_ELEMS {
            return Err("invalid column chunk list");
        }
        for _ in 0..cnt {
            walk_struct(b, cur, |cf, ct, cur| {
                if cf != 3 || ct != 12 {
                    return skip_value(b, cur, ct, 0);
                }
                let mut seen_path = false;
                walk_struct(b, cur, |mf, mt, cur| {
                    if mf != 3 || mt != 9 {
                        return skip_value(b, cur, mt, 0);
                    }
                    if core::mem::replace(&mut seen_path, true) {
                        return Err("duplicate path_in_schema");
                    }
                    let (pcnt, pet) = read_list_header(b, cur)?;
                    if pet != 8 || pcnt > 32 {
                        return Err("invalid path_in_schema");
                    }
                    for _ in 0..pcnt {
                        let _ = read_binary(b, cur)?;
                    }
                    Ok(())
                })
            })?;
        }
        Ok(())
    })
}

fn parse_and_aggregate_footer_into(
    b: &[u8],
    decode_samples: bool,
    in_place: Option<(&[LeafColSchema], &mut [ColStatAcc])>,
) -> Result<(StreamingFooterSummary, usize, bool, bool), &'static str> {
    let (mut cur, mut prev_fid) = (0usize, 0i16);
    let mut schema_elems: Vec<RawSchemaElem> = Vec::new();
    let (mut seen_schema, mut seen_row_groups) = (false, false);
    let (mut num_rows, mut row_group_count) = (0u64, 0usize);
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
                    validate_and_skip_row_group(b, &mut cur)?;
                }
            }
            (6, 8) => {
                created_by = Some(
                    String::from_utf8_lossy(read_binary_capped(b, &mut cur, 512)?).into_owned(),
                );
            }
            _ => skip_value(b, &mut cur, tcode, 0)?,
        }
    }

    let mut leaves = flatten_parquet_schema(&schema_elems);
    drop(schema_elems);
    let orig_leaf_count = leaves.len();

    if let Some((bleaves, baccs)) = in_place {
        let exact = schemas_match_exact(bleaves, &leaves);
        let sig_differs = schemas_sig_differ(bleaves, &leaves, orig_leaf_count);
        let leaf_by_path: HashMap<&str, usize> =
            bleaves.iter().enumerate().map(|(i, lf)| (lf.path_dotted.as_str(), i)).collect();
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
            RgScanCtx {
                was_pruned: !exact,
                col_map: col_map.as_deref(),
                present_in_shard: (!exact).then_some(present.as_slice()),
                leaves: bleaves,
                leaf_by_path: &leaf_by_path,
                accs: baccs,
                rg0_chunks: &mut rg0_chunks,
            }
            .stream_all(b, rg_list_pos, num_rows, row_group_count)?;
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
        if leaves.len() > bleaves.len() {
            leaves.retain(|l| leaf_by_path.contains_key(l.path_dotted.as_str()));
            leaves.shrink_to_fit();
        }
    }

    let was_pruned = leaves.len() != orig_leaf_count;
    let leaf_by_path: HashMap<&str, usize> =
        leaves.iter().enumerate().map(|(i, lf)| (lf.path_dotted.as_str(), i)).collect();

    let mut accs: Vec<ColStatAcc> = vec![ColStatAcc::default(); leaves.len()];
    let mut rg0_chunks: Vec<Option<Rg0SampleChunk>> = vec![None; leaves.len().min(MAX_SAMPLE_COLS)];
    RgScanCtx {
        was_pruned,
        col_map: None,
        present_in_shard: None,
        leaves: &leaves,
        leaf_by_path: &leaf_by_path,
        accs: &mut accs,
        rg0_chunks: &mut rg0_chunks,
    }
    .stream_all(b, rg_list_pos, num_rows, row_group_count)?;

    Ok((
        StreamingFooterSummary { leaves, accs, num_rows, row_group_count, created_by, rg0_chunks },
        orig_leaf_count,
        false,
        false,
    ))
}

struct RgScanCtx<'a> {
    was_pruned: bool,
    col_map: Option<&'a [Option<usize>]>,
    present_in_shard: Option<&'a [bool]>,
    leaves: &'a [LeafColSchema],
    leaf_by_path: &'a HashMap<&'a str, usize>,
    accs: &'a mut [ColStatAcc],
    rg0_chunks: &'a mut [Option<Rg0SampleChunk>],
}

impl RgScanCtx<'_> {
    fn stream_all(
        &mut self,
        b: &[u8],
        rg_list_pos: Option<(usize, usize)>,
        num_rows: u64,
        row_group_count: usize,
    ) -> Result<(), &'static str> {
        let mut cand = vec![None; self.rg0_chunks.len()];
        let mut seen_in_rg = vec![false; self.leaves.len()];
        let (mut sample_rg_found, mut path_scratch) = (false, String::with_capacity(64));

        if let Some((mut rg_cur, rg_cnt)) = rg_list_pos {
            for _ in 0..rg_cnt {
                if !sample_rg_found {
                    cand.fill(None);
                }
                seen_in_rg.fill(false);
                let capture = !sample_rg_found && !self.rg0_chunks.is_empty();
                let rg_rows = self.stream_row_group(
                    b,
                    &mut rg_cur,
                    capture,
                    &mut cand,
                    &mut seen_in_rg,
                    &mut path_scratch,
                )?;
                if !sample_rg_found && rg_rows > 0 {
                    self.rg0_chunks.copy_from_slice(&cand);
                    sample_rg_found = true;
                }
                if rg_rows > 0 {
                    for (li, &seen) in seen_in_rg.iter().enumerate() {
                        if !seen {
                            self.accs[li].null_invalid = true;
                            if self.present_in_shard.is_none_or(|p| p[li]) {
                                (self.accs[li].min.invalid, self.accs[li].max.invalid) =
                                    (true, true);
                            }
                        }
                    }
                }
            }
        }
        if num_rows > 0 {
            if let Some(pres) = self.present_in_shard {
                for (li, &is_pres) in pres.iter().enumerate() {
                    if !is_pres {
                        self.accs[li].null_invalid = true;
                    }
                }
            }
            if row_group_count == 0 {
                for (li, ac) in self.accs.iter_mut().enumerate() {
                    ac.null_invalid = true;
                    if self.present_in_shard.is_none_or(|p| p[li]) {
                        (ac.min.invalid, ac.max.invalid) = (true, true);
                    }
                }
            }
        }
        Ok(())
    }

    fn stream_row_group(
        &mut self,
        b: &[u8],
        cur: &mut usize,
        capture_samples: bool,
        cand: &mut [Option<Rg0SampleChunk>],
        seen_in_rg: &mut [bool],
        path_scratch: &mut String,
    ) -> Result<u64, &'static str> {
        let mut rg_rows = 0u64;
        walk_struct(b, cur, |fid, tc, cur| {
            if fid == 1 && tc == 9 {
                let (cnt, _) = read_list_header(b, cur)?;
                for c_pos in 0..cnt {
                    self.stream_col_chunk(
                        b,
                        cur,
                        c_pos,
                        capture_samples,
                        cand,
                        seen_in_rg,
                        path_scratch,
                    )?;
                }
            } else if fid == 3 && tc == 6 {
                rg_rows = read_i64_zz(b, cur)?.max(0) as u64;
            } else {
                skip_value(b, cur, tc, 0)?;
            }
            Ok(())
        })?;
        Ok(rg_rows)
    }

    #[allow(clippy::too_many_arguments)]
    fn stream_col_chunk(
        &mut self,
        b: &[u8],
        cur: &mut usize,
        c_pos: usize,
        capture_samples: bool,
        cand: &mut [Option<Rg0SampleChunk>],
        seen_in_rg: &mut [bool],
        path_scratch: &mut String,
    ) -> Result<(), &'static str> {
        let (mut codec, mut chunk_num_values) = (0i32, 0u64);
        let (mut total_uncompressed, mut total_compressed) = (0i64, 0i64);
        let (mut data_page_off, mut dict_page_off, mut st) = (None, None, StatSlices::default());
        path_scratch.clear();

        walk_struct(b, cur, |fid, tc, cur| {
            if fid != 3 || tc != 12 {
                return skip_value(b, cur, tc, 0);
            }
            walk_struct(b, cur, |mf, mt, cur| {
                match (mf, mt) {
                    (1, 5) => drop(read_i32_zz(b, cur)?),
                    (3, 9) => {
                        let (cnt, _) = read_list_header(b, cur)?;
                        for seg_i in 0..cnt {
                            if seg_i > 0 {
                                path_scratch.push('.');
                            }
                            path_scratch.push_str(&String::from_utf8_lossy(read_binary_capped(
                                b, cur, 256,
                            )?));
                        }
                    }
                    (4, 5) => codec = read_i32_zz(b, cur)?,
                    (5, 6) => chunk_num_values = read_i64_zz(b, cur)?.max(0) as u64,
                    (6, 6) => total_uncompressed = read_i64_zz(b, cur)?,
                    (7, 6) => total_compressed = read_i64_zz(b, cur)?,
                    (9, 6) => data_page_off = Some(read_i64_zz(b, cur)?),
                    (11, 6) => dict_page_off = Some(read_i64_zz(b, cur)?),
                    (12, 12) => st.parse(b, cur)?,
                    _ => skip_value(b, cur, mt, 0)?,
                }
                Ok(())
            })
        })?;

        let target_idx = if path_scratch.is_empty() {
            match self.col_map {
                Some(cm) => cm.get(c_pos).copied().flatten(),
                None => (!self.was_pruned && c_pos < self.leaves.len()).then_some(c_pos),
            }
        } else if !self.was_pruned
            && c_pos < self.leaves.len()
            && self.leaves[c_pos].path_dotted == *path_scratch
        {
            Some(c_pos)
        } else {
            self.leaf_by_path.get(path_scratch.as_str()).copied()
        };
        let Some(li) = target_idx else { return Ok(()) };
        seen_in_rg[li] = true;
        let leaf = &self.leaves[li];
        if leaf.display_type.starts_with("uint") {
            if !st.has_v2_min {
                st.min_slice = None;
            }
            if !st.has_v2_max {
                st.max_slice = None;
            }
        }
        let ac = &mut self.accs[li];
        ac.val_sum += chunk_num_values;
        ac.comp_sum += total_compressed.max(0) as u64;
        ac.uncomp_sum += total_uncompressed.max(0) as u64;
        if ac.codec_id.is_none() {
            ac.codec_id = Some(codec.clamp(-1, 127) as i8);
        }
        if let Some(nc) = st.null_count {
            ac.null_sum += nc;
            ac.has_null = true;
        } else if chunk_num_values > 0 {
            ac.null_invalid = true;
        }
        if chunk_num_values > 0 && st.null_count != Some(chunk_num_values) {
            ac.min.invalid |= st.min_slice.is_none();
            ac.max.invalid |= st.max_slice.is_none();
        }
        if let Some(dc) = st.distinct_count {
            ac.distinct_max = Some(ac.distinct_max.map_or(dc, |c| c.max(dc)));
        }
        if let Some(mn) = st.min_slice {
            ac.min.update(leaf, mn, false, None, Ordering::Less);
        }
        if let Some(mx) = st.max_slice {
            ac.max.update(leaf, mx, false, None, Ordering::Greater);
        }
        if capture_samples
            && let Some(slot) = cand.get_mut(li)
            && slot.is_none()
        {
            *slot = Some(Rg0SampleChunk { codec, data_page_off, dict_page_off });
        }
        Ok(())
    }
}

#[inline(always)]
fn walk_struct(
    b: &[u8],
    cur: &mut usize,
    mut f: impl FnMut(i16, u8, &mut usize) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let mut pf = 0i16;
    while let Some((fid, tc)) = read_field_header(b, cur, &mut pf)? {
        f(fid, tc, cur)?;
    }
    Ok(())
}

fn parse_schema_elem(b: &[u8], cur: &mut usize) -> Result<RawSchemaElem, &'static str> {
    let mut el = RawSchemaElem::default();
    walk_struct(b, cur, |fid, tc, cur| {
        match (fid, tc) {
            (1, 5) => el.phys_type = Some(read_i32_zz(b, cur)?),
            (2, 5) => el.type_length = Some(read_i32_zz(b, cur)?),
            (3, 5) => el.repetition = Some(read_i32_zz(b, cur)?),
            (4, 8) => el.name = String::from_utf8_lossy(read_binary_capped(b, cur, 256)?).into(),
            (5, 5) => el.num_children = Some(read_i32_zz(b, cur)?),
            (6, 5) => el.converted_type = Some(read_i32_zz(b, cur)?),
            (7, 5) => el.scale = Some(read_i32_zz(b, cur)?),
            (8, 5) => el.precision = Some(read_i32_zz(b, cur)?),
            (10, 12) => {
                let (lbl, l_sc, l_pr) = parse_logical_type(b, cur)?;
                (el.logical_label, el.scale, el.precision) =
                    (lbl, el.scale.or(l_sc), el.precision.or(l_pr));
            }
            _ => skip_value(b, cur, tc, 0)?,
        }
        Ok(())
    })?;
    Ok(el)
}

type LogicalTypeParsed = (Option<String>, Option<i32>, Option<i32>);

fn parse_logical_type(b: &[u8], cur: &mut usize) -> Result<LogicalTypeParsed, &'static str> {
    let (mut label, mut out_sc, mut out_pr) = (None, None, None);
    walk_struct(b, cur, |fid, tc, cur| {
        match (fid, tc) {
            (1 | 2 | 3 | 6 | 12 | 14, 12) => {
                skip_value(b, cur, 12, 0)?;
                label = Some(
                    match fid {
                        1 => "utf8",
                        2 => "map",
                        3 => "list",
                        6 => "date32",
                        12 => "json",
                        _ => "uuid",
                    }
                    .into(),
                );
            }
            (5, 12) => {
                let (mut sc, mut pr) = (0, 0);
                walk_struct(b, cur, |df, dt, cur| {
                    match (df, dt) {
                        (1, 5) => sc = read_i32_zz(b, cur)?,
                        (2, 5) => pr = read_i32_zz(b, cur)?,
                        _ => skip_value(b, cur, dt, 0)?,
                    }
                    Ok(())
                })?;
                (out_sc, out_pr, label) = (Some(sc), Some(pr), Some(format!("decimal({pr},{sc})")));
            }
            (8, 12) => {
                let mut unit = "us";
                walk_struct(b, cur, |tf, tt, cur| {
                    if tf == 2 && tt == 12 {
                        walk_struct(b, cur, |uf, ut, cur| {
                            unit = match uf {
                                1 => "ms",
                                3 => "ns",
                                _ => "us",
                            };
                            skip_value(b, cur, ut, 0)
                        })
                    } else {
                        skip_value(b, cur, tt, 0)
                    }
                })?;
                label = Some(format!("timestamp_{unit}"));
            }
            (10, 12) => {
                let (mut bits, mut signed) = (32, true);
                walk_struct(b, cur, |inf, it, cur| {
                    match (inf, it) {
                        (1, 3) => {
                            bits = i32::from(*b.get(*cur).ok_or("eof")?);
                            *cur += 1;
                        }
                        (2, 1 | 2) => signed = it == 1,
                        _ => skip_value(b, cur, it, 0)?,
                    }
                    Ok(())
                })?;
                label = Some(format!("{}{bits}", if signed { "int" } else { "uint" }));
            }
            _ => skip_value(b, cur, tc, 0)?,
        }
        Ok(())
    })?;
    Ok((label, out_sc, out_pr))
}

#[derive(Default)]
struct StatSlices<'a> {
    null_count: Option<u64>,
    distinct_count: Option<u64>,
    min_slice: Option<&'a [u8]>,
    max_slice: Option<&'a [u8]>,
    has_v2_min: bool,
    has_v2_max: bool,
}

impl<'a> StatSlices<'a> {
    fn parse(&mut self, b: &'a [u8], cur: &mut usize) -> Result<(), &'static str> {
        walk_struct(b, cur, |fid, tc, cur| {
            match (fid, tc) {
                (1, 8) => {
                    self.max_slice.get_or_insert(read_binary(b, cur)?);
                }
                (2, 8) => {
                    self.min_slice.get_or_insert(read_binary(b, cur)?);
                }
                (3, 6) => {
                    self.null_count = u64::try_from(read_i64_zz(b, cur)?).ok().or(self.null_count)
                }
                (4, 6) => {
                    self.distinct_count =
                        u64::try_from(read_i64_zz(b, cur)?).ok().or(self.distinct_count)
                }
                (5, 8) => (self.max_slice, self.has_v2_max) = (Some(read_binary(b, cur)?), true),
                (6, 8) => (self.min_slice, self.has_v2_min) = (Some(read_binary(b, cur)?), true),
                _ => skip_value(b, cur, tc, 0)?,
            }
            Ok(())
        })
    }
}

#[inline(always)]
fn read_uvarint(b: &[u8], cur: &mut usize) -> Result<u64, &'static str> {
    let b0 = *b.get(*cur).ok_or("unexpected EOF in Thrift varint")?;
    *cur += 1;
    if b0 < 0x80 {
        return Ok(u64::from(b0));
    }
    read_uvarint_cont(b, cur, u64::from(b0 & 0x7f))
}

#[inline(never)]
fn read_uvarint_cont(b: &[u8], cur: &mut usize, mut res: u64) -> Result<u64, &'static str> {
    for shift in (7..70).step_by(7) {
        let byte = *b.get(*cur).ok_or("unexpected EOF in Thrift varint")?;
        *cur += 1;
        res |= u64::from(byte & 0x7f) << shift;
        if (byte & 0x80) == 0 {
            return Ok(res);
        }
    }
    Err("Thrift varint overflow")
}

#[inline(always)]
fn read_i32_zz(b: &[u8], cur: &mut usize) -> Result<i32, &'static str> {
    let u = read_uvarint(b, cur)? as u32;
    Ok(((u >> 1) as i32) ^ -((u & 1) as i32))
}

#[inline(always)]
fn read_i64_zz(b: &[u8], cur: &mut usize) -> Result<i64, &'static str> {
    let u = read_uvarint(b, cur)?;
    Ok(((u >> 1) as i64) ^ -((u & 1) as i64))
}

#[inline]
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

#[inline]
fn read_binary_capped<'a>(
    b: &'a [u8],
    cur: &mut usize,
    cap: usize,
) -> Result<&'a [u8], &'static str> {
    let s = read_binary(b, cur)?;
    Ok(&s[..s.len().min(cap)])
}

#[inline(always)]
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
    let delta = i16::from(hdr >> 4);
    let fid = if delta == 0 {
        let u = read_uvarint(b, cur)? as u16;
        ((u >> 1) as i16) ^ -((u & 1) as i16)
    } else {
        prev_fid.saturating_add(delta)
    };
    *prev_fid = fid;
    Ok(Some((fid, tc)))
}

#[inline]
fn read_list_header(b: &[u8], cur: &mut usize) -> Result<(usize, u8), &'static str> {
    let hdr = *b.get(*cur).ok_or("unexpected EOF in Thrift list")?;
    *cur += 1;
    let sz_nib = (hdr >> 4) & 0x0f;
    let cnt = if sz_nib == 15 { read_uvarint(b, cur)? as usize } else { sz_nib as usize };
    Ok((cnt, hdr & 0x0f))
}

#[inline]
fn fixed_elem_width(tc: u8) -> Option<usize> {
    match tc {
        1..=3 => Some(1),
        7 => Some(8),
        13 => Some(16),
        _ => None,
    }
}

#[inline]
fn advance_fixed(b: &[u8], cur: &mut usize, n: usize) -> Result<(), &'static str> {
    let end = cur.checked_add(n).ok_or("Thrift offset overflow")?;
    if end > b.len() {
        return Err("unexpected EOF skipping fixed Thrift bytes");
    }
    *cur = end;
    Ok(())
}

fn skip_elem(b: &[u8], cur: &mut usize, tc: u8, depth: usize) -> Result<(), &'static str> {
    if matches!(tc, 1 | 2) { advance_fixed(b, cur, 1) } else { skip_value(b, cur, tc, depth) }
}

fn skip_value(b: &[u8], cur: &mut usize, tc: u8, depth: usize) -> Result<(), &'static str> {
    if depth > 24 {
        return Err("Thrift nesting depth exceeded");
    }
    match tc {
        1 | 2 => Ok(()),
        3 => advance_fixed(b, cur, 1),
        4..=6 => read_uvarint(b, cur).map(|_| ()),
        7 => advance_fixed(b, cur, 8),
        8 => read_binary(b, cur).map(|_| ()),
        9 | 10 => {
            let (cnt, et) = read_list_header(b, cur)?;
            if cnt > 4_000_000 {
                return Err("oversized Thrift list");
            }
            if let Some(w) = fixed_elem_width(et) {
                return advance_fixed(b, cur, cnt.checked_mul(w).ok_or("Thrift list overflow")?);
            }
            for _ in 0..cnt {
                skip_elem(b, cur, et, depth + 1)?;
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
            let (kt, vt) = ((kv >> 4) & 0x0f, kv & 0x0f);
            if let (Some(kw), Some(vw)) = (fixed_elem_width(kt), fixed_elem_width(vt)) {
                return advance_fixed(
                    b,
                    cur,
                    cnt.checked_mul(kw + vw).ok_or("Thrift map overflow")?,
                );
            }
            for _ in 0..cnt {
                skip_elem(b, cur, kt, depth + 1)?;
                skip_elem(b, cur, vt, depth + 1)?;
            }
            Ok(())
        }
        12 => walk_struct(b, cur, |_, stc, cur| skip_value(b, cur, stc, depth + 1)),
        13 => advance_fixed(b, cur, 16),
        _ => Err("unknown Thrift compact type code"),
    }
}
