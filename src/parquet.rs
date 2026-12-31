//! Pure-Rust zero-scan Apache Parquet X-ray (`TCompactProtocol` Thrift footer reader +
//! bounded first-page `PLAIN`/`RLE_DICTIONARY` 3-row sample decoder + partitioned shard rollup).
//!
//! Reads ONLY the trailing `64 KiB` footer via `pread` (`< 1–3 ms` even on a `100 GiB` file)
//! plus at most one `<= 256 KiB` first-page probe per sampled column.

use std::{
    borrow::Cow,
    cmp::Ordering,
    collections::{BTreeSet, HashMap},
    fmt::Write as _,
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

use flate2::read::MultiGzDecoder;

use crate::{
    hazards::DataHazard,
    sketch::{
        ColumnXray, DatasetXray, TableXray, current_sample_cap, decompress_lz4_frame_into,
        decompress_lz4_raw_prefix, decompress_zstd_into, f16_to_f32, format_epoch_days,
        format_epoch_ts, format_scaled_decimal, format_time_hms_ms, lz_copy_within,
    },
    sys::{
        FileStamp, check_umbrella_dir, clamp_cell_str, format_clean_f32, format_clean_f64, le_i32,
        le_i64, le_u16, le_u32, le_u64, open_regular_ro, pread_full, sanitize_tty_str,
        trim_utf8_trunc,
    },
};

const MAX_FOOTER_BYTES: usize = 6 * 1024 * 1024;
const INITIAL_TAIL_PROBE: usize = 64 * 1024;
const MAX_SAMPLE_COLS: usize = 16;
const MAX_PAGE_PROBE_BYTES: usize = 256 * 1024;
const MAX_SCHEMA_ELEMS: usize = 65_536;
const MAX_PROFILED_LEAVES: usize = 4096;
const STAT_RAW_CAP: usize = 136;

#[derive(Default)]
struct RawSchemaElemRef<'a> {
    phys_type: Option<i32>,
    type_length: Option<i32>,
    repetition: Option<i32>,
    name: &'a [u8],
    num_children: Option<i32>,
    converted_type: Option<i32>,
    scale: Option<i32>,
    precision: Option<i32>,
    logical_label: Option<Cow<'static, str>>,
    ts_utc: Option<bool>,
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
    ts_utc: bool,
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
            || (leaf.display_type.starts_with("decimal(") && val.len() > 32)
        {
            self.invalid = true;
            return;
        }
        let (cand_capped, cand, cand_orig) = if val.len() > STAT_RAW_CAP {
            (true, &val[..STAT_RAW_CAP], Some(val.len().min(u32::MAX as usize) as u32))
        } else {
            (already_capped, val, orig_len)
        };
        let replace = match &self.raw {
            None => true,
            Some(cur) => {
                let ord = if cand_capped || self.capped {
                    (cand, cand_capped).cmp(&(cur.as_ref(), self.capped))
                } else {
                    compare_stat_bytes(leaf, cand, cur)
                };
                if ord == Ordering::Equal
                    && cand_capped
                    && self.capped
                    && self.orig_len != cand_orig
                {
                    self.orig_len = None;
                }
                ord == want_ord
            }
        };
        if replace {
            (self.raw, self.capped, self.orig_len) = (Some(cand.into()), cand_capped, cand_orig);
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
    footer_bytes: usize,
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
fn leaf_type_eq(a: &LeafColSchema, b: &LeafColSchema) -> bool {
    a.phys_type == b.phys_type && a.display_type == b.display_type && a.scale == b.scale
}

#[inline]
fn schemas_match_exact(a: &[LeafColSchema], b: &[LeafColSchema]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(x, y)| x.path_dotted == y.path_dotted && leaf_type_eq(x, y))
}

#[inline]
fn schemas_sig_differ(a: &[LeafColSchema], b: &[LeafColSchema], orig_b_len: usize) -> bool {
    a.len() != orig_b_len
        || a.len() != b.len()
        || a.iter()
            .zip(b)
            .any(|(x, y)| x.path_dotted != y.path_dotted || x.display_type != y.display_type)
}

pub fn xray_parquet_opened(
    path: &Path,
    file: &fs::File,
    stamp: &FileStamp,
) -> io::Result<DatasetXray> {
    let mut tail_buf = Vec::with_capacity(INITIAL_TAIL_PROBE);
    let ins = inspect_parquet_opened(file, stamp, true, None, &mut tail_buf)?;
    Ok(finish_single_parquet_xray(path, ins))
}

fn inspect_parquet_shard(
    path: &Path,
    decode_samples: bool,
    in_place: Option<(&[LeafColSchema], &mut [ColStatAcc])>,
    tail: &mut Vec<u8>,
) -> io::Result<ShardInspection> {
    let (file, stamp) = open_regular_ro(path)?;
    inspect_parquet_opened(&file, &stamp, decode_samples, in_place, tail)
}

fn inspect_parquet_opened(
    file: &fs::File,
    stamp: &FileStamp,
    decode_samples: bool,
    in_place: Option<(&[LeafColSchema], &mut [ColStatAcc])>,
    tail: &mut Vec<u8>,
) -> io::Result<ShardInspection> {
    let mut hazards = Vec::new();
    let fail = |hz| Ok(ShardInspection { file_bytes: stamp.size, hazards: hz, ok: None });
    let fail1 = |c, loc: &str, msg: String| fail(vec![DataHazard::err(c, loc, msg)]);
    if stamp.size < 12 {
        let msg = format!(
            "Parquet file is only {} bytes (minimum valid Parquet is 12 bytes)",
            stamp.size
        );
        return fail1("TRUNCATED_TRAILER", "file", msg);
    }
    let probe_len = stamp.size.min(INITIAL_TAIL_PROBE as u64) as usize;
    let probe_off = stamp.size - probe_len as u64;
    tail.resize(probe_len, 0);
    let got = pread_full(file, &mut tail[..probe_len], probe_off)?;
    let mut magic_head = [0u8; 4];
    let head_ok = if probe_off == 0 {
        got >= 4 && &tail[0..4] == b"PAR1"
    } else {
        pread_full(file, &mut magic_head, 0)? >= 4 && &magic_head == b"PAR1"
    };
    const PARE_MSG: &str =
        "Parquet Modular Encryption (`PARE`) detected — key required to read footer";
    if !head_ok {
        if magic_head == *b"PARE" || (probe_off == 0 && got >= 4 && &tail[0..4] == b"PARE") {
            return fail1("ENCRYPTED_PARQUET", "offset:0", PARE_MSG.into());
        }
        hazards.push(DataHazard::err(
            "TRUNCATED_TRAILER",
            "offset:0",
            "missing leading `PAR1` magic bytes",
        ));
    }
    if got < 8 || &tail[got - 4..got] != b"PAR1" {
        hazards.push(if tail.get(got.saturating_sub(4)..got) == Some(b"PARE") {
            DataHazard::err("ENCRYPTED_PARQUET", "trailer", PARE_MSG)
        } else {
            let loc = format!("offset:{}", stamp.size.saturating_sub(4));
            DataHazard::err(
                "TRUNCATED_TRAILER",
                loc,
                "missing trailing `PAR1` magic — incomplete or crashed Parquet write",
            )
        });
        return fail(hazards);
    }
    let footer_len = le_u32(tail, got - 8) as usize;
    if footer_len == 0 || (footer_len as u64) + 8 > stamp.size {
        let msg = format!(
            "corrupt Parquet footer length ({footer_len} bytes vs file size {})",
            stamp.size
        );
        hazards.push(DataHazard::err("TRUNCATED_TRAILER", "footer_len", msg));
        return fail(hazards);
    }
    if footer_len > MAX_FOOTER_BYTES {
        let msg = format!("Parquet footer ({footer_len} bytes) exceeds 6 MiB safety cap");
        hazards.push(DataHazard::err("FOOTER_TOO_LARGE", "footer_len", msg));
        return fail(hazards);
    }

    let decode_samples = decode_samples && crate::sketch::current_sample_cap() > 0;
    let sample_leaves_ref = in_place.as_ref().map(|(bl, _)| *bl);
    let parsed_res = if footer_len + 8 <= got {
        parse_and_aggregate_footer_into(
            &tail[got - 8 - footer_len..got - 8],
            decode_samples,
            in_place,
        )
    } else {
        static BIG_FOOTER_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _big_guard = (footer_len > 256 * 1024)
            .then(|| BIG_FOOTER_LOCK.lock().unwrap_or_else(|e| e.into_inner()));
        crate::sys::resize_exact_zeroed(tail, footer_len);
        if pread_full(file, &mut tail[..footer_len], stamp.size - 8 - footer_len as u64)?
            < footer_len
        {
            *tail = Vec::with_capacity(INITIAL_TAIL_PROBE);
            hazards.push(DataHazard::err(
                "TRUNCATED_TRAILER",
                "footer",
                "short read on Parquet FileMetaData footer",
            ));
            return fail(hazards);
        }
        let res = parse_and_aggregate_footer_into(&tail[..footer_len], decode_samples, in_place);
        *tail = Vec::with_capacity(INITIAL_TAIL_PROBE);
        res
    };
    let (s, orig_col_count, merged_in_place, schema_drifted) = match parsed_res {
        Ok(s) => s,
        Err(msg) => {
            hazards.push(DataHazard::err("CORRUPT_FOOTER", "FileMetaData", msg));
            return fail(hazards);
        }
    };
    if orig_col_count > MAX_PROFILED_LEAVES {
        let msg = format!(
            "Parquet schema has {orig_col_count} leaf columns; profiling first {MAX_PROFILED_LEAVES}"
        );
        hazards.push(DataHazard::warn("WIDE_SCHEMA", "schema", msg));
    }
    let sample_rows = if decode_samples && s.num_rows > 0 {
        let sl = if merged_in_place { sample_leaves_ref.unwrap_or(&s.leaves) } else { &s.leaves };
        decode_sample_rows(file, stamp.size, sl, s.num_rows, &s.rg0_chunks, &mut hazards)
    } else {
        Vec::new()
    };

    Ok(ShardInspection {
        file_bytes: stamp.size,
        hazards,
        ok: Some(ShardOk {
            leaves: s.leaves,
            accs: s.accs,
            orig_col_count,
            footer_bytes: footer_len,
            merged_in_place,
            schema_drifted,
            num_rows: s.num_rows,
            row_group_count: s.row_group_count as u64,
            created_by: s.created_by,
            sample_rows,
        }),
    })
}

fn finish_single_parquet_xray(path: &Path, ins: ShardInspection) -> DatasetXray {
    let Some(ok) = ins.ok else {
        return DatasetXray::empty(
            path,
            "parquet",
            ins.file_bytes,
            "footer_zero_scan",
            ins.hazards,
        );
    };
    let (columns, tc, tu) = finalize_parquet_columns(ok.leaves, ok.accs, ok.num_rows);
    let ratio = (tc > 0 && tu > 0).then(|| {
        format!(
            "compression_ratio={:.2}x ({} row_groups)",
            tu as f64 / (tc as f64),
            ok.row_group_count
        )
    });
    DatasetXray {
        source_label: path.display().to_string(),
        format: "parquet".into(),
        file_bytes: ins.file_bytes,
        uncompressed_bytes: (tu > 0).then_some(tu),
        shard_count: 1,
        created_by: ok.created_by,
        partition_keys: extract_hive_partitions(path),
        cache_status: "miss".into(),
        scan_mode: "footer_zero_scan".into(),
        tables: vec![TableXray {
            name: path.file_stem().and_then(|s| s.to_str()).unwrap_or("parquet").into(),
            kind: "dataset".into(),
            row_count: Some(ok.num_rows),
            row_count_exact: true,
            row_groups_or_pages: Some(ok.row_group_count),
            columns,
            indexes_or_fks: ratio.into_iter().collect(),
            sample_rows: ok.sample_rows,
        }],
        hazards: ins.hazards,
    }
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
        max_footer_bytes: usize,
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

        fn absorb(&mut self, root_dir: &Path, shard_path: &Path, ins: ShardInspection) {
            let rel = shard_path.strip_prefix(root_dir).unwrap_or(shard_path);
            if let Some(parent) = rel.parent() {
                for comp in parent.components() {
                    if let Some((k, v)) = comp.as_os_str().to_str().and_then(|s| s.split_once('='))
                        && !k.is_empty()
                        && !v.is_empty()
                        && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        && !self.part_keys.contains(k)
                    {
                        self.part_keys.insert(k.to_string());
                    }
                }
            }
            self.file_bytes = self.file_bytes.saturating_add(ins.file_bytes);
            self.had_corrupt_shard |= ins.hazards.iter().any(|h| h.severity == "error");
            let sname = shard_path.file_name().and_then(|n| n.to_str()).unwrap_or("shard");
            for hz in ins.hazards {
                self.push_hz(DataHazard { location: format!("{sname}:{}", hz.location), ..hz });
            }
            let Some(ok) = ins.ok else {
                self.had_corrupt_shard = true;
                return;
            };
            self.max_footer_bytes = self.max_footer_bytes.max(ok.footer_bytes);
            if let Some(rsum) = self.rows.checked_add(ok.num_rows) {
                self.rows = rsum;
            } else {
                self.rows = u64::MAX;
                self.had_corrupt_shard = true;
            }
            (self.rgs, self.shards_ok) =
                (self.rgs.saturating_add(ok.row_group_count), self.shards_ok + 1);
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
                        if leaf_type_eq(ol, bl) {
                            merge_col_stat_acc(dst, src, bl);
                        } else {
                            let (ns, n_ovf) = match dst.null_sum.checked_add(src.null_sum) {
                                Some(s) => (s, false),
                                None => (u64::MAX, true),
                            };
                            (dst.val_sum, dst.null_sum, dst.comp_sum, dst.uncomp_sum) = (
                                dst.val_sum.saturating_add(src.val_sum),
                                ns,
                                dst.comp_sum.saturating_add(src.comp_sum),
                                dst.uncomp_sum.saturating_add(src.uncomp_sum),
                            );
                            (dst.has_null, dst.null_invalid) = (
                                dst.has_null | src.has_null,
                                dst.null_invalid | src.null_invalid | n_ovf,
                            );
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
            self.file_bytes = self.file_bytes.saturating_add(other.file_bytes);
            if let Some(rsum) = self.rows.checked_add(other.rows) {
                self.rows = rsum;
            } else {
                self.rows = u64::MAX;
                self.had_corrupt_shard = true;
            }
            self.rgs = self.rgs.saturating_add(other.rgs);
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
            root_dir: &Path,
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
            self.absorb(root_dir, sp, ins);
            Ok(())
        }
    }

    let mut acc = ShardFold::default();
    let mut tail0 = Vec::with_capacity(INITIAL_TAIL_PROBE);
    let want_samples = crate::sketch::current_sample_cap() > 0;
    let mut rest_start = 0usize;
    while rest_start < shards.len()
        && (acc.base_leaves.is_none() || (want_samples && acc.sample_rows.is_empty()))
    {
        let need_samples = want_samples && acc.sample_rows.is_empty();
        acc.inspect_and_absorb(dir, &shards[rest_start], need_samples, &mut tail0)?;
        rest_start += 1;
        if acc.base_leaves.is_some() && acc.shards_ok >= 16 {
            break;
        }
    }

    let rest = &shards[rest_start..];
    let wide_shard = acc.base_leaves.as_ref().is_some_and(|c| c.len() > 256)
        || acc.max_footer_bytes > 256 * 1024;
    let n_workers = if rest.len() < 8 || wide_shard {
        1
    } else {
        crate::sys::effective_worker_threads(4, rest.len().div_ceil(4).max(1))
    };
    if n_workers <= 1 {
        for sp in rest {
            let need_samples = want_samples && acc.sample_rows.is_empty();
            acc.inspect_and_absorb(dir, sp, need_samples, &mut tail0)?;
        }
    } else {
        let seed_leaves = acc.base_leaves.clone();
        let seed_ncols = seed_leaves.as_ref().map_or(0, Vec::len);
        let workers_need_samples = want_samples && acc.sample_rows.is_empty();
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
                        dir,
                        sp,
                        workers_need_samples && fold.sample_rows.is_empty(),
                        &mut tbuf,
                    )?;
                }
                Ok(fold)
            };
        let scoped = crate::tabular::run_512k_pool(rest.chunks(chunk_sz), |slice| {
            run_slice(slice, seed_leaves.clone())
        })?;
        match scoped {
            Some(outs) => outs.into_iter().for_each(|wo| acc.merge(wo)),
            None => rest.iter().try_for_each(|sp| {
                let need_samples = want_samples && acc.sample_rows.is_empty();
                acc.inspect_and_absorb(dir, sp, need_samples, &mut tail0)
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
        #[cfg(windows)]
        if ent.metadata().map_or(true, |m| crate::sys::is_symlink_or_reparse(&m)) {
            continue;
        }
        let fname = ent.file_name();
        let fs_str = fname.to_string_lossy();
        if ft.is_dir() {
            if fs_str.starts_with('.') || (fs_str.starts_with('_') && !fs_str.contains('=')) {
                continue;
            }
            let _ = collect_parquet_shards(&ent.path(), depth + 1, out, cap_truncated);
        } else if ft.is_file()
            && !fs_str.starts_with('.')
            && !fs_str.starts_with('_')
            && Path::new(&fname)
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("parquet") || e.eq_ignore_ascii_case("pq"))
        {
            out.push(ent.path());
        }
    }
    Ok(())
}

fn extract_hive_partitions(path: &Path) -> Vec<String> {
    let Some(parent) = path.parent() else { return Vec::new() };
    parent
        .components()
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

fn parse_parquet_schema_streaming(
    b: &[u8],
    cur: &mut usize,
    cnt: usize,
) -> Result<(Vec<LeafColSchema>, usize), &'static str> {
    struct Frame {
        rem: usize,
        def_lv: u16,
        rep_lv: u16,
        saved_path_len: usize,
    }
    let root = parse_schema_elem_ref(b, cur, false)?;
    if cnt == 1 {
        return Ok((Vec::new(), 0));
    }
    let root_n = (root.num_children.unwrap_or((cnt - 1) as i32).max(0) as usize).min(cnt - 1);
    let mut consumed = 1usize;
    let mut frames = Vec::with_capacity(8);
    frames.push(Frame { rem: root_n, def_lv: 0, rep_lv: 0, saved_path_len: 0 });
    let mut path_buf = String::new();
    let mut out = Vec::with_capacity(cnt.saturating_sub(1).min(512));
    let mut total = 0usize;

    while let Some(top) = frames.last_mut() {
        if top.rem == 0 || consumed >= cnt {
            let trim_len = top.saved_path_len;
            frames.pop();
            path_buf.truncate(trim_len);
            continue;
        }
        top.rem -= 1;
        let (parent_def, parent_rep) = (top.def_lv, top.rep_lv);
        let depth = frames.len() - 1;
        let keep = out.len() < MAX_PROFILED_LEAVES;
        let el = parse_schema_elem_ref(b, cur, keep)?;
        consumed += 1;
        let rep = el.repetition.unwrap_or(1);
        let (def_lv, rep_lv) = (parent_def + u16::from(rep != 0), parent_rep + u16::from(rep == 2));
        let prev_path_len = path_buf.len();
        if keep {
            if !path_buf.is_empty() {
                path_buf.push('.');
            }
            path_buf.push_str(&String::from_utf8_lossy(el.name));
        }
        if let Some(nc) = el.num_children.filter(|&n| n > 0 && el.phys_type.is_none()) {
            if depth >= 64 {
                return Err("Parquet schema nesting exceeds 64 levels");
            }
            let child_cap = (nc as usize).min(cnt - consumed);
            frames.push(Frame { rem: child_cap, def_lv, rep_lv, saved_path_len: prev_path_len });
        } else {
            total += 1;
            if keep {
                let (phys, tlen, sc) =
                    (el.phys_type.unwrap_or(6), el.type_length.unwrap_or(0), el.scale.unwrap_or(0));
                let disp = format_parquet_type(
                    phys,
                    tlen,
                    el.converted_type,
                    sc,
                    el.precision.unwrap_or(0),
                    el.logical_label.as_deref(),
                );
                out.push(LeafColSchema {
                    path_dotted: clamp_parquet_path(&path_buf),
                    phys_type: phys,
                    type_length: tlen,
                    nullable: def_lv > 0,
                    max_def_level: def_lv,
                    max_rep_level: rep_lv,
                    display_type: disp,
                    scale: sc,
                    ts_utc: el.ts_utc.unwrap_or(true),
                });
                path_buf.truncate(prev_path_len);
            }
        }
    }
    for _ in consumed..cnt {
        let _ = parse_schema_elem_ref(b, cur, false)?;
    }
    Ok((out, total))
}

const MAX_PARQUET_PATH_BYTES: usize = 256;

fn clamp_parquet_path(s: &str) -> String {
    if s.len() <= MAX_PARQUET_PATH_BYTES {
        return s.to_owned();
    }
    let head_end = crate::sys::floor_char_boundary(s, 96);
    let mut tail_start = s.len().saturating_sub(156);
    while tail_start < s.len() && !s.is_char_boundary(tail_start) {
        tail_start += 1;
    }
    let mut out = String::with_capacity(head_end + 3 + (s.len() - tail_start));
    out.push_str(&s[..head_end]);
    out.push('…');
    out.push_str(&s[tail_start..]);
    out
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
        grand_comp = grand_comp.saturating_add(ac.comp_sum);
        grand_uncomp = grand_uncomp.saturating_add(ac.uncomp_sum);
        let has_exact_nulls = (ac.has_null || num_rows == 0) && !ac.null_invalid;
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
            approx_distinct: ac.distinct_max.map(|d| d.min(denom)),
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
    dst.val_sum = dst.val_sum.saturating_add(src.val_sum);
    if let Some(ns) = dst.null_sum.checked_add(src.null_sum) {
        dst.null_sum = ns;
    } else {
        dst.null_sum = u64::MAX;
        dst.null_invalid = true;
    }
    dst.has_null |= src.has_null;
    dst.null_invalid |= src.null_invalid;
    dst.min.invalid |= src.min.invalid;
    dst.max.invalid |= src.max.invalid;
    dst.comp_sum = dst.comp_sum.saturating_add(src.comp_sum);
    dst.uncomp_sum = dst.uncomp_sum.saturating_add(src.uncomp_sum);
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
    let uint = leaf.display_type.starts_with("uint");
    match (leaf.phys_type, a.len(), b.len()) {
        (1, 4, 4) => {
            if uint {
                le_u32(a, 0).cmp(&le_u32(b, 0))
            } else {
                le_i32(a, 0).cmp(&le_i32(b, 0))
            }
        }
        (2, 8, 8) => {
            if uint {
                le_u64(a, 0).cmp(&le_u64(b, 0))
            } else {
                le_i64(a, 0).cmp(&le_i64(b, 0))
            }
        }
        (3, 12, 12) => (le_i32(a, 8), le_u64(a, 0)).cmp(&(le_i32(b, 8), le_u64(b, 0))),
        (4, 4, 4) => f32::from_bits(le_u32(a, 0)).total_cmp(&f32::from_bits(le_u32(b, 0))),
        (5, 8, 8) => f64::from_bits(le_u64(a, 0)).total_cmp(&f64::from_bits(le_u64(b, 0))),
        (7, 2, 2) if leaf.display_type == "float16" => {
            f16_to_f32(le_u16(a, 0)).total_cmp(&f16_to_f32(le_u16(b, 0)))
        }
        (6 | 7, 1.., 1..) if leaf.display_type.starts_with("decimal(") => {
            compare_signed_be_bytes(a, b)
        }
        _ => a.cmp(b),
    }
}

fn compare_signed_be_bytes(a: &[u8], b: &[u8]) -> core::cmp::Ordering {
    let (neg_a, neg_b) = ((a[0] & 0x80) != 0, (b[0] & 0x80) != 0);
    if neg_a != neg_b {
        return neg_b.cmp(&neg_a);
    }
    let pad = if neg_a { 0xFF } else { 0x00 };
    let len = a.len().max(b.len());
    for i in 0..len {
        let ba = if i < len - a.len() { pad } else { a[i - (len - a.len())] };
        let bb = if i < len - b.len() { pad } else { b[i - (len - b.len())] };
        if ba != bb {
            return ba.cmp(&bb);
        }
    }
    core::cmp::Ordering::Equal
}

fn format_parquet_decimal_be(b: &[u8], scale: i32) -> String {
    if b.len() <= 16 {
        format_scaled_decimal(signed_be_i128(b), scale)
    } else if b.len() <= 32 {
        let fill = if (b[0] & 0x80) != 0 { 0xFF } else { 0x00 };
        let mut buf32 = [fill; 32];
        buf32[32 - b.len()..].copy_from_slice(b);
        crate::arrow_ipc::format_decimal256(&buf32, scale, true)
    } else {
        hex_preview(b, 16)
    }
}

fn format_int96_ts(b: &[u8]) -> Option<String> {
    (b.len() == 12).then_some(())?;
    let (nanos, days) = (le_u64(b, 0), i64::from(le_i32(b, 8)).checked_sub(2_440_588)?);
    let total_secs = days.checked_mul(86_400)?.checked_add((nanos / 1_000_000_000) as i64)?;
    let base = format_epoch_ts(total_secs, 1, false);
    let sub_ns = nanos % 1_000_000_000;
    Some(if sub_ns == 0 {
        format!("{base}Z")
    } else if sub_ns.is_multiple_of(1_000_000) {
        format!("{base}.{:03}Z", sub_ns / 1_000_000)
    } else {
        format!("{base}.{:06}Z", sub_ns / 1_000)
    })
}

fn format_uuid_bytes(b: &[u8]) -> String {
    let mut s = String::with_capacity(36);
    for (i, &v) in b[..16].iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            s.push('-');
        }
        let _ = write!(s, "{v:02x}");
    }
    s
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
    let dt = leaf.display_type.as_str();
    Some(match leaf.phys_type {
        0 => (b.first().copied().unwrap_or(0) != 0).to_string(),
        1 if b.len() == 4 && dt.starts_with("uint") => le_u32(b, 0).to_string(),
        1 if b.len() == 4 => {
            let v = le_i32(b, 0);
            match dt {
                "date32" => format_epoch_days(i64::from(v)),
                "time32_ms" => format_time_hms_ms(i64::from(v), 1_000),
                "time32_s" => format_time_hms_ms(i64::from(v), 1),
                s if s.starts_with("decimal(") => format_scaled_decimal(i128::from(v), leaf.scale),
                _ => v.to_string(),
            }
        }
        2 if b.len() == 8 && dt.starts_with("uint") => le_u64(b, 0).to_string(),
        2 if b.len() == 8 => {
            let v = le_i64(b, 0);
            match dt {
                "timestamp_ms" => format_epoch_ts(v, 1_000, leaf.ts_utc),
                "timestamp_us" => format_epoch_ts(v, 1_000_000, leaf.ts_utc),
                "timestamp_ns" => format_epoch_ts(v, 1_000_000_000, leaf.ts_utc),
                "time64_us" => format_time_hms_ms(v, 1_000_000),
                "time64_ns" => format_time_hms_ms(v, 1_000_000_000),
                s if s.starts_with("decimal(") => format_scaled_decimal(i128::from(v), leaf.scale),
                _ => v.to_string(),
            }
        }
        3 if b.len() == 12 => format_int96_ts(b).unwrap_or_else(|| hex_preview(b, 12)),
        4 if b.len() == 4 => format_clean_f32(f32::from_le_bytes(b.try_into().unwrap())),
        5 if b.len() == 8 => format_clean_f64(f64::from_le_bytes(b.try_into().unwrap())),
        6 | 7 if dt == "float16" && b.len() == 2 && !capped => {
            format_clean_f32(f16_to_f32(u16::from_le_bytes([b[0], b[1]])))
        }
        6 | 7 if dt == "uuid" && b.len() == 16 && !capped => format_uuid_bytes(b),
        6 | 7 if dt.starts_with("decimal(") && !b.is_empty() && !capped => {
            format_parquet_decimal_be(b, leaf.scale)
        }
        6 | 7
            if (dt == "binary" || dt.starts_with("fixed_binary["))
                && b.iter().any(|&c| c < 0x20 || c == 0x7f) =>
        {
            hex_preview(b, 16)
        }
        6 | 7 => match (core::str::from_utf8(trim_utf8_trunc(b, capped)).ok(), capped) {
            (Some(s), false) => clamp_cell_str(s, 44),
            (Some(s), true) => {
                let head: String = sanitize_tty_str(s, true).chars().take(30).collect();
                orig_len.map_or_else(|| format!("{head}…"), |ol| format!("{head}…[{ol}B]"))
            }
            (None, _) => hex_preview(b, 16),
        },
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
    let want_rows = usize::try_from(num_rows).unwrap_or(usize::MAX).min(current_sample_cap());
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
    let mut dict_off = ch.dict_page_off.filter(|&o| o >= 4).map(|o| o as u64);
    let mut data_off = ch.data_page_off.filter(|&o| o >= 4).map(|o| o as u64).or(dict_off)?;
    if data_off >= file_len {
        return None;
    }

    let data_probe_cap = if ch.codec == 6 { 2 * 1024 * 1024 } else { MAX_PAGE_PROBE_BYTES };
    let (mut ph, mut data_raw_prefix) =
        pread_page_window(file, file_len, data_off, data_probe_cap)?;
    let mut preloaded_dict: Option<(ParsedPageHdr, Vec<u8>)> = None;
    if ph.page_type == 2 {
        dict_off = Some(data_off);
        data_off = data_off
            .checked_add(ph.header_bytes as u64)?
            .checked_add(u64::try_from(ph.compressed_size).ok()?)?;
        if data_off >= file_len {
            return None;
        }
        preloaded_dict = Some((ph, data_raw_prefix));
        (ph, data_raw_prefix) = pread_page_window(file, file_len, data_off, data_probe_cap)?;
    }
    if ph.page_type != 0 && ph.page_type != 3 {
        return None;
    }

    let (ph, def_levels, payload_owner, payload_range, expected_val_bytes, val_file_off) = {
        let page_n = usize::try_from(ph.num_values).ok()?.min(want);
        if page_n == 0 {
            return Some(Vec::new());
        }
        if ph.page_type == 3 && ph.v2_num_nulls >= ph.num_values {
            return Some(vec!["NULL".into(); page_n]);
        }
        let page_compressed = ch.codec != 0 && (ph.page_type != 3 || ph.v2_is_compressed);
        let full_page_enc = matches!(ph.encoding, 6 | 7) || (ph.encoding == 9 && page_compressed);
        let decomp_cap = if full_page_enc { 2 * 1024 * 1024 } else { 64 * 1024 };
        let full_comp = usize::try_from(ph.compressed_size).ok()?.min(2 * 1024 * 1024);
        if full_page_enc && data_raw_prefix.len() < full_comp {
            data_raw_prefix = pread_page_window(file, file_len, data_off, full_comp)?.1;
        }
        let uncomp_len = usize::try_from(ph.uncompressed_size).ok()?;
        if ph.page_type == 0 {
            let mut decomp = if ch.codec == 0 {
                let mut raw = core::mem::take(&mut data_raw_prefix);
                raw.truncate(uncomp_len);
                raw
            } else {
                if ph.encoding == 9 && uncomp_len > 2 * 1024 * 1024 {
                    return None;
                }
                decompress_parquet_prefix(ch.codec, &data_raw_prefix, uncomp_len, decomp_cap)?
            };
            if leaf.max_def_level > 0 {
                let bw_v1 = (16 - leaf.max_def_level.leading_zeros()) as usize;
                let (hdr_pad, def_b_v1) = match ph.v1_def_encoding {
                    3 if decomp.len() >= 4 => (4usize, Some(le_u32(&decomp, 0) as usize)),
                    4 => (
                        0usize,
                        usize::try_from(ph.num_values)
                            .ok()
                            .and_then(|n| n.checked_mul(bw_v1))
                            .map(|bits| bits.div_ceil(8)),
                    ),
                    _ => (0, None),
                };
                if let Some(db) = def_b_v1
                    && let Some(need) =
                        hdr_pad.checked_add(db).and_then(|x| x.checked_add(decomp_cap))
                    && hdr_pad.saturating_add(db) > decomp.len()
                    && need <= 2 * 1024 * 1024
                {
                    if ch.codec == 0 {
                        decomp =
                            pread_page_window(file, file_len, data_off, need.min(full_comp))?.1;
                        decomp.truncate(uncomp_len);
                    } else {
                        drop(decomp);
                        if data_raw_prefix.len() < full_comp {
                            data_raw_prefix =
                                pread_page_window(file, file_len, data_off, full_comp)?.1;
                        }
                        decomp = decompress_parquet_prefix(
                            ch.codec,
                            &data_raw_prefix,
                            uncomp_len,
                            need,
                        )?;
                    }
                }
            }
            let mut vpos = 0usize;
            let defs = if leaf.max_def_level > 0 {
                let (end_pos, d) = decode_def_levels_v1(
                    &decomp,
                    leaf.max_def_level,
                    ph.v1_def_encoding,
                    usize::try_from(ph.num_values).ok()?,
                    page_n,
                )?;
                vpos = end_pos;
                Some(d)
            } else {
                None
            };
            if vpos > decomp.len() || vpos > uncomp_len {
                return None;
            }
            let end = vpos.saturating_add(decomp_cap).min(decomp.len());
            let voff = (ch.codec == 0)
                .then(|| data_off.checked_add((ph.header_bytes + vpos) as u64))
                .flatten();
            (ph, defs, decomp, vpos..end, uncomp_len - vpos, voff)
        } else {
            let rep_b = usize::try_from(ph.rep_bytes).ok()?;
            let def_b = usize::try_from(ph.def_bytes).ok()?;
            let lvl_bytes = rep_b.checked_add(def_b)?;
            if lvl_bytes > 1_572_864 || lvl_bytes > uncomp_len {
                return None;
            }
            let val_cap = if ph.encoding == 9 && !page_compressed { 0 } else { decomp_cap };
            let need_comp = lvl_bytes.saturating_add(val_cap).min(full_comp);
            let raw_cow = if data_raw_prefix.len() < need_comp {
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
            let exp_vb = uncomp_len - lvl_bytes;
            if page_compressed {
                if ph.encoding == 9 && exp_vb > 2 * 1024 * 1024 {
                    return None;
                }
                let decomp =
                    decompress_parquet_prefix(ch.codec, &raw_cow[lvl_bytes..], exp_vb, decomp_cap)?;
                let len = decomp.len();
                (ph, defs, decomp, 0..len, exp_vb, None)
            } else {
                let end = lvl_bytes.saturating_add(decomp_cap).min(raw_cow.len());
                let voff = data_off.checked_add((ph.header_bytes + lvl_bytes) as u64);
                (ph, defs, raw_cow, lvl_bytes..end, exp_vb, voff)
            }
        }
    };
    let payload_buf = &payload_owner[payload_range];

    let page_n = (ph.num_values as usize).min(want);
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
        let (dph, dcomp, du, want_du) =
            resolve_dict_window(file, file_len, doff, ch.codec, leaf, max_idx, preloaded_dict)?;
        Some((
            decompress_parquet_prefix(ch.codec, &dcomp, du, want_du)?,
            usize::try_from(dph.num_values).ok()?,
            indices,
        ))
    } else {
        None
    };

    let dict_ref = dict_loaded.as_ref().map(|(b, n, ix)| (b.as_slice(), *n, ix.as_slice()));
    let non_null_vals = decode_data_payload(
        (file, file_len, val_file_off, expected_val_bytes),
        leaf,
        (payload_buf, ph.encoding, ph.page_type == 3),
        dict_ref,
        non_null_want,
        hazards,
    )?;
    Some(interleave_null_samples(def_levels.as_deref(), present_def, non_null_vals))
}

fn resolve_dict_window(
    file: &fs::File,
    file_len: u64,
    doff: u64,
    codec: i32,
    leaf: &LeafColSchema,
    max_idx: usize,
    preloaded: Option<(ParsedPageHdr, Vec<u8>)>,
) -> Option<(ParsedPageHdr, Vec<u8>, usize, usize)> {
    let (dph, mut dcomp) = match preloaded {
        Some(p) => p,
        None => pread_page_window(file, file_len, doff, 4096)?,
    };
    if dph.page_type != 2 {
        return None;
    }
    let (du, dc) =
        (usize::try_from(dph.uncompressed_size).ok()?, usize::try_from(dph.compressed_size).ok()?);
    let want_du = fixed_phys_stride(leaf).map_or(du.min(2 * 1024 * 1024), |st| {
        max_idx.saturating_add(1).saturating_mul(st).clamp(256, 2 * 1024 * 1024).min(du.max(1))
    });
    let cap_dc = if codec == 6 {
        2 * 1024 * 1024
    } else {
        want_du.saturating_add(64 * 1024).min(2 * 1024 * 1024)
    };
    let avail = usize::try_from(file_len.saturating_sub(doff + dph.header_bytes as u64))
        .unwrap_or(usize::MAX);
    let want_dc = dc.min(cap_dc).min(avail);
    if dcomp.len() < want_dc {
        let already = dcomp.len();
        dcomp.reserve_exact(want_dc - already);
        dcomp.resize(want_dc, 0);
        let got =
            pread_full(file, &mut dcomp[already..], doff + (dph.header_bytes + already) as u64)
                .ok()?;
        dcomp.truncate(already + got);
    }
    Some((dph, dcomp, du, want_du))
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
    let mut stack = [0u8; 4096];
    let first_len = ((file_len - page_off).min(stack.len() as u64)) as usize;
    let got0 = pread_full(file, &mut stack[..first_len], page_off).ok()?;
    let (ph, init_slice, heap_hdr) = match parse_page_header(&stack[..got0]) {
        Ok(ph) => (ph, &stack[..got0], Vec::new()),
        Err(_) if got0 == stack.len() => {
            let wide_cap = ((file_len - page_off).min(32 * 1024)) as usize;
            let mut hbuf = vec![0u8; wide_cap];
            let g = pread_full(file, &mut hbuf, page_off).ok()?;
            let ph = parse_page_header(&hbuf[..g]).ok()?;
            hbuf.truncate(g);
            (ph, &[][..], hbuf)
        }
        Err(_) => return None,
    };
    let src = if heap_hdr.is_empty() { init_slice } else { heap_hdr.as_slice() };
    let hb = ph.header_bytes;
    if hb > src.len() {
        return None;
    }
    let avail_in_file =
        usize::try_from(file_len.saturating_sub(page_off.saturating_add(hb as u64)))
            .unwrap_or(usize::MAX);
    let want = usize::try_from(ph.compressed_size.max(0))
        .unwrap_or(usize::MAX)
        .min(max_payload_bytes)
        .min(avail_in_file);
    let already = src.len() - hb;
    if want <= already {
        return Some((ph, src[hb..hb + want].to_vec()));
    }
    let mut out = vec![0u8; want];
    out[..already].copy_from_slice(&src[hb..]);
    let got_more = pread_full(file, &mut out[already..], page_off + (hb + already) as u64).ok()?;
    out.truncate(already + got_more);
    Some((ph, out))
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

fn decode_def_levels_v1(
    buf: &[u8],
    max_def: u16,
    def_encoding: i32,
    num_values: usize,
    want: usize,
) -> Option<(usize, Vec<u32>)> {
    let bw = (16 - max_def.leading_zeros()) as usize;
    if bw == 0 {
        return Some((0, vec![0; want]));
    }
    match def_encoding {
        3 => {
            if buf.len() < 4 {
                return None;
            }
            let end = 4usize.checked_add(le_u32(buf, 0) as usize)?;
            if end > buf.len() {
                return None;
            }
            Some((end, decode_parquet_rle(&buf[4..end], bw, want)?))
        }
        4 => {
            if bw > 32 || want > num_values {
                return None;
            }
            let end = num_values.checked_mul(bw)?.div_ceil(8);
            let pack = buf.get(..end)?;
            let mask = if bw == 32 { u32::MAX as u64 } else { (1u64 << bw) - 1 };
            let mut out = Vec::with_capacity(want);
            for i in 0..want {
                let bit_pos = i * bw;
                let (byte_idx, bit_off) = (bit_pos / 8, bit_pos % 8);
                let mut raw = 0u64;
                for b_i in 0..8.min(pack.len().saturating_sub(byte_idx)) {
                    raw |= u64::from(pack[byte_idx + b_i]) << (b_i * 8);
                }
                out.push(((raw >> bit_off) & mask) as u32);
            }
            Some((end, out))
        }
        _ => None,
    }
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
        let hdr = usize::try_from(read_uvarint(buf, &mut cur).ok()?).ok()?;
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
    (out.len() == want).then_some(out)
}

type PageIo<'a> = (&'a fs::File, u64, Option<u64>, usize);

fn decode_data_payload(
    io_ctx: PageIo<'_>,
    leaf: &LeafColSchema,
    (payload, encoding, is_v2): (&[u8], i32, bool),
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
                    ((idx as usize) < n_dict)
                        .then(|| decode_single_dict_entry(leaf, dict_bytes, idx as usize, hazards))
                        .flatten()
                        .unwrap_or_else(|| "…".into())
                })
                .collect();
            (!out.is_empty()).then_some(out)
        }
        5 if matches!(leaf.phys_type, 1 | 2) => decode_delta_binary_packed(leaf, payload, want),
        3 if leaf.phys_type == 0 => {
            let pfx_len =
                (payload.len() >= 4).then(|| usize::try_from(le_u32(payload, 0)).ok()).flatten();
            let rle_slice = if is_v2 && pfx_len.and_then(|n| n.checked_add(4)) != Some(io_ctx.3) {
                payload
            } else {
                let len = pfx_len?;
                &payload[4..4usize.saturating_add(len).min(payload.len())]
            };
            let out: Vec<String> = decode_parquet_rle(rle_slice, 1, want)?
                .into_iter()
                .map(|b| (b != 0).to_string())
                .collect();
            (!out.is_empty()).then_some(out)
        }
        6 if leaf.phys_type == 6 => decode_delta_length_byte_array(leaf, payload, want, hazards),
        7 if matches!(leaf.phys_type, 6 | 7) => {
            decode_delta_byte_array(leaf, payload, want, hazards)
        }
        9 => decode_byte_stream_split(io_ctx, leaf, payload, want, hazards),
        _ => None,
    }
}

/// Decodes a `DELTA_BINARY_PACKED` integer stream from `payload[*cur..]`, returning the first
/// `want` decoded `i64` values AND advancing `*cur` past all miniblocks in the stream.
fn decode_delta_i64_stream(
    payload: &[u8],
    cur: &mut usize,
    want: usize,
    wrap_i32: bool,
    advance_to_end: bool,
) -> Option<Vec<i64>> {
    let block_size = usize::try_from(read_uvarint(payload, cur).ok()?).ok()?;
    let miniblocks = usize::try_from(read_uvarint(payload, cur).ok()?).ok()?;
    let total_count = usize::try_from(read_uvarint(payload, cur).ok()?).ok()?;
    let first_val = read_i64_zz(payload, cur).ok()?;
    if block_size == 0
        || block_size > 1_048_576
        || miniblocks == 0
        || miniblocks > 1024
        || !block_size.is_multiple_of(miniblocks)
        || !(block_size / miniblocks).is_multiple_of(8)
    {
        return None;
    }
    let target = want.min(total_count);
    let mut out = Vec::with_capacity(target);
    if total_count == 0 {
        return Some(out);
    }
    let mut acc = if wrap_i32 { i64::from(first_val as i32) } else { first_val };
    if target > 0 {
        out.push(acc);
    }
    let vals_per_mb = block_size / miniblocks;
    let mut decoded_total = 1usize;
    while decoded_total < total_count && (advance_to_end || out.len() < target) {
        let min_delta = read_i64_zz(payload, cur).ok()?;
        let bws = payload.get(*cur..cur.checked_add(miniblocks)?)?;
        *cur += miniblocks;
        for &bw_u8 in bws {
            if decoded_total >= total_count || (!advance_to_end && out.len() >= target) {
                break;
            }
            let bw = bw_u8 as usize;
            if bw > 64 {
                return None;
            }
            let mb_bytes = vals_per_mb.checked_mul(bw)? / 8;
            let mb_slice = payload.get(*cur..cur.checked_add(mb_bytes)?)?;
            *cur += mb_bytes;
            if out.len() < target {
                for i in 0..vals_per_mb {
                    if decoded_total >= total_count {
                        break;
                    }
                    if out.len() >= target {
                        decoded_total = decoded_total.saturating_add(vals_per_mb - i);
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
                    acc = if wrap_i32 {
                        i64::from(
                            (acc as i32)
                                .wrapping_add(min_delta as i32)
                                .wrapping_add(delta_u as i32),
                        )
                    } else {
                        acc.wrapping_add(min_delta).wrapping_add(delta_u as i64)
                    };
                    out.push(acc);
                    decoded_total += 1;
                }
            } else {
                decoded_total = decoded_total.saturating_add(vals_per_mb);
            }
        }
    }
    Some(out)
}

fn decode_delta_binary_packed(
    leaf: &LeafColSchema,
    payload: &[u8],
    want: usize,
) -> Option<Vec<String>> {
    let mut cur = 0usize;
    let vals = decode_delta_i64_stream(payload, &mut cur, want, leaf.phys_type == 1, false)?;
    let out: Vec<String> = vals
        .into_iter()
        .map(|v| {
            if leaf.phys_type == 1 {
                let v32 = v as i32;
                format_parquet_stat_value(leaf, &v32.to_le_bytes())
                    .unwrap_or_else(|| v32.to_string())
            } else {
                format_parquet_stat_value(leaf, &v.to_le_bytes()).unwrap_or_else(|| v.to_string())
            }
        })
        .collect();
    (!out.is_empty()).then_some(out)
}

fn format_raw_byte_cell(
    leaf: &LeafColSchema,
    val_b: &[u8],
    hazards: &mut Vec<DataHazard>,
) -> String {
    if val_b.len() >= 4096
        && !hazards.iter().any(|h| h.code == "WIDE_CELL_TRAP" && h.location == leaf.path_dotted)
    {
        hazards.push(DataHazard::warn(
            "WIDE_CELL_TRAP",
            leaf.path_dotted.clone(),
            format!(
                "wide binary/string cell ({} bytes) — exclude or slice column in queries",
                val_b.len()
            ),
        ));
    }
    if leaf.phys_type == 7 {
        return format_parquet_stat_value(leaf, val_b).unwrap_or_else(|| hex_preview(val_b, 12));
    }
    let is_raw_bin = leaf.display_type == "binary";
    if leaf.display_type.starts_with("decimal(") && !val_b.is_empty() {
        format_parquet_decimal_be(val_b, leaf.scale)
    } else if is_raw_bin && val_b.iter().any(|&c| c < 0x20 || c == 0x7f) {
        hex_preview(val_b, 12)
    } else if let Ok(s) = core::str::from_utf8(val_b) {
        if !is_raw_bin
            && memchr::memchr(0, val_b).is_some()
            && !hazards.iter().any(|h| h.code == "EMBEDDED_NUL")
        {
            hazards.push(DataHazard::warn(
                "EMBEDDED_NUL",
                leaf.path_dotted.clone(),
                "embedded NUL byte (`0x00`) inside string column",
            ));
        }
        clamp_cell_str(s, 40)
    } else {
        hex_preview(val_b, 12)
    }
}

fn decode_delta_length_byte_array(
    leaf: &LeafColSchema,
    payload: &[u8],
    want: usize,
    hazards: &mut Vec<DataHazard>,
) -> Option<Vec<String>> {
    let mut cur = 0usize;
    let lens = decode_delta_i64_stream(payload, &mut cur, want, true, true)?;
    let mut out = Vec::with_capacity(lens.len());
    for l in lens {
        let len = usize::try_from(l).ok()?;
        let s = payload.get(cur..cur.checked_add(len)?)?;
        cur += len;
        out.push(format_raw_byte_cell(leaf, s, hazards));
    }
    (!out.is_empty()).then_some(out)
}

fn decode_delta_byte_array(
    leaf: &LeafColSchema,
    payload: &[u8],
    want: usize,
    hazards: &mut Vec<DataHazard>,
) -> Option<Vec<String>> {
    let mut cur = 0usize;
    let pfx_lens = decode_delta_i64_stream(payload, &mut cur, want, true, true)?;
    let sfx_lens = decode_delta_i64_stream(payload, &mut cur, want, true, true)?;
    let n = pfx_lens.len().min(sfx_lens.len());
    let mut prev = Vec::new();
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let pl = usize::try_from(pfx_lens[i]).ok()?;
        let sl = usize::try_from(sfx_lens[i]).ok()?;
        if pl > prev.len() {
            return None;
        }
        let sfx = payload.get(cur..cur.checked_add(sl)?)?;
        cur += sl;
        prev.truncate(pl);
        prev.extend_from_slice(sfx);
        out.push(format_raw_byte_cell(leaf, &prev, hazards));
    }
    (!out.is_empty()).then_some(out)
}

fn decode_byte_stream_split(
    (file, file_len, val_file_off, expected_val_bytes): PageIo<'_>,
    leaf: &LeafColSchema,
    payload: &[u8],
    want: usize,
    hazards: &mut Vec<DataHazard>,
) -> Option<Vec<String>> {
    let w = fixed_phys_stride(leaf)?;
    if w == 0 || expected_val_bytes < w || !expected_val_bytes.is_multiple_of(w) {
        return None;
    }
    let in_mem = payload.len() == expected_val_bytes;
    let voff = val_file_off
        .filter(|&v| v.checked_add(expected_val_bytes as u64).is_some_and(|e| e <= file_len));
    if !in_mem && voff.is_none() {
        return None;
    }
    if w > 1024 {
        if w >= 4096
            && !hazards.iter().any(|h| h.code == "WIDE_CELL_TRAP" && h.location == leaf.path_dotted)
        {
            hazards.push(DataHazard::warn(
                "WIDE_CELL_TRAP",
                leaf.path_dotted.clone(),
                format!("wide binary/string cell ({w} bytes) — exclude or slice column in queries"),
            ));
        }
        return None;
    }
    let stride = expected_val_bytes / w;
    let n = want.min(stride);
    if n == 0 {
        return None;
    }
    let mut plain = vec![0u8; n * w];
    if in_mem {
        for r in 0..n {
            for b in 0..w {
                plain[r * w + b] = payload[b * stride + r];
            }
        }
    } else if let Some(vo) = voff {
        if expected_val_bytes <= 64 * 1024 {
            let mut whole = vec![0u8; expected_val_bytes];
            if pread_full(file, &mut whole, vo).ok()? < expected_val_bytes {
                return None;
            }
            for r in 0..n {
                for b in 0..w {
                    plain[r * w + b] = whole[b * stride + r];
                }
            }
        } else {
            let mut sbuf = vec![0u8; n];
            for b in 0..w {
                let soff = vo.checked_add((b * stride) as u64)?;
                if pread_full(file, &mut sbuf, soff).ok()? < n {
                    return None;
                }
                for r in 0..n {
                    plain[r * w + b] = sbuf[r];
                }
            }
        }
    }
    let v = decode_plain_values(leaf, &plain, n, hazards);
    (!v.is_empty()).then_some(v)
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
                    3 => format_int96_ts(s).unwrap_or_else(|| hex_preview(s, 12)),
                    4 => format_clean_f32(f32::from_le_bytes(s.try_into().unwrap())),
                    5 => format_clean_f64(f64::from_le_bytes(s.try_into().unwrap())),
                    _ => format_parquet_stat_value(leaf, s).unwrap_or_else(|| {
                        if w == 4 { le_i32(s, 0).to_string() } else { le_i64(s, 0).to_string() }
                    }),
                });
            }
            6 => {
                if cur + 4 > buf.len() {
                    break;
                }
                let len = le_u32(buf, cur) as usize;
                let Some(s) = (cur + 4).checked_add(len).and_then(|e| buf.get(cur + 4..e)) else {
                    break;
                };
                cur += 4 + len;
                out.push(format_raw_byte_cell(leaf, s, hazards));
            }
            7 => {
                let fl = leaf.type_length.max(1) as usize;
                let Some(s) = cur.checked_add(fl).and_then(|e| buf.get(cur..e)) else { break };
                cur += fl;
                out.push(format_raw_byte_cell(leaf, s, hazards));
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
        2 => read_stream_capped(MultiGzDecoder::new(comp_prefix), cap),
        5 => decompress_hadoop_lz4_prefix(comp_prefix, cap),
        6 => {
            let mut out = Vec::new();
            decompress_zstd_into(comp_prefix, &mut out, cap, true)?;
            Some(out)
        }
        7 => decompress_lz4_raw_prefix(comp_prefix, cap),
        _ => None,
    }
}

fn decompress_hadoop_lz4_prefix(src: &[u8], max_out: usize) -> Option<Vec<u8>> {
    if src.len() >= 4 {
        let magic = le_u32(src, 0);
        if magic == 0x184d_2204 || (magic & 0xffff_fff0) == 0x184d_2a50 {
            let mut out = Vec::new();
            decompress_lz4_frame_into(src, &mut out, max_out)?;
            return Some(out);
        }
    }
    let mut cur = 0usize;
    let mut out = Vec::with_capacity(max_out.min(64 * 1024));
    while cur.checked_add(8).is_some_and(|e| e <= src.len()) && out.len() < max_out {
        let chunk_uncomp = u32::from_be_bytes(src[cur..cur + 4].try_into().ok()?) as usize;
        if chunk_uncomp == 0 || chunk_uncomp > 64 * 1024 * 1024 {
            break;
        }
        cur += 4;
        let mut produced = 0usize;
        while produced < chunk_uncomp && out.len() < max_out && cur + 4 <= src.len() {
            let block_comp = u32::from_be_bytes(src[cur..cur + 4].try_into().ok()?) as usize;
            cur += 4;
            if block_comp == 0 || block_comp > 64 * 1024 * 1024 {
                return (!out.is_empty()).then_some(out);
            }
            let take_src = src.len().saturating_sub(cur).min(block_comp);
            let want_here = (chunk_uncomp - produced).min(max_out - out.len());
            let blk = decompress_lz4_raw_prefix(&src[cur..cur + take_src], want_here)?;
            produced += blk.len();
            out.extend_from_slice(&blk);
            cur += take_src;
            if take_src < block_comp {
                return (!out.is_empty()).then_some(out);
            }
        }
    }
    if !out.is_empty() { Some(out) } else { decompress_lz4_raw_prefix(src, max_out) }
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
                let (copy_len, offset) = if mode == 1 {
                    let Some(&lo_b) = src.get(cur) else { break };
                    cur += 1;
                    (
                        (((tag >> 2) & 0x07) as usize) + 4,
                        (((tag >> 5) as usize) << 8) | (lo_b as usize),
                    )
                } else {
                    let w = if mode == 2 { 2 } else { 4 };
                    if cur + w > src.len() {
                        break;
                    }
                    let off =
                        if w == 2 { le_u16(src, cur) as usize } else { le_u32(src, cur) as usize };
                    cur += w;
                    (((tag >> 2) as usize) + 1, off)
                };
                if offset == 0 || offset > out.len() {
                    return (!out.is_empty()).then_some(out);
                }
                lz_copy_within(&mut out, offset, copy_len, cap)?;
            }
        }
    }
    (!out.is_empty()).then_some(out)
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
    v2_num_nulls: i32,
    encoding: i32,
    v1_def_encoding: i32,
    def_bytes: i32,
    rep_bytes: i32,
    v2_is_compressed: bool,
    header_bytes: usize,
}

fn parse_page_header(b: &[u8]) -> Result<ParsedPageHdr, &'static str> {
    let (mut cur, mut mask) = (0usize, 0u8);
    let mut out =
        ParsedPageHdr { v1_def_encoding: 3, v2_is_compressed: true, ..Default::default() };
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
                        (true, 2, 5) => out.v2_num_nulls = read_i32_zz(b, cur)?,
                        (false, 2, 5) | (true, 4, 5) => out.encoding = read_i32_zz(b, cur)?,
                        (false, 3, 5) if fid == 5 => out.v1_def_encoding = read_i32_zz(b, cur)?,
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
    if mask != 7
        || out.uncompressed_size < 0
        || out.compressed_size < 0
        || out.num_values < 0
        || out.v2_num_nulls < 0
        || out.def_bytes < 0
        || out.rep_bytes < 0
    {
        return Err("incomplete or negative Parquet PageHeader");
    }
    out.header_bytes = cur;
    Ok(out)
}

fn read_path_in_schema(
    b: &[u8],
    cur: &mut usize,
    seen: &mut bool,
    mut out: Option<&mut String>,
) -> Result<(), &'static str> {
    if core::mem::replace(seen, true) {
        return Err("duplicate path_in_schema");
    }
    let (cnt, pet) = read_list_header(b, cur)?;
    if pet != 8 || cnt > 64 {
        return Err("invalid path_in_schema");
    }
    for seg_i in 0..cnt {
        if let Some(s) = out.as_deref_mut() {
            if seg_i > 0 {
                s.push('.');
            }
            s.push_str(&String::from_utf8_lossy(read_binary_capped(b, cur, 256)?));
        } else {
            let _ = read_binary(b, cur)?;
        }
    }
    if let Some(s) = out.filter(|s| s.len() > MAX_PARQUET_PATH_BYTES) {
        *s = clamp_parquet_path(s);
    }
    Ok(())
}

fn scan_fresh_leaves(
    b: &[u8],
    leaves: &[LeafColSchema],
    orig_leaf_count: usize,
    rg_pos: Option<(&mut usize, usize)>,
) -> Result<(Vec<ColStatAcc>, Vec<Option<Rg0SampleChunk>>), &'static str> {
    let mut accs = vec![ColStatAcc::default(); leaves.len()];
    let mut rg0_chunks = vec![None; leaves.len().min(MAX_SAMPLE_COLS)];
    if let Some((cur, cnt)) = rg_pos {
        RgScanCtx {
            was_pruned: leaves.len() != orig_leaf_count,
            col_map: None,
            present_in_shard: None,
            leaves,
            leaf_by_path: None,
            accs: &mut accs,
            rg0_chunks: &mut rg0_chunks,
        }
        .stream_inline_rgs(b, cur, cnt)?;
    }
    Ok((accs, rg0_chunks))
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
                    if mf == 3 && mt == 9 {
                        read_path_in_schema(b, cur, &mut seen_path, None)
                    } else {
                        skip_value(b, cur, mt, 0)
                    }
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
    let mut parsed_schema: Option<(Vec<LeafColSchema>, usize)> = None;
    let (mut seen_schema, mut seen_row_groups) = (false, false);
    let (mut num_rows, mut row_group_count) = (0u64, 0usize);
    let mut created_by: Option<String> = None;
    let mut rg_list_pos: Option<(usize, usize)> = None;
    type InlineFooterState =
        (Vec<LeafColSchema>, usize, Vec<ColStatAcc>, Vec<Option<Rg0SampleChunk>>);
    let mut inline_state: Option<InlineFooterState> = None;

    while let Some((fid, tcode)) = read_field_header(b, &mut cur, &mut prev_fid)? {
        match (fid, tcode) {
            (2, 9) => {
                if seen_schema {
                    return Err("duplicate schema in FileMetaData");
                }
                seen_schema = true;
                let (cnt, et) = read_list_header(b, &mut cur)?;
                if et != 12 || cnt == 0 || cnt > MAX_SCHEMA_ELEMS {
                    return Err("invalid or oversized schema list");
                }
                parsed_schema = Some(parse_parquet_schema_streaming(b, &mut cur, cnt)?);
            }
            (3, 6) => {
                let raw_rows = read_i64_zz(b, &mut cur)?;
                if raw_rows < 0 {
                    return Err("negative num_rows in FileMetaData");
                }
                num_rows = raw_rows as u64;
            }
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
                if in_place.is_none()
                    && let Some((leaves, orig_leaf_count)) = parsed_schema.take()
                {
                    let (accs, rg0_chunks) =
                        scan_fresh_leaves(b, &leaves, orig_leaf_count, Some((&mut cur, cnt)))?;
                    inline_state = Some((leaves, orig_leaf_count, accs, rg0_chunks));
                } else {
                    rg_list_pos = Some((cur, cnt));
                    for _ in 0..cnt {
                        validate_and_skip_row_group(b, &mut cur)?;
                    }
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
    if !seen_schema || !seen_row_groups {
        return Err("incomplete FileMetaData: missing schema or row_groups");
    }

    if let Some((leaves, orig_leaf_count, mut accs, rg0_chunks)) = inline_state {
        finish_rg_null_checks(&mut accs, None, num_rows, row_group_count);
        return Ok((
            StreamingFooterSummary {
                leaves,
                accs,
                num_rows,
                row_group_count,
                created_by,
                rg0_chunks,
            },
            orig_leaf_count,
            false,
            false,
        ));
    }

    let (mut leaves, orig_leaf_count) =
        parsed_schema.ok_or("incomplete FileMetaData: missing schema or row_groups")?;

    if let Some((bleaves, baccs)) = in_place {
        let exact = schemas_match_exact(bleaves, &leaves);
        let sig_differs = schemas_sig_differ(bleaves, &leaves, orig_leaf_count);
        let mut lazy_map: Option<HashMap<&str, usize>> = None;
        let build_map = || -> HashMap<&str, usize> {
            bleaves.iter().enumerate().map(|(i, lf)| (lf.path_dotted.as_str(), i)).collect()
        };
        let type_compat = exact
            || (!decode_samples && {
                let m = lazy_map.get_or_insert_with(build_map);
                leaves.iter().all(|o| {
                    m.get(o.path_dotted.as_str()).is_none_or(|&bi| leaf_type_eq(&bleaves[bi], o))
                })
            });
        if type_compat {
            let mut present = vec![true; if exact { 0 } else { bleaves.len() }];
            let col_map: Option<Vec<Option<usize>>> = (!exact).then(|| {
                let m = lazy_map.get_or_insert_with(build_map);
                present.fill(false);
                leaves
                    .iter()
                    .map(|o| {
                        let found = m.get(o.path_dotted.as_str()).copied();
                        if let Some(bi) = found {
                            present[bi] = true;
                        }
                        found
                    })
                    .collect()
            });
            drop(leaves);
            let mut rg0_chunks =
                vec![None; if exact { bleaves.len().min(MAX_SAMPLE_COLS) } else { 0 }];
            let present_ref = (!exact).then_some(present.as_slice());
            if let Some((mut rg_cur, rg_cnt)) = rg_list_pos {
                RgScanCtx {
                    was_pruned: !exact,
                    col_map: col_map.as_deref(),
                    present_in_shard: present_ref,
                    leaves: bleaves,
                    leaf_by_path: lazy_map,
                    accs: baccs,
                    rg0_chunks: &mut rg0_chunks,
                }
                .stream_inline_rgs(b, &mut rg_cur, rg_cnt)?;
            }
            finish_rg_null_checks(baccs, present_ref, num_rows, row_group_count);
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
            let m = lazy_map.get_or_insert_with(build_map);
            leaves.retain(|l| m.contains_key(l.path_dotted.as_str()));
            leaves.shrink_to_fit();
        }
    }

    let mut rg_cur = rg_list_pos.map_or(0, |(p, _)| p);
    let rg_arg = rg_list_pos.map(|(_, c)| (&mut rg_cur, c));
    let (mut accs, rg0_chunks) = scan_fresh_leaves(b, &leaves, orig_leaf_count, rg_arg)?;
    finish_rg_null_checks(&mut accs, None, num_rows, row_group_count);
    Ok((
        StreamingFooterSummary { leaves, accs, num_rows, row_group_count, created_by, rg0_chunks },
        orig_leaf_count,
        false,
        false,
    ))
}

#[inline]
fn mark_missing_stat(ac: &mut ColStatAcc, present: Option<&[bool]>, li: usize) {
    ac.null_invalid = true;
    if present.is_none_or(|p| p[li]) {
        (ac.min.invalid, ac.max.invalid) = (true, true);
    }
}

fn finish_rg_null_checks(
    accs: &mut [ColStatAcc],
    present_in_shard: Option<&[bool]>,
    num_rows: u64,
    row_group_count: usize,
) {
    if num_rows > 0 {
        if let Some(pres) = present_in_shard {
            for (li, _) in pres.iter().enumerate().filter(|(_, p)| !**p) {
                accs[li].null_invalid = true;
            }
        }
        if row_group_count == 0 {
            for (li, ac) in accs.iter_mut().enumerate() {
                mark_missing_stat(ac, present_in_shard, li);
            }
        }
    }
}

struct RgScanCtx<'a> {
    was_pruned: bool,
    col_map: Option<&'a [Option<usize>]>,
    present_in_shard: Option<&'a [bool]>,
    leaves: &'a [LeafColSchema],
    leaf_by_path: Option<HashMap<&'a str, usize>>,
    accs: &'a mut [ColStatAcc],
    rg0_chunks: &'a mut [Option<Rg0SampleChunk>],
}

impl RgScanCtx<'_> {
    fn stream_inline_rgs(
        &mut self,
        b: &[u8],
        rg_cur: &mut usize,
        rg_cnt: usize,
    ) -> Result<(), &'static str> {
        let mut cand = vec![None; self.rg0_chunks.len()];
        let mut seen_stamp = vec![0u32; self.leaves.len()];
        let mut seen_count = vec![0u32; self.leaves.len()];
        let mut touched = Vec::with_capacity(self.leaves.len().min(256));
        let (mut sample_rg_found, mut path_scratch) = (false, String::with_capacity(64));
        let mut nonempty_rgs = 0u32;

        for rg_i in 0..rg_cnt {
            if !sample_rg_found {
                cand.fill(None);
            }
            touched.clear();
            let rg_id = (rg_i as u32).wrapping_add(1);
            if rg_id == 0 {
                seen_stamp.fill(0);
            }
            let capture = !sample_rg_found && !self.rg0_chunks.is_empty();
            let rg_rows = self.stream_row_group(
                b,
                rg_cur,
                capture,
                &mut cand,
                (&mut seen_stamp, &mut touched, rg_id.max(1)),
                &mut path_scratch,
            )?;
            if !sample_rg_found && rg_rows > 0 {
                self.rg0_chunks.copy_from_slice(&cand);
                sample_rg_found = true;
            }
            if rg_rows > 0 {
                nonempty_rgs = nonempty_rgs.saturating_add(1);
                for &li in &touched {
                    seen_count[li] = seen_count[li].saturating_add(1);
                }
            }
        }
        if nonempty_rgs > 0 {
            for (li, &cnt) in seen_count.iter().enumerate() {
                if cnt < nonempty_rgs {
                    mark_missing_stat(&mut self.accs[li], self.present_in_shard, li);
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
        rg_seen: (&mut [u32], &mut Vec<usize>, u32),
        path_scratch: &mut String,
    ) -> Result<u64, &'static str> {
        let mut rg_rows = 0u64;
        let mut seen_cols = false;
        walk_struct(b, cur, |fid, tc, cur| {
            if fid == 1 && tc == 9 {
                if core::mem::replace(&mut seen_cols, true) {
                    return Err("duplicate columns list in RowGroup");
                }
                let (cnt, et) = read_list_header(b, cur)?;
                if et != 12 || cnt > MAX_SCHEMA_ELEMS {
                    return Err("invalid column chunk list");
                }
                for c_pos in 0..cnt {
                    self.stream_col_chunk(
                        b,
                        cur,
                        c_pos,
                        capture_samples,
                        cand,
                        (&mut *rg_seen.0, &mut *rg_seen.1, rg_seen.2),
                        path_scratch,
                    )?;
                }
            } else if fid == 3 && tc == 6 {
                let raw_rgr = read_i64_zz(b, cur)?;
                if raw_rgr < 0 {
                    return Err("negative num_rows in RowGroup");
                }
                rg_rows = raw_rgr as u64;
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
        rg_seen: (&mut [u32], &mut Vec<usize>, u32),
        path_scratch: &mut String,
    ) -> Result<(), &'static str> {
        let (mut codec, mut chunk_num_values, mut ext_file) = (0i32, 0u64, false);
        let (mut total_uncompressed, mut total_compressed) = (0i64, 0i64);
        let (mut data_page_off, mut dict_page_off, mut st) = (None, None, StatSlices::default());
        path_scratch.clear();

        walk_struct(b, cur, |fid, tc, cur| {
            if fid == 1 && tc == 8 {
                ext_file = !read_binary_capped(b, cur, 1)?.is_empty();
                return Ok(());
            }
            if fid != 3 || tc != 12 {
                return skip_value(b, cur, tc, 0);
            }
            let mut seen_path = false;
            walk_struct(b, cur, |mf, mt, cur| {
                match (mf, mt) {
                    (1, 5) => drop(read_i32_zz(b, cur)?),
                    (3, 9) => read_path_in_schema(b, cur, &mut seen_path, Some(path_scratch))?,
                    (4, 5) => codec = read_i32_zz(b, cur)?,
                    (5, 6) => {
                        let raw_nv = read_i64_zz(b, cur)?;
                        if raw_nv < 0 {
                            return Err("negative num_values in ColumnMetaData");
                        }
                        chunk_num_values = raw_nv as u64;
                    }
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
            let leaves = self.leaves;
            self.leaf_by_path
                .get_or_insert_with(|| {
                    leaves.iter().enumerate().map(|(i, lf)| (lf.path_dotted.as_str(), i)).collect()
                })
                .get(path_scratch.as_str())
                .copied()
        };
        let Some(li) = target_idx else { return Ok(()) };
        if rg_seen.0[li] != rg_seen.2 {
            rg_seen.0[li] = rg_seen.2;
            rg_seen.1.push(li);
        }
        let leaf = &self.leaves[li];
        if leaf.display_type.starts_with("uint") {
            if !st.has_v2_min {
                st.min_slice = None;
            }
            if !st.has_v2_max {
                st.max_slice = None;
            }
        }
        if st.min_inexact {
            st.min_slice = None;
        }
        if st.max_inexact {
            st.max_slice = None;
        }
        let ac = &mut self.accs[li];
        ac.val_sum = ac.val_sum.saturating_add(chunk_num_values);
        ac.comp_sum = ac.comp_sum.saturating_add(total_compressed.max(0) as u64);
        ac.uncomp_sum = ac.uncomp_sum.saturating_add(total_uncompressed.max(0) as u64);
        if ac.codec_id.is_none() {
            ac.codec_id = Some(codec.clamp(-1, 127) as i8);
        }
        if let Some(nc) = st.null_count {
            if nc > chunk_num_values {
                ac.null_invalid = true;
            } else if let Some(ns) = ac.null_sum.checked_add(nc) {
                ac.null_sum = ns;
                ac.has_null = true;
            } else {
                ac.null_sum = u64::MAX;
                ac.null_invalid = true;
            }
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
            && !ext_file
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

fn parse_schema_elem_ref<'a>(
    b: &'a [u8],
    cur: &mut usize,
    keep_meta: bool,
) -> Result<RawSchemaElemRef<'a>, &'static str> {
    let mut el = RawSchemaElemRef::default();
    walk_struct(b, cur, |fid, tc, cur| {
        match (fid, tc) {
            (1, 5) => el.phys_type = Some(read_i32_zz(b, cur)?),
            (2, 5) => {
                let v = read_i32_zz(b, cur)?;
                if keep_meta {
                    el.type_length = Some(v);
                }
            }
            (3, 5) => el.repetition = Some(read_i32_zz(b, cur)?),
            (4, 8) => {
                if keep_meta {
                    el.name = read_binary_capped(b, cur, 256)?;
                } else {
                    let _ = read_binary(b, cur)?;
                }
            }
            (5, 5) => el.num_children = Some(read_i32_zz(b, cur)?),
            (6, 5) => {
                let v = read_i32_zz(b, cur)?;
                if keep_meta {
                    el.converted_type = Some(v);
                }
            }
            (7, 5) => {
                let v = read_i32_zz(b, cur)?;
                if keep_meta {
                    el.scale = Some(v);
                }
            }
            (8, 5) => {
                let v = read_i32_zz(b, cur)?;
                if keep_meta {
                    el.precision = Some(v);
                }
            }
            (10, 12) if keep_meta => {
                let (lbl, l_sc, l_pr, l_utc) = parse_logical_type(b, cur)?;
                (el.logical_label, el.scale, el.precision, el.ts_utc) =
                    (lbl, el.scale.or(l_sc), el.precision.or(l_pr), l_utc);
            }
            _ => skip_value(b, cur, tc, 0)?,
        }
        Ok(())
    })?;
    Ok(el)
}

type LogicalTypeParsed = (Option<Cow<'static, str>>, Option<i32>, Option<i32>, Option<bool>);

fn parse_logical_type(b: &[u8], cur: &mut usize) -> Result<LogicalTypeParsed, &'static str> {
    let (mut label, mut out_sc, mut out_pr, mut out_utc) = (None, None, None, None);
    walk_struct(b, cur, |fid, tc, cur| {
        match (fid, tc) {
            (1 | 2 | 3 | 4 | 6 | 11 | 12 | 13 | 14 | 15, 12) => {
                const LBL: [&str; 16] = [
                    "", "utf8", "map", "list", "enum", "", "date32", "", "", "", "", "null",
                    "json", "bson", "uuid", "float16",
                ];
                skip_value(b, cur, 12, 0)?;
                label = Some(Cow::Borrowed(LBL[fid as usize]));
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
                (out_sc, out_pr, label) =
                    (Some(sc), Some(pr), Some(Cow::Owned(format!("decimal({pr},{sc})"))));
            }
            (7 | 8, 12) => {
                let is_ts = fid == 8;
                let (mut unit_uf, mut is_utc) = (2i16, true);
                walk_struct(b, cur, |tf, tt, cur| {
                    if is_ts && tf == 1 && matches!(tt, 1 | 2) {
                        is_utc = tt == 1;
                        Ok(())
                    } else if tf == 2 && tt == 12 {
                        walk_struct(b, cur, |uf, ut, cur| {
                            unit_uf = uf;
                            skip_value(b, cur, ut, 0)
                        })
                    } else {
                        skip_value(b, cur, tt, 0)
                    }
                })?;
                if is_ts {
                    out_utc = Some(is_utc);
                    label = Some(Cow::Borrowed(match unit_uf {
                        1 => "timestamp_ms",
                        3 => "timestamp_ns",
                        _ => "timestamp_us",
                    }));
                } else {
                    label = Some(Cow::Borrowed(match unit_uf {
                        1 => "time32_ms",
                        3 => "time64_ns",
                        _ => "time64_us",
                    }));
                }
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
                label = Some(Cow::Owned(format!("{}{bits}", if signed { "int" } else { "uint" })));
            }
            _ => skip_value(b, cur, tc, 0)?,
        }
        Ok(())
    })?;
    Ok((label, out_sc, out_pr, out_utc))
}

#[derive(Default)]
struct StatSlices<'a> {
    null_count: Option<u64>,
    distinct_count: Option<u64>,
    min_slice: Option<&'a [u8]>,
    max_slice: Option<&'a [u8]>,
    has_v2_min: bool,
    has_v2_max: bool,
    min_inexact: bool,
    max_inexact: bool,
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
                (7, 1 | 2) => self.max_inexact = tc == 2,
                (8, 1 | 2) => self.min_inexact = tc == 2,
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
    let cnt = if sz_nib == 15 {
        usize::try_from(read_uvarint(b, cur)?).map_err(|_| "Thrift list count overflow")?
    } else {
        sz_nib as usize
    };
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
            let cnt = usize::try_from(read_uvarint(b, cur)?).map_err(|_| "oversized Thrift map")?;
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
