//! Zero-dependency CLI parser for `ZenPeek` (`zpeek`).

use std::{ffi::OsString, path::PathBuf};

#[derive(Clone, Debug)]
pub enum CommandKind {
    Xray { targets: Vec<PathBuf> },
    Diff { left: PathBuf, right: PathBuf },
    Doctor,
    Verify { target: Option<PathBuf> },
    Bench { target: Option<PathBuf> },
    Stats,
    AuditAgents { fix: bool },
    UnwireAgents,
    Update { args: Vec<OsString> },
    AutoUpdate { args: Vec<OsString> },
    Uninstall { purge: bool },
    Help,
    Version,
}

#[derive(Clone, Debug)]
pub struct CliOptions {
    pub cmd: CommandKind,
    pub full_scan: bool,
    pub sample_limit: usize,
    pub col_filters: Vec<String>,
    pub table_filter: Option<String>,
    pub hazards_only: bool,
    pub json: bool,
    pub llm: bool,
    pub no_color: bool,
    pub use_cache: bool,
}

impl Default for CliOptions {
    fn default() -> Self {
        Self {
            cmd: CommandKind::Help,
            full_scan: false,
            sample_limit: 3,
            col_filters: Vec::new(),
            table_filter: None,
            hazards_only: false,
            json: false,
            llm: false,
            no_color: false,
            use_cache: true,
        }
    }
}

pub const HELP_TEXT: &str = "\
zpeek — Millisecond zero-scan X-ray for Parquet, SQLite, Arrow, CSV/TSV, and JSONL datasets

USAGE:
  zpeek [OPTIONS] <FILE|PARQUET_DIR|->...
  zpeek diff <OLD_DATASET> <NEW_DATASET>

OPTIONS:
      --full               Exact full-file pass (exact row count + HLL distincts on CSV/JSONL/SQLite)
  -s, --sample <N>         Number of width-clamped sample rows to show [default: 3]
  -c, --columns <PAT>      Comma-separated column names or prefix/suffix globs (e.g. user_*,amount)
  -t, --table <NAME>       Filter to a single table in SQLite / DuckDB
      --hazards-only       Print only data-pipeline hazards (exit 0 clean, exit 4 if error hazards)
      --llm                Ultra-compact plain-ASCII schema & hazard card for LLM prompts
      --json               Machine-readable JSON schema v1 output
      --no-color           Disable ANSI colors (also honors NO_COLOR=1)
      --cache / --no-cache Enable/disable ~/.cache/zpeek/v1 fingerprint cache [default: on]

STRICT FORMAT BOUNDARY:
  Inspects Parquet, SQLite, DuckDB, Arrow IPC / Feather, CSV/TSV/PSV, and JSONL/NDJSON (.gz/.zst).
  Explicitly refuses PDFs and Office documents (.pdf, .docx, .xlsx); hands off .log files to `zlog`.

MAINTENANCE & AGENTS:
      --audit-agents       Check coding-agent skill wiring (--fix to install SKILL.md)
      --unwire-agents      Remove zpeek SKILL.md files from all coding agents
      --doctor             Inspect SIMD backend, cache health, auto-update, and Zen companions
      --verify [FILE]      Differential check: fast window X-ray vs full scan
      --bench [FILE]       Run zero-scan latency / PCLMULQDQ throughput & Peak RSS benchmark
      --stats              Show local opt-in telemetry summary (ZPEEK_TELEMETRY=1)
      --update [--check]   Verify SHA256SUMS and update from GitHub Releases (--force to reinstall)
      --auto-update [MODE] Configure 24h background updates: on, off, or status
      --uninstall          Unwire agents and remove zpeek (--purge to clear cache)
  -h, --help               Print help
  -V, --version            Print version
";

pub fn parse_args<I, S>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let raw: Vec<String> = args.into_iter().map(Into::into).collect();
    if let Some(first) = raw.first() {
        if first == "--update" {
            let args = raw[1..].iter().map(OsString::from).collect();
            return Ok(CliOptions { cmd: CommandKind::Update { args }, ..Default::default() });
        }
        if first == "--auto-update" || first.starts_with("--auto-update=") {
            let mut args: Vec<OsString> =
                first.split_once('=').map(|(_, v)| OsString::from(v)).into_iter().collect();
            args.extend(raw[1..].iter().map(OsString::from));
            return Ok(CliOptions { cmd: CommandKind::AutoUpdate { args }, ..Default::default() });
        }
    }

    let (mut opts, mut pos, mut special) = (CliOptions::default(), Vec::<String>::new(), None);
    let (mut fix_flag, mut purge_flag, mut passthrough) = (false, false, false);
    let (mut upd_args, mut i) = (Vec::<OsString>::new(), 0usize);

    while i < raw.len() {
        let a = &raw[i];
        if passthrough || a == "-" {
            pos.push(a.clone());
            i += 1;
            continue;
        }
        if a == "--" {
            passthrough = true;
            i += 1;
            continue;
        }
        let (flag, inline_val) = match a.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v)),
            _ => (a.as_str(), None),
        };
        let mut next_val = |err: &str| -> Result<String, String> {
            if let Some(v) = inline_val {
                Ok(v.to_string())
            } else {
                i += 1;
                raw.get(i).cloned().ok_or_else(|| err.to_string())
            }
        };

        match flag {
            "-h" | "--help" => return Ok(CliOptions { cmd: CommandKind::Help, ..opts }),
            "-V" | "--version" => return Ok(CliOptions { cmd: CommandKind::Version, ..opts }),
            "--full" => opts.full_scan = true,
            "--hazards-only" => opts.hazards_only = true,
            "--json" => opts.json = true,
            "--llm" => opts.llm = true,
            "--no-color" => opts.no_color = true,
            "--cache" => opts.use_cache = true,
            "--no-cache" => opts.use_cache = false,
            "--fix" => fix_flag = true,
            "--purge" => purge_flag = true,
            "--check" | "--force" | "--quiet-auto" => upd_args.push(OsString::from(flag)),
            "--audit-agents" => special = Some(CommandKind::AuditAgents { fix: false }),
            "--unwire-agents" => special = Some(CommandKind::UnwireAgents),
            "--doctor" => special = Some(CommandKind::Doctor),
            "--verify" => special = Some(CommandKind::Verify { target: None }),
            "--bench" => special = Some(CommandKind::Bench { target: None }),
            "--stats" => special = Some(CommandKind::Stats),
            "--update" => special = Some(CommandKind::Update { args: Vec::new() }),
            "--auto-update" => {
                let mut m = Vec::new();
                if let Some(v) = inline_val {
                    m.push(OsString::from(v));
                }
                special = Some(CommandKind::AutoUpdate { args: m });
            }
            "--uninstall" => special = Some(CommandKind::Uninstall { purge: false }),
            "-s" | "--sample" => {
                let v = next_val("--sample requires a row count")?;
                opts.sample_limit =
                    v.parse::<usize>().map_err(|_| format!("invalid --sample `{v}`"))?;
            }
            "-c" | "--columns" => {
                let v = next_val("--columns requires a pattern")?;
                opts.col_filters
                    .extend(v.split(',').map(str::trim).filter(|s| !s.is_empty()).map(Into::into));
            }
            "-t" | "--table" => {
                opts.table_filter = Some(next_val("--table requires a name")?);
            }
            s if s.starts_with('-') => {
                return Err(format!("unknown option `{s}` (run `zpeek --help`)"));
            }
            _ => pos.push(a.clone()),
        }
        i += 1;
    }

    if let Some(cmd) = special {
        opts.cmd = match cmd {
            CommandKind::AuditAgents { .. } => CommandKind::AuditAgents { fix: fix_flag },
            CommandKind::Verify { .. } => {
                CommandKind::Verify { target: pos.first().map(PathBuf::from) }
            }
            CommandKind::Bench { .. } => {
                CommandKind::Bench { target: pos.first().map(PathBuf::from) }
            }
            CommandKind::Update { .. } => {
                upd_args.extend(pos.into_iter().map(OsString::from));
                CommandKind::Update { args: upd_args }
            }
            CommandKind::AutoUpdate { mut args } => {
                args.extend(pos.into_iter().map(OsString::from));
                CommandKind::AutoUpdate { args }
            }
            CommandKind::Uninstall { .. } => CommandKind::Uninstall { purge: purge_flag },
            other => other,
        };
        return Ok(opts);
    }

    if !upd_args.is_empty() {
        return Err(format!(
            "unknown option `{}` (run `zpeek --help`)",
            upd_args[0].to_string_lossy()
        ));
    }

    match pos.first().map(String::as_str) {
        None if !std::io::IsTerminal::is_terminal(&std::io::stdin()) => {
            opts.cmd = CommandKind::Xray { targets: vec![PathBuf::from("-")] };
        }
        None => opts.cmd = CommandKind::Help,
        Some("diff") if !PathBuf::from("diff").exists() => {
            if pos.len() != 3 {
                return Err("usage: zpeek diff <OLD_DATASET> <NEW_DATASET>".to_string());
            }
            opts.cmd =
                CommandKind::Diff { left: PathBuf::from(&pos[1]), right: PathBuf::from(&pos[2]) };
        }
        _ => opts.cmd = CommandKind::Xray { targets: pos.into_iter().map(PathBuf::from).collect() },
    }
    Ok(opts)
}
