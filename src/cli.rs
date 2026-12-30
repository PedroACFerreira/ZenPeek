//! Zero-dependency CLI parser for `ZenPeek` (`zpeek`).

use std::path::PathBuf;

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
    Update,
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
      --doctor             Inspect SIMD backend, cache health, and Zen companions
      --verify [FILE]      Differential check: fast window X-ray vs full scan
      --bench [FILE]       Run zero-scan latency / PCLMULQDQ throughput & Peak RSS benchmark
      --stats              Show local opt-in telemetry summary (ZPEEK_TELEMETRY=1)
      --update             Check for verified GitHub release updates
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
    let mut opts = CliOptions::default();
    let mut pos: Vec<String> = Vec::new();
    let mut fix_flag = false;
    let mut purge_flag = false;
    let mut audit_flag = false;
    let mut unwire_flag = false;
    let mut doctor_flag = false;
    let mut verify_flag = false;
    let mut bench_flag = false;
    let mut stats_flag = false;
    let mut update_flag = false;
    let mut uninstall_flag = false;

    let mut i = 0usize;
    let mut passthrough = false;
    while i < raw.len() {
        let a = &raw[i];
        if passthrough {
            pos.push(a.clone());
            i += 1;
            continue;
        }
        if a == "--" {
            passthrough = true;
            i += 1;
            continue;
        }
        if a == "-" {
            pos.push(a.clone());
            i += 1;
            continue;
        }
        match a.as_str() {
            "-h" | "--help" => {
                opts.cmd = CommandKind::Help;
                return Ok(opts);
            }
            "-V" | "--version" => {
                opts.cmd = CommandKind::Version;
                return Ok(opts);
            }
            "--full" => opts.full_scan = true,
            "--hazards-only" => opts.hazards_only = true,
            "--json" => opts.json = true,
            "--llm" => opts.llm = true,
            "--no-color" => opts.no_color = true,
            "--cache" => opts.use_cache = true,
            "--no-cache" => opts.use_cache = false,
            "--fix" => fix_flag = true,
            "--purge" => purge_flag = true,
            "--audit-agents" => audit_flag = true,
            "--unwire-agents" => unwire_flag = true,
            "--doctor" => doctor_flag = true,
            "--verify" => verify_flag = true,
            "--bench" => bench_flag = true,
            "--stats" => stats_flag = true,
            "--update" => update_flag = true,
            "--uninstall" => uninstall_flag = true,
            "-s" | "--sample" => {
                i += 1;
                let v = raw.get(i).ok_or("--sample requires a row count")?;
                opts.sample_limit =
                    v.parse::<usize>().map_err(|_| format!("invalid --sample `{v}`"))?;
            }
            "-c" | "--columns" => {
                i += 1;
                let v = raw.get(i).ok_or("--columns requires a pattern")?;
                for item in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    opts.col_filters.push(item.to_string());
                }
            }
            "-t" | "--table" => {
                i += 1;
                opts.table_filter = Some(raw.get(i).ok_or("--table requires a name")?.clone());
            }
            s if s.starts_with("--columns=") => {
                for item in
                    s["--columns=".len()..].split(',').map(str::trim).filter(|x| !x.is_empty())
                {
                    opts.col_filters.push(item.to_string());
                }
            }
            s if s.starts_with("--sample=") => {
                let v = &s["--sample=".len()..];
                opts.sample_limit =
                    v.parse::<usize>().map_err(|_| format!("invalid --sample `{v}`"))?;
            }
            s if s.starts_with("--table=") => {
                opts.table_filter = Some(s["--table=".len()..].to_string());
            }
            s if s.starts_with('-') => {
                return Err(format!("unknown option `{s}` (run `zpeek --help`)"));
            }
            _ => pos.push(a.clone()),
        }
        i += 1;
    }

    if audit_flag {
        opts.cmd = CommandKind::AuditAgents { fix: fix_flag };
        return Ok(opts);
    }
    if unwire_flag {
        opts.cmd = CommandKind::UnwireAgents;
        return Ok(opts);
    }
    if doctor_flag {
        opts.cmd = CommandKind::Doctor;
        return Ok(opts);
    }
    if verify_flag {
        opts.cmd = CommandKind::Verify { target: pos.first().map(PathBuf::from) };
        return Ok(opts);
    }
    if bench_flag {
        opts.cmd = CommandKind::Bench { target: pos.first().map(PathBuf::from) };
        return Ok(opts);
    }
    if stats_flag {
        opts.cmd = CommandKind::Stats;
        return Ok(opts);
    }
    if update_flag {
        opts.cmd = CommandKind::Update;
        return Ok(opts);
    }
    if uninstall_flag {
        opts.cmd = CommandKind::Uninstall { purge: purge_flag };
        return Ok(opts);
    }

    match pos.first().map(String::as_str) {
        None => {
            if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                opts.cmd = CommandKind::Xray { targets: vec![PathBuf::from("-")] };
            } else {
                opts.cmd = CommandKind::Help;
            }
        }
        Some("diff") if pos.len() == 3 && !PathBuf::from("diff").exists() => {
            opts.cmd =
                CommandKind::Diff { left: PathBuf::from(&pos[1]), right: PathBuf::from(&pos[2]) };
        }
        Some("diff") if pos.len() != 3 && !PathBuf::from("diff").exists() => {
            return Err("usage: zpeek diff <OLD_DATASET> <NEW_DATASET>".to_string());
        }
        _ => {
            opts.cmd = CommandKind::Xray { targets: pos.into_iter().map(PathBuf::from).collect() };
        }
    }

    Ok(opts)
}
