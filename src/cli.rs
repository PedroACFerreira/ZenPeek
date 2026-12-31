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
    Uninstall { purge: bool, dry_run: bool },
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
      --full               Exact full-file pass (exact row count + HLL distincts on CSV/JSONL; deeper B-tree walk on SQLite)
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
      --uninstall          Unwire agents and remove zpeek (--purge to clear cache, --dry-run to preview)
  -h, --help               Print help
  -V, --version            Print version
";

pub fn parse_args<I, S>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    parse_args_os(args.into_iter().map(|s| OsString::from(s.into())))
}

pub fn parse_args_os<I, S>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let raw: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let (mut opts, mut pos, mut special) = (CliOptions::default(), Vec::<OsString>::new(), None);
    let (mut fix_flag, mut purge_flag, mut dry_run_flag) = (false, false, false);
    let (mut passthrough, mut first_pos_escaped) = (false, false);
    let (mut upd_args, mut i) = (Vec::<OsString>::new(), 0usize);

    while i < raw.len() {
        let a_os = &raw[i];
        if passthrough || a_os == "-" {
            pos.push(a_os.clone());
            i += 1;
            continue;
        }
        let Some(a) = a_os.to_str() else {
            let lossy = a_os.to_string_lossy();
            if lossy.starts_with('-') {
                return Err(format!("unknown option `{lossy}` (run `zpeek --help`)"));
            }
            pos.push(a_os.clone());
            i += 1;
            continue;
        };
        if a == "--" {
            first_pos_escaped = pos.is_empty();
            passthrough = true;
            i += 1;
            continue;
        }
        let ab = a.as_bytes();
        let (flag, inline_val) = if let Some((k, v)) = a.split_once('=')
            && k.starts_with('-')
            && k.len() >= 2
        {
            (k, Some(v))
        } else if ab.len() > 2 && matches!(&ab[..2], b"-s" | b"-c" | b"-t") {
            (&a[..2], Some(&a[2..]))
        } else {
            (a, None)
        };
        let no_val = || -> Result<(), String> {
            if inline_val.is_some() {
                Err(format!("option `{flag}` does not take a value"))
            } else {
                Ok(())
            }
        };
        let opt_path = || -> Result<Option<PathBuf>, String> {
            match inline_val {
                Some("") => Err(format!("`{flag}` requires a non-empty file path")),
                Some(v) => Ok(Some(PathBuf::from(v))),
                None => Ok(None),
            }
        };
        let mut next_val_str = |err: &str| -> Result<String, String> {
            if let Some(v) = inline_val {
                Ok(v.to_string())
            } else {
                i += 1;
                raw.get(i).map(|v| v.to_string_lossy().into_owned()).ok_or_else(|| err.to_string())
            }
        };

        match flag {
            "-h" | "--help" => {
                no_val()?;
                return Ok(CliOptions { cmd: CommandKind::Help, ..opts });
            }
            "-V" | "--version" => {
                no_val()?;
                return Ok(CliOptions { cmd: CommandKind::Version, ..opts });
            }
            "--full" => (no_val()?, opts.full_scan = true).1,
            "--hazards-only" => (no_val()?, opts.hazards_only = true).1,
            "--json" => (no_val()?, opts.json = true).1,
            "--llm" => (no_val()?, opts.llm = true).1,
            "--no-color" => (no_val()?, opts.no_color = true).1,
            "--cache" => (no_val()?, opts.use_cache = true).1,
            "--no-cache" => (no_val()?, opts.use_cache = false).1,
            "--fix" => (no_val()?, fix_flag = true).1,
            "--purge" => (no_val()?, purge_flag = true).1,
            "--dry-run" => (no_val()?, dry_run_flag = true).1,
            "--check" | "--force" | "--quiet-auto" => {
                no_val()?;
                upd_args.push(OsString::from(flag));
            }
            "--audit-agents" => {
                no_val()?;
                if special.replace(CommandKind::AuditAgents { fix: false }).is_some() {
                    return Err("conflicting maintenance options".into());
                }
            }
            "--unwire-agents" => {
                no_val()?;
                if special.replace(CommandKind::UnwireAgents).is_some() {
                    return Err("conflicting maintenance options".into());
                }
            }
            "--doctor" => {
                no_val()?;
                if special.replace(CommandKind::Doctor).is_some() {
                    return Err("conflicting maintenance options".into());
                }
            }
            "--verify" => {
                let target = opt_path()?;
                if special.replace(CommandKind::Verify { target }).is_some() {
                    return Err("conflicting maintenance options".into());
                }
            }
            "--bench" => {
                let target = opt_path()?;
                if special.replace(CommandKind::Bench { target }).is_some() {
                    return Err("conflicting maintenance options".into());
                }
            }
            "--stats" => {
                no_val()?;
                if special.replace(CommandKind::Stats).is_some() {
                    return Err("conflicting maintenance options".into());
                }
            }
            "--update" => {
                no_val()?;
                if special.replace(CommandKind::Update { args: Vec::new() }).is_some() {
                    return Err("conflicting maintenance options".into());
                }
            }
            "--auto-update" => {
                let mut m = Vec::new();
                if let Some(v) = inline_val {
                    m.push(OsString::from(v));
                }
                if special.replace(CommandKind::AutoUpdate { args: m }).is_some() {
                    return Err("conflicting maintenance options".into());
                }
            }
            "--uninstall" => {
                no_val()?;
                if special
                    .replace(CommandKind::Uninstall { purge: false, dry_run: false })
                    .is_some()
                {
                    return Err("conflicting maintenance options".into());
                }
            }
            "-s" | "--sample" => {
                let v = next_val_str("--sample requires a row count")?;
                opts.sample_limit =
                    v.parse::<usize>().map_err(|_| format!("invalid --sample `{v}`"))?;
            }
            "-c" | "--columns" => {
                let v = next_val_str("--columns requires a pattern")?;
                opts.col_filters
                    .extend(v.split(',').map(str::trim).filter(|s| !s.is_empty()).map(Into::into));
            }
            "-t" | "--table" => {
                opts.table_filter = Some(next_val_str("--table requires a name")?);
            }
            s if s.starts_with('-') => {
                return Err(format!("unknown option `{s}` (run `zpeek --help`)"));
            }
            _ => pos.push(a_os.clone()),
        }
        i += 1;
    }

    if fix_flag && !matches!(special, Some(CommandKind::AuditAgents { .. })) {
        return Err("`--fix` is only valid with `--audit-agents`".into());
    }
    if purge_flag && !matches!(special, Some(CommandKind::Uninstall { .. })) {
        return Err("`--purge` is only valid with `--uninstall`".into());
    }
    if dry_run_flag && !matches!(special, Some(CommandKind::Uninstall { .. })) {
        return Err("`--dry-run` is only valid with `--uninstall`".into());
    }
    if !upd_args.is_empty() && !matches!(special, Some(CommandKind::Update { .. })) {
        return Err(format!(
            "unknown option `{}` (run `zpeek --help`)",
            upd_args[0].to_string_lossy()
        ));
    }

    if let Some(cmd) = special {
        let reject_pos = |ps: &[OsString]| -> Result<(), String> {
            if let Some(extra) = ps.first() {
                Err(format!("unexpected argument `{}`", extra.to_string_lossy()))
            } else {
                Ok(())
            }
        };
        let resolve_opt_target =
            |inl: Option<PathBuf>, ps: Vec<OsString>| -> Result<Option<PathBuf>, String> {
                if inl.is_some() {
                    reject_pos(&ps)?;
                    Ok(inl)
                } else if ps.len() > 1 {
                    Err(format!("unexpected argument `{}`", ps[1].to_string_lossy()))
                } else {
                    Ok(ps.into_iter().next().map(PathBuf::from))
                }
            };
        opts.cmd = match cmd {
            CommandKind::AuditAgents { .. } => {
                reject_pos(&pos)?;
                CommandKind::AuditAgents { fix: fix_flag }
            }
            CommandKind::Doctor | CommandKind::Stats | CommandKind::UnwireAgents => {
                reject_pos(&pos)?;
                cmd
            }
            CommandKind::Verify { target } => {
                let target = resolve_opt_target(target, pos)?;
                if target.as_deref() == Some(std::path::Path::new("-")) {
                    return Err(
                        "`--verify` requires a seekable file path, not `-` (`stdin`)".into()
                    );
                }
                CommandKind::Verify { target }
            }
            CommandKind::Bench { target } => {
                CommandKind::Bench { target: resolve_opt_target(target, pos)? }
            }
            CommandKind::Update { .. } => {
                upd_args.extend(pos);
                CommandKind::Update { args: upd_args }
            }
            CommandKind::AutoUpdate { mut args } => {
                args.extend(pos);
                CommandKind::AutoUpdate { args }
            }
            CommandKind::Uninstall { .. } => {
                reject_pos(&pos)?;
                CommandKind::Uninstall { purge: purge_flag, dry_run: dry_run_flag }
            }
            other => other,
        };
        return Ok(opts);
    }

    match pos.first().and_then(|s| s.to_str()) {
        None if pos.is_empty() && !std::io::IsTerminal::is_terminal(&std::io::stdin()) => {
            opts.cmd = CommandKind::Xray { targets: vec![PathBuf::from("-")] };
        }
        None if pos.is_empty() => opts.cmd = CommandKind::Help,
        Some("diff")
            if !first_pos_escaped && (pos.len() != 1 || !PathBuf::from("diff").exists()) =>
        {
            if pos.len() != 3 {
                return Err("usage: zpeek diff <OLD_DATASET> <NEW_DATASET>".to_string());
            }
            let (left, right) = (PathBuf::from(&pos[1]), PathBuf::from(&pos[2]));
            if left == std::path::Path::new("-") && right == std::path::Path::new("-") {
                return Err("`zpeek diff` cannot read both datasets from `-` (`stdin`)".to_string());
            }
            opts.cmd = CommandKind::Diff { left, right };
        }
        _ => {
            let targets: Vec<PathBuf> = pos.into_iter().map(PathBuf::from).collect();
            if targets.iter().filter(|p| p.as_path() == std::path::Path::new("-")).count() > 1 {
                return Err("`zpeek` cannot read `-` (`stdin`) more than once".to_string());
            }
            opts.cmd = CommandKind::Xray { targets };
        }
    }
    Ok(opts)
}
