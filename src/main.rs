//! `ZenPeek` (`zpeek`) — Millisecond zero-scan X-ray for Parquet, SQLite, DuckDB,
//! Arrow IPC / Feather, CSV/TSV, and JSONL datasets.

use std::{
    io::{self, BufWriter, IsTerminal, Write},
    path::Path,
    process::ExitCode,
    time::Instant,
};

use zenpeek::{
    agents::{audit_and_optionally_fix, unwire_all_agents},
    cli::{CliOptions, CommandKind, HELP_TEXT, parse_args},
    diff::diff_datasets,
    render::{OutputMode, RenderFilter, render_diff, render_xray},
    self_update::{maybe_spawn_background_autoupdate, run_autoupdate_cli, run_update_cli},
    sys::{json_quote, sanitize_tty_str},
    telemetry::{record_run, render_stats},
    tools::{InspectError, inspect_target, run_bench, run_doctor, run_uninstall, run_verify},
};

fn main() -> ExitCode {
    zenpeek::sys::ignore_benign_signals();
    let opts =
        match parse_args(std::env::args_os().skip(1).map(|a| a.to_string_lossy().into_owned())) {
            Ok(o) => o,
            Err(msg) => {
                let _ = writeln!(io::stderr(), "zpeek: {}", sanitize_tty_str(&msg, true));
                return ExitCode::from(2);
            }
        };

    match &opts.cmd {
        CommandKind::Update { args } | CommandKind::AutoUpdate { args } => {
            let is_upd = matches!(opts.cmd, CommandKind::Update { .. });
            let res = if is_upd { run_update_cli(args) } else { run_autoupdate_cli(args) };
            return match res {
                Ok(c) => ExitCode::from(c as u8),
                Err(e) => {
                    let _ = writeln!(io::stderr(), "zpeek: {}", sanitize_tty_str(&e, true));
                    let bad_arg = !is_upd || e.starts_with("unknown ") || e.starts_with("usage:");
                    ExitCode::from(if bad_arg { 2 } else { 1 })
                }
            };
        }
        CommandKind::Help
        | CommandKind::Version
        | CommandKind::Doctor
        | CommandKind::Verify { .. }
        | CommandKind::Bench { .. }
        | CommandKind::AuditAgents { .. }
        | CommandKind::UnwireAgents
        | CommandKind::Uninstall { .. } => {}
        _ => maybe_spawn_background_autoupdate(),
    }

    let color = io::stdout().is_terminal()
        && !opts.no_color
        && !opts.llm
        && !opts.json
        && std::env::var_os("NO_COLOR").is_none()
        && std::env::var("TERM").map(|t| t != "dumb").unwrap_or(true);
    let out_mode = if opts.json {
        OutputMode::Json
    } else if opts.llm {
        OutputMode::Llm
    } else {
        OutputMode::Human { color }
    };

    let stdout = io::stdout();
    let mut out = BufWriter::with_capacity(64 * 1024, stdout.lock());
    let code = match run_command(&opts, out_mode, &mut out) {
        Ok(c) => c,
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => 0,
        Err(e) => {
            let _ = out.flush();
            let _ = writeln!(io::stderr(), "zpeek: {}", sanitize_tty_str(&e.to_string(), true));
            1
        }
    };
    let _ = out.flush();
    ExitCode::from(code)
}

fn emit_boundary_error(
    path: &Path,
    err: InspectError,
    json: bool,
    out: &mut dyn Write,
) -> io::Result<u8> {
    let p_raw = path.display().to_string();
    let safe_p = sanitize_tty_str(&p_raw, true);
    match err {
        InspectError::Io(e) => Err(e),
        InspectError::HandoffZlog { reason } => {
            if json {
                writeln!(
                    out,
                    "{{\"schema_version\":1,\"error\":\"handoff_to_zlog\",\"path\":{},\"suggestion\":{},\"message\":{}}}",
                    json_quote(&p_raw),
                    json_quote(&format!("zlog {p_raw}")),
                    json_quote(reason)
                )?;
            } else {
                let _ = writeln!(
                    io::stderr(),
                    "zpeek: {safe_p}: {reason}\n  hint: run `zlog {safe_p}`"
                );
            }
            Ok(3)
        }
        InspectError::RefuseUnsupported { kind, reason } => {
            if json {
                writeln!(
                    out,
                    "{{\"schema_version\":1,\"error\":\"refused_unsupported_format\",\"kind\":{},\"path\":{},\"message\":{}}}",
                    json_quote(kind),
                    json_quote(&p_raw),
                    json_quote(reason)
                )?;
            } else {
                let _ = writeln!(io::stderr(), "zpeek: {safe_p}: {reason}");
            }
            Ok(3)
        }
    }
}

fn run_command(opts: &CliOptions, out_mode: OutputMode, out: &mut dyn Write) -> io::Result<u8> {
    match &opts.cmd {
        CommandKind::Help => out.write_all(HELP_TEXT.as_bytes()).map(|()| 0),
        CommandKind::Version => writeln!(out, "zpeek {}", env!("CARGO_PKG_VERSION")).map(|()| 0),
        CommandKind::Doctor => run_doctor(opts.json, out).map(|()| 0),
        CommandKind::Verify { target } => {
            run_verify(target.as_deref(), opts.json, out).map(|ok| u8::from(!ok))
        }
        CommandKind::Bench { target } => run_bench(target.as_deref(), opts.json, out).map(|()| 0),
        CommandKind::Stats => render_stats(opts.json, out).map(|()| 0),
        CommandKind::AuditAgents { fix } => {
            audit_and_optionally_fix(*fix, opts.json, out).map(|()| 0)
        }
        CommandKind::UnwireAgents => unwire_all_agents(opts.json, out).map(|_| 0),
        CommandKind::Uninstall { purge } => run_uninstall(*purge, out).map(|()| 0),
        CommandKind::Diff { left, right } => {
            let lx = match inspect_target(left, opts.full_scan, opts.use_cache) {
                Ok(x) => x,
                Err(e) => return emit_boundary_error(left, e, opts.json, out),
            };
            let rx = match inspect_target(right, opts.full_scan, opts.use_cache) {
                Ok(x) => x,
                Err(e) => return emit_boundary_error(right, e, opts.json, out),
            };
            render_diff(&diff_datasets(&lx, &rx), out_mode, out).map(|()| 0)
        }
        CommandKind::Xray { targets } => {
            let rf = RenderFilter {
                table_filter: opts.table_filter.clone(),
                col_filters: opts.col_filters.clone(),
                hazards_only: opts.hazards_only,
                sample_limit: opts.sample_limit,
            };
            let mut exit_code = 0u8;
            for target in targets {
                let t0 = Instant::now();
                let xray = match inspect_target(target, opts.full_scan, opts.use_cache) {
                    Ok(x) => x,
                    Err(e) => return emit_boundary_error(target, e, opts.json, out),
                };
                if opts.hazards_only && xray.hazards.iter().any(|h| h.severity == "error") {
                    exit_code = 4;
                }
                render_xray(&xray, &rf, out_mode, out)?;
                let cols_n: usize = xray.tables.iter().map(|t| t.columns.len()).sum();
                record_run(
                    &xray.format,
                    xray.file_bytes,
                    cols_n,
                    xray.hazards.len(),
                    t0.elapsed().as_micros() as u64,
                    &xray.cache_status,
                );
            }
            Ok(exit_code)
        }
        CommandKind::Update { .. } | CommandKind::AutoUpdate { .. } => Ok(0),
    }
}
