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
    cli::{CliOptions, CommandKind, HELP_TEXT, parse_args_os},
    diff::diff_datasets,
    render::{OutputMode, RenderFilter, format_xray_json, render_diff, render_xray},
    self_update::{maybe_spawn_background_autoupdate, run_autoupdate_cli, run_update_cli},
    sys::{JsonBuf, sanitize_tty_str, shell_quote},
    telemetry::{record_run, render_stats},
    tools::{
        InspectError, inspect_target_with_samples, run_bench, run_doctor, run_uninstall, run_verify,
    },
};

fn flush_checked(out: &mut BufWriter<io::StdoutLock<'_>>, mut code: u8) -> u8 {
    if let Err(e) = out.flush()
        && e.kind() != io::ErrorKind::BrokenPipe
    {
        let _ = writeln!(io::stderr(), "zpeek: {}", sanitize_tty_str(&e.to_string(), true));
        if code == 0 {
            code = 1;
        }
    }
    code
}

fn raw_args_want_json() -> bool {
    let mut skip_next = false;
    for arg in std::env::args_os().skip(1) {
        if skip_next {
            skip_next = false;
            continue;
        }
        let Some(s) = arg.to_str() else { continue };
        if s == "--" {
            break;
        }
        if s == "--json" {
            return true;
        }
        if matches!(s, "-t" | "--table" | "-c" | "--columns" | "-s" | "--sample") {
            skip_next = true;
        }
    }
    false
}

fn format_json_error_obj(err_code: &str, path: Option<&str>, msg: &str) -> String {
    let mut jb = JsonBuf::root(256);
    jb.kv_str(",", "error", err_code);
    if let Some(p) = path {
        jb.kv_str(",", "path", p);
    }
    jb.kv_str(",", "message", msg).ch('}');
    jb.0
}

fn write_json_error_line(out: &mut dyn Write, err_code: &str, path: Option<&str>, msg: &str) {
    let mut s = format_json_error_obj(err_code, path, msg);
    s.push('\n');
    let _ = write_ignoring_epipe(out, &s);
}

fn main() -> ExitCode {
    zenpeek::sys::ignore_benign_signals();
    let opts = match parse_args_os(std::env::args_os().skip(1)) {
        Ok(o) => o,
        Err(msg) => {
            let _ = writeln!(io::stderr(), "zpeek: {}", sanitize_tty_str(&msg, true));
            if raw_args_want_json() {
                let stdout = io::stdout();
                let mut out = stdout.lock();
                write_json_error_line(&mut out, "cli_error", None, &msg);
                let _ = out.flush();
            }
            return ExitCode::from(2);
        }
    };

    match &opts.cmd {
        CommandKind::Update { args } | CommandKind::AutoUpdate { args } => {
            let is_upd = matches!(opts.cmd, CommandKind::Update { .. });
            let stdout = io::stdout();
            let mut out = BufWriter::with_capacity(8 * 1024, stdout.lock());
            let res = if is_upd {
                run_update_cli(args, opts.json, &mut out)
            } else {
                run_autoupdate_cli(args, opts.json, &mut out)
            };
            return match res {
                Ok(c) => ExitCode::from(flush_checked(&mut out, c as u8)),
                Err(e) => {
                    let bad_arg = e.starts_with("unknown ") || e.starts_with("usage:");
                    if opts.json {
                        write_json_error_line(
                            &mut out,
                            if bad_arg { "cli_error" } else { "update_error" },
                            None,
                            &e,
                        );
                    }
                    let _ = out.flush();
                    let _ = writeln!(io::stderr(), "zpeek: {}", sanitize_tty_str(&e, true));
                    ExitCode::from(if bad_arg { 2 } else { 1 })
                }
            };
        }
        CommandKind::Help
        | CommandKind::Version
        | CommandKind::Doctor
        | CommandKind::Stats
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
            let msg = e.to_string();
            if opts.json {
                write_json_error_line(&mut out, "io_error", None, &msg);
            }
            let _ = out.flush();
            let _ = writeln!(io::stderr(), "zpeek: {}", sanitize_tty_str(&msg, true));
            1
        }
    };
    ExitCode::from(flush_checked(&mut out, code))
}

fn write_ignoring_epipe(out: &mut dyn Write, s: &str) -> io::Result<()> {
    match out.write_all(s.as_bytes()) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        Err(e) => Err(e),
    }
}

fn boundary_json_or_stderr(
    path: &Path,
    err: InspectError,
    json: bool,
    elapsed_us: u64,
) -> io::Result<(u8, Option<String>)> {
    let p_raw = path.display().to_string();
    let safe_p = sanitize_tty_str(&p_raw, true);
    let file_bytes = std::fs::symlink_metadata(path).map_or(0, |m| m.len());
    match err {
        InspectError::Io(e) => Err(io::Error::new(e.kind(), format!("{p_raw}: {e}"))),
        InspectError::HandoffZlog { reason } => {
            record_run("handoff_zlog", file_bytes, 0, 0, elapsed_us, "handoff");
            let cmd_raw = format!("zlog {}", shell_quote(&p_raw));
            if json {
                let mut jb = JsonBuf::root(256);
                jb.kv_str(",", "error", "handoff_to_zlog")
                    .kv_str(",", "path", &p_raw)
                    .kv_str(",", "suggestion", &cmd_raw)
                    .kv_str(",", "message", reason)
                    .ch('}');
                Ok((3, Some(jb.0)))
            } else {
                let cmd_tty = format!("zlog {}", shell_quote(&safe_p));
                let _ =
                    writeln!(io::stderr(), "zpeek: {safe_p}: {reason}\n  hint: run `{cmd_tty}`");
                Ok((3, None))
            }
        }
        InspectError::RefuseUnsupported { kind, reason } => {
            record_run("refused", file_bytes, 0, 0, elapsed_us, "refused");
            if json {
                let mut jb = JsonBuf::root(256);
                jb.kv_str(",", "error", "refused_unsupported_format")
                    .kv_str(",", "kind", kind)
                    .kv_str(",", "path", &p_raw)
                    .kv_str(",", "message", reason)
                    .ch('}');
                Ok((3, Some(jb.0)))
            } else {
                let _ = writeln!(io::stderr(), "zpeek: {safe_p}: {reason}");
                Ok((3, None))
            }
        }
    }
}

fn emit_boundary_error(
    path: &Path,
    err: InspectError,
    json: bool,
    elapsed_us: u64,
    out: &mut dyn Write,
) -> io::Result<u8> {
    let (code, maybe_json) = boundary_json_or_stderr(path, err, json, elapsed_us)?;
    if let Some(mut j) = maybe_json {
        j.push('\n');
        write_ignoring_epipe(out, &j)?;
    }
    Ok(code)
}

fn run_command(opts: &CliOptions, out_mode: OutputMode, out: &mut dyn Write) -> io::Result<u8> {
    match &opts.cmd {
        CommandKind::Help => out.write_all(HELP_TEXT.as_bytes()).map(|()| 0),
        CommandKind::Version => writeln!(out, "zpeek {}", env!("CARGO_PKG_VERSION")).map(|()| 0),
        CommandKind::Doctor => run_doctor(opts.json, out).map(|()| 0),
        CommandKind::Verify { target } => {
            let t0 = Instant::now();
            match run_verify(target.as_deref(), opts.json, out) {
                Ok(ok) => Ok(u8::from(!ok)),
                Err(e) => emit_boundary_error(
                    target.as_deref().unwrap_or_else(|| Path::new("-")),
                    e,
                    opts.json,
                    t0.elapsed().as_micros() as u64,
                    out,
                ),
            }
        }
        CommandKind::Bench { target } => {
            let t0 = Instant::now();
            match run_bench(target.as_deref(), opts.json, out) {
                Ok(()) => Ok(0),
                Err(e) => emit_boundary_error(
                    target.as_deref().unwrap_or_else(|| Path::new("-")),
                    e,
                    opts.json,
                    t0.elapsed().as_micros() as u64,
                    out,
                ),
            }
        }
        CommandKind::Stats => render_stats(opts.json, out).map(|()| 0),
        CommandKind::AuditAgents { fix } => {
            audit_and_optionally_fix(*fix, opts.json, out).map(|()| 0)
        }
        CommandKind::UnwireAgents => unwire_all_agents(opts.json, out).map(|_| 0),
        CommandKind::Uninstall { purge, dry_run } => {
            run_uninstall(*purge, *dry_run, opts.json, out).map(|()| 0)
        }
        CommandKind::Diff { left, right } => {
            let t0 = Instant::now();
            let load = |p: &Path, out: &mut dyn Write| match inspect_target_with_samples(
                p,
                opts.full_scan,
                opts.use_cache,
                3,
            ) {
                Ok(x) => Ok(Ok(x)),
                Err(e) => {
                    let us = t0.elapsed().as_micros() as u64;
                    emit_boundary_error(p, e, opts.json, us, out).map(Err)
                }
            };
            let lx = match load(left, out)? {
                Ok(x) => x,
                Err(c) => return Ok(c),
            };
            let rx = match load(right, out)? {
                Ok(x) => x,
                Err(c) => return Ok(c),
            };
            let rep = diff_datasets(&lx, &rx);
            let is_miss = |s: &str| matches!(s, "miss" | "cold_saved");
            let diff_cache = if lx.cache_status == "hit" && rx.cache_status == "hit" {
                "hit"
            } else if is_miss(&lx.cache_status) || is_miss(&rx.cache_status) {
                "miss"
            } else {
                "bypassed"
            };
            let (bytes, cols) = (
                lx.file_bytes.saturating_add(rx.file_bytes),
                rep.unchanged_columns + rep.deltas.len(),
            );
            record_run(
                "diff",
                bytes,
                cols,
                rep.deltas.len(),
                t0.elapsed().as_micros() as u64,
                diff_cache,
            );
            render_diff(&rep, out_mode, out).map(|()| 0)
        }
        CommandKind::Xray { targets } => {
            let rf = RenderFilter {
                table_filter: opts.table_filter.clone(),
                col_filters: opts.col_filters.clone(),
                hazards_only: opts.hazards_only,
                sample_limit: opts.sample_limit,
            };
            let is_multi_json = opts.json && targets.len() > 1;
            let mut multi_items: Vec<String> = Vec::new();
            let mut exit_code = 0u8;
            for target in targets {
                let t0 = Instant::now();
                let xray = match inspect_target_with_samples(
                    target,
                    opts.full_scan,
                    opts.use_cache,
                    opts.sample_limit,
                ) {
                    Ok(x) => x,
                    Err(InspectError::Io(e)) => {
                        let p_raw = target.display().to_string();
                        let e_raw = e.to_string();
                        let safe_p = sanitize_tty_str(&p_raw, true);
                        let safe_e = sanitize_tty_str(&e_raw, true);
                        let _ = writeln!(io::stderr(), "zpeek: {safe_p}: {safe_e}");
                        if is_multi_json {
                            multi_items.push(format_json_error_obj(
                                "io_error",
                                Some(&p_raw),
                                &e_raw,
                            ));
                        } else if opts.json {
                            write_json_error_line(out, "io_error", Some(&p_raw), &e_raw);
                        }
                        exit_code = exit_code.max(1);
                        continue;
                    }
                    Err(boundary) => {
                        let us = t0.elapsed().as_micros() as u64;
                        let (c, mj) = boundary_json_or_stderr(target, boundary, opts.json, us)?;
                        exit_code = exit_code.max(c);
                        if let Some(mut j) = mj {
                            if is_multi_json {
                                multi_items.push(j);
                            } else {
                                j.push('\n');
                                write_ignoring_epipe(out, &j)?;
                            }
                        }
                        continue;
                    }
                };
                let inspect_us = t0.elapsed().as_micros() as u64;
                if let Some(ref tf) = opts.table_filter
                    && !xray.tables.iter().any(|t| t.name.eq_ignore_ascii_case(tf))
                {
                    let (sp, st) =
                        (sanitize_tty_str(&xray.source_label, true), sanitize_tty_str(tf, true));
                    let _ = writeln!(io::stderr(), "zpeek: {sp}: table `{st}` not found");
                    let msg = format!("table `{tf}` not found");
                    if is_multi_json {
                        multi_items.push(format_json_error_obj(
                            "table_not_found",
                            Some(&xray.source_label),
                            &msg,
                        ));
                    } else if opts.json {
                        write_json_error_line(
                            out,
                            "table_not_found",
                            Some(&xray.source_label),
                            &msg,
                        );
                    }
                    exit_code = exit_code.max(1);
                    continue;
                }
                if opts.hazards_only && xray.hazards.iter().any(|h| h.severity == "error") {
                    exit_code = exit_code.max(4);
                }
                let cols_n: usize = xray.tables.iter().map(|t| t.columns.len()).sum();
                let hz_n = xray.hazards.len();
                record_run(
                    &xray.format,
                    xray.file_bytes,
                    cols_n,
                    hz_n,
                    inspect_us,
                    &xray.cache_status,
                );
                if is_multi_json {
                    multi_items.push(format_xray_json(&xray, &rf));
                } else if let Err(e) = render_xray(&xray, &rf, out_mode, out) {
                    return if e.kind() == io::ErrorKind::BrokenPipe {
                        Ok(exit_code)
                    } else {
                        Err(e)
                    };
                }
            }
            if is_multi_json {
                let mut jb = JsonBuf::root(512 + multi_items.len() * 256);
                jb.kv_str(",", "mode", "multi")
                    .kv_u64(",", "count", multi_items.len() as u64)
                    .raw(",\"results\":[");
                for (i, item) in multi_items.iter().enumerate() {
                    if i > 0 {
                        jb.ch(',');
                    }
                    jb.raw(item);
                }
                jb.raw("]}\n");
                write_ignoring_epipe(out, &jb.0)?;
            }
            Ok(exit_code)
        }
        CommandKind::Update { .. } | CommandKind::AutoUpdate { .. } => Ok(0),
    }
}
