//! Coding-agent skill discovery, non-destructive wiring (`--audit-agents [--fix]`),
//! and clean removal (`--unwire-agents`) across Claude Code, Codex, Cursor, Grok Build,
//! Antigravity, OpenCode, Aider, and Raptor.
//!
//! Safety rule: ONLY creates/removes standalone `.../skills/zenpeek/SKILL.md` files inside
//! already-installed agent config roots. Never touches `AGENTS.md`, `CLAUDE.md`, or `INSTRUCTIONS.md`.
//! Honors `ZPEEK_AGENT_HOME` for hermetic testing.

use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use crate::sys::{atomic_write_private, json_quote};

pub const EMBEDDED_SKILL_MD: &str = r#"---
name: zenpeek
description: Millisecond zero-scan X-ray for Parquet, SQLite, DuckDB, Arrow IPC/Feather, CSV/TSV, and JSONL datasets — schema, row counts, min/max/nulls, 3 width-clamped samples, and pipeline hazards before writing SQL/Polars/Pandas code.
---

# ZenPeek (`zpeek`) — Zero-Scan Dataset X-Ray for Agents

Run `zpeek` **before** spawning Python, DuckDB, Polars, or SQLite queries against unfamiliar `.parquet`, `.sqlite`, `.duckdb`, `.arrow`, `.feather`, `.csv`, `.tsv`, or `.jsonl` files.

## Core Commands

```bash
# 1. Millisecond Turn-1 schema, stats, 3 width-clamped sample rows & hazard check
zpeek --llm path/to/dataset.parquet
zpeek --llm path/to/partitioned_parquet_dir/
zpeek --llm path/to/app.sqlite
zpeek --llm path/to/events.csv

# 2. Exact full-file pass (exact row count + HLL distincts on CSV/JSONL, or deep SQLite B-tree count)
zpeek --full path/to/large.csv

# 3. Schema, null-rate spike & hazard diff between two dataset versions
zpeek diff old_shard.parquet new_shard.parquet

# 4. Filter specific columns/tables or check data-pipeline hazards only
zpeek --columns "user_*,amount" --json path/to/data.parquet
zpeek --hazards-only path/to/messy.csv
```

## Routing & Strict Format Boundary
- Tabular / columnar / DB data (`.parquet`, `.sqlite`, `.duckdb`, `.arrow`, `.csv`, `.tsv`, `.jsonl`) -> **`zpeek`**
- Unstructured / semi-structured logs (`.log`, `.out`, `.err`, `.log.gz`, `.log.zst`, crash tracebacks) -> **`zlog`**
- `zpeek` **strictly refuses** PDFs and Office documents (`.pdf`, `.docx`, `.xlsx`, `.pptx`).
"#;

#[derive(Clone, Debug)]
pub struct AgentTarget {
    pub name: &'static str,
    pub root_dir: PathBuf,
    pub skill_file: PathBuf,
    pub root_present: bool,
    pub skill_wired: bool,
}

fn agent_home_dir() -> Option<PathBuf> {
    if !crate::sys::is_elevated_setid()
        && let Some(p) = std::env::var_os("ZPEEK_AGENT_HOME")
        && !p.is_empty()
    {
        let pb = PathBuf::from(p);
        if pb.is_absolute() && !crate::sys::is_volatile_tmp_path(&pb) {
            return Some(pb);
        }
    }
    crate::sys::user_home_dir()
}

pub fn discover_agents() -> Vec<AgentTarget> {
    let Some(home) = agent_home_dir() else { return Vec::new() };
    let specs: &[(&str, &str, &str)] = &[
        ("Claude Code", ".claude", ".claude/skills/zenpeek/SKILL.md"),
        ("Codex", ".codex", ".codex/skills/zenpeek/SKILL.md"),
        ("Cursor", ".cursor", ".cursor/skills/zenpeek/SKILL.md"),
        ("Grok Build", ".grok", ".grok/skills/zenpeek/SKILL.md"),
        ("Shared Agents", ".agents", ".agents/skills/zenpeek/SKILL.md"),
        ("Antigravity", ".gemini/antigravity", ".gemini/antigravity/skills/zenpeek/SKILL.md"),
        ("OpenCode", ".config/opencode", ".config/opencode/skills/zenpeek/SKILL.md"),
        ("Aider", ".aider", ".aider/skills/zenpeek/SKILL.md"),
        ("Raptor", ".raptor", ".raptor/skills/zenpeek/SKILL.md"),
    ];

    specs
        .iter()
        .map(|(name, root_rel, skill_rel)| {
            let root_dir = home.join(root_rel);
            let skill_file = home.join(skill_rel);
            let root_present = root_dir.is_dir();
            let skill_wired = is_wired_skill(&skill_file);
            AgentTarget { name, root_dir, skill_file, root_present, skill_wired }
        })
        .collect()
}

fn read_skill_bounded(path: &Path) -> Option<String> {
    use std::io::Read as _;
    let (f, _) = crate::sys::open_private_ro(path)?;
    let mut s = String::new();
    f.take(64 * 1024).read_to_string(&mut s).ok()?;
    Some(s)
}

fn is_wired_skill(path: &Path) -> bool {
    read_skill_bounded(path).is_some_and(|s| s.contains("name: zenpeek"))
}

pub fn audit_and_optionally_fix(fix: bool, json: bool, out: &mut dyn Write) -> io::Result<()> {
    let mut targets = discover_agents();
    let mut fixed_count = 0usize;

    if fix {
        for t in &mut targets {
            if t.root_present
                && !t.skill_wired
                && fs::symlink_metadata(&t.skill_file).is_err()
                && atomic_write_private(&t.skill_file, "skill", EMBEDDED_SKILL_MD.as_bytes())
                    .is_ok()
            {
                t.skill_wired = true;
                fixed_count += 1;
            }
        }
    }

    if json {
        let mut s = format!(
            "{{\"tool\":\"zpeek\",\"fix_applied\":{fix},\"newly_wired\":{fixed_count},\"agents\":["
        );
        for (i, t) in targets.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!(
                "{{\"name\":{},\"installed\":{},\"wired\":{},\"skill_path\":{}}}",
                json_quote(t.name),
                t.root_present,
                t.skill_wired,
                json_quote(&t.skill_file.display().to_string()),
            ));
        }
        s.push_str("]}\n");
        return out.write_all(s.as_bytes());
    }

    writeln!(out, "zpeek --audit-agents{}", if fix { " --fix" } else { "" })?;
    for t in &targets {
        let status = if !t.root_present {
            "not installed"
        } else if t.skill_wired {
            "WIRED"
        } else {
            "missing skill (run `zpeek --audit-agents --fix`)"
        };
        writeln!(
            out,
            "  {:<16} {:<44} {}",
            t.name,
            status,
            crate::sys::sanitize_tty_str(&t.skill_file.display().to_string(), true)
        )?;
    }
    if fix {
        writeln!(out, "wired {fixed_count} new agent skill(s).")?;
    }
    Ok(())
}

pub fn unwire_all_agents(json: bool, out: &mut dyn Write) -> io::Result<usize> {
    let targets = discover_agents();
    let mut removed = 0usize;
    for t in &targets {
        if read_skill_bounded(&t.skill_file).is_some_and(|s| s == EMBEDDED_SKILL_MD)
            && fs::remove_file(&t.skill_file).is_ok()
        {
            removed += 1;
            if let Some(skill_dir) = t.skill_file.parent() {
                let _ = fs::remove_dir(skill_dir);
            }
        }
    }
    if json {
        writeln!(out, "{{\"tool\":\"zpeek\",\"unwired\":{removed}}}")?;
    } else {
        writeln!(out, "zpeek --unwire-agents: removed {removed} skill file(s).")?;
    }
    Ok(removed)
}
