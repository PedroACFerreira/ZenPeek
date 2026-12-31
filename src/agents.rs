//! Coding-agent skill discovery, non-destructive wiring (`--audit-agents [--fix]`),
//! and clean removal (`--unwire-agents`) across Claude Code, Codex, Cursor, Grok Build,
//! Shared Agents (`~/.agents`), Antigravity, OpenCode, Aider, and Raptor.
//!
//! Safety rule: ONLY creates/removes standalone `.../skills/zenpeek/SKILL.md` files inside
//! already-installed agent config roots. Never touches `AGENTS.md`, `CLAUDE.md`, or `INSTRUCTIONS.md`.
//! Honors `ZPEEK_AGENT_HOME` for hermetic testing.

use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use crate::sys::atomic_write_private;

pub const EMBEDDED_SKILL_MD: &str = include_str!("../skills/zenpeek/SKILL.md");

#[derive(Clone, Debug)]
pub struct AgentTarget {
    pub name: &'static str,
    pub root_dir: PathBuf,
    pub skill_file: PathBuf,
    pub root_present: bool,
    pub skill_wired: bool,
    pub skill_link_managed: bool,
}

fn agent_home_dir() -> Option<PathBuf> {
    if std::env::var_os("ZPEEK_AGENT_HOME").is_some_and(|p| !p.is_empty()) {
        return crate::sys::env_abs_dir("ZPEEK_AGENT_HOME");
    }
    crate::sys::user_home_dir()
}

pub fn discover_agents() -> Vec<AgentTarget> {
    let Some(home) = agent_home_dir() else { return Vec::new() };
    let is_link =
        |p: &Path| fs::symlink_metadata(p).is_ok_and(|m| crate::sys::is_symlink_or_reparse(&m));
    const SPECS: [(&str, &str); 9] = [
        ("Claude Code", ".claude"),
        ("Codex", ".codex"),
        ("Cursor", ".cursor"),
        ("Grok Build", ".grok"),
        ("Shared Agents", ".agents"),
        ("Antigravity", ".gemini/antigravity"),
        ("OpenCode", ".config/opencode"),
        ("Aider", ".aider"),
        ("Raptor", ".raptor"),
    ];
    SPECS
        .into_iter()
        .map(|(name, rel)| {
            let root_dir = crate::sys::canonicalize_existing_prefix(&home.join(rel));
            let raw_skills = root_dir.join("skills");
            let raw_skill_dir = raw_skills.join("zenpeek");
            let skill_dir = crate::sys::canonicalize_existing_prefix(&raw_skill_dir);
            let root_present = root_dir.is_dir()
                && !crate::sys::is_volatile_tmp_path(&root_dir)
                && !crate::sys::is_volatile_tmp_path(&skill_dir);
            let skill_file = skill_dir.join("SKILL.md");
            let skill_link_managed =
                is_link(&raw_skills) || is_link(&raw_skill_dir) || is_link(&skill_file);
            let skill_wired = root_present && is_wired_skill(&skill_file);
            AgentTarget {
                name,
                root_dir,
                skill_file,
                root_present,
                skill_wired,
                skill_link_managed,
            }
        })
        .collect()
}

fn read_skill_bounded(path: &Path) -> Option<String> {
    use std::io::Read as _;
    let f = crate::sys::open_trusted_config_ro(path)?;
    let mut s = String::new();
    f.take(64 * 1024 + 1).read_to_string(&mut s).ok().filter(|&n| n <= 64 * 1024)?;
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
            if !t.root_present {
                continue;
            }
            let sym_meta = fs::symlink_metadata(&t.skill_file);
            let is_dangling_link = sym_meta.as_ref().is_ok_and(crate::sys::is_symlink_or_reparse)
                && fs::metadata(&t.skill_file).is_err();
            let can_write = matches!(sym_meta, Err(e) if e.kind() == io::ErrorKind::NotFound)
                || is_dangling_link;
            if is_dangling_link {
                let _ = fs::remove_file(&t.skill_file);
            }
            if can_write
                && atomic_write_private(&t.skill_file, "skill", EMBEDDED_SKILL_MD.as_bytes())
                    .is_ok()
            {
                t.skill_wired = true;
                fixed_count += 1;
            } else if !t.skill_wired {
                t.skill_wired = is_wired_skill(&t.skill_file);
            }
        }
    }

    if json {
        let mut jb = crate::sys::JsonBuf::root(512);
        jb.kv_bool(",", "fix_applied", fix)
            .kv_u64(",", "newly_wired", fixed_count as u64)
            .raw(",\"agents\":[")
            .arr(&targets, |jb, t| {
                jb.kv_str("{", "name", t.name)
                    .kv_bool(",", "installed", t.root_present)
                    .kv_bool(",", "wired", t.skill_wired)
                    .kv_str(",", "skill_path", &t.skill_file.display().to_string())
                    .ch('}');
            })
            .raw("]}\n");
        return out.write_all(jb.0.as_bytes());
    }

    writeln!(out, "zpeek --audit-agents{}", if fix { " --fix" } else { "" })?;
    for t in &targets {
        let status = if !t.root_present {
            "not installed"
        } else if t.skill_wired {
            "WIRED"
        } else if fs::metadata(&t.skill_file).is_ok() {
            "custom/unrecognized file (kept; not overwritten)"
        } else {
            "missing skill (run `zpeek --audit-agents --fix`)"
        };
        let sp = crate::sys::sanitize_tty_str(&t.skill_file.display().to_string(), true);
        writeln!(out, "  {:<16} {status:<44} {sp}", t.name)?;
    }
    if fix {
        writeln!(out, "wired {fixed_count} new agent skill(s).")?;
    }
    Ok(())
}

fn can_unwire_target(t: &AgentTarget) -> bool {
    if t.skill_link_managed {
        return false;
    }
    let Ok(fm) = fs::symlink_metadata(&t.skill_file) else {
        return false;
    };
    if !fm.is_file() || crate::sys::is_symlink_or_reparse(&fm) {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = crate::sys::euid();
        if fm.uid() != euid {
            return false;
        }
        let Some(dm) = t.skill_file.parent().and_then(|d| fs::symlink_metadata(d).ok()) else {
            return false;
        };
        if dm.uid() != euid || (dm.mode() & 0o200) == 0 {
            return false;
        }
    }
    read_skill_bounded(&t.skill_file).is_some_and(|s| s == EMBEDDED_SKILL_MD)
}

pub fn count_or_unwire_agents(dry_run: bool) -> usize {
    let targets = discover_agents();
    let mut n = 0usize;
    for t in &targets {
        if can_unwire_target(t) {
            if dry_run {
                n += 1;
            } else if fs::remove_file(&t.skill_file).is_ok() {
                n += 1;
                if let Some(skill_dir) = t.skill_file.parent() {
                    let _ = fs::remove_dir(skill_dir);
                }
            }
        }
    }
    n
}

pub fn unwire_all_agents(json: bool, out: &mut dyn Write) -> io::Result<usize> {
    let removed = count_or_unwire_agents(false);
    if json {
        let mut jb = crate::sys::JsonBuf::root(64);
        jb.kv_u64(",", "unwired", removed as u64).raw("}\n");
        out.write_all(jb.0.as_bytes())?;
    } else {
        writeln!(out, "zpeek --unwire-agents: removed {removed} skill file(s).")?;
    }
    Ok(removed)
}
