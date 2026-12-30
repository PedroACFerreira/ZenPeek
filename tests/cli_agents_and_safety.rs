use std::{fs, path::Path};

use zenpeek::{
    agents::{audit_and_optionally_fix, unwire_all_agents},
    cli::{CommandKind, parse_args},
    sys::{TestScratchDir, check_umbrella_dir, is_volatile_tmp_path},
    telemetry::telemetry_enabled,
};

#[test]
fn agent_wiring_is_hermetic_and_never_touches_agents_md() {
    let scratch = TestScratchDir::new("zp-agents");
    let fake_home = scratch.path().join("home");
    fs::create_dir_all(fake_home.join(".codex")).unwrap();
    fs::create_dir_all(fake_home.join(".grok")).unwrap();

    let sentinel = fake_home.join(".grok/AGENTS.md");
    let orig = b"DO NOT MODIFY GLOBAL AGENTS.MD\n";
    fs::write(&sentinel, orig).unwrap();

    unsafe {
        std::env::set_var("ZPEEK_AGENT_HOME", &fake_home);
    }

    let mut out = Vec::new();
    audit_and_optionally_fix(true, false, &mut out).unwrap();
    assert!(fake_home.join(".codex/skills/zenpeek/SKILL.md").is_file());
    assert!(fake_home.join(".grok/skills/zenpeek/SKILL.md").is_file());
    assert!(!fake_home.join(".claude/skills/zenpeek/SKILL.md").exists());
    assert_eq!(fs::read(&sentinel).unwrap(), orig);

    out.clear();
    let removed = unwire_all_agents(false, &mut out).unwrap();
    assert_eq!(removed, 2);
    assert!(!fake_home.join(".codex/skills/zenpeek/SKILL.md").exists());
    assert_eq!(fs::read(&sentinel).unwrap(), orig);
}

#[test]
fn blocks_umbrella_paths_and_tmp_and_defaults_telemetry_off() {
    assert!(is_volatile_tmp_path(Path::new("/tmp")));
    assert!(is_volatile_tmp_path(Path::new("/tmp/zenpeek")));
    assert!(check_umbrella_dir(Path::new("/"), None).is_err());
    assert!(check_umbrella_dir(Path::new("/proc"), None).is_err());
    assert!(!telemetry_enabled());

    let opts = parse_args(["--llm", "--full", "--sample=5", "events.parquet"]).unwrap();
    assert!(opts.llm);
    assert!(opts.full_scan);
    assert_eq!(opts.sample_limit, 5);
    assert!(matches!(opts.cmd, CommandKind::Xray { .. }));
}
