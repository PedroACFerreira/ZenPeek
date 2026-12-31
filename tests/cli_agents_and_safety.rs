use std::{fs, path::Path};
#[cfg(unix)]
use std::{fs::File, process::Command};

use zenpeek::{
    agents::{audit_and_optionally_fix, unwire_all_agents},
    cli::{CommandKind, parse_args},
    sys::{
        TestScratchDir, check_umbrella_dir, is_dos_reserved_name, is_volatile_tmp_path,
        strip_verbatim_prefix,
    },
    telemetry::telemetry_enabled,
};
#[cfg(unix)]
use zenpeek::{auth::sha256, sqlite::xray_sqlite_file, tools::find_companion_bin};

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
fn blocks_umbrella_paths_and_tmp_and_dos_devices_and_defaults_telemetry_off() {
    for p in [
        "/tmp",
        "/tmp/zenpeek",
        "/var/tmp/zenpeek",
        "/private/var/tmp/zenpeek",
        r"C:\Windows\Temp\zenpeek",
        r"\\?\C:\Windows\Temp\zenpeek",
    ] {
        assert!(is_volatile_tmp_path(Path::new(p)), "expected volatile tmp: {p}");
    }
    for u in [
        "/",
        "/proc",
        r"C:\",
        r"C:\Users",
        r"C:\Windows",
        r"C:\Program Files",
        r"C:\Program Files (x86)",
        r"\\?\C:\ProgramData",
    ] {
        assert!(check_umbrella_dir(Path::new(u), None).is_err(), "expected umbrella block: {u}");
    }
    assert_eq!(
        strip_verbatim_prefix(Path::new(r"\\?\C:\data\part.parquet")),
        Path::new(r"C:\data\part.parquet")
    );

    for bad in ["CON", "prn", "Aux.parquet", "NUL.csv", "COM1.txt", "lpt9", "CONIN$", "conout$.tsv"]
    {
        assert!(is_dos_reserved_name(Path::new(bad)), "expected DOS reserved: {bad}");
    }
    for ok in ["console.csv", "nulls.parquet", "com10.csv", "lpt0.tsv", "events.jsonl"] {
        assert!(!is_dos_reserved_name(Path::new(ok)), "expected safe stem: {ok}");
    }

    if std::env::var_os("ZPEEK_TELEMETRY").is_none() {
        assert!(!telemetry_enabled());
    }

    let opts = parse_args(["--llm", "--full", "--sample=5", "events.parquet"]).unwrap();
    assert!(opts.llm);
    assert!(opts.full_scan);
    assert_eq!(opts.sample_limit, 5);
    assert!(matches!(opts.cmd, CommandKind::Xray { .. }));
}

#[cfg(unix)]
#[test]
fn sqlite_symlink_follows_canonical_wal_overlay() {
    let Some(sqlite3) = find_companion_bin("sqlite3") else { return };
    let scratch = TestScratchDir::new("zp-sqlite-symlink-wal");
    let sub = scratch.path().join("sub");
    fs::create_dir_all(&sub).unwrap();
    let real_db = sub.join("real.sqlite");
    let link_db = scratch.path().join("alias.sqlite");

    let st = Command::new(&sqlite3)
        .arg(&real_db)
        .arg("PRAGMA journal_mode=WAL; CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT); INSERT INTO items VALUES (1,'alpha'),(2,'beta'),(3,'gamma'); PRAGMA wal_checkpoint(PASSIVE); INSERT INTO items VALUES (4,'delta_in_wal');")
        .status()
        .unwrap();
    assert!(st.success());
    // Keep uncommitted-to-main-db frames inside `sub/real.sqlite-wal` by opening a second connection or ensuring `-wal` exists.
    // Even if sqlite3 checkpoints on close when last conn closes, let's hold a read-only sleep or test while `-wal` is preserved:
    // Copy `real.sqlite` + `real.sqlite-wal` before close by using `PRAGMA wal_autocheckpoint=0` + `.backup`? No: sqlite3 checkpoints on last close unless `SQLITE_FCNTL_PERSIST_WAL` or we copy `-wal` mid-session!
    let copy_dir = scratch.path().join("persisted");
    fs::create_dir_all(&copy_dir).unwrap();
    let persisted_db = copy_dir.join("db.sqlite");
    let persisted_wal = copy_dir.join("db.sqlite-wal");
    let py_or_sh = format!(
        "sqlite3 '{}' 'PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; CREATE TABLE t(id INT, v TEXT); INSERT INTO t VALUES (10, \"from_wal\");' &
         true",
        persisted_db.display()
    );
    let _ = py_or_sh;
    // Use python3 sqlite3 (with isolation_level=None, keeping connection open while copying db + db-wal!) if available:
    if let Some(py) = find_companion_bin("python3") {
        let script = r#"
import shutil, sqlite3, sys
src, dst = sys.argv[1], sys.argv[2]
con = sqlite3.connect(src)
con.execute("PRAGMA journal_mode=WAL")
con.execute("PRAGMA wal_autocheckpoint=0")
con.execute("CREATE TABLE wal_tbl(id INTEGER PRIMARY KEY, label TEXT)")
con.execute("INSERT INTO wal_tbl VALUES (1, 'wal_row_one'), (2, 'wal_row_two')")
con.commit()
shutil.copy2(src, dst)
shutil.copy2(src + "-wal", dst + "-wal")
con.close()
"#;
        let live_db = sub.join("live.sqlite");
        let st = Command::new(py)
            .args(["-c", script])
            .arg(&live_db)
            .arg(&persisted_db)
            .status()
            .unwrap();
        assert!(st.success() && persisted_wal.is_file());
        std::os::unix::fs::symlink(&persisted_db, &link_db).unwrap();
        assert!(!scratch.path().join("alias.sqlite-wal").exists());

        let xr = xray_sqlite_file(&link_db, false).unwrap();
        let tbl = xr.tables.iter().find(|t| t.name == "wal_tbl").expect("wal_tbl via symlink");
        assert_eq!(tbl.row_count, Some(2));
    }
}

#[cfg(unix)]
#[test]
fn offline_file_url_self_update_round_trip_and_tamper_guards() {
    use std::os::unix::fs::PermissionsExt;

    let scratch = TestScratchDir::new("zp-self-update");
    let repo_root = scratch.path().join("repo");
    let cfg_dir = scratch.path().join("cfg");
    let cache_dir = scratch.path().join("cache");
    let install_dir = scratch.path().join("bin");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&install_dir).unwrap();

    let zpeek_exe = env!("CARGO_BIN_EXE_zpeek");
    let installed_bin = install_dir.join("zpeek");
    fs::copy(zpeek_exe, &installed_bin).unwrap();
    fs::set_permissions(&installed_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let target = "x86_64-unknown-linux-musl";
    let ver = "99.0.0";
    let tag = format!("v{ver}");
    let stem = format!("zenpeek-{ver}-{target}");
    let archive_name = format!("{stem}.tar.gz");
    let rel_dir = repo_root.join(format!("releases/download/{tag}"));
    let latest_dir = repo_root.join("releases");
    fs::create_dir_all(&rel_dir).unwrap();
    fs::create_dir_all(&latest_dir).unwrap();
    fs::write(latest_dir.join("latest"), format!("{tag}\n")).unwrap();

    // Build mock v99.0.0 release archive.
    let build_stage = scratch.path().join("stage");
    let pkg_dir = build_stage.join(&stem);
    fs::create_dir_all(&pkg_dir).unwrap();
    let mock_bin = pkg_dir.join("zpeek");
    fs::write(&mock_bin, format!("#!/bin/sh\necho \"zpeek {ver}\"\n")).unwrap();
    fs::set_permissions(&mock_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let archive_path = rel_dir.join(&archive_name);
    let st = Command::new("tar")
        .args(["-czf"])
        .arg(&archive_path)
        .arg("-C")
        .arg(&build_stage)
        .arg(&stem)
        .status()
        .unwrap();
    assert!(st.success());
    let real_sha = sha256(File::open(&archive_path).unwrap()).unwrap();
    let base_url = format!("file://{}", repo_root.display());

    let run_zpeek = |args: &[&str], extra_env: &[(&str, &str)]| {
        let mut cmd = Command::new(zpeek_exe);
        cmd.args(args)
            .env("ZPEEK_CONFIG_DIR", &cfg_dir)
            .env("ZPEEK_CACHE_DIR", &cache_dir)
            .env("ZPEEK_UPDATE_BASE_URL", &base_url)
            .env("ZPEEK_UPDATE_TARGET", target)
            .env("ZPEEK_UPDATE_INSTALL_DIR", &install_dir)
            .env("ZPEEK_TEST_NO_SPAWN", "1")
            .env_remove("ZPEEK_OFFLINE")
            .env_remove("ZPEEK_NO_AUTO_UPDATE")
            .env_remove("ZPEEK_AUTO_UPDATE");
        for &(k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.output().unwrap()
    };

    // 1. `--auto-update` toggle + `--doctor` text & JSON reporting
    let out = run_zpeek(&["--auto-update", "off"], &[]);
    assert!(out.status.success());
    let out = run_zpeek(&["--auto-update", "status"], &[]);
    assert!(out.status.success());
    let out = run_zpeek(&["--doctor"], &[]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("auto-update:"));
    let out = run_zpeek(&["--doctor", "--json"], &[]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("\"auto_update\":"));
    let out = run_zpeek(&["--auto-update", "on"], &[]);
    assert!(out.status.success());

    // 2. Up-to-date `--update --check` AND `--update --check --force`
    let cur_tag = format!("v{}", env!("CARGO_PKG_VERSION"));
    for flags in [&["--update", "--check"][..], &["--update", "--check", "--force"][..]] {
        let out = run_zpeek(flags, &[("ZPEEK_UPDATE_LATEST_TAG", &cur_tag)]);
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("already up to date"), "unexpected output for {flags:?}: {stdout}");
        assert!(!stdout.contains("update available"));
    }

    // 2b. Offline 24h cap: `--update --quiet-auto` MUST update `autoupdate.stamp` even when offline!
    let _ = fs::remove_file(cache_dir.join("autoupdate.stamp"));
    let dead_url =
        format!("file://{}", scratch.path().join("offline-unreachable-mirror").display());
    let out = run_zpeek(&["--update", "--quiet-auto"], &[("ZPEEK_UPDATE_BASE_URL", &dead_url)]);
    assert!(out.status.success());
    assert!(
        cache_dir.join("autoupdate.stamp").is_file(),
        "offline quiet auto-update must still touch autoupdate.stamp for 24h backoff"
    );

    // 3. Available `--update --check`
    let out = run_zpeek(&["--update", "--check"], &[]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("update available:"));

    // 4. Tampered SHA256SUMS must be rejected without touching installed binary
    fs::write(rel_dir.join("SHA256SUMS"), format!("{}  {archive_name}\n", "0".repeat(64))).unwrap();
    let before_bytes = fs::read(&installed_bin).unwrap();
    let out = run_zpeek(&["--update"], &[]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("SHA-256 mismatch"));
    assert_eq!(fs::read(&installed_bin).unwrap(), before_bytes);

    // 5. Path-traversal tar archive must be rejected even when its SHA256 matches
    let evil_tar = rel_dir.join(&archive_name);
    let py = find_companion_bin("python3");
    if let Some(py_bin) = py {
        let mk_evil = r#"
import io, sys, tarfile
with tarfile.open(sys.argv[1], "w:gz") as tf:
    ti = tarfile.TarInfo("../evil")
    data = b"pwn"
    ti.size = len(data)
    tf.addfile(ti, io.BytesIO(data))
"#;
        let st = Command::new(py_bin).args(["-c", mk_evil]).arg(&evil_tar).status().unwrap();
        assert!(st.success());
        let evil_sha = sha256(File::open(&evil_tar).unwrap()).unwrap();
        fs::write(rel_dir.join("SHA256SUMS"), format!("{evil_sha}  {archive_name}\n")).unwrap();
        let out = run_zpeek(&["--update"], &[]);
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("unsafe traversal"));
        assert!(!scratch.path().join("evil").exists());

        // Restore valid archive for step 6.
        let st = Command::new("tar")
            .args(["-czf"])
            .arg(&archive_path)
            .arg("-C")
            .arg(&build_stage)
            .arg(&stem)
            .status()
            .unwrap();
        assert!(st.success());
    }
    let valid_sha = sha256(File::open(&archive_path).unwrap()).unwrap();
    let _ = real_sha;
    fs::write(rel_dir.join("SHA256SUMS"), format!("{valid_sha}  {archive_name}\n")).unwrap();

    // 6. Valid upgrade swaps binary atomically and verifies `--version`
    let out = run_zpeek(&["--update"], &[]);
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stdout).contains("updated zpeek"));

    let ver_out = Command::new(&installed_bin).arg("--version").output().unwrap();
    assert!(ver_out.status.success());
    assert_eq!(String::from_utf8_lossy(&ver_out.stdout).trim(), "zpeek 99.0.0");
    assert!(cache_dir.join("autoupdate.stamp").is_file());

    // 7. Symlinked `~/.config` and symlinked ancestor dir (macOS `/var/folders/...` style) work cleanly
    //    without `chmod 0700`ing pre-existing ancestor directories, and future stamps expire (> 60s).
    let fake_home = scratch.path().join("dotfile-home");
    let real_cfg_parent = scratch.path().join("dotfiles-config");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&real_cfg_parent).unwrap();
    fs::set_permissions(&real_cfg_parent, fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink(&real_cfg_parent, fake_home.join(".config")).unwrap();

    let out = Command::new(zpeek_exe)
        .args(["--auto-update", "off"])
        .env("HOME", &fake_home)
        .env_remove("ZPEEK_CONFIG_DIR")
        .env_remove("XDG_CONFIG_HOME")
        .env("ZPEEK_CACHE_DIR", &cache_dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(real_cfg_parent.join("zpeek/config").is_file());
    assert_eq!(fs::metadata(&real_cfg_parent).unwrap().permissions().mode() & 0o777, 0o755);
    assert_eq!(
        fs::metadata(real_cfg_parent.join("zpeek")).unwrap().permissions().mode() & 0o777,
        0o700
    );

    // 8. Symlinked `~/.config/zpeek` itself AND symlinked `~/.claude` work cleanly,
    //    unrecognized or symlinked config fails closed, and `<symlink>/..` cannot bypass umbrella guard!
    let fake_home2 = scratch.path().join("dotfile-home2");
    let dot_zpeek = scratch.path().join("dotfiles-zpeek-dir");
    let dot_claude = scratch.path().join("dotfiles-claude-dir");
    fs::create_dir_all(fake_home2.join(".config")).unwrap();
    fs::create_dir_all(&dot_zpeek).unwrap();
    fs::create_dir_all(&dot_claude).unwrap();
    std::os::unix::fs::symlink(&dot_zpeek, fake_home2.join(".config/zpeek")).unwrap();
    std::os::unix::fs::symlink(&dot_claude, fake_home2.join(".claude")).unwrap();

    let out = Command::new(zpeek_exe)
        .args(["--auto-update", "off"])
        .env("HOME", &fake_home2)
        .env_remove("ZPEEK_CONFIG_DIR")
        .env_remove("XDG_CONFIG_HOME")
        .env("ZPEEK_CACHE_DIR", &cache_dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(dot_zpeek.join("config").is_file());

    // Quoted value in config is recognized; unrecognized value or symlinked config file fails closed!
    let bin2_dir = scratch.path().join("bin2");
    fs::create_dir_all(&bin2_dir).unwrap();
    let real_installed_bin = bin2_dir.join("zpeek");
    fs::copy(zpeek_exe, &real_installed_bin).unwrap();

    fs::write(dot_zpeek.join("config"), "auto_update = \"on\"\n").unwrap();
    let out = Command::new(&real_installed_bin)
        .args(["--auto-update", "status"])
        .env("HOME", &fake_home2)
        .env_remove("ZPEEK_CONFIG_DIR")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("ZPEEK_OFFLINE")
        .env_remove("ZPEEK_NO_AUTO_UPDATE")
        .env_remove("ZPEEK_AUTO_UPDATE")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("enabled in config"));

    fs::write(dot_zpeek.join("config"), "auto_update = maybe\n").unwrap();
    let out = Command::new(&real_installed_bin)
        .args(["--auto-update", "status"])
        .env("HOME", &fake_home2)
        .env_remove("ZPEEK_CONFIG_DIR")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("ZPEEK_OFFLINE")
        .env_remove("ZPEEK_NO_AUTO_UPDATE")
        .env_remove("ZPEEK_AUTO_UPDATE")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("unreadable or unrecognized config"));

    fs::remove_file(dot_zpeek.join("config")).unwrap();
    let dotfile_cfg = scratch.path().join("dotfile-cfg");
    fs::write(&dotfile_cfg, "auto_update = on\n").unwrap();
    std::os::unix::fs::symlink(&dotfile_cfg, dot_zpeek.join("config")).unwrap();
    let out = Command::new(&real_installed_bin)
        .args(["--auto-update", "status"])
        .env("HOME", &fake_home2)
        .env_remove("ZPEEK_CONFIG_DIR")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("ZPEEK_OFFLINE")
        .env_remove("ZPEEK_NO_AUTO_UPDATE")
        .env_remove("ZPEEK_AUTO_UPDATE")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("enabled in config"));

    // World-writable symlinked config file fails closed!
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dotfile_cfg, fs::Permissions::from_mode(0o666)).unwrap();
    }
    let out = Command::new(&real_installed_bin)
        .args(["--auto-update", "status"])
        .env("HOME", &fake_home2)
        .env_remove("ZPEEK_CONFIG_DIR")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("ZPEEK_OFFLINE")
        .env_remove("ZPEEK_NO_AUTO_UPDATE")
        .env_remove("ZPEEK_AUTO_UPDATE")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("unreadable or unrecognized config"));

    let out = Command::new(zpeek_exe)
        .args(["--audit-agents", "--fix"])
        .env("ZPEEK_AGENT_HOME", &fake_home2)
        .env("ZPEEK_NO_AUTO_UPDATE", "1")
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert!(dot_claude.join("skills/zenpeek/SKILL.md").is_file());

    let sym_usr = scratch.path().join("sym-to-usr");
    std::os::unix::fs::symlink("/usr", &sym_usr).unwrap();
    assert!(check_umbrella_dir(&sym_usr.join(".."), None).is_err());
    assert!(check_umbrella_dir(&sym_usr.join("nonexistent/../.."), None).is_err());

    let future_f = scratch.path().join("future.stamp");
    fs::write(&future_f, b"future\n").unwrap();
    let far_future = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
    File::options()
        .write(true)
        .open(&future_f)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(far_future))
        .unwrap();
    assert_eq!(
        zenpeek::sys::modified_within(&future_f, std::time::Duration::from_secs(86400)),
        Some(false)
    );

    // 9. Lossless non-UTF-8 OsString path, telemetry `.1` rotation + percentiles, missing `--table`, & pure ASCII `--llm`
    use std::os::unix::ffi::OsStrExt;
    let non_utf8_name = std::ffi::OsStr::from_bytes(b"dataset_\xff_raw.csv");
    let non_utf8_path = scratch.path().join(non_utf8_name);
    let parsed_os = zenpeek::cli::parse_args_os([
        std::ffi::OsString::from("--llm"),
        non_utf8_path.as_os_str().to_os_string(),
    ])
    .unwrap();
    assert!(
        matches!(parsed_os.cmd, CommandKind::Xray { ref targets } if targets[0] == non_utf8_path)
    );
    let csv_target = match fs::write(&non_utf8_path, b"id,note\n1,caf\xc3\xa9\n2,ok\n") {
        Ok(()) => non_utf8_path,
        Err(_) if cfg!(target_os = "macos") => {
            let p = scratch.path().join("dataset_utf8_raw.csv");
            fs::write(&p, b"id,note\n1,caf\xc3\xa9\n2,ok\n").unwrap();
            p
        }
        Err(e) => panic!("unexpected write error: {e}"),
    };

    let tcache = scratch.path().join("telem-rot-cache");
    fs::create_dir_all(&tcache).unwrap();
    fs::write(
        tcache.join("telemetry.jsonl.1"),
        b"{\"ts\":1,\"format\":\"parquet\",\"bytes\":1024,\"cols\":4,\"hazards\":1,\"us\":400,\"cache\":\"hit\"}\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        fs::set_permissions(&tcache, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(tcache.join("telemetry.jsonl.1"), fs::Permissions::from_mode(0o600))
            .unwrap();
    }

    let llm_out = Command::new(zpeek_exe)
        .arg("--llm")
        .arg(&csv_target)
        .env("ZPEEK_CACHE_DIR", &tcache)
        .env("ZPEEK_TELEMETRY", "1")
        .env("ZPEEK_NO_AUTO_UPDATE", "1")
        .output()
        .unwrap();
    assert!(llm_out.status.success());
    assert!(
        llm_out.stdout.iter().all(u8::is_ascii),
        "--llm output must be pure 7-bit ASCII: {}",
        String::from_utf8_lossy(&llm_out.stdout)
    );

    let miss_tbl = Command::new(zpeek_exe)
        .args(["--table", "no_such_table"])
        .arg(&csv_target)
        .env("ZPEEK_CACHE_DIR", &tcache)
        .env("ZPEEK_NO_AUTO_UPDATE", "1")
        .output()
        .unwrap();
    assert_eq!(miss_tbl.status.code(), Some(1));

    let stats_out = Command::new(zpeek_exe)
        .args(["--stats", "--json"])
        .env("ZPEEK_CACHE_DIR", &tcache)
        .env("ZPEEK_TELEMETRY", "1")
        .env("ZPEEK_NO_AUTO_UPDATE", "1")
        .output()
        .unwrap();
    assert!(stats_out.status.success());
    let sj = String::from_utf8_lossy(&stats_out.stdout);
    assert!(sj.contains("\"runs\":2"), "expected rotated .1 + active runs=2, got: {sj}");
    assert!(sj.contains("\"p50_ms\":"), "expected latency percentiles in stats JSON: {sj}");

    // Relative/volatile ZPEEK_AGENT_HOME must fail closed (never fall back to HOME),
    // and empty HOME must fall back to USERPROFILE.
    let fake_home = scratch.path().join("fake_home");
    fs::create_dir_all(fake_home.join(".claude")).unwrap();
    let fail_closed = Command::new(zpeek_exe)
        .args(["--audit-agents", "--fix", "--json"])
        .env("HOME", &fake_home)
        .env("ZPEEK_AGENT_HOME", "./relative_agent_home")
        .env("ZPEEK_NO_AUTO_UPDATE", "1")
        .output()
        .unwrap();
    assert!(fail_closed.status.success());
    assert!(
        !fake_home.join(".claude/skills/zenpeek/SKILL.md").exists(),
        "invalid ZPEEK_AGENT_HOME must fail closed instead of mutating HOME"
    );

    let up_fallback = Command::new(zpeek_exe)
        .args(["--audit-agents", "--json"])
        .env("HOME", "")
        .env("USERPROFILE", &fake_home)
        .env_remove("ZPEEK_AGENT_HOME")
        .env("ZPEEK_NO_AUTO_UPDATE", "1")
        .output()
        .unwrap();
    assert!(up_fallback.status.success());
    let up_json = String::from_utf8_lossy(&up_fallback.stdout);
    assert!(
        up_json.contains("Claude Code"),
        "empty HOME should fall back to USERPROFILE: {up_json}"
    );
}
