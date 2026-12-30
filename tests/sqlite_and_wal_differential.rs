use std::process::Command;

use zenpeek::{inspect_target, sys::TestScratchDir};

fn has_ref_tool(bin: &str, args: &[&str]) -> bool {
    let ok = Command::new(bin).args(args).output().is_ok_and(|o| o.status.success());
    if !ok && std::env::var_os("ZPEEK_REQUIRE_REF_TOOLS").is_some_and(|v| v == "1") {
        panic!("{bin} is required when ZPEEK_REQUIRE_REF_TOOLS=1");
    }
    ok
}

#[test]
fn sqlite_and_live_wal_match_sqlite3_with_zero_lock_or_shm_side_effects() {
    if !has_ref_tool("sqlite3", &["--version"]) {
        return;
    }
    let scratch = TestScratchDir::new("sqlite-wal");
    let db_path = scratch.path().join("prod.sqlite");

    // 1. Create multi-table DB with PK, FK, WITHOUT ROWID, view, index, and overflow text
    let init_sql = "
        PRAGMA page_size = 4096;
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            email TEXT NOT NULL,
            bio TEXT
        );
        CREATE TABLE orders (
            order_id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id),
            total_cents INTEGER NOT NULL
        );
        CREATE TABLE kv_meta (
            k TEXT PRIMARY KEY,
            v TEXT NOT NULL
        ) WITHOUT ROWID;
        CREATE INDEX idx_orders_user ON orders(user_id);
        CREATE VIEW active_orders AS SELECT order_id, total_cents FROM orders WHERE total_cents > 0;
        INSERT INTO users VALUES (1, 'alice@example.com', replace(hex(zeroblob(5000)), '00', 'A'));
        INSERT INTO users VALUES (2, 'bob@example.com', 'short bio');
        INSERT INTO orders VALUES (101, 1, 4900), (102, 2, 1299), (103, 1, 8500);
        INSERT INTO kv_meta VALUES ('schema_ver', 'v4');
    ";
    let st =
        Command::new("sqlite3").arg(&db_path).arg(init_sql).status().expect("sqlite3 installed");
    assert!(st.success());

    let xr = inspect_target(&db_path, false, false).unwrap();
    assert_eq!(xr.format, "sqlite");
    let users = xr.tables.iter().find(|t| t.name == "users").expect("users table");
    assert_eq!(users.row_count, Some(2));
    assert!(users.columns.iter().any(|c| c.name == "id" && c.is_primary_key));
    assert!(
        xr.hazards.iter().any(|h| h.code == "WIDE_CELL_TRAP"),
        "6,000-byte bio column must trigger WIDE_CELL_TRAP"
    );

    let orders = xr.tables.iter().find(|t| t.name == "orders").expect("orders table");
    assert_eq!(orders.row_count, Some(3));
    assert!(orders.indexes_or_fks.iter().any(|fk| fk.contains("users")));
    assert!(orders.indexes_or_fks.iter().any(|ix| ix.contains("idx_orders_user")));
    assert!(xr.tables.iter().any(|t| t.name == "active_orders" && t.kind == "view"));

    // 2. Enable WAL mode and leave uncheckpointed committed frames in `.sqlite-wal`!
    if !has_ref_tool("python3", &["-c", "import sqlite3"]) {
        return;
    }
    let wal_db = scratch.path().join("live_wal.sqlite");
    let py_wal = format!(
        r#"
import sqlite3
con = sqlite3.connect({:?}, isolation_level=None)
con.execute("PRAGMA journal_mode=WAL;")
con.execute("PRAGMA wal_autocheckpoint=0;")
con.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, kind TEXT);")
con.execute("BEGIN;")
for i in range(1, 16):
    con.execute("INSERT INTO events VALUES (?, ?);", (i, f"evt_{{i}}"))
con.execute("COMMIT;")
# Intentionally hold connection open briefly? No, close without checkpointing via sqlite3 internals:
# Wait: closing last connection in Python sqlite3 checkpoints WAL unless another fd holds it or we copy raw DB+WAL!
import shutil
shutil.copyfile({:?}, {:?})
shutil.copyfile({:?} + "-wal", {:?} + "-wal")
con.close()
"#,
        wal_db.display().to_string() + ".src",
        wal_db.display().to_string() + ".src",
        wal_db.display().to_string(),
        wal_db.display().to_string() + ".src",
        wal_db.display().to_string(),
    );
    let pst = Command::new("python3").args(["-c", &py_wal]).status().unwrap();
    assert!(pst.success());
    assert!(scratch.path().join("live_wal.sqlite-wal").is_file());
    assert!(!scratch.path().join("live_wal.sqlite-shm").exists());

    let wal_xr = inspect_target(&wal_db, false, false).unwrap();
    assert!(
        wal_xr.created_by.as_deref().unwrap_or("").contains("wal_pages="),
        "must detect active -wal overlay: {:?}",
        wal_xr.created_by
    );
    let ev = wal_xr.tables.iter().find(|t| t.name == "events").expect("events from WAL");
    assert_eq!(ev.row_count, Some(15), "all 15 WAL-committed rows must be visible");
    assert!(
        !scratch.path().join("live_wal.sqlite-shm").exists(),
        "zpeek must NEVER create a .sqlite-shm file"
    );
}
