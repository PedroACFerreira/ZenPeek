use std::{fs, io::Write};

use zenpeek::{InspectError, inspect_target, sys::TestScratchDir};

#[test]
fn enforces_strict_no_pdf_no_office_no_zip_boundary_and_log_handoff() {
    let scratch = TestScratchDir::new("boundary");

    // 1. PDF must be refused
    let pdf = scratch.path().join("paper.pdf");
    fs::write(&pdf, b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\n").unwrap();
    assert!(matches!(
        inspect_target(&pdf, false, false),
        Err(InspectError::RefuseUnsupported { kind: "pdf", .. })
    ));

    // 2. XLSX / DOCX (ZIP magic PK\x03\x04) must be refused
    let xlsx = scratch.path().join("sheet.xlsx");
    fs::write(&xlsx, b"PK\x03\x04\x14\x00\x06\x00[Content_Types].xml").unwrap();
    assert!(matches!(
        inspect_target(&xlsx, false, false),
        Err(InspectError::RefuseUnsupported { kind: "office_document", .. })
    ));

    // 3. PNG & ELF binaries must be refused
    let png = scratch.path().join("chart.png");
    fs::write(&png, b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR").unwrap();
    assert!(matches!(
        inspect_target(&png, false, false),
        Err(InspectError::RefuseUnsupported { kind: "media_binary", .. })
    ));

    // 4. Unstructured `.log` must hand off to `zlog`
    let log = scratch.path().join("server.log");
    fs::write(&log, b"2026-12-29T10:00:00Z INFO starting worker\n").unwrap();
    assert!(matches!(inspect_target(&log, false, false), Err(InspectError::HandoffZlog { .. })));
}

#[test]
fn zpeekidx1_cache_hit_invalidation_and_hmac_tamper() {
    let scratch = TestScratchDir::new("zp-cache");
    let cache_dir = scratch.path().join("cache");
    unsafe {
        std::env::set_var("ZPEEK_CACHE_DIR", &cache_dir);
    }

    let csv_p = scratch.path().join("items.csv");
    fs::write(&csv_p, b"id,name\n1,alpha\n2,beta\n").unwrap();

    let cold = inspect_target(&csv_p, false, true).unwrap();
    assert_eq!(cold.cache_status, "cold_saved");

    let hit = inspect_target(&csv_p, false, true).unwrap();
    assert_eq!(hit.cache_status, "hit");
    assert_eq!(hit.tables[0].columns.len(), 2);

    // Tamper with `.zpidx` MAC -> falls back cleanly to `cold_saved`
    for ent in fs::read_dir(&cache_dir).unwrap().flatten() {
        if ent.path().extension().and_then(|s| s.to_str()) == Some("zpidx") {
            let mut raw = fs::read(ent.path()).unwrap();
            let last = raw.len() - 1;
            raw[last] ^= 0x55;
            fs::write(ent.path(), &raw).unwrap();
        }
    }
    let after_tamper = inspect_target(&csv_p, false, true).unwrap();
    assert_eq!(after_tamper.cache_status, "cold_saved");

    // Append row -> invalidates stamp & rescans
    {
        let mut f = fs::OpenOptions::new().append(true).open(&csv_p).unwrap();
        writeln!(f, "3,gamma").unwrap();
    }
    let after_mod = inspect_target(&csv_p, false, true).unwrap();
    assert_eq!(after_mod.cache_status, "cold_saved");
    assert_eq!(after_mod.tables[0].row_count, Some(3));
}
