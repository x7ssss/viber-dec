use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OpenFlags};
use sha2::{Digest, Sha256};
use viber_dec_core::{
    AccountInfo, ExportFormat, ExportOptions, SeeCipher, default_viber_dir, derive_v3_key,
    export_viber_db, read_account_from_config, viber_fingerprint,
};

const BIN: &str = env!("CARGO_BIN_EXE_viber-dec");

fn unique_tmp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "viber_dec_export_test_{}_{}_{}",
        std::process::id(),
        nanos,
        name
    ));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn sha256_file(path: &Path) -> String {
    let data = fs::read(path).expect("read file for sha256");
    let digest = Sha256::digest(&data);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn mtime_file(path: &Path) -> SystemTime {
    fs::metadata(path)
        .expect("metadata")
        .modified()
        .expect("mtime")
}

fn count_leftover_temp_dirs() -> Vec<PathBuf> {
    let prefix = format!("viber-dec-{}-", std::process::id());
    fs::read_dir(std::env::temp_dir())
        .expect("read temp dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(&prefix))
        })
        .collect()
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).expect("valid utf8 decoded href")
}

/// Query exact per-chat (count, min_ts, max_ts) directly from SQLite.
fn query_sqlite_chat_bounds(db: &Path) -> (u64, HashMap<i64, (u64, i64, i64)>) {
    let conn = Connection::open_with_flags(
        db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .expect("open db");
    let total: i64 = conn
        .query_row("SELECT COUNT(*) FROM Events", [], |r| r.get(0))
        .expect("count events");

    let mut stmt = conn
        .prepare(
            "SELECT ChatID, COUNT(*), MIN(TimeStamp), MAX(TimeStamp)
             FROM Events
             WHERE ChatID IS NOT NULL
             GROUP BY ChatID",
        )
        .expect("prepare");
    let mut map = HashMap::new();
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)? as u64,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })
        .expect("query");
    for row in rows {
        let (cid, cnt, min_ts, max_ts) = row.unwrap();
        map.insert(cid, (cnt, min_ts, max_ts));
    }
    (total as u64, map)
}

/// Create a realistic synthetic plaintext DB plus a SEE-encrypted copy with matching config.db & machine-id.
fn create_synthetic_export_fixture(root: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let hw = "abcdef0123456789abcdef0123456789";
    let acct_id = "15550004444";
    let ts: i64 = 1700004444;
    let acct = AccountInfo {
        id: acct_id.to_string(),
        timestamp: ts,
        activation_version: 2,
        origin_number: None,
        expected_key_fingerprint: None,
        expected_hw_fingerprint: None,
        fingerprint_version: Some("v3".to_string()),
    };
    let derived = derive_v3_key(hw, &acct).unwrap();

    let machine_id_path = root.join("machine-id");
    fs::write(&machine_id_path, format!("{hw}\n")).unwrap();

    let config_db = root.join("config.db");
    {
        let conn = Connection::open(&config_db).unwrap();
        let fp_json = format!(
            r#"{{"account":"{}","hw":"{}","key":"{}","version":"v3"}}"#,
            viber_fingerprint(acct_id),
            viber_fingerprint(hw),
            derived.fingerprint
        );
        conn.execute_batch(
            "CREATE TABLE Accounts (ID TEXT, TimeStamp INTEGER, ActivationVersion INTEGER, IsDefault INTEGER, IsValid INTEGER);
             CREATE TABLE CommonSettings (Title TEXT PRIMARY KEY, Value TEXT);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO Accounts VALUES (?1, ?2, 2, 1, 1)",
            rusqlite::params![acct_id, ts],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO CommonSettings VALUES (?1, ?2)",
            rusqlite::params![format!("DbKeyFingerprints_{acct_id}_viber.db"), fp_json],
        )
        .unwrap();
    }

    let acct_dir = root.join(acct_id);
    fs::create_dir_all(&acct_dir).unwrap();
    let plain_db = root.join("viber_decrypted_synth.db");
    {
        let conn = Connection::open(&plain_db).unwrap();
        conn.execute_batch(
            "PRAGMA page_size = 4096;
             PRAGMA journal_mode = DELETE;
             CREATE TABLE _seed(x INT);
             DROP TABLE _seed;
             VACUUM;",
        )
        .unwrap();
    }
    let mut init_bytes = fs::read(&plain_db).unwrap();
    assert_eq!(init_bytes.len(), 4096);
    init_bytes[20] = 0x0c;
    init_bytes[105..107].copy_from_slice(&(4096u16 - 12).to_be_bytes());
    fs::write(&plain_db, &init_bytes).unwrap();

    {
        let conn = Connection::open(&plain_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE Contact (ContactID INTEGER PRIMARY KEY, Name TEXT, ClientName TEXT, Number TEXT);
             CREATE TABLE ChatInfo (ChatID INTEGER PRIMARY KEY, Name TEXT, Flags INTEGER DEFAULT 0, TimeStamp INTEGER DEFAULT 0);
             CREATE TABLE ChatRelation (ChatID INTEGER NOT NULL, ContactID INTEGER NOT NULL);
             CREATE TABLE Events (
                EventID INTEGER PRIMARY KEY,
                TimeStamp INTEGER NOT NULL,
                Direction INTEGER NOT NULL,
                ChatID INTEGER,
                ContactID INTEGER,
                Flags INTEGER DEFAULT 0,
                Token INTEGER NOT NULL DEFAULT 0,
                MessageType INTEGER,
                MessageStatus INTEGER,
                Body TEXT,
                PayloadPath TEXT,
                ThumbnailPath TEXT,
                Duration INTEGER DEFAULT 0,
                Info TEXT
             );
             CREATE TABLE Reactions (
                ReactionID INTEGER PRIMARY KEY,
                ChatID INTEGER NOT NULL,
                MessageToken INTEGER NOT NULL,
                ContactID INTEGER NOT NULL,
                ReactionType TEXT NOT NULL,
                TimeStamp INTEGER NOT NULL
             );
             INSERT INTO Contact VALUES (1, NULL, '\u{2068}Me\u{2069}', '+15550000001');
             INSERT INTO Contact VALUES (2, '\u{2068}Alice\u{2069}', NULL, '+15550000002');
             INSERT INTO Contact VALUES (3, 'Bob', NULL, '+15550000003');
             INSERT INTO ChatInfo VALUES (2, NULL, 524292, 1700000050);
             INSERT INTO ChatInfo VALUES (10, NULL, 0, 1700000100);
             INSERT INTO ChatInfo VALUES (20, 'Engineering', 4, 1700000200);
             INSERT INTO ChatRelation VALUES (2, 1), (10, 1), (10, 2), (20, 1), (20, 2), (20, 3);
             INSERT INTO Events VALUES (1, 1700000001000, 1, 2, 1, 0, 1001, 1, 0, 'Saved note item', NULL, NULL, 0, NULL);
             INSERT INTO Events VALUES (2, 1700000002000, 0, 10, 2, 0, 1002, 1, 0, 'Hi from Alice', NULL, NULL, 0, NULL);
             INSERT INTO Events VALUES (3, 1700000003000, 1, 10, 1, 0, 1003, 9, 0, 'https://example.org/docs', NULL, NULL, 0, NULL);
             INSERT INTO Events VALUES (4, 1700000004000, 0, 20, 3, 0, 1004, 2, 0, 'Diagram caption', '/tmp/img.png', NULL, 0, NULL);
             INSERT INTO Events VALUES (5, 1700000005000, 0, 20, 2, 0, 1005, 11, 0, NULL, '/tmp/report.pdf', NULL, 0, '{\"fileInfo\":{\"FileName\":\"report.pdf\",\"FileSize\":4096}}');
             INSERT INTO Events VALUES (6, 1700000006000, 1, 20, 1, 0, 1006, 80, 0, NULL, NULL, NULL, 12000, '{\"desktop_info\":{\"call_status\":1,\"call_type\":1}}');
             INSERT INTO Reactions VALUES (1, 10, 1002, 1, '1', 1700000002500);",
        )
        .unwrap();
    }

    let mut enc_bytes = fs::read(&plain_db).unwrap();
    let cipher = SeeCipher::from_hexkey(&derived.hexkey).unwrap();
    for (idx, page) in enc_bytes.chunks_exact_mut(4096).enumerate() {
        let pgno = (idx + 1) as u32;
        let nonce = [0x21, 0x22, 0x23, 0x24, pgno as u8, 0, 0, 0, 0xaa, 0xbb, 0xcc, 0xdd];
        cipher.encrypt_page_in_place(page, pgno, 12, &nonce);
    }
    let enc_db = acct_dir.join("viber.db");
    fs::write(&enc_db, &enc_bytes).unwrap();

    (plain_db, enc_db, config_db, machine_id_path)
}

#[test]
fn e2e_export_all_formats_completeness_and_validity() {
    let root = unique_tmp_dir("all_split");
    let (db, _enc_db, _cfg, _mid) = create_synthetic_export_fixture(&root);

    let (expected_total, sqlite_bounds) = query_sqlite_chat_bounds(&db);
    assert_eq!(expected_total, 6);

    let out_dir = root.join("export_out");
    let res = Command::new(BIN)
        .args([
            "export",
            "-i",
            db.to_str().unwrap(),
            "--format",
            "all",
            "--split",
            "--out-dir",
            out_dir.to_str().unwrap(),
        ])
        .output()
        .expect("spawn viber-dec export");

    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(
        res.status.success(),
        "export failed: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("6 / 6 exported (0 skipped, 0 orphan)"),
        "stdout: {stdout}"
    );

    // 1. JSON verification
    let json_dir = out_dir.join("json");
    let json_index: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(json_dir.join("chats_index.json")).expect("read chats_index.json"),
    )
    .expect("parse chats_index.json");
    assert_eq!(json_index["totalDbEvents"].as_u64(), Some(expected_total));
    assert_eq!(json_index["exportedEvents"].as_u64(), Some(expected_total));

    let index_chats = json_index["chats"].as_array().expect("chats array");
    assert_eq!(index_chats.len(), sqlite_bounds.len());

    let mut json_total_events = 0u64;
    for entry in index_chats {
        let filename = entry["file"].as_str().expect("file field");
        let chat_json: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(json_dir.join(filename)).expect("read chat json"),
        )
        .expect("parse chat json");
        let cid = chat_json["chatId"].as_i64().expect("chatId");
        let events = chat_json["events"].as_array().expect("events array");
        let (exp_cnt, exp_min, exp_max) = sqlite_bounds[&cid];
        assert_eq!(events.len() as u64, exp_cnt);

        let actual_min = events
            .iter()
            .map(|e| e["timestampMs"].as_i64().unwrap())
            .min()
            .unwrap();
        let actual_max = events
            .iter()
            .map(|e| e["timestampMs"].as_i64().unwrap())
            .max()
            .unwrap();
        assert_eq!(actual_min, exp_min);
        assert_eq!(actual_max, exp_max);
        json_total_events += events.len() as u64;
    }
    assert_eq!(json_total_events, expected_total);

    // 2. CSV verification
    let csv_dir = out_dir.join("csv");
    let mut idx_rdr =
        csv::Reader::from_path(csv_dir.join("chats_index.csv")).expect("open chats_index.csv");
    let mut csv_total_events = 0u64;
    let mut csv_chat_count = 0usize;

    for rec in idx_rdr.records() {
        let rec = rec.expect("valid index csv record");
        assert_eq!(rec.len(), 10);
        let cid: i64 = rec[0].parse().expect("numeric chat_id");
        let filename = &rec[2];
        let (exp_cnt, exp_min, exp_max) = sqlite_bounds[&cid];

        let mut chat_rdr =
            csv::Reader::from_path(csv_dir.join(filename)).expect("open per-chat csv");
        let mut row_cnt = 0u64;
        let mut min_ts = i64::MAX;
        let mut max_ts = i64::MIN;
        for row in chat_rdr.records() {
            let row = row.expect("valid chat csv record");
            assert_eq!(row.len(), 20);
            let ts: i64 = row[2].parse().expect("numeric timestamp_ms");
            min_ts = min_ts.min(ts);
            max_ts = max_ts.max(ts);
            row_cnt += 1;
        }
        assert_eq!(row_cnt, exp_cnt);
        assert_eq!(min_ts, exp_min);
        assert_eq!(max_ts, exp_max);
        csv_total_events += row_cnt;
        csv_chat_count += 1;
    }
    assert_eq!(csv_chat_count, sqlite_bounds.len());
    assert_eq!(csv_total_events, expected_total);

    // 3. HTML verification
    let html_dir = out_dir.join("html");
    let index_html =
        fs::read_to_string(html_dir.join("index.html")).expect("read html/index.html");
    assert!(!index_html.is_empty());
    assert!(!index_html.contains("<script"));

    let mut linked_files = 0usize;
    let mut rest = index_html.as_str();
    while let Some(pos) = rest.find("href=\"") {
        rest = &rest[pos + 6..];
        let end = rest.find('"').expect("closing quote on href");
        let href = &rest[..end];
        rest = &rest[end + 1..];
        if href.ends_with(".html") {
            let decoded = percent_decode(href);
            let target = html_dir.join(&decoded);
            assert!(target.is_file(), "missing linked html {}", target.display());
            let body = fs::read_to_string(&target).expect("read chat html");
            assert!(!body.is_empty());
            assert!(!body.contains("<script"));
            linked_files += 1;
        }
    }
    assert_eq!(linked_files, sqlite_bounds.len());

    // 4. XLSX verification
    let xlsx_path = out_dir.join("viber_archive.xlsx");
    let xlsx_file = File::open(&xlsx_path).expect("open viber_archive.xlsx");
    let mut zip = zip::ZipArchive::new(xlsx_file).expect("valid ZIP/OpenXML archive");

    let mut workbook_xml = String::new();
    zip.by_name("xl/workbook.xml")
        .expect("xl/workbook.xml must exist")
        .read_to_string(&mut workbook_xml)
        .expect("read xl/workbook.xml");
    assert!(workbook_xml.contains("name=\"Summary\""));

    let expected_sheets = sqlite_bounds.len() + 1;
    for i in 1..=expected_sheets {
        let sheet_path = format!("xl/worksheets/sheet{i}.xml");
        let mut sheet_xml = String::new();
        zip.by_name(&sheet_path)
            .unwrap_or_else(|_| panic!("{sheet_path} missing from xlsx"))
            .read_to_string(&mut sheet_xml)
            .expect("read sheet xml");
        assert!(!sheet_xml.is_empty());
    }

    let _ = fs::remove_dir_all(&root);
    assert!(count_leftover_temp_dirs().is_empty());
}

#[test]
fn e2e_export_combined_json_and_encrypted_oneshot() {
    let root = unique_tmp_dir("combined_oneshot");
    let (plain_db, enc_db, config_db, machine_id) = create_synthetic_export_fixture(&root);

    // A. Combined (non-split) JSON from plaintext DB
    let out_json = root.join("combined_json");
    let res = Command::new(BIN)
        .args([
            "export",
            "-i",
            plain_db.to_str().unwrap(),
            "--format",
            "json",
            "--out-dir",
            out_json.to_str().unwrap(),
        ])
        .output()
        .expect("spawn viber-dec export json");
    assert!(res.status.success());

    let combined: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(out_json.join("viber_archive.json")).expect("read viber_archive.json"),
    )
    .expect("parse viber_archive.json");
    assert_eq!(combined["totalDbEvents"].as_u64(), Some(6));
    assert_eq!(combined["exportedEvents"].as_u64(), Some(6));

    // B. One-shot decrypt + export from encrypted DB
    let enc_hash = sha256_file(&enc_db);
    let enc_mtime = mtime_file(&enc_db);

    let out_oneshot = root.join("oneshot");
    let res = Command::new(BIN)
        .args([
            "export",
            "-c",
            config_db.to_str().unwrap(),
            "-m",
            machine_id.to_str().unwrap(),
            "--format",
            "json",
            "--out-dir",
            out_oneshot.to_str().unwrap(),
        ])
        .output()
        .expect("spawn one-shot export");
    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(
        res.status.success(),
        "one-shot export failed: stdout={stdout} stderr={stderr}"
    );
    assert!(stdout.contains("decrypt:"), "expected decrypt line: {stdout}");

    let archive: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(out_oneshot.join("viber_archive.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(archive["totalDbEvents"].as_u64(), Some(6));
    assert_eq!(archive["exportedEvents"].as_u64(), Some(6));

    assert_eq!(sha256_file(&enc_db), enc_hash);
    assert_eq!(mtime_file(&enc_db), enc_mtime);

    let _ = fs::remove_dir_all(&root);
    assert!(count_leftover_temp_dirs().is_empty());
}

#[test]
fn e2e_export_orphans_xss_escaping_and_excel_sheet_collisions() {
    let work_dir = unique_tmp_dir("edge_cases");
    let synth_db = work_dir.join("synth.db");

    {
        let conn = Connection::open(&synth_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE Contact (ContactID INTEGER PRIMARY KEY, Name TEXT, ClientName TEXT, Number TEXT);
             CREATE TABLE ChatInfo (ChatID INTEGER PRIMARY KEY, Name TEXT, Flags INTEGER DEFAULT 0);
             CREATE TABLE ChatRelation (ChatID INTEGER NOT NULL, ContactID INTEGER NOT NULL);
             CREATE TABLE Events (
                EventID INTEGER PRIMARY KEY,
                TimeStamp INTEGER NOT NULL,
                Direction INTEGER NOT NULL,
                ChatID INTEGER,
                ContactID INTEGER,
                Flags INTEGER DEFAULT 0,
                Token INTEGER NOT NULL DEFAULT 0,
                MessageType INTEGER,
                MessageStatus INTEGER,
                Body TEXT,
                PayloadPath TEXT,
                ThumbnailPath TEXT,
                Duration INTEGER DEFAULT 0,
                Info TEXT
             );
             INSERT INTO Contact VALUES (1, NULL, '\u{2068}Me\u{2069}', '+1000');
             INSERT INTO Contact VALUES (2, '\u{2068}Alice <script>\u{2069}', NULL, '+2000');
             INSERT INTO ChatInfo VALUES (10, 'Very Long Group: Name/With\\Invalid?Chars*[1] Part A', 4);
             INSERT INTO ChatInfo VALUES (11, 'Very Long Group: Name/With\\Invalid?Chars*[1] Part B', 4);
             INSERT INTO ChatRelation VALUES (10, 1), (10, 2), (11, 1), (11, 2);
             INSERT INTO Events VALUES (1, 1700000001000, 0, 10, 2, 0, 101, 1, 0, '<script>alert(\"xss\")</script> & \"quoted, text\"\nline2', NULL, NULL, 0, NULL);
             INSERT INTO Events VALUES (2, 1700000002000, 1, 11, 1, 0, 102, 1, 0, 'Hello from colliding sheet', NULL, NULL, 0, NULL);
             INSERT INTO Events VALUES (3, 1700000003000, 0, 9999, 2, 0, 103, 1, 0, 'Orphaned deleted-chat message', NULL, NULL, 0, NULL);
             INSERT INTO Events VALUES (4, 1700000004000, 0, NULL, NULL, 0, 104, 80, 0, NULL, NULL, NULL, 0, '{\"desktop_info\":{\"call_status\":2,\"call_type\":1}}');",
        )
        .unwrap();
    }

    let out_dir = work_dir.join("out");
    let opts = ExportOptions {
        out_dir: out_dir.clone(),
        formats: vec![
            ExportFormat::Json,
            ExportFormat::Csv,
            ExportFormat::Html,
            ExportFormat::Xlsx,
        ],
        split: true,
        pretty_json: true,
        include_media: false,
    };

    let report = export_viber_db(&synth_db, &opts).expect("export synthetic DB");
    assert_eq!(report.total_db_events, 4);
    assert_eq!(report.exported_events, 4);
    assert_eq!(report.skipped_events, 0);
    assert_eq!(report.orphan_event_count, 2);
    assert_eq!(report.chat_count, 3);

    let uncat = report
        .chats
        .iter()
        .find(|c| c.is_uncategorized)
        .expect("Uncategorized bucket must exist");
    assert_eq!(uncat.name, "Uncategorized");
    assert_eq!(uncat.event_count, 2);

    let html_dir = out_dir.join("html");
    let chat10_html = fs::read_to_string(html_dir.join(format!(
        "{}.html",
        report.chats.iter().find(|c| c.chat_id == Some(10)).unwrap().file_stem
    )))
    .unwrap();
    assert!(!chat10_html.contains("<script>"));
    assert!(chat10_html.contains("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"));

    let csv_dir = out_dir.join("csv");
    let chat10_csv = csv_dir.join(format!(
        "{}.csv",
        report.chats.iter().find(|c| c.chat_id == Some(10)).unwrap().file_stem
    ));
    let mut rdr = csv::Reader::from_path(&chat10_csv).unwrap();
    let recs: Vec<_> = rdr.records().map(|r| r.unwrap()).collect();
    assert_eq!(recs.len(), 1);
    assert_eq!(
        &recs[0][10],
        "<script>alert(\"xss\")</script> & \"quoted, text\"\nline2"
    );

    let xlsx_file = File::open(out_dir.join("viber_archive.xlsx")).unwrap();
    let mut zip = zip::ZipArchive::new(xlsx_file).unwrap();
    let mut wb_xml = String::new();
    zip.by_name("xl/workbook.xml")
        .unwrap()
        .read_to_string(&mut wb_xml)
        .unwrap();
    assert!(wb_xml.contains("name=\"Summary\""));
    assert!(wb_xml.contains("name=\"Uncategorized\""));
    assert!(wb_xml.contains("_2\""), "expected deduplicated _2 sheet name in {wb_xml}");

    let _ = fs::remove_dir_all(&work_dir);
}

#[test]
fn e2e_export_include_media_bundling_and_source_safety() {
    let root = unique_tmp_dir("include_media");
    let src_media_dir = root.join("src_media");
    let thumb_dir = root.join("src_thumbs");
    fs::create_dir_all(&src_media_dir).unwrap();
    fs::create_dir_all(&thumb_dir).unwrap();

    // 1. Full image payload (PNG header + bytes) + thumbnail (payload must be preferred)
    let full_png = src_media_dir.join("photo_full.png");
    let png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRfake-png-payload-bytes";
    fs::write(&full_png, png_bytes).unwrap();
    let unused_thumb = thumb_dir.join("unused_thumb.jpg");
    fs::write(&unused_thumb, b"\xFF\xD8\xFF\xE0unused-thumb").unwrap();

    // 2. Duplicate content file at a different path (verifies hash deduplication)
    let dup_png = src_media_dir.join("photo_duplicate_copy.png");
    fs::write(&dup_png, png_bytes).unwrap();

    // 3. Full video payload (.mp4)
    let full_mp4 = src_media_dir.join("clip.mp4");
    fs::write(&full_mp4, b"\x00\x00\x00\x18ftypmp42fake-video-data").unwrap();

    // 4. Full PTT voice note (.ogg)
    let full_ptt = src_media_dir.join("voice_note.ogg");
    fs::write(&full_ptt, b"OggSfake-opus-voice-note").unwrap();

    // 5. Full document payload (.pdf)
    let full_pdf = src_media_dir.join("invoice.pdf");
    fs::write(&full_pdf, b"%PDF-1.7\nfake-pdf-body").unwrap();

    // 6. Thumbnail-only fallback (extensionless file with JPEG magic bytes, PayloadPath is NULL)
    let fallback_thumb = thumb_dir.join("9f8e7d6c5b4a");
    fs::write(&fallback_thumb, b"\xFF\xD8\xFF\xE0fake-jpeg-thumb-bytes").unwrap();

    // Record hashes & mtimes of all source files BEFORE export
    let tracked_sources = vec![
        full_png.clone(),
        unused_thumb.clone(),
        dup_png.clone(),
        full_mp4.clone(),
        full_ptt.clone(),
        full_pdf.clone(),
        fallback_thumb.clone(),
    ];
    let before_hashes: Vec<String> = tracked_sources.iter().map(|p| sha256_file(p)).collect();
    let before_mtimes: Vec<SystemTime> = tracked_sources.iter().map(|p| mtime_file(p)).collect();

    let missing_payload = src_media_dir.join("does_not_exist.png");
    let missing_thumb = thumb_dir.join("does_not_exist_thumb");

    // Build synthetic DB with all media cases + malformed Info JSON
    let db_path = root.join("media_test.db");
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE Contact (ContactID INTEGER PRIMARY KEY, Name TEXT, ClientName TEXT, Number TEXT);
             CREATE TABLE ChatInfo (ChatID INTEGER PRIMARY KEY, Name TEXT, Flags INTEGER DEFAULT 0);
             CREATE TABLE ChatRelation (ChatID INTEGER NOT NULL, ContactID INTEGER NOT NULL);
             CREATE TABLE Events (
                EventID INTEGER PRIMARY KEY,
                TimeStamp INTEGER NOT NULL,
                Direction INTEGER NOT NULL,
                ChatID INTEGER,
                ContactID INTEGER,
                Flags INTEGER DEFAULT 0,
                Token INTEGER NOT NULL DEFAULT 0,
                MessageType INTEGER,
                MessageStatus INTEGER,
                Body TEXT,
                PayloadPath TEXT,
                ThumbnailPath TEXT,
                Duration INTEGER DEFAULT 0,
                Info TEXT
             );
             INSERT INTO Contact VALUES (1, NULL, 'Me', '+1000');
             INSERT INTO Contact VALUES (2, 'Alice', NULL, '+2000');
             INSERT INTO ChatInfo VALUES (10, NULL, 0);
             INSERT INTO ChatRelation VALUES (10, 1), (10, 2);",
        )
        .unwrap();

        let insert = "INSERT INTO Events VALUES (?1, ?2, ?3, 10, ?4, 0, ?5, ?6, 0, ?7, ?8, ?9, ?10, ?11)";
        // Event 1: plain text with NULL Info
        conn.execute(
            insert,
            rusqlite::params![1, 1700000001000i64, 0, 2, 201, 1, "Plain text", Option::<String>::None, Option::<String>::None, 0, Option::<String>::None],
        )
        .unwrap();
        // Event 2: full image (PayloadPath + ThumbnailPath -> prefers PayloadPath)
        conn.execute(
            insert,
            rusqlite::params![
                2,
                1700000002000i64,
                0,
                2,
                202,
                2,
                "Full photo",
                full_png.to_str().unwrap(),
                unused_thumb.to_str().unwrap(),
                0,
                r#"{"fileInfo":{"ContentType":"PIC","FileName":"vacation.png","FileExt":"png","FileSize":36}}"#
            ],
        )
        .unwrap();
        // Event 3: duplicate content image (should deduplicate in media/)
        conn.execute(
            insert,
            rusqlite::params![
                3,
                1700000003000i64,
                1,
                1,
                203,
                2,
                Option::<String>::None,
                dup_png.to_str().unwrap(),
                Option::<String>::None,
                0,
                r#"{"fileInfo":{"ContentType":"PIC","FileName":"vacation_dup.png","FileExt":"png","FileSize":36}}"#
            ],
        )
        .unwrap();
        // Event 4: full video
        conn.execute(
            insert,
            rusqlite::params![
                4,
                1700000004000i64,
                0,
                2,
                204,
                3,
                Option::<String>::None,
                full_mp4.to_str().unwrap(),
                Option::<String>::None,
                5400,
                r#"{"fileInfo":{"ContentType":"VID","FileName":"clip.mp4","FileExt":"mp4","Duration":5400}}"#
            ],
        )
        .unwrap();
        // Event 5: full PTT voice note
        conn.execute(
            insert,
            rusqlite::params![
                5,
                1700000005000i64,
                1,
                1,
                205,
                10,
                Option::<String>::None,
                full_ptt.to_str().unwrap(),
                Option::<String>::None,
                0,
                r#"{"fileInfo":{"ContentType":"PTT","FileName":"ptt_01.ogg","FileExt":"ogg","Duration":3200}}"#
            ],
        )
        .unwrap();
        // Event 6: full PDF document
        conn.execute(
            insert,
            rusqlite::params![
                6,
                1700000006000i64,
                0,
                2,
                206,
                11,
                Option::<String>::None,
                full_pdf.to_str().unwrap(),
                Option::<String>::None,
                0,
                r#"{"fileInfo":{"ContentType":"FILE","FileName":"invoice.pdf","FileExt":"pdf","FileSize":22}}"#
            ],
        )
        .unwrap();
        // Event 7: thumbnail-only fallback (PayloadPath is NULL, extensionless JPEG thumbnail exists)
        conn.execute(
            insert,
            rusqlite::params![
                7,
                1700000007000i64,
                0,
                2,
                207,
                2,
                Option::<String>::None,
                Option::<String>::None,
                fallback_thumb.to_str().unwrap(),
                0,
                r#"{"fileInfo":{"ContentType":"PIC","FileName":"thumb_only_pic.jpg"}}"#
            ],
        )
        .unwrap();
        // Event 8: missing local file (nonexistent PayloadPath & ThumbnailPath)
        conn.execute(
            insert,
            rusqlite::params![
                8,
                1700000008000i64,
                0,
                2,
                208,
                2,
                Option::<String>::None,
                missing_payload.to_str().unwrap(),
                missing_thumb.to_str().unwrap(),
                0,
                r#"{"fileInfo":{"ContentType":"PIC","FileName":"clipboard_paste_missing.png"}}"#
            ],
        )
        .unwrap();
        // Event 9: malformed Info JSON on a text message (must never fail)
        conn.execute(
            insert,
            rusqlite::params![
                9,
                1700000009000i64,
                1,
                1,
                209,
                1,
                "After malformed json",
                Option::<String>::None,
                Option::<String>::None,
                0,
                "{not valid json"
            ],
        )
        .unwrap();
    }

    // A. Default export (no --include-media): must NOT create media/ directory
    let out_default = root.join("out_default");
    let res_def = Command::new(BIN)
        .args([
            "export",
            "-i",
            db_path.to_str().unwrap(),
            "--format",
            "html",
            "--out-dir",
            out_default.to_str().unwrap(),
        ])
        .output()
        .expect("spawn default export");
    assert!(res_def.status.success());
    assert!(!out_default.join("media").exists());

    // B. Multi-format CLI export WITH --include-media
    let out_all = root.join("out_all_media");
    let res = Command::new(BIN)
        .args([
            "export",
            "-i",
            db_path.to_str().unwrap(),
            "--format",
            "all",
            "--include-media",
            "--out-dir",
            out_all.to_str().unwrap(),
        ])
        .output()
        .expect("spawn viber-dec export --include-media");

    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(
        res.status.success(),
        "export --include-media failed: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("5 full copied, 1 thumbnail-only, 1 missing locally"),
        "expected media summary in stdout, got: {stdout}"
    );

    // Verify media/ directory contains deduplicated files (4 unique full + 1 thumb = 5 files, not 6!)
    let media_dir = out_all.join("media");
    assert!(media_dir.is_dir());
    let copied_files: Vec<PathBuf> = fs::read_dir(&media_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(
        copied_files.len(),
        5,
        "expected 5 deduplicated files in media/, got: {copied_files:?}"
    );

    // Verify JSON fields
    let archive_json: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(out_all.join("viber_archive.json")).unwrap(),
    )
    .unwrap();
    let events = archive_json["chats"][0]["events"].as_array().unwrap();
    assert_eq!(events.len(), 9);
    // Event 1 (text): no media status
    assert!(events[0]["mediaStatus"].is_null());
    // Event 2 & 3 (deduplicated full PNG): same mediaPath!
    assert_eq!(events[1]["mediaStatus"].as_str(), Some("full_copied"));
    assert_eq!(events[2]["mediaStatus"].as_str(), Some("full_copied"));
    assert_eq!(events[1]["mediaPath"], events[2]["mediaPath"]);
    assert_eq!(events[1]["attachmentName"].as_str(), Some("vacation.png"));
    assert_eq!(events[1]["attachmentContentType"].as_str(), Some("PIC"));
    let rel_png = events[1]["mediaPath"].as_str().unwrap();
    assert!(rel_png.starts_with("media/"));
    assert!(out_all.join(rel_png).is_file());
    // Event 5 (PTT): duration populated from fileInfo.Duration
    assert_eq!(events[4]["mediaStatus"].as_str(), Some("full_copied"));
    assert_eq!(events[4]["durationMs"].as_i64(), Some(3200));
    // Event 7 (thumbnail-only): sniffed .jpg extension!
    assert_eq!(events[6]["mediaStatus"].as_str(), Some("thumbnail_only"));
    let rel_thumb = events[6]["mediaPath"].as_str().unwrap();
    assert!(rel_thumb.ends_with(".jpg"), "expected sniffed .jpg, got {rel_thumb}");
    assert!(out_all.join(rel_thumb).is_file());
    // Event 8 (missing): missing_local, null mediaPath
    assert_eq!(events[7]["mediaStatus"].as_str(), Some("missing_local"));
    assert!(events[7]["mediaPath"].is_null());

    // Verify HTML rendering & relative path resolution (in multi-format, html/ -> ../media/...)
    let html_dir = out_all.join("html");
    let chat_html = fs::read_to_string(html_dir.join("Alice_10.html")).unwrap();
    assert!(chat_html.contains("<img class=\"media-img\" src=\"../media/photo_full.png\""));
    assert!(chat_html.contains("loading=\"lazy\""));
    assert!(chat_html.contains("<video class=\"media-video\" controls"));
    assert!(chat_html.contains("<audio class=\"media-audio\" controls"));
    assert!(chat_html.contains("<a class=\"media-link mono\" href=\"../media/invoice.pdf\""));
    assert!(chat_html.contains("Thumbnail only"));
    assert!(chat_html.contains("[Media unavailable locally: clipboard_paste_missing.png]"));

    // Verify EVERY src="../media/..." in chat_html resolves to an existing file on disk
    let mut rest = chat_html.as_str();
    let mut checked_src = 0usize;
    while let Some(pos) = rest.find("src=\"") {
        rest = &rest[pos + 5..];
        let end = rest.find('"').unwrap();
        let src = &rest[..end];
        rest = &rest[end + 1..];
        let resolved = html_dir.join(percent_decode(src));
        assert!(resolved.is_file(), "broken HTML media src: {src} -> {}", resolved.display());
        checked_src += 1;
    }
    assert!(checked_src >= 5, "expected at least 5 media src tags, got {checked_src}");

    // Verify CSV contains media_path, media_status, attachment_content_type
    let mut csv_rdr = csv::Reader::from_path(out_all.join("csv/Alice_10.csv")).unwrap();
    let headers = csv_rdr.headers().unwrap().clone();
    let mp_idx = headers.iter().position(|h| h == "media_path").expect("media_path header");
    let ms_idx = headers.iter().position(|h| h == "media_status").expect("media_status header");
    let ct_idx = headers
        .iter()
        .position(|h| h == "attachment_content_type")
        .expect("attachment_content_type header");
    let rows: Vec<_> = csv_rdr.records().map(|r| r.unwrap()).collect();
    assert_eq!(rows.len(), 9);
    assert_eq!(&rows[1][ms_idx], "full_copied");
    assert_eq!(&rows[1][mp_idx], rel_png);
    assert_eq!(&rows[1][ct_idx], "PIC");
    assert_eq!(&rows[6][ms_idx], "thumbnail_only");
    assert_eq!(&rows[7][ms_idx], "missing_local");

    // Verify XLSX contains Media Path / Media Status / Media Type columns and values
    let xlsx_file = File::open(out_all.join("viber_archive.xlsx")).unwrap();
    let mut zip = zip::ZipArchive::new(xlsx_file).unwrap();
    let mut sheet2_xml = String::new();
    zip.by_name("xl/worksheets/sheet2.xml")
        .unwrap()
        .read_to_string(&mut sheet2_xml)
        .unwrap();
    let mut shared_strings = String::new();
    let _ = zip
        .by_name("xl/sharedStrings.xml")
        .map(|mut f| f.read_to_string(&mut shared_strings));
    let combined_xlsx_text = format!("{sheet2_xml}\n{shared_strings}");
    assert!(combined_xlsx_text.contains("Media Path"));
    assert!(combined_xlsx_text.contains("Media Status"));
    assert!(combined_xlsx_text.contains("full_copied"));
    assert!(combined_xlsx_text.contains("thumbnail_only"));
    assert!(combined_xlsx_text.contains("missing_local"));
    assert!(combined_xlsx_text.contains("media/photo_full.png"));

    // C. Single-format HTML export WITH --include-media (uses src="media/..." directly)
    let out_html_only = root.join("out_html_only");
    let res_html = Command::new(BIN)
        .args([
            "export",
            "-i",
            db_path.to_str().unwrap(),
            "--format",
            "html",
            "--include-media",
            "--out-dir",
            out_html_only.to_str().unwrap(),
        ])
        .output()
        .expect("spawn html-only media export");
    assert!(res_html.status.success());
    let single_html = fs::read_to_string(out_html_only.join("Alice_10.html")).unwrap();
    assert!(single_html.contains("src=\"media/photo_full.png\""));
    assert!(out_html_only.join("media/photo_full.png").is_file());

    // D. Source safety: verify SHA-256 hashes and mtimes of ALL source files are unchanged
    for (i, src) in tracked_sources.iter().enumerate() {
        assert_eq!(
            sha256_file(src),
            before_hashes[i],
            "source file hash modified: {}",
            src.display()
        );
        assert_eq!(
            mtime_file(src),
            before_mtimes[i],
            "source file mtime modified: {}",
            src.display()
        );
    }

    let _ = fs::remove_dir_all(&root);
    assert!(count_leftover_temp_dirs().is_empty());
}

/// Opt-in live test against `~/.ViberPC/` (run with `VIBER_DEC_LIVE_TEST=1 cargo test --workspace`).
#[test]
fn e2e_live_viberpc_oneshot_export_opt_in() {
    if std::env::var("VIBER_DEC_LIVE_TEST").as_deref() != Ok("1") {
        return;
    }

    let viber_dir = default_viber_dir().expect("~/.ViberPC must exist");
    let acct = read_account_from_config(&viber_dir.join("config.db")).expect("read config.db");
    let live_db = viber_dir.join(&acct.id).join("viber.db");
    let hash_before = sha256_file(&live_db);
    let mtime_before = mtime_file(&live_db);

    let out_live = unique_tmp_dir("live_oneshot");
    let res = Command::new(BIN)
        .args([
            "export",
            "--format",
            "json",
            "--out-dir",
            out_live.to_str().unwrap(),
        ])
        .output()
        .expect("spawn live one-shot export");
    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(
        res.status.success(),
        "live one-shot export failed: stdout={stdout} stderr={stderr}"
    );

    let live_archive: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(out_live.join("viber_archive.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(live_archive["exportedEvents"], live_archive["totalDbEvents"]);

    assert_eq!(sha256_file(&live_db), hash_before);
    assert_eq!(mtime_file(&live_db), mtime_before);

    let _ = fs::remove_dir_all(&out_live);
    assert!(count_leftover_temp_dirs().is_empty());
}
