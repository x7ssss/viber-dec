use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

static STAGING_LOCK: Mutex<()> = Mutex::new(());

use rusqlite::Connection;
use sha2::{Digest, Sha256};
use viber_dec_core::{
    AccountInfo, SeeCipher, default_viber_dir, derive_v3_key, read_account_from_config,
    viber_fingerprint,
};
use viber_dec_gui::commands::{
    DecryptRequest, ExportRequest, TableCounts, detect_environment_impl, execute_decrypt_impl,
    execute_export_impl, inspect_source_file,
};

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

fn unique_tmp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "viber_dec_gui_test_{}_{}_{}",
        std::process::id(),
        nanos,
        name
    ));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn count_leftover_staging_dirs() -> Vec<PathBuf> {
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

fn sqlite3_scalar(db: &Path, sql: &str) -> String {
    let out = Command::new("sqlite3")
        .arg(db)
        .arg(sql)
        .output()
        .expect("run external sqlite3");
    assert!(
        out.status.success(),
        "sqlite3 failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

struct SynthFixture {
    root: PathBuf,
    config_db: PathBuf,
    machine_id: PathBuf,
    primary_db: PathBuf,
    primary_plain: PathBuf,
    primary_fp: String,
    secondary_fp: String,
}

impl Drop for SynthFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn build_synth_fixture(name: &str) -> SynthFixture {
    let root = unique_tmp_dir(name);
    let hw = "11223344556677889900aabbccddeeff";
    let id1 = "15550007777";
    let id2 = "15550008888";
    let ts1: i64 = 1700007777;
    let ts2: i64 = 1700008888;

    let acct1 = AccountInfo {
        id: id1.to_string(),
        timestamp: ts1,
        activation_version: 2,
        origin_number: None,
        expected_key_fingerprint: None,
        expected_hw_fingerprint: None,
        fingerprint_version: Some("v3".to_string()),
    };
    let acct2 = AccountInfo {
        id: id2.to_string(),
        timestamp: ts2,
        activation_version: 2,
        origin_number: None,
        expected_key_fingerprint: None,
        expected_hw_fingerprint: None,
        fingerprint_version: Some("v3".to_string()),
    };

    let d1 = derive_v3_key(hw, &acct1).unwrap();
    let d2 = derive_v3_key(hw, &acct2).unwrap();

    let machine_id = root.join("machine-id");
    fs::write(&machine_id, format!("{hw}\n")).unwrap();

    let config_db = root.join("config.db");
    {
        let conn = Connection::open(&config_db).unwrap();
        let hw_fp = viber_fingerprint(hw);
        conn.execute_batch(
            "CREATE TABLE Accounts (ID TEXT, TimeStamp INTEGER, ActivationVersion INTEGER, IsDefault INTEGER, IsValid INTEGER);
             CREATE TABLE CommonSettings (Title TEXT PRIMARY KEY, Value TEXT);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO Accounts VALUES (?1, ?2, 2, 1, 1)",
            rusqlite::params![id1, ts1],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO Accounts VALUES (?1, ?2, 2, 0, 1)",
            rusqlite::params![id2, ts2],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO CommonSettings VALUES (?1, ?2)",
            rusqlite::params![
                format!("DbKeyFingerprints_{id1}_viber.db"),
                format!(
                    r#"{{"account":"{}","hw":"{}","key":"{}","version":"v3"}}"#,
                    viber_fingerprint(id1),
                    hw_fp,
                    d1.fingerprint
                )
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO CommonSettings VALUES (?1, ?2)",
            rusqlite::params![
                format!("DbKeyFingerprints_{id2}_viber.db"),
                format!(
                    r#"{{"account":"{}","hw":"{}","key":"{}","version":"v3"}}"#,
                    viber_fingerprint(id2),
                    hw_fp,
                    d2.fingerprint
                )
            ],
        )
        .unwrap();
    }

    let make_db = |acct_dir: &Path, hexkey: &str| -> (PathBuf, PathBuf) {
        fs::create_dir_all(acct_dir).unwrap();
        let plain = acct_dir.join("plain.db");
        {
            let conn = Connection::open(&plain).unwrap();
            conn.execute_batch(
                "PRAGMA page_size = 4096;
                 PRAGMA journal_mode = DELETE;
                 CREATE TABLE _seed(x INT);
                 DROP TABLE _seed;
                 VACUUM;",
            )
            .unwrap();
        }
        let mut init = fs::read(&plain).unwrap();
        assert_eq!(init.len(), 4096);
        init[20] = 0x0c;
        init[105..107].copy_from_slice(&(4096u16 - 12).to_be_bytes());
        fs::write(&plain, &init).unwrap();

        {
            let conn = Connection::open(&plain).unwrap();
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
                 INSERT INTO Contact VALUES (1, NULL, 'Me', '+15550000001');
                 INSERT INTO Contact VALUES (2, 'Alice', NULL, '+15550000002');
                 INSERT INTO ChatInfo VALUES (10, NULL, 0, 1700000100);
                 INSERT INTO ChatInfo VALUES (20, 'General', 4, 1700000200);
                 INSERT INTO ChatRelation VALUES (10, 1), (10, 2), (20, 1), (20, 2);
                 INSERT INTO Events VALUES (1, 1700000001000, 0, 10, 2, 0, 101, 1, 0, 'Hello', NULL, NULL, 0, NULL);
                 INSERT INTO Events VALUES (2, 1700000002000, 1, 10, 1, 0, 102, 1, 0, 'World', NULL, NULL, 0, NULL);
                 INSERT INTO Events VALUES (3, 1700000003000, 0, 20, 2, 0, 103, 1, 0, 'Group msg', NULL, NULL, 0, NULL);",
            )
            .unwrap();
        }

        let mut enc = fs::read(&plain).unwrap();
        let cipher = SeeCipher::from_hexkey(hexkey).unwrap();
        for (idx, page) in enc.chunks_exact_mut(4096).enumerate() {
            let pgno = (idx + 1) as u32;
            let nonce = [0x31, 0x32, 0x33, 0x34, pgno as u8, 0, 0, 0, 1, 2, 3, 4];
            cipher.encrypt_page_in_place(page, pgno, 12, &nonce);
        }
        let enc_path = acct_dir.join("viber.db");
        fs::write(&enc_path, &enc).unwrap();
        (enc_path, plain)
    };

    let (primary_db, primary_plain) = make_db(&root.join(id1), &d1.hexkey);
    let (_secondary_db, _secondary_plain) = make_db(&root.join(id2), &d2.hexkey);

    SynthFixture {
        root,
        config_db,
        machine_id,
        primary_db,
        primary_plain,
        primary_fp: d1.fingerprint,
        secondary_fp: d2.fingerprint,
    }
}

#[test]
fn e2e_detect_environment_multi_account() {
    let fx = build_synth_fixture("detect");

    let cfg_hash = sha256_file(&fx.config_db);
    let cfg_mtime = mtime_file(&fx.config_db);
    let db_hash = sha256_file(&fx.primary_db);
    let db_mtime = mtime_file(&fx.primary_db);

    let detected = detect_environment_impl(
        Some(fx.config_db.to_string_lossy().into_owned()),
        Some(fx.machine_id.to_string_lossy().into_owned()),
    );
    assert!(detected.found);
    assert_eq!(detected.account_id.as_deref(), Some("15550007777"));
    assert_eq!(
        detected.key_fingerprint.as_deref(),
        Some(fx.primary_fp.as_str())
    );
    assert!(detected.fingerprint_verified);
    assert_eq!(detected.key_scheme.as_deref(), Some("v3"));
    assert_eq!(detected.accounts.len(), 2);
    assert_eq!(detected.accounts[0].id, "15550007777");
    assert_eq!(detected.accounts[1].id, "15550008888");
    assert_eq!(
        detected.accounts[1].key_fingerprint.as_deref(),
        Some(fx.secondary_fp.as_str())
    );
    assert!(detected.warning.is_none());

    let inspected = inspect_source_file(&fx.primary_db);
    assert!(inspected.exists);
    assert_eq!(inspected.db_size_bytes, detected.db_size_bytes);

    // Source safety check
    assert_eq!(sha256_file(&fx.config_db), cfg_hash);
    assert_eq!(mtime_file(&fx.config_db), cfg_mtime);
    assert_eq!(sha256_file(&fx.primary_db), db_hash);
    assert_eq!(mtime_file(&fx.primary_db), db_mtime);
}

#[test]
fn e2e_gui_backend_decrypt_and_export() {
    let _guard = STAGING_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = build_synth_fixture("decrypt_export");
    let in_hash = sha256_file(&fx.primary_db);
    let in_mtime = mtime_file(&fx.primary_db);
    let output = fx.root.join("gui_out.db");

    let resp = execute_decrypt_impl(DecryptRequest {
        input_path: Some(fx.primary_db.to_string_lossy().into_owned()),
        output_path: output.to_string_lossy().into_owned(),
        verify: true,
        hexkey_override: None,
        config_db_override: Some(fx.config_db.to_string_lossy().into_owned()),
        machine_id_override: Some(fx.machine_id.to_string_lossy().into_owned()),
        account_id: None,
    })
    .expect("GUI backend decryption should succeed");

    assert_eq!(resp.key_fingerprint, fx.primary_fp);
    assert!(resp.fingerprint_verified);
    assert!(resp.integrity_verified);
    assert_eq!(resp.integrity_status, "ok");
    assert_eq!(
        resp.table_counts,
        Some(TableCounts {
            chat_info: Some(2),
            contact: Some(2),
            events: Some(3),
        })
    );
    assert_eq!(sqlite3_scalar(&output, "PRAGMA integrity_check;"), "ok");
    assert_eq!(sha256_file(&fx.primary_db), in_hash);
    assert_eq!(mtime_file(&fx.primary_db), in_mtime);

    // Export from decrypted DB (default: include_media = false)
    let out_dir = fx.root.join("gui_export_all");
    let exp = execute_export_impl(ExportRequest {
        db_path: Some(fx.primary_plain.to_string_lossy().into_owned()),
        out_dir: out_dir.to_string_lossy().into_owned(),
        formats: vec![
            "json".to_string(),
            "csv".to_string(),
            "html".to_string(),
            "xlsx".to_string(),
        ],
        split: true,
        include_media: false,
        hexkey_override: None,
        config_db_override: None,
        machine_id_override: None,
        account_id: None,
    })
    .expect("GUI backend export should succeed");

    assert_eq!(exp.total_db_events, 3);
    assert_eq!(exp.exported_events, 3);
    assert_eq!(exp.skipped_events, 0);
    assert_eq!(exp.chat_count, 2);
    assert!(!exp.auto_decrypted);
    assert!(!exp.include_media);
    assert_eq!(exp.media_full_copied, 0);
    assert_eq!(exp.media_thumb_only, 0);
    assert_eq!(exp.media_missing, 0);
    assert!(!out_dir.join("media").exists());
    assert!(out_dir.join("viber_archive.xlsx").is_file());
    assert!(out_dir.join("html/index.html").is_file());
    assert!(out_dir.join("csv/chats_index.csv").is_file());
    assert!(out_dir.join("json/chats_index.json").is_file());

    // Export with include_media = true on a DB containing full, thumb-only, and missing media
    let media_src = fx.root.join("gui_media_full.png");
    let thumb_src = fx.root.join("gui_media_thumb.jpg");
    fs::write(&media_src, b"\x89PNG\r\n\x1a\ngui-png-data").unwrap();
    fs::write(&thumb_src, b"\xFF\xD8\xFF\xE0gui-jpg-thumb").unwrap();
    let media_hash_before = sha256_file(&media_src);
    let media_mtime_before = mtime_file(&media_src);

    {
        let conn = Connection::open(&fx.primary_plain).unwrap();
        conn.execute(
            "INSERT INTO Events VALUES (4, 1700000004000, 0, 10, 2, 0, 104, 2, 0, NULL, ?1, NULL, 0, '{\"fileInfo\":{\"ContentType\":\"PIC\",\"FileName\":\"gui_media_full.png\"}}')",
            rusqlite::params![media_src.to_str().unwrap()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO Events VALUES (5, 1700000005000, 0, 10, 2, 0, 105, 2, 0, NULL, NULL, ?1, 0, '{\"fileInfo\":{\"ContentType\":\"PIC\",\"FileName\":\"thumb.jpg\"}}')",
            rusqlite::params![thumb_src.to_str().unwrap()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO Events VALUES (6, 1700000006000, 0, 10, 2, 0, 106, 2, 0, NULL, '/tmp/nonexistent_gui_media_999.png', NULL, 0, '{\"fileInfo\":{\"ContentType\":\"PIC\",\"FileName\":\"missing_gui.png\"}}')",
            [],
        )
        .unwrap();
    }

    let out_media_dir = fx.root.join("gui_export_media");
    let exp_media = execute_export_impl(ExportRequest {
        db_path: Some(fx.primary_plain.to_string_lossy().into_owned()),
        out_dir: out_media_dir.to_string_lossy().into_owned(),
        formats: vec!["html".to_string(), "json".to_string()],
        split: false,
        include_media: true,
        hexkey_override: None,
        config_db_override: None,
        machine_id_override: None,
        account_id: None,
    })
    .expect("GUI backend media export should succeed");

    assert!(exp_media.include_media);
    assert_eq!(exp_media.media_full_copied, 1);
    assert_eq!(exp_media.media_thumb_only, 1);
    assert_eq!(exp_media.media_missing, 1);
    assert!(out_media_dir.join("media/gui_media_full.png").is_file());
    assert!(out_media_dir.join("media/gui_media_thumb.jpg").is_file());
    assert_eq!(sha256_file(&media_src), media_hash_before);
    assert_eq!(mtime_file(&media_src), media_mtime_before);

    assert!(count_leftover_staging_dirs().is_empty());
}

#[test]
fn e2e_gui_backend_error_handling_and_safety_guards() {
    let _guard = STAGING_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let fx = build_synth_fixture("guards");
    let sample = fx.primary_db.to_string_lossy().into_owned();

    // 1. Wrong key override
    let out_wrong = fx.root.join("gui_wrong_key.db");
    let err = execute_decrypt_impl(DecryptRequest {
        input_path: Some(sample.clone()),
        output_path: out_wrong.to_string_lossy().into_owned(),
        verify: true,
        hexkey_override: Some(
            "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
        ),
        config_db_override: None,
        machine_id_override: None,
        account_id: None,
    })
    .expect_err("wrong key must fail");
    assert!(err.contains("wrong key"), "err: {err}");
    assert!(!out_wrong.exists());

    // 2. Non-existent input
    let out_noin = fx.root.join("gui_no_input.db");
    let err = execute_decrypt_impl(DecryptRequest {
        input_path: Some("/tmp/nonexistent_viber_gui_999999.db".to_string()),
        output_path: out_noin.to_string_lossy().into_owned(),
        verify: true,
        hexkey_override: None,
        config_db_override: Some(fx.config_db.to_string_lossy().into_owned()),
        machine_id_override: Some(fx.machine_id.to_string_lossy().into_owned()),
        account_id: None,
    })
    .expect_err("missing input must fail");
    assert!(err.contains("does not exist"), "err: {err}");

    // 3. Missing config.db
    let out_nocfg = fx.root.join("gui_no_cfg.db");
    let err = execute_decrypt_impl(DecryptRequest {
        input_path: None,
        output_path: out_nocfg.to_string_lossy().into_owned(),
        verify: true,
        hexkey_override: None,
        config_db_override: Some("/tmp/nonexistent_cfg_gui_999999.db".to_string()),
        machine_id_override: None,
        account_id: None,
    })
    .expect_err("missing config.db must fail");
    assert!(err.contains("config.db not found"), "err: {err}");

    // 4. Refuse overwriting input file
    let err = execute_decrypt_impl(DecryptRequest {
        input_path: Some(sample.clone()),
        output_path: sample,
        verify: true,
        hexkey_override: None,
        config_db_override: Some(fx.config_db.to_string_lossy().into_owned()),
        machine_id_override: Some(fx.machine_id.to_string_lossy().into_owned()),
        account_id: None,
    })
    .expect_err("overwriting input must be blocked");
    assert!(err.contains("same as the input"), "err: {err}");

    // 5. Refuse writing/exporting inside ~/.ViberPC/ when it exists
    if let Ok(viber_dir) = default_viber_dir() {
        let bad_inside = viber_dir.join("should_never_be_created.db");
        let err = execute_decrypt_impl(DecryptRequest {
            input_path: Some(fx.primary_db.to_string_lossy().into_owned()),
            output_path: bad_inside.to_string_lossy().into_owned(),
            verify: true,
            hexkey_override: None,
            config_db_override: Some(fx.config_db.to_string_lossy().into_owned()),
            machine_id_override: Some(fx.machine_id.to_string_lossy().into_owned()),
            account_id: None,
        })
        .expect_err("writing inside ~/.ViberPC must be blocked");
        assert!(err.contains("Refusing to write inside"), "err: {err}");
        assert!(!bad_inside.exists());

        let bad_dir = viber_dir.join("should_never_export_here");
        let err = execute_export_impl(ExportRequest {
            db_path: Some(fx.primary_plain.to_string_lossy().into_owned()),
            out_dir: bad_dir.to_string_lossy().into_owned(),
            formats: vec!["json".to_string()],
            split: false,
            include_media: false,
            hexkey_override: None,
            config_db_override: None,
            machine_id_override: None,
            account_id: None,
        })
        .expect_err("export inside ~/.ViberPC must be blocked");
        assert!(err.contains("Refusing to export inside"), "err: {err}");
        assert!(!bad_dir.exists());
    }

    assert!(count_leftover_staging_dirs().is_empty());
}

/// Opt-in live GUI backend test against `~/.ViberPC/`.
/// Run with: `VIBER_DEC_LIVE_TEST=1 cargo test --workspace`
#[test]
fn e2e_gui_live_viberpc_opt_in() {
    if std::env::var("VIBER_DEC_LIVE_TEST").as_deref() != Ok("1") {
        return;
    }
    let _guard = STAGING_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let viber_dir = default_viber_dir().expect("~/.ViberPC must exist");
    let acct = read_account_from_config(&viber_dir.join("config.db")).expect("read config.db");
    let live_db = viber_dir.join(&acct.id).join("viber.db");
    let db_hash = sha256_file(&live_db);
    let db_mtime = mtime_file(&live_db);

    let detected = detect_environment_impl(None, None);
    assert!(detected.found);
    assert!(detected.fingerprint_verified);

    let root = unique_tmp_dir("live");
    let output = root.join("gui_live_out.db");
    let resp = execute_decrypt_impl(DecryptRequest {
        input_path: None,
        output_path: output.to_string_lossy().into_owned(),
        verify: true,
        hexkey_override: None,
        config_db_override: None,
        machine_id_override: None,
        account_id: None,
    })
    .expect("live ~/.ViberPC decryption should succeed");

    assert!(resp.fingerprint_verified);
    assert!(resp.integrity_verified);
    assert_eq!(sqlite3_scalar(&output, "PRAGMA integrity_check;"), "ok");
    assert_eq!(sha256_file(&live_db), db_hash);
    assert_eq!(mtime_file(&live_db), db_mtime);

    let _ = fs::remove_dir_all(&root);
    assert!(count_leftover_staging_dirs().is_empty());
}
