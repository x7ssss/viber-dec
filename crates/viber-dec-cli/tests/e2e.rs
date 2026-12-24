use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::Connection;
use sha2::{Digest, Sha256};
use viber_dec_core::{
    AccountInfo, SeeCipher, default_viber_dir, derive_v3_key, read_account_from_config,
    read_machine_id, viber_fingerprint,
};

const BIN: &str = env!("CARGO_BIN_EXE_viber-dec");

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
        "viber_dec_cli_test_{}_{}_{}",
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

/// Build a synthetic plaintext Viber SQLite DB with 12 reserved bytes per page,
/// then encrypt it in-place with SEE AES-128-OFB.
fn create_synthetic_viber_fixture(root: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf, String, String) {
    let hw = "0123456789abcdef0123456789abcdef";
    let primary_id = "15550001111";
    let secondary_id = "15550002222";
    let primary_ts: i64 = 1700001000;
    let secondary_ts: i64 = 1700002000;

    let primary_acct = AccountInfo {
        id: primary_id.to_string(),
        timestamp: primary_ts,
        activation_version: 2,
        origin_number: None,
        expected_key_fingerprint: None,
        expected_hw_fingerprint: None,
        fingerprint_version: Some("v3".to_string()),
    };
    let secondary_acct = AccountInfo {
        id: secondary_id.to_string(),
        timestamp: secondary_ts,
        activation_version: 2,
        origin_number: None,
        expected_key_fingerprint: None,
        expected_hw_fingerprint: None,
        fingerprint_version: Some("v3".to_string()),
    };

    let derived_primary = derive_v3_key(hw, &primary_acct).unwrap();
    let derived_secondary = derive_v3_key(hw, &secondary_acct).unwrap();

    // Write machine-id
    let machine_id_path = root.join("machine-id");
    fs::write(&machine_id_path, format!("{hw}\n")).unwrap();

    // Write config.db with two accounts (primary is IsDefault=1)
    let config_db = root.join("config.db");
    {
        let conn = Connection::open(&config_db).unwrap();
        let hw_fp = viber_fingerprint(hw);
        let fp1_json = format!(
            r#"{{"account":"{}","hw":"{}","key":"{}","version":"v3"}}"#,
            viber_fingerprint(primary_id),
            hw_fp,
            derived_primary.fingerprint
        );
        let fp2_json = format!(
            r#"{{"account":"{}","hw":"{}","key":"{}","version":"v3"}}"#,
            viber_fingerprint(secondary_id),
            hw_fp,
            derived_secondary.fingerprint
        );
        conn.execute_batch(
            "CREATE TABLE Accounts (ID TEXT, TimeStamp INTEGER, ActivationVersion INTEGER, IsDefault INTEGER, IsValid INTEGER);
             CREATE TABLE CommonSettings (Title TEXT PRIMARY KEY, Value TEXT);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO Accounts VALUES (?1, ?2, 2, 1, 1)",
            rusqlite::params![primary_id, primary_ts],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO Accounts VALUES (?1, ?2, 2, 0, 1)",
            rusqlite::params![secondary_id, secondary_ts],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO CommonSettings VALUES (?1, ?2)",
            rusqlite::params![format!("DbKeyFingerprints_{primary_id}_viber.db"), fp1_json],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO CommonSettings VALUES (?1, ?2)",
            rusqlite::params![format!("DbKeyFingerprints_{secondary_id}_viber.db"), fp2_json],
        )
        .unwrap();
    }

    // Helper to build a reserved-12 plaintext DB and SEE-encrypt it
    let build_encrypted_db = |acct_dir: &Path, hexkey: &str, msg_prefix: &str| -> (PathBuf, PathBuf) {
        fs::create_dir_all(acct_dir).unwrap();
        let plain_db = acct_dir.join("plain_reference.db");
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
        // Set reserved bytes = 12 (0x0c) and page 1 B-tree cell_content_area = 4084 (0x0ff4)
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
                 INSERT INTO Contact VALUES (1, NULL, 'Me', '+15550000001');
                 INSERT INTO Contact VALUES (2, 'Alice', NULL, '+15550000002');
                 INSERT INTO Contact VALUES (3, 'Bob', NULL, '+15550000003');
                 INSERT INTO ChatInfo VALUES (10, NULL, 0, 1700000100);
                 INSERT INTO ChatInfo VALUES (20, 'Project Team', 4, 1700000200);
                 INSERT INTO ChatRelation VALUES (10, 1), (10, 2), (20, 1), (20, 2), (20, 3);",
            )
            .unwrap();
            for i in 1..=6i64 {
                let chat_id = if i % 2 == 0 { 20 } else { 10 };
                let dir = if i % 3 == 0 { 1 } else { 0 };
                let contact_id = if dir == 1 { 1 } else { 2 };
                conn.execute(
                    "INSERT INTO Events VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6, 1, 0, ?7, NULL, NULL, 0, NULL)",
                    rusqlite::params![
                        i,
                        1700000000000i64 + i * 1000,
                        dir,
                        chat_id,
                        contact_id,
                        1000 + i,
                        format!("{msg_prefix} message #{i}")
                    ],
                )
                .unwrap();
            }
            conn.execute(
                "INSERT INTO Reactions VALUES (1, 10, 1001, 2, '1', 1700000001500)",
                [],
            )
            .unwrap();
        }

        let mut enc_bytes = fs::read(&plain_db).unwrap();
        assert_eq!(enc_bytes.len() % 4096, 0);
        // Simulate WAL journal mode header bytes (0x02, 0x02) on disk
        enc_bytes[18] = 0x02;
        enc_bytes[19] = 0x02;

        let cipher = SeeCipher::from_hexkey(hexkey).unwrap();
        for (idx, page) in enc_bytes.chunks_exact_mut(4096).enumerate() {
            let pgno = (idx + 1) as u32;
            let nonce = [
                0x11,
                0x22,
                0x33,
                0x44,
                (pgno & 0xff) as u8,
                ((pgno >> 8) & 0xff) as u8,
                0x55,
                0x66,
                0x77,
                0x88,
                0x99,
                0xaa,
            ];
            cipher.encrypt_page_in_place(page, pgno, 12, &nonce);
        }

        let enc_db = acct_dir.join("viber.db");
        fs::write(&enc_db, &enc_bytes).unwrap();
        (enc_db, plain_db)
    };

    let (enc_primary, plain_primary) =
        build_encrypted_db(&root.join(primary_id), &derived_primary.hexkey, "Primary");
    let (_enc_secondary, _plain_secondary) =
        build_encrypted_db(&root.join(secondary_id), &derived_secondary.hexkey, "Secondary");

    (
        config_db,
        machine_id_path,
        enc_primary,
        plain_primary,
        derived_primary.fingerprint,
        derived_secondary.fingerprint,
    )
}

#[test]
fn e2e_synthetic_decrypt_multi_account_and_source_safety() {
    let root = unique_tmp_dir("decrypt");
    let (config_db, machine_id, enc_primary, _plain_primary, fp_primary, fp_secondary) =
        create_synthetic_viber_fixture(&root);

    let in_hash_before = sha256_file(&enc_primary);
    let in_mtime_before = mtime_file(&enc_primary);
    let cfg_hash_before = sha256_file(&config_db);
    let cfg_mtime_before = mtime_file(&config_db);

    // 1. Default account auto-selected from config.db
    let out_primary = root.join("out_primary.db");
    let res = Command::new(BIN)
        .args([
            "-c",
            config_db.to_str().unwrap(),
            "-m",
            machine_id.to_str().unwrap(),
            "-o",
            out_primary.to_str().unwrap(),
            "--verify",
        ])
        .output()
        .expect("spawn viber-dec");

    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(
        res.status.success(),
        "viber-dec failed (status={}): stdout={stdout} stderr={stderr}",
        res.status
    );
    assert!(
        stdout.contains(&format!("{fp_primary} [verified]")),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("PRAGMA integrity_check = ok"),
        "stdout: {stdout}"
    );

    // External `file` and `sqlite3` validation
    let file_out = Command::new("file")
        .arg(&out_primary)
        .output()
        .expect("run external file");
    let file_str = String::from_utf8_lossy(&file_out.stdout);
    assert!(
        file_str.contains("SQLite 3.x database"),
        "unexpected `file` output: {file_str}"
    );
    assert_eq!(sqlite3_scalar(&out_primary, "PRAGMA integrity_check;"), "ok");
    assert_eq!(sqlite3_scalar(&out_primary, "SELECT count(*) FROM ChatInfo;"), "2");
    assert_eq!(sqlite3_scalar(&out_primary, "SELECT count(*) FROM Contact;"), "3");
    assert_eq!(sqlite3_scalar(&out_primary, "SELECT count(*) FROM Events;"), "6");
    assert_eq!(
        sqlite3_scalar(&out_primary, "SELECT Body FROM Events WHERE EventID = 1;"),
        "Primary message #1"
    );

    // 2. Explicit --account selects the secondary account
    let out_secondary = root.join("out_secondary.db");
    let res2 = Command::new(BIN)
        .args([
            "-c",
            config_db.to_str().unwrap(),
            "-m",
            machine_id.to_str().unwrap(),
            "--account",
            "15550002222",
            "-o",
            out_secondary.to_str().unwrap(),
            "--verify",
        ])
        .output()
        .expect("spawn viber-dec secondary");
    let stdout2 = String::from_utf8_lossy(&res2.stdout);
    let stderr2 = String::from_utf8_lossy(&res2.stderr);
    assert!(
        res2.status.success(),
        "secondary account decrypt failed: stdout={stdout2} stderr={stderr2}"
    );
    assert!(
        stdout2.contains(&format!("{fp_secondary} [verified]")),
        "stdout2: {stdout2}"
    );
    assert_eq!(
        sqlite3_scalar(&out_secondary, "SELECT Body FROM Events WHERE EventID = 1;"),
        "Secondary message #1"
    );

    // Source safety: input and config.db untouched
    assert_eq!(sha256_file(&enc_primary), in_hash_before);
    assert_eq!(mtime_file(&enc_primary), in_mtime_before);
    assert_eq!(sha256_file(&config_db), cfg_hash_before);
    assert_eq!(mtime_file(&config_db), cfg_mtime_before);

    let _ = fs::remove_dir_all(&root);
    assert!(
        count_leftover_staging_dirs().is_empty(),
        "leftover staging dirs found: {:?}",
        count_leftover_staging_dirs()
    );
}

#[test]
fn e2e_failure_and_edge_cases() {
    let root = unique_tmp_dir("edge");
    let (config_db, machine_id, enc_primary, plain_primary, _fp1, _fp2) =
        create_synthetic_viber_fixture(&root);

    // 1. Wrong key
    let out_wrong = root.join("wrong_key.db");
    let res = Command::new(BIN)
        .args([
            "-i",
            enc_primary.to_str().unwrap(),
            "-o",
            out_wrong.to_str().unwrap(),
            "-k",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ])
        .output()
        .unwrap();
    assert!(!res.status.success());
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(stderr.contains("wrong key"), "stderr: {stderr}");
    assert!(!stderr.contains("panicked"), "unexpected panic: {stderr}");
    assert!(!out_wrong.exists(), "output should not exist on wrong key");

    // 2. Truncated / corrupted DB
    let trunc_in = root.join("truncated_in.db");
    let trunc_out = root.join("truncated_out.db");
    let data = fs::read(&enc_primary).unwrap();
    fs::write(&trunc_in, &data[..5000]).unwrap();
    let res = Command::new(BIN)
        .args([
            "-i",
            trunc_in.to_str().unwrap(),
            "-c",
            config_db.to_str().unwrap(),
            "-m",
            machine_id.to_str().unwrap(),
            "-o",
            trunc_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!res.status.success());
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(
        stderr.contains("corrupted") || stderr.contains("multiple of page size"),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("panicked"));

    // 3. Missing config.db
    let out_cfg = root.join("missing_cfg.db");
    let res = Command::new(BIN)
        .args([
            "-c",
            "/tmp/nonexistent_viber_config_999999.db",
            "-o",
            out_cfg.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!res.status.success());
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(stderr.contains("config.db not found"), "stderr: {stderr}");
    assert!(!stderr.contains("panicked"));

    // 4. Non-existent input path
    let out_noin = root.join("no_input.db");
    let res = Command::new(BIN)
        .args([
            "-i",
            "/tmp/nonexistent_viber_input_999999.db",
            "-c",
            config_db.to_str().unwrap(),
            "-m",
            machine_id.to_str().unwrap(),
            "-o",
            out_noin.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!res.status.success());
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(stderr.contains("does not exist"), "stderr: {stderr}");
    assert!(!stderr.contains("panicked"));

    // 5. Unwritable output path
    let res = Command::new(BIN)
        .args([
            "-i",
            enc_primary.to_str().unwrap(),
            "-c",
            config_db.to_str().unwrap(),
            "-m",
            machine_id.to_str().unwrap(),
            "-o",
            "/nonexistent_dir_viber_dec_test/out.db",
        ])
        .output()
        .unwrap();
    assert!(!res.status.success());
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(stderr.contains("I/O error"), "stderr: {stderr}");
    assert!(!stderr.contains("panicked"));

    // 6. Already decrypted DB
    let out_plain = root.join("already_plain.db");
    let res = Command::new(BIN)
        .args([
            "-i",
            plain_primary.to_str().unwrap(),
            "-c",
            config_db.to_str().unwrap(),
            "-m",
            machine_id.to_str().unwrap(),
            "-o",
            out_plain.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!res.status.success());
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(stderr.contains("already an unencrypted"), "stderr: {stderr}");
    assert!(!stderr.contains("panicked"));

    let _ = fs::remove_dir_all(&root);
    assert!(
        count_leftover_staging_dirs().is_empty(),
        "leftover staging dirs: {:?}",
        count_leftover_staging_dirs()
    );
}

/// Opt-in live test against the local machine's `~/.ViberPC/` installation.
/// Run with: `VIBER_DEC_LIVE_TEST=1 cargo test --workspace`
#[test]
fn e2e_live_viberpc_autodetect_opt_in() {
    if std::env::var("VIBER_DEC_LIVE_TEST").as_deref() != Ok("1") {
        return;
    }

    let viber_dir = default_viber_dir().expect("~/.ViberPC must exist when VIBER_DEC_LIVE_TEST=1");
    let config_db = viber_dir.join("config.db");
    let acct = read_account_from_config(&config_db).expect("read active account from config.db");
    let hw = read_machine_id(None).expect("read machine-id");
    let derived = derive_v3_key(&hw, &acct).expect("derive v3 key");
    assert!(derived.fingerprint_verified);

    let live_db = viber_dir.join(&acct.id).join("viber.db");
    let db_hash_before = sha256_file(&live_db);
    let db_mtime_before = mtime_file(&live_db);

    let root = unique_tmp_dir("live");
    let output = root.join("live_viber_out.db");
    let res = Command::new(BIN)
        .args(["-o", output.to_str().unwrap(), "--verify"])
        .output()
        .expect("spawn viber-dec autodetect");

    let stdout = String::from_utf8_lossy(&res.stdout);
    let stderr = String::from_utf8_lossy(&res.stderr);
    assert!(
        res.status.success(),
        "live autodetect failed: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains(&format!("{} [verified]", derived.fingerprint)),
        "stdout: {stdout}"
    );
    assert_eq!(sqlite3_scalar(&output, "PRAGMA integrity_check;"), "ok");

    // Source safety check
    assert_eq!(sha256_file(&live_db), db_hash_before);
    assert_eq!(mtime_file(&live_db), db_mtime_before);

    let _ = fs::remove_dir_all(&root);
    assert!(count_leftover_staging_dirs().is_empty());
}
