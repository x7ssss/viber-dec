pub mod error;
pub mod export;
pub mod key;
pub mod see;
pub mod staging;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::{Connection, OpenFlags};

pub use error::{Result, ViberDecError};
pub use export::{
    ChatExportSummary, ExportFormat, ExportOptions, ExportReport, ExportedChat, ExportedEvent,
    ExportedReaction, MediaStatus, SkipReasonCount, ViberArchive, export_viber_db, extract_archive,
    is_plaintext_sqlite,
};
pub use key::{
    AccountInfo, DerivedKey, default_viber_dir, derive_legacy_key, derive_v3_key,
    read_account_by_id, read_account_from_config, read_accounts_from_config, read_machine_id,
    viber_fingerprint,
};
pub use see::{DecryptStats, SeeCipher, decrypt_staged_database};
pub use staging::StagedDb;

/// High-level request options for decrypting a Viber database.
#[derive(Debug, Clone)]
pub struct DecryptOptions {
    /// Explicit input `viber.db` path. If `None`, auto-detects `~/.ViberPC/<account>/viber.db`.
    pub input: Option<PathBuf>,
    /// Output path for the decrypted SQLite3 database.
    pub output: PathBuf,
    /// Optional explicit 64-hex (or prefixed) SEE key override.
    pub hexkey_override: Option<String>,
    /// Optional custom `config.db` path (defaults to `~/.ViberPC/config.db`).
    pub config_db: Option<PathBuf>,
    /// Optional custom machine-id path (defaults to `/etc/machine-id`, falling back to
    /// `/var/lib/dbus/machine-id`).
    pub machine_id_path: Option<PathBuf>,
    /// Optional account ID to select when multiple accounts exist in `config.db`.
    pub account_id: Option<String>,
    /// Run `PRAGMA integrity_check;` on the output database after decryption.
    pub verify: bool,
}

/// Complete report returned after a successful decryption run.
#[derive(Debug, Clone)]
pub struct DecryptReport {
    pub input_path: PathBuf,
    pub output_path: PathBuf,
    pub key_fingerprint: String,
    pub fingerprint_verified: bool,
    pub key_source: String,
    pub key_derivation_time: Duration,
    pub decrypt_time: Duration,
    pub stats: DecryptStats,
    pub integrity_verified: bool,
}

/// Run `PRAGMA integrity_check;` read-only against a decrypted SQLite database.
pub fn verify_sqlite_integrity(db_path: &Path) -> Result<()> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let result: String = conn.query_row("PRAGMA integrity_check;", [], |r| r.get(0))?;
    if result == "ok" {
        Ok(())
    } else {
        Err(ViberDecError::IntegrityCheckFailed(result))
    }
}

/// End-to-end orchestration:
/// 1. Derive (or load override) SEE key & verify fingerprint against `config.db`.
/// 2. Safely stage `viber.db` (+ `-wal`/`-shm`) into an isolated RAII temp directory.
/// 3. Decrypt via pure-Rust SEE (+ WAL replay) into `options.output`.
/// 4. Optionally verify `PRAGMA integrity_check;` == `ok`.
/// 5. Always clean up temp staging directory via `Drop`.
pub fn decrypt_viber_db(options: &DecryptOptions) -> Result<DecryptReport> {
    let key_start = Instant::now();

    let (input_path, hexkey, key_fingerprint, fingerprint_verified, key_source) =
        if let Some(ref manual_key) = options.hexkey_override {
            let input_path = match &options.input {
                Some(p) => p.clone(),
                None => {
                    let viber_dir = default_viber_dir()?;
                    let cfg = options
                        .config_db
                        .clone()
                        .unwrap_or_else(|| viber_dir.join("config.db"));
                    let acct = read_account_by_id(&cfg, options.account_id.as_deref())?;
                    viber_dir.join(&acct.id).join("viber.db")
                }
            };
            let fp = viber_fingerprint(manual_key.trim());
            (
                input_path,
                manual_key.trim().to_string(),
                fp,
                false,
                "explicit --key".to_string(),
            )
        } else {
            let config_path = match &options.config_db {
                Some(p) => p.clone(),
                None => default_viber_dir()?.join("config.db"),
            };
            let acct = if options.account_id.is_some() {
                read_account_by_id(&config_path, options.account_id.as_deref())?
            } else if let Some(ref inp) = options.input {
                let accounts = read_accounts_from_config(&config_path)?;
                let parent_name = inp
                    .parent()
                    .and_then(|p| p.file_name())
                    .and_then(|n| n.to_str());
                if let Some(dir_id) = parent_name {
                    accounts
                        .iter()
                        .find(|a| a.id == dir_id)
                        .cloned()
                        .unwrap_or_else(|| accounts.into_iter().next().unwrap())
                } else {
                    accounts.into_iter().next().unwrap()
                }
            } else {
                read_account_from_config(&config_path)?
            };
            let hw = read_machine_id(options.machine_id_path.as_deref())?;
            let derived = derive_v3_key(&hw, &acct)?;

            let input_path = match &options.input {
                Some(p) => p.clone(),
                None => {
                    let base_dir = config_path
                        .parent()
                        .ok_or(ViberDecError::ViberDirNotFound)?;
                    base_dir.join(&acct.id).join("viber.db")
                }
            };

            let source = if derived.fingerprint_verified {
                format!("derived v3 (account {})", derived.account_id)
            } else {
                format!("derived v3 unverified (account {})", derived.account_id)
            };

            (
                input_path,
                derived.hexkey,
                derived.fingerprint,
                derived.fingerprint_verified,
                source,
            )
        };

    let cipher = SeeCipher::from_hexkey(&hexkey)?;
    let key_derivation_time = key_start.elapsed();

    let dec_start = Instant::now();
    let staged = StagedDb::stage(&input_path)?;
    let stats = decrypt_staged_database(
        &staged.db_path,
        staged.wal_path.as_deref(),
        &options.output,
        &cipher,
    )?;
    // Explicitly drop staged temp directory as soon as decryption finishes.
    drop(staged);
    let decrypt_time = dec_start.elapsed();

    let integrity_verified = if options.verify {
        verify_sqlite_integrity(&options.output)?;
        true
    } else {
        false
    };

    Ok(DecryptReport {
        input_path,
        output_path: options.output.clone(),
        key_fingerprint,
        fingerprint_verified,
        key_source,
        key_derivation_time,
        decrypt_time,
        stats,
        integrity_verified,
    })
}
