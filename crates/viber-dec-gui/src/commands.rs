use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use viber_dec_core::{
    DecryptOptions, ExportFormat, ExportOptions, decrypt_viber_db, default_viber_dir,
    derive_v3_key, export_viber_db, is_plaintext_sqlite, read_accounts_from_config,
    read_machine_id,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectedAccount {
    pub id: String,
    pub db_path: String,
    pub db_exists: bool,
    pub db_size_bytes: Option<u64>,
    pub wal_present: bool,
    pub wal_size_bytes: Option<u64>,
    pub key_fingerprint: Option<String>,
    pub fingerprint_verified: bool,
    pub key_scheme: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectionResult {
    pub found: bool,
    pub account_id: Option<String>,
    pub db_path: Option<String>,
    pub db_size_bytes: Option<u64>,
    pub wal_present: bool,
    pub wal_size_bytes: Option<u64>,
    pub key_fingerprint: Option<String>,
    pub fingerprint_verified: bool,
    pub key_scheme: Option<String>,
    pub default_output_path: String,
    pub warning: Option<String>,
    pub accounts: Vec<DetectedAccount>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceInspectResult {
    pub exists: bool,
    pub db_size_bytes: Option<u64>,
    pub wal_present: bool,
    pub wal_size_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptRequest {
    pub input_path: Option<String>,
    pub output_path: String,
    pub verify: bool,
    pub hexkey_override: Option<String>,
    pub config_db_override: Option<String>,
    pub machine_id_override: Option<String>,
    #[serde(default)]
    pub account_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TableCounts {
    pub chat_info: Option<u64>,
    pub contact: Option<u64>,
    pub events: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptResponse {
    pub input_path: String,
    pub output_path: String,
    pub key_fingerprint: String,
    pub fingerprint_verified: bool,
    pub key_source: String,
    pub backend: String,
    pub key_derivation_us: u64,
    pub decrypt_ms: f64,
    pub total_pages: u32,
    pub page_size: usize,
    pub wal_frames_replayed: usize,
    pub output_bytes: u64,
    pub integrity_verified: bool,
    pub integrity_status: String,
    pub table_counts: Option<TableCounts>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportRequest {
    pub db_path: Option<String>,
    pub out_dir: String,
    pub formats: Vec<String>,
    pub split: bool,
    #[serde(default)]
    pub include_media: bool,
    pub hexkey_override: Option<String>,
    pub config_db_override: Option<String>,
    pub machine_id_override: Option<String>,
    #[serde(default)]
    pub account_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportResponse {
    pub out_dir: String,
    pub formats: Vec<String>,
    pub total_db_events: u64,
    pub exported_events: u64,
    pub skipped_events: u64,
    pub chat_count: usize,
    pub orphan_event_count: u64,
    pub include_media: bool,
    pub media_full_copied: u64,
    pub media_thumb_only: u64,
    pub media_missing: u64,
    pub files_written: usize,
    pub elapsed_ms: f64,
    pub auto_decrypted: bool,
    pub decrypt_ms: Option<f64>,
}

fn non_empty_trimmed(opt: Option<&str>) -> Option<String> {
    opt.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Compute default output path: `~/Downloads/viber_decrypted.db` (fallback `~/viber_decrypted.db`).
pub fn compute_default_output_path() -> String {
    if let Some(home) = std::env::var_os("HOME") {
        let home_dir = PathBuf::from(home);
        let downloads = home_dir.join("Downloads");
        if downloads.is_dir() {
            return downloads
                .join("viber_decrypted.db")
                .to_string_lossy()
                .into_owned();
        }
        return home_dir
            .join("viber_decrypted.db")
            .to_string_lossy()
            .into_owned();
    }
    "viber_decrypted.db".to_string()
}

/// Inspect a `viber.db` path read-only for file size and sibling `-wal` presence/size.
pub fn inspect_source_file(path: &Path) -> SourceInspectResult {
    let db_meta = fs::metadata(path).ok();
    let exists = db_meta.as_ref().is_some_and(|m| m.is_file());
    let db_size_bytes = db_meta.filter(|m| m.is_file()).map(|m| m.len());

    let wal_path = append_suffix(path, "-wal");
    let wal_meta = fs::metadata(&wal_path).ok().filter(|m| m.is_file());
    let wal_present = wal_meta.is_some();
    let wal_size_bytes = wal_meta.map(|m| m.len());

    SourceInspectResult {
        exists,
        db_size_bytes,
        wal_present,
        wal_size_bytes,
    }
}

/// Read-only auto-detection of `~/.ViberPC/` (or custom `config.db` / `machine-id`).
/// Never writes, locks, or creates any files in the source directory.
pub fn detect_environment_impl(
    config_override: Option<String>,
    machine_id_override: Option<String>,
) -> DetectionResult {
    let default_output_path = compute_default_output_path();

    let config_path = match non_empty_trimmed(config_override.as_deref()) {
        Some(p) => PathBuf::from(p),
        None => match default_viber_dir() {
            Ok(dir) => dir.join("config.db"),
            Err(e) => {
                return DetectionResult {
                    found: false,
                    account_id: None,
                    db_path: None,
                    db_size_bytes: None,
                    wal_present: false,
                    wal_size_bytes: None,
                    key_fingerprint: None,
                    fingerprint_verified: false,
                    key_scheme: None,
                    default_output_path,
                    warning: Some(e.to_string()),
                    accounts: Vec::new(),
                };
            }
        },
    };

    let raw_accounts = match read_accounts_from_config(&config_path) {
        Ok(accts) => accts,
        Err(e) => {
            return DetectionResult {
                found: false,
                account_id: None,
                db_path: None,
                db_size_bytes: None,
                wal_present: false,
                wal_size_bytes: None,
                key_fingerprint: None,
                fingerprint_verified: false,
                key_scheme: None,
                default_output_path,
                warning: Some(e.to_string()),
                accounts: Vec::new(),
            };
        }
    };

    let base_dir = config_path.parent().map(Path::to_path_buf);
    let machine_id_path = non_empty_trimmed(machine_id_override.as_deref()).map(PathBuf::from);
    let hw_result = read_machine_id(machine_id_path.as_deref());

    let mut detected_accounts: Vec<DetectedAccount> = Vec::with_capacity(raw_accounts.len());
    let mut first_key_err: Option<String> = None;

    for acct in &raw_accounts {
        let db_path_buf = base_dir
            .as_ref()
            .map(|d| d.join(&acct.id).join("viber.db"))
            .unwrap_or_else(|| PathBuf::from(&acct.id).join("viber.db"));
        let src_info = inspect_source_file(&db_path_buf);

        let (key_fingerprint, fingerprint_verified, key_scheme) = match &hw_result {
            Ok(hw) => match derive_v3_key(hw, acct) {
                Ok(derived) => (
                    Some(derived.fingerprint),
                    derived.fingerprint_verified,
                    Some(derived.scheme.to_string()),
                ),
                Err(e) => {
                    if first_key_err.is_none() {
                        first_key_err = Some(e.to_string());
                    }
                    (None, false, None)
                }
            },
            Err(e) => {
                if first_key_err.is_none() {
                    first_key_err = Some(e.to_string());
                }
                (None, false, None)
            }
        };

        detected_accounts.push(DetectedAccount {
            id: acct.id.clone(),
            db_path: db_path_buf.to_string_lossy().into_owned(),
            db_exists: src_info.exists,
            db_size_bytes: src_info.db_size_bytes,
            wal_present: src_info.wal_present,
            wal_size_bytes: src_info.wal_size_bytes,
            key_fingerprint,
            fingerprint_verified,
            key_scheme,
        });
    }

    // Also discover any extra account subdirectories containing viber.db not listed in config.db.
    if let Some(ref dir) = base_dir {
        if let Ok(entries) = fs::read_dir(dir) {
            let mut extra_ids: Vec<(String, PathBuf)> = entries
                .filter_map(|e| e.ok())
                .filter_map(|e| {
                    let path = e.path();
                    if !path.is_dir() {
                        return None;
                    }
                    let name = path.file_name()?.to_str()?.to_string();
                    if detected_accounts.iter().any(|a| a.id == name) {
                        return None;
                    }
                    let db = path.join("viber.db");
                    if db.is_file() {
                        Some((name, db))
                    } else {
                        None
                    }
                })
                .collect();
            extra_ids.sort_by(|a, b| a.0.cmp(&b.0));

            for (id, db_path_buf) in extra_ids {
                let src_info = inspect_source_file(&db_path_buf);
                detected_accounts.push(DetectedAccount {
                    id,
                    db_path: db_path_buf.to_string_lossy().into_owned(),
                    db_exists: src_info.exists,
                    db_size_bytes: src_info.db_size_bytes,
                    wal_present: src_info.wal_present,
                    wal_size_bytes: src_info.wal_size_bytes,
                    key_fingerprint: None,
                    fingerprint_verified: false,
                    key_scheme: None,
                });
            }
        }
    }

    let primary = &detected_accounts[0];
    let warning = if !primary.db_exists {
        Some(format!(
            "Account {} found in config.db, but viber.db was not found at expected path",
            primary.id
        ))
    } else if primary.key_fingerprint.is_none() {
        first_key_err
    } else {
        None
    };

    DetectionResult {
        found: primary.db_exists,
        account_id: Some(primary.id.clone()),
        db_path: Some(primary.db_path.clone()),
        db_size_bytes: primary.db_size_bytes,
        wal_present: primary.wal_present,
        wal_size_bytes: primary.wal_size_bytes,
        key_fingerprint: primary.key_fingerprint.clone(),
        fingerprint_verified: primary.fingerprint_verified,
        key_scheme: primary.key_scheme.clone(),
        default_output_path,
        warning,
        accounts: detected_accounts,
    }
}

/// Query real Viber table counts read-only from the decrypted output database.
fn read_viber_table_counts(db_path: &Path) -> Option<TableCounts> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;

    let count_of = |table: &str| -> Option<u64> {
        let sql = format!("SELECT count(*) FROM {table};");
        conn.query_row(&sql, [], |r| r.get::<_, i64>(0))
            .ok()
            .and_then(|v| u64::try_from(v).ok())
    };

    Some(TableCounts {
        chat_info: count_of("ChatInfo"),
        contact: count_of("Contact"),
        events: count_of("Events"),
    })
}

/// Core synchronous decryption handler invoked on a background thread by Tauri IPC
/// and directly by Rust backend E2E integration tests.
pub fn execute_decrypt_impl(request: DecryptRequest) -> Result<DecryptResponse, String> {
    let output_trimmed = request.output_path.trim();
    if output_trimmed.is_empty() {
        return Err("Output path is required.".to_string());
    }
    let output_path = PathBuf::from(output_trimmed);

    let input_path = non_empty_trimmed(request.input_path.as_deref()).map(PathBuf::from);
    if let Some(ref inp) = input_path {
        if paths_refer_to_same_file(inp, &output_path) {
            return Err(
                "Output path cannot be the same as the input database (source is strictly read-only)."
                    .to_string(),
            );
        }
    }

    // Also guard against writing inside ~/.ViberPC/
    if let Ok(viber_dir) = default_viber_dir() {
        if is_inside_dir(&output_path, &viber_dir) {
            return Err(format!(
                "Refusing to write inside '{}' — choose an output path outside ~/.ViberPC/.",
                viber_dir.display()
            ));
        }
    }

    let options = DecryptOptions {
        input: input_path,
        output: output_path,
        hexkey_override: non_empty_trimmed(request.hexkey_override.as_deref()),
        config_db: non_empty_trimmed(request.config_db_override.as_deref()).map(PathBuf::from),
        machine_id_path: non_empty_trimmed(request.machine_id_override.as_deref())
            .map(PathBuf::from),
        account_id: non_empty_trimmed(request.account_id.as_deref()),
        verify: request.verify,
    };

    let report = decrypt_viber_db(&options).map_err(|e| e.to_string())?;

    let table_counts = if report.integrity_verified {
        read_viber_table_counts(&report.output_path)
    } else {
        None
    };

    let integrity_status = if report.integrity_verified {
        "ok".to_string()
    } else {
        "skipped".to_string()
    };

    Ok(DecryptResponse {
        input_path: report.input_path.to_string_lossy().into_owned(),
        output_path: report.output_path.to_string_lossy().into_owned(),
        key_fingerprint: report.key_fingerprint,
        fingerprint_verified: report.fingerprint_verified,
        key_source: report.key_source,
        backend: report.stats.backend.to_string(),
        key_derivation_us: report.key_derivation_time.as_micros() as u64,
        decrypt_ms: report.decrypt_time.as_secs_f64() * 1000.0,
        total_pages: report.stats.total_pages,
        page_size: report.stats.page_size,
        wal_frames_replayed: report.stats.wal_frames_replayed,
        output_bytes: report.stats.output_bytes,
        integrity_verified: report.integrity_verified,
        integrity_status,
        table_counts,
    })
}

fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn is_inside_dir(candidate: &Path, dir: &Path) -> bool {
    let dir_canon = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    if candidate.starts_with(&dir_canon) || candidate.starts_with(dir) {
        return true;
    }
    if let Some(parent) = candidate.parent() {
        if let Ok(parent_canon) = fs::canonicalize(parent) {
            return parent_canon.starts_with(&dir_canon);
        }
    }
    false
}

/// Open the folder containing `file_path` in the system file manager via `xdg-open`.
pub fn open_output_folder_impl(file_path: &str) -> Result<(), String> {
    let p = Path::new(file_path.trim());
    let dir = if p.is_dir() {
        p
    } else {
        p.parent()
            .ok_or_else(|| "Could not determine parent directory.".to_string())?
    };

    if !dir.is_dir() {
        return Err(format!("Directory does not exist: {}", dir.display()));
    }

    Command::new("xdg-open")
        .arg(dir)
        .spawn()
        .map_err(|e| format!("Failed to launch file manager (xdg-open): {e}"))?;

    Ok(())
}

/// Compute default export directory: `~/Downloads/viber_export` (fallback `~/viber_export`).
pub fn compute_default_export_dir() -> String {
    if let Some(home) = std::env::var_os("HOME") {
        let home_dir = PathBuf::from(home);
        let downloads = home_dir.join("Downloads");
        if downloads.is_dir() {
            return downloads
                .join("viber_export")
                .to_string_lossy()
                .into_owned();
        }
        return home_dir
            .join("viber_export")
            .to_string_lossy()
            .into_owned();
    }
    "viber_export".to_string()
}

struct TempExportDir(PathBuf);

impl TempExportDir {
    fn create() -> Result<Self, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "viber-dec-gui-export-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).map_err(|e| format!("Failed to create temp directory: {e}"))?;
        Ok(Self(dir))
    }
}

impl Drop for TempExportDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Core synchronous export handler invoked on a background thread by Tauri IPC
/// and directly by Rust backend E2E integration tests.
pub fn execute_export_impl(request: ExportRequest) -> Result<ExportResponse, String> {
    let out_dir_trimmed = request.out_dir.trim();
    if out_dir_trimmed.is_empty() {
        return Err("Export output folder is required.".to_string());
    }
    let out_dir = PathBuf::from(out_dir_trimmed);

    // Guard against writing inside ~/.ViberPC/
    if let Ok(viber_dir) = default_viber_dir() {
        if is_inside_dir(&out_dir, &viber_dir) {
            return Err(format!(
                "Refusing to export inside '{}' — choose an output folder outside ~/.ViberPC/.",
                viber_dir.display()
            ));
        }
    }

    let mut formats: Vec<ExportFormat> = Vec::new();
    for raw in &request.formats {
        let parsed = ExportFormat::parse_cli(raw).map_err(|e| e.to_string())?;
        for f in parsed {
            if !formats.contains(&f) {
                formats.push(f);
            }
        }
    }
    if formats.is_empty() {
        return Err("Select at least one export format (JSON, CSV, HTML, or XLSX).".to_string());
    }

    let input_path = non_empty_trimmed(request.db_path.as_deref()).map(PathBuf::from);
    let mut _temp_guard: Option<TempExportDir> = None;
    let mut auto_decrypted = false;
    let mut decrypt_ms = None;

    let db_to_export = match &input_path {
        Some(path) if path.is_file() && is_plaintext_sqlite(path).unwrap_or(false) => path.clone(),
        _ => {
            let tmp = TempExportDir::create()?;
            let dec_out = tmp.0.join("viber_decrypted.db");
            let dec_opts = DecryptOptions {
                input: input_path,
                output: dec_out.clone(),
                hexkey_override: non_empty_trimmed(request.hexkey_override.as_deref()),
                config_db: non_empty_trimmed(request.config_db_override.as_deref())
                    .map(PathBuf::from),
                machine_id_path: non_empty_trimmed(request.machine_id_override.as_deref())
                    .map(PathBuf::from),
                account_id: non_empty_trimmed(request.account_id.as_deref()),
                verify: false,
            };
            let dec_report = decrypt_viber_db(&dec_opts).map_err(|e| e.to_string())?;
            auto_decrypted = true;
            decrypt_ms = Some(dec_report.decrypt_time.as_secs_f64() * 1000.0);
            _temp_guard = Some(tmp);
            dec_out
        }
    };

    let export_opts = ExportOptions {
        out_dir: out_dir.clone(),
        formats,
        split: request.split,
        pretty_json: true,
        include_media: request.include_media,
    };

    let report = export_viber_db(&db_to_export, &export_opts).map_err(|e| e.to_string())?;

    Ok(ExportResponse {
        out_dir: report.out_dir.to_string_lossy().into_owned(),
        formats: report
            .formats
            .iter()
            .map(|f| f.as_str().to_string())
            .collect(),
        total_db_events: report.total_db_events,
        exported_events: report.exported_events,
        skipped_events: report.skipped_events,
        chat_count: report.chat_count,
        orphan_event_count: report.orphan_event_count,
        include_media: request.include_media,
        media_full_copied: report.media_full_copied,
        media_thumb_only: report.media_thumb_only,
        media_missing: report.media_missing,
        files_written: report.written_files.len(),
        elapsed_ms: report.elapsed_ms,
        auto_decrypted,
        decrypt_ms,
    })
}
