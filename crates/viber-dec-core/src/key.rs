use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags};
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::Sha256;

use crate::error::{Result, ViberDecError};

const V3_SALT: &str = "0987654321";

/// Account metadata read read-only from `~/.ViberPC/config.db`.
#[derive(Debug, Clone)]
pub struct AccountInfo {
    pub id: String,
    pub timestamp: i64,
    pub activation_version: i64,
    pub origin_number: Option<String>,
    pub expected_key_fingerprint: Option<String>,
    pub expected_hw_fingerprint: Option<String>,
    pub fingerprint_version: Option<String>,
}

/// Derived key bundle with verification status.
#[derive(Debug, Clone)]
pub struct DerivedKey {
    pub account_id: String,
    pub udid: String,
    pub hexkey: String,
    pub fingerprint: String,
    pub expected_fingerprint: Option<String>,
    pub fingerprint_verified: bool,
    pub scheme: &'static str,
}

/// Format bytes as lowercase hexadecimal.
pub fn to_hex_lower(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

/// Format bytes as uppercase hexadecimal.
pub fn to_hex_upper(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode a hexadecimal string (case-insensitive) into raw bytes.
pub fn from_hex(s: &str) -> Result<Vec<u8>> {
    let s = s.trim();
    if s.is_empty() || s.len() % 2 != 0 {
        return Err(ViberDecError::InvalidHexKey(format!(
            "expected non-empty even-length hex string, got {} chars",
            s.len()
        )));
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        let hi = hex_nibble(chunk[0]).ok_or_else(|| {
            ViberDecError::InvalidHexKey(format!("invalid hex byte 0x{:02x}", chunk[0]))
        })?;
        let lo = hex_nibble(chunk[1]).ok_or_else(|| {
            ViberDecError::InvalidHexKey(format!("invalid hex byte 0x{:02x}", chunk[1]))
        })?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Compute the 8-character lowercase SHA-256 fingerprint prefix used by Viber.
pub fn viber_fingerprint(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    to_hex_lower(&digest[..4])
}

/// Derive the v3 Viber SEE 64-char hexkey from machine-id and account info.
pub fn derive_v3_key(hw_raw: &str, account: &AccountInfo) -> Result<DerivedKey> {
    let hw = hw_raw.trim();
    if hw.len() < 30 {
        return Err(ViberDecError::InvalidMachineId(hw.len()));
    }

    let base = if account.activation_version != 1 {
        format!("{}{}", V3_SALT, account.timestamp)
    } else {
        let origin = account.origin_number.as_deref().unwrap_or(&account.id);
        if account.timestamp != 0 {
            format!("{}{}", origin, account.timestamp)
        } else {
            origin.to_string()
        }
    };

    let hw_prefix = &hw[..30];
    let hw_suffix = &hw[hw.len() - 30..];

    let mut sha1_a = Sha1::new();
    sha1_a.update(hw_prefix.as_bytes());
    sha1_a.update(base.as_bytes());
    let h1_full = to_hex_lower(&sha1_a.finalize());
    let h1 = &h1_full[h1_full.len() - 30..];

    let mut sha1_b = Sha1::new();
    sha1_b.update(base.as_bytes());
    sha1_b.update(hw_suffix.as_bytes());
    let h2_full = to_hex_lower(&sha1_b.finalize());
    let h2 = &h2_full[..10];

    let udid = format!("{h1}{h2}");
    let hexkey = to_hex_lower(&Sha256::digest(udid.as_bytes()));
    let fingerprint = viber_fingerprint(&hexkey);

    let fingerprint_verified = match account.expected_key_fingerprint.as_deref() {
        Some(expected) => {
            if !expected.eq_ignore_ascii_case(&fingerprint) {
                return Err(ViberDecError::FingerprintMismatch {
                    derived: fingerprint,
                    expected: expected.to_string(),
                });
            }
            true
        }
        None => false,
    };

    Ok(DerivedKey {
        account_id: account.id.clone(),
        udid,
        hexkey,
        fingerprint,
        expected_fingerprint: account.expected_key_fingerprint.clone(),
        fingerprint_verified,
        scheme: "v3",
    })
}

/// Derive the legacy v1/v2 Viber key: `hex_upper("aes128:" + reverse(username))`.
pub fn derive_legacy_key(linux_username: &str) -> String {
    let rev: String = linux_username.chars().rev().collect();
    let raw = format!("aes128:{rev}");
    to_hex_upper(raw.as_bytes())
}

/// Read `/etc/machine-id` (with fallback to `/var/lib/dbus/machine-id`) or a custom path
/// as a trimmed UTF-8 string.
pub fn read_machine_id(path: Option<&Path>) -> Result<String> {
    if let Some(p) = path {
        return read_machine_id_file(p);
    }
    read_machine_id_from_candidates(&[
        Path::new("/etc/machine-id"),
        Path::new("/var/lib/dbus/machine-id"),
    ])
}

fn read_machine_id_file(p: &Path) -> Result<String> {
    let content = fs::read_to_string(p).map_err(|source| ViberDecError::IoPath {
        path: p.to_path_buf(),
        source,
    })?;
    let trimmed = content.trim().to_string();
    if trimmed.len() < 30 {
        return Err(ViberDecError::InvalidMachineId(trimmed.len()));
    }
    Ok(trimmed)
}

fn read_machine_id_from_candidates(candidates: &[&Path]) -> Result<String> {
    let mut first_err: Option<ViberDecError> = None;
    for &p in candidates {
        match read_machine_id_file(p) {
            Ok(id) => return Ok(id),
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }
    Err(first_err.unwrap_or_else(|| ViberDecError::InvalidMachineId(0)))
}

/// Locate the default `~/.ViberPC` directory.
pub fn default_viber_dir() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").ok_or(ViberDecError::ViberDirNotFound)?;
    let dir = PathBuf::from(home).join(".ViberPC");
    if dir.is_dir() {
        Ok(dir)
    } else {
        Err(ViberDecError::ViberDirNotFound)
    }
}

/// Build a read-only, immutable SQLite URI for `path` so SQLite NEVER writes
/// or creates lock/WAL/SHM files in the source directory.
fn sqlite_ro_immutable_uri(path: &Path) -> String {
    let s = path.to_string_lossy();
    let mut encoded = String::with_capacity(s.len() + 32);
    encoded.push_str("file:");
    for b in s.bytes() {
        match b {
            b'?' => encoded.push_str("%3F"),
            b'#' => encoded.push_str("%23"),
            b'%' => encoded.push_str("%25"),
            _ => encoded.push(b as char),
        }
    }
    encoded.push_str("?mode=ro&immutable=1");
    encoded
}

/// Open `config.db` strictly read-only (`mode=ro&immutable=1`) and list all accounts,
/// ordered with the active / most recent account first.
pub fn read_accounts_from_config(config_db: &Path) -> Result<Vec<AccountInfo>> {
    if !config_db.is_file() {
        return Err(ViberDecError::ConfigDbNotFound(config_db.to_path_buf()));
    }

    let uri = sqlite_ro_immutable_uri(config_db);
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(&uri, flags)?;

    let mut stmt = conn.prepare(
        "SELECT ID, COALESCE(TimeStamp, 0), COALESCE(ActivationVersion, 0) \
         FROM Accounts \
         ORDER BY COALESCE(IsDefault, 0) DESC, COALESCE(IsValid, 0) DESC, COALESCE(TimeStamp, 0) DESC",
    )?;

    let raw_rows: Vec<(String, i64, i64)> = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect::<std::result::Result<Vec<_>, _>>()?;

    if raw_rows.is_empty() {
        return Err(ViberDecError::NoAccountFound);
    }

    let mut accounts = Vec::with_capacity(raw_rows.len());
    for (id, timestamp, activation_version) in raw_rows {
        let origin_number = if activation_version == 1 {
            let key = format!("OriginNumber_{id}");
            conn.query_row(
                "SELECT Value FROM CommonSettings WHERE Title = ?1",
                [&key],
                |r| r.get::<_, String>(0),
            )
            .ok()
        } else {
            None
        };

        let fp_title = format!("DbKeyFingerprints_{id}_viber.db");
        let fp_json: Option<String> = conn
            .query_row(
                "SELECT Value FROM CommonSettings WHERE Title = ?1",
                [&fp_title],
                |r| r.get::<_, String>(0),
            )
            .ok();

        let expected_key_fingerprint = fp_json.as_deref().and_then(|j| extract_json_string(j, "key"));
        let expected_hw_fingerprint = fp_json.as_deref().and_then(|j| extract_json_string(j, "hw"));
        let fingerprint_version = fp_json
            .as_deref()
            .and_then(|j| extract_json_string(j, "version"));

        accounts.push(AccountInfo {
            id,
            timestamp,
            activation_version,
            origin_number,
            expected_key_fingerprint,
            expected_hw_fingerprint,
            fingerprint_version,
        });
    }

    Ok(accounts)
}

/// Open `config.db` strictly read-only (`mode=ro&immutable=1`) and read the active
/// (default / most recent) account.
pub fn read_account_from_config(config_db: &Path) -> Result<AccountInfo> {
    read_account_by_id(config_db, None)
}

/// Open `config.db` strictly read-only and select either a specific account by `ID`
/// or the active (default / most recent) account when `account_id` is `None`.
pub fn read_account_by_id(config_db: &Path, account_id: Option<&str>) -> Result<AccountInfo> {
    let accounts = read_accounts_from_config(config_db)?;
    match account_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(target) => accounts
            .into_iter()
            .find(|a| a.id == target)
            .ok_or_else(|| ViberDecError::AccountNotFound(target.to_string())),
        None => accounts
            .into_iter()
            .next()
            .ok_or(ViberDecError::NoAccountFound),
    }
}

/// Minimal, zero-dependency JSON string field extractor for flat objects like
/// `{"account":"...","hw":"...","key":"01234567","version":"v3"}`.
fn extract_json_string(json: &str, field: &str) -> Option<String> {
    let needle = format!("\"{field}\"");
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after_colon = rest[colon + 1..].trim_start();
    let after_quote = after_colon.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = after_quote.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => {
                if let Some(esc) = chars.next() {
                    out.push(esc);
                }
            }
            _ => out.push(c),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "viber_dec_key_unit_{}_{}_{}",
            std::process::id(),
            nanos,
            name
        ))
    }

    #[test]
    fn test_v3_key_derivation_synthetic_vector() {
        let hw = "0123456789abcdef0123456789abcdef";
        let acct_unverified = AccountInfo {
            id: "15550001111".to_string(),
            timestamp: 1700000000,
            activation_version: 2,
            origin_number: None,
            expected_key_fingerprint: None,
            expected_hw_fingerprint: None,
            fingerprint_version: Some("v3".to_string()),
        };

        let first = derive_v3_key(hw, &acct_unverified).expect("v3 key derivation should succeed");
        assert_eq!(first.udid.len(), 40);
        assert_eq!(first.hexkey.len(), 64);
        assert_eq!(first.fingerprint.len(), 8);
        assert!(!first.fingerprint_verified);

        // Verify deterministic formula directly against independent SHA-1 + SHA-256 steps
        let base = "09876543211700000000";
        let mut s1 = Sha1::new();
        s1.update(&hw.as_bytes()[..30]);
        s1.update(base.as_bytes());
        let h1 = to_hex_lower(&s1.finalize());
        let mut s2 = Sha1::new();
        s2.update(base.as_bytes());
        s2.update(&hw.as_bytes()[hw.len() - 30..]);
        let h2 = to_hex_lower(&s2.finalize());
        let expected_udid = format!("{}{}", &h1[h1.len() - 30..], &h2[..10]);
        let expected_hexkey = to_hex_lower(&Sha256::digest(expected_udid.as_bytes()));
        let expected_fp = viber_fingerprint(&expected_hexkey);

        assert_eq!(first.udid, expected_udid);
        assert_eq!(first.hexkey, expected_hexkey);
        assert_eq!(first.fingerprint, expected_fp);

        // Now verify fingerprint matching succeeds and mismatch fails
        let mut acct_verified = acct_unverified.clone();
        acct_verified.expected_key_fingerprint = Some(expected_fp.clone());
        let second = derive_v3_key(hw, &acct_verified).expect("matching fingerprint should pass");
        assert!(second.fingerprint_verified);

        let mut acct_bad = acct_unverified;
        acct_bad.expected_key_fingerprint = Some("deadbeef".to_string());
        let err = derive_v3_key(hw, &acct_bad).expect_err("wrong fingerprint must fail");
        assert!(matches!(err, ViberDecError::FingerprintMismatch { .. }));
    }

    #[test]
    fn test_machine_id_fallback_candidates() {
        let missing = unique_tmp("missing_machine_id");
        let fallback = unique_tmp("fallback_machine_id");
        let expected = "fedcba9876543210fedcba9876543210";
        fs::write(&fallback, format!("{expected}\n")).unwrap();

        let id = read_machine_id_from_candidates(&[&missing, &fallback])
            .expect("should fall back to second candidate");
        assert_eq!(id, expected);

        let _ = fs::remove_file(&fallback);
    }

    #[test]
    fn test_multi_account_config_ordering_and_selection() {
        let cfg = unique_tmp("multi_config.db");
        {
            let conn = Connection::open(&cfg).unwrap();
            conn.execute_batch(
                "CREATE TABLE Accounts (ID TEXT, TimeStamp INTEGER, ActivationVersion INTEGER, IsDefault INTEGER, IsValid INTEGER);
                 CREATE TABLE CommonSettings (Title TEXT PRIMARY KEY, Value TEXT);
                 INSERT INTO Accounts VALUES ('15550001111', 1700000100, 2, 0, 1);
                 INSERT INTO Accounts VALUES ('15550002222', 1700000200, 2, 1, 1);
                 INSERT INTO Accounts VALUES ('15550003333', 1700000300, 2, 0, 1);",
            )
            .unwrap();
        }

        let accounts = read_accounts_from_config(&cfg).expect("read all accounts");
        assert_eq!(accounts.len(), 3);
        // Active (IsDefault=1) comes first, then most recent TimeStamp
        assert_eq!(accounts[0].id, "15550002222");
        assert_eq!(accounts[1].id, "15550003333");
        assert_eq!(accounts[2].id, "15550001111");

        let default_acct = read_account_from_config(&cfg).unwrap();
        assert_eq!(default_acct.id, "15550002222");

        let chosen = read_account_by_id(&cfg, Some("15550003333")).unwrap();
        assert_eq!(chosen.id, "15550003333");

        let err = read_account_by_id(&cfg, Some("99999999999")).unwrap_err();
        assert!(matches!(err, ViberDecError::AccountNotFound(_)));

        let _ = fs::remove_file(&cfg);
    }

    #[test]
    fn test_json_extractor() {
        let s = r#"{"account":"11223344","hw":"55667788","key":"99aabbcc","version":"v3"}"#;
        assert_eq!(extract_json_string(s, "key").as_deref(), Some("99aabbcc"));
        assert_eq!(extract_json_string(s, "hw").as_deref(), Some("55667788"));
        assert_eq!(extract_json_string(s, "version").as_deref(), Some("v3"));
        assert_eq!(extract_json_string(s, "missing"), None);
    }
}
