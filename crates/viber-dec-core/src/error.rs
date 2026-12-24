use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ViberDecError {
    #[error("I/O error at '{path}': {source}")]
    IoPath {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("could not locate Viber data directory (expected ~/.ViberPC)")]
    ViberDirNotFound,

    #[error("config.db not found at '{0}'")]
    ConfigDbNotFound(PathBuf),

    #[error("no account row found in config.db Accounts table")]
    NoAccountFound,

    #[error("account '{0}' not found in config.db Accounts table")]
    AccountNotFound(String),

    #[error("invalid machine-id: expected at least 30 characters, got {0}")]
    InvalidMachineId(usize),

    #[error("invalid hex key: {0}")]
    InvalidHexKey(String),

    #[error("key fingerprint mismatch: derived '{derived}', expected '{expected}' from config.db")]
    FingerprintMismatch { derived: String, expected: String },

    #[error("input file '{0}' is already an unencrypted SQLite3 database")]
    AlreadyDecrypted(PathBuf),

    #[error("corrupted or truncated database: {0}")]
    CorruptedDatabase(String),

    #[error("decryption failed (wrong key or unsupported SEE cipher): page 1 did not decrypt to a valid SQLite3 header")]
    WrongKey,

    #[error("integrity check failed: {0}")]
    IntegrityCheckFailed(String),

    #[error("export failed: {0}")]
    Export(String),
}

impl From<csv::Error> for ViberDecError {
    fn from(err: csv::Error) -> Self {
        Self::Export(format!("CSV error: {err}"))
    }
}

impl From<serde_json::Error> for ViberDecError {
    fn from(err: serde_json::Error) -> Self {
        Self::Export(format!("JSON error: {err}"))
    }
}

impl From<rust_xlsxwriter::XlsxError> for ViberDecError {
    fn from(err: rust_xlsxwriter::XlsxError) -> Self {
        Self::Export(format!("XLSX error: {err}"))
    }
}

pub type Result<T> = std::result::Result<T, ViberDecError>;
