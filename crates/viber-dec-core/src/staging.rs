use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{Result, ViberDecError};

static STAGING_COUNTER: AtomicU64 = AtomicU64::new(0);

/// RAII temporary staging directory that safely copies `viber.db` plus any
/// sibling `-wal` / `-shm` files so the source directory is never modified.
/// Automatically removes the staging directory on drop (both success and error).
#[derive(Debug)]
pub struct StagedDb {
    temp_dir: PathBuf,
    pub db_path: PathBuf,
    pub wal_path: Option<PathBuf>,
    pub shm_path: Option<PathBuf>,
}

impl StagedDb {
    pub fn stage(source_db: &Path) -> Result<Self> {
        if !source_db.is_file() {
            return Err(ViberDecError::IoPath {
                path: source_db.to_path_buf(),
                source: std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "input database file does not exist",
                ),
            });
        }

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = STAGING_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let temp_dir = std::env::temp_dir().join(format!("viber-dec-{pid}-{nanos}-{seq}"));

        fs::create_dir_all(&temp_dir).map_err(|source| ViberDecError::IoPath {
            path: temp_dir.clone(),
            source,
        })?;

        let mut staged = Self {
            db_path: temp_dir.join("viber.db"),
            wal_path: None,
            shm_path: None,
            temp_dir,
        };

        fs::copy(source_db, &staged.db_path).map_err(|source| ViberDecError::IoPath {
            path: source_db.to_path_buf(),
            source,
        })?;

        let src_wal = append_suffix(source_db, "-wal");
        if src_wal.is_file() {
            let dst_wal = staged.temp_dir.join("viber.db-wal");
            fs::copy(&src_wal, &dst_wal).map_err(|source| ViberDecError::IoPath {
                path: src_wal,
                source,
            })?;
            staged.wal_path = Some(dst_wal);
        }

        let src_shm = append_suffix(source_db, "-shm");
        if src_shm.is_file() {
            let dst_shm = staged.temp_dir.join("viber.db-shm");
            fs::copy(&src_shm, &dst_shm).map_err(|source| ViberDecError::IoPath {
                path: src_shm,
                source,
            })?;
            staged.shm_path = Some(dst_shm);
        }

        Ok(staged)
    }

    pub fn temp_dir(&self) -> &Path {
        &self.temp_dir
    }
}

impl Drop for StagedDb {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.temp_dir);
    }
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}
