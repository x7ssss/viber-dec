use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::{Aes128, Aes256};

use crate::error::{Result, ViberDecError};
use crate::key::from_hex;

const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const WAL_MAGIC_LE: u32 = 0x377f_0682;
const WAL_MAGIC_BE: u32 = 0x377f_0683;
const WAL_FORMAT_VERSION: u32 = 3_007_000;
const WAL_HEADER_SIZE: usize = 32;
const WAL_FRAME_HEADER_SIZE: usize = 24;

/// SEE cipher engine (matches `/opt/viber/plugins/sqldrivers/libqsqlite.so` `FUN_0012a3a0`).
pub enum SeeCipher {
    Aes128Ofb(Aes128),
    Aes256Ofb(Aes256),
}

impl SeeCipher {
    /// Construct a SEE cipher from a `PRAGMA hexkey` string, matching `libqsqlite.so`:
    /// - Prefix `aes128:` -> AES-128-OFB (16-byte key, tiled if shorter)
    /// - Prefix `aes256:` -> AES-256-OFB (32-byte key, tiled if shorter)
    /// - No prefix (standard Viber v3 64-hex key) -> default Cipher ID 1 (`aes128ofb`),
    ///   using the first 16 bytes of the decoded key.
    pub fn from_hexkey(hexkey: &str) -> Result<Self> {
        let raw = from_hex(hexkey)?;
        if raw.is_empty() {
            return Err(ViberDecError::InvalidHexKey("key is empty".to_string()));
        }

        if raw.len() > 7 && raw.starts_with(b"aes256:") {
            let key = tile_key::<32>(&raw[7..]);
            Ok(Self::Aes256Ofb(Aes256::new_from_slice(&key).expect("32-byte key")))
        } else if raw.len() > 7 && raw.starts_with(b"aes128:") {
            let key = tile_key::<16>(&raw[7..]);
            Ok(Self::Aes128Ofb(Aes128::new_from_slice(&key).expect("16-byte key")))
        } else {
            let key = tile_key::<16>(&raw);
            Ok(Self::Aes128Ofb(Aes128::new_from_slice(&key).expect("16-byte key")))
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Aes128Ofb(_) => "pure-rust-see (AES-128-OFB)",
            Self::Aes256Ofb(_) => "pure-rust-see (AES-256-OFB)",
        }
    }

    #[inline]
    fn encrypt_block(&self, block: &mut [u8; 16]) {
        let ga = aes::cipher::generic_array::GenericArray::from_mut_slice(block);
        match self {
            Self::Aes128Ofb(c) => c.encrypt_block(ga),
            Self::Aes256Ofb(c) => c.encrypt_block(ga),
        }
    }

    /// Decrypt a single SEE-encrypted page in-place (`pgno` is 1-based).
    ///
    /// Matches `FUN_0014e390` in `libqsqlite.so`:
    /// - `IV = pgno.to_le_bytes() || page[n_data..n_data+n_reserve]` (zero-padded to 16 bytes)
    /// - OFB keystream XOR over `page[0..n_data]`
    /// - Page 1 bytes `16..24` are unencrypted plaintext on disk; preserved verbatim,
    ///   then bytes `18..20` are switched to `0x01, 0x01` (`DELETE` journal mode).
    /// - Reserved trailer `page[n_data..page_size]` is zeroed.
    pub fn decrypt_page_in_place(&self, page: &mut [u8], pgno: u32, n_reserve: usize) {
        let n_data = page.len() - n_reserve;

        // Save Page 1 plaintext header slice [16..24] before XORing.
        let mut p1_plain = [0u8; 8];
        if pgno == 1 {
            p1_plain.copy_from_slice(&page[16..24]);
        }

        // Build 16-byte IV: 4-byte LE pgno + up to 12 bytes of reserved trailer.
        let mut state = [0u8; 16];
        state[0..4].copy_from_slice(&pgno.to_le_bytes());
        let copy_len = n_reserve.min(12);
        state[4..4 + copy_len].copy_from_slice(&page[n_data..n_data + copy_len]);

        // Stream OFB keystream directly in 16-byte chunks with zero heap allocations.
        let mut offset = 0;
        while offset < n_data {
            self.encrypt_block(&mut state);
            let chunk_len = (n_data - offset).min(16);
            for i in 0..chunk_len {
                page[offset + i] ^= state[i];
            }
            offset += chunk_len;
        }

        // Clear reserved trailer (keeping header byte 20 intact so B-tree offsets remain valid).
        page[n_data..].fill(0);

        if pgno == 1 {
            page[16..24].copy_from_slice(&p1_plain);
            // Switch from WAL (0x02, 0x02) to legacy DELETE journal mode (0x01, 0x01)
            // so sqlite3 / ViberDBViewer open the single output file cleanly.
            page[18] = 0x01;
            page[19] = 0x01;
        }
    }

    /// Encrypt a single plaintext SQLite page in-place using SEE AES-OFB (`pgno` is 1-based).
    ///
    /// Writes `nonce[..n_reserve]` into the reserved trailer `page[n_data..page_size]`,
    /// XORs `page[0..n_data]` with the OFB keystream, and preserves Page 1 bytes `16..24`
    /// in plaintext (matching SQLite SEE on-disk layout).
    pub fn encrypt_page_in_place(
        &self,
        page: &mut [u8],
        pgno: u32,
        n_reserve: usize,
        nonce: &[u8],
    ) {
        let n_data = page.len() - n_reserve;
        let mut p1_plain = [0u8; 8];
        if pgno == 1 {
            p1_plain.copy_from_slice(&page[16..24]);
        }

        page[n_data..].fill(0);
        let copy_len = n_reserve.min(12).min(nonce.len());
        page[n_data..n_data + copy_len].copy_from_slice(&nonce[..copy_len]);

        let mut state = [0u8; 16];
        state[0..4].copy_from_slice(&pgno.to_le_bytes());
        state[4..4 + copy_len].copy_from_slice(&nonce[..copy_len]);

        let mut offset = 0;
        while offset < n_data {
            self.encrypt_block(&mut state);
            let chunk_len = (n_data - offset).min(16);
            for i in 0..chunk_len {
                page[offset + i] ^= state[i];
            }
            offset += chunk_len;
        }

        if pgno == 1 {
            page[16..24].copy_from_slice(&p1_plain);
        }
    }
}

fn tile_key<const N: usize>(src: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = src[i % src.len()];
    }
    out
}

/// Statistics returned after a successful SEE decryption.
#[derive(Debug, Clone)]
pub struct DecryptStats {
    pub page_size: usize,
    pub reserved_bytes: usize,
    pub total_pages: u32,
    pub wal_frames_replayed: usize,
    pub output_bytes: u64,
    pub backend: &'static str,
}

/// Parse page size and reserved bytes from Page 1's plaintext bytes `16..24`.
fn parse_header_geometry(page1_prefix: &[u8]) -> Result<(usize, usize)> {
    if page1_prefix.len() < 24 {
        return Err(ViberDecError::CorruptedDatabase(
            "database file is smaller than 24 bytes".to_string(),
        ));
    }

    let raw_pgsz = u16::from_be_bytes([page1_prefix[16], page1_prefix[17]]) as usize;
    let page_size = if raw_pgsz == 1 { 65536 } else { raw_pgsz };

    if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
        return Err(ViberDecError::CorruptedDatabase(format!(
            "invalid SQLite page size {page_size} in header"
        )));
    }

    let n_reserve = page1_prefix[20] as usize;
    if n_reserve == 0 || n_reserve > 12 || n_reserve >= page_size {
        return Err(ViberDecError::CorruptedDatabase(format!(
            "unsupported SEE reserved space {n_reserve} bytes (expected 1..=12)"
        )));
    }

    Ok((page_size, n_reserve))
}

/// SQLite WAL cumulative checksum (`walChecksumBytes`).
#[inline]
fn wal_checksum(data: &[u8], init: (u32, u32), big_endian: bool) -> (u32, u32) {
    let mut s0 = init.0;
    let mut s1 = init.1;
    for chunk in data.chunks_exact(8) {
        let (x0, x1) = if big_endian {
            (
                u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
                u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            )
        } else {
            (
                u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
                u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            )
        };
        s0 = s0.wrapping_add(x0).wrapping_add(s1);
        s1 = s1.wrapping_add(x1).wrapping_add(s0);
    }
    (s0, s1)
}

struct WalOverlay {
    file: File,
    committed_pages: HashMap<u32, u64>, // pgno -> byte offset of page payload in WAL file
    final_db_pages: Option<u32>,
    replayed_frames: usize,
}

/// Parse and validate committed frames from a staged `-wal` file without loading
/// the entire WAL into memory.
fn index_wal_file(wal_path: &Path, expected_page_size: usize) -> Result<Option<WalOverlay>> {
    let mut file = File::open(wal_path).map_err(|source| ViberDecError::IoPath {
        path: wal_path.to_path_buf(),
        source,
    })?;
    let wal_len = file.metadata()?.len();
    if wal_len < WAL_HEADER_SIZE as u64 {
        return Ok(None);
    }

    let mut hdr = [0u8; WAL_HEADER_SIZE];
    file.read_exact(&mut hdr)?;

    let magic = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let big_endian = match magic {
        WAL_MAGIC_LE => false,
        WAL_MAGIC_BE => true,
        _ => return Ok(None),
    };

    let format = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    let wal_pgsz = u32::from_be_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]) as usize;
    if format != WAL_FORMAT_VERSION || wal_pgsz != expected_page_size {
        return Ok(None);
    }

    let salt1 = u32::from_be_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    let salt2 = u32::from_be_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]);
    let hdr_c1 = u32::from_be_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]);
    let hdr_c2 = u32::from_be_bytes([hdr[28], hdr[29], hdr[30], hdr[31]]);

    let mut running_cksum = wal_checksum(&hdr[0..24], (0, 0), big_endian);
    if running_cksum != (hdr_c1, hdr_c2) {
        return Ok(None);
    }

    let frame_size = (WAL_FRAME_HEADER_SIZE + expected_page_size) as u64;
    let mut offset = WAL_HEADER_SIZE as u64;
    let mut fhdr = [0u8; WAL_FRAME_HEADER_SIZE];
    let mut page_buf = vec![0u8; expected_page_size];

    let mut committed_pages: HashMap<u32, u64> = HashMap::new();
    let mut pending_tx: Vec<(u32, u64)> = Vec::new();
    let mut final_db_pages: Option<u32> = None;
    let mut replayed_frames: usize = 0;

    while offset + frame_size <= wal_len {
        file.read_exact(&mut fhdr)?;
        let pgno = u32::from_be_bytes([fhdr[0], fhdr[1], fhdr[2], fhdr[3]]);
        let db_size = u32::from_be_bytes([fhdr[4], fhdr[5], fhdr[6], fhdr[7]]);
        let f_salt1 = u32::from_be_bytes([fhdr[8], fhdr[9], fhdr[10], fhdr[11]]);
        let f_salt2 = u32::from_be_bytes([fhdr[12], fhdr[13], fhdr[14], fhdr[15]]);
        let f_c1 = u32::from_be_bytes([fhdr[16], fhdr[17], fhdr[18], fhdr[19]]);
        let f_c2 = u32::from_be_bytes([fhdr[20], fhdr[21], fhdr[22], fhdr[23]]);

        if f_salt1 != salt1 || f_salt2 != salt2 || pgno == 0 {
            break;
        }

        let payload_offset = offset + WAL_FRAME_HEADER_SIZE as u64;
        file.read_exact(&mut page_buf)?;

        let cksum = wal_checksum(&fhdr[0..8], running_cksum, big_endian);
        let cksum = wal_checksum(&page_buf, cksum, big_endian);
        if cksum != (f_c1, f_c2) {
            break;
        }
        running_cksum = cksum;

        pending_tx.push((pgno, payload_offset));
        if db_size > 0 {
            for (p, off) in pending_tx.drain(..) {
                committed_pages.insert(p, off);
                replayed_frames += 1;
            }
            final_db_pages = Some(db_size);
        }

        offset += frame_size;
    }

    if let Some(max_pages) = final_db_pages {
        committed_pages.retain(|&pgno, _| pgno <= max_pages);
    }

    if committed_pages.is_empty() && final_db_pages.is_none() {
        return Ok(None);
    }

    Ok(Some(WalOverlay {
        file,
        committed_pages,
        final_db_pages,
        replayed_frames,
    }))
}

/// Decrypt a staged SEE database (with optional staged `-wal` replay) into `output_path`.
pub fn decrypt_staged_database(
    staged_db: &Path,
    staged_wal: Option<&Path>,
    output_path: &Path,
    cipher: &SeeCipher,
) -> Result<DecryptStats> {
    let mut db_file = File::open(staged_db).map_err(|source| ViberDecError::IoPath {
        path: staged_db.to_path_buf(),
        source,
    })?;
    let db_len = db_file.metadata()?.len();
    if db_len < 100 {
        return Err(ViberDecError::CorruptedDatabase(format!(
            "database file is too small ({db_len} bytes)"
        )));
    }

    let mut prefix = [0u8; 24];
    db_file.read_exact(&mut prefix)?;
    if &prefix[0..16] == SQLITE_MAGIC {
        return Err(ViberDecError::AlreadyDecrypted(staged_db.to_path_buf()));
    }

    let (page_size, n_reserve) = parse_header_geometry(&prefix)?;
    if db_len % (page_size as u64) != 0 {
        return Err(ViberDecError::CorruptedDatabase(format!(
            "file size {db_len} is not a multiple of page size {page_size}"
        )));
    }

    let base_pages = (db_len / page_size as u64) as u32;
    let mut wal_overlay = match staged_wal {
        Some(wp) => index_wal_file(wp, page_size)?,
        None => None,
    };

    let total_pages = wal_overlay
        .as_ref()
        .and_then(|w| w.final_db_pages)
        .unwrap_or(base_pages);

    if total_pages == 0 {
        return Err(ViberDecError::CorruptedDatabase(
            "database has 0 pages".to_string(),
        ));
    }

    // Read & verify Page 1 BEFORE creating/truncating the output file.
    let mut page_buf = vec![0u8; page_size];
    read_logical_page(1, page_size, &mut db_file, wal_overlay.as_mut(), &mut page_buf)?;
    cipher.decrypt_page_in_place(&mut page_buf, 1, n_reserve);

    if &page_buf[0..16] != SQLITE_MAGIC {
        return Err(ViberDecError::WrongKey);
    }

    // Open output file and write decrypted Page 1, then stream Pages 2..=total_pages.
    let out_file = File::create(output_path).map_err(|source| ViberDecError::IoPath {
        path: output_path.to_path_buf(),
        source,
    })?;
    let mut writer = BufWriter::with_capacity(64 * 1024, out_file);
    writer.write_all(&page_buf)?;

    if wal_overlay.is_none() {
        // Fast sequential streaming path when no WAL frames need overlay.
        db_file.seek(SeekFrom::Start(page_size as u64))?;
        let mut reader = BufReader::with_capacity(64 * 1024, db_file);
        for pgno in 2..=total_pages {
            reader.read_exact(&mut page_buf)?;
            cipher.decrypt_page_in_place(&mut page_buf, pgno, n_reserve);
            writer.write_all(&page_buf)?;
        }
    } else {
        for pgno in 2..=total_pages {
            read_logical_page(
                pgno,
                page_size,
                &mut db_file,
                wal_overlay.as_mut(),
                &mut page_buf,
            )?;
            cipher.decrypt_page_in_place(&mut page_buf, pgno, n_reserve);
            writer.write_all(&page_buf)?;
        }
    }

    writer.flush()?;

    let wal_frames_replayed = wal_overlay.as_ref().map_or(0, |w| w.replayed_frames);
    let output_bytes = (total_pages as u64) * (page_size as u64);

    Ok(DecryptStats {
        page_size,
        reserved_bytes: n_reserve,
        total_pages,
        wal_frames_replayed,
        output_bytes,
        backend: cipher.name(),
    })
}

fn read_logical_page(
    pgno: u32,
    page_size: usize,
    db_file: &mut File,
    wal_overlay: Option<&mut WalOverlay>,
    buf: &mut [u8],
) -> Result<()> {
    if let Some(wal) = wal_overlay
        && let Some(&wal_off) = wal.committed_pages.get(&pgno)
    {
        wal.file.seek(SeekFrom::Start(wal_off))?;
        wal.file.read_exact(buf)?;
        return Ok(());
    }
    let db_off = ((pgno as u64) - 1) * (page_size as u64);
    db_file.seek(SeekFrom::Start(db_off))?;
    db_file.read_exact(buf)?;
    Ok(())
}
