pub mod csv_out;
pub mod html;
pub mod json;
pub mod xlsx;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Instant;

use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Result, ViberDecError};

const SQLITE_HEADER_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// Returns `true` if `path` exists and begins with the plaintext SQLite3 header magic.
pub fn is_plaintext_sqlite(path: &Path) -> Result<bool> {
    let mut f = File::open(path).map_err(|source| ViberDecError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    let mut hdr = [0u8; 16];
    let n = f.read(&mut hdr).map_err(|source| ViberDecError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(n == 16 && &hdr == SQLITE_HEADER_MAGIC)
}

/// Supported chat export formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExportFormat {
    Json,
    Csv,
    Html,
    Xlsx,
}

impl ExportFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Csv => "csv",
            Self::Html => "html",
            Self::Xlsx => "xlsx",
        }
    }

    pub fn parse_cli(value: &str) -> Result<Vec<Self>> {
        match value.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(vec![Self::Json]),
            "csv" => Ok(vec![Self::Csv]),
            "html" => Ok(vec![Self::Html]),
            "xlsx" => Ok(vec![Self::Xlsx]),
            "all" => Ok(vec![Self::Json, Self::Csv, Self::Html, Self::Xlsx]),
            other => Err(ViberDecError::Export(format!(
                "unsupported export format '{other}' (expected json, csv, html, xlsx, or all)"
            ))),
        }
    }
}

/// Configuration for exporting a decrypted Viber SQLite database.
#[derive(Debug, Clone)]
pub struct ExportOptions {
    pub out_dir: PathBuf,
    pub formats: Vec<ExportFormat>,
    /// When true, JSON is written as one file per chat + `chats_index.json`.
    /// CSV and HTML always produce per-chat files + an index.
    pub split: bool,
    /// Pretty-print JSON output (defaults to true).
    pub pretty_json: bool,
    /// When true, copy available local media payloads / thumbnails read-only into `<out-dir>/media/`
    /// and link them in HTML, JSON, CSV, and XLSX exports. Defaults to `false`.
    pub include_media: bool,
}

impl ExportOptions {
    pub fn new(out_dir: PathBuf, formats: Vec<ExportFormat>) -> Self {
        Self {
            out_dir,
            formats,
            split: false,
            pretty_json: true,
            include_media: false,
        }
    }
}

/// Resolution status for local media bundled with an exported event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaStatus {
    FullCopied,
    ThumbnailOnly,
    MissingLocal,
}

impl MediaStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FullCopied => "full_copied",
            Self::ThumbnailOnly => "thumbnail_only",
            Self::MissingLocal => "missing_local",
        }
    }
}

/// Reason breakdown for any intentionally skipped events.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SkipReasonCount {
    pub reason: String,
    pub count: u64,
}

/// Per-chat accounting summary included in `ExportReport`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ChatExportSummary {
    pub chat_id: Option<i64>,
    pub name: String,
    pub file_stem: String,
    pub is_group: bool,
    pub is_uncategorized: bool,
    pub event_count: u64,
    pub min_timestamp: Option<i64>,
    pub max_timestamp: Option<i64>,
    pub min_timestamp_utc: Option<String>,
    pub max_timestamp_utc: Option<String>,
}

/// Complete accounting report returned by `export_viber_db`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportReport {
    pub db_path: PathBuf,
    pub out_dir: PathBuf,
    pub formats: Vec<ExportFormat>,
    pub total_db_events: u64,
    pub exported_events: u64,
    pub skipped_events: u64,
    pub skip_reasons: Vec<SkipReasonCount>,
    pub chat_count: usize,
    pub orphan_event_count: u64,
    pub media_full_copied: u64,
    pub media_thumb_only: u64,
    pub media_missing: u64,
    pub chats: Vec<ChatExportSummary>,
    pub written_files: Vec<PathBuf>,
    pub elapsed_ms: f64,
}

/// Reaction attached to an exported event.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportedReaction {
    pub contact_id: Option<i64>,
    pub reactor_name: String,
    pub reaction_code: String,
    pub reaction_label: String,
    pub timestamp_ms: i64,
    pub timestamp_utc: String,
}

/// Single lossless Viber event row.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportedEvent {
    pub event_id: i64,
    pub chat_id: Option<i64>,
    pub timestamp_ms: i64,
    pub timestamp_utc: String,
    pub direction: String,
    pub sender_contact_id: Option<i64>,
    pub sender_name: String,
    pub sender_number: Option<String>,
    pub message_type_code: Option<i64>,
    pub message_type: String,
    pub message_status: Option<i64>,
    pub flags: i64,
    pub token: i64,
    pub body: Option<String>,
    pub payload_path: Option<String>,
    pub thumbnail_path: Option<String>,
    pub duration_ms: i64,
    pub attachment_name: Option<String>,
    pub attachment_ext: Option<String>,
    pub attachment_content_type: Option<String>,
    pub attachment_size: Option<u64>,
    pub media_path: Option<String>,
    pub media_status: Option<MediaStatus>,
    pub call_summary: Option<String>,
    pub reactions: Vec<ExportedReaction>,
    pub raw_info: Option<String>,
}

/// Complete conversation bucket with all its events in chronological order.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportedChat {
    pub chat_id: Option<i64>,
    pub name: String,
    pub file_stem: String,
    pub is_group: bool,
    pub is_uncategorized: bool,
    pub participants: Vec<String>,
    pub event_count: u64,
    pub min_timestamp: Option<i64>,
    pub max_timestamp: Option<i64>,
    pub min_timestamp_utc: Option<String>,
    pub max_timestamp_utc: Option<String>,
    pub events: Vec<ExportedEvent>,
}

/// Full in-memory lossless extraction of a decrypted Viber database.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ViberArchive {
    pub source_db: String,
    pub total_db_events: u64,
    pub exported_events: u64,
    pub orphan_event_count: u64,
    pub chat_count: usize,
    pub chats: Vec<ExportedChat>,
}

#[derive(Debug, Clone)]
struct ContactRecord {
    contact_id: i64,
    name: Option<String>,
    client_name: Option<String>,
    number: Option<String>,
}

impl ContactRecord {
    fn display_name(&self) -> String {
        if let Some(ref n) = self.name {
            let cleaned = strip_bidi_controls(n);
            if !cleaned.is_empty() {
                return cleaned;
            }
        }
        if let Some(ref cn) = self.client_name {
            let cleaned = strip_bidi_controls(cn);
            if !cleaned.is_empty() {
                return cleaned;
            }
        }
        if let Some(ref num) = self.number {
            let cleaned = strip_bidi_controls(num);
            if !cleaned.is_empty() {
                return cleaned;
            }
        }
        format!("Contact#{}", self.contact_id)
    }
}

#[derive(Debug, Clone)]
struct ChatInfoRecord {
    chat_id: i64,
    name: Option<String>,
    flags: i64,
}

/// Strip Unicode bidi isolate/formatting characters that Viber wraps around contact names
/// (e.g., U+2068 FIRST STRONG ISOLATE .. U+2069 POP DIRECTIONAL ISOLATE).
pub fn strip_bidi_controls(input: &str) -> String {
    input
        .chars()
        .filter(|&c| {
            !matches!(
                c,
                '\u{200E}'
                    | '\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2066}'..='\u{2069}'
                    | '\u{FEFF}'
            )
        })
        .collect::<String>()
        .trim()
        .to_string()
}

/// Sanitize a chat or group name for cross-platform (Linux + Windows) filenames.
/// Preserves Unicode letters/digits (including Cyrillic), replaces path separators and
/// reserved filesystem characters, trims dots/spaces, and appends `_<ChatID>` when present.
pub fn sanitize_filename_stem(name: &str, chat_id: Option<i64>) -> String {
    let cleaned = strip_bidi_controls(name);
    let mut stem = String::with_capacity(cleaned.len());
    let mut prev_underscore = false;

    for ch in cleaned.chars() {
        let is_bad = ch.is_control()
            || matches!(
                ch,
                '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\0'
            );
        if is_bad || ch.is_whitespace() {
            if !prev_underscore && !stem.is_empty() {
                stem.push('_');
                prev_underscore = true;
            }
        } else {
            stem.push(ch);
            prev_underscore = false;
        }
    }

    let trimmed = stem.trim_matches(|c: char| c == '_' || c == '.' || c == ' ');
    let truncated: String = trimmed.chars().take(60).collect();
    let mut base = truncated
        .trim_matches(|c: char| c == '_' || c == '.')
        .to_string();

    if base.is_empty() {
        base = match chat_id {
            Some(_) => "Chat".to_string(),
            None => "Uncategorized".to_string(),
        };
    }

    // Avoid Windows reserved device names (CON, PRN, AUX, NUL, COM1..9, LPT1..9)
    let upper = base.to_ascii_uppercase();
    let is_reserved = matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if is_reserved {
        base.insert(0, '_');
    }

    match chat_id {
        Some(id) => format!("{base}_{id}"),
        None => base,
    }
}

/// Sanitize and deduplicate an Excel worksheet name:
/// - Strips `: \ / ? * [ ]`, control chars, and bidi controls
/// - Trims leading/trailing single quotes (`'`) and whitespace
/// - Enforces <= 31 characters (UTF-16 code units, matching Excel's limit)
/// - Deduplicates case-insensitively against `used_lower`.
pub fn sanitize_excel_sheet_name(name: &str, used_lower: &mut HashSet<String>) -> String {
    let cleaned = strip_bidi_controls(name);
    let mut sanitized = String::with_capacity(cleaned.len());
    for ch in cleaned.chars() {
        if ch.is_control() || matches!(ch, ':' | '\\' | '/' | '?' | '*' | '[' | ']') {
            sanitized.push('_');
        } else {
            sanitized.push(ch);
        }
    }
    let mut base = sanitized
        .trim_matches(|c: char| c.is_whitespace() || c == '\'')
        .to_string();
    if base.is_empty() {
        base = "Chat".to_string();
    }

    let candidate = truncate_utf16(&base, 31);
    let candidate_trimmed = candidate.trim_matches('\'').to_string();
    let first = if candidate_trimmed.is_empty() {
        "Chat".to_string()
    } else {
        candidate_trimmed
    };

    if used_lower.insert(first.to_lowercase()) {
        return first;
    }

    for n in 2..=10_000 {
        let suffix = format!("_{n}");
        let max_prefix = 31usize.saturating_sub(suffix.len());
        let prefix = truncate_utf16(&base, max_prefix)
            .trim_end_matches('\'')
            .to_string();
        let next = format!("{prefix}{suffix}");
        if used_lower.insert(next.to_lowercase()) {
            return next;
        }
    }

    let fallback = format!("Sheet_{}", used_lower.len() + 1);
    used_lower.insert(fallback.to_lowercase());
    fallback
}

fn truncate_utf16(s: &str, max_units: usize) -> String {
    let mut out = String::new();
    let mut units = 0usize;
    for ch in s.chars() {
        let ch_units = ch.len_utf16();
        if units + ch_units > max_units {
            break;
        }
        out.push(ch);
        units += ch_units;
    }
    out
}

/// Convert a Unix timestamp (milliseconds if >= 10^10, else seconds) into ISO-8601 UTC string
/// (`YYYY-MM-DDTHH:MM:SS.sssZ`) using Howard Hinnant's civil-from-days algorithm (zero external deps).
pub fn format_timestamp_utc(raw_ts: i64) -> String {
    if raw_ts == 0 {
        return "1970-01-01T00:00:00.000Z".to_string();
    }
    let (secs, millis) = if raw_ts.abs() >= 10_000_000_000 {
        (raw_ts.div_euclid(1000), raw_ts.rem_euclid(1000))
    } else {
        (raw_ts, 0)
    };

    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let second = sod % 60;

    // Civil date from days since 1970-01-01
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

fn map_message_type(code: Option<i64>) -> String {
    match code {
        Some(1) => "text".to_string(),
        Some(2) => "image".to_string(),
        Some(3) => "video".to_string(),
        Some(4) => "sticker".to_string(),
        Some(5) => "rich_media".to_string(),
        Some(6) => "location".to_string(),
        Some(7) => "contact_card".to_string(),
        Some(9) => "url".to_string(),
        Some(10) => "voice_note".to_string(),
        Some(11) => "file".to_string(),
        Some(12) => "gif".to_string(),
        Some(14) => "poll".to_string(),
        Some(80) => "call".to_string(),
        Some(n) if n >= 1000 => format!("system_{n}"),
        Some(n) => format!("type_{n}"),
        None => "unknown".to_string(),
    }
}

fn map_reaction_label(code: &str) -> String {
    match code.trim() {
        "1" => "like".to_string(),
        "2" => "love".to_string(),
        "3" => "lol".to_string(),
        "4" => "wow".to_string(),
        "5" => "sad".to_string(),
        "6" => "angry".to_string(),
        other => format!("reaction_{other}"),
    }
}

#[derive(Debug, Default)]
struct ParsedInfoMetadata {
    attachment_name: Option<String>,
    attachment_ext: Option<String>,
    attachment_content_type: Option<String>,
    attachment_size: Option<u64>,
    file_duration_ms: Option<i64>,
    call_summary: Option<String>,
}

fn parse_info_metadata(info: Option<&str>) -> ParsedInfoMetadata {
    let Some(raw) = info else {
        return ParsedInfoMetadata::default();
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return ParsedInfoMetadata::default();
    };

    let file_info = val.get("fileInfo");

    let attachment_name = file_info
        .and_then(|fi| fi.get("FileName"))
        .and_then(|v| v.as_str())
        .map(strip_bidi_controls)
        .filter(|s| !s.is_empty());

    let attachment_ext = file_info
        .and_then(|fi| fi.get("FileExt"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s.len() <= 12 && s.chars().all(|c| c.is_ascii_alphanumeric()));

    let attachment_content_type = file_info
        .and_then(|fi| fi.get("ContentType"))
        .and_then(|v| v.as_str())
        .map(strip_bidi_controls)
        .filter(|s| !s.is_empty());

    let attachment_size = file_info.and_then(|fi| fi.get("FileSize")).and_then(|v| {
        v.as_u64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
    });

    let file_duration_ms = file_info.and_then(|fi| fi.get("Duration")).and_then(|v| {
        v.as_i64()
            .or_else(|| v.as_f64().map(|f| f.round() as i64))
            .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
    });

    let call_summary = val.get("desktop_info").and_then(|di| {
        let status = di.get("call_status").and_then(|v| v.as_i64())?;
        let call_type = di.get("call_type").and_then(|v| v.as_i64()).unwrap_or(0);
        let kind = match call_type {
            1 => "video call",
            _ => "voice call",
        };
        let status_str = match status {
            1 => "answered",
            2 => "missed",
            3 => "declined",
            6 => "missed/cancelled",
            other => return Some(format!("{kind} (status {other})")),
        };
        Some(format!("{kind} ({status_str})"))
    });

    ParsedInfoMetadata {
        attachment_name,
        attachment_ext,
        attachment_content_type,
        attachment_size,
        file_duration_ms,
        call_summary,
    }
}

/// Extract all events and chats losslessly from a decrypted Viber SQLite database (read-only).
pub fn extract_archive(db_path: &Path) -> Result<ViberArchive> {
    if !db_path.is_file() {
        return Err(ViberDecError::Export(format!(
            "decrypted database not found at '{}'",
            db_path.display()
        )));
    }

    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;

    let total_db_events_i64: i64 =
        conn.query_row("SELECT COUNT(*) FROM Events", [], |r| r.get(0))?;
    let total_db_events = u64::try_from(total_db_events_i64).unwrap_or(0);

    // Load Contact table
    let mut contacts: HashMap<i64, ContactRecord> = HashMap::new();
    {
        let mut stmt =
            conn.prepare("SELECT ContactID, Name, ClientName, Number FROM Contact")?;
        let rows = stmt.query_map([], |r| {
            Ok(ContactRecord {
                contact_id: r.get(0)?,
                name: r.get(1)?,
                client_name: r.get(2)?,
                number: r.get(3)?,
            })
        })?;
        for row in rows {
            let rec = row?;
            contacts.insert(rec.contact_id, rec);
        }
    }

    // Load ChatInfo table
    let mut chat_infos: HashMap<i64, ChatInfoRecord> = HashMap::new();
    {
        let mut stmt = conn.prepare("SELECT ChatID, Name, Flags FROM ChatInfo")?;
        let rows = stmt.query_map([], |r| {
            Ok(ChatInfoRecord {
                chat_id: r.get(0)?,
                name: r.get(1)?,
                flags: r.get::<_, Option<i64>>(2)?.unwrap_or(0),
            })
        })?;
        for row in rows {
            let rec = row?;
            chat_infos.insert(rec.chat_id, rec);
        }
    }

    // Load ChatRelation table
    let mut chat_relations: HashMap<i64, Vec<i64>> = HashMap::new();
    {
        let mut stmt = conn.prepare("SELECT ChatID, ContactID FROM ChatRelation ORDER BY ContactID")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))?;
        for row in rows {
            let (cid, contact_id) = row?;
            chat_relations.entry(cid).or_default().push(contact_id);
        }
    }

    // Identify self ContactID (the ContactID used on Direction = 1 outgoing events, fallback 1)
    let self_contact_id: i64 = conn
        .query_row(
            "SELECT ContactID FROM Events WHERE Direction = 1 AND ContactID IS NOT NULL LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap_or(1);

    // Load Reactions table if present
    let mut reactions_map: HashMap<(i64, i64), Vec<ExportedReaction>> = HashMap::new();
    let has_reactions: bool = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='Reactions'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap_or(0)
        > 0;
    if has_reactions {
        let mut stmt = conn.prepare(
            "SELECT ChatID, MessageToken, ContactID, ReactionType, TimeStamp
             FROM Reactions
             ORDER BY TimeStamp ASC, ReactionID ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Option<i64>>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })?;
        for row in rows {
            let (chat_id, msg_token, contact_id, reaction_code, ts) = row?;
            let reactor_name = contact_id
                .and_then(|id| contacts.get(&id))
                .map(ContactRecord::display_name)
                .unwrap_or_else(|| {
                    contact_id
                        .map(|id| format!("Contact#{id}"))
                        .unwrap_or_else(|| "Unknown".to_string())
                });
            let reaction_label = map_reaction_label(&reaction_code);
            reactions_map
                .entry((chat_id, msg_token))
                .or_default()
                .push(ExportedReaction {
                    contact_id,
                    reactor_name,
                    reaction_code,
                    reaction_label,
                    timestamp_ms: ts,
                    timestamp_utc: format_timestamp_utc(ts),
                });
        }
    }

    // Lossless LEFT JOIN over all Events rows
    let mut grouped: BTreeMap<Option<i64>, Vec<ExportedEvent>> = BTreeMap::new();
    let mut orphan_event_count = 0u64;
    let mut exported_events = 0u64;

    {
        let mut stmt = conn.prepare(
            "SELECT
                e.EventID,
                e.ChatID,
                ci.ChatID AS MatchedChatID,
                e.ContactID,
                e.TimeStamp,
                e.Direction,
                e.MessageType,
                e.MessageStatus,
                e.Flags,
                e.Token,
                e.Body,
                e.PayloadPath,
                e.ThumbnailPath,
                e.Duration,
                e.Info
             FROM Events e
             LEFT JOIN ChatInfo ci ON e.ChatID = ci.ChatID
             LEFT JOIN Contact c ON e.ContactID = c.ContactID
             ORDER BY e.TimeStamp ASC, e.EventID ASC",
        )?;

        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Option<i64>>(1)?,
                r.get::<_, Option<i64>>(2)?,
                r.get::<_, Option<i64>>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, Option<i64>>(6)?,
                r.get::<_, Option<i64>>(7)?,
                r.get::<_, Option<i64>>(8)?.unwrap_or(0),
                r.get::<_, i64>(9)?,
                r.get::<_, Option<String>>(10)?,
                r.get::<_, Option<String>>(11)?,
                r.get::<_, Option<String>>(12)?,
                r.get::<_, Option<i64>>(13)?.unwrap_or(0),
                r.get::<_, Option<String>>(14)?,
            ))
        })?;

        for row in rows {
            let (
                event_id,
                raw_chat_id,
                matched_chat_id,
                contact_id,
                timestamp_ms,
                direction_code,
                message_type_code,
                message_status,
                flags,
                token,
                body,
                payload_path,
                thumbnail_path,
                duration_ms,
                raw_info,
            ) = row?;

            let bucket_chat_id = if matched_chat_id.is_some() {
                matched_chat_id
            } else {
                orphan_event_count += 1;
                None
            };

            let direction = match direction_code {
                1 => "outgoing".to_string(),
                0 => "incoming".to_string(),
                other => format!("direction_{other}"),
            };

            let (sender_name, sender_number) = match contact_id.and_then(|id| contacts.get(&id)) {
                Some(c) => (c.display_name(), c.number.clone()),
                None => {
                    let fallback = if direction_code == 1 {
                        "Me".to_string()
                    } else if let Some(id) = contact_id {
                        format!("Contact#{id}")
                    } else {
                        "Unknown".to_string()
                    };
                    (fallback, None)
                }
            };

            let parsed_info = parse_info_metadata(raw_info.as_deref());
            let effective_duration_ms = if duration_ms > 0 {
                duration_ms
            } else {
                parsed_info.file_duration_ms.unwrap_or(0).max(0)
            };

            let reactions = raw_chat_id
                .and_then(|cid| reactions_map.get(&(cid, token)))
                .cloned()
                .unwrap_or_default();

            let event = ExportedEvent {
                event_id,
                chat_id: raw_chat_id,
                timestamp_ms,
                timestamp_utc: format_timestamp_utc(timestamp_ms),
                direction,
                sender_contact_id: contact_id,
                sender_name,
                sender_number,
                message_type_code,
                message_type: map_message_type(message_type_code),
                message_status,
                flags,
                token,
                body,
                payload_path: payload_path.filter(|s| !s.is_empty()),
                thumbnail_path: thumbnail_path.filter(|s| !s.is_empty()),
                duration_ms: effective_duration_ms,
                attachment_name: parsed_info.attachment_name,
                attachment_ext: parsed_info.attachment_ext,
                attachment_content_type: parsed_info.attachment_content_type,
                attachment_size: parsed_info.attachment_size,
                media_path: None,
                media_status: None,
                call_summary: parsed_info.call_summary,
                reactions,
                raw_info,
            };

            grouped.entry(bucket_chat_id).or_default().push(event);
            exported_events += 1;
        }
    }

    // Build ExportedChat buckets
    let mut chats: Vec<ExportedChat> = Vec::with_capacity(grouped.len());
    for (bucket_chat_id, events) in grouped {
        let min_ts = events.iter().map(|e| e.timestamp_ms).min();
        let max_ts = events.iter().map(|e| e.timestamp_ms).max();
        let event_count = events.len() as u64;

        let (name, is_group, is_uncategorized, participants) = match bucket_chat_id {
            None => {
                let mut parts: Vec<String> = events
                    .iter()
                    .map(|e| e.sender_name.clone())
                    .collect::<HashSet<_>>()
                    .into_iter()
                    .collect();
                parts.sort();
                ("Uncategorized".to_string(), false, true, parts)
            }
            Some(cid) => {
                let ci = chat_infos.get(&cid);
                let rel_ids = chat_relations.get(&cid).cloned().unwrap_or_default();
                let participants: Vec<String> = rel_ids
                    .iter()
                    .filter_map(|id| contacts.get(id).map(ContactRecord::display_name))
                    .collect();

                let explicit_name = ci
                    .and_then(|c| c.name.as_deref())
                    .map(strip_bidi_controls)
                    .filter(|s| !s.is_empty());

                let flags = ci.map(|c| c.flags).unwrap_or(0);
                let is_group = explicit_name.is_some() || (flags & 4 != 0 && rel_ids.len() > 2);

                let resolved_name = if let Some(n) = explicit_name {
                    n
                } else {
                    // 1-on-1 chat: pick the peer contact (not self)
                    let peer_names: Vec<String> = rel_ids
                        .iter()
                        .copied()
                        .filter(|&id| id != self_contact_id)
                        .filter_map(|id| contacts.get(&id).map(ContactRecord::display_name))
                        .collect();
                    if !peer_names.is_empty() {
                        peer_names.join(", ")
                    } else if rel_ids.len() == 1 && rel_ids[0] == self_contact_id {
                        "My Notes".to_string()
                    } else {
                        // Fallback: first non-self sender in events
                        events
                            .iter()
                            .find(|e| e.sender_contact_id != Some(self_contact_id))
                            .map(|e| e.sender_name.clone())
                            .unwrap_or_else(|| format!("Chat_{cid}"))
                    }
                };

                (resolved_name, is_group, false, participants)
            }
        };

        let file_stem = sanitize_filename_stem(&name, bucket_chat_id);
        chats.push(ExportedChat {
            chat_id: bucket_chat_id,
            name,
            file_stem,
            is_group,
            is_uncategorized,
            participants,
            event_count,
            min_timestamp: min_ts,
            max_timestamp: max_ts,
            min_timestamp_utc: min_ts.map(format_timestamp_utc),
            max_timestamp_utc: max_ts.map(format_timestamp_utc),
            events,
        });
    }

    // Sort chats: most recent activity first (then by ChatID), Uncategorized last.
    chats.sort_by(|a, b| {
        a.is_uncategorized
            .cmp(&b.is_uncategorized)
            .then_with(|| b.max_timestamp.cmp(&a.max_timestamp))
            .then_with(|| a.chat_id.cmp(&b.chat_id))
    });

    let chat_count = chats.len();
    Ok(ViberArchive {
        source_db: db_path.to_string_lossy().into_owned(),
        total_db_events,
        exported_events,
        orphan_event_count,
        chat_count,
        chats,
    })
}

fn resolve_local_media_path(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return Some(PathBuf::from(home).join(rest));
        }
    }
    Some(PathBuf::from(trimmed))
}

fn is_media_event(ev: &ExportedEvent) -> bool {
    ev.payload_path.is_some()
        || ev.thumbnail_path.is_some()
        || ev.attachment_name.is_some()
        || ev.attachment_content_type.is_some()
        || matches!(ev.message_type_code, Some(2 | 3 | 10 | 11 | 12))
}

fn sniff_extension(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 8 && &bytes[..8] == b"\x89PNG\r\n\x1a\n" {
        return Some("png");
    }
    if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        return Some("jpg");
    }
    if bytes.len() >= 6 && (&bytes[..6] == b"GIF87a" || &bytes[..6] == b"GIF89a") {
        return Some("gif");
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("webp");
    }
    if bytes.len() >= 4 && &bytes[..4] == b"OggS" {
        return Some("ogg");
    }
    if bytes.len() >= 5 && &bytes[..5] == b"%PDF-" {
        return Some("pdf");
    }
    if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        return Some("mp4");
    }
    if bytes.len() >= 3 && (&bytes[..3] == b"ID3" || (bytes[0] == 0xFF && (bytes[1] & 0xE0) == 0xE0))
    {
        return Some("mp3");
    }
    if bytes.len() >= 6 && &bytes[..6] == b"#!AMR\n" {
        return Some("amr");
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
        return Some("wav");
    }
    None
}

fn sanitize_media_stem(raw: &str) -> String {
    let cleaned = strip_bidi_controls(raw);
    let mut stem = String::with_capacity(cleaned.len());
    let mut prev_underscore = false;
    for ch in cleaned.chars() {
        let is_bad = ch.is_control()
            || matches!(
                ch,
                '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\0'
            );
        if is_bad || ch.is_whitespace() {
            if !prev_underscore && !stem.is_empty() {
                stem.push('_');
                prev_underscore = true;
            }
        } else {
            stem.push(ch);
            prev_underscore = false;
        }
    }
    let trimmed = stem.trim_matches(|c: char| c == '_' || c == '.' || c == ' ');
    let truncated: String = trimmed.chars().take(64).collect();
    truncated
        .trim_matches(|c: char| c == '_' || c == '.')
        .to_string()
}

struct MediaBundleReport {
    full_copied: u64,
    thumb_only: u64,
    missing: u64,
    written_files: Vec<PathBuf>,
}

struct MediaCopier {
    media_dir: PathBuf,
    dir_created: bool,
    by_src_path: HashMap<PathBuf, String>,
    by_sha256: HashMap<String, String>,
    used_names: HashSet<String>,
    written_files: Vec<PathBuf>,
}

impl MediaCopier {
    fn new(out_dir: &Path) -> Self {
        Self {
            media_dir: out_dir.join("media"),
            dir_created: false,
            by_src_path: HashMap::new(),
            by_sha256: HashMap::new(),
            used_names: HashSet::new(),
            written_files: Vec::new(),
        }
    }

    fn copy_readonly(
        &mut self,
        src: &Path,
        attachment_name: Option<&str>,
        attachment_ext: Option<&str>,
        is_thumbnail: bool,
    ) -> Result<String> {
        if let Some(existing) = self.by_src_path.get(src) {
            return Ok(existing.clone());
        }

        // Strictly read-only open; never modifies source file or mtime.
        let mut f = File::open(src).map_err(|source| ViberDecError::IoPath {
            path: src.to_path_buf(),
            source,
        })?;
        let mut bytes = Vec::new();
        f.read_to_end(&mut bytes)
            .map_err(|source| ViberDecError::IoPath {
                path: src.to_path_buf(),
                source,
            })?;

        let digest = Sha256::digest(&bytes);
        let sha_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let hash8 = &sha_hex[..8];

        if let Some(existing) = self.by_sha256.get(&sha_hex) {
            self.by_src_path.insert(src.to_path_buf(), existing.clone());
            return Ok(existing.clone());
        }

        // Determine extension
        let src_ext = src
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && s.len() <= 12 && s.chars().all(|c| c.is_ascii_alphanumeric()));

        let ext = src_ext
            .or_else(|| {
                if is_thumbnail {
                    sniff_extension(&bytes).map(ToOwned::to_owned)
                } else {
                    attachment_ext
                        .map(ToOwned::to_owned)
                        .or_else(|| {
                            attachment_name.and_then(|n| {
                                Path::new(n)
                                    .extension()
                                    .and_then(|e| e.to_str())
                                    .map(|s| s.trim().to_ascii_lowercase())
                                    .filter(|s| {
                                        !s.is_empty()
                                            && s.len() <= 12
                                            && s.chars().all(|c| c.is_ascii_alphanumeric())
                                    })
                            })
                        })
                        .or_else(|| sniff_extension(&bytes).map(ToOwned::to_owned))
                }
            })
            .or_else(|| if is_thumbnail { Some("jpg".to_string()) } else { None });

        // Determine base stem
        let raw_stem = src
            .file_stem()
            .and_then(|s| s.to_str())
            .map(sanitize_media_stem)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                attachment_name
                    .and_then(|n| Path::new(n).file_stem().and_then(|s| s.to_str()))
                    .map(sanitize_media_stem)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| format!("media_{hash8}"));

        let make_name = |stem: &str| match &ext {
            Some(e) => format!("{stem}.{e}"),
            None => stem.to_string(),
        };

        let mut candidate = make_name(&raw_stem);
        if !self.used_names.insert(candidate.to_ascii_lowercase()) {
            let disambig = format!("{raw_stem}_{hash8}");
            candidate = make_name(&disambig);
            if !self.used_names.insert(candidate.to_ascii_lowercase()) {
                let mut idx = 2usize;
                loop {
                    let next = make_name(&format!("{raw_stem}_{hash8}_{idx}"));
                    if self.used_names.insert(next.to_ascii_lowercase()) {
                        candidate = next;
                        break;
                    }
                    idx += 1;
                }
            }
        }

        if !self.dir_created {
            fs::create_dir_all(&self.media_dir).map_err(|source| ViberDecError::IoPath {
                path: self.media_dir.clone(),
                source,
            })?;
            self.dir_created = true;
        }

        let dest_path = self.media_dir.join(&candidate);
        fs::write(&dest_path, &bytes).map_err(|source| ViberDecError::IoPath {
            path: dest_path.clone(),
            source,
        })?;

        self.written_files.push(dest_path);
        self.by_sha256.insert(sha_hex, candidate.clone());
        self.by_src_path.insert(src.to_path_buf(), candidate.clone());

        Ok(candidate)
    }
}

fn bundle_local_media(archive: &mut ViberArchive, out_dir: &Path) -> Result<MediaBundleReport> {
    let mut copier = MediaCopier::new(out_dir);
    let mut full_copied = 0u64;
    let mut thumb_only = 0u64;
    let mut missing = 0u64;

    for chat in &mut archive.chats {
        for ev in &mut chat.events {
            // 1. Prefer PayloadPath if non-empty and exists on disk
            if let Some(ref p) = ev.payload_path {
                if let Some(src) = resolve_local_media_path(p) {
                    if src.is_file() {
                        if let Ok(dest_name) = copier.copy_readonly(
                            &src,
                            ev.attachment_name.as_deref(),
                            ev.attachment_ext.as_deref(),
                            false,
                        ) {
                            ev.media_path = Some(format!("media/{dest_name}"));
                            ev.media_status = Some(MediaStatus::FullCopied);
                            full_copied += 1;
                            continue;
                        }
                    }
                }
            }

            // 2. Fallback to ThumbnailPath if exists on disk
            if let Some(ref t) = ev.thumbnail_path {
                if let Some(src) = resolve_local_media_path(t) {
                    if src.is_file() {
                        if let Ok(dest_name) = copier.copy_readonly(
                            &src,
                            ev.attachment_name.as_deref(),
                            None,
                            true,
                        ) {
                            ev.media_path = Some(format!("media/{dest_name}"));
                            ev.media_status = Some(MediaStatus::ThumbnailOnly);
                            thumb_only += 1;
                            continue;
                        }
                    }
                }
            }

            // 3. Otherwise mark missing_local if this is a media event
            if is_media_event(ev) {
                ev.media_path = None;
                ev.media_status = Some(MediaStatus::MissingLocal);
                missing += 1;
            }
        }
    }

    Ok(MediaBundleReport {
        full_copied,
        thumb_only,
        missing,
        written_files: copier.written_files,
    })
}

/// Export a decrypted Viber SQLite database to one or more formats (JSON, CSV, HTML, XLSX)
/// with strict event completeness accounting.
pub fn export_viber_db(db_path: &Path, options: &ExportOptions) -> Result<ExportReport> {
    if options.formats.is_empty() {
        return Err(ViberDecError::Export(
            "at least one export format must be specified".to_string(),
        ));
    }

    let start = Instant::now();
    let mut archive = extract_archive(db_path)?;

    fs::create_dir_all(&options.out_dir).map_err(|source| ViberDecError::IoPath {
        path: options.out_dir.clone(),
        source,
    })?;

    let mut written_files = Vec::new();
    let (media_full_copied, media_thumb_only, media_missing) = if options.include_media {
        let bundle = bundle_local_media(&mut archive, &options.out_dir)?;
        written_files.extend(bundle.written_files);
        (bundle.full_copied, bundle.thumb_only, bundle.missing)
    } else {
        (0, 0, 0)
    };

    // Deduplicate requested formats while preserving order
    let mut formats = Vec::new();
    for &f in &options.formats {
        if !formats.contains(&f) {
            formats.push(f);
        }
    }

    let multi_format = formats.len() > 1;

    for &fmt in &formats {
        match fmt {
            ExportFormat::Json => {
                let target_dir = if multi_format && options.split {
                    options.out_dir.join("json")
                } else {
                    options.out_dir.clone()
                };
                written_files.extend(json::write_json(
                    &archive,
                    &target_dir,
                    options.split,
                    options.pretty_json,
                )?);
            }
            ExportFormat::Csv => {
                let target_dir = if multi_format {
                    options.out_dir.join("csv")
                } else {
                    options.out_dir.clone()
                };
                written_files.extend(csv_out::write_csv(&archive, &target_dir)?);
            }
            ExportFormat::Html => {
                let (target_dir, media_prefix) = if multi_format {
                    (options.out_dir.join("html"), "../")
                } else {
                    (options.out_dir.clone(), "")
                };
                written_files.extend(html::write_html(&archive, &target_dir, media_prefix)?);
            }
            ExportFormat::Xlsx => {
                let xlsx_path = options.out_dir.join("viber_archive.xlsx");
                xlsx::write_xlsx(&archive, &xlsx_path)?;
                written_files.push(xlsx_path);
            }
        }
    }

    let chats: Vec<ChatExportSummary> = archive
        .chats
        .iter()
        .map(|c| ChatExportSummary {
            chat_id: c.chat_id,
            name: c.name.clone(),
            file_stem: c.file_stem.clone(),
            is_group: c.is_group,
            is_uncategorized: c.is_uncategorized,
            event_count: c.event_count,
            min_timestamp: c.min_timestamp,
            max_timestamp: c.max_timestamp,
            min_timestamp_utc: c.min_timestamp_utc.clone(),
            max_timestamp_utc: c.max_timestamp_utc.clone(),
        })
        .collect();

    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;

    Ok(ExportReport {
        db_path: db_path.to_path_buf(),
        out_dir: options.out_dir.clone(),
        formats,
        total_db_events: archive.total_db_events,
        exported_events: archive.exported_events,
        skipped_events: 0,
        skip_reasons: Vec::new(),
        chat_count: archive.chat_count,
        orphan_event_count: archive.orphan_event_count,
        media_full_copied,
        media_thumb_only,
        media_missing,
        chats,
        written_files,
        elapsed_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bidi_stripping_removes_viber_isolates() {
        let raw = "\u{2068}Антоан\u{2069}";
        assert_eq!(strip_bidi_controls(raw), "Антоан");
    }

    #[test]
    fn filename_sanitization_handles_cyrillic_and_special_chars() {
        assert_eq!(
            sanitize_filename_stem("12\"а\" организационни/въпроси: тест?", Some(6)),
            "12_а_организационни_въпроси_тест_6"
        );
        assert_eq!(sanitize_filename_stem("CON", Some(9)), "_CON_9");
        assert_eq!(sanitize_filename_stem("///", None), "Uncategorized");
    }

    #[test]
    fn excel_sheet_name_sanitizes_truncates_and_deduplicates() {
        let mut used = HashSet::new();
        let a = sanitize_excel_sheet_name("Chat: A/B\\C?*[1] very long group name here!", &mut used);
        assert!(a.encode_utf16().count() <= 31);
        assert!(!a.chars().any(|c| matches!(c, ':' | '\\' | '/' | '?' | '*' | '[' | ']')));

        let b = sanitize_excel_sheet_name("Chat: A/B\\C?*[1] very long group name here!", &mut used);
        assert!(b.encode_utf16().count() <= 31);
        assert_ne!(a.to_lowercase(), b.to_lowercase());
        assert!(b.ends_with("_2"));
    }

    #[test]
    fn timestamp_formatting_handles_ms_and_seconds() {
        assert_eq!(format_timestamp_utc(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(format_timestamp_utc(1_700_000_000_123), "2023-11-14T22:13:20.123Z");
        assert_eq!(format_timestamp_utc(1_700_000_000), "2023-11-14T22:13:20.000Z");
    }
}
