use std::fs::{self, File};
use std::io::BufWriter;
use std::path::{Path, PathBuf};

use crate::error::{Result, ViberDecError};
use crate::export::{ExportedEvent, ViberArchive};

pub fn format_reactions_compact(event: &ExportedEvent) -> String {
    if event.reactions.is_empty() {
        return String::new();
    }
    event
        .reactions
        .iter()
        .map(|r| format!("{}:{}", r.reactor_name, r.reaction_label))
        .collect::<Vec<_>>()
        .join("; ")
}

pub fn write_csv(archive: &ViberArchive, out_dir: &Path) -> Result<Vec<PathBuf>> {
    fs::create_dir_all(out_dir).map_err(|source| ViberDecError::IoPath {
        path: out_dir.to_path_buf(),
        source,
    })?;

    let mut written = Vec::with_capacity(archive.chats.len() + 1);

    // 1. Write chats_index.csv
    let index_path = out_dir.join("chats_index.csv");
    {
        let file = File::create(&index_path).map_err(|source| ViberDecError::IoPath {
            path: index_path.clone(),
            source,
        })?;
        let mut wtr = csv::Writer::from_writer(BufWriter::new(file));
        wtr.write_record([
            "chat_id",
            "name",
            "file",
            "is_group",
            "is_uncategorized",
            "event_count",
            "min_timestamp_ms",
            "max_timestamp_ms",
            "min_timestamp_utc",
            "max_timestamp_utc",
        ])?;

        for chat in &archive.chats {
            let filename = format!("{}.csv", chat.file_stem);
            wtr.write_record([
                chat.chat_id.map(|id| id.to_string()).unwrap_or_default(),
                chat.name.clone(),
                filename,
                chat.is_group.to_string(),
                chat.is_uncategorized.to_string(),
                chat.event_count.to_string(),
                chat.min_timestamp
                    .map(|t| t.to_string())
                    .unwrap_or_default(),
                chat.max_timestamp
                    .map(|t| t.to_string())
                    .unwrap_or_default(),
                chat.min_timestamp_utc.clone().unwrap_or_default(),
                chat.max_timestamp_utc.clone().unwrap_or_default(),
            ])?;
        }
        wtr.flush()?;
    }
    written.push(index_path);

    // 2. Write one CSV per chat
    for chat in &archive.chats {
        let filename = format!("{}.csv", chat.file_stem);
        let path = out_dir.join(&filename);
        let file = File::create(&path).map_err(|source| ViberDecError::IoPath {
            path: path.clone(),
            source,
        })?;
        let mut wtr = csv::Writer::from_writer(BufWriter::new(file));

        wtr.write_record([
            "event_id",
            "chat_id",
            "timestamp_ms",
            "timestamp_utc",
            "direction",
            "sender_contact_id",
            "sender_name",
            "sender_number",
            "message_type",
            "message_type_code",
            "body",
            "attachment_name",
            "attachment_content_type",
            "attachment_size",
            "payload_path",
            "media_path",
            "media_status",
            "duration_ms",
            "call_summary",
            "reactions",
        ])?;

        for ev in &chat.events {
            wtr.write_record([
                ev.event_id.to_string(),
                ev.chat_id.map(|id| id.to_string()).unwrap_or_default(),
                ev.timestamp_ms.to_string(),
                ev.timestamp_utc.clone(),
                ev.direction.clone(),
                ev.sender_contact_id
                    .map(|id| id.to_string())
                    .unwrap_or_default(),
                ev.sender_name.clone(),
                ev.sender_number.clone().unwrap_or_default(),
                ev.message_type.clone(),
                ev.message_type_code
                    .map(|c| c.to_string())
                    .unwrap_or_default(),
                ev.body.clone().unwrap_or_default(),
                ev.attachment_name.clone().unwrap_or_default(),
                ev.attachment_content_type.clone().unwrap_or_default(),
                ev.attachment_size
                    .map(|s| s.to_string())
                    .unwrap_or_default(),
                ev.payload_path.clone().unwrap_or_default(),
                ev.media_path.clone().unwrap_or_default(),
                ev.media_status
                    .map(|s| s.as_str().to_string())
                    .unwrap_or_default(),
                if ev.duration_ms > 0 {
                    ev.duration_ms.to_string()
                } else {
                    String::new()
                },
                ev.call_summary.clone().unwrap_or_default(),
                format_reactions_compact(ev),
            ])?;
        }
        wtr.flush()?;
        written.push(path);
    }

    Ok(written)
}
