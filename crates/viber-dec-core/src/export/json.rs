use std::fs::{self, File};
use std::io::BufWriter;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::error::{Result, ViberDecError};
use crate::export::ViberArchive;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SplitChatIndexEntry<'a> {
    chat_id: Option<i64>,
    name: &'a str,
    file: String,
    is_group: bool,
    is_uncategorized: bool,
    event_count: u64,
    min_timestamp: Option<i64>,
    max_timestamp: Option<i64>,
    min_timestamp_utc: Option<&'a str>,
    max_timestamp_utc: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SplitChatsIndex<'a> {
    source_db: &'a str,
    total_db_events: u64,
    exported_events: u64,
    orphan_event_count: u64,
    chat_count: usize,
    chats: Vec<SplitChatIndexEntry<'a>>,
}

pub fn write_json(
    archive: &ViberArchive,
    out_dir: &Path,
    split: bool,
    pretty: bool,
) -> Result<Vec<PathBuf>> {
    fs::create_dir_all(out_dir).map_err(|source| ViberDecError::IoPath {
        path: out_dir.to_path_buf(),
        source,
    })?;

    if !split {
        let path = out_dir.join("viber_archive.json");
        write_json_file(&path, archive, pretty)?;
        return Ok(vec![path]);
    }

    let mut written = Vec::with_capacity(archive.chats.len() + 1);
    let mut index_entries = Vec::with_capacity(archive.chats.len());

    for chat in &archive.chats {
        let filename = format!("{}.json", chat.file_stem);
        let path = out_dir.join(&filename);
        write_json_file(&path, chat, pretty)?;
        written.push(path);

        index_entries.push(SplitChatIndexEntry {
            chat_id: chat.chat_id,
            name: &chat.name,
            file: filename,
            is_group: chat.is_group,
            is_uncategorized: chat.is_uncategorized,
            event_count: chat.event_count,
            min_timestamp: chat.min_timestamp,
            max_timestamp: chat.max_timestamp,
            min_timestamp_utc: chat.min_timestamp_utc.as_deref(),
            max_timestamp_utc: chat.max_timestamp_utc.as_deref(),
        });
    }

    let index = SplitChatsIndex {
        source_db: &archive.source_db,
        total_db_events: archive.total_db_events,
        exported_events: archive.exported_events,
        orphan_event_count: archive.orphan_event_count,
        chat_count: archive.chat_count,
        chats: index_entries,
    };
    let index_path = out_dir.join("chats_index.json");
    write_json_file(&index_path, &index, pretty)?;
    written.push(index_path);

    Ok(written)
}

fn write_json_file<T: Serialize>(path: &Path, value: &T, pretty: bool) -> Result<()> {
    let file = File::create(path).map_err(|source| ViberDecError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    let writer = BufWriter::new(file);
    if pretty {
        serde_json::to_writer_pretty(writer, value)?;
    } else {
        serde_json::to_writer(writer, value)?;
    }
    Ok(())
}
