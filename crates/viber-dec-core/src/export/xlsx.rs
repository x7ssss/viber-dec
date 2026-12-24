use std::collections::HashSet;
use std::path::Path;

use rust_xlsxwriter::{Format, Workbook};

use crate::error::Result;
use crate::export::csv_out::format_reactions_compact;
use crate::export::{ViberArchive, sanitize_excel_sheet_name};

const EXCEL_MAX_CELL_CHARS: usize = 32_767;

fn clamp_cell(s: &str) -> String {
    if s.chars().count() <= EXCEL_MAX_CELL_CHARS {
        s.to_string()
    } else {
        s.chars().take(EXCEL_MAX_CELL_CHARS).collect()
    }
}

pub fn write_xlsx(archive: &ViberArchive, out_path: &Path) -> Result<()> {
    let mut workbook = Workbook::new();
    let header_fmt = Format::new().set_bold();

    let mut used_sheet_names = HashSet::new();
    used_sheet_names.insert("summary".to_string());

    // Pre-assign unique sanitized Excel sheet names for every chat
    let sheet_names: Vec<String> = archive
        .chats
        .iter()
        .map(|chat| sanitize_excel_sheet_name(&chat.name, &mut used_sheet_names))
        .collect();

    // 1. Summary sheet
    {
        let summary = workbook.add_worksheet();
        summary.set_name("Summary")?;
        summary.set_freeze_panes(1, 0)?;

        let headers = [
            "Chat ID",
            "Chat Name",
            "Worksheet",
            "Type",
            "Events",
            "First Message (UTC)",
            "Last Message (UTC)",
            "Min Timestamp (ms)",
            "Max Timestamp (ms)",
        ];
        for (col, h) in headers.iter().enumerate() {
            summary.write_string_with_format(0, col as u16, *h, &header_fmt)?;
        }

        summary.set_column_width(0, 10)?;
        summary.set_column_width(1, 34)?;
        summary.set_column_width(2, 26)?;
        summary.set_column_width(3, 10)?;
        summary.set_column_width(4, 10)?;
        summary.set_column_width(5, 25)?;
        summary.set_column_width(6, 25)?;
        summary.set_column_width(7, 18)?;
        summary.set_column_width(8, 18)?;

        for (idx, (chat, sheet_name)) in archive.chats.iter().zip(sheet_names.iter()).enumerate() {
            let row = (idx + 1) as u32;
            if let Some(cid) = chat.chat_id {
                summary.write_number(row, 0, cid as f64)?;
            } else {
                summary.write_string(row, 0, "")?;
            }
            summary.write_string(row, 1, clamp_cell(&chat.name))?;
            summary.write_string(row, 2, sheet_name)?;
            let kind = if chat.is_uncategorized {
                "orphan"
            } else if chat.is_group {
                "group"
            } else {
                "direct"
            };
            summary.write_string(row, 3, kind)?;
            summary.write_number(row, 4, chat.event_count as f64)?;
            summary.write_string(row, 5, chat.min_timestamp_utc.as_deref().unwrap_or(""))?;
            summary.write_string(row, 6, chat.max_timestamp_utc.as_deref().unwrap_or(""))?;
            if let Some(min_ts) = chat.min_timestamp {
                summary.write_number(row, 7, min_ts as f64)?;
            }
            if let Some(max_ts) = chat.max_timestamp {
                summary.write_number(row, 8, max_ts as f64)?;
            }
        }
    }

    // 2. Per-chat worksheets
    let chat_headers = [
        "Event ID",
        "Timestamp (UTC)",
        "Timestamp (ms)",
        "Direction",
        "Sender",
        "Number",
        "Type",
        "Body",
        "Attachment",
        "Media Path",
        "Media Status",
        "Media Type",
        "Duration (ms)",
        "Call",
        "Reactions",
    ];

    for (chat, sheet_name) in archive.chats.iter().zip(sheet_names.iter()) {
        let sheet = workbook.add_worksheet();
        sheet.set_name(sheet_name)?;
        sheet.set_freeze_panes(1, 0)?;

        for (col, h) in chat_headers.iter().enumerate() {
            sheet.write_string_with_format(0, col as u16, *h, &header_fmt)?;
        }

        sheet.set_column_width(0, 10)?;
        sheet.set_column_width(1, 25)?;
        sheet.set_column_width(2, 16)?;
        sheet.set_column_width(3, 11)?;
        sheet.set_column_width(4, 22)?;
        sheet.set_column_width(5, 16)?;
        sheet.set_column_width(6, 12)?;
        sheet.set_column_width(7, 56)?;
        sheet.set_column_width(8, 24)?;
        sheet.set_column_width(9, 28)?;
        sheet.set_column_width(10, 16)?;
        sheet.set_column_width(11, 14)?;
        sheet.set_column_width(12, 13)?;
        sheet.set_column_width(13, 22)?;
        sheet.set_column_width(14, 24)?;

        for (idx, ev) in chat.events.iter().enumerate() {
            let row = (idx + 1) as u32;
            sheet.write_number(row, 0, ev.event_id as f64)?;
            sheet.write_string(row, 1, &ev.timestamp_utc)?;
            sheet.write_number(row, 2, ev.timestamp_ms as f64)?;
            sheet.write_string(row, 3, &ev.direction)?;
            sheet.write_string(row, 4, clamp_cell(&ev.sender_name))?;
            sheet.write_string(row, 5, ev.sender_number.as_deref().unwrap_or(""))?;
            sheet.write_string(row, 6, &ev.message_type)?;
            if let Some(ref body) = ev.body {
                sheet.write_string(row, 7, clamp_cell(body))?;
            }
            if let Some(ref att) = ev.attachment_name {
                sheet.write_string(row, 8, clamp_cell(att))?;
            } else if let Some(ref p) = ev.payload_path {
                sheet.write_string(row, 8, clamp_cell(p))?;
            }
            if let Some(ref mp) = ev.media_path {
                sheet.write_string(row, 9, clamp_cell(mp))?;
            }
            if let Some(ms) = ev.media_status {
                sheet.write_string(row, 10, ms.as_str())?;
            }
            if let Some(ref ct) = ev.attachment_content_type {
                sheet.write_string(row, 11, clamp_cell(ct))?;
            }
            if ev.duration_ms > 0 {
                sheet.write_number(row, 12, ev.duration_ms as f64)?;
            }
            if let Some(ref call) = ev.call_summary {
                sheet.write_string(row, 13, clamp_cell(call))?;
            }
            let reactions = format_reactions_compact(ev);
            if !reactions.is_empty() {
                sheet.write_string(row, 14, clamp_cell(&reactions))?;
            }
        }
    }

    workbook.save(out_path)?;
    Ok(())
}
