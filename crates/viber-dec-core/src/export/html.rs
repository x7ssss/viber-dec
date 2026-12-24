use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use crate::error::{Result, ViberDecError};
use crate::export::{ExportedChat, ExportedEvent, MediaStatus, ViberArchive};

const BASE_CSS: &str = r#"
:root {
  --bg: #111316;
  --surface: #171a1f;
  --surface-alt: #1d2128;
  --bubble-in: #1a1e24;
  --bubble-out: #1f2b3d;
  --border: #252a32;
  --text: #e2e6ec;
  --text-sec: #959fae;
  --text-muted: #67707e;
  --accent: #6c86b8;
}
*, *::before, *::after { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, "Noto Sans", sans-serif;
  font-size: 14px;
  line-height: 1.5;
}
.mono {
  font-family: ui-monospace, "JetBrains Mono", "Fira Code", monospace;
  font-variant-numeric: tabular-nums;
}
.container {
  max-width: 920px;
  margin: 0 auto;
  padding: 20px 18px 48px;
}
header.top {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  justify-content: space-between;
  gap: 12px;
  padding-bottom: 14px;
  margin-bottom: 18px;
  border-bottom: 1px solid var(--border);
}
header.top h1 {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.back-link {
  color: var(--accent);
  text-decoration: none;
  font-size: 13px;
}
.back-link:hover { text-decoration: underline; }
.meta-bar {
  color: var(--text-sec);
  font-size: 12.5px;
}
table.chat-list {
  width: 100%;
  border-collapse: collapse;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 6px;
  overflow: hidden;
}
table.chat-list th, table.chat-list td {
  padding: 9px 12px;
  text-align: left;
  border-bottom: 1px solid var(--border);
}
table.chat-list th {
  font-size: 11.5px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--text-muted);
  background: var(--surface-alt);
}
table.chat-list tr:last-child td { border-bottom: none; }
table.chat-list a {
  color: var(--text);
  text-decoration: none;
  font-weight: 500;
}
table.chat-list a:hover { color: var(--accent); }
.badge {
  display: inline-block;
  padding: 1px 6px;
  border-radius: 4px;
  font-size: 11px;
  background: var(--surface-alt);
  color: var(--text-sec);
  border: 1px solid var(--border);
}
.messages {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.msg {
  max-width: 82%;
  padding: 9px 12px;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: var(--bubble-in);
}
.msg.out {
  align-self: flex-end;
  background: var(--bubble-out);
  border-color: #2b3b52;
}
.msg.in { align-self: flex-start; }
.msg-head {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 4px;
  font-size: 12px;
}
.sender { font-weight: 600; color: var(--text); }
.ts { color: var(--text-muted); font-size: 11.5px; }
.msg-body {
  white-space: pre-wrap;
  word-break: break-word;
}
.msg-tag {
  display: inline-block;
  margin-top: 4px;
  padding: 2px 6px;
  border-radius: 4px;
  font-size: 11.5px;
  color: var(--text-sec);
  background: rgba(255, 255, 255, 0.04);
  border: 1px solid var(--border);
}
.reactions {
  margin-top: 5px;
  font-size: 11.5px;
  color: var(--text-sec);
}
.media-box {
  margin-top: 6px;
}
.media-img {
  display: block;
  max-width: 100%;
  max-height: 420px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--surface);
}
.media-video {
  display: block;
  max-width: 100%;
  max-height: 420px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: #000;
}
.media-audio {
  display: block;
  width: 100%;
  max-width: 360px;
  height: 36px;
}
.media-link {
  display: inline-block;
  padding: 4px 8px;
  border-radius: 4px;
  background: var(--surface-alt);
  border: 1px solid var(--border);
  color: var(--accent);
  text-decoration: none;
  font-size: 12px;
}
.media-link:hover {
  text-decoration: underline;
  border-color: var(--accent);
}
.media-caption {
  margin-top: 3px;
  font-size: 11px;
  color: var(--text-muted);
}
.media-missing {
  display: inline-block;
  margin-top: 6px;
  padding: 3px 8px;
  border-radius: 4px;
  font-size: 11.5px;
  color: var(--text-muted);
  background: rgba(255, 255, 255, 0.025);
  border: 1px dashed var(--border);
}
"#;

/// Strictly escape all HTML special characters so message bodies can never inject markup or `<script>`.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Percent-encode a relative filename for safe use in `<a href="...">`.
fn encode_href_segment(filename: &str) -> String {
    let mut out = String::with_capacity(filename.len());
    for &b in filename.as_bytes() {
        let safe = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if safe {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn write_html(
    archive: &ViberArchive,
    out_dir: &Path,
    media_prefix: &str,
) -> Result<Vec<PathBuf>> {
    fs::create_dir_all(out_dir).map_err(|source| ViberDecError::IoPath {
        path: out_dir.to_path_buf(),
        source,
    })?;

    let mut written = Vec::with_capacity(archive.chats.len() + 1);

    // 1. Write index.html
    let index_path = out_dir.join("index.html");
    write_index_html(archive, &index_path)?;
    written.push(index_path);

    // 2. Write per-chat HTML files
    for chat in &archive.chats {
        let filename = format!("{}.html", chat.file_stem);
        let path = out_dir.join(&filename);
        write_chat_html(chat, &path, media_prefix)?;
        written.push(path);
    }

    Ok(written)
}

fn write_index_html(archive: &ViberArchive, path: &Path) -> Result<()> {
    let file = File::create(path).map_err(|source| ViberDecError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    let mut w = BufWriter::new(file);

    writeln!(
        w,
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"UTF-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n<title>Viber Archive</title>\n<style>{BASE_CSS}</style>\n</head>\n<body>\n<div class=\"container\">"
    )?;
    writeln!(
        w,
        "<header class=\"top\"><h1>Viber Chat Archive</h1><div class=\"meta-bar mono\">{} chats &middot; {} / {} events &middot; {} orphan</div></header>",
        archive.chat_count, archive.exported_events, archive.total_db_events, archive.orphan_event_count
    )?;
    writeln!(
        w,
        "<table class=\"chat-list\"><thead><tr><th>Chat</th><th>Type</th><th>Events</th><th>First (UTC)</th><th>Last (UTC)</th></tr></thead><tbody>"
    )?;

    for chat in &archive.chats {
        let filename = format!("{}.html", chat.file_stem);
        let href = encode_href_segment(&filename);
        let kind = if chat.is_uncategorized {
            "orphan"
        } else if chat.is_group {
            "group"
        } else {
            "direct"
        };
        let min_utc = chat.min_timestamp_utc.as_deref().unwrap_or("--");
        let max_utc = chat.max_timestamp_utc.as_deref().unwrap_or("--");

        writeln!(
            w,
            "<tr><td><a href=\"{href}\">{}</a></td><td><span class=\"badge\">{kind}</span></td><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td class=\"mono\">{}</td></tr>",
            escape_html(&chat.name),
            chat.event_count,
            escape_html(min_utc),
            escape_html(max_utc),
        )?;
    }

    writeln!(w, "</tbody></table>\n</div>\n</body>\n</html>")?;
    w.flush()?;
    Ok(())
}

fn write_chat_html(chat: &ExportedChat, path: &Path, media_prefix: &str) -> Result<()> {
    let file = File::create(path).map_err(|source| ViberDecError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    let mut w = BufWriter::new(file);

    let title = escape_html(&chat.name);
    let min_utc = chat.min_timestamp_utc.as_deref().unwrap_or("--");
    let max_utc = chat.max_timestamp_utc.as_deref().unwrap_or("--");

    writeln!(
        w,
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"UTF-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n<title>{title} — Viber Archive</title>\n<style>{BASE_CSS}</style>\n</head>\n<body>\n<div class=\"container\">"
    )?;
    writeln!(
        w,
        "<header class=\"top\"><div><a class=\"back-link\" href=\"index.html\">&larr; All Chats</a><h1>{title}</h1></div><div class=\"meta-bar mono\">{} events &middot; {} &ndash; {}</div></header>",
        chat.event_count,
        escape_html(min_utc),
        escape_html(max_utc),
    )?;
    writeln!(w, "<div class=\"messages\">")?;

    for ev in &chat.events {
        write_event_html(&mut w, ev, media_prefix)?;
    }

    writeln!(w, "</div>\n</div>\n</body>\n</html>")?;
    w.flush()?;
    Ok(())
}

fn encode_relative_media_href(media_path: &str, media_prefix: &str) -> String {
    let encoded_segments = media_path
        .split('/')
        .map(encode_href_segment)
        .collect::<Vec<_>>()
        .join("/");
    format!("{media_prefix}{encoded_segments}")
}

enum HtmlMediaKind {
    Image,
    Video,
    Audio,
    File,
}

fn classify_html_media(ev: &ExportedEvent, media_path: &str, status: MediaStatus) -> HtmlMediaKind {
    if status == MediaStatus::ThumbnailOnly {
        return HtmlMediaKind::Image;
    }

    let ext = Path::new(media_path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());

    if let Some(ref e) = ext {
        match e.as_str() {
            "png" | "jpg" | "jpeg" | "gif" | "webp" | "bmp" | "svg" | "avif" | "heic" => {
                return HtmlMediaKind::Image;
            }
            "mp4" | "webm" | "mov" | "mkv" | "ogv" | "m4v" | "3gp" => {
                return HtmlMediaKind::Video;
            }
            "mp3" | "ogg" | "oga" | "opus" | "wav" | "m4a" | "aac" | "flac" | "amr" => {
                return HtmlMediaKind::Audio;
            }
            _ => {}
        }
    }

    if let Some(ref ct) = ev.attachment_content_type {
        match ct.to_ascii_uppercase().as_str() {
            "PIC" | "IMAGE" | "GIF" | "STICKER" => return HtmlMediaKind::Image,
            "VID" | "VIDEO" => return HtmlMediaKind::Video,
            "PTT" | "AUD" | "AUDIO" => return HtmlMediaKind::Audio,
            _ => {}
        }
    }

    match ev.message_type.as_str() {
        "image" | "gif" => HtmlMediaKind::Image,
        "video" => HtmlMediaKind::Video,
        "voice_note" => HtmlMediaKind::Audio,
        _ => HtmlMediaKind::File,
    }
}

fn media_display_label(ev: &ExportedEvent) -> String {
    if let Some(ref name) = ev.attachment_name {
        return name.clone();
    }
    if let Some(ref p) = ev.payload_path {
        if let Some(base) = Path::new(p).file_name().and_then(|n| n.to_str()) {
            if !base.is_empty() {
                return base.to_string();
            }
        }
    }
    if let Some(ref ct) = ev.attachment_content_type {
        return ct.clone();
    }
    ev.message_type.clone()
}

fn write_event_html<W: Write>(w: &mut W, ev: &ExportedEvent, media_prefix: &str) -> Result<()> {
    let dir_class = if ev.direction == "outgoing" { "out" } else { "in" };
    writeln!(w, "<article class=\"msg {dir_class}\">")?;
    writeln!(
        w,
        "<div class=\"msg-head\"><span class=\"sender\">{}</span><span class=\"ts mono\">{}</span></div>",
        escape_html(&ev.sender_name),
        escape_html(&ev.timestamp_utc),
    )?;

    if let Some(ref body) = ev.body {
        if !body.is_empty() {
            writeln!(w, "<div class=\"msg-body\">{}</div>", escape_html(body))?;
        }
    }

    let rendered_media_block = match (ev.media_status, ev.media_path.as_deref()) {
        (Some(status @ (MediaStatus::FullCopied | MediaStatus::ThumbnailOnly)), Some(rel_path)) => {
            let href = encode_relative_media_href(rel_path, media_prefix);
            let label = media_display_label(ev);
            match classify_html_media(ev, rel_path, status) {
                HtmlMediaKind::Image => {
                    writeln!(
                        w,
                        "<div class=\"media-box\"><a href=\"{href}\" target=\"_blank\" rel=\"noopener\"><img class=\"media-img\" src=\"{href}\" alt=\"{}\" loading=\"lazy\"></a>",
                        escape_html(&label)
                    )?;
                    if status == MediaStatus::ThumbnailOnly {
                        writeln!(w, "<div class=\"media-caption\">Thumbnail only</div>")?;
                    }
                    writeln!(w, "</div>")?;
                }
                HtmlMediaKind::Video => {
                    writeln!(
                        w,
                        "<div class=\"media-box\"><video class=\"media-video\" controls preload=\"metadata\" src=\"{href}\"></video></div>"
                    )?;
                }
                HtmlMediaKind::Audio => {
                    writeln!(
                        w,
                        "<div class=\"media-box\"><audio class=\"media-audio\" controls preload=\"metadata\" src=\"{href}\"></audio></div>"
                    )?;
                }
                HtmlMediaKind::File => {
                    writeln!(
                        w,
                        "<div class=\"media-box\"><a class=\"media-link mono\" href=\"{href}\" download>{}</a></div>",
                        escape_html(&label)
                    )?;
                }
            }
            true
        }
        (Some(MediaStatus::MissingLocal), _) => {
            let label = media_display_label(ev);
            writeln!(
                w,
                "<div class=\"media-missing mono\">[Media unavailable locally: {}]</div>",
                escape_html(&label)
            )?;
            true
        }
        _ => false,
    };

    if ev.message_type != "text" && !rendered_media_block {
        let mut tag_parts = vec![ev.message_type.clone()];
        if let Some(ref att) = ev.attachment_name {
            tag_parts.push(att.clone());
        }
        if let Some(size) = ev.attachment_size {
            tag_parts.push(format!("{size} B"));
        }
        if ev.duration_ms > 0 {
            tag_parts.push(format!("{:.1}s", ev.duration_ms as f64 / 1000.0));
        }
        if let Some(ref call) = ev.call_summary {
            tag_parts.push(call.clone());
        }
        if let Some(ref path) = ev.payload_path {
            tag_parts.push(path.clone());
        }
        writeln!(
            w,
            "<div class=\"msg-tag mono\">[{}]</div>",
            escape_html(&tag_parts.join(" · "))
        )?;
    }

    if !ev.reactions.is_empty() {
        let r_str = ev
            .reactions
            .iter()
            .map(|r| format!("{}: {}", r.reactor_name, r.reaction_label))
            .collect::<Vec<_>>()
            .join(", ");
        writeln!(
            w,
            "<div class=\"reactions\">Reactions: {}</div>",
            escape_html(&r_str)
        )?;
    }

    writeln!(w, "</article>")?;
    Ok(())
}
