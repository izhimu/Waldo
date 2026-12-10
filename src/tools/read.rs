use crate::tools::{ContentBlock, ToolContext, ToolOutput};
use crate::truncate::{
    DEFAULT_MAX_BYTES, DEFAULT_MAX_LINES, TruncatedBy, format_size, truncate_head,
};
use anyhow::{Result, bail};
use base64::Engine;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};

const MAX_IMAGE_BYTES: u64 = 16 * 1024 * 1024; // 16 MB cap for Base64 image payloads
const FAST_IN_MEMORY_TEXT_THRESHOLD: u64 = 4 * 1024 * 1024; // Stream line-by-line above 4 MB
const HEADER_SNIFF_BYTES: usize = 8192;

#[derive(Debug, Deserialize)]
pub struct ReadInput {
    pub path: String,
    pub offset: Option<usize>,
    pub limit: Option<usize>,
}

pub fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "path": {
                "type": "string",
                "description": "Path to the file to read (relative or absolute)"
            },
            "offset": {
                "type": "integer",
                "minimum": 1,
                "description": "Line number to start reading from (1-indexed)"
            },
            "limit": {
                "type": "integer",
                "minimum": 1,
                "description": "Maximum number of lines to read"
            }
        },
        "required": ["path"]
    })
}

pub fn description() -> String {
    format!(
        "Read the contents of a file. Supports text files and images (jpg, png, gif, webp). For text files, output is truncated to {} lines or {} (whichever is hit first). Use offset and limit to paginate large files.",
        DEFAULT_MAX_LINES,
        format_size(DEFAULT_MAX_BYTES)
    )
}

pub async fn execute(ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
    let input: ReadInput = serde_json::from_value(args)?;
    let resolved = ctx.security.resolve_read_path(&input.path)?;

    // Open once and inspect `fstat` metadata on the open handle to avoid redundant open/close syscalls.
    let mut file = tokio::fs::File::open(&resolved)
        .await
        .map_err(|_| anyhow::anyhow!("File not found: {}", input.path))?;
    let meta = file.metadata().await?;
    if meta.is_dir() {
        bail!("Path is a directory, use `ls` instead: {}", input.path);
    }

    let file_len = meta.len();
    let sniff_cap = (file_len as usize).min(HEADER_SNIFF_BYTES);
    let initial_cap = if file_len <= FAST_IN_MEMORY_TEXT_THRESHOLD {
        file_len as usize
    } else {
        sniff_cap
    };
    let mut buf = Vec::with_capacity(initial_cap);
    if sniff_cap > 0 {
        (&mut file)
            .take(sniff_cap as u64)
            .read_to_end(&mut buf)
            .await?;
    }

    if let Some(mime_type) = detect_image_mime(&buf, &resolved) {
        if file_len > MAX_IMAGE_BYTES {
            bail!(
                "Image file is too large ({}, limit is {})",
                format_size(file_len as usize),
                format_size(MAX_IMAGE_BYTES as usize)
            );
        }
        file.read_to_end(&mut buf).await?;
        let encoded = base64::engine::general_purpose::STANDARD.encode(&buf);
        return Ok(ToolOutput::ok(vec![
            ContentBlock::text(format!(
                "Read image file [{}] ({})",
                mime_type,
                format_size(buf.len())
            )),
            ContentBlock::image(encoded, mime_type),
        ]));
    }

    if buf.contains(&0) {
        bail!(
            "Binary file detected ({}, {}). Cannot render raw binary as text.",
            input.path,
            format_size(file_len as usize)
        );
    }

    let start_line = input.offset.unwrap_or(1).max(1);

    if file_len > FAST_IN_MEMORY_TEXT_THRESHOLD {
        // Chain already-sniffed prefix with the remaining open file stream (zero re-open).
        let chained = std::io::Cursor::new(buf).chain(file);
        return read_large_text_streaming(chained, start_line, input.limit).await;
    }

    file.read_to_end(&mut buf).await?;
    let text = match String::from_utf8(buf) {
        Ok(s) => s,
        Err(err) => String::from_utf8_lossy(&err.into_bytes()).into_owned(),
    };

    if text.is_empty() {
        if start_line > 1 {
            bail!(
                "Offset {} is beyond end of file (0 lines total)",
                start_line
            );
        }
        return Ok(ToolOutput::text(String::new()));
    }

    // Zero-Vec single-pass byte-range line windowing (avoids `split('\n').collect()` and `.join("\n")`).
    let body = text.strip_suffix('\n').unwrap_or(&text);
    let bytes = body.as_bytes();
    let start_idx = start_line - 1;
    let target_end_idx = input.limit.map(|l| start_idx.saturating_add(l));

    let mut line_idx = 0usize;
    let mut pos = 0usize;
    let mut slice_start: Option<usize> = None;
    let mut slice_end = bytes.len();
    let mut first_line_len = 0usize;
    let mut selected_lines = 0usize;

    loop {
        let rel_nl = bytes[pos..].iter().position(|&b| b == b'\n');
        let line_end = match rel_nl {
            Some(off) => pos + off,
            None => bytes.len(),
        };

        if line_idx == start_idx {
            slice_start = Some(pos);
            first_line_len = line_end - pos;
        }
        if line_idx >= start_idx {
            if let Some(end_idx) = target_end_idx {
                if line_idx < end_idx {
                    slice_end = line_end;
                    selected_lines += 1;
                }
            } else {
                slice_end = line_end;
                selected_lines += 1;
            }
        }

        line_idx += 1;
        match rel_nl {
            Some(_) => pos = line_end + 1,
            None => break,
        }
    }

    let total_file_lines = line_idx;
    let Some(s_start) = slice_start else {
        bail!(
            "Offset {} is beyond end of file ({} lines total)",
            start_line,
            total_file_lines
        );
    };

    let selected = &body[s_start..slice_end];
    let user_limited_lines = input.limit.map(|_| selected_lines);

    Ok(ToolOutput::text(format_paginated_text(
        selected,
        start_line,
        Some(total_file_lines),
        user_limited_lines,
        first_line_len,
        true,
    )))
}

/// Stream a large text file (>4 MB) line-by-line with bounded memory usage.
async fn read_large_text_streaming<R>(
    stream: R,
    start_line: usize,
    user_limit: Option<usize>,
) -> Result<ToolOutput>
where
    R: AsyncRead + Unpin,
{
    let mut reader = BufReader::with_capacity(64 * 1024, stream);
    let max_collect_lines = user_limit
        .unwrap_or(DEFAULT_MAX_LINES)
        .min(DEFAULT_MAX_LINES);
    let mut line_no = 0usize;
    let mut raw_buf = Vec::with_capacity(1024);
    let mut collected = Vec::new();
    let mut collected_bytes = 0usize;
    let mut first_selected_line_len = 0usize;
    let mut has_more_after_window = false;

    loop {
        raw_buf.clear();
        let n = reader.read_until(b'\n', &mut raw_buf).await?;
        if n == 0 {
            break;
        }
        line_no += 1;
        if line_no < start_line {
            continue;
        }
        if collected.len() >= max_collect_lines || collected_bytes > DEFAULT_MAX_BYTES * 2 {
            has_more_after_window = true;
            break;
        }
        if raw_buf.ends_with(b"\n") {
            raw_buf.pop();
        }
        let line_str = String::from_utf8_lossy(&raw_buf).into_owned();
        if collected.is_empty() {
            first_selected_line_len = line_str.len();
        }
        collected_bytes += line_str.len() + 1;
        collected.push(line_str);
    }

    if line_no < start_line && !(start_line == 1 && line_no == 0) {
        bail!(
            "Offset {} is beyond end of file ({} lines total)",
            start_line,
            line_no.max(1)
        );
    }

    let selected = collected.join("\n");
    let user_limited = user_limit.map(|_| collected.len());
    Ok(ToolOutput::text(format_paginated_text(
        &selected,
        start_line,
        (!has_more_after_window).then_some(line_no.max(1)),
        user_limited,
        first_selected_line_len,
        has_more_after_window,
    )))
}

fn format_paginated_text(
    selected: &str,
    start_line: usize,
    known_total_lines: Option<usize>,
    user_limited_lines: Option<usize>,
    first_line_len: usize,
    has_more_in_stream: bool,
) -> String {
    let truncation = truncate_head(selected, DEFAULT_MAX_LINES, DEFAULT_MAX_BYTES);

    if truncation.first_line_exceeds_limit {
        let first_line_size = format_size(first_line_len);
        return format!(
            "[Line {} is {}, exceeds {} limit. Use a narrower search or inspect via shell if enabled.]",
            start_line,
            first_line_size,
            format_size(DEFAULT_MAX_BYTES)
        );
    }

    if truncation.truncated {
        let end_line_display = start_line + truncation.output_lines.saturating_sub(1);
        let next_offset = end_line_display + 1;
        let reason = match truncation.truncated_by {
            Some(TruncatedBy::Lines) => format!("{} lines limit", DEFAULT_MAX_LINES),
            _ => format!("{} limit", format_size(DEFAULT_MAX_BYTES)),
        };
        let total_label = known_total_lines
            .map(|t| t.to_string())
            .unwrap_or_else(|| "many".to_string());
        return format!(
            "{}\n\n[Showing lines {}-{} of {} ({}). Use offset={} to continue.]",
            truncation.content, start_line, end_line_display, total_label, reason, next_offset
        );
    }

    if let Some(limited) = user_limited_lines {
        let next_offset = start_line + limited;
        if let Some(total) = known_total_lines {
            if (start_line - 1) + limited < total {
                let remaining = total - ((start_line - 1) + limited);
                return format!(
                    "{}\n\n[{} more lines in file. Use offset={} to continue.]",
                    truncation.content, remaining, next_offset
                );
            }
        } else if has_more_in_stream {
            return format!(
                "{}\n\n[More lines in file. Use offset={} to continue.]",
                truncation.content, next_offset
            );
        }
    } else if known_total_lines.is_none() && has_more_in_stream {
        let end_line_display = start_line + truncation.output_lines.saturating_sub(1);
        let next_offset = end_line_display + 1;
        return format!(
            "{}\n\n[Showing lines {}-{} ({} lines limit). Use offset={} to continue.]",
            truncation.content, start_line, end_line_display, DEFAULT_MAX_LINES, next_offset
        );
    }

    truncation.content
}

fn detect_image_mime(bytes: &[u8], path: &Path) -> Option<&'static str> {
    if bytes.len() >= 8 && bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some("image/png");
    }
    if bytes.len() >= 3 && bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some("image/jpeg");
    }
    if bytes.len() >= 6 && (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) {
        return Some("image/gif");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    let _ = path;
    None
}
