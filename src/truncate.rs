//! Shared output truncation utilities aligned with pi-agent conventions:
//! - Default line limit: 2000 lines
//! - Default byte limit: 50KB
//! - Whichever limit is hit first wins
//! - Never returns partial lines (except tail truncation when the final line alone exceeds max_bytes)
//! - Zero intermediate `Vec<&str>` line-array allocations: slices contiguous UTF-8 byte ranges directly.

pub const DEFAULT_MAX_LINES: usize = 2000;
pub const DEFAULT_MAX_BYTES: usize = 50 * 1024; // 50KB
pub const GREP_MAX_LINE_LENGTH: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TruncatedBy {
    Lines,
    Bytes,
}

#[derive(Debug, Clone)]
pub struct TruncationResult {
    pub content: String,
    pub truncated: bool,
    pub truncated_by: Option<TruncatedBy>,
    pub total_lines: usize,
    pub total_bytes: usize,
    pub output_lines: usize,
    pub output_bytes: usize,
    pub last_line_partial: bool,
    pub first_line_exceeds_limit: bool,
    pub max_lines: usize,
    pub max_bytes: usize,
}

pub fn format_size(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes}B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1}KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1}MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

#[inline]
fn count_logical_lines(content: &str) -> (&str, usize) {
    if content.is_empty() {
        return ("", 0);
    }
    let effective = content.strip_suffix('\n').unwrap_or(content);
    let newlines = effective.as_bytes().iter().filter(|&&b| b == b'\n').count();
    (effective, newlines + 1)
}

/// Truncate content from the head (keep first N lines / bytes) via zero-Vec direct byte slicing.
pub fn truncate_head(content: &str, max_lines: usize, max_bytes: usize) -> TruncationResult {
    let total_bytes = content.len();
    let (effective, total_lines) = count_logical_lines(content);

    if total_lines <= max_lines && total_bytes <= max_bytes {
        return TruncationResult {
            content: content.to_string(),
            truncated: false,
            truncated_by: None,
            total_lines,
            total_bytes,
            output_lines: total_lines,
            output_bytes: total_bytes,
            last_line_partial: false,
            first_line_exceeds_limit: false,
            max_lines,
            max_bytes,
        };
    }

    let bytes = effective.as_bytes();
    let first_end = bytes
        .iter()
        .position(|&b| b == b'\n')
        .unwrap_or(bytes.len());
    if first_end > max_bytes {
        return TruncationResult {
            content: String::new(),
            truncated: true,
            truncated_by: Some(TruncatedBy::Bytes),
            total_lines,
            total_bytes,
            output_lines: 0,
            output_bytes: 0,
            last_line_partial: false,
            first_line_exceeds_limit: true,
            max_lines,
            max_bytes,
        };
    }

    let mut kept_lines = 0usize;
    let mut kept_end = 0usize;
    let mut pos = 0usize;
    let mut truncated_by = if total_bytes > max_bytes {
        TruncatedBy::Bytes
    } else {
        TruncatedBy::Lines
    };

    while pos <= bytes.len() {
        if kept_lines >= max_lines {
            truncated_by = TruncatedBy::Lines;
            break;
        }
        let rel_nl = bytes[pos..].iter().position(|&b| b == b'\n');
        let line_end = match rel_nl {
            Some(off) => pos + off,
            None => bytes.len(),
        };
        // `line_end` equals cumulative bytes of `line_0\nline_1\n...line_k`.
        if line_end > max_bytes {
            truncated_by = TruncatedBy::Bytes;
            break;
        }
        kept_end = line_end;
        kept_lines += 1;
        match rel_nl {
            Some(_) => pos = line_end + 1,
            None => break,
        }
    }

    let out_content = effective[..kept_end].to_string();
    let output_bytes = out_content.len();

    TruncationResult {
        content: out_content,
        truncated: true,
        truncated_by: Some(truncated_by),
        total_lines,
        total_bytes,
        output_lines: kept_lines,
        output_bytes,
        last_line_partial: false,
        first_line_exceeds_limit: false,
        max_lines,
        max_bytes,
    }
}

/// Truncate content from the tail (keep last N lines / bytes), suitable for shell outputs.
pub fn truncate_tail(content: &str, max_lines: usize, max_bytes: usize) -> TruncationResult {
    let total_bytes = content.len();
    let (effective, total_lines) = count_logical_lines(content);

    if total_lines <= max_lines && total_bytes <= max_bytes {
        return TruncationResult {
            content: content.to_string(),
            truncated: false,
            truncated_by: None,
            total_lines,
            total_bytes,
            output_lines: total_lines,
            output_bytes: total_bytes,
            last_line_partial: false,
            first_line_exceeds_limit: false,
            max_lines,
            max_bytes,
        };
    }

    let bytes = effective.as_bytes();
    let mut cursor_end = bytes.len();
    let mut kept_start = bytes.len();
    let mut kept_lines = 0usize;
    let mut kept_bytes = 0usize;
    let mut truncated_by = if total_bytes > max_bytes {
        TruncatedBy::Bytes
    } else {
        TruncatedBy::Lines
    };
    let mut last_line_partial = false;
    let mut partial_slice: Option<&str> = None;

    loop {
        if kept_lines >= max_lines {
            truncated_by = TruncatedBy::Lines;
            break;
        }
        let prev_nl = bytes[..cursor_end].iter().rposition(|&b| b == b'\n');
        let line_start = prev_nl.map(|i| i + 1).unwrap_or(0);
        let line_len = cursor_end - line_start;
        let added = line_len + usize::from(kept_lines > 0);

        if kept_bytes + added > max_bytes {
            truncated_by = TruncatedBy::Bytes;
            if kept_lines == 0 {
                // Edge case: even the final line exceeds max_bytes; slice valid UTF-8 tail.
                partial_slice = Some(tail_utf8_bytes(
                    &effective[line_start..cursor_end],
                    max_bytes,
                ));
                kept_lines = 1;
                last_line_partial = true;
            }
            break;
        }

        kept_start = line_start;
        kept_lines += 1;
        kept_bytes += added;

        match prev_nl {
            Some(nl_idx) => cursor_end = nl_idx,
            None => break,
        }
    }

    let out_content = match partial_slice {
        Some(s) => s.to_string(),
        None => effective[kept_start..].to_string(),
    };
    let output_bytes = out_content.len();

    TruncationResult {
        content: out_content,
        truncated: true,
        truncated_by: Some(truncated_by),
        total_lines,
        total_bytes,
        output_lines: kept_lines,
        output_bytes,
        last_line_partial,
        first_line_exceeds_limit: false,
        max_lines,
        max_bytes,
    }
}

fn tail_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut start = s.len() - max_bytes;
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    &s[start..]
}

/// Truncate a single line to at most `max_chars` Unicode scalar values in a single UTF-8 pass.
pub fn truncate_line(line: &str, max_chars: usize) -> (String, bool) {
    if line.len() <= max_chars {
        // Fast ASCII/byte upper-bound check: N bytes can contain at most N Unicode scalar values.
        return (line.to_string(), false);
    }
    match line.char_indices().nth(max_chars) {
        None => (line.to_string(), false),
        Some((byte_idx, _)) => (format!("{}... [truncated]", &line[..byte_idx]), true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_truncation_respects_line_limit() {
        let input = (1..=10)
            .map(|i| format!("line {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let res = truncate_head(&input, 3, DEFAULT_MAX_BYTES);
        assert!(res.truncated);
        assert_eq!(res.truncated_by, Some(TruncatedBy::Lines));
        assert_eq!(res.output_lines, 3);
        assert_eq!(res.content, "line 1\nline 2\nline 3");
    }

    #[test]
    fn tail_truncation_keeps_last_lines() {
        let input = (1..=10)
            .map(|i| format!("line {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let res = truncate_tail(&input, 3, DEFAULT_MAX_BYTES);
        assert!(res.truncated);
        assert_eq!(res.truncated_by, Some(TruncatedBy::Lines));
        assert_eq!(res.content, "line 8\nline 9\nline 10");
    }

    #[test]
    fn single_long_line_truncation() {
        let (out, was_truncated) = truncate_line("abcdef", 3);
        assert!(was_truncated);
        assert_eq!(out, "abc... [truncated]");

        let (utf8_out, utf8_trunc) = truncate_line("你好世界Waldo", 4);
        assert!(utf8_trunc);
        assert_eq!(utf8_out, "你好世界... [truncated]");
    }
}
