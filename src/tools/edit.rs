use crate::tools::{ToolContext, ToolOutput};
use anyhow::{Result, bail};
use serde::Deserialize;
use serde_json::{Value, json};
use similar::{ChangeTag, TextDiff};
use std::borrow::Cow;
use std::fmt::Write as _;

const DIFF_CONTEXT_RADIUS: usize = 3;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplaceEdit {
    pub old_text: String,
    pub new_text: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EditInput {
    pub path: String,
    #[serde(default)]
    pub edits: Vec<ReplaceEdit>,
    // Legacy single-edit compatibility (as in pi-agent)
    pub old_text: Option<String>,
    pub new_text: Option<String>,
}

struct LocatedEdit<'a> {
    start: usize,
    end: usize,
    new_text: Cow<'a, str>,
}

pub fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "path": {
                "type": "string",
                "description": "Path to the file to edit (relative or absolute)"
            },
            "edits": {
                "type": "array",
                "description": "One or more targeted replacements. Each edit is matched against the original file, not incrementally. Do not include overlapping or nested edits.",
                "items": {
                    "type": "object",
                    "properties": {
                        "oldText": {
                            "type": "string",
                            "description": "Exact text for one targeted replacement. Must be unique in the original file."
                        },
                        "newText": {
                            "type": "string",
                            "description": "Replacement text for this targeted edit."
                        }
                    },
                    "required": ["oldText", "newText"]
                }
            }
        },
        "required": ["path", "edits"]
    })
}

pub fn description() -> String {
    "Edit a file by replacing exact text. Supports multiple disjoint edits in one call. Each edits[].oldText must uniquely match the original file and must not overlap with other edits.".to_string()
}

#[inline]
fn normalize_lf(s: &str) -> Cow<'_, str> {
    if s.contains("\r\n") {
        Cow::Owned(s.replace("\r\n", "\n"))
    } else {
        Cow::Borrowed(s)
    }
}

pub async fn execute(ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
    let mut input: EditInput = serde_json::from_value(args)?;
    if input.edits.is_empty()
        && let (Some(old_text), Some(new_text)) = (input.old_text.take(), input.new_text.take())
    {
        input.edits.push(ReplaceEdit { old_text, new_text });
    }

    if input.edits.is_empty() {
        bail!("No edits provided: `edits` must contain at least one replacement");
    }

    let resolved = ctx.security.resolve_write_path(&input.path)?;
    let _guard = ctx.file_queue.lock(&resolved).await;
    let raw_content = tokio::fs::read_to_string(&resolved)
        .await
        .map_err(|_| anyhow::anyhow!("File not found: {}", input.path))?;

    // Preserve UTF-8 BOM and dominant line ending (CRLF vs LF) with zero copy on pure-LF files.
    let (bom, without_bom) = if let Some(stripped) = raw_content.strip_prefix('\u{FEFF}') {
        ("\u{FEFF}", stripped)
    } else {
        ("", raw_content.as_str())
    };
    let uses_crlf = without_bom.contains("\r\n");
    let normalized_original: Cow<'_, str> = if uses_crlf {
        Cow::Owned(without_bom.replace("\r\n", "\n"))
    } else {
        Cow::Borrowed(without_bom)
    };

    // Locate every edit against the original content and ensure uniqueness + no overlap.
    let mut located = Vec::with_capacity(input.edits.len());
    for (idx, edit) in input.edits.iter().enumerate() {
        if edit.old_text.is_empty() {
            bail!("edits[{idx}].oldText must not be empty");
        }
        let needle = normalize_lf(&edit.old_text);
        let replacement = normalize_lf(&edit.new_text);

        let mut matches = normalized_original.match_indices(needle.as_ref());
        let Some((start, matched)) = matches.next() else {
            bail!(
                "Could not find exact match for edits[{idx}].oldText in {}. Verify whitespace and context.",
                input.path
            );
        };
        if matches.next().is_some() {
            bail!(
                "edits[{idx}].oldText matched multiple locations in {}. Provide more surrounding context so it is unique.",
                input.path
            );
        }

        located.push(LocatedEdit {
            start,
            end: start + matched.len(),
            new_text: replacement,
        });
    }

    located.sort_by_key(|e| e.start);
    for pair in located.windows(2) {
        if pair[0].end > pair[1].start {
            bail!(
                "Overlapping or nested edits detected in {}. Merge nearby changes into one edit.",
                input.path
            );
        }
    }

    let mut updated_lf = String::with_capacity(normalized_original.len());
    let mut cursor = 0usize;
    for edit in &located {
        updated_lf.push_str(&normalized_original[cursor..edit.start]);
        updated_lf.push_str(&edit.new_text);
        cursor = edit.end;
    }
    updated_lf.push_str(&normalized_original[cursor..]);

    if updated_lf == normalized_original.as_ref() {
        bail!(
            "No changes made to {}: replacement produced identical content.",
            input.path
        );
    }

    // Compute Unified Diff strictly over local 3-line context windows around each edit ($O(1)$ per edit
    // regardless of total file length) instead of diffing tens of thousands of unchanged lines.
    let diff = build_windowed_unified_diff(
        &input.path,
        normalized_original.as_ref(),
        &located,
        DIFF_CONTEXT_RADIUS,
    );
    let edit_count = located.len();
    drop(located);

    if bom.is_empty() && !uses_crlf {
        tokio::fs::write(&resolved, updated_lf.as_bytes()).await?;
    } else {
        let final_body: Cow<'_, str> = if uses_crlf {
            Cow::Owned(updated_lf.replace('\n', "\r\n"))
        } else {
            Cow::Borrowed(&updated_lf)
        };
        if bom.is_empty() {
            tokio::fs::write(&resolved, final_body.as_bytes()).await?;
        } else {
            let mut with_bom = String::with_capacity(bom.len() + final_body.len());
            with_bom.push_str(bom);
            with_bom.push_str(&final_body);
            tokio::fs::write(&resolved, with_bom.as_bytes()).await?;
        }
    }

    Ok(ToolOutput::text(format!(
        "Successfully edited {} ({} replacement(s)).\n\n{}",
        input.path, edit_count, diff
    )))
}

fn find_context_window_start(bytes: &[u8], edit_start: usize, radius: usize) -> usize {
    let target_nls = radius + 1;
    let mut seen = 0usize;
    let mut idx = edit_start;
    while idx > 0 {
        idx -= 1;
        if bytes[idx] == b'\n' {
            seen += 1;
            if seen == target_nls {
                return idx + 1;
            }
        }
    }
    0
}

fn find_context_window_end(bytes: &[u8], edit_end: usize, radius: usize) -> usize {
    let anchor = if edit_end > 0 && bytes.get(edit_end - 1) == Some(&b'\n') {
        edit_end - 1
    } else {
        edit_end
    };
    let target_nls = radius + 1;
    let mut seen = 0usize;
    let mut idx = anchor;
    while idx < bytes.len() {
        if bytes[idx] == b'\n' {
            seen += 1;
            if seen == target_nls {
                return idx + 1;
            }
        }
        idx += 1;
    }
    bytes.len()
}

#[inline]
fn count_logical_slice_lines(s: &str) -> usize {
    if s.is_empty() {
        0
    } else {
        let trimmed = s.strip_suffix('\n').unwrap_or(s);
        trimmed.as_bytes().iter().filter(|&&b| b == b'\n').count() + 1
    }
}

fn build_windowed_unified_diff(
    display_path: &str,
    original: &str,
    located: &[LocatedEdit<'_>],
    context_radius: usize,
) -> String {
    let bytes = original.as_bytes();
    let mut windows: Vec<(usize, usize, usize, usize)> = Vec::with_capacity(located.len());

    for (idx, edit) in located.iter().enumerate() {
        let w_start = find_context_window_start(bytes, edit.start, context_radius);
        let w_end = find_context_window_end(bytes, edit.end, context_radius);
        if let Some(last) = windows.last_mut()
            && w_start <= last.1
        {
            last.1 = last.1.max(w_end);
            last.3 = idx + 1;
        } else {
            windows.push((w_start, w_end, idx, idx + 1));
        }
    }

    let mut out = String::with_capacity(256);
    let _ = writeln!(out, "--- a/{display_path}");
    let _ = writeln!(out, "+++ b/{display_path}");

    let mut prev_byte_pos = 0usize;
    let mut prev_line_no = 1usize;
    let mut cumulative_line_delta: isize = 0;

    for (w_start, w_end, edit_from, edit_to) in windows {
        let skipped_nls = bytes[prev_byte_pos..w_start]
            .iter()
            .filter(|&&b| b == b'\n')
            .count();
        let old_start_line = prev_line_no + skipped_nls;
        prev_byte_pos = w_start;
        prev_line_no = old_start_line;

        let old_window = &original[w_start..w_end];
        let mut new_window = String::with_capacity(old_window.len() + 64);
        let mut cursor = w_start;
        for edit in &located[edit_from..edit_to] {
            new_window.push_str(&original[cursor..edit.start]);
            new_window.push_str(&edit.new_text);
            cursor = edit.end;
        }
        new_window.push_str(&original[cursor..w_end]);

        let old_count = count_logical_slice_lines(old_window);
        let new_count = count_logical_slice_lines(&new_window);
        let new_start_line = (old_start_line as isize + cumulative_line_delta).max(1) as usize;

        let _ = writeln!(
            out,
            "@@ -{old_start_line},{old_count} +{new_start_line},{new_count} @@"
        );

        let hunk_diff = TextDiff::from_lines(old_window, &new_window);
        for change in hunk_diff.iter_all_changes() {
            let prefix = match change.tag() {
                ChangeTag::Delete => '-',
                ChangeTag::Insert => '+',
                ChangeTag::Equal => ' ',
            };
            out.push(prefix);
            out.push_str(change.value());
            if !change.value().ends_with('\n') {
                out.push('\n');
            }
        }

        cumulative_line_delta += new_count as isize - old_count as isize;
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windowed_unified_diff_computes_exact_line_numbers_on_large_files() {
        let mut lines = Vec::with_capacity(10_000);
        for i in 1..=10_000 {
            lines.push(format!("line_{i:05}"));
        }
        let original = format!("{}\n", lines.join("\n"));
        let target = "line_05000";
        let start = original.find(target).unwrap();
        let located = vec![LocatedEdit {
            start,
            end: start + target.len(),
            new_text: Cow::Borrowed("LINE_05000_MODIFIED\nEXTRA_INSERTED_LINE"),
        }];

        let diff = build_windowed_unified_diff("src/big.rs", &original, &located, 3);
        assert!(diff.contains("--- a/src/big.rs"));
        assert!(diff.contains("+++ b/src/big.rs"));
        assert!(diff.contains("@@ -4997,7 +4997,8 @@"));
        assert!(diff.contains("-line_05000\n+LINE_05000_MODIFIED\n+EXTRA_INSERTED_LINE\n"));
    }
}
