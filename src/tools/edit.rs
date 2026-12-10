use crate::tools::{ToolContext, ToolOutput};
use anyhow::{Result, bail};
use serde::Deserialize;
use serde_json::{Value, json};
use similar::TextDiff;
use std::borrow::Cow;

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
    struct LocatedEdit<'a> {
        start: usize,
        end: usize,
        new_text: Cow<'a, str>,
    }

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

    let edit_count = located.len();
    drop(located);

    // Compute diff before writing & without cloning `updated_lf`.
    let diff = TextDiff::from_lines(normalized_original.as_ref(), &updated_lf)
        .unified_diff()
        .context_radius(3)
        .header(&format!("a/{}", input.path), &format!("b/{}", input.path))
        .to_string();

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
