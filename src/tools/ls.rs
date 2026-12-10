use crate::tools::{ToolContext, ToolOutput};
use crate::truncate::{DEFAULT_MAX_BYTES, format_size, truncate_head};
use anyhow::{Result, bail};
use serde::Deserialize;
use serde_json::{Value, json};
use std::cmp::Ordering;

const DEFAULT_LIMIT: usize = 500;

#[derive(Debug, Deserialize)]
pub struct LsInput {
    pub path: Option<String>,
    pub limit: Option<usize>,
}

pub fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "path": {
                "type": "string",
                "description": "Directory to list (default: current directory)"
            },
            "limit": {
                "type": "integer",
                "minimum": 1,
                "description": "Maximum number of entries to return (default: 500)"
            }
        }
    })
}

pub fn description() -> String {
    format!(
        "List directory contents. Returns entries sorted alphabetically, with '/' suffix for directories. Includes dotfiles (excluding paths blocked by security policy). Output is truncated to {} entries or {} (whichever is hit first).",
        DEFAULT_LIMIT,
        format_size(DEFAULT_MAX_BYTES)
    )
}

pub async fn execute(ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
    let input: LsInput = serde_json::from_value(args)?;
    let raw_path = input.path.as_deref().unwrap_or(".");
    let dir_path = ctx.security.resolve_read_path(raw_path)?;

    let meta = tokio::fs::metadata(&dir_path)
        .await
        .map_err(|_| anyhow::anyhow!("Path not found: {raw_path}"))?;
    if !meta.is_dir() {
        bail!("Not a directory: {raw_path}");
    }

    let effective_limit = input.limit.unwrap_or(DEFAULT_LIMIT).max(1);
    let mut read_dir = tokio::fs::read_dir(&dir_path).await?;
    let mut entries = Vec::new();

    while let Some(entry) = read_dir.next_entry().await? {
        let entry_path = entry.path();
        if ctx.security.is_sensitive_path(&entry_path) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        // Use kernel `readdir` d_type (`file_type()`) directly without spawning a blocking `stat`
        // unless the entry is a symlink whose target type must be resolved.
        let is_dir = match entry.file_type().await {
            Ok(ft) if ft.is_symlink() => tokio::fs::metadata(&entry_path)
                .await
                .is_ok_and(|m| m.is_dir()),
            Ok(ft) => ft.is_dir(),
            Err(_) => false,
        };
        entries.push((name, is_dir));
    }

    entries.sort_by(|a, b| cmp_case_insensitive(&a.0, &b.0));

    if entries.is_empty() {
        return Ok(ToolOutput::text("(empty directory)"));
    }

    let entry_limit_reached = entries.len() > effective_limit;
    let formatted: Vec<String> = entries
        .into_iter()
        .take(effective_limit)
        .map(|(mut name, is_dir)| {
            if is_dir {
                name.push('/');
            }
            name
        })
        .collect();

    let raw_output = formatted.join("\n");
    let truncation = truncate_head(&raw_output, usize::MAX, DEFAULT_MAX_BYTES);

    let mut output = truncation.content;
    let mut notices = Vec::new();
    if entry_limit_reached {
        notices.push(format!(
            "{effective_limit} entries limit reached. Use limit={} for more",
            effective_limit * 2
        ));
    }
    if truncation.truncated {
        notices.push(format!("{} limit reached", format_size(DEFAULT_MAX_BYTES)));
    }
    if !notices.is_empty() {
        output.push_str(&format!("\n\n[{}]", notices.join(". ")));
    }

    Ok(ToolOutput::text(output))
}

/// Zero-allocation case-insensitive lexicographical comparison (with deterministic tie-break).
fn cmp_case_insensitive(a: &str, b: &str) -> Ordering {
    let mut ia = a.chars().flat_map(char::to_lowercase);
    let mut ib = b.chars().flat_map(char::to_lowercase);
    loop {
        match (ia.next(), ib.next()) {
            (Some(ca), Some(cb)) => match ca.cmp(&cb) {
                Ordering::Equal => continue,
                non_eq => return non_eq,
            },
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (None, None) => return a.cmp(b),
        }
    }
}
