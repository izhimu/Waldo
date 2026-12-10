use crate::tools::{ToolContext, ToolOutput};
use crate::truncate::{DEFAULT_MAX_BYTES, format_size, truncate_head};
use anyhow::{Context, Result, bail};
use globset::Glob;
use ignore::WalkBuilder;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path;

const DEFAULT_LIMIT: usize = 1000;

#[derive(Debug, Deserialize)]
pub struct FindInput {
    pub pattern: String,
    pub path: Option<String>,
    pub limit: Option<usize>,
}

pub fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "pattern": {
                "type": "string",
                "description": "Glob pattern relative to the search directory, e.g. 'src/**/*.rs'. Without '/', e.g. '*.rs', it matches file names at any depth"
            },
            "path": {
                "type": "string",
                "description": "Directory to search in (default: current directory)"
            },
            "limit": {
                "type": "integer",
                "minimum": 1,
                "description": "Maximum number of results (default: 1000)"
            }
        },
        "required": ["pattern"]
    })
}

pub fn description() -> String {
    format!(
        "Search for files by glob pattern. Returns matching file paths relative to the search directory. Respects .gitignore and security policy. Output is truncated to {} results or {} (whichever is hit first).",
        DEFAULT_LIMIT,
        format_size(DEFAULT_MAX_BYTES)
    )
}

pub async fn execute(ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
    let input: FindInput = serde_json::from_value(args)?;
    let raw_path = input.path.as_deref().unwrap_or(".");
    let search_dir = ctx.security.resolve_read_path(raw_path)?;

    if !search_dir.exists() {
        bail!("Path not found: {raw_path}");
    }
    if !search_dir.is_dir() {
        bail!("Not a directory: {raw_path}");
    }

    let effective_limit = input.limit.unwrap_or(DEFAULT_LIMIT).max(1);
    let normalized_pattern = normalize_find_pattern(&input.pattern);
    let matcher = Glob::new(&normalized_pattern)
        .with_context(|| format!("Invalid glob pattern: {}", input.pattern))?
        .compile_matcher();

    let security = ctx.security.clone();
    let search_root = search_dir.clone();
    let has_slash = input.pattern.contains('/') || input.pattern.contains('\\');

    let (mut matches, limit_reached) =
        tokio::task::spawn_blocking(move || -> Result<(Vec<String>, bool)> {
            let mut results = Vec::new();
            let mut reached = false;
            let security_filter = security.clone();

            let walker = WalkBuilder::new(&search_root)
                .hidden(false)
                .git_ignore(true)
                .git_global(true)
                .git_exclude(true)
                .filter_entry(move |entry| {
                    if entry.file_name() == ".git" {
                        return false;
                    }
                    if entry.depth() > 0
                        && entry.file_type().is_some_and(|t| t.is_dir())
                        && security_filter.is_sensitive_dir(entry.path())
                    {
                        return false;
                    }
                    true
                })
                .build();

            for entry_res in walker {
                let Ok(entry) = entry_res else {
                    continue;
                };
                if entry.depth() == 0 {
                    continue;
                }
                let path = entry.path();
                if security.is_sensitive_path(path) {
                    continue;
                }
                let rel = to_posix_relative(path, &search_root);
                let is_dir = entry.file_type().is_some_and(|t| t.is_dir());

                let matched = matcher.is_match(&rel)
                    || (!has_slash
                        && path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| matcher.is_match(n)));

                if matched {
                    if results.len() >= effective_limit {
                        reached = true;
                        break;
                    }
                    if is_dir {
                        results.push(format!("{rel}/"));
                    } else {
                        results.push(rel);
                    }
                }
            }
            Ok((results, reached))
        })
        .await??;

    if matches.is_empty() {
        return Ok(ToolOutput::text("No files found matching pattern"));
    }

    matches.sort();
    let raw_output = matches.join("\n");
    let truncation = truncate_head(&raw_output, usize::MAX, DEFAULT_MAX_BYTES);

    let mut output = truncation.content;
    let mut notices = Vec::new();
    if limit_reached {
        notices.push(format!(
            "{effective_limit} results limit reached. Use limit={} for more, or refine pattern",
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

fn normalize_find_pattern(pattern: &str) -> String {
    let posix = pattern.replace('\\', "/");
    let trimmed = posix.trim_start_matches("./");
    if trimmed.contains('/') {
        trimmed.to_string()
    } else {
        format!("**/{trimmed}")
    }
}

fn to_posix_relative(path: &Path, root: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    match rel.to_string_lossy() {
        std::borrow::Cow::Borrowed(s) if !s.contains('\\') => s.to_string(),
        other => other.replace('\\', "/"),
    }
}
