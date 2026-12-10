use crate::tools::{ToolContext, ToolOutput};
use crate::truncate::{
    DEFAULT_MAX_BYTES, GREP_MAX_LINE_LENGTH, format_size, truncate_head, truncate_line,
};
use anyhow::{Context, Result, bail};
use globset::Glob;
use grep_regex::RegexMatcherBuilder;
use grep_searcher::{BinaryDetection, Searcher, SearcherBuilder, Sink, SinkContext, SinkMatch};
use ignore::{WalkBuilder, WalkState};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;

const DEFAULT_LIMIT: usize = 100;
const MAX_PARALLEL_GREP_THREADS: usize = 8;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrepInput {
    pub pattern: String,
    pub path: Option<String>,
    pub glob: Option<String>,
    pub ignore_case: Option<bool>,
    pub literal: Option<bool>,
    pub context: Option<usize>,
    pub limit: Option<usize>,
}

pub fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "pattern": {
                "type": "string",
                "description": "Search pattern (regex or literal string)"
            },
            "path": {
                "type": "string",
                "description": "Directory or file to search (default: current directory)"
            },
            "glob": {
                "type": "string",
                "description": "Filter files by glob pattern relative to path, e.g. 'src/**/*.rs'. Without '/', e.g. '*.rs', it matches file names at any depth"
            },
            "ignoreCase": {
                "type": "boolean",
                "description": "Case-insensitive search (default: false)"
            },
            "literal": {
                "type": "boolean",
                "description": "Treat pattern as literal string instead of regex (default: false)"
            },
            "context": {
                "type": "integer",
                "minimum": 0,
                "description": "Number of lines to show before and after each match (default: 0)"
            },
            "limit": {
                "type": "integer",
                "minimum": 1,
                "description": "Maximum number of matches to return (default: 100)"
            }
        },
        "required": ["pattern"]
    })
}

pub fn description() -> String {
    format!(
        "Search file contents for a pattern. Returns matching lines with file paths and line numbers. Respects .gitignore and security policy. Output is truncated to {} matches or {} (whichever is hit first). Long lines are truncated to {} chars.",
        DEFAULT_LIMIT,
        format_size(DEFAULT_MAX_BYTES),
        GREP_MAX_LINE_LENGTH
    )
}

struct RenderedLine {
    is_match: bool,
    text: String,
}

struct FileMatches {
    rel_display: String,
    lines: Vec<RenderedLine>,
}

fn parallel_walk_threads() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get().clamp(1, MAX_PARALLEL_GREP_THREADS))
        .unwrap_or(4)
}

pub async fn execute(ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
    let input: GrepInput = serde_json::from_value(args)?;
    let raw_path = input.path.as_deref().unwrap_or(".");
    let search_path = ctx.security.resolve_read_path(raw_path)?;

    if !search_path.exists() {
        bail!("Path not found: {raw_path}");
    }

    let effective_limit = input.limit.unwrap_or(DEFAULT_LIMIT).max(1);
    let context_lines = input.context.unwrap_or(0);
    let ignore_case = input.ignore_case.unwrap_or(false);
    let literal = input.literal.unwrap_or(false);

    let matcher = RegexMatcherBuilder::new()
        .case_insensitive(ignore_case)
        .fixed_strings(literal)
        .build(&input.pattern)
        .with_context(|| format!("Invalid search pattern: {}", input.pattern))?;

    let glob_matcher = match &input.glob {
        Some(g) => {
            let posix = g.replace('\\', "/");
            let pat = if posix.contains('/') {
                posix.trim_start_matches("./").to_string()
            } else {
                format!("**/{posix}")
            };
            Some(
                Glob::new(&pat)
                    .with_context(|| format!("Invalid glob filter: {g}"))?
                    .compile_matcher(),
            )
        }
        None => None,
    };

    let security = ctx.security.clone();
    let is_dir = search_path.is_dir();

    let (output_lines, match_limit_reached, any_line_truncated) =
        tokio::task::spawn_blocking(move || -> Result<(Vec<String>, bool, bool)> {
            let build_searcher = || {
                SearcherBuilder::new()
                    .binary_detection(BinaryDetection::quit(b'\x00'))
                    .line_number(true)
                    .before_context(context_lines)
                    .after_context(context_lines)
                    .build()
            };

            if !is_dir {
                if security.is_sensitive_path(&search_path) {
                    return Ok((Vec::new(), false, false));
                }
                let rel_display = search_path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| search_path.display().to_string());
                if let Some(ref gm) = glob_matcher {
                    let file_name_match = search_path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| gm.is_match(n));
                    if !gm.is_match(&rel_display) && !file_name_match {
                        return Ok((Vec::new(), false, false));
                    }
                }

                let mut searcher = build_searcher();
                let global_matches = AtomicUsize::new(0);
                let mut lines = Vec::new();
                let mut limit_reached = false;
                let mut lines_truncated = false;
                let mut sink = GrepSink {
                    rel_display: &rel_display,
                    lines: &mut lines,
                    global_matches: &global_matches,
                    effective_limit,
                    limit_reached: &mut limit_reached,
                    lines_truncated: &mut lines_truncated,
                };
                let _ = searcher.search_path(&matcher, &search_path, &mut sink);
                let out = lines.into_iter().map(|l| l.text).collect();
                return Ok((out, limit_reached, lines_truncated));
            }

            // Bounded multi-threaded parallel walk with lock-free MPSC aggregation and early quit.
            let security_filter = security.clone();
            let walker = WalkBuilder::new(&search_path)
                .threads(parallel_walk_threads())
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
                .build_parallel();

            let global_matches = Arc::new(AtomicUsize::new(0));
            let limit_reached = Arc::new(AtomicBool::new(false));
            let lines_truncated = Arc::new(AtomicBool::new(false));
            let (tx, rx) = mpsc::channel::<FileMatches>();

            walker.run(|| {
                let mut searcher = build_searcher();
                let matcher = matcher.clone();
                let glob_matcher = glob_matcher.clone();
                let security = security.clone();
                let search_root = search_path.clone();
                let global_matches = global_matches.clone();
                let limit_reached = limit_reached.clone();
                let lines_truncated = lines_truncated.clone();
                let tx = tx.clone();

                Box::new(move |entry_res| {
                    if global_matches.load(Ordering::Relaxed) >= effective_limit {
                        limit_reached.store(true, Ordering::Relaxed);
                        return WalkState::Quit;
                    }

                    let Ok(entry) = entry_res else {
                        return WalkState::Continue;
                    };
                    if !entry.file_type().is_some_and(|t| t.is_file()) {
                        return WalkState::Continue;
                    }

                    let file_path = entry.path();
                    if security.is_sensitive_path(file_path) {
                        return WalkState::Continue;
                    }

                    let rel_display = to_posix_relative(file_path, &search_root);
                    if let Some(ref gm) = glob_matcher {
                        let file_name_match = file_path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| gm.is_match(n));
                        if !gm.is_match(&rel_display) && !file_name_match {
                            return WalkState::Continue;
                        }
                    }

                    let mut file_lines = Vec::new();
                    let mut local_limit_hit = false;
                    let mut local_trunc = false;
                    let mut sink = GrepSink {
                        rel_display: &rel_display,
                        lines: &mut file_lines,
                        global_matches: &global_matches,
                        effective_limit,
                        limit_reached: &mut local_limit_hit,
                        lines_truncated: &mut local_trunc,
                    };
                    let _ = searcher.search_path(&matcher, file_path, &mut sink);

                    if local_trunc {
                        lines_truncated.store(true, Ordering::Relaxed);
                    }
                    if local_limit_hit {
                        limit_reached.store(true, Ordering::Relaxed);
                    }
                    if !file_lines.is_empty() {
                        let _ = tx.send(FileMatches {
                            rel_display,
                            lines: file_lines,
                        });
                    }

                    if global_matches.load(Ordering::Relaxed) >= effective_limit {
                        limit_reached.store(true, Ordering::Relaxed);
                        WalkState::Quit
                    } else {
                        WalkState::Continue
                    }
                })
            });
            drop(tx);

            let mut groups: Vec<FileMatches> = rx.into_iter().collect();
            groups.sort_by(|a, b| a.rel_display.cmp(&b.rel_display));

            let mut results = Vec::new();
            let mut emitted_matches = 0usize;
            let mut hit_cap = limit_reached.load(Ordering::Relaxed);

            'outer: for group in groups {
                for line in group.lines {
                    if line.is_match {
                        if emitted_matches >= effective_limit {
                            hit_cap = true;
                            break 'outer;
                        }
                        emitted_matches += 1;
                    }
                    results.push(line.text);
                }
            }

            Ok((results, hit_cap, lines_truncated.load(Ordering::Relaxed)))
        })
        .await??;

    if output_lines.is_empty() {
        return Ok(ToolOutput::text("No matches found"));
    }

    let raw_output = output_lines.join("\n");
    let truncation = truncate_head(&raw_output, usize::MAX, DEFAULT_MAX_BYTES);

    let mut output = truncation.content;
    let mut notices = Vec::new();
    if match_limit_reached {
        notices.push(format!(
            "{effective_limit} matches limit reached. Use limit={} for more, or refine pattern",
            effective_limit * 2
        ));
    }
    if truncation.truncated {
        notices.push(format!("{} limit reached", format_size(DEFAULT_MAX_BYTES)));
    }
    if any_line_truncated {
        notices.push(format!(
            "Some lines truncated to {GREP_MAX_LINE_LENGTH} chars. Use read tool to see full lines"
        ));
    }
    if !notices.is_empty() {
        output.push_str(&format!("\n\n[{}]", notices.join(". ")));
    }

    Ok(ToolOutput::text(output))
}

fn to_posix_relative(path: &Path, root: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    match rel.to_string_lossy() {
        std::borrow::Cow::Borrowed(s) if !s.contains('\\') => s.to_string(),
        other => other.replace('\\', "/"),
    }
}

struct GrepSink<'a> {
    rel_display: &'a str,
    lines: &'a mut Vec<RenderedLine>,
    global_matches: &'a AtomicUsize,
    effective_limit: usize,
    limit_reached: &'a mut bool,
    lines_truncated: &'a mut bool,
}

impl Sink for GrepSink<'_> {
    type Error = std::io::Error;

    fn matched(&mut self, _searcher: &Searcher, mat: &SinkMatch<'_>) -> Result<bool, Self::Error> {
        let prev = self.global_matches.fetch_add(1, Ordering::Relaxed);
        if prev >= self.effective_limit {
            *self.limit_reached = true;
            return Ok(false);
        }

        let line_num = mat.line_number().unwrap_or(0);
        let raw = String::from_utf8_lossy(mat.bytes());
        let clean = raw.trim_end_matches(&['\r', '\n'][..]);
        let (truncated_text, was_trunc) = truncate_line(clean, GREP_MAX_LINE_LENGTH);
        if was_trunc {
            *self.lines_truncated = true;
        }
        self.lines.push(RenderedLine {
            is_match: true,
            text: format!("{}:{}: {}", self.rel_display, line_num, truncated_text),
        });
        if prev + 1 >= self.effective_limit {
            *self.limit_reached = true;
            return Ok(false);
        }
        Ok(true)
    }

    fn context(
        &mut self,
        _searcher: &Searcher,
        ctx: &SinkContext<'_>,
    ) -> Result<bool, Self::Error> {
        if *self.limit_reached {
            return Ok(false);
        }
        let line_num = ctx.line_number().unwrap_or(0);
        let raw = String::from_utf8_lossy(ctx.bytes());
        let clean = raw.trim_end_matches(&['\r', '\n'][..]);
        let (truncated_text, was_trunc) = truncate_line(clean, GREP_MAX_LINE_LENGTH);
        if was_trunc {
            *self.lines_truncated = true;
        }
        self.lines.push(RenderedLine {
            is_match: false,
            text: format!("{}-{}- {}", self.rel_display, line_num, truncated_text),
        });
        Ok(true)
    }
}
