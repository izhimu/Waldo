use crate::truncate::format_size;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use tokio::fs::OpenOptions;
use tokio::io::AsyncWriteExt;
use tokio::sync::{Mutex, broadcast};

const AUDIT_BROADCAST_CAPACITY: usize = 512;
/// Cap individual string fields recorded in `audit.jsonl` / GUI memory at 16 KB so normal `edit`
/// diffs render in full while multi-MB `write` payloads do not bloat disk logs or RAM.
const MAX_AUDIT_STRING_BYTES: usize = 16 * 1024;
const TAIL_READ_CHUNK_BYTES: u64 = 64 * 1024;

#[derive(Debug, Serialize)]
pub struct AuditRecord<'a> {
    pub timestamp: &'a str,
    pub session_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<&'a str>,
    pub tool: &'a str,
    pub arguments: &'a Value,
    pub status: &'a str,
    pub duration_ms: u128,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<&'a str>,
}

/// Owned representation of an audit log entry, used for JSONL loading and real-time UI streaming.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp: String,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    pub tool: String,
    #[serde(default)]
    pub arguments: Value,
    pub status: String,
    pub duration_ms: u128,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

struct CachedAuditFile {
    path: PathBuf,
    file: tokio::fs::File,
}

pub struct AuditLogger {
    file_path: std::sync::RwLock<Option<PathBuf>>,
    writer: Mutex<Option<CachedAuditFile>>,
    tx: broadcast::Sender<AuditEntry>,
}

impl AuditLogger {
    pub fn new(file_path: Option<PathBuf>) -> Self {
        let (tx, _) = broadcast::channel(AUDIT_BROADCAST_CAPACITY);
        Self {
            file_path: std::sync::RwLock::new(file_path),
            writer: Mutex::new(None),
            tx,
        }
    }

    pub fn log_file(&self) -> Option<PathBuf> {
        self.file_path
            .read()
            .expect("audit path lock poisoned")
            .clone()
    }

    pub fn set_log_file(&self, file_path: Option<PathBuf>) {
        *self.file_path.write().expect("audit path lock poisoned") = file_path;
    }

    pub fn subscribe(&self) -> broadcast::Receiver<AuditEntry> {
        self.tx.subscribe()
    }

    pub async fn record(
        &self,
        session_id: Option<&str>,
        tool: &str,
        arguments: &Value,
        status: &str,
        duration_ms: u128,
        error: Option<&str>,
    ) {
        let compacted = compact_audit_arguments(arguments);
        self.record_compacted(session_id, tool, compacted, status, duration_ms, error)
            .await;
    }

    /// Record an audit entry taking ownership of already-compacted `arguments` (zero extra clone).
    pub async fn record_compacted(
        &self,
        session_id: Option<&str>,
        tool: &str,
        arguments: Value,
        status: &str,
        duration_ms: u128,
        error: Option<&str>,
    ) {
        self.record_compacted_with_client(
            session_id,
            None,
            tool,
            arguments,
            status,
            duration_ms,
            error,
        )
        .await;
    }

    /// Record an audit entry with an optional authenticated client identifier (e.g. OAuth `client_id`).
    #[allow(clippy::too_many_arguments)]
    pub async fn record_compacted_with_client(
        &self,
        session_id: Option<&str>,
        client_id: Option<&str>,
        tool: &str,
        arguments: Value,
        status: &str,
        duration_ms: u128,
        error: Option<&str>,
    ) {
        let timestamp = Utc::now().to_rfc3339();

        tracing::info!(
            target: "waldo::audit",
            tool = tool,
            status = status,
            duration_ms = duration_ms,
            session_id = session_id.unwrap_or("-"),
            client_id = client_id.unwrap_or("-"),
            error = error.unwrap_or(""),
            "tool call completed"
        );

        let target_path = self.log_file();
        let serialized_line = target_path.as_ref().and_then(|_| {
            let record = AuditRecord {
                timestamp: &timestamp,
                session_id,
                client_id,
                tool,
                arguments: &arguments,
                status,
                duration_ms,
                error,
            };
            let mut line = serde_json::to_string(&record).ok()?;
            line.push('\n');
            Some(line)
        });

        // Only allocate and broadcast `AuditEntry` if there is at least one active subscriber (e.g. GUI).
        if self.tx.receiver_count() > 0 {
            let owned = AuditEntry {
                timestamp,
                session_id: session_id.map(String::from),
                client_id: client_id.map(String::from),
                tool: tool.to_string(),
                arguments,
                status: status.to_string(),
                duration_ms,
                error: error.map(String::from),
            };
            let _ = self.tx.send(owned);
        }

        let (Some(path), Some(line)) = (target_path, serialized_line) else {
            return;
        };

        let mut writer_guard = self.writer.lock().await;
        let needs_open = writer_guard
            .as_ref()
            .is_none_or(|cached| cached.path != path);

        if needs_open {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = tokio::fs::create_dir_all(parent).await;
            }
            match OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .await
            {
                Ok(file) => {
                    *writer_guard = Some(CachedAuditFile { path, file });
                }
                Err(_) => {
                    *writer_guard = None;
                    return;
                }
            }
        }

        if let Some(ref mut cached) = *writer_guard
            && (cached.file.write_all(line.as_bytes()).await.is_err()
                || cached.file.flush().await.is_err())
        {
            // Drop stale file handle so next record retries opening cleanly.
            *writer_guard = None;
        }
    }
}

/// Bound any oversized string values inside `arguments` to `MAX_AUDIT_STRING_BYTES` (`16 KB`).
/// Fast-paths without allocation checking if no field exceeds the threshold, and clones once otherwise.
pub fn compact_audit_arguments(val: &Value) -> Value {
    if !value_needs_compaction(val) {
        return val.clone();
    }
    compact_value_inner(val)
}

fn value_needs_compaction(val: &Value) -> bool {
    match val {
        Value::String(s) => s.len() > MAX_AUDIT_STRING_BYTES,
        Value::Array(arr) => arr.iter().any(value_needs_compaction),
        Value::Object(map) => map.values().any(value_needs_compaction),
        _ => false,
    }
}

fn compact_value_inner(val: &Value) -> Value {
    match val {
        Value::String(s) if s.len() > MAX_AUDIT_STRING_BYTES => {
            let mut end = MAX_AUDIT_STRING_BYTES;
            while end > 0 && !s.is_char_boundary(end) {
                end -= 1;
            }
            Value::String(format!(
                "{}… [truncated {} total in audit log]",
                &s[..end],
                format_size(s.len())
            ))
        }
        Value::Array(arr) => Value::Array(arr.iter().map(compact_value_inner).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), compact_value_inner(v)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Load up to `limit` most recent audit entries from a JSONL file in $O(\text{limit})$ time
/// by seeking backward from the end of the file in 64 KB chunks (returned newest-first).
pub fn load_recent_audit_entries(path: &Path, limit: usize) -> Vec<AuditEntry> {
    if limit == 0 {
        return Vec::new();
    }
    let Ok(mut file) = File::open(path) else {
        return Vec::new();
    };
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    let file_len = meta.len();
    if file_len == 0 {
        return Vec::new();
    }

    let mut cursor = file_len;
    let mut chunks: Vec<Vec<u8>> = Vec::new();
    let mut newline_count = 0usize;
    let target_newlines = limit.saturating_add(8);

    while cursor > 0 && newline_count <= target_newlines {
        let read_size = cursor.min(TAIL_READ_CHUNK_BYTES);
        cursor -= read_size;
        if file.seek(SeekFrom::Start(cursor)).is_err() {
            break;
        }
        let mut buf = vec![0u8; read_size as usize];
        if file.read_exact(&mut buf).is_err() {
            break;
        }
        newline_count += buf.iter().filter(|&&b| b == b'\n').count();
        chunks.push(buf);
    }

    if chunks.is_empty() {
        return Vec::new();
    }

    let total_tail_bytes: usize = chunks.iter().map(Vec::len).sum();
    let mut combined = Vec::with_capacity(total_tail_bytes);
    for chunk in chunks.into_iter().rev() {
        combined.extend_from_slice(&chunk);
    }

    // If we stopped before byte 0, the leading bytes up to the first `\n` may be a partial line.
    let slice = if cursor > 0 {
        match combined.iter().position(|&b| b == b'\n') {
            Some(idx) => &combined[idx + 1..],
            None => return Vec::new(),
        }
    } else {
        &combined[..]
    };

    let mut results = Vec::with_capacity(limit.min(1024));
    for raw_line in slice.rsplit(|&b| b == b'\n') {
        let trimmed = trim_ascii_whitespace(raw_line);
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(entry) = serde_json::from_slice::<AuditEntry>(trimmed) {
            results.push(entry);
            if results.len() >= limit {
                break;
            }
        }
    }
    results
}

#[inline]
fn trim_ascii_whitespace(bytes: &[u8]) -> &[u8] {
    let Some(first) = bytes.iter().position(|b| !b.is_ascii_whitespace()) else {
        return &[];
    };
    let last = bytes
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .unwrap_or(first);
    &bytes[first..=last]
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::TempDir;

    #[tokio::test]
    async fn reverse_tail_loader_and_persistent_writer_preserve_newest_first_order() {
        let tmp = TempDir::new().unwrap();
        let log_path = tmp.path().join("audit.jsonl");
        let logger = AuditLogger::new(Some(log_path.clone()));

        for idx in 1..=250 {
            logger
                .record(
                    Some("sess-perf"),
                    "read",
                    &json!({ "path": format!("file_{idx}.rs") }),
                    "ok",
                    idx as u128,
                    None,
                )
                .await;
        }

        // Also test oversized payload compaction
        let huge = "x".repeat(MAX_AUDIT_STRING_BYTES + 4096);
        logger
            .record(
                Some("sess-perf"),
                "write",
                &json!({ "path": "big.txt", "content": huge }),
                "ok",
                5,
                None,
            )
            .await;

        let recent = load_recent_audit_entries(&log_path, 10);
        assert_eq!(recent.len(), 10);
        assert_eq!(recent[0].tool, "write");
        assert!(
            recent[0].arguments["content"]
                .as_str()
                .unwrap()
                .contains("truncated")
        );
        assert_eq!(recent[1].arguments["path"].as_str(), Some("file_250.rs"));
        assert_eq!(recent[9].arguments["path"].as_str(), Some("file_242.rs"));
    }
}
