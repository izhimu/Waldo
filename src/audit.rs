use crate::config::{AuditConfig, DEFAULT_MAX_AUDIT_LOG_SIZE_MB};
use crate::tools::tasks::TaskAuditMeta;
use crate::truncate::format_size;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::borrow::Cow;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use tokio::fs::OpenOptions;
use tokio::io::AsyncWriteExt;
use tokio::sync::{Mutex, broadcast};

const AUDIT_BROADCAST_CAPACITY: usize = 512;
/// Cap individual string fields recorded in `audit.jsonl` / GUI memory at 16 KB so normal `edit`
/// diffs render in full while multi-MB `write` payloads do not bloat disk logs or RAM.
const MAX_AUDIT_STRING_BYTES: usize = 16 * 1024;
const TAIL_READ_CHUNK_BYTES: u64 = 64 * 1024;
const DEFAULT_MAX_AUDIT_LOG_BYTES: u64 = DEFAULT_MAX_AUDIT_LOG_SIZE_MB * 1024 * 1024;

#[derive(Debug, Serialize)]
pub struct AuditRecord<'a> {
    pub timestamp: &'a str,
    pub session_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel_rtt_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_task_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task_title: Option<&'a str>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_rtt_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_title: Option<String>,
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
    written_bytes: u64,
}

const MEMORY_FALLBACK_AUDIT_RING_CAP: usize = 500;

pub struct AuditLogger {
    file_path: std::sync::RwLock<Option<PathBuf>>,
    max_log_bytes: AtomicU64,
    redact_secrets: AtomicBool,
    writer: Mutex<Option<CachedAuditFile>>,
    memory_ring: std::sync::Mutex<std::collections::VecDeque<AuditEntry>>,
    tx: broadcast::Sender<AuditEntry>,
}

impl AuditLogger {
    pub fn new(file_path: Option<PathBuf>) -> Self {
        Self::with_options(file_path, DEFAULT_MAX_AUDIT_LOG_BYTES, true)
    }

    pub fn from_config(cfg: &AuditConfig) -> Self {
        Self::with_options(
            cfg.log_file.clone(),
            cfg.max_log_size_mb.saturating_mul(1024 * 1024),
            cfg.redact_secrets,
        )
    }

    pub fn with_options(
        file_path: Option<PathBuf>,
        max_log_bytes: u64,
        redact_secrets: bool,
    ) -> Self {
        let (tx, _) = broadcast::channel(AUDIT_BROADCAST_CAPACITY);
        Self {
            file_path: std::sync::RwLock::new(file_path),
            max_log_bytes: AtomicU64::new(max_log_bytes),
            redact_secrets: AtomicBool::new(redact_secrets),
            writer: Mutex::new(None),
            memory_ring: std::sync::Mutex::new(std::collections::VecDeque::new()),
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

    pub fn set_max_log_bytes(&self, max_log_bytes: u64) {
        self.max_log_bytes.store(max_log_bytes, Ordering::Relaxed);
    }

    pub fn set_redact_secrets(&self, enabled: bool) {
        self.redact_secrets.store(enabled, Ordering::Relaxed);
    }

    pub fn prepare_arguments(&self, arguments: &Value) -> Value {
        sanitize_audit_arguments(arguments, self.redact_secrets.load(Ordering::Relaxed))
    }

    pub fn subscribe(&self) -> broadcast::Receiver<AuditEntry> {
        self.tx.subscribe()
    }

    /// Loads up to `limit` recent audit entries (newest-first) from `audit.jsonl` when disk
    /// persistence is configured, or from the bounded in-memory fallback ring when `log_file` is `None`.
    pub fn recent_entries(&self, limit: usize) -> Vec<AuditEntry> {
        if limit == 0 {
            return Vec::new();
        }
        if let Some(path) = self.log_file() {
            return load_recent_audit_entries(&path, limit);
        }
        let guard = self.memory_ring.lock().expect("audit memory ring poisoned");
        guard.iter().take(limit).cloned().collect()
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
        let compacted = self.prepare_arguments(arguments);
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
        self.record_compacted_with_node(
            session_id,
            client_id,
            None,
            None,
            tool,
            arguments,
            status,
            duration_ms,
            error,
        )
        .await;
    }

    /// Record an audit entry including distributed worker `node_id` and tunnel RTT telemetry.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_compacted_with_node(
        &self,
        session_id: Option<&str>,
        client_id: Option<&str>,
        node_id: Option<&str>,
        tunnel_rtt_ms: Option<u64>,
        tool: &str,
        arguments: Value,
        status: &str,
        duration_ms: u128,
        error: Option<&str>,
    ) {
        self.record_compacted_with_node_and_task(
            session_id,
            client_id,
            node_id,
            tunnel_rtt_ms,
            None,
            tool,
            arguments,
            status,
            duration_ms,
            error,
        )
        .await;
    }

    /// Record an audit entry including distributed worker `node_id`, tunnel RTT, and optional task lineage.
    #[allow(clippy::too_many_arguments)]
    pub async fn record_compacted_with_node_and_task(
        &self,
        session_id: Option<&str>,
        client_id: Option<&str>,
        node_id: Option<&str>,
        tunnel_rtt_ms: Option<u64>,
        task_meta: Option<&TaskAuditMeta>,
        tool: &str,
        arguments: Value,
        status: &str,
        duration_ms: u128,
        error: Option<&str>,
    ) {
        let timestamp = Utc::now().to_rfc3339();
        let sanitized_args = if self.redact_secrets.load(Ordering::Relaxed) {
            sanitize_audit_arguments(&arguments, true)
        } else {
            compact_audit_arguments(&arguments)
        };
        let task_id_ref = task_meta.and_then(|m| m.task_id.as_deref());
        let parent_task_id_ref = task_meta.and_then(|m| m.parent_task_id.as_deref());
        let task_title_ref = task_meta.and_then(|m| m.task_title.as_deref());

        tracing::info!(
            target: "waldo::audit",
            tool = tool,
            node = node_id.unwrap_or("local"),
            task_id = task_id_ref.unwrap_or("-"),
            status = status,
            duration_ms = duration_ms,
            rtt_ms = tunnel_rtt_ms.unwrap_or(0),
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
                node_id,
                tunnel_rtt_ms,
                task_id: task_id_ref,
                parent_task_id: parent_task_id_ref,
                task_title: task_title_ref,
                tool,
                arguments: &sanitized_args,
                status,
                duration_ms,
                error,
            };
            let mut line = serde_json::to_string(&record).ok()?;
            line.push('\n');
            Some(line)
        });

        // Only allocate `AuditEntry` when broadcasting to live subscribers (e.g. GUI)
        // or buffering in memory-only mode (`target_path.is_none()`).
        let has_receivers = self.tx.receiver_count() > 0;
        if has_receivers || target_path.is_none() {
            let owned = AuditEntry {
                timestamp,
                session_id: session_id.map(String::from),
                client_id: client_id.map(String::from),
                node_id: node_id.map(String::from),
                tunnel_rtt_ms,
                task_id: task_id_ref.map(String::from),
                parent_task_id: parent_task_id_ref.map(String::from),
                task_title: task_title_ref.map(String::from),
                tool: tool.to_string(),
                arguments: sanitized_args,
                status: status.to_string(),
                duration_ms,
                error: error.map(String::from),
            };
            if target_path.is_none() {
                let mut ring = self.memory_ring.lock().expect("audit memory ring poisoned");
                ring.push_front(owned.clone());
                while ring.len() > MEMORY_FALLBACK_AUDIT_RING_CAP {
                    ring.pop_back();
                }
            }
            if has_receivers {
                let _ = self.tx.send(owned);
            }
        }

        let (Some(path), Some(line)) = (target_path, serialized_line) else {
            return;
        };

        let line_len = line.len() as u64;
        let max_bytes = self.max_log_bytes.load(Ordering::Relaxed);
        let mut writer_guard = self.writer.lock().await;

        // Rotate `audit.jsonl` -> `audit.jsonl.1` when size threshold is reached.
        if max_bytes > 0
            && let Some(ref cached) = *writer_guard
            && cached.path == path
            && cached.written_bytes > 0
            && cached.written_bytes.saturating_add(line_len) > max_bytes
        {
            *writer_guard = None;
            rotate_audit_file(&path).await;
        }

        let needs_open = writer_guard
            .as_ref()
            .is_none_or(|cached| cached.path != path);

        if needs_open {
            match open_private_audit_file(&path, max_bytes, line_len).await {
                Some(opened) => {
                    *writer_guard = Some(opened);
                }
                None => {
                    *writer_guard = None;
                    return;
                }
            }
        }

        if let Some(ref mut cached) = *writer_guard {
            if cached.file.write_all(line.as_bytes()).await.is_err()
                || cached.file.flush().await.is_err()
            {
                // Drop stale file handle so next record retries opening cleanly.
                *writer_guard = None;
            } else {
                cached.written_bytes = cached.written_bytes.saturating_add(line_len);
            }
        }
    }
}

fn rotated_audit_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".1");
    PathBuf::from(os)
}

async fn rotate_audit_file(path: &Path) {
    let backup = rotated_audit_path(path);
    let _ = tokio::fs::rename(path, &backup).await;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o600));
    }
}

async fn open_private_audit_file(
    path: &Path,
    max_bytes: u64,
    incoming_len: u64,
) -> Option<CachedAuditFile> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = tokio::fs::create_dir_all(parent).await;
    }

    if max_bytes > 0
        && let Ok(meta) = tokio::fs::metadata(path).await
        && meta.len() > 0
        && meta.len().saturating_add(incoming_len) > max_bytes
    {
        rotate_audit_file(path).await;
    }

    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
    }

    let file = opts.open(path).await.ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    let written_bytes = file.metadata().await.map(|m| m.len()).unwrap_or(0);
    Some(CachedAuditFile {
        path: path.to_path_buf(),
        file,
        written_bytes,
    })
}

/// Bound any oversized string values inside `arguments` to `MAX_AUDIT_STRING_BYTES` (`16 KB`)
/// and redact common credential tokens (`Bearer`, API keys, secret assignments) by default.
pub fn compact_audit_arguments(val: &Value) -> Value {
    sanitize_audit_arguments(val, true)
}

pub fn sanitize_audit_arguments(val: &Value, redact_secrets: bool) -> Value {
    if !value_needs_sanitization(val, redact_secrets) {
        return val.clone();
    }
    sanitize_value_inner(val, None, redact_secrets)
}

fn value_needs_sanitization(val: &Value, redact_secrets: bool) -> bool {
    match val {
        Value::String(s) => {
            s.len() > MAX_AUDIT_STRING_BYTES || (redact_secrets && string_may_contain_secret(s))
        }
        Value::Array(arr) => arr
            .iter()
            .any(|v| value_needs_sanitization(v, redact_secrets)),
        Value::Object(map) => map.iter().any(|(k, v)| {
            (redact_secrets && is_sensitive_arg_key(k) && v.as_str().is_some_and(|s| !s.is_empty()))
                || value_needs_sanitization(v, redact_secrets)
        }),
        _ => false,
    }
}

fn is_sensitive_arg_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "password"
            | "passwd"
            | "secret"
            | "client_secret"
            | "clientsecret"
            | "access_token"
            | "accesstoken"
            | "refresh_token"
            | "refreshtoken"
            | "auth_token"
            | "authtoken"
            | "api_key"
            | "apikey"
            | "private_key"
            | "privatekey"
            | "authorization"
    )
}

fn sanitize_value_inner(val: &Value, key_hint: Option<&str>, redact_secrets: bool) -> Value {
    if redact_secrets
        && let Some(k) = key_hint
        && is_sensitive_arg_key(k)
        && let Value::String(s) = val
        && !s.is_empty()
    {
        return Value::String("[REDACTED]".to_string());
    }

    match val {
        Value::String(s) => {
            let truncated: Cow<'_, str> = if s.len() > MAX_AUDIT_STRING_BYTES {
                let mut end = MAX_AUDIT_STRING_BYTES;
                while end > 0 && !s.is_char_boundary(end) {
                    end -= 1;
                }
                Cow::Owned(format!(
                    "{}… [truncated {} total in audit log]",
                    &s[..end],
                    format_size(s.len())
                ))
            } else {
                Cow::Borrowed(s.as_str())
            };
            let final_str = if redact_secrets && string_may_contain_secret(&truncated) {
                redact_secrets_in_text(&truncated).into_owned()
            } else {
                truncated.into_owned()
            };
            Value::String(final_str)
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .map(|v| sanitize_value_inner(v, None, redact_secrets))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), sanitize_value_inner(v, Some(k), redact_secrets)))
                .collect(),
        ),
        other => other.clone(),
    }
}

#[inline]
fn string_may_contain_secret(s: &str) -> bool {
    const PREFIX_MARKERS: &[&str] = &[
        "sk-",
        "ghp_",
        "gho_",
        "ghs_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "AKIA",
        "AIza",
        "waldo_",
        "-----BEGIN ",
    ];
    if PREFIX_MARKERS.iter().any(|m| s.contains(m)) {
        return true;
    }
    let lower = s.to_ascii_lowercase();
    lower.contains("bearer ")
        || lower.contains("password=")
        || lower.contains("passwd=")
        || lower.contains("secret=")
        || lower.contains("token=")
        || lower.contains("api_key=")
        || lower.contains("apikey=")
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'+' | b'/' | b'=')
}

fn redact_secrets_in_text(input: &str) -> Cow<'_, str> {
    if !string_may_contain_secret(input) {
        return Cow::Borrowed(input);
    }

    let mut text = input.to_string();

    // 1. Redact PEM private key blocks
    while let Some(begin) = text.find("-----BEGIN ") {
        if let Some(rel_end) = text[begin..].find("-----END ") {
            let tail_start = begin + rel_end;
            let after_end = text[tail_start..]
                .find("-----")
                .and_then(|first| {
                    let rest = tail_start + first + 5;
                    text[rest..].find("-----").map(|second| rest + second + 5)
                })
                .unwrap_or(text.len());
            if text[begin..after_end].contains("PRIVATE KEY") {
                text.replace_range(begin..after_end, "[REDACTED_PRIVATE_KEY]");
                continue;
            }
        }
        break;
    }

    // 2. Redact `Bearer <token>` (case-insensitive `Bearer `)
    text = redact_bearer_tokens(&text);

    // 3. Redact known high-confidence API token prefixes
    for (prefix, min_len) in [
        ("github_pat_", 24usize),
        ("sk-", 20),
        ("ghp_", 20),
        ("gho_", 20),
        ("ghs_", 20),
        ("glpat-", 18),
        ("xoxb-", 18),
        ("xoxp-", 18),
        ("AKIA", 20),
        ("AIza", 32),
        ("waldo_", 22),
    ] {
        text = redact_prefixed_tokens(&text, prefix, min_len);
    }

    // 4. Redact `KEY=VALUE` / `--password=VALUE` assignments for sensitive names
    text = redact_kv_assignments(&text);

    Cow::Owned(text)
}

fn redact_bearer_tokens(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if i + 7 <= bytes.len() && bytes[i..i + 7].eq_ignore_ascii_case(b"bearer ") {
            let mut j = i + 7;
            while j < bytes.len() && bytes[j] == b' ' {
                j += 1;
            }
            let tok_start = j;
            while j < bytes.len() && is_token_char(bytes[j]) {
                j += 1;
            }
            if j - tok_start >= 12 {
                out.push_str(&s[i..i + 7]);
                out.push_str("[REDACTED]");
                i = j;
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_prefixed_tokens(s: &str, prefix: &str, min_total_len: usize) -> String {
    let mut out = String::with_capacity(s.len());
    let mut cursor = 0usize;
    while let Some(rel) = s[cursor..].find(prefix) {
        let start = cursor + rel;
        let prev_is_ident = start > 0 && s.as_bytes()[start - 1].is_ascii_alphanumeric();
        out.push_str(&s[cursor..start]);
        let mut end = start + prefix.len();
        let bytes = s.as_bytes();
        while end < bytes.len()
            && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'-' | b'_'))
        {
            end += 1;
        }
        if !prev_is_ident && (end - start) >= min_total_len {
            out.push_str(prefix);
            out.push_str("[REDACTED]");
        } else {
            out.push_str(&s[start..end]);
        }
        cursor = end;
    }
    out.push_str(&s[cursor..]);
    out
}

fn redact_kv_assignments(s: &str) -> String {
    const KEYS: &[&str] = &[
        "password=",
        "passwd=",
        "client_secret=",
        "auth_token=",
        "access_token=",
        "refresh_token=",
        "api_key=",
        "apikey=",
        "secret=",
        "token=",
    ];
    let lower = s.to_ascii_lowercase();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let mut matched_key_len = None;
        for key in KEYS {
            if lower[i..].starts_with(key) {
                let boundary_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
                if boundary_ok {
                    matched_key_len = Some(key.len());
                    break;
                }
            }
        }

        if let Some(klen) = matched_key_len {
            let val_start = i + klen;
            if val_start < bytes.len() {
                let quote = matches!(bytes[val_start], b'"' | b'\'').then(|| bytes[val_start]);
                let content_start = val_start + usize::from(quote.is_some());
                let mut end = content_start;
                if let Some(q) = quote {
                    while end < bytes.len() && bytes[end] != q && bytes[end] != b'\n' {
                        end += 1;
                    }
                } else {
                    while end < bytes.len()
                        && !bytes[end].is_ascii_whitespace()
                        && !matches!(bytes[end], b'&' | b';' | b',' | b'"' | b'\'')
                    {
                        end += 1;
                    }
                }
                let val_slice = &s[content_start..end];
                if val_slice.len() >= 6 && !val_slice.starts_with("[REDACTED") {
                    out.push_str(&s[i..content_start]);
                    out.push_str("[REDACTED]");
                    if let Some(q) = quote
                        && end < bytes.len()
                        && bytes[end] == q
                    {
                        out.push(q as char);
                        i = end + 1;
                    } else {
                        i = end;
                    }
                    continue;
                }
            }
        }

        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Load up to `limit` most recent audit entries from a JSONL file in $O(\text{limit})$ time
/// by seeking backward from the end of the file in 64 KB chunks (returned newest-first).
/// Automatically falls back to `audit.jsonl.1` when a recent rotation left fewer than `limit` entries.
pub fn load_recent_audit_entries(path: &Path, limit: usize) -> Vec<AuditEntry> {
    if limit == 0 {
        return Vec::new();
    }
    let mut entries = load_recent_from_single_file(path, limit);
    if entries.len() < limit {
        let backup = rotated_audit_path(path);
        if backup.exists() {
            let remaining = limit - entries.len();
            entries.extend(load_recent_from_single_file(&backup, remaining));
        }
    }
    entries
}

fn load_recent_from_single_file(path: &Path, limit: usize) -> Vec<AuditEntry> {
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

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o600,
                "audit.jsonl must enforce 0600 private permissions"
            );
        }
    }

    #[tokio::test]
    async fn redacts_secrets_and_rotates_audit_file_cleanly() {
        let tmp = TempDir::new().unwrap();
        let log_path = tmp.path().join("audit.jsonl");
        let logger = AuditLogger::with_options(Some(log_path.clone()), 1500, true);

        for i in 1..=8 {
            logger
                .record(
                    Some("sess-sec"),
                    "bash",
                    &json!({
                        "command": format!("curl -H 'Authorization: Bearer secret_bearer_token_123456' https://api.example.com/{i} && CUSTOM_PASSWORD=my_super_secret_pw echo sk-abcdefghijklmnopqrstuvwxyz123456"),
                        "client_secret": "raw-oauth-client-secret"
                    }),
                    "ok",
                    1,
                    None,
                )
                .await;
        }

        let backup_path = rotated_audit_path(&log_path);
        assert!(
            backup_path.exists(),
            "audit.jsonl.1 should exist after size rotation"
        );

        let recent = load_recent_audit_entries(&log_path, 6);
        assert_eq!(
            recent.len(),
            6,
            "tail loader should seamlessly span current and .1 rotated log"
        );
        let cmd_logged = recent[0].arguments["command"].as_str().unwrap();
        assert!(!cmd_logged.contains("secret_bearer_token_123456"));
        assert!(!cmd_logged.contains("my_super_secret_pw"));
        assert!(!cmd_logged.contains("sk-abcdefghijklmnopqrstuvwxyz123456"));
        assert!(cmd_logged.contains("Bearer [REDACTED]"));
        assert!(cmd_logged.contains("CUSTOM_PASSWORD=[REDACTED]"));
        assert!(cmd_logged.contains("sk-[REDACTED]"));
        assert_eq!(
            recent[0].arguments["client_secret"].as_str(),
            Some("[REDACTED]")
        );
    }
}
