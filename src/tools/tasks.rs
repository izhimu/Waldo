//! Task-scoped MCP execution tracking, batch subagent task fan-out (`start_task` / `list_tasks` / `finish_task`),
//! optional `subpath` subdirectory write fencing, idempotent same-title task resume across context compaction,
//! host external dirty-file & active build-lock probing, per-task `read_only` capability attenuation,
//! sibling collision awareness, and configurable multi-agent MCP prompt guidance.

use crate::config::{SecurityMode, TaskTrackingMode};
use crate::security::{SecurityGuard, normalize_subpath_rel};
use crate::tools::ToolOutput;
use crate::tools::workspaces::{ClusterWorkspaceEntry, WorkspaceCoordinate, security_mode_slug};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::RwLock;
use std::time::{Duration, Instant, SystemTime};
use tokio::process::Command;
use uuid::Uuid;

pub const INTERNAL_PROBE_DIRTY_TOOL: &str = "__waldo_probe_dirty";

const MAX_TRACKED_TASKS: usize = 512;
const MAX_TASK_TITLE_CHARS: usize = 120;
const MAX_TASK_SUMMARY_CHARS: usize = 400;
const MAX_SUBTASKS_PER_BATCH: usize = 16;
const MAX_RECENT_TOUCHED_FILES: usize = 8;
const EXTERNAL_DIRTY_WINDOW_SECS: u64 = 180;
const MAX_EXTERNAL_DIRTY_FILES: usize = 10;
const PROBE_GIT_TIMEOUT_MS: u64 = 800;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SpawnedSubtaskMeta {
    pub task_id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpath: Option<String>,
}

/// Lightweight task lineage metadata attached to `ToolCallOutcome`, `TunnelFrame`, and `AuditEntry`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskAuditMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_task_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpath: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spawned_subtasks: Vec<SpawnedSubtaskMeta>,
}

impl TaskAuditMeta {
    pub fn is_empty(&self) -> bool {
        self.task_id.is_none()
            && self.parent_task_id.is_none()
            && self.task_title.is_none()
            && self.subpath.is_none()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TaskStatus {
    Active,
    Completed,
    Failed,
    Cancelled,
    Expired,
}

impl TaskStatus {
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Expired => "expired",
        }
    }

    pub fn from_finish_input(raw: Option<&str>) -> Result<Self, String> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None => Ok(Self::Completed),
            Some(s) if s.eq_ignore_ascii_case("completed") || s.eq_ignore_ascii_case("ok") => {
                Ok(Self::Completed)
            }
            Some(s) if s.eq_ignore_ascii_case("failed") || s.eq_ignore_ascii_case("error") => {
                Ok(Self::Failed)
            }
            Some(s)
                if s.eq_ignore_ascii_case("cancelled") || s.eq_ignore_ascii_case("canceled") =>
            {
                Ok(Self::Cancelled)
            }
            Some(other) => Err(format!(
                "Invalid finish_task status '{other}' (expected 'completed', 'failed', or 'cancelled')"
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct TaskRecord {
    pub task_id: String,
    pub parent_task_id: Option<String>,
    pub title: String,
    pub coordinate: WorkspaceCoordinate,
    pub node_alias: String,
    pub workspace_alias: String,
    pub subpath: Option<String>,
    pub read_only: bool,
    pub effective_mode: SecurityMode,
    pub client_id: Option<String>,
    pub session_id: Option<String>,
    pub status: TaskStatus,
    pub summary: Option<String>,
    pub created_at: Instant,
    pub last_active_at: Instant,
    pub created_wall_utc: DateTime<Utc>,
    pub last_active_wall_utc: DateTime<Utc>,
    pub call_count: u64,
    pub recent_touched_files: Vec<String>,
}

impl TaskRecord {
    pub fn audit_meta(&self) -> TaskAuditMeta {
        TaskAuditMeta {
            task_id: Some(self.task_id.clone()),
            parent_task_id: self.parent_task_id.clone(),
            task_title: Some(self.title.clone()),
            subpath: self.subpath.clone(),
            spawned_subtasks: Vec::new(),
        }
    }

    pub fn audit_meta_with_subtasks(&self, subtasks: &[TaskRecord]) -> TaskAuditMeta {
        TaskAuditMeta {
            task_id: Some(self.task_id.clone()),
            parent_task_id: self.parent_task_id.clone(),
            task_title: Some(self.title.clone()),
            subpath: self.subpath.clone(),
            spawned_subtasks: subtasks
                .iter()
                .map(|s| SpawnedSubtaskMeta {
                    task_id: s.task_id.clone(),
                    title: s.title.clone(),
                    subpath: s.subpath.clone(),
                })
                .collect(),
        }
    }

    pub fn to_summary_json(&self) -> Value {
        let mut obj = json!({
            "taskId": self.task_id,
            "title": self.title,
            "node": self.coordinate.node_id,
            "nodeAlias": self.node_alias,
            "workspace": self.coordinate.workspace_id,
            "workspaceAlias": self.workspace_alias,
            "qualifiedId": self.coordinate.qualified_id(),
            "readOnly": self.read_only,
            "effectiveMode": security_mode_slug(self.effective_mode),
            "status": self.status.slug(),
            "callCount": self.call_count,
            "createdAtUtc": self.created_wall_utc.to_rfc3339(),
            "lastActiveAtUtc": self.last_active_wall_utc.to_rfc3339(),
        });
        if let Value::Object(ref mut m) = obj {
            if let Some(ref sub) = self.subpath {
                m.insert("subpath".to_string(), Value::String(sub.clone()));
            }
            if let Some(ref pid) = self.parent_task_id {
                m.insert("parentTaskId".to_string(), Value::String(pid.clone()));
            }
            if let Some(ref sum) = self.summary {
                m.insert("summary".to_string(), Value::String(sum.clone()));
            }
            if !self.recent_touched_files.is_empty() {
                m.insert(
                    "recentTouchedFiles".to_string(),
                    json!(self.recent_touched_files),
                );
            }
        }
        obj
    }
}

#[derive(Debug, Deserialize)]
pub struct SubtaskSpecInput {
    pub title: String,
    #[serde(default)]
    pub node: Option<String>,
    #[serde(default)]
    pub workspace: Option<String>,
    #[serde(default, alias = "subPath")]
    pub subpath: Option<String>,
    #[serde(default, alias = "readOnly")]
    pub read_only: bool,
}

#[derive(Debug, Deserialize)]
pub struct StartTaskInput {
    pub title: String,
    #[serde(default)]
    pub node: Option<String>,
    #[serde(default)]
    pub workspace: Option<String>,
    #[serde(default, alias = "subPath")]
    pub subpath: Option<String>,
    #[serde(default, alias = "parentTaskId")]
    pub parent_task_id: Option<String>,
    #[serde(default, alias = "readOnly")]
    pub read_only: bool,
    /// When `true` (the default) and an active task owned by this client already exists with the
    /// same `(node, workspace, subpath, parent_task_id, read_only, title)`, resume that task ID
    /// instead of minting a duplicate task. Pass `false` to force minting a new task ID.
    #[serde(default)]
    pub resume: Option<bool>,
    #[serde(default)]
    pub subtasks: Vec<SubtaskSpecInput>,
}

#[derive(Debug, Deserialize)]
pub struct ListTasksInput {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub node: Option<String>,
    #[serde(default)]
    pub workspace: Option<String>,
    #[serde(default, alias = "subPath")]
    pub subpath: Option<String>,
    #[serde(default, alias = "includeSubtasks")]
    pub include_subtasks: Option<bool>,
    #[serde(default)]
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct FinishTaskInput {
    #[serde(alias = "taskId")]
    pub task_id: String,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub cascade: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExternalDirtyFile {
    pub path: String,
    pub workspace_path: String,
    pub git_status: String,
    pub modified_secs_ago: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ActiveBuildLock {
    pub path: String,
    pub kind: String,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceProbeWireRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpath: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_subpaths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub known_touched_files: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceProbeWireResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpath_error: Option<String>,
    #[serde(default)]
    pub recent_external_dirty_files: Vec<ExternalDirtyFile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_build_locks: Vec<ActiveBuildLock>,
}

pub struct TaskLookupError {
    pub code: &'static str,
    pub message: String,
}

/// Normalize and combine an optional child `requested` subpath with an optional `parent_on_same_ws`
/// subpath fence so child subtasks inherit (and can never escape) their parent's subpath boundary.
pub fn resolve_inherited_subpath(
    parent_on_same_ws: Option<&str>,
    requested: Option<&str>,
) -> Result<Option<String>, String> {
    let norm_req = match requested {
        Some(raw) => normalize_subpath_rel(raw).map_err(|e| e.to_string())?,
        None => None,
    };
    match (parent_on_same_ws, norm_req) {
        (Some(p_sub), None) => Ok(Some(p_sub.to_string())),
        (Some(p_sub), Some(c_sub)) => {
            if c_sub == p_sub
                || c_sub
                    .strip_prefix(p_sub)
                    .is_some_and(|rest| rest.starts_with('/'))
            {
                Ok(Some(c_sub))
            } else {
                Ok(Some(format!("{p_sub}/{c_sub}")))
            }
        }
        (None, other) => Ok(other),
    }
}

/// Returns `true` when two optional workspace-relative subpaths overlap (`None` represents the
/// entire workspace root, which overlaps every subpath inside that workspace).
pub fn subpaths_overlap(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (Some(sa), Some(sb)) => {
            sa == sb
                || sa
                    .strip_prefix(sb)
                    .is_some_and(|rest| rest.starts_with('/'))
                || sb
                    .strip_prefix(sa)
                    .is_some_and(|rest| rest.starts_with('/'))
        }
        _ => true,
    }
}

/// Classify relationship between a task (`my_subpath`, `my_read_only`) and an active peer task
/// (`peer_subpath`, `peer_read_only`) on the same `(node, workspace)`.
/// Returns `(relation_slug, has_write_conflict)`.
pub fn classify_peer_relation(
    my_subpath: Option<&str>,
    my_read_only: bool,
    peer_subpath: Option<&str>,
    peer_read_only: bool,
) -> (&'static str, bool) {
    if !subpaths_overlap(my_subpath, peer_subpath) {
        return ("disjoint-sibling", false);
    }
    if my_read_only || peer_read_only {
        return ("read-only-overlap", false);
    }
    if my_subpath == peer_subpath {
        ("same-scope-conflict", true)
    } else {
        ("overlapping-scope-conflict", true)
    }
}

/// Normalize a raw `write` / `edit` path argument into a canonical workspace-root-relative POSIX
/// path so tasks with and without `subpath` compare `recentTouchedFiles` on a uniform coordinate base.
pub fn normalize_workspace_touched_path(
    workspace_root_path: &str,
    task_subpath: Option<&str>,
    raw_touched: &str,
) -> String {
    let trimmed = raw_touched.trim().trim_start_matches('@');
    if trimmed.is_empty() {
        return String::new();
    }
    let raw_posix = trimmed.replace('\\', "/");
    let ws_posix = workspace_root_path
        .trim()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_string();

    let combined = if !ws_posix.is_empty()
        && let Some(stripped) = raw_posix
            .strip_prefix(&ws_posix)
            .and_then(|s| s.strip_prefix('/'))
    {
        stripped.to_string()
    } else if raw_posix.starts_with('/') || raw_posix.contains(':') {
        return raw_posix;
    } else {
        let clean_rel = raw_posix.trim_start_matches("./");
        if let Some(sub) = task_subpath.filter(|s| !s.is_empty()) {
            if clean_rel == sub
                || clean_rel
                    .strip_prefix(sub)
                    .is_some_and(|rest| rest.starts_with('/'))
            {
                clean_rel.to_string()
            } else {
                format!("{sub}/{clean_rel}")
            }
        } else {
            clean_rel.to_string()
        }
    };

    let mut stack: Vec<&str> = Vec::new();
    for seg in combined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    if stack.is_empty() {
        trimmed.to_string()
    } else {
        stack.join("/")
    }
}

#[derive(Default)]
pub struct TaskRegistry {
    tasks: RwLock<HashMap<String, TaskRecord>>,
}

impl TaskRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    fn normalize_bounded_text(raw: &str, max_chars: usize) -> String {
        let collapsed: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
        if collapsed.chars().count() <= max_chars {
            collapsed
        } else {
            let mut out: String = collapsed
                .chars()
                .take(max_chars.saturating_sub(1))
                .collect();
            out.push('…');
            out
        }
    }

    fn mint_unique_id(map: &HashMap<String, TaskRecord>) -> String {
        loop {
            let raw = Uuid::new_v4().simple().to_string();
            let candidate = format!("tsk-{}", &raw[..6]);
            if !map.contains_key(&candidate) {
                return candidate;
            }
        }
    }

    fn refresh_expirations_locked(
        map: &mut HashMap<String, TaskRecord>,
        idle_ttl: Duration,
    ) -> bool {
        let now = Instant::now();
        let wall_now = Utc::now();
        let mut any_expired = false;
        for rec in map.values_mut() {
            if rec.status == TaskStatus::Active
                && now.saturating_duration_since(rec.last_active_at) >= idle_ttl
            {
                rec.status = TaskStatus::Expired;
                rec.last_active_wall_utc = wall_now;
                any_expired = true;
            }
        }
        any_expired
    }

    fn evict_if_full_locked(map: &mut HashMap<String, TaskRecord>) {
        if map.len() < MAX_TRACKED_TASKS {
            return;
        }
        // Prefer evicting non-active finished/expired tasks oldest-first, falling back to oldest active.
        let victim = map
            .iter()
            .filter(|(_, r)| r.status != TaskStatus::Active)
            .min_by_key(|(_, r)| r.last_active_at)
            .or_else(|| map.iter().min_by_key(|(_, r)| r.last_active_at))
            .map(|(k, _)| k.clone());
        if let Some(key) = victim {
            map.remove(&key);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_task(
        &self,
        title: &str,
        entry: &ClusterWorkspaceEntry,
        parent_task_id: Option<String>,
        read_only: bool,
        client_id: Option<&str>,
        session_id: Option<&str>,
        idle_ttl: Duration,
    ) -> Result<TaskRecord, String> {
        self.register_or_resume_task(
            title,
            entry,
            None,
            parent_task_id,
            read_only,
            false,
            client_id,
            session_id,
            idle_ttl,
        )
        .map(|(rec, _)| rec)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_or_resume_task(
        &self,
        title: &str,
        entry: &ClusterWorkspaceEntry,
        subpath: Option<String>,
        parent_task_id: Option<String>,
        read_only: bool,
        allow_resume: bool,
        client_id: Option<&str>,
        session_id: Option<&str>,
        idle_ttl: Duration,
    ) -> Result<(TaskRecord, bool), String> {
        let clean_title = Self::normalize_bounded_text(title, MAX_TASK_TITLE_CHARS);
        if clean_title.is_empty() {
            return Err("Task `title` cannot be empty".to_string());
        }

        let mut map = self.tasks.write().expect("task registry lock poisoned");
        let _ = Self::refresh_expirations_locked(&mut map, idle_ttl);

        if let Some(ref pid) = parent_task_id
            && let Some(parent) = map.get(pid)
            && !Self::client_matches(parent.client_id.as_deref(), client_id)
        {
            return Err(format!(
                "Parent task '{pid}' belongs to a different authenticated client"
            ));
        }

        let target_coord = entry.coordinate();
        let now = Instant::now();
        let wall_now = Utc::now();

        if allow_resume {
            let matching_id = map
                .values()
                .filter(|r| {
                    r.status == TaskStatus::Active
                        && Self::client_matches(r.client_id.as_deref(), client_id)
                        && r.coordinate == target_coord
                        && r.subpath == subpath
                        && r.parent_task_id == parent_task_id
                        && r.read_only == read_only
                        && r.title.eq_ignore_ascii_case(&clean_title)
                })
                .max_by_key(|r| r.last_active_at)
                .map(|r| r.task_id.clone());

            if let Some(existing_id) = matching_id
                && let Some(existing) = map.get_mut(&existing_id)
            {
                existing.last_active_at = now;
                existing.last_active_wall_utc = wall_now;
                if let Some(sid) = session_id.map(str::trim).filter(|s| !s.is_empty()) {
                    existing.session_id = Some(sid.to_string());
                }
                return Ok((existing.clone(), true));
            }
        }

        Self::evict_if_full_locked(&mut map);
        let task_id = Self::mint_unique_id(&map);
        let effective_mode = if read_only {
            SecurityMode::ReadOnly
        } else {
            entry.mode
        };

        let record = TaskRecord {
            task_id: task_id.clone(),
            parent_task_id,
            title: clean_title,
            coordinate: target_coord,
            node_alias: entry.node_alias.clone(),
            workspace_alias: entry.alias.clone(),
            subpath,
            read_only,
            effective_mode,
            client_id: client_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from),
            session_id: session_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from),
            status: TaskStatus::Active,
            summary: None,
            created_at: now,
            last_active_at: now,
            created_wall_utc: wall_now,
            last_active_wall_utc: wall_now,
            call_count: 0,
            recent_touched_files: Vec::new(),
        };
        map.insert(task_id, record.clone());
        Ok((record, false))
    }

    pub fn children_of_task(
        &self,
        parent_task_id: &str,
        client_id: Option<&str>,
        idle_ttl: Duration,
    ) -> Vec<TaskRecord> {
        let mut map = self.tasks.write().expect("task registry lock poisoned");
        let _ = Self::refresh_expirations_locked(&mut map, idle_ttl);
        let mut children: Vec<TaskRecord> = map
            .values()
            .filter(|r| {
                r.parent_task_id.as_deref() == Some(parent_task_id)
                    && Self::client_matches(r.client_id.as_deref(), client_id)
            })
            .cloned()
            .collect();
        children.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.task_id.cmp(&b.task_id))
        });
        children
    }

    #[allow(clippy::too_many_arguments)]
    pub fn list_client_tasks(
        &self,
        client_id: Option<&str>,
        status_raw: Option<&str>,
        node_filter: Option<&str>,
        workspace_filter: Option<&str>,
        subpath_filter: Option<&str>,
        include_subtasks: bool,
        limit: usize,
        idle_ttl: Duration,
    ) -> Result<(Vec<TaskRecord>, usize, usize, String, bool), String> {
        let status_norm = status_raw
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("active")
            .to_ascii_lowercase();
        if !matches!(
            status_norm.as_str(),
            "active"
                | "completed"
                | "failed"
                | "cancelled"
                | "canceled"
                | "expired"
                | "finished"
                | "terminal"
                | "all"
        ) {
            return Err(format!(
                "Invalid `list_tasks` status '{status_norm}' (expected 'active', 'completed', 'failed', 'cancelled', 'expired', 'finished', or 'all')"
            ));
        }

        let norm_sub_filter = match subpath_filter.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => normalize_subpath_rel(raw).map_err(|e| e.to_string())?,
            None => None,
        };
        let node_q = node_filter.map(str::trim).filter(|s| !s.is_empty());
        let ws_q = workspace_filter.map(str::trim).filter(|s| !s.is_empty());

        let mut map = self.tasks.write().expect("task registry lock poisoned");
        let any_expired = Self::refresh_expirations_locked(&mut map, idle_ttl);

        let mut active_for_client = 0usize;
        let mut matched: Vec<TaskRecord> = Vec::new();
        for rec in map.values() {
            if !Self::client_matches(rec.client_id.as_deref(), client_id) {
                continue;
            }
            if rec.status == TaskStatus::Active {
                active_for_client += 1;
            }
            if !include_subtasks && rec.parent_task_id.is_some() {
                continue;
            }
            let status_ok = match status_norm.as_str() {
                "active" => rec.status == TaskStatus::Active,
                "completed" => rec.status == TaskStatus::Completed,
                "failed" => rec.status == TaskStatus::Failed,
                "cancelled" | "canceled" => rec.status == TaskStatus::Cancelled,
                "expired" => rec.status == TaskStatus::Expired,
                "finished" | "terminal" => rec.status != TaskStatus::Active,
                "all" => true,
                _ => false,
            };
            if !status_ok {
                continue;
            }
            if let Some(nq) = node_q
                && !rec.coordinate.node_id.eq_ignore_ascii_case(nq)
                && !rec.node_alias.eq_ignore_ascii_case(nq)
            {
                continue;
            }
            if let Some(wq) = ws_q
                && !rec.coordinate.workspace_id.eq_ignore_ascii_case(wq)
                && !rec.workspace_alias.eq_ignore_ascii_case(wq)
                && !rec.coordinate.qualified_id().eq_ignore_ascii_case(wq)
            {
                continue;
            }
            if let Some(ref sq) = norm_sub_filter {
                let Some(ref r_sub) = rec.subpath else {
                    continue;
                };
                if !subpaths_overlap(Some(sq.as_str()), Some(r_sub.as_str())) {
                    continue;
                }
            }
            matched.push(rec.clone());
        }

        matched.sort_by(|a, b| {
            let a_act = a.status == TaskStatus::Active;
            let b_act = b.status == TaskStatus::Active;
            b_act
                .cmp(&a_act)
                .then_with(|| b.last_active_at.cmp(&a.last_active_at))
                .then_with(|| a.task_id.cmp(&b.task_id))
        });

        let total_matched = matched.len();
        let effective_limit = limit.clamp(1, 128);
        if matched.len() > effective_limit {
            matched.truncate(effective_limit);
        }
        Ok((
            matched,
            total_matched,
            active_for_client,
            status_norm,
            any_expired,
        ))
    }

    fn client_matches(task_client: Option<&str>, caller_client: Option<&str>) -> bool {
        let tc = task_client.map(str::trim).filter(|s| !s.is_empty());
        let cc = caller_client.map(str::trim).filter(|s| !s.is_empty());
        match (tc, cc) {
            (Some(a), Some(b)) => a == b,
            (None, None) => true,
            _ => false,
        }
    }

    pub fn resolve_active_task(
        &self,
        task_id: &str,
        client_id: Option<&str>,
        idle_ttl: Duration,
    ) -> Result<(TaskRecord, bool), (TaskLookupError, bool)> {
        let tid = task_id.trim();
        let mut map = self.tasks.write().expect("task registry lock poisoned");
        let any_expired = Self::refresh_expirations_locked(&mut map, idle_ttl);

        let Some(rec) = map.get_mut(tid) else {
            return Err((
                TaskLookupError {
                    code: "UNKNOWN_TASK_ID",
                    message: format!(
                        "Unknown `task_id` '{tid}'. Call `list_tasks(status: \"active\")` to recover open tasks or `start_task` to register an active task scope."
                    ),
                },
                any_expired,
            ));
        };

        if !Self::client_matches(rec.client_id.as_deref(), client_id) {
            return Err((
                TaskLookupError {
                    code: "TASK_CLIENT_MISMATCH",
                    message: format!(
                        "Access denied: `task_id` '{tid}' belongs to another authenticated client."
                    ),
                },
                any_expired,
            ));
        }

        if rec.status != TaskStatus::Active {
            return Err((
                TaskLookupError {
                    code: "TASK_INACTIVE",
                    message: format!(
                        "Task '{tid}' ('{}') is no longer active (status: '{}'). Call `start_task` to open a new task (or `list_tasks(status: \"active\")` to check open tasks).",
                        rec.title,
                        rec.status.slug()
                    ),
                },
                any_expired,
            ));
        }

        rec.last_active_at = Instant::now();
        rec.last_active_wall_utc = Utc::now();
        Ok((rec.clone(), any_expired))
    }

    pub fn record_tool_activity(&self, task_id: &str, tool_name: &str, touched_path: Option<&str>) {
        self.record_tool_activity_in_workspace(task_id, tool_name, "", touched_path);
    }

    pub fn record_tool_activity_in_workspace(
        &self,
        task_id: &str,
        tool_name: &str,
        workspace_root_path: &str,
        touched_path: Option<&str>,
    ) {
        let mut map = self.tasks.write().expect("task registry lock poisoned");
        let Some(rec) = map.get_mut(task_id.trim()) else {
            return;
        };
        rec.last_active_at = Instant::now();
        rec.last_active_wall_utc = Utc::now();
        rec.call_count = rec.call_count.saturating_add(1);
        if matches!(tool_name, "write" | "edit")
            && let Some(raw_path) = touched_path.map(str::trim).filter(|s| !s.is_empty())
        {
            let norm = normalize_workspace_touched_path(
                workspace_root_path,
                rec.subpath.as_deref(),
                raw_path,
            );
            let stored = if norm.is_empty() {
                raw_path.to_string()
            } else {
                norm
            };
            rec.recent_touched_files.retain(|p| p != &stored);
            rec.recent_touched_files.insert(0, stored);
            if rec.recent_touched_files.len() > MAX_RECENT_TOUCHED_FILES {
                rec.recent_touched_files.truncate(MAX_RECENT_TOUCHED_FILES);
            }
        }
    }

    /// Collect all workspace-relative paths recently mutated by Waldo tasks on `coord` within `max_age`
    /// so `recentExternalDirtyFiles` excludes Waldo's own active and just-completed mutations.
    pub fn known_recent_touched_files(
        &self,
        coord: &WorkspaceCoordinate,
        max_age: Duration,
        idle_ttl: Duration,
    ) -> Vec<String> {
        let mut map = self.tasks.write().expect("task registry lock poisoned");
        let _ = Self::refresh_expirations_locked(&mut map, idle_ttl);
        let now = Instant::now();
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for rec in map.values() {
            if &rec.coordinate == coord
                && (rec.status == TaskStatus::Active
                    || now.saturating_duration_since(rec.last_active_at) <= max_age)
            {
                for fp in &rec.recent_touched_files {
                    if seen.insert(fp.clone()) {
                        out.push(fp.clone());
                    }
                }
            }
        }
        out
    }

    pub fn finish_task(
        &self,
        task_id: &str,
        client_id: Option<&str>,
        status: TaskStatus,
        summary: Option<&str>,
        cascade: bool,
        idle_ttl: Duration,
    ) -> Result<(TaskRecord, Vec<String>, bool), (String, bool)> {
        let tid = task_id.trim();
        let mut map = self.tasks.write().expect("task registry lock poisoned");
        let any_expired = Self::refresh_expirations_locked(&mut map, idle_ttl);

        let clean_summary = summary
            .map(|s| Self::normalize_bounded_text(s, MAX_TASK_SUMMARY_CHARS))
            .filter(|s| !s.is_empty());

        let primary = {
            let Some(rec) = map.get_mut(tid) else {
                return Err((format!("Unknown `task_id` '{tid}'"), any_expired));
            };
            if !Self::client_matches(rec.client_id.as_deref(), client_id) {
                return Err((
                    format!(
                        "Access denied: `task_id` '{tid}' belongs to another authenticated client"
                    ),
                    any_expired,
                ));
            };
            rec.status = status;
            rec.last_active_at = Instant::now();
            rec.last_active_wall_utc = Utc::now();
            if clean_summary.is_some() {
                rec.summary = clean_summary.clone();
            }
            rec.clone()
        };

        let mut cascaded_children = Vec::new();
        if cascade {
            let now = Instant::now();
            let wall_now = Utc::now();
            let mut frontier = vec![tid.to_string()];
            let mut visited = HashSet::new();
            visited.insert(tid.to_string());

            while let Some(cur_parent) = frontier.pop() {
                let mut next_children = Vec::new();
                for rec in map.values_mut() {
                    if rec.parent_task_id.as_deref() == Some(cur_parent.as_str())
                        && visited.insert(rec.task_id.clone())
                    {
                        next_children.push(rec.task_id.clone());
                        if rec.status == TaskStatus::Active {
                            rec.status = status;
                            rec.last_active_at = now;
                            rec.last_active_wall_utc = wall_now;
                            cascaded_children.push(rec.task_id.clone());
                        }
                    }
                }
                frontier.extend(next_children);
            }
            cascaded_children.sort();
        }

        Ok((primary, cascaded_children, any_expired))
    }

    /// Snapshot all tracked tasks in memory (ordered most-recently-active first) after refreshing idle TTL expirations.
    pub fn snapshot(&self, idle_ttl: Duration) -> Vec<TaskRecord> {
        let mut map = self.tasks.write().expect("task registry lock poisoned");
        let _ = Self::refresh_expirations_locked(&mut map, idle_ttl);
        let mut list: Vec<TaskRecord> = map.values().cloned().collect();
        list.sort_by_key(|r| std::cmp::Reverse(r.last_active_at));
        list
    }

    /// Build a compact, bounded (`<= max_items`, Active-first) DTO snapshot for cross-node
    /// `ManagementStateSync`. Excludes high-frequency `call_count` / `recent_touched_files` /
    /// `last_active_at` fields so `mgmt_snapshot_semantically_eq` stays strictly unchanged during
    /// intermediate tool calls and transmits frames ONLY when tasks are created, finished, or expire.
    pub fn sync_dto_snapshot(
        &self,
        local_node_id: &str,
        local_node_alias: &str,
        idle_ttl: Duration,
        max_items: usize,
    ) -> (Vec<crate::cluster::protocol::RemoteTrackedTaskDto>, bool) {
        let mut map = self.tasks.write().expect("task registry lock poisoned");
        let any_expired = Self::refresh_expirations_locked(&mut map, idle_ttl);
        if map.is_empty() || max_items == 0 {
            return (Vec::new(), any_expired);
        }

        let mut records: Vec<&TaskRecord> = map.values().collect();
        records.sort_by(|a, b| {
            let a_active = a.status == TaskStatus::Active;
            let b_active = b.status == TaskStatus::Active;
            b_active
                .cmp(&a_active)
                .then_with(|| b.created_at.cmp(&a.created_at))
                .then_with(|| a.task_id.cmp(&b.task_id))
        });
        records.truncate(max_items);

        let mut dtos: Vec<crate::cluster::protocol::RemoteTrackedTaskDto> = records
            .into_iter()
            .map(|r| {
                let is_local_target = r.coordinate.node_id.eq_ignore_ascii_case("local");
                let target_nid = if is_local_target {
                    local_node_id.to_string()
                } else {
                    r.coordinate.node_id.clone()
                };
                let target_nalias = if is_local_target && !local_node_alias.trim().is_empty() {
                    local_node_alias.trim().to_string()
                } else {
                    r.node_alias.clone()
                };
                crate::cluster::protocol::RemoteTrackedTaskDto {
                    task_id: r.task_id.clone(),
                    parent_task_id: r.parent_task_id.clone(),
                    title: r.title.clone(),
                    status: r.status,
                    summary: r.summary.clone(),
                    target_node_id: target_nid,
                    target_node_alias: target_nalias,
                    workspace_id: r.coordinate.workspace_id.clone(),
                    workspace_alias: r.workspace_alias.clone(),
                    subpath: r.subpath.clone(),
                    read_only: r.read_only,
                    effective_mode: r.effective_mode,
                    client_id: r.client_id.clone(),
                    created_epoch_secs: r.created_wall_utc.timestamp(),
                }
            })
            .collect();
        dtos.sort_by(|a, b| {
            let a_act = a.status == TaskStatus::Active;
            let b_act = b.status == TaskStatus::Active;
            b_act
                .cmp(&a_act)
                .then_with(|| b.created_epoch_secs.cmp(&a.created_epoch_secs))
                .then_with(|| a.task_id.cmp(&b.task_id))
        });
        (dtos, any_expired)
    }

    /// Count currently active tasks in memory after refreshing idle TTL expirations.
    pub fn active_count(&self, idle_ttl: Duration) -> (usize, bool) {
        let mut map = self.tasks.write().expect("task registry lock poisoned");
        let any_expired = Self::refresh_expirations_locked(&mut map, idle_ttl);
        let count = map
            .values()
            .filter(|r| r.status == TaskStatus::Active)
            .count();
        (count, any_expired)
    }

    /// Evict all non-active (`Completed`, `Failed`, `Cancelled`, `Expired`) tasks from the in-memory registry.
    pub fn clear_terminal_tasks(&self, idle_ttl: Duration) -> (usize, bool) {
        let mut map = self.tasks.write().expect("task registry lock poisoned");
        let any_expired = Self::refresh_expirations_locked(&mut map, idle_ttl);
        let before = map.len();
        map.retain(|_, r| r.status == TaskStatus::Active);
        (before.saturating_sub(map.len()), any_expired)
    }

    /// Remove one or more tasks by `task_id` (and optionally cascade-remove all descendant subtasks)
    /// from the in-memory registry, regardless of whether they are currently `Active` or terminal.
    pub fn remove_tasks(&self, target_ids: &[String], cascade: bool) -> Vec<String> {
        let mut to_remove: HashSet<String> = target_ids
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if to_remove.is_empty() {
            return Vec::new();
        }

        let mut map = self.tasks.write().expect("task registry lock poisoned");
        if cascade {
            let mut frontier: Vec<String> = to_remove.iter().cloned().collect();
            while let Some(cur_parent) = frontier.pop() {
                for rec in map.values() {
                    if rec.parent_task_id.as_deref() == Some(cur_parent.as_str())
                        && to_remove.insert(rec.task_id.clone())
                    {
                        frontier.push(rec.task_id.clone());
                    }
                }
            }
        }

        let mut removed = Vec::new();
        for tid in to_remove {
            if map.remove(&tid).is_some() {
                removed.push(tid);
            }
        }
        removed.sort();
        removed
    }

    /// Return other currently active tasks operating on the same `(node, workspace)` annotated with
    /// subpath collision relation (`same-scope-conflict`, `overlapping-scope-conflict`, `read-only-overlap`,
    /// or `disjoint-sibling`) so parallel agents cleanly distinguish same-repo conflicts from non-interfering
    /// sibling subdirectories.
    pub fn active_peer_tasks_in_workspace(
        &self,
        coord: &WorkspaceCoordinate,
        my_subpath: Option<&str>,
        my_read_only: bool,
        exclude_ids: &[String],
        _client_id: Option<&str>,
        idle_ttl: Duration,
    ) -> Vec<Value> {
        let mut map = self.tasks.write().expect("task registry lock poisoned");
        let _ = Self::refresh_expirations_locked(&mut map, idle_ttl);

        let mut peers: Vec<(&TaskRecord, &'static str, bool)> = map
            .values()
            .filter(|r| {
                r.status == TaskStatus::Active
                    && &r.coordinate == coord
                    && !exclude_ids.iter().any(|ex| ex == &r.task_id)
            })
            .map(|r| {
                let (rel, conflict) = classify_peer_relation(
                    my_subpath,
                    my_read_only,
                    r.subpath.as_deref(),
                    r.read_only,
                );
                (r, rel, conflict)
            })
            .collect();

        // Sort write-conflicting peers first, then most-recently-active.
        peers.sort_by(|(ra, _, ca), (rb, _, cb)| {
            cb.cmp(ca)
                .then_with(|| rb.last_active_at.cmp(&ra.last_active_at))
                .then_with(|| ra.task_id.cmp(&rb.task_id))
        });
        peers.truncate(8);

        peers
            .into_iter()
            .map(|(r, relation, conflict)| {
                let mut item = json!({
                    "taskId": r.task_id,
                    "title": r.title,
                    "readOnly": r.read_only,
                    "effectiveMode": security_mode_slug(r.effective_mode),
                    "relation": relation,
                    "conflict": conflict,
                });
                if let Value::Object(ref mut m) = item {
                    if let Some(ref sub) = r.subpath {
                        m.insert("subpath".to_string(), Value::String(sub.clone()));
                    }
                    if let Some(ref pid) = r.parent_task_id {
                        m.insert("parentTaskId".to_string(), Value::String(pid.clone()));
                    }
                    if !r.recent_touched_files.is_empty() {
                        m.insert(
                            "recentTouchedFiles".to_string(),
                            json!(r.recent_touched_files),
                        );
                    }
                }
                item
            })
            .collect()
    }

    pub fn clear_for_node(&self, node_id: &str) -> bool {
        let mut map = self.tasks.write().expect("task registry lock poisoned");
        let before = map.len();
        map.retain(|_, r| !r.coordinate.node_id.eq_ignore_ascii_case(node_id));
        map.len() != before
    }

    pub fn clear_for_remote_workspace(&self, node_id: &str, workspace_id: &str) -> bool {
        let mut map = self.tasks.write().expect("task registry lock poisoned");
        let before = map.len();
        map.retain(|_, r| {
            !(r.coordinate.node_id.eq_ignore_ascii_case(node_id)
                && r.coordinate.workspace_id.eq_ignore_ascii_case(workspace_id))
        });
        map.len() != before
    }

    pub fn prune_invalid_local(
        &self,
        expose_local: bool,
        valid_local_ids: &HashSet<String>,
        idle_ttl: Duration,
    ) -> bool {
        let mut map = self.tasks.write().expect("task registry lock poisoned");
        let expired = Self::refresh_expirations_locked(&mut map, idle_ttl);
        let before = map.len();
        map.retain(|_, r| {
            r.coordinate.node_id != "local"
                || (expose_local && valid_local_ids.contains(&r.coordinate.workspace_id))
        });
        expired || map.len() != before
    }
}

// =========================================================================
// Lightweight Host External Dirty-File & Active Build-Lock Probe
// =========================================================================

pub async fn probe_workspace_dirty_state(
    ws_root: &Path,
    security: &SecurityGuard,
    req: &WorkspaceProbeWireRequest,
) -> WorkspaceProbeWireResult {
    // 1. Validate primary `subpath` and any batch subtask `extra_subpaths` synchronously.
    let probe_guard = match req.subpath.as_deref() {
        Some(sub) => match security.with_subpath_fence(sub) {
            Ok(g) => g,
            Err(err) => {
                return WorkspaceProbeWireResult {
                    subpath_error: Some(err.to_string()),
                    ..Default::default()
                };
            }
        },
        None => match security.with_subpath_fence("") {
            Ok(g) => g,
            Err(err) => {
                return WorkspaceProbeWireResult {
                    subpath_error: Some(err.to_string()),
                    ..Default::default()
                };
            }
        },
    };

    for extra in &req.extra_subpaths {
        if let Err(err) = security.with_subpath_fence(extra) {
            return WorkspaceProbeWireResult {
                subpath_error: Some(err.to_string()),
                ..Default::default()
            };
        }
    }

    let probe_root = probe_guard.default_cwd().to_path_buf();
    let ws_root_owned = ws_root.to_path_buf();
    let known_set: HashSet<String> = req.known_touched_files.iter().cloned().collect();

    // 2. Discover candidate Git worktree(s) and check active build/VCS locks.
    let DiscoveredProbeTargets {
        git_targets,
        active_locks,
        fallback_non_git,
    } = {
        let ws_for_blk = ws_root_owned.clone();
        let pr_for_blk = probe_root.clone();
        tokio::task::spawn_blocking(move || {
            discover_git_targets_and_active_locks(&ws_for_blk, &pr_for_blk)
        })
        .await
        .unwrap_or_default()
    };

    let now = SystemTime::now();
    let mut dirty_candidates: Vec<ExternalDirtyFile> = Vec::new();
    let mut seen_ws_paths: HashSet<String> = HashSet::new();

    if fallback_non_git {
        let ws_for_scan = ws_root_owned.clone();
        let pr_for_scan = probe_root.clone();
        let sec_for_scan = probe_guard.clone_for_probe();
        let known_for_scan = known_set.clone();
        if let Ok(found) = tokio::task::spawn_blocking(move || {
            shallow_non_git_recent_files(
                &ws_for_scan,
                &pr_for_scan,
                &sec_for_scan,
                &known_for_scan,
                now,
            )
        })
        .await
        {
            dirty_candidates = found;
        }
    } else {
        // Run `git --no-optional-locks status --porcelain=v1 -z` concurrently across discovered repo(s),
        // bounded by a strict `PROBE_GIT_TIMEOUT_MS` ceiling so `start_task` never stalls.
        let mut futs = Vec::with_capacity(git_targets.len());
        for (repo_root, scope_arg) in git_targets {
            futs.push(run_git_porcelain_z(repo_root, scope_arg));
        }
        let outputs = futures_util::future::join_all(futs).await;

        for (repo_root, raw_bytes) in outputs.into_iter().flatten() {
            for (git_status, rel_in_repo) in parse_porcelain_z(&raw_bytes) {
                let candidate_abs = repo_root.join(&rel_in_repo);
                if rel_in_repo.ends_with('/') || candidate_abs.is_dir() {
                    // Untracked directory (`?? dir/`): peek up to 24 recent files shallowly inside it.
                    collect_recent_files_in_untracked_dir(
                        &candidate_abs,
                        &ws_root_owned,
                        &probe_root,
                        &probe_guard,
                        &known_set,
                        &mut seen_ws_paths,
                        &mut dirty_candidates,
                        now,
                    );
                } else {
                    inspect_dirty_candidate_file(
                        &candidate_abs,
                        &git_status,
                        &ws_root_owned,
                        &probe_root,
                        &probe_guard,
                        &known_set,
                        &mut seen_ws_paths,
                        &mut dirty_candidates,
                        now,
                    );
                }
            }
        }
    }

    dirty_candidates.sort_by(|a, b| {
        a.modified_secs_ago
            .cmp(&b.modified_secs_ago)
            .then_with(|| a.workspace_path.cmp(&b.workspace_path))
    });
    if dirty_candidates.len() > MAX_EXTERNAL_DIRTY_FILES {
        dirty_candidates.truncate(MAX_EXTERNAL_DIRTY_FILES);
    }

    WorkspaceProbeWireResult {
        subpath_error: None,
        recent_external_dirty_files: dirty_candidates,
        active_build_locks: active_locks,
    }
}

impl SecurityGuard {
    pub(crate) fn clone_for_probe(&self) -> Self {
        match self.subpath_fence() {
            Some((_, rel)) => self
                .with_subpath_fence(rel)
                .unwrap_or_else(|_| self.with_subpath_fence("").unwrap()),
            None => self.with_subpath_fence("").unwrap(),
        }
    }
}

#[derive(Default)]
struct DiscoveredProbeTargets {
    git_targets: Vec<(PathBuf, Option<PathBuf>)>,
    active_locks: Vec<ActiveBuildLock>,
    fallback_non_git: bool,
}

fn discover_git_targets_and_active_locks(
    ws_root: &Path,
    probe_root: &Path,
) -> DiscoveredProbeTargets {
    let mut git_targets: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    let mut project_dirs_for_locks: Vec<PathBuf> = vec![probe_root.to_path_buf()];
    if probe_root != ws_root && ws_root.join("Cargo.toml").is_file() {
        project_dirs_for_locks.push(ws_root.to_path_buf());
    }

    // 1. Walk upward from `probe_root` to find an enclosing `.git` worktree.
    if let Some(enclosing_repo) = probe_root.ancestors().find(|d| d.join(".git").exists()) {
        let scope_sub = if enclosing_repo != probe_root {
            probe_root
                .strip_prefix(enclosing_repo)
                .ok()
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf)
        } else {
            None
        };
        if enclosing_repo != probe_root && enclosing_repo.starts_with(ws_root) {
            project_dirs_for_locks.push(enclosing_repo.to_path_buf());
        }
        git_targets.push((enclosing_repo.to_path_buf(), scope_sub));
    } else if let Ok(rd) = std::fs::read_dir(probe_root) {
        // 2. Multi-repo workspace container (e.g. `perch-rs/` containing `Waldo/`, `Preen/`, `Quaker/`):
        //    inspect up to 12 immediate child directories that carry their own `.git`.
        let mut child_dirs: Vec<PathBuf> = rd
            .flatten()
            .filter_map(|e| {
                let name = e.file_name();
                let name_str = name.to_string_lossy();
                if name_str.starts_with('.')
                    || is_ignored_build_dir_name(&name_str)
                    || !e.file_type().ok()?.is_dir()
                {
                    return None;
                }
                Some(e.path())
            })
            .collect();
        child_dirs.sort();
        for child in child_dirs.into_iter().take(12) {
            if child.join(".git").exists() {
                project_dirs_for_locks.push(child.clone());
                git_targets.push((child, None));
            }
        }
    }

    let mut active_locks = Vec::new();
    let mut seen_lock_paths = HashSet::new();
    for proj in &project_dirs_for_locks {
        detect_locks_in_project_dir(
            proj,
            probe_root,
            ws_root,
            &mut seen_lock_paths,
            &mut active_locks,
        );
    }

    let fallback_non_git = git_targets.is_empty();
    DiscoveredProbeTargets {
        git_targets,
        active_locks,
        fallback_non_git,
    }
}

fn detect_locks_in_project_dir(
    proj_dir: &Path,
    probe_root: &Path,
    ws_root: &Path,
    seen: &mut HashSet<PathBuf>,
    out: &mut Vec<ActiveBuildLock>,
) {
    // 1. Cargo exclusive advisory build locks (`target/.cargo-lock`, `target/debug/.cargo-lock`, `target/release/.cargo-lock`)
    for rel_lock in [
        "target/.cargo-lock",
        "target/debug/.cargo-lock",
        "target/release/.cargo-lock",
        "target/rust-analyzer/debug/.cargo-lock",
    ] {
        let lock_path = proj_dir.join(rel_lock);
        if lock_path.is_file()
            && seen.insert(lock_path.clone())
            && is_advisory_lock_actively_held(&lock_path)
        {
            let display = to_posix_rel_prefer(&lock_path, probe_root, ws_root);
            out.push(ActiveBuildLock {
                path: display,
                kind: "cargo-build".to_string(),
                detail: "Active Cargo/rustc build lock held on target/; avoid concurrent cargo builds on the same target/ (or set an isolated CARGO_TARGET_DIR).".to_string(),
            });
        }
    }

    // 2. Git index / HEAD operation locks (`.git/index.lock`, `.git/HEAD.lock`)
    let git_entry = proj_dir.join(".git");
    if git_entry.is_dir() {
        for (rel_git_lock, kind, detail) in [
            (
                ".git/index.lock",
                "git-index",
                "Git index.lock is present (an external git command is mutating the index); avoid running concurrent git mutations.",
            ),
            (
                ".git/HEAD.lock",
                "git-head",
                "Git HEAD.lock is present (an external git checkout/commit/rebase is in progress).",
            ),
        ] {
            let lock_path = proj_dir.join(rel_git_lock);
            if lock_path.is_file() && seen.insert(lock_path.clone()) {
                let display = to_posix_rel_prefer(&lock_path, probe_root, ws_root);
                out.push(ActiveBuildLock {
                    path: display,
                    kind: kind.to_string(),
                    detail: detail.to_string(),
                });
            }
        }
    }

    // 3. Next.js active dev-server lock (`.next/dev/lock`)
    let next_lock = proj_dir.join(".next/dev/lock");
    if next_lock.is_file()
        && seen.insert(next_lock.clone())
        && is_advisory_lock_actively_held(&next_lock)
    {
        let display = to_posix_rel_prefer(&next_lock, probe_root, ws_root);
        out.push(ActiveBuildLock {
            path: display,
            kind: "nextjs-dev".to_string(),
            detail: "Next.js dev server lock is actively held on .next/dev/lock.".to_string(),
        });
    }
}

/// Non-blocking OS advisory lock probe (`flock(LOCK_EX | LOCK_NB)` on Unix, `LockFileEx` on Windows).
/// Returns `true` ONLY when another live process currently holds the lock (zero false positives on
/// idle `.cargo-lock` files left behind after past Cargo runs).
#[cfg(unix)]
fn is_advisory_lock_actively_held(path: &Path) -> bool {
    use std::os::unix::io::AsRawFd;
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    let fd = file.as_raw_fd();
    // SAFETY: `fd` is a valid open descriptor owned by `file`. If `LOCK_EX | LOCK_NB` succeeds,
    // we immediately unlock and close `file`; if it fails with `EWOULDBLOCK`/`EAGAIN`, another
    // live process currently holds an exclusive/shared `flock` on `path`.
    unsafe {
        if libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) == 0 {
            let _ = libc::flock(fd, libc::LOCK_UN);
            false
        } else {
            let err = std::io::Error::last_os_error();
            err.kind() == std::io::ErrorKind::WouldBlock
                || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                || err.raw_os_error() == Some(libc::EAGAIN)
        }
    }
}

#[cfg(windows)]
fn is_advisory_lock_actively_held(path: &Path) -> bool {
    use std::os::windows::io::AsRawHandle;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: *mut core::ffi::c_void,
    }

    unsafe extern "system" {
        fn LockFileEx(
            h_file: *mut core::ffi::c_void,
            dw_flags: u32,
            dw_reserved: u32,
            n_number_of_bytes_to_lock_low: u32,
            n_number_of_bytes_to_lock_high: u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
        fn UnlockFileEx(
            h_file: *mut core::ffi::c_void,
            dw_reserved: u32,
            n_number_of_bytes_to_unlock_low: u32,
            n_number_of_bytes_to_unlock_high: u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
    }

    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x0000_0001;
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;

    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
    else {
        return false;
    };
    let handle = file.as_raw_handle();
    let mut overlapped = Overlapped {
        internal: 0,
        internal_high: 0,
        offset: 0,
        offset_high: 0,
        h_event: core::ptr::null_mut(),
    };
    // SAFETY: `handle` is valid for the lifetime of `file` and `overlapped` is zero-initialized on stack.
    unsafe {
        let locked = LockFileEx(
            handle,
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            u32::MAX,
            u32::MAX,
            &mut overlapped,
        );
        if locked != 0 {
            let _ = UnlockFileEx(handle, 0, u32::MAX, u32::MAX, &mut overlapped);
            false
        } else {
            true
        }
    }
}

#[cfg(not(any(unix, windows)))]
fn is_advisory_lock_actively_held(_path: &Path) -> bool {
    false
}

async fn run_git_porcelain_z(
    repo_root: PathBuf,
    scope_sub: Option<PathBuf>,
) -> Option<(PathBuf, Vec<u8>)> {
    let mut cmd = Command::new("git");
    cmd.arg("--no-optional-locks")
        .arg("-C")
        .arg(&repo_root)
        .arg("status")
        .arg("--porcelain=v1")
        .arg("-z")
        .arg("--untracked-files=normal")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    if let Some(ref sub) = scope_sub {
        cmd.arg("--").arg(sub);
    }

    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let out = tokio::time::timeout(Duration::from_millis(PROBE_GIT_TIMEOUT_MS), cmd.output())
        .await
        .ok()?
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some((repo_root, out.stdout))
}

fn parse_porcelain_z(bytes: &[u8]) -> Vec<(String, String)> {
    let mut entries = Vec::new();
    let mut parts = bytes.split(|&b| b == 0);
    while let Some(rec) = parts.next() {
        if rec.len() < 4 || rec[2] != b' ' {
            continue;
        }
        let status_raw = String::from_utf8_lossy(&rec[..2]);
        let path_str = String::from_utf8_lossy(&rec[3..]).into_owned();
        let x = rec[0];
        let y = rec[1];
        if matches!(x, b'R' | b'C') || matches!(y, b'R' | b'C') {
            // Consume trailing original-path token in `-z` rename/copy format (`XY new\0orig\0`).
            let _ = parts.next();
        }
        if matches!(x, b'D') || matches!(y, b'D') {
            // Deleted files are only relevant if recreated on disk; `inspect_dirty_candidate_file` checks `is_file()`.
        }
        let clean_status = status_raw.trim().to_string();
        let status_code = if clean_status.is_empty() {
            "M".to_string()
        } else {
            clean_status
        };
        entries.push((status_code, path_str));
    }
    entries
}

#[allow(clippy::too_many_arguments)]
fn inspect_dirty_candidate_file(
    abs_path: &Path,
    git_status: &str,
    ws_root: &Path,
    probe_root: &Path,
    security: &SecurityGuard,
    known_waldo_touched: &HashSet<String>,
    seen_ws_paths: &mut HashSet<String>,
    out: &mut Vec<ExternalDirtyFile>,
    now: SystemTime,
) {
    if !abs_path.starts_with(probe_root) || !abs_path.starts_with(ws_root) {
        return;
    }
    if path_has_ignored_build_segment(abs_path, ws_root) || security.is_sensitive_path(abs_path) {
        return;
    }
    let Ok(meta) = std::fs::metadata(abs_path) else {
        return;
    };
    if !meta.is_file() {
        return;
    }
    let Ok(mtime) = meta.modified() else {
        return;
    };
    let age_secs = now
        .duration_since(mtime)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    if age_secs > EXTERNAL_DIRTY_WINDOW_SECS {
        return;
    }

    let ws_rel = to_posix_rel(abs_path, ws_root);
    if ws_rel.is_empty()
        || known_waldo_touched.contains(&ws_rel)
        || !seen_ws_paths.insert(ws_rel.clone())
    {
        return;
    }
    let task_rel = to_posix_rel(abs_path, probe_root);
    out.push(ExternalDirtyFile {
        path: if task_rel.is_empty() {
            ws_rel.clone()
        } else {
            task_rel
        },
        workspace_path: ws_rel,
        git_status: git_status.to_string(),
        modified_secs_ago: age_secs,
    });
}

#[allow(clippy::too_many_arguments)]
fn collect_recent_files_in_untracked_dir(
    dir: &Path,
    ws_root: &Path,
    probe_root: &Path,
    security: &SecurityGuard,
    known_waldo_touched: &HashSet<String>,
    seen_ws_paths: &mut HashSet<String>,
    out: &mut Vec<ExternalDirtyFile>,
    now: SystemTime,
) {
    let mut stack = vec![(dir.to_path_buf(), 0usize)];
    let mut scanned = 0usize;
    while let Some((cur, depth)) = stack.pop() {
        if scanned >= 24 || depth > 2 {
            break;
        }
        if path_has_ignored_build_segment(&cur, ws_root) || security.is_sensitive_dir(&cur) {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            if scanned >= 24 {
                break;
            }
            let p = entry.path();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                stack.push((p, depth + 1));
            } else if ft.is_file() {
                scanned += 1;
                inspect_dirty_candidate_file(
                    &p,
                    "??",
                    ws_root,
                    probe_root,
                    security,
                    known_waldo_touched,
                    seen_ws_paths,
                    out,
                    now,
                );
            }
        }
    }
}

fn shallow_non_git_recent_files(
    ws_root: &Path,
    probe_root: &Path,
    security: &SecurityGuard,
    known_waldo_touched: &HashSet<String>,
    now: SystemTime,
) -> Vec<ExternalDirtyFile> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut stack = vec![(probe_root.to_path_buf(), 0usize)];
    let mut scanned = 0usize;

    while let Some((cur, depth)) = stack.pop() {
        if scanned >= 256 || depth > 3 {
            break;
        }
        if path_has_ignored_build_segment(&cur, ws_root) || security.is_sensitive_dir(&cur) {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&cur) else {
            continue;
        };
        for entry in rd.flatten() {
            if scanned >= 256 {
                break;
            }
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str.starts_with('.') || is_ignored_build_dir_name(&name_str) {
                continue;
            }
            let p = entry.path();
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                stack.push((p, depth + 1));
            } else if ft.is_file() {
                scanned += 1;
                inspect_dirty_candidate_file(
                    &p,
                    "mtime",
                    ws_root,
                    probe_root,
                    security,
                    known_waldo_touched,
                    &mut seen,
                    &mut out,
                    now,
                );
            }
        }
    }
    out
}

fn is_ignored_build_dir_name(name: &str) -> bool {
    matches!(
        name,
        "target" | "node_modules" | ".git" | "dist" | "build" | ".next" | ".turbo" | "__pycache__"
    )
}

fn path_has_ignored_build_segment(path: &Path, ws_root: &Path) -> bool {
    let rel = path.strip_prefix(ws_root).unwrap_or(path);
    rel.components().any(|c| {
        let s = c.as_os_str().to_string_lossy();
        is_ignored_build_dir_name(&s)
    })
}

fn to_posix_rel(path: &Path, base: &Path) -> String {
    path.strip_prefix(base)
        .ok()
        .map(|rel| rel.to_string_lossy().replace('\\', "/"))
        .unwrap_or_default()
}

fn to_posix_rel_prefer(path: &Path, primary_base: &Path, fallback_base: &Path) -> String {
    if let Ok(rel) = path.strip_prefix(primary_base) {
        let s = rel.to_string_lossy().replace('\\', "/");
        if !s.is_empty() {
            return s;
        }
    }
    if let Ok(rel) = path.strip_prefix(fallback_base) {
        let s = rel.to_string_lossy().replace('\\', "/");
        if !s.is_empty() {
            return s;
        }
    }
    path.to_string_lossy().replace('\\', "/")
}

// =========================================================================
// Schemas, Instructions & Structured Output Formatters
// =========================================================================

pub const fn max_subtasks_per_batch() -> usize {
    MAX_SUBTASKS_PER_BATCH
}

pub fn extract_task_id_arg(arguments: &Value) -> Option<&str> {
    arguments
        .get("task_id")
        .or_else(|| arguments.get("taskId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub fn start_task_schema(recommend_multi_agent: bool) -> Value {
    let mut props = serde_json::Map::new();
    props.insert(
        "title".to_string(),
        json!({
            "type": "string",
            "description": "Concise human-readable goal for audit tracking (e.g. 'Debug CP-SAT priority blocking', max 120 chars). Calling `start_task` with the same `title` and target scope automatically resumes your existing active task."
        }),
    );
    props.insert(
        "node".to_string(),
        json!({
            "type": "string",
            "description": "Target worker node ID or alias (from `list_nodes`). Required when multiple nodes are connected unless `workspace` uses '<node>/<workspace>' syntax or a session workspace is already bound."
        }),
    );
    props.insert(
        "workspace".to_string(),
        json!({
            "type": "string",
            "description": "Target workspace alias, ID, or '<node>/<workspace>' coordinate (from `list_workspaces`). Subtasks inherit this workspace unless overridden."
        }),
    );
    props.insert(
        "subpath".to_string(),
        json!({
            "type": "string",
            "description": "Optional relative subdirectory fence inside the workspace (e.g. 'Preen' or 'packages/api'). Anchors relative paths & shell cwd to `<workspace>/<subpath>/`, blocks `write`/`edit` outside `<subpath>/`, and lets `activePeerTasks` distinguish same-directory conflicts from non-interfering sibling directories."
        }),
    );
    props.insert(
        "parent_task_id".to_string(),
        json!({
            "type": "string",
            "description": "Optional parent `task_id` when registering a subtask under an existing parent task."
        }),
    );
    props.insert(
        "read_only".to_string(),
        json!({
            "type": "boolean",
            "description": "If true, clamp this task's effective security ceiling to 'read-only' (blocking write/edit/bash), ideal for exploration or review tasks."
        }),
    );
    props.insert(
        "resume".to_string(),
        json!({
            "type": "boolean",
            "description": "If true (default), automatically resume an existing active task owned by this client matching the same `(node, workspace, subpath, title)` instead of minting a duplicate `task_id`. Set to false to force creating a new task."
        }),
    );
    props.insert(
        "subtasks".to_string(),
        json!({
            "type": "array",
            "description": if recommend_multi_agent {
                "Batch fan-out for parallel subagents: pre-register multiple isolated subtasks in one call so each subagent receives its own `task_id` (set `read_only: true` on exploration/review subtasks and `subpath` to fence sibling directory writes)."
            } else {
                "Optional list of child subtasks to pre-register under this task, returning an isolated `task_id` for each item."
            },
            "items": {
                "type": "object",
                "properties": {
                    "title": {
                        "type": "string",
                        "description": "Subtask goal assigned to a subagent or work stream."
                    },
                    "node": {
                        "type": "string",
                        "description": "Optional worker node override (defaults to parent task's node)."
                    },
                    "workspace": {
                        "type": "string",
                        "description": "Optional workspace override (defaults to parent task's workspace)."
                    },
                    "subpath": {
                        "type": "string",
                        "description": "Optional subdirectory fence for this subtask (inherits parent `subpath` when on the same workspace, or isolates a sibling directory such as 'Preen' vs 'Waldo')."
                    },
                    "read_only": {
                        "type": "boolean",
                        "description": "If true, clamp this subtask to 'read-only' mode."
                    }
                },
                "required": ["title"]
            }
        }),
    );

    json!({
        "type": "object",
        "properties": props,
        "required": ["title"]
    })
}

pub fn start_task_description(recommend_multi_agent: bool) -> String {
    if recommend_multi_agent {
        "Register (or resume by matching title) a tracked task scope bound to `(node, workspace)` with an optional `subpath` subdirectory fence, probe recent external host dirty files/build locks, and return `task_id` (plus child `task_id`s when `subtasks` are provided). Pass `task_id` on subsequent tool calls to isolate workspace/subpath bindings, enforce per-task `read_only` boundaries, and group audit logs cleanly.".to_string()
    } else {
        "Register (or resume by matching title) a tracked task scope bound to `(node, workspace)` with an optional `subpath` subdirectory fence, probe recent external host dirty files/build locks, and return `task_id`. Pass `task_id` on subsequent file and shell tool calls and close with `finish_task`.".to_string()
    }
}

pub fn list_tasks_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "status": {
                "type": "string",
                "enum": ["active", "completed", "failed", "cancelled", "expired", "finished", "all"],
                "description": "Filter tasks by lifecycle status (default: 'active'). Use 'active' after context compaction or reconnect to recover unfinished `task_id`s owned by this client."
            },
            "node": {
                "type": "string",
                "description": "Optional worker node ID or alias filter."
            },
            "workspace": {
                "type": "string",
                "description": "Optional workspace alias, ID, or '<node>/<workspace>' filter."
            },
            "subpath": {
                "type": "string",
                "description": "Optional subdirectory fence filter (matches exact or overlapping `subpath`)."
            },
            "include_subtasks": {
                "type": "boolean",
                "description": "Include child subtasks in results (default: true)."
            },
            "limit": {
                "type": "integer",
                "minimum": 1,
                "maximum": 128,
                "description": "Maximum number of tasks to return (default: 32)."
            }
        }
    })
}

pub fn list_tasks_description() -> String {
    "List tracked tasks owned by the current client (defaults to `status: \"active\"`). Call this after context compaction or session reconnect to recover open `task_id`s, continue work seamlessly, and close them with `finish_task`.".to_string()
}

pub fn finish_task_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "task_id": {
                "type": "string",
                "description": "The `task_id` returned by `start_task` or `list_tasks`."
            },
            "status": {
                "type": "string",
                "enum": ["completed", "failed", "cancelled"],
                "description": "Final task outcome status (default: 'completed')."
            },
            "summary": {
                "type": "string",
                "description": "Optional 1-2 sentence outcome or key finding recorded in Waldo's task audit trail."
            },
            "cascade": {
                "type": "boolean",
                "description": "If true and `task_id` is a parent task, also close any still-active child subtasks under it."
            }
        },
        "required": ["task_id"]
    })
}

pub fn finish_task_description() -> String {
    "Mark a `task_id` as completed, failed, or cancelled, recording an optional summary in Waldo's task audit trail.".to_string()
}

pub fn build_mcp_instructions(tracking: TaskTrackingMode, recommend_multi_agent: bool) -> String {
    let base = "Waldo distributed remote-to-local MCP server with isolated local and remote worker node workspaces. When the user has not specified a target node/workspace (or when multiple worker nodes or workspaces exist), call `list_workspaces` (or `list_nodes`) first. If multiple options are available and none is active for this session, present them to the user using a graphical interactive multiple-choice question UI tool (showing each option's nodeAlias, workspace alias, path, and securityMode), then call `select_workspace` or `start_task` passing BOTH `node` and `workspace` (or pass `node` and `workspace` on tool calls).";

    if !tracking.is_enabled() {
        return "Waldo distributed remote-to-local MCP server with isolated local and remote worker node workspaces. When the user has not specified a target node/workspace (or when multiple worker nodes or workspaces exist), call `list_workspaces` (or `list_nodes`) first. If multiple options are available and none is active for this session, present them to the user using a graphical interactive multiple-choice question UI tool (showing each option's nodeAlias, workspace alias, path, and securityMode), then call `select_workspace` passing BOTH `node` and `workspace` (or pass `node` and `workspace` on tool calls).".to_string();
    }

    let task_clause = match tracking {
        TaskTrackingMode::Off => "",
        TaskTrackingMode::Optional => {
            " Task Tracking: For multi-step investigations or edits, call `start_task` (optionally passing `subpath` to fence relative paths and writes within a specific sub-project directory) to obtain a `task_id`, pass `task_id` on subsequent tool calls, and call `finish_task` when done. After context compaction or reconnect, call `list_tasks(status: \"active\")` (or re-call `start_task` with the same `title` and scope) to resume your unfinished `task_id`."
        }
        TaskTrackingMode::Mutations => {
            " Task Tracking (Required for Mutations): Before calling `write`, `edit`, or `bash`/`powershell`, you MUST call `start_task` (optionally passing `subpath` to fence relative paths and writes to a target subdirectory) to obtain a `task_id`, pass `task_id` on mutating/shell calls, and close it with `finish_task`. Use `list_tasks(status: \"active\")` or same-title `start_task` to recover open tasks after context compaction."
        }
        TaskTrackingMode::Required => {
            " Task Tracking (Required): Before calling any file or shell workspace tool, you MUST call `start_task` (optionally passing `subpath` to fence relative paths and writes to a target subdirectory), pass the returned `task_id` on every call, and close it with `finish_task`. Use `list_tasks(status: \"active\")` or same-title `start_task` to recover open tasks after context compaction."
        }
    };

    let multi_agent_clause = if recommend_multi_agent {
        " Multi-Agent Delegation: When a request spans multiple workspaces, sub-repositories, or independent verification angles and your runtime supports subagents/parallel tasks, prefer calling `start_task` once with `subtasks` to pre-register isolated child `task_id`s (set `read_only: true` for exploration/review subtasks and `subpath` on sibling sub-directory writers to fence mutations cleanly). Pass each child `task_id` to a dedicated parallel subagent so every subagent operates in its own tracked Waldo task scope."
    } else {
        ""
    };

    format!("{base}{task_clause}{multi_agent_clause}")
}

pub fn multi_agent_guidance_note(
    tracking: TaskTrackingMode,
    recommend_multi_agent: bool,
) -> Option<&'static str> {
    if tracking.is_enabled() && recommend_multi_agent {
        Some(
            "Multi-agent task fan-out is enabled: if this work can be parallelized across subagents, call `start_task` with `subtasks` to issue isolated `task_id`s per subagent (use `read_only: true` for parallel readers and `subpath` to fence sibling subdirectory writes) instead of sharing one mutable session.",
        )
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
pub fn format_start_task_output(
    primary: &TaskRecord,
    resumed: bool,
    subtasks: &[TaskRecord],
    active_peers: &[Value],
    probe: &WorkspaceProbeWireResult,
    session_bound: bool,
    recommend_multi_agent: bool,
) -> ToolOutput {
    let sub_json: Vec<Value> = subtasks.iter().map(TaskRecord::to_summary_json).collect();
    let scope_display = match primary.subpath.as_deref() {
        Some(sub) => format!("{} [subpath: {sub}/]", primary.coordinate.qualified_id()),
        None => primary.coordinate.qualified_id(),
    };

    let host_warning = build_host_activity_warning(probe);

    let mut msg = if resumed {
        if !subtasks.is_empty() {
            format!(
                "Resumed active parent task '{}' ({}) bound to `{}` with {} subtask(s) ({} prior call(s)). Continue passing each `task_id` on tool calls, and call `finish_task` when complete.",
                primary.task_id,
                primary.title,
                scope_display,
                subtasks.len(),
                primary.call_count
            )
        } else {
            format!(
                "Resumed active task '{}' ({}) bound to `{}` (effective mode: {}, {} prior call(s)). Continue passing `task_id: \"{}\"` on subsequent tool calls, and call `finish_task` when done.",
                primary.task_id,
                primary.title,
                scope_display,
                security_mode_slug(primary.effective_mode),
                primary.call_count,
                primary.task_id
            )
        }
    } else if !subtasks.is_empty() {
        format!(
            "Registered parent task '{}' ({}) bound to `{}` and {} isolated subtask(s). Pass each subtask's `task_id` to its assigned subagent on tool calls, and call `finish_task` when complete.",
            primary.task_id,
            primary.title,
            scope_display,
            subtasks.len()
        )
    } else {
        format!(
            "Registered task '{}' ({}) bound to `{}` (effective mode: {}). Pass `task_id: \"{}\"` on subsequent tool calls, and call `finish_task` when done.",
            primary.task_id,
            primary.title,
            scope_display,
            security_mode_slug(primary.effective_mode),
            primary.task_id
        )
    };

    if let Some(ref warn) = host_warning {
        msg.push(' ');
        msg.push_str(warn);
    }

    let conflict_peer_count = active_peers
        .iter()
        .filter(|p| p.get("conflict").and_then(Value::as_bool) == Some(true))
        .count();
    let sibling_peer_count = active_peers.len().saturating_sub(conflict_peer_count);

    let mut payload = json!({
        "taskId": primary.task_id,
        "title": primary.title,
        "resumed": resumed,
        "qualifiedId": primary.coordinate.qualified_id(),
        "node": primary.coordinate.node_id,
        "nodeAlias": primary.node_alias,
        "workspace": primary.coordinate.workspace_id,
        "workspaceAlias": primary.workspace_alias,
        "readOnly": primary.read_only,
        "effectiveMode": security_mode_slug(primary.effective_mode),
        "callCount": primary.call_count,
        "sessionBound": session_bound,
        "subtasks": sub_json,
        "activePeerTasks": active_peers,
        "recentExternalDirtyFiles": probe.recent_external_dirty_files,
        "message": msg,
    });

    if let Value::Object(ref mut m) = payload {
        if let Some(ref sub) = primary.subpath {
            m.insert("subpath".to_string(), Value::String(sub.clone()));
        }
        if let Some(ref pid) = primary.parent_task_id {
            m.insert("parentTaskId".to_string(), Value::String(pid.clone()));
        }
        if !primary.recent_touched_files.is_empty() {
            m.insert(
                "recentTouchedFiles".to_string(),
                json!(primary.recent_touched_files),
            );
        }
        if !probe.active_build_locks.is_empty() {
            m.insert(
                "activeBuildLocks".to_string(),
                json!(probe.active_build_locks),
            );
        }
        if let Some(warn) = host_warning {
            m.insert("hostActivityWarning".to_string(), Value::String(warn));
        }
        if !active_peers.is_empty() {
            m.insert(
                "peerCollisionSummary".to_string(),
                json!({
                    "conflictingPeers": conflict_peer_count,
                    "nonConflictingPeers": sibling_peer_count,
                }),
            );
        }
        if recommend_multi_agent && subtasks.is_empty() && primary.parent_task_id.is_none() {
            m.insert(
                "subagentHint".to_string(),
                Value::String(
                    "Tip: if spawning subagents later under this task, pass `parent_task_id` to `start_task` so Waldo links their audit logs under this parent task.".to_string(),
                ),
            );
        }
    }

    ToolOutput::text(serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string()))
}

fn build_host_activity_warning(probe: &WorkspaceProbeWireResult) -> Option<String> {
    let dirty_len = probe.recent_external_dirty_files.len();
    let locks_len = probe.active_build_locks.len();
    if dirty_len == 0 && locks_len == 0 {
        return None;
    }

    let mut parts = Vec::new();
    if dirty_len > 0 {
        let preview: Vec<&str> = probe
            .recent_external_dirty_files
            .iter()
            .take(3)
            .map(|f| f.path.as_str())
            .collect();
        let suffix = if dirty_len > 3 { ", ..." } else { "" };
        parts.push(format!(
            "{dirty_len} external dirty file(s) modified on host within the last 3m ({}{suffix})",
            preview.join(", ")
        ));
    }
    if locks_len > 0 {
        let lock_preview: Vec<&str> = probe
            .active_build_locks
            .iter()
            .take(2)
            .map(|l| l.path.as_str())
            .collect();
        parts.push(format!(
            "{locks_len} active host build/VCS lock(s) ({})",
            lock_preview.join(", ")
        ));
    }
    Some(format!(
        "Host activity notice: {}. Coordinate carefully to avoid clobbering files currently edited in local terminals or contending on active `target/` build directories.",
        parts.join("; ")
    ))
}

pub fn format_list_tasks_output(
    tasks: &[TaskRecord],
    total_matched: usize,
    active_count: usize,
    status_filter: &str,
) -> ToolOutput {
    let items: Vec<Value> = tasks.iter().map(TaskRecord::to_summary_json).collect();
    let msg = if tasks.is_empty() {
        format!(
            "No tasks owned by this client matched `status: \"{status_filter}\"` (currently active tasks for this client: {active_count})."
        )
    } else {
        format!(
            "Found {total_matched} task(s) owned by this client matching `status: \"{status_filter}\"` (showing {}, active: {active_count}). Pass an active `taskId` on workspace tool calls to continue work, and close finished tasks with `finish_task`.",
            items.len()
        )
    };

    let payload = json!({
        "statusFilter": status_filter,
        "totalMatched": total_matched,
        "activeCount": active_count,
        "tasks": items,
        "message": msg,
    });
    ToolOutput::text(serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string()))
}

pub fn format_finish_task_output(primary: &TaskRecord, cascaded_children: &[String]) -> ToolOutput {
    let mut payload = primary.to_summary_json();
    if let Value::Object(ref mut m) = payload {
        if !cascaded_children.is_empty() {
            m.insert("cascadedSubtaskIds".to_string(), json!(cascaded_children));
        }
        m.insert(
            "message".to_string(),
            Value::String(format!(
                "Task '{}' ('{}') marked as {}.",
                primary.task_id,
                primary.title,
                primary.status.slug()
            )),
        );
    }
    ToolOutput::text(serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string()))
}

pub fn format_task_registration_required_output(
    attempted_tool: &str,
    tracking: TaskTrackingMode,
    recommend_multi_agent: bool,
    target_qualified_id: &str,
) -> ToolOutput {
    let required_action = if recommend_multi_agent {
        format!(
            "Call `start_task` with a concise `title` and target workspace `{target_qualified_id}` first (or call `list_tasks(status: \"active\")` if recovering an existing task after context compaction; optionally define `subpath` and `subtasks` for parallel subagents), then retry `{attempted_tool}` passing the returned `task_id`."
        )
    } else {
        format!(
            "Call `start_task` with a concise `title` and target workspace `{target_qualified_id}` first (or `list_tasks(status: \"active\")` to recover an open `task_id`), then retry `{attempted_tool}` passing the returned `task_id`."
        )
    };

    let payload = json!({
        "error": "TASK_REGISTRATION_REQUIRED",
        "attemptedTool": attempted_tool,
        "trackingMode": tracking.slug(),
        "targetWorkspace": target_qualified_id,
        "message": format!(
            "Cannot execute `{attempted_tool}` without an active `task_id` because Waldo task tracking is set to '{}'.",
            tracking.slug()
        ),
        "requiredAction": required_action,
    });

    ToolOutput::error(
        serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string()),
    )
}

pub fn format_task_lookup_error_output(attempted_tool: &str, err: &TaskLookupError) -> ToolOutput {
    let payload = json!({
        "error": err.code,
        "attemptedTool": attempted_tool,
        "message": err.message,
        "requiredAction": "Call `list_tasks(status: \"active\")` to recover your currently open `task_id`s, or call `start_task` to register/resume an active `task_id`, then retry.",
    });
    ToolOutput::error(
        serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string()),
    )
}
