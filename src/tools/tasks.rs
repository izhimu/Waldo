//! Task-scoped MCP execution tracking, batch subagent task fan-out (`start_task` / `finish_task`),
//! per-task `read_only` capability attenuation, sibling collision awareness, and configurable
//! multi-agent MCP prompt guidance.

use crate::config::{SecurityMode, TaskTrackingMode};
use crate::tools::ToolOutput;
use crate::tools::workspaces::{ClusterWorkspaceEntry, WorkspaceCoordinate, security_mode_slug};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, Instant};
use uuid::Uuid;

const MAX_TRACKED_TASKS: usize = 512;
const MAX_TASK_TITLE_CHARS: usize = 120;
const MAX_TASK_SUMMARY_CHARS: usize = 400;
const MAX_SUBTASKS_PER_BATCH: usize = 16;
const MAX_RECENT_TOUCHED_FILES: usize = 8;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SpawnedSubtaskMeta {
    pub task_id: String,
    pub title: String,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub spawned_subtasks: Vec<SpawnedSubtaskMeta>,
}

impl TaskAuditMeta {
    pub fn is_empty(&self) -> bool {
        self.task_id.is_none() && self.parent_task_id.is_none() && self.task_title.is_none()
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
            spawned_subtasks: Vec::new(),
        }
    }

    pub fn audit_meta_with_subtasks(&self, subtasks: &[TaskRecord]) -> TaskAuditMeta {
        TaskAuditMeta {
            task_id: Some(self.task_id.clone()),
            parent_task_id: self.parent_task_id.clone(),
            task_title: Some(self.title.clone()),
            spawned_subtasks: subtasks
                .iter()
                .map(|s| SpawnedSubtaskMeta {
                    task_id: s.task_id.clone(),
                    title: s.title.clone(),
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
        });
        if let Value::Object(ref mut m) = obj {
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
    #[serde(default, alias = "parentTaskId")]
    pub parent_task_id: Option<String>,
    #[serde(default, alias = "readOnly")]
    pub read_only: bool,
    #[serde(default)]
    pub subtasks: Vec<SubtaskSpecInput>,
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

pub struct TaskLookupError {
    pub code: &'static str,
    pub message: String,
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

        Self::evict_if_full_locked(&mut map);
        let task_id = Self::mint_unique_id(&map);
        let now = Instant::now();
        let wall_now = Utc::now();
        let effective_mode = if read_only {
            SecurityMode::ReadOnly
        } else {
            entry.mode
        };

        let record = TaskRecord {
            task_id: task_id.clone(),
            parent_task_id,
            title: clean_title,
            coordinate: entry.coordinate(),
            node_alias: entry.node_alias.clone(),
            workspace_alias: entry.alias.clone(),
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
        Ok(record)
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
                        "Unknown `task_id` '{tid}'. Call `start_task` first to register an active task scope."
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
                        "Task '{tid}' ('{}') is no longer active (status: '{}'). Call `start_task` to open a new task.",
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
            rec.recent_touched_files.retain(|p| p != raw_path);
            rec.recent_touched_files.insert(0, raw_path.to_string());
            if rec.recent_touched_files.len() > MAX_RECENT_TOUCHED_FILES {
                rec.recent_touched_files.truncate(MAX_RECENT_TOUCHED_FILES);
            }
        }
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
            let mut visited = std::collections::HashSet::new();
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

    /// Return other currently active tasks operating on the same `(node, workspace)` so parallel
    /// agents or sibling CLI sessions gain lightweight collision awareness without central locking.
    pub fn active_peer_tasks_in_workspace(
        &self,
        coord: &WorkspaceCoordinate,
        exclude_ids: &[String],
        _client_id: Option<&str>,
        idle_ttl: Duration,
    ) -> Vec<Value> {
        let mut map = self.tasks.write().expect("task registry lock poisoned");
        let _ = Self::refresh_expirations_locked(&mut map, idle_ttl);

        let mut peers: Vec<&TaskRecord> = map
            .values()
            .filter(|r| {
                r.status == TaskStatus::Active
                    && &r.coordinate == coord
                    && !exclude_ids.iter().any(|ex| ex == &r.task_id)
            })
            .collect();
        peers.sort_by_key(|r| std::cmp::Reverse(r.last_active_at));
        peers.truncate(8);

        peers
            .into_iter()
            .map(|r| {
                let mut item = json!({
                    "taskId": r.task_id,
                    "title": r.title,
                    "effectiveMode": security_mode_slug(r.effective_mode),
                });
                if let Value::Object(ref mut m) = item {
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
        valid_local_ids: &std::collections::HashSet<String>,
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
            "description": "Concise human-readable goal for audit tracking (e.g. 'Debug CP-SAT priority blocking', max 120 chars)."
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
        "subtasks".to_string(),
        json!({
            "type": "array",
            "description": if recommend_multi_agent {
                "Batch fan-out for parallel subagents: pre-register multiple isolated subtasks in one call so each subagent receives its own `task_id` (set `read_only: true` on exploration/review subtasks)."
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
        "Register a tracked task scope bound to a target `(node, workspace)` and return a short `task_id` (plus child `task_id`s when `subtasks` are provided for parallel subagents). Pass `task_id` on subsequent tool calls to isolate workspace bindings, enforce per-task `read_only` boundaries, and group audit logs cleanly.".to_string()
    } else {
        "Register a tracked task scope bound to a target `(node, workspace)` and return a short `task_id`. Pass `task_id` on subsequent file and shell tool calls to bind the workspace context and group audit logs under this task.".to_string()
    }
}

pub fn finish_task_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "task_id": {
                "type": "string",
                "description": "The `task_id` returned by `start_task`."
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
            " Task Tracking: For multi-step investigations or edits, call `start_task` to bind `(node, workspace)` and obtain a `task_id`, pass `task_id` on subsequent tool calls, and call `finish_task` when done."
        }
        TaskTrackingMode::Mutations => {
            " Task Tracking (Required for Mutations): Before calling `write`, `edit`, or `bash`/`powershell`, you MUST call `start_task` to register the goal and `(node, workspace)`, pass the returned `task_id` on mutating/shell calls, and close it with `finish_task`."
        }
        TaskTrackingMode::Required => {
            " Task Tracking (Required): Before calling any file or shell workspace tool, you MUST call `start_task` to register the goal and `(node, workspace)`, pass the returned `task_id` on every call, and close it with `finish_task`."
        }
    };

    let multi_agent_clause = if recommend_multi_agent {
        " Multi-Agent Delegation: When a request spans multiple workspaces, modules, or independent verification angles and your runtime supports subagents/parallel tasks, prefer calling `start_task` once with `subtasks` to pre-register isolated child `task_id`s (set `read_only: true` for exploration/review subtasks and partition write targets cleanly to avoid concurrent edits on the same file). Pass each child `task_id` to a dedicated parallel subagent so every subagent operates in its own tracked Waldo task scope."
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
            "Multi-agent task fan-out is enabled: if this work can be parallelized across subagents, call `start_task` with `subtasks` to issue isolated `task_id`s per subagent (use `read_only: true` for parallel readers) instead of sharing one mutable session.",
        )
    } else {
        None
    }
}

pub fn format_start_task_output(
    primary: &TaskRecord,
    subtasks: &[TaskRecord],
    active_peers: &[Value],
    session_bound: bool,
    recommend_multi_agent: bool,
) -> ToolOutput {
    let sub_json: Vec<Value> = subtasks.iter().map(TaskRecord::to_summary_json).collect();
    let msg = if !subtasks.is_empty() {
        format!(
            "Registered parent task '{}' ({}) and {} isolated subtask(s). Pass each subtask's `task_id` to its assigned subagent on tool calls, and call `finish_task` when complete.",
            primary.task_id,
            primary.title,
            subtasks.len()
        )
    } else {
        format!(
            "Registered task '{}' ({}) bound to `{}` (effective mode: {}). Pass `task_id: \"{}\"` on subsequent tool calls, and call `finish_task` when done.",
            primary.task_id,
            primary.title,
            primary.coordinate.qualified_id(),
            security_mode_slug(primary.effective_mode),
            primary.task_id
        )
    };

    let mut payload = json!({
        "taskId": primary.task_id,
        "title": primary.title,
        "qualifiedId": primary.coordinate.qualified_id(),
        "node": primary.coordinate.node_id,
        "nodeAlias": primary.node_alias,
        "workspace": primary.coordinate.workspace_id,
        "workspaceAlias": primary.workspace_alias,
        "readOnly": primary.read_only,
        "effectiveMode": security_mode_slug(primary.effective_mode),
        "sessionBound": session_bound,
        "subtasks": sub_json,
        "activePeerTasks": active_peers,
        "message": msg,
    });

    if let Value::Object(ref mut m) = payload {
        if let Some(ref pid) = primary.parent_task_id {
            m.insert("parentTaskId".to_string(), Value::String(pid.clone()));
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
            "Call `start_task` with a concise `title` and target workspace `{target_qualified_id}` first (optionally defining `subtasks` if delegating across parallel subagents), then retry `{attempted_tool}` passing the returned `task_id`."
        )
    } else {
        format!(
            "Call `start_task` with a concise `title` and target workspace `{target_qualified_id}` first, then retry `{attempted_tool}` passing the returned `task_id`."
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
        "requiredAction": "Call `start_task` to register a fresh active `task_id` (or pass a currently active `task_id`), then retry.",
    });
    ToolOutput::error(
        serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string()),
    )
}
