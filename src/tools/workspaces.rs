use crate::config::SecurityMode;
use crate::security::SecurityGuard;
use crate::tools::ToolOutput;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Unique 2-tuple address `(node_id, workspace_id)` identifying an isolated workspace across the
/// distributed Waldo mesh (`node_id == "local"` for workspaces hosted on the Gateway itself).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WorkspaceCoordinate {
    pub node_id: String,
    pub workspace_id: String,
}

impl WorkspaceCoordinate {
    pub fn new(node_id: impl Into<String>, workspace_id: impl Into<String>) -> Self {
        Self {
            node_id: node_id.into(),
            workspace_id: workspace_id.into(),
        }
    }

    pub fn local(workspace_id: impl Into<String>) -> Self {
        Self {
            node_id: "local".to_string(),
            workspace_id: workspace_id.into(),
        }
    }

    pub fn qualified_id(&self) -> String {
        format!("{}/{}", self.node_id, self.workspace_id)
    }
}

#[derive(Clone)]
pub struct WorkspaceRuntime {
    pub id: String,
    pub alias: String,
    pub path: PathBuf,
    pub mode: SecurityMode,
    pub require_git_repo_for_write: bool,
    pub security: Arc<SecurityGuard>,
    pub enabled_tools: Vec<String>,
}

impl WorkspaceRuntime {
    pub fn matches_identifier(&self, query: &str) -> bool {
        let q = query.trim();
        if q.is_empty() {
            return false;
        }
        if self.id.eq_ignore_ascii_case(q) || self.alias.eq_ignore_ascii_case(q) {
            return true;
        }
        let qp = Path::new(q);
        qp.is_absolute() && qp == self.path
    }
}

/// Unified summary entry representing either a local workspace (`node_id == "local"`) or a workspace
/// mounted from a paired remote Worker Node.
#[derive(Debug, Clone)]
pub struct ClusterWorkspaceEntry {
    pub node_id: String,
    pub node_alias: String,
    pub is_local: bool,
    pub node_online: bool,
    pub node_rtt_ms: Option<u64>,
    pub os: String,
    pub id: String,
    pub alias: String,
    pub path: String,
    pub mode: SecurityMode,
    pub require_git_repo_for_write: bool,
    pub enabled_tools: Vec<String>,
}

impl ClusterWorkspaceEntry {
    pub fn from_local(ws: &WorkspaceRuntime, local_alias: &str) -> Self {
        Self {
            node_id: "local".to_string(),
            node_alias: local_alias.to_string(),
            is_local: true,
            node_online: true,
            node_rtt_ms: Some(0),
            os: std::env::consts::OS.to_string(),
            id: ws.id.clone(),
            alias: ws.alias.clone(),
            path: ws.path.display().to_string(),
            mode: ws.mode,
            require_git_repo_for_write: ws.require_git_repo_for_write,
            enabled_tools: ws.enabled_tools.clone(),
        }
    }

    pub fn coordinate(&self) -> WorkspaceCoordinate {
        WorkspaceCoordinate::new(self.node_id.clone(), self.id.clone())
    }

    pub fn qualified_id(&self) -> String {
        format!("{}/{}", self.node_id, self.id)
    }

    pub fn matches_workspace_query(&self, query: &str) -> bool {
        let q = query.trim();
        if q.is_empty() {
            return false;
        }
        self.id.eq_ignore_ascii_case(q) || self.alias.eq_ignore_ascii_case(q) || self.path == q
    }

    pub fn matches_node_query(&self, query: &str) -> bool {
        let q = query.trim();
        if q.is_empty() {
            return false;
        }
        self.node_id.eq_ignore_ascii_case(q)
            || self.node_alias.eq_ignore_ascii_case(q)
            || (self.is_local && q.eq_ignore_ascii_case("self"))
    }

    pub fn to_summary_json(&self, active_in_session: bool) -> Value {
        json!({
            "nodeId": self.node_id,
            "nodeAlias": self.node_alias,
            "isLocal": self.is_local,
            "nodeStatus": if self.node_online { "online" } else { "offline" },
            "rttMs": self.node_rtt_ms,
            "os": self.os,
            "id": self.id,
            "alias": self.alias,
            "qualifiedId": self.qualified_id(),
            "path": self.path,
            "securityMode": security_mode_slug(self.mode),
            "requireGitRepoForWrite": self.require_git_repo_for_write,
            "enabledTools": self.enabled_tools,
            "activeInSession": active_in_session,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ClusterNodeSummary {
    pub node_id: String,
    pub alias: String,
    pub is_local: bool,
    pub online: bool,
    pub os: String,
    pub arch: String,
    pub rtt_ms: Option<u64>,
    pub max_ceiling: SecurityMode,
    pub authorized_workspaces: usize,
}

impl ClusterNodeSummary {
    pub fn to_json(&self) -> Value {
        json!({
            "nodeId": self.node_id,
            "alias": self.alias,
            "isLocal": self.is_local,
            "status": if self.online { "online" } else { "offline" },
            "os": self.os,
            "arch": self.arch,
            "rttMs": self.rtt_ms,
            "maxSecurityCeiling": security_mode_slug(self.max_ceiling),
            "authorizedWorkspaces": self.authorized_workspaces,
        })
    }
}

pub const fn security_mode_slug(mode: SecurityMode) -> &'static str {
    match mode {
        SecurityMode::ReadOnly => "read-only",
        SecurityMode::WorkspaceWrite => "workspace-write",
        SecurityMode::Full => "full",
    }
}

pub fn list_nodes_schema() -> Value {
    json!({
        "type": "object",
        "properties": {}
    })
}

pub fn list_nodes_description() -> String {
    "List all worker nodes (including 'local' and connected remote Waldo worker nodes) authorized for this client, showing each node's nodeId, alias, online/offline status, OS/architecture, tunnel RTT, security ceiling, and authorized workspace count.".to_string()
}

pub fn list_workspaces_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "node": {
                "type": "string",
                "description": "Optional worker node ID or alias (from `list_nodes`, e.g. 'local' or a remote node ID) to filter workspaces."
            }
        }
    })
}

pub fn list_workspaces_description() -> String {
    "List all workspaces across local and connected remote worker nodes authorized for this client, including each workspace's `nodeId`, `id`, `qualifiedId` ('<node>/<workspace>'), alias, root path, security boundary (read-only / workspace-write / full), enabled tools, and whether it is bound to the current MCP session. Call this first when the user has not specified which node and workspace to use. When multiple nodes or workspaces are available and none is selected, present them to the user with a graphical interactive multiple-choice question UI tool (such as `ask_question` / choice card) showing each option's nodeAlias, workspace alias, path, and permission mode, then call `select_workspace` with both `node` and `workspace`.".to_string()
}

pub fn select_workspace_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "node": {
                "type": "string",
                "description": "Target worker node ID or alias (from `list_nodes` / `list_workspaces`, e.g. 'local' or 'macbook-pro'). Required when remote worker nodes are connected."
            },
            "workspace": {
                "type": "string",
                "description": "Workspace alias or ID returned by `list_workspaces` (or '<node>/<workspace>' coordinate, e.g. 'macbook-pro/Waldo')."
            }
        },
        "required": ["workspace"]
    })
}

pub fn select_workspace_description() -> String {
    "Select and bind a unique `(node, workspace)` target workspace as the active workspace for the current MCP session. When multiple worker nodes exist, specify both `node` and `workspace` so the target workspace is uniquely determined. Subsequent file and shell tool calls in this session automatically run inside the bound `(node, workspace)` unless overridden by passing `node` and `workspace`.".to_string()
}

pub fn format_list_nodes_output(
    nodes: &[ClusterNodeSummary],
    active: Option<&WorkspaceCoordinate>,
) -> ToolOutput {
    let items: Vec<Value> = nodes.iter().map(ClusterNodeSummary::to_json).collect();
    let payload = json!({
        "totalNodes": nodes.len(),
        "multiNodeActive": nodes.len() > 1,
        "activeNodeId": active.map(|c| c.node_id.as_str()),
        "activeCoordinate": active.map(WorkspaceCoordinate::qualified_id),
        "nodes": items,
    });
    ToolOutput::text(serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string()))
}

pub fn format_list_workspaces_output(
    authorized: &[ClusterWorkspaceEntry],
    active: Option<&WorkspaceCoordinate>,
    multi_node_active: bool,
) -> ToolOutput {
    format_list_workspaces_output_with_guidance(authorized, active, multi_node_active, None)
}

pub fn format_list_workspaces_output_with_guidance(
    authorized: &[ClusterWorkspaceEntry],
    active: Option<&WorkspaceCoordinate>,
    multi_node_active: bool,
    multi_agent_guidance: Option<&str>,
) -> ToolOutput {
    let effective_active: Option<WorkspaceCoordinate> =
        if !multi_node_active && authorized.len() == 1 {
            Some(authorized[0].coordinate())
        } else {
            active.cloned()
        };

    let active_entry = effective_active.as_ref().and_then(|coord| {
        authorized
            .iter()
            .find(|e| e.node_id == coord.node_id && e.id == coord.workspace_id)
    });

    let selection_required = (multi_node_active || authorized.len() > 1) && active_entry.is_none();

    let items: Vec<Value> = authorized
        .iter()
        .map(|entry| {
            let is_active = effective_active
                .as_ref()
                .is_some_and(|c| c.node_id == entry.node_id && c.workspace_id == entry.id);
            entry.to_summary_json(is_active)
        })
        .collect();

    let guidance = if selection_required {
        if multi_node_active {
            Some(
                "Multiple worker nodes / workspaces are available and none is bound to this session yet. Present these `(nodeAlias, alias, path, securityMode)` options to the user via your graphical interactive multiple-choice question UI tool (e.g. `ask_question`), then call `select_workspace` passing BOTH `node` and `workspace` (or pass `node` and `workspace` on tool calls).",
            )
        } else {
            Some(
                "Multiple workspaces are authorized and no workspace is active for this session yet. Present these workspaces to the user using your graphical interactive choice/question UI tool (e.g. `ask_question` / structured multiple-choice card displaying each workspace's `alias`, `path`, and `securityMode`) rather than guessing. Once the user picks one, call `select_workspace` (or pass `workspace: \"<alias>\"` on tool calls).",
            )
        }
    } else if multi_node_active || authorized.len() > 1 {
        Some(
            "An active `(node, workspace)` is bound to this session. You can switch anytime via `select_workspace(node, workspace)` or target another authorized workspace on individual tool calls by passing `node` and `workspace`.",
        )
    } else {
        None
    };

    let mut payload = json!({
        "totalAuthorized": authorized.len(),
        "multiNodeActive": multi_node_active,
        "activeNodeId": active_entry.map(|e| e.node_id.as_str()),
        "activeWorkspaceId": active_entry.map(|e| e.id.as_str()),
        "activeWorkspace": active_entry.map(|e| e.alias.as_str()),
        "activeCoordinate": active_entry.map(ClusterWorkspaceEntry::qualified_id),
        "selectionRequired": selection_required,
        "interactiveUiGuidance": guidance,
        "workspaces": items,
    });
    if let Some(ma_note) = multi_agent_guidance
        && let Value::Object(ref mut m) = payload
    {
        m.insert(
            "multiAgentGuidance".to_string(),
            Value::String(ma_note.to_string()),
        );
    }

    ToolOutput::text(serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string()))
}

pub fn format_select_workspace_output(
    entry: &ClusterWorkspaceEntry,
    session_bound: bool,
    multi_node_active: bool,
) -> ToolOutput {
    let note = if session_bound {
        if multi_node_active {
            format!(
                "Workspace '{}' on node '{}' ({} · {}) is now active for this MCP session (mode: {}). Subsequent file and shell tool calls in this session will target `{}/{}` automatically; you may also pass `node: \"{}\", workspace: \"{}\"` explicitly.",
                entry.alias,
                entry.node_alias,
                entry.node_id,
                entry.path,
                security_mode_slug(entry.mode),
                entry.node_id,
                entry.id,
                entry.node_id,
                entry.alias,
            )
        } else {
            format!(
                "Workspace '{}' ({}) is now active for this MCP session (mode: {}). Subsequent file and shell tool calls in this session will use it automatically; you may also pass `workspace: \"{}\"` explicitly.",
                entry.alias,
                entry.path,
                security_mode_slug(entry.mode),
                entry.alias
            )
        }
    } else {
        format!(
            "Workspace '{}' on node '{}' ({}) verified (mode: {}). Because no `Mcp-Session-Id` header was attached to this request, pass `node: \"{}\", workspace: \"{}\"` on subsequent tool calls.",
            entry.alias,
            entry.node_id,
            entry.path,
            security_mode_slug(entry.mode),
            entry.node_id,
            entry.alias
        )
    };

    let payload = json!({
        "selected": true,
        "sessionBound": session_bound,
        "coordinate": {
            "node": entry.node_id,
            "nodeAlias": entry.node_alias,
            "workspace": entry.id,
            "workspaceAlias": entry.alias,
            "qualifiedId": entry.qualified_id(),
        },
        "workspace": entry.to_summary_json(session_bound),
        "message": note,
    });
    ToolOutput::text(serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string()))
}

pub fn format_workspace_selection_required_output(
    attempted_tool: &str,
    authorized: &[ClusterWorkspaceEntry],
    multi_node_active: bool,
    custom_reason: Option<&str>,
) -> ToolOutput {
    let items: Vec<Value> = authorized
        .iter()
        .map(|ws| ws.to_summary_json(false))
        .collect();

    let message = match custom_reason {
        Some(reason) => reason.to_string(),
        None if multi_node_active => format!(
            "Cannot execute `{attempted_tool}` yet because multiple worker nodes/workspaces are authorized ({}) and no unique `(node, workspace)` has been selected for this session.",
            authorized.len()
        ),
        None => format!(
            "Cannot execute `{attempted_tool}` yet because {} workspaces are authorized and none has been selected for this session.",
            authorized.len()
        ),
    };

    let required_action = if multi_node_active {
        "Present the `workspaces` list below to the user via a graphical interactive multiple-choice question UI tool (such as `ask_question` / choice selector card, showing each option's `nodeAlias`, `alias`, `path`, and `securityMode`) so the user can choose visually. After the user chooses, call `select_workspace` with BOTH `node` and `workspace` (or pass `node` and `workspace` directly to the tool)."
    } else {
        "Present the `workspaces` list below to the user via a graphical interactive multiple-choice question UI tool (such as `ask_question` / choice selector card, showing each option's `alias`, `path`, and `securityMode`) so the user can choose visually. After the user chooses, call `select_workspace` with their chosen `alias` (or pass `workspace: \"<alias>\"` directly to the tool)."
    };

    let payload = json!({
        "error": "WORKSPACE_SELECTION_REQUIRED",
        "multiNodeActive": multi_node_active,
        "attemptedTool": attempted_tool,
        "message": message,
        "requiredAction": required_action,
        "workspaces": items,
    });

    ToolOutput::error(
        serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string()),
    )
}

pub fn format_node_offline_output(
    attempted_tool: &str,
    offline_entry: &ClusterWorkspaceEntry,
    authorized: &[ClusterWorkspaceEntry],
) -> ToolOutput {
    let online_nodes: Vec<String> = {
        let mut seen = Vec::new();
        for e in authorized.iter().filter(|e| e.node_online) {
            let label = format!("{} ({})", e.node_id, e.node_alias);
            if !seen.contains(&label) {
                seen.push(label);
            }
        }
        seen
    };

    let payload = json!({
        "error": "NODE_OFFLINE",
        "attemptedTool": attempted_tool,
        "nodeId": offline_entry.node_id,
        "nodeAlias": offline_entry.node_alias,
        "workspace": offline_entry.alias,
        "message": format!(
            "Worker node '{}' ({}) hosting workspace '{}' is currently offline.",
            offline_entry.node_alias,
            offline_entry.node_id,
            offline_entry.alias
        ),
        "onlineNodes": online_nodes,
    });

    ToolOutput::error(
        serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string()),
    )
}
