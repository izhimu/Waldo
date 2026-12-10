use crate::config::SecurityMode;
use crate::security::SecurityGuard;
use crate::tools::ToolOutput;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;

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

    pub fn to_summary_json(&self, active_in_session: bool) -> Value {
        json!({
            "id": self.id,
            "alias": self.alias,
            "path": self.path.display().to_string(),
            "securityMode": security_mode_slug(self.mode),
            "requireGitRepoForWrite": self.require_git_repo_for_write,
            "enabledTools": self.enabled_tools,
            "activeInSession": active_in_session,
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

pub fn list_workspaces_schema() -> Value {
    json!({
        "type": "object",
        "properties": {}
    })
}

pub fn list_workspaces_description() -> String {
    "List all local workspaces authorized for this client, including each workspace's alias, ID, root path, security boundary (read-only / workspace-write / full), enabled tools, and whether it is bound to the current MCP session. Call this first when the user has not specified which workspace to use. When multiple workspaces are available and none is selected, present them to the user with a graphical interactive multiple-choice question UI tool (such as `ask_question` / choice card) showing each workspace's alias, path, and permission mode, then call `select_workspace`.".to_string()
}

pub fn select_workspace_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "workspace": {
                "type": "string",
                "description": "Workspace alias or ID returned by `list_workspaces` (e.g. 'Waldo')"
            }
        },
        "required": ["workspace"]
    })
}

pub fn select_workspace_description() -> String {
    "Select and bind an authorized workspace (by alias or ID) as the active workspace for the current MCP session. Subsequent file and shell tool calls in this session automatically run inside the selected workspace unless overridden by passing `workspace`.".to_string()
}

pub fn format_list_workspaces_output(
    authorized: &[WorkspaceRuntime],
    active_id: Option<&str>,
) -> ToolOutput {
    let effective_active = if authorized.len() == 1 {
        Some(authorized[0].id.as_str())
    } else {
        active_id
    };
    let active_alias = effective_active.and_then(|aid| {
        authorized
            .iter()
            .find(|w| w.id == aid)
            .map(|w| w.alias.as_str())
    });
    let selection_required = authorized.len() > 1 && effective_active.is_none();

    let items: Vec<Value> = authorized
        .iter()
        .map(|ws| ws.to_summary_json(effective_active == Some(ws.id.as_str())))
        .collect();

    let guidance = if selection_required {
        Some(
            "Multiple workspaces are authorized and no workspace is active for this session yet. Present these workspaces to the user using your graphical interactive choice/question UI tool (e.g. `ask_question` / structured multiple-choice card displaying each workspace's `alias`, `path`, and `securityMode`) rather than guessing. Once the user picks one, call `select_workspace` (or pass `workspace: \"<alias>\"` on tool calls).",
        )
    } else if authorized.len() > 1 {
        Some(
            "An active workspace is bound to this session. You can switch workspaces anytime via `select_workspace` or target another authorized workspace on individual tool calls by passing `workspace: \"<alias>\"`.",
        )
    } else {
        None
    };

    let payload = json!({
        "totalAuthorized": authorized.len(),
        "activeWorkspaceId": effective_active,
        "activeWorkspace": active_alias,
        "selectionRequired": selection_required,
        "interactiveUiGuidance": guidance,
        "workspaces": items,
    });

    ToolOutput::text(
        serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string()),
    )
}

pub fn format_select_workspace_output(ws: &WorkspaceRuntime, session_bound: bool) -> ToolOutput {
    let note = if session_bound {
        format!(
            "Workspace '{}' ({}) is now active for this MCP session (mode: {}). Subsequent file and shell tool calls in this session will use it automatically; you may also pass `workspace: \"{}\"` explicitly.",
            ws.alias,
            ws.path.display(),
            security_mode_slug(ws.mode),
            ws.alias
        )
    } else {
        format!(
            "Workspace '{}' ({}) verified (mode: {}). Because no `Mcp-Session-Id` header was attached to this request, pass `workspace: \"{}\"` on subsequent tool calls.",
            ws.alias,
            ws.path.display(),
            security_mode_slug(ws.mode),
            ws.alias
        )
    };

    let payload = json!({
        "selected": true,
        "sessionBound": session_bound,
        "workspace": ws.to_summary_json(session_bound),
        "message": note,
    });
    ToolOutput::text(
        serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string()),
    )
}

pub fn format_workspace_selection_required_output(
    attempted_tool: &str,
    authorized: &[WorkspaceRuntime],
) -> ToolOutput {
    let items: Vec<Value> = authorized
        .iter()
        .map(|ws| ws.to_summary_json(false))
        .collect();

    let payload = json!({
        "error": "WORKSPACE_SELECTION_REQUIRED",
        "attemptedTool": attempted_tool,
        "message": format!(
            "Cannot execute `{attempted_tool}` yet because {} workspaces are authorized and none has been selected for this session.",
            authorized.len()
        ),
        "requiredAction": "Present the `workspaces` list below to the user via a graphical interactive multiple-choice question UI tool (such as `ask_question` / choice selector card, showing each option's `alias`, `path`, and `securityMode`) so the user can choose visually. After the user chooses, call `select_workspace` with their chosen `alias` (or pass `workspace: \"<alias>\"` directly to the tool).",
        "workspaces": items,
    });

    ToolOutput::error(
        serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string()),
    )
}
