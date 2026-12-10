pub mod edit;
pub mod find;
pub mod grep;
pub mod ls;
pub mod read;
pub mod shell;
pub mod workspaces;
pub mod write;

use crate::config::{Config, SecurityMode, default_workspace_alias};
use crate::file_queue::FileMutationQueue;
use crate::security::{OverflowFilePool, SecurityError, SecurityGuard};
use crate::tools::workspaces::WorkspaceRuntime;
use anyhow::{Result, bail};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

const MAX_SESSION_BINDINGS: usize = 512;
const SESSION_BINDING_TTL: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ContentBlock {
    Text {
        text: String,
    },
    Image {
        data: String,
        #[serde(rename = "mimeType")]
        mime_type: String,
    },
}

impl ContentBlock {
    pub fn text(text: impl Into<String>) -> Self {
        Self::Text { text: text.into() }
    }

    pub fn image(data: String, mime_type: &'static str) -> Self {
        Self::Image {
            data,
            mime_type: mime_type.to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolOutput {
    pub content: Vec<ContentBlock>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_error: Option<bool>,
}

impl ToolOutput {
    pub fn ok(content: Vec<ContentBlock>) -> Self {
        Self {
            content,
            is_error: None,
        }
    }

    pub fn text(text: impl Into<String>) -> Self {
        Self::ok(vec![ContentBlock::text(text)])
    }

    pub fn error(message: impl Into<String>) -> Self {
        Self {
            content: vec![ContentBlock::text(message)],
            is_error: Some(true),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolDescriptor {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

#[derive(Clone)]
pub struct ToolContext {
    pub security: Arc<SecurityGuard>,
    pub file_queue: Arc<FileMutationQueue>,
    pub default_command_timeout_secs: u64,
    pub max_command_timeout_secs: u64,
}

#[derive(Debug, Clone)]
pub struct ToolCallOutcome {
    pub output: ToolOutput,
    pub audit_status: &'static str,
    pub audit_error: Option<String>,
    pub workspace_alias: Option<String>,
}

struct RegistryState {
    enabled: HashSet<String>,
    descriptors: Arc<[ToolDescriptor]>,
    workspaces: Vec<WorkspaceRuntime>,
    client_workspaces: BTreeMap<String, Vec<String>>,
    file_queue: Arc<FileMutationQueue>,
    default_command_timeout_secs: u64,
    max_command_timeout_secs: u64,
}

pub struct ToolRegistry {
    state: RwLock<RegistryState>,
    session_workspaces: RwLock<HashMap<String, (String, Instant)>>,
    /// Fallback workspace binding keyed by authenticated `client_id`, consulted ONLY when
    /// a stateless cloud MCP proxy omits the `Mcp-Session-Id` header on subsequent calls.
    client_workspaces_fallback: RwLock<HashMap<String, (String, Instant)>>,
}

impl ToolRegistry {
    /// Construct a single-guard `ToolRegistry` (preserves full compatibility with existing unit tests).
    pub fn new(enabled_names: Vec<String>, ctx: ToolContext) -> Self {
        let cwd = ctx.security.default_cwd().to_path_buf();
        let alias = default_workspace_alias(&cwd);
        let id = alias.to_lowercase();
        let mode = ctx.security.mode();
        let require_git = ctx.security.require_git_repo_for_write();
        let ws = WorkspaceRuntime {
            id,
            alias,
            path: cwd,
            mode,
            require_git_repo_for_write: require_git,
            security: ctx.security,
            enabled_tools: enabled_names.clone(),
        };
        let (enabled, descriptors) = Self::compile_descriptors(&enabled_names);
        Self {
            state: RwLock::new(RegistryState {
                enabled,
                descriptors,
                workspaces: vec![ws],
                client_workspaces: BTreeMap::new(),
                file_queue: ctx.file_queue,
                default_command_timeout_secs: ctx.default_command_timeout_secs,
                max_command_timeout_secs: ctx.max_command_timeout_secs,
            }),
            session_workspaces: RwLock::new(HashMap::new()),
            client_workspaces_fallback: RwLock::new(HashMap::new()),
        }
    }

    /// Construct a multi-workspace, client-aware `ToolRegistry` from `Config`.
    pub fn from_config(cfg: &Config, file_queue: Arc<FileMutationQueue>) -> Result<Self> {
        let state = Self::build_state_from_config(cfg, file_queue, None)?;
        Ok(Self {
            state: RwLock::new(state),
            session_workspaces: RwLock::new(HashMap::new()),
            client_workspaces_fallback: RwLock::new(HashMap::new()),
        })
    }

    /// Hot-reload workspaces, per-workspace security guards, and per-client workspace assignments.
    pub fn reload_from_config(&self, cfg: &Config) -> Result<()> {
        let (file_queue, existing_pool) = {
            let guard = self.state.read().expect("tool registry lock poisoned");
            let pool = guard
                .workspaces
                .first()
                .map(|w| w.security.overflow_pool());
            (guard.file_queue.clone(), pool)
        };
        let next_state = Self::build_state_from_config(cfg, file_queue, existing_pool)?;
        let valid_ids: HashSet<String> =
            next_state.workspaces.iter().map(|w| w.id.clone()).collect();
        *self.state.write().expect("tool registry lock poisoned") = next_state;

        let mut sessions = self
            .session_workspaces
            .write()
            .expect("session workspace lock poisoned");
        sessions.retain(|_, (ws_id, ts)| {
            valid_ids.contains(ws_id) && ts.elapsed() < SESSION_BINDING_TTL
        });
        drop(sessions);

        let mut fallbacks = self
            .client_workspaces_fallback
            .write()
            .expect("client fallback workspace lock poisoned");
        fallbacks.retain(|_, (ws_id, ts)| {
            valid_ids.contains(ws_id) && ts.elapsed() < SESSION_BINDING_TTL
        });
        Ok(())
    }

    fn build_state_from_config(
        cfg: &Config,
        file_queue: Arc<FileMutationQueue>,
        overflow_pool: Option<Arc<OverflowFilePool>>,
    ) -> Result<RegistryState> {
        let pool = overflow_pool.unwrap_or_else(|| Arc::new(OverflowFilePool::new()));
        let profiles = cfg.effective_workspaces();
        if profiles.is_empty() {
            bail!("At least one workspace must be configured");
        }

        let mut runtimes = Vec::with_capacity(profiles.len());
        let mut union_tools: Vec<String> = Vec::new();
        for profile in &profiles {
            let guard = Arc::new(SecurityGuard::from_workspace(
                profile,
                &cfg.security,
                pool.clone(),
            )?);
            let canonical_path = guard.default_cwd().to_path_buf();
            let ws_tools = cfg.effective_enabled_tools_for_mode(profile.mode);
            for t in &ws_tools {
                if !union_tools.contains(t) {
                    union_tools.push(t.clone());
                }
            }
            runtimes.push(WorkspaceRuntime {
                id: profile.id.clone(),
                alias: profile.alias.clone(),
                path: canonical_path,
                mode: profile.mode,
                require_git_repo_for_write: profile.require_git_repo_for_write,
                security: guard,
                enabled_tools: ws_tools,
            });
        }

        let (enabled, descriptors) = Self::compile_descriptors(&union_tools);
        Ok(RegistryState {
            enabled,
            descriptors,
            workspaces: runtimes,
            client_workspaces: cfg.client_workspaces.clone(),
            file_queue,
            default_command_timeout_secs: cfg.tools.default_command_timeout_secs,
            max_command_timeout_secs: cfg.tools.max_command_timeout_secs,
        })
    }

    fn compile_descriptors(enabled_names: &[String]) -> (HashSet<String>, Arc<[ToolDescriptor]>) {
        let mut enabled = HashSet::new();
        let mut descriptors = Vec::with_capacity(enabled_names.len() + 2);

        // Always expose workspace discovery & session binding tools first so LLMs see them upfront.
        for builtin in ["list_workspaces", "select_workspace"] {
            if let Some(desc) = build_descriptor(builtin)
                && enabled.insert(builtin.to_string())
            {
                descriptors.push(desc);
            }
        }

        for name in enabled_names {
            let Some(desc) = build_descriptor(name) else {
                if name != "list_workspaces" && name != "select_workspace" {
                    tracing::warn!("Ignoring unknown tool name in config: {name}");
                }
                continue;
            };
            if enabled.insert(name.clone()) {
                descriptors.push(desc);
            }
        }

        (enabled, Arc::from(descriptors))
    }

    pub fn set_enabled_tools(&self, enabled_names: Vec<String>) {
        let mut guard = self.state.write().expect("tool registry lock poisoned");
        let (enabled, descriptors) = Self::compile_descriptors(&enabled_names);
        guard.enabled = enabled;
        guard.descriptors = descriptors;
        for ws in &mut guard.workspaces {
            ws.enabled_tools = enabled_names.clone();
        }
    }

    pub fn update_runtime_config(
        &self,
        security: Arc<SecurityGuard>,
        default_command_timeout_secs: u64,
        max_command_timeout_secs: u64,
        enabled_names: Vec<String>,
    ) {
        let cwd = security.default_cwd().to_path_buf();
        let alias = default_workspace_alias(&cwd);
        let id = alias.to_lowercase();
        let mode = security.mode();
        let require_git = security.require_git_repo_for_write();
        let ws = WorkspaceRuntime {
            id,
            alias,
            path: cwd,
            mode,
            require_git_repo_for_write: require_git,
            security,
            enabled_tools: enabled_names.clone(),
        };
        let (enabled, descriptors) = Self::compile_descriptors(&enabled_names);
        let mut guard = self.state.write().expect("tool registry lock poisoned");
        guard.enabled = enabled;
        guard.descriptors = descriptors;
        guard.workspaces = vec![ws];
        guard.default_command_timeout_secs = default_command_timeout_secs;
        guard.max_command_timeout_secs = max_command_timeout_secs;
    }

    pub fn security_mode(&self) -> SecurityMode {
        let guard = self.state.read().expect("tool registry lock poisoned");
        guard
            .workspaces
            .iter()
            .map(|w| w.security.mode())
            .max()
            .unwrap_or(SecurityMode::ReadOnly)
    }

    pub fn workspace_count(&self) -> usize {
        self.state
            .read()
            .expect("tool registry lock poisoned")
            .workspaces
            .len()
    }

    /// Clear any session-bound workspace when an HTTP `Mcp-Session-Id` is terminated (`DELETE /mcp`).
    pub fn clear_session(&self, session_id: &str) {
        self.session_workspaces
            .write()
            .expect("session workspace lock poisoned")
            .remove(session_id);
    }

    pub fn session_workspace(&self, session_id: &str) -> Option<String> {
        let map = self
            .session_workspaces
            .read()
            .expect("session workspace lock poisoned");
        map.get(session_id)
            .filter(|(_, ts)| ts.elapsed() < SESSION_BINDING_TTL)
            .map(|(ws_id, _)| ws_id.clone())
    }

    pub fn bind_session_workspace(&self, session_id: &str, workspace_id: &str) {
        let mut map = self
            .session_workspaces
            .write()
            .expect("session workspace lock poisoned");
        map.retain(|_, (_, ts)| ts.elapsed() < SESSION_BINDING_TTL);
        if map.len() >= MAX_SESSION_BINDINGS
            && !map.contains_key(session_id)
            && let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_key);
        }
        map.insert(
            session_id.to_string(),
            (workspace_id.to_string(), Instant::now()),
        );
    }

    pub fn client_fallback_workspace(&self, client_id: &str) -> Option<String> {
        let map = self
            .client_workspaces_fallback
            .read()
            .expect("client fallback workspace lock poisoned");
        map.get(client_id)
            .filter(|(_, ts)| ts.elapsed() < SESSION_BINDING_TTL)
            .map(|(ws_id, _)| ws_id.clone())
    }

    pub fn bind_client_fallback_workspace(&self, client_id: &str, workspace_id: &str) {
        let cid = client_id.trim();
        if cid.is_empty() {
            return;
        }
        let mut map = self
            .client_workspaces_fallback
            .write()
            .expect("client fallback workspace lock poisoned");
        map.retain(|_, (_, ts)| ts.elapsed() < SESSION_BINDING_TTL);
        if map.len() >= MAX_SESSION_BINDINGS
            && !map.contains_key(cid)
            && let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_key);
        }
        map.insert(cid.to_string(), (workspace_id.to_string(), Instant::now()));
    }

    /// Zero-clone `Arc<[ToolDescriptor]>` snapshot of all globally enabled tool descriptors.
    pub fn list(&self) -> Arc<[ToolDescriptor]> {
        self.state
            .read()
            .expect("tool registry lock poisoned")
            .descriptors
            .clone()
    }

    /// Return tool descriptors scoped to the union of workspaces authorized for `client_id`.
    pub fn list_for_client(&self, client_id: Option<&str>) -> Arc<[ToolDescriptor]> {
        let guard = self.state.read().expect("tool registry lock poisoned");
        let Some(cid) = client_id.map(str::trim).filter(|s| !s.is_empty()) else {
            return guard.descriptors.clone();
        };
        let Some(allowed_ids) = guard.client_workspaces.get(cid) else {
            return guard.descriptors.clone();
        };
        if allowed_ids.is_empty() {
            return guard.descriptors.clone();
        }

        let authorized = Self::filter_authorized(&guard.workspaces, &guard.client_workspaces, Some(cid));
        let mut permitted = HashSet::from([
            "list_workspaces".to_string(),
            "select_workspace".to_string(),
        ]);
        for ws in &authorized {
            for t in &ws.enabled_tools {
                permitted.insert(t.clone());
            }
        }
        let filtered: Vec<ToolDescriptor> = guard
            .descriptors
            .iter()
            .filter(|d| permitted.contains(&d.name))
            .cloned()
            .collect();
        Arc::from(filtered)
    }

    pub fn is_enabled(&self, name: &str) -> bool {
        self.state
            .read()
            .expect("tool registry lock poisoned")
            .enabled
            .contains(name)
    }

    pub fn is_enabled_for_client(&self, name: &str, client_id: Option<&str>) -> bool {
        if name == "list_workspaces" || name == "select_workspace" {
            return true;
        }
        let guard = self.state.read().expect("tool registry lock poisoned");
        let authorized =
            Self::filter_authorized(&guard.workspaces, &guard.client_workspaces, client_id);
        if authorized.is_empty() {
            return guard.enabled.contains(name);
        }
        authorized
            .iter()
            .any(|ws| ws.enabled_tools.iter().any(|t| t == name))
    }

    fn filter_authorized(
        workspaces: &[WorkspaceRuntime],
        client_workspaces: &BTreeMap<String, Vec<String>>,
        client_id: Option<&str>,
    ) -> Vec<WorkspaceRuntime> {
        let Some(cid) = client_id.map(str::trim).filter(|s| !s.is_empty()) else {
            return workspaces.to_vec();
        };
        let Some(allowed_ids) = client_workspaces.get(cid) else {
            return workspaces.to_vec();
        };
        if allowed_ids.is_empty() {
            return workspaces.to_vec();
        }
        workspaces
            .iter()
            .filter(|ws| {
                allowed_ids.iter().any(|allowed| {
                    allowed.eq_ignore_ascii_case(&ws.id) || allowed.eq_ignore_ascii_case(&ws.alias)
                })
            })
            .cloned()
            .collect()
    }

    pub async fn call(&self, name: &str, arguments: Value) -> Result<ToolOutput> {
        Ok(self.call_detailed(name, arguments).await?.output)
    }

    pub async fn call_detailed(&self, name: &str, arguments: Value) -> Result<ToolCallOutcome> {
        self.call_detailed_with_context(name, arguments, None, None)
            .await
    }

    pub async fn call_detailed_with_context(
        &self,
        name: &str,
        arguments: Value,
        session_id: Option<&str>,
        client_id: Option<&str>,
    ) -> Result<ToolCallOutcome> {
        let (
            all_workspaces,
            authorized,
            global_enabled,
            file_queue,
            default_timeout,
            max_timeout,
        ) = {
            let guard = self.state.read().expect("tool registry lock poisoned");
            let auth =
                Self::filter_authorized(&guard.workspaces, &guard.client_workspaces, client_id);
            (
                guard.workspaces.clone(),
                auth,
                guard.enabled.contains(name),
                guard.file_queue.clone(),
                guard.default_command_timeout_secs,
                guard.max_command_timeout_secs,
            )
        };

        if !global_enabled && name != "list_workspaces" && name != "select_workspace" {
            bail!("Tool '{name}' is not enabled on this server");
        }

        if authorized.is_empty() {
            let msg = "Client is not authorized to access any configured workspace".to_string();
            return Ok(ToolCallOutcome {
                output: ToolOutput::error(format!("Error: {msg}")),
                audit_status: "denied",
                audit_error: Some(msg),
                workspace_alias: None,
            });
        }

        if name == "list_workspaces" {
            let active_id = match session_id {
                Some(sid) => self.session_workspace(sid),
                None => client_id.and_then(|cid| self.client_fallback_workspace(cid)),
            }
            .filter(|id| authorized.iter().any(|w| &w.id == id));
            return Ok(ToolCallOutcome {
                output: workspaces::format_list_workspaces_output(
                    &authorized,
                    active_id.as_deref(),
                ),
                audit_status: "ok",
                audit_error: None,
                workspace_alias: active_id.and_then(|aid| {
                    authorized
                        .iter()
                        .find(|w| w.id == aid)
                        .map(|w| w.alias.clone())
                }),
            });
        }

        if name == "select_workspace" {
            let requested = arguments
                .get("workspace")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("");
            if requested.is_empty() {
                let msg = "Missing required `workspace` parameter (call `list_workspaces` to see available aliases)".to_string();
                return Ok(ToolCallOutcome {
                    output: ToolOutput::error(format!("Error: {msg}")),
                    audit_status: "error",
                    audit_error: Some(msg),
                    workspace_alias: None,
                });
            }
            if let Some(ws) = authorized.iter().find(|w| w.matches_identifier(requested)) {
                if let Some(cid) = client_id {
                    self.bind_client_fallback_workspace(cid, &ws.id);
                }
                let bound = if let Some(sid) = session_id {
                    self.bind_session_workspace(sid, &ws.id);
                    true
                } else {
                    client_id.is_some_and(|c| !c.trim().is_empty())
                };
                return Ok(ToolCallOutcome {
                    output: workspaces::format_select_workspace_output(ws, bound),
                    audit_status: "ok",
                    audit_error: None,
                    workspace_alias: Some(ws.alias.clone()),
                });
            }
            if all_workspaces
                .iter()
                .any(|w| w.matches_identifier(requested))
            {
                let msg = format!(
                    "Access denied: client is not authorized for workspace '{requested}'"
                );
                return Ok(ToolCallOutcome {
                    output: ToolOutput::error(format!("Error: {msg}")),
                    audit_status: "denied",
                    audit_error: Some(msg),
                    workspace_alias: None,
                });
            }
            let available: Vec<&str> = authorized.iter().map(|w| w.alias.as_str()).collect();
            let msg = format!(
                "Unknown workspace '{requested}'. Authorized workspaces: {}",
                available.join(", ")
            );
            return Ok(ToolCallOutcome {
                output: ToolOutput::error(format!("Error: {msg}")),
                audit_status: "error",
                audit_error: Some(msg),
                workspace_alias: None,
            });
        }

        // Resolve target workspace for file / shell tools:
        let explicit_ws = arguments
            .get("workspace")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let target_ws: WorkspaceRuntime = if let Some(req_ws) = explicit_ws {
            if let Some(found) = authorized.iter().find(|w| w.matches_identifier(req_ws)) {
                found.clone()
            } else if all_workspaces.iter().any(|w| w.matches_identifier(req_ws)) {
                let msg =
                    format!("Access denied: client is not authorized for workspace '{req_ws}'");
                return Ok(ToolCallOutcome {
                    output: ToolOutput::error(format!("Error: {msg}")),
                    audit_status: "denied",
                    audit_error: Some(msg),
                    workspace_alias: None,
                });
            } else {
                let available: Vec<&str> = authorized.iter().map(|w| w.alias.as_str()).collect();
                let msg = format!(
                    "Unknown workspace '{req_ws}'. Authorized workspaces: {}",
                    available.join(", ")
                );
                return Ok(ToolCallOutcome {
                    output: ToolOutput::error(format!("Error: {msg}")),
                    audit_status: "error",
                    audit_error: Some(msg),
                    workspace_alias: None,
                });
            }
        } else {
            let raw_path_arg = arguments
                .get("path")
                .and_then(Value::as_str)
                .map(|s| s.trim().trim_start_matches('@'));
            let abs_path = raw_path_arg.map(Path::new).filter(|p| p.is_absolute());

            if let Some(abs_p) = abs_path {
                if name == "read" && authorized[0].security.is_overflow_file(abs_p) {
                    authorized[0].clone()
                } else if let Some(owner) = authorized
                    .iter()
                    .filter(|w| w.security.contains_absolute_path(abs_p))
                    .max_by_key(|w| w.path.as_os_str().len())
                {
                    owner.clone()
                } else {
                    let display_raw = arguments
                        .get("path")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let msg = SecurityError::OutsideSandbox(display_raw.to_string()).to_string();
                    return Ok(ToolCallOutcome {
                        output: ToolOutput::error(format!("Error: {msg}")),
                        audit_status: "denied",
                        audit_error: Some(msg),
                        workspace_alias: None,
                    });
                }
            } else if authorized.len() == 1 {
                authorized[0].clone()
            } else if let Some(bound_ws) = match session_id {
                Some(sid) => self.session_workspace(sid),
                None => client_id.and_then(|cid| self.client_fallback_workspace(cid)),
            }
            .and_then(|id| authorized.iter().find(|w| w.id == id).cloned())
            {
                bound_ws
            } else {
                return Ok(ToolCallOutcome {
                    output: workspaces::format_workspace_selection_required_output(
                        name,
                        &authorized,
                    ),
                    audit_status: "error",
                    audit_error: Some("workspace selection required".to_string()),
                    workspace_alias: None,
                });
            }
        };

        // Enforce per-workspace tool permission boundary (`ReadOnly` vs `WorkspaceWrite` vs `Full`)
        if !target_ws.enabled_tools.iter().any(|t| t == name) {
            let msg = format!(
                "Tool '{name}' is not permitted in workspace '{}' (security mode: '{}')",
                target_ws.alias,
                workspaces::security_mode_slug(target_ws.mode)
            );
            return Ok(ToolCallOutcome {
                output: ToolOutput::error(format!("Error: {msg}")),
                audit_status: "denied",
                audit_error: Some(msg),
                workspace_alias: Some(target_ws.alias),
            });
        }

        let ctx = ToolContext {
            security: target_ws.security.clone(),
            file_queue,
            default_command_timeout_secs: default_timeout,
            max_command_timeout_secs: max_timeout,
        };

        let res = match name {
            "read" => read::execute(&ctx, arguments).await,
            "ls" => ls::execute(&ctx, arguments).await,
            "find" => find::execute(&ctx, arguments).await,
            "grep" => grep::execute(&ctx, arguments).await,
            "write" => write::execute(&ctx, arguments).await,
            "edit" => edit::execute(&ctx, arguments).await,
            "bash" => shell::execute_bash(&ctx, arguments).await,
            "powershell" => shell::execute_powershell(&ctx, arguments).await,
            _ => bail!("Unknown tool: {name}"),
        };

        match res {
            Ok(out) => {
                let is_err = out.is_error.unwrap_or(false);
                let audit_error = if is_err {
                    out.content.iter().find_map(|block| match block {
                        ContentBlock::Text { text } => {
                            let summary = text.lines().last().unwrap_or(text).trim();
                            (!summary.is_empty()).then(|| summary.to_string())
                        }
                        ContentBlock::Image { .. } => None,
                    })
                } else {
                    None
                };
                Ok(ToolCallOutcome {
                    output: out,
                    audit_status: if is_err { "error" } else { "ok" },
                    audit_error,
                    workspace_alias: Some(target_ws.alias),
                })
            }
            Err(err) => {
                let is_security_denied = err
                    .chain()
                    .any(|cause| cause.downcast_ref::<SecurityError>().is_some());
                let msg = err.to_string();
                Ok(ToolCallOutcome {
                    output: ToolOutput::error(format!("Error: {msg}")),
                    audit_status: if is_security_denied {
                        "denied"
                    } else {
                        "error"
                    },
                    audit_error: Some(msg),
                    workspace_alias: Some(target_ws.alias),
                })
            }
        }
    }
}

fn inject_workspace_schema_property(mut schema: Value) -> Value {
    if let Some(props) = schema.get_mut("properties").and_then(Value::as_object_mut) {
        props.insert(
            "workspace".to_string(),
            json!({
                "type": "string",
                "description": "Optional workspace alias or ID (from `list_workspaces`). Omit when only one workspace exists or after calling `select_workspace` for this session."
            }),
        );
    }
    schema
}

fn build_descriptor(name: &str) -> Option<ToolDescriptor> {
    let (description, input_schema) = match name {
        "list_workspaces" => (
            workspaces::list_workspaces_description(),
            workspaces::list_workspaces_schema(),
        ),
        "select_workspace" => (
            workspaces::select_workspace_description(),
            workspaces::select_workspace_schema(),
        ),
        "read" => (
            read::description(),
            inject_workspace_schema_property(read::schema()),
        ),
        "ls" => (
            ls::description(),
            inject_workspace_schema_property(ls::schema()),
        ),
        "find" => (
            find::description(),
            inject_workspace_schema_property(find::schema()),
        ),
        "grep" => (
            grep::description(),
            inject_workspace_schema_property(grep::schema()),
        ),
        "write" => (
            write::description(),
            inject_workspace_schema_property(write::schema()),
        ),
        "edit" => (
            edit::description(),
            inject_workspace_schema_property(edit::schema()),
        ),
        "bash" => (
            shell::bash_description(),
            inject_workspace_schema_property(shell::schema()),
        ),
        "powershell" => (
            shell::powershell_description(),
            inject_workspace_schema_property(shell::schema()),
        ),
        _ => return None,
    };

    Some(ToolDescriptor {
        name: name.to_string(),
        description,
        input_schema,
    })
}
