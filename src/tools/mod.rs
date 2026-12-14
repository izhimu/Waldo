pub mod edit;
pub mod find;
pub mod grep;
pub mod ls;
pub mod read;
pub mod shell;
pub mod workspaces;
pub mod write;

use crate::cluster::ClusterManager;
use crate::config::{
    Config, SecurityMode, client_rules_allow_workspace, default_local_node_alias,
    default_workspace_alias, resolve_enabled_tools_for_mode,
};
use crate::file_queue::FileMutationQueue;
use crate::security::{OverflowFilePool, SecurityError, SecurityGuard};
use crate::tools::workspaces::{
    ClusterNodeSummary, ClusterWorkspaceEntry, WorkspaceCoordinate, WorkspaceRuntime,
};
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, RwLock, Weak};
use std::time::{Duration, Instant};

const MAX_SESSION_BINDINGS: usize = 512;
const SESSION_BINDING_TTL: Duration = Duration::from_secs(3600);
const BUILTIN_DISCOVERY_TOOLS: [&str; 3] = ["list_nodes", "list_workspaces", "select_workspace"];

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
    pub node_id: Option<String>,
    pub tunnel_rtt_ms: Option<u64>,
}

struct RegistryState {
    local_node_alias: String,
    expose_local_workspaces: bool,
    explicit_tools_filter: Vec<String>,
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
    cluster: RwLock<Option<Weak<ClusterManager>>>,
    session_workspaces: RwLock<HashMap<String, (WorkspaceCoordinate, Instant)>>,
    /// Fallback `(node, workspace)` binding keyed by authenticated `client_id`, consulted ONLY when
    /// a stateless cloud MCP proxy omits the `Mcp-Session-Id` header on subsequent calls.
    client_workspaces_fallback: RwLock<HashMap<String, (WorkspaceCoordinate, Instant)>>,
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
                local_node_alias: default_local_node_alias(),
                expose_local_workspaces: true,
                explicit_tools_filter: Vec::new(),
                enabled,
                descriptors,
                workspaces: vec![ws],
                client_workspaces: BTreeMap::new(),
                file_queue: ctx.file_queue,
                default_command_timeout_secs: ctx.default_command_timeout_secs,
                max_command_timeout_secs: ctx.max_command_timeout_secs,
            }),
            cluster: RwLock::new(None),
            session_workspaces: RwLock::new(HashMap::new()),
            client_workspaces_fallback: RwLock::new(HashMap::new()),
        }
    }

    /// Construct a multi-workspace, client-aware `ToolRegistry` from `Config`.
    pub fn from_config(cfg: &Config, file_queue: Arc<FileMutationQueue>) -> Result<Self> {
        let state = Self::build_state_from_config(cfg, file_queue, None)?;
        Ok(Self {
            state: RwLock::new(state),
            cluster: RwLock::new(None),
            session_workspaces: RwLock::new(HashMap::new()),
            client_workspaces_fallback: RwLock::new(HashMap::new()),
        })
    }

    /// Bind a `ClusterManager` so `ToolRegistry` aggregates remote worker nodes and routes cross-node RPCs.
    pub fn attach_cluster(&self, cluster: Weak<ClusterManager>) {
        *self.cluster.write().expect("cluster ref lock poisoned") = Some(cluster);
    }

    pub fn cluster(&self) -> Option<Arc<ClusterManager>> {
        self.cluster
            .read()
            .expect("cluster ref lock poisoned")
            .as_ref()
            .and_then(Weak::upgrade)
    }

    /// Hot-reload workspaces, per-workspace security guards, and per-client workspace assignments.
    pub fn reload_from_config(&self, cfg: &Config) -> Result<()> {
        let (file_queue, existing_pool) = {
            let guard = self.state.read().expect("tool registry lock poisoned");
            let pool = guard.workspaces.first().map(|w| w.security.overflow_pool());
            (guard.file_queue.clone(), pool)
        };
        let next_state = Self::build_state_from_config(cfg, file_queue, existing_pool)?;
        let expose_local = next_state.expose_local_workspaces;
        let valid_local_ids: HashSet<String> =
            next_state.workspaces.iter().map(|w| w.id.clone()).collect();
        *self.state.write().expect("tool registry lock poisoned") = next_state;

        let mut sessions = self
            .session_workspaces
            .write()
            .expect("session workspace lock poisoned");
        sessions.retain(|_, (coord, ts)| {
            ts.elapsed() < SESSION_BINDING_TTL
                && (coord.node_id != "local"
                    || (expose_local && valid_local_ids.contains(&coord.workspace_id)))
        });
        drop(sessions);

        let mut fallbacks = self
            .client_workspaces_fallback
            .write()
            .expect("client fallback workspace lock poisoned");
        fallbacks.retain(|_, (coord, ts)| {
            ts.elapsed() < SESSION_BINDING_TTL
                && (coord.node_id != "local"
                    || (expose_local && valid_local_ids.contains(&coord.workspace_id)))
        });
        Ok(())
    }

    /// Drop any active MCP session bindings pointing to a revoked remote worker node.
    pub fn clear_bindings_for_node(&self, node_id: &str) {
        self.session_workspaces
            .write()
            .expect("session workspace lock poisoned")
            .retain(|_, (coord, _)| !coord.node_id.eq_ignore_ascii_case(node_id));
        self.client_workspaces_fallback
            .write()
            .expect("client fallback workspace lock poisoned")
            .retain(|_, (coord, _)| !coord.node_id.eq_ignore_ascii_case(node_id));
    }

    /// Drop any active MCP session bindings pointing to a specific removed workspace on `node_id`.
    pub fn clear_bindings_for_remote_workspace(&self, node_id: &str, workspace_id: &str) {
        self.session_workspaces
            .write()
            .expect("session workspace lock poisoned")
            .retain(|_, (coord, _)| {
                !(coord.node_id.eq_ignore_ascii_case(node_id)
                    && coord.workspace_id.eq_ignore_ascii_case(workspace_id))
            });
        self.client_workspaces_fallback
            .write()
            .expect("client fallback workspace lock poisoned")
            .retain(|_, (coord, _)| {
                !(coord.node_id.eq_ignore_ascii_case(node_id)
                    && coord.workspace_id.eq_ignore_ascii_case(workspace_id))
            });
    }

    fn build_state_from_config(
        cfg: &Config,
        file_queue: Arc<FileMutationQueue>,
        overflow_pool: Option<Arc<OverflowFilePool>>,
    ) -> Result<RegistryState> {
        let pool = overflow_pool.unwrap_or_else(|| Arc::new(OverflowFilePool::new()));
        let profiles = cfg.effective_workspaces();
        if cfg.server.expose_local_workspaces && profiles.is_empty() {
            bail!("At least one workspace must be configured");
        }

        let mut runtimes = Vec::with_capacity(profiles.len());
        let mut union_tools: Vec<String> = Vec::new();
        for profile in &profiles {
            if !profile.path.exists() && !cfg.server.expose_local_workspaces {
                continue;
            }
            let guard = match SecurityGuard::from_workspace(profile, &cfg.security, pool.clone()) {
                Ok(g) => Arc::new(g),
                Err(_) if !cfg.server.expose_local_workspaces => continue,
                Err(e) => return Err(e),
            };
            let canonical_path = guard.default_cwd().to_path_buf();
            let ws_tools = cfg.effective_enabled_tools_for_mode(profile.mode);
            if cfg.server.expose_local_workspaces {
                for t in &ws_tools {
                    if !union_tools.contains(t) {
                        union_tools.push(t.clone());
                    }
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
        let local_node_alias = if cfg.cluster.node_alias.trim().is_empty() {
            default_local_node_alias()
        } else {
            cfg.cluster.node_alias.trim().to_string()
        };
        Ok(RegistryState {
            local_node_alias,
            expose_local_workspaces: cfg.server.expose_local_workspaces,
            explicit_tools_filter: cfg.tools.enabled.clone(),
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
        let mut descriptors =
            Vec::with_capacity(enabled_names.len() + BUILTIN_DISCOVERY_TOOLS.len());

        // Always expose node/workspace discovery & session binding tools first so Agents see them upfront.
        for builtin in BUILTIN_DISCOVERY_TOOLS {
            if let Some(desc) = build_descriptor(builtin)
                && enabled.insert(builtin.to_string())
            {
                descriptors.push(desc);
            }
        }

        for name in enabled_names {
            let Some(desc) = build_descriptor(name) else {
                if !BUILTIN_DISCOVERY_TOOLS.contains(&name.as_str()) {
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
        let local_max = {
            let guard = self.state.read().expect("tool registry lock poisoned");
            if guard.expose_local_workspaces {
                guard.workspaces.iter().map(|w| w.security.mode()).max()
            } else {
                None
            }
        };
        let remote_max = self.cluster().and_then(|c| c.max_remote_effective_mode());
        match (local_max, remote_max) {
            (Some(l), Some(r)) => l.max(r),
            (Some(l), None) => l,
            (None, Some(r)) => r,
            (None, None) => SecurityMode::ReadOnly,
        }
    }

    pub fn workspace_count(&self) -> usize {
        let local_len = {
            let g = self.state.read().expect("tool registry lock poisoned");
            if g.expose_local_workspaces {
                g.workspaces.len()
            } else {
                0
            }
        };
        let remote_len: usize = self
            .cluster()
            .map(|c| c.remote_workspace_count())
            .unwrap_or(0);
        local_len + remote_len
    }

    pub fn clear_session(&self, session_id: &str) {
        self.session_workspaces
            .write()
            .expect("session workspace lock poisoned")
            .remove(session_id);
    }

    pub fn session_coordinate(&self, session_id: &str) -> Option<WorkspaceCoordinate> {
        let map = self
            .session_workspaces
            .read()
            .expect("session workspace lock poisoned");
        map.get(session_id)
            .filter(|(_, ts)| ts.elapsed() < SESSION_BINDING_TTL)
            .map(|(coord, _)| coord.clone())
    }

    pub fn session_workspace(&self, session_id: &str) -> Option<String> {
        self.session_coordinate(session_id).map(|c| {
            if c.node_id == "local" {
                c.workspace_id
            } else {
                c.qualified_id()
            }
        })
    }

    pub fn bind_session_coordinate(&self, session_id: &str, coord: WorkspaceCoordinate) {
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
        map.insert(session_id.to_string(), (coord, Instant::now()));
    }

    pub fn bind_session_workspace(&self, session_id: &str, workspace_id: &str) {
        self.bind_session_coordinate(session_id, WorkspaceCoordinate::local(workspace_id));
    }

    pub fn client_fallback_coordinate(&self, client_id: &str) -> Option<WorkspaceCoordinate> {
        let map = self
            .client_workspaces_fallback
            .read()
            .expect("client fallback workspace lock poisoned");
        map.get(client_id)
            .filter(|(_, ts)| ts.elapsed() < SESSION_BINDING_TTL)
            .map(|(coord, _)| coord.clone())
    }

    pub fn bind_client_fallback_coordinate(&self, client_id: &str, coord: WorkspaceCoordinate) {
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
        map.insert(cid.to_string(), (coord, Instant::now()));
    }

    /// Zero-clone `Arc<[ToolDescriptor]>` snapshot of all globally enabled tool descriptors.
    pub fn list(&self) -> Arc<[ToolDescriptor]> {
        self.list_for_client(None)
    }

    /// Return tool descriptors scoped to the union of `(node, workspace)` entries authorized for `client_id`.
    pub fn list_for_client(&self, client_id: Option<&str>) -> Arc<[ToolDescriptor]> {
        let cluster_opt = self.cluster();
        let has_remote = cluster_opt.as_ref().is_some_and(|c| c.has_remote_workers());

        if !has_remote {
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
        }

        let (_, authorized, _) = self.collect_cluster_entries(client_id, false);
        let mut union_tools: Vec<String> = Vec::new();
        for entry in &authorized {
            for t in &entry.enabled_tools {
                if !union_tools.contains(t) {
                    union_tools.push(t.clone());
                }
            }
        }
        let (_, descriptors) = Self::compile_descriptors(&union_tools);
        descriptors
    }

    pub fn is_enabled(&self, name: &str) -> bool {
        if BUILTIN_DISCOVERY_TOOLS.contains(&name) {
            return true;
        }
        if self
            .state
            .read()
            .expect("tool registry lock poisoned")
            .enabled
            .contains(name)
        {
            return true;
        }
        self.is_enabled_for_client(name, None)
    }

    pub fn is_enabled_for_client(&self, name: &str, client_id: Option<&str>) -> bool {
        if BUILTIN_DISCOVERY_TOOLS.contains(&name) {
            return true;
        }
        let (_, authorized, _) = self.collect_cluster_entries(client_id, false);
        if authorized.is_empty() {
            return self
                .state
                .read()
                .expect("tool registry lock poisoned")
                .enabled
                .contains(name);
        }
        authorized
            .iter()
            .any(|ws| ws.enabled_tools.iter().any(|t| t == name))
    }

    fn is_entry_allowed_for_client(
        &self,
        entry: &ClusterWorkspaceEntry,
        client_workspaces: &BTreeMap<String, Vec<String>>,
        client_id: Option<&str>,
        local_node_id: &str,
        local_node_alias: &str,
    ) -> bool {
        let Some(cid) = client_id.map(str::trim).filter(|s| !s.is_empty()) else {
            return true;
        };
        let Some(rules) = client_workspaces.get(cid) else {
            return true;
        };
        client_rules_allow_workspace(
            rules,
            entry.is_local,
            local_node_id,
            local_node_alias,
            &entry.node_id,
            &entry.node_alias,
            &entry.id,
            &entry.alias,
        )
    }

    /// Gather `(all_entries, authorized_entries, multi_node_active)` across `local` and remote workers.
    fn collect_cluster_entries(
        &self,
        client_id: Option<&str>,
        local_only: bool,
    ) -> (Vec<ClusterWorkspaceEntry>, Vec<ClusterWorkspaceEntry>, bool) {
        let (local_alias, expose_local, explicit_filter, local_workspaces, client_ws_map) = {
            let guard = self.state.read().expect("tool registry lock poisoned");
            (
                guard.local_node_alias.clone(),
                guard.expose_local_workspaces,
                guard.explicit_tools_filter.clone(),
                guard.workspaces.clone(),
                guard.client_workspaces.clone(),
            )
        };
        let cluster_opt = self.cluster();
        let local_node_id = cluster_opt
            .as_ref()
            .map(|c| c.local_node_identifiers().0)
            .unwrap_or_default();

        let mut all = Vec::with_capacity(local_workspaces.len() + 4);
        if expose_local || local_only {
            for ws in &local_workspaces {
                all.push(ClusterWorkspaceEntry::from_local(ws, &local_alias));
            }
        }

        let mut multi_node_active = !local_only && !expose_local;
        if !local_only && let Some(ref cluster) = cluster_opt {
            let workers = cluster.mcp_workers_snapshot();
            if !workers.is_empty() {
                multi_node_active = true;
            }
            for worker in workers {
                for rws in worker.workspaces {
                    let eff_mode = rws.mode.min(worker.max_ceiling);
                    let tools = resolve_enabled_tools_for_mode(
                        eff_mode,
                        rws.os.eq_ignore_ascii_case("windows"),
                        &explicit_filter,
                    );
                    all.push(ClusterWorkspaceEntry {
                        node_id: worker.node_id.clone(),
                        node_alias: worker.alias.clone(),
                        is_local: false,
                        node_online: worker.online,
                        node_rtt_ms: worker.rtt_ms,
                        os: rws.os,
                        id: rws.id,
                        alias: rws.alias,
                        path: rws.path,
                        mode: eff_mode,
                        require_git_repo_for_write: rws.require_git_repo_for_write,
                        enabled_tools: tools,
                    });
                }
            }
        }

        let authorized: Vec<ClusterWorkspaceEntry> = all
            .iter()
            .filter(|e| {
                self.is_entry_allowed_for_client(
                    e,
                    &client_ws_map,
                    client_id,
                    &local_node_id,
                    &local_alias,
                )
            })
            .cloned()
            .collect();

        (all, authorized, multi_node_active)
    }

    fn collect_node_summaries(&self, client_id: Option<&str>) -> Vec<ClusterNodeSummary> {
        let (local_alias, expose_local, local_workspaces, client_ws_map) = {
            let guard = self.state.read().expect("tool registry lock poisoned");
            (
                guard.local_node_alias.clone(),
                guard.expose_local_workspaces,
                guard.workspaces.clone(),
                guard.client_workspaces.clone(),
            )
        };
        let cluster_opt = self.cluster();
        let local_node_id = cluster_opt
            .as_ref()
            .map(|c| c.local_node_identifiers().0)
            .unwrap_or_default();

        let mut nodes = Vec::new();
        if expose_local {
            let local_max = local_workspaces
                .iter()
                .map(|w| w.mode)
                .max()
                .unwrap_or(SecurityMode::ReadOnly);
            let local_auth_count = local_workspaces
                .iter()
                .map(|w| ClusterWorkspaceEntry::from_local(w, &local_alias))
                .filter(|e| {
                    self.is_entry_allowed_for_client(
                        e,
                        &client_ws_map,
                        client_id,
                        &local_node_id,
                        &local_alias,
                    )
                })
                .count();

            nodes.push(ClusterNodeSummary {
                node_id: "local".to_string(),
                alias: local_alias.clone(),
                is_local: true,
                online: true,
                os: std::env::consts::OS.to_string(),
                arch: std::env::consts::ARCH.to_string(),
                rtt_ms: Some(0),
                max_ceiling: local_max,
                authorized_workspaces: local_auth_count,
            });
        }

        if let Some(cluster) = cluster_opt {
            for worker in cluster.mcp_workers_snapshot() {
                let auth_count = worker
                    .workspaces
                    .iter()
                    .filter(|rws| {
                        let dummy = ClusterWorkspaceEntry {
                            node_id: worker.node_id.clone(),
                            node_alias: worker.alias.clone(),
                            is_local: false,
                            node_online: worker.online,
                            node_rtt_ms: worker.rtt_ms,
                            os: rws.os.clone(),
                            id: rws.id.clone(),
                            alias: rws.alias.clone(),
                            path: rws.path.clone(),
                            mode: rws.mode.min(worker.max_ceiling),
                            require_git_repo_for_write: rws.require_git_repo_for_write,
                            enabled_tools: Vec::new(),
                        };
                        self.is_entry_allowed_for_client(
                            &dummy,
                            &client_ws_map,
                            client_id,
                            &local_node_id,
                            &local_alias,
                        )
                    })
                    .count();
                nodes.push(ClusterNodeSummary {
                    node_id: worker.node_id,
                    alias: worker.alias,
                    is_local: false,
                    online: worker.online,
                    os: worker.os,
                    arch: worker.arch,
                    rtt_ms: worker.rtt_ms,
                    max_ceiling: worker.max_ceiling,
                    authorized_workspaces: auth_count,
                });
            }
        }
        nodes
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
        self.dispatch_internal(name, arguments, session_id, client_id, false)
            .await
    }

    /// Execute strictly against local workspaces (used by a Worker handling an incoming tunnel RPC).
    pub async fn call_local_only_with_context(
        &self,
        name: &str,
        arguments: Value,
        session_id: Option<&str>,
        client_id: Option<&str>,
    ) -> Result<ToolCallOutcome> {
        self.dispatch_internal(name, arguments, session_id, client_id, true)
            .await
    }

    fn parse_node_and_workspace_args<'a>(
        &self,
        arguments: &'a Value,
    ) -> (Option<&'a str>, Option<&'a str>) {
        let explicit_node = arguments
            .get("node")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let raw_ws = arguments
            .get("workspace")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        // Support compact `<node>/<workspace>` coordinate shorthand when `node` is omitted
        // and `<raw_ws>` is not an absolute filesystem path (such as `/home/...`).
        if explicit_node.is_none()
            && let Some(ws_str) = raw_ws
            && !ws_str.starts_with('/')
            && !ws_str.contains('\\')
            && !ws_str.contains(':')
            && let Some((n_part, w_part)) = ws_str.split_once('/')
            && !n_part.trim().is_empty()
            && !w_part.trim().is_empty()
        {
            return (Some(n_part.trim()), Some(w_part.trim()));
        }

        (explicit_node, raw_ws)
    }

    fn matches_local_node_name(&self, query: &str) -> bool {
        let q = query.trim();
        if q.eq_ignore_ascii_case("local") || q.eq_ignore_ascii_case("self") {
            return true;
        }
        if let Some(cluster) = self.cluster() {
            return cluster.matches_local_node(q);
        }
        let local_alias = &self
            .state
            .read()
            .expect("tool registry lock poisoned")
            .local_node_alias;
        local_alias.eq_ignore_ascii_case(q)
    }

    async fn dispatch_internal(
        &self,
        name: &str,
        arguments: Value,
        session_id: Option<&str>,
        client_id: Option<&str>,
        local_only: bool,
    ) -> Result<ToolCallOutcome> {
        let (all_entries, authorized, multi_node_active) =
            self.collect_cluster_entries(client_id, local_only);
        let local_visible = local_only
            || self
                .state
                .read()
                .expect("tool registry lock poisoned")
                .expose_local_workspaces;

        if !local_only
            && !BUILTIN_DISCOVERY_TOOLS.contains(&name)
            && !all_entries.is_empty()
            && !all_entries
                .iter()
                .any(|ws| ws.enabled_tools.iter().any(|t| t == name))
            && !self
                .state
                .read()
                .expect("tool registry lock poisoned")
                .enabled
                .contains(name)
        {
            bail!("Tool '{name}' is not enabled on this server");
        }

        let active_coord = match session_id {
            Some(sid) => self.session_coordinate(sid),
            None => client_id.and_then(|cid| self.client_fallback_coordinate(cid)),
        }
        .filter(|c| {
            authorized
                .iter()
                .any(|e| e.node_id == c.node_id && e.id == c.workspace_id)
        });

        // Builtin 1: `list_nodes` (works even when `expose_local_workspaces = false` and 0 workers connected)
        if name == "list_nodes" {
            let nodes = self.collect_node_summaries(client_id);
            return Ok(ToolCallOutcome {
                output: workspaces::format_list_nodes_output(&nodes, active_coord.as_ref()),
                audit_status: "ok",
                audit_error: None,
                workspace_alias: None,
                node_id: Some("local".to_string()),
                tunnel_rtt_ms: None,
            });
        }

        // Builtin 2: `list_workspaces`
        if name == "list_workspaces" {
            let filter_node = arguments
                .get("node")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let filtered: Vec<ClusterWorkspaceEntry> = match filter_node {
                Some(nq) => {
                    let is_local_q = local_visible && self.matches_local_node_name(nq);
                    authorized
                        .iter()
                        .filter(|e| (is_local_q && e.is_local) || e.matches_node_query(nq))
                        .cloned()
                        .collect()
                }
                None => authorized.clone(),
            };
            let active_entry = active_coord.as_ref().and_then(|c| {
                authorized
                    .iter()
                    .find(|e| e.node_id == c.node_id && e.id == c.workspace_id)
            });
            return Ok(ToolCallOutcome {
                output: workspaces::format_list_workspaces_output(
                    &filtered,
                    active_coord.as_ref(),
                    multi_node_active,
                ),
                audit_status: "ok",
                audit_error: None,
                workspace_alias: active_entry.map(|e| e.alias.clone()),
                node_id: active_entry.map(|e| e.node_id.clone()),
                tunnel_rtt_ms: None,
            });
        }

        if authorized.is_empty() {
            let msg = if all_entries.is_empty() {
                "No workspaces are currently available on this MCP node (local workspaces disabled and no paired worker nodes connected)".to_string()
            } else {
                "Client is not authorized to access any configured workspace".to_string()
            };
            return Ok(ToolCallOutcome {
                output: ToolOutput::error(format!("Error: {msg}")),
                audit_status: "denied",
                audit_error: Some(msg),
                workspace_alias: None,
                node_id: None,
                tunnel_rtt_ms: None,
            });
        }

        let (explicit_node, explicit_ws) = self.parse_node_and_workspace_args(&arguments);

        // Builtin 3: `select_workspace`
        if name == "select_workspace" {
            let Some(req_ws) = explicit_ws else {
                let msg = "Missing required `workspace` parameter (call `list_workspaces` to see available `(node, workspace)` options)".to_string();
                return Ok(ToolCallOutcome {
                    output: ToolOutput::error(format!("Error: {msg}")),
                    audit_status: "error",
                    audit_error: Some(msg),
                    workspace_alias: None,
                    node_id: None,
                    tunnel_rtt_ms: None,
                });
            };

            if multi_node_active && explicit_node.is_none() {
                let reason = format!(
                    "Multiple worker nodes are connected. Specify BOTH `node` and `workspace` in `select_workspace` to uniquely identify workspace '{req_ws}'."
                );
                return Ok(ToolCallOutcome {
                    output: workspaces::format_workspace_selection_required_output(
                        "select_workspace",
                        &authorized,
                        true,
                        Some(&reason),
                    ),
                    audit_status: "error",
                    audit_error: Some("node parameter required in multi-node cluster".to_string()),
                    workspace_alias: None,
                    node_id: None,
                    tunnel_rtt_ms: None,
                });
            }

            let node_query = explicit_node.unwrap_or("local");
            let is_local_q = local_visible && self.matches_local_node_name(node_query);

            // Verify node exists
            let node_exists = is_local_q
                || all_entries.iter().any(|e| e.matches_node_query(node_query))
                || self
                    .cluster()
                    .is_some_and(|c| c.find_remote_worker(node_query).is_some());
            if !node_exists {
                let node_list: Vec<String> = self
                    .collect_node_summaries(client_id)
                    .into_iter()
                    .map(|n| format!("{} ({})", n.node_id, n.alias))
                    .collect();
                let msg = format!(
                    "Unknown worker node '{node_query}'. Available nodes: {}",
                    node_list.join(", ")
                );
                return Ok(ToolCallOutcome {
                    output: ToolOutput::error(format!("Error: {msg}")),
                    audit_status: "error",
                    audit_error: Some(msg),
                    workspace_alias: None,
                    node_id: None,
                    tunnel_rtt_ms: None,
                });
            }

            if let Some(entry) = authorized.iter().find(|e| {
                ((is_local_q && e.is_local) || e.matches_node_query(node_query))
                    && e.matches_workspace_query(req_ws)
            }) {
                let coord = entry.coordinate();
                if let Some(cid) = client_id {
                    self.bind_client_fallback_coordinate(cid, coord.clone());
                }
                let bound = if let Some(sid) = session_id {
                    self.bind_session_coordinate(sid, coord);
                    true
                } else {
                    client_id.is_some_and(|c| !c.trim().is_empty())
                };
                return Ok(ToolCallOutcome {
                    output: workspaces::format_select_workspace_output(
                        entry,
                        bound,
                        multi_node_active,
                    ),
                    audit_status: "ok",
                    audit_error: None,
                    workspace_alias: Some(entry.alias.clone()),
                    node_id: Some(entry.node_id.clone()),
                    tunnel_rtt_ms: None,
                });
            }

            if all_entries.iter().any(|e| {
                ((is_local_q && e.is_local) || e.matches_node_query(node_query))
                    && e.matches_workspace_query(req_ws)
            }) {
                let msg = format!(
                    "Access denied: client is not authorized for workspace '{node_query}/{req_ws}'"
                );
                return Ok(ToolCallOutcome {
                    output: ToolOutput::error(format!("Error: {msg}")),
                    audit_status: "denied",
                    audit_error: Some(msg),
                    workspace_alias: None,
                    node_id: Some(node_query.to_string()),
                    tunnel_rtt_ms: None,
                });
            }

            let available: Vec<String> = authorized
                .iter()
                .filter(|e| (is_local_q && e.is_local) || e.matches_node_query(node_query))
                .map(|e| {
                    if multi_node_active {
                        format!("{}/{}", e.node_id, e.alias)
                    } else {
                        e.alias.clone()
                    }
                })
                .collect();
            let msg = format!(
                "Unknown workspace '{req_ws}' on node '{node_query}'. Authorized workspaces: {}",
                available.join(", ")
            );
            return Ok(ToolCallOutcome {
                output: ToolOutput::error(format!("Error: {msg}")),
                audit_status: "error",
                audit_error: Some(msg),
                workspace_alias: None,
                node_id: Some(node_query.to_string()),
                tunnel_rtt_ms: None,
            });
        }

        // =====================================================================
        // Resolve Target `(node, workspace)` for File & Shell Tools
        // =====================================================================

        let target_entry: ClusterWorkspaceEntry = match (explicit_node, explicit_ws) {
            (Some(req_node), Some(req_ws)) => {
                let is_local_q = local_visible && self.matches_local_node_name(req_node);
                let node_exists = is_local_q
                    || all_entries.iter().any(|e| e.matches_node_query(req_node))
                    || self
                        .cluster()
                        .is_some_and(|c| c.find_remote_worker(req_node).is_some());
                if !node_exists {
                    let node_list: Vec<String> = self
                        .collect_node_summaries(client_id)
                        .into_iter()
                        .map(|n| n.node_id)
                        .collect();
                    let msg = format!(
                        "Unknown worker node '{req_node}'. Available nodes: {}",
                        node_list.join(", ")
                    );
                    return Ok(ToolCallOutcome {
                        output: ToolOutput::error(format!("Error: {msg}")),
                        audit_status: "error",
                        audit_error: Some(msg),
                        workspace_alias: None,
                        node_id: None,
                        tunnel_rtt_ms: None,
                    });
                }

                if let Some(found) = authorized.iter().find(|e| {
                    ((is_local_q && e.is_local) || e.matches_node_query(req_node))
                        && e.matches_workspace_query(req_ws)
                }) {
                    found.clone()
                } else if all_entries.iter().any(|e| {
                    ((is_local_q && e.is_local) || e.matches_node_query(req_node))
                        && e.matches_workspace_query(req_ws)
                }) {
                    let msg = format!(
                        "Access denied: client is not authorized for workspace '{req_node}/{req_ws}'"
                    );
                    return Ok(ToolCallOutcome {
                        output: ToolOutput::error(format!("Error: {msg}")),
                        audit_status: "denied",
                        audit_error: Some(msg),
                        workspace_alias: None,
                        node_id: Some(req_node.to_string()),
                        tunnel_rtt_ms: None,
                    });
                } else {
                    let available: Vec<String> = authorized
                        .iter()
                        .filter(|e| (is_local_q && e.is_local) || e.matches_node_query(req_node))
                        .map(|e| e.alias.clone())
                        .collect();
                    let msg = format!(
                        "Unknown workspace '{req_ws}' on node '{req_node}'. Authorized workspaces on '{req_node}': {}",
                        available.join(", ")
                    );
                    return Ok(ToolCallOutcome {
                        output: ToolOutput::error(format!("Error: {msg}")),
                        audit_status: "error",
                        audit_error: Some(msg),
                        workspace_alias: None,
                        node_id: Some(req_node.to_string()),
                        tunnel_rtt_ms: None,
                    });
                }
            }

            (Some(req_node), None) => {
                let is_local_q = local_visible && self.matches_local_node_name(req_node);
                // Check if session is already bound to a workspace on this exact node
                if let Some(ref coord) = active_coord
                    && ((is_local_q && coord.node_id == "local")
                        || coord.node_id.eq_ignore_ascii_case(req_node))
                    && let Some(found) = authorized
                        .iter()
                        .find(|e| e.node_id == coord.node_id && e.id == coord.workspace_id)
                {
                    found.clone()
                } else {
                    let candidates: Vec<ClusterWorkspaceEntry> = authorized
                        .iter()
                        .filter(|e| (is_local_q && e.is_local) || e.matches_node_query(req_node))
                        .cloned()
                        .collect();
                    let reason = format!(
                        "Node '{req_node}' specified without `workspace`. Pass both `node` and `workspace` (or call `select_workspace` first) to select a unique workspace."
                    );
                    return Ok(ToolCallOutcome {
                        output: workspaces::format_workspace_selection_required_output(
                            name,
                            if candidates.is_empty() {
                                &authorized
                            } else {
                                &candidates
                            },
                            multi_node_active,
                            Some(&reason),
                        ),
                        audit_status: "error",
                        audit_error: Some("workspace required with node".to_string()),
                        workspace_alias: None,
                        node_id: Some(req_node.to_string()),
                        tunnel_rtt_ms: None,
                    });
                }
            }

            (None, Some(req_ws)) => {
                if multi_node_active {
                    // When multiple nodes exist and `node` was omitted:
                    // Only allow if an active session is already bound to a specific node AND `req_ws`
                    // exists on that bound node without cross-node ambiguity when unbound.
                    let matches: Vec<&ClusterWorkspaceEntry> = authorized
                        .iter()
                        .filter(|e| e.matches_workspace_query(req_ws))
                        .collect();

                    if matches.len() > 1 {
                        let nodes_with_ws: Vec<String> =
                            matches.iter().map(|e| e.qualified_id()).collect();
                        let reason = format!(
                            "AMBIGUOUS_WORKSPACE_ACROSS_NODES: Workspace '{req_ws}' exists on {} worker nodes ({}). Specify BOTH `node` and `workspace` to prevent cross-machine execution.",
                            matches.len(),
                            nodes_with_ws.join(", ")
                        );
                        return Ok(ToolCallOutcome {
                            output: workspaces::format_workspace_selection_required_output(
                                name,
                                &authorized,
                                true,
                                Some(&reason),
                            ),
                            audit_status: "denied",
                            audit_error: Some(reason),
                            workspace_alias: Some(req_ws.to_string()),
                            node_id: None,
                            tunnel_rtt_ms: None,
                        });
                    }

                    if let Some(ref coord) = active_coord
                        && let Some(on_bound_node) = authorized.iter().find(|e| {
                            e.node_id == coord.node_id && e.matches_workspace_query(req_ws)
                        })
                    {
                        on_bound_node.clone()
                    } else {
                        let reason = format!(
                            "Multiple worker nodes are connected. Specify BOTH `node` and `workspace` (e.g. `node: \"local\", workspace: \"{req_ws}\"`) or bind a session first with `select_workspace`."
                        );
                        return Ok(ToolCallOutcome {
                            output: workspaces::format_workspace_selection_required_output(
                                name,
                                &authorized,
                                true,
                                Some(&reason),
                            ),
                            audit_status: "error",
                            audit_error: Some(
                                "node parameter required in multi-node cluster".to_string(),
                            ),
                            workspace_alias: None,
                            node_id: None,
                            tunnel_rtt_ms: None,
                        });
                    }
                } else {
                    // Single-node (`local` only) backward-compatible workspace lookup
                    if let Some(found) = authorized
                        .iter()
                        .find(|e| e.is_local && e.matches_workspace_query(req_ws))
                    {
                        found.clone()
                    } else if all_entries
                        .iter()
                        .any(|e| e.is_local && e.matches_workspace_query(req_ws))
                    {
                        let msg = format!(
                            "Access denied: client is not authorized for workspace '{req_ws}'"
                        );
                        return Ok(ToolCallOutcome {
                            output: ToolOutput::error(format!("Error: {msg}")),
                            audit_status: "denied",
                            audit_error: Some(msg),
                            workspace_alias: None,
                            node_id: Some("local".to_string()),
                            tunnel_rtt_ms: None,
                        });
                    } else {
                        let available: Vec<&str> =
                            authorized.iter().map(|w| w.alias.as_str()).collect();
                        let msg = format!(
                            "Unknown workspace '{req_ws}'. Authorized workspaces: {}",
                            available.join(", ")
                        );
                        return Ok(ToolCallOutcome {
                            output: ToolOutput::error(format!("Error: {msg}")),
                            audit_status: "error",
                            audit_error: Some(msg),
                            workspace_alias: None,
                            node_id: Some("local".to_string()),
                            tunnel_rtt_ms: None,
                        });
                    }
                }
            }

            (None, None) => {
                if let Some(ref coord) = active_coord
                    && let Some(bound_entry) = authorized
                        .iter()
                        .find(|e| e.node_id == coord.node_id && e.id == coord.workspace_id)
                {
                    bound_entry.clone()
                } else if !multi_node_active {
                    // Single-node fast paths: check absolute path inside local sandbox or single workspace
                    let local_runtimes = {
                        let guard = self.state.read().expect("tool registry lock poisoned");
                        let auth_ids: HashSet<&str> =
                            authorized.iter().map(|e| e.id.as_str()).collect();
                        guard
                            .workspaces
                            .iter()
                            .filter(|w| auth_ids.contains(w.id.as_str()))
                            .cloned()
                            .collect::<Vec<_>>()
                    };
                    let raw_path_arg = arguments
                        .get("path")
                        .and_then(Value::as_str)
                        .map(|s| s.trim().trim_start_matches('@'));
                    let abs_path = raw_path_arg.map(Path::new).filter(|p| p.is_absolute());

                    if let Some(abs_p) = abs_path {
                        if name == "read"
                            && !local_runtimes.is_empty()
                            && local_runtimes[0].security.is_overflow_file(abs_p)
                        {
                            authorized[0].clone()
                        } else if let Some(owner) = local_runtimes
                            .iter()
                            .filter(|w| w.security.contains_absolute_path(abs_p))
                            .max_by_key(|w| w.path.as_os_str().len())
                            .and_then(|w| authorized.iter().find(|e| e.id == w.id).cloned())
                        {
                            owner
                        } else {
                            let display_raw = arguments
                                .get("path")
                                .and_then(Value::as_str)
                                .unwrap_or_default();
                            let msg =
                                SecurityError::OutsideSandbox(display_raw.to_string()).to_string();
                            return Ok(ToolCallOutcome {
                                output: ToolOutput::error(format!("Error: {msg}")),
                                audit_status: "denied",
                                audit_error: Some(msg),
                                workspace_alias: None,
                                node_id: Some("local".to_string()),
                                tunnel_rtt_ms: None,
                            });
                        }
                    } else if authorized.len() == 1 {
                        authorized[0].clone()
                    } else {
                        return Ok(ToolCallOutcome {
                            output: workspaces::format_workspace_selection_required_output(
                                name,
                                &authorized,
                                false,
                                None,
                            ),
                            audit_status: "error",
                            audit_error: Some("workspace selection required".to_string()),
                            workspace_alias: None,
                            node_id: None,
                            tunnel_rtt_ms: None,
                        });
                    }
                } else {
                    return Ok(ToolCallOutcome {
                        output: workspaces::format_workspace_selection_required_output(
                            name,
                            &authorized,
                            true,
                            None,
                        ),
                        audit_status: "error",
                        audit_error: Some("node and workspace selection required".to_string()),
                        workspace_alias: None,
                        node_id: None,
                        tunnel_rtt_ms: None,
                    });
                }
            }
        };

        // Fast circuit-breaker if target remote worker node is currently offline
        if !target_entry.is_local && !target_entry.node_online {
            return Ok(ToolCallOutcome {
                output: workspaces::format_node_offline_output(name, &target_entry, &authorized),
                audit_status: "error",
                audit_error: Some(format!("worker node '{}' is offline", target_entry.node_id)),
                workspace_alias: Some(target_entry.alias),
                node_id: Some(target_entry.node_id),
                tunnel_rtt_ms: None,
            });
        }

        // Enforce effective permission boundary (`min(GatewayCeiling, WorkerLocalMode)`)
        if !target_entry.enabled_tools.iter().any(|t| t == name) {
            let msg = format!(
                "Tool '{name}' is not permitted in workspace '{}/{}' (effective security mode: '{}')",
                target_entry.node_id,
                target_entry.alias,
                workspaces::security_mode_slug(target_entry.mode)
            );
            return Ok(ToolCallOutcome {
                output: ToolOutput::error(format!("Error: {msg}")),
                audit_status: "denied",
                audit_error: Some(msg),
                workspace_alias: Some(target_entry.alias),
                node_id: Some(target_entry.node_id),
                tunnel_rtt_ms: None,
            });
        }

        // =====================================================================
        // Remote Worker Tunnel Execution Path
        // =====================================================================
        if !target_entry.is_local {
            let Some(cluster) = self.cluster() else {
                bail!("Cluster manager is not initialized");
            };
            let max_timeout = self
                .state
                .read()
                .expect("tool registry lock poisoned")
                .max_command_timeout_secs;

            let mut forward_args = arguments;
            if let Value::Object(ref mut m) = forward_args {
                m.remove("node");
                m.insert(
                    "workspace".to_string(),
                    Value::String(target_entry.id.clone()),
                );
            }

            let rpc_timeout = Duration::from_secs(max_timeout.saturating_add(15));
            match cluster
                .call_remote_tool(
                    &target_entry.node_id,
                    name,
                    forward_args,
                    session_id,
                    client_id,
                    rpc_timeout,
                )
                .await
            {
                Ok((mut outcome, rtt_ms)) => {
                    if outcome.workspace_alias.is_none() {
                        outcome.workspace_alias = Some(target_entry.alias);
                    }
                    outcome.node_id = Some(target_entry.node_id);
                    outcome.tunnel_rtt_ms = Some(rtt_ms);
                    return Ok(outcome);
                }
                Err(err) => {
                    let msg = err.to_string();
                    return Ok(ToolCallOutcome {
                        output: ToolOutput::error(format!("Error: {msg}")),
                        audit_status: "error",
                        audit_error: Some(msg),
                        workspace_alias: Some(target_entry.alias),
                        node_id: Some(target_entry.node_id),
                        tunnel_rtt_ms: None,
                    });
                }
            }
        }

        // =====================================================================
        // Local Workspace Execution Path
        // =====================================================================
        let (target_ws, file_queue, default_timeout, max_timeout) = {
            let guard = self.state.read().expect("tool registry lock poisoned");
            let ws = guard
                .workspaces
                .iter()
                .find(|w| w.id == target_entry.id)
                .cloned()
                .ok_or_else(|| {
                    anyhow::anyhow!("Local workspace '{}' no longer exists", target_entry.id)
                })?;
            (
                ws,
                guard.file_queue.clone(),
                guard.default_command_timeout_secs,
                guard.max_command_timeout_secs,
            )
        };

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
                    node_id: Some("local".to_string()),
                    tunnel_rtt_ms: None,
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
                    node_id: Some("local".to_string()),
                    tunnel_rtt_ms: None,
                })
            }
        }
    }
}

fn inject_workspace_schema_property(mut schema: Value) -> Value {
    if let Some(props) = schema.get_mut("properties").and_then(Value::as_object_mut) {
        props.insert(
            "node".to_string(),
            json!({
                "type": "string",
                "description": "Optional worker node ID or alias (from `list_nodes`, e.g. 'local' or a remote worker node). Specify together with `workspace` when multiple worker nodes are connected, or omit after calling `select_workspace`."
            }),
        );
        props.insert(
            "workspace".to_string(),
            json!({
                "type": "string",
                "description": "Optional workspace alias or ID on the target node (from `list_workspaces`). Omit when only one local workspace exists or after calling `select_workspace` for this session."
            }),
        );
    }
    schema
}

fn build_descriptor(name: &str) -> Option<ToolDescriptor> {
    let (description, input_schema) = match name {
        "list_nodes" => (
            workspaces::list_nodes_description(),
            workspaces::list_nodes_schema(),
        ),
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
