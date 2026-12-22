//! Waldo GPUI Desktop Console — hardware-accelerated cross-platform UI with 100% Waldo design-system parity,
//! background Streamable HTTP MCP server, OAuth 2.1 + PKCE Pairing Airlock, multi-workspace isolation,
//! live Unified Diff audit inspector, SHA-256 online updater, and system tray stay-alive.

pub mod assets;
pub use assets as icons;
pub mod components;
pub mod shell;
pub mod state;
pub use state::CloseAction;
pub mod theme;
pub use theme::{SettingsThemeFilter, WaldoTheme};

/// Category tabs for the unified `920x640px` Master-Detail Settings Workbench Modal.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum SettingsTab {
    #[default]
    Appearance,
    ServerAuth,
    Diagnostics,
    Updates,
}

/// Unified operational service posture across Sidebar Footer, Overview Hero, Settings Rail, and System Tray.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NodeServicePosture {
    /// Local Streamable HTTP MCP gateway (`POST /mcp`) is actively listening.
    HttpMcpRunning,
    /// HTTP MCP is disabled, while local Stdio MCP (`waldo stdio`) is active.
    StdioReady,
    /// Both local HTTP and Stdio MCP entries are disabled, while peer cluster listener
    /// or outbound peer mesh tunnels are actively serving workspaces/management.
    PeerNodeActive,
    /// Service is genuinely stopped/paused (no local MCP and no active cluster/peer service).
    Paused,
    /// Listener encountered a bind or auth error.
    Error,
}

impl SettingsTab {
    pub const ALL: [Self; 4] = [
        Self::Appearance,
        Self::ServerAuth,
        Self::Diagnostics,
        Self::Updates,
    ];

    pub const fn index(self) -> usize {
        match self {
            Self::Appearance => 0,
            Self::ServerAuth => 1,
            Self::Diagnostics => 2,
            Self::Updates => 3,
        }
    }
}
pub mod tray;
pub mod views;
pub use views::{nodes, tabs};

use crate::audit::{AuditEntry, AuditLogger, load_recent_audit_entries};
use crate::cluster::{
    ClusterManager, ClusterSnapshot,
    crypto::NodeIdentity,
    protocol::{MeshOAuthSync, RemoteAdminAction},
    rewrite_node_alias_in_client_policies, validate_node_alias,
};
use crate::config::{
    Config, GuiWakeListener, InstanceLock, MIN_WINDOW_HEIGHT, MIN_WINDOW_WIDTH,
    PersistedOAuthClient, PersistedSecrets, PersistedUiState, SecurityConfig, SecurityMode,
    TaskTrackingMode, WorkspaceProfile, clean_canonicalize, client_rules_allow_mcp_node,
    default_workspace_alias, make_unique_workspace_id, secrets_path_for_config,
    try_wake_running_gui_instance, ui_state_path_for_config, user_home_dir,
};
use crate::file_queue::FileMutationQueue;
use crate::gui::assets::waldo_assets;
use crate::gui::views::WaldoGuiView;
use crate::i18n::Language;
use crate::mcp::McpDispatcher;
use crate::mcp::http::{
    HttpState, SessionStore, serve_cluster_http_with_shutdown, serve_http_with_shutdown,
    serve_mcp_only_http_with_shutdown,
};
use crate::oauth::{OAuthPendingInfo, OAuthService, OAuthSnapshot};
pub type Theme = perch_ui::ThemePalette;
use perch_ui::ThemeDescriptor;
pub(crate) use perch_ui::motion::COPY_FEEDBACK_HOLD;
use perch_ui::motion::{
    DURATION_FAST, DURATION_STANDARD, KeyedEntrance, PageTransition, ease_out_cubic,
};

#[inline]
pub(crate) fn theme_color(
    t: &Theme,
    light: perch_ui::Color,
    dark: perch_ui::Color,
) -> perch_ui::Color {
    t.theme_color(light, dark)
}
use crate::security::SecurityGuard;
use crate::tools::ToolRegistry;
use crate::update::{
    UpdateBadgeState, UpdatePhase, UpdateSnapshot, Updater, update_badge_state,
    update_prompt_content,
};
use anyhow::{Context as AnyhowContext, Result};
use chrono::{DateTime, Local, Utc};
use gpui::{App, AppContext, Bounds, KeyBinding, WindowBounds, WindowOptions, actions, px, size};
use similar::{ChangeTag, TextDiff};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

const MAX_IN_MEMORY_LOGS: usize = 1000;
const MAX_VISIBLE_LOG_ROWS: usize = 150;
#[allow(dead_code)] // Retained for compatibility with the original shell metrics.
pub(crate) const CONTENT_MAX_WIDTH: i32 = perch_ui::shell::CONTENT_MAX_WIDTH as i32;
pub(crate) const COMPACT_MAX_WIDTH: i32 = 540;
pub(crate) const WIDE_LAYOUT_BREAKPOINT: f32 = perch_ui::shell::WIDE_LAYOUT_BREAKPOINT;
pub(crate) const SIDEBAR_WIDTH: i32 = perch_ui::shell::SIDEBAR_WIDTH as i32;
pub(crate) const WINDOW_CORNER_RADIUS: f32 = perch_ui::shell::WINDOW_CORNER_RADIUS;
/// macOS traffic-light origin `(x, y)` inside `44px` unified headers (`y = 15 + 14/2 = 22px` optical center).
pub(crate) const MACOS_TRAFFIC_LIGHT_POS: (f32, f32) = perch_ui::shell::MACOS_TRAFFIC_LIGHT_POS;
/// Horizontal inset (`px`) reserving clear breathing room to the right of macOS traffic lights (`16..70px`).
pub(crate) const MACOS_TRAFFIC_LIGHT_CLEARANCE_X: f32 =
    perch_ui::shell::MACOS_TRAFFIC_LIGHT_CLEARANCE_X;
pub(crate) const UNIFIED_HEADER_HEIGHT: f32 = perch_ui::shell::UNIFIED_HEADER_HEIGHT;
pub(crate) const APP_ID: &str = "io.waldo.mcp";
pub(crate) use shell::*;
pub(crate) use tray::*;

const TOAST_FADE_IN_SECS: f32 = 0.16;
const TOAST_HOLD_SECS: f32 = 2.60;
const TOAST_FADE_OUT_SECS: f32 = 0.22;

actions!(
    waldo_gui,
    [
        TabStatus,
        TabWorkspaces,
        TabNodes,
        TabTasks,
        TabLogs,
        TabOAuth,
        TabSettings,
        ToggleTheme,
        ToggleLanguage,
        CommandPalette,
        FocusNext,
        FocusPrev,
    ]
);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NavTab {
    Status,
    Workspaces,
    Nodes,
    Tasks,
    Logs,
    OAuth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ActiveDialog {
    Settings,
    LogDetail,
    CommandPalette,
    ClosePrompt,
    OAuthNewClient,
    OAuthRevokeAll,
    OAuthRemoveClient,
    WorkspaceEditor,
    WorkspaceRemoveConfirm,
    ConfirmFullControl,
    NodeInvite,
    NodeJoinUpstream,
    NodeAirlock,
    NodeRevokeConfirm,
    NodeAliasEditor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LogFilter {
    All,
    Mutations,
    Blocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum LogViewMode {
    #[default]
    Stream,
    Tasks,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum TaskStatusFilter {
    #[default]
    All,
    Active,
    Completed,
    Issues,
}

/// Cross-thread wake signal that wakes both active GPUI window pollers and idle tray sleep loops.
#[derive(Clone, Default)]
pub(crate) struct WakeSignal {
    inner: Arc<(Mutex<u64>, Condvar)>,
}

impl WakeSignal {
    pub fn wake(&self) {
        let (lock, cvar) = &*self.inner;
        if let Ok(mut seq) = lock.lock() {
            *seq = seq.wrapping_add(1);
            cvar.notify_all();
        }
    }

    pub fn current_seq(&self) -> u64 {
        self.inner.0.lock().map(|g| *g).unwrap_or(0)
    }

    pub fn wait_timeout(&self, last_seen: u64, timeout: Duration) -> u64 {
        let (lock, cvar) = &*self.inner;
        let Ok(guard) = lock.lock() else {
            return last_seen;
        };
        if *guard != last_seen {
            return *guard;
        }
        cvar.wait_timeout(guard, timeout)
            .map(|(g, _)| *g)
            .unwrap_or(last_seen)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) enum AuditNodeScope {
    #[default]
    All,
    Local,
    Peer(String),
}

impl AuditNodeScope {
    pub(crate) fn matches(&self, effective_node_id: &str) -> bool {
        match self {
            Self::All => true,
            Self::Local => effective_node_id.eq_ignore_ascii_case("local"),
            Self::Peer(nid) => effective_node_id.eq_ignore_ascii_case(nid),
        }
    }
}

struct CachedFilteredLogs {
    revision: u64,
    filter: LogFilter,
    node_scope: AuditNodeScope,
    query: String,
    indices: Arc<[usize]>,
}

struct CandidateAuditRecord {
    entry: AuditEntry,
    effective_node_id: String,
    node_alias: Option<String>,
    parsed_utc: Option<DateTime<Utc>>,
}

struct NonPeerAuditOrigin {
    node_id_lower: String,
    session_id: String,
    tool: String,
    status: String,
    action_fp: String,
    parsed_utc: Option<DateTime<Utc>>,
    consumed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PeerUpgradePhase {
    Upgrading,
    Restarting { started_at: Instant },
}

#[derive(Clone, Debug)]
pub(crate) struct PeerUpgradeTracker {
    pub target_version: String,
    pub phase: PeerUpgradePhase,
}

/// Pre-computed UI row metadata for an `AuditEntry`, wrapped in `Arc` inside `logs`
/// and using `SharedString` display fields for zero-heap-allocation row rendering.
#[derive(Clone)]
pub(crate) struct CachedLogItem {
    pub entry: AuditEntry,
    pub effective_node_id: String,
    pub tool_label: gpui::SharedString,
    pub task_badge: Option<gpui::SharedString>,
    pub target: gpui::SharedString,
    pub table_target: gpui::SharedString,
    pub search_haystack: String,
    pub parsed_utc: Option<DateTime<Utc>>,
    pub clock_time: gpui::SharedString,
    pub is_blocked: bool,
    pub is_mutation: bool,
}

impl CachedLogItem {
    fn from_entry_with_node(
        entry: AuditEntry,
        effective_node_id: String,
        node_display_alias: Option<&str>,
    ) -> Self {
        let target_raw = extract_log_target_with_alias(&entry, node_display_alias);
        let table_target_raw = extract_table_log_target_with_alias(&entry, node_display_alias);
        let parsed_utc = DateTime::parse_from_rfc3339(&entry.timestamp)
            .ok()
            .map(|dt| dt.with_timezone(&Utc));
        let clock_time: gpui::SharedString = format_clock_time(&entry.timestamp).into();
        let is_blocked = entry.status != "ok";
        let is_mutation = entry.tool == "edit" || entry.tool == "write";
        let err_str = entry.error.as_deref().unwrap_or("");
        let client_str = entry.client_id.as_deref().unwrap_or("");
        let task_id_str = entry
            .task_id
            .as_deref()
            .or_else(|| entry.arguments.get("task_id").and_then(|v| v.as_str()))
            .or_else(|| entry.arguments.get("taskId").and_then(|v| v.as_str()))
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let task_title_str = entry.task_title.as_deref().unwrap_or("");
        let parent_task_str = entry.parent_task_id.as_deref().unwrap_or("");
        let mut search_haystack = String::with_capacity(
            entry.tool.len()
                + target_raw.len()
                + err_str.len()
                + client_str.len()
                + effective_node_id.len()
                + task_title_str.len()
                + 24,
        );
        search_haystack.push_str(&entry.tool.to_lowercase());
        search_haystack.push('\n');
        search_haystack.push_str(&target_raw.to_lowercase());
        search_haystack.push('\n');
        search_haystack.push_str(&effective_node_id.to_lowercase());
        if let Some(alias) = node_display_alias {
            search_haystack.push('\n');
            search_haystack.push_str(&alias.to_lowercase());
        }
        if !client_str.is_empty() {
            search_haystack.push('\n');
            search_haystack.push_str(&client_str.to_lowercase());
        }
        if !err_str.is_empty() {
            search_haystack.push('\n');
            search_haystack.push_str(&err_str.to_lowercase());
        }
        if let Some(tid) = task_id_str {
            search_haystack.push('\n');
            search_haystack.push_str(&tid.to_lowercase());
        }
        if !parent_task_str.is_empty() {
            search_haystack.push('\n');
            search_haystack.push_str(&parent_task_str.to_lowercase());
        }
        if !task_title_str.is_empty() {
            search_haystack.push('\n');
            search_haystack.push_str(&task_title_str.to_lowercase());
        }
        let tool_label: gpui::SharedString = entry.tool.clone().into();
        let task_badge = entry
            .task_title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(task_id_str)
            .map(|s| gpui::SharedString::from(s.to_string()));

        Self {
            entry,
            effective_node_id,
            tool_label,
            task_badge,
            target: target_raw.into(),
            table_target: table_target_raw.into(),
            search_haystack,
            parsed_utc,
            clock_time,
            is_blocked,
            is_mutation,
        }
    }
}

/// Pre-computed modal view model built once when a user selects a log row.
#[derive(Clone)]
pub(crate) struct InspectedLogCache {
    pub title: String,
    pub description: String,
    pub task_lineage: Option<String>,
    pub target: String,
    pub is_blocked: bool,
    pub error_reason: String,
    pub diff_lines: Vec<(ChangeTag, String)>,
    pub pretty_args: String,
    pub json_lines: i32,
    pub entry: AuditEntry,
}

impl InspectedLogCache {
    fn from_entry_with_node(
        entry: AuditEntry,
        node_display_alias: Option<&str>,
        lang: Language,
    ) -> Self {
        let tr = lang.tr();
        let target = extract_log_target_with_alias(&entry, node_display_alias);
        let is_blocked = entry.status != "ok";
        let error_reason = entry
            .error
            .clone()
            .unwrap_or_else(|| tr.log_default_blocked_reason.to_string());
        let diff_lines = extract_edit_diff_lines(&entry);
        let pretty_args = serde_json::to_string_pretty(&entry.arguments)
            .unwrap_or_else(|_| entry.arguments.to_string());
        let json_lines = pretty_args.lines().count().max(1) as i32;
        let title = format!("{} · {}", entry.tool, format_clock_time(&entry.timestamp));
        let client_display = entry.client_id.as_deref().map(format_client_display_name);
        let node_label = node_display_alias.unwrap_or(tr.logs_scope_local_node);
        let description = lang.fmt_log_detail_node_description(
            entry.duration_ms,
            Some(node_label),
            client_display.as_deref(),
            None,
        );
        let task_lineage = entry
            .task_title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|t| t.to_string())
            .or_else(|| entry.task_id.clone());

        Self {
            title,
            description,
            task_lineage,
            target,
            is_blocked,
            error_reason,
            diff_lines,
            pretty_args,
            json_lines,
            entry,
        }
    }
}

impl LogFilter {
    fn matches(self, item: &CachedLogItem) -> bool {
        match self {
            Self::All => true,
            Self::Mutations => item.is_mutation,
            Self::Blocked => item.is_blocked,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ServerStatus {
    Running { started_at: DateTime<Utc> },
    Stopped,
    Error(String),
}

enum RuntimeEvent {
    AuditEntry(Box<AuditEntry>),
    CrossNodeLogsReloaded {
        local_entries: Option<Vec<AuditEntry>>,
        remote_entries: Vec<AuditEntry>,
        legacy_peers: HashSet<String>,
        manual: bool,
    },
    OAuthChanged,
    ClusterChanged,
    LanKnockFinished(Result<(), String>),
    RemoteAdminFinished(Result<(String, Option<String>), String>),
    PeerUpgradeFinished {
        node_id: String,
        node_alias: String,
        from_version: String,
        result: Result<String, String>,
    },
    MeshOAuthSyncErrors(Vec<String>),
    ServerStatusChanged {
        generation: u64,
        status: ServerStatus,
    },
    UpdaterInitialized(Updater),
    AutoUpdateTick {
        generation: u64,
    },
    UpdateProgress,
    UpdateCheckFinished {
        auto: bool,
        ok: bool,
    },
    UpdateInstallFinished,
    UpdateRestartFinished {
        ok: bool,
    },
}

const AUTO_UPDATE_INITIAL_DELAY: Duration = Duration::from_secs(2);
const AUTO_UPDATE_CHECK_INTERVAL: Duration = Duration::from_secs(12 * 60 * 60);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum NodesSubTab {
    #[default]
    Peers,
    Lan,
}

impl NodesSubTab {
    #[inline]
    pub(crate) const fn index(self) -> usize {
        match self {
            Self::Peers => 0,
            Self::Lan => 1,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum UpdateInFlight {
    Check,
    Install,
}

#[derive(Default)]
pub(crate) struct UpdateUiState {
    pub updater: Option<Updater>,
    pub snapshot: Option<UpdateSnapshot>,
    pub in_flight: Option<UpdateInFlight>,
    pub restarting: bool,
    pub quit_for_restart: bool,
    pub auto_loop_generation: u64,
    pub auto_loop_running: bool,
    pub auto_checked_once: bool,
    pub prompt_open: bool,
    pub prompted_version: Option<String>,
    pub notified_version: Option<String>,
    pub notified_ready_version: Option<String>,
    pub pending_toast: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct RemoteHubTarget {
    pub upstream_id: String,
    pub alias: String,
}

#[derive(Debug, Clone)]
pub(crate) struct PendingRemoteWorkspaceRemoval {
    pub admin_route_id: String,
    pub node_id: String,
    pub node_alias: String,
    pub ws_id: String,
    pub ws_alias: String,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct NodeAliasEditorForm {
    /// `None` when editing this host's `cluster.node_alias`; `Some(target_key)` for a paired peer.
    pub target_node_id: Option<String>,
    pub admin_route_id: Option<String>,
    pub display_node_id: String,
    pub current_alias: String,
    pub pubkey_fp: String,
    pub alias_input: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct UnifiedOAuthClientView {
    pub client_id: String,
    pub has_secret: bool,
    pub is_dynamic: bool,
    pub active_access_tokens: usize,
    pub active_refresh_tokens: usize,
    pub token_holder_nodes: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct MeshMcpNodeEntry {
    pub node_id: String,
    pub alias: String,
    pub is_local: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct MeshWorkspaceEntry {
    pub node_id: String,
    pub node_alias: String,
    pub ws_id: String,
    pub ws_alias: String,
}

pub(crate) struct NewClientForm {
    pub client_id: String,
    pub use_client_secret: bool,
    pub client_secret: String,
    pub error: Option<String>,
}

impl Default for NewClientForm {
    fn default() -> Self {
        Self {
            client_id: String::new(),
            use_client_secret: false,
            client_secret: OAuthService::generate_secret(),
            error: None,
        }
    }
}

pub(crate) struct EnableOAuthForm {
    pub client_id: String,
    pub use_client_secret: bool,
    pub client_secret: String,
    pub error: Option<String>,
}

pub(crate) struct WorkspaceEditorForm {
    pub editing_id: Option<String>,
    pub path_input: String,
    pub alias_input: String,
    pub mode: SecurityMode,
    pub require_git_repo_for_write: bool,
    pub error: Option<String>,
}

impl Default for WorkspaceEditorForm {
    fn default() -> Self {
        Self {
            editing_id: None,
            path_input: String::new(),
            alias_input: String::new(),
            mode: SecurityMode::WorkspaceWrite,
            require_git_repo_for_write: true,
            error: None,
        }
    }
}

impl WorkspaceEditorForm {
    pub fn from_profile(ws: &WorkspaceProfile) -> Self {
        Self {
            editing_id: Some(ws.id.clone()),
            path_input: ws.path.display().to_string(),
            alias_input: ws.alias.clone(),
            mode: ws.mode,
            require_git_repo_for_write: ws.require_git_repo_for_write,
            error: None,
        }
    }
}

pub(crate) struct SettingsDraft {
    pub bind: String,
    pub auth_token: String,
    pub allow_unauthenticated: bool,
    pub server_error: Option<String>,

    pub allowed_roots: Vec<PathBuf>,
    pub new_root_input: String,
    pub require_git_repo_for_write: bool,
    pub security_error: Option<String>,
}

impl SettingsDraft {
    fn from_state(cfg: &Config, secrets: &PersistedSecrets) -> Self {
        Self {
            bind: cfg.server.bind.clone(),
            auth_token: secrets.auth_token.clone().unwrap_or_default(),
            allow_unauthenticated: cfg.server.allow_unauthenticated,
            server_error: None,

            allowed_roots: cfg.security.allowed_roots.clone(),
            new_root_input: String::new(),
            require_git_repo_for_write: cfg.security.require_git_repo_for_write,
            security_error: None,
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct JoinUpstreamForm {
    pub uri_input: String,
    pub alias_input: String,
    pub error: Option<String>,
}

impl JoinUpstreamForm {
    pub fn with_all_local_workspaces(_cfg: &Config) -> Self {
        Self::default()
    }
}

#[derive(Clone)]
struct ActiveToast {
    message: String,
    shown_at: Instant,
}

pub struct WaldoGuiApp {
    pub(crate) config: Config,
    pub(crate) config_path: Option<PathBuf>,
    pub(crate) secrets: PersistedSecrets,
    pub(crate) security: Arc<SecurityGuard>,
    pub(crate) registry: Arc<ToolRegistry>,
    pub(crate) allowed_roots: Vec<PathBuf>,
    pub(crate) enabled_tools: Vec<String>,
    pub(crate) auth_token: Option<String>,
    pub(crate) oauth: Option<OAuthService>,
    pub(crate) oauth_init_warning: Option<String>,
    pub(crate) audit: Arc<AuditLogger>,
    pub(crate) cluster: Arc<ClusterManager>,
    pub(crate) cluster_snapshot: Arc<ClusterSnapshot>,
    pub(crate) last_cluster_snap_at: Instant,
    pub(crate) last_alerted_airlock_id: Option<String>,
    pub(crate) inspecting_airlock_id: Option<String>,
    pub(crate) airlock_ceiling: SecurityMode,
    pub(crate) pending_revoke_node_id: Option<String>,
    pub(crate) join_upstream_form: JoinUpstreamForm,
    pub(crate) expanded_worker_nodes: HashSet<String>,
    pub(crate) peer_upgrades: HashMap<String, PeerUpgradeTracker>,
    pub(crate) dispatcher: Arc<McpDispatcher>,
    pub(crate) sessions: SessionStore,

    pub(crate) runtime: Option<tokio::runtime::Runtime>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    server_generation: u64,
    pub(crate) server_status: ServerStatus,
    pub(crate) server_error_is_auth_unready: bool,
    event_tx: std::sync::mpsc::Sender<RuntimeEvent>,
    event_rx: std::sync::mpsc::Receiver<RuntimeEvent>,
    pub(crate) wake_signal: WakeSignal,
    listeners_spawned: bool,
    auto_start_server: bool,

    tray_init_attempted: bool,
    tray: Option<tray_icon::TrayIcon>,
    tray_rx: Option<std::sync::mpsc::Receiver<TrayCommand>>,
    last_tray_menu_state: Option<TrayMenuState>,
    pub(crate) pending_input_sync: bool,
    pub(crate) ui_state_path: Option<PathBuf>,
    pub(crate) ui_state: PersistedUiState,
    pub(crate) ui_state_dirty_at: Option<Instant>,
    pub(crate) secrets_dirty_at: Option<Instant>,
    secrets_io_lock: Arc<Mutex<()>>,

    // UI navigation, appearance, localization & OAuth approval focus state
    pub(crate) active_tab: NavTab,
    pub(crate) nodes_subtab: NodesSubTab,
    pub(crate) active_dialog: Option<ActiveDialog>,
    pub(crate) settings_tab: SettingsTab,
    pub(crate) theme_filter: SettingsThemeFilter,
    pub(crate) theme: WaldoTheme,
    pub(crate) is_dark: bool,
    pub(crate) language: Language,
    pub(crate) oauth_snapshot: Option<Arc<OAuthSnapshot>>,
    pub(crate) last_oauth_snap_at: Option<Instant>,
    pub(crate) last_alerted_nonce: Option<String>,
    pub(crate) dismissed_consent_nonce: Option<String>,
    pub(crate) inspecting_consent_nonce: Option<String>,
    pub(crate) pending_window_wakeup: bool,
    pub(crate) ipc_window_wakeup: Arc<AtomicBool>,
    pub(crate) pending_clipboard_text: Option<String>,
    pub(crate) last_alerted_remote_pending_key: Option<String>,
    local_raw_logs: VecDeque<AuditEntry>,
    remote_raw_logs: Vec<AuditEntry>,
    pub(crate) legacy_audit_peers: HashSet<String>,
    pub(crate) remote_logs_syncing: bool,
    last_remote_logs_sync_at: Option<Instant>,
    pub(crate) log_node_scope: AuditNodeScope,
    pub(crate) logs: VecDeque<Arc<CachedLogItem>>,
    pub(crate) logs_revision: u64,
    cached_filtered_logs: Option<CachedFilteredLogs>,
    pub(crate) blocked_log_count: usize,
    pub(crate) log_search: String,
    pub(crate) log_filter: LogFilter,
    pub(crate) log_view_mode: LogViewMode,
    pub(crate) expanded_task_ids: HashSet<String>,
    pub(crate) selected_task_id: Option<String>,
    pub(crate) expanded_task_detail_logs: HashSet<String>,
    pub(crate) task_expand_touched: bool,
    pub(crate) log_task_expand_touched: bool,
    pub(crate) dismissed_task_ids: HashSet<String>,
    pub(crate) task_search: String,
    pub(crate) task_status_filter: TaskStatusFilter,
    pub(crate) task_node_scope: AuditNodeScope,
    pub(crate) inspected_log: Option<InspectedLogCache>,
    pub(crate) command_query: String,
    pub(crate) command_selected_index: usize,
    pub(crate) close_remember_choice: bool,

    // Modal & settings forms
    pub(crate) new_client_form: NewClientForm,
    pub(crate) enable_oauth_form: EnableOAuthForm,
    pub(crate) pending_remove_client: Option<String>,
    pub(crate) workspace_form: WorkspaceEditorForm,
    pub(crate) workspace_remote_hub: Option<RemoteHubTarget>,
    pub(crate) pending_remove_workspace: Option<String>,
    pub(crate) pending_remove_workspace_remote: Option<PendingRemoteWorkspaceRemoval>,
    pub(crate) node_alias_form: NodeAliasEditorForm,
    pub(crate) settings_draft: SettingsDraft,
    pub(crate) update_ui: UpdateUiState,

    // Unified motion & transition choreographers
    pub(crate) tab_motion: PageTransition,
    pub(crate) mode_motion: PageTransition,
    pub(crate) airlock_entrance: KeyedEntrance,
    pub(crate) banner_entrance: KeyedEntrance,
    pub(crate) update_banner_entrance: KeyedEntrance,
    pub(crate) endpoint_copied_at: Option<Instant>,
    active_toast: Option<ActiveToast>,
}

impl WaldoGuiApp {
    pub fn new(mut config: Config, config_path: Option<PathBuf>, auto_start: bool) -> Result<Self> {
        let skipped_missing_roots = config.recover_missing_workspaces_for_gui();
        if auto_start
            && !skipped_missing_roots.is_empty()
            && let Some(ref path) = config_path
        {
            let _ = config.save_to_file(path);
        }
        let mut secrets = match &config_path {
            Some(path) => PersistedSecrets::load_or_init_for_config(&config, path)?,
            None => PersistedSecrets::default(),
        };
        let ui_state_path = config_path.as_deref().map(ui_state_path_for_config);
        let mut ui_state = match &ui_state_path {
            Some(path) => PersistedUiState::load_or_default(path),
            None => PersistedUiState::default(),
        };
        let initial_theme =
            WaldoTheme::from_id_or_is_dark(ui_state.theme.as_deref(), ui_state.is_dark);
        let initial_is_dark = initial_theme.is_dark();
        ui_state.is_dark = initial_is_dark;
        let initial_language = ui_state.language;
        let initial_dismissed_task_ids: HashSet<String> =
            ui_state.dismissed_task_ids.iter().cloned().collect();

        let security = Arc::new(SecurityGuard::from_config(&config.security)?);
        let allowed_roots = security.allowed_roots().to_vec();
        let enabled_tools = config.effective_enabled_tools();

        let registry = Arc::new(ToolRegistry::from_config(
            &config,
            Arc::new(FileMutationQueue::new()),
        )?);
        for ws in &mut config.workspaces {
            if let Ok(canon) = clean_canonicalize(&ws.path) {
                ws.path = canon;
            }
            if ws.alias.trim().is_empty() {
                ws.alias = default_workspace_alias(&ws.path);
            }
        }
        config.sync_legacy_security_from_workspaces();
        let audit = Arc::new(AuditLogger::from_config(&config.audit));
        let (node_identity, canonical_pkcs8) =
            NodeIdentity::from_pkcs8_b64_or_generate(secrets.node_identity_pkcs8_b64.as_deref())?;
        if secrets.node_identity_pkcs8_b64.as_deref() != Some(canonical_pkcs8.as_str()) {
            secrets.node_identity_pkcs8_b64 = Some(canonical_pkcs8);
            if let Some(ref p) = config_path {
                let _ = secrets.save_to_file(&secrets_path_for_config(p));
            }
        }
        let cluster = ClusterManager::new(
            &config,
            Arc::new(node_identity),
            &secrets.trusted_workers,
            registry.clone(),
            audit.clone(),
        );
        if let Some(ref path) = config_path {
            cluster.attach_config_path(path.clone());
        }
        cluster.set_fallback_oauth_clients(&secrets.oauth_clients);
        cluster.set_revoked_peer_pubkeys(&secrets.revoked_peer_pubkeys);
        let secrets_io_lock = cluster.secrets_io_lock();
        registry.attach_cluster(Arc::downgrade(&cluster));
        let cluster_snapshot = Arc::new(cluster.snapshot());
        let expanded_worker_nodes: HashSet<String> = HashSet::new();
        let join_upstream_form = JoinUpstreamForm::with_all_local_workspaces(&config);
        let dispatcher = Arc::new(McpDispatcher::new(registry.clone(), audit.clone()));
        dispatcher.set_mcp_http_enabled(config.server.mcp_http_enabled);
        dispatcher.set_mcp_stdio_enabled(config.server.mcp_stdio_enabled);
        cluster.attach_dispatcher(Arc::downgrade(&dispatcher));
        let sessions = SessionStore::new();

        let mut oauth_init_warning = None;
        let oauth = match config.resolve_oauth_secrets_with_store(Some(&secrets)) {
            Ok(Some((client_secret, approve_password))) => {
                let svc = OAuthService::new(
                    &config.oauth,
                    client_secret,
                    approve_password,
                    config.security.mode,
                    enabled_tools.clone(),
                );
                svc.restore_persisted_clients(&secrets.oauth_clients);
                svc.restore_persisted_access_tokens(&secrets.oauth_access_tokens);
                svc.restore_persisted_refresh_tokens(&secrets.oauth_refresh_tokens);
                Some(svc)
            }
            Ok(None) => None,
            Err(err) => {
                oauth_init_warning = Some(err.to_string());
                None
            }
        };

        cluster.attach_oauth(oauth.clone());
        let auth_token = config
            .resolve_auth_token_with_store(Some(&secrets))
            .ok()
            .flatten();
        let oauth_snapshot = oauth.as_ref().map(|svc| Arc::new(svc.snapshot()));
        let last_oauth_snap_at = oauth_snapshot.is_some().then(Instant::now);

        let initial_entries = config
            .audit
            .log_file
            .as_deref()
            .map(|p| load_recent_audit_entries(p, MAX_IN_MEMORY_LOGS))
            .unwrap_or_default();
        let mut local_raw_logs = VecDeque::with_capacity(initial_entries.len().max(64));
        let mut initial_logs = VecDeque::with_capacity(initial_entries.len().max(64));
        let mut blocked_log_count = 0usize;
        for entry in initial_entries {
            let (eff_nid, alias_opt) = resolve_entry_node_identity_against(
                &entry,
                &config.cluster.node_id,
                &config.cluster.node_alias,
                &cluster_snapshot.peers,
            );
            local_raw_logs.push_back(entry.clone());
            let item = Arc::new(CachedLogItem::from_entry_with_node(
                entry,
                eff_nid,
                alias_opt.as_deref(),
            ));
            if item.is_blocked {
                blocked_log_count += 1;
            }
            initial_logs.push_back(item);
        }

        let (event_tx, event_rx) = std::sync::mpsc::channel();
        let wake_signal = WakeSignal::default();
        {
            let restart_tx = event_tx.clone();
            let restart_wake = wake_signal.clone();
            cluster.set_gui_restart_handler(Arc::new(move || {
                let _ = restart_tx.send(RuntimeEvent::UpdateRestartFinished { ok: true });
                restart_wake.wake();
            }));
        }
        let runtime = if auto_start {
            Some(build_gui_tokio_runtime()?)
        } else {
            None
        };

        let default_client_id = config.oauth.client_id.clone().unwrap_or_default();
        let has_existing_secret = secrets
            .oauth_client_secret
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let default_secret = secrets
            .oauth_client_secret
            .clone()
            .unwrap_or_else(OAuthService::generate_secret);
        let settings_draft = SettingsDraft::from_state(&config, &secrets);

        Ok(Self {
            config,
            config_path,
            secrets,
            security,
            registry,
            allowed_roots,
            enabled_tools,
            auth_token,
            oauth,
            oauth_init_warning,
            audit,
            cluster,
            cluster_snapshot,
            last_cluster_snap_at: Instant::now(),
            last_alerted_airlock_id: None,
            inspecting_airlock_id: None,
            airlock_ceiling: SecurityMode::WorkspaceWrite,
            pending_revoke_node_id: None,
            join_upstream_form,
            expanded_worker_nodes,
            peer_upgrades: HashMap::new(),
            dispatcher,
            sessions,
            runtime,
            shutdown_tx: None,
            server_generation: 0,
            server_status: ServerStatus::Stopped,
            server_error_is_auth_unready: false,
            event_tx,
            event_rx,
            wake_signal,
            listeners_spawned: false,
            auto_start_server: auto_start,
            tray_init_attempted: false,
            tray: None,
            tray_rx: None,
            last_tray_menu_state: None,
            pending_input_sync: false,
            ui_state_path,
            ui_state,
            ui_state_dirty_at: None,
            secrets_dirty_at: None,
            secrets_io_lock,
            active_tab: NavTab::Status,
            nodes_subtab: NodesSubTab::Peers,
            active_dialog: None,
            settings_tab: SettingsTab::Appearance,
            theme_filter: SettingsThemeFilter::All,
            theme: initial_theme,
            is_dark: initial_is_dark,
            language: initial_language,
            oauth_snapshot,
            last_oauth_snap_at,
            last_alerted_nonce: None,
            dismissed_consent_nonce: None,
            inspecting_consent_nonce: None,
            pending_window_wakeup: false,
            ipc_window_wakeup: Arc::new(AtomicBool::new(false)),
            pending_clipboard_text: None,
            last_alerted_remote_pending_key: None,
            local_raw_logs,
            remote_raw_logs: Vec::new(),
            legacy_audit_peers: HashSet::new(),
            remote_logs_syncing: false,
            last_remote_logs_sync_at: None,
            log_node_scope: AuditNodeScope::All,
            logs: initial_logs,
            logs_revision: 1,
            cached_filtered_logs: None,
            blocked_log_count,
            log_search: String::new(),
            log_filter: LogFilter::All,
            log_view_mode: LogViewMode::Stream,
            expanded_task_ids: HashSet::new(),
            selected_task_id: None,
            expanded_task_detail_logs: HashSet::new(),
            task_expand_touched: false,
            log_task_expand_touched: false,
            dismissed_task_ids: initial_dismissed_task_ids,
            task_search: String::new(),
            task_status_filter: TaskStatusFilter::All,
            task_node_scope: AuditNodeScope::All,
            inspected_log: None,
            command_query: String::new(),
            command_selected_index: 0,
            close_remember_choice: false,
            new_client_form: NewClientForm::default(),
            enable_oauth_form: EnableOAuthForm {
                client_id: default_client_id,
                use_client_secret: has_existing_secret,
                client_secret: default_secret,
                error: None,
            },
            pending_remove_client: None,
            workspace_form: WorkspaceEditorForm::default(),
            workspace_remote_hub: None,
            pending_remove_workspace: None,
            pending_remove_workspace_remote: None,
            node_alias_form: NodeAliasEditorForm::default(),
            settings_draft,
            update_ui: UpdateUiState::default(),
            tab_motion: PageTransition::new(0, DURATION_STANDARD, 10.0),
            mode_motion: PageTransition::new(0, DURATION_FAST, 6.0),
            airlock_entrance: KeyedEntrance::default(),
            banner_entrance: KeyedEntrance::default(),
            update_banner_entrance: KeyedEntrance::default(),
            endpoint_copied_at: None,
            active_toast: (!skipped_missing_roots.is_empty()).then(|| ActiveToast {
                message: initial_language
                    .fmt_toast_skipped_missing_workspaces(skipped_missing_roots.len()),
                shown_at: Instant::now(),
            }),
        })
    }

    #[inline]
    pub(crate) fn take_pending_window_wakeup(&mut self) -> bool {
        std::mem::take(&mut self.pending_window_wakeup)
            || self.ipc_window_wakeup.swap(false, Ordering::SeqCst)
    }

    pub(crate) fn open_dialog(&mut self, dlg: ActiveDialog) {
        self.active_dialog = Some(dlg);
    }

    pub(crate) fn open_settings_dialog(&mut self) {
        self.sync_settings_draft();
        self.active_dialog = Some(ActiveDialog::Settings);
    }

    pub(crate) fn open_settings_tab(&mut self, tab: SettingsTab) {
        self.settings_tab = tab;
        self.open_settings_dialog();
    }

    pub(crate) fn toggle_settings_dialog(&mut self) -> bool {
        if self.active_dialog == Some(ActiveDialog::Settings) {
            self.close_dialog(ActiveDialog::Settings);
            false
        } else {
            self.open_settings_dialog();
            true
        }
    }

    pub(crate) fn close_dialog(&mut self, dlg: ActiveDialog) {
        if self.active_dialog == Some(dlg) {
            self.cleanup_dialog_transient_state(dlg);
            self.active_dialog = None;
        }
    }

    pub(crate) fn close_topmost_dialog(&mut self) -> bool {
        if let Some(dlg) = self.active_dialog.take() {
            self.cleanup_dialog_transient_state(dlg);
            true
        } else {
            false
        }
    }

    fn cleanup_dialog_transient_state(&mut self, dlg: ActiveDialog) {
        match dlg {
            ActiveDialog::WorkspaceEditor => {
                self.workspace_remote_hub = None;
            }
            ActiveDialog::WorkspaceRemoveConfirm => {
                self.pending_remove_workspace = None;
                self.pending_remove_workspace_remote = None;
            }
            ActiveDialog::NodeRevokeConfirm => {
                self.pending_revoke_node_id = None;
            }
            ActiveDialog::OAuthRemoveClient => {
                self.pending_remove_client = None;
            }
            ActiveDialog::NodeAliasEditor => {
                self.node_alias_form.error = None;
            }
            _ => {}
        }
    }

    pub(crate) fn show_toast(&mut self, msg: impl Into<String>) {
        self.active_toast = Some(ActiveToast {
            message: msg.into(),
            shown_at: Instant::now(),
        });
    }

    pub(crate) fn current_toast_state(&mut self) -> Option<(String, f32, bool)> {
        let toast = self.active_toast.as_ref()?;
        let elapsed = toast.shown_at.elapsed().as_secs_f32();
        let total = TOAST_FADE_IN_SECS + TOAST_HOLD_SECS + TOAST_FADE_OUT_SECS;
        if elapsed >= total {
            self.active_toast = None;
            return None;
        }
        if elapsed < TOAST_FADE_IN_SECS {
            let t = ease_out_cubic(elapsed / TOAST_FADE_IN_SECS);
            Some((toast.message.clone(), t, true))
        } else if elapsed < TOAST_FADE_IN_SECS + TOAST_HOLD_SECS {
            Some((toast.message.clone(), 1.0, false))
        } else {
            let out_t = (elapsed - TOAST_FADE_IN_SECS - TOAST_HOLD_SECS) / TOAST_FADE_OUT_SECS;
            Some((toast.message.clone(), (1.0 - out_t).clamp(0.0, 1.0), true))
        }
    }

    pub(crate) fn check_endpoint_copy_feedback(&mut self) -> bool {
        let Some(since) = self.endpoint_copied_at else {
            return false;
        };
        if since.elapsed() >= COPY_FEEDBACK_HOLD {
            self.endpoint_copied_at = None;
            false
        } else {
            true
        }
    }

    /// Computes the next required wakeup interval when no external `WakeSignal` fires,
    /// avoiding continuous `45ms` foreground polling when no toast/debounce/OAuth timer is active.
    pub(crate) fn next_housekeeping_delay(&self) -> Duration {
        let mut delay = Duration::from_secs(2);
        if let Some(since) = self.secrets_dirty_at {
            delay = delay.min(Duration::from_millis(250).saturating_sub(since.elapsed()));
        }
        if let Some(since) = self.ui_state_dirty_at {
            delay = delay.min(Duration::from_millis(400).saturating_sub(since.elapsed()));
        }
        if self.active_toast.is_some() {
            delay = delay.min(Duration::from_millis(45));
        }
        if let Some(since) = self.endpoint_copied_at {
            delay = delay.min(COPY_FEEDBACK_HOLD.saturating_sub(since.elapsed()));
        }
        if self
            .oauth_snapshot
            .as_ref()
            .is_some_and(|s| !s.pending_consents.is_empty())
        {
            let rem = self
                .last_oauth_snap_at
                .map(|at| Duration::from_secs(1).saturating_sub(at.elapsed()))
                .unwrap_or(Duration::from_millis(250));
            delay = delay.min(rem);
        }
        if self.cluster_snapshot.active_invite.is_some()
            || !self.cluster_snapshot.pending_airlocks.is_empty()
            || !self.cluster_snapshot.pending_lan_knocks.is_empty()
            || self.cluster_snapshot.managed_hubs.iter().any(|h| {
                !h.pending_airlocks.is_empty()
                    || !h.pending_oauth_consents.is_empty()
                    || h.active_invite_uri.is_some()
            })
        {
            let rem = Duration::from_secs(1).saturating_sub(self.last_cluster_snap_at.elapsed());
            delay = delay.min(rem);
        }
        delay.max(Duration::from_millis(16))
    }

    pub(crate) fn tick_housekeeping(&mut self) -> bool {
        let mut changed = false;
        if let Some(since) = self.secrets_dirty_at
            && since.elapsed() >= Duration::from_millis(250)
        {
            self.maybe_flush_debounced_secrets(false);
        }
        if let Some(since) = self.ui_state_dirty_at
            && since.elapsed() >= Duration::from_millis(400)
        {
            self.flush_ui_state();
        }
        if let Some(ref toast) = self.active_toast {
            let elapsed = toast.shown_at.elapsed().as_secs_f32();
            if elapsed >= TOAST_FADE_IN_SECS + TOAST_HOLD_SECS {
                changed = true;
            }
            if elapsed >= TOAST_FADE_IN_SECS + TOAST_HOLD_SECS + TOAST_FADE_OUT_SECS {
                self.active_toast = None;
            }
        }
        if let Some(since) = self.endpoint_copied_at
            && since.elapsed() >= COPY_FEEDBACK_HOLD
        {
            self.endpoint_copied_at = None;
            changed = true;
        }
        if self
            .oauth_snapshot
            .as_ref()
            .is_some_and(|s| !s.pending_consents.is_empty())
            && self
                .last_oauth_snap_at
                .is_some_and(|at| at.elapsed() >= Duration::from_secs(1))
        {
            self.refresh_oauth_snapshot();
            changed = true;
        }
        if (self.cluster_snapshot.active_invite.is_some()
            || !self.cluster_snapshot.pending_airlocks.is_empty()
            || !self.cluster_snapshot.pending_lan_knocks.is_empty()
            || self.cluster_snapshot.managed_hubs.iter().any(|h| {
                !h.pending_airlocks.is_empty()
                    || !h.pending_oauth_consents.is_empty()
                    || h.active_invite_uri.is_some()
            }))
            && self.last_cluster_snap_at.elapsed() >= Duration::from_secs(1)
        {
            self.refresh_cluster_snapshot();
            changed = true;
        }
        self.sync_tray_menu();
        changed
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn observe_window_size(
        &mut self,
        raw_w: f32,
        raw_h: f32,
        maximized: bool,
        min_w: u32,
        max_w: u32,
        min_h: u32,
        max_h: u32,
    ) {
        if maximized || raw_w <= 0.0 || raw_h <= 0.0 {
            return;
        }
        let next_w = (raw_w.round() as u32).clamp(min_w, max_w);
        let next_h = (raw_h.round() as u32).clamp(min_h, max_h);
        if next_w != self.ui_state.window_width || next_h != self.ui_state.window_height {
            self.ui_state.window_width = next_w;
            self.ui_state.window_height = next_h;
            if self.ui_state_path.is_some() {
                self.ui_state_dirty_at = Some(Instant::now());
            }
        }
    }

    pub(crate) fn set_language_internal(&mut self, lang: Language) {
        if self.language == lang {
            return;
        }
        self.language = lang;
        self.ui_state.language = lang;
        self.sync_tray_menu();
        if let Some(prev) = self.inspected_log.take() {
            self.inspect_log_entry(&prev.entry);
        }
        if self.server_error_is_auth_unready && matches!(self.server_status, ServerStatus::Error(_))
        {
            self.server_status = ServerStatus::Error(
                lang.fmt_oauth_not_ready_error(self.oauth_init_warning.as_deref()),
            );
        }
        self.settings_draft.server_error = None;
        self.settings_draft.security_error = None;
        self.flush_ui_state();
        self.show_toast(lang.tr().toast_language_switched);
    }

    pub(crate) fn set_theme_internal(&mut self, next_theme: WaldoTheme) {
        self.theme = next_theme;
        self.is_dark = next_theme.is_dark();
        self.ui_state.is_dark = self.is_dark;
        self.ui_state.theme = Some(next_theme.as_str().to_string());
        self.flush_ui_state();
    }

    pub(crate) fn toggle_appearance_internal(&mut self) {
        let next = self.theme.toggled_mode_pair();
        self.set_theme_internal(next);
    }

    pub(crate) fn set_reduce_motion(&mut self, enabled: bool) {
        self.ui_state.reduce_motion = enabled;
        self.flush_ui_state();
    }

    pub(crate) fn set_close_action(&mut self, action: CloseAction) {
        self.ui_state.close_action = action;
        self.flush_ui_state();
    }

    pub(crate) fn enable_oauth_from_form(&mut self) {
        let cid = self.enable_oauth_form.client_id.trim().to_string();
        let secret = if self.enable_oauth_form.use_client_secret {
            let s = self.enable_oauth_form.client_secret.trim().to_string();
            (!s.is_empty()).then_some(s)
        } else {
            None
        };
        self.enable_oauth_form.error = None;
        self.config.oauth.enabled = true;
        self.config.oauth.client_id = (!cid.is_empty()).then_some(cid);
        self.secrets.clear_long_lived_static_secrets();
        self.secrets.oauth_client_secret = if self.config.oauth.client_id.is_some() {
            secret.clone()
        } else {
            None
        };
        self.auth_token = self
            .config
            .resolve_auth_token_with_store(Some(&self.secrets))
            .ok()
            .flatten();
        let svc = OAuthService::new(
            &self.config.oauth,
            secret,
            None,
            self.config.security.mode,
            self.enabled_tools.clone(),
        );
        svc.restore_persisted_clients(&self.secrets.oauth_clients);
        svc.restore_persisted_access_tokens(&self.secrets.oauth_access_tokens);
        svc.restore_persisted_refresh_tokens(&self.secrets.oauth_refresh_tokens);
        self.oauth = Some(svc);
        {
            let _enter = self.runtime.as_ref().map(|rt| rt.enter());
            self.cluster.attach_oauth(self.oauth.clone());
        }
        self.oauth_init_warning = None;
        self.refresh_oauth_snapshot();
        let _ = self.persist_config();
        let _ = self.persist_secrets();
        self.sync_settings_draft();
        self.spawn_oauth_listener();
        self.stop_server();
        self.start_server();
    }

    pub(crate) fn set_window_blur(&mut self, enabled: bool) {
        if enabled == self.ui_state.window_blur {
            return;
        }
        self.ui_state.window_blur = enabled;
        self.flush_ui_state();
    }

    pub(crate) fn compositor_supports_window_blur(&self) -> bool {
        compositor_supports_window_blur()
    }

    pub(crate) fn effective_window_blur_enabled(&self) -> bool {
        self.ui_state.window_blur && compositor_supports_window_blur()
    }

    pub(crate) fn set_auto_check_updates(&mut self, auto_check: bool) {
        if auto_check == self.ui_state.auto_check_updates {
            return;
        }
        self.ui_state.auto_check_updates = auto_check;
        self.flush_ui_state();
        if auto_check {
            let should_check_now =
                !self.update_ui.auto_checked_once
                    || self.update_ui.snapshot.as_ref().is_some_and(|s| {
                        s.phase == UpdatePhase::Idle && s.target_version.is_none()
                    });
            if should_check_now {
                self.start_update_check(true);
            }
            self.schedule_auto_update_loop();
        } else {
            self.stop_auto_update_loop();
        }
    }

    pub(crate) fn remove_oauth_client_and_persist(&mut self, cid: &str) -> bool {
        let removed_local_svc = self
            .oauth
            .as_ref()
            .is_some_and(|svc| svc.remove_client(cid));
        let before_sec = self.secrets.oauth_clients.len();
        self.secrets.oauth_clients.retain(|c| c.client_id != cid);
        self.secrets
            .oauth_access_tokens
            .retain(|t| t.client_id != cid);
        self.secrets
            .oauth_refresh_tokens
            .retain(|t| t.client_id != cid);
        let removed_local_sec = self.secrets.oauth_clients.len() != before_sec;
        let existed_remote = self
            .cluster_snapshot
            .peer_hub_snapshots
            .iter()
            .any(|h| h.oauth_clients.iter().any(|c| c.client_id == cid));

        let mut config_dirty = self.config.client_workspaces.remove(cid).is_some();
        if self.config.client_mcp_nodes.remove(cid).is_some() {
            config_dirty = true;
        }
        if self
            .config
            .oauth
            .client_id
            .as_deref()
            .is_some_and(|primary| primary.trim() == cid)
        {
            self.config.oauth.client_id = None;
            self.secrets.oauth_client_secret = None;
            config_dirty = true;
        }
        if !removed_local_svc && !removed_local_sec && !existed_remote && !config_dirty {
            return false;
        }
        if config_dirty {
            let _ = self.registry.reload_from_config(&self.config);
            if let Some(ref svc) = self.oauth {
                svc.set_client_mcp_node_policy(
                    &self.config.cluster.node_id,
                    &self.config.cluster.node_alias,
                    &self.config.client_mcp_nodes,
                );
            }
            {
                let _enter = self.runtime.as_ref().map(|rt| rt.enter());
                self.cluster.reload_config(&self.config);
            }
            let _ = self.persist_config();
        }
        let _ = self.persist_secrets();
        self.dispatch_mesh_oauth_sync(MeshOAuthSync::RemoveClient {
            client_id: cid.to_string(),
        });
        true
    }

    fn persist_config(&self) -> Result<()> {
        {
            let _enter = self.runtime.as_ref().map(|rt| rt.enter());
            self.cluster.reload_config(&self.config);
        }
        if let Some(ref path) = self.config_path {
            self.cluster
                .save_config_to_disk(&self.config)
                .or_else(|_| self.config.save_to_file(path))?;
        }
        Ok(())
    }

    fn sync_secrets_from_oauth(&mut self) {
        self.secrets.trusted_workers = self.cluster.export_trusted_workers();
        if let Some(ref svc) = self.oauth {
            self.secrets.oauth_approve_password = svc.approve_password();
            self.secrets.oauth_clients = svc.export_persisted_clients();
            self.secrets.oauth_access_tokens = svc.export_persisted_access_tokens();
            self.secrets.oauth_refresh_tokens = svc.export_persisted_refresh_tokens();
            if let Some(ref cid) = self.config.oauth.client_id {
                self.secrets.oauth_client_secret = svc.client_secret(cid);
            }
        } else {
            self.cluster
                .set_fallback_oauth_clients(&self.secrets.oauth_clients);
        }
    }

    pub(crate) fn persist_secrets(&mut self) -> Result<()> {
        self.secrets_dirty_at = None;
        self.sync_secrets_from_oauth();
        if let Some(ref path) = self.config_path {
            let _io_guard = self
                .secrets_io_lock
                .lock()
                .expect("secrets io lock poisoned");
            self.secrets.save_to_file(&secrets_path_for_config(path))?;
        }
        Ok(())
    }

    fn schedule_secrets_persist(&mut self) {
        if self.config_path.is_some() && self.secrets_dirty_at.is_none() {
            self.secrets_dirty_at = Some(Instant::now());
        }
    }

    pub(crate) fn maybe_flush_debounced_secrets(&mut self, force_sync: bool) {
        let Some(since) = self.secrets_dirty_at else {
            return;
        };
        if force_sync {
            let _ = self.persist_secrets();
            return;
        }
        if since.elapsed() < Duration::from_millis(250) {
            return;
        }
        self.secrets_dirty_at = None;
        self.sync_secrets_from_oauth();
        let Some(ref cfg_path) = self.config_path else {
            return;
        };
        let target = secrets_path_for_config(cfg_path);
        if let Some(ref rt) = self.runtime {
            let snapshot = self.secrets.clone();
            let io_lock = self.secrets_io_lock.clone();
            rt.spawn_blocking(move || {
                let _guard = io_lock.lock().expect("secrets io lock poisoned");
                let _ = snapshot.save_to_file(&target);
            });
        } else {
            let _guard = self
                .secrets_io_lock
                .lock()
                .expect("secrets io lock poisoned");
            let _ = self.secrets.save_to_file(&target);
        }
    }

    pub(crate) fn flush_ui_state(&mut self) {
        self.ui_state_dirty_at = None;
        if let Some(ref path) = self.ui_state_path {
            let _ = self.ui_state.save_to_file(path);
        }
    }

    pub(crate) fn sync_settings_draft(&mut self) {
        self.settings_draft = SettingsDraft::from_state(&self.config, &self.secrets);
    }

    fn ensure_runtime(&mut self) -> Result<&tokio::runtime::Runtime> {
        if self.runtime.is_none() {
            self.runtime = Some(build_gui_tokio_runtime()?);
        }
        Ok(self.runtime.as_ref().expect("runtime initialized"))
    }

    pub(crate) fn start_background_services(&mut self) {
        if self.listeners_spawned {
            return;
        }
        self.listeners_spawned = true;
        if self.runtime.is_none() {
            return;
        }
        self.spawn_audit_listener();
        self.spawn_oauth_listener();
        self.spawn_cluster_listener();
        if let Some(ref rt) = self.runtime {
            let cluster_bg = self.cluster.clone();
            rt.spawn(async move {
                cluster_bg.sync_background_runtime();
            });
        }
        self.spawn_updater_init();
        if self.auto_start_server && matches!(self.server_status, ServerStatus::Stopped) {
            self.start_server();
        }
    }

    pub(crate) fn needs_http_listener(&self) -> bool {
        self.config.server.mcp_http_enabled
            || (self.config.cluster.enabled
                && (self.config.cluster.accept_workers
                    || self.config.cluster.management_enabled
                    || self
                        .config
                        .cluster
                        .cluster_bind
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty())))
    }

    pub(crate) fn has_online_peer_mesh(&self) -> bool {
        self.config.cluster.enabled && self.cluster_snapshot.peers.iter().any(|p| p.online)
    }

    pub(crate) fn service_posture(&self) -> NodeServicePosture {
        if matches!(self.server_status, ServerStatus::Error(_)) {
            return NodeServicePosture::Error;
        }
        let is_running = matches!(self.server_status, ServerStatus::Running { .. });
        if is_running && self.config.server.mcp_http_enabled {
            NodeServicePosture::HttpMcpRunning
        } else if !self.config.server.mcp_http_enabled && self.config.server.mcp_stdio_enabled {
            NodeServicePosture::StdioReady
        } else if !self.config.server.mcp_http_enabled
            && !self.config.server.mcp_stdio_enabled
            && (is_running || (!self.needs_http_listener() && self.has_online_peer_mesh()))
        {
            NodeServicePosture::PeerNodeActive
        } else {
            NodeServicePosture::Paused
        }
    }

    pub(crate) fn current_tray_menu_state(&self) -> TrayMenuState {
        let server_state = match self.service_posture() {
            NodeServicePosture::HttpMcpRunning => TrayServerState::Running,
            NodeServicePosture::StdioReady => TrayServerState::StdioReady,
            NodeServicePosture::PeerNodeActive => TrayServerState::PeerActive,
            NodeServicePosture::Paused => TrayServerState::Paused,
            NodeServicePosture::Error => TrayServerState::Error,
        };
        let local_workspaces = if !self.config.workspaces.is_empty() {
            self.config
                .workspaces
                .iter()
                .map(|ws| TrayWorkspaceItem {
                    alias: ws.alias.clone(),
                    mode: ws.mode,
                })
                .collect()
        } else {
            self.allowed_roots
                .iter()
                .map(|root| TrayWorkspaceItem {
                    alias: default_workspace_alias(root),
                    mode: self.config.security.mode,
                })
                .collect()
        };
        let peers = self
            .cluster_snapshot
            .peers
            .iter()
            .map(|p| TrayPeerNodeItem {
                alias: p.alias.clone(),
                online: p.online,
                rtt_ms: p.rtt_ms,
                workspace_count: p.workspaces.len(),
            })
            .collect();
        let oauth_pending = self
            .oauth_snapshot
            .as_ref()
            .map(|s| s.pending_consents.len())
            .unwrap_or(0);
        let remote_pending: usize = self
            .cluster_snapshot
            .managed_hubs
            .iter()
            .map(|h| h.pending_airlocks.len() + h.pending_oauth_consents.len())
            .sum();
        let pending_approvals = oauth_pending
            + self.cluster_snapshot.pending_airlocks.len()
            + self.cluster_snapshot.pending_lan_knocks.len()
            + remote_pending;
        let update_available_version = match self.header_update_badge() {
            Some(
                UpdateBadgeState::Available { version }
                | UpdateBadgeState::ReadyToRestart { version },
            ) => Some(version),
            _ => None,
        };

        TrayMenuState {
            lang: self.language,
            server_state,
            listener_running: matches!(self.server_status, ServerStatus::Running { .. }),
            needs_http_listener: self.needs_http_listener(),
            mcp_http_enabled: self.config.server.mcp_http_enabled,
            mcp_stdio_enabled: self.config.server.mcp_stdio_enabled,
            endpoint_url: self.mcp_endpoint_url(),
            active_sessions: self.sessions.active_count(),
            security_mode: self.config.security.mode,
            local_workspaces,
            peers,
            pending_approvals,
            update_available_version,
        }
    }

    pub(crate) fn sync_tray_menu(&mut self) {
        let Some(ref tray) = self.tray else {
            return;
        };
        let next = self.current_tray_menu_state();
        if self.last_tray_menu_state.as_ref() == Some(&next) {
            return;
        }
        if let Some(menu) = build_tray_menu(&next) {
            tray.set_menu(Some(Box::new(menu)));
        }
        let _ = tray.set_tooltip(Some(format_tray_tooltip(&next)));
        self.last_tray_menu_state = Some(next);
    }

    pub(crate) fn ensure_tray_initialized(&mut self) -> bool {
        if !self.tray_init_attempted && self.auto_start_server {
            self.tray_init_attempted = true;
            let initial_state = self.current_tray_menu_state();
            if let Some((tray, rx)) = spawn_tray(self.wake_signal.clone(), &initial_state) {
                self.tray = Some(tray);
                self.tray_rx = Some(rx);
                self.last_tray_menu_state = Some(initial_state);
            } else {
                tracing::warn!("System tray unavailable; closing main window will exit process");
            }
        }
        self.tray.is_some()
    }

    /// Drains queued system tray commands, returning `(should_show_window, should_quit_process, state_changed)`.
    pub(crate) fn poll_tray_commands(&mut self, window_is_open: bool) -> (bool, bool, bool) {
        let mut show = false;
        let mut quit = false;
        let mut changed = false;
        let mut cmds = Vec::new();
        if let Some(ref rx) = self.tray_rx {
            while let Ok(cmd) = rx.try_recv() {
                cmds.push(cmd);
            }
        }
        if cmds.is_empty() {
            return (false, false, false);
        }
        for cmd in cmds {
            match cmd {
                TrayCommand::Show => show = true,
                TrayCommand::OpenTab(tab) => {
                    self.active_tab = tab;
                    self.active_dialog = None;
                    show = true;
                    changed = true;
                }
                TrayCommand::OpenSettings => {
                    self.open_settings_dialog();
                    self.pending_input_sync = true;
                    show = true;
                    changed = true;
                }
                TrayCommand::CheckUpdates => {
                    self.open_settings_tab(SettingsTab::Updates);
                    self.start_update_check(false);
                    self.pending_input_sync = true;
                    show = true;
                    changed = true;
                }
                TrayCommand::ToggleServer => {
                    let tr = self.language.tr();
                    if matches!(self.server_status, ServerStatus::Running { .. }) {
                        self.stop_server();
                        self.show_toast(tr.toast_server_paused);
                    } else {
                        self.start_server();
                        self.show_toast(tr.toast_server_started);
                    }
                    changed = true;
                }
                TrayCommand::RestartServer => {
                    let tr = self.language.tr();
                    self.stop_server();
                    self.start_server();
                    self.show_toast(tr.toast_server_started);
                    changed = true;
                }
                TrayCommand::CopyEndpoint => {
                    let ep = if self.config.server.mcp_http_enabled {
                        self.mcp_endpoint_url()
                    } else {
                        "waldo stdio".to_string()
                    };
                    if window_is_open || !copy_text_to_system_clipboard_headless(&ep) {
                        self.pending_clipboard_text = Some(ep);
                    }
                    self.endpoint_copied_at = Some(Instant::now());
                    self.show_toast(self.language.tr().toast_endpoint_copied);
                    changed = true;
                }
                TrayCommand::SetSecurityMode(SecurityMode::Full) => {
                    self.active_tab = NavTab::Status;
                    self.open_dialog(ActiveDialog::ConfirmFullControl);
                    show = true;
                    changed = true;
                }
                TrayCommand::SetSecurityMode(mode) => {
                    if self.config.security.mode != mode {
                        self.apply_security_mode(mode);
                        let msg = self.language.fmt_mode_switched_toast(mode);
                        self.show_toast(msg);
                        changed = true;
                    }
                }
                TrayCommand::ToggleAppearance => {
                    self.toggle_appearance_internal();
                    changed = true;
                }
                TrayCommand::ToggleLanguage => {
                    let next = self.language.toggle();
                    self.set_language_internal(next);
                    self.pending_input_sync = true;
                    changed = true;
                }
                TrayCommand::Quit => quit = true,
            }
        }
        self.sync_tray_menu();
        (show, quit, changed)
    }

    pub(crate) fn shutdown_all(&mut self) {
        self.maybe_flush_debounced_secrets(true);
        if self.ui_state_dirty_at.is_some() {
            self.flush_ui_state();
        }
        self.stop_auto_update_loop();
        self.cluster.stop_background_tasks();
        self.stop_server();
        self.tray = None;
        self.tray_rx = None;
        self.last_tray_menu_state = None;
    }

    fn spawn_updater_init(&mut self) {
        if !self.auto_start_server || self.update_ui.updater.is_some() {
            return;
        }
        let tx = self.event_tx.clone();
        let wake = self.wake_signal.clone();
        let _ = std::thread::Builder::new()
            .name("waldo-updater-init".to_string())
            .spawn(move || {
                let updater = Updater::default();
                let _ = tx.send(RuntimeEvent::UpdaterInitialized(updater));
                wake.wake();
            });
    }

    fn sync_update_snapshot(&mut self) {
        if let Some(ref updater) = self.update_ui.updater {
            self.update_ui.snapshot = Some(updater.snapshot());
        }
    }

    fn stop_auto_update_loop(&mut self) {
        self.update_ui.auto_loop_generation = self.update_ui.auto_loop_generation.wrapping_add(1);
        self.update_ui.auto_loop_running = false;
    }

    fn schedule_auto_update_loop(&mut self) {
        if !self.auto_start_server
            || !self.ui_state.auto_check_updates
            || self.update_ui.updater.is_none()
            || self.update_ui.auto_loop_running
        {
            return;
        }
        let Some(ref rt) = self.runtime else {
            return;
        };
        self.update_ui.auto_loop_generation = self.update_ui.auto_loop_generation.wrapping_add(1);
        let generation = self.update_ui.auto_loop_generation;
        self.update_ui.auto_loop_running = true;
        let first_already_checked = self.update_ui.auto_checked_once;
        let tx = self.event_tx.clone();
        let wake = self.wake_signal.clone();
        rt.spawn(async move {
            let mut first = !first_already_checked;
            loop {
                let delay = if first {
                    first = false;
                    AUTO_UPDATE_INITIAL_DELAY
                } else {
                    AUTO_UPDATE_CHECK_INTERVAL
                };
                tokio::time::sleep(delay).await;
                if tx
                    .send(RuntimeEvent::AutoUpdateTick { generation })
                    .is_err()
                {
                    break;
                }
                wake.wake();
            }
        });
    }

    pub(crate) fn start_update_check(&mut self, auto: bool) {
        self.update_ui.auto_checked_once = true;
        let Some(updater) = self.update_ui.updater.clone() else {
            return;
        };
        if self.update_ui.in_flight.is_some() || self.update_ui.restarting {
            return;
        }
        let snapshot = updater.snapshot();
        self.update_ui.snapshot = Some(snapshot.clone());
        if !matches!(
            snapshot.phase,
            UpdatePhase::Idle | UpdatePhase::Available | UpdatePhase::Failed
        ) {
            return;
        }
        if !auto {
            self.update_ui.prompt_open = false;
        }
        self.update_ui.in_flight = Some(UpdateInFlight::Check);
        let tx = self.event_tx.clone();
        let wake = self.wake_signal.clone();
        let spawned = std::thread::Builder::new()
            .name("waldo-update-check".to_string())
            .spawn(move || {
                let res = if auto {
                    updater.check_auto()
                } else {
                    updater.check()
                };
                let _ = tx.send(RuntimeEvent::UpdateCheckFinished {
                    auto,
                    ok: res.is_ok(),
                });
                wake.wake();
            });
        if spawned.is_err() {
            self.update_ui.in_flight = None;
        }
    }

    pub(crate) fn start_update_install(&mut self) {
        let Some(updater) = self.update_ui.updater.clone() else {
            return;
        };
        if self.update_ui.in_flight.is_some() || self.update_ui.restarting {
            return;
        }
        let snapshot = updater.snapshot();
        self.update_ui.snapshot = Some(snapshot.clone());
        if !snapshot.supported || snapshot.phase != UpdatePhase::Available {
            return;
        }
        if let Some(target) = snapshot.target_version.as_deref()
            && self.ui_state.skipped_update_version.as_deref() == Some(target)
        {
            self.ui_state.skipped_update_version = None;
            self.flush_ui_state();
        }
        self.update_ui.prompt_open = false;
        self.update_ui.in_flight = Some(UpdateInFlight::Install);
        let tx = self.event_tx.clone();
        let wake = self.wake_signal.clone();
        let spawned = std::thread::Builder::new()
            .name("waldo-update-install".to_string())
            .spawn(move || {
                let mut last_wake = Instant::now();
                let mut last_phase = UpdatePhase::Available;
                let _ = updater.install_with_progress(|phase, done, total| {
                    if phase != last_phase
                        || done == total
                        || last_wake.elapsed() >= Duration::from_millis(55)
                    {
                        last_phase = phase;
                        last_wake = Instant::now();
                        let _ = tx.send(RuntimeEvent::UpdateProgress);
                        wake.wake();
                    }
                });
                let _ = tx.send(RuntimeEvent::UpdateInstallFinished);
                wake.wake();
            });
        if spawned.is_err() {
            self.update_ui.in_flight = None;
        }
    }

    pub(crate) fn cancel_update_install(&mut self) {
        if let Some(ref updater) = self.update_ui.updater
            && updater.cancel()
        {
            self.sync_update_snapshot();
        }
    }

    pub(crate) fn start_update_restart(&mut self) {
        let Some(updater) = self.update_ui.updater.clone() else {
            return;
        };
        if self.update_ui.in_flight.is_some() || self.update_ui.restarting {
            return;
        }
        let snapshot = updater.snapshot();
        self.update_ui.snapshot = Some(snapshot.clone());
        if snapshot.phase != UpdatePhase::ReadyToRestart {
            return;
        }
        self.update_ui.prompt_open = false;
        self.update_ui.restarting = true;
        let tx = self.event_tx.clone();
        let wake = self.wake_signal.clone();
        let spawned = std::thread::Builder::new()
            .name("waldo-update-restart".to_string())
            .spawn(move || {
                let res = updater.restart();
                let _ = tx.send(RuntimeEvent::UpdateRestartFinished { ok: res.is_ok() });
                wake.wake();
            });
        if spawned.is_err() {
            self.update_ui.restarting = false;
        }
    }

    fn handle_auto_update_result(&mut self) {
        let Some(ref snap) = self.update_ui.snapshot else {
            return;
        };
        let Some(prompt) =
            update_prompt_content(Some(snap), self.ui_state.skipped_update_version.as_deref())
        else {
            return;
        };
        let version = prompt.version.clone();
        if prompt.ready_to_restart {
            if self.update_ui.notified_ready_version.as_deref() != Some(version.as_str()) {
                self.update_ui.notified_ready_version = Some(version.clone());
                self.update_ui.pending_toast = Some(self.language.fmt_toast_update_ready(&version));
            }
        } else if self.update_ui.notified_version.as_deref() != Some(version.as_str()) {
            self.update_ui.notified_version = Some(version.clone());
            self.update_ui.pending_toast = Some(
                self.language
                    .fmt_toast_update_found(&version, prompt.can_install_in_app),
            );
        }
        if self.update_ui.prompted_version.as_deref() != Some(version.as_str()) {
            self.update_ui.prompted_version = Some(version);
            if self.active_dialog != Some(ActiveDialog::Settings) {
                self.update_ui.prompt_open = true;
            }
        }
    }

    fn handle_post_install_update(&mut self) {
        let Some(ref snap) = self.update_ui.snapshot else {
            return;
        };
        match snap.phase {
            UpdatePhase::ReadyToRestart => {
                if let Some(version) = snap.target_version.as_deref()
                    && self.update_ui.notified_ready_version.as_deref() != Some(version)
                {
                    self.update_ui.notified_ready_version = Some(version.to_owned());
                    self.update_ui.pending_toast =
                        Some(self.language.fmt_toast_update_ready(version));
                }
                if self.active_dialog != Some(ActiveDialog::Settings) {
                    self.update_ui.prompt_open = true;
                }
            }
            UpdatePhase::Failed if self.active_dialog != Some(ActiveDialog::Settings) => {
                let msg = snap
                    .localized_message(self.language)
                    .unwrap_or_else(|| self.language.tr().update_failed_fallback.to_string());
                self.update_ui.pending_toast = Some(msg);
            }
            _ => {}
        }
    }

    pub(crate) fn effective_update_phase(&self) -> Option<UpdatePhase> {
        let snap = self.update_ui.snapshot.as_ref()?;
        Some(match (self.update_ui.in_flight, snap.phase) {
            (
                Some(UpdateInFlight::Check),
                UpdatePhase::Idle | UpdatePhase::Available | UpdatePhase::Failed,
            ) => UpdatePhase::Checking,
            (Some(UpdateInFlight::Install), UpdatePhase::Available) => UpdatePhase::Downloading,
            _ => snap.phase,
        })
    }

    pub(crate) fn header_update_badge(&self) -> Option<UpdateBadgeState> {
        update_badge_state(
            self.update_ui.snapshot.as_ref(),
            self.ui_state.skipped_update_version.as_deref(),
        )
    }

    pub(crate) fn settings_update_nav_badge(&self) -> Option<usize> {
        matches!(
            self.header_update_badge(),
            Some(UpdateBadgeState::Available { .. } | UpdateBadgeState::ReadyToRestart { .. })
        )
        .then_some(1)
    }

    fn spawn_audit_listener(&self) {
        let Some(rt) = &self.runtime else { return };
        let mut rx = self.audit.subscribe();
        let tx = self.event_tx.clone();
        let wake = self.wake_signal.clone();
        rt.spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(entry) => {
                        let _ = tx.send(RuntimeEvent::AuditEntry(Box::new(entry)));
                        wake.wake();
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }

    pub(crate) fn spawn_oauth_listener(&self) {
        let (Some(rt), Some(oauth)) = (&self.runtime, &self.oauth) else {
            return;
        };
        let mut rx = oauth.subscribe();
        let tx = self.event_tx.clone();
        let wake = self.wake_signal.clone();
        rt.spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(()) => {
                        let _ = tx.send(RuntimeEvent::OAuthChanged);
                        wake.wake();
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }

    pub(crate) fn spawn_cluster_listener(&self) {
        let Some(rt) = &self.runtime else {
            return;
        };
        let mut rx = self.cluster.subscribe();
        let tx = self.event_tx.clone();
        let wake = self.wake_signal.clone();
        rt.spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(()) => {
                        let _ = tx.send(RuntimeEvent::ClusterChanged);
                        wake.wake();
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }

    pub(crate) fn start_server(&mut self) {
        if matches!(self.server_status, ServerStatus::Running { .. }) {
            return;
        }
        let mcp_http_enabled = self.config.server.mcp_http_enabled;
        let mcp_stdio_enabled = self.config.server.mcp_stdio_enabled;
        self.dispatcher.set_mcp_http_enabled(mcp_http_enabled);
        self.dispatcher.set_mcp_stdio_enabled(mcp_stdio_enabled);

        if !self.needs_http_listener() {
            self.server_error_is_auth_unready = false;
            self.server_status = ServerStatus::Stopped;
            return;
        }

        self.cluster.set_mcp_auth_ready(
            self.oauth.is_some()
                || self.auth_token.is_some()
                || self.config.server.allow_unauthenticated,
        );
        if mcp_http_enabled
            && self.oauth.is_none()
            && self.auth_token.is_none()
            && !self.config.server.allow_unauthenticated
        {
            let detail = self
                .language
                .fmt_oauth_not_ready_error(self.oauth_init_warning.as_deref());
            self.server_error_is_auth_unready = true;
            self.server_status = ServerStatus::Error(detail);
            return;
        }
        self.server_error_is_auth_unready = false;

        if let Err(err) = self.ensure_runtime() {
            self.server_status = ServerStatus::Error(err.to_string());
            return;
        }

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        self.shutdown_tx = Some(shutdown_tx);

        let state = HttpState {
            dispatcher: self.dispatcher.clone(),
            auth_token: self.auth_token.clone(),
            oauth: self.oauth.clone(),
            security_mode: self.config.security.mode,
            sessions: self.sessions.clone(),
        };
        let bind = self.config.server.bind.clone();
        let split_cluster_bind = self
            .config
            .cluster
            .cluster_bind
            .as_deref()
            .map(str::trim)
            .filter(|b| !b.is_empty() && (!mcp_http_enabled || *b != bind.trim()))
            .map(String::from);
        let cluster = self.cluster.clone();
        let cluster_enabled = self.config.cluster.enabled;
        let tx = self.event_tx.clone();
        let wake = self.wake_signal.clone();

        self.server_generation = self.server_generation.wrapping_add(1);
        let generation = self.server_generation;
        self.server_status = ServerStatus::Running {
            started_at: Utc::now(),
        };

        if let Some(rt) = &self.runtime {
            rt.spawn(async move {
                let res = if !mcp_http_enabled {
                    let c_bind = split_cluster_bind.unwrap_or(bind);
                    serve_cluster_http_with_shutdown(&c_bind, cluster, async move {
                        let _ = shutdown_rx.await;
                    })
                    .await
                } else if let Some(c_bind) = split_cluster_bind.filter(|_| cluster_enabled) {
                    let (stop_tx, mut stop_rx1) = tokio::sync::watch::channel(false);
                    let mut stop_rx2 = stop_rx1.clone();
                    tokio::spawn(async move {
                        let _ = shutdown_rx.await;
                        let _ = stop_tx.send(true);
                    });
                    let mcp_fut = serve_mcp_only_http_with_shutdown(&bind, state, async move {
                        let _ = stop_rx1.changed().await;
                    });
                    let cluster_fut =
                        serve_cluster_http_with_shutdown(&c_bind, cluster, async move {
                            let _ = stop_rx2.changed().await;
                        });
                    tokio::try_join!(mcp_fut, cluster_fut).map(|_| ())
                } else {
                    serve_http_with_shutdown(&bind, state, async move {
                        let _ = shutdown_rx.await;
                    })
                    .await
                };
                let next_status = match res {
                    Ok(()) => ServerStatus::Stopped,
                    Err(err) => ServerStatus::Error(err.to_string()),
                };
                let _ = tx.send(RuntimeEvent::ServerStatusChanged {
                    generation,
                    status: next_status,
                });
                wake.wake();
            });
        }
    }

    pub(crate) fn stop_server(&mut self) {
        self.server_generation = self.server_generation.wrapping_add(1);
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.cluster.set_inbound_tunnel_mounted(false);
        self.server_error_is_auth_unready = false;
        self.server_status = ServerStatus::Stopped;
    }

    pub(crate) fn restart_server(&mut self) {
        let was_running = matches!(self.server_status, ServerStatus::Running { .. });
        self.stop_server();
        if was_running {
            self.start_server();
        }
    }

    fn reload_workspaces_and_persist(&mut self) -> Result<(), String> {
        self.config.sync_legacy_security_from_workspaces();
        self.registry
            .reload_from_config(&self.config)
            .map_err(|e| e.to_string())?;
        let guard =
            Arc::new(SecurityGuard::from_config(&self.config.security).map_err(|e| e.to_string())?);
        self.allowed_roots = guard.allowed_roots().to_vec();
        self.security = guard;
        let tools = self.dispatcher.tool_names();
        if let Some(ref svc) = self.oauth {
            svc.set_security_posture(self.registry.security_mode(), tools.clone());
        }
        self.enabled_tools = tools;
        self.persist_config().map_err(|e| e.to_string())?;
        self.refresh_cluster_snapshot();
        self.sync_settings_draft();
        Ok(())
    }

    pub(crate) fn apply_security_mode(&mut self, mode: SecurityMode) {
        self.config.ensure_workspaces_populated();
        self.config.security.mode = mode;
        for ws in &mut self.config.workspaces {
            ws.mode = mode;
        }
        let _ = self.reload_workspaces_and_persist();
    }

    pub(crate) fn toggle_client_workspace_access(
        &mut self,
        client_id: &str,
        ws_id: &str,
    ) -> Result<(), ()> {
        if !self.cluster_snapshot.peers.is_empty() {
            return self.toggle_client_qualified_workspace_access(client_id, "local", ws_id);
        }
        self.config.ensure_workspaces_populated();
        let all_ids: Vec<String> = self
            .config
            .workspaces
            .iter()
            .map(|w| w.id.clone())
            .collect();
        if all_ids.len() <= 1 {
            self.config.client_workspaces.remove(client_id);
            let _ = self.reload_workspaces_and_persist();
            self.sync_client_policy_to_mesh(client_id);
            return Ok(());
        }

        let mut current: Vec<String> = self
            .config
            .client_workspaces
            .get(client_id)
            .cloned()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| all_ids.clone());

        if let Some(pos) = current.iter().position(|id| id == ws_id) {
            if current.len() <= 1 {
                return Err(());
            }
            current.remove(pos);
        } else {
            current.push(ws_id.to_string());
        }

        let ordered: Vec<String> = all_ids
            .iter()
            .filter(|id| current.contains(id))
            .cloned()
            .collect();
        if ordered.len() == all_ids.len() {
            self.config.client_workspaces.remove(client_id);
        } else {
            self.config
                .client_workspaces
                .insert(client_id.to_string(), ordered);
        }
        let _ = self.reload_workspaces_and_persist();
        self.sync_client_policy_to_mesh(client_id);
        Ok(())
    }

    pub(crate) fn grant_all_workspaces_to_client(&mut self, client_id: &str) -> bool {
        if self.config.client_workspaces.remove(client_id).is_some() {
            let _ = self.reload_workspaces_and_persist();
            self.sync_client_policy_to_mesh(client_id);
            true
        } else {
            false
        }
    }

    pub(crate) fn add_or_update_workspace_from_form(&mut self) -> Result<(String, bool), String> {
        let tr = self.language.tr();
        let raw_path = self.workspace_form.path_input.trim();
        if raw_path.is_empty() {
            return Err(tr.err_ws_path_empty.to_string());
        }
        if let Some(hub) = self.workspace_remote_hub.clone() {
            let resolved_alias = {
                let alias = self.workspace_form.alias_input.trim();
                if alias.is_empty() {
                    default_workspace_alias(PathBuf::from(raw_path).as_path())
                } else {
                    alias.to_string()
                }
            };
            self.dispatch_remote_hub_action(
                hub.upstream_id,
                RemoteAdminAction::CreateWorkspace {
                    path: raw_path.to_string(),
                    alias: Some(resolved_alias.clone()),
                    mode: self.workspace_form.mode,
                    require_git_repo_for_write: self.workspace_form.require_git_repo_for_write,
                },
            );
            self.workspace_remote_hub = None;
            return Ok((resolved_alias, false));
        }
        let expanded = expand_tilde_path(raw_path);
        let canonical = clean_canonicalize(&expanded)
            .map_err(|e| format!("{}: {} ({e})", tr.err_ws_path_empty, expanded.display()))?;
        if !canonical.is_dir() {
            return Err(format!("{}: {}", tr.err_ws_path_empty, canonical.display()));
        }

        self.config.ensure_workspaces_populated();
        let editing_id = self.workspace_form.editing_id.clone();
        let is_duplicate = self.config.workspaces.iter().any(|w| {
            editing_id.as_deref() != Some(w.id.as_str())
                && clean_canonicalize(&w.path).unwrap_or_else(|_| w.path.clone()) == canonical
        });
        if is_duplicate {
            return Err(tr.err_ws_path_duplicate.to_string());
        }

        let resolved_alias = {
            let trimmed = self.workspace_form.alias_input.trim();
            if trimmed.is_empty() {
                default_workspace_alias(&canonical)
            } else {
                trimmed.to_string()
            }
        };

        let is_edit = if let Some(ref edit_id) = editing_id
            && let Some(existing) = self.config.workspaces.iter_mut().find(|w| &w.id == edit_id)
        {
            existing.path = canonical;
            existing.alias = resolved_alias.clone();
            existing.mode = self.workspace_form.mode;
            existing.require_git_repo_for_write = self.workspace_form.require_git_repo_for_write;
            true
        } else {
            let mut used_ids: HashSet<String> = self
                .config
                .workspaces
                .iter()
                .map(|w| w.id.clone())
                .collect();
            let profile = WorkspaceProfile::new(
                canonical,
                Some(resolved_alias.clone()),
                self.workspace_form.mode,
                self.workspace_form.require_git_repo_for_write,
                &mut used_ids,
            );
            self.config.workspaces.push(profile);
            false
        };

        self.reload_workspaces_and_persist()?;
        Ok((resolved_alias, is_edit))
    }

    pub(crate) fn quick_add_workspace_folders(&mut self, folders: Vec<PathBuf>) -> Option<String> {
        if folders.is_empty() {
            return None;
        }
        self.config.ensure_workspaces_populated();
        let mut used_ids: HashSet<String> = self
            .config
            .workspaces
            .iter()
            .map(|w| w.id.clone())
            .collect();
        let mut last_added_alias = None;

        for folder in folders {
            let Ok(canonical) = clean_canonicalize(&folder) else {
                continue;
            };
            if !canonical.is_dir() {
                continue;
            }
            let exists = self.config.workspaces.iter().any(|w| {
                clean_canonicalize(&w.path).unwrap_or_else(|_| w.path.clone()) == canonical
            });
            if exists {
                continue;
            }
            let profile = WorkspaceProfile::new(
                canonical,
                None,
                SecurityMode::WorkspaceWrite,
                true,
                &mut used_ids,
            );
            last_added_alias = Some(profile.alias.clone());
            self.config.workspaces.push(profile);
        }

        if last_added_alias.is_some() {
            let _ = self.reload_workspaces_and_persist();
        }
        last_added_alias
    }

    pub(crate) fn remove_workspace_and_persist(&mut self, ws_id: &str) -> Option<String> {
        self.config.ensure_workspaces_populated();
        if self.config.workspaces.len() <= 1 {
            return None;
        }
        let prev_policies = self.config.client_workspaces.clone();
        let idx = self.config.workspaces.iter().position(|w| w.id == ws_id)?;
        let removed = self.config.workspaces.remove(idx);
        let _ = self.reload_workspaces_and_persist();
        for (cid, prev_list) in prev_policies {
            if self.config.client_workspaces.get(&cid) != Some(&prev_list) {
                self.sync_client_policy_to_mesh(&cid);
            }
        }
        Some(removed.alias)
    }

    pub(crate) fn remove_remote_workspace_and_dispatch(
        &mut self,
        target: PendingRemoteWorkspaceRemoval,
    ) {
        self.registry
            .clear_bindings_for_remote_workspace(&target.node_id, &target.ws_id);

        let mut affected_clients = Vec::new();
        for (cid, entries) in &mut self.config.client_workspaces {
            if entries.len() <= 1 {
                continue;
            }
            let before = entries.len();
            entries.retain(|entry| {
                let Some((node_part, ws_part)) = entry.split_once('/') else {
                    return true;
                };
                let np = node_part.trim();
                let wp = ws_part.trim();
                let node_matches = np.eq_ignore_ascii_case(&target.node_id)
                    || (!target.node_alias.is_empty()
                        && np.eq_ignore_ascii_case(&target.node_alias));
                let ws_matches = wp.eq_ignore_ascii_case(&target.ws_id)
                    || (!target.ws_alias.is_empty() && wp.eq_ignore_ascii_case(&target.ws_alias));
                !(node_matches && ws_matches)
            });
            if entries.len() != before && !affected_clients.contains(cid) {
                affected_clients.push(cid.clone());
            }
        }
        if !affected_clients.is_empty() {
            let _ = self.reload_workspaces_and_persist();
            for cid in affected_clients {
                self.sync_client_policy_to_mesh(&cid);
            }
        }

        self.dispatch_remote_hub_action(
            target.admin_route_id,
            RemoteAdminAction::RemoveWorkspace {
                workspace_id: target.ws_id,
            },
        );
    }

    pub(crate) fn open_local_node_alias_editor(&mut self) {
        self.node_alias_form = NodeAliasEditorForm {
            target_node_id: None,
            admin_route_id: None,
            display_node_id: self.config.cluster.node_id.clone(),
            current_alias: self.config.cluster.node_alias.clone(),
            pubkey_fp: self.cluster_snapshot.local_pubkey_fp.clone(),
            alias_input: self.config.cluster.node_alias.clone(),
            error: None,
        };
        self.open_dialog(ActiveDialog::NodeAliasEditor);
    }

    pub(crate) fn open_peer_node_alias_editor(
        &mut self,
        target_key: String,
        display_node_id: String,
        admin_route_id: Option<String>,
        current_alias: String,
        pubkey_fp: String,
    ) {
        self.node_alias_form = NodeAliasEditorForm {
            target_node_id: Some(target_key),
            admin_route_id,
            display_node_id,
            current_alias: current_alias.clone(),
            pubkey_fp,
            alias_input: current_alias,
            error: None,
        };
        self.open_dialog(ActiveDialog::NodeAliasEditor);
    }

    pub(crate) fn submit_node_alias_form(&mut self) -> Result<String, String> {
        let tr = self.language.tr();
        let raw = self.node_alias_form.alias_input.trim();
        if raw.is_empty() {
            return Err(tr.err_node_alias_empty.to_string());
        }
        let next_alias =
            validate_node_alias(raw).map_err(|_| tr.err_node_alias_invalid.to_string())?;

        if let Some(target_key) = self.node_alias_form.target_node_id.clone() {
            let prev_alias = self.node_alias_form.current_alias.clone();
            let _ = self.cluster.set_peer_alias(&target_key, &next_alias);
            self.config.cluster.upstreams = self.cluster.export_upstreams();
            let affected =
                rewrite_node_alias_in_client_policies(&mut self.config, &prev_alias, &next_alias);
            let _ = self.registry.reload_from_config(&self.config);
            let _ = self.persist_config();
            let _ = self.persist_secrets();
            self.refresh_cluster_snapshot();
            for cid in affected {
                self.sync_client_policy_to_mesh(&cid);
            }
            if self.config.cluster.management_enabled
                && let Some(route_id) = self.node_alias_form.admin_route_id.clone()
                && prev_alias != next_alias
            {
                self.dispatch_remote_hub_action(
                    route_id,
                    RemoteAdminAction::SetNodeAlias {
                        alias: next_alias.clone(),
                    },
                );
            }
        } else {
            let prev_alias = self.config.cluster.node_alias.clone();
            self.config.cluster.node_alias = next_alias.clone();
            let affected =
                rewrite_node_alias_in_client_policies(&mut self.config, &prev_alias, &next_alias);
            let _ = self.registry.reload_from_config(&self.config);
            if let Some(ref svc) = self.oauth {
                svc.set_client_mcp_node_policy(
                    &self.config.cluster.node_id,
                    &self.config.cluster.node_alias,
                    &self.config.client_mcp_nodes,
                );
            }
            let _ = self.persist_config();
            self.refresh_cluster_snapshot();
            for cid in affected {
                self.sync_client_policy_to_mesh(&cid);
            }
        }
        Ok(next_alias)
    }

    fn resolve_entry_node_identity(&self, entry: &AuditEntry) -> (String, Option<String>) {
        resolve_entry_node_identity_against(
            entry,
            &self.config.cluster.node_id,
            &self.config.cluster.node_alias,
            &self.cluster_snapshot.peers,
        )
    }

    pub(crate) fn push_log_entry(&mut self, entry: AuditEntry) {
        self.local_raw_logs.push_front(entry.clone());
        while self.local_raw_logs.len() > MAX_IN_MEMORY_LOGS {
            self.local_raw_logs.pop_back();
        }
        if self.remote_raw_logs.is_empty() {
            let (eff_nid, alias_opt) = self.resolve_entry_node_identity(&entry);
            let item = Arc::new(CachedLogItem::from_entry_with_node(
                entry,
                eff_nid,
                alias_opt.as_deref(),
            ));
            if item.is_blocked {
                self.blocked_log_count += 1;
            }
            self.logs.push_front(item);
            while self.logs.len() > MAX_IN_MEMORY_LOGS {
                if let Some(evicted) = self.logs.pop_back()
                    && evicted.is_blocked
                {
                    self.blocked_log_count = self.blocked_log_count.saturating_sub(1);
                }
            }
            self.logs_revision = self.logs_revision.wrapping_add(1);
        } else {
            self.rebuild_merged_logs();
        }
    }

    fn rebuild_merged_logs(&mut self) {
        let cap = MAX_IN_MEMORY_LOGS * 2;
        let mut combined: Vec<CandidateAuditRecord> =
            Vec::with_capacity(self.local_raw_logs.len() + self.remote_raw_logs.len());

        for entry in &self.local_raw_logs {
            let (eff_nid, alias_opt) = self.resolve_entry_node_identity(entry);
            let ts = DateTime::parse_from_rfc3339(&entry.timestamp)
                .ok()
                .map(|dt| dt.with_timezone(&Utc));
            combined.push(CandidateAuditRecord {
                entry: entry.clone(),
                effective_node_id: eff_nid,
                node_alias: alias_opt,
                parsed_utc: ts,
            });
        }
        for entry in &self.remote_raw_logs {
            let (eff_nid, alias_opt) = self.resolve_entry_node_identity(entry);
            let ts = DateTime::parse_from_rfc3339(&entry.timestamp)
                .ok()
                .map(|dt| dt.with_timezone(&Utc));
            combined.push(CandidateAuditRecord {
                entry: entry.clone(),
                effective_node_id: eff_nid,
                node_alias: alias_opt,
                parsed_utc: ts,
            });
        }

        // Sort newest-first; tie-break non-hop originating client records ahead of relayed worker-hop copies.
        combined.sort_by(|a, b| {
            let ts_cmp = match (&b.parsed_utc, &a.parsed_utc) {
                (Some(tb), Some(ta)) => tb.cmp(ta),
                _ => b.entry.timestamp.cmp(&a.entry.timestamp),
            };
            ts_cmp.then_with(|| {
                let a_is_hop = a
                    .entry
                    .client_id
                    .as_deref()
                    .is_some_and(is_relayed_hop_client_id);
                let b_is_hop = b
                    .entry
                    .client_id
                    .as_deref()
                    .is_some_and(is_relayed_hop_client_id);
                a_is_hop.cmp(&b_is_hop)
            })
        });

        let mut non_peer_origins: Vec<NonPeerAuditOrigin> = combined
            .iter()
            .filter(|rec| {
                !rec.entry
                    .client_id
                    .as_deref()
                    .is_some_and(is_relayed_hop_client_id)
            })
            .filter_map(|rec| {
                let corr = rec
                    .entry
                    .session_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        rec.entry
                            .task_id
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })?;
                Some(NonPeerAuditOrigin {
                    node_id_lower: rec.effective_node_id.to_ascii_lowercase(),
                    session_id: corr.to_string(),
                    tool: rec.entry.tool.clone(),
                    status: rec.entry.status.clone(),
                    action_fp: audit_action_target_fingerprint(&rec.entry),
                    parsed_utc: rec.parsed_utc,
                    consumed: false,
                })
            })
            .collect();

        let mut deduped: Vec<Arc<CachedLogItem>> = Vec::with_capacity(combined.len().min(cap));
        let mut exact_seen: HashSet<(String, String, String, String, String, String)> =
            HashSet::new();

        for rec in combined {
            let entry = rec.entry;
            let eff_nid = rec.effective_node_id;
            let alias_opt = rec.node_alias;
            let parsed_ts = rec.parsed_utc;
            let client_str = entry.client_id.as_deref().unwrap_or("");
            let corr_str = entry
                .session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    entry
                        .task_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or("");
            let eff_nid_lower = eff_nid.to_ascii_lowercase();
            let action_fp = audit_action_target_fingerprint(&entry);

            // 1. Exact duplicate guard across local & remote reloads
            let exact_key = (
                entry.timestamp.clone(),
                corr_str.to_string(),
                client_str.to_string(),
                eff_nid_lower.clone(),
                entry.tool.clone(),
                action_fp.clone(),
            );
            if !exact_seen.insert(exact_key) {
                continue;
            }

            // 2. Order-independent 1-to-1 relayed worker-hop deduplication (resilient to +-5s NTP clock skew):
            // covers `peer:<alias>`, `<cid>@peer:<alias>`, `gw:<alias>`, and `<cid>@gw:<alias>` worker records
            // across both stateful `session_id` and stateless `task_id` subagent calls.
            if is_relayed_hop_client_id(client_str)
                && !corr_str.is_empty()
                && let Some(orig) = non_peer_origins.iter_mut().find(|orig| {
                    !orig.consumed
                        && orig.node_id_lower == eff_nid_lower
                        && orig.session_id == corr_str
                        && orig.tool == entry.tool
                        && orig.status == entry.status
                        && orig.action_fp == action_fp
                        && match (orig.parsed_utc, parsed_ts) {
                            (Some(t1), Some(t2)) => (t1 - t2).num_seconds().abs() <= 5,
                            _ => true,
                        }
                })
            {
                orig.consumed = true;
                continue;
            }

            deduped.push(Arc::new(CachedLogItem::from_entry_with_node(
                entry,
                eff_nid,
                alias_opt.as_deref(),
            )));
            if deduped.len() >= cap {
                break;
            }
        }

        self.logs.clear();
        self.blocked_log_count = 0;
        for item in deduped {
            if item.is_blocked {
                self.blocked_log_count += 1;
            }
            self.logs.push_back(item);
        }
        self.logs_revision = self.logs_revision.wrapping_add(1);
    }

    pub(crate) fn merge_cross_node_logs(
        &mut self,
        local_entries: Option<Vec<AuditEntry>>,
        remote_entries: Vec<AuditEntry>,
        legacy_peers: HashSet<String>,
    ) {
        if let Some(disk_entries) = local_entries {
            // Retain any live in-memory `AuditEntry` events that arrived while the background disk/network
            // reload was in flight and were not yet present in the disk snapshot.
            let disk_keys: HashSet<(String, String, String)> = disk_entries
                .iter()
                .map(|e| {
                    (
                        e.timestamp.clone(),
                        e.session_id.clone().unwrap_or_default(),
                        e.tool.clone(),
                    )
                })
                .collect();
            let newest_disk_ts = disk_entries.first().map(|e| e.timestamp.as_str());
            let mut merged_local: VecDeque<AuditEntry> =
                VecDeque::with_capacity(disk_entries.len().min(MAX_IN_MEMORY_LOGS) + 8);
            for live in &self.local_raw_logs {
                let key = (
                    live.timestamp.clone(),
                    live.session_id.clone().unwrap_or_default(),
                    live.tool.clone(),
                );
                if !disk_keys.contains(&key)
                    && newest_disk_ts.is_none_or(|ts| live.timestamp.as_str() >= ts)
                {
                    merged_local.push_back(live.clone());
                }
            }
            for entry in disk_entries {
                if merged_local.len() >= MAX_IN_MEMORY_LOGS {
                    break;
                }
                merged_local.push_back(entry);
            }
            self.local_raw_logs = merged_local;
        }
        self.remote_raw_logs = remote_entries;
        self.legacy_audit_peers = legacy_peers;
        self.rebuild_merged_logs();
    }

    pub(crate) fn inspect_log_entry(&mut self, entry: &AuditEntry) {
        let (_, alias_opt) = self.resolve_entry_node_identity(entry);
        self.inspected_log = Some(InspectedLogCache::from_entry_with_node(
            entry.clone(),
            alias_opt.as_deref(),
            self.language,
        ));
    }

    pub(crate) fn drain_events(&mut self) -> bool {
        let mut any = false;
        while let Ok(ev) = self.event_rx.try_recv() {
            any = true;
            match ev {
                RuntimeEvent::AuditEntry(entry) => {
                    self.push_log_entry(*entry);
                }
                RuntimeEvent::CrossNodeLogsReloaded {
                    local_entries,
                    remote_entries,
                    legacy_peers,
                    manual,
                } => {
                    self.remote_logs_syncing = false;
                    self.last_remote_logs_sync_at = Some(Instant::now());
                    self.merge_cross_node_logs(local_entries, remote_entries, legacy_peers);
                    if manual {
                        let (scoped_total, _) = self.scoped_log_counts();
                        self.show_toast(self.language.fmt_synced_logs_toast(scoped_total));
                    }
                }
                RuntimeEvent::OAuthChanged => {
                    self.refresh_oauth_snapshot();
                    self.schedule_secrets_persist();
                }
                RuntimeEvent::ClusterChanged => {
                    self.refresh_cluster_snapshot();
                }
                RuntimeEvent::LanKnockFinished(res) => match res {
                    Ok(()) => {
                        self.show_toast(self.language.tr().nodes_lan_toast_knocked);
                    }
                    Err(err) => {
                        self.show_toast(err);
                    }
                },
                RuntimeEvent::RemoteAdminFinished(res) => match res {
                    Ok((_, Some(invite_uri))) => {
                        self.pending_clipboard_text = Some(invite_uri);
                        self.show_toast(self.language.tr().nodes_toast_remote_invite_copied);
                    }
                    Ok((msg, None)) => {
                        if !msg.starts_with("Updated node alias")
                            && !msg.starts_with("Removed workspace")
                            && !msg.starts_with("Removed ")
                            && !msg.starts_with("Cleared ")
                        {
                            self.show_toast(self.language.tr().nodes_toast_remote_action_sent);
                        }
                    }
                    Err(err) => {
                        let is_legacy_silent_op = err.contains("unknown variant")
                            && (err.contains("set_node_alias")
                                || err.contains("remove_tasks")
                                || err.contains("clear_finished_tasks"));
                        let is_legacy_malformed_task_op = err
                            .contains("Malformed RemoteAdminAction")
                            && (err.contains("remove_tasks")
                                || err.contains("clear_finished_tasks"));
                        if !is_legacy_silent_op && !is_legacy_malformed_task_op {
                            self.show_toast(err);
                        }
                    }
                },
                RuntimeEvent::PeerUpgradeFinished {
                    node_id,
                    node_alias,
                    from_version,
                    result,
                } => {
                    let key = node_id.to_ascii_lowercase();
                    match result {
                        Ok(msg) => {
                            if msg.contains("restarting") {
                                if let Some(entry) = self.peer_upgrades.get_mut(&key) {
                                    if let Some(actual_ver) = parse_upgraded_target_version(&msg) {
                                        entry.target_version = actual_ver;
                                    }
                                    entry.phase = PeerUpgradePhase::Restarting {
                                        started_at: Instant::now(),
                                    };
                                }
                            } else {
                                self.peer_upgrades.remove(&key);
                            }
                            self.show_toast(
                                self.language.fmt_toast_node_upgraded(&node_alias, &msg),
                            );
                        }
                        Err(err) => {
                            self.peer_upgrades.remove(&key);
                            let is_legacy = err.contains("Malformed RemoteAdminAction")
                                && err.contains("update_node");
                            let toast = if is_legacy {
                                self.language
                                    .fmt_toast_node_upgrade_legacy(&node_alias, &from_version)
                            } else {
                                self.language.fmt_toast_node_upgraded(&node_alias, &err)
                            };
                            self.show_toast(toast);
                        }
                    }
                }
                RuntimeEvent::MeshOAuthSyncErrors(errs) => {
                    if let Some(first) = errs.first() {
                        self.show_toast(first.clone());
                    }
                }
                RuntimeEvent::ServerStatusChanged { generation, status } => {
                    if generation == self.server_generation {
                        self.server_error_is_auth_unready = false;
                        self.server_status = status;
                    }
                }
                RuntimeEvent::UpdaterInitialized(updater) => {
                    self.update_ui.updater = Some(updater);
                    self.sync_update_snapshot();
                    self.schedule_auto_update_loop();
                }
                RuntimeEvent::AutoUpdateTick { generation } => {
                    if generation == self.update_ui.auto_loop_generation
                        && self.ui_state.auto_check_updates
                    {
                        self.start_update_check(true);
                    }
                }
                RuntimeEvent::UpdateProgress => {
                    self.sync_update_snapshot();
                }
                RuntimeEvent::UpdateCheckFinished { auto, ok } => {
                    self.update_ui.in_flight = None;
                    self.sync_update_snapshot();
                    if auto {
                        if ok {
                            self.handle_auto_update_result();
                        }
                    } else if let Some(target) = self
                        .update_ui
                        .snapshot
                        .as_ref()
                        .and_then(|snap| snap.target_version.as_deref())
                        && self.ui_state.skipped_update_version.as_deref() == Some(target)
                    {
                        self.ui_state.skipped_update_version = None;
                        self.flush_ui_state();
                    }
                }
                RuntimeEvent::UpdateInstallFinished => {
                    self.update_ui.in_flight = None;
                    self.sync_update_snapshot();
                    self.handle_post_install_update();
                }
                RuntimeEvent::UpdateRestartFinished { ok } => {
                    self.update_ui.restarting = false;
                    self.sync_update_snapshot();
                    if ok {
                        self.update_ui.quit_for_restart = true;
                    }
                }
            }
        }
        any
    }

    pub(crate) fn maybe_tick_pending_oauth_snapshot_internal(&mut self) {
        let needs_snap = match (&self.oauth, &self.oauth_snapshot, self.last_oauth_snap_at) {
            (None, _, _) => false,
            (Some(_), None, _) => true,
            (Some(_), Some(s), Some(at)) if !s.pending_consents.is_empty() => {
                at.elapsed() >= Duration::from_secs(1)
            }
            _ => false,
        };
        if needs_snap {
            self.refresh_oauth_snapshot();
        }
    }

    pub(crate) fn refresh_oauth_snapshot(&mut self) {
        self.oauth_snapshot = self.oauth.as_ref().map(|svc| Arc::new(svc.snapshot()));
        self.last_oauth_snap_at = self.oauth_snapshot.is_some().then(Instant::now);
        if let Some(snap) = &self.oauth_snapshot {
            if let Some(first) = snap.pending_consents.first() {
                if self.last_alerted_nonce.as_deref() != Some(first.nonce.as_str()) {
                    self.last_alerted_nonce = Some(first.nonce.clone());
                    self.dismissed_consent_nonce = None;
                    self.pending_window_wakeup = true;
                }
                if let Some(ref inspecting) = self.inspecting_consent_nonce
                    && !snap.pending_consents.iter().any(|p| &p.nonce == inspecting)
                {
                    self.inspecting_consent_nonce = None;
                }
            } else {
                self.last_alerted_nonce = None;
                self.dismissed_consent_nonce = None;
                self.inspecting_consent_nonce = None;
            }
        }
    }

    pub(crate) fn refresh_cluster_snapshot(&mut self) {
        let cluster_config = self.cluster.config_snapshot();
        let mcp_http_changed =
            self.config.server.mcp_http_enabled != cluster_config.server.mcp_http_enabled;
        let workspaces_changed = self.config.workspaces != cluster_config.workspaces;
        self.config = cluster_config;
        self.dispatcher
            .set_mcp_http_enabled(self.config.server.mcp_http_enabled);
        self.dispatcher
            .set_mcp_stdio_enabled(self.config.server.mcp_stdio_enabled);
        if let Some(ref svc) = self.oauth {
            svc.set_client_mcp_node_policy(
                &self.config.cluster.node_id,
                &self.config.cluster.node_alias,
                &self.config.client_mcp_nodes,
            );
        }
        self.refresh_oauth_snapshot();
        if workspaces_changed {
            self.enabled_tools = self.config.effective_enabled_tools();
            if let Ok(security) = SecurityGuard::from_config(&self.config.security) {
                self.allowed_roots = security.allowed_roots().to_vec();
                self.security = Arc::new(security);
            }
        }
        let snap = Arc::new(self.cluster.snapshot());
        self.last_cluster_snap_at = Instant::now();

        if let Some(first) = snap.pending_airlocks.first() {
            if self.last_alerted_airlock_id.as_deref() != Some(first.pairing_id.as_str()) {
                self.last_alerted_airlock_id = Some(first.pairing_id.clone());
                self.inspecting_airlock_id = Some(first.pairing_id.clone());
                self.airlock_ceiling = SecurityMode::WorkspaceWrite;
                self.pending_window_wakeup = true;
                if self.active_dialog.is_none() {
                    self.active_dialog = Some(ActiveDialog::NodeAirlock);
                }
            }
            if let Some(ref current_id) = self.inspecting_airlock_id
                && !snap
                    .pending_airlocks
                    .iter()
                    .any(|p| &p.pairing_id == current_id)
            {
                self.inspecting_airlock_id = Some(first.pairing_id.clone());
            }
        } else {
            self.last_alerted_airlock_id = None;
            self.inspecting_airlock_id = None;
            if self.active_dialog == Some(ActiveDialog::NodeAirlock) {
                self.active_dialog = None;
            }
        }

        let next_trusted = self.cluster.export_trusted_workers();
        let next_revoked = self.cluster.export_revoked_peer_pubkeys();
        if self.secrets.trusted_workers != next_trusted
            || self.secrets.revoked_peer_pubkeys != next_revoked
        {
            self.secrets.trusted_workers = next_trusted;
            self.secrets.revoked_peer_pubkeys = next_revoked;
            self.schedule_secrets_persist();
        }
        if self.oauth.is_none() {
            let next_fb_clients = self.cluster.export_fallback_oauth_clients();
            if self.secrets.oauth_clients != next_fb_clients {
                self.secrets.oauth_clients = next_fb_clients;
            }
        }

        if self.cluster.persist_live_cluster_routing() {
            let synced_cfg = self.cluster.config_snapshot();
            self.config.cluster.worker_ceilings = synced_cfg.cluster.worker_ceilings;
            self.config.cluster.upstreams = synced_cfg.cluster.upstreams;
        }

        let remote_pending_key = snap.managed_hubs.iter().find_map(|h| {
            h.pending_oauth_consents
                .first()
                .map(|p| format!("oauth:{}:{}", h.upstream_id, p.nonce))
                .or_else(|| {
                    h.pending_airlocks
                        .first()
                        .map(|a| format!("airlock:{}:{}", h.upstream_id, a.pairing_id))
                })
        });
        if let Some(ref key) = remote_pending_key {
            if self.last_alerted_remote_pending_key.as_ref() != Some(key) {
                self.last_alerted_remote_pending_key = Some(key.clone());
                self.pending_window_wakeup = true;
            }
        } else {
            self.last_alerted_remote_pending_key = None;
        }

        self.cluster_snapshot = snap;
        self.reconcile_peer_upgrade_trackers();
        if !self.cluster_snapshot.peers.is_empty() {
            if let AuditNodeScope::Peer(ref selected_nid) = self.log_node_scope
                && !self
                    .cluster_snapshot
                    .peers
                    .iter()
                    .any(|p| p.node_id.eq_ignore_ascii_case(selected_nid))
            {
                self.log_node_scope = AuditNodeScope::All;
            }
            if let AuditNodeScope::Peer(ref selected_nid) = self.task_node_scope
                && !self
                    .cluster_snapshot
                    .peers
                    .iter()
                    .any(|p| p.node_id.eq_ignore_ascii_case(selected_nid))
            {
                self.task_node_scope = AuditNodeScope::All;
            }
        }
        if mcp_http_changed {
            if matches!(self.server_status, ServerStatus::Running { .. }) {
                self.restart_server();
            } else if self.config.server.mcp_http_enabled {
                self.start_server();
            }
        }
    }

    pub(crate) fn total_nodes_tab_pending_count(&self) -> usize {
        let local = self.cluster_snapshot.pending_airlocks.len()
            + self.cluster_snapshot.pending_lan_knocks.len();
        let local_nid = self.config.cluster.node_id.as_str();
        let remote: usize = self
            .cluster_snapshot
            .peer_hub_snapshots
            .iter()
            .filter(|h| !h.hub_node_id.eq_ignore_ascii_case(local_nid))
            .map(|h| h.pending_airlocks.len() + h.pending_oauth_consents.len())
            .sum();
        local + remote
    }

    pub(crate) fn total_mesh_active_task_count(&self) -> usize {
        let local = if self.dismissed_task_ids.is_empty() {
            self.registry.active_task_count()
        } else {
            self.registry
                .tasks_snapshot()
                .into_iter()
                .filter(|t| {
                    t.status == crate::tools::tasks::TaskStatus::Active
                        && !self.dismissed_task_ids.contains(&t.task_id)
                })
                .count()
        };
        let local_nid = self.config.cluster.node_id.as_str();
        let online_peer_ids: HashSet<&str> = self
            .cluster_snapshot
            .peers
            .iter()
            .filter(|p| p.online)
            .map(|p| p.node_id.as_str())
            .collect();
        let remote: usize = self
            .cluster_snapshot
            .peer_hub_snapshots
            .iter()
            .filter(|h| {
                !h.hub_node_id.eq_ignore_ascii_case(local_nid)
                    && online_peer_ids
                        .iter()
                        .any(|id| id.eq_ignore_ascii_case(&h.hub_node_id))
            })
            .map(|h| {
                h.tracked_tasks
                    .iter()
                    .filter(|t| {
                        t.status == crate::tools::tasks::TaskStatus::Active
                            && !self.dismissed_task_ids.contains(&t.task_id)
                    })
                    .count()
            })
            .sum();
        local + remote
    }

    pub(crate) fn toggle_mcp_http_feature(&mut self) {
        self.config.server.mcp_http_enabled = !self.config.server.mcp_http_enabled;
        self.dispatcher
            .set_mcp_http_enabled(self.config.server.mcp_http_enabled);
        self.auth_token = self
            .config
            .resolve_auth_token_with_store(Some(&self.secrets))
            .ok()
            .flatten();
        {
            let _enter = self.runtime.as_ref().map(|rt| rt.enter());
            self.cluster.reload_config(&self.config);
        }
        let _ = self.persist_config();
        self.refresh_cluster_snapshot();
        if self.config.server.mcp_http_enabled {
            if matches!(self.server_status, ServerStatus::Running { .. }) {
                self.restart_server();
            } else {
                self.start_server();
            }
        } else if self.needs_http_listener() {
            if matches!(self.server_status, ServerStatus::Running { .. }) {
                self.restart_server();
            } else if matches!(self.server_status, ServerStatus::Error(_)) {
                self.start_server();
            }
        } else {
            self.stop_server();
        }
    }

    pub(crate) fn toggle_mcp_stdio_feature(&mut self) {
        self.config.server.mcp_stdio_enabled = !self.config.server.mcp_stdio_enabled;
        self.dispatcher
            .set_mcp_stdio_enabled(self.config.server.mcp_stdio_enabled);
        {
            let _enter = self.runtime.as_ref().map(|rt| rt.enter());
            self.cluster.reload_config(&self.config);
        }
        let _ = self.persist_config();
        self.refresh_cluster_snapshot();
    }

    pub(crate) fn toggle_expose_local_workspaces(&mut self) {
        self.config.server.expose_local_workspaces = !self.config.server.expose_local_workspaces;
        let _ = self.reload_workspaces_and_persist();
        {
            let _enter = self.runtime.as_ref().map(|rt| rt.enter());
            self.cluster.reload_config(&self.config);
        }
        if let Some(ref oauth) = self.oauth {
            oauth.set_security_posture(self.registry.security_mode(), self.dispatcher.tool_names());
        }
        self.refresh_cluster_snapshot();
    }

    pub(crate) fn set_task_tracking_mode(&mut self, mode: TaskTrackingMode) {
        if self.config.tools.task_tracking == mode {
            return;
        }
        self.config.tools.task_tracking = mode;
        let _ = self.registry.reload_from_config(&self.config);
        {
            let _enter = self.runtime.as_ref().map(|rt| rt.enter());
            self.cluster.reload_config(&self.config);
        }
        if let Some(ref oauth) = self.oauth {
            oauth.set_security_posture(self.registry.security_mode(), self.dispatcher.tool_names());
        }
        let _ = self.persist_config();
        self.show_toast(self.language.tr().toast_task_settings_updated);
    }

    pub(crate) fn toggle_recommend_multi_agent(&mut self) {
        self.config.tools.recommend_multi_agent = !self.config.tools.recommend_multi_agent;
        let _ = self.registry.reload_from_config(&self.config);
        {
            let _enter = self.runtime.as_ref().map(|rt| rt.enter());
            self.cluster.reload_config(&self.config);
        }
        let _ = self.persist_config();
        self.show_toast(self.language.tr().toast_task_settings_updated);
    }

    #[allow(dead_code)]
    pub(crate) fn toggle_managed_task_expanded(
        &mut self,
        task_key: &str,
        auto_default: Option<&str>,
    ) {
        if !self.task_expand_touched
            && self.expanded_task_ids.is_empty()
            && let Some(def_key) = auto_default
        {
            self.expanded_task_ids.insert(def_key.to_string());
        }
        self.task_expand_touched = true;
        if !self.expanded_task_ids.remove(task_key) {
            self.expanded_task_ids.insert(task_key.to_string());
        }
    }

    pub(crate) fn select_managed_task(&mut self, task_id: &str) {
        let tid = task_id.trim();
        if tid.is_empty() {
            return;
        }
        if self.selected_task_id.as_deref() != Some(tid) {
            self.selected_task_id = Some(tid.to_string());
        }
    }

    pub(crate) fn toggle_task_detail_log_expanded(&mut self, key: &str) {
        if !self.expanded_task_detail_logs.remove(key) {
            self.expanded_task_detail_logs.insert(key.to_string());
        }
    }

    pub(crate) fn toggle_log_task_group_expanded(
        &mut self,
        task_key: &str,
        auto_default: Option<&str>,
    ) {
        if !self.log_task_expand_touched
            && self.expanded_task_ids.is_empty()
            && let Some(def_key) = auto_default
        {
            self.expanded_task_ids.insert(def_key.to_string());
        }
        self.log_task_expand_touched = true;
        if !self.expanded_task_ids.remove(task_key) {
            self.expanded_task_ids.insert(task_key.to_string());
        }
    }

    fn persist_dismissed_task_ids(&mut self, ids: &[String]) {
        let mut added = false;
        for raw in ids {
            let tid = raw.trim();
            if tid.is_empty() {
                continue;
            }
            if self.dismissed_task_ids.insert(tid.to_string()) {
                self.ui_state.dismissed_task_ids.push(tid.to_string());
                added = true;
            }
            self.expanded_task_ids.remove(tid);
            self.expanded_task_detail_logs.remove(tid);
            self.expanded_task_detail_logs
                .remove(&format!("root:{tid}"));
            if self.selected_task_id.as_deref() == Some(tid) {
                self.selected_task_id = None;
            }
        }
        if added {
            if self.ui_state.dismissed_task_ids.len() > 1024 {
                let drop_cnt = self.ui_state.dismissed_task_ids.len() - 1024;
                for evicted in self.ui_state.dismissed_task_ids.drain(0..drop_cnt) {
                    self.dismissed_task_ids.remove(&evicted);
                }
            }
            self.ui_state_dirty_at = Some(Instant::now());
        }
    }

    fn online_peer_admin_routes(&self) -> Vec<(String, String)> {
        if !self.config.cluster.management_enabled {
            return Vec::new();
        }
        self.cluster_snapshot
            .peers
            .iter()
            .filter(|p| p.online)
            .filter_map(|p| Some((p.node_id.clone(), p.admin_route_id.clone()?)))
            .collect()
    }

    pub(crate) fn delete_task_records_from_gui(&mut self, task_ids: Vec<String>) {
        if task_ids.is_empty() {
            return;
        }
        let count = task_ids.len();
        let _ = self.registry.remove_tasks(&task_ids, true);
        self.persist_dismissed_task_ids(&task_ids);
        for (_, route_id) in self.online_peer_admin_routes() {
            self.dispatch_remote_hub_action(
                route_id,
                RemoteAdminAction::RemoveTasks {
                    task_ids: task_ids.clone(),
                    cascade: true,
                },
            );
        }
        self.refresh_cluster_snapshot();
        let msg = self.language.fmt_task_removed_toast(count);
        self.show_toast(msg);
    }

    pub(crate) fn clear_finished_tasks_from_gui(&mut self, visible_finished_ids: Vec<String>) {
        let local_cleared = self.registry.clear_terminal_tasks();
        self.persist_dismissed_task_ids(&visible_finished_ids);
        for (_, route_id) in self.online_peer_admin_routes() {
            self.dispatch_remote_hub_action(route_id, RemoteAdminAction::ClearFinishedTasks);
        }
        self.refresh_cluster_snapshot();
        let cleared = visible_finished_ids.len().max(local_cleared);
        let msg = self.language.fmt_tasks_cleared_toast(cleared);
        self.show_toast(msg);
    }

    pub(crate) fn toggle_management_feature(&mut self) {
        self.config.cluster.management_enabled = !self.config.cluster.management_enabled;
        {
            let _enter = self.runtime.as_ref().map(|rt| rt.enter());
            self.cluster.reload_config(&self.config);
        }
        let _ = self.persist_config();
        self.refresh_cluster_snapshot();
        if self.config.cluster.management_enabled
            && matches!(self.server_status, ServerStatus::Stopped)
        {
            self.start_server();
        }
    }

    pub(crate) fn mint_node_invite_and_open(&mut self) {
        match self
            .cluster
            .mint_enrollment_ticket_with_options(300, None, None, false)
        {
            Ok(_) => {
                self.refresh_cluster_snapshot();
                self.open_dialog(ActiveDialog::NodeInvite);
            }
            Err(err) => {
                self.show_toast(err.to_string());
            }
        }
    }

    pub(crate) fn latest_known_release_version(&self) -> semver::Version {
        let local_ver = semver::Version::parse(env!("CARGO_PKG_VERSION"))
            .unwrap_or_else(|_| semver::Version::new(0, 2, 5));
        if let Some(target_raw) = self
            .update_ui
            .snapshot
            .as_ref()
            .and_then(|s| s.target_version.as_deref())
            && let Ok(remote_ver) =
                semver::Version::parse(target_raw.trim().trim_start_matches('v'))
            && remote_ver > local_ver
        {
            return remote_ver;
        }
        local_ver
    }

    /// Returns `Some((peer_ver, latest_ver))` when `peer_version_raw` is a valid SemVer strictly
    /// older than `self.latest_known_release_version()`.
    #[cfg(test)]
    pub(crate) fn peer_upgrade_available(
        &self,
        peer_version_raw: &str,
    ) -> Option<(semver::Version, semver::Version)> {
        let latest = self.latest_known_release_version();
        let peer_ver = parse_peer_semver(peer_version_raw)?;
        (peer_ver < latest).then_some((peer_ver, latest))
    }

    fn reconcile_peer_upgrade_trackers(&mut self) {
        if self.peer_upgrades.is_empty() {
            return;
        }
        let peers = &self.cluster_snapshot.peers;
        self.peer_upgrades.retain(|nid_lower, tracker| {
            if let PeerUpgradePhase::Restarting { started_at } = tracker.phase
                && started_at.elapsed() >= Duration::from_secs(75)
            {
                return false;
            }
            if let Some(peer) = peers
                .iter()
                .find(|p| p.node_id.eq_ignore_ascii_case(nid_lower) && p.online)
                && let (Ok(cur_v), Ok(tgt_v)) = (
                    semver::Version::parse(peer.version.trim().trim_start_matches('v')),
                    semver::Version::parse(tracker.target_version.trim().trim_start_matches('v')),
                )
                && cur_v >= tgt_v
            {
                return false;
            }
            true
        });
    }

    pub(crate) fn dispatch_peer_node_upgrade(
        &mut self,
        admin_route_id: String,
        node_id: String,
        node_alias: String,
        current_version: String,
    ) {
        let key = node_id.to_ascii_lowercase();
        if self.peer_upgrades.contains_key(&key) {
            return;
        }
        if let Err(err) = self.ensure_runtime() {
            self.show_toast(err.to_string());
            return;
        }
        if self.runtime.is_none() {
            return;
        }
        let target_version = self.latest_known_release_version().to_string();
        let confirmed_github_version = self
            .update_ui
            .snapshot
            .as_ref()
            .and_then(|s| s.target_version.as_deref())
            .and_then(parse_peer_semver)
            .map(|v| v.to_string());
        self.peer_upgrades.insert(
            key,
            PeerUpgradeTracker {
                target_version: target_version.clone(),
                phase: PeerUpgradePhase::Upgrading,
            },
        );
        self.show_toast(
            self.language
                .fmt_toast_node_upgrading(&node_alias, &target_version),
        );
        let Some(ref rt) = self.runtime else {
            return;
        };

        let cluster = self.cluster.clone();
        let tx = self.event_tx.clone();
        let wake = self.wake_signal.clone();
        rt.spawn(async move {
            let res = cluster
                .send_remote_admin_action(
                    &admin_route_id,
                    RemoteAdminAction::UpdateNode {
                        expected_version: confirmed_github_version,
                    },
                )
                .await
                .map(|(msg, _, _)| msg)
                .map_err(|e| e.to_string());
            let _ = tx.send(RuntimeEvent::PeerUpgradeFinished {
                node_id,
                node_alias,
                from_version: current_version,
                result: res,
            });
            wake.wake();
        });
    }

    pub(crate) fn dispatch_remote_hub_action(
        &mut self,
        upstream_id: String,
        action: RemoteAdminAction,
    ) {
        if let Err(err) = self.ensure_runtime() {
            self.show_toast(err.to_string());
            return;
        }
        let Some(ref rt) = self.runtime else {
            return;
        };
        let cluster = self.cluster.clone();
        let tx = self.event_tx.clone();
        let wake = self.wake_signal.clone();
        rt.spawn(async move {
            let res = cluster
                .send_remote_admin_action(&upstream_id, action)
                .await
                .map(|(msg, inv_uri, _)| (msg, inv_uri))
                .map_err(|e| e.to_string());
            let _ = tx.send(RuntimeEvent::RemoteAdminFinished(res));
            wake.wake();
        });
    }

    pub(crate) fn dispatch_mesh_oauth_sync(&mut self, op: MeshOAuthSync) {
        {
            let _enter = self.runtime.as_ref().map(|rt| rt.enter());
            self.cluster.reload_config(&self.config);
        }
        if self.cluster_snapshot.peers.is_empty() {
            return;
        }
        if self.ensure_runtime().is_err() {
            return;
        }
        let Some(ref rt) = self.runtime else {
            return;
        };
        let cluster = self.cluster.clone();
        let tx = self.event_tx.clone();
        let wake = self.wake_signal.clone();
        rt.spawn(async move {
            let (_, errs) = cluster.broadcast_mesh_oauth_sync_with_errors(op).await;
            if !errs.is_empty() {
                let _ = tx.send(RuntimeEvent::MeshOAuthSyncErrors(errs));
            }
            let _ = tx.send(RuntimeEvent::ClusterChanged);
            wake.wake();
        });
    }

    pub(crate) fn sync_client_policy_to_mesh(&mut self, client_id: &str) {
        let allowed_workspaces = self
            .config
            .client_workspaces
            .get(client_id)
            .cloned()
            .unwrap_or_default();
        let allowed_mcp_nodes = self
            .config
            .client_mcp_nodes
            .get(client_id)
            .cloned()
            .unwrap_or_default();
        if let Some(ref svc) = self.oauth {
            svc.set_client_mcp_node_policy(
                &self.config.cluster.node_id,
                &self.config.cluster.node_alias,
                &self.config.client_mcp_nodes,
            );
        }
        self.dispatch_mesh_oauth_sync(MeshOAuthSync::SetClientPolicy {
            client_id: client_id.to_string(),
            allowed_workspaces,
            allowed_mcp_nodes,
        });
    }

    pub(crate) fn unified_oauth_clients(&self) -> Vec<UnifiedOAuthClientView> {
        let mut map: std::collections::BTreeMap<String, UnifiedOAuthClientView> =
            std::collections::BTreeMap::new();
        let local_label = if self.config.cluster.node_alias.trim().is_empty() {
            self.language.tr().nodes_local_badge.to_string()
        } else {
            self.config.cluster.node_alias.clone()
        };

        if let Some(ref snap) = self.oauth_snapshot {
            for c in &snap.clients {
                let local_a = snap
                    .access_tokens
                    .iter()
                    .filter(|t| t.client_id == c.client_id)
                    .count();
                let local_r = snap
                    .refresh_tokens
                    .iter()
                    .filter(|t| t.client_id == c.client_id)
                    .count();
                let mut holders = Vec::new();
                if local_a + local_r > 0 {
                    holders.push(local_label.clone());
                }
                map.insert(
                    c.client_id.clone(),
                    UnifiedOAuthClientView {
                        client_id: c.client_id.clone(),
                        has_secret: c.has_secret,
                        is_dynamic: c.is_dynamic,
                        active_access_tokens: local_a,
                        active_refresh_tokens: local_r,
                        token_holder_nodes: holders,
                    },
                );
            }
        } else {
            for c in &self.secrets.oauth_clients {
                let id = c.client_id.trim();
                if id.is_empty() {
                    continue;
                }
                map.entry(id.to_string())
                    .or_insert_with(|| UnifiedOAuthClientView {
                        client_id: id.to_string(),
                        has_secret: c
                            .client_secret
                            .as_deref()
                            .is_some_and(|s| !s.trim().is_empty()),
                        is_dynamic: c.is_dynamic,
                        active_access_tokens: 0,
                        active_refresh_tokens: 0,
                        token_holder_nodes: Vec::new(),
                    });
            }
        }

        for hub in &self.cluster_snapshot.peer_hub_snapshots {
            if hub.hub_node_id == self.config.cluster.node_id {
                continue;
            }
            for rc in &hub.oauth_clients {
                let entry =
                    map.entry(rc.client_id.clone())
                        .or_insert_with(|| UnifiedOAuthClientView {
                            client_id: rc.client_id.clone(),
                            has_secret: rc.has_secret,
                            is_dynamic: rc.is_dynamic,
                            active_access_tokens: 0,
                            active_refresh_tokens: 0,
                            token_holder_nodes: Vec::new(),
                        });
                entry.has_secret |= rc.has_secret;
                entry.is_dynamic &= rc.is_dynamic;
                entry.active_access_tokens += rc.active_access_tokens;
                entry.active_refresh_tokens += rc.active_refresh_tokens;
                if rc.active_access_tokens + rc.active_refresh_tokens > 0
                    && !entry.token_holder_nodes.contains(&hub.hub_alias)
                {
                    entry.token_holder_nodes.push(hub.hub_alias.clone());
                }
            }
        }

        map.into_values().collect()
    }

    pub(crate) fn unified_registered_client_ids(&self) -> Vec<String> {
        self.unified_oauth_clients()
            .into_iter()
            .map(|c| c.client_id)
            .collect()
    }

    pub(crate) fn mesh_mcp_node_entries(&self) -> Vec<MeshMcpNodeEntry> {
        let mut out = Vec::with_capacity(self.cluster_snapshot.peers.len() + 1);
        out.push(MeshMcpNodeEntry {
            node_id: self.config.cluster.node_id.clone(),
            alias: self.config.cluster.node_alias.clone(),
            is_local: true,
        });
        for peer in &self.cluster_snapshot.peers {
            if !peer.node_id.is_empty()
                && !out
                    .iter()
                    .any(|n| n.node_id.eq_ignore_ascii_case(&peer.node_id))
            {
                out.push(MeshMcpNodeEntry {
                    node_id: peer.node_id.clone(),
                    alias: peer.alias.clone(),
                    is_local: false,
                });
            }
        }
        out
    }

    pub(crate) fn mesh_workspace_entries(&self) -> Vec<MeshWorkspaceEntry> {
        let mut out = Vec::new();
        let local_nid = self.config.cluster.node_id.clone();
        let local_alias = self.config.cluster.node_alias.clone();
        for ws in &self.config.workspaces {
            out.push(MeshWorkspaceEntry {
                node_id: local_nid.clone(),
                node_alias: local_alias.clone(),
                ws_id: ws.id.clone(),
                ws_alias: ws.alias.clone(),
            });
        }
        for peer in &self.cluster_snapshot.peers {
            for rws in &peer.workspaces {
                out.push(MeshWorkspaceEntry {
                    node_id: peer.node_id.clone(),
                    node_alias: peer.alias.clone(),
                    ws_id: rws.id.clone(),
                    ws_alias: rws.alias.clone(),
                });
            }
        }
        out
    }

    pub(crate) fn register_mesh_oauth_client(
        &mut self,
        raw_client_id: String,
        client_secret: Option<String>,
    ) -> Result<String, String> {
        let cid = raw_client_id.trim().to_string();
        if cid.is_empty() {
            return Err("Client ID 不能为空".to_string());
        }
        if self
            .unified_oauth_clients()
            .iter()
            .any(|c| c.client_id == cid)
        {
            return Err(format!("客户端 '{cid}' 已存在"));
        }
        if let Some(ref svc) = self.oauth {
            svc.register_client(cid.clone(), client_secret.clone(), None)?;
        } else {
            self.secrets.oauth_clients.push(PersistedOAuthClient {
                client_id: cid.clone(),
                client_name: None,
                client_secret: client_secret.clone(),
                redirect_uris: None,
                is_dynamic: false,
                created_at: Some(chrono::Utc::now()),
            });
        }
        let _ = self.persist_secrets();
        self.refresh_oauth_snapshot();
        self.dispatch_mesh_oauth_sync(MeshOAuthSync::UpsertClient {
            client_id: cid.clone(),
            client_secret: client_secret.clone(),
        });
        Ok(client_secret.unwrap_or(cid))
    }

    pub(crate) fn revoke_mesh_oauth_client_tokens(&mut self, cid: &str) {
        if let Some(ref svc) = self.oauth {
            svc.revoke_client_tokens(cid);
        }
        let _ = self.persist_secrets();
        self.refresh_oauth_snapshot();
        self.dispatch_mesh_oauth_sync(MeshOAuthSync::RevokeClientTokens {
            client_id: cid.to_string(),
        });
    }

    pub(crate) fn revoke_all_mesh_oauth_tokens(&mut self) -> usize {
        let mesh_total: usize = self
            .unified_oauth_clients()
            .iter()
            .map(|c| c.active_access_tokens + c.active_refresh_tokens)
            .sum();
        if let Some(ref svc) = self.oauth {
            let _ = svc.revoke_all_tokens();
        }
        let _ = self.persist_secrets();
        self.refresh_oauth_snapshot();
        self.dispatch_mesh_oauth_sync(MeshOAuthSync::RevokeAllTokens);
        mesh_total
    }

    pub(crate) fn is_client_allowed_on_mcp_node(&self, client_id: &str, node_id: &str) -> bool {
        let Some(rules) = self
            .config
            .client_mcp_nodes
            .get(client_id)
            .filter(|v| !v.is_empty())
        else {
            return true;
        };
        let is_local = node_id.eq_ignore_ascii_case("local")
            || node_id.eq_ignore_ascii_case(&self.config.cluster.node_id);
        let node_alias = if is_local {
            self.config.cluster.node_alias.as_str()
        } else {
            self.cluster_snapshot
                .peers
                .iter()
                .find(|p| p.node_id.eq_ignore_ascii_case(node_id))
                .map(|p| p.alias.as_str())
                .unwrap_or("")
        };
        client_rules_allow_mcp_node(
            rules,
            is_local,
            &self.config.cluster.node_id,
            &self.config.cluster.node_alias,
            node_id,
            node_alias,
        )
    }

    pub(crate) fn toggle_client_mcp_node_access(
        &mut self,
        client_id: &str,
        target_node_id: &str,
    ) -> Result<(), ()> {
        let nodes = self.mesh_mcp_node_entries();
        if nodes.len() <= 1 {
            self.config.client_mcp_nodes.remove(client_id);
            let _ = self.persist_config();
            self.sync_client_policy_to_mesh(client_id);
            return Ok(());
        }
        let mut active: Vec<String> = nodes
            .iter()
            .filter(|n| self.is_client_allowed_on_mcp_node(client_id, &n.node_id))
            .map(|n| n.node_id.clone())
            .collect();

        if let Some(pos) = active
            .iter()
            .position(|id| id.eq_ignore_ascii_case(target_node_id))
        {
            if active.len() <= 1 {
                return Err(());
            }
            active.remove(pos);
        } else {
            active.push(target_node_id.to_string());
        }

        if active.len() >= nodes.len() {
            self.config.client_mcp_nodes.remove(client_id);
        } else {
            self.config
                .client_mcp_nodes
                .insert(client_id.to_string(), active);
        }
        let _ = self.persist_config();
        self.sync_client_policy_to_mesh(client_id);
        Ok(())
    }

    pub(crate) fn grant_all_mcp_nodes_to_client(&mut self, client_id: &str) -> bool {
        if self.config.client_mcp_nodes.remove(client_id).is_some() {
            let _ = self.persist_config();
            self.sync_client_policy_to_mesh(client_id);
            true
        } else {
            false
        }
    }

    pub(crate) fn toggle_lan_discovery(&mut self) {
        self.config.cluster.lan_discovery = !self.config.cluster.lan_discovery;
        {
            let _enter = self.runtime.as_ref().map(|rt| rt.enter());
            self.cluster.reload_config(&self.config);
        }
        let _ = self.persist_config();
        self.refresh_cluster_snapshot();
    }

    pub(crate) fn submit_join_upstream_form(&mut self) -> Result<String, String> {
        let tr = self.language.tr();
        let uri = self.join_upstream_form.uri_input.trim().to_string();
        if uri.is_empty() {
            return Err(tr.nodes_err_join_uri_empty.to_string());
        }
        let alias_opt = {
            let a = self.join_upstream_form.alias_input.trim();
            (!a.is_empty()).then_some(a)
        };
        self.config.cluster.enabled = true;
        let up = {
            let _enter = self.runtime.as_ref().map(|rt| rt.enter());
            self.cluster
                .add_upstream_from_ticket(&uri, alias_opt, Vec::new())
                .map_err(|e| e.to_string())?
        };
        self.config.cluster.upstreams = self.cluster.export_upstreams();
        let _ = self.persist_config();
        self.refresh_cluster_snapshot();
        Ok(up.alias)
    }

    pub(crate) fn approve_node_airlock(&mut self, pairing_id: &str) -> Result<String, String> {
        let ceiling = self.airlock_ceiling;
        let alias = self
            .cluster
            .approve_pending_airlock(pairing_id, ceiling)
            .map_err(|e| e.to_string())?;
        self.refresh_cluster_snapshot();
        let _ = self.persist_secrets();
        let _ = self.persist_config();
        Ok(alias)
    }

    pub(crate) fn reject_node_airlock(&mut self, pairing_id: &str) {
        self.cluster.reject_pending_airlock(pairing_id);
        self.refresh_cluster_snapshot();
    }

    pub(crate) fn set_worker_node_ceiling(&mut self, node_id: &str, ceiling: SecurityMode) {
        if self.cluster.set_worker_ceiling(node_id, ceiling) {
            self.config
                .cluster
                .worker_ceilings
                .insert(node_id.to_string(), ceiling);
            let _ = self.registry.reload_from_config(&self.config);
            let _ = self.persist_config();
            let _ = self.persist_secrets();
            self.refresh_cluster_snapshot();
        }
    }

    pub(crate) fn accept_pending_lan_knock(&mut self, knock_id: &str) -> Result<String, String> {
        self.config.cluster.enabled = true;
        let up = {
            let _enter = self.runtime.as_ref().map(|rt| rt.enter());
            self.cluster
                .accept_lan_knock(knock_id, Vec::new())
                .map_err(|e| e.to_string())?
        };
        self.config.cluster.upstreams = self.cluster.export_upstreams();
        let _ = self.persist_config();
        self.refresh_cluster_snapshot();
        Ok(up.alias)
    }

    pub(crate) fn dismiss_pending_lan_knock(&mut self, knock_id: &str) {
        self.cluster.dismiss_lan_knock(knock_id);
        self.refresh_cluster_snapshot();
    }

    pub(crate) fn revoke_worker_node_and_persist(&mut self, target_key: &str) {
        let matched_peer = self
            .cluster_snapshot
            .peers
            .iter()
            .find(|p| {
                p.node_id.eq_ignore_ascii_case(target_key)
                    || p.inbound_worker_id
                        .as_deref()
                        .is_some_and(|id| id.eq_ignore_ascii_case(target_key))
                    || p.outbound_upstream_id
                        .as_deref()
                        .is_some_and(|id| id.eq_ignore_ascii_case(target_key))
                    || (!p.pubkey_fp.is_empty() && p.pubkey_fp.eq_ignore_ascii_case(target_key))
            })
            .cloned();

        let mut cleared_ids: Vec<String> = vec![target_key.to_string()];
        let mut peer_alias = String::new();

        if let Some(peer) = matched_peer {
            peer_alias = peer.alias.clone();
            if !cleared_ids
                .iter()
                .any(|x| x.eq_ignore_ascii_case(&peer.node_id))
            {
                cleared_ids.push(peer.node_id.clone());
            }
            if let Some(ref wid) = peer.inbound_worker_id {
                self.cluster.revoke_worker(wid);
                if !cleared_ids.iter().any(|x| x.eq_ignore_ascii_case(wid)) {
                    cleared_ids.push(wid.clone());
                }
            }
            if let Some(ref uid) = peer.outbound_upstream_id {
                self.cluster.remove_upstream(uid);
                if !cleared_ids.iter().any(|x| x.eq_ignore_ascii_case(uid)) {
                    cleared_ids.push(uid.clone());
                }
            }
        } else {
            self.cluster.revoke_worker(target_key);
            self.cluster.remove_upstream(target_key);
        }

        for cid in &cleared_ids {
            self.registry.clear_bindings_for_node(cid);
            self.expanded_worker_nodes.remove(cid);
            self.config.cluster.worker_ceilings.remove(cid);
        }
        let mut affected_clients: Vec<String> = Vec::new();
        self.config.client_workspaces.retain(|cid, list| {
            let before = list.len();
            list.retain(|entry| {
                let Some((node_part, _)) = entry.split_once('/') else {
                    return true;
                };
                let np = node_part.trim();
                !cleared_ids.iter().any(|id| np.eq_ignore_ascii_case(id))
                    && (peer_alias.is_empty() || !np.eq_ignore_ascii_case(&peer_alias))
            });
            if list.len() != before && !affected_clients.contains(cid) {
                affected_clients.push(cid.clone());
            }
            !list.is_empty()
        });
        self.config.client_mcp_nodes.retain(|cid, list| {
            let before = list.len();
            list.retain(|entry| {
                let np = entry.trim();
                !cleared_ids.iter().any(|id| np.eq_ignore_ascii_case(id))
                    && (peer_alias.is_empty() || !np.eq_ignore_ascii_case(&peer_alias))
            });
            if list.len() != before && !affected_clients.contains(cid) {
                affected_clients.push(cid.clone());
            }
            !list.is_empty()
        });
        let _ = self.registry.reload_from_config(&self.config);
        self.config.cluster.upstreams = self.cluster.export_upstreams();
        let _ = self.persist_config();
        let _ = self.persist_secrets();
        self.refresh_cluster_snapshot();
        for cid in affected_clients {
            self.sync_client_policy_to_mesh(&cid);
        }
    }

    pub(crate) fn is_client_allowed_on_qualified_ws(
        &self,
        client_id: &str,
        node_id: &str,
        ws_id: &str,
    ) -> bool {
        let Some(rules) = self.config.client_workspaces.get(client_id) else {
            return true;
        };
        if rules.is_empty() {
            return true;
        }
        let is_local_q = node_id.eq_ignore_ascii_case("local")
            || (!self.config.cluster.node_id.is_empty()
                && node_id.eq_ignore_ascii_case(&self.config.cluster.node_id));
        let (node_alias, ws_alias) = if is_local_q {
            let wa = self
                .config
                .workspaces
                .iter()
                .find(|w| w.id.eq_ignore_ascii_case(ws_id))
                .map(|w| w.alias.as_str())
                .unwrap_or("");
            (self.config.cluster.node_alias.as_str(), wa)
        } else if let Some(peer) = self
            .cluster_snapshot
            .peers
            .iter()
            .find(|p| p.node_id.eq_ignore_ascii_case(node_id))
        {
            let wa = peer
                .workspaces
                .iter()
                .find(|w| w.id.eq_ignore_ascii_case(ws_id))
                .map(|w| w.alias.as_str())
                .unwrap_or("");
            (peer.alias.as_str(), wa)
        } else {
            ("", "")
        };

        crate::config::client_rules_allow_workspace(
            rules,
            is_local_q,
            &self.config.cluster.node_id,
            &self.config.cluster.node_alias,
            node_id,
            node_alias,
            ws_id,
            ws_alias,
        )
    }

    pub(crate) fn toggle_client_qualified_workspace_access(
        &mut self,
        client_id: &str,
        node_id: &str,
        ws_id: &str,
    ) -> Result<(), ()> {
        self.config.ensure_workspaces_populated();
        let local_nid = if self.config.cluster.node_id.trim().is_empty() {
            "local".to_string()
        } else {
            self.config.cluster.node_id.clone()
        };
        let canonical_target_node = if node_id.eq_ignore_ascii_case("local") {
            local_nid.as_str()
        } else {
            node_id
        };

        let mut all_qualified: Vec<String> = self
            .config
            .workspaces
            .iter()
            .map(|w| format!("{local_nid}/{}", w.id))
            .collect();
        for peer in &self.cluster_snapshot.peers {
            for rws in &peer.workspaces {
                all_qualified.push(format!("{}/{}", peer.node_id, rws.id));
            }
        }
        if all_qualified.len() <= 1 {
            self.config.client_workspaces.remove(client_id);
            let _ = self.reload_workspaces_and_persist();
            self.sync_client_policy_to_mesh(client_id);
            return Ok(());
        }

        let mut active_set: Vec<String> = all_qualified
            .iter()
            .filter(|q| {
                let (n, w) = q
                    .split_once('/')
                    .unwrap_or((local_nid.as_str(), q.as_str()));
                self.is_client_allowed_on_qualified_ws(client_id, n, w)
            })
            .cloned()
            .collect();

        let target = format!("{canonical_target_node}/{ws_id}");
        if let Some(pos) = active_set
            .iter()
            .position(|x| x.eq_ignore_ascii_case(&target))
        {
            if active_set.len() <= 1 {
                return Err(());
            }
            active_set.remove(pos);
        } else {
            active_set.push(target);
        }

        if active_set.len() >= all_qualified.len() {
            self.config.client_workspaces.remove(client_id);
        } else {
            let local_prefix = format!("{local_nid}/");
            let has_remote_rule = !self.cluster_snapshot.peers.is_empty()
                || active_set
                    .iter()
                    .any(|x| !x.starts_with(&local_prefix) && !x.starts_with("local/"));
            let stored = if has_remote_rule {
                active_set
            } else {
                active_set
                    .into_iter()
                    .map(|x| {
                        x.strip_prefix(&local_prefix)
                            .or_else(|| x.strip_prefix("local/"))
                            .unwrap_or(&x)
                            .to_string()
                    })
                    .collect()
            };
            self.config
                .client_workspaces
                .insert(client_id.to_string(), stored);
        }
        let _ = self.reload_workspaces_and_persist();
        self.sync_client_policy_to_mesh(client_id);
        Ok(())
    }

    pub(crate) fn initiate_lan_peer_knock(&self, peer_pubkey_b64: String) {
        let Some(ref rt) = self.runtime else {
            return;
        };
        let cluster = self.cluster.clone();
        let tx = self.event_tx.clone();
        let wake = self.wake_signal.clone();
        rt.spawn(async move {
            let res = cluster
                .request_lan_peer_pairing(&peer_pubkey_b64)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(RuntimeEvent::LanKnockFinished(res));
            wake.wake();
        });
    }

    pub(crate) fn has_legacy_static_secrets(&self) -> bool {
        self.auth_token.is_some()
            || self.secrets.auth_token.is_some()
            || self.secrets.oauth_approve_password.is_some()
            || self
                .oauth
                .as_ref()
                .is_some_and(|svc| svc.has_static_approve_password())
    }

    pub(crate) fn clear_legacy_static_secrets(&mut self) {
        let had_bearer = self.auth_token.is_some();
        self.secrets.clear_long_lived_static_secrets();
        if let Some(ref svc) = self.oauth {
            svc.clear_approve_password();
        }
        self.auth_token = self
            .config
            .resolve_auth_token_with_store(Some(&self.secrets))
            .ok()
            .flatten();
        self.settings_draft.auth_token.clear();
        let _ = self.persist_secrets();
        self.refresh_oauth_snapshot();
        if had_bearer != self.auth_token.is_some() {
            self.restart_server();
        }
    }

    pub(crate) fn today_tool_call_count(&self) -> usize {
        if self.logs.is_empty() {
            return 0;
        }
        let today = Local::now().date_naive();
        let today_count = self
            .logs
            .iter()
            .filter(|item| {
                item.parsed_utc
                    .is_some_and(|dt| dt.with_timezone(&Local).date_naive() == today)
            })
            .count();
        if today_count > 0 {
            today_count
        } else {
            self.logs.len()
        }
    }

    pub(crate) fn connected_client_count(&self) -> usize {
        let active_oauth_clients = self
            .unified_oauth_clients()
            .iter()
            .filter(|c| c.active_access_tokens > 0)
            .count();
        active_oauth_clients.max(self.sessions.active_count())
    }

    pub(crate) fn resolve_log_client_label(&self, item: &CachedLogItem) -> String {
        if let Some(ref cid) = item.entry.client_id
            && !cid.trim().is_empty()
        {
            return format_client_display_name(cid);
        }
        if item
            .entry
            .session_id
            .as_deref()
            .is_some_and(|s| s == "stdio" || s.starts_with("stdio:"))
        {
            return "Stdio".to_string();
        }
        if let Some(ref snap) = self.oauth_snapshot {
            if let Some(active_tok) = snap.access_tokens.first() {
                return format_client_display_name(&active_tok.client_id);
            }
            if snap.clients.len() == 1 {
                return format_client_display_name(&snap.clients[0].client_id);
            }
        }
        if let Some(ref cid) = self.config.oauth.client_id
            && self.config.oauth.enabled
        {
            return format_client_display_name(cid);
        }
        "MCP".to_string()
    }

    pub(crate) fn should_show_focused_consent(
        &self,
        wide: bool,
    ) -> Option<(OAuthPendingInfo, usize, usize)> {
        let snap = self.oauth_snapshot.as_ref()?;
        if snap.pending_consents.is_empty() {
            return None;
        }
        if let Some(ref target_nonce) = self.inspecting_consent_nonce
            && let Some((idx, found)) = snap
                .pending_consents
                .iter()
                .enumerate()
                .find(|(_, p)| &p.nonce == target_nonce)
        {
            return Some((found.clone(), idx + 1, snap.pending_consents.len()));
        }
        if !wide {
            let first = snap.pending_consents.first()?;
            if self.dismissed_consent_nonce.as_deref() != Some(first.nonce.as_str()) {
                return Some((first.clone(), 1, snap.pending_consents.len()));
            }
        }
        None
    }

    pub(crate) fn scoped_log_counts(&self) -> (usize, usize) {
        if self.log_node_scope == AuditNodeScope::All {
            return (self.logs.len(), self.blocked_log_count);
        }
        let mut total = 0usize;
        let mut blocked = 0usize;
        for item in &self.logs {
            if self.log_node_scope.matches(&item.effective_node_id) {
                total += 1;
                if item.is_blocked {
                    blocked += 1;
                }
            }
        }
        (total, blocked)
    }

    pub(crate) fn maybe_auto_sync_remote_logs(&mut self) {
        if self.remote_logs_syncing || self.runtime.is_none() {
            return;
        }
        let has_online_managed_peer = self.config.cluster.management_enabled
            && self
                .cluster_snapshot
                .peers
                .iter()
                .any(|p| p.online && p.admin_route_id.is_some());
        if !has_online_managed_peer {
            return;
        }
        let stale = self
            .last_remote_logs_sync_at
            .is_none_or(|at| at.elapsed() >= Duration::from_secs(12));
        if stale {
            self.trigger_log_reload_internal(false);
        }
    }

    pub(crate) fn request_log_reload(&mut self) -> Option<usize> {
        self.trigger_log_reload_internal(true)
    }

    fn trigger_log_reload_internal(&mut self, manual: bool) -> Option<usize> {
        let local_path = self.audit.log_file();
        if let Some(ref rt) = self.runtime {
            if self.remote_logs_syncing {
                return None;
            }
            self.remote_logs_syncing = true;
            let cluster = self.cluster.clone();
            let tx = self.event_tx.clone();
            let wake = self.wake_signal.clone();
            rt.spawn(async move {
                let local_fut = tokio::task::spawn_blocking(move || {
                    local_path.map(|p| load_recent_audit_entries(&p, MAX_IN_MEMORY_LOGS))
                });
                let remote_fut = cluster.fetch_all_peers_audit_logs(250);
                let (local_res, (remote_entries, legacy_peers)) =
                    tokio::join!(local_fut, remote_fut);
                let local_entries = local_res.ok().flatten();
                let _ = tx.send(RuntimeEvent::CrossNodeLogsReloaded {
                    local_entries,
                    remote_entries,
                    legacy_peers,
                    manual,
                });
                wake.wake();
            });
            None
        } else {
            let entries = local_path.map(|p| load_recent_audit_entries(&p, MAX_IN_MEMORY_LOGS));
            let remote = self.remote_raw_logs.clone();
            let legacy = self.legacy_audit_peers.clone();
            self.merge_cross_node_logs(entries, remote, legacy);
            Some(self.scoped_log_counts().0)
        }
    }

    pub(crate) fn filtered_log_indices(&mut self) -> Arc<[usize]> {
        let q = self.log_search.trim().to_lowercase();
        if let Some(ref cached) = self.cached_filtered_logs
            && cached.revision == self.logs_revision
            && cached.filter == self.log_filter
            && cached.node_scope == self.log_node_scope
            && cached.query == q
        {
            return cached.indices.clone();
        }
        let mut indices = Vec::with_capacity(MAX_VISIBLE_LOG_ROWS.min(self.logs.len()));
        for (idx, item) in self.logs.iter().enumerate() {
            if !self.log_node_scope.matches(&item.effective_node_id) {
                continue;
            }
            if !self.log_filter.matches(item) {
                continue;
            }
            if !q.is_empty() && !item.search_haystack.contains(&q) {
                continue;
            }
            indices.push(idx);
            if indices.len() >= MAX_VISIBLE_LOG_ROWS {
                break;
            }
        }
        let arc_indices: Arc<[usize]> = Arc::from(indices);
        self.cached_filtered_logs = Some(CachedFilteredLogs {
            revision: self.logs_revision,
            filter: self.log_filter,
            node_scope: self.log_node_scope.clone(),
            query: q,
            indices: arc_indices.clone(),
        });
        arc_indices
    }

    fn base_service_url(&self) -> String {
        if let Some(ref pub_url) = self.config.oauth.public_url
            && !pub_url.trim().is_empty()
        {
            pub_url.trim().trim_end_matches('/').to_string()
        } else {
            format!("http://{}", self.config.server.bind)
        }
    }

    pub(crate) fn mcp_endpoint_url(&self) -> String {
        format!("{}/mcp", self.base_service_url())
    }

    pub(crate) fn primary_workspace_label(&self) -> String {
        let Some(first) = self.allowed_roots.first() else {
            return ".".to_string();
        };
        let shortened = shorten_home_path(first);
        if self.allowed_roots.len() > 1 {
            format!("{shortened} (+{})", self.allowed_roots.len() - 1)
        } else {
            shortened
        }
    }

    pub(crate) fn multi_workspace_alias_summary(&self) -> String {
        let sep = if self.language == Language::ZhCn {
            "、"
        } else {
            ", "
        };
        let names: Vec<String> = self
            .config
            .workspaces
            .iter()
            .take(3)
            .map(|w| w.alias.clone())
            .collect();
        if self.config.workspaces.len() > 3 {
            format!("{}{}…", names.join(sep), sep)
        } else {
            names.join(sep)
        }
    }

    pub(crate) fn apply_server_settings(&mut self) -> Result<(), String> {
        let tr = self.language.tr();
        let bind = self.settings_draft.bind.trim().to_string();
        if bind.is_empty() || !bind.contains(':') {
            return Err(tr.err_invalid_bind_format.to_string());
        }
        let token = self.settings_draft.auth_token.trim().to_string();
        if self.config.server.mcp_http_enabled
            && token.is_empty()
            && !self.config.oauth.enabled
            && !self.settings_draft.allow_unauthenticated
        {
            return Err(tr.err_empty_bearer_without_oauth.to_string());
        }

        self.config.server.bind = bind;
        self.config.server.allow_unauthenticated = self.settings_draft.allow_unauthenticated;
        self.secrets.auth_token = (!token.is_empty()).then_some(token);
        self.auth_token = self
            .config
            .resolve_auth_token_with_store(Some(&self.secrets))
            .ok()
            .flatten();

        self.persist_config().map_err(|e| e.to_string())?;
        self.persist_secrets().map_err(|e| e.to_string())?;

        self.stop_server();
        self.start_server();
        Ok(())
    }

    #[allow(dead_code)]
    pub(crate) fn apply_security_settings(&mut self) -> Result<(), String> {
        let tr = self.language.tr();
        let mut roots = self.settings_draft.allowed_roots.clone();
        let pending_input = self.settings_draft.new_root_input.trim();
        if !pending_input.is_empty() {
            let p = expand_tilde_path(pending_input);
            if !roots.contains(&p) {
                roots.push(p);
            }
        }
        if roots.is_empty() {
            return Err(tr.err_empty_allowed_roots.to_string());
        }

        let candidate = SecurityConfig {
            mode: self.config.security.mode,
            allowed_roots: roots,
            require_git_repo_for_write: self.settings_draft.require_git_repo_for_write,
            denied_globs: self.config.security.denied_globs.clone(),
            denied_command_patterns: self.config.security.denied_command_patterns.clone(),
        };
        let guard = Arc::new(SecurityGuard::from_config(&candidate).map_err(|e| e.to_string())?);
        let canonical_roots = guard.allowed_roots().to_vec();

        let prev_workspaces = self.config.workspaces.clone();
        let mut used_ids = HashSet::new();
        let mut next_workspaces = Vec::with_capacity(canonical_roots.len());
        for root in &canonical_roots {
            if let Some(existing) = prev_workspaces
                .iter()
                .find(|w| clean_canonicalize(&w.path).unwrap_or_else(|_| w.path.clone()) == *root)
            {
                let id = make_unique_workspace_id(&existing.id, &mut used_ids);
                next_workspaces.push(WorkspaceProfile {
                    id,
                    alias: existing.alias.clone(),
                    path: root.clone(),
                    mode: existing.mode,
                    require_git_repo_for_write: self.settings_draft.require_git_repo_for_write,
                });
            } else {
                next_workspaces.push(WorkspaceProfile::new(
                    root.clone(),
                    None,
                    self.config.security.mode,
                    self.settings_draft.require_git_repo_for_write,
                    &mut used_ids,
                ));
            }
        }
        self.config.workspaces = next_workspaces;
        self.settings_draft.new_root_input.clear();
        self.reload_workspaces_and_persist()
    }
}

impl Drop for WaldoGuiApp {
    fn drop(&mut self) {
        self.maybe_flush_debounced_secrets(true);
        if self.ui_state_dirty_at.is_some() {
            self.flush_ui_state();
        }
        self.stop_server();
    }
}

pub fn waldo_dark_theme() -> Theme {
    WaldoTheme::Dark.palette()
}

pub fn waldo_light_theme() -> Theme {
    WaldoTheme::Light.palette()
}

fn secondary_key_binding<A: gpui::Action>(
    keystrokes: &str,
    action: A,
    context: Option<&str>,
    cx: &App,
) -> KeyBinding {
    let context_predicate =
        context.map(|ctx| gpui::KeyBindingContextPredicate::parse(ctx).unwrap().into());
    KeyBinding::load(
        keystrokes,
        Box::new(action),
        context_predicate,
        false,
        None,
        cx,
    )
    .unwrap()
}

fn bind_waldo_global_keys(cx: &mut App, initial_theme: WaldoTheme) {
    perch_ui::init(cx, initial_theme);
    let bindings = [
        secondary_key_binding("secondary-1", TabStatus, None, cx),
        secondary_key_binding("secondary-2", TabWorkspaces, None, cx),
        secondary_key_binding("secondary-3", TabNodes, None, cx),
        secondary_key_binding("secondary-4", TabTasks, None, cx),
        secondary_key_binding("secondary-5", TabLogs, None, cx),
        secondary_key_binding("secondary-6", TabOAuth, None, cx),
        secondary_key_binding("secondary-7", TabSettings, None, cx),
        secondary_key_binding("secondary-,", TabSettings, None, cx),
        secondary_key_binding("secondary-d", ToggleTheme, None, cx),
        secondary_key_binding("secondary-l", ToggleLanguage, None, cx),
        secondary_key_binding("secondary-k", CommandPalette, None, cx),
        KeyBinding::new("tab", FocusNext, None),
        KeyBinding::new("shift-tab", FocusPrev, None),
    ];
    cx.bind_keys(bindings);
}

fn open_waldo_main_window(
    cx: &mut App,
    app: std::rc::Rc<Mutex<WaldoGuiApp>>,
    explicit_quit: Arc<AtomicBool>,
    tray_available: bool,
) -> Result<()> {
    let (win_w, win_h, blur_enabled) = {
        let g = app.lock().expect("app lock");
        (
            g.ui_state.window_width.max(MIN_WINDOW_WIDTH) as f32,
            g.ui_state.window_height.max(MIN_WINDOW_HEIGHT) as f32,
            g.effective_window_blur_enabled(),
        )
    };
    let bounds = WindowBounds::Windowed(Bounds::centered(None, size(px(win_w), px(win_h)), cx));

    let window_options = WindowOptions {
        window_bounds: Some(bounds),
        window_min_size: Some(size(
            px(MIN_WINDOW_WIDTH as f32),
            px(MIN_WINDOW_HEIGHT as f32),
        )),
        titlebar: Some(platform_titlebar_options(
            cfg!(target_os = "windows"),
            cfg!(target_os = "macos"),
        )),
        #[cfg(target_os = "linux")]
        window_decorations: Some(gpui::WindowDecorations::Client),
        window_background: platform_window_background(cfg!(target_os = "linux"), blur_enabled),
        app_id: Some(APP_ID.into()),
        ..Default::default()
    };

    let opening = cx.open_window(window_options, move |window, cx| {
        // Lock base rem_size to 16px so perch-ui `ui_length` (Rems) aligns 1:1 with Waldo `px(...)` chrome.
        window.set_rem_size(px(perch_ui::theme::BASE_REM_SIZE));
        #[cfg(target_os = "windows")]
        ensure_windows_window_visible(window);
        window.activate_window();
        cx.new(|cx| WaldoGuiView::new(app, explicit_quit, tray_available, window, cx))
    });
    cx.activate(true);
    cx.spawn(async move |cx| {
        if let Err(err) = opening.await {
            tracing::error!("Failed to open Waldo desktop window: {err:#}");
            cx.update(|cx| cx.quit());
        }
    })
    .detach();
    Ok(())
}

#[cfg(windows)]
fn prompt_replace_running_windows_instance(lang: Language) -> bool {
    const MB_YESNO: u32 = 0x0000_0004;
    const MB_ICONQUESTION: u32 = 0x0000_0020;
    const MB_SETFOREGROUND: u32 = 0x0001_0000;
    const MB_TOPMOST: u32 = 0x0004_0000;
    const IDYES: i32 = 6;

    #[link(name = "user32")]
    unsafe extern "system" {
        fn MessageBoxW(
            hwnd: *mut core::ffi::c_void,
            lp_text: *const u16,
            lp_caption: *const u16,
            u_type: u32,
        ) -> i32;
    }

    let tr = lang.tr();
    let title_w: Vec<u16> = tr
        .win_instance_running_title
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let body_w: Vec<u16> = tr
        .win_instance_running_body
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: Null-terminated UTF-16 buffers outlive the modal Win32 `MessageBoxW` call.
    let resp = unsafe {
        MessageBoxW(
            core::ptr::null_mut(),
            body_w.as_ptr(),
            title_w.as_ptr(),
            MB_YESNO | MB_ICONQUESTION | MB_SETFOREGROUND | MB_TOPMOST,
        )
    };
    resp == IDYES
}

#[cfg(windows)]
fn terminate_other_waldo_windows_processes(config_path: &std::path::Path) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let self_pid = std::process::id();
    if let Some(holder_pid) = crate::config::read_instance_lock_pid(config_path)
        && holder_pid != self_pid
    {
        let pid_str = holder_pid.to_string();
        let _ = std::process::Command::new("taskkill.exe")
            .args(["/F", "/PID", &pid_str])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        return;
    }

    if let Ok(exe) = std::env::current_exe()
        && let Some(name) = exe.file_name().and_then(|n| n.to_str())
    {
        let pid_filter = format!("PID ne {self_pid}");
        let _ = std::process::Command::new("taskkill.exe")
            .args(["/F", "/FI", &pid_filter, "/IM", name])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
}

fn acquire_gui_instance_lock(config_path: &std::path::Path) -> Result<Option<InstanceLock>> {
    match InstanceLock::acquire_for_config(config_path) {
        Ok(lock) => Ok(Some(lock)),
        Err(first_err) => {
            // Cross-platform single-instance wakeup (`Linux` / `Windows` / `macOS`):
            // if a Waldo GUI instance is already resident (in window or system tray), wake and
            // bring its window to the front instead of spawning a duplicate or failing.
            for attempt in 0..8 {
                if try_wake_running_gui_instance(config_path) {
                    return Ok(None);
                }
                if attempt < 7 {
                    std::thread::sleep(Duration::from_millis(80));
                }
            }

            #[cfg(windows)]
            {
                let lang =
                    PersistedUiState::load_or_default(&ui_state_path_for_config(config_path))
                        .language;
                if !prompt_replace_running_windows_instance(lang) {
                    return Ok(None);
                }
                terminate_other_waldo_windows_processes(config_path);
                let deadline = Instant::now() + Duration::from_secs(4);
                loop {
                    match InstanceLock::acquire_for_config(config_path) {
                        Ok(lock) => return Ok(Some(lock)),
                        Err(last_err) => {
                            if Instant::now() >= deadline {
                                return Err(last_err.context(first_err.to_string()));
                            }
                            std::thread::sleep(Duration::from_millis(100));
                        }
                    }
                }
            }

            #[cfg(not(windows))]
            {
                Err(first_err)
            }
        }
    }
}

/// Launches Waldo's native GPUI desktop console, keeping the HTTP MCP server and system tray
/// resident when the window is closed to the tray and automatically waking the window on new OAuth 2.1 pairing requests.
pub fn run_gui(config: Config, config_path: Option<PathBuf>) -> Result<()> {
    let _instance_lock = match config_path.as_deref() {
        Some(path) => match acquire_gui_instance_lock(path)? {
            Some(lock) => Some(lock),
            None => return Ok(()),
        },
        None => None,
    };

    #[cfg(target_os = "linux")]
    crate::platform::desktop_entry::ensure_linux_desktop_integration();

    let wake_cfg_path = config_path.clone();
    let initial_app = WaldoGuiApp::new(config, config_path, true)?;
    let wake_signal = initial_app.wake_signal.clone();
    let ipc_wakeup_flag = initial_app.ipc_window_wakeup.clone();
    let _gui_wake_listener = wake_cfg_path.as_deref().and_then(|path| {
        let wake_sig = wake_signal.clone();
        GuiWakeListener::bind_for_config(path, move || {
            ipc_wakeup_flag.store(true, Ordering::SeqCst);
            wake_sig.wake();
        })
    });
    let app = std::rc::Rc::new(Mutex::new(initial_app));
    let explicit_quit = Arc::new(AtomicBool::new(false));
    let open_err: Arc<Mutex<Option<anyhow::Error>>> = Arc::new(Mutex::new(None));

    #[cfg(target_os = "macos")]
    {
        // Defer `tray-icon` / `muda` initialization until inside `gpui_app.run(...)` (`applicationDidFinishLaunching:`):
        // creating `NSStatusBar` or `NSMenu` earlier implicitly invokes `+[NSApplication sharedApplication]`,
        // locking `NSApp` to plain `NSApplication` instead of GPUI's `GPUIApplication` subclass (`platform` ivar).
        let tray_available_state = Arc::new(AtomicBool::new(false));
        let tray_for_reopen = tray_available_state.clone();
        let app_for_run = app.clone();
        let quit_for_run = explicit_quit.clone();
        let app_for_reopen = app.clone();
        let quit_for_reopen = explicit_quit.clone();
        let open_err_for_run = open_err.clone();
        let gpui_app = gpui_platform::application().with_assets(waldo_assets());
        gpui_app.on_reopen(move |cx| {
            if cx.windows().is_empty() && !quit_for_reopen.load(Ordering::SeqCst) {
                let _ = open_waldo_main_window(
                    cx,
                    app_for_reopen.clone(),
                    quit_for_reopen.clone(),
                    tray_for_reopen.load(Ordering::SeqCst),
                );
            }
        });
        gpui_app.run(move |cx: &mut App| {
            let (tray_available, initial_theme, initial_reduce_motion) = {
                let mut g = app_for_run.lock().expect("app lock");
                g.start_background_services();
                let tray_ok = g.ensure_tray_initialized();
                (tray_ok, g.theme, g.ui_state.reduce_motion)
            };
            tray_available_state.store(tray_available, Ordering::SeqCst);

            bind_waldo_global_keys(cx, initial_theme);
            if initial_reduce_motion {
                perch_ui::motion::set_reduced(cx, true);
            }
            if let Err(err) = open_waldo_main_window(
                cx,
                app_for_run.clone(),
                quit_for_run.clone(),
                tray_available,
            ) {
                *open_err_for_run.lock().expect("err lock") = Some(err);
                app_for_run.lock().expect("app lock").shutdown_all();
                cx.quit();
                return;
            }

            // macOS `NSApp.run()` remains alive when all windows close; keep polling tray & OAuth wakeups!
            let app_bg = app_for_run.clone();
            let quit_bg = quit_for_run.clone();
            cx.spawn(async move |cx| {
                loop {
                    cx.background_executor()
                        .timer(Duration::from_millis(80))
                        .await;
                    let should_stop = cx.update(|cx| {
                        if !cx.windows().is_empty() {
                            return false;
                        }
                        let mut reopen = false;
                        let mut do_quit = !tray_available || quit_bg.load(Ordering::SeqCst);
                        {
                            let mut g = app_bg.lock().expect("app lock");
                            g.drain_events();
                            let (t_show, t_quit, _) = g.poll_tray_commands(false);
                            if t_show || g.take_pending_window_wakeup() {
                                reopen = true;
                            }
                            if t_quit || std::mem::take(&mut g.update_ui.quit_for_restart) {
                                do_quit = true;
                            }
                            g.tick_housekeeping();
                        }
                        if do_quit {
                            app_bg.lock().expect("app lock").shutdown_all();
                            cx.quit();
                            return true;
                        }
                        if reopen {
                            let _ = open_waldo_main_window(
                                cx,
                                app_bg.clone(),
                                quit_bg.clone(),
                                tray_available,
                            );
                        }
                        false
                    });
                    if should_stop {
                        break;
                    }
                }
            })
            .detach();
        });
        let _ = wake_signal;
        if let Some(err) = open_err.lock().expect("err lock").take() {
            return Err(err);
        }
        return Ok(());
    }

    #[cfg(not(target_os = "macos"))]
    {
        // Defer tray & background service launch until inside GPUI's `run` callback so `WindowsPlatform::new()`
        // initializes main-thread STA OLE (`OleInitialize`) first without COM apartment conflicts.
        let tray_available_state = Arc::new(AtomicBool::new(false));
        loop {
            let app_for_run = app.clone();
            let quit_for_run = explicit_quit.clone();
            let tray_state_for_run = tray_available_state.clone();
            let open_err_for_run = open_err.clone();
            gpui_platform::application()
                .with_assets(waldo_assets())
                .run(move |cx: &mut App| {
                    let (tray_ok, initial_theme, initial_reduce_motion) = {
                        let mut g = app_for_run.lock().expect("app lock");
                        g.start_background_services();
                        let tray_ok = g.ensure_tray_initialized();
                        (tray_ok, g.theme, g.ui_state.reduce_motion)
                    };
                    tray_state_for_run.store(tray_ok, Ordering::SeqCst);
                    bind_waldo_global_keys(cx, initial_theme);
                    if initial_reduce_motion {
                        perch_ui::motion::set_reduced(cx, true);
                    }
                    if let Err(err) = open_waldo_main_window(cx, app_for_run, quit_for_run, tray_ok)
                    {
                        *open_err_for_run.lock().expect("err lock") = Some(err);
                        cx.quit();
                    }
                });

            if let Some(err) = open_err.lock().expect("err lock").take() {
                app.lock().expect("app lock").shutdown_all();
                return Err(err);
            }

            let tray_available = tray_available_state.load(Ordering::SeqCst);
            if !tray_available || explicit_quit.load(Ordering::SeqCst) {
                app.lock().expect("app lock").shutdown_all();
                break;
            }

            // Hidden in system tray while HTTP MCP server & OAuth listener remain active in the background.
            let mut last_seq = wake_signal.current_seq();
            let should_reopen = loop {
                pump_windows_tray_messages_if_needed();
                let mut reopen = false;
                let mut do_quit = explicit_quit.load(Ordering::SeqCst);
                {
                    let mut g = app.lock().expect("app lock");
                    g.drain_events();
                    let (t_show, t_quit, _) = g.poll_tray_commands(false);
                    if t_show || g.take_pending_window_wakeup() {
                        reopen = true;
                    }
                    if t_quit || std::mem::take(&mut g.update_ui.quit_for_restart) {
                        do_quit = true;
                    }
                    g.tick_housekeeping();
                }
                if do_quit {
                    app.lock().expect("app lock").shutdown_all();
                    break false;
                }
                if reopen {
                    break true;
                }
                let housekeeping_delay = app
                    .lock()
                    .map(|g| g.next_housekeeping_delay())
                    .unwrap_or(Duration::from_secs(2));
                let wait_dur = if cfg!(windows) {
                    housekeeping_delay.min(Duration::from_millis(60))
                } else {
                    housekeeping_delay
                };
                last_seq = wake_signal.wait_timeout(last_seq, wait_dur);
            };

            if !should_reopen {
                break;
            }
        }
        Ok(())
    }
}

fn build_gui_tokio_runtime() -> Result<tokio::runtime::Runtime> {
    let workers = std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 4))
        .unwrap_or(2);
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .max_blocking_threads(8)
        .enable_all()
        .thread_name("waldo-gui-rt")
        .build()
        .context("Failed to create background Tokio runtime")
}

// =========================================================================
// Pure Data Formatting, Brand Derivation & Diff Helpers
// =========================================================================

pub(crate) fn shorten_home_path(path: &std::path::Path) -> String {
    let home = user_home_dir();
    if let Ok(rel) = path.strip_prefix(&home) {
        if rel.as_os_str().is_empty() {
            "~".to_string()
        } else {
            format!("~{}{}", std::path::MAIN_SEPARATOR, rel.display())
        }
    } else {
        path.display().to_string()
    }
}

pub(crate) fn expand_tilde_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~" {
        return user_home_dir();
    }
    if let Some(rest) = trimmed
        .strip_prefix("~/")
        .or_else(|| trimmed.strip_prefix("~\\"))
    {
        return user_home_dir().join(rest);
    }
    PathBuf::from(trimmed)
}

pub(crate) const fn mod_shortcut_prefix() -> &'static str {
    if cfg!(target_os = "macos") {
        "⌘"
    } else {
        "Ctrl+"
    }
}

pub(crate) fn format_client_display_name(raw_client_id: &str) -> String {
    let trimmed = raw_client_id.trim();
    let base = trimmed
        .split_once("@peer:")
        .or_else(|| trimmed.split_once("@gw:"))
        .map(|(lhs, _)| lhs.trim())
        .or_else(|| trimmed.strip_prefix("peer:"))
        .or_else(|| trimmed.strip_prefix("gw:"))
        .unwrap_or(trimmed);
    let lower = base.to_lowercase();
    if lower.contains("gemini") {
        "Gemini".to_string()
    } else if lower.contains("chatgpt") || lower.contains("openai") {
        "ChatGPT".to_string()
    } else if lower.contains("muse") || lower.contains("claude") {
        "Muse".to_string()
    } else if lower == "bearer" {
        "CLI".to_string()
    } else if lower == "stdio" {
        "Stdio".to_string()
    } else {
        let stripped = base.strip_prefix("waldo-").unwrap_or(base);
        let mut chars = stripped.chars();
        match chars.next() {
            Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
            None => "MCP".to_string(),
        }
    }
}

pub(crate) fn client_brand_name(client_id: &str, redirect_uri: &str) -> String {
    let combined = format!(
        "{} {}",
        client_id.to_lowercase(),
        redirect_uri.to_lowercase()
    );
    if combined.contains("gemini") || combined.contains("google") {
        "Gemini".to_string()
    } else if combined.contains("chatgpt") || combined.contains("openai") {
        "ChatGPT".to_string()
    } else if combined.contains("muse") || combined.contains("claude") {
        "Muse".to_string()
    } else {
        format_client_display_name(client_id)
    }
}

pub(crate) fn client_monogram_char(client_id: &str) -> String {
    let stripped = client_id
        .trim()
        .strip_prefix("waldo-")
        .unwrap_or(client_id.trim());
    stripped
        .chars()
        .find(|c| c.is_alphanumeric())
        .map(|c| c.to_uppercase().to_string())
        .unwrap_or_else(|| "M".to_string())
}

pub(crate) fn format_enabled_tools_two_lines(
    tools: &[String],
    lang: Language,
) -> (String, Option<String>) {
    if tools.is_empty() {
        return (lang.tr().airlock_no_tools.to_string(), None);
    }
    if tools.len() <= 4 {
        return (tools.join("  ·  "), None);
    }
    let split = 4.min(tools.len());
    (
        tools[..split].join("  ·  "),
        Some(tools[split..].join("  ·  ")),
    )
}

fn is_relayed_hop_client_id(client_id: &str) -> bool {
    let c = client_id.trim();
    c.starts_with("peer:") || c.starts_with("gw:") || c.contains("@peer:") || c.contains("@gw:")
}

fn audit_action_target_fingerprint(entry: &AuditEntry) -> String {
    let args = &entry.arguments;
    for key in [
        "path",
        "command",
        "pattern",
        "title",
        "task_id",
        "workspace",
        "target",
    ] {
        if let Some(val) = args.get(key).and_then(|v| v.as_str()) {
            return format!("{key}={}", val.trim());
        }
    }
    String::new()
}

fn resolve_entry_node_identity_against(
    entry: &AuditEntry,
    local_node_id: &str,
    local_node_alias: &str,
    peers: &[crate::cluster::PeerMeshNodeSnapshot],
) -> (String, Option<String>) {
    let local_nid = local_node_id.trim();
    let local_alias = local_node_alias.trim();
    let raw_node = entry
        .node_id
        .as_deref()
        .or_else(|| entry.arguments.get("node").and_then(|v| v.as_str()))
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let Some(raw) = raw_node else {
        return ("local".to_string(), None);
    };
    if raw.eq_ignore_ascii_case("local")
        || raw.eq_ignore_ascii_case("self")
        || (!local_nid.is_empty() && raw.eq_ignore_ascii_case(local_nid))
        || (!local_alias.is_empty() && raw.eq_ignore_ascii_case(local_alias))
    {
        return ("local".to_string(), None);
    }
    if let Some(peer) = peers
        .iter()
        .find(|p| p.node_id.eq_ignore_ascii_case(raw) || p.alias.eq_ignore_ascii_case(raw))
    {
        return (peer.node_id.clone(), Some(peer.alias.clone()));
    }
    (raw.to_string(), Some(raw.to_string()))
}

fn parse_upgraded_target_version(msg: &str) -> Option<String> {
    let (_, after_arrow) = msg.split_once("->")?;
    let token = after_arrow
        .trim_start()
        .split(|c: char| c.is_whitespace() || c == ';' || c == ',')
        .next()?;
    parse_peer_semver(token).map(|v| v.to_string())
}

pub(crate) fn parse_peer_semver(raw: &str) -> Option<semver::Version> {
    let trimmed = raw.trim().trim_start_matches('v');
    if trimmed.is_empty() || trimmed == "unknown" || trimmed == "-" {
        return None;
    }
    semver::Version::parse(trimmed).ok()
}

fn format_audit_scope_prefix_with_alias(entry: &AuditEntry, node_alias: Option<&str>) -> String {
    let args = &entry.arguments;
    let node_opt = node_alias.filter(|s| !s.trim().is_empty()).or_else(|| {
        entry
            .node_id
            .as_deref()
            .or_else(|| args.get("node").and_then(|v| v.as_str()))
            .map(str::trim)
            .filter(|n| !n.is_empty() && !n.eq_ignore_ascii_case("local"))
    });
    let ws_opt = args
        .get("workspace")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    match (node_opt, ws_opt) {
        (Some(node), Some(ws)) => format!("[{node}/{ws}] "),
        (Some(node), None) => format!("[{node}] "),
        (None, Some(ws)) => format!("[{ws}] "),
        (None, None) => String::new(),
    }
}

fn extract_log_target_with_alias(entry: &AuditEntry, node_alias: Option<&str>) -> String {
    let args = &entry.arguments;
    let ws_prefix = format_audit_scope_prefix_with_alias(entry, node_alias);

    if entry.tool == "start_task" {
        let title = args
            .get("title")
            .and_then(|v| v.as_str())
            .or(entry.task_title.as_deref())
            .unwrap_or("task");
        let sub_tag = args
            .get("subpath")
            .or_else(|| args.get("subPath"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("[{s}/] "))
            .unwrap_or_default();
        let sub_cnt = args
            .get("subtasks")
            .and_then(|v| v.as_array())
            .map(Vec::len)
            .unwrap_or(0);
        if sub_cnt > 0 {
            return format!(
                "{ws_prefix}{sub_tag}{} (+{sub_cnt} subtasks)",
                truncate_chars(title, 48)
            );
        }
        return format!("{ws_prefix}{sub_tag}{}", truncate_chars(title, 60));
    }
    if entry.tool == "list_tasks" {
        let st = args
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("active");
        return format!("{ws_prefix}status={st}");
    }
    if entry.tool == "finish_task" {
        let status = args
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("completed");
        let title = entry
            .task_title
            .as_deref()
            .or_else(|| args.get("summary").and_then(|v| v.as_str()))
            .unwrap_or("");
        if title.is_empty() {
            return format!("{ws_prefix}{status}");
        }
        return format!("{ws_prefix}{status} · {}", truncate_chars(title, 56));
    }

    if let Some(cmd) = args.get("command").and_then(|v| v.as_str()) {
        return format!("{ws_prefix}$ {}", truncate_chars(cmd, 68));
    }
    let path = args.get("path").and_then(|v| v.as_str());
    let pattern = args.get("pattern").and_then(|v| v.as_str());
    let base = match (path, pattern) {
        (Some(p), Some(pat)) => format!("{p} · \"{pat}\""),
        (Some(p), None) => p.to_string(),
        (None, Some(pat)) => format!("\"{pat}\""),
        (None, None) => {
            let has_non_ws = args.as_object().is_some_and(|m| {
                m.keys()
                    .any(|k| !matches!(k.as_str(), "workspace" | "node" | "task_id" | "taskId"))
            });
            if !has_non_ws {
                ".".to_string()
            } else {
                truncate_chars(&args.to_string(), 64)
            }
        }
    };
    format!("{ws_prefix}{base}")
}

fn extract_table_log_target_with_alias(entry: &AuditEntry, node_alias: Option<&str>) -> String {
    let args = &entry.arguments;
    let ws_prefix = format_audit_scope_prefix_with_alias(entry, node_alias);

    if entry.tool == "start_task" {
        let title = args
            .get("title")
            .and_then(|v| v.as_str())
            .or(entry.task_title.as_deref())
            .unwrap_or("task");
        let sub_tag = args
            .get("subpath")
            .or_else(|| args.get("subPath"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("[{s}/] "))
            .unwrap_or_default();
        let sub_cnt = args
            .get("subtasks")
            .and_then(|v| v.as_array())
            .map(Vec::len)
            .unwrap_or(0);
        if sub_cnt > 0 {
            return format!(
                "{ws_prefix}{sub_tag}{} (+{sub_cnt} subtasks)",
                truncate_chars(title, 44)
            );
        }
        return format!("{ws_prefix}{sub_tag}{}", truncate_chars(title, 56));
    }
    if entry.tool == "list_tasks" {
        let st = args
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("active");
        return format!("{ws_prefix}status={st}");
    }
    if entry.tool == "finish_task" {
        let status = args
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("completed");
        let summary = args
            .get("summary")
            .and_then(|v| v.as_str())
            .or(entry.task_title.as_deref())
            .unwrap_or("");
        if summary.is_empty() {
            return format!("{ws_prefix}{status}");
        }
        return format!("{ws_prefix}{status} · {}", truncate_chars(summary, 52));
    }

    if let Some(cmd) = args.get("command").and_then(|v| v.as_str()) {
        return format!("{ws_prefix}$ {}", truncate_chars(cmd, 68));
    }
    let path = args.get("path").and_then(|v| v.as_str());
    let pattern = args.get("pattern").and_then(|v| v.as_str());
    let base = match (pattern, path) {
        (Some(pat), Some(p)) => format!("\"{}\" · {p}", truncate_chars(pat, 36)),
        (Some(pat), None) => format!("\"{}\"", truncate_chars(pat, 48)),
        (None, Some(p)) => p.to_string(),
        (None, None) => {
            let has_non_ws = args.as_object().is_some_and(|m| {
                m.keys()
                    .any(|k| !matches!(k.as_str(), "workspace" | "node" | "task_id" | "taskId"))
            });
            if !has_non_ws {
                ".".to_string()
            } else {
                truncate_chars(&args.to_string(), 64)
            }
        }
    };
    format!("{ws_prefix}{base}")
}

fn extract_edit_diff_lines(entry: &AuditEntry) -> Vec<(ChangeTag, String)> {
    let Some(edits) = entry.arguments.get("edits").and_then(|v| v.as_array()) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for (idx, item) in edits.iter().enumerate() {
        let Some(old_text) = item.get("oldText").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(new_text) = item.get("newText").and_then(|v| v.as_str()) else {
            continue;
        };
        if idx > 0 {
            out.push((ChangeTag::Equal, "  ···".to_string()));
        }
        let diff = TextDiff::from_lines(old_text, new_text);
        for change in diff.iter_all_changes().take(40) {
            let prefix = match change.tag() {
                ChangeTag::Delete => "- ",
                ChangeTag::Insert => "+ ",
                ChangeTag::Equal => "  ",
            };
            let clean = change.value().trim_end_matches(['\r', '\n']);
            out.push((change.tag(), format!("{prefix}{clean}")));
        }
    }
    out
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let single_line = s.replace('\n', " ");
    let mut end_byte = None;
    for (idx, (byte_pos, _)) in single_line.char_indices().enumerate() {
        if idx == max_chars {
            end_byte = Some(byte_pos);
            break;
        }
    }
    match end_byte {
        Some(pos) => format!("{}…", &single_line[..pos]),
        None => single_line,
    }
}

fn format_clock_time(rfc3339: &str) -> String {
    DateTime::parse_from_rfc3339(rfc3339)
        .map(|dt| dt.with_timezone(&Local).format("%H:%M:%S").to_string())
        .unwrap_or_else(|_| rfc3339.chars().take(8).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::icons::IconName;
    use gpui::AssetSource;
    use serde_json::json;

    #[test]
    fn app_and_tray_icons_and_gpui_svg_assets_decode_cleanly() {
        assert_eq!(waldo_app_icon_dimensions(), Some((256, 256)));

        let assets = waldo_assets();
        assert!(assets.load("icon.png").unwrap().is_some());
        for &icon in IconName::ALL {
            let bytes = assets
                .load(icon.path())
                .expect("asset load ok")
                .unwrap_or_else(|| panic!("missing icon asset {}", icon.path()));
            assert!(bytes.starts_with(b"<svg"), "invalid SVG for {:?}", icon);
        }
        assert_eq!(assets.list("icons").unwrap().len(), IconName::ALL.len());

        let rgba = waldo_tray_rgba();
        let side = TRAY_ICON_SIZE as usize;
        assert_eq!(rgba.len(), side * side * 4);
        let mut transparent = 0usize;
        let mut opaque = 0usize;
        let mut partial = 0usize;
        let mut frosted_cap = 0usize;
        let mut emerald_layers = 0usize;
        let mut amber_core = 0usize;
        let (mut min_tile_x, mut max_tile_x) = (side, 0usize);
        let (mut min_tile_y, mut max_tile_y) = (side, 0usize);
        let (mut min_plate_x, mut max_plate_x) = (side, 0usize);

        for (idx, &px) in rgba.as_chunks::<4>().0.iter().enumerate() {
            let (x, y) = (idx % side, idx / side);
            if px[3] >= 128 {
                min_tile_x = min_tile_x.min(x);
                max_tile_x = max_tile_x.max(x);
                min_tile_y = min_tile_y.min(y);
                max_tile_y = max_tile_y.max(y);
            }
            match px[3] {
                0 => transparent += 1,
                255 => {
                    opaque += 1;
                    if px[0] > 180 && px[1] > 235 && px[2] > 210 {
                        frosted_cap += 1;
                        min_plate_x = min_plate_x.min(x);
                        max_plate_x = max_plate_x.max(x);
                    } else if px[0] > 180 && px[1] > 110 && px[2] < 80 {
                        amber_core += 1;
                    } else if px[1] > 120 && px[0] < 95 {
                        emerald_layers += 1;
                    }
                }
                _ => partial += 1,
            }
        }
        assert_eq!(
            (min_tile_x, max_tile_x, min_tile_y, max_tile_y),
            (2, 45, 2, 45),
            "tray superellipse footprint must match Quaker 48x48 bounds"
        );
        assert!(min_plate_x >= 9 && max_plate_x <= 38);
        assert!(opaque > 1400);
        assert!(transparent > 200);
        assert!(partial > 60);
        assert!(frosted_cap > 80);
        assert!(emerald_layers > 80);
        assert!(amber_core >= 1);
    }

    #[test]
    fn audit_log_filtering_diff_extraction_and_security_mode_transitions_work() {
        let mut cfg = Config::default();
        cfg.audit.log_file = None;
        cfg.server.allow_unauthenticated = true;

        let mut app = WaldoGuiApp::new(cfg, None, false).expect("gui app init");
        let edit_entry = AuditEntry {
            timestamp: Utc::now().to_rfc3339(),
            session_id: Some("sess-12345678".to_string()),
            client_id: Some("waldo-gemini".to_string()),
            node_id: None,
            tunnel_rtt_ms: None,
            task_id: None,
            parent_task_id: None,
            task_title: None,
            tool: "edit".to_string(),
            arguments: json!({
                "path": "src/oauth.rs",
                "edits": [{
                    "oldText": "const TTL: u64 = 120;\n",
                    "newText": "const TTL: u64 = 60;\n"
                }]
            }),
            status: "ok".to_string(),
            duration_ms: 4,
            error: None,
        };
        let blocked_entry = AuditEntry {
            timestamp: Utc::now().to_rfc3339(),
            session_id: Some("sess-12345678".to_string()),
            client_id: Some("waldo-chatgpt".to_string()),
            node_id: None,
            tunnel_rtt_ms: None,
            task_id: None,
            parent_task_id: None,
            task_title: None,
            tool: "read".to_string(),
            arguments: json!({ "path": ".env.production" }),
            status: "denied".to_string(),
            duration_ms: 0,
            error: Some("Sensitive path blocked".to_string()),
        };

        assert_eq!(extract_edit_diff_lines(&edit_entry).len(), 2);
        app.push_log_entry(blocked_entry);
        app.push_log_entry(edit_entry.clone());
        assert_eq!(app.filtered_log_indices().len(), 2);

        app.log_filter = LogFilter::Mutations;
        assert_eq!(app.filtered_log_indices().len(), 1);
        app.log_filter = LogFilter::Blocked;
        assert_eq!(app.filtered_log_indices().len(), 1);

        app.inspect_log_entry(&edit_entry);
        assert_eq!(app.inspected_log.as_ref().unwrap().diff_lines.len(), 2);

        app.apply_security_mode(SecurityMode::WorkspaceWrite);
        assert_eq!(app.security.mode(), SecurityMode::WorkspaceWrite);
        assert!(app.registry.is_enabled("edit"));
        assert!(!app.registry.is_enabled("bash"));
    }

    #[test]
    fn focused_consent_adapts_across_wide_and_compact_and_preserves_settings_draft() {
        let mut cfg = Config::default();
        cfg.audit.log_file = None;
        cfg.server.allow_unauthenticated = true;
        let mut app = WaldoGuiApp::new(cfg, None, false).expect("gui app init");
        app.active_tab = NavTab::Workspaces;
        app.open_settings_dialog();
        app.settings_draft.bind = "127.0.0.1:9999".to_string();
        app.oauth_snapshot = Some(Arc::new(OAuthSnapshot {
            public_url: Some("https://waldo.example.com".to_string()),
            allow_dynamic_registration: false,
            allowed_redirect_uris: Vec::new(),
            access_token_ttl_secs: 3600,
            refresh_token_ttl_secs: 604800,
            clients: Vec::new(),
            pending_consents: vec![OAuthPendingInfo {
                nonce: "nonce-focused-test".to_string(),
                pairing_code: "K7M-9P2".to_string(),
                client_id: "waldo-gemini".to_string(),
                client_name: None,
                redirect_uri: "https://gemini.google.com/oauth/callback".to_string(),
                scope: "mcp".to_string(),
                remaining_secs: 74,
                pre_approved: false,
            }],
            access_tokens: Vec::new(),
            refresh_tokens: Vec::new(),
        }));

        // Compact auto-opens Airlock; Wide shows inline banner until explicitly inspected
        assert!(app.should_show_focused_consent(false).is_some());
        assert!(app.should_show_focused_consent(true).is_none());

        app.inspecting_consent_nonce = Some("nonce-focused-test".to_string());
        assert!(app.should_show_focused_consent(true).is_some());

        app.inspecting_consent_nonce = None;
        app.dismissed_consent_nonce = Some("nonce-focused-test".to_string());
        assert!(app.should_show_focused_consent(false).is_none());
        assert_eq!(app.active_tab, NavTab::Workspaces);
        assert_eq!(app.active_dialog, Some(ActiveDialog::Settings));
        assert_eq!(app.settings_draft.bind, "127.0.0.1:9999");
    }

    #[test]
    fn gui_settings_persist_toml_and_secrets_to_user_directory() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let cfg_path = tmp.path().join("waldo.toml");
        let root_a = tmp.path().join("ws_a");
        let root_b = tmp.path().join("ws_b");
        std::fs::create_dir_all(&root_a).unwrap();
        std::fs::create_dir_all(&root_b).unwrap();

        let mut cfg = Config::default();
        cfg.server.auth_token_env = "WALDO_TEST_GUI_HERMETIC_BEARER".to_string();
        cfg.oauth.enabled = true;
        cfg.oauth.client_id = Some("waldo-gemini".to_string());
        cfg.oauth.client_secret_env = "WALDO_TEST_GUI_HERMETIC_SECRET".to_string();
        cfg.oauth.approve_password_env = "WALDO_TEST_GUI_HERMETIC_PW".to_string();
        cfg.security.allowed_roots = vec![root_a];
        cfg.audit.log_file = Some(tmp.path().join("audit.jsonl"));
        cfg.save_to_file(&cfg_path).expect("initial save");

        let mut app = WaldoGuiApp::new(cfg, Some(cfg_path.clone()), false).expect("gui init");
        assert!(app.oauth.is_some());
        assert!(app.auth_token.is_none());

        app.settings_draft.allowed_roots.push(root_b);
        app.settings_draft.require_git_repo_for_write = false;
        app.apply_security_settings().expect("apply security");

        app.settings_draft.bind = "127.0.0.1:9797".to_string();
        app.apply_server_settings().expect("apply server");

        app.apply_security_mode(SecurityMode::Full);

        let reloaded = Config::load_from_file(&cfg_path).expect("reload persisted waldo.toml");
        assert_eq!(reloaded.security.mode, SecurityMode::Full);
        assert!(!reloaded.security.require_git_repo_for_write);
        assert_eq!(reloaded.security.allowed_roots.len(), 2);
        assert_eq!(reloaded.server.bind, "127.0.0.1:9797");
        assert!(secrets_path_for_config(&cfg_path).exists());
    }

    #[test]
    fn removing_static_oauth_client_clears_config_and_stays_deleted_after_restart() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let cfg_path = tmp.path().join("waldo.toml");

        let mut cfg = Config::default();
        cfg.server.auth_token_env = "WALDO_TEST_REMOVE_CLIENT_BEARER".to_string();
        cfg.oauth.enabled = true;
        cfg.oauth.client_id = Some("waldo-gemini".to_string());
        cfg.oauth.client_secret_env = "WALDO_TEST_REMOVE_CLIENT_SEC".to_string();
        cfg.oauth.approve_password_env = "WALDO_TEST_REMOVE_CLIENT_PW".to_string();
        cfg.security.allowed_roots = vec![tmp.path().to_path_buf()];
        cfg.audit.log_file = None;
        cfg.save_to_file(&cfg_path).expect("save initial config");

        let mut app = WaldoGuiApp::new(cfg, Some(cfg_path.clone()), false).expect("init gui");
        app.oauth
            .as_ref()
            .expect("oauth service")
            .register_client("gemini".to_string(), None, None)
            .expect("register gemini");
        app.persist_secrets().expect("persist secrets");

        assert!(app.remove_oauth_client_and_persist("waldo-gemini"));
        assert!(app.config.oauth.client_id.is_none());

        let reloaded_cfg = Config::load_from_file(&cfg_path).expect("reload waldo.toml");
        assert!(reloaded_cfg.oauth.client_id.is_none());
        let restarted = WaldoGuiApp::new(reloaded_cfg, Some(cfg_path), false).expect("restart gui");
        let client_ids: Vec<String> = restarted
            .oauth
            .as_ref()
            .expect("oauth on restart")
            .snapshot()
            .clients
            .into_iter()
            .map(|c| c.client_id)
            .collect();
        assert_eq!(client_ids, vec!["gemini".to_string()]);
    }

    #[test]
    fn window_geometry_uses_landscape_default_and_persists_dragged_size() {
        use crate::config::{
            DEFAULT_WINDOW_HEIGHT, DEFAULT_WINDOW_WIDTH, MAX_WINDOW_HEIGHT, MAX_WINDOW_WIDTH,
        };

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let cfg_path = tmp.path().join("waldo.toml");

        let mut cfg = Config::default();
        cfg.server.auth_token_env = "WALDO_TEST_WIN_GEOM_BEARER".to_string();
        cfg.oauth.enabled = true;
        cfg.security.allowed_roots = vec![tmp.path().to_path_buf()];
        cfg.audit.log_file = None;
        cfg.save_to_file(&cfg_path).expect("save config");

        let mut app = WaldoGuiApp::new(cfg.clone(), Some(cfg_path.clone()), false).expect("init");
        assert_eq!(
            (app.ui_state.window_width, app.ui_state.window_height),
            (DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT)
        );
        assert_eq!((DEFAULT_WINDOW_WIDTH, DEFAULT_WINDOW_HEIGHT), (1060, 680));

        app.observe_window_size(
            1240.0,
            720.0,
            false,
            MIN_WINDOW_WIDTH,
            MAX_WINDOW_WIDTH,
            MIN_WINDOW_HEIGHT,
            MAX_WINDOW_HEIGHT,
        );
        assert_eq!(
            (app.ui_state.window_width, app.ui_state.window_height),
            (1240, 720)
        );
        drop(app);

        let reopened = WaldoGuiApp::new(cfg, Some(cfg_path), false).expect("reopen");
        assert_eq!(
            (
                reopened.ui_state.window_width,
                reopened.ui_state.window_height
            ),
            (1240, 720)
        );
    }

    #[test]
    fn live_i18n_switches_between_zh_cn_and_en_us_and_persists_in_ui_state() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let cfg_path = tmp.path().join("waldo.toml");

        let mut cfg = Config::default();
        cfg.server.auth_token_env = "WALDO_TEST_I18N_HERMETIC_BEARER".to_string();
        cfg.oauth.client_secret_env = "WALDO_TEST_I18N_HERMETIC_SECRET".to_string();
        cfg.oauth.approve_password_env = "WALDO_TEST_I18N_HERMETIC_PW".to_string();
        cfg.oauth.enabled = false;
        cfg.server.allow_unauthenticated = false;
        cfg.security.allowed_roots = vec![tmp.path().to_path_buf()];
        cfg.audit.log_file = None;
        cfg.save_to_file(&cfg_path).expect("save config");

        let mut app =
            WaldoGuiApp::new(cfg.clone(), Some(cfg_path.clone()), false).expect("init app");
        assert_eq!(app.language, Language::ZhCn);

        app.auth_token = None;
        app.start_server();
        assert!(matches!(&app.server_status, ServerStatus::Error(msg) if msg.contains("鉴权")));

        app.inspect_log_entry(&AuditEntry {
            timestamp: Utc::now().to_rfc3339(),
            session_id: Some("sess-i18n".to_string()),
            client_id: Some("waldo-gemini".to_string()),
            node_id: None,
            tunnel_rtt_ms: None,
            task_id: None,
            parent_task_id: None,
            task_title: None,
            tool: "edit".to_string(),
            arguments: json!({ "path": "src/i18n.rs" }),
            status: "denied".to_string(),
            duration_ms: 5,
            error: None,
        });
        assert!(
            app.inspected_log
                .as_ref()
                .unwrap()
                .description
                .contains("耗时 5 ms")
        );

        app.set_language_internal(Language::EnUs);
        assert!(
            matches!(&app.server_status, ServerStatus::Error(msg) if msg.contains("Authentication"))
        );
        let en_log = app.inspected_log.as_ref().unwrap();
        assert!(en_log.description.contains("5 ms"));
        assert!(
            en_log
                .error_reason
                .contains("blocked by security guardrails")
        );

        drop(app);
        let reopened = WaldoGuiApp::new(cfg, Some(cfg_path), false).expect("reopen app");
        assert_eq!(reopened.language, Language::EnUs);
    }

    #[test]
    fn multi_workspace_gui_crud_default_alias_and_client_scoping_persist() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let cfg_path = tmp.path().join("waldo.toml");
        let dir_waldo = tmp.path().join("Waldo");
        let dir_quaker = tmp.path().join("Quaker");
        let dir_web = tmp.path().join("waldo-portal");
        std::fs::create_dir_all(&dir_waldo).unwrap();
        std::fs::create_dir_all(&dir_quaker).unwrap();
        std::fs::create_dir_all(&dir_web).unwrap();

        let mut cfg = Config::default();
        cfg.server.auth_token_env = "WALDO_TEST_MULTI_WS_BEARER".to_string();
        cfg.oauth.enabled = true;
        cfg.oauth.client_id = Some("waldo-gemini".to_string());
        cfg.oauth.client_secret_env = "WALDO_TEST_MULTI_WS_SEC".to_string();
        cfg.oauth.approve_password_env = "WALDO_TEST_MULTI_WS_PW".to_string();
        cfg.security.mode = SecurityMode::Full;
        cfg.security.allowed_roots = vec![dir_waldo];
        cfg.audit.log_file = None;
        cfg.save_to_file(&cfg_path).expect("save config");

        let mut app = WaldoGuiApp::new(cfg, Some(cfg_path.clone()), false).expect("init app");
        app.oauth
            .as_ref()
            .unwrap()
            .register_client("waldo-chatgpt".to_string(), None, None)
            .unwrap();
        app.refresh_oauth_snapshot();

        assert_eq!(app.config.workspaces.len(), 1);
        assert_eq!(app.config.workspaces[0].alias, "Waldo");

        app.workspace_form = WorkspaceEditorForm {
            editing_id: None,
            path_input: dir_quaker.display().to_string(),
            alias_input: String::new(),
            mode: SecurityMode::ReadOnly,
            require_git_repo_for_write: true,
            error: None,
        };
        let (added_alias, is_edit) = app
            .add_or_update_workspace_from_form()
            .expect("add Quaker workspace");
        assert!(!is_edit);
        assert_eq!(added_alias, "Quaker");

        // Duplicate rejection
        app.workspace_form = WorkspaceEditorForm {
            editing_id: None,
            path_input: dir_quaker.display().to_string(),
            alias_input: "Dup".to_string(),
            mode: SecurityMode::ReadOnly,
            require_git_repo_for_write: true,
            error: None,
        };
        assert!(app.add_or_update_workspace_from_form().is_err());

        app.workspace_form = WorkspaceEditorForm {
            editing_id: None,
            path_input: dir_web.display().to_string(),
            alias_input: "Portal Web".to_string(),
            mode: SecurityMode::WorkspaceWrite,
            require_git_repo_for_write: false,
            error: None,
        };
        let (portal_alias, _) = app.add_or_update_workspace_from_form().unwrap();
        assert_eq!(portal_alias, "Portal Web");

        app.toggle_client_workspace_access("waldo-chatgpt", "waldo")
            .unwrap();
        app.toggle_client_workspace_access("waldo-chatgpt", "portal-web")
            .unwrap();
        assert_eq!(
            app.config.client_workspaces.get("waldo-chatgpt"),
            Some(&vec!["quaker".to_string()])
        );
        assert!(
            app.toggle_client_workspace_access("waldo-chatgpt", "quaker")
                .is_err()
        );

        let reloaded = Config::load_from_file(&cfg_path).expect("reload waldo.toml");
        assert_eq!(reloaded.workspaces.len(), 3);
        assert_eq!(
            reloaded.client_workspaces.get("waldo-chatgpt"),
            Some(&vec!["quaker".to_string()])
        );
    }

    #[test]
    fn software_updates_badges_and_prompts_track_all_phases_and_skipped_versions() {
        use crate::update::InstallFormat;

        let mut cfg = Config::default();
        cfg.audit.log_file = None;
        cfg.server.allow_unauthenticated = true;

        let mut app = WaldoGuiApp::new(cfg, None, false).expect("init app");
        app.update_ui.snapshot = Some(UpdateSnapshot {
            current_version: "0.1.1".to_string(),
            target_version: Some("0.2.0".to_string()),
            install_format: Some(InstallFormat::PortableTar),
            supported: true,
            phase: UpdatePhase::Available,
            downloaded_bytes: None,
            total_bytes: None,
            note: None,
            retryable: false,
        });
        app.ui_state.skipped_update_version = None;
        assert_eq!(app.settings_update_nav_badge(), Some(1));
        app.ui_state.skipped_update_version = Some("0.2.0".to_string());
        assert_eq!(app.settings_update_nav_badge(), None);
    }

    #[test]
    fn nodes_view_defaults_to_focused_workers_subtab_and_collapsed_node_rows() {
        let mut cfg = Config::default();
        cfg.audit.log_file = None;
        cfg.server.allow_unauthenticated = true;

        let mut app = WaldoGuiApp::new(cfg, None, false).expect("init app");
        assert_eq!(app.nodes_subtab, NodesSubTab::Peers);
        assert_eq!(app.nodes_subtab.index(), 0);
        assert!(app.expanded_worker_nodes.is_empty());

        app.nodes_subtab = NodesSubTab::Lan;
        assert_eq!(app.nodes_subtab.index(), 1);
    }

    #[test]
    fn gui_app_recovers_from_deleted_workspace_roots_instead_of_aborting_startup() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let deleted_root = tmp.path().join("vanished-downloads-folder");

        let mut cfg = Config::default();
        cfg.audit.log_file = None;
        cfg.server.allow_unauthenticated = true;
        cfg.security.allowed_roots = vec![deleted_root];
        cfg.workspaces.clear();

        let mut app = WaldoGuiApp::new(cfg, None, false).expect("gui must still initialize");
        assert!(!app.allowed_roots.is_empty());
        assert!(app.allowed_roots[0].is_dir());
        assert!(app.current_toast_state().is_some());
    }

    #[test]
    fn gui_local_settings_and_fallback_oauth_clients_survive_cluster_snapshot_refresh() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let cfg_path = tmp.path().join("waldo.toml");
        let mut cfg = Config::default();
        cfg.audit.log_file = None;
        cfg.oauth.enabled = false;
        cfg.server.allow_unauthenticated = true;
        cfg.save_to_file(&cfg_path).expect("save initial config");

        let mut app = WaldoGuiApp::new(cfg, Some(cfg_path), false).expect("init app");
        app.settings_draft.bind = "127.0.0.1:18999".to_string();
        app.settings_draft.allow_unauthenticated = true;
        app.apply_server_settings().expect("apply server settings");
        app.refresh_cluster_snapshot();
        assert_eq!(app.config.server.bind, "127.0.0.1:18999");

        // Fallback OAuth client registered when local OAuthService is None stays synced across ClusterManager
        app.register_mesh_oauth_client(
            "mesh-gui-only-client".to_string(),
            Some("sec1".to_string()),
        )
        .expect("register client without local oauth service");
        app.refresh_cluster_snapshot();
        assert!(
            app.unified_oauth_clients()
                .iter()
                .any(|c| c.client_id == "mesh-gui-only-client" && c.has_secret)
        );

        // Enabling local OAuth persists into ClusterManager and survives subsequent snapshot refreshes
        app.enable_oauth_form.client_id = "primary-gui-client".to_string();
        app.enable_oauth_form.use_client_secret = false;
        app.enable_oauth_from_form();
        app.refresh_cluster_snapshot();
        assert!(app.config.oauth.enabled);
        assert_eq!(
            app.config.oauth.client_id.as_deref(),
            Some("primary-gui-client")
        );
    }

    #[test]
    fn gui_toggles_mcp_http_and_stdio_independently_and_persists_split_flags() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let cfg_path = tmp.path().join("waldo.toml");
        let mut cfg = Config::default();
        cfg.audit.log_file = None;
        cfg.server.allow_unauthenticated = true;
        cfg.cluster.lan_discovery = false;
        cfg.save_to_file(&cfg_path).expect("save initial config");

        let mut app = WaldoGuiApp::new(cfg, Some(cfg_path.clone()), false).expect("init app");
        assert!(app.config.server.mcp_http_enabled);
        assert!(app.config.server.mcp_stdio_enabled);
        assert!(app.dispatcher.is_mcp_http_enabled());
        assert!(app.dispatcher.is_mcp_stdio_enabled());

        // Turn OFF HTTP MCP while keeping Stdio MCP ON
        app.toggle_mcp_http_feature();
        assert!(!app.config.server.mcp_http_enabled);
        assert!(app.config.server.mcp_stdio_enabled);
        assert!(!app.dispatcher.is_mcp_http_enabled());
        assert!(app.dispatcher.is_mcp_stdio_enabled());
        assert!(!app.cluster_snapshot.mcp_http_enabled);
        assert!(app.cluster_snapshot.mcp_stdio_enabled);

        let disk_after_http_off = Config::load_from_file(&cfg_path).expect("reload disk");
        assert!(!disk_after_http_off.server.mcp_http_enabled);
        assert!(disk_after_http_off.server.mcp_stdio_enabled);

        // Turn OFF Stdio MCP and turn ON HTTP MCP independently
        app.toggle_mcp_stdio_feature();
        app.toggle_mcp_http_feature();
        assert!(app.config.server.mcp_http_enabled);
        assert!(!app.config.server.mcp_stdio_enabled);
        assert!(app.dispatcher.is_mcp_http_enabled());
        assert!(!app.dispatcher.is_mcp_stdio_enabled());

        let disk_after_swap = Config::load_from_file(&cfg_path).expect("reload disk 2");
        assert!(disk_after_swap.server.mcp_http_enabled);
        assert!(!disk_after_swap.server.mcp_stdio_enabled);

        // Simulate active listener across HTTP, Stdio-only, Peer-only, and Paused postures
        app.server_status = ServerStatus::Running {
            started_at: Utc::now(),
        };
        assert_eq!(app.service_posture(), NodeServicePosture::HttpMcpRunning);
        assert_eq!(
            app.current_tray_menu_state().server_state,
            TrayServerState::Running
        );

        // Both HTTP & Stdio MCP disabled while cluster service is running -> PeerNodeActive (NOT Paused!)
        app.config.server.mcp_http_enabled = false;
        app.config.server.mcp_stdio_enabled = false;
        app.config.cluster.enabled = true;
        app.config.cluster.accept_workers = true;
        app.server_status = ServerStatus::Running {
            started_at: Utc::now(),
        };
        assert!(app.needs_http_listener());
        assert_eq!(app.service_posture(), NodeServicePosture::PeerNodeActive);
        assert_eq!(
            app.current_tray_menu_state().server_state,
            TrayServerState::PeerActive
        );

        // Explicitly pausing the listener transitions cleanly to Paused while keeping needs_http_listener true
        app.stop_server();
        assert_eq!(app.service_posture(), NodeServicePosture::Paused);
        assert!(app.needs_http_listener());
        assert_eq!(
            app.current_tray_menu_state().server_state,
            TrayServerState::Paused
        );

        // Enabling Stdio MCP transitions to StdioReady
        app.config.server.mcp_stdio_enabled = true;
        assert_eq!(app.service_posture(), NodeServicePosture::StdioReady);
        assert_eq!(
            app.current_tray_menu_state().server_state,
            TrayServerState::StdioReady
        );

        app.shutdown_all();
    }

    #[test]
    fn gui_edits_local_and_peer_node_aliases_and_deletes_node_workspaces_safely() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let ws1 = tmp.path().join("ws-one");
        let ws2 = tmp.path().join("ws-two");
        std::fs::create_dir_all(&ws1).expect("create ws1");
        std::fs::create_dir_all(&ws2).expect("create ws2");
        let cfg_path = tmp.path().join("waldo.toml");

        let mut cfg = Config::default();
        cfg.audit.log_file = None;
        cfg.server.allow_unauthenticated = true;
        cfg.cluster.lan_discovery = false;
        cfg.cluster.node_id = "host-alpha".to_string();
        cfg.cluster.node_alias = "Old-Host".to_string();
        cfg.workspaces = vec![
            WorkspaceProfile {
                id: "ws-one".to_string(),
                alias: "One".to_string(),
                path: ws1,
                mode: SecurityMode::WorkspaceWrite,
                require_git_repo_for_write: false,
            },
            WorkspaceProfile {
                id: "ws-two".to_string(),
                alias: "Two".to_string(),
                path: ws2,
                mode: SecurityMode::ReadOnly,
                require_git_repo_for_write: false,
            },
        ];
        cfg.ensure_workspaces_populated();
        cfg.client_workspaces.insert(
            "claude".to_string(),
            vec!["Old-Host/ws-one".to_string(), "Old-Host/ws-two".to_string()],
        );
        cfg.client_mcp_nodes
            .insert("claude".to_string(), vec!["Old-Host".to_string()]);
        cfg.save_to_file(&cfg_path).expect("save initial config");

        let mut app = WaldoGuiApp::new(cfg, Some(cfg_path.clone()), false).expect("init app");

        // 1. Validate node alias constraints (empty, slash, reserved 'local')
        app.open_local_node_alias_editor();
        assert_eq!(app.active_dialog, Some(ActiveDialog::NodeAliasEditor));
        app.node_alias_form.alias_input = "   ".to_string();
        assert!(app.submit_node_alias_form().is_err());
        app.node_alias_form.alias_input = "Bad/Name".to_string();
        assert!(app.submit_node_alias_form().is_err());
        app.node_alias_form.alias_input = "local".to_string();
        assert!(app.submit_node_alias_form().is_err());

        // 2. Rename local node -> updates config, cluster snapshot, client policies & disk TOML
        app.node_alias_form.alias_input = "  Studio-Workstation  ".to_string();
        let saved_alias = app.submit_node_alias_form().expect("valid local alias");
        assert_eq!(saved_alias, "Studio-Workstation");
        assert_eq!(app.config.cluster.node_alias, "Studio-Workstation");
        assert_eq!(app.cluster_snapshot.local_node_alias, "Studio-Workstation");
        assert_eq!(
            app.config.client_mcp_nodes.get("claude").cloned(),
            Some(vec!["Studio-Workstation".to_string()])
        );
        assert_eq!(
            app.config.client_workspaces.get("claude").cloned(),
            Some(vec![
                "Studio-Workstation/ws-one".to_string(),
                "Studio-Workstation/ws-two".to_string(),
            ])
        );
        let reloaded = Config::load_from_file(&cfg_path).expect("reload disk");
        assert_eq!(reloaded.cluster.node_alias, "Studio-Workstation");

        // 3. Delete one workspace -> removes it, prunes client_workspaces, and guards the last workspace
        let removed_alias = app
            .remove_workspace_and_persist("ws-two")
            .expect("remove second workspace");
        assert_eq!(removed_alias, "Two");
        assert_eq!(app.config.workspaces.len(), 1);
        assert_eq!(app.config.workspaces[0].id, "ws-one");
        assert_eq!(
            app.config.client_workspaces.get("claude").cloned(),
            Some(vec!["Studio-Workstation/ws-one".to_string()])
        );
        assert!(
            app.remove_workspace_and_persist("ws-one").is_none(),
            "Last remaining workspace on a node must be preserved"
        );

        app.shutdown_all();
    }

    #[test]
    fn gui_peer_version_comparison_and_cross_node_audit_log_merge_dedup_and_scoping() {
        let mut cfg = Config::default();
        cfg.audit.log_file = None;
        cfg.server.allow_unauthenticated = true;
        cfg.cluster.node_id = "laptop-node".to_string();
        cfg.cluster.node_alias = "Laptop".to_string();

        let mut app = WaldoGuiApp::new(cfg, None, false).expect("init app");

        // 1. Peer version comparison against local binary version and newer GitHub release snapshot
        let cur_ver = env!("CARGO_PKG_VERSION");
        assert!(app.peer_upgrade_available("0.1.0").is_some());
        assert!(app.peer_upgrade_available("v0.2.2").is_some());
        assert!(app.peer_upgrade_available(cur_ver).is_none());
        assert!(app.peer_upgrade_available("unknown").is_none());

        app.update_ui.snapshot = Some(UpdateSnapshot {
            current_version: cur_ver.to_string(),
            target_version: Some("9.9.0".to_string()),
            install_format: None,
            supported: false,
            phase: UpdatePhase::Available,
            downloaded_bytes: None,
            total_bytes: None,
            note: None,
            retryable: false,
        });
        let (from_v, to_v) = app
            .peer_upgrade_available(cur_ver)
            .expect("peer on current version is outdated when 9.9.0 is published");
        assert_eq!(from_v.to_string(), cur_ver);
        assert_eq!(to_v.to_string(), "9.9.0");

        // 2. Cross-node audit log merge, hop-shadow deduplication, and AuditNodeScope filtering
        let t_local = "2026-12-15T10:00:01Z".to_string();
        let t_routed = "2026-12-15T10:00:05Z".to_string();
        let t_routed_worker = "2026-12-15T10:00:06Z".to_string();
        let t_direct_remote = "2026-12-15T10:00:10Z".to_string();

        let local_entries = vec![
            // Gateway-side record of a call routed to 223-bot
            AuditEntry {
                timestamp: t_routed,
                session_id: Some("sess-routed-1".to_string()),
                client_id: Some("claude-desktop".to_string()),
                node_id: Some("223-bot".to_string()),
                tunnel_rtt_ms: Some(42),
                task_id: None,
                parent_task_id: None,
                task_title: None,
                tool: "read".to_string(),
                arguments: json!({ "workspace": "bot-work", "path": "Cargo.toml" }),
                status: "ok".to_string(),
                duration_ms: 55,
                error: None,
            },
            // Purely local tool execution
            AuditEntry {
                timestamp: t_local,
                session_id: Some("sess-local-1".to_string()),
                client_id: Some("claude-desktop".to_string()),
                node_id: Some("local".to_string()),
                tunnel_rtt_ms: None,
                task_id: None,
                parent_task_id: None,
                task_title: None,
                tool: "ls".to_string(),
                arguments: json!({ "workspace": "perch-rs", "path": "." }),
                status: "ok".to_string(),
                duration_ms: 3,
                error: None,
            },
        ];

        let remote_entries = vec![
            // Direct cloud MCP call handled on 223-bot without passing through Laptop
            AuditEntry {
                timestamp: t_direct_remote,
                session_id: Some("sess-cloud-9".to_string()),
                client_id: Some("gemini-cloud".to_string()),
                node_id: Some("223-bot".to_string()),
                tunnel_rtt_ms: None,
                task_id: None,
                parent_task_id: None,
                task_title: None,
                tool: "bash".to_string(),
                arguments: json!({ "workspace": "bot-work", "command": "cargo check" }),
                status: "denied".to_string(),
                duration_ms: 0,
                error: Some("Blocked command".to_string()),
            },
            // Worker-side hop-shadow record of `sess-routed-1` (`<client>@gw:<alias>` format on outbound worker!)
            AuditEntry {
                timestamp: t_routed_worker.clone(),
                session_id: Some("sess-routed-1".to_string()),
                client_id: Some("claude-desktop@gw:Laptop".to_string()),
                node_id: Some("223-bot".to_string()),
                tunnel_rtt_ms: None,
                task_id: None,
                parent_task_id: None,
                task_title: None,
                tool: "read".to_string(),
                arguments: json!({ "workspace": "bot-work", "path": "Cargo.toml" }),
                status: "ok".to_string(),
                duration_ms: 11,
                error: None,
            },
            // Distinct parallel file read in the same session within 1s whose origin record evicted:
            // must NOT be swallowed by `Cargo.toml`'s origin record!
            AuditEntry {
                timestamp: t_routed_worker,
                session_id: Some("sess-routed-1".to_string()),
                client_id: Some("claude-desktop@peer:Laptop".to_string()),
                node_id: Some("223-bot".to_string()),
                tunnel_rtt_ms: None,
                task_id: None,
                parent_task_id: None,
                task_title: None,
                tool: "read".to_string(),
                arguments: json!({ "workspace": "bot-work", "path": "README.md" }),
                status: "ok".to_string(),
                duration_ms: 8,
                error: None,
            },
        ];

        let mut legacy = HashSet::new();
        legacy.insert("old-node".to_string());
        app.merge_cross_node_logs(Some(local_entries), remote_entries.clone(), legacy.clone());

        // 5 raw records -> 4 deduplicated records sorted newest-first (`Cargo.toml` deduplicated, `README.md` kept!)
        assert_eq!(app.logs.len(), 4);
        assert_eq!(app.logs[0].entry.tool, "bash");
        assert_eq!(app.logs[1].entry.arguments["path"], "README.md");
        assert_eq!(app.logs[2].entry.arguments["path"], "Cargo.toml");
        assert_eq!(
            app.logs[2].entry.client_id.as_deref(),
            Some("claude-desktop"),
            "Originating client record must win over @gw:/@peer: shadow record"
        );
        assert_eq!(app.logs[3].entry.tool, "ls");

        // Memory-only reload (`local_entries = None` when `audit.log_file = None`) must preserve `local_raw_logs`!
        app.merge_cross_node_logs(None, remote_entries, legacy);
        assert_eq!(app.logs.len(), 4);

        // Scope: All Nodes (4 total, 1 blocked)
        app.log_node_scope = AuditNodeScope::All;
        assert_eq!(app.scoped_log_counts(), (4, 1));
        assert_eq!(app.filtered_log_indices().len(), 4);

        // Scope: Local (1 total, 0 blocked)
        app.log_node_scope = AuditNodeScope::Local;
        assert_eq!(app.scoped_log_counts(), (1, 0));
        assert_eq!(app.filtered_log_indices().len(), 1);

        // Scope: 223-bot (3 total, 1 blocked)
        app.log_node_scope = AuditNodeScope::Peer("223-bot".to_string());
        assert_eq!(app.scoped_log_counts(), (3, 1));
        assert_eq!(app.filtered_log_indices().len(), 3);

        // Inspecting remote entry includes node attribution in modal description
        let remote_entry = app.logs[0].entry.clone();
        app.inspect_log_entry(&remote_entry);
        let modal = app.inspected_log.as_ref().expect("inspected log");
        assert!(modal.description.contains("223-bot"));
        assert!(modal.target.starts_with("[223-bot/bot-work] "));

        // Stateless subagent calls (`session_id = None`, `task_id = Some(...)`) deduplicate across Gateway & Worker
        let stateless_gw = AuditEntry {
            timestamp: "2026-12-15T10:01:00Z".to_string(),
            session_id: None,
            client_id: Some("gemini-cloud".to_string()),
            node_id: Some("223-bot".to_string()),
            tunnel_rtt_ms: Some(38),
            task_id: Some("tsk-sub01".to_string()),
            parent_task_id: Some("tsk-root0".to_string()),
            task_title: Some("Audit worker crate".to_string()),
            tool: "grep".to_string(),
            arguments: json!({ "workspace": "bot-work", "pattern": "tokio::spawn" }),
            status: "ok".to_string(),
            duration_ms: 45,
            error: None,
        };
        let stateless_worker_shadow = AuditEntry {
            timestamp: "2026-12-15T10:01:01Z".to_string(),
            session_id: None,
            client_id: Some("gemini-cloud@gw:Laptop".to_string()),
            node_id: Some("223-bot".to_string()),
            tunnel_rtt_ms: None,
            task_id: Some("tsk-sub01".to_string()),
            parent_task_id: Some("tsk-root0".to_string()),
            task_title: Some("Audit worker crate".to_string()),
            tool: "grep".to_string(),
            arguments: json!({ "workspace": "bot-work", "pattern": "tokio::spawn" }),
            status: "ok".to_string(),
            duration_ms: 9,
            error: None,
        };
        app.merge_cross_node_logs(
            Some(vec![stateless_gw]),
            vec![stateless_worker_shadow],
            HashSet::new(),
        );
        assert_eq!(
            app.logs.len(),
            1,
            "Stateless subagent call carrying task_id must deduplicate 1-to-1 across Gateway and Worker logs"
        );
        assert_eq!(
            app.logs[0].task_badge.as_deref(),
            Some("Audit worker crate")
        );
        app.inspect_log_entry(&app.logs[0].entry.clone());
        let task_modal = app.inspected_log.as_ref().unwrap();
        assert_eq!(
            task_modal.task_lineage.as_deref(),
            Some("Audit worker crate")
        );

        app.shutdown_all();
    }

    #[test]
    fn task_tree_auto_expand_can_collapse_all_and_task_deletion_persists_dismissals() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut cfg = Config::default();
        cfg.security.allowed_roots = vec![tmp.path().to_path_buf()];
        cfg.server.allow_unauthenticated = true;
        cfg.audit.log_file = None;
        let cfg_path = tmp.path().join("waldo.toml");
        cfg.save_to_file(&cfg_path).unwrap();

        let mut app = WaldoGuiApp::new(cfg, Some(cfg_path.clone()), false).unwrap();

        // 1. Before any user interaction, untouched state allows initial auto-expand fallback.
        assert!(!app.task_expand_touched);
        assert!(!app.log_task_expand_touched);
        assert!(app.expanded_task_ids.is_empty());

        // Clicking the auto-expanded default task (`tsk-auto1`) on first click must collapse it
        // cleanly (leaving `expanded_task_ids` empty AND `task_expand_touched = true`), rather than
        // accidentally inserting it or re-triggering `auto_expand`!
        app.toggle_managed_task_expanded("tsk-auto1", Some("tsk-auto1"));
        assert!(app.task_expand_touched);
        assert!(
            app.expanded_task_ids.is_empty(),
            "collapsing the auto-expanded task must leave zero expanded tasks"
        );

        // Clicking a different task on first interaction in Activity -> By Task preserves the
        // initial auto-expanded item while also opening the newly clicked item, then allows collapsing both.
        app.toggle_log_task_group_expanded("tsk-other", Some("tsk-auto2"));
        assert!(app.log_task_expand_touched);
        assert!(app.expanded_task_ids.contains("tsk-auto2"));
        assert!(app.expanded_task_ids.contains("tsk-other"));
        app.toggle_log_task_group_expanded("tsk-auto2", Some("tsk-auto2"));
        app.toggle_log_task_group_expanded("tsk-other", Some("tsk-auto2"));
        assert!(
            app.expanded_task_ids.is_empty(),
            "collapsing all items in Activity -> By Task must keep expanded_task_ids empty"
        );

        // 2. Register a parent task + 2 active subtasks via `start_task` (simulating a forcibly stopped agent),
        // then manually delete the parent subtree from GUI and verify both live registry eviction
        // and persisted `ui.json` dismissal for historical audit-reconstructed tasks.
        let rt = tokio::runtime::Runtime::new().unwrap();
        let outcome = rt
            .block_on(app.registry.call_detailed_with_context(
                "start_task",
                json!({
                    "title": "Stuck parent agent task",
                    "subtasks": [
                        { "title": "Stuck subagent A", "read_only": true },
                        { "title": "Stuck subagent B", "read_only": true }
                    ]
                }),
                None,
                None,
            ))
            .unwrap();
        let meta = outcome.task_meta.expect("task_meta");
        let parent_id = meta.task_id.expect("parent_id");
        assert_eq!(meta.spawned_subtasks.len(), 2);
        let child1_id = meta.spawned_subtasks[0].task_id.clone();
        let child2_id = meta.spawned_subtasks[1].task_id.clone();
        assert_eq!(app.total_mesh_active_task_count(), 3);

        // Master-Detail workbench selection & detail log accordion state
        app.select_managed_task(&parent_id);
        assert_eq!(app.selected_task_id.as_deref(), Some(parent_id.as_str()));
        app.toggle_task_detail_log_expanded(&child1_id);
        assert!(app.expanded_task_detail_logs.contains(&child1_id));
        app.toggle_task_detail_log_expanded(&child1_id);
        assert!(!app.expanded_task_detail_logs.contains(&child1_id));
        app.toggle_task_detail_log_expanded(&child1_id);

        app.delete_task_records_from_gui(vec![
            parent_id.clone(),
            child1_id.clone(),
            child2_id.clone(),
        ]);
        assert_eq!(app.selected_task_id, None);
        assert!(!app.expanded_task_detail_logs.contains(&child1_id));
        assert_eq!(app.total_mesh_active_task_count(), 0);
        assert!(app.registry.tasks_snapshot().is_empty());
        assert!(app.dismissed_task_ids.contains(&parent_id));
        assert!(app.dismissed_task_ids.contains(&child1_id));
        assert!(app.dismissed_task_ids.contains(&child2_id));

        app.flush_ui_state();
        let reloaded_ui = PersistedUiState::load_or_default(&ui_state_path_for_config(&cfg_path));
        assert!(reloaded_ui.dismissed_task_ids.contains(&parent_id));
        assert!(reloaded_ui.dismissed_task_ids.contains(&child1_id));

        app.shutdown_all();
    }
}
