use crate::audit::{AuditEntry, AuditLogger, load_recent_audit_entries};
use crate::config::{
    Config, MAX_WINDOW_HEIGHT, MAX_WINDOW_WIDTH, MIN_WINDOW_HEIGHT, MIN_WINDOW_WIDTH,
    PersistedSecrets, PersistedUiState, SecurityConfig, SecurityMode, WorkspaceProfile,
    clean_canonicalize, default_workspace_alias, generate_random_secret, make_unique_workspace_id,
    secrets_path_for_config, ui_state_path_for_config, user_home_dir,
};
use crate::file_queue::FileMutationQueue;
use crate::i18n::Language;
use crate::mcp::McpDispatcher;
use crate::mcp::http::{HttpState, SessionStore, serve_http_with_shutdown};
use crate::motion::{
    COPY_FEEDBACK_HOLD, DURATION_AIRLOCK, DURATION_FAST, DURATION_STANDARD, KeyedEntrance,
    PageTransition, ambient_pulse, default_theme_motion, lerp, motion_enabled, motion_fast,
    motion_glide, motion_page, motion_spring, palette_color, theme_color, theme_dark_t,
};
use crate::oauth::{OAuthPendingInfo, OAuthService, OAuthSnapshot};
use crate::security::SecurityGuard;
use crate::tools::ToolRegistry;
use crate::update::{
    UpdateBadgeState, UpdatePhase, UpdateSnapshot, UpdateStatusNote, Updater,
    describe_download_progress, open_releases_page, update_badge_state, update_prompt_content,
};
use anyhow::{Context as AnyhowContext, Result};
use chrono::{DateTime, Local, Utc};
use cpui::{
    Align, App, AppControl, Appearance, Bitmap, Color, CursorIcon, Edges, FileDialog, IconName,
    Keymap, LineCap, LineJoin, Options, Path, Place, Rect, Sizing, StrokeStyle, Style, Theme, Ui,
    Waker, Window,
};
use similar::{ChangeTag, TextDiff};
use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
use url::Url;

const MAX_IN_MEMORY_LOGS: usize = 1000;
const MAX_VISIBLE_LOG_ROWS: usize = 150;
const CONTENT_MAX_WIDTH: i32 = 1040;
const COMPACT_MAX_WIDTH: i32 = 540;
const WIDE_LAYOUT_BREAKPOINT: f32 = 860.0;
const SIDEBAR_WIDTH: i32 = 216;
const WINDOW_CORNER_RADIUS: f32 = 14.0;
const APP_ID: &str = "io.waldo.mcp";
const APP_ICON_PNG: &[u8] = include_bytes!("../assets/icon.png");
#[cfg(target_os = "linux")]
const APP_ICON_SVG: &[u8] = include_bytes!("../assets/logo.svg");

cpui::actions! {
    enum GuiAction {
        TabStatus = "tab_status",
        TabWorkspaces = "tab_workspaces",
        TabLogs = "tab_logs",
        TabOAuth = "tab_oauth",
        TabSettings = "tab_settings",
        ToggleTheme = "toggle_theme",
        ToggleLanguage = "toggle_language",
        CommandPalette = "command_palette",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NavTab {
    Status,
    Workspaces,
    Logs,
    OAuth,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogFilter {
    All,
    Mutations,
    Blocked,
}

/// 托盘菜单/图标点击推入 cpui 事件循环的命令。
enum TrayCommand {
    Show,
    Quit,
}

const TRAY_MENU_SHOW: &str = "waldo-show";
const TRAY_MENU_QUIT: &str = "waldo-quit";

/// Pre-computed UI row metadata for an `AuditEntry` so 60fps rendering & live search filtering
/// never re-parse RFC3339 timestamps, re-extract JSON target strings, or allocate `to_lowercase()` strings.
#[derive(Clone)]
struct CachedLogItem {
    entry: AuditEntry,
    target: String,
    table_target: String,
    search_haystack: String,
    parsed_utc: Option<DateTime<Utc>>,
    clock_time: String,
    is_blocked: bool,
    is_mutation: bool,
}

impl CachedLogItem {
    fn from_entry(entry: AuditEntry) -> Self {
        let target = extract_log_target(&entry);
        let table_target = extract_table_log_target(&entry);
        let parsed_utc = DateTime::parse_from_rfc3339(&entry.timestamp)
            .ok()
            .map(|dt| dt.with_timezone(&Utc));
        let clock_time = format_clock_time(&entry.timestamp);
        let is_blocked = entry.status != "ok";
        let is_mutation = entry.tool == "edit" || entry.tool == "write";
        let err_str = entry.error.as_deref().unwrap_or("");
        let client_str = entry.client_id.as_deref().unwrap_or("");
        let mut search_haystack = String::with_capacity(
            entry.tool.len() + target.len() + err_str.len() + client_str.len() + 4,
        );
        search_haystack.push_str(&entry.tool.to_lowercase());
        search_haystack.push('\n');
        search_haystack.push_str(&target.to_lowercase());
        if !client_str.is_empty() {
            search_haystack.push('\n');
            search_haystack.push_str(&client_str.to_lowercase());
        }
        if !err_str.is_empty() {
            search_haystack.push('\n');
            search_haystack.push_str(&err_str.to_lowercase());
        }

        Self {
            entry,
            target,
            table_target,
            search_haystack,
            parsed_utc,
            clock_time,
            is_blocked,
            is_mutation,
        }
    }
}

/// Pre-computed drawer view model built once when a user selects a log row (eliminating per-frame
/// LCS Unified Diff computation and `serde_json::to_string_pretty` formatting).
struct InspectedLogCache {
    title: String,
    description: String,
    target: String,
    is_blocked: bool,
    error_reason: String,
    diff_lines: Vec<(ChangeTag, String)>,
    pretty_args: String,
    json_lines: i32,
    entry: AuditEntry,
}

impl InspectedLogCache {
    fn from_entry(entry: AuditEntry, lang: Language) -> Self {
        let tr = lang.tr();
        let target = extract_log_target(&entry);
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
        let client_display = entry
            .client_id
            .as_deref()
            .map(format_client_display_name);
        let description = lang.fmt_log_detail_description(
            entry.duration_ms,
            client_display.as_deref(),
            entry.session_id.as_deref().unwrap_or("-"),
        );

        Self {
            title,
            description,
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
enum ServerStatus {
    Running { started_at: DateTime<Utc> },
    Stopped,
    Error(String),
}

enum RuntimeEvent {
    AuditEntry(AuditEntry),
    LogsReloaded(Vec<AuditEntry>),
    OAuthChanged,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UpdateInFlight {
    Check,
    Install,
}

#[derive(Default)]
struct UpdateUiState {
    updater: Option<Updater>,
    snapshot: Option<UpdateSnapshot>,
    in_flight: Option<UpdateInFlight>,
    restarting: bool,
    quit_for_restart: bool,
    auto_loop_generation: u64,
    auto_loop_running: bool,
    auto_checked_once: bool,
    prompt_open: bool,
    prompted_version: Option<String>,
    notified_version: Option<String>,
    notified_ready_version: Option<String>,
    pending_toast: Option<String>,
}

struct NewClientForm {
    client_id: String,
    use_client_secret: bool,
    client_secret: String,
    error: Option<String>,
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

struct EnableOAuthForm {
    client_id: String,
    use_client_secret: bool,
    client_secret: String,
    error: Option<String>,
}

struct WorkspaceEditorForm {
    editing_id: Option<String>,
    path_input: String,
    alias_input: String,
    mode: SecurityMode,
    require_git_repo_for_write: bool,
    error: Option<String>,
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
    fn from_profile(ws: &WorkspaceProfile) -> Self {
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

struct SettingsDraft {
    // [server]
    bind: String,
    auth_token: String,
    allow_unauthenticated: bool,
    server_error: Option<String>,

    // [security]
    allowed_roots: Vec<PathBuf>,
    new_root_input: String,
    require_git_repo_for_write: bool,
    security_error: Option<String>,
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

pub struct WaldoGuiApp {
    config: Config,
    config_path: Option<PathBuf>,
    secrets: PersistedSecrets,
    security: Arc<SecurityGuard>,
    registry: Arc<ToolRegistry>,
    allowed_roots: Vec<PathBuf>,
    enabled_tools: Vec<String>,
    auth_token: Option<String>,
    oauth: Option<OAuthService>,
    oauth_init_warning: Option<String>,
    audit: Arc<AuditLogger>,
    dispatcher: Arc<McpDispatcher>,
    sessions: SessionStore,

    runtime: Option<tokio::runtime::Runtime>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    server_generation: u64,
    server_status: ServerStatus,
    server_error_is_auth_unready: bool,
    event_tx: std::sync::mpsc::Sender<RuntimeEvent>,
    event_rx: std::sync::mpsc::Receiver<RuntimeEvent>,
    shared_waker: Arc<Mutex<Option<Waker>>>,
    listeners_spawned: bool,
    auto_start_server: bool,

    // 系统托盘：在事件循环首次运行时于主线程惰性初始化（兼容 macOS NSApplication、Windows 消息循环与 Linux ksni）。
    // 关闭主窗口时保持进程驻留托盘；无托盘后端时退回默认行为（最后一个窗口关闭即退出）。
    tray_init_attempted: bool,
    tray: Option<tray_icon::TrayIcon>,
    tray_rx: Option<std::sync::mpsc::Receiver<TrayCommand>>,
    main_options: Option<Options>,
    ui_state_path: Option<PathBuf>,
    ui_state: PersistedUiState,
    ui_state_dirty_at: Option<Instant>,
    secrets_dirty_at: Option<Instant>,
    secrets_io_lock: Arc<Mutex<()>>,

    // UI navigation, appearance, localization & OAuth approval focus state
    active_tab: NavTab,
    is_dark: bool,
    language: Language,
    oauth_snapshot: Option<Arc<OAuthSnapshot>>,
    last_oauth_snap_at: Option<Instant>,
    last_alerted_nonce: Option<String>,
    dismissed_consent_nonce: Option<String>,
    inspecting_consent_nonce: Option<String>,
    pending_window_wakeup: bool,
    logs: VecDeque<CachedLogItem>,
    logs_revision: u64,
    cached_filtered_logs: Option<(u64, LogFilter, String, Arc<[usize]>)>,
    blocked_log_count: usize,
    log_search: String,
    log_filter: LogFilter,
    inspected_log: Option<InspectedLogCache>,
    command_query: String,

    // Modal & settings forms
    new_client_form: NewClientForm,
    enable_oauth_form: EnableOAuthForm,
    pending_remove_client: Option<String>,
    workspace_form: WorkspaceEditorForm,
    pending_remove_workspace: Option<String>,
    settings_draft: SettingsDraft,
    update_ui: UpdateUiState,

    // Unified motion & transition choreographers
    tab_motion: PageTransition,
    mode_motion: PageTransition,
    airlock_entrance: KeyedEntrance,
    banner_entrance: KeyedEntrance,
    update_banner_entrance: KeyedEntrance,
    endpoint_copied_at: Option<Instant>,
}

impl WaldoGuiApp {
    pub fn new(mut config: Config, config_path: Option<PathBuf>, auto_start: bool) -> Result<Self> {
        config.ensure_workspaces_populated();
        let secrets = match &config_path {
            Some(path) => PersistedSecrets::load_or_init_for_config(&config, path)?,
            None => PersistedSecrets::default(),
        };
        let ui_state_path = config_path.as_deref().map(ui_state_path_for_config);
        let ui_state = match &ui_state_path {
            Some(path) => PersistedUiState::load_or_default(path),
            None => PersistedUiState::default(),
        };
        let initial_is_dark = ui_state.is_dark;
        let initial_language = ui_state.language;

        let security = Arc::new(SecurityGuard::from_config(&config.security)?);
        let allowed_roots = security.allowed_roots().to_vec();
        let enabled_tools = config.effective_enabled_tools();

        let registry = Arc::new(ToolRegistry::from_config(
            &config,
            Arc::new(FileMutationQueue::new()),
        )?);
        // Normalize workspace paths to canonical paths resolved by SecurityGuard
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
        let dispatcher = Arc::new(McpDispatcher::new(registry.clone(), audit.clone()));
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
        let mut initial_logs = VecDeque::with_capacity(initial_entries.len().max(64));
        let mut blocked_log_count = 0usize;
        for entry in initial_entries {
            let item = CachedLogItem::from_entry(entry);
            if item.is_blocked {
                blocked_log_count += 1;
            }
            initial_logs.push_back(item);
        }

        let (event_tx, event_rx) = std::sync::mpsc::channel();
        let runtime = if auto_start {
            Some(
                tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .thread_name("waldo-gui-rt")
                    .build()
                    .context("Failed to create background Tokio runtime")?,
            )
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
            dispatcher,
            sessions,
            runtime,
            shutdown_tx: None,
            server_generation: 0,
            server_status: ServerStatus::Stopped,
            server_error_is_auth_unready: false,
            event_tx,
            event_rx,
            shared_waker: Arc::new(Mutex::new(None)),
            listeners_spawned: false,
            auto_start_server: auto_start,
            tray_init_attempted: false,
            tray: None,
            tray_rx: None,
            main_options: None,
            ui_state_path,
            ui_state,
            ui_state_dirty_at: None,
            secrets_dirty_at: None,
            secrets_io_lock: Arc::new(Mutex::new(())),
            active_tab: NavTab::Status,
            is_dark: initial_is_dark,
            language: initial_language,
            oauth_snapshot,
            last_oauth_snap_at,
            last_alerted_nonce: None,
            dismissed_consent_nonce: None,
            inspecting_consent_nonce: None,
            pending_window_wakeup: false,
            logs: initial_logs,
            logs_revision: 1,
            cached_filtered_logs: None,
            blocked_log_count,
            log_search: String::new(),
            log_filter: LogFilter::All,
            inspected_log: None,
            command_query: String::new(),
            new_client_form: NewClientForm::default(),
            enable_oauth_form: EnableOAuthForm {
                client_id: default_client_id,
                use_client_secret: has_existing_secret,
                client_secret: default_secret,
                error: None,
            },
            pending_remove_client: None,
            workspace_form: WorkspaceEditorForm::default(),
            pending_remove_workspace: None,
            settings_draft,
            update_ui: UpdateUiState::default(),
            tab_motion: PageTransition::new(0, DURATION_STANDARD, 10.0),
            mode_motion: PageTransition::new(0, DURATION_FAST, 6.0),
            airlock_entrance: KeyedEntrance::default(),
            banner_entrance: KeyedEntrance::default(),
            update_banner_entrance: KeyedEntrance::default(),
            endpoint_copied_at: None,
        })
    }

    /// Remove a registered OAuth client from memory AND clear `config.oauth.client_id`
    /// if it matches, persisting both `waldo.toml` and `secrets.json` so it never resurrects on restart.
    fn remove_oauth_client_and_persist(&mut self, cid: &str) -> bool {
        let removed = self
            .oauth
            .as_ref()
            .is_some_and(|svc| svc.remove_client(cid));
        if !removed {
            return false;
        }
        let mut config_dirty = self.config.client_workspaces.remove(cid).is_some();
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
        if config_dirty {
            let _ = self.registry.reload_from_config(&self.config);
            let _ = self.persist_config();
        }
        let _ = self.persist_secrets();
        true
    }

    fn persist_config(&self) -> Result<()> {
        if let Some(ref path) = self.config_path {
            self.config.save_to_file(path)?;
        }
        Ok(())
    }

    fn sync_secrets_from_oauth(&mut self) {
        if let Some(ref svc) = self.oauth {
            self.secrets.oauth_approve_password = svc.approve_password();
            self.secrets.oauth_clients = svc.export_persisted_clients();
            self.secrets.oauth_access_tokens = svc.export_persisted_access_tokens();
            self.secrets.oauth_refresh_tokens = svc.export_persisted_refresh_tokens();
            if let Some(ref cid) = self.config.oauth.client_id {
                self.secrets.oauth_client_secret = svc.client_secret(cid);
            }
        }
    }

    fn persist_secrets(&mut self) -> Result<()> {
        self.secrets_dirty_at = None;
        self.sync_secrets_from_oauth();
        if let Some(ref path) = self.config_path {
            let _io_guard = self.secrets_io_lock.lock().expect("secrets io lock poisoned");
            self.secrets.save_to_file(&secrets_path_for_config(path))?;
        }
        Ok(())
    }

    fn schedule_secrets_persist(&mut self) {
        if self.config_path.is_some() && self.secrets_dirty_at.is_none() {
            self.secrets_dirty_at = Some(Instant::now());
        }
    }

    fn maybe_flush_debounced_secrets(&mut self, force_sync: bool) {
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

    fn flush_ui_state(&mut self) {
        self.ui_state_dirty_at = None;
        if let Some(ref path) = self.ui_state_path {
            let _ = self.ui_state.save_to_file(path);
        }
    }

    fn observe_window_geometry(&mut self, ui: &mut Ui<'_>) {
        if ui.window_maximized() {
            if let Some(since) = self.ui_state_dirty_at {
                if since.elapsed() >= Duration::from_millis(400) {
                    self.flush_ui_state();
                } else {
                    ui.request_repaint_after(
                        Duration::from_millis(450).saturating_sub(since.elapsed()),
                    );
                }
            }
            return;
        }
        let (raw_w, raw_h) = ui.window_size();
        if raw_w <= 0.0 || raw_h <= 0.0 {
            return;
        }
        let next_w = (raw_w.round() as u32).clamp(MIN_WINDOW_WIDTH, MAX_WINDOW_WIDTH);
        let next_h = (raw_h.round() as u32).clamp(MIN_WINDOW_HEIGHT, MAX_WINDOW_HEIGHT);
        if next_w != self.ui_state.window_width || next_h != self.ui_state.window_height {
            self.ui_state.window_width = next_w;
            self.ui_state.window_height = next_h;
            if let Some(opts) = self.main_options.take() {
                self.main_options = Some(opts.size(next_w as i32, next_h as i32));
            }
            if self.ui_state_path.is_some() {
                self.ui_state_dirty_at = Some(Instant::now());
                ui.request_repaint_after(Duration::from_millis(450));
            }
        } else if let Some(since) = self.ui_state_dirty_at {
            if since.elapsed() >= Duration::from_millis(400) {
                self.flush_ui_state();
            } else {
                ui.request_repaint_after(Duration::from_millis(450).saturating_sub(since.elapsed()));
            }
        }
    }

    fn sync_settings_draft(&mut self) {
        self.settings_draft = SettingsDraft::from_state(&self.config, &self.secrets);
    }

    fn ensure_runtime(&mut self) -> Result<&tokio::runtime::Runtime> {
        if self.runtime.is_none() {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_name("waldo-gui-rt")
                .build()
                .context("Failed to create background Tokio runtime")?;
            self.runtime = Some(rt);
        }
        Ok(self.runtime.as_ref().expect("runtime initialized"))
    }

    fn attach_waker_and_listeners(&mut self, waker: Waker) {
        {
            let mut slot = self.shared_waker.lock().expect("waker lock poisoned");
            *slot = Some(waker);
        }

        if self.listeners_spawned {
            return;
        }
        self.listeners_spawned = true;

        if self.runtime.is_none() {
            return;
        }

        self.spawn_audit_listener();
        self.spawn_oauth_listener();
        self.spawn_updater_init();

        if self.auto_start_server && matches!(self.server_status, ServerStatus::Stopped) {
            self.start_server();
        }
    }

    fn spawn_updater_init(&mut self) {
        if !self.auto_start_server || self.update_ui.updater.is_some() {
            return;
        }
        let tx = self.event_tx.clone();
        let waker_slot = self.shared_waker.clone();
        let _ = std::thread::Builder::new()
            .name("waldo-updater-init".to_string())
            .spawn(move || {
                let updater = Updater::default();
                let _ = tx.send(RuntimeEvent::UpdaterInitialized(updater));
                wake_ui(&waker_slot);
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
        let waker_slot = self.shared_waker.clone();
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
                wake_ui(&waker_slot);
            }
        });
    }

    fn start_update_check(&mut self, auto: bool) {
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
        let waker_slot = self.shared_waker.clone();
        // Spawn a dedicated non-Tokio OS thread because `reqwest::blocking::Client` owns an internal runtime.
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
                wake_ui(&waker_slot);
            });
        if spawned.is_err() {
            self.update_ui.in_flight = None;
        }
    }

    fn start_update_install(&mut self) {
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
        let waker_slot = self.shared_waker.clone();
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
                        wake_ui(&waker_slot);
                    }
                });
                let _ = tx.send(RuntimeEvent::UpdateInstallFinished);
                wake_ui(&waker_slot);
            });
        if spawned.is_err() {
            self.update_ui.in_flight = None;
        }
    }

    fn cancel_update_install(&mut self) {
        if let Some(ref updater) = self.update_ui.updater
            && updater.cancel()
        {
            self.sync_update_snapshot();
        }
    }

    fn start_update_restart(&mut self) {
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
        let waker_slot = self.shared_waker.clone();
        let spawned = std::thread::Builder::new()
            .name("waldo-update-restart".to_string())
            .spawn(move || {
                let res = updater.restart();
                let _ = tx.send(RuntimeEvent::UpdateRestartFinished { ok: res.is_ok() });
                wake_ui(&waker_slot);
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
                self.update_ui.pending_toast =
                    Some(self.language.fmt_toast_update_ready(&version));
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
            if self.active_tab != NavTab::Settings {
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
                if self.active_tab != NavTab::Settings {
                    self.update_ui.prompt_open = true;
                }
            }
            UpdatePhase::Failed if self.active_tab != NavTab::Settings => {
                let msg = snap
                    .localized_message(self.language)
                    .unwrap_or_else(|| self.language.tr().update_failed_fallback.to_string());
                self.update_ui.pending_toast = Some(msg);
            }
            _ => {}
        }
    }

    fn effective_update_phase(&self) -> Option<UpdatePhase> {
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

    fn header_update_badge(&self) -> Option<UpdateBadgeState> {
        update_badge_state(
            self.update_ui.snapshot.as_ref(),
            self.ui_state.skipped_update_version.as_deref(),
        )
    }

    fn settings_update_nav_badge(&self) -> Option<usize> {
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
        let waker_slot = self.shared_waker.clone();
        rt.spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(entry) => {
                        let _ = tx.send(RuntimeEvent::AuditEntry(entry));
                        wake_ui(&waker_slot);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }

    fn spawn_oauth_listener(&self) {
        let (Some(rt), Some(oauth)) = (&self.runtime, &self.oauth) else {
            return;
        };
        let mut rx = oauth.subscribe();
        let tx = self.event_tx.clone();
        let waker_slot = self.shared_waker.clone();
        rt.spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(()) => {
                        let _ = tx.send(RuntimeEvent::OAuthChanged);
                        wake_ui(&waker_slot);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }

    fn start_server(&mut self) {
        if matches!(self.server_status, ServerStatus::Running { .. }) {
            return;
        }
        if self.oauth.is_none()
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
        let tx = self.event_tx.clone();
        let waker_slot = self.shared_waker.clone();

        self.server_generation = self.server_generation.wrapping_add(1);
        let generation = self.server_generation;
        self.server_status = ServerStatus::Running {
            started_at: Utc::now(),
        };

        if let Some(rt) = &self.runtime {
            rt.spawn(async move {
                let res = serve_http_with_shutdown(&bind, state, async move {
                    let _ = shutdown_rx.await;
                })
                .await;
                let next_status = match res {
                    Ok(()) => ServerStatus::Stopped,
                    Err(err) => ServerStatus::Error(err.to_string()),
                };
                let _ = tx.send(RuntimeEvent::ServerStatusChanged {
                    generation,
                    status: next_status,
                });
                wake_ui(&waker_slot);
            });
        }
    }

    fn stop_server(&mut self) {
        self.server_generation = self.server_generation.wrapping_add(1);
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.server_error_is_auth_unready = false;
        self.server_status = ServerStatus::Stopped;
    }

    fn restart_server(&mut self) {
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
        let tools = self.config.effective_enabled_tools();
        if let Some(ref svc) = self.oauth {
            svc.set_security_posture(self.config.security.mode, tools.clone());
        }
        self.enabled_tools = tools;
        self.sync_settings_draft();
        self.persist_config().map_err(|e| e.to_string())?;
        Ok(())
    }

    fn apply_security_mode(&mut self, mode: SecurityMode) {
        self.config.ensure_workspaces_populated();
        self.config.security.mode = mode;
        for ws in &mut self.config.workspaces {
            ws.mode = mode;
        }
        let _ = self.reload_workspaces_and_persist();
    }

    /// Toggle whether `client_id` is authorized to access `ws_id`.
    /// Returns `Ok(true)` when updated, or `Err(())` if toggling off would leave the client with 0 workspaces.
    fn toggle_client_workspace_access(&mut self, client_id: &str, ws_id: &str) -> Result<(), ()> {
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

        // Preserve canonical workspace ordering; collapse back to unrestricted when all are selected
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
        Ok(())
    }

    fn grant_all_workspaces_to_client(&mut self, client_id: &str) -> bool {
        if self.config.client_workspaces.remove(client_id).is_some() {
            let _ = self.reload_workspaces_and_persist();
            true
        } else {
            false
        }
    }

    fn add_or_update_workspace_from_form(&mut self) -> Result<(String, bool), String> {
        let tr = self.language.tr();
        let raw_path = self.workspace_form.path_input.trim();
        if raw_path.is_empty() {
            return Err(tr.err_ws_path_empty.to_string());
        }
        let expanded = expand_tilde_path(raw_path);
        let canonical = clean_canonicalize(&expanded).map_err(|e| {
            format!(
                "{}: {} ({e})",
                tr.err_ws_path_empty,
                expanded.display()
            )
        })?;
        if !canonical.is_dir() {
            return Err(format!(
                "{}: {}",
                tr.err_ws_path_empty,
                canonical.display()
            ));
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
            && let Some(existing) = self
                .config
                .workspaces
                .iter_mut()
                .find(|w| &w.id == edit_id)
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

    fn quick_add_workspace_folders(&mut self, folders: Vec<PathBuf>) -> Option<String> {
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
            };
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

    fn remove_workspace_and_persist(&mut self, ws_id: &str) -> Option<String> {
        self.config.ensure_workspaces_populated();
        if self.config.workspaces.len() <= 1 {
            return None;
        }
        let idx = self
            .config
            .workspaces
            .iter()
            .position(|w| w.id == ws_id)?;
        let removed = self.config.workspaces.remove(idx);
        let _ = self.reload_workspaces_and_persist();
        Some(removed.alias)
    }

    fn push_log_entry(&mut self, entry: AuditEntry) {
        let item = CachedLogItem::from_entry(entry);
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
    }

    fn replace_logs(&mut self, entries: Vec<AuditEntry>) {
        self.logs.clear();
        self.blocked_log_count = 0;
        for entry in entries.into_iter().take(MAX_IN_MEMORY_LOGS) {
            let item = CachedLogItem::from_entry(entry);
            if item.is_blocked {
                self.blocked_log_count += 1;
            }
            self.logs.push_back(item);
        }
        self.logs_revision = self.logs_revision.wrapping_add(1);
    }

    fn inspect_log_entry(&mut self, entry: AuditEntry) {
        self.inspected_log = Some(InspectedLogCache::from_entry(entry, self.language));
    }

    fn drain_events(&mut self) {
        while let Ok(ev) = self.event_rx.try_recv() {
            match ev {
                RuntimeEvent::AuditEntry(entry) => {
                    self.push_log_entry(entry);
                }
                RuntimeEvent::LogsReloaded(entries) => {
                    self.replace_logs(entries);
                }
                RuntimeEvent::OAuthChanged => {
                    self.refresh_oauth_snapshot();
                    self.schedule_secrets_persist();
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
    }

    fn maybe_tick_pending_oauth_snapshot(&mut self, ui: &mut Ui<'_>) {
        let has_pending = self
            .oauth_snapshot
            .as_ref()
            .is_some_and(|s| !s.pending_consents.is_empty());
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
        if has_pending {
            ui.request_repaint_after(Duration::from_secs(1));
        }
    }

    fn refresh_oauth_snapshot(&mut self) {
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

    fn has_legacy_static_secrets(&self) -> bool {
        self.auth_token.is_some()
            || self.secrets.auth_token.is_some()
            || self.secrets.oauth_approve_password.is_some()
            || self
                .oauth
                .as_ref()
                .is_some_and(|svc| svc.has_static_approve_password())
    }

    fn clear_legacy_static_secrets(&mut self) {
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

    fn today_tool_call_count(&self) -> usize {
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

    fn connected_client_count(&self) -> usize {
        let active_oauth_clients = self
            .oauth_snapshot
            .as_ref()
            .map(|snap| {
                snap.clients
                    .iter()
                    .filter(|c| {
                        snap.access_tokens
                            .iter()
                            .any(|tok| tok.client_id == c.client_id)
                    })
                    .count()
            })
            .unwrap_or(0);
        active_oauth_clients.max(self.sessions.active_count())
    }

    fn resolve_log_client_label(&self, item: &CachedLogItem) -> String {
        if let Some(ref cid) = item.entry.client_id
            && !cid.trim().is_empty()
        {
            return format_client_display_name(cid);
        }
        if item.entry.session_id.as_deref() == Some("stdio") {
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

    // =========================================================================
    // Focused OAuth Pairing Airlock (100% Aligned to Design Sheet 02)
    // =========================================================================

    fn should_show_focused_consent(&self, wide: bool) -> Option<(OAuthPendingInfo, usize, usize)> {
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

    fn render_focused_consent(&mut self, ui: &mut Ui<'_>, wide: bool) -> bool {
        self.maybe_tick_pending_oauth_snapshot(ui);
        let Some((pending, req_index, req_total)) = self.should_show_focused_consent(wide) else {
            self.airlock_entrance.step(None, DURATION_AIRLOCK, false, false);
            return false;
        };
        let animate_airlock = motion_enabled(ui) && ui.window_focused();
        let (airlock_t, airlock_animating) = self.airlock_entrance.step(
            Some(&pending.nonce),
            DURATION_AIRLOCK,
            animate_airlock,
            true,
        );
        if airlock_animating {
            ui.request_repaint();
        }

        // Dedicated Deep-Forest Security Airlock Palette (Design 02 · OAuth 请求 / 本机确认)
        let airlock_bg = Color::hex(0x131c18);
        let badge_bg = Color::hex(0x21332a);
        let badge_border = Color::hex(0x3a5547);
        let code_box_bg = Color::hex(0x1c2d24);
        let code_box_border = Color::hex(0x355042);
        let hairline = Color::hex(0x23332b);
        let text_primary = Color::hex(0xf2f7f4);
        let text_secondary = Color::hex(0x869a8e);
        let text_label = Color::hex(0x788d81);
        let eyebrow_green = Color::hex(0x88c59d);
        let countdown_amber = Color::hex(0xd9a75a);
        let reject_bg = Color::hex(0x16211c);
        let reject_hover = Color::hex(0x1e2d26);
        let reject_border = Color::hex(0x384e42);
        let approve_mint = Color::hex(0xd3ecce);
        let approve_hover = Color::hex(0xe1f4dd);
        let approve_fg = Color::hex(0x142c1d);

        let lang = self.language;
        let tr = lang.tr();
        let host = Url::parse(&pending.redirect_uri)
            .ok()
            .and_then(|u| u.host_str().map(String::from))
            .unwrap_or_else(|| pending.redirect_uri.clone());
        let brand_name = client_brand_name(&pending.client_id, &pending.redirect_uri);
        let (headline_line1, headline_line2) = lang.fmt_airlock_headline(&brand_name);
        let nonce = pending.nonce.clone();
        let current_mode = lang.mode_short(self.config.security.mode);
        let (tools_line_1, tools_line_2) =
            format_enabled_tools_two_lines(&self.enabled_tools, lang);
        let code_chars: Vec<String> = pending
            .pairing_code
            .trim()
            .chars()
            .map(|c| c.to_string())
            .collect();

        let mut later = false;
        let mut reject = false;
        let mut approve = false;
        let mut toggle_lang = false;
        let maximized = ui.window_maximized();
        let frame_border = Color::hex(0x283c31);
        let chrome_hairline = Color::hex(0x1d2c24);

        ui.container(
            Style::column()
                .fill()
                .bg(airlock_bg)
                .when(!maximized, |s| {
                    s.rounded(WINDOW_CORNER_RADIUS)
                        .overflow_hidden()
                        .border(1, frame_border)
                }),
        )
        .children(|ui| {
            // Unified Cross-Platform Sticky Airlock Titlebar (Draggable + Custom Window Controls)
            ui.column().w_fill().bg(airlock_bg).children(|ui| {
                ui.row()
                    .w_fill()
                    .h(44)
                    .pl(14)
                    .pr(9)
                    .items_center()
                    .drag_window()
                    .children(|ui| {
                        let (_, back_resp) = ui
                            .container(
                                Style::row()
                                    .h(30)
                                    .px(9)
                                    .gap(5)
                                    .rounded(8)
                                    .items_center(),
                            )
                            .hover(|s| s.bg(Color::hex(0xffffff).alpha(0.06)))
                            .active(|s| s.bg(Color::hex(0xffffff).alpha(0.11)))
                            .children_with_response(|ui| {
                                ui.icon(IconName::ChevronLeft)
                                    .size(15)
                                    .text_color(Color::hex(0xb9c9c0));
                                ui.text(tr.airlock_later)
                                    .text_size(13)
                                    .font_medium()
                                    .text_color(Color::hex(0xc7d5cd));
                            });
                        if back_resp.hovered() {
                            ui.set_cursor(CursorIcon::Pointer);
                        }
                        if back_resp.clicked() {
                            later = true;
                        }

                        ui.spacer();

                        ui.row().gap(8).items_center().children(|ui| {
                            ui.text(format!("REQUEST {req_index:02} / {req_total:02}"))
                                .mono()
                                .text_size(10.5)
                                .text_color(Color::hex(0x6d8275));
                            let (_, lang_resp) = ui
                                .container(
                                    Style::row()
                                        .min_w(28)
                                        .h(24)
                                        .px(6)
                                        .rounded(6)
                                        .bg(Color::hex(0x1b2b23))
                                        .border(1, Color::hex(0x314a3d))
                                        .center(),
                                )
                                .hover(|s| s.bg(Color::hex(0x25392f)))
                                .active(|s| s.bg(Color::hex(0x2d463a)))
                                .children_with_response(|ui| {
                                    ui.text(lang.topbar_badge())
                                        .mono()
                                        .text_size(10.5)
                                        .font_bold()
                                        .text_color(Color::hex(0xcce2d5));
                                });
                            if lang_resp.hovered() {
                                ui.set_cursor(CursorIcon::Pointer);
                            }
                            ui.tooltip(
                                &lang_resp,
                                lang.fmt_language_tooltip(mod_shortcut_prefix()),
                            );
                            if lang_resp.clicked() {
                                toggle_lang = true;
                            }
                            ui.column()
                                .w(1)
                                .h(15)
                                .bg(Color::hex(0x263a30))
                                .children(|_| {});
                            render_window_controls(ui, WindowChromeTone::Airlock, lang);
                        });
                    });
                ui.row()
                    .w_fill()
                    .h(1)
                    .bg(chrome_hairline)
                    .children(|_| {});
            });

            ui.scroll().fill().children(|ui| {
                ui.row()
                    .w_fill()
                    .px(26)
                    .pt(18)
                    .pb(24)
                    .justify_center()
                    .children(|ui| {
                        let rise_y = (1.0 - airlock_t) * 12.0;
                        let body_alpha = lerp(0.32, 1.0, airlock_t);
                        ui.column()
                            .w_fill()
                            .max_w(472)
                            .gap(18)
                            .opacity(body_alpha)
                            .offset(0.0, rise_y)
                            .children(|ui| {
                            // Key Squircle Emblem (52x52)
                            ui.container(
                                Style::row()
                                    .w(52)
                                    .h(52)
                                    .rounded(15)
                                    .bg(badge_bg)
                                    .border(1, badge_border)
                                    .center(),
                            )
                            .children(|ui| {
                                render_diagonal_key_glyph(ui, 23, Color::hex(0xa2d7b5));
                            });

                            // Eyebrow + 2-Line Bold Display Title + Calm Guidance
                            ui.column().w_fill().gap(8).children(|ui| {
                                ui.text(tr.airlock_eyebrow)
                                    .text_size(12.5)
                                    .font_semibold()
                                    .text_color(eyebrow_green);

                                ui.column().gap(2).children(|ui| {
                                    ui.text(headline_line1)
                                        .text_size(27)
                                        .line_height(35)
                                        .font_bold()
                                        .text_color(text_primary);
                                    ui.text(headline_line2)
                                        .text_size(27)
                                        .line_height(35)
                                        .font_bold()
                                        .text_color(text_primary);
                                });

                                ui.text(tr.airlock_guidance)
                                    .text_size(13)
                                    .line_height(20)
                                    .text_color(text_secondary);
                            });

                            // Pairing Code Showcase Card
                            ui.container(
                                Style::column()
                                    .w_fill()
                                    .px(20)
                                    .py(22)
                                    .gap(10)
                                    .rounded(18)
                                    .bg(code_box_bg)
                                    .border(1, code_box_border)
                                    .items_center(),
                            )
                            .children(|ui| {
                                ui.text(tr.airlock_code_title)
                                    .text_size(12)
                                    .text_color(Color::hex(0x88a092));

                                ui.row().gap(6).items_center().children(|ui| {
                                    let total_chars = code_chars.len();
                                    for (idx, ch) in code_chars.iter().enumerate() {
                                        let char_t =
                                            KeyedEntrance::staggered(airlock_t, idx, total_chars);
                                        ui.container(
                                            Style::row()
                                                .opacity(lerp(0.25, 1.0, char_t))
                                                .offset(0.0, (1.0 - char_t) * 6.0),
                                        )
                                        .children(|ui| {
                                            ui.text(ch)
                                                .mono()
                                                .text_size(31)
                                                .font_bold()
                                                .text_color(text_primary);
                                        });
                                    }
                                });

                                ui.text(tr.airlock_code_warning)
                                    .text_size(11.5)
                                    .text_color(Color::hex(0x789082));
                            });

                            // 4 Hairline-Divided Key-Value Metadata Rows
                            ui.column().w_fill().gap(0).pt(2).children(|ui| {
                                ui.row().w_fill().h(1).bg(hairline).children(|_| {});

                                // Row 1: Client
                                ui.row()
                                    .w_fill()
                                    .py(13)
                                    .gap(16)
                                    .justify_between()
                                    .items_center()
                                    .children(|ui| {
                                        ui.text(tr.airlock_meta_client)
                                            .text_size(12.5)
                                            .text_color(text_label);
                                        ui.text(&pending.client_id)
                                            .mono()
                                            .text_size(13)
                                            .font_medium()
                                            .text_color(text_primary)
                                            .selectable();
                                    });
                                ui.row().w_fill().h(1).bg(hairline).children(|_| {});

                                // Row 2: Callback Host
                                ui.row()
                                    .w_fill()
                                    .py(13)
                                    .gap(16)
                                    .justify_between()
                                    .items_center()
                                    .children(|ui| {
                                        ui.text(tr.airlock_meta_callback)
                                            .text_size(12.5)
                                            .text_color(text_label);
                                        ui.text(&host)
                                            .text_size(13.5)
                                            .font_semibold()
                                            .text_color(text_primary)
                                            .selectable();
                                    });
                                ui.row().w_fill().h(1).bg(hairline).children(|_| {});

                                // Row 3: Permission
                                ui.row()
                                    .w_fill()
                                    .py(13)
                                    .gap(16)
                                    .justify_between()
                                    .items_center()
                                    .children(|ui| {
                                        ui.text(tr.airlock_meta_permission)
                                            .text_size(12.5)
                                            .text_color(text_label);
                                        ui.text(current_mode)
                                            .text_size(13)
                                            .font_semibold()
                                            .text_color(text_primary);
                                    });
                                ui.row().w_fill().h(1).bg(hairline).children(|_| {});

                                // Row 4: Enabled Tools (1 or 2 right-aligned lines)
                                ui.row()
                                    .w_fill()
                                    .py(13)
                                    .gap(16)
                                    .justify_between()
                                    .items_start()
                                    .children(|ui| {
                                        ui.text(tr.airlock_meta_tools)
                                            .text_size(12.5)
                                            .text_color(text_label);
                                        ui.column().gap(4).items_end().children(|ui| {
                                            ui.text(&tools_line_1)
                                                .mono()
                                                .text_size(12.5)
                                                .font_semibold()
                                                .text_color(text_primary);
                                            if let Some(ref line2) = tools_line_2 {
                                                ui.text(line2)
                                                    .mono()
                                                    .text_size(12.5)
                                                    .font_semibold()
                                                    .text_color(text_primary);
                                            }
                                        });
                                    });
                                ui.row().w_fill().h(1).bg(hairline).children(|_| {});
                            });

                            // Countdown + Action Buttons + Assurance Footer
                            ui.column().w_fill().gap(13).pt(4).items_center().children(|ui| {
                                ui.row().gap(7).items_center().children(|ui| {
                                    ui.icon(IconName::Clock)
                                        .size(14)
                                        .text_color(countdown_amber);
                                    ui.text(lang.fmt_airlock_countdown(pending.remaining_secs))
                                        .text_size(12.5)
                                        .text_color(countdown_amber);
                                });

                                ui.row().w_fill().gap(12).children(|ui| {
                                    let (_, reject_resp) = ui
                                        .container(
                                            Style::row()
                                                .w(Sizing::Grow(1.0))
                                                .h(48)
                                                .rounded(14)
                                                .bg(reject_bg)
                                                .border(1, reject_border)
                                                .center(),
                                        )
                                        .hover(|s| s.bg(reject_hover))
                                        .active(|s| s.bg(Color::hex(0x25382f)))
                                        .children_with_response(|ui| {
                                            ui.text(tr.airlock_reject)
                                                .text_size(14)
                                                .font_semibold()
                                                .text_color(Color::hex(0xe6eee9));
                                        });
                                    if reject_resp.hovered() {
                                        ui.set_cursor(CursorIcon::Pointer);
                                    }
                                    if reject_resp.clicked() {
                                        reject = true;
                                    }

                                    let (_, approve_resp) = ui
                                        .container(
                                            Style::row()
                                                .w(Sizing::Grow(1.55))
                                                .h(48)
                                                .rounded(14)
                                                .bg(approve_mint)
                                                .center(),
                                        )
                                        .hover(|s| s.bg(approve_hover))
                                        .active(|s| s.bg(Color::hex(0xbfdfba)))
                                        .children_with_response(|ui| {
                                            ui.text(tr.airlock_approve)
                                                .text_size(14)
                                                .font_bold()
                                                .text_color(approve_fg);
                                        });
                                    if approve_resp.hovered() {
                                        ui.set_cursor(CursorIcon::Pointer);
                                    }
                                    if approve_resp.clicked() {
                                        approve = true;
                                    }
                                });

                                if self.config.security.mode == SecurityMode::Full {
                                    ui.text(tr.airlock_full_mode_notice)
                                        .text_size(11.5)
                                        .text_color(countdown_amber);
                                } else {
                                    ui.text(tr.airlock_safe_notice)
                                        .text_size(11.5)
                                        .text_color(Color::hex(0x687c70));
                                }
                            });
                        });
                    });
            });
        });

        if toggle_lang {
            self.toggle_language(ui);
        }
        if later {
            self.inspecting_consent_nonce = None;
            self.dismissed_consent_nonce = Some(nonce);
        } else if reject || approve {
            self.inspecting_consent_nonce = None;
            if let Some(svc) = &self.oauth {
                if reject {
                    svc.reject_pending_consent(&nonce);
                } else {
                    svc.approve_pending_consent(&nonce);
                }
            }
            self.refresh_oauth_snapshot();
            ui.toast(if reject {
                tr.toast_oauth_rejected
            } else {
                tr.toast_oauth_approved
            });
        }
        true
    }

    // =========================================================================
    // Sleek Single-Row Amber Pending Banner (100% Aligned to Design Sheet 01)
    // =========================================================================

    fn render_pending_consents_banner(&mut self, ui: &mut Ui<'_>, wide: bool) {
        self.maybe_tick_pending_oauth_snapshot(ui);
        let Some(snap) = self.oauth_snapshot.clone() else {
            self.banner_entrance.step(None, DURATION_STANDARD, false, false);
            return;
        };
        if snap.pending_consents.is_empty() {
            self.banner_entrance.step(None, DURATION_STANDARD, false, false);
            return;
        }
        let first_nonce = snap.pending_consents[0].nonce.as_str();
        let (banner_t, banner_anim) = self.banner_entrance.step(
            Some(first_nonce),
            DURATION_STANDARD,
            motion_enabled(ui) && ui.window_focused(),
            true,
        );
        if banner_anim {
            ui.request_repaint();
        }

        let t = ui.theme();
        let lang = self.language;
        let tr = lang.tr();
        let mode_label = lang.mode_short(self.config.security.mode);
        let mut mutated = false;

        let banner_bg = theme_color(&t, Color::hex(0xfbf1e0), Color::hex(0x2e251c));
        let banner_border = theme_color(&t, Color::hex(0xe2c38e), Color::hex(0x5b452b));
        let key_box_bg = theme_color(&t, Color::hex(0xf3dfbc), Color::hex(0x3f301e));
        let key_box_border = theme_color(&t, Color::hex(0xdcba81), Color::hex(0x574229));
        let key_fg = theme_color(&t, Color::hex(0x9e6218), Color::hex(0xebb055));
        let sub_fg = theme_color(&t, Color::hex(0x786043), Color::hex(0xb9a68f));
        let reject_bg = theme_color(&t, Color::hex(0xf5e7ce), Color::hex(0x282018));
        let reject_border = theme_color(&t, Color::hex(0xd6b57f), Color::hex(0x57442f));
        let reject_fg = theme_color(&t, Color::hex(0x47341d), Color::hex(0xe6dcd0));

        ui.column()
            .w_fill()
            .gap(10)
            .opacity(lerp(0.35, 1.0, banner_t))
            .offset(0.0, -(1.0 - banner_t) * 8.0)
            .children(|ui| {
            for pending in &snap.pending_consents {
                let brand = client_brand_name(&pending.client_id, &pending.redirect_uri);
                let nonce = pending.nonce.clone();

                ui.key(("global_pending", &pending.nonce), |ui| {
                    ui.container(
                        Style::column()
                            .w_fill()
                            .px(18)
                            .py(14)
                            .rounded(14)
                            .bg(banner_bg)
                            .border(1, banner_border),
                    )
                    .children(|ui| {
                        if wide {
                            ui.row()
                                .w_fill()
                                .justify_between()
                                .items_center()
                                .gap(16)
                                .children(|ui| {
                                    ui.row().gap(14).items_center().w_fill().children(|ui| {
                                        ui.container(
                                            Style::row()
                                                .w(40)
                                                .h(40)
                                                .rounded(10)
                                                .bg(key_box_bg)
                                                .border(1, key_box_border)
                                                .center(),
                                        )
                                        .children(|ui| {
                                            render_diagonal_key_glyph(ui, 18, key_fg);
                                        });

                                        ui.column().gap(4).w_fill().children(|ui| {
                                            ui.row().gap(8).items_center().children(|ui| {
                                                ui.text(lang.fmt_pending_banner_title(&brand))
                                                    .text_size(14)
                                                    .font_bold();
                                                ui.row()
                                                    .w(7)
                                                    .h(7)
                                                    .rounded_full()
                                                    .bg(key_fg)
                                                    .children(|_| {});
                                            });

                                            ui.row().gap(0).items_center().children(|ui| {
                                                ui.text(tr.banner_verify_code_prefix)
                                                    .text_size(12)
                                                    .text_color(sub_fg);
                                                ui.text(&pending.pairing_code)
                                                    .mono()
                                                    .text_size(12)
                                                    .font_semibold()
                                                    .text_color(key_fg)
                                                    .selectable();
                                                ui.text(lang.fmt_pending_banner_wide_suffix(
                                                    mode_label,
                                                    pending.remaining_secs,
                                                ))
                                                .text_size(12)
                                                .text_color(sub_fg);
                                            });
                                        });
                                    });

                                    ui.row().gap(10).items_center().children(|ui| {
                                        if render_custom_button(
                                            ui,
                                            tr.airlock_reject,
                                            None,
                                            None,
                                            36,
                                            16,
                                            9.0,
                                            reject_bg,
                                            reject_bg.mix(Color::hex(0xffffff), 0.06),
                                            Some(reject_border),
                                            reject_fg,
                                            12.5,
                                            false,
                                        ) {
                                            if let Some(ref svc) = self.oauth {
                                                svc.reject_pending_consent(&nonce);
                                                mutated = true;
                                            }
                                            ui.toast(tr.toast_oauth_rejected);
                                        }

                                        if render_custom_button(
                                            ui,
                                            tr.banner_verify_and_approve,
                                            None,
                                            Some(IconName::ArrowRight),
                                            36,
                                            16,
                                            9.0,
                                            t.accent,
                                            t.accent_hover,
                                            None,
                                            t.accent_foreground,
                                            12.5,
                                            true,
                                        ) {
                                            self.dismissed_consent_nonce = None;
                                            self.inspecting_consent_nonce = Some(nonce.clone());
                                        }
                                    });
                                });
                        } else {
                            // Compact banner when `< Later` was tapped in narrow window
                            ui.column().w_fill().gap(10).children(|ui| {
                                ui.row().gap(12).items_center().w_fill().children(|ui| {
                                    ui.container(
                                        Style::row()
                                            .w(36)
                                            .h(36)
                                            .rounded(10)
                                            .bg(key_box_bg)
                                            .border(1, key_box_border)
                                            .center(),
                                    )
                                    .children(|ui| {
                                        render_diagonal_key_glyph(ui, 16, key_fg);
                                    });
                                    ui.column().gap(2).w_fill().children(|ui| {
                                        ui.row().gap(6).items_center().children(|ui| {
                                            ui.text(lang.fmt_pending_banner_title(&brand))
                                                .text_size(13.5)
                                                .font_bold();
                                            ui.row()
                                                .w(6)
                                                .h(6)
                                                .rounded_full()
                                                .bg(key_fg)
                                                .children(|_| {});
                                        });
                                        ui.text(lang.fmt_pending_banner_compact_meta(
                                            &pending.pairing_code,
                                            pending.remaining_secs,
                                        ))
                                        .text_size(12)
                                        .text_color(sub_fg);
                                    });
                                });
                                ui.row().w_fill().justify_end().gap(8).children(|ui| {
                                    if render_custom_button(
                                        ui,
                                        tr.airlock_reject,
                                        None,
                                        None,
                                        34,
                                        14,
                                        9.0,
                                        reject_bg,
                                        reject_bg.mix(Color::hex(0xffffff), 0.06),
                                        Some(reject_border),
                                        reject_fg,
                                        12.0,
                                        false,
                                    ) {
                                        if let Some(ref svc) = self.oauth {
                                            svc.reject_pending_consent(&nonce);
                                            mutated = true;
                                        }
                                        ui.toast(tr.toast_oauth_rejected);
                                    }
                                    if render_custom_button(
                                        ui,
                                        tr.banner_verify_and_approve,
                                        None,
                                        Some(IconName::ArrowRight),
                                        34,
                                        14,
                                        9.0,
                                        t.accent,
                                        t.accent_hover,
                                        None,
                                        t.accent_foreground,
                                        12.0,
                                        true,
                                    ) {
                                        self.dismissed_consent_nonce = None;
                                        self.inspecting_consent_nonce = Some(nonce.clone());
                                    }
                                });
                            });
                        }
                    });
                });
            }
        });

        if mutated {
            self.refresh_oauth_snapshot();
        }
    }

    fn render_update_prompt_banner(&mut self, ui: &mut Ui<'_>, wide: bool) {
        if self.active_tab == NavTab::Settings || !self.update_ui.prompt_open {
            self.update_banner_entrance
                .step(None, DURATION_STANDARD, false, false);
            return;
        }
        let Some(prompt) = update_prompt_content(
            self.update_ui.snapshot.as_ref(),
            self.ui_state.skipped_update_version.as_deref(),
        ) else {
            self.update_banner_entrance
                .step(None, DURATION_STANDARD, false, false);
            return;
        };

        let key = format!(
            "{}:{}",
            prompt.version,
            if prompt.ready_to_restart { "ready" } else { "avail" }
        );
        let (banner_t, banner_anim) = self.update_banner_entrance.step(
            Some(key.as_str()),
            DURATION_STANDARD,
            motion_enabled(ui) && ui.window_focused(),
            true,
        );
        if banner_anim {
            ui.request_repaint();
        }

        let t = ui.theme();
        let lang = self.language;
        let tr = lang.tr();
        let banner_bg = theme_color(&t, Color::hex(0xeaf3e9), Color::hex(0x182b25));
        let banner_border = theme_color(&t, Color::hex(0xa8c8a9), Color::hex(0x2f584b));
        let icon_box_bg = theme_color(&t, Color::hex(0xd6e8d4), Color::hex(0x203b32));
        let icon_box_border = theme_color(&t, Color::hex(0x9bc09d), Color::hex(0x366556));
        let accent_fg = theme_color(&t, Color::hex(0x235431), Color::hex(0x7be0b9));
        let sub_fg = theme_color(&t, Color::hex(0x4c6150), Color::hex(0x9cb5ae));
        let sec_bg = theme_color(&t, Color::hex(0xdfece0), Color::hex(0x152520));
        let sec_border = theme_color(&t, Color::hex(0xa6c5a7), Color::hex(0x2d5347));
        let sec_fg = theme_color(&t, Color::hex(0x233b29), Color::hex(0xdbeee7));

        let title = lang.fmt_update_banner_title(&prompt.version, prompt.ready_to_restart);
        let detail = lang.fmt_update_banner_detail(
            &prompt.current_version,
            &prompt.version,
            prompt.ready_to_restart,
            prompt.can_install_in_app,
        );

        let mut do_dismiss = false;
        let mut do_skip = false;
        let mut do_install = false;
        let mut do_restart = false;
        let mut do_open_releases = false;

        ui.column()
            .w_fill()
            .opacity(lerp(0.35, 1.0, banner_t))
            .offset(0.0, -(1.0 - banner_t) * 8.0)
            .children(|ui| {
                ui.container(
                    Style::column()
                        .w_fill()
                        .px(18)
                        .py(14)
                        .gap(12)
                        .rounded(14)
                        .bg(banner_bg)
                        .border(1, banner_border),
                )
                .children(|ui| {
                    if wide {
                        ui.row()
                            .w_fill()
                            .justify_between()
                            .items_center()
                            .gap(16)
                            .children(|ui| {
                                ui.row().gap(14).items_center().w_fill().children(|ui| {
                                    ui.container(
                                        Style::row()
                                            .w(38)
                                            .h(38)
                                            .rounded(10)
                                            .bg(icon_box_bg)
                                            .border(1, icon_box_border)
                                            .center(),
                                    )
                                    .children(|ui| {
                                        ui.icon(IconName::Refresh).size(17).text_color(accent_fg);
                                    });

                                    ui.column().gap(3).w_fill().children(|ui| {
                                        ui.text(&title).text_size(13.5).font_bold();
                                        ui.text(&detail).text_size(12).text_color(sub_fg);
                                    });
                                });

                                ui.row().gap(8).items_center().children(|ui| {
                                    if render_custom_button(
                                        ui,
                                        tr.update_btn_later,
                                        None,
                                        None,
                                        32,
                                        12,
                                        8.5,
                                        sec_bg,
                                        sec_bg.mix(Color::hex(0xffffff), 0.06),
                                        Some(sec_border),
                                        sec_fg,
                                        12.0,
                                        false,
                                    ) {
                                        do_dismiss = true;
                                    }
                                    if !prompt.ready_to_restart
                                        && render_custom_button(
                                            ui,
                                            tr.update_btn_skip_version,
                                            None,
                                            None,
                                            32,
                                            12,
                                            8.5,
                                            sec_bg,
                                            sec_bg.mix(Color::hex(0xffffff), 0.06),
                                            Some(sec_border),
                                            sec_fg,
                                            12.0,
                                            false,
                                        )
                                    {
                                        do_skip = true;
                                    }
                                    if prompt.ready_to_restart {
                                        if render_custom_button(
                                            ui,
                                            if self.update_ui.restarting {
                                                tr.update_btn_restarting
                                            } else {
                                                tr.update_btn_restart_now
                                            },
                                            Some(IconName::Refresh),
                                            None,
                                            32,
                                            14,
                                            8.5,
                                            t.accent,
                                            t.accent_hover,
                                            None,
                                            t.accent_foreground,
                                            12.0,
                                            true,
                                        ) && !self.update_ui.restarting
                                        {
                                            do_restart = true;
                                        }
                                    } else if prompt.can_install_in_app {
                                        if render_custom_button(
                                            ui,
                                            tr.update_btn_install,
                                            None,
                                            Some(IconName::ArrowRight),
                                            32,
                                            14,
                                            8.5,
                                            t.accent,
                                            t.accent_hover,
                                            None,
                                            t.accent_foreground,
                                            12.0,
                                            true,
                                        ) {
                                            do_install = true;
                                        }
                                    } else if render_custom_button(
                                        ui,
                                        tr.update_btn_open_releases,
                                        None,
                                        Some(IconName::ArrowRight),
                                        32,
                                        14,
                                        8.5,
                                        t.accent,
                                        t.accent_hover,
                                        None,
                                        t.accent_foreground,
                                        12.0,
                                        true,
                                    ) {
                                        do_open_releases = true;
                                    }
                                });
                            });
                    } else {
                        ui.column().w_fill().gap(10).children(|ui| {
                            ui.row().w_fill().gap(11).items_center().children(|ui| {
                                ui.container(
                                    Style::row()
                                        .w(34)
                                        .h(34)
                                        .rounded(9)
                                        .bg(icon_box_bg)
                                        .border(1, icon_box_border)
                                        .center(),
                                )
                                .children(|ui| {
                                    ui.icon(IconName::Refresh).size(15).text_color(accent_fg);
                                });
                                ui.column().gap(2).w_fill().children(|ui| {
                                    ui.text(&title).text_size(13).font_bold();
                                    ui.text(&detail).text_size(11.5).text_color(sub_fg);
                                });
                            });
                            ui.row().w_fill().justify_end().gap(8).children(|ui| {
                                if render_custom_button(
                                    ui,
                                    tr.update_btn_later,
                                    None,
                                    None,
                                    30,
                                    11,
                                    8.0,
                                    sec_bg,
                                    sec_bg.mix(Color::hex(0xffffff), 0.06),
                                    Some(sec_border),
                                    sec_fg,
                                    11.5,
                                    false,
                                ) {
                                    do_dismiss = true;
                                }
                                if !prompt.ready_to_restart
                                    && render_custom_button(
                                        ui,
                                        tr.update_btn_skip_version,
                                        None,
                                        None,
                                        30,
                                        11,
                                        8.0,
                                        sec_bg,
                                        sec_bg.mix(Color::hex(0xffffff), 0.06),
                                        Some(sec_border),
                                        sec_fg,
                                        11.5,
                                        false,
                                    )
                                {
                                    do_skip = true;
                                }
                                if prompt.ready_to_restart {
                                    if render_custom_button(
                                        ui,
                                        if self.update_ui.restarting {
                                            tr.update_btn_restarting
                                        } else {
                                            tr.update_btn_restart_now
                                        },
                                        Some(IconName::Refresh),
                                        None,
                                        30,
                                        13,
                                        8.0,
                                        t.accent,
                                        t.accent_hover,
                                        None,
                                        t.accent_foreground,
                                        11.5,
                                        true,
                                    ) && !self.update_ui.restarting
                                    {
                                        do_restart = true;
                                    }
                                } else if prompt.can_install_in_app {
                                    if render_custom_button(
                                        ui,
                                        tr.update_btn_install,
                                        None,
                                        None,
                                        30,
                                        13,
                                        8.0,
                                        t.accent,
                                        t.accent_hover,
                                        None,
                                        t.accent_foreground,
                                        11.5,
                                        true,
                                    ) {
                                        do_install = true;
                                    }
                                } else if render_custom_button(
                                    ui,
                                    tr.update_btn_open_releases,
                                    None,
                                    None,
                                    30,
                                    13,
                                    8.0,
                                    t.accent,
                                    t.accent_hover,
                                    None,
                                    t.accent_foreground,
                                    11.5,
                                    true,
                                ) {
                                    do_open_releases = true;
                                }
                            });
                        });
                    }
                });
            });

        if do_dismiss {
            self.update_ui.prompt_open = false;
        }
        if do_skip {
            self.ui_state.skipped_update_version = Some(prompt.version);
            self.update_ui.prompt_open = false;
            self.flush_ui_state();
        }
        if do_install {
            self.sync_settings_draft();
            self.active_tab = NavTab::Settings;
            self.start_update_install();
        }
        if do_restart {
            self.start_update_restart();
        }
        if do_open_releases {
            self.update_ui.prompt_open = false;
            let _ = open_releases_page();
        }
    }

    fn render_top_update_pill(&self, ui: &mut Ui<'_>, compact: bool) -> bool {
        let Some(badge) = self.header_update_badge() else {
            return false;
        };
        let t = ui.theme();
        let lang = self.language;
        let (label, bg, hover_bg, border_c, fg) = match badge {
            UpdateBadgeState::ReadyToRestart { version } => (
                lang.fmt_update_top_badge_ready(&version),
                theme_color(&t, Color::hex(0xd8ecd7), Color::hex(0x1b3b30)),
                theme_color(&t, Color::hex(0xcbe4ca), Color::hex(0x22493b)),
                theme_color(&t, Color::hex(0x95be96), Color::hex(0x366c58)),
                theme_color(&t, Color::hex(0x1e502b), Color::hex(0x88e8c3)),
            ),
            UpdateBadgeState::InProgress { phase, percent } => (
                lang.fmt_update_top_badge_progress(
                    percent,
                    phase == UpdatePhase::Installing || phase == UpdatePhase::Verifying,
                ),
                theme_color(&t, Color::hex(0xe4efe3), Color::hex(0x182f29)),
                theme_color(&t, Color::hex(0xd9e8d8), Color::hex(0x1f3b34)),
                theme_color(&t, Color::hex(0xaac7aa), Color::hex(0x315b4f)),
                theme_color(&t, Color::hex(0x285634), Color::hex(0x7adbb5)),
            ),
            UpdateBadgeState::Available { version } => (
                lang.fmt_update_top_badge_available(&version),
                theme_color(&t, Color::hex(0xf6ead3), Color::hex(0x312618)),
                theme_color(&t, Color::hex(0xefe0c3), Color::hex(0x3c2e1d)),
                theme_color(&t, Color::hex(0xd8b881), Color::hex(0x5c4629)),
                theme_color(&t, Color::hex(0x895313), Color::hex(0xebb057)),
            ),
        };
        let radius = if compact { 15.0 } else { 8.0 };
        let (_, resp) = ui
            .container(
                Style::row()
                    .h(30)
                    .px(10)
                    .gap(6)
                    .rounded(radius)
                    .bg(bg)
                    .border(1, border_c)
                    .items_center(),
            )
            .hover(|s| s.bg(hover_bg))
            .active(|s| s.bg(bg.mix(Color::hex(0x000000), 0.12)))
            .children_with_response(|ui| {
                ui.icon(IconName::Refresh).size(12.5).text_color(fg);
                ui.text(label)
                    .text_size(11.5)
                    .font_semibold()
                    .text_color(fg);
            });
        if resp.hovered() {
            ui.set_cursor(CursorIcon::Pointer);
        }
        resp.clicked()
    }

    /// Trigger a non-blocking background audit log reload when the Tokio runtime is active,
    /// falling back to synchronous reload only in headless/offscreen tests without a runtime.
    fn request_log_reload(&mut self) -> Option<usize> {
        let Some(path) = self.audit.log_file() else {
            self.logs.clear();
            self.blocked_log_count = 0;
            self.logs_revision = self.logs_revision.wrapping_add(1);
            return Some(0);
        };
        if let Some(ref rt) = self.runtime {
            let tx = self.event_tx.clone();
            let waker_slot = self.shared_waker.clone();
            rt.spawn_blocking(move || {
                let entries = load_recent_audit_entries(&path, MAX_IN_MEMORY_LOGS);
                let _ = tx.send(RuntimeEvent::LogsReloaded(entries));
                wake_ui(&waker_slot);
            });
            None
        } else {
            let entries = load_recent_audit_entries(&path, MAX_IN_MEMORY_LOGS);
            let count = entries.len();
            self.replace_logs(entries);
            Some(count)
        }
    }

    /// Return matching row indices cached by `(logs_revision, log_filter, query)` so 60fps
    /// page transitions and ambient animations never re-scan 1,000 log entries per frame.
    fn filtered_log_indices(&mut self) -> Arc<[usize]> {
        let q = self.log_search.trim().to_lowercase();
        if let Some((rev, flt, ref cached_q, ref cached_indices)) = self.cached_filtered_logs
            && rev == self.logs_revision
            && flt == self.log_filter
            && cached_q == &q
        {
            return cached_indices.clone();
        }
        let mut indices = Vec::with_capacity(MAX_VISIBLE_LOG_ROWS.min(self.logs.len()));
        for (idx, item) in self.logs.iter().enumerate() {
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
        self.cached_filtered_logs = Some((self.logs_revision, self.log_filter, q, arc_indices.clone()));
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

    fn mcp_endpoint_url(&self) -> String {
        format!("{}/mcp", self.base_service_url())
    }

    fn primary_workspace_label(&self) -> String {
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

    fn multi_workspace_alias_summary(&self) -> String {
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

    // =========================================================================
    // Wide Left Sidebar & Top Page Chrome (100% Aligned to Design Sheet 01)
    // =========================================================================

    fn render_sidebar(&mut self, ui: &mut Ui<'_>) {
        let t = ui.theme();
        let tr = self.language.tr();
        let pending_count = self
            .oauth_snapshot
            .as_ref()
            .map(|s| s.pending_consents.len())
            .unwrap_or(0);
        let is_running = matches!(self.server_status, ServerStatus::Running { .. });
        let bind = self.config.server.bind.clone();
        let mut next_tab = self.active_tab;

        let nav_bg = theme_color(&t, Color::hex(0xecefe7), Color::hex(0x14191f));
        let nav_divider = theme_color(&t, Color::hex(0xdce1d6), Color::hex(0x232b33));
        let status_card_bg = theme_color(&t, Color::hex(0xf7f8f4), Color::hex(0x171f26));
        let status_card_border = theme_color(&t, Color::hex(0xd6ded0), Color::hex(0x25313a));

        ui.row().h_fill().children(|ui| {
            ui.column()
                .w(SIDEBAR_WIDTH)
                .h_fill()
                .px(14)
                .pt(12)
                .pb(18)
                .gap(8)
                .bg(nav_bg)
                .children(|ui| {
                    // Draggable Brand Lockup: Waldo / LOCAL MCP GATEWAY (single-line subtitle)
                    ui.row()
                        .w_fill()
                        .pl(6)
                        .pr(2)
                        .pt(4)
                        .pb(14)
                        .gap(11)
                        .items_center()
                        .drag_window()
                        .children(|ui| {
                            let beacon = if is_running {
                                t.success
                            } else {
                                t.muted_foreground
                            };
                            render_waldo_logo(ui, 36, beacon);
                            ui.column().gap(2).children(|ui| {
                                ui.text("Waldo").text_size(16.5).font_bold();
                                ui.text("LOCAL MCP GATEWAY")
                                    .mono()
                                    .text_size(9.5)
                                    .text_color(t.muted_foreground);
                            });
                        });

                    // Uppercase Group Eyebrow
                    ui.row().w_fill().px(8).pb(4).children(|ui| {
                        ui.text("WORKSPACE")
                            .mono()
                            .text_size(10)
                            .font_semibold()
                            .text_color(theme_color(
                                &t,
                                Color::hex(0x748175),
                                Color::hex(0x63747d),
                            ));
                    });

                    // 5 Custom Navigation Items with Gliding Capsule & Glowing Left Emerald Bar
                    let active_nav_idx = match self.active_tab {
                        NavTab::Status => 0,
                        NavTab::Workspaces => 1,
                        NavTab::Logs => 2,
                        NavTab::OAuth => 3,
                        NavTab::Settings => 4,
                    };
                    let nav_slot = ui.animate_with(
                        "sidebar_nav_slot",
                        active_nav_idx as f32,
                        motion_glide(),
                    );
                    let nav_in_flight = (nav_slot - active_nav_idx as f32).abs() > 0.002;
                    let pill_bg = theme_color(&t, Color::hex(0xdcead9), Color::hex(0x1b3833));
                    let pill_border = theme_color(&t, Color::hex(0xb2caaf), Color::hex(0x2e5249));
                    let pill_bar = theme_color(&t, Color::hex(0x2f5b3b), Color::hex(0x67d5ac));

                    ui.stack().w_fill().children(|ui| {
                        ui.container(
                            Style::row()
                                .w_fill()
                                .h(42)
                                .rounded(11)
                                .bg(pill_bg)
                                .border(1, pill_border)
                                .items_center()
                                .offset(0.0, nav_slot * 46.0),
                        )
                        .children(|ui| {
                            ui.row().w(3).h(18).rounded(2).bg(pill_bar).children(|_| {});
                        });

                        ui.column().w_fill().gap(4).children(|ui| {
                            if render_sidebar_nav_item(
                                ui,
                                "nav_status",
                                tr.nav_overview,
                                SidebarGlyph::Icon(IconName::Home),
                                self.active_tab == NavTab::Status,
                                nav_in_flight,
                                None,
                            ) {
                                next_tab = NavTab::Status;
                            }
                            if render_sidebar_nav_item(
                                ui,
                                "nav_workspaces",
                                tr.nav_workspaces,
                                SidebarGlyph::Icon(IconName::Folders),
                                self.active_tab == NavTab::Workspaces,
                                nav_in_flight,
                                None,
                            ) {
                                next_tab = NavTab::Workspaces;
                            }
                            if render_sidebar_nav_item(
                                ui,
                                "nav_logs",
                                tr.nav_logs,
                                SidebarGlyph::Pulse,
                                self.active_tab == NavTab::Logs,
                                nav_in_flight,
                                None,
                            ) {
                                next_tab = NavTab::Logs;
                            }
                            if render_sidebar_nav_item(
                                ui,
                                "nav_oauth",
                                tr.nav_oauth,
                                SidebarGlyph::KeyDiagonal,
                                self.active_tab == NavTab::OAuth,
                                nav_in_flight,
                                (pending_count > 0).then_some(pending_count),
                            ) {
                                next_tab = NavTab::OAuth;
                            }
                            if render_sidebar_nav_item(
                                ui,
                                "nav_settings",
                                tr.nav_settings,
                                SidebarGlyph::Icon(IconName::Settings),
                                self.active_tab == NavTab::Settings,
                                nav_in_flight,
                                self.settings_update_nav_badge(),
                            ) {
                                next_tab = NavTab::Settings;
                            }
                        });
                    });

                    ui.spacer();

                    // Bottom Server Status Card
                    ui.container(
                        Style::column()
                            .w_fill()
                            .px(14)
                            .py(12)
                            .gap(6)
                            .rounded(12)
                            .bg(status_card_bg)
                            .border(1, status_card_border),
                    )
                    .children(|ui| {
                        ui.row().w_fill().gap(8).items_center().children(|ui| {
                            let dot_color = match self.server_status {
                                ServerStatus::Running { .. } => t.success,
                                ServerStatus::Error(_) => t.warning,
                                ServerStatus::Stopped => t.muted_foreground,
                            };
                            render_status_dot(ui, dot_color, is_running);
                            ui.text(match self.server_status {
                                ServerStatus::Running { .. } => tr.sidebar_running,
                                ServerStatus::Error(_) => tr.sidebar_needs_setup,
                                ServerStatus::Stopped => tr.sidebar_paused,
                            })
                            .text_size(12.5)
                            .font_semibold();
                        });
                        ui.row().w_fill().pl(16).children(|ui| {
                            ui.text(bind)
                                .mono()
                                .text_size(11.5)
                                .text_color(t.muted_foreground)
                                .truncate();
                        });
                    });

                    // Version Footer
                    ui.row().w_fill().px(6).pt(6).children(|ui| {
                        ui.text(format!("WALDO {}", env!("CARGO_PKG_VERSION")))
                            .mono()
                        .text_size(9.5)
                        .text_color(theme_color(
                            &t,
                            Color::hex(0x7c887d),
                            Color::hex(0x566670),
                        ));
                    });
                });

            // 1px Right Vertical Sidebar Divider
            ui.column().w(1).h_fill().bg(nav_divider).children(|_| {});
        });

        if next_tab != self.active_tab {
            if next_tab == NavTab::Settings {
                self.sync_settings_draft();
            }
            self.active_tab = next_tab;
        }
    }

    /// Unified cross-platform sticky top chrome bar for Wide Console (`>= 860px`):
    /// Combines live gateway bind & security-mode status, generous draggable titlebar space,
    /// Command Palette trigger, language & appearance toggles, and custom Minimize / Maximize / Close controls.
    fn render_wide_top_chrome(&mut self, ui: &mut Ui<'_>) {
        let t = ui.theme();
        let lang = self.language;
        let tr = lang.tr();
        let bind_label = match self.server_status {
            ServerStatus::Running { .. } => self.config.server.bind.clone(),
            ServerStatus::Error(_) => lang.fmt_top_bind_status(&self.config.server.bind, true),
            ServerStatus::Stopped => lang.fmt_top_bind_status(&self.config.server.bind, false),
        };
        let mode_label = lang.mode_short(self.config.security.mode);
        let dot_color = match self.server_status {
            ServerStatus::Running { .. } => t.success,
            ServerStatus::Error(_) => t.warning,
            ServerStatus::Stopped => t.muted_foreground,
        };
        let hairline = theme_color(&t, Color::hex(0xe3e8de), Color::hex(0x202a32));
        let divider_c = theme_color(&t, Color::hex(0xd4dcd0), Color::hex(0x28353e));
        let ctrl_bg = theme_color(&t, Color::hex(0xeef1ea), Color::hex(0x192229));
        let ctrl_hover = theme_color(&t, Color::hex(0xe4e9df), Color::hex(0x202b34));
        let ctrl_border = theme_color(&t, Color::hex(0xd3dcd0), Color::hex(0x2a3740));
        let kbd_bg = theme_color(&t, Color::hex(0xe1e6dc), Color::hex(0x222d36));
        let kbd_border = theme_color(&t, Color::hex(0xc5cec0), Color::hex(0x33424d));

        let mut open_palette = false;
        let mut jump_updates = false;
        let mut toggle_lang = false;
        let mut toggle_theme = false;

        ui.column().w_fill().bg(t.background).children(|ui| {
            ui.row()
                .w_fill()
                .h(44)
                .pl(28)
                .pr(9)
                .gap(12)
                .items_center()
                .drag_window()
                .children(|ui| {
                    // Calm Live Gateway Telemetry Strip (remains part of the draggable titlebar)
                    let is_running_top = matches!(self.server_status, ServerStatus::Running { .. });
                    ui.row().gap(8).items_center().children(|ui| {
                        render_status_dot(ui, dot_color, is_running_top);
                        ui.text(bind_label)
                            .mono()
                            .text_size(11.5)
                            .text_color(t.muted_foreground);
                        ui.text("·")
                            .text_size(12)
                            .text_color(t.muted_foreground.alpha(0.55));
                        ui.text(mode_label)
                            .text_size(11.5)
                            .font_medium()
                            .text_color(t.foreground.alpha(0.82));
                    });

                    ui.spacer();

                    // Right Toolbar + Unified Window Control Trio
                    ui.row().gap(7).items_center().children(|ui| {
                        if self.render_top_update_pill(ui, false) {
                            jump_updates = true;
                        }
                        let (_, search_resp) = ui
                            .container(
                                Style::row()
                                    .w(204)
                                    .h(30)
                                    .px(10)
                                    .rounded(8)
                                    .bg(ctrl_bg)
                                    .border(1, ctrl_border)
                                    .justify_between()
                                    .items_center(),
                            )
                            .hover(|s| s.bg(ctrl_hover))
                            .active(|s| s.bg(t.muted))
                            .children_with_response(|ui| {
                                ui.row().gap(7).items_center().children(|ui| {
                                    ui.icon(IconName::Search)
                                        .size(13)
                                        .text_color(t.muted_foreground);
                                    ui.text(tr.top_search_placeholder)
                                        .text_size(12)
                                        .text_color(t.muted_foreground);
                                });
                                ui.container(
                                    Style::row()
                                        .px(5)
                                        .py(2)
                                        .gap(3)
                                        .rounded(4)
                                        .bg(kbd_bg)
                                        .border(1, kbd_border)
                                        .items_center(),
                                )
                                .children(|ui| {
                                    render_cmd_clover_glyph(ui, 9, t.muted_foreground);
                                    ui.text("K")
                                        .mono()
                                        .text_size(9.5)
                                        .font_medium()
                                        .text_color(t.muted_foreground);
                                });
                            });
                        if search_resp.hovered() {
                            ui.set_cursor(CursorIcon::Pointer);
                        }
                        if search_resp.clicked() {
                            open_palette = true;
                        }

                        let (_, lang_resp) = ui
                            .container(
                                Style::row()
                                    .min_w(32)
                                    .h(30)
                                    .px(7)
                                    .rounded(8)
                                    .bg(ctrl_bg)
                                    .border(1, ctrl_border)
                                    .center(),
                            )
                            .hover(|s| s.bg(ctrl_hover))
                            .active(|s| s.bg(t.muted))
                            .children_with_response(|ui| {
                                ui.text(lang.topbar_badge())
                                    .mono()
                                    .text_size(11)
                                    .font_bold()
                                    .text_color(t.muted_foreground);
                            });
                        if lang_resp.hovered() {
                            ui.set_cursor(CursorIcon::Pointer);
                        }
                        ui.tooltip(
                            &lang_resp,
                            lang.fmt_language_tooltip(mod_shortcut_prefix()),
                        );
                        if lang_resp.clicked() {
                            toggle_lang = true;
                        }

                        let (_, theme_resp) = ui
                            .container(
                                Style::row()
                                    .w(30)
                                    .h(30)
                                    .rounded(8)
                                    .bg(ctrl_bg)
                                    .border(1, ctrl_border)
                                    .center(),
                            )
                            .hover(|s| s.bg(ctrl_hover))
                            .active(|s| s.bg(t.muted))
                            .children_with_response(|ui| {
                                let icon = if self.is_dark {
                                    IconName::Sun
                                } else {
                                    IconName::Moon
                                };
                                ui.icon(icon)
                                    .size(14)
                                    .text_color(t.muted_foreground);
                            });
                        if theme_resp.hovered() {
                            ui.set_cursor(CursorIcon::Pointer);
                        }
                        ui.tooltip(
                            &theme_resp,
                            lang.fmt_theme_tooltip(mod_shortcut_prefix()),
                        );
                        if theme_resp.clicked() {
                            toggle_theme = true;
                        }

                        ui.container(Style::row().px(3).items_center())
                            .children(|ui| {
                                ui.column().w(1).h(16).bg(divider_c).children(|_| {});
                            });

                        render_window_controls(ui, WindowChromeTone::Standard, lang);
                    });
                });

            ui.row().w_fill().h(1).bg(hairline).children(|_| {});
        });

        if open_palette {
            self.command_query.clear();
            ui.open_dialog("command_palette");
        }
        if jump_updates {
            self.sync_settings_draft();
            self.active_tab = NavTab::Settings;
        }
        if toggle_lang {
            self.toggle_language(ui);
        }
        if toggle_theme {
            self.toggle_appearance(ui);
        }
    }

    fn render_wide_page_header(&mut self, ui: &mut Ui<'_>) {
        let t = ui.theme();
        let lang = self.language;
        let tr = lang.tr();
        let (title, subtitle) = match self.active_tab {
            NavTab::Status => (
                tr.nav_overview.to_string(),
                tr.header_overview_sub.to_string(),
            ),
            NavTab::Workspaces => (
                tr.nav_workspaces.to_string(),
                lang.fmt_workspaces_page_subtitle(self.config.workspaces.len().max(1)),
            ),
            NavTab::Logs => (
                tr.nav_logs.to_string(),
                lang.fmt_logs_page_subtitle(self.logs.len(), self.blocked_log_count),
            ),
            NavTab::OAuth => (tr.nav_oauth.to_string(), tr.header_oauth_sub.to_string()),
            NavTab::Settings => (
                tr.nav_settings.to_string(),
                tr.header_settings_sub.to_string(),
            ),
        };

        ui.column().w_fill().gap(4).children(|ui| {
            ui.text(title).text_size(22).font_bold();
            ui.text(subtitle)
                .text_size(12.5)
                .text_color(t.muted_foreground);
        });
    }

    // =========================================================================
    // Compact Single-Column Top Chrome & Sub-Tab Strip
    // =========================================================================

    fn render_compact_top_chrome(&mut self, ui: &mut Ui<'_>) {
        let t = ui.theme();
        let lang = self.language;
        let hairline = theme_color(&t, Color::hex(0xe3e8de), Color::hex(0x202a32));
        let divider_c = theme_color(&t, Color::hex(0xd4dcd0), Color::hex(0x28353e));
        let moon_bg = theme_color(&t, Color::hex(0x25382e), Color::hex(0x1f3028));
        let moon_hover = theme_color(&t, Color::hex(0x31493c), Color::hex(0x293f35));
        let lang_bg = theme_color(&t, Color::hex(0xe8ece3), Color::hex(0x19232a));
        let lang_hover = theme_color(&t, Color::hex(0xdfe5d8), Color::hex(0x223039));
        let lang_border = theme_color(&t, Color::hex(0xcfd8ca), Color::hex(0x2b3b45));
        let mut jump_updates = false;
        let mut toggle_lang = false;
        let mut toggle_theme = false;

        ui.column().w_fill().bg(t.background).children(|ui| {
            ui.row()
                .w_fill()
                .h(50)
                .pl(18)
                .pr(9)
                .gap(10)
                .items_center()
                .drag_window()
                .children(|ui| {
                    let (_, brand_resp) = ui
                        .container(Style::row().gap(10).items_center())
                        .children_with_response(|ui| {
                            let beacon = match self.server_status {
                                ServerStatus::Running { .. } => {
                                    if t.is_dark() {
                                        t.success
                                    } else {
                                        Color::hex(0x8fe0a2)
                                    }
                                }
                                ServerStatus::Error(_) => t.warning,
                                ServerStatus::Stopped => t.muted_foreground,
                            };
                            render_waldo_logo(ui, 32, beacon);
                            ui.column().gap(1).children(|ui| {
                                ui.text("Waldo").text_size(15.5).font_bold();
                                ui.text("LOCAL GATEWAY")
                                    .mono()
                                    .text_size(9)
                                    .text_color(t.muted_foreground);
                            });
                        });
                    if self.active_tab != NavTab::Status && brand_resp.hovered() {
                        ui.set_cursor(CursorIcon::Pointer);
                    }
                    if brand_resp.clicked() && self.active_tab != NavTab::Status {
                        self.active_tab = NavTab::Status;
                    }

                    ui.spacer();

                    ui.row().gap(6).items_center().children(|ui| {
                        if self.render_top_update_pill(ui, true) {
                            jump_updates = true;
                        }
                        let (_, lang_resp) = ui
                            .container(
                                Style::row()
                                    .min_w(30)
                                    .h(30)
                                    .px(7)
                                    .rounded(15)
                                    .bg(lang_bg)
                                    .border(1, lang_border)
                                    .center(),
                            )
                            .hover(|s| s.bg(lang_hover))
                            .active(|s| s.bg(t.muted))
                            .children_with_response(|ui| {
                                ui.text(lang.topbar_badge())
                                    .mono()
                                    .text_size(11)
                                    .font_bold()
                                    .text_color(t.foreground.alpha(0.85));
                            });
                        if lang_resp.hovered() {
                            ui.set_cursor(CursorIcon::Pointer);
                        }
                        ui.tooltip(
                            &lang_resp,
                            lang.fmt_language_tooltip(mod_shortcut_prefix()),
                        );
                        if lang_resp.clicked() {
                            toggle_lang = true;
                        }

                        let (_, moon_resp) = ui
                            .container(
                                Style::row()
                                    .w(30)
                                    .h(30)
                                    .rounded(15)
                                    .bg(moon_bg)
                                    .when(t.is_dark(), |s| s.border(1, Color::hex(0x334b3f)))
                                    .center(),
                            )
                            .hover(|s| s.bg(moon_hover))
                            .active(|s| s.bg(Color::hex(0x1b2b23)))
                            .children_with_response(|ui| {
                                let icon = if self.is_dark {
                                    IconName::Sun
                                } else {
                                    IconName::Moon
                                };
                                ui.icon(icon)
                                    .size(14)
                                    .text_color(Color::hex(0xebf3ed));
                            });
                        if moon_resp.hovered() {
                            ui.set_cursor(CursorIcon::Pointer);
                        }
                        ui.tooltip(
                            &moon_resp,
                            lang.fmt_theme_tooltip(mod_shortcut_prefix()),
                        );
                        if moon_resp.clicked() {
                            toggle_theme = true;
                        }

                        ui.container(Style::row().px(3).items_center())
                            .children(|ui| {
                                ui.column().w(1).h(16).bg(divider_c).children(|_| {});
                            });

                        render_window_controls(ui, WindowChromeTone::Standard, lang);
                    });
                });

            ui.row().w_fill().h(1).bg(hairline).children(|_| {});
        });

        if jump_updates {
            self.sync_settings_draft();
            self.active_tab = NavTab::Settings;
        }
        if toggle_lang {
            self.toggle_language(ui);
        }
        if toggle_theme {
            self.toggle_appearance(ui);
        }
    }

    fn render_compact_subnav(&mut self, ui: &mut Ui<'_>) {
        let tr = self.language.tr();
        let pending_count = self
            .oauth_snapshot
            .as_ref()
            .map(|s| s.pending_consents.len())
            .unwrap_or(0);
        let oauth_badge = (pending_count > 0).then_some(pending_count);
        let active_idx = match self.active_tab {
            NavTab::Status => 0,
            NavTab::Workspaces => 1,
            NavTab::Logs => 2,
            NavTab::OAuth => 3,
            NavTab::Settings => 4,
        };
        render_sliding_pill_group(ui, "compact_subnav_slot", 5, active_idx, |ui, gliding| {
            if render_pill_item(
                ui,
                "subnav_status",
                tr.nav_overview,
                self.active_tab == NavTab::Status,
                gliding,
                None,
                8,
                7,
                12.0,
                true,
            ) {
                self.active_tab = NavTab::Status;
            }
            if render_pill_item(
                ui,
                "subnav_workspaces",
                tr.nav_workspaces,
                self.active_tab == NavTab::Workspaces,
                gliding,
                None,
                8,
                7,
                12.0,
                true,
            ) {
                self.active_tab = NavTab::Workspaces;
            }
            if render_pill_item(
                ui,
                "subnav_logs",
                tr.nav_logs_short,
                self.active_tab == NavTab::Logs,
                gliding,
                None,
                8,
                7,
                12.0,
                true,
            ) {
                self.active_tab = NavTab::Logs;
            }
            if render_pill_item(
                ui,
                "subnav_oauth",
                tr.nav_oauth_short,
                self.active_tab == NavTab::OAuth,
                gliding,
                oauth_badge,
                8,
                7,
                12.0,
                true,
            ) {
                self.active_tab = NavTab::OAuth;
            }
            if render_pill_item(
                ui,
                "subnav_settings",
                tr.nav_settings,
                self.active_tab == NavTab::Settings,
                gliding,
                self.settings_update_nav_badge(),
                8,
                7,
                12.0,
                true,
            ) {
                self.sync_settings_draft();
                self.active_tab = NavTab::Settings;
            }
        });
    }

    fn set_language(&mut self, ui: &mut Ui<'_>, lang: Language) {
        if self.language == lang {
            return;
        }
        self.language = lang;
        self.ui_state.language = lang;
        ui.set_locale(lang.cpui_locale());
        if let Some(opts) = self.main_options.take() {
            self.main_options = Some(opts.locale(lang.cpui_locale()));
        }
        if let Some(ref tray) = self.tray
            && let Some(menu) = build_tray_menu(lang)
        {
            tray.set_menu(Some(Box::new(menu)));
        }
        if let Some(prev) = self.inspected_log.take() {
            self.inspected_log = Some(InspectedLogCache::from_entry(prev.entry, lang));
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
        ui.toast(lang.tr().toast_language_switched);
    }

    fn toggle_language(&mut self, ui: &mut Ui<'_>) {
        let next = self.language.toggle();
        self.set_language(ui, next);
    }

    fn toggle_appearance(&mut self, ui: &mut Ui<'_>) {
        self.is_dark = !self.is_dark;
        let next_app = if self.is_dark {
            Appearance::Dark
        } else {
            Appearance::Light
        };
        ui.set_appearance(next_app);
        self.ui_state.is_dark = self.is_dark;
        if let Some(opts) = self.main_options.take() {
            self.main_options = Some(opts.appearance(next_app));
        }
        self.flush_ui_state();
    }

    // =========================================================================
    // View 1A: Wide Overview Dashboard (100% Aligned to Design Sheet 01)
    // =========================================================================

    fn render_wide_status_view(&mut self, ui: &mut Ui<'_>) {
        let t = ui.theme();
        let lang = self.language;
        let tr = lang.tr();
        let is_running = matches!(self.server_status, ServerStatus::Running { .. });
        let endpoint = self.mcp_endpoint_url();
        let active_sessions = self.sessions.active_count();
        let today_calls = self.today_tool_call_count();
        let token_count = self
            .oauth_snapshot
            .as_ref()
            .map(|s| s.access_tokens.len())
            .unwrap_or(0);
        let blocked_count = self.blocked_log_count;

        let url_well_bg = theme_color(&t, Color::hex(0xf5f9f3), Color::hex(0x111a1b));
        let url_well_border = theme_color(&t, Color::hex(0xc7d7c4), Color::hex(0x243536));
        let pause_bg = theme_color(&t, Color::hex(0xd6e5d4), Color::hex(0x1f2a31));
        let pause_hover = theme_color(&t, Color::hex(0xcae0c8), Color::hex(0x27353e));
        let pause_border = theme_color(&t, Color::hex(0xb5cab2), Color::hex(0x32424d));
        let metric_divider = theme_color(&t, Color::hex(0xc9d8c6), Color::hex(0x273839));

        let mut toggle_server = false;
        let mut copy_endpoint = false;
        let mut goto_oauth = false;

        ui.column().w_fill().gap(16).children(|ui| {
            // 1. Hero Card with Concentric Radar Rings
            render_hero_surface_with_rings(ui, 16.0, |ui| {
                ui.column().w_fill().px(24).py(22).gap(16).children(|ui| {
                    // Top Row: Micro-status + Title + Subtitle on left; Pause/Start button on right
                    ui.row()
                        .w_fill()
                        .justify_between()
                        .items_start()
                        .gap(16)
                        .children(|ui| {
                            ui.column().gap(5).w_fill().children(|ui| {
                                let (eyebrow, eyebrow_color) = match self.server_status {
                                    ServerStatus::Running { .. } => (
                                        "ALL SYSTEMS NORMAL",
                                        if t.is_dark() {
                                            Color::hex(0x57d6a6)
                                        } else {
                                            Color::hex(0x356940)
                                        },
                                    ),
                                    ServerStatus::Stopped => ("SERVICE PAUSED", t.muted_foreground),
                                    ServerStatus::Error(_) => ("ATTENTION REQUIRED", t.warning),
                                };
                                ui.row().gap(8).items_center().children(|ui| {
                                    render_status_dot(ui, eyebrow_color, is_running);
                                    ui.text(eyebrow)
                                        .mono()
                                        .text_size(11)
                                        .font_bold()
                                        .text_color(eyebrow_color);
                                });

                                ui.text(match self.server_status {
                                    ServerStatus::Running { .. } => tr.hero_ready_title,
                                    ServerStatus::Stopped => tr.hero_paused_title,
                                    ServerStatus::Error(_) => tr.hero_setup_title,
                                })
                                .text_size(22)
                                .font_bold();

                                let subtitle = match &self.server_status {
                                    ServerStatus::Running { started_at } => {
                                        let secs = Utc::now()
                                            .signed_duration_since(*started_at)
                                            .num_seconds()
                                            .max(0)
                                            as u64;
                                        lang.fmt_hero_uptime_scope(secs, &self.config.server.bind)
                                    }
                                    ServerStatus::Stopped => tr.hero_paused_sub.to_string(),
                                    ServerStatus::Error(_) => tr.hero_setup_sub.to_string(),
                                };
                                ui.text(subtitle)
                                    .text_size(12.5)
                                    .text_color(t.muted_foreground);
                            });

                            let (btn_label, btn_icon) = if is_running {
                                (tr.btn_pause_server, IconName::Pause)
                            } else {
                                (tr.btn_start_server, IconName::Play)
                            };
                            if render_custom_button(
                                ui,
                                btn_label,
                                Some(btn_icon),
                                None,
                                36,
                                15,
                                9.0,
                                pause_bg,
                                pause_hover,
                                Some(pause_border),
                                t.foreground,
                                12.5,
                                false,
                            ) {
                                toggle_server = true;
                            }
                        });

                    if let ServerStatus::Error(ref msg) = self.server_status {
                        let show_oauth_cta = self.oauth.is_none();
                        ui.container(
                            Style::row()
                                .w_fill()
                                .px(14)
                                .py(10)
                                .gap(12)
                                .justify_between()
                                .items_center()
                                .rounded(10)
                                .bg(t.danger.alpha(0.12))
                                .border(1, t.danger.alpha(0.28)),
                        )
                        .children(|ui| {
                            ui.text(msg).text_size(12.5).text_color(t.danger);
                            if show_oauth_cta
                                && ui
                                    .button(tr.btn_enable_local_approval_cta)
                                    .outline()
                                    .small()
                                    .clicked()
                            {
                                goto_oauth = true;
                            }
                        });
                    }

                    // Horizontal Endpoint Input Well + Mint Copy Button
                    ui.row().w_fill().gap(10).items_center().children(|ui| {
                        ui.container(
                            Style::row()
                                .w_fill()
                                .h(42)
                                .px(15)
                                .rounded(10)
                                .bg(url_well_bg)
                                .border(1, url_well_border)
                                .items_center(),
                        )
                        .children(|ui| {
                            ui.text(&endpoint)
                                .mono()
                                .text_size(13)
                                .text_color(if t.is_dark() {
                                    Color::hex(0xd6e4e1)
                                } else {
                                    Color::hex(0x213226)
                                })
                                .selectable()
                                .truncate();
                        });

                        let copied_active = self.is_endpoint_copy_feedback_active(ui);
                        let copy_t = ui.animate_with(
                            "wide_copy_btn_morph",
                            if copied_active { 1.0 } else { 0.0 },
                            motion_fast(),
                        );
                        let copy_bg = t.accent.mix(t.success, copy_t);
                        let copy_hover = t.accent_hover.mix(t.success, copy_t);
                        let (copy_label, copy_icon) = if copied_active {
                            (tr.btn_copied, IconName::Check)
                        } else {
                            (tr.btn_copy_endpoint, IconName::Copy)
                        };
                        if render_custom_button(
                            ui,
                            copy_label,
                            Some(copy_icon),
                            None,
                            42,
                            18,
                            10.0,
                            copy_bg,
                            copy_hover,
                            None,
                            t.accent_foreground,
                            13.0,
                            true,
                        ) {
                            copy_endpoint = true;
                        }
                    });

                    // 4-Column Open Typographic Metrics Strip with Hairline Dividers & Rolling Counters
                    ui.row()
                        .w_fill()
                        .pt(4)
                        .tabular_nums(true)
                        .items_center()
                        .children(|ui| {
                            let metrics = [
                                (active_sessions, tr.metric_active_sessions, false),
                                (today_calls, tr.metric_today_calls, false),
                                (token_count, tr.metric_active_tokens, false),
                                (blocked_count, tr.metric_guardrail_blocks, blocked_count > 0),
                            ];
                            for (idx, (val, label, warn_highlight)) in
                                metrics.into_iter().enumerate()
                            {
                                if idx > 0 {
                                    ui.column()
                                        .w(1)
                                        .h(38)
                                        .bg(metric_divider)
                                        .children(|_| {});
                                }
                                let animated_val = ui
                                    .animate_with(("hero_metric", idx), val as f32, motion_page())
                                    .round()
                                    .max(0.0)
                                    as usize;
                                ui.column()
                                    .w(Sizing::Grow(1.0))
                                    .pl(if idx == 0 { 2 } else { 20 })
                                    .gap(4)
                                    .children(|ui| {
                                        let num_color = if warn_highlight {
                                            t.warning
                                        } else {
                                            t.foreground
                                        };
                                        ui.text(animated_val)
                                            .text_size(22)
                                            .font_bold()
                                            .text_color(num_color);
                                        ui.text(label)
                                            .text_size(11.5)
                                            .text_color(t.muted_foreground);
                                    });
                            }
                        });
                });
            });

            // 2. Middle Two-Column Grid: Left ~56% Security Boundary | Right ~44% Connected Clients
            ui.row()
                .w_fill()
                .gap(16)
                .items_stretch()
                .children(|ui| {
                    ui.column()
                        .w(Sizing::Grow(1.28))
                        .children(|ui| self.render_wide_permission_card(ui));
                    ui.column()
                        .w(Sizing::Grow(1.0))
                        .children(|ui| self.render_wide_clients_card(ui));
                });

            // 3. Bottom Structured 5-Column Realtime Activity Table
            self.render_wide_activity_table_card(ui);
        });

        if toggle_server {
            if is_running {
                self.stop_server();
                ui.toast(tr.toast_server_paused);
            } else {
                self.start_server();
                if matches!(self.server_status, ServerStatus::Running { .. }) {
                    ui.toast(tr.toast_server_started);
                }
            }
        }
        if copy_endpoint {
            ui.copy_text(&endpoint);
            self.endpoint_copied_at = Some(Instant::now());
            ui.toast(tr.toast_endpoint_copied);
        }
        if goto_oauth {
            self.active_tab = NavTab::OAuth;
        }
    }

    fn render_wide_permission_card(&mut self, ui: &mut Ui<'_>) {
        let t = ui.theme();
        let lang = self.language;
        let tr = lang.tr();
        let current_mode = self.config.security.mode;
        let link_color = if t.is_dark() {
            Color::hex(0x6ed7b0)
        } else {
            Color::hex(0x315f3e)
        };
        let mut goto_settings = false;

        surface_card_stretch(ui, CardTier::Secondary, 15.0, t.border, |ui| {
            ui.column()
                .w_fill()
                .h_fill()
                .px(22)
                .py(18)
                .gap(13)
                .children(|ui| {
                    ui.row()
                        .w_fill()
                        .justify_between()
                        .items_center()
                        .children(|ui| {
                            ui.text(tr.card_security_boundary).text_size(15).font_bold();
                            if render_inline_link(ui, tr.link_manage_workspaces, link_color) {
                                goto_settings = true;
                            }
                        });

                    ui.text(lang.mode_wide_subtitle(current_mode))
                        .text_size(12.5)
                        .text_color(t.muted_foreground);

                    let mut next_mode = current_mode;
                    let mode_idx = match current_mode {
                        SecurityMode::ReadOnly => 0,
                        SecurityMode::WorkspaceWrite => 1,
                        SecurityMode::Full => 2,
                    };
                    render_sliding_pill_group(
                        ui,
                        "wide_security_mode_slot",
                        3,
                        mode_idx,
                        |ui, gliding| {
                            if render_pill_item(
                                ui,
                                "mode_ro",
                                lang.mode_short(SecurityMode::ReadOnly),
                                current_mode == SecurityMode::ReadOnly,
                                gliding,
                                None,
                                10,
                                8,
                                12.5,
                                true,
                            ) {
                                next_mode = SecurityMode::ReadOnly;
                            }
                            if render_pill_item(
                                ui,
                                "mode_rw",
                                lang.mode_short(SecurityMode::WorkspaceWrite),
                                current_mode == SecurityMode::WorkspaceWrite,
                                gliding,
                                None,
                                10,
                                8,
                                12.5,
                                true,
                            ) {
                                next_mode = SecurityMode::WorkspaceWrite;
                            }
                            if render_pill_item(
                                ui,
                                "mode_full",
                                lang.mode_short(SecurityMode::Full),
                                current_mode == SecurityMode::Full,
                                gliding,
                                None,
                                10,
                                8,
                                12.5,
                                true,
                            ) {
                                next_mode = SecurityMode::Full;
                            }
                        },
                    );
                    if next_mode != current_mode {
                        if next_mode == SecurityMode::Full {
                            ui.open_dialog("confirm_full_control");
                        } else {
                            self.apply_security_mode(next_mode);
                            ui.toast(lang.fmt_mode_switched_toast(next_mode));
                        }
                    }

                    // 2 Concise Guardrail Rows: Workspace/Git Scope + Shell/Secret Boundary
                    let (mode_alpha, mode_dx, mode_anim) =
                        self.mode_motion.step(mode_idx, motion_enabled(ui));
                    if mode_anim {
                        ui.request_repaint();
                    }
                    ui.column()
                        .w_fill()
                        .gap(9)
                        .pt(2)
                        .opacity(mode_alpha)
                        .offset(mode_dx, 0.0)
                        .children(|ui| {
                            let scope_line = if self.config.workspaces.len() > 1 {
                                lang.fmt_overview_multi_workspace_scope(
                                    self.config.workspaces.len(),
                                    &self.multi_workspace_alias_summary(),
                                )
                            } else {
                                lang.fmt_workspace_scope_guardrail(
                                    &self.primary_workspace_label(),
                                    current_mode,
                                    self.config.security.require_git_repo_for_write,
                                )
                            };
                            ui.row().w_fill().gap(9).items_center().children(|ui| {
                                ui.icon(IconName::Check).size(14).text_color(t.success);
                                ui.text(scope_line).text_size(12.5).truncate();
                            });

                            let guardrail_line = lang.mode_guardrail_line(current_mode);
                            if current_mode == SecurityMode::Full {
                                ui.row().w_fill().gap(9).items_center().children(|ui| {
                                    ui.icon(IconName::Warning).size(14).text_color(t.warning);
                                    ui.text(guardrail_line)
                                        .text_size(12.5)
                                        .text_color(t.warning)
                                        .truncate();
                                });
                            } else {
                                ui.row().w_fill().gap(9).items_center().children(|ui| {
                                    ui.icon(IconName::Lock)
                                        .size(14)
                                        .text_color(t.muted_foreground);
                                    ui.text(guardrail_line)
                                        .text_size(12.5)
                                        .text_color(t.muted_foreground)
                                        .truncate();
                                });
                            }
                        });
                });
        });

        if goto_settings {
            self.active_tab = NavTab::Workspaces;
        }
    }

    fn render_full_control_confirm_dialog(&mut self, ui: &mut Ui<'_>) {
        let lang = self.language;
        let tr = lang.tr();
        if ui
            .alert_dialog("confirm_full_control", tr.dialog_full_ctrl_title)
            .description(tr.dialog_full_ctrl_desc)
            .cancel(tr.dialog_full_ctrl_cancel)
            .confirm(tr.dialog_full_ctrl_confirm)
            .danger()
            .confirmed()
        {
            self.apply_security_mode(SecurityMode::Full);
            ui.toast(lang.fmt_mode_switched_toast(SecurityMode::Full));
        }
    }

    fn render_wide_clients_card(&mut self, ui: &mut Ui<'_>) {
        let t = ui.theme();
        let lang = self.language;
        let tr = lang.tr();
        let snapshot = self.oauth_snapshot.clone();
        let link_color = theme_color(&t, Color::hex(0x315f3e), Color::hex(0x6ed7b0));
        let avatar_bg = theme_color(&t, Color::hex(0xecefe7), Color::hex(0x212b33));
        let avatar_border = theme_color(&t, Color::hex(0xd6ded1), Color::hex(0x2e3b45));
        let mut open_oauth = false;

        surface_card_stretch(ui, CardTier::Secondary, 15.0, t.border, |ui| {
            ui.column()
                .w_fill()
                .h_fill()
                .px(22)
                .py(18)
                .gap(18)
                .children(|ui| {
                    let total_clients = snapshot.as_ref().map(|s| s.clients.len()).unwrap_or(0);
                    let link_label = lang.fmt_all_clients_link(total_clients);

                    ui.row()
                        .w_fill()
                        .justify_between()
                        .items_center()
                        .children(|ui| {
                            ui.text(tr.card_connected_clients).text_size(15).font_bold();
                            if render_inline_link(ui, &link_label, link_color) {
                                open_oauth = true;
                            }
                        });

                    let Some(snap) = snapshot else {
                        ui.column().w_fill().py(18).gap(5).children(|ui| {
                            ui.text(tr.oauth_not_enabled_title)
                                .text_size(13)
                                .font_medium();
                            ui.text(tr.oauth_not_enabled_desc)
                                .text_size(12)
                                .text_color(t.muted_foreground);
                        });
                        return;
                    };

                    if snap.clients.is_empty() {
                        ui.column().w_fill().py(18).gap(5).children(|ui| {
                            ui.text(tr.no_clients_title).text_size(13).font_medium();
                            ui.text(tr.no_clients_desc)
                                .text_size(12)
                                .text_color(t.muted_foreground);
                        });
                        return;
                    }

                    let row_divider = theme_color(&t, Color::hex(0xe9ece4), Color::hex(0x232d35));
                    ui.column().w_fill().gap(16).children(|ui| {
                        for (idx, client) in snap.clients.iter().take(2).enumerate() {
                            if idx > 0 {
                                ui.row().w_fill().h(1).bg(row_divider).children(|_| {});
                            }
                            let client_access: Vec<_> = snap
                                .access_tokens
                                .iter()
                                .filter(|tok| tok.client_id == client.client_id)
                                .collect();
                            let active = client_access.len();
                            let refresh = snap
                                .refresh_tokens
                                .iter()
                                .filter(|tok| tok.client_id == client.client_id)
                                .count();
                            let monogram = client_monogram_char(&client.client_id);

                            ui.row()
                                .w_fill()
                                .gap(12)
                                .justify_between()
                                .items_center()
                                .children(|ui| {
                                    ui.row().gap(12).items_center().w_fill().children(|ui| {
                                        ui.container(
                                            Style::row()
                                                .w(36)
                                                .h(36)
                                                .rounded(10)
                                                .bg(avatar_bg)
                                                .border(1, avatar_border)
                                                .center(),
                                        )
                                        .children(|ui| {
                                            ui.text(monogram)
                                                .text_size(13.5)
                                                .font_bold()
                                                .text_color(t.foreground);
                                        });

                                        ui.column().gap(3).w_fill().children(|ui| {
                                            ui.text(&client.client_id)
                                                .text_size(13.5)
                                                .font_semibold()
                                                .truncate();

                                            let detail = lang.fmt_overview_client_token_line(
                                                active,
                                                refresh,
                                                client_access.first().map(|tok| tok.remaining_secs),
                                            );
                                            ui.text(detail)
                                                .text_size(11.5)
                                                .text_color(t.muted_foreground)
                                                .truncate();
                                        });
                                    });

                                    ui.row().gap(6).items_center().children(|ui| {
                                        let (dot_c, label, text_c) = if active > 0 {
                                            (t.success, tr.status_connected, link_color)
                                        } else {
                                            (t.muted_foreground, tr.status_idle, t.muted_foreground)
                                        };
                                        ui.row()
                                            .w(6)
                                            .h(6)
                                            .rounded_full()
                                            .bg(dot_c)
                                            .children(|_| {});
                                        ui.text(label)
                                            .text_size(12)
                                            .font_medium()
                                            .text_color(text_c);
                                    });
                                });
                        }
                    });
                });
        });

        if open_oauth {
            self.active_tab = NavTab::OAuth;
        }
    }

    fn render_wide_activity_table_card(&mut self, ui: &mut Ui<'_>) {
        let t = ui.theme();
        let lang = self.language;
        let tr = lang.tr();
        let link_color = if t.is_dark() {
            Color::hex(0x6ed7b0)
        } else {
            Color::hex(0x315f3e)
        };
        let mut clicked_log_idx = None;
        let mut show_logs = false;

        surface_card(ui, CardTier::Secondary, 15.0, t.border, |ui| {
            ui.column().w_fill().children(|ui| {
                // Header
                ui.row()
                    .w_fill()
                    .px(22)
                    .pt(18)
                    .pb(12)
                    .justify_between()
                    .items_center()
                    .children(|ui| {
                        ui.text(tr.card_realtime_activity).text_size(15).font_bold();
                        if render_inline_link(ui, tr.link_view_full_audit, link_color) {
                            show_logs = true;
                        }
                    });

                // 5-Column Table Header: Tool | Target | Client | Result | Time
                render_audit_table_header(ui, lang);

                if self.logs.is_empty() {
                    ui.column().w_fill().px(22).py(26).gap(4).children(|ui| {
                        ui.text(tr.empty_realtime_title).text_size(13).font_medium();
                        ui.text(tr.empty_realtime_desc)
                            .text_size(12)
                            .text_color(t.muted_foreground);
                    });
                } else {
                    for idx in 0..self.logs.len().min(5) {
                        if idx > 0 {
                            ui.row().w_fill().px(22).children(|ui| {
                                ui.row().w_fill().h(1).bg(t.border).children(|_| {});
                            });
                        }
                        let client_label = self.resolve_log_client_label(&self.logs[idx]);
                        let item = &self.logs[idx];
                        if render_audit_table_row(ui, item, &client_label, lang) {
                            clicked_log_idx = Some(idx);
                        }
                    }
                }
            });
        });

        if show_logs {
            self.active_tab = NavTab::Logs;
        }
        if let Some(entry) = clicked_log_idx
            .and_then(|idx| self.logs.get(idx))
            .map(|item| item.entry.clone())
        {
            self.inspect_log_entry(entry);
            ui.open_dialog("log_detail");
        }
    }

    // =========================================================================
    // View 1B: Compact Vertical Overview (100% Aligned to Design Sheet 01-Left)
    // =========================================================================

    fn render_compact_status_view(&mut self, ui: &mut Ui<'_>) {
        let t = ui.theme();
        let lang = self.language;
        let tr = lang.tr();
        let is_running = matches!(self.server_status, ServerStatus::Running { .. });
        let endpoint = self.mcp_endpoint_url();
        let connected = self.connected_client_count();
        let current_mode = self.config.security.mode;
        let now_utc = Utc::now();

        let link_color = if t.is_dark() {
            Color::hex(0x6ed7b0)
        } else {
            Color::hex(0x4b7254)
        };
        let status_green = if t.is_dark() {
            Color::hex(0x6ed7b0)
        } else {
            Color::hex(0x3a6a44)
        };

        let mut toggle_server = false;
        let mut copy_endpoint = false;
        let mut goto_oauth = false;
        let mut goto_settings = false;
        let mut goto_logs = false;
        let mut clicked_log_idx = None;

        ui.column().w_fill().gap(18).children(|ui| {
            // Editorial Headline Section
            ui.column().w_fill().gap(6).pt(4).children(|ui| {
                ui.text(tr.compact_eyebrow)
                    .text_size(12.5)
                    .font_medium()
                    .text_color(t.muted_foreground);

                let (line1, line2) = if is_running {
                    (tr.compact_headline_ready_1, tr.compact_headline_2)
                } else {
                    (tr.compact_headline_paused_1, tr.compact_headline_2)
                };
                ui.column().gap(2).children(|ui| {
                    ui.text(line1).text_size(26).line_height(34).font_bold();
                    ui.text(line2).text_size(26).line_height(34).font_bold();
                });
            });

            // Sage-Green Hero Card with Concentric Radar Rings
            render_hero_surface_with_rings(ui, 22.0, |ui| {
                ui.column().w_fill().px(22).py(20).gap(14).children(|ui| {
                    // Running Uptime Pill Row (clickable to pause/resume)
                    ui.row()
                        .w_fill()
                        .justify_between()
                        .items_center()
                        .children(|ui| {
                            let status_text = match &self.server_status {
                                ServerStatus::Running { started_at } => {
                                    let secs = Utc::now()
                                        .signed_duration_since(*started_at)
                                        .num_seconds()
                                        .max(0)
                                        as u64;
                                    lang.fmt_compact_running_pill(secs)
                                }
                                ServerStatus::Stopped => tr.compact_pill_paused.to_string(),
                                ServerStatus::Error(_) => tr.compact_pill_setup.to_string(),
                            };
                            let dot_color = if is_running {
                                status_green
                            } else {
                                t.warning
                            };
                            let (_, status_resp) = ui
                                .container(Style::row().gap(8).py(2).px(4).rounded(6).items_center())
                                .hover(|s| s.bg(dot_color.alpha(0.08)))
                                .active(|s| s.bg(dot_color.alpha(0.15)))
                                .children_with_response(|ui| {
                                    render_status_dot(ui, dot_color, is_running);
                                    ui.text(status_text)
                                        .text_size(12.5)
                                        .font_semibold()
                                        .text_color(if is_running {
                                            status_green
                                        } else {
                                            t.warning
                                        });
                                });
                            if status_resp.hovered() {
                                ui.set_cursor(CursorIcon::Pointer);
                            }
                            ui.tooltip(
                                &status_resp,
                                if is_running {
                                    tr.compact_tip_pause
                                } else {
                                    tr.compact_tip_start
                                },
                            );
                            if status_resp.clicked() {
                                toggle_server = true;
                            }
                        });

                    ui.column().w_fill().gap(7).children(|ui| {
                        ui.text(if is_running {
                            tr.compact_hero_ready
                        } else {
                            tr.compact_hero_paused
                        })
                        .text_size(20)
                        .font_bold();

                        let desc = lang.fmt_compact_clients_summary(connected);
                        let (_, clients_resp) = ui
                            .container(Style::row().w_fill())
                            .children_with_response(|ui| {
                                ui.text(desc)
                                    .text_size(13)
                                    .line_height(20)
                                    .text_color(if t.is_dark() {
                                        Color::hex(0x92a89d)
                                    } else {
                                        Color::hex(0x5b6c5d)
                                    });
                            });
                        if clients_resp.hovered() {
                            ui.set_cursor(CursorIcon::Pointer);
                        }
                        if clients_resp.clicked() {
                            goto_oauth = true;
                        }
                    });

                    if let ServerStatus::Error(ref msg) = self.server_status {
                        ui.text(msg).text_size(12).text_color(t.danger);
                    }

                    // Bottom Endpoint Row: Label + URL on left, Forest/Mint Pill Copy Button on right
                    ui.row()
                        .w_fill()
                        .pt(6)
                        .gap(12)
                        .justify_between()
                        .items_end()
                        .children(|ui| {
                            ui.column().w_fill().gap(5).children(|ui| {
                                ui.text(tr.compact_endpoint_label)
                                    .text_size(11.5)
                                    .text_color(t.muted_foreground);
                                ui.text(&endpoint)
                                    .mono()
                                    .text_size(13)
                                    .selectable()
                                    .truncate();
                            });

                            let copied_active = self.is_endpoint_copy_feedback_active(ui);
                            let copy_t = ui.animate_with(
                                "compact_copy_btn_morph",
                                if copied_active { 1.0 } else { 0.0 },
                                motion_fast(),
                            );
                            let copy_bg = t.accent.mix(t.success, copy_t);
                            let copy_hover = t.accent_hover.mix(t.success, copy_t);
                            let (copy_label, copy_icon) = if copied_active {
                                (tr.btn_copied, IconName::Check)
                            } else {
                                (tr.btn_copy_short, IconName::Copy)
                            };
                            if render_custom_button(
                                ui,
                                copy_label,
                                Some(copy_icon),
                                None,
                                42,
                                18,
                                13.0,
                                copy_bg,
                                copy_hover,
                                None,
                                t.accent_foreground,
                                13.5,
                                true,
                            ) {
                                copy_endpoint = true;
                            }
                        });
                });
            });

            // Security Permissions Card with 3 Vertical Radio Cards
            surface_card(ui, CardTier::Secondary, 22.0, t.border, |ui| {
                ui.column().w_fill().p(20).gap(14).children(|ui| {
                    ui.column().w_fill().gap(4).children(|ui| {
                        ui.row()
                            .w_fill()
                            .justify_between()
                            .items_center()
                            .children(|ui| {
                                ui.text(tr.compact_security_title).text_size(15.5).font_bold();
                                if render_inline_link(ui, tr.compact_view_sandbox_rules, link_color)
                                {
                                    goto_settings = true;
                                }
                            });
                        ui.text(tr.compact_security_sub)
                            .text_size(12.5)
                            .text_color(t.muted_foreground);
                    });

                    let mut next_mode = current_mode;
                    ui.column().w_fill().gap(10).children(|ui| {
                        for (id, mode, title, desc) in [
                            (
                                "radio_ro",
                                SecurityMode::ReadOnly,
                                lang.mode_short(SecurityMode::ReadOnly),
                                tr.compact_mode_ro_desc,
                            ),
                            (
                                "radio_rw",
                                SecurityMode::WorkspaceWrite,
                                lang.mode_short(SecurityMode::WorkspaceWrite),
                                tr.compact_mode_rw_desc,
                            ),
                            (
                                "radio_full",
                                SecurityMode::Full,
                                lang.mode_short(SecurityMode::Full),
                                tr.compact_mode_full_desc,
                            ),
                        ] {
                            if render_permission_radio_card(
                                ui,
                                id,
                                title,
                                desc,
                                current_mode == mode,
                            ) {
                                next_mode = mode;
                            }
                        }
                    });

                    if next_mode != current_mode {
                        if next_mode == SecurityMode::Full {
                            ui.open_dialog("confirm_full_control");
                        } else {
                            self.apply_security_mode(next_mode);
                            ui.toast(lang.fmt_mode_switched_toast(next_mode));
                        }
                    }
                });
            });

            // Recent Activity Card with Icon Badges
            surface_card(ui, CardTier::Secondary, 22.0, t.border, |ui| {
                ui.column().w_fill().p(20).gap(12).children(|ui| {
                    ui.row()
                        .w_fill()
                        .justify_between()
                        .items_center()
                        .children(|ui| {
                            ui.text(tr.compact_recent_activity)
                                .text_size(15.5)
                                .font_bold();
                            if render_inline_link(ui, tr.compact_all_logs, link_color) {
                                goto_logs = true;
                            }
                        });

                    if self.logs.is_empty() {
                        ui.column().w_fill().py(14).gap(4).children(|ui| {
                            ui.text(tr.compact_empty_logs_title)
                                .text_size(13)
                                .font_medium();
                            ui.text(tr.compact_empty_logs_desc)
                                .text_size(12)
                                .text_color(t.muted_foreground);
                        });
                    } else {
                        let row_divider = if t.is_dark() {
                            Color::hex(0x232d35)
                        } else {
                            Color::hex(0xeef0e9)
                        };
                        ui.column().w_fill().gap(3).children(|ui| {
                            for (idx, item) in self.logs.iter().take(3).enumerate() {
                                if idx > 0 {
                                    ui.row().w_fill().h(1).bg(row_divider).children(|_| {});
                                }
                                if render_compact_activity_row(ui, item, now_utc, lang) {
                                    clicked_log_idx = Some(idx);
                                }
                            }
                        });
                    }
                });
            });
        });

        if toggle_server {
            if is_running {
                self.stop_server();
                ui.toast(tr.toast_server_paused);
            } else {
                self.start_server();
                if matches!(self.server_status, ServerStatus::Running { .. }) {
                    ui.toast(tr.toast_server_started);
                }
            }
        }
        if copy_endpoint {
            ui.copy_text(&endpoint);
            self.endpoint_copied_at = Some(Instant::now());
            ui.toast(tr.toast_endpoint_copied);
        }
        if goto_oauth {
            self.active_tab = NavTab::OAuth;
        }
        if goto_settings {
            self.active_tab = NavTab::Workspaces;
        }
        if goto_logs {
            self.active_tab = NavTab::Logs;
        }
        if let Some(entry) = clicked_log_idx
            .and_then(|idx| self.logs.get(idx))
            .map(|item| item.entry.clone())
        {
            self.inspect_log_entry(entry);
            ui.open_dialog("log_detail");
        }
    }

    // =========================================================================
    // View 2: Ergonomic Multi-Workspace & Client Isolation Control Center
    // =========================================================================

    fn render_workspaces_view(&mut self, ui: &mut Ui<'_>, wide: bool) {
        let quick_folders: Vec<PathBuf> = ui
            .file_dialog_result("pick_quick_add_workspace")
            .map(|s| s.to_vec())
            .unwrap_or_default();
        if let Some(added_alias) = self.quick_add_workspace_folders(quick_folders) {
            ui.toast(self.language.fmt_ws_added_toast(&added_alias));
        }

        self.config.ensure_workspaces_populated();
        let t = ui.theme();
        let lang = self.language;
        let tr = lang.tr();
        let radius = if wide { 15.0 } else { 20.0 };
        let workspaces_snapshot = self.config.workspaces.clone();
        let can_delete_ws = workspaces_snapshot.len() > 1;
        let registered_clients: Vec<String> = self
            .oauth_snapshot
            .as_ref()
            .map(|s| s.clients.iter().map(|c| c.client_id.clone()).collect())
            .unwrap_or_default();

        let mut open_quick_browse = false;
        let mut open_new_modal = false;
        let mut edit_ws: Option<WorkspaceProfile> = None;
        let mut delete_ws_id: Option<String> = None;
        let mut toggle_client_ws: Option<(String, String)> = None;

        ui.column().w_fill().gap(14).children(|ui| {
            // Top Ergonomic Action Bar: 1-Click Quick Browse + New Workspace Modal
            if !wide {
                ui.column().w_fill().gap(10).children(|ui| {
                    ui.column().gap(3).w_fill().children(|ui| {
                        ui.heading(tr.nav_workspaces);
                        ui.text(tr.ws_compact_sub).text_size(12).muted();
                    });
                    ui.row().w_fill().justify_end().gap(8).children(|ui| {
                        if ui
                            .button(tr.btn_quick_browse_ws)
                            .outline()
                            .small()
                            .icon(IconName::FolderOpen)
                            .clicked()
                        {
                            open_quick_browse = true;
                        }
                        if ui
                            .button(tr.btn_new_workspace)
                            .primary()
                            .small()
                            .icon(IconName::FolderPlus)
                            .clicked()
                        {
                            open_new_modal = true;
                        }
                    });
                });
            } else {
                ui.row().w_fill().justify_end().gap(8).children(|ui| {
                    if ui
                        .button(tr.btn_quick_browse_ws)
                        .outline()
                        .small()
                        .icon(IconName::FolderOpen)
                        .clicked()
                    {
                        open_quick_browse = true;
                    }
                    if ui
                        .button(tr.btn_new_workspace)
                        .primary()
                        .small()
                        .icon(IconName::FolderPlus)
                        .clicked()
                    {
                        open_new_modal = true;
                    }
                });
            }

            // Workspace Cards (Read-only Security Boundary & Git Guard badges; editable via Edit modal)
            for ws in &workspaces_snapshot {
                let (badge_bg, badge_border, badge_fg, mode_icon) = match ws.mode {
                    SecurityMode::ReadOnly => (
                        theme_color(&t, Color::hex(0xedf0ea), Color::hex(0x1f2931)),
                        theme_color(&t, Color::hex(0xd3dad0), Color::hex(0x2e3c46)),
                        t.muted_foreground,
                        IconName::Lock,
                    ),
                    SecurityMode::WorkspaceWrite => (
                        theme_color(&t, Color::hex(0xdcead9), Color::hex(0x1c362e)),
                        theme_color(&t, Color::hex(0xb3ccb0), Color::hex(0x31584b)),
                        theme_color(&t, Color::hex(0x275434), Color::hex(0x7be0bb)),
                        IconName::Edit,
                    ),
                    SecurityMode::Full => (
                        theme_color(&t, Color::hex(0xf8ecda), Color::hex(0x342719)),
                        theme_color(&t, Color::hex(0xe2c391), Color::hex(0x5a4329)),
                        t.warning,
                        IconName::Terminal,
                    ),
                };
                let shortened_path = shorten_home_path(&ws.path);

                ui.key(("workspace_card", &ws.id), |ui| {
                    surface_card(ui, CardTier::Secondary, radius, t.border, |ui| {
                        ui.column().w_fill().px(20).py(16).gap(13).children(|ui| {
                            // Zone 1: Identity Header (Icon Squircle + Alias/Path + Read-only Badges + Edit/Remove)
                            ui.row()
                                .w_fill()
                                .justify_between()
                                .items_start()
                                .gap(12)
                                .children(|ui| {
                                    ui.row().gap(12).items_center().w_fill().children(|ui| {
                                        ui.container(
                                            Style::row()
                                                .w(40)
                                                .h(40)
                                                .rounded(11)
                                                .bg(badge_bg)
                                                .border(1, badge_border)
                                                .center(),
                                        )
                                        .children(|ui| {
                                            ui.icon(IconName::FolderOpen)
                                                .size(18)
                                                .text_color(badge_fg);
                                        });

                                        ui.column().gap(4).w_fill().children(|ui| {
                                            ui.row()
                                                .gap(7)
                                                .items_center()
                                                .flex_wrap()
                                                .children(|ui| {
                                                    ui.text(&ws.alias)
                                                        .text_size(15)
                                                        .font_bold();

                                                    ui.container(
                                                        Style::row()
                                                            .px(6)
                                                            .py(1)
                                                            .rounded(5)
                                                            .bg(t.muted),
                                                    )
                                                    .children(|ui| {
                                                        ui.text(format!("#{}", ws.id))
                                                            .mono()
                                                            .text_size(10.5)
                                                            .text_color(t.muted_foreground);
                                                    });

                                                    // Read-Only Security Boundary Badge
                                                    ui.container(
                                                        Style::row()
                                                            .px(7)
                                                            .py(2)
                                                            .gap(4)
                                                            .rounded(6)
                                                            .bg(badge_bg)
                                                            .border(1, badge_border)
                                                            .items_center(),
                                                    )
                                                    .children(|ui| {
                                                        ui.icon(mode_icon)
                                                            .size(11)
                                                            .text_color(badge_fg);
                                                        ui.text(lang.mode_short(ws.mode))
                                                            .text_size(11)
                                                            .font_medium()
                                                            .text_color(badge_fg);
                                                    });

                                                    // Read-Only Git Write Guard Badge
                                                    let git_on = ws.require_git_repo_for_write;
                                                    let (git_bg, git_border, git_fg, git_label) =
                                                        if git_on {
                                                            (
                                                                theme_color(
                                                                    &t,
                                                                    Color::hex(0xe4efe1),
                                                                    Color::hex(0x1b332c),
                                                                ),
                                                                theme_color(
                                                                    &t,
                                                                    Color::hex(0xbad1b7),
                                                                    Color::hex(0x2f5448),
                                                                ),
                                                                theme_color(
                                                                    &t,
                                                                    Color::hex(0x285634),
                                                                    Color::hex(0x7be0bb),
                                                                ),
                                                                tr.ws_git_guard_on,
                                                            )
                                                        } else {
                                                            (
                                                                t.muted,
                                                                t.border,
                                                                t.muted_foreground,
                                                                tr.ws_git_guard_off,
                                                            )
                                                        };
                                                    ui.container(
                                                        Style::row()
                                                            .px(7)
                                                            .py(2)
                                                            .gap(4)
                                                            .rounded(6)
                                                            .bg(git_bg)
                                                            .border(1, git_border)
                                                            .items_center(),
                                                    )
                                                    .children(|ui| {
                                                        ui.icon(if git_on {
                                                            IconName::ShieldCheck
                                                        } else {
                                                            IconName::Shield
                                                        })
                                                        .size(11.5)
                                                        .text_color(git_fg);
                                                        ui.text(git_label)
                                                            .text_size(11)
                                                            .font_medium()
                                                            .text_color(git_fg);
                                                    });
                                                });

                                            ui.text(shortened_path)
                                                .mono()
                                                .text_size(12)
                                                .text_color(t.muted_foreground)
                                                .selectable()
                                                .truncate();
                                        });
                                    });

                                    // Edit & Remove Actions
                                    ui.row().gap(6).items_center().children(|ui| {
                                        if ui
                                            .button(tr.btn_edit_workspace)
                                            .outline()
                                            .small()
                                            .icon(IconName::Edit)
                                            .clicked()
                                        {
                                            edit_ws = Some(ws.clone());
                                        }
                                        if can_delete_ws
                                            && ui
                                                .button(tr.tip_delete_workspace)
                                                .ghost()
                                                .small()
                                                .icon(IconName::Trash)
                                                .icon_only()
                                                .tooltip(tr.tip_delete_workspace)
                                                .clicked()
                                        {
                                            delete_ws_id = Some(ws.id.clone());
                                        }
                                    });
                                });

                            // Zone 2: Per-Client Access Matrix Chips (Bi-Directional with OAuth Tab)
                            ui.row().w_fill().h(1).bg(t.border.alpha(0.75)).children(|_| {});
                            ui.row()
                                .w_fill()
                                .gap(8)
                                .items_center()
                                .flex_wrap()
                                .children(|ui| {
                                    ui.text(tr.ws_clients_label)
                                        .text_size(11.5)
                                        .font_medium()
                                        .text_color(t.muted_foreground);

                                    if registered_clients.is_empty() {
                                        ui.text(tr.ws_clients_all_authenticated)
                                            .text_size(11.5)
                                            .text_color(t.muted_foreground);
                                    } else {
                                        for cid in &registered_clients {
                                            let allowed = match self.config.client_workspaces.get(cid)
                                            {
                                                None => true,
                                                Some(list) if list.is_empty() => true,
                                                Some(list) => list.iter().any(|id| id == &ws.id),
                                            };
                                            if render_access_toggle_chip(ui, cid, allowed) {
                                                toggle_client_ws =
                                                    Some((cid.clone(), ws.id.clone()));
                                            }
                                        }
                                    }
                                });
                        });
                    });
                });
            }
        });

        if open_quick_browse {
            ui.show_file_dialog(
                "pick_quick_add_workspace",
                FileDialog::open_folder().title(tr.dialog_pick_workspace_title),
            );
        }
        if open_new_modal {
            self.workspace_form = WorkspaceEditorForm::default();
            ui.open_dialog("workspace_editor");
        }
        if let Some(ws) = edit_ws {
            self.workspace_form = WorkspaceEditorForm::from_profile(&ws);
            ui.open_dialog("workspace_editor");
        }
        if let Some(ws_id) = delete_ws_id {
            self.pending_remove_workspace = Some(ws_id);
            ui.open_dialog("workspace_remove_confirm");
        }
        if let Some((cid, ws_id)) = toggle_client_ws {
            match self.toggle_client_workspace_access(&cid, &ws_id) {
                Ok(()) => {
                    ui.toast(lang.fmt_client_ws_updated_toast(&cid));
                }
                Err(()) => {
                    ui.toast(tr.toast_keep_at_least_one_ws_for_client);
                }
            }
        }
    }

    fn render_workspace_modals(&mut self, ui: &mut Ui<'_>) {
        if let Some(picked) = ui
            .file_dialog_result("pick_modal_workspace_root")
            .and_then(|s| s.first().cloned())
        {
            let canonical = clean_canonicalize(&picked).unwrap_or(picked);
            self.workspace_form.path_input = canonical.display().to_string();
            self.workspace_form.error = None;
        }

        let t = ui.theme();
        let lang = self.language;
        let tr = lang.tr();
        let is_editing = self.workspace_form.editing_id.is_some();
        let modal_title = if is_editing {
            tr.modal_edit_ws_title
        } else {
            tr.modal_add_ws_title
        };
        let mut close_editor = false;
        let mut open_folder_picker = false;
        let mut toast_msg: Option<String> = None;

        ui.dialog("workspace_editor")
            .title(modal_title)
            .children(|ui| {
                ui.column().w_fill().gap(14).children(|ui| {
                    ui.text(tr.modal_ws_sub)
                        .text_size(12.5)
                        .line_height(18)
                        .text_color(t.muted_foreground);

                    // 1. Workspace Directory Path + Browse
                    ui.column().w_fill().gap(6).children(|ui| {
                        ui.text(tr.modal_ws_path_label)
                            .text_size(12.5)
                            .font_semibold();
                        ui.row().w_fill().gap(8).items_center().children(|ui| {
                            ui.text_input(&mut self.workspace_form.path_input)
                                .placeholder(tr.modal_ws_path_placeholder)
                                .autofocus()
                                .w_fill();
                            if ui
                                .button(tr.btn_browse)
                                .outline()
                                .icon(IconName::FolderOpen)
                                .clicked()
                            {
                                open_folder_picker = true;
                            }
                        });
                    });

                    // 2. Human-Friendly Alias (Defaults to last directory name)
                    let auto_alias = {
                        let raw = self.workspace_form.path_input.trim();
                        if raw.is_empty() {
                            "my-project".to_string()
                        } else {
                            default_workspace_alias(&expand_tilde_path(raw))
                        }
                    };
                    let alias_placeholder = lang.fmt_alias_auto_placeholder(&auto_alias);
                    ui.column().w_fill().gap(6).children(|ui| {
                        ui.row()
                            .w_fill()
                            .justify_between()
                            .items_center()
                            .gap(8)
                            .children(|ui| {
                                ui.text(tr.modal_ws_alias_label)
                                    .text_size(12.5)
                                    .font_semibold();
                                ui.text(tr.modal_ws_alias_hint)
                                    .text_size(11)
                                    .text_color(t.muted_foreground);
                            });
                        ui.text_input(&mut self.workspace_form.alias_input)
                            .placeholder(&alias_placeholder)
                            .w_fill();
                    });

                    // 3. Per-Workspace Security Boundary
                    ui.column().w_fill().gap(6).children(|ui| {
                        ui.text(tr.modal_ws_mode_label)
                            .text_size(12.5)
                            .font_semibold();
                        let mode_idx = match self.workspace_form.mode {
                            SecurityMode::ReadOnly => 0,
                            SecurityMode::WorkspaceWrite => 1,
                            SecurityMode::Full => 2,
                        };
                        render_sliding_pill_group(
                            ui,
                            "modal_ws_mode_slot",
                            3,
                            mode_idx,
                            |ui, gliding| {
                                if render_pill_item(
                                    ui,
                                    "modal_ws_ro",
                                    lang.mode_short(SecurityMode::ReadOnly),
                                    self.workspace_form.mode == SecurityMode::ReadOnly,
                                    gliding,
                                    None,
                                    10,
                                    8,
                                    12.5,
                                    true,
                                ) {
                                    self.workspace_form.mode = SecurityMode::ReadOnly;
                                }
                                if render_pill_item(
                                    ui,
                                    "modal_ws_rw",
                                    lang.mode_short(SecurityMode::WorkspaceWrite),
                                    self.workspace_form.mode == SecurityMode::WorkspaceWrite,
                                    gliding,
                                    None,
                                    10,
                                    8,
                                    12.5,
                                    true,
                                ) {
                                    self.workspace_form.mode = SecurityMode::WorkspaceWrite;
                                }
                                if render_pill_item(
                                    ui,
                                    "modal_ws_full",
                                    lang.mode_short(SecurityMode::Full),
                                    self.workspace_form.mode == SecurityMode::Full,
                                    gliding,
                                    None,
                                    10,
                                    8,
                                    12.5,
                                    true,
                                ) {
                                    self.workspace_form.mode = SecurityMode::Full;
                                }
                            },
                        );
                        if self.workspace_form.mode == SecurityMode::Full {
                            ui.container(
                                Style::row()
                                    .w_fill()
                                    .px(12)
                                    .py(9)
                                    .gap(8)
                                    .rounded(9)
                                    .bg(t.warning.alpha(0.11))
                                    .border(1, t.warning.alpha(0.28))
                                    .items_start(),
                            )
                            .children(|ui| {
                                ui.container(Style::row().pt(2)).children(|ui| {
                                    ui.icon(IconName::Warning).size(13.5).text_color(t.warning);
                                });
                                ui.text(tr.dialog_full_ctrl_desc)
                                    .text_size(11.5)
                                    .line_height(17)
                                    .text_color(t.warning);
                            });
                        }
                    });

                    // 4. Git Repository Write Guardrail
                    render_toggle_option_card(
                        ui,
                        "modal_ws_git_guard",
                        &mut self.workspace_form.require_git_repo_for_write,
                        tr.settings_require_git_title,
                        Some((tr.settings_require_git_badge, ToggleBadgeTone::Emerald)),
                        tr.settings_require_git_desc,
                        |_| {},
                    );

                    if let Some(ref err) = self.workspace_form.error {
                        ui.container(
                            Style::row()
                                .w_fill()
                                .px(12)
                                .py(9)
                                .gap(8)
                                .rounded(9)
                                .bg(t.danger.alpha(0.11))
                                .border(1, t.danger.alpha(0.28))
                                .items_center(),
                        )
                        .children(|ui| {
                            ui.icon(IconName::Warning).size(14).text_color(t.danger);
                            ui.text(err).text_size(12).text_color(t.danger);
                        });
                    }

                    ui.row().w_fill().h(1).bg(t.border).children(|_| {});

                    ui.row().w_fill().justify_end().gap(8).children(|ui| {
                        if ui.button(tr.btn_cancel).outline().clicked() {
                            close_editor = true;
                        }
                        let save_label = if is_editing {
                            tr.btn_save_workspace
                        } else {
                            tr.btn_create_workspace
                        };
                        if ui.button(save_label).primary().clicked() {
                            match self.add_or_update_workspace_from_form() {
                                Ok((alias, edited)) => {
                                    toast_msg = Some(if edited {
                                        lang.fmt_ws_updated_toast(&alias)
                                    } else {
                                        lang.fmt_ws_added_toast(&alias)
                                    });
                                    close_editor = true;
                                }
                                Err(err) => self.workspace_form.error = Some(err),
                            }
                        }
                    });
                });
            });

        if open_folder_picker {
            ui.show_file_dialog(
                "pick_modal_workspace_root",
                FileDialog::open_folder().title(tr.dialog_pick_workspace_title),
            );
        }
        if close_editor {
            ui.close_dialog("workspace_editor");
        }

        // Per-Workspace Remove Confirmation Dialog
        let remove_alias = self
            .pending_remove_workspace
            .as_deref()
            .and_then(|id| self.config.workspaces.iter().find(|w| w.id == id))
            .map(|w| w.alias.clone())
            .unwrap_or_else(|| "workspace".to_string());
        if ui
            .alert_dialog(
                "workspace_remove_confirm",
                lang.fmt_ws_remove_title(&remove_alias),
            )
            .description(tr.dialog_remove_ws_desc)
            .cancel(tr.btn_cancel)
            .confirm(tr.btn_remove)
            .danger()
            .confirmed()
            && let Some(ws_id) = self.pending_remove_workspace.take()
            && let Some(removed_alias) = self.remove_workspace_and_persist(&ws_id)
        {
            toast_msg = Some(lang.fmt_ws_removed_toast(&removed_alias));
        }

        if let Some(msg) = toast_msg {
            ui.toast(msg);
        }
    }

    // =========================================================================
    // View 2: Activity Logs — Adaptive 5-Column Table (Wide) / Badge Stream (Compact)
    // =========================================================================

    fn render_logs_view(&mut self, ui: &mut Ui<'_>, wide: bool) {
        let t = ui.theme();
        let lang = self.language;
        let tr = lang.tr();
        let filtered_indices = self.filtered_log_indices();
        let total = self.logs.len();
        let blocked = self.blocked_log_count;
        let now_utc = Utc::now();

        ui.column().w_fill().gap(14).children(|ui| {
            if !wide {
                ui.row()
                    .w_fill()
                    .justify_between()
                    .items_center()
                    .gap(12)
                    .children(|ui| {
                        ui.column().gap(3).children(|ui| {
                            ui.heading(tr.nav_logs);
                            ui.text(lang.fmt_compact_logs_counts(total, blocked))
                                .text_size(12)
                                .muted();
                        });
                        if ui
                            .button(tr.btn_refresh)
                            .outline()
                            .small()
                            .icon(IconName::Refresh)
                            .clicked()
                        {
                            self.trigger_reload_with_toast(ui);
                        }
                    });
            }

            // Filter Toolbar
            if wide {
                ui.row().w_fill().gap(10).items_center().children(|ui| {
                    ui.column().w_fill().children(|ui| {
                        ui.text_input(&mut self.log_search)
                            .placeholder(tr.logs_search_wide_placeholder)
                            .icon(IconName::Search)
                            .clearable()
                            .w_fill();
                    });
                    ui.column().w(260).children(|ui| {
                        self.render_log_filter_pills(ui);
                    });
                    if ui
                        .button(tr.btn_refresh)
                        .outline()
                        .icon(IconName::Refresh)
                        .clicked()
                    {
                        self.trigger_reload_with_toast(ui);
                    }
                });
            } else {
                ui.column().w_fill().gap(10).children(|ui| {
                    ui.text_input(&mut self.log_search)
                        .placeholder(tr.logs_search_compact_placeholder)
                        .icon(IconName::Search)
                        .clearable()
                        .w_fill();
                    self.render_log_filter_pills(ui);
                });
            }

            let mut clicked_log_idx: Option<usize> = None;
            surface_card(
                ui,
                CardTier::Secondary,
                if wide { 15.0 } else { 20.0 },
                t.border,
                |ui| {
                    ui.column().w_fill().children(|ui| {
                        if wide {
                            render_audit_table_header(ui, lang);
                        }
                        if filtered_indices.is_empty() {
                            ui.row().w_fill().py(40).justify_center().children(|ui| {
                                ui.text(tr.logs_empty_filtered).text_sm().muted();
                            });
                        } else if wide {
                            for (row_pos, &log_idx) in filtered_indices.iter().enumerate() {
                                if row_pos > 0 {
                                    ui.row().w_fill().px(22).children(|ui| {
                                        ui.row().w_fill().h(1).bg(t.border).children(|_| {});
                                    });
                                }
                                let client_label =
                                    self.resolve_log_client_label(&self.logs[log_idx]);
                                let Some(item) = self.logs.get(log_idx) else {
                                    continue;
                                };
                                ui.key(("log_tbl", row_pos, &item.entry.timestamp), |ui| {
                                    if render_audit_table_row(ui, item, &client_label, lang) {
                                        clicked_log_idx = Some(log_idx);
                                    }
                                });
                            }
                        } else {
                            ui.column().w_fill().p(12).gap(4).children(|ui| {
                                for (row_pos, &log_idx) in filtered_indices.iter().enumerate() {
                                    let Some(item) = self.logs.get(log_idx) else {
                                        continue;
                                    };
                                    ui.key(("log_feed", row_pos, &item.entry.timestamp), |ui| {
                                        if render_compact_activity_row(ui, item, now_utc, lang) {
                                            clicked_log_idx = Some(log_idx);
                                        }
                                    });
                                }
                            });
                        }
                    });
                },
            );

            if let Some(idx) = clicked_log_idx
                && let Some(entry) = self.logs.get(idx).map(|item| item.entry.clone())
            {
                self.inspect_log_entry(entry);
                ui.open_dialog("log_detail");
            }
        });
    }

    fn render_log_filter_pills(&mut self, ui: &mut Ui<'_>) {
        let tr = self.language.tr();
        let filter_idx = match self.log_filter {
            LogFilter::All => 0,
            LogFilter::Mutations => 1,
            LogFilter::Blocked => 2,
        };
        render_sliding_pill_group(ui, "log_filter_slot", 3, filter_idx, |ui, gliding| {
            if render_pill_item(
                ui,
                "flt_all",
                tr.filter_all,
                self.log_filter == LogFilter::All,
                gliding,
                None,
                10,
                6,
                12.5,
                true,
            ) {
                self.log_filter = LogFilter::All;
            }
            if render_pill_item(
                ui,
                "flt_mutations",
                tr.filter_mutations,
                self.log_filter == LogFilter::Mutations,
                gliding,
                None,
                10,
                6,
                12.5,
                true,
            ) {
                self.log_filter = LogFilter::Mutations;
            }
            if render_pill_item(
                ui,
                "flt_blocked",
                tr.filter_blocked,
                self.log_filter == LogFilter::Blocked,
                gliding,
                None,
                10,
                6,
                12.5,
                true,
            ) {
                self.log_filter = LogFilter::Blocked;
            }
        });
    }

    fn trigger_reload_with_toast(&mut self, ui: &mut Ui<'_>) {
        let lang = self.language;
        match self.request_log_reload() {
            Some(count) => {
                ui.toast(lang.fmt_synced_logs_toast(count));
            }
            None => {
                ui.toast(lang.tr().toast_syncing_logs);
            }
        }
    }

    // =========================================================================
    // Progressive Disclosure: Slide-Over Drawer Log Detail
    // =========================================================================

    fn render_log_detail_sheet(&mut self, ui: &mut Ui<'_>) {
        let Some(ref cached) = self.inspected_log else {
            return;
        };
        let t = ui.theme();
        let tr = self.language.tr();

        let mut close_sheet = false;
        let mut copied_toast = false;

        ui.dialog("log_detail")
            .title(&cached.title)
            .children(|ui| {
                ui.column().w_fill().gap(14).children(|ui| {
                    ui.text(&cached.description).text_sm().muted();
                    ui.text(&cached.target).mono().font_semibold().selectable();

                    if cached.is_blocked {
                        ui.container(
                            Style::column()
                                .w_fill()
                                .p(12)
                                .gap(4)
                                .rounded(10)
                                .bg(t.warning.alpha(0.13)),
                        )
                        .children(|ui| {
                            ui.text(tr.log_blocked_banner_title)
                                .text_sm()
                                .font_semibold()
                                .text_color(t.warning);
                            ui.text(&cached.error_reason)
                                .text_sm()
                                .text_color(t.warning)
                                .selectable();
                        });
                    }

                    if !cached.diff_lines.is_empty() {
                        let diff_h = ((cached.diff_lines.len() as i32) * 20 + 24).clamp(64, 176);
                        ui.column().w_fill().gap(6).children(|ui| {
                            ui.text(tr.log_diff_heading)
                                .text_sm()
                                .font_medium()
                                .muted();
                            ui.scroll()
                                .w_fill()
                                .h(diff_h)
                                .p(12)
                                .gap(3)
                                .rounded(10)
                                .bg(t.background)
                                .border(1, t.border)
                                .children(|ui| {
                                    for (tag, line) in &cached.diff_lines {
                                        let color = match tag {
                                            ChangeTag::Insert => t.success,
                                            ChangeTag::Delete => t.danger,
                                            ChangeTag::Equal => t.muted_foreground,
                                        };
                                        ui.text(line)
                                            .mono()
                                            .text_sm()
                                            .text_color(color)
                                            .selectable();
                                    }
                                });
                        });
                    }

                    let json_h = (cached.json_lines * 19 + 24).clamp(72, 184);
                    ui.column().w_fill().gap(6).children(|ui| {
                        ui.text(tr.log_args_heading).text_sm().font_medium().muted();
                        ui.scroll()
                            .w_fill()
                            .h(json_h)
                            .p(12)
                            .rounded(10)
                            .bg(t.background)
                            .border(1, t.border)
                            .children(|ui| {
                                ui.text(&cached.pretty_args)
                                    .mono()
                                    .text_sm()
                                    .text_color(t.muted_foreground)
                                    .selectable();
                            });
                    });

                    ui.row().w_fill().justify_end().gap(8).pt(4).children(|ui| {
                        if ui
                            .button(tr.btn_copy_json)
                            .outline()
                            .small()
                            .icon(IconName::Copy)
                            .clicked()
                        {
                            let full =
                                serde_json::to_string_pretty(&cached.entry).unwrap_or_default();
                            ui.copy_text(full);
                            copied_toast = true;
                        }
                        if ui.button(tr.btn_close).primary().small().clicked() {
                            close_sheet = true;
                        }
                    });
                });
            });

        if copied_toast {
            ui.toast(tr.toast_copied_log_json);
        }
        if close_sheet {
            self.inspected_log = None;
            ui.close_dialog("log_detail");
        }
    }

    // =========================================================================
    // View 3: Access & OAuth 2.1 — Monogram Avatars & Short-Lived Token Control
    // =========================================================================

    fn render_oauth_view(&mut self, ui: &mut Ui<'_>, wide: bool) {
        self.maybe_tick_pending_oauth_snapshot(ui);

        let t = ui.theme();
        let lang = self.language;
        let tr = lang.tr();
        let snapshot = self.oauth_snapshot.clone();
        let mut oauth_mutated = false;

        let avatar_bg = if t.is_dark() {
            Color::hex(0x212b33)
        } else {
            Color::hex(0xecefe7)
        };
        let avatar_border = if t.is_dark() {
            Color::hex(0x2e3b45)
        } else {
            Color::hex(0xd6ded1)
        };
        let link_color = if t.is_dark() {
            Color::hex(0x6ed7b0)
        } else {
            Color::hex(0x315f3e)
        };

        ui.column().w_fill().gap(16).children(|ui| {
            if !wide {
                ui.row()
                    .w_fill()
                    .justify_between()
                    .items_center()
                    .gap(12)
                    .children(|ui| {
                        ui.column().gap(3).children(|ui| {
                            ui.heading(tr.nav_oauth);
                            ui.text(tr.oauth_compact_sub)
                                .text_size(12)
                                .muted();
                        });

                        if self.oauth.is_some()
                            && ui
                                .button(tr.btn_new_client)
                                .primary()
                                .small()
                                .icon(IconName::Plus)
                                .clicked()
                        {
                            self.new_client_form = NewClientForm::default();
                            ui.open_dialog("oauth_new_client");
                        }
                    });
            } else if self.oauth.is_some() {
                ui.row().w_fill().justify_end().children(|ui| {
                    if ui
                        .button(tr.btn_new_client)
                        .primary()
                        .small()
                        .icon(IconName::Plus)
                        .clicked()
                    {
                        self.new_client_form = NewClientForm::default();
                        ui.open_dialog("oauth_new_client");
                    }
                });
            }

            let Some(snap) = snapshot else {
                self.render_enable_oauth_card(ui);
                return;
            };

            let has_legacy_static = self.has_legacy_static_secrets();
            let mut clear_static_clicked = false;
            if has_legacy_static {
                ui.container(
                    Style::row()
                        .w_fill()
                        .px(14)
                        .py(10)
                        .gap(10)
                        .justify_between()
                        .items_center()
                        .rounded(12)
                        .bg(t.warning.alpha(0.11))
                        .border(1, t.warning.alpha(0.28)),
                )
                .children(|ui| {
                    ui.text(tr.legacy_static_warning)
                        .text_size(12)
                        .text_color(t.warning);
                    if ui
                        .button(tr.btn_clear_static_secrets)
                        .outline()
                        .small()
                        .clicked()
                    {
                        clear_static_clicked = true;
                    }
                });
            }
            if clear_static_clicked {
                self.clear_legacy_static_secrets();
                ui.toast(tr.toast_cleared_static_secrets);
            }

            let total_tokens = snap.access_tokens.len() + snap.refresh_tokens.len();
            let workspaces_snapshot = self.config.workspaces.clone();
            let show_ws_chips = workspaces_snapshot.len() > 1;
            let mut grant_all_client: Option<String> = None;
            let mut toggle_client_ws: Option<(String, String)> = None;

            surface_card(
                ui,
                CardTier::Secondary,
                if wide { 15.0 } else { 20.0 },
                t.border,
                |ui| {
                    ui.column().w_fill().children(|ui| {
                        ui.row()
                            .w_fill()
                            .px(20)
                            .py(14)
                            .justify_between()
                            .items_center()
                            .children(|ui| {
                                ui.text(lang.fmt_registered_clients_heading(snap.clients.len()))
                                    .text_size(14.5)
                                    .font_bold();
                                if total_tokens > 0
                                    && ui
                                        .button(tr.btn_revoke_all_tokens)
                                        .ghost()
                                        .small()
                                        .clicked()
                                {
                                    ui.open_dialog("oauth_revoke_all");
                                }
                            });

                        ui.row().w_fill().h(1).bg(t.border).children(|_| {});

                        if snap.clients.is_empty() {
                            ui.row().w_fill().py(32).justify_center().children(|ui| {
                                ui.text(tr.oauth_empty_clients).text_sm().muted();
                            });
                        } else {
                            for (idx, client) in snap.clients.iter().enumerate() {
                                if idx > 0 {
                                    ui.row().w_fill().px(20).children(|ui| {
                                        ui.row().w_fill().h(1).bg(t.border).children(|_| {});
                                    });
                                }
                                let client_tokens: Vec<_> = snap
                                    .access_tokens
                                    .iter()
                                    .filter(|tok| tok.client_id == client.client_id)
                                    .collect();
                                let active_count = client_tokens.len();
                                let refresh_count = snap
                                    .refresh_tokens
                                    .iter()
                                    .filter(|tok| tok.client_id == client.client_id)
                                    .count();
                                let has_any_token = active_count > 0 || refresh_count > 0;
                                let monogram = client_monogram_char(&client.client_id);

                                ui.key(("client", &client.client_id), |ui| {
                                    ui.column()
                                        .w_fill()
                                        .px(20)
                                        .py(15)
                                        .gap(11)
                                        .children(|ui| {
                                            ui.row()
                                                .w_fill()
                                                .gap(14)
                                                .justify_between()
                                                .items_center()
                                                .children(|ui| {
                                                    ui.row()
                                                        .gap(12)
                                                        .items_center()
                                                        .w_fill()
                                                        .children(|ui| {
                                                            ui.container(
                                                                Style::row()
                                                                    .w(38)
                                                                    .h(38)
                                                                    .rounded(10)
                                                                    .bg(avatar_bg)
                                                                    .border(1, avatar_border)
                                                                    .center(),
                                                            )
                                                            .children(|ui| {
                                                                ui.text(monogram)
                                                                    .text_size(14)
                                                                    .font_bold();
                                                            });

                                                            ui.column()
                                                                .gap(4)
                                                                .w_fill()
                                                                .children(|ui| {
                                                                    ui.row()
                                                                        .gap(8)
                                                                        .items_center()
                                                                        .children(|ui| {
                                                                            ui.text(
                                                                                &client.client_id,
                                                                            )
                                                                            .text_size(14)
                                                                            .font_semibold();
                                                                            ui.container(
                                                                                Style::row()
                                                                                    .px(7)
                                                                                    .py(2)
                                                                                    .rounded(6)
                                                                                    .bg(t.muted),
                                                                            )
                                                                            .children(|ui| {
                                                                                ui.text(
                                                                                    if client
                                                                                        .is_dynamic
                                                                                    {
                                                                                        tr.badge_dynamic_client
                                                                                    } else {
                                                                                        tr.badge_pkce_client
                                                                                    },
                                                                                )
                                                                                .text_size(10.5)
                                                                                .muted();
                                                                            });
                                                                        });

                                                                    let status_line = lang
                                                                        .fmt_oauth_client_token_line(
                                                                            active_count,
                                                                            refresh_count,
                                                                            client_tokens
                                                                                .first()
                                                                                .map(|tok| {
                                                                                    tok.remaining_secs
                                                                                }),
                                                                        );
                                                                    ui.text(status_line)
                                                                        .text_size(12)
                                                                        .text_color(
                                                                            t.muted_foreground,
                                                                        );
                                                                });
                                                        });

                                                    ui.row().gap(10).items_center().children(
                                                        |ui| {
                                                            ui.row().gap(6).items_center().children(
                                                                |ui| {
                                                                    let dot_c = if active_count > 0
                                                                    {
                                                                        t.success
                                                                    } else {
                                                                        t.muted_foreground
                                                                    };
                                                                    ui.row()
                                                                        .w(6)
                                                                        .h(6)
                                                                        .rounded_full()
                                                                        .bg(dot_c)
                                                                        .children(|_| {});
                                                                    ui.text(if active_count > 0 {
                                                                        tr.status_connected
                                                                    } else {
                                                                        tr.status_idle
                                                                    })
                                                                    .text_size(12)
                                                                    .font_medium()
                                                                    .text_color(
                                                                        if active_count > 0 {
                                                                            link_color
                                                                        } else {
                                                                            t.muted_foreground
                                                                        },
                                                                    );
                                                                },
                                                            );

                                                            if has_any_token
                                                                && ui
                                                                    .button(tr.btn_revoke_token)
                                                                    .outline()
                                                                    .small()
                                                                    .clicked()
                                                            {
                                                                if let Some(ref svc) = self.oauth {
                                                                    svc.revoke_client_tokens(
                                                                        &client.client_id,
                                                                    );
                                                                    oauth_mutated = true;
                                                                }
                                                                ui.toast(
                                                                    lang.fmt_revoked_client_toast(
                                                                        &client.client_id,
                                                                    ),
                                                                );
                                                            }

                                                            if ui
                                                                .button(tr.tip_delete_client)
                                                                .ghost()
                                                                .small()
                                                                .icon(IconName::Trash)
                                                                .icon_only()
                                                                .tooltip(tr.tip_delete_client)
                                                                .clicked()
                                                            {
                                                                self.pending_remove_client =
                                                                    Some(client.client_id.clone());
                                                                ui.open_dialog(
                                                                    "oauth_remove_client",
                                                                );
                                                            }
                                                        },
                                                    );
                                                });

                                            // Per-Client Workspace Authorization Chips (shown when 2+ workspaces exist)
                                            if show_ws_chips {
                                                let explicit_list = self
                                                    .config
                                                    .client_workspaces
                                                    .get(&client.client_id)
                                                    .filter(|v| !v.is_empty());
                                                let all_unrestricted = explicit_list.is_none();

                                                ui.row()
                                                    .w_fill()
                                                    .pl(50)
                                                    .gap(6)
                                                    .items_center()
                                                    .flex_wrap()
                                                    .children(|ui| {
                                                        ui.text(format!(
                                                            "{}:",
                                                            tr.oauth_client_workspaces_label
                                                        ))
                                                        .text_size(11.5)
                                                        .text_color(t.muted_foreground);

                                                        if render_access_toggle_chip(
                                                            ui,
                                                            tr.ws_all_chip,
                                                            all_unrestricted,
                                                        ) && !all_unrestricted
                                                        {
                                                            grant_all_client =
                                                                Some(client.client_id.clone());
                                                        }

                                                        for ws in &workspaces_snapshot {
                                                            let ws_allowed = match explicit_list {
                                                                None => true,
                                                                Some(ids) => ids
                                                                    .iter()
                                                                    .any(|id| id == &ws.id),
                                                            };
                                                            if render_access_toggle_chip(
                                                                ui, &ws.alias, ws_allowed,
                                                            ) {
                                                                toggle_client_ws = Some((
                                                                    client.client_id.clone(),
                                                                    ws.id.clone(),
                                                                ));
                                                            }
                                                        }
                                                    });
                                            }
                                        });
                                });
                            }
                        }
                    });
                },
            );

            if let Some(cid) = grant_all_client
                && self.grant_all_workspaces_to_client(&cid)
            {
                ui.toast(lang.fmt_client_ws_updated_toast(&cid));
            }
            if let Some((cid, ws_id)) = toggle_client_ws {
                match self.toggle_client_workspace_access(&cid, &ws_id) {
                    Ok(()) => {
                        ui.toast(lang.fmt_client_ws_updated_toast(&cid));
                    }
                    Err(()) => {
                        ui.toast(tr.toast_keep_at_least_one_ws_for_client);
                    }
                }
            }
        });
        if oauth_mutated {
            self.refresh_oauth_snapshot();
        }
    }

    fn render_enable_oauth_card(&mut self, ui: &mut Ui<'_>) {
        let t = ui.theme();
        let tr = self.language.tr();

        if let Some(ref warn) = self.oauth_init_warning {
            ui.container(
                Style::row()
                    .w_fill()
                    .px(14)
                    .py(10)
                    .rounded(12)
                    .bg(t.warning.alpha(0.12))
                    .border(1, t.warning.alpha(0.28)),
            )
            .children(|ui| {
                ui.text(warn).text_sm().text_color(t.warning);
            });
        }

        render_hero_surface_with_rings(ui, 18.0, |ui| {
            ui.column().w_fill().px(22).py(20).gap(14).children(|ui| {
                ui.row().w_fill().gap(12).items_center().children(|ui| {
                    render_waldo_logo(ui, 42, t.success);
                    ui.column().gap(3).w_fill().children(|ui| {
                        ui.heading(tr.enable_oauth_title);
                        ui.text(tr.enable_oauth_desc)
                            .text_sm()
                            .muted();
                    });
                });

                ui.column().gap(6).w_fill().children(|ui| {
                    ui.text(tr.enable_oauth_cid_label)
                        .text_sm()
                        .muted();
                    ui.text_input(&mut self.enable_oauth_form.client_id)
                        .placeholder(tr.enable_oauth_cid_placeholder)
                        .w_fill();
                });

                let mut regen_enable_secret = false;
                let mut copy_enable_secret = false;
                render_toggle_option_card(
                    ui,
                    "enable_oauth_secret_card",
                    &mut self.enable_oauth_form.use_client_secret,
                    tr.oauth_secret_toggle_title,
                    Some((tr.oauth_secret_toggle_badge, ToggleBadgeTone::Emerald)),
                    tr.oauth_secret_toggle_desc,
                    |ui| {
                        ui.text(tr.modal_generated_secret_label)
                            .text_size(11.5)
                            .text_color(t.muted_foreground);
                        ui.row().w_fill().gap(6).items_center().children(|ui| {
                            ui.text_input(&mut self.enable_oauth_form.client_secret)
                                .w_fill();
                            if ui
                                .button(tr.tip_regenerate_secret)
                                .outline()
                                .small()
                                .icon(IconName::Refresh)
                                .icon_only()
                                .tooltip(tr.tip_regenerate_secret)
                                .clicked()
                            {
                                regen_enable_secret = true;
                            }
                            if ui
                                .button(tr.btn_copy_short)
                                .outline()
                                .small()
                                .icon(IconName::Copy)
                                .clicked()
                            {
                                copy_enable_secret = true;
                            }
                        });
                    },
                );
                if regen_enable_secret {
                    self.enable_oauth_form.client_secret = OAuthService::generate_secret();
                    ui.toast(tr.toast_regenerated_client_secret);
                }
                if copy_enable_secret {
                    ui.copy_text(&self.enable_oauth_form.client_secret);
                    ui.toast(tr.toast_copied_client_secret);
                }

                if let Some(ref err) = self.enable_oauth_form.error {
                    ui.text(err).text_sm().text_color(t.danger);
                }

                ui.row().w_fill().justify_end().children(|ui| {
                    if ui
                        .button(tr.btn_enable_oauth_and_start)
                        .primary()
                        .clicked()
                    {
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
                        self.secrets.oauth_client_secret =
                            if self.config.oauth.client_id.is_some() {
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
                        svc.restore_persisted_refresh_tokens(
                            &self.secrets.oauth_refresh_tokens,
                        );
                        self.oauth = Some(svc);
                        self.oauth_init_warning = None;
                        self.refresh_oauth_snapshot();
                        let _ = self.persist_config();
                        let _ = self.persist_secrets();
                        self.sync_settings_draft();
                        self.spawn_oauth_listener();
                        self.stop_server();
                        self.start_server();
                        ui.toast(tr.toast_oauth_enabled_started);
                    }
                });
            });
        });
    }

    fn render_oauth_modals(&mut self, ui: &mut Ui<'_>) {
        let t = ui.theme();
        let lang = self.language;
        let tr = lang.tr();
        let mut close_new_client = false;
        let mut toast_msg: Option<String> = None;

        ui.dialog("oauth_new_client")
            .title(tr.modal_new_client_title)
            .children(|ui| {
                ui.column().w_fill().gap(15).children(|ui| {
                    ui.text(tr.modal_new_client_sub)
                        .text_size(12.5)
                        .line_height(18)
                        .text_color(t.muted_foreground);

                    // Client ID Input + Quick-Fill Preset Chips
                    ui.column().gap(7).w_fill().children(|ui| {
                        ui.row()
                            .w_fill()
                            .justify_between()
                            .items_center()
                            .gap(8)
                            .children(|ui| {
                                ui.text("Client ID").text_size(12.5).font_semibold();

                                ui.row().gap(5).items_center().children(|ui| {
                                    ui.text(tr.modal_new_client_presets_label)
                                        .text_size(11)
                                        .text_color(t.muted_foreground);
                                    for (short, preset_id) in [
                                        ("gemini", "waldo-gemini"),
                                        ("chatgpt", "waldo-chatgpt"),
                                        ("claude", "waldo-claude"),
                                    ] {
                                        let is_preset =
                                            self.new_client_form.client_id.trim() == preset_id;
                                        let chip_bg = if is_preset {
                                            theme_color(
                                                &t,
                                                Color::hex(0xdcead9),
                                                Color::hex(0x1f3a32),
                                            )
                                        } else {
                                            theme_color(
                                                &t,
                                                Color::hex(0xecefe7),
                                                Color::hex(0x1c252c),
                                            )
                                        };
                                        let chip_border = if is_preset {
                                            theme_color(
                                                &t,
                                                Color::hex(0xaac5a8),
                                                Color::hex(0x365b4e),
                                            )
                                        } else {
                                            t.border
                                        };
                                        let chip_fg = if is_preset {
                                            theme_color(
                                                &t,
                                                Color::hex(0x254f30),
                                                Color::hex(0x88e4c1),
                                            )
                                        } else {
                                            t.muted_foreground
                                        };
                                        let (_, chip_resp) = ui
                                            .container(
                                                Style::row()
                                                    .px(7)
                                                    .py(2)
                                                    .rounded(6)
                                                    .bg(chip_bg)
                                                    .border(1, chip_border)
                                                    .center(),
                                            )
                                            .hover(|s| {
                                                s.bg(chip_bg.mix(t.foreground, 0.06))
                                            })
                                            .active(|s| {
                                                s.bg(chip_bg.mix(t.foreground, 0.12))
                                            })
                                            .children_with_response(|ui| {
                                                ui.text(short)
                                                    .mono()
                                                    .text_size(10.5)
                                                    .font_medium()
                                                    .text_color(chip_fg);
                                            });
                                        if chip_resp.hovered() {
                                            ui.set_cursor(CursorIcon::Pointer);
                                        }
                                        if chip_resp.clicked() {
                                            self.new_client_form.client_id = preset_id.to_string();
                                            self.new_client_form.error = None;
                                        }
                                    }
                                });
                            });

                        ui.text_input(&mut self.new_client_form.client_id)
                            .placeholder(tr.modal_new_client_placeholder)
                            .autofocus()
                            .w_fill();
                    });

                    // Structured Compatibility Client Secret Toggle Card
                    let mut regen_modal_secret = false;
                    let mut copy_modal_secret = false;
                    render_toggle_option_card(
                        ui,
                        "modal_new_client_secret_card",
                        &mut self.new_client_form.use_client_secret,
                        tr.oauth_secret_toggle_title,
                        Some((tr.oauth_secret_toggle_badge, ToggleBadgeTone::Emerald)),
                        tr.oauth_secret_toggle_desc,
                        |ui| {
                            ui.text(tr.modal_generated_secret_label)
                                .text_size(11.5)
                                .text_color(t.muted_foreground);
                            ui.row().w_fill().gap(6).items_center().children(|ui| {
                                ui.text_input(&mut self.new_client_form.client_secret)
                                    .w_fill();
                                if ui
                                    .button(tr.tip_regenerate_secret)
                                    .outline()
                                    .small()
                                    .icon(IconName::Refresh)
                                    .icon_only()
                                    .tooltip(tr.tip_regenerate_secret)
                                    .clicked()
                                {
                                    regen_modal_secret = true;
                                }
                                if ui
                                    .button(tr.btn_copy_short)
                                    .outline()
                                    .small()
                                    .icon(IconName::Copy)
                                    .clicked()
                                {
                                    copy_modal_secret = true;
                                }
                            });
                        },
                    );
                    if regen_modal_secret {
                        self.new_client_form.client_secret = OAuthService::generate_secret();
                        toast_msg = Some(tr.toast_regenerated_client_secret.to_string());
                    }
                    if copy_modal_secret {
                        ui.copy_text(&self.new_client_form.client_secret);
                        toast_msg = Some(tr.toast_copied_client_secret.to_string());
                    }

                    if let Some(ref err) = self.new_client_form.error {
                        ui.container(
                            Style::row()
                                .w_fill()
                                .px(12)
                                .py(9)
                                .gap(8)
                                .rounded(9)
                                .bg(t.danger.alpha(0.11))
                                .border(1, t.danger.alpha(0.28))
                                .items_center(),
                        )
                        .children(|ui| {
                            ui.icon(IconName::Warning).size(14).text_color(t.danger);
                            ui.text(err).text_size(12).text_color(t.danger);
                        });
                    }

                    ui.row().w_fill().h(1).bg(t.border).children(|_| {});

                    ui.row().w_fill().justify_end().gap(8).children(|ui| {
                        if ui.button(tr.btn_cancel).outline().clicked() {
                            close_new_client = true;
                        }
                        let cta_label = if self.new_client_form.use_client_secret {
                            tr.btn_create_and_copy_secret
                        } else {
                            tr.btn_create_pkce_client
                        };
                        if ui.button(cta_label).primary().clicked() {
                            let secret_opt = if self.new_client_form.use_client_secret {
                                let s = self.new_client_form.client_secret.trim().to_string();
                                (!s.is_empty()).then_some(s)
                            } else {
                                None
                            };
                            if let Some(ref svc) = self.oauth {
                                match svc.register_client(
                                    self.new_client_form.client_id.clone(),
                                    secret_opt.clone(),
                                    None,
                                ) {
                                    Ok(()) => {
                                        if let Some(ref sec) = secret_opt {
                                            ui.copy_text(sec);
                                            toast_msg =
                                                Some(tr.toast_created_with_secret.to_string());
                                        } else {
                                            ui.copy_text(self.new_client_form.client_id.trim());
                                            toast_msg =
                                                Some(tr.toast_created_pkce_client.to_string());
                                        }
                                        close_new_client = true;
                                    }
                                    Err(err) => self.new_client_form.error = Some(err),
                                }
                            }
                        }
                    });
                });
            });

        if close_new_client {
            let _ = self.persist_secrets();
            ui.close_dialog("oauth_new_client");
        }

        if ui
            .alert_dialog("oauth_revoke_all", tr.dialog_revoke_all_title)
            .description(tr.dialog_revoke_all_desc)
            .cancel(tr.btn_cancel)
            .confirm(tr.dialog_revoke_all_confirm)
            .danger()
            .confirmed()
            && let Some(ref svc) = self.oauth
        {
            let (a, r) = svc.revoke_all_tokens();
            toast_msg = Some(lang.fmt_revoked_all_toast(a + r));
        }

        let label = self
            .pending_remove_client
            .as_deref()
            .unwrap_or(tr.dialog_remove_client_fallback);
        if ui
            .alert_dialog(
                "oauth_remove_client",
                lang.fmt_remove_client_title(label),
            )
            .description(tr.dialog_remove_client_desc)
            .cancel(tr.btn_cancel)
            .confirm(tr.btn_remove)
            .danger()
            .confirmed()
            && let Some(cid) = self.pending_remove_client.take()
            && self.remove_oauth_client_and_persist(&cid)
        {
            toast_msg = Some(lang.fmt_removed_client_toast(&cid));
        }

        if let Some(msg) = toast_msg {
            self.refresh_oauth_snapshot();
            ui.toast(msg);
        }
    }

    // =========================================================================
    // View 4: Settings — Language, Network Bind & Workspace Guardrail Persistence
    // =========================================================================

    fn apply_server_settings(&mut self) -> Result<(), String> {
        let tr = self.language.tr();
        let bind = self.settings_draft.bind.trim().to_string();
        if bind.is_empty() || !bind.contains(':') {
            return Err(tr.err_invalid_bind_format.to_string());
        }
        let token = self.settings_draft.auth_token.trim().to_string();
        if token.is_empty()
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
    fn apply_security_settings(&mut self) -> Result<(), String> {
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
            if let Some(existing) = prev_workspaces.iter().find(|w| {
                clean_canonicalize(&w.path).unwrap_or_else(|_| w.path.clone()) == *root
            }) {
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

    fn render_settings_view(&mut self, ui: &mut Ui<'_>, wide: bool) {
        let t = ui.theme();
        let lang = self.language;
        let tr = lang.tr();
        let radius = if wide { 15.0 } else { 20.0 };

        let env_token_override = std::env::var(&self.config.server.auth_token_env)
            .ok()
            .is_some_and(|v| !v.trim().is_empty());

        let mut next_lang: Option<Language> = None;

        ui.column().w_fill().gap(16).children(|ui| {
            if !wide {
                ui.column().gap(3).w_fill().children(|ui| {
                    ui.heading(tr.nav_settings);
                    ui.text(tr.settings_compact_sub)
                        .text_size(12)
                        .muted();
                });
            }

            // 1. Language & Interface [ui] Card
            surface_card(ui, CardTier::Secondary, radius, t.border, |ui| {
                ui.column().w_fill().px(20).py(18).gap(12).children(|ui| {
                    ui.text(tr.settings_appearance_card)
                        .text_size(14.5)
                        .font_bold();

                    ui.column().gap(6).w_fill().children(|ui| {
                        ui.text(tr.settings_language_label).text_size(12).muted();
                        render_sliding_pill_group(
                            ui,
                            "settings_lang_slot",
                            2,
                            lang.index(),
                            |ui, gliding| {
                                if render_pill_item(
                                    ui,
                                    "lang_zh_cn",
                                    Language::ZhCn.display_name(),
                                    lang == Language::ZhCn,
                                    gliding,
                                    None,
                                    12,
                                    8,
                                    13.0,
                                    true,
                                ) {
                                    next_lang = Some(Language::ZhCn);
                                }
                                if render_pill_item(
                                    ui,
                                    "lang_en_us",
                                    Language::EnUs.display_name(),
                                    lang == Language::EnUs,
                                    gliding,
                                    None,
                                    12,
                                    8,
                                    13.0,
                                    true,
                                ) {
                                    next_lang = Some(Language::EnUs);
                                }
                            },
                        );
                        ui.text(tr.settings_language_hint)
                            .text_size(11.5)
                            .text_color(t.muted_foreground);
                    });
                });
            });

            // 2. Network Bind & Static Credentials [server] Card
            surface_card(ui, CardTier::Secondary, radius, t.border, |ui| {
                ui.column().w_fill().px(20).py(18).gap(13).children(|ui| {
                    ui.text(tr.settings_server_card)
                        .text_size(14.5)
                        .font_bold();

                    ui.column().gap(5).w_fill().children(|ui| {
                        ui.text(tr.settings_bind_label).text_size(12).muted();
                        ui.text_input(&mut self.settings_draft.bind)
                            .placeholder(tr.settings_bind_placeholder)
                            .w_fill();
                    });

                    ui.column().gap(5).w_fill().children(|ui| {
                        ui.text(tr.settings_bearer_label)
                            .text_size(12)
                            .muted();
                        ui.row().w_fill().gap(6).children(|ui| {
                            ui.text_input(&mut self.settings_draft.auth_token)
                                .password()
                                .revealable()
                                .placeholder(tr.settings_bearer_placeholder)
                                .w_fill();
                            if !self.settings_draft.auth_token.is_empty() {
                                if ui
                                    .button(tr.btn_copy_short)
                                    .outline()
                                    .small()
                                    .icon(IconName::Copy)
                                    .clicked()
                                {
                                    ui.copy_text(&self.settings_draft.auth_token);
                                    ui.toast(tr.toast_copied_bearer);
                                }
                                if ui.button(tr.btn_clear_disable).outline().small().clicked() {
                                    self.settings_draft.auth_token.clear();
                                }
                            } else if ui.button(tr.btn_generate).outline().small().clicked() {
                                self.settings_draft.auth_token =
                                    format!("waldo_{}", generate_random_secret(24));
                            }
                        });
                        if env_token_override {
                            ui.text(tr.settings_env_token_override)
                                .text_size(11)
                                .text_color(t.warning);
                        }
                    });

                    render_toggle_option_card(
                        ui,
                        "settings_allow_unauth_card",
                        &mut self.settings_draft.allow_unauthenticated,
                        tr.settings_allow_unauth_title,
                        Some((tr.settings_allow_unauth_badge, ToggleBadgeTone::Amber)),
                        tr.settings_allow_unauth_desc,
                        |_| {},
                    );

                    if let Some(ref err) = self.settings_draft.server_error {
                        ui.text(err).text_size(12).text_color(t.danger);
                    }

                    ui.row().w_fill().justify_end().children(|ui| {
                        if ui
                            .button(tr.btn_save_restart_server)
                            .primary()
                            .small()
                            .clicked()
                        {
                            match self.apply_server_settings() {
                                Ok(()) => {
                                    self.settings_draft.server_error = None;
                                    ui.toast(tr.toast_saved_server_settings);
                                }
                                Err(err) => self.settings_draft.server_error = Some(err),
                            }
                        }
                    });
                });
            });

            // 3. Software Updates Card (GitHub Releases + SHA-256 Verified In-App Upgrade)
            self.render_settings_updates_card(ui, radius);
        });

        if let Some(target_lang) = next_lang {
            self.set_language(ui, target_lang);
        }
    }

    fn render_settings_updates_card(&mut self, ui: &mut Ui<'_>, radius: f32) {
        let t = ui.theme();
        let lang = self.language;
        let tr = lang.tr();
        let snap = self.update_ui.snapshot.clone();
        let phase = self.effective_update_phase();
        let in_flight = self.update_ui.in_flight.is_some();
        let restarting = self.update_ui.restarting;

        let mut do_check = false;
        let mut do_install = false;
        let mut do_cancel = false;
        let mut do_restart = false;
        let mut do_open_releases = false;
        let mut do_clear_skipped = false;
        let mut auto_check = self.ui_state.auto_check_updates;

        surface_card(ui, CardTier::Secondary, radius, t.border, |ui| {
            ui.column().w_fill().px(20).py(18).gap(14).children(|ui| {
                // Card Header + Status Badge
                ui.row()
                    .w_fill()
                    .justify_between()
                    .items_center()
                    .gap(12)
                    .children(|ui| {
                        ui.column().gap(3).children(|ui| {
                            ui.text(tr.settings_updates_card)
                                .text_size(14.5)
                                .font_bold();
                            ui.text(tr.settings_updates_sub)
                                .text_size(11.5)
                                .text_color(t.muted_foreground);
                        });

                        let status_chip = match (&snap, phase) {
                            (Some(_), Some(UpdatePhase::ReadyToRestart)) => Some((
                                tr.update_badge_ready,
                                theme_color(&t, Color::hex(0xd8ecd7), Color::hex(0x1b3b30)),
                                theme_color(&t, Color::hex(0x1e502b), Color::hex(0x88e8c3)),
                            )),
                            (Some(s), Some(UpdatePhase::Available))
                                if s.supported || s.target_version.is_some() =>
                            {
                                Some((
                                    tr.update_badge_available,
                                    theme_color(&t, Color::hex(0xf6ead3), Color::hex(0x312618)),
                                    theme_color(&t, Color::hex(0x895313), Color::hex(0xebb057)),
                                ))
                            }
                            (Some(s), Some(UpdatePhase::Idle)) if s.target_version.is_some() => {
                                Some((
                                    tr.update_badge_available,
                                    theme_color(&t, Color::hex(0xf6ead3), Color::hex(0x312618)),
                                    theme_color(&t, Color::hex(0x895313), Color::hex(0xebb057)),
                                ))
                            }
                            (Some(_), Some(UpdatePhase::Failed)) => Some((
                                tr.update_badge_failed,
                                t.danger.alpha(0.14),
                                t.danger,
                            )),
                            _ => None,
                        };
                        if let Some((chip_label, chip_bg, chip_fg)) = status_chip {
                            ui.container(Style::row().px(9).py(3).rounded(6).bg(chip_bg))
                                .children(|ui| {
                                    ui.text(chip_label)
                                        .text_size(11)
                                        .font_semibold()
                                        .text_color(chip_fg);
                                });
                        }
                    });

                // Version & Channel Key-Value Summary Box
                let info_bg = theme_color(&t, Color::hex(0xf4f6f0), Color::hex(0x141c22));
                let info_border = theme_color(&t, Color::hex(0xdce2d6), t.border);
                let current_ver = snap
                    .as_ref()
                    .map(|s| s.current_version.as_str())
                    .unwrap_or(env!("CARGO_PKG_VERSION"));
                let channel_text = match &snap {
                    Some(s) => s
                        .install_format
                        .map(|f| f.label())
                        .unwrap_or_else(|| {
                            if cfg!(target_os = "macos") {
                                tr.update_channel_macos_dmg
                            } else if cfg!(windows) {
                                tr.update_channel_windows_zip
                            } else {
                                tr.update_channel_source_build
                            }
                        }),
                    None => tr.update_detecting_install,
                };

                ui.container(
                    Style::column()
                        .w_fill()
                        .px(14)
                        .py(11)
                        .gap(8)
                        .rounded(11)
                        .bg(info_bg)
                        .border(1, info_border),
                )
                .children(|ui| {
                    ui.row()
                        .w_fill()
                        .justify_between()
                        .items_center()
                        .children(|ui| {
                            ui.text(tr.update_current_version_label)
                                .text_size(12)
                                .text_color(t.muted_foreground);
                            ui.text(format!("Waldo v{current_ver}"))
                                .mono()
                                .text_size(12.5)
                                .font_semibold();
                        });

                    ui.row()
                        .w_fill()
                        .justify_between()
                        .items_center()
                        .children(|ui| {
                            ui.text(tr.update_channel_label)
                                .text_size(12)
                                .text_color(t.muted_foreground);
                            ui.text(channel_text)
                                .text_size(12)
                                .font_medium()
                                .text_color(t.foreground.alpha(0.88));
                        });

                    if let Some(target_ver) =
                        snap.as_ref().and_then(|s| s.target_version.as_deref())
                    {
                        ui.row().w_fill().h(1).bg(info_border.alpha(0.7)).children(|_| {});
                        ui.row()
                            .w_fill()
                            .justify_between()
                            .items_center()
                            .children(|ui| {
                                ui.text(tr.update_target_version_label)
                                    .text_size(12)
                                    .text_color(t.muted_foreground);
                                ui.text(format!("Waldo v{target_ver}"))
                                    .mono()
                                    .text_size(12.5)
                                    .font_bold()
                                    .text_color(t.accent);
                            });
                    }
                });

                // Phase-Specific Status / Progress / Alert Feedback
                match (&snap, phase) {
                    (None, _) => {
                        ui.text(tr.update_detecting_install)
                            .text_size(12)
                            .text_color(t.muted_foreground);
                        ui.row().w_fill().gap(8).items_center().children(|ui| {
                            if ui
                                .button(tr.update_btn_open_releases)
                                .outline()
                                .small()
                                .clicked()
                            {
                                do_open_releases = true;
                            }
                        });
                    }
                    (Some(s), Some(ph)) => {
                        let cancelling = matches!(s.note, Some(UpdateStatusNote::CancellingDownload));
                        match ph {
                            UpdatePhase::Idle => {
                                if let Some(msg) = s.localized_message(lang) {
                                    let fg = if !s.supported && s.target_version.is_none() {
                                        t.muted_foreground
                                    } else {
                                        t.foreground.alpha(0.88)
                                    };
                                    ui.text(msg).text_size(12).text_color(fg);
                                }
                            }
                            UpdatePhase::Checking => {
                                ui.text(tr.update_checking_status)
                                    .text_size(12)
                                    .text_color(t.muted_foreground);
                            }
                            UpdatePhase::Available => {
                                let (msg, fg) = if s.supported {
                                    let m = s.localized_message(lang).unwrap_or_else(|| {
                                        lang.fmt_update_available_in_app(
                                            s.target_version.as_deref().unwrap_or_default(),
                                        )
                                    });
                                    (m, t.foreground)
                                } else {
                                    let m = s.localized_message(lang).unwrap_or_else(|| {
                                        tr.update_note_manual_required.to_string()
                                    });
                                    (m, t.muted_foreground)
                                };
                                ui.text(msg).text_size(12).text_color(fg);
                            }
                            UpdatePhase::Downloading
                            | UpdatePhase::Verifying
                            | UpdatePhase::Installing => {
                                let stage = match ph {
                                    UpdatePhase::Downloading if cancelling => {
                                        tr.update_stage_cancelling
                                    }
                                    UpdatePhase::Downloading => tr.update_stage_downloading,
                                    UpdatePhase::Verifying => tr.update_stage_verifying,
                                    _ => tr.update_stage_installing,
                                };
                                let progress = describe_download_progress(
                                    s.downloaded_bytes,
                                    s.total_bytes,
                                    lang,
                                );
                                let track_bg =
                                    theme_color(&t, Color::hex(0xe2e7dc), Color::hex(0x202b33));
                                let bar_fg = if ph == UpdatePhase::Installing {
                                    t.success
                                } else {
                                    t.accent
                                };
                                let ratio = progress.ratio.unwrap_or(0.0).clamp(0.0, 1.0);

                                ui.container(
                                    Style::column()
                                        .w_fill()
                                        .px(14)
                                        .py(12)
                                        .gap(9)
                                        .rounded(11)
                                        .bg(info_bg)
                                        .border(1, info_border),
                                )
                                .children(|ui| {
                                    ui.row()
                                        .w_fill()
                                        .justify_between()
                                        .items_center()
                                        .gap(10)
                                        .children(|ui| {
                                            ui.text(stage).text_size(12).font_medium();
                                            ui.text(&progress.label)
                                                .mono()
                                                .text_size(11.5)
                                                .text_color(t.muted_foreground);
                                        });

                                    ui.canvas(Sizing::FILL, 7)
                                        .pointer_events_none()
                                        .paint(move |p| {
                                            let (w, h) = p.size();
                                            if w > 0.0 && h > 0.0 {
                                                let r = h * 0.5;
                                                p.rounded(Rect::new(0.0, 0.0, w, h), r, track_bg);
                                                let fill_w = (w * ratio).max(if ratio > 0.0 {
                                                    h
                                                } else {
                                                    0.0
                                                });
                                                if fill_w > 0.0 {
                                                    p.rounded(
                                                        Rect::new(0.0, 0.0, fill_w.min(w), h),
                                                        r,
                                                        bar_fg,
                                                    );
                                                }
                                            }
                                        });
                                });
                            }
                            UpdatePhase::ReadyToRestart => {
                                let (msg, notice_bg, notice_border, notice_fg) = if s.retryable {
                                    (
                                        s.localized_message(lang).unwrap_or_else(|| {
                                            tr.update_restart_failed_fallback.to_string()
                                        }),
                                        t.danger.alpha(0.10),
                                        t.danger.alpha(0.32),
                                        t.danger,
                                    )
                                } else {
                                    (
                                        lang.fmt_update_ready_to_restart(
                                            s.target_version.as_deref().unwrap_or(""),
                                        ),
                                        theme_color(
                                            &t,
                                            Color::hex(0xe8f3e7),
                                            Color::hex(0x182e26),
                                        ),
                                        theme_color(
                                            &t,
                                            Color::hex(0xa5c8a6),
                                            Color::hex(0x2f5a4b),
                                        ),
                                        theme_color(
                                            &t,
                                            Color::hex(0x1f4d2b),
                                            Color::hex(0x9ee8cb),
                                        ),
                                    )
                                };
                                ui.container(
                                    Style::row()
                                        .w_fill()
                                        .px(13)
                                        .py(10)
                                        .rounded(10)
                                        .bg(notice_bg)
                                        .border(1, notice_border),
                                )
                                .children(|ui| {
                                    ui.text(msg).text_size(12).text_color(notice_fg);
                                });
                            }
                            UpdatePhase::Failed => {
                                let msg = s
                                    .localized_message(lang)
                                    .unwrap_or_else(|| tr.update_failed_fallback.to_string());
                                ui.container(
                                    Style::row()
                                        .w_fill()
                                        .px(13)
                                        .py(10)
                                        .rounded(10)
                                        .bg(t.danger.alpha(0.10))
                                        .border(1, t.danger.alpha(0.32)),
                                )
                                .children(|ui| {
                                    ui.text(msg).text_size(12).text_color(t.danger);
                                });
                            }
                        }

                        // Action Buttons Row
                        ui.row().w_fill().gap(8).items_center().children(|ui| {
                            match ph {
                                UpdatePhase::Idle
                                | UpdatePhase::Checking
                                | UpdatePhase::Available
                                | UpdatePhase::Failed => {
                                    let checking = ph == UpdatePhase::Checking;
                                    let can_check = !in_flight
                                        && !restarting
                                        && (ph != UpdatePhase::Failed || s.retryable);
                                    let check_label = if checking {
                                        tr.update_btn_checking
                                    } else if ph == UpdatePhase::Failed && s.retryable {
                                        tr.update_btn_retry
                                    } else {
                                        tr.update_btn_check
                                    };
                                    if ui
                                        .button(check_label)
                                        .outline()
                                        .small()
                                        .icon(IconName::Refresh)
                                        .disabled(!can_check)
                                        .clicked()
                                    {
                                        do_check = true;
                                    }

                                    if ph == UpdatePhase::Available
                                        && s.supported
                                        && ui
                                            .button(tr.update_btn_install)
                                            .primary()
                                            .small()
                                            .disabled(in_flight || restarting)
                                            .clicked()
                                    {
                                        do_install = true;
                                    }

                                    if !s.supported && s.target_version.is_some() && !checking {
                                        if ui
                                            .button(tr.update_btn_open_releases)
                                            .primary()
                                            .small()
                                            .clicked()
                                        {
                                            do_open_releases = true;
                                        }
                                    } else if ui
                                        .button(tr.update_btn_open_releases)
                                        .outline()
                                        .small()
                                        .clicked()
                                    {
                                        do_open_releases = true;
                                    }
                                }
                                UpdatePhase::Downloading => {
                                    let cancel_label = if cancelling {
                                        tr.update_btn_cancelling
                                    } else {
                                        tr.update_btn_cancel_download
                                    };
                                    if ui
                                        .button(cancel_label)
                                        .outline()
                                        .small()
                                        .disabled(cancelling)
                                        .clicked()
                                    {
                                        do_cancel = true;
                                    }
                                }
                                UpdatePhase::Verifying | UpdatePhase::Installing => {}
                                UpdatePhase::ReadyToRestart => {
                                    let restart_label = if restarting {
                                        tr.update_btn_restarting
                                    } else if s.retryable {
                                        tr.update_btn_retry_restart
                                    } else {
                                        tr.update_btn_restart_now
                                    };
                                    if ui
                                        .button(restart_label)
                                        .primary()
                                        .small()
                                        .icon(IconName::Refresh)
                                        .disabled(restarting)
                                        .clicked()
                                    {
                                        do_restart = true;
                                    }
                                }
                            }
                        });
                    }
                    _ => {}
                }

                // Auto-check toggle card + Skipped version reminder row
                render_toggle_option_card(
                    ui,
                    "settings_auto_check_updates_card",
                    &mut auto_check,
                    tr.update_auto_check_title,
                    Some((tr.update_auto_check_badge, ToggleBadgeTone::Emerald)),
                    tr.update_auto_check_desc,
                    |_| {},
                );

                if let Some(ref skipped) = self.ui_state.skipped_update_version {
                    ui.container(
                        Style::row()
                            .w_fill()
                            .px(14)
                            .py(11)
                            .gap(12)
                            .rounded(11)
                            .bg(info_bg)
                            .border(1, info_border)
                            .justify_between()
                            .items_center(),
                    )
                    .children(|ui| {
                        ui.column().w_fill().gap(3).children(|ui| {
                            ui.text(lang.fmt_update_skipped_version_label(skipped))
                                .text_size(12.5)
                                .font_semibold();
                            ui.text(tr.update_skipped_version_desc)
                                .text_size(11.5)
                                .text_color(t.muted_foreground);
                        });
                        if ui
                            .button(tr.update_btn_restore_reminder)
                            .outline()
                            .small()
                            .clicked()
                        {
                            do_clear_skipped = true;
                        }
                    });
                }
            });
        });

        if auto_check != self.ui_state.auto_check_updates {
            self.ui_state.auto_check_updates = auto_check;
            self.flush_ui_state();
            if auto_check {
                let should_check_now = !self.update_ui.auto_checked_once
                    || self
                        .update_ui
                        .snapshot
                        .as_ref()
                        .is_some_and(|s| s.phase == UpdatePhase::Idle && s.target_version.is_none());
                if should_check_now {
                    self.start_update_check(true);
                }
                self.schedule_auto_update_loop();
            } else {
                self.stop_auto_update_loop();
            }
        }
        if do_clear_skipped {
            self.ui_state.skipped_update_version = None;
            self.flush_ui_state();
        }
        if do_check {
            self.start_update_check(false);
        }
        if do_install {
            self.start_update_install();
        }
        if do_cancel {
            self.cancel_update_install();
        }
        if do_restart {
            self.start_update_restart();
        }
        if do_open_releases {
            let _ = open_releases_page();
        }
    }

    // =========================================================================
    // Mod+K Command Palette Modal (Matches Design Sheet 01)
    // =========================================================================

    fn render_command_palette(&mut self, ui: &mut Ui<'_>) {
        let t = ui.theme();
        let lang = self.language;
        let tr = lang.tr();
        let is_running = matches!(self.server_status, ServerStatus::Running { .. });
        let endpoint = self.mcp_endpoint_url();
        let mut close_palette = false;
        let mut jump_tab: Option<NavTab> = None;
        let mut switch_mode: Option<SecurityMode> = None;
        let mut toggle_srv = false;
        let mut copy_url = false;
        let mut toggle_theme = false;
        let mut toggle_lang = false;
        let mut check_updates_cmd = false;
        let mut search_in_logs = false;

        ui.dialog("command_palette")
            .title(tr.palette_title)
            .children(|ui| {
                ui.column().w_fill().gap(12).children(|ui| {
                    ui.text_input(&mut self.command_query)
                        .placeholder(tr.palette_placeholder)
                        .icon(IconName::Search)
                        .clearable()
                        .autofocus()
                        .w_fill();

                    let q = self.command_query.trim().to_lowercase();
                    let hover_bg = if t.is_dark() {
                        Color::hex(0xffffff).alpha(0.06)
                    } else {
                        Color::hex(0x09090b).alpha(0.05)
                    };
                    let press_bg = if t.is_dark() {
                        Color::hex(0xffffff).alpha(0.10)
                    } else {
                        Color::hex(0x09090b).alpha(0.085)
                    };

                    if !q.is_empty() {
                        let (_, search_resp) = ui
                            .container(
                                Style::row()
                                    .w_fill()
                                    .px(12)
                                    .py(9)
                                    .gap(10)
                                    .rounded(9)
                                    .bg(t.accent.alpha(0.12))
                                    .border(1, t.accent.alpha(0.30))
                                    .justify_between()
                                    .items_center(),
                            )
                            .hover(|s| s.bg(t.accent.alpha(0.18)))
                            .active(|s| s.bg(t.accent.alpha(0.25)))
                            .children_with_response(|ui| {
                                ui.row().gap(8).items_center().children(|ui| {
                                    ui.icon(IconName::Search).size(14).text_color(t.accent);
                                    ui.text(lang.fmt_search_in_logs(self.command_query.trim()))
                                        .text_size(13)
                                        .font_medium();
                                });
                                ui.icon(IconName::ArrowRight).size(14).text_color(t.accent);
                            });
                        if search_resp.hovered() {
                            ui.set_cursor(CursorIcon::Pointer);
                        }
                        if search_resp.clicked() {
                            search_in_logs = true;
                            close_palette = true;
                        }
                    }

                    let commands: [(&str, &str, IconName, u8); 12] = [
                        (tr.cmd_goto_overview, "1", IconName::Home, 1),
                        (tr.cmd_goto_workspaces, "2", IconName::Folders, 2),
                        (tr.cmd_goto_logs, "3", IconName::List, 3),
                        (tr.cmd_goto_oauth, "4", IconName::Key, 4),
                        (tr.cmd_goto_settings, "5", IconName::Settings, 5),
                        (
                            if is_running {
                                tr.cmd_pause_server
                            } else {
                                tr.cmd_start_server
                            },
                            "",
                            if is_running {
                                IconName::Pause
                            } else {
                                IconName::Play
                            },
                            6,
                        ),
                        (tr.cmd_copy_endpoint, "", IconName::Copy, 7),
                        (tr.cmd_mode_readonly, "", IconName::Lock, 8),
                        (tr.cmd_mode_workspace_write, "", IconName::ShieldCheck, 9),
                        (tr.cmd_toggle_theme, "D", IconName::Moon, 10),
                        (tr.cmd_toggle_language, "L", IconName::Globe, 11),
                        (tr.cmd_check_updates, "", IconName::Refresh, 12),
                    ];

                    ui.column().w_fill().gap(2).children(|ui| {
                        for (label, key_hint, icon, code) in commands {
                            if !q.is_empty() && !label.to_lowercase().contains(&q) {
                                continue;
                            }
                            let (_, resp) = ui
                                .container(
                                    Style::row()
                                        .w_fill()
                                        .px(12)
                                        .py(8)
                                        .gap(10)
                                        .rounded(8)
                                        .justify_between()
                                        .items_center(),
                                )
                                .hover(|s| s.bg(hover_bg))
                                .active(|s| s.bg(press_bg))
                                .children_with_response(|ui| {
                                    ui.row().gap(9).items_center().children(|ui| {
                                        ui.icon(icon).size(15).text_color(t.muted_foreground);
                                        ui.text(label).text_size(13);
                                    });
                                    if !key_hint.is_empty() {
                                        ui.text(format!("{}{key_hint}", mod_shortcut_prefix()))
                                            .mono()
                                            .text_size(11)
                                            .text_color(t.muted_foreground);
                                    }
                                });
                            if resp.hovered() {
                                ui.set_cursor(CursorIcon::Pointer);
                            }
                            if resp.clicked() {
                                match code {
                                    1 => jump_tab = Some(NavTab::Status),
                                    2 => jump_tab = Some(NavTab::Workspaces),
                                    3 => jump_tab = Some(NavTab::Logs),
                                    4 => jump_tab = Some(NavTab::OAuth),
                                    5 => jump_tab = Some(NavTab::Settings),
                                    6 => toggle_srv = true,
                                    7 => copy_url = true,
                                    8 => switch_mode = Some(SecurityMode::ReadOnly),
                                    9 => switch_mode = Some(SecurityMode::WorkspaceWrite),
                                    10 => toggle_theme = true,
                                    11 => toggle_lang = true,
                                    12 => {
                                        jump_tab = Some(NavTab::Settings);
                                        check_updates_cmd = true;
                                    }
                                    _ => {}
                                }
                                close_palette = true;
                            }
                        }
                    });
                });
            });

        if search_in_logs {
            self.log_search = self.command_query.trim().to_string();
            self.active_tab = NavTab::Logs;
        }
        if let Some(tab) = jump_tab {
            if tab == NavTab::Settings {
                self.sync_settings_draft();
            }
            self.active_tab = tab;
        }
        if let Some(mode) = switch_mode {
            self.apply_security_mode(mode);
            ui.toast(lang.fmt_mode_switched_toast(mode));
        }
        if toggle_srv {
            if is_running {
                self.stop_server();
                ui.toast(tr.toast_server_paused);
            } else {
                self.start_server();
                ui.toast(tr.toast_server_started);
            }
        }
        if copy_url {
            ui.copy_text(&endpoint);
            self.endpoint_copied_at = Some(Instant::now());
            ui.toast(tr.toast_endpoint_copied);
        }
        if toggle_theme {
            self.toggle_appearance(ui);
        }
        if toggle_lang {
            self.toggle_language(ui);
        }
        if check_updates_cmd {
            self.start_update_check(false);
        }
        if close_palette {
            ui.close_dialog("command_palette");
        }
    }

    fn is_endpoint_copy_feedback_active(&mut self, ui: &mut Ui<'_>) -> bool {
        let Some(since) = self.endpoint_copied_at else {
            return false;
        };
        let elapsed = since.elapsed();
        if elapsed >= COPY_FEEDBACK_HOLD {
            self.endpoint_copied_at = None;
            false
        } else {
            ui.request_repaint_after(COPY_FEEDBACK_HOLD.saturating_sub(elapsed));
            true
        }
    }

    fn render_wide_scroll(&mut self, ui: &mut Ui<'_>) {
        let tab_idx = match self.active_tab {
            NavTab::Status => 0,
            NavTab::Workspaces => 1,
            NavTab::Logs => 2,
            NavTab::OAuth => 3,
            NavTab::Settings => 4,
        };
        let (page_alpha, page_dy, page_anim) = self.tab_motion.step(tab_idx, motion_enabled(ui));
        if page_anim {
            ui.request_repaint();
        }

        ui.scroll().fill().children(|ui| {
            ui.row()
                .w_fill()
                .px(28)
                .pt(18)
                .pb(24)
                .justify_center()
                .children(|ui| {
                    ui.column()
                        .w_fill()
                        .max_w(CONTENT_MAX_WIDTH)
                        .gap(16)
                        .opacity(page_alpha)
                        .offset(0.0, page_dy)
                        .children(|ui| {
                            self.render_wide_page_header(ui);
                            self.render_pending_consents_banner(ui, true);
                            self.render_update_prompt_banner(ui, true);
                            match self.active_tab {
                                NavTab::Status => self.render_wide_status_view(ui),
                                NavTab::Workspaces => self.render_workspaces_view(ui, true),
                                NavTab::Logs => self.render_logs_view(ui, true),
                                NavTab::OAuth => self.render_oauth_view(ui, true),
                                NavTab::Settings => self.render_settings_view(ui, true),
                            }
                        });
                });
        });
    }

    fn render_compact_scroll(&mut self, ui: &mut Ui<'_>) {
        let tab_idx = match self.active_tab {
            NavTab::Status => 0,
            NavTab::Workspaces => 1,
            NavTab::Logs => 2,
            NavTab::OAuth => 3,
            NavTab::Settings => 4,
        };
        let (page_alpha, page_dx, page_anim) = self.tab_motion.step(tab_idx, motion_enabled(ui));
        if page_anim {
            ui.request_repaint();
        }

        ui.scroll().fill().children(|ui| {
            ui.row()
                .w_fill()
                .px(22)
                .pt(16)
                .pb(20)
                .justify_center()
                .children(|ui| {
                    ui.column()
                        .w_fill()
                        .max_w(COMPACT_MAX_WIDTH)
                        .gap(15)
                        .children(|ui| {
                            self.render_compact_subnav(ui);
                            self.render_pending_consents_banner(ui, false);
                            self.render_update_prompt_banner(ui, false);
                            ui.column()
                                .w_fill()
                                .opacity(page_alpha)
                                .offset(page_dx * 1.2, 0.0)
                                .children(|ui| match self.active_tab {
                                    NavTab::Status => self.render_compact_status_view(ui),
                                    NavTab::Workspaces => self.render_workspaces_view(ui, false),
                                    NavTab::Logs => self.render_logs_view(ui, false),
                                    NavTab::OAuth => self.render_oauth_view(ui, false),
                                    NavTab::Settings => self.render_settings_view(ui, false),
                                });
                        });
                });
        });
    }
}

impl App for WaldoGuiApp {
    fn ui(&mut self, ui: &mut Ui<'_>) {
        self.attach_waker_and_listeners(ui.waker());
        self.ensure_tray_initialized();
        self.drain_events();
        if let Some(toast_msg) = self.update_ui.pending_toast.take() {
            ui.toast(&toast_msg);
        }
        if let Some(since) = self.secrets_dirty_at {
            if since.elapsed() >= Duration::from_millis(250) {
                self.maybe_flush_debounced_secrets(false);
            } else {
                ui.request_repaint_after(Duration::from_millis(260).saturating_sub(since.elapsed()));
            }
        }
        self.observe_window_geometry(ui);
        ui.set_toast_insets(Edges {
            top: 52.0,
            ..Edges::default()
        });

        if ui.action(GuiAction::TabStatus) {
            self.active_tab = NavTab::Status;
        }
        if ui.action(GuiAction::TabWorkspaces) {
            self.active_tab = NavTab::Workspaces;
        }
        if ui.action(GuiAction::TabLogs) {
            self.active_tab = NavTab::Logs;
        }
        if ui.action(GuiAction::TabOAuth) {
            self.active_tab = NavTab::OAuth;
        }
        if ui.action(GuiAction::TabSettings) {
            self.sync_settings_draft();
            self.active_tab = NavTab::Settings;
        }
        if ui.action(GuiAction::ToggleTheme) {
            self.toggle_appearance(ui);
        }
        if ui.action(GuiAction::ToggleLanguage) {
            self.toggle_language(ui);
        }
        if ui.action(GuiAction::CommandPalette) {
            self.command_query.clear();
            ui.open_dialog("command_palette");
        }

        let wide = ui.window_size().0 >= WIDE_LAYOUT_BREAKPOINT;

        // Focused pairing airlock takes priority when active without mutating underlying form state.
        if self.render_focused_consent(ui, wide) {
            return;
        }

        let current_theme = ui.theme();
        let canvas_bg = current_theme.background;
        let frame_border = theme_color(&current_theme, Color::hex(0xd9dfd4), Color::hex(0x27333c));
        let maximized = ui.window_maximized();

        let modal_open = ui.is_dialog_open("log_detail")
            || ui.is_dialog_open("command_palette")
            || ui.is_dialog_open("oauth_new_client")
            || ui.is_dialog_open("oauth_revoke_all")
            || ui.is_dialog_open("oauth_remove_client")
            || ui.is_dialog_open("workspace_editor")
            || ui.is_dialog_open("workspace_remove_confirm")
            || ui.is_dialog_open("confirm_full_control");
        let scrim_shown = ui.animate_with(
            "window_modal_scrim",
            if modal_open { 1.0 } else { 0.0 },
            motion_fast(),
        );
        if !maximized && scrim_shown > 0.0 {
            let scrim_color = current_theme.scrim;
            ui.overlay(Place::Fill)
                .rounded(WINDOW_CORNER_RADIUS)
                .bg(scrim_color)
                .border(1, frame_border)
                .opacity(scrim_shown)
                .children(|_| {});
        }
        if maximized {
            self.render_log_detail_sheet(ui);
            self.render_command_palette(ui);
            self.render_oauth_modals(ui);
            self.render_workspace_modals(ui);
            self.render_full_control_confirm_dialog(ui);
        } else {
            let mut modal_theme = current_theme;
            modal_theme.scrim = Color::hex(0x000000).alpha(0.0);
            ui.with_theme(modal_theme, |ui| {
                self.render_log_detail_sheet(ui);
                self.render_command_palette(ui);
                self.render_oauth_modals(ui);
                self.render_workspace_modals(ui);
                self.render_full_control_confirm_dialog(ui);
            });
        }

        ui.container(
            Style::column()
                .fill()
                .bg(canvas_bg)
                .when(!maximized, |s| {
                    s.rounded(WINDOW_CORNER_RADIUS)
                        .overflow_hidden()
                        .border(1, frame_border)
                }),
        )
        .children(|ui| {
            if wide {
                ui.row().fill().children(|ui| {
                    self.render_sidebar(ui);
                    ui.column().w_fill().h_fill().children(|ui| {
                        self.render_wide_top_chrome(ui);
                        self.render_wide_scroll(ui);
                    });
                });
            } else {
                self.render_compact_top_chrome(ui);
                self.render_compact_scroll(ui);
            }
        });
    }

    fn update(&mut self, app: &mut AppControl<'_>) {
        self.ensure_tray_initialized();
        self.drain_events();
        self.maybe_flush_debounced_secrets(app.windows().is_empty() && self.tray_rx.is_none());
        if let Some(since) = self.ui_state_dirty_at
            && (since.elapsed() >= Duration::from_millis(400) || app.windows().is_empty())
        {
            self.flush_ui_state();
        }
        let mut show = std::mem::take(&mut self.pending_window_wakeup);
        let mut quit = std::mem::take(&mut self.update_ui.quit_for_restart);
        if let Some(rx) = &self.tray_rx {
            while let Ok(cmd) = rx.try_recv() {
                match cmd {
                    TrayCommand::Show => show = true,
                    TrayCommand::Quit => quit = true,
                }
            }
        }
        if quit {
            self.maybe_flush_debounced_secrets(true);
            if self.ui_state_dirty_at.is_some() {
                self.flush_ui_state();
            }
            self.stop_server();
            self.tray = None;
            self.tray_rx = None;
            app.quit();
            return;
        }
        if show || (app.reopened() && app.windows().is_empty()) {
            Self::show_main_window(app, &self.main_options);
        }
        if self.tray_rx.is_none() && app.windows().is_empty() {
            self.maybe_flush_debounced_secrets(true);
            if self.ui_state_dirty_at.is_some() {
                self.flush_ui_state();
            }
            app.quit();
        }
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

impl WaldoGuiApp {
    fn ensure_tray_initialized(&mut self) {
        if self.tray_init_attempted || !self.auto_start_server {
            return;
        }
        self.tray_init_attempted = true;
        if let Some((tray, rx)) = spawn_tray(self.shared_waker.clone(), self.language) {
            self.tray = Some(tray);
            self.tray_rx = Some(rx);
        } else {
            tracing::warn!("System tray unavailable; closing main window will exit process");
        }
    }

    fn show_main_window(app: &mut AppControl<'_>, options: &Option<Options>) {
        if app.windows().contains(&Window::MAIN) {
            app.focus_window(Window::MAIN);
        } else if let Some(opts) = options.clone() {
            app.open_window(Window::MAIN, opts);
        }
    }
}

pub fn run_gui(config: Config, config_path: Option<PathBuf>) -> Result<()> {
    #[cfg(target_os = "linux")]
    ensure_linux_desktop_integration();

    let mut app = WaldoGuiApp::new(config, config_path, true)?;
    let keymap = Keymap::new()
        .bind("mod-1", GuiAction::TabStatus)
        .bind("mod-2", GuiAction::TabWorkspaces)
        .bind("mod-3", GuiAction::TabLogs)
        .bind("mod-4", GuiAction::TabOAuth)
        .bind("mod-5", GuiAction::TabSettings)
        .bind("mod-,", GuiAction::TabSettings)
        .bind("mod-d", GuiAction::ToggleTheme)
        .bind("mod-l", GuiAction::ToggleLanguage)
        .bind("mod-k", GuiAction::CommandPalette);

    let initial_appearance = if app.is_dark {
        Appearance::Dark
    } else {
        Appearance::Light
    };
    let mut options = Options::new("Waldo")
        .app_id(APP_ID)
        .decorations(false)
        .transparent(true)
        .size(
            app.ui_state.window_width as i32,
            app.ui_state.window_height as i32,
        )
        .min_size(MIN_WINDOW_WIDTH as i32, MIN_WINDOW_HEIGHT as i32)
        .appearance(initial_appearance)
        .locale(app.language.cpui_locale())
        .themes(waldo_light_theme(), waldo_dark_theme())
        .keymap(keymap);
    if let Some(icon) = waldo_app_icon() {
        options = options.icon(icon);
    }

    app.main_options = Some(options.clone());
    cpui::run(options, app).map_err(|e| anyhow::anyhow!("CPUI window error: {e}"))
}

fn build_tray_menu(lang: Language) -> Option<tray_icon::menu::Menu> {
    use tray_icon::menu::{Menu, MenuItem};
    let tr = lang.tr();
    let menu = Menu::new();
    menu.append_items(&[
        &MenuItem::with_id(TRAY_MENU_SHOW, tr.tray_show, true, None),
        &MenuItem::with_id(TRAY_MENU_QUIT, tr.tray_quit, true, None),
    ])
    .ok()?;
    Some(menu)
}

/// 创建跨平台系统托盘（Linux StatusNotifierItem / Windows Notification Area / macOS NSStatusItem）。
fn spawn_tray(
    waker_slot: Arc<Mutex<Option<Waker>>>,
    lang: Language,
) -> Option<(tray_icon::TrayIcon, std::sync::mpsc::Receiver<TrayCommand>)> {
    use tray_icon::TrayIconBuilder;
    use tray_icon::menu::MenuEvent;

    let menu = build_tray_menu(lang)?;
    let tray = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(cfg!(target_os = "macos"))
        .with_autosave_name("io.waldo.mcp")
        .with_tooltip("Waldo MCP Server")
        .with_icon(waldo_tray_icon())
        .build()
        .ok()?;

    let (tx, rx) = std::sync::mpsc::channel();
    {
        let tx = tx.clone();
        let slot = waker_slot.clone();
        std::thread::Builder::new()
            .name("waldo-tray-menu".to_string())
            .spawn(move || {
                let recv = MenuEvent::receiver();
                while let Ok(ev) = recv.recv() {
                    let cmd = match ev.id().0.as_str() {
                        TRAY_MENU_SHOW => TrayCommand::Show,
                        TRAY_MENU_QUIT => TrayCommand::Quit,
                        _ => continue,
                    };
                    if tx.send(cmd).is_err() {
                        break;
                    }
                    wake_ui(&slot);
                }
            })
            .ok()?;
    }
    if !cfg!(target_os = "macos") {
        let slot = waker_slot;
        std::thread::Builder::new()
            .name("waldo-tray-click".to_string())
            .spawn(move || {
                let recv = tray_icon::TrayIconEvent::receiver();
                while let Ok(ev) = recv.recv() {
                    let should_open = matches!(
                        ev,
                        tray_icon::TrayIconEvent::Click {
                            button: tray_icon::MouseButton::Left,
                            button_state: tray_icon::MouseButtonState::Up,
                            ..
                        } | tray_icon::TrayIconEvent::DoubleClick {
                            button: tray_icon::MouseButton::Left,
                            ..
                        }
                    );
                    if should_open {
                        if tx.send(TrayCommand::Show).is_err() {
                            break;
                        }
                        wake_ui(&slot);
                    }
                }
            })
            .ok()?;
    }

    Some((tray, rx))
}

/// 进程级缓存的 256×256 应用图标位图（与 Quaker 同系列的三层等轴测安全气闸栈设计）。
fn waldo_cached_bitmap() -> &'static Bitmap {
    static CACHED_BITMAP: OnceLock<Bitmap> = OnceLock::new();
    CACHED_BITMAP
        .get_or_init(|| Bitmap::from_png(APP_ICON_PNG).expect("embedded assets/icon.png is valid"))
}

/// 解码内嵌的 256×256 PNG 应用图标，用于窗口标题栏与桌面任务栏。
pub fn waldo_app_icon() -> Option<Bitmap> {
    Some(waldo_cached_bitmap().clone())
}

/// On Linux (especially Wayland / GNOME / KDE), compositors resolve dock & switcher icons via
/// XDG `.desktop` + `hicolor` icon theme matching `Options::app_id("io.waldo.mcp")` rather than
/// raw X11 `_NET_WM_ICON` pixels. Ensure user-local icon & `.desktop` entries exist before window creation.
#[cfg(target_os = "linux")]
fn ensure_linux_desktop_integration() {
    let data_home = std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| user_home_dir().join(".local").join("share"));

    let svg_path = data_home
        .join("icons/hicolor/scalable/apps")
        .join(format!("{APP_ID}.svg"));
    let png_path = data_home
        .join("icons/hicolor/256x256/apps")
        .join(format!("{APP_ID}.png"));
    let pixmap_path = data_home.join("pixmaps").join(format!("{APP_ID}.png"));
    let desktop_path = data_home
        .join("applications")
        .join(format!("{APP_ID}.desktop"));

    let exe_str = crate::update::executable_path()
        .ok()
        .and_then(|p| clean_canonicalize(&p).ok().or(Some(p)))
        .and_then(|p| p.to_str().map(str::to_owned))
        .unwrap_or_else(|| "waldo".to_string());

    let desktop_content = crate::desktop_entry::render_desktop_entry(&exe_str);

    let write_if_changed = |path: &std::path::Path, bytes: &[u8]| -> bool {
        if std::fs::read(path).ok().as_deref() == Some(bytes) {
            return false;
        }
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(path, bytes).is_ok()
    };

    let mut changed = false;
    changed |= write_if_changed(&svg_path, APP_ICON_SVG);
    changed |= write_if_changed(&png_path, APP_ICON_PNG);
    changed |= write_if_changed(&pixmap_path, APP_ICON_PNG);
    changed |= write_if_changed(&desktop_path, desktop_content.as_bytes());

    if changed {
        let hicolor_dir = data_home.join("icons/hicolor");
        let apps_dir = data_home.join("applications");
        std::thread::spawn(move || {
            let _ = std::process::Command::new("gtk-update-icon-cache")
                .args(["-f", "-t"])
                .arg(&hicolor_dir)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
            let _ = std::process::Command::new("update-desktop-database")
                .arg(&apps_dir)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        });
    }
}

const TRAY_ICON_SIZE: u32 = 48;

/// Waldo 品牌系统托盘图标：直接从同源 `assets/icon.png`（与 Quaker `quaker-icon-stack.svg`
/// 完全一致的 `240/256` 超椭圆底板边距与 `59.4%` 等轴测三层栈比例）经预乘 Alpha Lanczos3
/// 重采样至 `48×48`（与 Quaker StatusNotifierItem 高分屏托盘图标同尺寸同滤镜）。
fn waldo_tray_icon() -> tray_icon::Icon {
    tray_icon::Icon::from_rgba(
        waldo_tray_rgba().to_vec(),
        TRAY_ICON_SIZE,
        TRAY_ICON_SIZE,
    )
    .expect("tray icon rgba buffer is well-formed")
}

fn waldo_tray_rgba() -> &'static [u8] {
    static CACHED_RGBA: OnceLock<Vec<u8>> = OnceLock::new();
    CACHED_RGBA.get_or_init(compute_waldo_tray_rgba).as_slice()
}

fn lanczos3_kernel(x: f32) -> f32 {
    let ax = x.abs();
    if ax < 1e-6 {
        1.0
    } else if ax < 3.0 {
        let px = std::f32::consts::PI * ax;
        let px3 = px / 3.0;
        (px.sin() / px) * (px3.sin() / px3)
    } else {
        0.0
    }
}

fn compute_waldo_tray_rgba() -> Vec<u8> {
    let decoder = png::Decoder::new(std::io::Cursor::new(APP_ICON_PNG));
    let mut reader = decoder
        .read_info()
        .expect("embedded assets/icon.png header is valid");
    let mut src_buf = vec![0u8; reader.output_buffer_size().expect("valid png buffer size")];
    let info = reader
        .next_frame(&mut src_buf)
        .expect("embedded assets/icon.png frame decodes");
    assert_eq!(
        (info.color_type, info.bit_depth),
        (png::ColorType::Rgba, png::BitDepth::Eight),
        "assets/icon.png must be 8-bit RGBA"
    );
    let (sw, sh) = (info.width as usize, info.height as usize);
    let dst = TRAY_ICON_SIZE as usize;
    let src = &src_buf[..info.buffer_size()];

    let build_weights = |src_len: usize, dst_len: usize| -> Vec<(usize, Vec<f32>)> {
        let ratio = src_len as f32 / dst_len as f32;
        let scale = ratio.max(1.0);
        let support = 3.0 * scale;
        (0..dst_len)
            .map(|d| {
                let center = (d as f32 + 0.5) * ratio - 0.5;
                let left = (center - support).ceil().max(0.0) as usize;
                let right = ((center + support).floor() as isize)
                    .clamp(0, src_len as isize - 1) as usize;
                let mut taps = Vec::with_capacity(right.saturating_sub(left) + 1);
                let mut sum = 0.0f32;
                for s in left..=right {
                    let w = lanczos3_kernel((s as f32 - center) / scale);
                    taps.push(w);
                    sum += w;
                }
                if sum.abs() > 1e-6 {
                    for w in &mut taps {
                        *w /= sum;
                    }
                }
                (left, taps)
            })
            .collect()
    };

    let x_weights = build_weights(sw, dst);
    let y_weights = build_weights(sh, dst);

    // Pass 1: Horizontal resample in premultiplied RGBA space (sw x sh -> dst x sh)
    let mut horiz = vec![[0.0f32; 4]; dst * sh];
    for y in 0..sh {
        let row_off = y * sw * 4;
        for (dx, (left, taps)) in x_weights.iter().enumerate() {
            let mut acc = [0.0f32; 4];
            for (k, &w) in taps.iter().enumerate() {
                let idx = row_off + (left + k) * 4;
                let a = src[idx + 3] as f32 / 255.0;
                acc[0] += (src[idx] as f32) * a * w;
                acc[1] += (src[idx + 1] as f32) * a * w;
                acc[2] += (src[idx + 2] as f32) * a * w;
                acc[3] += a * w;
            }
            horiz[y * dst + dx] = acc;
        }
    }

    // Pass 2: Vertical resample & unpremultiply back to straight 8-bit RGBA (dst x sh -> dst x dst)
    let mut out = Vec::with_capacity(dst * dst * 4);
    for (left, taps) in &y_weights {
        for dx in 0..dst {
            let mut acc = [0.0f32; 4];
            for (k, &w) in taps.iter().enumerate() {
                let p = horiz[(left + k) * dst + dx];
                acc[0] += p[0] * w;
                acc[1] += p[1] * w;
                acc[2] += p[2] * w;
                acc[3] += p[3] * w;
            }
            let a = acc[3].clamp(0.0, 1.0);
            let alpha_u8 = (a * 255.0).round() as u8;
            if alpha_u8 == 0 {
                out.extend_from_slice(&[0, 0, 0, 0]);
            } else {
                let inv_a = 1.0 / a;
                let r = (acc[0] * inv_a).round().clamp(0.0, 255.0) as u8;
                let g = (acc[1] * inv_a).round().clamp(0.0, 255.0) as u8;
                let b = (acc[2] * inv_a).round().clamp(0.0, 255.0) as u8;
                out.extend_from_slice(&[r, g, b, alpha_u8]);
            }
        }
    }
    out
}

/// Render the cached high-resolution Quaker-series Waldo 3D Airlock emblem (`assets/icon.png`),
/// scaled & cached once per size by CPUI at zero per-frame CPU cost.
fn render_waldo_logo(ui: &mut Ui<'_>, side: i32, _beacon_color: Color) {
    ui.image(waldo_cached_bitmap()).size(side, side);
}

// =========================================================================
// Waldo Design System Tokens & Precision Components
// =========================================================================

pub fn waldo_dark_theme() -> Theme {
    let base = Theme::dark();
    Theme {
        background: Color::hex(0x171f24),
        surface: Color::hex(0x1a2228),
        muted: Color::hex(0x212b33),
        foreground: Color::hex(0xecf2f4),
        muted_foreground: Color::hex(0x7e909a),
        border: Color::hex(0x26313a),
        border_strong: Color::hex(0x34434e),
        accent: Color::hex(0x78ddb9),
        accent_hover: Color::hex(0x8ee5c6),
        accent_active: Color::hex(0x61cba6),
        accent_foreground: Color::hex(0x0b281e),
        secondary: Color::hex(0x202a32),
        secondary_foreground: Color::hex(0xcbd7dd),
        success: Color::hex(0x57d6a6),
        success_foreground: Color::hex(0x0b281e),
        warning: Color::hex(0xe8a64b),
        warning_foreground: Color::hex(0x2d2010),
        danger: Color::hex(0xef6b6b),
        danger_hover: Color::hex(0xdc5252),
        danger_active: Color::hex(0xb93c3c),
        danger_foreground: Color::hex(0xffffff),
        ring: Color::hex(0x78ddb9).alpha(0.36),
        scrim: Color::hex(0x000000).alpha(0.66),
        radius_sm: 7.0,
        radius: 9.0,
        radius_lg: 15.0,
        motion: default_theme_motion(),
        ..base
    }
}

pub fn waldo_light_theme() -> Theme {
    let base = Theme::light();
    Theme {
        background: Color::hex(0xf6f7f2),
        surface: Color::hex(0xfdfdfa),
        muted: Color::hex(0xecefe7),
        foreground: Color::hex(0x1e2821),
        muted_foreground: Color::hex(0x727f73),
        border: Color::hex(0xe2e6dd),
        border_strong: Color::hex(0xc9d2c4),
        accent: Color::hex(0x2f583b),
        accent_hover: Color::hex(0x3b6b49),
        accent_active: Color::hex(0x24462e),
        accent_foreground: Color::hex(0xf5faf4),
        secondary: Color::hex(0xe7ece3),
        secondary_foreground: Color::hex(0x2c5236),
        success: Color::hex(0x4e8a58),
        success_foreground: Color::hex(0xffffff),
        warning: Color::hex(0xb87d3b),
        warning_foreground: Color::hex(0xffffff),
        danger: Color::hex(0xc94f4f),
        danger_hover: Color::hex(0xb91c1c),
        danger_active: Color::hex(0x991b1b),
        danger_foreground: Color::hex(0xffffff),
        ring: Color::hex(0x2f583b).alpha(0.24),
        scrim: Color::hex(0x131c18).alpha(0.42),
        radius_sm: 7.0,
        radius: 9.0,
        radius_lg: 15.0,
        motion: default_theme_motion(),
        ..base
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CardTier {
    Secondary,
}

fn surface_card(
    ui: &mut Ui<'_>,
    tier: CardTier,
    radius: f32,
    border_color: Color,
    content: impl FnOnce(&mut Ui<'_>),
) {
    surface_card_inner(ui, tier, radius, border_color, false, content);
}

fn surface_card_stretch(
    ui: &mut Ui<'_>,
    tier: CardTier,
    radius: f32,
    border_color: Color,
    content: impl FnOnce(&mut Ui<'_>),
) {
    surface_card_inner(ui, tier, radius, border_color, true, content);
}

fn surface_card_inner(
    ui: &mut Ui<'_>,
    tier: CardTier,
    radius: f32,
    border_color: Color,
    stretch_h: bool,
    content: impl FnOnce(&mut Ui<'_>),
) {
    let t = ui.theme();
    let _ = tier;
    let bg = t.surface;
    let shadow_color = theme_color(
        &t,
        Color::hex(0x1a241c).alpha(0.04),
        Color::hex(0x000000).alpha(0.16),
    );

    let mut style = Style::column()
        .w_fill()
        .bg(bg)
        .rounded(radius)
        .border(1, border_color)
        .shadow(10, 2, shadow_color);
    if stretch_h {
        style = style.h_fill();
    }

    ui.container(style).children(content);
}

/// Hero surface card with subtle concentric circular radar rings clipped to the top-right quadrant
/// (`Direction::Stack` grows naturally on both axes in CPUI 0.1.4 while clipping decorative art).
fn render_hero_surface_with_rings(
    ui: &mut Ui<'_>,
    radius: f32,
    content: impl FnOnce(&mut Ui<'_>),
) {
    let t = ui.theme();
    let hero_bg = theme_color(&t, Color::hex(0xe3ede1), Color::hex(0x1a2626));
    let hero_border = theme_color(&t, Color::hex(0xd0dfcd), Color::hex(0x293c3c));
    let ring_outer = theme_color(
        &t,
        Color::hex(0x2f5b3d).alpha(0.042),
        Color::hex(0x57d6a6).alpha(0.036),
    );
    let ring_inner = theme_color(
        &t,
        Color::hex(0x2f5b3d).alpha(0.056),
        Color::hex(0x57d6a6).alpha(0.048),
    );
    let shadow_c = theme_color(
        &t,
        Color::hex(0x1c2b1f).alpha(0.05),
        Color::hex(0x000000).alpha(0.24),
    );

    let radar_breath = ambient_pulse(ui, true).unwrap_or(0.0);

    ui.container(
        Style::stack()
            .w_fill()
            .bg(hero_bg)
            .rounded(radius)
            .border(1, hero_border)
            .shadow(14, 3, shadow_c)
            .overflow_hidden(),
    )
    .children(|ui| {
        // Decorative concentric radar bands anchored to top-right (gently breathing while focused)
        ui.row()
            .self_start()
            .justify_self_end()
            .children(|ui| {
                ui.canvas(420, 205).pointer_events_none().paint(move |p| {
                    let center = (296.0, 24.0);
                    let r_in = 78.0 + radar_breath * 3.2;
                    let r_out = 134.0 + radar_breath * 5.0;
                    p.circle(center, r_in, 22.0, ring_inner);
                    p.circle(center, r_out, 22.0, ring_outer);
                });
            });

        content(ui);
    });
}

#[derive(Clone, Copy)]
enum SidebarGlyph {
    Icon(IconName),
    Pulse,
    KeyDiagonal,
}

/// Custom sidebar navigation row featuring the glowing left emerald pill, deep forest active fill,
/// custom ECG pulse glyph for `活动记录`, and warm amber count badge for `访问与授权`.
fn render_sidebar_nav_item(
    ui: &mut Ui<'_>,
    id: &'static str,
    label: &str,
    glyph: SidebarGlyph,
    active: bool,
    capsule_gliding: bool,
    badge: Option<usize>,
) -> bool {
    let t = ui.theme();
    let dark_t = theme_dark_t(&t);
    let item_t = ui.animate_with(
        ("sidebar_item_t", id),
        if active { 1.0 } else { 0.0 },
        motion_fast(),
    );

    let idle_icon = palette_color(dark_t, Color::hex(0x6d7a6e), Color::hex(0x7e909a));
    let active_icon = palette_color(dark_t, Color::hex(0x274f32), Color::hex(0x9ce7cb));
    let idle_text = palette_color(dark_t, Color::hex(0x4e5b50), Color::hex(0x97a7b0));
    let active_text = palette_color(dark_t, Color::hex(0x1c3423), Color::hex(0xeff7f4));
    let icon_color = palette_color(item_t, idle_icon, active_icon);
    let text_color = palette_color(item_t, idle_text, active_text);

    let hover_bg = palette_color(
        dark_t,
        Color::hex(0x09090b).alpha(0.045),
        Color::hex(0xffffff).alpha(0.045),
    );
    let press_bg = palette_color(
        dark_t,
        Color::hex(0x09090b).alpha(0.075),
        Color::hex(0xffffff).alpha(0.08),
    );

    let style = Style::row()
        .w_fill()
        .h(42)
        .pr(11)
        .rounded(11)
        .items_center()
        .justify_between();

    let (_, resp) = ui
        .container(style)
        .hover(|s| {
            if active && !capsule_gliding {
                s
            } else {
                s.bg(hover_bg)
            }
        })
        .active(|s| s.bg(press_bg))
        .children_with_response(|ui| {
            ui.row().gap(10).items_center().children(|ui| {
                // 3x18 left alignment spacer (the physical emerald bar rides inside the gliding capsule underneath)
                ui.row().w(3).h(18).children(|_| {});

                ui.row()
                    .pl(1)
                    .gap(10)
                    .items_center()
                    .offset(item_t * 1.5, 0.0)
                    .children(|ui| {
                        match glyph {
                            SidebarGlyph::Icon(icon) => {
                                ui.icon(icon).size(16).text_color(icon_color);
                            }
                            SidebarGlyph::Pulse => {
                                render_pulse_glyph(ui, 16, icon_color);
                            }
                            SidebarGlyph::KeyDiagonal => {
                                render_diagonal_key_glyph(ui, 16, icon_color);
                            }
                        }

                        if active {
                            ui.text(label)
                                .text_size(13.5)
                                .font_semibold()
                                .text_color(text_color);
                        } else {
                            ui.text(label)
                                .text_size(13.5)
                                .font_medium()
                                .text_color(text_color);
                        }
                    });
            });

            if let Some(count) = badge {
                ui.container(
                    Style::row()
                        .min_w(21)
                        .h(20)
                        .px(6)
                        .rounded(6)
                        .bg(Color::hex(0xd99b3e))
                        .center(),
                )
                .children(|ui| {
                    ui.text(format!("{count}"))
                        .mono()
                        .text_size(11)
                        .font_bold()
                        .text_color(Color::hex(0x1a1308));
                });
            }
        });

    if resp.hovered() {
        ui.set_cursor(CursorIcon::Pointer);
    }
    resp.clicked()
}

/// Vector ECG / pulse waveform glyph (`─╱╲╱─`) matching `活动记录` in Design Sheet 01.
fn render_pulse_glyph(ui: &mut Ui<'_>, size: i32, color: Color) {
    let f = size as f32;
    ui.canvas(size, size).pointer_events_none().paint(move |p| {
        let s = f / 16.0;
        let pts = [
            (1.5 * s, 8.5 * s),
            (4.3 * s, 8.5 * s),
            (6.2 * s, 3.4 * s),
            (9.4 * s, 12.6 * s),
            (11.4 * s, 7.2 * s),
            (12.6 * s, 8.5 * s),
            (14.5 * s, 8.5 * s),
        ];
        for pair in pts.windows(2) {
            p.line(pair[0], pair[1], (1.45 * s).max(1.2), color);
        }
    });
}

/// Vector 45-degree upward-right key glyph (`↗`, bow at bottom-left, double bit at top-right)
/// matching Design Sheet 01 (`访问与授权` + pending banner) and Design Sheet 02 (`本机批准接入`).
fn render_diagonal_key_glyph(ui: &mut Ui<'_>, size: i32, color: Color) {
    let f = size as f32;
    ui.canvas(size, size).pointer_events_none().paint(move |p| {
        let s = f / 24.0;
        let stroke = (1.9 * s).max(1.3);
        p.circle((7.5 * s, 16.5 * s), 3.9 * s, stroke, color);
        p.line((10.3 * s, 13.7 * s), (19.2 * s, 4.8 * s), stroke, color);
        p.line((17.8 * s, 6.2 * s), (20.1 * s, 8.5 * s), stroke, color);
        p.line((15.0 * s, 9.0 * s), (17.2 * s, 11.2 * s), stroke, color);
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WindowChromeTone {
    Standard,
    Airlock,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WindowControlGlyph {
    Minimize,
    Maximize,
    Restore,
    Close,
}

/// Unified cross-platform window control bar (Minimize, Maximize/Restore, Close) replacing
/// platform-divergent native OS window decorations across Linux (Wayland/X11), Windows, and macOS.
fn render_window_controls(ui: &mut Ui<'_>, tone: WindowChromeTone, lang: Language) {
    let t = ui.theme();
    let tr = lang.tr();
    let focused = ui.window_focused();
    let maximized = ui.window_maximized();

    let (idle_fg, hover_fg, neutral_hover_bg) = match tone {
        WindowChromeTone::Airlock => (
            if focused {
                Color::hex(0xa2b8ab)
            } else {
                Color::hex(0x748a7d)
            },
            Color::hex(0xf0f8f3),
            Color::hex(0xd3ecce).alpha(0.10),
        ),
        WindowChromeTone::Standard => (
            if focused {
                theme_color(&t, Color::hex(0x46554a), Color::hex(0xa5b6c0))
            } else {
                theme_color(&t, Color::hex(0x7e8b80), Color::hex(0x73838d))
            },
            theme_color(&t, Color::hex(0x142219), Color::hex(0xf0f7fb)),
            theme_color(
                &t,
                Color::hex(0x0f1a14).alpha(0.075),
                Color::hex(0xffffff).alpha(0.08),
            ),
        ),
    };
    let close_hover_bg = Color::hex(0xe04f54);

    let mut do_minimize = false;
    let mut do_toggle_max = false;
    let mut do_close = false;

    ui.row().gap(2).items_center().children(|ui| {
        if render_single_window_control_btn(
            ui,
            WindowControlGlyph::Minimize,
            tr.win_minimize,
            idle_fg,
            hover_fg,
            neutral_hover_bg,
        ) {
            do_minimize = true;
        }

        let (max_glyph, max_tip) = if maximized {
            (WindowControlGlyph::Restore, tr.win_restore)
        } else {
            (WindowControlGlyph::Maximize, tr.win_maximize)
        };
        if render_single_window_control_btn(
            ui,
            max_glyph,
            max_tip,
            idle_fg,
            hover_fg,
            neutral_hover_bg,
        ) {
            do_toggle_max = true;
        }

        if render_single_window_control_btn(
            ui,
            WindowControlGlyph::Close,
            tr.win_close,
            idle_fg,
            Color::hex(0xffffff),
            close_hover_bg,
        ) {
            do_close = true;
        }
    });

    if do_minimize {
        ui.minimize_window();
    }
    if do_toggle_max {
        ui.set_window_maximized(!maximized);
    }
    if do_close {
        ui.request_close();
    }
}

fn render_single_window_control_btn(
    ui: &mut Ui<'_>,
    glyph: WindowControlGlyph,
    tooltip_label: &str,
    idle_fg: Color,
    hover_fg: Color,
    hover_bg: Color,
) -> bool {
    let active_bg = hover_bg.mix(Color::hex(0x000000), 0.16);
    // Single unified 34x28 interactive Canvas button: avoids nested interactive Canvas stealing
    // clicks over the centered 12x12 glyph and synchronizes hover background + glyph color atomically.
    let resp = ui.canvas(34, 28).paint(move |p| {
        let hovered = p.response().hovered();
        let pressed = p.response().pressed();
        if pressed {
            p.rounded(Rect::new(0.0, 0.0, 34.0, 28.0), 7.0, active_bg);
        } else if hovered {
            p.rounded(Rect::new(0.0, 0.0, 34.0, 28.0), 7.0, hover_bg);
        }

        let fg = if hovered || pressed {
            hover_fg
        } else {
            idle_fg
        };
        let (ox, oy) = (11.0, 8.0);
        match glyph {
            WindowControlGlyph::Minimize => {
                p.line((ox + 1.8, oy + 6.0), (ox + 10.2, oy + 6.0), 1.35, fg);
            }
            WindowControlGlyph::Maximize => {
                let mut path = Path::new();
                path.move_to(ox + 2.3, oy + 2.3)
                    .line_to(ox + 9.7, oy + 2.3)
                    .line_to(ox + 9.7, oy + 9.7)
                    .line_to(ox + 2.3, oy + 9.7)
                    .close();
                p.stroke_path(
                    &path,
                    StrokeStyle::new(1.3)
                        .cap(LineCap::Round)
                        .join(LineJoin::Round),
                    fg,
                );
            }
            WindowControlGlyph::Restore => {
                let mut front = Path::new();
                front
                    .move_to(ox + 1.9, oy + 4.1)
                    .line_to(ox + 8.1, oy + 4.1)
                    .line_to(ox + 8.1, oy + 10.1)
                    .line_to(ox + 1.9, oy + 10.1)
                    .close();
                let mut back = Path::new();
                back.move_to(ox + 4.1, oy + 4.1)
                    .line_to(ox + 4.1, oy + 1.9)
                    .line_to(ox + 10.1, oy + 1.9)
                    .line_to(ox + 10.1, oy + 8.1)
                    .line_to(ox + 8.1, oy + 8.1);
                let style = StrokeStyle::new(1.22)
                    .cap(LineCap::Round)
                    .join(LineJoin::Round);
                p.stroke_path(&front, style, fg);
                p.stroke_path(&back, style, fg);
            }
            WindowControlGlyph::Close => {
                p.line((ox + 2.5, oy + 2.5), (ox + 9.5, oy + 9.5), 1.35, fg);
                p.line((ox + 9.5, oy + 2.5), (ox + 2.5, oy + 9.5), 1.35, fg);
            }
        }
    });

    if resp.hovered() {
        ui.set_cursor(CursorIcon::Pointer);
    }
    ui.tooltip(&resp, tooltip_label);
    resp.clicked()
}

/// Vector `⌘` Command cloverleaf glyph (Saint John's Arms) so the shortcut badge renders
/// crisply across Linux, macOS, and Windows without missing-font tofu boxes.
fn render_cmd_clover_glyph(ui: &mut Ui<'_>, size: i32, color: Color) {
    use std::f32::consts::PI;
    let f = size as f32;
    ui.canvas(size, size).pointer_events_none().paint(move |p| {
        let s = f / 10.0;
        let r = 1.42 * s;
        let mut path = Path::new();
        path.arc((2.55 * s, 2.55 * s), r, 0.0, -1.5 * PI)
            .arc((7.45 * s, 2.55 * s), r, 0.5 * PI, -PI)
            .arc((7.45 * s, 7.45 * s), r, PI, -0.5 * PI)
            .arc((2.55 * s, 7.45 * s), r, -0.5 * PI, -2.0 * PI)
            .close();
        p.stroke_path(&path, StrokeStyle::new((1.05 * s).max(0.95)), color);
    });
}

#[allow(clippy::too_many_arguments)]
fn render_custom_button(
    ui: &mut Ui<'_>,
    label: &str,
    icon_start: Option<IconName>,
    icon_end: Option<IconName>,
    height: i32,
    px: i32,
    radius: f32,
    bg: Color,
    hover_bg: Color,
    border: Option<Color>,
    fg: Color,
    font_size: f32,
    bold: bool,
) -> bool {
    let mut style = Style::row()
        .h(height)
        .px(px)
        .gap(7)
        .rounded(radius)
        .bg(bg)
        .center();
    if let Some(bc) = border {
        style = style.border(1, bc);
    }
    let press_bg = if ui.theme().is_dark() {
        hover_bg.mix(Color::hex(0x000000), 0.18)
    } else {
        hover_bg.mix(Color::hex(0x000000), 0.10)
    };
    let (_, resp) = ui
        .container(style)
        .hover(|s| s.bg(hover_bg))
        .active(|s| s.bg(press_bg))
        .children_with_response(|ui| {
            if let Some(ic) = icon_start {
                ui.icon(ic).size(14).text_color(fg);
            }
            if bold {
                ui.text(label)
                    .text_size(font_size)
                    .font_semibold()
                    .text_color(fg);
            } else {
                ui.text(label)
                    .text_size(font_size)
                    .font_medium()
                    .text_color(fg);
            }
            if let Some(ic) = icon_end {
                ui.icon(ic).size(14).text_color(fg);
            }
        });
    if resp.hovered() {
        ui.set_cursor(CursorIcon::Pointer);
    }
    resp.clicked()
}

fn render_inline_link(ui: &mut Ui<'_>, label: &str, color: Color) -> bool {
    let (_, resp) = ui
        .container(Style::row().px(5).py(2).rounded(6).items_center())
        .hover(|s| s.bg(color.alpha(0.10)))
        .active(|s| s.bg(color.alpha(0.18)))
        .children_with_response(|ui| {
            ui.text(label)
                .text_size(12.5)
                .font_medium()
                .text_color(color);
        });
    if resp.hovered() {
        ui.set_cursor(CursorIcon::Pointer);
    }
    resp.clicked()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ToggleBadgeTone {
    Emerald,
    Amber,
}

/// Structured, wrap-safe option toggle card with spring-animated pill switch, contextual badge,
/// wrapped description text, and optional inline drawer when switched ON.
#[allow(clippy::too_many_arguments)]
fn render_toggle_option_card(
    ui: &mut Ui<'_>,
    id: &'static str,
    on: &mut bool,
    title: &str,
    badge: Option<(&str, ToggleBadgeTone)>,
    description: &str,
    expanded_body: impl FnOnce(&mut Ui<'_>),
) {
    let t = ui.theme();
    let dark_t = theme_dark_t(&t);
    let on_t = ui.animate_with(
        ("toggle_card_spring", id),
        if *on { 1.0 } else { 0.0 },
        motion_spring(),
    );
    let blend_t = on_t.clamp(0.0, 1.0);

    let idle_bg = palette_color(dark_t, Color::hex(0xf4f6f0), Color::hex(0x141c22));
    let active_bg = palette_color(dark_t, Color::hex(0xeef5ec), Color::hex(0x162622));
    let idle_border = palette_color(dark_t, Color::hex(0xdce2d6), t.border);
    let active_border = palette_color(dark_t, Color::hex(0x9fbe9f), Color::hex(0x33594c));
    let card_bg = palette_color(blend_t, idle_bg, active_bg);
    let card_border = palette_color(blend_t, idle_border, active_border);
    let hover_bg = palette_color(
        dark_t,
        Color::hex(0x09090b).alpha(0.028),
        Color::hex(0xffffff).alpha(0.03),
    );
    let press_bg = palette_color(
        dark_t,
        Color::hex(0x09090b).alpha(0.055),
        Color::hex(0xffffff).alpha(0.055),
    );

    let off_track = palette_color(dark_t, Color::hex(0xc5cec1), Color::hex(0x32404a));
    let switch_track = palette_color(blend_t, off_track, t.accent);
    let switch_thumb = palette_color(blend_t, Color::hex(0xffffff), t.accent_foreground);
    let is_on = *on;
    let mut toggled = false;

    ui.container(
        Style::column()
            .w_fill()
            .rounded(12)
            .bg(card_bg)
            .border(1, card_border)
            .overflow_hidden(),
    )
    .children(|ui| {
        let (_, header_resp) = ui
            .container(
                Style::row()
                    .w_fill()
                    .px(15)
                    .py(13)
                    .gap(14)
                    .justify_between()
                    .items_center(),
            )
            .hover(|s| s.bg(hover_bg))
            .active(|s| s.bg(press_bg))
            .children_with_response(|ui| {
                ui.column().w_fill().gap(4).children(|ui| {
                    ui.row().gap(8).items_center().children(|ui| {
                        ui.text(title).text_size(13).font_semibold();
                        if let Some((badge_text, tone)) = badge {
                            let (b_bg, b_fg) = match tone {
                                ToggleBadgeTone::Emerald => (
                                    palette_color(
                                        dark_t,
                                        Color::hex(0xdcead9),
                                        Color::hex(0x1d372f),
                                    ),
                                    palette_color(
                                        dark_t,
                                        Color::hex(0x285634),
                                        Color::hex(0x82dfbc),
                                    ),
                                ),
                                ToggleBadgeTone::Amber => (
                                    palette_color(
                                        dark_t,
                                        Color::hex(0xf4e4c9),
                                        Color::hex(0x352819),
                                    ),
                                    palette_color(
                                        dark_t,
                                        Color::hex(0x8c5615),
                                        Color::hex(0xe8ab52),
                                    ),
                                ),
                            };
                            ui.container(Style::row().px(7).py(2).rounded(5).bg(b_bg))
                                .children(|ui| {
                                    ui.text(badge_text)
                                        .text_size(10.5)
                                        .font_semibold()
                                        .text_color(b_fg);
                                });
                        }
                    });

                    ui.text(description)
                        .text_size(12)
                        .line_height(18)
                        .text_color(t.muted_foreground);
                });

                ui.canvas(40, 22).pointer_events_none().paint(move |p| {
                    p.rounded(Rect::new(0.0, 0.0, 40.0, 22.0), 11.0, switch_track);
                    let thumb_x = (3.0 + on_t * 18.0).clamp(1.8, 22.2);
                    p.rounded(Rect::new(thumb_x, 3.0, 16.0, 16.0), 8.0, switch_thumb);
                });
            });

        if header_resp.hovered() {
            ui.set_cursor(CursorIcon::Pointer);
        }
        if header_resp.clicked() {
            toggled = true;
        }

        if is_on {
            ui.row().w_fill().px(15).children(|ui| {
                ui.row().w_fill().h(1).bg(card_border.alpha(0.65)).children(|_| {});
            });
            ui.column()
                .w_fill()
                .px(15)
                .pt(11)
                .pb(13)
                .gap(6)
                .children(expanded_body);
        }
    });

    if toggled {
        *on = !*on;
    }
}

/// Vertical radio option card for Compact Security Permissions (`安全权限` in Design Sheet 01-Left),
/// with spring-interpolated center dot and smooth surface/border transitions.
fn render_permission_radio_card(
    ui: &mut Ui<'_>,
    id: &'static str,
    title: &str,
    subtitle: &str,
    selected: bool,
) -> bool {
    let t = ui.theme();
    let dark_t = theme_dark_t(&t);
    let sel_t = ui.animate_with(
        ("perm_radio_spring", id),
        if selected { 1.0 } else { 0.0 },
        motion_spring(),
    );
    let blend_t = sel_t.clamp(0.0, 1.0);

    let idle_bg = palette_color(dark_t, Color::hex(0xfdfdfa), Color::hex(0x172025));
    let sel_bg = palette_color(dark_t, Color::hex(0xeef5ea), Color::hex(0x1b3229));
    let idle_hover = palette_color(dark_t, Color::hex(0xf6f8f3), Color::hex(0x1d272e));
    let sel_hover = palette_color(dark_t, Color::hex(0xe7f0e2), Color::hex(0x203b30));
    let idle_border = palette_color(dark_t, Color::hex(0xe6e9e0), t.border);
    let sel_border = palette_color(dark_t, Color::hex(0x94b595), Color::hex(0x3f6f5b));
    let sel_title = palette_color(dark_t, Color::hex(0x264e31), Color::hex(0x88e4c1));
    let idle_ring = palette_color(dark_t, Color::hex(0xb9c2b8), Color::hex(0x52646e));
    let sel_ring = palette_color(dark_t, Color::hex(0x325e3f), Color::hex(0x6ed7b0));

    let bg = palette_color(blend_t, idle_bg, sel_bg);
    let hover_bg = palette_color(blend_t, idle_hover, sel_hover);
    let press_bg = hover_bg.mix(Color::hex(0x000000), lerp(0.06, 0.14, dark_t));
    let border_c = palette_color(blend_t, idle_border, sel_border);
    let title_c = palette_color(blend_t, t.foreground, sel_title);
    let ring_c = palette_color(blend_t, idle_ring, sel_ring);
    let border_w = lerp(1.0, 1.5, blend_t);

    let (_, resp) = ui
        .container(
            Style::row()
                .w_fill()
                .px(16)
                .py(14)
                .gap(13)
                .rounded(15)
                .bg(bg)
                .border(border_w, border_c)
                .items_center(),
        )
        .hover(|s| s.bg(hover_bg))
        .active(|s| s.bg(press_bg))
        .children_with_response(|ui| {
            ui.canvas(18, 18).pointer_events_none().paint(move |p| {
                p.circle((9.0, 9.0), 7.5, lerp(1.5, 1.8, blend_t), ring_c);
                if sel_t > 0.01 {
                    let r = (4.0 * sel_t).clamp(0.4, 4.8);
                    p.rounded(
                        Rect::new(9.0 - r, 9.0 - r, r * 2.0, r * 2.0),
                        r,
                        ring_c.alpha(blend_t),
                    );
                }
            });

            ui.column().gap(3).w_fill().children(|ui| {
                ui.text(title)
                    .text_size(13.5)
                    .font_bold()
                    .text_color(title_c);
                ui.text(subtitle)
                    .text_size(12)
                    .text_color(t.muted_foreground);
            });
        });

    if resp.hovered() {
        ui.set_cursor(CursorIcon::Pointer);
    }
    resp.clicked()
}

/// Full-width equal-column segmented track with a 120fps gliding active selection capsule.
fn render_sliding_pill_group(
    ui: &mut Ui<'_>,
    key: impl std::hash::Hash + Copy,
    cols: u32,
    active_idx: usize,
    body: impl FnOnce(&mut Ui<'_>, bool),
) {
    let t = ui.theme();
    let track_bg = theme_color(&t, Color::hex(0xecefe7), Color::hex(0x141b21));
    let track_border = theme_color(&t, Color::hex(0xd6ddd1), Color::hex(0x253039));
    let active_bg = theme_color(&t, Color::hex(0xdcead9), Color::hex(0x263d35));
    let active_border = theme_color(&t, Color::hex(0xb0c9ad), Color::hex(0x36564b));

    let slot = ui.animate_with(key, active_idx as f32, motion_glide());
    let in_flight = (slot - active_idx as f32).abs() > 0.002;

    ui.container(
        Style::column()
            .w_fill()
            .p(4)
            .rounded(10)
            .bg(track_bg)
            .border(1, track_border),
    )
    .children(|ui| {
        // Persistent zero-cost measurement & gliding pill canvas (paints only while `in_flight`)
        ui.container(Style::row().absolute().inset(4))
            .children(|ui| {
                ui.canvas(Sizing::FILL, Sizing::FILL)
                    .pointer_events_none()
                    .paint(move |p| {
                        let (w, h) = p.size();
                        if in_flight && w > 0.0 && h > 0.0 {
                            let gap = 4.0;
                            let col_w = ((w - gap * (cols as f32 - 1.0)) / cols as f32).max(0.0);
                            let x = slot * (col_w + gap);
                            let outer = Rect::new(x, 0.0, col_w, h);
                            p.rounded(outer, 7.0, active_border);
                            p.rounded(outer.inset(1.0, 1.0), 6.0, active_bg);
                        }
                    });
            });

        ui.grid_cols(cols).w_fill().gap(4).children(|ui| {
            body(ui, in_flight);
        });
    });
}

#[allow(clippy::too_many_arguments)]
fn render_pill_item(
    ui: &mut Ui<'_>,
    id: impl std::hash::Hash + Copy,
    label: &str,
    active: bool,
    track_gliding: bool,
    badge: Option<usize>,
    px: i32,
    py: i32,
    font_size: f32,
    fill_width: bool,
) -> bool {
    let t = ui.theme();
    let item_t = ui.animate_with(
        ("pill_item_t", id),
        if active { 1.0 } else { 0.0 },
        motion_fast(),
    );
    let active_bg = theme_color(&t, Color::hex(0xdcead9), Color::hex(0x263d35));
    let hover_bg = theme_color(
        &t,
        Color::hex(0x09090b).alpha(0.04),
        Color::hex(0xffffff).alpha(0.045),
    );
    let press_bg = theme_color(
        &t,
        Color::hex(0x09090b).alpha(0.075),
        Color::hex(0xffffff).alpha(0.085),
    );
    let active_border = theme_color(&t, Color::hex(0xb0c9ad), Color::hex(0x36564b));

    let mut style = Style::row()
        .px(px)
        .py(py)
        .gap(6)
        .rounded(7)
        .items_center()
        .justify_center();
    if fill_width {
        style = style.w_fill();
    }
    if active && !track_gliding {
        style = style.bg(active_bg).border(1, active_border);
    } else {
        style = style.border(1, Color::hex(0x000000).alpha(0.0));
    }

    let text_color = palette_color(item_t, t.muted_foreground, t.foreground);

    let (_, resp) = ui
        .container(style)
        .hover(|s| {
            if active && !track_gliding {
                s
            } else {
                s.bg(hover_bg)
            }
        })
        .active(|s| s.bg(press_bg))
        .children_with_response(|ui| {
            if active {
                ui.text(label)
                    .text_size(font_size)
                    .font_semibold()
                    .text_color(text_color);
            } else {
                ui.text(label).text_size(font_size).text_color(text_color);
            }
            if let Some(count) = badge {
                ui.container(Style::row().px(6).py(1).rounded(6).bg(t.warning))
                    .children(|ui| {
                        ui.text(format!("{count}"))
                            .mono()
                            .text_size(11)
                            .font_bold()
                            .text_color(Color::hex(0x1a1308));
                    });
            }
        });

    if resp.hovered() {
        ui.set_cursor(CursorIcon::Pointer);
    }
    resp.clicked()
}

fn render_access_toggle_chip(ui: &mut Ui<'_>, label: &str, enabled: bool) -> bool {
    let t = ui.theme();
    let (chip_bg, chip_border, chip_fg) = if enabled {
        (
            theme_color(&t, Color::hex(0xdcead9), Color::hex(0x1d3830)),
            theme_color(&t, Color::hex(0xaac5a8), Color::hex(0x335a4e)),
            theme_color(&t, Color::hex(0x234e2e), Color::hex(0x88e4c1)),
        )
    } else {
        (
            theme_color(&t, Color::hex(0xeff1ec), Color::hex(0x182128)),
            t.border,
            t.muted_foreground,
        )
    };

    let (_, resp) = ui
        .container(
            Style::row()
                .px(8)
                .py(3)
                .gap(4)
                .rounded(7)
                .bg(chip_bg)
                .border(1, chip_border)
                .items_center(),
        )
        .hover(|s| s.bg(chip_bg.mix(t.foreground, 0.06)))
        .active(|s| s.bg(chip_bg.mix(t.foreground, 0.12)))
        .children_with_response(|ui| {
            if enabled {
                ui.icon(IconName::Check).size(11).text_color(chip_fg);
            }
            ui.text(label)
                .text_size(11.5)
                .font_medium()
                .text_color(chip_fg);
        });
    if resp.hovered() {
        ui.set_cursor(CursorIcon::Pointer);
    }
    resp.clicked()
}

fn shorten_home_path(path: &std::path::Path) -> String {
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

fn render_status_dot(ui: &mut Ui<'_>, color: Color, breathing_halo: bool) {
    if breathing_halo {
        let pulse = ambient_pulse(ui, true);
        let halo_alpha = pulse.map(|b| lerp(0.11, 0.28, b)).unwrap_or(0.18);
        let halo_r = pulse.map(|b| lerp(4.8, 6.8, b)).unwrap_or(5.8);
        let core_alpha = pulse.map(|b| lerp(0.84, 1.0, b)).unwrap_or(1.0);
        ui.canvas(14, 14).pointer_events_none().paint(move |p| {
            p.rounded(
                Rect::new(7.0 - halo_r, 7.0 - halo_r, halo_r * 2.0, halo_r * 2.0),
                halo_r,
                color.alpha(halo_alpha),
            );
            p.rounded(Rect::new(3.3, 3.3, 7.4, 7.4), 3.7, color.alpha(core_alpha));
        });
    } else {
        ui.row().w(8).h(8).rounded_full().bg(color).children(|_| {});
    }
}

/// 5-column audit table header (`Tool | Target | Client | Result | Time`) matching Design Sheet 01.
fn render_audit_table_header(ui: &mut Ui<'_>, lang: Language) {
    let t = ui.theme();
    let tr = lang.tr();
    let header_fg = theme_color(&t, Color::hex(0x748175), Color::hex(0x6d7f89));
    ui.row()
        .w_fill()
        .px(22)
        .py(8)
        .gap(12)
        .items_center()
        .children(|ui| {
            ui.text(tr.tbl_col_tool)
                .w(92)
                .text_size(11.5)
                .text_color(header_fg);
            ui.text(tr.tbl_col_target)
                .w_fill()
                .text_size(11.5)
                .text_color(header_fg);
            ui.text(tr.tbl_col_client)
                .w(108)
                .text_size(11.5)
                .text_color(header_fg);
            ui.text(tr.tbl_col_result)
                .w(124)
                .text_size(11.5)
                .text_color(header_fg);
            ui.text(tr.tbl_col_time)
                .w(78)
                .text_align(Align::End)
                .text_size(11.5)
                .text_color(header_fg);
        });
    ui.row().w_fill().px(22).children(|ui| {
        ui.row().w_fill().h(1).bg(t.border).children(|_| {});
    });
}

/// 5-column audit table row (`edit | src/gui.rs | Gemini | OK · 4ms | 14:32:08`).
fn render_audit_table_row(
    ui: &mut Ui<'_>,
    item: &CachedLogItem,
    client_label: &str,
    lang: Language,
) -> bool {
    let t = ui.theme();
    let tr = lang.tr();
    let entry = &item.entry;
    let is_blocked = item.is_blocked;
    let hover_bg = theme_color(
        &t,
        Color::hex(0x09090b).alpha(0.03),
        Color::hex(0xffffff).alpha(0.035),
    );
    let tool_color = theme_color(&t, Color::hex(0x2f5e3e), Color::hex(0x6ed7b0));
    let press_bg = theme_color(
        &t,
        Color::hex(0x09090b).alpha(0.055),
        Color::hex(0xffffff).alpha(0.065),
    );

    let (_, resp) = ui
        .container(
            Style::row()
                .w_fill()
                .px(22)
                .py(12)
                .gap(12)
                .items_center(),
        )
        .hover(|s| s.bg(hover_bg))
        .active(|s| s.bg(press_bg))
        .children_with_response(|ui| {
            ui.text(&entry.tool)
                .w(92)
                .mono()
                .text_size(12.5)
                .font_medium()
                .text_color(tool_color)
                .truncate();

            ui.text(&item.table_target)
                .w_fill()
                .mono()
                .text_size(12.5)
                .text_color(t.foreground)
                .truncate();

            ui.text(client_label)
                .w(108)
                .text_size(12.5)
                .text_color(t.muted_foreground)
                .truncate();

            if is_blocked {
                let (label, color) = if entry.status == "denied" {
                    (tr.status_denied, t.warning)
                } else {
                    (tr.status_error, t.danger)
                };
                ui.text(label)
                    .w(124)
                    .text_size(12.5)
                    .font_medium()
                    .text_color(color);
            } else {
                ui.text(lang.fmt_audit_ok_ms(entry.duration_ms))
                    .w(124)
                    .text_size(12.5)
                    .text_color(theme_color(
                        &t,
                        Color::hex(0x37453a),
                        Color::hex(0xc6d3da),
                    ));
            }

            ui.text(&item.clock_time)
                .w(78)
                .text_align(Align::End)
                .mono()
                .text_size(12)
                .text_color(t.muted_foreground);
        });

    if resp.hovered() {
        ui.set_cursor(CursorIcon::Pointer);
    }
    resp.clicked()
}

/// Compact activity row with 36x36 rounded icon badge matching Design Sheet 01-Left.
fn render_compact_activity_row(
    ui: &mut Ui<'_>,
    item: &CachedLogItem,
    now_utc: DateTime<Utc>,
    lang: Language,
) -> bool {
    let t = ui.theme();
    let tr = lang.tr();
    let entry = &item.entry;
    let is_blocked = item.is_blocked;
    let hover_bg = theme_color(
        &t,
        Color::hex(0x09090b).alpha(0.03),
        Color::hex(0xffffff).alpha(0.04),
    );

    let (badge_bg, icon_name, icon_color) = if is_blocked {
        (
            theme_color(&t, Color::hex(0xf6ebde), Color::hex(0x36281b)),
            IconName::Shield,
            t.warning,
        )
    } else {
        let icon = match entry.tool.as_str() {
            "bash" | "powershell" => IconName::Terminal,
            "grep" | "find" => IconName::Search,
            "ls" => IconName::Folder,
            _ => IconName::FileText,
        };
        (
            theme_color(&t, Color::hex(0xecefe7), Color::hex(0x202b32)),
            icon,
            t.muted_foreground,
        )
    };

    let press_bg = theme_color(
        &t,
        Color::hex(0x09090b).alpha(0.055),
        Color::hex(0xffffff).alpha(0.07),
    );

    let (_, resp) = ui
        .container(
            Style::row()
                .w_fill()
                .px(8)
                .py(9)
                .gap(12)
                .rounded(12)
                .justify_between()
                .items_center(),
        )
        .hover(|s| s.bg(hover_bg))
        .active(|s| s.bg(press_bg))
        .children_with_response(|ui| {
            ui.row().gap(12).items_center().w_fill().children(|ui| {
                ui.container(
                    Style::row()
                        .w(36)
                        .h(36)
                        .rounded(11)
                        .bg(badge_bg)
                        .center(),
                )
                .children(|ui| {
                    ui.icon(icon_name).size(16).text_color(icon_color);
                });

                ui.column().gap(3).w_fill().children(|ui| {
                    if is_blocked {
                        let status_word = if entry.status == "denied" {
                            tr.status_denied
                        } else {
                            tr.status_error_short
                        };
                        ui.text(format!("{}  ·  {status_word}", entry.tool))
                            .text_size(13)
                            .font_semibold();
                    } else {
                        ui.text(&entry.tool).text_size(13).font_semibold();
                    }

                    ui.text(&item.target)
                        .mono()
                        .text_size(12)
                        .text_color(t.muted_foreground)
                        .truncate();
                });
            });

            ui.text(lang.fmt_compact_relative_time(item.parsed_utc, &entry.timestamp, now_utc))
                .text_size(12)
                .text_color(t.muted_foreground);
        });

    if resp.hovered() {
        ui.set_cursor(CursorIcon::Pointer);
    }
    resp.clicked()
}

// =========================================================================
// Pure Data Formatting, Brand Derivation & Diff Helpers
// =========================================================================

fn wake_ui(slot: &Arc<Mutex<Option<Waker>>>) {
    if let Ok(guard) = slot.lock()
        && let Some(ref waker) = *guard
    {
        waker.wake();
    }
}

fn expand_tilde_path(raw: &str) -> PathBuf {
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

const fn mod_shortcut_prefix() -> &'static str {
    if cfg!(target_os = "macos") {
        "⌘"
    } else {
        "Ctrl+"
    }
}

fn format_client_display_name(raw_client_id: &str) -> String {
    let lower = raw_client_id.trim().to_lowercase();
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
        let stripped = raw_client_id
            .trim()
            .strip_prefix("waldo-")
            .unwrap_or(raw_client_id.trim());
        let mut chars = stripped.chars();
        match chars.next() {
            Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
            None => "MCP".to_string(),
        }
    }
}

fn client_brand_name(client_id: &str, redirect_uri: &str) -> String {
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

fn client_monogram_char(client_id: &str) -> String {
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

fn format_enabled_tools_two_lines(tools: &[String], lang: Language) -> (String, Option<String>) {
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

/// Extract a clean, human-scannable target string from tool arguments instead of raw JSON noise.
fn extract_log_target(entry: &AuditEntry) -> String {
    let args = &entry.arguments;
    let ws_prefix = args
        .get("workspace")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(|ws| format!("[{}] ", ws.trim()))
        .unwrap_or_default();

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
            let has_non_ws = args
                .as_object()
                .is_some_and(|m| m.keys().any(|k| k != "workspace"));
            if !has_non_ws {
                ".".to_string()
            } else {
                truncate_chars(&args.to_string(), 64)
            }
        }
    };
    format!("{ws_prefix}{base}")
}

/// Format table target matching Design Sheet 01 (`"render_status_view" · src/`).
fn extract_table_log_target(entry: &AuditEntry) -> String {
    let args = &entry.arguments;
    let ws_prefix = args
        .get("workspace")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(|ws| format!("[{}] ", ws.trim()))
        .unwrap_or_default();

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
            let has_non_ws = args
                .as_object()
                .is_some_and(|m| m.keys().any(|k| k != "workspace"));
            if !has_non_ws {
                ".".to_string()
            } else {
                truncate_chars(&args.to_string(), 64)
            }
        }
    };
    format!("{ws_prefix}{base}")
}

/// Compute Unified Diff lines from `edit` tool arguments (`edits: [{ oldText, newText }]`).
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
    use cpui::{Context, Offscreen};
    use serde_json::json;

    #[test]
    fn app_and_tray_icons_render_waldo_logo_with_antialiased_edges() {
        let app_bitmap = waldo_app_icon().expect("embedded PNG app icon decodes");
        assert_eq!(app_bitmap.size(), (256, 256));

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
        // Matches Quaker's exact 48x48 tray superellipse footprint ([2..=45] -> 44x44 span)
        // and ~60% inner isometric plate width ([9..=38]), never touching the superellipse border.
        assert_eq!(
            (min_tile_x, max_tile_x, min_tile_y, max_tile_y),
            (2, 45, 2, 45),
            "tray superellipse footprint must match Quaker 48x48 bounds"
        );
        assert!(
            min_plate_x >= 9 && max_plate_x <= 38,
            "inner isometric plates must keep Quaker's ~60% inset margin: ({min_plate_x}..={max_plate_x})"
        );
        assert!(
            opaque > 1400,
            "superellipse body should fill icon (opaque={opaque})"
        );
        assert!(
            transparent > 200,
            "outer superellipse corners should stay transparent (transparent={transparent})"
        );
        assert!(partial > 60, "expect antialiased superellipse border");
        assert!(frosted_cap > 80, "expect frosted ice-mint top plate");
        assert!(emerald_layers > 80, "expect emerald airlock stack plates");
        assert!(amber_core >= 1, "expect warm amber central security core");
    }

    #[test]
    fn renders_adaptive_control_deck_and_diff_sheet_offscreen() {
        let mut cfg = Config::default();
        cfg.audit.log_file = None;
        cfg.server.allow_unauthenticated = true;

        let mut app = WaldoGuiApp::new(cfg, None, false).expect("gui app init");
        let edit_entry = AuditEntry {
            timestamp: Utc::now().to_rfc3339(),
            session_id: Some("sess-12345678".to_string()),
            client_id: Some("waldo-gemini".to_string()),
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
            tool: "read".to_string(),
            arguments: json!({ "path": ".env.production" }),
            status: "denied".to_string(),
            duration_ms: 0,
            error: Some("Sensitive path blocked".to_string()),
        };

        assert_eq!(extract_edit_diff_lines(&edit_entry).len(), 2);
        app.push_log_entry(blocked_entry);
        app.push_log_entry(edit_entry.clone());
        for idx in 0..8 {
            app.push_log_entry(AuditEntry {
                timestamp: Utc::now().to_rfc3339(),
                session_id: Some("sess-12345678".to_string()),
                client_id: Some("waldo-gemini".to_string()),
                tool: "read".to_string(),
                arguments: json!({ "path": format!("src/module_{idx}.rs") }),
                status: "ok".to_string(),
                duration_ms: 3,
                error: None,
            });
        }
        app.inspect_log_entry(edit_entry);

        let mut settled_dark = waldo_dark_theme();
        settled_dark.motion = 0.0;

        for (width, height) in [(540.0, 820.0), (1080.0, 900.0)] {
            let mut target = Offscreen::new(width, height, 1.0).expect("offscreen surface");
            let mut ctx = Context::new(settled_dark);

            for tab in [
                NavTab::Status,
                NavTab::Workspaces,
                NavTab::Logs,
                NavTab::OAuth,
                NavTab::Settings,
            ] {
                app.active_tab = tab;
                ctx.frame(&mut target, &mut app);
                let snap = target.snapshot();
                let x_start = if width >= WIDE_LAYOUT_BREAKPOINT {
                    (SIDEBAR_WIDTH + 24) as u32
                } else {
                    26
                };
                let x_end = snap.width - 26;
                let upper_body_painted = (120..340)
                    .flat_map(|y| {
                        (x_start..x_end)
                            .map(move |x| snap.pixels[(y * snap.width + x) as usize] & 0x00ff_ffff)
                    })
                    .filter(|&rgb| rgb != 0x171f24)
                    .count();
                let lower_body_painted = (340..780)
                    .flat_map(|y| {
                        (x_start..x_end)
                            .map(move |x| snap.pixels[(y * snap.width + x) as usize] & 0x00ff_ffff)
                    })
                    .filter(|&rgb| rgb != 0x171f24)
                    .count();
                assert!(
                    upper_body_painted > 15_000,
                    "{width}px tab {tab:?} upper cards collapsed (painted={upper_body_painted})"
                );
                if width < WIDE_LAYOUT_BREAKPOINT
                    && (tab != NavTab::Workspaces || app.config.workspaces.len() > 1)
                {
                    assert!(
                        lower_body_painted > 15_000,
                        "{width}px tab {tab:?} lower cards collapsed (painted={lower_body_painted})"
                    );
                }
            }
        }

        app.apply_security_mode(SecurityMode::WorkspaceWrite);
        assert_eq!(app.security.mode(), SecurityMode::WorkspaceWrite);
        assert!(app.registry.is_enabled("edit"));
        assert!(!app.registry.is_enabled("bash"));
    }

    #[test]
    fn focused_consent_adapts_and_preserves_settings_draft() {
        let mut cfg = Config::default();
        cfg.audit.log_file = None;
        cfg.server.allow_unauthenticated = true;
        let mut app = WaldoGuiApp::new(cfg, None, false).expect("gui app init");
        app.active_tab = NavTab::Settings;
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
                redirect_uri: "https://gemini.google.com/oauth/callback".to_string(),
                scope: "mcp".to_string(),
                remaining_secs: 74,
                pre_approved: false,
            }],
            access_tokens: Vec::new(),
            refresh_tokens: Vec::new(),
        }));
        app.last_oauth_snap_at = Some(Instant::now());

        // 1. Compact window auto-opens Focused Airlock; Wide window renders inline Amber Banner + opens Airlock on inspect
        for (width, height, inspect_explicit) in [
            (540.0, 860.0, false),
            (1080.0, 900.0, false),
            (1080.0, 900.0, true),
        ] {
            app.dismissed_consent_nonce = None;
            app.inspecting_consent_nonce =
                inspect_explicit.then(|| "nonce-focused-test".to_string());
            let mut target = Offscreen::new(width, height, 1.0).expect("offscreen surface");
            let mut ctx = Context::new(waldo_dark_theme());
            ctx.frame(&mut target, &mut app);
            let snap = target.snapshot();
            let bg_ref = if !inspect_explicit && width >= WIDE_LAYOUT_BREAKPOINT {
                0x171f24
            } else {
                0x131c18
            };
            let painted = snap
                .pixels
                .iter()
                .filter(|px| (**px & 0x00ff_ffff) != bg_ref)
                .count();
            assert!(
                painted > 30_000,
                "consent view did not paint at {width}px (inspect={inspect_explicit}, painted={painted})"
            );
        }

        app.inspecting_consent_nonce = None;
        app.dismissed_consent_nonce = Some("nonce-focused-test".to_string());
        let mut target = Offscreen::new(540.0, 820.0, 1.0).expect("offscreen surface");
        let mut ctx = Context::new(waldo_dark_theme());
        ctx.frame(&mut target, &mut app);
        assert_eq!(app.active_tab, NavTab::Settings);
        assert_eq!(app.settings_draft.bind, "127.0.0.1:9999");
    }

    #[test]
    fn renders_oauth_and_compact_home_in_light_theme() {
        let mut cfg = Config::default();
        cfg.audit.log_file = None;
        cfg.oauth.enabled = true;
        cfg.oauth.client_id = Some("waldo-gemini".to_string());
        cfg.oauth.public_url = Some("https://waldo.example.com".to_string());

        let svc = OAuthService::new(
            &cfg.oauth,
            Some("secret-1".to_string()),
            "approve-pw".to_string(),
            cfg.security.mode,
            cfg.effective_enabled_tools(),
        );
        svc.register_client(
            "waldo-chatgpt".to_string(),
            Some("secret-2".to_string()),
            None,
        )
        .expect("register client");

        let mut app = WaldoGuiApp::new(cfg, None, false).expect("gui app init");
        app.oauth = Some(svc.clone());
        app.oauth_init_warning = None;
        app.refresh_oauth_snapshot();
        app.is_dark = false;

        let mut light_theme = waldo_light_theme();
        light_theme.motion = 0.0;

        for tab in [NavTab::Status, NavTab::OAuth] {
            app.active_tab = tab;
            let mut target = Offscreen::new(540.0, 880.0, 1.0).expect("offscreen surface");
            let mut ctx = Context::new(light_theme);
            ctx.frame(&mut target, &mut app);
            let snap = target.snapshot();
            let light_cards_painted = (180..760)
                .flat_map(|y| {
                    (28..512)
                        .map(move |x| snap.pixels[(y * snap.width + x) as usize] & 0x00ff_ffff)
                })
                .filter(|&rgb| rgb != 0xf6f7f2)
                .count();
            assert!(
                light_cards_painted > 30_000,
                "{tab:?} cards did not render in light theme (painted={light_cards_painted})"
            );
        }

        assert!(svc.remove_client("waldo-chatgpt"));
        assert_eq!(svc.snapshot().clients.len(), 1);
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
        assert!(
            app.oauth.is_some(),
            "zero-static-secret local-approval OAuth should initialize cleanly"
        );
        assert!(
            app.auth_token.is_none(),
            "OAuth local-approval mode must not auto-generate long-lived static bearer tokens"
        );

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
    fn offscreen_renders_wide_compact_and_consent_views_cleanly() {
        use crate::oauth::{OAuthClientInfo, OAuthTokenInfo};

        let mut cfg = Config::default();
        cfg.audit.log_file = None;
        cfg.server.bind = "127.0.0.1:8787".to_string();
        cfg.security.mode = SecurityMode::WorkspaceWrite;
        cfg.security.require_git_repo_for_write = true;
        cfg.oauth.enabled = true;
        cfg.oauth.public_url = Some("https://waldo.example.com".to_string());
        cfg.oauth.client_id = Some("waldo-gemini".to_string());

        let mut app = WaldoGuiApp::new(cfg, None, false).expect("init app");
        app.server_status = ServerStatus::Running {
            started_at: Utc::now() - chrono::Duration::seconds(2 * 3600 + 18 * 60),
        };
        let _ = app.sessions.create_session();

        app.oauth_snapshot = Some(Arc::new(OAuthSnapshot {
            public_url: Some("https://waldo.example.com".to_string()),
            allow_dynamic_registration: false,
            allowed_redirect_uris: Vec::new(),
            access_token_ttl_secs: 3600,
            refresh_token_ttl_secs: 604800,
            clients: vec![
                OAuthClientInfo {
                    client_id: "waldo-gemini".to_string(),
                    has_secret: false,
                    is_dynamic: false,
                    redirect_uris: None,
                    created_at: Utc::now(),
                },
                OAuthClientInfo {
                    client_id: "waldo-chatgpt".to_string(),
                    has_secret: false,
                    is_dynamic: false,
                    redirect_uris: None,
                    created_at: Utc::now(),
                },
            ],
            pending_consents: vec![OAuthPendingInfo {
                nonce: "preview-nonce".to_string(),
                pairing_code: "K7M-9P2".to_string(),
                client_id: "waldo-gemini".to_string(),
                redirect_uri: "https://gemini.google.com/oauth/callback".to_string(),
                scope: "mcp:tools".to_string(),
                remaining_secs: 74,
                pre_approved: false,
            }],
            access_tokens: vec![OAuthTokenInfo {
                token: "t1".to_string(),
                token_preview: "t1...".to_string(),
                client_id: "waldo-gemini".to_string(),
                scope: "mcp:tools".to_string(),
                resource: None,
                remaining_secs: 48 * 60,
                created_at: Utc::now(),
            }],
            refresh_tokens: Vec::new(),
        }));
        app.last_oauth_snap_at = Some(Instant::now());

        app.push_log_entry(AuditEntry {
            timestamp: Utc::now().to_rfc3339(),
            session_id: Some("s1".to_string()),
            client_id: Some("waldo-gemini".to_string()),
            tool: "edit".to_string(),
            arguments: json!({ "path": "src/gui.rs" }),
            status: "ok".to_string(),
            duration_ms: 4,
            error: None,
        });

        // 1. Wide Dark Console + sub-tabs
        let mut t1 = Offscreen::new(1024.0, 947.0, 1.0).expect("wide offscreen");
        let mut c1 = Context::new(waldo_dark_theme());
        for tab in [
            NavTab::Status,
            NavTab::Workspaces,
            NavTab::Logs,
            NavTab::OAuth,
            NavTab::Settings,
        ] {
            app.active_tab = tab;
            c1.frame(&mut t1, &mut app);
        }
        app.active_tab = NavTab::Status;
        let s1 = t1.snapshot();
        assert_eq!((s1.width, s1.height), (1024, 947));

        // 2. Focused OAuth Consent Airlock
        let mut t2 = Offscreen::new(540.0, 960.0, 1.0).expect("consent offscreen");
        let mut c2 = Context::new(waldo_dark_theme());
        c2.frame(&mut t2, &mut app);
        let s2 = t2.snapshot();
        assert_eq!((s2.width, s2.height), (540, 960));

        // 3. Compact Light Home + sub-tabs
        let mut snap_no_pending = (**app.oauth_snapshot.as_ref().expect("snap")).clone();
        snap_no_pending.pending_consents.clear();
        app.oauth_snapshot = Some(Arc::new(snap_no_pending));
        app.is_dark = false;
        let mut t3 = Offscreen::new(540.0, 980.0, 1.0).expect("compact offscreen");
        let mut c3 = Context::new(waldo_light_theme());
        for tab in [
            NavTab::Status,
            NavTab::Workspaces,
            NavTab::Logs,
            NavTab::OAuth,
            NavTab::Settings,
        ] {
            app.active_tab = tab;
            c3.frame(&mut t3, &mut app);
        }
        let s3 = t3.snapshot();
        assert_eq!((s3.width, s3.height), (540, 980));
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

        // Simulate full application restart from persisted waldo.toml + secrets.json
        let reloaded_cfg = Config::load_from_file(&cfg_path).expect("reload waldo.toml");
        assert!(reloaded_cfg.oauth.client_id.is_none());
        let restarted =
            WaldoGuiApp::new(reloaded_cfg, Some(cfg_path), false).expect("restart gui");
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
        use crate::config::{DEFAULT_WINDOW_HEIGHT, DEFAULT_WINDOW_WIDTH};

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

        // Simulate user dragging window to 1240 x 720 and closing
        let mut target = Offscreen::new(1240.0, 720.0, 1.0).expect("offscreen");
        let mut ctx = Context::new(waldo_dark_theme());
        ctx.frame(&mut target, &mut app);
        assert_eq!(
            (app.ui_state.window_width, app.ui_state.window_height),
            (1240, 720)
        );
        drop(app); // Drop flushes pending debounced ui.json write immediately

        let reopened = WaldoGuiApp::new(cfg, Some(cfg_path), false).expect("reopen");
        assert_eq!(
            (reopened.ui_state.window_width, reopened.ui_state.window_height),
            (1240, 720)
        );
    }

    #[test]
    fn unified_window_controls_and_frame_border_render_across_all_modes() {
        let mut cfg = Config::default();
        cfg.audit.log_file = None;
        cfg.server.bind = "127.0.0.1:8787".to_string();
        cfg.security.mode = SecurityMode::WorkspaceWrite;
        cfg.oauth.enabled = true;
        cfg.oauth.public_url = Some("https://waldo.example.com".to_string());

        let mut app = WaldoGuiApp::new(cfg, None, false).expect("init app");
        app.server_status = ServerStatus::Running {
            started_at: Utc::now() - chrono::Duration::seconds(42 * 60),
        };
        let _ = app.sessions.create_session();

        let count_glyph_pixels =
            |snap: &cpui::Snapshot, bg_rgb: u32, y0: u32, y1: u32| -> [usize; 3] {
                // Right edge has 1px frame border + 8px padding; 3 buttons of 34px width with 2px gap:
                // Close:    [w - 9 - 34 .. w - 9]
                // Maximize: [w - 9 - 34 - 2 - 34 .. w - 9 - 36]
                // Minimize: [w - 9 - 34 - 2 - 34 - 2 - 34 .. w - 9 - 72]
                let w = snap.width;
                let ranges = [
                    (w - 9 - 106, w - 9 - 72),
                    (w - 9 - 70, w - 9 - 36),
                    (w - 9 - 34, w - 9),
                ];
                ranges.map(|(x0, x1)| {
                    (y0..y1)
                        .flat_map(|y| {
                            (x0..x1).map(move |x| snap.pixels[(y * w + x) as usize] & 0x00ff_ffff)
                        })
                        .filter(|&rgb| rgb != bg_rgb)
                        .count()
                })
            };

        // 1. Wide Dark Console (1060 x 680)
        let mut wide_target = Offscreen::new(1060.0, 680.0, 1.0).expect("wide offscreen");
        let mut dark_ctx = Context::new(waldo_dark_theme());
        app.active_tab = NavTab::Status;
        dark_ctx.frame(&mut wide_target, &mut app);
        let wide_snap = wide_target.snapshot();
        assert_eq!(wide_snap.pixels[530] & 0x00ff_ffff, 0x27333c);
        let wide_btns = count_glyph_pixels(wide_snap, 0x171f24, 8, 37);
        assert!(
            wide_btns.iter().all(|&n| n >= 10),
            "wide window control glyphs missing: {wide_btns:?}"
        );

        // 2. Compact Light Home (480 x 680)
        app.is_dark = false;
        let mut compact_target = Offscreen::new(480.0, 680.0, 1.0).expect("compact offscreen");
        let mut light_ctx = Context::new(waldo_light_theme());
        light_ctx.frame(&mut compact_target, &mut app);
        let compact_snap = compact_target.snapshot();
        assert_eq!(compact_snap.pixels[240] & 0x00ff_ffff, 0xd9dfd4);
        let compact_btns = count_glyph_pixels(compact_snap, 0xf6f7f2, 10, 41);
        assert!(
            compact_btns.iter().all(|&n| n >= 10),
            "compact window control glyphs missing: {compact_btns:?}"
        );

        // 3. Focused OAuth Pairing Airlock (520 x 700)
        app.is_dark = true;
        app.oauth_snapshot = Some(Arc::new(OAuthSnapshot {
            public_url: Some("https://waldo.example.com".to_string()),
            allow_dynamic_registration: false,
            allowed_redirect_uris: Vec::new(),
            access_token_ttl_secs: 3600,
            refresh_token_ttl_secs: 604800,
            clients: Vec::new(),
            pending_consents: vec![OAuthPendingInfo {
                nonce: "airlock-win-ctrl".to_string(),
                pairing_code: "K7M-9P2".to_string(),
                client_id: "waldo-gemini".to_string(),
                redirect_uri: "https://gemini.google.com/oauth/callback".to_string(),
                scope: "mcp".to_string(),
                remaining_secs: 74,
                pre_approved: false,
            }],
            access_tokens: Vec::new(),
            refresh_tokens: Vec::new(),
        }));
        app.last_oauth_snap_at = Some(Instant::now());
        let mut airlock_target = Offscreen::new(520.0, 700.0, 1.0).expect("airlock offscreen");
        let mut airlock_ctx = Context::new(waldo_dark_theme());
        airlock_ctx.frame(&mut airlock_target, &mut app);
        let airlock_snap = airlock_target.snapshot();
        assert_eq!(airlock_snap.pixels[260] & 0x00ff_ffff, 0x283c31);
        let airlock_btns = count_glyph_pixels(airlock_snap, 0x131c18, 8, 37);
        assert!(
            airlock_btns.iter().all(|&n| n >= 10),
            "airlock window control glyphs missing: {airlock_btns:?}"
        );
    }

    #[test]
    fn window_rounded_corners_keep_outer_pixels_transparent_with_antialiased_arc() {
        let mut cfg = Config::default();
        cfg.audit.log_file = None;
        cfg.server.bind = "127.0.0.1:8787".to_string();
        cfg.security.mode = SecurityMode::WorkspaceWrite;
        cfg.oauth.enabled = true;
        cfg.oauth.public_url = Some("https://waldo.example.com".to_string());

        let mut app = WaldoGuiApp::new(cfg, None, false).expect("init app");
        app.server_status = ServerStatus::Running {
            started_at: Utc::now() - chrono::Duration::seconds(18 * 60),
        };

        let assert_rounded_silhouette = |snap: &cpui::Snapshot, label: &str| {
            let (w, h) = (snap.width, snap.height);
            let alpha_at = |x: u32, y: u32| -> u32 { snap.pixels[(y * w + x) as usize] >> 24 };

            // All 4 outer corner pixels (and a 3x3 triangle at each extreme corner) must be 100% transparent.
            for &(cx, cy) in &[(0, 0), (w - 1, 0), (0, h - 1), (w - 1, h - 1)] {
                assert_eq!(
                    alpha_at(cx, cy),
                    0,
                    "{label}: corner ({cx}, {cy}) expected alpha 0, got {}",
                    alpha_at(cx, cy)
                );
            }
            assert_eq!(alpha_at(2, 2), 0, "{label}: top-left outer arc should be transparent");
            assert_eq!(
                alpha_at(w - 3, 2),
                0,
                "{label}: top-right outer arc should be transparent"
            );
            assert_eq!(
                alpha_at(2, h - 3),
                0,
                "{label}: bottom-left outer arc should be transparent"
            );
            assert_eq!(
                alpha_at(w - 3, h - 3),
                0,
                "{label}: bottom-right outer arc should be transparent"
            );

            // Interior pixels (including inside the rounded corners and window center) must be 100% opaque.
            assert_eq!(alpha_at(w / 2, h / 2), 0xff, "{label}: center must be opaque");
            assert_eq!(alpha_at(w / 2, 0), 0xff, "{label}: top border center must be opaque");
            assert_eq!(
                alpha_at(w / 2, h - 1),
                0xff,
                "{label}: bottom border center must be opaque"
            );
            assert_eq!(alpha_at(24, 24), 0xff, "{label}: inner top-left must be opaque");

            // Antialiased diagonal scan across top-left corner (scale=2.0, R=28px physical -> 45° arc near ~8.2px)
            let has_smooth_aa = (4..14).any(|d| {
                let a = alpha_at(d, d);
                a > 0 && a < 0xff
            });
            assert!(
                has_smooth_aa,
                "{label}: expected antialiased partial-alpha pixels along corner arc"
            );
        };

        // 1. Wide Dark Console (HiDPI 2.0x transparent target)
        let mut wide_target =
            Offscreen::new_transparent(1060.0, 680.0, 2.0).expect("wide transparent");
        let mut dark_ctx = Context::new(waldo_dark_theme());
        dark_ctx.frame(&mut wide_target, &mut app);
        assert_rounded_silhouette(wide_target.snapshot(), "wide_dark");

        // 2. Compact Light Home (HiDPI 2.0x transparent target)
        app.is_dark = false;
        let mut compact_target =
            Offscreen::new_transparent(480.0, 680.0, 2.0).expect("compact transparent");
        let mut light_ctx = Context::new(waldo_light_theme());
        light_ctx.frame(&mut compact_target, &mut app);
        assert_rounded_silhouette(compact_target.snapshot(), "compact_light");

        // 3. Focused OAuth Pairing Airlock (HiDPI 2.0x transparent target)
        app.is_dark = true;
        app.oauth_snapshot = Some(Arc::new(OAuthSnapshot {
            public_url: Some("https://waldo.example.com".to_string()),
            allow_dynamic_registration: false,
            allowed_redirect_uris: Vec::new(),
            access_token_ttl_secs: 3600,
            refresh_token_ttl_secs: 604800,
            clients: Vec::new(),
            pending_consents: vec![OAuthPendingInfo {
                nonce: "rounded-corner-airlock".to_string(),
                pairing_code: "R8N-4D2".to_string(),
                client_id: "waldo-gemini".to_string(),
                redirect_uri: "https://gemini.google.com/oauth/callback".to_string(),
                scope: "mcp".to_string(),
                remaining_secs: 88,
                pre_approved: false,
            }],
            access_tokens: Vec::new(),
            refresh_tokens: Vec::new(),
        }));
        app.last_oauth_snap_at = Some(Instant::now());
        let mut airlock_target =
            Offscreen::new_transparent(520.0, 700.0, 2.0).expect("airlock transparent");
        let mut airlock_ctx = Context::new(waldo_dark_theme());
        airlock_ctx.frame(&mut airlock_target, &mut app);
        assert_rounded_silhouette(airlock_target.snapshot(), "focused_airlock");
    }

    #[test]
    fn motion_system_animates_sidebar_glide_segmented_pills_and_tab_transitions_cleanly() {
        let mut cfg = Config::default();
        cfg.audit.log_file = None;
        cfg.server.bind = "127.0.0.1:8787".to_string();
        cfg.security.mode = SecurityMode::ReadOnly;
        cfg.oauth.enabled = true;
        cfg.oauth.public_url = Some("https://waldo.example.com".to_string());

        let mut app = WaldoGuiApp::new(cfg, None, false).expect("init app");
        app.server_status = ServerStatus::Running {
            started_at: Utc::now() - chrono::Duration::seconds(90),
        };

        let mut wide_target =
            Offscreen::new_transparent(1060.0, 680.0, 1.0).expect("wide offscreen");
        let mut ctx = Context::new(waldo_dark_theme());

        // Frame 1: Initial settled Overview frame
        ctx.frame(&mut wide_target, &mut app);

        // Trigger Copy feedback + Security mode segmented glide + Sidebar tab glide
        app.endpoint_copied_at = Some(Instant::now());
        app.config.security.mode = SecurityMode::WorkspaceWrite;
        std::thread::sleep(Duration::from_millis(16));
        let out_mode = ctx.frame(&mut wide_target, &mut app);
        assert!(
            out_mode.damaged > 0.0,
            "security mode & copy morph must repaint intermediate animated frame"
        );

        // Navigate across tabs (Status -> Logs -> Settings -> Status) exercising directional PageTransition
        for next_tab in [NavTab::Logs, NavTab::Settings, NavTab::Status] {
            app.active_tab = next_tab;
            if next_tab == NavTab::Logs {
                app.log_filter = LogFilter::Blocked;
            }
            std::thread::sleep(Duration::from_millis(16));
            let out_tab = ctx.frame(&mut wide_target, &mut app);
            assert!(out_tab.damaged > 0.0, "tab transition should animate");
        }

        // Outer rounded corners stay 100% transparent even mid-animation
        let snap = wide_target.snapshot();
        assert_eq!(snap.pixels[0] >> 24, 0);
        assert_eq!(snap.pixels[(snap.width - 1) as usize] >> 24, 0);
    }

    #[test]
    fn theme_toggle_fades_monotonically_without_background_flicker() {
        let mut cfg = Config::default();
        cfg.audit.log_file = None;
        cfg.server.bind = "127.0.0.1:8787".to_string();
        cfg.security.mode = SecurityMode::WorkspaceWrite;
        cfg.oauth.enabled = true;
        cfg.oauth.public_url = Some("https://waldo.example.com".to_string());

        let mut app = WaldoGuiApp::new(cfg, None, false).expect("init app");
        app.is_dark = true;
        app.server_status = ServerStatus::Running {
            started_at: Utc::now() - chrono::Duration::seconds(120),
        };

        let mut target =
            Offscreen::new_transparent(1060.0, 680.0, 1.0).expect("transparent offscreen");
        let mut ctx = Context::new(waldo_dark_theme());
        ctx.set_themes(waldo_light_theme(), waldo_dark_theme());
        ctx.set_appearance(Appearance::Dark);

        // Sample 6 distinct window regions:
        // 0: main canvas background, 1: left sidebar background, 2: top chrome bar,
        // 3: hero card surface, 4: secondary surface card, 5: 1px outer rounded frame border
        let sample_points: [(u32, u32); 6] = [
            (230, 660),
            (30, 320),
            (500, 22),
            (350, 130),
            (350, 360),
            (530, 0),
        ];
        let sample_luma = |snap: &cpui::Snapshot| -> [i32; 6] {
            let w = snap.width;
            sample_points.map(|(x, y)| {
                let px = snap.pixels[(y * w + x) as usize];
                let r = ((px >> 16) & 0xff) as i32;
                let g = ((px >> 8) & 0xff) as i32;
                let b = (px & 0xff) as i32;
                r + g + b
            })
        };

        // Initial settled dark frame
        ctx.frame(&mut target, &mut app);
        let mut prev = sample_luma(target.snapshot());

        // 1. Dark -> Light transition: every sampled surface must brighten monotonically (zero dark flash back)
        app.is_dark = false;
        ctx.set_appearance(Appearance::Light);
        let mut mid_frames_seen = 0usize;
        for step in 0..28 {
            std::thread::sleep(Duration::from_millis(14));
            ctx.frame(&mut target, &mut app);
            let curr = sample_luma(target.snapshot());
            if curr[0] > prev[0] {
                mid_frames_seen += 1;
            }
            for (region, (&p, &c)) in prev.iter().zip(curr.iter()).enumerate() {
                assert!(
                    c + 2 >= p,
                    "Dark->Light flicker/reversal at step {step} region {region}: prev_rgb_sum={p}, curr_rgb_sum={c}"
                );
            }
            prev = curr;
        }
        assert!(mid_frames_seen >= 4, "expected smooth multi-frame Dark->Light fade");

        // 2. Light -> Dark transition: every sampled surface must darken monotonically (zero white flash back)
        app.is_dark = true;
        ctx.set_appearance(Appearance::Dark);
        mid_frames_seen = 0;
        for step in 0..28 {
            std::thread::sleep(Duration::from_millis(14));
            ctx.frame(&mut target, &mut app);
            let curr = sample_luma(target.snapshot());
            if curr[0] < prev[0] {
                mid_frames_seen += 1;
            }
            for (region, (&p, &c)) in prev.iter().zip(curr.iter()).enumerate() {
                assert!(
                    c <= p + 2,
                    "Light->Dark flicker/reversal at step {step} region {region}: prev_rgb_sum={p}, curr_rgb_sum={c}"
                );
            }
            prev = curr;
        }
        assert!(mid_frames_seen >= 4, "expected smooth multi-frame Light->Dark fade");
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

        // Trigger unready-auth error banner + open log detail cache in Chinese first
        app.auth_token = None;
        app.start_server();
        assert!(
            matches!(&app.server_status, ServerStatus::Error(msg) if msg.contains("鉴权")),
            "expected Chinese auth error, got {:?}",
            app.server_status
        );
        app.inspect_log_entry(AuditEntry {
            timestamp: Utc::now().to_rfc3339(),
            session_id: Some("sess-i18n".to_string()),
            client_id: Some("waldo-gemini".to_string()),
            tool: "edit".to_string(),
            arguments: json!({ "path": "src/i18n.rs" }),
            status: "denied".to_string(),
            duration_ms: 5,
            error: None,
        });
        assert!(
            app.inspected_log
                .as_ref()
                .expect("inspected log")
                .description
                .contains("耗时 5 ms")
        );

        let mut wide_target =
            Offscreen::new_transparent(1060.0, 680.0, 1.0).expect("wide offscreen");
        let mut ctx = Context::new(waldo_dark_theme());
        ctx.set_themes(waldo_light_theme(), waldo_dark_theme());
        ctx.set_locale(Language::ZhCn.cpui_locale());

        ctx.frame(&mut wide_target, &mut app);
        let zh_pixels = wide_target.snapshot().pixels.clone();

        // Dispatch GuiAction::ToggleLanguage via a minimal driver or direct switch + persist
        app.language = Language::EnUs;
        app.ui_state.language = Language::EnUs;
        ctx.set_locale(Language::EnUs.cpui_locale());
        if let Some(prev) = app.inspected_log.take() {
            app.inspected_log = Some(InspectedLogCache::from_entry(prev.entry, Language::EnUs));
        }
        if app.server_error_is_auth_unready {
            app.server_status = ServerStatus::Error(
                Language::EnUs.fmt_oauth_not_ready_error(app.oauth_init_warning.as_deref()),
            );
        }
        app.flush_ui_state();

        assert!(
            matches!(&app.server_status, ServerStatus::Error(msg) if msg.contains("Authentication")),
            "expected live-translated English auth error, got {:?}",
            app.server_status
        );
        let en_log = app.inspected_log.as_ref().expect("inspected log");
        assert!(en_log.description.contains("Duration 5 ms"));
        assert!(en_log.error_reason.contains("blocked by security guardrails"));

        // Render all 5 tabs in Wide English + Compact English + Focused Airlock English
        for tab in [
            NavTab::Status,
            NavTab::Workspaces,
            NavTab::Logs,
            NavTab::OAuth,
            NavTab::Settings,
        ] {
            app.active_tab = tab;
            ctx.frame(&mut wide_target, &mut app);
        }
        app.active_tab = NavTab::Status;
        ctx.frame(&mut wide_target, &mut app);
        let en_pixels = wide_target.snapshot().pixels.clone();
        assert_ne!(
            zh_pixels, en_pixels,
            "English UI render must differ visually from Chinese UI render"
        );

        let mut compact_target =
            Offscreen::new_transparent(480.0, 760.0, 1.0).expect("compact offscreen");
        for tab in [
            NavTab::Status,
            NavTab::Workspaces,
            NavTab::Logs,
            NavTab::OAuth,
            NavTab::Settings,
        ] {
            app.active_tab = tab;
            ctx.frame(&mut compact_target, &mut app);
        }

        // Verify persisted ui.json restores English across restarts
        drop(app);
        let reopened = WaldoGuiApp::new(cfg, Some(cfg_path), false).expect("reopen app");
        assert_eq!(reopened.language, Language::EnUs);
    }

    #[test]
    fn oauth_new_client_modal_fills_panel_symmetrically_and_preserves_rounded_window_corners() {
        struct OpenNewClientModalWrapper {
            inner: WaldoGuiApp,
            trigger_open: bool,
        }
        impl App for OpenNewClientModalWrapper {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                if self.trigger_open {
                    self.trigger_open = false;
                    ui.open_dialog("oauth_new_client");
                }
                self.inner.ui(ui);
            }
        }

        let mut cfg = Config::default();
        cfg.audit.log_file = None;
        cfg.oauth.enabled = true;
        cfg.oauth.client_id = Some("waldo-gemini".to_string());
        cfg.server.allow_unauthenticated = true;

        let inner = WaldoGuiApp::new(cfg, None, false).expect("init app");
        let mut wrapper = OpenNewClientModalWrapper {
            inner,
            trigger_open: true,
        };
        wrapper.inner.active_tab = NavTab::OAuth;

        let mut target =
            Offscreen::new_transparent(1060.0, 680.0, 1.0).expect("transparent offscreen");
        let mut ctx = Context::new(waldo_dark_theme());

        // Render settled open modal in both PKCE mode and compatibility Client Secret mode
        for use_secret in [false, true] {
            wrapper.inner.new_client_form.use_client_secret = use_secret;
            for _ in 0..14 {
                std::thread::sleep(Duration::from_millis(16));
                ctx.frame(&mut target, &mut wrapper);
            }
            let snap = target.snapshot();
            // Window outer rounded corners must remain 100% transparent even with modal scrim open
            assert_eq!(snap.pixels[0] >> 24, 0);
            assert_eq!(snap.pixels[(snap.width - 1) as usize] >> 24, 0);
            assert_eq!(
                snap.pixels[((snap.height - 1) * snap.width) as usize] >> 24,
                0
            );
            assert_eq!(
                snap.pixels[(snap.height * snap.width - 1) as usize] >> 24,
                0
            );

            // Centered 512px modal spans [x = 274 .. 786]: both left inner half (310..420)
            // and right inner half (640..750) must contain rendered input/toggle/button borders & glyphs
            let count_non_panel = |x0: u32, x1: u32| -> usize {
                let panel_rgb = 0x1a2228;
                (220..480)
                    .flat_map(|y| {
                        (x0..x1).map(move |x| snap.pixels[(y * snap.width + x) as usize] & 0x00ff_ffff)
                    })
                    .filter(|&rgb| rgb != panel_rgb)
                    .count()
            };
            let left_content = count_non_panel(305, 425);
            let right_content = count_non_panel(635, 755);
            assert!(
                left_content > 1200 && right_content > 1200,
                "modal content should span full 512px panel symmetrically (left={left_content}, right={right_content})"
            );
        }
    }

    #[test]
    fn clicking_dead_center_on_close_maximize_minimize_and_vector_icons_fires_on_first_click() {
        let mut cfg = Config::default();
        cfg.audit.log_file = None;
        cfg.server.allow_unauthenticated = true;

        let mut app = WaldoGuiApp::new(cfg, None, false).expect("init app");
        let mut target =
            Offscreen::new_transparent(1060.0, 680.0, 1.0).expect("transparent offscreen");
        let mut ctx = Context::new(waldo_dark_theme());

        // Initial layout frame
        ctx.frame(&mut target, &mut app);

        let click_at = |ctx: &mut Context,
                        target: &mut Offscreen,
                        app: &mut WaldoGuiApp,
                        pt: (f32, f32)| {
            ctx.input.pointer = Some(pt);
            ctx.frame(target, app);
            ctx.input.pointer = Some(pt);
            ctx.input.pressed = true;
            ctx.input.down = true;
            ctx.frame(target, app);
            ctx.input.pointer = Some(pt);
            ctx.input.pressed = false;
            ctx.input.released = true;
            ctx.input.down = false;
            ctx.frame(target, app)
        };

        // 1. Wide Console (1060px, 44px top bar + 1px border -> center Y = 23.0):
        //    Close button spans [1060 - 9 - 34 .. 1060 - 9] = [1017 .. 1051], center = (1034.0, 23.0)
        //    Maximize button spans [981 .. 1015], center = (998.0, 23.0)
        //    Minimize button spans [945 .. 979], center = (962.0, 23.0)
        let out_close = click_at(&mut ctx, &mut target, &mut app, (1034.0, 23.0));
        assert!(
            out_close.request_close,
            "first click dead-center on Wide Close `✕` glyph must trigger request_close"
        );
        let out_max = click_at(&mut ctx, &mut target, &mut app, (998.0, 23.0));
        assert_eq!(
            out_max.window_maximized,
            Some(true),
            "first click dead-center on Wide Maximize `□` glyph must trigger window_maximized"
        );
        let out_min = click_at(&mut ctx, &mut target, &mut app, (962.0, 23.0));
        assert!(
            out_min.minimize_window,
            "first click dead-center on Wide Minimize `—` glyph must trigger minimize_window"
        );

        // 2. Sidebar items (`工作区` folders icon + custom vector canvas icons for `活动记录` & `访问与授权`)
        //    must pass clicks directly through to their parent navigation item on first click!
        assert_eq!(app.active_tab, NavTab::Status);
        let _ = click_at(&mut ctx, &mut target, &mut app, (37.0, 161.0));
        assert_eq!(
            app.active_tab,
            NavTab::Workspaces,
            "clicking `工作区` sidebar item must switch to Workspaces tab on first click"
        );
        let _ = click_at(&mut ctx, &mut target, &mut app, (37.0, 207.0));
        assert_eq!(
            app.active_tab,
            NavTab::Logs,
            "clicking directly on `活动记录` vector pulse glyph must switch tab on first click"
        );
        let _ = click_at(&mut ctx, &mut target, &mut app, (37.0, 253.0));
        assert_eq!(
            app.active_tab,
            NavTab::OAuth,
            "clicking directly on `访问与授权` vector key glyph must switch tab on first click"
        );

        // 3. Compact window (480px, 50px top bar + 1px border -> center Y = 26.0):
        //    Close button spans [480 - 9 - 34 .. 480 - 9] = [437 .. 471], center = (454.0, 26.0)
        let mut compact_target =
            Offscreen::new_transparent(480.0, 680.0, 1.0).expect("compact offscreen");
        let mut compact_ctx = Context::new(waldo_light_theme());
        compact_ctx.frame(&mut compact_target, &mut app);
        let out_compact_close =
            click_at(&mut compact_ctx, &mut compact_target, &mut app, (454.0, 26.0));
        assert!(
            out_compact_close.request_close,
            "first click dead-center on Compact Close `✕` glyph must trigger request_close"
        );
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
        cfg.security.allowed_roots = vec![dir_waldo.clone()];
        cfg.audit.log_file = None;
        cfg.save_to_file(&cfg_path).expect("save config");

        let mut app = WaldoGuiApp::new(cfg, Some(cfg_path.clone()), false).expect("init app");
        app.oauth
            .as_ref()
            .unwrap()
            .register_client("waldo-chatgpt".to_string(), None, None)
            .unwrap();
        app.refresh_oauth_snapshot();

        // Initial workspace auto-populated with last folder name `Waldo`
        assert_eq!(app.config.workspaces.len(), 1);
        assert_eq!(app.config.workspaces[0].alias, "Waldo");
        assert_eq!(app.config.workspaces[0].id, "waldo");
        assert_eq!(app.config.workspaces[0].mode, SecurityMode::Full);

        // 1. Add second workspace with blank alias -> defaults to last folder name `Quaker`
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
        assert_eq!(app.config.workspaces.len(), 2);
        assert_eq!(app.config.workspaces[1].id, "quaker");
        assert_eq!(app.config.workspaces[1].mode, SecurityMode::ReadOnly);

        // Duplicate directory detection rejects adding `Quaker` twice
        app.workspace_form = WorkspaceEditorForm {
            editing_id: None,
            path_input: dir_quaker.display().to_string(),
            alias_input: "Dup".to_string(),
            mode: SecurityMode::ReadOnly,
            require_git_repo_for_write: true,
            error: None,
        };
        assert!(app.add_or_update_workspace_from_form().is_err());

        // 2. Add third workspace with custom alias
        app.workspace_form = WorkspaceEditorForm {
            editing_id: None,
            path_input: dir_web.display().to_string(),
            alias_input: "Portal Web".to_string(),
            mode: SecurityMode::WorkspaceWrite,
            require_git_repo_for_write: false,
            error: None,
        };
        let (portal_alias, _) = app
            .add_or_update_workspace_from_form()
            .expect("add Portal Web");
        assert_eq!(portal_alias, "Portal Web");
        assert_eq!(app.config.workspaces.len(), 3);

        // 3. Assign `waldo-chatgpt` to ONLY `quaker` (uncheck `waldo` and `portal-web`)
        app.toggle_client_workspace_access("waldo-chatgpt", "waldo")
            .expect("uncheck waldo");
        app.toggle_client_workspace_access("waldo-chatgpt", "portal-web")
            .expect("uncheck portal-web");
        assert_eq!(
            app.config.client_workspaces.get("waldo-chatgpt"),
            Some(&vec!["quaker".to_string()])
        );
        // Guardrail: cannot remove the very last accessible workspace from a client
        assert!(
            app.toggle_client_workspace_access("waldo-chatgpt", "quaker")
                .is_err(),
            "must prevent leaving a client with 0 workspaces"
        );

        // 4. Offscreen render Workspaces & OAuth views (including multi-workspace chips & audit prefix)
        app.push_log_entry(AuditEntry {
            timestamp: Utc::now().to_rfc3339(),
            session_id: Some("sess-ws".to_string()),
            client_id: Some("waldo-gemini".to_string()),
            tool: "read".to_string(),
            arguments: json!({ "workspace": "Quaker", "path": "Cargo.toml" }),
            status: "ok".to_string(),
            duration_ms: 2,
            error: None,
        });
        assert_eq!(app.logs[0].target, "[Quaker] Cargo.toml");

        let mut wide_target =
            Offscreen::new_transparent(1080.0, 820.0, 1.0).expect("wide offscreen");
        let mut ctx = Context::new(waldo_dark_theme());
        for tab in [NavTab::Status, NavTab::Workspaces, NavTab::OAuth] {
            app.active_tab = tab;
            ctx.frame(&mut wide_target, &mut app);
        }

        // 5. Verify waldo.toml persistence round-trip
        let reloaded = Config::load_from_file(&cfg_path).expect("reload waldo.toml");
        assert_eq!(reloaded.workspaces.len(), 3);
        assert_eq!(reloaded.workspaces[0].alias, "Waldo");
        assert_eq!(reloaded.workspaces[0].mode, SecurityMode::Full);
        assert_eq!(reloaded.workspaces[1].alias, "Quaker");
        assert_eq!(reloaded.workspaces[1].mode, SecurityMode::ReadOnly);
        assert_eq!(reloaded.workspaces[2].alias, "Portal Web");
        assert_eq!(reloaded.workspaces[2].mode, SecurityMode::WorkspaceWrite);
        assert!(!reloaded.workspaces[2].require_git_repo_for_write);
        assert_eq!(
            reloaded.client_workspaces.get("waldo-chatgpt"),
            Some(&vec!["quaker".to_string()])
        );
    }

    fn write_snapshot_png(snap: &cpui::Snapshot, out_path: &std::path::Path, is_premultiplied: bool) {
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent).expect("create screenshot dir");
        }
        let mut rgba = Vec::with_capacity((snap.width as usize) * (snap.height as usize) * 4);
        for &px in &snap.pixels {
            let a = ((px >> 24) & 0xff) as u8;
            let r = ((px >> 16) & 0xff) as u8;
            let g = ((px >> 8) & 0xff) as u8;
            let b = (px & 0xff) as u8;
            if a == 0 {
                rgba.extend_from_slice(&[0, 0, 0, 0]);
            } else if a == 255 || !is_premultiplied {
                rgba.extend_from_slice(&[r, g, b, a]);
            } else {
                let au = a as u32;
                let ur = ((r as u32 * 255 + au / 2) / au).min(255) as u8;
                let ug = ((g as u32 * 255 + au / 2) / au).min(255) as u8;
                let ub = ((b as u32 * 255 + au / 2) / au).min(255) as u8;
                rgba.extend_from_slice(&[ur, ug, ub, a]);
            }
        }
        let file = std::fs::File::create(out_path).expect("create png");
        let w = std::io::BufWriter::new(file);
        let mut encoder = png::Encoder::new(w, snap.width, snap.height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::High);
        let mut writer = encoder.write_header().expect("png header");
        writer.write_image_data(&rgba).expect("write png pixels");
    }

    #[test]
    #[ignore]
    fn generate_readme_screenshots() {
        use crate::oauth::{OAuthClientInfo, OAuthTokenInfo};

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let ws1 = tmp.path().join("Waldo");
        let ws2 = tmp.path().join("Quaker");
        let ws3 = tmp.path().join("Notes");
        for d in [&ws1, &ws2, &ws3] {
            std::fs::create_dir_all(d.join(".git")).unwrap();
        }

        let mut used = HashSet::new();
        let mut cfg = Config::default();
        cfg.audit.log_file = None;
        cfg.server.bind = "127.0.0.1:8787".to_string();
        cfg.oauth.enabled = true;
        cfg.oauth.public_url = Some("https://waldo.example.com".to_string());
        cfg.oauth.client_id = Some("waldo-gemini".to_string());
        cfg.workspaces = vec![
            WorkspaceProfile::new(ws1, Some("Waldo".into()), SecurityMode::WorkspaceWrite, true, &mut used),
            WorkspaceProfile::new(ws2, Some("Quaker".into()), SecurityMode::ReadOnly, true, &mut used),
            WorkspaceProfile::new(ws3, Some("Notes".into()), SecurityMode::ReadOnly, false, &mut used),
        ];
        cfg.client_workspaces
            .insert("waldo-chatgpt".to_string(), vec!["quaker".to_string(), "notes".to_string()]);
        cfg.client_workspaces
            .insert("waldo-claude".to_string(), vec!["notes".to_string()]);
        cfg.sync_legacy_security_from_workspaces();

        let mut app = WaldoGuiApp::new(cfg, None, false).expect("init app");
        let now = Utc::now();
        app.server_status = ServerStatus::Running {
            started_at: now - chrono::Duration::seconds(2 * 3600 + 18 * 60 + 15),
        };

        // Sanitize displayed paths to `~/Projects/...` so zero local username or temp paths appear.
        let home = user_home_dir();
        let sanitized = [
            home.join("Projects").join("Waldo"),
            home.join("Projects").join("Quaker"),
            home.join("Projects").join("Notes"),
        ];
        app.allowed_roots = sanitized.to_vec();
        for (ws, clean_p) in app.config.workspaces.iter_mut().zip(sanitized.iter()) {
            ws.path = clean_p.clone();
        }

        let base_snap = OAuthSnapshot {
            public_url: Some("https://waldo.example.com".to_string()),
            allow_dynamic_registration: false,
            allowed_redirect_uris: vec![
                "https://gemini.google.com/".to_string(),
                "https://chatgpt.com/".to_string(),
            ],
            access_token_ttl_secs: 3600,
            refresh_token_ttl_secs: 604_800,
            clients: vec![
                OAuthClientInfo {
                    client_id: "waldo-gemini".to_string(),
                    has_secret: false,
                    is_dynamic: false,
                    redirect_uris: Some(vec!["https://gemini.google.com/oauth/callback".to_string()]),
                    created_at: now - chrono::Duration::days(5),
                },
                OAuthClientInfo {
                    client_id: "waldo-chatgpt".to_string(),
                    has_secret: true,
                    is_dynamic: false,
                    redirect_uris: Some(vec!["https://chatgpt.com/connector_platform_oauth_redirect".to_string()]),
                    created_at: now - chrono::Duration::days(3),
                },
                OAuthClientInfo {
                    client_id: "waldo-claude".to_string(),
                    has_secret: false,
                    is_dynamic: false,
                    redirect_uris: None,
                    created_at: now - chrono::Duration::days(1),
                },
            ],
            pending_consents: Vec::new(),
            access_tokens: vec![
                OAuthTokenInfo {
                    token: "sha256:9fK3v2Lm8Qx7Rp4Wn1Yz6Bc5Jd0Ht3Gs8Va2Me4Ui7Ko".to_string(),
                    token_preview: "wld_at_9…7Ko2".to_string(),
                    client_id: "waldo-gemini".to_string(),
                    scope: "mcp:tools".to_string(),
                    resource: Some("https://waldo.example.com/mcp".to_string()),
                    remaining_secs: 3140,
                    created_at: now - chrono::Duration::minutes(8),
                },
                OAuthTokenInfo {
                    token: "sha256:4bN8m1Pq5Tx9Vw2Zr7Lc3Kf6Jh0Gd4Sa8Ye1Ui5Mo9Lp".to_string(),
                    token_preview: "wld_at_4…9Lp8".to_string(),
                    client_id: "waldo-chatgpt".to_string(),
                    scope: "mcp:tools".to_string(),
                    resource: Some("https://waldo.example.com/mcp".to_string()),
                    remaining_secs: 2410,
                    created_at: now - chrono::Duration::minutes(20),
                },
            ],
            refresh_tokens: vec![OAuthTokenInfo {
                token: "sha256:7cR2t9Yu4Io1Pa6Sd3Fg8Hj5Kl0Zx7Cv2Bn9Mq4We1Rt".to_string(),
                token_preview: "wld_rt_7…1Rt4".to_string(),
                client_id: "waldo-gemini".to_string(),
                scope: "mcp:tools".to_string(),
                resource: Some("https://waldo.example.com/mcp".to_string()),
                remaining_secs: 598_200,
                created_at: now - chrono::Duration::hours(2),
            }],
        };
        app.oauth_snapshot = Some(Arc::new(base_snap.clone()));
        app.last_oauth_snap_at = Some(Instant::now());

        let featured_edit = AuditEntry {
            timestamp: (now - chrono::Duration::seconds(18)).to_rfc3339(),
            session_id: Some("29cc75d0-3839-4f62".to_string()),
            client_id: Some("waldo-gemini".to_string()),
            tool: "edit".to_string(),
            arguments: json!({
                "workspace": "Waldo",
                "path": "src/oauth.rs",
                "edits": [{
                    "oldText": "const AUTH_CODE_TTL_SECS: u64 = 120;\nconst MAX_APPROVE_ATTEMPTS: u8 = 10;",
                    "newText": "const AUTH_CODE_TTL_SECS: u64 = 60;\nconst MAX_APPROVE_ATTEMPTS: u8 = 5;"
                }]
            }),
            status: "ok".to_string(),
            duration_ms: 4,
            error: None,
        };
        let sample_logs = vec![
            AuditEntry {
                timestamp: (now - chrono::Duration::minutes(9)).to_rfc3339(),
                session_id: Some("a18f20c4-91b2-44d1".to_string()),
                client_id: Some("waldo-claude".to_string()),
                tool: "ls".to_string(),
                arguments: json!({ "workspace": "Notes", "path": "architecture" }),
                status: "ok".to_string(),
                duration_ms: 1,
                error: None,
            },
            AuditEntry {
                timestamp: (now - chrono::Duration::minutes(6)).to_rfc3339(),
                session_id: Some("77e019ab-5c11-4e8a".to_string()),
                client_id: Some("waldo-chatgpt".to_string()),
                tool: "read".to_string(),
                arguments: json!({ "workspace": "Quaker", "path": "desktop/src/app.rs", "offset": 1, "limit": 120 }),
                status: "ok".to_string(),
                duration_ms: 3,
                error: None,
            },
            AuditEntry {
                timestamp: (now - chrono::Duration::minutes(3)).to_rfc3339(),
                session_id: Some("77e019ab-5c11-4e8a".to_string()),
                client_id: Some("waldo-chatgpt".to_string()),
                tool: "read".to_string(),
                arguments: json!({ "workspace": "Waldo", "path": ".env.production" }),
                status: "denied".to_string(),
                duration_ms: 0,
                error: Some("Access to sensitive path '.env.production' is denied by security policy".to_string()),
            },
            AuditEntry {
                timestamp: (now - chrono::Duration::seconds(52)).to_rfc3339(),
                session_id: Some("29cc75d0-3839-4f62".to_string()),
                client_id: Some("waldo-gemini".to_string()),
                tool: "grep".to_string(),
                arguments: json!({ "workspace": "Waldo", "pattern": "verify_pkce_s256", "path": "src/" }),
                status: "ok".to_string(),
                duration_ms: 6,
                error: None,
            },
            featured_edit.clone(),
        ];
        for entry in sample_logs {
            app.push_log_entry(entry);
        }

        let out_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("docs")
            .join("screenshots");

        // Probe premultiplied vs straight alpha on light theme corner arc
        let is_premultiplied = {
            app.is_dark = false;
            let mut probe_t =
                Offscreen::new_transparent(480.0, 600.0, 2.0).expect("probe offscreen");
            let mut probe_ctx = Context::new(waldo_light_theme());
            probe_ctx.frame(&mut probe_t, &mut app);
            let s = probe_t.snapshot();
            !s.pixels.iter().any(|&px| {
                let a = ((px >> 24) & 0xff) as u8;
                let r = ((px >> 16) & 0xff) as u8;
                let g = ((px >> 8) & 0xff) as u8;
                let b = (px & 0xff) as u8;
                a > 0 && a < 255 && (r > a || g > a || b > a)
            })
        };

        // 1. Hero Overview (Dark Wide 1080x700 @ 2x = 2160x1400)
        app.is_dark = true;
        app.active_tab = NavTab::Status;
        let mut wide_target =
            Offscreen::new_transparent(1080.0, 700.0, 2.0).expect("overview offscreen");
        let mut dark_ctx = Context::new(waldo_dark_theme());
        dark_ctx.set_themes(waldo_light_theme(), waldo_dark_theme());
        dark_ctx.set_appearance(Appearance::Dark);
        for _ in 0..16 {
            std::thread::sleep(Duration::from_millis(16));
            dark_ctx.frame(&mut wide_target, &mut app);
        }
        write_snapshot_png(
            wide_target.snapshot(),
            &out_dir.join("overview.png"),
            is_premultiplied,
        );

        // 2. Multi-Workspace & Per-Client Isolation (Dark Wide 1080x700 @ 2x = 2160x1400)
        app.active_tab = NavTab::Workspaces;
        let mut ws_target =
            Offscreen::new_transparent(1080.0, 700.0, 2.0).expect("workspaces offscreen");
        for _ in 0..18 {
            std::thread::sleep(Duration::from_millis(16));
            dark_ctx.frame(&mut ws_target, &mut app);
        }
        write_snapshot_png(
            ws_target.snapshot(),
            &out_dir.join("workspaces.png"),
            is_premultiplied,
        );

        // 3. Structured Audit Logs + Unified Diff Drawer (Dark Wide 1080x700 @ 2x = 2160x1400)
        struct OpenLogDetailWrapper {
            inner: WaldoGuiApp,
            trigger_open: bool,
        }
        impl App for OpenLogDetailWrapper {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                if self.trigger_open {
                    self.trigger_open = false;
                    ui.open_dialog("log_detail");
                }
                self.inner.ui(ui);
            }
        }
        app.active_tab = NavTab::Logs;
        app.inspect_log_entry(featured_edit);
        let mut log_target =
            Offscreen::new_transparent(1080.0, 700.0, 2.0).expect("logs offscreen");
        let mut wrapper = OpenLogDetailWrapper {
            inner: app,
            trigger_open: true,
        };
        for _ in 0..18 {
            std::thread::sleep(Duration::from_millis(16));
            dark_ctx.frame(&mut log_target, &mut wrapper);
        }
        write_snapshot_png(
            log_target.snapshot(),
            &out_dir.join("audit-logs.png"),
            is_premultiplied,
        );
        let mut app = wrapper.inner;
        app.inspected_log = None;

        // 4. Light Theme OAuth 2.1 & Token Management (Light Wide 1080x700 @ 2x = 2160x1400)
        app.is_dark = false;
        app.active_tab = NavTab::OAuth;
        let mut light_target =
            Offscreen::new_transparent(1080.0, 700.0, 2.0).expect("oauth light offscreen");
        let mut light_ctx = Context::new(waldo_light_theme());
        light_ctx.set_themes(waldo_light_theme(), waldo_dark_theme());
        light_ctx.set_appearance(Appearance::Light);
        for _ in 0..18 {
            std::thread::sleep(Duration::from_millis(16));
            light_ctx.frame(&mut light_target, &mut app);
        }
        write_snapshot_png(
            light_target.snapshot(),
            &out_dir.join("oauth-light.png"),
            is_premultiplied,
        );

        // 5. Focused OAuth 2.1 Local Pairing Airlock (540x720 @ 2x = 1080x1440)
        app.is_dark = true;
        let mut airlock_snap = base_snap;
        airlock_snap.pending_consents = vec![OAuthPendingInfo {
            nonce: "airlock-readme-showcase".to_string(),
            pairing_code: "K7M-9P2".to_string(),
            client_id: "waldo-gemini".to_string(),
            redirect_uri: "https://gemini.google.com/oauth/callback".to_string(),
            scope: "mcp:tools".to_string(),
            remaining_secs: 282,
            pre_approved: false,
        }];
        app.oauth_snapshot = Some(Arc::new(airlock_snap));
        app.last_oauth_snap_at = Some(Instant::now());
        app.inspecting_consent_nonce = Some("airlock-readme-showcase".to_string());
        let mut airlock_target =
            Offscreen::new_transparent(540.0, 720.0, 2.0).expect("airlock offscreen");
        let mut airlock_ctx = Context::new(waldo_dark_theme());
        for _ in 0..22 {
            std::thread::sleep(Duration::from_millis(16));
            airlock_ctx.frame(&mut airlock_target, &mut app);
        }
        write_snapshot_png(
            airlock_target.snapshot(),
            &out_dir.join("pairing-airlock.png"),
            is_premultiplied,
        );
    }

    #[test]
    fn software_updates_settings_banner_and_badges_render_across_all_phases_and_languages() {
        use crate::update::InstallFormat;

        let mut cfg = Config::default();
        cfg.audit.log_file = None;
        cfg.server.allow_unauthenticated = true;

        let mut app = WaldoGuiApp::new(cfg, None, false).expect("init app");
        let mut wide_target =
            Offscreen::new_transparent(1080.0, 720.0, 1.0).expect("wide offscreen");
        let mut compact_target =
            Offscreen::new_transparent(480.0, 760.0, 1.0).expect("compact offscreen");
        let mut ctx = Context::new(waldo_dark_theme());

        let phases = [
            (
                UpdatePhase::Idle,
                None,
                Some(UpdateStatusNote::UpToDate),
                None,
                None,
            ),
            (UpdatePhase::Checking, None, None, None, None),
            (
                UpdatePhase::Available,
                Some("0.2.0".to_string()),
                None,
                None,
                None,
            ),
            (
                UpdatePhase::Downloading,
                Some("0.2.0".to_string()),
                None,
                Some(2_400_000),
                Some(6_000_000),
            ),
            (
                UpdatePhase::Verifying,
                Some("0.2.0".to_string()),
                None,
                Some(6_000_000),
                Some(6_000_000),
            ),
            (
                UpdatePhase::Installing,
                Some("0.2.0".to_string()),
                None,
                Some(6_000_000),
                Some(6_000_000),
            ),
            (
                UpdatePhase::ReadyToRestart,
                Some("0.2.0".to_string()),
                None,
                Some(6_000_000),
                Some(6_000_000),
            ),
            (
                UpdatePhase::Failed,
                None,
                Some(UpdateStatusNote::Custom("Network timeout".to_string())),
                None,
                None,
            ),
        ];

        for lang in [Language::ZhCn, Language::EnUs] {
            app.language = lang;
            app.ui_state.skipped_update_version = Some("0.1.9".to_string());

            for (phase, target_version, note, downloaded_bytes, total_bytes) in &phases {
                app.update_ui.snapshot = Some(UpdateSnapshot {
                    current_version: "0.1.1".to_string(),
                    target_version: target_version.clone(),
                    install_format: Some(InstallFormat::Deb),
                    supported: true,
                    phase: *phase,
                    downloaded_bytes: *downloaded_bytes,
                    total_bytes: *total_bytes,
                    note: note.clone(),
                    retryable: *phase == UpdatePhase::Failed,
                });
                app.update_ui.prompt_open = true;

                // Overview tab renders top update pill + global update prompt banner
                app.active_tab = NavTab::Status;
                ctx.frame(&mut wide_target, &mut app);
                ctx.frame(&mut compact_target, &mut app);

                // Settings tab renders Software Updates card + progress bar + skipped version row
                app.active_tab = NavTab::Settings;
                ctx.frame(&mut wide_target, &mut app);
                ctx.frame(&mut compact_target, &mut app);
            }
        }

        // Verify navigation badge responds to skipped_update_version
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
}
