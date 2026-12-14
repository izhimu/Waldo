use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct Config {
    pub server: ServerConfig,
    pub oauth: OAuthConfig,
    pub cluster: ClusterConfig,
    pub security: SecurityConfig,
    /// Multi-workspace definitions with per-workspace alias, root path, and security boundary.
    /// Automatically migrated from `security.allowed_roots` when omitted in legacy `waldo.toml` files.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workspaces: Vec<WorkspaceProfile>,
    /// Optional per-client workspace whitelist (`client_id` -> list of `workspace.id` or `<node>/<ws>`).
    /// Clients absent from this map can access all configured workspaces across the mesh.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub client_workspaces: BTreeMap<String, Vec<String>>,
    /// Optional per-client MCP entry-node whitelist (`client_id` -> list of `node_id` or `node_alias`).
    /// Clients absent from this map can authenticate and connect on any MCP-enabled node in the mesh.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub client_mcp_nodes: BTreeMap<String, Vec<String>>,
    pub tools: ToolsConfig,
    pub audit: AuditConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct OAuthConfig {
    /// Enable built-in OAuth 2.1 + PKCE authorization server (for Gemini / ChatGPT / Muse remote MCP)
    pub enabled: bool,
    /// Public HTTPS base URL (e.g. "https://waldo.example.com"). If omitted, inferred from X-Forwarded-Proto/Host headers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_url: Option<String>,
    /// Optional primary static OAuth Client ID (additional clients can be managed in GUI / `secrets.json`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// Environment variable name holding an optional OAuth Client Secret override (fixed convention)
    pub client_secret_env: String,
    /// Environment variable name holding an optional admin password override (fixed convention)
    pub approve_password_env: String,
    /// Optional whitelist of allowed redirect_uri prefixes (e.g. ["https://gemini.google.com/", "https://chatgpt.com/"])
    pub allowed_redirect_uris: Vec<String>,
    /// Allow RFC 7591 Dynamic Client Registration at POST /oauth/register (default: false)
    pub allow_dynamic_registration: bool,
    /// Access token lifetime in seconds (default: 3600 = 1 hour)
    pub access_token_ttl_secs: u64,
    /// Refresh token lifetime in seconds (default: 604800 = 7 days)
    pub refresh_token_ttl_secs: u64,
}

impl Default for OAuthConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            public_url: None,
            client_id: None,
            client_secret_env: "WALDO_OAUTH_CLIENT_SECRET".to_string(),
            approve_password_env: "WALDO_OAUTH_APPROVE_PASSWORD".to_string(),
            allowed_redirect_uris: Vec::new(),
            allow_dynamic_registration: false,
            access_token_ttl_secs: 3600,
            refresh_token_ttl_secs: 604_800,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct UpstreamGatewayConfig {
    /// Stable identifier for this upstream Gateway connection.
    pub id: String,
    /// Human-readable display name of the upstream Gateway.
    pub alias: String,
    /// Outbound WebSocket tunnel URL (e.g. `"wss://waldo.example.com/cluster/tunnel"`).
    pub url: String,
    /// Pinned Gateway Ed25519 public key (base64url no-pad, 32 bytes) verified during E2EE handshake.
    pub gateway_pubkey_b64: String,
    /// Human-readable public key fingerprint (`ed25519:xxxx:xxxx:xxxx:xxxx`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub gateway_pubkey_fp: String,
    /// Optional one-time enrollment token consumed only on initial Airlock pairing (`None` once paired).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrollment_token: Option<String>,
    /// Optional subset of local `workspace.id`s exposed to this Gateway (empty = expose all local workspaces).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expose_workspaces: Vec<String>,
    /// Whether this outbound worker tunnel is active.
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Default for UpstreamGatewayConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            alias: String::new(),
            url: String::new(),
            gateway_pubkey_b64: String::new(),
            gateway_pubkey_fp: String::new(),
            enrollment_token: None,
            expose_workspaces: Vec::new(),
            enabled: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ClusterConfig {
    /// Enable distributed peer node mesh (inbound tunnel hub & outbound peer tunnels).
    pub enabled: bool,
    /// Stable node slug advertised when this instance joins another Waldo as a peer worker node.
    pub node_id: String,
    /// Human-readable machine alias displayed in cluster topologies and SAS Pairing Airlocks.
    pub node_alias: String,
    /// Enable this node's management capability for paired peers in either tunnel direction,
    /// including OAuth client administration and peer/OAuth approvals.
    #[serde(default = "default_true")]
    pub management_enabled: bool,
    /// Accept inbound peer worker node connections at `/cluster/tunnel`.
    pub accept_workers: bool,
    /// Optional dedicated TCP bind address for `/cluster/*` peer traffic (e.g. `"10.8.0.1:8788"`),
    /// physically separating peer mesh tunnels from the public `server.bind` MCP/OAuth listener.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_bind: Option<String>,
    /// Optional vendor-neutral IPv4/IPv6 CIDR whitelist restricting inbound `/cluster/*` connections
    /// (e.g. `["10.0.0.0/8", "100.64.0.0/10", "192.168.0.0/16", "127.0.0.0/8"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cluster_allow_cidrs: Vec<String>,
    /// Enable privacy-preserving local network discovery (`239.255.87.87:18787`, zero path disclosure).
    pub lan_discovery: bool,
    /// Tunnel ping heartbeat interval in seconds (default: 15).
    pub heartbeat_interval_secs: u64,
    /// Tunnel heartbeat timeout in seconds before marking a worker offline (default: 45).
    pub heartbeat_timeout_secs: u64,
    /// Per-worker Gateway capability ceilings (`node_id` -> `SecurityMode`).
    /// Effective workspace mode is always `min(worker_ceiling, worker_local_workspace_mode)`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub worker_ceilings: BTreeMap<String, SecurityMode>,
    /// Peer nodes that this Waldo connects to over outbound E2EE tunnels (legacy field name).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstreams: Vec<UpstreamGatewayConfig>,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        let alias = default_local_node_alias();
        let mut used = HashSet::new();
        used.insert("local".to_string());
        let node_id = make_unique_workspace_id(&alias, &mut used);
        Self {
            enabled: true,
            node_id,
            node_alias: alias,
            management_enabled: true,
            accept_workers: true,
            cluster_bind: None,
            cluster_allow_cidrs: Vec::new(),
            lan_discovery: true,
            heartbeat_interval_secs: 15,
            heartbeat_timeout_secs: 45,
            worker_ceilings: BTreeMap::new(),
            upstreams: Vec::new(),
        }
    }
}

pub fn default_local_node_alias() -> String {
    for env_key in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    if let Ok(raw) = std::fs::read_to_string("/etc/hostname") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    format!("waldo-{}", std::env::consts::OS)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TransportMode {
    Http,
    Stdio,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServerConfig {
    /// Enable the Streamable HTTP MCP Server endpoint (`POST /mcp` on `server.bind`).
    /// Independent of `mcp_stdio_enabled` and peer mesh workspace sharing.
    pub mcp_http_enabled: bool,
    /// Enable the local Stdio MCP Server (`waldo serve --transport stdio` / `waldo stdio`).
    /// Independent of `mcp_http_enabled` and peer mesh workspace sharing.
    pub mcp_stdio_enabled: bool,
    pub transport: TransportMode,
    pub bind: String,
    pub auth_token_env: String,
    pub allow_unauthenticated: bool,
    /// Share local workspaces with MCP clients and paired peers, independently of MCP transport switches.
    /// Set `false` on a dedicated MCP Hub / public VPS to route exclusively to paired remote worker nodes.
    pub expose_local_workspaces: bool,
}

impl ServerConfig {
    pub fn any_mcp_enabled(&self) -> bool {
        self.mcp_http_enabled || self.mcp_stdio_enabled
    }

    pub fn set_all_mcp_enabled(&mut self, enabled: bool) {
        self.mcp_http_enabled = enabled;
        self.mcp_stdio_enabled = enabled;
    }
}

#[derive(Deserialize)]
struct RawServerConfig {
    mcp_http_enabled: Option<bool>,
    mcp_stdio_enabled: Option<bool>,
    /// Legacy unified switch (`waldo <= 0.2.2`), migrated transparently when split keys are absent.
    mcp_enabled: Option<bool>,
    transport: Option<TransportMode>,
    bind: Option<String>,
    auth_token_env: Option<String>,
    allow_unauthenticated: Option<bool>,
    expose_local_workspaces: Option<bool>,
}

impl<'de> Deserialize<'de> for ServerConfig {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = RawServerConfig::deserialize(deserializer)?;
        let defaults = Self::default();
        let transport = raw.transport.unwrap_or(defaults.transport);
        let mcp_http_enabled = match raw.mcp_http_enabled {
            Some(v) => v,
            None => match raw.mcp_enabled {
                Some(legacy) => legacy && transport == TransportMode::Http,
                None => defaults.mcp_http_enabled,
            },
        };
        let mcp_stdio_enabled = match raw.mcp_stdio_enabled {
            Some(v) => v,
            None => raw.mcp_enabled.unwrap_or(defaults.mcp_stdio_enabled),
        };
        Ok(Self {
            mcp_http_enabled,
            mcp_stdio_enabled,
            transport,
            bind: raw.bind.unwrap_or(defaults.bind),
            auth_token_env: raw.auth_token_env.unwrap_or(defaults.auth_token_env),
            allow_unauthenticated: raw
                .allow_unauthenticated
                .unwrap_or(defaults.allow_unauthenticated),
            expose_local_workspaces: raw
                .expose_local_workspaces
                .unwrap_or(defaults.expose_local_workspaces),
        })
    }
}

pub const DEFAULT_HTTP_PORT: u16 = 8787;
pub const DEFAULT_HTTP_BIND: &str = "127.0.0.1:8787";

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            mcp_http_enabled: true,
            mcp_stdio_enabled: true,
            transport: TransportMode::Http,
            bind: DEFAULT_HTTP_BIND.to_string(),
            auth_token_env: "WALDO_AUTH_TOKEN".to_string(),
            allow_unauthenticated: false,
            expose_local_workspaces: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecurityMode {
    #[default]
    ReadOnly,
    WorkspaceWrite,
    Full,
}

/// An isolated project workspace with its own human-friendly alias and security boundary.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default)]
pub struct WorkspaceProfile {
    /// Stable unique identifier (e.g. `"waldo"`, `"quaker"`).
    pub id: String,
    /// Human-readable display alias (defaults to the last directory name of `path`).
    pub alias: String,
    /// Root directory of this workspace on the local filesystem.
    pub path: PathBuf,
    /// Security boundary enforced specifically for operations inside this workspace.
    pub mode: SecurityMode,
    /// Require target files to reside inside a Git repository for `write` / `edit` in this workspace.
    pub require_git_repo_for_write: bool,
}

impl Default for WorkspaceProfile {
    fn default() -> Self {
        let path = PathBuf::from(".");
        let alias = default_workspace_alias(&path);
        let mut used = HashSet::new();
        let id = make_unique_workspace_id(&alias, &mut used);
        Self {
            id,
            alias,
            path,
            mode: SecurityMode::WorkspaceWrite,
            require_git_repo_for_write: true,
        }
    }
}

impl WorkspaceProfile {
    pub fn new(
        path: PathBuf,
        alias: Option<String>,
        mode: SecurityMode,
        require_git_repo_for_write: bool,
        used_ids: &mut HashSet<String>,
    ) -> Self {
        let resolved_alias = alias
            .map(|a| a.trim().to_string())
            .filter(|a| !a.is_empty())
            .unwrap_or_else(|| default_workspace_alias(&path));
        let id = make_unique_workspace_id(&resolved_alias, used_ids);
        Self {
            id,
            alias: resolved_alias,
            path,
            mode,
            require_git_repo_for_write,
        }
    }
}

/// Derive default workspace alias from the last folder name of `path`.
pub fn default_workspace_alias(path: &Path) -> String {
    if let Some(name) = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::trim)
        .filter(|n| !n.is_empty() && *n != "." && *n != "..")
    {
        return name.to_string();
    }
    if let Ok(canonical) = clean_canonicalize(path)
        && let Some(name) = canonical
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::trim)
            .filter(|n| !n.is_empty())
    {
        return name.to_string();
    }
    "workspace".to_string()
}

/// Generate a stable, collision-free workspace slug ID from an alias or folder name.
pub fn make_unique_workspace_id(seed: &str, used_ids: &mut HashSet<String>) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in seed.trim().chars() {
        if ch.is_alphanumeric() || ch == '_' {
            for lower in ch.to_lowercase() {
                slug.push(lower);
            }
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
    }
    let base = slug.trim_matches('-');
    let base = if base.is_empty() { "workspace" } else { base };

    if used_ids.insert(base.to_string()) {
        return base.to_string();
    }
    let mut suffix = 2usize;
    loop {
        let candidate = format!("{base}-{suffix}");
        if used_ids.insert(candidate.clone()) {
            return candidate;
        }
        suffix += 1;
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct SecurityConfig {
    pub mode: SecurityMode,
    pub allowed_roots: Vec<PathBuf>,
    pub require_git_repo_for_write: bool,
    pub denied_globs: Vec<String>,
    pub denied_command_patterns: Vec<String>,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            mode: SecurityMode::ReadOnly,
            allowed_roots: vec![PathBuf::from(".")],
            require_git_repo_for_write: true,
            denied_globs: default_denied_globs(),
            denied_command_patterns: default_denied_command_patterns(),
        }
    }
}

pub fn default_denied_globs() -> Vec<String> {
    vec![
        "**/.env".into(),
        "**/.env.*".into(),
        "**/.ssh/**".into(),
        "**/.aws/**".into(),
        "**/.gnupg/**".into(),
        "**/*.pem".into(),
        "**/*.key".into(),
        "**/*.p12".into(),
        "**/*.pfx".into(),
        "**/.git/**".into(),
        "**/.git/config".into(),
        "**/id_rsa".into(),
        "**/id_ed25519".into(),
    ]
}

pub fn default_denied_command_patterns() -> Vec<String> {
    vec![
        // Unix / macOS / Linux destructive patterns
        "rm -rf /".into(),
        "mkfs".into(),
        "dd if=".into(),
        ":(){:|:&};:".into(),
        "shutdown".into(),
        "reboot".into(),
        // Windows PowerShell / cmd destructive patterns
        "format c:".into(),
        "rd /s /q c:\\".into(),
        "del /f /s /q c:\\".into(),
        "remove-item -recurse -force c:\\".into(),
        "stop-computer".into(),
        "restart-computer".into(),
    ]
}

/// Canonicalize a filesystem path while stripping Windows `\\?\` extended-length prefixes
/// (`\\?\C:\...` -> `C:\...` and `\\?\UNC\server\share` -> `\\server\share`) so child processes,
/// config files, and UI labels use clean native OS paths on all platforms.
pub fn clean_canonicalize(path: &Path) -> std::io::Result<PathBuf> {
    let canonical = std::fs::canonicalize(path)?;
    Ok(strip_windows_verbatim_prefix(canonical))
}

#[cfg(windows)]
fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{unc}"));
    }
    if let Some(stripped) = raw.strip_prefix(r"\\?\")
        && stripped.as_bytes().get(1) == Some(&b':')
    {
        return PathBuf::from(stripped);
    }
    path
}

#[cfg(not(windows))]
fn strip_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    path
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ToolsConfig {
    pub enabled: Vec<String>,
    pub default_command_timeout_secs: u64,
    pub max_command_timeout_secs: u64,
}

impl Default for ToolsConfig {
    fn default() -> Self {
        Self {
            enabled: Vec::new(),
            default_command_timeout_secs: 60,
            max_command_timeout_secs: 300,
        }
    }
}

pub const DEFAULT_MAX_AUDIT_LOG_SIZE_MB: u64 = 16;

const fn default_max_audit_log_size_mb() -> u64 {
    DEFAULT_MAX_AUDIT_LOG_SIZE_MB
}

const fn default_audit_redact_secrets() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct AuditConfig {
    pub log_file: Option<PathBuf>,
    /// Maximum size of `audit.jsonl` in MiB before rotating to `audit.jsonl.1` (`0` disables rotation).
    #[serde(default = "default_max_audit_log_size_mb")]
    pub max_log_size_mb: u64,
    /// Automatically redact credential tokens, API keys, and passwords from recorded tool arguments.
    #[serde(default = "default_audit_redact_secrets")]
    pub redact_secrets: bool,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            log_file: Some(default_user_audit_log_path()),
            max_log_size_mb: DEFAULT_MAX_AUDIT_LOG_SIZE_MB,
            redact_secrets: true,
        }
    }
}

// =========================================================================
// User-Directory Persistence & First-Launch Auto-Generated Secrets Store
// =========================================================================

pub fn user_home_dir() -> PathBuf {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
    }
}

/// Standard per-user configuration directory (`~/.config/waldo` on Linux,
/// `~/Library/Application Support/waldo` on macOS, `%APPDATA%\waldo` on Windows).
pub fn user_config_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("waldo");
    }
    #[cfg(windows)]
    {
        if let Some(appdata) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(appdata).join("waldo");
        }
        user_home_dir().join(".config").join("waldo")
    }
    #[cfg(target_os = "macos")]
    {
        user_home_dir()
            .join("Library")
            .join("Application Support")
            .join("waldo")
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        user_home_dir().join(".config").join("waldo")
    }
}

/// Standard per-user state/data directory (`~/.local/share/waldo` on Linux,
/// `~/Library/Application Support/waldo` on macOS, `%LOCALAPPDATA%\waldo` on Windows).
pub fn user_data_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("waldo");
    }
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(local).join("waldo");
        }
        user_config_dir()
    }
    #[cfg(target_os = "macos")]
    {
        user_config_dir()
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        user_home_dir().join(".local").join("share").join("waldo")
    }
}

pub fn default_user_config_path() -> PathBuf {
    user_config_dir().join("waldo.toml")
}

pub fn default_user_secrets_path() -> PathBuf {
    user_config_dir().join("secrets.json")
}

pub fn default_user_ui_state_path() -> PathBuf {
    user_config_dir().join("ui.json")
}

pub fn default_user_audit_log_path() -> PathBuf {
    user_data_dir().join("audit.jsonl")
}

pub fn secrets_path_for_config(config_path: &Path) -> PathBuf {
    config_path.with_file_name("secrets.json")
}

pub fn ui_state_path_for_config(config_path: &Path) -> PathBuf {
    config_path.with_file_name("ui.json")
}

pub const DEFAULT_WINDOW_WIDTH: u32 = 1060;
pub const DEFAULT_WINDOW_HEIGHT: u32 = 680;
pub const MIN_WINDOW_WIDTH: u32 = 460;
pub const MIN_WINDOW_HEIGHT: u32 = 520;
pub const MAX_WINDOW_WIDTH: u32 = 3840;
pub const MAX_WINDOW_HEIGHT: u32 = 2400;

pub(crate) fn default_true() -> bool {
    true
}

/// Desktop window geometry, appearance, and software update preferences persisted in `<config_dir>/ui.json`
/// so user-dragged window sizes and update state survive restarts without rewriting `waldo.toml`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PersistedUiState {
    pub window_width: u32,
    pub window_height: u32,
    pub is_dark: bool,
    pub language: crate::i18n::Language,
    #[serde(default = "default_true")]
    pub window_blur: bool,
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_update_version: Option<String>,
}

impl Default for PersistedUiState {
    fn default() -> Self {
        Self {
            window_width: DEFAULT_WINDOW_WIDTH,
            window_height: DEFAULT_WINDOW_HEIGHT,
            is_dark: true,
            language: crate::i18n::Language::default(),
            window_blur: true,
            auto_check_updates: true,
            skipped_update_version: None,
        }
    }
}

impl PersistedUiState {
    pub fn clamped(mut self) -> Self {
        self.window_width = self.window_width.clamp(MIN_WINDOW_WIDTH, MAX_WINDOW_WIDTH);
        self.window_height = self
            .window_height
            .clamp(MIN_WINDOW_HEIGHT, MAX_WINDOW_HEIGHT);
        self.skipped_update_version = self.skipped_update_version.and_then(|v| {
            let trimmed = v.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        });
        self
    }

    pub fn load_or_default(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Self>(&raw).ok())
            .unwrap_or_default()
            .clamped()
    }

    pub fn save_to_file(&self, path: &Path) -> Result<()> {
        let clamped = self.clone().clamped();
        let json = serde_json::to_string_pretty(&clamped).context("Failed to serialize ui.json")?;
        write_private_file(path, &format!("{json}\n"))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PersistedOAuthClient {
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    pub client_secret: Option<String>,
    pub redirect_uris: Option<Vec<String>>,
    pub is_dynamic: bool,
    pub created_at: Option<DateTime<Utc>>,
}

/// OAuth 2.1 token record persisted at rest using an irreversible SHA-256 digest (`token_sha256`,
/// base64url no-pad) rather than plaintext Bearer credentials. Legacy `token` fields from older
/// versions are migrated one-way into SHA-256 digests on load and omitted on subsequent writes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PersistedOAuthToken {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub token_sha256: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub token_preview: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    pub client_id: String,
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

pub type PersistedAccessToken = PersistedOAuthToken;
pub type PersistedRefreshToken = PersistedOAuthToken;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PersistedTrustedWorker {
    pub node_id: String,
    pub alias: String,
    pub pubkey_b64: String,
    pub pubkey_fp: String,
    pub os: String,
    pub arch: String,
    pub max_ceiling: SecurityMode,
    pub paired_at: DateTime<Utc>,
    /// Legacy manager-role metadata retained for compatibility with earlier cluster peers.
    /// Current peer management is available in both directions after pairing.
    #[serde(default)]
    pub is_manager: bool,
}

/// Credentials auto-generated on first launch and persisted in `<config_dir>/secrets.json` (`0600`).
/// Environment variables (`WALDO_AUTH_TOKEN`, `WALDO_OAUTH_CLIENT_SECRET`, `WALDO_OAUTH_APPROVE_PASSWORD`)
/// still act as optional runtime overrides when set.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PersistedSecrets {
    pub auth_token: Option<String>,
    pub oauth_client_secret: Option<String>,
    pub oauth_approve_password: Option<String>,
    pub oauth_clients: Vec<PersistedOAuthClient>,
    pub oauth_access_tokens: Vec<PersistedAccessToken>,
    pub oauth_refresh_tokens: Vec<PersistedRefreshToken>,
    /// Permanent Ed25519 device identity keypair (PKCS#8 v1v2, base64url no-pad) for E2EE node tunnels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_identity_pkcs8_b64: Option<String>,
    /// Paired remote worker nodes trusted via 6-digit SAS Node Pairing Airlock.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_workers: Vec<PersistedTrustedWorker>,
}

impl PersistedSecrets {
    pub fn load_or_default(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default()
    }

    pub fn save_to_file(&self, path: &Path) -> Result<()> {
        let json =
            serde_json::to_string_pretty(self).context("Failed to serialize secrets.json")?;
        write_private_file(path, &format!("{json}\n"))
    }

    /// Populate credentials on first launch:
    /// - When OAuth 2.1 is enabled (`cfg.oauth.enabled`), Waldo relies on PKCE `S256` + local desktop
    ///   approval / per-request one-time pairing codes instead of long-lived static secrets, so no
    ///   static `auth_token`, `oauth_client_secret`, or `oauth_approve_password` is auto-generated
    ///   (environment overrides are still adopted if explicitly set).
    /// - Only when OAuth is disabled on HTTP without `allow_unauthenticated` does Waldo initialize
    ///   a fallback static `auth_token` for headless CLI usage.
    pub fn ensure_initialized(&mut self, cfg: &Config) -> bool {
        let mut dirty = false;

        let needs_fallback_bearer =
            cfg.server.mcp_http_enabled && !cfg.oauth.enabled && !cfg.server.allow_unauthenticated;

        if self
            .auth_token
            .as_deref()
            .map(|s| s.trim().is_empty())
            .unwrap_or(true)
        {
            if let Some(env_val) = std::env::var(&cfg.server.auth_token_env)
                .ok()
                .filter(|v| !v.trim().is_empty())
            {
                self.auth_token = Some(env_val);
                dirty = true;
            } else if needs_fallback_bearer {
                self.auth_token = Some(format!("waldo_{}", generate_random_secret(24)));
                dirty = true;
            }
        }

        if self
            .oauth_client_secret
            .as_deref()
            .map(|s| s.trim().is_empty())
            .unwrap_or(true)
            && let Some(env_val) = std::env::var(&cfg.oauth.client_secret_env)
                .ok()
                .filter(|v| !v.trim().is_empty())
        {
            self.oauth_client_secret = Some(env_val);
            dirty = true;
        }

        if self
            .oauth_approve_password
            .as_deref()
            .map(|s| s.trim().is_empty())
            .unwrap_or(true)
            && let Some(env_val) = std::env::var(&cfg.oauth.approve_password_env)
                .ok()
                .filter(|v| !v.trim().is_empty())
        {
            self.oauth_approve_password = Some(env_val);
            dirty = true;
        }

        if self
            .node_identity_pkcs8_b64
            .as_deref()
            .map(|s| s.trim().is_empty())
            .unwrap_or(true)
            && let Ok(pkcs8) =
                ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
        {
            self.node_identity_pkcs8_b64 = Some(URL_SAFE_NO_PAD.encode(pkcs8.as_ref()));
            dirty = true;
        }

        dirty
    }

    /// Remove any legacy long-lived static Bearer token and static OAuth admin password so only
    /// short-lived OAuth 2.1 + PKCE tokens approved on the local machine remain active.
    pub fn clear_long_lived_static_secrets(&mut self) {
        self.auth_token = None;
        self.oauth_approve_password = None;
    }

    /// Ensure `secrets.json` exists alongside `config_path` and has all initial credentials populated.
    pub fn load_or_init_for_config(cfg: &Config, config_path: &Path) -> Result<Self> {
        let secrets_path = secrets_path_for_config(config_path);
        let existed = secrets_path.exists();
        let mut secrets = Self::load_or_default(&secrets_path);
        let dirty = secrets.ensure_initialized(cfg);
        if !existed || dirty {
            secrets.save_to_file(&secrets_path)?;
        }
        Ok(secrets)
    }

    /// Read-only load for `waldo check`: adopts any active environment variable overrides in memory
    /// without generating random secrets or writing `secrets.json` to disk.
    pub fn load_readonly_for_config(cfg: &Config, config_path: &Path) -> (Self, bool) {
        let secrets_path = secrets_path_for_config(config_path);
        let existed = secrets_path.exists();
        let mut secrets = Self::load_or_default(&secrets_path);
        if secrets
            .auth_token
            .as_deref()
            .map(|s| s.trim().is_empty())
            .unwrap_or(true)
            && let Some(env_val) = std::env::var(&cfg.server.auth_token_env)
                .ok()
                .filter(|v| !v.trim().is_empty())
        {
            secrets.auth_token = Some(env_val);
        }
        if secrets
            .oauth_client_secret
            .as_deref()
            .map(|s| s.trim().is_empty())
            .unwrap_or(true)
            && let Some(env_val) = std::env::var(&cfg.oauth.client_secret_env)
                .ok()
                .filter(|v| !v.trim().is_empty())
        {
            secrets.oauth_client_secret = Some(env_val);
        }
        if secrets
            .oauth_approve_password
            .as_deref()
            .map(|s| s.trim().is_empty())
            .unwrap_or(true)
            && let Some(env_val) = std::env::var(&cfg.oauth.approve_password_env)
                .ok()
                .filter(|v| !v.trim().is_empty())
        {
            secrets.oauth_approve_password = Some(env_val);
        }
        (secrets, existed)
    }
}

pub fn instance_lock_path_for_config(config_path: &Path) -> PathBuf {
    match config_path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.join(".waldo.lock"),
        _ => PathBuf::from(".waldo.lock"),
    }
}

pub fn gui_wake_path_for_config(config_path: &Path) -> PathBuf {
    match config_path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.join(".waldo-gui.wake"),
        _ => PathBuf::from(".waldo-gui.wake"),
    }
}

/// Reads the PID recorded in `<config_dir>/.waldo.lock` when held by a running Waldo instance.
pub fn read_instance_lock_pid(config_path: &Path) -> Option<u32> {
    std::fs::read_to_string(instance_lock_path_for_config(config_path))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&pid| pid > 0)
}

/// Cross-platform loopback single-instance wakeup listener (`Linux` / `Windows` / `macOS`).
/// Allows a second `waldo` desktop launch to pop open and focus the already-running GUI window
/// (even when minimized or hidden in the system tray) instead of failing or spawning a duplicate.
pub struct GuiWakeListener {
    wake_path: PathBuf,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    local_addr: std::net::SocketAddr,
}

impl GuiWakeListener {
    pub fn bind_for_config(
        config_path: &Path,
        on_wake: impl Fn() + Send + Sync + 'static,
    ) -> Option<Self> {
        use std::io::{BufRead, BufReader, Write};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).ok()?;
        let local_addr = listener.local_addr().ok()?;
        let token = generate_random_secret(16);
        let wake_path = gui_wake_path_for_config(config_path);
        write_private_file(&wake_path, &format!("{local_addr} {token}\n")).ok()?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let expected_line = format!("WAKE {token}");
        let on_wake = Arc::new(on_wake);

        std::thread::Builder::new()
            .name("waldo-gui-wake".to_string())
            .spawn(move || {
                for incoming in listener.incoming() {
                    if stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(mut stream) = incoming else {
                        break;
                    };
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(500)));
                    let _ = stream.set_write_timeout(Some(std::time::Duration::from_millis(500)));
                    let mut line = String::new();
                    if let Ok(mut reader) = stream.try_clone().map(BufReader::new)
                        && reader.read_line(&mut line).is_ok()
                        && line.trim() == expected_line
                    {
                        on_wake();
                        let _ = stream.write_all(b"OK\n");
                        let _ = stream.flush();
                    }
                }
            })
            .ok()?;

        Some(Self {
            wake_path,
            stop,
            local_addr,
        })
    }
}

impl Drop for GuiWakeListener {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        let _ = std::fs::remove_file(&self.wake_path);
        let _ = std::net::TcpStream::connect_timeout(
            &self.local_addr,
            std::time::Duration::from_millis(50),
        );
    }
}

/// Sends an authenticated loopback wakeup request to an already-running Waldo GUI instance
/// for `config_path`. Returns `true` if the running GUI acknowledged and scheduled window activation.
pub fn try_wake_running_gui_instance(config_path: &Path) -> bool {
    use std::io::{Read, Write};

    let raw = match std::fs::read_to_string(gui_wake_path_for_config(config_path)) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let mut parts = raw.split_whitespace();
    let Some(addr_str) = parts.next() else {
        return false;
    };
    let Some(token) = parts.next() else {
        return false;
    };
    let Ok(addr) = addr_str.parse::<std::net::SocketAddr>() else {
        return false;
    };
    if !addr.ip().is_loopback() {
        return false;
    }
    let Ok(mut stream) =
        std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(250))
    else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_millis(500)));
    if stream
        .write_all(format!("WAKE {token}\n").as_bytes())
        .is_err()
    {
        return false;
    }
    let mut resp = [0u8; 3];
    stream.read_exact(&mut resp).is_ok() && &resp == b"OK\n"
}

/// Advisory OS kernel file lock preventing concurrent `waldo gui` and `waldo serve` (HTTP)
/// instances from clobbering `secrets.json` on the same configuration directory.
/// Automatically released by the OS kernel when dropped or if the process terminates abruptly.
pub struct InstanceLock {
    _file: std::fs::File,
}

impl InstanceLock {
    pub fn acquire_for_config(config_path: &Path) -> Result<Self> {
        use std::io::{Seek, SeekFrom, Write};

        let lock_path = instance_lock_path_for_config(config_path);
        if let Some(parent) = lock_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).with_context(|| {
                format!(
                    "Failed to create config directory for lockfile: {}",
                    parent.display()
                )
            })?;
        }

        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            use std::os::unix::io::AsRawFd;

            let f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(&lock_path)
                .with_context(|| format!("Failed to open lockfile {}", lock_path.display()))?;
            // SAFETY: `f.as_raw_fd()` is a valid open file descriptor owned by `f`.
            let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                let pid_hint = read_instance_lock_pid(config_path)
                    .map(|pid| format!(" (PID {pid})"))
                    .unwrap_or_default();
                bail!(
                    "Another Waldo HTTP/GUI instance{pid_hint} is already running for {} (stop existing `waldo serve` or desktop instance first; lock: {})",
                    config_path.display(),
                    lock_path.display()
                );
            }
            f
        };

        #[cfg(windows)]
        let mut file = {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_SHARE_READ: u32 = 0x0000_0001;

            // `FILE_SHARE_READ` (without `FILE_SHARE_WRITE`) keeps concurrent `write(true)` lock
            // acquisition strictly mutually exclusive (`ERROR_SHARING_VIOLATION`) while allowing
            // secondary processes to read the holder PID from `.waldo.lock`.
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(FILE_SHARE_READ)
                .open(&lock_path)
                .map_err(|_| {
                    let pid_hint = read_instance_lock_pid(config_path)
                        .map(|pid| format!(" (PID {pid})"))
                        .unwrap_or_default();
                    anyhow::anyhow!(
                        "Another Waldo HTTP/GUI instance{pid_hint} is already running for {} (lock: {})",
                        config_path.display(),
                        lock_path.display()
                    )
                })?
        };

        #[cfg(not(any(unix, windows)))]
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .with_context(|| format!("Failed to open lockfile {}", lock_path.display()))?;

        let _ = file.set_len(0);
        let _ = file.seek(SeekFrom::Start(0));
        let _ = writeln!(file, "{}", std::process::id());
        let _ = file.flush();

        Ok(Self { _file: file })
    }
}

/// Enumerate active, non-loopback IPv4 interfaces on the host so UDP multicast LAN discovery
/// joins physical Wi-Fi/Ethernet NICs even when Docker, Tailscale, or WSL bridges alter the
/// kernel's default multicast route.
pub fn enumerate_lan_ipv4_interfaces() -> Vec<std::net::Ipv4Addr> {
    let mut addrs = Vec::new();

    #[cfg(unix)]
    {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: `getifaddrs` initializes `ifap` on return code 0 and is freed via `freeifaddrs`.
        if unsafe { libc::getifaddrs(&mut ifap) } == 0 && !ifap.is_null() {
            let mut cur = ifap;
            while !cur.is_null() {
                // SAFETY: `cur` is a valid linked-list node allocated by `getifaddrs`.
                unsafe {
                    let flags = (*cur).ifa_flags as u64;
                    let is_up = (flags & (libc::IFF_UP as u64)) != 0;
                    let is_loopback = (flags & (libc::IFF_LOOPBACK as u64)) != 0;
                    let is_multicast = (flags & (libc::IFF_MULTICAST as u64)) != 0;
                    let addr_ptr = (*cur).ifa_addr;

                    if is_up
                        && !is_loopback
                        && is_multicast
                        && !addr_ptr.is_null()
                        && ((*addr_ptr).sa_family as i32) == libc::AF_INET
                    {
                        let sin = &*(addr_ptr as *const libc::sockaddr_in);
                        let ipv4 = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                        if !ipv4.is_unspecified() && !ipv4.is_loopback() && !addrs.contains(&ipv4) {
                            addrs.push(ipv4);
                        }
                    }
                    cur = (*cur).ifa_next;
                }
            }
            // SAFETY: `ifap` was returned by a successful `getifaddrs` call above.
            unsafe { libc::freeifaddrs(ifap) };
        }
    }

    // Cross-platform route probe fallback (Windows / non-Unix or environments without `getifaddrs`).
    if addrs.is_empty() {
        let multicast_target = std::net::SocketAddrV4::new(
            crate::cluster::discovery::MULTICAST_GROUP,
            crate::cluster::discovery::DISCOVERY_PORT,
        );
        let probe_targets = [
            multicast_target.to_string(),
            "192.168.1.1:80".to_string(),
            "10.0.0.1:80".to_string(),
            "172.16.0.1:80".to_string(),
        ];
        for probe_target in &probe_targets {
            if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0")
                && sock.connect(probe_target.as_str()).is_ok()
                && let Ok(std::net::SocketAddr::V4(local_v4)) = sock.local_addr()
            {
                let ip = *local_v4.ip();
                if !ip.is_unspecified() && !ip.is_loopback() && !addrs.contains(&ip) {
                    addrs.push(ip);
                }
            }
        }
    }

    addrs
}

pub fn generate_random_secret(num_bytes: usize) -> String {
    let mut bytes = vec![0u8; num_bytes];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(&bytes)
}

pub fn write_private_file(path: &Path, content: &str) -> Result<()> {
    use std::io::Write;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .with_context(|| format!("Failed to create directory: {}", parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("waldo.cfg");
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", uuid::Uuid::new_v4()));

    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }

    let write_res = (|| -> Result<()> {
        let mut tmp_file = open_opts
            .open(&tmp_path)
            .with_context(|| format!("Failed to open temp file: {}", tmp_path.display()))?;
        tmp_file
            .write_all(content.as_bytes())
            .with_context(|| format!("Failed to write temp file: {}", tmp_path.display()))?;
        tmp_file.sync_all()?;
        drop(tmp_file);
        std::fs::rename(&tmp_path, path)
            .with_context(|| format!("Failed to atomically replace {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

/// Load `~/.config/waldo/waldo.toml`, automatically bootstrapping it (and `~/.config/waldo/secrets.json` +
/// `~/.local/share/waldo/audit.jsonl`) on first launch. If a legacy `./waldo.toml` exists in the current
/// directory on very first bootstrap, its settings and audit logs are migrated into the user directory.
pub fn load_or_bootstrap_user_config() -> Result<(Config, PathBuf, PersistedSecrets)> {
    let user_cfg_path = default_user_config_path();
    let user_audit_path = default_user_audit_log_path();

    let mut cfg = if user_cfg_path.exists() {
        Config::load_from_file(&user_cfg_path)?
    } else {
        let legacy_cwd_cfg = PathBuf::from("waldo.toml");
        let mut seeded = if legacy_cwd_cfg.exists() {
            Config::load_from_file(&legacy_cwd_cfg).unwrap_or_default()
        } else {
            let mut fresh = Config::default();
            fresh.oauth.enabled = true;
            fresh.security.mode = SecurityMode::WorkspaceWrite;
            fresh
        };

        // Convert relative allowed_roots (such as ".") to canonical absolute paths so launching Waldo
        // later from any working directory or desktop shortcut preserves the intended workspace.
        let fallback_root = std::env::current_dir()
            .ok()
            .filter(|p| p.is_dir())
            .unwrap_or_else(user_home_dir);
        let mut normalized_roots = Vec::new();
        for root in &seeded.security.allowed_roots {
            let candidate = if root.is_relative() {
                fallback_root.join(root)
            } else {
                root.clone()
            };
            let canonical = clean_canonicalize(&candidate).unwrap_or(candidate);
            if canonical.is_dir() && !normalized_roots.contains(&canonical) {
                normalized_roots.push(canonical);
            }
        }
        if normalized_roots.is_empty() {
            normalized_roots.push(clean_canonicalize(&fallback_root).unwrap_or(fallback_root));
        }
        seeded.security.allowed_roots = normalized_roots;
        seeded.ensure_workspaces_populated();

        // Migrate relative `./waldo-audit.jsonl` into `~/.local/share/waldo/audit.jsonl`
        let is_legacy_relative_audit = seeded.audit.log_file.as_ref().is_some_and(|p| {
            p == Path::new("./waldo-audit.jsonl") || p == Path::new("waldo-audit.jsonl")
        });
        if is_legacy_relative_audit || seeded.audit.log_file.is_none() {
            let legacy_audit = PathBuf::from("waldo-audit.jsonl");
            if legacy_audit.exists() && !user_audit_path.exists() {
                if let Some(parent) = user_audit_path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let _ = std::fs::copy(&legacy_audit, &user_audit_path);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(
                        &user_audit_path,
                        std::fs::Permissions::from_mode(0o600),
                    );
                }
            }
            seeded.audit.log_file = Some(user_audit_path);
        }

        seeded.save_to_file(&user_cfg_path)?;
        seeded
    };

    // Ensure audit parent dir exists if audit logging is enabled
    if let Some(ref log_path) = cfg.audit.log_file
        && let Some(parent) = log_path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }

    // Ensure any relative root in an existing user config resolves cleanly
    if cfg.security.allowed_roots.is_empty() && cfg.workspaces.is_empty() {
        cfg.security.allowed_roots.push(user_home_dir());
    }
    cfg.ensure_workspaces_populated();

    let secrets = PersistedSecrets::load_or_init_for_config(&cfg, &user_cfg_path)?;
    Ok((cfg, user_cfg_path, secrets))
}

/// Side-effect-free loader for `waldo check`: inspects the user's configuration and secrets
/// without creating directories, migrating logs, or writing `waldo.toml` / `secrets.json` to disk.
pub fn load_readonly_user_config() -> Result<(Config, PathBuf, PersistedSecrets, bool, bool)> {
    let user_cfg_path = default_user_config_path();
    let cfg_existed = user_cfg_path.exists();

    let mut cfg = if cfg_existed {
        Config::load_from_file(&user_cfg_path)?
    } else {
        let legacy_cwd_cfg = PathBuf::from("waldo.toml");
        let mut seeded = if legacy_cwd_cfg.exists() {
            Config::load_from_file(&legacy_cwd_cfg)?
        } else {
            let mut fresh = Config::default();
            fresh.oauth.enabled = true;
            fresh.security.mode = SecurityMode::WorkspaceWrite;
            fresh
        };
        let fallback_root = std::env::current_dir()
            .ok()
            .filter(|p| p.is_dir())
            .unwrap_or_else(user_home_dir);
        let mut normalized_roots = Vec::new();
        for root in &seeded.security.allowed_roots {
            let candidate = if root.is_relative() {
                fallback_root.join(root)
            } else {
                root.clone()
            };
            let canonical = clean_canonicalize(&candidate).unwrap_or(candidate);
            if canonical.is_dir() && !normalized_roots.contains(&canonical) {
                normalized_roots.push(canonical);
            }
        }
        if normalized_roots.is_empty() {
            normalized_roots.push(clean_canonicalize(&fallback_root).unwrap_or(fallback_root));
        }
        seeded.security.allowed_roots = normalized_roots;
        seeded.audit.log_file = Some(default_user_audit_log_path());
        seeded
    };

    if cfg.security.allowed_roots.is_empty() && cfg.workspaces.is_empty() {
        cfg.security.allowed_roots.push(user_home_dir());
    }
    cfg.ensure_workspaces_populated();
    cfg.validate()?;

    let (secrets, secrets_existed) =
        PersistedSecrets::load_readonly_for_config(&cfg, &user_cfg_path);
    Ok((cfg, user_cfg_path, secrets, cfg_existed, secrets_existed))
}

impl Config {
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read config file: {}", path.display()))?;
        let config: Config = toml::from_str(&content)
            .with_context(|| format!("Failed to parse TOML config: {}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn save_to_file(&self, path: &Path) -> Result<()> {
        self.validate()?;
        let body = toml::to_string_pretty(self).context("Failed to serialize TOML config")?;
        let header = "# Waldo 用户配置文件 (可通过 Waldo 桌面端「设置」实时修改并自动持久化)\n\n";
        write_private_file(path, &format!("{header}{body}"))
    }

    pub fn validate(&self) -> Result<()> {
        if self.server.expose_local_workspaces
            && self.workspaces.is_empty()
            && self.security.allowed_roots.is_empty()
        {
            bail!("At least one workspace or security.allowed_roots directory must be configured");
        }
        for ws in &self.workspaces {
            if ws.path.as_os_str().is_empty() {
                bail!("Workspace '{}' path cannot be empty", ws.alias);
            }
        }
        if let Some(ref cb) = self.cluster.cluster_bind
            && cb.trim().is_empty()
        {
            bail!("cluster.cluster_bind cannot be empty when specified");
        }
        for cidr_raw in &self.cluster.cluster_allow_cidrs {
            IpCidr::parse(cidr_raw).with_context(|| {
                format!("Invalid cluster.cluster_allow_cidrs entry '{cidr_raw}'")
            })?;
        }
        if self.tools.default_command_timeout_secs == 0 {
            bail!("tools.default_command_timeout_secs must be > 0");
        }
        if self.tools.max_command_timeout_secs < self.tools.default_command_timeout_secs {
            bail!(
                "tools.max_command_timeout_secs ({}) must be >= default_command_timeout_secs ({})",
                self.tools.max_command_timeout_secs,
                self.tools.default_command_timeout_secs
            );
        }
        if self.oauth.enabled {
            if self.oauth.access_token_ttl_secs == 0 {
                bail!("oauth.access_token_ttl_secs must be > 0");
            }
            if self.oauth.refresh_token_ttl_secs == 0 {
                bail!("oauth.refresh_token_ttl_secs must be > 0");
            }
        }
        if self.cluster.enabled {
            if self.cluster.heartbeat_interval_secs == 0 {
                bail!("cluster.heartbeat_interval_secs must be > 0");
            }
            if self.cluster.heartbeat_timeout_secs < self.cluster.heartbeat_interval_secs {
                bail!(
                    "cluster.heartbeat_timeout_secs ({}) must be >= heartbeat_interval_secs ({})",
                    self.cluster.heartbeat_timeout_secs,
                    self.cluster.heartbeat_interval_secs
                );
            }
        }
        Ok(())
    }

    /// Return normalized `WorkspaceProfile`s, seamlessly synthesizing from `security.allowed_roots`
    /// when `self.workspaces` is empty so legacy `waldo.toml` configs and tests work transparently.
    pub fn effective_workspaces(&self) -> Vec<WorkspaceProfile> {
        let mut used_ids = HashSet::new();
        if !self.workspaces.is_empty() {
            return self
                .workspaces
                .iter()
                .map(|ws| {
                    let alias = if ws.alias.trim().is_empty() {
                        default_workspace_alias(&ws.path)
                    } else {
                        ws.alias.trim().to_string()
                    };
                    let desired_id = if ws.id.trim().is_empty() {
                        &alias
                    } else {
                        ws.id.trim()
                    };
                    let id = make_unique_workspace_id(desired_id, &mut used_ids);
                    WorkspaceProfile {
                        id,
                        alias,
                        path: ws.path.clone(),
                        mode: ws.mode,
                        require_git_repo_for_write: ws.require_git_repo_for_write,
                    }
                })
                .collect();
        }

        self.security
            .allowed_roots
            .iter()
            .map(|root| {
                WorkspaceProfile::new(
                    root.clone(),
                    None,
                    self.security.mode,
                    self.security.require_git_repo_for_write,
                    &mut used_ids,
                )
            })
            .collect()
    }

    /// Populate `self.workspaces` from `security.allowed_roots` if empty, and synchronize
    /// `security.allowed_roots` + `security.mode` to match `self.workspaces`.
    pub fn ensure_workspaces_populated(&mut self) {
        self.workspaces = self.effective_workspaces();
        self.sync_legacy_security_from_workspaces();
    }

    /// Prune non-existent or inaccessible workspace directories before launching the desktop GUI
    /// so a deleted temporary folder in `waldo.toml` never prevents the console window from opening.
    /// Falls back to a valid existing directory (`user_home_dir()`, `current_dir()`, or `temp_dir()`)
    /// if no configured workspace directories remain on disk, returning any skipped paths.
    pub fn recover_missing_workspaces_for_gui(&mut self) -> Vec<PathBuf> {
        self.ensure_workspaces_populated();
        let cwd_base = std::env::current_dir().ok().filter(|p| p.is_dir());
        let mut skipped = Vec::new();
        let mut kept = Vec::with_capacity(self.workspaces.len());

        for mut ws in self.workspaces.drain(..) {
            let candidate = if ws.path.is_relative() {
                cwd_base
                    .as_ref()
                    .map(|base| base.join(&ws.path))
                    .unwrap_or_else(|| ws.path.clone())
            } else {
                ws.path.clone()
            };
            match clean_canonicalize(&candidate) {
                Ok(canon) if canon.is_dir() => {
                    ws.path = canon;
                    kept.push(ws);
                }
                _ => skipped.push(ws.path),
            }
        }

        if kept.is_empty() {
            let fallback = [Some(user_home_dir()), cwd_base, Some(std::env::temp_dir())]
                .into_iter()
                .flatten()
                .find_map(|cand| clean_canonicalize(&cand).ok().filter(|p| p.is_dir()))
                .unwrap_or_else(std::env::temp_dir);

            let mut used_ids = HashSet::new();
            kept.push(WorkspaceProfile::new(
                fallback,
                None,
                self.security.mode,
                self.security.require_git_repo_for_write,
                &mut used_ids,
            ));
        }

        self.workspaces = kept;
        self.sync_legacy_security_from_workspaces();
        skipped
    }

    /// Synchronize legacy `security.allowed_roots`, `security.mode`, and `security.require_git_repo_for_write`
    /// from `self.workspaces` + prune stale workspace IDs from `self.client_workspaces`.
    pub fn sync_legacy_security_from_workspaces(&mut self) {
        if self.workspaces.is_empty() {
            return;
        }
        let mut used_ids = HashSet::new();
        for ws in &mut self.workspaces {
            if ws.alias.trim().is_empty() {
                ws.alias = default_workspace_alias(&ws.path);
            } else {
                ws.alias = ws.alias.trim().to_string();
            }
            let seed = if ws.id.trim().is_empty() {
                ws.alias.clone()
            } else {
                ws.id.trim().to_string()
            };
            ws.id = make_unique_workspace_id(&seed, &mut used_ids);
        }

        self.security.allowed_roots = self.workspaces.iter().map(|w| w.path.clone()).collect();
        if let Some(max_mode) = self.workspaces.iter().map(|w| w.mode).max() {
            self.security.mode = max_mode;
        }
        self.security.require_git_repo_for_write =
            self.workspaces.iter().all(|w| w.require_git_repo_for_write);

        let valid_ids: HashSet<&str> = self.workspaces.iter().map(|w| w.id.as_str()).collect();
        let local_node_id = self.cluster.node_id.as_str();
        let local_node_alias = self.cluster.node_alias.as_str();
        self.client_workspaces.retain(|_, ids| {
            ids.retain(|entry| {
                if let Some((node_part, ws_part)) = entry.split_once('/') {
                    let is_local_ref = node_part.eq_ignore_ascii_case("local")
                        || (!local_node_id.is_empty()
                            && node_part.eq_ignore_ascii_case(local_node_id))
                        || (!local_node_alias.is_empty()
                            && node_part.eq_ignore_ascii_case(local_node_alias));
                    if is_local_ref {
                        ws_part == "*" || valid_ids.contains(ws_part)
                    } else {
                        !node_part.trim().is_empty() && !ws_part.trim().is_empty()
                    }
                } else {
                    valid_ids.contains(entry.as_str())
                }
            });
            !ids.is_empty()
        });
    }

    /// Return the subset of workspaces authorized for `client_id` (or all workspaces if unrestricted).
    pub fn workspaces_for_client(&self, client_id: Option<&str>) -> Vec<WorkspaceProfile> {
        let all = self.effective_workspaces();
        let Some(cid) = client_id.map(str::trim).filter(|s| !s.is_empty()) else {
            return all;
        };
        let Some(allowed_ids) = self.client_workspaces.get(cid) else {
            return all;
        };
        if allowed_ids.is_empty() {
            return all;
        }
        all.into_iter()
            .filter(|ws| {
                allowed_ids.iter().any(|allowed| {
                    allowed.eq_ignore_ascii_case(&ws.id) || allowed.eq_ignore_ascii_case(&ws.alias)
                })
            })
            .collect()
    }

    /// Highest `SecurityMode` across all configured workspaces (determines global union of enabled tools).
    pub fn max_workspace_security_mode(&self) -> SecurityMode {
        self.effective_workspaces()
            .into_iter()
            .map(|w| w.mode)
            .max()
            .unwrap_or(self.security.mode)
    }

    /// Resolve effective enabled tool names, intersected with the highest workspace `SecurityMode`.
    pub fn effective_enabled_tools(&self) -> Vec<String> {
        self.effective_enabled_tools_for_mode(self.max_workspace_security_mode())
    }

    /// Resolve effective enabled tool names for a specific `SecurityMode`.
    pub fn effective_enabled_tools_for_mode(&self, mode: SecurityMode) -> Vec<String> {
        resolve_enabled_tools_for_mode(mode, cfg!(windows), &self.tools.enabled)
    }

    /// Resolve the bearer auth token from environment variable only.
    pub fn resolve_auth_token(&self) -> Result<Option<String>> {
        self.resolve_auth_token_with_store(None)
    }

    /// Resolve the bearer auth token from environment variable (if set) or persisted `secrets.json`.
    pub fn resolve_auth_token_with_store(
        &self,
        secrets: Option<&PersistedSecrets>,
    ) -> Result<Option<String>> {
        if !self.server.mcp_http_enabled {
            return Ok(None);
        }
        if let Ok(val) = std::env::var(&self.server.auth_token_env)
            && !val.trim().is_empty()
        {
            return Ok(Some(val));
        }
        if let Some(stored) = secrets
            .and_then(|s| s.auth_token.as_ref())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            return Ok(Some(stored));
        }
        if self.oauth.enabled || self.server.allow_unauthenticated {
            return Ok(None);
        }
        bail!(
            "HTTP mode requires either `[oauth] enabled = true`, persisted secrets.json, or environment variable `{}`",
            self.server.auth_token_env
        )
    }

    /// Resolve optional OAuth secrets (`(client_secret, approve_password)`) from environment variables only.
    pub fn resolve_oauth_secrets(&self) -> Result<Option<(Option<String>, Option<String>)>> {
        self.resolve_oauth_secrets_with_store(None)
    }

    /// Resolve optional OAuth secrets (`(client_secret, approve_password)`) when `oauth.enabled = true`.
    /// Neither secret is required: Waldo uses PKCE `S256` public/confidential clients + local desktop
    /// approval (with per-request one-time pairing codes for headless CLI sessions) by default.
    pub fn resolve_oauth_secrets_with_store(
        &self,
        secrets: Option<&PersistedSecrets>,
    ) -> Result<Option<(Option<String>, Option<String>)>> {
        if !self.oauth.enabled {
            return Ok(None);
        }
        let approve_password = std::env::var(&self.oauth.approve_password_env)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| {
                secrets
                    .and_then(|s| s.oauth_approve_password.clone())
                    .filter(|v| !v.trim().is_empty())
            });

        let client_secret = std::env::var(&self.oauth.client_secret_env)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| {
                secrets
                    .and_then(|s| s.oauth_client_secret.clone())
                    .filter(|v| !v.trim().is_empty())
            });

        Ok(Some((client_secret, approve_password)))
    }
}

/// Vendor-neutral IPv4 / IPv6 CIDR matcher used by `cluster.cluster_allow_cidrs` to isolate
/// `/cluster/*` peer endpoints onto private LANs, VPN subnets (`10.0.0.0/8`, `100.64.0.0/10`,
/// `fc00::/7`), or explicit peer IPs without coupling to any third-party VPN SDK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl IpCidr {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            bail!("Empty CIDR string");
        }
        let (addr_part, prefix_opt) = match trimmed.split_once('/') {
            Some((a, p)) => (a.trim(), Some(p.trim())),
            None => (trimmed, None),
        };
        let ip: std::net::IpAddr = addr_part
            .parse()
            .with_context(|| format!("Invalid IP address '{addr_part}' in CIDR"))?;
        match ip {
            std::net::IpAddr::V4(v4) => {
                let prefix: u32 = match prefix_opt {
                    Some(p) => p.parse().context("Invalid IPv4 prefix length")?,
                    None => 32,
                };
                if prefix > 32 {
                    bail!("IPv4 CIDR prefix length ({prefix}) must be <= 32");
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                let net = u32::from(v4) & mask;
                Ok(Self::V4 { net, mask })
            }
            std::net::IpAddr::V6(v6) => {
                let prefix: u32 = match prefix_opt {
                    Some(p) => p.parse().context("Invalid IPv6 prefix length")?,
                    None => 128,
                };
                if prefix > 128 {
                    bail!("IPv6 CIDR prefix length ({prefix}) must be <= 128");
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                let net = u128::from(v6) & mask;
                Ok(Self::V6 { net, mask })
            }
        }
    }

    pub fn contains(&self, ip: std::net::IpAddr) -> bool {
        let canon = match ip {
            std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => std::net::IpAddr::V4(v4),
                None => std::net::IpAddr::V6(v6),
            },
            v4 @ std::net::IpAddr::V4(_) => v4,
        };
        match (self, canon) {
            (Self::V4 { net, mask }, std::net::IpAddr::V4(v4)) => (u32::from(v4) & mask) == *net,
            (Self::V6 { net, mask }, std::net::IpAddr::V6(v6)) => (u128::from(v6) & mask) == *net,
            _ => false,
        }
    }
}

/// Shared tool-set resolver for both local workspaces and remote peer worker workspaces,
/// intersecting `explicit_filter` (`[tools].enabled`) against the platform shell and `mode` ceiling.
pub fn resolve_enabled_tools_for_mode(
    mode: SecurityMode,
    is_windows: bool,
    explicit_filter: &[String],
) -> Vec<String> {
    let base: &[&str] = match mode {
        SecurityMode::ReadOnly => &["read", "ls", "find", "grep"],
        SecurityMode::WorkspaceWrite => &["read", "ls", "find", "grep", "write", "edit"],
        SecurityMode::Full => {
            if is_windows {
                &["read", "ls", "find", "grep", "write", "edit", "powershell"]
            } else {
                &["read", "ls", "find", "grep", "write", "edit", "bash"]
            }
        }
    };
    if explicit_filter.is_empty() {
        return base.iter().map(|s| (*s).to_string()).collect();
    }
    let target_shell = if is_windows { "powershell" } else { "bash" };
    let mut result = Vec::with_capacity(base.len());
    for item in explicit_filter {
        let norm = item.trim().to_lowercase();
        let mapped = if mode == SecurityMode::Full && (norm == "bash" || norm == "powershell") {
            target_shell
        } else {
            norm.as_str()
        };
        if base.contains(&mapped) && !result.iter().any(|x| x == mapped) {
            result.push(mapped.to_string());
        }
    }
    result
}

/// Canonical `[client_workspaces]` rule matcher shared between runtime MCP enforcement (`ToolRegistry`)
/// and desktop ACL chips (`WaldoApp`). Empty `rules` means unrestricted access.
#[allow(clippy::too_many_arguments)]
pub fn client_rules_allow_workspace(
    rules: &[String],
    is_local: bool,
    local_node_id: &str,
    local_node_alias: &str,
    node_id: &str,
    node_alias: &str,
    ws_id: &str,
    ws_alias: &str,
) -> bool {
    if rules.is_empty() {
        return true;
    }
    rules.iter().any(|rule| {
        let r = rule.trim();
        if let Some((node_pat, ws_pat)) = r.split_once('/') {
            let np = node_pat.trim();
            let wp = ws_pat.trim();
            let node_ok = np == "*"
                || np.eq_ignore_ascii_case(node_id)
                || (!node_alias.is_empty() && np.eq_ignore_ascii_case(node_alias))
                || (is_local
                    && (np.eq_ignore_ascii_case("local")
                        || np.eq_ignore_ascii_case("self")
                        || (!local_node_id.is_empty() && np.eq_ignore_ascii_case(local_node_id))
                        || (!local_node_alias.is_empty()
                            && np.eq_ignore_ascii_case(local_node_alias))));
            let ws_ok = wp == "*"
                || wp.eq_ignore_ascii_case(ws_id)
                || (!ws_alias.is_empty() && wp.eq_ignore_ascii_case(ws_alias));
            node_ok && ws_ok
        } else {
            is_local
                && (r.eq_ignore_ascii_case(ws_id)
                    || (!ws_alias.is_empty() && r.eq_ignore_ascii_case(ws_alias)))
        }
    })
}

/// Canonical `[client_mcp_nodes]` rule matcher controlling which MCP entry nodes a client is
/// allowed to authenticate and connect through. Empty `rules` means allowed on all MCP nodes.
pub fn client_rules_allow_mcp_node(
    rules: &[String],
    is_local: bool,
    local_node_id: &str,
    local_node_alias: &str,
    node_id: &str,
    node_alias: &str,
) -> bool {
    if rules.is_empty() {
        return true;
    }
    rules.iter().any(|rule| {
        let np = rule.trim();
        np == "*"
            || (!node_id.is_empty() && np.eq_ignore_ascii_case(node_id))
            || (!node_alias.is_empty() && np.eq_ignore_ascii_case(node_alias))
            || (is_local
                && (np.eq_ignore_ascii_case("local")
                    || np.eq_ignore_ascii_case("self")
                    || (!local_node_id.is_empty() && np.eq_ignore_ascii_case(local_node_id))
                    || (!local_node_alias.is_empty() && np.eq_ignore_ascii_case(local_node_alias))))
    })
}

pub fn parse_ip_cidrs(cidrs: &[String]) -> Result<Vec<IpCidr>> {
    cidrs
        .iter()
        .map(|raw| {
            IpCidr::parse(raw)
                .with_context(|| format!("Invalid cluster.cluster_allow_cidrs entry '{raw}'"))
        })
        .collect()
}

#[inline]
pub fn ip_allowed_by_compiled_cidrs(ip: std::net::IpAddr, cidrs: &[IpCidr]) -> bool {
    cidrs.is_empty() || cidrs.iter().any(|c| c.contains(ip))
}

pub fn ip_allowed_by_cidrs(ip: std::net::IpAddr, cidrs: &[String]) -> bool {
    if cidrs.is_empty() {
        return true;
    }
    cidrs
        .iter()
        .filter_map(|raw| IpCidr::parse(raw).ok())
        .any(|c| c.contains(ip))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn saves_and_reloads_config_with_zero_static_secrets_in_oauth_mode() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg_path = tmp.path().join("waldo.toml");

        let mut cfg = Config::default();
        cfg.server.bind = "127.0.0.1:9898".to_string();
        cfg.server.auth_token_env = "WALDO_TEST_HERMETIC_AUTH_TOKEN".to_string();
        cfg.oauth.enabled = true;
        cfg.oauth.client_id = Some("waldo-test".to_string());
        cfg.oauth.client_secret_env = "WALDO_TEST_HERMETIC_CLIENT_SECRET".to_string();
        cfg.oauth.approve_password_env = "WALDO_TEST_HERMETIC_APPROVE_PW".to_string();
        cfg.security.mode = SecurityMode::WorkspaceWrite;
        cfg.security.allowed_roots = vec![tmp.path().to_path_buf()];
        cfg.audit.log_file = Some(tmp.path().join("audit.jsonl"));

        cfg.save_to_file(&cfg_path).expect("save toml");
        let reloaded = Config::load_from_file(&cfg_path).expect("reload toml");
        assert_eq!(reloaded.server.bind, "127.0.0.1:9898");
        assert_eq!(reloaded.security.mode, SecurityMode::WorkspaceWrite);

        // In OAuth mode, no long-lived static Bearer token, client secret, or approve password is auto-generated.
        let secrets =
            PersistedSecrets::load_or_init_for_config(&reloaded, &cfg_path).expect("init secrets");
        assert!(secrets.auth_token.is_none());
        assert!(secrets.oauth_client_secret.is_none());
        assert!(secrets.oauth_approve_password.is_none());

        let resolved = reloaded
            .resolve_oauth_secrets_with_store(Some(&secrets))
            .expect("resolve oauth")
            .expect("oauth enabled");
        assert_eq!(resolved, (None, None));
        assert_eq!(
            reloaded
                .resolve_auth_token_with_store(Some(&secrets))
                .expect("resolve bearer"),
            None
        );

        // When OAuth is disabled on HTTP, a fallback static token is still initialized for CLI use,
        // and `clear_long_lived_static_secrets` cleanly removes it.
        let non_oauth_path = tmp.path().join("headless.toml");
        let mut non_oauth = reloaded.clone();
        non_oauth.oauth.enabled = false;
        let mut fallback_secrets =
            PersistedSecrets::load_or_init_for_config(&non_oauth, &non_oauth_path)
                .expect("init fallback secrets");
        assert!(
            fallback_secrets
                .auth_token
                .as_deref()
                .is_some_and(|s| s.starts_with("waldo_"))
        );
        fallback_secrets.clear_long_lived_static_secrets();
        assert!(fallback_secrets.auth_token.is_none());
    }

    #[test]
    fn persisted_ui_state_preserves_and_normalizes_update_preferences() {
        let tmp = TempDir::new().expect("tempdir");
        let ui_path = tmp.path().join("ui.json");

        // Legacy ui.json without update fields defaults to auto_check_updates = true
        std::fs::write(
            &ui_path,
            r#"{"window_width":1200,"window_height":800,"is_dark":true,"language":"zh-CN"}"#,
        )
        .unwrap();
        let legacy = PersistedUiState::load_or_default(&ui_path);
        assert!(legacy.window_blur);
        assert!(legacy.auto_check_updates);
        assert_eq!(legacy.skipped_update_version, None);

        // Blank skipped_update_version is normalized to None
        std::fs::write(
            &ui_path,
            r#"{"window_width":1200,"window_height":800,"is_dark":false,"language":"en-US","window_blur":false,"auto_check_updates":false,"skipped_update_version":"   "}"#,
        )
        .unwrap();
        let normalized = PersistedUiState::load_or_default(&ui_path);
        assert!(!normalized.window_blur);
        assert!(!normalized.auto_check_updates);
        assert_eq!(normalized.skipped_update_version, None);

        // Roundtrip with skipped version
        let mut custom = normalized;
        custom.skipped_update_version = Some("0.9.0".to_string());
        custom.save_to_file(&ui_path).unwrap();
        let reloaded = PersistedUiState::load_or_default(&ui_path);
        assert!(!reloaded.window_blur);
        assert!(!reloaded.auto_check_updates);
        assert_eq!(reloaded.skipped_update_version.as_deref(), Some("0.9.0"));
    }

    #[test]
    fn readonly_secrets_loader_and_instance_lock_preserve_safety_invariants() {
        let tmp = TempDir::new().expect("tempdir");
        let cfg_path = tmp.path().join("waldo.toml");
        let secrets_path = secrets_path_for_config(&cfg_path);

        let mut cfg = Config::default();
        cfg.oauth.enabled = false;
        cfg.server.allow_unauthenticated = false;
        cfg.security.allowed_roots = vec![tmp.path().to_path_buf()];

        // Read-only secrets load must NEVER write secrets.json to disk even when OAuth is disabled.
        let (ro_secrets, existed) = PersistedSecrets::load_readonly_for_config(&cfg, &cfg_path);
        assert!(!existed);
        assert!(!secrets_path.exists());
        assert!(ro_secrets.auth_token.is_none());

        // Exclusive advisory instance lock rejects concurrent HTTP/GUI writers and releases on drop.
        let lock1 = InstanceLock::acquire_for_config(&cfg_path).expect("first lock succeeds");
        assert!(InstanceLock::acquire_for_config(&cfg_path).is_err());
        drop(lock1);
        let _lock2 =
            InstanceLock::acquire_for_config(&cfg_path).expect("re-acquire after drop succeeds");
    }

    #[test]
    fn vendor_neutral_ip_cidr_and_peer_node_feature_validation() {
        let cidrs = vec![
            "100.64.0.0/10".to_string(),
            "10.0.0.0/8".to_string(),
            "127.0.0.1".to_string(),
            "fc00::/7".to_string(),
        ];
        assert!(ip_allowed_by_cidrs("100.101.20.5".parse().unwrap(), &cidrs));
        assert!(ip_allowed_by_cidrs(
            "100.127.255.254".parse().unwrap(),
            &cidrs
        ));
        assert!(!ip_allowed_by_cidrs("100.128.0.1".parse().unwrap(), &cidrs));
        assert!(ip_allowed_by_cidrs(
            "::ffff:10.8.0.2".parse().unwrap(),
            &cidrs
        ));
        assert!(ip_allowed_by_cidrs("fd12:3456::1".parse().unwrap(), &cidrs));
        assert!(!ip_allowed_by_cidrs(
            "203.0.113.42".parse().unwrap(),
            &cidrs
        ));

        // Pure MCP relay node (`expose_local_workspaces = false`) needs zero local workspace directories
        let mut relay_cfg = Config::default();
        relay_cfg.server.expose_local_workspaces = false;
        relay_cfg.workspaces.clear();
        relay_cfg.security.allowed_roots.clear();
        relay_cfg.cluster.cluster_allow_cidrs = cidrs;
        assert!(relay_cfg.validate().is_ok());

        relay_cfg.cluster.cluster_allow_cidrs = vec!["999.0.0.1/24".to_string()];
        assert!(relay_cfg.validate().is_err());
    }

    #[test]
    fn recover_missing_workspaces_for_gui_prunes_deleted_paths_and_falls_back_cleanly() {
        let valid_dir = TempDir::new().expect("valid tempdir");
        let missing_a = valid_dir.path().join("deleted-temp-extract-a");
        let missing_b = valid_dir.path().join("deleted-temp-extract-b");

        let mut cfg = Config::default();
        cfg.security.allowed_roots = vec![
            missing_a.clone(),
            valid_dir.path().to_path_buf(),
            missing_b.clone(),
        ];
        cfg.workspaces.clear();

        let skipped = cfg.recover_missing_workspaces_for_gui();
        assert_eq!(skipped, vec![missing_a.clone(), missing_b]);
        assert_eq!(cfg.workspaces.len(), 1);
        assert_eq!(
            cfg.workspaces[0].path,
            clean_canonicalize(valid_dir.path()).unwrap()
        );

        // When every persisted workspace directory has been deleted, GUI recovery falls back
        // to an existing local directory so window startup never aborts with os error 2/3.
        let mut all_gone = Config::default();
        all_gone.security.allowed_roots = vec![missing_a.clone()];
        all_gone.workspaces.clear();
        let skipped_all = all_gone.recover_missing_workspaces_for_gui();
        assert_eq!(skipped_all, vec![missing_a]);
        assert_eq!(all_gone.workspaces.len(), 1);
        assert!(all_gone.workspaces[0].path.is_dir());
    }

    #[test]
    fn gui_wake_listener_wakes_primary_instance_across_platforms() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let tmp = TempDir::new().expect("tempdir");
        let cfg_path = tmp.path().join("waldo.toml");

        let _lock = InstanceLock::acquire_for_config(&cfg_path).expect("primary lock");
        assert_eq!(read_instance_lock_pid(&cfg_path), Some(std::process::id()));

        let woken = Arc::new(AtomicUsize::new(0));
        let woken_cb = woken.clone();
        let listener = GuiWakeListener::bind_for_config(&cfg_path, move || {
            woken_cb.fetch_add(1, Ordering::SeqCst);
        })
        .expect("bind wake listener");

        assert!(try_wake_running_gui_instance(&cfg_path));
        assert_eq!(woken.load(Ordering::SeqCst), 1);

        drop(listener);
        assert!(!gui_wake_path_for_config(&cfg_path).exists());
        assert!(!try_wake_running_gui_instance(&cfg_path));
    }

    #[test]
    fn server_config_splits_http_and_stdio_and_migrates_legacy_mcp_enabled() {
        let fresh: Config = toml::from_str("").expect("default config");
        assert!(fresh.server.mcp_http_enabled);
        assert!(fresh.server.mcp_stdio_enabled);

        let legacy_off: Config = toml::from_str(
            r#"
            [server]
            mcp_enabled = false
            transport = "http"
            "#,
        )
        .expect("legacy disabled");
        assert!(!legacy_off.server.mcp_http_enabled);
        assert!(!legacy_off.server.mcp_stdio_enabled);

        let legacy_stdio: Config = toml::from_str(
            r#"
            [server]
            mcp_enabled = true
            transport = "stdio"
            "#,
        )
        .expect("legacy stdio");
        assert!(!legacy_stdio.server.mcp_http_enabled);
        assert!(legacy_stdio.server.mcp_stdio_enabled);

        let split: Config = toml::from_str(
            r#"
            [server]
            mcp_http_enabled = false
            mcp_stdio_enabled = true
            "#,
        )
        .expect("split config");
        assert!(!split.server.mcp_http_enabled);
        assert!(split.server.mcp_stdio_enabled);
        let serialized = toml::to_string_pretty(&split).expect("serialize");
        assert!(serialized.contains("mcp_http_enabled = false"));
        assert!(serialized.contains("mcp_stdio_enabled = true"));
        assert!(!serialized.contains("\nmcp_enabled ="));
    }
}
