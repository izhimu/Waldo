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
    pub security: SecurityConfig,
    /// Multi-workspace definitions with per-workspace alias, root path, and security boundary.
    /// Automatically migrated from `security.allowed_roots` when omitted in legacy `waldo.toml` files.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workspaces: Vec<WorkspaceProfile>,
    /// Optional per-client workspace whitelist (`client_id` -> list of `workspace.id`s).
    /// Clients absent from this map can access all configured workspaces.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub client_workspaces: BTreeMap<String, Vec<String>>,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TransportMode {
    Http,
    Stdio,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
pub struct ServerConfig {
    pub transport: TransportMode,
    pub bind: String,
    pub auth_token_env: String,
    pub allow_unauthenticated: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            transport: TransportMode::Http,
            bind: "127.0.0.1:8787".to_string(),
            auth_token_env: "WALDO_AUTH_TOKEN".to_string(),
            allow_unauthenticated: false,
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

fn default_true() -> bool {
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
            auto_check_updates: true,
            skipped_update_version: None,
        }
    }
}

impl PersistedUiState {
    pub fn clamped(mut self) -> Self {
        self.window_width = self
            .window_width
            .clamp(MIN_WINDOW_WIDTH, MAX_WINDOW_WIDTH);
        self.window_height = self
            .window_height
            .clamp(MIN_WINDOW_HEIGHT, MAX_WINDOW_HEIGHT);
        self.skipped_update_version = self
            .skipped_update_version
            .and_then(|v| {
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
        let json =
            serde_json::to_string_pretty(&clamped).context("Failed to serialize ui.json")?;
        write_private_file(path, &format!("{json}\n"))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PersistedOAuthClient {
    pub client_id: String,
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

        let needs_fallback_bearer = !cfg.oauth.enabled
            && !cfg.server.allow_unauthenticated
            && cfg.server.transport == TransportMode::Http;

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
        if self.workspaces.is_empty() && self.security.allowed_roots.is_empty() {
            bail!("At least one workspace or security.allowed_roots directory must be configured");
        }
        for ws in &self.workspaces {
            if ws.path.as_os_str().is_empty() {
                bail!("Workspace '{}' path cannot be empty", ws.alias);
            }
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
        self.security.require_git_repo_for_write = self
            .workspaces
            .iter()
            .all(|w| w.require_git_repo_for_write);

        let valid_ids: HashSet<&str> = self.workspaces.iter().map(|w| w.id.as_str()).collect();
        self.client_workspaces.retain(|_, ids| {
            ids.retain(|id| valid_ids.contains(id.as_str()));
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
        let mode_allowed: Vec<&'static str> = match mode {
            SecurityMode::ReadOnly => vec!["read", "ls", "find", "grep"],
            SecurityMode::WorkspaceWrite => vec!["read", "ls", "find", "grep", "write", "edit"],
            SecurityMode::Full => {
                if cfg!(windows) {
                    vec!["read", "ls", "find", "grep", "write", "edit", "powershell"]
                } else {
                    vec!["read", "ls", "find", "grep", "write", "edit", "bash"]
                }
            }
        };

        if self.tools.enabled.is_empty() {
            return mode_allowed.into_iter().map(String::from).collect();
        }

        let allowed_set: HashSet<&str> = mode_allowed.into_iter().collect();
        let mut result = Vec::new();
        let mut seen = HashSet::new();
        for name in &self.tools.enabled {
            let normalized = name.trim().to_lowercase();
            // Even if explicitly listed in `tools.enabled`, never exceed `mode`.
            let permitted = allowed_set.contains(normalized.as_str())
                || (mode == SecurityMode::Full
                    && (normalized == "bash" || normalized == "powershell"));
            if permitted && seen.insert(normalized.clone()) {
                result.push(normalized);
            }
        }
        result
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
        if self.server.transport == TransportMode::Stdio {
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
        std::fs::write(&ui_path, r#"{"window_width":1200,"window_height":800,"is_dark":true,"language":"zh-CN"}"#)
            .unwrap();
        let legacy = PersistedUiState::load_or_default(&ui_path);
        assert!(legacy.auto_check_updates);
        assert_eq!(legacy.skipped_update_version, None);

        // Blank skipped_update_version is normalized to None
        std::fs::write(
            &ui_path,
            r#"{"window_width":1200,"window_height":800,"is_dark":false,"language":"en-US","auto_check_updates":false,"skipped_update_version":"   "}"#,
        )
        .unwrap();
        let normalized = PersistedUiState::load_or_default(&ui_path);
        assert!(!normalized.auto_check_updates);
        assert_eq!(normalized.skipped_update_version, None);

        // Roundtrip with skipped version
        let mut custom = normalized;
        custom.skipped_update_version = Some("0.9.0".to_string());
        custom.save_to_file(&ui_path).unwrap();
        let reloaded = PersistedUiState::load_or_default(&ui_path);
        assert!(!reloaded.auto_check_updates);
        assert_eq!(reloaded.skipped_update_version.as_deref(), Some("0.9.0"));
    }
}
