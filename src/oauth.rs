use crate::config::{
    OAuthConfig, PersistedAccessToken, PersistedOAuthClient, PersistedOAuthToken,
    PersistedRefreshToken, SecurityMode, client_rules_allow_mcp_node,
};
use axum::Json;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as BASE64_STD, URL_SAFE_NO_PAD as BASE64_URL};
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::broadcast;
use url::Url;

const NONCE_TTL_SECS: u64 = 300;
const AUTH_CODE_TTL_SECS: u64 = 60;
const RESOLVED_POLL_GRACE_SECS: u64 = 60;
const REFRESH_ROTATION_GRACE_SECS: u64 = 60;
const MAX_REFRESH_GRACE_REPLAYS: u8 = 2;
const DEFAULT_SCOPE: &str = "mcp:tools";
const OAUTH_NOTIFY_CAPACITY: usize = 128;
const MAX_APPROVE_ATTEMPTS: u8 = 5;
const MIN_APPROVE_PASSWORD_LEN: usize = 8;
const OAUTH_CLEANUP_INTERVAL_MS: u64 = 30_000;
const MAX_PENDING_CONSENTS: usize = 32;
const MAX_PENDING_PER_CLIENT: usize = 6;
const MAX_AUTH_CODES: usize = 64;
const MAX_ACTIVE_OAUTH_TOKENS: usize = 256;
const MAX_DYNAMIC_CLIENTS: usize = 64;

#[derive(Debug, Clone)]
pub struct OAuthClientInfo {
    pub client_id: String,
    pub client_name: Option<String>,
    pub has_secret: bool,
    pub is_dynamic: bool,
    pub redirect_uris: Option<Vec<String>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct OAuthPendingInfo {
    pub nonce: String,
    pub pairing_code: String,
    pub client_id: String,
    pub client_name: Option<String>,
    pub redirect_uri: String,
    pub scope: String,
    pub remaining_secs: u64,
    pub pre_approved: bool,
}

#[derive(Debug, Clone)]
pub struct OAuthTokenInfo {
    pub token: String,
    pub token_preview: String,
    pub client_id: String,
    pub scope: String,
    pub resource: Option<String>,
    pub remaining_secs: u64,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct OAuthSnapshot {
    pub public_url: Option<String>,
    pub allow_dynamic_registration: bool,
    pub allowed_redirect_uris: Vec<String>,
    pub access_token_ttl_secs: u64,
    pub refresh_token_ttl_secs: u64,
    pub clients: Vec<OAuthClientInfo>,
    pub pending_consents: Vec<OAuthPendingInfo>,
    pub access_tokens: Vec<OAuthTokenInfo>,
    pub refresh_tokens: Vec<OAuthTokenInfo>,
}

#[derive(Clone)]
pub struct OAuthService {
    inner: Arc<OAuthInner>,
}

#[derive(Clone)]
struct OAuthPolicy {
    public_url: Option<String>,
    allowed_redirect_uris: Vec<String>,
    allow_dynamic_registration: bool,
    access_token_ttl: Duration,
    refresh_token_ttl: Duration,
}

impl OAuthPolicy {
    fn from_config(config: &OAuthConfig) -> Self {
        let public_url = config
            .public_url
            .as_deref()
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .filter(|u| !u.is_empty());
        Self {
            public_url,
            allowed_redirect_uris: config.allowed_redirect_uris.clone(),
            allow_dynamic_registration: config.allow_dynamic_registration,
            access_token_ttl: Duration::from_secs(config.access_token_ttl_secs.max(1)),
            refresh_token_ttl: Duration::from_secs(config.refresh_token_ttl_secs.max(1)),
        }
    }
}

struct OAuthInner {
    epoch: Instant,
    last_cleanup_ms: AtomicU64,
    enrollment_open: AtomicBool,
    local_management_enabled: AtomicBool,
    policy: std::sync::RwLock<OAuthPolicy>,
    inferred_public_url: std::sync::RwLock<Option<String>>,
    node_access_policy: std::sync::RwLock<(String, String, BTreeMap<String, Vec<String>>)>,
    posture: Mutex<(SecurityMode, Vec<String>)>,
    notify_tx: broadcast::Sender<()>,
    state: std::sync::RwLock<OAuthState>,
}

#[derive(Default)]
struct OAuthState {
    /// Optional fallback static password (e.g. `$WALDO_OAUTH_APPROVE_PASSWORD` for automated CLI use).
    /// `None` by default: Waldo uses real-time local desktop approval + per-request one-time pairing codes.
    approve_password: Option<String>,
    clients: HashMap<String, RegisteredClient>,
    pending_nonces: HashMap<String, PendingConsent>,
    auth_codes: HashMap<String, AuthCodeRecord>,
    /// Keyed by irreversible SHA-256 digest (`[u8; 32]`) of the raw Bearer access token.
    access_tokens: HashMap<[u8; 32], TokenRecord>,
    /// Keyed by irreversible SHA-256 digest (`[u8; 32]`) of the raw refresh token.
    refresh_tokens: HashMap<[u8; 32], TokenRecord>,
    /// Short 60s idempotency grace window for recently rotated refresh tokens so parallel
    /// tool calls triggering concurrent refreshes do not fail with `invalid_grant`.
    rotated_refresh_grace: HashMap<[u8; 32], RefreshRotationGrace>,
}

#[derive(Clone)]
struct RegisteredClient {
    client_name: Option<String>,
    client_secret: Option<String>,
    redirect_uris: Option<Vec<String>>,
    is_dynamic: bool,
    created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ConsentResolution {
    Waiting,
    Approved { redirect_url: String },
    Denied { redirect_url: String },
}

#[derive(Clone)]
struct PendingConsent {
    client_id: String,
    redirect_uri: String,
    scope: String,
    state: Option<String>,
    code_challenge: String,
    resource: Option<String>,
    /// Visual 6-char SAS pairing code (`XXX-XXX`) shown in both the browser and authenticated
    /// Waldo management consoles (`waldo oauth pending` / Desktop GUI). NEVER accepted by
    /// unauthenticated `POST /oauth/authorize`!
    pairing_code: String,
    /// Separate 60-bit CSPRNG one-time secret (`XXXX-XXXX-XXXX`) printed ONLY to local server
    /// terminal logs (`stderr`) when local management is enabled and NEVER rendered in HTML.
    terminal_secret: Option<String>,
    expires_at: Instant,
    failed_attempts: u8,
    resolution: ConsentResolution,
}

struct AuthCodeRecord {
    client_id: String,
    redirect_uri: String,
    scope: String,
    code_challenge: String,
    resource: Option<String>,
    expires_at: Instant,
}

#[derive(Clone)]
struct TokenRecord {
    token_preview: String,
    client_id: String,
    scope: String,
    resource: Option<String>,
    expires_at: Instant,
    created_at: DateTime<Utc>,
}

#[derive(Clone)]
struct RefreshRotationGrace {
    client_id: String,
    scope: String,
    resource: Option<String>,
    expires_at: Instant,
    remaining_replays: u8,
}

impl OAuthService {
    pub fn new(
        config: &OAuthConfig,
        static_client_secret: Option<String>,
        approve_password: impl Into<Option<String>>,
        security_mode: SecurityMode,
        enabled_tools: Vec<String>,
    ) -> Self {
        let cleaned_pw = approve_password
            .into()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let mut state = OAuthState {
            approve_password: cleaned_pw,
            ..Default::default()
        };
        if let Some(ref client_id) = config.client_id {
            let id = client_id.trim();
            if !id.is_empty() {
                state.clients.insert(
                    id.to_string(),
                    RegisteredClient {
                        client_name: None,
                        client_secret: static_client_secret,
                        redirect_uris: None,
                        is_dynamic: false,
                        created_at: Utc::now(),
                    },
                );
            }
        }

        let (notify_tx, _) = broadcast::channel(OAUTH_NOTIFY_CAPACITY);

        Self {
            inner: Arc::new(OAuthInner {
                epoch: Instant::now(),
                last_cleanup_ms: AtomicU64::new(0),
                enrollment_open: AtomicBool::new(true),
                local_management_enabled: AtomicBool::new(true),
                policy: std::sync::RwLock::new(OAuthPolicy::from_config(config)),
                inferred_public_url: std::sync::RwLock::new(None),
                node_access_policy: std::sync::RwLock::new((
                    String::new(),
                    String::new(),
                    BTreeMap::new(),
                )),
                posture: Mutex::new((security_mode, enabled_tools)),
                notify_tx,
                state: std::sync::RwLock::new(state),
            }),
        }
    }

    pub fn set_client_mcp_node_policy(
        &self,
        local_node_id: &str,
        local_node_alias: &str,
        client_mcp_nodes: &BTreeMap<String, Vec<String>>,
    ) {
        *self
            .inner
            .node_access_policy
            .write()
            .expect("oauth node access policy lock") = (
            local_node_id.trim().to_string(),
            local_node_alias.trim().to_string(),
            client_mcp_nodes.clone(),
        );
    }

    pub fn is_client_allowed_on_this_node(&self, client_id: &str) -> bool {
        let guard = self
            .inner
            .node_access_policy
            .read()
            .expect("oauth node access policy lock");
        let (local_node_id, local_node_alias, map) = &*guard;
        let Some(rules) = map.get(client_id).filter(|v| !v.is_empty()) else {
            return true;
        };
        client_rules_allow_mcp_node(
            rules,
            true,
            local_node_id,
            local_node_alias,
            local_node_id,
            local_node_alias,
        )
    }

    /// Enable or lock down new OAuth 2.1 authorization requests and dynamic client registrations.
    /// Existing approved access/refresh tokens continue functioning while locked down.
    pub fn set_enrollment_open(&self, open: bool) {
        self.inner.enrollment_open.store(open, Ordering::Relaxed);
    }

    pub fn is_enrollment_open(&self) -> bool {
        self.inner.enrollment_open.load(Ordering::Relaxed)
    }

    /// Toggle whether local host terminal logs may mint and accept one-time terminal secrets on
    /// `POST /oauth/authorize` (disabled when `cluster.management_enabled = false` on a delegated Hub).
    pub fn set_local_management_enabled(&self, enabled: bool) {
        self.inner
            .local_management_enabled
            .store(enabled, Ordering::Relaxed);
    }

    pub fn is_local_management_enabled(&self) -> bool {
        self.inner.local_management_enabled.load(Ordering::Relaxed)
    }

    pub fn update_policy(&self, config: &OAuthConfig) {
        *self
            .inner
            .policy
            .write()
            .expect("oauth policy lock poisoned") = OAuthPolicy::from_config(config);
        self.notify_changed();
    }

    pub fn approve_password(&self) -> Option<String> {
        self.inner
            .state
            .read()
            .expect("oauth state poisoned")
            .approve_password
            .clone()
    }

    pub fn has_static_approve_password(&self) -> bool {
        self.inner
            .state
            .read()
            .expect("oauth state poisoned")
            .approve_password
            .is_some()
    }

    pub fn clear_approve_password(&self) {
        let mut guard = self.inner.state.write().expect("oauth state poisoned");
        let had = guard.approve_password.take().is_some();
        drop(guard);
        if had {
            self.notify_changed();
        }
    }

    /// Ensure the configured primary static client exists (updating its secret if provided).
    pub fn sync_primary_client(&self, client_id: Option<&str>, secret: Option<String>) {
        let Some(cid) = client_id.map(str::trim).filter(|s| !s.is_empty()) else {
            return;
        };
        let mut guard = self.inner.state.write().expect("oauth state poisoned");
        let entry = guard
            .clients
            .entry(cid.to_string())
            .or_insert_with(|| RegisteredClient {
                client_name: None,
                client_secret: secret.clone(),
                redirect_uris: None,
                is_dynamic: false,
                created_at: Utc::now(),
            });
        if let Some(sec) = secret.filter(|s| !s.trim().is_empty()) {
            entry.client_secret = Some(sec);
        }
        drop(guard);
        self.notify_changed();
    }

    /// Export all registered clients (with secrets) for persistence in `secrets.json`.
    pub fn export_persisted_clients(&self) -> Vec<PersistedOAuthClient> {
        let guard = self.inner.state.read().expect("oauth state poisoned");
        let mut list: Vec<PersistedOAuthClient> = guard
            .clients
            .iter()
            .map(|(id, c)| PersistedOAuthClient {
                client_id: id.clone(),
                client_name: c.client_name.clone(),
                client_secret: c.client_secret.clone(),
                redirect_uris: c.redirect_uris.clone(),
                is_dynamic: c.is_dynamic,
                created_at: Some(c.created_at),
            })
            .collect();
        list.sort_by(|a, b| a.client_id.cmp(&b.client_id));
        list
    }

    /// Restore previously persisted clients into runtime state (preserving existing primary client if not overridden).
    pub fn restore_persisted_clients(&self, clients: &[PersistedOAuthClient]) {
        if clients.is_empty() {
            return;
        }
        let mut guard = self.inner.state.write().expect("oauth state poisoned");
        for item in clients {
            let id = item.client_id.trim();
            if id.is_empty() || guard.clients.contains_key(id) {
                continue;
            }
            guard.clients.insert(
                id.to_string(),
                RegisteredClient {
                    client_name: item.client_name.clone(),
                    client_secret: item.client_secret.clone(),
                    redirect_uris: item.redirect_uris.clone(),
                    is_dynamic: item.is_dynamic,
                    created_at: item.created_at.unwrap_or_else(Utc::now),
                },
            );
        }
    }

    /// Export non-expired access tokens as irreversible SHA-256 digests for `secrets.json` (`0600`).
    pub fn export_persisted_access_tokens(&self) -> Vec<PersistedAccessToken> {
        let now_inst = Instant::now();
        let now_utc = Utc::now();
        let mut guard = self.inner.state.write().expect("oauth state poisoned");
        Self::cleanup_expired(&mut guard, now_inst);
        Self::export_token_map(&guard.access_tokens, now_inst, now_utc)
    }

    /// Restore non-expired persisted access tokens across Waldo restarts so active cloud LLM
    /// connections survive recompiles and restarts without `401` disconnects.
    pub fn restore_persisted_access_tokens(&self, tokens: &[PersistedAccessToken]) {
        if tokens.is_empty() {
            return;
        }
        let now_utc = Utc::now();
        let now_inst = Instant::now();
        let mut guard = self.inner.state.write().expect("oauth state poisoned");
        let clients_snapshot: std::collections::HashSet<String> =
            guard.clients.keys().cloned().collect();
        Self::restore_token_map(
            &mut guard.access_tokens,
            &clients_snapshot,
            tokens,
            now_utc,
            now_inst,
        );
        drop(guard);
        for tok in tokens {
            if let Some(ref res) = tok.resource
                && self.record_authenticated_base_url(res)
            {
                break;
            }
        }
    }

    /// Export non-expired refresh tokens as irreversible SHA-256 digests for `secrets.json` (`0600`).
    pub fn export_persisted_refresh_tokens(&self) -> Vec<PersistedRefreshToken> {
        let now_inst = Instant::now();
        let now_utc = Utc::now();
        let mut guard = self.inner.state.write().expect("oauth state poisoned");
        Self::cleanup_expired(&mut guard, now_inst);
        Self::export_token_map(&guard.refresh_tokens, now_inst, now_utc)
    }

    /// Restore non-expired persisted refresh tokens across Waldo restarts (transparently migrating
    /// any legacy plaintext `token` records to irreversible SHA-256 digests).
    pub fn restore_persisted_refresh_tokens(&self, tokens: &[PersistedRefreshToken]) {
        if tokens.is_empty() {
            return;
        }
        let now_utc = Utc::now();
        let now_inst = Instant::now();
        let mut guard = self.inner.state.write().expect("oauth state poisoned");
        let clients_snapshot: std::collections::HashSet<String> =
            guard.clients.keys().cloned().collect();
        Self::restore_token_map(
            &mut guard.refresh_tokens,
            &clients_snapshot,
            tokens,
            now_utc,
            now_inst,
        );
        drop(guard);
        for tok in tokens {
            if let Some(ref res) = tok.resource
                && self.record_authenticated_base_url(res)
            {
                break;
            }
        }
    }

    fn export_token_map(
        map: &HashMap<[u8; 32], TokenRecord>,
        now_inst: Instant,
        now_utc: DateTime<Utc>,
    ) -> Vec<PersistedOAuthToken> {
        let mut list: Vec<PersistedOAuthToken> = map
            .iter()
            .filter_map(|(digest, rec)| {
                let rem = rec.expires_at.checked_duration_since(now_inst)?;
                let expires_at = now_utc + chrono::Duration::from_std(rem).ok()?;
                Some(PersistedOAuthToken {
                    token_sha256: BASE64_URL.encode(digest),
                    token_preview: rec.token_preview.clone(),
                    token: None,
                    client_id: rec.client_id.clone(),
                    scope: rec.scope.clone(),
                    resource: rec.resource.clone(),
                    expires_at,
                    created_at: rec.created_at,
                })
            })
            .collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        list
    }

    fn restore_token_map(
        target: &mut HashMap<[u8; 32], TokenRecord>,
        valid_clients: &std::collections::HashSet<String>,
        tokens: &[PersistedOAuthToken],
        now_utc: DateTime<Utc>,
        now_inst: Instant,
    ) {
        for item in tokens {
            if !valid_clients.contains(&item.client_id) {
                continue;
            }
            let Ok(rem) = (item.expires_at - now_utc).to_std() else {
                continue;
            };
            if rem.is_zero() {
                continue;
            }
            let (digest, preview) = if !item.token_sha256.trim().is_empty() {
                let Some(d) = decode_sha256_b64(item.token_sha256.trim()) else {
                    continue;
                };
                let prev = if item.token_preview.trim().is_empty() {
                    "••••••••".to_string()
                } else {
                    item.token_preview.clone()
                };
                (d, prev)
            } else if let Some(ref legacy_raw) = item.token
                && !legacy_raw.trim().is_empty()
            {
                (
                    sha256_digest(legacy_raw.trim()),
                    mask_token(legacy_raw.trim()),
                )
            } else {
                continue;
            };

            target.insert(
                digest,
                TokenRecord {
                    token_preview: preview,
                    client_id: item.client_id.clone(),
                    scope: item.scope.clone(),
                    resource: item.resource.clone(),
                    expires_at: now_inst + rem,
                    created_at: item.created_at,
                },
            );
        }
    }

    pub fn set_security_posture(&self, mode: SecurityMode, enabled_tools: Vec<String>) {
        *self.inner.posture.lock().expect("posture lock poisoned") = (mode, enabled_tools);
    }

    pub fn client_secret(&self, client_id: &str) -> Option<String> {
        let guard = self.inner.state.read().expect("oauth state poisoned");
        guard
            .clients
            .get(client_id)
            .and_then(|c| c.client_secret.clone())
    }

    /// Revoke all active access and refresh tokens belonging to a single client.
    pub fn revoke_client_tokens(&self, client_id: &str) -> (usize, usize) {
        let mut guard = self.inner.state.write().expect("oauth state poisoned");
        let before_a = guard.access_tokens.len();
        let before_r = guard.refresh_tokens.len();
        guard.access_tokens.retain(|_, v| v.client_id != client_id);
        guard.refresh_tokens.retain(|_, v| v.client_id != client_id);
        guard
            .rotated_refresh_grace
            .retain(|_, v| v.client_id != client_id);
        let revoked_a = before_a - guard.access_tokens.len();
        let revoked_r = before_r - guard.refresh_tokens.len();
        drop(guard);
        if revoked_a > 0 || revoked_r > 0 {
            self.notify_changed();
        }
        (revoked_a, revoked_r)
    }

    fn find_waiting_consent_nonce(state: &OAuthState, query: &str, now: Instant) -> Option<String> {
        let q = query.trim();
        if q.is_empty() {
            return None;
        }
        if let Some(p) = state.pending_nonces.get(q)
            && p.expires_at > now
            && matches!(p.resolution, ConsentResolution::Waiting)
        {
            return Some(q.to_string());
        }
        state
            .pending_nonces
            .iter()
            .find(|(_, p)| {
                p.expires_at > now
                    && matches!(p.resolution, ConsentResolution::Waiting)
                    && matches_pairing_code(q, &p.pairing_code)
            })
            .map(|(k, _)| k.clone())
    }

    /// Approve a pending authorization request directly from an authenticated local or remote Waldo
    /// management console (matching either exact `nonce` or the 6-char `pairing_code`).
    pub fn approve_pending_consent(&self, nonce_or_code: &str) -> bool {
        let now = Instant::now();
        let mut guard = self.inner.state.write().expect("oauth state poisoned");
        Self::cleanup_expired(&mut guard, now);

        let Some(nonce) = Self::find_waiting_consent_nonce(&guard, nonce_or_code, now) else {
            return false;
        };
        let Some(pending) = guard.pending_nonces.get(&nonce).cloned() else {
            return false;
        };

        let code = random_token();
        enforce_map_cap(&mut guard.auth_codes, MAX_AUTH_CODES, |v| v.expires_at);
        guard.auth_codes.insert(
            code.clone(),
            AuthCodeRecord {
                client_id: pending.client_id.clone(),
                redirect_uri: pending.redirect_uri.clone(),
                scope: pending.scope.clone(),
                code_challenge: pending.code_challenge.clone(),
                resource: pending.resource.clone(),
                expires_at: now + Duration::from_secs(AUTH_CODE_TTL_SECS),
            },
        );
        let redirect_url = append_query_params(
            &pending.redirect_uri,
            &[("code", &code)],
            pending.state.as_deref(),
        );
        if let Some(slot) = guard.pending_nonces.get_mut(&nonce) {
            slot.resolution = ConsentResolution::Approved { redirect_url };
            slot.expires_at = now + Duration::from_secs(RESOLVED_POLL_GRACE_SECS);
        }
        drop(guard);
        self.notify_changed();
        true
    }

    /// Reject a pending authorization request from an authenticated local or remote Waldo
    /// management console (matching either exact `nonce` or the 6-char `pairing_code`).
    pub fn reject_pending_consent(&self, nonce_or_code: &str) -> bool {
        let now = Instant::now();
        let mut guard = self.inner.state.write().expect("oauth state poisoned");
        Self::cleanup_expired(&mut guard, now);

        let Some(nonce) = Self::find_waiting_consent_nonce(&guard, nonce_or_code, now) else {
            return false;
        };
        let Some(slot) = guard.pending_nonces.get_mut(&nonce) else {
            return false;
        };
        let redirect_url = append_query_params(
            &slot.redirect_uri,
            &[
                ("error", "access_denied"),
                ("error_description", "Denied on Waldo management console"),
            ],
            slot.state.as_deref(),
        );
        slot.resolution = ConsentResolution::Denied { redirect_url };
        slot.expires_at = now + Duration::from_secs(RESOLVED_POLL_GRACE_SECS);
        drop(guard);
        self.notify_changed();
        true
    }

    /// Compatibility alias: local desktop pre-approval immediately fulfills the consent.
    pub fn pre_approve_pending_consent(&self, nonce: &str) -> bool {
        self.approve_pending_consent(nonce)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<()> {
        self.inner.notify_tx.subscribe()
    }

    pub fn generate_secret() -> String {
        random_token()
    }

    fn notify_changed(&self) {
        let _ = self.inner.notify_tx.send(());
    }

    fn maybe_cleanup_expired(&self, now: Instant) {
        let now_ms = self.inner.epoch.elapsed().as_millis() as u64;
        let last = self.inner.last_cleanup_ms.load(Ordering::Relaxed);
        if now_ms.saturating_sub(last) < OAUTH_CLEANUP_INTERVAL_MS {
            return;
        }
        if self
            .inner
            .last_cleanup_ms
            .compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            let mut guard = self.inner.state.write().expect("oauth state poisoned");
            Self::cleanup_expired(&mut guard, now);
        }
    }

    /// Fast $O(C + A + R)$ management summary for remote Hub sync & CLI status without cloning or
    /// base64-encoding full `OAuthTokenInfo` vectors.
    pub fn management_summary(
        &self,
    ) -> (Vec<OAuthPendingInfo>, Vec<(OAuthClientInfo, usize, usize)>) {
        let now = Instant::now();
        self.maybe_cleanup_expired(now);
        let guard = self.inner.state.read().expect("oauth state poisoned");

        let mut access_counts: HashMap<&str, usize> = HashMap::with_capacity(guard.clients.len());
        for rec in guard.access_tokens.values() {
            if rec.expires_at > now {
                *access_counts.entry(rec.client_id.as_str()).or_insert(0) += 1;
            }
        }
        let mut refresh_counts: HashMap<&str, usize> = HashMap::with_capacity(guard.clients.len());
        for rec in guard.refresh_tokens.values() {
            if rec.expires_at > now {
                *refresh_counts.entry(rec.client_id.as_str()).or_insert(0) += 1;
            }
        }

        let mut clients: Vec<(OAuthClientInfo, usize, usize)> = guard
            .clients
            .iter()
            .map(|(id, c)| {
                let a = access_counts.get(id.as_str()).copied().unwrap_or(0);
                let r = refresh_counts.get(id.as_str()).copied().unwrap_or(0);
                (
                    OAuthClientInfo {
                        client_id: id.clone(),
                        client_name: c.client_name.clone(),
                        has_secret: c.client_secret.is_some(),
                        is_dynamic: c.is_dynamic,
                        redirect_uris: c.redirect_uris.clone(),
                        created_at: c.created_at,
                    },
                    a,
                    r,
                )
            })
            .collect();
        clients.sort_by(|a, b| a.0.client_id.cmp(&b.0.client_id));

        let mut pending: Vec<OAuthPendingInfo> = guard
            .pending_nonces
            .iter()
            .filter(|(_, p)| {
                p.expires_at > now && matches!(p.resolution, ConsentResolution::Waiting)
            })
            .map(|(nonce, p)| OAuthPendingInfo {
                nonce: nonce.clone(),
                pairing_code: p.pairing_code.clone(),
                client_id: p.client_id.clone(),
                client_name: guard
                    .clients
                    .get(&p.client_id)
                    .and_then(|c| c.client_name.clone()),
                redirect_uri: p.redirect_uri.clone(),
                scope: p.scope.clone(),
                remaining_secs: p.expires_at.saturating_duration_since(now).as_secs(),
                pre_approved: false,
            })
            .collect();
        pending.sort_by_key(|a| std::cmp::Reverse(a.remaining_secs));

        (pending, clients)
    }

    /// Return a point-in-time snapshot of clients, active tokens, and pending consents for management UIs.
    /// Uses a shared read lock on the hot path with amortized background expiration pruning.
    pub fn snapshot(&self) -> OAuthSnapshot {
        let now = Instant::now();
        self.maybe_cleanup_expired(now);
        let guard = self.inner.state.read().expect("oauth state poisoned");

        let mut clients: Vec<OAuthClientInfo> = guard
            .clients
            .iter()
            .map(|(id, c)| OAuthClientInfo {
                client_id: id.clone(),
                client_name: c.client_name.clone(),
                has_secret: c.client_secret.is_some(),
                is_dynamic: c.is_dynamic,
                redirect_uris: c.redirect_uris.clone(),
                created_at: c.created_at,
            })
            .collect();
        clients.sort_by(|a, b| a.client_id.cmp(&b.client_id));

        let mut pending_consents: Vec<OAuthPendingInfo> = guard
            .pending_nonces
            .iter()
            .filter(|(_, p)| {
                p.expires_at > now && matches!(p.resolution, ConsentResolution::Waiting)
            })
            .map(|(nonce, p)| {
                let cname = guard
                    .clients
                    .get(&p.client_id)
                    .and_then(|c| c.client_name.clone());
                OAuthPendingInfo {
                    nonce: nonce.clone(),
                    pairing_code: p.pairing_code.clone(),
                    client_id: p.client_id.clone(),
                    client_name: cname,
                    redirect_uri: p.redirect_uri.clone(),
                    scope: p.scope.clone(),
                    remaining_secs: p.expires_at.saturating_duration_since(now).as_secs(),
                    pre_approved: false,
                }
            })
            .collect();
        pending_consents.sort_by_key(|a| std::cmp::Reverse(a.remaining_secs));

        let mut access_tokens: Vec<OAuthTokenInfo> = guard
            .access_tokens
            .iter()
            .filter(|(_, rec)| rec.expires_at > now)
            .map(|(digest, rec)| OAuthTokenInfo {
                token: format!("sha256:{}", BASE64_URL.encode(digest)),
                token_preview: rec.token_preview.clone(),
                client_id: rec.client_id.clone(),
                scope: rec.scope.clone(),
                resource: rec.resource.clone(),
                remaining_secs: rec.expires_at.saturating_duration_since(now).as_secs(),
                created_at: rec.created_at,
            })
            .collect();
        access_tokens.sort_by_key(|a| std::cmp::Reverse(a.created_at));

        let mut refresh_tokens: Vec<OAuthTokenInfo> = guard
            .refresh_tokens
            .iter()
            .filter(|(_, rec)| rec.expires_at > now)
            .map(|(digest, rec)| OAuthTokenInfo {
                token: format!("sha256:{}", BASE64_URL.encode(digest)),
                token_preview: rec.token_preview.clone(),
                client_id: rec.client_id.clone(),
                scope: rec.scope.clone(),
                resource: rec.resource.clone(),
                remaining_secs: rec.expires_at.saturating_duration_since(now).as_secs(),
                created_at: rec.created_at,
            })
            .collect();
        refresh_tokens.sort_by_key(|a| std::cmp::Reverse(a.created_at));

        let policy = self
            .inner
            .policy
            .read()
            .expect("oauth policy lock poisoned")
            .clone();
        OAuthSnapshot {
            public_url: policy.public_url,
            allow_dynamic_registration: policy.allow_dynamic_registration,
            allowed_redirect_uris: policy.allowed_redirect_uris,
            access_token_ttl_secs: policy.access_token_ttl.as_secs(),
            refresh_token_ttl_secs: policy.refresh_token_ttl.as_secs(),
            clients,
            pending_consents,
            access_tokens,
            refresh_tokens,
        }
    }

    /// Manually register a client at runtime (e.g. from the management GUI).
    pub fn register_client(
        &self,
        client_id: String,
        client_secret: Option<String>,
        redirect_uris: Option<Vec<String>>,
    ) -> Result<(), String> {
        let id = client_id.trim().to_string();
        if id.is_empty() {
            return Err("Client ID 不能为空".to_string());
        }
        let secret = client_secret
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let uris = redirect_uris.and_then(|list| {
            let cleaned: Vec<String> = list
                .into_iter()
                .map(|u| u.trim().to_string())
                .filter(|u| !u.is_empty())
                .collect();
            if cleaned.is_empty() {
                None
            } else {
                Some(cleaned)
            }
        });

        let mut guard = self.inner.state.write().expect("oauth state poisoned");
        if guard.clients.contains_key(&id) {
            return Err(format!("客户端 '{id}' 已存在"));
        }
        guard.clients.insert(
            id,
            RegisteredClient {
                client_name: None,
                client_secret: secret,
                redirect_uris: uris,
                is_dynamic: false,
                created_at: Utc::now(),
            },
        );
        drop(guard);
        self.notify_changed();
        Ok(())
    }

    /// Register or update a mesh-replicated OAuth client idempotently without failing if already present.
    pub fn upsert_client(
        &self,
        client_id: String,
        client_secret: Option<String>,
        redirect_uris: Option<Vec<String>>,
    ) -> Result<(), String> {
        let id = client_id.trim().to_string();
        if id.is_empty() {
            return Err("Client ID 不能为空".to_string());
        }
        let secret = client_secret
            .map(|s| s.trim().to_string())
            .filter(|s| !s.trim().is_empty());
        let uris = redirect_uris.and_then(|list| {
            let cleaned: Vec<String> = list
                .into_iter()
                .map(|u| u.trim().to_string())
                .filter(|u| !u.is_empty())
                .collect();
            (!cleaned.is_empty()).then_some(cleaned)
        });

        let mut guard = self.inner.state.write().expect("oauth state poisoned");
        if let Some(existing) = guard.clients.get_mut(&id) {
            if secret.is_some() {
                existing.client_secret = secret;
            }
            if uris.is_some() {
                existing.redirect_uris = uris;
            }
            existing.is_dynamic = false;
        } else {
            guard.clients.insert(
                id,
                RegisteredClient {
                    client_name: None,
                    client_secret: secret,
                    redirect_uris: uris,
                    is_dynamic: false,
                    created_at: Utc::now(),
                },
            );
        }
        drop(guard);
        self.notify_changed();
        Ok(())
    }

    /// Remove a registered client and revoke all of its tokens and pending consents.
    pub fn remove_client(&self, client_id: &str) -> bool {
        let mut guard = self.inner.state.write().expect("oauth state poisoned");
        let removed = guard.clients.remove(client_id).is_some();
        if removed {
            guard.access_tokens.retain(|_, v| v.client_id != client_id);
            guard.refresh_tokens.retain(|_, v| v.client_id != client_id);
            guard
                .rotated_refresh_grace
                .retain(|_, v| v.client_id != client_id);
            guard.pending_nonces.retain(|_, v| v.client_id != client_id);
            guard.auth_codes.retain(|_, v| v.client_id != client_id);
        }
        drop(guard);
        if removed {
            self.notify_changed();
        }
        removed
    }

    pub fn revoke_access_token(&self, token_or_hash: &str) -> bool {
        let Some(digest) = parse_token_or_hash_id(token_or_hash) else {
            return false;
        };
        let mut guard = self.inner.state.write().expect("oauth state poisoned");
        let removed = guard.access_tokens.remove(&digest).is_some();
        drop(guard);
        if removed {
            self.notify_changed();
        }
        removed
    }

    pub fn revoke_refresh_token(&self, token_or_hash: &str) -> bool {
        let Some(digest) = parse_token_or_hash_id(token_or_hash) else {
            return false;
        };
        let mut guard = self.inner.state.write().expect("oauth state poisoned");
        let removed = guard.refresh_tokens.remove(&digest).is_some();
        guard.rotated_refresh_grace.remove(&digest);
        drop(guard);
        if removed {
            self.notify_changed();
        }
        removed
    }

    /// Revoke all active access and refresh tokens. Returns `(access_revoked, refresh_revoked)`.
    pub fn revoke_all_tokens(&self) -> (usize, usize) {
        let mut guard = self.inner.state.write().expect("oauth state poisoned");
        let access = guard.access_tokens.len();
        let refresh = guard.refresh_tokens.len();
        guard.access_tokens.clear();
        guard.refresh_tokens.clear();
        guard.rotated_refresh_grace.clear();
        drop(guard);
        if access > 0 || refresh > 0 {
            self.notify_changed();
        }
        (access, refresh)
    }

    pub fn cancel_pending_consent(&self, nonce: &str) -> bool {
        self.reject_pending_consent(nonce)
    }

    pub fn update_approve_password(&self, new_password: String) -> Result<(), String> {
        let trimmed = new_password.trim();
        if trimmed.chars().count() < MIN_APPROVE_PASSWORD_LEN {
            return Err(format!(
                "管理员审批口令长度至少需 {MIN_APPROVE_PASSWORD_LEN} 个字符"
            ));
        }
        let mut guard = self.inner.state.write().expect("oauth state poisoned");
        guard.approve_password = Some(trimmed.to_string());
        drop(guard);
        self.notify_changed();
        Ok(())
    }

    /// Return the configured `oauth.public_url`, or the most recently authenticated external
    /// reverse-proxy origin inferred from verified OAuth/MCP traffic.
    pub fn effective_public_url(&self) -> Option<String> {
        if let Some(ref configured) = self
            .inner
            .policy
            .read()
            .expect("oauth policy lock poisoned")
            .public_url
        {
            return Some(configured.clone());
        }
        self.inner
            .inferred_public_url
            .read()
            .expect("oauth inferred public url lock")
            .clone()
    }

    /// Record a non-loopback external `http(s)://host[:port]` origin verified by an authenticated
    /// OAuth 2.1 or MCP request. Returns `true` if the cached inferred URL changed.
    pub fn record_authenticated_base_url(&self, raw_url: &str) -> bool {
        let Ok(parsed) = Url::parse(raw_url.trim()) else {
            return false;
        };
        if !matches!(parsed.scheme(), "http" | "https") {
            return false;
        }
        let Some(host) = parsed.host_str() else {
            return false;
        };
        let clean_host = host.trim_start_matches('[').trim_end_matches(']');
        if clean_host.is_empty()
            || clean_host.eq_ignore_ascii_case("localhost")
            || clean_host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
        {
            return false;
        }
        let authority = match parsed.port() {
            Some(port) => format!("{}://{}:{}", parsed.scheme(), host, port),
            None => format!("{}://{}", parsed.scheme(), host),
        };
        if self
            .inner
            .policy
            .read()
            .expect("oauth policy lock poisoned")
            .public_url
            .is_some()
        {
            return false;
        }
        let mut guard = self
            .inner
            .inferred_public_url
            .write()
            .expect("oauth inferred public url lock");
        if guard.as_deref() == Some(authority.as_str()) {
            false
        } else {
            *guard = Some(authority);
            true
        }
    }

    /// Resolve the external HTTPS base URL from config or strictly validated reverse-proxy headers.
    /// Only trusts `X-Forwarded-Host` / `X-Forwarded-Proto` when `Host` is absent, loopback
    /// (local reverse proxy / tunnel daemon), or matches the forwarded host.
    pub fn resolve_base_url(&self, headers: &HeaderMap) -> String {
        if let Some(ref configured) = self
            .inner
            .policy
            .read()
            .expect("oauth policy lock poisoned")
            .public_url
        {
            return configured.clone();
        }

        let direct_host = headers
            .get("host")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let trust_forwarded = direct_host.is_none_or(is_loopback_host_authority);

        let raw_proto = if trust_forwarded {
            headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.split(',').next())
                .map(str::trim)
        } else {
            None
        }
        .unwrap_or_else(|| {
            if direct_host.is_some_and(is_loopback_host_authority) {
                "http"
            } else {
                "https"
            }
        });
        let proto = if raw_proto.eq_ignore_ascii_case("http") {
            "http"
        } else {
            "https"
        };

        let candidate_host = if trust_forwarded {
            headers
                .get("x-forwarded-host")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.split(',').next())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or(direct_host)
        } else {
            direct_host
        }
        .unwrap_or("localhost");

        if is_valid_host_authority(candidate_host) {
            format!("{proto}://{candidate_host}")
        } else {
            format!("{proto}://localhost")
        }
    }

    /// Verify a Bearer access token presented to `/mcp` using a zero-allocation SHA-256 digest
    /// lookup under a shared read lock fast path.
    pub fn verify_access_token(&self, token: &str) -> Option<String> {
        self.verify_access_token_for_resource(token, None)
    }

    /// Verify a Bearer access token and enforce RFC 8707 `resource` audience binding when the token
    /// was minted for a specific target resource URI.
    pub fn verify_access_token_for_resource(
        &self,
        token: &str,
        expected_resource: Option<&str>,
    ) -> Option<String> {
        let digest = sha256_digest(token);
        let now = Instant::now();
        self.maybe_cleanup_expired(now);
        {
            let state = self.inner.state.read().expect("oauth state poisoned");
            let record = state.access_tokens.get(&digest)?;
            if record.expires_at > now {
                if !self.is_client_allowed_on_this_node(&record.client_id) {
                    return None;
                }
                if !resource_audience_matches(record.resource.as_deref(), expected_resource) {
                    return None;
                }
                return Some(record.client_id.clone());
            }
        }
        let mut state = self.inner.state.write().expect("oauth state poisoned");
        if let Some(record) = state.access_tokens.get(&digest) {
            if record.expires_at <= now {
                state.access_tokens.remove(&digest);
                return None;
            }
            if !self.is_client_allowed_on_this_node(&record.client_id) {
                return None;
            }
            if !resource_audience_matches(record.resource.as_deref(), expected_resource) {
                return None;
            }
            return Some(record.client_id.clone());
        }
        None
    }

    pub fn protected_resource_metadata(&self, headers: &HeaderMap) -> Value {
        let base = self.resolve_base_url(headers);
        json!({
            "resource": format!("{base}/mcp"),
            "authorization_servers": [base],
            "bearer_methods_supported": ["header"],
            "scopes_supported": [DEFAULT_SCOPE]
        })
    }

    pub fn authorization_server_metadata(&self, headers: &HeaderMap) -> Value {
        let base = self.resolve_base_url(headers);
        let mut meta = json!({
            "issuer": base,
            "authorization_endpoint": format!("{base}/oauth/authorize"),
            "token_endpoint": format!("{base}/oauth/token"),
            "revocation_endpoint": format!("{base}/oauth/revoke"),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic", "none"],
            "scopes_supported": [DEFAULT_SCOPE]
        });
        let allow_dynamic = self
            .inner
            .policy
            .read()
            .expect("oauth policy lock poisoned")
            .allow_dynamic_registration;
        if allow_dynamic {
            meta["registration_endpoint"] = json!(format!("{base}/oauth/register"));
        }
        meta
    }

    fn validate_redirect_uri(
        &self,
        raw_uri: &str,
        client: &RegisteredClient,
    ) -> Result<Url, &'static str> {
        let parsed = Url::parse(raw_uri).map_err(|_| "Invalid redirect_uri")?;
        if parsed.fragment().is_some() {
            return Err("redirect_uri must not contain a fragment");
        }
        let is_https = parsed.scheme() == "https";
        let is_local_http = parsed.scheme() == "http"
            && matches!(
                parsed.host_str(),
                Some("localhost") | Some("127.0.0.1") | Some("[::1]")
            );
        if !is_https && !is_local_http {
            return Err("redirect_uri must use https:// (or http://localhost for local dev)");
        }
        if let Some(ref registered) = client.redirect_uris
            && !registered.iter().any(|u| u == raw_uri)
        {
            return Err("redirect_uri does not match registered client redirect_uris");
        }
        let allowed_prefixes = self
            .inner
            .policy
            .read()
            .expect("oauth policy lock poisoned")
            .allowed_redirect_uris
            .clone();
        if !allowed_prefixes.is_empty()
            && !allowed_prefixes
                .iter()
                .any(|prefix| raw_uri.starts_with(prefix))
        {
            return Err("redirect_uri is not in oauth.allowed_redirect_uris");
        }
        Ok(parsed)
    }

    fn cleanup_expired(state: &mut OAuthState, now: Instant) {
        state.pending_nonces.retain(|_, v| v.expires_at > now);
        state.auth_codes.retain(|_, v| v.expires_at > now);
        state.access_tokens.retain(|_, v| v.expires_at > now);
        state.refresh_tokens.retain(|_, v| v.expires_at > now);
        state
            .rotated_refresh_grace
            .retain(|_, v| v.expires_at > now && v.remaining_replays > 0);
    }
}

// ---------- Axum HTTP Handlers ----------

pub async fn protected_resource_handler(
    State(oauth): State<OAuthService>,
    headers: HeaderMap,
) -> Json<Value> {
    Json(oauth.protected_resource_metadata(&headers))
}

pub async fn authorization_server_handler(
    State(oauth): State<OAuthService>,
    headers: HeaderMap,
) -> Json<Value> {
    Json(oauth.authorization_server_metadata(&headers))
}

#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    pub response_type: Option<String>,
    pub client_id: String,
    pub redirect_uri: String,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub resource: Option<String>,
}

pub async fn authorize_get_handler(
    State(oauth): State<OAuthService>,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    if !oauth.is_enrollment_open() && !oauth.has_static_approve_password() {
        return oauth_error_html(
            StatusCode::FORBIDDEN,
            "New OAuth 2.1 authorization requests are locked on this node (Management Node capability is disabled and no remote Management Node is paired).",
        );
    }
    let now = Instant::now();
    let mut guard = oauth.inner.state.write().expect("oauth state poisoned");
    OAuthService::cleanup_expired(&mut guard, now);

    // RFC 6749 §4.1.2.1 / OAuth 2.1: Validate `client_id` and `redirect_uri` FIRST.
    // Never redirect if either is unknown/invalid; once verified, redirect protocol errors to `redirect_uri`.
    let Some(client) = guard.clients.get(&q.client_id).cloned() else {
        return oauth_error_html(StatusCode::BAD_REQUEST, "Unknown OAuth client_id");
    };
    if !oauth.is_client_allowed_on_this_node(&q.client_id) {
        return oauth_error_html(
            StatusCode::FORBIDDEN,
            "This OAuth client is not permitted to connect via this MCP node.",
        );
    }
    let parsed_redirect = match oauth.validate_redirect_uri(&q.redirect_uri, &client) {
        Ok(u) => u,
        Err(msg) => return oauth_error_html(StatusCode::BAD_REQUEST, msg),
    };

    if q.response_type.as_deref() != Some("code") {
        let url = append_query_params(
            &q.redirect_uri,
            &[
                ("error", "unsupported_response_type"),
                ("error_description", "Expected response_type=code"),
            ],
            q.state.as_deref(),
        );
        return Redirect::to(&url).into_response();
    }

    let Some(code_challenge) = q.code_challenge.filter(|s| !s.trim().is_empty()) else {
        let url = append_query_params(
            &q.redirect_uri,
            &[
                ("error", "invalid_request"),
                ("error_description", "Missing required PKCE code_challenge"),
            ],
            q.state.as_deref(),
        );
        return Redirect::to(&url).into_response();
    };
    let method = q.code_challenge_method.as_deref().unwrap_or("S256");
    if method != "S256" {
        let url = append_query_params(
            &q.redirect_uri,
            &[
                ("error", "invalid_request"),
                (
                    "error_description",
                    "Unsupported code_challenge_method; OAuth 2.1 requires S256",
                ),
            ],
            q.state.as_deref(),
        );
        return Redirect::to(&url).into_response();
    }

    let waiting_for_client = guard
        .pending_nonces
        .values()
        .filter(|p| {
            p.client_id == q.client_id
                && p.expires_at > now
                && matches!(p.resolution, ConsentResolution::Waiting)
        })
        .count();
    if waiting_for_client >= MAX_PENDING_PER_CLIENT
        || guard.pending_nonces.len() >= MAX_PENDING_CONSENTS
    {
        return oauth_error_html(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many pending authorization requests. Please approve or reject existing prompts in Waldo first.",
        );
    }

    let nonce = random_token();
    let pairing_code = generate_pairing_code();
    let local_mgmt = oauth.is_local_management_enabled();
    let has_static_pw = guard.approve_password.is_some();
    let terminal_secret = local_mgmt.then(generate_terminal_secret);
    let scope = q.scope.unwrap_or_else(|| DEFAULT_SCOPE.to_string());
    let host_display = parsed_redirect.host_str().unwrap_or("unknown");
    let pending = PendingConsent {
        client_id: q.client_id.clone(),
        redirect_uri: q.redirect_uri.clone(),
        scope: scope.clone(),
        state: q.state.clone(),
        code_challenge,
        resource: q.resource.clone(),
        pairing_code: pairing_code.clone(),
        terminal_secret: terminal_secret.clone(),
        expires_at: now + Duration::from_secs(NONCE_TTL_SECS),
        failed_attempts: 0,
        resolution: ConsentResolution::Waiting,
    };
    guard.pending_nonces.insert(nonce.clone(), pending);
    drop(guard);
    oauth.notify_changed();

    if let Some(ref term_sec) = terminal_secret {
        tracing::info!(
            client_id = %q.client_id,
            redirect_host = %host_display,
            pairing_code = %pairing_code,
            terminal_approve_token = %term_sec,
            "OAuth 2.1 authorization pending — approve in Waldo Desktop / `waldo oauth approve {}`, or enter `terminal_approve_token` in browser CLI fallback",
            pairing_code
        );
    } else {
        tracing::info!(
            client_id = %q.client_id,
            redirect_host = %host_display,
            pairing_code = %pairing_code,
            "OAuth 2.1 authorization pending — verify pairing_code on paired Management Node to approve"
        );
    }

    let (sec_mode, tools) = oauth
        .inner
        .posture
        .lock()
        .expect("posture lock poisoned")
        .clone();
    html_response_with_security_headers(
        StatusCode::OK,
        render_approval_page(
            &nonce,
            &pairing_code,
            &q.client_id,
            host_display,
            &scope,
            sec_mode,
            &tools,
            local_mgmt || has_static_pw,
            None,
        ),
    )
}

#[derive(Debug, Deserialize)]
pub struct AuthorizePollQuery {
    pub nonce: String,
}

/// Lightweight browser live-poll endpoint (`GET /oauth/authorize/poll?nonce=...`) enabling
/// hands-free automatic redirect the instant the user approves or rejects in Waldo Desktop.
pub async fn authorize_poll_handler(
    State(oauth): State<OAuthService>,
    Query(q): Query<AuthorizePollQuery>,
) -> Response {
    let now = Instant::now();
    {
        let guard = oauth.inner.state.read().expect("oauth state poisoned");
        if let Some(p) = guard.pending_nonces.get(&q.nonce)
            && p.expires_at > now
            && matches!(p.resolution, ConsentResolution::Waiting)
        {
            let rem = p.expires_at.saturating_duration_since(now).as_secs();
            return (
                StatusCode::OK,
                [("cache-control", "no-store")],
                Json(json!({
                    "status": "waiting",
                    "remaining_secs": rem
                })),
            )
                .into_response();
        }
    }

    let mut guard = oauth.inner.state.write().expect("oauth state poisoned");
    OAuthService::cleanup_expired(&mut guard, now);

    match guard.pending_nonces.get(&q.nonce) {
        None => (
            StatusCode::OK,
            [("cache-control", "no-store")],
            Json(json!({ "status": "expired" })),
        )
            .into_response(),
        Some(p) if matches!(p.resolution, ConsentResolution::Waiting) => {
            let rem = p.expires_at.saturating_duration_since(now).as_secs();
            (
                StatusCode::OK,
                [("cache-control", "no-store")],
                Json(json!({
                    "status": "waiting",
                    "remaining_secs": rem
                })),
            )
                .into_response()
        }
        Some(_) => {
            let resolved = guard.pending_nonces.remove(&q.nonce).expect("checked Some");
            let (decision, location) = match resolved.resolution {
                ConsentResolution::Approved { redirect_url } => ("approved", redirect_url),
                ConsentResolution::Denied { redirect_url } => ("denied", redirect_url),
                ConsentResolution::Waiting => unreachable!(),
            };
            (
                StatusCode::OK,
                [("cache-control", "no-store")],
                Json(json!({
                    "status": "redirect",
                    "decision": decision,
                    "location": location
                })),
            )
                .into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct AuthorizeDecisionForm {
    pub nonce: String,
    pub action: String,
    pub password: Option<String>,
}

pub async fn authorize_post_handler(
    State(oauth): State<OAuthService>,
    headers: HeaderMap,
    Form(form): Form<AuthorizeDecisionForm>,
) -> Response {
    if !is_same_origin_post(&oauth, &headers) {
        return oauth_error_html(
            StatusCode::FORBIDDEN,
            "Cross-origin OAuth approval form submission blocked.",
        );
    }
    let now = Instant::now();
    let mut guard = oauth.inner.state.write().expect("oauth state poisoned");
    OAuthService::cleanup_expired(&mut guard, now);

    let Some(pending) = guard.pending_nonces.remove(&form.nonce) else {
        return oauth_error_html(
            StatusCode::BAD_REQUEST,
            "Authorization session expired or invalid. Please restart the connection from the client.",
        );
    };

    // If already approved or rejected on the local desktop console, complete redirect immediately.
    match pending.resolution {
        ConsentResolution::Approved { redirect_url }
        | ConsentResolution::Denied { redirect_url } => {
            return Redirect::to(&redirect_url).into_response();
        }
        ConsentResolution::Waiting => {}
    }

    if form.action != "approve" {
        drop(guard);
        oauth.notify_changed();
        let url = append_query_params(
            &pending.redirect_uri,
            &[
                ("error", "access_denied"),
                ("error_description", "User denied authorization"),
            ],
            pending.state.as_deref(),
        );
        return Redirect::to(&url).into_response();
    }

    let provided = form.password.as_deref().unwrap_or("");
    // SECURITY INVARIANT: `pending.pairing_code` is rendered in the public HTML page solely for
    // visual SAS verification against an authenticated Waldo console and MUST NEVER be accepted
    // here! Public web form submission only accepts the out-of-band `terminal_secret` (printed
    // exclusively to local server stderr when local management is enabled) or `approve_password`.
    let matched_terminal_secret = oauth.is_local_management_enabled()
        && pending
            .terminal_secret
            .as_deref()
            .is_some_and(|ts| matches_pairing_code(provided, ts));
    let has_static_pw = guard.approve_password.is_some();
    let matched_static_pw = guard
        .approve_password
        .as_deref()
        .is_some_and(|pw| constant_time_eq(provided.as_bytes(), pw.as_bytes()));

    if !matched_terminal_secret && !matched_static_pw {
        let attempts = pending.failed_attempts.saturating_add(1);
        if attempts >= MAX_APPROVE_ATTEMPTS {
            drop(guard);
            oauth.notify_changed();
            tracing::warn!(
                client_id = %pending.client_id,
                attempts,
                "Invalidated OAuth consent session after exceeding max failed verification attempts"
            );
            return oauth_error_html(
                StatusCode::TOO_MANY_REQUESTS,
                "终端一次性审批令牌或确认口令连续错误次数过多，本次授权会话已失效，请从客户端重新发起连接。",
            );
        }

        // Re-issue a fresh nonce with bounded remaining attempts so genuine typos can retry safely.
        let new_nonce = random_token();
        let host_display = Url::parse(&pending.redirect_uri)
            .ok()
            .and_then(|u| u.host_str().map(String::from))
            .unwrap_or_else(|| "unknown".to_string());
        let client_id = pending.client_id.clone();
        let scope = pending.scope.clone();
        let pairing_code = pending.pairing_code.clone();
        let show_cli = oauth.is_local_management_enabled() || has_static_pw;
        let remaining = MAX_APPROVE_ATTEMPTS - attempts;
        guard.pending_nonces.insert(
            new_nonce.clone(),
            PendingConsent {
                expires_at: now + Duration::from_secs(NONCE_TTL_SECS),
                failed_attempts: attempts,
                ..pending
            },
        );
        drop(guard);
        oauth.notify_changed();
        let (sec_mode, tools) = oauth
            .inner
            .posture
            .lock()
            .expect("posture lock poisoned")
            .clone();
        let err_msg = format!(
            "终端审批令牌校验未通过（剩余 {remaining} 次尝试机会）。注意页面展示的 6 位配对码仅用于核对，请在 Waldo 管理界面点击批准或执行 `waldo oauth approve {pairing_code}`。"
        );
        return html_response_with_security_headers(
            StatusCode::UNAUTHORIZED,
            render_approval_page(
                &new_nonce,
                &pairing_code,
                &client_id,
                &host_display,
                &scope,
                sec_mode,
                &tools,
                show_cli,
                Some(&err_msg),
            ),
        );
    }

    let code = random_token();
    enforce_map_cap(&mut guard.auth_codes, MAX_AUTH_CODES, |v| v.expires_at);
    guard.auth_codes.insert(
        code.clone(),
        AuthCodeRecord {
            client_id: pending.client_id,
            redirect_uri: pending.redirect_uri.clone(),
            scope: pending.scope,
            code_challenge: pending.code_challenge,
            resource: pending.resource,
            expires_at: now + Duration::from_secs(AUTH_CODE_TTL_SECS),
        },
    );
    drop(guard);
    oauth.notify_changed();

    let url = append_query_params(
        &pending.redirect_uri,
        &[("code", &code)],
        pending.state.as_deref(),
    );
    Redirect::to(&url).into_response()
}

#[derive(Debug, Deserialize)]
pub struct TokenForm {
    pub grant_type: String,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub code_verifier: Option<String>,
    pub refresh_token: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

pub async fn token_handler(
    State(oauth): State<OAuthService>,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Response {
    let (client_id, client_secret, used_basic) = extract_client_credentials(
        &headers,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
    );

    let now = Instant::now();
    let mut guard = oauth.inner.state.write().expect("oauth state poisoned");
    OAuthService::cleanup_expired(&mut guard, now);

    match form.grant_type.as_str() {
        "authorization_code" => {
            let Some(code) = form.code.as_deref() else {
                return token_error("invalid_request", "Missing authorization code");
            };
            let Some(verifier) = form.code_verifier.as_deref() else {
                return token_error("invalid_request", "Missing PKCE code_verifier");
            };
            let Some(record) = guard.auth_codes.remove(code) else {
                return token_error("invalid_grant", "Invalid or expired authorization code");
            };

            let cid = client_id
                .as_deref()
                .unwrap_or(&record.client_id)
                .to_string();
            if cid != record.client_id {
                return invalid_client_error(used_basic, "client_id mismatch");
            }
            if let Some(ref ru) = form.redirect_uri
                && ru != &record.redirect_uri
            {
                return token_error("invalid_grant", "redirect_uri mismatch");
            }
            if !verify_client_secret(&guard, &cid, client_secret.as_deref()) {
                return invalid_client_error(used_basic, "Invalid client_secret");
            }
            if !verify_pkce_s256(verifier, &record.code_challenge) {
                return token_error("invalid_grant", "PKCE code_verifier verification failed");
            }
            if !oauth.is_client_allowed_on_this_node(&cid) {
                return token_error(
                    "unauthorized_client",
                    "Client is not permitted to connect via this MCP node",
                );
            }

            let access_token = random_token();
            let refresh_token = random_token();
            let (access_ttl, refresh_ttl) = {
                let p = oauth
                    .inner
                    .policy
                    .read()
                    .expect("oauth policy lock poisoned");
                (p.access_token_ttl, p.refresh_token_ttl)
            };
            let created_at = Utc::now();
            enforce_map_cap(&mut guard.access_tokens, MAX_ACTIVE_OAUTH_TOKENS, |v| {
                v.expires_at
            });
            guard.access_tokens.insert(
                sha256_digest(&access_token),
                TokenRecord {
                    token_preview: mask_token(&access_token),
                    client_id: record.client_id.clone(),
                    scope: record.scope.clone(),
                    resource: record.resource.clone(),
                    expires_at: now + access_ttl,
                    created_at,
                },
            );
            enforce_map_cap(&mut guard.refresh_tokens, MAX_ACTIVE_OAUTH_TOKENS, |v| {
                v.expires_at
            });
            guard.refresh_tokens.insert(
                sha256_digest(&refresh_token),
                TokenRecord {
                    token_preview: mask_token(&refresh_token),
                    client_id: record.client_id,
                    scope: record.scope.clone(),
                    resource: record.resource,
                    expires_at: now + refresh_ttl,
                    created_at,
                },
            );
            drop(guard);
            oauth.notify_changed();

            tracing::info!(client_id = %cid, "Issued OAuth access_token via authorization_code");

            (
                StatusCode::OK,
                [("cache-control", "no-store"), ("pragma", "no-cache")],
                Json(json!({
                    "access_token": access_token,
                    "token_type": "Bearer",
                    "expires_in": access_ttl.as_secs(),
                    "refresh_token": refresh_token,
                    "scope": record.scope
                })),
            )
                .into_response()
        }
        "refresh_token" => {
            let Some(rt) = form.refresh_token.as_deref() else {
                return token_error("invalid_request", "Missing refresh_token");
            };
            let rt_digest = sha256_digest(rt);
            let (rec_client_id, rec_scope, rec_resource, from_grace) =
                if let Some(record) = guard.refresh_tokens.remove(&rt_digest) {
                    (record.client_id, record.scope, record.resource, false)
                } else if let Some(grace) = guard.rotated_refresh_grace.get_mut(&rt_digest)
                    && grace.expires_at > now
                    && grace.remaining_replays > 0
                {
                    grace.remaining_replays -= 1;
                    let info = (
                        grace.client_id.clone(),
                        grace.scope.clone(),
                        grace.resource.clone(),
                        true,
                    );
                    if grace.remaining_replays == 0 {
                        guard.rotated_refresh_grace.remove(&rt_digest);
                    }
                    info
                } else {
                    return token_error("invalid_grant", "Invalid or expired refresh_token");
                };

            let cid = client_id.as_deref().unwrap_or(&rec_client_id).to_string();
            if cid != rec_client_id || !verify_client_secret(&guard, &cid, client_secret.as_deref())
            {
                return invalid_client_error(used_basic, "Invalid client credentials");
            }
            if !oauth.is_client_allowed_on_this_node(&cid) {
                return token_error(
                    "unauthorized_client",
                    "Client is not permitted to connect via this MCP node",
                );
            }

            if !from_grace {
                guard.rotated_refresh_grace.insert(
                    rt_digest,
                    RefreshRotationGrace {
                        client_id: rec_client_id.clone(),
                        scope: rec_scope.clone(),
                        resource: rec_resource.clone(),
                        expires_at: now + Duration::from_secs(REFRESH_ROTATION_GRACE_SECS),
                        remaining_replays: MAX_REFRESH_GRACE_REPLAYS,
                    },
                );
            }

            let (access_ttl, refresh_ttl) = {
                let p = oauth
                    .inner
                    .policy
                    .read()
                    .expect("oauth policy lock poisoned");
                (p.access_token_ttl, p.refresh_token_ttl)
            };
            let new_access = random_token();
            let new_refresh = random_token();
            let created_at = Utc::now();
            enforce_map_cap(&mut guard.access_tokens, MAX_ACTIVE_OAUTH_TOKENS, |v| {
                v.expires_at
            });
            guard.access_tokens.insert(
                sha256_digest(&new_access),
                TokenRecord {
                    token_preview: mask_token(&new_access),
                    client_id: rec_client_id.clone(),
                    scope: rec_scope.clone(),
                    resource: rec_resource.clone(),
                    expires_at: now + access_ttl,
                    created_at,
                },
            );
            enforce_map_cap(&mut guard.refresh_tokens, MAX_ACTIVE_OAUTH_TOKENS, |v| {
                v.expires_at
            });
            guard.refresh_tokens.insert(
                sha256_digest(&new_refresh),
                TokenRecord {
                    token_preview: mask_token(&new_refresh),
                    client_id: rec_client_id,
                    scope: rec_scope.clone(),
                    resource: rec_resource,
                    expires_at: now + refresh_ttl,
                    created_at,
                },
            );
            drop(guard);
            oauth.notify_changed();

            tracing::info!(
                client_id = %cid,
                grace_replay = from_grace,
                "Rotated OAuth access_token via refresh_token"
            );

            (
                StatusCode::OK,
                [("cache-control", "no-store"), ("pragma", "no-cache")],
                Json(json!({
                    "access_token": new_access,
                    "token_type": "Bearer",
                    "expires_in": access_ttl.as_secs(),
                    "refresh_token": new_refresh,
                    "scope": rec_scope
                })),
            )
                .into_response()
        }
        _ => token_error("unsupported_grant_type", "Unsupported grant_type"),
    }
}

#[derive(Debug, Deserialize)]
pub struct RevokeForm {
    pub token: String,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
}

pub async fn revoke_handler(
    State(oauth): State<OAuthService>,
    headers: HeaderMap,
    Form(form): Form<RevokeForm>,
) -> Response {
    let (client_id, client_secret, used_basic) = extract_client_credentials(
        &headers,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
    );

    let mut guard = oauth.inner.state.write().expect("oauth state poisoned");
    if let Some(cid) = client_id.as_deref()
        && !verify_client_secret(&guard, cid, client_secret.as_deref())
    {
        return invalid_client_error(used_basic, "Invalid client credentials");
    }

    let digest = sha256_digest(&form.token);
    guard.access_tokens.remove(&digest);
    guard.refresh_tokens.remove(&digest);
    guard.rotated_refresh_grace.remove(&digest);
    drop(guard);
    oauth.notify_changed();
    StatusCode::OK.into_response()
}

#[derive(Debug, Deserialize)]
pub struct DynamicRegisterRequest {
    pub client_name: Option<String>,
    pub redirect_uris: Vec<String>,
    pub token_endpoint_auth_method: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct DynamicRegisterResponse {
    pub client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    pub redirect_uris: Vec<String>,
    pub token_endpoint_auth_method: String,
    pub grant_types: Vec<&'static str>,
    pub response_types: Vec<&'static str>,
}

pub async fn register_handler(
    State(oauth): State<OAuthService>,
    Json(req): Json<DynamicRegisterRequest>,
) -> Response {
    if !oauth.is_enrollment_open() && !oauth.has_static_approve_password() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "access_denied",
                "error_description": "Dynamic client registration is locked because Management Node capability is disabled on this node"
            })),
        )
            .into_response();
    }
    let allow_dynamic = oauth
        .inner
        .policy
        .read()
        .expect("oauth policy lock poisoned")
        .allow_dynamic_registration;
    if !allow_dynamic {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "access_denied",
                "error_description": "Dynamic client registration is disabled on this server"
            })),
        )
            .into_response();
    }

    if req.redirect_uris.is_empty() {
        return token_error("invalid_redirect_uri", "redirect_uris must not be empty");
    }

    let dummy_client = RegisteredClient {
        client_name: None,
        client_secret: None,
        redirect_uris: None,
        is_dynamic: true,
        created_at: Utc::now(),
    };
    for uri in &req.redirect_uris {
        if let Err(msg) = oauth.validate_redirect_uri(uri, &dummy_client) {
            return token_error("invalid_redirect_uri", msg);
        }
    }

    let auth_method = req
        .token_endpoint_auth_method
        .unwrap_or_else(|| "client_secret_post".to_string());
    if !matches!(
        auth_method.as_str(),
        "none" | "client_secret_post" | "client_secret_basic"
    ) {
        return token_error(
            "invalid_client_metadata",
            "Unsupported token_endpoint_auth_method; expected none, client_secret_post, or client_secret_basic",
        );
    }
    let client_id = format!("waldo_{}", random_token());
    let client_secret = if auth_method == "none" {
        None
    } else {
        Some(random_token())
    };

    let mut guard = oauth.inner.state.write().expect("oauth state poisoned");
    let dynamic_count = guard.clients.values().filter(|c| c.is_dynamic).count();
    if dynamic_count >= MAX_DYNAMIC_CLIENTS {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "error": "temporarily_unavailable",
                "error_description": "Maximum number of dynamically registered clients reached"
            })),
        )
            .into_response();
    }
    guard.clients.insert(
        client_id.clone(),
        RegisteredClient {
            client_name: req
                .client_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from),
            client_secret: client_secret.clone(),
            redirect_uris: Some(req.redirect_uris.clone()),
            is_dynamic: true,
            created_at: Utc::now(),
        },
    );
    drop(guard);
    oauth.notify_changed();

    tracing::info!(
        client_id = %client_id,
        client_name = req.client_name.as_deref().unwrap_or("-"),
        "Dynamically registered OAuth client"
    );

    (
        StatusCode::CREATED,
        Json(DynamicRegisterResponse {
            client_id,
            client_secret,
            redirect_uris: req.redirect_uris,
            token_endpoint_auth_method: auth_method,
            grant_types: vec!["authorization_code", "refresh_token"],
            response_types: vec!["code"],
        }),
    )
        .into_response()
}

// ---------- Helpers ----------

fn verify_client_secret(
    state: &OAuthState,
    client_id: &str,
    provided_secret: Option<&str>,
) -> bool {
    let Some(client) = state.clients.get(client_id) else {
        return false;
    };
    match &client.client_secret {
        Some(expected) => provided_secret
            .map(|p| constant_time_eq(p.as_bytes(), expected.as_bytes()))
            .unwrap_or(false),
        None => true,
    }
}

fn extract_client_credentials(
    headers: &HeaderMap,
    form_client_id: Option<&str>,
    form_client_secret: Option<&str>,
) -> (Option<String>, Option<String>, bool) {
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        let trimmed = auth.trim();
        if trimmed.len() >= 6 && trimmed[..6].eq_ignore_ascii_case("basic ") {
            let encoded = trimmed[6..].trim();
            if let Ok(decoded_bytes) = BASE64_STD.decode(encoded)
                && let Ok(decoded) = String::from_utf8(decoded_bytes)
                && let Some((raw_id, raw_secret)) = decoded.split_once(':')
            {
                // RFC 6749 §2.3.1: client_id and client_secret in HTTP Basic are form-url-encoded.
                return (
                    Some(decode_form_component(raw_id)),
                    Some(decode_form_component(raw_secret)),
                    true,
                );
            }
        }
    }
    (
        form_client_id.map(String::from),
        form_client_secret.map(String::from),
        false,
    )
}

fn decode_form_component(s: &str) -> String {
    if !s.contains('%') && !s.contains('+') {
        return s.to_string();
    }
    url::form_urlencoded::parse(format!("v={s}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| s.to_string())
}

fn verify_pkce_s256(verifier: &str, expected_challenge: &str) -> bool {
    if verifier.len() < 43 || verifier.len() > 128 {
        return false;
    }
    // RFC 7636 §4.1: `code-verifier = 43*128unreserved` (`ALPHA / DIGIT / "-" / "." / "_" / "~"`)
    if !verifier
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    {
        return false;
    }
    let digest = Sha256::digest(verifier.as_bytes());
    let computed = BASE64_URL.encode(digest);
    constant_time_eq(computed.as_bytes(), expected_challenge.as_bytes())
}

fn enforce_map_cap<K, V, F>(map: &mut HashMap<K, V>, cap: usize, mut key_fn: F)
where
    K: Clone + Eq + std::hash::Hash,
    F: FnMut(&V) -> Instant,
{
    while map.len() >= cap {
        let Some(oldest) = map
            .iter()
            .min_by_key(|(_, v)| key_fn(v))
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        map.remove(&oldest);
    }
}

fn is_loopback_host_authority(authority: &str) -> bool {
    let Ok(parsed) = Url::parse(&format!("http://{authority}")) else {
        return false;
    };
    matches!(
        parsed.host_str(),
        Some("localhost") | Some("127.0.0.1") | Some("[::1]")
    )
}

fn is_valid_host_authority(authority: &str) -> bool {
    if authority.is_empty()
        || authority.len() > 253
        || !authority
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'))
    {
        return false;
    }
    let Ok(parsed) = Url::parse(&format!("https://{authority}")) else {
        return false;
    };
    parsed.host_str().is_some()
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.path() == "/"
        && parsed.query().is_none()
        && parsed.fragment().is_none()
}

fn resource_audience_matches(
    token_resource: Option<&str>,
    expected_resource: Option<&str>,
) -> bool {
    let (Some(bound), Some(expected)) = (
        token_resource.map(str::trim).filter(|s| !s.is_empty()),
        expected_resource.map(str::trim).filter(|s| !s.is_empty()),
    ) else {
        return true;
    };
    let norm_bound = bound.trim_end_matches('/');
    let norm_expected = expected.trim_end_matches('/');
    if norm_bound.eq_ignore_ascii_case(norm_expected) {
        return true;
    }
    if let (Ok(ub), Ok(ue)) = (Url::parse(norm_bound), Url::parse(norm_expected)) {
        return ub.scheme().eq_ignore_ascii_case(ue.scheme())
            && ub.host_str().map(str::to_ascii_lowercase)
                == ue.host_str().map(str::to_ascii_lowercase)
            && ub.port_or_known_default() == ue.port_or_known_default()
            && ub.path().trim_end_matches('/') == ue.path().trim_end_matches('/');
    }
    false
}

fn is_same_origin_post(oauth: &OAuthService, headers: &HeaderMap) -> bool {
    let Some(origin_raw) = headers.get("origin").and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let trimmed = origin_raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    let Ok(origin_url) = Url::parse(trimmed) else {
        return false;
    };
    let expected_base = oauth.resolve_base_url(headers);
    if let Ok(base_url) = Url::parse(&expected_base)
        && origin_url.host_str().map(str::to_ascii_lowercase)
            == base_url.host_str().map(str::to_ascii_lowercase)
        && origin_url.port_or_known_default() == base_url.port_or_known_default()
    {
        return true;
    }
    if let Some(host_hdr) = headers.get("host").and_then(|v| v.to_str().ok())
        && let Ok(host_url) = Url::parse(&format!("http://{}", host_hdr.trim()))
        && origin_url.host_str().map(str::to_ascii_lowercase)
            == host_url.host_str().map(str::to_ascii_lowercase)
    {
        return true;
    }
    false
}

fn sha256_digest(raw: &str) -> [u8; 32] {
    Sha256::digest(raw.as_bytes()).into()
}

fn decode_sha256_b64(encoded: &str) -> Option<[u8; 32]> {
    let bytes = BASE64_URL.decode(encoded).ok()?;
    bytes.try_into().ok()
}

fn parse_token_or_hash_id(token_or_hash: &str) -> Option<[u8; 32]> {
    let trimmed = token_or_hash.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(b64) = trimmed.strip_prefix("sha256:") {
        return decode_sha256_b64(b64);
    }
    Some(sha256_digest(trimmed))
}

fn mask_token(token: &str) -> String {
    let chars: Vec<char> = token.chars().collect();
    if chars.len() <= 12 {
        return "••••••••".to_string();
    }
    let prefix: String = chars.iter().take(8).collect();
    let suffix: String = chars.iter().skip(chars.len() - 4).collect();
    format!("{prefix}…{suffix}")
}

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    BASE64_URL.encode(bytes)
}

#[inline]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    crate::cluster::crypto::constant_time_eq_bytes(a, b)
}

fn append_query_params(base: &str, params: &[(&str, &str)], state: Option<&str>) -> String {
    if let Ok(mut url) = Url::parse(base) {
        {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in params {
                pairs.append_pair(k, v);
            }
            if let Some(st) = state {
                pairs.append_pair("state", st);
            }
        }
        url.to_string()
    } else {
        base.to_string()
    }
}

fn token_error(error: &'static str, description: &'static str) -> Response {
    (
        StatusCode::BAD_REQUEST,
        [("cache-control", "no-store"), ("pragma", "no-cache")],
        Json(json!({
            "error": error,
            "error_description": description
        })),
    )
        .into_response()
}

/// RFC 6749 §5.2: `invalid_client` MUST return HTTP 401 Unauthorized (with `WWW-Authenticate` when Basic auth was used).
fn invalid_client_error(used_basic_auth: bool, description: &'static str) -> Response {
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        [("cache-control", "no-store"), ("pragma", "no-cache")],
        Json(json!({
            "error": "invalid_client",
            "error_description": description
        })),
    )
        .into_response();
    if used_basic_auth {
        resp.headers_mut().insert(
            axum::http::header::WWW_AUTHENTICATE,
            axum::http::HeaderValue::from_static("Basic realm=\"waldo-oauth\""),
        );
    }
    resp
}

fn html_response_with_security_headers(status: StatusCode, body: String) -> Response {
    (
        status,
        [
            ("cache-control", "no-store"),
            ("x-frame-options", "DENY"),
            ("x-content-type-options", "nosniff"),
            ("referrer-policy", "no-referrer"),
            (
                "content-security-policy",
                "default-src 'self' 'unsafe-inline' data:; frame-ancestors 'none'; form-action 'self'",
            ),
        ],
        Html(body),
    )
        .into_response()
}

const WALDO_INLINE_LOGO_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256" width="40" height="40" fill="none" style="flex-shrink:0;"><path d="M 72 8 L 184 8 C 226 8 248 30 248 72 L 248 184 C 248 226 226 248 184 248 L 72 248 C 30 248 8 226 8 184 L 8 72 C 8 30 30 8 72 8 Z" fill="#13231E" stroke="#6EE7B7" stroke-opacity="0.24" stroke-width="3.5"/><path d="M 52 162 L 128 203 L 204 162 L 204 174 C 204 177 202 180 199 182 L 134 217 C 130 219 126 219 122 217 L 57 182 C 54 180 52 177 52 174 Z" fill="#134B38"/><path d="M 128 117 L 200 156 C 205 159 205 165 200 168 L 133 204 C 130 206 126 206 123 204 L 56 168 C 51 165 51 159 56 156 Z" fill="#248564"/><path d="M 63 125 L 128 160 L 193 125 L 193 137 C 193 140 191 143 188 145 L 134 174 C 130 176 126 176 122 174 L 68 145 C 65 143 63 140 63 137 Z" fill="#117E5A"/><path d="M 128 86 L 189 119 C 194 122 194 128 189 131 L 133 161 C 130 163 126 163 123 161 L 67 131 C 62 128 62 122 67 119 Z" fill="#34D399"/><path d="M 52 88 L 128 129 L 204 88 L 204 100 C 204 103 202 106 199 108 L 134 143 C 130 145 126 145 122 143 L 57 108 C 54 106 52 103 52 100 Z" fill="#63CFA6"/><path d="M 128 43 L 200 82 C 205 85 205 91 200 94 L 133 130 C 130 132 126 132 123 130 L 56 94 C 51 91 51 85 56 82 Z" fill="#E8FBF3"/><g transform="translate(128, 87) scale(1, 0.56) rotate(-45)" fill="none" stroke-linecap="round" stroke-linejoin="round"><path d="M -21 7 L -21 -21 L 7 -21" stroke="#0D8560" stroke-width="8.5"/><path d="M -7 21 L 21 21 L 21 -7" stroke="#0D8560" stroke-width="8.5"/><rect x="-7.5" y="-7.5" width="15" height="15" rx="4" fill="#F59E0B"/></g></svg>"##;

const WALDO_FAVICON_DATA_URI: &str = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 256 256'%3E%3Cpath d='M 72 8 L 184 8 C 226 8 248 30 248 72 L 248 184 C 248 226 226 248 184 248 L 72 248 C 30 248 8 226 8 184 L 8 72 C 8 30 30 8 72 8 Z' fill='%2313231E'/%3E%3Cpath d='M 128 117 L 200 156 C 205 159 205 165 200 168 L 133 204 C 130 206 126 206 123 204 L 56 168 C 51 165 51 159 56 156 Z' fill='%23248564'/%3E%3Cpath d='M 128 86 L 189 119 C 194 122 194 128 189 131 L 133 161 C 130 163 126 163 123 161 L 67 131 C 62 128 62 122 67 119 Z' fill='%2334D399'/%3E%3Cpath d='M 128 43 L 200 82 C 205 85 205 91 200 94 L 133 130 C 130 132 126 132 123 130 L 56 94 C 51 91 51 85 56 82 Z' fill='%23E8FBF3'/%3E%3Cg transform='translate(128,87) scale(1,0.56) rotate(-45)' fill='none' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M -21 7 L -21 -21 L 7 -21' stroke='%230D8560' stroke-width='9'/%3E%3Cpath d='M -7 21 L 21 21 L 21 -7' stroke='%230D8560' stroke-width='9'/%3E%3Crect x='-8' y='-8' width='16' height='16' rx='4' fill='%23F59E0B'/%3E%3C/g%3E%3C/svg%3E";

fn oauth_error_html(status: StatusCode, message: &str) -> Response {
    let safe = html_escape(message);
    html_response_with_security_headers(
        status,
        format!(
            "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><link rel=\"icon\" type=\"image/svg+xml\" href=\"{WALDO_FAVICON_DATA_URI}\"><title>Waldo OAuth Error</title></head><body style=\"font-family:system-ui,-apple-system,sans-serif;background:#09090b;color:#fafafa;margin:0;padding:24px;display:flex;justify-content:center;align-items:center;min-height:100vh;\"><div style=\"background:#141419;border:1px solid rgba(255,255,255,0.12);border-radius:16px;max-width:440px;width:100%;padding:26px;\"><div style=\"display:flex;align-items:center;gap:12px;margin-bottom:14px;\">{WALDO_INLINE_LOGO_SVG}<h2 style=\"margin:0;font-size:18px;\">授权请求无效</h2></div><p style=\"margin:0;color:#ef4444;font-size:14px;line-height:1.6;\">{safe}</p></div></body></html>"
        ),
    )
}

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

/// Generate a 6-character unambiguous human-verifiable visual SAS pairing code (`XXX-XXX`), e.g. `K7M-9P2`.
fn generate_pairing_code() -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut raw = [0u8; 6];
    rand::rng().fill_bytes(&mut raw);
    let mut out = String::with_capacity(7);
    for (idx, b) in raw.iter().enumerate() {
        if idx == 3 {
            out.push('-');
        }
        out.push(ALPHABET[(b & 0x1F) as usize] as char);
    }
    out
}

/// Generate an independent 12-character (60-bit CSPRNG) one-time terminal secret (`XXXX-XXXX-XXXX`)
/// printed exclusively to local server logs (`stderr`) and NEVER included in HTML responses.
fn generate_terminal_secret() -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut raw = [0u8; 12];
    rand::rng().fill_bytes(&mut raw);
    let mut out = String::with_capacity(14);
    for (idx, b) in raw.iter().enumerate() {
        if idx == 4 || idx == 8 {
            out.push('-');
        }
        out.push(ALPHABET[(b & 0x1F) as usize] as char);
    }
    out
}

fn matches_pairing_code(provided: &str, expected: &str) -> bool {
    let norm_provided: Vec<u8> = provided
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'-')
        .map(|b| b.to_ascii_uppercase())
        .collect();
    let norm_expected: Vec<u8> = expected
        .bytes()
        .filter(|b| *b != b'-')
        .map(|b| b.to_ascii_uppercase())
        .collect();
    !norm_expected.is_empty() && constant_time_eq(&norm_provided, &norm_expected)
}

#[allow(clippy::too_many_arguments)]
fn render_approval_page(
    nonce: &str,
    pairing_code: &str,
    client_id: &str,
    redirect_host: &str,
    scope: &str,
    mode: SecurityMode,
    tools: &[String],
    show_cli_form: bool,
    error_msg: Option<&str>,
) -> String {
    let safe_nonce = html_escape(nonce);
    let safe_pairing = html_escape(pairing_code);
    let safe_client = html_escape(client_id);
    let safe_host = html_escape(redirect_host);
    let safe_scope = html_escape(scope);
    let safe_tools = html_escape(&tools.join(", "));
    let details_open = if error_msg.is_some() { " open" } else { "" };
    let cli_details_html = if show_cli_form {
        format!(
            r##"<details{details_open} style="margin-bottom:14px;border:1px solid rgba(255,255,255,0.08);border-radius:10px;padding:10px 12px;background:#0f0f13;">
        <summary id="w-cli-summary" style="font-size:12.5px;color:#a1a1aa;cursor:pointer;user-select:none;">无桌面端 / 容器日志模式：输入服务端终端打印的审批令牌</summary>
        <div style="margin-top:10px;display:flex;gap:8px;">
          <input id="w-cli-input" type="password" name="password" placeholder="输入服务端日志中的 terminal_approve_token" style="flex:1;box-sizing:border-box;padding:9px 11px;border-radius:9px;border:1px solid rgba(255,255,255,0.14);background:#09090b;color:#fafafa;font-size:13.5px;outline:none;">
          <button id="w-cli-submit" type="submit" name="action" value="approve" style="padding:9px 16px;border-radius:9px;border:none;background:#fafafa;color:#09090b;font-weight:600;font-size:13.5px;cursor:pointer;white-space:nowrap;">验证批准</button>
        </div>
      </details>"##
        )
    } else {
        String::new()
    };
    let mode_label_zh = match mode {
        SecurityMode::ReadOnly => "read-only（仅只读）",
        SecurityMode::WorkspaceWrite => "workspace-write（工作区读写）",
        SecurityMode::Full => "full（含受控 Shell 执行）",
    };
    let mode_label_en = match mode {
        SecurityMode::ReadOnly => "read-only (Read-Only)",
        SecurityMode::WorkspaceWrite => "workspace-write (Workspace Write)",
        SecurityMode::Full => "full (Guarded Shell Enabled)",
    };
    let error_html = error_msg
        .map(|m| {
            format!(
                "<div style=\"background:rgba(239,68,68,0.12);color:#f87171;border:1px solid rgba(239,68,68,0.28);padding:10px 12px;border-radius:10px;margin-bottom:16px;font-size:13.5px;\">{}</div>",
                html_escape(m)
            )
        })
        .unwrap_or_default();

    format!(
        r##"<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <link rel="icon" type="image/svg+xml" href="{WALDO_FAVICON_DATA_URI}">
  <title>Waldo MCP · Local Device Approval</title>
  <style>
    @keyframes waldoPulse {{ 0%, 100% {{ opacity: 1; transform: scale(1); }} 50% {{ opacity: 0.45; transform: scale(0.88); }} }}
  </style>
</head>
<body style="font-family:system-ui,-apple-system,sans-serif;background:#09090b;color:#fafafa;margin:0;padding:24px;display:flex;justify-content:center;align-items:center;min-height:100vh;box-sizing:border-box;">
  <div style="background:#141419;border:1px solid rgba(255,255,255,0.12);border-radius:18px;max-width:460px;width:100%;padding:28px;box-shadow:0 24px 60px rgba(0,0,0,0.55);">
    <div style="display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:10px;">
      <div style="display:flex;align-items:center;gap:12px;">
        {WALDO_INLINE_LOGO_SVG}
        <div>
          <h2 id="w-title" style="margin:0;font-size:19px;color:#fafafa;letter-spacing:-0.01em;">请在本地 Waldo 批准接入</h2>
          <div style="font-size:12px;color:#8e8e98;margin-top:2px;">Zero Static Secrets · Local Device Approval</div>
        </div>
      </div>
      <button id="w-lang-btn" type="button" style="background:#1e1e26;border:1px solid rgba(255,255,255,0.14);color:#d4d4d8;border-radius:8px;padding:5px 10px;font-size:12px;font-weight:600;cursor:pointer;flex-shrink:0;">EN</button>
    </div>
    <p id="w-desc" style="margin:0 0 16px 0;font-size:13.5px;color:#a1a1aa;line-height:1.6;">请核对下方配对码与本机 Waldo 弹窗一致，在桌面端点击「<strong style="color:#fafafa;">本机批准接入</strong>」后本页将自动完成跳转。</p>
    {error_html}
    <div id="w-code-box" style="background:#0b0b0e;border:1px solid rgba(16,185,129,0.28);border-radius:14px;padding:16px;text-align:center;margin-bottom:16px;transition:border-color 0.18s ease;">
      <div id="w-code-label" style="font-size:11.5px;color:#8e8e98;letter-spacing:0.06em;margin-bottom:6px;">本次授权动态配对码</div>
      <div style="font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:28px;font-weight:700;letter-spacing:0.14em;color:#fafafa;">{safe_pairing}</div>
      <div id="waldo-poll-status" style="display:inline-flex;align-items:center;gap:7px;margin-top:10px;font-size:12.5px;color:#10b981;">
        <span id="w-poll-dot" style="width:8px;height:8px;border-radius:50%;background:#10b981;display:inline-block;animation:waldoPulse 1.6s infinite;"></span>
        <span id="w-poll-text">正在等待本机 Waldo 确认…</span>
      </div>
    </div>
    <div style="background:#0b0b0e;border:1px solid rgba(255,255,255,0.08);border-radius:12px;padding:13px 15px;font-size:13px;line-height:1.75;margin-bottom:18px;">
      <div><span id="w-lbl-client" style="color:#8e8e98;">客户端 ID：</span><code style="color:#fafafa;">{safe_client}</code></div>
      <div><span id="w-lbl-host" style="color:#8e8e98;">回调域名：</span><code style="color:#fafafa;">{safe_host}</code></div>
      <div><span id="w-lbl-scope" style="color:#8e8e98;">权限范围：</span><code style="color:#fafafa;">{safe_scope}</code></div>
      <div><span id="w-lbl-mode" style="color:#8e8e98;">安全模式：</span><strong id="w-val-mode" style="color:#10b981;" data-zh="{mode_label_zh}" data-en="{mode_label_en}">{mode_label_zh}</strong></div>
      <div><span id="w-lbl-tools" style="color:#8e8e98;">开放工具：</span><code style="color:#d4d4d8;">{safe_tools}</code></div>
    </div>
    <form method="post" action="/oauth/authorize">
      <input type="hidden" name="nonce" value="{safe_nonce}">
      {cli_details_html}
      <button id="w-deny-btn" type="submit" name="action" value="deny" formnovalidate style="width:100%;padding:10px;border-radius:10px;border:1px solid rgba(255,255,255,0.14);background:transparent;color:#d4d4d8;font-size:13.5px;cursor:pointer;">拒绝此次接入</button>
    </form>
  </div>
  <script>
    (function() {{
      const nonce = "{safe_nonce}";
      const codeBoxEl = document.getElementById("w-code-box");
      const statusEl = document.getElementById("waldo-poll-status");
      const dotEl = document.getElementById("w-poll-dot");
      const pollTextEl = document.getElementById("w-poll-text");
      const langBtn = document.getElementById("w-lang-btn");
      const denyBtn = document.getElementById("w-deny-btn");
      let lang = "zh";
      try {{
        const saved = localStorage.getItem("waldo_oauth_lang");
        if (saved === "en" || saved === "zh") lang = saved;
        else if ((navigator.language || "").toLowerCase().startsWith("en")) lang = "en";
      }} catch (_) {{}}
      const copy = {{
        zh: {{
          btn: "EN",
          title: "请在本地 Waldo 批准接入",
          desc: "请核对下方配对码与本机 Waldo 弹窗一致，在桌面端点击「<strong style='color:#fafafa;'>本机批准接入</strong>」后本页将自动完成跳转。",
          codeLabel: "本次授权动态配对码",
          waiting: "正在等待本机 Waldo 确认…",
          approved: "已在本机批准，正在跳转回客户端…",
          denied: "已在本机拒绝此次接入，正在返回客户端…",
          webDenied: "已拒绝此次接入，正在返回客户端…",
          expired: "授权会话已过期，请从 AI 客户端重新发起连接",
          client: "客户端 ID：",
          host: "回调域名：",
          scope: "权限范围：",
          mode: "安全模式：",
          tools: "开放工具：",
          cliSummary: "无桌面端 / 容器日志模式：输入服务端终端打印的审批令牌",
          cliPlaceholder: "输入服务端日志中的 terminal_approve_token",
          cliSubmit: "验证批准",
          deny: "拒绝此次接入"
        }},
        en: {{
          btn: "中文",
          title: "Approve in Local Waldo",
          desc: "Verify that the pairing code below matches your Waldo desktop prompt, then click <strong style='color:#fafafa;'>Verify Code & Approve</strong> to redirect automatically.",
          codeLabel: "ONE-TIME PAIRING CODE",
          waiting: "Waiting for local Waldo confirmation…",
          approved: "Approved locally — redirecting back to client…",
          denied: "Denied on local Waldo — returning to client…",
          webDenied: "Authorization denied — returning to client…",
          expired: "Authorization session expired. Please reconnect from your AI client.",
          client: "Client ID: ",
          host: "Callback Host: ",
          scope: "Scope: ",
          mode: "Security Mode: ",
          tools: "Enabled Tools: ",
          cliSummary: "Headless / container log mode: enter server terminal approval token",
          cliPlaceholder: "Enter terminal_approve_token from server logs",
          cliSubmit: "Verify & Approve",
          deny: "Deny This Request"
        }}
      }};
      let stateKind = "waiting";
      function setVisualTone(isError) {{
        if (isError) {{
          if (statusEl) statusEl.style.color = "#ef4444";
          if (dotEl) {{ dotEl.style.background = "#ef4444"; dotEl.style.animation = "none"; }}
          if (codeBoxEl) codeBoxEl.style.borderColor = "rgba(239,68,68,0.38)";
        }} else {{
          if (dotEl) dotEl.style.animation = "none";
        }}
      }}
      function lockActions() {{
        ["w-deny-btn", "w-cli-submit", "w-cli-input"].forEach(function(id) {{
          const el = document.getElementById(id);
          if (el) {{ el.disabled = true; el.style.opacity = "0.45"; el.style.cursor = "not-allowed"; }}
        }});
      }}
      function applyLang() {{
        const t = copy[lang];
        document.documentElement.lang = lang === "en" ? "en" : "zh-CN";
        if (langBtn) langBtn.textContent = t.btn;
        const set = (id, val) => {{ const el = document.getElementById(id); if (el) el.textContent = val; }};
        set("w-title", t.title);
        const descEl = document.getElementById("w-desc");
        if (descEl) descEl.innerHTML = t.desc;
        set("w-code-label", t.codeLabel);
        set("w-lbl-client", t.client);
        set("w-lbl-host", t.host);
        set("w-lbl-scope", t.scope);
        set("w-lbl-mode", t.mode);
        set("w-lbl-tools", t.tools);
        const modeVal = document.getElementById("w-val-mode");
        if (modeVal) modeVal.textContent = modeVal.getAttribute(lang === "en" ? "data-en" : "data-zh") || "";
        set("w-cli-summary", t.cliSummary);
        const inp = document.getElementById("w-cli-input");
        if (inp) inp.placeholder = t.cliPlaceholder;
        set("w-cli-submit", t.cliSubmit);
        set("w-deny-btn", t.deny);
        if (pollTextEl) pollTextEl.textContent = t[stateKind];
      }}
      if (langBtn) {{
        langBtn.addEventListener("click", function() {{
          lang = lang === "zh" ? "en" : "zh";
          try {{ localStorage.setItem("waldo_oauth_lang", lang); }} catch (_) {{}}
          applyLang();
        }});
      }}
      applyLang();
      let stopped = false;
      let denyTimer = null;
      if (denyBtn) {{
        denyBtn.addEventListener("click", function() {{
          stopped = true;
          stateKind = "webDenied";
          setVisualTone(true);
          if (pollTextEl) pollTextEl.textContent = copy[lang].webDenied;
          if (denyTimer) clearTimeout(denyTimer);
          denyTimer = setTimeout(function() {{
            if (stateKind === "webDenied") {{
              stopped = false;
              stateKind = "waiting";
              if (statusEl) statusEl.style.color = "#10b981";
              if (dotEl) {{ dotEl.style.background = "#10b981"; dotEl.style.animation = "waldoPulse 1.6s infinite"; }}
              if (codeBoxEl) codeBoxEl.style.borderColor = "rgba(16,185,129,0.28)";
              if (pollTextEl) pollTextEl.textContent = copy[lang].waiting;
              poll();
            }}
          }}, 6000);
        }});
      }}
      async function poll() {{
        if (stopped) return;
        try {{
          const res = await fetch("/oauth/authorize/poll?nonce=" + encodeURIComponent(nonce), {{ cache: "no-store" }});
          if (res.ok) {{
            const data = await res.json();
            if (data.status === "redirect" && data.location) {{
              stopped = true;
              const isDenied = data.decision
                ? data.decision === "denied"
                : (function() {{
                    try {{ return new URL(data.location, window.location.origin).searchParams.has("error"); }}
                    catch (_) {{ return false; }}
                  }})();
              stateKind = isDenied ? "denied" : "approved";
              setVisualTone(isDenied);
              lockActions();
              if (pollTextEl) pollTextEl.textContent = copy[lang][stateKind];
              window.location.replace(data.location);
              return;
            }}
            if (data.status === "expired") {{
              stopped = true;
              stateKind = "expired";
              setVisualTone(true);
              lockActions();
              if (pollTextEl) pollTextEl.textContent = copy[lang].expired;
              return;
            }}
          }}
        }} catch (_) {{}}
        setTimeout(poll, 850);
      }}
      setTimeout(poll, 700);
    }})();
  </script>
</body>
</html>"##
    )
}
