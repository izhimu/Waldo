use crate::config::SecurityMode;
use crate::mcp::{JsonRpcRequest, JsonRpcResponse, McpDispatcher};
use crate::oauth::{
    self, OAuthService, authorization_server_handler, authorize_get_handler,
    authorize_poll_handler, authorize_post_handler, constant_time_eq, protected_resource_handler,
    register_handler, revoke_handler, token_handler,
};
use anyhow::{Context, Result};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::error::Category;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tower_http::cors::{Any, CorsLayer};
use tower_http::trace::TraceLayer;
use uuid::Uuid;

const MCP_SESSION_HEADER: &str = "mcp-session-id";
const SESSION_IDLE_TTL_MS: u64 = 3_600_000; // 1 hour
const SESSION_PRUNE_INTERVAL_MS: u64 = 60_000; // Amortize expired-session scans to once per minute
const MAX_ACTIVE_SESSIONS: usize = 512;
const MAX_MCP_BODY_BYTES: usize = 16 * 1024 * 1024; // 16 MB JSON-RPC payload cap

struct SessionStoreInner {
    epoch: Instant,
    sessions: RwLock<HashMap<String, AtomicU64>>,
    last_pruned_ms: AtomicU64,
    approx_count: AtomicUsize,
}

/// Bounded MCP HTTP session tracker using a shared `RwLock` + atomic timestamps on the `touch`
/// hot path, amortized TTL pruning, and a lock-free `AtomicUsize` counter for UI rendering.
#[derive(Clone)]
pub struct SessionStore {
    inner: Arc<SessionStoreInner>,
}

impl Default for SessionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionStore {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(SessionStoreInner {
                epoch: Instant::now(),
                sessions: RwLock::new(HashMap::new()),
                last_pruned_ms: AtomicU64::new(0),
                approx_count: AtomicUsize::new(0),
            }),
        }
    }

    #[inline]
    fn now_ms(&self) -> u64 {
        self.inner.epoch.elapsed().as_millis() as u64
    }

    pub fn create_session(&self) -> String {
        let now = self.now_ms();
        let id = Uuid::new_v4().to_string();
        let mut map = self.inner.sessions.write().expect("sessions lock poisoned");
        Self::prune_expired(&mut map, now);
        self.inner.last_pruned_ms.store(now, Ordering::Relaxed);

        if map.len() >= MAX_ACTIVE_SESSIONS
            && let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, ts)| ts.load(Ordering::Relaxed))
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_key);
        }
        map.insert(id.clone(), AtomicU64::new(now));
        self.inner.approx_count.store(map.len(), Ordering::Relaxed);
        id
    }

    #[inline]
    pub fn is_valid_session_id(s: &str) -> bool {
        !s.is_empty()
            && s.len() <= 128
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    }

    /// Update last-seen timestamp under a shared read lock ($O(1)$ fast path), or silently adopt
    /// a valid `Mcp-Session-Id` presented by an already-authenticated client after a server restart.
    pub fn touch_or_adopt(&self, session_id: &str) -> bool {
        if !Self::is_valid_session_id(session_id) {
            return false;
        }
        let now = self.now_ms();
        {
            let map = self.inner.sessions.read().expect("sessions lock poisoned");
            if let Some(ts) = map.get(session_id) {
                ts.store(now, Ordering::Relaxed);
                drop(map);
                self.maybe_prune(now);
                return true;
            }
        }

        let mut map = self.inner.sessions.write().expect("sessions lock poisoned");
        if let Some(ts) = map.get(session_id) {
            ts.store(now, Ordering::Relaxed);
            return true;
        }
        Self::prune_expired(&mut map, now);
        self.inner.last_pruned_ms.store(now, Ordering::Relaxed);

        if map.len() >= MAX_ACTIVE_SESSIONS
            && let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, ts)| ts.load(Ordering::Relaxed))
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_key);
        }
        map.insert(session_id.to_string(), AtomicU64::new(now));
        self.inner.approx_count.store(map.len(), Ordering::Relaxed);
        tracing::debug!(
            session_id = %session_id,
            "Silently adopted authenticated Mcp-Session-Id across restart"
        );
        true
    }

    /// Update last-seen timestamp for an existing or valid session ID.
    pub fn touch(&self, session_id: &str) {
        let _ = self.touch_or_adopt(session_id);
    }

    pub fn remove(&self, session_id: &str) {
        let mut map = self.inner.sessions.write().expect("sessions lock poisoned");
        map.remove(session_id);
        self.inner.approx_count.store(map.len(), Ordering::Relaxed);
    }

    /// Lock-free $O(1)$ active session count for high-frequency UI rendering (with periodic background prune).
    pub fn active_count(&self) -> usize {
        self.maybe_prune(self.now_ms());
        self.inner.approx_count.load(Ordering::Relaxed)
    }

    fn maybe_prune(&self, now: u64) {
        let last = self.inner.last_pruned_ms.load(Ordering::Relaxed);
        if now.saturating_sub(last) < SESSION_PRUNE_INTERVAL_MS {
            return;
        }
        if self
            .inner
            .last_pruned_ms
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            let mut map = self.inner.sessions.write().expect("sessions lock poisoned");
            Self::prune_expired(&mut map, now);
            self.inner.approx_count.store(map.len(), Ordering::Relaxed);
        }
    }

    fn prune_expired(map: &mut HashMap<String, AtomicU64>, now: u64) {
        map.retain(|_, ts| now.saturating_sub(*ts.get_mut()) < SESSION_IDLE_TTL_MS);
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum BatchItem {
    Valid(JsonRpcRequest),
    Invalid(Value),
}

#[derive(Clone)]
pub struct HttpState {
    pub dispatcher: Arc<McpDispatcher>,
    pub auth_token: Option<String>,
    pub oauth: Option<OAuthService>,
    pub security_mode: SecurityMode,
    pub sessions: SessionStore,
}

pub fn build_router(state: HttpState) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
        .allow_headers(Any)
        .expose_headers([
            HeaderName::from_static(MCP_SESSION_HEADER),
            HeaderName::from_static("www-authenticate"),
        ]);

    let mut router = Router::new()
        .route("/health", get(health_handler))
        .route(
            "/mcp",
            post(mcp_post_handler)
                .get(mcp_get_handler)
                .delete(mcp_delete_handler),
        )
        .with_state(state.clone());

    if let Some(oauth_service) = state.oauth {
        let oauth_routes = Router::new()
            .route(
                "/.well-known/oauth-protected-resource",
                get(protected_resource_handler),
            )
            .route(
                "/.well-known/oauth-protected-resource/mcp",
                get(protected_resource_handler),
            )
            .route(
                "/.well-known/oauth-authorization-server",
                get(authorization_server_handler),
            )
            .route(
                "/oauth/authorize",
                get(authorize_get_handler).post(authorize_post_handler),
            )
            .route("/oauth/authorize/poll", get(authorize_poll_handler))
            .route("/oauth/token", post(token_handler))
            .route("/oauth/revoke", post(revoke_handler))
            .route("/oauth/register", post(register_handler))
            .with_state(oauth_service);

        router = router.merge(oauth_routes);
    }

    router
        .layer(DefaultBodyLimit::max(MAX_MCP_BODY_BYTES))
        .layer(cors)
        .layer(TraceLayer::new_for_http())
}

pub async fn serve_http(bind: &str, state: HttpState) -> Result<()> {
    serve_http_with_shutdown(bind, state, shutdown_signal()).await
}

pub async fn serve_http_with_shutdown<F>(bind: &str, state: HttpState, shutdown: F) -> Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let oauth_enabled = state.oauth.is_some();
    let app = build_router(state);

    // Retry briefly on `AddrInUse` so non-blocking hot-restarts bind cleanly while a previous
    // graceful-shutdown listener finishes releasing its socket.
    let mut last_err = None;
    let mut bound_listener = None;
    for attempt in 0..10 {
        match tokio::net::TcpListener::bind(bind).await {
            Ok(l) => {
                bound_listener = Some(l);
                break;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse && attempt < 9 => {
                last_err = Some(err);
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(err) => {
                last_err = Some(err);
                break;
            }
        }
    }
    let listener = match bound_listener {
        Some(l) => l,
        None => {
            return Err(
                last_err.unwrap_or_else(|| std::io::Error::other("TcpListener bind failed"))
            )
            .with_context(|| format!("Failed to bind HTTP server on {bind}"));
        }
    };

    tracing::info!(
        bind = %bind,
        endpoint = format!("http://{bind}/mcp"),
        oauth_enabled = oauth_enabled,
        "Waldo MCP Streamable HTTP server listening"
    );

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await?;
    Ok(())
}

async fn health_handler(State(state): State<HttpState>) -> Json<Value> {
    let _ = state.security_mode;
    Json(json!({
        "status": "ok",
        "name": "waldo",
        "version": env!("CARGO_PKG_VERSION"),
        "securityMode": state.dispatcher.security_mode(),
        "oauthEnabled": state.oauth.is_some(),
        "tools": state.dispatcher.tool_names()
    }))
}

async fn mcp_get_handler(State(state): State<HttpState>, headers: HeaderMap) -> Response {
    if let Err(failure) = authorize_request(&headers, &state) {
        return unauthorized_response(&headers, &state, failure);
    }
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [("allow", "POST, DELETE")],
        Json(json!({
            "error": "GET SSE stream not offered; use POST /mcp for Streamable HTTP requests"
        })),
    )
        .into_response()
}

async fn mcp_delete_handler(State(state): State<HttpState>, headers: HeaderMap) -> Response {
    if let Err(failure) = authorize_request(&headers, &state) {
        return unauthorized_response(&headers, &state, failure);
    }
    if let Some(session_id) = headers
        .get(MCP_SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
    {
        let sid = session_id.trim();
        state.sessions.remove(sid);
        state.dispatcher.clear_session(sid);
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn mcp_post_handler(
    State(state): State<HttpState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let auth_client = match authorize_request(&headers, &state) {
        Ok(client) => client,
        Err(failure) => return unauthorized_response(&headers, &state, failure),
    };

    let incoming_session = headers
        .get(MCP_SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| SessionStore::is_valid_session_id(s))
        .map(String::from);
    if let Some(ref sid) = incoming_session {
        state.sessions.touch_or_adopt(sid);
    }

    let first_non_ws = body.iter().copied().find(|b| !b.is_ascii_whitespace());

    if first_non_ws == Some(b'[') {
        let batch: Vec<BatchItem> = match serde_json::from_slice(&body) {
            Ok(b) => b,
            Err(err) => {
                let resp = JsonRpcResponse::err(Value::Null, -32700, format!("Parse error: {err}"));
                return (StatusCode::BAD_REQUEST, Json(resp)).into_response();
            }
        };
        if batch.is_empty() {
            let resp =
                JsonRpcResponse::err(Value::Null, -32600, "Invalid Request: empty batch array");
            return (StatusCode::BAD_REQUEST, Json(resp)).into_response();
        }
        let mut responses = Vec::with_capacity(batch.len());
        for item in batch {
            match item {
                BatchItem::Valid(req) => {
                    if let Some(resp) = state
                        .dispatcher
                        .handle_request_with_client(
                            req,
                            incoming_session.as_deref(),
                            auth_client.as_deref(),
                        )
                        .await
                    {
                        responses.push(resp);
                    }
                }
                BatchItem::Invalid(raw) => {
                    let _ = raw;
                    responses.push(JsonRpcResponse::err(
                        Value::Null,
                        -32600,
                        "Invalid Request: malformed batch item",
                    ));
                }
            }
        }
        if responses.is_empty() {
            return StatusCode::ACCEPTED.into_response();
        }
        let mut http_resp = (StatusCode::OK, Json(responses)).into_response();
        if let Some(ref sid) = incoming_session
            && let Ok(val) = HeaderValue::from_str(sid)
        {
            http_resp
                .headers_mut()
                .insert(HeaderName::from_static(MCP_SESSION_HEADER), val);
        }
        return http_resp;
    }

    // Single-pass deserialization directly from wire bytes into `JsonRpcRequest` (no intermediate DOM).
    let req: JsonRpcRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(err) => {
            let (code, prefix) = match err.classify() {
                Category::Syntax | Category::Eof | Category::Io => (-32700, "Parse error"),
                Category::Data => (-32600, "Invalid Request"),
            };
            let resp = JsonRpcResponse::err(Value::Null, code, format!("{prefix}: {err}"));
            return (StatusCode::BAD_REQUEST, Json(resp)).into_response();
        }
    };

    let is_initialize = req.method == "initialize";
    let session_id = if is_initialize {
        Some(state.sessions.create_session())
    } else {
        incoming_session
    };

    match state
        .dispatcher
        .handle_request_with_client(req, session_id.as_deref(), auth_client.as_deref())
        .await
    {
        Some(resp) => {
            let mut http_resp = (StatusCode::OK, Json(resp)).into_response();
            if let Some(sid) = session_id
                && let Ok(val) = HeaderValue::from_str(&sid)
            {
                http_resp
                    .headers_mut()
                    .insert(HeaderName::from_static(MCP_SESSION_HEADER), val);
            }
            http_resp
        }
        None => StatusCode::ACCEPTED.into_response(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthFailure {
    /// No `Authorization` header was supplied (RFC 6750 §3.1: omit `error` attribute).
    MissingCredentials,
    /// `Authorization` header was malformed (wrong scheme, empty token, or illegal syntax).
    InvalidRequest,
    /// A `Bearer` token was supplied, but it is expired, revoked, or unrecognized (RFC 6750 §3.1).
    InvalidToken,
}

fn is_rfc6750_b64token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/' | b'=')
        })
}

/// Validate Bearer credentials and return `Ok(optional_client_id)` on success, or a structured
/// RFC 6750 `AuthFailure` distinguishing missing credentials, malformed headers, and invalid tokens.
fn authorize_request(headers: &HeaderMap, state: &HttpState) -> Result<Option<String>, AuthFailure> {
    if state.auth_token.is_none() && state.oauth.is_none() {
        return Ok(None);
    }
    let Some(raw_header) = headers.get("authorization") else {
        return Err(AuthFailure::MissingCredentials);
    };
    let Ok(auth_val) = raw_header.to_str() else {
        return Err(AuthFailure::InvalidRequest);
    };
    let trimmed = auth_val.trim();
    if trimmed.is_empty() {
        return Err(AuthFailure::MissingCredentials);
    }
    let Some((scheme, rest)) = trimmed.split_once(' ') else {
        return Err(AuthFailure::InvalidRequest);
    };
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return Err(AuthFailure::InvalidRequest);
    }
    let provided = rest.trim();
    if !is_rfc6750_b64token(provided) {
        return Err(AuthFailure::InvalidRequest);
    }

    if let Some(ref expected) = state.auth_token
        && constant_time_eq(provided.as_bytes(), expected.as_bytes())
    {
        return Ok(Some("bearer".to_string()));
    }

    if let Some(ref oauth_svc) = state.oauth
        && let Some(client_id) = oauth_svc.verify_access_token(provided)
    {
        return Ok(Some(client_id));
    }

    Err(AuthFailure::InvalidToken)
}

fn unauthorized_response(
    headers: &HeaderMap,
    state: &HttpState,
    failure: AuthFailure,
) -> Response {
    let oauth_suffix = state.oauth.as_ref().map(|oauth_svc| {
        let base = oauth_svc.resolve_base_url(headers);
        format!(
            ", resource_metadata=\"{base}/.well-known/oauth-protected-resource\", scope=\"mcp:tools\""
        )
    });
    let suffix = oauth_suffix.as_deref().unwrap_or("");

    let (www_auth, err_code, err_desc) = match failure {
        AuthFailure::MissingCredentials => (
            format!("Bearer realm=\"waldo-mcp\"{suffix}"),
            "unauthorized",
            "Valid Bearer access token required",
        ),
        AuthFailure::InvalidRequest => (
            format!(
                "Bearer realm=\"waldo-mcp\", error=\"invalid_request\", error_description=\"Malformed Authorization Bearer header\"{suffix}"
            ),
            "invalid_request",
            "Malformed Authorization Bearer header",
        ),
        AuthFailure::InvalidToken => (
            format!(
                "Bearer realm=\"waldo-mcp\", error=\"invalid_token\", error_description=\"The access token expired, was revoked, or is invalid\"{suffix}"
            ),
            "invalid_token",
            "The access token expired, was revoked, or is invalid",
        ),
    };

    let _ = oauth::constant_time_eq;
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        [("cache-control", "no-store"), ("pragma", "no-cache")],
        Json(json!({
            "error": err_code,
            "error_description": err_desc
        })),
    )
        .into_response();
    if let Ok(val) = HeaderValue::from_str(&www_auth) {
        resp.headers_mut()
            .insert(HeaderName::from_static("www-authenticate"), val);
    }
    resp
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("Shutdown signal received, stopping Waldo MCP server");
}
