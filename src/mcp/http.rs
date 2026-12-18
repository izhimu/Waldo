use crate::config::SecurityMode;
use crate::mcp::{JsonRpcRequest, JsonRpcResponse, McpDispatcher, SUPPORTED_PROTOCOL_VERSIONS};
use crate::oauth::{
    self, OAuthService, authorization_server_handler, authorize_get_handler,
    authorize_poll_handler, authorize_post_handler, constant_time_eq, protected_resource_handler,
    register_handler, revoke_handler, token_handler,
};
use anyhow::{Context, Result};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::error::Category;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::task::JoinSet;
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use tower_http::trace::TraceLayer;
use url::Url;
use uuid::Uuid;

const MCP_SESSION_HEADER: &str = "mcp-session-id";
const MCP_PROTOCOL_VERSION_HEADER: &str = "mcp-protocol-version";
const SESSION_IDLE_TTL_MS: u64 = 3_600_000; // 1 hour
const SESSION_PRUNE_INTERVAL_MS: u64 = 60_000; // Amortize expired-session scans to once per minute
const MAX_ACTIVE_SESSIONS: usize = 512;
pub(crate) const MAX_MCP_BODY_BYTES: usize = 16 * 1024 * 1024; // 16 MB JSON-RPC payload cap
const MAX_PARALLEL_BATCH_CONCURRENCY: usize = 8;
const DEFAULT_MCP_RATE_LIMIT_PER_WINDOW: u32 = 600;
const DEFAULT_OAUTH_RATE_LIMIT_PER_WINDOW: u32 = 60;
const RATE_LIMIT_WINDOW_MS: u64 = 10_000;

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

/// Fixed-window lightweight rate limiter protecting `/mcp` and `/oauth/*` from request floods.
#[derive(Clone)]
pub struct EndpointRateLimiter {
    inner: Arc<RateLimiterInner>,
}

struct RateLimiterInner {
    epoch: Instant,
    window_ms: u64,
    max_requests: u32,
    bucket: Mutex<(u64, u32)>,
}

impl EndpointRateLimiter {
    pub fn new(max_requests: u32, window_ms: u64) -> Self {
        Self {
            inner: Arc::new(RateLimiterInner {
                epoch: Instant::now(),
                window_ms: window_ms.max(100),
                max_requests: max_requests.max(1),
                bucket: Mutex::new((0, 0)),
            }),
        }
    }

    pub fn check(&self) -> bool {
        let now_ms = self.inner.epoch.elapsed().as_millis() as u64;
        let window_id = now_ms / self.inner.window_ms;
        let mut slot = self.inner.bucket.lock().expect("rate limit lock poisoned");
        if slot.0 != window_id {
            *slot = (window_id, 1);
            true
        } else if slot.1 < self.inner.max_requests {
            slot.1 += 1;
            true
        } else {
            false
        }
    }
}

async fn rate_limit_middleware(
    State(limiter): State<EndpointRateLimiter>,
    req: Request,
    next: Next,
) -> Response {
    if !limiter.check() {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", "10"), ("cache-control", "no-store")],
            Json(json!({
                "error": "rate_limit_exceeded",
                "error_description": "Too many requests; please slow down and retry shortly."
            })),
        )
            .into_response();
    }
    next.run(req).await
}

#[derive(Deserialize)]
#[serde(untagged)]
enum BatchItem {
    Valid(JsonRpcRequest),
    Invalid(#[allow(dead_code)] Value),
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
    build_router_with_options(
        state,
        DEFAULT_MCP_RATE_LIMIT_PER_WINDOW,
        DEFAULT_OAUTH_RATE_LIMIT_PER_WINDOW,
        true,
    )
}

/// Build an MCP + OAuth HTTP router WITHOUT mounting public `/cluster/tunnel` or `/cluster/lan-knock`
/// (used when `cluster.cluster_bind` isolates peer mesh traffic onto a dedicated private/VPN port).
pub fn build_mcp_only_router(state: HttpState) -> Router {
    build_router_with_options(
        state,
        DEFAULT_MCP_RATE_LIMIT_PER_WINDOW,
        DEFAULT_OAUTH_RATE_LIMIT_PER_WINDOW,
        false,
    )
}

pub fn build_router_with_rate_limits(
    state: HttpState,
    mcp_max_per_10s: u32,
    oauth_max_per_10s: u32,
) -> Router {
    build_router_with_options(state, mcp_max_per_10s, oauth_max_per_10s, true)
}

fn build_cluster_routes(
    cluster: Arc<crate::cluster::ClusterManager>,
    include_public_tunnel: bool,
    oauth_max_per_10s: u32,
) -> Router {
    let mut router = Router::new();
    if include_public_tunnel {
        cluster.set_inbound_tunnel_mounted(true);
        let cluster_limiter = EndpointRateLimiter::new(oauth_max_per_10s, RATE_LIMIT_WINDOW_MS);
        let cluster_public_routes = Router::new()
            .route(
                "/cluster/tunnel",
                get(crate::cluster::cluster_tunnel_ws_handler),
            )
            .route(
                "/cluster/lan-knock",
                post(crate::cluster::cluster_lan_knock_handler),
            )
            .route_layer(middleware::from_fn_with_state(
                cluster_limiter,
                rate_limit_middleware,
            ))
            .route_layer(middleware::from_fn_with_state(
                cluster.clone(),
                crate::cluster::cluster_cidr_guard_middleware,
            ))
            .with_state(cluster.clone());
        router = router.merge(cluster_public_routes);
    }

    // Separate rate-limit bucket for loopback-only `0600`-authenticated local CLI admin routes
    // so external traffic flooding `/cluster/tunnel` can never starve local `waldo node`/`waldo oauth` commands.
    let local_admin_limiter =
        EndpointRateLimiter::new(oauth_max_per_10s.max(120), RATE_LIMIT_WINDOW_MS);
    let cluster_admin_routes = Router::new()
        .route(
            "/cluster/local-admin/status",
            get(crate::cluster::cluster_local_admin_status_handler),
        )
        .route(
            "/cluster/local-admin/invite",
            post(crate::cluster::cluster_local_admin_invite_handler),
        )
        .route(
            "/cluster/local-admin/airlock",
            post(crate::cluster::cluster_local_admin_airlock_handler),
        )
        .route(
            "/cluster/local-admin/knock",
            post(crate::cluster::cluster_local_admin_knock_handler),
        )
        .route(
            "/cluster/local-admin/revoke",
            post(crate::cluster::cluster_local_admin_revoke_handler),
        )
        .route(
            "/cluster/local-admin/oauth-decision",
            post(crate::cluster::cluster_local_admin_oauth_decision_handler),
        )
        .route(
            "/cluster/local-admin/oauth-revoke",
            post(crate::cluster::cluster_local_admin_oauth_revoke_handler),
        )
        .route(
            "/cluster/local-admin/remote-hub",
            post(crate::cluster::cluster_local_admin_remote_hub_handler),
        )
        .route_layer(middleware::from_fn_with_state(
            local_admin_limiter,
            rate_limit_middleware,
        ))
        .with_state(cluster.clone());

    let local_stdio_bridge_routes = Router::new()
        .route(
            "/cluster/local-admin/stdio-mcp",
            post(crate::cluster::cluster_local_admin_stdio_mcp_post_handler)
                .delete(crate::cluster::cluster_local_admin_stdio_mcp_delete_handler),
        )
        .with_state(cluster);

    router
        .merge(cluster_admin_routes)
        .merge(local_stdio_bridge_routes)
}

/// Build a dedicated Cluster-only router (no `/mcp` or `/oauth/*`) for `cluster.cluster_bind`
/// or nodes running with `mcp_enabled = false` + `management_enabled = true`.
pub fn build_cluster_only_router(cluster: Arc<crate::cluster::ClusterManager>) -> Router {
    Router::new()
        .route(
            "/health",
            get(|| async {
                Json(json!({
                    "status": "ok",
                    "name": "waldo",
                    "version": env!("CARGO_PKG_VERSION"),
                    "surface": "cluster"
                }))
            }),
        )
        .merge(build_cluster_routes(
            cluster,
            true,
            DEFAULT_OAUTH_RATE_LIMIT_PER_WINDOW,
        ))
        .layer(DefaultBodyLimit::max(MAX_MCP_BODY_BYTES))
        .layer(TraceLayer::new_for_http())
}

fn build_router_with_options(
    state: HttpState,
    mcp_max_per_10s: u32,
    oauth_max_per_10s: u32,
    include_public_cluster_routes: bool,
) -> Router {
    let is_unauthenticated = state.auth_token.is_none() && state.oauth.is_none();
    let cors = CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(move |origin: &HeaderValue, _| {
            let Ok(raw) = origin.to_str() else {
                return false;
            };
            is_allowed_browser_origin(raw, is_unauthenticated)
        }))
        .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
        .allow_headers(Any)
        .expose_headers([
            HeaderName::from_static(MCP_SESSION_HEADER),
            HeaderName::from_static("www-authenticate"),
        ]);

    let mcp_limiter = EndpointRateLimiter::new(mcp_max_per_10s, RATE_LIMIT_WINDOW_MS);
    let mcp_routes = Router::new()
        .route(
            "/mcp",
            post(mcp_post_handler)
                .get(mcp_get_handler)
                .delete(mcp_delete_handler),
        )
        .route_layer(middleware::from_fn_with_state(
            mcp_limiter,
            rate_limit_middleware,
        ))
        .with_state(state.clone());

    let mut router = Router::new()
        .route("/health", get(health_handler))
        .with_state(state.clone())
        .merge(mcp_routes);

    if let Some(cluster) = state.dispatcher.cluster() {
        router = router.merge(build_cluster_routes(
            cluster,
            include_public_cluster_routes,
            oauth_max_per_10s,
        ));
    }

    if let Some(oauth_service) = state.oauth {
        let oauth_limiter = EndpointRateLimiter::new(oauth_max_per_10s, RATE_LIMIT_WINDOW_MS);
        let oauth_discovery = Router::new()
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
            .route("/oauth/authorize/poll", get(authorize_poll_handler))
            .with_state(oauth_service.clone());

        let oauth_protected = Router::new()
            .route(
                "/oauth/authorize",
                get(authorize_get_handler).post(authorize_post_handler),
            )
            .route("/oauth/token", post(token_handler))
            .route("/oauth/revoke", post(revoke_handler))
            .route("/oauth/register", post(register_handler))
            .route_layer(middleware::from_fn_with_state(
                oauth_limiter,
                rate_limit_middleware,
            ))
            .with_state(oauth_service);

        router = router.merge(oauth_discovery).merge(oauth_protected);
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
    serve_router_with_shutdown(bind, build_router(state), "MCP/Cluster HTTP", shutdown).await
}

pub async fn serve_mcp_only_http_with_shutdown<F>(
    bind: &str,
    state: HttpState,
    shutdown: F,
) -> Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    serve_router_with_shutdown(
        bind,
        build_mcp_only_router(state),
        "MCP/OAuth HTTP",
        shutdown,
    )
    .await
}

pub async fn serve_cluster_http_with_shutdown<F>(
    bind: &str,
    cluster: Arc<crate::cluster::ClusterManager>,
    shutdown: F,
) -> Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    serve_router_with_shutdown(
        bind,
        build_cluster_only_router(cluster),
        "Cluster Mesh HTTP",
        shutdown,
    )
    .await
}

async fn serve_router_with_shutdown<F>(
    bind: &str,
    app: Router,
    surface_label: &str,
    shutdown: F,
) -> Result<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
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
            .with_context(|| format!("Failed to bind {surface_label} server on {bind}"));
        }
    };

    tracing::info!(
        bind = %bind,
        surface = %surface_label,
        "Waldo HTTP listener started"
    );

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await?;
    Ok(())
}

/// Public `/health` check omits sensitive tool/posture inventory unless valid credentials are supplied.
async fn health_handler(State(state): State<HttpState>, headers: HeaderMap) -> Json<Value> {
    let _ = state.security_mode;
    let mcp_http_enabled = state.dispatcher.is_mcp_http_enabled();
    let mcp_stdio_enabled = state.dispatcher.is_mcp_stdio_enabled();
    let is_unauth_server = state.auth_token.is_none() && state.oauth.is_none();
    let authorized = !is_unauth_server && authorize_request(&headers, &state).is_ok();
    if authorized || is_unauth_server {
        Json(json!({
            "status": "ok",
            "name": "waldo",
            "version": env!("CARGO_PKG_VERSION"),
            "mcpEnabled": mcp_http_enabled,
            "mcpHttpEnabled": mcp_http_enabled,
            "mcpStdioEnabled": mcp_stdio_enabled,
            "securityMode": state.dispatcher.security_mode(),
            "oauthEnabled": state.oauth.is_some(),
            "tools": state.dispatcher.tool_names()
        }))
    } else {
        Json(json!({
            "status": "ok",
            "name": "waldo",
            "version": env!("CARGO_PKG_VERSION"),
            "mcpEnabled": mcp_http_enabled,
            "mcpHttpEnabled": mcp_http_enabled,
            "mcpStdioEnabled": mcp_stdio_enabled,
            "oauthEnabled": state.oauth.is_some()
        }))
    }
}

fn mcp_disabled_response() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [("cache-control", "no-store")],
        Json(json!({
            "error": "mcp_server_disabled",
            "error_description": "HTTP MCP Server feature is currently disabled on this peer node."
        })),
    )
        .into_response()
}

async fn mcp_get_handler(State(state): State<HttpState>, headers: HeaderMap) -> Response {
    if !state.dispatcher.is_mcp_http_enabled() {
        return mcp_disabled_response();
    }
    if let Err(resp) = validate_mcp_origin(&headers, &state) {
        return resp;
    }
    if let Err(failure) = authorize_request(&headers, &state) {
        return unauthorized_response(&headers, &state, failure);
    }
    let protocol_version = match parse_mcp_protocol_version(&headers) {
        Ok(ver) => ver,
        Err(resp) => return resp,
    };
    if let Err(resp) = validate_mcp_protocol_version(protocol_version.as_deref()) {
        return resp;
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
    if !state.dispatcher.is_mcp_http_enabled() {
        return mcp_disabled_response();
    }
    if let Err(resp) = validate_mcp_origin(&headers, &state) {
        return resp;
    }
    if let Err(failure) = authorize_request(&headers, &state) {
        return unauthorized_response(&headers, &state, failure);
    }
    let protocol_version = match parse_mcp_protocol_version(&headers) {
        Ok(ver) => ver,
        Err(resp) => return resp,
    };
    if let Err(resp) = validate_mcp_protocol_version(protocol_version.as_deref()) {
        return resp;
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
    if !state.dispatcher.is_mcp_http_enabled() {
        return mcp_disabled_response();
    }
    if let Err(resp) = validate_mcp_origin(&headers, &state) {
        return resp;
    }

    let auth_client = match authorize_request(&headers, &state) {
        Ok(client) => client,
        Err(failure) => return unauthorized_response(&headers, &state, failure),
    };

    let protocol_version_hdr = match parse_mcp_protocol_version(&headers) {
        Ok(ver) => ver,
        Err(resp) => return resp,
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
        // MCP 2025-06-18 and newer explicitly removed JSON-RPC batching support.
        if let Some(ver) = protocol_version_hdr
            .as_deref()
            .filter(|v| protocol_version_disallows_batching(Some(v)))
        {
            tracing::warn!(
                protocol_version = %ver,
                "Rejected JSON-RPC batch request for protocol version without batching support"
            );
            let resp = JsonRpcResponse::err(
                Value::Null,
                -32600,
                format!(
                    "Invalid Request: JSON-RPC batching is not supported in MCP protocol version {ver}"
                ),
            );
            return (StatusCode::BAD_REQUEST, Json(resp)).into_response();
        }

        let batch: Vec<BatchItem> = match serde_json::from_slice(&body) {
            Ok(b) => b,
            Err(err) => {
                tracing::warn!(error = %err, "Rejected malformed JSON-RPC batch payload");
                let resp = JsonRpcResponse::err(Value::Null, -32700, format!("Parse error: {err}"));
                return (StatusCode::BAD_REQUEST, Json(resp)).into_response();
            }
        };
        if batch.is_empty() {
            let resp =
                JsonRpcResponse::err(Value::Null, -32600, "Invalid Request: empty batch array");
            return (StatusCode::BAD_REQUEST, Json(resp)).into_response();
        }

        let has_init = batch
            .iter()
            .any(|item| matches!(item, BatchItem::Valid(req) if req.method == "initialize"));
        if !has_init
            && let Err(resp) = validate_mcp_protocol_version(protocol_version_hdr.as_deref())
        {
            return resp;
        }
        let session_id = if has_init && incoming_session.is_none() {
            Some(state.sessions.create_session())
        } else {
            incoming_session
        };

        let responses = execute_jsonrpc_batch(
            &state.dispatcher,
            batch,
            session_id.as_deref(),
            auth_client.as_deref(),
        )
        .await;

        if responses.is_empty() {
            return StatusCode::ACCEPTED.into_response();
        }
        let mut http_resp = (StatusCode::OK, Json(responses)).into_response();
        if let Some(ref sid) = session_id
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
            if err.classify() == Category::Data && is_jsonrpc_client_response(&body) {
                if let Err(resp) = validate_mcp_protocol_version(protocol_version_hdr.as_deref()) {
                    return resp;
                }
                return StatusCode::ACCEPTED.into_response();
            }
            let (code, prefix) = match err.classify() {
                Category::Syntax | Category::Eof | Category::Io => (-32700, "Parse error"),
                Category::Data => (-32600, "Invalid Request"),
            };
            tracing::warn!(error = %err, code, "Rejected invalid JSON-RPC payload on POST /mcp");
            let resp = JsonRpcResponse::err(Value::Null, code, format!("{prefix}: {err}"));
            return (StatusCode::BAD_REQUEST, Json(resp)).into_response();
        }
    };

    let is_initialize = req.method == "initialize";
    // Allow `initialize` to proceed regardless of `MCP-Protocol-Version` header so the server can
    // negotiate down to a supported version in the JSON-RPC response per the MCP specification.
    if !is_initialize
        && let Err(resp) = validate_mcp_protocol_version(protocol_version_hdr.as_deref())
    {
        return resp;
    }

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

fn batch_item_mutates_session(item: &BatchItem) -> bool {
    match item {
        BatchItem::Valid(req) => {
            if req.method == "initialize" {
                return true;
            }
            if req.method == "tools/call"
                && let Some(name) = req
                    .params
                    .as_ref()
                    .and_then(|p| p.get("name"))
                    .and_then(Value::as_str)
            {
                return matches!(name, "select_workspace" | "start_task" | "finish_task");
            }
            false
        }
        BatchItem::Invalid(_) => false,
    }
}

async fn execute_jsonrpc_batch(
    dispatcher: &Arc<McpDispatcher>,
    batch: Vec<BatchItem>,
    session_id: Option<&str>,
    auth_client: Option<&str>,
) -> Vec<JsonRpcResponse> {
    let can_parallelize = batch.len() >= 2 && !batch.iter().any(batch_item_mutates_session);
    if !can_parallelize {
        let mut responses = Vec::with_capacity(batch.len());
        for item in batch {
            match item {
                BatchItem::Valid(req) => {
                    if let Some(resp) = dispatcher
                        .handle_request_with_client(req, session_id, auth_client)
                        .await
                    {
                        responses.push(resp);
                    }
                }
                BatchItem::Invalid(_) => {
                    responses.push(JsonRpcResponse::err(
                        Value::Null,
                        -32600,
                        "Invalid Request: malformed batch item",
                    ));
                }
            }
        }
        return responses;
    }

    let total = batch.len();
    let mut ordered_slots: Vec<Option<JsonRpcResponse>> = (0..total).map(|_| None).collect();
    let mut join_set = JoinSet::new();
    let sid_owned = session_id.map(String::from);
    let cid_owned = auth_client.map(String::from);

    for (idx, item) in batch.into_iter().enumerate() {
        match item {
            BatchItem::Valid(req) => {
                while join_set.len() >= MAX_PARALLEL_BATCH_CONCURRENCY {
                    if let Some(Ok((done_idx, resp_opt))) = join_set.join_next().await {
                        ordered_slots[done_idx] = resp_opt;
                    }
                }
                let disp = dispatcher.clone();
                let sid = sid_owned.clone();
                let cid = cid_owned.clone();
                join_set.spawn(async move {
                    let resp = disp
                        .handle_request_with_client(req, sid.as_deref(), cid.as_deref())
                        .await;
                    (idx, resp)
                });
            }
            BatchItem::Invalid(_) => {
                ordered_slots[idx] = Some(JsonRpcResponse::err(
                    Value::Null,
                    -32600,
                    "Invalid Request: malformed batch item",
                ));
            }
        }
    }

    while let Some(res) = join_set.join_next().await {
        if let Ok((done_idx, resp_opt)) = res {
            ordered_slots[done_idx] = resp_opt;
        }
    }

    ordered_slots.into_iter().flatten().collect()
}

fn is_allowed_browser_origin(raw_origin: &str, unauthenticated_server: bool) -> bool {
    let trimmed = raw_origin.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return false;
    }
    let Ok(parsed) = Url::parse(trimmed) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    if unauthenticated_server {
        return matches!(
            parsed.host_str(),
            Some("localhost") | Some("127.0.0.1") | Some("[::1]")
        );
    }
    parsed.host_str().is_some()
}

fn protocol_version_disallows_batching(version: Option<&str>) -> bool {
    matches!(version, Some("2025-06-18" | "2025-11-25"))
}

/// Returns `true` when `body` is a JSON-RPC 2.0 response sent by the client (no `method` field,
/// carrying `result` or `error`), which MCP Streamable HTTP accepts with `202 Accepted`.
fn is_jsonrpc_client_response(body: &[u8]) -> bool {
    let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    map.get("jsonrpc").and_then(Value::as_str) == Some("2.0")
        && !map.contains_key("method")
        && (map.contains_key("result") || map.contains_key("error"))
}

/// Validate MCP `Origin` header (DNS rebinding / local drive-by CSRF protection).
fn validate_mcp_origin(headers: &HeaderMap, state: &HttpState) -> Result<(), Response> {
    if let Some(origin_hdr) = headers.get("origin") {
        let Ok(raw_origin) = origin_hdr.to_str() else {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "invalid_origin",
                    "error_description": "Malformed Origin header"
                })),
            )
                .into_response());
        };
        let is_unauth = state.auth_token.is_none() && state.oauth.is_none();
        if !is_allowed_browser_origin(raw_origin, is_unauth) {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({
                    "error": "forbidden_origin",
                    "error_description": "Cross-origin browser request denied by MCP Origin policy"
                })),
            )
                .into_response());
        }
    }
    Ok(())
}

/// Parse optional `MCP-Protocol-Version` header without rejecting unrecognized versions yet, so
/// `initialize` requests can negotiate protocol versions in their JSON-RPC response.
fn parse_mcp_protocol_version(headers: &HeaderMap) -> Result<Option<String>, Response> {
    let Some(ver_hdr) = headers.get(MCP_PROTOCOL_VERSION_HEADER) else {
        return Ok(None);
    };
    let Ok(ver_raw) = ver_hdr.to_str() else {
        tracing::warn!("Rejected malformed non-ASCII MCP-Protocol-Version header");
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "invalid_protocol_version",
                "error_description": "Malformed MCP-Protocol-Version header"
            })),
        )
            .into_response());
    };
    let ver = ver_raw.trim();
    if ver.is_empty() {
        Ok(None)
    } else {
        Ok(Some(ver.to_string()))
    }
}

/// Validate optional `MCP-Protocol-Version` header against supported MCP protocol revisions.
fn validate_mcp_protocol_version(version: Option<&str>) -> Result<(), Response> {
    if let Some(ver) = version
        && !SUPPORTED_PROTOCOL_VERSIONS.contains(&ver)
    {
        tracing::warn!(
            protocol_version = %ver,
            supported = ?SUPPORTED_PROTOCOL_VERSIONS,
            "Rejected unsupported MCP-Protocol-Version header"
        );
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "unsupported_protocol_version",
                "error_description": format!("Unsupported MCP-Protocol-Version '{ver}'")
            })),
        )
            .into_response());
    }
    Ok(())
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
fn authorize_request(
    headers: &HeaderMap,
    state: &HttpState,
) -> Result<Option<String>, AuthFailure> {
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
        record_verified_external_origin(headers, state);
        return Ok(Some("bearer".to_string()));
    }

    if let Some(ref oauth_svc) = state.oauth {
        let resolved_base = oauth_svc.resolve_base_url(headers);
        let expected_resource = format!("{resolved_base}/mcp");
        if let Some(client_id) =
            oauth_svc.verify_access_token_for_resource(provided, Some(&expected_resource))
        {
            if oauth_svc.record_authenticated_base_url(&resolved_base)
                && let Some(cluster) = state.dispatcher.cluster()
            {
                cluster.record_verified_public_url(&resolved_base);
            }
            return Ok(Some(client_id));
        }
    }

    Err(AuthFailure::InvalidToken)
}

fn record_verified_external_origin(headers: &HeaderMap, state: &HttpState) {
    let Some(cluster) = state.dispatcher.cluster() else {
        return;
    };
    if let Some(ref oauth_svc) = state.oauth {
        let base = oauth_svc.resolve_base_url(headers);
        let _ = oauth_svc.record_authenticated_base_url(&base);
        cluster.record_verified_public_url(&base);
        return;
    }
    let direct_host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let is_loopback_direct = direct_host.is_none_or(|h| {
        let host_only = h
            .rsplit_once(':')
            .map(|(lhs, _)| lhs)
            .unwrap_or(h)
            .trim_start_matches('[')
            .trim_end_matches(']');
        host_only.eq_ignore_ascii_case("localhost")
            || host_only
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    });
    let proto = if is_loopback_direct {
        headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .map(str::trim)
            .filter(|p| p.eq_ignore_ascii_case("http") || p.eq_ignore_ascii_case("https"))
            .unwrap_or("http")
    } else {
        "https"
    };
    let host = if is_loopback_direct {
        headers
            .get("x-forwarded-host")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(direct_host)
    } else {
        direct_host
    };
    if let Some(h) = host {
        cluster.record_verified_public_url(&format!("{proto}://{h}"));
    }
}

fn unauthorized_response(headers: &HeaderMap, state: &HttpState, failure: AuthFailure) -> Response {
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

pub async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    tracing::info!("Shutdown signal received, stopping Waldo node");
}
