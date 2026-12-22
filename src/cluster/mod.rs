#![forbid(unsafe_code)]
//! Distributed Worker Node mesh (`ClusterManager`):
//! - Symmetric Gateway & Worker roles over single-port WebSocket E2EE tunnels (`/cluster/tunnel`)
//! - `Ed25519` static identity + `X25519` ECDHE + `ChaCha20-Poly1305` frame encryption
//! - Zero-cleartext-path handshake + full length-prefixed metadata signature coverage
//! - Zero-static-secret 6-digit SAS Node Pairing Airlock, Incoming LAN Knock Airlock & single-use `waldo://join/...` tickets
//! - Signed privacy-preserving local network multicast discovery (`239.255.87.87:18787`)
//! - Worker local sovereignty (`EffectiveMode = min(GatewayCeiling, WorkerLocalMode)`) enforced on BOTH ends

pub mod crypto;
pub mod discovery;
pub mod protocol;

use crate::audit::AuditLogger;
use crate::cluster::crypto::{
    NodeIdentity, WorkerInitMeta, compute_pubkey_fingerprint, compute_transcript_hash,
    constant_time_eq_bytes, derive_tunnel_ciphers, generate_ephemeral_x25519, sign_gateway_resp,
    sign_remote_admin_cmd, sign_worker_init, verify_gateway_resp, verify_remote_admin_cmd,
    verify_worker_init,
};
use crate::cluster::discovery::{DiscoveredLanPeer, LanDiscoveryService, LocalBeaconInfo};
use crate::cluster::protocol::{
    CLUSTER_PROTOCOL_VERSION, EnrollmentTicketPayload, GatewayHelloWire, HandshakeAuthMode,
    LanKnockRequest, LocalAdminAirlockDecisionRequest, LocalAdminInviteRequest,
    LocalAdminKnockDecisionRequest, LocalAdminOAuthDecisionRequest, LocalAdminOAuthRevokeRequest,
    LocalAdminRemoteHubCommandRequest, LocalAdminRevokeRequest, MeshOAuthSync, RemoteAdminAction,
    RemoteHubManagementSnapshot, RemoteOAuthClientDto, RemoteOAuthPendingDto, RemotePeerNodeDto,
    RemotePendingAirlockDto, RemoteWorkspaceInfo, TunnelFrame, WorkerHelloWire,
};
use crate::config::{
    ClusterConfig, Config, IpCidr, PersistedOAuthClient, PersistedSecrets, PersistedTrustedWorker,
    SecurityMode, UpstreamGatewayConfig, WorkspaceProfile, generate_random_secret,
    ip_allowed_by_compiled_cidrs, make_unique_workspace_id, parse_ip_cidrs,
    secrets_path_for_config,
};
use crate::oauth::OAuthService;
use crate::tools::{ToolCallOutcome, ToolOutput, ToolRegistry};
use anyhow::{Context, Result, anyhow, bail};
use axum::Json;
use axum::extract::ws::{Message as AxumWsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, FromRequestParts, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use futures_util::{SinkExt, StreamExt};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio_tungstenite::tungstenite::Message as TungMessage;
use url::Url;
use uuid::Uuid;

const MAX_ACTIVE_INVITES: usize = 16;
const MAX_PENDING_AIRLOCKS: usize = 16;
const MAX_PENDING_LAN_KNOCKS: usize = 16;
const MAX_TRACKED_ENROLLMENT_IPS: usize = 256;
const MAX_ENROLLMENT_FAILURES_PER_IP: u32 = 6;
const ENROLLMENT_RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_REPLAY_NONCES: usize = 512;
const REPLAY_NONCE_TTL: Duration = Duration::from_secs(610);
const ADMIN_REPLAY_TTL: Duration = Duration::from_secs(260);
const HANDSHAKE_IO_TIMEOUT: Duration = Duration::from_secs(15);
const AIRLOCK_DECISION_TIMEOUT: Duration = Duration::from_secs(180);
const LAN_KNOCK_DECISION_TIMEOUT: Duration = Duration::from_secs(120);
const CLUSTER_NOTIFY_CAPACITY: usize = 128;
const RTT_UNMEASURED: u64 = u64::MAX;

/// Validate and normalize a human-friendly node display name (`cluster.node_alias` or peer alias).
/// Disallows `/` and `\` (reserved for `<node>/<workspace>` routing coordinates), control characters,
/// empty strings, >64 character names, and reserved self-routing tokens (`local`, `self`).
pub fn validate_node_alias(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("Node name cannot be empty");
    }
    if trimmed.chars().count() > 64 {
        bail!("Node name cannot exceed 64 characters");
    }
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed.chars().any(char::is_control) {
        bail!("Node name cannot contain '/' or '\\' or control characters");
    }
    if trimmed.eq_ignore_ascii_case("local") || trimmed.eq_ignore_ascii_case("self") {
        bail!("Node name cannot use reserved identifier 'local' or 'self'");
    }
    Ok(trimmed.to_string())
}

/// Update any alias-referenced rules in `cfg.client_workspaces` and `cfg.client_mcp_nodes` when a
/// node's display alias changes, returning the list of affected OAuth `client_id`s.
pub fn rewrite_node_alias_in_client_policies(
    cfg: &mut Config,
    old_alias: &str,
    new_alias: &str,
) -> Vec<String> {
    let old_trimmed = old_alias.trim();
    let new_trimmed = new_alias.trim();
    if old_trimmed.is_empty() || new_trimmed.is_empty() || old_trimmed == new_trimmed {
        return Vec::new();
    }
    let mut affected = Vec::new();
    for (cid, entries) in &mut cfg.client_workspaces {
        let mut changed = false;
        for entry in entries.iter_mut() {
            if let Some((node_part, ws_part)) = entry.split_once('/')
                && node_part.trim().eq_ignore_ascii_case(old_trimmed)
            {
                *entry = format!("{new_trimmed}/{}", ws_part.trim());
                changed = true;
            }
        }
        if changed && !affected.contains(cid) {
            affected.push(cid.clone());
        }
    }
    for (cid, entries) in &mut cfg.client_mcp_nodes {
        let mut changed = false;
        for entry in entries.iter_mut() {
            if entry.trim().eq_ignore_ascii_case(old_trimmed) {
                *entry = new_trimmed.to_string();
                changed = true;
            }
        }
        if changed && !affected.contains(cid) {
            affected.push(cid.clone());
        }
    }
    affected
}

/// Amortized $O(1)$ replay-protection cache backed by a FIFO expiration queue + hash set.
/// Never evicts entries that are still inside their active signature validity horizon: if the
/// window reaches `cap` before entries expire, new requests fail closed until old ones age out.
struct BoundedReplayGuard<K> {
    ttl: Duration,
    cap: usize,
    order: VecDeque<(K, Instant)>,
    seen: HashSet<K>,
}

impl<K: Clone + Eq + std::hash::Hash> BoundedReplayGuard<K> {
    fn new(ttl: Duration, cap: usize) -> Self {
        Self {
            ttl,
            cap,
            order: VecDeque::new(),
            seen: HashSet::new(),
        }
    }

    fn record(&mut self, key: K, label: &str) -> Result<()> {
        let now = Instant::now();
        while let Some((_, ts)) = self.order.front() {
            if now.duration_since(*ts) >= self.ttl {
                if let Some((expired_key, _)) = self.order.pop_front() {
                    self.seen.remove(&expired_key);
                }
            } else {
                break;
            }
        }
        if self.seen.contains(&key) {
            bail!("Replayed {label} rejected");
        }
        if self.seen.len() >= self.cap {
            bail!("Replay protection window saturated for {label}; retry shortly");
        }
        self.seen.insert(key.clone());
        self.order.push_back((key, now));
        Ok(())
    }
}

fn lan_knock_http_client() -> Result<&'static reqwest::blocking::Client> {
    static CLIENT: OnceLock<Option<reqwest::blocking::Client>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::blocking::Client::builder()
                .timeout(Duration::from_secs(5))
                .no_proxy()
                .build()
                .ok()
        })
        .as_ref()
        .ok_or_else(|| anyhow!("Failed to initialize LAN HTTP client"))
}

#[derive(Clone, PartialEq, Eq)]
enum InviteClaimState {
    Available,
    InAirlock { worker_pubkey_b64: String },
}

#[derive(Clone)]
struct InviteRecord {
    token: String,
    expires_at: Instant,
    exp_unix: i64,
    pre_approved_ceiling: Option<SecurityMode>,
    grant_management: bool,
    claim_state: InviteClaimState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveInviteInfo {
    pub join_uri: String,
    pub gw_url: String,
    pub pubkey_fp: String,
    pub remaining_secs: u64,
    #[serde(default)]
    pub grant_management: bool,
}

#[derive(Debug, Clone)]
pub enum AirlockDecision {
    Approve {
        max_ceiling: SecurityMode,
        grant_management: bool,
    },
    Reject,
}

struct PendingAirlockRecord {
    pub info: PendingNodeAirlockInfo,
    pub expires_at: Instant,
    pub decision_tx: Option<oneshot::Sender<AirlockDecision>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingNodeAirlockInfo {
    pub pairing_id: String,
    pub requested_node_id: String,
    pub alias: String,
    pub remote_addr: String,
    pub os: String,
    pub arch: String,
    pub version: String,
    pub pubkey_b64: String,
    pub pubkey_fp: String,
    pub sas_code: String,
    #[serde(default)]
    pub grant_management_requested: bool,
    pub candidate_workspaces: Vec<RemoteWorkspaceInfo>,
    pub remaining_secs: u64,
}

struct PendingLanKnockRecord {
    pub info: PendingLanKnockInfo,
    pub expires_at: Instant,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingLanKnockInfo {
    pub knock_id: String,
    pub gateway_alias: String,
    pub gw_url: String,
    pub gw_pubkey_b64: String,
    pub gw_pubkey_fp: String,
    pub join_uri: String,
    pub sender_ip: String,
    pub remaining_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedWorkerNodeSnapshot {
    pub node_id: String,
    pub alias: String,
    pub online: bool,
    pub remote_addr: Option<String>,
    pub os: String,
    pub arch: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pubkey_b64: String,
    pub pubkey_fp: String,
    pub rtt_ms: Option<u64>,
    pub max_ceiling: SecurityMode,
    #[serde(default)]
    pub is_manager: bool,
    #[serde(default)]
    pub accept_workers: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tunnel_urls: Vec<String>,
    pub paired_at: DateTime<Utc>,
    pub last_seen: Option<DateTime<Utc>>,
    pub workspaces: Vec<RemoteWorkspaceInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum UpstreamPhase {
    Connecting,
    WaitingSasApproval {
        sas_code: String,
    },
    Connected {
        assigned_node_id: String,
        max_ceiling: SecurityMode,
        #[serde(default)]
        is_manager: bool,
    },
    Disconnected {
        error: String,
    },
    Disabled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamGatewaySnapshot {
    pub id: String,
    pub alias: String,
    pub url: String,
    pub gateway_pubkey_fp: String,
    pub expose_workspaces: Vec<String>,
    #[serde(default)]
    pub auto_mesh: bool,
    pub enabled: bool,
    pub phase: UpstreamPhase,
    pub rtt_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PeerConnectionPhase {
    Online,
    Connecting,
    WaitingSasApproval { sas_code: String },
    Disconnected { error: String },
    Offline,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerCapabilitiesSnapshot {
    pub mcp_http_enabled: bool,
    pub mcp_stdio_enabled: bool,
    pub supports_split_mcp: bool,
    pub oauth_enabled: bool,
    pub expose_local_workspaces: bool,
    pub management_enabled: bool,
    pub lan_discovery: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerMeshNodeSnapshot {
    pub node_id: String,
    pub alias: String,
    pub pubkey_fp: String,
    pub os: String,
    pub arch: String,
    pub version: String,
    pub online: bool,
    pub phase: PeerConnectionPhase,
    pub rtt_ms: Option<u64>,
    pub inbound_worker_id: Option<String>,
    pub outbound_upstream_id: Option<String>,
    pub admin_route_id: Option<String>,
    pub endpoint_url: Option<String>,
    pub is_relayed: bool,
    pub max_ceiling: SecurityMode,
    pub capabilities: Option<PeerCapabilitiesSnapshot>,
    pub workspaces: Vec<RemoteWorkspaceInfo>,
}

#[derive(Debug, Clone)]
pub struct ClusterSnapshot {
    pub enabled: bool,
    pub mcp_http_enabled: bool,
    pub mcp_stdio_enabled: bool,
    pub expose_local_workspaces: bool,
    pub management_enabled: bool,
    pub local_node_id: String,
    pub local_node_alias: String,
    pub local_pubkey_b64: String,
    pub local_pubkey_fp: String,
    pub accept_workers: bool,
    pub cluster_bind: Option<String>,
    pub lan_discovery: bool,
    pub active_invite: Option<ActiveInviteInfo>,
    pub pending_airlocks: Vec<PendingNodeAirlockInfo>,
    pub pending_lan_knocks: Vec<PendingLanKnockInfo>,
    pub peers: Vec<PeerMeshNodeSnapshot>,
    pub workers: Vec<ManagedWorkerNodeSnapshot>,
    pub upstreams: Vec<UpstreamGatewaySnapshot>,
    pub lan_peers: Vec<DiscoveredLanPeer>,
    pub managed_hubs: Vec<RemoteHubManagementSnapshot>,
    pub peer_hub_snapshots: Vec<RemoteHubManagementSnapshot>,
}

struct ConnectedWorkerHandle {
    connection_gen: u64,
    remote_addr: String,
    version: String,
    is_manager: Arc<AtomicBool>,
    rtt_ms: Arc<AtomicU64>,
    workspaces: Arc<RwLock<Vec<RemoteWorkspaceInfo>>>,
    frame_tx: mpsc::Sender<TunnelFrame>,
    mgmt_sync_tx: watch::Sender<Option<Arc<RemoteHubManagementSnapshot>>>,
    in_flight: Arc<Mutex<HashMap<String, oneshot::Sender<TunnelFrame>>>>,
    admin_rpcs: Arc<Mutex<HashMap<String, oneshot::Sender<TunnelFrame>>>>,
    close_tx: Mutex<Option<oneshot::Sender<()>>>,
}

#[derive(Clone)]
struct PeerAdminHandle {
    gw_pubkey: [u8; 32],
    frame_tx: mpsc::Sender<TunnelFrame>,
    pending_rpcs: Arc<Mutex<HashMap<String, oneshot::Sender<TunnelFrame>>>>,
    tool_rpcs: Arc<Mutex<HashMap<String, oneshot::Sender<TunnelFrame>>>>,
}

struct UpstreamTaskEntry {
    generation: u64,
    halted: bool,
    abort_tx: Option<oneshot::Sender<()>>,
}

type CachedWorkspacesMap = HashMap<String, (Vec<RemoteWorkspaceInfo>, DateTime<Utc>)>;

struct InvitePoolState {
    records: Vec<InviteRecord>,
    /// Tracks `(token, join_uri)` of the latest interactive UI invite so `snapshot()` reflects
    /// the exact ticket's `grant_management` flag and clears immediately once consumed.
    latest_ui_invite: Option<(String, String)>,
    failed_by_ip: HashMap<IpAddr, (u32, Instant)>,
}

pub struct ClusterManager {
    epoch: Instant,
    instance_id: String,
    identity: Arc<NodeIdentity>,
    local_registry: Arc<ToolRegistry>,
    local_audit: Arc<AuditLogger>,
    dispatcher: RwLock<Weak<crate::mcp::McpDispatcher>>,
    oauth: RwLock<Option<OAuthService>>,
    oauth_bridge_gen: AtomicU64,
    mcp_auth_ready: AtomicBool,
    gui_restart_hook: RwLock<Option<Arc<dyn Fn() + Send + Sync>>>,
    inbound_tunnel_mounted: AtomicBool,
    routing_config_dirty: AtomicBool,
    inferred_public_url: RwLock<Option<String>>,
    revoked_peer_pubkeys: RwLock<HashSet<String>>,
    config: RwLock<Config>,
    config_path: RwLock<Option<PathBuf>>,
    config_io_lock: Mutex<()>,
    secrets_io_lock: Arc<Mutex<()>>,
    fallback_oauth_clients: RwLock<Vec<PersistedOAuthClient>>,
    reconciled_routes: Mutex<HashSet<String>>,
    compiled_allow_cidrs: RwLock<Arc<[IpCidr]>>,
    trusted_workers: RwLock<HashMap<String, PersistedTrustedWorker>>,
    last_known_workspaces: RwLock<CachedWorkspacesMap>,
    connected_workers: RwLock<HashMap<String, ConnectedWorkerHandle>>,
    next_conn_gen: AtomicU64,
    invites: Mutex<InvitePoolState>,
    pending_airlocks: Mutex<Vec<PendingAirlockRecord>>,
    pending_lan_knocks: Mutex<Vec<PendingLanKnockRecord>>,
    seen_nonces: Mutex<BoundedReplayGuard<[u8; 32]>>,
    seen_admin_requests: Mutex<BoundedReplayGuard<String>>,
    upstream_statuses: RwLock<HashMap<String, (UpstreamPhase, Option<u64>)>>,
    upstream_tasks: Mutex<HashMap<String, UpstreamTaskEntry>>,
    peer_admin_handles: RwLock<HashMap<String, PeerAdminHandle>>,
    remote_hub_states: RwLock<HashMap<String, RemoteHubManagementSnapshot>>,
    upstream_gen: AtomicU64,
    discovery: Mutex<Option<LanDiscoveryService>>,
    notify_tx: broadcast::Sender<()>,
}

impl ClusterManager {
    pub fn new(
        cfg: &Config,
        identity: Arc<NodeIdentity>,
        trusted: &[PersistedTrustedWorker],
        local_registry: Arc<ToolRegistry>,
        local_audit: Arc<AuditLogger>,
    ) -> Arc<Self> {
        let mut trusted_map = HashMap::new();
        let mut cfg_copy = cfg.clone();
        for item in trusted {
            let mut w = item.clone();
            if let Some(&ceiling) = cfg.cluster.worker_ceilings.get(&w.node_id) {
                w.max_ceiling = ceiling;
            } else {
                cfg_copy
                    .cluster
                    .worker_ceilings
                    .insert(w.node_id.clone(), w.max_ceiling);
            }
            trusted_map.insert(w.node_id.clone(), w);
        }
        let compiled_cidrs: Arc<[IpCidr]> = parse_ip_cidrs(&cfg.cluster.cluster_allow_cidrs)
            .unwrap_or_default()
            .into();
        let (notify_tx, _) = broadcast::channel(CLUSTER_NOTIFY_CAPACITY);
        Arc::new(Self {
            epoch: Instant::now(),
            instance_id: Uuid::new_v4().to_string(),
            identity,
            local_registry,
            local_audit,
            dispatcher: RwLock::new(Weak::new()),
            oauth: RwLock::new(None),
            oauth_bridge_gen: AtomicU64::new(0),
            mcp_auth_ready: AtomicBool::new(true),
            gui_restart_hook: RwLock::new(None),
            inbound_tunnel_mounted: AtomicBool::new(false),
            routing_config_dirty: AtomicBool::new(false),
            inferred_public_url: RwLock::new(None),
            revoked_peer_pubkeys: RwLock::new(HashSet::new()),
            config: RwLock::new(cfg_copy),
            config_path: RwLock::new(None),
            config_io_lock: Mutex::new(()),
            secrets_io_lock: Arc::new(Mutex::new(())),
            fallback_oauth_clients: RwLock::new(Vec::new()),
            reconciled_routes: Mutex::new(HashSet::new()),
            compiled_allow_cidrs: RwLock::new(compiled_cidrs),
            trusted_workers: RwLock::new(trusted_map),
            last_known_workspaces: RwLock::new(HashMap::new()),
            connected_workers: RwLock::new(HashMap::new()),
            next_conn_gen: AtomicU64::new(1),
            invites: Mutex::new(InvitePoolState {
                records: Vec::new(),
                latest_ui_invite: None,
                failed_by_ip: HashMap::new(),
            }),
            pending_airlocks: Mutex::new(Vec::new()),
            pending_lan_knocks: Mutex::new(Vec::new()),
            seen_nonces: Mutex::new(BoundedReplayGuard::new(REPLAY_NONCE_TTL, MAX_REPLAY_NONCES)),
            seen_admin_requests: Mutex::new(BoundedReplayGuard::new(
                ADMIN_REPLAY_TTL,
                MAX_REPLAY_NONCES,
            )),
            upstream_statuses: RwLock::new(HashMap::new()),
            upstream_tasks: Mutex::new(HashMap::new()),
            peer_admin_handles: RwLock::new(HashMap::new()),
            remote_hub_states: RwLock::new(HashMap::new()),
            upstream_gen: AtomicU64::new(1),
            discovery: Mutex::new(None),
            notify_tx,
        })
    }

    pub fn attach_dispatcher(&self, dispatcher: Weak<crate::mcp::McpDispatcher>) {
        *self.dispatcher.write().expect("cluster dispatcher lock") = dispatcher;
    }

    pub fn dispatcher(&self) -> Option<Arc<crate::mcp::McpDispatcher>> {
        self.dispatcher
            .read()
            .expect("cluster dispatcher lock")
            .upgrade()
    }

    /// Attach or update the node's `OAuthService` so pending OAuth 2.1 authorization requests and
    /// active OAuth client sessions synchronize in either direction over paired E2EE tunnels.
    pub fn attach_oauth(self: &Arc<Self>, oauth: Option<OAuthService>) {
        *self.oauth.write().expect("cluster oauth lock") = oauth;
        let next_gen = self.oauth_bridge_gen.fetch_add(1, Ordering::Relaxed) + 1;
        self.refresh_oauth_enrollment_gate();
        if tokio::runtime::Handle::try_current().is_ok() {
            self.spawn_oauth_sync_bridge(next_gen);
        }
        self.push_management_sync_to_managers();
    }

    fn spawn_oauth_sync_bridge(self: &Arc<Self>, expected_gen: u64) {
        let Some(oauth) = self.oauth.read().expect("cluster oauth lock").clone() else {
            return;
        };
        let mut rx = oauth.subscribe();
        let mgr = self.clone();
        tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(()) => {
                        if mgr.oauth_bridge_gen.load(Ordering::Relaxed) != expected_gen {
                            break;
                        }
                        mgr.push_management_sync_to_managers();
                        mgr.notify_changed();
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        if mgr.oauth_bridge_gen.load(Ordering::Relaxed) != expected_gen {
                            break;
                        }
                        mgr.push_management_sync_to_managers();
                        mgr.notify_changed();
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }

    /// Returns `true` if at least one paired peer can provide remote management.
    pub fn has_trusted_managers(&self) -> bool {
        if !self
            .trusted_workers
            .read()
            .expect("trusted workers lock")
            .is_empty()
        {
            return true;
        }
        self.config
            .read()
            .expect("cluster config lock")
            .cluster
            .upstreams
            .iter()
            .any(|peer| peer.enabled && peer.enrollment_token.is_none())
    }

    /// Returns `true` if this node can accept new node pairing airlocks or new OAuth 2.1 requests
    /// (either local Management Node capability is enabled, or at least one trusted remote Management Node exists).
    pub fn can_accept_new_enrollments(&self) -> bool {
        let local_mgmt = self
            .config
            .read()
            .expect("cluster config lock")
            .cluster
            .management_enabled;
        local_mgmt || self.has_trusted_managers()
    }

    fn refresh_oauth_enrollment_gate(&self) {
        let (local_mgmt, local_nid, local_alias, mcp_node_policy) = {
            let cfg = self.config.read().expect("cluster config lock");
            (
                cfg.cluster.management_enabled,
                cfg.cluster.node_id.clone(),
                cfg.cluster.node_alias.clone(),
                cfg.client_mcp_nodes.clone(),
            )
        };
        let open = local_mgmt || self.has_trusted_managers();
        if let Some(ref oauth) = *self.oauth.read().expect("cluster oauth lock") {
            oauth.set_local_management_enabled(local_mgmt);
            oauth.set_enrollment_open(open);
            oauth.set_client_mcp_node_policy(&local_nid, &local_alias, &mcp_node_policy);
        }
    }

    /// Zero-allocation CIDR whitelist check against pre-compiled `Arc<[IpCidr]>`.
    #[inline]
    pub fn is_peer_ip_allowed(&self, remote_ip: Option<IpAddr>) -> bool {
        let cidrs = self
            .compiled_allow_cidrs
            .read()
            .expect("compiled cidrs lock");
        cidrs.is_empty() || remote_ip.is_some_and(|ip| ip_allowed_by_compiled_cidrs(ip, &cidrs))
    }

    pub fn identity(&self) -> &Arc<NodeIdentity> {
        &self.identity
    }

    pub fn attach_config_path(&self, path: PathBuf) {
        *self.config_path.write().expect("config path lock") = Some(path);
    }

    pub fn secrets_io_lock(&self) -> Arc<Mutex<()>> {
        self.secrets_io_lock.clone()
    }

    pub fn set_fallback_oauth_clients(&self, clients: &[PersistedOAuthClient]) {
        *self
            .fallback_oauth_clients
            .write()
            .expect("fallback oauth clients lock") = clients.to_vec();
    }

    pub fn export_fallback_oauth_clients(&self) -> Vec<PersistedOAuthClient> {
        self.fallback_oauth_clients
            .read()
            .expect("fallback oauth clients lock")
            .clone()
    }

    pub fn set_revoked_peer_pubkeys(&self, keys: &[String]) {
        let mut guard = self
            .revoked_peer_pubkeys
            .write()
            .expect("revoked peer pubkeys lock");
        guard.clear();
        for k in keys {
            let trimmed = k.trim();
            if !trimmed.is_empty() {
                guard.insert(trimmed.to_string());
            }
        }
    }

    pub fn export_revoked_peer_pubkeys(&self) -> Vec<String> {
        let guard = self
            .revoked_peer_pubkeys
            .read()
            .expect("revoked peer pubkeys lock");
        let mut list: Vec<String> = guard.iter().cloned().collect();
        list.sort();
        list
    }

    pub fn set_inbound_tunnel_mounted(&self, mounted: bool) {
        let prev = self.inbound_tunnel_mounted.swap(mounted, Ordering::Relaxed);
        if prev != mounted {
            self.push_management_sync_to_managers();
            self.notify_changed();
        }
    }

    pub fn record_verified_public_url(&self, raw_url: &str) {
        let Ok(parsed) = Url::parse(raw_url.trim()) else {
            return;
        };
        if !matches!(parsed.scheme(), "http" | "https") {
            return;
        }
        let Some(host) = parsed.host_str() else {
            return;
        };
        let clean_host = host.trim_start_matches('[').trim_end_matches(']');
        if clean_host.is_empty()
            || clean_host.eq_ignore_ascii_case("localhost")
            || clean_host
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
        {
            return;
        }
        let authority = match parsed.port() {
            Some(port) => format!("{}://{}:{}", parsed.scheme(), host, port),
            None => format!("{}://{}", parsed.scheme(), host),
        };
        let changed = {
            let mut guard = self
                .inferred_public_url
                .write()
                .expect("inferred public url lock");
            if guard.as_deref() == Some(authority.as_str()) {
                false
            } else {
                *guard = Some(authority);
                true
            }
        };
        if changed {
            self.push_management_sync_to_managers();
            self.notify_changed();
        }
    }

    /// Advertised WebSocket `/cluster/tunnel` endpoints where other mesh peers can dial this node.
    pub fn local_advertised_tunnel_urls(&self, include_loopback: bool) -> Vec<String> {
        if !self.inbound_tunnel_mounted.load(Ordering::Relaxed) {
            return Vec::new();
        }
        let cfg = self.config.read().expect("cluster config lock");
        if !cfg.cluster.enabled || !cfg.cluster.accept_workers {
            return Vec::new();
        }
        let split_cluster_bind = cfg
            .cluster
            .cluster_bind
            .as_deref()
            .map(str::trim)
            .filter(|b| !b.is_empty() && *b != cfg.server.bind.trim());

        let mut urls: Vec<String> = Vec::new();
        let mut push_unique = |raw: &str| {
            let norm = normalize_tunnel_ws_url(raw);
            if !include_loopback && is_loopback_ws_url(&norm) {
                return;
            }
            if !urls.iter().any(|u| u.eq_ignore_ascii_case(&norm)) {
                urls.push(norm);
            }
        };

        if let Some(c_bind) = split_cluster_bind {
            for u in collect_bind_tunnel_urls(c_bind, include_loopback) {
                push_unique(&u);
            }
            return urls;
        }

        if let Some(ref pub_url) = cfg.oauth.public_url {
            let trimmed = pub_url.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                push_unique(trimmed);
            }
        } else {
            let oauth_eff = self
                .oauth
                .read()
                .expect("cluster oauth lock")
                .as_ref()
                .and_then(OAuthService::effective_public_url);
            if let Some(ref eff) = oauth_eff {
                push_unique(eff);
            } else if let Some(ref inf) = *self
                .inferred_public_url
                .read()
                .expect("inferred public url lock")
            {
                push_unique(inf);
            }
        }

        for u in collect_bind_tunnel_urls(&cfg.server.bind, include_loopback) {
            push_unique(&u);
        }
        urls
    }

    pub fn save_config_to_disk(&self, cfg: &Config) -> Result<()> {
        if let Some(path) = self.config_path.read().expect("config path lock").clone() {
            let _io_guard = self.config_io_lock.lock().expect("cluster config io lock");
            cfg.save_to_file(&path)?;
        }
        Ok(())
    }

    /// Synchronize live `worker_ceilings` and `upstreams` into `self.config` and persist to disk
    /// atomically under `config_io_lock` without clobbering concurrent remote config updates.
    pub fn persist_live_cluster_routing(&self) -> bool {
        let dirty_flag = self.routing_config_dirty.swap(false, Ordering::AcqRel);
        let next_ceilings = self.export_worker_ceilings();
        let next_upstreams = self.export_upstreams();
        let _io_guard = self.config_io_lock.lock().expect("cluster config io lock");
        let maybe_to_save = {
            let mut cfg = self.config.write().expect("cluster config lock");
            if dirty_flag
                || cfg.cluster.worker_ceilings != next_ceilings
                || cfg.cluster.upstreams != next_upstreams
            {
                cfg.cluster.worker_ceilings = next_ceilings;
                cfg.cluster.upstreams = next_upstreams;
                Some(cfg.clone())
            } else {
                None
            }
        };
        if let Some(snap) = maybe_to_save {
            if let Some(path) = self.config_path.read().expect("config path lock").as_ref() {
                let _ = snap.save_to_file(path);
            }
            true
        } else {
            false
        }
    }

    pub fn config_snapshot(&self) -> Config {
        self.config.read().expect("cluster config lock").clone()
    }

    pub fn mcp_http_enabled(&self) -> bool {
        self.config
            .read()
            .expect("cluster config lock")
            .server
            .mcp_http_enabled
    }

    pub fn mcp_stdio_enabled(&self) -> bool {
        self.config
            .read()
            .expect("cluster config lock")
            .server
            .mcp_stdio_enabled
    }

    pub fn set_mcp_auth_ready(&self, ready: bool) {
        self.mcp_auth_ready.store(ready, Ordering::Relaxed);
    }

    pub fn set_mcp_http_enabled_runtime(&self, enabled: bool) {
        let changed = {
            let mut cfg = self.config.write().expect("cluster config lock");
            if cfg.server.mcp_http_enabled == enabled {
                false
            } else {
                cfg.server.mcp_http_enabled = enabled;
                true
            }
        };
        if changed {
            self.push_management_sync_to_managers();
            self.notify_changed();
        }
    }

    pub fn set_mcp_stdio_enabled_runtime(&self, enabled: bool) {
        let changed = {
            let mut cfg = self.config.write().expect("cluster config lock");
            if cfg.server.mcp_stdio_enabled == enabled {
                false
            } else {
                cfg.server.mcp_stdio_enabled = enabled;
                true
            }
        };
        if changed {
            self.push_management_sync_to_managers();
            self.notify_changed();
        }
    }

    fn apply_remote_config_update(
        &self,
        update: impl FnOnce(&mut Config) -> Result<()>,
    ) -> Result<Config> {
        let next = {
            let _io_guard = self.config_io_lock.lock().expect("cluster config io lock");
            let mut next = self.config_snapshot();
            update(&mut next)?;
            next.validate()?;
            self.local_registry.reload_from_config(&next)?;
            if let Some(path) = self.config_path.read().expect("config path lock").as_ref() {
                next.save_to_file(path)?;
            }
            *self.config.write().expect("cluster config lock") = next.clone();
            next
        };
        self.sync_lan_discovery(&next);
        self.sync_inbound_peer_admin_handles();
        if let Some(oauth) = self.oauth.read().expect("cluster oauth lock").as_ref() {
            let live_tools: Vec<String> = self
                .local_registry
                .list()
                .iter()
                .map(|t| t.name.clone())
                .collect();
            oauth.set_security_posture(self.local_registry.security_mode(), live_tools);
        }
        self.push_management_sync_to_managers();
        self.notify_changed();
        Ok(next)
    }

    fn create_workspace_from_remote(
        &self,
        raw_path: String,
        alias: Option<String>,
        mode: SecurityMode,
        require_git_repo_for_write: bool,
    ) -> Result<WorkspaceProfile> {
        let raw_path = raw_path.trim();
        if raw_path.is_empty() {
            bail!("Workspace path cannot be empty");
        }
        let expanded = if raw_path == "~" {
            crate::config::user_home_dir()
        } else if let Some(rest) = raw_path
            .strip_prefix("~/")
            .or_else(|| raw_path.strip_prefix("~\\"))
        {
            crate::config::user_home_dir().join(rest)
        } else {
            PathBuf::from(raw_path)
        };
        if !expanded.is_absolute() {
            bail!("Remote workspace path must be absolute or start with ~/");
        }
        std::fs::create_dir_all(&expanded).with_context(|| {
            format!(
                "Failed to create workspace directory {}",
                expanded.display()
            )
        })?;
        let canonical = crate::config::clean_canonicalize(&expanded)?;
        if !canonical.is_dir() {
            bail!("Workspace path is not a directory: {}", canonical.display());
        }

        let mut created = None;
        self.apply_remote_config_update(|cfg| {
            cfg.ensure_workspaces_populated();
            if cfg.workspaces.iter().any(|ws| {
                crate::config::clean_canonicalize(&ws.path).is_ok_and(|path| path == canonical)
            }) {
                bail!(
                    "Workspace path is already configured: {}",
                    canonical.display()
                );
            }
            let mut used_ids: HashSet<String> =
                cfg.workspaces.iter().map(|ws| ws.id.clone()).collect();
            let profile = WorkspaceProfile::new(
                canonical.clone(),
                alias.clone(),
                mode,
                require_git_repo_for_write,
                &mut used_ids,
            );
            cfg.workspaces.push(profile.clone());
            cfg.sync_legacy_security_from_workspaces();
            created = Some(profile);
            Ok(())
        })?;
        created.ok_or_else(|| anyhow!("Workspace was not created"))
    }

    fn remove_workspace_from_remote(&self, raw_workspace_id: String) -> Result<WorkspaceProfile> {
        let q = raw_workspace_id.trim();
        if q.is_empty() {
            bail!("Workspace ID cannot be empty");
        }
        let mut removed_profile = None;
        self.apply_remote_config_update(|cfg| {
            cfg.ensure_workspaces_populated();
            if cfg.workspaces.len() <= 1 {
                bail!("Each node must keep at least one workspace");
            }
            let pos = cfg
                .workspaces
                .iter()
                .position(|ws| ws.id.eq_ignore_ascii_case(q))
                .or_else(|| {
                    cfg.workspaces
                        .iter()
                        .position(|ws| ws.alias.eq_ignore_ascii_case(q))
                })
                .ok_or_else(|| anyhow!("Workspace '{q}' not found on this node"))?;
            let removed = cfg.workspaces.remove(pos);
            cfg.sync_legacy_security_from_workspaces();
            removed_profile = Some(removed);
            Ok(())
        })?;
        removed_profile.ok_or_else(|| anyhow!("Workspace was not removed"))
    }

    fn set_node_alias_from_remote(&self, raw_alias: String) -> Result<String> {
        let next_alias = validate_node_alias(&raw_alias)?;
        self.apply_remote_config_update(|cfg| {
            let prev_alias = cfg.cluster.node_alias.clone();
            let _ = rewrite_node_alias_in_client_policies(cfg, &prev_alias, &next_alias);
            cfg.cluster.node_alias = next_alias.clone();
            Ok(())
        })?;
        Ok(next_alias)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<()> {
        self.notify_tx.subscribe()
    }

    fn notify_changed(&self) {
        self.refresh_oauth_enrollment_gate();
        let _ = self.notify_tx.send(());
    }

    #[inline]
    fn now_epoch_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// Export trusted workers for atomic `0600` persistence in `secrets.json`.
    pub fn export_trusted_workers(&self) -> Vec<PersistedTrustedWorker> {
        let map = self.trusted_workers.read().expect("trusted workers lock");
        let mut list: Vec<PersistedTrustedWorker> = map.values().cloned().collect();
        list.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        list
    }

    /// Export current per-peer capability ceilings for `waldo.toml`.
    pub fn export_worker_ceilings(&self) -> BTreeMap<String, SecurityMode> {
        let mut ceilings = self
            .config
            .read()
            .expect("cluster config lock")
            .cluster
            .worker_ceilings
            .clone();
        let map = self.trusted_workers.read().expect("trusted workers lock");
        for w in map.values() {
            ceilings.insert(w.node_id.clone(), w.max_ceiling);
        }
        ceilings
    }

    /// Export current upstream configurations (with consumed one-time tokens cleared).
    pub fn export_upstreams(&self) -> Vec<UpstreamGatewayConfig> {
        self.config
            .read()
            .expect("cluster config lock")
            .cluster
            .upstreams
            .clone()
    }

    /// Returns `true` if at least one remote worker node is trusted or connected.
    pub fn has_remote_workers(&self) -> bool {
        !self
            .trusted_workers
            .read()
            .expect("trusted workers lock")
            .is_empty()
            || !self
                .connected_workers
                .read()
                .expect("connected workers lock")
                .is_empty()
            || !self
                .remote_hub_states
                .read()
                .expect("remote hub states lock")
                .is_empty()
    }

    pub fn local_node_identifiers(&self) -> (String, String) {
        let cfg = self.config.read().expect("cluster config lock");
        (cfg.cluster.node_id.clone(), cfg.cluster.node_alias.clone())
    }

    pub fn matches_local_node(&self, query: &str) -> bool {
        let q = query.trim();
        if q.eq_ignore_ascii_case("local") || q.eq_ignore_ascii_case("self") {
            return true;
        }
        let cfg = self.config.read().expect("cluster config lock");
        (!cfg.cluster.node_id.is_empty() && cfg.cluster.node_id.eq_ignore_ascii_case(q))
            || (!cfg.cluster.node_alias.is_empty()
                && cfg.cluster.node_alias.eq_ignore_ascii_case(q))
    }

    /// Start or refresh background LAN discovery and outbound upstream worker tunnels
    /// when an active Tokio runtime context is entered.
    pub fn sync_background_runtime(self: &Arc<Self>) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        if self.oauth_bridge_gen.load(Ordering::Relaxed) == 0
            && self.oauth.read().expect("cluster oauth lock").is_some()
        {
            let next_gen = self.oauth_bridge_gen.fetch_add(1, Ordering::Relaxed) + 1;
            self.spawn_oauth_sync_bridge(next_gen);
        }
        self.refresh_oauth_enrollment_gate();
        let cfg = self.config.read().expect("cluster config lock").clone();
        self.sync_lan_discovery(&cfg);
        self.sync_upstream_connectors(&cfg.cluster);
    }

    /// Hot-reload configuration changes (workspaces, ceilings, upstreams, LAN discovery toggle)
    /// and push updated workspace manifests / ceilings to active tunnels.
    pub fn reload_config(self: &Arc<Self>, next_cfg: &Config) {
        if let Ok(compiled) = parse_ip_cidrs(&next_cfg.cluster.cluster_allow_cidrs) {
            *self
                .compiled_allow_cidrs
                .write()
                .expect("compiled cidrs lock") = compiled.into();
        }
        {
            let mut guard = self.config.write().expect("cluster config lock");
            *guard = next_cfg.clone();
        }
        let mut changed_ceilings = Vec::new();
        {
            let mut trusted = self.trusted_workers.write().expect("trusted workers lock");
            for (nid, &ceiling) in &next_cfg.cluster.worker_ceilings {
                if let Some(w) = trusted.get_mut(nid)
                    && w.max_ceiling != ceiling
                {
                    w.max_ceiling = ceiling;
                    changed_ceilings.push((nid.clone(), ceiling, w.is_manager));
                }
            }
        }
        if !changed_ceilings.is_empty() {
            let conn_guard = self
                .connected_workers
                .read()
                .expect("connected workers lock");
            for (nid, ceiling, is_mgr) in changed_ceilings {
                if let Some(conn) = conn_guard.get(&nid) {
                    let _ = conn.frame_tx.try_send(TunnelFrame::CeilingUpdated {
                        max_ceiling: ceiling,
                        is_manager: is_mgr,
                    });
                }
            }
        }
        self.sync_inbound_peer_admin_handles();
        self.sync_background_runtime();
        self.push_management_sync_to_managers();
        self.notify_changed();
    }

    pub fn stop_background_tasks(&self) {
        if let Ok(mut disc) = self.discovery.lock()
            && let Some(mut svc) = disc.take()
        {
            svc.stop();
        }
        if let Ok(mut tasks) = self.upstream_tasks.lock() {
            for (_, mut entry) in tasks.drain() {
                if let Some(tx) = entry.abort_tx.take() {
                    let _ = tx.send(());
                }
            }
        }
    }

    fn sync_lan_discovery(&self, cfg: &Config) {
        let mut disc_guard = self.discovery.lock().expect("discovery lock");
        if !cfg.cluster.enabled || !cfg.cluster.lan_discovery {
            if let Some(mut existing) = disc_guard.take() {
                existing.stop();
            }
            return;
        }
        if let Some(ref existing) = *disc_guard {
            existing.update_local_alias(&cfg.cluster.node_alias);
            return;
        }
        let bind_for_port = cfg
            .cluster
            .cluster_bind
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&cfg.server.bind);
        let port = extract_port_from_bind(bind_for_port).unwrap_or(8787);
        let beacon = LocalBeaconInfo {
            instance_id: self.instance_id.clone(),
            node_id: cfg.cluster.node_id.clone(),
            alias: cfg.cluster.node_alias.clone(),
            http_port: port,
            identity: self.identity.clone(),
            accept_workers: cfg.cluster.accept_workers,
        };
        *disc_guard = LanDiscoveryService::spawn(beacon, self.notify_tx.clone());
    }

    pub fn probe_lan_peers(&self) {
        if let Ok(guard) = self.discovery.lock()
            && let Some(ref svc) = *guard
        {
            svc.trigger_probe();
        }
    }

    /// Mint a single-use `waldo://join/<base64url>` enrollment ticket containing the Gateway's
    /// pinned `Ed25519` public key.
    pub fn mint_enrollment_ticket(
        &self,
        ttl_secs: u64,
        explicit_gateway_ws_url: Option<&str>,
        pre_approved_ceiling: Option<SecurityMode>,
    ) -> Result<ActiveInviteInfo> {
        self.mint_enrollment_ticket_with_options(
            ttl_secs,
            explicit_gateway_ws_url,
            pre_approved_ceiling,
            false,
        )
    }

    /// Mint a single-use `waldo://join/<base64url>` enrollment ticket, optionally granting
    /// remote Management Node privileges (`grant_management = true`) to the enrolling peer.
    pub fn mint_enrollment_ticket_with_options(
        &self,
        ttl_secs: u64,
        explicit_gateway_ws_url: Option<&str>,
        pre_approved_ceiling: Option<SecurityMode>,
        grant_management: bool,
    ) -> Result<ActiveInviteInfo> {
        let ttl = ttl_secs.clamp(30, 3600);
        let gw_url = match explicit_gateway_ws_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(u) => normalize_tunnel_ws_url(u),
            None => self.default_gateway_tunnel_url(),
        };
        let gw_alias = self
            .config
            .read()
            .expect("cluster config lock")
            .cluster
            .node_alias
            .clone();

        let token = generate_random_secret(24);
        let now_inst = Instant::now();
        let expires_at = now_inst + Duration::from_secs(ttl);
        let exp_unix = Utc::now().timestamp() + ttl as i64;

        let payload = EnrollmentTicketPayload {
            gw_url: gw_url.clone(),
            gw_alias,
            gw_pubkey_b64: self.identity.pubkey_b64().to_string(),
            gw_pubkey_fp: self.identity.fingerprint().to_string(),
            token: token.clone(),
            exp_unix,
            grant_management,
        };
        let join_uri = payload.encode_uri()?;

        {
            let mut guard = self.invites.lock().expect("invites lock");
            guard.records.retain(|inv| inv.expires_at > now_inst);
            if guard.records.len() >= MAX_ACTIVE_INVITES {
                guard.records.remove(0);
            }
            guard.records.push(InviteRecord {
                token: token.clone(),
                expires_at,
                exp_unix,
                pre_approved_ceiling,
                grant_management,
                claim_state: InviteClaimState::Available,
            });
            if pre_approved_ceiling.is_none() {
                guard.latest_ui_invite = Some((token, join_uri.clone()));
            }
        }
        self.push_management_sync_to_managers();
        self.notify_changed();

        Ok(ActiveInviteInfo {
            join_uri,
            gw_url,
            pubkey_fp: self.identity.fingerprint().to_string(),
            remaining_secs: ttl,
            grant_management,
        })
    }

    pub fn default_gateway_tunnel_url(&self) -> String {
        let cfg = self.config.read().expect("cluster config lock");
        if let Some(ref c_bind) = cfg.cluster.cluster_bind {
            let trimmed = c_bind.trim();
            if !trimmed.is_empty() {
                let host_port = if let Some(port) = trimmed.strip_prefix("0.0.0.0:") {
                    format!("127.0.0.1:{port}")
                } else if let Some(port) = trimmed.strip_prefix("[::]:") {
                    format!("[::1]:{port}")
                } else {
                    trimmed.to_string()
                };
                return format!("ws://{host_port}/cluster/tunnel");
            }
        }
        if let Some(ref pub_url) = cfg.oauth.public_url {
            let trimmed = pub_url.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                return normalize_tunnel_ws_url(trimmed);
            }
        }
        let bind = cfg.server.bind.trim();
        let host_port = if let Some(port) = bind.strip_prefix("0.0.0.0:") {
            format!("127.0.0.1:{port}")
        } else if let Some(port) = bind.strip_prefix("[::]:") {
            format!("[::1]:{port}")
        } else {
            bind.to_string()
        };
        format!("ws://{host_port}/cluster/tunnel")
    }

    /// Claim an enrollment ticket on a per-IP rate-limited basis.
    /// Returns `(pre_approved_ceiling, grant_management)`.
    fn claim_enrollment_ticket(
        &self,
        candidate_token: &str,
        worker_pubkey_b64: &str,
        remote_ip: Option<IpAddr>,
    ) -> Result<(Option<SecurityMode>, bool)> {
        let mut guard = self.invites.lock().expect("invites lock");
        let now = Instant::now();
        guard.records.retain(|inv| inv.expires_at > now);
        guard
            .failed_by_ip
            .retain(|_, (_, win_start)| now.duration_since(*win_start) < ENROLLMENT_RATE_WINDOW);

        let ip_key = remote_ip
            .map(canonical_ip)
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));

        if let Some((fails, _)) = guard.failed_by_ip.get(&ip_key)
            && *fails >= MAX_ENROLLMENT_FAILURES_PER_IP
        {
            bail!(
                "Too many invalid enrollment ticket attempts from this IP; try again in 60 seconds"
            );
        }

        let cand_bytes = candidate_token.trim().as_bytes();
        let found_idx = guard
            .records
            .iter()
            .position(|inv| constant_time_eq_bytes(inv.token.as_bytes(), cand_bytes));

        if let Some(idx) = found_idx {
            let can_claim = match &guard.records[idx].claim_state {
                InviteClaimState::Available => true,
                InviteClaimState::InAirlock {
                    worker_pubkey_b64: owner_pk,
                } => constant_time_eq_bytes(owner_pk.as_bytes(), worker_pubkey_b64.as_bytes()),
            };

            if can_claim {
                guard.latest_ui_invite = None;
                let grant_mgmt = guard.records[idx].grant_management;
                if let Some(pre) = guard.records[idx].pre_approved_ceiling {
                    let rec = guard.records.remove(idx);
                    let _ = rec.exp_unix;
                    return Ok((Some(pre), grant_mgmt));
                }
                guard.records[idx].claim_state = InviteClaimState::InAirlock {
                    worker_pubkey_b64: worker_pubkey_b64.to_string(),
                };
                return Ok((None, grant_mgmt));
            }
        }

        if guard.failed_by_ip.len() >= MAX_TRACKED_ENROLLMENT_IPS
            && !guard.failed_by_ip.contains_key(&ip_key)
            && let Some(oldest_ip) = guard
                .failed_by_ip
                .iter()
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(k, _)| *k)
        {
            guard.failed_by_ip.remove(&oldest_ip);
        }
        let entry = guard.failed_by_ip.entry(ip_key).or_insert((0, now));
        entry.0 = entry.0.saturating_add(1);
        bail!("Invalid, expired, or already-used enrollment ticket")
    }

    fn finalize_enrollment_ticket(&self, token_opt: Option<&str>) {
        let Some(tok) = token_opt.map(str::trim).filter(|s| !s.is_empty()) else {
            return;
        };
        let mut guard = self.invites.lock().expect("invites lock");
        guard
            .records
            .retain(|inv| !constant_time_eq_bytes(inv.token.as_bytes(), tok.as_bytes()));
        if guard
            .latest_ui_invite
            .as_ref()
            .is_some_and(|(ui_tok, _)| constant_time_eq_bytes(ui_tok.as_bytes(), tok.as_bytes()))
        {
            guard.latest_ui_invite = None;
        }
    }

    fn record_handshake_nonce(&self, nonce: [u8; 32]) -> Result<()> {
        self.seen_nonces
            .lock()
            .expect("nonces lock")
            .record(nonce, "handshake nonce")
    }

    /// Approve a pending Node Pairing Airlock request (matching either `pairing_id` or 6-digit SAS code).
    pub fn approve_pending_airlock(
        &self,
        id_or_sas: &str,
        max_ceiling: SecurityMode,
    ) -> Result<String> {
        self.approve_pending_airlock_with_role(id_or_sas, max_ceiling, false)
    }

    /// Approve a pending Node Pairing Airlock request, optionally granting Management Node authority.
    pub fn approve_pending_airlock_with_role(
        &self,
        id_or_sas: &str,
        max_ceiling: SecurityMode,
        grant_management: bool,
    ) -> Result<String> {
        let normalized_query = normalize_sas_digits(id_or_sas);
        let mut guard = self.pending_airlocks.lock().expect("airlocks lock");
        let now = Instant::now();
        guard.retain(|r| r.expires_at > now);

        let pos = guard
            .iter()
            .position(|r| {
                r.info.pairing_id == id_or_sas.trim()
                    || (!normalized_query.is_empty()
                        && normalize_sas_digits(&r.info.sas_code) == normalized_query)
            })
            .ok_or_else(|| anyhow!("Pending node pairing request not found or expired"))?;

        let mut rec = guard.remove(pos);
        let alias = rec.info.alias.clone();
        let final_grant = grant_management || rec.info.grant_management_requested;
        if let Some(tx) = rec.decision_tx.take() {
            let _ = tx.send(AirlockDecision::Approve {
                max_ceiling,
                grant_management: final_grant,
            });
        }
        drop(guard);
        self.push_management_sync_to_managers();
        self.notify_changed();
        Ok(alias)
    }

    /// Reject and block a pending Node Pairing Airlock request.
    pub fn reject_pending_airlock(&self, id_or_sas: &str) -> bool {
        let normalized_query = normalize_sas_digits(id_or_sas);
        let mut guard = self.pending_airlocks.lock().expect("airlocks lock");
        let now = Instant::now();
        guard.retain(|r| r.expires_at > now);

        let Some(pos) = guard.iter().position(|r| {
            r.info.pairing_id == id_or_sas.trim()
                || (!normalized_query.is_empty()
                    && normalize_sas_digits(&r.info.sas_code) == normalized_query)
        }) else {
            return false;
        };
        let mut rec = guard.remove(pos);
        if let Some(tx) = rec.decision_tx.take() {
            let _ = tx.send(AirlockDecision::Reject);
        }
        drop(guard);
        self.push_management_sync_to_managers();
        self.notify_changed();
        true
    }

    /// Enqueue a verified local-network pairing knock into `pending_lan_knocks` requiring explicit
    /// local user approval before initiating any outbound WebSocket connection or writing `waldo.toml`.
    pub fn enqueue_lan_knock(&self, sender_ip: IpAddr, req: &LanKnockRequest) -> Result<String> {
        let ticket = EnrollmentTicketPayload::decode_uri(&req.join_uri)?;
        if ticket.gw_pubkey_b64 == self.identity.pubkey_b64() {
            bail!("Cannot pair this Waldo instance with itself");
        }

        // Strict anti-SSRF reflection check: the ticket's `gw_url` must target the exact knocking LAN peer IP!
        validate_lan_knock_target_url(&ticket.gw_url, sender_ip)?;

        let gw_pub = crypto::decode_fixed_32_b64(&ticket.gw_pubkey_b64, "Gateway Ed25519 key")?;
        let computed_fp = compute_pubkey_fingerprint(&gw_pub);
        let alias = {
            let trimmed = req.gateway_alias.trim();
            if trimmed.is_empty() {
                ticket.gw_alias.clone()
            } else {
                trimmed.to_string()
            }
        };

        let now = Instant::now();
        let knock_id = Uuid::new_v4().to_string();
        let sender_str = canonical_ip(sender_ip).to_string();

        {
            let mut guard = self.pending_lan_knocks.lock().expect("lan knocks lock");
            guard.retain(|k| k.expires_at > now && k.info.gw_pubkey_b64 != ticket.gw_pubkey_b64);
            if guard.len() >= MAX_PENDING_LAN_KNOCKS {
                bail!("Too many pending LAN pairing invitations");
            }
            guard.push(PendingLanKnockRecord {
                info: PendingLanKnockInfo {
                    knock_id: knock_id.clone(),
                    gateway_alias: alias,
                    gw_url: normalize_tunnel_ws_url(&ticket.gw_url),
                    gw_pubkey_b64: ticket.gw_pubkey_b64,
                    gw_pubkey_fp: computed_fp,
                    join_uri: req.join_uri.trim().to_string(),
                    sender_ip: sender_str,
                    remaining_secs: LAN_KNOCK_DECISION_TIMEOUT.as_secs(),
                },
                expires_at: now + LAN_KNOCK_DECISION_TIMEOUT,
            });
        }
        self.notify_changed();
        Ok(knock_id)
    }

    /// Locally approve a pending incoming LAN knock and connect to that Gateway as a Worker Node.
    pub fn accept_lan_knock(
        self: &Arc<Self>,
        knock_id_or_fp: &str,
        expose_workspaces: Vec<String>,
    ) -> Result<UpstreamGatewayConfig> {
        let q = knock_id_or_fp.trim();
        let rec = {
            let mut guard = self.pending_lan_knocks.lock().expect("lan knocks lock");
            let now = Instant::now();
            guard.retain(|k| k.expires_at > now);
            let pos = guard
                .iter()
                .position(|k| k.info.knock_id == q || k.info.gw_pubkey_fp.eq_ignore_ascii_case(q))
                .ok_or_else(|| anyhow!("Pending LAN pairing invitation not found or expired"))?;
            guard.remove(pos)
        };
        self.add_upstream_from_ticket(
            &rec.info.join_uri,
            Some(&rec.info.gateway_alias),
            expose_workspaces,
        )
    }

    pub fn dismiss_lan_knock(&self, knock_id_or_fp: &str) -> bool {
        let q = knock_id_or_fp.trim();
        let mut guard = self.pending_lan_knocks.lock().expect("lan knocks lock");
        let now = Instant::now();
        guard.retain(|k| k.expires_at > now);
        let before = guard.len();
        guard.retain(|k| k.info.knock_id != q && !k.info.gw_pubkey_fp.eq_ignore_ascii_case(q));
        let removed = guard.len() != before;
        drop(guard);
        if removed {
            self.notify_changed();
        }
        removed
    }

    /// Update the Gateway-side capability ceiling for an already-paired worker node and immediately
    /// push `TunnelFrame::CeilingUpdated` over the encrypted tunnel so the Worker enforces it locally too.
    pub fn set_worker_ceiling(&self, node_id: &str, ceiling: SecurityMode) -> bool {
        let mut is_mgr = false;
        let mut updated_inbound = false;
        if let Ok(mut trusted) = self.trusted_workers.write()
            && let Some(w) = trusted.get_mut(node_id)
        {
            w.max_ceiling = ceiling;
            is_mgr = w.is_manager;
            updated_inbound = true;
        }
        let known_mesh_peer = updated_inbound
            || self
                .remote_hub_states
                .read()
                .expect("remote hub states lock")
                .values()
                .any(|h| h.hub_node_id == node_id || h.peers.iter().any(|p| p.node_id == node_id))
            || self
                .config
                .read()
                .expect("cluster config lock")
                .cluster
                .upstreams
                .iter()
                .any(|u| u.id == node_id);
        if known_mesh_peer {
            if let Ok(mut cfg) = self.config.write() {
                cfg.cluster
                    .worker_ceilings
                    .insert(node_id.to_string(), ceiling);
            }
            if updated_inbound
                && let Ok(conn_guard) = self.connected_workers.read()
                && let Some(conn) = conn_guard.get(node_id)
            {
                let _ = conn.frame_tx.try_send(TunnelFrame::CeilingUpdated {
                    max_ceiling: ceiling,
                    is_manager: is_mgr,
                });
            }
            self.push_management_sync_to_managers();
            self.notify_changed();
        }
        known_mesh_peer
    }

    /// Grant or revoke remote Management Node privileges on an already-paired peer node live.
    pub fn set_worker_manager_role(&self, node_id: &str, is_manager: bool) -> bool {
        let mut ceiling = SecurityMode::ReadOnly;
        let mut updated = false;
        if let Ok(mut trusted) = self.trusted_workers.write()
            && let Some(w) = trusted.get_mut(node_id)
        {
            w.is_manager = is_manager;
            ceiling = w.max_ceiling;
            updated = true;
        }
        if updated {
            if let Ok(conn_guard) = self.connected_workers.read()
                && let Some(conn) = conn_guard.get(node_id)
            {
                conn.is_manager.store(is_manager, Ordering::Relaxed);
                let _ = conn.frame_tx.try_send(TunnelFrame::CeilingUpdated {
                    max_ceiling: ceiling,
                    is_manager,
                });
            }
            self.push_management_sync_to_managers();
            self.notify_changed();
        }
        updated
    }

    /// Update the local display alias for a paired peer node across both `trusted_workers` and
    /// `cluster.upstreams`, matching by `node_id`, `upstream_id`, or `Ed25519` fingerprint.
    pub fn set_peer_alias(&self, target_key: &str, new_alias: &str) -> bool {
        let q = target_key.trim();
        let cleaned = new_alias.trim();
        if q.is_empty() || cleaned.is_empty() {
            return false;
        }

        let mut matched_fps: Vec<String> = Vec::new();
        let mut matched_route_ids: Vec<String> = Vec::new();
        {
            let hubs = self
                .remote_hub_states
                .read()
                .expect("remote hub states lock");
            for (route_id, hub) in hubs.iter() {
                if route_id.eq_ignore_ascii_case(q)
                    || hub.hub_node_id.eq_ignore_ascii_case(q)
                    || (!hub.hub_pubkey_fp.is_empty() && hub.hub_pubkey_fp.eq_ignore_ascii_case(q))
                {
                    matched_route_ids.push(route_id.clone());
                    if !hub.hub_pubkey_fp.is_empty() {
                        matched_fps.push(hub.hub_pubkey_fp.clone());
                    }
                }
            }
        }

        let mut changed = false;
        if let Ok(mut trusted) = self.trusted_workers.write() {
            for w in trusted.values_mut() {
                if w.node_id.eq_ignore_ascii_case(q)
                    || (!w.pubkey_fp.is_empty() && w.pubkey_fp.eq_ignore_ascii_case(q))
                    || matched_route_ids
                        .iter()
                        .any(|rid| rid.eq_ignore_ascii_case(&w.node_id))
                    || matched_fps
                        .iter()
                        .any(|fp| !w.pubkey_fp.is_empty() && fp.eq_ignore_ascii_case(&w.pubkey_fp))
                {
                    if !w.pubkey_fp.is_empty() && !matched_fps.contains(&w.pubkey_fp) {
                        matched_fps.push(w.pubkey_fp.clone());
                    }
                    if w.alias != cleaned {
                        w.alias = cleaned.to_string();
                    }
                    changed = true;
                }
            }
        }

        if let Ok(mut cfg) = self.config.write() {
            for up in &mut cfg.cluster.upstreams {
                let up_fp = if !up.gateway_pubkey_fp.is_empty() {
                    up.gateway_pubkey_fp.clone()
                } else {
                    crypto::decode_fixed_32_b64(&up.gateway_pubkey_b64, "gw")
                        .map(|b| compute_pubkey_fingerprint(&b))
                        .unwrap_or_default()
                };
                if up.id.eq_ignore_ascii_case(q)
                    || (!up_fp.is_empty() && up_fp.eq_ignore_ascii_case(q))
                    || matched_route_ids
                        .iter()
                        .any(|rid| rid.eq_ignore_ascii_case(&up.id))
                    || matched_fps
                        .iter()
                        .any(|fp| !up_fp.is_empty() && fp.eq_ignore_ascii_case(&up_fp))
                {
                    if up.alias != cleaned {
                        up.alias = cleaned.to_string();
                    }
                    changed = true;
                }
            }
        }

        if changed {
            self.push_management_sync_to_managers();
            self.notify_changed();
        }
        changed
    }

    /// Immediately revoke trust for a worker node, send an encrypted `Revoke` frame, and tear down its tunnel.
    pub fn revoke_worker(&self, node_id: &str) -> bool {
        let removed_worker = self
            .trusted_workers
            .write()
            .expect("trusted workers lock")
            .remove(node_id);
        let removed_trust = removed_worker.is_some();
        let revoked_pubkey = removed_worker
            .as_ref()
            .map(|w| w.pubkey_b64.trim().to_string())
            .filter(|s| !s.is_empty());

        if let Some(ref pk) = revoked_pubkey {
            self.revoked_peer_pubkeys
                .write()
                .expect("revoked peer pubkeys lock")
                .insert(pk.clone());
        }

        let mut removed_up_ids: Vec<String> = Vec::new();
        if let Ok(mut cfg) = self.config.write() {
            if cfg.cluster.worker_ceilings.remove(node_id).is_some() {
                self.routing_config_dirty.store(true, Ordering::Release);
            }
            if let Some(ref pk) = revoked_pubkey {
                cfg.cluster.upstreams.retain(|u| {
                    if u.gateway_pubkey_b64 == *pk {
                        removed_up_ids.push(u.id.clone());
                        false
                    } else {
                        true
                    }
                });
                if !removed_up_ids.is_empty() {
                    self.routing_config_dirty.store(true, Ordering::Release);
                }
            }
        }
        for uid in &removed_up_ids {
            if let Ok(mut tasks) = self.upstream_tasks.lock()
                && let Some(mut entry) = tasks.remove(uid)
                && let Some(tx) = entry.abort_tx.take()
            {
                let _ = tx.send(());
            }
            if let Ok(mut st) = self.upstream_statuses.write() {
                st.remove(uid);
            }
            self.clear_upstream_admin_state(uid);
        }

        self.last_known_workspaces
            .write()
            .expect("last workspaces lock")
            .remove(node_id);
        let closed_conn = if let Some(conn) = self
            .connected_workers
            .write()
            .expect("connected workers lock")
            .remove(node_id)
        {
            conn.in_flight.lock().expect("in_flight lock").clear();
            let _ = conn.frame_tx.try_send(TunnelFrame::Revoke {
                reason: "Trust revoked by Gateway administrator".to_string(),
            });
            true
        } else {
            false
        };

        if let Some(pk) = revoked_pubkey
            && self
                .config
                .read()
                .expect("cluster config lock")
                .cluster
                .management_enabled
        {
            self.forward_mesh_peer_revoke("", &[], pk, node_id.to_string());
        }

        if closed_conn || removed_trust || !removed_up_ids.is_empty() {
            self.push_management_sync_to_managers();
            self.notify_changed();
            return true;
        }
        false
    }

    /// Register and connect to a new upstream Gateway using a `waldo://join/...` ticket URI.
    pub fn add_upstream_from_ticket(
        self: &Arc<Self>,
        join_uri: &str,
        custom_alias: Option<&str>,
        expose_workspaces: Vec<String>,
    ) -> Result<UpstreamGatewayConfig> {
        let ticket = EnrollmentTicketPayload::decode_uri(join_uri)?;
        if ticket.gw_pubkey_b64 == self.identity.pubkey_b64() {
            bail!("Cannot join this Waldo instance to itself");
        }
        let gw_pub = crypto::decode_fixed_32_b64(&ticket.gw_pubkey_b64, "Gateway Ed25519 key")?;
        let verified_fp = compute_pubkey_fingerprint(&gw_pub);

        self.revoked_peer_pubkeys
            .write()
            .expect("revoked peer pubkeys lock")
            .remove(ticket.gw_pubkey_b64.trim());

        let alias = custom_alias
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&ticket.gw_alias)
            .to_string();

        let upstream =
            {
                let mut cfg = self.config.write().expect("cluster config lock");
                if let Some(existing) = cfg.cluster.upstreams.iter_mut().find(|u| {
                    u.gateway_pubkey_b64 == ticket.gw_pubkey_b64 || u.url == ticket.gw_url
                }) {
                    existing.alias = alias;
                    existing.url = ticket.gw_url;
                    existing.gateway_pubkey_b64 = ticket.gw_pubkey_b64;
                    existing.gateway_pubkey_fp = verified_fp;
                    existing.enrollment_token = Some(ticket.token);
                    existing.expose_workspaces = expose_workspaces;
                    existing.auto_mesh = false;
                    existing.enabled = true;
                    existing.clone()
                } else {
                    let mut used: HashSet<String> =
                        cfg.cluster.upstreams.iter().map(|u| u.id.clone()).collect();
                    let id = make_unique_workspace_id(&alias, &mut used);
                    let created = UpstreamGatewayConfig {
                        id,
                        alias,
                        url: ticket.gw_url,
                        fallback_urls: Vec::new(),
                        gateway_pubkey_b64: ticket.gw_pubkey_b64,
                        gateway_pubkey_fp: verified_fp,
                        enrollment_token: Some(ticket.token),
                        expose_workspaces,
                        auto_mesh: false,
                        enabled: true,
                    };
                    cfg.cluster.upstreams.push(created.clone());
                    created
                }
            };
        self.routing_config_dirty.store(true, Ordering::Release);

        // Reset any prior terminal halt for this upstream ID before syncing connectors
        if let Ok(mut tasks) = self.upstream_tasks.lock()
            && let Some(mut prev) = tasks.remove(&upstream.id)
            && let Some(tx) = prev.abort_tx.take()
        {
            let _ = tx.send(());
        }

        if tokio::runtime::Handle::try_current().is_ok() {
            let cluster_cfg = self
                .config
                .read()
                .expect("cluster config lock")
                .cluster
                .clone();
            self.sync_upstream_connectors(&cluster_cfg);
        }
        self.notify_changed();
        Ok(upstream)
    }

    pub fn remove_upstream(self: &Arc<Self>, upstream_id: &str) -> bool {
        let mut removed_pubkeys: Vec<String> = Vec::new();
        let removed = {
            let mut cfg = self.config.write().expect("cluster config lock");
            let before = cfg.cluster.upstreams.len();
            cfg.cluster.upstreams.retain(|u| {
                if u.id == upstream_id {
                    let pk = u.gateway_pubkey_b64.trim();
                    if !pk.is_empty() {
                        removed_pubkeys.push(pk.to_string());
                    }
                    false
                } else {
                    true
                }
            });
            cfg.cluster.upstreams.len() != before
        };
        if removed {
            self.routing_config_dirty.store(true, Ordering::Release);
            for pk in &removed_pubkeys {
                self.revoked_peer_pubkeys
                    .write()
                    .expect("revoked peer pubkeys lock")
                    .insert(pk.clone());
            }
            if let Ok(mut tasks) = self.upstream_tasks.lock()
                && let Some(mut entry) = tasks.remove(upstream_id)
                && let Some(tx) = entry.abort_tx.take()
            {
                let _ = tx.send(());
            }
            if let Ok(mut st) = self.upstream_statuses.write() {
                st.remove(upstream_id);
            }
            self.clear_upstream_admin_state(upstream_id);

            // Also revoke any symmetric inbound trust for the same peer public key
            let matching_worker_ids: Vec<String> = self
                .trusted_workers
                .read()
                .expect("trusted workers lock")
                .values()
                .filter(|w| removed_pubkeys.contains(&w.pubkey_b64))
                .map(|w| w.node_id.clone())
                .collect();
            for wid in &matching_worker_ids {
                self.trusted_workers
                    .write()
                    .expect("trusted workers lock")
                    .remove(wid);
                if let Some(conn) = self
                    .connected_workers
                    .write()
                    .expect("connected workers lock")
                    .remove(wid)
                {
                    conn.in_flight.lock().expect("in_flight lock").clear();
                    let _ = conn.frame_tx.try_send(TunnelFrame::Revoke {
                        reason: "Peer removed by administrator".to_string(),
                    });
                }
            }
            if self
                .config
                .read()
                .expect("cluster config lock")
                .cluster
                .management_enabled
            {
                for pk in removed_pubkeys {
                    self.forward_mesh_peer_revoke("", &[], pk, upstream_id.to_string());
                }
            }
            self.push_management_sync_to_managers();
            self.notify_changed();
        }
        removed
    }

    /// Initiate LAN SAS Airlock pairing with a discovered peer by delivering a 120-second
    /// single-use pinned enrollment ticket to `POST http://<peer_ip>:<peer_port>/cluster/lan-knock`.
    pub async fn request_lan_peer_pairing(self: &Arc<Self>, peer_pubkey_b64: &str) -> Result<()> {
        let peer = {
            let guard = self.discovery.lock().expect("discovery lock");
            let svc = guard
                .as_ref()
                .ok_or_else(|| anyhow!("LAN discovery is currently disabled"))?;
            svc.snapshot()
                .into_iter()
                .find(|p| p.pubkey_b64 == peer_pubkey_b64)
                .ok_or_else(|| anyhow!("Discovered LAN peer is no longer online"))?
        };

        let (local_port, explicit_bind_ip, gw_alias) = {
            let cfg = self.config.read().expect("cluster config lock");
            let bind_src = cfg
                .cluster
                .cluster_bind
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&cfg.server.bind);
            let port = extract_port_from_bind(bind_src).unwrap_or(8787);
            let bind_host = bind_src
                .rsplit_once(':')
                .map(|(h, _)| h.trim().trim_start_matches('[').trim_end_matches(']'))
                .and_then(|h| h.parse::<IpAddr>().ok())
                .filter(|ip| !ip.is_unspecified() && !ip.is_loopback());
            (port, bind_host, cfg.cluster.node_alias.clone())
        };
        let local_ip = explicit_bind_ip
            .map(|ip| {
                if ip.is_ipv6() {
                    format!("[{ip}]")
                } else {
                    ip.to_string()
                }
            })
            .or_else(|| probe_local_ip_toward(&peer.ip, peer.http_port))
            .unwrap_or_else(|| "127.0.0.1".to_string());
        let ws_url = format!("ws://{local_ip}:{local_port}/cluster/tunnel");
        let invite = self.mint_enrollment_ticket(120, Some(&ws_url), None)?;

        let knock_url = peer.knock_http_url();
        let body = serde_json::to_vec(&LanKnockRequest {
            join_uri: invite.join_uri,
            gateway_alias: gw_alias,
        })?;

        tokio::task::spawn_blocking(move || -> Result<()> {
            let client = lan_knock_http_client()?;
            let resp = client
                .post(&knock_url)
                .header("content-type", "application/json")
                .body(body)
                .send()
                .with_context(|| format!("Failed to reach LAN peer at {knock_url}"))?;
            if !resp.status().is_success() {
                bail!("LAN peer declined pairing knock ({})", resp.status());
            }
            Ok(())
        })
        .await
        .context("LAN pairing task panicked")??;

        Ok(())
    }

    fn active_invite_snapshot(&self, now_inst: Instant) -> Option<ActiveInviteInfo> {
        let mut inv = self.invites.lock().expect("invites lock");
        inv.records.retain(|r| r.expires_at > now_inst);
        let (tok, uri) = inv.latest_ui_invite.as_ref()?;
        let matched = inv.records.iter().find(|r| {
            matches!(r.claim_state, InviteClaimState::Available)
                && constant_time_eq_bytes(r.token.as_bytes(), tok.as_bytes())
        });
        if let Some(rec) = matched {
            let rem = rec.expires_at.saturating_duration_since(now_inst).as_secs();
            let gm = rec.grant_management;
            let uri_cloned = uri.clone();
            drop(inv);
            Some(ActiveInviteInfo {
                join_uri: uri_cloned,
                gw_url: self.default_gateway_tunnel_url(),
                pubkey_fp: self.identity.fingerprint().to_string(),
                remaining_secs: rem,
                grant_management: gm,
            })
        } else {
            inv.latest_ui_invite = None;
            None
        }
    }

    /// Lightweight snapshot of paired worker nodes & their live/cached workspaces for MCP hot-path
    /// tool discovery and routing (skips cloning `Config`, scanning LAN beacons, or cloning remote Hubs).
    pub fn workers_snapshot(&self) -> Vec<ManagedWorkerNodeSnapshot> {
        let trusted_map = self.trusted_workers.read().expect("trusted workers lock");
        if trusted_map.is_empty() {
            return Vec::new();
        }
        let connected_map = self.connected_workers.read().expect("connected lock");
        let last_ws_map = self
            .last_known_workspaces
            .read()
            .expect("last workspaces lock");
        let hub_states = self
            .remote_hub_states
            .read()
            .expect("remote hub states lock");
        let upstreams_cfg = self
            .config
            .read()
            .expect("cluster config lock")
            .cluster
            .upstreams
            .clone();

        let mut workers = Vec::with_capacity(trusted_map.len());
        for tw in trusted_map.values() {
            let matched_hub = hub_states.get(&tw.node_id).or_else(|| {
                hub_states.values().find(|h| {
                    (!tw.pubkey_b64.is_empty() && h.hub_pubkey_b64 == tw.pubkey_b64)
                        || (!tw.pubkey_fp.is_empty()
                            && h.hub_pubkey_fp.eq_ignore_ascii_case(&tw.pubkey_fp))
                })
            });
            let mut accept_workers = matched_hub.is_some_and(|h| h.accept_workers);
            let mut tunnel_urls: Vec<String> = Vec::new();
            let mut push_url = |raw: &str| {
                if raw.trim().is_empty() {
                    return;
                }
                let norm = normalize_tunnel_ws_url(raw);
                if !tunnel_urls.iter().any(|u| u.eq_ignore_ascii_case(&norm)) {
                    tunnel_urls.push(norm);
                }
            };
            if let Some(hub) = matched_hub {
                for u in &hub.hub_tunnel_urls {
                    push_url(u);
                }
            }
            for up in upstreams_cfg
                .iter()
                .filter(|u| !tw.pubkey_b64.is_empty() && u.gateway_pubkey_b64 == tw.pubkey_b64)
            {
                accept_workers = true;
                push_url(&up.url);
                for fb in &up.fallback_urls {
                    push_url(fb);
                }
            }

            if let Some(conn) = connected_map.get(&tw.node_id) {
                if accept_workers && let Ok(peer_sa) = conn.remote_addr.parse::<SocketAddr>() {
                    let peer_ip = canonical_ip(peer_sa.ip());
                    if !peer_ip.is_loopback() && !peer_ip.is_unspecified() {
                        let non_loopback_ports: Vec<u16> = matched_hub
                            .map(|h| {
                                h.hub_tunnel_urls
                                    .iter()
                                    .filter(|u| !is_loopback_ws_url(u))
                                    .filter_map(|u| Url::parse(u).ok())
                                    .filter(|u| u.scheme() == "ws")
                                    .filter_map(|u| u.port())
                                    .collect()
                            })
                            .unwrap_or_default();
                        for port in non_loopback_ports {
                            let host_fmt = if peer_ip.is_ipv6() {
                                format!("[{peer_ip}]")
                            } else {
                                peer_ip.to_string()
                            };
                            push_url(&format!("ws://{host_fmt}:{port}/cluster/tunnel"));
                        }
                    }
                }
                let ws_list = conn.workspaces.read().expect("worker ws lock").clone();
                let raw_rtt = conn.rtt_ms.load(Ordering::Relaxed);
                let rtt_opt = (raw_rtt != RTT_UNMEASURED).then_some(raw_rtt);
                workers.push(ManagedWorkerNodeSnapshot {
                    node_id: tw.node_id.clone(),
                    alias: tw.alias.clone(),
                    online: true,
                    remote_addr: Some(conn.remote_addr.clone()),
                    os: tw.os.clone(),
                    arch: tw.arch.clone(),
                    version: conn.version.clone(),
                    pubkey_b64: tw.pubkey_b64.clone(),
                    pubkey_fp: tw.pubkey_fp.clone(),
                    rtt_ms: rtt_opt,
                    max_ceiling: tw.max_ceiling,
                    is_manager: tw.is_manager,
                    accept_workers,
                    tunnel_urls,
                    paired_at: tw.paired_at,
                    last_seen: Some(Utc::now()),
                    workspaces: ws_list,
                });
            } else {
                let (cached_ws, last_seen) = last_ws_map
                    .get(&tw.node_id)
                    .map(|(w, ts)| (w.clone(), Some(*ts)))
                    .unwrap_or_else(|| (Vec::new(), None));
                workers.push(ManagedWorkerNodeSnapshot {
                    node_id: tw.node_id.clone(),
                    alias: tw.alias.clone(),
                    online: false,
                    remote_addr: None,
                    os: tw.os.clone(),
                    arch: tw.arch.clone(),
                    version: "-".to_string(),
                    pubkey_b64: tw.pubkey_b64.clone(),
                    pubkey_fp: tw.pubkey_fp.clone(),
                    rtt_ms: None,
                    max_ceiling: tw.max_ceiling,
                    is_manager: tw.is_manager,
                    accept_workers,
                    tunnel_urls,
                    paired_at: tw.paired_at,
                    last_seen,
                    workspaces: cached_ws,
                });
            }
        }
        workers.sort_by(|a, b| {
            b.online
                .cmp(&a.online)
                .then_with(|| a.node_id.cmp(&b.node_id))
        });
        workers
    }

    /// Workspaces reachable through direct tunnels and synchronized peer directories.
    pub fn mcp_workers_snapshot(&self) -> Vec<ManagedWorkerNodeSnapshot> {
        let mut workers = self.workers_snapshot();
        let (local_node_id, local_pubkey_b64, local_pubkey_fp, configured_ceilings, upstreams_cfg) = {
            let cfg = self.config.read().expect("cluster config lock");
            (
                cfg.cluster.node_id.clone(),
                self.identity.pubkey_b64().to_string(),
                self.identity.fingerprint().to_string(),
                cfg.cluster.worker_ceilings.clone(),
                cfg.cluster.upstreams.clone(),
            )
        };
        let revoked = self
            .revoked_peer_pubkeys
            .read()
            .expect("revoked peer pubkeys lock")
            .clone();
        let up_statuses = self
            .upstream_statuses
            .read()
            .expect("upstream statuses lock")
            .clone();
        let states = self
            .remote_hub_states
            .read()
            .expect("remote hub states lock");

        let is_self = |nid: &str, pk_b64: &str, fp: &str| -> bool {
            (!nid.is_empty() && nid.eq_ignore_ascii_case(&local_node_id))
                || (!pk_b64.is_empty() && pk_b64 == local_pubkey_b64)
                || (!fp.is_empty() && fp.eq_ignore_ascii_case(&local_pubkey_fp))
        };

        let mut sorted_routes: Vec<(&String, &RemoteHubManagementSnapshot)> =
            states.iter().collect();
        sorted_routes.sort_by_key(|(rid, _)| *rid);

        // Pass 1: Direct outbound hubs in `remote_hub_states` (active 1-hop peer tunnels)
        for (route_id, hub) in &sorted_routes {
            let up_cfg = upstreams_cfg.iter().find(|u| u.id == **route_id);
            let hub_pk_b64 = if !hub.hub_pubkey_b64.is_empty() {
                hub.hub_pubkey_b64.clone()
            } else {
                up_cfg
                    .map(|u| u.gateway_pubkey_b64.clone())
                    .unwrap_or_default()
            };
            if is_self(&hub.hub_node_id, &hub_pk_b64, &hub.hub_pubkey_fp) {
                continue;
            }
            if !hub_pk_b64.is_empty() && revoked.contains(&hub_pk_b64) {
                continue;
            }
            let mut hub_urls = hub.hub_tunnel_urls.clone();
            if let Some(up) = up_cfg {
                let norm = normalize_tunnel_ws_url(&up.url);
                if !up.url.trim().is_empty()
                    && !hub_urls.iter().any(|u| u.eq_ignore_ascii_case(&norm))
                {
                    hub_urls.push(norm);
                }
                for fb in &up.fallback_urls {
                    let fb_norm = normalize_tunnel_ws_url(fb);
                    if !fb.trim().is_empty()
                        && !hub_urls.iter().any(|u| u.eq_ignore_ascii_case(&fb_norm))
                    {
                        hub_urls.push(fb_norm);
                    }
                }
            }
            let route_rtt = up_statuses.get(*route_id).and_then(|(_, rtt)| *rtt);
            let max_ceiling = configured_ceilings
                .get(&hub.hub_node_id)
                .copied()
                .unwrap_or(SecurityMode::Full);

            if let Some(existing) = workers.iter_mut().find(|w| {
                (!hub_pk_b64.is_empty() && !w.pubkey_b64.is_empty() && w.pubkey_b64 == hub_pk_b64)
                    || (!hub.hub_pubkey_fp.is_empty()
                        && w.pubkey_fp.eq_ignore_ascii_case(&hub.hub_pubkey_fp))
                    || w.node_id.eq_ignore_ascii_case(&hub.hub_node_id)
            }) {
                if existing.pubkey_b64.is_empty() && !hub_pk_b64.is_empty() {
                    existing.pubkey_b64 = hub_pk_b64;
                }
                existing.accept_workers |= hub.accept_workers || up_cfg.is_some();
                for u in hub_urls {
                    if !existing
                        .tunnel_urls
                        .iter()
                        .any(|x| x.eq_ignore_ascii_case(&u))
                    {
                        existing.tunnel_urls.push(u);
                    }
                }
                if !existing.online {
                    existing.online = true;
                    existing.rtt_ms = route_rtt;
                    existing.last_seen = Some(Utc::now());
                    existing.workspaces = hub.local_workspaces.clone();
                } else if existing.rtt_ms.is_none() {
                    existing.rtt_ms = route_rtt;
                }
                if existing.os.is_empty() || existing.os == "unknown" {
                    if !hub.hub_os.is_empty() && hub.hub_os != "unknown" {
                        existing.os = hub.hub_os.clone();
                    } else if let Some(ws0) = hub.local_workspaces.first() {
                        existing.os = ws0.os.clone();
                    }
                }
                if (existing.arch.is_empty() || existing.arch == "unknown")
                    && !hub.hub_arch.is_empty()
                    && hub.hub_arch != "unknown"
                {
                    existing.arch = hub.hub_arch.clone();
                }
                if (existing.version.is_empty()
                    || existing.version == "unknown"
                    || existing.version == "-")
                    && !hub.hub_version.is_empty()
                    && hub.hub_version != "unknown"
                {
                    existing.version = hub.hub_version.clone();
                }
            } else {
                let hub_os = if !hub.hub_os.is_empty() && hub.hub_os != "unknown" {
                    hub.hub_os.clone()
                } else {
                    hub.local_workspaces
                        .first()
                        .map(|ws| ws.os.clone())
                        .unwrap_or_else(|| "unknown".to_string())
                };
                let hub_arch = if !hub.hub_arch.is_empty() && hub.hub_arch != "unknown" {
                    hub.hub_arch.clone()
                } else {
                    "unknown".to_string()
                };
                let hub_ver = if !hub.hub_version.is_empty() && hub.hub_version != "unknown" {
                    hub.hub_version.clone()
                } else {
                    "unknown".to_string()
                };
                workers.push(ManagedWorkerNodeSnapshot {
                    node_id: hub.hub_node_id.clone(),
                    alias: hub.hub_alias.clone(),
                    online: true,
                    remote_addr: None,
                    os: hub_os,
                    arch: hub_arch,
                    version: hub_ver,
                    pubkey_b64: hub_pk_b64,
                    pubkey_fp: hub.hub_pubkey_fp.clone(),
                    rtt_ms: route_rtt,
                    max_ceiling,
                    is_manager: false,
                    accept_workers: hub.accept_workers || up_cfg.is_some(),
                    tunnel_urls: hub_urls,
                    paired_at: Utc::now(),
                    last_seen: Some(Utc::now()),
                    workspaces: hub.local_workspaces.clone(),
                });
            }
        }

        // Pass 2: Transitive peers advertised in connected hubs' Peer Directories (PEX)
        for (_, hub) in &sorted_routes {
            for peer in &hub.peers {
                if is_self(&peer.node_id, &peer.pubkey_b64, &peer.pubkey_fp) {
                    continue;
                }
                if !peer.pubkey_b64.is_empty() && revoked.contains(&peer.pubkey_b64) {
                    continue;
                }
                let max_ceiling = configured_ceilings
                    .get(&peer.node_id)
                    .copied()
                    .map(|c| c.min(peer.max_ceiling))
                    .unwrap_or(peer.max_ceiling);

                if let Some(existing) = workers.iter_mut().find(|w| {
                    (!peer.pubkey_b64.is_empty()
                        && !w.pubkey_b64.is_empty()
                        && w.pubkey_b64 == peer.pubkey_b64)
                        || (!peer.pubkey_fp.is_empty()
                            && w.pubkey_fp.eq_ignore_ascii_case(&peer.pubkey_fp))
                        || w.node_id.eq_ignore_ascii_case(&peer.node_id)
                }) {
                    if existing.pubkey_b64.is_empty() && !peer.pubkey_b64.is_empty() {
                        existing.pubkey_b64 = peer.pubkey_b64.clone();
                    }
                    if (existing.os.is_empty() || existing.os == "unknown")
                        && !peer.os.is_empty()
                        && peer.os != "unknown"
                    {
                        existing.os = peer.os.clone();
                    }
                    if (existing.arch.is_empty() || existing.arch == "unknown")
                        && !peer.arch.is_empty()
                        && peer.arch != "unknown"
                    {
                        existing.arch = peer.arch.clone();
                    }
                    if (existing.version.is_empty()
                        || existing.version == "unknown"
                        || existing.version == "-")
                        && !peer.version.is_empty()
                        && peer.version != "unknown"
                    {
                        existing.version = peer.version.clone();
                    }
                    existing.accept_workers |= peer.accept_workers;
                    for u in &peer.tunnel_urls {
                        let norm = normalize_tunnel_ws_url(u);
                        if !u.trim().is_empty()
                            && !existing
                                .tunnel_urls
                                .iter()
                                .any(|x| x.eq_ignore_ascii_case(&norm))
                        {
                            existing.tunnel_urls.push(norm);
                        }
                    }
                    if !existing.online && peer.online {
                        existing.online = true;
                        existing.rtt_ms = peer.rtt_ms;
                        existing.max_ceiling = existing.max_ceiling.min(max_ceiling);
                        existing.last_seen = Some(Utc::now());
                        existing.workspaces = peer.workspaces.clone();
                    }
                } else {
                    workers.push(ManagedWorkerNodeSnapshot {
                        node_id: peer.node_id.clone(),
                        alias: peer.alias.clone(),
                        online: peer.online,
                        remote_addr: peer.remote_addr.clone(),
                        os: peer.os.clone(),
                        arch: peer.arch.clone(),
                        version: peer.version.clone(),
                        pubkey_b64: peer.pubkey_b64.clone(),
                        pubkey_fp: peer.pubkey_fp.clone(),
                        rtt_ms: peer.rtt_ms,
                        max_ceiling,
                        is_manager: peer.is_manager,
                        accept_workers: peer.accept_workers,
                        tunnel_urls: peer.tunnel_urls.clone(),
                        paired_at: Utc::now(),
                        last_seen: peer.online.then(Utc::now),
                        workspaces: peer.workspaces.clone(),
                    });
                }
            }
        }
        workers.sort_by(|a, b| {
            b.online
                .cmp(&a.online)
                .then_with(|| a.node_id.cmp(&b.node_id))
        });
        workers
    }

    /// Fast remote workspace count without allocating full cluster or config snapshots.
    pub fn remote_workspace_count(&self) -> usize {
        self.mcp_workers_snapshot()
            .iter()
            .map(|worker| worker.workspaces.len())
            .sum()
    }

    /// Fast maximum effective `SecurityMode` across paired remote workers.
    pub fn max_remote_effective_mode(&self) -> Option<SecurityMode> {
        self.mcp_workers_snapshot()
            .iter()
            .flat_map(|worker| {
                worker
                    .workspaces
                    .iter()
                    .map(|ws| ws.mode.min(worker.max_ceiling))
                    .collect::<Vec<_>>()
            })
            .max()
    }

    /// Build an atomic snapshot of all cluster state for GPUI 120fps rendering and CLI inspection.
    pub fn snapshot(&self) -> ClusterSnapshot {
        let cfg = self.config.read().expect("cluster config lock").clone();
        let now_inst = Instant::now();
        let active_invite = self.active_invite_snapshot(now_inst);

        let pending_airlocks = {
            let mut guard = self.pending_airlocks.lock().expect("airlocks lock");
            guard.retain(|r| r.expires_at > now_inst);
            guard
                .iter()
                .map(|r| {
                    let mut info = r.info.clone();
                    info.remaining_secs =
                        r.expires_at.saturating_duration_since(now_inst).as_secs();
                    info
                })
                .collect()
        };

        let pending_lan_knocks = {
            let mut guard = self.pending_lan_knocks.lock().expect("lan knocks lock");
            guard.retain(|k| k.expires_at > now_inst);
            guard
                .iter()
                .map(|k| {
                    let mut info = k.info.clone();
                    info.remaining_secs =
                        k.expires_at.saturating_duration_since(now_inst).as_secs();
                    info
                })
                .collect()
        };

        let workers = self.workers_snapshot();
        let trusted_map = self
            .trusted_workers
            .read()
            .expect("trusted workers lock")
            .clone();

        let up_statuses = self
            .upstream_statuses
            .read()
            .expect("upstream statuses lock");
        let upstreams: Vec<UpstreamGatewaySnapshot> = cfg
            .cluster
            .upstreams
            .iter()
            .map(|u| {
                let (phase, rtt_ms) = if !u.enabled {
                    (UpstreamPhase::Disabled, None)
                } else {
                    up_statuses
                        .get(&u.id)
                        .cloned()
                        .unwrap_or((UpstreamPhase::Connecting, None))
                };
                let fp = if !u.gateway_pubkey_fp.is_empty() {
                    u.gateway_pubkey_fp.clone()
                } else {
                    crypto::decode_fixed_32_b64(&u.gateway_pubkey_b64, "gw")
                        .map(|b| compute_pubkey_fingerprint(&b))
                        .unwrap_or_default()
                };
                UpstreamGatewaySnapshot {
                    id: u.id.clone(),
                    alias: u.alias.clone(),
                    url: u.url.clone(),
                    gateway_pubkey_fp: fp,
                    expose_workspaces: u.expose_workspaces.clone(),
                    auto_mesh: u.auto_mesh,
                    enabled: u.enabled,
                    phase,
                    rtt_ms,
                }
            })
            .collect();
        drop(up_statuses);

        let trusted_pubkeys: HashSet<&str> = trusted_map
            .values()
            .map(|w| w.pubkey_b64.as_str())
            .collect();
        let upstream_pubkeys: HashSet<&str> = cfg
            .cluster
            .upstreams
            .iter()
            .map(|u| u.gateway_pubkey_b64.as_str())
            .collect();
        let lan_peers = self
            .discovery
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|svc| svc.snapshot()))
            .unwrap_or_default()
            .into_iter()
            .filter(|p| {
                !trusted_pubkeys.contains(p.pubkey_b64.as_str())
                    && !upstream_pubkeys.contains(p.pubkey_b64.as_str())
            })
            .collect();

        let all_hub_states: HashMap<String, RemoteHubManagementSnapshot> = self
            .remote_hub_states
            .read()
            .expect("remote hub states lock")
            .clone();
        let active_admin_routes: HashSet<String> = self
            .peer_admin_handles
            .read()
            .expect("peer admin handles lock")
            .keys()
            .cloned()
            .collect();

        let mut peer_hub_snapshots: Vec<RemoteHubManagementSnapshot> = {
            let mut unique = HashMap::new();
            for state in all_hub_states.values() {
                unique
                    .entry(state.hub_node_id.clone())
                    .or_insert_with(|| state.clone());
            }
            unique.into_values().collect()
        };
        peer_hub_snapshots.sort_by(|a, b| a.upstream_id.cmp(&b.upstream_id));

        let managed_hubs: Vec<RemoteHubManagementSnapshot> = if cfg.cluster.management_enabled {
            peer_hub_snapshots.clone()
        } else {
            Vec::new()
        };

        let local_pubkey_fp = self.identity.fingerprint().to_string();
        let peers = build_unified_peer_mesh(
            &cfg.cluster.node_id,
            &local_pubkey_fp,
            &cfg.cluster.worker_ceilings,
            &workers,
            &upstreams,
            &all_hub_states,
            &active_admin_routes,
        );

        ClusterSnapshot {
            enabled: cfg.cluster.enabled,
            mcp_http_enabled: cfg.server.mcp_http_enabled,
            mcp_stdio_enabled: cfg.server.mcp_stdio_enabled,
            expose_local_workspaces: cfg.server.expose_local_workspaces,
            management_enabled: cfg.cluster.management_enabled,
            local_node_id: cfg.cluster.node_id,
            local_node_alias: cfg.cluster.node_alias,
            local_pubkey_b64: self.identity.pubkey_b64().to_string(),
            local_pubkey_fp,
            accept_workers: cfg.cluster.accept_workers,
            cluster_bind: cfg.cluster.cluster_bind,
            lan_discovery: cfg.cluster.lan_discovery,
            active_invite,
            pending_airlocks,
            pending_lan_knocks,
            peers,
            workers,
            upstreams,
            lan_peers,
            managed_hubs,
            peer_hub_snapshots,
        }
    }

    /// Construct a point-in-time `RemoteHubManagementSnapshot` of this node's Peer Directory,
    /// pending SAS node airlocks, and pending/active OAuth 2.1 authorizations for connected Managers.
    pub fn build_local_hub_management_snapshot(&self) -> RemoteHubManagementSnapshot {
        let now_inst = Instant::now();
        let (
            hub_node_id,
            hub_alias,
            mcp_http_enabled,
            mcp_stdio_enabled,
            expose_local_workspaces,
            management_enabled,
            lan_discovery,
            local_workspaces,
            client_workspaces,
            client_mcp_nodes,
        ) = {
            let cfg = self.config.read().expect("cluster config lock");
            (
                cfg.cluster.node_id.clone(),
                cfg.cluster.node_alias.clone(),
                cfg.server.mcp_http_enabled,
                cfg.server.mcp_stdio_enabled,
                cfg.server.expose_local_workspaces,
                cfg.cluster.management_enabled,
                cfg.cluster.lan_discovery,
                if cfg.server.expose_local_workspaces {
                    cfg.effective_workspaces()
                        .iter()
                        .map(RemoteWorkspaceInfo::from_profile)
                        .collect()
                } else {
                    Vec::new()
                },
                cfg.client_workspaces.clone(),
                cfg.client_mcp_nodes.clone(),
            )
        };
        let active_invite = self.active_invite_snapshot(now_inst);
        let hub_tunnel_urls = self.local_advertised_tunnel_urls(true);
        let accept_workers = !hub_tunnel_urls.is_empty();
        let peers = self
            .mcp_workers_snapshot()
            .into_iter()
            .map(|w| RemotePeerNodeDto {
                node_id: w.node_id,
                alias: w.alias,
                online: w.online,
                remote_addr: w.remote_addr,
                os: w.os,
                arch: w.arch,
                version: w.version,
                pubkey_b64: w.pubkey_b64,
                pubkey_fp: w.pubkey_fp,
                rtt_ms: w.rtt_ms,
                max_ceiling: w.max_ceiling,
                is_manager: w.is_manager,
                accept_workers: w.accept_workers,
                tunnel_urls: w.tunnel_urls,
                workspaces: w.workspaces,
            })
            .collect();

        let pending_airlocks = {
            let mut guard = self.pending_airlocks.lock().expect("airlocks lock");
            guard.retain(|r| r.expires_at > now_inst);
            guard
                .iter()
                .map(|r| RemotePendingAirlockDto {
                    pairing_id: r.info.pairing_id.clone(),
                    requested_node_id: r.info.requested_node_id.clone(),
                    alias: r.info.alias.clone(),
                    remote_addr: r.info.remote_addr.clone(),
                    os: r.info.os.clone(),
                    arch: r.info.arch.clone(),
                    version: r.info.version.clone(),
                    pubkey_fp: r.info.pubkey_fp.clone(),
                    sas_code: r.info.sas_code.clone(),
                    remaining_secs: r.expires_at.saturating_duration_since(now_inst).as_secs(),
                    grant_management_requested: r.info.grant_management_requested,
                    candidate_workspaces: r.info.candidate_workspaces.clone(),
                })
                .collect()
        };

        let oauth_opt = self.oauth.read().expect("cluster oauth lock").clone();
        let (oauth_enabled, pending_oauth_consents, oauth_clients) = if let Some(oauth) = oauth_opt
        {
            let (raw_pending, raw_clients) = oauth.management_summary();
            let pending = raw_pending
                .into_iter()
                .map(|p| RemoteOAuthPendingDto {
                    nonce: p.nonce,
                    pairing_code: p.pairing_code,
                    client_id: p.client_id,
                    client_name: p.client_name,
                    redirect_uri: p.redirect_uri,
                    scope: p.scope,
                    remaining_secs: p.remaining_secs,
                })
                .collect();
            let clients = raw_clients
                .into_iter()
                .map(|(c, active_a, active_r)| RemoteOAuthClientDto {
                    client_id: c.client_id,
                    client_name: c.client_name,
                    has_secret: c.has_secret,
                    is_dynamic: c.is_dynamic,
                    active_access_tokens: active_a,
                    active_refresh_tokens: active_r,
                })
                .collect();
            (true, pending, clients)
        } else {
            let fallback = self.export_fallback_oauth_clients();
            let clients: Vec<RemoteOAuthClientDto> = fallback
                .into_iter()
                .filter(|c| !c.client_id.trim().is_empty())
                .map(|c| RemoteOAuthClientDto {
                    client_id: c.client_id,
                    client_name: c.client_name,
                    has_secret: c
                        .client_secret
                        .as_deref()
                        .is_some_and(|s| !s.trim().is_empty()),
                    is_dynamic: c.is_dynamic,
                    active_access_tokens: 0,
                    active_refresh_tokens: 0,
                })
                .collect();
            (false, Vec::new(), clients)
        };

        let tracked_tasks = self
            .local_registry
            .sync_tasks_dto_snapshot(&hub_node_id, &hub_alias);

        RemoteHubManagementSnapshot {
            upstream_id: String::new(),
            hub_node_id,
            hub_alias,
            hub_os: std::env::consts::OS.to_string(),
            hub_arch: std::env::consts::ARCH.to_string(),
            hub_version: env!("CARGO_PKG_VERSION").to_string(),
            hub_pubkey_b64: self.identity.pubkey_b64().to_string(),
            hub_pubkey_fp: self.identity.fingerprint().to_string(),
            accept_workers,
            hub_tunnel_urls,
            mcp_enabled: mcp_http_enabled,
            mcp_http_enabled: Some(mcp_http_enabled),
            mcp_stdio_enabled: Some(mcp_stdio_enabled),
            oauth_enabled,
            expose_local_workspaces,
            management_enabled,
            lan_discovery,
            local_workspaces,
            active_invite_uri: active_invite.as_ref().map(|i| i.join_uri.clone()),
            active_invite_remaining_secs: active_invite
                .as_ref()
                .map(|i| i.remaining_secs)
                .unwrap_or(0),
            peers,
            pending_airlocks,
            pending_oauth_consents,
            oauth_clients,
            client_workspaces,
            client_mcp_nodes,
            tracked_tasks,
        }
    }

    fn sync_inbound_peer_admin_handles(&self) {
        let trusted = self.trusted_workers.read().expect("trusted workers lock");
        let connected = self.connected_workers.read().expect("connected lock");
        let mut handles = self
            .peer_admin_handles
            .write()
            .expect("peer admin handles lock");
        for (node_id, conn) in connected.iter() {
            if handles.contains_key(node_id) {
                continue;
            }
            let Some(peer) = trusted.get(node_id) else {
                continue;
            };
            let Ok(peer_pubkey) = crypto::decode_fixed_32_b64(&peer.pubkey_b64, "Peer Ed25519 key")
            else {
                continue;
            };
            handles.insert(
                node_id.clone(),
                PeerAdminHandle {
                    gw_pubkey: peer_pubkey,
                    frame_tx: conn.frame_tx.clone(),
                    pending_rpcs: conn.admin_rpcs.clone(),
                    tool_rpcs: conn.in_flight.clone(),
                },
            );
        }
    }

    /// Push the latest management snapshot over every paired peer tunnel.
    pub fn push_management_sync_to_managers(&self) {
        let manager_txs: Vec<watch::Sender<Option<Arc<RemoteHubManagementSnapshot>>>> = {
            let guard = self.connected_workers.read().expect("connected lock");
            guard.values().map(|h| h.mgmt_sync_tx.clone()).collect()
        };
        if manager_txs.is_empty() {
            return;
        }
        let state = Arc::new(self.build_local_hub_management_snapshot());
        for tx in manager_txs {
            let _ = tx.send(Some(state.clone()));
        }
    }

    /// Broadcast a task lifecycle transition (`start_task` / `finish_task` / TTL expiration / teardown)
    /// across both inbound (`mgmt_sync_tx`) and outbound (`notify_tx`) peer tunnels and local GUI subscribers.
    pub fn notify_local_tasks_changed(&self) {
        self.push_management_sync_to_managers();
        self.notify_changed();
    }

    fn record_admin_request_id(&self, req_id: &str) -> Result<()> {
        self.seen_admin_requests
            .lock()
            .expect("seen admin reqs lock")
            .record(req_id.to_string(), "remote admin request_id")
    }

    pub fn set_gui_restart_handler(&self, hook: Arc<dyn Fn() + Send + Sync>) {
        *self
            .gui_restart_hook
            .write()
            .expect("gui restart hook lock") = Some(hook);
    }

    fn enqueue_admin_reply(reply_tx: &mpsc::Sender<TunnelFrame>, frame: TunnelFrame) {
        if let Err(mpsc::error::TrySendError::Full(deferred)) = reply_tx.try_send(frame) {
            let tx = reply_tx.clone();
            tokio::spawn(async move {
                let _ = tx.send(deferred).await;
            });
        }
    }

    /// Validates, replay-checks, and dispatches an inbound `RemoteAdminRequest` in strict FIFO wire
    /// order: fast synchronous state mutations execute inline on the tunnel loop (preserving ordering
    /// across rapid toggles), while blocking I/O actions (`FetchAuditLogs`, `UpdateNode`) spawn in the background.
    #[allow(clippy::too_many_arguments)]
    fn handle_inbound_remote_admin_frame(
        self: &Arc<Self>,
        manager_node_id: &str,
        manager_pubkey_b64: &str,
        peer_is_paired: bool,
        request_id: String,
        timestamp_unix: i64,
        action_json: String,
        signature_b64: String,
        reply_tx: &mpsc::Sender<TunnelFrame>,
    ) {
        let denied = |request_id: String, message: String| TunnelFrame::RemoteAdminResponse {
            request_id,
            ok: false,
            message,
            invite_uri: None,
            invite_gw_url: None,
            audit_entries_json: None,
        };
        if !peer_is_paired {
            Self::enqueue_admin_reply(
                reply_tx,
                denied(
                    request_id,
                    "Denied: caller is not a paired peer node".to_string(),
                ),
            );
            return;
        }
        if let Err(err) = verify_remote_admin_cmd(
            manager_pubkey_b64,
            self.identity.pubkey_bytes(),
            &request_id,
            timestamp_unix,
            &action_json,
            &signature_b64,
        ) {
            Self::enqueue_admin_reply(
                reply_tx,
                denied(request_id, format!("Invalid management signature: {err}")),
            );
            return;
        }
        if let Err(err) = self.record_admin_request_id(&request_id) {
            Self::enqueue_admin_reply(reply_tx, denied(request_id, err.to_string()));
            return;
        }

        let action = match serde_json::from_str::<RemoteAdminAction>(&action_json) {
            Ok(a) => a,
            Err(err) => {
                Self::enqueue_admin_reply(
                    reply_tx,
                    denied(request_id, format!("Malformed RemoteAdminAction: {err}")),
                );
                return;
            }
        };

        match action {
            RemoteAdminAction::FetchAuditLogs { limit } => {
                let this = self.clone();
                let tx = reply_tx.clone();
                tokio::spawn(async move {
                    let capped = limit.clamp(1, 500);
                    let audit = this.local_audit.clone();
                    let local_node_id = this.local_node_identifiers().0;
                    let entries = tokio::task::spawn_blocking(move || {
                        let mut loaded = audit.recent_entries(capped);
                        for entry in &mut loaded {
                            let is_local = entry.node_id.as_deref().is_none_or(|n| {
                                n.trim().is_empty() || n.eq_ignore_ascii_case("local")
                            });
                            if is_local {
                                entry.node_id = Some(local_node_id.clone());
                            }
                        }
                        loaded
                    })
                    .await
                    .unwrap_or_default();

                    let count = entries.len();
                    let entries_json =
                        serde_json::to_string(&entries).unwrap_or_else(|_| "[]".into());
                    let _ = tx
                        .send(TunnelFrame::RemoteAdminResponse {
                            request_id,
                            ok: true,
                            message: format!("Fetched {count} audit log entries"),
                            invite_uri: None,
                            invite_gw_url: None,
                            audit_entries_json: Some(entries_json),
                        })
                        .await;
                });
            }
            RemoteAdminAction::UpdateNode { expected_version } => {
                let this = self.clone();
                let tx = reply_tx.clone();
                tokio::spawn(async move {
                    this.execute_remote_update_node_async(request_id, expected_version, tx)
                        .await;
                });
            }
            other => {
                let mut response = self.execute_remote_admin_action(manager_node_id, other);
                if let TunnelFrame::RemoteAdminResponse {
                    request_id: ref mut rid,
                    ..
                } = response
                {
                    *rid = request_id;
                }
                Self::enqueue_admin_reply(reply_tx, response);
                self.push_management_sync_to_managers();
                self.notify_changed();
            }
        }
    }

    async fn execute_remote_update_node_async(
        self: Arc<Self>,
        request_id: String,
        expected_version: Option<String>,
        reply_tx: mpsc::Sender<TunnelFrame>,
    ) {
        let denied = |request_id: String, message: String| TunnelFrame::RemoteAdminResponse {
            request_id,
            ok: false,
            message,
            invite_uri: None,
            invite_gw_url: None,
            audit_entries_json: None,
        };

        static REMOTE_UPDATE_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
        struct UpdateInFlightGuard(bool);
        impl Drop for UpdateInFlightGuard {
            fn drop(&mut self) {
                if self.0 {
                    REMOTE_UPDATE_IN_FLIGHT.store(false, Ordering::Release);
                }
            }
        }

        if REMOTE_UPDATE_IN_FLIGHT
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            let _ = reply_tx
                .send(denied(
                    request_id,
                    "A self-update is already in progress on this node".to_string(),
                ))
                .await;
            return;
        }
        let mut flight_guard = UpdateInFlightGuard(true);

        let update_res = tokio::task::spawn_blocking(
            move || -> Result<(Option<crate::update::Updater>, String)> {
                let updater = crate::update::Updater::default();
                let initial = updater.snapshot();
                if !initial.supported {
                    let detail = initial
                        .localized_message(crate::i18n::Language::EnUs)
                        .unwrap_or_else(|| "manual upgrade required".to_string());
                    bail!("Remote self-update is not available on this node ({detail})");
                }
                updater.ensure_unattended_supported()?;
                updater.check()?;
                let checked = updater.snapshot();
                if matches!(checked.note, Some(crate::update::UpdateStatusNote::UpToDate)) {
                    return Ok((
                        None,
                        format!(
                            "Node is already running the latest release (Waldo v{})",
                            checked.current_version
                        ),
                    ));
                }
                if checked.phase != crate::update::UpdatePhase::Available {
                    let detail = checked
                        .localized_message(crate::i18n::Language::EnUs)
                        .unwrap_or_else(|| "no installable release asset available".to_string());
                    bail!("{detail}");
                }
                let target = checked
                    .target_version
                    .clone()
                    .unwrap_or_else(|| "latest".to_string());
                if let Some(exp) = expected_version
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let clean_exp = exp.trim_start_matches('v');
                    if let (Ok(exp_v), Ok(tgt_v)) = (
                        semver::Version::parse(clean_exp),
                        semver::Version::parse(&target),
                    ) && tgt_v < exp_v
                    {
                        bail!(
                            "GitHub Releases returned v{tgt_v}, which is older than expected v{exp_v}"
                        );
                    }
                }
                updater.install_unattended()?;
                Ok((
                    Some(updater),
                    format!(
                        "Upgraded Waldo v{} -> v{target}; restarting node…",
                        initial.current_version
                    ),
                ))
            },
        )
        .await;

        match update_res {
            Ok(Ok((Some(updater), msg))) => {
                // Keep `REMOTE_UPDATE_IN_FLIGHT = true` while flushing the response and restarting.
                flight_guard.0 = false;
                let _ = reply_tx
                    .send(TunnelFrame::RemoteAdminResponse {
                        request_id,
                        ok: true,
                        message: msg,
                        invite_uri: None,
                        invite_gw_url: None,
                        audit_entries_json: None,
                    })
                    .await;
                let gui_hook = self
                    .gui_restart_hook
                    .read()
                    .expect("gui restart hook lock")
                    .clone();
                tokio::time::sleep(Duration::from_millis(450)).await;
                let _ = tokio::task::spawn_blocking(move || {
                    crate::cli::update_cmd::restart_running_node_after_remote_update(
                        &updater, gui_hook,
                    );
                    REMOTE_UPDATE_IN_FLIGHT.store(false, Ordering::Release);
                })
                .await;
            }
            Ok(Ok((None, msg))) => {
                let _ = reply_tx
                    .send(TunnelFrame::RemoteAdminResponse {
                        request_id,
                        ok: true,
                        message: msg,
                        invite_uri: None,
                        invite_gw_url: None,
                        audit_entries_json: None,
                    })
                    .await;
            }
            Ok(Err(err)) => {
                let _ = reply_tx.send(denied(request_id, format!("{err:#}"))).await;
            }
            Err(join_err) => {
                let _ = reply_tx
                    .send(denied(
                        request_id,
                        format!("Remote update worker panicked: {join_err}"),
                    ))
                    .await;
            }
        }
    }

    fn execute_remote_admin_action(
        &self,
        manager_node_id: &str,
        action: RemoteAdminAction,
    ) -> TunnelFrame {
        let mk_resp =
            |ok: bool, msg: String, invite_uri: Option<String>, invite_gw_url: Option<String>| {
                TunnelFrame::RemoteAdminResponse {
                    request_id: String::new(),
                    ok,
                    message: msg,
                    invite_uri,
                    invite_gw_url,
                    audit_entries_json: None,
                }
            };

        match action {
            RemoteAdminAction::ApproveNodeAirlock {
                target,
                max_ceiling,
                grant_management,
            } => {
                match self.approve_pending_airlock_with_role(&target, max_ceiling, grant_management)
                {
                    Ok(alias) => mk_resp(
                        true,
                        format!("Approved node '{alias}' (by manager '{manager_node_id}')"),
                        None,
                        None,
                    ),
                    Err(err) => mk_resp(false, err.to_string(), None, None),
                }
            }
            RemoteAdminAction::RejectNodeAirlock { target } => {
                if self.reject_pending_airlock(&target) {
                    mk_resp(true, format!("Rejected pairing '{target}'"), None, None)
                } else {
                    mk_resp(
                        false,
                        "Pending node pairing request not found or expired".to_string(),
                        None,
                        None,
                    )
                }
            }
            RemoteAdminAction::SetWorkerCeiling {
                node_id,
                max_ceiling,
            } => {
                if self.set_worker_ceiling(&node_id, max_ceiling) {
                    mk_resp(
                        true,
                        format!("Updated ceiling for '{node_id}' to {max_ceiling:?}"),
                        None,
                        None,
                    )
                } else {
                    mk_resp(
                        false,
                        format!("Unknown worker node '{node_id}'"),
                        None,
                        None,
                    )
                }
            }
            RemoteAdminAction::SetWorkerManagerRole {
                node_id,
                is_manager,
            } => {
                if node_id == manager_node_id && !is_manager {
                    return mk_resp(
                        false,
                        "Cannot demote own active Management Node session remotely".to_string(),
                        None,
                        None,
                    );
                }
                if self.set_worker_manager_role(&node_id, is_manager) {
                    mk_resp(
                        true,
                        format!("Updated manager role for '{node_id}' -> {is_manager}"),
                        None,
                        None,
                    )
                } else {
                    mk_resp(
                        false,
                        format!("Unknown worker node '{node_id}'"),
                        None,
                        None,
                    )
                }
            }
            RemoteAdminAction::RevokeWorker { node_id } => {
                if node_id == manager_node_id {
                    return mk_resp(
                        false,
                        "Cannot self-revoke own active Management Node tunnel".to_string(),
                        None,
                        None,
                    );
                }
                let ok = self.revoke_worker(&node_id);
                if ok {
                    self.local_registry.clear_bindings_for_node(&node_id);
                    mk_resp(true, format!("Revoked worker node '{node_id}'"), None, None)
                } else {
                    mk_resp(
                        false,
                        format!("Unknown worker node '{node_id}'"),
                        None,
                        None,
                    )
                }
            }
            RemoteAdminAction::MintEnrollmentTicket {
                ttl_secs,
                grant_management,
            } => match self.mint_enrollment_ticket_with_options(
                ttl_secs,
                None,
                None,
                grant_management,
            ) {
                Ok(inv) => mk_resp(
                    true,
                    "Minted single-use enrollment ticket".to_string(),
                    Some(inv.join_uri),
                    Some(inv.gw_url),
                ),
                Err(err) => mk_resp(false, err.to_string(), None, None),
            },
            RemoteAdminAction::ApproveOAuthConsent { target } => {
                let Some(oauth) = self.oauth.read().expect("cluster oauth lock").clone() else {
                    return mk_resp(
                        false,
                        "OAuth 2.1 is not enabled on this Hub".to_string(),
                        None,
                        None,
                    );
                };
                if oauth.approve_pending_consent(&target) {
                    tracing::info!(
                        approved_by = %manager_node_id,
                        target = %target,
                        "OAuth 2.1 consent approved remotely by Management Node"
                    );
                    mk_resp(
                        true,
                        "Approved OAuth 2.1 authorization request".to_string(),
                        None,
                        None,
                    )
                } else {
                    mk_resp(
                        false,
                        "Pending OAuth 2.1 request not found or already resolved".to_string(),
                        None,
                        None,
                    )
                }
            }
            RemoteAdminAction::RejectOAuthConsent { target } => {
                let Some(oauth) = self.oauth.read().expect("cluster oauth lock").clone() else {
                    return mk_resp(
                        false,
                        "OAuth 2.1 is not enabled on this Hub".to_string(),
                        None,
                        None,
                    );
                };
                if oauth.reject_pending_consent(&target) {
                    mk_resp(
                        true,
                        "Rejected OAuth 2.1 authorization request".to_string(),
                        None,
                        None,
                    )
                } else {
                    mk_resp(
                        false,
                        "Pending OAuth 2.1 request not found or already resolved".to_string(),
                        None,
                        None,
                    )
                }
            }
            RemoteAdminAction::RegisterOAuthClient {
                client_id,
                client_secret,
            } => {
                let Some(oauth) = self.oauth.read().expect("cluster oauth lock").clone() else {
                    return mk_resp(
                        false,
                        "OAuth 2.1 is not enabled on this Hub".to_string(),
                        None,
                        None,
                    );
                };
                match oauth.register_client(client_id.clone(), client_secret, None) {
                    Ok(()) => {
                        tracing::info!(
                            registered_by = %manager_node_id,
                            client_id = %client_id,
                            "OAuth 2.1 client registered remotely by Management Node"
                        );
                        mk_resp(
                            true,
                            format!("Registered OAuth 2.1 client '{client_id}'"),
                            None,
                            None,
                        )
                    }
                    Err(err) => mk_resp(false, err, None, None),
                }
            }
            RemoteAdminAction::RemoveOAuthClient { client_id } => {
                let is_primary = self
                    .config
                    .read()
                    .expect("cluster config lock")
                    .oauth
                    .client_id
                    .as_deref()
                    .is_some_and(|primary| primary.trim() == client_id.trim());
                if is_primary {
                    return mk_resp(
                        false,
                        "The primary OAuth client is configured in waldo.toml; remove oauth.client_id on the Hub first".to_string(),
                        None,
                        None,
                    );
                }
                let Some(oauth) = self.oauth.read().expect("cluster oauth lock").clone() else {
                    return mk_resp(
                        false,
                        "OAuth 2.1 is not enabled on this Hub".to_string(),
                        None,
                        None,
                    );
                };
                if oauth.remove_client(&client_id) {
                    tracing::info!(
                        removed_by = %manager_node_id,
                        client_id = %client_id,
                        "OAuth 2.1 client removed remotely by Management Node"
                    );
                    mk_resp(
                        true,
                        format!("Removed OAuth 2.1 client '{client_id}'"),
                        None,
                        None,
                    )
                } else {
                    mk_resp(
                        false,
                        format!("OAuth 2.1 client '{client_id}' not found"),
                        None,
                        None,
                    )
                }
            }
            RemoteAdminAction::RevokeOAuthClientTokens { client_id } => {
                let Some(oauth) = self.oauth.read().expect("cluster oauth lock").clone() else {
                    return mk_resp(
                        false,
                        "OAuth 2.1 is not enabled on this Hub".to_string(),
                        None,
                        None,
                    );
                };
                let (a, r) = oauth.revoke_client_tokens(&client_id);
                mk_resp(
                    true,
                    format!("Revoked {a} access + {r} refresh token(s) for '{client_id}'"),
                    None,
                    None,
                )
            }
            RemoteAdminAction::SyncMeshOAuth {
                sync_op,
                visited_nodes,
            } => {
                let res = self.apply_local_mesh_oauth_sync(&sync_op);
                self.forward_mesh_oauth_sync(manager_node_id, &visited_nodes, sync_op);
                match res {
                    Ok(msg) => mk_resp(true, msg, None, None),
                    Err(err) => mk_resp(false, err, None, None),
                }
            }
            RemoteAdminAction::SetMcpEnabled { enabled } => {
                if enabled && !self.mcp_auth_ready.load(Ordering::Relaxed) {
                    return mk_resp(
                        false,
                        "MCP authentication is not configured on this node".to_string(),
                        None,
                        None,
                    );
                }
                match self.apply_remote_config_update(|cfg| {
                    cfg.server.set_all_mcp_enabled(enabled);
                    Ok(())
                }) {
                    Ok(_) => mk_resp(true, format!("MCP service set to {enabled}"), None, None),
                    Err(err) => mk_resp(false, err.to_string(), None, None),
                }
            }
            RemoteAdminAction::SetMcpHttpEnabled { enabled } => {
                if enabled && !self.mcp_auth_ready.load(Ordering::Relaxed) {
                    return mk_resp(
                        false,
                        "HTTP MCP authentication is not configured on this node".to_string(),
                        None,
                        None,
                    );
                }
                match self.apply_remote_config_update(|cfg| {
                    cfg.server.mcp_http_enabled = enabled;
                    Ok(())
                }) {
                    Ok(_) => mk_resp(
                        true,
                        format!("HTTP MCP service set to {enabled}"),
                        None,
                        None,
                    ),
                    Err(err) => mk_resp(false, err.to_string(), None, None),
                }
            }
            RemoteAdminAction::SetMcpStdioEnabled { enabled } => {
                match self.apply_remote_config_update(|cfg| {
                    cfg.server.mcp_stdio_enabled = enabled;
                    Ok(())
                }) {
                    Ok(_) => mk_resp(
                        true,
                        format!("Stdio MCP service set to {enabled}"),
                        None,
                        None,
                    ),
                    Err(err) => mk_resp(false, err.to_string(), None, None),
                }
            }
            RemoteAdminAction::SetExposeLocalWorkspaces { enabled } => {
                match self.apply_remote_config_update(|cfg| {
                    cfg.server.expose_local_workspaces = enabled;
                    Ok(())
                }) {
                    Ok(_) => mk_resp(
                        true,
                        format!("Local workspace sharing set to {enabled}"),
                        None,
                        None,
                    ),
                    Err(err) => mk_resp(false, err.to_string(), None, None),
                }
            }
            RemoteAdminAction::SetManagementEnabled { enabled } => {
                match self.apply_remote_config_update(|cfg| {
                    cfg.cluster.management_enabled = enabled;
                    Ok(())
                }) {
                    Ok(_) => mk_resp(true, format!("Approvals set to {enabled}"), None, None),
                    Err(err) => mk_resp(false, err.to_string(), None, None),
                }
            }
            RemoteAdminAction::SetLanDiscovery { enabled } => {
                match self.apply_remote_config_update(|cfg| {
                    cfg.cluster.lan_discovery = enabled;
                    Ok(())
                }) {
                    Ok(_) => mk_resp(true, format!("LAN discovery set to {enabled}"), None, None),
                    Err(err) => mk_resp(false, err.to_string(), None, None),
                }
            }
            RemoteAdminAction::CreateWorkspace {
                path,
                alias,
                mode,
                require_git_repo_for_write,
            } => match self.create_workspace_from_remote(
                path,
                alias,
                mode,
                require_git_repo_for_write,
            ) {
                Ok(workspace) => mk_resp(
                    true,
                    format!(
                        "Created workspace '{}' ({})",
                        workspace.alias,
                        workspace.path.display()
                    ),
                    None,
                    None,
                ),
                Err(err) => mk_resp(false, err.to_string(), None, None),
            },
            RemoteAdminAction::RemoveWorkspace { workspace_id } => {
                match self.remove_workspace_from_remote(workspace_id) {
                    Ok(removed) => mk_resp(
                        true,
                        format!(
                            "Removed workspace '{}' ({})",
                            removed.alias,
                            removed.path.display()
                        ),
                        None,
                        None,
                    ),
                    Err(err) => mk_resp(false, err.to_string(), None, None),
                }
            }
            RemoteAdminAction::SetNodeAlias { alias } => {
                match self.set_node_alias_from_remote(alias) {
                    Ok(updated) => mk_resp(
                        true,
                        format!("Updated node alias to '{updated}'"),
                        None,
                        None,
                    ),
                    Err(err) => mk_resp(false, err.to_string(), None, None),
                }
            }
            RemoteAdminAction::SyncMeshPeerRevoke {
                pubkey_b64,
                node_id,
                visited_nodes,
            } => {
                let msg = self.apply_local_mesh_peer_revoke(&pubkey_b64, &node_id);
                self.forward_mesh_peer_revoke(manager_node_id, &visited_nodes, pubkey_b64, node_id);
                mk_resp(true, msg, None, None)
            }
            RemoteAdminAction::RemoveTasks { task_ids, cascade } => {
                let removed = self.local_registry.remove_tasks(&task_ids, cascade);
                mk_resp(
                    true,
                    format!("Removed {} task(s)", removed.len()),
                    None,
                    None,
                )
            }
            RemoteAdminAction::ClearFinishedTasks => {
                let cleared = self.local_registry.clear_terminal_tasks();
                mk_resp(
                    true,
                    format!("Cleared {cleared} finished task(s)"),
                    None,
                    None,
                )
            }
            RemoteAdminAction::UpdateNode { .. } | RemoteAdminAction::FetchAuditLogs { .. } => {
                mk_resp(
                    false,
                    "Internal error: async remote admin action routed through sync handler"
                        .to_string(),
                    None,
                    None,
                )
            }
        }
    }

    /// Dispatch an `Ed25519`-signed `RemoteAdminAction` to a paired peer over an existing E2EE tunnel.
    pub async fn send_remote_admin_action(
        &self,
        upstream_query: &str,
        action: RemoteAdminAction,
    ) -> Result<(String, Option<String>, Option<String>)> {
        let (msg, inv_uri, inv_gw, _) = self
            .send_remote_admin_action_with_audit(upstream_query, action)
            .await?;
        Ok((msg, inv_uri, inv_gw))
    }

    pub async fn send_remote_admin_action_with_audit(
        &self,
        upstream_query: &str,
        action: RemoteAdminAction,
    ) -> Result<(
        String,
        Option<String>,
        Option<String>,
        Option<Vec<crate::audit::AuditEntry>>,
    )> {
        if !self
            .config
            .read()
            .expect("cluster config lock")
            .cluster
            .management_enabled
        {
            bail!(
                "Management Node feature (`cluster.management_enabled`) is disabled on this instance"
            );
        }

        let q = upstream_query.trim();
        let resolved_up_id = {
            let handles = self
                .peer_admin_handles
                .read()
                .expect("peer admin handles lock");
            if handles.contains_key(q) {
                Some(q.to_string())
            } else {
                let hubs = self
                    .remote_hub_states
                    .read()
                    .expect("remote hub states lock");
                let cfg = self.config.read().expect("cluster config lock");
                hubs.iter()
                    .find(|(id, hub)| {
                        id.eq_ignore_ascii_case(q)
                            || hub.upstream_id.eq_ignore_ascii_case(q)
                            || hub.hub_node_id.eq_ignore_ascii_case(q)
                            || hub.hub_alias.eq_ignore_ascii_case(q)
                    })
                    .map(|(id, _)| id.clone())
                    .or_else(|| {
                        cfg.cluster
                            .upstreams
                            .iter()
                            .find(|peer| {
                                peer.id.eq_ignore_ascii_case(q)
                                    || peer.alias.eq_ignore_ascii_case(q)
                            })
                            .map(|peer| peer.id.clone())
                    })
                    .or_else(|| {
                        self.trusted_workers
                            .read()
                            .expect("trusted workers lock")
                            .values()
                            .find(|peer| {
                                peer.node_id.eq_ignore_ascii_case(q)
                                    || peer.alias.eq_ignore_ascii_case(q)
                            })
                            .map(|peer| peer.node_id.clone())
                    })
                    .or_else(|| {
                        (q.is_empty() && handles.len() == 1)
                            .then(|| handles.keys().next().cloned())
                            .flatten()
                    })
            }
        }
        .ok_or_else(|| anyhow!("No connected managed Hub matching '{q}'"))?;

        let handle = self
            .peer_admin_handles
            .read()
            .expect("peer admin handles lock")
            .get(&resolved_up_id)
            .cloned()
            .ok_or_else(|| {
                anyhow!("This node does not hold active Management Node privileges on '{resolved_up_id}'")
            })?;

        let rpc_timeout = match &action {
            RemoteAdminAction::UpdateNode { .. } => Duration::from_secs(210),
            RemoteAdminAction::FetchAuditLogs { .. } => Duration::from_secs(12),
            _ => Duration::from_secs(10),
        };
        let request_id = Uuid::new_v4().to_string();
        let timestamp_unix = Utc::now().timestamp();
        let action_json = serde_json::to_string(&action)?;
        let signature_b64 = sign_remote_admin_cmd(
            &self.identity,
            &handle.gw_pubkey,
            &request_id,
            timestamp_unix,
            &action_json,
        );

        let (resp_tx, resp_rx) = oneshot::channel();
        handle
            .pending_rpcs
            .lock()
            .expect("pending admin rpcs lock")
            .insert(request_id.clone(), resp_tx);

        if handle
            .frame_tx
            .send(TunnelFrame::RemoteAdminRequest {
                request_id: request_id.clone(),
                timestamp_unix,
                action_json,
                signature_b64,
            })
            .await
            .is_err()
        {
            handle
                .pending_rpcs
                .lock()
                .expect("pending admin rpcs lock")
                .remove(&request_id);
            bail!("Tunnel to Hub '{resolved_up_id}' closed before sending admin action");
        }

        match tokio::time::timeout(rpc_timeout, resp_rx).await {
            Ok(Ok(TunnelFrame::RemoteAdminResponse {
                ok,
                message,
                invite_uri,
                invite_gw_url,
                audit_entries_json,
                ..
            })) => {
                if ok {
                    let audit_entries = audit_entries_json.as_deref().and_then(|raw| {
                        serde_json::from_str::<Vec<crate::audit::AuditEntry>>(raw).ok()
                    });
                    Ok((message, invite_uri, invite_gw_url, audit_entries))
                } else {
                    bail!("{message}")
                }
            }
            Ok(_) => bail!("Hub '{resolved_up_id}' disconnected before replying"),
            Err(_) => {
                handle
                    .pending_rpcs
                    .lock()
                    .expect("pending admin rpcs lock")
                    .remove(&request_id);
                bail!("Remote admin command to Hub '{resolved_up_id}' timed out");
            }
        }
    }

    /// Concurrently pulls up to `per_node_limit` recent tool-call audit log entries from all
    /// currently online paired peer nodes, returning `(remote_entries, legacy_peer_node_ids)`.
    pub async fn fetch_all_peers_audit_logs(
        &self,
        per_node_limit: usize,
    ) -> (Vec<crate::audit::AuditEntry>, HashSet<String>) {
        let management_enabled = self
            .config
            .read()
            .expect("cluster config lock")
            .cluster
            .management_enabled;
        if !management_enabled {
            return (Vec::new(), HashSet::new());
        }
        let snap = self.snapshot();
        let targets: Vec<(String, String)> = snap
            .peers
            .into_iter()
            .filter(|p| p.online)
            .filter_map(|p| Some((p.node_id, p.admin_route_id?)))
            .collect();
        if targets.is_empty() {
            return (Vec::new(), HashSet::new());
        }

        let capped = per_node_limit.clamp(1, 500);
        let futs = targets
            .into_iter()
            .map(|(peer_node_id, route_id)| async move {
                let res = self
                    .send_remote_admin_action_with_audit(
                        &route_id,
                        RemoteAdminAction::FetchAuditLogs { limit: capped },
                    )
                    .await;
                (peer_node_id, res)
            });

        let results = futures_util::future::join_all(futs).await;
        let mut all_entries = Vec::new();
        let mut legacy_peers = HashSet::new();

        for (peer_node_id, res) in results {
            match res {
                Ok((_, _, _, Some(mut entries))) => {
                    for entry in &mut entries {
                        let is_local = entry
                            .node_id
                            .as_deref()
                            .is_none_or(|n| n.trim().is_empty() || n.eq_ignore_ascii_case("local"));
                        if is_local {
                            entry.node_id = Some(peer_node_id.clone());
                        }
                    }
                    all_entries.extend(entries);
                }
                Ok(_) => {}
                Err(err) => {
                    let msg = err.to_string();
                    if msg.contains("Malformed RemoteAdminAction")
                        && msg.contains("fetch_audit_logs")
                    {
                        legacy_peers.insert(peer_node_id);
                    }
                }
            }
        }

        (all_entries, legacy_peers)
    }

    fn apply_local_mesh_oauth_sync(
        &self,
        op: &MeshOAuthSync,
    ) -> std::result::Result<String, String> {
        match op {
            MeshOAuthSync::UpsertClient {
                client_id,
                client_secret,
            } => {
                let cid = client_id.trim().to_string();
                if cid.is_empty() {
                    return Err("Client ID cannot be empty".to_string());
                }
                if let Some(oauth) = self.oauth.read().expect("cluster oauth lock").clone() {
                    oauth.upsert_client(cid.clone(), client_secret.clone(), None)?;
                } else {
                    {
                        let mut fb = self
                            .fallback_oauth_clients
                            .write()
                            .expect("fallback oauth clients lock");
                        if let Some(existing) = fb.iter_mut().find(|c| c.client_id == cid) {
                            if client_secret.is_some() {
                                existing.client_secret = client_secret.clone();
                            }
                            existing.is_dynamic = false;
                        } else {
                            fb.push(PersistedOAuthClient {
                                client_id: cid.clone(),
                                client_name: None,
                                client_secret: client_secret.clone(),
                                redirect_uris: None,
                                is_dynamic: false,
                                created_at: Some(Utc::now()),
                            });
                        }
                    }
                    if let Some(cfg_path) =
                        self.config_path.read().expect("config path lock").clone()
                    {
                        let _sec_guard = self
                            .secrets_io_lock
                            .lock()
                            .expect("cluster secrets io lock");
                        let sec_path = secrets_path_for_config(&cfg_path);
                        let mut secrets = PersistedSecrets::load_or_default(&sec_path);
                        if let Some(existing) = secrets
                            .oauth_clients
                            .iter_mut()
                            .find(|c| c.client_id == cid)
                        {
                            if client_secret.is_some() {
                                existing.client_secret = client_secret.clone();
                            }
                            existing.is_dynamic = false;
                        } else {
                            secrets.oauth_clients.push(PersistedOAuthClient {
                                client_id: cid.clone(),
                                client_name: None,
                                client_secret: client_secret.clone(),
                                redirect_uris: None,
                                is_dynamic: false,
                                created_at: Some(Utc::now()),
                            });
                        }
                        let _ = secrets.save_to_file(&sec_path);
                    }
                }
                self.push_management_sync_to_managers();
                self.notify_changed();
                Ok(format!("Synced OAuth client '{cid}'"))
            }
            MeshOAuthSync::RemoveClient { client_id } => {
                let cid = client_id.trim().to_string();
                let _ = self.apply_remote_config_update(|cfg| {
                    if cfg
                        .oauth
                        .client_id
                        .as_deref()
                        .is_some_and(|primary| primary.trim() == cid)
                    {
                        cfg.oauth.client_id = None;
                    }
                    cfg.client_workspaces.remove(&cid);
                    cfg.client_mcp_nodes.remove(&cid);
                    Ok(())
                });
                if let Some(oauth) = self.oauth.read().expect("cluster oauth lock").clone() {
                    let _ = oauth.remove_client(&cid);
                } else {
                    self.fallback_oauth_clients
                        .write()
                        .expect("fallback oauth clients lock")
                        .retain(|c| c.client_id != cid);
                    if let Some(cfg_path) =
                        self.config_path.read().expect("config path lock").clone()
                    {
                        let _sec_guard = self
                            .secrets_io_lock
                            .lock()
                            .expect("cluster secrets io lock");
                        let sec_path = secrets_path_for_config(&cfg_path);
                        let mut secrets = PersistedSecrets::load_or_default(&sec_path);
                        secrets.oauth_clients.retain(|c| c.client_id != cid);
                        secrets.oauth_access_tokens.retain(|t| t.client_id != cid);
                        secrets.oauth_refresh_tokens.retain(|t| t.client_id != cid);
                        let _ = secrets.save_to_file(&sec_path);
                    }
                }
                self.push_management_sync_to_managers();
                self.notify_changed();
                Ok(format!("Removed OAuth client '{cid}'"))
            }
            MeshOAuthSync::RevokeClientTokens { client_id } => {
                let cid = client_id.trim();
                let (a, r) =
                    if let Some(oauth) = self.oauth.read().expect("cluster oauth lock").clone() {
                        oauth.revoke_client_tokens(cid)
                    } else {
                        (0, 0)
                    };
                self.push_management_sync_to_managers();
                self.notify_changed();
                Ok(format!(
                    "Revoked {a} access + {r} refresh token(s) for '{cid}'"
                ))
            }
            MeshOAuthSync::RevokeAllTokens => {
                let (a, r) =
                    if let Some(oauth) = self.oauth.read().expect("cluster oauth lock").clone() {
                        oauth.revoke_all_tokens()
                    } else {
                        (0, 0)
                    };
                self.push_management_sync_to_managers();
                self.notify_changed();
                Ok(format!("Revoked {a} access + {r} refresh token(s)"))
            }
            MeshOAuthSync::SetClientPolicy {
                client_id,
                allowed_workspaces,
                allowed_mcp_nodes,
            } => {
                let cid = client_id.trim().to_string();
                let ws_rules = allowed_workspaces.clone();
                let node_rules = allowed_mcp_nodes.clone();
                self.apply_remote_config_update(|cfg| {
                    if ws_rules.is_empty() {
                        cfg.client_workspaces.remove(&cid);
                    } else {
                        cfg.client_workspaces.insert(cid.clone(), ws_rules);
                    }
                    if node_rules.is_empty() {
                        cfg.client_mcp_nodes.remove(&cid);
                    } else {
                        cfg.client_mcp_nodes.insert(cid.clone(), node_rules);
                    }
                    Ok(())
                })
                .map_err(|e| e.to_string())?;
                Ok(format!("Updated mesh policy for OAuth client '{cid}'"))
            }
        }
    }

    fn forward_mesh_oauth_sync(
        &self,
        caller_route_id: &str,
        visited_nodes: &[String],
        op: MeshOAuthSync,
    ) {
        let local_nid = self.local_node_identifiers().0;
        let mut next_visited: Vec<String> = visited_nodes.to_vec();
        if !next_visited
            .iter()
            .any(|v| v.eq_ignore_ascii_case(&local_nid))
        {
            next_visited.push(local_nid);
        }

        let targets: Vec<PeerAdminHandle> = {
            let handles = self
                .peer_admin_handles
                .read()
                .expect("peer admin handles lock");
            let hubs = self
                .remote_hub_states
                .read()
                .expect("remote hub states lock");
            handles
                .iter()
                .filter(|(route_id, _)| {
                    if route_id.eq_ignore_ascii_case(caller_route_id) {
                        return false;
                    }
                    let hub_nid = hubs.get(*route_id).map(|h| h.hub_node_id.as_str());
                    !next_visited.iter().any(|v| {
                        v.eq_ignore_ascii_case(route_id)
                            || hub_nid.is_some_and(|hn| v.eq_ignore_ascii_case(hn))
                    })
                })
                .map(|(_, h)| h.clone())
                .collect()
        };

        if targets.is_empty() {
            return;
        }
        let Ok(rt_handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let identity = self.identity.clone();
        let action = RemoteAdminAction::SyncMeshOAuth {
            sync_op: op,
            visited_nodes: next_visited,
        };
        rt_handle.spawn(async move {
            let futs = targets
                .into_iter()
                .map(|h| send_signed_admin_to_handle(identity.clone(), h, action.clone()));
            let _ = futures_util::future::join_all(futs).await;
        });
    }

    /// Broadcast an idempotent OAuth client / token / policy sync operation to every reachable
    /// peer node across the mesh.
    pub async fn broadcast_mesh_oauth_sync(&self, op: MeshOAuthSync) -> usize {
        self.broadcast_mesh_oauth_sync_with_errors(op).await.0
    }

    /// Broadcast an idempotent OAuth sync operation and return `(ok_count, error_messages)`.
    pub async fn broadcast_mesh_oauth_sync_with_errors(
        &self,
        op: MeshOAuthSync,
    ) -> (usize, Vec<String>) {
        if !self
            .config
            .read()
            .expect("cluster config lock")
            .cluster
            .management_enabled
        {
            return (0, Vec::new());
        }
        let local_nid = self.local_node_identifiers().0;
        let targets: Vec<PeerAdminHandle> = self
            .peer_admin_handles
            .read()
            .expect("peer admin handles lock")
            .values()
            .cloned()
            .collect();
        if targets.is_empty() {
            return (0, Vec::new());
        }
        let action = RemoteAdminAction::SyncMeshOAuth {
            sync_op: op,
            visited_nodes: vec![local_nid],
        };
        let futs = targets
            .into_iter()
            .map(|h| send_signed_admin_to_handle_report(self.identity.clone(), h, action.clone()));
        let results = futures_util::future::join_all(futs).await;
        let mut ok_count = 0usize;
        let mut errors = Vec::new();
        for (ok, err_opt) in results {
            if ok {
                ok_count += 1;
            } else if let Some(msg) = err_opt
                && !msg.is_empty()
                && !errors.contains(&msg)
            {
                errors.push(msg);
            }
        }
        (ok_count, errors)
    }

    /// Effective local trust ceiling configured for an incoming/outgoing peer route (`node_id` or `upstream_id`).
    fn effective_ceiling_for_peer_route(&self, route_or_node_id: &str) -> SecurityMode {
        if let Some(w) = self
            .trusted_workers
            .read()
            .expect("trusted workers lock")
            .get(route_or_node_id)
        {
            return w.max_ceiling;
        }
        let cfg_ceilings = self
            .config
            .read()
            .expect("cluster config lock")
            .cluster
            .worker_ceilings
            .clone();
        if let Some(&c) = cfg_ceilings.get(route_or_node_id) {
            return c;
        }
        if let Some(hub) = self
            .remote_hub_states
            .read()
            .expect("remote hub states lock")
            .get(route_or_node_id)
            && let Some(&c) = cfg_ceilings.get(&hub.hub_node_id)
        {
            return c;
        }
        SecurityMode::Full
    }

    /// Resolve a remote worker snapshot by `node_id` or `alias`.
    pub fn find_remote_worker(&self, query: &str) -> Option<ManagedWorkerNodeSnapshot> {
        let q = query.trim();
        if q.is_empty() {
            return None;
        }
        self.mcp_workers_snapshot()
            .into_iter()
            .find(|w| w.node_id.eq_ignore_ascii_case(q) || w.alias.eq_ignore_ascii_case(q))
    }

    /// Forward an MCP tool call over authenticated E2EE tunnels to any reachable peer.
    pub async fn call_remote_tool(
        &self,
        node_id: &str,
        tool: &str,
        arguments: Value,
        session_id: Option<&str>,
        client_id: Option<&str>,
        timeout: Duration,
    ) -> Result<(ToolCallOutcome, u64)> {
        self.call_remote_tool_with_options(
            node_id, tool, arguments, session_id, client_id, timeout, None, None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn call_remote_tool_with_options(
        &self,
        node_id: &str,
        tool: &str,
        arguments: Value,
        session_id: Option<&str>,
        client_id: Option<&str>,
        timeout: Duration,
        hop_ceiling: Option<SecurityMode>,
        task_meta: Option<crate::tools::tasks::TaskAuditMeta>,
    ) -> Result<(ToolCallOutcome, u64)> {
        self.call_remote_tool_routed(
            node_id,
            tool,
            arguments,
            session_id,
            client_id,
            timeout,
            Vec::new(),
            None,
            hop_ceiling,
            task_meta,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn call_remote_tool_routed(
        &self,
        node_id: &str,
        tool: &str,
        mut arguments: Value,
        session_id: Option<&str>,
        client_id: Option<&str>,
        timeout: Duration,
        visited_node_ids: Vec<String>,
        exclude_route: Option<&str>,
        hop_ceiling: Option<SecurityMode>,
        task_meta: Option<crate::tools::tasks::TaskAuditMeta>,
    ) -> Result<(ToolCallOutcome, u64)> {
        let direct = {
            let guard = self.connected_workers.read().expect("connected lock");
            guard
                .get(node_id)
                .map(|conn| (node_id, conn))
                .or_else(|| {
                    guard
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(node_id))
                        .map(|(k, conn)| (k.as_str(), conn))
                })
                .filter(|(matched_id, _)| exclude_route != Some(*matched_id))
                .map(|(matched_id, conn)| {
                    (
                        matched_id.to_string(),
                        conn.frame_tx.clone(),
                        conn.in_flight.clone(),
                        conn.rtt_ms.load(Ordering::Relaxed),
                    )
                })
        };
        let (_route_id, frame_tx, in_flight, rtt_cached) = if let Some(direct) = direct {
            direct
        } else {
            let hubs = self
                .remote_hub_states
                .read()
                .expect("remote hub states lock");
            let route = hubs
                .iter()
                .filter(|(route_id, hub)| {
                    exclude_route != Some(route_id.as_str())
                        && !visited_node_ids
                            .iter()
                            .any(|id| id.eq_ignore_ascii_case(&hub.hub_node_id))
                        && (hub.hub_node_id.eq_ignore_ascii_case(node_id)
                            || hub.peers.iter().any(|peer| {
                                peer.online && peer.node_id.eq_ignore_ascii_case(node_id)
                            }))
                })
                .min_by_key(|(route_id, hub)| {
                    let hop_rank = if hub.hub_node_id.eq_ignore_ascii_case(node_id) {
                        0u8
                    } else {
                        1u8
                    };
                    (hop_rank, *route_id)
                })
                .map(|(route_id, _)| route_id.clone())
                .ok_or_else(|| {
                    anyhow!("NODE_OFFLINE: Peer node '{node_id}' has no reachable tunnel route")
                })?;
            let handle = self
                .peer_admin_handles
                .read()
                .expect("peer admin handles lock")
                .get(&route)
                .cloned()
                .ok_or_else(|| anyhow!("Peer route '{route}' is currently offline"))?;
            (route, handle.frame_tx, handle.tool_rpcs, RTT_UNMEASURED)
        };

        // Strip `node` before sending so the remote Worker resolves `workspace` on its own local registry.
        if let Value::Object(ref mut map) = arguments {
            map.remove("node");
        }

        let request_id = Uuid::new_v4().to_string();
        let (resp_tx, resp_rx) = oneshot::channel();
        {
            in_flight
                .lock()
                .expect("in_flight lock")
                .insert(request_id.clone(), resp_tx);
        }

        let send_res = frame_tx
            .send(TunnelFrame::ToolCallRequest {
                request_id: request_id.clone(),
                tool: tool.to_string(),
                arguments,
                session_id: session_id.map(String::from),
                client_id: client_id.map(String::from),
                target_node_id: Some(node_id.to_string()),
                visited_node_ids,
                hop_ceiling,
                task_meta: task_meta.map(Box::new),
            })
            .await;

        if send_res.is_err() {
            in_flight
                .lock()
                .expect("in_flight lock")
                .remove(&request_id);
            bail!("Worker node '{node_id}' tunnel closed while dispatching '{tool}'");
        }

        let started = Instant::now();
        let recv_res = tokio::time::timeout(timeout, resp_rx).await;
        let roundtrip_ms = started.elapsed().as_millis() as u64;

        match recv_res {
            Ok(Ok(TunnelFrame::ToolCallResponse {
                output,
                audit_status,
                audit_error,
                workspace_alias,
                exec_ms,
                ..
            })) => {
                let measured_rtt = if rtt_cached != RTT_UNMEASURED {
                    rtt_cached
                } else {
                    roundtrip_ms.saturating_sub(exec_ms)
                };
                let static_status: &'static str = match audit_status.as_str() {
                    "ok" => "ok",
                    "denied" => "denied",
                    "internal_error" => "internal_error",
                    _ => "error",
                };
                Ok((
                    ToolCallOutcome {
                        output,
                        audit_status: static_status,
                        audit_error,
                        workspace_alias,
                        node_id: Some(node_id.to_string()),
                        tunnel_rtt_ms: Some(measured_rtt),
                        task_meta: None,
                    },
                    measured_rtt,
                ))
            }
            Ok(_) => bail!("Worker node '{node_id}' disconnected before completing '{tool}'"),
            Err(_) => {
                in_flight
                    .lock()
                    .expect("in_flight lock")
                    .remove(&request_id);
                bail!(
                    "Remote tool '{tool}' on worker node '{node_id}' timed out after {}s",
                    timeout.as_secs()
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_inbound_tool_request(
        self: Arc<Self>,
        peer_node_id: String,
        peer_alias: String,
        request_id: String,
        tool: String,
        mut arguments: Value,
        session_id: Option<String>,
        client_id: Option<String>,
        target_node_id: Option<String>,
        mut visited_node_ids: Vec<String>,
        hop_ceiling: Option<SecurityMode>,
        task_meta: Option<crate::tools::tasks::TaskAuditMeta>,
        response_tx: mpsc::Sender<TunnelFrame>,
    ) {
        let error_response =
            |request_id: String, status: &str, message: String| TunnelFrame::ToolCallResponse {
                request_id,
                output: ToolOutput::error(format!("Error: {message}")),
                audit_status: status.to_string(),
                audit_error: Some(message),
                workspace_alias: None,
                exec_ms: 0,
            };
        let caller_ceiling = self
            .trusted_workers
            .read()
            .expect("trusted workers lock")
            .get(&peer_node_id)
            .map(|peer| peer.max_ceiling)
            .unwrap_or(SecurityMode::ReadOnly);
        let accumulated_ceiling = hop_ceiling.map_or(caller_ceiling, |c| c.min(caller_ceiling));

        let local_node_id = self.local_node_identifiers().0;
        visited_node_ids.push(local_node_id);
        if let Some(target) = target_node_id
            .as_deref()
            .filter(|target| !self.matches_local_node(target))
        {
            if visited_node_ids
                .iter()
                .any(|node| node.eq_ignore_ascii_case(target))
            {
                let _ = response_tx
                    .send(error_response(
                        request_id,
                        "error",
                        "Routing loop detected".to_string(),
                    ))
                    .await;
                return;
            }
            if !tool_allowed_by_security_ceiling(&tool, accumulated_ceiling) {
                let _ = response_tx
                    .send(error_response(
                        request_id,
                        "denied",
                        format!(
                            "Relay sovereignty denied: tool '{tool}' exceeds peer ceiling '{accumulated_ceiling:?}'"
                        ),
                    ))
                    .await;
                return;
            }
            let timeout = Duration::from_secs(
                self.config_snapshot()
                    .tools
                    .max_command_timeout_secs
                    .saturating_add(15),
            );
            let response = match self
                .call_remote_tool_routed(
                    target,
                    &tool,
                    arguments,
                    session_id.as_deref(),
                    client_id.as_deref(),
                    timeout,
                    visited_node_ids,
                    Some(&peer_node_id),
                    Some(accumulated_ceiling),
                    task_meta,
                )
                .await
            {
                Ok((outcome, _)) => TunnelFrame::ToolCallResponse {
                    request_id,
                    output: outcome.output,
                    audit_status: outcome.audit_status.to_string(),
                    audit_error: outcome.audit_error,
                    workspace_alias: outcome.workspace_alias,
                    exec_ms: 0,
                },
                Err(err) => error_response(request_id, "error", err.to_string()),
            };
            let _ = response_tx.send(response).await;
            return;
        }

        let started = Instant::now();
        let peer_tag = match client_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
        {
            Some(id) => format!("{id}@peer:{peer_alias}"),
            None => format!("peer:{peer_alias}"),
        };
        if matches!(
            tool.as_str(),
            "list_nodes"
                | "list_workspaces"
                | "select_workspace"
                | "start_task"
                | "list_tasks"
                | "finish_task"
        ) {
            let _ = response_tx
                .send(error_response(
                    request_id,
                    "denied",
                    format!("Session control tool '{tool}' cannot be executed over a peer tunnel"),
                ))
                .await;
            return;
        }
        let cfg = self.config_snapshot();
        let requested_workspace = arguments
            .get("workspace")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        let profiles = if cfg.server.expose_local_workspaces {
            cfg.effective_workspaces()
        } else {
            Vec::new()
        };
        let exposed: Vec<&WorkspaceProfile> = profiles.iter().collect();
        let target = if requested_workspace.is_empty() {
            if exposed.len() == 1 {
                Ok(exposed[0])
            } else {
                Err("Explicit shared `workspace` is required".to_string())
            }
        } else {
            exposed
                .iter()
                .find(|workspace| {
                    workspace.id.eq_ignore_ascii_case(&requested_workspace)
                        || workspace.alias.eq_ignore_ascii_case(&requested_workspace)
                })
                .copied()
                .ok_or_else(|| {
                    format!("Workspace '{requested_workspace}' is not shared with this peer")
                })
        };
        let target = match target {
            Ok(target) => target,
            Err(message) => {
                let _ = response_tx
                    .send(error_response(request_id, "denied", message))
                    .await;
                return;
            }
        };
        if let Some(cid) = client_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && let Some(rules) = cfg.client_workspaces.get(cid).filter(|v| !v.is_empty())
            && !crate::config::client_rules_allow_workspace(
                rules,
                true,
                &cfg.cluster.node_id,
                &cfg.cluster.node_alias,
                "local",
                &cfg.cluster.node_alias,
                &target.id,
                &target.alias,
            )
        {
            let msg = format!(
                "Worker sovereignty denied: client '{cid}' is not authorized for workspace '{}'",
                target.alias
            );
            let audit_args = self.local_audit.prepare_arguments(&arguments);
            self.local_audit
                .record_compacted_with_node_and_task(
                    session_id.as_deref(),
                    Some(&peer_tag),
                    Some("local"),
                    None,
                    task_meta.as_ref(),
                    &tool,
                    audit_args,
                    "denied",
                    0,
                    Some(&msg),
                )
                .await;
            let _ = response_tx
                .send(error_response(request_id, "denied", msg))
                .await;
            return;
        }
        if tool == crate::tools::tasks::INTERNAL_PROBE_DIRTY_TOOL {
            let response = match self
                .local_registry
                .probe_local_workspace_dirty(&target.id, &arguments)
                .await
            {
                Ok(output) => TunnelFrame::ToolCallResponse {
                    request_id,
                    output,
                    audit_status: "ok".to_string(),
                    audit_error: None,
                    workspace_alias: Some(target.alias.clone()),
                    exec_ms: started.elapsed().as_millis() as u64,
                },
                Err(err) => error_response(request_id, "error", err.to_string()),
            };
            let _ = response_tx.send(response).await;
            return;
        }
        let effective_mode = target.mode.min(accumulated_ceiling);
        if !cfg
            .effective_enabled_tools_for_mode(effective_mode)
            .iter()
            .any(|enabled| enabled == &tool)
        {
            let _ = response_tx
                .send(error_response(
                    request_id,
                    "denied",
                    format!(
                        "Tool '{tool}' is not permitted in workspace '{}' under effective mode '{effective_mode:?}'",
                        target.alias
                    ),
                ))
                .await;
            return;
        }
        if let Value::Object(ref mut map) = arguments {
            map.remove("node");
            map.insert("workspace".to_string(), Value::String(target.id.clone()));
        }
        let mut audit_args = self.local_audit.prepare_arguments(&arguments);
        let worker_subpath = task_meta.as_ref().and_then(|m| m.subpath.clone());
        let response = match self
            .local_registry
            .call_local_only_with_subpath(&tool, arguments, None, None, worker_subpath.as_deref())
            .await
        {
            Ok(outcome) => {
                let exec_ms = started.elapsed().as_millis() as u64;
                if let Some(alias) = outcome.workspace_alias.as_ref()
                    && let Value::Object(ref mut map) = audit_args
                {
                    map.insert("workspace".to_string(), Value::String(alias.clone()));
                }
                self.local_audit
                    .record_compacted_with_node_and_task(
                        session_id.as_deref(),
                        Some(&peer_tag),
                        Some("local"),
                        None,
                        task_meta.as_ref(),
                        &tool,
                        audit_args,
                        outcome.audit_status,
                        u128::from(exec_ms),
                        outcome.audit_error.as_deref(),
                    )
                    .await;
                TunnelFrame::ToolCallResponse {
                    request_id,
                    output: outcome.output,
                    audit_status: outcome.audit_status.to_string(),
                    audit_error: outcome.audit_error,
                    workspace_alias: outcome.workspace_alias,
                    exec_ms,
                }
            }
            Err(err) => error_response(request_id, "internal_error", err.to_string()),
        };
        let _ = response_tx.send(response).await;
    }

    // =========================================================================
    // Inbound Gateway WebSocket Tunnel Handler (`/cluster/tunnel`)
    // =========================================================================

    pub async fn handle_inbound_ws(
        self: Arc<Self>,
        socket: WebSocket,
        remote_addr: String,
        remote_ip: Option<IpAddr>,
    ) {
        if let Err(err) = self
            .run_inbound_worker_session(socket, remote_addr.clone(), remote_ip)
            .await
        {
            tracing::debug!(remote = %remote_addr, error = %err, "Worker tunnel closed");
        }
    }

    async fn run_inbound_worker_session(
        self: &Arc<Self>,
        mut socket: WebSocket,
        remote_addr: String,
        remote_ip: Option<IpAddr>,
    ) -> Result<()> {
        let (cluster_enabled, accept_workers, gw_alias, hb_interval, hb_timeout) = {
            let cfg = self.config.read().expect("cluster config lock");
            (
                cfg.cluster.enabled,
                cfg.cluster.accept_workers,
                cfg.cluster.node_alias.clone(),
                Duration::from_secs(cfg.cluster.heartbeat_interval_secs.max(5)),
                Duration::from_secs(cfg.cluster.heartbeat_timeout_secs.max(15)),
            )
        };
        if !self.is_peer_ip_allowed(remote_ip) {
            let _ = socket
                .send(AxumWsMessage::Text(
                    serde_json::to_string(&GatewayHelloWire::err(
                        "Peer IP is not permitted by cluster.cluster_allow_cidrs",
                    ))?
                    .into(),
                ))
                .await;
            bail!("Worker IP blocked by cluster_allow_cidrs");
        }
        if !cluster_enabled || !accept_workers {
            let _ = socket
                .send(AxumWsMessage::Text(
                    serde_json::to_string(&GatewayHelloWire::err(
                        "Gateway does not accept worker node connections",
                    ))?
                    .into(),
                ))
                .await;
            bail!("Worker connections disabled");
        }

        // Step 1: Receive signed `WorkerHelloWire` (zero cleartext workspace paths!)
        let raw_hello = tokio::time::timeout(HANDSHAKE_IO_TIMEOUT, socket.next())
            .await
            .context("Worker handshake hello timed out")?
            .ok_or_else(|| anyhow!("Socket closed before worker hello"))??;

        let hello_text = match raw_hello {
            AxumWsMessage::Text(t) if t.len() <= 16 * 1024 => t.to_string(),
            AxumWsMessage::Binary(b) if b.len() <= 16 * 1024 => String::from_utf8(b.to_vec())?,
            AxumWsMessage::Text(_) | AxumWsMessage::Binary(_) => {
                bail!("Oversized WorkerHelloWire frame rejected (>16 KiB)")
            }
            _ => bail!("Expected WorkerHelloWire JSON frame"),
        };
        let hello: WorkerHelloWire =
            serde_json::from_str(&hello_text).context("Invalid WorkerHelloWire payload")?;

        if hello.protocol != CLUSTER_PROTOCOL_VERSION {
            let _ = socket
                .send(AxumWsMessage::Text(
                    serde_json::to_string(&GatewayHelloWire::err(format!(
                        "Unsupported cluster protocol '{}'",
                        hello.protocol
                    )))?
                    .into(),
                ))
                .await;
            bail!("Protocol mismatch");
        }

        let auth_tag = hello.auth.signing_tag();
        let meta = WorkerInitMeta {
            protocol: &hello.protocol,
            node_id: &hello.node_id,
            alias: &hello.alias,
            os: &hello.os,
            arch: &hello.arch,
            version: &hello.version,
            auth_binding: &auth_tag,
        };
        let verified = match verify_worker_init(
            &meta,
            &hello.worker_pubkey_b64,
            &hello.worker_eph_b64,
            &hello.worker_nonce_b64,
            hello.timestamp_unix,
            &hello.signature_b64,
        ) {
            Ok(v) => v,
            Err(err) => {
                let _ = socket
                    .send(AxumWsMessage::Text(
                        serde_json::to_string(&GatewayHelloWire::err(err.to_string()))?.into(),
                    ))
                    .await;
                return Err(err);
            }
        };

        // Check existing trust or claim single-use enrollment ticket BEFORE committing resources
        // or recording in `seen_nonces` (preventing unauthenticated strangers from evicting nonces).
        enum AuthOutcome {
            AlreadyTrusted(PersistedTrustedWorker),
            NeedsAirlock {
                pre_approved: Option<SecurityMode>,
                grant_management: bool,
                claimed_token: String,
                existing_node_id: Option<String>,
            },
        }

        let existing_trust = self
            .trusted_workers
            .read()
            .expect("trusted workers lock")
            .values()
            .find(|w| w.pubkey_b64 == hello.worker_pubkey_b64)
            .cloned();

        let auth_outcome = match (&hello.auth, existing_trust) {
            (_, Some(mut trusted)) => {
                if let Err(err) = self.record_handshake_nonce(verified.worker_nonce) {
                    let _ = socket
                        .send(AxumWsMessage::Text(
                            serde_json::to_string(&GatewayHelloWire::err(err.to_string()))?.into(),
                        ))
                        .await;
                    return Err(err);
                }
                if let HandshakeAuthMode::Enrollment { ticket_token } = &hello.auth
                    && let Ok((pre_approved, grant_mgmt)) = self.claim_enrollment_ticket(
                        ticket_token,
                        &hello.worker_pubkey_b64,
                        remote_ip,
                    )
                {
                    if grant_mgmt && !trusted.is_manager && pre_approved.is_none() {
                        // SECURITY: An already-paired non-manager worker presenting a non-pre-approved
                        // `grant_management` invite MUST pass through the 6-digit SAS Airlock so a
                        // human manager explicitly approves the privilege elevation.
                        AuthOutcome::NeedsAirlock {
                            pre_approved: None,
                            grant_management: true,
                            claimed_token: ticket_token.clone(),
                            existing_node_id: Some(trusted.node_id),
                        }
                    } else {
                        if pre_approved.is_some() && grant_mgmt {
                            trusted.is_manager = true;
                        }
                        self.finalize_enrollment_ticket(Some(ticket_token));
                        AuthOutcome::AlreadyTrusted(trusted)
                    }
                } else {
                    AuthOutcome::AlreadyTrusted(trusted)
                }
            }
            (HandshakeAuthMode::KnownTrust, None) => {
                let _ = socket
                    .send(AxumWsMessage::Text(
                        serde_json::to_string(&GatewayHelloWire::err(
                            "Worker public key is not trusted by this Gateway (revoked or unpaired)",
                        ))?
                        .into(),
                    ))
                    .await;
                bail!("Untrusted worker public key");
            }
            (HandshakeAuthMode::Enrollment { ticket_token }, None) => {
                match self.claim_enrollment_ticket(
                    ticket_token,
                    &hello.worker_pubkey_b64,
                    remote_ip,
                ) {
                    Ok((pre_approved, grant_management)) => {
                        if let Err(err) = self.record_handshake_nonce(verified.worker_nonce) {
                            let _ = socket
                                .send(AxumWsMessage::Text(
                                    serde_json::to_string(&GatewayHelloWire::err(err.to_string()))?
                                        .into(),
                                ))
                                .await;
                            return Err(err);
                        }
                        AuthOutcome::NeedsAirlock {
                            pre_approved,
                            grant_management,
                            claimed_token: ticket_token.clone(),
                            existing_node_id: None,
                        }
                    }
                    Err(err) => {
                        let _ = socket
                            .send(AxumWsMessage::Text(
                                serde_json::to_string(&GatewayHelloWire::err(err.to_string()))?
                                    .into(),
                            ))
                            .await;
                        return Err(err);
                    }
                }
            }
        };

        // Step 2: Complete mutual ECDHE + Ed25519 response & derive ChaCha20-Poly1305 ciphers + 6-digit SAS
        let (gw_eph_sk, gw_eph_pk, gw_nonce) = generate_ephemeral_x25519()?;
        let transcript = compute_transcript_hash(
            &verified.init_payload,
            &gw_alias,
            self.identity.pubkey_bytes(),
            &gw_eph_pk,
            &gw_nonce,
        );
        let resp_sig = sign_gateway_resp(&self.identity, &transcript);
        let gw_hello = GatewayHelloWire {
            ok: true,
            error: None,
            gateway_alias: gw_alias.clone(),
            gw_pubkey_b64: self.identity.pubkey_b64().to_string(),
            gw_eph_b64: URL_SAFE_NO_PAD.encode(gw_eph_pk),
            gw_nonce_b64: URL_SAFE_NO_PAD.encode(gw_nonce),
            signature_b64: resp_sig,
        };
        socket
            .send(AxumWsMessage::Text(
                serde_json::to_string(&gw_hello)?.into(),
            ))
            .await?;

        let (mut send_cipher, mut recv_cipher, sas_code) =
            derive_tunnel_ciphers(gw_eph_sk, &verified.worker_eph, &transcript, false)?;

        // Step 2b: Receive initial encrypted `WorkspacesManifest` frame inside ChaCha20-Poly1305!
        let initial_workspaces = loop {
            let raw_manifest = tokio::time::timeout(HANDSHAKE_IO_TIMEOUT, socket.next())
                .await
                .context("Timed out waiting for encrypted WorkspacesManifest frame")?
                .ok_or_else(|| anyhow!("Socket closed before encrypted WorkspacesManifest"))??;
            match raw_manifest {
                AxumWsMessage::Binary(cipher_bytes) => {
                    let plain = recv_cipher.open(&cipher_bytes)?;
                    match serde_json::from_slice::<TunnelFrame>(&plain)? {
                        TunnelFrame::WorkspacesManifest { workspaces } => break workspaces,
                        _ => bail!("Expected initial TunnelFrame::WorkspacesManifest"),
                    }
                }
                AxumWsMessage::Close(_) => bail!("Worker closed socket during manifest exchange"),
                _ => continue,
            }
        };

        // Step 3: Resolve SAS Pairing Airlock if newly enrolling
        let worker_fp = compute_pubkey_fingerprint(&verified.worker_pub);
        let trusted_record = match auth_outcome {
            AuthOutcome::AlreadyTrusted(mut rec) => {
                if !hello.alias.trim().is_empty() {
                    rec.alias = hello.alias.trim().to_string();
                }
                rec.os = hello.os.clone();
                rec.arch = hello.arch.clone();
                self.trusted_workers
                    .write()
                    .expect("trusted workers lock")
                    .insert(rec.node_id.clone(), rec.clone());
                rec
            }
            AuthOutcome::NeedsAirlock {
                pre_approved,
                grant_management,
                claimed_token,
                existing_node_id,
            } => {
                let (approved_ceiling, approved_is_manager) = if let Some(ceiling) = pre_approved {
                    self.finalize_enrollment_ticket(Some(&claimed_token));
                    (ceiling, grant_management)
                } else {
                    if !self.can_accept_new_enrollments() {
                        self.finalize_enrollment_ticket(Some(&claimed_token));
                        let rej = serde_json::to_vec(&TunnelFrame::PairRejected {
                            reason: "New node enrollment is locked on this node (Management Node capability is disabled and no remote Management Node is paired)".to_string(),
                        })?;
                        let _ = socket
                            .send(AxumWsMessage::Binary(send_cipher.seal(&rej)?.into()))
                            .await;
                        bail!("Node enrollment locked");
                    }

                    let pairing_id = Uuid::new_v4().to_string();
                    let pending_frame = serde_json::to_vec(&TunnelFrame::PairPending {
                        pairing_id: pairing_id.clone(),
                        sas_code: sas_code.clone(),
                        expires_in_secs: AIRLOCK_DECISION_TIMEOUT.as_secs(),
                    })?;
                    socket
                        .send(AxumWsMessage::Binary(
                            send_cipher.seal(&pending_frame)?.into(),
                        ))
                        .await?;

                    let (dec_tx, dec_rx) = oneshot::channel();
                    let airlocks_full = {
                        let mut airlocks = self.pending_airlocks.lock().expect("airlocks lock");
                        let now = Instant::now();
                        // Remove expired entries AND any superseded pending entry from the same public key
                        airlocks.retain(|r| {
                            r.expires_at > now && r.info.pubkey_b64 != hello.worker_pubkey_b64
                        });
                        if airlocks.len() >= MAX_PENDING_AIRLOCKS {
                            true
                        } else {
                            airlocks.push(PendingAirlockRecord {
                                info: PendingNodeAirlockInfo {
                                    pairing_id: pairing_id.clone(),
                                    requested_node_id: hello.node_id.clone(),
                                    alias: hello.alias.clone(),
                                    remote_addr: remote_addr.clone(),
                                    os: hello.os.clone(),
                                    arch: hello.arch.clone(),
                                    version: hello.version.clone(),
                                    pubkey_b64: hello.worker_pubkey_b64.clone(),
                                    pubkey_fp: worker_fp.clone(),
                                    sas_code: sas_code.clone(),
                                    grant_management_requested: grant_management,
                                    candidate_workspaces: initial_workspaces.clone(),
                                    remaining_secs: AIRLOCK_DECISION_TIMEOUT.as_secs(),
                                },
                                expires_at: now + AIRLOCK_DECISION_TIMEOUT,
                                decision_tx: Some(dec_tx),
                            });
                            false
                        }
                    };
                    if airlocks_full {
                        let rej = serde_json::to_vec(&TunnelFrame::PairRejected {
                            reason: "Too many pending pairing requests on Gateway".to_string(),
                        })?;
                        let _ = socket
                            .send(AxumWsMessage::Binary(send_cipher.seal(&rej)?.into()))
                            .await;
                        bail!("Pending airlocks full");
                    }
                    self.push_management_sync_to_managers();
                    self.notify_changed();

                    tracing::info!(
                        alias = %hello.alias,
                        sas = %sas_code,
                        fp = %worker_fp,
                        grant_management = grant_management,
                        "New peer node awaiting SAS Airlock approval"
                    );

                    let mut dec_rx = dec_rx;
                    let airlock_deadline = tokio::time::sleep(AIRLOCK_DECISION_TIMEOUT);
                    tokio::pin!(airlock_deadline);

                    loop {
                        tokio::select! {
                            dec = &mut dec_rx => {
                                match dec {
                                    Ok(AirlockDecision::Approve { max_ceiling, grant_management: gm }) => {
                                        self.finalize_enrollment_ticket(Some(&claimed_token));
                                        break (max_ceiling, gm || grant_management);
                                    }
                                    Ok(AirlockDecision::Reject) => {
                                        self.finalize_enrollment_ticket(Some(&claimed_token));
                                        let rej = serde_json::to_vec(&TunnelFrame::PairRejected {
                                            reason: "Pairing rejected in Gateway SAS Airlock".to_string(),
                                        })?;
                                        let _ = socket
                                            .send(AxumWsMessage::Binary(send_cipher.seal(&rej)?.into()))
                                            .await;
                                        bail!("Worker pairing rejected");
                                    }
                                    Err(_) => {
                                        self.pending_airlocks
                                            .lock()
                                            .expect("airlocks lock")
                                            .retain(|r| r.info.pairing_id != pairing_id);
                                        self.push_management_sync_to_managers();
                                        self.notify_changed();
                                        bail!("SAS Airlock channel dropped");
                                    }
                                }
                            }
                            _ = &mut airlock_deadline => {
                                self.finalize_enrollment_ticket(Some(&claimed_token));
                                self.pending_airlocks
                                    .lock()
                                    .expect("airlocks lock")
                                    .retain(|r| r.info.pairing_id != pairing_id);
                                self.push_management_sync_to_managers();
                                self.notify_changed();
                                let rej = serde_json::to_vec(&TunnelFrame::PairRejected {
                                    reason: "SAS Airlock approval timed out".to_string(),
                                })?;
                                let _ = socket
                                    .send(AxumWsMessage::Binary(send_cipher.seal(&rej)?.into()))
                                    .await;
                                bail!("Worker pairing timed out");
                            }
                            ws_ev = socket.next() => {
                                match ws_ev {
                                    None | Some(Err(_)) | Some(Ok(AxumWsMessage::Close(_))) => {
                                        self.pending_airlocks
                                            .lock()
                                            .expect("airlocks lock")
                                            .retain(|r| r.info.pairing_id != pairing_id);
                                        self.push_management_sync_to_managers();
                                        self.notify_changed();
                                        bail!("Worker disconnected while awaiting SAS Airlock approval");
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                };

                // Reuse existing `node_id` on privilege upgrade, or assign unique collision-free `node_id`
                let mut trusted_guard = self.trusted_workers.write().expect("trusted workers lock");
                let assigned_id = if let Some(existing_id) = existing_node_id {
                    existing_id
                } else {
                    let mut used_ids: HashSet<String> = trusted_guard.keys().cloned().collect();
                    used_ids.insert("local".to_string());
                    used_ids.insert("self".to_string());
                    let (local_nid, _) = self.local_node_identifiers();
                    if !local_nid.is_empty() {
                        used_ids.insert(local_nid);
                    }
                    let seed = if !hello.node_id.trim().is_empty()
                        && !hello.node_id.eq_ignore_ascii_case("local")
                    {
                        &hello.node_id
                    } else {
                        &hello.alias
                    };
                    make_unique_workspace_id(seed, &mut used_ids)
                };
                let alias = if hello.alias.trim().is_empty() {
                    assigned_id.clone()
                } else {
                    hello.alias.trim().to_string()
                };
                let rec = PersistedTrustedWorker {
                    node_id: assigned_id.clone(),
                    alias,
                    pubkey_b64: hello.worker_pubkey_b64.clone(),
                    pubkey_fp: worker_fp,
                    os: hello.os.clone(),
                    arch: hello.arch.clone(),
                    max_ceiling: approved_ceiling,
                    paired_at: Utc::now(),
                    is_manager: approved_is_manager,
                };
                self.revoked_peer_pubkeys
                    .write()
                    .expect("revoked peer pubkeys lock")
                    .remove(hello.worker_pubkey_b64.trim());
                trusted_guard.insert(assigned_id.clone(), rec.clone());
                drop(trusted_guard);
                if let Ok(mut cfg) = self.config.write() {
                    cfg.cluster
                        .worker_ceilings
                        .insert(assigned_id, approved_ceiling);
                    self.routing_config_dirty.store(true, Ordering::Release);
                }
                rec
            }
        };

        let node_id = trusted_record.node_id.clone();
        let worker_pubkey_b64 = trusted_record.pubkey_b64.clone();
        let is_manager_flag = Arc::new(AtomicBool::new(trusted_record.is_manager));
        let approved_bytes = serde_json::to_vec(&TunnelFrame::PairApproved {
            assigned_node_id: node_id.clone(),
            gateway_alias: gw_alias.clone(),
            max_ceiling: trusted_record.max_ceiling,
            is_manager: trusted_record.is_manager,
        })?;
        socket
            .send(AxumWsMessage::Binary(
                send_cipher.seal(&approved_bytes)?.into(),
            ))
            .await?;

        // Step 4: Register active worker tunnel (superseding & immediately aborting any zombie stale session)
        let conn_gen = self.next_conn_gen.fetch_add(1, Ordering::Relaxed);
        let rtt_ms = Arc::new(AtomicU64::new(RTT_UNMEASURED));
        let workspaces = Arc::new(RwLock::new(initial_workspaces.clone()));
        let in_flight: Arc<Mutex<HashMap<String, oneshot::Sender<TunnelFrame>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let pending_admin_rpcs: Arc<Mutex<HashMap<String, oneshot::Sender<TunnelFrame>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let (frame_tx, mut frame_rx) = mpsc::channel::<TunnelFrame>(128);
        let (mgmt_sync_tx, mut mgmt_sync_rx) =
            watch::channel::<Option<Arc<RemoteHubManagementSnapshot>>>(None);
        let (close_tx, mut close_rx) = oneshot::channel::<()>();

        self.last_known_workspaces
            .write()
            .expect("last workspaces lock")
            .insert(node_id.clone(), (initial_workspaces, Utc::now()));

        if let Some(superseded) = self
            .connected_workers
            .write()
            .expect("connected workers lock")
            .insert(
                node_id.clone(),
                ConnectedWorkerHandle {
                    connection_gen: conn_gen,
                    remote_addr: remote_addr.clone(),
                    version: hello.version,
                    is_manager: is_manager_flag.clone(),
                    rtt_ms: rtt_ms.clone(),
                    workspaces: workspaces.clone(),
                    frame_tx: frame_tx.clone(),
                    mgmt_sync_tx,
                    in_flight: in_flight.clone(),
                    admin_rpcs: pending_admin_rpcs.clone(),
                    close_tx: Mutex::new(Some(close_tx)),
                },
            )
        {
            superseded.in_flight.lock().expect("in_flight lock").clear();
            if let Ok(mut g) = superseded.close_tx.lock()
                && let Some(tx) = g.take()
            {
                let _ = tx.send(());
            }
        }
        let peer_pubkey = crypto::decode_fixed_32_b64(&worker_pubkey_b64, "Peer Ed25519 key")?;
        self.peer_admin_handles
            .write()
            .expect("peer admin handles lock")
            .insert(
                node_id.clone(),
                PeerAdminHandle {
                    gw_pubkey: peer_pubkey,
                    frame_tx: frame_tx.clone(),
                    pending_rpcs: pending_admin_rpcs.clone(),
                    tool_rpcs: in_flight.clone(),
                },
            );
        self.push_management_sync_to_managers();
        self.notify_changed();

        // Initial ping for immediate RTT measurement
        let _ = frame_tx.try_send(TunnelFrame::Ping {
            seq: 1,
            sent_epoch_ms: self.now_epoch_ms(),
        });

        let mut hb_ticker = tokio::time::interval(hb_interval);
        hb_ticker.tick().await;
        let mut ping_seq = 2u64;
        let mut last_inbound_at = Instant::now();
        let mut last_pushed_mgmt_snapshot: Option<RemoteHubManagementSnapshot> = None;

        loop {
            tokio::select! {
                _ = &mut close_rx => {
                    break;
                }
                _ = hb_ticker.tick() => {
                    if last_inbound_at.elapsed() > hb_timeout {
                        tracing::warn!(node_id = %node_id, "Worker heartbeat timed out");
                        break;
                    }
                    let _ = frame_tx.try_send(TunnelFrame::Ping {
                        seq: ping_seq,
                        sent_epoch_ms: self.now_epoch_ms(),
                    });
                    ping_seq = ping_seq.wrapping_add(1);
                }
                Ok(()) = mgmt_sync_rx.changed() => {
                    let latest_opt = mgmt_sync_rx.borrow_and_update().clone();
                    if let Some(arc_state) = latest_opt
                        && last_pushed_mgmt_snapshot
                            .as_ref()
                            .is_none_or(|prev| !mgmt_snapshot_semantically_eq(prev, &arc_state))
                    {
                        let snap_clone = (*arc_state).clone();
                        last_pushed_mgmt_snapshot = Some(snap_clone.clone());
                        let frame = TunnelFrame::ManagementStateSync {
                            state: Box::new(snap_clone),
                        };
                        let plain = serde_json::to_vec(&frame)?;
                        let sealed = send_cipher.seal(&plain)?;
                        if socket.send(AxumWsMessage::Binary(sealed.into())).await.is_err() {
                            break;
                        }
                    }
                }
                Some(out_frame) = frame_rx.recv() => {
                    let is_revoke = matches!(out_frame, TunnelFrame::Revoke { .. });
                    let plain = serde_json::to_vec(&out_frame)?;
                    let sealed = send_cipher.seal(&plain)?;
                    if socket.send(AxumWsMessage::Binary(sealed.into())).await.is_err() || is_revoke {
                        break;
                    }
                }
                ws_msg = socket.next() => {
                    let Some(Ok(msg)) = ws_msg else {
                        break;
                    };
                    last_inbound_at = Instant::now();
                    match msg {
                        AxumWsMessage::Binary(cipher_bytes) => {
                            let plain = recv_cipher.open(&cipher_bytes)?;
                            let frame: TunnelFrame = serde_json::from_slice(&plain)?;
                            match frame {
                                TunnelFrame::Ping { seq, sent_epoch_ms } => {
                                    let _ = frame_tx.try_send(TunnelFrame::Pong { seq, sent_epoch_ms });
                                }
                                TunnelFrame::Pong { sent_epoch_ms, .. } => {
                                    let sample = self.now_epoch_ms().saturating_sub(sent_epoch_ms);
                                    rtt_ms.store(sample, Ordering::Relaxed);
                                }
                                TunnelFrame::WorkspacesManifest { workspaces: next_ws } => {
                                    *workspaces.write().expect("worker ws lock") = next_ws.clone();
                                    self.last_known_workspaces
                                        .write()
                                        .expect("last workspaces lock")
                                        .insert(node_id.clone(), (next_ws, Utc::now()));
                                    self.push_management_sync_to_managers();
                                    self.notify_changed();
                                }
                                TunnelFrame::RemoteAdminRequest {
                                    request_id,
                                    timestamp_unix,
                                    action_json,
                                    signature_b64,
                                } => {
                                    let peer_is_paired = self
                                        .trusted_workers
                                        .read()
                                        .expect("trusted workers lock")
                                        .contains_key(&node_id);
                                    self.handle_inbound_remote_admin_frame(
                                        &node_id,
                                        &worker_pubkey_b64,
                                        peer_is_paired,
                                        request_id,
                                        timestamp_unix,
                                        action_json,
                                        signature_b64,
                                        &frame_tx,
                                    );
                                }
                                TunnelFrame::ManagementStateSync { mut state } => {
                                    state.upstream_id = node_id.clone();
                                    self.store_remote_hub_state(&node_id, *state);
                                }
                                resp @ TunnelFrame::RemoteAdminResponse { .. } => {
                                    if let TunnelFrame::RemoteAdminResponse { ref request_id, .. } = resp
                                        && let Some(tx) = pending_admin_rpcs
                                            .lock()
                                            .expect("pending admin rpcs lock")
                                            .remove(request_id)
                                    {
                                        let _ = tx.send(resp);
                                    }
                                }
                                TunnelFrame::ToolCallRequest {
                                    request_id,
                                    tool,
                                    arguments,
                                    session_id,
                                    client_id,
                                    target_node_id,
                                    visited_node_ids,
                                    hop_ceiling,
                                    task_meta,
                                } => {
                                    tokio::spawn(
                                        self.clone().execute_inbound_tool_request(
                                            node_id.clone(),
                                            gw_alias.clone(),
                                            request_id,
                                            tool,
                                            arguments,
                                            session_id,
                                            client_id,
                                            target_node_id,
                                            visited_node_ids,
                                            hop_ceiling,
                                            task_meta.map(|b| *b),
                                            frame_tx.clone(),
                                        ),
                                    );
                                }
                                resp @ TunnelFrame::ToolCallResponse { .. } => {
                                    if let TunnelFrame::ToolCallResponse { ref request_id, .. } = resp
                                        && let Some(tx) = in_flight.lock().expect("in_flight lock").remove(request_id)
                                    {
                                        let _ = tx.send(resp);
                                    }
                                }
                                TunnelFrame::Revoke { .. } => {
                                    break;
                                }
                                _ => {}
                            }
                        }
                        AxumWsMessage::Close(_) => break,
                        _ => {}
                    }
                }
            }
        }

        // Cleanup on disconnect
        let mut current_connection = false;
        {
            let mut connected = self.connected_workers.write().expect("connected lock");
            if connected
                .get(&node_id)
                .is_some_and(|c| c.connection_gen == conn_gen)
            {
                let latest_ws = workspaces.read().expect("worker ws lock").clone();
                self.last_known_workspaces
                    .write()
                    .expect("last workspaces lock")
                    .insert(node_id.clone(), (latest_ws, Utc::now()));
                connected.remove(&node_id);
                current_connection = true;
            }
        }
        if current_connection {
            self.clear_upstream_admin_state(&node_id);
        }
        in_flight.lock().expect("in_flight lock").clear();
        pending_admin_rpcs
            .lock()
            .expect("pending admin rpcs lock")
            .clear();
        self.push_management_sync_to_managers();
        self.notify_changed();
        Ok(())
    }

    fn has_active_inbound_tunnel_from_pubkey(&self, pubkey_b64: &str) -> bool {
        let pk = pubkey_b64.trim();
        if pk.is_empty() {
            return false;
        }
        let matching_ids: Vec<String> = self
            .trusted_workers
            .read()
            .expect("trusted workers lock")
            .values()
            .filter(|w| w.pubkey_b64 == pk)
            .map(|w| w.node_id.clone())
            .collect();
        if matching_ids.is_empty() {
            return false;
        }
        let connected = self.connected_workers.read().expect("connected lock");
        matching_ids.iter().any(|nid| connected.contains_key(nid))
    }

    fn is_route_loopback(&self, route_id: &str) -> bool {
        if let Some(conn) = self
            .connected_workers
            .read()
            .expect("connected lock")
            .get(route_id)
            && let Ok(sa) = conn.remote_addr.parse::<SocketAddr>()
        {
            return canonical_ip(sa.ip()).is_loopback();
        }
        self.config
            .read()
            .expect("cluster config lock")
            .cluster
            .upstreams
            .iter()
            .find(|u| u.id == route_id)
            .is_some_and(|u| is_loopback_ws_url(&u.url))
    }

    fn promote_working_upstream_url(&self, upstream_id: &str, working_url: &str) {
        let norm = normalize_tunnel_ws_url(working_url);
        let mut changed = false;
        if let Ok(mut cfg) = self.config.write()
            && let Some(u) = cfg
                .cluster
                .upstreams
                .iter_mut()
                .find(|u| u.id == upstream_id)
            && !normalize_tunnel_ws_url(&u.url).eq_ignore_ascii_case(&norm)
        {
            let prev = normalize_tunnel_ws_url(&u.url);
            u.url = norm.clone();
            u.fallback_urls.retain(|fb| {
                let n = normalize_tunnel_ws_url(fb);
                !n.eq_ignore_ascii_case(&norm) && !n.eq_ignore_ascii_case(&prev)
            });
            if !prev.is_empty() {
                u.fallback_urls.insert(0, prev);
            }
            changed = true;
        }
        if changed {
            self.routing_config_dirty.store(true, Ordering::Release);
            self.notify_changed();
        }
    }

    fn evict_bad_upstream_candidate_url(&self, upstream_id: &str, bad_url: &str) {
        let norm_bad = normalize_tunnel_ws_url(bad_url);
        let mut changed = false;
        if let Ok(mut cfg) = self.config.write()
            && let Some(u) = cfg
                .cluster
                .upstreams
                .iter_mut()
                .find(|u| u.id == upstream_id)
        {
            let before = u.fallback_urls.len();
            u.fallback_urls
                .retain(|fb| !normalize_tunnel_ws_url(fb).eq_ignore_ascii_case(&norm_bad));
            if u.fallback_urls.len() != before {
                changed = true;
            }
            if normalize_tunnel_ws_url(&u.url).eq_ignore_ascii_case(&norm_bad)
                && !u.fallback_urls.is_empty()
            {
                u.url = u.fallback_urls.remove(0);
                changed = true;
            }
        }
        if changed {
            self.routing_config_dirty.store(true, Ordering::Release);
            self.notify_changed();
        }
    }

    fn apply_local_mesh_peer_revoke(&self, pubkey_b64: &str, node_id_hint: &str) -> String {
        let pk = pubkey_b64.trim();
        if !pk.is_empty() && pk != self.identity.pubkey_b64() {
            self.revoked_peer_pubkeys
                .write()
                .expect("revoked peer pubkeys lock")
                .insert(pk.to_string());
        }
        let worker_ids: Vec<String> = self
            .trusted_workers
            .read()
            .expect("trusted workers lock")
            .values()
            .filter(|w| {
                (!pk.is_empty() && w.pubkey_b64 == pk)
                    || (!node_id_hint.is_empty() && w.node_id.eq_ignore_ascii_case(node_id_hint))
            })
            .map(|w| w.node_id.clone())
            .collect();
        let mut removed_any = false;
        for wid in &worker_ids {
            self.local_registry.clear_bindings_for_node(wid);
            if self
                .trusted_workers
                .write()
                .expect("trusted workers lock")
                .remove(wid)
                .is_some()
            {
                removed_any = true;
            }
            self.last_known_workspaces
                .write()
                .expect("last workspaces lock")
                .remove(wid);
            if let Some(conn) = self
                .connected_workers
                .write()
                .expect("connected workers lock")
                .remove(wid)
            {
                conn.in_flight.lock().expect("in_flight lock").clear();
                let _ = conn.frame_tx.try_send(TunnelFrame::Revoke {
                    reason: "Peer revoked across mesh".to_string(),
                });
                removed_any = true;
            }
        }

        let mut removed_up_ids: Vec<String> = Vec::new();
        if let Ok(mut cfg) = self.config.write() {
            for wid in &worker_ids {
                if cfg.cluster.worker_ceilings.remove(wid).is_some() {
                    self.routing_config_dirty.store(true, Ordering::Release);
                }
            }
            cfg.cluster.upstreams.retain(|u| {
                let match_pk = !pk.is_empty() && u.gateway_pubkey_b64 == pk;
                if match_pk {
                    removed_up_ids.push(u.id.clone());
                    false
                } else {
                    true
                }
            });
            if !removed_up_ids.is_empty() {
                self.routing_config_dirty.store(true, Ordering::Release);
                removed_any = true;
            }
        }
        for uid in &removed_up_ids {
            self.local_registry.clear_bindings_for_node(uid);
            if let Ok(mut tasks) = self.upstream_tasks.lock()
                && let Some(mut entry) = tasks.remove(uid)
                && let Some(tx) = entry.abort_tx.take()
            {
                let _ = tx.send(());
            }
            if let Ok(mut st) = self.upstream_statuses.write() {
                st.remove(uid);
            }
            self.clear_upstream_admin_state(uid);
        }
        if removed_any {
            self.push_management_sync_to_managers();
            self.notify_changed();
        }
        format!("Applied mesh revocation for peer '{node_id_hint}'")
    }

    fn forward_mesh_peer_revoke(
        &self,
        caller_route_id: &str,
        visited_nodes: &[String],
        pubkey_b64: String,
        node_id: String,
    ) {
        if pubkey_b64.trim().is_empty() {
            return;
        }
        let local_nid = self.local_node_identifiers().0;
        let mut next_visited: Vec<String> = visited_nodes.to_vec();
        if !next_visited
            .iter()
            .any(|v| v.eq_ignore_ascii_case(&local_nid))
        {
            next_visited.push(local_nid);
        }
        let targets: Vec<PeerAdminHandle> = {
            let handles = self
                .peer_admin_handles
                .read()
                .expect("peer admin handles lock");
            let hubs = self
                .remote_hub_states
                .read()
                .expect("remote hub states lock");
            handles
                .iter()
                .filter(|(route_id, _)| {
                    if !caller_route_id.is_empty() && route_id.eq_ignore_ascii_case(caller_route_id)
                    {
                        return false;
                    }
                    let hub_nid = hubs.get(*route_id).map(|h| h.hub_node_id.as_str());
                    !next_visited.iter().any(|v| {
                        v.eq_ignore_ascii_case(route_id)
                            || hub_nid.is_some_and(|hn| v.eq_ignore_ascii_case(hn))
                    })
                })
                .map(|(_, h)| h.clone())
                .collect()
        };
        if targets.is_empty() {
            return;
        }
        let Ok(rt_handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let identity = self.identity.clone();
        let action = RemoteAdminAction::SyncMeshPeerRevoke {
            pubkey_b64,
            node_id,
            visited_nodes: next_visited,
        };
        rt_handle.spawn(async move {
            let futs = targets
                .into_iter()
                .map(|h| send_signed_admin_to_handle(identity.clone(), h, action.clone()));
            let _ = futures_util::future::join_all(futs).await;
        });
    }

    // =========================================================================
    // Outbound Worker Tunnel Connectors (`Worker -> Upstream Gateway`)
    // =========================================================================

    fn sync_upstream_connectors(self: &Arc<Self>, cluster_cfg: &ClusterConfig) {
        let mut tasks = self.upstream_tasks.lock().expect("upstream tasks lock");
        if !cluster_cfg.enabled {
            for (_, mut entry) in tasks.drain() {
                if let Some(tx) = entry.abort_tx.take() {
                    let _ = tx.send(());
                }
            }
            return;
        }

        let desired_ids: HashSet<&str> = cluster_cfg
            .upstreams
            .iter()
            .filter(|u| u.enabled)
            .map(|u| u.id.as_str())
            .collect();

        tasks.retain(|id, entry| {
            if !desired_ids.contains(id.as_str()) {
                if let Some(tx) = entry.abort_tx.take() {
                    let _ = tx.send(());
                }
                false
            } else {
                true
            }
        });

        for up in &cluster_cfg.upstreams {
            if !up.enabled {
                continue;
            }
            let needs_spawn = match tasks.get(&up.id) {
                None => true,
                Some(existing) if existing.halted => up.enrollment_token.is_some() || up.auto_mesh,
                Some(_) => up.enrollment_token.is_some(),
            };
            if needs_spawn {
                if let Some(mut old) = tasks.remove(&up.id)
                    && let Some(tx) = old.abort_tx.take()
                {
                    let _ = tx.send(());
                }
                let task_gen = self.upstream_gen.fetch_add(1, Ordering::Relaxed);
                let (abort_tx, abort_rx) = oneshot::channel();
                tasks.insert(
                    up.id.clone(),
                    UpstreamTaskEntry {
                        generation: task_gen,
                        halted: false,
                        abort_tx: Some(abort_tx),
                    },
                );
                let mgr = self.clone();
                let up_id = up.id.clone();
                tokio::spawn(async move {
                    mgr.run_upstream_loop(up_id, task_gen, abort_rx).await;
                });
            }
        }
    }

    async fn run_upstream_loop(
        self: Arc<Self>,
        upstream_id: String,
        generation: u64,
        mut abort_rx: oneshot::Receiver<()>,
    ) {
        let mut backoff_ms = 1_000u64;
        let mut notify_rx = self.subscribe();
        let mut first_auto_mesh_cycle = true;

        while let Some(upstream) = {
            let cfg = self.config.read().expect("cluster config lock");
            cfg.cluster
                .upstreams
                .iter()
                .find(|u| u.id == upstream_id && u.enabled)
                .cloned()
        } {
            if upstream.auto_mesh
                && self.has_active_inbound_tunnel_from_pubkey(&upstream.gateway_pubkey_b64)
            {
                let had_status = self
                    .upstream_statuses
                    .write()
                    .ok()
                    .and_then(|mut g| g.remove(&upstream_id))
                    .is_some();
                if had_status {
                    self.notify_changed();
                }
                tokio::select! {
                    _ = &mut abort_rx => {
                        self.clear_upstream_admin_state(&upstream_id);
                        return;
                    }
                    _ = notify_rx.recv() => {}
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
                continue;
            }

            let is_non_preferred_auto_dialer = upstream.auto_mesh
                && self.identity.pubkey_b64() > upstream.gateway_pubkey_b64.as_str()
                && !self
                    .local_advertised_tunnel_urls(is_loopback_ws_url(&upstream.url))
                    .is_empty();
            if is_non_preferred_auto_dialer && first_auto_mesh_cycle {
                first_auto_mesh_cycle = false;
                tokio::select! {
                    _ = &mut abort_rx => return,
                    _ = tokio::time::sleep(Duration::from_millis(1_200)) => {}
                }
                if self.has_active_inbound_tunnel_from_pubkey(&upstream.gateway_pubkey_b64) {
                    continue;
                }
            }
            first_auto_mesh_cycle = false;

            let mut candidate_urls: Vec<String> =
                Vec::with_capacity(1 + upstream.fallback_urls.len());
            if !upstream.url.trim().is_empty() {
                candidate_urls.push(normalize_tunnel_ws_url(&upstream.url));
            }
            for fb in &upstream.fallback_urls {
                if !fb.trim().is_empty() {
                    let norm = normalize_tunnel_ws_url(fb);
                    if !candidate_urls.iter().any(|u| u.eq_ignore_ascii_case(&norm)) {
                        candidate_urls.push(norm);
                    }
                }
            }
            if candidate_urls.is_empty() {
                break;
            }

            self.set_upstream_status(&upstream_id, UpstreamPhase::Connecting, None);

            let mut connected_cleanly = false;
            let mut last_err_msg: Option<String> = None;

            for cand_url in &candidate_urls {
                if upstream.auto_mesh
                    && self.has_active_inbound_tunnel_from_pubkey(&upstream.gateway_pubkey_b64)
                {
                    connected_cleanly = true;
                    break;
                }

                let session_res = tokio::select! {
                    _ = &mut abort_rx => {
                        self.clear_upstream_admin_state(&upstream_id);
                        return;
                    }
                    res = self.run_single_upstream_session(&upstream, cand_url) => res,
                };
                self.clear_upstream_admin_state(&upstream_id);

                match session_res {
                    Ok(()) => {
                        connected_cleanly = true;
                        last_err_msg = None;
                        break;
                    }
                    Err(err) => {
                        let msg = err.to_string();
                        if candidate_urls.len() > 1
                            && (msg.contains("pinning mismatch")
                                || msg.contains("Cannot join this Waldo instance to itself"))
                        {
                            self.evict_bad_upstream_candidate_url(&upstream_id, cand_url);
                            last_err_msg = Some(msg);
                            continue;
                        }
                        let terminal = is_terminal_upstream_error(&msg, upstream.auto_mesh);
                        last_err_msg = Some(msg);
                        if terminal {
                            break;
                        }
                    }
                }
            }

            if connected_cleanly {
                backoff_ms = 1_000;
            } else if let Some(msg) = last_err_msg {
                self.set_upstream_status(
                    &upstream_id,
                    UpstreamPhase::Disconnected { error: msg.clone() },
                    None,
                );

                // Terminal security, trust, or invalid-ticket errors MUST NOT spin in an infinite
                // retry loop hammering the Gateway! Clear dead one-time tokens and halt cleanly.
                if is_terminal_upstream_error(&msg, upstream.auto_mesh) {
                    {
                        let mut cfg = self.config.write().expect("cluster config lock");
                        if let Some(u) = cfg
                            .cluster
                            .upstreams
                            .iter_mut()
                            .find(|u| u.id == upstream_id)
                            && u.enrollment_token.take().is_some()
                        {
                            self.routing_config_dirty.store(true, Ordering::Release);
                        }
                    }
                    if let Ok(mut tasks) = self.upstream_tasks.lock()
                        && let Some(entry) = tasks.get_mut(&upstream_id)
                        && entry.generation == generation
                    {
                        entry.halted = true;
                        entry.abort_tx = None;
                    }
                    self.notify_changed();
                    return;
                }
            }

            tokio::select! {
                _ = &mut abort_rx => return,
                _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
            }
            backoff_ms = (backoff_ms * 2).min(20_000);
        }
    }

    fn set_upstream_status(&self, upstream_id: &str, phase: UpstreamPhase, rtt: Option<u64>) {
        if let Ok(mut guard) = self.upstream_statuses.write() {
            guard.insert(upstream_id.to_string(), (phase, rtt));
        }
        self.notify_changed();
    }

    fn store_remote_hub_state(
        self: &Arc<Self>,
        route_id: &str,
        state: RemoteHubManagementSnapshot,
    ) {
        let is_first_sync = self
            .reconciled_routes
            .lock()
            .expect("reconciled routes lock")
            .insert(route_id.to_string());
        if is_first_sync && !self.reconcile_mesh_oauth_to_peer(route_id, &state) {
            self.reconciled_routes
                .lock()
                .expect("reconciled routes lock")
                .remove(route_id);
        }
        let next_hub_alias = state.hub_alias.trim().to_string();
        let hub_fp = state.hub_pubkey_fp.clone();
        let hub_nid = state.hub_node_id.clone();
        let state_for_mesh = state.clone();
        let (changed, alias_live_updated) = {
            let mut states = self
                .remote_hub_states
                .write()
                .expect("remote hub states lock");
            let prev_alias = states
                .get(route_id)
                .map(|prev| prev.hub_alias.trim().to_string());
            let alias_changed = !next_hub_alias.is_empty()
                && prev_alias
                    .as_deref()
                    .is_some_and(|prev| prev != next_hub_alias);
            let changed = states.get(route_id) != Some(&state);
            if changed {
                states.insert(route_id.to_string(), state);
            }
            (changed, alias_changed)
        };
        if alias_live_updated {
            if let Ok(mut trusted) = self.trusted_workers.write() {
                for w in trusted.values_mut() {
                    if w.node_id.eq_ignore_ascii_case(route_id)
                        || (!hub_nid.is_empty() && w.node_id.eq_ignore_ascii_case(&hub_nid))
                        || (!hub_fp.is_empty()
                            && !w.pubkey_fp.is_empty()
                            && w.pubkey_fp.eq_ignore_ascii_case(&hub_fp))
                    {
                        w.alias = next_hub_alias.clone();
                    }
                }
            }
            if let Ok(mut cfg) = self.config.write() {
                for up in &mut cfg.cluster.upstreams {
                    if up.id.eq_ignore_ascii_case(route_id)
                        || (!hub_fp.is_empty()
                            && !up.gateway_pubkey_fp.is_empty()
                            && up.gateway_pubkey_fp.eq_ignore_ascii_case(&hub_fp))
                    {
                        up.alias = next_hub_alias.clone();
                        self.routing_config_dirty.store(true, Ordering::Release);
                    }
                }
            }
        }
        self.reconcile_mesh_peers_from_hub_state(route_id, &state_for_mesh);
        if changed || alias_live_updated {
            self.push_management_sync_to_managers();
            self.notify_changed();
        }
    }

    /// Auto-trust peers introduced by an already-paired mesh neighbor (`EffectiveCeiling =
    /// min(IntroducerCeiling, PeerCeiling)`) and auto-register direct peer-to-peer outbound
    /// tunnels to reachable mesh peers so the mesh survives any single node (such as a laptop
    /// GUI manager) going offline.
    fn reconcile_mesh_peers_from_hub_state(
        self: &Arc<Self>,
        route_id: &str,
        state: &RemoteHubManagementSnapshot,
    ) {
        if !self
            .config
            .read()
            .expect("cluster config lock")
            .cluster
            .enabled
        {
            return;
        }
        let introducer_ceiling = self.effective_ceiling_for_peer_route(route_id);
        let route_is_loopback = self.is_route_loopback(route_id);
        let local_urls_all = self.local_advertised_tunnel_urls(true);
        let my_pubkey_b64 = self.identity.pubkey_b64();
        let (local_nid, _) = self.local_node_identifiers();
        let revoked = self
            .revoked_peer_pubkeys
            .read()
            .expect("revoked peer pubkeys lock")
            .clone();

        let hub_pk_b64 = if !state.hub_pubkey_b64.trim().is_empty() {
            state.hub_pubkey_b64.trim().to_string()
        } else if let Some(tw) = self
            .trusted_workers
            .read()
            .expect("trusted workers lock")
            .get(route_id)
        {
            tw.pubkey_b64.clone()
        } else {
            self.config
                .read()
                .expect("cluster config lock")
                .cluster
                .upstreams
                .iter()
                .find(|u| u.id == route_id)
                .map(|u| u.gateway_pubkey_b64.clone())
                .unwrap_or_default()
        };

        struct DiscoveredMeshPeerCard {
            node_id: String,
            alias: String,
            pubkey_b64: String,
            pubkey_fp: String,
            os: String,
            arch: String,
            max_ceiling: SecurityMode,
            accept_workers: bool,
            tunnel_urls: Vec<String>,
            workspaces: Vec<RemoteWorkspaceInfo>,
        }

        let mut cards: Vec<DiscoveredMeshPeerCard> = Vec::with_capacity(1 + state.peers.len());
        cards.push(DiscoveredMeshPeerCard {
            node_id: state.hub_node_id.clone(),
            alias: state.hub_alias.clone(),
            pubkey_b64: hub_pk_b64,
            pubkey_fp: state.hub_pubkey_fp.clone(),
            os: state
                .local_workspaces
                .first()
                .map(|w| w.os.clone())
                .unwrap_or_else(|| "unknown".to_string()),
            arch: "unknown".to_string(),
            max_ceiling: introducer_ceiling,
            accept_workers: state.accept_workers,
            tunnel_urls: state.hub_tunnel_urls.clone(),
            workspaces: state.local_workspaces.clone(),
        });
        for p in &state.peers {
            cards.push(DiscoveredMeshPeerCard {
                node_id: p.node_id.clone(),
                alias: p.alias.clone(),
                pubkey_b64: p.pubkey_b64.trim().to_string(),
                pubkey_fp: p.pubkey_fp.clone(),
                os: p.os.clone(),
                arch: p.arch.clone(),
                max_ceiling: introducer_ceiling.min(p.max_ceiling),
                accept_workers: p.accept_workers,
                tunnel_urls: p.tunnel_urls.clone(),
                workspaces: p.workspaces.clone(),
            });
        }

        let mut trusted_changed = false;
        let mut upstreams_changed = false;

        for card in cards {
            if card.pubkey_b64.is_empty()
                || card.pubkey_b64 == my_pubkey_b64
                || revoked.contains(&card.pubkey_b64)
            {
                continue;
            }
            let Ok(pk_bytes) = crypto::decode_fixed_32_b64(&card.pubkey_b64, "mesh peer pubkey")
            else {
                continue;
            };
            let computed_fp = compute_pubkey_fingerprint(&pk_bytes);
            if !card.pubkey_fp.trim().is_empty()
                && !computed_fp.eq_ignore_ascii_case(card.pubkey_fp.trim())
            {
                continue;
            }

            // 1. Ensure symmetric inbound `Ed25519` trust in `trusted_workers`
            let canonical_id = {
                let mut trusted_guard = self.trusted_workers.write().expect("trusted workers lock");
                if let Some(existing) = trusted_guard
                    .values_mut()
                    .find(|w| w.pubkey_b64 == card.pubkey_b64)
                {
                    if (existing.os.is_empty() || existing.os == "unknown")
                        && !card.os.is_empty()
                        && card.os != "unknown"
                    {
                        existing.os = card.os.clone();
                        trusted_changed = true;
                    }
                    if (existing.arch.is_empty() || existing.arch == "unknown")
                        && !card.arch.is_empty()
                        && card.arch != "unknown"
                    {
                        existing.arch = card.arch.clone();
                        trusted_changed = true;
                    }
                    existing.node_id.clone()
                } else {
                    let mut used_ids: HashSet<String> = trusted_guard.keys().cloned().collect();
                    used_ids.insert("local".to_string());
                    used_ids.insert("self".to_string());
                    if !local_nid.is_empty() {
                        used_ids.insert(local_nid.clone());
                    }
                    let seed = if !card.node_id.trim().is_empty()
                        && !card.node_id.eq_ignore_ascii_case("local")
                    {
                        card.node_id.trim()
                    } else {
                        card.alias.trim()
                    };
                    let assigned_id = make_unique_workspace_id(seed, &mut used_ids);
                    let alias = if card.alias.trim().is_empty() {
                        assigned_id.clone()
                    } else {
                        card.alias.trim().to_string()
                    };
                    let ceiling = self
                        .config
                        .read()
                        .expect("cluster config lock")
                        .cluster
                        .worker_ceilings
                        .get(&assigned_id)
                        .copied()
                        .unwrap_or(card.max_ceiling);
                    trusted_guard.insert(
                        assigned_id.clone(),
                        PersistedTrustedWorker {
                            node_id: assigned_id.clone(),
                            alias,
                            pubkey_b64: card.pubkey_b64.clone(),
                            pubkey_fp: computed_fp.clone(),
                            os: card.os.clone(),
                            arch: card.arch.clone(),
                            max_ceiling: ceiling,
                            paired_at: Utc::now(),
                            is_manager: false,
                        },
                    );
                    drop(trusted_guard);
                    if let Ok(mut cfg) = self.config.write() {
                        cfg.cluster
                            .worker_ceilings
                            .entry(assigned_id.clone())
                            .or_insert(ceiling);
                    }
                    if !card.workspaces.is_empty() {
                        self.last_known_workspaces
                            .write()
                            .expect("last workspaces lock")
                            .entry(assigned_id.clone())
                            .or_insert_with(|| (card.workspaces.clone(), Utc::now()));
                    }
                    trusted_changed = true;
                    self.routing_config_dirty.store(true, Ordering::Release);
                    assigned_id
                }
            };

            // 2. Ensure direct outbound peer route in `cluster.upstreams` when reachable URLs exist
            if !card.accept_workers || card.tunnel_urls.is_empty() {
                continue;
            }
            let mut valid_urls: Vec<String> = Vec::new();
            for raw_u in &card.tunnel_urls {
                if raw_u.trim().is_empty() {
                    continue;
                }
                let norm = normalize_tunnel_ws_url(raw_u);
                let Ok(parsed) = Url::parse(&norm) else {
                    continue;
                };
                if !matches!(parsed.scheme(), "ws" | "wss") || parsed.host_str().is_none() {
                    continue;
                }
                if !route_is_loopback && is_loopback_ws_url(&norm) {
                    continue;
                }
                if local_urls_all
                    .iter()
                    .any(|lu| lu.eq_ignore_ascii_case(&norm))
                {
                    continue;
                }
                if !valid_urls.iter().any(|x| x.eq_ignore_ascii_case(&norm)) {
                    valid_urls.push(norm);
                }
            }
            if valid_urls.is_empty() {
                continue;
            }

            if let Ok(mut cfg) = self.config.write() {
                if let Some(existing_up) = cfg
                    .cluster
                    .upstreams
                    .iter_mut()
                    .find(|u| u.gateway_pubkey_b64 == card.pubkey_b64)
                {
                    let primary_norm = normalize_tunnel_ws_url(&existing_up.url);
                    for u in valid_urls {
                        if existing_up.fallback_urls.len() >= 8 {
                            break;
                        }
                        if !u.eq_ignore_ascii_case(&primary_norm)
                            && !existing_up
                                .fallback_urls
                                .iter()
                                .any(|fb| normalize_tunnel_ws_url(fb).eq_ignore_ascii_case(&u))
                        {
                            existing_up.fallback_urls.push(u);
                            upstreams_changed = true;
                            self.routing_config_dirty.store(true, Ordering::Release);
                        }
                    }
                } else {
                    let mut used_up_ids: HashSet<String> =
                        cfg.cluster.upstreams.iter().map(|u| u.id.clone()).collect();
                    let up_id = if used_up_ids.insert(canonical_id.clone()) {
                        canonical_id.clone()
                    } else {
                        make_unique_workspace_id(&canonical_id, &mut used_up_ids)
                    };
                    let alias = if card.alias.trim().is_empty() {
                        up_id.clone()
                    } else {
                        card.alias.trim().to_string()
                    };
                    let primary = valid_urls[0].clone();
                    let fallbacks: Vec<String> = valid_urls.into_iter().skip(1).take(8).collect();
                    cfg.cluster.upstreams.push(UpstreamGatewayConfig {
                        id: up_id,
                        alias,
                        url: primary,
                        fallback_urls: fallbacks,
                        gateway_pubkey_b64: card.pubkey_b64,
                        gateway_pubkey_fp: computed_fp,
                        enrollment_token: None,
                        expose_workspaces: Vec::new(),
                        auto_mesh: true,
                        enabled: true,
                    });
                    upstreams_changed = true;
                    self.routing_config_dirty.store(true, Ordering::Release);
                }
            }
        }

        if upstreams_changed && tokio::runtime::Handle::try_current().is_ok() {
            let cluster_cfg = self
                .config
                .read()
                .expect("cluster config lock")
                .cluster
                .clone();
            self.sync_upstream_connectors(&cluster_cfg);
        }
        if trusted_changed || upstreams_changed {
            self.push_management_sync_to_managers();
            self.notify_changed();
        }
    }

    /// Push any locally configured static/mesh OAuth clients (with secrets) and per-client
    /// `client_workspaces` / `client_mcp_nodes` rules missing on a newly connected or reconnected peer.
    /// Returns `true` once the peer's `PeerAdminHandle` was ready (even if 0 ops were needed).
    fn reconcile_mesh_oauth_to_peer(
        &self,
        route_id: &str,
        remote_state: &RemoteHubManagementSnapshot,
    ) -> bool {
        let Some(handle) = self
            .peer_admin_handles
            .read()
            .expect("peer admin handles lock")
            .get(route_id)
            .cloned()
        else {
            return false;
        };

        let (mgmt_enabled, local_nid, primary_cid, client_workspaces, client_mcp_nodes) = {
            let cfg = self.config.read().expect("cluster config lock");
            (
                cfg.cluster.management_enabled,
                self.local_node_identifiers().0,
                cfg.oauth.client_id.clone(),
                cfg.client_workspaces.clone(),
                cfg.client_mcp_nodes.clone(),
            )
        };
        if !mgmt_enabled {
            return true;
        }

        let mut local_clients: Vec<PersistedOAuthClient> =
            if let Some(oauth) = self.oauth.read().expect("cluster oauth lock").clone() {
                let mut list = oauth.export_persisted_clients();
                if let Some(cid) = primary_cid
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && !list.iter().any(|c| c.client_id == cid)
                {
                    list.push(PersistedOAuthClient {
                        client_id: cid.to_string(),
                        client_name: None,
                        client_secret: oauth.client_secret(cid),
                        redirect_uris: None,
                        is_dynamic: false,
                        created_at: None,
                    });
                }
                list
            } else {
                self.export_fallback_oauth_clients()
            };
        local_clients.retain(|c| !c.is_dynamic && !c.client_id.trim().is_empty());

        let mut ops: Vec<MeshOAuthSync> = Vec::new();
        for c in &local_clients {
            let local_has_secret = c
                .client_secret
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            let remote_match = remote_state
                .oauth_clients
                .iter()
                .find(|rc| rc.client_id == c.client_id);
            if remote_match.is_none_or(|rc| local_has_secret && !rc.has_secret) {
                ops.push(MeshOAuthSync::UpsertClient {
                    client_id: c.client_id.clone(),
                    client_secret: c.client_secret.clone(),
                });
            }
        }

        let mut policy_cids: HashSet<String> = client_workspaces.keys().cloned().collect();
        policy_cids.extend(client_mcp_nodes.keys().cloned());
        for cid in policy_cids {
            let local_ws = client_workspaces.get(&cid).cloned().unwrap_or_default();
            let local_nodes = client_mcp_nodes.get(&cid).cloned().unwrap_or_default();
            if local_ws.is_empty() && local_nodes.is_empty() {
                continue;
            }
            let remote_ws = remote_state
                .client_workspaces
                .get(&cid)
                .cloned()
                .unwrap_or_default();
            let remote_nodes = remote_state
                .client_mcp_nodes
                .get(&cid)
                .cloned()
                .unwrap_or_default();
            if remote_ws.is_empty()
                && remote_nodes.is_empty()
                && (remote_ws != local_ws || remote_nodes != local_nodes)
            {
                ops.push(MeshOAuthSync::SetClientPolicy {
                    client_id: cid,
                    allowed_workspaces: local_ws,
                    allowed_mcp_nodes: local_nodes,
                });
            }
        }

        if !ops.is_empty()
            && let Ok(rt_handle) = tokio::runtime::Handle::try_current()
        {
            let identity = self.identity.clone();
            rt_handle.spawn(async move {
                for op in ops {
                    let action = RemoteAdminAction::SyncMeshOAuth {
                        sync_op: op,
                        visited_nodes: vec![local_nid.clone()],
                    };
                    let _ =
                        send_signed_admin_to_handle(identity.clone(), handle.clone(), action).await;
                }
            });
        }
        true
    }

    fn clear_upstream_admin_state(&self, upstream_id: &str) {
        if let Ok(mut reconciled) = self.reconciled_routes.lock() {
            reconciled.remove(upstream_id);
        }
        if let Ok(mut handles) = self.peer_admin_handles.write()
            && let Some(old) = handles.remove(upstream_id)
        {
            old.pending_rpcs.lock().expect("pending admin rpcs").clear();
            old.tool_rpcs.lock().expect("pending tool rpcs").clear();
        }
        if let Ok(mut hubs) = self.remote_hub_states.write()
            && hubs.remove(upstream_id).is_some()
        {
            self.notify_changed();
        }
    }

    fn build_exposed_workspaces_for(&self, expose_filter: &[String]) -> Vec<RemoteWorkspaceInfo> {
        let cfg = self.config.read().expect("cluster config lock");
        if !cfg.server.expose_local_workspaces {
            return Vec::new();
        }
        cfg.effective_workspaces()
            .iter()
            .filter(|ws| is_workspace_profile_exposed(ws, expose_filter))
            .map(RemoteWorkspaceInfo::from_profile)
            .collect()
    }

    async fn run_single_upstream_session(
        self: &Arc<Self>,
        upstream: &UpstreamGatewayConfig,
        candidate_url: &str,
    ) -> Result<()> {
        let ws_url = normalize_tunnel_ws_url(candidate_url);
        let (mut ws_stream, _) = tokio::time::timeout(
            HANDSHAKE_IO_TIMEOUT,
            tokio_tungstenite::connect_async(&ws_url),
        )
        .await
        .with_context(|| format!("Timed out connecting to Gateway {ws_url}"))?
        .with_context(|| format!("WebSocket connection failed for {ws_url}"))?;

        let (local_node_id, local_alias, hb_interval) = {
            let cfg = self.config.read().expect("cluster config lock");
            (
                cfg.cluster.node_id.clone(),
                cfg.cluster.node_alias.clone(),
                Duration::from_secs(cfg.cluster.heartbeat_interval_secs.max(5)),
            )
        };
        let exposed_ws = self.build_exposed_workspaces_for(&upstream.expose_workspaces);

        let auth = match &upstream.enrollment_token {
            Some(tok) if !tok.trim().is_empty() => HandshakeAuthMode::Enrollment {
                ticket_token: tok.trim().to_string(),
            },
            _ => HandshakeAuthMode::KnownTrust,
        };

        let (wk_eph_sk, wk_eph_pk, wk_nonce) = generate_ephemeral_x25519()?;
        let ts = Utc::now().timestamp();
        let os_str = std::env::consts::OS;
        let arch_str = std::env::consts::ARCH;
        let ver_str = env!("CARGO_PKG_VERSION");
        let auth_tag = auth.signing_tag();
        let meta = WorkerInitMeta {
            protocol: CLUSTER_PROTOCOL_VERSION,
            node_id: &local_node_id,
            alias: &local_alias,
            os: os_str,
            arch: arch_str,
            version: ver_str,
            auth_binding: &auth_tag,
        };
        let (sig, wk_init_payload) =
            sign_worker_init(&self.identity, &meta, &wk_eph_pk, &wk_nonce, ts);
        let hello = WorkerHelloWire {
            protocol: CLUSTER_PROTOCOL_VERSION.to_string(),
            node_id: local_node_id,
            alias: local_alias,
            os: os_str.to_string(),
            arch: arch_str.to_string(),
            version: ver_str.to_string(),
            worker_pubkey_b64: self.identity.pubkey_b64().to_string(),
            worker_eph_b64: URL_SAFE_NO_PAD.encode(wk_eph_pk),
            worker_nonce_b64: URL_SAFE_NO_PAD.encode(wk_nonce),
            timestamp_unix: ts,
            auth,
            signature_b64: sig,
        };

        ws_stream
            .send(TungMessage::Text(serde_json::to_string(&hello)?.into()))
            .await?;

        let raw_resp = tokio::time::timeout(HANDSHAKE_IO_TIMEOUT, ws_stream.next())
            .await
            .context("Gateway handshake response timed out")?
            .ok_or_else(|| anyhow!("Gateway closed socket during handshake"))??;

        let resp_text = match raw_resp {
            TungMessage::Text(t) => t.to_string(),
            TungMessage::Binary(b) => String::from_utf8(b.to_vec())?,
            _ => bail!("Unexpected frame from Gateway during handshake"),
        };
        let gw_hello: GatewayHelloWire = serde_json::from_str(&resp_text)?;
        if !gw_hello.ok {
            bail!(
                "{}",
                gw_hello
                    .error
                    .unwrap_or_else(|| "Gateway rejected handshake".to_string())
            );
        }

        // Verify pinned Gateway Ed25519 public key & full transcript signature (MITM defense!)
        let (gw_eph_pk, transcript) = verify_gateway_resp(
            &upstream.gateway_pubkey_b64,
            &gw_hello.gw_pubkey_b64,
            &gw_hello.gateway_alias,
            &gw_hello.gw_eph_b64,
            &gw_hello.gw_nonce_b64,
            &wk_init_payload,
            &gw_hello.signature_b64,
        )?;

        let (mut send_cipher, mut recv_cipher, derived_sas) =
            derive_tunnel_ciphers(wk_eph_sk, &gw_eph_pk, &transcript, true)?;

        // Immediately transmit initial `WorkspacesManifest` encrypted under ChaCha20-Poly1305!
        let init_manifest_bytes = serde_json::to_vec(&TunnelFrame::WorkspacesManifest {
            workspaces: exposed_ws.clone(),
        })?;
        ws_stream
            .send(TungMessage::Binary(
                send_cipher.seal(&init_manifest_bytes)?.into(),
            ))
            .await?;

        // Consume initial pairing decision frame (`PairPending` -> `PairApproved`, or direct `PairApproved`)
        let (assigned_node_id, gw_alias, initial_ceiling, initial_is_manager) = loop {
            let msg = tokio::time::timeout(AIRLOCK_DECISION_TIMEOUT, ws_stream.next())
                .await
                .context("Timed out waiting for Gateway SAS Airlock approval")?
                .ok_or_else(|| anyhow!("Gateway closed socket during pairing"))??;
            let TungMessage::Binary(cipher_bytes) = msg else {
                continue;
            };
            let plain = recv_cipher.open(&cipher_bytes)?;
            match serde_json::from_slice::<TunnelFrame>(&plain)? {
                TunnelFrame::PairPending { sas_code, .. } => {
                    if sas_code != derived_sas {
                        bail!("Cryptographic SAS mismatch during pairing — aborting!");
                    }
                    self.set_upstream_status(
                        &upstream.id,
                        UpstreamPhase::WaitingSasApproval { sas_code },
                        None,
                    );
                }
                TunnelFrame::PairApproved {
                    assigned_node_id,
                    gateway_alias,
                    max_ceiling,
                    is_manager,
                } => {
                    break (assigned_node_id, gateway_alias, max_ceiling, is_manager);
                }
                TunnelFrame::PairRejected { reason } => {
                    bail!("Pairing rejected by Gateway: {reason}");
                }
                _ => {}
            }
        };

        // Clear one-time enrollment token now that our static Ed25519 key is trusted!
        {
            let mut cfg = self.config.write().expect("cluster config lock");
            if let Some(u) = cfg
                .cluster
                .upstreams
                .iter_mut()
                .find(|u| u.id == upstream.id)
                && u.enrollment_token.take().is_some()
            {
                self.routing_config_dirty.store(true, Ordering::Release);
            }
        }
        self.promote_working_upstream_url(&upstream.id, &ws_url);

        let gw_pubkey_fixed =
            crypto::decode_fixed_32_b64(&upstream.gateway_pubkey_b64, "Gateway Ed25519 key")?;
        let negotiated_ceiling = Arc::new(RwLock::new(initial_ceiling));
        let mut connected_phase = UpstreamPhase::Connected {
            assigned_node_id: assigned_node_id.clone(),
            max_ceiling: initial_ceiling,
            is_manager: initial_is_manager,
        };
        self.set_upstream_status(&upstream.id, connected_phase.clone(), None);

        let (reply_tx, mut reply_rx) = mpsc::channel::<TunnelFrame>(128);
        let pending_admin_rpcs: Arc<Mutex<HashMap<String, oneshot::Sender<TunnelFrame>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let pending_tool_rpcs: Arc<Mutex<HashMap<String, oneshot::Sender<TunnelFrame>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        self.peer_admin_handles
            .write()
            .expect("peer admin handles lock")
            .insert(
                upstream.id.clone(),
                PeerAdminHandle {
                    gw_pubkey: gw_pubkey_fixed,
                    frame_tx: reply_tx.clone(),
                    pending_rpcs: pending_admin_rpcs.clone(),
                    tool_rpcs: pending_tool_rpcs.clone(),
                },
            );
        let initial_mgmt_snapshot = self.build_local_hub_management_snapshot();
        let _ = reply_tx.try_send(TunnelFrame::ManagementStateSync {
            state: Box::new(initial_mgmt_snapshot.clone()),
        });
        let mut last_pushed_mgmt_snapshot = initial_mgmt_snapshot;
        let mut notify_rx = self.subscribe();
        let mut hb_ticker = tokio::time::interval(hb_interval);
        hb_ticker.tick().await;
        let mut ping_seq = 1u64;
        let mut last_pushed_manifest = exposed_ws;
        let mut last_rtt_opt: Option<u64> = None;

        // Immediate initial ping
        let _ = reply_tx.try_send(TunnelFrame::Ping {
            seq: 0,
            sent_epoch_ms: self.now_epoch_ms(),
        });

        loop {
            tokio::select! {
                _ = hb_ticker.tick() => {
                    if upstream.auto_mesh
                        && self.identity.pubkey_b64() > upstream.gateway_pubkey_b64.as_str()
                        && self.has_active_inbound_tunnel_from_pubkey(&upstream.gateway_pubkey_b64)
                        && pending_admin_rpcs.lock().expect("pending admin rpcs lock").is_empty()
                        && pending_tool_rpcs.lock().expect("pending tool rpcs lock").is_empty()
                    {
                        return Ok(());
                    }
                    let _ = reply_tx.try_send(TunnelFrame::Ping {
                        seq: ping_seq,
                        sent_epoch_ms: self.now_epoch_ms(),
                    });
                    ping_seq = ping_seq.wrapping_add(1);
                }
                Ok(()) = notify_rx.recv() => {
                    let expose_filter = {
                        let cfg = self.config.read().expect("cluster config lock");
                        cfg.cluster
                            .upstreams
                            .iter()
                            .find(|u| u.id == upstream.id)
                            .map(|u| u.expose_workspaces.clone())
                            .unwrap_or_default()
                    };
                    let current_manifest = self.build_exposed_workspaces_for(&expose_filter);
                    if current_manifest != last_pushed_manifest {
                        last_pushed_manifest = current_manifest.clone();
                        let _ = reply_tx.try_send(TunnelFrame::WorkspacesManifest {
                            workspaces: current_manifest,
                        });
                    }
                    self.peer_admin_handles
                        .write()
                        .expect("peer admin handles lock")
                        .insert(
                            upstream.id.clone(),
                            PeerAdminHandle {
                                gw_pubkey: gw_pubkey_fixed,
                                frame_tx: reply_tx.clone(),
                                pending_rpcs: pending_admin_rpcs.clone(),
                                tool_rpcs: pending_tool_rpcs.clone(),
                            },
                        );
                    let next_mgmt = self.build_local_hub_management_snapshot();
                    if !mgmt_snapshot_semantically_eq(&last_pushed_mgmt_snapshot, &next_mgmt) {
                        last_pushed_mgmt_snapshot = next_mgmt.clone();
                        let _ = reply_tx.try_send(TunnelFrame::ManagementStateSync {
                            state: Box::new(next_mgmt),
                        });
                    }
                }
                Some(out_frame) = reply_rx.recv() => {
                    let plain = serde_json::to_vec(&out_frame)?;
                    let sealed = send_cipher.seal(&plain)?;
                    ws_stream.send(TungMessage::Binary(sealed.into())).await?;
                }
                ws_in = ws_stream.next() => {
                    let Some(Ok(msg)) = ws_in else {
                        bail!("Upstream tunnel closed");
                    };
                    match msg {
                        TungMessage::Binary(cipher_bytes) => {
                            let plain = recv_cipher.open(&cipher_bytes)?;
                            match serde_json::from_slice::<TunnelFrame>(&plain)? {
                                TunnelFrame::Ping { seq, sent_epoch_ms } => {
                                    let _ = reply_tx.try_send(TunnelFrame::Pong { seq, sent_epoch_ms });
                                }
                                TunnelFrame::Pong { sent_epoch_ms, .. } => {
                                    let rtt = self.now_epoch_ms().saturating_sub(sent_epoch_ms);
                                    last_rtt_opt = Some(rtt);
                                    self.set_upstream_status(&upstream.id, connected_phase.clone(), last_rtt_opt);
                                }
                                TunnelFrame::CeilingUpdated {
                                    max_ceiling: next_ceiling,
                                    is_manager: next_is_mgr,
                                } => {
                                    *negotiated_ceiling.write().expect("ceiling lock") = next_ceiling;
                                    self.peer_admin_handles
                                        .write()
                                        .expect("peer admin handles lock")
                                        .insert(
                                            upstream.id.clone(),
                                            PeerAdminHandle {
                                                gw_pubkey: gw_pubkey_fixed,
                                                frame_tx: reply_tx.clone(),
                                                pending_rpcs: pending_admin_rpcs.clone(),
                                                tool_rpcs: pending_tool_rpcs.clone(),
                                            },
                                        );
                                    connected_phase = UpstreamPhase::Connected {
                                        assigned_node_id: assigned_node_id.clone(),
                                        max_ceiling: next_ceiling,
                                        is_manager: next_is_mgr,
                                    };
                                    self.set_upstream_status(&upstream.id, connected_phase.clone(), last_rtt_opt);
                                }
                                TunnelFrame::RemoteAdminRequest {
                                    request_id,
                                    timestamp_unix,
                                    action_json,
                                    signature_b64,
                                } => {
                                    let peer_is_paired = self
                                        .config
                                        .read()
                                        .expect("cluster config lock")
                                        .cluster
                                        .upstreams
                                        .iter()
                                        .any(|peer| peer.id == upstream.id && peer.enabled);
                                    self.handle_inbound_remote_admin_frame(
                                        &upstream.id,
                                        &upstream.gateway_pubkey_b64,
                                        peer_is_paired,
                                        request_id,
                                        timestamp_unix,
                                        action_json,
                                        signature_b64,
                                        &reply_tx,
                                    );
                                }
                                TunnelFrame::ManagementStateSync { mut state } => {
                                    state.upstream_id = upstream.id.clone();
                                    self.store_remote_hub_state(&upstream.id, *state);
                                }
                                resp @ TunnelFrame::RemoteAdminResponse { .. } => {
                                    if let TunnelFrame::RemoteAdminResponse { ref request_id, .. } = resp
                                        && let Some(tx) = pending_admin_rpcs
                                            .lock()
                                            .expect("pending admin rpcs lock")
                                            .remove(request_id)
                                    {
                                        let _ = tx.send(resp);
                                    }
                                }
                                resp @ TunnelFrame::ToolCallResponse { .. } => {
                                    if let TunnelFrame::ToolCallResponse { ref request_id, .. } = resp
                                        && let Some(tx) = pending_tool_rpcs
                                            .lock()
                                            .expect("pending tool rpcs lock")
                                            .remove(request_id)
                                    {
                                        let _ = tx.send(resp);
                                    }
                                }
                                TunnelFrame::Revoke { reason } => {
                                    bail!("Trust revoked by upstream Gateway: {reason}");
                                }
                                TunnelFrame::ToolCallRequest {
                                    request_id,
                                    tool,
                                    mut arguments,
                                    session_id,
                                    client_id,
                                    target_node_id,
                                    visited_node_ids,
                                    hop_ceiling,
                                    task_meta,
                                } => {
                                    let task_meta = task_meta.map(|b| *b);
                                    let caller_ceiling = (*negotiated_ceiling
                                        .read()
                                        .expect("ceiling lock"))
                                    .min(self.effective_ceiling_for_peer_route(&upstream.id));
                                    let accumulated_ceiling =
                                        hop_ceiling.map_or(caller_ceiling, |c| c.min(caller_ceiling));
                                    let local_node_id = self.local_node_identifiers().0;
                                    let is_local_target = target_node_id
                                        .as_deref()
                                        .is_none_or(|target| self.matches_local_node(target));
                                    if !is_local_target {
                                        let target = target_node_id.unwrap_or_default();
                                        let mut visited = visited_node_ids;
                                        visited.push(local_node_id);
                                        let tx = reply_tx.clone();
                                        if visited.iter().any(|id| id.eq_ignore_ascii_case(&target)) {
                                            let response = TunnelFrame::ToolCallResponse {
                                                request_id,
                                                output: ToolOutput::error("Error: Routing loop detected"),
                                                audit_status: "error".to_string(),
                                                audit_error: Some("Routing loop detected".to_string()),
                                                workspace_alias: None,
                                                exec_ms: 0,
                                            };
                                            let _ = tx.send(response).await;
                                            continue;
                                        }
                                        if !tool_allowed_by_security_ceiling(&tool, accumulated_ceiling) {
                                            let msg = format!(
                                                "Relay sovereignty denied: tool '{tool}' exceeds peer ceiling '{accumulated_ceiling:?}'"
                                            );
                                            let response = TunnelFrame::ToolCallResponse {
                                                request_id,
                                                output: ToolOutput::error(format!("Error: {msg}")),
                                                audit_status: "denied".to_string(),
                                                audit_error: Some(msg),
                                                workspace_alias: None,
                                                exec_ms: 0,
                                            };
                                            let _ = tx.send(response).await;
                                            continue;
                                        }
                                        let cluster = self.clone();
                                        let exclude_route = upstream.id.clone();
                                        let timeout = Duration::from_secs(
                                            self.config_snapshot()
                                                .tools
                                                .max_command_timeout_secs
                                                .saturating_add(15),
                                        );
                                        tokio::spawn(async move {
                                            let response = match cluster
                                                .call_remote_tool_routed(
                                                    &target,
                                                    &tool,
                                                    arguments,
                                                    session_id.as_deref(),
                                                    client_id.as_deref(),
                                                    timeout,
                                                    visited,
                                                    Some(&exclude_route),
                                                    Some(accumulated_ceiling),
                                                    task_meta,
                                                )
                                                .await
                                            {
                                                Ok((outcome, _)) => TunnelFrame::ToolCallResponse {
                                                    request_id,
                                                    output: outcome.output,
                                                    audit_status: outcome.audit_status.to_string(),
                                                    audit_error: outcome.audit_error,
                                                    workspace_alias: outcome.workspace_alias,
                                                    exec_ms: 0,
                                                },
                                                Err(err) => TunnelFrame::ToolCallResponse {
                                                    request_id,
                                                    output: ToolOutput::error(format!("Error: {err}")),
                                                    audit_status: "error".to_string(),
                                                    audit_error: Some(err.to_string()),
                                                    workspace_alias: None,
                                                    exec_ms: 0,
                                                },
                                            };
                                            let _ = tx.send(response).await;
                                        });
                                        continue;
                                    }
                                    let reg = self.local_registry.clone();
                                    let audit = self.local_audit.clone();
                                    let tx = reply_tx.clone();
                                    let gw_tag = match client_id {
                                        Some(ref c) if !c.is_empty() => format!("{c}@gw:{gw_alias}"),
                                        _ => format!("gw:{gw_alias}"),
                                    };
                                    let cur_ceiling = *negotiated_ceiling.read().expect("ceiling lock");
                                    let (profiles, expose_filter, cfg_snapshot) = {
                                        let cfg = self.config.read().expect("cluster config lock");
                                        let filter = cfg
                                            .cluster
                                            .upstreams
                                            .iter()
                                            .find(|u| u.id == upstream.id)
                                            .map(|u| u.expose_workspaces.clone())
                                            .unwrap_or_default();
                                        (
                                            if cfg.server.expose_local_workspaces {
                                                cfg.effective_workspaces()
                                            } else {
                                                Vec::new()
                                            },
                                            filter,
                                            cfg.clone(),
                                        )
                                    };

                                    tokio::spawn(async move {
                                        let started = Instant::now();

                                        // 1. Block session/discovery control tools over worker tunnel
                                        if matches!(
                                            tool.as_str(),
                                            "list_nodes"
                                                | "list_workspaces"
                                                | "select_workspace"
                                                | "start_task"
                                                | "list_tasks"
                                                | "finish_task"
                                        ) {
                                            let msg = format!(
                                                "Worker sovereignty denied: session control tool '{tool}' cannot be executed over worker tunnel"
                                            );
                                            let audit_args = audit.prepare_arguments(&arguments);
                                            audit
                                                .record_compacted_with_node_and_task(
                                                    session_id.as_deref(),
                                                    Some(&gw_tag),
                                                    Some("local"),
                                                    None,
                                                    task_meta.as_ref(),
                                                    &tool,
                                                    audit_args,
                                                    "denied",
                                                    0,
                                                    Some(&msg),
                                                )
                                                .await;
                                            let _ = tx
                                                .send(TunnelFrame::ToolCallResponse {
                                                    request_id,
                                                    output: ToolOutput::error(format!("Error: {msg}")),
                                                    audit_status: "denied".to_string(),
                                                    audit_error: Some(msg),
                                                    workspace_alias: None,
                                                    exec_ms: 0,
                                                })
                                                .await;
                                            return;
                                        }

                                        // 2. Resolve target local workspace & enforce symmetric `expose_workspaces` (by ID or alias!)
                                        let req_ws = arguments
                                            .get("workspace")
                                            .and_then(Value::as_str)
                                            .map(str::trim)
                                            .unwrap_or("")
                                            .to_string();

                                        let resolved_ws: std::result::Result<&WorkspaceProfile, (&'static str, String)> =
                                            if !req_ws.is_empty() {
                                                match profiles.iter().find(|w| {
                                                    w.id.eq_ignore_ascii_case(&req_ws)
                                                        || w.alias.eq_ignore_ascii_case(&req_ws)
                                                        || w.path.display().to_string() == req_ws
                                                }) {
                                                    Some(ws) if is_workspace_profile_exposed(ws, &expose_filter) => Ok(ws),
                                                    Some(_) => Err((
                                                        "denied",
                                                        format!(
                                                            "Worker sovereignty denied: workspace '{req_ws}' is not exposed to upstream Gateway"
                                                        ),
                                                    )),
                                                    None => Err((
                                                        "error",
                                                        format!("Unknown workspace '{req_ws}' on worker node"),
                                                    )),
                                                }
                                            } else {
                                                let exposed_only: Vec<&WorkspaceProfile> = profiles
                                                    .iter()
                                                    .filter(|w| is_workspace_profile_exposed(w, &expose_filter))
                                                    .collect();
                                                if exposed_only.len() == 1 {
                                                    Ok(exposed_only[0])
                                                } else {
                                                    Err((
                                                        "denied",
                                                        "Worker sovereignty denied: explicit exposed `workspace` is required".to_string(),
                                                    ))
                                                }
                                            };

                                        let target_ws = match resolved_ws {
                                            Ok(ws) => ws,
                                            Err((status, msg)) => {
                                                let audit_args = audit.prepare_arguments(&arguments);
                                                audit
                                                    .record_compacted_with_node_and_task(
                                                        session_id.as_deref(),
                                                        Some(&gw_tag),
                                                        Some("local"),
                                                        None,
                                                        task_meta.as_ref(),
                                                        &tool,
                                                        audit_args,
                                                        status,
                                                        0,
                                                        Some(&msg),
                                                    )
                                                    .await;
                                                let _ = tx
                                                    .send(TunnelFrame::ToolCallResponse {
                                                        request_id,
                                                        output: ToolOutput::error(format!("Error: {msg}")),
                                                        audit_status: status.to_string(),
                                                        audit_error: Some(msg),
                                                        workspace_alias: None,
                                                        exec_ms: 0,
                                                    })
                                                    .await;
                                                return;
                                            }
                                        };

                                        // 3. Enforce local `client_workspaces` + `min(accumulated_ceiling, target_ws.mode)` on Worker!
                                        if let Some(cid) = client_id
                                            .as_deref()
                                            .map(str::trim)
                                            .filter(|s| !s.is_empty())
                                            && let Some(rules) = cfg_snapshot
                                                .client_workspaces
                                                .get(cid)
                                                .filter(|v| !v.is_empty())
                                            && !crate::config::client_rules_allow_workspace(
                                                rules,
                                                true,
                                                &cfg_snapshot.cluster.node_id,
                                                &cfg_snapshot.cluster.node_alias,
                                                "local",
                                                &cfg_snapshot.cluster.node_alias,
                                                &target_ws.id,
                                                &target_ws.alias,
                                            )
                                        {
                                            let msg = format!(
                                                "Worker sovereignty denied: client '{cid}' is not authorized for workspace '{}'",
                                                target_ws.alias
                                            );
                                            let audit_args = audit.prepare_arguments(&arguments);
                                            audit
                                                .record_compacted_with_node_and_task(
                                                    session_id.as_deref(),
                                                    Some(&gw_tag),
                                                    Some("local"),
                                                    None,
                                                    task_meta.as_ref(),
                                                    &tool,
                                                    audit_args,
                                                    "denied",
                                                    0,
                                                    Some(&msg),
                                                )
                                                .await;
                                            let _ = tx
                                                .send(TunnelFrame::ToolCallResponse {
                                                    request_id,
                                                    output: ToolOutput::error(format!("Error: {msg}")),
                                                    audit_status: "denied".to_string(),
                                                    audit_error: Some(msg),
                                                    workspace_alias: Some(target_ws.alias.clone()),
                                                    exec_ms: 0,
                                                })
                                                .await;
                                            return;
                                        }
                                        let _ = cur_ceiling;
                                        if tool == crate::tools::tasks::INTERNAL_PROBE_DIRTY_TOOL {
                                            let response = match reg
                                                .probe_local_workspace_dirty(&target_ws.id, &arguments)
                                                .await
                                            {
                                                Ok(output) => TunnelFrame::ToolCallResponse {
                                                    request_id,
                                                    output,
                                                    audit_status: "ok".to_string(),
                                                    audit_error: None,
                                                    workspace_alias: Some(target_ws.alias.clone()),
                                                    exec_ms: started.elapsed().as_millis() as u64,
                                                },
                                                Err(err) => {
                                                    let msg = err.to_string();
                                                    TunnelFrame::ToolCallResponse {
                                                        request_id,
                                                        output: ToolOutput::error(format!("Error: {msg}")),
                                                        audit_status: "error".to_string(),
                                                        audit_error: Some(msg),
                                                        workspace_alias: Some(target_ws.alias.clone()),
                                                        exec_ms: started.elapsed().as_millis() as u64,
                                                    }
                                                }
                                            };
                                            let _ = tx.send(response).await;
                                            return;
                                        }
                                        let effective_mode = target_ws.mode.min(accumulated_ceiling);
                                        let allowed_tools = cfg_snapshot
                                            .effective_enabled_tools_for_mode(effective_mode);
                                        if !allowed_tools.iter().any(|t| t == &tool) {
                                            let msg = format!(
                                                "Worker sovereignty denied: tool '{tool}' is not permitted in workspace '{}' under effective mode '{:?}'",
                                                target_ws.alias, effective_mode
                                            );
                                            let audit_args = audit.prepare_arguments(&arguments);
                                            audit
                                                .record_compacted_with_node_and_task(
                                                    session_id.as_deref(),
                                                    Some(&gw_tag),
                                                    Some("local"),
                                                    None,
                                                    task_meta.as_ref(),
                                                    &tool,
                                                    audit_args,
                                                    "denied",
                                                    0,
                                                    Some(&msg),
                                                )
                                                .await;
                                            let _ = tx
                                                .send(TunnelFrame::ToolCallResponse {
                                                    request_id,
                                                    output: ToolOutput::error(format!("Error: {msg}")),
                                                    audit_status: "denied".to_string(),
                                                    audit_error: Some(msg),
                                                    workspace_alias: Some(target_ws.alias.clone()),
                                                    exec_ms: 0,
                                                })
                                                .await;
                                            return;
                                        }

                                        // 4. Pin canonical `workspace.id` and execute statelessly (`session_id: None`)
                                        if let Value::Object(ref mut m) = arguments {
                                            m.remove("node");
                                            m.insert(
                                                "workspace".to_string(),
                                                Value::String(target_ws.id.clone()),
                                            );
                                        }

                                        let mut audit_args = audit.prepare_arguments(&arguments);
                                        let worker_subpath =
                                            task_meta.as_ref().and_then(|m| m.subpath.clone());
                                        match reg
                                            .call_local_only_with_subpath(
                                                &tool,
                                                arguments,
                                                None,
                                                None,
                                                worker_subpath.as_deref(),
                                            )
                                            .await
                                        {
                                            Ok(outcome) => {
                                                let exec_ms = started.elapsed().as_millis();
                                                if let Some(ref ws_alias) = outcome.workspace_alias
                                                    && let Value::Object(ref mut m) = audit_args
                                                {
                                                    m.insert(
                                                        "workspace".to_string(),
                                                        Value::String(ws_alias.clone()),
                                                    );
                                                }
                                                audit
                                                    .record_compacted_with_node_and_task(
                                                        session_id.as_deref(),
                                                        Some(&gw_tag),
                                                        Some("local"),
                                                        None,
                                                        task_meta.as_ref(),
                                                        &tool,
                                                        audit_args,
                                                        outcome.audit_status,
                                                        exec_ms,
                                                        outcome.audit_error.as_deref(),
                                                    )
                                                    .await;
                                                let _ = tx
                                                    .send(TunnelFrame::ToolCallResponse {
                                                        request_id,
                                                        output: outcome.output,
                                                        audit_status: outcome.audit_status.to_string(),
                                                        audit_error: outcome.audit_error,
                                                        workspace_alias: outcome.workspace_alias,
                                                        exec_ms: exec_ms as u64,
                                                    })
                                                    .await;
                                            }
                                            Err(err) => {
                                                let exec_ms = started.elapsed().as_millis();
                                                let msg = err.to_string();
                                                audit
                                                    .record_compacted_with_node_and_task(
                                                        session_id.as_deref(),
                                                        Some(&gw_tag),
                                                        Some("local"),
                                                        None,
                                                        task_meta.as_ref(),
                                                        &tool,
                                                        audit_args,
                                                        "internal_error",
                                                        exec_ms,
                                                        Some(&msg),
                                                    )
                                                    .await;
                                                let _ = tx
                                                    .send(TunnelFrame::ToolCallResponse {
                                                        request_id,
                                                        output: ToolOutput::error(format!("Error: {msg}")),
                                                        audit_status: "internal_error".to_string(),
                                                        audit_error: Some(msg),
                                                        workspace_alias: None,
                                                        exec_ms: exec_ms as u64,
                                                    })
                                                    .await;
                                            }
                                        }
                                    });
                                }
                                _ => {}
                            }
                        }
                        TungMessage::Close(_) => bail!("Gateway closed tunnel"),
                        _ => {}
                    }
                }
            }
        }
    }
}

// =========================================================================
// Axum HTTP / WebSocket Route Handlers & Unified CIDR / Local-Admin Guards
// =========================================================================

pub async fn cluster_cidr_guard_middleware(
    State(cluster): State<Arc<ClusterManager>>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    let remote_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip());
    if !cluster.is_peer_ip_allowed(remote_ip) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "cluster_ip_not_allowed_by_cidr" })),
        )
            .into_response();
    }
    next.run(req).await
}

pub async fn cluster_tunnel_ws_handler(
    State(cluster): State<Arc<ClusterManager>>,
    req: axum::extract::Request,
) -> Response {
    let (mut parts, _body) = req.into_parts();
    let conn_addr = parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| *addr);
    let remote_ip = conn_addr.map(|a| a.ip());
    if !cluster.is_peer_ip_allowed(remote_ip) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "cluster_ip_not_allowed_by_cidr" })),
        )
            .into_response();
    }
    let ws = match WebSocketUpgrade::from_request_parts(&mut parts, &cluster).await {
        Ok(ws) => ws,
        Err(rejection) => return rejection.into_response(),
    };
    let remote_str = conn_addr
        .map(|a| a.to_string())
        .unwrap_or_else(|| "tunnel-peer".to_string());
    ws.max_message_size(16 * 1024 * 1024)
        .on_upgrade(move |socket| cluster.handle_inbound_ws(socket, remote_str, remote_ip))
}

pub async fn cluster_lan_knock_handler(
    State(cluster): State<Arc<ClusterManager>>,
    headers: HeaderMap,
    req: axum::extract::Request,
) -> Response {
    let allowed = {
        let cfg = cluster.config.read().expect("cluster config lock");
        cfg.cluster.enabled && cfg.cluster.lan_discovery
    };
    if !allowed {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "lan_discovery_disabled" })),
        )
            .into_response();
    }

    // 1. Block any request forwarded through a reverse proxy / Cloudflare Tunnel
    if has_reverse_proxy_headers(&headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "lan_knock_rejects_proxied_requests" })),
        )
            .into_response();
    }

    // 2. Enforce direct local LAN / loopback TCP origin + pre-compiled CIDR whitelist
    let Some(ConnectInfo(peer_sock)) = req.extensions().get::<ConnectInfo<SocketAddr>>().copied()
    else {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "lan_knock_requires_direct_lan_socket" })),
        )
            .into_response();
    };
    if !is_private_lan_or_loopback_ip(peer_sock.ip())
        || !cluster.is_peer_ip_allowed(Some(peer_sock.ip()))
    {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "lan_knock_forbidden_outside_local_network" })),
        )
            .into_response();
    }

    let Ok(body_bytes) = axum::body::to_bytes(req.into_body(), 16 * 1024).await else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid_lan_knock_body" })),
        )
            .into_response();
    };
    let Ok(knock) = serde_json::from_slice::<LanKnockRequest>(&body_bytes) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "malformed_lan_knock_json" })),
        )
            .into_response();
    };

    // 3. Queue into Incoming LAN Knock Airlock (never auto-connects or writes waldo.toml without local user consent!)
    match cluster.enqueue_lan_knock(peer_sock.ip(), &knock) {
        Ok(knock_id) => (
            StatusCode::ACCEPTED,
            Json(json!({
                "accepted": true,
                "knock_id": knock_id,
                "requires_local_approval": true,
            })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

// =========================================================================
// Loopback-Only `0600`-Authenticated Local CLI Admin Handlers
// =========================================================================

fn verify_local_admin_auth(
    cluster: &ClusterManager,
    headers: &HeaderMap,
    conn_opt: Option<SocketAddr>,
) -> std::result::Result<(), (StatusCode, &'static str)> {
    if has_reverse_proxy_headers(headers) {
        return Err((
            StatusCode::FORBIDDEN,
            "local_admin_rejects_proxied_requests",
        ));
    }
    let Some(sock) = conn_opt else {
        return Err((
            StatusCode::FORBIDDEN,
            "local_admin_requires_loopback_socket",
        ));
    };
    if !crate::config::is_local_host_interface_ip(sock.ip()) {
        return Err((StatusCode::FORBIDDEN, "local_admin_loopback_only"));
    }
    let Some(auth_val) = headers.get("authorization").and_then(|v| v.to_str().ok()) else {
        return Err((StatusCode::UNAUTHORIZED, "missing_local_admin_token"));
    };
    let Some(token) = auth_val.trim().strip_prefix("Bearer ").map(str::trim) else {
        return Err((StatusCode::UNAUTHORIZED, "invalid_authorization_scheme"));
    };
    if !constant_time_eq_bytes(
        token.as_bytes(),
        cluster.identity().local_admin_token().as_bytes(),
    ) {
        return Err((StatusCode::UNAUTHORIZED, "invalid_local_admin_token"));
    }
    Ok(())
}

async fn parse_authed_local_admin_json<T: DeserializeOwned>(
    cluster: &ClusterManager,
    headers: &HeaderMap,
    req: axum::extract::Request,
) -> std::result::Result<T, Response> {
    let conn = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(a)| *a);
    if let Err((code, msg)) = verify_local_admin_auth(cluster, headers, conn) {
        return Err((code, Json(json!({ "error": msg }))).into_response());
    }
    let bytes = axum::body::to_bytes(req.into_body(), 16 * 1024)
        .await
        .map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid_body" })),
            )
                .into_response()
        })?;
    serde_json::from_slice::<T>(&bytes).map_err(|_| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "malformed_json" })),
        )
            .into_response()
    })
}

pub async fn cluster_local_admin_status_handler(
    State(cluster): State<Arc<ClusterManager>>,
    headers: HeaderMap,
    req: axum::extract::Request,
) -> Response {
    let conn = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(a)| *a);
    if let Err((code, msg)) = verify_local_admin_auth(&cluster, &headers, conn) {
        return (code, Json(json!({ "error": msg }))).into_response();
    }
    let snap = cluster.snapshot();
    let local_hub = cluster.build_local_hub_management_snapshot();
    (
        StatusCode::OK,
        Json(json!({
            "local_node_id": snap.local_node_id,
            "local_node_alias": snap.local_node_alias,
            "local_pubkey_fp": snap.local_pubkey_fp,
            "mcp_enabled": snap.mcp_http_enabled || snap.mcp_stdio_enabled,
            "mcp_http_enabled": snap.mcp_http_enabled,
            "mcp_stdio_enabled": snap.mcp_stdio_enabled,
            "management_enabled": snap.management_enabled,
            "expose_local_workspaces": snap.expose_local_workspaces,
            "active_invite": snap.active_invite,
            "pending_airlocks": snap.pending_airlocks,
            "pending_lan_knocks": snap.pending_lan_knocks,
            "peers": snap.peers,
            "workers": snap.workers,
            "upstreams": snap.upstreams,
            "managed_hubs": snap.managed_hubs,
            "oauth_enabled": local_hub.oauth_enabled,
            "pending_oauth_consents": local_hub.pending_oauth_consents,
            "oauth_clients": local_hub.oauth_clients,
        })),
    )
        .into_response()
}

pub async fn cluster_local_admin_stdio_mcp_post_handler(
    State(cluster): State<Arc<ClusterManager>>,
    headers: HeaderMap,
    req: axum::extract::Request,
) -> Response {
    let conn = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(a)| *a);
    if let Err((code, msg)) = verify_local_admin_auth(&cluster, &headers, conn) {
        return (code, Json(json!({ "error": msg }))).into_response();
    }
    let session_id = headers
        .get("x-waldo-stdio-session")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .unwrap_or("stdio")
        .to_string();

    let bytes =
        match axum::body::to_bytes(req.into_body(), crate::mcp::http::MAX_MCP_BODY_BYTES).await {
            Ok(b) => b,
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(crate::mcp::JsonRpcResponse::err(
                        Value::Null,
                        -32600,
                        "Invalid Request: body exceeded maximum size",
                    )),
                )
                    .into_response();
            }
        };

    let rpc_req: crate::mcp::JsonRpcRequest = match serde_json::from_slice(&bytes) {
        Ok(r) => r,
        Err(err) => {
            return (
                StatusCode::OK,
                Json(crate::mcp::JsonRpcResponse::err(
                    Value::Null,
                    -32700,
                    format!("Parse error: {err}"),
                )),
            )
                .into_response();
        }
    };

    if !cluster.mcp_stdio_enabled() {
        return match rpc_req.id {
            Some(id) => (
                StatusCode::OK,
                Json(crate::mcp::JsonRpcResponse::err(
                    id,
                    -32000,
                    crate::mcp::stdio::STDIO_DISABLED_MESSAGE,
                )),
            )
                .into_response(),
            None => StatusCode::NO_CONTENT.into_response(),
        };
    }

    let dispatcher = cluster.dispatcher().unwrap_or_else(|| {
        let d = Arc::new(crate::mcp::McpDispatcher::new(
            cluster.local_registry.clone(),
            cluster.local_audit.clone(),
        ));
        d.set_mcp_http_enabled(cluster.mcp_http_enabled());
        d.set_mcp_stdio_enabled(cluster.mcp_stdio_enabled());
        d
    });

    match dispatcher.handle_request(rpc_req, Some(&session_id)).await {
        Some(resp) => (StatusCode::OK, Json(resp)).into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    }
}

pub async fn cluster_local_admin_stdio_mcp_delete_handler(
    State(cluster): State<Arc<ClusterManager>>,
    headers: HeaderMap,
    req: axum::extract::Request,
) -> Response {
    let conn = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(a)| *a);
    if let Err((code, msg)) = verify_local_admin_auth(&cluster, &headers, conn) {
        return (code, Json(json!({ "error": msg }))).into_response();
    }
    if let Some(session_id) = headers
        .get("x-waldo-stdio-session")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 128)
    {
        if let Some(dispatcher) = cluster.dispatcher() {
            dispatcher.clear_session(session_id);
        } else {
            cluster.local_registry.clear_session(session_id);
        }
    }
    StatusCode::NO_CONTENT.into_response()
}

pub async fn cluster_local_admin_invite_handler(
    State(cluster): State<Arc<ClusterManager>>,
    headers: HeaderMap,
    req: axum::extract::Request,
) -> Response {
    let payload: LocalAdminInviteRequest =
        match parse_authed_local_admin_json(&cluster, &headers, req).await {
            Ok(p) => p,
            Err(resp) => return resp,
        };
    let pre_ceiling = if payload.pre_approve {
        Some(
            payload
                .pre_approved_ceiling
                .unwrap_or(SecurityMode::WorkspaceWrite),
        )
    } else {
        payload.pre_approved_ceiling
    };
    match cluster.mint_enrollment_ticket_with_options(
        payload.ttl_secs,
        payload.gateway_ws_url.as_deref(),
        pre_ceiling,
        payload.grant_management,
    ) {
        Ok(invite) => (StatusCode::OK, Json(json!(invite))).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

pub async fn cluster_local_admin_airlock_handler(
    State(cluster): State<Arc<ClusterManager>>,
    headers: HeaderMap,
    req: axum::extract::Request,
) -> Response {
    let payload: LocalAdminAirlockDecisionRequest =
        match parse_authed_local_admin_json(&cluster, &headers, req).await {
            Ok(p) => p,
            Err(resp) => return resp,
        };
    if payload.approve {
        let ceiling = payload.max_ceiling.unwrap_or(SecurityMode::WorkspaceWrite);
        match cluster.approve_pending_airlock_with_role(
            &payload.target,
            ceiling,
            payload.grant_management,
        ) {
            Ok(alias) => (
                StatusCode::OK,
                Json(json!({
                    "approved": true,
                    "alias": alias,
                    "ceiling": ceiling,
                    "grant_management": payload.grant_management,
                })),
            )
                .into_response(),
            Err(err) => (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response(),
        }
    } else if cluster.reject_pending_airlock(&payload.target) {
        (StatusCode::OK, Json(json!({ "rejected": true }))).into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Pending node pairing request not found or expired" })),
        )
            .into_response()
    }
}

pub async fn cluster_local_admin_oauth_decision_handler(
    State(cluster): State<Arc<ClusterManager>>,
    headers: HeaderMap,
    req: axum::extract::Request,
) -> Response {
    let payload: LocalAdminOAuthDecisionRequest =
        match parse_authed_local_admin_json(&cluster, &headers, req).await {
            Ok(p) => p,
            Err(resp) => return resp,
        };
    let Some(oauth) = cluster.oauth.read().expect("cluster oauth lock").clone() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "OAuth 2.1 is not enabled on this Waldo instance" })),
        )
            .into_response();
    };
    let ok = if payload.approve {
        oauth.approve_pending_consent(&payload.target)
    } else {
        oauth.reject_pending_consent(&payload.target)
    };
    if ok {
        (
            StatusCode::OK,
            Json(json!({ "ok": true, "approved": payload.approve })),
        )
            .into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(
                json!({ "error": "Pending OAuth 2.1 authorization request not found or expired" }),
            ),
        )
            .into_response()
    }
}

pub async fn cluster_local_admin_oauth_revoke_handler(
    State(cluster): State<Arc<ClusterManager>>,
    headers: HeaderMap,
    req: axum::extract::Request,
) -> Response {
    let payload: LocalAdminOAuthRevokeRequest =
        match parse_authed_local_admin_json(&cluster, &headers, req).await {
            Ok(p) => p,
            Err(resp) => return resp,
        };
    let Some(oauth) = cluster.oauth.read().expect("cluster oauth lock").clone() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "OAuth 2.1 is not enabled on this Waldo instance" })),
        )
            .into_response();
    };
    let (a, r) = if payload.all {
        oauth.revoke_all_tokens()
    } else if let Some(ref cid) = payload.client_id {
        oauth.revoke_client_tokens(cid.trim())
    } else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Specify client_id or all=true" })),
        )
            .into_response();
    };
    (
        StatusCode::OK,
        Json(json!({ "revoked_access": a, "revoked_refresh": r })),
    )
        .into_response()
}

pub async fn cluster_local_admin_remote_hub_handler(
    State(cluster): State<Arc<ClusterManager>>,
    headers: HeaderMap,
    req: axum::extract::Request,
) -> Response {
    let payload: LocalAdminRemoteHubCommandRequest =
        match parse_authed_local_admin_json(&cluster, &headers, req).await {
            Ok(p) => p,
            Err(resp) => return resp,
        };
    match cluster
        .send_remote_admin_action_with_audit(&payload.upstream_id, payload.action)
        .await
    {
        Ok((message, invite_uri, invite_gw_url, audit_entries)) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "message": message,
                "invite_uri": invite_uri,
                "invite_gw_url": invite_gw_url,
                "audit_entries": audit_entries,
            })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

pub async fn cluster_local_admin_knock_handler(
    State(cluster): State<Arc<ClusterManager>>,
    headers: HeaderMap,
    req: axum::extract::Request,
) -> Response {
    let payload: LocalAdminKnockDecisionRequest =
        match parse_authed_local_admin_json(&cluster, &headers, req).await {
            Ok(p) => p,
            Err(resp) => return resp,
        };
    if payload.accept {
        match cluster.accept_lan_knock(&payload.knock_id, payload.expose_workspaces) {
            Ok(up) => (
                StatusCode::OK,
                Json(json!({ "accepted": true, "upstream_id": up.id, "alias": up.alias })),
            )
                .into_response(),
            Err(err) => (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response(),
        }
    } else if cluster.dismiss_lan_knock(&payload.knock_id) {
        (StatusCode::OK, Json(json!({ "dismissed": true }))).into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Pending LAN pairing invitation not found or expired" })),
        )
            .into_response()
    }
}

pub async fn cluster_local_admin_revoke_handler(
    State(cluster): State<Arc<ClusterManager>>,
    headers: HeaderMap,
    req: axum::extract::Request,
) -> Response {
    let payload: LocalAdminRevokeRequest =
        match parse_authed_local_admin_json(&cluster, &headers, req).await {
            Ok(p) => p,
            Err(resp) => return resp,
        };
    let target = payload.target.trim();
    let matched_worker_id = cluster
        .export_trusted_workers()
        .into_iter()
        .find(|w| w.node_id.eq_ignore_ascii_case(target) || w.alias.eq_ignore_ascii_case(target))
        .map(|w| w.node_id);
    let mut revoked_any = false;
    if let Some(ref nid) = matched_worker_id {
        revoked_any |= cluster.revoke_worker(nid);
        cluster.local_registry.clear_bindings_for_node(nid);
    }
    let matched_up_id = cluster
        .export_upstreams()
        .into_iter()
        .find(|u| u.id.eq_ignore_ascii_case(target) || u.alias.eq_ignore_ascii_case(target))
        .map(|u| u.id);
    if let Some(ref uid) = matched_up_id {
        revoked_any |= cluster.remove_upstream(uid);
    }
    if revoked_any {
        (StatusCode::OK, Json(json!({ "revoked": true }))).into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("No trusted worker or upstream gateway matching '{target}'") })),
        )
            .into_response()
    }
}

// =========================================================================
// Pure Security & Routing Helpers
// =========================================================================

async fn send_signed_admin_once(
    identity: &Arc<NodeIdentity>,
    handle: &PeerAdminHandle,
    action: &RemoteAdminAction,
) -> Option<(bool, String)> {
    let action_json = serde_json::to_string(action).ok()?;
    let request_id = Uuid::new_v4().to_string();
    let timestamp_unix = Utc::now().timestamp();
    let signature_b64 = sign_remote_admin_cmd(
        identity,
        &handle.gw_pubkey,
        &request_id,
        timestamp_unix,
        &action_json,
    );
    let (resp_tx, resp_rx) = oneshot::channel();
    handle
        .pending_rpcs
        .lock()
        .expect("pending admin rpcs lock")
        .insert(request_id.clone(), resp_tx);

    if handle
        .frame_tx
        .send(TunnelFrame::RemoteAdminRequest {
            request_id: request_id.clone(),
            timestamp_unix,
            action_json,
            signature_b64,
        })
        .await
        .is_err()
    {
        handle
            .pending_rpcs
            .lock()
            .expect("pending admin rpcs lock")
            .remove(&request_id);
        return None;
    }

    match tokio::time::timeout(Duration::from_secs(8), resp_rx).await {
        Ok(Ok(TunnelFrame::RemoteAdminResponse { ok, message, .. })) => Some((ok, message)),
        _ => {
            handle
                .pending_rpcs
                .lock()
                .expect("pending admin rpcs lock")
                .remove(&request_id);
            None
        }
    }
}

fn tool_allowed_by_security_ceiling(tool: &str, ceiling: SecurityMode) -> bool {
    if tool == crate::tools::tasks::INTERNAL_PROBE_DIRTY_TOOL {
        return true;
    }
    match ceiling {
        SecurityMode::ReadOnly => matches!(tool, "read" | "ls" | "find" | "grep"),
        SecurityMode::WorkspaceWrite => {
            matches!(tool, "read" | "ls" | "find" | "grep" | "write" | "edit")
        }
        SecurityMode::Full => {
            matches!(
                tool,
                "read" | "ls" | "find" | "grep" | "write" | "edit" | "bash" | "powershell"
            )
        }
    }
}

async fn send_signed_admin_to_handle(
    identity: Arc<NodeIdentity>,
    handle: PeerAdminHandle,
    action: RemoteAdminAction,
) -> bool {
    send_signed_admin_to_handle_report(identity, handle, action)
        .await
        .0
}

async fn send_signed_admin_to_handle_report(
    identity: Arc<NodeIdentity>,
    handle: PeerAdminHandle,
    action: RemoteAdminAction,
) -> (bool, Option<String>) {
    let Some((ok, message)) = send_signed_admin_once(&identity, &handle, &action).await else {
        return (false, None);
    };
    if ok {
        return (true, None);
    }
    // Seamless mixed-version mesh fallback when talking to an older peer that predates `SyncMeshOAuth` / `SyncMeshPeerRevoke`.
    if message.starts_with("Malformed RemoteAdminAction:") {
        match action {
            RemoteAdminAction::SyncMeshOAuth { sync_op, .. } => {
                let legacy = match sync_op {
                    MeshOAuthSync::UpsertClient {
                        client_id,
                        client_secret,
                    } => Some(RemoteAdminAction::RegisterOAuthClient {
                        client_id,
                        client_secret,
                    }),
                    MeshOAuthSync::RemoveClient { client_id } => {
                        Some(RemoteAdminAction::RemoveOAuthClient { client_id })
                    }
                    MeshOAuthSync::RevokeClientTokens { client_id } => {
                        Some(RemoteAdminAction::RevokeOAuthClientTokens { client_id })
                    }
                    MeshOAuthSync::RevokeAllTokens | MeshOAuthSync::SetClientPolicy { .. } => None,
                };
                if let Some(legacy_action) = legacy {
                    return match send_signed_admin_once(&identity, &handle, &legacy_action).await {
                        Some((true, _)) => (true, None),
                        Some((false, err_msg)) => (false, Some(err_msg)),
                        None => (false, None),
                    };
                }
                return (false, None);
            }
            RemoteAdminAction::SyncMeshPeerRevoke { node_id, .. } => {
                if !node_id.trim().is_empty() {
                    let legacy_action = RemoteAdminAction::RevokeWorker { node_id };
                    let _ = send_signed_admin_once(&identity, &handle, &legacy_action).await;
                }
                return (true, None);
            }
            _ => {}
        }
    }
    (false, Some(message))
}

fn build_unified_peer_mesh(
    local_node_id: &str,
    local_pubkey_fp: &str,
    worker_ceilings: &BTreeMap<String, SecurityMode>,
    workers: &[ManagedWorkerNodeSnapshot],
    upstreams: &[UpstreamGatewaySnapshot],
    all_hub_states: &HashMap<String, RemoteHubManagementSnapshot>,
    active_admin_routes: &HashSet<String>,
) -> Vec<PeerMeshNodeSnapshot> {
    let is_self = |nid: &str, fp: &str| -> bool {
        (!nid.is_empty() && nid.eq_ignore_ascii_case(local_node_id))
            || (!fp.is_empty()
                && !local_pubkey_fp.is_empty()
                && fp.eq_ignore_ascii_case(local_pubkey_fp))
    };

    let mut peers: Vec<PeerMeshNodeSnapshot> = Vec::new();

    // 1. Direct inbound paired peers
    for w in workers {
        if is_self(&w.node_id, &w.pubkey_fp) {
            continue;
        }
        peers.push(PeerMeshNodeSnapshot {
            node_id: w.node_id.clone(),
            alias: w.alias.clone(),
            pubkey_fp: w.pubkey_fp.clone(),
            os: w.os.clone(),
            arch: w.arch.clone(),
            version: w.version.clone(),
            online: w.online,
            phase: if w.online {
                PeerConnectionPhase::Online
            } else {
                PeerConnectionPhase::Offline
            },
            rtt_ms: w.rtt_ms,
            inbound_worker_id: Some(w.node_id.clone()),
            outbound_upstream_id: None,
            admin_route_id: None,
            endpoint_url: None,
            is_relayed: false,
            max_ceiling: w.max_ceiling,
            capabilities: None,
            workspaces: w.workspaces.clone(),
        });
    }

    // 2. Direct outbound peer links (active, handshaking, or disconnected)
    for up in upstreams {
        let hub_opt = all_hub_states.get(&up.id);
        let fp = if !up.gateway_pubkey_fp.is_empty() {
            up.gateway_pubkey_fp.clone()
        } else {
            hub_opt.map(|h| h.hub_pubkey_fp.clone()).unwrap_or_default()
        };
        let hub_nid = hub_opt.map(|h| h.hub_node_id.as_str()).unwrap_or("");
        if is_self(hub_nid, &fp) {
            continue;
        }
        let (up_online, up_phase) = match &up.phase {
            UpstreamPhase::Connected { .. } => (true, PeerConnectionPhase::Online),
            UpstreamPhase::WaitingSasApproval { sas_code } => (
                false,
                PeerConnectionPhase::WaitingSasApproval {
                    sas_code: sas_code.clone(),
                },
            ),
            UpstreamPhase::Connecting => (
                false,
                if up.auto_mesh {
                    PeerConnectionPhase::Offline
                } else {
                    PeerConnectionPhase::Connecting
                },
            ),
            UpstreamPhase::Disconnected { error } => (
                false,
                if up.auto_mesh {
                    PeerConnectionPhase::Offline
                } else {
                    PeerConnectionPhase::Disconnected {
                        error: error.clone(),
                    }
                },
            ),
            UpstreamPhase::Disabled => (false, PeerConnectionPhase::Disabled),
        };

        if let Some(existing) = peers.iter_mut().find(|e| {
            (!fp.is_empty() && e.pubkey_fp.eq_ignore_ascii_case(&fp))
                || (!hub_nid.is_empty() && e.node_id.eq_ignore_ascii_case(hub_nid))
        }) {
            existing.outbound_upstream_id = Some(up.id.clone());
            existing.endpoint_url = Some(up.url.clone());
            if !existing.online && up_online {
                existing.online = true;
                existing.phase = PeerConnectionPhase::Online;
                existing.rtt_ms = up.rtt_ms;
            } else if !existing.online && matches!(existing.phase, PeerConnectionPhase::Offline) {
                existing.phase = up_phase;
            }
            if existing.rtt_ms.is_none() {
                existing.rtt_ms = up.rtt_ms;
            }
        } else {
            let canonical_node_id = hub_opt
                .map(|h| h.hub_node_id.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| up.id.clone());
            let alias = if !up.alias.trim().is_empty() {
                up.alias.clone()
            } else {
                hub_opt
                    .map(|h| h.hub_alias.clone())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| up.id.clone())
            };
            let os = hub_opt
                .map(|h| h.hub_os.as_str())
                .filter(|s| !s.is_empty() && *s != "unknown")
                .map(String::from)
                .or_else(|| {
                    hub_opt
                        .and_then(|h| h.local_workspaces.first())
                        .map(|ws| ws.os.clone())
                })
                .unwrap_or_else(|| "unknown".to_string());
            let arch = hub_opt
                .map(|h| h.hub_arch.as_str())
                .filter(|s| !s.is_empty() && *s != "unknown")
                .map(String::from)
                .unwrap_or_else(|| "unknown".to_string());
            let version = hub_opt
                .map(|h| h.hub_version.as_str())
                .filter(|s| !s.is_empty() && *s != "unknown")
                .map(String::from)
                .unwrap_or_else(|| "unknown".to_string());
            let max_ceiling = worker_ceilings
                .get(&canonical_node_id)
                .copied()
                .unwrap_or(SecurityMode::Full);
            peers.push(PeerMeshNodeSnapshot {
                node_id: canonical_node_id,
                alias,
                pubkey_fp: fp,
                os,
                arch,
                version,
                online: up_online,
                phase: up_phase,
                rtt_ms: up.rtt_ms,
                inbound_worker_id: None,
                outbound_upstream_id: Some(up.id.clone()),
                admin_route_id: None,
                endpoint_url: Some(up.url.clone()),
                is_relayed: false,
                max_ceiling,
                capabilities: None,
                workspaces: hub_opt
                    .map(|h| h.local_workspaces.clone())
                    .unwrap_or_default(),
            });
        }
    }

    // 3. Enrich direct peers with synchronized capabilities, admin route & live workspace state
    let mut route_entries: Vec<(&String, &RemoteHubManagementSnapshot)> =
        all_hub_states.iter().collect();
    route_entries.sort_by_key(|(a, _)| *a);
    for (route_id, hub) in route_entries {
        if is_self(&hub.hub_node_id, &hub.hub_pubkey_fp) {
            continue;
        }
        if let Some(entry) = peers.iter_mut().find(|e| {
            e.inbound_worker_id.as_deref() == Some(route_id.as_str())
                || e.outbound_upstream_id.as_deref() == Some(route_id.as_str())
                || (!hub.hub_pubkey_fp.is_empty()
                    && e.pubkey_fp.eq_ignore_ascii_case(&hub.hub_pubkey_fp))
                || (!hub.hub_node_id.is_empty() && e.node_id.eq_ignore_ascii_case(&hub.hub_node_id))
        }) {
            if entry.inbound_worker_id.is_none() && !hub.hub_node_id.is_empty() {
                entry.node_id = hub.hub_node_id.clone();
                entry.max_ceiling = worker_ceilings
                    .get(&entry.node_id)
                    .copied()
                    .unwrap_or(SecurityMode::Full);
            }
            if entry.pubkey_fp.is_empty() && !hub.hub_pubkey_fp.is_empty() {
                entry.pubkey_fp = hub.hub_pubkey_fp.clone();
            }
            if active_admin_routes.contains(route_id) && entry.admin_route_id.is_none() {
                entry.admin_route_id = Some(route_id.clone());
            }
            entry.capabilities = Some(PeerCapabilitiesSnapshot {
                mcp_http_enabled: hub.effective_mcp_http_enabled(),
                mcp_stdio_enabled: hub.effective_mcp_stdio_enabled(),
                supports_split_mcp: hub.supports_split_mcp(),
                oauth_enabled: hub.oauth_enabled,
                expose_local_workspaces: hub.expose_local_workspaces,
                management_enabled: hub.management_enabled,
                lan_discovery: hub.lan_discovery,
            });
            if entry.os.is_empty() || entry.os == "unknown" {
                if !hub.hub_os.is_empty() && hub.hub_os != "unknown" {
                    entry.os = hub.hub_os.clone();
                } else if let Some(ws0) = hub.local_workspaces.first() {
                    entry.os = ws0.os.clone();
                }
            }
            if (entry.arch.is_empty() || entry.arch == "unknown")
                && !hub.hub_arch.is_empty()
                && hub.hub_arch != "unknown"
            {
                entry.arch = hub.hub_arch.clone();
            }
            if (entry.version.is_empty() || entry.version == "unknown" || entry.version == "-")
                && !hub.hub_version.is_empty()
                && hub.hub_version != "unknown"
            {
                entry.version = hub.hub_version.clone();
            }
            if entry.inbound_worker_id.is_none()
                || (entry.workspaces.is_empty() && hub.expose_local_workspaces)
            {
                entry.workspaces = hub.local_workspaces.clone();
            }
        }
    }

    // 4. Transitive multi-hop peers discovered via synchronized mesh directories (PEX)
    for hub in all_hub_states.values() {
        for peer in &hub.peers {
            if is_self(&peer.node_id, &peer.pubkey_fp) {
                continue;
            }
            if let Some(existing) = peers.iter_mut().find(|e| {
                (!peer.pubkey_fp.is_empty() && e.pubkey_fp.eq_ignore_ascii_case(&peer.pubkey_fp))
                    || e.node_id.eq_ignore_ascii_case(&peer.node_id)
            }) {
                if (existing.os.is_empty() || existing.os == "unknown")
                    && !peer.os.is_empty()
                    && peer.os != "unknown"
                {
                    existing.os = peer.os.clone();
                }
                if (existing.arch.is_empty() || existing.arch == "unknown")
                    && !peer.arch.is_empty()
                    && peer.arch != "unknown"
                {
                    existing.arch = peer.arch.clone();
                }
                if (existing.version.is_empty()
                    || existing.version == "unknown"
                    || existing.version == "-")
                    && !peer.version.is_empty()
                    && peer.version != "unknown"
                {
                    existing.version = peer.version.clone();
                }
                if !existing.online && peer.online {
                    existing.online = true;
                    existing.phase = PeerConnectionPhase::Online;
                    existing.is_relayed = true;
                    if existing.rtt_ms.is_none() {
                        existing.rtt_ms = peer.rtt_ms;
                    }
                    existing.workspaces = peer.workspaces.clone();
                } else if existing.workspaces.is_empty() && !peer.workspaces.is_empty() {
                    existing.workspaces = peer.workspaces.clone();
                }
            } else {
                let max_ceiling = worker_ceilings
                    .get(&peer.node_id)
                    .copied()
                    .map(|c| c.min(peer.max_ceiling))
                    .unwrap_or(peer.max_ceiling);
                peers.push(PeerMeshNodeSnapshot {
                    node_id: peer.node_id.clone(),
                    alias: peer.alias.clone(),
                    pubkey_fp: peer.pubkey_fp.clone(),
                    os: peer.os.clone(),
                    arch: peer.arch.clone(),
                    version: peer.version.clone(),
                    online: peer.online,
                    phase: if peer.online {
                        PeerConnectionPhase::Online
                    } else {
                        PeerConnectionPhase::Offline
                    },
                    rtt_ms: peer.rtt_ms,
                    inbound_worker_id: None,
                    outbound_upstream_id: None,
                    admin_route_id: None,
                    endpoint_url: None,
                    is_relayed: true,
                    max_ceiling,
                    capabilities: None,
                    workspaces: peer.workspaces.clone(),
                });
            }
        }
    }

    let phase_rank = |p: &PeerConnectionPhase| -> u8 {
        match p {
            PeerConnectionPhase::Online => 0,
            PeerConnectionPhase::WaitingSasApproval { .. } => 1,
            PeerConnectionPhase::Connecting => 2,
            PeerConnectionPhase::Disconnected { .. } => 3,
            PeerConnectionPhase::Offline => 4,
            PeerConnectionPhase::Disabled => 5,
        }
    };
    peers.sort_by(|a, b| {
        phase_rank(&a.phase)
            .cmp(&phase_rank(&b.phase))
            .then_with(|| {
                a.alias
                    .to_ascii_lowercase()
                    .cmp(&b.alias.to_ascii_lowercase())
            })
            .then_with(|| a.node_id.cmp(&b.node_id))
    });
    peers
}

pub fn is_workspace_profile_exposed(ws: &WorkspaceProfile, expose_filter: &[String]) -> bool {
    expose_filter.is_empty()
        || expose_filter
            .iter()
            .any(|f| f.eq_ignore_ascii_case(&ws.id) || f.eq_ignore_ascii_case(&ws.alias))
}

fn is_terminal_upstream_error(msg: &str, auto_mesh: bool) -> bool {
    msg.contains("Pairing rejected by Gateway")
        || msg.contains("Invalid, expired, or already-used enrollment ticket")
        || msg.contains("Trust revoked by upstream Gateway")
        || msg.contains("Cryptographic SAS mismatch")
        || (!auto_mesh
            && (msg.contains("pinning mismatch")
                || msg.contains("Worker public key is not trusted by this Gateway")
                || msg.contains("Cannot join this Waldo instance to itself")))
}

fn mgmt_snapshot_semantically_eq(
    a: &RemoteHubManagementSnapshot,
    b: &RemoteHubManagementSnapshot,
) -> bool {
    if a.hub_node_id != b.hub_node_id
        || a.hub_alias != b.hub_alias
        || a.hub_os != b.hub_os
        || a.hub_arch != b.hub_arch
        || a.hub_version != b.hub_version
        || a.hub_pubkey_b64 != b.hub_pubkey_b64
        || a.hub_pubkey_fp != b.hub_pubkey_fp
        || a.accept_workers != b.accept_workers
        || a.hub_tunnel_urls != b.hub_tunnel_urls
        || a.mcp_enabled != b.mcp_enabled
        || a.mcp_http_enabled != b.mcp_http_enabled
        || a.mcp_stdio_enabled != b.mcp_stdio_enabled
        || a.oauth_enabled != b.oauth_enabled
        || a.expose_local_workspaces != b.expose_local_workspaces
        || a.management_enabled != b.management_enabled
        || a.lan_discovery != b.lan_discovery
        || a.local_workspaces != b.local_workspaces
        || a.active_invite_uri != b.active_invite_uri
        || a.oauth_clients != b.oauth_clients
        || a.client_workspaces != b.client_workspaces
        || a.client_mcp_nodes != b.client_mcp_nodes
        || a.tracked_tasks != b.tracked_tasks
        || a.peers.len() != b.peers.len()
        || a.pending_airlocks.len() != b.pending_airlocks.len()
        || a.pending_oauth_consents.len() != b.pending_oauth_consents.len()
    {
        return false;
    }
    for (pa, pb) in a.peers.iter().zip(b.peers.iter()) {
        if pa.node_id != pb.node_id
            || pa.alias != pb.alias
            || pa.online != pb.online
            || pa.os != pb.os
            || pa.arch != pb.arch
            || pa.version != pb.version
            || pa.pubkey_b64 != pb.pubkey_b64
            || pa.pubkey_fp != pb.pubkey_fp
            || pa.max_ceiling != pb.max_ceiling
            || pa.is_manager != pb.is_manager
            || pa.accept_workers != pb.accept_workers
            || pa.tunnel_urls != pb.tunnel_urls
            || pa.workspaces != pb.workspaces
        {
            return false;
        }
    }
    for (aa, ab) in a.pending_airlocks.iter().zip(b.pending_airlocks.iter()) {
        if aa.pairing_id != ab.pairing_id
            || aa.sas_code != ab.sas_code
            || aa.pubkey_fp != ab.pubkey_fp
            || aa.alias != ab.alias
        {
            return false;
        }
    }
    for (oa, ob) in a
        .pending_oauth_consents
        .iter()
        .zip(b.pending_oauth_consents.iter())
    {
        if oa.nonce != ob.nonce
            || oa.pairing_code != ob.pairing_code
            || oa.client_id != ob.client_id
        {
            return false;
        }
    }
    true
}

fn is_loopback_ws_url(raw_url: &str) -> bool {
    let norm = normalize_tunnel_ws_url(raw_url);
    let Ok(parsed) = Url::parse(&norm) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let clean = host.trim_start_matches('[').trim_end_matches(']');
    clean.eq_ignore_ascii_case("localhost")
        || clean
            .parse::<IpAddr>()
            .map(canonical_ip)
            .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
}

fn collect_bind_tunnel_urls(raw_bind: &str, include_loopback: bool) -> Vec<String> {
    let trimmed = raw_bind.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let Some((raw_host, raw_port)) = trimmed.rsplit_once(':') else {
        return Vec::new();
    };
    let Ok(port) = raw_port.trim().parse::<u16>() else {
        return Vec::new();
    };
    if port == 0 {
        return Vec::new();
    }
    let clean_host = raw_host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let mut out = Vec::new();
    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        let canon = canonical_ip(ip);
        if canon.is_unspecified() {
            for host_v4 in crate::config::enumerate_host_unicast_ipv4_interfaces() {
                out.push(format!("ws://{host_v4}:{port}/cluster/tunnel"));
            }
            if include_loopback {
                out.push(format!("ws://127.0.0.1:{port}/cluster/tunnel"));
            }
        } else if canon.is_loopback() {
            if include_loopback {
                let fmt_host = if canon.is_ipv6() {
                    format!("[{canon}]")
                } else {
                    canon.to_string()
                };
                out.push(format!("ws://{fmt_host}:{port}/cluster/tunnel"));
            }
        } else {
            let fmt_host = if canon.is_ipv6() {
                format!("[{canon}]")
            } else {
                canon.to_string()
            };
            out.push(format!("ws://{fmt_host}:{port}/cluster/tunnel"));
        }
    } else if clean_host.eq_ignore_ascii_case("localhost") {
        if include_loopback {
            out.push(format!("ws://127.0.0.1:{port}/cluster/tunnel"));
        }
    } else if !clean_host.is_empty() {
        out.push(format!("ws://{clean_host}:{port}/cluster/tunnel"));
    }
    out
}

pub fn has_reverse_proxy_headers(headers: &HeaderMap) -> bool {
    const PROXY_HEADERS: [&str; 7] = [
        "forwarded",
        "x-forwarded-for",
        "x-real-ip",
        "cf-connecting-ip",
        "true-client-ip",
        "x-client-ip",
        "via",
    ];
    PROXY_HEADERS.iter().any(|name| headers.contains_key(*name))
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 @ IpAddr::V4(_) => v4,
    }
}

pub fn is_private_lan_or_loopback_ip(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            // Explicitly exclude cloud instance metadata service 169.254.169.254
            if v4 == Ipv4Addr::new(169, 254, 169, 254) {
                return false;
            }
            v4.is_loopback() || v4.is_private() || v4.is_link_local()
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

pub fn validate_lan_knock_target_url(raw_gw_url: &str, sender_ip: IpAddr) -> Result<()> {
    let normalized = normalize_tunnel_ws_url(raw_gw_url);
    let parsed = Url::parse(&normalized).context("Invalid Gateway tunnel URL in LAN knock")?;
    if parsed.scheme() != "ws" && parsed.scheme() != "wss" {
        bail!("Gateway tunnel URL must use ws:// or wss://");
    }
    let Some(host_str) = parsed.host_str() else {
        bail!("Gateway tunnel URL missing host");
    };
    let clean_host = host_str.trim_start_matches('[').trim_end_matches(']');
    let sender_canon = canonical_ip(sender_ip);

    if sender_canon.is_loopback() && clean_host.eq_ignore_ascii_case("localhost") {
        return Ok(());
    }

    let target_ip: IpAddr = clean_host.parse().map(canonical_ip).map_err(|_| {
        anyhow!("LAN knock Gateway URL must specify the sender's direct IP address")
    })?;

    if !is_private_lan_or_loopback_ip(target_ip) {
        bail!("LAN knock Gateway URL must point to a private LAN or loopback IP");
    }
    if target_ip != sender_canon {
        bail!(
            "LAN knock Gateway host ({target_ip}) does not match knocking peer IP ({sender_canon})"
        );
    }
    Ok(())
}

pub fn normalize_tunnel_ws_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    let with_scheme = if let Some(rest) = trimmed.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        format!("ws://{rest}")
    } else if trimmed.starts_with("ws://") || trimmed.starts_with("wss://") {
        trimmed.to_string()
    } else {
        format!("ws://{trimmed}")
    };
    if with_scheme.ends_with("/cluster/tunnel") {
        with_scheme
    } else {
        format!("{with_scheme}/cluster/tunnel")
    }
}

fn normalize_sas_digits(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_digit()).collect()
}

pub fn extract_port_from_bind(bind: &str) -> Option<u16> {
    bind.trim()
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
}

fn probe_local_ip_toward(peer_ip: &str, peer_port: u16) -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect(format!("{peer_ip}:{}", peer_port.max(1)))
        .ok()?;
    let ip = sock.local_addr().ok()?.ip();
    (!ip.is_unspecified()).then(|| ip.to_string())
}
