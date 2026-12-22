//! Wire protocol payloads, single-use `waldo://join/<ticket>` enrollment URIs, and multiplexed
//! E2EE tunnel frames between Waldo Gateways and Worker Nodes.

use crate::config::{SecurityMode, WorkspaceProfile};
use crate::tools::ToolOutput;
use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const CLUSTER_PROTOCOL_VERSION: &str = "waldo-cluster-v2";
pub const JOIN_URI_PREFIX: &str = "waldo://join/";

/// Single-use, short-lived enrollment ticket encoded into `waldo://join/<base64url>`
/// with built-in Gateway `Ed25519` public key pinning to prevent MITM during initial pairing.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnrollmentTicketPayload {
    /// Gateway WebSocket tunnel endpoint (e.g. `"wss://waldo.example.com/cluster/tunnel"`).
    pub gw_url: String,
    /// Human-readable display alias of the issuing Gateway.
    pub gw_alias: String,
    /// Gateway's static `Ed25519` public key (32 bytes, base64url no-pad).
    pub gw_pubkey_b64: String,
    /// Human-readable fingerprint (`ed25519:xxxx:xxxx:xxxx:xxxx`).
    pub gw_pubkey_fp: String,
    /// High-entropy single-use token valid only until `exp_unix`.
    pub token: String,
    /// Expiration UNIX timestamp (seconds).
    pub exp_unix: i64,
    /// Legacy manager-role metadata; current paired peers can manage in either direction.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub grant_management: bool,
}

impl EnrollmentTicketPayload {
    pub fn encode_uri(&self) -> Result<String> {
        let json_bytes =
            serde_json::to_vec(self).context("Failed to serialize enrollment ticket")?;
        Ok(format!(
            "{JOIN_URI_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(json_bytes)
        ))
    }

    pub fn decode_uri(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let b64 = trimmed
            .strip_prefix(JOIN_URI_PREFIX)
            .or_else(|| trimmed.strip_prefix("waldo://join"))
            .map(|s| s.trim_start_matches('/'))
            .unwrap_or(trimmed);
        if b64.is_empty() {
            bail!("Empty enrollment ticket URI");
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(b64)
            .context("Invalid waldo://join/... base64url payload")?;
        let ticket: Self =
            serde_json::from_slice(&decoded).context("Malformed enrollment ticket JSON")?;
        if ticket.gw_url.trim().is_empty() {
            bail!("Enrollment ticket missing Gateway tunnel URL");
        }
        if ticket.token.trim().is_empty() {
            bail!("Enrollment ticket missing token");
        }
        crate::cluster::crypto::decode_fixed_32_b64(&ticket.gw_pubkey_b64, "Gateway public key")?;
        if ticket.exp_unix <= Utc::now().timestamp() {
            bail!("Enrollment ticket has expired; generate a new invite on the Gateway");
        }
        Ok(ticket)
    }
}

/// Summary of a workspace advertised by a Worker Node to an upstream Gateway inside the E2EE tunnel.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RemoteWorkspaceInfo {
    pub id: String,
    pub alias: String,
    pub path: String,
    pub mode: SecurityMode,
    pub require_git_repo_for_write: bool,
    pub os: String,
}

impl RemoteWorkspaceInfo {
    pub fn from_profile(ws: &WorkspaceProfile) -> Self {
        Self {
            id: ws.id.clone(),
            alias: ws.alias.clone(),
            path: ws.path.display().to_string(),
            mode: ws.mode,
            require_git_repo_for_write: ws.require_git_repo_for_write,
            os: std::env::consts::OS.to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HandshakeAuthMode {
    KnownTrust,
    Enrollment { ticket_token: String },
}

impl HandshakeAuthMode {
    pub fn signing_tag(&self) -> String {
        match self {
            Self::KnownTrust => "known-trust".to_string(),
            Self::Enrollment { ticket_token } => format!("enroll:{ticket_token}"),
        }
    }
}

/// Cleartext authenticated ECDHE + Ed25519 client hello (Frame 1: Worker -> Gateway).
///
/// Zero filesystem paths or workspace manifests are included in cleartext: workspaces are
/// transmitted strictly inside `ChaCha20-Poly1305` encrypted `TunnelFrame::WorkspacesManifest`
/// frames after mutual ECDHE completes, and all cleartext metadata fields here are length-prefixed
/// under the `Ed25519` signature and session transcript hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerHelloWire {
    pub protocol: String,
    pub node_id: String,
    pub alias: String,
    pub os: String,
    pub arch: String,
    pub version: String,
    pub worker_pubkey_b64: String,
    pub worker_eph_b64: String,
    pub worker_nonce_b64: String,
    pub timestamp_unix: i64,
    pub auth: HandshakeAuthMode,
    pub signature_b64: String,
}

/// Cleartext authenticated ECDHE + Ed25519 server hello (Frame 2: Gateway -> Worker).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayHelloWire {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub gateway_alias: String,
    pub gw_pubkey_b64: String,
    pub gw_eph_b64: String,
    pub gw_nonce_b64: String,
    pub signature_b64: String,
}

impl GatewayHelloWire {
    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(msg.into()),
            gateway_alias: String::new(),
            gw_pubkey_b64: String::new(),
            gw_eph_b64: String::new(),
            gw_nonce_b64: String::new(),
            signature_b64: String::new(),
        }
    }
}

/// Post-handshake end-to-end encrypted (`ChaCha20-Poly1305`) multiplexed tunnel frames.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TunnelFrame {
    /// Sent by Gateway when a newly enrolling Worker must wait for local SAS Airlock verification.
    PairPending {
        pairing_id: String,
        sas_code: String,
        expires_in_secs: u64,
    },
    /// Sent by Gateway once trusted (either immediately on `KnownTrust` or after SAS Airlock approval).
    PairApproved {
        assigned_node_id: String,
        gateway_alias: String,
        max_ceiling: SecurityMode,
        #[serde(default)]
        is_manager: bool,
    },
    /// Sent by Gateway when SAS Airlock pairing is rejected or times out.
    PairRejected { reason: String },
    /// Sent by Gateway whenever the administrator updates the Worker's capability ceiling live.
    CeilingUpdated {
        max_ceiling: SecurityMode,
        #[serde(default)]
        is_manager: bool,
    },
    /// Sent by Worker immediately after AEAD establishment and whenever local workspaces hot-reload.
    WorkspacesManifest {
        workspaces: Vec<RemoteWorkspaceInfo>,
    },
    /// Pushed in either direction between paired peers, carrying the full Peer Directory (PEX),
    /// pending SAS node pairing requests, and pending MCP OAuth 2.1 requests.
    ManagementStateSync {
        state: Box<RemoteHubManagementSnapshot>,
    },
    /// Signed administrative decision or action sent from a Management Node to a Hub over the E2EE tunnel.
    RemoteAdminRequest {
        request_id: String,
        timestamp_unix: i64,
        action_json: String,
        signature_b64: String,
    },
    /// Execution result of a `RemoteAdminRequest` returned from the Hub to the Management Node.
    RemoteAdminResponse {
        request_id: String,
        ok: bool,
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        invite_uri: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        invite_gw_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audit_entries_json: Option<String>,
    },
    /// Remote MCP tool execution request forwarded from Gateway to Worker.
    ToolCallRequest {
        request_id: String,
        tool: String,
        arguments: Value,
        session_id: Option<String>,
        client_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_node_id: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        visited_node_ids: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hop_ceiling: Option<SecurityMode>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        task_meta: Option<Box<crate::tools::tasks::TaskAuditMeta>>,
    },
    /// Tool execution outcome returned from Worker to Gateway.
    ToolCallResponse {
        request_id: String,
        output: ToolOutput,
        audit_status: String,
        audit_error: Option<String>,
        workspace_alias: Option<String>,
        exec_ms: u64,
    },
    /// Application-layer latency & liveness ping.
    Ping { seq: u64, sent_epoch_ms: u64 },
    /// Application-layer latency & liveness pong.
    Pong { seq: u64, sent_epoch_ms: u64 },
    /// Immediate trust revocation & disconnect notice.
    Revoke { reason: String },
}

/// Local network pairing invitation delivered via `POST /cluster/lan-knock` when a user clicks
/// "Pair via SAS Airlock" on a discovered LAN peer in the desktop console.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanKnockRequest {
    pub join_uri: String,
    pub gateway_alias: String,
}

/// Request payloads for loopback-only `0600`-authenticated local CLI cluster administration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalAdminInviteRequest {
    pub ttl_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_ws_url: Option<String>,
    #[serde(default)]
    pub grant_management: bool,
    #[serde(default)]
    pub pre_approve: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_approved_ceiling: Option<SecurityMode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalAdminAirlockDecisionRequest {
    pub target: String,
    pub approve: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_ceiling: Option<SecurityMode>,
    #[serde(default)]
    pub grant_management: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalAdminKnockDecisionRequest {
    pub knock_id: String,
    pub accept: bool,
    #[serde(default)]
    pub expose_workspaces: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalAdminRevokeRequest {
    pub target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalAdminOAuthDecisionRequest {
    pub target: String,
    pub approve: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalAdminOAuthRevokeRequest {
    pub client_id: Option<String>,
    #[serde(default)]
    pub all: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalAdminRemoteHubCommandRequest {
    pub upstream_id: String,
    pub action: RemoteAdminAction,
}

/// DTO summarizing a peer node in a Hub's Peer Directory (synchronized to Management Nodes via PEX).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemotePeerNodeDto {
    pub node_id: String,
    pub alias: String,
    pub online: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_addr: Option<String>,
    pub os: String,
    pub arch: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pubkey_b64: String,
    pub pubkey_fp: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u64>,
    pub max_ceiling: SecurityMode,
    #[serde(default)]
    pub is_manager: bool,
    #[serde(default)]
    pub accept_workers: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tunnel_urls: Vec<String>,
    #[serde(default)]
    pub workspaces: Vec<RemoteWorkspaceInfo>,
}

/// DTO summarizing a pending Node Pairing Airlock on a remote Hub awaiting Management Node approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemotePendingAirlockDto {
    pub pairing_id: String,
    pub requested_node_id: String,
    pub alias: String,
    pub remote_addr: String,
    pub os: String,
    pub arch: String,
    pub version: String,
    pub pubkey_fp: String,
    pub sas_code: String,
    pub remaining_secs: u64,
    #[serde(default)]
    pub grant_management_requested: bool,
    #[serde(default)]
    pub candidate_workspaces: Vec<RemoteWorkspaceInfo>,
}

/// DTO summarizing a pending MCP OAuth 2.1 authorization request on a remote Hub awaiting Management Node approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteOAuthPendingDto {
    pub nonce: String,
    pub pairing_code: String,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    pub redirect_uri: String,
    pub scope: String,
    pub remaining_secs: u64,
}

/// DTO summarizing an OAuth 2.1 client & active token counts on a remote Hub.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteOAuthClientDto {
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    #[serde(default)]
    pub has_secret: bool,
    pub is_dynamic: bool,
    pub active_access_tokens: usize,
    pub active_refresh_tokens: usize,
}

/// Lightweight task lifecycle DTO synchronized over `ManagementStateSync` ONLY on task state
/// transitions (`start_task`, `finish_task`, TTL expiration, or node/workspace teardown), capped
/// to 32 recent entries so high-frequency `read`/`grep`/`edit` calls incur zero cross-node sync traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteTrackedTaskDto {
    pub task_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_task_id: Option<String>,
    pub title: String,
    pub status: crate::tools::tasks::TaskStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    pub target_node_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target_node_alias: String,
    pub workspace_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub workspace_alias: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpath: Option<String>,
    #[serde(default)]
    pub read_only: bool,
    pub effective_mode: SecurityMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default)]
    pub created_epoch_secs: i64,
}

/// Full point-in-time management snapshot pushed in either direction between paired peer nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteHubManagementSnapshot {
    #[serde(default)]
    pub upstream_id: String,
    pub hub_node_id: String,
    pub hub_alias: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hub_os: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hub_arch: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hub_version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hub_pubkey_b64: String,
    pub hub_pubkey_fp: String,
    #[serde(default)]
    pub accept_workers: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hub_tunnel_urls: Vec<String>,
    /// Legacy single-boolean field retained on the wire for backwards compatibility with `v0.2.2` peers.
    #[serde(default)]
    pub mcp_enabled: bool,
    /// Split HTTP MCP switch (`Some(...)` on upgraded nodes; `None` on legacy `v0.2.2` nodes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_http_enabled: Option<bool>,
    /// Split Stdio MCP switch (`Some(...)` on upgraded nodes; `None` on legacy `v0.2.2` nodes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_stdio_enabled: Option<bool>,
    pub oauth_enabled: bool,
    #[serde(default = "crate::config::default_true")]
    pub expose_local_workspaces: bool,
    #[serde(default)]
    pub management_enabled: bool,
    #[serde(default)]
    pub lan_discovery: bool,
    #[serde(default)]
    pub local_workspaces: Vec<RemoteWorkspaceInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_invite_uri: Option<String>,
    #[serde(default)]
    pub active_invite_remaining_secs: u64,
    #[serde(default)]
    pub peers: Vec<RemotePeerNodeDto>,
    #[serde(default)]
    pub pending_airlocks: Vec<RemotePendingAirlockDto>,
    #[serde(default)]
    pub pending_oauth_consents: Vec<RemoteOAuthPendingDto>,
    #[serde(default)]
    pub oauth_clients: Vec<RemoteOAuthClientDto>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub client_workspaces: std::collections::BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub client_mcp_nodes: std::collections::BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tracked_tasks: Vec<RemoteTrackedTaskDto>,
}

impl RemoteHubManagementSnapshot {
    pub fn effective_mcp_http_enabled(&self) -> bool {
        self.mcp_http_enabled.unwrap_or(self.mcp_enabled)
    }

    pub fn effective_mcp_stdio_enabled(&self) -> bool {
        self.mcp_stdio_enabled.unwrap_or(self.mcp_enabled)
    }

    pub fn supports_split_mcp(&self) -> bool {
        self.mcp_http_enabled.is_some() || self.mcp_stdio_enabled.is_some()
    }
}

/// Administrative actions signed by a trusted Management Node and executed on a connected Hub.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RemoteAdminAction {
    ApproveNodeAirlock {
        target: String,
        max_ceiling: SecurityMode,
        #[serde(default)]
        grant_management: bool,
    },
    RejectNodeAirlock {
        target: String,
    },
    SetWorkerCeiling {
        node_id: String,
        max_ceiling: SecurityMode,
    },
    SetWorkerManagerRole {
        node_id: String,
        is_manager: bool,
    },
    RevokeWorker {
        node_id: String,
    },
    MintEnrollmentTicket {
        ttl_secs: u64,
        #[serde(default)]
        grant_management: bool,
    },
    ApproveOAuthConsent {
        target: String,
    },
    RejectOAuthConsent {
        target: String,
    },
    RegisterOAuthClient {
        client_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_secret: Option<String>,
    },
    RemoveOAuthClient {
        client_id: String,
    },
    RevokeOAuthClientTokens {
        client_id: String,
    },
    SyncMeshOAuth {
        sync_op: MeshOAuthSync,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        visited_nodes: Vec<String>,
    },
    SetMcpEnabled {
        enabled: bool,
    },
    SetMcpHttpEnabled {
        enabled: bool,
    },
    SetMcpStdioEnabled {
        enabled: bool,
    },
    SetExposeLocalWorkspaces {
        enabled: bool,
    },
    SetManagementEnabled {
        enabled: bool,
    },
    SetLanDiscovery {
        enabled: bool,
    },
    CreateWorkspace {
        path: String,
        alias: Option<String>,
        mode: SecurityMode,
        require_git_repo_for_write: bool,
    },
    RemoveWorkspace {
        workspace_id: String,
    },
    SetNodeAlias {
        alias: String,
    },
    SyncMeshPeerRevoke {
        pubkey_b64: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        node_id: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        visited_nodes: Vec<String>,
    },
    UpdateNode {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_version: Option<String>,
    },
    FetchAuditLogs {
        #[serde(default = "default_remote_audit_limit")]
        limit: usize,
    },
    RemoveTasks {
        #[serde(default)]
        task_ids: Vec<String>,
        #[serde(default = "crate::config::default_true")]
        cascade: bool,
    },
    ClearFinishedTasks,
}

fn default_remote_audit_limit() -> usize {
    200
}

/// Mesh-wide idempotent OAuth client registry, token revocation, and scope policy operations.
/// Tokens themselves never leave the node where they were issued; only client definitions,
/// revocation signals, workspace scopes, and allowed MCP entry-node whitelists replicate.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MeshOAuthSync {
    UpsertClient {
        client_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_secret: Option<String>,
    },
    RemoveClient {
        client_id: String,
    },
    RevokeClientTokens {
        client_id: String,
    },
    RevokeAllTokens,
    SetClientPolicy {
        client_id: String,
        #[serde(default)]
        allowed_workspaces: Vec<String>,
        #[serde(default)]
        allowed_mcp_nodes: Vec<String>,
    },
}
