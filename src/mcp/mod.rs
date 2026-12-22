pub mod http;
pub mod stdio;

use crate::audit::AuditLogger;
use crate::config::SecurityMode;
use crate::tools::{ToolDescriptor, ToolOutput, ToolRegistry};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

pub const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] =
    &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Option<Value>,
}

/// Strongly-typed JSON-RPC result payload serialized directly to wire bytes without building
/// an intermediate `serde_json::Value` DOM tree for large `ToolOutput` or `ToolDescriptor` lists.
#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum RpcResultPayload {
    ToolOutput(ToolOutput),
    ToolsList {
        #[serde(serialize_with = "serialize_arc_descriptors")]
        tools: Arc<[ToolDescriptor]>,
    },
    Json(Value),
}

fn serialize_arc_descriptors<S: Serializer>(
    tools: &Arc<[ToolDescriptor]>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    tools.as_ref().serialize(serializer)
}

#[derive(Debug, Serialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<RpcResultPayload>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl JsonRpcResponse {
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(RpcResultPayload::Json(result)),
            error: None,
        }
    }

    pub fn ok_payload(id: Value, payload: RpcResultPayload) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: Some(payload),
            error: None,
        }
    }

    pub fn err(id: Value, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data: None,
            }),
        }
    }
}

pub struct McpDispatcher {
    tools: Arc<ToolRegistry>,
    audit: Arc<AuditLogger>,
    mcp_http_enabled: AtomicBool,
    mcp_stdio_enabled: AtomicBool,
}

impl McpDispatcher {
    pub fn new(tools: Arc<ToolRegistry>, audit: Arc<AuditLogger>) -> Self {
        Self {
            tools,
            audit,
            mcp_http_enabled: AtomicBool::new(true),
            mcp_stdio_enabled: AtomicBool::new(true),
        }
    }

    /// Set both HTTP and Stdio MCP surfaces together.
    pub fn set_mcp_enabled(&self, enabled: bool) {
        self.set_mcp_http_enabled(enabled);
        self.set_mcp_stdio_enabled(enabled);
    }

    /// Returns `true` when either HTTP or Stdio MCP is enabled.
    pub fn is_mcp_enabled(&self) -> bool {
        self.is_mcp_http_enabled() || self.is_mcp_stdio_enabled()
    }

    pub fn set_mcp_http_enabled(&self, enabled: bool) {
        self.mcp_http_enabled.store(enabled, Ordering::Relaxed);
        if let Some(cluster) = self.cluster() {
            cluster.set_mcp_http_enabled_runtime(enabled);
        }
    }

    pub fn is_mcp_http_enabled(&self) -> bool {
        self.cluster()
            .map(|cluster| cluster.mcp_http_enabled())
            .unwrap_or_else(|| self.mcp_http_enabled.load(Ordering::Relaxed))
    }

    pub fn set_mcp_stdio_enabled(&self, enabled: bool) {
        self.mcp_stdio_enabled.store(enabled, Ordering::Relaxed);
        if let Some(cluster) = self.cluster() {
            cluster.set_mcp_stdio_enabled_runtime(enabled);
        }
    }

    pub fn is_mcp_stdio_enabled(&self) -> bool {
        self.cluster()
            .map(|cluster| cluster.mcp_stdio_enabled())
            .unwrap_or_else(|| self.mcp_stdio_enabled.load(Ordering::Relaxed))
    }

    pub fn cluster(&self) -> Option<Arc<crate::cluster::ClusterManager>> {
        self.tools.cluster()
    }

    pub fn tool_names(&self) -> Vec<String> {
        self.tools.list().iter().map(|t| t.name.clone()).collect()
    }

    pub fn security_mode(&self) -> SecurityMode {
        self.tools.security_mode()
    }

    pub fn clear_session(&self, session_id: &str) {
        self.tools.clear_session(session_id);
    }

    /// Handle a single JSON-RPC message. Returns `None` for notifications (no `id`).
    pub async fn handle_request(
        &self,
        req: JsonRpcRequest,
        session_id: Option<&str>,
    ) -> Option<JsonRpcResponse> {
        self.handle_request_with_client(req, session_id, None).await
    }

    /// Handle a single JSON-RPC message with an optional authenticated client identifier.
    pub async fn handle_request_with_client(
        &self,
        req: JsonRpcRequest,
        session_id: Option<&str>,
        client_id: Option<&str>,
    ) -> Option<JsonRpcResponse> {
        let Some(id) = req.id else {
            // Notification (e.g. `notifications/initialized`, `notifications/cancelled`)
            tracing::debug!(method = %req.method, "Received MCP notification");
            return None;
        };

        if req.jsonrpc != "2.0" {
            return Some(JsonRpcResponse::err(
                id,
                -32600,
                "Invalid Request: jsonrpc must be '2.0'",
            ));
        }

        let response = match req.method.as_str() {
            "initialize" => self.handle_initialize(id, req.params),
            "ping" => JsonRpcResponse::ok(id, json!({})),
            "tools/list" => self.handle_tools_list(id, client_id),
            "tools/call" => {
                self.handle_tools_call(id, req.params, session_id, client_id)
                    .await
            }
            "resources/list" => JsonRpcResponse::ok(id, json!({ "resources": [] })),
            "prompts/list" => JsonRpcResponse::ok(id, json!({ "prompts": [] })),
            method => JsonRpcResponse::err(id, -32601, format!("Method not found: {method}")),
        };

        Some(response)
    }

    fn handle_initialize(&self, id: Value, params: Option<Value>) -> JsonRpcResponse {
        let requested_version = params
            .as_ref()
            .and_then(|p| p.get("protocolVersion"))
            .and_then(|v| v.as_str());

        let negotiated_version = match requested_version {
            Some(v) if SUPPORTED_PROTOCOL_VERSIONS.contains(&v) => v,
            Some(_) => SUPPORTED_PROTOCOL_VERSIONS[0],
            None => DEFAULT_PROTOCOL_VERSION,
        };

        JsonRpcResponse::ok(
            id,
            json!({
                "protocolVersion": negotiated_version,
                "capabilities": {
                    "tools": {
                        "listChanged": false
                    }
                },
                "serverInfo": {
                    "name": "waldo",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "instructions": self.tools.mcp_instructions()
            }),
        )
    }

    fn handle_tools_list(&self, id: Value, client_id: Option<&str>) -> JsonRpcResponse {
        JsonRpcResponse::ok_payload(
            id,
            RpcResultPayload::ToolsList {
                tools: self.tools.list_for_client(client_id),
            },
        )
    }

    async fn handle_tools_call(
        &self,
        id: Value,
        params: Option<Value>,
        session_id: Option<&str>,
        client_id: Option<&str>,
    ) -> JsonRpcResponse {
        let Some(Value::Object(mut map)) = params else {
            return JsonRpcResponse::err(id, -32602, "Invalid params: missing params object");
        };

        let Some(Value::String(tool_name)) = map.remove("name") else {
            return JsonRpcResponse::err(id, -32602, "Invalid params: missing tool `name`");
        };

        // Take ownership of `arguments` directly from `map` without deep-cloning large payloads.
        let arguments = map
            .remove("arguments")
            .unwrap_or_else(|| Value::Object(Default::default()));

        if !self.tools.is_enabled_for_client(&tool_name, client_id) {
            let audit_args = self.audit.prepare_arguments(&arguments);
            self.audit
                .record_compacted_with_client(
                    session_id,
                    client_id,
                    &tool_name,
                    audit_args,
                    "denied",
                    0,
                    Some("tool not enabled"),
                )
                .await;
            return JsonRpcResponse::err(
                id,
                -32602,
                format!("Tool '{tool_name}' is not enabled on this server"),
            );
        }

        let mut audit_args = self.audit.prepare_arguments(&arguments);
        let multi_ws = self.tools.workspace_count() > 1;
        let multi_node = self.tools.cluster().is_some_and(|c| c.has_remote_workers());
        let started = Instant::now();
        match self
            .tools
            .call_detailed_with_context(&tool_name, arguments, session_id, client_id)
            .await
        {
            Ok(outcome) => {
                if (multi_ws || multi_node)
                    && let Some(ref ws_alias) = outcome.workspace_alias
                    && let Value::Object(ref mut m) = audit_args
                    && !m.contains_key("workspace")
                {
                    m.insert("workspace".to_string(), Value::String(ws_alias.clone()));
                }
                if multi_node
                    && let Some(ref nid) = outcome.node_id
                    && let Value::Object(ref mut m) = audit_args
                    && !m.contains_key("node")
                {
                    m.insert("node".to_string(), Value::String(nid.clone()));
                }
                if let Some(ref meta) = outcome.task_meta
                    && let Value::Object(ref mut m) = audit_args
                {
                    if let Some(ref sub) = meta.subpath
                        && !m.contains_key("subpath")
                    {
                        m.insert("subpath".to_string(), Value::String(sub.clone()));
                    }
                    if !meta.spawned_subtasks.is_empty()
                        && let Ok(sub_val) = serde_json::to_value(&meta.spawned_subtasks)
                    {
                        m.insert("spawned_subtasks".to_string(), sub_val);
                    }
                }
                let duration_ms = started.elapsed().as_millis();
                self.audit
                    .record_compacted_with_node_and_task(
                        session_id,
                        client_id,
                        outcome.node_id.as_deref(),
                        outcome.tunnel_rtt_ms,
                        outcome.task_meta.as_ref(),
                        &tool_name,
                        audit_args,
                        outcome.audit_status,
                        duration_ms,
                        outcome.audit_error.as_deref(),
                    )
                    .await;
                JsonRpcResponse::ok_payload(id, RpcResultPayload::ToolOutput(outcome.output))
            }
            Err(err) => {
                let duration_ms = started.elapsed().as_millis();
                let msg = err.to_string();
                self.audit
                    .record_compacted_with_client(
                        session_id,
                        client_id,
                        &tool_name,
                        audit_args,
                        "internal_error",
                        duration_ms,
                        Some(&msg),
                    )
                    .await;
                JsonRpcResponse::err(id, -32603, msg)
            }
        }
    }
}
