use crate::config::Config;
use crate::mcp::{JsonRpcRequest, JsonRpcResponse, McpDispatcher};
use crate::tools::ToolRegistry;
use anyhow::Result;
use serde_json::Value;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use uuid::Uuid;

pub const STDIO_DISABLED_MESSAGE: &str =
    "Stdio MCP Server feature is currently disabled on this peer node.";

/// Optional loopback bridge coordinates to a resident local Waldo daemon (`waldo gui` / `waldo serve`),
/// plus optional `waldo.toml` path for live hot-reload when running standalone in-process.
pub struct StdioRuntimeOptions {
    pub daemon_bridge: Option<(String, String)>,
    pub watch_config_path: Option<PathBuf>,
    pub local_registry: Option<Arc<ToolRegistry>>,
}

pub async fn serve_stdio(dispatcher: Arc<McpDispatcher>) -> Result<()> {
    serve_stdio_with_options(
        dispatcher,
        StdioRuntimeOptions {
            daemon_bridge: None,
            watch_config_path: None,
            local_registry: None,
        },
    )
    .await
}

pub async fn serve_stdio_with_options(
    dispatcher: Arc<McpDispatcher>,
    opts: StdioRuntimeOptions,
) -> Result<()> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();
    let session_id = format!("stdio:{}", Uuid::new_v4());

    let bridge_client = opts.daemon_bridge.as_ref().and_then(|_| {
        reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_millis(180))
            .timeout(Duration::from_secs(315))
            .build()
            .ok()
    });

    let mut last_cfg_mtime: Option<SystemTime> = opts
        .watch_config_path
        .as_ref()
        .and_then(|p| std::fs::metadata(p).ok())
        .and_then(|m| m.modified().ok());
    let mut bridged_ever = false;

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        // 1. Prefer forwarding to a resident local Waldo daemon over loopback (`0600` Ed25519 token)
        // so Stdio MCP shares live E2EE peer tunnels, GUI audit logs, and instant 0ms UI toggles.
        if let (Some((base_url, admin_token)), Some(client)) =
            (opts.daemon_bridge.as_ref(), bridge_client.as_ref())
        {
            let url = format!("{base_url}/cluster/local-admin/stdio-mcp");
            match client
                .post(&url)
                .header("authorization", format!("Bearer {admin_token}"))
                .header("content-type", "application/json")
                .header("x-waldo-stdio-session", &session_id)
                .body(trimmed.to_string())
                .send()
                .await
            {
                Ok(resp) if resp.status() == reqwest::StatusCode::NO_CONTENT => {
                    bridged_ever = true;
                    continue;
                }
                Ok(resp) if resp.status().is_success() => {
                    bridged_ever = true;
                    let text = resp.text().await.unwrap_or_default();
                    let body = text.trim();
                    if !body.is_empty() {
                        stdout.write_all(body.as_bytes()).await?;
                        stdout.write_all(b"\n").await?;
                        stdout.flush().await?;
                    }
                    continue;
                }
                _ => {
                    // Resident daemon is offline or has 0 TCP listeners bound; fall back cleanly in-process.
                }
            }
        }

        // 2. Standalone / 0-port fallback: hot-reload `waldo.toml` when modified on disk so
        // toggling `mcp_stdio_enabled` or editing workspaces in GUI takes effect immediately.
        if let Some(ref cfg_path) = opts.watch_config_path
            && let Ok(meta) = std::fs::metadata(cfg_path)
            && let Ok(mtime) = meta.modified()
            && last_cfg_mtime != Some(mtime)
        {
            last_cfg_mtime = Some(mtime);
            if let Ok(next_cfg) = Config::load_from_file(cfg_path) {
                dispatcher.set_mcp_http_enabled(next_cfg.server.mcp_http_enabled);
                dispatcher.set_mcp_stdio_enabled(next_cfg.server.mcp_stdio_enabled);
                if let Some(ref reg) = opts.local_registry {
                    let _ = reg.reload_from_config(&next_cfg);
                }
            }
        }

        let response = match serde_json::from_str::<JsonRpcRequest>(trimmed) {
            Ok(req) if !dispatcher.is_mcp_stdio_enabled() => req
                .id
                .map(|id| JsonRpcResponse::err(id, -32000, STDIO_DISABLED_MESSAGE)),
            Ok(req) => dispatcher.handle_request(req, Some(&session_id)).await,
            Err(err) => Some(JsonRpcResponse::err(
                Value::Null,
                -32700,
                format!("Parse error: {err}"),
            )),
        };

        if let Some(resp) = response {
            let mut payload = serde_json::to_string(&resp)?;
            payload.push('\n');
            stdout.write_all(payload.as_bytes()).await?;
            stdout.flush().await?;
        }
    }

    dispatcher.clear_session(&session_id);
    if bridged_ever
        && let (Some((base_url, admin_token)), Some(client)) =
            (opts.daemon_bridge.as_ref(), bridge_client.as_ref())
    {
        let url = format!("{base_url}/cluster/local-admin/stdio-mcp");
        let _ = client
            .delete(&url)
            .header("authorization", format!("Bearer {admin_token}"))
            .header("x-waldo-stdio-session", &session_id)
            .send()
            .await;
    }

    Ok(())
}
