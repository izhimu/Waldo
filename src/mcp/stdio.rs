use crate::mcp::{JsonRpcRequest, JsonRpcResponse, McpDispatcher};
use anyhow::Result;
use serde_json::Value;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

pub async fn serve_stdio(dispatcher: Arc<McpDispatcher>) -> Result<()> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let response = match serde_json::from_str::<JsonRpcRequest>(trimmed) {
            Ok(req) if !dispatcher.is_mcp_enabled() => Some(JsonRpcResponse::err(
                req.id.unwrap_or(Value::Null),
                -32000,
                "MCP Server feature is currently disabled on this peer node.",
            )),
            Ok(req) => dispatcher.handle_request(req, Some("stdio")).await,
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

    Ok(())
}
