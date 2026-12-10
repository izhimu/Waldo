use crate::tools::{ToolContext, ToolOutput};
use anyhow::Result;
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Debug, Deserialize)]
pub struct WriteInput {
    pub path: String,
    pub content: String,
}

pub fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "path": {
                "type": "string",
                "description": "Path to the file to write (relative or absolute)"
            },
            "content": {
                "type": "string",
                "description": "Content to write to the file"
            }
        },
        "required": ["path", "content"]
    })
}

pub fn description() -> String {
    "Write content to a file. Creates the file if it doesn't exist, overwrites if it does. Automatically creates parent directories. Subject to workspace sandbox and Git repository policy.".to_string()
}

pub async fn execute(ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
    let input: WriteInput = serde_json::from_value(args)?;
    let resolved = ctx.security.resolve_write_path(&input.path)?;

    let _guard = ctx.file_queue.lock(&resolved).await;
    if let Some(parent) = resolved.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    tokio::fs::write(&resolved, input.content.as_bytes()).await?;

    Ok(ToolOutput::text(format!(
        "Successfully wrote {} bytes to {}",
        input.content.len(),
        input.path
    )))
}
