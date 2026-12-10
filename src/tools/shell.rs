use crate::config::user_home_dir;
use crate::tools::{ToolContext, ToolOutput};
use crate::truncate::{DEFAULT_MAX_BYTES, DEFAULT_MAX_LINES, format_size, truncate_tail};
use anyhow::{Result, bail};
use serde::Deserialize;
use serde_json::{Value, json};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use uuid::Uuid;

const MAX_CAPTURED_SHELL_BYTES: usize = 32 * 1024 * 1024; // 32 MB hard cap against infinite-output commands

#[derive(Debug, Deserialize)]
pub struct ShellInput {
    pub command: String,
    pub timeout: Option<u64>,
}

pub fn schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "command": {
                "type": "string",
                "description": "Shell command to execute in the workspace directory"
            },
            "timeout": {
                "type": "integer",
                "minimum": 1,
                "description": "Optional timeout in seconds (bounded by server max_command_timeout_secs)"
            }
        },
        "required": ["command"]
    })
}

pub fn bash_description() -> String {
    format!(
        "Execute a bash command in the workspace root directory. Combined stdout/stderr is tail-truncated to {} lines or {} (whichever is hit first). If truncated, full output is saved to a temp file readable via `read`.",
        DEFAULT_MAX_LINES,
        format_size(DEFAULT_MAX_BYTES)
    )
}

pub fn powershell_description() -> String {
    format!(
        "Execute a PowerShell command in the workspace root directory. Combined stdout/stderr is tail-truncated to {} lines or {} (whichever is hit first). If truncated, full output is saved to a temp file readable via `read`.",
        DEFAULT_MAX_LINES,
        format_size(DEFAULT_MAX_BYTES)
    )
}

pub async fn execute_bash(ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
    execute_shell(ctx, args, false).await
}

pub async fn execute_powershell(ctx: &ToolContext, args: Value) -> Result<ToolOutput> {
    execute_shell(ctx, args, true).await
}

async fn execute_shell(ctx: &ToolContext, args: Value, use_powershell: bool) -> Result<ToolOutput> {
    let input: ShellInput = serde_json::from_value(args)?;
    ctx.security.check_command(&input.command)?;

    let timeout_secs = input
        .timeout
        .unwrap_or(ctx.default_command_timeout_secs)
        .min(ctx.max_command_timeout_secs)
        .max(1);

    let mut cmd = build_shell_command(&input.command, use_powershell);
    prepare_command_env(&mut cmd, ctx.security.default_cwd());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        #[cfg(unix)]
        Err(err) if !use_powershell && err.kind() == std::io::ErrorKind::NotFound => {
            let mut fallback = Command::new("/bin/sh");
            fallback.arg("-c").arg(&input.command);
            prepare_command_env(&mut fallback, ctx.security.default_cwd());
            fallback.spawn()?
        }
        Err(err) => return Err(err.into()),
    };

    let child_pid = child.id();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let wait_fut = async {
        let out_fut = read_pipe_bounded(stdout_pipe, MAX_CAPTURED_SHELL_BYTES);
        let err_fut = read_pipe_bounded(stderr_pipe, MAX_CAPTURED_SHELL_BYTES);
        let (stdout_bytes, stderr_bytes) = tokio::join!(out_fut, err_fut);
        let status = child.wait().await?;
        Ok::<_, std::io::Error>((status, stdout_bytes?, stderr_bytes?))
    };

    let (status, stdout_bytes, stderr_bytes) =
        match tokio::time::timeout(Duration::from_secs(timeout_secs), wait_fut).await {
            Ok(res) => res?,
            Err(_) => {
                if let Some(pid) = child_pid {
                    kill_process_tree(pid).await;
                }
                let _ = child.kill().await;
                bail!("Command timed out after {timeout_secs} seconds");
            }
        };

    // Zero-copy UTF-8 conversion when valid and stderr is empty, avoiding duplicate multi-MB buffers.
    let mut combined = bytes_to_string_lossy(stdout_bytes);
    if !stderr_bytes.is_empty() {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&stderr);
    }

    let truncation = truncate_tail(&combined, DEFAULT_MAX_LINES, DEFAULT_MAX_BYTES);
    let mut text = if truncation.content.is_empty() {
        "(no output)".to_string()
    } else {
        truncation.content
    };

    if truncation.truncated {
        let prefix = if use_powershell {
            "waldo-ps"
        } else {
            "waldo-bash"
        };
        let temp_path = std::env::temp_dir().join(format!("{prefix}-{}.log", Uuid::new_v4()));
        match write_private_overflow_file(&temp_path, combined.as_bytes()).await {
            Ok(()) => {
                ctx.security.register_overflow_file(temp_path.clone());
                let start_line = truncation
                    .total_lines
                    .saturating_sub(truncation.output_lines)
                    + 1;
                text.push_str(&format!(
                    "\n\n[Showing lines {}-{} of {} ({} total). Full output saved to: {}]",
                    start_line,
                    truncation.total_lines,
                    truncation.total_lines,
                    format_size(truncation.total_bytes),
                    temp_path.display()
                ));
            }
            Err(err) => {
                text.push_str(&format!(
                    "\n\n[Output truncated to last {} lines / {}. Failed to save full output: {}]",
                    truncation.output_lines,
                    format_size(truncation.output_bytes),
                    err
                ));
            }
        }
    }

    if !status.success() {
        let code = status
            .code()
            .map(|c| c.to_string())
            .unwrap_or_else(|| "signal".to_string());
        text.push_str(&format!("\n\nCommand exited with code {code}"));
        return Ok(ToolOutput::error(text));
    }

    Ok(ToolOutput::text(text))
}

async fn write_private_overflow_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut opts = tokio::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
    }
    let mut file = opts.open(path).await?;
    file.write_all(bytes).await?;
    file.flush().await
}

#[inline]
fn bytes_to_string_lossy(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(err) => String::from_utf8_lossy(&err.into_bytes()).into_owned(),
    }
}

async fn read_pipe_bounded<R>(pipe: Option<R>, max_bytes: usize) -> std::io::Result<Vec<u8>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let Some(mut reader) = pipe else {
        return Ok(Vec::new());
    };
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        if buf.len() < max_bytes {
            let take = n.min(max_bytes - buf.len());
            buf.extend_from_slice(&chunk[..take]);
        }
        // If `buf` reaches `max_bytes`, keep draining pipe without allocating more RAM so child doesn't SIGPIPE/block.
    }
    Ok(buf)
}

#[cfg(unix)]
async fn kill_process_tree(pid: u32) {
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    const SIGKILL: i32 = 9;
    if let Ok(pgid) = i32::try_from(pid) {
        // SAFETY: `prepare_command_env` placed the child into its own process group (`pgid == pid`).
        // Sending `SIGKILL` to `-pgid` terminates the entire spawned process group cleanly.
        unsafe {
            let _ = kill(-pgid, SIGKILL);
        }
    }
}

#[cfg(windows)]
async fn kill_process_tree(pid: u32) {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut tk = Command::new("taskkill");
    tk.args(["/T", "/F", "/PID", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    let _ = tk.status().await;
}

#[cfg(not(any(unix, windows)))]
async fn kill_process_tree(_pid: u32) {}

fn build_shell_command(raw_command: &str, use_powershell: bool) -> Command {
    if use_powershell {
        let ps_bin = resolve_powershell_binary();
        let mut c = Command::new(ps_bin);
        let wrapped = format!(
            "try {{ $utf8 = [System.Text.UTF8Encoding]::new($false); [Console]::InputEncoding = $utf8; [Console]::OutputEncoding = $utf8; $OutputEncoding = $utf8 }} catch {{}}\n{raw_command}"
        );
        c.arg("-NoLogo")
            .arg("-NoProfile")
            .arg("-NonInteractive")
            .arg("-ExecutionPolicy")
            .arg("Bypass")
            .arg("-Command")
            .arg(wrapped);
        c
    } else {
        // Use non-login `bash -c` so `~/.bash_profile` / `~/.profile` side-effects do not leak into
        // automated MCP execution; developer binary directories are injected deterministically via PATH.
        let mut c = Command::new("bash");
        c.arg("-c").arg(raw_command);
        c
    }
}

fn resolve_powershell_binary() -> &'static str {
    #[cfg(windows)]
    {
        static PS_BIN: OnceLock<&'static str> = OnceLock::new();
        *PS_BIN.get_or_init(|| {
            if find_in_path("pwsh.exe") {
                "pwsh.exe"
            } else {
                "powershell.exe"
            }
        })
    }
    #[cfg(not(windows))]
    {
        "pwsh"
    }
}

#[cfg(windows)]
fn find_in_path(exe_name: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|dir| dir.join(exe_name).is_file()))
        .unwrap_or(false)
}

fn is_sensitive_env_var_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    if upper.starts_with("WALDO_") {
        return upper != "WALDO_REDUCE_MOTION";
    }
    upper.ends_with("_SECRET")
        || upper.ends_with("_TOKEN")
        || upper.ends_with("_PASSWORD")
        || upper.ends_with("_PASSWD")
        || upper.ends_with("_API_KEY")
        || upper.ends_with("_PRIVATE_KEY")
        || matches!(
            upper.as_str(),
            "AWS_SECRET_ACCESS_KEY"
                | "AWS_SESSION_TOKEN"
                | "GITHUB_TOKEN"
                | "GH_TOKEN"
                | "OPENAI_API_KEY"
                | "ANTHROPIC_API_KEY"
                | "GEMINI_API_KEY"
                | "GOOGLE_API_KEY"
        )
}

fn prepare_command_env(cmd: &mut Command, cwd: &Path) {
    cmd.current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    // Strip Waldo internal secrets & host cloud API credentials from spawned shell environments.
    for (key, _) in std::env::vars_os() {
        if let Some(name) = key.to_str()
            && is_sensitive_env_var_name(name)
        {
            cmd.env_remove(&key);
        }
    }

    // Put Unix child shell in its own process group (`pgid == pid`) so timeouts kill all descendants.
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }

    // Prevent console window flashing when spawning PowerShell/CLI tools from the Windows GUI app.
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    if let Some(augmented) = cached_augmented_developer_path() {
        cmd.env("PATH", augmented);
    }
}

fn cached_augmented_developer_path() -> Option<&'static OsString> {
    static CACHED_PATH: OnceLock<Option<OsString>> = OnceLock::new();
    CACHED_PATH
        .get_or_init(compute_augmented_developer_path)
        .as_ref()
}

fn compute_augmented_developer_path() -> Option<OsString> {
    let current = std::env::var_os("PATH").unwrap_or_default();
    let mut dirs: Vec<PathBuf> = std::env::split_paths(&current).collect();
    let home = user_home_dir();

    let mut extras = vec![
        home.join(".cargo").join("bin"),
        home.join(".local").join("bin"),
    ];
    #[cfg(windows)]
    {
        extras.push(home.join("scoop").join("shims"));
    }
    #[cfg(target_os = "macos")]
    {
        extras.push(PathBuf::from("/opt/homebrew/bin"));
        extras.push(PathBuf::from("/opt/homebrew/sbin"));
        extras.push(PathBuf::from("/usr/local/bin"));
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        extras.push(PathBuf::from("/usr/local/bin"));
    }

    let mut changed = false;
    for candidate in extras {
        if candidate.is_dir() && !dirs.iter().any(|d| d == &candidate) {
            dirs.push(candidate);
            changed = true;
        }
    }

    if changed {
        std::env::join_paths(dirs).ok()
    } else {
        None
    }
}
