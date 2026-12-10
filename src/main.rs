#![cfg_attr(
    all(windows, feature = "gui", not(debug_assertions)),
    windows_subsystem = "windows"
)]

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tracing_subscriber::EnvFilter;
use waldo::audit::AuditLogger;
use waldo::config::{
    Config, PersistedSecrets, SecurityMode, TransportMode, default_user_config_path,
    load_or_bootstrap_user_config, secrets_path_for_config, user_data_dir, write_private_file,
};
use waldo::file_queue::FileMutationQueue;
use waldo::mcp::McpDispatcher;
use waldo::mcp::http::{HttpState, SessionStore, serve_http};
use waldo::mcp::stdio::serve_stdio;
use waldo::oauth::OAuthService;
use waldo::tools::ToolRegistry;

const EXAMPLE_CONFIG: &str = include_str!("../waldo.example.toml");

#[derive(Parser)]
#[command(
    name = "waldo",
    version,
    about = "Compliant remote-to-local MCP server inspired by pi-agent tools"
)]
struct Cli {
    #[cfg(feature = "gui")]
    #[command(subcommand)]
    command: Option<Commands>,

    #[cfg(not(feature = "gui"))]
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliTransport {
    Http,
    Stdio,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliSecurityMode {
    ReadOnly,
    WorkspaceWrite,
    Full,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the Waldo MCP server (headless CLI mode)
    Serve {
        /// Path to TOML configuration file (defaults to user config ~/.config/waldo/waldo.toml)
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Override transport mode
        #[arg(long)]
        transport: Option<CliTransport>,
        /// Override HTTP bind address (e.g. 127.0.0.1:8787)
        #[arg(long)]
        bind: Option<String>,
        /// Override security mode
        #[arg(long)]
        mode: Option<CliSecurityMode>,
        /// Override allowed workspace root directories (repeatable)
        #[arg(long = "root")]
        roots: Vec<PathBuf>,
        /// Allow unauthenticated HTTP access (local debugging ONLY)
        #[arg(long)]
        allow_unauthenticated: bool,
    },
    /// Launch the native CPUI desktop console for OAuth, status, audit logs, and settings
    #[cfg(feature = "gui")]
    Gui {
        /// Path to TOML configuration file (defaults to user config ~/.config/waldo/waldo.toml)
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Override HTTP bind address (e.g. 127.0.0.1:8787)
        #[arg(long)]
        bind: Option<String>,
        /// Override security mode
        #[arg(long)]
        mode: Option<CliSecurityMode>,
        /// Override allowed workspace root directories (repeatable)
        #[arg(long = "root")]
        roots: Vec<PathBuf>,
        /// Allow unauthenticated HTTP access (local debugging ONLY)
        #[arg(long)]
        allow_unauthenticated: bool,
    },
    /// Generate a starter waldo.toml configuration file
    Init {
        /// Destination config file path (defaults to user config ~/.config/waldo/waldo.toml)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Overwrite if file already exists
        #[arg(long)]
        force: bool,
    },
    /// Validate configuration, persisted user directories, workspace sandbox roots, and auth settings
    Check {
        /// Path to TOML configuration file (defaults to user config ~/.config/waldo/waldo.toml)
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
}

fn resolve_cli_config_and_secrets(
    explicit_path: Option<PathBuf>,
) -> Result<(Config, PathBuf, PersistedSecrets)> {
    match explicit_path {
        Some(path) => {
            let cfg = Config::load_from_file(&path)?;
            let secrets = PersistedSecrets::load_or_init_for_config(&cfg, &path)?;
            Ok((cfg, path, secrets))
        }
        None => load_or_bootstrap_user_config(),
    }
}

fn main() -> Result<()> {
    attach_windows_parent_console_if_cli();
    let cli = Cli::parse();

    #[cfg(feature = "gui")]
    let command = cli.command.unwrap_or(Commands::Gui {
        config: None,
        bind: None,
        mode: None,
        roots: Vec::new(),
        allow_unauthenticated: false,
    });

    #[cfg(not(feature = "gui"))]
    let command = cli.command;

    match command {
        Commands::Init { output, force } => {
            let target = output.unwrap_or_else(default_user_config_path);
            if target.exists() && !force {
                anyhow::bail!(
                    "{} already exists. Use --force to overwrite.",
                    target.display()
                );
            }
            if let Some(parent) = target.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            write_private_file(&target, EXAMPLE_CONFIG)
                .with_context(|| format!("Failed to write {}", target.display()))?;
            println!("Created config file: {}", target.display());
            Ok(())
        }
        Commands::Check { config } => {
            let (cfg, resolved_path, secrets) = resolve_cli_config_and_secrets(config)?;
            let _registry =
                ToolRegistry::from_config(&cfg, Arc::new(FileMutationQueue::new()))?;
            let workspaces = cfg.effective_workspaces();
            let enabled = cfg.effective_enabled_tools();
            let auth_status = match (
                cfg.resolve_oauth_secrets_with_store(Some(&secrets)),
                cfg.resolve_auth_token_with_store(Some(&secrets)),
            ) {
                (Ok(Some(_)), Ok(Some(_))) => {
                    "OAuth 2.1 (local approval) + optional static Bearer token".to_string()
                }
                (Ok(Some((secret_opt, pw_opt))), _) => format!(
                    "OAuth 2.1 + Local Approval (client_id={}, client_secret={}, static_password={})",
                    cfg.oauth.client_id.as_deref().unwrap_or("dynamic"),
                    if secret_opt.is_some() {
                        "set"
                    } else {
                        "none (PKCE)"
                    },
                    if pw_opt.is_some() {
                        "override"
                    } else {
                        "none (zero static secret)"
                    }
                ),
                (Err(e), _) => format!("OAUTH NOT READY ({e})"),
                (Ok(None), Ok(Some(_))) => "Static Bearer token ready".to_string(),
                (Ok(None), Ok(None)) => "Unauthenticated (allowed)".to_string(),
                (Ok(None), Err(e)) => format!("NOT READY ({e})"),
            };

            println!("Config OK: {}", resolved_path.display());
            println!(
                "  Secrets File  : {}",
                secrets_path_for_config(&resolved_path).display()
            );
            println!("  Data Dir      : {}", user_data_dir().display());
            println!("  Transport     : {:?}", cfg.server.transport);
            if cfg.server.transport == TransportMode::Http {
                println!("  Bind          : {}", cfg.server.bind);
                println!("  Auth          : {auth_status}");
            }
            println!("  Workspaces ({}):", workspaces.len());
            for ws in &workspaces {
                println!(
                    "    - {} [id={}] -> {} (mode={:?}, require_git={})",
                    ws.alias,
                    ws.id,
                    ws.path.display(),
                    ws.mode,
                    ws.require_git_repo_for_write
                );
            }
            println!("  Enabled Tools : {}", enabled.join(", "));
            if let Some(ref audit_path) = cfg.audit.log_file {
                println!("  Audit Log     : {}", audit_path.display());
            }
            Ok(())
        }
        #[cfg(feature = "gui")]
        Commands::Gui {
            config,
            bind,
            mode,
            roots,
            allow_unauthenticated,
        } => {
            let (mut cfg, resolved_path, _secrets) = resolve_cli_config_and_secrets(config)?;
            cfg.server.transport = TransportMode::Http;
            apply_overrides(&mut cfg, None, bind, mode, roots, allow_unauthenticated);
            cfg.validate()?;
            init_tracing(TransportMode::Http);
            waldo::gui::run_gui(cfg, Some(resolved_path))
        }
        Commands::Serve {
            config,
            transport,
            bind,
            mode,
            roots,
            allow_unauthenticated,
        } => {
            let (mut cfg, resolved_path, secrets) = resolve_cli_config_and_secrets(config)?;
            apply_overrides(
                &mut cfg,
                transport,
                bind,
                mode,
                roots,
                allow_unauthenticated,
            );
            cfg.validate()?;
            init_tracing(cfg.server.transport);

            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("Failed to initialize Tokio runtime")?;
            rt.block_on(run_serve(cfg, resolved_path, secrets))
        }
    }
}

fn apply_overrides(
    cfg: &mut Config,
    transport: Option<CliTransport>,
    bind: Option<String>,
    mode: Option<CliSecurityMode>,
    roots: Vec<PathBuf>,
    allow_unauthenticated: bool,
) {
    if let Some(t) = transport {
        cfg.server.transport = match t {
            CliTransport::Http => TransportMode::Http,
            CliTransport::Stdio => TransportMode::Stdio,
        };
    }
    if let Some(b) = bind {
        cfg.server.bind = b;
    }
    if !roots.is_empty() {
        cfg.security.allowed_roots = roots;
        cfg.workspaces.clear();
        cfg.ensure_workspaces_populated();
    }
    if let Some(m) = mode {
        let target_mode = match m {
            CliSecurityMode::ReadOnly => SecurityMode::ReadOnly,
            CliSecurityMode::WorkspaceWrite => SecurityMode::WorkspaceWrite,
            CliSecurityMode::Full => SecurityMode::Full,
        };
        cfg.security.mode = target_mode;
        for ws in &mut cfg.workspaces {
            ws.mode = target_mode;
        }
    }
    if allow_unauthenticated {
        cfg.server.allow_unauthenticated = true;
    }
}

async fn run_serve(cfg: Config, config_path: PathBuf, secrets: PersistedSecrets) -> Result<()> {
    let enabled_tools = cfg.effective_enabled_tools();
    let registry = Arc::new(ToolRegistry::from_config(
        &cfg,
        Arc::new(FileMutationQueue::new()),
    )?);
    let audit = Arc::new(AuditLogger::from_config(&cfg.audit));
    let dispatcher = Arc::new(McpDispatcher::new(registry, audit));

    tracing::info!(
        workspaces = cfg.effective_workspaces().len(),
        tools = ?enabled_tools,
        "Waldo initialized"
    );

    match cfg.server.transport {
        TransportMode::Http => {
            let oauth = match cfg.resolve_oauth_secrets_with_store(Some(&secrets))? {
                Some((client_secret, approve_password)) => {
                    let svc = OAuthService::new(
                        &cfg.oauth,
                        client_secret,
                        approve_password,
                        cfg.security.mode,
                        enabled_tools.clone(),
                    );
                    svc.restore_persisted_clients(&secrets.oauth_clients);
                    svc.restore_persisted_access_tokens(&secrets.oauth_access_tokens);
                    svc.restore_persisted_refresh_tokens(&secrets.oauth_refresh_tokens);

                    // Persist newly registered clients & rotated tokens (SHA-256 digests) in background
                    let secrets_file = secrets_path_for_config(&config_path);
                    let svc_bg = svc.clone();
                    let primary_cid = cfg.oauth.client_id.clone();
                    let mut rx = svc.subscribe();
                    let mut persisted = secrets.clone();
                    tokio::spawn(async move {
                        loop {
                            match rx.recv().await {
                                Ok(()) => {
                                    // Coalesce burst token/client mutations into a single non-blocking disk fsync.
                                    tokio::time::sleep(Duration::from_millis(250)).await;
                                    while matches!(
                                        rx.try_recv(),
                                        Ok(())
                                            | Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_))
                                    ) {}

                                    persisted.oauth_approve_password = svc_bg.approve_password();
                                    persisted.oauth_clients = svc_bg.export_persisted_clients();
                                    persisted.oauth_access_tokens =
                                        svc_bg.export_persisted_access_tokens();
                                    persisted.oauth_refresh_tokens =
                                        svc_bg.export_persisted_refresh_tokens();
                                    if let Some(ref cid) = primary_cid
                                        && let Some(sec) = svc_bg.client_secret(cid)
                                    {
                                        persisted.oauth_client_secret = Some(sec);
                                    }
                                    let snapshot = persisted.clone();
                                    let path = secrets_file.clone();
                                    let _ = tokio::task::spawn_blocking(move || {
                                        let _ = snapshot.save_to_file(&path);
                                    })
                                    .await;
                                }
                                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                                    continue;
                                }
                                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                            }
                        }
                    });
                    Some(svc)
                }
                None => None,
            };
            let auth_token = cfg.resolve_auth_token_with_store(Some(&secrets))?;
            if auth_token.is_none() && oauth.is_none() {
                tracing::warn!(
                    "Running HTTP server WITHOUT authentication. Never expose an unauthenticated server to the public internet."
                );
            }
            let state = HttpState {
                dispatcher,
                auth_token,
                oauth,
                security_mode: cfg.security.mode,
                sessions: SessionStore::new(),
            };
            serve_http(&cfg.server.bind, state).await
        }
        TransportMode::Stdio => serve_stdio(dispatcher).await,
    }
}

#[cfg(windows)]
fn attach_windows_parent_console_if_cli() {
    // When compiled with `windows_subsystem = "windows"`, double-clicking `waldo.exe` opens no
    // console window. If invoked from PowerShell/cmd with CLI flags (other than piped stdio MCP),
    // re-attach to the parent console so `--help`, `check`, and logs display normally.
    let args: Vec<String> = std::env::args().collect();
    if args.len() <= 1 {
        return;
    }
    let is_stdio = args.iter().any(|a| a.eq_ignore_ascii_case("stdio"));
    if is_stdio {
        return;
    }
    const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
    unsafe extern "system" {
        fn AttachConsole(dw_process_id: u32) -> i32;
    }
    // SAFETY: `AttachConsole(ATTACH_PARENT_PROCESS)` is a standard Win32 kernel32 call with no
    // pointer arguments; failure (return 0) is harmless when no parent console exists.
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

#[cfg(not(windows))]
fn attach_windows_parent_console_if_cli() {}

fn init_tracing(transport: TransportMode) {
    // Suppress harmless `sctk_adwaita::buttons` warnings when the user's Linux GTK/GNOME
    // `button-layout` includes `icon` on Wayland client-side decorations.
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,sctk_adwaita=error"));
    // In stdio mode, stdout carries JSON-RPC frames, so always log to stderr.
    let _ = transport;
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
}
