#![cfg_attr(
    all(windows, feature = "gui", not(debug_assertions)),
    windows_subsystem = "windows"
)]

use anyhow::{Context, Result};
#[cfg(any(not(feature = "gui"), target_os = "linux"))]
use clap::CommandFactory;
use clap::{Parser, Subcommand, ValueEnum};
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tracing_subscriber::EnvFilter;
use waldo::audit::AuditLogger;
use waldo::cluster::{
    ActiveInviteInfo, ClusterManager, UpstreamPhase,
    crypto::NodeIdentity,
    extract_port_from_bind,
    protocol::{
        LocalAdminAirlockDecisionRequest, LocalAdminInviteRequest, LocalAdminKnockDecisionRequest,
        LocalAdminOAuthDecisionRequest, LocalAdminOAuthRevokeRequest,
        LocalAdminRemoteHubCommandRequest, LocalAdminRevokeRequest, RemoteAdminAction,
    },
};
use waldo::config::{
    Config, DEFAULT_HTTP_PORT, InstanceLock, PersistedSecrets, SecurityMode, TransportMode,
    default_user_config_path, load_or_bootstrap_user_config, load_readonly_user_config,
    secrets_path_for_config, user_data_dir, write_private_file,
};
use waldo::file_queue::FileMutationQueue;
use waldo::i18n::Language;
use waldo::mcp::McpDispatcher;
use waldo::mcp::http::{
    HttpState, SessionStore, serve_cluster_http_with_shutdown, serve_http,
    serve_mcp_only_http_with_shutdown, shutdown_signal,
};
use waldo::mcp::stdio::{StdioRuntimeOptions, serve_stdio_with_options};
use waldo::oauth::OAuthService;
use waldo::tools::ToolRegistry;
use waldo::update::{EditionSwitch, RELEASES_PAGE, UpdatePhase, Updater, format_bytes};

const EXAMPLE_CONFIG: &str = include_str!("../waldo.example.toml");

#[derive(Parser)]
#[command(
    name = "waldo",
    version,
    about = "Compliant remote-to-local MCP server inspired by pi-agent tools"
)]
struct Cli {
    /// Internal capability probe returning exit code 0 when compiled with the native GPUI desktop feature
    #[arg(long, hide = true)]
    has_gui: bool,

    /// Internal restart handoff flag waiting for the previous desktop process to exit
    #[cfg(target_os = "linux")]
    #[arg(long, hide = true)]
    after_update: bool,

    /// Install the Linux XDG application menu entry, icon theme files, and desktop shortcut
    #[cfg(all(target_os = "linux", feature = "gui"))]
    #[arg(long)]
    install_desktop: bool,

    #[command(subcommand)]
    command: Option<Commands>,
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

impl From<CliSecurityMode> for SecurityMode {
    fn from(val: CliSecurityMode) -> Self {
        match val {
            CliSecurityMode::ReadOnly => SecurityMode::ReadOnly,
            CliSecurityMode::WorkspaceWrite => SecurityMode::WorkspaceWrite,
            CliSecurityMode::Full => SecurityMode::Full,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Start the Waldo peer node / MCP server (headless CLI mode)
    Serve {
        /// Path to TOML configuration file (defaults to user config ~/.config/waldo/waldo.toml)
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Override MCP transport mode (`http` or `stdio`)
        #[arg(long)]
        transport: Option<CliTransport>,
        /// Override MCP HTTP bind address (e.g. 127.0.0.1:8787)
        #[arg(long)]
        bind: Option<String>,
        /// Override dedicated Cluster mesh bind address (e.g. 10.8.0.1:8788, isolated from public MCP bind)
        #[arg(long)]
        cluster_bind: Option<String>,
        /// Explicitly enable both HTTP and Stdio MCP Server surfaces
        #[arg(long, conflicts_with = "no_mcp")]
        mcp: bool,
        /// Disable both HTTP and Stdio MCP Server surfaces (run as a pure Peer Worker and/or Management Node)
        #[arg(long, conflicts_with = "mcp")]
        no_mcp: bool,
        /// Explicitly enable the HTTP MCP Server (`server.mcp_http_enabled`)
        #[arg(long, conflicts_with = "no_http_mcp")]
        http_mcp: bool,
        /// Disable the HTTP MCP Server (`server.mcp_http_enabled`)
        #[arg(long, conflicts_with = "http_mcp")]
        no_http_mcp: bool,
        /// Explicitly enable the Stdio MCP Server (`server.mcp_stdio_enabled`)
        #[arg(long, conflicts_with = "no_stdio_mcp")]
        stdio_mcp: bool,
        /// Disable the Stdio MCP Server (`server.mcp_stdio_enabled`)
        #[arg(long, conflicts_with = "stdio_mcp")]
        no_stdio_mcp: bool,
        /// Explicitly enable the Management Node feature
        #[arg(long, conflicts_with = "no_management")]
        management: bool,
        /// Disable the Management Node feature (lock down local enrollment approvals)
        #[arg(long, conflicts_with = "management")]
        no_management: bool,
        /// Reject inbound worker node tunnel connections (outbound worker tunnels only)
        #[arg(long)]
        no_accept_workers: bool,
        /// Do not share local host workspaces with MCP clients or paired peers
        #[arg(long)]
        no_local_workspaces: bool,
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
    /// Start Waldo in local Stdio MCP mode (shortcut for `waldo serve --transport stdio`)
    Stdio {
        /// Path to TOML configuration file (defaults to user config ~/.config/waldo/waldo.toml)
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Override security mode
        #[arg(long)]
        mode: Option<CliSecurityMode>,
        /// Override allowed workspace root directories (repeatable)
        #[arg(long = "root")]
        roots: Vec<PathBuf>,
    },
    /// Launch the native GPUI desktop console for OAuth, status, worker nodes, audit logs, and settings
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
    /// Check GitHub Releases and upgrade Waldo online (SHA-256 verified)
    Update {
        /// Only check whether a newer stable release is available without installing
        #[arg(long)]
        check: bool,
        /// Skip interactive confirmation prompt when installing an available update
        #[arg(short = 'y', long = "yes")]
        yes: bool,
        /// Switch or upgrade a Headless portable installation to the full Desktop GUI edition
        #[arg(long, conflicts_with = "headless")]
        gui: bool,
        /// Switch or upgrade a Desktop portable installation to the zero-GUI Headless edition
        #[arg(long, conflicts_with = "gui")]
        headless: bool,
    },
    /// Manage distributed peer worker node identity, pairing, and upstream hubs
    Node {
        #[command(subcommand)]
        action: NodeCommands,
    },
    /// Inspect and approve/reject/revoke MCP OAuth 2.1 authorization requests & client tokens (local or remote Hub)
    Oauth {
        #[command(subcommand)]
        action: OauthCommands,
    },
}

#[derive(Subcommand)]
enum OauthCommands {
    /// List pending MCP OAuth 2.1 authorization requests (on this node and any connected managed Hubs)
    Pending {
        /// Path to TOML configuration file
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Approve a pending MCP OAuth 2.1 authorization request by pairing code or nonce
    Approve {
        /// One-time pairing code (e.g. `ABCD-1234`) or `nonce`
        target: String,
        /// Target remote Hub ID or alias (omit to approve on local daemon, or auto-select if on remote hub)
        #[arg(long)]
        hub: Option<String>,
        /// Path to TOML configuration file
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Reject a pending MCP OAuth 2.1 authorization request by pairing code or nonce
    Reject {
        /// One-time pairing code or `nonce`
        target: String,
        /// Target remote Hub ID or alias
        #[arg(long)]
        hub: Option<String>,
        /// Path to TOML configuration file
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// List registered OAuth 2.1 clients and active token counts
    Clients {
        /// Path to TOML configuration file
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Revoke active OAuth 2.1 access & refresh tokens for a client (or `--all` locally)
    Revoke {
        /// Client ID whose tokens should be revoked
        client_id: Option<String>,
        /// Revoke tokens for all clients on local daemon
        #[arg(long)]
        all: bool,
        /// Target remote Hub ID or alias
        #[arg(long)]
        hub: Option<String>,
        /// Path to TOML configuration file
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum NodeCommands {
    /// Display local Ed25519 node identity, trusted worker nodes, and upstream gateways
    Status {
        /// Path to TOML configuration file
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Mint a single-use `waldo://join/<ticket>` enrollment URI on a running Waldo node (or remote Hub)
    Invite {
        /// Path to TOML configuration file
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Invite expiration TTL in seconds (30..=3600)
        #[arg(long, default_value_t = 300)]
        ttl: u64,
        /// Explicit external WebSocket Gateway URL (e.g. `wss://waldo.example.com/cluster/tunnel`)
        #[arg(long)]
        url: Option<String>,
        /// Legacy manager-role metadata (current paired peers can manage in either direction)
        #[arg(long)]
        grant_management: bool,
        /// Pre-approve the single-use ticket so pairing completes without an extra interactive SAS confirmation step
        #[arg(long)]
        pre_approve: bool,
        /// Mint the invite remotely on a connected Hub where this node is a trusted manager
        #[arg(long)]
        hub: Option<String>,
    },
    /// List pending 6-digit SAS Node Pairing Airlocks (local and across connected managed Hubs)
    Pending {
        /// Path to TOML configuration file
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Approve a pending worker node in the SAS Pairing Airlock (by 6-digit SAS code or pairing ID)
    Approve {
        /// 6-digit SAS code (e.g. `482910` or `"482 · 910"`) or `pairing_id`
        target: String,
        /// Gateway-side capability ceiling granted to this worker node
        #[arg(long, value_enum, default_value_t = CliSecurityMode::WorkspaceWrite)]
        ceiling: CliSecurityMode,
        /// Also grant remote Management Node privileges to this peer
        #[arg(long)]
        grant_management: bool,
        /// Approve remotely on a connected Hub ID or alias
        #[arg(long)]
        hub: Option<String>,
        /// Path to TOML configuration file
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Reject and block a pending worker node in the SAS Pairing Airlock
    Reject {
        /// 6-digit SAS code or `pairing_id`
        target: String,
        /// Reject remotely on a connected Hub ID or alias
        #[arg(long)]
        hub: Option<String>,
        /// Path to TOML configuration file
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Accept an incoming LAN pairing invitation and join that LAN Gateway as a Worker Node
    AcceptKnock {
        /// `knock_id` or Gateway public key fingerprint from `waldo node pending`
        knock_id: String,
        /// Restrict exposed local workspaces to specific IDs/aliases (repeatable; omit to expose all)
        #[arg(long = "expose")]
        expose: Vec<String>,
        /// Path to TOML configuration file
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Pair this Waldo instance as a Worker Node with a remote Gateway via `waldo://join/...`
    Join {
        /// Single-use `waldo://join/<ticket>` URI generated on the target Gateway
        uri: String,
        /// Path to TOML configuration file
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Custom display alias for the upstream Gateway
        #[arg(long)]
        alias: Option<String>,
        /// Restrict exposed local workspaces to specific IDs/aliases (repeatable; omit to expose all)
        #[arg(long = "expose")]
        expose: Vec<String>,
    },
    /// Remove a paired worker node or upstream gateway (live if daemon is running, or persisted on disk)
    Revoke {
        /// Worker `node_id` / alias or upstream gateway `id` / alias to remove
        target: String,
        /// Revoke a worker remotely on a connected Hub ID or alias
        #[arg(long)]
        hub: Option<String>,
        /// Path to TOML configuration file
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
}

fn resolve_cli_config_and_secrets_readonly(
    explicit_path: Option<PathBuf>,
) -> Result<(Config, PathBuf, PersistedSecrets, bool, bool)> {
    match explicit_path {
        Some(path) => {
            let mut cfg = Config::load_from_file(&path)?;
            cfg.ensure_workspaces_populated();
            let (secrets, secrets_existed) =
                PersistedSecrets::load_readonly_for_config(&cfg, &path);
            Ok((cfg, path, secrets, true, secrets_existed))
        }
        None => load_readonly_user_config(),
    }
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

fn main() {
    configure_windows_gpui_defaults();
    attach_windows_parent_console_if_cli();
    install_windows_gui_panic_hook();

    if let Err(err) = try_main() {
        report_fatal_startup_error(&err);
        std::process::exit(1);
    }
}

fn try_main() -> Result<()> {
    let cli = Cli::parse();

    if cli.has_gui {
        std::process::exit(if cfg!(feature = "gui") { 0 } else { 1 });
    }

    #[cfg(all(target_os = "linux", feature = "gui"))]
    if cli.install_desktop {
        return waldo::desktop_entry::install();
    }

    #[cfg(target_os = "linux")]
    if cli.after_update {
        waldo::update::wait_for_old_desktop()?;
    }

    #[cfg(all(feature = "gui", target_os = "linux"))]
    let explicit_gui = matches!(cli.command, Some(Commands::Gui { .. }));

    #[cfg(feature = "gui")]
    let command = cli.command.unwrap_or(Commands::Gui {
        config: None,
        bind: None,
        mode: None,
        roots: Vec::new(),
        allow_unauthenticated: false,
    });

    #[cfg(not(feature = "gui"))]
    let Some(command) = cli.command else {
        if let Some(gui_bin) = find_installed_gui_binary() {
            return forward_to_installed_gui_binary(&gui_bin);
        }
        let _ = Cli::command().print_help();
        println!();
        match Language::detect_env() {
            Language::ZhCn => println!(
                "提示：当前为无 GUI 版本（Headless）。运行 `waldo serve` 启动 MCP 服务端，或使用 `waldo update --gui` / 安装桌面包切换至 GUI 完整版。"
            ),
            Language::EnUs => println!(
                "Tip: Headless build active. Run `waldo serve` to start the MCP server, or `waldo update --gui` / install a Desktop package to use the GUI."
            ),
        }
        std::process::exit(2);
    };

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
            let (cfg, resolved_path, secrets, cfg_existed, secrets_existed) =
                resolve_cli_config_and_secrets_readonly(config)?;
            let _registry = ToolRegistry::from_config(&cfg, Arc::new(FileMutationQueue::new()))?;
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
                (Ok(None), Err(_)) if !secrets_existed => {
                    "Static Bearer token (will be generated on first launch)".to_string()
                }
                (Ok(None), Err(e)) => format!("NOT READY ({e})"),
            };

            println!(
                "Config OK: {}{}",
                resolved_path.display(),
                if cfg_existed {
                    ""
                } else {
                    " (default preview; not yet created on disk)"
                }
            );
            println!(
                "  Secrets File  : {}{}",
                secrets_path_for_config(&resolved_path).display(),
                if secrets_existed {
                    ""
                } else {
                    " (not yet created on disk)"
                }
            );
            println!("  Data Dir      : {}", user_data_dir().display());
            println!(
                "  MCP (HTTP)    : enabled={} (bind={})",
                cfg.server.mcp_http_enabled, cfg.server.bind
            );
            println!("  MCP (Stdio)   : enabled={}", cfg.server.mcp_stdio_enabled);
            println!(
                "  Local Share   : expose_local_workspaces={}",
                cfg.server.expose_local_workspaces
            );
            if cfg.server.mcp_http_enabled {
                println!("  Auth          : {auth_status}");
            }
            if let Some(ref cb) = cfg.cluster.cluster_bind {
                println!("  Cluster Bind  : {cb}");
            }
            if !cfg.cluster.cluster_allow_cidrs.is_empty() {
                println!(
                    "  Cluster CIDRs : {}",
                    cfg.cluster.cluster_allow_cidrs.join(", ")
                );
            }
            println!(
                "  Workspaces ({}){}:",
                workspaces.len(),
                if cfg.server.expose_local_workspaces {
                    ""
                } else {
                    " (local sharing disabled for MCP and peers)"
                }
            );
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
            println!(
                "  Peer Node     : {} [id={}] (enabled={}, management={}, accept_workers={}, lan_discovery={})",
                cfg.cluster.node_alias,
                cfg.cluster.node_id,
                cfg.cluster.enabled,
                cfg.cluster.management_enabled,
                cfg.cluster.accept_workers,
                cfg.cluster.lan_discovery
            );
            if !secrets.trusted_workers.is_empty() {
                println!("  Trusted Nodes : {}", secrets.trusted_workers.len());
            }
            if !cfg.cluster.upstreams.is_empty() {
                println!("  Upstreams     : {}", cfg.cluster.upstreams.len());
            }
            if let Some(ref audit_path) = cfg.audit.log_file {
                println!("  Audit Log     : {}", audit_path.display());
            }
            Ok(())
        }
        Commands::Update {
            check,
            yes,
            gui,
            headless,
        } => {
            let edition = if gui {
                Some(EditionSwitch::Gui)
            } else if headless {
                Some(EditionSwitch::Headless)
            } else {
                None
            };
            run_cli_update(check, yes, edition)
        }
        Commands::Node { action } => run_cli_node_command(action),
        Commands::Oauth { action } => run_cli_oauth_command(action),
        #[cfg(feature = "gui")]
        Commands::Gui {
            config,
            bind,
            mode,
            roots,
            allow_unauthenticated,
        } => {
            #[cfg(target_os = "linux")]
            if !has_linux_graphical_display() {
                if !explicit_gui {
                    let _ = Cli::command().print_help();
                    println!();
                    match Language::detect_env() {
                        Language::ZhCn => println!(
                            "未检测到图形显示环境 ($WAYLAND_DISPLAY / $DISPLAY)，已跳过打开桌面窗口；在 SSH 或无头环境下请直接运行 `waldo serve` 或 `waldo node` 子命令。"
                        ),
                        Language::EnUs => println!(
                            "No graphical display detected ($WAYLAND_DISPLAY / $DISPLAY). Use `waldo serve` or `waldo node` in SSH / headless environments."
                        ),
                    }
                    return Ok(());
                }
                anyhow::bail!(
                    "No graphical display detected ($WAYLAND_DISPLAY / $DISPLAY unset). Use `waldo serve` to run Waldo in headless mode."
                );
            }

            let (mut cfg, resolved_path, _secrets) = resolve_cli_config_and_secrets(config)?;
            apply_overrides(&mut cfg, None, bind, mode, roots, allow_unauthenticated);
            let _ = cfg.recover_missing_workspaces_for_gui();
            cfg.validate()?;
            init_tracing(TransportMode::Http);
            waldo::gui::run_gui(cfg, Some(resolved_path))
        }
        #[cfg(not(feature = "gui"))]
        Commands::Gui {
            config,
            bind,
            mode,
            roots,
            allow_unauthenticated,
        } => {
            let _ = (config, bind, mode, roots, allow_unauthenticated);
            if let Some(gui_bin) = find_installed_gui_binary() {
                return forward_to_installed_gui_binary(&gui_bin);
            }
            match Language::detect_env() {
                Language::ZhCn => anyhow::bail!(
                    "当前运行的是无 GUI 纯服务端版本（Headless），未包含桌面图形界面模块。\n\
                     你可以随时在保留全部工作区与已配对节点配置的前提下升级/加装 GUI 桌面完整版：\n  \
                     1. Linux 原地升级为桌面版：`waldo update --gui`\n  \
                     2. Linux / macOS 在线脚本切换：`curl -fsSL https://raw.githubusercontent.com/izhimu/Waldo/main/scripts/install-headless.sh | sh -s -- --gui`\n  \
                     3. 或从 GitHub Releases 安装对应平台的桌面安装包（DEB / RPM / AppImage / DMG / ZIP）：{RELEASES_PAGE}"
                ),
                Language::EnUs => anyhow::bail!(
                    "This executable is the Headless (no-GUI) build of Waldo.\n\
                     You can upgrade or install the full Desktop GUI edition anytime while keeping all existing workspaces & paired nodes:\n  \
                     1. Linux in-place switch to GUI: `waldo update --gui`\n  \
                     2. Linux / macOS online script: `curl -fsSL https://raw.githubusercontent.com/izhimu/Waldo/main/scripts/install-headless.sh | sh -s -- --gui`\n  \
                     3. Or install the Desktop package (DEB / RPM / AppImage / DMG / ZIP) from {RELEASES_PAGE}"
                ),
            }
        }
        Commands::Stdio {
            config,
            mode,
            roots,
        } => {
            let has_custom_overrides = mode.is_some() || !roots.is_empty();
            let (mut cfg, resolved_path, secrets) = resolve_cli_config_and_secrets(config)?;
            apply_overrides(
                &mut cfg,
                Some(CliTransport::Stdio),
                None,
                mode,
                roots,
                false,
            );
            cfg.validate()?;
            init_tracing(TransportMode::Stdio);

            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("Failed to initialize Tokio runtime")?;
            rt.block_on(run_serve(cfg, resolved_path, secrets, has_custom_overrides))
        }
        Commands::Serve {
            config,
            transport,
            bind,
            cluster_bind,
            mcp,
            no_mcp,
            http_mcp,
            no_http_mcp,
            stdio_mcp,
            no_stdio_mcp,
            management,
            no_management,
            no_accept_workers,
            no_local_workspaces,
            mode,
            roots,
            allow_unauthenticated,
        } => {
            let has_custom_overrides = mode.is_some()
                || !roots.is_empty()
                || mcp
                || no_mcp
                || http_mcp
                || no_http_mcp
                || stdio_mcp
                || no_stdio_mcp
                || no_local_workspaces;
            let (mut cfg, resolved_path, secrets) = resolve_cli_config_and_secrets(config)?;
            apply_overrides(
                &mut cfg,
                transport,
                bind,
                mode,
                roots,
                allow_unauthenticated,
            );
            if let Some(cb) = cluster_bind {
                let trimmed = cb.trim().to_string();
                cfg.cluster.cluster_bind = (!trimmed.is_empty()).then_some(trimmed);
            }
            if mcp {
                cfg.server.set_all_mcp_enabled(true);
            } else if no_mcp {
                cfg.server.set_all_mcp_enabled(false);
            }
            if http_mcp {
                cfg.server.mcp_http_enabled = true;
            } else if no_http_mcp {
                cfg.server.mcp_http_enabled = false;
            }
            if stdio_mcp {
                cfg.server.mcp_stdio_enabled = true;
            } else if no_stdio_mcp {
                cfg.server.mcp_stdio_enabled = false;
            }
            if management {
                cfg.cluster.management_enabled = true;
            } else if no_management {
                cfg.cluster.management_enabled = false;
            }
            if no_accept_workers {
                cfg.cluster.accept_workers = false;
            }
            if no_local_workspaces {
                cfg.server.expose_local_workspaces = false;
            }
            cfg.validate()?;
            init_tracing(cfg.server.transport);

            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("Failed to initialize Tokio runtime")?;
            rt.block_on(run_serve(cfg, resolved_path, secrets, has_custom_overrides))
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

async fn run_serve(
    cfg: Config,
    config_path: PathBuf,
    mut secrets: PersistedSecrets,
    has_custom_cli_overrides: bool,
) -> Result<()> {
    let enabled_tools = cfg.effective_enabled_tools();
    let registry = Arc::new(ToolRegistry::from_config(
        &cfg,
        Arc::new(FileMutationQueue::new()),
    )?);
    let audit = Arc::new(AuditLogger::from_config(&cfg.audit));
    let (node_identity, canonical_pkcs8) =
        NodeIdentity::from_pkcs8_b64_or_generate(secrets.node_identity_pkcs8_b64.as_deref())?;
    if secrets.node_identity_pkcs8_b64.as_deref() != Some(canonical_pkcs8.as_str()) {
        secrets.node_identity_pkcs8_b64 = Some(canonical_pkcs8);
        let _ = secrets.save_to_file(&secrets_path_for_config(&config_path));
    }
    let node_fp = node_identity.fingerprint().to_string();
    let node_identity = Arc::new(node_identity);
    let is_stdio_surface = cfg.server.transport == TransportMode::Stdio;
    let mut cluster_cfg = cfg.clone();
    if is_stdio_surface {
        cluster_cfg.cluster.lan_discovery = false;
    }
    let cluster = ClusterManager::new(
        &cluster_cfg,
        node_identity.clone(),
        &secrets.trusted_workers,
        registry.clone(),
        audit.clone(),
    );
    cluster.attach_config_path(config_path.clone());
    cluster.set_fallback_oauth_clients(&secrets.oauth_clients);
    let secrets_io_lock = cluster.secrets_io_lock();
    registry.attach_cluster(Arc::downgrade(&cluster));
    let dispatcher = Arc::new(McpDispatcher::new(registry.clone(), audit));
    dispatcher.set_mcp_http_enabled(cfg.server.mcp_http_enabled);
    dispatcher.set_mcp_stdio_enabled(cfg.server.mcp_stdio_enabled);
    cluster.attach_dispatcher(Arc::downgrade(&dispatcher));

    if is_stdio_surface {
        // Stdio MCP never acquires the exclusive daemon lock or binds listening TCP ports, so
        // multiple IDE/CLI sessions can run concurrently alongside `waldo gui` / `waldo serve`.
        let resident_daemon_active = match InstanceLock::acquire_for_config(&config_path) {
            Ok(probe_lock) => {
                drop(probe_lock);
                false
            }
            Err(_) => true,
        };
        if !resident_daemon_active && cfg.cluster.enabled && !cfg.cluster.upstreams.is_empty() {
            cluster.sync_background_runtime();
        }
        let daemon_bridge = (!has_custom_cli_overrides)
            .then(|| local_admin_endpoint_for_config(&cfg, &node_identity));
        let watch_config_path = (!has_custom_cli_overrides).then(|| config_path.clone());
        let res = serve_stdio_with_options(
            dispatcher,
            StdioRuntimeOptions {
                daemon_bridge,
                watch_config_path,
                local_registry: Some(registry),
            },
        )
        .await;
        cluster.stop_background_tasks();
        return res;
    }

    let need_http_mcp = cfg.server.mcp_http_enabled;
    let need_inbound_cluster = cfg.cluster.enabled
        && (cfg.cluster.accept_workers
            || cfg.cluster.management_enabled
            || cfg
                .cluster
                .cluster_bind
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()));

    tracing::info!(
        node_id = %cfg.cluster.node_id,
        node_alias = %cfg.cluster.node_alias,
        node_fp = %node_fp,
        mcp_http_enabled = cfg.server.mcp_http_enabled,
        mcp_stdio_enabled = cfg.server.mcp_stdio_enabled,
        management_enabled = cfg.cluster.management_enabled,
        accept_workers = cfg.cluster.accept_workers,
        expose_local_workspaces = cfg.server.expose_local_workspaces,
        workspaces = cfg.effective_workspaces().len(),
        tools = ?enabled_tools,
        "Waldo peer node initialized"
    );

    // Acquire exclusive instance lock for persistent daemons.
    let _instance_lock = Some(InstanceLock::acquire_for_config(&config_path)?);

    let shared_secrets = Arc::new(std::sync::Mutex::new(secrets.clone()));
    if cfg.cluster.enabled {
        let mut cluster_rx = cluster.subscribe();
        let cluster_bg = cluster.clone();
        let secrets_ref = shared_secrets.clone();
        let secrets_file = secrets_path_for_config(&config_path);
        let sec_io = secrets_io_lock.clone();
        tokio::spawn(async move {
            loop {
                match cluster_rx.recv().await {
                    Ok(()) => {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        while matches!(
                            cluster_rx.try_recv(),
                            Ok(()) | Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_))
                        ) {}
                        let next_workers = cluster_bg.export_trusted_workers();
                        let next_fb_clients = cluster_bg.export_fallback_oauth_clients();
                        let oauth_cfg_enabled = cfg.oauth.enabled;
                        let snap_secrets = {
                            let mut g = secrets_ref.lock().expect("secrets lock");
                            let mut dirty = false;
                            if g.trusted_workers != next_workers {
                                g.trusted_workers = next_workers;
                                dirty = true;
                            }
                            if !oauth_cfg_enabled && g.oauth_clients != next_fb_clients {
                                g.oauth_clients = next_fb_clients;
                                dirty = true;
                            }
                            dirty.then(|| g.clone())
                        };
                        if let Some(s) = snap_secrets {
                            let p = secrets_file.clone();
                            let io_lock = sec_io.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                let _guard = io_lock.lock().expect("secrets io lock");
                                let _ = s.save_to_file(&p);
                            })
                            .await;
                        }
                        let cluster_persist = cluster_bg.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            cluster_persist.persist_live_cluster_routing();
                        })
                        .await;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }

    let split_cluster_bind = cfg
        .cluster
        .cluster_bind
        .as_deref()
        .map(str::trim)
        .filter(|b| !b.is_empty() && *b != cfg.server.bind.trim())
        .map(String::from);
    let need_http_surface = need_http_mcp || need_inbound_cluster;

    if need_http_surface {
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

                let secrets_file = secrets_path_for_config(&config_path);
                let svc_bg = svc.clone();
                let primary_cid = cfg.oauth.client_id.clone();
                let mut rx = svc.subscribe();
                let secrets_ref = shared_secrets.clone();
                tokio::spawn(async move {
                    loop {
                        match rx.recv().await {
                            Ok(()) => {
                                tokio::time::sleep(Duration::from_millis(250)).await;
                                while matches!(
                                    rx.try_recv(),
                                    Ok(())
                                        | Err(tokio::sync::broadcast::error::TryRecvError::Lagged(
                                            _
                                        ))
                                ) {}

                                let snapshot = {
                                    let mut persisted = secrets_ref.lock().expect("secrets lock");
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
                                    persisted.clone()
                                };
                                let path = secrets_file.clone();
                                let io_lock = secrets_io_lock.clone();
                                let _ = tokio::task::spawn_blocking(move || {
                                    let _guard = io_lock.lock().expect("secrets io lock");
                                    let _ = snapshot.save_to_file(&path);
                                })
                                .await;
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        }
                    }
                });
                Some(svc)
            }
            None => None,
        };
        cluster.attach_oauth(oauth.clone());
        cluster.sync_background_runtime();

        let mut auth_cfg = cfg.clone();
        auth_cfg.server.mcp_http_enabled = true;
        let auth_token = match auth_cfg.resolve_auth_token_with_store(Some(&secrets)) {
            Ok(token) => token,
            Err(_) if !need_http_mcp => None,
            Err(err) => return Err(err),
        };
        cluster.set_mcp_auth_ready(
            auth_token.is_some() || oauth.is_some() || cfg.server.allow_unauthenticated,
        );
        if need_http_mcp && auth_token.is_none() && oauth.is_none() {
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

        let res = if !need_http_mcp
            && let Some(c_bind) = split_cluster_bind
                .as_deref()
                .filter(|_| cfg.cluster.enabled)
        {
            serve_cluster_http_with_shutdown(c_bind, cluster.clone(), shutdown_signal()).await
        } else if let Some(c_bind) = split_cluster_bind.filter(|_| cfg.cluster.enabled) {
            let (stop_tx, stop_rx1) = tokio::sync::watch::channel(false);
            let mut stop_rx2 = stop_rx1.clone();
            let mut stop_rx1_mut = stop_rx1;
            tokio::spawn(async move {
                shutdown_signal().await;
                let _ = stop_tx.send(true);
            });
            let mcp_fut = serve_mcp_only_http_with_shutdown(&cfg.server.bind, state, async move {
                let _ = stop_rx1_mut.changed().await;
            });
            let cluster_fut =
                serve_cluster_http_with_shutdown(&c_bind, cluster.clone(), async move {
                    let _ = stop_rx2.changed().await;
                });
            tokio::try_join!(mcp_fut, cluster_fut).map(|_| ())
        } else {
            serve_http(&cfg.server.bind, state).await
        };
        cluster.stop_background_tasks();
        res
    } else {
        cluster.sync_background_runtime();
        tracing::info!(
            upstreams = cfg.cluster.upstreams.len(),
            "Running in pure outbound Peer Worker mode (0 listening TCP ports)"
        );
        shutdown_signal().await;
        cluster.stop_background_tasks();
        Ok(())
    }
}

fn run_cli_node_command(action: NodeCommands) -> Result<()> {
    match action {
        NodeCommands::Status { config } => {
            let (cfg, cfg_path, secrets, _, _) = resolve_cli_config_and_secrets_readonly(config)?;
            let fp = secrets
                .node_identity_pkcs8_b64
                .as_deref()
                .and_then(|b64| NodeIdentity::from_pkcs8_b64_or_generate(Some(b64)).ok())
                .map(|(id, _)| id.fingerprint().to_string())
                .unwrap_or_else(|| "(generated on first launch)".to_string());

            println!("Waldo Cluster Node Status ({})", cfg_path.display());
            println!(
                "  Local Node ID : {} (alias: '{}')",
                cfg.cluster.node_id, cfg.cluster.node_alias
            );
            println!("  Ed25519 Key   : {fp}");
            println!(
                "  Capabilities  : mcp_http={}, mcp_stdio={}, management={}, accept_workers={}, lan_discovery={}",
                cfg.server.mcp_http_enabled,
                cfg.server.mcp_stdio_enabled,
                cfg.cluster.management_enabled,
                cfg.cluster.accept_workers,
                cfg.cluster.lan_discovery
            );
            println!("  Trusted Peers ({}):", secrets.trusted_workers.len());
            for tw in &secrets.trusted_workers {
                println!(
                    "    - {} ('{}') [{}/{}] ceiling={:?}{} fp={}",
                    tw.node_id,
                    tw.alias,
                    tw.os,
                    tw.arch,
                    tw.max_ceiling,
                    if tw.is_manager { " [MANAGER]" } else { "" },
                    tw.pubkey_fp
                );
            }
            println!("  Upstream Gateways ({}):", cfg.cluster.upstreams.len());
            for up in &cfg.cluster.upstreams {
                println!(
                    "    - {} ('{}') -> {} [enabled={}, fp={}]",
                    up.id, up.alias, up.url, up.enabled, up.gateway_pubkey_fp
                );
            }
            Ok(())
        }
        NodeCommands::Join {
            uri,
            config,
            alias,
            expose,
        } => {
            let (mut cfg, cfg_path, mut secrets) = resolve_cli_config_and_secrets(config)?;
            let (identity, pkcs8) = NodeIdentity::from_pkcs8_b64_or_generate(
                secrets.node_identity_pkcs8_b64.as_deref(),
            )?;
            if secrets.node_identity_pkcs8_b64.as_deref() != Some(pkcs8.as_str()) {
                secrets.node_identity_pkcs8_b64 = Some(pkcs8);
                secrets.save_to_file(&secrets_path_for_config(&cfg_path))?;
            }
            cfg.cluster.enabled = true;
            let mut runtime_cfg = cfg.clone();
            runtime_cfg.cluster.lan_discovery = false;

            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("Failed to initialize Tokio runtime")?;

            rt.block_on(async move {
                let registry = Arc::new(ToolRegistry::from_config(
                    &runtime_cfg,
                    Arc::new(FileMutationQueue::new()),
                )?);
                let audit = Arc::new(AuditLogger::from_config(&runtime_cfg.audit));
                let cluster = ClusterManager::new(
                    &runtime_cfg,
                    Arc::new(identity),
                    &secrets.trusted_workers,
                    registry,
                    audit,
                );
                let up = cluster.add_upstream_from_ticket(&uri, alias.as_deref(), expose)?;
                println!(
                    "Connecting to Gateway '{}' ({}) [pinned key: {}]…",
                    up.alias, up.url, up.gateway_pubkey_fp
                );

                let mut rx = cluster.subscribe();
                let mut printed_sas = None;
                let deadline = tokio::time::Instant::now() + Duration::from_secs(185);

                loop {
                    let snap = cluster.snapshot();
                    if let Some(st) = snap.upstreams.iter().find(|u| u.id == up.id) {
                        match &st.phase {
                            UpstreamPhase::WaitingSasApproval { sas_code } => {
                                if printed_sas.as_deref() != Some(sas_code.as_str()) {
                                    printed_sas = Some(sas_code.clone());
                                    println!("\n  ==========================================");
                                    println!("  SAS Verification Code :  {sas_code}");
                                    println!("  Verify and click Approve on Gateway Airlock");
                                    println!("  ==========================================\n");
                                }
                            }
                            UpstreamPhase::Connected {
                                assigned_node_id,
                                max_ceiling,
                                is_manager,
                            } => {
                                cfg.cluster.upstreams = cluster.export_upstreams();
                                if *is_manager {
                                    cfg.cluster.management_enabled = true;
                                }
                                cfg.save_to_file(&cfg_path)?;
                                cluster.stop_background_tasks();
                                println!(
                                    "Paired successfully as peer node '{}' (ceiling: {:?}{})!",
                                    assigned_node_id,
                                    max_ceiling,
                                    if *is_manager {
                                        ", Management Node privileges GRANTED"
                                    } else {
                                        ""
                                    }
                                );
                                println!("Saved upstream configuration to {}", cfg_path.display());
                                return Ok(());
                            }
                            UpstreamPhase::Disconnected { error }
                                if error.contains("rejected")
                                    || error.contains("pinning mismatch")
                                    || error.contains("Invalid")
                                    || error.contains("expired") =>
                            {
                                cluster.stop_background_tasks();
                                anyhow::bail!("Node pairing failed: {error}");
                            }
                            _ => {}
                        }
                    }

                    if tokio::time::Instant::now() >= deadline {
                        cluster.stop_background_tasks();
                        anyhow::bail!("Timed out waiting for Gateway SAS Airlock approval");
                    }
                    let _ = tokio::time::timeout(Duration::from_secs(1), rx.recv()).await;
                }
            })
        }
        NodeCommands::Invite {
            config,
            ttl,
            url,
            grant_management,
            pre_approve,
            hub,
        } => {
            let (base_url, admin_token) = resolve_local_admin_endpoint(config)?;
            if let Some(hub_id) = hub {
                let resp = call_local_admin_json(
                    reqwest::Method::POST,
                    &format!("{base_url}/cluster/local-admin/remote-hub"),
                    &admin_token,
                    Some(&serde_json::to_vec(&LocalAdminRemoteHubCommandRequest {
                        upstream_id: hub_id.clone(),
                        action: RemoteAdminAction::MintEnrollmentTicket {
                            ttl_secs: ttl,
                            grant_management,
                        },
                    })?),
                )?;
                let uri = resp["invite_uri"].as_str().unwrap_or("-");
                let gw_url = resp["invite_gw_url"].as_str().unwrap_or("-");
                println!(
                    "Single-Use Enrollment Invite Minted on Remote Hub '{hub_id}'{} (TTL: {ttl}s)",
                    if grant_management {
                        " [GRANTS MANAGEMENT NODE]"
                    } else {
                        ""
                    }
                );
                println!("  Hub URL       : {gw_url}");
                println!("  Join Command  : waldo node join \"{uri}\"");
                return Ok(());
            }

            let resp = call_local_admin_json(
                reqwest::Method::POST,
                &format!("{base_url}/cluster/local-admin/invite"),
                &admin_token,
                Some(&serde_json::to_vec(&LocalAdminInviteRequest {
                    ttl_secs: ttl,
                    gateway_ws_url: url,
                    grant_management,
                    pre_approve,
                    pre_approved_ceiling: None,
                })?),
            )?;
            let invite: ActiveInviteInfo = serde_json::from_value(resp)?;
            println!(
                "Single-Use Peer Node Enrollment Invite{} (TTL: {}s)",
                if invite.grant_management {
                    " [GRANTS MANAGEMENT NODE]"
                } else {
                    ""
                },
                invite.remaining_secs
            );
            println!("  Gateway URL   : {}", invite.gw_url);
            println!("  Pinned Key FP : {}", invite.pubkey_fp);
            println!("  Join Command  : waldo node join \"{}\"", invite.join_uri);
            Ok(())
        }
        NodeCommands::Pending { config } => {
            let (base_url, admin_token) = resolve_local_admin_endpoint(config)?;
            let status = call_local_admin_json(
                reqwest::Method::GET,
                &format!("{base_url}/cluster/local-admin/status"),
                &admin_token,
                None,
            )?;
            let airlocks = status["pending_airlocks"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            let knocks = status["pending_lan_knocks"]
                .as_array()
                .cloned()
                .unwrap_or_default();

            println!(
                "Local Pending SAS Node Pairing Airlocks ({}):",
                airlocks.len()
            );
            for item in &airlocks {
                let gm = if item["grant_management_requested"].as_bool() == Some(true) {
                    " [REQUESTS MANAGER]"
                } else {
                    ""
                };
                println!(
                    "  - SAS: [{}]  alias='{}'{} ({}/{}) addr={} fp={} id={} ({}s left)",
                    item["sas_code"].as_str().unwrap_or("-"),
                    item["alias"].as_str().unwrap_or("-"),
                    gm,
                    item["os"].as_str().unwrap_or("-"),
                    item["arch"].as_str().unwrap_or("-"),
                    item["remote_addr"].as_str().unwrap_or("-"),
                    item["pubkey_fp"].as_str().unwrap_or("-"),
                    item["pairing_id"].as_str().unwrap_or("-"),
                    item["remaining_secs"].as_u64().unwrap_or(0),
                );
            }
            if let Some(hubs) = status["managed_hubs"].as_array() {
                for hub in hubs {
                    let h_alias = hub["hub_alias"].as_str().unwrap_or("-");
                    let h_id = hub["upstream_id"].as_str().unwrap_or("-");
                    let r_airlocks = hub["pending_airlocks"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default();
                    println!(
                        "Remote Hub '{}' (--hub {}) Pending Node Airlocks ({}):",
                        h_alias,
                        h_id,
                        r_airlocks.len()
                    );
                    for item in &r_airlocks {
                        println!(
                            "  - SAS: [{}]  alias='{}' ({}/{}) addr={} fp={} id={} ({}s left)",
                            item["sas_code"].as_str().unwrap_or("-"),
                            item["alias"].as_str().unwrap_or("-"),
                            item["os"].as_str().unwrap_or("-"),
                            item["arch"].as_str().unwrap_or("-"),
                            item["remote_addr"].as_str().unwrap_or("-"),
                            item["pubkey_fp"].as_str().unwrap_or("-"),
                            item["pairing_id"].as_str().unwrap_or("-"),
                            item["remaining_secs"].as_u64().unwrap_or(0),
                        );
                    }
                }
            }
            println!(
                "Pending Incoming LAN Pairing Invitations ({}):",
                knocks.len()
            );
            for item in &knocks {
                println!(
                    "  - knock_id={}  gateway='{}' from={} fp={} ({}s left)",
                    item["knock_id"].as_str().unwrap_or("-"),
                    item["gateway_alias"].as_str().unwrap_or("-"),
                    item["sender_ip"].as_str().unwrap_or("-"),
                    item["gw_pubkey_fp"].as_str().unwrap_or("-"),
                    item["remaining_secs"].as_u64().unwrap_or(0),
                );
            }
            Ok(())
        }
        NodeCommands::Approve {
            target,
            ceiling,
            grant_management,
            hub,
            config,
        } => {
            let (base_url, admin_token) = resolve_local_admin_endpoint(config)?;
            if let Some(hub_id) = hub {
                let resp = call_local_admin_json(
                    reqwest::Method::POST,
                    &format!("{base_url}/cluster/local-admin/remote-hub"),
                    &admin_token,
                    Some(&serde_json::to_vec(&LocalAdminRemoteHubCommandRequest {
                        upstream_id: hub_id,
                        action: RemoteAdminAction::ApproveNodeAirlock {
                            target: target.clone(),
                            max_ceiling: ceiling.into(),
                            grant_management,
                        },
                    })?),
                )?;
                println!(
                    "{}",
                    resp["message"].as_str().unwrap_or("Approved remotely.")
                );
                return Ok(());
            }
            let resp = call_local_admin_json(
                reqwest::Method::POST,
                &format!("{base_url}/cluster/local-admin/airlock"),
                &admin_token,
                Some(&serde_json::to_vec(&LocalAdminAirlockDecisionRequest {
                    target: target.clone(),
                    approve: true,
                    max_ceiling: Some(ceiling.into()),
                    grant_management,
                })?),
            )?;
            println!(
                "Approved peer node '{}' (ceiling: {:?}{}).",
                resp["alias"].as_str().unwrap_or(&target),
                SecurityMode::from(ceiling),
                if grant_management { ", MANAGER" } else { "" }
            );
            Ok(())
        }
        NodeCommands::Reject {
            target,
            hub,
            config,
        } => {
            let (base_url, admin_token) = resolve_local_admin_endpoint(config)?;
            if let Some(hub_id) = hub {
                let resp = call_local_admin_json(
                    reqwest::Method::POST,
                    &format!("{base_url}/cluster/local-admin/remote-hub"),
                    &admin_token,
                    Some(&serde_json::to_vec(&LocalAdminRemoteHubCommandRequest {
                        upstream_id: hub_id,
                        action: RemoteAdminAction::RejectNodeAirlock {
                            target: target.clone(),
                        },
                    })?),
                )?;
                println!(
                    "{}",
                    resp["message"].as_str().unwrap_or("Rejected remotely.")
                );
                return Ok(());
            }
            let _ = call_local_admin_json(
                reqwest::Method::POST,
                &format!("{base_url}/cluster/local-admin/airlock"),
                &admin_token,
                Some(&serde_json::to_vec(&LocalAdminAirlockDecisionRequest {
                    target: target.clone(),
                    approve: false,
                    max_ceiling: None,
                    grant_management: false,
                })?),
            )?;
            println!("Rejected pending node pairing request '{target}'.");
            Ok(())
        }
        NodeCommands::AcceptKnock {
            knock_id,
            expose,
            config,
        } => {
            let (base_url, admin_token) = resolve_local_admin_endpoint(config)?;
            let resp = call_local_admin_json(
                reqwest::Method::POST,
                &format!("{base_url}/cluster/local-admin/knock"),
                &admin_token,
                Some(&serde_json::to_vec(&LocalAdminKnockDecisionRequest {
                    knock_id: knock_id.clone(),
                    accept: true,
                    expose_workspaces: expose,
                })?),
            )?;
            println!(
                "Accepted LAN pairing invitation from Gateway '{}' — check SAS code on Gateway Airlock.",
                resp["alias"].as_str().unwrap_or(&knock_id)
            );
            Ok(())
        }
        NodeCommands::Revoke {
            target,
            hub,
            config,
        } => {
            if let Some(hub_id) = hub {
                let (base_url, admin_token) = resolve_local_admin_endpoint(config)?;
                let resp = call_local_admin_json(
                    reqwest::Method::POST,
                    &format!("{base_url}/cluster/local-admin/remote-hub"),
                    &admin_token,
                    Some(&serde_json::to_vec(&LocalAdminRemoteHubCommandRequest {
                        upstream_id: hub_id,
                        action: RemoteAdminAction::RevokeWorker {
                            node_id: target.clone(),
                        },
                    })?),
                )?;
                println!(
                    "{}",
                    resp["message"].as_str().unwrap_or("Revoked remotely.")
                );
                return Ok(());
            }
            // Try live daemon revocation first so active WebSocket tunnels close immediately
            if let Ok((base_url, admin_token)) = resolve_local_admin_endpoint(config.clone())
                && call_local_admin_json(
                    reqwest::Method::POST,
                    &format!("{base_url}/cluster/local-admin/revoke"),
                    &admin_token,
                    Some(&serde_json::to_vec(&LocalAdminRevokeRequest {
                        target: target.clone(),
                    })?),
                )
                .is_ok()
            {
                println!("Revoked '{target}' on running Waldo instance and closed active tunnel.");
                return Ok(());
            }

            let (mut cfg, cfg_path, mut secrets) = resolve_cli_config_and_secrets(config)?;
            let mut revoked_ids_and_aliases: Vec<String> = Vec::new();
            let before_w = secrets.trusted_workers.len();
            secrets.trusted_workers.retain(|w| {
                let matched = w.node_id.eq_ignore_ascii_case(&target)
                    || w.alias.eq_ignore_ascii_case(&target);
                if matched {
                    revoked_ids_and_aliases.push(w.node_id.clone());
                    if !w.alias.is_empty() {
                        revoked_ids_and_aliases.push(w.alias.clone());
                    }
                }
                !matched
            });
            cfg.cluster.worker_ceilings.retain(|k, _| {
                !k.eq_ignore_ascii_case(&target)
                    && !revoked_ids_and_aliases
                        .iter()
                        .any(|r| k.eq_ignore_ascii_case(r))
            });
            if !revoked_ids_and_aliases.is_empty() {
                cfg.client_workspaces.retain(|_, list| {
                    list.retain(|entry| {
                        let Some((np, _)) = entry.split_once('/') else {
                            return true;
                        };
                        !revoked_ids_and_aliases
                            .iter()
                            .any(|r| np.trim().eq_ignore_ascii_case(r))
                    });
                    !list.is_empty()
                });
            }
            let removed_worker = secrets.trusted_workers.len() != before_w;

            let before_u = cfg.cluster.upstreams.len();
            cfg.cluster.upstreams.retain(|u| {
                !(u.id.eq_ignore_ascii_case(&target) || u.alias.eq_ignore_ascii_case(&target))
            });
            let removed_up = cfg.cluster.upstreams.len() != before_u;

            if !removed_worker && !removed_up {
                anyhow::bail!("No trusted worker or upstream gateway matching '{target}'");
            }
            if removed_worker {
                secrets.save_to_file(&secrets_path_for_config(&cfg_path))?;
            }
            cfg.save_to_file(&cfg_path)?;
            println!("Revoked '{target}' and updated configuration.");
            Ok(())
        }
    }
}

fn run_cli_oauth_command(action: OauthCommands) -> Result<()> {
    match action {
        OauthCommands::Pending { config } => {
            let (base_url, admin_token) = resolve_local_admin_endpoint(config)?;
            let status = call_local_admin_json(
                reqwest::Method::GET,
                &format!("{base_url}/cluster/local-admin/status"),
                &admin_token,
                None,
            )?;
            let local_pending = status["pending_oauth_consents"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            println!(
                "Local Pending MCP OAuth 2.1 Authorization Requests ({}):",
                local_pending.len()
            );
            for p in &local_pending {
                println!(
                    "  - code=[{}]  client='{}' ({}) redirect={} scope={} ({}s left)",
                    p["pairing_code"].as_str().unwrap_or("-"),
                    p["client_name"]
                        .as_str()
                        .unwrap_or_else(|| p["client_id"].as_str().unwrap_or("-")),
                    p["client_id"].as_str().unwrap_or("-"),
                    p["redirect_uri"].as_str().unwrap_or("-"),
                    p["scope"].as_str().unwrap_or("-"),
                    p["remaining_secs"].as_u64().unwrap_or(0),
                );
            }
            if let Some(hubs) = status["managed_hubs"].as_array() {
                for hub in hubs {
                    let h_alias = hub["hub_alias"].as_str().unwrap_or("-");
                    let h_id = hub["upstream_id"].as_str().unwrap_or("-");
                    let r_pending = hub["pending_oauth_consents"]
                        .as_array()
                        .cloned()
                        .unwrap_or_default();
                    println!(
                        "Remote Hub '{}' (--hub {}) Pending MCP OAuth 2.1 Requests ({}):",
                        h_alias,
                        h_id,
                        r_pending.len()
                    );
                    for p in &r_pending {
                        println!(
                            "  - code=[{}]  client='{}' ({}) redirect={} scope={} ({}s left)",
                            p["pairing_code"].as_str().unwrap_or("-"),
                            p["client_name"]
                                .as_str()
                                .unwrap_or_else(|| p["client_id"].as_str().unwrap_or("-")),
                            p["client_id"].as_str().unwrap_or("-"),
                            p["redirect_uri"].as_str().unwrap_or("-"),
                            p["scope"].as_str().unwrap_or("-"),
                            p["remaining_secs"].as_u64().unwrap_or(0),
                        );
                    }
                }
            }
            Ok(())
        }
        OauthCommands::Approve {
            target,
            hub,
            config,
        } => {
            let (base_url, admin_token) = resolve_local_admin_endpoint(config)?;
            if let Some(hub_id) = hub {
                let resp = call_local_admin_json(
                    reqwest::Method::POST,
                    &format!("{base_url}/cluster/local-admin/remote-hub"),
                    &admin_token,
                    Some(&serde_json::to_vec(&LocalAdminRemoteHubCommandRequest {
                        upstream_id: hub_id,
                        action: RemoteAdminAction::ApproveOAuthConsent { target },
                    })?),
                )?;
                println!("{}", resp["message"].as_str().unwrap_or("Approved."));
                return Ok(());
            }
            if call_local_admin_json(
                reqwest::Method::POST,
                &format!("{base_url}/cluster/local-admin/oauth-decision"),
                &admin_token,
                Some(&serde_json::to_vec(&LocalAdminOAuthDecisionRequest {
                    target: target.clone(),
                    approve: true,
                })?),
            )
            .is_ok()
            {
                println!("Approved local MCP OAuth 2.1 request '{target}'.");
                return Ok(());
            }
            // Fallback: if exactly one connected managed Hub exists, route approval there seamlessly
            let resp = call_local_admin_json(
                reqwest::Method::POST,
                &format!("{base_url}/cluster/local-admin/remote-hub"),
                &admin_token,
                Some(&serde_json::to_vec(&LocalAdminRemoteHubCommandRequest {
                    upstream_id: String::new(),
                    action: RemoteAdminAction::ApproveOAuthConsent { target },
                })?),
            )?;
            println!(
                "{}",
                resp["message"].as_str().unwrap_or("Approved remotely.")
            );
            Ok(())
        }
        OauthCommands::Reject {
            target,
            hub,
            config,
        } => {
            let (base_url, admin_token) = resolve_local_admin_endpoint(config)?;
            if let Some(hub_id) = hub {
                let resp = call_local_admin_json(
                    reqwest::Method::POST,
                    &format!("{base_url}/cluster/local-admin/remote-hub"),
                    &admin_token,
                    Some(&serde_json::to_vec(&LocalAdminRemoteHubCommandRequest {
                        upstream_id: hub_id,
                        action: RemoteAdminAction::RejectOAuthConsent { target },
                    })?),
                )?;
                println!("{}", resp["message"].as_str().unwrap_or("Rejected."));
                return Ok(());
            }
            if call_local_admin_json(
                reqwest::Method::POST,
                &format!("{base_url}/cluster/local-admin/oauth-decision"),
                &admin_token,
                Some(&serde_json::to_vec(&LocalAdminOAuthDecisionRequest {
                    target: target.clone(),
                    approve: false,
                })?),
            )
            .is_ok()
            {
                println!("Rejected local MCP OAuth 2.1 request '{target}'.");
                return Ok(());
            }
            let resp = call_local_admin_json(
                reqwest::Method::POST,
                &format!("{base_url}/cluster/local-admin/remote-hub"),
                &admin_token,
                Some(&serde_json::to_vec(&LocalAdminRemoteHubCommandRequest {
                    upstream_id: String::new(),
                    action: RemoteAdminAction::RejectOAuthConsent { target },
                })?),
            )?;
            println!(
                "{}",
                resp["message"].as_str().unwrap_or("Rejected remotely.")
            );
            Ok(())
        }
        OauthCommands::Clients { config } => {
            let (base_url, admin_token) = resolve_local_admin_endpoint(config)?;
            let status = call_local_admin_json(
                reqwest::Method::GET,
                &format!("{base_url}/cluster/local-admin/status"),
                &admin_token,
                None,
            )?;
            let local_clients = status["oauth_clients"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            println!("Local OAuth 2.1 Clients ({}):", local_clients.len());
            for c in &local_clients {
                println!(
                    "  - {} (dynamic={}, active_access={}, active_refresh={})",
                    c["client_id"].as_str().unwrap_or("-"),
                    c["is_dynamic"].as_bool().unwrap_or(false),
                    c["active_access_tokens"].as_u64().unwrap_or(0),
                    c["active_refresh_tokens"].as_u64().unwrap_or(0),
                );
            }
            if let Some(hubs) = status["managed_hubs"].as_array() {
                for hub in hubs {
                    let h_alias = hub["hub_alias"].as_str().unwrap_or("-");
                    let h_id = hub["upstream_id"].as_str().unwrap_or("-");
                    let r_clients = hub["oauth_clients"].as_array().cloned().unwrap_or_default();
                    println!(
                        "Remote Hub '{}' (--hub {}) OAuth 2.1 Clients ({}):",
                        h_alias,
                        h_id,
                        r_clients.len()
                    );
                    for c in &r_clients {
                        println!(
                            "  - {} (dynamic={}, active_access={}, active_refresh={})",
                            c["client_id"].as_str().unwrap_or("-"),
                            c["is_dynamic"].as_bool().unwrap_or(false),
                            c["active_access_tokens"].as_u64().unwrap_or(0),
                            c["active_refresh_tokens"].as_u64().unwrap_or(0),
                        );
                    }
                }
            }
            Ok(())
        }
        OauthCommands::Revoke {
            client_id,
            all,
            hub,
            config,
        } => {
            let (base_url, admin_token) = resolve_local_admin_endpoint(config)?;
            if let Some(hub_id) = hub {
                let cid = client_id.ok_or_else(|| {
                    anyhow::anyhow!("Specify a <CLIENT_ID> when revoking tokens on a remote Hub")
                })?;
                let resp = call_local_admin_json(
                    reqwest::Method::POST,
                    &format!("{base_url}/cluster/local-admin/remote-hub"),
                    &admin_token,
                    Some(&serde_json::to_vec(&LocalAdminRemoteHubCommandRequest {
                        upstream_id: hub_id,
                        action: RemoteAdminAction::RevokeOAuthClientTokens { client_id: cid },
                    })?),
                )?;
                println!("{}", resp["message"].as_str().unwrap_or("Revoked."));
                return Ok(());
            }
            let resp = call_local_admin_json(
                reqwest::Method::POST,
                &format!("{base_url}/cluster/local-admin/oauth-revoke"),
                &admin_token,
                Some(&serde_json::to_vec(&LocalAdminOAuthRevokeRequest {
                    client_id,
                    all,
                })?),
            )?;
            println!(
                "Revoked {} access token(s) and {} refresh token(s).",
                resp["revoked_access"].as_u64().unwrap_or(0),
                resp["revoked_refresh"].as_u64().unwrap_or(0),
            );
            Ok(())
        }
    }
}

fn local_admin_endpoint_for_config(cfg: &Config, identity: &NodeIdentity) -> (String, String) {
    let bind_addr = if cfg.server.mcp_http_enabled {
        cfg.server.bind.as_str()
    } else {
        cfg.cluster
            .cluster_bind
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(cfg.server.bind.as_str())
    };
    let port = extract_port_from_bind(bind_addr).unwrap_or(DEFAULT_HTTP_PORT);
    let parsed_host_ip = bind_addr
        .trim()
        .rsplit_once(':')
        .map(|(h, _)| h.trim().trim_start_matches('[').trim_end_matches(']'))
        .and_then(|h| h.parse::<std::net::IpAddr>().ok());
    let host = match parsed_host_ip {
        Some(std::net::IpAddr::V4(v4)) if v4.is_loopback() => format!("{v4}:{port}"),
        Some(std::net::IpAddr::V6(v6)) if v6.is_loopback() => format!("[{v6}]:{port}"),
        Some(std::net::IpAddr::V6(_)) => format!("[::1]:{port}"),
        _ if bind_addr.trim().starts_with('[') => format!("[::1]:{port}"),
        _ => format!("127.0.0.1:{port}"),
    };
    (
        format!("http://{host}"),
        identity.local_admin_token().to_string(),
    )
}

fn resolve_local_admin_endpoint(explicit_config: Option<PathBuf>) -> Result<(String, String)> {
    let (cfg, cfg_path, secrets, _, _) = resolve_cli_config_and_secrets_readonly(explicit_config)?;
    let pkcs8_b64 = secrets.node_identity_pkcs8_b64.as_deref().ok_or_else(|| {
        anyhow::anyhow!(
            "No initialized node identity found for {} — start `waldo serve` or `waldo gui` first",
            cfg_path.display()
        )
    })?;
    let (identity, _) = NodeIdentity::from_pkcs8_b64_or_generate(Some(pkcs8_b64))?;
    Ok(local_admin_endpoint_for_config(&cfg, &identity))
}

fn call_local_admin_json(
    method: reqwest::Method,
    url: &str,
    admin_token: &str,
    body: Option<&[u8]>,
) -> Result<serde_json::Value> {
    static LOCAL_CLIENT: std::sync::OnceLock<Option<reqwest::blocking::Client>> =
        std::sync::OnceLock::new();
    let client = LOCAL_CLIENT
        .get_or_init(|| {
            reqwest::blocking::Client::builder()
                .timeout(Duration::from_secs(5))
                .no_proxy()
                .build()
                .ok()
        })
        .as_ref()
        .context("Failed to initialize local HTTP client")?;
    let mut req = client
        .request(method, url)
        .header("authorization", format!("Bearer {admin_token}"));
    if let Some(payload) = body {
        req = req
            .header("content-type", "application/json")
            .body(payload.to_vec());
    }
    let resp = req.send().with_context(|| {
        format!("Could not reach running local Waldo instance at {url} (ensure `waldo serve` or `waldo gui` is running)")
    })?;
    let status = resp.status();
    let resp_bytes = resp
        .bytes()
        .context("Failed to read response from local Waldo daemon")?;
    let val: serde_json::Value = serde_json::from_slice(&resp_bytes)
        .context("Invalid JSON response from local Waldo daemon")?;
    if !status.is_success() {
        let msg = val["error"]
            .as_str()
            .unwrap_or("local admin request rejected");
        anyhow::bail!("{msg} (HTTP {status})");
    }
    Ok(val)
}

#[cfg(all(windows, feature = "gui"))]
fn configure_windows_gpui_defaults() {
    // Waldo uses native Win32/DWM window chrome (`appears_transparent: false`, `Opaque` background)
    // on Windows. Disabling GPUI's frameless DirectComposition path (`WS_EX_NOREDIRECTIONBITMAP` +
    // `CreateSwapChainForComposition`) switches to standard DXGI `CreateSwapChainForHwnd`, keeping
    // the Win32 non-client DWM titlebar redirection surface intact and ensuring reliable startup
    // across physical GPUs, hybrid laptops, Remote Desktop (RDP), and virtual machines.
    if std::env::var_os("GPUI_DISABLE_DIRECT_COMPOSITION").is_none() {
        // SAFETY: Executed synchronously on the main thread at process start before any threads exist.
        unsafe {
            std::env::set_var("GPUI_DISABLE_DIRECT_COMPOSITION", "1");
        }
    }
}

#[cfg(not(all(windows, feature = "gui")))]
fn configure_windows_gpui_defaults() {}

#[cfg(all(windows, feature = "gui"))]
fn attach_windows_parent_console_if_cli() {
    // When compiled with `windows_subsystem = "windows"`, double-clicking `waldo.exe` opens no
    // console window. If invoked from PowerShell/cmd with CLI flags (other than piped stdio MCP),
    // re-attach to the parent console so `--help`, `check`, and logs display normally — while
    // preserving any caller-redirected stdout/stderr pipes (`$out = & waldo.exe --version`).
    let args: Vec<String> = std::env::args().collect();
    if args.len() <= 1 {
        return;
    }
    if args.iter().any(|a| a.eq_ignore_ascii_case("stdio")) {
        return;
    }
    const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
    const STD_INPUT_HANDLE: u32 = 0xFFFF_FFF6;
    const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5;
    const STD_ERROR_HANDLE: u32 = 0xFFFF_FFF4;
    const FILE_TYPE_UNKNOWN: u32 = 0;

    unsafe extern "system" {
        fn AttachConsole(dw_process_id: u32) -> i32;
        fn GetStdHandle(n_std_handle: u32) -> *mut core::ffi::c_void;
        fn SetStdHandle(n_std_handle: u32, h_handle: *mut core::ffi::c_void) -> i32;
        fn GetFileType(h_file: *mut core::ffi::c_void) -> u32;
    }

    // SAFETY: Standard Win32 `kernel32` handle inspection & restoration around `AttachConsole`.
    unsafe {
        let is_valid_handle = |h: *mut core::ffi::c_void| -> bool {
            !h.is_null() && (h as isize) != -1 && GetFileType(h) != FILE_TYPE_UNKNOWN
        };
        let saved_in = GetStdHandle(STD_INPUT_HANDLE);
        let saved_out = GetStdHandle(STD_OUTPUT_HANDLE);
        let saved_err = GetStdHandle(STD_ERROR_HANDLE);
        let has_in = is_valid_handle(saved_in);
        let has_out = is_valid_handle(saved_out);
        let has_err = is_valid_handle(saved_err);

        // When a caller explicitly redirects both stdout and stderr pipes (e.g. `ProcessStartInfo`
        // or test harnesses), keep those pipes untouched without attaching to the parent console.
        if has_out && has_err {
            return;
        }

        if AttachConsole(ATTACH_PARENT_PROCESS) != 0 {
            if has_in {
                let _ = SetStdHandle(STD_INPUT_HANDLE, saved_in);
            }
            if has_out {
                let _ = SetStdHandle(STD_OUTPUT_HANDLE, saved_out);
            }
            if has_err {
                let _ = SetStdHandle(STD_ERROR_HANDLE, saved_err);
            }
        }
    }
}

#[cfg(not(all(windows, feature = "gui")))]
fn attach_windows_parent_console_if_cli() {}

#[cfg(all(windows, feature = "gui"))]
fn is_windows_gui_invocation_without_console() -> bool {
    unsafe extern "system" {
        fn GetConsoleWindow() -> *mut core::ffi::c_void;
    }
    // SAFETY: `GetConsoleWindow` takes no arguments and returns NULL when no console is attached.
    let has_console = !unsafe { GetConsoleWindow() }.is_null();
    if has_console {
        return false;
    }
    let mut args = std::env::args();
    let _ = args.next();
    match args.next() {
        None => true,
        Some(first) => first.eq_ignore_ascii_case("gui"),
    }
}

#[cfg(all(windows, feature = "gui"))]
fn write_windows_startup_error_log(kind: &str, details: &str) -> PathBuf {
    let log_dir = user_data_dir();
    let _ = std::fs::create_dir_all(&log_dir);
    let log_path = log_dir.join("startup-error.log");
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
    {
        let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S%:z");
        let _ = writeln!(
            file,
            "[{ts}] Waldo v{} ({kind})\n{details}\n",
            env!("CARGO_PKG_VERSION")
        );
    }
    log_path
}

#[cfg(all(windows, feature = "gui"))]
fn show_windows_error_message_box(title: &str, body: &str) {
    const MB_OK: u32 = 0x0000_0000;
    const MB_ICONERROR: u32 = 0x0000_0010;
    const MB_SETFOREGROUND: u32 = 0x0001_0000;

    #[link(name = "user32")]
    unsafe extern "system" {
        fn MessageBoxW(
            hwnd: *mut core::ffi::c_void,
            lp_text: *const u16,
            lp_caption: *const u16,
            u_type: u32,
        ) -> i32;
    }

    let title_w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let body_w: Vec<u16> = body.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: Null-terminated UTF-16 slices remain valid for the duration of `MessageBoxW`.
    unsafe {
        let _ = MessageBoxW(
            core::ptr::null_mut(),
            body_w.as_ptr(),
            title_w.as_ptr(),
            MB_OK | MB_ICONERROR | MB_SETFOREGROUND,
        );
    }
}

#[cfg(all(windows, feature = "gui"))]
fn install_windows_gui_panic_hook() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        prev(info);
        let msg = info.to_string();
        let log_path = write_windows_startup_error_log("PANIC", &msg);
        if is_windows_gui_invocation_without_console() {
            let lang = Language::detect_env();
            let body = lang.fmt_win_startup_panic_body(env!("CARGO_PKG_VERSION"), &msg, &log_path);
            show_windows_error_message_box(lang.tr().win_startup_panic_title, &body);
        }
    }));
}

#[cfg(not(all(windows, feature = "gui")))]
fn install_windows_gui_panic_hook() {}

fn report_fatal_startup_error(err: &anyhow::Error) {
    eprintln!("Error: {err:?}");
    #[cfg(all(windows, feature = "gui"))]
    if is_windows_gui_invocation_without_console() {
        let details = format!("{err:#}");
        let log_path = write_windows_startup_error_log("ERROR", &details);
        let lang = Language::detect_env();
        let body = lang.fmt_win_startup_error_body(env!("CARGO_PKG_VERSION"), &details, &log_path);
        show_windows_error_message_box(lang.tr().win_startup_error_title, &body);
    }
}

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

#[cfg(all(target_os = "linux", feature = "gui"))]
fn has_linux_graphical_display() -> bool {
    std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
        || std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty())
}

/// When a user installs the Headless CLI (`~/.local/bin/waldo`) first and later installs a Desktop
/// GUI package (`/usr/bin/waldo` via DEB/RPM, an AppImage registered in `io.waldo.mcp.desktop`,
/// `/Applications/Waldo.app` on macOS, or Windows Program Files), detect the sibling GUI binary so
/// `waldo` and `waldo gui` seamlessly launch the Desktop GUI without `$PATH` shadowing friction.
#[cfg(not(feature = "gui"))]
fn find_installed_gui_binary() -> Option<PathBuf> {
    use std::process::{Command, Stdio};

    let self_canon = std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::canonicalize(p).ok());

    let mut candidates: Vec<PathBuf> = Vec::new();

    #[cfg(target_os = "linux")]
    {
        candidates.push(PathBuf::from("/usr/bin/waldo"));
        candidates.push(PathBuf::from("/usr/local/bin/waldo"));
        let data_home = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .map(|h| h.join(".local/share"))
            });
        if let Some(dh) = data_home {
            let desktop_file = dh.join("applications/io.waldo.mcp.desktop");
            if let Ok(raw) = std::fs::read_to_string(desktop_file) {
                for line in raw.lines() {
                    if let Some(exec_rhs) = line.trim().strip_prefix("Exec=")
                        && let Some(prog) = parse_desktop_exec_program(exec_rhs)
                    {
                        candidates.push(prog);
                    }
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        candidates.push(PathBuf::from(
            "/Applications/Waldo.app/Contents/MacOS/waldo",
        ));
        if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
            candidates.push(home.join("Applications/Waldo.app/Contents/MacOS/waldo"));
        }
    }

    #[cfg(windows)]
    {
        if let Some(local_app) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
            candidates.push(local_app.join(r"Programs\Waldo\waldo.exe"));
        }
        if let Some(pf) = std::env::var_os("ProgramFiles").map(PathBuf::from) {
            candidates.push(pf.join(r"Waldo\waldo.exe"));
        }
    }

    for cand in candidates {
        if !cand.is_absolute() || !cand.is_file() {
            continue;
        }
        let Ok(cand_canon) = std::fs::canonicalize(&cand) else {
            continue;
        };
        if self_canon.as_ref() == Some(&cand_canon) {
            continue;
        }
        if Command::new(&cand)
            .arg("--has-gui")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|st| st.success())
        {
            return Some(cand);
        }
    }
    None
}

#[cfg(not(feature = "gui"))]
fn forward_to_installed_gui_binary(gui_bin: &std::path::Path) -> Result<()> {
    eprintln!(
        "[waldo] Launching installed Waldo Desktop GUI ({})",
        gui_bin.display()
    );
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = std::process::Command::new(gui_bin).args(&args).exec();
        anyhow::bail!("Failed to exec {}: {err}", gui_bin.display());
    }

    #[cfg(not(unix))]
    {
        let status = std::process::Command::new(gui_bin)
            .args(&args)
            .status()
            .with_context(|| format!("Failed to launch {}", gui_bin.display()))?;
        std::process::exit(status.code().unwrap_or(1));
    }
}

fn run_cli_update(
    check_only: bool,
    assume_yes: bool,
    edition: Option<EditionSwitch>,
) -> Result<()> {
    let lang = Language::detect_env();
    let updater = Updater::default();
    let initial = updater.snapshot();
    let channel = initial
        .install_format
        .map(|f| f.label())
        .unwrap_or_else(|| {
            if cfg!(target_os = "macos") {
                lang.tr().update_channel_macos_dmg
            } else if cfg!(windows) {
                lang.tr().update_channel_windows_zip
            } else {
                lang.tr().update_channel_source_build
            }
        });

    match lang {
        Language::ZhCn => println!(
            "当前版本: Waldo v{} ({channel}) — 正在查询 GitHub Releases…",
            initial.current_version
        ),
        Language::EnUs => println!(
            "Current version: Waldo v{} ({channel}) — checking GitHub Releases…",
            initial.current_version
        ),
    }

    updater.check_edition(edition)?;
    let snap = updater.snapshot();

    let Some(target) = snap.target_version.as_deref() else {
        if let Some(msg) = snap.localized_message(lang) {
            println!("{msg}");
        }
        return Ok(());
    };

    if !snap.supported || snap.phase != UpdatePhase::Available {
        if let Some(msg) = snap.localized_message(lang) {
            println!("{msg}");
        }
        println!("GitHub Releases: {RELEASES_PAGE}");
        return Ok(());
    }

    if check_only {
        match lang {
            Language::ZhCn => println!(
                "发现可升级新版本: Waldo v{target}（可执行 `waldo update --yes` 直接下载、校验 SHA-256 并升级）。"
            ),
            Language::EnUs => println!(
                "Update available: Waldo v{target} (run `waldo update --yes` to download, verify SHA-256, and install)."
            ),
        }
        return Ok(());
    }

    if !assume_yes {
        if !std::io::stdin().is_terminal() {
            anyhow::bail!(
                "Non-interactive terminal detected; re-run with `waldo update --yes` to confirm upgrading to v{target}"
            );
        }
        match lang {
            Language::ZhCn => {
                print!("发现新版本 Waldo v{target}，是否立即下载、校验 SHA-256 并安装？[y/N]: ")
            }
            Language::EnUs => print!(
                "Waldo v{target} is available. Download, verify SHA-256, and install now? [y/N]: "
            ),
        }
        std::io::stdout().flush()?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            match lang {
                Language::ZhCn => println!("已取消升级。"),
                Language::EnUs => println!("Update cancelled."),
            }
            return Ok(());
        }
    }

    let mut last_bucket: Option<(UpdatePhase, u8)> = None;
    updater.install_with_progress(|phase, done, total| {
        let pct = if total > 0 {
            ((done as f64 / total as f64).clamp(0.0, 1.0) * 100.0).round() as u8
        } else {
            0
        };
        let bucket = (pct / 10) * 10;
        if last_bucket == Some((phase, bucket)) && done < total {
            return;
        }
        last_bucket = Some((phase, bucket));
        match (lang, phase) {
            (Language::ZhCn, UpdatePhase::Downloading) => println!(
                "  正在下载… {} / {} ({pct}%)",
                format_bytes(done),
                format_bytes(total)
            ),
            (Language::EnUs, UpdatePhase::Downloading) => println!(
                "  Downloading… {} / {} ({pct}%)",
                format_bytes(done),
                format_bytes(total)
            ),
            (Language::ZhCn, UpdatePhase::Verifying) => {
                println!("  正在校验文件大小与 SHA-256 摘要…")
            }
            (Language::EnUs, UpdatePhase::Verifying) => {
                println!("  Verifying file size and SHA-256 digest…")
            }
            (Language::ZhCn, UpdatePhase::Installing) => {
                println!("  正在安装并验证新版 Waldo 可执行文件…")
            }
            (Language::EnUs, UpdatePhase::Installing) => {
                println!("  Installing and verifying new Waldo executable…")
            }
            _ => {}
        }
    })?;

    match lang {
        Language::ZhCn => println!(
            "已成功升级至 Waldo v{target}！如有正在运行的 Waldo 桌面端或 `waldo serve` 进程，重启后即切换至新版本。"
        ),
        Language::EnUs => println!(
            "Successfully upgraded to Waldo v{target}! Restart any running Waldo desktop or `waldo serve` process to switch to the new version."
        ),
    }
    Ok(())
}

/// Extracts the primary absolute executable path from an XDG Desktop Entry `Exec=` value,
/// handling Desktop Entry two-stage unescaping, quoted paths with spaces, and trailing arguments.
#[cfg(all(target_os = "linux", any(not(feature = "gui"), test)))]
fn parse_desktop_exec_program(exec_rhs: &str) -> Option<PathBuf> {
    // Stage 1: Desktop Entry `string` value unescaping (`\\` -> `\`, `\s` -> `' '`, etc.).
    let mut unescaped = String::with_capacity(exec_rhs.len());
    let mut chars = exec_rhs.trim().chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => unescaped.push('\\'),
                Some('s') => unescaped.push(' '),
                Some('n') => unescaped.push('\n'),
                Some('t') => unescaped.push('\t'),
                Some('r') => unescaped.push('\r'),
                Some(other) => {
                    unescaped.push('\\');
                    unescaped.push(other);
                }
                None => unescaped.push('\\'),
            }
        } else {
            unescaped.push(ch);
        }
    }

    // Stage 2: Extract first argument token (either double-quoted or whitespace-delimited).
    let trimmed = unescaped.trim_start();
    let token = if let Some(rest) = trimmed.strip_prefix('"') {
        let mut out = String::new();
        let mut it = rest.chars();
        let mut closed = false;
        while let Some(c) = it.next() {
            if c == '"' {
                closed = true;
                break;
            } else if c == '\\' {
                if let Some(escaped) = it.next() {
                    out.push(escaped);
                }
            } else {
                out.push(c);
            }
        }
        if !closed {
            return None;
        }
        out
    } else {
        trimmed
            .split_ascii_whitespace()
            .next()
            .unwrap_or_default()
            .to_string()
    };

    let token = token.trim().replace("%%", "%");
    if token.is_empty() || token == "/bin/sh" {
        return None;
    }
    let path = PathBuf::from(token);
    path.is_absolute().then_some(path)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn desktop_exec_parser_handles_quotes_args_and_rejects_relative_paths() {
        assert_eq!(
            parse_desktop_exec_program(r#""/home/user/Applications/Waldo.AppImage""#),
            Some(PathBuf::from("/home/user/Applications/Waldo.AppImage"))
        );
        assert_eq!(
            parse_desktop_exec_program(r#""/opt/Waldo App/waldo" gui --config /tmp/w.toml"#),
            Some(PathBuf::from("/opt/Waldo App/waldo"))
        );
        assert_eq!(
            parse_desktop_exec_program("/usr/bin/waldo %U"),
            Some(PathBuf::from("/usr/bin/waldo"))
        );
        // Reject bare relative names to prevent CWD hijacking
        assert_eq!(parse_desktop_exec_program("waldo"), None);
        assert_eq!(parse_desktop_exec_program("./waldo"), None);
        // Reject `/bin/sh` wrapper stub when `=` or `%` triggered shell indirection
        assert_eq!(
            parse_desktop_exec_program(r#"/bin/sh -c "exec \"\$1\"" waldo "/tmp/a=b/waldo""#),
            None
        );
    }
}
