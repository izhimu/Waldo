# Changelog

## 0.2.7 - 2026-12-21

### Tasks Workbench Redesign & Fullscreen Responsive Layout
- Redesigned the GPUI **Tasks** (`任务`) view as a Master-Detail workbench (Scheme A) with upward root selection, expandable parent tool-call accordions, subtask progress & `subpath` scope badges, idle stuck-task notices, individual record deletion (`RemoveTasks`), `ClearFinishedTasks`, and persisted `dismissed_task_ids`.
- Expanded task engine & cluster protocol (`src/tools/tasks.rs`, `src/cluster/protocol.rs`) with `list_tasks`, `register_or_resume_task`, `subpath` inheritance/overlap checks, peer relation classification, and external dirty-file / active build-lock probing (`probe_workspace_dirty_state`).
- Adopted fullscreen-responsive logical viewport layout, multi-column workspace card grids, dynamic Master-Detail pane sizing, and resizable Settings Workbench (`920×640` base up to `1280×860`).
- Updated `perch-ui` dependency to `3b93580` (`v0.1.1`).

## 0.2.6 - 2026-12-18

### Task-Scoped MCP Session Tracking & Configurable Multi-Agent Guidance
- Added task-scoped MCP execution tracking (`src/tools/tasks.rs`, `src/tools/mod.rs`) with built-in **`start_task`** and **`finish_task`** tools plus optional **`task_id`** (`taskId` alias) routing across all file and shell workspace tools:
  - Supports single-call batch fan-out (`start_task(..., subtasks = [...])`) so multi-agent hosts (Claude Code, Gemini, Codex, `omp`) can pre-register isolated child `task_id`s per parallel subagent without clobbering stateless `client_id` session bindings.
  - Enforces strict authenticated client ownership, per-task `read_only: true` capability attenuation (clamping effective permissions on both Gateway and remote Worker tunnels via `hop_ceiling`), blocks cross-workspace drift when both `task_id` and mismatched `(node, workspace)` are supplied (`TASK_WORKSPACE_MISMATCH`), surfaces same-workspace active peer tasks with `recentTouchedFiles` (`activePeerTasks`) for lightweight collision awareness, and supports parent-to-child cascading completion (`finish_task(..., cascade = true)`).
- Added hot-reloadable configuration switches under `[tools]` (`src/config.rs`, `waldo.example.toml`, and GPUI **Settings -> MCP Listener & Credentials**):
  - `tools.task_tracking`: `"off"` (hides task tools and `task_id` schema fields for zero extra token cost), `"optional"` (default), `"mutations"` (requires an active `task_id` for `write` / `edit` / `bash` / `powershell`), and `"required"` (strict task gate across all workspace tools returning structured `TASK_REGISTRATION_REQUIRED` guidance).
  - `tools.recommend_multi_agent` (`bool`, default `true`) and `tools.task_idle_ttl_secs` (`1800`s default): dynamically composes MCP `initialize.instructions` and `list_workspaces.multiAgentGuidance` to encourage parallel subagent task decomposition when enabled.
- Propagated backward-compatible `TaskAuditMeta` (`task_id`, `parent_task_id`, `task_title`) across `AuditRecord` / `AuditEntry` (`src/audit.rs`) and `TunnelFrame::ToolCallRequest` (`src/cluster/{protocol,mod}.rs`), including cross-node relayed worker-hop deduplication for stateless `task_id`-correlated subagent calls.
- Added a dedicated **`Tasks`** (`任务`, `Mod+4`) primary navigation page in GPUI Desktop (`src/gui/views/{mod,tabs}.rs`, `src/gui/mod.rs`, `src/i18n.rs`), with low-overhead cross-node real-time task lifecycle synchronization (`RemoteTrackedTaskDto` over `ManagementStateSync`, triggered strictly on `start_task` / `finish_task` / TTL expiration / teardown with zero wire traffic during intermediate tool calls):
  - Displays a mesh-wide live active-task count badge on the sidebar/subnav item, focused search (`/`), status & cross-node scope filters, `Expand All / Collapse All`, `Clear Finished` session cleanup, minimal human-friendly empty states, and fixed-width spinner refresh buttons.
  - Merges local `TaskRegistry` sessions, real-time peer `tracked_tasks` snapshots, and local/peer audit history into clean parent/subtask trees leading directly with human task titles, single-line metadata summaries, expandable `recentTouchedFiles` chips, and Command Palette (`Mod+K`) task navigation; retained **`List | By Task`** (`列表 | 按任务`) switching in **Activity Logs** (`Mod+5`).

### Cross-Node Audit Log Inspection & Remote Peer Self-Update
- Added cross-node audit log retrieval (`RemoteAdminAction::FetchAuditLogs`, `ClusterManager::fetch_all_peers_audit_logs`, and bounded 500-entry in-memory fallback ring in `AuditLogger` when disk logging is disabled), merging and deduplicating local and paired peer audit trails in **Activity Logs** and **Tasks** with per-node scope chips (`All Nodes`, `Local`, and online/offline peer filters).
- Added `Ed25519`-signed remote peer self-update (`RemoteAdminAction::UpdateNode`, GPUI **Nodes** one-click peer upgrade button, and `waldo node update <target>` CLI command) with unattended preflight checks, GitHub Releases SHA-256 verification, atomic binary replacement, and graceful `systemd` / daemon / GUI restart handoff; propagated `hub_os`, `hub_arch`, and `hub_version` across `ManagementStateSync` so outbound nodes accurately display upstream peer versions.
- Expanded in-app and CLI online self-update (`src/update/{macos,windows,mod}.rs`) to **macOS** (`Waldo.app` DMG mount + `plutil`/`codesign` verification + `osascript` privilege fallback, and Headless `tar.gz`) and **Windows** (`Portable ZIP` / `Headless ZIP` Central Directory CRC-32 extraction + `--after-update-pid` handoff, and `msi.dll`-detected `MSI` installer staging + `msiexec.exe` upgrade), while hardening `scripts/install-headless.sh` and `waldo update` against `systemd` `ExecStart` path mismatches and `PATH` binary shadowing.

### GPUI `0.3.0` & Perch Suite UI Standardization
- Upgraded `gpui` / `gpui_platform` to `=0.3.0` and `perch-ui` (`d0a0f379`), adopting the unified `920x640px` Master-Detail **Preferences Workbench** (`settings_workbench_modal`), 10 WCAG-validated `WaldoTheme` palettes (`ThemeDescriptor`), standardized `28px` micro-surface topbar trailing controls, optical bottom-aligned KPI numerals (`inline_kpi_item`), `580px` Spotlight Command Palette, `440px` Close Window Modal (`ui.json` `close_action`), 3-part width-capped System Tray menu, and macOS CI `hdiutil` Spotlight race retries.

## 0.2.5 - 2026-12-15

### Self-Healing P2P Mesh Auto-Peering & Transitive Trust
- Added authenticated Peer Exchange (PEX) over E2EE `ManagementStateSync` (`RemotePeerNodeDto` & `RemoteHubManagementSnapshot` advertising each peer's `Ed25519` `pubkey_b64`, `accept_workers`, and reachable `tunnel_urls` discovered across `cluster.cluster_bind`, `oauth.public_url` / verified authenticated `/mcp` origins, non-loopback `server.bind`, and non-container unicast VPN/Tailscale/WireGuard/LAN interfaces via `enumerate_host_unicast_ipv4_interfaces`) with semantic snapshot deduplication (`mgmt_snapshot_semantically_eq`).
- Added automatic transitive peer trust (`reconcile_mesh_peers_from_hub_state`, bounding `EffectiveCeiling = min(IntroducerCeiling, PeerCeiling)`) and direct P2P outbound tunnel formation (`UpstreamGatewayConfig { auto_mesh: true, fallback_urls }` with candidate URL rotation, working-URL promotion, asymmetric-NAT-safe tie-breaking, and single-link deduplication) so star-connected nodes (such as a VPS and a LAN/VPN worker paired through a laptop GUI node) establish direct E2EE tunnels and remain online when the introducing node powers off.
- Prioritized live 1-hop direct tunnels over 2-hop relayed routes across `mcp_workers_snapshot`, `build_unified_peer_mesh`, and `call_remote_tool_routed`, while upgrading cached offline peer entries whenever a live route becomes available and persisting in-place upstream topology mutations reliably (`routing_config_dirty`).

### Mesh-Wide Peer Revocation Tombstones & Local Admin Hardening
- Added loop-free signed `RemoteAdminAction::SyncMeshPeerRevoke` flooding and persisted `revoked_peer_pubkeys` tombstones in `secrets.json`, terminating active tunnels across the mesh and preventing stale PEX snapshots from resurrecting revoked peers until explicitly re-paired.
- Updated `local_admin` CLI & Stdio bridge authentication (`verify_local_admin_auth`, `is_local_host_interface_ip`, and `local_admin_endpoint_for_config`) to support daemons bound directly to non-loopback host interfaces (such as Tailscale or LAN IPs), and suppressed `accept_workers` advertisement on transient standalone `stdio` subprocesses.

## 0.2.4 - 2026-12-14

### Mesh Workspace Deletion & Live Peer Node Alias Editing
- Added workspace deletion in GPUI **Nodes -> Peer Nodes** (`WorkspaceRemoveConfirm`) across both the local node (`remove_workspace_and_persist`) and managed remote peer nodes (`RemoteAdminAction::RemoveWorkspace`), enforcing the `>= 1` workspace invariant per node (with localized disabled-button tooltips) while automatically pruning stale `<node>/<workspace>` entries from `client_workspaces` and clearing active session bindings.
- Added live node display name editing (`NodeAliasEditor` modal with Enter-to-save and coordinate validation) across the Nodes Hero card, Local Node card, and paired Peer Node cards, updating `cluster.node_alias` locally (reloading `ToolRegistry`, `OAuthService`, `LanDiscoveryService`, and alias-referenced client rules) and synchronizing across E2EE peer tunnels via `RemoteAdminAction::SetNodeAlias` + `ManagementStateSync`.

### Standardized Cross-Platform Scaffold & Modal Layout Polish
- Modularized the unified single-crate architecture into `src/main.rs` (15-line bootstrap), `src/cli/{mod,update_cmd}.rs`, `src/platform/{mod,paths,fs,instance,desktop_entry,windows_entry}.rs`, `src/update/{mod,controller,linux,tests}.rs`, and `#[cfg(feature = "gui")]` `src/gui/{mod,assets,components,shell,state,tray,views/{mod,tabs,nodes}.rs}`.
- Fixed horizontal text overflow on multi-sentence warning and error banners inside the Workspace Editor, OAuth Client Registration, and Node Alias Editor modals by constraining Flexbox text children with `.flex_1().min_w_0()`.

## 0.2.3 - 2026-12-14

### Independent HTTP & Stdio MCP Switches & Resident Loopback Bridge
- Split `server.mcp_enabled` into two independent switches — **`server.mcp_http_enabled`** (`HTTP MCP`) and **`server.mcp_stdio_enabled`** (`Stdio MCP`) — with automatic TOML migration from legacy `mcp_enabled` + `transport`, controllable independently across GPUI **Overview**, **Nodes** (local and paired remote peers via `SetMcpHttpEnabled` / `SetMcpStdioEnabled`, with wire fallback to `SetMcpEnabled` for `v0.2.2` peers), **Settings**, and CLI (`waldo stdio`, `waldo serve --http-mcp/--no-http-mcp --stdio-mcp/--no-stdio-mcp`).
- Enabled concurrent local Stdio access alongside a running desktop or headless daemon without single-instance `.waldo.lock` or TCP port conflicts: `waldo stdio` (`waldo serve --transport stdio`) bridges JSON-RPC over authenticated loopback `/cluster/local-admin/stdio-mcp` when a local daemon is listening (enforcing live `mcp_stdio_enabled` toggles and multi-node mesh routing immediately), and falls back to an in-process `McpDispatcher` with `waldo.toml` mtime hot-reload when running standalone.

### Unified Custom Window Chrome & Compositor-Verified Gaussian Backdrop Blur
- Unified **Windows** and **Linux** on frameless custom `perch-ui` Minimize / Maximize-Restore / Close window controls (`appears_transparent: true`, preserving Windows 11 `HTMAXBUTTON` Snap Layouts flyout and `DWMWA_WINDOW_CORNER_PREFERENCE = DWMWCP_ROUND`), while keeping native AppKit Traffic Lights on **macOS**.
- Added live OS-composited **Background Gaussian Blur** (`PersistedUiState.window_blur` in Settings -> `[ui]`, with `WALDO_WINDOW_BLUR=1|0` environment override) across macOS (`NSVisualEffectView`), Windows (DirectComposition `DXGI_ALPHA_MODE_PREMULTIPLIED` + DWM Acrylic), and Linux Wayland (24-byte `wl_registry` wire probe for `org_kde_kwin_blur_manager` + GNOME Shell `blur-my-shell@aunetx` active whitelist check for `io.waldo.mcp`).
- Added automatic solid-surface fallback on compositors lacking native backdrop blur (such as stock GNOME Mutter or uncomposited X11), preventing windows from degrading into unblurred plain transparency while supporting one-click live re-detection in Settings.

## 0.2.2 - 2026-12-13

### Symmetric Peer Mesh Workbench & Unified Peer Directory
- Unified the **Nodes** (`节点`) workbench (`src/gui/nodes.rs`, `src/cluster/`) into a single symmetric **Peer Nodes (`对等节点`)** + **LAN (`局域网`)** view (`ClusterSnapshot.peers`), merging inbound, outbound (including connecting and 6-digit SAS verification states), and multi-hop relayed mesh peers into one deduplicated card per node.
- Enabled bidirectional `Ed25519`-signed peer administration across any paired tunnel (`SetMcpEnabled`, `SetExposeLocalWorkspaces`, `SetManagementEnabled`, `SetLanDiscovery`, `CreateWorkspace`, remote invite minting, and remote airlock/OAuth approvals), plus multi-hop routed tool execution (`visited_node_ids`) with cumulative per-hop `hop_ceiling` clamping (`Relay sovereignty denied`) and target-node `client_workspaces` defense-in-depth (`Worker sovereignty denied`).
- Softened navigation and subtab count badges (`src/gui/components.rs`) from high-contrast warning yellow to translucent theme-accent and quiet neutral capsules.

### Mesh-Unified OAuth 2.1 Control Plane & Fine-Grained Entry-Node / Cross-Node Scope
- Consolidated **Access & OAuth (`访问与授权`)** (`src/gui/tabs.rs`, `src/gui.rs`) into a **single mesh-wide client list** (`已注册客户端`), removing separate local vs. remote hub client tables while keeping issued `access_token` and `refresh_token` credentials strictly isolated inside each authorizing MCP node's local `secrets.json`.
- Added loop-free multi-hop `RemoteAdminAction::SyncMeshOAuth` replication (with automatic connect-time catch-up reconciliation for newly joined or previously offline peers, `fallback_oauth_clients` persistence for nodes without a local `OAuthService`, and legacy `RemoteAdminAction` fallback for `v0.2.1` peers) so registering/removing a client or revoking tokens from any Management Node takes effect across the entire mesh.
- Added cross-node **Workspace Authorization (`工作区授权`)** chips (`<node>/<workspace>` rules in `[client_workspaces]`) and fine-grained **Allowed MCP Entry Nodes (`接入节点`)** controls (`[client_mcp_nodes]`), enforced immediately across `/oauth/authorize`, `/oauth/token`, and `/mcp` Bearer verification.
- Added Linux headless `systemd` service installation (`scripts/install-headless.sh --systemd`, `docs/linux-systemd.md`) and unified `ClusterManager` config/secrets file locks across GUI and headless runtimes.

## 0.2.1 - 2026-12-13

### Native Window Chrome, Decluttered Nodes Workbench & Single-Instance Lifecycle
- Adopted platform-native window controls and chrome on **Windows** (native DWM titlebar with dark/light caption, text, and border color synchronization plus embedded Win32 application icon `assets/icon.ico` via `build.rs` / `packaging/windows/waldo.rc`) and **macOS** (full-size content view with native Traffic Lights), while preserving custom frameless CSD window controls on **Linux**.
- Redesigned the **Nodes** (`工作节点`) workbench (`src/gui/nodes.rs`) into a focused 3-layer hierarchy: conditional pending-approval banners at the top, a visual-focal Radar-Glow Hero Card aligned 1:1 with the Overview dashboard (2 primary CTAs, clickable 3-column KPI strip, and compact inline capability chips with tooltips), a gliding `Workers | Upstreams | LAN` subtab switcher, and collapsed-by-default node cards.
- Added cross-platform single-instance GUI wakeup (`GuiWakeListener` authenticated loopback IPC on `127.0.0.1:0` with `0600` `.waldo-gui.wake` token + `FILE_SHARE_READ` `.waldo.lock` PID targeting) across Linux, Windows, and macOS so launching Waldo while already running focuses and restores the existing window instead of exiting or spawning duplicate instances.
- Ensured the system tray icon remains resident throughout the desktop session regardless of window open/close state, with live localized menu and tooltip updates when switching `zh-CN` / `en-US`, and deduplicated shared runtime constants and localized UI strings.

### Windows GPUI Startup Hardening & Official Windows Installers (`Setup.exe` / `MSI`)
- Hardened Windows desktop startup (`src/main.rs`, `src/gui.rs`, `src/config.rs`): defaulted `GPUI_DISABLE_DIRECT_COMPOSITION=1` for standard DXGI `CreateSwapChainForHwnd` compatibility across GPU drivers and RDP/VM sessions, added pipe-preserving `AttachConsole(ATTACH_PARENT_PROCESS)` for CLI flags, deferred background Tokio/cluster services and `tray-icon` initialization until after GPUI STA `OleInitialize`, enforced `ShowWindow(SW_SHOWNORMAL)`, added localized Win32 error/panic dialogs (`%LOCALAPPDATA%\waldo\startup-error.log`), and auto-recovered deleted workspace directories on GUI startup.
- Added official **Windows Installer** packages (`waldo-*-windows-x86_64-Setup.exe` Burn bootstrapper and `waldo-*-windows-x86_64.msi` WiX v4 MSI installer, `packaging/windows/waldo.wxs` & `setup.wxs`) with static MSVC runtime linking (`+crt-static`), Start Menu & Desktop shortcuts, Add/Remove Programs icon integration, and automatic system `PATH` registration, expanding the automated GitHub Actions release matrix to **18 cross-platform artifacts** with live MSI & `Setup.exe` silent install/uninstall verification on `windows-2025`.

## 0.2.0 - 2026-12-12

### Unified Peer Node Model & E2EE Distributed Mesh
- Introduced the **`waldo-cluster-v2`** distributed peer mesh (`src/cluster/`, `#![forbid(unsafe_code)]`), treating every Waldo instance as an equal Peer Node with independently toggleable capabilities: **MCP Server** (`server.mcp_enabled`, hot-toggleable `/mcp` without dropping cluster tunnels), **Local Workspace Exposure** (`server.expose_local_workspaces`, allowing pure-routing MCP hubs with zero local directories), **Accept Downstream Peers**, and **Management Node** (`cluster.management_enabled` + per-peer `is_manager` delegation).
- Added 2-layer end-to-end encryption (`src/cluster/crypto.rs`): persistent `Ed25519` node identities stored in `0600` `secrets.json`, mutually authenticated `X25519` ECDHE handshakes, `HKDF-SHA256` + `ChaCha20-Poly1305` AEAD framing with monotonic sequence numbers and periodic rekeying, 6-digit SAS pairing airlocks, and signed UDP multicast LAN discovery (`239.255.87.87:18787`).
- Added VPN-agnostic network isolation with optional `cluster.cluster_bind` (physically splitting `/cluster/*` onto a private/VPN listener separate from public `server.bind`) and fail-closed IPv4/IPv6 `cluster.cluster_allow_cidrs` filtering before WebSocket upgrade.
- Added `Ed25519`-signed delegated remote administration (`WALDO-REMOTE-ADMIN-CMD-v1`) and real-time `ManagementStateSync` so a remote desktop or CLI Management Node can approve/revoke both peer pairings and MCP OAuth 2.1 consents on headless hubs (`waldo node pending/approve/invite/join`, `waldo oauth pending/approve`), with fail-closed `403` enrollment lockdown when no manager is available.
- Extended MCP workspace routing with `(node, workspace)` addressing (`list_nodes`, `list_workspaces`, `select_workspace`) and dual-end permission ceiling enforcement (`min(GatewayCeiling, WorkerLocalMode)`).

### Desktop Console (`perch-ui`) & Nodes View
- Migrated Waldo's GPUI desktop components, icons, inputs, and motion choreography onto the shared **`perch-ui`** foundation crate.
- Added the **Nodes** (`分布式节点`) navigation tab (`src/gui/nodes.rs`, `Ctrl+3`) displaying local node identity & `Ed25519` fingerprint, 4 capability toggles, mesh listener/CIDR configuration, pairing invite & upstream Hub connection dialogs, trusted peers, and upstream Hub status.
- Updated Overview, Workspaces, and OAuth views with Peer Node capability switches and cross-node management controls, with full `zh-CN` / `en-US` localization.

### Headless Editions, Dual-Edition Interop & 16-Artifact Release Matrix
- Added zero-GUI-dependency `-headless` release packages across Linux (`x86_64` / `aarch64`), macOS (`aarch64` / `x86_64`), and Windows (`x86_64`), expanding `.github/workflows/release.yml` to build, verify, and publish all 16 release artifacts.
- Added `scripts/install-headless.sh` (supporting `--dir`, `--from-source`, and `--gui`), `packaging/macos/package-macos-headless.sh`, `waldo update --gui` / `--headless` in-place edition switching, and displayless SSH fallback + `--has-gui` sibling forwarding.

## 0.1.5 - 2026-12-11

### Bug Fixes & Platform Integration
- Fixed a macOS startup panic (`Ivar platform not found on class NSApplication`) by deferring `tray-icon` / `muda` initialization until inside `gpui_app.run(...)` (`applicationDidFinishLaunching:`) and declaring `NSPrincipalClass = GPUIApplication` in `packaging/macos/Info.plist`, preventing AppKit from instantiating a plain `NSApplication` singleton ahead of GPUI.
- Hardened Linux desktop integration (`ensure_linux_desktop_integration()`) so local Cargo development/debug builds and systems with an existing package-managed `.desktop` entry (`/usr/share/applications/io.waldo.mcp.desktop`) never overwrite `~/.local/share/applications/io.waldo.mcp.desktop`, reserving automatic user-level `.desktop` creation strictly for portable `tar.gz` and `AppImage` release builds when no system package is installed.

## 0.1.4 - 2026-12-11

### Desktop UI & Visual Polish
- Replaced the thick concentric rings on the Overview hero card (Wide, Compact, and OAuth setup surfaces) with a soft top-right corner halo and delicate `1.25px` fading pulse arcs (`render_hero_surface_with_glow`).
- Added exact rounded-rectangle path clipping (`point_in_rounded_rect`) for hero pulse arcs so zero stroke pixels bleed past `16px` / `18px` / `22px` card corners, while preserving zero-idle-wakeup behavior when paused, unfocused, or under reduced motion.

## 0.1.3 - 2026-12-11

### GPUI Desktop Console & Motion System
- Migrated Waldo's native desktop GUI framework from `cpui` to GPU-accelerated **`gpui` (`=0.2.2`)** while preserving 100% visual, geometric, theme, localization, keyboard-shortcut, and UX parity across Wide (`≥860px`) and Compact (`<860px`) layouts.
- Implemented a custom UTF-8/UTF-16 IME-aware `TextInput` component (`src/gui/input.rs`, `licenses/gpui-input-APACHE-2.0.txt`) supporting leading icons, clearable search inputs, horizontal cursor tracking, clipboard bindings, and revealable password-masked Bearer/OAuth secret inputs.
- Upgraded the unified motion choreographer (`src/motion.rs`) with first-frame spike protection (`primed` handshake), `240ms` continuous RGBA Light/Dark theme crossfades, layout-measured `SlidingPillTrack` capsules, `animated_presence` modal/command-palette enter & non-blocking exit transitions, `animated_collapse` accordion drawers, `spinning_icon` update indicators, and zero-idle-wakeup ambient pulses (`WALDO_REDUCE_MOTION` / `NO_MOTION` respected).
- Added tiling-aware frameless window corner geometry (`window_corner_radii` / `inner_window_corner_radii`) and cross-platform system tray stay-alive (`tray-icon` / `ksni`) with automatic window wakeup on new OAuth 2.1 pairing requests, while keeping headless builds (`--no-default-features`) completely free of GUI dependencies.

### MCP Streamable HTTP & Protocol Compatibility
- Added support for MCP protocol revision **`2025-11-25`** alongside `2025-06-18`, `2025-03-26`, and `2024-11-05`, negotiating unrecognized `initialize` client protocol versions down to the latest supported revision per the MCP specification.
- Ordered `Origin` validation and Bearer/OAuth authentication ahead of `MCP-Protocol-Version` rejection on `/mcp`, accepted client JSON-RPC responses with `202 Accepted`, enforced batching restrictions on `2025-06-18+`, and expanded session adoption across server restarts.

### CI & Cross-Platform Packaging
- Updated `.github/workflows/ci.yml`, `.github/workflows/release.yml`, and Linux/macOS/Windows packaging & verification scripts to configure macOS `BINDGEN_EXTRA_CLANG_ARGS`, locate Windows SDK `fxc.exe` (`GPUI_FXC_PATH`), and bundle `licenses/gpui-input-APACHE-2.0.txt`.

## 0.1.2 - 2026-12-10

### Online Software Updates
- Added SHA-256-verified online release discovery and self-update (`src/update.rs`, `src/update/`) backed by `izhimu/Waldo` GitHub Releases with strict HTTPS host whitelisting, SemVer precedence checks, and asset size/digest verification.
- Implemented in-place Linux upgrades across all four distribution formats (`tar.gz`, `AppImage`, `DEB`, and `RPM`):
  - Portable `tar.gz` and `AppImage` builds acquire an exclusive file lock, stream-verify size and SHA-256 checksums, stage and `--version`-check the new executable on the same filesystem, preserve the prior binary as `<filename>.previous` via hard link, and atomically replace the active binary.
  - System `DEB` and `RPM` packages verify `/usr/bin/waldo` package ownership and downloaded package metadata (`dpkg-query`/`dpkg-deb`, `rpm`) before invoking polkit (`pkexec`) with `apt-get --only-upgrade` or `dnf upgrade`.
- Added zero-downtime `UnixStream` socketpair restart handoff (`--after-update`), ensuring the updated binary confirms startup before the running CPUI desktop flushes state, releases the HTTP MCP listen port and system tray, and exits cleanly.
- Added headless-compatible `waldo update` (`--check`, `-y`/`--yes`) CLI subcommand available in both default GUI and `--no-default-features` server builds.

### Desktop Console & Localization
- Added the **Software Updates** card under Settings in the CPUI desktop console with live byte/percentage download progress bar, download cancellation, detected installation channel, automatic background update checks (2s after launch and every 12h, persisted in `ui.json`), and skipped-version management.
- Added clickable topbar update status pills, Settings navigation badges, a non-intrusive global update prompt banner (Wide & Compact layouts), and a `Mod+K` Command Palette update check action, all with live `zh-CN` / `en-US` bilingual switching.
- Added `waldo --install-desktop` on Linux and updated automatic `.desktop` registration to resolve outer `.AppImage` paths instead of ephemeral FUSE mount points.

### Packaging & Release Pipeline
- Added unified Linux packaging and verification scripts (`packaging/linux/package-linux.sh`, `waldo.spec`, `build-appimage.sh`, `verify-packages.sh`) producing `tar.gz`, `DEB`, `RPM`, and `AppImage` artifacts for both `x86_64` and `aarch64`.
- Updated `.github/workflows/release.yml` to build, install-test (Ubuntu DEB + Fedora RPM container + AppImage desktop integration), and publish all 11 cross-platform release packages, and documented the workflow in `docs/release-updates.md`.

## 0.1.1 - 2026-12-10

### Security
- Hard-blocked all file writes and edits targeting `.git` internal metadata and hooks (`**/.git/**`) to prevent privilege escalation from `workspace-write` mode.
- Switched Unix shell tool execution to non-login `bash -c`, scrubbed sensitive host environment variables (`WALDO_*`, `*_SECRET`, `*_TOKEN`, `*_PASSWORD`, `*_API_KEY`), and expanded destructive command detection.
- Enforced `0600` private permissions across `audit.jsonl` (including `.1` rotated logs), `waldo init` output, and `/tmp` shell overflow files (`create_new`), with automatic `Drop` cleanup via `OverflowFilePool`.
- Added sliding-window rate limiting on `/mcp` and `/oauth/*`, bounded OAuth pending/token/dynamic-client capacities, attached anti-clickjacking headers (`X-Frame-Options: DENY`, `CSP: frame-ancestors 'none'`), hardened `X-Forwarded-Host` resolution, and redacted tool/posture details on unauthenticated `GET /health`.
- Fixed `McpDispatcher` tool permission pre-check to reject unauthorized client tool calls immediately with JSON-RPC `-32602`.

### Compliance
- Added root MIT `LICENSE` and included it across Linux `.tar.gz`, macOS `Waldo.app`, and Windows `.zip` release bundles.
- Aligned with MCP `2025-06-18` Streamable HTTP specification: enforced RFC 8707 `resource` audience binding on Bearer access tokens, `Origin` DNS-rebinding protection, `MCP-Protocol-Version` header validation, batch `initialize` session creation, and authenticated `client_id` workspace fallback for stateless cloud MCP gateways.
- Aligned OAuth 2.1 / RFC 6749 / RFC 7636 error handling: validated `client_id` and `redirect_uri` prior to `302` protocol error redirects, returned `401 Unauthorized` (with `WWW-Authenticate` on Basic auth) for `invalid_client`, added URL percent-decoding for HTTP Basic credentials, and enforced RFC 7636 unreserved PKCE `code_verifier` characters.
- Added automatic credential redaction (`redact_secrets`) and configurable file size rotation (`max_log_size_mb`, default `16` MB) with `.1` tail-read fallback for `audit.jsonl`.

### Performance
- Debounced `secrets.json` persistence (`250ms`) onto background `spawn_blocking` threads in both CPUI desktop and headless modes, eliminating synchronous `fsync` stalls on the UI render thread.
- Switched `OAuthService::snapshot()` to a shared read-lock fast path with `30s` amortized expiration pruning, and cached workspace `.git` root checks (`5s` atomic TTL).
- Replaced full-file `edit` diffing with $O(1)$ 3-line windowed Unified Diff hunks, eliminated `grep` global mutex contention via bounded-thread MPSC channels, sorted `find` candidates prior to `limit` truncation, parallelized read-only JSON-RPC batches, and cached GUI activity log filter indices.
- Added Retina 2x desktop console screenshots (`docs/screenshots/`), reproducible offscreen screenshot generation, and updated documentation in `README.md`.

## 0.1.0 - 2026-12-10

- Initial public release of Waldo: Rust + CPUI cross-platform remote-to-local MCP gateway with zero-static-secret OAuth 2.1 + PKCE local device approval, multi-workspace isolation, `pi-agent`-inspired core toolset, and structured JSONL audit logging.
