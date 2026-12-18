//! Cross-platform system tray icon rendering, dynamic operational menu builder, command dispatch,
//! and Win32 message-pump helpers.

use crate::config::SecurityMode;
use crate::gui::{APP_ID, NavTab, WakeSignal, assets::APP_ICON_PNG};
use crate::i18n::Language;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TrayServerState {
    Running,
    StdioReady,
    PeerActive,
    Paused,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TrayPeerNodeItem {
    pub alias: String,
    pub online: bool,
    pub rtt_ms: Option<u64>,
    pub workspace_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TrayWorkspaceItem {
    pub alias: String,
    pub mode: SecurityMode,
}

/// Immutable snapshot of Waldo's operational posture used to diff & rebuild the system tray menu
/// and tooltip only when observable state actually changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TrayMenuState {
    pub lang: Language,
    pub server_state: TrayServerState,
    pub listener_running: bool,
    pub needs_http_listener: bool,
    pub mcp_http_enabled: bool,
    pub mcp_stdio_enabled: bool,
    pub endpoint_url: String,
    pub active_sessions: usize,
    pub security_mode: SecurityMode,
    pub local_workspaces: Vec<TrayWorkspaceItem>,
    pub peers: Vec<TrayPeerNodeItem>,
    pub pending_approvals: usize,
    pub update_available_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TrayCommand {
    Show,
    OpenTab(NavTab),
    OpenSettings,
    CheckUpdates,
    ToggleServer,
    RestartServer,
    CopyEndpoint,
    SetSecurityMode(SecurityMode),
    ToggleAppearance,
    ToggleLanguage,
    Quit,
}

const TRAY_MENU_SHOW: &str = "waldo-show";
const TRAY_MENU_TAB_STATUS: &str = "waldo-tab-status";
const TRAY_MENU_TAB_WORKSPACES: &str = "waldo-tab-workspaces";
const TRAY_MENU_TAB_NODES: &str = "waldo-tab-nodes";
const TRAY_MENU_TAB_TASKS: &str = "waldo-tab-tasks";
const TRAY_MENU_TAB_LOGS: &str = "waldo-tab-logs";
const TRAY_MENU_TAB_OAUTH: &str = "waldo-tab-oauth";
const TRAY_MENU_SETTINGS: &str = "waldo-settings";
const TRAY_MENU_CHECK_UPDATES: &str = "waldo-check-updates";
const TRAY_MENU_TOGGLE_SERVER: &str = "waldo-toggle-server";
const TRAY_MENU_RESTART_SERVER: &str = "waldo-restart-server";
const TRAY_MENU_COPY_ENDPOINT: &str = "waldo-copy-endpoint";
const TRAY_MENU_MODE_READONLY: &str = "waldo-mode-readonly";
const TRAY_MENU_MODE_WS_WRITE: &str = "waldo-mode-ws-write";
const TRAY_MENU_MODE_FULL: &str = "waldo-mode-full";
const TRAY_MENU_TOGGLE_THEME: &str = "waldo-toggle-theme";
const TRAY_MENU_TOGGLE_LANG: &str = "waldo-toggle-lang";
const TRAY_MENU_QUIT: &str = "waldo-quit";

#[cfg(windows)]
pub(crate) fn pump_windows_tray_messages_if_needed() {
    #[repr(C)]
    #[derive(Default)]
    struct PointW {
        x: i32,
        y: i32,
    }
    #[repr(C)]
    #[derive(Default)]
    struct MsgW {
        hwnd: *mut core::ffi::c_void,
        message: u32,
        wparam: usize,
        lparam: isize,
        time: u32,
        pt: PointW,
    }
    const PM_REMOVE: u32 = 0x0001;
    unsafe extern "system" {
        fn PeekMessageW(
            lp_msg: *mut MsgW,
            h_wnd: *mut core::ffi::c_void,
            w_msg_filter_min: u32,
            w_msg_filter_max: u32,
            w_remove_msg: u32,
        ) -> i32;
        fn TranslateMessage(lp_msg: *const MsgW) -> i32;
        fn DispatchMessageW(lp_msg: *const MsgW) -> isize;
    }
    // SAFETY: Standard Win32 thread message queue drain so `tray-icon`'s hidden HWND receives click/menu messages while GPUI window is closed.
    unsafe {
        let mut msg = MsgW::default();
        while PeekMessageW(&mut msg, core::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
            let _ = TranslateMessage(&msg);
            let _ = DispatchMessageW(&msg);
        }
    }
}

#[cfg(not(windows))]
#[allow(dead_code)]
pub(crate) fn pump_windows_tray_messages_if_needed() {}

fn security_mode_short_label(mode: SecurityMode, zh: bool) -> &'static str {
    match (mode, zh) {
        (SecurityMode::ReadOnly, true) => "只读",
        (SecurityMode::ReadOnly, false) => "Read-Only",
        (SecurityMode::WorkspaceWrite, true) => "工作区读写",
        (SecurityMode::WorkspaceWrite, false) => "Workspace Write",
        (SecurityMode::Full, true) => "完全控制",
        (SecurityMode::Full, false) => "Full Control",
    }
}

pub(crate) fn format_tray_tooltip(state: &TrayMenuState) -> String {
    let zh = matches!(state.lang, Language::ZhCn);
    let online_peers = state.peers.iter().filter(|p| p.online).count();
    let total_peers = state.peers.len();
    let server_part = match (state.server_state, zh) {
        (TrayServerState::Running, true) => format!("运行中 ({})", state.endpoint_url),
        (TrayServerState::Running, false) => format!("Running ({})", state.endpoint_url),
        (TrayServerState::StdioReady, true) => "Stdio 就绪".to_string(),
        (TrayServerState::StdioReady, false) => "Stdio Ready".to_string(),
        (TrayServerState::PeerActive, true) => "节点互联中".to_string(),
        (TrayServerState::PeerActive, false) => "Peer Node Active".to_string(),
        (TrayServerState::Paused, true) => "已暂停".to_string(),
        (TrayServerState::Paused, false) => "Paused".to_string(),
        (TrayServerState::Error, true) => "监听异常".to_string(),
        (TrayServerState::Error, false) => "Listener Error".to_string(),
    };
    if total_peers > 0 {
        if zh {
            format!(
                "Waldo MCP · {server_part} · 节点 {online_peers}/{total_peers} 在线 · {} 个工作区",
                state.local_workspaces.len()
            )
        } else {
            format!(
                "Waldo MCP · {server_part} · Nodes {online_peers}/{total_peers} online · {} workspaces",
                state.local_workspaces.len()
            )
        }
    } else if zh {
        format!(
            "Waldo MCP · {server_part} · {} 个本机工作区",
            state.local_workspaces.len()
        )
    } else {
        format!(
            "Waldo MCP · {server_part} · {} local workspaces",
            state.local_workspaces.len()
        )
    }
}

/// Truncates dynamic tray menu names so popup menus remain compact and never stretch wide.
fn truncate_menu_text(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_string();
    }
    let keep = max_chars.saturating_sub(1);
    let mut out: String = text.chars().take(keep).collect();
    out.push('…');
    out
}

pub(crate) fn format_tray_status_lines(state: &TrayMenuState) -> Vec<String> {
    let zh = matches!(state.lang, Language::ZhCn);
    let mut lines = Vec::with_capacity(2);
    let headline = match (state.server_state, zh) {
        (TrayServerState::Running, true) => {
            if state.active_sessions > 0 {
                format!("● MCP 运行中 · {} 会话", state.active_sessions)
            } else {
                "● MCP 运行中".to_string()
            }
        }
        (TrayServerState::Running, false) => {
            if state.active_sessions > 0 {
                format!("● MCP Running · {} sessions", state.active_sessions)
            } else {
                "● MCP Running".to_string()
            }
        }
        (TrayServerState::StdioReady, true) => "● Stdio 就绪".to_string(),
        (TrayServerState::StdioReady, false) => "● Stdio Ready".to_string(),
        (TrayServerState::PeerActive, true) => "● 节点互联中".to_string(),
        (TrayServerState::PeerActive, false) => "● Peer Node Active".to_string(),
        (TrayServerState::Paused, true) => "○ 服务已暂停".to_string(),
        (TrayServerState::Paused, false) => "○ Service Paused".to_string(),
        (TrayServerState::Error, true) => "▲ MCP 监听异常".to_string(),
        (TrayServerState::Error, false) => "▲ Listener Error".to_string(),
    };
    lines.push(headline);

    let online_peers = state.peers.iter().filter(|p| p.online).count();
    let ws_count = state.local_workspaces.len();
    let posture = if state.peers.is_empty() {
        if zh {
            format!(
                "{ws_count} 工作区 · {}",
                security_mode_short_label(state.security_mode, true)
            )
        } else {
            format!(
                "{ws_count} Workspaces · {}",
                security_mode_short_label(state.security_mode, false)
            )
        }
    } else if zh {
        format!(
            "节点 {online_peers}/{} · {ws_count} 工作区",
            state.peers.len()
        )
    } else {
        format!(
            "Nodes {online_peers}/{} · {ws_count} Workspaces",
            state.peers.len()
        )
    };
    lines.push(posture);
    lines
}

pub(crate) fn build_tray_menu(state: &TrayMenuState) -> Option<tray_icon::menu::Menu> {
    use tray_icon::menu::{Menu, MenuItem, PredefinedMenuItem};

    let zh = matches!(state.lang, Language::ZhCn);
    let tr = state.lang.tr();
    let menu = Menu::new();

    // 1. Top: Read-Only Live Status Info
    for line in format_tray_tooltip_or_status(state) {
        let _ = menu.append(&MenuItem::new(line, false, None));
    }

    let _ = menu.append(&PredefinedMenuItem::separator());

    // 2. Middle: High-Frequency Operations (strictly compact width)
    let _ = menu.append(&MenuItem::with_id(TRAY_MENU_SHOW, tr.tray_show, true, None));

    if state.pending_approvals > 0 {
        let approval_label = if zh {
            format!("⚡ 待审批请求 ({})", state.pending_approvals)
        } else {
            format!("⚡ Pending Approvals ({})", state.pending_approvals)
        };
        let _ = menu.append(&MenuItem::with_id(
            TRAY_MENU_TAB_NODES,
            approval_label,
            true,
            None,
        ));
    }

    let is_running = state.listener_running;
    if state.needs_http_listener || is_running {
        let toggle_label = match (is_running, state.mcp_http_enabled, zh) {
            (true, true, true) => "暂停 MCP 服务",
            (true, true, false) => "Pause MCP",
            (true, false, true) => "暂停节点服务",
            (true, false, false) => "Pause Node Service",
            (false, true, true) => "启动 MCP 服务",
            (false, true, false) => "Start MCP",
            (false, false, true) => "启动节点服务",
            (false, false, false) => "Start Node Service",
        };
        let _ = menu.append(&MenuItem::with_id(
            TRAY_MENU_TOGGLE_SERVER,
            toggle_label,
            true,
            None,
        ));
    }

    if state.mcp_http_enabled || state.mcp_stdio_enabled {
        let copy_ep_label = if state.mcp_http_enabled {
            if zh {
                "复制接入地址"
            } else {
                "Copy Endpoint"
            }
        } else if zh {
            "复制 Stdio 命令"
        } else {
            "Copy Stdio Cmd"
        };
        let _ = menu.append(&MenuItem::with_id(
            TRAY_MENU_COPY_ENDPOINT,
            copy_ep_label,
            true,
            None,
        ));
    }

    let _ = menu.append(&PredefinedMenuItem::separator());

    // 3. Bottom: Update Notice / Settings / Exit
    if let Some(ref ver) = state.update_available_version {
        let clean_ver = truncate_menu_text(ver, 12);
        let update_label = if zh {
            format!("新版本 v{clean_ver}…")
        } else {
            format!("Update v{clean_ver}…")
        };
        let _ = menu.append(&MenuItem::with_id(
            TRAY_MENU_CHECK_UPDATES,
            update_label,
            true,
            None,
        ));
    }

    let _ = menu.append(&MenuItem::with_id(
        TRAY_MENU_SETTINGS,
        if zh { "设置…" } else { "Settings…" },
        true,
        None,
    ));
    let _ = menu.append(&MenuItem::with_id(TRAY_MENU_QUIT, tr.tray_quit, true, None));

    Some(menu)
}

#[inline]
fn format_tray_tooltip_or_status(state: &TrayMenuState) -> Vec<String> {
    format_tray_status_lines(state)
}

pub(crate) fn parse_tray_menu_command(id: &str) -> Option<TrayCommand> {
    match id {
        TRAY_MENU_SHOW => Some(TrayCommand::Show),
        TRAY_MENU_TAB_STATUS => Some(TrayCommand::OpenTab(NavTab::Status)),
        TRAY_MENU_TAB_WORKSPACES => Some(TrayCommand::OpenTab(NavTab::Workspaces)),
        TRAY_MENU_TAB_NODES => Some(TrayCommand::OpenTab(NavTab::Nodes)),
        TRAY_MENU_TAB_TASKS => Some(TrayCommand::OpenTab(NavTab::Tasks)),
        TRAY_MENU_TAB_LOGS => Some(TrayCommand::OpenTab(NavTab::Logs)),
        TRAY_MENU_TAB_OAUTH => Some(TrayCommand::OpenTab(NavTab::OAuth)),
        TRAY_MENU_SETTINGS => Some(TrayCommand::OpenSettings),
        TRAY_MENU_CHECK_UPDATES => Some(TrayCommand::CheckUpdates),
        TRAY_MENU_TOGGLE_SERVER => Some(TrayCommand::ToggleServer),
        TRAY_MENU_RESTART_SERVER => Some(TrayCommand::RestartServer),
        TRAY_MENU_COPY_ENDPOINT => Some(TrayCommand::CopyEndpoint),
        TRAY_MENU_MODE_READONLY => Some(TrayCommand::SetSecurityMode(SecurityMode::ReadOnly)),
        TRAY_MENU_MODE_WS_WRITE => Some(TrayCommand::SetSecurityMode(SecurityMode::WorkspaceWrite)),
        TRAY_MENU_MODE_FULL => Some(TrayCommand::SetSecurityMode(SecurityMode::Full)),
        TRAY_MENU_TOGGLE_THEME => Some(TrayCommand::ToggleAppearance),
        TRAY_MENU_TOGGLE_LANG => Some(TrayCommand::ToggleLanguage),
        TRAY_MENU_QUIT => Some(TrayCommand::Quit),
        _ => None,
    }
}

/// Best-effort native OS clipboard helper when all GPUI windows are closed to the system tray.
pub(crate) fn copy_text_to_system_clipboard_headless(text: &str) -> bool {
    let try_pipe = |program: &str, args: &[&str]| -> bool {
        let Ok(mut child) = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return false;
        };
        let ok_write = child
            .stdin
            .take()
            .is_some_and(|mut stdin| stdin.write_all(text.as_bytes()).is_ok());
        ok_write && child.wait().is_ok_and(|s| s.success())
    };

    #[cfg(target_os = "macos")]
    {
        return try_pipe("pbcopy", &[]);
    }
    #[cfg(windows)]
    {
        return try_pipe("clip.exe", &[]);
    }
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("WAYLAND_DISPLAY").is_some() && try_pipe("wl-copy", &[]) {
            return true;
        }
        try_pipe("xclip", &["-selection", "clipboard"])
            || try_pipe("xsel", &["--clipboard", "--input"])
    }
    #[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
    {
        let _ = try_pipe;
        false
    }
}

pub(crate) fn spawn_tray(
    wake: WakeSignal,
    initial_state: &TrayMenuState,
) -> Option<(tray_icon::TrayIcon, std::sync::mpsc::Receiver<TrayCommand>)> {
    use tray_icon::TrayIconBuilder;
    use tray_icon::menu::MenuEvent;

    let menu = build_tray_menu(initial_state)?;
    let tooltip = format_tray_tooltip(initial_state);
    let tray = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(cfg!(target_os = "macos"))
        .with_autosave_name(APP_ID)
        .with_tooltip(tooltip)
        .with_icon(waldo_tray_icon())
        .build()
        .ok()?;

    let (tx, rx) = std::sync::mpsc::channel();
    {
        let tx = tx.clone();
        let wake_menu = wake.clone();
        std::thread::Builder::new()
            .name("waldo-tray-menu".to_string())
            .spawn(move || {
                let recv = MenuEvent::receiver();
                while let Ok(ev) = recv.recv() {
                    let Some(cmd) = parse_tray_menu_command(ev.id().0.as_str()) else {
                        continue;
                    };
                    if tx.send(cmd).is_err() {
                        break;
                    }
                    wake_menu.wake();
                }
            })
            .ok()?;
    }
    if !cfg!(target_os = "macos") {
        std::thread::Builder::new()
            .name("waldo-tray-click".to_string())
            .spawn(move || {
                let recv = tray_icon::TrayIconEvent::receiver();
                while let Ok(ev) = recv.recv() {
                    let should_open = matches!(
                        ev,
                        tray_icon::TrayIconEvent::Click {
                            button: tray_icon::MouseButton::Left,
                            button_state: tray_icon::MouseButtonState::Up,
                            ..
                        } | tray_icon::TrayIconEvent::DoubleClick {
                            button: tray_icon::MouseButton::Left,
                            ..
                        }
                    );
                    if should_open {
                        if tx.send(TrayCommand::Show).is_err() {
                            break;
                        }
                        wake.wake();
                    }
                }
            })
            .ok()?;
    }

    Some((tray, rx))
}

/// Decodes the embedded 256×256 PNG application icon dimensions `(width, height)`.
pub fn waldo_app_icon_dimensions() -> Option<(u32, u32)> {
    let decoder = png::Decoder::new(std::io::Cursor::new(APP_ICON_PNG));
    let reader = decoder.read_info().ok()?;
    let info = reader.info();
    Some((info.width, info.height))
}

pub(crate) const TRAY_ICON_SIZE: u32 = 48;

fn waldo_tray_icon() -> tray_icon::Icon {
    tray_icon::Icon::from_rgba(waldo_tray_rgba().to_vec(), TRAY_ICON_SIZE, TRAY_ICON_SIZE)
        .expect("tray icon rgba buffer is well-formed")
}

pub(crate) fn waldo_tray_rgba() -> &'static [u8] {
    static CACHED_RGBA: OnceLock<Vec<u8>> = OnceLock::new();
    CACHED_RGBA.get_or_init(compute_waldo_tray_rgba).as_slice()
}

fn lanczos3_kernel(x: f32) -> f32 {
    let ax = x.abs();
    if ax < 1e-6 {
        1.0
    } else if ax < 3.0 {
        let px = std::f32::consts::PI * ax;
        let px3 = px / 3.0;
        (px.sin() / px) * (px3.sin() / px3)
    } else {
        0.0
    }
}

fn compute_waldo_tray_rgba() -> Vec<u8> {
    let decoder = png::Decoder::new(std::io::Cursor::new(APP_ICON_PNG));
    let mut reader = decoder
        .read_info()
        .expect("embedded assets/icon.png header is valid");
    let mut src_buf = vec![0u8; reader.output_buffer_size().expect("valid png buffer size")];
    let info = reader
        .next_frame(&mut src_buf)
        .expect("embedded assets/icon.png frame decodes");
    assert_eq!(
        (info.color_type, info.bit_depth),
        (png::ColorType::Rgba, png::BitDepth::Eight),
        "assets/icon.png must be 8-bit RGBA"
    );
    let (sw, sh) = (info.width as usize, info.height as usize);
    let dst = TRAY_ICON_SIZE as usize;
    let src = &src_buf[..info.buffer_size()];

    let build_weights = |src_len: usize, dst_len: usize| -> Vec<(usize, Vec<f32>)> {
        let ratio = src_len as f32 / dst_len as f32;
        let scale = ratio.max(1.0);
        let support = 3.0 * scale;
        (0..dst_len)
            .map(|d| {
                let center = (d as f32 + 0.5) * ratio - 0.5;
                let left = (center - support).ceil().max(0.0) as usize;
                let right =
                    ((center + support).floor() as isize).clamp(0, src_len as isize - 1) as usize;
                let mut taps = Vec::with_capacity(right.saturating_sub(left) + 1);
                let mut sum = 0.0f32;
                for s in left..=right {
                    let w = lanczos3_kernel((s as f32 - center) / scale);
                    taps.push(w);
                    sum += w;
                }
                if sum.abs() > 1e-6 {
                    for w in &mut taps {
                        *w /= sum;
                    }
                }
                (left, taps)
            })
            .collect()
    };

    let x_weights = build_weights(sw, dst);
    let y_weights = build_weights(sh, dst);

    let mut horiz = vec![[0.0f32; 4]; dst * sh];
    for y in 0..sh {
        let row_off = y * sw * 4;
        for (dx, (left, taps)) in x_weights.iter().enumerate() {
            let mut acc = [0.0f32; 4];
            for (k, &w) in taps.iter().enumerate() {
                let idx = row_off + (left + k) * 4;
                let a = src[idx + 3] as f32 / 255.0;
                acc[0] += (src[idx] as f32) * a * w;
                acc[1] += (src[idx + 1] as f32) * a * w;
                acc[2] += (src[idx + 2] as f32) * a * w;
                acc[3] += a * w;
            }
            horiz[y * dst + dx] = acc;
        }
    }

    let mut out = Vec::with_capacity(dst * dst * 4);
    for (left, taps) in &y_weights {
        for dx in 0..dst {
            let mut acc = [0.0f32; 4];
            for (k, &w) in taps.iter().enumerate() {
                let p = horiz[(left + k) * dst + dx];
                acc[0] += p[0] * w;
                acc[1] += p[1] * w;
                acc[2] += p[2] * w;
                acc[3] += p[3] * w;
            }
            let a = acc[3].clamp(0.0, 1.0);
            let alpha_u8 = (a * 255.0).round() as u8;
            if alpha_u8 == 0 {
                out.extend_from_slice(&[0, 0, 0, 0]);
            } else {
                let inv_a = 1.0 / a;
                let r = (acc[0] * inv_a).round().clamp(0.0, 255.0) as u8;
                let g = (acc[1] * inv_a).round().clamp(0.0, 255.0) as u8;
                let b = (acc[2] * inv_a).round().clamp(0.0, 255.0) as u8;
                out.extend_from_slice(&[r, g, b, alpha_u8]);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_state(lang: Language) -> TrayMenuState {
        TrayMenuState {
            lang,
            server_state: TrayServerState::Running,
            listener_running: true,
            needs_http_listener: true,
            mcp_http_enabled: true,
            mcp_stdio_enabled: true,
            endpoint_url: "http://127.0.0.1:18321/mcp".to_string(),
            active_sessions: 2,
            security_mode: SecurityMode::WorkspaceWrite,
            local_workspaces: vec![TrayWorkspaceItem {
                alias: "perch-rs".to_string(),
                mode: SecurityMode::Full,
            }],
            peers: vec![TrayPeerNodeItem {
                alias: "223-bot".to_string(),
                online: true,
                rtt_ms: Some(42),
                workspace_count: 1,
            }],
            pending_approvals: 0,
            update_available_version: Some("0.2.6".to_string()),
        }
    }

    #[test]
    fn tray_menu_command_ids_roundtrip_and_tooltip_formats_bilingually() {
        assert_eq!(
            parse_tray_menu_command(TRAY_MENU_SHOW),
            Some(TrayCommand::Show)
        );
        assert_eq!(
            parse_tray_menu_command(TRAY_MENU_TAB_NODES),
            Some(TrayCommand::OpenTab(NavTab::Nodes))
        );
        assert_eq!(
            parse_tray_menu_command(TRAY_MENU_TOGGLE_SERVER),
            Some(TrayCommand::ToggleServer)
        );
        assert_eq!(
            parse_tray_menu_command(TRAY_MENU_RESTART_SERVER),
            Some(TrayCommand::RestartServer)
        );
        assert_eq!(
            parse_tray_menu_command(TRAY_MENU_COPY_ENDPOINT),
            Some(TrayCommand::CopyEndpoint)
        );
        assert_eq!(
            parse_tray_menu_command(TRAY_MENU_MODE_READONLY),
            Some(TrayCommand::SetSecurityMode(SecurityMode::ReadOnly))
        );
        assert_eq!(
            parse_tray_menu_command(TRAY_MENU_MODE_FULL),
            Some(TrayCommand::SetSecurityMode(SecurityMode::Full))
        );
        assert_eq!(
            parse_tray_menu_command(TRAY_MENU_CHECK_UPDATES),
            Some(TrayCommand::CheckUpdates)
        );
        assert_eq!(
            parse_tray_menu_command(TRAY_MENU_QUIT),
            Some(TrayCommand::Quit)
        );

        let zh = sample_state(Language::ZhCn);
        let tip_zh = format_tray_tooltip(&zh);
        assert!(tip_zh.contains("运行中"));
        assert!(tip_zh.contains("1/1 在线"));
        let status_zh = format_tray_status_lines(&zh);
        assert_eq!(status_zh.len(), 2);
        assert_eq!(status_zh[0], "● MCP 运行中 · 2 会话");
        assert_eq!(status_zh[1], "节点 1/1 · 1 工作区");
        assert!(status_zh.iter().all(|l| l.chars().count() <= 24));

        let en = sample_state(Language::EnUs);
        let tip_en = format_tray_tooltip(&en);
        assert!(tip_en.contains("Running"));
        assert!(tip_en.contains("1/1 online"));
        let status_en = format_tray_status_lines(&en);
        assert_eq!(status_en.len(), 2);
        assert_eq!(status_en[0], "● MCP Running · 2 sessions");
        assert_eq!(status_en[1], "Nodes 1/1 · 1 Workspaces");
        assert_eq!(
            truncate_menu_text("abcdefghijklmnopqrstuvwxyz", 12),
            "abcdefghijk…"
        );
    }
}
