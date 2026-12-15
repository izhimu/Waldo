//! Unified frameless window chrome, Wayland/GNOME Gaussian blur capability detection & fallback,
//! and Win32 DWM / macOS AppKit window appearance synchronization.

#[cfg(any(target_os = "linux", test))]
use crate::gui::APP_ID;
use crate::gui::{MACOS_TRAFFIC_LIGHT_POS, Theme};
#[cfg(target_os = "linux")]
use crate::platform::paths::user_home_dir;
#[cfg(any(target_os = "linux", test))]
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};
use gpui::{TitlebarOptions, WindowBackgroundAppearance, point, px};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

/// Cached native OS window frame & backdrop blur state so DWM / AppKit / Wayland updates run only on change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NativeChromeSyncState {
    pub is_dark: bool,
    pub blur_enabled: bool,
    pub caption_colorref: u32,
    pub text_colorref: u32,
    pub border_colorref: u32,
}

#[cfg(any(target_os = "windows", test))]
#[inline]
pub(crate) fn windows_direct_composition_disabled() -> bool {
    cfg!(target_os = "windows")
        && std::env::var_os("GPUI_DISABLE_DIRECT_COMPOSITION")
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WindowBlurEnvOverride {
    ForceEnable,
    ForceDisable,
}

#[inline]
pub(crate) fn parse_window_blur_env_override(raw: Option<&str>) -> Option<WindowBlurEnvOverride> {
    let trimmed = raw?.trim();
    if trimmed.eq_ignore_ascii_case("1")
        || trimmed.eq_ignore_ascii_case("true")
        || trimmed.eq_ignore_ascii_case("on")
        || trimmed.eq_ignore_ascii_case("force")
    {
        Some(WindowBlurEnvOverride::ForceEnable)
    } else if trimmed.eq_ignore_ascii_case("0")
        || trimmed.eq_ignore_ascii_case("false")
        || trimmed.eq_ignore_ascii_case("off")
    {
        Some(WindowBlurEnvOverride::ForceDisable)
    } else {
        None
    }
}

static COMPOSITOR_WINDOW_BLUR_CACHE: OnceLock<AtomicBool> = OnceLock::new();

#[inline]
pub(crate) fn compositor_supports_window_blur() -> bool {
    COMPOSITOR_WINDOW_BLUR_CACHE
        .get_or_init(|| AtomicBool::new(detect_compositor_window_blur_support()))
        .load(Ordering::Relaxed)
}

pub(crate) fn refresh_compositor_window_blur_support() -> bool {
    let supported = detect_compositor_window_blur_support();
    COMPOSITOR_WINDOW_BLUR_CACHE
        .get_or_init(|| AtomicBool::new(supported))
        .store(supported, Ordering::Relaxed);
    supported
}

fn detect_compositor_window_blur_support() -> bool {
    if let Some(ov) =
        parse_window_blur_env_override(std::env::var("WALDO_WINDOW_BLUR").ok().as_deref())
    {
        return ov == WindowBlurEnvOverride::ForceEnable;
    }

    #[cfg(target_os = "macos")]
    {
        true
    }
    #[cfg(target_os = "windows")]
    {
        !windows_direct_composition_disabled()
    }
    #[cfg(target_os = "linux")]
    {
        detect_linux_compositor_window_blur_support()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        false
    }
}

#[cfg(all(unix, any(target_os = "linux", test)))]
fn resolve_wayland_socket_path(
    wayland_display: Option<&std::ffi::OsStr>,
    xdg_runtime_dir: Option<&std::ffi::OsStr>,
    xdg_session_type: Option<&std::ffi::OsStr>,
) -> Option<PathBuf> {
    let display = if let Some(d) = wayland_display.filter(|v| !v.is_empty()) {
        std::path::Path::new(d)
    } else if xdg_session_type.is_some_and(|s| s.eq_ignore_ascii_case("wayland")) {
        std::path::Path::new("wayland-0")
    } else {
        return None;
    };

    if display.is_absolute() {
        Some(display.to_path_buf())
    } else {
        let runtime_dir = xdg_runtime_dir.filter(|v| !v.is_empty())?;
        Some(std::path::Path::new(runtime_dir).join(display))
    }
}

#[cfg(all(unix, any(target_os = "linux", test)))]
fn parse_wayland_registry_global_interface(payload: &[u8]) -> Option<&str> {
    if payload.len() < 12 {
        return None;
    }
    let str_len = u32::from_ne_bytes(payload[4..8].try_into().ok()?) as usize;
    if str_len == 0 {
        return None;
    }
    let padded_len = (str_len.checked_add(3)?) & !3;
    if 8usize.checked_add(padded_len)?.checked_add(4)? > payload.len() {
        return None;
    }
    let raw = &payload[8..8 + str_len];
    let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
    std::str::from_utf8(trimmed).ok()
}

/// Performs a lightweight 24-byte Wayland `wl_display.get_registry` + `wl_display.sync` wire
/// probe to verify whether the active Wayland compositor actually advertises `target_interface`
/// (specifically `org_kde_kwin_blur_manager`, the protocol bound by GPUI's Wayland backend).
#[cfg(all(unix, any(target_os = "linux", test)))]
fn wayland_socket_advertises_global(socket_path: &std::path::Path, target_interface: &str) -> bool {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    let Ok(mut stream) = UnixStream::connect(socket_path) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(150)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(150)));

    // Object 1 = `wl_display`:
    // - `get_registry(new_id = 2)` -> opcode 1, length 12
    // - `sync(new_id = 3)`         -> opcode 0, length 12
    let words: [u32; 6] = [1, (12 << 16) | 1, 2, 1, 12 << 16, 3];
    let mut req = [0u8; 24];
    for (idx, word) in words.into_iter().enumerate() {
        req[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_ne_bytes());
    }
    if stream.write_all(&req).is_err() {
        return false;
    }

    let deadline = Instant::now() + Duration::from_millis(250);
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut parsed_msgs = 0usize;

    while Instant::now() < deadline && parsed_msgs < 1024 {
        let Ok(n) = stream.read(&mut chunk) else {
            return false;
        };
        if n == 0 {
            return false;
        }
        buf.extend_from_slice(&chunk[..n]);

        let mut offset = 0usize;
        while buf.len().saturating_sub(offset) >= 8 {
            let Ok(w0) = buf[offset..offset + 4].try_into() else {
                return false;
            };
            let Ok(w1) = buf[offset + 4..offset + 8].try_into() else {
                return false;
            };
            let sender = u32::from_ne_bytes(w0);
            let size_op = u32::from_ne_bytes(w1);
            let msg_len = (size_op >> 16) as usize;
            let opcode = (size_op & 0xFFFF) as u16;
            if !(8..=16_384).contains(&msg_len) || !msg_len.is_multiple_of(4) {
                return false;
            }
            if buf.len() - offset < msg_len {
                break;
            }
            let payload = &buf[offset + 8..offset + msg_len];
            offset += msg_len;
            parsed_msgs += 1;

            if sender == 2
                && opcode == 0
                && parse_wayland_registry_global_interface(payload) == Some(target_interface)
            {
                return true;
            }
            // `wl_callback.done` (3, 0) or `wl_display.error` (1, 0) concludes the sync roundtrip.
            if (sender == 3 && opcode == 0) || (sender == 1 && opcode == 0) {
                return false;
            }
        }
        if offset > 0 {
            buf.drain(..offset);
        }
    }
    false
}

#[cfg(any(target_os = "linux", test))]
fn gnome_extension_info_is_active(gdbus_stdout: &str) -> bool {
    let has_active_state = gdbus_stdout.contains("'state': <1.0>")
        || gdbus_stdout.contains("'state': <1>")
        || gdbus_stdout.contains("'state': <uint32 1>");
    has_active_state && !gdbus_stdout.contains("'enabled': <false>")
}

#[cfg(any(target_os = "linux", test))]
fn parse_gvariant_quoted_strings(raw_list: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut chars = raw_list.chars();
    while let Some(ch) = chars.next() {
        if ch == '\'' || ch == '"' {
            let quote = ch;
            let mut val = String::new();
            while let Some(next) = chars.next() {
                if next == '\\' {
                    if let Some(escaped) = chars.next() {
                        val.push(escaped);
                    }
                } else if next == quote {
                    break;
                } else {
                    val.push(next);
                }
            }
            items.push(val);
        }
    }
    items
}

#[cfg(any(target_os = "linux", test))]
fn gnome_blur_my_shell_covers_app_id(applications_dconf: &str, app_id: &str) -> bool {
    let mut blur_enabled = false;
    let mut enable_all = false;
    let mut whitelisted = false;
    let mut blacklisted = false;

    for raw_line in applications_dconf.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('[') || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "blur" => blur_enabled = val == "true",
            "enable-all" => enable_all = val == "true",
            "whitelist" => {
                whitelisted = parse_gvariant_quoted_strings(val)
                    .iter()
                    .any(|item| item.eq_ignore_ascii_case(app_id));
            }
            "blacklist" => {
                blacklisted = parse_gvariant_quoted_strings(val)
                    .iter()
                    .any(|item| item.eq_ignore_ascii_case(app_id));
            }
            _ => {}
        }
    }

    blur_enabled
        && if enable_all {
            !blacklisted
        } else {
            whitelisted
        }
}

#[cfg(target_os = "linux")]
fn gnome_extension_installed_on_disk(uuid: &str) -> bool {
    let rel = format!("gnome-shell/extensions/{uuid}/metadata.json");
    if let Some(data_home) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        if std::path::Path::new(&data_home).join(&rel).is_file() {
            return true;
        }
    } else if user_home_dir().join(".local/share").join(&rel).is_file() {
        return true;
    }

    let data_dirs = std::env::var("XDG_DATA_DIRS")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "/usr/local/share:/usr/share".to_string());
    data_dirs
        .split(':')
        .filter(|dir| !dir.trim().is_empty())
        .any(|dir| std::path::Path::new(dir.trim()).join(&rel).is_file())
}

#[cfg(target_os = "linux")]
fn probe_gnome_blur_my_shell_for_app(app_id: &str) -> bool {
    let is_gnome = std::env::var("XDG_CURRENT_DESKTOP")
        .ok()
        .is_some_and(|d| d.to_ascii_lowercase().contains("gnome"));
    if !is_gnome || !gnome_extension_installed_on_disk("blur-my-shell@aunetx") {
        return false;
    }

    let Ok(ext_info) = std::process::Command::new("gdbus")
        .args([
            "call",
            "--session",
            "--dest",
            "org.gnome.Shell.Extensions",
            "--object-path",
            "/org/gnome/Shell/Extensions",
            "--method",
            "org.gnome.Shell.Extensions.GetExtensionInfo",
            "blur-my-shell@aunetx",
        ])
        .output()
    else {
        return false;
    };
    if !ext_info.status.success()
        || !gnome_extension_info_is_active(&String::from_utf8_lossy(&ext_info.stdout))
    {
        return false;
    }

    let Ok(dconf_out) = std::process::Command::new("dconf")
        .args([
            "dump",
            "/org/gnome/shell/extensions/blur-my-shell/applications/",
        ])
        .output()
    else {
        return false;
    };
    if !dconf_out.status.success() {
        return false;
    }
    gnome_blur_my_shell_covers_app_id(&String::from_utf8_lossy(&dconf_out.stdout), app_id)
}

#[cfg(target_os = "linux")]
fn detect_linux_compositor_window_blur_support() -> bool {
    if let Some(socket_path) = resolve_wayland_socket_path(
        std::env::var_os("WAYLAND_DISPLAY").as_deref(),
        std::env::var_os("XDG_RUNTIME_DIR").as_deref(),
        std::env::var_os("XDG_SESSION_TYPE").as_deref(),
    ) && wayland_socket_advertises_global(&socket_path, "org_kde_kwin_blur_manager")
    {
        return true;
    }

    probe_gnome_blur_my_shell_for_app(APP_ID)
}

/// Applies frosted-glass surface translucency over an OS-blurred window backdrop while keeping
/// foreground text, borders, and elevated modal surfaces crisp and WCAG-readable.
pub(crate) fn apply_frosted_blur_palette(mut p: Theme) -> Theme {
    if p.is_dark() {
        p.background = p.background.alpha(0.78);
        p.console_bg = p.console_bg.alpha(0.80);
        p.panel = p.panel.alpha(0.74);
        p.surface = p.surface.alpha(0.82);
        p.elevated = p.elevated.alpha(0.92);
        p.input_bg = p.input_bg.alpha(0.82);
    } else {
        p.background = p.background.alpha(0.82);
        p.console_bg = p.console_bg.alpha(0.84);
        p.panel = p.panel.alpha(0.78);
        p.surface = p.surface.alpha(0.86);
        p.elevated = p.elevated.alpha(0.94);
        p.input_bg = p.input_bg.alpha(0.88);
    }
    p
}

/// Window controls policy:
/// - **macOS**: uses genuine native macOS traffic lights (`false`)
/// - **Windows**: unified custom Minimize / Maximize-Restore / Close controls (`true`)
/// - **Linux**: unified custom Minimize / Maximize-Restore / Close controls when CSD is active
#[inline]
pub(crate) fn should_show_custom_window_controls(
    is_macos: bool,
    is_windows: bool,
    decorations: gpui::Decorations,
) -> bool {
    if is_macos {
        false
    } else if is_windows {
        true
    } else {
        matches!(decorations, gpui::Decorations::Client { .. })
    }
}

#[inline]
pub(crate) fn uses_custom_window_controls(window: &gpui::Window) -> bool {
    should_show_custom_window_controls(
        cfg!(target_os = "macos"),
        cfg!(target_os = "windows"),
        window.window_decorations(),
    )
}

/// macOS traffic lights float inside the top-left of our full-size content view when windowed/zoomed,
/// and automatically relocate to the reveal-on-hover menu bar in native fullscreen.
#[inline]
pub(crate) fn macos_traffic_light_inset_active(is_macos: bool, is_fullscreen: bool) -> bool {
    is_macos && !is_fullscreen
}

/// Converts a `perch_ui::Color` (`0xRRGGBB`) into a Win32 `COLORREF` (`0x00BBGGRR`).
#[inline]
pub(crate) fn color_to_win32_colorref(c: perch_ui::Color) -> u32 {
    let hex = c.to_hex();
    let r = (hex >> 16) & 0xff;
    let g = (hex >> 8) & 0xff;
    let b = hex & 0xff;
    (b << 16) | (g << 8) | r
}

/// Platform-tailored `TitlebarOptions`:
/// - **macOS**: unified full-size content view (`appears_transparent: true`) with native traffic lights centered in `44px` headers
/// - **Windows & Linux**: frameless custom header bar (`appears_transparent: true`, no macOS traffic-light offset)
pub(crate) fn platform_titlebar_options(_is_windows: bool, is_macos: bool) -> TitlebarOptions {
    TitlebarOptions {
        title: Some("Waldo".into()),
        appears_transparent: true,
        traffic_light_position: is_macos
            .then(|| point(px(MACOS_TRAFFIC_LIGHT_POS.0), px(MACOS_TRAFFIC_LIGHT_POS.1))),
    }
}

#[inline]
pub(crate) fn platform_window_background(
    is_linux: bool,
    blur_enabled: bool,
) -> WindowBackgroundAppearance {
    if blur_enabled {
        WindowBackgroundAppearance::Blurred
    } else if is_linux {
        WindowBackgroundAppearance::Transparent
    } else {
        WindowBackgroundAppearance::Opaque
    }
}

/// Handles drag-to-move and double-click zoom on unified custom header strips (Linux CSD & macOS full-size content view).
/// On Windows, the native DWM titlebar owns window dragging, Aero Snap, and double-click maximize natively.
pub(crate) fn handle_custom_titlebar_mouse_down(
    ev: &gpui::MouseDownEvent,
    window: &mut gpui::Window,
) {
    #[cfg(target_os = "linux")]
    if matches!(
        window.window_decorations(),
        gpui::Decorations::Client { .. }
    ) {
        if ev.click_count >= 2 {
            window.zoom_window();
        } else {
            window.start_window_move();
        }
    }

    #[cfg(target_os = "macos")]
    {
        if ev.click_count >= 2 {
            window.titlebar_double_click();
        } else {
            start_macos_window_drag(window);
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = (ev, window);
}

#[cfg_attr(not(any(target_os = "windows", target_os = "macos")), allow(dead_code))]
fn raw_platform_window_handle(window: &gpui::Window) -> Option<raw_window_handle::RawWindowHandle> {
    raw_window_handle::HasWindowHandle::window_handle(window)
        .ok()
        .map(|h| h.as_raw())
}

#[cfg(target_os = "macos")]
#[allow(unexpected_cfgs)]
fn start_macos_window_drag(window: &gpui::Window) {
    use objc::{class, msg_send, runtime::Object, sel, sel_impl};
    use raw_window_handle::RawWindowHandle;

    const NS_EVENT_TYPE_LEFT_MOUSE_DOWN: usize = 1;

    let Some(RawWindowHandle::AppKit(appkit)) = raw_platform_window_handle(window) else {
        return;
    };
    // SAFETY: GPUI invokes `on_mouse_down` synchronously on the main AppKit thread while `GPUIView`
    // and its owning `NSWindow` are live; verifying `NSEventTypeLeftMouseDown` ensures `currentEvent`
    // is the active mouse-down event expected by `-[NSWindow performWindowDragWithEvent:]`.
    unsafe {
        let ns_view = appkit.ns_view.as_ptr().cast::<Object>();
        if ns_view.is_null() {
            return;
        }
        let ns_window: *mut Object = msg_send![ns_view, window];
        if ns_window.is_null() {
            return;
        }
        let ns_app: *mut Object = msg_send![class!(NSApplication), sharedApplication];
        if ns_app.is_null() {
            return;
        }
        let current_event: *mut Object = msg_send![ns_app, currentEvent];
        if current_event.is_null() {
            return;
        }
        let event_type: usize = msg_send![current_event, type];
        if event_type == NS_EVENT_TYPE_LEFT_MOUSE_DOWN {
            let _: () = msg_send![ns_window, performWindowDragWithEvent: current_event];
        }
    }
}

/// Synchronizes OS window frame appearance and live Gaussian backdrop blur (`Blurred` vs solid)
/// across Windows DWM, macOS AppKit, and Linux Wayland/X11 compositors.
pub(crate) fn sync_native_window_chrome(
    window: &gpui::Window,
    cache: &mut Option<NativeChromeSyncState>,
    is_dark: bool,
    blur_enabled: bool,
    caption_bg: perch_ui::Color,
    caption_fg: perch_ui::Color,
    border_c: perch_ui::Color,
) {
    let next = NativeChromeSyncState {
        is_dark,
        blur_enabled,
        caption_colorref: color_to_win32_colorref(caption_bg),
        text_colorref: color_to_win32_colorref(caption_fg),
        border_colorref: color_to_win32_colorref(border_c),
    };
    if *cache == Some(next) {
        return;
    }
    let prev_dark = cache.map(|s| s.is_dark);
    let prev_blur = cache.map(|s| s.blur_enabled);
    *cache = Some(next);

    if prev_blur != Some(blur_enabled) {
        window.set_background_appearance(platform_window_background(
            cfg!(target_os = "linux"),
            blur_enabled,
        ));
    }

    #[cfg(target_os = "windows")]
    {
        let _ = prev_dark;
        apply_windows_dwm_chrome(window, next);
    }

    #[cfg(target_os = "macos")]
    if prev_dark != Some(is_dark) {
        apply_macos_window_appearance(window, is_dark);
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let _ = prev_dark;
}

#[cfg(target_os = "windows")]
fn apply_windows_dwm_chrome(window: &gpui::Window, state: NativeChromeSyncState) {
    use raw_window_handle::RawWindowHandle;

    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWA_BORDER_COLOR: u32 = 34;
    const DWMWCP_ROUND: u32 = 2;

    #[link(name = "dwmapi")]
    unsafe extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: *mut core::ffi::c_void,
            dw_attribute: u32,
            pv_attribute: *const core::ffi::c_void,
            cb_attribute: u32,
        ) -> i32;
    }

    let Some(RawWindowHandle::Win32(win32)) = raw_platform_window_handle(window) else {
        return;
    };
    let hwnd = win32.hwnd.get() as *mut core::ffi::c_void;
    let dark_bool: i32 = i32::from(state.is_dark);
    let corner_pref: u32 = DWMWCP_ROUND;
    // SAFETY: `hwnd` is a valid live Win32 window handle owned by GPUI on the UI thread, and each
    // attribute pointer references a properly aligned stack `u32`/`i32` matching its `sizeof` byte count.
    // On Windows 10 (< build 22000), attributes 33..=34 return `E_INVALIDARG` harmlessly.
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&raw const dark_bool).cast(),
            core::mem::size_of::<i32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            (&raw const corner_pref).cast(),
            core::mem::size_of::<u32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR,
            (&raw const state.border_colorref).cast(),
            core::mem::size_of::<u32>() as u32,
        );
    }
}

#[cfg(target_os = "macos")]
#[allow(unexpected_cfgs)]
fn apply_macos_window_appearance(window: &gpui::Window, is_dark: bool) {
    use objc::{class, msg_send, runtime::Object, sel, sel_impl};
    use raw_window_handle::RawWindowHandle;

    let Some(RawWindowHandle::AppKit(appkit)) = raw_platform_window_handle(window) else {
        return;
    };
    let name_cstr = if is_dark {
        c"NSAppearanceNameDarkAqua"
    } else {
        c"NSAppearanceNameAqua"
    };
    // SAFETY: Executed on the main AppKit thread against GPUI's live `NSView` handle;
    // `stringWithUTF8String:` and `appearanceNamed:` return autoreleased/singleton AppKit objects.
    unsafe {
        let ns_view = appkit.ns_view.as_ptr().cast::<Object>();
        if ns_view.is_null() {
            return;
        }
        let ns_window: *mut Object = msg_send![ns_view, window];
        if ns_window.is_null() {
            return;
        }
        let ns_name: *mut Object =
            msg_send![class!(NSString), stringWithUTF8String: name_cstr.as_ptr()];
        if ns_name.is_null() {
            return;
        }
        let appearance: *mut Object = msg_send![class!(NSAppearance), appearanceNamed: ns_name];
        if !appearance.is_null() {
            let _: () = msg_send![ns_window, setAppearance: appearance];
        }
    }
}

#[cfg(target_os = "windows")]
pub(crate) fn ensure_windows_window_visible(window: &gpui::Window) {
    use raw_window_handle::RawWindowHandle;

    const SW_SHOWNORMAL: i32 = 1;

    #[link(name = "user32")]
    unsafe extern "system" {
        fn IsWindowVisible(hwnd: *mut core::ffi::c_void) -> i32;
        fn ShowWindow(hwnd: *mut core::ffi::c_void, n_cmd_show: i32) -> i32;
    }

    let Some(RawWindowHandle::Win32(win32)) = raw_platform_window_handle(window) else {
        return;
    };
    let hwnd = win32.hwnd.get() as *mut core::ffi::c_void;
    // SAFETY: `hwnd` is GPUI's live Win32 window on the main UI thread; explicitly calling
    // `ShowWindow(..., SW_SHOWNORMAL)` ensures launchers passing `SW_HIDE` in `STARTUPINFO`
    // never leave the desktop window invisible.
    unsafe {
        if IsWindowVisible(hwnd) == 0 {
            let _ = ShowWindow(hwnd, SW_SHOWNORMAL);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::waldo_dark_theme;

    #[test]
    fn cross_platform_native_vs_custom_window_chrome_policy() {
        let client_dec = gpui::Decorations::Client {
            tiling: gpui::Tiling::default(),
        };
        let server_dec = gpui::Decorations::Server;

        // macOS always uses native traffic lights; Windows and Linux CSD share custom controls.
        assert!(!should_show_custom_window_controls(true, false, client_dec));
        assert!(!should_show_custom_window_controls(true, false, server_dec));
        assert!(should_show_custom_window_controls(false, true, client_dec));
        assert!(should_show_custom_window_controls(false, true, server_dec));
        assert!(should_show_custom_window_controls(false, false, client_dec));
        assert!(!should_show_custom_window_controls(
            false, false, server_dec
        ));

        // Windows & Linux use frameless custom header (`appears_transparent: true`, no traffic-light inset);
        // macOS uses unified full-size content view (`appears_transparent: true`) with centered traffic lights.
        let win_tb = platform_titlebar_options(true, false);
        assert_eq!(win_tb.title.as_ref().map(AsRef::as_ref), Some("Waldo"));
        assert!(win_tb.appears_transparent);
        assert!(win_tb.traffic_light_position.is_none());

        let mac_tb = platform_titlebar_options(false, true);
        assert!(mac_tb.appears_transparent);
        assert_eq!(
            mac_tb.traffic_light_position,
            Some(point(
                px(MACOS_TRAFFIC_LIGHT_POS.0),
                px(MACOS_TRAFFIC_LIGHT_POS.1),
            ))
        );

        let linux_tb = platform_titlebar_options(false, false);
        assert!(linux_tb.appears_transparent);
        assert!(linux_tb.traffic_light_position.is_none());

        // Gaussian blur enables `WindowBackgroundAppearance::Blurred` on all platforms;
        // when blur is turned off, Linux keeps `Transparent` for anti-aliased CSD outer corners while Windows/macOS use `Opaque`.
        assert!(matches!(
            platform_window_background(true, true),
            WindowBackgroundAppearance::Blurred
        ));
        assert!(matches!(
            platform_window_background(false, true),
            WindowBackgroundAppearance::Blurred
        ));
        assert!(matches!(
            platform_window_background(true, false),
            WindowBackgroundAppearance::Transparent
        ));
        assert!(matches!(
            platform_window_background(false, false),
            WindowBackgroundAppearance::Opaque
        ));

        let frosted_dark = apply_frosted_blur_palette(waldo_dark_theme());
        assert!(frosted_dark.background.a < 1.0 && frosted_dark.background.a > 0.65);
        assert_eq!(frosted_dark.text.a, 1.0);

        // macOS traffic-light clearance collapses automatically in native fullscreen.
        assert!(macos_traffic_light_inset_active(true, false));
        assert!(!macos_traffic_light_inset_active(true, true));
        assert!(!macos_traffic_light_inset_active(false, false));

        // Win32 COLORREF encodes 0x00BBGGRR from 0xRRGGBB sRGB tokens.
        assert_eq!(
            color_to_win32_colorref(perch_ui::Color::hex(0x14191f)),
            0x001f_1914
        );
        assert_eq!(
            color_to_win32_colorref(perch_ui::Color::hex(0xecefe7)),
            0x00e7_efec
        );
    }

    #[test]
    fn linux_compositor_blur_detection_and_gnome_fallback_parsers() {
        assert!(!windows_direct_composition_disabled());
        assert_eq!(
            parse_window_blur_env_override(Some("1")),
            Some(WindowBlurEnvOverride::ForceEnable)
        );
        assert_eq!(
            parse_window_blur_env_override(Some("force")),
            Some(WindowBlurEnvOverride::ForceEnable)
        );
        assert_eq!(
            parse_window_blur_env_override(Some("0")),
            Some(WindowBlurEnvOverride::ForceDisable)
        );
        assert_eq!(
            parse_window_blur_env_override(Some("false")),
            Some(WindowBlurEnvOverride::ForceDisable)
        );
        assert_eq!(parse_window_blur_env_override(None), None);
        assert_eq!(parse_window_blur_env_override(Some("auto")), None);

        // GNOME `Blur my Shell` dconf parser rejects non-whitelisted apps and disabled blur,
        // while accepting explicit `io.waldo.mcp` whitelist or `enable-all=true` without blacklist.
        let unwhitelisted_dconf = "\
[/]
blur=true
dynamic-opacity=false
enable-all=false
opacity=220
whitelist=['tabby', 'org.gnome.Ptyxis']
";
        assert!(!gnome_blur_my_shell_covers_app_id(
            unwhitelisted_dconf,
            APP_ID
        ));

        let whitelisted_dconf = "\
[/]
blur=true
enable-all=false
whitelist=['tabby', 'io.waldo.mcp']
";
        assert!(gnome_blur_my_shell_covers_app_id(whitelisted_dconf, APP_ID));

        let enable_all_dconf = "\
[/]
blur=true
enable-all=true
blacklist=['org.gnome.Nautilus']
";
        assert!(gnome_blur_my_shell_covers_app_id(enable_all_dconf, APP_ID));

        let blacklisted_dconf = "\
[/]
blur=true
enable-all=true
blacklist=['io.waldo.mcp']
";
        assert!(!gnome_blur_my_shell_covers_app_id(
            blacklisted_dconf,
            APP_ID
        ));

        assert!(gnome_extension_info_is_active(
            "({'uuid': <'blur-my-shell@aunetx'>, 'state': <1.0>, 'enabled': <true>},)"
        ));
        assert!(!gnome_extension_info_is_active("({},)"));
        assert!(!gnome_extension_info_is_active(
            "({'uuid': <'blur-my-shell@aunetx'>, 'state': <2.0>, 'enabled': <false>},)"
        ));

        #[cfg(unix)]
        {
            use std::io::{Read, Write};
            use std::os::unix::net::UnixListener;

            assert_eq!(
                resolve_wayland_socket_path(
                    Some(std::ffi::OsStr::new("wayland-0")),
                    Some(std::ffi::OsStr::new("/run/user/1000")),
                    Some(std::ffi::OsStr::new("wayland")),
                ),
                Some(PathBuf::from("/run/user/1000/wayland-0"))
            );
            assert_eq!(
                resolve_wayland_socket_path(
                    None,
                    Some(std::ffi::OsStr::new("/run/user/1000")),
                    Some(std::ffi::OsStr::new("x11")),
                ),
                None
            );

            fn encode_wl_global(name: u32, iface: &str, version: u32) -> Vec<u8> {
                let mut str_bytes = iface.as_bytes().to_vec();
                str_bytes.push(0);
                let str_len = str_bytes.len() as u32;
                while !str_bytes.len().is_multiple_of(4) {
                    str_bytes.push(0);
                }
                let total_len = (8 + 4 + 4 + str_bytes.len() + 4) as u32;
                let mut pkt = Vec::with_capacity(total_len as usize);
                pkt.extend_from_slice(&2u32.to_ne_bytes()); // sender = wl_registry (2)
                pkt.extend_from_slice(&(total_len << 16).to_ne_bytes()); // opcode = 0 (`global`)
                pkt.extend_from_slice(&name.to_ne_bytes());
                pkt.extend_from_slice(&str_len.to_ne_bytes());
                pkt.extend_from_slice(&str_bytes);
                pkt.extend_from_slice(&version.to_ne_bytes());
                pkt
            }

            fn encode_wl_callback_done() -> [u8; 12] {
                let mut pkt = [0u8; 12];
                pkt[0..4].copy_from_slice(&3u32.to_ne_bytes()); // sender = wl_callback (3)
                pkt[4..8].copy_from_slice(&(12u32 << 16).to_ne_bytes()); // opcode = 0 (`done`)
                pkt[8..12].copy_from_slice(&1u32.to_ne_bytes());
                pkt
            }

            let dir = tempfile::tempdir().expect("tempdir");

            // 1. GNOME Mutter-like compositor (no `org_kde_kwin_blur_manager` global)
            let mutter_sock = dir.path().join("mutter-wayland-0");
            let mutter_listener = UnixListener::bind(&mutter_sock).expect("bind mutter");
            let mutter_handle = std::thread::spawn(move || {
                let (mut conn, _) = mutter_listener.accept().expect("accept");
                let mut req = [0u8; 24];
                conn.read_exact(&mut req).expect("read req");
                let mut resp = Vec::new();
                resp.extend_from_slice(&encode_wl_global(1, "wl_compositor", 6));
                resp.extend_from_slice(&encode_wl_global(2, "xdg_wm_base", 6));
                resp.extend_from_slice(&encode_wl_callback_done());
                conn.write_all(&resp).expect("write resp");
            });
            assert!(!wayland_socket_advertises_global(
                &mutter_sock,
                "org_kde_kwin_blur_manager"
            ));
            mutter_handle.join().expect("join mutter");

            // 2. KDE KWin / Hyprland compositor advertising `org_kde_kwin_blur_manager`
            let kwin_sock = dir.path().join("kwin-wayland-0");
            let kwin_listener = UnixListener::bind(&kwin_sock).expect("bind kwin");
            let kwin_handle = std::thread::spawn(move || {
                let (mut conn, _) = kwin_listener.accept().expect("accept");
                let mut req = [0u8; 24];
                conn.read_exact(&mut req).expect("read req");
                let mut resp = Vec::new();
                resp.extend_from_slice(&encode_wl_global(1, "wl_compositor", 6));
                resp.extend_from_slice(&encode_wl_global(2, "org_kde_kwin_blur_manager", 1));
                resp.extend_from_slice(&encode_wl_callback_done());
                conn.write_all(&resp).expect("write resp");
            });
            assert!(wayland_socket_advertises_global(
                &kwin_sock,
                "org_kde_kwin_blur_manager"
            ));
            kwin_handle.join().expect("join kwin");
        }
    }
}
