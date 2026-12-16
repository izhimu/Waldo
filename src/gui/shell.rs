//! Waldo native OS window frame integration delegating cross-platform chrome policies and
//! compositor-verified Wayland/GNOME Gaussian blur detection to `perch_ui::shell`, while
//! synchronizing Win32 DWM attributes and macOS AppKit window drag & appearance.

use crate::gui::{APP_ID, MACOS_TRAFFIC_LIGHT_POS, Theme};
use gpui::TitlebarOptions;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

pub(crate) use perch_ui::shell::{
    color_to_win32_colorref, macos_traffic_light_inset_active, platform_window_background,
    uses_custom_window_controls,
};
#[cfg(test)]
use perch_ui::shell::should_show_custom_window_controls;

/// Cached native OS window frame & backdrop blur state so DWM / AppKit / Wayland updates run only on change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NativeChromeSyncState {
    pub is_dark: bool,
    pub blur_enabled: bool,
    pub caption_colorref: u32,
    pub text_colorref: u32,
    pub border_colorref: u32,
}

static COMPOSITOR_WINDOW_BLUR_CACHE: OnceLock<AtomicBool> = OnceLock::new();

#[inline]
pub(crate) fn compositor_supports_window_blur() -> bool {
    COMPOSITOR_WINDOW_BLUR_CACHE
        .get_or_init(|| {
            AtomicBool::new(perch_ui::shell::detect_compositor_window_blur_support(
                APP_ID,
                Some("WALDO_WINDOW_BLUR"),
            ))
        })
        .load(Ordering::Relaxed)
}

pub(crate) fn refresh_compositor_window_blur_support() -> bool {
    let supported = perch_ui::shell::detect_compositor_window_blur_support(
        APP_ID,
        Some("WALDO_WINDOW_BLUR"),
    );
    COMPOSITOR_WINDOW_BLUR_CACHE
        .get_or_init(|| AtomicBool::new(supported))
        .store(supported, Ordering::Relaxed);
    supported
}

/// Applies Perch Suite frosted-glass surface translucency over a compositor-verified blurred backdrop.
#[inline]
pub(crate) fn apply_frosted_blur_palette(p: Theme) -> Theme {
    p.frosted_backdrop()
}

/// Platform-tailored `TitlebarOptions` delegated to `perch_ui::shell`.
#[inline]
pub(crate) fn platform_titlebar_options(_is_windows: bool, is_macos: bool) -> TitlebarOptions {
    perch_ui::shell::platform_titlebar_options("Waldo", is_macos, MACOS_TRAFFIC_LIGHT_POS)
}

/// Handles drag-to-move and double-click zoom on unified custom header strips (Linux CSD & macOS full-size content view).
pub(crate) fn handle_custom_titlebar_mouse_down(
    ev: &gpui::MouseDownEvent,
    window: &mut gpui::Window,
) {
    perch_ui::shell::handle_csd_titlebar_mouse_down(ev, window);

    #[cfg(target_os = "macos")]
    if ev.click_count < 2 {
        start_macos_window_drag(window);
    }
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
    const DWMWA_CAPTION_COLOR: u32 = 35;
    const DWMWA_TEXT_COLOR: u32 = 36;
    const DWMWA_SYSTEMBACKDROP_TYPE: u32 = 38;
    const DWMWCP_ROUND: u32 = 2;
    const DWMSBT_NONE: u32 = 1;
    const DWMSBT_TRANSIENTWINDOW: u32 = 3;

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
    let backdrop_type: u32 =
        if state.blur_enabled && !perch_ui::shell::windows_direct_composition_disabled() {
            DWMSBT_TRANSIENTWINDOW
        } else {
            DWMSBT_NONE
        };
    // SAFETY: `hwnd` is a valid live Win32 window handle owned by GPUI on the UI thread, and each
    // attribute pointer references a properly aligned stack `u32`/`i32` matching its `sizeof` byte count.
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
            DWMWA_SYSTEMBACKDROP_TYPE,
            (&raw const backdrop_type).cast(),
            core::mem::size_of::<u32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR,
            (&raw const state.border_colorref).cast(),
            core::mem::size_of::<u32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_CAPTION_COLOR,
            (&raw const state.caption_colorref).cast(),
            core::mem::size_of::<u32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_TEXT_COLOR,
            (&raw const state.text_colorref).cast(),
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
    // SAFETY: Executed on the main AppKit thread against GPUI's live `NSView` handle.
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
    // SAFETY: `hwnd` is GPUI's live Win32 window on the main UI thread.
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
    use gpui::{WindowBackgroundAppearance, point, px};
    use perch_ui::shell::{WindowBlurEnvOverride, parse_window_blur_env_override};

    #[test]
    fn cross_platform_native_vs_custom_window_chrome_policy() {
        let client_dec = gpui::Decorations::Client {
            tiling: gpui::Tiling::default(),
        };
        let server_dec = gpui::Decorations::Server;

        assert!(!should_show_custom_window_controls(true, false, client_dec));
        assert!(!should_show_custom_window_controls(true, false, server_dec));
        assert!(should_show_custom_window_controls(false, true, client_dec));
        assert!(should_show_custom_window_controls(false, true, server_dec));
        assert!(should_show_custom_window_controls(false, false, client_dec));
        assert!(!should_show_custom_window_controls(
            false, false, server_dec
        ));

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

        assert!(matches!(
            platform_window_background(true, true),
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

        assert!(macos_traffic_light_inset_active(true, false));
        assert!(!macos_traffic_light_inset_active(true, true));
        assert_eq!(
            color_to_win32_colorref(perch_ui::Color::hex(0x14191f)),
            0x001f_1914
        );
        assert_eq!(
            parse_window_blur_env_override(Some("force")),
            Some(WindowBlurEnvOverride::ForceEnable)
        );
        assert_eq!(
            parse_window_blur_env_override(Some("0")),
            Some(WindowBlurEnvOverride::ForceDisable)
        );
    }
}
