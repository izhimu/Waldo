//! Cross-platform system tray icon rendering, menu dispatch, and Win32 message-pump helpers.

use crate::gui::{APP_ID, WakeSignal, assets::APP_ICON_PNG};
use crate::i18n::Language;
use std::sync::OnceLock;

pub(crate) enum TrayCommand {
    Show,
    Quit,
}

const TRAY_MENU_SHOW: &str = "waldo-show";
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

pub(crate) fn build_tray_menu(lang: Language) -> Option<tray_icon::menu::Menu> {
    use tray_icon::menu::{Menu, MenuItem};
    let tr = lang.tr();
    let menu = Menu::new();
    menu.append_items(&[
        &MenuItem::with_id(TRAY_MENU_SHOW, tr.tray_show, true, None),
        &MenuItem::with_id(TRAY_MENU_QUIT, tr.tray_quit, true, None),
    ])
    .ok()?;
    Some(menu)
}

pub(crate) fn spawn_tray(
    wake: WakeSignal,
    lang: Language,
) -> Option<(tray_icon::TrayIcon, std::sync::mpsc::Receiver<TrayCommand>)> {
    use tray_icon::TrayIconBuilder;
    use tray_icon::menu::MenuEvent;

    let menu = build_tray_menu(lang)?;
    let tray = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(cfg!(target_os = "macos"))
        .with_autosave_name(APP_ID)
        .with_tooltip(lang.tr().tray_tooltip)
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
                    let cmd = match ev.id().0.as_str() {
                        TRAY_MENU_SHOW => TrayCommand::Show,
                        TRAY_MENU_QUIT => TrayCommand::Quit,
                        _ => continue,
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

