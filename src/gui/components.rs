//! Waldo GPUI component adapters delegating shared widgets to `perch-ui` while retaining
//! Waldo's embedded 3D Airlock logo helper and bespoke Airlock/Hero action button.

use crate::gui::Theme;
use crate::gui::assets::{APP_ICON_PATH, IconName, svg_icon};
use crate::i18n::Language;
use gpui::{
    AnyElement, App, ClickEvent, Div, ElementId, FontWeight, ImageSource, Resource, SharedString,
    Window, div, img, prelude::*,
};
use perch_ui::{
    Color,
    color::palette_color,
    components::{NavBadgeTone, WindowChromeLabels},
    motion::{DURATION_FAST, animated_bool, ease_out_cubic, spinning_icon},
    ui_length,
};
use std::rc::Rc;

pub use perch_ui::components::{
    ButtonSize, ButtonVariant, ClickCallback, SettingsWorkbenchFooter, ToggleBadgeTone,
    WindowChromeTone, active_window_resize_edges,
    alert_dialog_overlay as render_alert_dialog_overlay,
    animated_progress_bar as render_animated_progress_bar, apply_corners, apply_stateful_corners,
    button as waldo_button, button_with_spinner as waldo_button_with_spinner,
    ergonomic_switch_tile, hero_card_with_glow as render_hero_surface_with_glow, inline_kpi_item,
    inline_kpi_numeral, inline_kpi_strip, inline_link as render_inline_link,
    inner_window_corner_radii, key_hint, modal_overlay as render_modal_overlay,
    progress_bar as render_progress_bar, radio_option_card as render_permission_radio_card,
    resize_edge_cursor, settings_kv_row, settings_nav_item, settings_page_header,
    settings_section_card, settings_trigger_button, settings_workbench_modal, sidebar_footer_bar,
    status_dot as render_status_dot, surface_card, surface_card_stretch, text_tooltip,
    theme_swatch_card, toast_overlay as render_toast_overlay,
    toggle_chip as render_access_toggle_chip, topbar_badge_button, topbar_icon_button,
    topbar_search_trigger, topbar_window_controls_divider, unified_topbar, window_corner_radii,
    window_corner_radii_from_state, window_resize_handles as render_window_resize_handles,
};

/// Renders the embedded high-resolution Waldo 3D Airlock emblem (`assets/icon.png`).
pub fn render_waldo_logo(side: f32) -> impl IntoElement {
    img(ImageSource::Resource(Resource::Embedded(
        APP_ICON_PATH.into(),
    )))
    .w(ui_length(side))
    .h(ui_length(side))
    .flex_none()
}

/// Unified cross-platform window control trio (Minimize, Maximize/Restore, Close) with localized tooltips.
pub fn render_window_controls(
    t: &Theme,
    tone: WindowChromeTone,
    lang: Language,
    focused: bool,
    maximized: bool,
    on_close: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Div {
    let tr = lang.tr();
    let labels = WindowChromeLabels {
        minimize: tr.win_minimize,
        maximize: tr.win_maximize,
        restore: tr.win_restore,
        close: tr.win_close,
    };
    perch_ui::components::window_controls(t, tone, labels, focused, maximized, on_close)
}

#[allow(clippy::too_many_arguments)]
pub fn render_custom_button_with_spinner(
    id: impl Into<ElementId>,
    is_dark: bool,
    label: impl Into<SharedString>,
    icon_start: Option<IconName>,
    spin_start_icon: bool,
    icon_end: Option<IconName>,
    height: f32,
    px_pad: f32,
    radius: f32,
    bg: Color,
    hover_bg: Color,
    border: Option<Color>,
    fg: Color,
    font_size: f32,
    bold: bool,
    disabled: bool,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let el_id: ElementId = id.into();
    let spin_id = (el_id.clone(), "waldo-custom-btn-spin");
    let press_bg = if is_dark {
        hover_bg.mix(Color::BLACK, 0.18)
    } else {
        hover_bg.mix(Color::BLACK, 0.10)
    };
    let label: SharedString = label.into();
    div()
        .id(el_id)
        .flex_none()
        .h(ui_length(height))
        .px(ui_length(px_pad))
        .gap(ui_length(7.0))
        .rounded(ui_length(radius))
        .bg(bg)
        .when_some(border, |d, bc| d.border_1().border_color(bc.to_hsla()))
        .flex()
        .items_center()
        .justify_center()
        .when(disabled, |d| d.opacity(0.5))
        .when(!disabled, |d| {
            d.cursor_pointer()
                .hover(move |s| s.bg(hover_bg))
                .active(move |s| s.bg(press_bg))
                .on_click(on_click)
        })
        .when_some(icon_start, |d, ic| {
            if spin_start_icon {
                d.child(spinning_icon(spin_id, true, ic.path(), 14.0, fg))
            } else {
                d.child(svg_icon(ic, 14.0, fg))
            }
        })
        .child(
            div()
                .text_size(ui_length(font_size))
                .font_weight(if bold {
                    FontWeight::SEMIBOLD
                } else {
                    FontWeight::MEDIUM
                })
                .text_color(fg.to_hsla())
                .whitespace_nowrap()
                .child(label),
        )
        .when_some(icon_end, |d, ic| d.child(svg_icon(ic, 14.0, fg)))
}

#[allow(clippy::too_many_arguments)]
pub fn render_custom_button(
    id: impl Into<ElementId>,
    is_dark: bool,
    label: impl Into<SharedString>,
    icon_start: Option<IconName>,
    icon_end: Option<IconName>,
    height: f32,
    px_pad: f32,
    radius: f32,
    bg: Color,
    hover_bg: Color,
    border: Option<Color>,
    fg: Color,
    font_size: f32,
    bold: bool,
    disabled: bool,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    render_custom_button_with_spinner(
        id, is_dark, label, icon_start, false, icon_end, height, px_pad, radius, bg, hover_bg,
        border, fg, font_size, bold, disabled, on_click,
    )
}

/// Vertical 6-item sidebar navigation track with a gliding active capsule and glowing `3x18px` left emerald bar.
pub fn render_sidebar_nav_track(
    t: &Theme,
    selected_idx: usize,
    items: Vec<AnyElement>,
) -> impl IntoElement {
    perch_ui::components::sidebar_nav_track(t, "waldo-sidebar-nav-slot", selected_idx, items)
}

#[allow(clippy::too_many_arguments)]
pub fn render_sidebar_nav_item(
    t: &Theme,
    id: &'static str,
    label: &'static str,
    icon: IconName,
    active: bool,
    badge: Option<usize>,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> AnyElement {
    let nav_badge = badge.map(|count| (format!("{count}"), NavBadgeTone::Accent));
    perch_ui::components::sidebar_nav_item(t, id, label, icon, active, nav_badge, on_click)
}

/// Full-width equal-column segmented track with a gliding active selection capsule.
pub fn render_sliding_pill_group(
    t: &Theme,
    id: impl Into<ElementId>,
    active_idx: usize,
    items: Vec<AnyElement>,
) -> AnyElement {
    perch_ui::components::segmented_pill_group(t, id, active_idx, true, items).into_any_element()
}

#[allow(clippy::too_many_arguments)]
pub fn render_pill_item(
    t: &Theme,
    id: &'static str,
    label: &'static str,
    active: bool,
    badge: Option<usize>,
    px_pad: f32,
    py_pad: f32,
    font_size: f32,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> AnyElement {
    let Some(count) = badge else {
        return perch_ui::components::segmented_pill_item_sized(
            t, id, label, None, active, None, true, px_pad, py_pad, font_size, on_click,
        );
    };

    let el_id: ElementId = id.into();
    let anim_id = (el_id.clone(), "waldo-pill-item-t");
    let hover_bg = t.theme_color(
        Color::hex_alpha(0x09090b, 0.04),
        Color::hex_alpha(0xffffff, 0.045),
    );
    let press_bg = t.theme_color(
        Color::hex_alpha(0x09090b, 0.075),
        Color::hex_alpha(0xffffff, 0.085),
    );
    let muted_fg = t.muted;
    let active_fg = t.text;
    let idle_badge_bg = t.theme_color(
        Color::hex_alpha(0x09090b, 0.065),
        Color::hex_alpha(0xffffff, 0.085),
    );
    let active_badge_bg = t.accent.alpha(0.15);
    let idle_badge_fg = t.muted;
    let active_badge_fg = t.accent;
    let badge_text = format!("{count}");
    let label: SharedString = label.into();
    let on_click = Rc::new(on_click);

    div()
        .flex_1()
        .min_w_0()
        .child(animated_bool(
            anim_id,
            active,
            DURATION_FAST,
            ease_out_cubic,
            move |item_t| {
                let text_color = palette_color(item_t, muted_fg, active_fg);
                let badge_bg = palette_color(item_t, idle_badge_bg, active_badge_bg);
                let badge_fg = palette_color(item_t, idle_badge_fg, active_badge_fg);
                let on_click = Rc::clone(&on_click);
                let label = label.clone();
                let badge_text = badge_text.clone();
                let el_id = el_id.clone();

                div()
                    .id(el_id)
                    .w_full()
                    .px(ui_length(px_pad))
                    .py(ui_length(py_pad))
                    .gap(ui_length(6.0))
                    .rounded(ui_length(7.0))
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .hover(move |s| if active { s } else { s.bg(hover_bg) })
                    .active(move |s| s.bg(press_bg))
                    .on_click(move |ev, win, cx| on_click(ev, win, cx))
                    .child(
                        div()
                            .text_size(ui_length(font_size))
                            .font_weight(if active {
                                FontWeight::SEMIBOLD
                            } else {
                                FontWeight::MEDIUM
                            })
                            .text_color(text_color.to_hsla())
                            .whitespace_nowrap()
                            .child(label),
                    )
                    .child(
                        div()
                            .px(ui_length(6.0))
                            .py(ui_length(1.0))
                            .rounded(ui_length(6.0))
                            .bg(badge_bg)
                            .font_family("monospace")
                            .text_size(ui_length(10.5))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(badge_fg.to_hsla())
                            .child(badge_text),
                    )
                    .into_any_element()
            },
        ))
        .into_any_element()
}

/// Structured option toggle card with spring-animated pill switch, contextual badge,
/// wrapped description text, and optional inline expanded body when switched ON.
#[allow(clippy::too_many_arguments)]
pub fn render_toggle_option_card(
    t: &Theme,
    id: &'static str,
    is_on: bool,
    title: &'static str,
    badge: Option<(&'static str, ToggleBadgeTone)>,
    description: &'static str,
    expanded_body: Option<AnyElement>,
    on_toggle: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let mapped_badge = badge.map(|(text, tone)| (SharedString::from(text), tone));
    perch_ui::components::toggle_option_card(
        t,
        id,
        is_on,
        title,
        mapped_badge,
        description,
        expanded_body,
        on_toggle,
    )
}
