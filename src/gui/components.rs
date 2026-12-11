//! Waldo Design System GPUI components — 100% aligned with Waldo's visual tokens, geometry, and motion curves.

use crate::gui::icons::{APP_ICON_PATH, IconName, svg_icon};
use crate::i18n::Language;
use crate::motion::{
    Color, DURATION_FAST, SlidingPillAxis, Theme, active_theme, animated_bool, animated_collapse,
    animated_float, animated_spring, ease_out_cubic, lerp, palette_color, sliding_pill_track,
    spinning_icon, theme_color, theme_dark_t,
};
use gpui::{
    AnyElement, AnyView, App, BoxShadow, ClickEvent, Context, Corners, CursorStyle, Decorations,
    Div, ElementId, FontWeight, ImageSource, MouseButton, PathBuilder, Pixels, ResizeEdge,
    Resource, SharedString, Stateful, Window, WindowControlArea, canvas, div, img,
    linear_color_stop, linear_gradient, point, prelude::*, px, size,
};
use std::f32::consts::{PI, TAU};
use std::rc::Rc;

struct TooltipView {
    text: SharedString,
}

impl Render for TooltipView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = active_theme(cx);
        div().pt(px(10.0)).pl(px(6.0)).child(
            div()
                .px(px(10.0))
                .py(px(5.0))
                .rounded(px(8.0))
                .border_1()
                .border_color(t.border_strong.to_hsla())
                .bg(t.tooltip)
                .shadow_md()
                .text_size(px(11.5))
                .text_color(t.tooltip_foreground.to_hsla())
                .whitespace_nowrap()
                .child(self.text.clone()),
        )
    }
}

pub fn text_tooltip(
    text: impl Into<SharedString>,
) -> impl Fn(&mut Window, &mut App) -> AnyView + 'static {
    let text = text.into();
    move |_window, cx| {
        let text = text.clone();
        cx.new(move |_| TooltipView { text }).into()
    }
}

/// Renders the embedded high-resolution Waldo 3D Airlock emblem (`assets/icon.png`).
pub fn render_waldo_logo(side: f32) -> impl IntoElement {
    img(ImageSource::Resource(Resource::Embedded(
        APP_ICON_PATH.into(),
    )))
    .w(px(side))
    .h(px(side))
    .flex_none()
}

pub fn surface_card(t: &Theme, radius: f32, border_color: Color, content: impl IntoElement) -> Div {
    surface_card_inner(t, radius, border_color, false, content)
}

pub fn surface_card_stretch(
    t: &Theme,
    radius: f32,
    border_color: Color,
    content: impl IntoElement,
) -> Div {
    surface_card_inner(t, radius, border_color, true, content)
}

fn surface_card_inner(
    t: &Theme,
    radius: f32,
    border_color: Color,
    stretch_h: bool,
    content: impl IntoElement,
) -> Div {
    let shadow_color = theme_color(
        t,
        Color::hex(0x1a241c).alpha(0.04),
        Color::hex(0x000000).alpha(0.16),
    );
    div()
        .w_full()
        .when(stretch_h, |d| d.h_full())
        .flex()
        .flex_col()
        .bg(t.surface)
        .rounded(px(radius))
        .border_1()
        .border_color(border_color.to_hsla())
        .shadow(vec![BoxShadow {
            color: shadow_color.to_hsla(),
            offset: point(px(0.0), px(2.0)),
            blur_radius: px(10.0),
            spread_radius: px(0.0),
        }])
        .child(content)
}

/// Returns `true` if local card coordinate `(lx, ly)` lies strictly inside a rounded rectangle
/// `[0..w] x [0..h]` with corner radius `rad`, preventing `canvas` strokes from bleeding past rounded corners.
#[inline]
fn point_in_rounded_rect(lx: f32, ly: f32, w: f32, h: f32, rad: f32) -> bool {
    if lx < 0.0 || lx > w || ly < 0.0 || ly > h {
        return false;
    }
    let r = rad.min(w * 0.5).min(h * 0.5).max(0.0);
    if r <= 0.0 {
        return true;
    }
    let dx = if lx < r {
        r - lx
    } else if lx > w - r {
        lx - (w - r)
    } else {
        0.0
    };
    let dy = if ly < r {
        r - ly
    } else if ly > h - r {
        ly - (h - r)
    } else {
        0.0
    };
    dx * dx + dy * dy <= r * r
}

/// Hero surface card with a soft top-right corner halo and delicate 1.25px fading pulse arcs (Scheme C).
///
/// - `glow_time_secs`: `Some(elapsed_secs)` when the gateway is running and the window is focused
///   with motion enabled; `None` renders calm static resting arcs (0% idle wakeups when paused/unfocused).
/// - `active`: reflects whether the gateway is live, subtly softening luminosity when paused.
pub fn render_hero_surface_with_glow(
    t: &Theme,
    glow_time_secs: Option<f32>,
    active: bool,
    radius: f32,
    content: impl IntoElement,
) -> Div {
    let hero_bg = theme_color(t, Color::hex(0xe3ede1), Color::hex(0x1a2626));
    let hero_border = theme_color(t, Color::hex(0xd0dfcd), Color::hex(0x293c3c));
    let shadow_c = theme_color(
        t,
        Color::hex(0x1c2b1f).alpha(0.05),
        Color::hex(0x000000).alpha(0.24),
    );

    let elapsed = glow_time_secs.unwrap_or(0.0);
    let state_mul = if active { 1.0 } else { 0.45 };
    let breath = 0.5 + 0.5 * (elapsed * 1.1).sin();

    // Layer 1: Soft top-right corner halo composed of two concentric diagonal washes
    // (exact rounded-corner clipping via GPUI PaintQuad, matching a smooth radial falloff).
    let halo_outer = theme_color(
        t,
        Color::hex(0x3a8652).alpha((0.060 + 0.022 * breath) * state_mul),
        Color::hex(0x57d6a6).alpha((0.072 + 0.024 * breath) * state_mul),
    );
    let halo_inner = theme_color(
        t,
        Color::hex(0x3a8652).alpha((0.055 + 0.020 * breath) * state_mul),
        Color::hex(0x57d6a6).alpha((0.068 + 0.022 * breath) * state_mul),
    );

    let halo_outer_layer = div()
        .absolute()
        .inset_0()
        .rounded(px(radius))
        .bg(linear_gradient(
            224.0,
            linear_color_stop(halo_outer.to_hsla(), 0.0),
            linear_color_stop(Color::TRANSPARENT.to_hsla(), 0.58),
        ));
    let halo_inner_layer = div()
        .absolute()
        .inset_0()
        .rounded(px(radius))
        .bg(linear_gradient(
            224.0,
            linear_color_stop(halo_inner.to_hsla(), 0.0),
            linear_color_stop(Color::TRANSPARENT.to_hsla(), 0.30),
        ));

    // Layer 2: Two delicate 1.25px pulse arcs expanding from top-right with smooth fade-in/fade-out,
    // clipped strictly to the card's rounded interior so zero stroke pixels bleed past corner arcs.
    let arc_base_color = theme_color(t, Color::hex(0x3a8652), Color::hex(0x57d6a6));
    let arc_peak_alpha = lerp(0.20, 0.24, theme_dark_t(t));
    let is_animating = glow_time_secs.is_some();

    let pulse_arcs_canvas = canvas(
        move |bounds, _window, _cx| bounds,
        move |bounds, _, window, _cx| {
            let bx = f32::from(bounds.origin.x);
            let by = f32::from(bounds.origin.y);
            let bw = f32::from(bounds.size.width);
            let bh = f32::from(bounds.size.height);
            if bw <= 1.0 || bh <= 1.0 {
                return;
            }

            let cx_local = bw - 68.0;
            let cy_local = 26.0;
            let period = 4.6_f32;
            let segments = 96usize;
            let clip_r = (radius - 1.0).max(0.0);

            for i in 0..2usize {
                let p = if is_animating {
                    ((elapsed / period) + (i as f32) * 0.5).rem_euclid(1.0)
                } else {
                    0.28 + (i as f32) * 0.36
                };
                let eased_r = 1.0 - (1.0 - p).powf(2.2);
                let arc_r = 34.0 + eased_r * 155.0;
                let env = (p * PI).sin();
                let alpha = arc_peak_alpha * env * env * state_mul;
                if alpha < 0.004 {
                    continue;
                }

                let mut pb = PathBuilder::stroke(px(1.25));
                let mut pen_down = false;
                let mut has_segments = false;

                for step in 0..=segments {
                    let angle = (step as f32 / segments as f32) * TAU;
                    let lx = cx_local + arc_r * angle.cos();
                    let ly = cy_local + arc_r * angle.sin();
                    if point_in_rounded_rect(lx, ly, bw, bh, clip_r) {
                        let pt = point(px(bx + lx), px(by + ly));
                        if !pen_down {
                            pb.move_to(pt);
                            pen_down = true;
                        } else {
                            pb.line_to(pt);
                            has_segments = true;
                        }
                    } else {
                        pen_down = false;
                    }
                }

                if has_segments {
                    if let Ok(path) = pb.build() {
                        window.paint_path(path, arc_base_color.alpha(alpha).to_hsla());
                    }
                }
            }
        },
    )
    .absolute()
    .inset_0();

    let ambient_glow_layer = div()
        .absolute()
        .inset_0()
        .child(halo_outer_layer)
        .child(halo_inner_layer)
        .child(pulse_arcs_canvas);

    div()
        .relative()
        .w_full()
        .bg(hero_bg)
        .rounded(px(radius))
        .border_1()
        .border_color(hero_border.to_hsla())
        .shadow(vec![BoxShadow {
            color: shadow_c.to_hsla(),
            offset: point(px(0.0), px(3.0)),
            blur_radius: px(14.0),
            spread_radius: px(0.0),
        }])
        .overflow_hidden()
        .child(ambient_glow_layer)
        .child(div().relative().w_full().child(content))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowChromeTone {
    Standard,
    Airlock,
}

/// Unified cross-platform window control trio (Minimize, Maximize/Restore, Close).
pub fn render_window_controls(
    t: &Theme,
    tone: WindowChromeTone,
    lang: Language,
    focused: bool,
    maximized: bool,
    on_close: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Div {
    let tr = lang.tr();
    let (idle_fg, hover_fg, neutral_hover_bg) = match tone {
        WindowChromeTone::Airlock => (
            if focused {
                Color::hex(0xa2b8ab)
            } else {
                Color::hex(0x748a7d)
            },
            Color::hex(0xf0f8f3),
            Color::hex(0xd3ecce).alpha(0.10),
        ),
        WindowChromeTone::Standard => (
            if focused {
                theme_color(t, Color::hex(0x46554a), Color::hex(0xa5b6c0))
            } else {
                theme_color(t, Color::hex(0x7e8b80), Color::hex(0x73838d))
            },
            theme_color(t, Color::hex(0x142219), Color::hex(0xf0f7fb)),
            theme_color(
                t,
                Color::hex(0x0f1a14).alpha(0.075),
                Color::hex(0xffffff).alpha(0.08),
            ),
        ),
    };
    let close_hover_bg = Color::hex(0xe04f54);
    let (max_icon, max_tip) = if maximized {
        (IconName::WinRestore, tr.win_restore)
    } else {
        (IconName::WinMax, tr.win_maximize)
    };

    div()
        .flex()
        .items_center()
        .gap(px(2.0))
        .on_mouse_down(MouseButton::Left, |_, _, cx| {
            cx.stop_propagation();
        })
        .child(single_window_control_btn(
            "waldo-win-min",
            "waldo-grp-min",
            WindowControlArea::Min,
            IconName::WinMin,
            tr.win_minimize,
            idle_fg,
            hover_fg,
            neutral_hover_bg,
            |_, window, _| window.minimize_window(),
        ))
        .child(single_window_control_btn(
            "waldo-win-max",
            "waldo-grp-max",
            WindowControlArea::Max,
            max_icon,
            max_tip,
            idle_fg,
            hover_fg,
            neutral_hover_bg,
            |_, window, _| window.zoom_window(),
        ))
        .child(single_window_control_btn(
            "waldo-win-close",
            "waldo-grp-close",
            WindowControlArea::Close,
            IconName::WinClose,
            tr.win_close,
            idle_fg,
            Color::hex(0xffffff),
            close_hover_bg,
            on_close,
        ))
}

#[allow(clippy::too_many_arguments)]
fn single_window_control_btn(
    id: &'static str,
    group_name: &'static str,
    area: WindowControlArea,
    icon: IconName,
    tooltip_label: &'static str,
    idle_fg: Color,
    hover_fg: Color,
    hover_bg: Color,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let active_bg = hover_bg.mix(Color::hex(0x000000), 0.16);
    div()
        .id(id)
        .group(group_name)
        .w(px(34.0))
        .h(px(28.0))
        .rounded(px(7.0))
        .flex()
        .items_center()
        .justify_center()
        .cursor_pointer()
        .window_control_area(area)
        .tooltip(text_tooltip(tooltip_label))
        .hover(move |s| s.bg(hover_bg))
        .active(move |s| s.bg(active_bg))
        .on_click(on_click)
        .child(
            gpui::svg()
                .path(icon.path())
                .w(px(12.0))
                .h(px(12.0))
                .flex_none()
                .text_color(idle_fg.to_hsla())
                .group_hover(group_name, move |s| s.text_color(hover_fg.to_hsla())),
        )
}

const WINDOW_RESIZE_EDGE_THICKNESS: Pixels = px(5.0);
const WINDOW_RESIZE_CORNER_SIZE: Pixels = px(10.0);

pub fn window_corner_radii_from_state(
    decorations: Decorations,
    maximized: bool,
    fullscreen: bool,
    base_radius: f32,
) -> Corners<Pixels> {
    if maximized || fullscreen || base_radius <= 0.0 {
        return Corners::all(px(0.0));
    }
    let Decorations::Client { tiling } = decorations else {
        return Corners::all(px(0.0));
    };
    Corners {
        top_left: px(if tiling.top || tiling.left {
            0.0
        } else {
            base_radius
        }),
        top_right: px(if tiling.top || tiling.right {
            0.0
        } else {
            base_radius
        }),
        bottom_right: px(if tiling.bottom || tiling.right {
            0.0
        } else {
            base_radius
        }),
        bottom_left: px(if tiling.bottom || tiling.left {
            0.0
        } else {
            base_radius
        }),
    }
}

pub fn window_corner_radii(window: &Window, base_radius: f32) -> Corners<Pixels> {
    window_corner_radii_from_state(
        window.window_decorations(),
        window.is_maximized(),
        window.is_fullscreen(),
        base_radius,
    )
}

pub fn inner_window_corner_radii(window: &Window, base_radius: f32) -> Corners<Pixels> {
    window_corner_radii_from_state(
        window.window_decorations(),
        window.is_maximized(),
        window.is_fullscreen(),
        (base_radius - 1.0).max(0.0),
    )
}

pub fn apply_corners(el: Div, corners: Corners<Pixels>) -> Div {
    el.rounded_tl(corners.top_left)
        .rounded_tr(corners.top_right)
        .rounded_br(corners.bottom_right)
        .rounded_bl(corners.bottom_left)
}

pub fn apply_stateful_corners(el: Stateful<Div>, corners: Corners<Pixels>) -> Stateful<Div> {
    el.rounded_tl(corners.top_left)
        .rounded_tr(corners.top_right)
        .rounded_br(corners.bottom_right)
        .rounded_bl(corners.bottom_left)
}

pub fn active_window_resize_edges(
    decorations: Decorations,
    maximized: bool,
    fullscreen: bool,
) -> Vec<ResizeEdge> {
    if maximized || fullscreen {
        return Vec::new();
    }
    let Decorations::Client { tiling } = decorations else {
        return Vec::new();
    };
    let mut edges = Vec::with_capacity(8);
    if !tiling.top {
        edges.push(ResizeEdge::Top);
    }
    if !tiling.bottom {
        edges.push(ResizeEdge::Bottom);
    }
    if !tiling.left {
        edges.push(ResizeEdge::Left);
    }
    if !tiling.right {
        edges.push(ResizeEdge::Right);
    }
    if !tiling.top && !tiling.left {
        edges.push(ResizeEdge::TopLeft);
    }
    if !tiling.top && !tiling.right {
        edges.push(ResizeEdge::TopRight);
    }
    if !tiling.bottom && !tiling.left {
        edges.push(ResizeEdge::BottomLeft);
    }
    if !tiling.bottom && !tiling.right {
        edges.push(ResizeEdge::BottomRight);
    }
    edges
}

pub fn resize_edge_cursor(edge: ResizeEdge) -> CursorStyle {
    match edge {
        ResizeEdge::Top | ResizeEdge::Bottom => CursorStyle::ResizeUpDown,
        ResizeEdge::Left | ResizeEdge::Right => CursorStyle::ResizeLeftRight,
        ResizeEdge::TopLeft | ResizeEdge::BottomRight => CursorStyle::ResizeUpLeftDownRight,
        ResizeEdge::TopRight | ResizeEdge::BottomLeft => CursorStyle::ResizeUpRightDownLeft,
    }
}

pub fn render_window_resize_handles(window: &Window) -> Vec<AnyElement> {
    active_window_resize_edges(
        window.window_decorations(),
        window.is_maximized(),
        window.is_fullscreen(),
    )
    .into_iter()
    .map(|edge| {
        let base = div()
            .absolute()
            .occlude()
            .cursor(resize_edge_cursor(edge))
            .on_mouse_down(MouseButton::Left, move |_, window, cx| {
                window.start_window_resize(edge);
                cx.stop_propagation();
            });
        let positioned = match edge {
            ResizeEdge::Top => base
                .top_0()
                .left_0()
                .right_0()
                .h(WINDOW_RESIZE_EDGE_THICKNESS),
            ResizeEdge::Bottom => base
                .bottom_0()
                .left_0()
                .right_0()
                .h(WINDOW_RESIZE_EDGE_THICKNESS),
            ResizeEdge::Left => base
                .top_0()
                .bottom_0()
                .left_0()
                .w(WINDOW_RESIZE_EDGE_THICKNESS),
            ResizeEdge::Right => base
                .top_0()
                .bottom_0()
                .right_0()
                .w(WINDOW_RESIZE_EDGE_THICKNESS),
            ResizeEdge::TopLeft => base
                .top_0()
                .left_0()
                .w(WINDOW_RESIZE_CORNER_SIZE)
                .h(WINDOW_RESIZE_CORNER_SIZE),
            ResizeEdge::TopRight => base
                .top_0()
                .right_0()
                .w(WINDOW_RESIZE_CORNER_SIZE)
                .h(WINDOW_RESIZE_CORNER_SIZE),
            ResizeEdge::BottomLeft => base
                .bottom_0()
                .left_0()
                .w(WINDOW_RESIZE_CORNER_SIZE)
                .h(WINDOW_RESIZE_CORNER_SIZE),
            ResizeEdge::BottomRight => base
                .bottom_0()
                .right_0()
                .w(WINDOW_RESIZE_CORNER_SIZE)
                .h(WINDOW_RESIZE_CORNER_SIZE),
        };
        positioned.into_any_element()
    })
    .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonVariant {
    Primary,
    Outline,
    Ghost,
    Danger,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonSize {
    Normal,
    Small,
}

#[allow(clippy::too_many_arguments)]
pub fn waldo_button(
    id: impl Into<ElementId>,
    t: &Theme,
    label: impl Into<SharedString>,
    variant: ButtonVariant,
    size: ButtonSize,
    icon_start: Option<IconName>,
    icon_only: bool,
    disabled: bool,
    tooltip: Option<SharedString>,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    waldo_button_with_spinner(
        id, t, label, variant, size, icon_start, false, icon_only, disabled, tooltip, on_click,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn waldo_button_with_spinner(
    id: impl Into<ElementId>,
    t: &Theme,
    label: impl Into<SharedString>,
    variant: ButtonVariant,
    size: ButtonSize,
    icon_start: Option<IconName>,
    spin_start_icon: bool,
    icon_only: bool,
    disabled: bool,
    tooltip: Option<SharedString>,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let el_id: ElementId = id.into();
    let spin_id = (el_id.clone(), "btn-spin");
    let (h, px_pad, font_size, icon_sz, radius) = match size {
        ButtonSize::Normal => (36.0, 14.0, 13.0, 14.5, 9.0),
        ButtonSize::Small => (30.0, 11.0, 12.0, 13.5, 8.0),
    };
    let (bg, hover_bg, press_bg, border, fg, weight) = match variant {
        ButtonVariant::Primary => (
            t.accent,
            t.accent_hover,
            t.accent_active,
            None,
            t.accent_foreground,
            FontWeight::SEMIBOLD,
        ),
        ButtonVariant::Outline => {
            let base_bg = theme_color(t, Color::hex(0xf6f8f3), Color::hex(0x1b242c));
            let hov = theme_color(t, Color::hex(0xecf0e7), Color::hex(0x232f39));
            let act = theme_color(t, Color::hex(0xe2e8dc), Color::hex(0x2a3844));
            (
                base_bg,
                hov,
                act,
                Some(t.border_strong.mix(t.border, 0.45)),
                t.foreground,
                FontWeight::MEDIUM,
            )
        }
        ButtonVariant::Ghost => {
            let hov = theme_color(
                t,
                Color::hex(0x09090b).alpha(0.055),
                Color::hex(0xffffff).alpha(0.065),
            );
            let act = theme_color(
                t,
                Color::hex(0x09090b).alpha(0.10),
                Color::hex(0xffffff).alpha(0.11),
            );
            (
                Color::TRANSPARENT,
                hov,
                act,
                None,
                t.muted_foreground,
                FontWeight::MEDIUM,
            )
        }
        ButtonVariant::Danger => (
            t.danger,
            t.danger_hover,
            t.danger_active,
            None,
            t.danger_foreground,
            FontWeight::SEMIBOLD,
        ),
    };

    let label_str: SharedString = label.into();
    div()
        .id(el_id)
        .flex_none()
        .when(icon_only, |d| d.w(px(h)))
        .when(!icon_only, |d| d.px(px(px_pad)))
        .h(px(h))
        .gap(px(6.5))
        .rounded(px(radius))
        .bg(bg)
        .when_some(border, |d, bc| d.border_1().border_color(bc.to_hsla()))
        .flex()
        .items_center()
        .justify_center()
        .when(disabled, |d| d.opacity(0.45))
        .when(!disabled, |d| {
            d.cursor_pointer()
                .hover(move |s| s.bg(hover_bg))
                .active(move |s| s.bg(press_bg))
                .on_click(on_click)
        })
        .when_some(tooltip, |d, tip| d.tooltip(text_tooltip(tip)))
        .when_some(icon_start, |d, ic| {
            if spin_start_icon {
                d.child(spinning_icon(spin_id, true, ic.path(), icon_sz, fg))
            } else {
                d.child(svg_icon(ic, icon_sz, fg))
            }
        })
        .when(!icon_only, |d| {
            d.child(
                div()
                    .text_size(px(font_size))
                    .font_weight(weight)
                    .text_color(fg.to_hsla())
                    .whitespace_nowrap()
                    .child(label_str),
            )
        })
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
    let press_bg = if is_dark {
        hover_bg.mix(Color::hex(0x000000), 0.18)
    } else {
        hover_bg.mix(Color::hex(0x000000), 0.10)
    };
    let label: SharedString = label.into();
    div()
        .id(id)
        .flex_none()
        .h(px(height))
        .px(px(px_pad))
        .gap(px(7.0))
        .rounded(px(radius))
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
        .when_some(icon_start, |d, ic| d.child(svg_icon(ic, 14.0, fg)))
        .child(
            div()
                .text_size(px(font_size))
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

pub fn render_inline_link(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    color: Color,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let label: SharedString = label.into();
    div()
        .id(id)
        .px(px(5.0))
        .py(px(2.0))
        .rounded(px(6.0))
        .flex()
        .items_center()
        .cursor_pointer()
        .hover(move |s| s.bg(color.alpha(0.10)))
        .active(move |s| s.bg(color.alpha(0.18)))
        .on_click(on_click)
        .child(
            div()
                .text_size(px(12.5))
                .font_weight(FontWeight::MEDIUM)
                .text_color(color.to_hsla())
                .whitespace_nowrap()
                .child(label),
        )
}

/// Vertical 5-item sidebar navigation track with a gliding active capsule and glowing `3x18px` left emerald bar.
pub fn render_sidebar_nav_track(
    t: &Theme,
    selected_idx: usize,
    items: Vec<AnyElement>,
) -> impl IntoElement {
    let pill_bg = theme_color(t, Color::hex(0xdcead9), Color::hex(0x1b3833));
    let pill_border = theme_color(t, Color::hex(0xb2caaf), Color::hex(0x2e5249));
    let pill_bar = theme_color(t, Color::hex(0x2f5b3b), Color::hex(0x67d5ac));

    sliding_pill_track(
        "waldo-sidebar-nav-slot",
        selected_idx,
        SlidingPillAxis::Vertical,
        Color::TRANSPARENT,
        Color::TRANSPARENT,
        0.0,
        pill_bg,
        pill_border,
        11.0,
        Some(pill_bar),
        0.0,
        4.0,
        items,
    )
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
    let dark_t = theme_dark_t(t);
    let idle_icon = palette_color(dark_t, Color::hex(0x6d7a6e), Color::hex(0x7e909a));
    let active_icon = palette_color(dark_t, Color::hex(0x274f32), Color::hex(0x9ce7cb));
    let idle_text = palette_color(dark_t, Color::hex(0x4e5b50), Color::hex(0x97a7b0));
    let active_text = palette_color(dark_t, Color::hex(0x1c3423), Color::hex(0xeff7f4));
    let hover_bg = palette_color(
        dark_t,
        Color::hex(0x09090b).alpha(0.045),
        Color::hex(0xffffff).alpha(0.045),
    );
    let press_bg = palette_color(
        dark_t,
        Color::hex(0x09090b).alpha(0.075),
        Color::hex(0xffffff).alpha(0.08),
    );
    let on_click = Rc::new(on_click);

    animated_bool(
        (ElementId::from("sidebar_item_t"), id),
        active,
        DURATION_FAST,
        ease_out_cubic,
        move |item_t| {
            let icon_color = palette_color(item_t, idle_icon, active_icon);
            let text_color = palette_color(item_t, idle_text, active_text);
            let on_click = Rc::clone(&on_click);

            div()
                .id(id)
                .w_full()
                .h(px(42.0))
                .pr(px(11.0))
                .rounded(px(11.0))
                .flex()
                .items_center()
                .justify_between()
                .cursor_pointer()
                .hover(move |s| if active { s } else { s.bg(hover_bg) })
                .active(move |s| s.bg(press_bg))
                .on_click(move |ev, win, cx| on_click(ev, win, cx))
                .child(
                    div()
                        .pl(px(4.5))
                        .flex()
                        .items_center()
                        .gap(px(8.5))
                        .min_w_0()
                        // 3x18 left alignment spacer (the physical emerald bar rides inside the gliding capsule underneath at +4.5px)
                        .child(div().w(px(3.0)).h(px(18.0)).flex_none())
                        .child(
                            div()
                                .relative()
                                .left(px(item_t * 1.5))
                                .flex()
                                .items_center()
                                .gap(px(10.0))
                                .min_w_0()
                                .child(svg_icon(icon, 16.0, icon_color))
                                .child(
                                    div()
                                        .text_size(px(13.5))
                                        .font_weight(if active {
                                            FontWeight::SEMIBOLD
                                        } else {
                                            FontWeight::MEDIUM
                                        })
                                        .text_color(text_color.to_hsla())
                                        .truncate()
                                        .child(label),
                                ),
                        ),
                )
                .when_some(badge, |row, count| {
                    row.child(
                        div()
                            .min_w(px(21.0))
                            .h(px(20.0))
                            .px(px(6.0))
                            .rounded(px(6.0))
                            .bg(Color::hex(0xd99b3e))
                            .flex()
                            .items_center()
                            .justify_center()
                            .font_family("monospace")
                            .text_size(px(11.0))
                            .font_weight(FontWeight::BOLD)
                            .text_color(Color::hex(0x1a1308).to_hsla())
                            .child(format!("{count}")),
                    )
                })
                .into_any_element()
        },
    )
    .into_any_element()
}

/// Full-width equal-column segmented track with a gliding active selection capsule.
pub fn render_sliding_pill_group<Id: Into<ElementId>>(
    t: &Theme,
    id: Id,
    active_idx: usize,
    items: Vec<AnyElement>,
) -> impl IntoElement + use<Id> {
    let track_bg = theme_color(t, Color::hex(0xecefe7), Color::hex(0x141b21));
    let track_border = theme_color(t, Color::hex(0xd6ddd1), Color::hex(0x253039));
    let active_bg = theme_color(t, Color::hex(0xdcead9), Color::hex(0x263d35));
    let active_border = theme_color(t, Color::hex(0xb0c9ad), Color::hex(0x36564b));

    sliding_pill_track(
        id,
        active_idx,
        SlidingPillAxis::Horizontal,
        track_bg,
        track_border,
        10.0,
        active_bg,
        active_border,
        7.0,
        None,
        4.0,
        4.0,
        items,
    )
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
    let hover_bg = theme_color(
        t,
        Color::hex(0x09090b).alpha(0.04),
        Color::hex(0xffffff).alpha(0.045),
    );
    let press_bg = theme_color(
        t,
        Color::hex(0x09090b).alpha(0.075),
        Color::hex(0xffffff).alpha(0.085),
    );
    let muted_fg = t.muted_foreground;
    let active_fg = t.foreground;
    let warn_c = t.warning;
    let on_click = Rc::new(on_click);

    div()
        .flex_1()
        .min_w_0()
        .child(animated_bool(
            (ElementId::from("pill_item_t"), id),
            active,
            DURATION_FAST,
            ease_out_cubic,
            move |item_t| {
                let text_color = palette_color(item_t, muted_fg, active_fg);
                let on_click = Rc::clone(&on_click);

                div()
                    .id(id)
                    .w_full()
                    .px(px(px_pad))
                    .py(px(py_pad))
                    .gap(px(6.0))
                    .rounded(px(7.0))
                    .flex()
                    .items_center()
                    .justify_center()
                    .cursor_pointer()
                    .hover(move |s| if active { s } else { s.bg(hover_bg) })
                    .active(move |s| s.bg(press_bg))
                    .on_click(move |ev, win, cx| on_click(ev, win, cx))
                    .child(
                        div()
                            .text_size(px(font_size))
                            .font_weight(if active {
                                FontWeight::SEMIBOLD
                            } else {
                                FontWeight::NORMAL
                            })
                            .text_color(text_color.to_hsla())
                            .whitespace_nowrap()
                            .child(label),
                    )
                    .when_some(badge, |row, count| {
                        row.child(
                            div()
                                .px(px(6.0))
                                .py(px(1.0))
                                .rounded(px(6.0))
                                .bg(warn_c)
                                .font_family("monospace")
                                .text_size(px(11.0))
                                .font_weight(FontWeight::BOLD)
                                .text_color(Color::hex(0x1a1308).to_hsla())
                                .child(format!("{count}")),
                        )
                    })
                    .into_any_element()
            },
        ))
        .into_any_element()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToggleBadgeTone {
    Emerald,
    Amber,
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
    let dark_t = theme_dark_t(t);
    let idle_bg = palette_color(dark_t, Color::hex(0xf4f6f0), Color::hex(0x141c22));
    let active_bg = palette_color(dark_t, Color::hex(0xeef5ec), Color::hex(0x162622));
    let idle_border = palette_color(dark_t, Color::hex(0xdce2d6), t.border);
    let active_border = palette_color(dark_t, Color::hex(0x9fbe9f), Color::hex(0x33594c));
    let hover_bg = palette_color(
        dark_t,
        Color::hex(0x09090b).alpha(0.028),
        Color::hex(0xffffff).alpha(0.03),
    );
    let press_bg = palette_color(
        dark_t,
        Color::hex(0x09090b).alpha(0.055),
        Color::hex(0xffffff).alpha(0.055),
    );
    let off_track = palette_color(dark_t, Color::hex(0xc5cec1), Color::hex(0x32404a));
    let accent = t.accent;
    let accent_fg = t.accent_foreground;
    let fg = t.foreground;
    let muted_fg = t.muted_foreground;
    let on_toggle = Rc::new(on_toggle);
    let has_expanded = expanded_body.is_some();
    let expanded_cell = Rc::new(std::cell::RefCell::new(expanded_body));

    animated_spring(
        (ElementId::from("toggle_card_spring"), id),
        is_on,
        move |on_t| {
            let blend_t = on_t.clamp(0.0, 1.0);
            let card_bg = palette_color(blend_t, idle_bg, active_bg);
            let card_border = palette_color(blend_t, idle_border, active_border);
            let switch_track = palette_color(blend_t, off_track, accent);
            let switch_thumb = palette_color(blend_t, Color::hex(0xffffff), accent_fg);
            let thumb_x = (3.0 + on_t * 18.0).clamp(1.8, 22.2);
            let on_toggle = Rc::clone(&on_toggle);
            let expanded_el = expanded_cell.borrow_mut().take();
            let header_round_bottom = !has_expanded || (!is_on && blend_t <= 0.01);

            div()
                .w_full()
                .rounded(px(12.0))
                .bg(card_bg)
                .border_1()
                .border_color(card_border.to_hsla())
                .flex()
                .flex_col()
                .child(
                    div()
                        .id(id)
                        .w_full()
                        .px(px(15.0))
                        .py(px(13.0))
                        .gap(px(14.0))
                        .rounded_t(px(11.0))
                        .when(header_round_bottom, |d| d.rounded_b(px(11.0)))
                        .flex()
                        .items_center()
                        .justify_between()
                        .cursor_pointer()
                        .hover(move |s| s.bg(hover_bg))
                        .active(move |s| s.bg(press_bg))
                        .on_click(move |ev, win, cx| on_toggle(ev, win, cx))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .flex_col()
                                .gap(px(4.0))
                                .child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap(px(8.0))
                                        .flex_wrap()
                                        .child(
                                            div()
                                                .text_size(px(13.0))
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_color(fg.to_hsla())
                                                .child(title),
                                        )
                                        .when_some(badge, |row, (badge_text, tone)| {
                                            let (b_bg, b_fg) = match tone {
                                                ToggleBadgeTone::Emerald => (
                                                    palette_color(
                                                        dark_t,
                                                        Color::hex(0xdcead9),
                                                        Color::hex(0x1d372f),
                                                    ),
                                                    palette_color(
                                                        dark_t,
                                                        Color::hex(0x285634),
                                                        Color::hex(0x82dfbc),
                                                    ),
                                                ),
                                                ToggleBadgeTone::Amber => (
                                                    palette_color(
                                                        dark_t,
                                                        Color::hex(0xf4e4c9),
                                                        Color::hex(0x352819),
                                                    ),
                                                    palette_color(
                                                        dark_t,
                                                        Color::hex(0x8c5615),
                                                        Color::hex(0xe8ab52),
                                                    ),
                                                ),
                                            };
                                            row.child(
                                                div()
                                                    .px(px(7.0))
                                                    .py(px(2.0))
                                                    .rounded(px(5.0))
                                                    .bg(b_bg)
                                                    .text_size(px(10.5))
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(b_fg.to_hsla())
                                                    .child(badge_text),
                                            )
                                        }),
                                )
                                .child(
                                    div()
                                        .text_size(px(12.0))
                                        .line_height(px(18.0))
                                        .text_color(muted_fg.to_hsla())
                                        .child(description),
                                ),
                        )
                        .child(
                            div()
                                .flex_none()
                                .relative()
                                .w(px(40.0))
                                .h(px(22.0))
                                .rounded(px(11.0))
                                .bg(switch_track)
                                .child(
                                    div()
                                        .absolute()
                                        .top(px(3.0))
                                        .left(px(thumb_x))
                                        .w(px(16.0))
                                        .h(px(16.0))
                                        .rounded(px(8.0))
                                        .bg(switch_thumb),
                                ),
                        ),
                )
                .when_some(expanded_el, |card, body| {
                    card.child(animated_collapse(
                        (ElementId::from("toggle_card_drawer"), id),
                        is_on,
                        0.18,
                        div()
                            .w_full()
                            .flex()
                            .flex_col()
                            .child(
                                div().w_full().px(px(15.0)).child(
                                    div()
                                        .w_full()
                                        .h(px(1.0))
                                        .bg(card_border.alpha(0.65)),
                                ),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .px(px(15.0))
                                    .pt(px(11.0))
                                    .pb(px(13.0))
                                    .gap(px(6.0))
                                    .flex()
                                    .flex_col()
                                    .child(body),
                            ),
                    ))
                })
                .into_any_element()
        },
    )
}

/// Vertical radio option card for Compact Security Permissions (`安全权限` in Design Sheet 01-Left).
pub fn render_permission_radio_card(
    t: &Theme,
    id: &'static str,
    title: &'static str,
    subtitle: &'static str,
    selected: bool,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let dark_t = theme_dark_t(t);
    let idle_bg = palette_color(dark_t, Color::hex(0xfdfdfa), Color::hex(0x172025));
    let sel_bg = palette_color(dark_t, Color::hex(0xeef5ea), Color::hex(0x1b3229));
    let idle_hover = palette_color(dark_t, Color::hex(0xf6f8f3), Color::hex(0x1d272e));
    let sel_hover = palette_color(dark_t, Color::hex(0xe7f0e2), Color::hex(0x203b30));
    let idle_border = palette_color(dark_t, Color::hex(0xe6e9e0), t.border);
    let sel_border = palette_color(dark_t, Color::hex(0x94b595), Color::hex(0x3f6f5b));
    let sel_title = palette_color(dark_t, Color::hex(0x264e31), Color::hex(0x88e4c1));
    let idle_ring = palette_color(dark_t, Color::hex(0xb9c2b8), Color::hex(0x52646e));
    let sel_ring = palette_color(dark_t, Color::hex(0x325e3f), Color::hex(0x6ed7b0));
    let fg = t.foreground;
    let muted_fg = t.muted_foreground;
    let on_click = Rc::new(on_click);

    animated_spring((ElementId::from("perm_radio_spring"), id), selected, move |sel_t| {
        let blend_t = sel_t.clamp(0.0, 1.0);
        let bg = palette_color(blend_t, idle_bg, sel_bg);
        let hover_bg = palette_color(blend_t, idle_hover, sel_hover);
        let press_bg = hover_bg.mix(Color::hex(0x000000), lerp(0.06, 0.14, dark_t));
        let border_c = palette_color(blend_t, idle_border, sel_border);
        let title_c = palette_color(blend_t, fg, sel_title);
        let ring_c = palette_color(blend_t, idle_ring, sel_ring);
        let dot_d = (8.0 * sel_t).clamp(0.0, 9.6);
        let on_click = Rc::clone(&on_click);

        div()
            .id(id)
            .w_full()
            .px(px(16.0))
            .py(px(14.0))
            .gap(px(13.0))
            .rounded(px(15.0))
            .bg(bg)
            .border(px(lerp(1.0, 1.5, blend_t)))
            .border_color(border_c.to_hsla())
            .flex()
            .items_center()
            .cursor_pointer()
            .hover(move |s| s.bg(hover_bg))
            .active(move |s| s.bg(press_bg))
            .on_click(move |ev, win, cx| on_click(ev, win, cx))
            .child(
                div()
                    .flex_none()
                    .w(px(18.0))
                    .h(px(18.0))
                    .rounded_full()
                    .border(px(lerp(1.5, 1.8, blend_t)))
                    .border_color(ring_c.to_hsla())
                    .flex()
                    .items_center()
                    .justify_center()
                    .when(sel_t > 0.02, |ring| {
                        ring.child(
                            div()
                                .w(px(dot_d))
                                .h(px(dot_d))
                                .rounded_full()
                                .bg(ring_c.alpha(blend_t)),
                        )
                    }),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(px(3.0))
                    .child(
                        div()
                            .text_size(px(13.5))
                            .font_weight(FontWeight::BOLD)
                            .text_color(title_c.to_hsla())
                            .child(title),
                    )
                    .child(
                        div()
                            .text_size(px(12.0))
                            .text_color(muted_fg.to_hsla())
                            .child(subtitle),
                    ),
            )
            .into_any_element()
    })
}

pub fn render_access_toggle_chip(
    t: &Theme,
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    enabled: bool,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let (chip_bg, chip_border, chip_fg) = if enabled {
        (
            theme_color(t, Color::hex(0xdcead9), Color::hex(0x1d3830)),
            theme_color(t, Color::hex(0xaac5a8), Color::hex(0x335a4e)),
            theme_color(t, Color::hex(0x234e2e), Color::hex(0x88e4c1)),
        )
    } else {
        (
            theme_color(t, Color::hex(0xeff1ec), Color::hex(0x182128)),
            t.border,
            t.muted_foreground,
        )
    };
    let hover_bg = chip_bg.mix(t.foreground, 0.06);
    let press_bg = chip_bg.mix(t.foreground, 0.12);
    let label: SharedString = label.into();

    div()
        .id(id)
        .px(px(8.0))
        .py(px(3.0))
        .gap(px(4.0))
        .rounded(px(7.0))
        .bg(chip_bg)
        .border_1()
        .border_color(chip_border.to_hsla())
        .flex()
        .items_center()
        .cursor_pointer()
        .hover(move |s| s.bg(hover_bg))
        .active(move |s| s.bg(press_bg))
        .on_click(on_click)
        .when(enabled, |d| d.child(svg_icon(IconName::Check, 11.0, chip_fg)))
        .child(
            div()
                .text_size(px(11.5))
                .font_weight(FontWeight::MEDIUM)
                .text_color(chip_fg.to_hsla())
                .whitespace_nowrap()
                .child(label),
        )
}

pub fn render_status_dot(color: Color, pulse: Option<f32>, breathing_halo: bool) -> AnyElement {
    if breathing_halo {
        let halo_alpha = pulse.map(|b| lerp(0.11, 0.28, b)).unwrap_or(0.18);
        let halo_d = pulse.map(|b| lerp(9.6, 13.6, b)).unwrap_or(11.6);
        let core_alpha = pulse.map(|b| lerp(0.84, 1.0, b)).unwrap_or(1.0);
        div()
            .flex_none()
            .relative()
            .w(px(14.0))
            .h(px(14.0))
            .flex()
            .items_center()
            .justify_center()
            .child(
                div()
                    .absolute()
                    .w(px(halo_d))
                    .h(px(halo_d))
                    .rounded_full()
                    .bg(color.alpha(halo_alpha)),
            )
            .child(
                div()
                    .w(px(7.4))
                    .h(px(7.4))
                    .rounded_full()
                    .bg(color.alpha(core_alpha)),
            )
            .into_any_element()
    } else {
        div()
            .flex_none()
            .w(px(8.0))
            .h(px(8.0))
            .rounded_full()
            .bg(color)
            .into_any_element()
    }
}

pub fn render_progress_bar(track_bg: Color, bar_fg: Color, ratio: f32) -> impl IntoElement {
    let ratio = ratio.clamp(0.0, 1.0);
    canvas(
        move |bounds, _window, _cx| bounds,
        move |bounds, _, window, _cx| {
            let w = f32::from(bounds.size.width);
            let h = f32::from(bounds.size.height);
            if w <= 0.0 || h <= 0.0 {
                return;
            }
            let r = px(h * 0.5);
            window.paint_quad(gpui::fill(bounds, track_bg.to_hsla()).corner_radii(gpui::Corners::all(r)));
            let fill_w = (w * ratio).max(if ratio > 0.0 { h } else { 0.0 }).min(w);
            if fill_w > 0.0 {
                let fill_bounds = gpui::Bounds::new(bounds.origin, size(px(fill_w), px(h)));
                window.paint_quad(
                    gpui::fill(fill_bounds, bar_fg.to_hsla()).corner_radii(gpui::Corners::all(r)),
                );
            }
        },
    )
    .w_full()
    .h(px(7.0))
}

pub fn render_animated_progress_bar(
    id: impl Into<ElementId>,
    track_bg: Color,
    bar_fg: Color,
    ratio: f32,
) -> impl IntoElement {
    let target = ratio.clamp(0.0, 1.0);
    animated_float(id, target, 0.18, ease_out_cubic, move |anim_r| {
        render_progress_bar(track_bg, bar_fg, anim_r).into_any_element()
    })
}

/// Centered modal overlay (`512px` width) clipped cleanly inside the rounded main window frame.
#[allow(clippy::too_many_arguments)]
pub fn render_modal_overlay(
    t: &Theme,
    id: &'static str,
    title: impl Into<SharedString>,
    body: impl IntoElement,
    progress: f32,
    interactive: bool,
    scrim_corners: Corners<Pixels>,
    on_close: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let title: SharedString = title.into();
    let p = progress.clamp(0.0, 1.0);
    let on_close = Rc::new(on_close);
    let on_close_backdrop = Rc::clone(&on_close);
    let on_close_btn = Rc::clone(&on_close);
    let close_hover = theme_color(
        t,
        Color::hex(0x09090b).alpha(0.06),
        Color::hex(0xffffff).alpha(0.08),
    );
    let scrim_c = t.scrim.alpha(t.scrim.a * p);

    apply_stateful_corners(
        div().id((ElementId::from(id), "scrim")),
        scrim_corners,
    )
    .absolute()
    .inset_0()
    .p(px(20.0))
    .bg(scrim_c)
    .when(interactive, |d| {
        d.occlude()
            .on_click(move |ev, win, cx| on_close_backdrop(ev, win, cx))
    })
    .flex()
    .items_center()
    .justify_center()
    .child(
        div()
            .id(id)
            .relative()
            .top(px((1.0 - p) * 8.0))
            .opacity(p)
            .w(px(512.0))
            .max_w_full()
            .px(px(22.0))
            .py(px(18.0))
            .gap(px(14.0))
            .rounded(px(15.0))
            .bg(t.surface)
            .border_1()
            .border_color(t.border_strong.to_hsla())
            .shadow_xl()
            .flex()
            .flex_col()
            .when(interactive, |d| {
                d.on_mouse_down(MouseButton::Left, |_, _, cx| {
                    cx.stop_propagation();
                })
                .on_click(|_, _, cx| {
                    cx.stop_propagation();
                })
            })
            .child(
                div()
                    .w_full()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(12.0))
                    .child(
                        div()
                            .text_size(px(16.0))
                            .font_weight(FontWeight::BOLD)
                            .text_color(t.foreground.to_hsla())
                            .truncate()
                            .child(title),
                    )
                    .child(
                        div()
                            .id((ElementId::from(id), "close-x"))
                            .w(px(28.0))
                            .h(px(28.0))
                            .rounded(px(7.0))
                            .flex()
                            .items_center()
                            .justify_center()
                            .cursor_pointer()
                            .hover(move |s| s.bg(close_hover))
                            .on_click(move |ev, win, cx| on_close_btn(ev, win, cx))
                            .child(svg_icon(IconName::X, 14.5, t.muted_foreground)),
                    ),
            )
            .child(body),
    )
}

/// Centered danger/confirmation alert dialog (`440px` width).
#[allow(clippy::too_many_arguments)]
pub fn render_alert_dialog_overlay(
    t: &Theme,
    id: &'static str,
    title: impl Into<SharedString>,
    description: impl Into<SharedString>,
    cancel_label: impl Into<SharedString>,
    confirm_label: impl Into<SharedString>,
    danger: bool,
    progress: f32,
    interactive: bool,
    scrim_corners: Corners<Pixels>,
    on_cancel: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
    on_confirm: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> impl IntoElement {
    let title: SharedString = title.into();
    let description: SharedString = description.into();
    let p = progress.clamp(0.0, 1.0);
    let on_cancel = Rc::new(on_cancel);
    let on_cancel_backdrop = Rc::clone(&on_cancel);
    let on_cancel_btn = Rc::clone(&on_cancel);
    let scrim_c = t.scrim.alpha(t.scrim.a * p);

    apply_stateful_corners(
        div().id((ElementId::from(id), "scrim")),
        scrim_corners,
    )
    .absolute()
    .inset_0()
    .p(px(20.0))
    .bg(scrim_c)
    .when(interactive, |d| {
        d.occlude()
            .on_click(move |ev, win, cx| on_cancel_backdrop(ev, win, cx))
    })
    .flex()
    .items_center()
    .justify_center()
    .child(
        div()
            .id(id)
            .relative()
            .top(px((1.0 - p) * 8.0))
            .opacity(p)
            .w(px(440.0))
            .max_w_full()
            .p(px(22.0))
            .gap(px(14.0))
            .rounded(px(15.0))
            .bg(t.surface)
            .border_1()
            .border_color(t.border_strong.to_hsla())
            .shadow_xl()
            .flex()
            .flex_col()
            .when(interactive, |d| {
                d.on_mouse_down(MouseButton::Left, |_, _, cx| {
                    cx.stop_propagation();
                })
                .on_click(|_, _, cx| {
                    cx.stop_propagation();
                })
            })
            .child(
                div()
                    .text_size(px(16.0))
                    .font_weight(FontWeight::BOLD)
                    .text_color(t.foreground.to_hsla())
                    .child(title),
            )
            .child(
                div()
                    .text_size(px(13.0))
                    .line_height(px(19.0))
                    .text_color(t.muted_foreground.to_hsla())
                    .child(description),
            )
            .child(
                div()
                    .w_full()
                    .pt(px(4.0))
                    .flex()
                    .justify_end()
                    .gap(px(8.0))
                    .child(waldo_button(
                        (ElementId::from(id), "cancel"),
                        t,
                        cancel_label,
                        ButtonVariant::Outline,
                        ButtonSize::Normal,
                        None,
                        false,
                        false,
                        None,
                        move |ev, win, cx| on_cancel_btn(ev, win, cx),
                    ))
                    .child(waldo_button(
                        (ElementId::from(id), "confirm"),
                        t,
                        confirm_label,
                        if danger {
                            ButtonVariant::Danger
                        } else {
                            ButtonVariant::Primary
                        },
                        ButtonSize::Normal,
                        None,
                        false,
                        false,
                        None,
                        on_confirm,
                    )),
            ),
    )
}

/// Top floating toast notification anchored at `top: 52px` (`set_toast_insets(top: 52.0)` parity).
pub fn render_toast_overlay(t: &Theme, message: &str, alpha: f32) -> impl IntoElement {
    let alpha = alpha.clamp(0.0, 1.0);
    let toast_bg = theme_color(t, Color::hex(0x212d24), Color::hex(0x1f2b34));
    let toast_border = theme_color(t, Color::hex(0x35483a), Color::hex(0x344653));
    let toast_fg = Color::hex(0xf2f7f4);
    let dot_c = Color::hex(0x6ed7b0);

    div()
        .absolute()
        .top(px(52.0 - (1.0 - alpha) * 8.0))
        .left_0()
        .right_0()
        .flex()
        .justify_center()
        .opacity(alpha)
        .child(
            div()
                .max_w(px(520.0))
                .px(px(14.0))
                .py(px(9.0))
                .gap(px(9.0))
                .rounded(px(10.0))
                .bg(toast_bg)
                .border_1()
                .border_color(toast_border.to_hsla())
                .shadow_lg()
                .flex()
                .items_center()
                .child(
                    div()
                        .w(px(7.0))
                        .h(px(7.0))
                        .flex_none()
                        .rounded_full()
                        .bg(dot_c),
                )
                .child(
                    div()
                        .text_size(px(12.5))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(toast_fg.to_hsla())
                        .child(message.to_string()),
                ),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui::Tiling;

    #[test]
    fn frameless_client_resize_edges_respect_maximized_and_tiling_states() {
        assert!(active_window_resize_edges(Decorations::Server, false, false).is_empty());
        let client = Decorations::Client {
            tiling: Tiling::default(),
        };
        assert_eq!(active_window_resize_edges(client, false, false).len(), 8);
        assert!(active_window_resize_edges(client, true, false).is_empty());
        assert!(active_window_resize_edges(client, false, true).is_empty());

        let left_tiled = Decorations::Client {
            tiling: Tiling {
                top: true,
                bottom: true,
                left: true,
                right: false,
            },
        };
        assert_eq!(
            active_window_resize_edges(left_tiled, false, false),
            vec![ResizeEdge::Right]
        );

        let floating_corners = window_corner_radii_from_state(client, false, false, 14.0);
        assert_eq!(floating_corners, Corners::all(px(14.0)));
        assert_eq!(
            window_corner_radii_from_state(client, true, false, 14.0),
            Corners::all(px(0.0))
        );
        assert_eq!(
            window_corner_radii_from_state(Decorations::Server, false, false, 14.0),
            Corners::all(px(0.0))
        );
        let tiled_corners = window_corner_radii_from_state(left_tiled, false, false, 14.0);
        assert_eq!(tiled_corners.top_left, px(0.0));
        assert_eq!(tiled_corners.bottom_left, px(0.0));
        assert_eq!(tiled_corners.top_right, px(0.0));
        assert_eq!(tiled_corners.bottom_right, px(0.0));

        let left_only_tiled = Decorations::Client {
            tiling: Tiling {
                top: false,
                bottom: false,
                left: true,
                right: false,
            },
        };
        let half_corners = window_corner_radii_from_state(left_only_tiled, false, false, 13.0);
        assert_eq!(half_corners.top_left, px(0.0));
        assert_eq!(half_corners.bottom_left, px(0.0));
        assert_eq!(half_corners.top_right, px(13.0));
        assert_eq!(half_corners.bottom_right, px(13.0));
    }
}
