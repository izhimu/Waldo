//! Unified motion design tokens, precision easing curves, RGBA palette blending,
//! and interruptible GPUI transition choreographers for Waldo's desktop interface.
//!
//! Aligned with the sister-series Quaker motion specification:
//! - Micro (`100ms`): tactile button presses, window controls, inline links
//! - Fast (`160ms`): hover highlights, copy confirmation morph, quick toggles
//! - Glide (`200ms`): sliding sidebar selection capsule & segmented pill tracks
//! - Standard (`220ms`): directional tab switches, guardrail checklists, banners
//! - Theme (`240ms`): full-window Light <-> Dark RGBA palette crossfade
//! - Airlock (`280ms`): OAuth Pairing Airlock security curtain & staggered code digits
//! - Ambient Pulse (`2200ms`): focused-only breathing live gateway beacon & radar wave (0% idle wakeup when unfocused)

use gpui::{
    AlignItems, AnyElement, App, Background, BorderStyle, Bounds, ContentMask, Corners, Display,
    Edges, Element, ElementId, Fill, FlexDirection, Global, GlobalElementId, Hsla,
    InspectorElementId, IntoElement, LayoutId, Overflow, Pixels, Rgba, Style, Transformation,
    Window, div, point, prelude::*, px, quad, radians, size, svg,
};
use std::cell::Cell;
use std::f32::consts::{PI, TAU};
use std::rc::Rc;
use std::time::{Duration, Instant};

pub const DURATION_MICRO: f32 = 0.10;
pub const DURATION_FAST: f32 = 0.16;
pub const DURATION_GLIDE: f32 = 0.20;
pub const DURATION_STANDARD: f32 = 0.22;
pub const DURATION_THEME: f32 = 0.24;
pub const DURATION_AIRLOCK: f32 = 0.28;
pub const DURATION_SPIN: f32 = 0.90;

pub const PULSE_PERIOD_SECS: f32 = 2.20;
pub const PULSE_FRAME_INTERVAL: Duration = Duration::from_millis(33);
pub const COPY_FEEDBACK_HOLD: Duration = Duration::from_millis(1600);

/// Straight-alpha sRGB color token with zero-drift linear channel mixing and direct GPUI conversions.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Color {
    pub r: f32,
    pub g: f32,
    pub b: f32,
    pub a: f32,
}

impl Color {
    pub const TRANSPARENT: Self = Self {
        r: 0.0,
        g: 0.0,
        b: 0.0,
        a: 0.0,
    };

    #[inline]
    pub const fn hex(rgb: u32) -> Self {
        Self {
            r: ((rgb >> 16) & 0xff) as f32 / 255.0,
            g: ((rgb >> 8) & 0xff) as f32 / 255.0,
            b: (rgb & 0xff) as f32 / 255.0,
            a: 1.0,
        }
    }

    #[inline]
    pub const fn rgba_f32(r: f32, g: f32, b: f32, a: f32) -> Self {
        Self { r, g, b, a }
    }

    #[inline]
    pub const fn alpha(self, a: f32) -> Self {
        Self {
            r: self.r,
            g: self.g,
            b: self.b,
            a: a.clamp(0.0, 1.0),
        }
    }

    #[inline]
    pub fn mix(self, other: Self, t: f32) -> Self {
        let t = t.clamp(0.0, 1.0);
        if t <= 0.0 {
            return self;
        }
        if t >= 1.0 {
            return other;
        }
        Self {
            r: self.r + (other.r - self.r) * t,
            g: self.g + (other.g - self.g) * t,
            b: self.b + (other.b - self.b) * t,
            a: self.a + (other.a - self.a) * t,
        }
    }

    #[inline]
    pub fn to_hsla(self) -> Hsla {
        Hsla::from(Rgba {
            r: self.r.clamp(0.0, 1.0),
            g: self.g.clamp(0.0, 1.0),
            b: self.b.clamp(0.0, 1.0),
            a: self.a.clamp(0.0, 1.0),
        })
    }
}

impl From<Color> for Hsla {
    #[inline]
    fn from(c: Color) -> Self {
        c.to_hsla()
    }
}

impl From<Color> for Rgba {
    #[inline]
    fn from(c: Color) -> Self {
        Rgba {
            r: c.r.clamp(0.0, 1.0),
            g: c.g.clamp(0.0, 1.0),
            b: c.b.clamp(0.0, 1.0),
            a: c.a.clamp(0.0, 1.0),
        }
    }
}

impl From<Color> for Background {
    #[inline]
    fn from(c: Color) -> Self {
        c.to_hsla().into()
    }
}

impl From<Color> for Fill {
    #[inline]
    fn from(c: Color) -> Self {
        c.to_hsla().into()
    }
}

/// Waldo's unified semantic design tokens for Light and Dark modes (with continuous crossfade support).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Theme {
    pub background: Color,
    pub foreground: Color,
    pub surface: Color,
    pub muted: Color,
    pub muted_foreground: Color,
    pub border: Color,
    pub border_strong: Color,
    pub accent: Color,
    pub accent_hover: Color,
    pub accent_active: Color,
    pub accent_foreground: Color,
    pub secondary: Color,
    pub secondary_foreground: Color,
    pub danger: Color,
    pub danger_hover: Color,
    pub danger_active: Color,
    pub danger_foreground: Color,
    pub success: Color,
    pub success_foreground: Color,
    pub warning: Color,
    pub warning_foreground: Color,
    pub ring: Color,
    pub shadow: Color,
    pub scrim: Color,
    pub tooltip: Color,
    pub tooltip_foreground: Color,
    pub selection: Color,
    pub radius_sm: f32,
    pub radius: f32,
    pub radius_lg: f32,
    pub motion: f32,
}

impl Theme {
    pub fn dark() -> Self {
        Self {
            background: Color::hex(0x171f24),
            surface: Color::hex(0x1a2228),
            muted: Color::hex(0x212b33),
            foreground: Color::hex(0xecf2f4),
            muted_foreground: Color::hex(0x7e909a),
            border: Color::hex(0x26313a),
            border_strong: Color::hex(0x34434e),
            accent: Color::hex(0x78ddb9),
            accent_hover: Color::hex(0x8ee5c6),
            accent_active: Color::hex(0x61cba6),
            accent_foreground: Color::hex(0x0b281e),
            secondary: Color::hex(0x202a32),
            secondary_foreground: Color::hex(0xcbd7dd),
            success: Color::hex(0x57d6a6),
            success_foreground: Color::hex(0x0b281e),
            warning: Color::hex(0xe8a64b),
            warning_foreground: Color::hex(0x2d2010),
            danger: Color::hex(0xef6b6b),
            danger_hover: Color::hex(0xdc5252),
            danger_active: Color::hex(0xb93c3c),
            danger_foreground: Color::hex(0xffffff),
            ring: Color::hex(0x78ddb9).alpha(0.36),
            shadow: Color::hex(0x000000).alpha(0.22),
            scrim: Color::hex(0x000000).alpha(0.66),
            tooltip: Color::hex(0x202a32),
            tooltip_foreground: Color::hex(0xecf2f4),
            selection: Color::hex(0x78ddb9).alpha(0.26),
            radius_sm: 7.0,
            radius: 9.0,
            radius_lg: 15.0,
            motion: default_theme_motion(),
        }
    }

    pub fn light() -> Self {
        Self {
            background: Color::hex(0xf6f7f2),
            surface: Color::hex(0xfdfdfa),
            muted: Color::hex(0xecefe7),
            foreground: Color::hex(0x1e2821),
            muted_foreground: Color::hex(0x727f73),
            border: Color::hex(0xe2e6dd),
            border_strong: Color::hex(0xc9d2c4),
            accent: Color::hex(0x2f583b),
            accent_hover: Color::hex(0x3b6b49),
            accent_active: Color::hex(0x24462e),
            accent_foreground: Color::hex(0xf5faf4),
            secondary: Color::hex(0xe7ece3),
            secondary_foreground: Color::hex(0x2c5236),
            success: Color::hex(0x4e8a58),
            success_foreground: Color::hex(0xffffff),
            warning: Color::hex(0xb87d3b),
            warning_foreground: Color::hex(0xffffff),
            danger: Color::hex(0xc94f4f),
            danger_hover: Color::hex(0xb91c1c),
            danger_active: Color::hex(0x991b1b),
            danger_foreground: Color::hex(0xffffff),
            ring: Color::hex(0x2f583b).alpha(0.24),
            shadow: Color::hex(0x1a241c).alpha(0.06),
            scrim: Color::hex(0x131c18).alpha(0.42),
            tooltip: Color::hex(0xfdfdfa),
            tooltip_foreground: Color::hex(0x1e2821),
            selection: Color::hex(0x2f583b).alpha(0.20),
            radius_sm: 7.0,
            radius: 9.0,
            radius_lg: 15.0,
            motion: default_theme_motion(),
        }
    }

    #[inline]
    pub fn is_dark(&self) -> bool {
        theme_dark_t(self) >= 0.5
    }
}

/// GPUI global storing the active interpolated `Theme` for child entities like `TextInput` & tooltips.
#[derive(Clone, Copy, Debug)]
pub struct ActiveWaldoTheme(pub Theme);

impl Global for ActiveWaldoTheme {}

#[inline]
pub fn active_theme(cx: &App) -> Theme {
    cx.try_global::<ActiveWaldoTheme>()
        .map(|g| g.0)
        .unwrap_or_else(Theme::dark)
}

/// Checks `WALDO_REDUCE_MOTION` or `NO_MOTION` environment flags (`1` / `true`).
pub fn env_reduce_motion() -> bool {
    for var in ["WALDO_REDUCE_MOTION", "NO_MOTION"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if trimmed == "1" || trimmed.eq_ignore_ascii_case("true") {
                return true;
            }
        }
    }
    false
}

/// Default `Theme::motion` duration in seconds (`0.0` when reduced motion is requested).
pub fn default_theme_motion() -> f32 {
    if env_reduce_motion() { 0.0 } else { 0.15 }
}

/// Whether animations are active for the given theme & environment.
#[inline]
pub fn motion_enabled_for_theme(theme: &Theme) -> bool {
    theme.motion > 0.0 && !env_reduce_motion()
}

/// Linear interpolation in `[from, to]`.
#[inline]
pub fn lerp(from: f32, to: f32, t: f32) -> f32 {
    from + (to - from) * t.clamp(0.0, 1.0)
}

/// Cubic ease-out (`1 - (1 - t)^3`).
#[inline]
pub fn ease_out_cubic(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    1.0 - (1.0 - t).powi(3)
}

/// Quintic ease-out (`1 - (1 - t)^5`) for ultra-smooth page deceleration.
#[inline]
pub fn ease_out_quint(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    1.0 - (1.0 - t).powi(5)
}

/// Symmetric cubic ease-in-out.
#[inline]
pub fn ease_in_out_cubic(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    if t < 0.5 {
        4.0 * t * t * t
    } else {
        1.0 - (-2.0 * t + 2.0).powi(3) * 0.5
    }
}

/// Tactile spring ease with gentle overshoot (`~5%`) settling cleanly to `1.0` for switches & radio dots.
#[inline]
pub fn ease_spring(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    if t <= 0.0 {
        0.0
    } else if t >= 1.0 {
        1.0
    } else {
        let c1 = 1.15;
        let c3 = c1 + 1.0;
        1.0 + c3 * (t - 1.0).powi(3) + c1 * (t - 1.0).powi(2)
    }
}

/// Smooth cosine breathing wave in `[0.0, 1.0]` over one `0.0..1.0` cycle.
#[inline]
pub fn breathe(cycle: f32) -> f32 {
    let c = cycle.rem_euclid(1.0);
    0.5 - 0.5 * (c * TAU).cos()
}

/// Damped oscillation (`[-1, 1]` decaying to `0.0`) for attention badges over `t in 0..1`.
#[inline]
pub fn damped_pulse(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    (t * PI * 3.0).sin() * (1.0 - t).powi(2)
}

/// Focused-only ambient breathing value in `Some(0.0..=1.0)`.
///
/// Requests an animation frame ONLY while the window is active/focused and motion is enabled;
/// drops immediately to `None` (`0%` background GPU/CPU wakeup) when unfocused.
pub fn ambient_pulse_window(
    window: &mut Window,
    theme: &Theme,
    origin: Instant,
    active: bool,
) -> Option<f32> {
    if !active || !window.is_window_active() || !motion_enabled_for_theme(theme) {
        return None;
    }
    let phase = (origin.elapsed().as_secs_f32() / PULSE_PERIOD_SECS).rem_euclid(1.0);
    window.request_animation_frame();
    Some(breathe(phase))
}

/// Blends between a light-mode and dark-mode `Color` without floating-point drift at endpoints.
#[inline]
pub fn palette_color(dark_t: f32, light: Color, dark: Color) -> Color {
    if dark_t <= 0.0005 {
        light
    } else if dark_t >= 0.9995 {
        dark
    } else {
        light.mix(dark, dark_t.clamp(0.0, 1.0))
    }
}

/// Extracts the continuous `[0.0, 1.0]` Light -> Dark interpolation factor from a blended `Theme`
/// (`0.0` at `waldo_light_theme` `#f6f7f2`, `1.0` at `waldo_dark_theme` `#171f24`).
#[inline]
pub fn theme_dark_t(theme: &Theme) -> f32 {
    const LIGHT_BG_R: f32 = 0xf6 as f32 / 255.0;
    const DARK_BG_R: f32 = 0x17 as f32 / 255.0;
    ((LIGHT_BG_R - theme.background.r) / (LIGHT_BG_R - DARK_BG_R)).clamp(0.0, 1.0)
}

/// Continuously interpolates a custom `(light, dark)` color pair in lockstep with `ThemeCrossfade`.
#[inline]
pub fn theme_color(theme: &Theme, light: Color, dark: Color) -> Color {
    palette_color(theme_dark_t(theme), light, dark)
}

/// Smoothly interpolates every token of `Theme` between `light` (`0.0`) and `dark` (`1.0`).
pub fn blend_themes(light: &Theme, dark: &Theme, dark_t: f32) -> Theme {
    if dark_t <= 0.0005 {
        return *light;
    }
    if dark_t >= 0.9995 {
        return *dark;
    }
    let t = dark_t.clamp(0.0, 1.0);
    let base = if t >= 0.5 { *dark } else { *light };
    Theme {
        background: light.background.mix(dark.background, t),
        foreground: light.foreground.mix(dark.foreground, t),
        surface: light.surface.mix(dark.surface, t),
        muted: light.muted.mix(dark.muted, t),
        muted_foreground: light.muted_foreground.mix(dark.muted_foreground, t),
        border: light.border.mix(dark.border, t),
        border_strong: light.border_strong.mix(dark.border_strong, t),
        accent: light.accent.mix(dark.accent, t),
        accent_hover: light.accent_hover.mix(dark.accent_hover, t),
        accent_active: light.accent_active.mix(dark.accent_active, t),
        accent_foreground: light.accent_foreground.mix(dark.accent_foreground, t),
        secondary: light.secondary.mix(dark.secondary, t),
        secondary_foreground: light.secondary_foreground.mix(dark.secondary_foreground, t),
        danger: light.danger.mix(dark.danger, t),
        danger_hover: light.danger_hover.mix(dark.danger_hover, t),
        danger_active: light.danger_active.mix(dark.danger_active, t),
        danger_foreground: light.danger_foreground.mix(dark.danger_foreground, t),
        success: light.success.mix(dark.success, t),
        success_foreground: light.success_foreground.mix(dark.success_foreground, t),
        warning: light.warning.mix(dark.warning, t),
        warning_foreground: light.warning_foreground.mix(dark.warning_foreground, t),
        ring: light.ring.mix(dark.ring, t),
        shadow: light.shadow.mix(dark.shadow, t),
        scrim: light.scrim.mix(dark.scrim, t),
        tooltip: light.tooltip.mix(dark.tooltip, t),
        tooltip_foreground: light.tooltip_foreground.mix(dark.tooltip_foreground, t),
        selection: light.selection.mix(dark.selection, t),
        radius_sm: lerp(light.radius_sm, dark.radius_sm, t),
        radius: lerp(light.radius, dark.radius, t),
        radius_lg: lerp(light.radius_lg, dark.radius_lg, t),
        ..base
    }
}

/// Interruptible `240ms` Light <-> Dark full-window palette crossfade choreographer.
#[derive(Debug, Clone)]
pub struct ThemeCrossfade {
    from_t: f32,
    target_t: f32,
    current_t: f32,
    started_at: Option<Instant>,
    primed: bool,
}

impl ThemeCrossfade {
    pub fn new(is_dark: bool) -> Self {
        let t = if is_dark { 1.0 } else { 0.0 };
        Self {
            from_t: t,
            target_t: t,
            current_t: t,
            started_at: None,
            primed: true,
        }
    }

    /// Steps the crossfade towards `is_dark`, returning `(current_dark_t, is_animating)`.
    pub fn step(&mut self, is_dark: bool, enabled: bool) -> (f32, bool) {
        let next_target = if is_dark { 1.0 } else { 0.0 };
        if !enabled {
            self.from_t = next_target;
            self.target_t = next_target;
            self.current_t = next_target;
            self.started_at = None;
            self.primed = true;
            return (next_target, false);
        }

        if (self.target_t - next_target).abs() > 1e-4 {
            self.from_t = self.current_t;
            self.target_t = next_target;
            self.started_at = Some(Instant::now());
            self.primed = false;
            return (self.current_t, true);
        }

        let Some(mut since) = self.started_at else {
            return (self.current_t, false);
        };

        if !self.primed {
            self.primed = true;
            if since.elapsed() > Duration::from_millis(24) {
                since = Instant::now() - Duration::from_millis(16);
                self.started_at = Some(since);
            }
        }

        let raw_t = (since.elapsed().as_secs_f32() / DURATION_THEME).clamp(0.0, 1.0);
        if raw_t >= 1.0 {
            self.from_t = self.target_t;
            self.current_t = self.target_t;
            self.started_at = None;
            (self.current_t, false)
        } else {
            let eased = ease_in_out_cubic(raw_t);
            self.current_t = self.from_t + (self.target_t - self.from_t) * eased;
            (self.current_t, true)
        }
    }
}

/// Interruptible directional page / section transition choreographer.
#[derive(Debug, Clone)]
pub struct PageTransition {
    current_index: usize,
    direction: f32,
    started_at: Option<Instant>,
    primed: bool,
    duration_secs: f32,
    travel_px: f32,
}

impl PageTransition {
    pub fn new(initial_index: usize, duration_secs: f32, travel_px: f32) -> Self {
        Self {
            current_index: initial_index,
            direction: 1.0,
            started_at: None,
            primed: true,
            duration_secs: duration_secs.max(0.01),
            travel_px,
        }
    }

    /// Steps the transition for this frame, returning `(opacity, signed_offset_px, is_animating)`.
    pub fn step(&mut self, target_index: usize, enabled: bool) -> (f32, f32, bool) {
        if !enabled {
            self.current_index = target_index;
            self.started_at = None;
            self.primed = true;
            return (1.0, 0.0, false);
        }

        if target_index != self.current_index {
            self.direction = if target_index >= self.current_index {
                1.0
            } else {
                -1.0
            };
            self.current_index = target_index;
            self.started_at = Some(Instant::now());
            self.primed = false;
            return (0.34, self.direction * self.travel_px, true);
        }

        let Some(mut since) = self.started_at else {
            return (1.0, 0.0, false);
        };

        if !self.primed {
            self.primed = true;
            if since.elapsed() > Duration::from_millis(24) {
                since = Instant::now() - Duration::from_millis(16);
                self.started_at = Some(since);
            }
        }

        let raw_t = (since.elapsed().as_secs_f32() / self.duration_secs).clamp(0.0, 1.0);
        if raw_t >= 1.0 {
            self.started_at = None;
            return (1.0, 0.0, false);
        }

        let eased = ease_out_quint(raw_t);
        let opacity = lerp(0.34, 1.0, eased);
        let offset = self.direction * (1.0 - eased) * self.travel_px;
        (opacity, offset, true)
    }
}

/// Keyed entrance choreographer (e.g. Focused OAuth Pairing Airlock arriving for a new `nonce`,
/// or a newly surfaced pending authorization / software update banner).
#[derive(Debug, Clone, Default)]
pub struct KeyedEntrance {
    active_key: Option<String>,
    started_at: Option<Instant>,
    primed: bool,
}

impl KeyedEntrance {
    pub fn step(
        &mut self,
        key: Option<&str>,
        duration_secs: f32,
        enabled: bool,
        animate_on_first_seen: bool,
    ) -> (f32, bool) {
        let Some(k) = key else {
            self.active_key = None;
            self.started_at = None;
            self.primed = true;
            return (1.0, false);
        };

        if !enabled || duration_secs <= 0.0 {
            self.active_key = Some(k.to_string());
            self.started_at = None;
            self.primed = true;
            return (1.0, false);
        }

        let changed = self.active_key.as_deref() != Some(k);
        if changed {
            let had_prev = self.active_key.is_some();
            self.active_key = Some(k.to_string());
            if had_prev || animate_on_first_seen {
                self.started_at = Some(Instant::now());
                self.primed = false;
                return (0.0, true);
            }
        }

        let Some(mut since) = self.started_at else {
            return (1.0, false);
        };

        if !self.primed {
            self.primed = true;
            if since.elapsed() > Duration::from_millis(24) {
                since = Instant::now() - Duration::from_millis(16);
                self.started_at = Some(since);
            }
        }

        let raw_t = (since.elapsed().as_secs_f32() / duration_secs).clamp(0.0, 1.0);
        if raw_t >= 1.0 {
            self.started_at = None;
            (1.0, false)
        } else {
            (ease_out_cubic(raw_t), true)
        }
    }

    /// Staggered progress `[0.0, 1.0]` for child `index` out of `total` given overall `progress`.
    #[inline]
    pub fn staggered(progress: f32, index: usize, total: usize) -> f32 {
        if progress >= 0.999 || total <= 1 {
            return 1.0;
        }
        let span = 0.36;
        let delay = span * (index as f32 / (total.saturating_sub(1)) as f32);
        let local = ((progress - delay) / (1.0 - span)).clamp(0.0, 1.0);
        ease_out_cubic(local)
    }
}

// =============================================================================
// GPUI Stateful Transition & Gliding Pill Elements
// =============================================================================

struct FloatAnimState {
    from: f32,
    to: f32,
    current: f32,
    start: Instant,
    primed: bool,
}

pub struct FloatTransitionElement {
    id: ElementId,
    target: f32,
    duration_secs: f32,
    easing: fn(f32) -> f32,
    builder: Box<dyn Fn(f32) -> AnyElement + 'static>,
}

/// Interruptible stateful float animation keyed by `ElementId`.
/// Starts settled at `target` on initial mount and animates smoothly whenever `target` changes.
pub fn animated_float(
    id: impl Into<ElementId>,
    target: f32,
    duration_secs: f32,
    easing: fn(f32) -> f32,
    builder: impl Fn(f32) -> AnyElement + 'static,
) -> FloatTransitionElement {
    FloatTransitionElement {
        id: id.into(),
        target,
        duration_secs,
        easing,
        builder: Box::new(builder),
    }
}

/// Interruptible boolean transition (`false` -> `0.0`, `true` -> `1.0`).
pub fn animated_bool(
    id: impl Into<ElementId>,
    active: bool,
    duration_secs: f32,
    easing: fn(f32) -> f32,
    builder: impl Fn(f32) -> AnyElement + 'static,
) -> FloatTransitionElement {
    animated_float(
        id,
        if active { 1.0 } else { 0.0 },
        duration_secs,
        easing,
        builder,
    )
}

/// Tactile spring transition (`240ms`, slight overshoot) for toggle switches and radio dots.
pub fn animated_spring(
    id: impl Into<ElementId>,
    active: bool,
    builder: impl Fn(f32) -> AnyElement + 'static,
) -> FloatTransitionElement {
    animated_bool(id, active, 0.24, ease_spring, builder)
}

impl IntoElement for FloatTransitionElement {
    type Element = Self;

    fn into_element(self) -> Self::Element {
        self
    }
}

impl Element for FloatTransitionElement {
    type RequestLayoutState = AnyElement;
    type PrepaintState = ();

    fn id(&self) -> Option<ElementId> {
        Some(self.id.clone())
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        global_id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let enabled = motion_enabled_for_theme(&active_theme(cx));
        let value = window.with_element_state(global_id.unwrap(), |state, window| {
            let mut state = state.unwrap_or_else(|| FloatAnimState {
                from: self.target,
                to: self.target,
                current: self.target,
                start: Instant::now(),
                primed: true,
            });

            if !enabled || self.duration_secs <= 0.0 {
                state.from = self.target;
                state.to = self.target;
                state.current = self.target;
                state.primed = true;
                return (self.target, state);
            }

            if (state.to - self.target).abs() > 1e-4 {
                state.from = state.current;
                state.to = self.target;
                state.start = Instant::now();
                state.primed = false;
                window.request_animation_frame();
                return (state.current, state);
            }

            if !state.primed {
                state.primed = true;
                if state.start.elapsed() > Duration::from_millis(24) {
                    state.start = Instant::now() - Duration::from_millis(16);
                }
            }

            let raw_t = (state.start.elapsed().as_secs_f32() / self.duration_secs).clamp(0.0, 1.0);
            let eased = (self.easing)(raw_t);
            let current = state.from + (state.to - state.from) * eased;
            state.current = current;

            if raw_t < 1.0 && (state.to - state.from).abs() > 1e-4 {
                window.request_animation_frame();
            }

            (current, state)
        });

        let mut element = (self.builder)(value);
        let layout_id = element.request_layout(window, cx);
        (layout_id, element)
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        _bounds: Bounds<Pixels>,
        element: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) {
        element.prepaint(window, cx);
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        _bounds: Bounds<Pixels>,
        element: &mut Self::RequestLayoutState,
        _: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        element.paint(window, cx);
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum SlidingPillAxis {
    Horizontal,
    Vertical,
}

struct SlidingPillState {
    selected_index: usize,
    from_pos: f32,
    from_len: f32,
    to_pos: f32,
    to_len: f32,
    current_pos: f32,
    current_len: f32,
    start: Instant,
    primed: bool,
    initialized: bool,
}

pub struct SlidingPillTrackElement {
    id: ElementId,
    selected_index: usize,
    axis: SlidingPillAxis,
    track_bg: Color,
    track_border: Color,
    track_radius: f32,
    pill_bg: Color,
    pill_border: Color,
    pill_radius: f32,
    left_accent_bar: Option<Color>,
    padding: f32,
    gap: f32,
    items: Vec<AnyElement>,
}

pub struct SlidingPillLayoutState {
    item_layout_ids: Vec<LayoutId>,
    pill_bounds: Bounds<Pixels>,
}

/// Gliding selection capsule track supporting both Waldo's 5-item vertical sidebar
/// (with glowing `3x18px` left emerald bar) and full-width horizontal segmented pill groups.
#[allow(clippy::too_many_arguments)]
pub fn sliding_pill_track(
    id: impl Into<ElementId>,
    selected_index: usize,
    axis: SlidingPillAxis,
    track_bg: Color,
    track_border: Color,
    track_radius: f32,
    pill_bg: Color,
    pill_border: Color,
    pill_radius: f32,
    left_accent_bar: Option<Color>,
    padding: f32,
    gap: f32,
    items: Vec<AnyElement>,
) -> SlidingPillTrackElement {
    SlidingPillTrackElement {
        id: id.into(),
        selected_index,
        axis,
        track_bg,
        track_border,
        track_radius,
        pill_bg,
        pill_border,
        pill_radius,
        left_accent_bar,
        padding,
        gap,
        items,
    }
}

impl IntoElement for SlidingPillTrackElement {
    type Element = Self;

    fn into_element(self) -> Self::Element {
        self
    }
}

impl Element for SlidingPillTrackElement {
    type RequestLayoutState = SlidingPillLayoutState;
    type PrepaintState = ();

    fn id(&self) -> Option<ElementId> {
        Some(self.id.clone())
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _global_id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let mut item_layout_ids = Vec::with_capacity(self.items.len());
        for item in &mut self.items {
            item_layout_ids.push(item.request_layout(window, cx));
        }

        let style = Style {
            display: Display::Flex,
            size: size(gpui::relative(1.0).into(), gpui::Length::Auto),
            flex_direction: match self.axis {
                SlidingPillAxis::Horizontal => FlexDirection::Row,
                SlidingPillAxis::Vertical => FlexDirection::Column,
            },
            align_items: Some(match self.axis {
                SlidingPillAxis::Horizontal => AlignItems::Center,
                SlidingPillAxis::Vertical => AlignItems::Stretch,
            }),
            padding: Edges::all(px(self.padding).into()),
            gap: match self.axis {
                SlidingPillAxis::Horizontal => size(px(self.gap).into(), px(0.0).into()),
                SlidingPillAxis::Vertical => size(px(0.0).into(), px(self.gap).into()),
            },
            ..Style::default()
        };

        let layout_id = window.request_layout(style, item_layout_ids.iter().copied(), cx);
        (
            layout_id,
            SlidingPillLayoutState {
                item_layout_ids,
                pill_bounds: Bounds::default(),
            },
        )
    }

    fn prepaint(
        &mut self,
        global_id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        state: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let enabled = motion_enabled_for_theme(&active_theme(cx));
        let selected_bounds = state
            .item_layout_ids
            .get(self.selected_index)
            .map(|layout_id| window.layout_bounds(*layout_id));

        if let (Some(global_id), Some(item_bounds)) = (global_id, selected_bounds) {
            let (target_pos, target_len) = match self.axis {
                SlidingPillAxis::Horizontal => (
                    f32::from(item_bounds.origin.x - bounds.origin.x),
                    f32::from(item_bounds.size.width),
                ),
                SlidingPillAxis::Vertical => (
                    f32::from(item_bounds.origin.y - bounds.origin.y),
                    f32::from(item_bounds.size.height),
                ),
            };

            let (pos, len) = window.with_element_state(global_id, |el_state, window| {
                let mut el_state = el_state.unwrap_or_else(|| SlidingPillState {
                    selected_index: self.selected_index,
                    from_pos: target_pos,
                    from_len: target_len,
                    to_pos: target_pos,
                    to_len: target_len,
                    current_pos: target_pos,
                    current_len: target_len,
                    start: Instant::now(),
                    primed: true,
                    initialized: true,
                });

                if !el_state.initialized || !enabled {
                    el_state.selected_index = self.selected_index;
                    el_state.from_pos = target_pos;
                    el_state.from_len = target_len;
                    el_state.to_pos = target_pos;
                    el_state.to_len = target_len;
                    el_state.current_pos = target_pos;
                    el_state.current_len = target_len;
                    el_state.primed = true;
                    el_state.initialized = true;
                    return ((target_pos, target_len), el_state);
                }

                if el_state.selected_index != self.selected_index {
                    el_state.from_pos = el_state.current_pos;
                    el_state.from_len = el_state.current_len;
                    el_state.to_pos = target_pos;
                    el_state.to_len = target_len;
                    el_state.selected_index = self.selected_index;
                    el_state.start = Instant::now();
                    el_state.primed = false;
                    window.request_animation_frame();
                    return ((el_state.from_pos, el_state.from_len), el_state);
                }

                if !el_state.primed {
                    el_state.primed = true;
                    if el_state.start.elapsed() > Duration::from_millis(24) {
                        el_state.start = Instant::now() - Duration::from_millis(16);
                    }
                }

                if (el_state.to_pos - target_pos).abs() > 0.5
                    || (el_state.to_len - target_len).abs() > 0.5
                {
                    el_state.to_pos = target_pos;
                    el_state.to_len = target_len;
                }

                let raw_t =
                    (el_state.start.elapsed().as_secs_f32() / DURATION_GLIDE).clamp(0.0, 1.0);
                let eased = ease_out_cubic(raw_t);
                let pos = lerp(el_state.from_pos, el_state.to_pos, eased);
                let len = lerp(el_state.from_len, el_state.to_len, eased);
                el_state.current_pos = pos;
                el_state.current_len = len;

                if raw_t < 1.0
                    && ((el_state.to_pos - el_state.from_pos).abs() > 0.25
                        || (el_state.to_len - el_state.from_len).abs() > 0.25)
                {
                    window.request_animation_frame();
                }

                ((pos, len), el_state)
            });

            state.pill_bounds = match self.axis {
                SlidingPillAxis::Horizontal => Bounds::new(
                    point(bounds.origin.x + px(pos), item_bounds.origin.y),
                    size(px(len), item_bounds.size.height),
                ),
                SlidingPillAxis::Vertical => Bounds::new(
                    point(item_bounds.origin.x, bounds.origin.y + px(pos)),
                    size(item_bounds.size.width, px(len)),
                ),
            };
        }

        for item in &mut self.items {
            item.prepaint(window, cx);
        }
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        state: &mut Self::RequestLayoutState,
        _: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        if self.track_bg.a > 0.0 || self.track_border.a > 0.0 {
            let bw = if self.track_border.a > 0.0 {
                px(1.0)
            } else {
                px(0.0)
            };
            window.paint_quad(quad(
                bounds,
                Corners::all(px(self.track_radius)),
                self.track_bg.to_hsla(),
                Edges::all(bw),
                self.track_border.to_hsla(),
                BorderStyle::Solid,
            ));
        }

        if state.pill_bounds.size.width > px(0.0) && state.pill_bounds.size.height > px(0.0) {
            let pbw = if self.pill_border.a > 0.0 {
                px(1.0)
            } else {
                px(0.0)
            };
            window.paint_quad(quad(
                state.pill_bounds,
                Corners::all(px(self.pill_radius)),
                self.pill_bg.to_hsla(),
                Edges::all(pbw),
                self.pill_border.to_hsla(),
                BorderStyle::Solid,
            ));

            if let Some(bar_color) = self.left_accent_bar {
                let bar_h = 18.0_f32;
                let pill_h = f32::from(state.pill_bounds.size.height);
                let bar_y = state.pill_bounds.origin.y + px(((pill_h - bar_h) * 0.5).max(0.0));
                window.paint_quad(quad(
                    Bounds::new(
                        point(state.pill_bounds.origin.x + px(4.5), bar_y),
                        size(px(3.0), px(bar_h)),
                    ),
                    Corners::all(px(1.5)),
                    bar_color.to_hsla(),
                    Edges::all(px(0.0)),
                    Color::TRANSPARENT.to_hsla(),
                    BorderStyle::Solid,
                ));
            }
        }

        for item in &mut self.items {
            item.paint(window, cx);
        }
    }
}

/// Overlay presence transition: smoothly animates both opening (`0 -> 1`) and
/// non-blocking closing (`1 -> 0`) without dropping state or blocking pointer clicks on exit.
pub fn animated_presence(
    id: impl Into<ElementId>,
    open: bool,
    enter_secs: f32,
    exit_secs: f32,
    builder: impl Fn(f32, bool, &mut Window, &mut App) -> AnyElement + 'static,
) -> PresenceElement {
    PresenceElement {
        id: id.into(),
        open,
        enter_secs,
        exit_secs,
        active_tracker: None,
        builder: Box::new(builder),
    }
}

struct PresenceState {
    from: f32,
    to: f32,
    current: f32,
    start: Instant,
    primed: bool,
}

type PresenceBuilder = Box<dyn Fn(f32, bool, &mut Window, &mut App) -> AnyElement + 'static>;

pub struct PresenceElement {
    id: ElementId,
    open: bool,
    enter_secs: f32,
    exit_secs: f32,
    active_tracker: Option<Rc<Cell<bool>>>,
    builder: PresenceBuilder,
}

impl PresenceElement {
    #[allow(dead_code)]
    pub fn track_active(mut self, tracker: Rc<Cell<bool>>) -> Self {
        self.active_tracker = Some(tracker);
        self
    }
}

impl IntoElement for PresenceElement {
    type Element = Self;

    fn into_element(self) -> Self::Element {
        self
    }
}

impl Element for PresenceElement {
    type RequestLayoutState = Option<AnyElement>;
    type PrepaintState = ();

    fn id(&self) -> Option<ElementId> {
        Some(self.id.clone())
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        global_id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let enabled = motion_enabled_for_theme(&active_theme(cx));
        let target = if self.open { 1.0 } else { 0.0 };
        let progress = window.with_element_state(global_id.unwrap(), |state, window| {
            let mut state = state.unwrap_or_else(|| PresenceState {
                from: 0.0,
                to: 0.0,
                current: 0.0,
                start: Instant::now(),
                primed: true,
            });

            if !enabled {
                state.from = target;
                state.to = target;
                state.current = target;
                state.primed = true;
                return (target, state);
            }

            if (state.to - target).abs() > 1e-4 {
                state.from = state.current;
                state.to = target;
                state.start = Instant::now();
                state.primed = false;
                window.request_animation_frame();
                return (state.current, state);
            }

            if !state.primed {
                state.primed = true;
                if state.start.elapsed() > Duration::from_millis(24) {
                    state.start = Instant::now() - Duration::from_millis(16);
                }
            }

            let dur = if self.open {
                self.enter_secs
            } else {
                self.exit_secs
            };
            let raw_t = if dur <= 0.0 {
                1.0
            } else {
                (state.start.elapsed().as_secs_f32() / dur).clamp(0.0, 1.0)
            };
            let eased = ease_out_cubic(raw_t);
            let current = state.from + (state.to - state.from) * eased;
            state.current = current;

            if raw_t < 1.0 && (state.to - state.from).abs() > 1e-4 {
                window.request_animation_frame();
            }

            (current, state)
        });

        let active = self.open || progress > 0.001;
        if let Some(tracker) = &self.active_tracker {
            tracker.set(active);
        }

        if !active {
            let layout_id = window.request_layout(Style::default(), [], cx);
            return (layout_id, None);
        }

        let mut element = (self.builder)(progress, self.open, window, cx);
        let layout_id = element.request_layout(window, cx);
        (layout_id, Some(element))
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        _bounds: Bounds<Pixels>,
        element: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) {
        if let Some(element) = element {
            element.prepaint(window, cx);
        }
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        _bounds: Bounds<Pixels>,
        element: &mut Self::RequestLayoutState,
        _: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        if let Some(element) = element {
            element.paint(window, cx);
        }
    }
}

/// Smooth measured natural-height + opacity accordion collapse/expand container.
pub fn animated_collapse(
    id: impl Into<ElementId>,
    open: bool,
    duration_secs: f32,
    child: impl IntoElement,
) -> CollapseElement {
    CollapseElement {
        id: id.into(),
        open,
        duration_secs,
        child: Some(child.into_any_element()),
    }
}

struct CollapseState {
    from: f32,
    to: f32,
    current: f32,
    start: Instant,
    primed: bool,
    measured_height: Option<Pixels>,
}

pub struct CollapseElement {
    id: ElementId,
    open: bool,
    duration_secs: f32,
    child: Option<AnyElement>,
}

pub enum CollapseLayoutState {
    Hidden,
    Full(AnyElement),
    Animating {
        inner: AnyElement,
        inner_layout_id: LayoutId,
    },
}

impl IntoElement for CollapseElement {
    type Element = Self;

    fn into_element(self) -> Self::Element {
        self
    }
}

impl Element for CollapseElement {
    type RequestLayoutState = CollapseLayoutState;
    type PrepaintState = ();

    fn id(&self) -> Option<ElementId> {
        Some(self.id.clone())
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        global_id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let enabled = motion_enabled_for_theme(&active_theme(cx));
        let target = if self.open { 1.0 } else { 0.0 };
        let (progress, measured_height) =
            window.with_element_state(global_id.unwrap(), |state, window| {
                let mut state = state.unwrap_or_else(|| CollapseState {
                    from: target,
                    to: target,
                    current: target,
                    start: Instant::now(),
                    primed: true,
                    measured_height: None,
                });

                if !enabled || self.duration_secs <= 0.0 {
                    state.from = target;
                    state.to = target;
                    state.current = target;
                    state.primed = true;
                    let height = state.measured_height;
                    return ((target, height), state);
                }

                if (state.to - target).abs() > 1e-4 {
                    state.from = state.current;
                    state.to = target;
                    state.start = Instant::now();
                    state.primed = false;
                    window.request_animation_frame();
                    let height = state.measured_height;
                    return ((state.current, height), state);
                }

                if !state.primed {
                    state.primed = true;
                    if state.start.elapsed() > Duration::from_millis(24) {
                        state.start = Instant::now() - Duration::from_millis(16);
                    }
                }

                let raw_t =
                    (state.start.elapsed().as_secs_f32() / self.duration_secs).clamp(0.0, 1.0);
                let eased = if self.open {
                    ease_out_cubic(raw_t)
                } else {
                    ease_in_out_cubic(raw_t)
                };
                let current = state.from + (state.to - state.from) * eased;
                state.current = current;

                if raw_t < 1.0 && (state.to - state.from).abs() > 1e-4 {
                    window.request_animation_frame();
                }

                let height = state.measured_height;
                ((current, height), state)
            });

        let mut child = self.child.take().expect("collapse child already consumed");

        if progress <= 0.001 && !self.open {
            let layout_id = window.request_layout(Style::default(), [], cx);
            return (layout_id, CollapseLayoutState::Hidden);
        }

        if progress >= 0.999 && self.open {
            let layout_id = child.request_layout(window, cx);
            return (layout_id, CollapseLayoutState::Full(child));
        }

        let opacity = (0.25 + 0.75 * progress).clamp(0.0, 1.0);
        let mut inner = div()
            .flex_none()
            .opacity(opacity)
            .child(child)
            .into_any_element();
        let inner_layout_id = inner.request_layout(window, cx);

        let visible_height = measured_height.map(|h| h * progress).unwrap_or(px(0.0));
        let outer_style = Style {
            display: Display::Flex,
            flex_direction: FlexDirection::Column,
            overflow: gpui::Point {
                x: Overflow::Hidden,
                y: Overflow::Hidden,
            },
            size: size(gpui::Length::Auto, visible_height.into()),
            ..Style::default()
        };
        let layout_id = window.request_layout(outer_style, [inner_layout_id], cx);

        (
            layout_id,
            CollapseLayoutState::Animating {
                inner,
                inner_layout_id,
            },
        )
    }

    fn prepaint(
        &mut self,
        global_id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        state: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) {
        match state {
            CollapseLayoutState::Hidden => {}
            CollapseLayoutState::Full(child) => {
                if let Some(global_id) = global_id {
                    window.with_element_state::<CollapseState, _>(global_id, |el_state, _| {
                        let mut el_state = el_state.unwrap_or_else(|| CollapseState {
                            from: 1.0,
                            to: 1.0,
                            current: 1.0,
                            start: Instant::now(),
                            primed: true,
                            measured_height: Some(bounds.size.height),
                        });
                        el_state.measured_height = Some(bounds.size.height);
                        ((), el_state)
                    });
                }
                child.prepaint(window, cx);
            }
            CollapseLayoutState::Animating {
                inner,
                inner_layout_id,
            } => {
                let natural_height = window.layout_bounds(*inner_layout_id).size.height;
                if let Some(global_id) = global_id {
                    window.with_element_state::<CollapseState, _>(global_id, |el_state, window| {
                        let mut el_state = el_state.unwrap_or_else(|| CollapseState {
                            from: 0.0,
                            to: 1.0,
                            current: 0.0,
                            start: Instant::now(),
                            primed: true,
                            measured_height: None,
                        });
                        let was_none = el_state.measured_height.is_none();
                        el_state.measured_height = Some(natural_height);
                        if was_none && natural_height > px(0.0) {
                            window.request_animation_frame();
                        }
                        ((), el_state)
                    });
                }
                window.with_content_mask(Some(ContentMask { bounds }), |window| {
                    inner.prepaint(window, cx);
                });
            }
        }
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        state: &mut Self::RequestLayoutState,
        _: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        match state {
            CollapseLayoutState::Hidden => {}
            CollapseLayoutState::Full(child) => child.paint(window, cx),
            CollapseLayoutState::Animating { inner, .. } => {
                window.with_content_mask(Some(ContentMask { bounds }), |window| {
                    inner.paint(window, cx);
                });
            }
        }
    }
}

/// Continuous `900ms` spinning SVG icon while `active` is true (e.g. software update check/install).
pub fn spinning_icon(
    id: impl Into<ElementId>,
    active: bool,
    path: &'static str,
    size_px: f32,
    color: Color,
) -> SpinningIconElement {
    SpinningIconElement {
        id: id.into(),
        active,
        path,
        size_px,
        color,
    }
}

struct SpinningState {
    start: Instant,
}

pub struct SpinningIconElement {
    id: ElementId,
    active: bool,
    path: &'static str,
    size_px: f32,
    color: Color,
}

impl IntoElement for SpinningIconElement {
    type Element = Self;

    fn into_element(self) -> Self::Element {
        self
    }
}

impl Element for SpinningIconElement {
    type RequestLayoutState = AnyElement;
    type PrepaintState = ();

    fn id(&self) -> Option<ElementId> {
        Some(self.id.clone())
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        global_id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let enabled = motion_enabled_for_theme(&active_theme(cx));
        let angle = window.with_element_state(global_id.unwrap(), |state, window| {
            let mut state = state.unwrap_or_else(|| SpinningState {
                start: Instant::now(),
            });
            if !self.active || !enabled {
                state.start = Instant::now();
                return (0.0, state);
            }
            let elapsed = state.start.elapsed().as_secs_f32();
            let cycle = (elapsed / DURATION_SPIN).rem_euclid(1.0);
            window.request_animation_frame();
            (cycle * TAU, state)
        });

        let mut icon = svg()
            .path(self.path)
            .w(px(self.size_px))
            .h(px(self.size_px))
            .flex_none()
            .text_color(self.color.to_hsla())
            .when(angle > 0.0, |el| {
                el.with_transformation(Transformation::rotate(radians(angle)))
            })
            .into_any_element();
        let layout_id = icon.request_layout(window, cx);
        (layout_id, icon)
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        _bounds: Bounds<Pixels>,
        element: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) {
        element.prepaint(window, cx);
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        _bounds: Bounds<Pixels>,
        element: &mut Self::RequestLayoutState,
        _: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        element.paint(window, cx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn easing_curves_hit_exact_endpoints_and_stay_bounded() {
        for f in [ease_out_cubic, ease_out_quint, ease_in_out_cubic] {
            assert!((f(0.0) - 0.0).abs() < 1e-6);
            assert!((f(1.0) - 1.0).abs() < 1e-6);
            let mut prev = 0.0;
            for step in 0..=100 {
                let t = step as f32 / 100.0;
                let v = f(t);
                assert!((0.0..=1.0).contains(&v));
                assert!(v + 1e-6 >= prev, "curve must be monotonic");
                prev = v;
            }
        }
        assert!((ease_spring(0.0) - 0.0).abs() < 1e-6);
        assert!((ease_spring(1.0) - 1.0).abs() < 1e-6);
        assert!(ease_spring(0.65) > 1.0, "spring curve should gently overshoot");
        assert!((breathe(0.0) - 0.0).abs() < 1e-6);
        assert!((breathe(0.5) - 1.0).abs() < 1e-6);
        assert!((breathe(1.0) - 0.0).abs() < 1e-5);
        assert!(damped_pulse(1.0).abs() < 1e-6);
    }

    #[test]
    fn palette_and_theme_blending_preserve_exact_endpoints_and_interpolate_midpoints() {
        let light = Theme::light();
        let dark = Theme::dark();
        assert_eq!(blend_themes(&light, &dark, 0.0).background, light.background);
        assert_eq!(blend_themes(&light, &dark, 1.0).background, dark.background);

        let mid = blend_themes(&light, &dark, 0.5);
        assert!(mid.background.r > dark.background.r && mid.background.r < light.background.r);

        let c0 = Color::hex(0xd9dfd4);
        let c1 = Color::hex(0x27333c);
        assert_eq!(palette_color(0.0, c0, c1), c0);
        assert_eq!(palette_color(1.0, c0, c1), c1);
    }

    #[test]
    fn theme_crossfade_interpolates_monotonically_without_reversal() {
        let light = Theme::light();
        let dark = Theme::dark();
        let mut fade = ThemeCrossfade::new(true);
        assert_eq!(fade.step(true, true), (1.0, false));

        // Dark -> Light
        let (t0, anim0) = fade.step(false, true);
        assert!(anim0);
        assert!(t0 <= 1.0);
        let blended = blend_themes(&light, &dark, t0);
        assert!(blended.background.r >= dark.background.r);

        // Reduced motion snaps immediately
        assert_eq!(fade.step(false, false), (0.0, false));
        assert_eq!(fade.step(true, false), (1.0, false));
    }

    #[test]
    fn page_transition_starts_settled_and_tracks_direction_on_tab_change() {
        let mut pt = PageTransition::new(0, 0.22, 10.0);
        assert_eq!(pt.step(0, true), (1.0, 0.0, false));

        let (opacity_fwd, offset_fwd, anim_fwd) = pt.step(2, true);
        assert!(anim_fwd);
        assert!((0.33..=1.0).contains(&opacity_fwd));
        assert!(offset_fwd > 0.0);

        let (_, offset_back, anim_back) = pt.step(1, true);
        assert!(anim_back);
        assert!(offset_back < 0.0);

        assert_eq!(pt.step(3, false), (1.0, 0.0, false));
    }
}
