//! Unified motion design tokens, precision easing curves, RGBA palette blending,
//! and interruptible transition choreographers for Waldo's desktop interface.
//!
//! Aligned with the sister-series Quaker motion specification:
//! - Micro (`100ms`): tactile button presses, window controls, inline links
//! - Fast (`160ms`): hover highlights, copy confirmation morph, quick toggles
//! - Glide (`200ms`): sliding sidebar selection capsule & segmented pill tracks
//! - Standard (`220ms`): directional tab switches, guardrail checklists, banners
//! - Theme (`240ms`): full-window Light <-> Dark RGBA palette crossfade
//! - Airlock (`280ms`): OAuth Pairing Airlock security curtain & staggered code digits
//! - Ambient Pulse (`2200ms`): focused-only 30fps live gateway beacon & radar wave (0% idle CPU when unfocused)

use cpui::{Color, Motion, Theme, Ui};
use std::f32::consts::{PI, TAU};
use std::time::{Duration, Instant};

pub const DURATION_MICRO: f32 = 0.10;
pub const DURATION_FAST: f32 = 0.16;
pub const DURATION_GLIDE: f32 = 0.20;
pub const DURATION_STANDARD: f32 = 0.22;
pub const DURATION_THEME: f32 = 0.24;
pub const DURATION_AIRLOCK: f32 = 0.28;

pub const PULSE_PERIOD_SECS: f32 = 2.20;
pub const PULSE_FRAME_INTERVAL: Duration = Duration::from_millis(33);
pub const COPY_FEEDBACK_HOLD: Duration = Duration::from_millis(1600);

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
    if env_reduce_motion() {
        0.0
    } else {
        0.15
    }
}

/// Whether animations are currently active for this UI frame.
#[inline]
pub fn motion_enabled(ui: &Ui<'_>) -> bool {
    ui.theme().motion > 0.0 && !env_reduce_motion()
}

/// Crisp micro-feedback curve (`100ms`).
#[inline]
pub fn motion_micro() -> Motion {
    Motion::new(DURATION_MICRO).cubic_bezier(0.20, 0.0, 0.0, 1.0)
}

/// Snappy ease-out curve for interactive state changes (`160ms`).
#[inline]
pub fn motion_fast() -> Motion {
    Motion::new(DURATION_FAST).cubic_bezier(0.22, 1.0, 0.36, 1.0)
}

/// Silky deceleration curve for gliding sidebar capsules & segmented pill tracks (`200ms`).
#[inline]
pub fn motion_glide() -> Motion {
    Motion::new(DURATION_GLIDE).cubic_bezier(0.16, 1.0, 0.30, 1.0)
}

/// Standard page/counter transition curve (`220ms`).
#[inline]
pub fn motion_page() -> Motion {
    Motion::new(DURATION_STANDARD).cubic_bezier(0.22, 1.0, 0.36, 1.0)
}

/// Tactile spring curve with gentle overshoot for radio dots, checkmarks & badges (`240ms`).
#[inline]
pub fn motion_spring() -> Motion {
    Motion::new(0.24).cubic_bezier(0.34, 1.26, 0.64, 1.0)
}

/// Balanced symmetric curve for full-window Light <-> Dark palette blending (`240ms`).
#[inline]
pub fn motion_theme() -> Motion {
    Motion::new(DURATION_THEME).cubic_bezier(0.40, 0.0, 0.20, 1.0)
}

/// Calm security-curtain curve for Focused OAuth Pairing Airlock (`280ms`).
#[inline]
pub fn motion_airlock() -> Motion {
    Motion::new(DURATION_AIRLOCK).cubic_bezier(0.16, 1.0, 0.30, 1.0)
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
/// Schedules a battery-friendly `30fps` wakeup ONLY while the window is focused and motion is enabled;
/// drops immediately to `None` (`0%` background CPU) when unfocused or in offscreen snapshots.
pub fn ambient_pulse(ui: &mut Ui<'_>, active: bool) -> Option<f32> {
    if !active || !ui.window_focused() || !motion_enabled(ui) {
        return None;
    }
    let phase = (ui.elapsed().as_secs_f32() / PULSE_PERIOD_SECS).rem_euclid(1.0);
    ui.request_repaint_after(PULSE_FRAME_INTERVAL);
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

/// Extracts the exact continuous `[0.0, 1.0]` Light -> Dark interpolation factor from `cpui`'s
/// native `fade_theme` (`0.0` at `waldo_light_theme` `#f6f7f2`, `1.0` at `waldo_dark_theme` `#171f24`).
///
/// Using this continuous factor instead of binary `theme.is_dark()` eliminates mid-transition
/// 50%-luminance color snaps across custom surfaces, sidebars, chrome bars, and borders.
#[inline]
pub fn theme_dark_t(theme: &Theme) -> f32 {
    const LIGHT_BG_R: f32 = 0xf6 as f32 / 255.0;
    const DARK_BG_R: f32 = 0x17 as f32 / 255.0;
    ((LIGHT_BG_R - theme.background.r) / (LIGHT_BG_R - DARK_BG_R)).clamp(0.0, 1.0)
}

/// Continuously interpolates a custom `(light, dark)` color pair in lockstep with `cpui`'s native `fade_theme`.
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

/// Interruptible directional page / section transition choreographer.
///
/// Starts settled (`opacity = 1.0`, `offset = 0.0`, `animating = false`) on initial mount so first
/// frames and static offscreen tests render without lag; triggers a directional slide + quintic fade
/// whenever `target_index` changes.
#[derive(Debug, Clone)]
pub struct PageTransition {
    current_index: usize,
    direction: f32,
    started_at: Option<Instant>,
    duration_secs: f32,
    travel_px: f32,
}

impl PageTransition {
    pub fn new(initial_index: usize, duration_secs: f32, travel_px: f32) -> Self {
        Self {
            current_index: initial_index,
            direction: 1.0,
            started_at: None,
            duration_secs: duration_secs.max(0.01),
            travel_px,
        }
    }

    /// Steps the transition for this frame, returning `(opacity, signed_offset_px, is_animating)`.
    pub fn step(&mut self, target_index: usize, enabled: bool) -> (f32, f32, bool) {
        if !enabled {
            self.current_index = target_index;
            self.started_at = None;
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
        }

        let Some(since) = self.started_at else {
            return (1.0, 0.0, false);
        };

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
/// or a newly surfaced pending authorization banner).
#[derive(Debug, Clone, Default)]
pub struct KeyedEntrance {
    active_key: Option<String>,
    started_at: Option<Instant>,
}

impl KeyedEntrance {
    /// Resets when `key` is `None`; triggers a fresh `0.0 -> 1.0` entrance curve when `key` changes
    /// while `animate_on_first_seen` is true.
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
            return (1.0, false);
        };

        if !enabled || duration_secs <= 0.0 {
            self.active_key = Some(k.to_string());
            self.started_at = None;
            return (1.0, false);
        }

        let changed = self.active_key.as_deref() != Some(k);
        if changed {
            let had_prev = self.active_key.is_some();
            self.active_key = Some(k.to_string());
            if had_prev || animate_on_first_seen {
                self.started_at = Some(Instant::now());
            }
        }

        let Some(since) = self.started_at else {
            return (1.0, false);
        };

        let raw_t = (since.elapsed().as_secs_f32() / duration_secs).clamp(0.0, 1.0);
        if raw_t >= 1.0 {
            self.started_at = None;
            (1.0, false)
        } else {
            (ease_out_cubic(raw_t), true)
        }
    }

    /// Staggered progress `[0.0, 1.0]` for child `index` out of `total` given overall `raw_progress`.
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
    fn page_transition_starts_settled_and_tracks_direction_on_tab_change() {
        let mut pt = PageTransition::new(0, 0.22, 10.0);
        // Initial mount is settled at rest (no unnecessary repaint)
        assert_eq!(pt.step(0, true), (1.0, 0.0, false));

        // Forward navigation (tab 0 -> tab 2): positive initial offset
        let (opacity_fwd, offset_fwd, anim_fwd) = pt.step(2, true);
        assert!(anim_fwd);
        assert!((0.33..=1.0).contains(&opacity_fwd));
        assert!(offset_fwd > 0.0);

        // Backward navigation (tab 2 -> tab 1): negative initial offset
        let (_, offset_back, anim_back) = pt.step(1, true);
        assert!(anim_back);
        assert!(offset_back < 0.0);

        // Reduced motion snaps immediately
        assert_eq!(pt.step(3, false), (1.0, 0.0, false));
    }
}
