//! Waldo upper-layer brand theme implementation (`WaldoTheme`) built on `perch_ui::ThemeDescriptor`.
//!
//! Keeps Waldo's exclusive Emerald Dark (`#78DDB9`) and Forest Light (`#2F583B`) brand palettes
//! strictly isolated in Waldo's application layer alongside 8 neutral IDE presets (zero sibling
//! brand colors), all verified by `perch_ui::validate_palette`.

use crate::i18n::Language;
use perch_ui::{HexPaletteSpec, ThemeDescriptor, ThemeMode, ThemePalette};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum WaldoTheme {
    #[default]
    Dark,
    Light,
    IdeaDarcula,
    IdeaLight,
    VscodeDark,
    VscodeLight,
    GithubDark,
    GithubLight,
    OneDark,
    Nord,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash)]
pub enum SettingsThemeFilter {
    #[default]
    All,
    Dark,
    Light,
}

impl SettingsThemeFilter {
    pub const ALL: [Self; 3] = [Self::All, Self::Dark, Self::Light];

    pub const fn index(self) -> usize {
        match self {
            Self::All => 0,
            Self::Dark => 1,
            Self::Light => 2,
        }
    }

    pub const fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::All, Language::ZhCn) => "全部",
            (Self::Dark, Language::ZhCn) => "深色",
            (Self::Light, Language::ZhCn) => "浅色",
            (Self::All, Language::EnUs) => "All",
            (Self::Dark, Language::EnUs) => "Dark",
            (Self::Light, Language::EnUs) => "Light",
        }
    }

    pub fn matches(self, theme: WaldoTheme) -> bool {
        match self {
            Self::All => true,
            Self::Dark => theme.is_dark(),
            Self::Light => !theme.is_dark(),
        }
    }
}

impl WaldoTheme {
    pub const ALL: [Self; 10] = [
        Self::Dark,
        Self::Light,
        Self::IdeaDarcula,
        Self::IdeaLight,
        Self::VscodeDark,
        Self::VscodeLight,
        Self::GithubDark,
        Self::GithubLight,
        Self::OneDark,
        Self::Nord,
    ];

    #[inline]
    pub const fn from_is_dark(is_dark: bool) -> Self {
        if is_dark { Self::Dark } else { Self::Light }
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dark => "waldo-dark",
            Self::Light => "waldo-light",
            Self::IdeaDarcula => "idea-darcula",
            Self::IdeaLight => "idea-light",
            Self::VscodeDark => "vscode-dark",
            Self::VscodeLight => "vscode-light",
            Self::GithubDark => "github-dark",
            Self::GithubLight => "github-light",
            Self::OneDark => "one-dark",
            Self::Nord => "nord",
        }
    }

    pub fn from_id(value: &str) -> Option<Self> {
        let normalized = value.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "default-dark" => Some(Self::Dark),
            "default-light" => Some(Self::Light),
            _ => Self::ALL.into_iter().find(|t| t.as_str() == normalized),
        }
    }

    pub fn from_id_or_is_dark(value: Option<&str>, is_dark_fallback: bool) -> Self {
        value
            .and_then(Self::from_id)
            .unwrap_or_else(|| Self::from_is_dark(is_dark_fallback))
    }

    #[inline]
    pub const fn is_dark(self) -> bool {
        matches!(
            self,
            Self::Dark
                | Self::IdeaDarcula
                | Self::VscodeDark
                | Self::GithubDark
                | Self::OneDark
                | Self::Nord
        )
    }

    pub const fn display_name(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::Dark, Language::ZhCn) => "默认深色",
            (Self::Light, Language::ZhCn) => "默认浅色",
            (Self::Dark, Language::EnUs) => "Emerald Dark",
            (Self::Light, Language::EnUs) => "Forest Light",
            (Self::IdeaDarcula, _) => "IDEA Darcula",
            (Self::IdeaLight, _) => "IDEA Light",
            (Self::VscodeDark, _) => "VS Code Dark+",
            (Self::VscodeLight, _) => "VS Code Light+",
            (Self::GithubDark, _) => "GitHub Dark",
            (Self::GithubLight, _) => "GitHub Light",
            (Self::OneDark, _) => "One Dark Pro",
            (Self::Nord, _) => "Nord",
        }
    }

    pub const fn display_subtitle(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::Dark, Language::ZhCn) => "Emerald · 翡翠深色",
            (Self::Light, Language::ZhCn) => "Forest · 森林浅色",
            (Self::IdeaDarcula, Language::ZhCn) => "JetBrains New UI · 深色",
            (Self::IdeaLight, Language::ZhCn) => "JetBrains New UI · 浅色",
            (Self::VscodeDark, Language::ZhCn) => "VS Code · 深色",
            (Self::VscodeLight, Language::ZhCn) => "VS Code · 浅色",
            (Self::GithubDark, Language::ZhCn) => "GitHub · 深色",
            (Self::GithubLight, Language::ZhCn) => "GitHub · 浅色",
            (Self::OneDark, Language::ZhCn) => "Atom / VS Code · 深色",
            (Self::Nord, Language::ZhCn) => "Arctic · 深色",
            (Self::Dark, Language::EnUs) => "Waldo · Emerald Dark",
            (Self::Light, Language::EnUs) => "Waldo · Forest Light",
            (Self::IdeaDarcula, Language::EnUs) => "JetBrains New UI · Dark",
            (Self::IdeaLight, Language::EnUs) => "JetBrains New UI · Light",
            (Self::VscodeDark, Language::EnUs) => "VS Code · Dark",
            (Self::VscodeLight, Language::EnUs) => "VS Code · Light",
            (Self::GithubDark, Language::EnUs) => "GitHub · Dark",
            (Self::GithubLight, Language::EnUs) => "GitHub · Light",
            (Self::OneDark, Language::EnUs) => "Atom / VS Code · Dark",
            (Self::Nord, Language::EnUs) => "Arctic · Dark",
        }
    }
}

const WALDO_EMERALD_DARK: ThemePalette = ThemePalette::from_hex_spec(HexPaletteSpec {
    mode: ThemeMode::Dark,
    console_bg: 0x0f1519,
    panel: 0x131a1f,
    background: 0x171f24,
    surface: 0x1c252c,
    elevated: 0x222d35,
    input_bg: 0x141c22,
    input_focus_bg: 0x12191f,
    hero_bg: Some(0x1a2626),
    hero_border: Some(0x293c3c),
    border_subtle: 0x202a31,
    border: 0x26313a,
    border_strong: 0x34434e,
    selection: 0x1d3b33,
    hover: 0x222d35,
    text: 0xecf2f4,
    muted: 0x8ea0aa,
    subtle_text: 0x6c7e88,
    on_accent: 0x0b281e,
    on_danger: 0x240909,
    accent: 0x78ddb9,
    accent_hover: 0x8ee5c6,
    accent_active: 0x61cba6,
    secondary: 0x202a32,
    secondary_foreground: 0xcbd7dd,
    success: 0x4cc998,
    success_bright: 0x57d6a6,
    warning: 0xe8a64b,
    danger: 0xef6b6b,
    danger_hover: 0xdc5252,
    danger_active: 0xb93c3c,
});

const WALDO_EMERALD_LIGHT: ThemePalette = ThemePalette::from_hex_spec(HexPaletteSpec {
    mode: ThemeMode::Light,
    console_bg: 0xf1f3ed,
    panel: 0xecefe7,
    background: 0xf6f7f2,
    surface: 0xfdfdfa,
    elevated: 0xffffff,
    input_bg: 0xf8f9f5,
    input_focus_bg: 0xffffff,
    hero_bg: Some(0xe3ede1),
    hero_border: Some(0xd0dfcd),
    border_subtle: 0xe2e6dd,
    border: 0xd6ddd0,
    border_strong: 0xc5cfc0,
    selection: 0xdcead9,
    hover: 0xe7ece2,
    text: 0x1e2821,
    muted: 0x5d6b5f,
    subtle_text: 0x727f73,
    on_accent: 0xf5faf4,
    on_danger: 0xffffff,
    accent: 0x2f583b,
    accent_hover: 0x3b6b49,
    accent_active: 0x24462e,
    secondary: 0xe7ece3,
    secondary_foreground: 0x2c5236,
    success: 0x2f7d55,
    success_bright: 0x2f7d55,
    warning: 0xb87d3b,
    danger: 0xc94f4f,
    danger_hover: 0xb91c1c,
    danger_active: 0x991b1b,
});

const IDEA_DARCULA_PALETTE: ThemePalette = ThemePalette::from_hex_spec(HexPaletteSpec {
    mode: ThemeMode::Dark,
    console_bg: 0x16181c,
    panel: 0x1b1d21,
    background: 0x1e1f22,
    surface: 0x26282d,
    elevated: 0x30333a,
    input_bg: 0x191b1f,
    input_focus_bg: 0x212328,
    hero_bg: None,
    hero_border: None,
    border_subtle: 0x2b2e34,
    border: 0x383b42,
    border_strong: 0x464a54,
    selection: 0x233554,
    hover: 0x30333a,
    text: 0xdfe1e5,
    muted: 0x9da1ab,
    subtle_text: 0x727782,
    on_accent: 0x091326,
    on_danger: 0x240a0d,
    accent: 0x548af7,
    accent_hover: 0x6b9bfa,
    accent_active: 0x3f78eb,
    secondary: 0x282b31,
    secondary_foreground: 0xcfd2d9,
    success: 0x4ca965,
    success_bright: 0x66c27d,
    warning: 0xe5a94c,
    danger: 0xf06870,
    danger_hover: 0xf57f86,
    danger_active: 0xd94e57,
});

const IDEA_LIGHT_PALETTE: ThemePalette = ThemePalette::from_hex_spec(HexPaletteSpec {
    mode: ThemeMode::Light,
    console_bg: 0xf2f4f8,
    panel: 0xebedf2,
    background: 0xf7f8fa,
    surface: 0xffffff,
    elevated: 0xffffff,
    input_bg: 0xffffff,
    input_focus_bg: 0xffffff,
    hero_bg: None,
    hero_border: None,
    border_subtle: 0xe1e4ec,
    border: 0xcbd0dc,
    border_strong: 0xb7becd,
    selection: 0xd8e4ff,
    hover: 0xe6e9f0,
    text: 0x1e1f22,
    muted: 0x5a5f6e,
    subtle_text: 0x7a808f,
    on_accent: 0xffffff,
    on_danger: 0xffffff,
    accent: 0x3574f0,
    accent_hover: 0x2662dc,
    accent_active: 0x1d52bf,
    secondary: 0xe6e9f0,
    secondary_foreground: 0x2756b8,
    success: 0x268544,
    success_bright: 0x268544,
    warning: 0xb86e11,
    danger: 0xd63646,
    danger_hover: 0xbd2837,
    danger_active: 0xa11e2b,
});

const VSCODE_DARK_PALETTE: ThemePalette = ThemePalette::from_hex_spec(HexPaletteSpec {
    mode: ThemeMode::Dark,
    console_bg: 0x141416,
    panel: 0x18181a,
    background: 0x1e1e20,
    surface: 0x252528,
    elevated: 0x2e2f33,
    input_bg: 0x171719,
    input_focus_bg: 0x1f1f22,
    hero_bg: None,
    hero_border: None,
    border_subtle: 0x2a2a2e,
    border: 0x3a3a3f,
    border_strong: 0x4a4a50,
    selection: 0x163a5f,
    hover: 0x2e2f33,
    text: 0xdcdce0,
    muted: 0x9d9da6,
    subtle_text: 0x72747d,
    on_accent: 0x07192e,
    on_danger: 0x240909,
    accent: 0x3794ff,
    accent_hover: 0x52a3ff,
    accent_active: 0x2280eb,
    secondary: 0x27272b,
    secondary_foreground: 0xceced4,
    success: 0x4fa85a,
    success_bright: 0x63c06f,
    warning: 0xd9a838,
    danger: 0xf15b5b,
    danger_hover: 0xf57373,
    danger_active: 0xd94343,
});

const VSCODE_LIGHT_PALETTE: ThemePalette = ThemePalette::from_hex_spec(HexPaletteSpec {
    mode: ThemeMode::Light,
    console_bg: 0xf3f3f6,
    panel: 0xededf0,
    background: 0xf7f7f9,
    surface: 0xffffff,
    elevated: 0xffffff,
    input_bg: 0xffffff,
    input_focus_bg: 0xffffff,
    hero_bg: None,
    hero_border: None,
    border_subtle: 0xe2e2e6,
    border: 0xceced4,
    border_strong: 0xbabac2,
    selection: 0xd6ebff,
    hover: 0xe8e8ed,
    text: 0x242429,
    muted: 0x5f5f69,
    subtle_text: 0x82828c,
    on_accent: 0xffffff,
    on_danger: 0xffffff,
    accent: 0x005fb8,
    accent_hover: 0x004c94,
    accent_active: 0x003c75,
    secondary: 0xe8e8ed,
    secondary_foreground: 0x004c94,
    success: 0x2e7d32,
    success_bright: 0x2e7d32,
    warning: 0xb57d05,
    danger: 0xc93232,
    danger_hover: 0xb02525,
    danger_active: 0x941c1c,
});

const GITHUB_DARK_PALETTE: ThemePalette = ThemePalette::from_hex_spec(HexPaletteSpec {
    mode: ThemeMode::Dark,
    console_bg: 0x090d12,
    panel: 0x0d1117,
    background: 0x11161d,
    surface: 0x161c24,
    elevated: 0x1e2530,
    input_bg: 0x0d1117,
    input_focus_bg: 0x141a22,
    hero_bg: None,
    hero_border: None,
    border_subtle: 0x212832,
    border: 0x303843,
    border_strong: 0x414b59,
    selection: 0x1b3659,
    hover: 0x1e2530,
    text: 0xe6edf3,
    muted: 0x8b949e,
    subtle_text: 0x6e7681,
    on_accent: 0x08192e,
    on_danger: 0x260807,
    accent: 0x58a6ff,
    accent_hover: 0x79b8ff,
    accent_active: 0x3d91f2,
    secondary: 0x19202a,
    secondary_foreground: 0xc9d1d9,
    success: 0x2ea043,
    success_bright: 0x3fb950,
    warning: 0xd29922,
    danger: 0xf85149,
    danger_hover: 0xff6a63,
    danger_active: 0xda3633,
});

const GITHUB_LIGHT_PALETTE: ThemePalette = ThemePalette::from_hex_spec(HexPaletteSpec {
    mode: ThemeMode::Light,
    console_bg: 0xf3f5f8,
    panel: 0xeef1f4,
    background: 0xf6f8fa,
    surface: 0xffffff,
    elevated: 0xffffff,
    input_bg: 0xffffff,
    input_focus_bg: 0xffffff,
    hero_bg: None,
    hero_border: None,
    border_subtle: 0xe1e6eb,
    border: 0xd0d7de,
    border_strong: 0xbac3cc,
    selection: 0xddf4ff,
    hover: 0xe8edf2,
    text: 0x1f2328,
    muted: 0x59636e,
    subtle_text: 0x79828e,
    on_accent: 0xffffff,
    on_danger: 0xffffff,
    accent: 0x0969da,
    accent_hover: 0x0550ae,
    accent_active: 0x033d8b,
    secondary: 0xe8edf2,
    secondary_foreground: 0x0550ae,
    success: 0x1a7f37,
    success_bright: 0x1a7f37,
    warning: 0x9a6700,
    danger: 0xcf222e,
    danger_hover: 0xa40e26,
    danger_active: 0x82071e,
});

const ONE_DARK_PALETTE: ThemePalette = ThemePalette::from_hex_spec(HexPaletteSpec {
    mode: ThemeMode::Dark,
    console_bg: 0x181b20,
    panel: 0x1d2026,
    background: 0x21252b,
    surface: 0x282c34,
    elevated: 0x313640,
    input_bg: 0x1b1e24,
    input_focus_bg: 0x23272f,
    hero_bg: None,
    hero_border: None,
    border_subtle: 0x2d323c,
    border: 0x3b414d,
    border_strong: 0x4b5261,
    selection: 0x273a59,
    hover: 0x313640,
    text: 0xd7dae0,
    muted: 0x9198a6,
    subtle_text: 0x6b727f,
    on_accent: 0x091c2b,
    on_danger: 0x240c0e,
    accent: 0x61afef,
    accent_hover: 0x78bcf2,
    accent_active: 0x4a9ee3,
    secondary: 0x2a2f38,
    secondary_foreground: 0xc8ccd4,
    success: 0x689d6a,
    success_bright: 0x8ec07c,
    warning: 0xe0a96d,
    danger: 0xe06c75,
    danger_hover: 0xe8838b,
    danger_active: 0xc9555e,
});

const NORD_PALETTE: ThemePalette = ThemePalette::from_hex_spec(HexPaletteSpec {
    mode: ThemeMode::Dark,
    console_bg: 0x1f242d,
    panel: 0x242933,
    background: 0x292f3a,
    surface: 0x303744,
    elevated: 0x3b4353,
    input_bg: 0x222730,
    input_focus_bg: 0x2b313d,
    hero_bg: None,
    hero_border: None,
    border_subtle: 0x363e4d,
    border: 0x454f62,
    border_strong: 0x546078,
    selection: 0x354a66,
    hover: 0x3b4353,
    text: 0xeceff4,
    muted: 0xa5b1c2,
    subtle_text: 0x7e8ba3,
    on_accent: 0x0e2026,
    on_danger: 0x240c0f,
    accent: 0x88c0d0,
    accent_hover: 0x9accd9,
    accent_active: 0x71b0c2,
    secondary: 0x323947,
    secondary_foreground: 0xd8dee9,
    success: 0x78a16b,
    success_bright: 0xa3be8c,
    warning: 0xebcb8b,
    danger: 0xd06f79,
    danger_hover: 0xdc858e,
    danger_active: 0xba5963,
});

impl ThemeDescriptor for WaldoTheme {
    fn id(self) -> &'static str {
        self.as_str()
    }

    fn name(self) -> &'static str {
        self.display_name(Language::ZhCn)
    }

    fn subtitle(self) -> &'static str {
        self.display_subtitle(Language::ZhCn)
    }

    fn palette(self) -> ThemePalette {
        match self {
            Self::Dark => WALDO_EMERALD_DARK,
            Self::Light => WALDO_EMERALD_LIGHT,
            Self::IdeaDarcula => IDEA_DARCULA_PALETTE,
            Self::IdeaLight => IDEA_LIGHT_PALETTE,
            Self::VscodeDark => VSCODE_DARK_PALETTE,
            Self::VscodeLight => VSCODE_LIGHT_PALETTE,
            Self::GithubDark => GITHUB_DARK_PALETTE,
            Self::GithubLight => GITHUB_LIGHT_PALETTE,
            Self::OneDark => ONE_DARK_PALETTE,
            Self::Nord => NORD_PALETTE,
        }
    }

    fn toggled_mode_pair(self) -> Self {
        match self {
            Self::Dark => Self::Light,
            Self::Light => Self::Dark,
            Self::IdeaDarcula => Self::IdeaLight,
            Self::IdeaLight => Self::IdeaDarcula,
            Self::VscodeDark => Self::VscodeLight,
            Self::VscodeLight => Self::VscodeDark,
            Self::GithubDark => Self::GithubLight,
            Self::GithubLight => Self::GithubDark,
            Self::OneDark | Self::Nord => Self::Light,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waldo_all_ten_palettes_pass_wcag_and_monotonic_elevation_gates() {
        for theme in WaldoTheme::ALL {
            let p = theme.palette();
            perch_ui::validate_palette(&p)
                .unwrap_or_else(|err| panic!("{} failed palette gate: {err}", theme.id()));
            let frosted = p.frosted_backdrop();
            assert!(frosted.panel.a < 1.0 && frosted.background.a < 1.0);
            assert_eq!(frosted.text.a, 1.0);
            assert_eq!(WaldoTheme::from_id(theme.as_str()), Some(theme));
        }
        assert_eq!(WaldoTheme::Dark.toggled_mode_pair(), WaldoTheme::Light);
        assert_eq!(WaldoTheme::Light.toggled_mode_pair(), WaldoTheme::Dark);
        assert_eq!(
            WaldoTheme::IdeaDarcula.toggled_mode_pair(),
            WaldoTheme::IdeaLight
        );
        assert_eq!(WaldoTheme::Nord.toggled_mode_pair(), WaldoTheme::Light);
    }
}
