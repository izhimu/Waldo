//! Persisted desktop window geometry, appearance, blur, and update preferences (`ui.json`).

use crate::platform::fs::write_private_file;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const DEFAULT_WINDOW_WIDTH: u32 = 1060;
pub const DEFAULT_WINDOW_HEIGHT: u32 = 680;
pub const MIN_WINDOW_WIDTH: u32 = 460;
pub const MIN_WINDOW_HEIGHT: u32 = 520;
pub const MAX_WINDOW_WIDTH: u32 = 3840;
pub const MAX_WINDOW_HEIGHT: u32 = 2400;

pub(crate) fn default_true() -> bool {
    true
}

/// Behavior when clicking the main window close button (`✕` or OS window close).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum CloseAction {
    #[default]
    Ask,
    #[serde(
        alias = "hide-to-tray",
        alias = "hide_to_tray",
        alias = "minimize_to_tray",
        alias = "tray"
    )]
    MinimizeToTray,
    Quit,
}

impl CloseAction {
    pub const ALL: [Self; 3] = [Self::Ask, Self::MinimizeToTray, Self::Quit];

    #[inline]
    pub const fn index(self) -> usize {
        match self {
            Self::Ask => 0,
            Self::MinimizeToTray => 1,
            Self::Quit => 2,
        }
    }

    #[inline]
    pub const fn label(self, lang: crate::i18n::Language) -> &'static str {
        let tr = lang.tr();
        match self {
            Self::Ask => tr.close_action_ask,
            Self::MinimizeToTray => tr.close_action_tray,
            Self::Quit => tr.close_action_quit,
        }
    }
}

/// Desktop window geometry, appearance, and software update preferences persisted in `<config_dir>/ui.json`
/// so user-dragged window sizes and update state survive restarts without rewriting `waldo.toml`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PersistedUiState {
    pub window_width: u32,
    pub window_height: u32,
    pub is_dark: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme: Option<String>,
    pub language: crate::i18n::Language,
    #[serde(default = "default_true")]
    pub window_blur: bool,
    #[serde(default)]
    pub reduce_motion: bool,
    #[serde(default)]
    pub close_action: CloseAction,
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped_update_version: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dismissed_task_ids: Vec<String>,
}

impl Default for PersistedUiState {
    fn default() -> Self {
        Self {
            window_width: DEFAULT_WINDOW_WIDTH,
            window_height: DEFAULT_WINDOW_HEIGHT,
            is_dark: true,
            theme: None,
            language: crate::i18n::Language::default(),
            window_blur: true,
            reduce_motion: false,
            close_action: CloseAction::Ask,
            auto_check_updates: true,
            skipped_update_version: None,
            dismissed_task_ids: Vec::new(),
        }
    }
}

impl PersistedUiState {
    pub fn clamped(mut self) -> Self {
        self.window_width = self.window_width.clamp(MIN_WINDOW_WIDTH, MAX_WINDOW_WIDTH);
        self.window_height = self
            .window_height
            .clamp(MIN_WINDOW_HEIGHT, MAX_WINDOW_HEIGHT);
        self.theme = self.theme.and_then(|v| {
            let trimmed = v.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        });
        self.skipped_update_version = self.skipped_update_version.and_then(|v| {
            let trimmed = v.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        });
        let mut seen = std::collections::HashSet::new();
        self.dismissed_task_ids.retain(|id| {
            let trimmed = id.trim();
            !trimmed.is_empty() && seen.insert(trimmed.to_owned())
        });
        if self.dismissed_task_ids.len() > 1024 {
            let drop_cnt = self.dismissed_task_ids.len() - 1024;
            self.dismissed_task_ids.drain(0..drop_cnt);
        }
        self
    }

    pub fn load_or_default(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Self>(&raw).ok())
            .unwrap_or_default()
            .clamped()
    }

    pub fn save_to_file(&self, path: &Path) -> Result<()> {
        let clamped = self.clone().clamped();
        let json = serde_json::to_string_pretty(&clamped).context("Failed to serialize ui.json")?;
        write_private_file(path, &format!("{json}\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn persisted_ui_state_preserves_and_normalizes_update_preferences() {
        let tmp = TempDir::new().expect("tempdir");
        let ui_path = tmp.path().join("ui.json");

        // Legacy ui.json without update fields defaults to auto_check_updates = true
        std::fs::write(
            &ui_path,
            r#"{"window_width":1200,"window_height":800,"is_dark":true,"language":"zh-CN"}"#,
        )
        .unwrap();
        let legacy = PersistedUiState::load_or_default(&ui_path);
        assert!(legacy.window_blur);
        assert!(legacy.auto_check_updates);
        assert_eq!(legacy.skipped_update_version, None);

        // Blank skipped_update_version is normalized to None
        std::fs::write(
            &ui_path,
            r#"{"window_width":1200,"window_height":800,"is_dark":false,"language":"en-US","window_blur":false,"auto_check_updates":false,"skipped_update_version":"   "}"#,
        )
        .unwrap();
        let normalized = PersistedUiState::load_or_default(&ui_path);
        assert!(!normalized.window_blur);
        assert!(!normalized.auto_check_updates);
        assert_eq!(normalized.skipped_update_version, None);

        // Roundtrip with skipped version
        let mut custom = normalized;
        custom.skipped_update_version = Some("0.9.0".to_string());
        custom.save_to_file(&ui_path).unwrap();
        let reloaded = PersistedUiState::load_or_default(&ui_path);
        assert!(!reloaded.window_blur);
        assert!(!reloaded.auto_check_updates);
        assert_eq!(reloaded.skipped_update_version.as_deref(), Some("0.9.0"));
    }
}
