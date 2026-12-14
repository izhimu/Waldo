//! Standard per-user configuration/data directories and AppImage-aware executable path resolution.

use std::{env, path::PathBuf};

pub fn user_home_dir() -> PathBuf {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
    }
}

/// Standard per-user configuration directory (`~/.config/waldo` on Linux,
/// `~/Library/Application Support/waldo` on macOS, `%APPDATA%\waldo` on Windows).
pub fn user_config_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("waldo");
    }
    #[cfg(windows)]
    {
        if let Some(appdata) = std::env::var_os("APPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(appdata).join("waldo");
        }
        user_home_dir().join(".config").join("waldo")
    }
    #[cfg(target_os = "macos")]
    {
        user_home_dir()
            .join("Library")
            .join("Application Support")
            .join("waldo")
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        user_home_dir().join(".config").join("waldo")
    }
}

/// Standard per-user state/data directory (`~/.local/share/waldo` on Linux,
/// `~/Library/Application Support/waldo` on macOS, `%LOCALAPPDATA%\waldo` on Windows).
pub fn user_data_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("waldo");
    }
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(local).join("waldo");
        }
        user_config_dir()
    }
    #[cfg(target_os = "macos")]
    {
        user_config_dir()
    }
    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        user_home_dir().join(".local").join("share").join("waldo")
    }
}

/// Resolves the persistent executable path that users and desktop launchers can re-open
/// (returning the outer `.AppImage` file rather than the ephemeral FUSE mount inside `/tmp`).
pub fn executable_path() -> std::io::Result<PathBuf> {
    let executable = env::current_exe()?;
    #[cfg(target_os = "linux")]
    if option_env!("WALDO_RELEASE_BUILD") == Some("appimage")
        && let (Some(dir), Some(image)) = (env_path("APPDIR"), env_path("APPIMAGE"))
        && dir.join("usr/bin/waldo") == executable
        && image.is_absolute()
    {
        return Ok(image);
    }
    Ok(executable)
}

#[cfg(target_os = "linux")]
fn env_path(key: &str) -> Option<PathBuf> {
    env::var_os(key)
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
}
