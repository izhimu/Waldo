//! Linux XDG `.desktop` menu entry, desktop shortcut, and `hicolor` icon installer
//! (`waldo --install-desktop`), supporting portable binaries, AppImages, and system packages.

use std::{
    env, fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::SystemTime,
};

use anyhow::{Context, Result};
use tempfile::NamedTempFile;

pub const APP_ID: &str = "io.waldo.mcp";
const APP_ICON_PNG: &[u8] = include_bytes!("../../assets/icon.png");
const APP_ICON_SVG: &[u8] = include_bytes!("../../assets/logo.svg");
const DESKTOP_ENTRY_TEMPLATE: &str = include_str!("../../packaging/linux/io.waldo.mcp.desktop");

pub fn install() -> Result<()> {
    let executable = crate::platform::paths::executable_path()
        .context("Unable to resolve Waldo executable path")?;
    let executable = executable
        .to_str()
        .context("Waldo executable path must be valid UTF-8")?;
    let home = env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute());
    let data_dir = env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| home.as_ref().map(|home| home.join(".local/share")))
        .context("Neither XDG_DATA_HOME nor HOME is set to an absolute path")?;

    let theme = data_dir.join("icons/hicolor");
    install_file(
        &theme.join(format!("scalable/apps/{APP_ID}.svg")),
        APP_ICON_SVG,
        0o644,
    )?;
    install_file(
        &theme.join(format!("256x256/apps/{APP_ID}.png")),
        APP_ICON_PNG,
        0o644,
    )?;
    install_file(
        &data_dir.join(format!("pixmaps/{APP_ID}.png")),
        APP_ICON_PNG,
        0o644,
    )?;
    if let Ok(dir_file) = fs::File::open(&theme) {
        let _ = dir_file.set_modified(SystemTime::now());
    }

    let filename = format!("{APP_ID}.desktop");
    let entry = render_desktop_entry(executable);
    let menu_entry = data_dir.join("applications").join(&filename);
    install_file(&menu_entry, entry.as_bytes(), 0o644)?;
    println!("Installed application menu entry: {}", menu_entry.display());

    if let Some(desktop) = desktop_directory(home.as_deref()) {
        let shortcut = desktop.join(filename);
        install_file(&shortcut, entry.as_bytes(), 0o755)?;
        let _ = Command::new("gio")
            .args(["set", "-t", "string"])
            .arg(&shortcut)
            .args(["metadata::trusted", "true"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .output();
        println!("Installed desktop shortcut: {}", shortcut.display());
    }
    Ok(())
}

pub fn render_desktop_entry(executable: &str) -> String {
    DESKTOP_ENTRY_TEMPLATE.replacen("Exec=waldo", &format!("Exec={}", exec_value(executable)), 1)
}

pub fn exec_value(executable: &str) -> String {
    let mut value = String::new();
    // '=' is disallowed in the executable name by the Desktop Entry spec, and some launchers check it before expanding '%%'.
    if executable.contains(['=', '%']) {
        value.push_str(r#"/bin/sh -c "exec \\"\\$1\\"" waldo "#);
    }
    value.push('"');
    for character in executable.chars() {
        match character {
            '\\' => value.push_str(r"\\\\"),
            '"' | '$' | '`' => {
                value.push_str(r"\\");
                value.push(character);
            }
            '%' => value.push_str("%%"),
            '\n' => value.push_str(r"\n"),
            '\r' => value.push_str(r"\r"),
            '\t' => value.push_str(r"\t"),
            _ => value.push(character),
        }
    }
    value.push('"');
    value
}

fn desktop_directory(home: Option<&Path>) -> Option<PathBuf> {
    Command::new("xdg-user-dir")
        .arg("DESKTOP")
        .stdin(Stdio::null())
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|path| PathBuf::from(path.trim_end_matches('\n')))
        .or_else(|| home.map(|home| home.join("Desktop")))
        .filter(|path| path.is_absolute() && Some(path.as_path()) != home && path.is_dir())
}

fn install_file(path: &Path, contents: &[u8], mode: u32) -> Result<()> {
    let parent = path
        .parent()
        .context("Desktop integration target path has no parent directory")?;
    fs::create_dir_all(parent)
        .with_context(|| format!("Failed to create directory {}", parent.display()))?;
    let mut temporary = NamedTempFile::new_in(parent)?;
    temporary.write_all(contents)?;
    temporary
        .as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    temporary
        .persist(path)
        .with_context(|| format!("Failed to persist {}", path.display()))?;
    Ok(())
}

use crate::platform::fs::clean_canonicalize;
use crate::platform::paths::user_home_dir;

pub(crate) fn system_desktop_entry_exists_in(
    xdg_data_dirs: Option<&std::ffi::OsStr>,
    data_home: &std::path::Path,
) -> bool {
    let raw = xdg_data_dirs
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| std::ffi::OsStr::new("/usr/local/share:/usr/share"));
    let rel = format!("applications/{APP_ID}.desktop");
    let canonical_home = clean_canonicalize(data_home).ok();
    std::env::split_paths(raw)
        .filter(|dir| dir.is_absolute() && dir != data_home)
        .filter(|dir| {
            canonical_home
                .as_ref()
                .is_none_or(|home| clean_canonicalize(dir).ok().as_ref() != Some(home))
        })
        .any(|dir| dir.join(&rel).is_file())
}

#[cfg(target_os = "linux")]
pub(crate) fn should_auto_write_linux_desktop_entry(
    release_build: Option<&str>,
    system_desktop_exists: bool,
) -> bool {
    !system_desktop_exists && matches!(release_build, Some("1" | "appimage"))
}

#[cfg(target_os = "linux")]
pub fn ensure_linux_desktop_integration() {
    let data_home = std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| user_home_dir().join(".local").join("share"));

    let system_desktop_exists =
        system_desktop_entry_exists_in(std::env::var_os("XDG_DATA_DIRS").as_deref(), &data_home);
    if system_desktop_exists {
        // System package (.deb / .rpm) already provides icons and /usr/share/applications/io.waldo.mcp.desktop.
        return;
    }

    let svg_path = data_home
        .join("icons/hicolor/scalable/apps")
        .join(format!("{APP_ID}.svg"));
    let png_path = data_home
        .join("icons/hicolor/256x256/apps")
        .join(format!("{APP_ID}.png"));
    let pixmap_path = data_home.join("pixmaps").join(format!("{APP_ID}.png"));

    let write_if_changed = |path: &std::path::Path, bytes: &[u8]| -> bool {
        if std::fs::read(path).ok().as_deref() == Some(bytes) {
            return false;
        }
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(path, bytes).is_ok()
    };

    let mut icons_changed = false;
    icons_changed |= write_if_changed(&svg_path, APP_ICON_SVG);
    icons_changed |= write_if_changed(&png_path, APP_ICON_PNG);
    icons_changed |= write_if_changed(&pixmap_path, APP_ICON_PNG);

    let mut desktop_changed = false;
    if should_auto_write_linux_desktop_entry(
        option_env!("WALDO_RELEASE_BUILD"),
        system_desktop_exists,
    ) {
        let desktop_path = data_home
            .join("applications")
            .join(format!("{APP_ID}.desktop"));
        let exe_str = crate::platform::paths::executable_path()
            .ok()
            .and_then(|p| clean_canonicalize(&p).ok().or(Some(p)))
            .and_then(|p| p.to_str().map(str::to_owned))
            .unwrap_or_else(|| "waldo".to_string());
        let desktop_content = render_desktop_entry(&exe_str);
        desktop_changed = write_if_changed(&desktop_path, desktop_content.as_bytes());
    }

    if icons_changed || desktop_changed {
        let hicolor_dir = data_home.join("icons/hicolor");
        let apps_dir = data_home.join("applications");
        std::thread::spawn(move || {
            if icons_changed {
                let _ = std::process::Command::new("gtk-update-icon-cache")
                    .args(["-f", "-t"])
                    .arg(&hicolor_dir)
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
            if desktop_changed {
                let _ = std::process::Command::new("update-desktop-database")
                    .arg(&apps_dir)
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_desktop_auto_integration_never_hijacks_system_packages_or_source_builds() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let data_home = tmp.path().join("local-share");
        let sys_share = tmp.path().join("usr-share");
        std::fs::create_dir_all(data_home.join("applications")).unwrap();
        std::fs::create_dir_all(sys_share.join("applications")).unwrap();

        // User-level entry inside data_home must never be mistaken for a system-wide package entry.
        std::fs::write(
            data_home
                .join("applications")
                .join(format!("{APP_ID}.desktop")),
            b"[Desktop Entry]\n",
        )
        .unwrap();
        let dirs_with_home = std::env::join_paths([&data_home, &sys_share]).unwrap();
        assert!(!system_desktop_entry_exists_in(
            Some(&dirs_with_home),
            &data_home
        ));

        // Once a system package (.deb / .rpm) entry exists, it is detected properly.
        std::fs::write(
            sys_share
                .join("applications")
                .join(format!("{APP_ID}.desktop")),
            b"[Desktop Entry]\n",
        )
        .unwrap();
        assert!(system_desktop_entry_exists_in(
            Some(&dirs_with_home),
            &data_home
        ));

        // Dev/source builds (`None`) and system package builds (`deb`/`rpm`) never auto-write user `.desktop`.
        assert!(!should_auto_write_linux_desktop_entry(None, false));
        assert!(!should_auto_write_linux_desktop_entry(None, true));
        assert!(!should_auto_write_linux_desktop_entry(Some("deb"), false));
        assert!(!should_auto_write_linux_desktop_entry(Some("rpm"), false));

        // Portable tar/AppImage builds auto-write user `.desktop` only when no system package entry exists.
        assert!(should_auto_write_linux_desktop_entry(Some("1"), false));
        assert!(should_auto_write_linux_desktop_entry(
            Some("appimage"),
            false
        ));
        assert!(!should_auto_write_linux_desktop_entry(Some("1"), true));
        assert!(!should_auto_write_linux_desktop_entry(
            Some("appimage"),
            true
        ));
    }
}
