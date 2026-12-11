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
const APP_ICON_PNG: &[u8] = include_bytes!("../assets/icon.png");
const APP_ICON_SVG: &[u8] = include_bytes!("../assets/logo.svg");
const DESKTOP_ENTRY_TEMPLATE: &str = include_str!("../packaging/linux/io.waldo.mcp.desktop");

pub fn install() -> Result<()> {
    let executable =
        crate::update::executable_path().context("Unable to resolve Waldo executable path")?;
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
