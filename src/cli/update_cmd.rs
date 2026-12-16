//! Interactive and headless CLI self-update command (`waldo update`).

use crate::i18n::Language;
use crate::update::{EditionSwitch, RELEASES_PAGE, UpdatePhase, Updater, format_bytes};
use anyhow::Result;
use std::io::{IsTerminal, Write};
#[cfg(any(target_os = "linux", test))]
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
const SYSTEMD_SERVICE_NAME: &str = "waldo.service";

/// Extract the effective executable path from `ExecStart=` directives in `[Service]`.
#[cfg(any(target_os = "linux", test))]
fn parse_systemd_exec_start(unit_content: &str) -> Option<PathBuf> {
    let mut in_service = false;
    let mut exec_start = None;
    for raw_line in unit_content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_service = line == "[Service]";
            continue;
        }
        if !in_service {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim() != "ExecStart" {
            continue;
        }
        let mut val = value.trim();
        if val.is_empty() {
            exec_start = None;
            continue;
        }
        val = val
            .trim_start_matches(['-', '@', ':', '+', '!'])
            .trim_start();
        let exe_str = if let Some(rest) = val.strip_prefix('"') {
            rest.split_once('"').map(|(quoted, _)| quoted)?
        } else if let Some(rest) = val.strip_prefix('\'') {
            rest.split_once('\'').map(|(quoted, _)| quoted)?
        } else {
            val.split_whitespace().next()?
        };
        if !exe_str.is_empty() {
            exec_start = Some(PathBuf::from(exe_str));
        }
    }
    exec_start
}

#[cfg(any(target_os = "linux", test))]
fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => a == b,
    }
}

#[cfg(target_os = "linux")]
fn detect_systemd_waldo_service_bin() -> Option<PathBuf> {
    if let Ok(output) = std::process::Command::new("systemctl")
        .args(["--no-pager", "cat", SYSTEMD_SERVICE_NAME])
        .stdin(std::process::Stdio::null())
        .output()
        && output.status.success()
    {
        return parse_systemd_exec_start(&String::from_utf8_lossy(&output.stdout));
    }

    for unit_path in [
        Path::new("/etc/systemd/system/waldo.service"),
        Path::new("/usr/lib/systemd/system/waldo.service"),
        Path::new("/lib/systemd/system/waldo.service"),
    ] {
        if let Ok(content) = std::fs::read_to_string(unit_path)
            && let Some(bin) = parse_systemd_exec_start(&content)
        {
            return Some(bin);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn find_other_waldo_binaries_in(current_exe: &Path, candidate_dirs: &[PathBuf]) -> Vec<PathBuf> {
    use std::os::unix::fs::PermissionsExt;

    let mut found = Vec::new();
    let mut seen_canonical = Vec::new();
    if let Ok(cur_canon) = std::fs::canonicalize(current_exe) {
        seen_canonical.push(cur_canon);
    }

    for dir in candidate_dirs {
        let candidate = dir.join("waldo");
        let Ok(meta) = std::fs::metadata(&candidate) else {
            continue;
        };
        if !meta.is_file() || (meta.permissions().mode() & 0o111) == 0 {
            continue;
        }
        if paths_refer_to_same_file(current_exe, &candidate) {
            continue;
        }
        let canon = std::fs::canonicalize(&candidate).unwrap_or_else(|_| candidate.clone());
        if !seen_canonical.iter().any(|p| p == &canon) {
            seen_canonical.push(canon);
            found.push(candidate);
        }
    }
    found
}

#[cfg(target_os = "linux")]
fn find_other_waldo_binaries(current_exe: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    dirs.push(PathBuf::from("/usr/local/bin"));
    dirs.push(PathBuf::from("/usr/bin"));
    if let Some(home) = std::env::var_os("HOME") {
        dirs.push(PathBuf::from(home).join(".local/bin"));
    }
    find_other_waldo_binaries_in(current_exe, &dirs)
}

#[cfg(target_os = "linux")]
fn is_effective_root() -> bool {
    // SAFETY: `geteuid` is always safe to call and has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

#[cfg(target_os = "linux")]
fn is_systemd_service_active(service: &str) -> bool {
    std::process::Command::new("systemctl")
        .args(["is-active", "--quiet", service])
        .status()
        .is_ok_and(|st| st.success())
}

#[cfg(target_os = "linux")]
fn restart_systemd_service(service: &str) -> Result<()> {
    let output = std::process::Command::new("systemctl")
        .args(["restart", service])
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!(
            "systemctl restart {service} failed ({}): {}",
            output.status,
            stderr.trim()
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn print_linux_install_warnings(
    lang: Language,
    current_exe: Option<&Path>,
    service_bin: Option<&Path>,
) {
    let Some(cur) = current_exe else {
        return;
    };
    if let Some(svc) = service_bin
        && !paths_refer_to_same_file(cur, svc)
    {
        match lang {
            Language::ZhCn => {
                eprintln!(
                    "警告：systemd 服务 waldo.service 正在使用 {}，与当前命令 {} 不一致！",
                    svc.display(),
                    cur.display()
                );
                eprintln!(
                    "  本次 `waldo update` 不会升级该服务。请改用：sudo {} update --yes",
                    svc.display()
                );
            }
            Language::EnUs => {
                eprintln!(
                    "Warning: systemd unit waldo.service runs {}, which differs from current binary {}!",
                    svc.display(),
                    cur.display()
                );
                eprintln!(
                    "  This `waldo update` will NOT upgrade the service. Run instead: sudo {} update --yes",
                    svc.display()
                );
            }
        }
    }

    let other_bins: Vec<PathBuf> = find_other_waldo_binaries(cur)
        .into_iter()
        .filter(|p| service_bin.is_none_or(|svc| !paths_refer_to_same_file(p, svc)))
        .collect();
    if !other_bins.is_empty() {
        let joined = other_bins
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ");
        match lang {
            Language::ZhCn => eprintln!(
                "提示：检测到系统中还存在其他 waldo 可执行文件（{joined}），注意排查 PATH 遮蔽问题。"
            ),
            Language::EnUs => eprintln!(
                "Note: found additional waldo binaries on this host ({joined}); check PATH shadowing to avoid running a stale binary."
            ),
        }
    }
}

pub(crate) fn run_cli_update(
    check_only: bool,
    assume_yes: bool,
    edition: Option<EditionSwitch>,
) -> Result<()> {
    let lang = Language::detect_env();
    let updater = Updater::default();
    let initial = updater.snapshot();
    let current_exe = std::env::current_exe().ok();
    let exe_suffix = current_exe
        .as_deref()
        .map(|p| format!(" [{}]", p.display()))
        .unwrap_or_default();
    let channel = initial
        .install_format
        .map(|f| f.label())
        .unwrap_or(lang.tr().update_channel_source_build);

    match lang {
        Language::ZhCn => println!(
            "当前版本: Waldo v{} ({channel}){exe_suffix} — 正在查询 GitHub Releases…",
            initial.current_version
        ),
        Language::EnUs => println!(
            "Current version: Waldo v{} ({channel}){exe_suffix} — checking GitHub Releases…",
            initial.current_version
        ),
    }

    #[cfg(target_os = "linux")]
    let service_bin = detect_systemd_waldo_service_bin();
    #[cfg(target_os = "linux")]
    print_linux_install_warnings(lang, current_exe.as_deref(), service_bin.as_deref());

    updater.check_edition(edition)?;
    let snap = updater.snapshot();

    let Some(target) = snap.target_version.as_deref() else {
        if let Some(msg) = snap.localized_message(lang) {
            println!("{msg}");
        }
        return Ok(());
    };

    if !snap.supported || snap.phase != UpdatePhase::Available {
        if let Some(msg) = snap.localized_message(lang) {
            println!("{msg}");
        }
        println!("GitHub Releases: {RELEASES_PAGE}");
        return Ok(());
    }

    if check_only {
        match lang {
            Language::ZhCn => println!(
                "发现可升级新版本: Waldo v{target}（可执行 `waldo update --yes` 直接下载、校验 SHA-256 并升级）。"
            ),
            Language::EnUs => println!(
                "Update available: Waldo v{target} (run `waldo update --yes` to download, verify SHA-256, and install)."
            ),
        }
        return Ok(());
    }

    if !assume_yes {
        if !std::io::stdin().is_terminal() {
            anyhow::bail!(
                "Non-interactive terminal detected; re-run with `waldo update --yes` to confirm upgrading to v{target}"
            );
        }
        match lang {
            Language::ZhCn => {
                print!("发现新版本 Waldo v{target}，是否立即下载、校验 SHA-256 并安装？[y/N]: ")
            }
            Language::EnUs => print!(
                "Waldo v{target} is available. Download, verify SHA-256, and install now? [y/N]: "
            ),
        }
        std::io::stdout().flush()?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            match lang {
                Language::ZhCn => println!("已取消升级。"),
                Language::EnUs => println!("Update cancelled."),
            }
            return Ok(());
        }
    }

    let mut last_bucket: Option<(UpdatePhase, u8)> = None;
    updater.install_with_progress(|phase, done, total| {
        let pct = if total > 0 {
            ((done as f64 / total as f64).clamp(0.0, 1.0) * 100.0).round() as u8
        } else {
            0
        };
        let bucket = (pct / 10) * 10;
        if last_bucket == Some((phase, bucket)) && done < total {
            return;
        }
        last_bucket = Some((phase, bucket));
        match (lang, phase) {
            (Language::ZhCn, UpdatePhase::Downloading) => println!(
                "  正在下载… {} / {} ({pct}%)",
                format_bytes(done),
                format_bytes(total)
            ),
            (Language::EnUs, UpdatePhase::Downloading) => println!(
                "  Downloading… {} / {} ({pct}%)",
                format_bytes(done),
                format_bytes(total)
            ),
            (Language::ZhCn, UpdatePhase::Verifying) => {
                println!("  正在校验文件大小与 SHA-256 摘要…")
            }
            (Language::EnUs, UpdatePhase::Verifying) => {
                println!("  Verifying file size and SHA-256 digest…")
            }
            (Language::ZhCn, UpdatePhase::Installing) => {
                println!("  正在安装并验证新版 Waldo 可执行文件…")
            }
            (Language::EnUs, UpdatePhase::Installing) => {
                println!("  Installing and verifying new Waldo executable…")
            }
            _ => {}
        }
    })?;
    updater.apply_cli_post_install()?;

    #[cfg(target_os = "linux")]
    {
        if let (Some(cur), Some(svc)) = (current_exe.as_deref(), service_bin.as_deref())
            && paths_refer_to_same_file(cur, svc)
            && is_systemd_service_active(SYSTEMD_SERVICE_NAME)
        {
            if is_effective_root() {
                match restart_systemd_service(SYSTEMD_SERVICE_NAME) {
                    Ok(()) => {
                        match lang {
                            Language::ZhCn => println!(
                                "已成功升级至 Waldo v{target}，并已自动重启 {SYSTEMD_SERVICE_NAME} 加载新版本。"
                            ),
                            Language::EnUs => println!(
                                "Successfully upgraded to Waldo v{target} and automatically restarted {SYSTEMD_SERVICE_NAME}."
                            ),
                        }
                        return Ok(());
                    }
                    Err(err) => {
                        match lang {
                            Language::ZhCn => eprintln!(
                                "警告：已升级二进制至 Waldo v{target}，但自动重启 {SYSTEMD_SERVICE_NAME} 失败（{err}）；请手动执行 `sudo systemctl restart waldo`。"
                            ),
                            Language::EnUs => eprintln!(
                                "Warning: upgraded binary to Waldo v{target}, but failed to restart {SYSTEMD_SERVICE_NAME} ({err}); please run `sudo systemctl restart waldo`."
                            ),
                        }
                        return Err(err);
                    }
                }
            } else {
                match lang {
                    Language::ZhCn => println!(
                        "已成功升级至 Waldo v{target}！检测到 {SYSTEMD_SERVICE_NAME} 正在运行，请执行 `sudo systemctl restart waldo` 切换至新版本。"
                    ),
                    Language::EnUs => println!(
                        "Successfully upgraded to Waldo v{target}! {SYSTEMD_SERVICE_NAME} is active; run `sudo systemctl restart waldo` to load the new version."
                    ),
                }
                return Ok(());
            }
        }
    }

    match lang {
        Language::ZhCn => println!(
            "已成功升级至 Waldo v{target}！如有正在运行的 Waldo 桌面端或 `waldo serve` 进程，重启后即切换至新版本。"
        ),
        Language::EnUs => println!(
            "Successfully upgraded to Waldo v{target}! Restart any running Waldo desktop or `waldo serve` process to switch to the new version."
        ),
    }
    Ok(())
}

/// Restarts the currently running Waldo node after `RemoteAdminAction::UpdateNode` has verified
/// and atomically installed a newer binary on disk.
pub(crate) fn restart_running_node_after_remote_update(
    updater: &Updater,
    gui_restart_hook: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
) {
    if let Some(trigger_gui_quit) = gui_restart_hook {
        if let Err(err) = updater.restart() {
            tracing::error!(error = %err, "Failed to hand off GUI restart after remote update");
            return;
        }
        // Signal the GPUI main loop to run `WaldoGuiApp::shutdown_all()` cleanly on the main thread
        // (flushing debounced configs/secrets, removing the wake socket, and tearing down the tray icon).
        trigger_gui_quit();
        let _ = std::thread::Builder::new()
            .name("waldo-gui-restart-watchdog".to_string())
            .spawn(|| {
                std::thread::sleep(std::time::Duration::from_secs(8));
                std::process::exit(0);
            });
        return;
    }

    #[cfg(target_os = "linux")]
    {
        let under_systemd = std::env::var_os("INVOCATION_ID").is_some();
        let matches_unit = match (
            std::env::current_exe().ok(),
            detect_systemd_waldo_service_bin(),
        ) {
            (Some(cur), Some(svc)) => paths_refer_to_same_file(&cur, &svc),
            _ => false,
        };
        if (under_systemd || matches_unit) && is_systemd_service_active(SYSTEMD_SERVICE_NAME) {
            if is_effective_root() && restart_systemd_service(SYSTEMD_SERVICE_NAME).is_ok() {
                tracing::info!(
                    "Triggered systemctl restart {SYSTEMD_SERVICE_NAME} after remote update"
                );
                return;
            }
            if under_systemd {
                tracing::info!(
                    "Exiting with status 75 (EX_TEMPFAIL) so systemd Restart=on-failure loads the upgraded Waldo binary"
                );
                std::process::exit(75);
            }
        }
    }

    let Ok(exe) = crate::update::executable_path() else {
        tracing::error!("Cannot determine executable path for post-update daemon relaunch");
        return;
    };
    let args = crate::update::collect_relaunch_cli_args();

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        tracing::info!(exe = %exe.display(), "Re-executing upgraded Waldo daemon in place");
        let err = std::process::Command::new(&exe).args(&args).exec();
        tracing::error!(error = %err, exe = %exe.display(), "Failed to exec upgraded Waldo binary");
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        match std::process::Command::new(&exe)
            .arg("--after-update-pid")
            .arg(std::process::id().to_string())
            .args(&args)
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            Ok(_) => std::process::exit(0),
            Err(err) => {
                tracing::error!(error = %err, exe = %exe.display(), "Failed to spawn upgraded Windows daemon");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_systemd_exec_start() {
        let unit = r#"
[Unit]
Description=Waldo Headless MCP Server

[Service]
Type=simple
User=root
ExecStart=/usr/local/bin/waldo serve --config /root/.config/waldo/waldo.toml --transport http
Restart=on-failure
"#;
        assert_eq!(
            parse_systemd_exec_start(unit),
            Some(PathBuf::from("/usr/local/bin/waldo"))
        );
    }

    #[test]
    fn parses_prefixed_quoted_and_reset_exec_start() {
        let unit = r#"
# ExecStart=/ignored/comment
[Service]
ExecStart=/old/waldo serve
ExecStart=
ExecStart=-@+"/opt/my waldo/waldo" serve --transport http
"#;
        assert_eq!(
            parse_systemd_exec_start(unit),
            Some(PathBuf::from("/opt/my waldo/waldo"))
        );

        let single_quoted = "[Service]\nExecStart=-'/opt/single quoted/waldo' serve\n";
        assert_eq!(
            parse_systemd_exec_start(single_quoted),
            Some(PathBuf::from("/opt/single quoted/waldo"))
        );
    }

    #[test]
    fn parses_drop_in_reset_from_concatenated_systemctl_cat_output() {
        let unit = r#"
# /etc/systemd/system/waldo.service
[Service]
ExecStart=/usr/local/bin/waldo serve

# /etc/systemd/system/waldo.service.d/override.conf
[Service]
ExecStart=
ExecStart=/opt/waldo serve
"#;
        assert_eq!(
            parse_systemd_exec_start(unit),
            Some(PathBuf::from("/opt/waldo"))
        );
    }

    #[test]
    fn ignores_exec_start_outside_service_section() {
        let unit = r#"
[Unit]
ExecStart=/wrong/section/waldo

[Install]
WantedBy=multi-user.target
"#;
        assert_eq!(parse_systemd_exec_start(unit), None);
    }

    #[test]
    fn paths_refer_to_same_file_matches_identical_files() {
        let tmp = tempfile::tempdir().unwrap();
        let a = tmp.path().join("waldo");
        let b = tmp.path().join("other");
        std::fs::write(&a, b"bin").unwrap();
        std::fs::write(&b, b"bin").unwrap();
        assert!(paths_refer_to_same_file(
            &a,
            &tmp.path().join(".").join("waldo")
        ));
        assert!(!paths_refer_to_same_file(&a, &b));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn detects_duplicate_executable_waldo_binaries_and_ignores_current() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let dir_a = tmp.path().join("bin_a");
        let dir_b = tmp.path().join("bin_b");
        let dir_c = tmp.path().join("bin_c");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();
        std::fs::create_dir_all(&dir_c).unwrap();

        let cur = dir_a.join("waldo");
        let dup = dir_b.join("waldo");
        let non_exec = dir_c.join("waldo");
        std::fs::write(&cur, b"#!/bin/sh\n").unwrap();
        std::fs::write(&dup, b"#!/bin/sh\n").unwrap();
        std::fs::write(&non_exec, b"not executable").unwrap();
        std::fs::set_permissions(&cur, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&dup, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&non_exec, std::fs::Permissions::from_mode(0o644)).unwrap();

        let others =
            find_other_waldo_binaries_in(&cur, &[dir_a.clone(), dir_b.clone(), dir_b, dir_c]);
        assert_eq!(others, vec![dup]);
    }
}
