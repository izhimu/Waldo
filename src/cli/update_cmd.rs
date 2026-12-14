//! Interactive and headless CLI self-update command (`waldo update`).

use crate::i18n::Language;
use crate::update::{EditionSwitch, RELEASES_PAGE, UpdatePhase, Updater, format_bytes};
use anyhow::Result;
use std::io::{IsTerminal, Write};

pub(crate) fn run_cli_update(
    check_only: bool,
    assume_yes: bool,
    edition: Option<EditionSwitch>,
) -> Result<()> {
    let lang = Language::detect_env();
    let updater = Updater::default();
    let initial = updater.snapshot();
    let channel = initial
        .install_format
        .map(|f| f.label())
        .unwrap_or_else(|| {
            if cfg!(target_os = "macos") {
                lang.tr().update_channel_macos_dmg
            } else if cfg!(windows) {
                lang.tr().update_channel_windows_zip
            } else {
                lang.tr().update_channel_source_build
            }
        });

    match lang {
        Language::ZhCn => println!(
            "当前版本: Waldo v{} ({channel}) — 正在查询 GitHub Releases…",
            initial.current_version
        ),
        Language::EnUs => println!(
            "Current version: Waldo v{} ({channel}) — checking GitHub Releases…",
            initial.current_version
        ),
    }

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
