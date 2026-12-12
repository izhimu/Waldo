use super::*;
use crate::i18n::Language;

const NEW_VERSION: &str = "0.10.0";
const PACKAGE: &str = "waldo-0.10.0-linux-x86_64";

fn sample_release(bytes: &[u8]) -> Release {
    use sha2::{Digest, Sha256};
    Release {
        version: Version::parse(NEW_VERSION).unwrap(),
        filename: format!("{PACKAGE}.tar.gz"),
        size: bytes.len() as u64,
        sha256: format!("{:x}", Sha256::digest(bytes)),
    }
}

#[test]
fn selects_only_a_newer_stable_release_with_a_verifiable_asset() {
    let manifest = |draft, prerelease, digest| GitHubRelease {
        tag_name: format!("v{NEW_VERSION}"),
        draft,
        prerelease,
        assets: vec![GitHubAsset {
            name: format!("{PACKAGE}.tar.gz"),
            state: "uploaded".into(),
            size: 123,
            digest,
        }],
    };
    let current = Version::parse("0.9.0").unwrap();
    let digest = Some(format!("sha256:{}", "a".repeat(64)));
    assert!(matches!(
        manifest(false, false, digest.clone())
            .select(&current, "linux", "x86_64", Some("1"))
            .unwrap(),
        Check::Available(Release { version, .. }) if version.to_string() == NEW_VERSION
    ));
    assert!(matches!(
        manifest(false, false, digest.clone())
            .select(&current, "linux", "aarch64", Some("1"))
            .unwrap(),
        Check::Unavailable(_)
    ));
    assert!(matches!(
        manifest(false, false, None)
            .select(&current, "linux", "x86_64", Some("1"))
            .unwrap(),
        Check::Unavailable(_)
    ));
    assert!(matches!(
        manifest(false, true, digest.clone())
            .select(&current, "linux", "x86_64", None)
            .unwrap(),
        Check::NoRelease
    ));
    assert!(matches!(
        manifest(false, false, digest)
            .select(&Version::new(0, 11, 0), "linux", "x86_64", None)
            .unwrap(),
        Check::Current
    ));
}

#[test]
fn selects_the_installer_for_the_requested_platform_and_architecture() {
    for (os, arch, build, filename) in [
        ("macos", "aarch64", None, "waldo-0.10.0-macos-aarch64.dmg"),
        ("macos", "x86_64", None, "waldo-0.10.0-macos-x86_64.dmg"),
        (
            "macos",
            "aarch64",
            Some("headless"),
            "waldo-0.10.0-macos-aarch64-headless.tar.gz",
        ),
        ("windows", "x86_64", None, "waldo-0.10.0-windows-x86_64.zip"),
        (
            "windows",
            "x86_64",
            Some("headless"),
            "waldo-0.10.0-windows-x86_64-headless.zip",
        ),
        ("linux", "aarch64", Some("deb"), "waldo_0.10.0_arm64.deb"),
        ("linux", "x86_64", Some("deb"), "waldo_0.10.0_amd64.deb"),
        (
            "linux",
            "x86_64",
            Some("rpm"),
            "waldo-0.10.0-linux-x86_64.rpm",
        ),
        (
            "linux",
            "aarch64",
            Some("appimage"),
            "waldo-0.10.0-linux-aarch64.AppImage",
        ),
        (
            "linux",
            "x86_64",
            Some("1"),
            "waldo-0.10.0-linux-x86_64.tar.gz",
        ),
        (
            "linux",
            "x86_64",
            Some("headless"),
            "waldo-0.10.0-linux-x86_64-headless.tar.gz",
        ),
        (
            "linux",
            "aarch64",
            Some("headless"),
            "waldo-0.10.0-linux-aarch64-headless.tar.gz",
        ),
    ] {
        let manifest = || GitHubRelease {
            tag_name: format!("v{NEW_VERSION}"),
            draft: false,
            prerelease: false,
            assets: vec![GitHubAsset {
                name: filename.into(),
                state: "uploaded".into(),
                size: 123,
                digest: Some(format!("sha256:{}", "a".repeat(64))),
            }],
        };
        let current = Version::new(0, 1, 0);
        assert!(
            matches!(
                manifest().select(&current, os, arch, build).unwrap(),
                Check::Available(_)
            ),
            "expected Available for ({os}, {arch}, {build:?}) -> {filename}"
        );
        assert!(matches!(
            manifest().select(&current, "linux", arch, None).unwrap(),
            Check::Unavailable(_)
        ));
    }
}

#[test]
fn describes_known_and_unknown_download_progress_in_both_languages() {
    let zh = describe_download_progress(Some(512), Some(1024), Language::ZhCn);
    assert_eq!(zh.label, "512 B / 1.0 KiB（50%）");
    assert_eq!(zh.ratio, Some(0.5));

    let en = describe_download_progress(Some(512), Some(1024), Language::EnUs);
    assert_eq!(en.label, "512 B / 1.0 KiB (50%)");
    assert_eq!(en.ratio, Some(0.5));

    let unknown = describe_download_progress(Some(2048), None, Language::EnUs);
    assert_eq!(unknown.label, "Received 2.0 KiB (total size unknown)");
    assert_eq!(unknown.ratio, None);
}

#[test]
fn badge_and_prompt_respect_skipped_version_except_when_ready_to_restart() {
    let mut snap = UpdateSnapshot {
        current_version: "0.1.1".into(),
        target_version: Some("0.2.0".into()),
        install_format: Some(InstallFormat::PortableTar),
        supported: true,
        phase: UpdatePhase::Available,
        downloaded_bytes: None,
        total_bytes: None,
        note: None,
        retryable: false,
    };

    assert_eq!(
        update_badge_state(Some(&snap), None),
        Some(UpdateBadgeState::Available {
            version: "0.2.0".into()
        })
    );
    assert_eq!(update_badge_state(Some(&snap), Some("0.2.0")), None);
    assert_eq!(update_prompt_content(Some(&snap), Some("0.2.0")), None);

    let prompt = update_prompt_content(Some(&snap), Some("0.1.9")).unwrap();
    assert!(prompt.can_install_in_app);
    assert!(!prompt.ready_to_restart);

    snap.phase = UpdatePhase::ReadyToRestart;
    assert_eq!(
        update_badge_state(Some(&snap), Some("0.2.0")),
        Some(UpdateBadgeState::ReadyToRestart {
            version: "0.2.0".into()
        })
    );
    assert!(
        update_prompt_content(Some(&snap), Some("0.2.0"))
            .unwrap()
            .ready_to_restart
    );
}

#[test]
fn checking_excludes_other_operations_and_an_error_can_be_retried() {
    use std::{sync::mpsc, thread};

    let updater = Updater::default();
    let worker = updater.clone();
    let (started, wait_for_start) = mpsc::channel();
    let (finish, wait_for_finish) = mpsc::channel();
    let check = thread::spawn(move || {
        worker.check_with(|| {
            started.send(())?;
            wait_for_finish.recv()?;
            bail!("isolated offline test")
        })
    });
    wait_for_start.recv().unwrap();
    assert_eq!(updater.snapshot().phase, UpdatePhase::Checking);
    assert!(updater.check_with(|| unreachable!()).is_err());
    assert!(updater.install().is_err());
    assert!(!updater.cancel());
    finish.send(()).unwrap();
    assert!(check.join().unwrap().is_err());
    let failed = updater.snapshot();
    assert_eq!(failed.phase, UpdatePhase::Failed);
    assert!(failed.retryable);
    assert_eq!(
        failed.localized_message(Language::EnUs).as_deref(),
        Some("isolated offline test")
    );
    updater.check_with(|| Ok(Check::Current)).unwrap();
    let current = updater.snapshot();
    assert_eq!(current.phase, UpdatePhase::Idle);
    assert!(!current.retryable);
    assert_eq!(current.note, Some(UpdateStatusNote::UpToDate));
    assert!(current.downloaded_bytes.is_none() && current.total_bytes.is_none());
}

#[test]
fn auto_check_keeps_idle_or_available_state_on_transient_errors() {
    let updater = Updater::default();

    assert!(
        updater
            .check_auto_with(|| bail!("offline auto check"))
            .is_err()
    );
    let idle = updater.snapshot();
    assert_eq!(idle.phase, UpdatePhase::Idle);
    assert!(!idle.retryable);

    let available_release = sample_release(b"payload");
    updater
        .check_auto_with(|| Ok(Check::Available(available_release)))
        .unwrap();
    let available = updater.snapshot();
    assert_eq!(available.phase, UpdatePhase::Available);
    assert_eq!(available.target_version.as_deref(), Some(NEW_VERSION));

    assert!(
        updater
            .check_auto_with(|| bail!("transient timeout"))
            .is_err()
    );
    let preserved = updater.snapshot();
    assert_eq!(preserved.phase, UpdatePhase::Available);
    assert_eq!(preserved.target_version.as_deref(), Some(NEW_VERSION));
    assert!(!preserved.retryable);
}

#[test]
fn cross_edition_switch_allows_same_version_headless_to_gui_and_back() {
    let digest = Some(format!("sha256:{}", "b".repeat(64)));
    let make_manifest = || GitHubRelease {
        tag_name: format!("v{NEW_VERSION}"),
        draft: false,
        prerelease: false,
        assets: vec![
            GitHubAsset {
                name: format!("{PACKAGE}.tar.gz"),
                state: "uploaded".into(),
                size: 456,
                digest: digest.clone(),
            },
            GitHubAsset {
                name: format!("{PACKAGE}-headless.tar.gz"),
                state: "uploaded".into(),
                size: 234,
                digest: digest.clone(),
            },
        ],
    };

    // Headless v0.10.0 -> GUI v0.10.0 (`waldo update --gui`) must succeed on the SAME version!
    let (target_build, allow_same) =
        resolve_edition_build_target(Some("headless"), Some(EditionSwitch::Gui)).unwrap();
    assert_eq!(target_build, Some("1"));
    assert!(allow_same);
    let same_ver = Version::parse(NEW_VERSION).unwrap();
    match make_manifest()
        .select_with_policy(&same_ver, "linux", "x86_64", target_build, allow_same)
        .unwrap()
    {
        Check::Available(rel) => assert_eq!(rel.filename, format!("{PACKAGE}.tar.gz")),
        _ => panic!("Expected same-version GUI upgrade asset to be Available"),
    }

    // GUI v0.10.0 -> Headless v0.10.0 (`waldo update --headless`) must also succeed on the SAME version!
    let (h_build, h_same) =
        resolve_edition_build_target(Some("1"), Some(EditionSwitch::Headless)).unwrap();
    assert_eq!(h_build, Some("headless"));
    assert!(h_same);
    match make_manifest()
        .select_with_policy(&same_ver, "linux", "x86_64", h_build, h_same)
        .unwrap()
    {
        Check::Available(rel) => assert_eq!(rel.filename, format!("{PACKAGE}-headless.tar.gz")),
        _ => panic!("Expected same-version Headless switch asset to be Available"),
    }

    // Already on GUI v0.10.0 + `--gui` does NOT needlessly re-download same version
    let (noop_build, noop_same) =
        resolve_edition_build_target(Some("1"), Some(EditionSwitch::Gui)).unwrap();
    assert!(!noop_same);
    assert!(matches!(
        make_manifest()
            .select_with_policy(&same_ver, "linux", "x86_64", noop_build, noop_same)
            .unwrap(),
        Check::Current
    ));
}

#[cfg(target_os = "linux")]
mod linux_tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use std::{fs, os::unix::fs::PermissionsExt, process::Command};

    #[test]
    fn rejects_changed_truncated_and_oversized_downloads() {
        let release = sample_release(b"original");
        for content in [b"modified".as_slice(), b"short", b"original and more"] {
            assert!(
                release
                    .verify_download(content, &mut tempfile::tempfile().unwrap(), |_, _| Ok(()))
                    .is_err()
            );
        }
        release
            .verify_download(
                &b"original"[..],
                &mut tempfile::tempfile().unwrap(),
                |_, _| Ok(()),
            )
            .unwrap();
    }

    fn archive(version: &str) -> Vec<u8> {
        let script = format!("#!/bin/sh\nprintf 'waldo {version}\\n'\n");
        let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o755);
        header.set_size(script.len() as u64);
        tar.append_data(&mut header, format!("{PACKAGE}/waldo"), script.as_bytes())
            .unwrap();
        tar.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn keeps_original_on_failure_and_backs_it_up_on_atomic_install() {
        let dir = tempfile::tempdir().unwrap();
        let installed = dir.path().join("waldo");
        fs::write(&installed, b"old binary").unwrap();
        fs::set_permissions(&installed, fs::Permissions::from_mode(0o755)).unwrap();

        let installation = linux::Installation::portable_fixture(&installed).unwrap();
        let install = |version| {
            let archive = archive(version);
            let release = sample_release(&archive);
            let payload = dir.path().join("payload");
            fs::write(&payload, &archive)?;
            installation.replace(&release, &payload)
        };

        // Version mismatch (`waldo 0.9.0` vs expected `0.10.0`) aborts before touching `installed`
        assert!(install("0.9.0").is_err());
        assert_eq!(fs::read(&installed).unwrap(), b"old binary");
        assert!(!dir.path().join("waldo.previous").exists());

        // Matching version atomically replaces binary and preserves `waldo.previous`
        install(NEW_VERSION).unwrap();
        let output = Command::new(&installed).arg("--version").output().unwrap();
        assert_eq!(output.stdout, format!("waldo {NEW_VERSION}\n").as_bytes());
        assert_eq!(
            fs::read(dir.path().join("waldo.previous")).unwrap(),
            b"old binary"
        );

        // Stale `Installation` identity rejects double-replace without restart
        assert!(
            install(NEW_VERSION).is_err(),
            "stale installation replaced again"
        );
    }
}
