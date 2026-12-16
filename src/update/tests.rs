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
            Some("1"),
            "waldo-0.10.0-windows-x86_64.zip",
        ),
        (
            "windows",
            "x86_64",
            Some("msi"),
            "waldo-0.10.0-windows-x86_64.msi",
        ),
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

    // Headless v0.10.0 -> GUI v0.10.0 (`waldo update --gui`) must succeed on the SAME version on Linux & Windows!
    let (target_build, allow_same) =
        resolve_edition_build_target_for_os("linux", Some("headless"), Some(EditionSwitch::Gui))
            .unwrap();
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
        resolve_edition_build_target_for_os("linux", Some("1"), Some(EditionSwitch::Headless))
            .unwrap();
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
        resolve_edition_build_target_for_os("linux", Some("1"), Some(EditionSwitch::Gui)).unwrap();
    assert!(!noop_same);
    assert!(matches!(
        make_manifest()
            .select_with_policy(&same_ver, "linux", "x86_64", noop_build, noop_same)
            .unwrap(),
        Check::Current
    ));

    // macOS Headless <-> App Bundle DMG cross-edition switch fails gracefully with guidance
    assert!(
        resolve_edition_build_target_for_os("macos", Some("headless"), Some(EditionSwitch::Gui))
            .is_err()
    );
    assert!(
        resolve_edition_build_target_for_os("macos", Some("1"), Some(EditionSwitch::Headless))
            .is_err()
    );
    // Windows MSI -> Headless switch fails gracefully just like DEB/RPM
    assert!(
        resolve_edition_build_target_for_os("windows", Some("msi"), Some(EditionSwitch::Headless))
            .is_err()
    );
    // Windows Portable ZIP <-> Headless ZIP cross-edition switch succeeds
    assert_eq!(
        resolve_edition_build_target_for_os("windows", Some("headless"), Some(EditionSwitch::Gui))
            .unwrap(),
        (Some("1"), true)
    );
}

#[test]
fn extracts_store_and_deflate_zip_executables_and_verifies_crc32() {
    use flate2::{Compression, write::DeflateEncoder};
    use std::io::{Cursor, Write};

    fn build_test_zip(entries: &[(&str, u16, &[u8], bool)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(name, method, raw, streaming_flag) in entries {
            let crc = crc32fast::hash(raw);
            let comp = match method {
                0 => raw.to_vec(),
                8 => {
                    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                    enc.write_all(raw).unwrap();
                    enc.finish().unwrap()
                }
                _ => unreachable!(),
            };
            let local_offset = out.len() as u32;
            let flags: u16 = if streaming_flag { 0x0008 } else { 0x0000 };
            // Local File Header (when bit 3 is set, LFH crc/sizes are 0 just like .NET ZipArchive)
            out.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04]);
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&(if streaming_flag { 0 } else { crc }).to_le_bytes());
            out.extend_from_slice(
                &(if streaming_flag { 0 } else { comp.len() as u32 }).to_le_bytes(),
            );
            out.extend_from_slice(
                &(if streaming_flag { 0 } else { raw.len() as u32 }).to_le_bytes(),
            );
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&comp);
            if streaming_flag {
                out.extend_from_slice(&[0x50, 0x4b, 0x07, 0x08]);
                out.extend_from_slice(&crc.to_le_bytes());
                out.extend_from_slice(&(comp.len() as u32).to_le_bytes());
                out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            }

            // Central Directory Header (authoritative CRC & sizes)
            cd.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02]);
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&flags.to_le_bytes());
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&(comp.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(raw.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&local_offset.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_offset = out.len() as u32;
        let cd_size = cd.len() as u32;
        out.extend_from_slice(&cd);
        // EOCD
        out.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    let payload = b"MZ-simulated-waldo-windows-binary-payload-v0.10.0";
    let zip_bytes = build_test_zip(&[
        ("README.md", 0, b"# Waldo\n", false),
        ("waldo.exe", 8, payload, true),
    ]);
    let rel = Release {
        version: Version::parse(NEW_VERSION).unwrap(),
        filename: "waldo-0.10.0-windows-x86_64.zip".into(),
        size: zip_bytes.len() as u64,
        sha256: "0".repeat(64),
    };

    let mut extracted = tempfile::tempfile().unwrap();
    rel.extract_zip_executable(Cursor::new(&zip_bytes), "waldo.exe", &mut extracted)
        .unwrap();
    use std::io::Seek;
    extracted.seek(std::io::SeekFrom::Start(0)).unwrap();
    let mut got = Vec::new();
    extracted.read_to_end(&mut got).unwrap();
    assert_eq!(got, payload);

    // Corrupting a compressed byte inside entry 1's payload (offset >= 86) must trigger CRC-32 / deflate failure
    let mut corrupted = zip_bytes.clone();
    let corrupt_idx = 90;
    corrupted[corrupt_idx] ^= 0xff;
    assert!(
        rel.extract_zip_executable(
            Cursor::new(&corrupted),
            "waldo.exe",
            &mut tempfile::tempfile().unwrap()
        )
        .is_err()
    );

    // Archive without waldo.exe must error
    let missing_zip = build_test_zip(&[("README.md", 0, b"only readme", false)]);
    assert!(
        rel.extract_zip_executable(
            Cursor::new(&missing_zip),
            "waldo.exe",
            &mut tempfile::tempfile().unwrap()
        )
        .is_err()
    );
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
