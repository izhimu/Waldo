//! Online release discovery, cryptographic verification, and atomic in-place self-update
//! across Linux (`tar.gz`, `AppImage`, `DEB`, `RPM`), macOS (`DMG` `.app` bundle & Headless `tar.gz`),
//! and Windows (`Portable ZIP`, `Headless ZIP`, and `MSI` installer), backed by `izhimu/Waldo` GitHub Releases.

#[cfg(any(windows, test))]
use std::io::{Seek, SeekFrom};
use std::{
    env,
    fs::File,
    io::{self, Read, Write},
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
#[cfg(any(windows, test))]
use flate2::read::DeflateDecoder;
use flate2::read::GzDecoder;
use reqwest::{StatusCode, blocking::Client, redirect::Policy};
use semver::Version;
use serde::Deserialize;
use sha2::{Digest, Sha256};

pub const RELEASES_PAGE: &str = "https://github.com/izhimu/Waldo/releases";
const LATEST_RELEASE: &str = "https://api.github.com/repos/izhimu/Waldo/releases/latest";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_METADATA: u64 = 1024 * 1024;
const MAX_DOWNLOAD: u64 = 128 * 1024 * 1024;
pub(super) const MAX_EXECUTABLE: u64 = 256 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EditionSwitch {
    Gui,
    Headless,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InstallFormat {
    PortableTar,
    HeadlessTar,
    AppImage,
    Deb,
    Rpm,
    MacOsApp,
    MacOsHeadlessTar,
    WindowsZip,
    WindowsHeadlessZip,
    WindowsMsi,
}

impl InstallFormat {
    pub const fn label(self) -> &'static str {
        match self {
            Self::PortableTar => "Linux tar.gz",
            Self::HeadlessTar => "Linux Headless tar.gz",
            Self::AppImage => "Linux AppImage",
            Self::Deb => "Linux DEB",
            Self::Rpm => "Linux RPM",
            Self::MacOsApp => "macOS App (DMG)",
            Self::MacOsHeadlessTar => "macOS Headless tar.gz",
            Self::WindowsZip => "Windows Portable ZIP",
            Self::WindowsHeadlessZip => "Windows Headless ZIP",
            Self::WindowsMsi => "Windows MSI",
        }
    }

    /// Returns `true` when this installation format never requires an interactive local
    /// system package dialog by format category (used alongside `Updater::ensure_unattended_supported()`
    /// which additionally checks filesystem write permissions on the live target directory).
    pub fn supports_unattended_remote_update(self) -> bool {
        match self {
            Self::PortableTar
            | Self::HeadlessTar
            | Self::AppImage
            | Self::MacOsApp
            | Self::MacOsHeadlessTar
            | Self::WindowsZip
            | Self::WindowsHeadlessZip => true,
            Self::Deb | Self::Rpm => {
                #[cfg(unix)]
                {
                    // SAFETY: `geteuid` has no preconditions and is always safe to call.
                    unsafe { libc::geteuid() == 0 }
                }
                #[cfg(not(unix))]
                {
                    false
                }
            }
            Self::WindowsMsi => false,
        }
    }
}

pub(super) enum DetectError {
    SourceBuild,
    Invalid(anyhow::Error),
}

impl From<anyhow::Error> for DetectError {
    fn from(value: anyhow::Error) -> Self {
        Self::Invalid(value)
    }
}

impl From<io::Error> for DetectError {
    fn from(value: io::Error) -> Self {
        Self::Invalid(value.into())
    }
}

pub enum Check {
    NoRelease,
    Current,
    Unavailable(Version),
    Available(Release),
}

#[derive(Clone, Debug)]
pub struct Release {
    pub version: Version,
    pub filename: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Deserialize)]
struct GitHubRelease {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<GitHubAsset>,
}

#[derive(Deserialize)]
struct GitHubAsset {
    name: String,
    state: String,
    size: u64,
    digest: Option<String>,
}

impl GitHubRelease {
    #[cfg(test)]
    fn select(self, current: &Version, os: &str, arch: &str, build: Option<&str>) -> Result<Check> {
        self.select_with_policy(current, os, arch, build, false)
    }

    fn select_with_policy(
        self,
        current: &Version,
        os: &str,
        arch: &str,
        build: Option<&str>,
        allow_same_version: bool,
    ) -> Result<Check> {
        if self.draft || self.prerelease {
            return Ok(Check::NoRelease);
        }
        let version = self
            .tag_name
            .strip_prefix('v')
            .and_then(|tag| Version::parse(tag).ok())
            .filter(|version| version.pre.is_empty() && version.build.is_empty())
            .context("GitHub stable release tags must use vMAJOR.MINOR.PATCH")?;
        if allow_same_version {
            if version.cmp_precedence(current).is_lt() {
                return Ok(Check::Current);
            }
        } else if version.cmp_precedence(current).is_le() {
            return Ok(Check::Current);
        }

        if !matches!(arch, "x86_64" | "aarch64") {
            return Ok(Check::Unavailable(version));
        }
        let package = format!("waldo-{version}-{os}-{arch}");
        let filename = match (os, build) {
            ("linux", Some("headless")) => format!("{package}-headless.tar.gz"),
            ("linux", Some("deb")) => {
                let deb_arch = match arch {
                    "x86_64" => "amd64",
                    "aarch64" => "arm64",
                    _ => return Ok(Check::Unavailable(version)),
                };
                format!("waldo_{version}_{deb_arch}.deb")
            }
            ("linux", Some("rpm")) => format!("{package}.rpm"),
            ("linux", Some("appimage")) => format!("{package}.AppImage"),
            ("linux", Some("1")) => format!("{package}.tar.gz"),
            ("macos", Some("headless")) => format!("{package}-headless.tar.gz"),
            ("macos", _) => format!("{package}.dmg"),
            ("windows", Some("headless")) if arch == "x86_64" => {
                format!("{package}-headless.zip")
            }
            ("windows", Some("msi")) if arch == "x86_64" => format!("{package}.msi"),
            ("windows", _) if arch == "x86_64" => format!("{package}.zip"),
            _ => return Ok(Check::Unavailable(version)),
        };
        let Some(asset) = self.assets.into_iter().find(|asset| asset.name == filename) else {
            return Ok(Check::Unavailable(version));
        };
        let Some(digest) = asset
            .digest
            .as_deref()
            .and_then(|digest| digest.strip_prefix("sha256:"))
        else {
            return Ok(Check::Unavailable(version));
        };
        if asset.state != "uploaded"
            || asset.size == 0
            || asset.size > MAX_DOWNLOAD
            || digest.len() != 64
            || !digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Ok(Check::Unavailable(version));
        }
        Ok(Check::Available(Release {
            version,
            filename,
            size: asset.size,
            sha256: digest.to_ascii_lowercase(),
        }))
    }
}

pub(super) fn client() -> Result<Client> {
    Ok(Client::builder()
        .user_agent(concat!("Waldo/", env!("CARGO_PKG_VERSION")))
        .https_only(true)
        .connect_timeout(Duration::from_secs(10))
        .redirect(Policy::custom(|attempt| {
            if attempt.previous().len() < 5
                && attempt.url().scheme() == "https"
                && attempt.url().port().is_none()
                && matches!(
                    attempt.url().host_str(),
                    Some(
                        "api.github.com"
                            | "github.com"
                            | "release-assets.githubusercontent.com"
                            | "objects.githubusercontent.com"
                    )
                )
            {
                attempt.follow()
            } else {
                attempt.error("Invalid GitHub release redirect target")
            }
        }))
        .build()?)
}

pub fn check() -> Result<Check> {
    check_for_edition(None)
}

pub fn check_for_edition(edition: Option<EditionSwitch>) -> Result<Check> {
    check_for_build_and_edition(option_env!("WALDO_RELEASE_BUILD"), edition)
}

pub(super) fn check_for_build_and_edition(
    raw_build: Option<&'static str>,
    edition: Option<EditionSwitch>,
) -> Result<Check> {
    let (effective_build, allow_same_version) =
        resolve_edition_build_target_for_os(env::consts::OS, raw_build, edition)?;
    check_at(
        &client()?,
        LATEST_RELEASE,
        effective_build,
        allow_same_version,
    )
}

pub(crate) fn resolve_edition_build_target_for_os(
    os: &str,
    raw_build: Option<&'static str>,
    edition: Option<EditionSwitch>,
) -> Result<(Option<&'static str>, bool)> {
    match (os, raw_build, edition) {
        (_, b, None) => Ok((b, false)),
        ("macos", Some("headless"), Some(EditionSwitch::Gui)) => bail!(
            "macOS Desktop GUI is distributed as a signed Waldo.app bundle (.dmg); download the DMG from GitHub Releases to install the desktop app."
        ),
        ("macos", Some("1" | "macos" | "dmg"), Some(EditionSwitch::Headless)) => bail!(
            "Current installation (Waldo.app) already includes all headless CLI commands (`Waldo.app/Contents/MacOS/waldo serve`)."
        ),
        (_, Some("headless"), Some(EditionSwitch::Gui)) => Ok((Some("1"), true)),
        (_, Some("1"), Some(EditionSwitch::Headless)) => Ok((Some("headless"), true)),
        (_, Some("1"), Some(EditionSwitch::Gui)) => Ok((Some("1"), false)),
        (_, Some("headless"), Some(EditionSwitch::Headless)) => Ok((Some("headless"), false)),
        (_, Some(pkg @ ("deb" | "rpm" | "appimage" | "msi")), Some(EditionSwitch::Gui)) => {
            Ok((Some(pkg), false))
        }
        (_, Some(pkg @ ("deb" | "rpm" | "appimage" | "msi")), Some(EditionSwitch::Headless)) => {
            bail!(
                "Current installation ({pkg}) is a desktop package that already includes all headless commands (`waldo serve`, `waldo node ...`)."
            )
        }
        (_, None, Some(EditionSwitch::Gui)) => Ok((Some("1"), true)),
        (_, None, Some(EditionSwitch::Headless)) => Ok((Some("headless"), true)),
        (_, other, _) => Ok((other, false)),
    }
}

fn check_at(
    client: &Client,
    endpoint: &str,
    target_build: Option<&str>,
    allow_same_version: bool,
) -> Result<Check> {
    let response = client
        .get(endpoint)
        .header(reqwest::header::ACCEPT, "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2026-03-10")
        .timeout(Duration::from_secs(20))
        .send()
        .context("Unable to connect to GitHub Releases")?;
    match response.status() {
        StatusCode::NOT_FOUND => return Ok(Check::NoRelease),
        StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS => {
            bail!("GitHub temporarily rate-limited update queries; please try again later")
        }
        StatusCode::OK => {}
        status => bail!("GitHub Releases API returned HTTP {status}"),
    }
    let mut body = Vec::new();
    response
        .take(MAX_METADATA + 1)
        .read_to_end(&mut body)
        .context("Failed to read GitHub release metadata")?;
    ensure!(
        body.len() as u64 <= MAX_METADATA,
        "GitHub release metadata exceeded size limit"
    );
    let release: GitHubRelease =
        serde_json::from_slice(&body).context("Failed to parse GitHub release metadata")?;
    release.select_with_policy(
        &Version::parse(VERSION)?,
        env::consts::OS,
        env::consts::ARCH,
        target_build,
        allow_same_version,
    )
}

pub(super) fn run_command_output(command: &mut Command) -> Result<String> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let result = command.stdin(Stdio::null()).output().with_context(|| {
        format!(
            "Failed to execute {}",
            command.get_program().to_string_lossy()
        )
    })?;
    ensure!(
        result.status.success(),
        "{} {}: {}",
        command.get_program().to_string_lossy(),
        result.status,
        String::from_utf8_lossy(&result.stderr)
            .trim()
            .chars()
            .take(1024)
            .collect::<String>()
    );
    Ok(String::from_utf8(result.stdout)?.trim_end().to_owned())
}

pub(super) fn verify_version(path: &Path, version: &str) -> Result<()> {
    let actual = run_command_output(Command::new(path).arg("--version"))?;
    ensure!(
        actual == format!("waldo {version}"),
        "Waldo executable check failed or version did not match expected 'waldo {version}' (got '{actual}')"
    );
    Ok(())
}

pub(super) fn download_and_verify_release(
    release: &Release,
    updater: &Updater,
    on_progress: &mut dyn FnMut(UpdatePhase, u64, u64),
    payload: &Path,
) -> Result<()> {
    let mut file = File::create_new(payload)?;
    let url = format!(
        "{RELEASES_PAGE}/download/v{}/{}",
        release.version, release.filename
    );
    let response = client()?
        .get(url)
        .timeout(Duration::from_secs(180))
        .send()
        .map_err(reqwest::Error::without_url)
        .context("Failed to download release archive from GitHub Releases")?;
    ensure!(
        response.status() == StatusCode::OK,
        "GitHub asset download returned HTTP {}",
        response.status()
    );
    release.verify_download(response, &mut file, |phase, bytes| {
        updater.progress(phase, bytes)?;
        on_progress(phase, bytes, release.size);
        Ok(())
    })?;
    file.sync_all()?;
    Ok(())
}

impl Release {
    pub(super) fn verify_download(
        &self,
        source: impl Read,
        file: &mut File,
        mut progress: impl FnMut(UpdatePhase, u64) -> Result<()>,
    ) -> Result<()> {
        let mut source = source.take(self.size + 1);
        let mut digest = Sha256::new();
        let mut bytes = 0;
        let mut buffer = [0; 64 * 1024];
        loop {
            let count = source
                .read(&mut buffer)
                .context("Failed to read release download stream")?;
            if count == 0 {
                break;
            }
            bytes += count as u64;
            ensure!(
                bytes <= self.size,
                "Downloaded archive exceeded GitHub declared size"
            );
            progress(UpdatePhase::Downloading, bytes)?;
            digest.update(&buffer[..count]);
            file.write_all(&buffer[..count])?;
        }
        progress(UpdatePhase::Verifying, bytes)?;
        ensure!(
            bytes == self.size,
            "Downloaded archive size did not match GitHub metadata"
        );
        ensure!(
            format!("{:x}", digest.finalize()) == self.sha256,
            "Release archive SHA-256 checksum verification failed"
        );
        Ok(())
    }

    pub(super) fn extract_executable(&self, archive: impl Read, output: &mut File) -> Result<()> {
        let package = self
            .filename
            .strip_suffix(".tar.gz")
            .context("Not a portable .tar.gz release archive")?;
        let expected = format!("{package}/waldo");
        let mut archive =
            tar::Archive::new(GzDecoder::new(archive).take(MAX_EXECUTABLE + 1024 * 1024));
        let mut found = false;
        // Read only the exact expected regular file; never extract archive paths or permissions directly to disk.
        for entry in archive.entries()?.raw(true) {
            let mut entry = entry?;
            if entry.path_bytes().as_ref() != expected.as_bytes() {
                continue;
            }
            ensure!(
                !found && entry.header().entry_type().is_file(),
                "Invalid waldo binary entry inside release archive"
            );
            let size = entry.size();
            ensure!(
                (1..=MAX_EXECUTABLE).contains(&size),
                "Invalid waldo binary size inside release archive"
            );
            ensure!(
                io::copy(&mut entry, output)? == size,
                "Truncated waldo binary entry inside release archive"
            );
            found = true;
        }
        ensure!(found, "Release archive is missing the waldo executable");
        Ok(())
    }

    /// Extracts a single named executable (e.g. `waldo.exe`) from a SHA-256-verified `.zip` archive
    /// by reading the authoritative Central Directory (handling Store & Deflate + bit-3 streaming
    /// data descriptors), enforcing size bounds and CRC-32 integrity without extracting arbitrary paths.
    #[cfg(any(windows, test))]
    pub(super) fn extract_zip_executable<R: Read + Seek>(
        &self,
        mut archive: R,
        binary_name: &str,
        output: &mut File,
    ) -> Result<()> {
        let package_stem = self
            .filename
            .strip_suffix(".zip")
            .context("Not a portable .zip release archive")?;
        let nested_expected = format!("{package_stem}/{binary_name}");

        let file_len = archive.seek(SeekFrom::End(0))?;
        ensure!(
            (22..=MAX_DOWNLOAD).contains(&file_len),
            "Invalid ZIP archive size ({file_len} bytes)"
        );

        let tail_len = file_len.min(22 + 65_535) as usize;
        archive.seek(SeekFrom::Start(file_len - tail_len as u64))?;
        let mut tail = vec![0u8; tail_len];
        archive.read_exact(&mut tail)?;

        let mut eocd_pos = None;
        for pos in (0..=tail_len - 22).rev() {
            if tail[pos..pos + 4] == [0x50, 0x4b, 0x05, 0x06] {
                let comment_len = u16::from_le_bytes([tail[pos + 20], tail[pos + 21]]) as usize;
                if pos + 22 + comment_len == tail_len {
                    eocd_pos = Some(pos);
                    break;
                }
            }
        }
        let pos = eocd_pos.context("Invalid ZIP archive: missing End of Central Directory")?;
        let eocd = &tail[pos..pos + 22];
        let total_entries = u16::from_le_bytes([eocd[10], eocd[11]]) as usize;
        let cd_size = u32::from_le_bytes([eocd[12], eocd[13], eocd[14], eocd[15]]) as u64;
        let cd_offset = u32::from_le_bytes([eocd[16], eocd[17], eocd[18], eocd[19]]) as u64;
        ensure!(
            cd_size <= 16 * 1024 * 1024 && cd_offset.saturating_add(cd_size) <= file_len,
            "Invalid ZIP Central Directory bounds"
        );

        archive.seek(SeekFrom::Start(cd_offset))?;
        let mut cd = vec![0u8; cd_size as usize];
        archive.read_exact(&mut cd)?;

        struct ZipEntryMeta {
            method: u16,
            crc32: u32,
            comp_size: u64,
            uncomp_size: u64,
            local_offset: u64,
        }

        let mut matched: Option<ZipEntryMeta> = None;
        let mut cursor = 0usize;
        for _ in 0..total_entries {
            ensure!(
                cursor + 46 <= cd.len() && cd[cursor..cursor + 4] == [0x50, 0x4b, 0x01, 0x02],
                "Malformed ZIP Central Directory entry header"
            );
            let flags = u16::from_le_bytes([cd[cursor + 8], cd[cursor + 9]]);
            let method = u16::from_le_bytes([cd[cursor + 10], cd[cursor + 11]]);
            let crc32 = u32::from_le_bytes([
                cd[cursor + 16],
                cd[cursor + 17],
                cd[cursor + 18],
                cd[cursor + 19],
            ]);
            let comp_size = u32::from_le_bytes([
                cd[cursor + 20],
                cd[cursor + 21],
                cd[cursor + 22],
                cd[cursor + 23],
            ]) as u64;
            let uncomp_size = u32::from_le_bytes([
                cd[cursor + 24],
                cd[cursor + 25],
                cd[cursor + 26],
                cd[cursor + 27],
            ]) as u64;
            let name_len = u16::from_le_bytes([cd[cursor + 28], cd[cursor + 29]]) as usize;
            let extra_len = u16::from_le_bytes([cd[cursor + 30], cd[cursor + 31]]) as usize;
            let comment_len = u16::from_le_bytes([cd[cursor + 32], cd[cursor + 33]]) as usize;
            let local_offset = u32::from_le_bytes([
                cd[cursor + 42],
                cd[cursor + 43],
                cd[cursor + 44],
                cd[cursor + 45],
            ]) as u64;

            let name_end = cursor
                .checked_add(46)
                .and_then(|n| n.checked_add(name_len))
                .context("ZIP entry filename overflow")?;
            let next_cursor = name_end
                .checked_add(extra_len)
                .and_then(|n| n.checked_add(comment_len))
                .context("ZIP entry metadata overflow")?;
            ensure!(next_cursor <= cd.len(), "Truncated ZIP Central Directory");

            if let Ok(raw_name) = std::str::from_utf8(&cd[cursor + 46..name_end]) {
                let normalized = raw_name.replace('\\', "/");
                if normalized.eq_ignore_ascii_case(binary_name)
                    || normalized.eq_ignore_ascii_case(&nested_expected)
                {
                    ensure!(
                        matched.is_none(),
                        "Duplicate '{binary_name}' entry inside release ZIP archive"
                    );
                    ensure!(
                        (flags & 0x0001) == 0,
                        "Encrypted ZIP entries are not supported"
                    );
                    ensure!(
                        matches!(method, 0 | 8),
                        "Unsupported ZIP compression method ({method})"
                    );
                    ensure!(
                        (1..=MAX_EXECUTABLE).contains(&uncomp_size),
                        "Invalid '{binary_name}' size inside release ZIP archive"
                    );
                    matched = Some(ZipEntryMeta {
                        method,
                        crc32,
                        comp_size,
                        uncomp_size,
                        local_offset,
                    });
                }
            }
            cursor = next_cursor;
        }

        let entry =
            matched.with_context(|| format!("Release ZIP archive is missing '{binary_name}'"))?;

        ensure!(
            entry.local_offset.saturating_add(30) <= file_len,
            "Invalid ZIP Local File Header offset"
        );
        archive.seek(SeekFrom::Start(entry.local_offset))?;
        let mut lfh = [0u8; 30];
        archive.read_exact(&mut lfh)?;
        ensure!(
            lfh[0..4] == [0x50, 0x4b, 0x03, 0x04],
            "Malformed ZIP Local File Header signature"
        );
        let lfh_name_len = u16::from_le_bytes([lfh[26], lfh[27]]) as u64;
        let lfh_extra_len = u16::from_le_bytes([lfh[28], lfh[29]]) as u64;
        let data_offset = entry
            .local_offset
            .saturating_add(30)
            .saturating_add(lfh_name_len)
            .saturating_add(lfh_extra_len);
        ensure!(
            data_offset.saturating_add(entry.comp_size) <= file_len,
            "Truncated ZIP compressed data stream"
        );

        archive.seek(SeekFrom::Start(data_offset))?;
        let limited = archive.take(entry.comp_size);
        let mut reader: Box<dyn Read> = match entry.method {
            0 => Box::new(limited),
            8 => Box::new(DeflateDecoder::new(limited)),
            _ => unreachable!(),
        };

        let mut hasher = crc32fast::Hasher::new();
        let mut total_written = 0u64;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = reader
                .read(&mut buf)
                .context("Failed to decompress release ZIP entry")?;
            if n == 0 {
                break;
            }
            total_written = total_written.saturating_add(n as u64);
            ensure!(
                total_written <= entry.uncomp_size,
                "Decompressed ZIP entry exceeded declared size"
            );
            hasher.update(&buf[..n]);
            output.write_all(&buf[..n])?;
        }
        ensure!(
            total_written == entry.uncomp_size,
            "Truncated decompressed ZIP entry ({total_written} != {})",
            entry.uncomp_size
        );
        ensure!(
            hasher.finalize() == entry.crc32,
            "Release ZIP entry CRC-32 integrity check failed"
        );
        Ok(())
    }
}

pub(crate) fn collect_relaunch_cli_args() -> Vec<std::ffi::OsString> {
    let mut out = Vec::new();
    let mut it = env::args_os().skip(1);
    while let Some(arg) = it.next() {
        let s = arg.to_string_lossy();
        if s == "--after-update" || s.starts_with("--after-update-pid=") {
            continue;
        }
        if s == "--after-update-pid" {
            let _ = it.next();
            continue;
        }
        out.push(arg);
    }
    out
}

pub(super) fn collect_gui_relaunch_args() -> Vec<std::ffi::OsString> {
    let args = collect_relaunch_cli_args();
    if let Some(first) = args.first() {
        let s = first.to_string_lossy();
        if matches!(
            s.as_ref(),
            "serve" | "stdio" | "init" | "check" | "update" | "node" | "oauth"
        ) {
            return Vec::new();
        }
    }
    args
}

#[cfg(unix)]
pub(super) fn unix_dir_is_writable(dir: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let Ok(c_path) = CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c_path` is a valid NUL-terminated path string.
    unsafe { libc::access(c_path.as_ptr(), libc::W_OK | libc::X_OK) == 0 }
}

#[cfg(unix)]
pub(super) fn unix_restart_handoff(path: &Path, version: &str) -> Result<()> {
    use std::os::{fd::OwnedFd, unix::net::UnixStream};
    use std::sync::Mutex;

    // Keep the writer alive through GPUI teardown (HTTP port & tray release) until actual process exit.
    static HANDOFF: Mutex<Option<UnixStream>> = Mutex::new(None);
    let mut handoff = HANDOFF.lock().unwrap();
    ensure!(handoff.is_none(), "Restart is already scheduled");
    verify_version(path, version)?;
    let (mut parent, child) = UnixStream::pair()?;
    parent.set_read_timeout(Some(Duration::from_secs(20)))?;
    let mut process = Command::new(path)
        .arg("--after-update")
        .args(collect_gui_relaunch_args())
        .stdin(Stdio::from(OwnedFd::from(child)))
        .spawn()
        .context("Failed to launch updated Waldo process")?;
    let mut ready = [0; 1];
    let handshake = parent
        .read_exact(&mut ready)
        .context("Updated Waldo process did not acknowledge startup")
        .and_then(|()| {
            ensure!(ready == [1], "Invalid restart handshake from updated Waldo");
            Ok(())
        });
    if let Err(error) = handshake {
        drop(parent);
        let _ = process.kill();
        let _ = process.wait();
        return Err(error);
    }
    parent.write_all(&[1])?;
    *handoff = Some(parent);
    Ok(())
}

/// The new executable confirms startup before the old GUI tears down its HTTP server & tray;
/// blocking until EOF guarantees the old process has exited and released its listen port before the new GUI binds it.
#[cfg(unix)]
pub fn wait_for_old_desktop() -> Result<()> {
    use std::os::{fd::AsFd, unix::net::UnixStream};

    let mut parent = UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?);
    parent.write_all(&[1])?;
    let mut commit = [0; 1];
    parent.read_exact(&mut commit)?;
    ensure!(commit == [1], "Restart commit byte not confirmed");
    ensure!(
        parent.read(&mut commit)? == 0,
        "Invalid restart handoff stream"
    );
    Ok(())
}

/// On Windows, waits for the old Waldo PID to finish tearing down its HTTP socket, `.waldo.lock`,
/// and system tray icon before the newly spawned process initializes single-instance resources.
#[cfg(windows)]
pub fn wait_for_old_process_pid(old_pid: u32) {
    if old_pid == 0 || old_pid == std::process::id() {
        return;
    }
    const SYNCHRONIZE: u32 = 0x0010_0000;
    unsafe extern "system" {
        fn OpenProcess(
            dw_desired_access: u32,
            b_inherit_handle: i32,
            dw_process_id: u32,
        ) -> *mut core::ffi::c_void;
        fn WaitForSingleObject(h_handle: *mut core::ffi::c_void, dw_milliseconds: u32) -> u32;
        fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
    }
    // SAFETY: `OpenProcess` with `SYNCHRONIZE` returns NULL if the PID already exited; valid handles
    // are waited on with a bounded 20s timeout and closed immediately via `CloseHandle`.
    unsafe {
        let handle = OpenProcess(SYNCHRONIZE, 0, old_pid);
        if !handle.is_null() {
            let _ = WaitForSingleObject(handle, 20_000);
            let _ = CloseHandle(handle);
        }
    }
    std::thread::sleep(Duration::from_millis(120));
}

pub use crate::platform::paths::executable_path;

/// Opens an HTTPS URL in the user's default system browser without shell interpolation.
pub fn open_https_url(url: &str) -> Result<()> {
    ensure!(url.starts_with("https://"), "Only HTTPS URLs can be opened");
    #[cfg(target_os = "linux")]
    let mut cmd = {
        let mut c = Command::new("xdg-open");
        c.arg(url);
        c
    };
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = Command::new("open");
        c.arg(url);
        c
    };
    #[cfg(windows)]
    let mut cmd = {
        let mut c = Command::new("rundll32.exe");
        c.arg("url.dll,FileProtocolHandler").arg(url);
        c
    };
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .context("Failed to launch default web browser")?;
    Ok(())
}

pub fn open_releases_page() -> Result<()> {
    open_https_url(RELEASES_PAGE)
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

mod controller;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

pub use controller::{
    DownloadProgress, UpdateBadgeState, UpdatePhase, UpdatePromptContent, UpdateSnapshot,
    UpdateStatusNote, Updater, describe_download_progress, update_badge_state,
    update_prompt_content,
};

#[cfg(test)]
mod tests;
