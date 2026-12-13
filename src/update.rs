//! Online release discovery, cryptographic verification, and atomic in-place self-update
//! modeled after Quaker's release updater (`izhimu/Waldo` GitHub Releases).

#[cfg(target_os = "linux")]
use std::io::Write;
use std::{
    env,
    io::Read,
    path::PathBuf,
    process::{Command, Stdio},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use reqwest::{StatusCode, blocking::Client, redirect::Policy};
use semver::Version;
use serde::Deserialize;
#[cfg(target_os = "linux")]
use sha2::{Digest, Sha256};

pub const RELEASES_PAGE: &str = "https://github.com/izhimu/Waldo/releases";
const LATEST_RELEASE: &str = "https://api.github.com/repos/izhimu/Waldo/releases/latest";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_METADATA: u64 = 1024 * 1024;
const MAX_DOWNLOAD: u64 = 128 * 1024 * 1024;
#[cfg(target_os = "linux")]
const MAX_EXECUTABLE: u64 = 256 * 1024 * 1024;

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
}

impl InstallFormat {
    pub const fn label(self) -> &'static str {
        match self {
            Self::PortableTar => "Linux tar.gz",
            Self::HeadlessTar => "Linux Headless tar.gz",
            Self::AppImage => "Linux AppImage",
            Self::Deb => "Linux DEB",
            Self::Rpm => "Linux RPM",
        }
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

fn client() -> Result<Client> {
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
    let raw_build = option_env!("WALDO_RELEASE_BUILD");
    let (effective_build, allow_same_version) = resolve_edition_build_target(raw_build, edition)?;
    check_at(
        &client()?,
        LATEST_RELEASE,
        effective_build,
        allow_same_version,
    )
}

pub(crate) fn resolve_edition_build_target(
    raw_build: Option<&'static str>,
    edition: Option<EditionSwitch>,
) -> Result<(Option<&'static str>, bool)> {
    match (raw_build, edition) {
        (b, None) => Ok((b, false)),
        (Some("headless"), Some(EditionSwitch::Gui)) => Ok((Some("1"), true)),
        (Some("1"), Some(EditionSwitch::Headless)) => Ok((Some("headless"), true)),
        (Some("1"), Some(EditionSwitch::Gui)) => Ok((Some("1"), false)),
        (Some("headless"), Some(EditionSwitch::Headless)) => Ok((Some("headless"), false)),
        (Some(pkg @ ("deb" | "rpm" | "appimage")), Some(EditionSwitch::Gui)) => {
            Ok((Some(pkg), false))
        }
        (Some(pkg @ ("deb" | "rpm" | "appimage")), Some(EditionSwitch::Headless)) => {
            bail!(
                "Current installation ({pkg}) is a desktop package that already includes all headless commands (`waldo serve`, `waldo node ...`)."
            )
        }
        (None, Some(EditionSwitch::Gui)) => Ok((Some("1"), true)),
        (None, Some(EditionSwitch::Headless)) => Ok((Some("headless"), true)),
        (other, _) => Ok((other, false)),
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

pub use controller::{
    DownloadProgress, UpdateBadgeState, UpdatePhase, UpdatePromptContent, UpdateSnapshot,
    UpdateStatusNote, Updater, describe_download_progress, update_badge_state,
    update_prompt_content,
};
#[cfg(target_os = "linux")]
pub use linux::wait_for_old_desktop;

#[cfg(test)]
mod tests;
