use super::*;
use flate2::read::GzDecoder;
use std::{
    fs::{self, File, Metadata, Permissions},
    io,
    os::{
        fd::{AsFd, OwnedFd},
        unix::{
            fs::{MetadataExt, PermissionsExt},
            net::UnixStream,
        },
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Mutex,
};
use tempfile::NamedTempFile;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Tar,
    HeadlessTar,
    AppImage,
    Deb,
    Rpm,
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

pub(super) struct Installation {
    format: Format,
    path: PathBuf,
    identity: (u64, u64),
}

fn identity(meta: &Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

fn output(command: &mut Command) -> Result<String> {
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

fn verify_version(path: &Path, version: &str) -> Result<()> {
    let actual = output(Command::new(path).arg("--version"))?;
    ensure!(
        actual == format!("waldo {version}"),
        "Waldo executable check failed or version did not match expected 'waldo {version}' (got '{actual}')"
    );
    Ok(())
}

impl Installation {
    pub(super) const fn install_format(&self) -> InstallFormat {
        match self.format {
            Format::Tar => InstallFormat::PortableTar,
            Format::HeadlessTar => InstallFormat::HeadlessTar,
            Format::AppImage => InstallFormat::AppImage,
            Format::Deb => InstallFormat::Deb,
            Format::Rpm => InstallFormat::Rpm,
        }
    }

    pub(super) fn detect() -> std::result::Result<Self, DetectError> {
        if !matches!(env::consts::ARCH, "x86_64" | "aarch64") {
            return Err(anyhow::anyhow!(
                "Current CPU architecture ({}) requires manual installation",
                env::consts::ARCH
            )
            .into());
        }
        let exe = env::current_exe()?;
        let (format, path) = match option_env!("WALDO_RELEASE_BUILD") {
            Some("1") => (Format::Tar, exe),
            Some("headless") => (Format::HeadlessTar, exe),
            Some("appimage") => {
                let path = super::executable_path()?;
                if path == exe {
                    return Err(anyhow::anyhow!(
                        "Please launch Waldo from the original AppImage file"
                    )
                    .into());
                }
                (Format::AppImage, path)
            }
            Some(build @ ("deb" | "rpm")) => {
                if exe != Path::new("/usr/bin/waldo") {
                    return Err(
                        anyhow::anyhow!("Executable is not running from /usr/bin/waldo").into(),
                    );
                }
                if !Path::new("/usr/bin/pkexec").is_file() {
                    return Err(anyhow::anyhow!(
                        "polkit (/usr/bin/pkexec) is required for system package upgrades"
                    )
                    .into());
                }
                let format = if build == "deb" {
                    Format::Deb
                } else {
                    Format::Rpm
                };
                if !Path::new(format.manager()).is_file() {
                    return Err(anyhow::anyhow!(
                        "Required system package manager ({}) was not found",
                        format.manager()
                    )
                    .into());
                }
                format.verify_owner(&exe)?;
                (format, exe)
            }
            _ => return Err(DetectError::SourceBuild),
        };
        let meta = fs::symlink_metadata(&path)?;
        if !meta.is_file() {
            return Err(anyhow::anyhow!("Installation path is not a regular file").into());
        }
        if format != Format::AppImage
            && identity(&meta) != identity(&fs::metadata("/proc/self/exe")?)
        {
            return Err(anyhow::anyhow!(
                "Running installation has already been replaced on disk; please restart Waldo"
            )
            .into());
        }
        Ok(Self {
            format,
            path,
            identity: identity(&meta),
        })
    }

    pub(super) fn install(
        &self,
        release: &Release,
        updater: &Updater,
        on_progress: &mut dyn FnMut(UpdatePhase, u64, u64),
    ) -> Result<()> {
        let lock = File::open(&self.path)
            .context("Unable to open installed Waldo binary; please re-check installation")?;
        lock.try_lock()
            .context("Another update is already in progress for this Waldo installation")?;
        self.check_identity()?;
        verify_version(&self.path, VERSION)?;

        let staging = tempfile::Builder::new()
            .prefix("waldo-download-")
            .tempdir()?;
        let payload = staging.path().join(&release.filename);
        let mut file = File::create_new(&payload)?;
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
        drop(file);

        self.check_identity()?;
        updater.progress(UpdatePhase::Installing, release.size)?;
        on_progress(UpdatePhase::Installing, release.size, release.size);

        match self.format {
            Format::Tar | Format::HeadlessTar | Format::AppImage => self.replace(release, &payload),
            format => {
                format.verify_owner(&self.path)?;
                format.verify_package(&payload, &release.version)?;
                format.install_package(&payload)?;
                verify_version(&self.path, &release.version.to_string())
            }
        }
    }

    fn check_identity(&self) -> Result<()> {
        let current = fs::symlink_metadata(&self.path)?;
        ensure!(
            current.is_file() && identity(&current) == self.identity,
            "Current installation has already been replaced on disk; please restart Waldo"
        );
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn portable_fixture(path: &Path) -> Result<Self> {
        Ok(Self {
            format: Format::Tar,
            path: path.to_owned(),
            identity: identity(&path.metadata()?),
        })
    }

    pub(super) fn replace(&self, release: &Release, payload: &Path) -> Result<()> {
        let dir = self
            .path
            .parent()
            .context("Unable to determine Waldo installation directory")?;
        let staging = tempfile::Builder::new()
            .prefix(".waldo-update-")
            .tempdir_in(dir)
            .context("No write permission in Waldo installation directory")?;
        let mut executable = NamedTempFile::new_in(staging.path())?;
        let mut input = File::open(payload)?;
        if matches!(self.format, Format::Tar | Format::HeadlessTar) {
            release.extract_executable(input, executable.as_file_mut())?;
        } else {
            io::copy(&mut input, executable.as_file_mut())?;
        }
        let mode = fs::metadata(&self.path)?.mode() & 0o777;
        executable
            .as_file()
            .set_permissions(Permissions::from_mode(mode))?;
        executable.as_file().sync_all()?;
        // Close the writable descriptor before executing `--version` on the staged binary/image (avoids ETXTBSY).
        let executable = executable.into_temp_path();
        verify_version(executable.as_ref(), &release.version.to_string())?;
        self.check_identity()?;

        let mut backup_name = self
            .path
            .file_name()
            .context("Missing installed binary filename")?
            .to_owned();
        backup_name.push(".previous");
        let backup = staging.path().join("previous");
        fs::hard_link(&self.path, &backup).context("Failed to back up current Waldo executable")?;
        fs::rename(backup, dir.join(backup_name))
            .context("Failed to preserve previous Waldo executable")?;
        executable
            .persist(&self.path)
            .context("Failed to atomically replace Waldo executable")?;
        Ok(())
    }

    pub(super) fn restart(&self, version: &str) -> Result<()> {
        // Keep the writer alive through GPUI teardown (HTTP port & tray release) until actual process exit.
        static HANDOFF: Mutex<Option<UnixStream>> = Mutex::new(None);
        let mut handoff = HANDOFF.lock().unwrap();
        ensure!(handoff.is_none(), "Restart is already scheduled");
        verify_version(&self.path, version)?;
        let (mut parent, child) = UnixStream::pair()?;
        parent.set_read_timeout(Some(Duration::from_secs(20)))?;
        let mut process = Command::new(&self.path)
            .arg("--after-update")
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
}

/// The new executable confirms startup before the old GUI tears down its HTTP server & tray;
/// blocking until EOF guarantees the old process has exited and released its listen port before the new GUI binds it.
pub fn wait_for_old_desktop() -> Result<()> {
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

impl Format {
    fn manager(self) -> &'static str {
        match self {
            Self::Deb => "/usr/bin/apt-get",
            Self::Rpm => "/usr/bin/dnf",
            _ => unreachable!(),
        }
    }

    fn verify_owner(self, path: &Path) -> Result<()> {
        match self {
            Self::Deb => {
                let owner = output(Command::new("/usr/bin/dpkg-query").arg("-S").arg(path))?;
                ensure!(
                    owner == "waldo: /usr/bin/waldo",
                    "Current /usr/bin/waldo is not owned by the waldo DEB package"
                );
                let state = output(Command::new("/usr/bin/dpkg-query").args([
                    "-W",
                    "-f=${Status} ${Version} ${Architecture}",
                    "waldo",
                ]))?;
                ensure!(
                    state == format!("install ok installed {VERSION} {}", deb_arch()),
                    "Installed DEB status, version, or architecture mismatch"
                );
            }
            Self::Rpm => {
                let owner = output(
                    Command::new("/usr/bin/rpm")
                        .args(["-qf", "--qf", "%{NAME} %{VERSION} %{ARCH}"])
                        .arg(path),
                )?;
                ensure!(
                    owner == format!("waldo {VERSION} {}", env::consts::ARCH),
                    "Installed RPM status, version, or architecture mismatch"
                );
            }
            _ => unreachable!(),
        }
        Ok(())
    }

    fn verify_package(self, path: &Path, version: &Version) -> Result<()> {
        match self {
            Self::Deb => {
                let info = output(
                    Command::new("/usr/bin/dpkg-deb")
                        .arg("--show")
                        .arg("--showformat=${Package} ${Version} ${Architecture}")
                        .arg(path),
                )?;
                ensure!(
                    info == format!("waldo {version} {}", deb_arch()),
                    "Downloaded DEB package identity mismatch"
                );
            }
            Self::Rpm => {
                let info = output(
                    Command::new("/usr/bin/rpm")
                        .args(["-qp", "--qf", "%{NAME} %{VERSION} %{ARCH}"])
                        .arg(path),
                )?;
                ensure!(
                    info == format!("waldo {version} {}", env::consts::ARCH),
                    "Downloaded RPM package identity mismatch"
                );
            }
            _ => unreachable!(),
        }
        Ok(())
    }

    fn install_package(self, payload: &Path) -> Result<()> {
        let mut command = Command::new("/usr/bin/pkexec");
        command.args(["--disable-internal-agent", self.manager()]);
        match self {
            Self::Deb => command.args([
                "-y",
                "--no-remove",
                "--only-upgrade",
                "--no-install-recommends",
                "install",
            ]),
            Self::Rpm => command.args(["-y", "upgrade"]),
            _ => unreachable!(),
        };
        let result = command
            .arg(payload)
            .stdin(Stdio::null())
            .output()
            .context("Failed to start polkit authorization (pkexec)")?;
        ensure!(
            !matches!(result.status.code(), Some(126 | 127)),
            "System package authorization was cancelled, denied, or unavailable"
        );
        ensure!(
            result.status.success(),
            "System package installation failed ({}): {}",
            result.status,
            String::from_utf8_lossy(&result.stderr)
                .trim()
                .chars()
                .take(1024)
                .collect::<String>()
        );
        Ok(())
    }
}

fn deb_arch() -> &'static str {
    match env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        _ => "unsupported",
    }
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

    fn extract_executable(&self, archive: impl Read, output: &mut File) -> Result<()> {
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
}
