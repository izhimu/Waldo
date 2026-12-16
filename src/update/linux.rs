use super::*;
use std::{
    fs::{self, File, Metadata, Permissions},
    io,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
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

pub(super) struct Installation {
    format: Format,
    path: PathBuf,
    identity: (u64, u64),
}

fn identity(meta: &Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

fn is_effective_root() -> bool {
    // SAFETY: `geteuid` has no preconditions and is always safe to call.
    unsafe { libc::geteuid() == 0 }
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

    pub(super) const fn default_build_tag(&self) -> Option<&'static str> {
        match self.format {
            Format::Tar => Some("1"),
            Format::HeadlessTar => Some("headless"),
            Format::AppImage => Some("appimage"),
            Format::Deb => Some("deb"),
            Format::Rpm => Some("rpm"),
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
                if !is_effective_root() && !Path::new("/usr/bin/pkexec").is_file() {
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

    pub(super) fn can_install_unattended(&self) -> Result<()> {
        match self.format {
            Format::Tar | Format::HeadlessTar | Format::AppImage => {
                let dir = self
                    .path
                    .parent()
                    .context("Unable to determine Waldo installation directory")?;
                ensure!(
                    unix_dir_is_writable(dir),
                    "Waldo installation directory ({}) is not writable by current user",
                    dir.display()
                );
                Ok(())
            }
            Format::Deb | Format::Rpm => {
                ensure!(
                    is_effective_root(),
                    "Remote unattended upgrade is not supported for {} installations when not running as root (requires local polkit authorization)",
                    self.install_format().label()
                );
                Ok(())
            }
        }
    }

    pub(super) fn install(
        &self,
        release: &Release,
        updater: &Updater,
        allow_interactive_elevation: bool,
        on_progress: &mut dyn FnMut(UpdatePhase, u64, u64),
    ) -> Result<()> {
        if !allow_interactive_elevation {
            self.can_install_unattended()?;
        }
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
        download_and_verify_release(release, updater, on_progress, &payload)?;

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
        fs::hard_link(&self.path, &backup)
            .or_else(|_| fs::copy(&self.path, &backup).map(|_| ()))
            .context("Failed to back up current Waldo executable")?;
        fs::rename(backup, dir.join(backup_name))
            .context("Failed to preserve previous Waldo executable")?;
        executable
            .persist(&self.path)
            .context("Failed to atomically replace Waldo executable")?;
        Ok(())
    }

    pub(super) fn apply_cli_post_install(&self, _version: &str) -> Result<()> {
        Ok(())
    }

    pub(super) fn restart(&self, version: &str) -> Result<()> {
        unix_restart_handoff(&self.path, version)
    }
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
                let owner =
                    run_command_output(Command::new("/usr/bin/dpkg-query").arg("-S").arg(path))?;
                ensure!(
                    owner == "waldo: /usr/bin/waldo",
                    "Current /usr/bin/waldo is not owned by the waldo DEB package"
                );
                let state = run_command_output(Command::new("/usr/bin/dpkg-query").args([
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
                let owner = run_command_output(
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
                let info = run_command_output(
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
                let info = run_command_output(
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
        let mut command = if is_effective_root() {
            Command::new(self.manager())
        } else {
            let mut cmd = Command::new("/usr/bin/pkexec");
            cmd.args(["--disable-internal-agent", self.manager()]);
            cmd
        };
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
            .context("Failed to execute system package manager")?;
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
