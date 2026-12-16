use super::*;
use std::{
    fs::{self, File, Metadata, Permissions},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use tempfile::NamedTempFile;

#[derive(Clone, PartialEq, Eq)]
enum Format {
    AppBundle { app_path: PathBuf },
    HeadlessTar,
}

pub(super) struct Installation {
    format: Format,
    exe_path: PathBuf,
    identity: (u64, u64),
}

fn identity(meta: &Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

fn resolve_enclosing_app_bundle(exe: &Path) -> Option<PathBuf> {
    let macos_dir = exe.parent()?;
    if macos_dir.file_name().and_then(|s| s.to_str()) != Some("MacOS") {
        return None;
    }
    let contents_dir = macos_dir.parent()?;
    if contents_dir.file_name().and_then(|s| s.to_str()) != Some("Contents") {
        return None;
    }
    if !contents_dir.join("Info.plist").is_file() {
        return None;
    }
    let app_dir = contents_dir.parent()?;
    let is_app = app_dir
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("app"));
    is_app.then(|| app_dir.to_path_buf())
}

struct DmgMountGuard {
    mount_point: PathBuf,
    active: bool,
}

impl DmgMountGuard {
    fn attach(dmg_path: &Path, mount_point: PathBuf) -> Result<Self> {
        fs::create_dir_all(&mount_point)?;
        run_command_output(
            Command::new("/usr/bin/hdiutil")
                .args([
                    "attach",
                    "-readonly",
                    "-nobrowse",
                    "-noautoopen",
                    "-mountpoint",
                ])
                .arg(&mount_point)
                .arg(dmg_path),
        )
        .context("Failed to mount downloaded macOS DMG disk image")?;
        Ok(Self {
            mount_point,
            active: true,
        })
    }

    fn detach_now(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let ok = Command::new("/usr/bin/hdiutil")
            .arg("detach")
            .arg(&self.mount_point)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|st| st.success());
        if !ok {
            let _ = Command::new("/usr/bin/hdiutil")
                .args(["detach", "-force"])
                .arg(&self.mount_point)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

impl Drop for DmgMountGuard {
    fn drop(&mut self) {
        self.detach_now();
    }
}

impl Installation {
    pub(super) const fn install_format(&self) -> InstallFormat {
        match self.format {
            Format::AppBundle { .. } => InstallFormat::MacOsApp,
            Format::HeadlessTar => InstallFormat::MacOsHeadlessTar,
        }
    }

    pub(super) const fn default_build_tag(&self) -> Option<&'static str> {
        match self.format {
            Format::AppBundle { .. } => Some("1"),
            Format::HeadlessTar => Some("headless"),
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
        let exe = fs::canonicalize(env::current_exe()?).or_else(|_| env::current_exe())?;
        let format = match option_env!("WALDO_RELEASE_BUILD") {
            Some("headless") => Format::HeadlessTar,
            Some("1" | "macos" | "dmg") => {
                let app_path = resolve_enclosing_app_bundle(&exe).ok_or_else(|| {
                    anyhow::anyhow!(
                        "Waldo is not running inside a macOS .app bundle; please install Waldo.app to /Applications"
                    )
                })?;
                if app_path.starts_with("/Volumes/") {
                    return Err(anyhow::anyhow!(
                        "Waldo is running directly from a mounted disk image (/Volumes); drag Waldo.app into /Applications first"
                    )
                    .into());
                }
                Format::AppBundle { app_path }
            }
            _ => return Err(DetectError::SourceBuild),
        };
        let meta = fs::symlink_metadata(&exe)?;
        if !meta.is_file() {
            return Err(anyhow::anyhow!("Installation path is not a regular file").into());
        }
        Ok(Self {
            format,
            exe_path: exe,
            identity: identity(&meta),
        })
    }

    fn check_identity(&self) -> Result<()> {
        let current = fs::symlink_metadata(&self.exe_path)?;
        ensure!(
            current.is_file() && identity(&current) == self.identity,
            "Current installation has already been replaced on disk; please restart Waldo"
        );
        Ok(())
    }

    pub(super) fn can_install_unattended(&self) -> Result<()> {
        match &self.format {
            Format::HeadlessTar => {
                let dir = self
                    .exe_path
                    .parent()
                    .context("Unable to determine Waldo installation directory")?;
                ensure!(
                    unix_dir_is_writable(dir),
                    "Waldo installation directory ({}) is not writable by current user",
                    dir.display()
                );
                Ok(())
            }
            Format::AppBundle { app_path } => {
                let app_parent = app_path
                    .parent()
                    .context("Unable to determine parent directory of Waldo.app")?;
                ensure!(
                    unix_dir_is_writable(app_parent),
                    "Waldo.app directory ({}) requires interactive macOS Administrator authorization; unattended remote upgrade is unavailable",
                    app_parent.display()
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
        let lock = File::open(&self.exe_path)
            .context("Unable to open installed Waldo binary; please re-check installation")?;
        lock.try_lock()
            .context("Another update is already in progress for this Waldo installation")?;
        self.check_identity()?;
        verify_version(&self.exe_path, VERSION)?;

        let staging = tempfile::Builder::new()
            .prefix("waldo-download-")
            .tempdir()?;
        let payload = staging.path().join(&release.filename);
        download_and_verify_release(release, updater, on_progress, &payload)?;

        self.check_identity()?;
        updater.progress(UpdatePhase::Installing, release.size)?;
        on_progress(UpdatePhase::Installing, release.size, release.size);

        match &self.format {
            Format::HeadlessTar => self.replace_headless_binary(release, &payload),
            Format::AppBundle { app_path } => self.replace_app_bundle(
                release,
                &payload,
                app_path,
                staging.path(),
                allow_interactive_elevation,
            ),
        }
    }

    fn replace_headless_binary(&self, release: &Release, payload: &Path) -> Result<()> {
        let dir = self
            .exe_path
            .parent()
            .context("Unable to determine Waldo installation directory")?;
        let staging = tempfile::Builder::new()
            .prefix(".waldo-update-")
            .tempdir_in(dir)
            .context("No write permission in Waldo installation directory")?;
        let mut executable = NamedTempFile::new_in(staging.path())?;
        let input = File::open(payload)?;
        release.extract_executable(input, executable.as_file_mut())?;
        let mode = fs::metadata(&self.exe_path)?.mode() & 0o777;
        executable
            .as_file()
            .set_permissions(Permissions::from_mode(mode))?;
        executable.as_file().sync_all()?;
        let executable = executable.into_temp_path();
        verify_version(executable.as_ref(), &release.version.to_string())?;
        self.check_identity()?;

        let mut backup_name = self
            .exe_path
            .file_name()
            .context("Missing installed binary filename")?
            .to_owned();
        backup_name.push(".previous");
        let backup = staging.path().join("previous");
        fs::hard_link(&self.exe_path, &backup)
            .or_else(|_| fs::copy(&self.exe_path, &backup).map(|_| ()))
            .context("Failed to back up current Waldo executable")?;
        fs::rename(backup, dir.join(backup_name))
            .context("Failed to preserve previous Waldo executable")?;
        executable
            .persist(&self.exe_path)
            .context("Failed to atomically replace Waldo executable")?;
        Ok(())
    }

    fn replace_app_bundle(
        &self,
        release: &Release,
        dmg_payload: &Path,
        app_path: &Path,
        download_staging: &Path,
        allow_interactive_elevation: bool,
    ) -> Result<()> {
        let ver_str = release.version.to_string();
        let mount_point = download_staging.join("mnt");
        let mut mount_guard = DmgMountGuard::attach(dmg_payload, mount_point.clone())?;
        let mounted_app = mount_point.join("Waldo.app");
        ensure!(
            mounted_app.is_dir(),
            "Mounted macOS DMG does not contain Waldo.app"
        );
        run_command_output(
            Command::new("/usr/bin/plutil")
                .arg("-lint")
                .arg(mounted_app.join("Contents/Info.plist")),
        )
        .context("Downloaded Waldo.app failed Info.plist validation")?;
        run_command_output(
            Command::new("/usr/bin/codesign")
                .args(["--verify", "--strict"])
                .arg(&mounted_app),
        )
        .context("Downloaded Waldo.app failed macOS codesign verification")?;
        verify_version(&mounted_app.join("Contents/MacOS/waldo"), &ver_str)?;

        let app_parent = app_path
            .parent()
            .context("Unable to determine parent directory of Waldo.app")?;

        if let Ok(parent_staging) = tempfile::Builder::new()
            .prefix(".waldo-update-")
            .tempdir_in(app_parent)
        {
            let staged_app = parent_staging.path().join("Waldo.app");
            run_command_output(
                Command::new("/usr/bin/ditto")
                    .arg(&mounted_app)
                    .arg(&staged_app),
            )
            .context("Failed to copy updated Waldo.app bundle")?;
            let _ = Command::new("/usr/bin/xattr")
                .args(["-dr", "com.apple.quarantine"])
                .arg(&staged_app)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            mount_guard.detach_now();

            verify_version(&staged_app.join("Contents/MacOS/waldo"), &ver_str)?;
            self.check_identity()?;

            let previous_app = parent_staging.path().join("Waldo.app.previous");
            fs::rename(app_path, &previous_app)
                .context("Failed to move current Waldo.app aside for upgrade")?;
            if let Err(err) = fs::rename(&staged_app, app_path) {
                let _ = fs::rename(&previous_app, app_path);
                return Err(err).context("Failed to move updated Waldo.app into place");
            }
            verify_version(&self.exe_path, &ver_str)?;
            return Ok(());
        }

        ensure!(
            allow_interactive_elevation,
            "Waldo.app directory ({}) is not writable without interactive macOS Administrator authorization",
            app_parent.display()
        );

        // Fallback when `/Applications` requires macOS Administrator authorization (`osascript`).
        let staged_app = download_staging.join("staged-app").join("Waldo.app");
        if let Some(p) = staged_app.parent() {
            fs::create_dir_all(p)?;
        }
        run_command_output(
            Command::new("/usr/bin/ditto")
                .arg(&mounted_app)
                .arg(&staged_app),
        )
        .context("Failed to stage updated Waldo.app bundle")?;
        let _ = Command::new("/usr/bin/xattr")
            .args(["-dr", "com.apple.quarantine"])
            .arg(&staged_app)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        mount_guard.detach_now();

        verify_version(&staged_app.join("Contents/MacOS/waldo"), &ver_str)?;
        self.check_identity()?;

        let backup_app = app_parent.join(format!(".Waldo.app.previous.{}", std::process::id()));
        let apple_script = concat!(
            "on run argv\n",
            "  set srcApp to quoted form of (item 1 of argv)\n",
            "  set dstApp to quoted form of (item 2 of argv)\n",
            "  set bakApp to quoted form of (item 3 of argv)\n",
            "  set cmd to \"rm -rf \" & bakApp & \" && mv \" & dstApp & \" \" & bakApp & ",
            "\" && (ditto \" & srcApp & \" \" & dstApp & \" || (mv \" & bakApp & \" \" & dstApp & \" && exit 1)) && rm -rf \" & bakApp\n",
            "  do shell script cmd with administrator privileges\n",
            "end run"
        );
        let result = Command::new("/usr/bin/osascript")
            .arg("-e")
            .arg(apple_script)
            .arg(&staged_app)
            .arg(app_path)
            .arg(&backup_app)
            .stdin(Stdio::null())
            .output()
            .context("Failed to request macOS Administrator privileges (osascript)")?;
        ensure!(
            result.status.success(),
            "macOS application upgrade was cancelled or failed: {}",
            String::from_utf8_lossy(&result.stderr)
                .trim()
                .chars()
                .take(512)
                .collect::<String>()
        );
        verify_version(&self.exe_path, &ver_str)?;
        let _ = io::stdout().flush();
        Ok(())
    }

    pub(super) fn apply_cli_post_install(&self, _version: &str) -> Result<()> {
        Ok(())
    }

    pub(super) fn restart(&self, version: &str) -> Result<()> {
        unix_restart_handoff(&self.exe_path, version)
    }
}
