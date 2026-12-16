use super::*;
use crate::platform::paths::user_data_dir;
use std::{
    fs::{self, File},
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Mutex,
    time::SystemTime,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const WALDO_WIX_UPGRADE_CODE: &str = "{E5C02CAB-ADF7-4F76-981A-1A4A8588B277}";
const WALDO_WIX_EXE_COMPONENT_ID: &str = "{CAFF5A5D-38F1-4B52-87B4-030B8D47F3DA}";
const MSI_COMPOUND_DOC_MAGIC: &[u8; 8] = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    PortableZip,
    HeadlessZip,
    Msi,
}

#[derive(Clone)]
struct StagedMsi {
    path: PathBuf,
    sha256: String,
    size: u64,
}

pub(super) struct Installation {
    format: Format,
    path: PathBuf,
    identity: (u64, Option<SystemTime>),
    staged_msi: Mutex<Option<StagedMsi>>,
}

fn file_identity(path: &Path) -> io::Result<(u64, Option<SystemTime>)> {
    let meta = fs::symlink_metadata(path)?;
    Ok((meta.len(), meta.modified().ok()))
}

fn wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn same_windows_path(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca
            .to_string_lossy()
            .eq_ignore_ascii_case(&cb.to_string_lossy()),
        _ => a
            .to_string_lossy()
            .eq_ignore_ascii_case(&b.to_string_lossy()),
    }
}

/// Queries Windows Installer (`msi.dll`) to determine whether `exe` is the MSI-managed
/// `WaldoExe` component (`{CAFF5A5D-38F1-4B52-87B4-030B8D47F3DA}` under UpgradeCode
/// `{E5C02CAB-ADF7-4F76-981A-1A4A8588B277}`), distinguishing MSI/Setup.exe installations
/// cleanly from side-by-side Portable ZIP copies.
fn is_msi_managed_executable(exe: &Path) -> bool {
    const INSTALLSTATE_LOCAL: i32 = 3;
    const ERROR_SUCCESS: u32 = 0;

    #[link(name = "msi")]
    unsafe extern "system" {
        fn MsiLocateComponentW(
            sz_component: *const u16,
            lp_path_buf: *mut u16,
            pcch_buf: *mut u32,
        ) -> i32;
        fn MsiEnumRelatedProductsW(
            lp_upgrade_code: *const u16,
            dw_reserved: u32,
            i_product_index: u32,
            lp_product_buf: *mut u16,
        ) -> u32;
    }

    let comp_w = wide_null(WALDO_WIX_EXE_COMPONENT_ID);
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: `comp_w` is null-terminated UTF-16 and `buf` has capacity `len` UTF-16 code units.
    let state = unsafe { MsiLocateComponentW(comp_w.as_ptr(), buf.as_mut_ptr(), &mut len) };
    if state == INSTALLSTATE_LOCAL && (len as usize) < buf.len() && len > 0 {
        let located = PathBuf::from(String::from_utf16_lossy(&buf[..len as usize]));
        if same_windows_path(exe, &located) {
            return true;
        }
    }

    let upgrade_w = wide_null(WALDO_WIX_UPGRADE_CODE);
    let mut prod_buf = [0u16; 39];
    // SAFETY: `MsiEnumRelatedProductsW` requires a 39-wchar product GUID buffer (`{...}\0`).
    let has_msi_product = unsafe {
        MsiEnumRelatedProductsW(upgrade_w.as_ptr(), 0, 0, prod_buf.as_mut_ptr()) == ERROR_SUCCESS
    };
    if has_msi_product {
        for var in ["ProgramFiles", "ProgramW6432"] {
            if let Some(pf) = env::var_os(var).map(PathBuf::from)
                && same_windows_path(exe, &pf.join("Waldo").join("waldo.exe"))
            {
                return true;
            }
        }
    }
    false
}

fn verify_file_sha256(path: &Path, expected_size: u64, expected_sha256: &str) -> Result<()> {
    let mut f = File::open(path).context("Failed to open staged Windows MSI package")?;
    let meta = f.metadata()?;
    ensure!(
        meta.is_file() && meta.len() == expected_size,
        "Staged Windows MSI size mismatch"
    );
    let mut magic = [0u8; 8];
    f.read_exact(&mut magic)
        .context("Failed to read Windows MSI header")?;
    ensure!(
        &magic == MSI_COMPOUND_DOC_MAGIC,
        "Downloaded file is not a valid Windows MSI package"
    );
    let mut f = File::open(path)?;
    let mut digest = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        digest.update(&buf[..n]);
    }
    ensure!(
        format!("{:x}", digest.finalize()) == expected_sha256,
        "Staged Windows MSI SHA-256 checksum mismatch"
    );
    Ok(())
}

impl Installation {
    pub(super) const fn install_format(&self) -> InstallFormat {
        match self.format {
            Format::PortableZip => InstallFormat::WindowsZip,
            Format::HeadlessZip => InstallFormat::WindowsHeadlessZip,
            Format::Msi => InstallFormat::WindowsMsi,
        }
    }

    pub(super) const fn default_build_tag(&self) -> Option<&'static str> {
        match self.format {
            Format::PortableZip => Some("1"),
            Format::HeadlessZip => Some("headless"),
            Format::Msi => Some("msi"),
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
        let format = match option_env!("WALDO_RELEASE_BUILD") {
            Some("headless") => Format::HeadlessZip,
            Some("msi") => Format::Msi,
            Some("1") => {
                if is_msi_managed_executable(&exe) {
                    Format::Msi
                } else {
                    Format::PortableZip
                }
            }
            _ => return Err(DetectError::SourceBuild),
        };
        let meta = fs::symlink_metadata(&exe)?;
        if !meta.is_file() {
            return Err(anyhow::anyhow!("Installation path is not a regular file").into());
        }
        Ok(Self {
            format,
            identity: file_identity(&exe)?,
            path: exe,
            staged_msi: Mutex::new(None),
        })
    }

    fn check_identity(&self) -> Result<()> {
        let current = file_identity(&self.path).context(
            "Running Windows executable has already been moved or replaced; please restart Waldo",
        )?;
        ensure!(
            current == self.identity,
            "Current installation has already been replaced on disk; please restart Waldo"
        );
        Ok(())
    }

    pub(super) fn can_install_unattended(&self) -> Result<()> {
        match self.format {
            Format::Msi => bail!(
                "Remote unattended upgrade is not supported for Windows MSI installations (requires local Windows Installer prompt)"
            ),
            Format::PortableZip | Format::HeadlessZip => {
                let dir = self
                    .path
                    .parent()
                    .context("Unable to determine Waldo installation directory")?;
                tempfile::Builder::new()
                    .prefix(".waldo-perm-")
                    .tempdir_in(dir)
                    .with_context(|| {
                        format!(
                            "Waldo installation directory ({}) is not writable without elevation",
                            dir.display()
                        )
                    })?;
                Ok(())
            }
        }
    }

    fn acquire_update_lock(&self) -> Result<File> {
        let updates_dir = user_data_dir().join("updates");
        fs::create_dir_all(&updates_dir)
            .context("Failed to create %LOCALAPPDATA%\\waldo\\updates lock directory")?;
        let lock_file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(updates_dir.join("update.lock"))
            .context("Failed to open Windows update lock file")?;
        lock_file
            .try_lock()
            .context("Another update is already in progress for this Waldo installation")?;
        Ok(lock_file)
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
        let _lock = self.acquire_update_lock()?;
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
            Format::PortableZip | Format::HeadlessZip => {
                self.replace_portable_exe(release, &payload)
            }
            Format::Msi => self.stage_verified_msi(release, &payload),
        }
    }

    fn replace_portable_exe(&self, release: &Release, payload: &Path) -> Result<()> {
        let dir = self
            .path
            .parent()
            .context("Unable to determine Waldo installation directory")?;
        let staging = tempfile::Builder::new()
            .prefix(".waldo-update-")
            .tempdir_in(dir)
            .context("No write permission in Waldo installation directory")?;
        let staged_exe = staging.path().join("waldo.exe");
        {
            let zip_file = File::open(payload)?;
            let mut out = File::create_new(&staged_exe)?;
            release.extract_zip_executable(zip_file, "waldo.exe", &mut out)?;
            out.sync_all()?;
        }
        verify_version(&staged_exe, &release.version.to_string())?;
        self.check_identity()?;

        let base_name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("waldo.exe");
        let mut backup = dir.join(format!("{base_name}.previous"));
        if backup.exists() && fs::remove_file(&backup).is_err() {
            backup = dir.join(format!("{base_name}.previous.{}", std::process::id()));
            let _ = fs::remove_file(&backup);
        }
        // Windows allows renaming a currently executing `.exe` on the same volume, freeing the
        // target path so the verified new binary can be moved into place atomically.
        fs::rename(&self.path, &backup)
            .context("Failed to rename active waldo.exe to waldo.exe.previous")?;
        if let Err(err) = fs::rename(&staged_exe, &self.path) {
            let _ = fs::rename(&backup, &self.path);
            return Err(err).context("Failed to move updated waldo.exe into place");
        }
        verify_version(&self.path, &release.version.to_string())?;
        Ok(())
    }

    fn stage_verified_msi(&self, release: &Release, payload: &Path) -> Result<()> {
        verify_file_sha256(payload, release.size, &release.sha256)?;
        let updates_dir = user_data_dir().join("updates");
        fs::create_dir_all(&updates_dir)
            .context("Failed to create %LOCALAPPDATA%\\waldo\\updates staging directory")?;
        let dest = updates_dir.join(&release.filename);
        let tmp_dest =
            updates_dir.join(format!("{}.part.{}", release.filename, std::process::id()));
        let _ = fs::remove_file(&tmp_dest);
        fs::copy(payload, &tmp_dest)
            .context("Failed to copy verified MSI into staging directory")?;
        let _ = fs::remove_file(&dest);
        fs::rename(&tmp_dest, &dest).context("Failed to finalize staged MSI installer")?;
        verify_file_sha256(&dest, release.size, &release.sha256)?;
        *self.staged_msi.lock().unwrap() = Some(StagedMsi {
            path: dest,
            sha256: release.sha256.clone(),
            size: release.size,
        });
        Ok(())
    }

    pub(super) fn apply_cli_post_install(&self, version: &str) -> Result<()> {
        if self.format != Format::Msi {
            return Ok(());
        }
        let staged = self
            .staged_msi
            .lock()
            .unwrap()
            .clone()
            .context("Missing staged Windows MSI installer")?;
        verify_file_sha256(&staged.path, staged.size, &staged.sha256)?;
        let status = Command::new("msiexec.exe")
            .arg("/i")
            .arg(&staged.path)
            .args(["/passive", "/norestart"])
            .status()
            .context("Failed to launch Windows Installer (msiexec.exe)")?;
        let _ = fs::remove_file(&staged.path);
        ensure!(
            status.success(),
            "Windows MSI upgrade was cancelled or failed (msiexec exit code: {:?})",
            status.code()
        );
        verify_version(&self.path, version)?;
        Ok(())
    }

    pub(super) fn restart(&self, version: &str) -> Result<()> {
        match self.format {
            Format::PortableZip | Format::HeadlessZip => {
                verify_version(&self.path, version)?;
                Command::new(&self.path)
                    .arg("--after-update-pid")
                    .arg(std::process::id().to_string())
                    .args(collect_gui_relaunch_args())
                    .creation_flags(CREATE_NO_WINDOW)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .context("Failed to launch updated Waldo process")?;
                Ok(())
            }
            Format::Msi => {
                let staged = self
                    .staged_msi
                    .lock()
                    .unwrap()
                    .clone()
                    .context("Missing staged Windows MSI package")?;
                verify_file_sha256(&staged.path, staged.size, &staged.sha256)?;
                let script = concat!(
                    "$ErrorActionPreference = 'SilentlyContinue'; ",
                    "$oldPid = [int]$env:WALDO_OLD_PID; ",
                    "$msiPath = $env:WALDO_MSI_PATH; ",
                    "$exePath = $env:WALDO_EXE_PATH; ",
                    "Remove-Item Env:WALDO_OLD_PID, Env:WALDO_MSI_PATH, Env:WALDO_EXE_PATH -ErrorAction SilentlyContinue; ",
                    "Wait-Process -Id $oldPid -Timeout 25; ",
                    "$msiArgs = '/i \"' + $msiPath + '\" /passive /norestart'; ",
                    "Start-Process -FilePath 'msiexec.exe' -ArgumentList $msiArgs -Wait; ",
                    "Remove-Item -LiteralPath $msiPath -Force; ",
                    "if (Test-Path -LiteralPath $exePath) { Start-Process -FilePath $exePath }"
                );
                Command::new("powershell.exe")
                    .args([
                        "-NoProfile",
                        "-NonInteractive",
                        "-WindowStyle",
                        "Hidden",
                        "-Command",
                        script,
                    ])
                    .env("WALDO_OLD_PID", std::process::id().to_string())
                    .env("WALDO_MSI_PATH", &staged.path)
                    .env("WALDO_EXE_PATH", &self.path)
                    .creation_flags(CREATE_NO_WINDOW)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .context("Failed to launch Windows MSI post-exit upgrade helper")?;
                Ok(())
            }
        }
    }
}
