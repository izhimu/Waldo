use super::*;
use crate::i18n::Language;
use std::sync::{Arc, Mutex};

#[cfg(target_os = "linux")]
type PlatformInstallation = linux::Installation;
#[cfg(target_os = "macos")]
type PlatformInstallation = macos::Installation;
#[cfg(windows)]
type PlatformInstallation = windows::Installation;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpdatePhase {
    Idle,
    Checking,
    Available,
    Downloading,
    Verifying,
    Installing,
    ReadyToRestart,
    Failed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UpdateStatusNote {
    UpToDate,
    NoStableRelease,
    AssetUnavailable { version: String },
    ManualUpgradeRequired,
    DownloadCancelled,
    CancellingDownload,
    WindowsManualHint,
    MacOsManualHint,
    SourceBuildManualHint,
    Custom(String),
}

impl UpdateStatusNote {
    pub fn format(&self, lang: Language) -> String {
        let tr = lang.tr();
        match self {
            Self::UpToDate => tr.update_note_up_to_date.to_string(),
            Self::NoStableRelease => tr.update_note_no_release.to_string(),
            Self::AssetUnavailable { version } => lang.fmt_update_asset_unavailable(version),
            Self::ManualUpgradeRequired => tr.update_note_manual_required.to_string(),
            Self::DownloadCancelled => tr.update_note_download_cancelled.to_string(),
            Self::CancellingDownload => tr.update_note_cancelling.to_string(),
            Self::WindowsManualHint => tr.update_note_windows_hint.to_string(),
            Self::MacOsManualHint => tr.update_note_macos_hint.to_string(),
            Self::SourceBuildManualHint => tr.update_note_source_build_hint.to_string(),
            Self::Custom(msg) => msg.clone(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct UpdateSnapshot {
    pub current_version: String,
    pub target_version: Option<String>,
    pub install_format: Option<InstallFormat>,
    pub supported: bool,
    pub phase: UpdatePhase,
    pub downloaded_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    pub note: Option<UpdateStatusNote>,
    pub retryable: bool,
}

impl UpdateSnapshot {
    pub fn localized_message(&self, lang: Language) -> Option<String> {
        self.note.as_ref().map(|n| n.format(lang))
    }
}

struct State {
    snapshot: UpdateSnapshot,
    release: Option<Release>,
    cancel: bool,
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    restarting: bool,
}

#[derive(Clone)]
pub struct Updater {
    state: Arc<Mutex<State>>,
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    installation: Option<Arc<PlatformInstallation>>,
}

impl Default for Updater {
    fn default() -> Self {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        let (installation, install_format, note) = match PlatformInstallation::detect() {
            Ok(value) => {
                let fmt = value.install_format();
                (Some(Arc::new(value)), Some(fmt), None)
            }
            Err(DetectError::SourceBuild) => {
                (None, None, Some(UpdateStatusNote::SourceBuildManualHint))
            }
            Err(DetectError::Invalid(error)) => (
                None,
                None,
                Some(UpdateStatusNote::Custom(format!("{error:#}"))),
            ),
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        let (install_format, note) = (None, Some(UpdateStatusNote::ManualUpgradeRequired));

        Self {
            state: Arc::new(Mutex::new(State {
                snapshot: UpdateSnapshot {
                    current_version: VERSION.into(),
                    target_version: None,
                    install_format,
                    supported: note.is_none(),
                    phase: UpdatePhase::Idle,
                    downloaded_bytes: None,
                    total_bytes: None,
                    note,
                    retryable: false,
                },
                release: None,
                cancel: false,
                #[cfg(any(target_os = "linux", target_os = "macos", windows))]
                restarting: false,
            })),
            #[cfg(any(target_os = "linux", target_os = "macos", windows))]
            installation,
        }
    }
}

impl State {
    fn available(&mut self, release: Release) {
        self.snapshot.phase = UpdatePhase::Available;
        self.snapshot.target_version = Some(release.version.to_string());
        self.release = Some(release);
    }

    fn fail(&mut self, error: &anyhow::Error) {
        self.snapshot.phase = UpdatePhase::Failed;
        self.snapshot.note = Some(UpdateStatusNote::Custom(format!("{error:#}")));
        self.snapshot.retryable = true;
    }
}

impl Updater {
    pub fn snapshot(&self) -> UpdateSnapshot {
        self.state.lock().unwrap().snapshot.clone()
    }

    fn effective_raw_build(&self) -> Option<&'static str> {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        if let Some(ref inst) = self.installation {
            return inst.default_build_tag();
        }
        option_env!("WALDO_RELEASE_BUILD")
    }

    pub fn check(&self) -> Result<()> {
        let raw_build = self.effective_raw_build();
        self.check_with(|| super::check_for_build_and_edition(raw_build, None))
    }

    pub fn check_edition(&self, edition: Option<EditionSwitch>) -> Result<()> {
        let raw_build = self.effective_raw_build();
        self.check_with(|| super::check_for_build_and_edition(raw_build, edition))
    }

    pub fn check_auto(&self) -> Result<()> {
        let raw_build = self.effective_raw_build();
        self.check_auto_with(|| super::check_for_build_and_edition(raw_build, None))
    }

    pub(super) fn check_with(&self, fetch: impl FnOnce() -> Result<Check>) -> Result<()> {
        self.check_internal(false, fetch)
    }

    pub(super) fn check_auto_with(&self, fetch: impl FnOnce() -> Result<Check>) -> Result<()> {
        self.check_internal(true, fetch)
    }

    fn check_internal(
        &self,
        silent_failure: bool,
        fetch: impl FnOnce() -> Result<Check>,
    ) -> Result<()> {
        let previous = {
            let mut state = self.state.lock().unwrap();
            ensure!(
                matches!(
                    state.snapshot.phase,
                    UpdatePhase::Idle | UpdatePhase::Available | UpdatePhase::Failed
                ),
                "An update operation is already running or waiting for restart"
            );
            let previous = silent_failure.then(|| (state.snapshot.clone(), state.release.clone()));
            state.snapshot.phase = UpdatePhase::Checking;
            state.snapshot.downloaded_bytes = None;
            state.snapshot.total_bytes = None;
            state.snapshot.target_version = None;
            state.snapshot.note = None;
            state.snapshot.retryable = false;
            state.release = None;
            previous
        };
        let result = fetch();
        let mut state = self.state.lock().unwrap();
        state.snapshot.phase = UpdatePhase::Idle;
        state.snapshot.note = match result {
            Ok(Check::Current) => Some(UpdateStatusNote::UpToDate),
            Ok(Check::NoRelease) => Some(UpdateStatusNote::NoStableRelease),
            Ok(Check::Unavailable(version)) => {
                let version_str = version.to_string();
                state.snapshot.target_version = Some(version_str.clone());
                Some(UpdateStatusNote::AssetUnavailable {
                    version: version_str,
                })
            }
            Ok(Check::Available(release)) => {
                state.available(release);
                (!state.snapshot.supported).then_some(UpdateStatusNote::ManualUpgradeRequired)
            }
            Err(error) => {
                if let Some((prev_snapshot, prev_release)) = previous {
                    if prev_snapshot.phase == UpdatePhase::Available
                        || prev_snapshot.target_version.is_some()
                    {
                        state.snapshot = prev_snapshot;
                        state.release = prev_release;
                    } else {
                        state.snapshot.phase = UpdatePhase::Idle;
                        state.snapshot.note = (!state.snapshot.supported)
                            .then_some(prev_snapshot.note)
                            .flatten();
                        state.snapshot.retryable = false;
                    }
                } else {
                    state.fail(&error);
                }
                return Err(error);
            }
        };
        Ok(())
    }

    /// Verifies that this installation can be upgraded completely unattended without
    /// any interactive local privilege prompt (`pkexec`, `osascript`, or Windows UAC).
    pub fn ensure_unattended_supported(&self) -> Result<()> {
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            bail!("Remote self-update is not supported on this operating system");
        }
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            let installation = self
                .installation
                .as_ref()
                .context("Current installation requires a manual upgrade from GitHub Releases")?;
            if !installation
                .install_format()
                .supports_unattended_remote_update()
            {
                bail!(
                    "Remote unattended upgrade is not supported for {} installations (requires local privilege prompt)",
                    installation.install_format().label()
                );
            }
            installation.can_install_unattended()
        }
    }

    pub fn install(&self) -> Result<()> {
        self.install_with_progress(|_, _, _| {})
    }

    pub fn install_unattended(&self) -> Result<()> {
        self.ensure_unattended_supported()?;
        self.install_internal(false, |_, _, _| {})
    }

    pub fn install_with_progress(
        &self,
        on_progress: impl FnMut(UpdatePhase, u64, u64),
    ) -> Result<()> {
        self.install_internal(true, on_progress)
    }

    fn install_internal(
        &self,
        allow_interactive_elevation: bool,
        mut on_progress: impl FnMut(UpdatePhase, u64, u64),
    ) -> Result<()> {
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = (allow_interactive_elevation, &mut on_progress);
            bail!(
                "Automatic in-app installation is not supported on this OS; please download the update from GitHub Releases"
            );
        }
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            let installation = self
                .installation
                .as_ref()
                .context("Current installation requires a manual upgrade from GitHub Releases")?;
            if !allow_interactive_elevation {
                installation.can_install_unattended()?;
            }
            let release = {
                let mut state = self.state.lock().unwrap();
                ensure!(
                    state.snapshot.phase == UpdatePhase::Available,
                    "Please check for updates first and wait for the current operation to finish"
                );
                let release = state
                    .release
                    .clone()
                    .context("Missing confirmed release asset")?;
                state.snapshot.phase = UpdatePhase::Downloading;
                state.snapshot.note = None;
                state.snapshot.downloaded_bytes = Some(0);
                state.snapshot.total_bytes = Some(release.size);
                state.cancel = false;
                release
            };
            on_progress(UpdatePhase::Downloading, 0, release.size);
            let result = installation.install(
                &release,
                self,
                allow_interactive_elevation,
                &mut on_progress,
            );
            let mut state = self.state.lock().unwrap();
            if state.cancel {
                state.cancel = false;
                state.snapshot.phase = UpdatePhase::Available;
                state.snapshot.note = Some(UpdateStatusNote::DownloadCancelled);
                state.snapshot.downloaded_bytes = None;
                state.snapshot.total_bytes = None;
                return Ok(());
            }
            match &result {
                Ok(()) => state.snapshot.phase = UpdatePhase::ReadyToRestart,
                Err(error) => state.fail(error),
            }
            result
        }
    }

    /// Finalizes staged CLI installers (such as launching `msiexec.exe` on Windows MSI installations
    /// during `waldo update --yes`). No-op for formats whose `install()` already swapped files on disk.
    pub fn apply_cli_post_install(&self) -> Result<()> {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        if let Some(ref inst) = self.installation {
            let target = self
                .state
                .lock()
                .unwrap()
                .snapshot
                .target_version
                .clone()
                .context("Missing target release version")?;
            inst.apply_cli_post_install(&target)?;
        }
        Ok(())
    }

    pub fn cancel(&self) -> bool {
        let mut state = self.state.lock().unwrap();
        if state.snapshot.phase != UpdatePhase::Downloading || state.cancel {
            return false;
        }
        state.cancel = true;
        state.snapshot.note = Some(UpdateStatusNote::CancellingDownload);
        true
    }

    pub(super) fn progress(&self, phase: UpdatePhase, bytes: u64) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        ensure!(!state.cancel, "Download cancelled");
        state.snapshot.phase = phase;
        state.snapshot.downloaded_bytes = Some(bytes);
        Ok(())
    }

    pub fn restart(&self) -> Result<()> {
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        bail!("Please finish upgrading manually and re-open Waldo");
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            let installation = self
                .installation
                .as_ref()
                .context("Missing installed executable path")?;
            let version = {
                let mut state = self.state.lock().unwrap();
                ensure!(
                    state.snapshot.phase == UpdatePhase::ReadyToRestart && !state.restarting,
                    "Update is not ready to restart or restart is already scheduled"
                );
                let version = state
                    .snapshot
                    .target_version
                    .clone()
                    .context("Missing target release version")?;
                state.restarting = true;
                version
            };
            let result = installation.restart(&version);
            let mut state = self.state.lock().unwrap();
            match &result {
                Ok(()) => {
                    state.snapshot.retryable = false;
                    state.snapshot.note = None;
                }
                Err(error) => {
                    state.restarting = false;
                    state.snapshot.retryable = true;
                    state.snapshot.note = Some(UpdateStatusNote::Custom(format!("{error:#}")));
                }
            }
            result
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UpdateBadgeState {
    Available {
        version: String,
    },
    InProgress {
        phase: UpdatePhase,
        percent: Option<u8>,
    },
    ReadyToRestart {
        version: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpdatePromptContent {
    pub version: String,
    pub current_version: String,
    pub ready_to_restart: bool,
    pub can_install_in_app: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DownloadProgress {
    pub label: String,
    pub ratio: Option<f32>,
}

pub fn update_badge_state(
    snapshot: Option<&UpdateSnapshot>,
    skipped_version: Option<&str>,
) -> Option<UpdateBadgeState> {
    let snapshot = snapshot?;
    match snapshot.phase {
        UpdatePhase::ReadyToRestart => Some(UpdateBadgeState::ReadyToRestart {
            version: snapshot.target_version.clone()?,
        }),
        UpdatePhase::Downloading | UpdatePhase::Verifying | UpdatePhase::Installing => {
            let percent = match (snapshot.downloaded_bytes, snapshot.total_bytes) {
                (Some(done), Some(total)) if total > 0 => {
                    Some(((done as f64 / total as f64).clamp(0.0, 1.0) * 100.0).round() as u8)
                }
                _ => None,
            };
            Some(UpdateBadgeState::InProgress {
                phase: snapshot.phase,
                percent,
            })
        }
        UpdatePhase::Available | UpdatePhase::Idle => {
            let version = snapshot.target_version.as_deref()?;
            if skipped_version == Some(version) {
                return None;
            }
            Some(UpdateBadgeState::Available {
                version: version.to_owned(),
            })
        }
        UpdatePhase::Checking | UpdatePhase::Failed => None,
    }
}

pub fn update_prompt_content(
    snapshot: Option<&UpdateSnapshot>,
    skipped_version: Option<&str>,
) -> Option<UpdatePromptContent> {
    let snapshot = snapshot?;
    match snapshot.phase {
        UpdatePhase::ReadyToRestart => Some(UpdatePromptContent {
            version: snapshot.target_version.clone()?,
            current_version: snapshot.current_version.clone(),
            ready_to_restart: true,
            can_install_in_app: false,
        }),
        UpdatePhase::Available | UpdatePhase::Idle => {
            let version = snapshot.target_version.clone()?;
            if skipped_version == Some(version.as_str()) {
                return None;
            }
            Some(UpdatePromptContent {
                version,
                current_version: snapshot.current_version.clone(),
                ready_to_restart: false,
                can_install_in_app: snapshot.phase == UpdatePhase::Available && snapshot.supported,
            })
        }
        _ => None,
    }
}

pub fn describe_download_progress(
    downloaded_bytes: Option<u64>,
    total_bytes: Option<u64>,
    lang: Language,
) -> DownloadProgress {
    match (downloaded_bytes, total_bytes) {
        (Some(downloaded), Some(total)) if total > 0 => {
            let ratio = (downloaded as f64 / total as f64).clamp(0.0, 1.0);
            let label = match lang {
                Language::ZhCn => format!(
                    "{} / {}（{:.0}%）",
                    format_bytes(downloaded),
                    format_bytes(total),
                    ratio * 100.0
                ),
                Language::EnUs => format!(
                    "{} / {} ({:.0}%)",
                    format_bytes(downloaded),
                    format_bytes(total),
                    ratio * 100.0
                ),
            };
            DownloadProgress {
                label,
                ratio: Some(ratio as f32),
            }
        }
        (None, Some(total)) if total > 0 => {
            let label = match lang {
                Language::ZhCn => format!("0 B / {}（0%）", format_bytes(total)),
                Language::EnUs => format!("0 B / {} (0%)", format_bytes(total)),
            };
            DownloadProgress {
                label,
                ratio: Some(0.0),
            }
        }
        (Some(downloaded), _) => DownloadProgress {
            label: lang.fmt_update_received_unknown_total(&format_bytes(downloaded)),
            ratio: None,
        },
        (None, _) => DownloadProgress {
            label: lang.tr().update_progress_waiting.to_string(),
            ratio: None,
        },
    }
}
