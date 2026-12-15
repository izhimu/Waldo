//! Advisory single-instance file locking and authenticated loopback GUI wakeup IPC.

use crate::config::generate_random_secret;
use crate::platform::fs::write_private_file;
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

pub fn instance_lock_path_for_config(config_path: &Path) -> PathBuf {
    match config_path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.join(".waldo.lock"),
        _ => PathBuf::from(".waldo.lock"),
    }
}

pub fn gui_wake_path_for_config(config_path: &Path) -> PathBuf {
    match config_path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir.join(".waldo-gui.wake"),
        _ => PathBuf::from(".waldo-gui.wake"),
    }
}

/// Reads the PID recorded in `<config_dir>/.waldo.lock` when held by a running Waldo instance.
pub fn read_instance_lock_pid(config_path: &Path) -> Option<u32> {
    std::fs::read_to_string(instance_lock_path_for_config(config_path))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&pid| pid > 0)
}

/// Cross-platform loopback single-instance wakeup listener (`Linux` / `Windows` / `macOS`).
/// Allows a second `waldo` desktop launch to pop open and focus the already-running GUI window
/// (even when minimized or hidden in the system tray) instead of failing or spawning a duplicate.
pub struct GuiWakeListener {
    wake_path: PathBuf,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    local_addr: std::net::SocketAddr,
}

impl GuiWakeListener {
    pub fn bind_for_config(
        config_path: &Path,
        on_wake: impl Fn() + Send + Sync + 'static,
    ) -> Option<Self> {
        use std::io::{BufRead, BufReader, Write};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).ok()?;
        let local_addr = listener.local_addr().ok()?;
        let token = generate_random_secret(16);
        let wake_path = gui_wake_path_for_config(config_path);
        write_private_file(&wake_path, &format!("{local_addr} {token}\n")).ok()?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let expected_line = format!("WAKE {token}");
        let on_wake = Arc::new(on_wake);

        std::thread::Builder::new()
            .name("waldo-gui-wake".to_string())
            .spawn(move || {
                for incoming in listener.incoming() {
                    if stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(mut stream) = incoming else {
                        break;
                    };
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(500)));
                    let _ = stream.set_write_timeout(Some(std::time::Duration::from_millis(500)));
                    let mut line = String::new();
                    if let Ok(mut reader) = stream.try_clone().map(BufReader::new)
                        && reader.read_line(&mut line).is_ok()
                        && line.trim() == expected_line
                    {
                        on_wake();
                        let _ = stream.write_all(b"OK\n");
                        let _ = stream.flush();
                    }
                }
            })
            .ok()?;

        Some(Self {
            wake_path,
            stop,
            local_addr,
        })
    }
}

impl Drop for GuiWakeListener {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        let _ = std::fs::remove_file(&self.wake_path);
        let _ = std::net::TcpStream::connect_timeout(
            &self.local_addr,
            std::time::Duration::from_millis(50),
        );
    }
}

/// Sends an authenticated loopback wakeup request to an already-running Waldo GUI instance
/// for `config_path`. Returns `true` if the running GUI acknowledged and scheduled window activation.
pub fn try_wake_running_gui_instance(config_path: &Path) -> bool {
    use std::io::{Read, Write};

    let raw = match std::fs::read_to_string(gui_wake_path_for_config(config_path)) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let mut parts = raw.split_whitespace();
    let Some(addr_str) = parts.next() else {
        return false;
    };
    let Some(token) = parts.next() else {
        return false;
    };
    let Ok(addr) = addr_str.parse::<std::net::SocketAddr>() else {
        return false;
    };
    if !addr.ip().is_loopback() {
        return false;
    }
    let Ok(mut stream) =
        std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(250))
    else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_millis(500)));
    if stream
        .write_all(format!("WAKE {token}\n").as_bytes())
        .is_err()
    {
        return false;
    }
    let mut resp = [0u8; 3];
    stream.read_exact(&mut resp).is_ok() && &resp == b"OK\n"
}

/// Advisory OS kernel file lock preventing concurrent `waldo gui` and `waldo serve` (HTTP)
/// instances from clobbering `secrets.json` on the same configuration directory.
/// Automatically released by the OS kernel when dropped or if the process terminates abruptly.
pub struct InstanceLock {
    _file: std::fs::File,
}

impl InstanceLock {
    pub fn acquire_for_config(config_path: &Path) -> Result<Self> {
        use std::io::{Seek, SeekFrom, Write};

        let lock_path = instance_lock_path_for_config(config_path);
        if let Some(parent) = lock_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).with_context(|| {
                format!(
                    "Failed to create config directory for lockfile: {}",
                    parent.display()
                )
            })?;
        }

        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            use std::os::unix::io::AsRawFd;

            let f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(&lock_path)
                .with_context(|| format!("Failed to open lockfile {}", lock_path.display()))?;
            // SAFETY: `f.as_raw_fd()` is a valid open file descriptor owned by `f`.
            let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                let pid_hint = read_instance_lock_pid(config_path)
                    .map(|pid| format!(" (PID {pid})"))
                    .unwrap_or_default();
                anyhow::bail!(
                    "Another Waldo HTTP/GUI instance{pid_hint} is already running for {} (stop existing `waldo serve` or desktop instance first; lock: {})",
                    config_path.display(),
                    lock_path.display()
                );
            }
            f
        };

        #[cfg(windows)]
        let mut file = {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_SHARE_READ: u32 = 0x0000_0001;

            // `FILE_SHARE_READ` (without `FILE_SHARE_WRITE`) keeps concurrent `write(true)` lock
            // acquisition strictly mutually exclusive (`ERROR_SHARING_VIOLATION`) while allowing
            // secondary processes to read the holder PID from `.waldo.lock`.
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(FILE_SHARE_READ)
                .open(&lock_path)
                .map_err(|_| {
                    let pid_hint = read_instance_lock_pid(config_path)
                        .map(|pid| format!(" (PID {pid})"))
                        .unwrap_or_default();
                    anyhow::anyhow!(
                        "Another Waldo HTTP/GUI instance{pid_hint} is already running for {} (lock: {})",
                        config_path.display(),
                        lock_path.display()
                    )
                })?
        };

        #[cfg(not(any(unix, windows)))]
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .with_context(|| format!("Failed to open lockfile {}", lock_path.display()))?;

        let _ = file.set_len(0);
        let _ = file.seek(SeekFrom::Start(0));
        let _ = writeln!(file, "{}", std::process::id());
        let _ = file.flush();

        Ok(Self { _file: file })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn gui_wake_listener_wakes_primary_instance_across_platforms() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let tmp = TempDir::new().expect("tempdir");
        let cfg_path = tmp.path().join("waldo.toml");

        let _lock = InstanceLock::acquire_for_config(&cfg_path).expect("primary lock");
        assert_eq!(read_instance_lock_pid(&cfg_path), Some(std::process::id()));

        let woken = Arc::new(AtomicUsize::new(0));
        let woken_cb = woken.clone();
        let listener = GuiWakeListener::bind_for_config(&cfg_path, move || {
            woken_cb.fetch_add(1, Ordering::SeqCst);
        })
        .expect("bind wake listener");

        assert!(try_wake_running_gui_instance(&cfg_path));
        assert_eq!(woken.load(Ordering::SeqCst), 1);

        drop(listener);
        assert!(!gui_wake_path_for_config(&cfg_path).exists());
        assert!(!try_wake_running_gui_instance(&cfg_path));
    }
}
