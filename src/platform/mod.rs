//! Cross-platform OS directories, atomic private filesystem helpers, single-instance locks,
//! Linux XDG desktop integration, and Win32 hybrid GUI/CLI console handling.

#[cfg(target_os = "linux")]
pub mod desktop_entry;
pub mod fs;
pub mod instance;
pub mod paths;
pub mod windows_entry;
