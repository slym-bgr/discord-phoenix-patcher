// Platform layer for Discord Phoenix Patcher. Each OS module exposes the same set of
// constants and helpers: install roots, client payload validation, process
// inspection, detached spawning, URL opening and local time formatting.

use std::ffi::OsString;
use std::path::PathBuf;

#[cfg(unix)]
mod unix;

#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
pub use windows::*;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::*;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
compile_error!("Discord Phoenix Patcher supports Windows, macOS and Linux");

/// Running Discord clients discovered on the system.
#[derive(Clone, Debug, Default)]
pub struct SessionInfo {
    pub phoenix: Vec<(u32, String, String)>, // pid, path, window title
    pub legacy: Vec<(u32, String, String)>,  // app-1.0.* processes, same shape
}

/// Read a non-empty path from an environment variable.
pub fn env_path(name: &str) -> Option<PathBuf> {
    let value: OsString = std::env::var_os(name)?;
    if value.is_empty() {
        return None;
    }
    Some(PathBuf::from(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_constants_are_consistent() {
        assert!(!PLATFORM_LABEL.is_empty());
        assert!(!CLIENT_DISPLAY_NAME.is_empty());
        assert!(!CLIENT_REL_PATH.is_empty());
        assert!(!UI_FONT.is_empty());
        assert!(!MONO_FONT.is_empty());
        assert!(TITLEBAR_LEFT_INSET >= 0.0);
        assert_eq!(GATE_PATCH_SUPPORTED, cfg!(target_os = "windows"));

        let expected_platform = if cfg!(target_os = "windows") {
            "platform=win&arch=x64"
        } else if cfg!(target_os = "macos") {
            "platform=osx&arch=x64"
        } else {
            "platform=linux&arch=x64"
        };
        assert!(
            PHOENIX_MANIFEST_URL.starts_with("https://updates.discord.com/"),
            "{}",
            PHOENIX_MANIFEST_URL
        );
        assert!(
            PHOENIX_MANIFEST_URL.contains("channel=stable"),
            "{}",
            PHOENIX_MANIFEST_URL
        );
        assert!(
            PHOENIX_MANIFEST_URL.contains(expected_platform),
            "{}",
            PHOENIX_MANIFEST_URL
        );
    }
}
