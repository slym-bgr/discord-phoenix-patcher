// Linux platform implementation: XDG install root, shell launcher + ELF
// binary payload checks, session discovery through `/proc` and detached
// launches.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use super::{env_path, unix, SessionInfo};

pub const PLATFORM_LABEL: &str = "Linux";
pub const GATE_PATCH_SUPPORTED: bool = false;
pub const CLIENT_DISPLAY_NAME: &str = "Discord";
pub const CLIENT_REL_PATH: &str = "Discord";
pub const PHOENIX_MANIFEST_URL: &str =
    "https://updates.discord.com/distributions/phoenix/manifests/latest?channel=stable&platform=linux&arch=x64";
pub const UI_FONT: &str = "DejaVu Sans";
pub const MONO_FONT: &str = "DejaVu Sans Mono";
pub const TITLEBAR_LEFT_INSET: f32 = 12.0;
pub const CUSTOM_WINDOW_CONTROLS: bool = true;

const LAUNCHER_BINARY: &str = "bin/discord-phoenix";

pub fn default_install_root() -> PathBuf {
    if let Some(data) = env_path("XDG_DATA_HOME") {
        if data.is_absolute() {
            return data.join("discord");
        }
    }
    if let Some(home) = env_path("HOME") {
        return home.join(".local").join("share").join("discord");
    }
    PathBuf::from(".").join("Discord")
}

fn check_launcher_and_elf(
    launcher: &Path,
    binary: &Path,
    missing_launcher: impl FnOnce(std::io::Error) -> String,
    truncated_launcher: &str,
    bad_launcher: &str,
    missing_binary: impl FnOnce(std::io::Error) -> String,
    truncated_binary: &str,
    bad_binary: &str,
) -> Result<(), String> {
    let mut head = [0u8; 2];
    let mut handle = File::open(launcher).map_err(missing_launcher)?;
    handle
        .read_exact(&mut head)
        .map_err(|_| truncated_launcher.to_string())?;
    if &head != b"#!" {
        return Err(bad_launcher.to_string());
    }
    let mut elf = [0u8; 4];
    let mut bin_handle = File::open(binary).map_err(missing_binary)?;
    bin_handle
        .read_exact(&mut elf)
        .map_err(|_| truncated_binary.to_string())?;
    if &elf != b"\x7fELF" {
        return Err(bad_binary.to_string());
    }
    Ok(())
}

/// Confirm the install's `Discord` launcher starts with `#!` and its sibling
/// `bin/discord-phoenix` binary starts with the ELF magic.
pub fn validate_client_file(client: &Path) -> Result<(), String> {
    let parent = client.parent().unwrap_or_else(|| Path::new("."));
    let binary = parent.join(LAUNCHER_BINARY);
    check_launcher_and_elf(
        client,
        &binary,
        |e| format!("cannot open {}: {e}", client.display()),
        &format!("{} is truncated", client.display()),
        &format!("{} is not a shell launcher script", client.display()),
        |e| format!("cannot open {}: {e}", binary.display()),
        &format!("{} is truncated", binary.display()),
        &format!("{} is not an ELF executable", binary.display()),
    )
}

/// Confirm a freshly extracted staging tree contains the launcher script and
/// the ELF binary behind it.
pub fn validate_client_payload(stage_dir: &Path) -> Result<(), String> {
    let launcher = stage_dir.join(CLIENT_REL_PATH);
    let binary = stage_dir.join(LAUNCHER_BINARY);
    check_launcher_and_elf(
        &launcher,
        &binary,
        |e| format!("extract failed: Discord missing from archive ({e})"),
        "extract failed: Discord is truncated",
        "extract failed: Discord is not a shell launcher script",
        |e| format!("extract failed: bin/discord-phoenix missing from archive ({e})"),
        "extract failed: bin/discord-phoenix is truncated",
        "extract failed: bin/discord-phoenix is not an ELF executable",
    )
}

/// True when `path` is the client executable or lives below `root`.
pub fn path_under_root(path: &str, root: &Path) -> bool {
    Path::new(path).starts_with(root)
}

pub fn same_file_path(path: &str, target: &Path) -> bool {
    Path::new(path) == target
}

pub fn open_url(url: &str) -> Result<(), String> {
    unix::open_with("xdg-open", url)
}

pub fn spawn_detached(exe: &Path) -> std::io::Result<u32> {
    unix::spawn_detached(exe)
}

pub fn local_time() -> String {
    unix::local_time()
}

/// List running Discord binaries that belong to a `phoenix-*` or `app-1.0.*`
/// install by reading each process's `/proc/<pid>/exe` link.
pub fn scan_sessions() -> SessionInfo {
    let mut info = SessionInfo::default();
    let Ok(entries) = fs::read_dir("/proc") else {
        return info;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_text) = name.to_str() else {
            continue;
        };
        if !name_text.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = name_text.parse::<u32>() else {
            continue;
        };
        let Ok(exe) = fs::read_link(entry.path().join("exe")) else {
            continue;
        };
        let mut path = exe.to_string_lossy().into_owned();
        if let Some(stripped) = path.strip_suffix(" (deleted)") {
            path = stripped.to_string();
        }
        let lower = path.to_ascii_lowercase();
        if lower.contains("/phoenix-") {
            info.phoenix.push((pid, path, String::new()));
        } else if lower.contains("/app-1.0.") {
            info.legacy.push((pid, path, String::new()));
        }
    }
    info.phoenix
        .sort_by_key(|(pid, _, title)| (title.is_empty(), *pid));
    info.legacy
        .sort_by_key(|(pid, _, title)| (title.is_empty(), *pid));
    info
}
