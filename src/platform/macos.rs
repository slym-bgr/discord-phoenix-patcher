// macOS platform implementation: application bundle layout, Mach-O payload
// checks, session discovery through `/bin/ps` and detached launches.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::{env_path, unix, SessionInfo};

pub const PLATFORM_LABEL: &str = "macOS";
pub const GATE_PATCH_SUPPORTED: bool = false;
pub const CLIENT_DISPLAY_NAME: &str = "Discord.app";
pub const CLIENT_REL_PATH: &str = "Discord.app/Contents/MacOS/Discord";
pub const PHOENIX_MANIFEST_URL: &str =
    "https://updates.discord.com/distributions/phoenix/manifests/latest?channel=stable&platform=osx&arch=x64";
pub const UI_FONT: &str = "Helvetica Neue";
pub const MONO_FONT: &str = "Menlo";
pub const TITLEBAR_LEFT_INSET: f32 = 76.0;
pub const CUSTOM_WINDOW_CONTROLS: bool = false;

// MH_MAGIC / MH_CIGAM / MH_MAGIC_64 / MH_CIGAM_64 and FAT_MAGIC / FAT_CIGAM.
const MACH_O_MAGICS: [[u8; 4]; 6] = [
    [0xFE, 0xED, 0xFA, 0xCE],
    [0xCE, 0xFA, 0xED, 0xFE],
    [0xFE, 0xED, 0xFA, 0xCF],
    [0xCF, 0xFA, 0xED, 0xFE],
    [0xCA, 0xFE, 0xBA, 0xBE],
    [0xBE, 0xBA, 0xFE, 0xCA],
];

pub fn default_install_root() -> PathBuf {
    if let Some(home) = env_path("HOME") {
        return home
            .join("Library")
            .join("Application Support")
            .join("discord");
    }
    PathBuf::from(".").join("Discord")
}

/// Confirm the bundle executable starts with a Mach-O or universal binary magic.
pub fn validate_client_file(client: &Path) -> Result<(), String> {
    let mut head = [0u8; 4];
    let mut handle = File::open(client)
        .map_err(|e| format!("cannot open {}: {e}", client.display()))?;
    handle
        .read_exact(&mut head)
        .map_err(|_| format!("{} is truncated", client.display()))?;
    if !MACH_O_MAGICS.contains(&head) {
        return Err(format!("{} is not a Mach-O executable", client.display()));
    }
    Ok(())
}

/// Confirm a freshly extracted staging tree contains a macOS app bundle binary.
pub fn validate_client_payload(stage_dir: &Path) -> Result<(), String> {
    let exe = stage_dir.join(CLIENT_REL_PATH);
    let mut head = [0u8; 4];
    let mut handle = File::open(&exe).map_err(|e| {
        format!("extract failed: Discord.app/Contents/MacOS/Discord missing from archive ({e})")
    })?;
    handle
        .read_exact(&mut head)
        .map_err(|_| "extract failed: Discord.app/Contents/MacOS/Discord is truncated".to_string())?;
    if !MACH_O_MAGICS.contains(&head) {
        return Err(
            "extract failed: Discord.app/Contents/MacOS/Discord is not a Mach-O executable"
                .to_string(),
        );
    }
    Ok(())
}

/// True when `path` is the client executable or lives below `root`.
pub fn path_under_root(path: &str, root: &Path) -> bool {
    Path::new(path).starts_with(root)
}

pub fn same_file_path(path: &str, target: &Path) -> bool {
    Path::new(path) == target
}

pub fn open_url(url: &str) -> Result<(), String> {
    unix::open_with("open", url)
}

pub fn spawn_detached(exe: &Path) -> std::io::Result<u32> {
    unix::spawn_detached(exe)
}

pub fn local_time() -> String {
    unix::local_time()
}

/// List running Discord binaries that belong to a `phoenix-*` or `app-1.0.*`
/// install through `ps`; macOS process listing does not expose windows here.
pub fn scan_sessions() -> SessionInfo {
    let mut info = SessionInfo::default();
    let output = match Command::new("/bin/ps")
        .args(["-axo", "pid=,comm="])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    {
        Ok(out) if out.status.success() => out,
        _ => return info,
    };
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let line = line.trim_start();
        let Some((pid_text, path)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(pid) = pid_text.trim().parse::<u32>() else {
            continue;
        };
        let path = path.trim();
        if Path::new(path).file_name().and_then(|name| name.to_str()) != Some("Discord") {
            continue;
        }
        let lower = path.to_ascii_lowercase();
        if lower.contains("/phoenix-") {
            info.phoenix.push((pid, path.to_string(), String::new()));
        } else if lower.contains("/app-1.0.") {
            info.legacy.push((pid, path.to_string(), String::new()));
        }
    }
    info.phoenix
        .sort_by_key(|(pid, _, title)| (title.is_empty(), *pid));
    info.legacy
        .sort_by_key(|(pid, _, title)| (title.is_empty(), *pid));
    info
}
