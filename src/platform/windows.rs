// Windows platform implementation: PE client validation, ToolHelp process
// scanning with window titles, SChannel-friendly ShellExecuteW and detached
// process spawning.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{
    CloseHandle, HANDLE, HWND, INVALID_HANDLE_VALUE, LPARAM, SYSTEMTIME,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::SystemInformation::GetLocalTime;
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId, IsWindowVisible,
    SW_SHOWNORMAL,
};

use super::{env_path, SessionInfo};

pub const PLATFORM_LABEL: &str = "Windows";
pub const GATE_PATCH_SUPPORTED: bool = true;
pub const CLIENT_DISPLAY_NAME: &str = "Discord.exe";
pub const CLIENT_REL_PATH: &str = "Discord.exe";
pub const PHOENIX_MANIFEST_URL: &str =
    "https://updates.discord.com/distributions/phoenix/manifests/latest?channel=stable&platform=win&arch=x64";
pub const UI_FONT: &str = "Segoe UI";
pub const MONO_FONT: &str = "Consolas";
pub const TITLEBAR_LEFT_INSET: f32 = 12.0;
pub const CUSTOM_WINDOW_CONTROLS: bool = true;

pub fn default_install_root() -> PathBuf {
    if let Some(local) = env_path("LOCALAPPDATA") {
        return local.join("Discord");
    }
    if let Some(profile) = env_path("USERPROFILE") {
        return profile.join("AppData").join("Local").join("Discord");
    }
    if let Some(home) = env_path("HOME") {
        return home.join("AppData").join("Local").join("Discord");
    }
    PathBuf::from(".").join("Discord")
}

/// Confirm a client executable starts with the `MZ` DOS header.
pub fn validate_client_file(client: &Path) -> Result<(), String> {
    let mut head = [0u8; 2];
    let mut handle = File::open(client)
        .map_err(|e| format!("cannot open {}: {e}", client.display()))?;
    handle
        .read_exact(&mut head)
        .map_err(|_| format!("{} is truncated", client.display()))?;
    if &head != b"MZ" {
        return Err(format!("{} is not a Windows executable", client.display()));
    }
    Ok(())
}

/// Confirm a freshly extracted staging tree contains a Windows client.
pub fn validate_client_payload(stage_dir: &Path) -> Result<(), String> {
    let exe = stage_dir.join(CLIENT_REL_PATH);
    let mut head = [0u8; 2];
    let mut handle = File::open(&exe)
        .map_err(|e| format!("extract failed: Discord.exe missing from archive ({e})"))?;
    handle
        .read_exact(&mut head)
        .map_err(|_| "extract failed: Discord.exe is truncated".to_string())?;
    if &head != b"MZ" {
        return Err("extract failed: Discord.exe is not a Windows executable".to_string());
    }
    Ok(())
}

/// True when `path` is the client executable or lives below `root`.
pub fn path_under_root(path: &str, root: &Path) -> bool {
    let root = root.to_string_lossy().to_ascii_lowercase();
    let prefix = format!("{}\\", root.trim_end_matches('\\'));
    path.to_ascii_lowercase().starts_with(&prefix)
}

/// Case-insensitive comparison of a reported process path and a local path.
pub fn same_file_path(path: &str, target: &Path) -> bool {
    path.eq_ignore_ascii_case(&target.to_string_lossy())
}

pub fn open_url(url: &str) -> Result<(), String> {
    let op: Vec<u16> = "open".encode_utf16().chain(std::iter::once(0)).collect();
    let file: Vec<u16> = url.encode_utf16().chain(std::iter::once(0)).collect();
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            op.as_ptr(),
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if (result as isize) > 32 {
        Ok(())
    } else {
        Err(format!("could not open browser ({})", result as isize))
    }
}

pub fn spawn_detached(exe: &Path) -> std::io::Result<u32> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    let child = Command::new(exe)
        .current_dir(exe.parent().unwrap_or_else(|| Path::new(".")))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)
        .spawn()?;
    Ok(child.id())
}

pub fn local_time() -> String {
    let mut st: SYSTEMTIME = unsafe { std::mem::zeroed() };
    unsafe { GetLocalTime(&mut st) };
    format!("{:02}:{:02}:{:02}", st.wHour, st.wMinute, st.wSecond)
}

fn wide_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

fn window_title(pid: u32) -> String {
    struct Search {
        pid: u32,
        title: String,
    }

    unsafe extern "system" fn callback(hwnd: HWND, lparam: LPARAM) -> BOOL {
        unsafe {
            let search = &mut *(lparam as *mut Search);
            let mut wnd_pid: u32 = 0;
            GetWindowThreadProcessId(hwnd, &mut wnd_pid);
            if wnd_pid == search.pid && IsWindowVisible(hwnd) != 0 {
                let len = GetWindowTextLengthW(hwnd);
                if len > 0 {
                    let mut buf = vec![0u16; len as usize + 1];
                    let n = GetWindowTextW(hwnd, buf.as_mut_ptr(), len + 1);
                    if n > 0 {
                        search.title = String::from_utf16_lossy(&buf[..n as usize]);
                        return 0;
                    }
                }
            }
        }
        1
    }

    let mut search = Search {
        pid,
        title: String::new(),
    };
    unsafe {
        EnumWindows(Some(callback), &mut search as *mut Search as LPARAM);
    }
    search.title
}

pub fn scan_sessions() -> SessionInfo {
    let mut info = SessionInfo::default();
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot.is_null() || snapshot == INVALID_HANDLE_VALUE {
            return info;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snapshot, &mut entry);
        while ok != 0 {
            let name = wide_to_string(&entry.szExeFile);
            if name.eq_ignore_ascii_case("Discord.exe") {
                let pid = entry.th32ProcessID;
                let handle: HANDLE = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                if !handle.is_null() {
                    let mut buf = [0u16; 1024];
                    let mut size = buf.len() as u32;
                    if QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size) != 0 {
                        let path = String::from_utf16_lossy(&buf[..size as usize]);
                        let lower = path.to_ascii_lowercase();
                        if lower.contains("\\phoenix-") {
                            let title = window_title(pid);
                            info.phoenix.push((pid, path, title));
                        } else if lower.contains("\\app-1.0.") {
                            let title = window_title(pid);
                            info.legacy.push((pid, path, title));
                        }
                    }
                    CloseHandle(handle);
                }
            }
            ok = Process32NextW(snapshot, &mut entry);
        }
        CloseHandle(snapshot);
    }
    info.phoenix
        .sort_by_key(|(pid, _, title)| (title.is_empty(), *pid));
    info.legacy
        .sort_by_key(|(pid, _, title)| (title.is_empty(), *pid));
    info
}
