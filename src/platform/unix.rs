// Shared Unix helpers used by both the macOS and Linux platform modules.

use std::io;
use std::path::Path;
use std::process::{Command, Stdio};

/// Start a child in its own process group with stdio wired to /dev/null so it
/// outlives the launcher and is not signalled alongside it.
pub fn spawn_detached(exe: &Path) -> io::Result<u32> {
    use std::os::unix::process::CommandExt;
    let mut child = Command::new(exe)
        .current_dir(exe.parent().unwrap_or_else(|| Path::new(".")))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()?;
    let pid = child.id();
    // Reap the child when it exits so long-lived sessions do not accumulate
    // zombies; the reaper thread ends with the child.
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(pid)
}

/// Hand a URL to the desktop opener without blocking the caller.
pub fn open_with(opener: &str, url: &str) -> Result<(), String> {
    let mut child = Command::new(opener)
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("could not open browser ({opener}: {e})"))?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

/// Local wall-clock time as HH:MM:SS.
pub fn local_time() -> String {
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        if now == -1 || libc::localtime_r(&now, &mut tm).is_null() {
            return "--:--:--".to_string();
        }
        format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec)
    }
}
