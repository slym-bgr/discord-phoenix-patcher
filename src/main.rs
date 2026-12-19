#![cfg_attr(all(not(debug_assertions), target_os = "windows"), windows_subsystem = "windows")]

// Discord Phoenix Patcher - compact native Rust control surface for switching between the
// Phoenix and Legacy Discord clients. All detection and file operations run
// on one background worker; the UI only shows the active version, actionable
// notices, and the activity log.

mod backend;
mod platform;

use std::f32::consts::TAU;
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::time::{Duration, Instant};

use gpui_kit::base::{Scrollbar, ScrollbarMode};
use gpui_kit::component::theme::{Theme, ThemeMode};
use gpui_kit::component::tooltip::Tooltip;
use gpui_kit::component::{Icon, IconName, Sizable};
use gpui_kit::prelude::*;
use gpui_kit::*;

use backend::{Env, Gate, OpOutcome, Status};

#[cfg(target_os = "windows")]
use windows_sys::core::BOOL;
#[cfg(target_os = "windows")]
use windows_sys::Win32::Foundation::{HWND, LPARAM, WPARAM};
#[cfg(target_os = "windows")]
use windows_sys::Win32::System::Threading::GetCurrentProcessId;
#[cfg(target_os = "windows")]
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateIconFromResourceEx, EnumWindows, GetWindowTextLengthW, GetWindowTextW,
    GetWindowThreadProcessId, HICON, ICON_BIG, ICON_SMALL, IsWindowVisible, SendMessageW,
    WM_SETICON,
};

// ---------------------------------------------------------------------------
// Palette
// ---------------------------------------------------------------------------
const BG: u32 = 0x0B0B0E;
const CARD: u32 = 0x141418;
const CARD_2: u32 = 0x1C1C22;
const TRACK: u32 = 0x0E0E12;
const BORDER: u32 = 0x24242B;
const TEXT: u32 = 0xF2F1F4;
const MUTED: u32 = 0x9D9AA6;
const DIM: u32 = 0x66636F;
const ACCENT: u32 = 0xFF3B5C;
const ACCENT_HOT: u32 = 0xFF5572;
const ACCENT_DARK: u32 = 0xD92B4A;
const OK: u32 = 0x4CC38A;
const WARN: u32 = 0xE3B341;
const ERR: u32 = 0xF2556E;
const WHITE: u32 = 0xFFFFFF;

// Startup splash timing, in seconds from app start.
const SPLASH_MIN: f64 = 0.85;
const SPLASH_FADE: f64 = 0.42;

// Discord Phoenix Patcher lightning mark traced from the source logo in 256x128 design space.
const MARK_BIG: [(f32, f32); 4] = [
    (95.0, 5.0),
    (245.0, 6.0),
    (11.0, 122.0),
    (118.0, 26.0),
];
const MARK_SMALL: [(f32, f32); 5] = [
    (159.0, 59.0),
    (199.0, 91.0),
    (136.0, 122.0),
    (151.0, 92.0),
    (109.0, 86.0),
];

// Official Discord Clyde mark in a 24x24 design box, with SVG arcs expanded
// to cubic Beziers. The two eye contours are holes via the even-odd fill rule.
#[derive(Clone, Copy)]
enum DiscordCmd {
    Move(f32, f32),
    Curve(f32, f32, f32, f32, f32, f32),
    Close,
}

const DISCORD_MARK: &[DiscordCmd] = &[
    DiscordCmd::Move(20.3170, 4.3698),
    DiscordCmd::Curve(18.7610, 3.6556, 17.1189, 3.1462, 15.4319, 2.8546),
    DiscordCmd::Curve(15.4006, 2.8488, 15.3688, 2.8638, 15.3534, 2.8917),
    DiscordCmd::Curve(15.1424, 3.2670, 14.9087, 3.7565, 14.7451, 4.1412),
    DiscordCmd::Curve(12.9004, 3.8650, 11.0651, 3.8650, 9.2583, 4.1412),
    DiscordCmd::Curve(9.0947, 3.7479, 8.8525, 3.2670, 8.6406, 2.8917),
    DiscordCmd::Curve(8.6246, 2.8645, 8.5933, 2.8497, 8.5621, 2.8547),
    DiscordCmd::Curve(6.8749, 3.1457, 5.2327, 3.6549, 3.6769, 4.3697),
    DiscordCmd::Curve(3.6636, 4.3754, 3.6524, 4.3851, 3.6448, 4.3974),
    DiscordCmd::Curve(0.5334, 9.0458, -0.3190, 13.5799, 0.0992, 18.0578),
    DiscordCmd::Curve(0.1016, 18.0799, 0.1129, 18.1002, 0.1304, 18.1139),
    DiscordCmd::Curve(2.1832, 19.6215, 4.1717, 20.5367, 6.1233, 21.1433),
    DiscordCmd::Curve(6.1543, 21.1526, 6.1880, 21.1415, 6.2075, 21.1157),
    DiscordCmd::Curve(6.6691, 20.4853, 7.0806, 19.8205, 7.4335, 19.1215),
    DiscordCmd::Curve(7.4433, 19.1021, 7.4444, 19.0795, 7.4364, 19.0593),
    DiscordCmd::Curve(7.4285, 19.0391, 7.4123, 19.0233, 7.3919, 19.0158),
    DiscordCmd::Curve(6.7391, 18.7682, 6.1176, 18.4663, 5.5197, 18.1235),
    DiscordCmd::Curve(5.4976, 18.1105, 5.4834, 18.0873, 5.4818, 18.0617),
    DiscordCmd::Curve(5.4803, 18.0361, 5.4917, 18.0113, 5.5121, 17.9958),
    DiscordCmd::Curve(5.6379, 17.9015, 5.7638, 17.8035, 5.8839, 17.7044),
    DiscordCmd::Curve(5.9056, 17.6865, 5.9358, 17.6824, 5.9615, 17.6939),
    DiscordCmd::Curve(9.8893, 19.4872, 14.1415, 19.4872, 18.0229, 17.6939),
    DiscordCmd::Curve(18.0487, 17.6816, 18.0793, 17.6854, 18.1014, 17.7034),
    DiscordCmd::Curve(18.2216, 17.8024, 18.3474, 17.9015, 18.4742, 17.9958),
    DiscordCmd::Curve(18.4947, 18.0112, 18.5062, 18.0358, 18.5049, 18.0614),
    DiscordCmd::Curve(18.5035, 18.0869, 18.4896, 18.1102, 18.4676, 18.1234),
    DiscordCmd::Curve(17.8695, 18.4727, 17.2429, 18.7709, 16.5946, 19.0148),
    DiscordCmd::Curve(16.5742, 19.0226, 16.5582, 19.0387, 16.5504, 19.0590),
    DiscordCmd::Curve(16.5426, 19.0794, 16.5439, 19.1021, 16.5539, 19.1215),
    DiscordCmd::Curve(16.9143, 19.8195, 17.3258, 20.4843, 17.7789, 21.1147),
    DiscordCmd::Curve(17.7978, 21.1413, 17.8319, 21.1529, 17.8631, 21.1433),
    DiscordCmd::Curve(19.8241, 20.5366, 21.8126, 19.6214, 23.8654, 18.1139),
    DiscordCmd::Curve(23.8833, 18.1009, 23.8947, 18.0807, 23.8967, 18.0587),
    DiscordCmd::Curve(24.3971, 12.8817, 23.0585, 8.3848, 20.3482, 4.3983),
    DiscordCmd::Curve(20.3415, 4.3854, 20.3305, 4.3752, 20.3170, 4.3697),
    DiscordCmd::Close,
    DiscordCmd::Move(8.0200, 15.3312),
    DiscordCmd::Curve(6.8375, 15.3312, 5.8631, 14.2455, 5.8631, 12.9122),
    DiscordCmd::Curve(5.8631, 11.5790, 6.8186, 10.4933, 8.0201, 10.4933),
    DiscordCmd::Curve(9.2309, 10.4933, 10.1958, 11.5885, 10.1769, 12.9123),
    DiscordCmd::Curve(10.1769, 14.2455, 9.2214, 15.3312, 8.0200, 15.3312),
    DiscordCmd::Close,
    DiscordCmd::Move(15.9948, 15.3312),
    DiscordCmd::Curve(14.8123, 15.3312, 13.8379, 14.2455, 13.8379, 12.9122),
    DiscordCmd::Curve(13.8379, 11.5790, 14.7933, 10.4933, 15.9948, 10.4933),
    DiscordCmd::Curve(17.2056, 10.4933, 18.1705, 11.5885, 18.1516, 12.9123),
    DiscordCmd::Curve(18.1516, 14.2455, 17.2056, 15.3312, 15.9948, 15.3312),
    DiscordCmd::Close,
];

// ---------------------------------------------------------------------------
// Color helpers
// ---------------------------------------------------------------------------
fn c(hex: u32) -> Rgba {
    rgb(hex)
}

fn ca(hex: u32, a: u8) -> Rgba {
    Rgba {
        a: a as f32 / 255.0,
        ..rgb(hex)
    }
}

/// Scale an existing color's alpha, for fade-in/out overlays.
fn fade(color: Rgba, mul: f32) -> Rgba {
    Rgba {
        a: (color.a * mul).clamp(0.0, 1.0),
        ..color
    }
}

fn smoothstep(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

fn ease_out_cubic(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    1.0 - (1.0 - t).powi(3)
}

fn lerp_rgba(a: Rgba, b: Rgba, t: f32) -> Rgba {
    let t = t.clamp(0.0, 1.0);
    Rgba {
        r: a.r + (b.r - a.r) * t,
        g: a.g + (b.g - a.g) * t,
        b: a.b + (b.b - a.b) * t,
        a: a.a + (b.a - a.a) * t,
    }
}

fn lerp_color(a: u32, b: u32, t: f32) -> Rgba {
    lerp_rgba(c(a), c(b), t)
}

fn configure_theme(cx: &mut App) {
    Theme::change(ThemeMode::Dark, None, cx);
    Theme::update(cx, |theme| {
        theme.background = c(BG).into();
        theme.foreground = c(TEXT).into();
        theme.border = c(BORDER).into();
        theme.primary = c(ACCENT).into();
        theme.primary_foreground = c(WHITE).into();
        theme.primary_hover = c(ACCENT_HOT).into();
        theme.primary_active = c(ACCENT_DARK).into();
        theme.muted = c(CARD_2).into();
        theme.muted_foreground = c(DIM).into();
        theme.input = c(BORDER).into();
        theme.accent = c(ACCENT).into();
        theme.accent_foreground = c(WHITE).into();
        theme.secondary_foreground = c(TEXT).into();
        theme.button_primary = c(ACCENT).into();
        theme.button_primary_hover = c(ACCENT_HOT).into();
        theme.button_primary_active = c(ACCENT_DARK).into();
        theme.button_primary_foreground = c(WHITE).into();
        theme.danger = c(ACCENT).into();
        theme.ring = c(ACCENT).into();
        theme.title_bar = c(BG).into();
        theme.title_bar_border = c(BORDER).into();
        theme.window_border = c(BORDER).into();
        theme.radius = px(10.);
        theme.radius_lg = px(14.);
        theme.shadow = false;
        theme.focus_ring = false;
        theme.font_family = platform::UI_FONT.into();
        theme.mono_font_family = platform::MONO_FONT.into();
    });
}

// ---------------------------------------------------------------------------
// Worker protocol
// ---------------------------------------------------------------------------
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Legacy,
    Phoenix,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NoticeLevel {
    Err,
    Warn,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tone {
    Ok,
    Info,
    Warn,
    Err,
    Busy,
}

fn tone_color(tone: Tone) -> u32 {
    match tone {
        Tone::Ok | Tone::Info | Tone::Busy => 0xEAE8F0,
        Tone::Warn => 0xF0C878,
        Tone::Err => 0xFF8A9B,
    }
}

fn tone_dot(tone: Tone) -> u32 {
    match tone {
        Tone::Ok => OK,
        Tone::Info => 0x817E8B,
        Tone::Warn => WARN,
        Tone::Err => ERR,
        Tone::Busy => ACCENT,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LogTag {
    Info,
    Action,
    Ok,
    Warn,
    Err,
}

impl LogTag {
    fn color(self) -> u32 {
        match self {
            LogTag::Info => 0x6E6B78,
            LogTag::Action => 0xA9A6B2,
            LogTag::Ok => OK,
            LogTag::Warn => WARN,
            LogTag::Err => ERR,
        }
    }

    fn text_color(self) -> u32 {
        match self {
            LogTag::Info => 0xC4C1CC,
            LogTag::Action => 0xF0EEF4,
            LogTag::Ok => 0x8FDDB4,
            LogTag::Warn => 0xEAC26A,
            LogTag::Err => 0xFF8093,
        }
    }
}

enum Cmd {
    Launch(Mode),
}

enum Event {
    Status(Status),
    Log(LogTag, String),
    Progress { fraction: f32, text: String },
    Done,
    Notice { text: String, level: NoticeLevel },
}

fn running_pids(status: &Status, mode: Mode) -> Vec<u32> {
    let list = match mode {
        Mode::Phoenix => &status.session.phoenix,
        Mode::Legacy => &status.session.legacy,
    };
    let mut pids: Vec<u32> = list.iter().map(|(pid, _, _)| *pid).collect();
    pids.sort_unstable();
    pids.dedup();
    pids
}

#[derive(Default)]
struct Running {
    phoenix: Vec<u32>,
    legacy: Vec<u32>,
}

impl Running {
    fn snapshot(status: &Status) -> Self {
        Self {
            phoenix: running_pids(status, Mode::Phoenix),
            legacy: running_pids(status, Mode::Legacy),
        }
    }
}

fn status_issue(status: &Status) -> Option<&'static str> {
    if !status.ok {
        return None;
    }
    match status.gate {
        Gate::Patched(1) | Gate::Native => {
            if !status.distribution_phoenix {
                Some("Launcher mismatch — Launch to repair")
            } else if status.handoff_present {
                Some("Stale handoff — Launch to repair")
            } else {
                None
            }
        }
        Gate::Patched(_) => Some("Patch incomplete — Launch to repair"),
        Gate::Original => {
            if status.distribution_phoenix {
                Some("Launcher mismatch — Launch to repair")
            } else {
                None
            }
        }
        Gate::Unknown => {
            if status.backup_present {
                Some("Unrecognized version — select Legacy and Launch to repair")
            } else {
                Some("Unrecognized client version")
            }
        }
    }
}

/// Initial switch position for the first status snapshot. After this the
/// user's own selection wins until they move it again.
fn initial_mode(status: &Status) -> Option<Mode> {
    if !status.ok {
        let missing = status
            .error
            .as_deref()
            .map(|err| err.to_ascii_lowercase().contains("no phoenix-"))
            .unwrap_or(false);
        return missing.then_some(Mode::Phoenix);
    }
    match status.gate {
        Gate::Patched(_) | Gate::Native => Some(Mode::Phoenix),
        Gate::Original => Some(Mode::Legacy),
        Gate::Unknown => Some(if status.backup_present {
            Mode::Legacy
        } else {
            Mode::Phoenix
        }),
    }
}

fn emit(ev_tx: &Sender<Event>, ev: Event) {
    let _ = ev_tx.send(ev);
}

/// Map raw backend outcome lines into user-facing activity entries. Returns
/// `None` for technical lines that should stay hidden.
fn humanize_outcome_line(line: &str) -> Option<(LogTag, String)> {
    let line = line.trim();
    if line.starts_with("[!] ") {
        let raw = line.strip_prefix("[!] ").unwrap_or(line);
        let raw = raw.strip_prefix("launcher: ").unwrap_or(raw);
        return Some((LogTag::Err, backend::friendly_error(raw)));
    }
    if let Some(rest) = line.strip_prefix("[+] installed phoenix-") {
        return Some((LogTag::Ok, format!("Phoenix {rest} installed")));
    }
    if let Some(rest) = line.strip_prefix("[+] updated phoenix-") {
        return Some((LogTag::Ok, format!("Phoenix updated · {rest}")));
    }
    if let Some(rest) = line.strip_prefix("[=] Phoenix up to date (phoenix-") {
        return Some((
            LogTag::Info,
            format!("Phoenix up to date · {}", rest.trim_end_matches(')')),
        ));
    }
    if line.starts_with("[*] backing up") {
        return Some((LogTag::Info, "Backing up original client…".to_owned()));
    }
    if line.starts_with("[*] backup complete") {
        return Some((LogTag::Ok, "Original backed up".to_owned()));
    }
    if line.starts_with("[+] patched startup check") {
        return Some((LogTag::Ok, "Client patched".to_owned()));
    }
    if line.starts_with("[+] startup check verified") {
        return Some((LogTag::Ok, "Patch verified".to_owned()));
    }
    if let Some(rest) = line.strip_prefix("[+] native client verified on ") {
        return Some((LogTag::Ok, format!("Client verified · {rest}")));
    }
    if line.starts_with("[*] backed up ") {
        return None;
    }
    if line.starts_with("[+] new bytes:") || line.starts_with("[+] backup kept at:") {
        return None;
    }
    if line.starts_with("[+] removed stale") {
        return Some((LogTag::Ok, "Stale handoff cleared".to_owned()));
    }
    if line.contains("launcher_settings.toml -> distribution = \"phoenix\"") {
        return Some((LogTag::Ok, "Launcher set to Phoenix".to_owned()));
    }
    if line.starts_with("[+] restored ") && line.contains("launcher_settings.toml") {
        return Some((LogTag::Ok, "Launcher set to Legacy".to_owned()));
    }
    if line.contains("launcher_settings.toml -> distribution = \"app\"") {
        return Some((LogTag::Ok, "Launcher set to Legacy".to_owned()));
    }
    if line.starts_with("[*] restoring original") {
        return Some((LogTag::Info, "Restoring Legacy client…".to_owned()));
    }
    if line.starts_with("[*] restored sha256") {
        return None;
    }
    if line.starts_with("[+] original Discord.exe restored") {
        return Some((LogTag::Ok, "Legacy client restored".to_owned()));
    }
    if line.starts_with("[+] launched Phoenix") {
        return Some((LogTag::Ok, "Phoenix launched".to_owned()));
    }
    if line.starts_with("[+] launched Legacy") {
        return Some((LogTag::Ok, "Legacy launched".to_owned()));
    }
    if line.starts_with("[*] note:") || line.starts_with("[=]") {
        return None;
    }
    None
}

fn finish_outcome(ev_tx: &Sender<Event>, outcome: &OpOutcome) {
    let mut visible = 0usize;
    let mut first_error: Option<String> = None;
    for line in &outcome.lines {
        if let Some((tag, text)) = humanize_outcome_line(line) {
            if tag == LogTag::Err && first_error.is_none() {
                first_error = Some(text.clone());
            }
            emit(ev_tx, Event::Log(tag, text));
            visible += 1;
        }
    }
    if outcome.ok && visible == 0 {
        emit(ev_tx, Event::Log(LogTag::Info, "Already up to date".to_owned()));
    }
    if let Some(err) = first_error {
        let level = if err == "Close Phoenix, then try again" {
            NoticeLevel::Warn
        } else {
            NoticeLevel::Err
        };
        emit(ev_tx, Event::Notice { text: err, level });
    } else if !outcome.ok {
        emit(ev_tx, Event::Log(LogTag::Err, "Operation failed".to_owned()));
        emit(
            ev_tx,
            Event::Notice {
                text: "Operation failed".to_owned(),
                level: NoticeLevel::Err,
            },
        );
    }
}

/// Runs the Phoenix launch on the worker while streaming throttled progress
/// events to the UI. Every changed stage stays on screen for at least 130 ms;
/// same-stage updates (backup percent) are capped at one per 45 ms.
fn run_phoenix_with_progress(
    env: &Env,
    ev_tx: &Sender<Event>,
    work: fn(&Env, &mut dyn FnMut(f32, String)) -> OpOutcome,
) -> OpOutcome {
    const STAGE_MIN_SHOW: Duration = Duration::from_millis(130);
    const SAME_STAGE_INTERVAL: Duration = Duration::from_millis(45);
    let mut last_emit: Option<(String, Instant)> = None;
    let mut progress = |fraction: f32, text: String| {
        let stage = text.split('…').next().unwrap_or(&text).trim().to_owned();
        let now = Instant::now();
        if let Some((prev_stage, prev_at)) = &last_emit {
            if *prev_stage != stage {
                let shown = now.duration_since(*prev_at);
                if shown < STAGE_MIN_SHOW {
                    std::thread::sleep(STAGE_MIN_SHOW - shown);
                }
            } else if now.duration_since(*prev_at) < SAME_STAGE_INTERVAL {
                return;
            }
        }
        emit(
            ev_tx,
            Event::Progress {
                fraction: fraction.clamp(0.0, 1.0),
                text: text.clone(),
            },
        );
        last_emit = Some((stage, Instant::now()));
    };
    work(env, &mut progress)
}

fn launch_phoenix_with_progress(env: &Env, ev_tx: &Sender<Event>) -> OpOutcome {
    run_phoenix_with_progress(env, ev_tx, backend::launch_phoenix)
}

fn launch_legacy_with_progress(env: &Env, ev_tx: &Sender<Event>) -> OpOutcome {
    run_phoenix_with_progress(env, ev_tx, backend::launch_legacy)
}

fn handle_command(
    env: &Env,
    ev_tx: &Sender<Event>,
    cmd: Cmd,
    status: &mut Status,
    prev: &mut Running,
) {
    match cmd {
        Cmd::Launch(mode) => {
            emit(
                ev_tx,
                Event::Log(
                    LogTag::Action,
                    match mode {
                        Mode::Phoenix => "Launching Phoenix…".to_owned(),
                        Mode::Legacy => "Launching Legacy…".to_owned(),
                    },
                ),
            );
            let outcome = match mode {
                Mode::Phoenix => launch_phoenix_with_progress(env, ev_tx),
                Mode::Legacy => launch_legacy_with_progress(env, ev_tx),
            };
            let launched_pid = outcome.lines.iter().find_map(|line| {
                line.strip_prefix("[+] launched Phoenix detached (pid ")
                    .or_else(|| line.strip_prefix("[+] launched Legacy detached (pid "))
                    .and_then(|rest| rest.strip_suffix(')'))
                    .and_then(|num| num.parse::<u32>().ok())
            });
            finish_outcome(ev_tx, &outcome);
            let mut fresh = backend::load_status(env);
            if outcome.ok {
                if let Some(pid) = launched_pid {
                    let is_running = |st: &Status| match mode {
                        Mode::Phoenix => running_pids(st, Mode::Phoenix).contains(&pid),
                        Mode::Legacy => !st.session.legacy.is_empty(),
                    };
                    let mut running = is_running(&fresh);
                    if !running {
                        for _ in 0..6 {
                            std::thread::sleep(Duration::from_millis(120));
                            fresh = backend::load_status(env);
                            if is_running(&fresh) {
                                running = true;
                                break;
                            }
                        }
                    }
                    let already_running = match mode {
                        Mode::Phoenix => prev.phoenix.contains(&pid),
                        Mode::Legacy => !prev.legacy.is_empty(),
                    };
                    if running && !already_running {
                        match mode {
                            Mode::Phoenix => emit(
                                ev_tx,
                                Event::Log(LogTag::Ok, format!("Phoenix started · PID {pid}")),
                            ),
                            Mode::Legacy => emit(
                                ev_tx,
                                Event::Log(LogTag::Ok, "Legacy started".to_owned()),
                            ),
                        }
                    }
                }
            }
            *prev = Running::snapshot(&fresh);
            *status = fresh.clone();
            emit(ev_tx, Event::Status(fresh));
            emit(ev_tx, Event::Done);
        }
    }
}

fn worker_loop(env: Env, cmd_rx: Receiver<Cmd>, ev_tx: Sender<Event>) {
    let mut status = backend::load_status(&env);
    let mut prev = Running::snapshot(&status);
    let mut last_error_logged: Option<String> = None;

    if !status.ok {
        if let Some(err) = &status.error {
            emit(
                &ev_tx,
                Event::Log(LogTag::Err, backend::friendly_error(err)),
            );
            last_error_logged = Some(err.clone());
        }
    } else {
        let phoenix_running = !prev.phoenix.is_empty();
        let legacy_running = !prev.legacy.is_empty();
        if phoenix_running {
            for pid in &prev.phoenix {
                emit(
                    &ev_tx,
                    Event::Log(LogTag::Ok, format!("Phoenix running · PID {pid}")),
                );
            }
        }
        if legacy_running {
            emit(&ev_tx, Event::Log(LogTag::Info, "Legacy running".to_owned()));
        }
        if !phoenix_running && !legacy_running {
            match status.gate {
                Gate::Patched(1) | Gate::Native
                    if status.distribution_phoenix && !status.handoff_present =>
                {
                    emit(&ev_tx, Event::Log(LogTag::Info, "Phoenix active".to_owned()));
                }
                Gate::Original if !status.distribution_phoenix => {
                    emit(&ev_tx, Event::Log(LogTag::Info, "Legacy active".to_owned()));
                }
                _ => {}
            }
        }
    }
    let mut last_issue = status_issue(&status);
    if let Some(issue) = last_issue {
        emit(&ev_tx, Event::Log(LogTag::Warn, issue.to_owned()));
    }
    emit(&ev_tx, Event::Status(status.clone()));

    let poll_every = Duration::from_millis(800);
    let mut last_poll = Instant::now();
    loop {
        let wait = poll_every.saturating_sub(last_poll.elapsed());
        match cmd_rx.recv_timeout(wait) {
            Ok(cmd) => {
                handle_command(&env, &ev_tx, cmd, &mut status, &mut prev);
                last_poll = Instant::now();
                loop {
                    match cmd_rx.try_recv() {
                        Ok(next) => {
                            handle_command(&env, &ev_tx, next, &mut status, &mut prev);
                            last_poll = Instant::now();
                        }
                        Err(TryRecvError::Empty) => break,
                        Err(TryRecvError::Disconnected) => return,
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                last_poll = Instant::now();
                let fresh = backend::load_status(&env);
                let now = Running::snapshot(&fresh);
                for pid in &now.phoenix {
                    if !prev.phoenix.contains(pid) {
                        emit(
                            &ev_tx,
                            Event::Log(LogTag::Ok, format!("Phoenix started · PID {pid}")),
                        );
                    }
                }
                if prev.phoenix.iter().any(|p| !now.phoenix.contains(p)) {
                    emit(&ev_tx, Event::Log(LogTag::Info, "Phoenix closed".to_owned()));
                }
                if prev.legacy.is_empty() && !now.legacy.is_empty() {
                    emit(&ev_tx, Event::Log(LogTag::Ok, "Legacy started".to_owned()));
                }
                if !prev.legacy.is_empty() && now.legacy.is_empty() {
                    emit(&ev_tx, Event::Log(LogTag::Info, "Legacy closed".to_owned()));
                }
                prev = now;
                if !fresh.ok {
                    if let Some(err) = &fresh.error {
                        if last_error_logged.as_deref() != Some(err.as_str()) {
                            emit(
                                &ev_tx,
                                Event::Log(LogTag::Err, backend::friendly_error(err)),
                            );
                            last_error_logged = Some(err.clone());
                        }
                    }
                } else {
                    last_error_logged = None;
                }
                let issue = status_issue(&fresh);
                if issue != last_issue {
                    if let Some(msg) = issue {
                        emit(&ev_tx, Event::Log(LogTag::Warn, msg.to_owned()));
                    }
                    last_issue = issue;
                }
                status = fresh.clone();
                emit(&ev_tx, Event::Status(fresh));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}

// ---------------------------------------------------------------------------
// Tweening / app state
// ---------------------------------------------------------------------------
#[derive(Clone, Copy, Default)]
struct Tween {
    from: f32,
    to: f32,
    start: f64,
    duration: f64,
    value: f32,
}

impl Tween {
    fn retarget(&mut self, target: f32, now: f64, duration: f64) {
        if (self.to - target).abs() > f32::EPSILON {
            self.from = self.value;
            self.to = target;
            self.start = now;
            self.duration = duration;
        }
    }

    fn snap(&mut self, target: f32) {
        self.from = target;
        self.to = target;
        self.start = 0.0;
        self.duration = 0.0;
        self.value = target;
    }

    fn update(&mut self, now: f64) {
        if self.duration <= 0.0 {
            self.value = self.to;
            return;
        }
        let k = ((now - self.start) / self.duration).clamp(0.0, 1.0) as f32;
        self.value = self.from + (self.to - self.from) * k;
        if k >= 1.0 {
            self.value = self.to;
        }
    }

    fn animating(&self, now: f64) -> bool {
        (self.to - self.from).abs() > f32::EPSILON && now < self.start + self.duration
    }
}

struct Notice {
    text: String,
    level: NoticeLevel,
    until: f64,
}

struct LogEntry {
    time: String,
    text: String,
    tag: LogTag,
}

struct StatusLine {
    text: String,
    tone: Tone,
    pulse: bool,
}

/// Opacity/scale inputs for the startup splash on a given frame.
struct SplashFrame {
    bg: f32,
    content: f32,
    exit: f32,
}

struct PhoenixPatcherApp {
    status: Status,
    loaded: bool,
    loaded_at: Option<f64>,
    splash_done: bool,
    log: Vec<LogEntry>,
    busy: bool,
    busy_text: Option<String>,
    busy_progress: Option<f32>,
    notice: Option<Notice>,
    cmd_tx: Sender<Cmd>,
    ev_rx: Receiver<Event>,
    ev_tx: Sender<Event>,
    start: Instant,
    launch_hovered: bool,
    launch_down: bool,
    discord_hovered: bool,
    discord_down: bool,
    preferred_mode: Option<Mode>,
    switch_hover_half: Option<Mode>,
    log_scroll: ScrollHandle,
    thumb_tween: Tween,
    vis_tween: Tween,
    launch_hover_tween: Tween,
    discord_hover_tween: Tween,
    progress_tween: Tween,
}

fn placeholder_status() -> Status {
    Status {
        ok: false,
        error: None,
        exe: None,
        build_name: String::new(),
        size_mb: 0.0,
        gate: Gate::Unknown,
        head_hex: String::new(),
        gate_offset: 0,
        backup_present: false,
        backup_sha: None,
        distribution_phoenix: false,
        handoff_present: false,
        session: backend::SessionInfo::default(),
    }
}

impl PhoenixPatcherApp {
    fn new(_window: &mut Window, cx: &mut Context<Self>) -> Self {
        let env = Env::detect();
        let (cmd_tx, cmd_rx) = mpsc::channel::<Cmd>();
        let (ev_tx, ev_rx) = mpsc::channel::<Event>();
        let ui_ev_tx = ev_tx.clone();
        {
            let env = env.clone();
            std::thread::spawn(move || worker_loop(env, cmd_rx, ev_tx));
        }

        let app = Self {
            status: placeholder_status(),
            loaded: false,
            loaded_at: None,
            splash_done: false,
            log: Vec::new(),
            busy: false,
            busy_text: None,
            busy_progress: None,
            notice: None,
            cmd_tx,
            ev_rx,
            ev_tx: ui_ev_tx,
            start: Instant::now(),
            launch_hovered: false,
            launch_down: false,
            discord_hovered: false,
            discord_down: false,
            preferred_mode: None,
            switch_hover_half: None,
            log_scroll: ScrollHandle::new(),
            thumb_tween: Tween::default(),
            vis_tween: Tween::default(),
            launch_hover_tween: Tween::default(),
            discord_hover_tween: Tween::default(),
            progress_tween: Tween::default(),
        };

        let pump = cx.spawn(async move |this, cx| {
            loop {
                let delay = match this.update(cx, |app, cx| app.tick(cx)) {
                    Ok(delay) => delay,
                    Err(_) => break,
                };
                cx.background_executor().timer(delay).await;
            }
        });
        pump.detach();
        app
    }

    fn now(&self) -> f64 {
        self.start.elapsed().as_secs_f64()
    }

    fn push_log(&mut self, tag: LogTag, text: String) {
        let at_bottom = self.log_scroll.offset().y <= self.log_scroll.max_offset().y + px(2.0);
        self.log.push(LogEntry {
            time: platform::local_time(),
            text,
            tag,
        });
        if self.log.len() > 200 {
            let overflow = self.log.len() - 200;
            self.log.drain(0..overflow);
        }
        if at_bottom {
            self.log_scroll.scroll_to_bottom();
        }
    }

    fn poll_events(&mut self, now: f64) -> bool {
        let mut dirty = false;
        loop {
            match self.ev_rx.try_recv() {
                Ok(ev) => {
                    dirty = true;
                    match ev {
                        Event::Status(s) => {
                            let first = !self.loaded;
                            self.status = s;
                            if first {
                                self.loaded_at = Some(now);
                            }
                            self.loaded = true;
                            if first {
                                if self.preferred_mode.is_none() {
                                    self.preferred_mode = initial_mode(&self.status);
                                }
                                let selected = self.selected_mode();
                                self.thumb_tween
                                    .snap(if selected == Some(Mode::Phoenix) { 1.0 } else { 0.0 });
                                self.vis_tween
                                    .snap(if selected.is_some() { 1.0 } else { 0.0 });
                            }
                        }
                        Event::Log(tag, text) => self.push_log(tag, text),
                        Event::Progress { fraction, text } => {
                            self.busy_text = Some(text);
                            self.busy_progress = Some(fraction);
                            self.progress_tween.retarget(fraction, now, 0.18);
                        }
                        Event::Done => {
                            self.busy = false;
                            self.busy_text = None;
                            self.busy_progress = None;
                        }
                        Event::Notice { text, level } => {
                            self.notice = Some(Notice {
                                text,
                                level,
                                until: now + 5.0,
                            });
                        }
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    if self.busy {
                        self.busy = false;
                        self.busy_text = None;
                        self.busy_progress = None;
                        dirty = true;
                    }
                    break;
                }
            }
        }
        dirty
    }

    /// Selection shown by the segmented switch. Clicking halves only moves
    /// this; nothing is patched or restored until Launch runs.
    fn selected_mode(&self) -> Option<Mode> {
        if !self.loaded {
            return None;
        }
        self.preferred_mode
    }

    fn phoenix_install_missing(&self) -> bool {
        if self.status.ok {
            return false;
        }
        self.status
            .error
            .as_deref()
            .map(|err| err.to_ascii_lowercase().contains("no phoenix-"))
            .unwrap_or(false)
    }

    fn switch_enabled(&self) -> bool {
        !self.busy && self.loaded && (self.status.ok || self.phoenix_install_missing())
    }

    /// The client Launch would prepare and start right now: whatever the
    /// switch is pointing at, unless that client is already running.
    fn launch_mode(&self) -> Option<Mode> {
        if self.busy || !self.loaded {
            return None;
        }
        let mode = self.selected_mode()?;
        let s = &self.status;
        if !s.ok {
            return (mode == Mode::Phoenix && self.phoenix_install_missing())
                .then_some(Mode::Phoenix);
        }
        let running = match mode {
            Mode::Phoenix => !s.session.phoenix.is_empty(),
            Mode::Legacy => !s.session.legacy.is_empty(),
        };
        if running {
            None
        } else {
            Some(mode)
        }
    }

    fn derive_status(&self, now: f64) -> StatusLine {
        if self.busy {
            return StatusLine {
                text: self
                    .busy_text
                    .clone()
                    .unwrap_or_else(|| "Working…".to_owned()),
                tone: Tone::Busy,
                pulse: false,
            };
        }
        if !self.loaded {
            return StatusLine {
                text: "Reading client…".to_owned(),
                tone: Tone::Info,
                pulse: false,
            };
        }
        if let Some(notice) = &self.notice {
            if now < notice.until {
                let tone = match notice.level {
                    NoticeLevel::Err => Tone::Err,
                    NoticeLevel::Warn => Tone::Warn,
                };
                return StatusLine {
                    text: notice.text.clone(),
                    tone,
                    pulse: false,
                };
            }
        }
        let s = &self.status;
        if !s.ok {
            let err = s.error.clone().unwrap_or_default().to_ascii_lowercase();
            let text = if err.contains("no phoenix-") {
                "Phoenix not installed — Launch to install"
            } else {
                "Could not read client"
            };
            return StatusLine {
                text: text.to_owned(),
                tone: Tone::Err,
                pulse: false,
            };
        }
        match s.gate {
            Gate::Patched(1) | Gate::Native => {
                if !s.distribution_phoenix {
                    StatusLine {
                        text: "Launcher mismatch — Launch to repair".to_owned(),
                        tone: Tone::Warn,
                        pulse: false,
                    }
                } else if s.handoff_present {
                    StatusLine {
                        text: "Stale handoff — Launch to repair".to_owned(),
                        tone: Tone::Warn,
                        pulse: false,
                    }
                } else if let Some((pid, _, _)) = s.session.phoenix.first() {
                    StatusLine {
                        text: format!("Phoenix running · PID {pid}"),
                        tone: Tone::Ok,
                        pulse: true,
                    }
                } else {
                    StatusLine {
                        text: "Phoenix active".to_owned(),
                        tone: Tone::Ok,
                        pulse: false,
                    }
                }
            }
            Gate::Patched(_) => StatusLine {
                text: "Patch incomplete — Launch to repair".to_owned(),
                tone: Tone::Warn,
                pulse: false,
            },
            Gate::Original => {
                if s.distribution_phoenix {
                    StatusLine {
                        text: "Launcher mismatch — Launch to repair".to_owned(),
                        tone: Tone::Warn,
                        pulse: false,
                    }
                } else if !s.session.legacy.is_empty() {
                    StatusLine {
                        text: "Legacy running".to_owned(),
                        tone: Tone::Ok,
                        pulse: true,
                    }
                } else {
                    StatusLine {
                        text: "Legacy active".to_owned(),
                        tone: Tone::Info,
                        pulse: false,
                    }
                }
            }
            Gate::Unknown => {
                let text = if s.backup_present {
                    "Unrecognized version — select Legacy and Launch to repair"
                } else {
                    "Unrecognized client version"
                };
                StatusLine {
                    text: text.to_owned(),
                    tone: Tone::Warn,
                    pulse: false,
                }
            }
        }
    }

    fn splash_fade_start(&self) -> f64 {
        self.loaded_at.unwrap_or(6.0).max(SPLASH_MIN)
    }

    fn splash_frame(&self, now: f64) -> SplashFrame {
        let intro = smoothstep((now / 0.45) as f32);
        let fade_start = self.splash_fade_start();
        let k = ((now - fade_start) / SPLASH_FADE).clamp(0.0, 1.0) as f32;
        let out = smoothstep(k);
        SplashFrame {
            bg: 1.0 - out,
            content: intro * (1.0 - smoothstep((k * 1.1).min(1.0))),
            exit: out,
        }
    }

    fn sync_tweens(&mut self, now: f64) {
        let selected = self.selected_mode();
        let thumb_target = if selected == Some(Mode::Phoenix) {
            1.0
        } else {
            0.0
        };
        self.thumb_tween.retarget(thumb_target, now, 0.22);
        let vis_target = if selected.is_some() { 1.0 } else { 0.0 };
        self.vis_tween.retarget(vis_target, now, 0.18);

        let launch_target = if self.launch_hovered && self.launch_mode().is_some() {
            1.0
        } else {
            0.0
        };
        self.launch_hover_tween
            .retarget(launch_target, now, 0.12);
        let discord_target = if self.discord_hovered { 1.0 } else { 0.0 };
        self.discord_hover_tween
            .retarget(discord_target, now, 0.14);
    }

    fn tick(&mut self, cx: &mut Context<Self>) -> Duration {
        let now = self.now();
        let mut dirty = self.poll_events(now);

        if let Some(notice) = &self.notice {
            if now >= notice.until {
                self.notice = None;
                dirty = true;
            }
        }
        if self.launch_mode().is_none() {
            if self.launch_hovered {
                self.launch_hovered = false;
                dirty = true;
            }
            if self.launch_down {
                self.launch_down = false;
                dirty = true;
            }
        }
        if !self.switch_enabled() && self.switch_hover_half.is_some() {
            self.switch_hover_half = None;
            dirty = true;
        }

        self.sync_tweens(now);
        let tweens = [
            &mut self.thumb_tween,
            &mut self.vis_tween,
            &mut self.launch_hover_tween,
            &mut self.discord_hover_tween,
            &mut self.progress_tween,
        ];
        let mut animating = false;
        for tween in tweens {
            let before = tween.value;
            tween.update(now);
            if (tween.value - before).abs() > 1e-6 {
                dirty = true;
            }
            if tween.animating(now) {
                animating = true;
            }
        }

        let line = self.derive_status(now);
        let pulsing = line.pulse && line.tone == Tone::Ok;
        let splash_animating = !self.splash_done;
        if splash_animating {
            dirty = true;
            if now >= self.splash_fade_start() + SPLASH_FADE {
                self.splash_done = true;
            }
        }
        if dirty || self.busy || pulsing {
            cx.notify();
        }

        if splash_animating || self.busy || animating {
            Duration::from_millis(16)
        } else if pulsing {
            Duration::from_millis(50)
        } else {
            Duration::from_millis(80)
        }
    }

    /// Segmented switch click: selection only. The active client is not
    /// touched here; Launch applies the selected mode (check/patch/restore)
    /// and then starts it.
    fn select_mode(&mut self, cx: &mut Context<Self>, target: Mode) {
        if self.busy || self.selected_mode() == Some(target) {
            return;
        }
        if !self.status.ok && target != Mode::Phoenix {
            return;
        }
        self.preferred_mode = Some(target);
        self.sync_tweens(self.now());
        cx.notify();
    }

    fn request_launch(&mut self, cx: &mut Context<Self>, mode: Mode) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.busy_text = Some(match mode {
            Mode::Phoenix => "Checking Phoenix files…".to_owned(),
            Mode::Legacy => "Checking Legacy files…".to_owned(),
        });
        self.busy_progress = Some(0.0);
        self.progress_tween.snap(0.0);
        let _ = self.cmd_tx.send(Cmd::Launch(mode));
        self.sync_tweens(self.now());
        cx.notify();
    }

    // -----------------------------------------------------------------------
    // Startup splash: rotating comet ring around the lightning mark while
    // the first status snapshot is read, then a soft crossfade into the page.
    // -----------------------------------------------------------------------
    fn render_splash(&self, now: f64) -> impl IntoElement {
        let frame = self.splash_frame(now);
        let alpha = frame.content.clamp(0.0, 1.0);
        let bg_alpha = frame.bg.clamp(0.0, 1.0);
        let text_a = (alpha * 255.0).round().clamp(0.0, 255.0) as u8;
        let intro = smoothstep((now / 0.45) as f32);
        let ring_scale = (0.90 + 0.10 * ease_out_cubic(intro)) * (1.0 + 0.06 * frame.exit);

        let ring = canvas(
            |_, _, _| (),
            move |bounds, _, window, _| {
                let left = bounds.origin.x.as_f32();
                let top = bounds.origin.y.as_f32();
                let center_x = left + bounds.size.width.as_f32() * 0.5;
                let center_y = top + bounds.size.height.as_f32() * 0.5;
                let radius = 30.0 * ring_scale;
                let thickness = 2.0 * ring_scale;

                // Quiet track ring.
                paint_arc(
                    window,
                    center_x,
                    center_y,
                    radius,
                    thickness,
                    0.0,
                    TAU,
                    fade(c(0x27272F), alpha),
                );

                // Single rotating accent arc.
                let head = (now as f32) * 2.4;
                let sweep = 1.25;
                let segments = 14;
                for i in 0..segments {
                    let t0 = i as f32 / segments as f32;
                    let t1 = (i + 1) as f32 / segments as f32;
                    let a0 = head - sweep + sweep * t0;
                    let a1 = head - sweep + sweep * t1;
                    let weight = smoothstep(t0);
                    paint_arc(
                        window,
                        center_x,
                        center_y,
                        radius,
                        thickness,
                        a0,
                        a1 - a0,
                        fade(c(ACCENT), alpha * (0.15 + 0.85 * weight)),
                    );
                }

                // Lightning mark centered inside the ring.
                let bolt_scale = 22.0 * ring_scale / 128.0;
                let ox = center_x - 128.0 * bolt_scale;
                let oy = center_y - 64.0 * bolt_scale;
                let tint = fade(c(WHITE), alpha);
                paint_bolt(window, &MARK_BIG, ox, oy, bolt_scale, tint);
                paint_bolt(window, &MARK_SMALL, ox, oy, bolt_scale, tint);
            },
        );

        let dots = canvas(
            |_, _, _| (),
            move |bounds, _, window, _| {
                let left = bounds.origin.x.as_f32();
                let cy = bounds.origin.y.as_f32() + bounds.size.height.as_f32() * 0.5;
                for i in 0..3 {
                    let phase = (now * 2.6 - i as f64 * 0.22) as f32;
                    let pulse = ((phase.sin() * 0.5 + 0.5) as f32).powf(1.6);
                    let dot_a = (0.28 + 0.72 * pulse) * alpha;
                    paint_circle(
                        window,
                        left + 4.0 + i as f32 * 10.0,
                        cy,
                        2.1,
                        fade(ca(ACCENT_HOT, 255), dot_a),
                    );
                }
            },
        )
        .w(px(30.))
        .h(px(8.));

        let splash_bg = canvas(
            |_, _, _| (),
            move |bounds, _, window, _| {
                window.paint_quad(fill(bounds, fade(c(BG), bg_alpha)));
            },
        )
        .absolute()
        .inset_0();

        div()
            .absolute()
            .inset_0()
            .occlude()
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .child(splash_bg)
            .child(
                div()
                    .relative()
                    .w(px(92.))
                    .h(px(92.))
                    .flex_none()
                    .child(ring.absolute().inset_0()),
            )
            .child(
                div()
                    .mt(px(6.))
                    .text_size(px(19.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(fade(c(TEXT), alpha))
                    .line_height(relative(1.0))
                    .child("Discord Phoenix Patcher"),
            )
            .child(
                div()
                    .mt(px(10.))
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(7.))
                    .child(
                        div()
                            .text_size(px(11.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(ca(DIM, text_a))
                            .line_height(relative(1.))
                            .child("Loading"),
                    )
                    .child(dots),
            )
    }

    // -----------------------------------------------------------------------
    // Title bar
    // -----------------------------------------------------------------------
    fn render_titlebar(&self) -> impl IntoElement {
        let bar = div()
            .w_full()
            .h(px(32.))
            .flex()
            .flex_row()
            .items_center()
            .border_b_1()
            .border_color(c(0x1E1E24))
            .flex_none()
            .child(
                div()
                    .id("phoenix_titlebar")
                    .h_full()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap(px(8.))
                    .pl(px(platform::TITLEBAR_LEFT_INSET))
                    .window_control_area(WindowControlArea::Drag)
                    .child(
                        div()
                            .relative()
                            .w(px(16.))
                            .h(px(16.))
                            .flex_none()
                            .child(
                                canvas(
                                    |_, _, _| (),
                                    |bounds, _, window, _| {
                                        let left = bounds.origin.x.as_f32();
                                        let top = bounds.origin.y.as_f32();
                                        let w = bounds.size.width.as_f32();
                                        let h = bounds.size.height.as_f32();
                                        let radius = 4.5;
                                        let tile = Bounds::new(
                                            point(px(left), px(top)),
                                            size(px(w), px(h)),
                                        );
                                        window.paint_quad(
                                            fill(tile, c(CARD_2))
                                                .corner_radii(Corners::all(px(radius))),
                                        );
                                        let scale = w * 0.68 / 256.0;
                                        let ox = left + w * 0.5 - 128.0 * scale;
                                        let oy = top + h * 0.5 - 64.0 * scale;
                                        paint_bolt(window, &MARK_BIG, ox, oy, scale, c(TEXT));
                                        paint_bolt(window, &MARK_SMALL, ox, oy, scale, c(TEXT));
                                        paint_outline(window, tile, radius, c(0x2C2C35));
                                    },
                                )
                                .absolute()
                                .inset_0(),
                            ),
                    )
                    .child(
                        div()
                            .text_size(px(12.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(c(0x9E9AA7))
                            .line_height(relative(1.))
                            .child("Discord Phoenix Patcher"),
                    ),
            );
        if platform::CUSTOM_WINDOW_CONTROLS {
            bar.child(
                div()
                    .id("phoenix_min")
                    .w(px(40.))
                    .h(px(32.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .window_control_area(WindowControlArea::Min)
                    .text_color(c(MUTED))
                    .hover(|s| s.bg(ca(WHITE, 14)).text_color(c(TEXT)))
                    .child(Icon::new(IconName::WindowMinimize).small()),
            )
            .child(
                div()
                    .id("phoenix_close")
                    .w(px(40.))
                    .h(px(32.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .window_control_area(WindowControlArea::Close)
                    .text_color(c(MUTED))
                    .hover(|s| s.bg(c(0xD93A4F)).text_color(c(WHITE)))
                    .child(Icon::new(IconName::WindowClose).small()),
            )
        } else {
            bar
        }
    }

    // -----------------------------------------------------------------------
    // Main page: centered Discord Phoenix Patcher logo, VERSION switch, ACTIVITY log, Discord
    // -----------------------------------------------------------------------
    fn render_logo(&self) -> impl IntoElement {
        div()
            .w_full()
            .h(px(44.))
            .flex_none()
            .flex()
            .flex_row()
            .items_center()
            .justify_center()
            .gap(px(6.))
            .child(
                div()
                    .relative()
                    .w(px(64.))
                    .h(px(34.))
                    .flex_none()
                    .child(
                        canvas(
                            |_, _, _| (),
                            |bounds, _, window, _| {
                                let left = bounds.origin.x.as_f32();
                                let top = bounds.origin.y.as_f32();
                                let w = bounds.size.width.as_f32();
                                let h = bounds.size.height.as_f32();
                                let scale = (w / 256.0).min(h / 128.0);
                                let ox = left + (w - 256.0 * scale) * 0.5;
                                let oy = top + (h - 128.0 * scale) * 0.5;
                                paint_bolt(window, &MARK_BIG, ox, oy, scale, c(TEXT));
                                paint_bolt(window, &MARK_SMALL, ox, oy, scale, c(TEXT));
                            },
                        )
                        .absolute()
                        .inset_0(),
                    ),
            )
            .child(
                div()
                    .text_size(px(21.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(c(TEXT))
                    .line_height(relative(1.0))
                    .child("Discord Phoenix Patcher"),
            )
    }

    // -----------------------------------------------------------------------
    // VERSION switch + ACTIVITY log + bottom-centered Discord
    // -----------------------------------------------------------------------
    fn render_main(&self, now: f64, cx: &mut Context<Self>) -> impl IntoElement {
        let version_shell = canvas(
            |_, _, _| (),
            |bounds, _, window, _| paint_panel(window, bounds, 12.0),
        )
        .absolute()
        .inset_0();

        let build_label = (self.status.ok && !self.status.build_name.is_empty())
            .then(|| self.status.build_name.clone());
        let version_header = div()
            .h(px(18.))
            .w_full()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .child(section_title("VERSION"))
            .children(build_label.map(|name| {
                div()
                    .h(px(18.))
                    .px(px(6.))
                    .flex()
                    .items_center()
                    .rounded(px(5.))
                    .bg(c(0x1A1A21))
                    .border_1()
                    .border_color(c(0x292933))
                    .text_size(px(9.5))
                    .font_family(platform::MONO_FONT)
                    .text_color(c(0x8E8B98))
                    .line_height(relative(1.))
                    .child(name)
            }));

        let version_card = div()
            .relative()
            .w_full()
            .flex_none()
            .overflow_hidden()
            .rounded(px(12.))
            .child(version_shell)
            .child(
                div()
                    .relative()
                    .w_full()
                    .pl(px(14.))
                    .pr(px(14.))
                    .pt(px(13.))
                    .pb(px(14.))
                    .flex()
                    .flex_col()
                    .child(version_header)
                    .child(
                        div()
                            .mt(px(10.))
                            .h(px(50.))
                            .w_full()
                            .child(self.render_switch(cx)),
                    )
                    .child(
                        div()
                            .mt(px(10.))
                            .h(px(34.))
                            .w_full()
                            .child(self.render_status_row(now, cx)),
                    ),
            );

        let activity_shell = canvas(
            |_, _, _| (),
            |bounds, _, window, _| paint_panel(window, bounds, 12.0),
        )
        .absolute()
        .inset_0();

        let entry_count = self.log.len();
        let count_label = div()
            .text_size(px(10.))
            .font_weight(FontWeight::MEDIUM)
            .text_color(c(0x6F6C79))
            .line_height(relative(1.))
            .child(format!(
                "{entry_count} {}",
                if entry_count == 1 { "entry" } else { "entries" }
            ));

        let activity_header = div()
            .w_full()
            .flex()
            .flex_row()
            .items_center()
            .justify_between()
            .child(section_title("ACTIVITY"))
            .child(count_label);

        let activity_card = div()
            .relative()
            .flex_1()
            .min_h_0()
            .w_full()
            .overflow_hidden()
            .rounded(px(12.))
            .child(activity_shell)
            .child(
                div()
                    .relative()
                    .size_full()
                    .pl(px(14.))
                    .pr(px(14.))
                    .pt(px(13.))
                    .pb(px(12.))
                    .flex()
                    .flex_col()
                    .child(activity_header)
                    .child(
                        div()
                            .mt(px(8.))
                            .relative()
                            .flex_1()
                            .min_h_0()
                            .w_full()
                            .child(self.render_log())
                            .child(self.render_scrollbar()),
                    ),
            );

        div()
            .size_full()
            .flex()
            .flex_col()
            .pl(px(16.))
            .pr(px(16.))
            .pt(px(10.))
            .pb(px(14.))
            .child(self.render_logo())
            .child(div().mt(px(10.)).flex_none())
            .child(version_card)
            .child(div().mt(px(10.)).flex_none())
            .child(activity_card)
            .child(
                div()
                    .mt(px(12.))
                    .w_full()
                    .flex_none()
                    .flex()
                    .justify_center()
                    .child(self.render_discord(cx)),
            )
    }

    fn render_switch(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let enabled = self.switch_enabled();
        let t = self.thumb_tween.value;
        let vis = self.vis_tween.value;
        let hover_half = self.switch_hover_half;

        let paint = canvas(
            |_, _, _| (),
            move |bounds, _, window, _| {
                let left = bounds.origin.x.as_f32();
                let top = bounds.origin.y.as_f32();
                let w = bounds.size.width.as_f32();
                let h = bounds.size.height.as_f32();
                let outer_r = 10.0;
                let inset = 3.0f32;
                let seg_w = (w - 2.0 * inset) * 0.5;
                let seg_h = h - 2.0 * inset;
                let thumb_r = 7.0f32;

                window.paint_quad(fill(bounds, c(0x0C0C10)).corner_radii(Corners::all(px(outer_r))));
                paint_outline(window, bounds, outer_r, c(0x2A2A34));

                let dim = if enabled { 1.0 } else { 0.5 };

                // Quiet hover wash on the half that isn't selected yet.
                if enabled {
                    if let Some(half) = hover_half {
                        let hover_index = match half {
                            Mode::Legacy => 0.0,
                            Mode::Phoenix => 1.0,
                        };
                        if (t - hover_index).abs() > 0.04 {
                            let wash = Bounds::new(
                                point(px(left + inset + hover_index * seg_w), px(top + inset)),
                                size(px(seg_w), px(seg_h)),
                            );
                            window.paint_quad(
                                fill(wash, ca(WHITE, 7)).corner_radii(Corners::all(px(thumb_r))),
                            );
                        }
                    }
                }

                if vis > 0.001 {
                    let thumb_x = left + inset + t * seg_w;
                    let thumb_y = top + inset;
                    let selected_hover = enabled
                        && hover_half.is_some_and(|half| {
                            let index = match half {
                                Mode::Legacy => 0.0,
                                Mode::Phoenix => 1.0,
                            };
                            (t - index).abs() <= 0.5
                        });
                    let shadow = Bounds::new(
                        point(px(thumb_x), px(thumb_y + 1.5)),
                        size(px(seg_w), px(seg_h)),
                    );
                    window.paint_quad(
                        fill(shadow, ca(0x000000, (120.0 * vis * dim) as u8))
                            .corner_radii(Corners::all(px(thumb_r + 0.5))),
                    );
                    let thumb = Bounds::new(
                        point(px(thumb_x), px(thumb_y)),
                        size(px(seg_w), px(seg_h)),
                    );
                    let base = if enabled {
                        lerp_color(0x272732, 0x2E2E3A, if selected_hover { 1.0 } else { 0.0 })
                    } else {
                        c(0x1E1E26)
                    };
                    window.paint_quad(
                        fill(
                            thumb,
                            Rgba {
                                a: vis * dim,
                                ..base
                            },
                        )
                        .corner_radii(Corners::all(px(thumb_r))),
                    );
                    paint_outline(
                        window,
                        thumb,
                        thumb_r,
                        ca(WHITE, (22.0 * vis * dim) as u8),
                    );
                }
            },
        )
        .absolute()
        .inset_0();

        let mut labels = div()
            .absolute()
            .inset_0()
            .flex()
            .flex_row()
            .items_center();
        for (index, (title, caption, mode)) in [
            ("Legacy", "Standard client", Mode::Legacy),
            ("Phoenix", "Patched client", Mode::Phoenix),
        ]
        .iter()
        .enumerate()
        {
            let i = index as f32;
            let hover = if enabled && hover_half == Some(*mode) {
                0.6
            } else {
                0.0
            };
            let rest_title = lerp_color(
                if enabled { 0x8E8B98 } else { 0x55525E },
                if enabled { TEXT } else { 0x55525E },
                hover * if enabled { 1.0 } else { 0.0 },
            );
            let rest_caption = if enabled { c(0x6E6B78) } else { c(0x4C4955) };
            let selected_w = ((1.0 - (t - i).abs()).clamp(0.0, 1.0)) * vis;
            let fg = lerp_rgba(rest_title, c(WHITE), selected_w);
            let caption_fg = lerp_rgba(rest_caption, c(0xB4B1BE), selected_w);

            labels = labels.child(
                div()
                    .flex_1()
                    .h_full()
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .items_center()
                            .gap(px(5.))
                            .child(
                                div()
                                    .w(px(5.))
                                    .h(px(5.))
                                    .flex_none()
                                    .rounded(px(2.5))
                                    .bg(Rgba {
                                        a: selected_w * 0.95,
                                        ..c(ACCENT)
                                    }),
                            )
                            .child(
                                div()
                                    .text_size(px(12.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .line_height(relative(1.))
                                    .text_color(fg)
                                    .child(*title),
                            ),
                    )
                    .child(
                        div()
                            .mt(px(4.))
                            .text_size(px(9.5))
                            .font_weight(FontWeight::MEDIUM)
                            .line_height(relative(1.))
                            .text_color(caption_fg)
                            .child(*caption),
                    ),
            );
        }

        let mut wrapper = div()
            .id("phoenix_switch")
            .relative()
            .w_full()
            .h_full()
            .child(paint)
            .child(labels);

        if enabled {
            wrapper = wrapper
                .cursor_pointer()
                .on_hover(cx.listener(|this, hovered: &bool, window, cx| {
                    if !this.switch_enabled() {
                        return;
                    }
                    if *hovered {
                        let x = window.mouse_position().x.as_f32();
                        let half = window.viewport_size().width.as_f32() * 0.5;
                        this.switch_hover_half = Some(if x < half {
                            Mode::Legacy
                        } else {
                            Mode::Phoenix
                        });
                    } else {
                        this.switch_hover_half = None;
                    }
                    cx.notify();
                }))
                .on_mouse_move(cx.listener(|this, event: &MouseMoveEvent, window, cx| {
                    if !this.switch_enabled() {
                        return;
                    }
                    let half = window.viewport_size().width.as_f32() * 0.5;
                    let next = Some(if event.position.x.as_f32() < half {
                        Mode::Legacy
                    } else {
                        Mode::Phoenix
                    });
                    if this.switch_hover_half != next {
                        this.switch_hover_half = next;
                        cx.notify();
                    }
                }))
                .on_click(cx.listener(|this, event: &ClickEvent, window, cx| {
                    if !this.switch_enabled() {
                        return;
                    }
                    let half = window.viewport_size().width.as_f32() * 0.5;
                    let target = if event.position().x.as_f32() < half {
                        Mode::Legacy
                    } else {
                        Mode::Phoenix
                    };
                    if !this.status.ok && target != Mode::Phoenix {
                        return;
                    }
                    this.select_mode(cx, target);
                }));
        }

        wrapper
    }

    fn render_status_row(&self, now: f64, cx: &mut Context<Self>) -> impl IntoElement {
        let line = self.derive_status(now);
        let launch_target = self.launch_mode();
        let show_launch = launch_target.is_some();
        let launch_hover = self.launch_hover_tween.value;
        let launch_down = self.launch_down;
        let notice = self.notice.as_ref().filter(|n| now < n.until && !self.busy);
        let notice_paint = notice.map(|n| n.level);
        let pulse = line.pulse && line.tone == Tone::Ok;
        let tone = line.tone;
        let progress = if self.busy { self.busy_progress } else { None };
        let progress_t = self.progress_tween.value.clamp(0.0, 1.0);
        let text_right = if show_launch { 104.0 } else { 6.0 };
        let text_top = if progress.is_some() { 2.0 } else { 0.0 };
        let text_height = if progress.is_some() { 17.0 } else { 34.0 };
        let content_cy = if progress.is_some() { 10.5 } else { 17.0 };

        let row_canvas = canvas(
            |_, _, _| (),
            move |bounds, _, window, _| {
                let left = bounds.origin.x.as_f32();
                let top = bounds.origin.y.as_f32();
                let cy = top + content_cy;

                if let Some(level) = notice_paint {
                    let (bg, border) = match level {
                        NoticeLevel::Err => (ca(ACCENT, 20), ca(ACCENT, 72)),
                        NoticeLevel::Warn => (ca(WARN, 16), ca(WARN, 64)),
                    };
                    window.paint_quad(
                        fill(bounds, bg).corner_radii(Corners::all(px(8.))),
                    );
                    window.paint_quad(quad(
                        bounds,
                        Corners::all(px(8.)),
                        ca(0, 0),
                        Edges::all(px(1.)),
                        border,
                        BorderStyle::Solid,
                    ));
                }

                let dot_x = left + 10.0;
                let dot_y = cy;
                if pulse {
                    let phase = (now * 1.1).fract() as f32;
                    let breathe = 0.5 + 0.5 * (phase * TAU).cos();
                    let ring_a = (26.0 + 86.0 * breathe) as u8;
                    paint_circle(window, dot_x, dot_y, 5.0, ca(OK, ring_a));
                    paint_circle(window, dot_x, dot_y, 2.6, c(OK));
                } else {
                    match tone {
                        Tone::Busy => {
                            let dot_phase = (now * 5.0) as f32;
                            for k in 0..8 {
                                let angle = dot_phase + k as f32 * TAU / 8.0;
                                let alpha = (((k + 1) as f32 / 8.0) * 235.0 + 20.0) as u8;
                                paint_circle(
                                    window,
                                    dot_x + angle.cos() * 4.1,
                                    dot_y + angle.sin() * 4.1,
                                    1.25,
                                    ca(ACCENT, alpha),
                                );
                            }
                        }
                        _ => {
                            paint_circle(window, dot_x, dot_y, 3.0, c(tone_dot(tone)));
                        }
                    }
                }

                if progress.is_some() {
                    let track_x = left + 24.0;
                    let track_w = (bounds.size.width.as_f32() - 24.0 - text_right).max(0.0);
                    let track_y = top + 24.0;
                    let track_h = 3.0;
                    if track_w > 0.0 {
                        let track = Bounds::new(
                            point(px(track_x), px(track_y)),
                            size(px(track_w), px(track_h)),
                        );
                        window.paint_quad(
                            fill(track, c(0x20202A)).corner_radii(Corners::all(px(1.5))),
                        );
                        let raw_w = track_w * progress_t;
                        if raw_w > 0.01 {
                            let fill_w = raw_w.max(3.0).min(track_w);
                            let bar = Bounds::new(
                                point(px(track_x), px(track_y)),
                                size(px(fill_w), px(track_h)),
                            );
                            window.paint_quad(
                                fill(bar, c(ACCENT)).corner_radii(Corners::all(px(1.5))),
                            );
                        }
                    }
                }
            },
        )
        .absolute()
        .inset_0();

        let mut row = div()
            .relative()
            .w_full()
            .h_full()
            .child(row_canvas)
            .child(
                div()
                    .absolute()
                    .left(px(24.))
                    .right(px(text_right))
                    .top(px(text_top))
                    .h(px(text_height))
                    .flex()
                    .items_center()
                    .overflow_hidden()
                    .child(
                        div()
                            .w_full()
                            .text_size(px(12.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .line_height(relative(1.25))
                            .text_color(c(tone_color(tone)))
                            .whitespace_normal()
                            .child(line.text.clone()),
                    ),
            );

        if show_launch {
            let button_canvas = canvas(
                |_, _, _| (),
                move |bounds, _, window, _| {
                    let left = bounds.origin.x.as_f32();
                    let top = bounds.origin.y.as_f32() + if launch_down { 1.0 } else { 0.0 };
                    let rect = Bounds::new(point(px(left), px(top)), bounds.size);
                    let color = if launch_down {
                        c(ACCENT_DARK)
                    } else {
                        lerp_color(ACCENT, ACCENT_HOT, 0.4 * launch_hover)
                    };
                    window.paint_quad(fill(rect, color).corner_radii(Corners::all(px(8.))));
                    paint_outline(
                        window,
                        rect,
                        8.0,
                        ca(WHITE, if launch_down { 14 } else { 26 }),
                    );
                },
            )
            .absolute()
            .inset_0();

            let play_icon = canvas(
                |_, _, _| (),
                |bounds, _, window, _| {
                    let left = bounds.origin.x.as_f32();
                    let top = bounds.origin.y.as_f32();
                    let cy = top + bounds.size.height.as_f32() * 0.5;
                    let mut path = PathBuilder::fill();
                    path.move_to(point(px(left + 1.0), px(cy - 4.4)));
                    path.line_to(point(px(left + 1.0), px(cy + 4.4)));
                    path.line_to(point(px(left + 8.2), px(cy)));
                    path.close();
                    if let Ok(path) = path.build() {
                        window.paint_path(path, c(WHITE));
                    }
                },
            )
            .w(px(9.))
            .h(px(10.))
            .flex_none();

            let content_shift = if launch_down { 1.0 } else { 0.0 };
            let launch_button = div()
                .id("phoenix_launch")
                .absolute()
                .right(px(0.))
                .top(px(2.))
                .w(px(92.))
                .h(px(30.))
                .cursor_pointer()
                .on_hover(cx.listener(|this, hovered: &bool, _window, cx| {
                    if this.launch_mode().is_none() {
                        return;
                    }
                    if this.launch_hovered != *hovered {
                        this.launch_hovered = *hovered;
                        this.sync_tweens(this.now());
                        cx.notify();
                    }
                }))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _: &MouseDownEvent, _window, cx| {
                        if this.launch_mode().is_none() {
                            return;
                        }
                        this.launch_down = true;
                        cx.notify();
                    }),
                )
                .on_mouse_up(
                    MouseButton::Left,
                    cx.listener(|this, _: &MouseUpEvent, _window, cx| {
                        if this.launch_down {
                            this.launch_down = false;
                            cx.notify();
                        }
                    }),
                )
                .on_mouse_up_out(
                    MouseButton::Left,
                    cx.listener(|this, _: &MouseUpEvent, _window, cx| {
                        if this.launch_down {
                            this.launch_down = false;
                            cx.notify();
                        }
                    }),
                )
                .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                    if let Some(mode) = this.launch_mode() {
                        this.request_launch(cx, mode);
                    }
                }))
                .child(button_canvas)
                .child(
                    div()
                        .absolute()
                        .left(px(0.))
                        .right(px(0.))
                        .top(px(content_shift))
                        .h(px(30.))
                        .flex()
                        .flex_row()
                        .items_center()
                        .justify_center()
                        .gap(px(6.))
                        .child(play_icon)
                        .child(
                            div()
                                .text_size(px(12.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .line_height(relative(1.))
                                .text_color(c(WHITE))
                                .child("Launch"),
                        ),
                );
            row = row.child(launch_button);
        }

        row
    }

    fn render_log(&self) -> impl IntoElement {
        let mut content = div()
            .w_full()
            .min_h_full()
            .flex()
            .flex_col()
            .gap(px(6.));
        if self.log.is_empty() {
            content = content.child(
                div()
                    .pt(px(2.))
                    .text_size(px(11.5))
                    .text_color(c(0x74717D))
                    .line_height(relative(1.3))
                    .child("No activity yet"),
            );
        } else {
            for entry in &self.log {
                content = content.child(
                    div()
                        .w_full()
                        .flex()
                        .flex_row()
                        .items_start()
                        .child(
                            div()
                                .w(px(44.))
                                .flex_none()
                                .pt(px(2.2))
                                .text_size(px(9.5))
                                .font_family(platform::MONO_FONT)
                                .text_color(c(0x6A6774))
                                .line_height(relative(1.))
                                .child(entry.time.clone()),
                        )
                        .child(
                            div()
                                .mt(px(5.))
                                .ml(px(5.))
                                .w(px(5.))
                                .h(px(5.))
                                .flex_none()
                                .rounded(px(2.5))
                                .bg(c(entry.tag.color())),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .ml(px(5.))
                                .text_size(px(11.5))
                                .line_height(relative(1.32))
                                .text_color(c(entry.tag.text_color()))
                                .whitespace_normal()
                                .child(entry.text.clone()),
                        ),
                );
            }
        }

        // Quiet empty-state mark for the calm idle state so the card never
        // reads as a blank void in a fresh session.
        if self.log.len() <= 1 {
            let mark = canvas(
                |_, _, _| (),
                |bounds, _, window, _| {
                    let left = bounds.origin.x.as_f32();
                    let top = bounds.origin.y.as_f32();
                    let w = bounds.size.width.as_f32();
                    let h = bounds.size.height.as_f32();
                    window.paint_quad(
                        fill(bounds, c(0x18181F)).corner_radii(Corners::all(px(8.))),
                    );
                    paint_outline(window, bounds, 8.0, c(0x26262E));
                    let scale = (w * 0.54) / 256.0;
                    let ox = left + (w - 256.0 * scale) * 0.5;
                    let oy = top + (h - 128.0 * scale) * 0.5;
                    paint_bolt(window, &MARK_BIG, ox, oy, scale, c(0x6E6B78));
                    paint_bolt(window, &MARK_SMALL, ox, oy, scale, c(0x6E6B78));
                },
            )
            .w(px(28.))
            .h(px(28.))
            .flex_none();
            content = content.child(
                div()
                    .flex_1()
                    .w_full()
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap(px(8.))
                    .child(mark)
                    .child(
                        div()
                            .text_size(px(10.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(c(0x74717E))
                            .line_height(relative(1.))
                            .child("Live updates appear here"),
                    ),
            );
        }

        div()
            .id("phoenix_activity")
            .size_full()
            .overflow_y_scroll()
            .track_scroll(&self.log_scroll)
            .child(content)
    }

    fn render_scrollbar(&self) -> impl IntoElement {
        let track_clear: Hsla = ca(TRACK, 0).into();
        let border_clear: Hsla = ca(BORDER, 0).into();
        let thumb_idle = ca(MUTED, 140);
        let thumb_hover = ca(MUTED, 255);
        let thumb_active = ca(MUTED, 230);
        let track_hover_bg: Hsla = ca(MUTED, 38).into();
        Scrollbar::vertical(&self.log_scroll)
            .id("phoenix_activity_scrollbar")
            .viewport_from_layout()
            .mode(ScrollbarMode::Scrolling)
            .styles(move |styles| {
                styles
                    .track(|track| {
                        track
                            .bg(track_clear)
                            .border_color(border_clear)
                            .width(px(4.))
                    })
                    .track_hover(|track| {
                        track
                            .bg(track_hover_bg)
                            .border_color(border_clear)
                            .width(px(4.))
                    })
                    .track_active(|track| {
                        track
                            .bg(track_hover_bg)
                            .border_color(border_clear)
                            .width(px(4.))
                    })
                    .thumb(|thumb| {
                        thumb
                            .bg(thumb_idle)
                            .width(px(3.))
                            .inset(px(0.5))
                            .radius(px(2.))
                            .min_length(px(18.))
                    })
                    .thumb_hover(|thumb| {
                        thumb
                            .bg(thumb_hover)
                            .width(px(3.))
                            .inset(px(0.5))
                            .radius(px(2.))
                            .min_length(px(18.))
                    })
                    .thumb_active(|thumb| {
                        thumb
                            .bg(thumb_active)
                            .width(px(3.))
                            .inset(px(0.5))
                            .radius(px(2.))
                            .min_length(px(18.))
                    })
            })
    }

    fn render_discord(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let hover = self.discord_hover_tween.value;
        let down = self.discord_down;
        let button_canvas = canvas(
            |_, _, _| (),
            move |bounds, _, window, _| {
                let y_offset = if down { 1.0 } else { 0.0 };
                let rect = Bounds::new(
                    point(
                        px(bounds.origin.x.as_f32()),
                        px(bounds.origin.y.as_f32() + y_offset),
                    ),
                    bounds.size,
                );
                let bg = if down {
                    c(ACCENT_DARK)
                } else {
                    lerp_color(0x18181E, 0x202028, hover)
                };
                window.paint_quad(fill(rect, bg).corner_radii(Corners::all(px(8.0))));
                let border = if down {
                    c(ACCENT_DARK)
                } else {
                    lerp_color(0x26262F, 0x3A3A46, hover)
                };
                paint_outline(window, rect, 8.0, border);
            },
        )
        .absolute()
        .inset_0();

        let fg = if down {
            c(WHITE)
        } else {
            lerp_color(MUTED, TEXT, hover)
        };
        let clyde = canvas(
            |_, _, _| (),
            |bounds, _, window, _| {
                let left = bounds.origin.x.as_f32();
                let top = bounds.origin.y.as_f32();
                let side = bounds.size.width.as_f32().min(bounds.size.height.as_f32());
                paint_discord_mark(window, left, top, side, c(WHITE));
            },
        )
        .w(px(18.))
        .h(px(18.))
        .flex_none();

        div()
            .id("phoenix_discord")
            .relative()
            .w(px(118.))
            .h(px(34.))
            .cursor_pointer()
            .tooltip(|window, cx| Tooltip::new("Join our Discord server").build(window, cx))
            .on_hover(cx.listener(|this, hovered: &bool, _window, cx| {
                if this.discord_hovered != *hovered {
                    this.discord_hovered = *hovered;
                    this.sync_tweens(this.now());
                    cx.notify();
                }
            }))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _: &MouseDownEvent, _window, cx| {
                    this.discord_down = true;
                    cx.notify();
                }),
            )
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _: &MouseUpEvent, _window, cx| {
                    if this.discord_down {
                        this.discord_down = false;
                        cx.notify();
                    }
                }),
            )
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener(|this, _: &MouseUpEvent, _window, cx| {
                    if this.discord_down {
                        this.discord_down = false;
                        cx.notify();
                    }
                }),
            )
            .on_click(cx.listener(|this, _: &ClickEvent, _window, cx| {
                // ShellExecuteW pumps its own message loop; running it inside
                // the GPUI event handler re-enters App while the input event
                // still holds a mutable borrow. Keep it on a detached thread
                // and feed any failure back through the event channel.
                let ev_tx = this.ev_tx.clone();
                std::thread::spawn(move || {
                    if let Err(err) = backend::open_url(backend::DISCORD_URL) {
                        let _ = ev_tx.send(Event::Log(
                            LogTag::Err,
                            format!("Could not open Discord ({err})"),
                        ));
                        let _ = ev_tx.send(Event::Notice {
                            text: "Could not open Discord".to_owned(),
                            level: NoticeLevel::Err,
                        });
                    }
                });
                cx.notify();
            }))
            .child(button_canvas)
            .child(
                div()
                    .absolute()
                    .left(px(0.))
                    .right(px(0.))
                    .top(px(if down { 1.0 } else { 0.0 }))
                    .h(px(34.))
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_center()
                    .gap(px(8.))
                    .child(clyde)
                    .child(
                        div()
                            .text_size(px(12.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .line_height(relative(1.))
                            .text_color(fg)
                            .child("Discord"),
                    ),
            )
    }
}

impl Render for PhoenixPatcherApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let now = self.now();
        div()
            .size_full()
            .relative()
            .flex()
            .flex_col()
            .bg(c(BG))
            .overflow_hidden()
            .font_family(platform::UI_FONT)
            .child(self.render_titlebar())
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_hidden()
                    .child(self.render_main(now, cx))
                    .children((!self.splash_done).then(|| self.render_splash(now))),
            )
    }
}

// ---------------------------------------------------------------------------
// Canvas helpers
// ---------------------------------------------------------------------------
/// Hairline rounded outline inset by half a pixel so it sits inside `bounds`.
fn paint_outline(window: &mut Window, bounds: Bounds<Pixels>, radius: f32, color: Rgba) {
    let rect = Bounds::new(
        point(
            px(bounds.origin.x.as_f32() + 0.5),
            px(bounds.origin.y.as_f32() + 0.5),
        ),
        size(
            px((bounds.size.width.as_f32() - 1.0).max(0.0)),
            px((bounds.size.height.as_f32() - 1.0).max(0.0)),
        ),
    );
    window.paint_quad(quad(
        rect,
        Corners::all(px((radius - 0.5).max(0.0))),
        ca(0, 0),
        Edges::all(px(1.)),
        color,
        BorderStyle::Solid,
    ));
}

/// Standard card shell: flat surface with a hairline border.
fn paint_panel(window: &mut Window, bounds: Bounds<Pixels>, radius: f32) {
    window.paint_quad(fill(bounds, c(CARD)).corner_radii(Corners::all(px(radius))));
    paint_outline(window, bounds, radius, c(BORDER));
}

fn paint_circle(window: &mut Window, cx: f32, cy: f32, radius: f32, color: Rgba) {
    let bounds = Bounds::new(
        point(px(cx - radius), px(cy - radius)),
        size(px(radius * 2.0), px(radius * 2.0)),
    );
    window.paint_quad(fill(bounds, color).corner_radii(Corners::all(px(radius))));
}

/// Fill a circular arc band as a single anti-aliased annulus sector, used for
/// the splash ring and its tapered comet tail.
fn paint_arc(
    window: &mut Window,
    cx: f32,
    cy: f32,
    radius: f32,
    thickness: f32,
    start: f32,
    sweep: f32,
    color: Rgba,
) {
    let outer = radius + thickness * 0.5;
    let inner = (radius - thickness * 0.5).max(0.1);
    let steps = ((sweep.abs() * outer / 2.0).ceil() as usize).clamp(8, 96);
    let mut path = PathBuilder::fill();
    for i in 0..=steps {
        let angle = start + sweep * (i as f32 / steps as f32);
        let p = point(
            px(cx + angle.cos() * outer),
            px(cy + angle.sin() * outer),
        );
        if i == 0 {
            path.move_to(p);
        } else {
            path.line_to(p);
        }
    }
    for i in (0..=steps).rev() {
        let angle = start + sweep * (i as f32 / steps as f32);
        path.line_to(point(
            px(cx + angle.cos() * inner),
            px(cy + angle.sin() * inner),
        ));
    }
    path.close();
    if let Ok(path) = path.build() {
        window.paint_path(path, color);
    }
}

/// Fill one lightning-mark polygon scaled from the 256x128 design space into
/// window coordinates. `paint_path` renders anti-aliased vector edges at any
/// size, so the mark stays crisp instead of being downscaled from a bitmap.
fn paint_bolt(
    window: &mut Window,
    polygon: &[(f32, f32)],
    origin_x: f32,
    origin_y: f32,
    scale: f32,
    color: Rgba,
) {
    let mut path = PathBuilder::fill();
    for (index, (x, y)) in polygon.iter().enumerate() {
        let point = point(px(origin_x + x * scale), px(origin_y + y * scale));
        if index == 0 {
            path.move_to(point);
        } else {
            path.line_to(point);
        }
    }
    path.close();
    if let Ok(path) = path.build() {
        window.paint_path(path, color);
    }
}

/// Fill the Discord mark from its 24x24 vector design box into a square icon
/// cell. Matches the padding the old 128 px bitmap had once drawn at 22 px,
/// while staying sharp at any size and DPI through anti-aliased path filling.
fn paint_discord_mark(
    window: &mut Window,
    origin_x: f32,
    origin_y: f32,
    size: f32,
    color: Rgba,
) {
    let scale = size / 25.8;
    let left = origin_x + (size - 24.0 * scale) * 0.5;
    let top = origin_y + (size - 24.0 * scale) * 0.5;
    let map = |x: f32, y: f32| point(px(left + x * scale), px(top + y * scale));
    let mut path = PathBuilder::fill();
    for command in DISCORD_MARK {
        match *command {
            DiscordCmd::Move(x, y) => path.move_to(map(x, y)),
            DiscordCmd::Curve(c1x, c1y, c2x, c2y, x, y) => {
                path.cubic_bezier_to(map(x, y), map(c1x, c1y), map(c2x, c2y));
            }
            DiscordCmd::Close => path.close(),
        }
    }
    if let Ok(path) = path.build() {
        window.paint_path(path, color);
    }
}

fn section_title(text: &'static str) -> Div {
    div()
        .h(px(12.))
        .flex()
        .flex_row()
        .items_center()
        .child(
            div()
                .text_size(px(9.5))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(c(0x7C7986))
                .line_height(relative(1.))
                .child(text),
        )
}

// ---------------------------------------------------------------------------
// Window icon (runtime SDF-rasterized HICON; no .rc toolchain available)
// ---------------------------------------------------------------------------
#[cfg(target_os = "windows")]
fn apply_runtime_icon() {
    std::thread::spawn(|| {
        let big = render_icon_rgba(256);
        let small = render_icon_rgba(32);
        for _ in 0..80 {
            if let Some(hwnd) = find_own_window() {
                set_window_icons(hwnd, &big, &small);
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    });
}

#[cfg(not(target_os = "windows"))]
fn apply_runtime_icon() {}

#[cfg(target_os = "windows")]
fn find_own_window() -> Option<HWND> {
    struct Search {
        pid: u32,
        hwnd: HWND,
    }

    unsafe extern "system" fn callback(hwnd: HWND, lparam: LPARAM) -> BOOL {
        unsafe {
            let search = &mut *(lparam as *mut Search);
            if IsWindowVisible(hwnd) != 0 {
                let mut pid = 0u32;
                GetWindowThreadProcessId(hwnd, &mut pid);
                if pid == search.pid {
                    let len = GetWindowTextLengthW(hwnd);
                    if len > 0 {
                        let mut buf = vec![0u16; len as usize + 1];
                        let n = GetWindowTextW(hwnd, buf.as_mut_ptr(), len + 1);
                        if n > 0 && String::from_utf16_lossy(&buf[..n as usize]) == "Discord Phoenix Patcher" {
                            search.hwnd = hwnd;
                            return 0;
                        }
                    }
                }
            }
        }
        1
    }

    let mut search = Search {
        pid: unsafe { GetCurrentProcessId() },
        hwnd: std::ptr::null_mut(),
    };
    unsafe {
        EnumWindows(Some(callback), &mut search as *mut Search as LPARAM);
    }
    if search.hwnd.is_null() {
        None
    } else {
        Some(search.hwnd)
    }
}

#[cfg(target_os = "windows")]
fn premultiplied_channel(channel: u8, alpha: u8) -> u8 {
    ((channel as u32 * alpha as u32 + 127) / 255) as u8
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn rounded_rect_sdf(
    x: f32,
    y: f32,
    cx: f32,
    cy: f32,
    half_w: f32,
    half_h: f32,
    radius: f32,
) -> f32 {
    let qx = (x - cx).abs() - (half_w - radius);
    let qy = (y - cy).abs() - (half_h - radius);
    let ax = qx.max(0.0);
    let ay = qy.max(0.0);
    (ax * ax + ay * ay).sqrt() + qx.max(qy).min(0.0) - radius
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn point_in_polygon(px: f32, py: f32, polygon: &[(f32, f32)]) -> bool {
    let mut inside = false;
    let n = polygon.len();
    let mut j = n - 1;
    for i in 0..n {
        let (xi, yi) = polygon[i];
        let (xj, yj) = polygon[j];
        if (yi > py) != (yj > py) {
            let x_cross = (xj - xi) * (py - yi) / (yj - yi) + xi;
            if px < x_cross {
                inside = !inside;
            }
        }
        j = i;
    }
    inside
}

/// Test a 256-space icon pixel against the lightning mark, which is centered
/// on the tile and scaled to 72% of the design width.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn icon_mark_contains(x: f32, y: f32) -> bool {
    const MARK_SCALE: f32 = 0.72;
    let dx = (x - 128.0) / MARK_SCALE + 128.0;
    let dy = (y - 128.0) / MARK_SCALE + 64.0;
    point_in_polygon(dx, dy, &MARK_BIG) || point_in_polygon(dx, dy, &MARK_SMALL)
}

/// Tile fill in 256-space: dark slate-to-plum vertical gradient with a cool
/// sheen top-left and a rose glow rising from the lower center.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn icon_background(x: f32, y: f32) -> (f32, f32, f32) {
    let tx = x / 256.0;
    let ty = y / 256.0;
    let mut r = 41.0 + (26.0 - 41.0) * ty;
    let mut g = 40.0 + (20.0 - 40.0) * ty;
    let mut b = 48.0 + (30.0 - 48.0) * ty;
    r += (0.52 - tx) * 8.0;
    g += (0.52 - tx) * 7.0;
    b += (0.52 - tx) * 8.0;

    let dx = (x - 98.0) / 140.0;
    let dy = (y - 206.0) / 132.0;
    let d2 = dx * dx + dy * dy;
    if d2 < 1.0 {
        let glow = (1.0 - d2).powf(1.35);
        r += 68.0 * glow;
        g += 12.0 * glow;
        b += 18.0 * glow;
    }

    let dx2 = (x - 60.0) / 170.0;
    let dy2 = (y - 40.0) / 150.0;
    let d3 = dx2 * dx2 + dy2 * dy2;
    if d3 < 1.0 {
        let sheen = (1.0 - d3).powf(1.6);
        r += 8.0 * sheen;
        g += 8.0 * sheen;
        b += 12.0 * sheen;
    }
    (r.clamp(0.0, 255.0), g.clamp(0.0, 255.0), b.clamp(0.0, 255.0))
}

/// Rasterize the icon at `size` x `size` (straight RGBA) with analytic
/// signed-distance coverage for the rounded tile and supersampled edges for
/// the mark. The white lightning mark is evaluated as vector geometry at every
/// pixel instead of being scaled down from a bitmap, so small sizes stay sharp.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn render_icon_rgba(size: u32) -> Vec<u8> {
    let size = size.max(1);
    let samples: u32 = if size >= 128 {
        6
    } else if size >= 32 {
        8
    } else {
        10
    };
    let scale = 256.0 / size as f32;
    let step = 1.0 / samples as f32;
    let mut out = vec![0u8; (size * size * 4) as usize];

    for oy in 0..size {
        for ox in 0..size {
            let mut sum_r = 0.0f32;
            let mut sum_g = 0.0f32;
            let mut sum_b = 0.0f32;
            let mut sum_a = 0.0f32;
            for sy in 0..samples {
                for sx in 0..samples {
                    let x = (ox as f32 + (sx as f32 + 0.5) * step) * scale;
                    let y = (oy as f32 + (sy as f32 + 0.5) * step) * scale;
                    let distance = rounded_rect_sdf(x, y, 128.0, 128.0, 124.0, 124.0, 56.0);
                    let coverage = (0.5 - distance).clamp(0.0, 1.0);
                    if coverage <= 0.0 {
                        continue;
                    }
                    let (mut r, mut g, mut b) = icon_background(x, y);
                    if distance > -2.4 {
                        let rim = (1.0 - (-distance) / 2.4).clamp(0.0, 1.0) * 0.16;
                        r += (255.0 - r) * rim;
                        g += (255.0 - g) * rim;
                        b += (255.0 - b) * rim;
                    }
                    if distance > -1.2 {
                        let edge = (1.0 - (-distance) / 1.2).clamp(0.0, 1.0) * 0.22;
                        r *= 1.0 - edge;
                        g *= 1.0 - edge;
                        b *= 1.0 - edge;
                    }
                    if icon_mark_contains(x, y) {
                        r = 255.0;
                        g = 255.0;
                        b = 255.0;
                    }
                    sum_r += r * coverage;
                    sum_g += g * coverage;
                    sum_b += b * coverage;
                    sum_a += coverage;
                }
            }
            let total = (samples * samples) as f32;
            let alpha = sum_a / total;
            if alpha > 0.0 {
                let index = ((oy * size + ox) * 4) as usize;
                out[index] = (sum_r / sum_a).round().clamp(0.0, 255.0) as u8;
                out[index + 1] = (sum_g / sum_a).round().clamp(0.0, 255.0) as u8;
                out[index + 2] = (sum_b / sum_a).round().clamp(0.0, 255.0) as u8;
                out[index + 3] = (alpha * 255.0).round().clamp(0.0, 255.0) as u8;
            }
        }
    }
    out
}

/// Build a 32-bit ARGB icon DIB (BITMAPINFOHEADER + premultiplied BGRA
/// bottom-up pixels + AND mask) from straight RGBA pixels at `size` x `size`.
#[cfg(target_os = "windows")]
fn make_icon_dib(rgba: &[u8], size: u32) -> Vec<u8> {
    let out_n = size as usize;
    assert_eq!(rgba.len(), out_n * out_n * 4);
    let mask_stride = ((out_n + 31) / 32) * 4;
    let mut dib = Vec::with_capacity(40 + out_n * out_n * 4 + mask_stride * out_n);
    dib.extend_from_slice(&40u32.to_le_bytes());
    dib.extend_from_slice(&(size as i32).to_le_bytes());
    dib.extend_from_slice(&((size * 2) as i32).to_le_bytes());
    dib.extend_from_slice(&1u16.to_le_bytes());
    dib.extend_from_slice(&32u16.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());
    dib.extend_from_slice(&((out_n * out_n * 4) as u32).to_le_bytes());
    dib.extend_from_slice(&0i32.to_le_bytes());
    dib.extend_from_slice(&0i32.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());

    for y in (0..out_n).rev() {
        for x in 0..out_n {
            let idx = (y * out_n + x) * 4;
            let a = rgba[idx + 3];
            dib.push(premultiplied_channel(rgba[idx + 2], a));
            dib.push(premultiplied_channel(rgba[idx + 1], a));
            dib.push(premultiplied_channel(rgba[idx], a));
            dib.push(a);
        }
    }
    for y in (0..out_n).rev() {
        let mut row = vec![0u8; mask_stride];
        for x in 0..out_n {
            if rgba[(y * out_n + x) * 4 + 3] == 0 {
                row[x / 8] |= 0x80 >> (x % 8);
            }
        }
        dib.extend_from_slice(&row);
    }
    dib
}

#[cfg(target_os = "windows")]
fn create_hicon(rgba: &[u8], size: u32) -> Option<HICON> {
    let dib = make_icon_dib(rgba, size);
    let icon = unsafe {
        CreateIconFromResourceEx(
            dib.as_ptr(),
            dib.len() as u32,
            1,
            0x0003_0000,
            size as i32,
            size as i32,
            0,
        )
    };
    if icon.is_null() { None } else { Some(icon) }
}

#[cfg(target_os = "windows")]
fn set_window_icons(hwnd: HWND, big_rgba: &[u8], small_rgba: &[u8]) {
    let big = create_hicon(big_rgba, 256);
    let small = create_hicon(small_rgba, 32);
    unsafe {
        // The window keeps these HICON handles for its lifetime; destroying
        // them right after WM_SETICON would leave the window pointing at a
        // freed icon, so they intentionally live until process exit.
        if let Some(icon) = big {
            SendMessageW(hwnd, WM_SETICON, ICON_BIG as WPARAM, icon as LPARAM);
        }
        if let Some(icon) = small {
            SendMessageW(hwnd, WM_SETICON, ICON_SMALL as WPARAM, icon as LPARAM);
        }
    }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------
fn main() {
    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .run(|cx| {
            gpui_kit::init(cx);
            configure_theme(cx);
            apply_runtime_icon();

            let options = WindowOptions {
                titlebar: Some(TitlebarOptions {
                    title: Some("Discord Phoenix Patcher".into()),
                    appears_transparent: true,
                    traffic_light_position: {
                        #[cfg(target_os = "macos")]
                        {
                            Some(point(px(12.), px(9.)))
                        }
                        #[cfg(not(target_os = "macos"))]
                        {
                            None
                        }
                    },
                }),
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(404.), px(456.)),
                    cx,
                ))),
                focus: true,
                show: true,
                is_resizable: false,
                is_minimizable: true,
                app_id: Some("discord-phoenix-patcher".into()),
                ..Default::default()
            };
            gpui_kit::open_window(options, cx, |window, cx| {
                cx.new(|cx| PhoenixPatcherApp::new(window, cx))
            })
            .detach_and_log_err(cx);
        });
}
