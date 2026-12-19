# Discord Phoenix Patcher

[![Release](https://github.com/slym-bgr/discord-phoenix-patcher/actions/workflows/release.yml/badge.svg)](https://github.com/slym-bgr/discord-phoenix-patcher/actions/workflows/release.yml)
[![Latest release](https://img.shields.io/github/v/release/slym-bgr/discord-phoenix-patcher)](https://github.com/slym-bgr/discord-phoenix-patcher/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Use Discord's new Phoenix client today — no early access needed.**

Discord Phoenix is Discord's next-generation desktop client. Right now it is early access for Nitro subscribers and will become available to everyone later. **Discord Phoenix Patcher** unlocks Phoenix for any Discord user on Windows, macOS, and Linux, so you can use the official Phoenix client right now.

[![Discord Phoenix Patcher](assets/showcase.png)](https://github.com/user-attachments/assets/47b02677-5e4c-49f9-bdf7-f94bbbec1395)

https://github.com/user-attachments/assets/47b02677-5e4c-49f9-bdf7-f94bbbec1395

**Phoenix showcase** — 25.8s, 1080p60. [Download the MP4](assets/showcase.mp4)

## What It Does

- **Unlocks Phoenix early access** — downloads and runs Discord's official Phoenix desktop client without waiting for the public rollout or needing Nitro.
- **One-click setup** — fetches the latest Phoenix build from Discord, prepares it, switches your Discord launcher to Phoenix, and starts it.
- **Works everywhere** — Windows x64, macOS (Apple silicon and Intel), and Linux x64.
- **Instant rollback** — choose **Legacy** to restore your standard Discord client and launcher and start it again.
- **Safe and reversible** — your original client is backed up before anything is changed, and the backup is verified when restoring.
- **Clean and private** — single desktop app, no installer, no account, no telemetry.

## Quick Start

1. Close Discord completely (including from the system tray).
2. Download the release for your platform below and run it.
3. Keep **Phoenix** selected and press **Launch**.
   - The first launch downloads the latest Phoenix build from Discord, so give it a moment.
4. Want the standard client back? Select **Legacy** and press **Launch** — the original client is restored from backup and started.

## Download

Prebuilt binaries are on the [latest release](https://github.com/slym-bgr/discord-phoenix-patcher/releases/latest):

| Platform | Asset |
|---|---|
| Windows 10/11 x64 | `discord-phoenix-patcher-windows-x64.exe` |
| macOS Apple silicon | `discord-phoenix-patcher-macos-arm64` |
| macOS Intel | `discord-phoenix-patcher-macos-x64` |
| Linux x64 | `discord-phoenix-patcher-linux-x64` |
| Checksums | `SHA256SUMS.txt` |

```powershell
# Windows
.\discord-phoenix-patcher-windows-x64.exe
```

```bash
# macOS / Linux
chmod +x discord-phoenix-patcher-linux-x64
./discord-phoenix-patcher-linux-x64
```

Discord desktop must already be installed.

## Platform Support

| | Windows x64 | macOS (arm64 / x64) | Linux x64 |
|---|---|---|---|
| Get Phoenix early | Yes | Yes | Yes |
| Switch launcher to Phoenix | Yes | Yes | Yes |
| Restore Legacy client + launcher | Yes | Yes | Yes |
| Launch detached | Yes | Yes | Yes |

On macOS and Linux the app uses the native Phoenix build directly. On Windows it applies the startup fix so Phoenix opens without the early-access check.

## Good to Know

- **Keep the `backup/` folder next to the executable.** It holds your original client and launcher settings so **Legacy** can restore them at any time.
- Make sure you have a couple of gigabytes free — Phoenix is installed as a separate version and your original client is backed up before patching.
- If Discord ships a newer Phoenix build, just press **Launch** again; the app handles updated clients automatically. If it meets a build it cannot safely prepare, it stops with *Unrecognized client version* and changes nothing.
- Your normal Legacy Discord installation is left untouched, so you can switch between both clients whenever you want.
- Not affiliated with or endorsed by Discord Inc.

## Build From Source

Requires Rust stable (edition 2024). On Ubuntu/Debian install the GUI and TLS libraries first:

```bash
sudo apt-get install -y pkg-config libssl-dev \
  libxkbcommon-dev libxkbcommon-x11-dev libwayland-dev \
  libx11-dev libx11-xcb-dev libxcb1-dev libxcb-randr0-dev \
  libxcb-shm0-dev libxcb-xfixes0-dev libxcb-xkb-dev \
  libfontconfig1-dev libfreetype-dev libvulkan1
```

```bash
cargo test
cargo build --release
```

The binary is written to `target/release/discord-phoenix-patcher` (`discord-phoenix-patcher.exe` on Windows). Windows needs MSVC Build Tools; macOS needs Xcode Command Line Tools. CI builds and publishes all four targets on every `v*` tag.

## License

[MIT](LICENSE) © 2026 Discord Phoenix Patcher contributors
