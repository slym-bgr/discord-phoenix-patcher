# Discord Phoenix Patcher

[![Release](https://github.com/slym-bgr/discord-phoenix-patcher/actions/workflows/release.yml/badge.svg)](https://github.com/slym-bgr/discord-phoenix-patcher/actions/workflows/release.yml)
[![Latest release](https://img.shields.io/github/v/release/slym-bgr/discord-phoenix-patcher)](https://github.com/slym-bgr/discord-phoenix-patcher/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A desktop client manager for Discord's **Phoenix** build on Windows, macOS, and Linux. It downloads the official Phoenix client from Discord's manifest, applies a signature-located startup patch on Windows x64, switches Discord's launcher to Phoenix, and starts it. Switch back to **Legacy** at any time to restore the standard client.

![Discord Phoenix Patcher](assets/showcase.png)

## Features

- **Official Phoenix provisioning** — reads Discord's stable manifest, downloads the matching platform build, verifies size and SHA-256, extracts it safely, and installs it as `phoenix-<version>`.
- **Signature-based Windows x64 patch** — finds the startup-check function by masked byte patterns instead of a fixed offset, so rebuilt clients that move code are still patched.
- **Hash-verified backup and restore** — stores the untouched executable in `backup/<version>/Discord.exe.orig` with a SHA-256 manifest before patching; **Legacy** restores and verifies it.
- **One-click launcher switch** — sets `launcher_settings.toml` to `distribution = "phoenix"`, clears the stale `install-state/handoff.toml`, and launches Phoenix detached.
- **Cross-platform manager** — a single self-contained 404×456 desktop window for Windows x64, macOS (Apple silicon and Intel), and Linux x64. No installer, no account, no telemetry.
- **Fail-closed patching** — if the startup check cannot be located or its bytes are unrecognized, nothing is written and the app reports *Unrecognized client version*.

## How It Works

### 1. Provision Phoenix

The app queries Discord's stable manifest for the current platform (`win`, `osx`, or `linux`), compares `full.host_version` against installed `phoenix-*` folders, and downloads only when missing or outdated. The archive is checked against `package_size` and `package_sha256`, unpacked with path-traversal and symlink rejection, and atomically moved into `phoenix-<version>`.

### 2. Patch the Windows x64 startup check

In `phoenix-2.0.101989\Discord.exe`, the startup check is `sub_1508C426C` (VA `0x1508C426C`, file offset `0x108C366C`), whose original prologue is:

```text
41 57 41 56 41 55 41 54 56 57 55 53 48 83 ec 78
```

The patcher does not rely on that address alone:

- It scans executable PE sections in bounded chunks for **six byte-signature windows** taken from the function body. Bytes that encode `rel32` call/jump targets and RIP-relative displacements are wildcarded, so the windows survive rebuilds that relocate code or external references.
- Each window starts at function offset `≥ 3`, so it matches both the original and the patched entry.
- Candidate entry points are classified against the 16-byte prologue and the known return stubs (`b0 01 c3`, `b0 02 c3`, `31 c0 c3`). A unique classified candidate wins; a unique unclassified candidate is reported and refused; ambiguous matches fall through to the next window.
- If no window yields a candidate, the patcher falls back to the reference VA `0x1508C426C`. If that site is also missing or unrecognized, patching fails closed with *Unrecognized client version*.
- Once the original prologue is confirmed, the original executable is backed up and the entry is rewritten to `b0 01 c3` (`mov al, 1; ret`), so the startup check returns its "ok" value.

### 3. Switch, launch, and restore Legacy

- **Phoenix** — backs up `launcher_settings.toml` and `handoff.toml` to `backup/config/`, writes `distribution = "phoenix"`, removes `install-state/handoff.toml`, verifies the client and launcher, and starts Phoenix detached.
- **Legacy** — restores `Discord.exe.orig` from the SHA-256-verified backup, sets `launcher_settings.toml` back to `distribution = "app"`, verifies both, and launches Legacy.

On macOS and Linux, there is no startup patch; the app validates the native client binaries, provisions and switches Phoenix, and manages the launcher state.

## Platform Support

| Capability | Windows x64 | macOS (arm64 / x64) | Linux x64 |
|---|---|---|---|
| Provision / update Phoenix | Yes | Yes | Yes |
| Startup patch | **Yes** (signature scan) | Native verification only | Native verification only |
| Launcher switch / handoff cleanup | Yes | Yes | Yes |
| Restore Legacy client + config | Yes | Launcher restore | Launcher restore |
| Launch detached | Yes | Yes | Yes |

## Download

Prebuilt binaries are attached to the [latest release](https://github.com/slym-bgr/discord-phoenix-patcher/releases/latest):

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

Discord desktop must already be installed. No installer or runtime dependencies are required.

## Usage

1. Close Discord completely.
2. Open **Discord Phoenix Patcher**, leave **Phoenix** selected, and press **Launch**.
3. To return to the standard client, select **Legacy** and press **Launch**. The original executable is restored from backup and started.

If Phoenix is not installed yet, **Launch** downloads and verifies the latest stable build before patching. Keep the `backup/` folder next to the executable: it holds `Discord.exe.orig`, the backup manifest, and the original launcher config used for restore.

## Build From Source

Requires Rust stable (edition 2024). On Ubuntu/Debian, install the GUI and TLS libraries first:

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

The binary is written to `target/release/discord-phoenix-patcher` (`discord-phoenix-patcher.exe` on Windows). Windows needs MSVC Build Tools; macOS needs Xcode Command Line Tools. GitHub Actions tests and builds all four targets and publishes the release assets on every `v*` tag.

## Configuration

No API keys, accounts, or tokens are needed. Optional environment overrides are listed in [`.env.example`](.env.example):

| Variable | Purpose |
|---|---|
| `PHOENIX_PATCHER_INSTALL_ROOT` | Discord install root (defaults to the platform's `Discord` directory) |
| `PHOENIX_PATCHER_BASE_DIR` | Directory holding `backup/` (defaults to the folder containing the app executable) |
| `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY` | Standard proxy settings used for manifest and package downloads |

## Notes

- The six signature windows and reference VA are derived from Phoenix `2.0.101989`. Rebuilds that keep the startup-check structure are located automatically; a client with a rewritten startup check is refused cleanly rather than patched at a guessed location.
- Backups are per version under `backup/<version>/`. Do not edit `manifest.json` or `Discord.exe.orig`; restore verifies the backup against its recorded SHA-256.
- Discord's launcher binary, `installer.db`, and Legacy `app-1.0.*` installations are never modified.
- Not affiliated with or endorsed by Discord Inc.

## License

[MIT](LICENSE) © 2026 Discord Phoenix Patcher contributors
