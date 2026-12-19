# Discord Phoenix Patcher — Phoenix Client Manager for Windows, macOS & Linux

[![Release](https://github.com/slym-bgr/discord-phoenix-patcher/actions/workflows/release.yml/badge.svg)](https://github.com/slym-bgr/discord-phoenix-patcher/actions/workflows/release.yml)
[![Latest release](https://img.shields.io/github/v/release/slym-bgr/discord-phoenix-patcher)](https://github.com/slym-bgr/discord-phoenix-patcher/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Discord Phoenix Patcher** is a small desktop utility that provisions, patches, switches, and launches Discord's **Phoenix** desktop client on Windows, macOS, and Linux. Select **Phoenix**, press **Launch** — it downloads the latest official Phoenix build, applies the Windows x64 startup patch, points Discord's launcher at Phoenix, and starts it. Select **Legacy** to restore the standard client at any time.

![Discord Phoenix Patcher](assets/showcase.png)

## What It Does

- **Provisions Phoenix** — fetches the latest stable Phoenix build from Discord's own manifest, verifies size and SHA-256, extracts safely, and installs it as `phoenix-<version>`.
- **Applies the Windows x64 startup patch** — patches the client's startup check so `phoenix-2.0.101989\Discord.exe` initializes normally.
- **Switches the launcher to Phoenix** — writes `launcher_settings.toml` (`distribution = "phoenix"`) and removes the stale `install-state/handoff.toml` that would switch it back.
- **Restores Legacy on demand** — puts the original executable back from a SHA-256-checked backup, sets the launcher back to `app`, and launches Legacy.
- **Works on Windows, macOS and Linux** — macOS and Linux ship native Phoenix clients; the app provisions, verifies, switches, and launches them as-is.
- **Self-contained desktop app** — single 404×456 Rust window, no installer, no account, no telemetry, no writes under `%APPDATA%`.

## How It Works

1. **Provision** — queries Discord's stable manifest (`https://updates.discord.com/distributions/phoenix/manifests/latest?channel=stable&platform=<win|osx|linux>&arch=x64`), compares `full.host_version` against installed `phoenix-*` folders, and downloads only when missing or outdated. The archive is size-checked, SHA-256 verified against `full.package_sha256`, unpacked with path-traversal and symlink rejection, and atomically renamed into `phoenix-<version>`.
2. **Patch (Windows x64)** — in `phoenix-2.0.101989\Discord.exe`, the startup-check routine `sub_1508C426C` at VA `0x1508C426C` (file offset `0x108C366C`) starts with the 16-byte prologue `41 57 41 56 41 55 41 54 56 57 55 53 48 83 ec 78`. The tool verifies those exact original bytes, then writes `b0 01 c3` (`mov al, 1; ret`) so the check returns its "ok" value. The original executable is saved to `backup/<version>/Discord.exe.orig` with a SHA-256 manifest. Unknown bytes fail closed with *Unrecognized client version* and nothing is written.
3. **Switch & launch** — backs up the original config to `backup/config/`, sets `launcher_settings.toml` to `distribution = "phoenix"`, removes the stale `install-state/handoff.toml`, verifies the patched client and launcher state, then starts Phoenix detached.
4. **Restore Legacy** — selecting **Legacy** restores `Discord.exe.orig` from the hash-verified backup, sets `launcher_settings.toml` back to `distribution = "app"`, verifies both, and launches Legacy.

On macOS and Linux the patch step resolves to a native binary verification (Mach-O / ELF); no client bytes are changed.

## Platform Support

| | Windows x64 | macOS (arm64 / x64) | Linux x64 |
|---|---|---|---|
| Provision / update Phoenix | Yes | Yes | Yes |
| Windows x64 startup patch | **Yes** | Native verify only | Native verify only |
| Switch launcher / remove handoff | Yes | Yes | Yes |
| Restore Legacy + original client | Yes | Launcher restore | Launcher restore |
| Launch detached | Yes | Yes | Yes |

## Download & Run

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

Discord desktop must already be installed. No installer is needed.

## Usage

1. Close Discord completely.
2. Open Discord Phoenix Patcher, leave **Phoenix** selected, and press **Launch**.
3. To go back, select **Legacy** and press **Launch** — the original client is restored and started.

## Build From Source

Requires Rust stable (edition 2024). On Ubuntu/Debian install the GUI/TLS libraries first:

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

The binary is written to `target/release/discord-phoenix-patcher` (`discord-phoenix-patcher.exe` on Windows). Windows needs MSVC Build Tools; macOS needs Xcode Command Line Tools. CI tests and builds all four targets and publishes the release assets on every `v*` tag.

## Configuration

No API keys, accounts, or tokens. Optional environment overrides live in [`.env.example`](.env.example): `PHOENIX_PATCHER_INSTALL_ROOT` (Discord install root), `PHOENIX_PATCHER_BASE_DIR` (where `backup/` lives), and the standard `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY` variables. The app reads the process environment directly.

## Notes

- The Windows patch targets `phoenix-2.0.101989`. If Discord publishes a newer Phoenix with different check bytes, patching fails closed and the downloaded client stays installed until offsets are updated.
- Keep the `backup/` folder beside the executable — it holds the original executable and launcher config used for restore.
- Discord's launcher binary, `installer.db`, and Legacy `app-1.0.*` installations are never modified.
- Not affiliated with or endorsed by Discord Inc.

## License

[MIT](LICENSE) © 2026 Discord Phoenix Patcher contributors
