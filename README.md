<p align="center">
  <img src="assets/riptide-logo.png" width="96" height="96" alt="Riptide logo" />
</p>

<h1 align="center">Riptide</h1>

<p align="center">
  <strong>Fast, private, per-app split-tunnel WireGuard VPN for Windows 11.</strong>
</p>

Pick the apps you want protected, click **Quick Connect**, and every other app (games, local tools, background updates) stays on your normal direct internet with zero added latency. No virtual network adapter, no routing-table changes, no account required, and `0 MB` GPU usage when closed to the system tray.

![Riptide Dark Mode Home](docs/screenshots/home-dark.png)

![Riptide Light Mode Multi-Exit](docs/screenshots/multiexit-light.png)

---

## Key Features

- **Per-App Split Tunneling (Include or Exclude Mode):** Protect only selected apps (`Include` mode), or protect everything except selected games and apps (`Exclude` mode, with Windows system binaries and anti-cheat helpers automatically excluded).
- **Live Hot-Swapping & 1-Click App Pause:** Add, remove, or pause (`||`) individual apps without disconnecting the VPN. Active UDP/QUIC and IPv6 flows switch immediately; opt-in `Switch Open Apps Immediately` (`SetTcpEntry`) moves already-open TCP apps like Chrome or Discord in 0 seconds without restarting them.
- **Free Personal Cloudflare WARP + Multi-Server Custom `.conf` Vault:** Works out of the box with automatic personal Cloudflare WARP (ranked by live lowest-RTT endpoint probing), or import one or multiple WireGuard `.conf` files (Proton VPN Free, Mullvad, IVPN, AirVPN, or self-hosted) into your DPAPI-encrypted vault.
- **Concurrent Multi-Exit Per-App Country Routing:** Pin different apps to different saved WireGuard servers at the same time (for example, Chrome to Netherlands, Discord to Germany, and games direct) with isolated NAT tables and simultaneous arcs on the 3D globe.
- **AmneziaWG (AWG) DPI Obfuscation:** Supports standard `[Interface]` keys (`Jc`, `Jmin`, `Jmax`, `S1`, `S2`, `H1`-`H4`) for bypassing strict ISP WireGuard DPI with zero overhead on standard WireGuard configs.
- **High-Speed Data Plane:** Userspace `boringtun` WireGuard, 32-packet `WinDivertRecvEx` / `WinDivertSendEx` batching, fast keyed 5-tuple flow table, RFC 1624 `O(1)` incremental IPv4/IPv6 checksums, zero-allocation LSO splitting, Dynamic Path MTU Discovery (`1280` up to `1420`), and 2-tier Voice QoS (Discord/VoIP + pure TCP ACKs preempt bulk uploads).
- **True Dual-Stack IPv6 & Smart LAN Bypass:** Tunnels IPv6 natively when your WireGuard profile supplies an IPv6 address and `::/0`, and fail-closed blocks IPv6 otherwise. Keeps RFC1918 LAN, printers, NAS, Chromecast, and mDNS reachable by default.
- **Built-In Local DNS Protection, Ad/Tracker Blocker & Domain Bypass:** Standard-user-safe Per-App DNS Protection (on by default), optional local zero-latency `NXDOMAIN` blocking for malware/ads/trackers (`< 0.1 ms`), and domain bypass rules (`bank.com, *.local`).
- **Interactive Natural Earth 110m 3D Globe:** Drag to rotate, scroll-isolated zoom (`1.0x` to `2.8x`), clickable saved-server pins, verified exit city/datacenter readout, and `Avoid My Country` protection.
- **Native Windows 11 UI, `< 5 MB` Tray & Scriptable CLI:** Persisted Dark, Light, and High-Contrast themes with 5 WCAG-checked accent presets, native DWM titlebar sync, `Ctrl+K` quick palette, 5-Point Split Health Check, non-blocking tray indicator, and `riptide-ctl.exe` for scripts and Stream Deck hotkeys.

---

## Quick Start

1. **Install:** Run `Riptide-0.2.0-x64-Setup.exe` (or run `riptide-svc.exe --install` once from an administrator terminal, then launch `riptide-ui.exe`).
2. **Pick apps:** Click `+ Add` next to any running or installed app in the left sidebar (or click `Include` to flip to `Exclude` mode).
3. **Connect:** Click **Quick Connect**. Riptide connects via your fastest Cloudflare WARP edge automatically, or switches to any WireGuard `.conf` profile you import in **Settings**.

### Scriptable CLI (`riptide-ctl.exe`)

```powershell
riptide-ctl status --json
riptide-ctl connect
riptide-ctl mode exclude
riptide-ctl dns-filter ads
riptide-ctl apps add "C:\Program Files\Mozilla Firefox\firefox.exe"
riptide-ctl apps exit "C:\Program Files\Mozilla Firefox\firefox.exe" proton-nl.conf
riptide-ctl profile use proton-de.conf
```

---

## Security & Privacy Architecture

See [DESIGN.md](DESIGN.md) for the full technical architecture.

- **Zero UAC prompts after install:** `riptide-svc.exe` runs as a hardened Windows Service (`LocalSystem`); `riptide-tray.exe`, `riptide-ui.exe`, and `riptide-ctl.exe` run unprivileged under your user account.
- **Hardened local-only IPC:** Named pipe `\\.\pipe\riptide-ctl-v1` enforces `PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE`, a protected SDDL DACL + Medium IL SACL, and per-SID interactive session ownership.
- **Fail-closed WFP idle guard:** Selected apps are blocked at Windows Filtering Platform (`ALE_AUTH_CONNECT_V4/V6`) while idle or reconnecting using a dynamic session (`FWPM_SESSION_FLAG_DYNAMIC`) that Windows removes automatically if the service exits.
- **DPAPI secret vault + RAM zeroization:** WireGuard `.conf` profiles and WARP credentials are encrypted at rest with Windows DPAPI (`profile.wg.dpapi`, `warp-account.dpapi`), and `WgConfig` zeroizes private/preshared keys in memory on drop.
- **Pinned driver verification:** `WinDivert.dll` and `WinDivert64.sys` (v2.2.2) are verified against pinned SHA-256 hashes before `LoadLibraryExW` with `LOAD_LIBRARY_SEARCH_SYSTEM32`.
- **Zero telemetry:** All routing logs, Call Quality charts, and 3D globe rendering stay 100% local. Support logs redact all keys, tokens, SIDs, usernames, and IP literals before export.

> [!NOTE]
> **Code Signing Policy:** Free code signing for official tagged releases is provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/). See [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md) and [SECURITY.md](SECURITY.md). For any unsigned pre-release builds prior to SignPath activation, verify downloads against `SHA256SUMS.txt` or build directly from source below.

---

## Build & Test from Source

Requires Windows 11 x64 and stable Rust (`edition = "2024"`).

```powershell
cargo test --workspace --locked
cargo build --workspace --release --locked
```

Place official [WinDivert 2.2.2](https://github.com/basil00/WinDivert/releases/tag/v2.2.2) x64 `WinDivert.dll` and `WinDivert64.sys` next to the release binaries in `target\release\`.

---

## Terms of Service & Licenses

Riptide is licensed under the [MIT License](LICENSE).

By installing, launching, or using Riptide, you agree to the following terms:

- **Cloudflare WARP Terms of Service:** When using Riptide's built-in automatic personal Cloudflare WARP mode, Riptide registers a free personal WARP WireGuard keypair on your device and connects to Cloudflare's WARP network. Your use of Cloudflare WARP is subject to Cloudflare's Terms of Service (https://www.cloudflare.com/application/terms/) and Privacy Policy (https://www.cloudflare.com/privacypolicy/). If you do not agree to Cloudflare's terms, do not use automatic WARP mode; import your own WireGuard `.conf` profile instead.
- **Custom WireGuard Profiles:** When you import custom `.conf` profiles (such as Proton VPN, Mullvad, IVPN, or a self-hosted WireGuard/AmneziaWG server), your traffic is governed solely by your chosen provider's terms.
- **Third-Party Software:** Riptide dynamically loads WinDivert 2.2.2 (LGPLv3 / GPLv2) with pinned SHA-256 verification. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for full notices, hashes, and relinking rights.
