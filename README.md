# SplitVPN

Per-app split-tunnel VPN for Windows 11. Pick the apps you want protected, click **Quick Connect**, and every other app keeps your normal direct connection.

## Quick Start

1. Install SplitVPN (or run `splitvpn-svc.exe --install` once as administrator, then open `splitvpn-ui.exe`).
2. Add any running app (e.g., Discord, Opera, Firefox) from the left panel or browse for an `.exe`.
3. Click **Quick Connect**. SplitVPN automatically connects through your free personal Cloudflare WARP tunnel (or any custom WireGuard `.conf` you optionally import in Advanced).

## Terms of Service & Third-Party Notice

By installing, launching, or using SplitVPN, you agree to the following terms:

- **Cloudflare WARP Terms of Service:** When using SplitVPN's built-in automatic personal Cloudflare WARP mode, SplitVPN registers a free personal WARP WireGuard keypair on your device and connects to Cloudflare's WARP network. Your use of Cloudflare WARP is subject to Cloudflare's Terms of Service (https://www.cloudflare.com/application/terms/) and Privacy Policy (https://www.cloudflare.com/privacypolicy/). If you do not agree to Cloudflare's terms, do not use automatic WARP mode; import your own WireGuard `.conf` profile instead.
- **Custom WireGuard Profiles:** When you import a custom `.conf` (such as Proton VPN Free, Mullvad, IVPN, or a self-hosted WireGuard server), your traffic is governed solely by your chosen provider's terms.
- **Third-Party Software:** SplitVPN dynamically loads WinDivert 2.2.2 (LGPLv3 / GPLv2) with pinned SHA-256 verification. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for full license texts and source links.

## Architecture & Privacy

- **Zero UAC prompts after install:** `splitvpn-svc.exe` runs as a hardened Windows Service; `splitvpn-tray.exe` (0 MB GPU) and `splitvpn-ui.exe` (exits completely on close for 0 MB GPU at rest) run under your standard user account.
- **Fail-closed idle guard:** Selected apps are guarded via dynamic Windows Filtering Platform (WFP) rules while idle so zero packets leak on cold start.
- **DPAPI secret storage:** WireGuard profiles and WARP credentials are encrypted at rest with Windows DPAPI under the service identity.
- **Zero telemetry:** All routing receipts, stutter charts, and globe geolocation run 100% locally on your PC.

## Build & Test

```powershell
cargo test --workspace --offline
cargo build --workspace --release --offline
```
