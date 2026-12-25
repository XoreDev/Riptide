# Security Policy

## Supported Versions

Only the latest release on the `master` branch receives security updates.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.

Instead, use **GitHub Private Vulnerability Reporting** (`Security -> Advisories -> Report a vulnerability`) in this repository, or contact the repository maintainer privately with:

1. A clear description of the vulnerability and affected component (`splitvpn-svc`, `splitvpn-core`, `splitvpn-ui`, `splitvpn-tray`, `splitvpn-ctl`, or installer).
2. Minimal reproduction steps or proof of concept.
3. Any suggested remediation.

## Security Architecture Highlights

- **Local-only IPC:** `\\.\pipe\splitvpn-ctl-v1` enforces `PIPE_REJECT_REMOTE_CLIENTS`, `FILE_FLAG_FIRST_PIPE_INSTANCE`, a protected SDDL DACL + Medium IL SACL, and per-SID interactive session ownership.
- **Secret protection:** WireGuard `.conf` profiles and WARP credentials are encrypted at rest with Windows DPAPI under the service identity, and `WgConfig` zeroizes private and preshared keys in memory on drop.
- **Fail-closed idle guard:** Selected apps are blocked via a dynamic Windows Filtering Platform (`FWPM_SESSION_FLAG_DYNAMIC`) session while idle or reconnecting.
- **Pinned native driver:** `WinDivert.dll` and `WinDivert64.sys` v2.2.2 are verified against pinned SHA-256 hashes before `LoadLibraryExW` with `LOAD_LIBRARY_SEARCH_SYSTEM32`.
- **Signed update verification:** `splitvpn-core/src/updater.rs` enforces domain-separated Ed25519 signatures, dual-key rotation, monotonic anti-downgrade `build_seq`, repository-scoped HTTPS URL pinning, and DPAPI-authenticated atomic rollback.
