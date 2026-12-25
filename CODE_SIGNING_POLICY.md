# Code Signing Policy

Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).

## Scope of Signed Binaries

Official tagged releases (`v*`) built exclusively on GitHub-hosted Windows runners (`windows-latest`) submit the following SplitVPN-authored executables to SignPath Foundation for Authenticode signing:

- `SplitVPN-<version>-x64-Setup.exe` (Inno Setup installer)
- `splitvpn-svc.exe` (Windows background service)
- `splitvpn-ui.exe` (Desktop interface)
- `splitvpn-tray.exe` (System tray indicator)
- `splitvpn-ctl.exe` (Local CLI)

Third-party upstream binaries (`WinDivert.dll` and `WinDivert64.sys` v2.2.2) are verified against pinned SHA-256 checksums before packaging, retain their original upstream digital signatures, and are never re-signed by SplitVPN.

## Build Integrity & Verification

1. All signed artifacts are compiled solely from clean, locked commits (`cargo test --workspace --locked` and `cargo build --workspace --release --locked`) inside `.github/workflows/ci-release.yml`.
2. Build and signing jobs are strictly separated: the isolated `sign-release` job executes zero Cargo build steps and requires approval in the protected `release` GitHub Environment.
3. Every signed executable is verified via `Get-AuthenticodeSignature` (`Status == Valid`) and published alongside `SHA256SUMS.txt`.

## Privacy & Telemetry

SplitVPN collects zero telemetry, zero crash analytics, and zero usage metrics. All routing logs, Call Quality charts, and 3D globe rendering run locally on the user's machine. Optional network calls occur only when the user connects a VPN tunnel, enables Cloudflare WARP registration, or explicitly clicks **Run 5-Point Health Check**.

## Roles & Accountability

- **Committers & Reviewers:** Project maintainers listed in the GitHub repository who review changes prior to release tags.
- **Approvers:** Repository owner designated in the GitHub `release` environment and SignPath project configuration who approves each release signing request.

For security vulnerability reports, see [SECURITY.md](SECURITY.md).
