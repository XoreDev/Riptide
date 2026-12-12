# Third-Party Notices and Licenses

SplitVPN uses open-source components under their respective licenses.

## WinDivert 2.2.2 (LGPLv3 / GPLv2 Dual License)

- **Upstream project:** https://github.com/basil00/WinDivert (tag `v2.2.2`)
- **License:** GNU Lesser General Public License v3.0 (LGPLv3) or GNU General Public License v2.0 (GPLv2)
- **Pinned x64 SHA-256 checksums enforced at runtime by `splitvpn-svc`:**
  - `WinDivert.dll`: `c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2`
  - `WinDivert64.sys`: `8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2`
- **Dynamic linking & relinking rights (LGPLv3 Section 4):** SplitVPN loads `WinDivert.dll` dynamically at runtime via `LoadLibraryExW` and does not statically link WinDivert into any SplitVPN binary. Users may obtain the complete corresponding source code of WinDivert 2.2.2 from the upstream tag above and replace or rebuild WinDivert in accordance with LGPLv3 (note that `splitvpn-core/src/win.rs` pins the release SHA-256 hashes for tamper protection; rebuild SplitVPN with updated constants if substituting a custom WinDivert build).

## BoringTun (BSD-3-Clause)

- **Upstream project:** https://github.com/cloudflare/boringtun (`0.7.1`)
- **License:** BSD-3-Clause (Cloudflare, Inc.)

## ring (ISC / OpenSSL / BoringSSL)

- **Upstream project:** https://github.com/briansmith/ring (`0.17.14`)
- **License:** ISC-style and OpenSSL/BoringSSL permissive licenses

## egui / eframe (MIT OR Apache-2.0)

- **Upstream project:** https://github.com/emilk/egui (`0.35`)
- **License:** Dual-licensed under MIT or Apache-2.0

## tray-icon (MIT OR Apache-2.0)

- **Upstream project:** https://github.com/tauri-apps/tray-icon
- **License:** Dual-licensed under MIT or Apache-2.0
