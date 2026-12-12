# splitvpn

Per-app split-tunnel VPN for Windows. Pick the apps that should use your
WireGuard VPN; every other app keeps your normal connection. See
[DESIGN.md](DESIGN.md) for how it works and its limits.

## Setup

1. Build: `cargo build --release` (exe in `target\release\`).
2. Put `WinDivert.dll` and `WinDivert64.sys` from the official
   [WinDivert 2.2.2 release](https://github.com/basil00/WinDivert/releases)
   (`WinDivert-2.2.2-A.zip`, folder `x64\`) next to `splitvpn.exe`.
3. Run `splitvpn.exe` (it asks for admin), add apps, tick "I agree to Cloudflare's
   WARP Terms of Service", Connect.

No VPN config needed: on the first Connect splitvpn creates a free Cloudflare WARP
account (saved in `%APPDATA%\splitvpn\warp-account.toml`) and tests WARP servers
with a real DNS query through the tunnel, keeping the first one that answers.
To use your own WireGuard `.conf` instead, open Advanced.

Closing the window hides it to the tray; use the tray menu's Quit to exit.
Settings are saved in `%APPDATA%\splitvpn\settings.toml`.

Headless (from an elevated terminal):

```
splitvpn --app "C:\Program Files\Mozilla Firefox\firefox.exe" --accept-warp-terms
splitvpn --app "C:\Program Files\Mozilla Firefox\firefox.exe" --conf C:\vpn\mullvad-se.conf
```

## Check it works

With Firefox selected: `https://ifconfig.me` in Firefox shows the VPN exit IP;
`curl.exe https://ifconfig.me` in a terminal shows your home IP.

Measured on WARP (Dubai): ~199 Mbit/s down, ~122 Mbit/s up through the tunnel.

Debugging: set `SPLITVPN_TRACE=C:\path\trace.log` before starting to log every
tunnelled packet to that file.

## Tests

`cargo test`: config parsing, packet rewrite and checksums, flow/NAT table,
routing decisions, the OS socket-owner lookup, and a full WireGuard round trip
between two in-memory peers.
