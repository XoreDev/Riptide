# SplitVPN Architecture

Per-app split-tunnel WireGuard VPN for Windows 11. Zero virtual network adapter, zero routing-table mutations, zero UAC prompts after service installation, and zero GPU usage while idle in the tray.

## Process Topology

```text
splitvpn-ui.exe   (unprivileged, on-demand desktop window; exits on close -> 0 MB GPU)
splitvpn-tray.exe (unprivileged, <5 MB RAM, 0 GPU, non-blocking async IPC poller)
splitvpn-ctl.exe  (unprivileged scriptable CLI for automation / Stream Deck)
        |
        |  Hardened local-only Named Pipe (\\.\pipe\splitvpn-ctl-v1)
        |  PIPE_REJECT_REMOTE_CLIENTS + FILE_FLAG_FIRST_PIPE_INSTANCE
        |  Protected SDDL DACL + Medium IL SACL + per-SID session ownership
        v
splitvpn-svc.exe  (LocalSystem Windows Service via SCM)
  - Dynamic WFP ALE Idle Guard (IPv4 + IPv6, auto-removed by OS on exit)
  - Multi-Exit WireGuard Engine (1 primary + up to 6 concurrent secondary peers)
  - WinDivert 2.2.2 (SHA-256 pinned, LoadLibraryExW System32-only DLL search)
  - Per-user DPAPI encrypted vault (%ProgramData%\splitvpn\users\<SID>\)
```

## Packet Data Path

```text
Outbound IPv4/IPv6 TCP+UDP -> WinDivertRecvEx (32-packet batch)
  -> FlowOwnerIndex (WINDIVERT_LAYER_FLOW) + (PID, CreationTime) lineage cache
  -> Decision:
       * Unselected / Paused / LAN (RFC1918, mDNS) / Bypass Domain -> WinDivertSendEx Pass (1 syscall)
       * Blocked Ad/Tracker DNS query -> instant local NXDOMAIN reply (<0.1 ms)
       * Protected App -> NAT src -> tunnel IP, TCP MSS clamp (dynamic PMTUD 1280..1420),
         per-flow Voice QoS scheduler (DSCP EF + voice apps + pure TCP ACKs preempt bulk),
         zero-alloc LSO split -> boringtun ChaCha20-Poly1305 -> optional AmneziaWG obfuscation -> UDP peer

Inbound UDP peer -> optional AmneziaWG decode -> boringtun decapsulate
  -> Reverse NAT (O(1) RFC 1624 incremental IPv4/IPv6 checksums + DNS A-record learning)
  -> WinDivertSendEx inbound batch injection on original interface
```

## Workspace Crates

- `crates/splitvpn-core`: WireGuard/AWG config parser (`Drop`-zeroized keys), fast keyed 5-tuple flow table, NAT/checksum engine, multi-exit router, dynamic PMTUD, RTT WARP scanner, local DNS ad/tracker filter, zero-copy TLS SNI parser, DPAPI vault, hardened Named Pipe IPC, Ed25519 signed update verifier, and WinDivert/WFP/SetTcpEntry FFI.
- `crates/splitvpn-svc`: Windows SCM service (`--install`, `--uninstall`, `--console`), sleep/wake & Wi-Fi/Ethernet roam recovery, idle WFP guard, per-SID DPAPI vault management.
- `crates/splitvpn-ui`: Native Windows 11 egui/eframe UI with Natural Earth 110m 3D globe, clickable server pins, live app grouping, 5-Point Split Health Check, Call Quality diagnostics, Traffic Log, and persisted Light/Dark/High-Contrast themes.
- `crates/splitvpn-tray`: Lightweight system tray indicator with distinct color+shape states and async IPC worker.
- `crates/splitvpn-ctl`: Unprivileged CLI (`status`, `connect`, `disconnect`, `mode`, `apps`, `profile`, `dns-filter`).
