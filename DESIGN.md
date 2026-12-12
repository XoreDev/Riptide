# splitvpn: design

Per-app split tunnel for Windows. Only the apps you pick go through a WireGuard
tunnel; everything else uses the normal connection. No virtual adapter and no
route changes.

## How a packet moves

```
selected app ──► Windows stack ──► WinDivert (outbound, IPv4/IPv6 TCP+UDP)
                                         │
                       owner PID lookup (iphlpapi table, cached per flow)
                       │                                   │
                not selected                          selected
                       │                                   │
             reinject unchanged             rewrite src IP -> tunnel IP,
                                            clamp TCP MSS, fix checksums,
                                            boringtun encapsulate ──► UDP to peer

peer ──► UDP socket ──► boringtun decapsulate ──► NAT lookup
     ──► rewrite dst tunnel IP -> original local IP, fix checksums
     ──► WinDivert inject as inbound on the original interface
```

* Tunnel: `boringtun` (userspace WireGuard, Cloudflare). No `wireguard-nt` adapter.
* Capture/inject: WinDivert 2.2 (signed driver), loaded at runtime from
  `WinDivert.dll` + `WinDivert64.sys` next to the exe. Needs admin.
* Owner of a flow: `GetExtendedTcpTable` / `GetExtendedUdpTable` on the first
  packet of each flow, then cached by 5-tuple. Rules match full exe paths
  (case-insensitive).
* `AllowedIPs` from the config is respected: selected-app traffic to addresses
  outside it goes direct.

## Leak rules

* IPv6 from selected apps is dropped (v1 tunnels IPv4 only), so apps fall back
  to IPv4 instead of leaking over IPv6.
* DNS: Windows resolves names in the Dnscache service, not the app. With
  `tunnel_dns` on (default), all UDP/TCP port 53 traffic is redirected to the
  config's `DNS =` server through the tunnel. Off = DNS goes direct.
* If the tunnel is down, selected-app packets are dropped (kill-switch), never
  sent direct.

## Limits (v1)

* IPv4 only inside the tunnel.
* Flows that started before Connect stay on their old path.
* Every outbound packet passes through user space (decision + reinject), which
  costs some CPU at high throughput.
* ICMP (ping) from selected apps goes direct.

## Layout

* `src/config.rs`  WireGuard .conf parser
* `src/packet.rs`  IPv4/TCP/UDP parsing, rewrite, checksums, MSS clamp
* `src/flows.rs`   flow table / NAT state with timeouts
* `src/rules.rs`   app rules + saved settings
* `src/win/`       WinDivert FFI, PID lookup, elevation
* `src/engine.rs`  threads: capture, tunnel receive, timers
* `src/gui.rs`     eframe window + tray icon
