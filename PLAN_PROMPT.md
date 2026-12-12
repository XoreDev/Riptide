# Planning brief: splitvpn → the best per-app split-tunnel VPN

You are the planner. Read this whole brief, then write an implementation plan
(phases, tasks, acceptance criteria, risks, measurements) that a coding agent
(Claude Code, details in section 6) will execute. Do not write the code. Be
concrete: name crates, Windows APIs, data structures, numbers to hit, and how
each claim will be verified. Where you are unsure of an API or limit, say so and
name the official doc to check.

Branch out. After the core plan, give a list of ideas that would make this the
best split-tunnel VPN ever made, including features no VPN or split-tunnel tool
has shipped before. Rank them by value ÷ effort and mark which belong in v1.

---

## 1. Product vision (from the owner)

- **Download, run, done.** No sign-up, no account, no email, no config file. The
  user installs it, adds apps, and those apps use the VPN.
- **Lives in the tray, starts with Windows.** It is a startup app. No admin
  prompt every launch.
- **Automatic on/off.** The user adds apps once. When any added app starts, the
  VPN connects by itself; when the last one closes, it goes idle. No manual
  Connect/Disconnect needed (manual override still available).
- **Per-app split tunnelling.** Only chosen apps go through the VPN; everything
  else uses the normal connection, untouched.
- **Minimum resource use, maximum speed.** Rust. RAM, CPU and GPU use as low as
  possible, but never lowered to the point where it costs throughput or latency.
  Find that line with measurements, not guesses.
- **Beautiful UI.** Sophisticated yet simple, as polished as Proton VPN's but
  clearly its own design, not a copy. Must include a **globe** showing where the
  user is connected from and to.
- It is meant to become a **startup product**, so legal, signing, install and
  update concerns matter.
- **Zero budget: no money may be spent building or running it.** Every tool,
  service, server, certificate and distribution channel in the plan must be
  free. This is a hard constraint, not a preference; see section 3a.

## 2. What exists today (working, verified)

Repo: `C:\Users\User\Desktop\Coding\splitvpn` (Rust 2024, rustc 1.93.1, Windows 11).

### Architecture
- **Tunnel:** userspace WireGuard via `boringtun 0.7.1` (`Tunn`), one UDP socket
  to the peer.
- **Capture:** WinDivert 2.2.2 (signed driver, loaded at runtime through
  `libloading`; `WinDivert.dll` + `WinDivert64.sys` sit next to the exe).
  One NETWORK-layer handle captures every outbound IPv4/IPv6 TCP/UDP packet
  except our own traffic to the peer; a second send-only handle injects.
- **Per-app decision:** on a new flow (TCP SYN or first UDP packet) the owning
  process is found with `GetExtendedTcpTable` / `GetExtendedUdpTable` and
  `QueryFullProcessImageNameW`, matched against the chosen exe paths (cached per
  PID). Decisions are kept in a flow table (TCP 2 h, closing TCP 30 s, UDP 120 s).
- **NAT:** tunnelled packets get their source rewritten to the tunnel IP,
  checksums fixed, TCP MSS clamped to MTU−40, oversized (TSO) packets
  re-segmented or IP-fragmented, then encrypted and sent. Replies are decrypted,
  matched through a reverse-NAT table, rewritten back to the LAN IP, and
  injected inbound on the original interface.
- **Leak protection:** DNS (port 53) can be forced through the tunnel to the
  VPN's DNS; IPv6 from chosen apps is dropped (v1 tunnels IPv4 only); kill
  switch: chosen apps get no network while the tunnel is down.
- **Threads:** capture, tunnel-receive, timers. Shared `Mutex<Tunn>` and
  `Mutex<Router>`.
- **GUI:** `eframe/egui 0.35` window + `tray-icon 0.28`. Closing hides to tray;
  tray menu has Show / Quit. Running-process picker (sysinfo) and exe browser.
- **Settings:** `%APPDATA%\splitvpn\settings.toml`.
- **Admin:** exe embeds a requireAdministrator manifest (WinDivert needs it), so
  every launch shows a UAC prompt today.

### Automatic VPN backend (current)
- `src/warp.rs`: on first Connect, after the user ticks "I agree to Cloudflare's
  WARP Terms", it registers an **anonymous** Cloudflare WARP device via
  `POST https://api.cloudflareclient.com/v0a5641/reg` (fresh X25519 key,
  honest User-Agent `splitvpn/0.1`). No email or sign-up for the user; the
  device credentials are saved in `%APPDATA%\splitvpn\warp-account.toml`.
- It then tests ~10 WARP ingress endpoints in parallel by sending a real DNS
  query through the tunnel and keeps the first that answers (first setup ~3 s,
  later ~20 ms). Reason: on the owner's network (UAE) Cloudflare's default
  `engage.cloudflareclient.com` / 162.159.192.x completes the handshake but
  drops all data; 188.114.96–98.x works.
- A user's own WireGuard `.conf` is still supported under "Advanced".

### Other fixes already made
- WinDivert filter language has no `!( … )`; filter is validated with
  `WinDivertHelperCompileFilter` and a test.
- Per-packet logging to the console capped the tunnel at ~2 Mbit/s; tracing
  now goes to a buffered file (`SPLITVPN_TRACE=<path>`).
- App matching survives self-updating apps: version folders are wildcarded
  (`Discord\app-1.0.9267\Discord.exe` → `discord\app-*\discord.exe`,
  `Opera GX\120.0.5543.204\opera.exe` → `opera gx\*\opera.exe`).

### Measured
- Selected app: `warp=on`, Cloudflare IP; other apps (curl, PowerShell, Python):
  home IP, `warp=off`. Live-tested with Discord selected.
- Throughput through the tunnel: ~187–199 Mbit/s down, ~122 Mbit/s up
  (direct line ~500 Mbit/s). Release exe ~14 MB.
- 37 unit tests + 1 integration test (two in-memory WireGuard peers through
  the router) pass. Diagnostic examples: `probe` (talks to a peer without
  admin), `warp_setup` (register + pick endpoint).

### Known limits
- IPv4 only through the tunnel. One peer. Needs admin (UAC every launch).
- Flows opened before Connect stay direct until they reconnect.
- DNS redirect applies to all apps' DNS (Windows resolves for everyone in one
  service), so the "DNS through VPN" option is machine-wide.
- No exit-location choice: WARP exits near the user.

## 3. Decisions the plan must make (flag these clearly)

1. **VPN backend for a commercial product.** Clarify for the owner: the user
   does NOT create a Cloudflare account today; the app silently registers an
   anonymous WARP device. But that uses Cloudflare's private, undocumented
   consumer API, which Cloudflare can change or block at any time, and the free
   WARP service is offered for personal use. That is fine for a prototype and
   **not a safe foundation for a startup**. Compare options with cost, legal
   and UX trade-offs:
   - free options first (see 3a: the budget is zero);
   - for later, with revenue only: own WireGuard servers in several countries,
     a white-label VPN provider, or Cloudflare's paid documented products;
   - keep WARP as the free default only if its terms allow it.
   Recommend one, keeping "no sign-up" UX (e.g. anonymous device tokens issued
   by our own API, like Mullvad's account-number model).
2. **Privilege model.** Split into a small **Windows service** (runs as
   SYSTEM, owns WinDivert and the tunnel, starts at boot) and an **unprivileged
   tray/UI process** talking to it over a named pipe with an ACL. Removes the
   UAC prompt, enables start-with-Windows and auto-connect. Define the IPC
   protocol and how the service is installed/updated/uninstalled.
3. **UI technology.** egui is light but limited for a polished, animated,
   Proton-class UI with a globe. Compare: egui + custom painting / wgpu,
   Slint, Tauri (WebView2 already on Windows 11), Iced, native WinUI 3 via
   windows-rs. Judge on idle RAM/CPU/GPU, startup time, animation quality,
   globe rendering, accessibility, binary size. Key requirement: **when the
   window is closed, the UI should cost ~nothing** (destroy the window and GPU
   context; tray-only process or service-only).
4. **Driver strategy.** WinDivert is signed and works, but some AVs flag it and
   it is a third-party dependency. Evaluate staying on WinDivert vs writing an
   own WFP callout driver (EV certificate + Microsoft attestation signing) for
   the long run.

## 3a. Zero-budget constraint (hard rule)

No money is spent, now or to run it. Re-check every decision above against this,
and for each one say what the free route is, what it costs us in quality or
risk, and what would change once there is revenue. Verify every "free" claim
against the provider's current official pricing and terms page, with the date
checked, because free tiers change. Points to work through:

- **VPN exits for free.** Own paid servers are out. Compare the free options and
  their terms for a product with users: Cloudflare WARP (free, but private API
  and personal-use terms), free cloud tiers that could host a WireGuard exit
  (e.g. Oracle Cloud Always Free, other providers' free tiers: check egress
  limits, whether VPN use is allowed, and whether one tenancy may serve other
  people), letting users import free WireGuard configs from VPN providers that
  offer them, and self-hosting on the user's own machine or router. Recommend a
  default that keeps "download and use, no sign-up" and stays within terms, and
  be honest where that is not possible.
- **Code signing for free.** EV certificates and paid signing services are out.
  Evaluate free routes: e.g. SignPath's free signing for open-source projects,
  Microsoft Store distribution (check the current individual developer fee and
  whether a store package can install a service plus the WinDivert driver),
  and what SmartScreen/AV reputation looks like unsigned. This also rules out an
  own WFP kernel driver (needs paid EV signing), so plan to stay on WinDivert,
  which is already signed and free.
- **Build, hosting, updates for free.** e.g. GitHub (public repo), GitHub
  Actions CI, GitHub Releases for downloads and the auto-updater, GitHub Pages
  for the website. State the limits of each.
- **Geolocation for the globe** without a paid API: e.g. a free, offline
  IP-to-country database bundled in the app (check its licence), or the exit's
  known location from the endpoint list.
- **Open source vs closed** as a consequence: several free programs (signing,
  CI minutes) need a public repo. Lay out that trade-off for the owner.

## 4. Required features for the next version

### Auto-connect on app launch
- Detect when a chosen app starts/stops with minimal cost. Candidates to
  evaluate: WinDivert **SOCKET/FLOW layers** (events carry the process ID, fire
  on connect/bind — the cheapest and also tells us the flow before the first
  packet), ETW kernel process events, WMI `Win32_ProcessStartTrace` (heavier),
  low-rate polling (fallback). Prefer an event source; no busy polling.
- When the first chosen app starts: bring the tunnel up (pre-warmed handshake
  if possible) before its first packet leaves, so nothing leaks or stalls.
- When the last one exits: idle the tunnel and **close the capture handles**
  so non-chosen traffic has zero overhead.
- Handle the "flows opened before connect" gap (e.g. reset or migrate them).

### Performance: maximum speed, minimum usage
Plan measured work on each, with a benchmark harness (iperf3 through the tunnel,
CPU % per Mbit/s, idle RAM, wake-ups per second, latency added):
- **Capture only what we need:** use the FLOW/SOCKET layer to learn chosen
  apps' flows and keep the NETWORK-layer filter narrow (or per-flow), so other
  apps' packets never leave the kernel. Today every outbound packet makes a
  user-mode round trip.
- **Batching:** `WinDivertRecvEx`/`WinDivertSendEx` batch mode, overlapped I/O
  / IOCP, bigger WinDivert queue settings; batch UDP send/receive
  (`WSASendMsg`, larger `SO_RCVBUF`/`SO_SNDBUF`, UDP segmentation offload /
  URO where Windows supports it).
- **Lock-free hot path:** remove the shared `Mutex<Tunn>` contention between
  capture and receive threads; consider per-direction state or sharding;
  preallocated buffer pools, zero copies.
- **Crypto:** confirm boringtun uses SIMD ChaCha20-Poly1305; compare with
  alternatives; parallel encryption across cores if one core is the ceiling.
- **Idle cost:** zero timers firing when idle, no repaint loops, UI process
  absent or sleeping when hidden. Targets to propose (e.g. service idle
  < 5 MB RAM and ~0% CPU; UI open < N MB).
- **Endpoint intelligence:** keep the "real data test" endpoint picker;
  re-test on network change; pick by measured latency, not first answer.
- **MTU/PMTU** discovery instead of a fixed 1280.
- **IPv6** through the tunnel.

### UI / UX
- Proton-class polish, original look. Main screen: big status, connection
  globe, the list of chosen apps with their icons (extracted from the exe), each
  showing live state (running / tunnelled / idle) and live throughput.
- **Globe:** shows the user's approximate location, the VPN exit, and an arc
  between them; idles at 0 fps when nothing changes, animates only on state
  changes and while visible. Plan how to render it cheaply (low-poly coastline
  data embedded, orthographic projection, GPU vs CPU painter) and how to get
  locations without leaking privacy (exit IP geolocation done once per
  connection; no third-party trackers).
- Add an app in one click: "running now" list with icons, drag-and-drop of an
  exe or shortcut, search.
- Honest states everywhere: connecting, connected, blocked (kill switch), idle,
  error with a plain-language fix.
- Accessibility: keyboard navigation, contrast, screen-reader labels, high-DPI.
- Built-in leak test button (shows chosen app's exit IP vs normal IP, DNS
  check).

## 5. Branch-out ideas to evaluate (add your own, rank all)

- **Per-app exit location:** different apps through different countries at the
  same time (multiple tunnels). Rare or unseen in consumer VPNs.
- **Per-app, per-domain rules:** e.g. browser goes direct except for chosen
  sites.
- **Smart profiles:** "Gaming" (game direct, voice chat via VPN), "Work",
  "Streaming"; auto-switch by which apps are running or by Wi-Fi network
  (untrusted Wi-Fi → everything through VPN).
- **Live traffic map:** each running chosen app as a dot with its own line to
  its exit on the globe.
- **Connection timeline:** what each app did and where, kept local only.
- **Latency-aware routing:** measure per-app latency direct vs tunnel and warn
  or auto-choose.
- **Network-change healing:** instant reconnect on Wi-Fi/Ethernet switch, sleep
  and resume, with no leaks.
- **Self-test on start:** verifies the endpoint passes data (the WARP lesson)
  and reports blocked networks clearly.
- **Portable mode and enterprise policy file.**

## 6. The coding agent that will execute your plan (Claude Code)

It works in Rust on Windows (PowerShell, cargo), can run tests and release
builds, run elevated live tests (the owner approves UAC), measure throughput
with curl/iperf, and keep a persistent run log and knowledge base across
sessions. Skills it has and should be told to use:

- **Process:** `brainstorming` (before feature design), `writing-plans`,
  `executing-plans`, `test-driven-development`, `systematic-debugging`,
  `verification-before-completion` (no claims without fresh evidence),
  `multi-model-validation` (second-pass review for high-risk work: driver,
  service, privilege, crypto).
- **Engineering:** `rust-fullstack`, `fullstack-engineer` (hardening,
  performance), `optimizer-mode` (measure before/after, benchmarks),
  `security-mode` (service/IPC trust boundary, secrets, update channel),
  `api-and-data` (backend/device-token API if we run our own servers),
  `devops-release` (installer, code signing, auto-update, CI), `testing-strategy`.
- **UI:** `frontend-ui` (design direction, honest states, accessibility,
  performance, visual checks), `antislop-ui` and `antislop-human` (avoid
  generic AI-looking UI; contrast, keyboard, focus, states), `antislop-copywriting`
  (plain, human UI text), `dataviz` (globe, throughput charts, sparklines),
  plus screenshot-based visual verification of the running app.
- **Research:** `source-driven-development` (cite official docs for WinDivert,
  WFP, Windows service, Cloudflare terms), web research.

Ask it to keep the existing test suite green, add tests for each new module,
and log a measured before/after number for every performance change.

## 7. What your plan should contain

1. Answer to each decision in sections 3 and 3a, with a recommendation that
   spends no money; mark anything that would need money as "later, with
   revenue".
2. Phased roadmap (e.g. Phase 1: service + tray + auto-connect; Phase 2: speed
   and idle cost; Phase 3: new UI + globe; Phase 4: own backend + exit choice;
   Phase 5: differentiating features), each with tasks, acceptance criteria and
   the measurement that proves it.
3. Resource and speed targets with the method to measure them.
4. UI concept: screens, layout, visual language, motion, globe spec, and why it
   is distinct from Proton VPN.
5. Ranked idea list (section 5 plus yours).
6. Risks (legal, AV/driver, Windows API limits, privacy) and mitigations.
