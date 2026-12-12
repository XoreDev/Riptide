//! Windows-only pieces: WinDivert (loaded at runtime), socket owner lookup,
//! process paths, elevation, window show/hide.

use anyhow::{bail, Context, Result};
use std::ffi::{c_void, CString};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

type Handle = *mut c_void;
const INVALID_HANDLE: Handle = -1isize as Handle;

// ---------------------------------------------------------------- WinDivert

pub const LAYER_NETWORK: u32 = 0;
pub const LAYER_FLOW: u32 = 2;
pub const LAYER_SOCKET: u32 = 3;
pub const FLAG_SNIFF: u64 = 0x0001;
pub const FLAG_RECV_ONLY: u64 = 0x0004;
pub const FLAG_SEND_ONLY: u64 = 0x0008;
const SHUTDOWN_BOTH: u32 = 0x3;

/// `WINDIVERT_ADDRESS` (80 bytes). Bitfield word: bits 0-7 layer, 8-15 event,
/// 16 sniffed, 17 outbound, 18 loopback, 19 impostor, 20 ipv6,
/// 21 ip checksum, 22 tcp checksum, 23 udp checksum.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Address {
    pub timestamp: i64,
    pub bits: u32,
    reserved2: u32,
    pub data: [u8; 64],
}

const _: () = assert!(std::mem::size_of::<Address>() == 80);

impl Default for Address {
    fn default() -> Self {
        Address { timestamp: 0, bits: 0, reserved2: 0, data: [0; 64] }
    }
}

impl Address {
    pub fn outbound(&self) -> bool {
        self.bits & (1 << 17) != 0
    }
    pub fn event(&self) -> u8 {
        ((self.bits >> 8) & 0xff) as u8
    }
    /// Process ID carried by `WINDIVERT_DATA_SOCKET` and `WINDIVERT_DATA_FLOW`
    /// (`EndpointId: u64`, `ParentEndpointId: u64`, `ProcessId: u32` at offset 16).
    pub fn socket_process_id(&self) -> u32 {
        u32::from_ne_bytes(self.data[16..20].try_into().unwrap())
    }
    pub fn if_idx(&self) -> u32 {
        u32::from_ne_bytes(self.data[0..4].try_into().unwrap())
    }
    pub fn sub_if_idx(&self) -> u32 {
        u32::from_ne_bytes(self.data[4..8].try_into().unwrap())
    }
    /// An inbound network-layer address on the given interface whose
    /// checksums we have already computed.
    pub fn inbound(if_idx: u32, sub_if_idx: u32) -> Self {
        let mut a = Address::default();
        a.bits = LAYER_NETWORK | (1 << 21) | (1 << 22) | (1 << 23);
        a.data[0..4].copy_from_slice(&if_idx.to_ne_bytes());
        a.data[4..8].copy_from_slice(&sub_if_idx.to_ne_bytes());
        a
    }
}

type OpenFn = unsafe extern "C" fn(*const i8, u32, i16, u64) -> Handle;
type RecvFn = unsafe extern "C" fn(Handle, *mut c_void, u32, *mut u32, *mut Address) -> i32;
type SendFn = unsafe extern "C" fn(Handle, *const c_void, u32, *mut u32, *const Address) -> i32;
type HandleFn = unsafe extern "C" fn(Handle) -> i32;
type ShutdownFn = unsafe extern "C" fn(Handle, u32) -> i32;
type CompileFn = unsafe extern "C" fn(*const i8, u32, *mut i8, u32, *mut *const i8, *mut u32) -> i32;

pub struct WinDivertLib {
    _lib: libloading::Library,
    open: OpenFn,
    recv: RecvFn,
    send: SendFn,
    close: HandleFn,
    shutdown: ShutdownFn,
    compile: CompileFn,
}

/// Pinned SHA-256 hashes of official WinDivert 2.2.2 x64 binaries
/// (basil00/WinDivert v2.2.2, issue #411).
pub const WINDIVERT_DLL_SHA256: &str =
    "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2";
pub const WINDIVERT_SYS_SHA256: &str =
    "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2";

const LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR: u32 = 0x0000_0100;
const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn SetDefaultDllDirectories(flags: u32) -> i32;
    fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
    fn GetFileAttributesW(name: *const u16) -> u32;
}

/// Restrict default Win32 DLL search order to `%SystemRoot%\System32` to block
/// CWD/application-dir side-loading in privileged services.
pub fn set_default_dll_directories_system32() {
    unsafe {
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
}

/// Pure-Rust FIPS 180-4 SHA-256 (lowercase hex) for binary/manifest pinning
/// with zero external crate dependencies.
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity((data.len() + 9 + 63) & !63);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for block in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(out, "{word:08x}");
    }
    out
}

/// True if `path` exists and is an NTFS reparse point (symlink / junction).
pub fn is_reparse_point(path: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    let w: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let attrs = unsafe { GetFileAttributesW(w.as_ptr()) };
    attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

/// Validate a user-supplied executable path before the privileged service
/// touches the filesystem or WFP. Rejects UNC paths, device/pipe paths,
/// relative paths, traversal (`..`), non-`.exe` targets, reparse points, and
/// (for non-admin callers) Windows OS / Defender directories.
pub fn validate_local_exe_path(path: &Path, allow_system_paths: bool) -> Result<()> {
    let raw = path.to_string_lossy();
    if raw.len() < 7 || raw.len() > 512 {
        bail!("executable path length out of bounds");
    }
    if raw.starts_with(r"\\") || raw.starts_with("//") {
        bail!("UNC and device paths are forbidden: {raw}");
    }
    let bytes = raw.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\') {
        bail!("path must be an absolute local drive path (e.g. C:\\...): {raw}");
    }
    if path.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        bail!("parent traversal ('..') is forbidden in app paths: {raw}");
    }
    let ext_ok = path.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("exe"));
    if !ext_ok {
        bail!("app rule must point to an .exe file: {raw}");
    }
    if !allow_system_paths {
        let lower = raw.replace('/', "\\").to_ascii_lowercase();
        let sys_root = std::env::var("SystemRoot")
            .unwrap_or_else(|_| r"C:\Windows".into())
            .to_ascii_lowercase();
        if lower.starts_with(&format!("{sys_root}\\"))
            || lower.contains(r"\windows defender\")
            || lower.contains(r"\microsoft\windows defender\")
        {
            bail!("standard users cannot add Windows system or security binaries: {raw}");
        }
    }
    if is_reparse_point(path) || path.parent().is_some_and(is_reparse_point) {
        bail!("reparse points / junctions are forbidden in app paths: {raw}");
    }
    Ok(())
}

impl WinDivertLib {
    /// Load `WinDivert.dll` from `dir` after verifying pinned SHA-256 hashes of
    /// both `WinDivert.dll` and `WinDivert64.sys`, using hardened
    /// `LoadLibraryExW` search flags (`LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | SYSTEM32`).
    pub fn load(dir: &Path) -> Result<Self> {
        let dll = dir.join("WinDivert.dll");
        let sys = dir.join("WinDivert64.sys");
        if !dll.exists() || !sys.exists() {
            bail!(
                "WinDivert.dll and WinDivert64.sys must be next to splitvpn.exe ({})",
                dir.display()
            );
        }
        if is_reparse_point(dir) || is_reparse_point(&dll) || is_reparse_point(&sys) {
            bail!("refusing to load WinDivert from a reparse point ({})", dir.display());
        }
        let dll_hash = sha256_hex(&std::fs::read(&dll).with_context(|| format!("read {}", dll.display()))?);
        if dll_hash != WINDIVERT_DLL_SHA256 {
            bail!("WinDivert.dll SHA-256 mismatch (got {dll_hash}, expected {WINDIVERT_DLL_SHA256})");
        }
        let sys_hash = sha256_hex(&std::fs::read(&sys).with_context(|| format!("read {}", sys.display()))?);
        if sys_hash != WINDIVERT_SYS_SHA256 {
            bail!("WinDivert64.sys SHA-256 mismatch (got {sys_hash}, expected {WINDIVERT_SYS_SHA256})");
        }
        unsafe {
            use std::os::windows::ffi::OsStrExt;
            let w: Vec<u16> = dll.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
            let hmod = LoadLibraryExW(
                w.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            );
            if hmod.is_null() {
                bail!("LoadLibraryExW({}) failed: {}", dll.display(), std::io::Error::last_os_error());
            }
            let lib = libloading::os::windows::Library::from_raw(hmod as _);
            let lib: libloading::Library = lib.into();
            let open = *lib.get::<OpenFn>(b"WinDivertOpen\0")?;
            let recv = *lib.get::<RecvFn>(b"WinDivertRecv\0")?;
            let send = *lib.get::<SendFn>(b"WinDivertSend\0")?;
            let close = *lib.get::<HandleFn>(b"WinDivertClose\0")?;
            let shutdown = *lib.get::<ShutdownFn>(b"WinDivertShutdown\0")?;
            let compile = *lib.get::<CompileFn>(b"WinDivertHelperCompileFilter\0")?;
            Ok(WinDivertLib { _lib: lib, open, recv, send, close, shutdown, compile })
        }
    }

    /// Check a network-layer filter without the driver; errors name the problem and position.
    pub fn check_filter(&self, filter: &str) -> Result<()> {
        self.check_filter_layer(filter, LAYER_NETWORK)
    }

    /// Check a filter for any WinDivert layer (`LAYER_NETWORK`, `LAYER_FLOW`, `LAYER_SOCKET`).
    pub fn check_filter_layer(&self, filter: &str, layer: u32) -> Result<()> {
        let f = CString::new(filter)?;
        let mut err: *const i8 = std::ptr::null();
        let mut pos = 0u32;
        let ok = unsafe { (self.compile)(f.as_ptr(), layer, std::ptr::null_mut(), 0, &mut err, &mut pos) };
        if ok == 0 {
            let msg = if err.is_null() { "unknown".into() } else { unsafe { std::ffi::CStr::from_ptr(err) }.to_string_lossy().into_owned() };
            bail!("bad WinDivert filter (layer {layer}) at position {pos}: {msg}\n  {filter}");
        }
        Ok(())
    }
}

pub struct Divert {
    lib: std::sync::Arc<WinDivertLib>,
    h: Handle,
}

// WinDivert handles may be used from several threads.
unsafe impl Send for Divert {}
unsafe impl Sync for Divert {}

impl Divert {
    pub fn open(lib: std::sync::Arc<WinDivertLib>, filter: &str, priority: i16, flags: u64) -> Result<Self> {
        Self::open_layer(lib, filter, LAYER_NETWORK, priority, flags)
    }

    pub fn open_layer(lib: std::sync::Arc<WinDivertLib>, filter: &str, layer: u32, priority: i16, flags: u64) -> Result<Self> {
        let f = CString::new(filter)?;
        let h = unsafe { (lib.open)(f.as_ptr(), layer, priority, flags) };
        if h == INVALID_HANDLE || h.is_null() {
            let err = std::io::Error::last_os_error();
            let hint = match err.raw_os_error() {
                Some(5) => " (run as administrator)",
                Some(87) => " (bad filter)",
                Some(577) => " (driver signature rejected)",
                Some(1275) => " (driver blocked; is another WinDivert version loaded?)",
                _ => "",
            };
            bail!("WinDivertOpen failed: {err}{hint}");
        }
        Ok(Divert { lib, h })
    }

    pub fn recv(&self, buf: &mut [u8], addr: &mut Address) -> std::io::Result<usize> {
        let mut n = 0u32;
        let ok = unsafe { (self.lib.recv)(self.h, buf.as_mut_ptr().cast(), buf.len() as u32, &mut n, addr) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(n as usize)
    }

    pub fn send(&self, pkt: &[u8], addr: &Address) -> std::io::Result<()> {
        let mut n = 0u32;
        let ok = unsafe { (self.lib.send)(self.h, pkt.as_ptr().cast(), pkt.len() as u32, &mut n, addr) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Wake a blocked `recv` so its thread can exit.
    pub fn shutdown(&self) {
        unsafe { (self.lib.shutdown)(self.h, SHUTDOWN_BOTH) };
    }
}

impl Drop for Divert {
    fn drop(&mut self) {
        unsafe { (self.lib.close)(self.h) };
    }
}

// ---------------------------------------------------------- socket owners

const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
const TCP_TABLE_OWNER_PID_ALL: i32 = 5;
const UDP_TABLE_OWNER_PID: i32 = 1;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetExtendedTcpTable(t: *mut c_void, size: *mut u32, order: i32, af: u32, class: i32, reserved: u32) -> u32;
    fn GetExtendedUdpTable(t: *mut c_void, size: *mut u32, order: i32, af: u32, class: i32, reserved: u32) -> u32;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Proto {
    Tcp,
    Udp,
}

/// Reads the OS socket tables. Keeps one buffer to avoid reallocating.
#[derive(Default)]
pub struct OwnerTable {
    buf: Vec<u32>,
}

fn port(dw: u32) -> u16 {
    u16::from_be(dw as u16)
}

impl OwnerTable {
    fn fetch(&mut self, proto: Proto, af: u32) -> Option<&[u32]> {
        for _ in 0..4 {
            let mut size = (self.buf.len() * 4) as u32;
            let ptr = self.buf.as_mut_ptr().cast();
            let rc = unsafe {
                match proto {
                    Proto::Tcp => GetExtendedTcpTable(ptr, &mut size, 0, af, TCP_TABLE_OWNER_PID_ALL, 0),
                    Proto::Udp => GetExtendedUdpTable(ptr, &mut size, 0, af, UDP_TABLE_OWNER_PID, 0),
                }
            };
            if rc == 0 {
                return Some(&self.buf[..]);
            }
            if rc != ERROR_INSUFFICIENT_BUFFER {
                return None;
            }
            self.buf.resize((size as usize).div_ceil(4) + 256, 0);
        }
        None
    }

    /// PID owning an IPv4 socket. For TCP the remote end must match too.
    pub fn pid_v4(&mut self, proto: Proto, local: (Ipv4Addr, u16), remote: (Ipv4Addr, u16)) -> Option<u32> {
        let t = self.fetch(proto, AF_INET)?;
        let n = *t.first()? as usize;
        // Row layouts in u32 words. TCP: state, laddr, lport, raddr, rport, pid. UDP: laddr, lport, pid.
        let (width, rows) = match proto {
            Proto::Tcp => (6, &t[1..]),
            Proto::Udp => (3, &t[1..]),
        };
        let mut wildcard = None;
        for r in rows.chunks_exact(width).take(n) {
            match proto {
                Proto::Tcp => {
                    if port(r[2]) == local.1
                        && port(r[4]) == remote.1
                        && Ipv4Addr::from(u32::from_be(r[3])) == remote.0
                    {
                        return Some(r[5]);
                    }
                }
                Proto::Udp => {
                    if port(r[1]) == local.1 {
                        let addr = Ipv4Addr::from(u32::from_be(r[0]));
                        if addr == local.0 {
                            return Some(r[2]);
                        }
                        if addr.is_unspecified() {
                            wildcard = Some(r[2]);
                        }
                    }
                }
            }
        }
        wildcard
    }

    /// PID owning an IPv6 socket bound to `local_port` (any address).
    pub fn pid_v6(&mut self, proto: Proto, local_port: u16) -> Option<u32> {
        let t = self.fetch(proto, AF_INET6)?;
        let n = *t.first()? as usize;
        // TCP6: laddr[4], scope, lport, raddr[4], rscope, rport, state, pid = 14 words.
        // UDP6: laddr[4], scope, lport, pid = 7 words.
        let (width, port_at, pid_at) = match proto {
            Proto::Tcp => (14, 5, 13),
            Proto::Udp => (7, 5, 6),
        };
        t[1..]
            .chunks_exact(width)
            .take(n)
            .find(|r| port(r[port_at]) == local_port)
            .map(|r| r[pid_at])
    }
}

// ------------------------------------------------------------- processes

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
    fn QueryFullProcessImageNameW(h: Handle, flags: u32, buf: *mut u16, size: *mut u32) -> i32;
    fn CloseHandle(h: Handle) -> i32;
}

pub fn process_path(pid: u32) -> Option<PathBuf> {
    if pid == 0 || pid == 4 {
        return None;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(h);
        if ok == 0 {
            return None;
        }
        use std::os::windows::ffi::OsStringExt;
        Some(PathBuf::from(std::ffi::OsString::from_wide(&buf[..len as usize])))
    }
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn IsUserAnAdmin() -> i32;
}

pub fn is_elevated() -> bool {
    unsafe { IsUserAnAdmin() != 0 }
}

// ---------------------------------------------------------------- windows

const SW_HIDE: i32 = 0;
const SW_SHOW: i32 = 5;
const SW_RESTORE: i32 = 9;

#[link(name = "user32")]
unsafe extern "system" {
    fn ShowWindow(hwnd: isize, cmd: i32) -> i32;
    fn SetForegroundWindow(hwnd: isize) -> i32;
}

pub fn show_window(hwnd: isize) {
    unsafe {
        ShowWindow(hwnd, SW_SHOW);
        ShowWindow(hwnd, SW_RESTORE);
        SetForegroundWindow(hwnd);
    }
}

pub fn hide_window(hwnd: isize) {
    unsafe {
        ShowWindow(hwnd, SW_HIDE);
    }
}

// --------------------------------------------------- WFP ALE idle blocker

/// User-mode Windows Filtering Platform (WFP) per-app outbound blocker using a
/// **dynamic** BFE session (`FWPM_SESSION_FLAG_DYNAMIC`), so every filter is
/// automatically removed by the OS if this process exits or crashes.
pub mod wfp {
    use anyhow::{bail, Result};
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    const RPC_C_AUTHN_WINNT: u32 = 10;
    const FWPM_SESSION_FLAG_DYNAMIC: u32 = 0x0000_0001;
    const FWP_EMPTY: u32 = 0;
    const FWP_BYTE_BLOB_TYPE: u32 = 12;
    const FWP_MATCH_EQUAL: u32 = 0;
    const FWP_ACTION_BLOCK: u32 = 0x0000_1001; // 0x1 | FWP_ACTION_FLAG_TERMINATING (0x1000)

    #[repr(C)]
    #[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
    pub struct Guid {
        pub data1: u32,
        pub data2: u16,
        pub data3: u16,
        pub data4: [u8; 8],
    }

    pub const LAYER_ALE_AUTH_CONNECT_V4: Guid = Guid {
        data1: 0xc38d57d1,
        data2: 0x05a7,
        data3: 0x4c33,
        data4: [0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82],
    };

    pub const LAYER_ALE_AUTH_CONNECT_V6: Guid = Guid {
        data1: 0x4a72393b,
        data2: 0x319f,
        data3: 0x44bc,
        data4: [0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4],
    };

    pub const CONDITION_ALE_APP_ID: Guid = Guid {
        data1: 0xd78e1e87,
        data2: 0x8644,
        data3: 0x4ea5,
        data4: [0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71],
    };

    #[repr(C)]
    struct FwpByteBlob {
        size: u32,
        data: *mut u8,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct FwpValue0 {
        r#type: u32,
        val: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct FwpConditionValue0 {
        r#type: u32,
        val: *mut c_void,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct FwpmDisplayData0 {
        name: *mut u16,
        description: *mut u16,
    }

    #[repr(C)]
    struct FwpmSession0 {
        session_key: Guid,
        display_data: FwpmDisplayData0,
        flags: u32,
        txn_wait_timeout_ms: u32,
        process_id: u32,
        sid: *mut c_void,
        username: *mut u16,
        kernel_mode: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct FwpmAction0 {
        r#type: u32,
        filter_type: Guid,
    }

    #[repr(C)]
    struct FwpmFilterCondition0 {
        field_key: Guid,
        match_type: u32,
        condition_value: FwpConditionValue0,
    }

    #[repr(C, align(8))]
    #[derive(Clone, Copy, Default)]
    struct FwpmFilterContext([u64; 2]);

    #[repr(C)]
    struct FwpmFilter0 {
        filter_key: Guid,
        display_data: FwpmDisplayData0,
        flags: u32,
        provider_key: *mut Guid,
        provider_data: FwpByteBlob,
        layer_key: Guid,
        sub_layer_key: Guid,
        weight: FwpValue0,
        num_filter_conditions: u32,
        filter_condition: *mut FwpmFilterCondition0,
        action: FwpmAction0,
        context: FwpmFilterContext, // C union { UINT64 rawContext; GUID providerContextKey; } (8-byte aligned @ offset 152)
        reserved: *mut Guid,
        filter_id: u64,
        effective_weight: FwpValue0,
    }

    // Verify exact Windows x64 ABI struct sizes and offsets against SDK 10.0.26100.0.
    const _: () = assert!(std::mem::size_of::<Guid>() == 16);
    const _: () = assert!(std::mem::size_of::<FwpByteBlob>() == 16);
    const _: () = assert!(std::mem::size_of::<FwpValue0>() == 16);
    const _: () = assert!(std::mem::size_of::<FwpConditionValue0>() == 16);
    const _: () = assert!(std::mem::size_of::<FwpmAction0>() == 20);
    const _: () = assert!(std::mem::size_of::<FwpmFilterCondition0>() == 40);
    const _: () = assert!(std::mem::offset_of!(FwpmFilter0, context) == 152);
    const _: () = assert!(std::mem::size_of::<FwpmFilter0>() == 200);

    #[link(name = "fwpuclnt")]
    unsafe extern "system" {
        fn FwpmEngineOpen0(
            server_name: *const u16,
            authn_service: u32,
            auth_identity: *const c_void,
            session: *const FwpmSession0,
            engine_handle: *mut *mut c_void,
        ) -> u32;
        fn FwpmEngineClose0(engine_handle: *mut c_void) -> u32;
        fn FwpmTransactionBegin0(engine_handle: *mut c_void, flags: u32) -> u32;
        fn FwpmTransactionCommit0(engine_handle: *mut c_void) -> u32;
        fn FwpmTransactionAbort0(engine_handle: *mut c_void) -> u32;
        fn FwpmFilterAdd0(
            engine_handle: *mut c_void,
            filter: *const FwpmFilter0,
            sd: *const c_void,
            id: *mut u64,
        ) -> u32;
        fn FwpmFilterDeleteById0(engine_handle: *mut c_void, id: u64) -> u32;
        fn FwpmGetAppIdFromFileName0(file_name: *const u16, app_id: *mut *mut FwpByteBlob) -> u32;
        fn FwpmFreeMemory0(p: *mut *mut c_void);
    }

    fn wide_z(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn wide_path(p: &Path) -> Vec<u16> {
        p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
    }

    /// Resolve a file path to its WFP NT-device AppId byte blob (works without admin).
    pub fn app_id_bytes(path: &Path) -> Result<Vec<u8>> {
        let w = wide_path(path);
        let mut blob: *mut FwpByteBlob = std::ptr::null_mut();
        let rc = unsafe { FwpmGetAppIdFromFileName0(w.as_ptr(), &mut blob) };
        if rc != 0 || blob.is_null() {
            bail!("FwpmGetAppIdFromFileName0({}) failed: error {rc:#x}", path.display());
        }
        let bytes = unsafe {
            let b = &*blob;
            let slice = std::slice::from_raw_parts(b.data, b.size as usize);
            let v = slice.to_vec();
            let mut ptr = blob as *mut c_void;
            FwpmFreeMemory0(&mut ptr);
            v
        };
        Ok(bytes)
    }

    pub struct WfpAppBlocker {
        engine: *mut c_void,
        filter_ids: Vec<u64>,
    }

    unsafe impl Send for WfpAppBlocker {}

    impl WfpAppBlocker {
        pub fn open() -> Result<Self> {
            let mut name = wide_z("SplitVPN Idle Guard");
            let mut desc = wide_z("Dynamic WFP ALE block filters for selected apps while SplitVPN is idle");
            let session = FwpmSession0 {
                session_key: Guid::default(),
                display_data: FwpmDisplayData0 { name: name.as_mut_ptr(), description: desc.as_mut_ptr() },
                flags: FWPM_SESSION_FLAG_DYNAMIC,
                txn_wait_timeout_ms: 5000,
                process_id: 0,
                sid: std::ptr::null_mut(),
                username: std::ptr::null_mut(),
                kernel_mode: 0,
            };
            let mut engine: *mut c_void = std::ptr::null_mut();
            let rc = unsafe { FwpmEngineOpen0(std::ptr::null(), RPC_C_AUTHN_WINNT, std::ptr::null(), &session, &mut engine) };
            if rc != 0 || engine.is_null() {
                bail!("FwpmEngineOpen0 failed: error {rc:#x}");
            }
            Ok(Self { engine, filter_ids: Vec::new() })
        }

        /// Atomically add IPv4 + IPv6 ALE connect block filters for `app_path`.
        pub fn block_app(&mut self, app_path: &Path) -> Result<()> {
            let mut app_bytes = app_id_bytes(app_path)?;
            let mut blob = FwpByteBlob { size: app_bytes.len() as u32, data: app_bytes.as_mut_ptr() };
            let mut cond = FwpmFilterCondition0 {
                field_key: CONDITION_ALE_APP_ID,
                match_type: FWP_MATCH_EQUAL,
                condition_value: FwpConditionValue0 { r#type: FWP_BYTE_BLOB_TYPE, val: (&mut blob as *mut FwpByteBlob).cast() },
            };
            let mut name = wide_z("SplitVPN Idle App Block");
            let mut desc = wide_z("Blocks outbound connects for selected app while tunnel wakes");

            let rc = unsafe { FwpmTransactionBegin0(self.engine, 0) };
            if rc != 0 {
                bail!("FwpmTransactionBegin0 failed: error {rc:#x}");
            }
            let mut added = Vec::with_capacity(2);
            for layer in [LAYER_ALE_AUTH_CONNECT_V4, LAYER_ALE_AUTH_CONNECT_V6] {
                let filter = FwpmFilter0 {
                    filter_key: Guid::default(),
                    display_data: FwpmDisplayData0 { name: name.as_mut_ptr(), description: desc.as_mut_ptr() },
                    flags: 0,
                    provider_key: std::ptr::null_mut(),
                    provider_data: FwpByteBlob { size: 0, data: std::ptr::null_mut() },
                    layer_key: layer,
                    sub_layer_key: Guid::default(),
                    weight: FwpValue0 { r#type: FWP_EMPTY, val: 0 },
                    num_filter_conditions: 1,
                    filter_condition: &mut cond,
                    action: FwpmAction0 { r#type: FWP_ACTION_BLOCK, filter_type: Guid::default() },
                    context: FwpmFilterContext::default(),
                    reserved: std::ptr::null_mut(),
                    filter_id: 0,
                    effective_weight: FwpValue0 { r#type: FWP_EMPTY, val: 0 },
                };
                let mut id = 0u64;
                let rc = unsafe { FwpmFilterAdd0(self.engine, &filter, std::ptr::null(), &mut id) };
                if rc != 0 {
                    unsafe { FwpmTransactionAbort0(self.engine) };
                    bail!("FwpmFilterAdd0 failed: error {rc:#x}");
                }
                added.push(id);
            }
            let rc = unsafe { FwpmTransactionCommit0(self.engine) };
            if rc != 0 {
                unsafe { FwpmTransactionAbort0(self.engine) };
                bail!("FwpmTransactionCommit0 failed: error {rc:#x}");
            }
            self.filter_ids.extend(added);
            Ok(())
        }

        /// Atomically remove all installed filters in this session.
        /// Keeps `filter_ids` intact if transaction commit fails (M-1 fix).
        pub fn clear(&mut self) -> Result<()> {
            if self.filter_ids.is_empty() {
                return Ok(());
            }
            let rc = unsafe { FwpmTransactionBegin0(self.engine, 0) };
            if rc != 0 {
                bail!("FwpmTransactionBegin0 (clear) failed: error {rc:#x}");
            }
            for &id in &self.filter_ids {
                let _ = unsafe { FwpmFilterDeleteById0(self.engine, id) };
            }
            let rc = unsafe { FwpmTransactionCommit0(self.engine) };
            if rc != 0 {
                unsafe { FwpmTransactionAbort0(self.engine) };
                bail!("FwpmTransactionCommit0 (clear) failed: error {rc:#x}");
            }
            self.filter_ids.clear();
            Ok(())
        }
    }

    impl Drop for WfpAppBlocker {
        fn drop(&mut self) {
            let _ = self.clear();
            unsafe { FwpmEngineClose0(self.engine) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream, UdpSocket};

    #[test]
    fn finds_own_tcp_and_udp_sockets() {
        let me = std::process::id();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let s = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (la, ra) = (s.local_addr().unwrap(), s.peer_addr().unwrap());
        let v4 = |a: std::net::SocketAddr| match a.ip() {
            std::net::IpAddr::V4(ip) => (ip, a.port()),
            _ => unreachable!(),
        };
        let mut t = OwnerTable::default();
        assert_eq!(t.pid_v4(Proto::Tcp, v4(la), v4(ra)), Some(me));

        let u = UdpSocket::bind("0.0.0.0:0").unwrap();
        let up = u.local_addr().unwrap().port();
        assert_eq!(t.pid_v4(Proto::Udp, (Ipv4Addr::new(192, 168, 9, 9), up), (Ipv4Addr::LOCALHOST, 1)), Some(me));

        let u6 = UdpSocket::bind("[::1]:0").unwrap();
        assert_eq!(t.pid_v6(Proto::Udp, u6.local_addr().unwrap().port()), Some(me));
    }

    #[test]
    fn own_process_path() {
        let p = process_path(std::process::id()).unwrap();
        assert_eq!(p.extension().unwrap().to_ascii_lowercase(), "exe");
    }

    #[test]
    fn missing_windivert_is_a_clear_error() {
        let err = WinDivertLib::load(Path::new(r"C:\definitely\not\here")).err().unwrap();
        assert!(err.to_string().contains("WinDivert64.sys"));
    }

    #[test]
    fn wfp_app_id_resolves_current_exe_without_admin() {
        let exe = std::env::current_exe().unwrap();
        let bytes = wfp::app_id_bytes(&exe).expect("FwpmGetAppIdFromFileName0 on own exe");
        assert!(bytes.len() > 16, "NT device path blob should be non-empty");
    }

    #[test]
    fn socket_layer_filter_compiles() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let dir = [manifest.join("target").join("debug"), manifest.join("..").join("..").join("target").join("debug")]
            .into_iter()
            .find(|d| d.join("WinDivert.dll").exists())
            .unwrap_or_else(|| manifest.join("target").join("debug"));
        let Ok(lib) = WinDivertLib::load(&dir) else {
            return;
        };
        lib.check_filter_layer("event == CONNECT or event == BIND", LAYER_SOCKET).unwrap();
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(sha256_hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn validate_local_exe_path_blocks_unc_pipes_traversal_and_system_bins() {
        assert!(validate_local_exe_path(Path::new(r"\\attacker\share\evil.exe"), false).is_err());
        assert!(validate_local_exe_path(Path::new(r"\\.\pipe\evil.exe"), false).is_err());
        assert!(validate_local_exe_path(Path::new(r"C:\Apps\..\Windows\cmd.exe"), false).is_err());
        assert!(validate_local_exe_path(Path::new(r"C:\Apps\readme.txt"), false).is_err());
        assert!(validate_local_exe_path(Path::new(r"C:\Windows\System32\svchost.exe"), false).is_err());
        assert!(validate_local_exe_path(Path::new(r"C:\Windows\System32\svchost.exe"), true).is_ok());
        assert!(validate_local_exe_path(Path::new(r"C:\Program Files\Mozilla Firefox\firefox.exe"), false).is_ok());
    }
}
