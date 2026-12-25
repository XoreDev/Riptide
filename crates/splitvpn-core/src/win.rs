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
pub const EVENT_FLOW_ESTABLISHED: u8 = 1;
pub const EVENT_FLOW_DELETED: u8 = 2;
pub const PARAM_QUEUE_LENGTH: u32 = 0;
pub const PARAM_QUEUE_TIME: u32 = 1;
pub const PARAM_QUEUE_SIZE: u32 = 2;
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
    /// Parse `WINDIVERT_DATA_FLOW` metadata from `WINDIVERT_LAYER_FLOW` events
    /// (verified against `basil00/WinDivert` v2.2.2 `include/windivert.h`).
    pub fn flow_info(&self) -> FlowInfo {
        let read_v4 = |slice: &[u8]| -> Option<Ipv4Addr> {
            let w0 = u32::from_ne_bytes(slice[0..4].try_into().unwrap());
            let w1 = u32::from_ne_bytes(slice[4..8].try_into().unwrap());
            let w2 = u32::from_ne_bytes(slice[8..12].try_into().unwrap());
            let w3 = u32::from_ne_bytes(slice[12..16].try_into().unwrap());
            if w3 == 0 && w2 == 0 && w1 == 0x0000_FFFF {
                Some(Ipv4Addr::from(w0))
            } else {
                None
            }
        };
        FlowInfo {
            event: self.event(),
            outbound: self.outbound(),
            pid: self.socket_process_id(),
            local_v4: read_v4(&self.data[20..36]),
            remote_v4: read_v4(&self.data[36..52]),
            local_port: u16::from_ne_bytes(self.data[52..54].try_into().unwrap()),
            remote_port: u16::from_ne_bytes(self.data[54..56].try_into().unwrap()),
            protocol: self.data[56],
        }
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowInfo {
    pub event: u8,
    pub outbound: bool,
    pub pid: u32,
    pub local_v4: Option<Ipv4Addr>,
    pub remote_v4: Option<Ipv4Addr>,
    pub local_port: u16,
    pub remote_port: u16,
    pub protocol: u8,
}

type OpenFn = unsafe extern "C" fn(*const i8, u32, i16, u64) -> Handle;
type RecvFn = unsafe extern "C" fn(Handle, *mut c_void, u32, *mut u32, *mut Address) -> i32;
type RecvExFn = unsafe extern "C" fn(Handle, *mut c_void, u32, *mut u32, u64, *mut Address, *mut u32, *mut c_void) -> i32;
type SendFn = unsafe extern "C" fn(Handle, *const c_void, u32, *mut u32, *const Address) -> i32;
type SendExFn = unsafe extern "C" fn(Handle, *const c_void, u32, *mut u32, u64, *const Address, u32, *mut c_void) -> i32;
type SetParamFn = unsafe extern "C" fn(Handle, u32, u64) -> i32;
type HandleFn = unsafe extern "C" fn(Handle) -> i32;
type ShutdownFn = unsafe extern "C" fn(Handle, u32) -> i32;
type CompileFn = unsafe extern "C" fn(*const i8, u32, *mut i8, u32, *mut *const i8, *mut u32) -> i32;

pub struct WinDivertLib {
    _lib: libloading::Library,
    open: OpenFn,
    recv: RecvFn,
    recv_ex: RecvExFn,
    send: SendFn,
    send_ex: SendExFn,
    set_param: SetParamFn,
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

/// Fail-closed ancestor walk: returns `Err` if `path` or ANY existing ancestor
/// directory is an NTFS reparse point / junction or cannot be queried.
pub fn reject_reparse_ancestors(path: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_PATH_NOT_FOUND: i32 = 3;
    for anc in path.ancestors() {
        if anc.as_os_str().is_empty() {
            continue;
        }
        // Skip bare drive roots like `C:\`
        if anc.parent().is_none() {
            continue;
        }
        let w: Vec<u16> = anc.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        let attrs = unsafe { GetFileAttributesW(w.as_ptr()) };
        if attrs == INVALID_FILE_ATTRIBUTES {
            let err = std::io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND)) {
                continue;
            }
            bail!("failed to verify attributes for {} ({err})", anc.display());
        }
        if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            bail!("refusing reparse point / junction in path: {}", anc.display());
        }
    }
    Ok(())
}

#[repr(C)]
struct ByHandleFileInformation {
    file_attributes: u32,
    creation_time: [u32; 2],
    last_access_time: [u32; 2],
    last_write_time: [u32; 2],
    volume_serial_number: u32,
    file_size_high: u32,
    file_size_low: u32,
    number_of_links: u32,
    file_index_high: u32,
    file_index_low: u32,
}

const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetFileInformationByHandle(h: Handle, info: *mut ByHandleFileInformation) -> i32;
    fn MoveFileExW(existing: *const u16, new: *const u16, flags: u32) -> i32;
}

/// Verify an already-open file handle is a regular file, NOT a reparse point,
/// and has `nNumberOfLinks == 1` (rejecting NTFS hardlinks). Returns its size.
pub fn verify_single_link_regular_file(file: &std::fs::File) -> Result<u64> {
    use std::os::windows::io::AsRawHandle;
    let mut info: ByHandleFileInformation = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as Handle, &mut info) };
    if ok == 0 {
        bail!("GetFileInformationByHandle failed: {}", std::io::Error::last_os_error());
    }
    if (info.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        bail!("refusing reparse point file handle");
    }
    if (info.file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        bail!("expected regular file, got directory");
    }
    if info.number_of_links != 1 {
        bail!("refusing hard-linked file (nNumberOfLinks = {})", info.number_of_links);
    }
    Ok(((info.file_size_high as u64) << 32) | (info.file_size_low as u64))
}

/// Atomically replace `dst` with `tmp` using `MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH)`.
pub fn atomic_replace_file(tmp: &Path, dst: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    let src_w: Vec<u16> = tmp.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let ok = unsafe {
        MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)
    };
    if ok == 0 {
        bail!("MoveFileExW failed: {}", std::io::Error::last_os_error());
    }
    Ok(())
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
            let recv_ex = *lib.get::<RecvExFn>(b"WinDivertRecvEx\0")?;
            let send = *lib.get::<SendFn>(b"WinDivertSend\0")?;
            let send_ex = *lib.get::<SendExFn>(b"WinDivertSendEx\0")?;
            let set_param = *lib.get::<SetParamFn>(b"WinDivertSetParam\0")?;
            let close = *lib.get::<HandleFn>(b"WinDivertClose\0")?;
            let shutdown = *lib.get::<ShutdownFn>(b"WinDivertShutdown\0")?;
            let compile = *lib.get::<CompileFn>(b"WinDivertHelperCompileFilter\0")?;
            Ok(WinDivertLib { _lib: lib, open, recv, recv_ex, send, send_ex, set_param, close, shutdown, compile })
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

    /// Receive up to `addrs.len()` packets/events in one kernel transition (`WinDivertRecvEx`, S3).
    /// Returns `(bytes_received, addr_count)`.
    pub fn recv_ex(&self, buf: &mut [u8], addrs: &mut [Address]) -> std::io::Result<(usize, usize)> {
        let mut recv_len = 0u32;
        let mut addr_len = (addrs.len() * std::mem::size_of::<Address>()) as u32;
        let ok = unsafe {
            (self.lib.recv_ex)(
                self.h,
                if buf.is_empty() { std::ptr::null_mut() } else { buf.as_mut_ptr().cast() },
                buf.len() as u32,
                &mut recv_len,
                0,
                addrs.as_mut_ptr(),
                &mut addr_len,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let count = (addr_len as usize) / std::mem::size_of::<Address>();
        Ok((recv_len as usize, count.min(addrs.len())))
    }

    pub fn send(&self, pkt: &[u8], addr: &Address) -> std::io::Result<()> {
        let mut n = 0u32;
        let ok = unsafe { (self.lib.send)(self.h, pkt.as_ptr().cast(), pkt.len() as u32, &mut n, addr) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Reinject a contiguous batch of packets in a single kernel transition (`WinDivertSendEx`, S3).
    pub fn send_ex(&self, pkt_buf: &[u8], addrs: &[Address]) -> std::io::Result<usize> {
        if addrs.is_empty() || pkt_buf.is_empty() {
            return Ok(0);
        }
        let mut sent = 0u32;
        let addr_len = (addrs.len() * std::mem::size_of::<Address>()) as u32;
        let ok = unsafe {
            (self.lib.send_ex)(
                self.h,
                pkt_buf.as_ptr().cast(),
                pkt_buf.len() as u32,
                &mut sent,
                0,
                addrs.as_ptr(),
                addr_len,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(sent as usize)
    }

    /// Tune kernel queue length/time/size parameters (`WinDivertSetParam`, S3).
    pub fn set_param(&self, param: u32, value: u64) -> std::io::Result<()> {
        let ok = unsafe { (self.lib.set_param)(self.h, param, value) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Wake a blocked `recv` / `recv_ex` so its thread can exit.
    pub fn shutdown(&self) {
        unsafe { (self.lib.shutdown)(self.h, SHUTDOWN_BOTH) };
    }
}

/// Partition a concatenated packet buffer produced by `WinDivertRecvEx` into
/// `(start, end)` slices matching `addrs[..expected_count]`.
pub fn split_batch_packets(buf: &[u8], expected_count: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::with_capacity(expected_count);
    let mut off = 0usize;
    while off < buf.len() && out.len() < expected_count {
        let ver = buf[off] >> 4;
        let pkt_len = match ver {
            4 if off + 4 <= buf.len() => u16::from_be_bytes([buf[off + 2], buf[off + 3]]) as usize,
            6 if off + 6 <= buf.len() => 40 + u16::from_be_bytes([buf[off + 4], buf[off + 5]]) as usize,
            _ => break,
        };
        if pkt_len == 0 || off + pkt_len > buf.len() {
            break;
        }
        out.push((off, off + pkt_len));
        off += pkt_len;
    }
    out
}

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn setsockopt(s: usize, level: i32, optname: i32, optval: *const i8, optlen: i32) -> i32;
    fn WSAIoctl(
        s: usize,
        dw_io_control_code: u32,
        lpv_in_buffer: *const c_void,
        cb_in_buffer: u32,
        lpv_out_buffer: *mut c_void,
        cb_out_buffer: u32,
        lpcb_bytes_returned: *mut u32,
        lp_overlapped: *mut c_void,
        lp_completion_routine: *mut c_void,
    ) -> i32;
}

/// Disable Windows `WSAECONNRESET` errors caused by ICMP Port Unreachable on
/// UDP sockets (`SIO_UDP_CONNRESET = false`), preventing spurious recv resets.
pub fn disable_udp_connreset(sock: &std::net::UdpSocket) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    const SIO_UDP_CONNRESET: u32 = 0x9800_000C;
    let raw = sock.as_raw_socket() as usize;
    let flag: i32 = 0;
    let mut bytes_returned: u32 = 0;
    let rc = unsafe {
        WSAIoctl(
            raw,
            SIO_UDP_CONNRESET,
            (&flag as *const i32).cast(),
            std::mem::size_of::<i32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Raise Windows UDP socket `SO_RCVBUF` and `SO_SNDBUF` to reduce packet drops
/// during high-throughput WireGuard bursts (S3).
pub fn tune_udp_socket_buffers(sock: &std::net::UdpSocket, bytes: i32) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    const SOL_SOCKET: i32 = 0xFFFF;
    const SO_SNDBUF: i32 = 0x1001;
    const SO_RCVBUF: i32 = 0x1002;
    let raw = sock.as_raw_socket() as usize;
    let val = bytes.to_ne_bytes();
    unsafe {
        if setsockopt(raw, SOL_SOCKET, SO_RCVBUF, val.as_ptr().cast(), 4) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if setsockopt(raw, SOL_SOCKET, SO_SNDBUF, val.as_ptr().cast(), 4) != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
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

#[repr(C)]
struct MibTcpRow {
    state: u32,
    local_addr: u32,
    local_port: u32,
    remote_addr: u32,
    remote_port: u32,
}

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetExtendedTcpTable(t: *mut c_void, size: *mut u32, order: i32, af: u32, class: i32, reserved: u32) -> u32;
    fn GetExtendedUdpTable(t: *mut c_void, size: *mut u32, order: i32, af: u32, class: i32, reserved: u32) -> u32;
    fn SetTcpEntry(row: *const MibTcpRow) -> u32;
}

/// Gracefully reset established public IPv4 TCP sockets owned by `pids` via
/// `SetTcpEntry(MIB_TCP_STATE_DELETE_TCB)` so already-open apps (Chrome,
/// Discord, Spotify) immediately migrate into/out of the VPN without restarting.
/// Never touches loopback (`127.0.0.0/8`) or RFC1918 LAN sockets.
pub fn reset_tcp_connections_for_pids(pids: &[u32]) -> usize {
    if pids.is_empty() {
        return 0;
    }
    const MIB_TCP_STATE_ESTAB: u32 = 5;
    const MIB_TCP_STATE_DELETE_TCB: u32 = 12;
    let mut table = OwnerTable::default();
    let Some(t) = table.fetch(Proto::Tcp, AF_INET) else {
        return 0;
    };
    let n = *t.first().unwrap_or(&0) as usize;
    let mut closed = 0usize;
    for r in t[1..].chunks_exact(6).take(n) {
        let state = r[0];
        let pid = r[5];
        if state != MIB_TCP_STATE_ESTAB || !pids.contains(&pid) {
            continue;
        }
        let remote = Ipv4Addr::from(u32::from_be(r[3]));
        if remote.is_loopback() || remote.is_private() || remote.is_link_local() {
            continue;
        }
        let row = MibTcpRow {
            state: MIB_TCP_STATE_DELETE_TCB,
            local_addr: r[1],
            local_port: r[2],
            remote_addr: r[3],
            remote_port: r[4],
        };
        if unsafe { SetTcpEntry(&row) } == 0 {
            closed += 1;
        }
    }
    closed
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

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FileTime {
    low: u32,
    high: u32,
}

impl FileTime {
    fn as_u64(self) -> u64 {
        ((self.high as u64) << 32) | (self.low as u64)
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
    fn QueryFullProcessImageNameW(h: Handle, flags: u32, buf: *mut u16, size: *mut u32) -> i32;
    fn GetProcessTimes(h: Handle, creation: *mut FileTime, exit: *mut FileTime, kernel: *mut FileTime, user: *mut FileTime) -> i32;
    fn CloseHandle(h: Handle) -> i32;
    fn GetCurrentThread() -> Handle;
    fn SetThreadPriority(thread: Handle, priority: i32) -> i32;
}

#[repr(C)]
struct ProcessBasicInfo {
    reserved1: *mut c_void,
    peb_base_address: *mut c_void,
    reserved2: [*mut c_void; 2],
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        handle: Handle,
        info_class: u32,
        info: *mut c_void,
        info_len: u32,
        return_len: *mut u32,
    ) -> i32;
}

/// Raise the calling data-plane thread priority to `THREAD_PRIORITY_ABOVE_NORMAL`
/// so background builds or game shader compiles do not induce VPN micro-stutters.
pub fn raise_current_thread_priority() {
    const THREAD_PRIORITY_ABOVE_NORMAL: i32 = 1;
    unsafe {
        let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
    }
}

/// Return `(creation_time_filetime, parent_pid, full_exe_path)` for `pid` in a
/// single handle open, enabling O(1) timestamp-verified process lineage walks.
pub fn process_identity_with_parent(pid: u32) -> Option<(u64, u32, PathBuf)> {
    if pid == 0 || pid == 4 {
        return None;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut create = FileTime::default();
        let mut exit = FileTime::default();
        let mut kernel = FileTime::default();
        let mut user = FileTime::default();
        let got_times = GetProcessTimes(h, &mut create, &mut exit, &mut kernel, &mut user) != 0;
        let mut pbi = ProcessBasicInfo {
            reserved1: std::ptr::null_mut(),
            peb_base_address: std::ptr::null_mut(),
            reserved2: [std::ptr::null_mut(); 2],
            unique_process_id: 0,
            inherited_from_unique_process_id: 0,
        };
        let mut ret_len = 0u32;
        let pbi_ok = NtQueryInformationProcess(
            h,
            0, // ProcessBasicInformation
            (&mut pbi as *mut ProcessBasicInfo).cast(),
            std::mem::size_of::<ProcessBasicInfo>() as u32,
            &mut ret_len,
        ) == 0;
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(h);
        if ok == 0 || !got_times {
            return None;
        }
        let parent_pid = if pbi_ok { pbi.inherited_from_unique_process_id as u32 } else { 0 };
        use std::os::windows::ffi::OsStringExt;
        Some((create.as_u64(), parent_pid, PathBuf::from(std::ffi::OsString::from_wide(&buf[..len as usize]))))
    }
}

/// Return `(creation_time_filetime, full_exe_path)` for `pid` in a single handle open (S5).
/// Keying process rule caches by `(pid, creation_time)` eliminates PID-reuse misattribution.
pub fn process_identity(pid: u32) -> Option<(u64, PathBuf)> {
    process_identity_with_parent(pid).map(|(ct, _, path)| (ct, path))
}

pub fn process_path(pid: u32) -> Option<PathBuf> {
    process_identity(pid).map(|(_, p)| p)
}

/// Bounded O(1) socket-owner index fed by `WINDIVERT_LAYER_FLOW` events (S5),
/// avoiding repeated `GetExtendedTcpTable` / `GetExtendedUdpTable` full-table
/// allocations on new connections.
#[derive(Default)]
pub struct FlowOwnerIndex {
    v4_exact: std::collections::HashMap<(u8, Ipv4Addr, u16, Ipv4Addr, u16), u32>,
    v4_udp_local: std::collections::HashMap<(u8, u16), u32>,
    v6_ports: std::collections::HashMap<(u8, u16), u32>,
}

const FLOW_INDEX_CAP: usize = 65_536;

impl FlowOwnerIndex {
    pub fn apply(&mut self, info: FlowInfo) {
        if info.pid == 0 {
            return;
        }
        if info.event == EVENT_FLOW_ESTABLISHED {
            if self.v4_exact.len() >= FLOW_INDEX_CAP {
                self.v4_exact.clear();
                self.v4_udp_local.clear();
                self.v6_ports.clear();
            }
            if let (Some(lip), Some(rip)) = (info.local_v4, info.remote_v4) {
                self.v4_exact.insert((info.protocol, lip, info.local_port, rip, info.remote_port), info.pid);
                if info.protocol == crate::packet::PROTO_UDP {
                    self.v4_udp_local.insert((info.protocol, info.local_port), info.pid);
                }
            } else {
                self.v6_ports.insert((info.protocol, info.local_port), info.pid);
            }
        } else if info.event == EVENT_FLOW_DELETED {
            if let (Some(lip), Some(rip)) = (info.local_v4, info.remote_v4) {
                self.v4_exact.remove(&(info.protocol, lip, info.local_port, rip, info.remote_port));
                if info.protocol == crate::packet::PROTO_UDP
                    && self.v4_udp_local.get(&(info.protocol, info.local_port)) == Some(&info.pid)
                {
                    self.v4_udp_local.remove(&(info.protocol, info.local_port));
                }
            } else {
                self.v6_ports.remove(&(info.protocol, info.local_port));
            }
        }
    }

    pub fn lookup_v4(&self, proto: u8, local: (Ipv4Addr, u16), remote: (Ipv4Addr, u16)) -> Option<u32> {
        self.v4_exact
            .get(&(proto, local.0, local.1, remote.0, remote.1))
            .copied()
            .or_else(|| {
                if proto == crate::packet::PROTO_UDP {
                    self.v4_udp_local.get(&(proto, local.1)).copied()
                } else {
                    None
                }
            })
    }

    pub fn lookup_v6(&self, proto: u8, local_port: u16) -> Option<u32> {
        self.v6_ports.get(&(proto, local_port)).copied()
    }

    pub fn len(&self) -> usize {
        self.v4_exact.len() + self.v6_ports.len()
    }
}

/// PID-reuse-safe app-selection cache keyed by `(pid, creation_time)` (S5).
/// Even if Windows recycles a PID immediately after process exit, the new
/// creation time misses the cache and re-evaluates rules with 0% misattribution.
#[derive(Default)]
pub struct PidRuleCache {
    entries: std::collections::HashMap<(u32, u64), bool>,
}

const PID_CACHE_CAP: usize = 4096;

impl PidRuleCache {
    pub fn is_selected<F>(&mut self, pid: u32, rules: &crate::rules::AppRules, mut identity_fn: F) -> bool
    where
        F: FnMut(u32) -> Option<(u64, PathBuf)>,
    {
        let Some((creation_time, path)) = identity_fn(pid) else {
            return false;
        };
        if let Some(&cached) = self.entries.get(&(pid, creation_time)) {
            return cached;
        }
        if self.entries.len() >= PID_CACHE_CAP {
            self.entries.clear();
        }
        let selected = rules.matches(&path);
        self.entries.insert((pid, creation_time), selected);
        selected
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

    #[test]
    fn split_batch_packets_slices_mixed_v4_and_v6_buffers() {
        let mut p1 = vec![0u8; 40];
        p1[0] = 0x45;
        p1[2..4].copy_from_slice(&40u16.to_be_bytes());
        let mut p2 = vec![0u8; 56]; // 40 IPv6 hdr + 16 payload
        p2[0] = 0x60;
        p2[4..6].copy_from_slice(&16u16.to_be_bytes());
        let mut batch = Vec::new();
        batch.extend_from_slice(&p1);
        batch.extend_from_slice(&p2);
        let slices = split_batch_packets(&batch, 2);
        assert_eq!(slices, vec![(0, 40), (40, 96)]);
    }

    #[test]
    fn flow_info_decodes_windivert_v4_mapped_tuple_and_index_tracks_lifecycle() {
        let mut addr = Address::default();
        addr.bits = LAYER_FLOW | ((EVENT_FLOW_ESTABLISHED as u32) << 8) | (1 << 17);
        addr.data[16..20].copy_from_slice(&4242u32.to_ne_bytes()); // pid
        // IPv4-mapped 192.168.1.20 -> words [0xc0a80114, 0x0000ffff, 0, 0]
        addr.data[20..24].copy_from_slice(&u32::from(Ipv4Addr::new(192, 168, 1, 20)).to_ne_bytes());
        addr.data[24..28].copy_from_slice(&0x0000_FFFFu32.to_ne_bytes());
        // IPv4-mapped 1.1.1.1
        addr.data[36..40].copy_from_slice(&u32::from(Ipv4Addr::new(1, 1, 1, 1)).to_ne_bytes());
        addr.data[40..44].copy_from_slice(&0x0000_FFFFu32.to_ne_bytes());
        addr.data[52..54].copy_from_slice(&51234u16.to_ne_bytes());
        addr.data[54..56].copy_from_slice(&443u16.to_ne_bytes());
        addr.data[56] = crate::packet::PROTO_TCP;

        let info = addr.flow_info();
        assert_eq!(info.pid, 4242);
        assert_eq!(info.local_v4, Some(Ipv4Addr::new(192, 168, 1, 20)));
        assert_eq!(info.remote_v4, Some(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!((info.local_port, info.remote_port, info.protocol), (51234, 443, 6));

        let mut idx = FlowOwnerIndex::default();
        idx.apply(info);
        assert_eq!(idx.lookup_v4(6, (Ipv4Addr::new(192, 168, 1, 20), 51234), (Ipv4Addr::new(1, 1, 1, 1), 443)), Some(4242));

        let mut del = info;
        del.event = EVENT_FLOW_DELETED;
        idx.apply(del);
        assert_eq!(idx.lookup_v4(6, (Ipv4Addr::new(192, 168, 1, 20), 51234), (Ipv4Addr::new(1, 1, 1, 1), 443)), None);

        // UDP local port fallback must also clean up on EVENT_FLOW_DELETED (B-13).
        let mut udp_info = info;
        udp_info.protocol = crate::packet::PROTO_UDP;
        udp_info.local_port = 55000;
        idx.apply(udp_info);
        assert_eq!(
            idx.lookup_v4(
                crate::packet::PROTO_UDP,
                (Ipv4Addr::new(192, 168, 1, 20), 55000),
                (Ipv4Addr::new(8, 8, 8, 8), 443)
            ),
            Some(4242)
        );
        let mut udp_del = udp_info;
        udp_del.event = EVENT_FLOW_DELETED;
        idx.apply(udp_del);
        assert_eq!(
            idx.lookup_v4(
                crate::packet::PROTO_UDP,
                (Ipv4Addr::new(192, 168, 1, 20), 55000),
                (Ipv4Addr::new(8, 8, 8, 8), 443)
            ),
            None
        );
    }

    #[test]
    fn pid_rule_cache_has_zero_misattribution_on_immediate_pid_reuse() {
        let rules = crate::rules::AppRules::new(&[PathBuf::from(r"C:\Apps\Discord\Discord.exe")]);
        let mut cache = PidRuleCache::default();
        // PID 4242 starts as Discord.exe (creation_time 1000) -> selected.
        assert!(cache.is_selected(4242, &rules, |_| Some((1000, PathBuf::from(r"C:\Apps\Discord\Discord.exe")))));
        // OS immediately recycles PID 4242 for notepad.exe (creation_time 2000) -> NOT selected!
        assert!(!cache.is_selected(4242, &rules, |_| Some((2000, PathBuf::from(r"C:\Windows\notepad.exe")))));
        // Real OS identity lookup succeeds for current process.
        let (ct, path) = process_identity(std::process::id()).expect("process_identity on self");
        assert!(ct > 0);
        assert_eq!(path.extension().unwrap().to_ascii_lowercase(), "exe");
    }

    #[test]
    fn tune_udp_socket_buffers_succeeds_on_windows() {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        tune_udp_socket_buffers(&s, 4 * 1024 * 1024).unwrap();
    }

    #[test]
    fn flow_layer_filter_compiles() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let dir = [manifest.join("target").join("debug"), manifest.join("..").join("..").join("target").join("debug")]
            .into_iter()
            .find(|d| d.join("WinDivert.dll").exists())
            .unwrap_or_else(|| manifest.join("target").join("debug"));
        let Ok(lib) = WinDivertLib::load(&dir) else {
            return;
        };
        lib.check_filter_layer("outbound and (tcp or udp)", LAYER_FLOW).unwrap();
    }
}
