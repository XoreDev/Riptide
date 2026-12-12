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

impl WinDivertLib {
    /// Load `WinDivert.dll` from `dir` (the driver `WinDivert64.sys` must sit beside it).
    pub fn load(dir: &Path) -> Result<Self> {
        let dll = dir.join("WinDivert.dll");
        if !dll.exists() || !dir.join("WinDivert64.sys").exists() {
            bail!(
                "WinDivert.dll and WinDivert64.sys must be next to splitvpn.exe ({})",
                dir.display()
            );
        }
        unsafe {
            let lib = libloading::Library::new(&dll).with_context(|| format!("load {}", dll.display()))?;
            let open = *lib.get::<OpenFn>(b"WinDivertOpen\0")?;
            let recv = *lib.get::<RecvFn>(b"WinDivertRecv\0")?;
            let send = *lib.get::<SendFn>(b"WinDivertSend\0")?;
            let close = *lib.get::<HandleFn>(b"WinDivertClose\0")?;
            let shutdown = *lib.get::<ShutdownFn>(b"WinDivertShutdown\0")?;
            let compile = *lib.get::<CompileFn>(b"WinDivertHelperCompileFilter\0")?;
            Ok(WinDivertLib { _lib: lib, open, recv, send, close, shutdown, compile })
        }
    }

    /// Check a filter without the driver; errors name the problem and position.
    pub fn check_filter(&self, filter: &str) -> Result<()> {
        let f = CString::new(filter)?;
        let mut err: *const i8 = std::ptr::null();
        let mut pos = 0u32;
        let ok = unsafe { (self.compile)(f.as_ptr(), LAYER_NETWORK, std::ptr::null_mut(), 0, &mut err, &mut pos) };
        if ok == 0 {
            let msg = if err.is_null() { "unknown".into() } else { unsafe { std::ffi::CStr::from_ptr(err) }.to_string_lossy().into_owned() };
            bail!("bad WinDivert filter at position {pos}: {msg}\n  {filter}");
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
        let f = CString::new(filter)?;
        let h = unsafe { (lib.open)(f.as_ptr(), LAYER_NETWORK, priority, flags) };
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
}
