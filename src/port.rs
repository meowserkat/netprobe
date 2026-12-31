//! Opens netprobe's ports so that no other program can share them.
//!
//! On Windows a program can normally listen on 127.0.0.1 with a port that another one
//! has on all addresses, and then gets the connections made on the computer itself.
//!
//! netprobe listens on IPv4, but a browser tries IPv6 first for `localhost` and for the
//! computer's name. Another user of the computer could listen there with a copy of the
//! sign-in page. A socket that has the port but doesn't listen prevents that, and
//! browsers go on to IPv4 as before. The standard library can't make one.

use crate::hostname::{sockaddr, AF_INET6};
use std::ffi::c_int;
use std::io;
use std::net::{Ipv6Addr, SocketAddr, TcpListener, UdpSocket};

#[cfg(unix)]
mod sys {
    use std::ffi::c_int;
    use std::os::fd::FromRawFd;
    pub use std::os::fd::OwnedFd as Socket;
    pub type Raw = c_int;
    pub const NONE: Raw = -1;
    pub const V6ONLY: c_int = if cfg!(target_os = "linux") { 26 } else { 27 };
    extern "C" {
        fn socket(family: c_int, kind: c_int, protocol: c_int) -> Raw;
        pub fn setsockopt(s: Raw, level: c_int, name: c_int, value: *const c_int, len: u32) -> c_int;
        pub fn bind(s: Raw, addr: *const u8, len: u32) -> c_int;
    }
    pub unsafe fn open(family: c_int, kind: c_int) -> Raw {
        socket(family, kind, 0)
    }
    pub unsafe fn own(s: Raw) -> Socket {
        Socket::from_raw_fd(s)
    }
}

#[cfg(windows)]
mod sys {
    use std::ffi::c_int;
    use std::os::windows::io::FromRawSocket;
    pub use std::os::windows::io::OwnedSocket as Socket;
    pub type Raw = usize;
    pub const NONE: Raw = usize::MAX;
    pub const V6ONLY: c_int = 27;
    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAStartup(version: u16, data: *mut u64) -> c_int;
        fn WSASocketW(family: c_int, kind: c_int, protocol: c_int, info: *const u8, group: u32, flags: u32) -> Raw;
        pub fn setsockopt(s: Raw, level: c_int, name: c_int, value: *const c_int, len: c_int) -> c_int;
        pub fn bind(s: Raw, addr: *const u8, len: c_int) -> c_int;
        pub fn listen(s: Raw, backlog: c_int) -> c_int;
    }
    /// A socket like the ones the standard library makes.
    pub unsafe fn open(family: c_int, kind: c_int) -> Raw {
        const OVERLAPPED_NO_INHERIT: u32 = 0x81;
        // Fills in up to 408 bytes. Calling it more than once is fine.
        WSAStartup(0x202, [0u64; 64].as_mut_ptr());
        WSASocketW(family, kind, 0, std::ptr::null(), 0, OVERLAPPED_NO_INHERIT)
    }
    pub unsafe fn own(s: Raw) -> Socket {
        Socket::from_raw_socket(s as _)
    }
}

const SOCK_STREAM: c_int = 1;

#[cfg(not(windows))]
pub fn tcp(listen: &str) -> io::Result<TcpListener> {
    TcpListener::bind(listen)
}
#[cfg(not(windows))]
pub fn udp(listen: &str) -> io::Result<UdpSocket> {
    UdpSocket::bind(listen)
}

#[cfg(windows)]
pub fn tcp(listen: &str) -> io::Result<TcpListener> {
    use std::os::windows::io::AsRawSocket;
    let s = first(listen, SOCK_STREAM)?;
    if unsafe { sys::listen(s.as_raw_socket() as sys::Raw, 128) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(s.into())
}
#[cfg(windows)]
pub fn udp(listen: &str) -> io::Result<UdpSocket> {
    const SOCK_DGRAM: c_int = 2;
    first(listen, SOCK_DGRAM).map(Into::into)
}

/// Like the standard library, use the first address of a name that works.
#[cfg(windows)]
fn first(listen: &str, kind: c_int) -> io::Result<sys::Socket> {
    let mut last = io::Error::other("no address");
    for addr in std::net::ToSocketAddrs::to_socket_addrs(listen)? {
        match bind(addr, kind, false) {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn bind(addr: SocketAddr, kind: c_int, v6only: bool) -> io::Result<sys::Socket> {
    const IPPROTO_IPV6: c_int = 41;
    let on: c_int = 1;
    let len = std::mem::size_of::<c_int>() as _;
    let (mut sa, sa_len) = sockaddr(addr.ip());
    sa.0[2..4].copy_from_slice(&addr.port().to_be_bytes());
    if let SocketAddr::V6(v6) = addr {
        sa.0[24..28].copy_from_slice(&v6.scope_id().to_ne_bytes());
    }
    unsafe {
        let raw = sys::open(if addr.is_ipv4() { 2 } else { AF_INET6 as c_int }, kind);
        if raw == sys::NONE {
            return Err(io::Error::last_os_error());
        }
        let s = sys::own(raw);
        if v6only && sys::setsockopt(raw, IPPROTO_IPV6, sys::V6ONLY, &on, len) != 0 {
            return Err(io::Error::last_os_error());
        }
        // SO_EXCLUSIVEADDRUSE; Windows only takes it before bind.
        #[cfg(windows)]
        if sys::setsockopt(raw, 0xffff, !4, &on, len) != 0 {
            return Err(io::Error::last_os_error());
        }
        if sys::bind(raw, sa.0.as_ptr(), sa_len as _) != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(s)
    }
}

/// Take a TCP port on all IPv6 addresses until the result is dropped. None if this
/// computer has no IPv6, an error if another program has the port.
pub fn hold_ipv6(port: u16) -> io::Result<Option<sys::Socket>> {
    // The family isn't supported.
    const NO_IPV6: i32 = if cfg!(windows) { 10047 } else if cfg!(target_os = "linux") { 97 } else { 47 };
    match bind((Ipv6Addr::UNSPECIFIED, port).into(), SOCK_STREAM, true) {
        // Not built in, or switched off.
        Err(e) if e.kind() == io::ErrorKind::AddrNotAvailable || e.raw_os_error() == Some(NO_IPV6) => Ok(None),
        s => s.map(Some),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpStream;

    #[test]
    #[cfg(windows)]
    fn ports_are_not_shared() {
        let (t, u) = (tcp("0.0.0.0:0").unwrap(), udp("0.0.0.0:0").unwrap());
        let (tp, up) = (t.local_addr().unwrap().port(), u.local_addr().unwrap().port());
        assert!(TcpListener::bind(("127.0.0.1", tp)).is_err());
        assert!(UdpSocket::bind(("127.0.0.1", up)).is_err());
        assert!(tcp(&format!("127.0.0.1:{tp}")).is_err());
        assert!(TcpStream::connect(("127.0.0.1", tp)).is_ok() && t.accept().is_ok());
        assert!(tcp("nonsense").is_err());
        // Somebody else had it first.
        let other = TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(tcp(&format!("0.0.0.0:{}", other.local_addr().unwrap().port())).is_err());
    }

    #[test]
    fn ipv6_port_is_taken_but_not_served() {
        let v4 = TcpListener::bind("0.0.0.0:0").unwrap();
        let port = v4.local_addr().unwrap().port();
        // Some containers have no IPv6 at all.
        let Some(held) = hold_ipv6(port).unwrap() else { return };
        assert!(TcpListener::bind(("::1", port)).is_err());
        assert!(TcpListener::bind(("::", port)).is_err());
        assert!(TcpStream::connect(("::1", port)).is_err());
        assert!(TcpStream::connect(("127.0.0.1", port)).is_ok());
        assert!(hold_ipv6(port).is_err());
        drop(held);
        let other = TcpListener::bind(("::1", port)).unwrap();
        assert!(hold_ipv6(port).is_err());
        drop(other);
    }
}
