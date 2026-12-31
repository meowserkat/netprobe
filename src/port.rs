//! Keeps other programs off netprobe's port on the computer's IPv6 addresses.
//!
//! netprobe listens on IPv4, but a browser tries IPv6 first for `localhost` and for the
//! computer's name. Another user of the computer could listen there with a copy of the
//! sign-in page. A socket that has the port but doesn't listen prevents that, and
//! browsers go on to IPv4 as before. The standard library can't make one.

use crate::hostname::{sockaddr, AF_INET6};
use std::ffi::c_int;
use std::io;
use std::net::Ipv6Addr;

#[cfg(unix)]
mod sys {
    use std::ffi::c_int;
    use std::os::fd::FromRawFd;
    pub use std::os::fd::OwnedFd as Socket;
    pub type Raw = c_int;
    pub const NONE: Raw = -1;
    pub const V6ONLY: c_int = if cfg!(target_os = "linux") { 26 } else { 27 };
    extern "C" {
        pub fn socket(family: c_int, kind: c_int, protocol: c_int) -> Raw;
        pub fn setsockopt(s: Raw, level: c_int, name: c_int, value: *const c_int, len: u32) -> c_int;
        pub fn bind(s: Raw, addr: *const u8, len: u32) -> c_int;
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
        pub fn socket(family: c_int, kind: c_int, protocol: c_int) -> Raw;
        pub fn setsockopt(s: Raw, level: c_int, name: c_int, value: *const c_int, len: c_int) -> c_int;
        pub fn bind(s: Raw, addr: *const u8, len: c_int) -> c_int;
    }
    pub unsafe fn own(s: Raw) -> Socket {
        Socket::from_raw_socket(s as _)
    }
}

/// Take a TCP port on all IPv6 addresses until the result is dropped. None if this
/// computer has no IPv6, an error if another program has the port.
/// Needs a socket from the standard library first, which starts Winsock.
pub fn hold_ipv6(port: u16) -> io::Result<Option<sys::Socket>> {
    const SOCK_STREAM: c_int = 1;
    const IPPROTO_IPV6: c_int = 41;
    let on: c_int = 1;
    let len = std::mem::size_of::<c_int>() as _;
    unsafe {
        let raw = sys::socket(AF_INET6 as c_int, SOCK_STREAM, 0);
        if raw == sys::NONE {
            return Ok(None);
        }
        let s = sys::own(raw);
        if sys::setsockopt(raw, IPPROTO_IPV6, sys::V6ONLY, &on, len) != 0 {
            return Err(io::Error::last_os_error());
        }
        // Without this Windows may let a program take the port on a single address.
        #[cfg(windows)]
        if sys::setsockopt(raw, 0xffff, !4, &on, len) != 0 {
            return Err(io::Error::last_os_error());
        }
        let (mut addr, addr_len) = sockaddr(Ipv6Addr::UNSPECIFIED.into());
        addr.0[2..4].copy_from_slice(&port.to_be_bytes());
        if sys::bind(raw, addr.0.as_ptr(), addr_len as _) != 0 {
            let e = io::Error::last_os_error();
            // IPv6 is built in but switched off.
            return if e.kind() == io::ErrorKind::AddrNotAvailable { Ok(None) } else { Err(e) };
        }
        Ok(Some(s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};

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
