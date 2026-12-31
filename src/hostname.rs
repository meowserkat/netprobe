//! Finds the name of the computer that ran a test, from its IP address.
//!
//! Browsers never reveal the machine name, so the server works it out:
//!   1. reverse DNS (PTR record), the usual answer on a domain network
//!   2. NetBIOS node status (UDP 137), which most Windows PCs answer on a LAN
//! Lookups run in the background when a visitor opens the page and are cached,
//! so the name is normally ready by the time their test finishes.

use std::collections::HashMap;
use std::ffi::{c_char, c_int, CStr};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const TTL: Duration = Duration::from_secs(3600);
/// Lookups running at once, and answers remembered.
const MAX_RUNNING: usize = 64;
const MAX_CACHED: usize = 10_000;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Names {
    pub dns: String,
    pub netbios: String,
}

impl Names {
    /// Best single name to show.
    pub fn best(&self) -> &str {
        if !self.netbios.is_empty() {
            &self.netbios
        } else {
            &self.dns
        }
    }
}

enum Entry {
    Pending,
    Done(Names, Instant),
}

pub struct Resolver {
    cache: Mutex<HashMap<IpAddr, Entry>>,
}

impl Resolver {
    pub fn new() -> Arc<Resolver> {
        Arc::new(Resolver { cache: Mutex::new(HashMap::new()) })
    }

    /// Start a lookup in the background unless a fresh answer is cached.
    pub fn prefetch(self: &Arc<Self>, ip: IpAddr) {
        {
            let mut c = self.cache.lock().unwrap();
            match c.get(&ip) {
                Some(Entry::Pending) => return,
                Some(Entry::Done(_, at)) if at.elapsed() < TTL => return,
                _ => {}
            }
            if c.len() >= MAX_CACHED {
                c.retain(|_, e| matches!(e, Entry::Pending) || matches!(e, Entry::Done(_, at) if at.elapsed() < TTL));
            }
            // The name stays unknown; the lookup may work at the next visit.
            if c.len() >= MAX_CACHED || c.values().filter(|e| matches!(e, Entry::Pending)).count() >= MAX_RUNNING {
                return;
            }
            c.insert(ip, Entry::Pending);
        }
        let me = self.clone();
        let started = std::thread::Builder::new().spawn(move || {
            let names = lookup(ip);
            me.cache.lock().unwrap().insert(ip, Entry::Done(names, Instant::now()));
        });
        if started.is_err() {
            // Out of threads: forget the attempt so a later visit can retry.
            self.cache.lock().unwrap().remove(&ip);
        }
    }

    /// Cached names, waiting up to `wait` for a lookup that's still running.
    pub fn get(self: &Arc<Self>, ip: IpAddr, wait: Duration) -> Names {
        self.prefetch(ip);
        let until = Instant::now() + wait;
        loop {
            if let Some(Entry::Done(n, _)) = self.cache.lock().unwrap().get(&ip) {
                return n.clone();
            }
            if Instant::now() >= until {
                return Names::default();
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn lookup(ip: IpAddr) -> Names {
    if ip.is_loopback() {
        let h = crate::certs::hostname();
        return Names { dns: h.clone(), netbios: h.to_ascii_uppercase() };
    }
    let dns = reverse_dns(ip).unwrap_or_default();
    let netbios = match ip {
        IpAddr::V4(_) => netbios_name(ip).unwrap_or_default(),
        IpAddr::V6(_) => String::new(),
    };
    Names { dns, netbios }
}

// ---------------------------------------------------------------- reverse DNS

#[cfg(windows)]
#[link(name = "ws2_32")]
extern "system" {
    fn getnameinfo(sa: *const u8, salen: c_int, host: *mut c_char, hostlen: u32, serv: *mut c_char, servlen: u32, flags: c_int) -> c_int;
}
#[cfg(unix)]
extern "C" {
    fn getnameinfo(sa: *const u8, salen: u32, host: *mut c_char, hostlen: u32, serv: *mut c_char, servlen: u32, flags: c_int) -> c_int;
}

#[cfg(target_os = "linux")]
const NI_NAMEREQD: c_int = 8;
#[cfg(not(target_os = "linux"))]
const NI_NAMEREQD: c_int = 4;

#[cfg(target_os = "linux")]
pub const AF_INET6: u16 = 10;
#[cfg(windows)]
pub const AF_INET6: u16 = 23;
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
pub const AF_INET6: u16 = 28;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos", target_os = "ios", target_os = "freebsd"))))]
pub const AF_INET6: u16 = 10;

#[repr(C, align(8))]
pub struct SockAddrBuf(pub [u8; 28]);

/// Build a sockaddr_in / sockaddr_in6 by hand (layout per platform).
pub fn sockaddr(ip: IpAddr) -> (SockAddrBuf, usize) {
    let mut b = SockAddrBuf([0u8; 28]);
    let bsd = cfg!(any(target_os = "macos", target_os = "ios", target_os = "freebsd"));
    let (fam, len) = match ip {
        IpAddr::V4(_) => (2u16, 16usize),
        IpAddr::V6(_) => (AF_INET6, 28usize),
    };
    if bsd {
        b.0[0] = len as u8;
        b.0[1] = fam as u8;
    } else {
        b.0[0..2].copy_from_slice(&fam.to_ne_bytes());
    }
    match ip {
        IpAddr::V4(v4) => b.0[4..8].copy_from_slice(&v4.octets()),
        IpAddr::V6(v6) => b.0[8..24].copy_from_slice(&v6.octets()),
    }
    (b, len)
}

fn reverse_dns(ip: IpAddr) -> Option<String> {
    let (sa, len) = sockaddr(ip);
    let mut host = [0 as c_char; 1025];
    let rc = unsafe { getnameinfo(sa.0.as_ptr(), len as _, host.as_mut_ptr(), host.len() as u32, std::ptr::null_mut(), 0, NI_NAMEREQD) };
    if rc != 0 {
        return None;
    }
    let name = unsafe { CStr::from_ptr(host.as_ptr()) }.to_string_lossy().trim_end_matches('.').to_string();
    // Some resolvers hand back the address itself; that's not a name.
    (!name.is_empty() && name.parse::<IpAddr>().is_err()).then_some(name)
}

// ---------------------------------------------------------------- NetBIOS

/// NetBIOS node status request for the wildcard name "*".
fn nbstat_query(txid: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(50);
    q.extend_from_slice(&txid.to_be_bytes());
    q.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    q.push(0x20);
    let mut name = [0u8; 16];
    name[0] = b'*';
    for b in name {
        q.push(b'A' + (b >> 4));
        q.push(b'A' + (b & 0x0f));
    }
    q.push(0x00);
    q.extend_from_slice(&[0x00, 0x21, 0x00, 0x01]); // NBSTAT, IN
    q
}

/// Pull the machine name (unique name with suffix 0x00) from a node status reply.
pub fn parse_nbstat(resp: &[u8], txid: u16) -> Option<String> {
    if resp.len() < 57 || resp[0..2] != txid.to_be_bytes() {
        return None;
    }
    // header(12) + encoded name(34) + type(2) + class(2) + ttl(4) + rdlength(2)
    let mut i = 12;
    while i < resp.len() && resp[i] != 0 {
        if resp[i] & 0xC0 == 0xC0 {
            i += 1; // compressed pointer: 2 bytes total
            break;
        }
        i += resp[i] as usize + 1;
    }
    i += 1 + 10;
    let count = *resp.get(i)? as usize;
    i += 1;
    for n in 0..count {
        let e = resp.get(i + n * 18..i + n * 18 + 18)?;
        let suffix = e[15];
        let group = e[16] & 0x80 != 0;
        if suffix == 0x00 && !group {
            let name = String::from_utf8_lossy(&e[..15]).trim_end().to_string();
            if !name.is_empty() && name.bytes().all(|c| c.is_ascii_graphic()) {
                return Some(name);
            }
        }
    }
    None
}

fn netbios_name(ip: IpAddr) -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(Duration::from_millis(400))).ok()?;
    let mut r = [0u8; 2];
    crate::tls::random_bytes(&mut r).ok()?;
    let txid = u16::from_be_bytes(r);
    let target = SocketAddr::new(ip, 137);
    let q = nbstat_query(txid);
    let mut buf = [0u8; 1024];
    for _ in 0..2 {
        sock.send_to(&q, target).ok()?;
        let deadline = Instant::now() + Duration::from_millis(400);
        while Instant::now() < deadline {
            match sock.recv_from(&mut buf) {
                Ok((n, from)) if from.ip() == ip => {
                    if let Some(name) = parse_nbstat(&buf[..n], txid) {
                        return Some(name);
                    }
                }
                Ok(_) => continue,
                Err(_) => break,
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nbstat_roundtrip() {
        let q = nbstat_query(0x1234);
        assert_eq!(q.len(), 50);
        // Build a reply: header, echoed name, rr fields, 2 names.
        let mut r = vec![0x12, 0x34, 0x84, 0x00, 0, 0, 0, 1, 0, 0, 0, 0];
        r.extend_from_slice(&q[12..46]);
        r.extend_from_slice(&[0x00, 0x21, 0x00, 0x01, 0, 0, 0, 0, 0x00, 0x41]);
        r.push(2);
        let mut grp = *b"WORKGROUP      \x00\x84\x00";
        grp[15] = 0;
        r.extend_from_slice(&grp);
        r.extend_from_slice(b"DESKTOP-AB12   \x00\x04\x00");
        assert_eq!(parse_nbstat(&r, 0x1234).as_deref(), Some("DESKTOP-AB12"));
        assert_eq!(parse_nbstat(&r, 0x9999), None);
    }

    #[test]
    fn lookups_are_limited() {
        let r = Resolver::new();
        for i in 0..MAX_RUNNING as u8 {
            r.cache.lock().unwrap().insert(IpAddr::from([10, 0, 0, i]), Entry::Pending);
        }
        r.prefetch("127.0.0.1".parse().unwrap());
        assert_eq!(r.cache.lock().unwrap().len(), MAX_RUNNING);
    }

    #[test]
    fn loopback_name() {
        let r = Resolver::new();
        let n = r.get("127.0.0.1".parse().unwrap(), Duration::from_secs(2));
        assert!(!n.best().is_empty());
    }
}
