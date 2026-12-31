//! Limits that keep one client from using up the server.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Shutdown, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Open connections in total and per client. A browser uses up to 6, so one
/// address (which may be a whole office behind NAT) has room for about 20 people.
const MAX_CONNS: usize = 1024;
const MAX_CONNS_PER_CLIENT: usize = 128;

/// Results one client can save. A test takes at least 20 seconds; at the daily
/// limit one client needs months to fill the results file.
pub const SAVES: (u32, Duration) = (60, Duration::from_secs(600));
pub const SAVES_PER_DAY: (u32, Duration) = (500, Duration::from_secs(86_400));
/// Log lines of one kind that anyone can cause without signing in.
pub const WARNINGS: (u32, Duration) = (10, Duration::from_secs(60));

/// The key limits are counted by: the IPv4 address, or the /64 network for
/// IPv6, because one computer can use any address in its /64.
pub fn client_key(ip: IpAddr) -> String {
    match ip {
        IpAddr::V6(v6) if !v6.is_loopback() => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        ip => ip.to_string(),
    }
}

/// Providers hand out IPv6 networks as large as a /48, which holds 65,536 of the /64
/// networks above. All of a /48 together gets as much as this many clients.
const SITE: u32 = 4;

/// How the client keys of an IPv6 client's /48 start. None for IPv4.
fn site(client: &str) -> Option<&str> {
    let net = client.strip_suffix("::/64")?;
    Some(&net[..=net.rfind(':')?])
}

/// What to count for a client, with the most that is allowed: itself, then its /48.
pub fn counted(client: &str, max: u32) -> impl Iterator<Item = (&str, u32)> {
    [(client, max)].into_iter().chain(site(client).map(|s| (s, max * SITE)))
}

#[derive(Default)]
struct Open {
    total: usize,
    next: u64,
    /// Number and socket of each connection, oldest first.
    by_client: HashMap<String, VecDeque<(u64, Arc<TcpStream>)>>,
    warned: Option<Instant>,
}

pub struct Connections(Mutex<Open>);

/// One counted connection; dropping it frees the slot.
pub struct Slot {
    conns: Arc<Connections>,
    key: String,
    id: u64,
}

impl Connections {
    pub fn new() -> Arc<Connections> {
        Arc::new(Connections(Mutex::new(Open::default())))
    }

    /// Count a new connection, or refuse it. When all slots are taken, the client with
    /// the most connections loses its oldest one, so a few clients can't keep everyone out.
    pub fn open(self: &Arc<Self>, ip: IpAddr, tcp: &Arc<TcpStream>) -> Option<Slot> {
        let key = client_key(ip);
        let mut guard = self.0.lock().unwrap();
        let o = &mut *guard;
        let mine = o.by_client.get(&key).map_or(0, VecDeque::len);
        let full = o.total >= MAX_CONNS;
        let crowd = site(&key).map_or(0, |s| o.by_client.iter().filter(|(k, _)| k.starts_with(s)).map(|(_, c)| c.len()).sum());
        let most = if full { o.by_client.values_mut().max_by_key(|c| c.len()).filter(|c| c.len() > mine + 1) } else { None };
        if mine >= MAX_CONNS_PER_CLIENT || crowd >= MAX_CONNS_PER_CLIENT * SITE as usize || (full && most.is_none()) {
            // At most one line a minute, so a flood can't fill the log.
            if o.warned.is_none_or(|t| t.elapsed() > Duration::from_secs(60)) {
                o.warned = Some(Instant::now());
                warn!("too many connections ({mine} from {ip}, {} in total); refusing new ones", o.total);
            }
            return None;
        }
        if let Some((_, oldest)) = most.and_then(VecDeque::pop_front) {
            close(&oldest);
            o.total -= 1;
        }
        o.total += 1;
        o.next += 1;
        let id = o.next;
        o.by_client.entry(key.clone()).or_default().push_back((id, tcp.clone()));
        Some(Slot { conns: self.clone(), key, id })
    }
}

/// End a connection that another thread is using. That thread closes the socket.
fn close(tcp: &TcpStream) {
    let _ = tcp.shutdown(Shutdown::Both);
    // On Windows a read that is already waiting would go on until its timeout.
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        #[link(name = "kernel32")]
        extern "system" {
            fn CancelIoEx(handle: usize, overlapped: *const u8) -> i32;
        }
        unsafe { CancelIoEx(tcp.as_raw_socket() as usize, std::ptr::null()) };
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut guard = self.conns.0.lock().unwrap();
        let o = &mut *guard;
        let Some(c) = o.by_client.get_mut(&self.key) else { return };
        // Not there any more if it was closed to make room.
        if let Some(i) = c.iter().position(|(id, _)| *id == self.id) {
            c.remove(i);
            o.total -= 1;
        }
        if c.is_empty() {
            o.by_client.remove(&self.key);
        }
    }
}

/// Counts something per key in fixed windows, and says when there was too much of it.
pub struct Rate {
    max: u32,
    window: Duration,
    seen: Mutex<HashMap<String, (u32, Instant)>>,
}

impl Rate {
    pub fn new((max, window): (u32, Duration)) -> Rate {
        Rate { max, window, seen: Mutex::default() }
    }

    pub fn allow(&self, key: &str) -> bool {
        let mut m = self.seen.lock().unwrap();
        m.retain(|_, (_, since)| since.elapsed() < self.window);
        // Stops at the first refusal, so one client alone can't use up what its /48 gets.
        counted(key, self.max).all(|(key, max)| {
            let e = m.entry(key.to_string()).or_insert((0, Instant::now()));
            e.0 = e.0.saturating_add(1);
            e.0 <= max
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;

    fn socket() -> Arc<TcpStream> {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        Arc::new(TcpStream::connect(l.local_addr().unwrap()).unwrap())
    }

    #[test]
    fn connection_slots_are_limited_and_freed() {
        let (c, tcp) = (Connections::new(), socket());
        let (a, b) = ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
        let mut held: Vec<Slot> = (0..MAX_CONNS_PER_CLIENT).map(|_| c.open(a, &tcp).unwrap()).collect();
        assert!(c.open(a, &tcp).is_none());
        assert!(c.open(b, &tcp).is_some());
        held.pop();
        assert!(c.open(a, &tcp).is_some());
        drop(held);
        let o = c.0.lock().unwrap();
        assert!(o.total == 0 && o.by_client.is_empty());
    }

    #[test]
    fn a_large_ipv6_network_cannot_take_all_slots() {
        let (c, tcp) = (Connections::new(), socket());
        let ip = |site: u16, net: usize| IpAddr::from([0x2001, 0xdb8, site, net as u16, 0, 0, 0, 1]);
        let max = MAX_CONNS_PER_CLIENT * SITE as usize;
        let mut held: Vec<Slot> = (0..max).map(|i| c.open(ip(0, i), &tcp).unwrap()).collect();
        assert!(c.open(ip(0, max), &tcp).is_none());
        held.push(c.open(ip(1, 0), &tcp).unwrap());
        held.swap_remove(0);
        assert!(c.open(ip(0, max), &tcp).is_some());
    }

    #[test]
    fn a_full_server_makes_room() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let _peer = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let oldest = Arc::new(l.accept().unwrap().0);
        let (c, tcp) = (Connections::new(), socket());
        let clients = MAX_CONNS / MAX_CONNS_PER_CLIENT;
        let ip = |n: usize| IpAddr::from([10, 0, 0, n as u8]);
        let mut held = vec![c.open(ip(0), &oldest).unwrap()];
        held.extend((1..MAX_CONNS).map(|i| c.open(ip(i % clients), &tcp).unwrap()));

        // A thread that waits for data on a connection that gets closed.
        let waiting = std::thread::spawn(move || (&*oldest).read(&mut [0; 1]).unwrap_or(0));
        std::thread::sleep(Duration::from_millis(100));
        // One from each of the eight, whichever goes first.
        held.extend((0..clients).map(|_| c.open(ip(99), &tcp).unwrap()));
        let closed = Instant::now();
        assert_eq!(waiting.join().unwrap(), 0);
        assert!(closed.elapsed() < Duration::from_secs(5));
        assert_eq!(c.0.lock().unwrap().total, MAX_CONNS);
        drop(held);
        let o = c.0.lock().unwrap();
        assert!(o.total == 0 && o.by_client.is_empty());
    }

    #[test]
    fn rate_is_per_key() {
        let r = Rate::new(SAVES);
        let key = |ip: &str| client_key(ip.parse().unwrap());
        assert!((0..SAVES.0).all(|_| r.allow(&key("2001:db8::1"))));
        assert!(!r.allow(&key("2001:db8::2"))); // same /64
        assert!(r.allow(&key("2001:db8:0:1::1")));
        // The rest of what the /48 gets, spread over many /64s.
        assert!((0..SAVES.0 * (SITE - 1) - 1).all(|i| r.allow(&key(&format!("2001:db8:0:{:x}::1", i + 2)))));
        assert!(!r.allow(&key("2001:db8:0:ffff::1")));
        assert!(r.allow(&key("2001:db8:1::1")) && r.allow(&key("10.0.0.1")));
    }
}
