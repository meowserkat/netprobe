//! Limits that keep one client from using up the server.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Open connections in total and per client. A browser uses up to 6, so one
/// address (which may be a whole office behind NAT) has room for about 20 people.
const MAX_CONNS: usize = 1024;
const MAX_CONNS_PER_CLIENT: usize = 128;

/// Results one client can save per window. A test takes at least 20 seconds.
const MAX_SAVES: u32 = 60;
const SAVE_WINDOW: Duration = Duration::from_secs(600);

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

#[derive(Default)]
struct Open {
    total: usize,
    by_client: HashMap<String, usize>,
    warned: Option<Instant>,
}

pub struct Connections(Mutex<Open>);

/// One counted connection; dropping it frees the slot.
pub struct Slot {
    conns: Arc<Connections>,
    key: String,
}

impl Connections {
    pub fn new() -> Arc<Connections> {
        Arc::new(Connections(Mutex::new(Open::default())))
    }

    pub fn open(self: &Arc<Self>, ip: IpAddr) -> Option<Slot> {
        let key = client_key(ip);
        let mut o = self.0.lock().unwrap();
        let mine = o.by_client.get(&key).copied().unwrap_or(0);
        if o.total >= MAX_CONNS || mine >= MAX_CONNS_PER_CLIENT {
            // At most one line a minute, so a flood can't fill the log.
            if o.warned.is_none_or(|t| t.elapsed() > Duration::from_secs(60)) {
                o.warned = Some(Instant::now());
                warn!("too many connections ({mine} from {ip}, {} in total); refusing new ones", o.total);
            }
            return None;
        }
        o.total += 1;
        o.by_client.insert(key.clone(), mine + 1);
        Some(Slot { conns: self.clone(), key })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut o = self.conns.0.lock().unwrap();
        o.total -= 1;
        if let Some(n) = o.by_client.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                o.by_client.remove(&self.key);
            }
        }
    }
}

/// Counts saved results per client in fixed windows.
pub struct Rate(Mutex<HashMap<String, (u32, Instant)>>);

impl Rate {
    pub fn new() -> Rate {
        Rate(Mutex::new(HashMap::new()))
    }

    pub fn allow(&self, ip: IpAddr) -> bool {
        let mut m = self.0.lock().unwrap();
        m.retain(|_, (_, since)| since.elapsed() < SAVE_WINDOW);
        let e = m.entry(client_key(ip)).or_insert((0, Instant::now()));
        e.0 = e.0.saturating_add(1);
        e.0 <= MAX_SAVES
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_slots_are_limited_and_freed() {
        let c = Connections::new();
        let (a, b) = ("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
        let mut held: Vec<Slot> = (0..MAX_CONNS_PER_CLIENT).map(|_| c.open(a).unwrap()).collect();
        assert!(c.open(a).is_none());
        assert!(c.open(b).is_some());
        held.pop();
        assert!(c.open(a).is_some());
        drop(held);
        let o = c.0.lock().unwrap();
        assert!(o.total == 0 && o.by_client.is_empty());
    }

    #[test]
    fn saves_are_limited_per_client() {
        let r = Rate::new();
        let ip = "2001:db8::1".parse().unwrap();
        assert!((0..MAX_SAVES).all(|_| r.allow(ip)));
        assert!(!r.allow("2001:db8::2".parse().unwrap())); // same /64
        assert!(r.allow("2001:db8:0:1::1".parse().unwrap()));
    }
}
