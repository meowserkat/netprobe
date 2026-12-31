//! UDP packet-loss test: echo responder (server) and measuring client.
//!
//! Wire format (big-endian), minimum 28 bytes, padded to the requested size:
//!   0..4   magic  b"NPRB"
//!   4..12  session id (u64, random per client run)
//!   12..16 sequence number (u32; u32::MAX = stats query, not counted)
//!   16..24 client send timestamp (u64 ns since client start)
//!   24..28 server: packets received for this session so far (u32)
//!
//! Clients always send 0 in bytes 24..28 and the server's count is never 0, so
//! the server can tell probes from replies. It ignores replies: otherwise one
//! packet with a forged sender could make servers echo to each other forever.
//!
//! Because the server reports how many probes it received, the client can
//! split loss into upstream (client→server) and downstream (server→client).

use crate::limits::{client_key, counted};
use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAGIC: &[u8; 4] = b"NPRB";
const HDR: usize = 28;
const QUERY: u32 = u32::MAX;
/// Client runs tracked at once, and how long an idle one is remembered.
const MAX_SESSIONS: usize = 100_000;
const SESSION_IDLE: Duration = Duration::from_secs(120);
/// The same while the table is full, so that forged senders can't keep it full.
const SESSION_IDLE_FULL: Duration = Duration::from_secs(5);
const MAX_SESSIONS_PER_CLIENT: u32 = 100;

struct Echo {
    sessions: HashMap<(SocketAddr, u64), (u32, Instant)>,
    /// Number of sessions of each client.
    clients: HashMap<String, u32>,
    pruned: Instant,
}

impl Echo {
    fn new() -> Echo {
        Echo { sessions: HashMap::new(), clients: HashMap::new(), pruned: Instant::now() }
    }

    /// Fill in the count for a probe. False means the packet gets no answer.
    fn handle(&mut self, pkt: &mut [u8], peer: SocketAddr, now: Instant) -> bool {
        if pkt.len() < HDR || &pkt[0..4] != MAGIC || pkt[24..28] != [0; 4] {
            return false;
        }
        let sid = u64::from_be_bytes(pkt[4..12].try_into().unwrap());
        let seq = u32::from_be_bytes(pkt[12..16].try_into().unwrap());
        // Drop old runs every so often, or every second while the table is full.
        let (every, idle) = if self.sessions.len() >= MAX_SESSIONS { (1, SESSION_IDLE_FULL) } else { (30, SESSION_IDLE) };
        if now.duration_since(self.pruned) >= Duration::from_secs(every) {
            self.pruned = now;
            self.sessions.retain(|_, (_, seen)| now.duration_since(*seen) < idle);
            self.clients.clear();
            for (peer, _) in self.sessions.keys() {
                for (key, _) in counted(&client_key(peer.ip().to_canonical()), 0) {
                    *self.clients.entry(key.to_string()).or_default() += 1;
                }
            }
        }
        let key = (peer, sid);
        if seq == QUERY {
            // A run the server never heard from has nothing to report.
            let Some((count, _)) = self.sessions.get(&key) else { return false };
            pkt[24..28].copy_from_slice(&count.to_be_bytes());
            return true;
        }
        if !self.sessions.contains_key(&key) {
            if self.sessions.len() >= MAX_SESSIONS {
                return false;
            }
            let client = client_key(peer.ip().to_canonical());
            if counted(&client, MAX_SESSIONS_PER_CLIENT).any(|(key, max)| self.clients.get(key).is_some_and(|n| *n >= max)) {
                return false;
            }
            for (key, _) in counted(&client, 0) {
                *self.clients.entry(key.to_string()).or_default() += 1;
            }
        }
        let entry = self.sessions.entry(key).or_insert((0, now));
        *entry = (entry.0.saturating_add(1), now);
        pkt[24..28].copy_from_slice(&entry.0.to_be_bytes());
        true
    }
}

pub fn serve(sock: UdpSocket) {
    let mut echo = Echo::new();
    let mut buf = [0u8; 65535];
    loop {
        let Ok((n, peer)) = sock.recv_from(&mut buf) else { continue };
        if echo.handle(&mut buf[..n], peer, Instant::now()) {
            let _ = sock.send_to(&buf[..n], peer);
        }
    }
}

pub struct ClientConfig {
    pub count: u32,
    pub interval_ms: u64,
    pub size: usize,
    pub timeout_ms: u64,
}

#[derive(Default)]
struct RecvState {
    rtt_ns: Vec<Option<u64>>,
    duplicates: u32,
    reordered: u32,
    highest_seq: Option<u32>,
    server_count: u32,
    query_reply: Option<u32>,
}

fn encode(buf: &mut [u8], sid: u64, seq: u32, ts: u64) {
    buf[0..4].copy_from_slice(MAGIC);
    buf[4..12].copy_from_slice(&sid.to_be_bytes());
    buf[12..16].copy_from_slice(&seq.to_be_bytes());
    buf[16..24].copy_from_slice(&ts.to_be_bytes());
    buf[24..28].copy_from_slice(&0u32.to_be_bytes());
}

/// A socket of the same family as the target; IPv4 when the name has both.
fn connect(target: &str) -> io::Result<UdpSocket> {
    let addrs: Vec<SocketAddr> = target.to_socket_addrs()?.collect();
    let addr = *addrs.iter().find(|a| a.is_ipv4()).or(addrs.first()).ok_or_else(|| io::Error::other("no address for that name"))?;
    let sock = UdpSocket::bind(if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })?;
    sock.connect(addr)?;
    Ok(sock)
}

pub fn client(target: &str, cfg: ClientConfig) -> io::Result<()> {
    let size = cfg.size.clamp(HDR, 1472);
    let count = cfg.count.clamp(1, QUERY - 1);
    let sock = connect(target)?;
    sock.set_read_timeout(Some(Duration::from_millis(100)))?;

    let sid = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64
        ^ (std::process::id() as u64).rotate_left(32);
    let start = Instant::now();
    let state = Arc::new(Mutex::new(RecvState { rtt_ns: vec![None; count as usize], ..Default::default() }));
    let done = Arc::new(AtomicBool::new(false));

    let rx = {
        let sock = sock.try_clone()?;
        let state = state.clone();
        let done = done.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while !done.load(Ordering::Relaxed) {
                let n = match sock.recv(&mut buf) {
                    Ok(n) => n,
                    Err(_) => continue,
                };
                let now = start.elapsed().as_nanos() as u64;
                if n < HDR || &buf[0..4] != MAGIC || u64::from_be_bytes(buf[4..12].try_into().unwrap()) != sid {
                    continue;
                }
                let seq = u32::from_be_bytes(buf[12..16].try_into().unwrap());
                let ts = u64::from_be_bytes(buf[16..24].try_into().unwrap());
                let srv = u32::from_be_bytes(buf[24..28].try_into().unwrap());
                let mut s = state.lock().unwrap();
                if seq == QUERY {
                    s.query_reply = Some(srv);
                    continue;
                }
                s.server_count = s.server_count.max(srv);
                let Some(slot) = s.rtt_ns.get(seq as usize).copied() else { continue };
                if slot.is_some() {
                    s.duplicates += 1;
                    continue;
                }
                s.rtt_ns[seq as usize] = Some(now.saturating_sub(ts));
                match s.highest_seq {
                    Some(h) if seq < h => s.reordered += 1,
                    _ => s.highest_seq = Some(seq),
                }
            }
        })
    };

    eprintln!(
        "netprobe: {count} UDP probes of {size} B to {target} every {} ms (~{:.1} s)",
        cfg.interval_ms,
        count as f64 * cfg.interval_ms as f64 / 1000.0
    );
    let mut buf = vec![0u8; size];
    let interval = Duration::from_millis(cfg.interval_ms);
    let mut send_errors = 0u32;
    for seq in 0..count {
        // Deadline scheduling so send jitter doesn't accumulate drift.
        let due = start + interval * seq;
        let now = Instant::now();
        if due > now {
            std::thread::sleep(due - now);
        }
        encode(&mut buf, sid, seq, start.elapsed().as_nanos() as u64);
        if sock.send(&buf).is_err() {
            send_errors += 1;
        }
        if count >= 20 && seq % (count / 20) == 0 {
            eprint!("\r  sending… {:>3}%", seq as u64 * 100 / count as u64);
        }
    }
    eprintln!("\r  sending… 100%  — waiting {} ms for stragglers", cfg.timeout_ms);
    std::thread::sleep(Duration::from_millis(cfg.timeout_ms));

    // Ask the server for its authoritative received count (a few tries).
    let mut q = vec![0u8; HDR];
    for _ in 0..5 {
        encode(&mut q, sid, QUERY, 0);
        let _ = sock.send(&q);
        std::thread::sleep(Duration::from_millis(300));
        if state.lock().unwrap().query_reply.is_some() {
            break;
        }
    }
    done.store(true, Ordering::Relaxed);
    let _ = rx.join();

    let s = state.lock().unwrap();
    let sent = count - send_errors;
    let rtts: Vec<f64> = s.rtt_ns.iter().flatten().map(|&n| n as f64 / 1e6).collect();
    let received = rtts.len() as u32;
    let server_rx = s.query_reply.unwrap_or(s.server_count).min(sent).max(received);
    let up_lost = sent - server_rx;
    let down_lost = server_rx - received;
    let pct = |a: u32, b: u32| if b == 0 { 0.0 } else { a as f64 * 100.0 / b as f64 };

    println!();
    println!("  Packets sent        {sent}");
    println!("  Received by server  {server_rx}{}", if s.query_reply.is_none() { "  (estimate — stats query unanswered)" } else { "" });
    println!("  Received back       {received}");
    println!("  Upstream loss       {:>6.2} %  ({up_lost})", pct(up_lost, sent));
    println!("  Downstream loss     {:>6.2} %  ({down_lost})", pct(down_lost, server_rx));
    println!("  Total loss          {:>6.2} %  ({})", pct(sent - received, sent), sent - received);
    println!("  Duplicates          {}", s.duplicates);
    println!("  Out of order        {}", s.reordered);
    if !rtts.is_empty() {
        let mut sorted = rtts.clone();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let avg = rtts.iter().sum::<f64>() / rtts.len() as f64;
        let jitter = if rtts.len() > 1 {
            rtts.windows(2).map(|w| (w[1] - w[0]).abs()).sum::<f64>() / (rtts.len() - 1) as f64
        } else {
            0.0
        };
        let p = |q: f64| sorted[((sorted.len() - 1) as f64 * q).round() as usize];
        println!("  RTT min/avg/max     {:.3} / {:.3} / {:.3} ms", sorted[0], avg, sorted[sorted.len() - 1]);
        println!("  RTT p50/p95/p99     {:.3} / {:.3} / {:.3} ms", p(0.5), p(0.95), p(0.99));
        println!("  Jitter (mean Δ)     {:.3} ms", jitter);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_connects_over_both_families() {
        assert!(connect("127.0.0.1:9001").is_ok());
        // Some containers have no IPv6 at all.
        if UdpSocket::bind("[::1]:0").is_ok() {
            assert!(connect("[::1]:9001").is_ok());
        }
    }

    #[test]
    fn answers_probes_but_never_replies() {
        let (mut e, peer, now) = (Echo::new(), "10.0.0.1:9001".parse().unwrap(), Instant::now());
        let mut p = [0u8; HDR];
        encode(&mut p, 7, QUERY, 0);
        assert!(!e.handle(&mut p, peer, now)); // nothing received yet
        encode(&mut p, 7, 0, 0);
        assert!(e.handle(&mut p, peer, now));
        assert_eq!(p[24..28], 1u32.to_be_bytes());
        assert!(!e.handle(&mut p, peer, now)); // our own reply, bounced back
        encode(&mut p, 7, QUERY, 0);
        assert!(e.handle(&mut p, peer, now));
        assert_eq!(p[24..28], 1u32.to_be_bytes());
        assert!(!e.handle(&mut p, peer, now));
    }

    #[test]
    fn one_client_cannot_use_up_the_sessions() {
        let (mut e, now) = (Echo::new(), Instant::now());
        let mut probe = |peer: &str, sid: u32, now| {
            let mut p = [0u8; HDR];
            encode(&mut p, sid as u64, 0, 0);
            e.handle(&mut p, peer.parse().unwrap(), now)
        };
        assert!((0..MAX_SESSIONS_PER_CLIENT).all(|sid| probe("10.0.0.1:5000", sid, now)));
        assert!(!probe("10.0.0.1:5001", 1000, now));
        assert!(probe("10.0.0.1:5000", 0, now)); // a run that is under way goes on
        assert!(probe("10.0.0.2:5000", 1000, now));
        assert!((0..MAX_SESSIONS_PER_CLIENT * 4).all(|i| probe(&format!("[2001:db8:0:{i:x}::1]:5000"), 1, now)));
        assert!(!probe("[2001:db8:0:ffff::1]:5000", 1, now)); // same /48
        assert!(probe("10.0.0.1:5001", 1000, now + SESSION_IDLE)); // room again
    }
}
