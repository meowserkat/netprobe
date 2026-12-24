//! Admin authentication: one user ("admin"), a PBKDF2-hashed password on disk,
//! in-memory login sessions (cookie) and a lockout after repeated failures.
//!
//! The admin password replaces the admin token used in 0.0.2-0.0.5: on first
//! start of this version an existing `admin-token` becomes the password.

use crate::certs::{self, Paths};
use crate::tls;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};

pub const USER: &str = "admin";
const ITER: u32 = 210_000;
const SESSION_TTL: Duration = Duration::from_secs(12 * 3600);
const MAX_FAILS: u32 = 8;
const LOCKOUT: Duration = Duration::from_secs(15 * 60);
pub const MIN_PASSWORD: usize = 8;

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn hash_password(pw: &str) -> io::Result<String> {
    let mut salt = [0u8; 16];
    tls::random_bytes(&mut salt)?;
    let mut out = [0u8; 32];
    tls::pbkdf2_sha256(pw.as_bytes(), &salt, ITER, &mut out)?;
    Ok(format!("pbkdf2-sha256${ITER}${}${}", hex(&salt), hex(&out)))
}

pub fn verify_password(pw: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.trim().split('$').collect();
    let [alg, iter, salt, hash] = parts[..] else { return false };
    let (Ok(iter), Some(salt), Some(hash)) = (iter.parse::<u32>(), unhex(salt), unhex(hash)) else { return false };
    if alg != "pbkdf2-sha256" || hash.is_empty() || iter == 0 {
        return false;
    }
    let mut out = vec![0u8; hash.len()];
    tls::pbkdf2_sha256(pw.as_bytes(), &salt, iter, &mut out).is_ok() && ct_eq(&out, &hash)
}

/// A readable random password, e.g. `kq7m-x3bt-9hwe-p2rf` (~80 bits).
pub fn random_password() -> io::Result<String> {
    const ALPHA: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut raw = [0u8; 16];
    tls::random_bytes(&mut raw)?;
    let chars: Vec<char> = raw.iter().map(|b| ALPHA[*b as usize % ALPHA.len()] as char).collect();
    Ok(chars.chunks(4).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join("-"))
}

/// How the admin password was set up at startup (decides what gets printed).
pub enum Origin {
    Existing,
    FromFlag,
    Generated(String),
    MigratedFromToken(String),
}

/// Load the password hash, creating it if needed.
pub fn init_password(p: &Paths, flag: Option<String>) -> io::Result<(String, Origin)> {
    if let Some(pw) = flag.filter(|s| !s.is_empty()) {
        let h = hash_password(&pw)?;
        certs::write_private(&p.password(), h.as_bytes())?;
        return Ok((h, Origin::FromFlag));
    }
    if let Ok(h) = fs::read_to_string(p.password()) {
        if h.trim().starts_with("pbkdf2-sha256$") {
            return Ok((h.trim().to_string(), Origin::Existing));
        }
    }
    if let Ok(tok) = fs::read_to_string(p.token()) {
        let tok = tok.trim().to_string();
        if !tok.is_empty() {
            let h = hash_password(&tok)?;
            certs::write_private(&p.password(), h.as_bytes())?;
            let _ = fs::remove_file(p.token());
            return Ok((h, Origin::MigratedFromToken(tok)));
        }
    }
    let pw = random_password()?;
    let h = hash_password(&pw)?;
    certs::write_private(&p.password(), h.as_bytes())?;
    Ok((h, Origin::Generated(pw)))
}

/// Replace the password on disk (used by `netprobe reset-password`).
pub fn write_password(p: &Paths, pw: &str) -> io::Result<()> {
    let h = hash_password(pw)?;
    certs::write_private(&p.password(), h.as_bytes())
}

pub enum LoginError {
    Wrong,
    Locked(u64),
}

pub struct Auth {
    hash: RwLock<String>,
    sessions: Mutex<HashMap<String, Instant>>,
    fails: Mutex<HashMap<String, (u32, Instant)>>,
}

impl Auth {
    pub fn new(hash: String) -> Auth {
        Auth { hash: RwLock::new(hash), sessions: Mutex::new(HashMap::new()), fails: Mutex::new(HashMap::new()) }
    }

    fn check(&self, user: &str, pw: &str) -> bool {
        let user_ok = ct_eq(user.as_bytes(), USER.as_bytes());
        let pw_ok = verify_password(pw, &self.hash.read().unwrap());
        user_ok & pw_ok
    }

    /// Check a password for a client, counting failures towards the lockout.
    ///
    /// One check runs at a time: guesses sent in parallel would otherwise all be
    /// checked before the first failure is counted. It also keeps a flood of
    /// guesses from using more than one CPU core.
    pub fn verify(&self, client: &str, user: &str, pw: &str) -> Result<(), LoginError> {
        let mut fails = self.fails.lock().unwrap();
        fails.retain(|_, (_, since)| since.elapsed() < LOCKOUT);
        if let Some((n, since)) = fails.get(client) {
            if *n >= MAX_FAILS {
                return Err(LoginError::Locked(LOCKOUT.saturating_sub(since.elapsed()).as_secs() + 1));
            }
        }
        if self.check(user, pw) {
            fails.remove(client);
            return Ok(());
        }
        let e = fails.entry(client.to_string()).or_insert((0, Instant::now()));
        e.0 += 1;
        if e.0 >= MAX_FAILS {
            e.1 = Instant::now();
            return Err(LoginError::Locked(LOCKOUT.as_secs()));
        }
        Err(LoginError::Wrong)
    }

    /// Check credentials for a client; returns a new session token on success.
    pub fn login(&self, client: &str, user: &str, pw: &str) -> Result<String, LoginError> {
        self.verify(client, user, pw)?;
        self.new_session()
    }

    /// Basic-auth style check for API clients (curl), with the same lockout.
    pub fn check_basic(&self, client: &str, header: &str) -> bool {
        let Some(enc) = header.strip_prefix("Basic ") else { return false };
        let Some(dec) = b64decode(enc.trim()) else { return false };
        let Ok(s) = String::from_utf8(dec) else { return false };
        let Some((u, p)) = s.split_once(':') else { return false };
        self.verify(client, u, p).is_ok()
    }

    fn new_session(&self) -> Result<String, LoginError> {
        let mut raw = [0u8; 32];
        tls::random_bytes(&mut raw).map_err(|_| LoginError::Wrong)?;
        let t = hex(&raw);
        let mut s = self.sessions.lock().unwrap();
        s.retain(|_, exp| *exp > Instant::now());
        s.insert(t.clone(), Instant::now() + SESSION_TTL);
        Ok(t)
    }

    /// Valid sessions are extended on use (sliding expiry).
    pub fn session_valid(&self, token: &str) -> bool {
        if token.len() != 64 {
            return false;
        }
        let mut s = self.sessions.lock().unwrap();
        match s.get_mut(token) {
            Some(exp) if *exp > Instant::now() => {
                *exp = Instant::now() + SESSION_TTL;
                true
            }
            Some(_) => {
                s.remove(token);
                false
            }
            None => false,
        }
    }

    pub fn logout(&self, token: &str) {
        self.sessions.lock().unwrap().remove(token);
    }

    /// Change the password; signs out every other session.
    pub fn change_password(&self, p: &Paths, keep_session: &str, new: &str) -> io::Result<()> {
        let h = hash_password(new)?;
        certs::write_private(&p.password(), h.as_bytes())?;
        *self.hash.write().unwrap() = h;
        self.sessions.lock().unwrap().retain(|t, _| t == keep_session);
        Ok(())
    }
}

pub fn b64decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        } as u32)
    };
    let bytes: Vec<u8> = s.bytes().filter(|&c| c != b'=').collect();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            n |= val(c)? << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_roundtrip() {
        let h = hash_password("correct horse").unwrap();
        assert!(verify_password("correct horse", &h));
        assert!(!verify_password("wrong", &h));
        assert!(!verify_password("x", "garbage"));
    }

    #[test]
    fn base64() {
        assert_eq!(b64decode("YWRtaW46cGFzcw==").unwrap(), b"admin:pass");
    }

    #[test]
    fn lockout() {
        let a = Auth::new(hash_password("pw123456").unwrap());
        for _ in 0..MAX_FAILS - 1 {
            assert!(matches!(a.login("1.2.3.4", "admin", "no"), Err(LoginError::Wrong)));
        }
        assert!(matches!(a.login("1.2.3.4", "admin", "no"), Err(LoginError::Locked(_))));
        assert!(matches!(a.login("1.2.3.4", "admin", "pw123456"), Err(LoginError::Locked(_))));
        assert!(a.login("5.6.7.8", "admin", "pw123456").is_ok());
    }

    #[test]
    fn lockout_holds_for_parallel_guesses() {
        let a = Auth::new(hash_password("pw123456").unwrap());
        std::thread::scope(|s| {
            for _ in 0..40 {
                s.spawn(|| a.login("1.2.3.4", "admin", "no").is_ok());
            }
        });
        assert_eq!(a.fails.lock().unwrap()["1.2.3.4"].0, MAX_FAILS);
        assert!(matches!(a.login("1.2.3.4", "admin", "pw123456"), Err(LoginError::Locked(_))));
    }
}
