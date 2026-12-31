//! Admin authentication: one user ("admin"), a scrypt-hashed password on disk,
//! in-memory login sessions (cookie) and a lockout after repeated failures.
//!
//! The admin password replaces the admin token used in 0.0.2-0.0.5: on first
//! start of this version an existing `admin-token` becomes the password.

use crate::certs::{self, Paths};
use crate::limits::counted;
use crate::tls;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::sync::{Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

pub const USER: &str = "admin";
/// scrypt cost, as recommended by OWASP: 128 MB of memory for every guess.
const SCRYPT_N: u64 = 1 << 17;
const SCRYPT_R: u64 = 8;
const SCRYPT_P: u64 = 1;
const SESSION_TTL: Duration = Duration::from_secs(12 * 3600);
const MAX_FAILS: u32 = 8;
const LOCKOUT: Duration = Duration::from_secs(15 * 60);
pub const MIN_PASSWORD: usize = 8;
/// Passwords checked at once, and how long a sign-in waits for its turn.
const MAX_CHECKS: usize = 2;
const CHECK_WAIT: Duration = Duration::from_secs(10);
/// The admin password for the first start. Other users can read a command line, but not this.
pub const PASSWORD_VAR: &str = "NETPROBE_ADMIN_PASSWORD";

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

/// Hash a password with scrypt and a random salt: `scrypt$N$r$p$salt$hash`.
pub fn hash_password(pw: &str) -> io::Result<String> {
    let mut salt = [0u8; 16];
    tls::random_bytes(&mut salt)?;
    let mut out = [0u8; 32];
    tls::scrypt(pw.as_bytes(), &salt, SCRYPT_N, SCRYPT_R, SCRYPT_P, &mut out)?;
    Ok(format!("scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${}${}", hex(&salt), hex(&out)))
}

/// Check a password against a scrypt hash, or a PBKDF2 one from 0.0.13 and earlier.
pub fn verify_password(pw: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.trim().split('$').collect();
    let (salt, hash) = match parts[..] {
        ["scrypt", _, _, _, salt, hash] | ["pbkdf2-sha256", _, salt, hash] => (unhex(salt), unhex(hash)),
        _ => return false,
    };
    let (Some(salt), Some(hash)) = (salt, hash) else { return false };
    if hash.is_empty() {
        return false;
    }
    let mut out = vec![0u8; hash.len()];
    let num = |i: usize| parts[i].parse::<u64>().unwrap_or(0);
    let done = if parts[0] == "scrypt" {
        let (n, r, p) = (num(1), num(2), num(3));
        // Limits keep a damaged file from using up the memory.
        (2..=1 << 20).contains(&n) && (1..=16).contains(&r) && (1..=16).contains(&p) && tls::scrypt(pw.as_bytes(), &salt, n, r, p, &mut out).is_ok()
    } else {
        let iter = num(1) as u32;
        iter > 0 && tls::pbkdf2_sha256(pw.as_bytes(), &salt, iter, &mut out).is_ok()
    };
    done && ct_eq(&out, &hash)
}

fn is_outdated(stored: &str) -> bool {
    !stored.starts_with(&format!("scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}$"))
}

/// The saved hash, if there is a usable one.
pub fn load_hash(p: &Paths) -> Option<String> {
    let h = fs::read_to_string(p.password()).ok()?;
    let h = h.trim();
    (h.starts_with("scrypt$") || h.starts_with("pbkdf2-sha256$")).then(|| h.to_string())
}

/// A readable random password, e.g. `kq7m-x3bt-9hwe-p2rf` (~80 bits).
pub fn random_password() -> io::Result<String> {
    const ALPHA: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";
    let mut raw = [0u8; 16];
    tls::random_bytes(&mut raw)?;
    let chars: Vec<char> = raw.iter().map(|b| ALPHA[*b as usize % ALPHA.len()] as char).collect();
    Ok(chars.chunks(4).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join("-"))
}

#[cfg(windows)]
pub const NOT_SET: &str = "No admin password has been set yet. Set one on the server, from an administrator PowerShell: & 'C:\\Program Files\\netprobe\\netprobe.exe' reset-password";
#[cfg(not(windows))]
pub const NOT_SET: &str = "No admin password has been set yet. Set one on the server with: sudo netprobe reset-password";

/// How the admin password was set up at startup (decides what gets printed).
pub enum Origin {
    Existing,
    FromFlag,
    Generated(String),
    MigratedFromToken,
    /// Running as a service without a password: nobody can sign in yet.
    NotSet,
}

/// Load the password hash, creating it if needed. A service has no console to
/// show a generated password on, and it doesn't belong in a log file, so a
/// service waits for one to be set instead.
pub fn init_password(p: &Paths, flag: Option<String>, service: bool) -> io::Result<(Option<String>, Origin)> {
    // First, so an old password in a start command never undoes a newer one.
    if let Some(h) = load_hash(p) {
        return Ok((Some(h), Origin::Existing));
    }
    if let Some(pw) = flag.filter(|s| !s.is_empty()) {
        if pw.chars().count() < MIN_PASSWORD {
            return Err(io::Error::other(format!("it needs at least {MIN_PASSWORD} characters")));
        }
        let h = hash_password(&pw)?;
        certs::write_private(&p.password(), h.as_bytes())?;
        return Ok((Some(h), Origin::FromFlag));
    }
    if let Ok(tok) = fs::read_to_string(p.token()) {
        let tok = tok.trim().to_string();
        if !tok.is_empty() {
            let h = hash_password(&tok)?;
            certs::write_private(&p.password(), h.as_bytes())?;
            let _ = fs::remove_file(p.token());
            return Ok((Some(h), Origin::MigratedFromToken));
        }
    }
    if service {
        return Ok((None, Origin::NotSet));
    }
    let pw = random_password()?;
    let h = hash_password(&pw)?;
    certs::write_private(&p.password(), h.as_bytes())?;
    Ok((Some(h), Origin::Generated(pw)))
}

/// Replace the password on disk (used by `netprobe reset-password`).
pub fn write_password(p: &Paths, pw: &str) -> io::Result<()> {
    let h = hash_password(pw)?;
    certs::write_private(&p.password(), h.as_bytes())
}

pub enum LoginError {
    Wrong,
    Locked(u64),
    /// No admin password has been set yet.
    NotSet,
    /// Too many passwords are being checked right now.
    Busy,
}

/// A client's turn to have a password checked; dropping it lets the next one in.
struct Turn<'a>(&'a Auth, String);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.0.checking.lock().unwrap().remove(&self.1);
        self.0.turn_over.notify_all();
    }
}

pub struct Auth {
    paths: Paths,
    hash: RwLock<Option<String>>,
    /// Token to the client that signed in, and when the session ends.
    sessions: Mutex<HashMap<String, (String, Instant)>>,
    fails: Mutex<HashMap<String, (u32, Instant)>>,
    /// Clients whose password is being checked.
    checking: Mutex<HashSet<String>>,
    turn_over: Condvar,
}

impl Auth {
    pub fn new(paths: Paths, hash: Option<String>) -> Auth {
        Auth {
            paths,
            hash: RwLock::new(hash),
            sessions: Mutex::default(),
            fails: Mutex::default(),
            checking: Mutex::default(),
            turn_over: Condvar::new(),
        }
    }

    /// Pick up a password set by `netprobe reset-password` while running, and
    /// sign everyone out when it changed.
    fn reload(&self) {
        let mut hash = self.hash.write().unwrap();
        let Some(saved) = load_hash(&self.paths) else { return };
        if hash.as_ref() != Some(&saved) {
            *hash = Some(saved);
            self.sessions.lock().unwrap().clear();
            info!("the admin password was changed on the server");
        }
    }

    /// The saved hash that this password belongs to.
    fn check(&self, user: &str, pw: &str) -> Result<String, LoginError> {
        let hash = self.hash.read().unwrap().clone().ok_or(LoginError::NotSet)?;
        let user_ok = ct_eq(user.as_bytes(), USER.as_bytes());
        if !(user_ok & verify_password(pw, &hash)) {
            return Err(LoginError::Wrong);
        }
        if is_outdated(&hash) {
            match self.upgrade_hash(pw, &hash) {
                Ok(Some(new)) => return Ok(new),
                Ok(None) => {}
                Err(e) => warn!("could not save the admin password with the newer hash: {e}"),
            }
        }
        Ok(hash)
    }

    /// Replace a hash from an older version, now that the password is known.
    fn upgrade_hash(&self, pw: &str, old: &str) -> io::Result<Option<String>> {
        let new = hash_password(pw)?;
        let mut hash = self.hash.write().unwrap();
        if hash.as_deref() != Some(old) || load_hash(&self.paths).as_deref() != Some(old) {
            return Ok(None);
        }
        certs::write_private(&self.paths.password(), new.as_bytes())?;
        *hash = Some(new.clone());
        Ok(Some(new))
    }

    /// Wrong passwords from this client so far, or an error while it is locked.
    fn failures(&self, client: &str) -> Result<u32, LoginError> {
        let mut fails = self.fails.lock().unwrap();
        fails.retain(|_, (_, since)| since.elapsed() < LOCKOUT);
        for (key, max) in counted(client, MAX_FAILS) {
            if let Some((_, since)) = fails.get(key).filter(|(n, _)| *n >= max) {
                return Err(LoginError::Locked(LOCKOUT.saturating_sub(since.elapsed()).as_secs() + 1));
            }
        }
        Ok(fails.get(client).map_or(0, |(n, _)| *n))
    }

    /// Wait for a turn. Each check uses 128 MB and a CPU core, so few run at once.
    /// One place is kept for clients without a wrong password, so that a flood of
    /// guesses doesn't keep the admin waiting.
    fn turn(&self, client: &str, failed: bool) -> Result<Turn<'_>, LoginError> {
        let max = if failed { MAX_CHECKS - 1 } else { MAX_CHECKS };
        let wait = |c: &mut HashSet<String>| c.len() >= max || c.contains(client);
        let (mut checking, waited) = self.turn_over.wait_timeout_while(self.checking.lock().unwrap(), CHECK_WAIT, wait).unwrap();
        if waited.timed_out() {
            return Err(LoginError::Busy);
        }
        checking.insert(client.to_string());
        Ok(Turn(self, client.to_string()))
    }

    /// Check a password for a client, counting failures towards the lockout.
    /// Returns the saved hash it belongs to, for `new_session` and `change_password`.
    ///
    /// A client has one check at a time: guesses sent in parallel would otherwise
    /// all be checked before the first failure is counted.
    pub fn verify(&self, client: &str, user: &str, pw: &str) -> Result<String, LoginError> {
        let failed = self.failures(client)? > 0;
        let _turn = self.turn(client, failed)?;
        self.failures(client)?; // may have been locked while waiting
        self.reload();
        let checked = self.check(user, pw);
        let mut fails = self.fails.lock().unwrap();
        match checked {
            Ok(_) => {
                fails.remove(client);
            }
            Err(LoginError::Wrong) => {
                let mut locked = false;
                for (key, max) in counted(client, MAX_FAILS) {
                    let e = fails.entry(key.to_string()).or_insert((0, Instant::now()));
                    e.0 += 1;
                    if e.0 >= max {
                        e.1 = Instant::now();
                        locked = true;
                    }
                }
                if locked {
                    return Err(LoginError::Locked(LOCKOUT.as_secs()));
                }
            }
            Err(_) => {}
        }
        checked
    }

    /// Check credentials for a client; returns a new session token on success.
    pub fn login(&self, client: &str, user: &str, pw: &str) -> Result<String, LoginError> {
        let verified = self.verify(client, user, pw)?;
        self.new_session(client, &verified)
    }

    /// Basic-auth style check for API clients (curl), with the same lockout.
    /// Returns the saved hash the password belongs to.
    pub fn check_basic(&self, client: &str, header: &str) -> Option<String> {
        let s = String::from_utf8(b64decode(header.strip_prefix("Basic ")?.trim())?).ok()?;
        let (u, p) = s.split_once(':')?;
        self.verify(client, u, p).ok()
    }

    /// Is this still the saved hash?
    pub fn is_current(&self, verified: &str) -> bool {
        self.reload();
        self.hash.read().unwrap().as_deref() == Some(verified)
    }

    /// Start a session for a client whose password belonged to the hash `verified`.
    pub fn new_session(&self, client: &str, verified: &str) -> Result<String, LoginError> {
        let mut raw = [0u8; 32];
        tls::random_bytes(&mut raw).map_err(|_| LoginError::Wrong)?;
        let t = hex(&raw);
        // Held until the session is in, so a password change either comes first and is
        // seen here, or comes later and removes the session.
        let hash = self.hash.read().unwrap();
        if hash.as_deref() != Some(verified) {
            return Err(LoginError::Wrong);
        }
        let mut s = self.sessions.lock().unwrap();
        s.retain(|_, (_, exp)| *exp > Instant::now());
        s.insert(t.clone(), (client.to_string(), Instant::now() + SESSION_TTL));
        Ok(t)
    }

    /// Valid sessions are extended on use (sliding expiry). A session only works for
    /// the client that signed in: browsers also send the cookie to other apps on this host.
    pub fn session_valid(&self, client: &str, token: &str) -> bool {
        if token.len() != 64 || !self.sessions.lock().unwrap().contains_key(token) {
            return false;
        }
        self.reload();
        let mut s = self.sessions.lock().unwrap();
        match s.get_mut(token) {
            Some((owner, _)) if owner != client => false,
            Some((_, exp)) if *exp > Instant::now() => {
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

    /// Change the password and sign everyone out. `verified` is the hash the current
    /// password belonged to; returns the new one.
    pub fn change_password(&self, verified: &str, new: &str) -> io::Result<String> {
        let h = hash_password(new)?;
        let mut hash = self.hash.write().unwrap();
        // `reset-password` may have run since the current password was checked.
        if hash.as_deref() != Some(verified) || load_hash(&self.paths).as_deref() != Some(verified) {
            return Err(io::Error::other("the password was changed somewhere else in the meantime; sign in again"));
        }
        certs::write_private(&self.paths.password(), h.as_bytes())?;
        *hash = Some(h.clone());
        self.sessions.lock().unwrap().clear();
        Ok(h)
    }
}

pub fn b64encode(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            out.push(if i <= c.len() { ALPHABET[(n >> (18 - 6 * i)) as usize & 63] as char } else { '=' });
        }
    }
    out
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

    /// A folder with a saved password, and the Auth that goes with it.
    fn auth(name: &str, pw: &str) -> Auth {
        let dir = std::env::temp_dir().join(format!("netprobe-test-auth-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        certs::create_data_dir(&dir).unwrap();
        let p = Paths { dir };
        write_password(&p, pw).unwrap();
        let hash = load_hash(&p);
        Auth::new(p, hash)
    }

    #[test]
    fn old_hash_is_upgraded_at_sign_in() {
        let a = auth("upgrade", "x");
        // Made by 0.0.13 for "old password", with fewer rounds.
        let mut out = [0u8; 32];
        tls::pbkdf2_sha256(b"old password", b"salt", 1000, &mut out).unwrap();
        let old = format!("pbkdf2-sha256$1000${}${}", hex(b"salt"), hex(&out));
        certs::write_private(&a.paths.password(), old.as_bytes()).unwrap();
        assert!(matches!(a.login("ip", "admin", "wrong"), Err(LoginError::Wrong)));
        assert_eq!(load_hash(&a.paths), Some(old));
        assert!(a.login("ip", "admin", "old password").is_ok());
        assert!(load_hash(&a.paths).unwrap().starts_with("scrypt$131072$8$1$"));
        assert!(a.login("ip", "admin", "old password").is_ok());
        fs::remove_dir_all(&a.paths.dir).unwrap();
    }

    #[test]
    fn reset_while_running() {
        let a = auth("reset", "first pass");
        let s = a.login("ip", "admin", "first pass").ok().unwrap();
        assert!(a.session_valid("ip", &s));
        assert!(!a.session_valid("other ip", &s));
        assert!(a.session_valid("ip", &s));
        write_password(&a.paths, "second pass").unwrap();
        assert!(!a.session_valid("ip", &s));
        assert!(a.login("ip", "admin", "first pass").is_err());
        assert!(a.login("ip", "admin", "second pass").is_ok());
        fs::remove_dir_all(&a.paths.dir).unwrap();
    }

    #[test]
    fn service_waits_for_a_password() {
        let a = auth("service", "x");
        fs::remove_file(a.paths.password()).unwrap();
        let (hash, origin) = init_password(&a.paths, None, true).unwrap();
        assert!(hash.is_none() && matches!(origin, Origin::NotSet));
        let b = Auth::new(Paths { dir: a.paths.dir.clone() }, hash);
        assert!(matches!(b.login("ip", "admin", ""), Err(LoginError::NotSet)));
        write_password(&a.paths, "now it is set").unwrap();
        assert!(b.login("ip", "admin", "now it is set").is_ok());
        fs::remove_dir_all(&a.paths.dir).unwrap();
    }

    #[test]
    fn password_flag_is_for_the_first_start() {
        let a = auth("flag", "pw123456");
        let saved = load_hash(&a.paths);
        let (hash, origin) = init_password(&a.paths, Some("an older one".into()), false).unwrap();
        assert!(hash == saved && matches!(origin, Origin::Existing));
        assert_eq!(load_hash(&a.paths), saved);

        fs::remove_file(a.paths.password()).unwrap();
        assert!(init_password(&a.paths, Some("1234567".into()), false).is_err());
        assert!(load_hash(&a.paths).is_none());
        assert!(matches!(init_password(&a.paths, Some("12345678".into()), false), Ok((Some(_), Origin::FromFlag))));
        fs::remove_dir_all(&a.paths.dir).unwrap();
    }

    #[test]
    fn password_change_beats_a_check_that_came_before_it() {
        let a = auth("change", "first pass");
        let old = a.verify("ip", "admin", "first pass").ok().unwrap();
        let s = a.new_session("ip", &old).ok().unwrap();
        let new = a.change_password(&old, "second pass").unwrap();
        assert!(!a.session_valid("ip", &s));
        // A sign-in and a change that were checked against the old password.
        assert!(a.new_session("ip", &old).is_err());
        assert!(a.change_password(&old, "third pass").is_err());
        assert!(!a.is_current(&old) && a.is_current(&new));
        // A reset on the server while a change is under way.
        write_password(&a.paths, "reset pass").unwrap();
        assert!(a.change_password(&new, "third pass").is_err());
        assert!(a.login("ip", "admin", "reset pass").is_ok());
        fs::remove_dir_all(&a.paths.dir).unwrap();
    }

    #[test]
    fn guesses_leave_room_for_the_admin() {
        let a = auth("turns", "pw123456");
        let guess = a.turn("1.1.1.1", true).ok().unwrap();
        // The next guesser waits, a client without failures doesn't.
        std::thread::scope(|s| {
            let next = s.spawn(|| a.turn("2.2.2.2", true).is_ok());
            assert!(a.login("5.6.7.8", "admin", "pw123456").is_ok());
            assert!(!next.is_finished());
            drop(guess);
            assert!(next.join().unwrap());
        });
        assert!(a.checking.lock().unwrap().is_empty());
        fs::remove_dir_all(&a.paths.dir).unwrap();
    }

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
        for s in ["", "a", "ab", "abc", "admin:pass", "\u{ff}\u{0}~"] {
            assert_eq!(b64decode(&b64encode(s.as_bytes())).unwrap(), s.as_bytes());
        }
        assert_eq!(b64encode(b"admin:pass"), "YWRtaW46cGFzcw==");
    }

    #[test]
    fn lockout() {
        let a = auth("lockout", "pw123456");
        for _ in 0..MAX_FAILS - 1 {
            assert!(matches!(a.login("1.2.3.4", "admin", "no"), Err(LoginError::Wrong)));
        }
        assert!(matches!(a.login("1.2.3.4", "admin", "no"), Err(LoginError::Locked(_))));
        assert!(matches!(a.login("1.2.3.4", "admin", "pw123456"), Err(LoginError::Locked(_))));
        assert!(a.login("5.6.7.8", "admin", "pw123456").is_ok());
    }

    #[test]
    fn lockout_covers_a_large_ipv6_network() {
        let a = auth("lockout6", "pw123456");
        // The last wrong password that the /48 gets, from its fourth /64.
        a.fails.lock().unwrap().insert("2001:db8:0:".into(), (MAX_FAILS * 4 - 1, Instant::now()));
        assert!(a.login("2001:db8:0:1::/64", "admin", "pw123456").is_ok());
        assert!(matches!(a.login("2001:db8:0:2::/64", "admin", "no"), Err(LoginError::Locked(_))));
        assert!(matches!(a.login("2001:db8:0:3::/64", "admin", "pw123456"), Err(LoginError::Locked(_))));
        assert!(a.login("2001:db8:1:1::/64", "admin", "pw123456").is_ok());
        fs::remove_dir_all(&a.paths.dir).unwrap();
    }

    #[test]
    fn lockout_holds_for_parallel_guesses() {
        let a = auth("parallel", "pw123456");
        std::thread::scope(|s| {
            for _ in 0..40 {
                s.spawn(|| a.login("1.2.3.4", "admin", "no").is_ok());
            }
        });
        assert_eq!(a.fails.lock().unwrap()["1.2.3.4"].0, MAX_FAILS);
        assert!(matches!(a.login("1.2.3.4", "admin", "pw123456"), Err(LoginError::Locked(_))));
    }
}
