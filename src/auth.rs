//! Admin authentication: one user ("admin"), a scrypt-hashed password on disk,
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
/// scrypt cost, as recommended by OWASP: 128 MB of memory for every guess.
const SCRYPT_N: u64 = 1 << 17;
const SCRYPT_R: u64 = 8;
const SCRYPT_P: u64 = 1;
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
    if let Some(pw) = flag.filter(|s| !s.is_empty()) {
        if pw.chars().count() < MIN_PASSWORD {
            return Err(io::Error::other(format!("--admin-password needs at least {MIN_PASSWORD} characters")));
        }
        let h = hash_password(&pw)?;
        certs::write_private(&p.password(), h.as_bytes())?;
        return Ok((Some(h), Origin::FromFlag));
    }
    if let Some(h) = load_hash(p) {
        return Ok((Some(h), Origin::Existing));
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
}

pub struct Auth {
    paths: Paths,
    hash: RwLock<Option<String>>,
    sessions: Mutex<HashMap<String, Instant>>,
    fails: Mutex<HashMap<String, (u32, Instant)>>,
}

impl Auth {
    pub fn new(paths: Paths, hash: Option<String>) -> Auth {
        Auth { paths, hash: RwLock::new(hash), sessions: Mutex::new(HashMap::new()), fails: Mutex::new(HashMap::new()) }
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

    fn check(&self, user: &str, pw: &str) -> Option<bool> {
        let hash = self.hash.read().unwrap().clone()?;
        let user_ok = ct_eq(user.as_bytes(), USER.as_bytes());
        let ok = user_ok & verify_password(pw, &hash);
        if ok && is_outdated(&hash) {
            if let Err(e) = self.upgrade_hash(pw, &hash) {
                warn!("could not save the admin password with the newer hash: {e}");
            }
        }
        Some(ok)
    }

    /// Replace a hash from an older version, now that the password is known.
    fn upgrade_hash(&self, pw: &str, old: &str) -> io::Result<()> {
        let new = hash_password(pw)?;
        let mut hash = self.hash.write().unwrap();
        if hash.as_deref() == Some(old) && load_hash(&self.paths).as_deref() == Some(old) {
            certs::write_private(&self.paths.password(), new.as_bytes())?;
            *hash = Some(new);
        }
        Ok(())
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
        self.reload();
        match self.check(user, pw) {
            None => return Err(LoginError::NotSet),
            Some(true) => {
                fails.remove(client);
                return Ok(());
            }
            Some(false) => {}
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
        if token.len() != 64 || !self.sessions.lock().unwrap().contains_key(token) {
            return false;
        }
        self.reload();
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
    pub fn change_password(&self, keep_session: &str, new: &str) -> io::Result<()> {
        let h = hash_password(new)?;
        let mut hash = self.hash.write().unwrap();
        certs::write_private(&self.paths.password(), h.as_bytes())?;
        *hash = Some(h);
        self.sessions.lock().unwrap().retain(|t, _| t == keep_session);
        Ok(())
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
        assert!(a.session_valid(&s));
        write_password(&a.paths, "second pass").unwrap();
        assert!(!a.session_valid(&s));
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
    fn short_password_flag_is_refused() {
        let a = auth("short-flag", "pw123456");
        let saved = load_hash(&a.paths);
        assert!(init_password(&a.paths, Some("1234567".into()), false).is_err());
        assert_eq!(load_hash(&a.paths), saved);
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
