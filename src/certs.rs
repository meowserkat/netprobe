//! Certificate storage, self-signed bootstrap, PEM upload validation and the admin token.
//!
//! Data directory layout:
//!   cert.pem / key.pem                  uploaded certificate (preferred when present)
//!   selfsigned-cert.pem / -key.pem      generated on first start if nothing else exists
//!   admin-password                      PBKDF2 hash of the admin password (mode 0600)
//!   settings.conf                       widget visibility and test defaults
//!   results.jsonl                       saved test results

use crate::tls::Context;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub struct Paths {
    pub dir: PathBuf,
}

impl Paths {
    pub fn cert(&self) -> PathBuf {
        self.dir.join("cert.pem")
    }
    pub fn key(&self) -> PathBuf {
        self.dir.join("key.pem")
    }
    pub fn ss_cert(&self) -> PathBuf {
        self.dir.join("selfsigned-cert.pem")
    }
    pub fn ss_key(&self) -> PathBuf {
        self.dir.join("selfsigned-key.pem")
    }
    /// Legacy (0.0.2-0.0.5) admin token; migrated to the admin password.
    pub fn token(&self) -> PathBuf {
        self.dir.join("admin-token")
    }
    pub fn password(&self) -> PathBuf {
        self.dir.join("admin-password")
    }
    pub fn settings(&self) -> PathBuf {
        self.dir.join("settings.conf")
    }
    pub fn results(&self) -> PathBuf {
        self.dir.join("results.jsonl")
    }
}

/// Make a file readable by its owner only. On Windows that means the account
/// netprobe runs as, plus SYSTEM and Administrators; a file in a folder such as
/// C:\netprobe would otherwise be readable by every user of the PC.
#[cfg(unix)]
pub fn restrict(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}
#[cfg(windows)]
pub fn restrict(path: &Path) -> io::Result<()> {
    crate::winacl::restrict(path)
}
#[cfg(not(any(unix, windows)))]
pub fn restrict(_path: &Path) -> io::Result<()> {
    Ok(())
}

/// Tighten private files written by versions that didn't (0.0.12 and earlier).
pub fn restrict_existing(p: &Paths) {
    for f in [p.password(), p.token(), p.key(), p.ss_key(), p.results()] {
        if f.exists() {
            if let Err(e) = restrict(&f) {
                warn!("could not make {} private: {e}", f.display());
            }
        }
    }
}

pub fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    // Before the contents go in, so they are never readable by others.
    if let Err(e) = restrict(path) {
        // For example a FAT drive or network share without permissions.
        warn!("could not make {} private: {e}", path.display());
    }
    io::Write::write_all(&mut f, data)
}

pub fn hostname() -> String {
    let h = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .or_else(|_| fs::read_to_string("/etc/hostname"))
        .unwrap_or_default();
    let h: String = h.trim().chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '.').collect();
    if h.is_empty() { "netprobe".into() } else { h.to_ascii_lowercase() }
}

/// Generate a self-signed certificate in-process with the OpenSSL library
/// (no `openssl` command needed).
fn generate_self_signed(p: &Paths) -> io::Result<()> {
    generate_self_signed_named(p, &default_names())
}

/// Names put in a new self-signed certificate when none are chosen.
pub fn default_names() -> Vec<String> {
    vec![hostname(), "localhost".into(), "127.0.0.1".into(), "::1".into()]
}

/// Check and de-duplicate the names for a certificate.
pub fn clean_names(input: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for n in input.iter().map(|n| n.trim()).filter(|n| !n.is_empty()) {
        let ok = n.len() <= 253
            && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '*' | ':' | '_'))
            && !n.starts_with('-');
        if !ok {
            return Err(format!("invalid name: {n}"));
        }
        let n = n.to_ascii_lowercase();
        if !out.contains(&n) {
            out.push(n);
        }
    }
    if out.is_empty() {
        return Err("give at least one hostname or IP address".into());
    }
    if out.len() > 50 {
        return Err("at most 50 names".into());
    }
    Ok(out)
}

/// Generate a self-signed certificate for the given hostnames / IP addresses
/// (first one becomes the Common Name) and save it as the self-signed pair.
pub fn generate_self_signed_named(p: &Paths, names: &[String]) -> io::Result<()> {
    let names = clean_names(names).map_err(io::Error::other)?;
    let san = names
        .iter()
        .map(|n| if n.parse::<std::net::IpAddr>().is_ok() { format!("IP:{n}") } else { format!("DNS:{n}") })
        .collect::<Vec<_>>()
        .join(",");
    let (cert_pem, key_pem) = crate::tls::self_signed_pem(&names[0], &san, 825)?;
    fs::write(p.ss_cert(), cert_pem)?;
    write_private(&p.ss_key(), &key_pem)
}

/// Make a new self-signed certificate, stop using any uploaded one, and return it.
pub fn regenerate_self_signed(p: &Paths, names: &[String]) -> io::Result<(Context, String)> {
    generate_self_signed_named(p, names)?;
    let _ = fs::remove_file(p.cert());
    let _ = fs::remove_file(p.key());
    Context::from_pem_files(&p.ss_cert(), &p.ss_key()).map(|c| (c, "self-signed".into()))
}

/// Pick the certificate to serve at startup: uploaded > --cert/--key > self-signed (generated if needed).
pub fn initial_context(p: &Paths, cert: Option<PathBuf>, key: Option<PathBuf>) -> io::Result<(Context, String)> {
    if p.cert().exists() && p.key().exists() {
        match Context::from_pem_files(&p.cert(), &p.key()) {
            Ok(c) => return Ok((c, "uploaded".into())),
            Err(e) => warn!("TLS: uploaded certificate unusable, falling back: {e}"),
        }
    }
    if let (Some(c), Some(k)) = (cert, key) {
        return Context::from_pem_files(&c, &k).map(|ctx| (ctx, format!("file {}", c.display())));
    }
    self_signed_context(p)
}

pub fn self_signed_context(p: &Paths) -> io::Result<(Context, String)> {
    if !(p.ss_cert().exists() && p.ss_key().exists()) {
        generate_self_signed(p)?;
        info!(
            "TLS: generated self-signed certificate for {} (browsers show a warning once; that's expected)",
            default_names().join(", ")
        );
    }
    Context::from_pem_files(&p.ss_cert(), &p.ss_key()).map(|c| (c, "self-signed".into()))
}

/// Split uploaded PEM text into (certificate chain, private key).
fn split_pem(text: &str) -> Result<(String, String), String> {
    let mut certs = String::new();
    let mut keys = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN ") {
        let after = &rest[start + 11..];
        let label_end = after.find("-----").ok_or("malformed PEM header")?;
        let label = &after[..label_end];
        let end_marker = format!("-----END {label}-----");
        let end = rest[start..].find(&end_marker).ok_or_else(|| format!("missing {end_marker}"))?;
        let block = &rest[start..start + end + end_marker.len()];
        if label.contains("PRIVATE KEY") {
            keys.push(block.to_string());
        } else if label == "CERTIFICATE" || label == "TRUSTED CERTIFICATE" {
            certs.push_str(block);
            certs.push('\n');
        }
        rest = &rest[start + end + end_marker.len()..];
    }
    if certs.is_empty() {
        return Err("no CERTIFICATE block found".into());
    }
    match keys.len() {
        0 => Err("no PRIVATE KEY block found (keys must be unencrypted PEM)".into()),
        1 => Ok((certs, keys.remove(0) + "\n")),
        _ => Err("more than one private key supplied".into()),
    }
}

/// Validate an uploaded PEM bundle; on success persist it and return the new context.
pub fn install_upload(p: &Paths, body: &[u8]) -> Result<Context, String> {
    let text = std::str::from_utf8(body).map_err(|_| "upload is not PEM text".to_string())?;
    if text.contains("ENCRYPTED PRIVATE KEY") || text.contains("Proc-Type: 4,ENCRYPTED") {
        return Err("private key is passphrase-protected; upload an unencrypted key".into());
    }
    let (chain, key) = split_pem(text)?;
    let (tc, tk) = (p.dir.join("cert.pem.new"), p.dir.join("key.pem.new"));
    fs::write(&tc, &chain).map_err(|e| e.to_string())?;
    write_private(&tk, key.as_bytes()).map_err(|e| e.to_string())?;
    match Context::from_pem_files(&tc, &tk) {
        Ok(ctx) => {
            fs::rename(&tc, p.cert()).map_err(|e| e.to_string())?;
            fs::rename(&tk, p.key()).map_err(|e| e.to_string())?;
            Ok(ctx)
        }
        Err(e) => {
            let _ = fs::remove_file(&tc);
            let _ = fs::remove_file(&tk);
            Err(e.to_string())
        }
    }
}

/// Remove the uploaded certificate and go back to the self-signed one.
pub fn reset_to_self_signed(p: &Paths) -> io::Result<(Context, String)> {
    let _ = fs::remove_file(p.cert());
    let _ = fs::remove_file(p.key());
    self_signed_context(p)
}

#[cfg(test)]
mod tests {
    use super::split_pem;

    #[test]
    fn splits_chain_and_key() {
        let pem = "-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n\
                   -----BEGIN CERTIFICATE-----\nB\n-----END CERTIFICATE-----\n\
                   -----BEGIN PRIVATE KEY-----\nK\n-----END PRIVATE KEY-----\n";
        let (c, k) = split_pem(pem).unwrap();
        assert_eq!(c.matches("BEGIN CERTIFICATE").count(), 2);
        assert!(k.contains("BEGIN PRIVATE KEY"));
    }

    #[test]
    fn rejects_missing_key() {
        assert!(split_pem("-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----").is_err());
    }
}
