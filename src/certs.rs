//! Certificate storage, self-signed bootstrap, PEM upload validation and the admin token.
//!
//! Data directory layout:
//!   cert.pem / key.pem                  uploaded certificate (preferred when present)
//!   selfsigned-cert.pem / -key.pem      generated when nothing else exists; renewed before it expires
//!   admin-password                      scrypt hash of the admin password (mode 0600)
//!   settings.conf                       widget visibility and test defaults
//!   results.enc                         saved test results, encrypted
//!   results.key                         the key for results.enc (mode 0600)
//!   netprobe.log                        log of the Windows service

use crate::tls::{CertInfo, Context};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// `source` of the certificate netprobe made itself, the only one it renews.
pub const SELF_SIGNED: &str = "self-signed";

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
        self.dir.join("results.enc")
    }
    pub fn results_key(&self) -> PathBuf {
        self.dir.join("results.key")
    }
    #[cfg(windows)]
    pub fn log(&self) -> PathBuf {
        self.dir.join("netprobe.log")
    }
    /// Unencrypted results from 0.0.13 and earlier.
    pub fn old_results(&self) -> PathBuf {
        self.dir.join("results.jsonl")
    }
}

/// Create the data folder, open only to the account that runs netprobe. An
/// existing folder keeps its permissions; the private files in it have their own.
#[cfg(not(windows))]
pub fn create_data_dir(dir: &Path) -> io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(dir)
}
/// Any user can create folders in C:\ and many folders below it, so one that is already
/// there could hold a password or key that somebody else knows.
#[cfg(windows)]
pub fn create_data_dir(dir: &Path) -> io::Result<()> {
    if dir.is_dir() {
        if crate::winacl::owned_by_us(dir)? {
            return Ok(());
        }
        return Err(io::Error::other(
            "it belongs to another Windows user, who could have put a password or key in it. If you trust \
             what is in it, make it yours from an administrator prompt with: takeown /R /F <folder>",
        ));
    }
    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    crate::winacl::create_private_folder(dir)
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
    for f in [p.password(), p.token(), p.key(), p.ss_key(), p.old_results(), p.results(), p.results_key()] {
        if f.exists() {
            if let Err(e) = restrict(&f) {
                warn!("could not make {} private: {e}", f.display());
            }
        }
    }
}

/// Write a private file in one step: a crash leaves either the old or the new
/// contents, and a link planted under that name is replaced, not followed.
pub fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let _ = fs::remove_file(&tmp);
    let done = create_private(&tmp, data).and_then(|()| fs::rename(&tmp, path));
    if done.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    done
}

fn create_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    // Nobody else can open it before it has its permissions, and then read it later.
    #[cfg(windows)]
    std::os::windows::fs::OpenOptionsExt::share_mode(&mut opts, 0);
    let mut f = opts.open(path)?;
    // Before the contents go in, so they are never readable by others.
    if let Err(e) = restrict(path) {
        // For example a FAT drive or network share without permissions.
        warn!("could not make {} private: {e}", path.display());
    }
    #[cfg(unix)]
    give_to_folder_owner(&f, path)?;
    io::Write::write_all(&mut f, data)?;
    f.sync_all()
}

/// `sudo netprobe reset-password` writes into the service's folder: the service
/// account, which owns that folder, has to be able to read the file.
#[cfg(unix)]
fn give_to_folder_owner(f: &fs::File, path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{fchown, MetadataExt};
    let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) else { return Ok(()) };
    let (d, m) = (fs::metadata(dir)?, f.metadata()?);
    if m.uid() == 0 && d.uid() != 0 {
        fchown(f, Some(d.uid()), Some(d.gid()))?;
    }
    Ok(())
}

pub fn hostname() -> String {
    let h = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .or_else(|_| fs::read_to_string("/etc/hostname"))
        .unwrap_or_default();
    let h: String = h.trim().chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '.').collect();
    if h.is_empty() { "netprobe".into() } else { h.to_ascii_lowercase() }
}

/// Days a self-signed certificate is valid: the limit the CA/Browser Forum set
/// for public certificates from March 2029 (ballot SC-081v3).
pub const VALID_DAYS: i64 = 47;
/// Replace it this long before it expires, so it never lapses while in use.
const RENEW_BEFORE: i64 = 86_400;

/// Is it time to replace this self-signed certificate? Also true for the
/// 825-day ones made by 0.0.13 and earlier.
pub fn needs_renewal(info: &CertInfo, seconds_left: i64) -> bool {
    seconds_left <= RENEW_BEFORE || info.lifetime > VALID_DAYS * 86_400
}

/// Make a new self-signed certificate for the same names and with the same key as the last one.
pub fn renew_self_signed(p: &Paths, old: &CertInfo) -> io::Result<Context> {
    let names = if old.names.is_empty() { default_names() } else { old.names.clone() };
    generate_self_signed_named(p, &names, fs::read(p.ss_key()).ok())?;
    Context::from_pem_files(&p.ss_cert(), &p.ss_key())
}

/// Generate a self-signed certificate in-process with the OpenSSL library
/// (no `openssl` command needed).
fn generate_self_signed(p: &Paths) -> io::Result<()> {
    generate_self_signed_named(p, &default_names(), None)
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
fn generate_self_signed_named(p: &Paths, names: &[String], old_key: Option<Vec<u8>>) -> io::Result<()> {
    let names = clean_names(names).map_err(io::Error::other)?;
    let san = names
        .iter()
        .map(|n| if n.parse::<std::net::IpAddr>().is_ok() { format!("IP:{n}") } else { format!("DNS:{n}") })
        .collect::<Vec<_>>()
        .join(",");
    let (cert_pem, key_pem) = crate::tls::self_signed_pem(&names[0], &san, VALID_DAYS, old_key.as_deref())?;
    write_private(&p.ss_key(), &key_pem)?;
    fs::write(p.ss_cert(), cert_pem)
}

/// Make a new self-signed certificate, stop using any uploaded one, and return it.
pub fn regenerate_self_signed(p: &Paths, names: &[String]) -> io::Result<(Context, String)> {
    generate_self_signed_named(p, names, None)?;
    let _ = fs::remove_file(p.cert());
    let _ = fs::remove_file(p.key());
    Context::from_pem_files(&p.ss_cert(), &p.ss_key()).map(|c| (c, SELF_SIGNED.into()))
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
            "TLS: generated self-signed certificate for {} (browsers warn about it until you upload a trusted one)",
            default_names().join(", ")
        );
    }
    let ctx = match Context::from_pem_files(&p.ss_cert(), &p.ss_key()) {
        Ok(c) => {
            let info = c.cert_info();
            if needs_renewal(&info, c.seconds_left()) {
                let c = renew_self_signed(p, &info)?;
                info!("TLS: renewed the self-signed certificate for another {VALID_DAYS} days");
                c
            } else {
                c
            }
        }
        // For example the power went out between writing the key and the certificate.
        Err(e) => {
            warn!("TLS: making a new self-signed certificate, the saved one is unusable: {e}");
            generate_self_signed(p)?;
            Context::from_pem_files(&p.ss_cert(), &p.ss_key())?
        }
    };
    Ok((ctx, SELF_SIGNED.into()))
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
    use super::*;

    fn temp(name: &str) -> Paths {
        let dir = std::env::temp_dir().join(format!("netprobe-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        create_data_dir(&dir).unwrap();
        Paths { dir }
    }

    #[test]
    fn self_signed_lasts_47_days_and_renews() {
        let p = temp("renew");
        let names = ["speed.lan".to_string(), "10.0.0.5".into(), "::1".into()];
        let (ctx, source) = regenerate_self_signed(&p, &names).unwrap();
        let info = ctx.cert_info();
        assert_eq!(source, SELF_SIGNED);
        assert_eq!(info.lifetime, VALID_DAYS * 86_400 - 1);
        assert_eq!(info.names, names);
        assert!(!needs_renewal(&info, ctx.seconds_left()));
        assert!(needs_renewal(&info, RENEW_BEFORE));

        // One from 0.0.13, and one that is about to expire: replaced at startup, same names.
        for days in [825, 1] {
            let (cert, key) = crate::tls::self_signed_pem("speed.lan", "DNS:speed.lan,IP:10.0.0.5,IP:::1", days, None).unwrap();
            fs::write(p.ss_cert(), &cert).unwrap();
            write_private(&p.ss_key(), &key).unwrap();
            let info = self_signed_context(&p).unwrap().0.cert_info();
            assert_eq!(info.lifetime, VALID_DAYS * 86_400 - 1, "{days}");
            assert_eq!(info.names, names);
            assert_eq!(fs::read(p.ss_key()).unwrap(), key); // the certificate matches it, or it wouldn't load
        }
        assert_eq!(info.fingerprint.len(), 32 * 3 - 1);

        // Key and certificate that don't belong together.
        fs::write(p.ss_cert(), crate::tls::self_signed_pem("x", "DNS:x", 47, None).unwrap().0).unwrap();
        assert!(self_signed_context(&p).is_ok());
        fs::remove_dir_all(&p.dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn private_files_replace_links() {
        use std::os::unix::fs::PermissionsExt;
        let p = temp("links");
        let victim = p.dir.join("victim");
        fs::write(&victim, "keep").unwrap();
        std::os::unix::fs::symlink(&victim, p.password()).unwrap();
        write_private(&p.password(), b"hash").unwrap();
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");
        assert_eq!(fs::read_to_string(p.password()).unwrap(), "hash");
        assert_eq!(fs::metadata(p.password()).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&p.dir).unwrap().permissions().mode() & 0o777, 0o700);
        fs::remove_dir_all(&p.dir).unwrap();
    }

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
