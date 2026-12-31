//! Minimal TLS server support via FFI to the system OpenSSL (libssl/libcrypto 1.1+ / 3.x).
//!
//! Only what a server needs: build a context from PEM files, accept connections,
//! read/write, and inspect the loaded certificate. The context can be hot-swapped
//! (certificate upload) without dropping existing connections — each SSL object
//! holds its own reference to the context it was created from.

#![allow(non_camel_case_types)]

use std::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void, CStr, CString};
use std::io::{self, Read, Write};
use std::net::TcpStream;
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(windows)]
use std::os::windows::io::AsRawSocket;
use std::path::Path;
use std::sync::{Arc, RwLock};

#[repr(C)]
pub struct SSL_CTX {
    _p: [u8; 0],
}
#[repr(C)]
struct SSL {
    _p: [u8; 0],
}
#[repr(C)]
struct SSL_METHOD {
    _p: [u8; 0],
}
#[repr(C)]
struct X509 {
    _p: [u8; 0],
}
#[repr(C)]
struct X509_NAME {
    _p: [u8; 0],
}
#[repr(C)]
struct ASN1_TIME {
    _p: [u8; 0],
}
#[repr(C)]
struct BIO {
    _p: [u8; 0],
}
#[repr(C)]
struct BIO_METHOD {
    _p: [u8; 0],
}
#[repr(C)]
struct EVP_PKEY {
    _p: [u8; 0],
}
#[repr(C)]
struct EVP_MD {
    _p: [u8; 0],
}
#[repr(C)]
struct ASN1_INTEGER {
    _p: [u8; 0],
}
#[repr(C)]
struct X509_EXTENSION {
    _p: [u8; 0],
}
#[repr(C)]
struct EVP_CIPHER {
    _p: [u8; 0],
}
#[repr(C)]
struct EVP_CIPHER_CTX {
    _p: [u8; 0],
}

// Linking (static by default) is set up in build.rs.
extern "C" {
    fn OPENSSL_init_crypto(opts: u64, settings: *const c_void) -> c_int;
    fn RAND_bytes(buf: *mut u8, num: c_int) -> c_int;
    fn PKCS5_PBKDF2_HMAC(pass: *const c_char, passlen: c_int, salt: *const u8, saltlen: c_int, iter: c_int, digest: *const EVP_MD, keylen: c_int, out: *mut u8) -> c_int;

    #[cfg(windows)]
    fn SHA1(data: *const u8, len: usize, out: *mut u8) -> *mut u8;
    fn EVP_PBE_scrypt(pass: *const c_char, passlen: usize, salt: *const u8, saltlen: usize, n: u64, r: u64, p: u64, maxmem: u64, key: *mut u8, keylen: usize) -> c_int;

    // encryption of the saved results
    fn EVP_CIPHER_CTX_new() -> *mut EVP_CIPHER_CTX;
    fn EVP_CIPHER_CTX_free(c: *mut EVP_CIPHER_CTX);
    fn EVP_CIPHER_CTX_ctrl(c: *mut EVP_CIPHER_CTX, cmd: c_int, arg: c_int, ptr: *mut c_void) -> c_int;
    fn EVP_aes_256_gcm() -> *const EVP_CIPHER;
    fn EVP_CipherInit_ex(c: *mut EVP_CIPHER_CTX, cipher: *const EVP_CIPHER, engine: *mut c_void, key: *const u8, iv: *const u8, enc: c_int) -> c_int;
    fn EVP_CipherUpdate(c: *mut EVP_CIPHER_CTX, out: *mut u8, outl: *mut c_int, input: *const u8, inl: c_int) -> c_int;
    fn EVP_CipherFinal_ex(c: *mut EVP_CIPHER_CTX, out: *mut u8, outl: *mut c_int) -> c_int;

    // certificate generation (OpenSSL 3.0+)
    fn EVP_PKEY_Q_keygen(libctx: *mut c_void, propq: *const c_char, ty: *const c_char, ...) -> *mut EVP_PKEY;
    fn EVP_PKEY_free(k: *mut EVP_PKEY);
    fn EVP_sha256() -> *const EVP_MD;
    fn X509_new() -> *mut X509;
    fn X509_free(x: *mut X509);
    fn X509_set_version(x: *mut X509, v: c_long) -> c_int;
    fn X509_get_serialNumber(x: *mut X509) -> *mut ASN1_INTEGER;
    fn ASN1_INTEGER_set(a: *mut ASN1_INTEGER, v: c_long) -> c_int;
    fn X509_getm_notBefore(x: *const X509) -> *mut ASN1_TIME;
    fn X509_getm_notAfter(x: *const X509) -> *mut ASN1_TIME;
    fn X509_gmtime_adj(s: *mut ASN1_TIME, adj: c_long) -> *mut ASN1_TIME;
    fn X509_set_pubkey(x: *mut X509, k: *mut EVP_PKEY) -> c_int;
    fn X509_NAME_add_entry_by_txt(n: *mut X509_NAME, field: *const c_char, ty: c_int, bytes: *const u8, len: c_int, loc: c_int, set: c_int) -> c_int;
    fn X509_set_issuer_name(x: *mut X509, n: *const X509_NAME) -> c_int;
    fn X509V3_EXT_conf_nid(conf: *mut c_void, ctx: *mut c_void, nid: c_int, value: *const c_char) -> *mut X509_EXTENSION;
    fn X509_add_ext(x: *mut X509, ex: *mut X509_EXTENSION, loc: c_int) -> c_int;
    fn X509_EXTENSION_free(ex: *mut X509_EXTENSION);
    fn X509_sign(x: *mut X509, k: *mut EVP_PKEY, md: *const EVP_MD) -> c_int;
    fn PEM_write_bio_X509(b: *mut BIO, x: *mut X509) -> c_int;
    fn PEM_read_bio_PrivateKey(b: *mut BIO, k: *mut *mut EVP_PKEY, cb: *const c_void, u: *mut c_void) -> *mut EVP_PKEY;
    fn PEM_write_bio_PrivateKey(b: *mut BIO, k: *const EVP_PKEY, enc: *const c_void, kstr: *const u8, klen: c_int, cb: *const c_void, u: *mut c_void) -> c_int;
    fn TLS_server_method() -> *const SSL_METHOD;
    fn SSL_CTX_new(m: *const SSL_METHOD) -> *mut SSL_CTX;
    fn SSL_CTX_free(ctx: *mut SSL_CTX);
    fn SSL_CTX_ctrl(ctx: *mut SSL_CTX, cmd: c_int, larg: c_long, parg: *mut c_void) -> c_long;
    fn SSL_CTX_use_certificate_chain_file(ctx: *mut SSL_CTX, file: *const c_char) -> c_int;
    fn SSL_CTX_use_PrivateKey_file(ctx: *mut SSL_CTX, file: *const c_char, ty: c_int) -> c_int;
    fn SSL_CTX_check_private_key(ctx: *const SSL_CTX) -> c_int;
    fn SSL_CTX_get0_certificate(ctx: *const SSL_CTX) -> *mut X509;

    fn SSL_new(ctx: *mut SSL_CTX) -> *mut SSL;
    fn SSL_free(ssl: *mut SSL);
    fn SSL_set_fd(ssl: *mut SSL, fd: c_int) -> c_int;
    fn SSL_accept(ssl: *mut SSL) -> c_int;
    fn SSL_read(ssl: *mut SSL, buf: *mut c_void, num: c_int) -> c_int;
    fn SSL_write(ssl: *mut SSL, buf: *const c_void, num: c_int) -> c_int;
    fn SSL_shutdown(ssl: *mut SSL) -> c_int;
    fn SSL_get_error(ssl: *const SSL, ret: c_int) -> c_int;
    fn SSL_get_version(ssl: *const SSL) -> *const c_char;

    fn X509_get_subject_name(x: *const X509) -> *mut X509_NAME;
    fn X509_get_issuer_name(x: *const X509) -> *mut X509_NAME;
    fn X509_digest(x: *const X509, md: *const EVP_MD, out: *mut u8, len: *mut c_uint) -> c_int;
    fn X509_NAME_oneline(n: *const X509_NAME, buf: *mut c_char, size: c_int) -> *mut c_char;
    fn X509_get0_notBefore(x: *const X509) -> *const ASN1_TIME;
    fn X509_get0_notAfter(x: *const X509) -> *const ASN1_TIME;
    fn ASN1_TIME_diff(days: *mut c_int, secs: *mut c_int, from: *const ASN1_TIME, to: *const ASN1_TIME) -> c_int;
    fn X509_get_ext_by_NID(x: *const X509, nid: c_int, lastpos: c_int) -> c_int;
    fn X509_get_ext(x: *const X509, loc: c_int) -> *mut X509_EXTENSION;
    fn X509V3_EXT_print(out: *mut BIO, ext: *mut X509_EXTENSION, flag: c_ulong, indent: c_int) -> c_int;
    fn ASN1_TIME_print(b: *mut BIO, t: *const ASN1_TIME) -> c_int;
    fn BIO_s_mem() -> *const BIO_METHOD;
    fn BIO_new(m: *const BIO_METHOD) -> *mut BIO;
    fn BIO_new_mem_buf(data: *const c_void, len: c_int) -> *mut BIO;
    fn BIO_read(b: *mut BIO, data: *mut c_void, len: c_int) -> c_int;
    fn BIO_free(b: *mut BIO) -> c_int;
    fn CRYPTO_free(p: *mut c_void, file: *const c_char, line: c_int);

    fn ERR_get_error() -> c_ulong;
    fn ERR_error_string_n(e: c_ulong, buf: *mut c_char, len: usize);
    fn ERR_clear_error();
}

const SSL_FILETYPE_PEM: c_int = 1;
const SSL_CTRL_SET_MIN_PROTO_VERSION: c_int = 123;
const TLS1_2_VERSION: c_long = 0x0303;
const SSL_ERROR_WANT_READ: c_int = 2;
const SSL_ERROR_WANT_WRITE: c_int = 3;
const SSL_ERROR_SYSCALL: c_int = 5;
const SSL_ERROR_ZERO_RETURN: c_int = 6;

fn openssl_err(ctx: &str) -> io::Error {
    let mut msgs = Vec::new();
    loop {
        let e = unsafe { ERR_get_error() };
        if e == 0 {
            break;
        }
        let mut buf = [0 as c_char; 256];
        unsafe { ERR_error_string_n(e, buf.as_mut_ptr(), buf.len()) };
        msgs.push(unsafe { CStr::from_ptr(buf.as_ptr()) }.to_string_lossy().into_owned());
    }
    let detail = if msgs.is_empty() { "unknown error".into() } else { msgs.join("; ") };
    io::Error::new(io::ErrorKind::Other, format!("{ctx}: {detail}"))
}

#[cfg(unix)]
fn raw_socket(t: &TcpStream) -> c_int {
    t.as_raw_fd()
}

// SSL_set_fd takes an int; Winsock handles are small values, and OpenSSL
// casts it back to SOCKET internally, so this is the documented usage.
#[cfg(windows)]
fn raw_socket(t: &TcpStream) -> c_int {
    t.as_raw_socket() as c_int
}

/// Call before anything else here. OpenSSL would otherwise load its settings file from a
/// folder chosen when it was built; another user may be able to create that folder, and
/// the file can name programs to load.
pub fn init() {
    const OPENSSL_INIT_NO_LOAD_CONFIG: u64 = 0x80;
    unsafe { OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, std::ptr::null()) };
}

/// Cryptographically secure random bytes from OpenSSL (works on every OS).
pub fn random_bytes(buf: &mut [u8]) -> io::Result<()> {
    if unsafe { RAND_bytes(buf.as_mut_ptr(), buf.len() as c_int) } == 1 {
        Ok(())
    } else {
        Err(openssl_err("RAND_bytes"))
    }
}

const MBSTRING_ASC: c_int = 0x1001;
const NID_SUBJECT_ALT_NAME: c_int = 85;
const NID_BASIC_CONSTRAINTS: c_int = 87;
const NID_KEY_USAGE: c_int = 83;
const NID_EXT_KEY_USAGE: c_int = 126;

/// Drain a memory BIO into a Vec (memory BIOs only; avoids passing FILE*
/// across C runtimes, which breaks on Windows).
unsafe fn bio_bytes(b: *mut BIO) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = BIO_read(b, buf.as_mut_ptr() as *mut c_void, buf.len() as c_int);
        if n <= 0 {
            break;
        }
        out.extend_from_slice(&buf[..n as usize]);
    }
    out
}

/// Certificates start an hour in the past, for computers whose clock is behind.
const BACKDATE: i64 = 3600;

/// Create a self-signed certificate (ECDSA P-256, SHA-256) and return (cert PEM, key PEM).
/// It is valid for exactly `days` days, counting both its first and its last second.
/// `old_key` (PEM) is used again if it is readable; otherwise the key is new.
pub fn self_signed_pem(cn: &str, san: &str, days: i64, old_key: Option<&[u8]>) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let fail = |what: &str| openssl_err(&format!("self-signed certificate: {what}"));
    unsafe {
        let mut key = std::ptr::null_mut();
        if let Some(pem) = old_key {
            let b = BIO_new_mem_buf(pem.as_ptr() as *const c_void, pem.len() as c_int);
            if !b.is_null() {
                key = PEM_read_bio_PrivateKey(b, std::ptr::null_mut(), std::ptr::null(), std::ptr::null_mut());
                BIO_free(b);
            }
        }
        ERR_clear_error();
        if key.is_null() {
            key = EVP_PKEY_Q_keygen(std::ptr::null_mut(), std::ptr::null(), c"EC".as_ptr(), c"P-256".as_ptr());
        }
        if key.is_null() {
            return Err(fail("key generation"));
        }
        let x = X509_new();
        if x.is_null() {
            EVP_PKEY_free(key);
            return Err(fail("X509_new"));
        }
        let result = (|| {
            let mut serial = [0u8; 4];
            random_bytes(&mut serial)?;
            let serial = (u32::from_le_bytes(serial) & 0x7fff_ffff).max(1) as c_long;
            if X509_set_version(x, 2) != 1
                || ASN1_INTEGER_set(X509_get_serialNumber(x), serial) != 1
                || X509_gmtime_adj(X509_getm_notBefore(x), -BACKDATE as c_long).is_null()
                || X509_gmtime_adj(X509_getm_notAfter(x), (days * 86_400 - BACKDATE - 1) as c_long).is_null()
                || X509_set_pubkey(x, key) != 1
            {
                return Err(fail("setting fields"));
            }
            let name = X509_get_subject_name(x);
            for (field, value) in [("CN", cn), ("O", "netprobe self-signed")] {
                let f = CString::new(field).unwrap();
                if X509_NAME_add_entry_by_txt(name, f.as_ptr(), MBSTRING_ASC, value.as_ptr(), value.len() as c_int, -1, 0) != 1 {
                    return Err(fail("subject name"));
                }
            }
            if X509_set_issuer_name(x, name) != 1 {
                return Err(fail("issuer name"));
            }
            let san_c = CString::new(san).map_err(io::Error::other)?;
            for (nid, value) in [
                (NID_SUBJECT_ALT_NAME, san_c.as_c_str()),
                (NID_BASIC_CONSTRAINTS, c"critical,CA:FALSE"),
                (NID_KEY_USAGE, c"critical,digitalSignature"),
                (NID_EXT_KEY_USAGE, c"serverAuth"),
            ] {
                let ext = X509V3_EXT_conf_nid(std::ptr::null_mut(), std::ptr::null_mut(), nid, value.as_ptr());
                if ext.is_null() {
                    return Err(fail("extension"));
                }
                let ok = X509_add_ext(x, ext, -1);
                X509_EXTENSION_free(ext);
                if ok != 1 {
                    return Err(fail("adding extension"));
                }
            }
            if X509_sign(x, key, EVP_sha256()) == 0 {
                return Err(fail("signing"));
            }
            let b = BIO_new(BIO_s_mem());
            if b.is_null() || PEM_write_bio_X509(b, x) != 1 {
                return Err(fail("writing certificate"));
            }
            let cert = bio_bytes(b);
            BIO_free(b);
            let b = BIO_new(BIO_s_mem());
            if b.is_null()
                || PEM_write_bio_PrivateKey(b, key, std::ptr::null(), std::ptr::null(), 0, std::ptr::null(), std::ptr::null_mut()) != 1
            {
                return Err(fail("writing key"));
            }
            let pem = bio_bytes(b);
            BIO_free(b);
            Ok((cert, pem))
        })();
        X509_free(x);
        EVP_PKEY_free(key);
        result
    }
}

/// scrypt (for the admin password). Uses 128 * n * r bytes of memory while it runs.
pub fn scrypt(pass: &[u8], salt: &[u8], n: u64, r: u64, p: u64, out: &mut [u8]) -> io::Result<()> {
    let maxmem = 128 * r * (n + p + 2) + 1024 * 1024;
    let ok = unsafe {
        EVP_PBE_scrypt(pass.as_ptr() as *const c_char, pass.len(), salt.as_ptr(), salt.len(), n, r, p, maxmem, out.as_mut_ptr(), out.len())
    };
    if ok == 1 {
        Ok(())
    } else {
        Err(openssl_err("scrypt"))
    }
}

#[cfg(windows)]
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut out = [0u8; 20];
    unsafe { SHA1(data.as_ptr(), data.len(), out.as_mut_ptr()) };
    out
}

const GCM_IV: usize = 12;
const GCM_TAG: usize = 16;
const EVP_CTRL_AEAD_GET_TAG: c_int = 0x10;
const EVP_CTRL_AEAD_SET_TAG: c_int = 0x11;

/// One AES-256-GCM pass. `tag` is written when encrypting and checked when decrypting.
fn aes_gcm(encrypt: bool, key: &[u8; 32], iv: &[u8], aad: &[u8], input: &[u8], tag: &mut [u8; GCM_TAG]) -> io::Result<Vec<u8>> {
    unsafe {
        let c = EVP_CIPHER_CTX_new();
        if c.is_null() {
            return Err(openssl_err("AES-GCM"));
        }
        let tag_ptr = tag.as_mut_ptr() as *mut c_void;
        let mut out = vec![0u8; input.len() + 16];
        let (mut n, mut end) = (0 as c_int, 0 as c_int);
        // The default nonce length for GCM is the 12 bytes used here.
        let ok = EVP_CipherInit_ex(c, EVP_aes_256_gcm(), std::ptr::null_mut(), key.as_ptr(), iv.as_ptr(), encrypt as c_int) == 1
            && EVP_CipherUpdate(c, std::ptr::null_mut(), &mut n, aad.as_ptr(), aad.len() as c_int) == 1
            && EVP_CipherUpdate(c, out.as_mut_ptr(), &mut n, input.as_ptr(), input.len() as c_int) == 1
            && (encrypt || EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, GCM_TAG as c_int, tag_ptr) == 1)
            && EVP_CipherFinal_ex(c, out.as_mut_ptr().add(n as usize), &mut end) == 1
            && (!encrypt || EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, GCM_TAG as c_int, tag_ptr) == 1);
        EVP_CIPHER_CTX_free(c);
        if !ok {
            return Err(openssl_err("AES-GCM"));
        }
        out.truncate((n + end) as usize);
        Ok(out)
    }
}

/// Encrypt with AES-256-GCM and a random nonce: nonce, ciphertext, tag.
pub fn seal(key: &[u8; 32], aad: &[u8], plain: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = vec![0u8; GCM_IV];
    random_bytes(&mut out)?;
    let mut tag = [0u8; GCM_TAG];
    let body = aes_gcm(true, key, &out, aad, plain, &mut tag)?;
    out.extend_from_slice(&body);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Undo `seal`. Fails when the key is wrong or the data was changed.
pub fn open(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> io::Result<Vec<u8>> {
    if sealed.len() < GCM_IV + GCM_TAG {
        return Err(io::Error::other("AES-GCM: too short"));
    }
    let (iv, rest) = sealed.split_at(GCM_IV);
    let (body, t) = rest.split_at(rest.len() - GCM_TAG);
    let mut tag = [0u8; GCM_TAG];
    tag.copy_from_slice(t);
    aes_gcm(false, key, iv, aad, body, &mut tag)
}

/// PBKDF2-HMAC-SHA256 (only to check admin passwords saved by 0.0.13 and earlier).
pub fn pbkdf2_sha256(pass: &[u8], salt: &[u8], iter: u32, out: &mut [u8]) -> io::Result<()> {
    let ok = unsafe {
        PKCS5_PBKDF2_HMAC(
            pass.as_ptr() as *const c_char,
            pass.len() as c_int,
            salt.as_ptr(),
            salt.len() as c_int,
            iter as c_int,
            EVP_sha256(),
            out.len() as c_int,
            out.as_mut_ptr(),
        )
    };
    if ok == 1 {
        Ok(())
    } else {
        Err(openssl_err("PBKDF2"))
    }
}

/// An owned SSL_CTX.
pub struct Context(*mut SSL_CTX);
unsafe impl Send for Context {}
unsafe impl Sync for Context {}

impl Drop for Context {
    fn drop(&mut self) {
        unsafe { SSL_CTX_free(self.0) }
    }
}

#[derive(Clone, Debug, Default)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    /// Hostnames and IP addresses the certificate is for.
    pub names: Vec<String>,
    /// Seconds between the first and the last valid moment.
    pub lifetime: i64,
    /// SHA-256, written the way browsers show it.
    pub fingerprint: String,
}

impl Context {
    /// Build a server context from a PEM certificate chain and PEM private key.
    pub fn from_pem_files(cert: &Path, key: &Path) -> io::Result<Context> {
        let cert_c = CString::new(cert.as_os_str().as_encoded_bytes()).map_err(io::Error::other)?;
        let key_c = CString::new(key.as_os_str().as_encoded_bytes()).map_err(io::Error::other)?;
        unsafe {
            ERR_clear_error();
            let raw = SSL_CTX_new(TLS_server_method());
            if raw.is_null() {
                return Err(openssl_err("SSL_CTX_new"));
            }
            let ctx = Context(raw);
            SSL_CTX_ctrl(raw, SSL_CTRL_SET_MIN_PROTO_VERSION, TLS1_2_VERSION, std::ptr::null_mut());
            if SSL_CTX_use_certificate_chain_file(raw, cert_c.as_ptr()) != 1 {
                return Err(openssl_err("loading certificate"));
            }
            if SSL_CTX_use_PrivateKey_file(raw, key_c.as_ptr(), SSL_FILETYPE_PEM) != 1 {
                return Err(openssl_err("loading private key"));
            }
            if SSL_CTX_check_private_key(raw) != 1 {
                return Err(openssl_err("private key does not match certificate"));
            }
            Ok(ctx)
        }
    }

    /// Seconds until the certificate expires (negative when it has).
    pub fn seconds_left(&self) -> i64 {
        unsafe {
            let x = SSL_CTX_get0_certificate(self.0);
            if x.is_null() { 0 } else { time_diff(std::ptr::null(), X509_get0_notAfter(x)) }
        }
    }

    pub fn cert_info(&self) -> CertInfo {
        unsafe {
            let x = SSL_CTX_get0_certificate(self.0);
            if x.is_null() {
                return CertInfo::default();
            }
            let name = |n: *mut X509_NAME| {
                let p = X509_NAME_oneline(n, std::ptr::null_mut(), 0);
                if p.is_null() {
                    return String::new();
                }
                let s = CStr::from_ptr(p).to_string_lossy().into_owned();
                CRYPTO_free(p as *mut c_void, c"netprobe".as_ptr(), 0);
                s
            };
            let time = |t: *const ASN1_TIME| {
                let b = BIO_new(BIO_s_mem());
                if b.is_null() {
                    return String::new();
                }
                ASN1_TIME_print(b, t);
                let mut buf = [0u8; 128];
                let n = BIO_read(b, buf.as_mut_ptr() as *mut c_void, buf.len() as c_int).max(0);
                BIO_free(b);
                String::from_utf8_lossy(&buf[..n as usize]).into_owned()
            };
            let (mut md, mut len) = ([0u8; 64], 0);
            X509_digest(x, EVP_sha256(), md.as_mut_ptr(), &mut len);
            CertInfo {
                subject: name(X509_get_subject_name(x)),
                issuer: name(X509_get_issuer_name(x)),
                not_before: time(X509_get0_notBefore(x)),
                not_after: time(X509_get0_notAfter(x)),
                names: alt_names(x),
                lifetime: time_diff(X509_get0_notBefore(x), X509_get0_notAfter(x)),
                fingerprint: md[..len as usize].iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":"),
            }
        }
    }
}

/// Seconds from one time to another; null means now.
unsafe fn time_diff(from: *const ASN1_TIME, to: *const ASN1_TIME) -> i64 {
    let (mut days, mut secs) = (0, 0);
    if ASN1_TIME_diff(&mut days, &mut secs, from, to) != 1 {
        return 0;
    }
    days as i64 * 86_400 + secs as i64
}

/// Names from the subject alternative name extension, in order.
unsafe fn alt_names(x: *const X509) -> Vec<String> {
    let loc = X509_get_ext_by_NID(x, NID_SUBJECT_ALT_NAME, -1);
    let b = BIO_new(BIO_s_mem());
    if loc < 0 || b.is_null() {
        BIO_free(b);
        return Vec::new();
    }
    // Printed as "DNS:pc.lan, IP Address:10.0.0.5".
    X509V3_EXT_print(b, X509_get_ext(x, loc), 0, 0);
    let text = String::from_utf8_lossy(&bio_bytes(b)).into_owned();
    BIO_free(b);
    text.split(',')
        .filter_map(|n| n.trim().split_once(':'))
        .filter_map(|(kind, n)| match kind {
            "DNS" => Some(n.to_string()),
            "IP Address" => n.parse::<std::net::IpAddr>().ok().map(|ip| ip.to_string()),
            _ => None,
        })
        .collect()
}

/// The live, swappable server context plus metadata about where it came from.
pub struct Acceptor {
    current: RwLock<(Arc<Context>, CertInfo, String)>,
}

impl Acceptor {
    pub fn new(ctx: Context, source: String) -> Acceptor {
        let info = ctx.cert_info();
        info!("TLS: certificate fingerprint (SHA-256): {}", info.fingerprint);
        Acceptor { current: RwLock::new((Arc::new(ctx), info, source)) }
    }

    pub fn swap(&self, ctx: Context, source: String) {
        let info = ctx.cert_info();
        info!("TLS: certificate fingerprint (SHA-256): {}", info.fingerprint);
        *self.current.write().unwrap() = (Arc::new(ctx), info, source);
    }

    pub fn info(&self) -> (CertInfo, String) {
        let g = self.current.read().unwrap();
        (g.1.clone(), g.2.clone())
    }

    pub fn seconds_left(&self) -> i64 {
        self.current.read().unwrap().0.seconds_left()
    }

    pub fn accept(&self, tcp: Arc<TcpStream>) -> io::Result<TlsStream> {
        let ctx = self.current.read().unwrap().0.clone();
        unsafe {
            let ssl = SSL_new(ctx.0); // SSL holds its own ref to the CTX
            if ssl.is_null() {
                return Err(openssl_err("SSL_new"));
            }
            let s = TlsStream { ssl, tcp };
            if SSL_set_fd(ssl, raw_socket(&s.tcp)) != 1 {
                return Err(openssl_err("SSL_set_fd"));
            }
            ERR_clear_error();
            let r = SSL_accept(ssl);
            if r != 1 {
                let code = SSL_get_error(ssl, r);
                return Err(openssl_err(&format!("TLS handshake (code {code})")));
            }
            Ok(s)
        }
    }
}

pub struct TlsStream {
    ssl: *mut SSL,
    tcp: Arc<TcpStream>,
}
unsafe impl Send for TlsStream {}

impl TlsStream {
    pub fn tcp(&self) -> &TcpStream {
        &self.tcp
    }
    pub fn version(&self) -> String {
        unsafe { CStr::from_ptr(SSL_get_version(self.ssl)) }.to_string_lossy().into_owned()
    }
    fn io_err(&self, ret: c_int) -> io::Result<usize> {
        let code = unsafe { SSL_get_error(self.ssl, ret) };
        match code {
            SSL_ERROR_ZERO_RETURN => Ok(0),
            SSL_ERROR_SYSCALL => {
                let os = io::Error::last_os_error();
                if ret == 0 || os.raw_os_error() == Some(0) {
                    Ok(0) // peer closed without close_notify
                } else {
                    Err(os)
                }
            }
            SSL_ERROR_WANT_READ | SSL_ERROR_WANT_WRITE => Err(io::ErrorKind::WouldBlock.into()),
            _ => Err(openssl_err("TLS I/O")),
        }
    }
}

impl Read for TlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = buf.len().min(c_int::MAX as usize) as c_int;
        unsafe { ERR_clear_error() };
        let r = unsafe { SSL_read(self.ssl, buf.as_mut_ptr() as *mut c_void, n) };
        if r > 0 {
            Ok(r as usize)
        } else {
            self.io_err(r)
        }
    }
}

impl Write for TlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = buf.len().min(c_int::MAX as usize) as c_int;
        unsafe { ERR_clear_error() };
        let r = unsafe { SSL_write(self.ssl, buf.as_ptr() as *const c_void, n) };
        if r > 0 {
            Ok(r as usize)
        } else {
            match self.io_err(r) {
                Ok(0) => Err(io::ErrorKind::BrokenPipe.into()),
                other => other,
            }
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for TlsStream {
    fn drop(&mut self) {
        unsafe {
            SSL_shutdown(self.ssl);
            SSL_free(self.ssl);
        }
    }
}
