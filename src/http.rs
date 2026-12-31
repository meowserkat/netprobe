//! HTTPS server (HTTP/1.1, keep-alive, thread per connection).
//!
//! Public:
//!   GET  /                        speed test
//!   GET  /r/<id>                  shareable result page
//!   GET  /download?bytes=N        N bytes of incompressible data
//!   POST /upload                  body read and discarded
//!   GET  /ping                    empty 200 for latency probes
//!   GET  /api/info                server info (starts the hostname lookup for the caller)
//!   GET  /api/settings            which widgets to show, test defaults
//!   POST /api/results?down=..     save a result, returns its ID and share URL
//!   GET  /api/results             public history (measurements only; empty if the history widget is off)
//!   GET  /api/result/<id>         one result (measurements only)
//!   GET  /healthz                 liveness
//! Admin (login session cookie, or HTTP Basic auth for scripts):
//!   GET  /admin                   admin page (login form when signed out)
//!   POST /api/admin/login | logout
//!   GET  /api/admin/me
//!   GET|DELETE /api/admin/results all stored fields incl. IP, hostname, browser
//!   POST /api/admin/settings
//!   POST /api/admin/password
//!   GET|POST|DELETE /api/admin/cert,  POST /api/admin/cert/selfsigned
//!
//! Requests that change something are refused when they come from another web
//! site or app (see `same_origin`).
//!
//! Plain-HTTP requests that arrive on the HTTPS port are redirected to https://.

use crate::auth::{self, Auth, LoginError};
use crate::certs::{self, Paths};
use crate::hostname::Resolver;
use crate::limits::{client_key, Connections, Rate};
use crate::store::{self, json_str, Results, Settings, SettingsStore, Val};
use crate::tls::Acceptor;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const INDEX: &str = include_str!("../static/index.html");
const ADMIN: &str = include_str!("../static/admin.html");
const LOGIN: &str = include_str!("../static/login.html");
const RESULT: &str = include_str!("../static/result.html");
const UI_CSS: &str = include_str!("../static/ui.css");
const CHARTS_JS: &str = include_str!("../static/charts.js");
const CHUNK: usize = 256 * 1024;
const MAX_HEADER: usize = 16 * 1024;
/// Time allowed for the rest of a request's headers once the first byte is in.
const HEADER_TIME: Duration = Duration::from_secs(20);
const MAX_CHUNK_LINE: usize = 1024;
const MAX_FORM: u64 = 64 * 1024;
const MAX_CERT_UPLOAD: u64 = 1024 * 1024;
const PUBLIC_HISTORY: usize = 200;
/// With this prefix browsers refuse a cookie of the same name that another app on this
/// host or domain sets for a longer path or a whole domain.
const COOKIE: &str = "__Host-np_session";
/// Browsers then always use https:// for this name. A short time, because it covers every
/// port of the name and can't be taken back once the certificate is no longer trusted.
const HSTS: &str = "Strict-Transport-Security: max-age=604800\r\n";

pub struct State {
    pub acceptor: Acceptor,
    /// Held while the certificate files are being replaced.
    pub cert_change: Mutex<()>,
    pub paths: Paths,
    pub auth: Auth,
    pub results: Results,
    pub settings: SettingsStore,
    pub resolver: Arc<Resolver>,
    pub conns: Arc<Connections>,
    pub saves: Rate,
    pub saves_per_day: Rate,
    pub warnings: Rate,
    /// Reverse proxy whose X-Forwarded-For header is believed.
    pub trusted_proxy: Option<IpAddr>,
    pub max_download: u64,
    pub udp_port: u16,
}

/// Pre-generated incompressible payload (xorshift64*), shared by all downloads.
fn payload() -> &'static [u8] {
    static P: OnceLock<Vec<u8>> = OnceLock::new();
    P.get_or_init(|| {
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut v = Vec::with_capacity(CHUNK);
        while v.len() < CHUNK {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            v.extend_from_slice(&x.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes());
        }
        v
    })
}

/// Replaces the self-signed certificate before it expires, for as long as it is
/// the one in use. New connections get the new one; open ones are not dropped.
pub fn renew_certificate(state: Arc<State>) {
    loop {
        std::thread::sleep(Duration::from_secs(60));
        let _change = state.cert_change.lock().unwrap();
        let (info, source) = state.acceptor.info();
        if source != certs::SELF_SIGNED || !certs::needs_renewal(&info, state.acceptor.seconds_left()) {
            continue;
        }
        match certs::renew_self_signed(&state.paths, &info) {
            Ok(ctx) => {
                state.acceptor.swap(ctx, source);
                info!("TLS: renewed the self-signed certificate for another {} days", certs::VALID_DAYS);
            }
            Err(e) => {
                warn!("TLS: could not renew the self-signed certificate, trying again in an hour: {e}");
                drop(_change);
                std::thread::sleep(Duration::from_secs(3600));
            }
        }
    }
}

pub fn serve(listener: TcpListener, port: u16, state: Arc<State>) {
    payload();
    for tcp in listener.incoming() {
        let Ok(tcp) = tcp else {
            // Usually out of file handles; wait instead of spinning on the error.
            std::thread::sleep(Duration::from_millis(50));
            continue;
        };
        let peer = tcp.peer_addr().map(|a| a.ip().to_canonical()).unwrap_or(IpAddr::from([0, 0, 0, 0]));
        let tcp = Arc::new(tcp);
        let Some(slot) = state.conns.open(peer, &tcp) else { continue };
        let state = state.clone();
        // thread::spawn would panic, and end netprobe, if the OS is out of threads.
        let started = std::thread::Builder::new().spawn(move || {
            let _slot = slot;
            if let Err(e) = connection(tcp, peer, state, port) {
                debug!("connection ended: {e}");
            }
        });
        if let Err(e) = started {
            debug!("connection from {peer} dropped: {e}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn connection(tcp: Arc<TcpStream>, peer: IpAddr, state: Arc<State>, port: u16) -> io::Result<()> {
    tcp.set_nodelay(true)?;
    tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(30)))?;

    // TLS records start with 0x16; an ASCII letter means plain HTTP on the HTTPS port.
    let mut first = [0u8; 1];
    if tcp.peek(&mut first)? == 0 {
        return Ok(());
    }
    if first[0].is_ascii_uppercase() {
        return redirect_plain(&tcp, port);
    }

    let tls = state.acceptor.accept(tcp)?;
    tls.tcp().set_read_timeout(Some(Duration::from_secs(60)))?;
    let proto = tls.version();
    handle(tls, peer, &proto, &state)
}

fn redirect_plain(tcp: &TcpStream, port: u16) -> io::Result<()> {
    let mut r = BufReader::new(tcp);
    let Some(req) = read_request(&mut r)? else { return Ok(()) };
    let host = match req.host.find(']') {
        Some(i) if req.host.starts_with('[') => req.host[..=i].to_string(),
        _ => req.host.split(':').next().unwrap_or("").to_string(),
    };
    let host = if host.is_empty() || host.contains(['/', '\r', '\n']) { "localhost".to_string() } else { host };
    let target = if port == 443 { format!("https://{host}{}", req.target) } else { format!("https://{host}:{port}{}", req.target) };
    let w = r.get_mut();
    write!(w, "HTTP/1.1 301 Moved Permanently\r\nLocation: {target}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")?;
    w.flush()
}

struct Request {
    method: String,
    path: String,
    target: String,
    query: String,
    host: String,
    origin: Option<String>,
    fetch_site: Option<String>,
    auth: String,
    cookie: String,
    forwarded_for: String,
    user_agent: String,
    content_length: Option<u64>,
    chunked: bool,
    keep_alive: bool,
    expect_continue: bool,
}

impl Request {
    fn session(&self) -> &str {
        self.cookie
            .split(';')
            .filter_map(|c| c.trim().split_once('='))
            .find(|(k, _)| *k == COOKIE)
            .map(|(_, v)| v)
            .unwrap_or("")
    }
    /// False when a browser says the request was made by a different site, or by
    /// another app on this host: cookies are shared between a host's ports, so
    /// SameSite alone doesn't stop those. Tools like curl send neither header.
    fn same_origin(&self) -> bool {
        match (&self.fetch_site, &self.origin) {
            (Some(site), _) => site == "same-origin" || site == "none",
            (None, Some(o)) => o.split_once("://").is_some_and(|(_, host)| host.eq_ignore_ascii_case(&self.host)),
            (None, None) => true,
        }
    }
    /// The address the request came from. Behind the trusted proxy that is the last one in
    /// X-Forwarded-For, which the proxy added itself; the client can make up the others.
    fn client(&self, peer: IpAddr, trusted_proxy: Option<IpAddr>) -> IpAddr {
        if trusted_proxy != Some(peer) {
            return peer;
        }
        let last = self.forwarded_for.rsplit(',').next().unwrap_or("").trim();
        let ip = last.parse().or_else(|_| last.parse::<SocketAddr>().map(|a| a.ip()));
        ip.map_or(peer, |ip: IpAddr| ip.to_canonical())
    }
    fn has_body(&self) -> bool {
        self.chunked || self.content_length.is_some_and(|n| n > 0)
    }
}

/// Like `BufRead::read_line`, but fails past `max` bytes or `until` instead of
/// letting the sender grow the line without end.
fn read_line<R: BufRead>(r: &mut R, line: &mut String, max: usize, until: Instant) -> io::Result<usize> {
    let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_string());
    let mut out = Vec::new();
    loop {
        let buf = r.fill_buf()?;
        let end = buf.iter().position(|&b| b == b'\n');
        let n = end.map_or(buf.len(), |i| i + 1);
        if out.len() + n > max {
            return Err(bad("line too long"));
        }
        out.extend_from_slice(&buf[..n]);
        r.consume(n);
        // Checked for complete lines too, or one short line at a time never times out.
        if Instant::now() > until {
            return Err(bad("request too slow"));
        }
        if n == 0 || end.is_some() {
            // A proxy may not take a lone line feed for the end of a line.
            if end.is_some() && !out.ends_with(b"\r\n") {
                return Err(bad("bad line end"));
            }
            break;
        }
    }
    line.push_str(std::str::from_utf8(&out).map_err(|_| bad("not UTF-8"))?);
    Ok(out.len())
}

/// Digits only: `parse` and `from_str_radix` also take a plus sign.
fn number(s: &str, radix: u32) -> io::Result<u64> {
    u64::from_str_radix(s, radix)
        .ok()
        .filter(|_| s.chars().all(|c| c.is_digit(radix)))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad length"))
}

/// Strict about line ends, header names and lengths. A reverse proxy that reads one of
/// them differently could otherwise pass on a second request hidden in the first.
fn read_request<R: BufRead>(r: &mut R) -> io::Result<Option<Request>> {
    // Wait for the first byte: an idle keep-alive connection isn't a slow one.
    if r.fill_buf()?.is_empty() {
        return Ok(None);
    }
    let until = Instant::now() + HEADER_TIME;
    let mut line = String::new();
    read_line(r, &mut line, MAX_HEADER, until)?;
    let mut total = line.len();
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let version = parts.next().unwrap_or("HTTP/1.1").to_string();
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.clone(), String::new()),
    };
    let mut req = Request {
        method,
        path,
        target,
        query,
        host: String::new(),
        origin: None,
        fetch_site: None,
        auth: String::new(),
        cookie: String::new(),
        forwarded_for: String::new(),
        user_agent: String::new(),
        content_length: None,
        chunked: false,
        keep_alive: version != "HTTP/1.0",
        expect_continue: false,
    };
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "bad headers");
    loop {
        line.clear();
        let n = read_line(r, &mut line, MAX_HEADER - total, until)?;
        total += n;
        if n == 0 {
            return Err(bad());
        }
        let l = line.strip_suffix("\r\n").ok_or_else(bad)?;
        if l.is_empty() {
            break;
        }
        let (k, v) = l.split_once(':').ok_or_else(bad)?;
        if k.is_empty() || !k.bytes().all(|b| b.is_ascii_graphic()) || v.contains(['\r', '\0']) {
            return Err(bad());
        }
        let (k, v) = (k.to_ascii_lowercase(), v.trim());
        match k.as_str() {
            "host" => req.host = v.to_string(),
            "origin" => req.origin = Some(v.to_string()),
            "sec-fetch-site" => req.fetch_site = Some(v.to_ascii_lowercase()),
            "authorization" => req.auth = v.to_string(),
            "cookie" => req.cookie = v.to_string(),
            "x-forwarded-for" => req.forwarded_for = v.to_string(),
            // Anyone can save one with a result, so leave out what takes up more space there.
            "user-agent" => req.user_agent = v.chars().filter(|c| (' '..='~').contains(c) && *c != '<').take(300).collect(),
            // One length only, given in one way.
            "content-length" | "transfer-encoding" if req.chunked || req.content_length.is_some() => return Err(bad()),
            "content-length" => req.content_length = Some(number(v, 10)?),
            "transfer-encoding" if version == "HTTP/1.1" && v.eq_ignore_ascii_case("chunked") => req.chunked = true,
            "transfer-encoding" => return Err(bad()),
            "expect" => req.expect_continue = v.eq_ignore_ascii_case("100-continue"),
            "connection" => {
                let v = v.to_ascii_lowercase();
                if v.contains("close") {
                    req.keep_alive = false;
                } else if v.contains("keep-alive") {
                    req.keep_alive = true;
                }
            }
            _ => {}
        }
    }
    Ok(Some(req))
}

/// Read the request body, passing each piece to `sink`. Errors past `limit` bytes.
fn read_body<R: BufRead>(r: &mut R, req: &Request, limit: u64, mut sink: impl FnMut(&[u8])) -> io::Result<u64> {
    let mut buf = vec![0u8; CHUNK];
    let mut total = 0u64;
    let too_big = || io::Error::new(io::ErrorKind::InvalidData, "body too large");
    let mut copy = |r: &mut R, mut left: u64, total: &mut u64| -> io::Result<()> {
        while left > 0 {
            let n = r.read(&mut buf[..left.min(CHUNK as u64) as usize])?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            sink(&buf[..n]);
            left -= n as u64;
            *total += n as u64;
        }
        Ok(())
    };
    if req.chunked {
        let mut line = String::new();
        loop {
            line.clear();
            read_line(r, &mut line, MAX_CHUNK_LINE, Instant::now() + HEADER_TIME)?;
            let size = number(line.split(';').next().unwrap_or("").trim_end(), 16)?;
            if size == 0 {
                // Trailers, up to an empty line.
                let (mut left, until) = (MAX_HEADER, Instant::now() + HEADER_TIME);
                loop {
                    line.clear();
                    left -= read_line(r, &mut line, left, until)?;
                    if line.is_empty() || line == "\r\n" {
                        return Ok(total);
                    }
                }
            }
            if size > limit - total {
                return Err(too_big());
            }
            copy(r, size, &mut total)?;
            line.clear();
            read_line(r, &mut line, MAX_CHUNK_LINE, Instant::now() + HEADER_TIME)?;
            if line != "\r\n" {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad chunk"));
            }
        }
    }
    let len = req.content_length.unwrap_or(0);
    if len > limit {
        return Err(too_big());
    }
    copy(r, len, &mut total)?;
    Ok(total)
}

fn read_form<R: BufRead>(r: &mut R, req: &Request) -> io::Result<Vec<(String, String)>> {
    let mut body = Vec::new();
    read_body(r, req, MAX_FORM, |b| body.extend_from_slice(b))?;
    Ok(parse_form(&String::from_utf8_lossy(&body)))
}

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                match u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16) {
                    Ok(v) => {
                        out.push(v);
                        i += 2;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_form(s: &str) -> Vec<(String, String)> {
    s.split('&')
        .filter(|kv| !kv.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (url_decode(k), url_decode(v))
        })
        .collect()
}

fn field<'a>(f: &'a [(String, String)], k: &str) -> &'a str {
    f.iter().find(|(kk, _)| kk == k).map(|(_, v)| v.as_str()).unwrap_or("")
}

fn query_param<'a>(q: &'a str, key: &str) -> Option<&'a str> {
    q.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        (k == key).then_some(v)
    })
}

fn head<W: Write>(w: &mut W, status: &str, ctype: &str, len: u64, keep: bool, extra: &str) -> io::Result<()> {
    // One write: on TLS, `write!` straight to `w` sends a record per fragment.
    let head = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {ctype}\r\n\
         Content-Length: {len}\r\n\
         Cache-Control: no-store, no-cache, must-revalidate\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\n\
         {extra}\
         Connection: {}\r\n\r\n",
        if keep { "keep-alive" } else { "close" }
    );
    w.write_all(head.as_bytes())
}

fn respond<W: Write>(w: &mut W, status: &str, ctype: &str, body: &[u8], keep: bool) -> io::Result<()> {
    respond_x(w, status, ctype, body, keep, "")
}

fn respond_x<W: Write>(w: &mut W, status: &str, ctype: &str, body: &[u8], keep: bool, extra: &str) -> io::Result<()> {
    head(w, status, ctype, body.len() as u64, keep, extra)?;
    w.write_all(body)?;
    w.flush()
}

fn json<W: Write>(w: &mut W, status: &str, body: &str, keep: bool) -> io::Result<()> {
    respond(w, status, "application/json", body.as_bytes(), keep)
}

fn json_err<W: Write>(w: &mut W, status: &str, msg: &str, keep: bool) -> io::Result<()> {
    json(w, status, &format!("{{\"error\":{}}}", json_str(msg)), keep)
}

const PAGE_HEADERS: &str = "X-Frame-Options: DENY\r\nContent-Security-Policy: frame-ancestors 'none'\r\n";

fn html<W: Write>(w: &mut W, state: &State, body: &str, keep: bool) -> io::Result<()> {
    let hsts = if state.acceptor.info().1 == certs::SELF_SIGNED { "" } else { HSTS };
    respond_x(w, "200 OK", "text/html; charset=utf-8", body.as_bytes(), keep, &format!("{PAGE_HEADERS}{hsts}"))
}

fn session_cookie(token: &str) -> String {
    format!("Set-Cookie: {COOKIE}={token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=43200\r\n")
}

fn cert_json(state: &State, host_hdr: &str) -> String {
    let (i, source) = state.acceptor.info();
    let mut suggest = certs::default_names();
    let h = match host_hdr.find(']') {
        Some(e) if host_hdr.starts_with('[') => host_hdr[1..e].to_string(),
        _ => host_hdr.split(':').next().unwrap_or("").to_string(),
    };
    if !h.is_empty() && !suggest.contains(&h.to_ascii_lowercase()) {
        suggest.insert(1, h.to_ascii_lowercase());
    }
    format!(
        "{{\"source\":{},\"subject\":{},\"issuer\":{},\"not_before\":{},\"not_after\":{},\"fingerprint\":{},\"auto_renew\":{},\"suggest\":[{}]}}",
        json_str(&source),
        json_str(&i.subject),
        json_str(&i.issuer),
        json_str(&i.not_before),
        json_str(&i.not_after),
        json_str(&i.fingerprint),
        source == certs::SELF_SIGNED,
        suggest.iter().map(|s| json_str(s)).collect::<Vec<_>>().join(",")
    )
}

fn num(q: &str, key: &str) -> String {
    match query_param(q, key).and_then(|v| v.parse::<f64>().ok()) {
        Some(v) if v.is_finite() && (0.0..1e9).contains(&v) => format!("{}", (v * 1000.0).round() / 1000.0),
        _ => "null".into(),
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Store a result with everything the admin should see, and return (id, json reply).
fn save_result(state: &State, req: &Request, peer: IpAddr, proto: &str) -> io::Result<String> {
    let id = store::new_id()?;
    let names = state.resolver.get(peer, Duration::from_millis(2500));
    let q = &req.query;
    let line = format!(
        "{{\"id\":{},\"ts\":{},\"ip\":{},\"host\":{},\"netbios\":{},\"ua\":{},\"tls\":{},\
         \"down\":{},\"up\":{},\"ping\":{},\"jitter\":{},\"loss\":{},\"down_lat\":{},\"up_lat\":{},\
         \"ping_min\":{},\"ping_p90\":{},\"down_peak\":{},\"up_peak\":{},\"down_mb\":{},\"up_mb\":{},\
         \"streams\":{},\"dur\":{}}}",
        json_str(&id),
        now(),
        json_str(&peer.to_string()),
        json_str(&names.dns),
        json_str(&names.netbios),
        json_str(&req.user_agent),
        json_str(proto),
        num(q, "down"),
        num(q, "up"),
        num(q, "ping"),
        num(q, "jitter"),
        num(q, "loss"),
        num(q, "down_lat"),
        num(q, "up_lat"),
        num(q, "ping_min"),
        num(q, "ping_p90"),
        num(q, "down_peak"),
        num(q, "up_peak"),
        num(q, "down_mb"),
        num(q, "up_mb"),
        num(q, "streams"),
        num(q, "dur"),
    );
    state.results.append(&line)?;
    let host = names.best();
    info!(
        "result {} from {peer}{}: down {} Mbps, up {} Mbps, ping {} ms",
        store::display_id(&id),
        if host.is_empty() { String::new() } else { format!(" ({host})") },
        num(q, "down"),
        num(q, "up"),
        num(q, "ping")
    );
    let d = store::display_id(&id);
    Ok(format!("{{\"id\":{},\"url\":{}}}", json_str(&d), json_str(&format!("/r/{d}"))))
}

fn locked_msg(secs: u64) -> String {
    format!("Too many failed attempts. Try again in {} minute(s).", secs.div_ceil(60))
}

const BUSY: &str = "Too many people are signing in right now. Try again in a moment.";

fn obj_json(o: &[(String, Val)]) -> String {
    format!("{{{}}}", o.iter().map(|(k, v)| format!("{}:{}", json_str(k), v.to_json())).collect::<Vec<_>>().join(","))
}

fn public_result(o: &[(String, Val)], extra: &[(&str, String)]) -> String {
    store::project(o, store::PUBLIC_FIELDS, extra)
}

fn handle<S: Read + Write>(stream: S, peer: IpAddr, proto: &str, state: &State) -> io::Result<()> {
    let mut r = BufReader::with_capacity(CHUNK, stream);
    let connected = peer;
    while let Some(req) = read_request(&mut r)? {
        let keep = req.keep_alive;
        let peer = req.client(connected, state.trusted_proxy);
        let ip = peer.to_string();
        let client = client_key(peer);
        if req.expect_continue {
            r.get_mut().write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
        }
        let m = req.method.as_str();
        let path = req.path.as_str();
        let changes = m != "GET" && (path.starts_with("/api/admin/") || path == "/api/results");
        let foreign = changes && !req.same_origin();
        let is_admin_api = path.starts_with("/api/admin/") && path != "/api/admin/login";
        let session_ok = state.auth.session_valid(&client, req.session());
        let basic = if !session_ok && is_admin_api && !foreign && !req.auth.is_empty() { state.auth.check_basic(&client, &req.auth) } else { None };
        let admin_ok = session_ok || basic.is_some();
        // To ask again after reading a body: the sender decides how long that takes, and the
        // admin may have signed out or changed the password by then.
        let still_admin = || state.auth.session_valid(&client, req.session()) || basic.as_deref().is_some_and(|h| state.auth.is_current(h));

        match (m, path) {
            _ if foreign => {
                if state.warnings.allow("foreign") {
                    let short = |s: &str| s.escape_debug().take(200).collect::<String>();
                    warn!("refused {} {} from {ip}: sent by another web site or app", short(m), short(path));
                }
                json_err(r.get_mut(), "403 Forbidden", "Requests from other web sites or apps are not allowed.", false)?;
                break;
            }
            // Left unread, it would be taken for the next request, which a reverse proxy may
            // have sent for somebody else.
            _ if m != "POST" && req.has_body() => {
                json_err(r.get_mut(), "400 Bad Request", "Only POST requests can have a body.", false)?;
                break;
            }

            // ---- pages ----
            ("GET", "/") | ("GET", "/index.html") => html(r.get_mut(), state, INDEX, keep)?,
            ("GET", p) if p.starts_with("/r/") => html(r.get_mut(), state, RESULT, keep)?,
            ("GET", "/admin") | ("GET", "/admin/") => html(r.get_mut(), state, if session_ok { ADMIN } else { LOGIN }, keep)?,
            ("GET", "/ui.css") => respond(r.get_mut(), "200 OK", "text/css; charset=utf-8", UI_CSS.as_bytes(), keep)?,
            ("GET", "/charts.js") => respond(r.get_mut(), "200 OK", "text/javascript; charset=utf-8", CHARTS_JS.as_bytes(), keep)?,

            // ---- speed test ----
            ("GET", "/ping") | ("HEAD", "/ping") => respond(r.get_mut(), "200 OK", "text/plain", b"", keep)?,
            ("GET", "/healthz") => respond(r.get_mut(), "200 OK", "text/plain", b"ok\n", keep)?,
            ("GET", "/download") => {
                let bytes = query_param(&req.query, "bytes")
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(25 * 1024 * 1024)
                    .min(state.max_download);
                let w = r.get_mut();
                head(w, "200 OK", "application/octet-stream", bytes, keep, "")?;
                let p = payload();
                let mut left = bytes;
                while left > 0 {
                    let n = left.min(p.len() as u64) as usize;
                    w.write_all(&p[..n])?;
                    left -= n as u64;
                }
                w.flush()?;
            }
            ("POST", "/upload") => {
                let t = Instant::now();
                let n = read_body(&mut r, &req, u64::MAX, |_| {})?;
                let body = format!("{{\"bytes\":{n},\"ms\":{:.3}}}", t.elapsed().as_secs_f64() * 1e3);
                json(r.get_mut(), "200 OK", &body, keep)?
            }

            // ---- public API ----
            ("GET", "/api/info") => {
                state.resolver.prefetch(peer);
                let body = format!(
                    "{{\"version\":\"{}\",\"udp_port\":{},\"client_ip\":{},\"max_download\":{},\"tls\":{}}}",
                    env!("CARGO_PKG_VERSION"),
                    state.udp_port,
                    json_str(&ip),
                    state.max_download,
                    json_str(proto)
                );
                json(r.get_mut(), "200 OK", &body, keep)?
            }
            ("GET", "/api/settings") => {
                let body = state.settings.0.read().unwrap().to_json();
                json(r.get_mut(), "200 OK", &body, keep)?
            }
            ("POST", "/api/results") => {
                if req.has_body() {
                    read_body(&mut r, &req, MAX_FORM, |_| {})?;
                }
                if !(state.saves.allow(&client) && state.saves_per_day.allow(&client)) {
                    json_err(r.get_mut(), "429 Too Many Requests", "too many results from this address; try again later", keep)?
                } else {
                    match save_result(state, &req, peer, proto) {
                        Ok(body) => json(r.get_mut(), "201 Created", &body, keep)?,
                        Err(e) => {
                            warn!("could not save result from {ip}: {e}");
                            json_err(r.get_mut(), "500 Internal Server Error", &format!("could not save: {e}"), keep)?
                        }
                    }
                }
            }
            ("GET", "/api/results") => {
                let shows = state.settings.0.read().unwrap().shows("history");
                let body = if !shows {
                    "[]".to_string()
                } else {
                    let rows: Vec<String> = state
                        .results
                        .recent(PUBLIC_HISTORY)
                        .iter()
                        .map(|o| {
                            let mine = store::get(o, "ip").is_some_and(|v| v.as_str() == ip);
                            let mut extra = vec![("mine", mine.to_string())];
                            if mine {
                                if let Some(id) = store::get(o, "id") {
                                    extra.push(("id", json_str(&store::display_id(id.as_str()))));
                                }
                            }
                            public_result(o, &extra)
                        })
                        .collect();
                    format!("[{}]", rows.join(","))
                };
                json(r.get_mut(), "200 OK", &body, keep)?
            }
            ("GET", p) if p.starts_with("/api/result/") => {
                let found = store::normalize_id(&url_decode(&p["/api/result/".len()..]))
                    .and_then(|id| state.results.find(&id).map(|o| (id, o)));
                match found {
                    Some((id, o)) => {
                        let body = public_result(&o, &[("id", json_str(&store::display_id(&id)))]);
                        json(r.get_mut(), "200 OK", &body, keep)?
                    }
                    None => json_err(r.get_mut(), "404 Not Found", "No result with that ID", keep)?,
                }
            }

            // ---- admin: sign in / out ----
            ("POST", "/api/admin/login") => {
                let f = read_form(&mut r, &req)?;
                match state.auth.login(&client, field(&f, "username").trim(), field(&f, "password")) {
                    Ok(tok) => {
                        info!("admin signed in from {ip}");
                        respond_x(r.get_mut(), "200 OK", "application/json", b"{\"ok\":true}", keep, &session_cookie(&tok))?
                    }
                    Err(LoginError::Wrong) => json_err(r.get_mut(), "401 Unauthorized", "Wrong username or password.", keep)?,
                    Err(LoginError::NotSet) => json_err(r.get_mut(), "403 Forbidden", auth::NOT_SET, keep)?,
                    Err(LoginError::Busy) => json_err(r.get_mut(), "503 Service Unavailable", BUSY, keep)?,
                    Err(LoginError::Locked(s)) => {
                        if state.warnings.allow("locked") {
                            warn!("admin sign-in locked for {ip} after repeated wrong passwords");
                        }
                        json_err(r.get_mut(), "429 Too Many Requests", &locked_msg(s), keep)?
                    }
                }
            }
            ("POST", "/api/admin/logout") => {
                if req.has_body() {
                    read_body(&mut r, &req, MAX_FORM, |_| {})?;
                }
                state.auth.logout(req.session());
                let cookie = format!("Set-Cookie: {COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0\r\n");
                respond_x(r.get_mut(), "200 OK", "application/json", b"{\"ok\":true}", keep, &cookie)?
            }
            (_, p) if p.starts_with("/api/admin/") && !admin_ok => {
                if req.has_body() {
                    read_body(&mut r, &req, MAX_CERT_UPLOAD, |_| {})?;
                }
                json_err(r.get_mut(), "401 Unauthorized", "Sign in as admin first.", keep)?
            }

            // ---- admin (signed in from here on) ----
            ("GET", "/api/admin/me") => {
                json(r.get_mut(), "200 OK", &format!("{{\"user\":{}}}", json_str(auth::USER)), keep)?
            }
            ("GET", "/api/admin/results") => {
                let rows: Vec<String> = state.results.recent(usize::MAX).iter().map(|o| obj_json(o)).collect();
                json(r.get_mut(), "200 OK", &format!("[{}]", rows.join(",")), keep)?
            }
            ("DELETE", "/api/admin/results") => match state.results.clear() {
                Ok(()) => {
                    warn!("all results deleted by admin from {ip}");
                    json(r.get_mut(), "200 OK", "{\"ok\":true}", keep)?
                }
                Err(e) => json_err(r.get_mut(), "500 Internal Server Error", &e.to_string(), keep)?,
            },
            ("POST", "/api/admin/settings") => {
                let f = read_form(&mut r, &req)?;
                if !still_admin() {
                    json_err(r.get_mut(), "401 Unauthorized", "Sign in as admin first.", false)?;
                    break;
                }
                let mut s = Settings {
                    hidden: store::parse_hidden(field(&f, "hidden")),
                    duration: field(&f, "duration").parse().unwrap_or(10),
                    streams: field(&f, "streams").parse().unwrap_or(5),
                };
                s.sanitize();
                match s.save(&state.paths) {
                    Ok(()) => {
                        let body = s.to_json();
                        *state.settings.0.write().unwrap() = s;
                        json(r.get_mut(), "200 OK", &body, keep)?
                    }
                    Err(e) => json_err(r.get_mut(), "500 Internal Server Error", &e.to_string(), keep)?,
                }
            }
            ("POST", "/api/admin/password") => {
                let f = read_form(&mut r, &req)?;
                let (cur, new) = (field(&f, "current"), field(&f, "new"));
                if new.chars().count() < auth::MIN_PASSWORD {
                    json_err(r.get_mut(), "400 Bad Request", &format!("New password must be at least {} characters.", auth::MIN_PASSWORD), keep)?
                } else {
                    match state.auth.verify(&client, auth::USER, cur) {
                        Err(LoginError::Wrong) => json_err(r.get_mut(), "403 Forbidden", "Current password is wrong.", keep)?,
                        Err(LoginError::NotSet) => json_err(r.get_mut(), "403 Forbidden", auth::NOT_SET, keep)?,
                        Err(LoginError::Busy) => json_err(r.get_mut(), "503 Service Unavailable", BUSY, keep)?,
                        Err(LoginError::Locked(s)) => json_err(r.get_mut(), "429 Too Many Requests", &locked_msg(s), keep)?,
                        Ok(verified) => match state.auth.change_password(&verified, new) {
                            Ok(hash) => {
                                info!("admin password changed from {ip}");
                                // Every session has ended, this browser's too: give it a new one.
                                let token = if session_ok { state.auth.new_session(&client, &hash).ok() } else { None };
                                let cookie = token.map_or(String::new(), |t| session_cookie(&t));
                                respond_x(r.get_mut(), "200 OK", "application/json", b"{\"ok\":true}", keep, &cookie)?
                            }
                            Err(e) => json_err(r.get_mut(), "500 Internal Server Error", &e.to_string(), keep)?,
                        },
                    }
                }
            }
            ("GET", "/api/admin/cert") => {
                let body = cert_json(state, &req.host);
                json(r.get_mut(), "200 OK", &body, keep)?
            }
            ("POST", "/api/admin/cert") => {
                let mut body = Vec::new();
                if read_body(&mut r, &req, MAX_CERT_UPLOAD, |b| body.extend_from_slice(b)).is_err() {
                    json_err(r.get_mut(), "413 Payload Too Large", "Upload larger than 1 MB.", false)?;
                    break;
                }
                if !still_admin() {
                    json_err(r.get_mut(), "401 Unauthorized", "Sign in as admin first.", false)?;
                    break;
                }
                let _change = state.cert_change.lock().unwrap();
                match certs::install_upload(&state.paths, &body) {
                    Ok(ctx) => {
                        state.acceptor.swap(ctx, "uploaded".into());
                        info!("TLS: new certificate uploaded from {ip}");
                        let body = cert_json(state, &req.host);
                        json(r.get_mut(), "200 OK", &body, keep)?
                    }
                    Err(e) => json_err(r.get_mut(), "400 Bad Request", &e, keep)?,
                }
            }
            ("POST", "/api/admin/cert/selfsigned") => {
                let f = read_form(&mut r, &req)?;
                if !still_admin() {
                    json_err(r.get_mut(), "401 Unauthorized", "Sign in as admin first.", false)?;
                    break;
                }
                let names: Vec<String> = field(&f, "names").split([',', ' ', '\n']).map(str::to_string).collect();
                let _change = state.cert_change.lock().unwrap();
                match certs::clean_names(&names).map_err(io::Error::other).and_then(|n| certs::regenerate_self_signed(&state.paths, &n)) {
                    Ok((ctx, source)) => {
                        state.acceptor.swap(ctx, source);
                        info!("TLS: new self-signed certificate generated from {ip}");
                        let body = cert_json(state, &req.host);
                        json(r.get_mut(), "200 OK", &body, keep)?
                    }
                    Err(e) => json_err(r.get_mut(), "400 Bad Request", &e.to_string(), keep)?,
                }
            }
            ("DELETE", "/api/admin/cert") => {
                let _change = state.cert_change.lock().unwrap();
                match certs::reset_to_self_signed(&state.paths) {
                    Ok((ctx, source)) => {
                        state.acceptor.swap(ctx, source);
                        info!("TLS: reverted to self-signed certificate from {ip}");
                        let body = cert_json(state, &req.host);
                        json(r.get_mut(), "200 OK", &body, keep)?
                    }
                    Err(e) => json_err(r.get_mut(), "500 Internal Server Error", &e.to_string(), keep)?,
                }
            }

            _ => {
                if req.has_body() {
                    read_body(&mut r, &req, u64::MAX, |_| {})?;
                }
                respond(r.get_mut(), "404 Not Found", "text/plain", b"not found\n", keep)?
            }
        }
        if !keep {
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits;

    #[test]
    fn forms() {
        let f = parse_form("username=admin&password=a%2Bb+c%25&x");
        assert_eq!(field(&f, "username"), "admin");
        assert_eq!(field(&f, "password"), "a+b c%");
        assert_eq!(url_decode("100%"), "100%");
        assert_eq!(url_decode("%4"), "%4");
    }

    fn parse(s: &str) -> io::Result<Option<Request>> {
        read_request(&mut s.as_bytes())
    }

    #[test]
    fn oversized_input_is_refused() {
        assert!(parse(&format!("GET / HTTP/1.1\r\nX: {}", "a".repeat(MAX_HEADER))).is_err());
        assert!(parse(&format!("GET / HTTP/1.1\r\n{}\r\n", "X: aaaaaaaa\r\n".repeat(2000))).is_err());
        assert!(parse("POST / HTTP/1.1\r\nContent-Length: 5x\r\n\r\n").is_err());
        let body = |b: &str, limit| {
            let req = parse("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap().unwrap();
            read_body(&mut b.as_bytes(), &req, limit, |_| {})
        };
        assert_eq!(body("3\r\nabc\r\n2\r\nde\r\n0\r\nT: x\r\n\r\n", 5).unwrap(), 5);
        assert!(body("3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n", 5).is_err());
        // Used to overflow and pass the limit.
        let e = body("1\r\na\r\nffffffffffffffff\r\naaaa", 5).unwrap_err();
        assert_eq!(e.to_string(), "body too large");
    }

    #[test]
    fn unclear_lengths_are_refused() {
        let post = |h: &str| parse(&format!("POST / HTTP/1.1\r\n{h}\r\n\r\n"));
        assert_eq!(post("content-length:5").unwrap().unwrap().content_length, Some(5));
        assert!(post("Transfer-Encoding: Chunked").unwrap().unwrap().chunked);
        for h in [
            "Content-Length: +5",
            "Content-Length: ",
            "Content-Length: 5, 5",
            "Content-Length: 5\r\nContent-Length: 5",
            "Content-Length: 0\r\nTransfer-Encoding: chunked",
            "Transfer-Encoding: chunked\r\nContent-Length: 5",
            "Transfer-Encoding: xchunked",
            "Transfer-Encoding: chunked, identity",
            "Transfer-Encoding: gzip",
            "Content-Length : 5",
            " Content-Length: 5",
            "X: a\r\n Content-Length: 5",
            "X: a\nContent-Length: 5",
            "X: a\rContent-Length: 5",
            "Content-Length",
            ": 5",
            " \r\nContent-Length: 5",
        ] {
            assert!(post(h).is_err(), "{h:?}");
        }
        assert!(parse("POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n").is_err());
        let req = post("Transfer-Encoding: chunked").unwrap().unwrap();
        let body = |b: &str| read_body(&mut b.as_bytes(), &req, 9, |_| {});
        assert_eq!(body("3;x=y\r\nabc\r\n0\r\n\r\n").unwrap(), 3);
        for b in ["+3\r\nabc\r\n0\r\n\r\n", "\r\n\r\n", "3\nabc\r\n0\r\n\r\n", "3\r\nabcd\r\n0\r\n\r\n"] {
            assert!(body(b).is_err(), "{b:?}");
        }
    }

    #[test]
    fn late_header_lines_are_refused() {
        let past = Instant::now();
        std::thread::sleep(Duration::from_millis(2));
        assert!(read_line(&mut "X: y\r\n".as_bytes(), &mut String::new(), 100, past).is_err());
    }

    #[test]
    fn headers_go_out_in_one_write() {
        struct Count(u32);
        impl Write for Count {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                self.0 += 1;
                Ok(b.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut w = Count(0);
        head(&mut w, "200 OK", "text/plain", 0, true, "").unwrap();
        assert_eq!(w.0, 1);
    }

    struct Fake<'a>(&'a [u8], &'a mut Vec<u8>);
    impl Read for Fake<'_> {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            self.0.read(b)
        }
    }
    impl Write for Fake<'_> {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.1.write(b)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn state(name: &str) -> State {
        let dir = std::env::temp_dir().join(format!("netprobe-test-http-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        certs::create_data_dir(&dir).unwrap();
        let paths = Paths { dir: dir.clone() };
        auth::write_password(&paths, "pw123456").unwrap();
        let (ctx, source) = certs::self_signed_context(&paths).unwrap();
        State {
            acceptor: Acceptor::new(ctx, source),
            cert_change: Mutex::new(()),
            auth: Auth::new(Paths { dir }, auth::load_hash(&paths)),
            results: Results::open(&paths).unwrap(),
            settings: SettingsStore(Default::default()),
            resolver: Resolver::new(),
            conns: Connections::new(),
            saves: Rate::new(limits::SAVES),
            saves_per_day: Rate::new(limits::SAVES_PER_DAY),
            warnings: Rate::new(limits::WARNINGS),
            trusted_proxy: None,
            max_download: 0,
            udp_port: 0,
            paths,
        }
    }

    const PEER: [u8; 4] = [10, 0, 0, 1];

    /// Everything the server answers to this input.
    fn answer(state: &State, input: &str) -> String {
        let mut out = Vec::new();
        handle(Fake(input.as_bytes(), &mut out), PEER.into(), "TLSv1.3", state).unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    #[test]
    fn body_of_a_get_is_not_the_next_request() {
        let s = state("smuggle");
        let inner = "GET /healthz HTTP/1.1\r\nX: ";
        for line in ["GET /ping", "HEAD /ping", "DELETE /api/results", "GET /none"] {
            let out = answer(&s, &format!("{line} HTTP/1.1\r\nContent-Length: {}\r\n\r\n{inner}", inner.len()));
            assert!(out.starts_with("HTTP/1.1 400 ") && out.matches("HTTP/1.1 ").count() == 1, "{line}: {out}");
        }
        std::fs::remove_dir_all(&s.paths.dir).unwrap();
    }

    #[test]
    fn password_change_gives_this_browser_a_new_session() {
        let s = state("newsession");
        let token = s.auth.login("10.0.0.1", "admin", "pw123456").ok().unwrap();
        let post = |path: &str, token: &str, body: &str| {
            answer(&s, &format!("POST {path} HTTP/1.1\r\nCookie: {COOKIE}={token}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()))
        };
        let out = post("/api/admin/password", &token, "current=pw123456&new=pw654321");
        let new = out.split_once(&format!("{COOKIE}=")).unwrap().1.split(';').next().unwrap();
        assert!(new.len() == 64 && new != token);
        assert!(post("/api/admin/settings", &token, "streams=3").starts_with("HTTP/1.1 401 "));
        assert!(post("/api/admin/settings", new, "streams=3").starts_with("HTTP/1.1 200 "));
        std::fs::remove_dir_all(&s.paths.dir).unwrap();
    }

    #[test]
    fn sign_out_stops_an_upload_that_is_under_way() {
        let s = state("held");
        let token = s.auth.login("10.0.0.1", "admin", "pw123456").ok().unwrap();
        /// Signs out between the headers and the body.
        struct Held<'a>(Vec<Vec<u8>>, &'a State, &'a str, &'a mut Vec<u8>);
        impl Read for Held<'_> {
            fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
                let part = self.0.remove(0);
                if self.0.is_empty() {
                    self.1.auth.logout(self.2);
                }
                b[..part.len()].copy_from_slice(&part);
                Ok(part.len())
            }
        }
        impl Write for Held<'_> {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                self.3.write(b)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        for (path, body) in [("settings", "streams=3"), ("cert", "x"), ("cert/selfsigned", "names=evil")] {
            let token = if path == "settings" { token.clone() } else { s.auth.login("10.0.0.1", "admin", "pw123456").ok().unwrap() };
            let headers = format!("POST /api/admin/{path} HTTP/1.1\r\nCookie: {COOKIE}={token}\r\nContent-Length: {}\r\n\r\n", body.len());
            let mut out = Vec::new();
            handle(Held(vec![headers.into(), body.into()], &s, &token, &mut out), PEER.into(), "TLSv1.3", &s).unwrap();
            assert!(out.starts_with(b"HTTP/1.1 401 "), "{path}: {}", String::from_utf8_lossy(&out));
        }
        std::fs::remove_dir_all(&s.paths.dir).unwrap();
    }

    #[test]
    fn only_the_trusted_proxy_names_the_client() {
        let client = |h: &str, proxy: Option<[u8; 4]>| {
            let req = parse(&format!("GET / HTTP/1.1\r\n{h}\r\n")).unwrap().unwrap();
            req.client(PEER.into(), proxy.map(IpAddr::from)).to_string()
        };
        let xff = "X-Forwarded-For: 1.1.1.1, 10.0.0.7\r\n";
        assert_eq!(client(xff, None), "10.0.0.1");
        assert_eq!(client(xff, Some([10, 0, 0, 2])), "10.0.0.1");
        assert_eq!(client(xff, Some(PEER)), "10.0.0.7");
        assert_eq!(client(&format!("X-Forwarded-For: 2.2.2.2\r\n{xff}"), Some(PEER)), "10.0.0.7");
        assert_eq!(client("X-Forwarded-For: [2001:db8::1]:443\r\n", Some(PEER)), "2001:db8::1");
        assert_eq!(client("X-Forwarded-For: x\r\n", Some(PEER)), "10.0.0.1");
        assert_eq!(client("", Some(PEER)), "10.0.0.1");
    }

    #[test]
    fn admin_api_needs_sign_in() {
        let state = state("signin");
        let status = |line: &str, headers: &str| {
            answer(&state, &format!("{line} HTTP/1.1\r\n{headers}Connection: close\r\n\r\n")).split(' ').nth(1).unwrap().to_string()
        };
        for line in [
            "GET /api/admin/results",
            "DELETE /api/admin/results",
            "GET /api/admin/cert",
            "POST /api/admin/cert",
            "DELETE /api/admin/cert",
            "POST /api/admin/password",
            "POST /api/admin/settings",
        ] {
            assert_eq!(status(line, ""), "401", "{line}");
        }
        let basic = format!("Authorization: Basic {}\r\n", auth::b64encode(b"admin:pw123456"));
        assert_eq!(status("GET /api/admin/results", &basic), "200");
        std::fs::remove_dir_all(&state.paths.dir).unwrap();
    }

    #[test]
    fn origin_check() {
        let ok = |h: &str| parse(&format!("POST / HTTP/1.1\r\nHost: pc:9000\r\n{h}\r\n")).unwrap().unwrap().same_origin();
        assert!(ok("") && ok("Origin: https://pc:9000\r\n") && ok("Sec-Fetch-Site: same-origin\r\n"));
        assert!(!ok("Origin: https://pc:8443\r\n") && !ok("Origin: null\r\n") && !ok("Sec-Fetch-Site: same-site\r\n"));
    }
}
