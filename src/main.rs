//! netprobe — self-hosted internal speed test + packet loss server.
//!
//!   netprobe serve  [--listen 0.0.0.0:9000] [--udp 0.0.0.0:9001] [--data-dir ./data]
//!                   [--cert FILE --key FILE] [--admin-password PW] [--max-download-mb N]
//!   netprobe reset-password [--data-dir ./data] [--password PW]
//!   netprobe client HOST[:PORT] [--count N] [--interval-ms MS] [--size BYTES] [--timeout-ms MS]

#[macro_use]
mod log;
mod auth;
mod certs;
mod hostname;
mod http;
mod limits;
mod store;
mod tls;
mod udp;
#[cfg(windows)]
mod winacl;

use std::env;
use std::path::PathBuf;
use std::process::exit;
use std::sync::Arc;

fn usage() -> ! {
    eprintln!(
        "netprobe {ver}\n\
         \n\
         USAGE:\n  \
           netprobe serve  [OPTIONS]\n  \
           netprobe client HOST[:PORT] [--count N] [--interval-ms MS] [--size BYTES] [--timeout-ms MS]\n  \
           netprobe reset-password [--data-dir DIR] [--password PW]\n\
         \n\
         SERVE OPTIONS:\n  \
           --listen ADDR          HTTPS web UI + speed test        (default 0.0.0.0:9000)\n  \
           --udp ADDR             UDP packet-loss echo responder   (default 0.0.0.0:9001)\n  \
           --data-dir DIR         certificates, admin password, results (default ./data)\n  \
           --cert FILE --key FILE PEM certificate/key to use if none has been uploaded\n  \
           --admin-password PW    set the admin password (default: generated on first start)\n  \
           --max-download-mb N    cap per download request         (default 2048)\n\
         \n\
         CLIENT:\n  \
           Runs a true UDP packet-loss test against a server (default port 9001).\n\
         \n\
         RESET-PASSWORD:\n  \
           Sets a new admin password (generated unless --password is given) and prints it.\n  \
           Restart a running server afterwards.",
        ver = env!("CARGO_PKG_VERSION")
    );
    exit(2)
}

fn opt(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).map(|i| match args.get(i + 1) {
        Some(v) if !v.starts_with("--") => v.clone(),
        _ => {
            eprintln!("missing value for {name}");
            exit(2)
        }
    })
}

fn flag<T: std::str::FromStr>(args: &[String], name: &str, default: T) -> T {
    match opt(args, name) {
        Some(v) => v.parse().unwrap_or_else(|_| {
            eprintln!("invalid value for {name}: {v}");
            exit(2)
        }),
        None => default,
    }
}

fn die(msg: impl std::fmt::Display) -> ! {
    error!("{msg}");
    exit(1)
}

/// "Feb 10 22:31:41 2029 GMT" -> "2029-02-10"
fn short_date(asn1: &str) -> String {
    let p: Vec<&str> = asn1.split_whitespace().collect();
    let months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    match (p.first().and_then(|m| months.iter().position(|x| x == m)), p.get(1), p.get(3)) {
        (Some(m), Some(d), Some(y)) => format!("{y}-{:02}-{:0>2}", m + 1, d),
        _ => asn1.to_string(),
    }
}

/// "/CN=speed.lan/O=x" -> "speed.lan"
fn common_name(subject: &str) -> &str {
    subject.split('/').find_map(|p| p.strip_prefix("CN=")).unwrap_or(subject)
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("serve") => serve(&args),
        Some("client") => {
            let target = match args.get(1) {
                Some(t) if !t.starts_with("--") => t.clone(),
                _ => usage(),
            };
            let has_port = target.rsplit_once(':').is_some_and(|(h, p)| p.parse::<u16>().is_ok() && (!h.contains(':') || h.ends_with(']')));
            let target = if has_port { target } else { format!("{target}:9001") };
            let cfg = udp::ClientConfig {
                count: flag(&args, "--count", 1000),
                interval_ms: flag(&args, "--interval-ms", 10),
                size: flag(&args, "--size", 64),
                timeout_ms: flag(&args, "--timeout-ms", 2000),
            };
            if let Err(e) = udp::client(&target, cfg) {
                eprintln!("netprobe: client error: {e}");
                exit(1);
            }
        }
        Some("reset-password") => {
            let dir = PathBuf::from(opt(&args, "--data-dir").unwrap_or_else(|| "./data".into()));
            if let Err(e) = std::fs::create_dir_all(&dir) {
                die(format!("cannot create data dir {}: {e}", dir.display()));
            }
            let paths = certs::Paths { dir };
            let (pw, generated) = match opt(&args, "--password") {
                Some(p) if p.chars().count() >= auth::MIN_PASSWORD => (p, false),
                Some(_) => {
                    eprintln!("netprobe: password must be at least {} characters", auth::MIN_PASSWORD);
                    exit(2)
                }
                None => (auth::random_password().unwrap_or_else(|e| die(e)), true),
            };
            auth::write_password(&paths, &pw).unwrap_or_else(|e| die(e));
            let _ = std::fs::remove_file(paths.token());
            println!("Admin password reset. Sign in at /admin as:");
            println!("  username: {}", auth::USER);
            if generated {
                println!("  password: {pw}");
            } else {
                println!("  password: (the one you gave)");
            }
            println!("Restart netprobe if it is running.");
        }
        Some("--version") | Some("-V") => println!("netprobe {}", env!("CARGO_PKG_VERSION")),
        _ => usage(),
    }
}

fn serve(args: &[String]) {
    let listen = opt(args, "--listen").unwrap_or_else(|| "0.0.0.0:9000".into());
    let udp_addr = opt(args, "--udp").unwrap_or_else(|| "0.0.0.0:9001".into());
    let data_dir = PathBuf::from(opt(args, "--data-dir").unwrap_or_else(|| "./data".into()));
    let max_mb: u64 = flag(args, "--max-download-mb", 2048);
    let cert = opt(args, "--cert").map(PathBuf::from);
    let key = opt(args, "--key").map(PathBuf::from);
    if cert.is_some() != key.is_some() {
        die("--cert and --key must be given together");
    }
    let udp_port = udp_addr.rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or(9001);

    info!("netprobe {} starting", env!("CARGO_PKG_VERSION"));
    if let Err(e) = std::fs::create_dir_all(&data_dir) {
        die(format!("cannot create data folder {}: {e}", data_dir.display()));
    }
    let shown = std::fs::canonicalize(&data_dir).unwrap_or(data_dir.clone());
    let shown = shown.display().to_string();
    info!("data folder: {}", shown.strip_prefix(r"\\?\").unwrap_or(&shown));
    let paths = certs::Paths { dir: data_dir };
    certs::restrict_existing(&paths);

    let pw_flag = opt(args, "--admin-password").or_else(|| opt(args, "--admin-token"));
    let (hash, origin) = auth::init_password(&paths, pw_flag).unwrap_or_else(|e| die(format!("admin password: {e}")));
    match origin {
        auth::Origin::Generated(pw) => {
            info!("Generated admin password (user '{}'): {pw}", auth::USER);
            info!("  shown once; change it in the admin panel, or run `netprobe reset-password`");
        }
        auth::Origin::MigratedFromToken(pw) => info!("Admin password (user '{}') is your old admin token: {pw}", auth::USER),
        auth::Origin::FromFlag => info!("Admin password (user '{}') set from --admin-password", auth::USER),
        auth::Origin::Existing => {}
    }

    let (ctx, source) = certs::initial_context(&paths, cert, key).unwrap_or_else(|e| die(format!("TLS setup: {e}")));
    let acceptor = tls::Acceptor::new(ctx, source.clone());
    let ci = acceptor.info().0;
    info!("TLS: using {source} certificate for {} (expires {})", common_name(&ci.subject), short_date(&ci.not_after));

    let settings = store::Settings::load(&paths);
    let state = Arc::new(http::State {
        acceptor,
        paths,
        auth: auth::Auth::new(hash),
        results: store::Results::new(),
        settings: store::SettingsStore(std::sync::RwLock::new(settings)),
        resolver: hostname::Resolver::new(),
        conns: limits::Connections::new(),
        saves: limits::Rate::new(),
        max_download: max_mb * 1024 * 1024,
        udp_port,
    });

    let tcp = std::net::TcpListener::bind(&listen).unwrap_or_else(|e| die(format!("cannot listen on {listen}: {e}")));
    let udp = std::net::UdpSocket::bind(&udp_addr).unwrap_or_else(|e| die(format!("cannot listen on UDP {udp_addr}: {e}")));
    let port = tcp.local_addr().map(|a| a.port()).unwrap_or(9000);
    info!("speed test page: https://{listen}/");
    info!("admin panel: https://{listen}/admin  (user '{}')", auth::USER);
    info!("packet loss echo: udp://{udp_addr}  ->  netprobe client <this-host>:{udp_port}");
    std::thread::spawn(move || udp::serve(udp));
    http::serve(tcp, port, state);
}
