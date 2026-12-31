//! netprobe — self-hosted internal speed test + packet loss server.
//!
//!   netprobe serve  [--listen 0.0.0.0:9000] [--udp 0.0.0.0:9001] [--data-dir ./data]
//!                   [--cert FILE --key FILE] [--max-download-mb N] [--trusted-proxy IP]
//!   netprobe reset-password [--data-dir ./data] [--password-stdin]
//!   netprobe service install|uninstall|stop        (Windows, used by the setup program)
//!   netprobe client HOST[:PORT] [--count N] [--interval-ms MS] [--size BYTES] [--timeout-ms MS]

#[macro_use]
mod log;
mod auth;
mod certs;
mod hostname;
mod http;
mod limits;
mod port;
mod store;
mod tls;
mod udp;
#[cfg(windows)]
mod winacl;
#[cfg(windows)]
mod winsvc;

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
           netprobe reset-password [--data-dir DIR] [--password-stdin]\n\
         \n\
         SERVE OPTIONS:\n  \
           --listen ADDR          HTTPS web UI + speed test        (default 0.0.0.0:9000)\n  \
           --udp ADDR             UDP packet-loss echo responder   (default 0.0.0.0:9001)\n  \
           --data-dir DIR         certificates, admin password, results (default ./data; installed: the service's folder)\n  \
           --cert FILE --key FILE PEM certificate/key to use if none has been uploaded\n  \
           --max-download-mb N    cap per download request         (default 2048)\n  \
           --trusted-proxy IP     reverse proxy whose X-Forwarded-For header names the client\n\
         \n\
         The first start generates an admin password and prints it, unless the environment\n\
         variable {var} has one (8+ characters).\n\
         \n\
         CLIENT:\n  \
           Runs a true UDP packet-loss test against a server (default port 9001).\n\
         \n\
         RESET-PASSWORD:\n  \
           Sets a new admin password: a generated one, which it prints, or with\n  \
           --password-stdin the line you type or pipe in.\n  \
           A running server uses it right away.",
        ver = env!("CARGO_PKG_VERSION"),
        var = auth::PASSWORD_VAR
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

/// `./data`, or the service's folder for the copy that the Ubuntu package or
/// the Windows setup program installed.
fn data_dir(args: &[String]) -> PathBuf {
    if let Some(d) = opt(args, "--data-dir") {
        return d.into();
    }
    #[cfg(windows)]
    if winsvc::is_installed_copy() {
        return winsvc::data_dir();
    }
    #[cfg(target_os = "linux")]
    if env::current_exe().is_ok_and(|e| e == std::path::Path::new("/usr/bin/netprobe")) {
        return "/var/lib/netprobe".into();
    }
    "./data".into()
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

/// `--admin-password` and `--password` still work, for existing start commands and scripts.
fn password_opt(args: &[String], name: &str, instead: &str) -> Option<String> {
    let pw = opt(args, name)?;
    warn!("{name}: other users of this computer can read a command line. Use {instead} instead");
    Some(pw)
}

fn main() {
    tls::init();
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        // Windows starts services through its service manager.
        #[cfg(windows)]
        Some("serve") if args.iter().any(|a| a == "--service") => {
            if let Err(e) = winsvc::run(move || serve(&args)) {
                die(format!("--service only works when Windows starts netprobe as a service: {e}"));
            }
        }
        Some("serve") => serve(&args),
        #[cfg(windows)]
        Some("service") => {
            let done = match args.get(1).map(String::as_str) {
                Some("install") => winsvc::install(),
                Some("uninstall") => winsvc::uninstall().map(|()| String::new()),
                Some("remove-data") => winsvc::remove_data().map(|()| String::new()),
                Some("stop") => winsvc::stop(args.get(2).map(std::path::Path::new)).map(|()| String::new()),
                _ => usage(),
            };
            match done {
                Ok(notes) => print!("{notes}"),
                Err(e) => {
                    println!("{e}");
                    exit(1)
                }
            }
        }
        Some("client") => {
            let target = match args.get(1) {
                Some(t) if !t.starts_with("--") => t.clone(),
                _ => usage(),
            };
            let has_port = target.rsplit_once(':').is_some_and(|(h, p)| p.parse::<u16>().is_ok() && (!h.contains(':') || h.ends_with(']')));
            let target = if has_port {
                target
            } else if target.parse::<std::net::Ipv6Addr>().is_ok() {
                format!("[{target}]:9001")
            } else {
                format!("{target}:9001")
            };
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
            let dir = data_dir(&args);
            if let Err(e) = certs::create_data_dir(&dir) {
                die(format!("cannot create data dir {}: {e}", dir.display()));
            }
            let paths = certs::Paths { dir };
            let given = if args.iter().any(|a| a == "--password-stdin") {
                let mut line = String::new();
                std::io::stdin().read_line(&mut line).unwrap_or_else(|e| die(e));
                Some(line.trim_end_matches(['\r', '\n']).to_string())
            } else {
                password_opt(&args, "--password", "--password-stdin")
            };
            let (pw, generated) = match given {
                Some(p) if p.chars().count() >= auth::MIN_PASSWORD => (p, false),
                Some(_) => {
                    eprintln!("netprobe: password must be at least {} characters", auth::MIN_PASSWORD);
                    exit(2)
                }
                None => (auth::random_password().unwrap_or_else(|e| die(e)), true),
            };
            auth::write_password(&paths, &pw).unwrap_or_else(|e| die(format!("cannot save the password in {}: {e}", paths.dir.display())));
            let _ = std::fs::remove_file(paths.token());
            println!("Admin password reset. Sign in at /admin as:");
            println!("  username: {}", auth::USER);
            if generated {
                println!("  password: {pw}");
            } else {
                println!("  password: (the one you gave)");
            }
        }
        Some("--version") | Some("-V") => println!("netprobe {}", env!("CARGO_PKG_VERSION")),
        _ => usage(),
    }
}

fn serve(args: &[String]) {
    let listen = opt(args, "--listen").unwrap_or_else(|| "0.0.0.0:9000".into());
    let udp_addr = opt(args, "--udp").unwrap_or_else(|| "0.0.0.0:9001".into());
    let data_dir = data_dir(args);
    let service = args.iter().any(|a| a == "--service");
    let max_mb: u64 = flag(args, "--max-download-mb", 2048);
    let cert = opt(args, "--cert").map(PathBuf::from);
    let key = opt(args, "--key").map(PathBuf::from);
    if cert.is_some() != key.is_some() {
        die("--cert and --key must be given together");
    }
    let trusted_proxy = opt(args, "--trusted-proxy").map(|v| match v.parse::<std::net::IpAddr>() {
        Ok(ip) => ip.to_canonical(),
        Err(_) => die(format!("--trusted-proxy needs an IP address, not {v}")),
    });
    let udp_port = udp_addr.rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or(9001);

    #[cfg(windows)]
    if service {
        log::file::start(certs::Paths { dir: data_dir.clone() }.log());
    }

    info!("netprobe {} starting", env!("CARGO_PKG_VERSION"));
    if let Err(e) = certs::create_data_dir(&data_dir) {
        die(format!("cannot create data folder {}: {e}", data_dir.display()));
    }
    let shown = std::fs::canonicalize(&data_dir).unwrap_or(data_dir.clone());
    let shown = shown.display().to_string();
    info!("data folder: {}", shown.strip_prefix(r"\\?\").unwrap_or(&shown));
    let paths = certs::Paths { dir: data_dir };
    certs::restrict_existing(&paths);

    let instead = format!("the environment variable {}", auth::PASSWORD_VAR);
    let pw_flag = password_opt(args, "--admin-password", &instead)
        .or_else(|| password_opt(args, "--admin-token", &instead))
        .or_else(|| env::var(auth::PASSWORD_VAR).ok());
    let pw_given = pw_flag.is_some();
    let (hash, origin) = auth::init_password(&paths, pw_flag, service).unwrap_or_else(|e| die(format!("admin password: {e}")));
    match origin {
        auth::Origin::Generated(pw) => {
            info!("Generated admin password (user '{}'): {pw}", auth::USER);
            info!("  shown once; change it in the admin panel, or run `netprobe reset-password`");
        }
        auth::Origin::MigratedFromToken => info!("Admin password (user '{}') is your old admin token", auth::USER),
        auth::Origin::NotSet => warn!("{}", auth::NOT_SET),
        auth::Origin::FromFlag => info!("Admin password (user '{}') set to the one you gave", auth::USER),
        auth::Origin::Existing if pw_given => {
            info!("the admin password you gave was not used: one is already saved. Change it on the admin page or with `netprobe reset-password`")
        }
        auth::Origin::Existing => {}
    }

    let (ctx, source) = certs::initial_context(&paths, cert, key).unwrap_or_else(|e| die(format!("TLS setup: {e}")));
    let acceptor = tls::Acceptor::new(ctx, source.clone());
    let ci = acceptor.info().0;
    info!("TLS: using {source} certificate for {} (expires {})", common_name(&ci.subject), short_date(&ci.not_after));

    let settings = store::Settings::load(&paths);
    let results = store::Results::open(&paths).unwrap_or_else(|e| die(format!("saved results: {e}")));
    let state = Arc::new(http::State {
        acceptor,
        cert_change: std::sync::Mutex::new(()),
        auth: auth::Auth::new(certs::Paths { dir: paths.dir.clone() }, hash),
        paths,
        results,
        settings: store::SettingsStore(std::sync::RwLock::new(settings)),
        resolver: hostname::Resolver::new(),
        conns: limits::Connections::new(),
        saves: limits::Rate::new(limits::SAVES),
        saves_per_day: limits::Rate::new(limits::SAVES_PER_DAY),
        warnings: limits::Rate::new(limits::WARNINGS),
        trusted_proxy,
        max_download: max_mb * 1024 * 1024,
        udp_port,
    });

    let tcp = port::tcp(&listen).unwrap_or_else(|e| die(format!("cannot listen on {listen}: {e}")));
    let udp = port::udp(&udp_addr).unwrap_or_else(|e| die(format!("cannot listen on UDP {udp_addr}: {e}")));
    let port = tcp.local_addr().map(|a| a.port()).unwrap_or(9000);
    let ipv4_only = tcp.local_addr().is_ok_and(|a| a.is_ipv4() && (a.ip().is_unspecified() || a.ip().is_loopback()));
    let _ipv6 = ipv4_only.then(|| {
        port::hold_ipv6(port).unwrap_or_else(|e| die(format!("another program uses port {port} on IPv6, where browsers would find it instead of netprobe: {e}")))
    });
    info!("speed test page: https://{listen}/");
    info!("admin panel: https://{listen}/admin  (user '{}')", auth::USER);
    info!("packet loss echo: udp://{udp_addr}  ->  netprobe client <this-host>:{udp_port}");
    std::thread::spawn(move || udp::serve(udp));
    let renewals = state.clone();
    std::thread::spawn(move || http::renew_certificate(renewals));
    #[cfg(windows)]
    winsvc::started();
    http::serve(tcp, port, state);
}
