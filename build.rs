//! Links OpenSSL **statically** so the release binary runs on machines that
//! have nothing installed. No dependencies.
//!
//! Where OpenSSL is looked for, in order:
//!   OPENSSL_LIB_DIR  folder that holds the static libraries
//!   OPENSSL_DIR      OpenSSL install root
//!   common locations Windows: "Win64 OpenSSL" installer; macOS: Homebrew;
//!                    Linux: the system library folders (libssl-dev ships .a files)
//!
//! Set NETPROBE_DYNAMIC_OPENSSL=1 to link the shared libraries instead
//! (smaller binary, but the target machine then needs OpenSSL 3 installed).

use std::env;
use std::path::{Path, PathBuf};

fn main() {
    for v in ["OPENSSL_DIR", "OPENSSL_LIB_DIR", "NETPROBE_DYNAMIC_OPENSSL"] {
        println!("cargo:rerun-if-env-changed={v}");
    }
    println!("cargo:rerun-if-changed=build.rs");

    let os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let dynamic = env::var("NETPROBE_DYNAMIC_OPENSSL").is_ok_and(|v| v == "1");

    let dirs = candidate_dirs(&os);

    if dynamic {
        link_dynamic(&os, &dirs);
        return;
    }

    // (ssl, crypto) static library names per platform, most common first.
    let msvc = env::var("CARGO_CFG_TARGET_ENV").is_ok_and(|e| e == "msvc");
    let names: &[(&str, &str)] = if msvc {
        &[
            ("libssl_static", "libcrypto_static"), // Win64 OpenSSL 3.x
            ("libssl", "libcrypto"),               // vcpkg / self-built static
            ("libssl64MT", "libcrypto64MT"),       // older installers
        ]
    } else {
        &[("ssl", "crypto")]
    };

    for dir in &dirs {
        for (ssl, crypto) in names {
            let (fs, fc) = if msvc {
                (format!("{ssl}.lib"), format!("{crypto}.lib"))
            } else {
                (format!("lib{ssl}.a"), format!("lib{crypto}.a"))
            };
            if dir.join(&fs).is_file() && dir.join(&fc).is_file() {
                // On Windows, a plain libssl.lib is usually an import library for
                // the DLL; only accept it if it's big enough to be the real code.
                if msvc && *ssl == "libssl" && size(&dir.join(&fs)) < 200_000 {
                    continue;
                }
                println!("cargo:rustc-link-search=native={}", dir.display());
                println!("cargo:rustc-link-lib=static={ssl}");
                println!("cargo:rustc-link-lib=static={crypto}");
                system_libs(&os);
                println!("cargo:warning=netprobe: OpenSSL linked statically from {}", dir.display());
                return;
            }
        }
    }

    let hint = match os.as_str() {
        "windows" => "Install the full \"Win64 OpenSSL v3\" (not Light) from https://slproweb.com/products/Win32OpenSSL.html, \
                      or set OPENSSL_DIR to an OpenSSL install that has lib\\VC\\x64\\MT\\libssl_static.lib",
        "macos" => "Run `brew install openssl@3`, or set OPENSSL_DIR",
        _ => "Install the OpenSSL development package (Debian/Ubuntu: libssl-dev, Fedora: openssl-devel), or set OPENSSL_DIR",
    };
    panic!(
        "\n\nnetprobe: static OpenSSL libraries not found.\n{hint}.\n\
         Searched: {}\n\
         (To link the shared libraries instead, set NETPROBE_DYNAMIC_OPENSSL=1; \
         the target machine will then need OpenSSL 3 installed.)\n\n",
        dirs.iter().map(|d| d.display().to_string()).collect::<Vec<_>>().join(", ")
    );
}

fn size(p: &Path) -> u64 {
    p.metadata().map(|m| m.len()).unwrap_or(0)
}

fn candidate_dirs(os: &str) -> Vec<PathBuf> {
    if let Ok(d) = env::var("OPENSSL_LIB_DIR") {
        return vec![d.into()];
    }
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Ok(d) = env::var("OPENSSL_DIR") {
        roots.push(d.into());
    }
    let subs: &[&str] = match os {
        "windows" => {
            for base in [env::var("ProgramFiles").ok(), Some(r"C:\Program Files".into())].into_iter().flatten() {
                roots.push(Path::new(&base).join("OpenSSL-Win64"));
                roots.push(Path::new(&base).join("OpenSSL"));
            }
            // Not C:\OpenSSL-Win64: any user can create that folder. OPENSSL_DIR can name it.
            // MT = static C runtime, which matches +crt-static in .cargo/config.toml
            &[r"lib\VC\x64\MT", r"lib\VC\static", r"lib\VC\x64\MD", "lib64", "lib"]
        }
        "macos" => {
            roots.push("/opt/homebrew/opt/openssl@3".into());
            roots.push("/usr/local/opt/openssl@3".into());
            &["lib"]
        }
        _ => {
            let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
            let multiarch = match arch.as_str() {
                "x86_64" => "x86_64-linux-gnu",
                "aarch64" => "aarch64-linux-gnu",
                "arm" => "arm-linux-gnueabihf",
                _ => "",
            };
            let mut v: Vec<PathBuf> = roots.iter().flat_map(|r| [r.join("lib64"), r.join("lib")]).collect();
            if !multiarch.is_empty() {
                v.push(Path::new("/usr/lib").join(multiarch));
            }
            v.extend(["/usr/lib64", "/usr/lib", "/usr/local/lib64", "/usr/local/lib"].map(PathBuf::from));
            return v;
        }
    };
    roots.iter().flat_map(|r| subs.iter().map(move |s| r.join(s))).collect()
}

/// Libraries OpenSSL's static code needs from the operating system itself
/// (all ship with every install of that OS).
fn system_libs(os: &str) {
    let libs: &[&str] = match os {
        "windows" => &["ws2_32", "gdi32", "advapi32", "crypt32", "user32", "bcrypt"],
        "macos" => &[],
        _ => &["dl", "pthread"],
    };
    for l in libs {
        println!("cargo:rustc-link-lib=dylib={l}");
    }
}

fn link_dynamic(os: &str, dirs: &[PathBuf]) {
    let (ssl, crypto, file) = if os == "windows" { ("libssl", "libcrypto", "libssl.lib") } else { ("ssl", "crypto", "") };
    for d in dirs {
        if if file.is_empty() { d.is_dir() } else { d.join(file).is_file() } {
            println!("cargo:rustc-link-search=native={}", d.display());
            break;
        }
    }
    println!("cargo:rustc-link-lib=dylib={ssl}");
    println!("cargo:rustc-link-lib=dylib={crypto}");
    println!("cargo:warning=netprobe: OpenSSL linked dynamically; target machines need OpenSSL 3 installed");
}
