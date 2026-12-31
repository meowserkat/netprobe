//! The netprobe Windows service: installing and removing it (done by the setup
//! program) and running under the Windows service manager.
//!
//! The service runs as its own account, `NT SERVICE\netprobe`, which Windows
//! creates with the service. That account has no administrator rights: apart
//! from what every user may do, it can only use its data folder.

use crate::{auth, certs, port, tls, winacl};
use std::ffi::c_void;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const NAME: &str = "netprobe";
const TITLE: &str = "netprobe speed test";

/// Where the service keeps its data.
pub fn data_dir() -> PathBuf {
    PathBuf::from(std::env::var_os("ProgramData").unwrap_or_else(|| r"C:\ProgramData".into())).join(NAME)
}

/// True for the copy the setup program put in Program Files.
pub fn is_installed_copy() -> bool {
    let lower = |p: PathBuf| p.to_string_lossy().to_lowercase();
    let (Ok(exe), Some(pf)) = (std::env::current_exe(), std::env::var_os("ProgramFiles")) else { return false };
    lower(exe) == lower(PathBuf::from(pf).join(NAME).join("netprobe.exe"))
}

/// SID of `NT SERVICE\netprobe`. Windows derives it from the service's name:
/// the SHA-1 of the name in upper case UTF-16, as five numbers.
pub fn account_sid() -> String {
    let name: Vec<u8> = NAME.to_uppercase().encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut sid = String::from("S-1-5-80");
    for part in tls::sha1(&name).chunks(4) {
        sid += &format!("-{}", u32::from_le_bytes([part[0], part[1], part[2], part[3]]));
    }
    sid
}

// ---------------------------------------------------------------- running

#[repr(C)]
struct TableEntry {
    name: *const u16,
    main: Option<unsafe extern "system" fn(u32, *mut *mut u16)>,
}
#[repr(C)]
struct Status {
    kind: u32,
    state: u32,
    accepted: u32,
    exit: u32,
    specific: u32,
    checkpoint: u32,
    wait_hint: u32,
}
type Handler = unsafe extern "system" fn(u32, u32, *mut c_void, *mut c_void) -> u32;

#[link(name = "advapi32")]
extern "system" {
    fn StartServiceCtrlDispatcherW(table: *const TableEntry) -> i32;
    fn RegisterServiceCtrlHandlerExW(name: *const u16, handler: Handler, context: *mut c_void) -> isize;
    fn SetServiceStatus(handle: isize, status: *const Status) -> i32;
}

const STOPPED: u32 = 1;
const START_PENDING: u32 = 2;
const RUNNING: u32 = 4;
const CONTROL_STOP: u32 = 1;
const CONTROL_INTERROGATE: u32 = 4;
const CONTROL_SHUTDOWN: u32 = 5;
const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;

static HANDLE: Mutex<isize> = Mutex::new(0);
static WORK: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn report(state: u32) {
    let handle = *HANDLE.lock().unwrap();
    if handle != 0 {
        let accepted = if state == RUNNING { 1 | 4 } else { 0 }; // stop, shutdown
        let wait_hint = if state == START_PENDING { 60_000 } else { 0 };
        let s = Status { kind: 0x10, state, accepted, exit: 0, specific: 0, checkpoint: 0, wait_hint };
        unsafe { SetServiceStatus(handle, &s) };
    }
}

unsafe extern "system" fn handler(control: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    match control {
        CONTROL_STOP | CONTROL_SHUTDOWN => {
            info!("netprobe stopping");
            report(STOPPED);
            std::process::exit(0)
        }
        CONTROL_INTERROGATE => 0,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

unsafe extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    *HANDLE.lock().unwrap() = RegisterServiceCtrlHandlerExW(wide(NAME).as_ptr(), handler, null_mut());
    report(START_PENDING);
    // Ends only through the handler, or with an error exit that Windows answers with a restart.
    (WORK.get().unwrap())();
}

/// Run `work` as the service. Windows starts `netprobe serve --service` for this.
pub fn run(work: impl Fn() + Send + Sync + 'static) -> io::Result<()> {
    let _ = WORK.set(Box::new(work));
    let name = wide(NAME);
    let table = [TableEntry { name: name.as_ptr(), main: Some(service_main) }, TableEntry { name: null(), main: None }];
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Tell Windows the service is up. Does nothing outside the service.
pub fn started() {
    report(RUNNING);
}

// ---------------------------------------------------------------- installing

/// Run a program that comes with Windows, by full path. Returns its output, also when it fails.
fn windows_tool(name: &str, args: &[&str]) -> (bool, String) {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    match Command::new(Path::new(&root).join("System32").join(name)).args(args).output() {
        Ok(o) => (o.status.success(), String::from_utf8_lossy(&o.stdout).trim().to_string()),
        Err(e) => (false, e.to_string()),
    }
}

fn sc(args: &[&str]) -> (bool, String) {
    windows_tool("sc.exe", args)
}

fn need(what: &str, (ok, out): (bool, String)) -> Result<(), String> {
    if ok { Ok(()) } else { Err(format!("could not {what}: {out}")) }
}

/// Number after STATE in `sc query` (the words around it are translated on some systems).
fn state() -> Option<u32> {
    let (ok, out) = sc(&["query", NAME]);
    if !ok {
        return None;
    }
    // TYPE comes first, STATE second.
    out.lines().filter_map(|l| l.split_once(':')).filter_map(|(_, v)| v.split_whitespace().next()?.parse().ok()).nth(1)
}

fn wait_for(wanted: u32, seconds: u64) -> bool {
    let until = Instant::now() + Duration::from_secs(seconds);
    while state() != Some(wanted) {
        if Instant::now() > until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    true
}

/// Stop the service, if there is one, and wait until `exe` can be replaced.
pub fn stop(exe: Option<&Path>) -> Result<(), String> {
    if !matches!(state(), None | Some(STOPPED)) {
        sc(&["stop", NAME]);
        if !wait_for(STOPPED, 30) {
            return Err("the netprobe service did not stop".into());
        }
    }
    let Some(exe) = exe.filter(|e| e.exists()) else { return Ok(()) };
    for _ in 0..30 {
        if std::fs::OpenOptions::new().write(true).open(exe).is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    Err(format!("{} is in use. Close every netprobe window and try again", exe.display()))
}

/// Create the data folder, or check that the one that is there can be trusted.
/// Every user may create folders in C:\ProgramData, so one could be waiting with
/// a password or key somebody else knows. Returns the new name of such a folder.
fn prepare_data_dir(dir: &Path) -> io::Result<Option<PathBuf>> {
    let mut aside = None;
    if std::fs::symlink_metadata(dir).is_ok() {
        if winacl::lock_folder(dir)? {
            return Ok(None);
        }
        let secs = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let to = dir.with_file_name(format!("{NAME}-other-user-{secs}"));
        std::fs::rename(dir, &to)?;
        aside = Some(to);
    }
    winacl::create_locked_folder(dir)?;
    Ok(aside)
}

/// Install or update the service and start it. Returns notes for the person installing.
pub fn install() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut notes = String::new();
    stop(None)?;

    // Before the service exists: it would start with Windows and use whatever is in the folder.
    let dir = data_dir();
    match prepare_data_dir(&dir) {
        Ok(None) => {}
        Ok(Some(aside)) => {
            notes += &format!("{} or a file in it belonged to another Windows user, so it was not used. It is now {}.\n", dir.display(), aside.display())
        }
        Err(e) => {
            // One from an earlier install.
            sc(&["delete", NAME]);
            return Err(format!("could not prepare {}, so there is no netprobe service now: {e}", dir.display()));
        }
    }

    let account = format!(r"NT SERVICE\{NAME}");
    let run = format!("\"{}\" serve --service", exe.display());
    let verb = if state().is_some() { "config" } else { "create" };
    need("install the service", sc(&[verb, NAME, "binPath=", &run, "start=", "auto", "obj=", &account, "DisplayName=", TITLE]))?;
    sc(&["description", NAME, "Internal speed test and packet loss test on https port 9000."]);
    // Restart after a crash: after 5, 10 and then every 60 seconds.
    sc(&["failure", NAME, "reset=", "86400", "actions=", "restart/5000/restart/10000/restart/60000"]);

    let paths = certs::Paths { dir };
    if auth::load_hash(&paths).is_none() && !paths.token().exists() {
        match std::env::var(auth::PASSWORD_VAR) {
            Ok(pw) if pw.chars().count() >= auth::MIN_PASSWORD => {
                auth::write_password(&paths, &pw).map_err(|e| format!("could not save the admin password: {e}"))?
            }
            _ => notes += &format!("No admin password is set yet. Set one from an administrator prompt:\n\"{}\" reset-password\n", exe.display()),
        }
    }

    let rule = format!("name={NAME}");
    windows_tool("netsh.exe", &["advfirewall", "firewall", "delete", "rule", &rule]);
    let program = format!("program={}", exe.display());
    let (ok, _) = windows_tool(
        "netsh.exe",
        &["advfirewall", "firewall", "add", "rule", &rule, "dir=in", "action=allow", &program, "profile=private,domain", "enable=yes"],
    );
    if !ok {
        notes += "The Windows Firewall rule could not be added. Allow netprobe.exe on private networks yourself.\n";
    }

    if port::tcp("0.0.0.0:9000").is_err() || port::udp("0.0.0.0:9001").is_err() || port::hold_ipv6(9000).is_err() {
        return Err(format!(
            "port 9000 or 9001 is already in use, maybe by a netprobe window that is still open. \
             Close it, then start the service with: sc start {NAME}"
        ));
    }
    need("start the service", sc(&["start", NAME]))?;
    if !wait_for(RUNNING, 60) {
        return Err(format!("the service did not start. See {}", paths.log().display()));
    }
    Ok(notes)
}

pub fn uninstall() -> Result<(), String> {
    stop(None)?;
    windows_tool("netsh.exe", &["advfirewall", "firewall", "delete", "rule", &format!("name={NAME}")]);
    if state().is_some() {
        need("remove the service", sc(&["delete", NAME]))?;
    }
    Ok(())
}

/// Delete all data. The uninstaller's own delete command would follow a link in the
/// folder and delete what it points to, with administrator rights.
pub fn remove_data() -> Result<(), String> {
    let dir = data_dir();
    remove_folder(&dir).map_err(|e| format!("could not delete {}: {e}", dir.display()))
}

pub fn remove_folder(dir: &Path) -> io::Result<()> {
    match std::fs::remove_dir_all(dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}
