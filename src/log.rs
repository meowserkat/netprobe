//! Console logging: `2026-11-08 16:27:42.622  INFO message`
//!
//! 24-hour local time with milliseconds, no timezone shown. The timestamp is
//! grey and the level coloured (INFO green, WARN yellow, ERROR red) when the
//! output is a terminal; plain text when redirected to a file or service log,
//! or when NO_COLOR is set.

use std::io::{IsTerminal, Write};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy)]
pub enum Level {
    Info,
    Warn,
    Error,
    Debug,
}

fn color_enabled() -> bool {
    static C: OnceLock<bool> = OnceLock::new();
    *C.get_or_init(|| std::env::var_os("NO_COLOR").is_none() && std::io::stderr().is_terminal() && enable_ansi())
}

pub fn debug_enabled() -> bool {
    static D: OnceLock<bool> = OnceLock::new();
    *D.get_or_init(|| std::env::var_os("NETPROBE_DEBUG").is_some())
}

/// Messages can hold text from clients and DNS servers: without control characters it
/// can't start a new line or control the terminal of whoever reads the log.
fn clean(msg: std::fmt::Arguments) -> String {
    msg.to_string().replace(char::is_control, "?")
}

pub fn write(level: Level, msg: std::fmt::Arguments) {
    if matches!(level, Level::Debug) && !debug_enabled() {
        return;
    }
    let msg = clean(msg);
    let (name, col) = match level {
        Level::Info => (" INFO", "32"),
        Level::Warn => (" WARN", "33"),
        Level::Error => ("ERROR", "31"),
        Level::Debug => ("DEBUG", "36"),
    };
    let ts = timestamp();
    #[cfg(windows)]
    file::write(&format!("{ts} {name} {msg}\r\n"));
    let line = if color_enabled() {
        format!("\x1b[90m{ts}\x1b[0m \x1b[{col}m{name}\x1b[0m {msg}\n")
    } else {
        format!("{ts} {name} {msg}\n")
    };
    // One write per line so lines from different threads never interleave.
    let _ = std::io::stderr().lock().write_all(line.as_bytes());
}

/// Log file for the Windows service, which has no console. At 5 MB it is renamed
/// to `netprobe.old.log`, replacing the previous one, and a new one is started.
#[cfg(windows)]
pub mod file {
    use std::fs::{self, File, OpenOptions};
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::Mutex;

    const MAX: u64 = 5 * 1024 * 1024;
    static LOG: Mutex<Option<(File, PathBuf)>> = Mutex::new(None);

    fn open(path: PathBuf) -> Option<(File, PathBuf)> {
        OpenOptions::new().create(true).append(true).open(&path).ok().map(|f| (f, path))
    }

    pub fn start(path: PathBuf) {
        *LOG.lock().unwrap() = open(path);
    }

    pub fn write(line: &str) {
        let mut log = LOG.lock().unwrap();
        let Some((f, _)) = log.as_mut() else { return };
        let _ = f.write_all(line.as_bytes());
        if f.metadata().is_ok_and(|m| m.len() > MAX) {
            let (f, path) = log.take().unwrap();
            drop(f);
            let _ = fs::rename(&path, path.with_extension("old.log"));
            *log = open(path);
        }
    }
}

#[macro_export]
macro_rules! info { ($($t:tt)*) => { $crate::log::write($crate::log::Level::Info, format_args!($($t)*)) } }
#[macro_export]
macro_rules! warn { ($($t:tt)*) => { $crate::log::write($crate::log::Level::Warn, format_args!($($t)*)) } }
#[macro_export]
macro_rules! error { ($($t:tt)*) => { $crate::log::write($crate::log::Level::Error, format_args!($($t)*)) } }
#[macro_export]
macro_rules! debug { ($($t:tt)*) => { $crate::log::write($crate::log::Level::Debug, format_args!($($t)*)) } }

/// `YYYY-MM-DD HH:MM:SS.mmm` in the computer's local time zone.
pub fn timestamp() -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let (y, mo, d, h, mi, s) = local_parts(now.as_secs() as i64);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}.{:03}", now.subsec_millis())
}

// ---------------------------------------------------------------- local time

#[cfg(unix)]
fn local_parts(secs: i64) -> (i32, u32, u32, u32, u32, u32) {
    use std::ffi::{c_char, c_int, c_long};
    #[repr(C)]
    struct Tm {
        sec: c_int,
        min: c_int,
        hour: c_int,
        mday: c_int,
        mon: c_int,
        year: c_int,
        wday: c_int,
        yday: c_int,
        isdst: c_int,
        gmtoff: c_long,
        zone: *const c_char,
    }
    extern "C" {
        fn localtime_r(t: *const i64, out: *mut Tm) -> *mut Tm;
    }
    let mut tm: Tm = unsafe { std::mem::zeroed() };
    if unsafe { localtime_r(&secs, &mut tm) }.is_null() {
        return utc_parts(secs);
    }
    (tm.year + 1900, (tm.mon + 1) as u32, tm.mday as u32, tm.hour as u32, tm.min as u32, tm.sec as u32)
}

#[cfg(windows)]
fn local_parts(secs: i64) -> (i32, u32, u32, u32, u32, u32) {
    #[repr(C)]
    #[derive(Default)]
    struct SystemTime {
        year: u16,
        month: u16,
        dow: u16,
        day: u16,
        hour: u16,
        minute: u16,
        second: u16,
        ms: u16,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetLocalTime(t: *mut SystemTime);
    }
    let _ = secs; // the clock is read directly; matches `secs` to the millisecond
    let mut t = SystemTime::default();
    unsafe { GetLocalTime(&mut t) };
    (t.year as i32, t.month as u32, t.day as u32, t.hour as u32, t.minute as u32, t.second as u32)
}

#[cfg(not(any(unix, windows)))]
fn local_parts(secs: i64) -> (i32, u32, u32, u32, u32, u32) {
    utc_parts(secs)
}

#[allow(dead_code)]
fn utc_parts(secs: i64) -> (i32, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400) as u32;
    // civil-from-days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = (yoe + era * 400 + if m <= 2 { 1 } else { 0 }) as i32;
    (y, m, d, rem / 3600, rem / 60 % 60, rem % 60)
}

// ---------------------------------------------------------------- ANSI on Windows

/// Windows 10+ consoles show colours only after this flag is turned on.
#[cfg(windows)]
fn enable_ansi() -> bool {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(n: u32) -> *mut c_void;
        fn GetConsoleMode(h: *mut c_void, mode: *mut u32) -> i32;
        fn SetConsoleMode(h: *mut c_void, mode: u32) -> i32;
    }
    const STD_ERROR_HANDLE: u32 = -12i32 as u32;
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
    unsafe {
        let h = GetStdHandle(STD_ERROR_HANDLE);
        let mut mode = 0u32;
        if h.is_null() || GetConsoleMode(h, &mut mode) == 0 {
            return false;
        }
        mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0 || SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0
    }
}

#[cfg(not(windows))]
fn enable_ansi() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_conversion() {
        assert_eq!(utc_parts(0), (1970, 1, 1, 0, 0, 0));
        assert_eq!(utc_parts(1_794_000_000), (2026, 11, 6, 21, 20, 0));
    }

    #[test]
    fn control_characters_are_replaced() {
        assert_eq!(clean(format_args!("{} ü", "a\x1b[2J\r\nb\u{9b}")), "a?[2J??b? ü");
    }

    #[test]
    fn format_shape() {
        let t = timestamp();
        assert_eq!(t.len(), 23, "{t}");
        assert_eq!(&t[4..5], "-");
        assert_eq!(&t[10..11], " ");
        assert_eq!(&t[19..20], ".");
    }
}
