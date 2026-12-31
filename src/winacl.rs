//! Windows file permissions: limit a file to the account netprobe runs as,
//! SYSTEM and Administrators, and stop it inheriting the folder's permissions.

use crate::winsvc;
use std::ffi::c_void;
use std::fs::{self, File};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr::null_mut;

type Handle = *mut c_void;

const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_USER: i32 = 1;
const SDDL_REVISION_1: u32 = 1;
const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
const READ_CONTROL: u32 = 0x0002_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const FILE_READ_ATTRIBUTES: u32 = 0x0080;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
/// SYSTEM and Administrators.
const SYSTEM_OWNERS: [&str; 2] = ["S-1-5-18", "S-1-5-32-544"];

#[repr(C)]
struct SecurityAttributes {
    len: u32,
    descriptor: *mut c_void,
    inherit: i32,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateDirectoryW(path: *const u16, attributes: *const SecurityAttributes) -> i32;
    fn GetCurrentProcess() -> Handle;
    fn CloseHandle(h: Handle) -> i32;
    fn LocalFree(p: *mut c_void) -> *mut c_void;
}
#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
    fn GetTokenInformation(token: Handle, class: i32, info: *mut c_void, len: u32, needed: *mut u32) -> i32;
    fn ConvertSidToStringSidW(sid: *mut c_void, out: *mut *mut u16) -> i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl: *const u16, rev: u32, sd: *mut *mut c_void, size: *mut u32) -> i32;
    fn GetKernelObjectSecurity(h: Handle, info: u32, sd: *mut c_void, len: u32, needed: *mut u32) -> i32;
    fn GetSecurityDescriptorOwner(sd: *mut c_void, owner: *mut *mut c_void, defaulted: *mut i32) -> i32;
    fn SetKernelObjectSecurity(h: Handle, info: u32, sd: *mut c_void) -> i32;
}

/// The SID of the account this process runs as, e.g. `S-1-5-21-...-1001`.
fn current_user_sid() -> io::Result<String> {
    unsafe {
        let mut token: Handle = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        // TOKEN_USER starts with a pointer to the SID, stored in the same buffer (u64 for alignment).
        let mut buf = [0u64; 32];
        let mut needed = 0u32;
        let ok = GetTokenInformation(token, TOKEN_USER, buf.as_mut_ptr() as *mut c_void, std::mem::size_of_val(&buf) as u32, &mut needed);
        let err = io::Error::last_os_error();
        CloseHandle(token);
        if ok == 0 {
            return Err(err);
        }
        let sid = *(buf.as_ptr() as *const *mut c_void);
        sid_string(sid)
    }
}

unsafe fn sid_string(sid: *mut c_void) -> io::Result<String> {
    let mut s: *mut u16 = null_mut();
    if ConvertSidToStringSidW(sid, &mut s) == 0 {
        return Err(io::Error::last_os_error());
    }
    let len = (0..).take_while(|&i| *s.add(i) != 0).count();
    let out = String::from_utf16_lossy(std::slice::from_raw_parts(s, len));
    LocalFree(s as *mut c_void);
    Ok(out)
}

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain([0]).collect()
}

/// A security descriptor built from its text form, freed when dropped.
struct Descriptor(*mut c_void);

impl Descriptor {
    fn new(sddl: &str) -> io::Result<Descriptor> {
        let mut sd: *mut c_void = null_mut();
        let ok = unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(sddl.as_ref()).as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) };
        if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(Descriptor(sd)) }
    }

    /// Replace the permissions of a file or folder and stop it inheriting any.
    fn apply(&self, f: &File) -> io::Result<()> {
        let info = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
        if unsafe { SetKernelObjectSecurity(f.as_raw_handle(), info, self.0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

/// Create a folder for the account netprobe runs as, with permissions that are inherited
/// by what is created in it.
pub fn create_private_folder(dir: &Path) -> io::Result<()> {
    let mut sddl = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{})", current_user_sid()?);
    if dir == winsvc::data_dir() {
        sddl += &format!("(A;OICI;FA;;;{})", winsvc::account_sid());
    }
    create_folder(dir, &sddl)
}

pub fn restrict(path: &Path) -> io::Result<()> {
    let mut sddl = format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{})", current_user_sid()?);
    // An administrator resetting the password writes a file the service has to read.
    if path.parent() == Some(&winsvc::data_dir()) {
        sddl += &format!("(A;;FA;;;{})", winsvc::account_sid());
    }
    Descriptor::new(&sddl)?.apply(&open(path, WRITE_DAC)?)
}

/// Permissions of the service's data folder, inherited by what is created in it.
fn folder_sddl() -> String {
    format!("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{})", winsvc::account_sid())
}

/// Lock an existing data folder for the service. False if the folder, or anything in it,
/// belongs to somebody else or if it is a link: it can't be trusted then.
pub fn lock_folder(dir: &Path) -> io::Result<bool> {
    let (me, service) = (current_user_sid()?, winsvc::account_sid());
    lock_if_owned(dir, &SYSTEM_OWNERS, &[SYSTEM_OWNERS[0], SYSTEM_OWNERS[1], &me, &service], &folder_sddl())
}

fn lock_if_owned(dir: &Path, folder_owners: &[&str], file_owners: &[&str], sddl: &str) -> io::Result<bool> {
    // One handle for the checks and the change, so nobody can swap the folder in between.
    let folder = match open(dir, READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES) {
        // Its owner always gets in.
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Ok(false),
        f => f?,
    };
    let meta = folder.metadata()?;
    if !meta.is_dir() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 || !folder_owners.contains(&owner(&folder)?.as_str()) {
        return Ok(false);
    }
    Descriptor::new(sddl)?.apply(&folder)?;
    // From here on nobody else can add a file.
    for entry in fs::read_dir(dir)? {
        match open(&entry?.path(), READ_CONTROL) {
            Ok(f) if file_owners.contains(&owner(&f)?.as_str()) => {}
            Err(e) if e.kind() != io::ErrorKind::PermissionDenied => return Err(e),
            _ => return Ok(false),
        }
    }
    Ok(true)
}

pub fn create_locked_folder(dir: &Path) -> io::Result<()> {
    create_folder(dir, &folder_sddl())
}

/// Create a folder that has its permissions from the first moment.
fn create_folder(dir: &Path, sddl: &str) -> io::Result<()> {
    let sd = Descriptor::new(sddl)?;
    let attributes = SecurityAttributes { len: std::mem::size_of::<SecurityAttributes>() as u32, descriptor: sd.0, inherit: 0 };
    if unsafe { CreateDirectoryW(wide(dir.as_os_str()).as_ptr(), &attributes) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Does this folder belong to Windows itself, the administrators or the account netprobe runs as?
pub fn owned_by_us(dir: &Path) -> io::Result<bool> {
    let owner = owner(&open(dir, READ_CONTROL)?)?;
    Ok(SYSTEM_OWNERS.contains(&owner.as_str()) || owner == current_user_sid()?)
}

/// Open a file or folder itself, never what a link points to. It can't be renamed or
/// deleted while it is open.
fn open(path: &Path, access: u32) -> io::Result<File> {
    const FILE_SHARE_READ_WRITE: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000; // needed for folders
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    File::options()
        .access_mode(access)
        .share_mode(FILE_SHARE_READ_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

fn owner(f: &File) -> io::Result<String> {
    // A self-relative security descriptor with only the owner; u64 for alignment.
    let mut buf = [0u64; 64];
    let mut needed = 0u32;
    let size = std::mem::size_of_val(&buf) as u32;
    unsafe {
        if GetKernelObjectSecurity(f.as_raw_handle(), OWNER_SECURITY_INFORMATION, buf.as_mut_ptr() as *mut c_void, size, &mut needed) == 0 {
            return Err(io::Error::last_os_error());
        }
        let (mut sid, mut defaulted): (*mut c_void, i32) = (null_mut(), 0);
        if GetSecurityDescriptorOwner(buf.as_mut_ptr() as *mut c_void, &mut sid, &mut defaulted) == 0 {
            return Err(io::Error::last_os_error());
        }
        sid_string(sid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_folder_is_ours() {
        let dir = std::env::temp_dir().join(format!("netprobe-test-acl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        crate::certs::create_data_dir(&dir.join("data")).unwrap();
        assert!(owned_by_us(&dir.join("data")).unwrap());
        // Files in it work, and the folder is accepted at the next start.
        std::fs::write(dir.join("data").join("x"), "x").unwrap();
        crate::certs::create_data_dir(&dir.join("data")).unwrap();
        // Part of Windows, owned by TrustedInstaller: neither ours nor an administrator's.
        let windows = std::env::var_os("SystemRoot").unwrap();
        assert!(crate::certs::create_data_dir(Path::new(&windows)).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn folder_is_locked_only_if_all_of_it_is_ours() {
        let dir = std::env::temp_dir().join(format!("netprobe-test-lock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let (data, link) = (dir.join("data"), dir.join("link"));
        fs::create_dir_all(&data).unwrap();
        fs::write(data.join("x"), "x").unwrap();
        // The folder's owner is this user or, for an elevated one, the administrators.
        let me = owner(&open(&data, READ_CONTROL).unwrap()).unwrap();
        let sddl = format!("D:P(A;OICI;FA;;;{})", current_user_sid().unwrap());
        let lock = |dir: &Path, folder: &[&str], files: &[&str]| lock_if_owned(dir, folder, files, &sddl).unwrap();
        assert!(!lock(&data, &["S-1-5-32-546"], &[&me]));
        assert!(!lock(&data, &[&me], &["S-1-5-32-546"]));
        assert!(lock(&data, &[&me], &[&me]));
        assert!(std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).args([&link, &data]).output().unwrap().status.success());
        assert!(!lock(&link, &[&me], &[&me]));

        // Removing a folder removes a link in it, but not what the link points to.
        let other = dir.join("other");
        fs::create_dir(&other).unwrap();
        fs::rename(&link, other.join("link")).unwrap();
        winsvc::remove_folder(&other).unwrap();
        assert!(!other.exists() && data.join("x").exists());
        winsvc::remove_folder(&other).unwrap(); // already gone
        fs::remove_dir_all(&dir).unwrap();
    }
}
