//! Win32 helpers: fixed-drive enumeration, elevation check, VSS shadow copies.

use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};

use windows_sys::Win32::Storage::FileSystem::{
    GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
};
use windows_sys::Win32::UI::Shell::{IsUserAnAdmin, ShellExecuteW};

const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;

#[derive(Clone, Debug)]
pub struct DriveInfo {
    pub letter: String,
    pub root: String,
    pub label: String,
    pub fs: String,
    pub total: u64,
    pub free: u64,
    pub removable: bool,
}

#[derive(Clone, Debug)]
pub struct PhysicalDriveInfo {
    pub index: u32,
    pub device: String,
    pub size: u64,
}

#[derive(Clone, Debug)]
pub struct ShadowCopy {
    pub id: u32,
    pub device: String,
    pub source: String,
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    OsString::from_wide(&buf[..end]).to_string_lossy().to_string()
}

pub fn enumerate_fixed_drives() -> Vec<DriveInfo> {
    let mut out = Vec::new();
    let mask = unsafe { GetLogicalDrives() };
    for i in 0..26u32 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let letter_char = (b'A' + i as u8) as char;
        let root = format!("{}:\\", letter_char);
        let wroot = to_wide(&root);
        let dtype = unsafe { GetDriveTypeW(wroot.as_ptr()) };
        if dtype != DRIVE_FIXED && dtype != DRIVE_REMOVABLE {
            continue;
        }
        let removable = dtype == DRIVE_REMOVABLE;
        let mut free_avail: u64 = 0;
        let mut total: u64 = 0;
        let mut total_free: u64 = 0;
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wroot.as_ptr(),
                &mut free_avail as *mut u64,
                &mut total as *mut u64,
                &mut total_free as *mut u64,
            )
        };
        let mut vol_name = [0u16; 261];
        let mut fs_name = [0u16; 261];
        let mut serial: u32 = 0;
        let mut max_comp: u32 = 0;
        let mut flags: u32 = 0;
        let vol_ok = unsafe {
            GetVolumeInformationW(
                wroot.as_ptr(),
                vol_name.as_mut_ptr(),
                vol_name.len() as u32,
                &mut serial as *mut u32,
                &mut max_comp as *mut u32,
                &mut flags as *mut u32,
                fs_name.as_mut_ptr(),
                fs_name.len() as u32,
            )
        };
        if ok == 0 || total == 0 {
            let dev = format!(r"\\.\{}:", letter_char);
            match crate::volume::Volume::open(&dev) {
                Ok(v) => {
                    total = v.total_length().unwrap_or(0);
                    if total == 0 && vol_ok == 0 {
                        continue;
                    }
                }
                Err(_) if vol_ok == 0 => continue,
                Err(_) => {}
            }
        }
        let _ = free_avail;
        let fs_str = from_wide(&fs_name);
        out.push(DriveInfo {
            letter: format!("{}:", letter_char),
            root,
            label: from_wide(&vol_name),
            fs: if fs_str.is_empty() {
                "RAW".to_string()
            } else {
                fs_str
            },
            total,
            free: total_free,
            removable,
        });
    }
    out
}

/// Probe `\\.\PhysicalDrive0`..`\\.\PhysicalDrive15` for accessible raw disks.
pub fn enumerate_physical_drives() -> Vec<PhysicalDriveInfo> {
    let mut out = Vec::new();
    for idx in 0..16u32 {
        let device = format!(r"\\.\PhysicalDrive{}", idx);
        if let Ok(v) = crate::volume::Volume::open(&device) {
            if let Some(size) = v.total_length() {
                if size > 0 {
                    out.push(PhysicalDriveInfo { index: idx, device, size });
                }
            }
        }
    }
    out
}

pub fn is_admin() -> bool {
    unsafe { IsUserAnAdmin() != 0 }
}

/// Relaunch this executable elevated via the UAC prompt.
pub fn relaunch_elevated() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let w_exe: Vec<u16> = exe
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let verb = to_wide("runas");
    let ret = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            w_exe.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            1, // SW_SHOWNORMAL
        )
    };
    if ret as isize > 32 {
        Ok(())
    } else {
        Err(format!(
            "管理者権限への昇格に失敗しました (code {})",
            ret as isize
        ))
    }
}

fn find_drive_letter(line: &str) -> Option<String> {
    let b = line.as_bytes();
    let mut i = 0;
    while i + 2 < b.len() {
        if b[i] == b'(' && b[i + 1].is_ascii_alphabetic() && b[i + 2] == b':' {
            return Some(format!("{}:", (b[i + 1] as char).to_ascii_uppercase()));
        }
        i += 1;
    }
    None
}

/// Enumerate volume shadow copies via `vssadmin list shadows` (needs admin).
pub fn list_shadow_copies() -> Vec<ShadowCopy> {
    let output = match std::process::Command::new("vssadmin")
        .args(["list", "shadows"])
        .output()
    {
        Ok(o) => o,
        Err(_) => return Vec::new(),
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let mut list: Vec<ShadowCopy> = Vec::new();
    let mut pending_source = String::new();
    for line in text.lines() {
        if let Some(letter) = find_drive_letter(line) {
            pending_source = letter;
        }
        if let Some(pos) = line.find("HarddiskVolumeShadowCopy") {
            let rest = &line[pos + "HarddiskVolumeShadowCopy".len()..];
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(id) = digits.parse::<u32>() {
                if !list.iter().any(|s| s.id == id) {
                    list.push(ShadowCopy {
                        id,
                        device: format!(
                            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy{}",
                            id
                        ),
                        source: pending_source.clone(),
                    });
                }
            }
        }
    }
    list
}
