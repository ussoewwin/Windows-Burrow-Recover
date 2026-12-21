//! Raw volume / image file access with multi-path fallback readers.
//!
//! Windows requires reads from a raw volume device (`\\.\D:`) to be aligned to
//! the sector size. `Volume::read_at` hides that by doing aligned reads
//! internally and returning the requested slice.
//!
//! For raw volumes (`Volume::enable_alternates`) additional read paths are
//! opened:
//!   - `direct`: the same volume opened with FILE_FLAG_NO_BUFFERING (bypasses
//!     the file-system cache)
//!   - `physicalN`: `\\.\PhysicalDriveN` at the disk extent offset of the
//!     volume (bypasses the volume device layer)
//!
//! `try_alternates` re-reads a region that came back fully erased (0x00 /
//! 0xFF) through those alternate paths and keeps whichever path returns the
//! most data clusters.

use std::fs::{File, OpenOptions};
use std::io::ErrorKind;
use std::os::windows::fs::{FileExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;

use windows_sys::Win32::Storage::FileSystem::IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS;
use windows_sys::Win32::System::IO::DeviceIoControl;

const FILE_FLAG_NO_BUFFERING: u32 = 0x2000_0000;

struct AltReader {
    name: String,
    file: File,
    /// Physical byte offset of the volume start on this backend.
    base: u64,
    /// Alignment required by this backend for offset and length.
    align: u64,
}

enum VolumeBackend {
    File(File),
    Vdisk(crate::vdisk::VirtualDisk),
    Raid(Box<crate::raid::RaidVolume>),
    BitLocker(Box<crate::bitlocker::BitLockerVolume>),
}

pub struct Volume {
    backend: VolumeBackend,
    pub path: String,
    pub raw: bool,
    pub align: u64,
    pub size: u64,
    /// Byte offset of this view inside the underlying object (0 = whole object).
    /// A path such as `D:@1048576+500000000` selects a sub-range (partition view).
    pub base: u64,
    /// Explicit range length from the `@offset+size` syntax (0 = none).
    pub limit: u64,
    alt: Vec<AltReader>,
}

/// Read `buf.len()` bytes from `file` at `base + offset`, aligning the device
/// request to `align` and using an aligned bounce buffer (required for
/// FILE_FLAG_NO_BUFFERING and raw disk handles).
fn read_aligned_raw(
    file: &File,
    base: u64,
    align: u64,
    size_limit: u64,
    offset: u64,
    buf: &mut [u8],
) -> std::io::Result<usize> {
    if buf.is_empty() {
        return Ok(0);
    }
    let align = align.max(512);
    let len = buf.len() as u64;
    let start = offset - (offset % align);
    let end = offset.saturating_add(len);
    let mut end_aligned = ((end + align - 1) / align) * align;
    if size_limit > 0 {
        if start >= size_limit {
            return Ok(0);
        }
        let size_aligned = ((size_limit + align - 1) / align) * align;
        if end_aligned > size_aligned {
            end_aligned = size_aligned;
        }
    }
    let want = (end_aligned - start) as usize;
    // Aligned bounce buffer: over-allocate and align the slice to 4096.
    let mut backing = vec![0u8; want + 4096];
    let p = backing.as_ptr() as usize;
    let mis = p % 4096;
    let off = if mis == 0 { 0 } else { 4096 - mis };
    let tmp = &mut backing[off..off + want];
    let mut got = 0usize;
    while got < want {
        match file.seek_read(
            &mut tmp[got..],
            base.saturating_add(start).saturating_add(got as u64),
        ) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let skip = (offset - start) as usize;
    if skip >= got {
        return Ok(0);
    }
    let n = (got - skip).min(buf.len());
    let n = if size_limit > 0 {
        n.min(size_limit.saturating_sub(offset) as usize)
    } else {
        n
    };
    buf[..n].copy_from_slice(&tmp[skip..skip + n]);
    Ok(n)
}

/// Ask the volume for its disk extents. Only single-extent volumes are used
/// (typical NTFS volumes / partitions).
fn volume_disk_extent(file: &File) -> Option<(u32, u64)> {
    let mut raw = [0u64; 32];
    let ptr = raw.as_mut_ptr() as *mut u8;
    let buf = unsafe { std::slice::from_raw_parts_mut(ptr, 8 + 24 * 8) };
    let mut returned: u32 = 0;
    let handle = file.as_raw_handle();
    let ok = unsafe {
        DeviceIoControl(
            handle as _,
            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
            std::ptr::null(),
            0,
            ptr as *mut core::ffi::c_void,
            buf.len() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 || returned < 32 {
        return None;
    }
    let count = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if count != 1 {
        return None;
    }
    let disk = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let start = u64::from_le_bytes(buf[16..24].try_into().ok()?);
    Some((disk, start))
}

fn count_data_clusters(buf: &[u8], cs: usize) -> usize {
    let cs = cs.max(1);
    let mut data = 0usize;
    let mut off = 0usize;
    while off + cs <= buf.len() {
        let blk = &buf[off..off + cs];
        let mut is_ff = true;
        let mut is_zero = true;
        for &b in blk {
            if b != 0xFF {
                is_ff = false;
            }
            if b != 0 {
                is_zero = false;
            }
            if !is_ff && !is_zero {
                data += 1;
                break;
            }
        }
        off += cs;
    }
    data
}

impl Volume {
    pub fn open(input: &str) -> Result<Volume, String> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(crate::i18n::tr("ErrVolPathEmpty").to_string());
        }
        // Handle virtual RAID and BitLocker URI schemes first.
        if trimmed.starts_with("raid://") {
            let (main_part, base, limit) = split_range_syntax_uri(trimmed);
            let rv = crate::raid::RaidVolume::open(main_part)?;
            let avail = rv.size().saturating_sub(base);
            let size = if limit > 0 { avail.min(limit) } else { avail };
            return Ok(Volume {
                backend: VolumeBackend::Raid(Box::new(rv)),
                path: main_part.to_string(),
                raw: false,
                align: 512,
                size,
                base,
                limit,
                alt: Vec::new(),
            });
        }
        if trimmed.starts_with("bitlocker://") {
            let (main_part, base, limit) = split_range_syntax_uri(trimmed);
            let bv = crate::bitlocker::BitLockerVolume::open(main_part)?;
            let avail = bv.size().saturating_sub(base);
            let size = if limit > 0 { avail.min(limit) } else { avail };
            return Ok(Volume {
                backend: VolumeBackend::BitLocker(Box::new(bv)),
                path: main_part.to_string(),
                raw: false,
                align: 512,
                size,
                base,
                limit,
                alt: Vec::new(),
            });
        }

        let (main_part, base, limit) = split_range_syntax(trimmed);
        let path = normalize_volume_path(main_part);
        if path.is_empty() {
            return Err(crate::i18n::tr("ErrVolPathEmpty").to_string());
        }
        let raw = path.starts_with(r"\\.\") || path.starts_with(r"\\?\");
        if !raw {
            if let Some(vd) = crate::vdisk::VirtualDisk::try_open(std::path::Path::new(&path))? {
                let avail = vd.size().saturating_sub(base);
                let size = if limit > 0 { avail.min(limit) } else { avail };
                return Ok(Volume {
                    backend: VolumeBackend::Vdisk(vd),
                    path,
                    raw: false,
                    align: 512,
                    size,
                    base,
                    limit,
                    alt: Vec::new(),
                });
            }
        }
        let file = File::open(&path).map_err(|e| {
            if raw {
                crate::i18n::trf(
                    "ErrOpenVolume",
                    &[crate::i18n::Arg::from(path.as_str()), crate::i18n::Arg::from(e.to_string())],
                )
            } else {
                crate::i18n::trf(
                    "ErrOpenFile",
                    &[crate::i18n::Arg::from(path.as_str()), crate::i18n::Arg::from(e.to_string())],
                )
            }
        })?;
        let mut size = if raw {
            0
        } else {
            file.metadata()
                .map(|m| m.len().saturating_sub(base))
                .unwrap_or(0)
        };
        if limit > 0 {
            size = if size > 0 { size.min(limit) } else { limit };
        }
        Ok(Volume {
            backend: VolumeBackend::File(file),
            path,
            raw,
            align: 512,
            size,
            base,
            limit,
            alt: Vec::new(),
        })
    }

    /// Total length of the underlying object: the whole device for raw
    /// volumes (IOCTL_DISK_GET_LENGTH_INFO), the file length for image files.
    pub fn total_length(&self) -> Option<u64> {
        let raw_len = match &self.backend {
            VolumeBackend::File(file) => {
                if self.raw {
                    let mut info: i64 = 0;
                    let mut returned: u32 = 0;
                    let ok = unsafe {
                        DeviceIoControl(
                            file.as_raw_handle() as _,
                            0x0007_405C,
                            std::ptr::null(),
                            0,
                            &mut info as *mut i64 as *mut core::ffi::c_void,
                            8,
                            &mut returned,
                            std::ptr::null_mut(),
                        )
                    };
                    if ok != 0 && info > 0 {
                        Some(info as u64)
                    } else {
                        None
                    }
                } else {
                    file.metadata().ok().map(|m| m.len())
                }
            }
            VolumeBackend::Vdisk(vd) => Some(vd.size()),
            VolumeBackend::Raid(rv) => Some(rv.size()),
            VolumeBackend::BitLocker(bv) => Some(bv.size()),
        };
        if self.limit > 0 {
            Some(
                raw_len
                    .map(|l| l.saturating_sub(self.base).min(self.limit))
                    .unwrap_or(self.limit),
            )
        } else {
            raw_len
                .map(|l| l.saturating_sub(self.base))
                .or_else(|| if self.size > 0 { Some(self.size) } else { None })
        }
    }

    /// Open the alternate raw read paths (direct unbuffered + physical drive).
    /// Called after the boot sector supplied the sector size and volume size.
    pub fn enable_alternates(&mut self) {
        if !self.raw || !self.alt.is_empty() {
            return;
        }
        let file = match &self.backend {
            VolumeBackend::File(f) => f,
            _ => return,
        };
        let align = self.align.max(512);
        // 1) Direct (unbuffered) handle on the same volume device.
        if let Ok(f) = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_NO_BUFFERING)
            .open(&self.path)
        {
            self.alt.push(AltReader {
                name: "direct".to_string(),
                file: f,
                base: self.base,
                align,
            });
        }
        // 2) Physical drive at the volume's disk extent offset.
        if let Some((disk, start)) = volume_disk_extent(file) {
            let p = format!(r"\\.\PhysicalDrive{}", disk);
            if let Ok(pf) = OpenOptions::new().read(true).open(&p) {
                let align_phys = if start % 4096 == 0 { 4096 } else { align };
                self.alt.push(AltReader {
                    name: format!("physical{}", disk),
                    file: pf,
                    base: start.saturating_add(self.base),
                    align: align_phys,
                });
            }
        }
    }

    pub fn alt_readers(&self) -> Vec<String> {
        self.alt.iter().map(|a| a.name.clone()).collect()
    }

    /// Read via an alternate path (0 = first alternate). Used for testing.
    pub fn read_alt(&self, idx: usize, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let Some(a) = self.alt.get(idx) else {
            return Err(std::io::Error::new(ErrorKind::NotFound, "no alt reader"));
        };
        read_aligned_raw(&a.file, a.base, a.align, self.size, offset, buf)
    }

    /// Self-test each alternate reader against the primary read of offset 0.
    pub fn alt_self_test(&self) -> Vec<(String, bool)> {
        let mut primary = vec![0u8; 512];
        let p_ok = self
            .read_at(0, &mut primary)
            .map(|n| n == 512)
            .unwrap_or(false);
        self.alt
            .iter()
            .map(|a| {
                let mut tmp = vec![0u8; 512];
                let ok = read_aligned_raw(&a.file, a.base, a.align, self.size, 0, &mut tmp)
                    .map(|n| n == 512 && (!p_ok || tmp == primary))
                    .unwrap_or(false);
                (a.name.clone(), ok)
            })
            .collect()
    }

    pub fn set_alignment(&mut self, bytes_per_sector: u64) {
        if bytes_per_sector >= 512 {
            self.align = bytes_per_sector;
        }
    }

    pub fn set_size(&mut self, size: u64) {
        self.size = if self.limit > 0 {
            if size == 0 {
                self.limit
            } else {
                size.min(self.limit)
            }
        } else {
            size
        };
    }

    /// Read up to `buf.len()` bytes at `offset`. Returns the number of bytes read.
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match &self.backend {
            VolumeBackend::File(file) => {
                if !self.raw {
                    let max_n = if self.size > 0 {
                        if offset >= self.size {
                            return Ok(0);
                        }
                        (self.size - offset).min(buf.len() as u64) as usize
                    } else {
                        buf.len()
                    };
                    let buf = &mut buf[..max_n];
                    let mut total = 0usize;
                    while total < buf.len() {
                        match file.seek_read(
                            &mut buf[total..],
                            self.base.saturating_add(offset).saturating_add(total as u64),
                        ) {
                            Ok(0) => break,
                            Ok(n) => total += n,
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(e) => return Err(e),
                        }
                    }
                    return Ok(total);
                }
                read_aligned_raw(file, self.base, self.align, self.size, offset, buf)
            }
            VolumeBackend::Vdisk(vd) => {
                let max_n = if self.size > 0 {
                    if offset >= self.size {
                        return Ok(0);
                    }
                    (self.size - offset).min(buf.len() as u64) as usize
                } else {
                    buf.len()
                };
                vd.read_at(self.base.saturating_add(offset), &mut buf[..max_n])
            }
            VolumeBackend::Raid(rv) => {
                let max_n = if self.size > 0 {
                    if offset >= self.size {
                        return Ok(0);
                    }
                    (self.size - offset).min(buf.len() as u64) as usize
                } else {
                    buf.len()
                };
                rv.read_at(self.base.saturating_add(offset), &mut buf[..max_n])
            }
            VolumeBackend::BitLocker(bv) => {
                let max_n = if self.size > 0 {
                    if offset >= self.size {
                        return Ok(0);
                    }
                    (self.size - offset).min(buf.len() as u64) as usize
                } else {
                    buf.len()
                };
                bv.read_at(self.base.saturating_add(offset), &mut buf[..max_n])
            }
        }
    }

    /// Re-read `buf` through every alternate path and keep the result with the
    /// most data clusters. Returns the name of the alternate that improved the
    /// data when one was found.
    pub fn try_alternates(
        &self,
        offset: u64,
        buf: &mut [u8],
        cluster_size: usize,
    ) -> Option<String> {
        if self.alt.is_empty() || buf.is_empty() {
            return None;
        }
        let cs = cluster_size.max(1);
        let cur = count_data_clusters(buf, cs);
        let max_clusters = buf.len() / cs;
        if cur >= max_clusters {
            return None;
        }
        let mut best_name: Option<String> = None;
        let mut best_score = cur;
        for a in &self.alt {
            let mut tmp = vec![0u8; buf.len()];
            if let Ok(got) =
                read_aligned_raw(&a.file, a.base, a.align, self.size, offset, &mut tmp)
            {
                if got == buf.len() {
                    let sc = count_data_clusters(&tmp, cs);
                    if sc > best_score {
                        best_score = sc;
                        buf.copy_from_slice(&tmp);
                        best_name = Some(a.name.clone());
                    }
                }
            }
        }
        best_name
    }

    /// Read exactly `buf.len()` bytes, looping over partial reads.
    pub fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        let mut done = 0usize;
        while done < buf.len() {
            let pos = offset + done as u64;
            let n = self.read_at(pos, &mut buf[done..]).map_err(|e| {
                crate::i18n::trf(
                    "ErrReadAt",
                    &[crate::i18n::Arg::from(pos), crate::i18n::Arg::from(e.to_string())],
                )
            })?;
            if n == 0 {
                return Err(crate::i18n::trf(
                    "ErrReadShort",
                    &[
                        crate::i18n::Arg::from(pos),
                        crate::i18n::Arg::from(done),
                        crate::i18n::Arg::from(buf.len()),
                    ],
                ));
            }
            done += n;
        }
        Ok(())
    }
}

fn parse_u64_auto(s: &str) -> Option<u64> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

/// Split the optional `@offset+size` range suffix of a volume path.
/// `D:@0x100000+0x40000000` -> ("D:", 0x100000, 0x40000000). Malformed
/// suffixes are left in the path.
/// Range suffix parser for URI schemes (`raid://...`, `bitlocker://...`):
/// only inspects `@offset+size` appearing after the query string.
fn split_range_syntax_uri(input: &str) -> (&str, u64, u64) {
    let min_pos = input.rfind('?').unwrap_or(0);
    if let Some(rel) = input[min_pos..].rfind('@') {
        let at = min_pos + rel;
        let suffix = &input[at + 1..];
        if let Some((o, l)) = suffix.split_once('+') {
            if let (Some(off), Some(len)) = (parse_u64_auto(o), parse_u64_auto(l)) {
                return (&input[..at], off, len);
            }
        } else if let Some(off) = parse_u64_auto(suffix) {
            return (&input[..at], off, 0);
        }
    }
    (input, 0, 0)
}

pub fn split_range_syntax(input: &str) -> (&str, u64, u64) {
    if let Some(at) = input.rfind('@') {
        let suffix = &input[at + 1..];
        if let Some((o, l)) = suffix.split_once('+') {
            if let (Some(off), Some(len)) = (parse_u64_auto(o), parse_u64_auto(l)) {
                return (&input[..at], off, len);
            }
        } else if let Some(off) = parse_u64_auto(suffix) {
            return (&input[..at], off, 0);
        }
    }
    (input, 0, 0)
}

/// Turn user input such as `D:`, `D:\`, `\\.\D:` into a device path.
/// Anything else is returned unchanged (e.g. an image file path).
pub fn normalize_volume_path(input: &str) -> String {
    let t = input.trim();
    if t.is_empty() {
        return String::new();
    }
    if t.starts_with(r"\\.\") || t.starts_with(r"\\?\") {
        return t.to_string();
    }
    let b = t.as_bytes();
    if b.len() == 1 && b[0].is_ascii_alphabetic() {
        return format!(r"\\.\{}:", (b[0] as char).to_ascii_uppercase());
    }
    if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return format!(r"\\.\{}:", (b[0] as char).to_ascii_uppercase());
    }
    if b.len() == 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b[2] == b'\\' || b[2] == b'/')
    {
        return format!(r"\\.\{}:", (b[0] as char).to_ascii_uppercase());
    }
    t.to_string()
}

/// "D:\" style prefix for a raw volume path; empty for image files / shadow copies.
pub fn drive_prefix(path: &str) -> String {
    if let Some(rest) = path.trim().strip_prefix(r"\\.\") {
        let b = rest.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            return format!("{}:\\", (b[0] as char).to_ascii_uppercase());
        }
    }
    String::new()
}
