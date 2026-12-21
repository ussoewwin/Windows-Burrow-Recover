//! Filesystem detection for NTFS, FAT12/16/32, exFAT, ReFS, Ext2/3/4,
//! HFS/HFS+/HFSX, APFS and UFS.
//!
//! `open_any` opens a volume (raw device or image file), detects the
//! filesystem from its boot sector / superblock, configures read alignment and
//! size, and opens the alternate raw read paths.

use crate::ntfs::{self, BootInfo};
use crate::volume::Volume;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FsKind {
    Ntfs,
    Fat,
    ExFat,
    Refs,
    Ext,
    Hfs,
    Apfs,
    Ufs,
    Xfs,
    BitLocker,
}

#[derive(Clone, Debug)]
pub struct FsDetect {
    pub kind: FsKind,
    pub name: &'static str,
    /// Allocation unit for `DataRun` entries of this filesystem.
    pub unit_size: u64,
    pub volume_size: u64,
    pub sector_size: u32,
    /// NTFS boot information (Some only for NTFS).
    pub boot: Option<BootInfo>,
}

fn le16(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}
fn le32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn le64(b: &[u8], o: usize) -> Option<u64> {
    b.get(o..o + 8).map(|s| {
        u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
    })
}
fn be16(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2)
        .map(|s| u16::from_be_bytes([s[0], s[1]]))
}
fn be32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4)
        .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn ok_volume(kind: FsKind, name: &'static str, unit_size: u64, volume_size: u64, sector_size: u32, boot: Option<BootInfo>, fallback_size: u64) -> FsDetect {
    FsDetect {
        kind,
        name,
        unit_size: unit_size.max(512),
        volume_size: if volume_size > 0 { volume_size } else { fallback_size },
        sector_size: if sector_size >= 512 { sector_size } else { 512 },
        boot,
    }
}

pub fn detect(vol: &Volume) -> Result<FsDetect, String> {
    let mut buf = vec![0u8; 70_000];
    let n = vol
        .read_at(0, &mut buf)
        .map_err(|e| crate::i18n::trf("ErrBootRead", &[crate::i18n::Arg::from(e.to_string())]))?;
    if n < 512 {
        return Err(crate::i18n::tr("ErrBootShort").to_string());
    }
    let b = &buf[..n];
    let fallback = vol.size;

    // ---- NTFS
    if b.len() >= 512 && &b[3..11] == b"NTFS    " {
        if let Ok(boot) = ntfs::parse_boot(b) {
            let d = ok_volume(
                FsKind::Ntfs,
                "NTFS",
                boot.cluster_size,
                boot.volume_size,
                boot.bytes_per_sector,
                Some(boot.clone()),
                fallback,
            );
            return Ok(d);
        }
    }

    // ---- exFAT
    if b.len() >= 512 && &b[3..11] == b"EXFAT   " {
        let bps_shift = b[108] as u32;
        let spc_shift = b[109] as u32;
        if (9..=12).contains(&bps_shift) && spc_shift <= 25 {
            let bps = 1u64 << bps_shift;
            let vol_len = le64(b, 72).unwrap_or(0);
            let vol_size = vol_len.saturating_mul(bps);
            return Ok(ok_volume(
                FsKind::ExFat,
                "exFAT",
                bps, // sector-based runs for FAT/exFAT
                vol_size,
                bps as u32,
                None,
                fallback,
            ));
        }
    }

    // ---- ReFS
    if b.len() >= 512 && &b[3..7] == b"ReFS" {
        let bps = le16(b, 11).unwrap_or(512) as u32;
        let spc = b[13] as u32;
        let sector = if bps >= 512 && bps.is_power_of_two() { bps } else { 512 };
        let unit = if spc.is_power_of_two() && spc > 0 {
            sector as u64 * spc as u64
        } else {
            4096
        };
        let total_sectors = le64(b, 0x28).unwrap_or(0);
        let vol_size = if total_sectors > 0 {
            total_sectors.saturating_mul(sector as u64)
        } else {
            fallback
        };
        return Ok(ok_volume(FsKind::Refs, "ReFS", unit, vol_size, sector, None, fallback));
    }

    // ---- Ext2/3/4 superblock at 1024
    if b.len() >= 2048 && le16(b, 1080) == Some(0xEF53) {
        let log = le32(b, 1024 + 24).unwrap_or(0);
        if log <= 6 {
            let unit = 1024u64 << log;
            let lo = le32(b, 1024 + 4).unwrap_or(0) as u64;
            let hi = le32(b, 1024 + 0x150).unwrap_or(0) as u64;
            let blocks = lo | (hi << 32);
            let vol_size = if blocks > 0 { blocks.saturating_mul(unit) } else { fallback };
            return Ok(ok_volume(FsKind::Ext, "Ext2/3/4", unit, vol_size, 512, None, fallback));
        }
    }

    // ---- HFS+ / HFSX / HFS classic volume header at 1024
    if b.len() >= 1024 + 512 {
        let sig = be16(b, 1024).unwrap_or(0);
        if sig == 0x482B || sig == 0x4858 {
            let bs = be32(b, 1024 + 40).unwrap_or(4096) as u64;
            let total = be32(b, 1024 + 44).unwrap_or(0) as u64;
            let unit = if bs >= 512 && bs.is_power_of_two() { bs } else { 4096 };
            let vol_size = if total > 0 { total.saturating_mul(unit) } else { fallback };
            return Ok(ok_volume(FsKind::Hfs, "HFS+/HFSX", unit, vol_size, 512, None, fallback));
        }
        if sig == 0x4244 {
            let bs = be32(b, 1024 + 20).unwrap_or(4096) as u64;
            let unit = if bs >= 512 && bs.is_power_of_two() { bs } else { 4096 };
            return Ok(ok_volume(FsKind::Hfs, "HFS", unit, fallback, 512, None, fallback));
        }
    }

    // ---- APFS container superblock (NXSB)
    if b.len() >= 4096 && &b[32..36] == b"NXSB" {
        let bs = le32(b, 36).unwrap_or(4096) as u64;
        let count = le64(b, 40).unwrap_or(0);
        let unit = if bs >= 512 && bs.is_power_of_two() { bs } else { 4096 };
        let vol_size = if count > 0 { count.saturating_mul(unit) } else { fallback };
        return Ok(ok_volume(FsKind::Apfs, "APFS", unit, vol_size, 512, None, fallback));
    }

    // ---- BitLocker
    if b.len() >= 512 && &b[3..11] == b"-FVE-FS-" {
        return Ok(ok_volume(FsKind::BitLocker, "BitLocker", 4096, fallback, 512, None, fallback));
    }

    // ---- XFS superblock at offset 0
    if b.len() >= 512 && &b[0..4] == b"XFSB" {
        let bs = be32(b, 4).unwrap_or(0) as u64;
        let dblocks = u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
        if (512..=65536).contains(&bs) && bs.is_power_of_two() && dblocks > 0 {
            return Ok(ok_volume(
                FsKind::Xfs,
                "XFS",
                bs,
                dblocks.saturating_mul(bs),
                512,
                None,
                fallback,
            ));
        }
    }

    // ---- UFS2 superblock at 65536 (magic at offset 1372)
    if b.len() >= 65536 + 1376 {
        let m = le32(b, 65536 + 1372).unwrap_or(0);
        if m == 0x1954_0119 || m.swap_bytes() == 0x1954_0119 {
            return Ok(ok_volume(FsKind::Ufs, "UFS2", 4096, fallback, 512, None, fallback));
        }
    }

    // ---- UFS superblock at 8192 (magic at offset 1372)
    if b.len() >= 8192 + 1376 {
        let m = le32(b, 8192 + 1372).unwrap_or(0);
        if m == 0x0001_1954
            || m == 0x1954_0119
            || m.swap_bytes() == 0x0001_1954
            || m.swap_bytes() == 0x1954_0119
        {
            return Ok(ok_volume(FsKind::Ufs, "UFS", 4096, fallback, 512, None, fallback));
        }
    }

    // ---- FAT12/16/32
    if b.len() >= 512 && b[510] == 0x55 && b[511] == 0xAA {
        let bps = le16(b, 11).unwrap_or(0) as u32;
        let spc = b[13] as u32;
        let num_fats = b[16] as u32;
        let total16 = le16(b, 19).unwrap_or(0) as u64;
        let total32 = le32(b, 32).unwrap_or(0) as u64;
        let fat16 = le16(b, 22).unwrap_or(0) as u32;
        let fat32 = le32(b, 36).unwrap_or(0);
        let fat_size = if fat16 != 0 { fat16 } else { fat32 };
        let total = if total16 != 0 { total16 } else { total32 };
        if (512..=65536).contains(&bps)
            && bps.is_power_of_two()
            && spc.is_power_of_two()
            && (1..=128).contains(&spc)
            && (1..=2).contains(&num_fats)
            && fat_size > 0
            && total > 0
        {
            let bs = bps as u64;
            return Ok(ok_volume(FsKind::Fat, "FAT", bs, total.saturating_mul(bs), bps, None, fallback));
        }
    }

    Err(crate::i18n::tr("ErrFsUnknown").to_string())
}

/// Open a volume (raw device, image file, or shadow copy) and detect its
/// filesystem. Configures sector alignment, size and alternate raw readers.
pub fn open_any(path: &str) -> Result<(Volume, FsDetect), String> {
    let mut vol = Volume::open(path)?;
    let fs = detect(&vol)?;
    vol.set_alignment(fs.sector_size as u64);
    vol.set_size(fs.volume_size);
    vol.enable_alternates();
    Ok((vol, fs))
}
