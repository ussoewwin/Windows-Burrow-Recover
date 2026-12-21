//! Virtual disk image backends (read-only, `Sync`):
//!   - VHD  (Fixed & Dynamic, `conectix` footer + `cxsparse` BAT)
//!   - VHDX (Fixed & Dynamic, `vhdxfile` header, Region/Metadata/BAT)
//!   - VMDK (`KDMV` monolithicSparse & ASCII descriptor pointing to FLAT extent)

use std::fs::File;
use std::io::ErrorKind;
use std::os::windows::fs::FileExt;
use std::path::{Path, PathBuf};

fn read_exact_file(f: &File, off: u64, buf: &mut [u8]) -> std::io::Result<bool> {
    let mut done = 0usize;
    while done < buf.len() {
        match f.seek_read(&mut buf[done..], off.saturating_add(done as u64)) {
            Ok(0) => return Ok(false),
            Ok(n) => done += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn be64(b: &[u8], o: usize) -> u64 {
    u64::from_be_bytes([
        b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7],
    ])
}
fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([
        b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7],
    ])
}

enum VdiskKind {
    VhdFixed {
        file: File,
        size: u64,
    },
    VhdDynamic {
        file: File,
        size: u64,
        block_size: u64,
        bitmap_size: u64,
        bat: Vec<u32>,
    },
    Vhdx {
        file: File,
        size: u64,
        block_size: u64,
        bat: Vec<u64>,
    },
    VmdkSparse {
        file: File,
        size: u64,
        grain_size_bytes: u64,
        num_gtes_per_gt: u64,
        gd: Vec<u32>,
    },
    VmdkFlat {
        file: File,
        size: u64,
    },
}

pub struct VirtualDisk {
    inner: VdiskKind,
}

impl VirtualDisk {
    pub fn size(&self) -> u64 {
        match &self.inner {
            VdiskKind::VhdFixed { size, .. }
            | VdiskKind::VhdDynamic { size, .. }
            | VdiskKind::Vhdx { size, .. }
            | VdiskKind::VmdkSparse { size, .. }
            | VdiskKind::VmdkFlat { size, .. } => *size,
        }
    }

    pub fn try_open(path: &Path) -> Result<Option<VirtualDisk>, String> {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if !matches!(ext.as_str(), "vhd" | "vhdx" | "vmdk") {
            return Ok(None);
        }
        let file = File::open(path).map_err(|e| {
            crate::i18n::trf(
                "ErrOpenFile",
                &[
                    crate::i18n::Arg::from(path.display().to_string()),
                    crate::i18n::Arg::from(e.to_string()),
                ],
            )
        })?;
        let file_len = file.metadata().map(|m| m.len()).unwrap_or(0);
        match ext.as_str() {
            "vhd" => open_vhd(file, file_len),
            "vhdx" => open_vhdx(file, file_len),
            "vmdk" => open_vmdk(file, file_len, path),
            _ => Ok(None),
        }
    }

    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let total_size = self.size();
        if offset >= total_size {
            return Ok(0);
        }
        let want = (total_size - offset).min(buf.len() as u64) as usize;
        let out = &mut buf[..want];
        match &self.inner {
            VdiskKind::VhdFixed { file, .. } | VdiskKind::VmdkFlat { file, .. } => {
                let mut done = 0usize;
                while done < want {
                    match file.seek_read(&mut out[done..], offset + done as u64) {
                        Ok(0) => break,
                        Ok(n) => done += n,
                        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
                Ok(done)
            }
            VdiskKind::VhdDynamic {
                file,
                block_size,
                bitmap_size,
                bat,
                ..
            } => {
                let mut done = 0usize;
                while done < want {
                    let pos = offset + done as u64;
                    let blk_idx = (pos / *block_size) as usize;
                    let in_blk = pos % *block_size;
                    let take = ((*block_size - in_blk).min((want - done) as u64)) as usize;
                    let entry = bat.get(blk_idx).copied().unwrap_or(0xFFFF_FFFF);
                    if entry == 0xFFFF_FFFF {
                        out[done..done + take].fill(0);
                    } else {
                        let phys = (entry as u64)
                            .saturating_mul(512)
                            .saturating_add(*bitmap_size)
                            .saturating_add(in_blk);
                        let mut got = 0usize;
                        while got < take {
                            match file.seek_read(&mut out[done + got..done + take], phys + got as u64) {
                                Ok(0) => {
                                    out[done + got..done + take].fill(0);
                                    break;
                                }
                                Ok(n) => got += n,
                                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                                Err(e) => return Err(e),
                            }
                        }
                    }
                    done += take;
                }
                Ok(want)
            }
            VdiskKind::Vhdx {
                file,
                block_size,
                bat,
                ..
            } => {
                let mut done = 0usize;
                while done < want {
                    let pos = offset + done as u64;
                    let blk_idx = (pos / *block_size) as usize;
                    let in_blk = pos % *block_size;
                    let take = ((*block_size - in_blk).min((want - done) as u64)) as usize;
                    let entry = bat.get(blk_idx).copied().unwrap_or(0);
                    let state = entry & 0x07;
                    if state == 6 {
                        // FileOffsetMB is stored in bits 20..63 (shifted by 20 = exact byte offset!).
                        let phys_base = entry & !0x000F_FFFFu64;
                        let phys = phys_base.saturating_add(in_blk);
                        let mut got = 0usize;
                        while got < take {
                            match file.seek_read(&mut out[done + got..done + take], phys + got as u64) {
                                Ok(0) => {
                                    out[done + got..done + take].fill(0);
                                    break;
                                }
                                Ok(n) => got += n,
                                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                                Err(e) => return Err(e),
                            }
                        }
                    } else {
                        out[done..done + take].fill(0);
                    }
                    done += take;
                }
                Ok(want)
            }
            VdiskKind::VmdkSparse {
                file,
                grain_size_bytes,
                num_gtes_per_gt,
                gd,
                ..
            } => {
                let gt_cov = grain_size_bytes.saturating_mul(*num_gtes_per_gt).max(1);
                let mut done = 0usize;
                while done < want {
                    let pos = offset + done as u64;
                    let gd_idx = (pos / gt_cov) as usize;
                    let in_gt = pos % gt_cov;
                    let gte_idx = (in_gt / *grain_size_bytes) as usize;
                    let in_grain = in_gt % *grain_size_bytes;
                    let take = ((*grain_size_bytes - in_grain).min((want - done) as u64)) as usize;
                    let gt_sector = gd.get(gd_idx).copied().unwrap_or(0);
                    if gt_sector == 0 {
                        out[done..done + take].fill(0);
                    } else {
                        let gte_off = (gt_sector as u64)
                            .saturating_mul(512)
                            .saturating_add((gte_idx as u64) * 4);
                        let mut gb = [0u8; 4];
                        let grain_sec = if read_exact_file(file, gte_off, &mut gb).unwrap_or(false) {
                            le32(&gb, 0)
                        } else {
                            0
                        };
                        if grain_sec == 0 {
                            out[done..done + take].fill(0);
                        } else {
                            let phys = (grain_sec as u64)
                                .saturating_mul(512)
                                .saturating_add(in_grain);
                            let mut got = 0usize;
                            while got < take {
                                match file.seek_read(&mut out[done + got..done + take], phys + got as u64) {
                                    Ok(0) => {
                                        out[done + got..done + take].fill(0);
                                        break;
                                    }
                                    Ok(n) => got += n,
                                    Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                                    Err(e) => return Err(e),
                                }
                            }
                        }
                    }
                    done += take;
                }
                Ok(want)
            }
        }
    }
}

fn open_vhd(file: File, file_len: u64) -> Result<Option<VirtualDisk>, String> {
    if file_len < 512 {
        return Ok(None);
    }
    let mut footer = [0u8; 512];
    if !read_exact_file(&file, file_len - 512, &mut footer).map_err(|e| e.to_string())? {
        return Ok(None);
    }
    if &footer[0..8] != b"conectix" {
        return Ok(None);
    }
    let data_offset = be64(&footer, 16);
    let current_size = be64(&footer, 48);
    let disk_type = be32(&footer, 60);
    if current_size == 0 {
        return Err(crate::i18n::tr("ErrVdiskFormat").to_string());
    }
    match disk_type {
        2 => Ok(Some(VirtualDisk {
            inner: VdiskKind::VhdFixed {
                file,
                size: current_size.min(file_len - 512),
            },
        })),
        3 => {
            if data_offset == u64::MAX || data_offset.saturating_add(1024) > file_len {
                return Err(crate::i18n::tr("ErrVdiskFormat").to_string());
            }
            let mut hdr = [0u8; 1024];
            if !read_exact_file(&file, data_offset, &mut hdr).map_err(|e| e.to_string())? {
                return Err(crate::i18n::tr("ErrVdiskFormat").to_string());
            }
            if &hdr[0..8] != b"cxsparse" {
                return Err(crate::i18n::tr("ErrVdiskFormat").to_string());
            }
            let table_offset = be64(&hdr, 16);
            let max_entries = be32(&hdr, 28) as usize;
            let block_size = be32(&hdr, 32) as u64;
            if block_size < 512 || !block_size.is_power_of_two() || max_entries == 0 {
                return Err(crate::i18n::tr("ErrVdiskFormat").to_string());
            }
            let sectors_per_blk = block_size / 512;
            let raw_bm = (sectors_per_blk + 7) / 8;
            let bitmap_size = ((raw_bm + 511) / 512) * 512;
            let bat_bytes = max_entries.saturating_mul(4);
            let mut bat_raw = vec![0u8; bat_bytes];
            if !read_exact_file(&file, table_offset, &mut bat_raw).map_err(|e| e.to_string())? {
                return Err(crate::i18n::tr("ErrVdiskFormat").to_string());
            }
            let bat: Vec<u32> = bat_raw
                .chunks_exact(4)
                .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
                .collect();
            Ok(Some(VirtualDisk {
                inner: VdiskKind::VhdDynamic {
                    file,
                    size: current_size,
                    block_size,
                    bitmap_size,
                    bat,
                },
            }))
        }
        _ => Err(crate::i18n::tr("ErrVdiskFormat").to_string()),
    }
}

const VHDX_BAT_GUID: [u8; 16] = [
    0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42, 0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08,
];
const VHDX_META_GUID: [u8; 16] = [
    0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B, 0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E,
];
const VHDX_FILE_PARAMS_GUID: [u8; 16] = [
    0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D, 0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B,
];
const VHDX_VDSIZE_GUID: [u8; 16] = [
    0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48, 0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8,
];

fn open_vhdx(file: File, file_len: u64) -> Result<Option<VirtualDisk>, String> {
    if file_len < 512 * 1024 {
        return Ok(None);
    }
    let mut magic = [0u8; 8];
    if !read_exact_file(&file, 0, &mut magic).map_err(|e| e.to_string())? {
        return Ok(None);
    }
    if &magic != b"vhdxfile" {
        return Ok(None);
    }
    // Check header 1 (64 KiB) and header 2 (128 KiB), pick highest sequence number.
    let mut best_seq = 0u64;
    let mut have_hdr = false;
    for off in [64 * 1024u64, 128 * 1024u64] {
        let mut h = [0u8; 64];
        if read_exact_file(&file, off, &mut h).unwrap_or(false) && &h[0..4] == b"head" {
            let seq = le64(&h, 8);
            if !have_hdr || seq >= best_seq {
                best_seq = seq;
                have_hdr = true;
            }
        }
    }
    if !have_hdr {
        return Err(crate::i18n::tr("ErrVdiskFormat").to_string());
    }
    // Region table at 192 KiB (or backup at 256 KiB).
    let mut bat_reg: Option<(u64, u32)> = None;
    let mut meta_reg: Option<(u64, u32)> = None;
    for rt_off in [192 * 1024u64, 256 * 1024u64] {
        let mut rt = vec![0u8; 64 * 1024];
        if read_exact_file(&file, rt_off, &mut rt).unwrap_or(false) && &rt[0..4] == b"regi" {
            let count = le32(&rt, 8) as usize;
            for i in 0..count.min(2047) {
                let eo = 16 + i * 32;
                let guid = &rt[eo..eo + 16];
                let foff = le64(&rt, eo + 16);
                let len = le32(&rt, eo + 24);
                if guid == VHDX_BAT_GUID {
                    bat_reg = Some((foff, len));
                } else if guid == VHDX_META_GUID {
                    meta_reg = Some((foff, len));
                }
            }
            if bat_reg.is_some() && meta_reg.is_some() {
                break;
            }
        }
    }
    let (bat_off, bat_len) = bat_reg.ok_or_else(|| crate::i18n::tr("ErrVdiskFormat").to_string())?;
    let (meta_off, meta_len) = meta_reg.ok_or_else(|| crate::i18n::tr("ErrVdiskFormat").to_string())?;
    let mut meta = vec![0u8; meta_len.min(4 * 1024 * 1024) as usize];
    if !read_exact_file(&file, meta_off, &mut meta).map_err(|e| e.to_string())?
        || meta.len() < 32
        || &meta[0..8] != b"metadata"
    {
        return Err(crate::i18n::tr("ErrVdiskFormat").to_string());
    }
    let entry_count = le16(&meta, 10) as usize;
    let mut block_size = 0u64;
    let mut disk_size = 0u64;
    let mut logical_sector = 512u64;
    for i in 0..entry_count {
        let eo = 32 + i * 32;
        if eo + 32 > meta.len() {
            break;
        }
        let item_id = &meta[eo..eo + 16];
        let item_off = le32(&meta, eo + 16) as usize;
        let item_len = le32(&meta, eo + 20) as usize;
        if item_off.saturating_add(item_len) > meta.len() {
            continue;
        }
        if item_id == VHDX_FILE_PARAMS_GUID && item_len >= 8 {
            block_size = le32(&meta, item_off) as u64;
        } else if item_id == VHDX_VDSIZE_GUID && item_len >= 8 {
            disk_size = le64(&meta, item_off);
        } else if item_id
            == [
                0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47, 0xBA, 0x47, 0xF2, 0x33, 0xA8,
                0xFA, 0xAB, 0x5F,
            ]
            && item_len >= 4
        {
            logical_sector = le32(&meta, item_off) as u64;
        }
    }
    if disk_size == 0 || block_size == 0 || !block_size.is_power_of_two() {
        return Err(crate::i18n::tr("ErrVdiskFormat").to_string());
    }
    let chunk_ratio = ((1u64 << 23) * logical_sector.max(512)) / block_size;
    let payload_blocks = ((disk_size + block_size - 1) / block_size) as usize;
    let mut bat_raw = vec![0u8; bat_len.min(64 * 1024 * 1024) as usize];
    if !read_exact_file(&file, bat_off, &mut bat_raw).map_err(|e| e.to_string())? {
        return Err(crate::i18n::tr("ErrVdiskFormat").to_string());
    }
    let all_entries: Vec<u64> = bat_raw
        .chunks_exact(8)
        .map(|c| u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]))
        .collect();
    // Skip interleaved sector-bitmap entries every `chunk_ratio` payload blocks.
    let mut bat: Vec<u64> = Vec::with_capacity(payload_blocks);
    let mut p_idx = 0u64;
    for (raw_i, &val) in all_entries.iter().enumerate() {
        if chunk_ratio > 0 && ((raw_i as u64 + 1) % (chunk_ratio + 1) == 0) {
            continue;
        }
        bat.push(val);
        p_idx += 1;
        if p_idx as usize >= payload_blocks {
            break;
        }
    }
    Ok(Some(VirtualDisk {
        inner: VdiskKind::Vhdx {
            file,
            size: disk_size,
            block_size,
            bat,
        },
    }))
}

fn open_vmdk(file: File, file_len: u64, path: &Path) -> Result<Option<VirtualDisk>, String> {
    if file_len < 512 {
        return Ok(None);
    }
    let mut hdr = [0u8; 512];
    if !read_exact_file(&file, 0, &mut hdr).map_err(|e| e.to_string())? {
        return Ok(None);
    }
    if &hdr[0..4] == b"KDMV" {
        let capacity = le64(&hdr, 12);
        let grain_size = le64(&hdr, 20);
        let num_gtes_per_gt = le32(&hdr, 44) as u64;
        let gd_offset = le64(&hdr, 56);
        let grain_size_bytes = grain_size.saturating_mul(512);
        let size = capacity.saturating_mul(512);
        if size == 0 || grain_size_bytes == 0 || num_gtes_per_gt == 0 || gd_offset == 0 {
            return Err(crate::i18n::tr("ErrVdiskFormat").to_string());
        }
        let gt_cov = grain_size_bytes.saturating_mul(num_gtes_per_gt);
        let num_gds = ((size + gt_cov - 1) / gt_cov) as usize;
        let mut gd_raw = vec![0u8; num_gds.saturating_mul(4)];
        if !read_exact_file(&file, gd_offset.saturating_mul(512), &mut gd_raw)
            .map_err(|e| e.to_string())?
        {
            return Err(crate::i18n::tr("ErrVdiskFormat").to_string());
        }
        let gd: Vec<u32> = gd_raw
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        return Ok(Some(VirtualDisk {
            inner: VdiskKind::VmdkSparse {
                file,
                size,
                grain_size_bytes,
                num_gtes_per_gt,
                gd,
            },
        }));
    }
    // Check ASCII VMDK descriptor referencing a FLAT extent.
    if file_len <= 64 * 1024 {
        let mut text_buf = vec![0u8; file_len as usize];
        if read_exact_file(&file, 0, &mut text_buf).unwrap_or(false) {
            if let Ok(text) = std::str::from_utf8(&text_buf) {
                for line in text.lines() {
                    let l = line.trim();
                    if l.contains("FLAT") && l.contains('"') {
                        let q1 = l.find('"').unwrap();
                        if let Some(q2) = l[q1 + 1..].find('"') {
                            let target = &l[q1 + 1..q1 + 1 + q2];
                            let flat_path: PathBuf = match path.parent() {
                                Some(dir) if !Path::new(target).is_absolute() => dir.join(target),
                                _ => PathBuf::from(target),
                            };
                            if let Ok(ff) = File::open(&flat_path) {
                                let flen = ff.metadata().map(|m| m.len()).unwrap_or(0);
                                if flen > 0 {
                                    return Ok(Some(VirtualDisk {
                                        inner: VdiskKind::VmdkFlat { file: ff, size: flen },
                                    }));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(None)
}
