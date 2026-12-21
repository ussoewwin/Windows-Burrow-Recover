//! Non-NTFS deleted-file scanners: FAT12/16/32, exFAT, Ext2/3/4, and raw
//! file-search fallback for HFS/HFS+/HFSX, APFS, UFS and ReFS.
//!
//! Each scanner produces `MftEntry` values understood by the shared recovery
//! engine: `runs` are expressed in units of `FsDetect::unit_size` (sectors for
//! FAT/exFAT, blocks for Ext), and raw carved entries use `byte_start` /
//! `byte_len` for arbitrary byte ranges.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::carve;
use crate::fsdetect::{FsDetect, FsKind};
use crate::ntfs::{BootInfo, DataRun};
use crate::scan::{self, MftEntry, ScanProgress, ScanResult, CANCELLED};
use crate::volume::{drive_prefix, Volume};

fn le16(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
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

fn synth_boot(fs: &FsDetect) -> BootInfo {
    BootInfo {
        bytes_per_sector: fs.sector_size,
        sectors_per_cluster: 1,
        cluster_size: fs.unit_size,
        total_sectors: fs.volume_size / fs.sector_size.max(1) as u64,
        mft_lcn: 0,
        mft_record_size: 0,
        index_record_size: 0,
        serial: 0,
        volume_size: fs.volume_size,
        total_clusters: fs.volume_size / fs.unit_size.max(1),
    }
}

fn join_path(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        return name.to_string();
    }
    if prefix.ends_with('\\') || prefix.ends_with('/') {
        format!("{}{}", prefix, name)
    } else {
        format!("{}\\{}", prefix, name)
    }
}

fn push_run(runs: &mut Vec<DataRun>, lcn: Option<u64>, len: u64) {
    if len == 0 {
        return;
    }
    if let Some(last) = runs.last_mut() {
        if last.lcn.is_none() && lcn.is_none() {
            last.clusters += len;
            return;
        }
        if let (Some(a), Some(b)) = (last.lcn, lcn) {
            if a.saturating_add(last.clusters) == b {
                last.clusters += len;
                return;
            }
        }
    }
    runs.push(DataRun {
        lcn,
        clusters: len,
    });
}

fn fat_datetime_to_filetime(date: u16, time: u16) -> u64 {
    let year = 1980 + ((date >> 9) & 0x7F) as i32;
    let month = ((date >> 5) & 0x0F) as u32;
    let day = (date & 0x1F) as u32;
    let hour = ((time >> 11) & 0x1F) as u32;
    let minute = ((time >> 5) & 0x3F) as u32;
    let second = ((time & 0x1F) * 2) as u32;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return 0;
    }
    use chrono::TimeZone;
    if let Some(dt) = chrono::Local
        .with_ymd_and_hms(
            year,
            month,
            day.min(31),
            hour.min(23),
            minute.min(59),
            second.min(59),
        )
        .single()
    {
        let secs = dt.timestamp();
        if secs > -11_644_473_600 {
            return ((secs as i128 + 11_644_473_600i128) * 10_000_000i128) as u64;
        }
    }
    0
}

fn unix_to_filetime(secs: u32) -> u64 {
    (secs as u64 + 11_644_473_600u64) * 10_000_000u64
}

fn mk_entry(
    record_no: u64,
    is_dir: bool,
    deleted: bool,
    name: String,
    full_path: String,
    size: u64,
    created: u64,
    modified: u64,
    accessed: u64,
    runs: Vec<DataRun>,
) -> MftEntry {
    MftEntry {
        record_no,
        seq: 0,
        is_dir,
        name,
        namespace: 0,
        parent_record: 0,
        parent_seq: 0,
        full_path,
        size,
        allocated: 0,
        created,
        modified,
        accessed,
        file_flags: 0,
        resident: false,
        resident_data: Vec::new(),
        runs,
        start_vcn: 0,
        data_compressed: false,
        data_encrypted: false,
        deleted,
        compression_unit: 0,
        stream_name: String::new(),
        symlink_target: String::new(),
        clusters_free: None,
        byte_start: None,
        byte_len: 0,
    }
}

// ================================================================== FAT

struct FatBpb {
    bps: u64,
    spc: u64,
    cluster_size: u64,
    reserved: u64,
    num_fats: u64,
    fat_size_sectors: u64,
    root_dir_sectors: u64,
    root_cluster: u32,
    first_data_sector: u64,
    total_clusters: u64,
    fat_type: u8,
}

impl FatBpb {
    fn cluster_sector(&self, cluster: u32) -> u64 {
        self.first_data_sector + (cluster as u64 - 2) * self.spc
    }
    fn is_valid_cluster(&self, c: u32) -> bool {
        c >= 2 && (c as u64) < self.total_clusters + 2
    }
    fn is_eoc(&self, v: u32) -> bool {
        match self.fat_type {
            12 => v >= 0xFF8,
            16 => v >= 0xFFF8,
            _ => v >= 0x0FFF_FFF8,
        }
    }
}

fn parse_fat_bpb(vol: &Volume) -> Result<FatBpb, String> {
    let mut b = [0u8; 512];
    vol.read_exact_at(0, &mut b)?;
    let bps = le16(&b, 11).unwrap_or(0) as u64;
    let spc = b[13] as u64;
    let reserved = le16(&b, 14).unwrap_or(0) as u64;
    let num_fats = b[16] as u64;
    let root_ents = le16(&b, 17).unwrap_or(0) as u64;
    let total16 = le16(&b, 19).unwrap_or(0) as u64;
    let fat16 = le16(&b, 22).unwrap_or(0) as u64;
    let total32 = le32(&b, 32).unwrap_or(0) as u64;
    let fat32 = le32(&b, 36).unwrap_or(0) as u64;
    let fat_size_sectors = if fat16 != 0 { fat16 } else { fat32 };
    let total_sectors = if total16 != 0 { total16 } else { total32 };
    let fat32_flag = fat16 == 0;
    let root_cluster = if fat32_flag { le32(&b, 44).unwrap_or(0) } else { 0 };
    if bps < 512 || !bps.is_power_of_two() || spc == 0 || !spc.is_power_of_two() {
        return Err(crate::i18n::tr("ErrFatBpb").to_string());
    }
    let root_dir_sectors = ((root_ents * 32) + bps - 1) / bps;
    let first_data_sector = reserved + num_fats * fat_size_sectors + root_dir_sectors;
    if total_sectors <= first_data_sector {
        return Err(crate::i18n::tr("ErrFatSize").to_string());
    }
    let data_sectors = total_sectors - first_data_sector;
    let total_clusters = data_sectors / spc;
    let fat_type = if total_clusters < 4085 {
        12
    } else if total_clusters < 65525 {
        16
    } else {
        32
    };
    Ok(FatBpb {
        bps,
        spc,
        cluster_size: bps * spc,
        reserved,
        num_fats,
        fat_size_sectors,
        root_dir_sectors,
        root_cluster,
        first_data_sector,
        total_clusters,
        fat_type,
    })
}

fn fat_next(vol: &Volume, bpb: &FatBpb, cluster: u32) -> u32 {
    let fat_off = bpb.reserved * bpb.bps;
    match bpb.fat_type {
        32 => {
            let off = fat_off + cluster as u64 * 4;
            let mut b = [0u8; 4];
            if vol.read_at(off, &mut b).map(|n| n == 4).unwrap_or(false) {
                le32(&b, 0).unwrap_or(0x0FFF_FFF8) & 0x0FFF_FFFF
            } else {
                0x0FFF_FFF8
            }
        }
        16 => {
            let off = fat_off + cluster as u64 * 2;
            let mut b = [0u8; 2];
            if vol.read_at(off, &mut b).map(|n| n == 2).unwrap_or(false) {
                le16(&b, 0).unwrap_or(0xFFF8) as u32
            } else {
                0xFFF8
            }
        }
        _ => {
            let off = fat_off + cluster as u64 + (cluster as u64) / 2;
            let mut b = [0u8; 2];
            if vol.read_at(off, &mut b).map(|n| n == 2).unwrap_or(false) {
                let w = le16(&b, 0).unwrap_or(0xFFF) as u32;
                if cluster & 1 != 0 {
                    w >> 4
                } else {
                    w & 0x0FFF
                }
            } else {
                0xFFF
            }
        }
    }
}

fn read_fat_chain(vol: &Volume, bpb: &FatBpb, start: u32, cap: u64) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut c = start;
    let mut guard = 0u32;
    let mut seen: HashSet<u32> = HashSet::new();
    while bpb.is_valid_cluster(c) && guard < 2_000_000 && (out.len() as u64) < cap {
        guard += 1;
        if !seen.insert(c) {
            break;
        }
        let off = bpb.cluster_sector(c) * bpb.bps;
        let mut buf = vec![0u8; bpb.cluster_size as usize];
        if vol.read_at(off, &mut buf).map(|n| n == buf.len()).unwrap_or(false) {
            out.extend_from_slice(&buf);
        } else {
            break;
        }
        let next = fat_next(vol, bpb, c);
        if bpb.is_eoc(next) || next == c || !bpb.is_valid_cluster(next) {
            break;
        }
        c = next;
    }
    out
}

/// Runs in sectors for a FAT cluster chain (contiguous fallback when the
/// chain has been freed by deletion).
fn fat_cluster_runs(vol: &Volume, bpb: &FatBpb, first: u32, size: u64) -> Vec<DataRun> {
    let mut runs: Vec<DataRun> = Vec::new();
    if size == 0 || !bpb.is_valid_cluster(first) {
        return runs;
    }
    let need = (size + bpb.cluster_size - 1) / bpb.cluster_size;
    let mut covered = 0u64;
    let mut cur = first;
    let mut guard = 0u32;
    let mut seen: HashSet<u32> = HashSet::new();
    while covered < need && guard < 1_000_000 {
        guard += 1;
        if !bpb.is_valid_cluster(cur) || !seen.insert(cur) {
            break;
        }
        push_run(&mut runs, Some(bpb.cluster_sector(cur)), bpb.spc);
        covered += 1;
        let next = fat_next(vol, bpb, cur);
        if bpb.is_eoc(next) || next == cur || !bpb.is_valid_cluster(next) {
            // Chain is gone (deleted file): continue contiguously.
            let mut c = cur + 1;
            while covered < need {
                if !bpb.is_valid_cluster(c) {
                    break;
                }
                push_run(&mut runs, Some(bpb.cluster_sector(c)), bpb.spc);
                covered += 1;
                c += 1;
            }
            break;
        }
        cur = next;
    }
    runs
}

struct FatDirItem {
    name: String,
    deleted: bool,
    is_dir: bool,
    first_cluster: u32,
    size: u64,
    mtime: u64,
    ctime: u64,
}

fn lfn_checksum(name11: &[u8]) -> u8 {
    let mut sum: u8 = 0;
    for &b in name11.iter().take(11) {
        sum = ((sum & 1) << 7).wrapping_add(sum >> 1).wrapping_add(b);
    }
    sum
}

fn parse_fat_dir(data: &[u8], fat_type: u8) -> Vec<FatDirItem> {
    let mut out = Vec::new();
    let mut lfn: Vec<Vec<u16>> = Vec::new();
    let mut lfn_csum: Option<u8> = None;
    let mut lfn_valid = true;
    for chunk in data.chunks_exact(32) {
        let first = chunk[0];
        if first == 0x00 {
            break;
        }
        let attr = chunk[11];
        if attr == 0x0F {
            let cs = chunk[13];
            if let Some(prev) = lfn_csum {
                if prev != cs {
                    lfn_valid = false;
                }
            } else {
                lfn_csum = Some(cs);
            }
            let mut units: Vec<u16> = Vec::with_capacity(13);
            for &(a, b) in &[(1usize, 11usize), (14, 26), (28, 32)] {
                let mut i = a;
                while i + 1 < b {
                    units.push(u16::from_le_bytes([chunk[i], chunk[i + 1]]));
                    i += 2;
                }
            }
            lfn.push(units);
            continue;
        }
        let deleted = first == 0xE5;
        let is_dir = attr & 0x10 != 0;
        let is_volume = attr & 0x08 != 0;
        let is_dot = first == b'.';
        let mut base: Vec<u8> = chunk[0..8].to_vec();
        let mut extb: Vec<u8> = chunk[8..11].to_vec();
        while base.last() == Some(&b' ') {
            base.pop();
        }
        while extb.last() == Some(&b' ') {
            extb.pop();
        }
        let lower_base = chunk[12] & 0x08 != 0 && !deleted;
        let lower_ext = chunk[12] & 0x10 != 0 && !deleted;
        let mut short = String::new();
        for (i, &c) in base.iter().enumerate() {
            let ch = if i == 0 && deleted {
                '_'
            } else if lower_base {
                (c as char).to_ascii_lowercase()
            } else {
                c as char
            };
            short.push(ch);
        }
        if !extb.is_empty() {
            short.push('.');
            for &c in extb.iter() {
                short.push(if lower_ext {
                    (c as char).to_ascii_lowercase()
                } else {
                    c as char
                });
            }
        }
        let csum_ok = lfn_valid
            && match lfn_csum {
                Some(cs) if cs != 0 => cs == lfn_checksum(&chunk[0..11]),
                _ => true,
            };
        let name = if !lfn.is_empty() && csum_ok {
            let mut units: Vec<u16> = Vec::new();
            for part in lfn.iter().rev() {
                units.extend_from_slice(part);
            }
            while units.last() == Some(&0) || units.last() == Some(&0xFFFF) {
                units.pop();
            }
            let s = String::from_utf16_lossy(&units);
            if s.is_empty() {
                short
            } else {
                s
            }
        } else {
            short
        };
        lfn.clear();
        lfn_csum = None;
        lfn_valid = true;
        if is_volume || is_dot {
            continue;
        }
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        let first_lo = u16::from_le_bytes([chunk[26], chunk[27]]) as u32;
        let first_hi = if fat_type == 32 {
            u16::from_le_bytes([chunk[20], chunk[21]]) as u32
        } else {
            0
        };
        let first_cluster = (first_hi << 16) | first_lo;
        let size = le32(chunk, 28).unwrap_or(0) as u64;
        let ctime = fat_datetime_to_filetime(
            le16(chunk, 16).unwrap_or(0),
            le16(chunk, 14).unwrap_or(0),
        );
        let mtime = fat_datetime_to_filetime(
            le16(chunk, 24).unwrap_or(0),
            le16(chunk, 22).unwrap_or(0),
        );
        out.push(FatDirItem {
            name,
            deleted,
            is_dir,
            first_cluster,
            size,
            mtime,
            ctime,
        });
    }
    out
}

fn scan_fat(
    vol: &Volume,
    fs: &FsDetect,
    include_existing: bool,
    cancel: &AtomicBool,
    progress: &dyn Fn(ScanProgress),
) -> Result<ScanResult, String> {
    let bpb = parse_fat_bpb(vol)?;
    let prefix = drive_prefix(&vol.path);
    let root_data = if bpb.fat_type == 32 {
        read_fat_chain(vol, &bpb, bpb.root_cluster, 64 * 1024 * 1024)
    } else {
        let off = (bpb.reserved + bpb.num_fats * bpb.fat_size_sectors) * bpb.bps;
        let len = (bpb.root_dir_sectors * bpb.bps) as usize;
        let mut b = vec![0u8; len];
        let _ = vol.read_at(off, &mut b);
        b
    };
    let mut entries: Vec<MftEntry> = Vec::new();
    let mut queue: VecDeque<(Vec<u8>, String, u32)> = VecDeque::new();
    queue.push_back((root_data, prefix.clone(), 0));
    let mut scanned: u64 = 0;
    let mut rec_no: u64 = 0;
    let mut truncated = false;
    while let Some((data, dir_path, depth)) = queue.pop_front() {
        if cancel.load(Ordering::Relaxed) {
            return Err(CANCELLED.to_string());
        }
        if depth > 64 {
            continue;
        }
        for it in parse_fat_dir(&data, bpb.fat_type) {
            scanned += 1;
            let full = join_path(&dir_path, &it.name);
            if it.deleted {
                let runs = if !it.is_dir && it.size > 0 {
                    fat_cluster_runs(vol, &bpb, it.first_cluster, it.size)
                } else {
                    Vec::new()
                };
                entries.push(mk_entry(
                    rec_no,
                    it.is_dir,
                    true,
                    it.name.clone(),
                    full.clone(),
                    if it.is_dir { 0 } else { it.size },
                    it.ctime,
                    it.mtime,
                    it.mtime,
                    runs,
                ));
                rec_no += 1;
                if it.is_dir && bpb.is_valid_cluster(it.first_cluster) {
                    let off = bpb.cluster_sector(it.first_cluster) * bpb.bps;
                    let mut b = vec![0u8; bpb.cluster_size as usize];
                    if vol.read_at(off, &mut b).map(|n| n == b.len()).unwrap_or(false) {
                        queue.push_back((b, join_path(&full, ""), depth + 1));
                    }
                }
            } else {
                if include_existing {
                    let runs = if !it.is_dir && it.size > 0 {
                        fat_cluster_runs(vol, &bpb, it.first_cluster, it.size)
                    } else {
                        Vec::new()
                    };
                    entries.push(mk_entry(
                        rec_no,
                        it.is_dir,
                        false,
                        it.name.clone(),
                        full.clone(),
                        if it.is_dir { 0 } else { it.size },
                        it.ctime,
                        it.mtime,
                        it.mtime,
                        runs,
                    ));
                    rec_no += 1;
                }
                if it.is_dir && bpb.is_valid_cluster(it.first_cluster) && depth < 64 {
                    let d = read_fat_chain(vol, &bpb, it.first_cluster, 64 * 1024 * 1024);
                    if !d.is_empty() {
                        queue.push_back((d, full.clone(), depth + 1));
                    }
                }
            }
            if entries.len() >= 500_000 {
                truncated = true;
                break;
            }
        }
        progress(ScanProgress {
            stage: "StageFsWalk",
            done: scanned,
            total: scanned,
            found: entries.len(),
        });
    }
    Ok(ScanResult {
        boot: synth_boot(fs),
        entries,
        total_records: scanned,
        scanned_records: scanned,
        volume_path: vol.path.clone(),
        raw_found: 0,
        raw_listed: 0,
        raw_in_use: 0,
        raw_truncated: false,
        raw_bad_chunks: 0,
        truncated,
    })
}

// ================================================================== exFAT

struct ExFatBpb {
    bps: u64,
    spc: u64,
    cluster_size: u64,
    fat_offset_sectors: u64,
    heap_sector: u64,
    total_clusters: u64,
    root_cluster: u32,
}

impl ExFatBpb {
    fn cluster_sector(&self, c: u32) -> u64 {
        self.heap_sector + (c as u64 - 2) * self.spc
    }
    fn is_valid_cluster(&self, c: u32) -> bool {
        c >= 2 && (c as u64) < self.total_clusters + 2
    }
}

fn parse_exfat_bpb(vol: &Volume) -> Result<ExFatBpb, String> {
    let mut b = [0u8; 512];
    vol.read_exact_at(0, &mut b)?;
    if &b[3..11] != b"EXFAT   " {
        return Err(crate::i18n::tr("ErrNotExFat").to_string());
    }
    let bps_shift = b[108] as u32;
    let spc_shift = b[109] as u32;
    if !(9..=12).contains(&bps_shift) || spc_shift > 25 {
        return Err(crate::i18n::tr("ErrExFatBpb").to_string());
    }
    let bps = 1u64 << bps_shift;
    let spc = 1u64 << spc_shift;
    Ok(ExFatBpb {
        bps,
        spc,
        cluster_size: bps * spc,
        fat_offset_sectors: le32(&b, 80).unwrap_or(0) as u64,
        heap_sector: le32(&b, 88).unwrap_or(0) as u64,
        total_clusters: le32(&b, 92).unwrap_or(0) as u64,
        root_cluster: le32(&b, 96).unwrap_or(0),
        })
}

fn exfat_next(vol: &Volume, bpb: &ExFatBpb, cluster: u32) -> u32 {
    let off = bpb.fat_offset_sectors * bpb.bps + cluster as u64 * 4;
    let mut b = [0u8; 4];
    if vol.read_at(off, &mut b).map(|n| n == 4).unwrap_or(false) {
        le32(&b, 0).unwrap_or(0xFFFF_FFFF)
    } else {
        0xFFFF_FFFF
    }
}

fn read_exfat_chain(
    vol: &Volume,
    bpb: &ExFatBpb,
    start: u32,
    no_fat_chain: bool,
    size_hint: u64,
    cap: u64,
) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut c = start;
    let mut guard = 0u32;
    let mut seen: HashSet<u32> = HashSet::new();
    let max_bytes = if no_fat_chain && size_hint > 0 {
        size_hint.min(cap)
    } else {
        cap
    };
    while bpb.is_valid_cluster(c) && guard < 2_000_000 && (out.len() as u64) < max_bytes {
        guard += 1;
        if !seen.insert(c) {
            break;
        }
        let off = bpb.cluster_sector(c) * bpb.bps;
        let mut buf = vec![0u8; bpb.cluster_size as usize];
        if vol.read_at(off, &mut buf).map(|n| n == buf.len()).unwrap_or(false) {
            out.extend_from_slice(&buf);
        } else {
            break;
        }
        if no_fat_chain {
            if size_hint == 0 {
                break;
            }
            c = c.saturating_add(1);
            continue;
        }
        let next = exfat_next(vol, bpb, c);
        if next >= 0xFFFF_FFF8 || next == c || !bpb.is_valid_cluster(next) {
            break;
        }
        c = next;
    }
    out
}

fn exfat_cluster_runs(
    vol: &Volume,
    bpb: &ExFatBpb,
    first: u32,
    size: u64,
    no_fat_chain: bool,
) -> Vec<DataRun> {
    let mut runs: Vec<DataRun> = Vec::new();
    if size == 0 || !bpb.is_valid_cluster(first) {
        return runs;
    }
    let need = (size + bpb.cluster_size - 1) / bpb.cluster_size;
    if no_fat_chain {
        let mut covered = 0u64;
        let mut c = first;
        while covered < need && bpb.is_valid_cluster(c) {
            push_run(&mut runs, Some(bpb.cluster_sector(c)), bpb.spc);
            covered += 1;
            c = c.saturating_add(1);
        }
        return runs;
    }
    let mut covered = 0u64;
    let mut cur = first;
    let mut guard = 0u32;
    let mut seen: HashSet<u32> = HashSet::new();
    while covered < need && guard < 1_000_000 {
        guard += 1;
        if !bpb.is_valid_cluster(cur) || !seen.insert(cur) {
            break;
        }
        push_run(&mut runs, Some(bpb.cluster_sector(cur)), bpb.spc);
        covered += 1;
        let next = exfat_next(vol, bpb, cur);
        if next >= 0xFFFF_FFF8 || next == cur || !bpb.is_valid_cluster(next) {
            let mut c = cur + 1;
            while covered < need {
                if !bpb.is_valid_cluster(c) {
                    break;
                }
                push_run(&mut runs, Some(bpb.cluster_sector(c)), bpb.spc);
                covered += 1;
                c += 1;
            }
            break;
        }
        cur = next;
    }
    runs
}

struct ExFatItem {
    name: String,
    deleted: bool,
    is_dir: bool,
    first_cluster: u32,
    size: u64,
    dir_size: u64,
    no_fat_chain: bool,
    mtime: u64,
    ctime: u64,
}

fn parse_exfat_dir(data: &[u8]) -> Vec<ExFatItem> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 32 <= data.len() {
        let raw = data[i];
        if raw == 0x00 {
            break;
        }
        let ty = raw & 0x7F;
        if ty == 0x05 {
            let in_use = raw & 0x80 != 0;
            let sec_count = data[i + 1] as usize;
            let attr = le16(data, i + 4).unwrap_or(0);
            let create_ts = le32(data, i + 8).unwrap_or(0);
            let mod_ts = le32(data, i + 12).unwrap_or(0);
            let mut j = i + 32;
            let mut stream: Option<(u32, u64, bool)> = None;
            let mut name_len = 0usize;
            let mut name_units: Vec<u16> = Vec::new();
            let mut ok = true;
            for _ in 0..sec_count {
                if j + 32 > data.len() {
                    ok = false;
                    break;
                }
                let st = data[j];
                let sty = st & 0x7F;
                let s_inuse = st & 0x80 != 0;
                if s_inuse != in_use {
                    ok = false;
                    break;
                }
                if sty == 0x40 {
                    let sec_flags = data[j + 1];
                    let no_fat_chain = (sec_flags & 0x02) != 0;
                    name_len = data[j + 3] as usize;
                    let first = le32(data, j + 20).unwrap_or(0);
                    let dlen = le64(data, j + 24).unwrap_or(0);
                    stream = Some((first, dlen, no_fat_chain));
                } else if sty == 0x41 {
                    let mut o = 2usize;
                    while o + 1 < 32 {
                        name_units
                            .push(u16::from_le_bytes([data[j + o], data[j + o + 1]]));
                        o += 2;
                    }
                } else if sty == 0x00 {
                    ok = false;
                    break;
                }
                j += 32;
            }
            if ok {
                if let Some((first, dlen, no_fat_chain)) = stream {
                    name_units.truncate(name_len.min(name_units.len()));
                    let name = String::from_utf16_lossy(&name_units);
                    if !name.is_empty() {
                        let is_dir = attr & 0x10 != 0;
                        let ctime = fat_datetime_to_filetime(
                            (create_ts >> 16) as u16,
                            (create_ts & 0xFFFF) as u16,
                        );
                        let mtime = fat_datetime_to_filetime(
                            (mod_ts >> 16) as u16,
                            (mod_ts & 0xFFFF) as u16,
                        );
                        out.push(ExFatItem {
                            name,
                            deleted: !in_use,
                            is_dir,
                            first_cluster: first,
                            size: if is_dir { 0 } else { dlen },
                            dir_size: if is_dir { dlen } else { 0 },
                            no_fat_chain,
                            mtime,
                            ctime,
                        });
                    }
                }
                i = j;
                continue;
            }
        }
        i += 32;
    }
    out
}

fn scan_exfat(
    vol: &Volume,
    fs: &FsDetect,
    include_existing: bool,
    cancel: &AtomicBool,
    progress: &dyn Fn(ScanProgress),
) -> Result<ScanResult, String> {
    let bpb = parse_exfat_bpb(vol)?;
    let prefix = drive_prefix(&vol.path);
    let root_data = read_exfat_chain(vol, &bpb, bpb.root_cluster, false, 0, 64 * 1024 * 1024);
    let mut entries: Vec<MftEntry> = Vec::new();
    let mut queue: VecDeque<(Vec<u8>, String, u32)> = VecDeque::new();
    queue.push_back((root_data, prefix.clone(), 0));
    let mut scanned: u64 = 0;
    let mut rec_no: u64 = 0;
    let mut truncated = false;
    while let Some((data, dir_path, depth)) = queue.pop_front() {
        if cancel.load(Ordering::Relaxed) {
            return Err(CANCELLED.to_string());
        }
        if depth > 64 {
            continue;
        }
        for it in parse_exfat_dir(&data) {
            scanned += 1;
            let full = join_path(&dir_path, &it.name);
            if it.deleted {
                let runs = if !it.is_dir && it.size > 0 {
                    exfat_cluster_runs(vol, &bpb, it.first_cluster, it.size, it.no_fat_chain)
                } else {
                    Vec::new()
                };
                entries.push(mk_entry(
                    rec_no,
                    it.is_dir,
                    true,
                    it.name.clone(),
                    full.clone(),
                    it.size,
                    it.ctime,
                    it.mtime,
                    it.mtime,
                    runs,
                ));
                rec_no += 1;
                if it.is_dir && bpb.is_valid_cluster(it.first_cluster) {
                    let d = read_exfat_chain(
                        vol,
                        &bpb,
                        it.first_cluster,
                        it.no_fat_chain,
                        it.dir_size,
                        bpb.cluster_size,
                    );
                    if !d.is_empty() {
                        queue.push_back((d, join_path(&full, ""), depth + 1));
                    }
                }
            } else {
                if include_existing {
                    let runs = if !it.is_dir && it.size > 0 {
                        exfat_cluster_runs(vol, &bpb, it.first_cluster, it.size, it.no_fat_chain)
                    } else {
                        Vec::new()
                    };
                    entries.push(mk_entry(
                        rec_no,
                        it.is_dir,
                        false,
                        it.name.clone(),
                        full.clone(),
                        it.size,
                        it.ctime,
                        it.mtime,
                        it.mtime,
                        runs,
                    ));
                    rec_no += 1;
                }
                if it.is_dir && bpb.is_valid_cluster(it.first_cluster) && depth < 64 {
                    let d = read_exfat_chain(
                        vol,
                        &bpb,
                        it.first_cluster,
                        it.no_fat_chain,
                        it.dir_size,
                        64 * 1024 * 1024,
                    );
                    if !d.is_empty() {
                        queue.push_back((d, full.clone(), depth + 1));
                    }
                }
            }
            if entries.len() >= 500_000 {
                truncated = true;
                break;
            }
        }
        progress(ScanProgress {
            stage: "StageFsWalk",
            done: scanned,
            total: scanned,
            found: entries.len(),
        });
    }
    Ok(ScanResult {
        boot: synth_boot(fs),
        entries,
        total_records: scanned,
        scanned_records: scanned,
        volume_path: vol.path.clone(),
        raw_found: 0,
        raw_listed: 0,
        raw_in_use: 0,
        raw_truncated: false,
        raw_bad_chunks: 0,
        truncated,
    })
}

// ================================================================== Ext2/3/4

struct ExtSb {
    block_size: u64,
    blocks_count: u64,
    inodes_count: u64,
    blocks_per_group: u64,
    inodes_per_group: u64,
    inode_size: u64,
    desc_size: u64,
    gdt_offset: u64,
}

struct ExtInode {
    num: u32,
    mode: u16,
    size: u64,
    dtime: u32,
    mtime: u32,
    atime: u32,
    ctime: u32,
    links: u16,
    flags: u32,
    blocks_lo: u32,
    block: [u32; 15],
    block_bytes: [u8; 60],
}

impl ExtInode {
    fn ftype(&self) -> u16 {
        self.mode & 0xF000
    }
}

fn parse_ext_sb(vol: &Volume) -> Result<ExtSb, String> {
    let mut sb = vec![0u8; 2048];
    vol.read_exact_at(1024, &mut sb)?;
    if le16(&sb, 0x38) != Some(0xEF53) {
        return Err(crate::i18n::tr("ErrNotExt").to_string());
    }
    let inodes_count = le32(&sb, 0).unwrap_or(0) as u64;
    let lo = le32(&sb, 4).unwrap_or(0) as u64;
    let first_data_block = le32(&sb, 20).unwrap_or(0) as u64;
    let log = le32(&sb, 24).unwrap_or(0);
    let blocks_per_group = le32(&sb, 32).unwrap_or(0) as u64;
    let inodes_per_group = le32(&sb, 40).unwrap_or(0) as u64;
    let rev_level = le32(&sb, 76).unwrap_or(0);
    let inode_size = if rev_level == 0 {
        128u64
    } else {
        le16(&sb, 88).unwrap_or(128) as u64
    };
    let feature_incompat = le32(&sb, 96).unwrap_or(0);
    let desc_size_raw = le16(&sb, 254).unwrap_or(0) as u64;
    let desc_size = if feature_incompat & 0x80 != 0 {
        desc_size_raw.max(64)
    } else {
        32
    };
    let hi = le32(&sb, 0x150).unwrap_or(0) as u64;
    let blocks_count = lo | (hi << 32);
    if log > 6 || blocks_per_group == 0 || inodes_per_group == 0 {
        return Err(crate::i18n::tr("ErrExtSb").to_string());
    }
    let block_size = 1024u64 << log;
    let gdt_offset = (first_data_block + 1) * block_size;
    Ok(ExtSb {
        block_size,
        blocks_count,
        inodes_count,
        blocks_per_group,
        inodes_per_group,
        inode_size,
        desc_size,
        gdt_offset,
    })
}

fn parse_ext_inode(slice: &[u8], num: u32) -> Option<ExtInode> {
    if slice.len() < 128 {
        return None;
    }
    let mode = le16(slice, 0)?;
    let lo = le32(slice, 4)? as u64;
    let atime = le32(slice, 8)?;
    let ctime = le32(slice, 12)?;
    let mtime = le32(slice, 16)?;
    let dtime = le32(slice, 20)?;
    let links = le16(slice, 26).unwrap_or(0);
    let blocks_lo = le32(slice, 28)?;
    let flags = le32(slice, 32).unwrap_or(0);
    let mut block_bytes = [0u8; 60];
    block_bytes.copy_from_slice(&slice[0x28..0x28 + 60]);
    let mut block = [0u32; 15];
    for (i, b) in block.iter_mut().enumerate() {
        *b = le32(slice, 0x28 + i * 4)?;
    }
    let size_high = if slice.len() >= 0x70 {
        le32(slice, 0x6C).unwrap_or(0)
    } else {
        0
    };
    let ftype = mode & 0xF000;
    let size = if ftype == 0x8000 {
        lo | ((size_high as u64) << 32)
    } else {
        lo
    };
    Some(ExtInode {
        num,
        mode,
        size,
        dtime,
        mtime,
        atime,
        ctime,
        links,
        flags,
        blocks_lo,
        block,
        block_bytes,
    })
}

fn ext_inode_table_block(vol: &Volume, sb: &ExtSb, group: u64) -> Option<u64> {
    let off = sb.gdt_offset + group * sb.desc_size;
    let mut d = vec![0u8; sb.desc_size as usize];
    if vol.read_at(off, &mut d).map(|n| n == d.len()).unwrap_or(false) == false {
        return None;
    }
    let lo = le32(&d, 8)? as u64;
    let hi = if sb.desc_size >= 64 {
        le32(&d, 40).unwrap_or(0) as u64
    } else {
        0
    };
    Some(lo | (hi << 32))
}

fn ext_read_inode(vol: &Volume, sb: &ExtSb, ino: u32) -> Option<ExtInode> {
    if ino == 0 || ino as u64 > sb.inodes_count {
        return None;
    }
    let group = ((ino - 1) as u64) / sb.inodes_per_group;
    let index = ((ino - 1) as u64) % sb.inodes_per_group;
    let table = ext_inode_table_block(vol, sb, group)?;
    let off = table * sb.block_size + index * sb.inode_size;
    let mut buf = vec![0u8; sb.inode_size as usize];
    if vol.read_at(off, &mut buf).map(|n| n == buf.len()).unwrap_or(false) == false {
        return None;
    }
    parse_ext_inode(&buf, ino)
}

fn ext_push_block(runs: &mut Vec<DataRun>, block: u32) {
    if block == 0 {
        push_run(runs, None, 1);
    } else {
        push_run(runs, Some(block as u64), 1);
    }
}

#[allow(clippy::too_many_arguments)]
fn ext_walk_indirect(
    vol: &Volume,
    block_size: u64,
    block: u64,
    depth: u32,
    needed: u64,
    covered: &mut u64,
    runs: &mut Vec<DataRun>,
) {
    if *covered >= needed {
        return;
    }
    if depth == 0 {
        ext_push_block(runs, block as u32);
        *covered += 1;
        return;
    }
    let per = (block_size / 4).max(1);
    let mut buf = vec![0u8; block_size as usize];
    let ok = vol
        .read_at(block * block_size, &mut buf)
        .map(|n| n == buf.len())
        .unwrap_or(false);
    if !ok {
        let maxb = per.saturating_pow(depth);
        let take = (needed - *covered).min(maxb);
        push_run(runs, None, take);
        *covered += take;
        return;
    }
    for i in 0..per as usize {
        if *covered >= needed {
            break;
        }
        let p = u32::from_le_bytes([buf[i * 4], buf[i * 4 + 1], buf[i * 4 + 2], buf[i * 4 + 3]]);
        if p == 0 {
            let maxb = per.saturating_pow(depth - 1);
            let take = (needed - *covered).min(maxb);
            push_run(runs, None, take);
            *covered += take;
        } else {
            ext_walk_indirect(vol, block_size, p as u64, depth - 1, needed, covered, runs);
        }
    }
}

const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
const EXT4_EXT_MAGIC: u16 = 0xF30A;

fn ext4_walk_extents(
    vol: &Volume,
    block_size: u64,
    node: &[u8],
    needed: u64,
    covered: &mut u64,
    depth_guard: u32,
    runs: &mut Vec<DataRun>,
) {
    if depth_guard > 8 || node.len() < 12 || *covered >= needed {
        return;
    }
    let magic = le16(node, 0).unwrap_or(0);
    let entries = le16(node, 2).unwrap_or(0) as usize;
    let depth = le16(node, 6).unwrap_or(0);
    if magic != EXT4_EXT_MAGIC {
        return;
    }
    let avail = (node.len() - 12) / 12;
    let count = entries.min(avail);
    if depth == 0 {
        for i in 0..count {
            if *covered >= needed {
                break;
            }
            let off = 12 + i * 12;
            let ee_block = le32(node, off).unwrap_or(0) as u64;
            let ee_len_raw = le16(node, off + 4).unwrap_or(0);
            let unwritten = ee_len_raw > 32768;
            let ee_len = if unwritten {
                (ee_len_raw - 32768) as u64
            } else {
                ee_len_raw as u64
            };
            let ee_start_hi = le16(node, off + 6).unwrap_or(0) as u64;
            let ee_start_lo = le32(node, off + 8).unwrap_or(0) as u64;
            let phys = (ee_start_hi << 32) | ee_start_lo;
            if ee_block > *covered {
                let gap = (ee_block - *covered).min(needed - *covered);
                push_run(runs, None, gap);
                *covered += gap;
            }
            if *covered >= needed || ee_len == 0 {
                continue;
            }
            let take = ee_len.min(needed - *covered);
            if unwritten || phys == 0 {
                push_run(runs, None, take);
            } else {
                push_run(runs, Some(phys), take);
            }
            *covered += take;
        }
    } else {
        for i in 0..count {
            if *covered >= needed {
                break;
            }
            let off = 12 + i * 12;
            let ei_leaf_lo = le32(node, off + 4).unwrap_or(0) as u64;
            let ei_leaf_hi = le16(node, off + 8).unwrap_or(0) as u64;
            let child_blk = (ei_leaf_hi << 32) | ei_leaf_lo;
            if child_blk == 0 {
                continue;
            }
            let mut buf = vec![0u8; block_size as usize];
            if vol
                .read_at(child_blk * block_size, &mut buf)
                .map(|n| n == buf.len())
                .unwrap_or(false)
            {
                ext4_walk_extents(
                    vol,
                    block_size,
                    &buf,
                    needed,
                    covered,
                    depth_guard + 1,
                    runs,
                );
            }
        }
    }
}

fn ext_runs(vol: &Volume, block_size: u64, ino: &ExtInode, needed: u64) -> Vec<DataRun> {
    let mut runs: Vec<DataRun> = Vec::new();
    if needed == 0 {
        return runs;
    }
    if ino.flags & EXT4_EXTENTS_FL != 0 {
        let mut covered = 0u64;
        ext4_walk_extents(vol, block_size, &ino.block_bytes, needed, &mut covered, 0, &mut runs);
        return runs;
    }
    let mut covered = 0u64;
    for i in 0..12 {
        if covered >= needed {
            break;
        }
        ext_push_block(&mut runs, ino.block[i]);
        covered += 1;
    }
    if covered < needed {
        let ptr = ino.block[12];
        if ptr == 0 {
            let maxb = (block_size / 4).max(1);
            let take = (needed - covered).min(maxb);
            push_run(&mut runs, None, take);
            covered += take;
        } else {
            ext_walk_indirect(vol, block_size, ptr as u64, 1, needed, &mut covered, &mut runs);
        }
    }
    if covered < needed {
        let ptr = ino.block[13];
        if ptr == 0 {
            let per = (block_size / 4).max(1);
            let take = (needed - covered).min(per.saturating_mul(per));
            push_run(&mut runs, None, take);
            covered += take;
        } else {
            ext_walk_indirect(vol, block_size, ptr as u64, 2, needed, &mut covered, &mut runs);
        }
    }
    if covered < needed {
        let ptr = ino.block[14];
        if ptr == 0 {
            let per = (block_size / 4).max(1);
            let take = (needed - covered).min(per.saturating_mul(per).saturating_mul(per));
            push_run(&mut runs, None, take);
        } else {
            ext_walk_indirect(vol, block_size, ptr as u64, 3, needed, &mut covered, &mut runs);
        }
    }
    runs
}

fn parse_ext_dirents(block: &[u8], max_inodes: u64, out: &mut Vec<(u32, String, u8)>) {
    let mut pos = 0usize;
    while pos + 8 <= block.len() {
        let ino = le32(block, pos).unwrap_or(0);
        let rec_len = le16(block, pos + 4).unwrap_or(0) as usize;
        if rec_len < 8 || pos + rec_len > block.len() {
            break;
        }
        let name_len = block[pos + 6] as usize;
        let ftype = block[pos + 7];
        if ino != 0 && name_len > 0 && pos + 8 + name_len <= pos + rec_len {
            let name = String::from_utf8_lossy(&block[pos + 8..pos + 8 + name_len]).to_string();
            out.push((ino, name, ftype));
        }
        // Inspect slack space inside `rec_len` for deleted directory entries.
        let actual = if ino != 0 {
            ((8 + name_len + 3) & !3).max(8)
        } else {
            8
        };
        let entry_end = pos + rec_len;
        let mut s = pos + actual;
        while s + 8 <= entry_end {
            let sub_ino = le32(block, s).unwrap_or(0);
            let sub_rec_len = le16(block, s + 4).unwrap_or(0) as usize;
            let sub_name_len = block[s + 6] as usize;
            let sub_ftype = block[s + 7];
            if sub_ino > 0
                && (sub_ino as u64) <= max_inodes
                && sub_rec_len >= 8
                && s + sub_rec_len <= entry_end
                && sub_name_len > 0
                && sub_name_len <= 255
                && 8 + sub_name_len <= sub_rec_len
            {
                let raw_name = &block[s + 8..s + 8 + sub_name_len];
                if let Ok(name) = std::str::from_utf8(raw_name) {
                    if name != "."
                        && name != ".."
                        && !name.is_empty()
                        && name.chars().all(|c| !c.is_control() && c != '/' && c != '\0')
                    {
                        out.push((sub_ino, name.to_string(), sub_ftype));
                    }
                }
                s += ((8 + sub_name_len + 3) & !3).max(8);
            } else {
                s += 4;
            }
        }
        pos = entry_end;
    }
}

fn scan_ext(
    vol: &Volume,
    fs: &FsDetect,
    include_existing: bool,
    cancel: &AtomicBool,
    progress: &dyn Fn(ScanProgress),
) -> Result<ScanResult, String> {
    let sb = parse_ext_sb(vol)?;
    let bs = sb.block_size;
    let ngroups = if sb.blocks_per_group > 0 {
        (sb.blocks_count + sb.blocks_per_group - 1) / sb.blocks_per_group
    } else {
        0
    };
    // ---- pass 1: scan all inode tables for deleted (and optionally live) inodes
    let mut deleted: Vec<(ExtInode, bool)> = Vec::new();
    let mut inodes_scanned: u64 = 0;
    let inodes_per_chunk = ((1024 * 1024) / sb.inode_size.max(1)).max(1);
    for g in 0..ngroups {
        if cancel.load(Ordering::Relaxed) {
            return Err(CANCELLED.to_string());
        }
        let Some(table) = ext_inode_table_block(vol, &sb, g) else {
            continue;
        };
        let group_inodes = sb
            .inodes_per_group
            .min(sb.inodes_count.saturating_sub(g * sb.inodes_per_group));
        let table_off = table * bs;
        let mut idx = 0u64;
        while idx < group_inodes {
            if cancel.load(Ordering::Relaxed) {
                return Err(CANCELLED.to_string());
            }
            let n = inodes_per_chunk.min(group_inodes - idx);
            let bytes = (n * sb.inode_size) as usize;
            let mut buf = vec![0u8; bytes];
            let off = table_off + idx * sb.inode_size;
            if vol.read_at(off, &mut buf).map(|r| r == bytes).unwrap_or(false) == false {
                idx += n;
                inodes_scanned += n;
                continue;
            }
            for k in 0..n {
                let slice = &buf[(k * sb.inode_size as u64) as usize
                    ..((k + 1) * sb.inode_size as u64) as usize];
                let num = (g * sb.inodes_per_group + idx + k + 1) as u32;
                if let Some(ino) = parse_ext_inode(slice, num) {
                    let ft = ino.ftype();
                    if ino.dtime != 0 && (ft == 0x8000 || ft == 0x4000) && ino.mode != 0 {
                        deleted.push((ino, true));
                    } else if include_existing
                        && ino.dtime == 0
                        && ino.links > 0
                        && ino.num >= 11
                        && (ft == 0x8000 || ft == 0x4000)
                    {
                        deleted.push((ino, false));
                    }
                }
            }
            idx += n;
            inodes_scanned += n;
            progress(ScanProgress {
                stage: "StageFsWalk",
                done: inodes_scanned,
                total: sb.inodes_count,
                found: deleted.len(),
            });
        }
    }

    // ---- pass 2: walk active directories for names / paths
    let mut names: HashMap<u32, (String, String)> = HashMap::new();
    let mut visited_dirs: HashSet<u32> = HashSet::new();
    let mut truncated = false;
    let mut queue: VecDeque<(u32, String, u32)> = VecDeque::new();
    let prefix = drive_prefix(&vol.path);
    queue.push_back((2, prefix.clone(), 0));
    visited_dirs.insert(2);
    let mut dir_budget: u32 = 0;
    while let Some((dir_ino, dir_path, depth)) = queue.pop_front() {
        if cancel.load(Ordering::Relaxed) {
            return Err(CANCELLED.to_string());
        }
        dir_budget += 1;
        if dir_budget > 500_000 || depth > 64 {
            truncated = true;
            continue;
        }
        let Some(dino) = ext_read_inode(vol, &sb, dir_ino) else {
            continue;
        };
        if dino.ftype() != 0x4000 {
            continue;
        }
        let needed = ((dino.size + bs - 1) / bs).min(200_000);
        let runs = ext_runs(vol, bs, &dino, needed);
        let mut dir_entries: Vec<(u32, String, u8)> = Vec::new();
        let mut blocks_seen = 0u64;
        for r in &runs {
            if let Some(lcn) = r.lcn {
                for b in 0..r.clusters {
                    if blocks_seen >= needed {
                        break;
                    }
                    let mut block = vec![0u8; bs as usize];
                    let off = (lcn + b) * bs;
                    if vol.read_at(off, &mut block).map(|n| n == bs as usize).unwrap_or(false) {
                        parse_ext_dirents(&block, sb.inodes_count, &mut dir_entries);
                    }
                    blocks_seen += 1;
                }
            } else {
                blocks_seen += r.clusters;
            }
            if blocks_seen >= needed {
                break;
            }
        }
        for (ino, name, ftype) in dir_entries {
            if ino == 0 || name == "." || name == ".." {
                continue;
            }
            let full = join_path(&dir_path, &name);
            names.entry(ino).or_insert_with(|| (name.clone(), full.clone()));
            let is_dir = if ftype == 2 {
                true
            } else if ftype == 0 {
                ext_read_inode(vol, &sb, ino).map(|i| i.ftype() == 0x4000).unwrap_or(false)
            } else {
                false
            };
            if is_dir && !visited_dirs.contains(&ino) {
                visited_dirs.insert(ino);
                queue.push_back((ino, full, depth + 1));
            }
        }
    }

    // ---- build entries
    let mut entries: Vec<MftEntry> = Vec::new();
    for (ino, is_deleted) in &deleted {
        if entries.len() >= 500_000 {
            truncated = true;
            break;
        }
        let is_dir = ino.ftype() == 0x4000;
        let (name, full) = match names.get(&ino.num) {
            Some((n, p)) => (n.clone(), p.clone()),
            None => {
                let n = if *is_deleted {
                    format!("deleted_inode_{}.bin", ino.num)
                } else {
                    format!("inode_{}.bin", ino.num)
                };
                (n.clone(), join_path(&prefix, &n))
            }
        };
        let runs = if is_dir {
            Vec::new()
        } else {
            let needed = ((ino.size + bs - 1) / bs).max(0);
            ext_runs(vol, bs, ino, needed)
        };
        let mut e = mk_entry(
            ino.num as u64,
            is_dir,
            *is_deleted,
            name,
            full,
            if is_dir { 0 } else { ino.size },
            unix_to_filetime(ino.ctime),
            unix_to_filetime(ino.mtime),
            unix_to_filetime(ino.atime),
            runs,
        );
        e.allocated = ino.blocks_lo as u64 * 512;
        entries.push(e);
    }
    Ok(ScanResult {
        boot: synth_boot(fs),
        entries,
        total_records: inodes_scanned,
        scanned_records: inodes_scanned,
        volume_path: vol.path.clone(),
        raw_found: 0,
        raw_listed: 0,
        raw_in_use: 0,
        raw_truncated: false,
        raw_bad_chunks: 0,
        truncated,
    })
}

// ============================================ HFS/APFS/UFS/ReFS raw file search

fn scan_raw(
    vol: &Volume,
    fs: &FsDetect,
    cancel: &AtomicBool,
    progress: &dyn Fn(ScanProgress),
) -> Result<ScanResult, String> {
    let unit = fs.unit_size.max(512);
    let total_units = (fs.volume_size / unit).max(1);
    let runs = vec![(0u64, total_units)];
    let prefix = drive_prefix(&vol.path);
    let max_size = 512u64 * 1024 * 1024;
    let hits = carve::carve_runs(vol, unit, &runs, max_size, None, cancel, &|cp| {
        progress(ScanProgress {
            stage: "StageFsWalk",
            done: cp.done,
            total: cp.total.max(1),
            found: cp.found,
        });
    })?;
    let mut entries: Vec<MftEntry> = Vec::new();
    for (i, h) in hits.hits.iter().enumerate() {
        let full = join_path(&prefix, &h.name);
        entries.push(MftEntry {
            record_no: i as u64,
            seq: 0,
            is_dir: false,
            name: h.name.clone(),
            namespace: 0,
            parent_record: 0,
            parent_seq: 0,
            full_path: full,
            size: h.size,
            allocated: h.size,
            created: 0,
            modified: 0,
            accessed: 0,
            file_flags: 0,
            resident: false,
            resident_data: Vec::new(),
            runs: Vec::new(),
            start_vcn: 0,
            data_compressed: false,
            data_encrypted: false,
            deleted: true,
            compression_unit: 0,
            stream_name: String::new(),
            symlink_target: String::new(),
            clusters_free: None,
            byte_start: Some(h.start),
            byte_len: h.size,
        });
    }
    Ok(ScanResult {
        boot: synth_boot(fs),
        entries,
        total_records: total_units,
        scanned_records: total_units,
        volume_path: vol.path.clone(),
        raw_found: hits.total_found,
        raw_listed: hits.hits.len(),
        raw_in_use: hits.in_use,
        raw_truncated: hits.truncated,
        raw_bad_chunks: hits.bad_chunks,
        truncated: false,
    })
}

// ================================================================== dispatch

pub fn scan_other(
    vol: &Volume,
    fs: &FsDetect,
    include_existing: bool,
    cancel: &AtomicBool,
    progress: &dyn Fn(ScanProgress),
) -> Result<ScanResult, String> {
    progress(ScanProgress {
        stage: "StageFsAnalyze",
        done: 0,
        total: 0,
        found: 0,
    });
    match fs.kind {
        FsKind::Fat => {
            let mut sr = scan_fat(vol, fs, include_existing, cancel, progress)?;
            let st = scan::append_full_volume_raw(
                vol,
                fs.unit_size.max(512),
                fs.volume_size,
                &mut sr.entries,
                None,
                cancel,
                progress,
            )?;
            sr.raw_found = st.found;
            sr.raw_listed = st.listed;
            sr.raw_in_use = st.in_use;
            sr.raw_truncated = st.truncated;
            sr.raw_bad_chunks = st.bad_chunks;
            Ok(sr)
        }
        FsKind::ExFat => {
            let mut sr = scan_exfat(vol, fs, include_existing, cancel, progress)?;
            let st = scan::append_full_volume_raw(
                vol,
                fs.unit_size.max(512),
                fs.volume_size,
                &mut sr.entries,
                None,
                cancel,
                progress,
            )?;
            sr.raw_found = st.found;
            sr.raw_listed = st.listed;
            sr.raw_in_use = st.in_use;
            sr.raw_truncated = st.truncated;
            sr.raw_bad_chunks = st.bad_chunks;
            Ok(sr)
        }
        FsKind::Ext => {
            let mut sr = scan_ext(vol, fs, include_existing, cancel, progress)?;
            let st = scan::append_full_volume_raw(
                vol,
                fs.unit_size.max(512),
                fs.volume_size,
                &mut sr.entries,
                None,
                cancel,
                progress,
            )?;
            sr.raw_found = st.found;
            sr.raw_listed = st.listed;
            sr.raw_in_use = st.in_use;
            sr.raw_truncated = st.truncated;
            sr.raw_bad_chunks = st.bad_chunks;
            Ok(sr)
        }
        FsKind::Xfs => crate::fsadv::scan_xfs(vol, fs, include_existing, cancel, progress),
        FsKind::Hfs => match crate::fsadv::scan_hfs_plus(vol, fs, include_existing, cancel, progress) {
            Ok(sr) => Ok(sr),
            Err(ref e) if e == "FALLBACK_RAW" => scan_raw(vol, fs, cancel, progress),
            Err(e) => Err(e),
        },
        FsKind::Ufs => match crate::fsadv::scan_ufs(vol, fs, include_existing, cancel, progress) {
            Ok(sr) => Ok(sr),
            Err(ref e) if e == "FALLBACK_RAW" => scan_raw(vol, fs, cancel, progress),
            Err(e) => Err(e),
        },
        FsKind::Apfs | FsKind::Refs => {
            scan_raw(vol, fs, cancel, progress)
        }
        FsKind::BitLocker => Err(crate::i18n::tr("ErrBitLockerLocked").to_string()),
        FsKind::Ntfs => Err(crate::i18n::tr("ErrNtfsWrongEngine").to_string()),
    }
}
