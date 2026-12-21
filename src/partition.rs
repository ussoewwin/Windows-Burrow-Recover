//! Lost-partition scan: looks for partition tables (MBR / GPT) and for
//! filesystem boot sectors / superblocks (NTFS, FAT, exFAT, ReFS, Ext,
//! HFS/HFS+, APFS, ISO9660) in a raw object (disk, volume or image).
//!
//! Results are candidate partitions with their byte offset and size; the UI
//! can then target a candidate with the `path@offset+size` range syntax.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use memchr::memchr_iter;

use crate::volume::Volume;

#[derive(Clone, Debug)]
pub struct PartitionHit {
    /// Byte offset of the partition (filesystem start).
    pub offset: u64,
    /// Size in bytes (0 = unknown).
    pub size: u64,
    /// Filesystem name or partition type.
    pub kind: String,
    /// Where it was found: "MBR", "GPT" or "署名".
    pub source: String,
    /// Extra info (cluster size, GPT name, MBR type...).
    pub note: String,
}

pub struct PartitionProgress {
    pub done: u64,
    pub total: u64,
    pub found: usize,
}

pub struct PartitionScan {
    pub hits: Vec<PartitionHit>,
    pub total: u64,
    pub elapsed_s: f64,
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
fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn mbr_type_name(t: u8) -> String {
    match t {
        0x07 => "NTFS/exFAT".to_string(),
        0x0B | 0x0C | 0x0E => "FAT".to_string(),
        0x83 => "Linux".to_string(),
        0xAF => "HFS/APFS".to_string(),
        0xEE => "GPT".to_string(),
        0x82 => "Swap".to_string(),
        _ => format!("type 0x{:02X}", t),
    }
}

/// Validate a boot sector candidate at `rel` inside `buf` and push a hit.
fn check_candidates(buf: &[u8], abs_start: u64, hits: &mut Vec<PartitionHit>, total: u64) {
    let n = buf.len();
    let mut consider = |fs_start_abs: u64, fs_start_rel: usize, kind: &str, size: u64, note: String| {
        if fs_start_rel >= n || fs_start_abs >= total {
            return;
        }
        hits.push(PartitionHit {
            offset: fs_start_abs,
            size,
            kind: kind.to_string(),
            source: "SIG".to_string(),
            note,
        });
    };

    // NTFS: OEM "NTFS    " at offset 3 of the boot sector.
    for p in memchr_iter(b'N', buf) {
        if p >= 3 && p + 8 <= n && &buf[p..p + 8] == b"NTFS    " {
            let rel = p - 3;
            if rel + 512 <= n && buf[rel + 510] == 0x55 && buf[rel + 511] == 0xAA {
                if let Ok(boot) = crate::ntfs::parse_boot(&buf[rel..rel + 512]) {
                    consider(abs_start + rel as u64, rel, "NTFS", boot.volume_size, format!("cluster {} B", boot.cluster_size));
                }
            }
        }
        if p + 4 <= n && &buf[p..p + 4] == b"NXSB" && p >= 32 {
            let rel = p - 32;
            if rel + 48 <= n {
                let bs = le32(buf, rel + 36) as u64;
                let bc = le64(buf, rel + 40);
                if bs >= 4096 && bs.is_power_of_two() && bc > 0 {
                    consider(abs_start + rel as u64, rel, "APFS", bs.saturating_mul(bc), format!("block {} B", bs));
                }
            }
        }
    }

    // exFAT: "EXFAT   " at offset 3.
    for p in memchr_iter(b'E', buf) {
        if p >= 3 && p + 8 <= n && &buf[p..p + 8] == b"EXFAT   " {
            let rel = p - 3;
            if rel + 512 <= n && buf[rel + 510] == 0x55 && buf[rel + 511] == 0xAA {
                let bps_shift = buf[rel + 108];
                let spc_shift = buf[rel + 109];
                if (9..=12).contains(&bps_shift) && spc_shift <= 25 {
                    let bps = 1u64 << bps_shift;
                    let vol_len = le64(buf, rel + 72);
                    let size = vol_len.saturating_mul(bps);
                    consider(abs_start + rel as u64, rel, "exFAT", size, format!("cluster {} B", bps << spc_shift));
                }
            }
        }
    }

    // FAT: "FAT32   " at 0x52, "FAT16   "/"FAT12   " at 0x36.
    for p in memchr_iter(b'F', buf) {
        if p + 8 <= n {
            let (tag, rel) = if &buf[p..p + 8] == b"FAT32   " && p >= 0x52 {
                (Some("FAT32"), p - 0x52)
            } else if p >= 0x36 && (&buf[p..p + 8] == b"FAT16   " || &buf[p..p + 8] == b"FAT12   ") {
                (Some(if &buf[p..p + 8] == b"FAT16   " { "FAT16" } else { "FAT12" }), p - 0x36)
            } else {
                (None, 0)
            };
            if let Some(kind) = tag {
                if rel + 512 <= n && buf[rel + 510] == 0x55 && buf[rel + 511] == 0xAA {
                    let bps = le16(buf, rel + 11) as u64;
                    let spc = buf[rel + 13] as u64;
                    if (512..=4096).contains(&bps) && bps.is_power_of_two() && spc.is_power_of_two() && spc > 0 {
                        let tot16 = le16(buf, rel + 19) as u64;
                        let tot32 = le32(buf, rel + 32) as u64;
                        let tot = if tot16 == 0 { tot32 } else { tot16 };
                        if tot > 0 {
                            consider(abs_start + rel as u64, rel, kind, tot.saturating_mul(bps), format!("cluster {} B", bps * spc));
                        }
                    }
                }
            }
        }
    }

    // ReFS: OEM "ReFS    " at offset 3.
    for p in memchr_iter(b'R', buf) {
        if p >= 3 && p + 8 <= n && &buf[p..p + 8] == b"ReFS    " {
            let rel = p - 3;
            if rel + 512 <= n && buf[rel + 510] == 0x55 && buf[rel + 511] == 0xAA {
                consider(abs_start + rel as u64, rel, "ReFS", 0, String::new());
            }
        }
    }

    // HFS+ / HFSX: volume header at offset 1024 from the filesystem start.
    for p in memchr_iter(b'H', buf) {
        if p >= 1024 && p + 48 <= n {
            let rel = p - 1024;
            let sig = &buf[p..p + 2];
            if sig == b"H+" || sig == b"HX" {
                let ver = u16::from_be_bytes([buf[p + 2], buf[p + 3]]);
                let bs = be32(buf, rel + 1024 + 40) as u64;
                let tb = be32(buf, rel + 1024 + 44) as u64;
                if (ver == 4 || ver == 5) && bs >= 512 && bs.is_power_of_two() && tb > 0 {
                    consider(abs_start + rel as u64, rel, "HFS+", bs.saturating_mul(tb), format!("block {} B", bs));
                }
            }
        }
    }
    // HFS (classic): "BD" at offset 1024. The MDB fields at +18/+21 mean the
    // check needs 22 bytes beyond the signature, not just 2 (otherwise the
    // last bytes of a chunk would panic on indexing).
    for p in memchr_iter(b'B', buf) {
        if p >= 1024 && p + 22 <= n && &buf[p..p + 2] == b"BD" {
            let rel = p - 1024;
            let bs = u16::from_be_bytes([buf[rel + 1024 + 20], buf[rel + 1024 + 21]]) as u64;
            let tb = u16::from_be_bytes([buf[rel + 1024 + 18], buf[rel + 1024 + 19]]) as u64;
            if bs >= 512 && bs.is_power_of_two() && tb > 0 {
                consider(abs_start + rel as u64, rel, "HFS", bs.saturating_mul(tb), String::new());
            }
        }
    }

    // ISO9660: "CD001" at primary volume descriptor (sector 16, offset 0x8001).
    for p in memchr_iter(b'C', buf) {
        if p >= 0x8001 && p + 5 <= n && &buf[p..p + 5] == b"CD001" {
            let rel = p - 0x8001;
            consider(abs_start + rel as u64, rel, "ISO9660", 0, String::new());
        }
    }

    // Ext2/3/4: superblock at fs_start+1024, magic 0xEF53 at superblock+0x38.
    for p in memchr_iter(0x53, buf) {
        if p + 1 < n && buf[p + 1] == 0xEF && p >= 0x438 {
            let rel = p - 0x438; // fs start
            if (abs_start + rel as u64) % 512 == 0 && rel + 1024 + 0x38 + 2 <= n {
                let sb = rel + 1024;
                let inodes = le32(buf, sb);
                let blocks = le32(buf, sb + 4) as u64;
                let log_bs = le32(buf, sb + 24);
                let blocks_per_group = le32(buf, sb + 32);
                let inodes_per_group = le32(buf, sb + 40);
                if inodes > 0 && blocks > 0 && log_bs <= 6 && blocks_per_group > 0 && inodes_per_group > 0 {
                    let bs = 1024u64 << log_bs;
                    consider(abs_start + rel as u64, rel, "Ext", blocks.saturating_mul(bs), format!("block {} B", bs));
                }
            }
        }
    }

    // XFS: magic "XFSB" at offset 0 of the AG 0 superblock.
    for p in memchr_iter(b'X', buf) {
        if p + 16 <= n && &buf[p..p + 4] == b"XFSB" && (abs_start + p as u64) % 512 == 0 {
            let bs = be32(buf, p + 4) as u64;
            let dblocks = u64::from_be_bytes([
                buf[p + 8], buf[p + 9], buf[p + 10], buf[p + 11],
                buf[p + 12], buf[p + 13], buf[p + 14], buf[p + 15],
            ]);
            if (512..=65536).contains(&bs) && bs.is_power_of_two() && dblocks > 0 {
                consider(abs_start + p as u64, p, "XFS", dblocks.saturating_mul(bs), format!("block {} B", bs));
            }
        }
    }

    // BitLocker: "-FVE-FS-" at boot sector offset 3.
    for p in memchr_iter(b'-', buf) {
        if p >= 3 && p + 8 <= n && &buf[p..p + 8] == b"-FVE-FS-" {
            let rel = p - 3;
            if (abs_start + rel as u64) % 512 == 0 && rel + 512 <= n && buf[rel + 510] == 0x55 && buf[rel + 511] == 0xAA {
                consider(abs_start + rel as u64, rel, "BitLocker", 0, "encrypted".to_string());
            }
        }
    }
}

fn fixup_hits(hits: &mut Vec<PartitionHit>) {
    hits.sort_by_key(|h| h.offset);
    hits.dedup_by(|a, b| a.offset == b.offset && a.source == b.source);
}

fn parse_gpt(
    vol: &Volume,
    hdr_off: u64,
    sector_size: u64,
    hits: &mut Vec<PartitionHit>,
) -> bool {
    let mut hdr = vec![0u8; 512];
    let ok = vol
        .read_at(hdr_off, &mut hdr)
        .map(|n| n >= 92 && &hdr[0..8] == b"EFI PART")
        .unwrap_or(false);
    if !ok {
        return false;
    }
    let part_lba = le64(&hdr, 72);
    let num = le32(&hdr, 80) as u64;
    let esz = le32(&hdr, 84) as usize;
    if !(128..=4096).contains(&esz) || num == 0 || num > 4096 {
        return false;
    }
    let mut ents = vec![0u8; esz * num as usize];
    if !vol
        .read_at(part_lba.saturating_mul(sector_size), &mut ents)
        .map(|n| n == ents.len())
        .unwrap_or(false)
    {
        return false;
    }
    let mut found = false;
    for i in 0..num as usize {
        let e = &ents[i * esz..i * esz + esz];
        if e[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let first = le64(e, 32);
        let last = le64(e, 40);
        if last < first {
            continue;
        }
        let name_bytes = &e[56..128];
        let mut u16s: Vec<u16> = Vec::new();
        for ch in name_bytes.chunks_exact(2) {
            let v = u16::from_le_bytes([ch[0], ch[1]]);
            if v == 0 {
                break;
            }
            u16s.push(v);
        }
        let name = String::from_utf16_lossy(&u16s);
        hits.push(PartitionHit {
            offset: first.saturating_mul(sector_size),
            size: (last - first + 1).saturating_mul(sector_size),
            kind: "GPT".to_string(),
            source: "GPT".to_string(),
            note: format!("entry {}: {}", i + 1, name),
        });
        found = true;
    }
    found
}

fn walk_ebr(vol: &Volume, ext_base_lba: u64, hits: &mut Vec<PartitionHit>) {
    let mut seen = std::collections::HashSet::new();
    let mut cur_lba = ext_base_lba;
    let mut idx = 0usize;
    while idx < 128 && seen.insert(cur_lba) {
        let mut ebr = vec![0u8; 512];
        let ok = vol
            .read_at(cur_lba.saturating_mul(512), &mut ebr)
            .map(|n| n == 512)
            .unwrap_or(false);
        if !ok || ebr[510] != 0x55 || ebr[511] != 0xAA {
            break;
        }
        // Entry 0: logical partition (relative to current EBR).
        let e0 = &ebr[446..462];
        let t0 = e0[4];
        let rel0 = le32(e0, 8) as u64;
        let sec0 = le32(e0, 12) as u64;
        if t0 != 0 && sec0 > 0 {
            idx += 1;
            hits.push(PartitionHit {
                offset: cur_lba.saturating_add(rel0).saturating_mul(512),
                size: sec0.saturating_mul(512),
                kind: mbr_type_name(t0),
                source: "MBR".to_string(),
                note: format!("logical {}: type 0x{:02X}", idx, t0),
            });
        }
        // Entry 1: link to next EBR (relative to extended partition start).
        let e1 = &ebr[462..478];
        let t1 = e1[4];
        let rel1 = le32(e1, 8) as u64;
        if (t1 == 0x05 || t1 == 0x0F) && rel1 > 0 {
            cur_lba = ext_base_lba.saturating_add(rel1);
        } else {
            break;
        }
    }
}

/// Scan `volume_path` (disk, volume, image or a range path) for partitions.
pub fn scan_partitions(
    volume_path: &str,
    cancel: &AtomicBool,
    progress: &dyn Fn(PartitionProgress),
) -> Result<PartitionScan, String> {
    let t0 = Instant::now();
    let vol = Volume::open(volume_path)?;
    let mut total = vol.total_length().unwrap_or(0);
    if total == 0 {
        if let Ok(fs) = crate::fsdetect::detect(&vol) {
            total = fs.volume_size;
        }
    }
    if total == 0 {
        return Err(crate::i18n::tr("ErrPartSize").to_string());
    }

    let mut hits: Vec<PartitionHit> = Vec::new();

    // ---- 1) MBR partition table (LBA 0, entries at 446) + EBR chain
    let mut sec0 = vec![0u8; 512];
    if vol.read_at(0, &mut sec0).map(|n| n == 512).unwrap_or(false) {
        if sec0[510] == 0x55 && sec0[511] == 0xAA {
            for i in 0..4 {
                let e = &sec0[446 + i * 16..446 + (i + 1) * 16];
                let ptype = e[4];
                let lba = le32(e, 8) as u64;
                let sectors = le32(e, 12) as u64;
                if ptype != 0 && sectors > 0 {
                    hits.push(PartitionHit {
                        offset: lba.saturating_mul(512),
                        size: sectors.saturating_mul(512),
                        kind: mbr_type_name(ptype),
                        source: "MBR".to_string(),
                        note: format!("entry {}: type 0x{:02X}", i + 1, ptype),
                    });
                    if ptype == 0x05 || ptype == 0x0F {
                        walk_ebr(&vol, lba, &mut hits);
                    }
                }
            }
        }
    }

    // ---- 2) GPT header (512 B primary, 4096 B primary, backup GPT fallback)
    let mut got_gpt = parse_gpt(&vol, 512, 512, &mut hits);
    if !got_gpt && total >= 8192 {
        got_gpt = parse_gpt(&vol, 4096, 4096, &mut hits);
    }
    if !got_gpt && total >= 512 {
        got_gpt = parse_gpt(&vol, total - 512, 512, &mut hits);
    }
    if !got_gpt && total >= 4096 {
        let _ = parse_gpt(&vol, total - 4096, 4096, &mut hits);
    }

    // ---- 3) signature scan over the whole object (with overlap for boundaries)
    let chunk = 8 * 1024 * 1024usize;
    let overlap = 64 * 1024usize;
    let mut pos = 0u64;
    let mut buf = vec![0u8; chunk + overlap];
    while pos < total {
        if cancel.load(Ordering::Relaxed) {
            return Err(crate::scan::CANCELLED.to_string());
        }
        let step = (chunk as u64).min(total - pos) as usize;
        let want = (step + overlap).min((total - pos) as usize);
        let got = vol.read_at(pos, &mut buf[..want]).unwrap_or(0);
        if got > 0 {
            check_candidates(&buf[..got], pos, &mut hits, total);
        }
        pos += step as u64;
        progress(PartitionProgress { done: pos.min(total), total, found: hits.len() });
    }
    fixup_hits(&mut hits);
    progress(PartitionProgress { done: total, total, found: hits.len() });
    Ok(PartitionScan {
        hits,
        total,
        elapsed_s: t0.elapsed().as_secs_f64(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_finds_gpt_partitions() {
        let dir = std::env::temp_dir().join(format!("wdr_gpt_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let img_path = dir.join("gpt.img");
        let mut img = vec![0u8; 2048 * 512];
        img[510] = 0x55;
        img[511] = 0xAA; // protective MBR signature
        let hdr = &mut img[512..512 + 92];
        hdr[0..8].copy_from_slice(b"EFI PART");
        hdr[72..80].copy_from_slice(&2u64.to_le_bytes()); // partition entry LBA
        hdr[80..84].copy_from_slice(&1u32.to_le_bytes()); // entry count
        hdr[84..88].copy_from_slice(&128u32.to_le_bytes()); // entry size
        let e = &mut img[2 * 512..2 * 512 + 128];
        e[0] = 0x11;
        e[15] = 0x22; // non-zero type GUID
        e[32..40].copy_from_slice(&34u64.to_le_bytes()); // first LBA
        e[40..48].copy_from_slice(&100u64.to_le_bytes()); // last LBA
        let mut name: Vec<u8> = Vec::new();
        for c in "Test".encode_utf16() {
            name.extend_from_slice(&c.to_le_bytes());
        }
        e[56..56 + name.len()].copy_from_slice(&name);
        std::fs::write(&img_path, &img).unwrap();

        let cancel = AtomicBool::new(false);
        let scan = scan_partitions(img_path.to_str().unwrap(), &cancel, &|_| {}).unwrap();
        let gpt = scan
            .hits
            .iter()
            .find(|h| h.source == "GPT")
            .expect("GPT entry must be detected");
        assert_eq!(gpt.offset, 34 * 512);
        assert_eq!(gpt.size, (100 - 34 + 1) * 512);
        assert!(gpt.note.contains("Test"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hfs_signature_at_chunk_end_does_not_panic() {
        // "BD" in the last two bytes of a buffer: the HFS classic check reads
        // MDB fields at signature+18..+22, which must be bounds-checked.
        let mut buf = vec![0u8; 4096];
        let p = buf.len() - 2;
        buf[p] = b'B';
        buf[p + 1] = b'D';
        check_candidates(&buf, 0, &mut Vec::new(), buf.len() as u64);
    }
}
