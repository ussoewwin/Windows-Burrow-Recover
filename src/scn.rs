//! Binary scan persistence (`.scn` format, magic `BRSCN001`).
//! Saves and restores a complete `ScanResult` (volume path, `BootInfo`, stats,
//! and every `MftEntry` including data runs, resident data, ADS and symlinks)
//! so multi-hour full-volume scans never have to be repeated after restart.

use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

use crate::ntfs::{BootInfo, DataRun};
use crate::scan::{MftEntry, ScanResult};

const MAGIC: &[u8; 8] = b"BRSCN001";

fn w_u8(w: &mut impl Write, v: u8) -> std::io::Result<()> {
    w.write_all(&[v])
}
fn w_u16(w: &mut impl Write, v: u16) -> std::io::Result<()> {
    w.write_all(&v.to_le_bytes())
}
fn w_u32(w: &mut impl Write, v: u32) -> std::io::Result<()> {
    w.write_all(&v.to_le_bytes())
}
fn w_u64(w: &mut impl Write, v: u64) -> std::io::Result<()> {
    w.write_all(&v.to_le_bytes())
}
fn w_bool(w: &mut impl Write, v: bool) -> std::io::Result<()> {
    w_u8(w, if v { 1 } else { 0 })
}
fn w_str(w: &mut impl Write, s: &str) -> std::io::Result<()> {
    let b = s.as_bytes();
    w_u32(w, b.len() as u32)?;
    w.write_all(b)
}
fn w_bytes(w: &mut impl Write, b: &[u8]) -> std::io::Result<()> {
    w_u32(w, b.len() as u32)?;
    w.write_all(b)
}
fn w_opt_u64(w: &mut impl Write, v: Option<u64>) -> std::io::Result<()> {
    match v {
        Some(x) => {
            w_u8(w, 1)?;
            w_u64(w, x)
        }
        None => w_u8(w, 0),
    }
}
fn w_opt_bool(w: &mut impl Write, v: Option<bool>) -> std::io::Result<()> {
    match v {
        Some(true) => w_u8(w, 2),
        Some(false) => w_u8(w, 1),
        None => w_u8(w, 0),
    }
}

fn r_u8(r: &mut impl Read) -> std::io::Result<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b)?;
    Ok(b[0])
}
fn r_u16(r: &mut impl Read) -> std::io::Result<u16> {
    let mut b = [0u8; 2];
    r.read_exact(&mut b)?;
    Ok(u16::from_le_bytes(b))
}
fn r_u32(r: &mut impl Read) -> std::io::Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}
fn r_u64(r: &mut impl Read) -> std::io::Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}
fn r_bool(r: &mut impl Read) -> std::io::Result<bool> {
    Ok(r_u8(r)? != 0)
}
fn r_bytes(r: &mut impl Read, max: usize) -> std::io::Result<Vec<u8>> {
    let len = r_u32(r)? as usize;
    if len > max {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "field too large",
        ));
    }
    let mut b = vec![0u8; len];
    r.read_exact(&mut b)?;
    Ok(b)
}
fn r_str(r: &mut impl Read) -> std::io::Result<String> {
    let b = r_bytes(r, 1024 * 1024)?;
    String::from_utf8(b)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid utf8"))
}
fn r_opt_u64(r: &mut impl Read) -> std::io::Result<Option<u64>> {
    if r_u8(r)? != 0 {
        Ok(Some(r_u64(r)?))
    } else {
        Ok(None)
    }
}
fn r_opt_bool(r: &mut impl Read) -> std::io::Result<Option<bool>> {
    match r_u8(r)? {
        2 => Ok(Some(true)),
        1 => Ok(Some(false)),
        _ => Ok(None),
    }
}

pub fn save_scan(path: &Path, volume_path: &str, sr: &ScanResult) -> Result<(), String> {
    let f = File::create(path).map_err(|e| {
        crate::i18n::trf(
            "ErrWrite",
            &[crate::i18n::Arg::from(format!("{}: {}", path.display(), e))],
        )
    })?;
    let mut w = BufWriter::new(f);
    let write_all = (|| -> std::io::Result<()> {
        w.write_all(MAGIC)?;
        w_str(&mut w, volume_path)?;
        w_str(&mut w, &sr.volume_path)?;
        // BootInfo
        let b = &sr.boot;
        w_u32(&mut w, b.bytes_per_sector)?;
        w_u32(&mut w, b.sectors_per_cluster)?;
        w_u64(&mut w, b.cluster_size)?;
        w_u64(&mut w, b.total_sectors)?;
        w_u64(&mut w, b.mft_lcn)?;
        w_u32(&mut w, b.mft_record_size)?;
        w_u32(&mut w, b.index_record_size)?;
        w_u64(&mut w, b.serial)?;
        w_u64(&mut w, b.volume_size)?;
        w_u64(&mut w, b.total_clusters)?;
        // Stats
        w_u64(&mut w, sr.total_records)?;
        w_u64(&mut w, sr.scanned_records)?;
        w_u64(&mut w, sr.raw_found as u64)?;
        w_u64(&mut w, sr.raw_listed as u64)?;
        w_u64(&mut w, sr.raw_in_use as u64)?;
        w_bool(&mut w, sr.raw_truncated)?;
        w_u64(&mut w, sr.raw_bad_chunks)?;
        w_bool(&mut w, sr.truncated)?;
        // Entries
        w_u64(&mut w, sr.entries.len() as u64)?;
        for e in &sr.entries {
            w_u64(&mut w, e.record_no)?;
            w_u16(&mut w, e.seq)?;
            w_bool(&mut w, e.is_dir)?;
            w_str(&mut w, &e.name)?;
            w_u8(&mut w, e.namespace)?;
            w_u64(&mut w, e.parent_record)?;
            w_u16(&mut w, e.parent_seq)?;
            w_str(&mut w, &e.full_path)?;
            w_u64(&mut w, e.size)?;
            w_u64(&mut w, e.allocated)?;
            w_u64(&mut w, e.created)?;
            w_u64(&mut w, e.modified)?;
            w_u64(&mut w, e.accessed)?;
            w_u32(&mut w, e.file_flags)?;
            w_bool(&mut w, e.resident)?;
            w_bytes(&mut w, &e.resident_data)?;
            w_u32(&mut w, e.runs.len() as u32)?;
            for r in &e.runs {
                w_opt_u64(&mut w, r.lcn)?;
                w_u64(&mut w, r.clusters)?;
            }
            w_u64(&mut w, e.start_vcn)?;
            w_bool(&mut w, e.data_compressed)?;
            w_bool(&mut w, e.data_encrypted)?;
            w_bool(&mut w, e.deleted)?;
            w_u8(&mut w, e.compression_unit)?;
            w_str(&mut w, &e.stream_name)?;
            w_str(&mut w, &e.symlink_target)?;
            w_opt_bool(&mut w, e.clusters_free)?;
            w_opt_u64(&mut w, e.byte_start)?;
            w_u64(&mut w, e.byte_len)?;
        }
        w.flush()
    })();
    write_all.map_err(|e| crate::i18n::trf("ErrWrite", &[crate::i18n::Arg::from(e.to_string())]))
}

pub fn load_scan(path: &Path) -> Result<(String, ScanResult), String> {
    let f = File::open(path).map_err(|e| {
        crate::i18n::trf(
            "ErrOpenFile",
            &[
                crate::i18n::Arg::from(path.display().to_string()),
                crate::i18n::Arg::from(e.to_string()),
            ],
        )
    })?;
    let mut r = BufReader::new(f);
    let read_all = (|| -> std::io::Result<(String, ScanResult)> {
        let mut magic = [0u8; 8];
        r.read_exact(&mut magic)?;
        if &magic != MAGIC {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid scn magic",
            ));
        }
        let req_path = r_str(&mut r)?;
        let vol_path = r_str(&mut r)?;
        let boot = BootInfo {
            bytes_per_sector: r_u32(&mut r)?,
            sectors_per_cluster: r_u32(&mut r)?,
            cluster_size: r_u64(&mut r)?,
            total_sectors: r_u64(&mut r)?,
            mft_lcn: r_u64(&mut r)?,
            mft_record_size: r_u32(&mut r)?,
            index_record_size: r_u32(&mut r)?,
            serial: r_u64(&mut r)?,
            volume_size: r_u64(&mut r)?,
            total_clusters: r_u64(&mut r)?,
        };
        let total_records = r_u64(&mut r)?;
        let scanned_records = r_u64(&mut r)?;
        let raw_found = r_u64(&mut r)? as usize;
        let raw_listed = r_u64(&mut r)? as usize;
        let raw_in_use = r_u64(&mut r)? as usize;
        let raw_truncated = r_bool(&mut r)?;
        let raw_bad_chunks = r_u64(&mut r)?;
        let truncated = r_bool(&mut r)?;
        let n_entries = r_u64(&mut r)? as usize;
        if n_entries > 10_000_000 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "too many entries",
            ));
        }
        let mut entries = Vec::with_capacity(n_entries);
        for _ in 0..n_entries {
            let record_no = r_u64(&mut r)?;
            let seq = r_u16(&mut r)?;
            let is_dir = r_bool(&mut r)?;
            let name = r_str(&mut r)?;
            let namespace = r_u8(&mut r)?;
            let parent_record = r_u64(&mut r)?;
            let parent_seq = r_u16(&mut r)?;
            let full_path = r_str(&mut r)?;
            let size = r_u64(&mut r)?;
            let allocated = r_u64(&mut r)?;
            let created = r_u64(&mut r)?;
            let modified = r_u64(&mut r)?;
            let accessed = r_u64(&mut r)?;
            let file_flags = r_u32(&mut r)?;
            let resident = r_bool(&mut r)?;
            let resident_data = r_bytes(&mut r, 16 * 1024 * 1024)?;
            let n_runs = r_u32(&mut r)? as usize;
            let mut runs = Vec::with_capacity(n_runs.min(1_000_000));
            for _ in 0..n_runs {
                runs.push(DataRun {
                    lcn: r_opt_u64(&mut r)?,
                    clusters: r_u64(&mut r)?,
                });
            }
            let start_vcn = r_u64(&mut r)?;
            let data_compressed = r_bool(&mut r)?;
            let data_encrypted = r_bool(&mut r)?;
            let deleted = r_bool(&mut r)?;
            let compression_unit = r_u8(&mut r)?;
            let stream_name = r_str(&mut r)?;
            let symlink_target = r_str(&mut r)?;
            let clusters_free = r_opt_bool(&mut r)?;
            let byte_start = r_opt_u64(&mut r)?;
            let byte_len = r_u64(&mut r)?;
            entries.push(MftEntry {
                record_no,
                seq,
                is_dir,
                name,
                namespace,
                parent_record,
                parent_seq,
                full_path,
                size,
                allocated,
                created,
                modified,
                accessed,
                file_flags,
                resident,
                resident_data,
                runs,
                start_vcn,
                data_compressed,
                data_encrypted,
                deleted,
                compression_unit,
                stream_name,
                symlink_target,
                clusters_free,
                byte_start,
                byte_len,
            });
        }
        Ok((
            req_path,
            ScanResult {
                boot,
                entries,
                total_records,
                scanned_records,
                volume_path: vol_path,
                raw_found,
                raw_listed,
                raw_in_use,
                raw_truncated,
                raw_bad_chunks,
                truncated,
            },
        ))
    })();
    read_all.map_err(|e| crate::i18n::trf("ErrRead", &[crate::i18n::Arg::from(e.to_string())]))
}
