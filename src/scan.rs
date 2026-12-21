//! NTFS $MFT scan: enumerate deleted files and their data locations.
//!
//! The scanner does NOT skip a deleted entry because its clusters are marked
//! free in $Bitmap (as they always are after deletion) — on an SSD the read is
//! attempted unconditionally, which is what makes recovery possible while the
//! controller still returns the old data despite TRIM.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::ntfs::{
    self, apply_fixups, iter_attributes, parse_attribute_list, parse_file_name,
    parse_record_header, parse_reparse_point, parse_runlist, parse_standard_info, AttrRef,
    BootInfo, DataRun, FileNameAttr, StandardInfo, ATTR_ATTRIBUTE_LIST, ATTR_DATA,
    ATTR_FILE_NAME, ATTR_REPARSE_POINT, ATTR_STANDARD_INFORMATION,
};
use crate::volume::{drive_prefix, Volume};

pub const CANCELLED: &str = "__CANCELLED__";

#[derive(Clone, Debug)]
pub struct MftEntry {
    pub record_no: u64,
    pub seq: u16,
    pub is_dir: bool,
    pub name: String,
    pub namespace: u8,
    pub parent_record: u64,
    pub parent_seq: u16,
    pub full_path: String,
    pub size: u64,
    pub allocated: u64,
    pub created: u64,
    pub modified: u64,
    pub accessed: u64,
    pub file_flags: u32,
    pub resident: bool,
    pub resident_data: Vec<u8>,
    pub runs: Vec<DataRun>,
    /// Starting VCN of the $DATA attribute found in the base record.
    pub start_vcn: u64,
    pub data_compressed: bool,
    pub data_encrypted: bool,
    /// True for deleted entries (false for live/existing entries included via `include_existing`).
    pub deleted: bool,
    /// NTFS compression unit shift (typically 4 -> 16 clusters).
    pub compression_unit: u8,
    /// Non-empty for NTFS Alternate Data Streams (e.g. `Zone.Identifier`).
    pub stream_name: String,
    /// Target path if this entry is a symlink / junction (`$REPARSE_POINT`).
    pub symlink_target: String,
    /// From $Bitmap: Some(true) = every cluster of the file is currently free,
    /// Some(false) = at least one cluster is allocated again (reused), None = unknown.
    pub clusters_free: Option<bool>,
    /// Raw byte range for entries produced by raw file search (non-NTFS volumes).
    pub byte_start: Option<u64>,
    pub byte_len: u64,
}

#[derive(Clone, Debug)]
pub struct ScanOptions {
    pub check_bitmap: bool,
    pub include_existing: bool,
    pub include_ads: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions {
            check_bitmap: true,
            include_existing: false,
            include_ads: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct ScanProgress {
    pub stage: &'static str,
    pub done: u64,
    pub total: u64,
    pub found: usize,
}

#[derive(Clone, Debug)]
pub struct ScanResult {
    pub boot: BootInfo,
    pub entries: Vec<MftEntry>,
    pub total_records: u64,
    pub scanned_records: u64,
    pub volume_path: String,
    /// Full-volume raw pass: validated hits found (before the cap).
    pub raw_found: usize,
    /// Full-volume raw pass: hits added to `entries`.
    pub raw_listed: usize,
    /// Full-volume raw pass: hits whose start cluster is in use ($Bitmap).
    pub raw_in_use: usize,
    /// Full-volume raw pass: the hit cap was reached (see `raw_found`).
    pub raw_truncated: bool,
    /// Full-volume raw pass: unreadable sub-chunks skipped during scan.
    pub raw_bad_chunks: u64,
    /// Filesystem metadata pass: the entry cap was reached.
    pub truncated: bool,
}

/// Statistics of one full-volume raw (Known File Types) pass.
#[derive(Clone, Copy, Debug, Default)]
pub struct RawScanStats {
    pub found: usize,
    pub listed: usize,
    pub in_use: usize,
    pub truncated: bool,
    pub bad_chunks: u64,
}

#[derive(Clone, Debug)]
struct DirNode {
    name: String,
    parent: u64,
}

#[derive(Clone, Debug)]
struct DataSegment {
    start_vcn: u64,
    runs: Vec<DataRun>,
    real_size: u64,
    allocated_size: u64,
}

struct ParsedRecord {
    dir: Option<DirNode>,
    entry: Option<MftEntry>,
    extra: Vec<MftEntry>,
    /// (base record number, $DATA segment) when this is an extension record.
    ext: Vec<(u64, DataSegment)>,
}

/// Open a volume (raw device or image file), read the boot sector and
/// configure the volume alignment / size accordingly.
#[allow(dead_code)]
pub fn open_and_boot(path: &str) -> Result<(Volume, BootInfo), String> {
    let mut vol = Volume::open(path)?;
    let mut buf = vec![0u8; 4096];
    let n = vol
        .read_at(0, &mut buf)
        .map_err(|e| crate::i18n::trf("ErrBootRead", &[crate::i18n::Arg::from(e.to_string())]))?;
    if n < 512 {
        return Err(crate::i18n::tr("ErrBootShort").to_string());
    }
    let boot = ntfs::parse_boot(&buf[..n])?;
    vol.set_alignment(boot.bytes_per_sector as u64);
    vol.set_size(boot.volume_size);
    vol.enable_alternates();
    Ok((vol, boot))
}

fn merge_data_segments(mut segs: Vec<DataSegment>) -> (Vec<DataRun>, u64, u64) {
    segs.sort_by_key(|s| s.start_vcn);
    let mut runs: Vec<DataRun> = Vec::new();
    let mut covered = 0u64;
    let mut real = 0u64;
    let mut alloc = 0u64;
    for s in &segs {
        if s.start_vcn == 0 {
            if s.real_size > 0 {
                real = s.real_size;
            }
            if s.allocated_size > 0 {
                alloc = s.allocated_size;
            }
        }
        if s.start_vcn != covered {
            if s.start_vcn < covered {
                continue;
            }
            break;
        }
        for r in &s.runs {
            covered += r.clusters;
            runs.push(r.clone());
        }
    }
    (runs, real, alloc)
}

fn read_attr_list_bytes(
    vol: &Volume,
    boot: &BootInfo,
    a: &AttrRef,
) -> Option<Vec<u8>> {
    if a.resident {
        return Some(a.value.to_vec());
    }
    if a.real_size == 0 || a.real_size > 16 * 1024 * 1024 {
        return None;
    }
    let runs = parse_runlist(a.runlist);
    let mut buf = vec![0u8; a.real_size as usize];
    read_stream_range(vol, boot, &runs, 0, &mut buf).ok()?;
    Some(buf)
}

pub fn read_mft_runlist(vol: &Volume, boot: &BootInfo) -> Result<Vec<DataRun>, String> {
    let off = boot
        .mft_lcn
        .checked_mul(boot.cluster_size)
        .ok_or_else(|| crate::i18n::tr("ErrMftPosRange").to_string())?;
    let mut raw = vec![0u8; boot.mft_record_size as usize];
    vol.read_exact_at(off, &mut raw)?;
    let rec = apply_fixups(&raw, boot.bytes_per_sector as usize);
    let hdr = parse_record_header(&rec)
        .ok_or_else(|| crate::i18n::tr("ErrMftRec0").to_string())?;
    let attrs = iter_attributes(&rec, hdr.first_attr, hdr.used_size);
    let mut segs: Vec<DataSegment> = Vec::new();
    let mut attr_list_bytes: Option<Vec<u8>> = None;
    for a in &attrs {
        if a.attr_type == ATTR_DATA && a.name.is_empty() && !a.resident {
            let runs = parse_runlist(a.runlist);
            if !runs.is_empty() {
                segs.push(DataSegment {
                    start_vcn: a.start_vcn,
                    runs,
                    real_size: a.real_size,
                    allocated_size: a.allocated_size,
                });
            }
        } else if a.attr_type == ATTR_ATTRIBUTE_LIST {
            attr_list_bytes = read_attr_list_bytes(vol, boot, a);
        }
    }
    if let Some(al_bytes) = attr_list_bytes {
        let mut seen_recs = std::collections::HashSet::new();
        seen_recs.insert(0u64);
        for item in parse_attribute_list(&al_bytes) {
            if item.attr_type != ATTR_DATA || !item.name.is_empty() || !seen_recs.insert(item.record_no) {
                continue;
            }
            let (cur_runs, _, _) = merge_data_segments(segs.clone());
            if cur_runs.is_empty() {
                break;
            }
            if let Ok(ext_raw) = read_mft_record_at(vol, boot, &cur_runs, item.record_no) {
                let ext_rec = apply_fixups(&ext_raw, boot.bytes_per_sector as usize);
                if let Some(ext_hdr) = parse_record_header(&ext_rec) {
                    for ea in iter_attributes(&ext_rec, ext_hdr.first_attr, ext_hdr.used_size) {
                        if ea.attr_type == ATTR_DATA && ea.name.is_empty() && !ea.resident {
                            let eruns = parse_runlist(ea.runlist);
                            if !eruns.is_empty() {
                                segs.push(DataSegment {
                                    start_vcn: ea.start_vcn,
                                    runs: eruns,
                                    real_size: ea.real_size,
                                    allocated_size: ea.allocated_size,
                                });
                            }
                        }
                    }
                }
            }
        }
    }
    let (runs, _, _) = merge_data_segments(segs);
    if !runs.is_empty() {
        return Ok(runs);
    }
    Err(crate::i18n::tr("ErrMftRunlist").to_string())
}

/// Read `buf.len()` bytes from a logical stream described by `runs`.
pub fn read_stream_range(
    vol: &Volume,
    boot: &BootInfo,
    runs: &[DataRun],
    offset: u64,
    buf: &mut [u8],
) -> Result<(), String> {
    if buf.is_empty() {
        return Ok(());
    }
    let mut remaining = buf.len() as u64;
    let mut cur = offset;
    let mut out_pos = 0usize;
    let mut run_start = 0u64;
    for r in runs {
        let run_bytes = r.clusters.saturating_mul(boot.cluster_size);
        let run_end = run_start.saturating_add(run_bytes);
        if cur < run_end {
            while cur < run_end && remaining > 0 {
                let in_run = cur - run_start;
                let take = remaining.min(run_bytes - in_run);
                let dst = &mut buf[out_pos..out_pos + take as usize];
                match r.lcn {
                    Some(lcn) => {
                        let phys = lcn
                            .saturating_mul(boot.cluster_size)
                            .saturating_add(in_run);
                        vol.read_exact_at(phys, dst)?;
                    }
                    None => {
                        for b in dst.iter_mut() {
                            *b = 0;
                        }
                    }
                }
                cur += take;
                out_pos += take as usize;
                remaining -= take;
            }
        }
        run_start = run_end;
        if remaining == 0 {
            break;
        }
    }
    if remaining > 0 {
        return Err(crate::i18n::trf(
            "ErrStreamRange",
            &[crate::i18n::Arg::from(offset), crate::i18n::Arg::from(remaining)],
        ));
    }
    Ok(())
}

pub fn read_mft_record_at(
    vol: &Volume,
    boot: &BootInfo,
    mft_runs: &[DataRun],
    record_no: u64,
) -> Result<Vec<u8>, String> {
    let off = record_no
        .checked_mul(boot.mft_record_size as u64)
        .ok_or_else(|| crate::i18n::tr("ErrRecNoRange").to_string())?;
    let mut raw = vec![0u8; boot.mft_record_size as usize];
    read_stream_range(vol, boot, mft_runs, off, &mut raw)?;
    Ok(raw)
}

/// Read the $Bitmap (MFT record 6) into memory.
pub fn read_bitmap(vol: &Volume, boot: &BootInfo, mft_runs: &[DataRun]) -> Result<Vec<u8>, String> {
    let raw = read_mft_record_at(vol, boot, mft_runs, 6)?;
    let rec = apply_fixups(&raw, boot.bytes_per_sector as usize);
    let hdr = parse_record_header(&rec)
        .ok_or_else(|| crate::i18n::tr("ErrBitmapNotFile").to_string())?;
    let attrs = iter_attributes(&rec, hdr.first_attr, hdr.used_size);
    let mut segs: Vec<DataSegment> = Vec::new();
    let mut attr_list_bytes: Option<Vec<u8>> = None;
    for a in &attrs {
        if a.attr_type == ATTR_DATA && a.name.is_empty() {
            if a.resident {
                return Ok(a.value.to_vec());
            }
            segs.push(DataSegment {
                start_vcn: a.start_vcn,
                runs: parse_runlist(a.runlist),
                real_size: a.real_size,
                allocated_size: a.allocated_size,
            });
        } else if a.attr_type == ATTR_ATTRIBUTE_LIST {
            attr_list_bytes = read_attr_list_bytes(vol, boot, a);
        }
    }
    if let Some(al_bytes) = attr_list_bytes {
        let mut seen_recs = std::collections::HashSet::new();
        seen_recs.insert(6u64);
        for item in parse_attribute_list(&al_bytes) {
            if item.attr_type != ATTR_DATA || !item.name.is_empty() || !seen_recs.insert(item.record_no) {
                continue;
            }
            if let Ok(ext_raw) = read_mft_record_at(vol, boot, mft_runs, item.record_no) {
                let ext_rec = apply_fixups(&ext_raw, boot.bytes_per_sector as usize);
                if let Some(ext_hdr) = parse_record_header(&ext_rec) {
                    for ea in iter_attributes(&ext_rec, ext_hdr.first_attr, ext_hdr.used_size) {
                        if ea.attr_type == ATTR_DATA && ea.name.is_empty() && !ea.resident {
                            segs.push(DataSegment {
                                start_vcn: ea.start_vcn,
                                runs: parse_runlist(ea.runlist),
                                real_size: ea.real_size,
                                allocated_size: ea.allocated_size,
                            });
                        }
                    }
                }
            }
        }
    }
    if segs.is_empty() {
        return Err(crate::i18n::tr("ErrBitmapNoData").to_string());
    }
    let (runs, size, _) = merge_data_segments(segs);
    if size > 2 * 1024 * 1024 * 1024u64 {
        return Err(crate::i18n::tr("ErrBitmapTooLarge").to_string());
    }
    let mut data = vec![0u8; size as usize];
    read_stream_range(vol, boot, &runs, 0, &mut data)?;
    Ok(data)
}

fn ns_rank(ns: u8) -> u8 {
    match ns {
        2 => 0, // DOS 8.3 name
        0 => 1, // POSIX
        1 => 2, // Win32
        3 => 3, // Win32 & DOS
        _ => 1,
    }
}

fn name_better(cur: &Option<FileNameAttr>, cand: &FileNameAttr) -> bool {
    match cur {
        None => true,
        Some(c) => {
            let rc = ns_rank(c.namespace);
            let rn = ns_rank(cand.namespace);
            if rn != rc {
                rn > rc
            } else {
                cand.name.len() > c.name.len()
            }
        }
    }
}

fn process_record(
    rec_raw: &[u8],
    record_no: u64,
    sector_size: usize,
    include_existing: bool,
    include_ads: bool,
) -> Option<ParsedRecord> {
    let rec = apply_fixups(rec_raw, sector_size);
    let hdr = parse_record_header(&rec)?;
    let attrs = iter_attributes(&rec, hdr.first_attr, hdr.used_size);
    if hdr.base_ref != 0 {
        // Extension record of an $ATTRIBUTE_LIST: collect all unnamed $DATA
        // segments so the base entry's runlist can be completed after the walk.
        let base = hdr.base_ref & 0x0000_FFFF_FFFF_FFFF;
        let mut ext = Vec::new();
        for a in &attrs {
            if a.attr_type == ATTR_DATA && a.name.is_empty() && !a.resident {
                ext.push((
                    base,
                    DataSegment {
                        start_vcn: a.start_vcn,
                        runs: parse_runlist(a.runlist),
                        real_size: a.real_size,
                        allocated_size: a.allocated_size,
                    },
                ));
            }
        }
        return Some(ParsedRecord {
            dir: None,
            entry: None,
            extra: Vec::new(),
            ext,
        });
    }

    let mut std_info: Option<StandardInfo> = None;
    let mut chosen: Option<FileNameAttr> = None;
    let mut data_attr: Option<&AttrRef> = None;
    let mut ads_attrs: Vec<&AttrRef> = Vec::new();
    let mut symlink_target = String::new();
    for a in &attrs {
        match a.attr_type {
            ATTR_STANDARD_INFORMATION if a.resident => {
                if std_info.is_none() {
                    std_info = parse_standard_info(a.value);
                }
            }
            ATTR_FILE_NAME if a.resident => {
                if let Some(f) = parse_file_name(a.value) {
                    if name_better(&chosen, &f) {
                        chosen = Some(f);
                    }
                }
            }
            ATTR_DATA if a.name.is_empty() => {
                if data_attr.is_none() {
                    data_attr = Some(a);
                }
            }
            ATTR_DATA if include_ads && !a.name.is_empty() => {
                ads_attrs.push(a);
            }
            ATTR_REPARSE_POINT if a.resident => {
                if symlink_target.is_empty() {
                    if let Some(t) = parse_reparse_point(a.value) {
                        symlink_target = t;
                    }
                }
            }
            _ => {}
        }
    }
    let fname = match chosen {
        Some(f) => f,
        None => return None,
    };

    let created = std_info
        .as_ref()
        .map(|s| if s.created != 0 { s.created } else { fname.created })
        .unwrap_or(fname.created);
    let modified = std_info
        .as_ref()
        .map(|s| if s.modified != 0 { s.modified } else { fname.modified })
        .unwrap_or(fname.modified);
    let accessed = std_info
        .as_ref()
        .map(|s| if s.accessed != 0 { s.accessed } else { fname.accessed })
        .unwrap_or(fname.accessed);
    let file_flags = std_info
        .as_ref()
        .map(|s| if s.flags != 0 { s.flags } else { fname.flags })
        .unwrap_or(fname.flags);
    let deleted = !hdr.in_use;

    let mut extra: Vec<MftEntry> = Vec::new();
    if include_ads && (!hdr.in_use || (include_existing && record_no >= 16)) {
        for aa in ads_attrs {
            let (ares, adata, aruns, asize, aalloc, acomp, aenc) = if aa.resident {
                (
                    true,
                    aa.value.to_vec(),
                    Vec::new(),
                    aa.value.len() as u64,
                    aa.value.len() as u64,
                    aa.flags & 0x0001 != 0,
                    aa.flags & 0x4000 != 0,
                )
            } else {
                (
                    false,
                    Vec::new(),
                    parse_runlist(aa.runlist),
                    aa.real_size,
                    aa.allocated_size,
                    aa.flags & 0x0001 != 0,
                    aa.flags & 0x4000 != 0,
                )
            };
            extra.push(MftEntry {
                record_no,
                seq: hdr.seq,
                is_dir: false,
                name: format!("{}:{}", fname.name, aa.name),
                namespace: fname.namespace,
                parent_record: fname.parent_record,
                parent_seq: fname.parent_seq,
                full_path: String::new(),
                size: asize,
                allocated: aalloc,
                created,
                modified,
                accessed,
                file_flags,
                resident: ares,
                resident_data: adata,
                runs: aruns,
                start_vcn: aa.start_vcn,
                data_compressed: acomp,
                data_encrypted: aenc,
                deleted,
                compression_unit: aa.compression_unit,
                stream_name: aa.name.clone(),
                symlink_target: String::new(),
                clusters_free: None,
                byte_start: None,
                byte_len: 0,
            });
        }
    }

    if hdr.is_dir {
        let dir = DirNode {
            name: fname.name.clone(),
            parent: fname.parent_record,
        };
        if hdr.in_use && (!include_existing || record_no < 16) {
            return Some(ParsedRecord {
                dir: Some(dir),
                entry: None,
                extra,
                ext: Vec::new(),
            });
        }
        let entry = MftEntry {
            record_no,
            seq: hdr.seq,
            is_dir: true,
            name: fname.name.clone(),
            namespace: fname.namespace,
            parent_record: fname.parent_record,
            parent_seq: fname.parent_seq,
            full_path: String::new(),
            size: 0,
            allocated: 0,
            created,
            modified,
            accessed,
            file_flags,
            resident: false,
            resident_data: Vec::new(),
            runs: Vec::new(),
            start_vcn: 0,
            data_compressed: false,
            data_encrypted: false,
            deleted,
            compression_unit: 0,
            stream_name: String::new(),
            symlink_target,
            clusters_free: None,
            byte_start: None,
            byte_len: 0,
        };
        return Some(ParsedRecord {
            dir: Some(dir),
            entry: Some(entry),
            extra,
            ext: Vec::new(),
        });
    }

    if hdr.in_use && (!include_existing || record_no < 16) {
        return None;
    }

    let start_vcn = data_attr.map(|a| a.start_vcn).unwrap_or(0);
    let compression_unit = data_attr.map(|a| a.compression_unit).unwrap_or(0);
    let (resident, resident_data, runs, size, allocated, compressed, encrypted) = match data_attr {
        Some(a) if a.resident => (
            true,
            a.value.to_vec(),
            Vec::new(),
            a.value.len() as u64,
            a.value.len() as u64,
            a.flags & 0x0001 != 0,
            a.flags & 0x4000 != 0,
        ),
        Some(a) => (
            false,
            Vec::new(),
            parse_runlist(a.runlist),
            a.real_size,
            a.allocated_size,
            a.flags & 0x0001 != 0,
            a.flags & 0x4000 != 0,
        ),
        None => (false, Vec::new(), Vec::new(), 0, 0, false, false),
    };

    let entry = MftEntry {
        record_no,
        seq: hdr.seq,
        is_dir: false,
        name: fname.name.clone(),
        namespace: fname.namespace,
        parent_record: fname.parent_record,
        parent_seq: fname.parent_seq,
        full_path: String::new(),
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
        data_compressed: compressed,
        data_encrypted: encrypted,
        deleted,
        compression_unit,
        stream_name: String::new(),
        symlink_target,
        clusters_free: None,
        byte_start: None,
        byte_len: 0,
    };
    Some(ParsedRecord {
        dir: None,
        entry: Some(entry),
        extra,
        ext: Vec::new(),
    })
}

fn resolve_path(
    record_no: u64,
    name: &str,
    parent: u64,
    dirs: &HashMap<u64, DirNode>,
    prefix: &str,
) -> String {
    let mut parts: Vec<String> = vec![name.to_string()];
    let mut cur = parent;
    let mut guard = 0u32;
    while cur != 5 && cur != record_no && guard < 64 {
        match dirs.get(&cur) {
            Some(d) => {
                parts.push(d.name.clone());
                if d.parent == cur {
                    break;
                }
                cur = d.parent;
            }
            None => {
                parts.push(crate::i18n::tr("UnknownParent").to_string());
                break;
            }
        }
        guard += 1;
    }
    parts.reverse();
    format!("{}{}", prefix, parts.join("\\"))
}

/// Scan the $MFT of a volume and return all deleted entries (files and directories).
pub fn scan_volume(
    path: &str,
    opts: &ScanOptions,
    cancel: &AtomicBool,
    progress: &dyn Fn(ScanProgress),
) -> Result<ScanResult, String> {
    let (vol, fs) = crate::fsdetect::open_any(path)?;
    if fs.kind != crate::fsdetect::FsKind::Ntfs {
        return crate::fsother::scan_other(&vol, &fs, opts.include_existing, cancel, progress);
    }
    let boot = fs
        .boot
        .clone()
        .ok_or_else(|| "NTFS engine requires NTFS boot information".to_string())?;
    progress(ScanProgress {
        stage: "StageMftAnalyze",
        done: 0,
        total: 0,
        found: 0,
    });
    let mft_runs = read_mft_runlist(&vol, &boot)?;
    let rec_size = boot.mft_record_size as u64;
    let total_mft_bytes: u64 = mft_runs
        .iter()
        .map(|r| r.clusters.saturating_mul(boot.cluster_size))
        .sum();
    let total_records = total_mft_bytes / rec_size;

    let unit = boot.cluster_size.max(rec_size);
    let chunk_target = 8u64 * 1024 * 1024;
    let chunk_bytes = (chunk_target / unit).max(1) * unit;

    let mut entries: Vec<MftEntry> = Vec::new();
    let mut dirs: HashMap<u64, DirNode> = HashMap::new();
    let mut ext_data: HashMap<u64, Vec<DataSegment>> = HashMap::new();
    let mut next_record_no: u64 = 0;
    let mut scanned: u64 = 0;
    let mut carry: Vec<u8> = Vec::new();

    for run in &mft_runs {
        let run_bytes = run.clusters.saturating_mul(boot.cluster_size);
        let mut done: u64 = 0;
        while done < run_bytes {
            if cancel.load(Ordering::Relaxed) {
                return Err(CANCELLED.to_string());
            }
            let n = chunk_bytes.min(run_bytes - done);
            let mut buf = vec![0u8; n as usize];
            if let Some(lcn) = run.lcn {
                let off = lcn
                    .checked_mul(boot.cluster_size)
                    .and_then(|v| v.checked_add(done))
                    .ok_or_else(|| crate::i18n::tr("ErrMftReadRange").to_string())?;
                vol.read_exact_at(off, &mut buf)
                    .map_err(|e| crate::i18n::trf("ErrMftRead", &[crate::i18n::Arg::from(e)]))?;
            }
            done += n;

            let leftover: Vec<u8>;
            {
                let data: &[u8] = if carry.is_empty() {
                    &buf
                } else {
                    carry.extend_from_slice(&buf);
                    &carry
                };
                let mut pos = 0usize;
                while pos + rec_size as usize <= data.len() {
                    let rec = &data[pos..pos + rec_size as usize];
                    if &rec[0..4] == b"FILE" {
                        if let Some(parsed) = process_record(
                            rec,
                            next_record_no,
                            boot.bytes_per_sector as usize,
                            opts.include_existing,
                            opts.include_ads,
                        ) {
                            if let Some(d) = parsed.dir {
                                dirs.insert(next_record_no, d);
                            }
                            if let Some(e) = parsed.entry {
                                entries.push(e);
                            }
                            entries.extend(parsed.extra);
                            for (base, seg) in parsed.ext {
                                ext_data.entry(base).or_default().push(seg);
                            }
                        }
                    }
                    next_record_no += 1;
                    scanned += 1;
                    pos += rec_size as usize;
                }
                leftover = data[pos..].to_vec();
            }
            carry = leftover;
            progress(ScanProgress {
                stage: "StageMftWalk",
                done: scanned,
                total: total_records,
                found: entries.len(),
            });
        }
    }

    // Complete runlists from extension records ($ATTRIBUTE_LIST) when present.
    for e in entries.iter_mut() {
        if e.is_dir || e.resident {
            continue;
        }
        if let Some(exts) = ext_data.get(&e.record_no) {
            let mut segs: Vec<DataSegment> = Vec::new();
            segs.push(DataSegment {
                start_vcn: e.start_vcn,
                runs: e.runs.clone(),
                real_size: e.size,
                allocated_size: e.allocated,
            });
            segs.extend(exts.iter().cloned());
            let (runs, real, alloc) = merge_data_segments(segs);
            e.runs = runs;
            if real > 0 {
                e.size = real;
            }
            if alloc > 0 {
                e.allocated = alloc;
            }
        }
    }

    let prefix = drive_prefix(&vol.path);
    for e in entries.iter_mut() {
        e.full_path = resolve_path(e.record_no, &e.name, e.parent_record, &dirs, &prefix);
    }

    progress(ScanProgress {
        stage: "StageBitmap",
        done: 0,
        total: 0,
        found: entries.len(),
    });
    let bitmap = if opts.check_bitmap {
        read_bitmap(&vol, &boot, &mft_runs).ok()
    } else {
        None
    };
    if let Some(bitmap) = bitmap.as_deref() {
        {
            for e in entries.iter_mut() {
                if e.is_dir || e.resident || e.runs.is_empty() {
                    continue;
                }
                let mut any = false;
                let mut all_free = true;
                'runs: for r in &e.runs {
                    if let Some(lcn) = r.lcn {
                        for c in lcn..lcn.saturating_add(r.clusters) {
                            any = true;
                            if ntfs::bitmap_bit(&bitmap, c) {
                                all_free = false;
                                break 'runs;
                            }
                        }
                    }
                }
                if any {
                    e.clusters_free = Some(all_free);
                }
            }
        }
    }

    let raw = append_full_volume_raw(
        &vol,
        boot.cluster_size,
        boot.volume_size,
        &mut entries,
        bitmap.as_deref(),
        cancel,
        progress,
    )?;

    Ok(ScanResult {
        boot,
        entries,
        total_records,
        scanned_records: scanned,
        volume_path: vol.path.clone(),
        raw_found: raw.found,
        raw_listed: raw.listed,
        raw_in_use: raw.in_use,
        raw_truncated: raw.truncated,
        raw_bad_chunks: raw.bad_chunks,
        truncated: false,
    })
}

/// Always-on full-volume pass: scan every cluster of the volume for Known File
/// Types signatures and append the hits as raw-search entries.
pub fn append_full_volume_raw(
    vol: &Volume,
    unit: u64,
    volume_size: u64,
    entries: &mut Vec<MftEntry>,
    bitmap: Option<&[u8]>,
    cancel: &AtomicBool,
    progress: &dyn Fn(ScanProgress),
) -> Result<RawScanStats, String> {
    let unit = unit.max(1);
    let total_units = (volume_size / unit).max(1);
    progress(ScanProgress {
        stage: "StageDeepScan",
        done: 0,
        total: volume_size.max(1),
        found: entries.len(),
    });
    let runs = vec![(0u64, total_units)];
    let max_size = 512u64 * 1024 * 1024;
    let base_found = entries.len();
    let carve_res = crate::carve::carve_runs(
        vol,
        unit,
        &runs,
        max_size,
        bitmap,
        cancel,
        &|cp| {
            progress(ScanProgress {
                stage: "StageDeepScan",
                done: cp.done,
                total: cp.total.max(1),
                found: base_found + cp.found,
            });
        },
    )?;
    let _ = drive_prefix(&vol.path);
    let base_no = 10_000_000_000u64 + entries.len() as u64;
    // Hits in used clusters ($Bitmap) belong to existing files: `carve_runs`
    // counts them and keeps only hits in free clusters (deleted candidates).
    let mut stats = RawScanStats {
        found: carve_res.total_found,
        listed: 0,
        in_use: carve_res.in_use,
        truncated: carve_res.truncated,
        bad_chunks: carve_res.bad_chunks,
    };
    for (i, h) in carve_res.hits.iter().enumerate() {
        let state = bitmap.map(|bm| !ntfs::bitmap_bit(bm, h.start / unit));
        entries.push(MftEntry {
            record_no: base_no + i as u64,
            seq: 0,
            is_dir: false,
            name: h.name.clone(),
            namespace: 0,
            parent_record: 0,
            parent_seq: 0,
            // Raw hits have no directory path; left empty to keep millions of
            // entries cheap. The name already carries kind + offset.
            full_path: String::new(),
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
            clusters_free: state,
            byte_start: Some(h.start),
            byte_len: h.size,
        });
        stats.listed += 1;
    }
    Ok(stats)
}
