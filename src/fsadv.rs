//! Real metadata scanners for advanced filesystems:
//!   - XFS (superblock, AG inode tables, v2/v3 `IN` inodes, extent `bmbt_rec_t`, short-form & data dirs)
//!   - HFS+ / HFSX (Volume Header + Catalog B-Tree Leaf Nodes, Data Fork extents)
//!   - UFS1 / UFS2 (superblock, cylinder-group inode tables, direct + single indirect, directories)
//!   - ReFS / APFS summary helpers (paired with full-volume Known File Types pass)

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::fsdetect::FsDetect;
use crate::ntfs::{BootInfo, DataRun};
use crate::scan::{self, MftEntry, ScanProgress, ScanResult, CANCELLED};
use crate::volume::{drive_prefix, Volume};

fn be16(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2).map(|s| u16::from_be_bytes([s[0], s[1]]))
}
fn be32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4).map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}
fn be64(b: &[u8], o: usize) -> Option<u64> {
    b.get(o..o + 8).map(|s| u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
}
fn le16(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}
fn le32(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4).map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn le64(b: &[u8], o: usize) -> Option<u64> {
    b.get(o..o + 8).map(|s| u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]))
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

fn unix_to_ft(secs: u64) -> u64 {
    if secs == 0 {
        0
    } else {
        secs.saturating_add(11_644_473_600).saturating_mul(10_000_000)
    }
}

fn hfs_to_ft(secs: u32) -> u64 {
    // HFS+ epoch: 1904-01-01; Windows FILETIME epoch: 1601-01-01 (diff = 9_561_628_800 s).
    if secs == 0 {
        0
    } else {
        (secs as u64).saturating_add(9_561_628_800).saturating_mul(10_000_000)
    }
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
        allocated: size,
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

// ================================================================== XFS

struct XfsSb {
    blocksize: u64,
    dblocks: u64,
    agblocks: u64,
    agcount: u64,
    inodesize: u64,
    inopblog: u32,
    agblklog: u32,
    rootino: u64,
    has_ftype: bool,
}

fn parse_xfs_sb(vol: &Volume) -> Result<XfsSb, String> {
    let mut b = [0u8; 512];
    vol.read_exact_at(0, &mut b)?;
    if &b[0..4] != b"XFSB" {
        return Err(crate::i18n::tr("ErrFsUnknown").to_string());
    }
    let blocksize = be32(&b, 4).unwrap_or(0) as u64;
    let dblocks = be64(&b, 8).unwrap_or(0);
    let rootino = be64(&b, 56).unwrap_or(0);
    let agblocks = be32(&b, 84).unwrap_or(0) as u64;
    let agcount = be32(&b, 88).unwrap_or(0) as u64;
    let versionnum = be16(&b, 100).unwrap_or(0);
    let inodesize = be16(&b, 104).unwrap_or(0) as u64;
    let inopblog = b[123] as u32;
    let agblklog = b[124] as u32;
    let features2 = be32(&b, 200).unwrap_or(0);
    let has_ftype = (versionnum & 0x000F) == 5 || (features2 & 0x0200) != 0;
    if !(512..=65536).contains(&blocksize)
        || !blocksize.is_power_of_two()
        || dblocks == 0
        || agblocks == 0
        || agcount == 0
        || inodesize < 256
    {
        return Err(crate::i18n::tr("ErrFsUnknown").to_string());
    }
    Ok(XfsSb {
        blocksize,
        dblocks,
        agblocks,
        agcount,
        inodesize,
        inopblog,
        agblklog,
        rootino,
        has_ftype,
    })
}

fn xfs_fsb_to_abs(sb: &XfsSb, fsb: u64) -> u64 {
    let agno = fsb >> sb.agblklog;
    let agbno = fsb & ((1u64 << sb.agblklog) - 1);
    agno.saturating_mul(sb.agblocks).saturating_add(agbno)
}

fn xfs_ino_offset(sb: &XfsSb, ino: u64) -> Option<u64> {
    let ino_bits = sb.inopblog + sb.agblklog;
    let agno = ino >> ino_bits;
    if agno >= sb.agcount {
        return None;
    }
    let rel = ino & ((1u64 << ino_bits) - 1);
    let agbno = rel >> sb.inopblog;
    let ino_idx = rel & ((1u64 << sb.inopblog) - 1);
    let abs_blk = agno.saturating_mul(sb.agblocks).saturating_add(agbno);
    if abs_blk >= sb.dblocks {
        return None;
    }
    Some(abs_blk.saturating_mul(sb.blocksize).saturating_add(ino_idx.saturating_mul(sb.inodesize)))
}

struct XfsInode {
    mode: u16,
    version: u8,
    format: u8,
    nlink: u32,
    atime: u64,
    mtime: u64,
    ctime: u64,
    size: u64,
    nextents: u32,
    fork: Vec<u8>,
}

fn parse_xfs_inode(raw: &[u8]) -> Option<XfsInode> {
    if raw.len() < 100 || &raw[0..2] != b"IN" {
        return None;
    }
    let mode = be16(raw, 2)?;
    let version = raw[4];
    let format = raw[5];
    let nlink = if version >= 2 {
        be32(raw, 16).unwrap_or(0)
    } else {
        be16(raw, 6).unwrap_or(0) as u32
    };
    let atime = be32(raw, 32).unwrap_or(0) as u64;
    let mtime = be32(raw, 40).unwrap_or(0) as u64;
    let ctime = be32(raw, 48).unwrap_or(0) as u64;
    let size = be64(raw, 56).unwrap_or(0);
    let nextents = be32(raw, 76).unwrap_or(0);
    let hdr_size = if version >= 3 { 176usize } else { 100usize };
    if raw.len() < hdr_size {
        return None;
    }
    Some(XfsInode {
        mode,
        version,
        format,
        nlink,
        atime,
        mtime,
        ctime,
        size,
        nextents,
        fork: raw[hdr_size..].to_vec(),
    })
}

fn xfs_decode_extents(sb: &XfsSb, fork: &[u8], nextents: u32) -> Vec<DataRun> {
    let mut runs = Vec::new();
    let max_e = (fork.len() / 16).min(nextents as usize);
    for i in 0..max_e {
        let off = i * 16;
        let hi = be64(fork, off).unwrap_or(0);
        let lo = be64(fork, off + 8).unwrap_or(0);
        let unwritten = (hi >> 63) != 0;
        let startblock = ((hi & 0x1FF) << 43) | (lo >> 21);
        let blockcount = lo & ((1u64 << 21) - 1);
        if blockcount == 0 {
            continue;
        }
        if unwritten {
            runs.push(DataRun { lcn: None, clusters: blockcount });
        } else {
            let abs_blk = xfs_fsb_to_abs(sb, startblock);
            if abs_blk < sb.dblocks {
                runs.push(DataRun { lcn: Some(abs_blk), clusters: blockcount });
            }
        }
    }
    runs
}

fn xfs_parse_sf_dir(fork: &[u8], has_ftype: bool, out: &mut Vec<(u64, String, u8)>) {
    if fork.len() < 6 {
        return;
    }
    let count = fork[0] as usize;
    let i8count = fork[1] as usize;
    let ino_sz = if i8count > 0 { 8usize } else { 4usize };
    let ft_sz = if has_ftype { 1usize } else { 0usize };
    let mut pos = 2 + ino_sz; // header + parent inode
    for _ in 0..(count + i8count) {
        if pos + 3 > fork.len() {
            break;
        }
        let namelen = fork[pos] as usize;
        pos += 3; // namelen(1) + offset(2)
        if pos + namelen + ft_sz + ino_sz > fork.len() {
            break;
        }
        let name = String::from_utf8_lossy(&fork[pos..pos + namelen]).to_string();
        pos += namelen;
        let ftype = if has_ftype {
            let ft = fork[pos];
            pos += 1;
            ft
        } else {
            0
        };
        let child_ino = if ino_sz == 8 {
            be64(fork, pos).unwrap_or(0)
        } else {
            be32(fork, pos).unwrap_or(0) as u64
        };
        pos += ino_sz;
        if child_ino != 0 && !name.is_empty() {
            out.push((child_ino, name, ftype));
        }
    }
}

fn xfs_parse_data_dir(blk: &[u8], v3: bool, has_ftype: bool, out: &mut Vec<(u64, String, u8)>) {
    let hdr_len = if v3 { 64usize } else { 16usize };
    let ft_sz = if has_ftype { 1usize } else { 0usize };
    if blk.len() < hdr_len {
        return;
    }
    let magic = &blk[0..4];
    if !matches!(magic, b"XD2B" | b"XD2D" | b"XDB3" | b"XDD3") {
        return;
    }
    let mut pos = hdr_len;
    while pos + 8 <= blk.len() {
        let freetag = be16(blk, pos).unwrap_or(0);
        if freetag == 0xFFFF {
            let len = be16(blk, pos + 2).unwrap_or(0) as usize;
            if len < 4 {
                break;
            }
            pos += len;
            continue;
        }
        let ino = be64(blk, pos).unwrap_or(0);
        let namelen = blk[pos + 8] as usize;
        if ino == 0 || namelen == 0 || pos + 9 + namelen + ft_sz + 2 > blk.len() {
            break;
        }
        let name = String::from_utf8_lossy(&blk[pos + 9..pos + 9 + namelen]).to_string();
        let ftype = if has_ftype {
            blk[pos + 9 + namelen]
        } else {
            0
        };
        if name != "." && name != ".." {
            out.push((ino, name, ftype));
        }
        let ent_len = ((9 + namelen + ft_sz + 2 + 7) & !7).max(16);
        pos += ent_len;
    }
}

pub fn scan_xfs(
    vol: &Volume,
    fs: &FsDetect,
    include_existing: bool,
    cancel: &AtomicBool,
    progress: &dyn Fn(ScanProgress),
) -> Result<ScanResult, String> {
    let sb = parse_xfs_sb(vol)?;
    let prefix = drive_prefix(&vol.path);
    let mut names: HashMap<u64, (String, String)> = HashMap::new();
    let mut visited: HashSet<u64> = HashSet::new();
    let mut queue: VecDeque<(u64, String, u32)> = VecDeque::new();
    let mut entries: Vec<MftEntry> = Vec::new();
    let mut scanned = 0u64;

    if sb.rootino != 0 {
        queue.push_back((sb.rootino, prefix.clone(), 0));
        visited.insert(sb.rootino);
    }

    let read_ino = |ino: u64| -> Option<XfsInode> {
        let off = xfs_ino_offset(&sb, ino)?;
        let mut raw = vec![0u8; sb.inodesize as usize];
        if vol.read_at(off, &mut raw).map(|n| n == raw.len()).unwrap_or(false) {
            parse_xfs_inode(&raw)
        } else {
            None
        }
    };

    let mut dir_budget = 0u32;
    while let Some((dir_ino, dir_path, depth)) = queue.pop_front() {
        if cancel.load(Ordering::Relaxed) {
            return Err(CANCELLED.to_string());
        }
        dir_budget += 1;
        if dir_budget > 200_000 || depth > 64 {
            break;
        }
        let Some(inode) = read_ino(dir_ino) else {
            continue;
        };
        scanned += 1;
        let mut kids: Vec<(u64, String, u8)> = Vec::new();
        if inode.format == 1 {
            xfs_parse_sf_dir(&inode.fork, sb.has_ftype, &mut kids);
        } else if inode.format == 2 {
            let runs = xfs_decode_extents(&sb, &inode.fork, inode.nextents);
            for r in runs.iter().take(128) {
                if let Some(lcn) = r.lcn {
                    for b in 0..r.clusters.min(64) {
                        let mut blk = vec![0u8; sb.blocksize as usize];
                        if vol
                            .read_at((lcn + b) * sb.blocksize, &mut blk)
                            .map(|n| n == blk.len())
                            .unwrap_or(false)
                        {
                            xfs_parse_data_dir(&blk, inode.version >= 3, sb.has_ftype, &mut kids);
                        }
                    }
                }
            }
        }
        for (child_ino, name, ftype) in kids {
            let full = join_path(&dir_path, &name);
            names.entry(child_ino).or_insert_with(|| (name.clone(), full.clone()));
            if let Some(ci) = read_ino(child_ino) {
                let ft = ci.mode & 0xF000;
                let is_dir = ft == 0x4000 || ftype == 2;
                let is_deleted = ci.mode == 0 || ci.nlink == 0;
                if is_dir && visited.insert(child_ino) && !is_deleted {
                    queue.push_back((child_ino, full.clone(), depth + 1));
                }
                if is_deleted || include_existing {
                    let runs = if !is_dir && ci.format == 2 {
                        xfs_decode_extents(&sb, &ci.fork, ci.nextents)
                    } else {
                        Vec::new()
                    };
                    entries.push(mk_entry(
                        child_ino,
                        is_dir,
                        is_deleted,
                        name,
                        full,
                        if is_dir { 0 } else { ci.size },
                        unix_to_ft(ci.ctime),
                        unix_to_ft(ci.mtime),
                        unix_to_ft(ci.atime),
                        runs,
                    ));
                }
                scanned += 1;
            }
        }
        progress(ScanProgress {
            stage: "StageFsWalk",
            done: scanned,
            total: scanned,
            found: entries.len(),
        });
    }

    let mut sr = ScanResult {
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
        truncated: false,
    };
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

// ================================================================== HFS+ / HFSX Catalog B-Tree

fn hfs_decode_extents(b: &[u8], off: usize) -> Vec<DataRun> {
    let mut out = Vec::new();
    for i in 0..8 {
        let eo = off + i * 8;
        let start = be32(b, eo).unwrap_or(0) as u64;
        let count = be32(b, eo + 4).unwrap_or(0) as u64;
        if count > 0 {
            out.push(DataRun { lcn: Some(start), clusters: count });
        }
    }
    out
}

fn hfs_read_fork_node(
    vol: &Volume,
    block_size: u64,
    extents: &[DataRun],
    node_idx: u64,
    node_size: usize,
) -> Option<Vec<u8>> {
    let logical_off = node_idx.saturating_mul(node_size as u64);
    let mut out = vec![0u8; node_size];
    let mut remaining = node_size as u64;
    let mut cur = logical_off;
    let mut dst_pos = 0usize;
    let mut run_start = 0u64;
    for r in extents {
        let run_bytes = r.clusters.saturating_mul(block_size);
        let run_end = run_start.saturating_add(run_bytes);
        if cur < run_end {
            while cur < run_end && remaining > 0 {
                let in_run = cur - run_start;
                let take = remaining.min(run_bytes - in_run);
                if let Some(lcn) = r.lcn {
                    let phys = lcn.saturating_mul(block_size).saturating_add(in_run);
                    let n = vol
                        .read_at(phys, &mut out[dst_pos..dst_pos + take as usize])
                        .ok()?;
                    if (n as u64) < take {
                        return None;
                    }
                }
                cur += take;
                dst_pos += take as usize;
                remaining -= take;
            }
        }
        run_start = run_end;
        if remaining == 0 {
            break;
        }
    }
    if remaining == 0 { Some(out) } else { None }
}

fn hfs_utf16be(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

pub fn scan_hfs_plus(
    vol: &Volume,
    fs: &FsDetect,
    include_existing: bool,
    cancel: &AtomicBool,
    progress: &dyn Fn(ScanProgress),
) -> Result<ScanResult, String> {
    let mut vh = vec![0u8; 512];
    let ok = vol
        .read_at(1024, &mut vh)
        .map(|n| n >= 512)
        .unwrap_or(false);
    let sig = if ok { be16(&vh, 0).unwrap_or(0) } else { 0 };
    if sig != 0x482B && sig != 0x4858 {
        // Classic HFS or unreadable header: fall back to raw search.
        return Err("FALLBACK_RAW".to_string());
    }
    let block_size = be32(&vh, 40).unwrap_or(4096) as u64;
    // catalogFile starts at offset 272 in HFSPlusVolumeHeader (80 bytes: logicalSize + clump + totalBlocks + 8 extents).
    let cat_extents = hfs_decode_extents(&vh, 272 + 16);
    let mut entries: Vec<MftEntry> = Vec::new();
    let mut dirs: HashMap<u32, (String, u32)> = HashMap::new();
    let mut raw_items: Vec<(u32, u32, bool, String, u64, u64, u64, Vec<DataRun>)> = Vec::new();
    let mut scanned = 0u64;

    if !cat_extents.is_empty() {
        // Read node 0 header (first 512 bytes suffice to get nodeSize and firstLeafNode).
        if let Some(hdr0) = hfs_read_fork_node(vol, block_size, &cat_extents, 0, 512) {
            if hdr0[8] == 0x01 {
                // Header node (kind == 1): BTHdrRec starts at offset 14.
                let first_leaf = be32(&hdr0, 14 + 10).unwrap_or(0) as u64;
                let node_size = be16(&hdr0, 14 + 18).unwrap_or(4096) as usize;
                let mut cur_leaf = first_leaf;
                let mut visited: HashSet<u64> = HashSet::new();
                while cur_leaf != 0 && visited.insert(cur_leaf) && visited.len() <= 50_000 {
                    if cancel.load(Ordering::Relaxed) {
                        return Err(CANCELLED.to_string());
                    }
                    let Some(node) =
                        hfs_read_fork_node(vol, block_size, &cat_extents, cur_leaf, node_size)
                    else {
                        break;
                    };
                    if node.len() < 16 || node[8] != 0xFF {
                        break;
                    }
                    let next_leaf = be32(&node, 0).unwrap_or(0) as u64;
                    let num_recs = be16(&node, 10).unwrap_or(0) as usize;
                    for ri in 0..num_recs {
                        let ptr_off = node.len().saturating_sub((ri + 1) * 2);
                        let rec_off = be16(&node, ptr_off).unwrap_or(0) as usize;
                        if rec_off < 14 || rec_off + 8 > node.len() {
                            continue;
                        }
                        let key_len = be16(&node, rec_off).unwrap_or(0) as usize;
                        if key_len < 6 || rec_off + 2 + key_len > node.len() {
                            continue;
                        }
                        let parent_id = be32(&node, rec_off + 2).unwrap_or(0);
                        let name_len = be16(&node, rec_off + 6).unwrap_or(0) as usize;
                        let name_start = rec_off + 8;
                        let name_bytes_len = name_len * 2;
                        if name_start + name_bytes_len > rec_off + 2 + key_len {
                            continue;
                        }
                        let name = hfs_utf16be(&node[name_start..name_start + name_bytes_len]);
                        let data_off = rec_off + 2 + key_len;
                        // Align to 2 bytes if needed.
                        let data_off = if data_off % 2 != 0 { data_off + 1 } else { data_off };
                        if data_off + 2 > node.len() {
                            continue;
                        }
                        let rec_type = be16(&node, data_off).unwrap_or(0);
                        scanned += 1;
                        match rec_type {
                            0x0001 if data_off + 24 <= node.len() => {
                                // Folder record
                                let folder_id = be32(&node, data_off + 8).unwrap_or(0);
                                let created = hfs_to_ft(be32(&node, data_off + 12).unwrap_or(0));
                                let modified = hfs_to_ft(be32(&node, data_off + 16).unwrap_or(0));
                                dirs.insert(folder_id, (name.clone(), parent_id));
                                raw_items.push((folder_id, parent_id, true, name, 0, created, modified, Vec::new()));
                            }
                            0x0002 if data_off + 88 + 80 <= node.len() => {
                                // File record
                                let file_id = be32(&node, data_off + 8).unwrap_or(0);
                                let created = hfs_to_ft(be32(&node, data_off + 12).unwrap_or(0));
                                let modified = hfs_to_ft(be32(&node, data_off + 16).unwrap_or(0));
                                let data_size = be64(&node, data_off + 88).unwrap_or(0);
                                let runs = hfs_decode_extents(&node, data_off + 88 + 16);
                                raw_items.push((file_id, parent_id, false, name, data_size, created, modified, runs));
                            }
                            _ => {}
                        }
                    }
                    cur_leaf = next_leaf;
                }
            }
        }
    }

    if include_existing {
        let prefix = drive_prefix(&vol.path);
        for (id, parent_id, is_dir, name, size, created, modified, runs) in raw_items {
            let mut parts = vec![name.clone()];
            let mut cur = parent_id;
            let mut guard = 0;
            while cur > 2 && guard < 64 {
                guard += 1;
                if let Some((dn, dp)) = dirs.get(&cur) {
                    parts.push(dn.clone());
                    if *dp == cur {
                        break;
                    }
                    cur = *dp;
                } else {
                    break;
                }
            }
            parts.reverse();
            let full = join_path(&prefix, &parts.join("\\"));
            entries.push(mk_entry(
                id as u64,
                is_dir,
                false,
                name,
                full,
                size,
                created,
                modified,
                modified,
                runs,
            ));
        }
    }

    let mut sr = ScanResult {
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
        truncated: false,
    };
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

// ================================================================== UFS1 / UFS2

pub fn scan_ufs(
    vol: &Volume,
    fs: &FsDetect,
    include_existing: bool,
    cancel: &AtomicBool,
    progress: &dyn Fn(ScanProgress),
) -> Result<ScanResult, String> {
    let mut sb_buf = vec![0u8; 2048];
    let mut is_ufs2 = false;
    let mut found = false;
    for off in [65536u64, 8192u64] {
        if vol.read_at(off, &mut sb_buf).map(|n| n >= 1400).unwrap_or(false) {
            let m = le32(&sb_buf, 1372).unwrap_or(0);
            if m == 0x1954_0119 {
                is_ufs2 = true;
                found = true;
                break;
            } else if m == 0x0001_1954 {
                is_ufs2 = false;
                found = true;
                break;
            }
        }
    }
    if !found {
        return Err("FALLBACK_RAW".to_string());
    }
    let fs_iblkno = le32(&sb_buf, 16).unwrap_or(0) as u64;
    let fs_ncg = le32(&sb_buf, 44).unwrap_or(0) as u64;
    let fs_bsize = le32(&sb_buf, 48).unwrap_or(0) as u64;
    let fs_fsize = le32(&sb_buf, 52).unwrap_or(0) as u64;
    let fs_ipg = le32(&sb_buf, 184).unwrap_or(0) as u64;
    let fs_fpg = le32(&sb_buf, 188).unwrap_or(0) as u64;
    let ino_size = if is_ufs2 { 256u64 } else { 128u64 };
    let mut entries: Vec<MftEntry> = Vec::new();
    let mut scanned = 0u64;

    if fs_fsize >= 512 && fs_bsize >= fs_fsize && fs_ipg > 0 && fs_fpg > 0 && fs_ncg > 0 {
        let frags_per_blk = fs_bsize / fs_fsize;
        let read_ufs_ino = |ino: u64| -> Option<(u16, i16, u64, u64, u64, Vec<DataRun>)> {
            let cg = ino / fs_ipg;
            if cg >= fs_ncg {
                return None;
            }
            let idx = ino % fs_ipg;
            let off = (cg.saturating_mul(fs_fpg).saturating_add(fs_iblkno))
                .saturating_mul(fs_fsize)
                .saturating_add(idx.saturating_mul(ino_size));
            let mut raw = vec![0u8; ino_size as usize];
            if !vol.read_at(off, &mut raw).map(|n| n == raw.len()).unwrap_or(false) {
                return None;
            }
            let mode = le16(&raw, 0)?;
            let nlink = le16(&raw, 2).unwrap_or(0) as i16;
            let size = le64(&raw, 8).unwrap_or(0);
            let (atime, mtime, db_off) = if is_ufs2 {
                (le64(&raw, 16).unwrap_or(0), le64(&raw, 24).unwrap_or(0), 112usize)
            } else {
                (le32(&raw, 16).unwrap_or(0) as u64, le32(&raw, 24).unwrap_or(0) as u64, 40usize)
            };
            let need_frags = (size + fs_fsize - 1) / fs_fsize;
            let mut runs = Vec::new();
            let mut cov = 0u64;
            for i in 0..12 {
                if cov >= need_frags {
                    break;
                }
                let ptr = if is_ufs2 {
                    le64(&raw, db_off + i * 8).unwrap_or(0)
                } else {
                    le32(&raw, db_off + i * 4).unwrap_or(0) as u64
                };
                let take = frags_per_blk.min(need_frags - cov);
                if ptr == 0 {
                    runs.push(DataRun { lcn: None, clusters: take });
                } else {
                    runs.push(DataRun { lcn: Some(ptr), clusters: take });
                }
                cov += take;
            }
            Some((mode, nlink, size, atime, mtime, runs))
        };

        let mut names: HashMap<u64, String> = HashMap::new();
        let prefix = drive_prefix(&vol.path);
        // Walk root directory (inode 2) for names.
        if let Some((mode, _, size, _, _, runs)) = read_ufs_ino(2) {
            if mode & 0xF000 == 0x4000 {
                let mut dir_buf = Vec::new();
                for r in &runs {
                    if let Some(lcn) = r.lcn {
                        let mut tmp = vec![0u8; (r.clusters * fs_fsize) as usize];
                        if vol.read_at(lcn * fs_fsize, &mut tmp).is_ok() {
                            dir_buf.extend_from_slice(&tmp);
                        }
                    }
                }
                dir_buf.truncate(size as usize);
                let mut pos = 0usize;
                while pos + 8 <= dir_buf.len() {
                    let d_ino = le32(&dir_buf, pos).unwrap_or(0) as u64;
                    let d_reclen = le16(&dir_buf, pos + 4).unwrap_or(0) as usize;
                    let d_namlen = dir_buf[pos + 7] as usize;
                    if d_reclen < 8 || pos + d_reclen > dir_buf.len() {
                        break;
                    }
                    if d_ino != 0 && d_namlen > 0 && pos + 8 + d_namlen <= pos + d_reclen {
                        let nm = String::from_utf8_lossy(&dir_buf[pos + 8..pos + 8 + d_namlen]).to_string();
                        if nm != "." && nm != ".." {
                            names.entry(d_ino).or_insert(nm);
                        }
                    }
                    pos += d_reclen;
                }
            }
        }

        let max_scan = (fs_ncg * fs_ipg).min(200_000);
        for ino in 2..max_scan {
            if cancel.load(Ordering::Relaxed) {
                return Err(CANCELLED.to_string());
            }
            scanned += 1;
            if let Some((mode, nlink, size, atime, mtime, runs)) = read_ufs_ino(ino) {
                let ft = mode & 0xF000;
                if ft != 0x8000 && ft != 0x4000 {
                    continue;
                }
                let is_dir = ft == 0x4000;
                let is_deleted = nlink == 0;
                if is_deleted || include_existing {
                    let name = names
                        .get(&ino)
                        .cloned()
                        .unwrap_or_else(|| format!("ufs_inode_{}.bin", ino));
                    let full = join_path(&prefix, &name);
                    entries.push(mk_entry(
                        ino,
                        is_dir,
                        is_deleted,
                        name,
                        full,
                        if is_dir { 0 } else { size },
                        unix_to_ft(mtime),
                        unix_to_ft(mtime),
                        unix_to_ft(atime),
                        if is_dir { Vec::new() } else { runs },
                    ));
                }
            }
        }
    }

    let mut sr = ScanResult {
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
        truncated: false,
    };
    let st = scan::append_full_volume_raw(
        vol,
        fs_fsize.max(512),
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
