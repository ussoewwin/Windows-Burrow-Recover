//! Minimal NTFS on-disk structures needed for deleted file recovery.

pub const ATTR_STANDARD_INFORMATION: u32 = 0x10;
pub const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
pub const ATTR_FILE_NAME: u32 = 0x30;
pub const ATTR_SECURITY_DESCRIPTOR: u32 = 0x50;
pub const ATTR_DATA: u32 = 0x80;
pub const ATTR_REPARSE_POINT: u32 = 0xC0;
pub const ATTR_END: u32 = 0xFFFF_FFFF;

#[derive(Clone, Debug)]
pub struct BootInfo {
    pub bytes_per_sector: u32,
    pub sectors_per_cluster: u32,
    pub cluster_size: u64,
    pub total_sectors: u64,
    pub mft_lcn: u64,
    pub mft_record_size: u32,
    pub index_record_size: u32,
    pub serial: u64,
    pub volume_size: u64,
    pub total_clusters: u64,
}

pub fn parse_boot(b: &[u8]) -> Result<BootInfo, String> {
    if b.len() < 512 {
        return Err(crate::i18n::tr("ErrBootShort").to_string());
    }
    if &b[3..11] != b"NTFS    " {
        let oem = format!("{:?}", String::from_utf8_lossy(&b[3..11]));
        return Err(crate::i18n::trf("ErrNotNtfs", &[crate::i18n::Arg::from(oem)]));
    }
    let bytes_per_sector = u16::from_le_bytes([b[11], b[12]]) as u32;
    let sectors_per_cluster = b[13] as u32;
    if !(256..=65536).contains(&bytes_per_sector) || !bytes_per_sector.is_power_of_two() {
        return Err(crate::i18n::trf("ErrBadBps", &[crate::i18n::Arg::from(bytes_per_sector)]));
    }
    if sectors_per_cluster == 0 || sectors_per_cluster > 256 || !sectors_per_cluster.is_power_of_two()
    {
        return Err(crate::i18n::trf("ErrBadSpc", &[crate::i18n::Arg::from(sectors_per_cluster)]));
    }
    let cluster_size = bytes_per_sector as u64 * sectors_per_cluster as u64;
    let total_sectors = u64::from_le_bytes(b[0x28..0x30].try_into().unwrap());
    let mft_lcn = u64::from_le_bytes(b[0x30..0x38].try_into().unwrap());
    let c = b[0x40] as i8;
    let mft_record_size: u64 = if c > 0 {
        c as u64 * cluster_size
    } else if c < 0 {
        1u64 << (-(c as i32) as u32)
    } else {
        return Err(crate::i18n::trf("ErrBadMftRecSize", &[crate::i18n::Arg::from(0u32)]));
    };
    if mft_record_size < 256 || mft_record_size > (1 << 20) || !mft_record_size.is_power_of_two() {
        return Err(crate::i18n::trf("ErrBadMftRecSize", &[crate::i18n::Arg::from(mft_record_size)]));
    }
    let ic = b[0x44] as i8;
    let index_record_size: u64 = if ic > 0 {
        ic as u64 * cluster_size
    } else if ic < 0 {
        1u64 << (-(ic as i32) as u32)
    } else {
        cluster_size
    };
    let serial = if b.len() >= 0x50 {
        u64::from_le_bytes(b[0x48..0x50].try_into().unwrap())
    } else {
        0
    };
    let volume_size = total_sectors.saturating_mul(bytes_per_sector as u64);
    let total_clusters = if cluster_size > 0 {
        volume_size / cluster_size
    } else {
        0
    };
    Ok(BootInfo {
        bytes_per_sector,
        sectors_per_cluster,
        cluster_size,
        total_sectors,
        mft_lcn,
        mft_record_size: mft_record_size as u32,
        index_record_size: index_record_size as u32,
        serial,
        volume_size,
        total_clusters,
    })
}

/// Apply the multi-sector transfer (update sequence array) fixup.
pub fn apply_fixups(raw: &[u8], sector_size: usize) -> Vec<u8> {
    let mut rec = raw.to_vec();
    if rec.len() < 48 || sector_size == 0 {
        return rec;
    }
    let usa_ofs = u16::from_le_bytes([rec[4], rec[5]]) as usize;
    let usa_count = u16::from_le_bytes([rec[6], rec[7]]) as usize;
    if usa_ofs == 0 || usa_count <= 1 || usa_ofs + 2 > rec.len() {
        return rec;
    }
    // USA[0] is the update sequence number; USA[1..] hold the original last
    // two bytes of each sector (the tails currently carry the USN).
    for i in 1..usa_count {
        let src = usa_ofs + i * 2;
        let end = i.saturating_mul(sector_size);
        if src + 2 <= rec.len() && end >= 2 && end <= rec.len() {
            rec[end - 2] = rec[src];
            rec[end - 1] = rec[src + 1];
        }
    }
    rec
}

#[derive(Clone, Debug)]
pub struct RecordHeader {
    pub in_use: bool,
    pub is_dir: bool,
    pub seq: u16,
    pub first_attr: usize,
    pub used_size: usize,
    pub base_ref: u64,
    pub record_no: u32,
}

pub fn parse_record_header(rec: &[u8]) -> Option<RecordHeader> {
    if rec.len() < 48 || &rec[0..4] != b"FILE" {
        return None;
    }
    let flags = u16::from_le_bytes([rec[0x16], rec[0x17]]);
    let first_attr = u16::from_le_bytes([rec[0x14], rec[0x15]]) as usize;
    let used_size = (u32::from_le_bytes([rec[0x18], rec[0x19], rec[0x1A], rec[0x1B]]) as usize)
        .min(rec.len());
    let seq = u16::from_le_bytes([rec[0x10], rec[0x11]]);
    let base_ref = u64::from_le_bytes(rec[0x20..0x28].try_into().ok()?);
    let record_no = u32::from_le_bytes([rec[0x2C], rec[0x2D], rec[0x2E], rec[0x2F]]);
    Some(RecordHeader {
        in_use: flags & 0x01 != 0,
        is_dir: flags & 0x02 != 0,
        seq,
        first_attr,
        used_size,
        base_ref,
        record_no,
    })
}

pub fn decode_utf16(bytes: &[u8]) -> String {
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for ch in bytes.chunks_exact(2) {
        units.push(u16::from_le_bytes([ch[0], ch[1]]));
    }
    String::from_utf16_lossy(&units)
}

#[derive(Clone, Debug)]
pub struct AttrRef<'a> {
    pub attr_type: u32,
    pub resident: bool,
    pub flags: u16,
    pub name: String,
    /// Resident value bytes (empty for non-resident attributes).
    pub value: &'a [u8],
    /// Non-resident runlist bytes (empty for resident attributes).
    pub runlist: &'a [u8],
    pub allocated_size: u64,
    pub real_size: u64,
    /// Starting VCN for non-resident attributes (0 for resident).
    pub start_vcn: u64,
    /// Compression unit size as a power of 2 clusters (typically 4 -> 16 clusters).
    pub compression_unit: u8,
}

pub fn iter_attributes<'a>(rec: &'a [u8], first_attr: usize, used_size: usize) -> Vec<AttrRef<'a>> {
    let mut out = Vec::new();
    let end = used_size.min(rec.len());
    let mut pos = first_attr;
    while pos + 8 <= end {
        let t = u32::from_le_bytes([rec[pos], rec[pos + 1], rec[pos + 2], rec[pos + 3]]);
        if t == ATTR_END || t == 0 {
            break;
        }
        let len = u32::from_le_bytes([rec[pos + 4], rec[pos + 5], rec[pos + 6], rec[pos + 7]])
            as usize;
        if len < 16 || pos.saturating_add(len) > end {
            break;
        }
        let non_resident = rec[pos + 8];
        let name_len = rec[pos + 9] as usize;
        let name_off = u16::from_le_bytes([rec[pos + 10], rec[pos + 11]]) as usize;
        let flags = u16::from_le_bytes([rec[pos + 12], rec[pos + 13]]);
        let name = if name_len > 0
            && name_off.saturating_add(name_len * 2) <= len
            && pos + name_off + name_len * 2 <= rec.len()
        {
            decode_utf16(&rec[pos + name_off..pos + name_off + name_len * 2])
        } else {
            String::new()
        };
        let attr = if non_resident == 0 {
            if len < 22 || pos.saturating_add(22) > end {
                break;
            }
            let vlen =
                u32::from_le_bytes([rec[pos + 16], rec[pos + 17], rec[pos + 18], rec[pos + 19]])
                    as usize;
            let voff = u16::from_le_bytes([rec[pos + 20], rec[pos + 21]]) as usize;
            let value = if voff.saturating_add(vlen) <= len {
                &rec[pos + voff..pos + voff + vlen]
            } else {
                &rec[pos + len..pos + len]
            };
            AttrRef {
                attr_type: t,
                resident: true,
                flags,
                name,
                value,
                runlist: &[],
                allocated_size: vlen as u64,
                real_size: vlen as u64,
                start_vcn: 0,
                compression_unit: 0,
            }
        } else {
            if len < 40 || pos.saturating_add(40) > end {
                break;
            }
            let start_vcn =
                u64::from_le_bytes(rec[pos + 16..pos + 24].try_into().unwrap_or([0; 8]));
            let run_off = u16::from_le_bytes([rec[pos + 32], rec[pos + 33]]) as usize;
            let compression_unit = rec[pos + 34];
            let (allocated, real) = if start_vcn == 0
                && len >= 56
                && pos.saturating_add(56) <= end
                && run_off >= 56
            {
                let a = u64::from_le_bytes(
                    rec[pos + 40..pos + 48].try_into().unwrap_or([0; 8]),
                );
                let r = u64::from_le_bytes(
                    rec[pos + 48..pos + 56].try_into().unwrap_or([0; 8]),
                );
                (a, r)
            } else {
                (0, 0)
            };
            let runlist = if run_off < len {
                &rec[pos + run_off..pos + len]
            } else {
                &rec[pos + len..pos + len]
            };
            AttrRef {
                attr_type: t,
                resident: false,
                flags,
                name,
                value: &[],
                runlist,
                allocated_size: allocated,
                real_size: real,
                start_vcn,
                compression_unit,
            }
        };
        out.push(attr);
        pos += len;
    }
    out
}

#[derive(Clone, Debug)]
pub struct FileNameAttr {
    pub parent_record: u64,
    pub parent_seq: u16,
    pub created: u64,
    pub modified: u64,
    pub mft_modified: u64,
    pub accessed: u64,
    pub allocated: u64,
    pub real_size: u64,
    pub flags: u32,
    pub namespace: u8,
    pub name: String,
}

pub fn parse_file_name(v: &[u8]) -> Option<FileNameAttr> {
    if v.len() < 0x42 {
        return None;
    }
    let pref = u64::from_le_bytes(v[0..8].try_into().ok()?);
    let parent_record = pref & 0x0000_FFFF_FFFF_FFFF;
    let parent_seq = (pref >> 48) as u16;
    let created = u64::from_le_bytes(v[0x08..0x10].try_into().ok()?);
    let modified = u64::from_le_bytes(v[0x10..0x18].try_into().ok()?);
    let mft_modified = u64::from_le_bytes(v[0x18..0x20].try_into().ok()?);
    let accessed = u64::from_le_bytes(v[0x20..0x28].try_into().ok()?);
    let allocated = u64::from_le_bytes(v[0x28..0x30].try_into().ok()?);
    let real_size = u64::from_le_bytes(v[0x30..0x38].try_into().ok()?);
    let flags = u32::from_le_bytes(v[0x38..0x3C].try_into().ok()?);
    let name_len = v[0x40] as usize;
    let namespace = v[0x41];
    if 0x42 + name_len * 2 > v.len() {
        return None;
    }
    let name = decode_utf16(&v[0x42..0x42 + name_len * 2]);
    Some(FileNameAttr {
        parent_record,
        parent_seq,
        created,
        modified,
        mft_modified,
        accessed,
        allocated,
        real_size,
        flags,
        namespace,
        name,
    })
}

#[derive(Clone, Debug, PartialEq)]
pub struct DataRun {
    /// None = sparse run.
    pub lcn: Option<u64>,
    pub clusters: u64,
}

/// Parse an NTFS runlist (variable-length signed LCN deltas + unsigned lengths).
pub fn parse_runlist(data: &[u8]) -> Vec<DataRun> {
    let mut runs = Vec::new();
    let mut pos = 0usize;
    let mut current_lcn: i64 = 0;
    while pos < data.len() {
        let header = data[pos];
        if header == 0 {
            break;
        }
        let len_size = (header & 0x0F) as usize;
        let off_size = (header >> 4) as usize;
        pos += 1;
        if len_size == 0
            || len_size > 8
            || off_size > 8
            || pos + len_size + off_size > data.len()
        {
            break;
        }
        let mut count: u64 = 0;
        for i in 0..len_size {
            count |= (data[pos + i] as u64) << (8 * i);
        }
        pos += len_size;
        if off_size == 0 {
            runs.push(DataRun {
                lcn: None,
                clusters: count,
            });
        } else {
            let mut delta: u64 = 0;
            for i in 0..off_size {
                delta |= (data[pos + i] as u64) << (8 * i);
            }
            pos += off_size;
            // Sign-extend from off_size bytes.
            let shift = 64 - 8 * off_size;
            let delta_signed = ((delta << shift) as i64) >> shift;
            current_lcn = current_lcn.wrapping_add(delta_signed);
            if current_lcn < 0 {
                break;
            }
            runs.push(DataRun {
                lcn: Some(current_lcn as u64),
                clusters: count,
            });
        }
    }
    runs
}

#[derive(Clone, Debug)]
pub struct StandardInfo {
    pub created: u64,
    pub modified: u64,
    pub mft_modified: u64,
    pub accessed: u64,
    pub flags: u32,
}

pub fn parse_standard_info(v: &[u8]) -> Option<StandardInfo> {
    if v.len() < 36 {
        return None;
    }
    Some(StandardInfo {
        created: u64::from_le_bytes(v[0x00..0x08].try_into().ok()?),
        modified: u64::from_le_bytes(v[0x08..0x10].try_into().ok()?),
        mft_modified: u64::from_le_bytes(v[0x10..0x18].try_into().ok()?),
        accessed: u64::from_le_bytes(v[0x18..0x20].try_into().ok()?),
        flags: u32::from_le_bytes(v[0x20..0x24].try_into().ok()?),
    })
}

#[derive(Clone, Debug)]
pub struct AttrListEntry {
    pub attr_type: u32,
    pub start_vcn: u64,
    pub record_no: u64,
    pub name: String,
}

/// Parse an NTFS `$ATTRIBUTE_LIST` stream.
pub fn parse_attribute_list(data: &[u8]) -> Vec<AttrListEntry> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 26 <= data.len() {
        let attr_type = u32::from_le_bytes([
            data[pos],
            data[pos + 1],
            data[pos + 2],
            data[pos + 3],
        ]);
        let rec_len = u16::from_le_bytes([data[pos + 4], data[pos + 5]]) as usize;
        if attr_type == 0 || rec_len < 26 || pos.saturating_add(rec_len) > data.len() {
            break;
        }
        let name_len = data[pos + 6] as usize;
        let name_off = data[pos + 7] as usize;
        let start_vcn = u64::from_le_bytes(data[pos + 8..pos + 16].try_into().unwrap_or([0; 8]));
        let mft_ref = u64::from_le_bytes(data[pos + 16..pos + 24].try_into().unwrap_or([0; 8]));
        let record_no = mft_ref & 0x0000_FFFF_FFFF_FFFF;
        let name = if name_len > 0 && name_off.saturating_add(name_len * 2) <= rec_len {
            decode_utf16(&data[pos + name_off..pos + name_off + name_len * 2])
        } else {
            String::new()
        };
        out.push(AttrListEntry {
            attr_type,
            start_vcn,
            record_no,
            name,
        });
        pos += rec_len;
    }
    out
}

/// Decompress an NTFS LZNT1 compressed buffer (MS-XCA 2.5).
pub fn decompress_lznt1(src: &[u8], expected_len: usize) -> Result<Vec<u8>, String> {
    let mut out: Vec<u8> = Vec::with_capacity(expected_len);
    let mut pos = 0usize;
    while pos + 2 <= src.len() && out.len() < expected_len {
        let header = u16::from_le_bytes([src[pos], src[pos + 1]]);
        pos += 2;
        if header == 0 {
            break;
        }
        let chunk_len = ((header & 0x0FFF) as usize) + 1;
        let is_compressed = (header & 0x8000) != 0;
        let chunk_end = pos.saturating_add(chunk_len);
        if chunk_end > src.len() {
            return Err(crate::i18n::tr("ErrLznt1Bounds").to_string());
        }
        if !is_compressed {
            let take = chunk_len.min(expected_len - out.len());
            out.extend_from_slice(&src[pos..pos + take]);
            pos = chunk_end;
            continue;
        }
        let chunk_out_start = out.len();
        while pos < chunk_end && out.len() < expected_len {
            let flags = src[pos];
            pos += 1;
            for bit in 0..8u8 {
                if pos >= chunk_end || out.len() >= expected_len {
                    break;
                }
                if (flags & (1 << bit)) == 0 {
                    out.push(src[pos]);
                    pos += 1;
                } else {
                    if pos + 2 > chunk_end {
                        return Err(crate::i18n::tr("ErrLznt1Token").to_string());
                    }
                    let token = u16::from_le_bytes([src[pos], src[pos + 1]]);
                    pos += 2;
                    let rel = out.len() - chunk_out_start;
                    let mut disp_bits = 4u32;
                    let mut i = rel.saturating_sub(1);
                    while i >= 0x10 {
                        disp_bits += 1;
                        i >>= 1;
                    }
                    if disp_bits > 12 {
                        disp_bits = 12;
                    }
                    let len_bits = 16 - disp_bits;
                    let len_mask = (1u16 << len_bits) - 1;
                    let length = ((token & len_mask) as usize) + 3;
                    let disp = ((token >> len_bits) as usize) + 1;
                    if disp > out.len() - chunk_out_start {
                        return Err(crate::i18n::tr("ErrLznt1Offset").to_string());
                    }
                    for _ in 0..length {
                        if out.len() >= expected_len {
                            break;
                        }
                        let b = out[out.len() - disp];
                        out.push(b);
                    }
                }
            }
        }
        // Pad partially decoded compressed chunk to 4096 bytes if more chunks follow.
        let produced = out.len() - chunk_out_start;
        if produced < 4096 && pos < src.len() && out.len() < expected_len {
            let pad = (4096 - produced).min(expected_len - out.len());
            out.resize(out.len() + pad, 0);
        }
        pos = chunk_end;
    }
    if out.len() < expected_len {
        out.resize(expected_len, 0);
    }
    Ok(out)
}

/// Decode an NTFS `$REPARSE_POINT` attribute (`IO_REPARSE_TAG_SYMLINK` or
/// `IO_REPARSE_TAG_MOUNT_POINT`) into its target path string.
pub fn parse_reparse_point(data: &[u8]) -> Option<String> {
    if data.len() < 16 {
        return None;
    }
    let tag = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let (sub_off, sub_len, print_off, print_len, base) = match tag {
        // IO_REPARSE_TAG_SYMLINK: header 20 bytes
        0xA000_000C if data.len() >= 20 => (
            u16::from_le_bytes([data[8], data[9]]) as usize,
            u16::from_le_bytes([data[10], data[11]]) as usize,
            u16::from_le_bytes([data[12], data[13]]) as usize,
            u16::from_le_bytes([data[14], data[15]]) as usize,
            20usize,
        ),
        // IO_REPARSE_TAG_MOUNT_POINT (junction): header 16 bytes
        0xA000_0003 => (
            u16::from_le_bytes([data[8], data[9]]) as usize,
            u16::from_le_bytes([data[10], data[11]]) as usize,
            u16::from_le_bytes([data[12], data[13]]) as usize,
            u16::from_le_bytes([data[14], data[15]]) as usize,
            16usize,
        ),
        _ => return None,
    };
    let (off, len) = if print_len > 0 {
        (base + print_off, print_len)
    } else if sub_len > 0 {
        (base + sub_off, sub_len)
    } else {
        return None;
    };
    if off.saturating_add(len) > data.len() {
        return None;
    }
    Some(decode_utf16(&data[off..off + len]))
}

pub fn bitmap_bit(bitmap: &[u8], cluster: u64) -> bool {
    let byte_idx = (cluster / 8) as usize;
    match bitmap.get(byte_idx) {
        Some(b) => (b >> (cluster % 8)) & 1 != 0,
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runlist_positive_and_negative_delta() {
        // header 0x11: 1 byte length, 1 byte signed LC delta
        let data = [0x11, 0x04, 0x10, 0x11, 0x02, 0xF0, 0x11, 0x03, 0x01, 0x00];
        let runs = parse_runlist(&data);
        assert_eq!(runs.len(), 3);
        assert_eq!(runs[0], DataRun { lcn: Some(0x10), clusters: 4 });
        assert_eq!(runs[1], DataRun { lcn: Some(0x00), clusters: 2 });
        assert_eq!(runs[2], DataRun { lcn: Some(0x01), clusters: 3 });
    }

    #[test]
    fn runlist_sparse_and_negative() {
        // 1st: len 2 @ +0x20 ; 2nd: len 1 sparse ; 3rd: len 1 @ -0x10
        let data = [0x11, 0x02, 0x20, 0x01, 0x01, 0x11, 0x01, 0xF0, 0x00];
        let runs = parse_runlist(&data);
        assert_eq!(runs.len(), 3);
        assert_eq!(runs[0].lcn, Some(0x20));
        assert_eq!(runs[1].lcn, None);
        assert_eq!(runs[2].lcn, Some(0x10));
    }

    #[test]
    fn fixup_restores_sector_tails() {
        let mut rec = vec![0u8; 1024];
        rec[0..4].copy_from_slice(b"FILE");
        rec[4..6].copy_from_slice(&40u16.to_le_bytes()); // usa_ofs
        rec[6..8].copy_from_slice(&3u16.to_le_bytes()); // usa_count = sectors + 1
        rec[40] = 0xAA;
        rec[41] = 0xBB; // USN
        rec[42] = 0x11;
        rec[43] = 0x22; // saved tail of sector 0
        rec[44] = 0x33;
        rec[45] = 0x44; // saved tail of sector 1
        rec[510] = 0xAA;
        rec[511] = 0xBB;
        rec[1022] = 0xAA;
        rec[1023] = 0xBB;
        let fixed = apply_fixups(&rec, 512);
        assert_eq!(&fixed[510..512], &[0x11, 0x22]);
        assert_eq!(&fixed[1022..1024], &[0x33, 0x44]);
    }
}
