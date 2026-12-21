//! Paged Hex / Text / Image preview source with byte search and structure
//! templates (MBR, GPT, NTFS Boot, FAT Boot, MFT Record, RIFF/AVI).

use memchr::memmem;

use crate::recover::classify_cluster;
use crate::scan::MftEntry;

/// Bytes read for one hex/text preview page.
pub const PREVIEW_MAX: usize = 64 * 1024;
/// Bytes read for decoding an image preview (up to 16 MiB).
pub const IMAGE_PREVIEW_MAX: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug)]
pub enum PreviewSource {
    Entry { volume_path: String, entry: MftEntry },
    RawObject { volume_path: String, total_size: u64 },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HexTemplate {
    Auto,
    Mbr,
    Gpt,
    NtfsBoot,
    FatBoot,
    MftRecord,
    RiffAvi,
}

impl HexTemplate {
    pub const ALL: [HexTemplate; 7] = [
        HexTemplate::Auto,
        HexTemplate::Mbr,
        HexTemplate::Gpt,
        HexTemplate::NtfsBoot,
        HexTemplate::FatBoot,
        HexTemplate::MftRecord,
        HexTemplate::RiffAvi,
    ];

    pub fn label(self) -> &'static str {
        match self {
            HexTemplate::Auto => "Auto",
            HexTemplate::Mbr => "MBR",
            HexTemplate::Gpt => "GPT",
            HexTemplate::NtfsBoot => "NTFS Boot",
            HexTemplate::FatBoot => "FAT Boot",
            HexTemplate::MftRecord => "MFT Record",
            HexTemplate::RiffAvi => "RIFF / AVI",
        }
    }
}

pub struct PreviewData {
    /// Starting byte offset of `bytes` inside the source.
    pub offset: u64,
    pub bytes: Vec<u8>,
    pub total_size: u64,
    pub truncated: bool,
    /// Cluster classification over `bytes`: (data, 0xFF, 0x00).
    pub clusters: (u64, u64, u64),
    pub cluster_size: u64,
}

fn classify_range(bytes: &[u8], cs: u64) -> (u64, u64, u64) {
    let mut data = 0u64;
    let mut ff = 0u64;
    let mut zero = 0u64;
    let csz = cs.max(1) as usize;
    let mut off = 0usize;
    while off + csz <= bytes.len() {
        match classify_cluster(&bytes[off..off + csz]) {
            0 => data += 1,
            1 => ff += 1,
            _ => zero += 1,
        }
        off += csz;
    }
    if off < bytes.len() {
        match classify_cluster(&bytes[off..]) {
            0 => data += 1,
            1 => ff += 1,
            _ => zero += 1,
        }
    }
    (data, ff, zero)
}

/// Read an arbitrary window `[offset, offset + len)` from either a file entry
/// or a raw disk/volume/image object.
pub fn read_source_window(
    source: &PreviewSource,
    offset: u64,
    len: usize,
) -> Result<PreviewData, String> {
    let len = len.max(1);
    match source {
        PreviewSource::RawObject {
            volume_path,
            total_size,
        } => {
            let mut vol = crate::volume::Volume::open(volume_path)?;
            let mut total = *total_size;
            if total == 0 {
                total = vol.total_length().unwrap_or(0);
                if total == 0 {
                    if let Ok(fs) = crate::fsdetect::detect(&vol) {
                        total = fs.volume_size;
                    }
                }
            }
            if total > 0 {
                vol.set_size(total);
            }
            vol.enable_alternates();
            let want = if total > 0 {
                (len as u64).min(total.saturating_sub(offset)) as usize
            } else {
                len
            };
            let mut out = vec![0u8; want];
            if want > 0 {
                let got = vol.read_at(offset, &mut out).map_err(|e| {
                    crate::i18n::trf("ErrRead", &[crate::i18n::Arg::from(e.to_string())])
                })?;
                out.truncate(got);
                let _ = vol.try_alternates(offset, &mut out, 4096);
            }
            let cs = 4096u64;
            let clusters = classify_range(&out, cs);
            let truncated = (offset.saturating_add(out.len() as u64)) < total;
            Ok(PreviewData {
                offset,
                bytes: out,
                total_size: total,
                truncated,
                clusters,
                cluster_size: cs,
            })
        }
        PreviewSource::Entry { volume_path, entry } => {
            read_entry_window(volume_path, entry, offset, len)
        }
    }
}

pub fn read_preview(volume_path: &str, e: &MftEntry, max_bytes: usize) -> Result<PreviewData, String> {
    read_entry_window(volume_path, e, 0, max_bytes)
}

fn read_entry_window(
    volume_path: &str,
    e: &MftEntry,
    start_off: u64,
    max_bytes: usize,
) -> Result<PreviewData, String> {
    let total = if e.size > 0 {
        e.size
    } else {
        e.resident_data.len() as u64
    };
    let max_bytes = max_bytes.max(1);
    let mut out: Vec<u8> = Vec::new();
    let cs: u64;

    if e.resident {
        cs = 4096;
        let s = (start_off as usize).min(e.resident_data.len());
        let n = max_bytes.min(e.resident_data.len().saturating_sub(s));
        out.extend_from_slice(&e.resident_data[s..s + n]);
    } else {
        let (vol, fs) = crate::fsdetect::open_any(volume_path)?;
        cs = fs.unit_size.max(1);
        let want = (max_bytes as u64).min(total.saturating_sub(start_off)) as usize;
        if let Some(bs) = e.byte_start {
            let mut buf = vec![0u8; want];
            let mut ok = false;
            let mut got = 0usize;
            for _ in 0..2 {
                if let Ok(n) = vol.read_at(bs.saturating_add(start_off), &mut buf) {
                    got = n;
                    ok = true;
                    break;
                }
            }
            if ok && got > 0 {
                buf.truncate(got);
                let _ = vol.try_alternates(bs.saturating_add(start_off), &mut buf, cs as usize);
                out = buf;
            }
        } else {
            let mut logical = 0u64;
            let end_off = start_off.saturating_add(want as u64);
            'runs: for run in &e.runs {
                if out.len() >= want {
                    break;
                }
                let run_bytes = run.clusters.saturating_mul(cs);
                let run_end = logical.saturating_add(run_bytes);
                if run_end > start_off && logical < end_off {
                    let s = start_off.max(logical);
                    let t = end_off.min(run_end);
                    let in_run = s - logical;
                    let mut left = t - s;
                    match run.lcn {
                        Some(lcn) => {
                            let mut off = lcn.saturating_mul(cs).saturating_add(in_run);
                            while left > 0 && out.len() < want {
                                let n = (left as usize).min(want - out.len()).min(1024 * 1024);
                                let mut buf = vec![0u8; n];
                                let mut got = 0usize;
                                for _ in 0..2 {
                                    if let Ok(g) = vol.read_at(off, &mut buf) {
                                        got = g;
                                        break;
                                    }
                                }
                                if got == 0 {
                                    break 'runs;
                                }
                                buf.truncate(got);
                                let _ = vol.try_alternates(off, &mut buf, cs as usize);
                                out.extend_from_slice(&buf);
                                off += got as u64;
                                left -= got as u64;
                            }
                        }
                        None => {
                            let n = (left as usize).min(want - out.len());
                            out.extend(std::iter::repeat(0u8).take(n));
                        }
                    }
                }
                logical = run_end;
            }
        }
    }
    let clusters = classify_range(&out, cs);
    let truncated = start_off.saturating_add(out.len() as u64) < total;
    Ok(PreviewData {
        offset: start_off,
        bytes: out,
        total_size: total,
        truncated,
        clusters,
        cluster_size: cs,
    })
}

/// Load preview bytes for an entry, decoding images up to `IMAGE_PREVIEW_MAX`
/// before truncating `bytes` to `PREVIEW_MAX` so the hex/text viewer stays fast.
pub fn load_preview_entry(
    volume_path: &str,
    e: &MftEntry,
    is_image: bool,
) -> Result<(PreviewData, Option<(usize, usize, Vec<u8>)>, Option<String>), String> {
    let limit = if is_image {
        IMAGE_PREVIEW_MAX
    } else {
        PREVIEW_MAX
    };
    let mut pv = read_preview(volume_path, e, limit)?;
    let mut decoded = None;
    let mut img_err = None;
    if is_image {
        match decode_image(&pv.bytes) {
            Ok(img) => decoded = Some(img),
            Err(err) => img_err = Some(err),
        }
    }
    if pv.bytes.len() > PREVIEW_MAX {
        pv.bytes.truncate(PREVIEW_MAX);
        pv.truncated = (pv.bytes.len() as u64) < pv.total_size;
    }
    Ok((pv, decoded, img_err))
}

/// Search forward for `needle` inside a `PreviewSource` starting at `from`.
pub fn search_source(
    source: &PreviewSource,
    from: u64,
    needle: &[u8],
    max_bytes: u64,
) -> Result<Option<u64>, String> {
    if needle.is_empty() {
        return Ok(None);
    }
    let block = 1024 * 1024usize;
    let mut pos = from;
    let limit = from.saturating_add(max_bytes);
    let mut tail: Vec<u8> = Vec::new();
    while pos < limit {
        let take = (block as u64).min(limit - pos) as usize;
        let pv = read_source_window(source, pos, take)?;
        if pv.bytes.is_empty() {
            break;
        }
        let base = pos.saturating_sub(tail.len() as u64);
        let mut combined = Vec::with_capacity(tail.len() + pv.bytes.len());
        combined.extend_from_slice(&tail);
        combined.extend_from_slice(&pv.bytes);
        if let Some(p) = memmem::find(&combined, needle) {
            let abs = base + p as u64;
            if abs >= from {
                return Ok(Some(abs));
            }
        }
        let keep = needle.len().saturating_sub(1).min(combined.len());
        tail = combined[combined.len() - keep..].to_vec();
        let got = pv.bytes.len() as u64;
        pos = pos.saturating_add(got);
        if got < take as u64 {
            break;
        }
    }
    Ok(None)
}

/// Decode common disk/file structures for the Hex Viewer template panel.
pub fn decode_template(tmpl: HexTemplate, offset: u64, b: &[u8]) -> Vec<(String, String)> {
    let resolved = if tmpl == HexTemplate::Auto {
        if b.len() >= 11 && &b[3..11] == b"NTFS    " {
            HexTemplate::NtfsBoot
        } else if b.len() >= 8 && &b[0..8] == b"EFI PART" {
            HexTemplate::Gpt
        } else if b.len() >= 48 && &b[0..4] == b"FILE" {
            HexTemplate::MftRecord
        } else if b.len() >= 12 && &b[0..4] == b"RIFF" {
            HexTemplate::RiffAvi
        } else if b.len() >= 512 && b[510] == 0x55 && b[511] == 0xAA && offset == 0 {
            if b[11] != 0 || b[12] != 0 {
                let bps = u16::from_le_bytes([b[11], b[12]]);
                if matches!(bps, 512 | 1024 | 2048 | 4096) && b[13].is_power_of_two() && b[16] <= 2 && b[16] > 0 {
                    HexTemplate::FatBoot
                } else {
                    HexTemplate::Mbr
                }
            } else {
                HexTemplate::Mbr
            }
        } else {
            return Vec::new();
        }
    } else {
        tmpl
    };

    let mut out = Vec::new();
    match resolved {
        HexTemplate::Mbr if b.len() >= 512 => {
            out.push(("Template".into(), "MBR".into()));
            out.push(("Signature".into(), format!("{:02X} {:02X}", b[510], b[511])));
            for i in 0..4 {
                let e = &b[446 + i * 16..446 + (i + 1) * 16];
                let ptype = e[4];
                let lba = u32::from_le_bytes([e[8], e[9], e[10], e[11]]);
                let sec = u32::from_le_bytes([e[12], e[13], e[14], e[15]]);
                out.push((
                    format!("Part {}", i + 1),
                    format!("type=0x{:02X} lba={} sectors={}", ptype, lba, sec),
                ));
            }
        }
        HexTemplate::Gpt if b.len() >= 92 => {
            out.push(("Template".into(), "GPT Header".into()));
            out.push(("Signature".into(), String::from_utf8_lossy(&b[0..8]).to_string()));
            let cur_lba = u64::from_le_bytes(b[24..32].try_into().unwrap());
            let bkp_lba = u64::from_le_bytes(b[32..40].try_into().unwrap());
            let part_lba = u64::from_le_bytes(b[72..80].try_into().unwrap());
            let n_parts = u32::from_le_bytes(b[80..84].try_into().unwrap());
            let ent_sz = u32::from_le_bytes(b[84..88].try_into().unwrap());
            out.push(("Current LBA".into(), format!("{}", cur_lba)));
            out.push(("Backup LBA".into(), format!("{}", bkp_lba)));
            out.push(("Entries LBA".into(), format!("{}", part_lba)));
            out.push(("Entry Count".into(), format!("{}", n_parts)));
            out.push(("Entry Size".into(), format!("{} B", ent_sz)));
        }
        HexTemplate::NtfsBoot if b.len() >= 80 => {
            out.push(("Template".into(), "NTFS Boot".into()));
            out.push(("OEM ID".into(), String::from_utf8_lossy(&b[3..11]).to_string()));
            let bps = u16::from_le_bytes([b[11], b[12]]);
            let spc = b[13];
            let tot = u64::from_le_bytes(b[0x28..0x30].try_into().unwrap());
            let mft = u64::from_le_bytes(b[0x30..0x38].try_into().unwrap());
            let ser = u64::from_le_bytes(b[0x48..0x50].try_into().unwrap());
            out.push(("Bytes/Sector".into(), format!("{}", bps)));
            out.push(("Sectors/Cluster".into(), format!("{}", spc)));
            out.push(("Total Sectors".into(), format!("{}", tot)));
            out.push(("$MFT LCN".into(), format!("{}", mft)));
            out.push(("Serial".into(), format!("{:016X}", ser)));
        }
        HexTemplate::FatBoot if b.len() >= 64 => {
            out.push(("Template".into(), "FAT Boot".into()));
            let bps = u16::from_le_bytes([b[11], b[12]]);
            let spc = b[13];
            let res = u16::from_le_bytes([b[14], b[15]]);
            let nfats = b[16];
            out.push(("OEM".into(), String::from_utf8_lossy(&b[3..11]).to_string()));
            out.push(("Bytes/Sector".into(), format!("{}", bps)));
            out.push(("Sectors/Cluster".into(), format!("{}", spc)));
            out.push(("Reserved".into(), format!("{}", res)));
            out.push(("FAT Count".into(), format!("{}", nfats)));
        }
        HexTemplate::MftRecord if b.len() >= 48 => {
            out.push(("Template".into(), "MFT Record".into()));
            let seq = u16::from_le_bytes([b[0x10], b[0x11]]);
            let flags = u16::from_le_bytes([b[0x16], b[0x17]]);
            let used = u32::from_le_bytes([b[0x18], b[0x19], b[0x1A], b[0x1B]]);
            let rec_no = u32::from_le_bytes([b[0x2C], b[0x2D], b[0x2E], b[0x2F]]);
            out.push(("Record #".into(), format!("{}", rec_no)));
            out.push(("Seq".into(), format!("{}", seq)));
            out.push(("Flags".into(), format!("0x{:04X} (in_use={} dir={})", flags, flags & 1 != 0, flags & 2 != 0)));
            out.push(("Used Size".into(), format!("{} B", used)));
        }
        HexTemplate::RiffAvi if b.len() >= 12 => {
            out.push(("Template".into(), "RIFF".into()));
            let sz = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
            out.push(("Form".into(), String::from_utf8_lossy(&b[8..12]).to_string()));
            out.push(("Chunk Size".into(), format!("{} B", sz)));
            if b.len() >= 24 && &b[12..16] == b"LIST" {
                let lsz = u32::from_le_bytes([b[16], b[17], b[18], b[19]]);
                out.push(("LIST".into(), format!("{} ({} B)", String::from_utf8_lossy(&b[20..24]), lsz)));
            }
        }
        _ => {}
    }
    out
}

/// One hex-dump row (16 bytes): offset, hex bytes and ASCII column.
pub fn hex_row(offset: u64, bytes: &[u8]) -> (String, String, String) {
    let mut hex = String::with_capacity(48);
    let mut asc = String::with_capacity(16);
    for i in 0..16usize {
        if i < bytes.len() {
            hex.push_str(&format!("{:02X} ", bytes[i]));
            let b = bytes[i];
            asc.push(if (0x20..0x7F).contains(&b) { b as char } else { '.' });
        } else {
            hex.push_str("   ");
            asc.push('.');
        }
        if i == 7 {
            hex.push(' ');
        }
    }
    (format!("{:08X}", offset), hex, asc)
}

/// Decode preview bytes as an image (PNG / JPEG / BMP / GIF) into RGBA.
pub fn decode_image(bytes: &[u8]) -> Result<(usize, usize, Vec<u8>), String> {
    let img = image::load_from_memory(bytes)
        .map_err(|e| crate::i18n::trf("ErrPreviewImage", &[crate::i18n::Arg::from(e.to_string())]))?;
    let rgba = img.to_rgba8();
    let (w, h) = rgba.dimensions();
    Ok((w as usize, h as usize, rgba.into_raw()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_row_formats_16_bytes() {
        let (off, hex, asc) = hex_row(0x100, b"PNG");
        assert_eq!(off, "00000100");
        assert!(hex.starts_with("50 4E 47 "));
        assert_eq!(asc, format!("PNG{}", ".".repeat(13)));
    }

    #[test]
    fn decode_template_ntfs_and_riff() {
        let mut ntfs = vec![0u8; 512];
        ntfs[3..11].copy_from_slice(b"NTFS    ");
        ntfs[11..13].copy_from_slice(&512u16.to_le_bytes());
        ntfs[13] = 8;
        let fields = decode_template(HexTemplate::Auto, 0, &ntfs);
        assert!(fields.iter().any(|(k, v)| k == "Template" && v == "NTFS Boot"));

        let mut riff = vec![0u8; 32];
        riff[0..4].copy_from_slice(b"RIFF");
        riff[4..8].copy_from_slice(&100u32.to_le_bytes());
        riff[8..12].copy_from_slice(b"AVI ");
        let rf = decode_template(HexTemplate::Auto, 0, &riff);
        assert!(rf.iter().any(|(k, v)| k == "Form" && v == "AVI "));
    }
}
