//! Preview source for a single entry: reads the first bytes of the file
//! (resident data, data runs or a raw byte range) so the UI can show a hex /
//! text preview and estimate recovery success before recovering.
//!
//! Images can also be decoded (PNG / JPEG / BMP / GIF) to judge whether the
//! content survived.

use crate::recover::classify_cluster;
use crate::scan::MftEntry;

/// Bytes read for one hex/text preview.
pub const PREVIEW_MAX: usize = 64 * 1024;
/// Bytes read for decoding an image preview (up to 16 MiB).
pub const IMAGE_PREVIEW_MAX: usize = 16 * 1024 * 1024;

pub struct PreviewData {
    /// Preview bytes (start of the file).
    pub bytes: Vec<u8>,
    /// Total file size.
    pub total_size: u64,
    /// True when only the first part of the file is included.
    pub truncated: bool,
    /// Cluster classification over the previewed range: (data, 0xFF, 0x00).
    pub clusters: (u64, u64, u64),
    pub cluster_size: u64,
}

/// Read the first `max_bytes` of the entry's data.
pub fn read_preview(volume_path: &str, e: &MftEntry, max_bytes: usize) -> Result<PreviewData, String> {
    let (vol, fs) = crate::fsdetect::open_any(volume_path)?;
    let cs = fs.unit_size.max(1);
    let total = if e.size > 0 {
        e.size
    } else {
        e.resident_data.len() as u64
    };
    let max_bytes = max_bytes.max(1);
    let want = (max_bytes as u64).min(total.max(1)) as usize;
    let mut out: Vec<u8> = Vec::with_capacity(want);

    if e.resident {
        let n = want.min(e.resident_data.len());
        out.extend_from_slice(&e.resident_data[..n]);
    } else if let Some(bs) = e.byte_start {
        let mut buf = vec![0u8; want];
        let mut ok = false;
        let mut got = 0usize;
        for _ in 0..2 {
            if let Ok(n) = vol.read_at(bs, &mut buf) {
                got = n;
                ok = true;
                break;
            }
        }
        if ok && got > 0 {
            buf.truncate(got);
            let _ = vol.try_alternates(bs, &mut buf, cs as usize);
            out = buf;
        }
    } else {
        'runs: for run in &e.runs {
            if out.len() >= want {
                break;
            }
            let run_bytes = run.clusters.saturating_mul(cs);
            match run.lcn {
                Some(lcn) => {
                    let mut off = lcn.saturating_mul(cs);
                    let mut left = run_bytes;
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
                    // Sparse run: zeros.
                    let n = (run_bytes as usize).min(want - out.len());
                    out.extend(std::iter::repeat(0u8).take(n));
                }
            }
        }
    }

    let mut data = 0u64;
    let mut ff = 0u64;
    let mut zero = 0u64;
    let csz = cs.max(1) as usize;
    let mut off = 0usize;
    while off + csz <= out.len() {
        match classify_cluster(&out[off..off + csz]) {
            0 => data += 1,
            1 => ff += 1,
            _ => zero += 1,
        }
        off += csz;
    }
    if off < out.len() {
        match classify_cluster(&out[off..]) {
            0 => data += 1,
            1 => ff += 1,
            _ => zero += 1,
        }
    }
    let truncated = (out.len() as u64) < total;
    Ok(PreviewData {
        bytes: out,
        total_size: total,
        truncated,
        clusters: (data, ff, zero),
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
}
