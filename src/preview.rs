//! Preview source for a single entry: reads the first bytes of the file
//! (resident data, data runs or a raw byte range) so the UI can show a hex /
//! text preview and estimate recovery success before recovering.
//!
//! Images can also be decoded (PNG / JPEG / BMP / GIF) to judge whether the
//! content survived.

use crate::recover::classify_cluster;
use crate::scan::MftEntry;

/// Bytes read for one preview.
pub const PREVIEW_MAX: usize = 64 * 1024;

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
        let n = vol.read_at(bs, &mut buf).unwrap_or(0);
        buf.truncate(n);
        out = buf;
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
                        let got = vol.read_at(off, &mut buf).unwrap_or(0);
                        if got == 0 {
                            break 'runs;
                        }
                        out.extend_from_slice(&buf[..got]);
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
    let truncated = (out.len() as u64) < total;
    Ok(PreviewData {
        bytes: out,
        total_size: total,
        truncated,
        clusters: (data, ff, zero),
        cluster_size: cs,
    })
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
    let img = image::load_from_memory(bytes).map_err(|e| format!("画像として解釈できません: {}", e))?;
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
