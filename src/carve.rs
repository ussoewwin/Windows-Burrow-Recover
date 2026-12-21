//! Signature carving over free (unallocated) clusters or the whole volume.
//!
//! Supported formats with a known terminator: ZIP (PK local header + EOCD),
//! PNG (IHDR .. IEND), JPEG (FFD8FF .. FFD9), PDF (%PDF- .. %%EOF).
//! Carving also works after TRIM in the sense that whatever survives in the
//! returned clusters is detected and extracted; erased clusters simply match
//! nothing.

use std::collections::HashSet;
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use memchr::memmem::{self, Finder};

use crate::recover::{unique_path, RecoverProgress, RecoveredFile, RecoverReport};
use crate::scan::{open_and_boot, read_bitmap, read_mft_runlist, CANCELLED};
use crate::volume::Volume;

pub const MAX_CARVE_HITS: usize = 4000;

const SIG_ZIP: &[u8] = b"PK\x03\x04";
const SIG_EOCD: &[u8] = b"PK\x05\x06";
const SIG_PNG: &[u8] = b"\x89PNG\r\n\x1a\n";
const SIG_JPG: &[u8] = b"\xFF\xD8\xFF";
const SIG_PDF: &[u8] = b"%PDF-";

#[derive(Clone, Debug)]
pub struct CarveHit {
    pub kind: &'static str,
    pub ext: &'static str,
    pub start: u64,
    pub size: u64,
    pub name: String,
}

pub struct CarveProgress {
    pub done: u64,
    pub total: u64,
    pub found: usize,
}

pub struct CarveResult {
    pub hits: Vec<CarveHit>,
    pub scanned_bytes: u64,
}

/// All runs of clusters whose $Bitmap bit is 0 (free).
pub fn free_cluster_runs(bitmap: &[u8], total_clusters: u64) -> Vec<(u64, u64)> {
    let mut runs: Vec<(u64, u64)> = Vec::new();
    let mut run_start: Option<u64> = None;
    let mut c: u64 = 0;
    while c < total_clusters {
        let byte_idx = (c / 8) as usize;
        let byte = bitmap.get(byte_idx).copied().unwrap_or(0xFF);
        if byte == 0xFF {
            if let Some(s) = run_start.take() {
                runs.push((s, c - s));
            }
            let next = ((c / 8) + 1) * 8;
            c = next.min(total_clusters);
        } else if byte == 0x00 {
            if run_start.is_none() {
                run_start = Some(c);
            }
            let next = ((c / 8) + 1) * 8;
            c = next.min(total_clusters);
        } else {
            let used = (byte >> (c % 8)) & 1 != 0;
            if !used {
                if run_start.is_none() {
                    run_start = Some(c);
                }
            } else if let Some(s) = run_start.take() {
                runs.push((s, c - s));
            }
            c += 1;
        }
    }
    if let Some(s) = run_start {
        if s < total_clusters {
            runs.push((s, total_clusters - s));
        }
    }
    runs
}

fn find_forward(
    vol: &Volume,
    from: u64,
    max_len: u64,
    needle: &[u8],
    cancel: &AtomicBool,
) -> Option<u64> {
    if needle.is_empty() {
        return None;
    }
    let volume_end = if vol.size > 0 { vol.size } else { u64::MAX };
    let limit = from.saturating_add(max_len).min(volume_end);
    let chunk = 4 * 1024 * 1024u64;
    let mut pos = from;
    let mut tail: Vec<u8> = Vec::new();
    while pos < limit {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        let n = chunk.min(limit - pos) as usize;
        let mut buf = vec![0u8; n];
        let got = vol.read_at(pos, &mut buf).ok()?;
        buf.truncate(got);
        let base = pos.saturating_sub(tail.len() as u64);
        let mut combined = Vec::with_capacity(tail.len() + buf.len());
        combined.extend_from_slice(&tail);
        combined.extend_from_slice(&buf);
        for p in memmem::find_iter(&combined, needle) {
            let abs = base + p as u64;
            if abs >= from && abs < pos + got as u64 {
                return Some(abs);
            }
        }
        if got == 0 {
            break;
        }
        let keep = (needle.len() - 1).min(combined.len());
        tail = combined[combined.len() - keep..].to_vec();
        pos += got as u64;
        if got < n {
            break;
        }
    }
    None
}

fn zip_size(vol: &Volume, abs: u64, max_size: u64, cancel: &AtomicBool) -> Option<u64> {
    let mut h = [0u8; 30];
    if vol.read_at(abs, &mut h).ok()? < 30 {
        return None;
    }
    let version = u16::from_le_bytes([h[4], h[5]]);
    let method = u16::from_le_bytes([h[8], h[9]]);
    let fnlen = u16::from_le_bytes([h[26], h[27]]) as usize;
    let extralen = u16::from_le_bytes([h[28], h[29]]) as usize;
    if version > 100 || method > 99 || fnlen == 0 || fnlen > 1024 || extralen > 4096 {
        return None;
    }
    let eocd = find_forward(vol, abs + 4, max_size, SIG_EOCD, cancel)?;
    if eocd <= abs {
        return None;
    }
    let mut e = [0u8; 22];
    if vol.read_at(eocd, &mut e).ok()? < 22 || &e[0..4] != SIG_EOCD {
        return None;
    }
    let comment = u16::from_le_bytes([e[20], e[21]]) as u64;
    let end = eocd.checked_add(22)?.checked_add(comment)?;
    if end <= abs || end - abs > max_size {
        return None;
    }
    Some(end - abs)
}

fn png_size(vol: &Volume, abs: u64, max_size: u64, cancel: &AtomicBool) -> Option<u64> {
    let mut h = [0u8; 33];
    if vol.read_at(abs, &mut h).ok()? < 33 {
        return None;
    }
    if &h[12..16] != b"IHDR" {
        return None;
    }
    let iend = find_forward(vol, abs + 8, max_size, b"IEND", cancel)?;
    let end = iend.checked_add(8)?;
    if end <= abs || end - abs > max_size {
        return None;
    }
    Some(end - abs)
}

fn jpg_size(vol: &Volume, abs: u64, max_size: u64, cancel: &AtomicBool) -> Option<u64> {
    let e = find_forward(vol, abs + 3, max_size, &[0xFF, 0xD9], cancel)?;
    let end = e.checked_add(2)?;
    if end <= abs || end - abs < 4 || end - abs > max_size {
        return None;
    }
    Some(end - abs)
}

fn pdf_size(vol: &Volume, abs: u64, max_size: u64, cancel: &AtomicBool) -> Option<u64> {
    // Require a digit right after "%PDF-" (e.g. %PDF-1.7).
    let mut v = [0u8; 1];
    if vol.read_at(abs + 5, &mut v).ok()? < 1 || !v[0].is_ascii_digit() {
        return None;
    }
    let e = find_forward(vol, abs + 5, max_size, b"%%EOF", cancel)?;
    let mut end = e.checked_add(5)?;
    let mut b1 = [0u8; 1];
    if vol.read_at(end, &mut b1).ok()? == 1 {
        if b1[0] == b'\r' {
            end += 1;
            if vol.read_at(end, &mut b1).ok()? == 1 && b1[0] == b'\n' {
                end += 1;
            }
        } else if b1[0] == b'\n' {
            end += 1;
        }
    }
    if end <= abs || end - abs > max_size {
        return None;
    }
    Some(end - abs)
}

fn push_hit(
    hits: &mut Vec<CarveHit>,
    seen: &mut HashSet<(u64, &'static str)>,
    kind: &'static str,
    ext: &'static str,
    abs: u64,
    size: u64,
) {
    if hits.len() >= MAX_CARVE_HITS {
        return;
    }
    if seen.insert((abs, kind)) {
        hits.push(CarveHit {
            kind,
            ext,
            start: abs,
            size,
            name: format!("carved_{}_{:08X}.{}", kind, abs, ext),
        });
    }
}

pub fn carve_volume(
    volume_path: &str,
    free_only: bool,
    max_size: u64,
    cancel: &AtomicBool,
    progress: &dyn Fn(CarveProgress),
) -> Result<CarveResult, String> {
    let (vol, boot) = open_and_boot(volume_path)?;
    let runs: Vec<(u64, u64)> = if free_only {
        let mft_runs = read_mft_runlist(&vol, &boot)?;
        let bitmap = read_bitmap(&vol, &boot, &mft_runs)?;
        free_cluster_runs(&bitmap, boot.total_clusters)
    } else {
        vec![(0, boot.total_clusters)]
    };
    let total_bytes: u64 = runs
        .iter()
        .map(|(_, c)| c.saturating_mul(boot.cluster_size))
        .sum();

    let f_zip = Finder::new(SIG_ZIP);
    let f_png = Finder::new(SIG_PNG);
    let f_jpg = Finder::new(SIG_JPG);
    let f_pdf = Finder::new(SIG_PDF);

    let mut hits: Vec<CarveHit> = Vec::new();
    let mut seen: HashSet<(u64, &'static str)> = HashSet::new();
    let mut scanned_bytes: u64 = 0;
    let chunk = 4 * 1024 * 1024u64;
    let mut tail: Vec<u8> = Vec::new();

    for &(start_cluster, count) in &runs {
        let base = start_cluster.saturating_mul(boot.cluster_size);
        let run_bytes = count.saturating_mul(boot.cluster_size);
        let mut done = 0u64;
        tail.clear();
        while done < run_bytes {
            if cancel.load(Ordering::Relaxed) {
                return Err(CANCELLED.to_string());
            }
            let n = chunk.min(run_bytes - done);
            let mut buf = vec![0u8; n as usize];
            vol.read_exact_at(base + done, &mut buf)?;
            let chunk_start = base + done;
            let comb_base = chunk_start.saturating_sub(tail.len() as u64);
            let mut combined = Vec::with_capacity(tail.len() + buf.len());
            combined.extend_from_slice(&tail);
            combined.extend_from_slice(&buf);

            for p in f_zip.find_iter(&combined) {
                let abs = comb_base + p as u64;
                if abs >= chunk_start + n {
                    break;
                }
                if seen.contains(&(abs, "zip")) {
                    continue;
                }
                if let Some(size) = zip_size(&vol, abs, max_size, cancel) {
                    push_hit(&mut hits, &mut seen, "zip", "zip", abs, size);
                }
            }
            for p in f_png.find_iter(&combined) {
                let abs = comb_base + p as u64;
                if abs >= chunk_start + n {
                    break;
                }
                if seen.contains(&(abs, "png")) {
                    continue;
                }
                if let Some(size) = png_size(&vol, abs, max_size, cancel) {
                    push_hit(&mut hits, &mut seen, "png", "png", abs, size);
                }
            }
            for p in f_jpg.find_iter(&combined) {
                let abs = comb_base + p as u64;
                if abs >= chunk_start + n {
                    break;
                }
                if seen.contains(&(abs, "jpg")) {
                    continue;
                }
                if let Some(size) = jpg_size(&vol, abs, max_size, cancel) {
                    push_hit(&mut hits, &mut seen, "jpg", "jpg", abs, size);
                }
            }
            for p in f_pdf.find_iter(&combined) {
                let abs = comb_base + p as u64;
                if abs >= chunk_start + n {
                    break;
                }
                if seen.contains(&(abs, "pdf")) {
                    continue;
                }
                if let Some(size) = pdf_size(&vol, abs, max_size, cancel) {
                    push_hit(&mut hits, &mut seen, "pdf", "pdf", abs, size);
                }
            }

            let keep = 7.min(combined.len());
            tail.clear();
            tail.extend_from_slice(&combined[combined.len() - keep..]);
            done += n;
            scanned_bytes += n;
            progress(CarveProgress {
                done: scanned_bytes,
                total: total_bytes,
                found: hits.len(),
            });
        }
    }

    hits.sort_by_key(|h| h.start);
    Ok(CarveResult {
        hits,
        scanned_bytes,
    })
}

pub fn recover_hits(
    volume_path: &str,
    hits: &[CarveHit],
    out_dir: &Path,
    cancel: &AtomicBool,
    progress: &dyn Fn(RecoverProgress),
) -> Result<RecoverReport, String> {
    std::fs::create_dir_all(out_dir).map_err(|e| {
        format!(
            "出力先フォルダを作成できません: {} ({})",
            out_dir.display(),
            e
        )
    })?;
    let (vol, _boot) = open_and_boot(volume_path)?;
    let total = hits.len();
    let mut report = RecoverReport::default();
    let chunk = 4 * 1024 * 1024u64;

    for (idx, h) in hits.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return Err(CANCELLED.to_string());
        }
        progress(RecoverProgress {
            done: idx,
            total,
            current: h.name.clone(),
        });
        let dest = unique_path(out_dir, &h.name);
        let res: Result<u64, String> = (|| {
            let mut f =
                File::create(&dest).map_err(|e| format!("{}: {}", dest.display(), e))?;
            let mut remaining = h.size;
            let mut off = h.start;
            while remaining > 0 {
                if cancel.load(Ordering::Relaxed) {
                    return Err(CANCELLED.to_string());
                }
                let n = chunk.min(remaining) as usize;
                let mut buf = vec![0u8; n];
                vol.read_exact_at(off, &mut buf)?;
                let _ = vol.try_alternates(off, &mut buf, 4096);
                f.write_all(&buf)
                    .map_err(|e| format!("書き込みエラー: {}", e))?;
                off += n as u64;
                remaining -= n as u64;
            }
            f.flush().map_err(|e| format!("書き込みエラー: {}", e))?;
            Ok(h.size)
        })();
        match res {
            Ok(size) => report.files.push(RecoveredFile {
                name: h.name.clone(),
                path: dest.to_string_lossy().to_string(),
                size,
                resident: false,
                clusters_total: 0,
                clusters_data: 0,
                clusters_ff: 0,
                clusters_zero: 0,
                alt_reads: 0,
                alt_path: None,
            }),
            Err(err) => {
                if err == CANCELLED {
                    return Err(err);
                }
                let _ = std::fs::remove_file(&dest);
                report.errors.push((h.name.clone(), err));
            }
        }
    }
    progress(RecoverProgress {
        done: total,
        total,
        current: String::new(),
    });
    Ok(report)
}
