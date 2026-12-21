//! Live fragment salvage: repeated passes over the free clusters that copy the
//! area around each keyword hit to disk immediately, so fragments are secured
//! while TRIM erasure is still in progress on an SSD.

use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use memchr::memmem;

use crate::carve::free_cluster_runs;
use crate::recover::unique_path;
use crate::scan::{read_bitmap, read_mft_runlist, CANCELLED};

pub const MAX_SALVAGE_SAVED: usize = 256;

#[derive(Clone, Debug)]
pub struct SalvageOptions {
    pub needle: String,
    pub passes: u32,
    pub back_bytes: u64,
    pub forward_bytes: u64,
    pub free_only: bool,
    pub search_utf16: bool,
}

#[derive(Clone, Debug)]
pub struct SalvageSaved {
    pub pass: u32,
    pub hit_offset: u64,
    pub file: String,
    pub saved_bytes: u64,
}

#[derive(Clone, Debug)]
pub struct SalvageProgress {
    pub pass: u32,
    pub passes: u32,
    pub scanned: u64,
    pub total: u64,
    pub hits: usize,
    pub saved: usize,
    pub saved_item: Option<SalvageSaved>,
}

pub struct SalvageResult {
    pub saved: Vec<SalvageSaved>,
    pub hits: usize,
    pub scanned_bytes: u64,
    /// Hits that were not saved because `MAX_SALVAGE_SAVED` was reached.
    pub skipped: usize,
}

fn build_needles(opts: &SalvageOptions) -> Vec<Vec<u8>> {
    let mut needles: Vec<Vec<u8>> = Vec::new();
    let s = opts.needle.as_str();
    if s.is_empty() {
        return needles;
    }
    needles.push(s.as_bytes().to_vec());
    if opts.search_utf16 {
        let mut utf16: Vec<u8> = Vec::with_capacity(s.len() * 2);
        for u in s.encode_utf16() {
            utf16.extend_from_slice(&u.to_le_bytes());
        }
        if !needles.contains(&utf16) {
            needles.push(utf16);
        }
    }
    needles
}

/// Run `passes` scans over the free clusters (or whole volume). Every keyword
/// hit triggers an immediate write of `[hit - back, hit + forward]` before the
/// scan continues.
pub fn salvage_volume(
    volume_path: &str,
    opts: &SalvageOptions,
    out_dir: &Path,
    cancel: &AtomicBool,
    progress: &dyn Fn(SalvageProgress),
) -> Result<SalvageResult, String> {
    std::fs::create_dir_all(out_dir).map_err(|e| {
        crate::i18n::trf(
            "ErrOutDirCreate",
            &[
                crate::i18n::Arg::from(out_dir.display().to_string()),
                crate::i18n::Arg::from(e.to_string()),
            ],
        )
    })?;
    let (vol, fs) = crate::fsdetect::open_any(volume_path)?;
    let unit = fs.unit_size.max(512);
    let runs: Vec<(u64, u64)> = if fs.kind == crate::fsdetect::FsKind::Ntfs && opts.free_only {
        let boot = fs
            .boot
            .clone()
            .ok_or_else(|| "NTFS boot information missing".to_string())?;
        let mft_runs = read_mft_runlist(&vol, &boot)?;
        let bitmap = read_bitmap(&vol, &boot, &mft_runs)?;
        free_cluster_runs(&bitmap, boot.total_clusters)
    } else {
        vec![(0, (fs.volume_size / unit).max(1))]
    };
    let total_bytes: u64 = runs
        .iter()
        .map(|(_, c)| c.saturating_mul(unit))
        .sum();
    let passes = opts.passes.max(1);
    let grand_total = total_bytes.saturating_mul(passes as u64);
    let needles = build_needles(opts);
    if needles.is_empty() {
        return Err(crate::i18n::tr("ErrNeedleEmpty").to_string());
    }
    let max_needle = needles.iter().map(|n| n.len()).max().unwrap_or(1);

    let chunk = 4 * 1024 * 1024u64;
    let mut saved: Vec<SalvageSaved> = Vec::new();
    let mut saved_intervals: Vec<(u64, u64)> = Vec::new();
    let mut total_hits = 0usize;
    let mut skipped = 0usize;
    let mut scanned_total = 0u64;
    let vol_size = vol.size;

    for pass in 1..=passes {
        if cancel.load(Ordering::Relaxed) {
            return Err(CANCELLED.to_string());
        }
        let mut pass_hits = 0usize;
        for &(start_cluster, count) in &runs {
            let base = start_cluster.saturating_mul(unit);
            let run_bytes = count.saturating_mul(unit);
            let mut done = 0u64;
            let mut tail: Vec<u8> = Vec::new();
            while done < run_bytes {
                if cancel.load(Ordering::Relaxed) {
                    return Err(CANCELLED.to_string());
                }
                let n = chunk.min(run_bytes - done);
                let mut buf = vec![0u8; n as usize];
                let mut ok = false;
                for _ in 0..3 {
                    if vol.read_exact_at(base + done, &mut buf).is_ok() {
                        ok = true;
                        break;
                    }
                }
                if ok {
                    let _ = vol.try_alternates(base + done, &mut buf, unit as usize);
                } else {
                    let sub = 64 * 1024usize;
                    let mut off = 0usize;
                    while off < buf.len() {
                        if cancel.load(Ordering::Relaxed) {
                            return Err(CANCELLED.to_string());
                        }
                        let take = sub.min(buf.len() - off);
                        let slice = &mut buf[off..off + take];
                        let pos = base + done + off as u64;
                        let mut s_ok = false;
                        for _ in 0..2 {
                            if let Ok(r) = vol.read_at(pos, slice) {
                                if r == take {
                                    s_ok = true;
                                    break;
                                }
                            }
                        }
                        if s_ok {
                            let _ = vol.try_alternates(pos, slice, unit as usize);
                        } else {
                            slice.fill(0);
                            let _ = vol.try_alternates(pos, slice, unit as usize);
                        }
                        off += take;
                    }
                }
                let chunk_start = base + done;
                let comb_base = chunk_start.saturating_sub(tail.len() as u64);
                let mut combined = Vec::with_capacity(tail.len() + buf.len());
                combined.extend_from_slice(&tail);
                combined.extend_from_slice(&buf);

                for needle in &needles {
                    for p in memmem::find_iter(&combined, needle) {
                        let abs = comb_base + p as u64;
                        if abs >= chunk_start + n {
                            break;
                        }
                        pass_hits += 1;
                        if saved_intervals.iter().any(|&(s, e)| abs >= s && abs < e) {
                            continue;
                        }
                        if saved.len() >= MAX_SALVAGE_SAVED {
                            skipped += 1;
                            continue;
                        }
                        let win_start = abs.saturating_sub(opts.back_bytes);
                        let mut win_end = abs.saturating_add(opts.forward_bytes);
                        if vol_size > 0 {
                            win_end = win_end.min(vol_size);
                        }
                        if win_end <= win_start {
                            continue;
                        }
                        let file_name = format!("salvage_p{}_{:012X}.bin", pass, abs);
                        let dest = unique_path(out_dir, &file_name);
                        let written = (|| -> Result<u64, String> {
                            let mut f = File::create(&dest)
                                .map_err(|e| format!("{}: {}", dest.display(), e))?;
                            let mut pos = win_start;
                            let mut written = 0u64;
                            while pos < win_end {
                                let take = chunk.min(win_end - pos) as usize;
                                let mut b = vec![0u8; take];
                                let mut got = 0usize;
                                while got < take {
                                    let r = vol
                                        .read_at(pos + got as u64, &mut b[got..])
                                        .map_err(|e| crate::i18n::trf("ErrRead", &[crate::i18n::Arg::from(e.to_string())]))?;
                                    if r == 0 {
                                        break;
                                    }
                                    got += r;
                                }
                                if got == 0 {
                                    break;
                                }
                                f.write_all(&b[..got])
                                    .map_err(|e| crate::i18n::trf("ErrWrite", &[crate::i18n::Arg::from(e.to_string())]))?;
                                written += got as u64;
                                pos += got as u64;
                                if got < take {
                                    break;
                                }
                            }
                            f.flush().map_err(|e| crate::i18n::trf("ErrWrite", &[crate::i18n::Arg::from(e.to_string())]))?;
                            Ok(written)
                        })();
                        match written {
                            Ok(bytes) => {
                                saved_intervals.push((win_start, win_end));
                                let item = SalvageSaved {
                                    pass,
                                    hit_offset: abs,
                                    file: dest.to_string_lossy().to_string(),
                                    saved_bytes: bytes,
                                };
                                saved.push(item.clone());
                                progress(SalvageProgress {
                                    pass,
                                    passes,
                                    scanned: scanned_total,
                                    total: grand_total,
                                    hits: total_hits + pass_hits,
                                    saved: saved.len(),
                                    saved_item: Some(item),
                                });
                            }
                            Err(_) => {
                                let _ = std::fs::remove_file(&dest);
                            }
                        }
                    }
                }

                let keep = (max_needle.saturating_sub(1)).min(combined.len());
                tail.clear();
                tail.extend_from_slice(&combined[combined.len() - keep..]);
                done += n;
                scanned_total += n;
                progress(SalvageProgress {
                    pass,
                    passes,
                    scanned: scanned_total,
                    total: grand_total,
                    hits: total_hits + pass_hits,
                    saved: saved.len(),
                    saved_item: None,
                });
            }
        }
        total_hits += pass_hits;
    }

    Ok(SalvageResult {
        saved,
        hits: total_hits,
        scanned_bytes: scanned_total,
        skipped,
    })
}
