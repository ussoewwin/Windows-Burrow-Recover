//! Disk image creation: byte-for-byte copy of a volume / disk (or a range)
//! into an image file. The image can then be scanned like any volume because
//! `Volume::open` / `fsdetect::open_any` accept image file paths.
//!
//! Bad chunks are retried 3 times, then re-read through the alternate raw
//! paths, and finally filled with `bad_fill` and counted (`bad_chunks`), so a
//! failing drive still yields an image of everything readable.

use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use crate::scan::CANCELLED;

const SMAP_MAGIC: &[u8; 8] = b"BRSMAP01";

#[derive(Clone, Debug)]
pub struct ImageOptions {
    pub bad_fill: u8,
    pub retries: u32,
    pub resume: bool,
    pub multipass: bool,
    pub map_path: Option<PathBuf>,
}

impl Default for ImageOptions {
    fn default() -> Self {
        ImageOptions {
            bad_fill: 0,
            retries: 3,
            resume: false,
            multipass: false,
            map_path: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SectorMap {
    pub total_bytes: u64,
    pub chunk_size: u64,
    /// Per-chunk state: 0 = pending, 1 = ok, 2 = bad.
    pub states: Vec<u8>,
}

impl SectorMap {
    pub fn new(total_bytes: u64, chunk_size: u64) -> Self {
        let cs = chunk_size.max(512);
        let n = ((total_bytes + cs - 1) / cs) as usize;
        SectorMap {
            total_bytes,
            chunk_size: cs,
            states: vec![0u8; n],
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let mut buf = Vec::with_capacity(24 + self.states.len());
        buf.extend_from_slice(SMAP_MAGIC);
        buf.extend_from_slice(&self.total_bytes.to_le_bytes());
        buf.extend_from_slice(&self.chunk_size.to_le_bytes());
        buf.extend_from_slice(&self.states);
        std::fs::write(path, &buf).map_err(|e| {
            crate::i18n::trf("ErrWrite", &[crate::i18n::Arg::from(e.to_string())])
        })
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let buf = std::fs::read(path).map_err(|e| {
            crate::i18n::trf("ErrRead", &[crate::i18n::Arg::from(e.to_string())])
        })?;
        if buf.len() < 24 || &buf[0..8] != SMAP_MAGIC {
            return Err(crate::i18n::tr("ErrRead").to_string());
        }
        let total_bytes = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        let chunk_size = u64::from_le_bytes(buf[16..24].try_into().unwrap());
        Ok(SectorMap {
            total_bytes,
            chunk_size: chunk_size.max(512),
            states: buf[24..].to_vec(),
        })
    }
}

pub struct ImageProgress {
    pub done: u64,
    pub total: u64,
}

#[derive(Clone, Debug, Default)]
pub struct ImageReport {
    pub bytes: u64,
    pub bad_chunks: u64,
    pub elapsed_s: f64,
}

/// Create an image of `volume_path` (whole object, or `start..start+len` when
/// a range is given) written to `out_path`.
pub fn create_image(
    volume_path: &str,
    out_path: &Path,
    range: Option<(u64, u64)>,
    bad_fill: u8,
    cancel: &AtomicBool,
    progress: &dyn Fn(ImageProgress),
) -> Result<ImageReport, String> {
    let opts = ImageOptions {
        bad_fill,
        ..ImageOptions::default()
    };
    create_image_with_options(volume_path, out_path, range, &opts, cancel, progress)
}

/// Resumable, multi-pass imaging with optional `.smap` sector map persistence.
pub fn create_image_with_options(
    volume_path: &str,
    out_path: &Path,
    range: Option<(u64, u64)>,
    opts: &ImageOptions,
    cancel: &AtomicBool,
    progress: &dyn Fn(ImageProgress),
) -> Result<ImageReport, String> {
    let t0 = Instant::now();
    let mut vol = crate::volume::Volume::open(volume_path)?;
    let mut unit = 4096u64;
    let mut detected_size = 0u64;
    if let Ok(fs) = crate::fsdetect::detect(&vol) {
        vol.set_alignment(fs.sector_size as u64);
        unit = fs.unit_size.max(512);
        detected_size = fs.volume_size;
    }
    let vol_size = if vol.limit > 0 {
        vol.total_length().unwrap_or(vol.limit)
    } else if detected_size > 0 {
        detected_size
    } else {
        vol.total_length().unwrap_or(0)
    };
    vol.set_size(vol_size);
    vol.enable_alternates();
    let (start, total) = match range {
        Some((o, l)) => (o, l.min(vol_size.saturating_sub(o))),
        None => (0, vol_size),
    };
    if total == 0 {
        return Err(crate::i18n::tr("ErrImageSize").to_string());
    }
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                crate::i18n::trf(
                    "ErrOutDirCreate",
                    &[
                        crate::i18n::Arg::from(parent.display().to_string()),
                        crate::i18n::Arg::from(e.to_string()),
                    ],
                )
            })?;
        }
    }
    let mut out = if opts.resume {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(out_path)
    } else {
        File::create(out_path)
    }
    .map_err(|e| {
        crate::i18n::trf(
            "ErrImageCreate",
            &[
                crate::i18n::Arg::from(out_path.display().to_string()),
                crate::i18n::Arg::from(e.to_string()),
            ],
        )
    })?;

    let chunk = 4u64 * 1024 * 1024;
    let map_path = opts.map_path.clone();
    let mut smap = if opts.resume {
        map_path
            .as_ref()
            .and_then(|p| SectorMap::load(p).ok())
            .filter(|m| m.total_bytes == total && m.chunk_size == chunk)
            .unwrap_or_else(|| SectorMap::new(total, chunk))
    } else {
        SectorMap::new(total, chunk)
    };
    let retries = opts.retries.max(1);
    let mut done = 0u64;
    let mut idx = 0usize;
    progress(ImageProgress { done: 0, total });

    // Pass 1: sequential copy (skipping chunks already marked ok when resuming).
    while done < total {
        if cancel.load(Ordering::Relaxed) {
            let _ = out.flush();
            if let Some(mp) = &map_path {
                let _ = smap.save(mp);
            }
            return Err(CANCELLED.to_string());
        }
        let want = chunk.min(total - done) as usize;
        if opts.resume && smap.states.get(idx).copied() == Some(1) {
            done += want as u64;
            idx += 1;
            progress(ImageProgress { done, total });
            continue;
        }
        let mut buf = vec![0u8; want];
        let pos = start + done;
        let mut ok = false;
        for _ in 0..retries {
            if vol.read_exact_at(pos, &mut buf).is_ok() {
                ok = true;
                break;
            }
        }
        let chunk_ok = if ok {
            let _ = vol.try_alternates(pos, &mut buf, unit as usize);
            true
        } else {
            for b in buf.iter_mut() {
                *b = opts.bad_fill;
            }
            vol.try_alternates(pos, &mut buf, unit as usize).is_some()
        };
        out.seek(SeekFrom::Start(done))
            .map_err(|e| crate::i18n::trf("ErrWrite", &[crate::i18n::Arg::from(e.to_string())]))?;
        out.write_all(&buf)
            .map_err(|e| crate::i18n::trf("ErrWrite", &[crate::i18n::Arg::from(e.to_string())]))?;
        if let Some(st) = smap.states.get_mut(idx) {
            *st = if chunk_ok { 1 } else { 2 };
        }
        if idx % 16 == 0 {
            if let Some(mp) = &map_path {
                let _ = smap.save(mp);
            }
        }
        done += want as u64;
        idx += 1;
        progress(ImageProgress { done, total });
    }

    // Pass 2 (optional multi-pass): retry bad chunks in 64 KiB sub-blocks.
    if opts.multipass {
        let sub = 64 * 1024usize;
        for i in 0..smap.states.len() {
            if smap.states[i] != 2 {
                continue;
            }
            if cancel.load(Ordering::Relaxed) {
                let _ = out.flush();
                if let Some(mp) = &map_path {
                    let _ = smap.save(mp);
                }
                return Err(CANCELLED.to_string());
            }
            let c_off = (i as u64) * chunk;
            let want = chunk.min(total.saturating_sub(c_off)) as usize;
            let mut buf = vec![opts.bad_fill; want];
            let mut all_good = true;
            let mut off = 0usize;
            while off < want {
                let take = sub.min(want - off);
                let slice = &mut buf[off..off + take];
                let pos = start + c_off + off as u64;
                let mut s_ok = false;
                for _ in 0..(retries + 2) {
                    if let Ok(n) = vol.read_at(pos, slice) {
                        if n == take {
                            s_ok = true;
                            break;
                        }
                    }
                }
                if s_ok {
                    let _ = vol.try_alternates(pos, slice, unit as usize);
                } else {
                    slice.fill(opts.bad_fill);
                    if vol.try_alternates(pos, slice, unit as usize).is_none() {
                        all_good = false;
                    }
                }
                off += take;
            }
            out.seek(SeekFrom::Start(c_off))
                .map_err(|e| crate::i18n::trf("ErrWrite", &[crate::i18n::Arg::from(e.to_string())]))?;
            out.write_all(&buf)
                .map_err(|e| crate::i18n::trf("ErrWrite", &[crate::i18n::Arg::from(e.to_string())]))?;
            if all_good {
                smap.states[i] = 1;
            }
        }
    }

    out.flush()
        .map_err(|e| crate::i18n::trf("ErrWrite", &[crate::i18n::Arg::from(e.to_string())]))?;
    if let Some(mp) = &map_path {
        let _ = smap.save(mp);
    }
    let bad_chunks = smap.states.iter().filter(|&&s| s == 2).count() as u64;
    Ok(ImageReport {
        bytes: total,
        bad_chunks,
        elapsed_s: t0.elapsed().as_secs_f64(),
    })
}
