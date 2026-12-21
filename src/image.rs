//! Disk image creation: byte-for-byte copy of a volume / disk (or a range)
//! into an image file. The image can then be scanned like any volume because
//! `Volume::open` / `fsdetect::open_any` accept image file paths.
//!
//! Bad chunks are retried 3 times, then re-read through the alternate raw
//! paths, and finally filled with `bad_fill` and counted (`bad_chunks`), so a
//! failing drive still yields an image of everything readable.

use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use crate::scan::CANCELLED;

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
    let mut out = File::create(out_path).map_err(|e| {
        crate::i18n::trf(
            "ErrImageCreate",
            &[
                crate::i18n::Arg::from(out_path.display().to_string()),
                crate::i18n::Arg::from(e.to_string()),
            ],
        )
    })?;

    let chunk = 4u64 * 1024 * 1024;
    let mut done = 0u64;
    let mut bad_chunks = 0u64;
    progress(ImageProgress { done: 0, total });
    while done < total {
        if cancel.load(Ordering::Relaxed) {
            let _ = out.flush();
            return Err(CANCELLED.to_string());
        }
        let want = chunk.min(total - done) as usize;
        let mut buf = vec![0u8; want];
        let pos = start + done;
        let mut ok = false;
        for _ in 0..3 {
            if vol.read_exact_at(pos, &mut buf).is_ok() {
                ok = true;
                break;
            }
        }
        if ok {
            let _ = vol.try_alternates(pos, &mut buf, unit as usize);
        } else {
            for b in buf.iter_mut() {
                *b = bad_fill;
            }
            if vol.try_alternates(pos, &mut buf, unit as usize).is_none() {
                bad_chunks += 1;
            }
        }
        out.write_all(&buf)
            .map_err(|e| crate::i18n::trf("ErrWrite", &[crate::i18n::Arg::from(e.to_string())]))?;
        done += want as u64;
        progress(ImageProgress { done, total });
    }
    out.flush()
        .map_err(|e| crate::i18n::trf("ErrWrite", &[crate::i18n::Arg::from(e.to_string())]))?;
    Ok(ImageReport {
        bytes: total,
        bad_chunks,
        elapsed_s: t0.elapsed().as_secs_f64(),
    })
}
