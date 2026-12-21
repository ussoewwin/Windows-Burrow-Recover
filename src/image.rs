//! Disk image creation: byte-for-byte copy of a volume / disk (or a range)
//! into an image file. The image can then be scanned like any volume because
//! `Volume::open` / `fsdetect::open_any` accept image file paths.
//!
//! Bad chunks are retried 3 times, then re-read through the alternate raw
//! paths, and finally filled with 0x00 and counted (`bad_chunks`), so a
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
    cancel: &AtomicBool,
    progress: &dyn Fn(ImageProgress),
) -> Result<ImageReport, String> {
    let t0 = Instant::now();
    let (vol, fs) = crate::fsdetect::open_any(volume_path)?;
    let vol_size = if fs.volume_size > 0 {
        fs.volume_size
    } else if vol.limit > 0 {
        // Range target (`path@offset+size`) with an unrecognized filesystem:
        // the explicit range length is the object size, never the whole disk.
        vol.limit
    } else {
        vol.total_length().unwrap_or(0)
    };
    let (start, total) = match range {
        Some((o, l)) => (o, l.min(vol_size.saturating_sub(o))),
        None => (0, vol_size),
    };
    if total == 0 {
        return Err("イメージ対象のサイズを取得できません".to_string());
    }
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("出力先フォルダを作成できません: {} ({})", parent.display(), e))?;
        }
    }
    let mut out = File::create(out_path)
        .map_err(|e| format!("イメージファイルを作成できません: {} ({})", out_path.display(), e))?;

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
            let _ = vol.try_alternates(pos, &mut buf, fs.unit_size.max(512) as usize);
        } else {
            for b in buf.iter_mut() {
                *b = 0;
            }
            let _ = vol.try_alternates(pos, &mut buf, fs.unit_size.max(512) as usize);
            bad_chunks += 1;
        }
        out.write_all(&buf)
            .map_err(|e| format!("書き込みエラー: {}", e))?;
        done += want as u64;
        progress(ImageProgress { done, total });
    }
    out.flush().map_err(|e| format!("書き込みエラー: {}", e))?;
    Ok(ImageReport {
        bytes: total,
        bad_chunks,
        elapsed_s: t0.elapsed().as_secs_f64(),
    })
}
