//! Restore deleted MFT entries to files on disk.
//!
//! Every cluster is read from the raw volume regardless of $Bitmap state.
//! While reading, each cluster is classified as holding data (0), erased 0xFF
//! (1) or erased 0x00 (2); the resulting survival ratio exposes whether TRIM
//! has already reclaimed the range.
//!
//! Read failures (bad sectors) are retried three times; if the chunk still
//! cannot be read it is re-read through the alternate raw paths and, if that
//! also fails, filled with 0x00 and counted as a bad chunk so recovery of the
//! remaining data continues.

use std::fs::File;
use std::io::Write;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::Storage::FileSystem::{SetFileAttributesW, SetFileTime};

use crate::ntfs::{decompress_lznt1, DataRun};
use crate::scan::{MftEntry, CANCELLED};

fn set_file_attributes(dest: &Path, flags: u32) {
    let attrs = flags & 0x0000_0027; // READONLY(1) | HIDDEN(2) | SYSTEM(4) | ARCHIVE(0x20)
    if attrs == 0 {
        return;
    }
    let wide: Vec<u16> = dest
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let _ = SetFileAttributesW(wide.as_ptr(), attrs);
    }
}

/// Apply original NTFS/FAT/Ext timestamps (100 ns ticks since 1601) to a recovered file.
fn set_file_timestamps(file: &File, created: u64, modified: u64, accessed: u64) {
    if created == 0 && modified == 0 && accessed == 0 {
        return;
    }
    let to_ft = |v: u64| FILETIME {
        dwLowDateTime: (v & 0xFFFF_FFFF) as u32,
        dwHighDateTime: (v >> 32) as u32,
    };
    let c_ft = to_ft(created);
    let a_ft = to_ft(accessed);
    let m_ft = to_ft(modified);
    let p_c = if created != 0 { &c_ft as *const FILETIME } else { std::ptr::null() };
    let p_a = if accessed != 0 { &a_ft as *const FILETIME } else { std::ptr::null() };
    let p_m = if modified != 0 { &m_ft as *const FILETIME } else { std::ptr::null() };
    unsafe {
        let _ = SetFileTime(file.as_raw_handle() as _, p_c, p_a, p_m);
    }
}

pub struct RecoverProgress {
    pub done: usize,
    pub total: usize,
    pub current: String,
}

/// Duplicate file name policy when the destination already exists.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NameConflict {
    Rename,
    Skip,
    Overwrite,
    OverwriteOlder,
    OverwriteSmaller,
    OverwriteBigger,
}

impl NameConflict {
    pub fn key(self) -> &'static str {
        match self {
            NameConflict::Rename => "rename",
            NameConflict::Skip => "skip",
            NameConflict::Overwrite => "overwrite",
            NameConflict::OverwriteOlder => "older",
            NameConflict::OverwriteSmaller => "smaller",
            NameConflict::OverwriteBigger => "bigger",
        }
    }
    pub fn from_key(s: &str) -> NameConflict {
        match s.trim().to_ascii_lowercase().as_str() {
            "skip" => NameConflict::Skip,
            "overwrite" => NameConflict::Overwrite,
            "older" => NameConflict::OverwriteOlder,
            "smaller" => NameConflict::OverwriteSmaller,
            "bigger" => NameConflict::OverwriteBigger,
            _ => NameConflict::Rename,
        }
    }
}

/// Recovery policy: duplicate-name handling and bad-sector handling.
#[derive(Clone, Debug)]
pub struct RecoverOptions {
    pub conflict: NameConflict,
    /// Skip files that contain unreadable chunks (bad sectors).
    pub skip_bad: bool,
    /// Fill byte written for unreadable chunks (0x00 or 0xFF).
    pub bad_fill: u8,
    /// Retry attempts per unreadable chunk.
    pub bad_retries: u32,
    /// Re-apply original NTFS/FAT file attributes (ReadOnly/Hidden/System/Archive).
    pub restore_attributes: bool,
    /// Attempt to restore NTFS Alternate Data Streams (`file:stream`).
    pub restore_ads: bool,
}

impl Default for RecoverOptions {
    fn default() -> Self {
        RecoverOptions {
            conflict: NameConflict::Rename,
            skip_bad: false,
            bad_fill: 0,
            bad_retries: 3,
            restore_attributes: true,
            restore_ads: true,
        }
    }
}

#[derive(Clone, Debug)]
pub struct RecoveredFile {
    pub name: String,
    pub path: String,
    pub size: u64,
    pub resident: bool,
    pub clusters_total: u64,
    pub clusters_data: u64,
    pub clusters_ff: u64,
    pub clusters_zero: u64,
    /// Chunks that could not be read at all and were filled with 0x00.
    pub bad_chunks: u64,
    /// Number of chunks where an alternate read path returned more data.
    pub alt_reads: u64,
    /// Name of the last alternate path that improved a read.
    pub alt_path: Option<String>,
}

impl RecoveredFile {
    pub fn survival_percent(&self) -> f64 {
        if self.resident {
            100.0
        } else if self.clusters_total > 0 {
            self.clusters_data as f64 * 100.0 / self.clusters_total as f64
        } else {
            0.0
        }
    }
}

#[derive(Default)]
pub struct RecoverReport {
    pub files: Vec<RecoveredFile>,
    pub errors: Vec<(String, String)>,
    /// Files skipped because of the duplicate-name policy.
    pub skipped: usize,
    /// Files skipped because unreadable chunks were found (`skip_bad`).
    pub skipped_bad: usize,
    /// Files that encountered unreadable chunks (name, bad_chunk_count).
    pub bad_files: Vec<(String, u64)>,
}

pub fn classify_cluster(blk: &[u8]) -> u8 {
    let mut all_ff = true;
    let mut all_zero = true;
    for &b in blk {
        if b != 0xFF {
            all_ff = false;
        }
        if b != 0x00 {
            all_zero = false;
        }
        if !all_ff && !all_zero {
            return 0;
        }
    }
    if all_ff {
        1
    } else if all_zero {
        2
    } else {
        0
    }
}

pub fn sanitize_name(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if c.is_control() || matches!(c, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
            out.push('_');
        } else {
            out.push(c);
        }
    }
    let mut s = out.trim().to_string();
    while s.ends_with('.') || s.ends_with(' ') {
        s.pop();
    }
    if s.is_empty() {
        s = "recovered_file".to_string();
    }
    if s.chars().count() > 120 {
        if let Some(dot) = s.rfind('.') {
            let ext = &s[dot..];
            if ext.chars().count() <= 16 && dot > 0 {
                let stem: String = s[..dot]
                    .chars()
                    .take(120usize.saturating_sub(ext.chars().count()))
                    .collect();
                s = format!("{}{}", stem, ext);
            } else {
                s = s.chars().take(120).collect();
            }
        } else {
            s = s.chars().take(120).collect();
        }
    }
    s
}

fn split_name(name: &str) -> (String, String) {
    match name.rfind('.') {
        Some(idx) if idx > 0 => (name[..idx].to_string(), name[idx..].to_string()),
        _ => (name.to_string(), String::new()),
    }
}

pub fn unique_path(dir: &Path, name: &str) -> PathBuf {
    let p = dir.join(name);
    if !p.exists() {
        return p;
    }
    let (stem, ext) = split_name(name);
    for i in 1..100000u32 {
        let cand = dir.join(format!("{} ({}){}", stem, i, ext));
        if !cand.exists() {
            return cand;
        }
    }
    dir.join(format!("{}_{}", std::process::id(), name))
}

/// FILETIME (100 ns ticks since 1601) to Unix seconds, if valid.
fn ft_to_unix(ft: u64) -> Option<u64> {
    if ft == 0 {
        return None;
    }
    let secs = (ft as i128) / 10_000_000 - 11_644_473_600i128;
    if secs < 0 {
        None
    } else {
        Some(secs as u64)
    }
}

/// Destination path for one file according to the duplicate-name policy.
/// Returns None when the file must be skipped.
pub fn resolve_dest(
    dir: &Path,
    name: &str,
    entry_modified_ft: u64,
    new_size: u64,
    conflict: NameConflict,
) -> Option<PathBuf> {
    let p = dir.join(name);
    if !p.exists() {
        return Some(p);
    }
    match conflict {
        NameConflict::Rename => Some(unique_path(dir, name)),
        NameConflict::Skip => None,
        NameConflict::Overwrite => Some(p),
        NameConflict::OverwriteOlder => {
            let existing = std::fs::metadata(&p)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs());
            match (existing, ft_to_unix(entry_modified_ft)) {
                (Some(old), Some(new_t)) if new_t > old => Some(p),
                (Some(_), Some(_)) => None,
                // Unknown timestamps: overwrite.
                _ => Some(p),
            }
        }
        NameConflict::OverwriteSmaller => {
            let old_len = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(u64::MAX);
            if old_len < new_size {
                Some(p)
            } else {
                None
            }
        }
        NameConflict::OverwriteBigger => {
            let old_len = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            if old_len > new_size {
                Some(p)
            } else {
                None
            }
        }
    }
}

/// Protects an existing destination file while it is being overwritten.
///
/// When the duplicate-name policy allows overwriting an existing file
/// (`Overwrite` family), the original content is moved aside before the new
/// file is written. If the recovery then fails, is cancelled, or the file is
/// skipped because of unreadable chunks (`skip_bad`), the original file is
/// restored instead of leaving a truncated or deleted file behind.
pub(crate) struct OverwriteGuard {
    dest: PathBuf,
    backup: Option<PathBuf>,
}

impl OverwriteGuard {
    /// Move `dest` aside (atomic rename) when it exists. Cheap no-op for
    /// fresh destinations (Rename / Skip policies never hit an existing file).
    pub fn begin(dest: &Path) -> OverwriteGuard {
        let backup = if dest.exists() {
            let name = dest
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "file".to_string());
            let dir = dest.parent().unwrap_or_else(|| Path::new("."));
            let b = unique_path(dir, &format!("{}.br_orig", name));
            match std::fs::rename(dest, &b) {
                Ok(()) => Some(b),
                Err(_) => None,
            }
        } else {
            None
        };
        OverwriteGuard {
            dest: dest.to_path_buf(),
            backup,
        }
    }

    /// Recovery succeeded and was kept: the backup copy is removed.
    pub fn keep(self) {
        if let Some(b) = self.backup {
            let _ = std::fs::remove_file(&b);
        }
    }

    /// Recovery failed, was cancelled or skipped: the original file is
    /// restored and the partial new file is removed.
    pub fn abort(self) {
        let _ = std::fs::remove_file(&self.dest);
        if let Some(b) = self.backup {
            let _ = std::fs::rename(&b, &self.dest);
        }
    }
}

/// Destination directory for an entry. When `preserve_tree` is set the
/// reconstructed full path is mirrored below `out_dir` (drive prefix removed,
/// each component sanitized). Falls back to `out_dir` for root-level files or
/// overlong paths.
fn dest_dir_for(e: &MftEntry, out_dir: &Path, preserve_tree: bool) -> PathBuf {
    if !preserve_tree {
        return out_dir.to_path_buf();
    }
    let p = e.full_path.trim();
    if p.is_empty() {
        return out_dir.to_path_buf();
    }
    let mut s = p;
    let b = s.as_bytes();
    if b.len() >= 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b[2] == b'\\' || b[2] == b'/')
    {
        s = &s[3..];
    }
    let comps: Vec<String> = s
        .split(['\\', '/'])
        .filter(|x| !x.is_empty())
        .map(|c| {
            let cc = sanitize_name(c);
            if cc == "." || cc == ".." {
                "_".to_string()
            } else {
                cc
            }
        })
        .collect();
    if comps.len() <= 1 {
        return out_dir.to_path_buf();
    }
    let mut dir = out_dir.to_path_buf();
    for c in &comps[..comps.len() - 1] {
        dir.push(c);
        if dir.as_os_str().len() > 230 {
            return out_dir.to_path_buf();
        }
    }
    dir
}


/// Recover a raw byte range (raw file-search entries from non-NTFS volumes).
fn recover_byte_range(
    vol: &crate::volume::Volume,
    dest: &Path,
    base_name: &str,
    start: u64,
    total_len: u64,
    cs: u64,
    bad_fill: u8,
    cancel: &AtomicBool,
) -> Result<RecoveredFile, String> {
    let mut f = File::create(dest).map_err(|err| format!("{}: {}", dest.display(), err))?;
    let mut remaining = total_len;
    let mut pos = start;
    let chunk = 4 * 1024 * 1024u64;
    let mut clusters_total = 0u64;
    let mut clusters_data = 0u64;
    let mut clusters_ff = 0u64;
    let mut clusters_zero = 0u64;
    let mut bad_chunks = 0u64;
    let mut alt_reads = 0u64;
    let mut alt_path: Option<String> = None;
    while remaining > 0 {
        if cancel.load(Ordering::Relaxed) {
            return Err(CANCELLED.to_string());
        }
        let n = chunk.min(remaining) as usize;
        let mut buf = vec![0u8; n];
        let mut ok = false;
        for _ in 0..3 {
            if vol.read_exact_at(pos, &mut buf).is_ok() {
                ok = true;
                break;
            }
        }
        if ok {
            if let Some(name) = vol.try_alternates(pos, &mut buf, cs as usize) {
                alt_reads += 1;
                alt_path = Some(name);
            }
        } else {
            for b in buf.iter_mut() {
                *b = bad_fill;
            }
            if let Some(name) = vol.try_alternates(pos, &mut buf, cs as usize) {
                alt_reads += 1;
                alt_path = Some(name);
            } else {
                bad_chunks += 1;
            }
        }
        let mut off = 0usize;
        let csz = cs as usize;
        while off + csz <= n {
            let blk = &buf[off..off + csz];
            clusters_total += 1;
            match classify_cluster(blk) {
                0 => clusters_data += 1,
                1 => clusters_ff += 1,
                _ => clusters_zero += 1,
            }
            off += csz;
        }
        if off < n {
            clusters_total += 1;
            match classify_cluster(&buf[off..n]) {
                0 => clusters_data += 1,
                1 => clusters_ff += 1,
                _ => clusters_zero += 1,
            }
        }
        f.write_all(&buf)
            .map_err(|err| crate::i18n::trf("ErrWrite", &[crate::i18n::Arg::from(err.to_string())]))?;
        remaining -= n as u64;
        pos += n as u64;
    }
    f.flush()
        .map_err(|err| crate::i18n::trf("ErrWrite", &[crate::i18n::Arg::from(err.to_string())]))?;
    Ok(RecoveredFile {
        name: base_name.to_string(),
        path: dest.to_string_lossy().to_string(),
        size: total_len,
        resident: false,
        clusters_total,
        clusters_data,
        clusters_ff,
        clusters_zero,
        bad_chunks,
        alt_reads,
        alt_path,
    })
}

/// Recover the given MFT entries (deleted files) into `out_dir`.
pub fn recover_entries(
    volume_path: &str,
    entries: &[MftEntry],
    out_dir: &Path,
    preserve_tree: bool,
    opts: &RecoverOptions,
    cancel: &AtomicBool,
    progress: &dyn Fn(RecoverProgress),
) -> Result<RecoverReport, String> {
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
    let cs = fs.unit_size.max(1);
    let chunk_clusters = (4 * 1024 * 1024u64 / cs).max(1);
    let total = entries.len();
    let mut report = RecoverReport::default();

    for (idx, e) in entries.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return Err(CANCELLED.to_string());
        }
        progress(RecoverProgress {
            done: idx,
            total,
            current: e.name.clone(),
        });
        if e.is_dir {
            continue;
        }
        let base_name = sanitize_name(&e.name);
        let dest_dir = dest_dir_for(e, out_dir, preserve_tree);
        if dest_dir.as_path() != out_dir {
            if let Err(err) = std::fs::create_dir_all(&dest_dir) {
                report
                    .errors
                    .push((e.name.clone(), format!("{}: {}", dest_dir.display(), err)));
                continue;
            }
        }
        let dest = if !e.stream_name.is_empty() && opts.restore_ads {
            let base_raw = e
                .name
                .split_once(':')
                .map(|(a, _)| a)
                .unwrap_or(e.name.as_str());
            let base_clean = sanitize_name(base_raw);
            let stream_clean = sanitize_name(&e.stream_name);
            let base_path = dest_dir.join(&base_clean);
            if !base_path.exists() {
                let _ = File::create(&base_path);
            }
            let ads_path = PathBuf::from(format!("{}:{}", base_path.display(), stream_clean));
            // Verify ADS creation works on destination FS; fall back to `base__stream`.
            match File::create(&ads_path) {
                Ok(_) => ads_path,
                Err(_) => {
                    let fb_name = sanitize_name(&format!("{}__{}", base_clean, stream_clean));
                    match resolve_dest(&dest_dir, &fb_name, e.modified, e.size, opts.conflict) {
                        Some(d) => d,
                        None => {
                            report.skipped += 1;
                            continue;
                        }
                    }
                }
            }
        } else {
            match resolve_dest(&dest_dir, &base_name, e.modified, e.size, opts.conflict) {
                Some(d) => d,
                None => {
                    report.skipped += 1;
                    continue;
                }
            }
        };
        let retries = opts.bad_retries.max(1);

        if e.resident {
            let n = (e.size as usize).min(e.resident_data.len());
            let guard = OverwriteGuard::begin(&dest);
            let res = (|| -> Result<(), String> {
                let mut f = File::create(&dest)
                    .map_err(|err| format!("{}: {}", dest.display(), err))?;
                f.write_all(&e.resident_data[..n])
                    .map_err(|err| format!("{}: {}", dest.display(), err))?;
                f.flush()
                    .map_err(|err| format!("{}: {}", dest.display(), err))?;
                set_file_timestamps(&f, e.created, e.modified, e.accessed);
                Ok(())
            })();
            match res {
                Ok(()) => {
                    if opts.restore_attributes && e.stream_name.is_empty() {
                        set_file_attributes(&dest, e.file_flags);
                    }
                    report.files.push(RecoveredFile {
                        name: base_name,
                        path: dest.to_string_lossy().to_string(),
                        size: n as u64,
                        resident: true,
                        clusters_total: 0,
                        clusters_data: 0,
                        clusters_ff: 0,
                        clusters_zero: 0,
                        bad_chunks: 0,
                        alt_reads: 0,
                        alt_path: None,
                    });
                    guard.keep();
                }
                Err(err) => {
                    guard.abort();
                    report.errors.push((e.name.clone(), err));
                }
            }
            continue;
        }

        if let Some(bs) = e.byte_start {
            let guard = OverwriteGuard::begin(&dest);
            let res = recover_byte_range(
                &vol,
                &dest,
                &base_name,
                bs,
                e.byte_len.min(e.size),
                cs,
                opts.bad_fill,
                cancel,
            );
            match res {
                Ok(rf) => {
                    if rf.bad_chunks > 0 {
                        report.bad_files.push((e.name.clone(), rf.bad_chunks));
                    }
                    if rf.bad_chunks > 0 && opts.skip_bad {
                        report.skipped_bad += 1;
                        guard.abort();
                    } else {
                        report.files.push(rf);
                        guard.keep();
                    }
                }
                Err(err) => {
                    guard.abort();
                    if err == CANCELLED {
                        return Err(err);
                    }
                    report.errors.push((e.name.clone(), err));
                }
            }
            continue;
        }

        if e.runs.is_empty() && e.size > 0 {
            report.errors.push((
                e.name.clone(),
                crate::i18n::tr("ErrNoDataRuns").to_string(),
            ));
            continue;
        }

        let guard = OverwriteGuard::begin(&dest);
        let res: Result<RecoveredFile, String> = if e.data_compressed && !e.resident {
            recover_compressed_runs(&vol, &dest, &base_name, e, cs, opts.bad_fill, retries, cancel)
        } else {
            (|| {
                let mut f = File::create(&dest)
                    .map_err(|err| format!("{}: {}", dest.display(), err))?;
                let mut remaining = e.size;
                let mut clusters_total = 0u64;
                let mut clusters_data = 0u64;
                let mut clusters_ff = 0u64;
                let mut clusters_zero = 0u64;
                let mut bad_chunks = 0u64;
                let mut alt_reads = 0u64;
                let mut alt_path: Option<String> = None;

                'outer: for run in &e.runs {
                    let mut done_c: u64 = 0;
                    while done_c < run.clusters {
                        if cancel.load(Ordering::Relaxed) {
                            return Err(CANCELLED.to_string());
                        }
                        let n_c = chunk_clusters.min(run.clusters - done_c);
                        let bytes = n_c.saturating_mul(cs);
                        let mut buf = vec![0u8; bytes as usize];
                        if let Some(lcn) = run.lcn {
                            let off = lcn
                                .checked_add(done_c)
                                .and_then(|v| v.checked_mul(cs))
                                .ok_or_else(|| crate::i18n::tr("ErrOffsetRange").to_string())?;
                            let mut ok = false;
                            for _ in 0..retries {
                                if vol.read_exact_at(off, &mut buf).is_ok() {
                                    ok = true;
                                    break;
                                }
                            }
                            if ok {
                                if let Some(name) = vol.try_alternates(off, &mut buf, cs as usize) {
                                    alt_reads += 1;
                                    alt_path = Some(name);
                                }
                            } else {
                                for b in buf.iter_mut() {
                                    *b = opts.bad_fill;
                                }
                                if let Some(name) = vol.try_alternates(off, &mut buf, cs as usize) {
                                    alt_reads += 1;
                                    alt_path = Some(name);
                                } else {
                                    bad_chunks += 1;
                                }
                            }
                        }
                        let valid_clusters = if remaining < bytes {
                            (remaining + cs - 1) / cs
                        } else {
                            n_c
                        };
                        for i in 0..valid_clusters as usize {
                            let blk = &buf[i * cs as usize..(i + 1) * cs as usize];
                            clusters_total += 1;
                            match classify_cluster(blk) {
                                0 => clusters_data += 1,
                                1 => clusters_ff += 1,
                                _ => clusters_zero += 1,
                            }
                        }
                        let to_write = remaining.min(bytes) as usize;
                        if to_write > 0 {
                            f.write_all(&buf[..to_write])
                                .map_err(|err| crate::i18n::trf("ErrWrite", &[crate::i18n::Arg::from(err.to_string())]))?;
                            remaining -= to_write as u64;
                        }
                        done_c += n_c;
                        if remaining == 0 {
                            break 'outer;
                        }
                    }
                }
                f.flush()
                    .map_err(|err| crate::i18n::trf("ErrWrite", &[crate::i18n::Arg::from(err.to_string())]))?;
                set_file_timestamps(&f, e.created, e.modified, e.accessed);
                Ok(RecoveredFile {
                    name: base_name.clone(),
                    path: dest.to_string_lossy().to_string(),
                    size: e.size,
                    resident: false,
                    clusters_total,
                    clusters_data,
                    clusters_ff,
                    clusters_zero,
                    bad_chunks,
                    alt_reads,
                    alt_path,
                })
            })()
        };

        match res {
            Ok(rf) => {
                if rf.bad_chunks > 0 {
                    report.bad_files.push((e.name.clone(), rf.bad_chunks));
                }
                if rf.bad_chunks > 0 && opts.skip_bad {
                    report.skipped_bad += 1;
                    guard.abort();
                } else {
                    if opts.restore_attributes && e.stream_name.is_empty() {
                        set_file_attributes(&dest, e.file_flags);
                    }
                    report.files.push(rf);
                    guard.keep();
                }
            }
            Err(err) => {
                guard.abort();
                if err == CANCELLED {
                    return Err(err);
                }
                report.errors.push((e.name.clone(), err));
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

/// Recover an NTFS compressed file (LZNT1) compression-unit by compression-unit.
fn recover_compressed_runs(
    vol: &crate::volume::Volume,
    dest: &Path,
    base_name: &str,
    e: &MftEntry,
    cs: u64,
    bad_fill: u8,
    retries: u32,
    cancel: &AtomicBool,
) -> Result<RecoveredFile, String> {
    let cu_shift = if e.compression_unit == 0 {
        4u8
    } else {
        e.compression_unit.min(10)
    };
    let cu_clusters = 1u64 << cu_shift;
    let cu_bytes = cu_clusters.saturating_mul(cs) as usize;

    // Expand runs lazily in compression-unit slices.
    struct RunCursor<'a> {
        runs: &'a [DataRun],
        idx: usize,
        in_run: u64,
    }
    impl<'a> RunCursor<'a> {
        fn next_cluster(&mut self) -> Option<Option<u64>> {
            while self.idx < self.runs.len() {
                let r = &self.runs[self.idx];
                if self.in_run < r.clusters {
                    let lcn = r.lcn.map(|base| base.saturating_add(self.in_run));
                    self.in_run += 1;
                    return Some(lcn);
                }
                self.idx += 1;
                self.in_run = 0;
            }
            None
        }
    }

    let mut f = File::create(dest).map_err(|err| format!("{}: {}", dest.display(), err))?;
    let mut cur = RunCursor {
        runs: &e.runs,
        idx: 0,
        in_run: 0,
    };
    let mut remaining = e.size;
    let mut clusters_total = 0u64;
    let mut clusters_data = 0u64;
    let mut clusters_ff = 0u64;
    let mut clusters_zero = 0u64;
    let mut bad_chunks = 0u64;
    let mut alt_reads = 0u64;
    let mut alt_path: Option<String> = None;

    while remaining > 0 {
        if cancel.load(Ordering::Relaxed) {
            return Err(CANCELLED.to_string());
        }
        let mut unit: Vec<Option<u64>> = Vec::with_capacity(cu_clusters as usize);
        for _ in 0..cu_clusters {
            match cur.next_cluster() {
                Some(c) => unit.push(c),
                None => break,
            }
        }
        if unit.is_empty() {
            break;
        }
        let real_count = unit.iter().filter(|c| c.is_some()).count();
        let out_chunk: Vec<u8> = if real_count == 0 {
            // All-sparse unit -> zeros.
            for _ in &unit {
                clusters_total += 1;
                clusters_zero += 1;
            }
            vec![0u8; unit.len().saturating_mul(cs as usize)]
        } else if real_count == unit.len() {
            // All-real unit -> stored uncompressed.
            let mut raw = Vec::with_capacity(unit.len().saturating_mul(cs as usize));
            let mut blk = vec![0u8; cs as usize];
            for lcn_opt in &unit {
                let off = lcn_opt.unwrap().saturating_mul(cs);
                let mut ok = false;
                for _ in 0..retries {
                    if vol.read_exact_at(off, &mut blk).is_ok() {
                        ok = true;
                        break;
                    }
                }
                if ok {
                    if let Some(name) = vol.try_alternates(off, &mut blk, cs as usize) {
                        alt_reads += 1;
                        alt_path = Some(name);
                    }
                } else {
                    blk.fill(bad_fill);
                    if let Some(name) = vol.try_alternates(off, &mut blk, cs as usize) {
                        alt_reads += 1;
                        alt_path = Some(name);
                    } else {
                        bad_chunks += 1;
                    }
                }
                clusters_total += 1;
                match classify_cluster(&blk) {
                    0 => clusters_data += 1,
                    1 => clusters_ff += 1,
                    _ => clusters_zero += 1,
                }
                raw.extend_from_slice(&blk);
            }
            raw
        } else {
            // Compressed unit: real clusters followed by sparse tail.
            let mut raw = Vec::with_capacity(real_count.saturating_mul(cs as usize));
            let mut blk = vec![0u8; cs as usize];
            for lcn_opt in &unit {
                if let Some(lcn) = lcn_opt {
                    let off = lcn.saturating_mul(cs);
                    let mut ok = false;
                    for _ in 0..retries {
                        if vol.read_exact_at(off, &mut blk).is_ok() {
                            ok = true;
                            break;
                        }
                    }
                    if ok {
                        if let Some(name) = vol.try_alternates(off, &mut blk, cs as usize) {
                            alt_reads += 1;
                            alt_path = Some(name);
                        }
                    } else {
                        blk.fill(bad_fill);
                        if let Some(name) = vol.try_alternates(off, &mut blk, cs as usize) {
                            alt_reads += 1;
                            alt_path = Some(name);
                        } else {
                            bad_chunks += 1;
                        }
                    }
                    clusters_total += 1;
                    match classify_cluster(&blk) {
                        0 => clusters_data += 1,
                        1 => clusters_ff += 1,
                        _ => clusters_zero += 1,
                    }
                    raw.extend_from_slice(&blk);
                }
            }
            let expected = (unit.len().saturating_mul(cs as usize)).min(cu_bytes);
            match decompress_lznt1(&raw, expected) {
                Ok(dec) => dec,
                Err(_) => {
                    raw.resize(expected, 0);
                    raw
                }
            }
        };

        let to_write = remaining.min(out_chunk.len() as u64) as usize;
        if to_write > 0 {
            f.write_all(&out_chunk[..to_write])
                .map_err(|err| crate::i18n::trf("ErrWrite", &[crate::i18n::Arg::from(err.to_string())]))?;
            remaining -= to_write as u64;
        }
    }
    f.flush()
        .map_err(|err| crate::i18n::trf("ErrWrite", &[crate::i18n::Arg::from(err.to_string())]))?;
    set_file_timestamps(&f, e.created, e.modified, e.accessed);
    Ok(RecoveredFile {
        name: base_name.to_string(),
        path: dest.to_string_lossy().to_string(),
        size: e.size,
        resident: false,
        clusters_total,
        clusters_data,
        clusters_ff,
        clusters_zero,
        bad_chunks,
        alt_reads,
        alt_path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overwrite_guard_restores_original_on_abort() {
        let dir = std::env::temp_dir().join(format!("wdr_guard_abort_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("doc.txt");
        std::fs::write(&dest, b"original content").unwrap();

        let guard = OverwriteGuard::begin(&dest);
        assert!(!dest.exists(), "original moved aside");
        std::fs::write(&dest, b"partial").unwrap();
        guard.abort();
        assert_eq!(std::fs::read(&dest).unwrap(), b"original content");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn overwrite_guard_removes_backup_on_keep() {
        let dir = std::env::temp_dir().join(format!("wdr_guard_keep_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("doc.txt");
        std::fs::write(&dest, b"old").unwrap();

        let guard = OverwriteGuard::begin(&dest);
        std::fs::write(&dest, b"recovered").unwrap();
        guard.keep();
        assert_eq!(std::fs::read(&dest).unwrap(), b"recovered");
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert_eq!(leftovers.len(), 1, "no backup file may remain");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn overwrite_guard_noop_for_fresh_dest() {
        let dir = std::env::temp_dir().join(format!("wdr_guard_fresh_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("new.bin");
        let guard = OverwriteGuard::begin(&dest);
        std::fs::write(&dest, b"data").unwrap();
        guard.keep();
        assert_eq!(std::fs::read(&dest).unwrap(), b"data");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
