//! Signature carving ("Known File Types" raw file search) over free clusters
//! or the whole volume.
//!
//! Supported formats with reliable end / size detection:
//!   ZIP (+ DOCX/XLSX/PPTX since they are ZIP containers), PNG, JPEG, PDF,
//!   7z, BMP, GIF, RIFF (WAV / AVI / WEBP), SQLite, MP4/MOV/HEIC (ISO BMFF).
//!
//! Carving also works after TRIM in the sense that whatever survives in the
//! returned clusters is detected and extracted; erased clusters simply match
//! nothing.

use std::collections::HashSet;
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use memchr::memmem::{self, Finder};

use crate::filetypes::CustomType;
use crate::recover::{RecoverOptions, RecoverProgress, RecoveredFile, RecoverReport};
use crate::scan::{read_bitmap, read_mft_runlist, CANCELLED};
use crate::volume::Volume;

/// Maximum number of raw hits kept in memory for one carve pass. Hits beyond
/// this limit are still counted (`CarveResult::total_found`) and reported as
/// truncated, never silently dropped.
pub const MAX_CARVE_HITS: usize = 2_000_000;

const SIG_ZIP: &[u8] = b"PK\x03\x04";
const SIG_EOCD: &[u8] = b"PK\x05\x06";
const SIG_PNG: &[u8] = b"\x89PNG\r\n\x1a\n";
const SIG_JPG: &[u8] = b"\xFF\xD8\xFF";
const SIG_PDF: &[u8] = b"%PDF-";
const SIG_7Z: &[u8] = b"\x37\x7A\xBC\xAF\x27\x1C";
const SIG_BMP: &[u8] = b"BM";
const SIG_GIF87: &[u8] = b"GIF87a";
const SIG_GIF89: &[u8] = b"GIF89a";
const SIG_RIFF: &[u8] = b"RIFF";
const SIG_SQLITE: &[u8] = b"SQLite format 3\x00";
const SIG_FTYP: &[u8] = b"ftyp";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Zip,
    Png,
    Jpg,
    Pdf,
    SevenZ,
    Bmp,
    Gif,
    Riff,
    Sqlite,
    Mp4,
    /// User-defined type: index into the `filetypes.txt` table.
    Custom(u32),
}

impl Kind {
    fn num(self) -> usize {
        match self {
            Kind::Zip => 0,
            Kind::Png => 1,
            Kind::Jpg => 2,
            Kind::Pdf => 3,
            Kind::SevenZ => 4,
            Kind::Bmp => 5,
            Kind::Gif => 6,
            Kind::Riff => 7,
            Kind::Sqlite => 8,
            Kind::Mp4 => 9,
            Kind::Custom(i) => 100 + i as usize,
        }
    }
}

#[derive(Clone, Debug)]
pub struct CarveHit {
    pub kind: String,
    pub ext: String,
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
    /// Every validated hit found, including those not kept because of the cap.
    pub total_found: usize,
    /// True when `total_found > hits.len()` (cap reached).
    pub truncated: bool,
    /// Signature matches whose start cluster is in use ($Bitmap): counted,
    /// not validated and not kept.
    pub in_use: usize,
    /// Unreadable sub-chunks encountered and zero-filled during scanning.
    pub bad_chunks: u64,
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

fn read_n(vol: &Volume, abs: u64, n: usize) -> Option<Vec<u8>> {
    let mut b = vec![0u8; n];
    let got = vol.read_at(abs, &mut b).ok()?;
    if got < n {
        return None;
    }
    Some(b)
}

/// Positions remembered per terminator signature before the cache stops
/// recording (the search itself keeps working, only caching is skipped).
const TERM_POS_CAP: usize = 4_000_000;

/// Cached forward search for one terminator signature, shared by every chunk a
/// worker thread processes.
///
/// * Inside the current chunk the terminator positions are indexed once (a
///   single pass over the chunk) and every candidate signature then answers by
///   binary search instead of re-scanning up to 8 MiB.
/// * Beyond the chunk the byte ranges already read from the volume and the
///   terminator positions inside them are remembered, so a region is read at
///   most once per worker no matter how many candidate signatures fall into it
///   (a multi-gigabyte archive holds thousands of local headers, and each one
///   used to re-read up to `max_size` bytes looking for the end record).
struct TermIndex {
    needle: &'static [u8],
    /// Current chunk: absolute range and sorted terminator positions in it.
    chunk_abs: u64,
    chunk_end: u64,
    chunk_pos: Vec<u64>,
    chunk_ready: bool,
    /// Sorted, non-overlapping, merged `[start, end)` byte ranges read from the
    /// volume beyond the chunk.
    ranges: Vec<(u64, u64)>,
    /// Sorted absolute positions of `needle` inside `ranges`.
    pos: Vec<u64>,
}

impl TermIndex {
    fn new(needle: &'static [u8]) -> Self {
        TermIndex {
            needle,
            chunk_abs: 0,
            chunk_end: 0,
            chunk_pos: Vec::new(),
            chunk_ready: false,
            ranges: Vec::new(),
            pos: Vec::new(),
        }
    }

    /// Start of a new chunk task (the in-chunk index is rebuilt lazily).
    fn set_chunk(&mut self, chunk_abs: u64, chunk_end: u64) {
        self.chunk_abs = chunk_abs;
        self.chunk_end = chunk_end;
        self.chunk_pos.clear();
        self.chunk_ready = false;
    }

    /// First occurrence of the needle starting at or after `from` and before
    /// `limit` (same result as a plain forward scan).
    fn find(
        &mut self,
        vol: &Volume,
        from: u64,
        limit: u64,
        cancel: &AtomicBool,
        chunk: &[u8],
    ) -> Option<u64> {
        if from >= limit {
            return None;
        }
        let n = self.needle.len() as u64;
        let mut q = from;
        if q >= self.chunk_abs && q < self.chunk_end {
            if !self.chunk_ready {
                self.chunk_pos = memmem::find_iter(chunk, self.needle)
                    .map(|p| self.chunk_abs + p as u64)
                    .collect();
                self.chunk_ready = true;
            }
            let j = self.chunk_pos.partition_point(|&p| p < q);
            if j < self.chunk_pos.len() {
                return if self.chunk_pos[j] < limit {
                    Some(self.chunk_pos[j])
                } else {
                    None
                };
            }
            // Not in the chunk: continue just before its end so a terminator
            // straddling the chunk boundary is still found.
            q = self.chunk_end.saturating_sub(n - 1).max(q);
            if q >= limit {
                return None;
            }
        }
        // Walk the ranges already read; only the part beyond them is read.
        loop {
            let i = self.ranges.partition_point(|r| r.0 <= q);
            if i == 0 {
                break;
            }
            let (_, e) = self.ranges[i - 1];
            if q >= e {
                break;
            }
            let j = self.pos.partition_point(|&p| p < q);
            if j < self.pos.len() && self.pos[j] < e {
                return if self.pos[j] < limit {
                    Some(self.pos[j])
                } else {
                    None
                };
            }
            if e >= limit {
                return None;
            }
            q = e;
        }
        self.scan(vol, q, limit, cancel)
    }

    fn scan(
        &mut self,
        vol: &Volume,
        from: u64,
        limit: u64,
        cancel: &AtomicBool,
    ) -> Option<u64> {
        let n = self.needle.len() as u64;
        let block = 4 * 1024 * 1024u64;
        let caching = self.pos.len() < TERM_POS_CAP;
        let mut pos = from;
        let mut tail: Vec<u8> = Vec::new();
        let mut first: Option<u64> = None;
        while pos < limit {
            if cancel.load(Ordering::Relaxed) {
                return None;
            }
            let want = block.min(limit - pos) as usize;
            let mut buf = vec![0u8; want];
            let got = vol.read_at(pos, &mut buf).ok()?;
            buf.truncate(got);
            if got == 0 {
                break;
            }
            let base = pos.saturating_sub(tail.len() as u64);
            let mut combined = Vec::with_capacity(tail.len() + buf.len());
            combined.extend_from_slice(&tail);
            combined.extend_from_slice(&buf);
            let read_end = pos + got as u64;
            for p in memmem::find_iter(&combined, self.needle) {
                let abs = base + p as u64;
                if abs < from || abs + n > read_end {
                    continue;
                }
                if caching {
                    if let Err(k) = self.pos.binary_search(&abs) {
                        self.pos.insert(k, abs);
                    }
                }
                if first.map_or(true, |f| abs < f) {
                    first = Some(abs);
                }
            }
            if caching {
                let safe_end = if got < want {
                    read_end
                } else {
                    read_end.saturating_sub(n.saturating_sub(1))
                };
                if safe_end > from {
                    self.add_range(from, safe_end);
                }
            }
            let keep = ((n - 1) as usize).min(combined.len());
            tail = combined[combined.len() - keep..].to_vec();
            pos = read_end;
            if let Some(f) = first {
                return Some(f);
            }
            if got < want {
                break;
            }
        }
        None
    }

    fn add_range(&mut self, s: u64, e: u64) {
        if e <= s {
            return;
        }
        // Touching ranges are merged as well, so the list stays compact.
        // first range whose end is at or after `s`
        let lo = self.ranges.partition_point(|r| r.1 < s);
        // first range whose start is after `e`
        let hi = self.ranges.partition_point(|r| r.0 <= e);
        if lo < hi {
            let ns = s.min(self.ranges[lo].0);
            let ne = e.max(self.ranges[hi - 1].1);
            self.ranges.splice(lo..hi, std::iter::once((ns, ne)));
        } else {
            self.ranges.insert(lo, (s, e));
        }
    }
}

/// One terminator index per signature kind, owned by a worker thread.
struct TermCache {
    eocd: TermIndex,
    iend: TermIndex,
    eoi: TermIndex,
    pdf_eof: TermIndex,
}

impl TermCache {
    fn new() -> Self {
        TermCache {
            eocd: TermIndex::new(SIG_EOCD),
            iend: TermIndex::new(b"IEND"),
            eoi: TermIndex::new(&[0xFF, 0xD9]),
            pdf_eof: TermIndex::new(b"%%EOF"),
        }
    }

    fn set_chunk(&mut self, chunk_abs: u64, chunk_end: u64) {
        self.eocd.set_chunk(chunk_abs, chunk_end);
        self.iend.set_chunk(chunk_abs, chunk_end);
        self.eoi.set_chunk(chunk_abs, chunk_end);
        self.pdf_eof.set_chunk(chunk_abs, chunk_end);
    }
}

fn read_at_ctx(
    vol: &Volume,
    abs: u64,
    n: usize,
    chunk: &[u8],
    chunk_abs: u64,
) -> Option<Vec<u8>> {
    if abs >= chunk_abs {
        let rel = (abs - chunk_abs) as usize;
        if rel + n <= chunk.len() {
            return Some(chunk[rel..rel + n].to_vec());
        }
    }
    read_n(vol, abs, n)
}

fn find_forward_ctx(
    vol: &Volume,
    from: u64,
    max_len: u64,
    cancel: &AtomicBool,
    chunk: &[u8],
    chunk_abs: u64,
    cache: &mut TermIndex,
) -> Option<u64> {
    let volume_end = if vol.size > 0 { vol.size } else { u64::MAX };
    let limit = from.saturating_add(max_len).min(volume_end);
    if cache.chunk_abs != chunk_abs {
        // Defensive: a caller that did not announce its chunk.
        cache.set_chunk(chunk_abs, chunk_abs + chunk.len() as u64);
    }
    cache.find(vol, from, limit, cancel, chunk)
}

fn zip_size(
    vol: &Volume,
    abs: u64,
    max_size: u64,
    cancel: &AtomicBool,
    chunk: &[u8],
    chunk_abs: u64,
    terms: &mut TermCache,
) -> Option<u64> {
    let h = read_at_ctx(vol, abs, 30, chunk, chunk_abs)?;
    let version = u16::from_le_bytes([h[4], h[5]]);
    let method = u16::from_le_bytes([h[8], h[9]]);
    let fnlen = u16::from_le_bytes([h[26], h[27]]) as usize;
    let extralen = u16::from_le_bytes([h[28], h[29]]) as usize;
    if version > 100 || method > 99 || fnlen == 0 || fnlen > 1024 || extralen > 4096 {
        return None;
    }
    let eocd = find_forward_ctx(
        vol,
        abs + 4,
        max_size,
        cancel,
        chunk,
        chunk_abs,
        &mut terms.eocd,
    )?;
    if eocd <= abs {
        return None;
    }
    let e = read_at_ctx(vol, eocd, 22, chunk, chunk_abs)?;
    if &e[0..4] != SIG_EOCD {
        return None;
    }
    let comment = u16::from_le_bytes([e[20], e[21]]) as u64;
    let cd_size = u32::from_le_bytes([e[12], e[13], e[14], e[15]]) as u64;
    let cd_off = u32::from_le_bytes([e[16], e[17], e[18], e[19]]) as u64;
    if cd_size > 0 && cd_size != 0xFFFF_FFFF && cd_off != 0xFFFF_FFFF {
        let cd_abs = abs.checked_add(cd_off)?;
        if cd_abs.checked_add(cd_size)? != eocd {
            return None;
        }
        let cd_sig = read_at_ctx(vol, cd_abs, 4, chunk, chunk_abs)?;
        if &cd_sig[0..4] != b"PK\x01\x02" {
            return None;
        }
    }
    let end = eocd.checked_add(22)?.checked_add(comment)?;
    if end <= abs || end - abs > max_size {
        return None;
    }
    Some(end - abs)
}

fn png_size(
    vol: &Volume,
    abs: u64,
    max_size: u64,
    cancel: &AtomicBool,
    chunk: &[u8],
    chunk_abs: u64,
    terms: &mut TermCache,
) -> Option<u64> {
    let h = read_at_ctx(vol, abs, 33, chunk, chunk_abs)?;
    if &h[12..16] != b"IHDR" {
        return None;
    }
    let iend = find_forward_ctx(
        vol,
        abs + 8,
        max_size,
        cancel,
        chunk,
        chunk_abs,
        &mut terms.iend,
    )?;
    let end = iend.checked_add(8)?;
    if end <= abs || end - abs > max_size {
        return None;
    }
    Some(end - abs)
}

fn jpg_size(
    vol: &Volume,
    abs: u64,
    max_size: u64,
    cancel: &AtomicBool,
    chunk: &[u8],
    chunk_abs: u64,
    terms: &mut TermCache,
) -> Option<u64> {
    let volume_end = if vol.size > 0 { vol.size } else { u64::MAX };
    let limit = abs.saturating_add(max_size).min(volume_end);
    // Walk JPEG marker segments up to SOS (0xDA) so EXIF thumbnails embedded
    // inside APP1 (0xE1) do not trigger a premature match on their own FF D9.
    let mut pos = abs.checked_add(2)?;
    let mut sos_scan_from: Option<u64> = None;
    for _ in 0..4096 {
        if pos.saturating_add(2) > limit {
            return None;
        }
        let b0 = read_at_ctx(vol, pos, 1, chunk, chunk_abs)?[0];
        if b0 != 0xFF {
            return None;
        }
        // Skip optional 0xFF fill bytes.
        let mut marker = 0xFFu8;
        while marker == 0xFF {
            pos = pos.checked_add(1)?;
            if pos >= limit {
                return None;
            }
            marker = read_at_ctx(vol, pos, 1, chunk, chunk_abs)?[0];
        }
        pos = pos.checked_add(1)?;
        match marker {
            0xD9 => {
                let total = pos.checked_sub(abs)?;
                return if (4..=max_size).contains(&total) {
                    Some(total)
                } else {
                    None
                };
            }
            0x00 | 0xD8 => return None,
            0x01 | 0xD0..=0xD7 => continue,
            0xDA => {
                let lb = read_at_ctx(vol, pos, 2, chunk, chunk_abs)?;
                let seg_len = u16::from_be_bytes([lb[0], lb[1]]) as u64;
                if seg_len < 2 {
                    return None;
                }
                sos_scan_from = Some(pos.checked_add(seg_len)?);
                break;
            }
            _ => {
                let lb = read_at_ctx(vol, pos, 2, chunk, chunk_abs)?;
                let seg_len = u16::from_be_bytes([lb[0], lb[1]]) as u64;
                if seg_len < 2 {
                    return None;
                }
                pos = pos.checked_add(seg_len)?;
            }
        }
    }
    let from = sos_scan_from?;
    let e = find_forward_ctx(
        vol,
        from,
        limit.saturating_sub(from),
        cancel,
        chunk,
        chunk_abs,
        &mut terms.eoi,
    )?;
    let end = e.checked_add(2)?;
    if end <= abs || end - abs < 4 || end - abs > max_size {
        return None;
    }
    Some(end - abs)
}

fn pdf_size(
    vol: &Volume,
    abs: u64,
    max_size: u64,
    cancel: &AtomicBool,
    chunk: &[u8],
    chunk_abs: u64,
    terms: &mut TermCache,
) -> Option<u64> {
    let v = read_at_ctx(vol, abs + 5, 1, chunk, chunk_abs)?;
    if !v[0].is_ascii_digit() {
        return None;
    }
    let volume_end = if vol.size > 0 { vol.size } else { u64::MAX };
    let limit = abs.saturating_add(max_size).min(volume_end);
    let mut search_from = abs + 5;
    let mut last_end: Option<u64> = None;
    for _ in 0..64 {
        let e = find_forward_ctx(
            vol,
            search_from,
            limit.saturating_sub(search_from),
            cancel,
            chunk,
            chunk_abs,
            &mut terms.pdf_eof,
        )?;
        let mut end = e.checked_add(5)?;
        if let Some(b1) = read_at_ctx(vol, end, 1, chunk, chunk_abs) {
            if b1[0] == b'\r' {
                end += 1;
                if let Some(b2) = read_at_ctx(vol, end, 1, chunk, chunk_abs) {
                    if b2[0] == b'\n' {
                        end += 1;
                    }
                }
            } else if b1[0] == b'\n' {
                end += 1;
            }
        }
        if end <= abs || end - abs > max_size {
            break;
        }
        last_end = Some(end);
        // Check for an incremental PDF update right after `%%EOF`.
        let mut peek_pos = end;
        let mut is_update = false;
        if let Some(peek) = read_at_ctx(vol, peek_pos, 32.min(limit.saturating_sub(peek_pos) as usize), chunk, chunk_abs) {
            let mut skip = 0usize;
            while skip < peek.len() && matches!(peek[skip], b' ' | b'\t' | b'\r' | b'\n') {
                skip += 1;
            }
            if skip < peek.len() {
                let tail = &peek[skip..];
                if tail.starts_with(b"%PDF-") {
                    break;
                }
                if tail.starts_with(b"xref")
                    || tail.starts_with(b"%")
                    || (tail[0].is_ascii_digit()
                        && tail.windows(4).any(|w| w == b" obj"))
                {
                    peek_pos = end + skip as u64;
                    is_update = true;
                }
            }
        }
        if !is_update {
            break;
        }
        search_from = peek_pos;
    }
    let end = last_end?;
    if end <= abs || end - abs > max_size {
        return None;
    }
    Some(end - abs)
}

fn sevenz_size(vol: &Volume, abs: u64, max_size: u64) -> Option<u64> {
    let h = read_n(vol, abs, 32)?;
    if &h[0..6] != SIG_7Z {
        return None;
    }
    let next_off = u64::from_le_bytes(h[12..20].try_into().ok()?);
    let next_size = u64::from_le_bytes(h[20..28].try_into().ok()?);
    let total = 32u64.checked_add(next_off)?.checked_add(next_size)?;
    if total < 32 || total > max_size {
        return None;
    }
    if vol.size > 0 && abs.checked_add(total)? > vol.size {
        return None;
    }
    Some(total)
}

fn bmp_size(vol: &Volume, abs: u64, max_size: u64) -> Option<u64> {
    let h = read_n(vol, abs, 18)?;
    if &h[0..2] != SIG_BMP {
        return None;
    }
    let file_size = u32::from_le_bytes(h[2..6].try_into().ok()?) as u64;
    if file_size < 26 || file_size > max_size {
        return None;
    }
    if h[6] != 0 || h[7] != 0 || h[8] != 0 || h[9] != 0 {
        return None;
    }
    let off_bits = u32::from_le_bytes(h[10..14].try_into().ok()?) as u64;
    if off_bits < 14 || off_bits > file_size {
        return None;
    }
    let dib = u32::from_le_bytes(h[14..18].try_into().ok()?);
    if !matches!(dib, 12 | 40 | 52 | 56 | 64 | 108 | 124) {
        return None;
    }
    if vol.size > 0 && abs.checked_add(file_size)? > vol.size {
        return None;
    }
    Some(file_size)
}

/// Parse a GIF stream to its 0x3B trailer.
fn gif_info(vol: &Volume, abs: u64, max_size: u64) -> Option<(&'static str, u64)> {
    let h = read_n(vol, abs, 13)?;
    if &h[0..6] != SIG_GIF87 && &h[0..6] != SIG_GIF89 {
        return None;
    }
    let volume_end = if vol.size > 0 { vol.size } else { u64::MAX };
    let limit = abs.saturating_add(max_size).min(volume_end);
    let mut pos: u64 = 13;
    let packed = h[10];
    if packed & 0x80 != 0 {
        pos += 3u64 * (1u64 << ((packed & 7) as u32 + 1));
    }
    let mut guard = 0u32;
    while guard < 2_000_000 {
        guard += 1;
        if abs.saturating_add(pos).saturating_add(1) > limit {
            return None;
        }
        let c = read_n(vol, abs + pos, 1)?[0];
        pos += 1;
        match c {
            0x3B => return Some(("gif", pos)),
            0x21 => {
                // Extension: label byte then sub-blocks.
                if abs.saturating_add(pos).saturating_add(1) > limit {
                    return None;
                }
                pos += 1;
                loop {
                    if abs.saturating_add(pos).saturating_add(1) > limit {
                        return None;
                    }
                    let sz = read_n(vol, abs + pos, 1)?[0] as u64;
                    pos += 1;
                    if sz == 0 {
                        break;
                    }
                    pos += sz;
                }
            }
            0x2C => {
                // Image descriptor (9 bytes) + optional local color table.
                let d = read_n(vol, abs + pos, 9)?;
                let lpacked = d[8];
                pos += 9;
                if lpacked & 0x80 != 0 {
                    pos += 3u64 * (1u64 << ((lpacked & 7) as u32 + 1));
                }
                pos += 1; // LZW minimum code size
                loop {
                    if abs.saturating_add(pos).saturating_add(1) > limit {
                        return None;
                    }
                    let sz = read_n(vol, abs + pos, 1)?[0] as u64;
                    pos += 1;
                    if sz == 0 {
                        break;
                    }
                    pos += sz;
                }
            }
            _ => return None,
        }
        if abs.saturating_add(pos) > limit {
            return None;
        }
    }
    None
}

fn riff_info(vol: &Volume, abs: u64, max_size: u64) -> Option<(&'static str, u64)> {
    let h = read_n(vol, abs, 12)?;
    if &h[0..4] != SIG_RIFF {
        return None;
    }
    let size = u32::from_le_bytes(h[4..8].try_into().ok()?) as u64;
    let total = size.checked_add(8)?;
    if size < 4 || total > max_size {
        return None;
    }
    let ext = match &h[8..12] {
        b"WAVE" => "wav",
        b"AVI " => "avi",
        b"WEBP" => "webp",
        _ => return None,
    };
    if vol.size > 0 && abs.checked_add(total)? > vol.size {
        return None;
    }
    Some((ext, total))
}

fn sqlite_size(vol: &Volume, abs: u64, max_size: u64) -> Option<u64> {
    let h = read_n(vol, abs, 32)?;
    if &h[0..16] != SIG_SQLITE {
        return None;
    }
    let ps_raw = u16::from_be_bytes([h[16], h[17]]);
    let page_size = if ps_raw == 1 {
        65536u64
    } else {
        ps_raw as u64
    };
    if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
        return None;
    }
    let pages = u32::from_be_bytes(h[28..32].try_into().ok()?) as u64;
    if pages == 0 {
        return None;
    }
    let size = pages.checked_mul(page_size)?;
    if size > max_size {
        return None;
    }
    if vol.size > 0 && abs.checked_add(size)? > vol.size {
        return None;
    }
    Some(size)
}

/// Walk ISO BMFF (MP4 / MOV / HEIC) top-level atoms starting at `ftyp_pos - 4`.
fn mp4_info(vol: &Volume, ftyp_pos: u64, max_size: u64) -> Option<(&'static str, u64, u64)> {
    if ftyp_pos < 4 {
        return None;
    }
    let start = ftyp_pos - 4;
    let volume_end = if vol.size > 0 { vol.size } else { u64::MAX };
    let limit = start.saturating_add(max_size).min(volume_end);
    let mut pos = start;
    let mut atoms = 0u32;
    let mut ext = "mp4";
    let mut saw_ftyp = false;
    while pos.saturating_add(8) <= limit && atoms < 100000 {
        let h8 = read_n(vol, pos, 8)?;
        let sz32 = u32::from_be_bytes([h8[0], h8[1], h8[2], h8[3]]);
        let typ = &h8[4..8];
        let (hdr, size) = if sz32 == 1 {
            let h16 = read_n(vol, pos, 16)?;
            let large = u64::from_be_bytes(h16[8..16].try_into().ok()?);
            (16u64, large)
        } else if sz32 == 0 {
            let end = limit;
            if !saw_ftyp || end <= start {
                return None;
            }
            return Some((ext, start, end - start));
        } else {
            (8u64, sz32 as u64)
        };
        if size < hdr || pos.saturating_add(size) > limit {
            break;
        }
        if atoms == 0 {
            if typ != SIG_FTYP {
                return None;
            }
            saw_ftyp = true;
            if size >= 12 {
                if let Some(brand) = read_n(vol, pos + 8, 4) {
                    if &brand == b"qt  " {
                        ext = "mov";
                    } else if &brand == b"heic"
                        || &brand == b"heix"
                        || &brand == b"mif1"
                        || &brand == b"msf1"
                        || &brand == b"avif"
                    {
                        ext = "heic";
                    }
                }
            }
        }
        pos += size;
        atoms += 1;
    }
    if saw_ftyp && atoms >= 1 && pos > start {
        Some((ext, start, pos - start))
    } else {
        None
    }
}

fn validate<'a>(
    vol: &Volume,
    kind: Kind,
    abs: u64,
    max_size: u64,
    cancel: &AtomicBool,
    chunk: &[u8],
    chunk_abs: u64,
    terms: &mut TermCache,
    custom: &'a [CustomType],
) -> Option<(&'a str, &'a str, u64, u64)> {
    match kind {
        Kind::Zip => zip_size(vol, abs, max_size, cancel, chunk, chunk_abs, terms)
            .map(|s| ("zip", "zip", abs, s)),
        Kind::Png => png_size(vol, abs, max_size, cancel, chunk, chunk_abs, terms)
            .map(|s| ("png", "png", abs, s)),
        Kind::Jpg => jpg_size(vol, abs, max_size, cancel, chunk, chunk_abs, terms)
            .map(|s| ("jpg", "jpg", abs, s)),
        Kind::Pdf => pdf_size(vol, abs, max_size, cancel, chunk, chunk_abs, terms)
            .map(|s| ("pdf", "pdf", abs, s)),
        Kind::SevenZ => sevenz_size(vol, abs, max_size).map(|s| ("7z", "7z", abs, s)),
        Kind::Bmp => bmp_size(vol, abs, max_size).map(|s| ("bmp", "bmp", abs, s)),
        Kind::Gif => gif_info(vol, abs, max_size).map(|(ext, s)| ("gif", ext, abs, s)),
        Kind::Riff => riff_info(vol, abs, max_size).map(|(ext, s)| ("riff", ext, abs, s)),
        Kind::Sqlite => sqlite_size(vol, abs, max_size).map(|s| ("sqlite", "sqlite", abs, s)),
        Kind::Mp4 => mp4_info(vol, abs, max_size).map(|(ext, start, s)| ("mp4", ext, start, s)),
        Kind::Custom(ci) => {
            let def = custom.get(ci as usize)?;
            custom_size(vol, def, abs, max_size, cancel)
                .map(|s| (def.id.as_str(), def.ext.as_str(), abs, s))
        }
    }
}

/// Size of a user-defined file type: from the file start to the end marker
/// (inclusive), searched up to `max_size`.
fn custom_size(
    vol: &Volume,
    def: &CustomType,
    abs: u64,
    max_size: u64,
    cancel: &AtomicBool,
) -> Option<u64> {
    if def.end.is_empty() {
        return None;
    }
    let volume_end = if vol.size > 0 { vol.size } else { u64::MAX };
    let limit = abs.saturating_add(max_size).min(volume_end);
    let from = abs
        .saturating_add(def.sig_offset)
        .saturating_add(def.sig.len() as u64);
    if from >= limit {
        return None;
    }
    let end_pos = find_forward_plain(vol, from, limit, &def.end, cancel)?;
    let total = end_pos
        .checked_add(def.end.len() as u64)?
        .checked_sub(abs)?;
    if total == 0 || total > max_size {
        return None;
    }
    Some(total)
}

/// Plain forward search for `needle` in `[from, limit)` (no cache). Used for
/// user-defined file types whose terminators vary per type.
fn find_forward_plain(
    vol: &Volume,
    from: u64,
    limit: u64,
    needle: &[u8],
    cancel: &AtomicBool,
) -> Option<u64> {
    if needle.is_empty() || from >= limit {
        return None;
    }
    let block = 4 * 1024 * 1024u64;
    let mut pos = from;
    let mut tail: Vec<u8> = Vec::new();
    while pos < limit {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        let want = block.min(limit - pos) as usize;
        let mut buf = vec![0u8; want];
        let got = vol.read_at(pos, &mut buf).ok()?;
        buf.truncate(got);
        if got == 0 {
            break;
        }
        let base = pos.saturating_sub(tail.len() as u64);
        let mut combined = Vec::with_capacity(tail.len() + buf.len());
        combined.extend_from_slice(&tail);
        combined.extend_from_slice(&buf);
        for p in memmem::find_iter(&combined, needle) {
            let at = base + p as u64;
            if at >= from && at < pos + got as u64 {
                return Some(at);
            }
        }
        let keep = (needle.len() - 1).min(combined.len());
        tail = combined[combined.len() - keep..].to_vec();
        pos += got as u64;
        if got < want {
            break;
        }
    }
    None
}

/// Cheap in-memory pre-check run on the already-read chunk before any disk
/// validation. Rejects most false signature matches (especially 2-byte `BM`).
fn fast_precheck(kind: Kind, s: &[u8]) -> bool {
    match kind {
        Kind::Bmp => {
            if s.len() < 18 || &s[0..2] != SIG_BMP {
                return false;
            }
            let fs = u32::from_le_bytes([s[2], s[3], s[4], s[5]]) as u64;
            if fs < 26 {
                return false;
            }
            if s[6] != 0 || s[7] != 0 || s[8] != 0 || s[9] != 0 {
                return false;
            }
            let off = u32::from_le_bytes([s[10], s[11], s[12], s[13]]) as u64;
            if off < 14 || off > fs {
                return false;
            }
            let dib = u32::from_le_bytes([s[14], s[15], s[16], s[17]]);
            matches!(dib, 12 | 40 | 52 | 56 | 64 | 108 | 124)
        }
        Kind::Zip => {
            if s.len() < 30 {
                return false;
            }
            let version = u16::from_le_bytes([s[4], s[5]]);
            let method = u16::from_le_bytes([s[8], s[9]]);
            let fnlen = u16::from_le_bytes([s[26], s[27]]) as usize;
            let extralen = u16::from_le_bytes([s[28], s[29]]) as usize;
            if !(version <= 100 && method <= 99 && fnlen > 0 && fnlen <= 1024 && extralen <= 4096)
            {
                return false;
            }
            if s.len() >= 30 + fnlen {
                for &b in &s[30..30 + fnlen] {
                    if b < 0x20 || b == 0x7F {
                        return false;
                    }
                }
            }
            true
        }
        Kind::Png => s.len() >= 16 && &s[12..16] == b"IHDR",
        // The 3-byte SOI+marker signature (FF D8 FF) is already specific; the
        // following byte is any JPEG marker (E0-EF APPn, DB DQT, C0-CF SOFn,
        // DD DRI, FE COM, DA SOS), so no further filtering is applied.
        Kind::Jpg => s.len() >= 4,
        Kind::Pdf => s.len() >= 6 && s[5].is_ascii_digit(),
        Kind::Riff => s.len() >= 12 && matches!(&s[8..12], b"WAVE" | b"AVI " | b"WEBP"),
        Kind::Mp4 => s.len() >= 12,
        _ => true,
    }
}

enum Inline {
    Hit(&'static str, &'static str, u64, u64),
    Invalid,
    Fallback,
}

/// Size validation entirely from bytes already present in the chunk (no disk
/// reads) for formats whose header carries their total size.
fn validate_inline(kind: Kind, s: &[u8], abs: u64, max_size: u64, vol_size: u64) -> Inline {
    match kind {
        Kind::Bmp => {
            if s.len() < 18 {
                return Inline::Fallback;
            }
            let file_size = u32::from_le_bytes([s[2], s[3], s[4], s[5]]) as u64;
            if file_size < 26 || file_size > max_size {
                return Inline::Invalid;
            }
            if vol_size > 0 && abs.saturating_add(file_size) > vol_size {
                return Inline::Invalid;
            }
            Inline::Hit("bmp", "bmp", abs, file_size)
        }
        Kind::Riff => {
            if s.len() < 12 {
                return Inline::Fallback;
            }
            let size = u32::from_le_bytes([s[4], s[5], s[6], s[7]]) as u64;
            let total = size + 8;
            if size < 4 || total > max_size {
                return Inline::Invalid;
            }
            if vol_size > 0 && abs.saturating_add(total) > vol_size {
                return Inline::Invalid;
            }
            let ext = match &s[8..12] {
                b"WAVE" => "wav",
                b"AVI " => "avi",
                b"WEBP" => "webp",
                _ => return Inline::Invalid,
            };
            Inline::Hit("riff", ext, abs, total)
        }
        Kind::Sqlite => {
            if s.len() < 32 {
                return Inline::Fallback;
            }
            if &s[0..16] != SIG_SQLITE {
                return Inline::Invalid;
            }
            let ps_raw = u16::from_be_bytes([s[16], s[17]]);
            let page_size = if ps_raw == 1 { 65536u64 } else { ps_raw as u64 };
            if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
                return Inline::Invalid;
            }
            let pages = u32::from_be_bytes([s[28], s[29], s[30], s[31]]) as u64;
            if pages == 0 {
                return Inline::Invalid;
            }
            let Some(size) = pages.checked_mul(page_size) else {
                return Inline::Invalid;
            };
            if size > max_size || (vol_size > 0 && abs.saturating_add(size) > vol_size) {
                return Inline::Invalid;
            }
            Inline::Hit("sqlite", "sqlite", abs, size)
        }
        Kind::SevenZ => {
            if s.len() < 32 {
                return Inline::Fallback;
            }
            if &s[0..6] != SIG_7Z {
                return Inline::Invalid;
            }
            let next_off = u64::from_le_bytes(s[12..20].try_into().unwrap_or([0; 8]));
            let next_size = u64::from_le_bytes(s[20..28].try_into().unwrap_or([0; 8]));
            let Some(total) = 32u64
                .checked_add(next_off)
                .and_then(|v| v.checked_add(next_size))
            else {
                return Inline::Invalid;
            };
            if total < 32 || total > max_size {
                return Inline::Invalid;
            }
            if vol_size > 0 && abs.saturating_add(total) > vol_size {
                return Inline::Invalid;
            }
            Inline::Hit("7z", "7z", abs, total)
        }
        _ => Inline::Fallback,
    }
}

fn push_hit(
    hits: &mut Vec<CarveHit>,
    seen: &mut HashSet<(u64, usize)>,
    kind_num: usize,
    kind: &str,
    ext: &str,
    abs: u64,
    size: u64,
) {
    if hits.len() >= MAX_CARVE_HITS {
        return;
    }
    if seen.insert((abs, kind_num)) {
        hits.push(CarveHit {
            kind: kind.to_string(),
            ext: ext.to_string(),
            start: abs,
            size,
            name: format!("carved_{}_{:08X}.{}", kind, abs, ext),
        });
    }
}

/// Core carving over explicit runs expressed in units of `unit` bytes.
/// Work is split into 8 MiB chunks scanned in parallel (each chunk reads 64
/// extra lookahead bytes so signatures crossing a chunk boundary are found).
pub fn carve_runs(
    vol: &Volume,
    unit: u64,
    runs: &[(u64, u64)],
    max_size: u64,
    bitmap: Option<&[u8]>,
    cancel: &AtomicBool,
    progress: &dyn Fn(CarveProgress),
) -> Result<CarveResult, String> {
    use std::sync::atomic::{AtomicU64, AtomicUsize};

    let unit = unit.max(512);
    let total_bytes: u64 = runs.iter().map(|(_, c)| c.saturating_mul(unit)).sum();
    let chunk = 8u64 * 1024 * 1024;
    let look = 64u64;
    let mut tasks: Vec<(u64, u64)> = Vec::new();
    for &(start_cluster, count) in runs {
        let run_bytes = count.saturating_mul(unit);
        let mut done = 0u64;
        while done < run_bytes {
            let n = chunk.min(run_bytes - done);
            tasks.push((start_cluster.saturating_mul(unit) + done, n));
            done += n;
        }
    }
    if tasks.is_empty() {
        return Ok(CarveResult {
            hits: Vec::new(),
            scanned_bytes: 0,
            total_found: 0,
            truncated: false,
            in_use: 0,
            bad_chunks: 0,
        });
    }
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 24)
        .min(tasks.len());

    let next_idx = AtomicUsize::new(0);
    let done_bytes = AtomicU64::new(0);
    let found_count = AtomicUsize::new(0);
    let in_use_count = AtomicUsize::new(0);
    let recorded_count = AtomicUsize::new(0);
    let bad_chunks_count = AtomicU64::new(0);
    let finished = AtomicUsize::new(0);

    // User-defined file types (filetypes.txt), snapshotted for this pass.
    let custom: Vec<CustomType> = crate::filetypes::custom_snapshot();
    let builtin: Vec<(&'static [u8], Kind)> = vec![
        (SIG_ZIP, Kind::Zip),
        (SIG_PNG, Kind::Png),
        (SIG_JPG, Kind::Jpg),
        (SIG_PDF, Kind::Pdf),
        (SIG_7Z, Kind::SevenZ),
        (SIG_BMP, Kind::Bmp),
        (SIG_GIF87, Kind::Gif),
        (SIG_GIF89, Kind::Gif),
        (SIG_RIFF, Kind::Riff),
        (SIG_SQLITE, Kind::Sqlite),
        (SIG_FTYP, Kind::Mp4),
    ];
    let results: Vec<Result<Vec<CarveHit>, String>> = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..threads {
            handles.push(scope.spawn(|| -> Result<Vec<CarveHit>, String> {
                let mut sigs: Vec<(Vec<u8>, Kind)> = builtin
                    .iter()
                    .map(|(n, k)| (n.to_vec(), *k))
                    .collect();
                for (ci, c) in custom.iter().enumerate() {
                    if !c.sig.is_empty() && !c.end.is_empty() {
                        sigs.push((c.sig.clone(), Kind::Custom(ci as u32)));
                    }
                }
                let finders: Vec<Finder> =
                    sigs.iter().map(|(n, _)| Finder::new(n.as_slice())).collect();
                let mut local_hits: Vec<CarveHit> = Vec::new();
                let mut seen: HashSet<(u64, usize)> = HashSet::new();
                let mut terms = TermCache::new();
                let vol_size = vol.size;
                let result = (|| -> Result<(), String> {
                    loop {
                        if cancel.load(Ordering::Relaxed) {
                            break;
                        }
                        let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                        if idx >= tasks.len() {
                            break;
                        }
                        let (abs_start, len) = tasks[idx];
                        let mut total_read = len;
                        if vol_size > abs_start.saturating_add(len) {
                            total_read += look.min(vol_size - (abs_start + len));
                        }
                        let mut buf = vec![0u8; total_read as usize];
                        let got = match vol.read_at(abs_start, &mut buf) {
                            Ok(g) if (g as u64) >= len => g,
                            _ => {
                                // Bad-sector fallback: read in 64 KiB sub-chunks with
                                // retries and alternate paths; zero-fill unreadable ones.
                                let sub = 64 * 1024usize;
                                let mut off = 0usize;
                                while off < buf.len() {
                                    if cancel.load(Ordering::Relaxed) {
                                        break;
                                    }
                                    let take = sub.min(buf.len() - off);
                                    let slice = &mut buf[off..off + take];
                                    let pos = abs_start + off as u64;
                                    let mut ok = false;
                                    for _ in 0..2 {
                                        if let Ok(n) = vol.read_at(pos, slice) {
                                            if n == take {
                                                ok = true;
                                                break;
                                            }
                                        }
                                    }
                                    if ok {
                                        let _ = vol.try_alternates(pos, slice, unit as usize);
                                    } else {
                                        slice.fill(0);
                                        if vol.try_alternates(pos, slice, unit as usize).is_none() {
                                            bad_chunks_count.fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                    off += take;
                                }
                                buf.len()
                            }
                        };
                        let buf = &buf[..got];
                        terms.set_chunk(abs_start, abs_start + got as u64);
                        if local_hits.len() < MAX_CARVE_HITS {
                            for (i, finder) in finders.iter().enumerate() {
                                let kind = sigs[i].1;
                                // An MP4/MOV/HEIC file starts 4 bytes before its
                                // `ftyp` signature, so signatures within the first
                                // 4 bytes after this chunk belong to it too.
                                let own_end = if kind == Kind::Mp4 { len + 4 } else { len };
                                for p in finder.find_iter(buf) {
                                    if p as u64 >= own_end {
                                        break;
                                    }
                                    if local_hits.len() >= MAX_CARVE_HITS {
                                        break;
                                    }
                                    if kind == Kind::Mp4 {
                                        if p < 4 {
                                            continue;
                                        }
                                        let sz = u32::from_be_bytes([
                                            buf[p - 4],
                                            buf[p - 3],
                                            buf[p - 2],
                                            buf[p - 1],
                                        ]);
                                        if !(8..=1024 * 1024).contains(&sz) {
                                            continue;
                                        }
                                    }
                                    if !fast_precheck(kind, &buf[p..]) {
                                        continue;
                                    }
                                    let sig_abs = abs_start + p as u64;
                                    let abs = match kind {
                                        Kind::Custom(ci) => {
                                            let off = custom
                                                .get(ci as usize)
                                                .map(|c| c.sig_offset)
                                                .unwrap_or(0);
                                            match sig_abs.checked_sub(off) {
                                                Some(v) => v,
                                                None => continue,
                                            }
                                        }
                                        _ => sig_abs,
                                    };
                                    let key_start = if kind == Kind::Mp4 {
                                        abs.saturating_sub(4)
                                    } else {
                                        abs
                                    };
                                    if seen.contains(&(key_start, kind.num())) {
                                        continue;
                                    }
                                    // A cluster in use ($Bitmap) belongs to an
                                    // existing file: the signature match is
                                    // counted and skipped without validation.
                                    if let Some(bm) = bitmap {
                                        if crate::ntfs::bitmap_bit(bm, key_start / unit) {
                                            in_use_count.fetch_add(1, Ordering::Relaxed);
                                            continue;
                                        }
                                    }
                                    let valid = match validate_inline(
                                        kind,
                                        &buf[p..],
                                        abs,
                                        max_size,
                                        vol_size,
                                    ) {
                                        Inline::Hit(kid, ext, start, size) => {
                                            Some((kid, ext, start, size))
                                        }
                                        Inline::Invalid => None,
                                        Inline::Fallback => validate(
                                            vol,
                                            kind,
                                            abs,
                                            max_size,
                                            cancel,
                                            buf,
                                            abs_start,
                                            &mut terms,
                                            &custom,
                                        ),
                                    };
                                    if let Some((kid, ext, start, size)) = valid {
                                        found_count.fetch_add(1, Ordering::Relaxed);
                                        // Global cap: hits validated beyond
                                        // MAX_CARVE_HITS are counted but not
                                        // pushed (truncated is reported).
                                        let slot = recorded_count.fetch_add(1, Ordering::Relaxed);
                                        if slot < MAX_CARVE_HITS {
                                            push_hit(
                                                &mut local_hits,
                                                &mut seen,
                                                kind.num(),
                                                kid,
                                                ext,
                                                start,
                                                size,
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        done_bytes.fetch_add(len, Ordering::Relaxed);
                    }
                    Ok(())
                })();
                finished.fetch_add(1, Ordering::Relaxed);
                result.map(|()| local_hits)
            }));
        }
        while finished.load(Ordering::Relaxed) < threads {
            progress(CarveProgress {
                done: done_bytes.load(Ordering::Relaxed),
                total: total_bytes,
                found: found_count.load(Ordering::Relaxed),
            });
            std::thread::sleep(std::time::Duration::from_millis(120));
        }
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_else(|_| Err("carve worker panicked".to_string())))
            .collect()
    });

    let mut hits: Vec<CarveHit> = Vec::new();
    for r in results {
        hits.extend(r?);
    }
    if cancel.load(Ordering::Relaxed) {
        return Err(CANCELLED.to_string());
    }
    hits.sort_by_key(|h| h.start);
    let mut dedup: Vec<CarveHit> = Vec::with_capacity(hits.len());
    let mut keys: HashSet<(u64, String)> = HashSet::new();
    for h in hits {
        if keys.insert((h.start, h.kind.clone())) {
            dedup.push(h);
        }
    }
    dedup.truncate(MAX_CARVE_HITS);
    // `total_found`: validated hits in free clusters (before the cap).
    // `in_use`: signature matches in used clusters (not validated, not listed).
    let in_use = in_use_count.load(Ordering::Relaxed);
    let total_found = found_count.load(Ordering::Relaxed).max(dedup.len());
    let truncated = total_found > dedup.len();
    progress(CarveProgress {
        done: total_bytes,
        total: total_bytes,
        found: total_found,
    });
    Ok(CarveResult {
        hits: dedup,
        scanned_bytes: total_bytes,
        total_found,
        truncated,
        in_use,
        bad_chunks: bad_chunks_count.load(Ordering::Relaxed),
    })
}

pub fn carve_volume(
    volume_path: &str,
    free_only: bool,
    max_size: u64,
    cancel: &AtomicBool,
    progress: &dyn Fn(CarveProgress),
) -> Result<CarveResult, String> {
    let (vol, fs) = crate::fsdetect::open_any(volume_path)?;
    let unit = fs.unit_size.max(512);
    let runs: Vec<(u64, u64)> = if fs.kind == crate::fsdetect::FsKind::Ntfs && free_only {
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
    carve_runs(&vol, unit, &runs, max_size, None, cancel, progress)
}

pub fn recover_hits(
    volume_path: &str,
    hits: &[CarveHit],
    out_dir: &Path,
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
    let cs = fs.unit_size.max(512);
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
        let dest = match crate::recover::resolve_dest(out_dir, &h.name, 0, h.size, opts.conflict) {
            Some(d) => d,
            None => {
                report.skipped += 1;
                continue;
            }
        };
        let guard = crate::recover::OverwriteGuard::begin(&dest);
        // Same bad-sector handling as MFT recovery: three retries, then the
        // alternate raw paths, then the configured fill byte — so one
        // unreadable chunk no longer discards the whole carved file.
        let res: Result<RecoveredFile, String> = (|| {
            let mut f = File::create(&dest).map_err(|e| format!("{}: {}", dest.display(), e))?;
            let mut remaining = h.size;
            let mut off = h.start;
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
                let mut coff = 0usize;
                let csz = cs as usize;
                while coff + csz <= n {
                    clusters_total += 1;
                    match crate::recover::classify_cluster(&buf[coff..coff + csz]) {
                        0 => clusters_data += 1,
                        1 => clusters_ff += 1,
                        _ => clusters_zero += 1,
                    }
                    coff += csz;
                }
                if coff < n {
                    clusters_total += 1;
                    match crate::recover::classify_cluster(&buf[coff..n]) {
                        0 => clusters_data += 1,
                        1 => clusters_ff += 1,
                        _ => clusters_zero += 1,
                    }
                }
                f.write_all(&buf)
                    .map_err(|e| crate::i18n::trf("ErrWrite", &[crate::i18n::Arg::from(e.to_string())]))?;
                off += n as u64;
                remaining -= n as u64;
            }
            f.flush()
                .map_err(|e| crate::i18n::trf("ErrWrite", &[crate::i18n::Arg::from(e.to_string())]))?;
            Ok(RecoveredFile {
                name: h.name.clone(),
                path: dest.to_string_lossy().to_string(),
                size: h.size,
                resident: false,
                clusters_total,
                clusters_data,
                clusters_ff,
                clusters_zero,
                bad_chunks,
                alt_reads,
                alt_path,
            })
        })();
        match res {
            Ok(rf) => {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn term_index_does_not_skip_terminator_straddling_4mb_block() {
        let dir = std::env::temp_dir().join(format!("wdr_term_bnd_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let img_path = dir.join("term.img");
        let block = 4 * 1024 * 1024usize;
        let mut img = vec![0u8; block + 4096];
        // First hit well inside the first 4 MiB block.
        let hit1 = 100usize;
        img[hit1..hit1 + 4].copy_from_slice(b"IEND");
        // Second hit straddling the exact 4 MiB boundary (bytes block-2..block+2).
        let hit2 = block - 2;
        img[hit2..hit2 + 4].copy_from_slice(b"IEND");
        std::fs::write(&img_path, &img).unwrap();

        let vol = Volume::open(img_path.to_str().unwrap()).unwrap();
        let cancel = AtomicBool::new(false);
        let mut idx = TermIndex::new(b"IEND");
        let f1 = idx.find(&vol, 0, img.len() as u64, &cancel, &[]);
        assert_eq!(f1, Some(hit1 as u64));
        // Now search past hit1: must still find hit2 across the 4 MiB boundary.
        let f2 = idx.find(&vol, (hit1 + 4) as u64, img.len() as u64, &cancel, &[]);
        assert_eq!(f2, Some(hit2 as u64), "straddling terminator must not be dropped");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
