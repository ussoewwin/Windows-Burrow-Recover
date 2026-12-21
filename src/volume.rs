//! Raw volume / image file access.
//!
//! Windows requires reads from a raw volume device (`\\.\D:`) to be aligned to
//! the sector size. `Volume::read_at` hides that by doing aligned reads
//! internally and returning the requested slice.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

pub struct Volume {
    file: File,
    pub path: String,
    pub raw: bool,
    pub align: u64,
    pub size: u64,
}

impl Volume {
    pub fn open(input: &str) -> Result<Volume, String> {
        let path = normalize_volume_path(input);
        if path.is_empty() {
            return Err("ボリュームパスが空です".to_string());
        }
        let raw = path.starts_with(r"\\.\") || path.starts_with(r"\\?\");
        let file = File::open(&path).map_err(|e| {
            if raw {
                format!(
                    "ボリュームを開けません: {} ({}) — 管理者権限で実行してください",
                    path, e
                )
            } else {
                format!("ファイルを開けません: {} ({})", path, e)
            }
        })?;
        let size = if raw {
            0
        } else {
            file.metadata().map(|m| m.len()).unwrap_or(0)
        };
        Ok(Volume {
            file,
            path,
            raw,
            align: 512,
            size,
        })
    }

    pub fn set_alignment(&mut self, bytes_per_sector: u64) {
        if bytes_per_sector >= 512 {
            self.align = bytes_per_sector;
        }
    }

    pub fn set_size(&mut self, size: u64) {
        self.size = size;
    }

    /// Read up to `buf.len()` bytes at `offset`. Returns the number of bytes read.
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if !self.raw {
            let mut f = &self.file;
            f.seek(SeekFrom::Start(offset))?;
            let mut total = 0usize;
            while total < buf.len() {
                match f.read(&mut buf[total..]) {
                    Ok(0) => break,
                    Ok(n) => total += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
            return Ok(total);
        }

        // Raw device: align both offset and length to `align`.
        let align = self.align.max(512);
        let len = buf.len() as u64;
        let start = offset - (offset % align);
        let end = offset.saturating_add(len);
        let mut end_aligned = ((end + align - 1) / align) * align;
        if self.size > 0 {
            if start >= self.size {
                return Ok(0);
            }
            let size_aligned = ((self.size + align - 1) / align) * align;
            if end_aligned > size_aligned {
                end_aligned = size_aligned;
            }
        }
        let want = (end_aligned - start) as usize;
        let mut tmp = vec![0u8; want];
        let mut f = &self.file;
        f.seek(SeekFrom::Start(start))?;
        let mut got = 0usize;
        while got < want {
            match f.read(&mut tmp[got..]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        let skip = (offset - start) as usize;
        if skip >= got {
            return Ok(0);
        }
        let n = (got - skip).min(buf.len());
        buf[..n].copy_from_slice(&tmp[skip..skip + n]);
        Ok(n)
    }

    /// Read exactly `buf.len()` bytes, looping over partial reads.
    pub fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), String> {
        let mut done = 0usize;
        while done < buf.len() {
            let pos = offset + done as u64;
            let n = self.read_at(pos, &mut buf[done..]).map_err(|e| {
                format!("読み取りエラー (offset={}): {}", pos, e)
            })?;
            if n == 0 {
                return Err(format!(
                    "読み取りが途中で終了しました (offset={}, got={}/{})",
                    pos,
                    done,
                    buf.len()
                ));
            }
            done += n;
        }
        Ok(())
    }
}

/// Turn user input such as `D:`, `D:\`, `\\.\D:` into a device path.
/// Anything else is returned unchanged (e.g. an image file path).
pub fn normalize_volume_path(input: &str) -> String {
    let t = input.trim();
    if t.is_empty() {
        return String::new();
    }
    if t.starts_with(r"\\.\") || t.starts_with(r"\\?\") {
        return t.to_string();
    }
    let b = t.as_bytes();
    if b.len() == 1 && b[0].is_ascii_alphabetic() {
        return format!(r"\\.\{}:", (b[0] as char).to_ascii_uppercase());
    }
    if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return format!(r"\\.\{}:", (b[0] as char).to_ascii_uppercase());
    }
    if b.len() == 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b[2] == b'\\' || b[2] == b'/')
    {
        return format!(r"\\.\{}:", (b[0] as char).to_ascii_uppercase());
    }
    t.to_string()
}

/// "D:\" style prefix for a raw volume path; empty for image files / shadow copies.
pub fn drive_prefix(path: &str) -> String {
    if let Some(rest) = path.trim().strip_prefix(r"\\.\") {
        let b = rest.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            return format!("{}:\\", (b[0] as char).to_ascii_uppercase());
        }
    }
    String::new()
}
