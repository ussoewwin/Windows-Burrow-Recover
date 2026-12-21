//! User-defined Known File Types ("Customizing File Types" equivalent).
//!
//! A plain-text `filetypes.txt` next to the executable adds extra signatures
//! to the full-volume Known File Types pass. One type per line:
//!
//! ```text
//! ext|signature-hex[@offset]|end-hex|description
//! ```
//!
//! * `ext`       extension used for the carved file name (`carved_<ext>_<off>.<ext>`)
//! * `signature` hex bytes, optionally `@offset` bytes from the file start
//! * `end`       hex bytes marking the end of the file (the carved object ends
//!               right after this terminator); required
//! * `description` free text (ignored by the scanner)
//!
//! Lines starting with `#` and blank lines are ignored. Example:
//!
//! ```text
//! # ext|signature|end|description
//! myf|DE AD BE EF 01|FF 00 FF|Example format
//! ```
//!
//! The parsed list is kept in a process-wide table read by the carver
//! (`carve::carve_runs`).

use std::path::PathBuf;
use std::sync::RwLock;

#[derive(Clone, Debug)]
pub struct CustomType {
    /// Lower-case identifier used in the output file name.
    pub id: String,
    /// Extension without the leading dot.
    pub ext: String,
    /// Signature bytes.
    pub sig: Vec<u8>,
    /// Offset of the signature from the file start.
    pub sig_offset: u64,
    /// End marker bytes (carving stops right after this terminator).
    pub end: Vec<u8>,
    /// Free-text description (only used for logging).
    pub description: String,
}

static CUSTOM: RwLock<Vec<CustomType>> = RwLock::new(Vec::new());

/// Path of the user-editable file type table (next to the executable).
pub fn custom_types_path() -> PathBuf {
    let mut dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    dir.push("filetypes.txt");
    dir
}

/// Replace the process-wide custom file type table.
pub fn set_custom_types(v: Vec<CustomType>) {
    if let Ok(mut g) = CUSTOM.write() {
        *g = v;
    }
}

/// Snapshot of the current table (the carver takes a copy per pass).
pub fn custom_snapshot() -> Vec<CustomType> {
    CUSTOM.read().map(|g| g.clone()).unwrap_or_default()
}

/// Parse hex bytes such as `89 50 4E 47`, `89504E47` or `0x89,0x50`.
pub fn parse_hex(s: &str) -> Result<Vec<u8>, String> {
    let mut digits = String::new();
    for tok in s.split(|c: char| c.is_whitespace() || c == ',' || c == '-' || c == '_') {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        let t = t
            .strip_prefix("0x")
            .or_else(|| t.strip_prefix("0X"))
            .unwrap_or(t);
        digits.push_str(t);
    }
    if digits.is_empty() {
        return Err(crate::i18n::tr("ErrHexEmpty").to_string());
    }
    if digits.len() % 2 != 0 {
        return Err(crate::i18n::tr("ErrHexOdd").to_string());
    }
    let bytes = digits.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        let h = (bytes[i] as char)
            .to_digit(16)
            .ok_or_else(|| crate::i18n::trf("ErrHexChar", &[crate::i18n::Arg::from((bytes[i] as char).to_string())]))?;
        let l = (bytes[i + 1] as char)
            .to_digit(16)
            .ok_or_else(|| crate::i18n::trf("ErrHexChar", &[crate::i18n::Arg::from((bytes[i + 1] as char).to_string())]))?;
        out.push(((h << 4) | l) as u8);
        i += 2;
    }
    Ok(out)
}

fn clean_ext(s: &str) -> String {
    let t = s.trim().trim_start_matches('.');
    let ok = !t.is_empty()
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if ok {
        t.to_ascii_lowercase()
    } else {
        String::new()
    }
}

/// Parse the content of `filetypes.txt`. Returns the valid types and the
/// list of line errors (line number + message).
pub fn parse_custom_types(text: &str) -> (Vec<CustomType>, Vec<String>) {
    let mut out: Vec<CustomType> = Vec::new();
    let mut errs: Vec<String> = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let lineno = i + 1;
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() < 3 {
            errs.push(crate::i18n::trf("ErrFtFormat", &[crate::i18n::Arg::from(lineno)]));
            continue;
        }
        let ext = clean_ext(parts[0]);
        if ext.is_empty() {
            errs.push(crate::i18n::trf("ErrFtExt", &[crate::i18n::Arg::from(lineno)]));
            continue;
        }
        let sig_field = parts[1].trim();
        let (sig_hex, off_str) = match sig_field.split_once('@') {
            Some((a, b)) => (a.trim(), Some(b.trim())),
            None => (sig_field, None),
        };
        let sig = match parse_hex(sig_hex) {
            Ok(v) => v,
            Err(e) => {
                errs.push(crate::i18n::trf(
                    "ErrFtSig",
                    &[crate::i18n::Arg::from(lineno), crate::i18n::Arg::from(e)],
                ));
                continue;
            }
        };
        let sig_offset: u64 = match off_str {
            None => 0,
            Some(s) => {
                let parsed = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                    u64::from_str_radix(h, 16)
                } else {
                    s.parse::<u64>()
                };
                match parsed {
                    Ok(v) => v,
                    Err(_) => {
                        errs.push(crate::i18n::trf(
                            "ErrFtOffset",
                            &[crate::i18n::Arg::from(lineno), crate::i18n::Arg::from(s)],
                        ));
                        continue;
                    }
                }
            }
        };
        let end = match parse_hex(parts[2].trim()) {
            Ok(v) => v,
            Err(e) => {
                errs.push(crate::i18n::trf(
                    "ErrFtEnd",
                    &[crate::i18n::Arg::from(lineno), crate::i18n::Arg::from(e)],
                ));
                continue;
            }
        };
        let description = parts
            .get(3)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        if out.iter().any(|c| c.id == ext) {
            errs.push(crate::i18n::trf(
                "ErrFtDup",
                &[crate::i18n::Arg::from(lineno), crate::i18n::Arg::from(ext.as_str())],
            ));
            continue;
        }
        // Built-in kinds use these ids; do not shadow them.
        if matches!(
            ext.as_str(),
            "zip" | "png" | "jpg" | "pdf" | "7z" | "bmp" | "gif" | "riff" | "sqlite" | "mp4"
        ) {
            errs.push(crate::i18n::trf(
                "ErrFtBuiltin",
                &[crate::i18n::Arg::from(lineno), crate::i18n::Arg::from(ext.as_str())],
            ));
            continue;
        }
        out.push(CustomType {
            id: ext.clone(),
            ext,
            sig,
            sig_offset,
            end,
            description,
        });
    }
    (out, errs)
}

/// Load `filetypes.txt` (if it exists) into the process-wide table.
/// Returns the number of loaded types and any parse errors. A missing file
/// simply clears the table.
pub fn load_custom_types() -> (usize, Vec<String>) {
    let p = custom_types_path();
    match std::fs::read_to_string(&p) {
        Ok(text) => {
            let (v, errs) = parse_custom_types(&text);
            let n = v.len();
            set_custom_types(v);
            (n, errs)
        }
        Err(_) => {
            set_custom_types(Vec::new());
            (0, Vec::new())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_hex_variants() {
        assert_eq!(parse_hex("89 50 4E 47").unwrap(), vec![0x89, 0x50, 0x4E, 0x47]);
        assert_eq!(parse_hex("89504e47").unwrap(), vec![0x89, 0x50, 0x4E, 0x47]);
        assert_eq!(parse_hex("0x89,0x50").unwrap(), vec![0x89, 0x50]);
        assert!(parse_hex("8").is_err());
        assert!(parse_hex("zz").is_err());
    }

    #[test]
    fn parse_custom_types_lines() {
        let text = "# comment\n\
                    myf|DE AD BE EF@4|00 FF|desc here\n\
                    bad line without pipes\n\
                    ok2|AA BB||missing end\n\
                    png|89 50 4E 47|49 45 4E 44|shadows builtin\n";
        let (v, errs) = parse_custom_types(text);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].id, "myf");
        assert_eq!(v[0].sig, vec![0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(v[0].sig_offset, 4);
        assert_eq!(v[0].end, vec![0x00, 0xFF]);
        assert_eq!(v[0].description, "desc here");
        assert_eq!(errs.len(), 3);
    }
}
