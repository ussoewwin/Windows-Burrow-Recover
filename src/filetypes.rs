//! User-defined Known File Types (`filetypes.txt` & R-Studio-compatible `filetypes.xml`)
//! plus global built-in type enable/disable toggles.
//!
//! `filetypes.txt` syntax (one type per line):
//! ```text
//! ext|signature-hex[@offset]|end-hex|description
//! ext|signature-hex[@offset]|max=<bytes>|description
//! ```
//! `??` is supported as a single-byte wildcard in both signature and end marker.
//!
//! `filetypes.xml` supports R-Studio-style `<FileType>` elements with
//! `<Extension>`, `<Signature offset="...">`, `<End>`, `<Size>`, `<Description>`.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::RwLock;

#[derive(Clone, Debug)]
pub struct CustomType {
    pub id: String,
    pub ext: String,
    /// Signature pattern (`None` = wildcard byte `??`).
    pub sig: Vec<Option<u8>>,
    pub sig_offset: u64,
    /// Optional end marker pattern (`None` = wildcard byte `??`).
    pub end: Vec<Option<u8>>,
    /// Fixed or maximum size in bytes (0 = use scan default).
    pub max_size: u64,
    pub description: String,
}

impl CustomType {
    /// Returns the longest contiguous non-wildcard byte slice in `sig` along with its index.
    pub fn longest_literal(&self) -> Option<(usize, Vec<u8>)> {
        let mut best_start = 0usize;
        let mut best_len = 0usize;
        let mut cur_start = 0usize;
        let mut cur_len = 0usize;
        for (i, b) in self.sig.iter().enumerate() {
            if b.is_some() {
                if cur_len == 0 {
                    cur_start = i;
                }
                cur_len += 1;
                if cur_len > best_len {
                    best_start = cur_start;
                    best_len = cur_len;
                }
            } else {
                cur_len = 0;
            }
        }
        if best_len == 0 {
            None
        } else {
            let lit: Vec<u8> = self.sig[best_start..best_start + best_len]
                .iter()
                .map(|b| b.unwrap())
                .collect();
            Some((best_start, lit))
        }
    }

    pub fn matches_sig(&self, bytes: &[u8]) -> bool {
        if bytes.len() < self.sig.len() {
            return false;
        }
        self.sig
            .iter()
            .zip(bytes.iter())
            .all(|(p, &b)| p.map_or(true, |x| x == b))
    }

    pub fn find_end(&self, hay: &[u8]) -> Option<usize> {
        if self.end.is_empty() || hay.len() < self.end.len() {
            return None;
        }
        let elen = self.end.len();
        let first_fixed = self.end.iter().position(|b| b.is_some());
        match first_fixed {
            Some(fi) => {
                let fb = self.end[fi].unwrap();
                let mut pos = fi;
                while pos < hay.len() {
                    let rel = memchr::memchr(fb, &hay[pos..])?;
                    let start = (pos + rel).checked_sub(fi);
                    if let Some(s) = start {
                        if s + elen <= hay.len()
                            && self
                                .end
                                .iter()
                                .zip(&hay[s..s + elen])
                                .all(|(p, &b)| p.map_or(true, |x| x == b))
                        {
                            return Some(s);
                        }
                    }
                    pos += rel + 1;
                }
                None
            }
            None => Some(0),
        }
    }
}

static CUSTOM: RwLock<Vec<CustomType>> = RwLock::new(Vec::new());
static DISABLED: RwLock<Option<HashSet<String>>> = RwLock::new(None);

pub fn custom_types_path() -> PathBuf {
    let mut dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    dir.push("filetypes.txt");
    dir
}

pub fn custom_xml_path() -> PathBuf {
    let mut dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    dir.push("filetypes.xml");
    dir
}

pub fn set_custom_types(v: Vec<CustomType>) {
    if let Ok(mut g) = CUSTOM.write() {
        *g = v;
    }
}

pub fn custom_snapshot() -> Vec<CustomType> {
    CUSTOM.read().map(|g| g.clone()).unwrap_or_default()
}

pub fn set_disabled_types(set: HashSet<String>) {
    if let Ok(mut g) = DISABLED.write() {
        *g = Some(set);
    }
}

pub fn disabled_types_snapshot() -> HashSet<String> {
    DISABLED
        .read()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or_default()
}

pub fn is_type_disabled(id: &str) -> bool {
    DISABLED
        .read()
        .ok()
        .and_then(|g| g.as_ref().map(|s| s.contains(id)))
        .unwrap_or(false)
}

/// Parse strict hex bytes such as `89 50 4E 47`, `89504E47` or `0x89,0x50`.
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

/// Parse hex pattern supporting `??` or `\xNN` wildcards.
pub fn parse_pattern(s: &str) -> Result<Vec<Option<u8>>, String> {
    let cleaned = s.replace("\\x", " ").replace("\\X", " ");
    let mut chars = String::new();
    for tok in cleaned.split(|c: char| c.is_whitespace() || c == ',' || c == '-' || c == '_') {
        let t = tok.trim();
        if t.is_empty() {
            continue;
        }
        let t = t
            .strip_prefix("0x")
            .or_else(|| t.strip_prefix("0X"))
            .unwrap_or(t);
        if t == "?" {
            chars.push_str("??");
        } else {
            chars.push_str(t);
        }
    }
    if chars.is_empty() {
        return Err(crate::i18n::tr("ErrHexEmpty").to_string());
    }
    if chars.len() % 2 != 0 {
        return Err(crate::i18n::tr("ErrHexOdd").to_string());
    }
    let bytes = chars.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        let a = bytes[i] as char;
        let b = bytes[i + 1] as char;
        if a == '?' && b == '?' {
            out.push(None);
        } else {
            let h = a
                .to_digit(16)
                .ok_or_else(|| crate::i18n::trf("ErrHexChar", &[crate::i18n::Arg::from(a.to_string())]))?;
            let l = b
                .to_digit(16)
                .ok_or_else(|| crate::i18n::trf("ErrHexChar", &[crate::i18n::Arg::from(b.to_string())]))?;
            out.push(Some(((h << 4) | l) as u8));
        }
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

fn is_builtin(ext: &str) -> bool {
    crate::carve::BUILTIN_TYPE_IDS.contains(&ext)
}

/// Parse the content of `filetypes.txt`.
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
        let sig = match parse_pattern(sig_hex) {
            Ok(v) if v.iter().any(|b| b.is_some()) => v,
            Ok(_) => {
                errs.push(crate::i18n::trf(
                    "ErrFtSig",
                    &[crate::i18n::Arg::from(lineno), crate::i18n::Arg::from("all wildcard")],
                ));
                continue;
            }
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
        let end_field = parts[2].trim();
        let (end, max_size) = if let Some(sz_str) = end_field
            .strip_prefix("max=")
            .or_else(|| end_field.strip_prefix("MAX="))
        {
            match sz_str.trim().parse::<u64>() {
                Ok(n) if n > 0 => (Vec::new(), n),
                _ => {
                    errs.push(crate::i18n::trf(
                        "ErrFtEnd",
                        &[crate::i18n::Arg::from(lineno), crate::i18n::Arg::from(end_field)],
                    ));
                    continue;
                }
            }
        } else {
            match parse_pattern(end_field) {
                Ok(v) => (v, 0),
                Err(e) => {
                    errs.push(crate::i18n::trf(
                        "ErrFtEnd",
                        &[crate::i18n::Arg::from(lineno), crate::i18n::Arg::from(e)],
                    ));
                    continue;
                }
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
        if is_builtin(&ext) {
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
            max_size,
            description,
        });
    }
    (out, errs)
}

fn xml_tag_value<'a>(block: &'a str, tag: &str) -> Option<(&'a str, &'a str)> {
    let open = format!("<{}", tag);
    let close = format!("</{}>", tag);
    let start = block.find(&open)?;
    let after_open = &block[start + open.len()..];
    let gt = after_open.find('>')?;
    let attrs = &after_open[..gt];
    let rest = &after_open[gt + 1..];
    let end = rest.find(&close)?;
    Some((attrs, rest[..end].trim()))
}

fn xml_attr_value<'a>(attrs: &'a str, name: &str) -> Option<&'a str> {
    let key = format!("{}=", name);
    let pos = attrs.find(&key)?;
    let rest = attrs[pos + key.len()..].trim_start();
    let quote = rest.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let inner = &rest[1..];
    let end = inner.find(quote)?;
    Some(&inner[..end])
}

/// Minimal R-Studio-compatible XML parser for `<FileType>` definitions.
pub fn parse_rstudio_xml(xml: &str) -> (Vec<CustomType>, Vec<String>) {
    let mut out = Vec::new();
    let mut errs = Vec::new();
    let mut pos = 0usize;
    let mut idx = 0usize;
    while let Some(rel) = xml[pos..].find("<FileType") {
        let start = pos + rel;
        let Some(end_rel) = xml[start..].find("</FileType>") else {
            break;
        };
        let block = &xml[start..start + end_rel + "</FileType>".len()];
        pos = start + end_rel + "</FileType>".len();
        idx += 1;

        let ext = xml_tag_value(block, "Extension")
            .map(|(_, v)| clean_ext(v))
            .unwrap_or_default();
        if ext.is_empty() {
            errs.push(crate::i18n::trf("ErrFtExt", &[crate::i18n::Arg::from(idx)]));
            continue;
        }
        let Some((sig_attrs, sig_txt)) = xml_tag_value(block, "Signature") else {
            errs.push(crate::i18n::trf(
                "ErrFtSig",
                &[crate::i18n::Arg::from(idx), crate::i18n::Arg::from("missing")],
            ));
            continue;
        };
        let sig_offset = xml_attr_value(sig_attrs, "offset")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let sig = match parse_pattern(sig_txt) {
            Ok(v) if v.iter().any(|b| b.is_some()) => v,
            Ok(_) | Err(_) => {
                errs.push(crate::i18n::trf(
                    "ErrFtSig",
                    &[crate::i18n::Arg::from(idx), crate::i18n::Arg::from(sig_txt)],
                ));
                continue;
            }
        };
        let end = xml_tag_value(block, "End")
            .and_then(|(_, v)| parse_pattern(v).ok())
            .unwrap_or_default();
        let max_size = xml_tag_value(block, "Size")
            .and_then(|(_, v)| v.parse::<u64>().ok())
            .unwrap_or(0);
        if end.is_empty() && max_size == 0 {
            errs.push(crate::i18n::trf(
                "ErrFtEnd",
                &[crate::i18n::Arg::from(idx), crate::i18n::Arg::from("missing")],
            ));
            continue;
        }
        let description = xml_tag_value(block, "Description")
            .map(|(_, v)| v.to_string())
            .unwrap_or_default();
        if !out.iter().any(|c: &CustomType| c.id == ext) && !is_builtin(&ext) {
            out.push(CustomType {
                id: ext.clone(),
                ext,
                sig,
                sig_offset,
                end,
                max_size,
                description,
            });
        }
    }
    (out, errs)
}

/// Load both `filetypes.txt` and `filetypes.xml` next to the executable.
pub fn load_custom_types() -> (usize, Vec<String>) {
    let mut all: Vec<CustomType> = Vec::new();
    let mut errs: Vec<String> = Vec::new();
    if let Ok(text) = std::fs::read_to_string(custom_types_path()) {
        let (v, e) = parse_custom_types(&text);
        all.extend(v);
        errs.extend(e);
    }
    if let Ok(xml) = std::fs::read_to_string(custom_xml_path()) {
        let (v, e) = parse_rstudio_xml(&xml);
        for c in v {
            if !all.iter().any(|x| x.id == c.id) {
                all.push(c);
            }
        }
        errs.extend(e);
    }
    let n = all.len();
    set_custom_types(all);
    (n, errs)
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
    fn parse_custom_types_lines_and_wildcards() {
        let text = "# comment\n\
                    myf|DE AD ?? EF@4|00 FF|desc here\n\
                    fixlen|AA BB CC|max=4096|fixed max\n\
                    bad line without pipes\n\
                    ok2|AA BB||missing end\n\
                    png|89 50 4E 47|49 45 4E 44|shadows builtin\n";
        let (v, errs) = parse_custom_types(text);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].id, "myf");
        assert_eq!(v[0].sig, vec![Some(0xDE), Some(0xAD), None, Some(0xEF)]);
        assert_eq!(v[0].sig_offset, 4);
        assert_eq!(v[0].end, vec![Some(0x00), Some(0xFF)]);
        assert_eq!(v[0].description, "desc here");
        assert!(v[0].matches_sig(&[0xDE, 0xAD, 0x99, 0xEF]));
        assert_eq!(v[1].id, "fixlen");
        assert_eq!(v[1].max_size, 4096);
        assert!(v[1].end.is_empty());
        assert_eq!(errs.len(), 3);
    }

    #[test]
    fn parse_rstudio_xml_entry() {
        let xml = r#"
        <FileTypes>
          <FileType>
            <Extension>foo</Extension>
            <Signature offset="2">\x46\x4F ?? \x31</Signature>
            <Size>8192</Size>
            <Description>Foo format</Description>
          </FileType>
        </FileTypes>
        "#;
        let (v, errs) = parse_rstudio_xml(xml);
        assert!(errs.is_empty());
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].ext, "foo");
        assert_eq!(v[0].sig_offset, 2);
        assert_eq!(v[0].sig, vec![Some(0x46), Some(0x4F), None, Some(0x31)]);
        assert_eq!(v[0].max_size, 8192);
    }
}
