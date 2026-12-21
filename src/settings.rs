// Plain-text key=value settings persistence next to the executable.

use std::collections::HashMap;
use std::path::PathBuf;

pub fn config_path() -> PathBuf {
    let mut dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    dir.push("settings.txt");
    dir
}

pub fn parse(text: &str) -> HashMap<String, String> {
    let mut dict: HashMap<String, String> = HashMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            dict.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    dict
}

pub fn load() -> HashMap<String, String> {
    match std::fs::read_to_string(config_path()) {
        Ok(text) => parse(&text),
        Err(_) => HashMap::new(),
    }
}

pub fn save(lines: &[String]) {
    let text = lines.join("\r\n") + "\r\n";
    let _ = std::fs::write(config_path(), text);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_preserves_equals_in_values() {
        let text = "OutDir=D:\\a=b\\out\nSalvageNeedle=key=val=1\n";
        let map = parse(text);
        assert_eq!(map.get("OutDir").map(String::as_str), Some("D:\\a=b\\out"));
        assert_eq!(map.get("SalvageNeedle").map(String::as_str), Some("key=val=1"));
    }
}
