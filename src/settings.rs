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

pub fn load() -> HashMap<String, String> {
    let mut dict: HashMap<String, String> = HashMap::new();
    if let Ok(text) = std::fs::read_to_string(config_path()) {
        for line in text.lines() {
            let parts: Vec<&str> = line.split('=').collect();
            if parts.len() == 2 {
                dict.insert(parts[0].trim().to_string(), parts[1].trim().to_string());
            }
        }
    }
    dict
}

pub fn save(lines: &[String]) {
    let text = lines.join("\r\n") + "\r\n";
    let _ = std::fs::write(config_path(), text);
}
