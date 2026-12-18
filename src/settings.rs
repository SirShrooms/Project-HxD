//! Settings that survive restarts: recent files and view options.
//! Stored as plain `key=value` lines in:
//!   Windows: %APPDATA%\Project HxD\settings.txt
//!   macOS/Linux: ~/.config/project-hxd/settings.txt
//! GPUI-free so it can be unit tested on its own.

use std::path::{Path, PathBuf};

pub const MAX_RECENT: usize = 10;

#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    pub recent: Vec<PathBuf>, // most recent first
    pub bytes_per_row: u64,
    pub group_size: u64,
    pub offsets_hex: bool,
    pub windows_1252: bool, // text encoding: false = ASCII
    pub show_offset_column: bool,
    pub show_hex_column: bool,
    pub show_text_column: bool,
    pub side_panel: String, // "" = hidden
    pub big_endian: bool,
    pub hex_basis: bool,
    pub show_minimap: bool,
    /// Window position and size (x, y, width, height), if saved.
    pub window: Option<(f32, f32, f32, f32)>,
    pub maximized: bool,
    pub light_theme: bool,
    pub accent: usize, // index into theme::ACCENTS
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            recent: Vec::new(),
            bytes_per_row: 16,
            group_size: 1,
            offsets_hex: true,
            windows_1252: false,
            show_offset_column: true,
            show_hex_column: true,
            show_text_column: true,
            side_panel: "Inspector".into(),
            big_endian: false,
            hex_basis: false,
            show_minimap: true,
            window: None,
            maximized: false,
            light_theme: false,
            accent: 0,
        }
    }
}

/// Put `path` at the top of a recent files list (removing any older entry).
pub fn add_recent(recent: &mut Vec<PathBuf>, path: &Path) {
    recent.retain(|p| p != path);
    recent.insert(0, path.to_path_buf());
    recent.truncate(MAX_RECENT);
}

impl Settings {
    pub fn to_text(&self) -> String {
        let mut s = String::from("# Project HxD settings\n");
        let mut kv = |k: &str, v: String| s += &format!("{k}={v}\n");
        kv("bytes_per_row", self.bytes_per_row.to_string());
        kv("group_size", self.group_size.to_string());
        kv("offsets_hex", self.offsets_hex.to_string());
        kv("windows_1252", self.windows_1252.to_string());
        kv("show_offset_column", self.show_offset_column.to_string());
        kv("show_hex_column", self.show_hex_column.to_string());
        kv("show_text_column", self.show_text_column.to_string());
        kv("side_panel", self.side_panel.clone());
        kv("big_endian", self.big_endian.to_string());
        kv("hex_basis", self.hex_basis.to_string());
        kv("show_minimap", self.show_minimap.to_string());
        kv("maximized", self.maximized.to_string());
        kv("light_theme", self.light_theme.to_string());
        kv("accent", self.accent.to_string());
        if let Some((x, y, w, h)) = self.window {
            kv("window", format!("{x},{y},{w},{h}"));
        }
        for p in &self.recent {
            kv("recent", p.display().to_string());
        }
        s
    }

    /// Unknown keys and bad values are ignored, so old or hand-edited files still load.
    pub fn from_text(text: &str) -> Self {
        let mut s = Self::default();
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let (key, value) = (key.trim(), value.trim());
            let flag = |v: &str, old: bool| v.parse().unwrap_or(old);
            match key {
                "bytes_per_row" => {
                    s.bytes_per_row = value
                        .parse()
                        .ok()
                        .filter(|n| [8, 16, 32].contains(n))
                        .unwrap_or(16)
                }
                "group_size" => {
                    s.group_size = value
                        .parse()
                        .ok()
                        .filter(|n| [1, 2, 4, 8].contains(n))
                        .unwrap_or(1)
                }
                "offsets_hex" => s.offsets_hex = flag(value, s.offsets_hex),
                "windows_1252" => s.windows_1252 = flag(value, s.windows_1252),
                "show_offset_column" => s.show_offset_column = flag(value, s.show_offset_column),
                "show_hex_column" => s.show_hex_column = flag(value, s.show_hex_column),
                "show_text_column" => s.show_text_column = flag(value, s.show_text_column),
                "side_panel" => s.side_panel = value.to_string(),
                "big_endian" => s.big_endian = flag(value, s.big_endian),
                "hex_basis" => s.hex_basis = flag(value, s.hex_basis),
                "show_minimap" => s.show_minimap = flag(value, s.show_minimap),
                "maximized" => s.maximized = flag(value, s.maximized),
                "light_theme" => s.light_theme = flag(value, s.light_theme),
                "accent" => s.accent = value.parse().unwrap_or(0),
                "window" => {
                    let n: Vec<f32> = value
                        .split(',')
                        .filter_map(|v| v.trim().parse().ok())
                        .collect();
                    // Ignore tiny or broken sizes so the window can't come back unusable.
                    if let [x, y, w, h] = n[..] {
                        if w >= 400.0 && h >= 300.0 {
                            s.window = Some((x, y, w, h));
                        }
                    }
                }
                "recent" if !value.is_empty() && s.recent.len() < MAX_RECENT => {
                    s.recent.push(PathBuf::from(value))
                }
                _ => {}
            }
        }
        if !s.show_hex_column && !s.show_text_column {
            s.show_hex_column = true;
        }
        s
    }
}

/// The folder holding settings.txt (and the optional nids.txt).
pub fn config_dir() -> Option<PathBuf> {
    if let Some(appdata) = std::env::var_os("APPDATA") {
        return Some(PathBuf::from(appdata).join("Project HxD"));
    }
    let home = std::env::var_os("HOME")?;
    Some(PathBuf::from(home).join(".config").join("project-hxd"))
}

fn settings_path() -> Option<PathBuf> {
    Some(config_dir()?.join("settings.txt"))
}

pub fn load() -> Settings {
    settings_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|t| Settings::from_text(&t))
        .unwrap_or_default()
}

pub fn save(settings: &Settings) -> std::io::Result<()> {
    let path = settings_path().ok_or_else(|| std::io::Error::other("no settings folder"))?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, settings.to_text())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let mut s = Settings {
            bytes_per_row: 32,
            big_endian: true,
            side_panel: "".into(),
            window: Some((10.0, 20.0, 1520.0, 752.0)),
            maximized: true,
            light_theme: true,
            accent: 3,
            ..Default::default()
        };
        add_recent(&mut s.recent, Path::new("C:\\a=b\\one.bin")); // '=' in a path is fine
        add_recent(&mut s.recent, Path::new("/two.bin"));
        add_recent(&mut s.recent, Path::new("C:\\a=b\\one.bin")); // moves back to the top
        assert_eq!(s.recent.len(), 2);
        assert_eq!(s.recent[0], PathBuf::from("C:\\a=b\\one.bin"));
        assert_eq!(Settings::from_text(&s.to_text()), s);
    }

    #[test]
    fn bad_values_fall_back() {
        let s = Settings::from_text(
            "bytes_per_row=7\nbig_endian=maybe\nshow_hex_column=false\nshow_text_column=false\nnonsense\nwindow=0,0,5,5",
        );
        assert_eq!(s.window, None); // too small to be a real window
        assert_eq!(s.bytes_per_row, 16);
        assert!(!s.big_endian);
        assert!(s.show_hex_column); // never hide both columns
    }
}
