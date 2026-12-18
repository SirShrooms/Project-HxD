//! Bookmarks: named, coloured offsets or ranges, saved in a small text file
//! next to the file they belong to ("game.bin" -> "game.bin.bookmarks").
//! GPUI-free so it can be unit tested on its own.
//!
//! File format, one bookmark per line (easy to read and edit by hand):
//!     offset(hex)<TAB>length<TAB>colour<TAB>name

use std::io;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq)]
pub struct Bookmark {
    pub offset: u64,
    pub len: u64,
    pub color: usize, // index into the app's bookmark palette
    pub name: String,
}

pub fn sidecar_path(file: &Path) -> PathBuf {
    let mut name = file.as_os_str().to_owned();
    name.push(".bookmarks");
    PathBuf::from(name)
}

/// Bookmarks for `file`, or an empty list if it has none.
pub fn load(file: &Path) -> Vec<Bookmark> {
    let Ok(text) = std::fs::read_to_string(sidecar_path(file)) else {
        return Vec::new();
    };
    text.lines().filter_map(parse_line).collect()
}

/// Save bookmarks for `file`. With no bookmarks the sidecar file is removed.
pub fn save(file: &Path, bookmarks: &[Bookmark]) -> io::Result<()> {
    let path = sidecar_path(file);
    if bookmarks.is_empty() {
        return match std::fs::remove_file(&path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        };
    }
    let text: String = bookmarks
        .iter()
        .map(|b| {
            // Tabs and newlines in names would break the format.
            let name = b.name.replace(['\t', '\n', '\r'], " ");
            format!("{:X}\t{}\t{}\t{}\n", b.offset, b.len, b.color, name)
        })
        .collect();
    std::fs::write(path, text)
}

fn parse_line(line: &str) -> Option<Bookmark> {
    let mut parts = line.splitn(4, '\t');
    Some(Bookmark {
        offset: u64::from_str_radix(parts.next()?.trim(), 16).ok()?,
        len: parts.next()?.trim().parse().ok()?,
        color: parts.next()?.trim().parse().ok()?,
        name: parts.next().unwrap_or("").to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let file = std::env::temp_dir().join(format!("bm_test_{}.bin", std::process::id()));
        let list = vec![
            Bookmark {
                offset: 0x1F0,
                len: 4,
                color: 2,
                name: "ammo count".into(),
            },
            Bookmark {
                offset: 0,
                len: 1,
                color: 0,
                name: "tab\there".into(),
            },
        ];
        save(&file, &list).unwrap();
        assert!(
            sidecar_path(&file)
                .to_string_lossy()
                .ends_with(".bin.bookmarks")
        );
        let loaded = load(&file);
        assert_eq!(loaded[0], list[0]);
        assert_eq!(loaded[1].name, "tab here");

        save(&file, &[]).unwrap();
        assert!(!sidecar_path(&file).exists());
        assert!(load(&file).is_empty());
    }

    #[test]
    fn ignores_bad_lines() {
        assert!(parse_line("not a bookmark").is_none());
        assert_eq!(parse_line("10\t2\t1\tx").unwrap().offset, 0x10);
    }
}
