//! Files compiled into the .exe and handed to GPUI as an asset source.
//!
//! `svg().path("icons/open.svg")` asks GPUI for that path; GPUI asks this
//! `Assets` struct, which returns the bytes embedded at build time with
//! `include_bytes!`. No files need to be shipped next to the .exe.
//!
//! To add an icon: put `name.svg` in assets/icons/ and add "name" to the list below.

use std::borrow::Cow;

use gpui::{AssetSource, Result, SharedString};

/// Embeds <project folder>/assets/icons/<name>.svg for each name, served as "icons/<name>.svg".
/// CARGO_MANIFEST_DIR is the folder containing Cargo.toml, so the path doesn't
/// depend on where this source file lives.
macro_rules! icons {
    ($($name:literal),* $(,)?) => {
        &[$((
            concat!("icons/", $name, ".svg"),
            include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/icons/", $name, ".svg")) as &[u8],
        )),*]
    };
}

const FILES: &[(&str, &[u8])] = icons!(
    "arrow-down",
    "arrow-up",
    "bookmark",
    "bookmark-plus",
    "braces",
    "chart",
    "check",
    "checksum",
    "chevron-down",
    "chevron-left",
    "chevron-right",
    "chevron-up",
    "clock",
    "close",
    "code",
    "command",
    "compare",
    "copy",
    "cut",
    "delete",
    "disk",
    "exit",
    "fill",
    "goto",
    "folder",
    "hash",
    "info",
    "keyboard",
    "insert",
    "locate",
    "memory",
    "minimap",
    "open",
    "panel-right",
    "paste",
    "paste-write",
    "patch-export",
    "patch-import",
    "pencil",
    "redo",
    "replace",
    "save",
    "save-as",
    "search",
    "select",
    "select-all",
    "stop",
    "strings",
    "structure",
    "text-cursor",
    "to-end",
    "to-start",
    "undo",
    "value-search",
);

pub struct Assets;

impl AssetSource for Assets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        // Unknown paths return None (GPUI then draws nothing) rather than an error.
        Ok(FILES
            .iter()
            .find(|(name, _)| *name == path)
            .map(|(_, bytes)| Cow::Borrowed(*bytes)))
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        Ok(FILES
            .iter()
            .filter(|(name, _)| name.starts_with(path))
            .map(|(name, _)| SharedString::from(*name))
            .collect())
    }
}
