//! Colour themes: dark or light, plus a choice of accent colour.
//! The current theme is global (read on every frame), so switching is instant.
//! GPUI-free so it can be unit tested.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Accent colours: (name, colour on dark, colour on light).
pub const ACCENTS: [(&str, u32, u32); 6] = [
    ("Blue", 0x7aa2f7, 0x2f5fd0),
    ("Purple", 0xbb9af7, 0x7445c9),
    ("Green", 0x9ece6a, 0x3c8a2e),
    ("Orange", 0xff9e64, 0xc25a12),
    ("Pink", 0xf7768e, 0xc8365a),
    ("Teal", 0x2ac3de, 0x0b8197),
];

pub struct Palette {
    pub bg: u32,       // hex view background
    pub panel_bg: u32, // menu bar, side panel, status bar
    pub surface: u32,  // dropdowns, active pills
    pub hover: u32,    // hovered menu items
    pub border: u32,
    pub fg: u32,    // main text
    pub dim: u32,   // labels, secondary text
    pub faint: u32, // zero bytes, '.' placeholders
    pub error: u32,
    pub modified: u32,     // edited bytes
    pub cursor_ghost: u32, // cursor in the column that isn't focused
    pub diff: u32,         // bytes that differ from the compared file
    pub minimap_empty: u32,
    pub minimap_data: u32,
}

const DARK: Palette = Palette {
    bg: 0x161618,
    panel_bg: 0x1c1c1f,
    surface: 0x26262a,
    hover: 0x313137,
    border: 0x2a2a2f,
    fg: 0xe4e4e7,
    dim: 0x8b8b94,
    faint: 0x4b4b53,
    error: 0xf7768e,
    modified: 0xf7768e,
    cursor_ghost: 0x2f2f36,
    diff: 0xe0af68,
    minimap_empty: 0x2a2a30,
    minimap_data: 0x4b5d8a,
};

const LIGHT: Palette = Palette {
    bg: 0xfbfbfc,
    panel_bg: 0xf1f1f4,
    surface: 0xe3e3e8,
    hover: 0xd6d6dd,
    border: 0xdcdce2,
    fg: 0x1d1d22,
    dim: 0x63636e,
    faint: 0xb0b0ba,
    error: 0xc8364f,
    modified: 0xd02c4a,
    cursor_ghost: 0xdedee6,
    diff: 0xb26a00,
    minimap_empty: 0xe2e2e8,
    minimap_data: 0x9aaad6,
};

static IS_LIGHT: AtomicBool = AtomicBool::new(false);
static ACCENT: AtomicUsize = AtomicUsize::new(0);

pub fn set(light: bool, accent: usize) {
    IS_LIGHT.store(light, Ordering::Relaxed);
    ACCENT.store(accent % ACCENTS.len(), Ordering::Relaxed);
}

pub fn is_light() -> bool {
    IS_LIGHT.load(Ordering::Relaxed)
}

pub fn accent_index() -> usize {
    ACCENT.load(Ordering::Relaxed)
}

pub fn palette() -> &'static Palette {
    if is_light() { &LIGHT } else { &DARK }
}

pub fn accent() -> u32 {
    let (_, dark, light) = ACCENTS[accent_index()];
    if is_light() { light } else { dark }
}

/// `color` mixed into `base` by `amount` (0 = base, 1 = color).
pub fn mix(color: u32, base: u32, amount: f32) -> u32 {
    let channel = |shift: u32| {
        let c = ((color >> shift) & 0xFF) as f32;
        let b = ((base >> shift) & 0xFF) as f32;
        ((c * amount + b * (1.0 - amount)).round() as u32) << shift
    };
    channel(16) | channel(8) | channel(0)
}

/// Cursor background: a strong wash of the accent.
pub fn cursor_bg() -> u32 {
    mix(accent(), palette().bg, if is_light() { 0.35 } else { 0.45 })
}

/// Selection background: a light wash of the accent.
pub fn selection_bg() -> u32 {
    mix(accent(), palette().bg, if is_light() { 0.16 } else { 0.2 })
}

/// Tinted region backgrounds (bookmarks, structure parts) are washed more
/// lightly on the light theme so text stays readable.
pub fn tint(color: u32, amount: f32) -> u32 {
    let amount = if is_light() { amount * 0.8 } else { amount };
    mix(color, palette().bg, amount)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn switching() {
        set(false, 0);
        assert_eq!(palette().bg, 0x161618);
        assert_eq!(accent(), 0x7aa2f7);
        set(true, 2);
        assert_eq!(palette().bg, 0xfbfbfc);
        assert_eq!(accent(), 0x3c8a2e);
        set(false, 8); // out of range wraps
        assert_eq!(accent_index(), 2);
        assert_eq!(mix(0xffffff, 0x000000, 0.5), 0x808080);
        assert_eq!(mix(0x123456, 0xabcdef, 1.0), 0x123456);
        set(false, 0);
    }
}
