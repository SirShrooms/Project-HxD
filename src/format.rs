//! Parsing and formatting helpers for the clipboard, Find and Go to.
//! GPUI-free so it can be unit tested on its own.

/// "7F 45 4c46", "0x7F,0x45" or "7f-45" -> bytes. None if not valid hex.
pub fn parse_hex(s: &str) -> Option<Vec<u8>> {
    let cleaned = s.replace("0x", "").replace("0X", "");
    let digits: Vec<u8> = cleaned
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, ',' | '-' | ':'))
        .map(|c| c.to_digit(16).map(|d| d as u8))
        .collect::<Option<_>>()?;
    if digits.is_empty() || digits.len() % 2 != 0 {
        return None;
    }
    Some(digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect())
}

/// Offset typed by the user. Hex by default ("1F0", "0x1F0"); a leading '#'
/// or trailing 'd' means decimal ("#496", "496d").
pub fn parse_offset(s: &str) -> Option<u64> {
    let s = s.trim();
    if let Some(dec) = s.strip_prefix('#').or_else(|| s.strip_suffix(['d', 'D'])) {
        return dec.trim().parse().ok();
    }
    let hex = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    u64::from_str_radix(hex, 16).ok()
}

/// How bytes are shown in the text column.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Encoding {
    /// Printable ASCII (0x20-0x7E) only.
    Ascii,
    /// Windows-1252 (Western European), the "Windows (ANSI)" option in HxD.
    Windows1252,
}

/// The character shown for byte `b`, or None to show a '.' placeholder.
pub fn display_char(b: u8, encoding: Encoding) -> Option<char> {
    // Windows-1252 bytes 0x80-0x9F (0 = not assigned in the code page)
    const W1252: [u16; 32] = [
        0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039,
        0x0152, 0, 0x017D, 0, 0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC,
        0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178,
    ];
    match (b, encoding) {
        (0x20..=0x7E, _) => Some(b as char),
        (_, Encoding::Ascii) => None,
        (0x80..=0x9F, Encoding::Windows1252) => match W1252[(b - 0x80) as usize] {
            0 => None,
            u => char::from_u32(u as u32),
        },
        (0xA0 | 0xAD, Encoding::Windows1252) => None, // invisible: no-break space, soft hyphen
        (0xA1..=0xFF, Encoding::Windows1252) => Some(b as char), // same as Latin-1
        _ => None,                                    // control characters
    }
}

/// Offset as shown in the offset column: 8 hex digits, or decimal padded to 10.
pub fn fmt_offset(offset: u64, hex: bool) -> String {
    if hex {
        format!("{offset:08X}")
    } else {
        format!("{offset:010}")
    }
}

pub fn to_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn to_c_array(bytes: &[u8]) -> String {
    format!(
        "unsigned char data[{}] = {{\n{}\n}};",
        bytes.len(),
        array_body(bytes)
    )
}

pub fn to_rust_array(bytes: &[u8]) -> String {
    format!(
        "let data: [u8; {}] = [\n{}\n];",
        bytes.len(),
        array_body(bytes)
    )
}

fn array_body(bytes: &[u8]) -> String {
    bytes
        .chunks(16)
        .map(|row| {
            let items: Vec<String> = row.iter().map(|b| format!("0x{b:02X}")).collect();
            format!("    {},", items.join(", "))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_parsing() {
        assert_eq!(parse_hex("7F 45 4c46"), Some(vec![0x7F, 0x45, 0x4C, 0x46]));
        assert_eq!(parse_hex("0x7F, 0x45"), Some(vec![0x7F, 0x45]));
        assert_eq!(parse_hex("7"), None);
        assert_eq!(parse_hex("zz"), None);
        assert_eq!(parse_hex(""), None);
    }

    #[test]
    fn offsets() {
        assert_eq!(parse_offset("1F0"), Some(0x1F0));
        assert_eq!(parse_offset("0x1f0"), Some(0x1F0));
        assert_eq!(parse_offset("#496"), Some(496));
        assert_eq!(parse_offset("496d"), Some(496));
        assert_eq!(parse_offset("xyz"), None);
    }

    #[test]
    fn encodings() {
        assert_eq!(display_char(b'A', Encoding::Ascii), Some('A'));
        assert_eq!(display_char(0xE9, Encoding::Ascii), None);
        assert_eq!(display_char(0xE9, Encoding::Windows1252), Some('é'));
        assert_eq!(display_char(0x80, Encoding::Windows1252), Some('€'));
        assert_eq!(display_char(0x81, Encoding::Windows1252), None);
        assert_eq!(display_char(0x00, Encoding::Windows1252), None);
        assert_eq!(fmt_offset(255, true), "000000FF");
        assert_eq!(fmt_offset(255, false), "0000000255");
    }

    #[test]
    fn formatting() {
        assert_eq!(to_hex(&[0x7F, 0x45]), "7F 45");
        assert!(to_c_array(&[1, 2]).contains("[2]"));
        assert!(to_rust_array(&[1]).contains("0x01"));
    }
}
